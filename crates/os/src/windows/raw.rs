//! Raw input, for programs that want keyboard and mouse data independent of the focus. The machine
//! has one device of each kind.

use super::layout::Layout;
use super::*;
use pretend_keep::Keep;

const MOUSE: u32 = 0x1_0041;
const KEYBOARD: u32 = 0x1_0043;
const DEVICES: [(u32, u32, &str); 2] = [(MOUSE, 0, "Mouse"), (KEYBOARD, 1, "Keyboard")];
const HEAD: usize = 24;
const MOST: usize = 100;
const HANDLE: u8 = 18;
const FAILED: u64 = u32::MAX as u64;

const REMOVE: u32 = 1;
const EXCLUDE: u32 = 0x10;
const PAGE: u32 = 0x20;
const NO_LEGACY: u32 = 0x30;
const ALWAYS: u32 = 0x100;
const NO_HOT_KEYS: u32 = 0x200;
const OTHERWISE: u32 = 0x1000;
const KNOWN: u32 = 0x3731;

#[derive(Clone, Debug, Keep)]
pub struct Want {
    pid: u32,
    page: u16,
    usage: u16,
    flags: u32,
    hwnd: u32,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    wants: Vec<Want>,
    data: VecDeque<(u32, u32, Arc<[u8]>)>,
}

impl Windows {
    pub fn no_hot_keys(&self) -> bool {
        let front = self.win.windows.get(&self.win.front).map(|x| x.pid);
        self.win.raw.wants.iter().any(|w| w.flags & NO_HOT_KEYS != 0 && w.usage == 6 && Some(w.pid) == front)
    }

    pub fn raw_key(&mut self, m: &mut Machine, vk: u8, scan: u16, down: bool, extra: u64) -> bool {
        let system = self.is_down(layout::ALT) && !self.is_down(layout::CTRL);
        let msg = 0x100 + !down as u32 + if system { 4 } else { 0 };
        let flags = !down as u16 | if scan >> 8 == 0xe0 { 2 } else { 0 };
        let b = Bytes::new()
            .u16(scan & 0xff)
            .u16(flags)
            .u16(0)
            .u16(Layout::either_side(vk) as u16)
            .u32(msg)
            .u32(extra as u32);
        self.raw(m, 1, 6, KEYBOARD, &b.0)
    }

    pub fn raw_mouse(&mut self, m: &mut Machine, msg: u32, data: u16, by: [i32; 2], extra: u64) -> bool {
        let button = match msg {
            0x200 => 0,
            0x20a => 0x400,
            0x20e => 0x800,
            0x20b | 0x20c => 0x40 << ((data.clamp(1, 2) as u32 - 1) * 2 + (msg == 0x20c) as u32),
            n => 1 << ((n - 0x201) / 3 * 2 + (n - 0x201) % 3),
        };
        let turns = if matches!(msg, 0x20a | 0x20e) { data as u32 } else { 0 };
        let b =
            Bytes::new().u32(0).u32(button | turns << 16).u32(0).u32(by[0] as u32).u32(by[1] as u32).u32(extra as u32);
        self.raw(m, 0, 2, MOUSE, &b.0)
    }

    fn raw(&mut self, m: &mut Machine, kind: u32, usage: u16, device: u32, data: &[u8]) -> bool {
        let front = self.win.windows.get(&self.win.front).map(|x| x.pid);
        let mut hidden = false;
        let wants = self.win.raw.wants.clone();
        let mut told = BTreeSet::new();
        for w in
            wants.iter().filter(|w| w.page == 1 && (w.usage == usage || w.flags & NO_LEGACY == PAGE && w.usage == 0))
        {
            let mine = Some(w.pid) == front;
            hidden |= mine && w.flags & NO_LEGACY == NO_LEGACY;
            if w.flags & NO_LEGACY == EXCLUDE || !mine && w.flags & (ALWAYS | OTHERWISE) == 0 || !told.insert(w.pid) {
                continue;
            }
            let focus =
                || self.win.windows.get(&self.win.front).and_then(|x| self.see_hands(x.tid)).map_or(0, |h| h.focus);
            let to = if w.hwnd != 0 { w.hwnd } else { focus() };
            let Some((tid, desk)) = self.win.windows.get(&to).map(|x| (x.tid, x.desk)) else { continue };
            let head = Bytes::new().u32(kind).u32((HEAD + data.len()) as u32).u64(device as u64).u64(!mine as u64);
            let Some(h) = self.new_user_handle(m, HANDLE, 0, w.pid, desk) else { continue };
            let list = &mut self.win().raw.data;
            list.push_back((h, w.pid, head.raw(data).0.into()));
            if list.len() > MOST {
                let old = list.pop_front().unwrap().0;
                self.drop_user_handle(m, old)
            }
            self.post_to(m, tid, to, 0xff, !mine as u64, h as u64);
        }
        hidden
    }

    pub fn no_more_raw(&mut self, pid: u32) {
        let r = &mut self.win().raw;
        r.wants.retain(|w| w.pid != pid);
        r.data.retain(|d| d.1 != pid)
    }

    fn give_sized(&mut self, m: &mut Machine, to: u64, size: u64, b: &[u8], unit: usize) -> R {
        let n = (b.len() / unit) as u32;
        let room = m.cpu.read_u32(size)?;
        m.cpu.write_u32(size, n)?;
        if to == 0 {
            return Err(Out::Raw(0));
        }
        if room < n {
            return self.raw_no(m, 122);
        }
        m.cpu.write(to, b)?;
        Err(Out::Raw(n as u64))
    }

    fn raw_no(&mut self, m: &mut Machine, error: u32) -> R {
        let _ = station::fail(self, m, error);
        Err(Out::Raw(FAILED))
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserRegisterRawInputDevices", |w, m, a| {
        let n = a[1] as u32;
        if a[2] as u32 != 16 || n == 0 || n > 100 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let b = m.cpu.read_vec(a[0], n as usize * 16)?;
        let pid = m.pid();
        let mut wants = w.win.raw.wants.clone();
        for c in b.chunks(16) {
            let word = |i: usize| u16::from_le_bytes([c[i], c[i + 1]]);
            let d = |i: usize| u32::from_le_bytes(c[i..i + 4].try_into().unwrap());
            let (page, usage, flags, hwnd) = (word(0), word(2), d(4), d(8));
            let page_only = flags & NO_LEGACY == PAGE;
            let wrong = flags & !KNOWN != 0
                || flags & REMOVE != 0 && hwnd != 0
                || flags & (ALWAYS | OTHERWISE) != 0 && hwnd == 0
                || page == 0
                || page_only != (usage == 0) && flags & REMOVE == 0;
            if wrong {
                return station::fail(w, m, station::INVALID_PARAMETER);
            }
            if hwnd != 0 {
                w.hwnd(m, hwnd as u64)?;
            }
            wants.retain(|x| !(x.pid == pid && x.page == page && x.usage == usage));
            if flags & REMOVE == 0 {
                wants.push(Want { pid, page, usage, flags, hwnd })
            }
        }
        w.win().raw.wants = wants;
        Err(Out::Raw(1))
    }),
    ("UserGetRegisteredRawInputDevices", |w, m, a| {
        if a[2] as u32 != 16 || a[1] == 0 {
            return w.raw_no(m, station::INVALID_PARAMETER);
        }
        let pid = m.pid();
        let mine = w.win.raw.wants.iter().filter(|x| x.pid == pid);
        let b = mine.fold(Bytes::new(), |b, x| b.u16(x.page).u16(x.usage).u32(x.flags).u64(x.hwnd as u64));
        w.give_sized(m, a[0], a[1], &b.0, 16)
    }),
    ("UserGetRawInputDeviceList", |w, m, a| {
        if a[2] as u32 != 16 || a[1] == 0 {
            return w.raw_no(m, station::INVALID_PARAMETER);
        }
        let b = DEVICES.iter().fold(Bytes::new(), |b, d| b.u64(d.0 as u64).u32(d.1).u32(0));
        w.give_sized(m, a[0], a[1], &b.0, 16)
    }),
    ("UserGetRawInputDeviceInfo", |w, m, a| {
        let Some(d) = DEVICES.iter().find(|d| d.0 as u64 == a[0]) else { return w.raw_no(m, station::INVALID_HANDLE) };
        match a[1] as u32 {
            0x2000_0007 => {
                let all = devices::list(&m.sys.world.me, &m.cpu.profile);
                let path =
                    all.iter().find(|x| x.class == d.2).and_then(|x| x.interfaces.last()).map_or("", |i| &i.path);
                let b = [to_wide(&format!(r"\\?\{path}")), vec![0; 2]].concat();
                w.give_sized(m, a[2], a[3], &b, 2)
            }
            0x2000_000b => {
                let b = Bytes::new().u32(32).u32(d.1);
                let b = if d.1 == 0 {
                    b.u32(2).u32(5).u32(0).u32(1)
                } else {
                    b.u32(4).u32(0).u32(1).u32(12).u32(3).u32(101)
                };
                w.give_sized(m, a[2], a[3], &b.to(32).0, 1)
            }
            0x2000_0005 => w.give_sized(m, a[2], a[3], &[], 1),
            _ => w.raw_no(m, station::INVALID_PARAMETER),
        }
    }),
    ("UserGetRawInputData", |w, m, a| {
        if a[4] as u32 as usize != HEAD {
            return w.raw_no(m, station::INVALID_PARAMETER);
        }
        let Some(b) = w.win.raw.data.iter().find(|d| d.0 == a[0] as u32).map(|d| d.2.clone()) else {
            return w.raw_no(m, station::INVALID_HANDLE);
        };
        match a[1] as u32 {
            0x1000_0003 => w.give_sized(m, a[2], a[3], &b, 1),
            0x1000_0005 => w.give_sized(m, a[2], a[3], &b[..HEAD], 1),
            _ => w.raw_no(m, station::INVALID_PARAMETER),
        }
    }),
    ("UserGetRawInputBuffer", |w, m, a| {
        if a[2] as u32 as usize != HEAD {
            return w.raw_no(m, station::INVALID_PARAMETER);
        }
        let waiting: Vec<u32> = w.queue(m).posted.iter().filter(|p| p.msg == 0xff).map(|p| p.lparam as u32).collect();
        let data: Vec<(u32, Arc<[u8]>)> =
            w.win.raw.data.iter().filter(|d| waiting.contains(&d.0)).map(|d| (d.0, d.2.clone())).collect();
        if a[0] == 0 {
            m.cpu.write_u32(a[1], data.first().map_or(0, |d| d.1.len() as u32))?;
            return Err(Out::Raw(0));
        }
        let room = m.cpu.read_u32(a[1])? as usize;
        let (mut out, mut read) = (Bytes::new(), vec![]);
        for (h, b) in &data {
            if out.0.len() + b.len() > room {
                break;
            }
            out = out.raw(b);
            out.0.resize(out.0.len().next_multiple_of(8), 0);
            read.push(*h)
        }
        if read.is_empty() && !data.is_empty() {
            return w.raw_no(m, 122);
        }
        out.0.truncate(room);
        m.cpu.write(a[0], &out.0)?;
        w.queue(m).posted.retain(|p| !(p.msg == 0xff && read.contains(&(p.lparam as u32))));
        w.win().raw.data.retain(|d| !read.contains(&d.0));
        for h in &read {
            w.drop_user_handle(m, *h)
        }
        Err(Out::Raw(read.len() as u64))
    }),
];
