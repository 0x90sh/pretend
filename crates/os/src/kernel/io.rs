//! Device objects and IRPs: creation, the way down a stack of drivers, completion and waiting.

use super::ob::Thing;
use super::*;
use crate::windows::file::{Body, Dev, File, Want};
use crate::windows::kinds;
use crate::windows::obj::{Ob, Walk};
use crate::windows::request::Req;

#[derive(Clone, Keep)]
pub struct Device {
    pub at: u64,
    pub driver: u32,
    pub name: Arc<str>,
    pub gone: bool,
    pub sd: Arc<Vec<u8>>,
    base: u64,
}

/// Default security as in IopCreateDefaultDeviceSecurityDescriptor: only traverse access for disks,
/// file systems and network devices, access for everyone otherwise.
fn default_sd(kind: u32) -> Vec<u8> {
    let few = matches!(kind, 2 | 3 | 7 | 8 | 9 | 0x12 | 0x14 | 0x20 | 0x24 | 0x2d | 0x35);
    let text = if few {
        "O:BAG:SYD:(A;;GX;;;WD)(A;;GA;;;SY)(A;;GXGWGR;;;BA)(A;;GX;;;RC)"
    } else {
        "O:BAG:SYD:(A;;GXGWGR;;;WD)(A;;GA;;;SY)(A;;GXGWGR;;;BA)(A;;GXGR;;;RC)S:(ML;;NW;;;LW)"
    };
    crate::windows::sddl::from_text(text).map_or(vec![], |s| s.bytes(0x1f))
}

fn set_sd(w: &mut Windows, m: &mut Machine, device: u64, sd: Vec<u8>) -> Result<(), Out> {
    let p = w.pool(m, sd.len() as u64, tag(b"IoSD"), true, false).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    m.cpu.poke(p, &sd);
    let old = peek_n(m, device + dev::SECURITY, 8);
    m.cpu.poke(device + dev::SECURITY, &p.to_le_bytes());
    if let Some(d) = w.k().io.devices.values_mut().find(|d| d.at == device) {
        d.sd = Arc::new(sd)
    }
    if w.piece_of(old).is_some_and(|p| p.0 == old && p.1.tag == tag(b"IoSD")) {
        w.free_pool(m, old);
    }
    Ok(())
}

pub(super) fn set_security(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    use crate::windows::{kinds, secure};
    let new = secure::Sd::load(m, a[2])?;
    if let Some(d) = w.ke().io.devices.values().find(|d| d.at == a[0]).cloned() {
        let old = secure::Sd::read(&d.sd).unwrap_or_default();
        let sd = secure::changed(&old, &new, a[1] as u32, &w.acting(m), &kinds::map("File"))?;
        return set_sd(w, m, a[0], sd.bytes(0x1f)).map(|_| 0);
    }
    let Some(id) = w.number_of(a[0]) else {
        if w.kobj(a[0]).is_none() {
            return unknown(format!(
                "the security descriptor of {:#x}, which is not an object of the emulated machine",
                a[0]
            ));
        }
        let old = w.ke().misc.rights.get(&a[0]).and_then(|b| secure::Sd::read(b)).unwrap_or_default();
        let sd = secure::changed(&old, &new, a[1] as u32, &w.acting(m), &kinds::map("File"))?;
        w.k().misc.rights.insert(a[0], Arc::new(sd.bytes(0x1f)));
        return Ok(0);
    };
    let old = w.sd_of(m, id).unwrap_or_default();
    let kind = w.ob(id).map_or("", |o| o.type_name());
    let sd = secure::changed(&old, &new, a[1] as u32, &w.acting(m), &kinds::map(kind))?;
    if let Some(o) = w.objs.get_mut(id) {
        o.sd = Some(Arc::new(sd.bytes(0x1f)))
    }
    Ok(0)
}

#[derive(Clone, Keep)]
pub struct Going {
    req: Option<Req>,
    pid: u32,
    tid: u32,
    out: (u64, u64),
    buffer: u64,
    pub done: Option<(u32, u64)>,
    late: bool,
    between: bool,
}

impl Going {
    pub fn quiet(m: &Machine) -> Going {
        Going { req: None, pid: m.pid(), tid: m.tid(), out: (0, 0), buffer: 0, done: None, late: false, between: false }
    }
}

#[derive(Clone, Default, Keep)]
pub struct State {
    closing: u32,
    pub devices: BTreeMap<u32, Device>,
    numbers: BTreeMap<u32, u32>,
    pub next: u32,
    pub going: BTreeMap<u64, Going>,
    pub queued: BTreeSet<u64>,
    pub files: BTreeMap<u64, u32>,
    pub shutdown: Vec<(u64, bool)>,
    pub timers: BTreeMap<u64, (u64, u64, bool)>,
    clock: u64,
}

pub(super) mod irp {
    pub const MDL: u64 = 8;
    pub const FLAGS: u64 = 0x10;
    pub const SYSTEM: u64 = 0x18;
    pub const THREADS: u64 = 0x20;
    pub const STATUS: u64 = 0x30;
    pub const INFO: u64 = 0x38;
    pub const MODE: u64 = 0x40;
    pub const PENDING: u64 = 0x41;
    pub const COUNT: u64 = 0x42;
    pub const NOW: u64 = 0x43;
    pub const CANCEL: u64 = 0x44;
    pub const CANCEL_IRQL: u64 = 0x45;
    pub const IOSB: u64 = 0x48;
    pub const EVENT: u64 = 0x50;
    pub const ROUTINE: u64 = 0x68;
    pub const USER: u64 = 0x70;
    pub const THREAD: u64 = 0x98;
    pub const STACK: u64 = 0xb8;
    pub const FILE: u64 = 0xc0;
    pub const SIZE: u64 = 0xd0;
}

/// Size of an IO_STACK_LOCATION.
const PLACE: u64 = 0x48;
pub(super) mod place {
    pub const CONTROL: u64 = 3;
    pub const ARGS: u64 = 8;
    pub const DEVICE: u64 = 0x28;
    pub const FILE: u64 = 0x30;
    pub const ROUTINE: u64 = 0x38;
    pub const CONTEXT: u64 = 0x40;
}

mod dev {
    pub const DRIVER: u64 = 8;
    pub const NEXT: u64 = 0x10;
    pub const ABOVE: u64 = 0x18;
    pub const FLAGS: u64 = 0x30;
    pub const TRAITS: u64 = 0x34;
    pub const EXTENSION: u64 = 0x40;
    pub const KIND: u64 = 0x48;
    pub const STACK: u64 = 0x4c;
    pub const SECURITY: u64 = 0x110;
    pub const MORE: u64 = 0x138;
    pub const SIZE: u64 = 0x150;
}

pub const MAJORS: [&str; 28] = [
    "CREATE",
    "CREATE_NAMED_PIPE",
    "CLOSE",
    "READ",
    "WRITE",
    "QUERY_INFORMATION",
    "SET_INFORMATION",
    "QUERY_EA",
    "SET_EA",
    "FLUSH_BUFFERS",
    "QUERY_VOLUME_INFORMATION",
    "SET_VOLUME_INFORMATION",
    "DIRECTORY_CONTROL",
    "FILE_SYSTEM_CONTROL",
    "DEVICE_CONTROL",
    "INTERNAL_DEVICE_CONTROL",
    "SHUTDOWN",
    "LOCK_CONTROL",
    "CLEANUP",
    "CREATE_MAILSLOT",
    "QUERY_SECURITY",
    "SET_SECURITY",
    "POWER",
    "SYSTEM_CONTROL",
    "DEVICE_CHANGE",
    "QUERY_QUOTA",
    "SET_QUOTA",
    "PNP",
];

const MORE_PROCESSING: u32 = 0xc000_0016;

impl Windows {
    pub fn device_name(&self, at: u64) -> String {
        match self.ke().io.devices.values().find(|d| d.at == at) {
            Some(d) if !d.name.is_empty() => d.name.to_string(),
            Some(d) => format!("(unnamed, {})", self.ke().drivers.get(d.driver as usize).map_or("", |d| &d.name)),
            None => "(deleted)".into(),
        }
    }

    pub fn device_path_at(&self, at: u64) -> String {
        self.ke().io.devices.values().find(|d| d.at == at).map_or(String::new(), |d| d.name.to_string())
    }

    pub fn device_by_path(&self, name: &str) -> Option<u64> {
        let Ok(Walk::Device(id, _)) = self.walk(0, name, true) else { return None };
        self.own_device(id)
    }

    fn own_device(&self, id: u32) -> Option<u64> {
        match self.ob(id) {
            Some(Ob::Device(Dev::Own(n))) => self.ke.as_ref()?.io.devices.get(n).map(|d| d.at),
            _ => None,
        }
    }

    pub fn top_of(&self, m: &Machine, mut at: u64) -> u64 {
        for _ in 0..64 {
            match peek_n(m, at + dev::ABOVE, 8) {
                0 => break,
                up => at = up,
            }
        }
        at
    }

    pub fn name_known_device(&mut self, at: u64, name: &str) {
        if let Some(d) = self.k().io.devices.values_mut().find(|d| d.at == at) {
            d.name = name.into()
        }
    }

    fn link_of_played(&self, name: &str) -> Option<String> {
        let id = self.by_own_name(name)?;
        let Some(Ob::Link(to)) = self.ob(id).filter(|_| id < self.ke().misc.system_objs) else { return None };
        self.device_by_path(to).filter(|d| !self.ke().played.devices.contains_key(d)).map(|_| to.to_string())
    }

    fn by_own_name(&self, name: &str) -> Option<u32> {
        let (up, last) = name.rsplit_once('\\')?;
        let Ok(Walk::Is(dir)) = self.walk(0, if up.is_empty() { "\\" } else { up }, true) else { return None };
        self.find_in(dir, last, true)
    }

    pub fn make_link(&mut self, m: &mut Machine, name: &str, to: &str) -> Result<(), Out> {
        m.sys.world.files.may_write((name.len() + to.len()) as u64)?;
        match self.walk(0, name, true)? {
            Walk::Free(dir, last) => {
                let id = self.new_obj(Ob::Link(to.into()));
                self.objs.get_mut(id).unwrap().permanent = true;
                self.enter(dir, &last, id);
                Ok(())
            }
            _ => Err(Out::St(st::OBJECT_NAME_COLLISION)),
        }
    }

    pub fn irp_for(
        &mut self,
        m: &mut Machine,
        device: u64,
        major: u8,
        minor: u8,
        args: [u64; 4],
    ) -> Option<(u64, u64)> {
        let top = self.top_of(m, device);
        let at = self.new_irp(m, peek_n(m, top + dev::STACK, 1).clamp(1, 100))?;
        let t = m.tid();
        let e = self.show_thread(m, t);
        m.cpu.poke(at + irp::THREAD, &e.to_le_bytes());
        m.cpu.poke(at + irp::STATUS, &st::NOT_SUPPORTED.to_le_bytes());
        let p = Self::next_place(m, at);
        m.cpu.poke(p, &[major, minor]);
        for (i, a) in args.iter().enumerate() {
            m.cpu.poke(p + place::ARGS + i as u64 * 8, &a.to_le_bytes());
        }
        Some((top, at))
    }

    pub fn on_complete(&mut self, m: &mut Machine, at: u64, routine: u64, context: u64) {
        let p = Self::next_place(m, at);
        m.cpu.poke(p + place::ROUTINE, &[routine.to_le_bytes(), context.to_le_bytes()].concat());
        m.cpu.poke(p + place::CONTROL, &[0xe0]);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ask_device(
        &mut self,
        m: &mut Machine,
        device: u64,
        major: u8,
        minor: u8,
        args: [u64; 4],
        then: Act,
        data: &[u64],
    ) -> Ans {
        let (top, at) = self.irp_for(m, device, major, minor, args).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        self.k().io.going.insert(at, Going::quiet(m));
        let mut d = vec![at];
        d.extend(data);
        Err(self.send_irp(m, top, at, false, then, &d))
    }

    pub fn new_irp(&mut self, m: &mut Machine, stack: u64) -> Option<u64> {
        // the number of stack locations is a CCHAR, and one more has to fit
        if stack > 126 {
            return None;
        }
        let size = irp::SIZE + stack * PLACE;
        let at = self.pool(m, size, tag(b"Irp "), false, true)?;
        self.fill_irp(m, at, size, stack);
        Some(at)
    }

    fn fill_irp(&mut self, m: &mut Machine, at: u64, size: u64, stack: u64) {
        m.cpu.poke(at, &vec![0; size as usize]);
        m.cpu.poke(at, &Bytes::new().u16(6).u16(size as u16).0);
        m.cpu.poke(at + irp::COUNT, &[stack as u8, (stack as u8).wrapping_add(1)]);
        let list = at + irp::THREADS;
        m.cpu.poke(list, &[list.to_le_bytes(), list.to_le_bytes()].concat());
        // the current location starts one behind the last, the first call moves down
        m.cpu.poke(at + irp::STACK, &(at + irp::SIZE + stack * PLACE).to_le_bytes());
    }

    pub fn new_file(&mut self, m: &mut Machine, device: u64, rest: &str, want: &Want) -> Option<u64> {
        let at = self.new_object(m, "File", 0xd8, None, Thing::File(0))?;
        let sync = want.options & 0x30 != 0;
        let (r, w, d) = (want.access & 0x8000_0021 != 0, want.access & 0x4000_0006 != 0, want.access & 0x1_0000 != 0);
        let b = Bytes::new().u16(5).u16(0xd8).u32(0).u64(device).0;
        m.cpu.poke(at, &b);
        m.cpu.poke(
            at + 0x4a,
            &[r as u8, w as u8, d as u8, want.share as u8 & 1, want.share as u8 >> 1 & 1, want.share as u8 >> 2 & 1],
        );
        // FO_HANDLE_CREATED and FO_SYNCHRONOUS_IO, and what the options ask for
        let mut marks = 0x4_0000 | if sync { 2u32 } else { 0 };
        for (option, mark) in [(0x10, 4), (8, 8), (2, 0x10), (4, 0x20), (0x800, 0x10_0000)] {
            marks |= if want.options & option != 0 { mark } else { 0 }
        }
        if rest.is_empty() && matches!(peek_n(m, device + dev::KIND, 4), 7 | 8) {
            marks |= 0x40_0000
        }
        m.cpu.poke(at + 0x50, &marks.to_le_bytes());
        for e in [0x80, 0x98] {
            m.cpu.poke(
                at + e,
                &Bytes::new().u8((e == 0x80) as u8).u8(0).u8(6).u8(0).u32(0).u64(at + e + 8).u64(at + e + 8).0,
            );
        }
        m.cpu.poke(at + 0xc0, &[(at + 0xc0).to_le_bytes(), (at + 0xc0).to_le_bytes()].concat());
        if !rest.is_empty() {
            self.put_text(m, at + 0x58, rest)
        }
        Some(at)
    }

    pub fn send_irp(&mut self, m: &mut Machine, device: u64, at: u64, between: bool, then: Act, data: &[u64]) -> Out {
        let now = peek_n(m, at + irp::NOW, 1) as u8;
        if now <= 1 {
            let _ = self.break_down(
                m,
                0x35,
                [at, 0, 0, 0],
                "a request is passed to a driver without a stack location left for it",
            );
            return Out::Set;
        }
        let place = peek_n(m, at + irp::STACK, 8).wrapping_sub(PLACE);
        m.cpu.poke(at + irp::NOW, &[now - 1]);
        m.cpu.poke(at + irp::STACK, &place.to_le_bytes());
        m.cpu.poke(place + place::DEVICE, &device.to_le_bytes());
        let driver = peek_n(m, device + dev::DRIVER, 8);
        let (major, minor) = (peek_n(m, place, 1) as usize, peek_n(m, place + 1, 1));
        let func = peek_n(m, driver + 0x70 + major.min(27) as u64 * 8, 8);
        let mut what = format!("IRP_MJ_{}", MAJORS.get(major).unwrap_or(&"?"));
        if matches!(major, 13..=15) {
            what += &format!(" {:#x}", peek_n(m, place + place::ARGS + 0x10, 4))
        } else if major >= 22 {
            what += &format!(" minor {minor:#x}")
        }
        what += &format!(" to {}", self.device_name(device));
        match between {
            true => self.cut_in(m, "IofCallDriver", &what, func, &[device, at], then, data, PASSIVE, None),
            false => self.call(m, "IofCallDriver", &what, func, &[device, at], then, data),
        }
    }

    fn next_place(m: &Machine, at: u64) -> u64 {
        peek_n(m, at + irp::STACK, 8).wrapping_sub(PLACE)
    }

    #[allow(clippy::too_many_arguments)]
    fn ask_driver(
        &mut self,
        m: &mut Machine,
        file: u32,
        fo: u64,
        [major, minor, marks]: [u8; 3],
        args: [u64; 4],
        going: Going,
        set: impl FnOnce(&mut Self, &mut Machine, u64),
        then: Act,
        data: &[u64],
    ) -> Out {
        let device = match self.k().fs.hint.take() {
            Some((d, _)) if d != 0 && major == 0 => d,
            _ => self.related(m, fo),
        };
        let stack = peek_n(m, device + dev::STACK, 1).max(1);
        let Some(at) = self.new_irp(m, stack) else { return Out::St(st::INSUFFICIENT_RESOURCES) };
        let e = {
            let t = m.tid();
            self.show_thread(m, t)
        };
        m.cpu.poke(at + irp::THREAD, &e.to_le_bytes());
        m.cpu.poke(at + irp::FILE, &fo.to_le_bytes());
        m.cpu.poke(at + irp::MODE, &[(!Self::in_kernel(m)) as u8]);
        let p = Self::next_place(m, at);
        m.cpu.poke(p, &[major, minor, marks]);
        for (i, a) in args.iter().enumerate() {
            m.cpu.poke(p + place::ARGS + i as u64 * 8, &a.to_le_bytes());
        }
        m.cpu.poke(p + place::FILE, &fo.to_le_bytes());
        set(self, m, at);
        self.hold(file);
        let between = going.between;
        self.k().io.going.insert(at, going);
        let mut d = vec![at];
        d.extend(data);
        self.send_irp(m, device, at, between, then, &d)
    }

    fn is_over(&mut self, m: &mut Machine, at: u64) -> Ans {
        let (status, info) = (peek_n(m, at + irp::STATUS, 4) as u32, peek_n(m, at + irp::INFO, 8));
        if let Some(mut g) = self.k().io.going.remove(&at) {
            let flags = peek_n(m, at + irp::FLAGS, 4) as u32;
            if g.buffer != 0 {
                if flags & 0x40 != 0 && status >> 30 != 3 && g.out.0 != 0 {
                    let n = info.min(g.out.1);
                    let n = n.min(self.piece_of(g.buffer).map_or(0, |p| p.1.size));
                    let mut b = vec![0; n as usize];
                    m.cpu.peek(g.buffer, &mut b);
                    if info > g.out.1 {
                        self.say_once(
                            m,
                            format!(
                                "a driver reports {info} returned bytes, but the program has room for only {}",
                                g.out.1
                            ),
                            Sure::Exact,
                        )
                    }
                    let (to, pid) = (g.out.0, g.pid);
                    self.inside(m, pid, |_, m| m.cpu.poke(to, &b));
                }
                self.free_pool(m, g.buffer);
                g.buffer = 0
            }
            self.free_mdls(m, at);
            g.done = Some((status, info));
            if g.late {
                self.tell_program(m, &g, status, info);
                self.free_pool(m, at);
            } else {
                self.k().io.going.insert(at, g);
            }
            m.yield_now();
            return Ok(0);
        }
        let (iosb, event) = (peek_n(m, at + irp::IOSB, 8), peek_n(m, at + irp::EVENT, 8));
        let queued = self.k().io.queued.remove(&at);
        let file = if queued { peek_n(m, at + irp::FILE, 8) } else { 0 };
        if file != 0 {
            if event == 0 {
                m.cpu.poke(file + 0x38, &status.to_le_bytes());
                m.cpu.poke(file + 0x98 + 4, &1u32.to_le_bytes());
                m.yield_now()
            }
            self.deref(m, file);
        }
        if iosb != 0 {
            m.cpu.poke(iosb, &Bytes::new().u64(status as u64).u64(info).0);
        }
        let flags = peek_n(m, at + irp::FLAGS, 4) as u32;
        if flags & 0x40 != 0 && status >> 30 != 3 {
            let (from, to) = (peek_n(m, at + irp::SYSTEM, 8), peek_n(m, at + irp::USER, 8));
            if from != 0 && to != 0 && from != to {
                let mut b = vec![0; info.min(1 << 24) as usize];
                m.cpu.peek(from, &mut b);
                m.cpu.poke(to, &b);
            }
        }
        if flags & 0x20 != 0 {
            let b = peek_n(m, at + irp::SYSTEM, 8);
            self.free_pool(m, b);
        }
        if event != 0 {
            m.cpu.poke(event + 4, &1u32.to_le_bytes());
            m.yield_now()
        }
        if iosb != 0 || event != 0 || queued {
            self.free_mdls(m, at);
            self.free_pool(m, at);
        } else {
            self.say_once(
                m,
                "a request created with IoAllocateIrp was completed without its driver reclaiming it".into(),
                Sure::Exact,
            )
        }
        Ok(0)
    }

    fn free_mdls(&mut self, m: &mut Machine, at: u64) {
        let mut l = peek_n(m, at + irp::MDL, 8);
        for _ in 0..64 {
            if l == 0 {
                break;
            }
            let next = peek_n(m, l, 8);
            if let Some((a, n)) = self.k().misc.hidden.remove(&l) {
                m.cpu.unmap(a & !4095, n)
            }
            self.free_pool(m, l);
            l = next
        }
        m.cpu.poke(at + irp::MDL, &[0; 8]);
    }

    fn tell_program(&mut self, m: &mut Machine, g: &Going, status: u32, info: u64) {
        if let Some(r) = &g.req {
            if self.procs.get(&g.pid).is_some_and(|p| p.exit.is_none()) {
                self.end_io(m, r, g.pid, g.tid, status, info, true)
            }
            self.unref(m, r.file);
            self.unref(m, r.event)
        }
    }

    pub fn show_file(&mut self, m: &mut Machine, id: u32, f: &File) -> Option<u64> {
        if let Body::Own(fo) = f.body {
            return Some(fo);
        }
        let want = Want { access: f.access, share: f.share, options: f.options, ..Default::default() };
        let rest = f.nt.splitn(4, '\\').nth(3).map_or(String::new(), |r| format!("\\{r}"));
        let device = self.volume_device(m);
        let at = self.new_file(m, device, &rest, &want)?;
        Arc::make_mut(&mut self.k().things).insert(at, Thing::File(id));
        self.k().io.files.insert(at, id);
        Some(at)
    }

    fn volume_device(&mut self, m: &mut Machine) -> u64 {
        if self.ke().misc.volume != 0 {
            return self.ke().misc.volume;
        }
        let at = self.new_veil(m, "_DEVICE_OBJECT", "of the volume", dev::SIZE as u32, ob::HEAD as u32);
        let nr = self.ke().types.names.get("Device").copied().unwrap_or(0);
        self.object_head(m, at, nr, 0x100);
        self.put(m, at, &Bytes::new().u16(3).u16(dev::SIZE as u16).u32(1).0);
        for (o, v) in [(dev::ABOVE, 0u64), (dev::FLAGS, 0x4_3050), (dev::KIND, 7), (0x38, 0)] {
            self.put(m, at + o, &v.to_le_bytes()[..if o == dev::ABOVE || o == 0x38 { 8 } else { 4 }])
        }
        self.put(m, at + dev::STACK, &[12]);
        self.k().misc.volume = at;
        Arc::make_mut(&mut self.k().things).insert(at, Thing::Other(crate::windows::root::VOLUME.into()));
        at
    }

    pub fn device_dies(&mut self, m: &mut Machine, at: u64) {
        let Some(n) = self.ke().io.devices.iter().find(|d| d.1.at == at && d.1.gone).map(|d| *d.0) else { return };
        let d = self.k().io.devices.remove(&n).unwrap();
        Arc::make_mut(&mut self.k().things).remove(&at);
        self.free_pool(m, d.base);
    }

    fn name_device(&mut self, name: &str, n: u32) -> Result<(), Out> {
        match self.walk(0, name, true)? {
            Walk::Free(dir, last) => {
                let id = self.new_obj(Ob::Device(Dev::Own(n)));
                self.objs.get_mut(id).unwrap().permanent = true;
                self.k().io.numbers.insert(n, id);
                self.enter(dir, &last, id);
                Ok(())
            }
            Walk::Device(old, rest) if rest.is_empty() && !matches!(self.ob(old), Some(Ob::Device(Dev::Own(_)))) => {
                if let Some(o) = self.objs.get_mut(old) {
                    o.kind = Ob::Device(Dev::Own(n))
                }
                self.k().io.numbers.insert(n, old);
                Ok(())
            }
            _ => Err(Out::St(st::OBJECT_NAME_COLLISION)),
        }
    }

    pub fn device_number(&mut self, n: u32) -> u32 {
        if let Some(id) = self.ke().io.numbers.get(&n).copied().filter(|id| self.ob(*id).is_some()) {
            return id;
        }
        let id = self.new_obj(Ob::Device(Dev::Own(n)));
        self.objs.get_mut(id).unwrap().permanent = true;
        self.k().io.numbers.insert(n, id);
        id
    }

    pub fn drop_name(&mut self, m: &mut Machine, name: &str) -> bool {
        let Some(id) = self.by_own_name(name) else { return false };
        if let Some(o) = self.objs.get_mut(id) {
            o.permanent = false
        }
        self.release(m, id);
        true
    }
}

pub(super) fn create_device(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let [driver, more, name, kind, traits, alone, to] = a[..7] else { unreachable!() };
    let Some(Thing::Driver(d)) = w.kobj(driver).cloned() else {
        return unknown("a device for an object that is not a driver");
    };
    let more = more as u32 as u64;
    if more > 0xffff {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let mut name = if name == 0 { String::new() } else { text(m, name)? };
    if name.is_empty() && traits & 0x80 != 0 {
        // FILE_AUTOGENERATED_DEVICE_NAME
        name = format!(r"\Device\{:08x}", 0x40 + w.ke().io.next)
    }
    let n = w.ke().io.next + 1;
    if !name.is_empty() {
        w.name_device(&name, n)?
    }
    w.k().io.next = n;
    let size = (dev::SIZE + more).next_multiple_of(16) + 0x70;
    let short = name.rsplit('\\').next().unwrap_or("").to_string();
    let at = w
        .new_object(m, "Device", size, (!name.is_empty()).then_some((0, short.as_str())), Thing::Device(0))
        .ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    Arc::make_mut(&mut w.k().things).insert(at, Thing::Device(at));
    let base = at - ob::HEAD - if name.is_empty() { 0 } else { ob::NAME };
    let ext = at + (dev::SIZE + more).next_multiple_of(16);
    let next = peek_n(m, driver + 8, 8);
    let sector: u16 = match kind as u32 {
        7 | 8 | 0x24 => 512,
        2 | 3 => 2048,
        _ => 0,
    };
    m.cpu.poke(at, &Bytes::new().u16(3).u16((dev::SIZE + more) as u16).u32(0).u64(driver).u64(next).0);
    // DO_DEVICE_INITIALIZING, DO_DEVICE_HAS_NAME, DO_EXCLUSIVE
    let flags = 0x80u32 | if name.is_empty() { 0 } else { 0x40 } | if alone as u8 != 0 { 8 } else { 0 };
    m.cpu.poke(at + dev::FLAGS, &Bytes::new().u32(flags).u32(traits as u32).0);
    m.cpu.poke(at + dev::EXTENSION, &if more > 0 { at + dev::SIZE } else { 0 }.to_le_bytes());
    m.cpu.poke(at + dev::KIND, &Bytes::new().u32(kind as u32).u8(1).0);
    let q = at + 0xa0;
    m.cpu.poke(q, &Bytes::new().u16(0x14).u16(0x28).u32(0).u64(q + 8).u64(q + 8).0);
    let e = at + 0x118;
    m.cpu.poke(e, &Bytes::new().u8(1).u8(0).u8(6).u8(0).u32(1).u64(e + 8).u64(e + 8).u16(sector).0);
    m.cpu.poke(at + dev::MORE, &ext.to_le_bytes());
    m.cpu.poke(ext, &Bytes::new().u16(13).u16(0).u32(0).u64(at).0);
    m.cpu.poke(driver + 8, &at.to_le_bytes());
    w.k()
        .io
        .devices
        .insert(n, Device { at, driver: d, name: name.as_str().into(), gone: false, sd: Arc::default(), base });
    let sd = default_sd(kind as u32);
    set_sd(w, m, at, sd)?;
    m.cpu.poke(to, &at.to_le_bytes());
    Ok(0)
}

pub(super) fn delete_device(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let at = a[0];
    let Some((n, d)) = w.ke().io.devices.iter().find(|d| d.1.at == at).map(|(n, d)| (*n, d.clone())) else {
        return unknown(format!("deleting an object at {at:#x} that is not a device"));
    };
    if !d.name.is_empty() {
        let name = d.name.to_string();
        w.drop_name(m, &name);
    }
    let driver = peek_n(m, at + dev::DRIVER, 8);
    let next = peek_n(m, at + dev::NEXT, 8);
    let mut p = driver + 8;
    for _ in 0..10_000 {
        let v = peek_n(m, p, 8);
        if v == 0 {
            break;
        }
        if v == at {
            m.cpu.poke(p, &next.to_le_bytes());
            break;
        }
        p = v + dev::NEXT
    }
    w.k().io.devices.get_mut(&n).unwrap().gone = true;
    w.k().io.timers.remove(&at);
    io_clock(w, m)?;
    if peek_n(m, at + 4, 4) == 0 {
        w.deref(m, at);
    }
    Ok(0)
}

fn call_driver(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (device, at) = (a[0], a[1]);
    if !matches!(w.kobj(device), Some(Thing::Device(_))) {
        return unknown(format!(
            "a request to {device:#x}, which is not a driver device of the emulated machine ({})",
            w.thing_text(device).unwrap_or_default()
        ));
    }
    Err(w.send_irp(m, device, at, false, kernel_step!(ke::same), &[]))
}

pub(super) fn complete(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let at = a[0];
    complete_over(w, m, at, a.get(1).copied(), kernel_step!(complete), &[at])
}

fn complete_over(w: &mut Windows, m: &mut Machine, at: u64, said: Option<u64>, then: Act, data: &[u64]) -> Ans {
    if said.is_some_and(|s| s as u32 == MORE_PROCESSING) {
        return Ok(0);
    }
    let count = peek_n(m, at + irp::COUNT, 1) as u32;
    let mut now = peek_n(m, at + irp::NOW, 1) as u32;
    if said.is_none() {
        if peek_n(m, at, 2) != 6 || now > count + 1 {
            return w.break_down(m, 0x44, [at, 0, 0, 0], "a request is completed twice");
        }
        if peek_n(m, at + irp::ROUTINE, 8) != 0 {
            w.say_once(m, "a request is completed while its cancel routine is still set".into(), Sure::Exact)
        }
        if peek_n(m, at + irp::STATUS, 4) as u32 == st::PENDING {
            w.say_once(m, "a request is completed with STATUS_PENDING".into(), Sure::Exact)
        }
    }
    while now <= count {
        let place = peek_n(m, at + irp::STACK, 8);
        let mut b = [0; PLACE as usize];
        m.cpu.peek(place, &mut b);
        let q = |o: u64| u64::from_le_bytes(b[o as usize..o as usize + 8].try_into().unwrap());
        let (control, routine, context) = (b[place::CONTROL as usize], q(place::ROUTINE), q(place::CONTEXT));
        now += 1;
        m.cpu.poke(at + irp::NOW, &[now as u8]);
        m.cpu.poke(at + irp::STACK, &(place + PLACE).to_le_bytes());
        let pending = control & 1;
        m.cpu.poke(at + irp::PENDING, &[pending]);
        let status = peek_n(m, at + irp::STATUS, 4) as u32;
        let wants = if status >> 31 == 0 { control & 0x40 != 0 } else { control & 0x80 != 0 }
            || peek_n(m, at + irp::CANCEL, 1) != 0 && control & 0x20 != 0;
        m.cpu.poke(place + 1, &[0, 0, 0]);
        if wants && routine != 0 {
            let device = if now > count { 0 } else { peek_n(m, place + PLACE + place::DEVICE, 8) };
            let what = format!("completion {}", w.place_name(routine));
            return Err(w.call(m, "IopfCompleteRequest", &what, routine, &[device, at, context], then, data));
        }
        if pending != 0 && now <= count {
            let c = peek_n(m, place + PLACE + place::CONTROL, 1) as u8 | 1;
            m.cpu.poke(place + PLACE + place::CONTROL, &[c]);
        }
    }
    // one more than there are, so that the kernel detects a second completion
    m.cpu.poke(at + irp::NOW, &[(count as u8).wrapping_add(2)]);
    w.is_over(m, at)?;
    Ok(0)
}

fn post(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let port = w.number_of(a[0]).filter(|id| matches!(w.ob(*id), Some(Ob::Iocp(_))));
    let Some(id) = port else { return unknown("a message for an object that is not a completion port") };
    w.complete(
        m,
        id,
        crate::windows::iocp::Done { key: a[1], context: a[2], status: a[3] as u32, info: a[4], packet: 0 },
    );
    m.yield_now();
    Ok(0)
}

pub(super) fn end_irp(w: &mut Windows, m: &mut Machine, at: u64, status: u32, info: u64) -> Ans {
    m.cpu.poke(at + irp::STATUS, &Bytes::new().u32(status).u32(0).u64(info).0);
    ended(w, m, &[at, status as u64])
}

fn ended(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    complete_over(w, m, a[0], a.get(2).copied(), kernel_step!(ended), &a[..2]).map(|_| a[1])
}

fn is_done(w: &mut Windows, _: &mut Machine, a: &[u64]) -> Ans {
    Ok(w.ke().io.going.get(&a[0]).is_none_or(|g| g.done.is_some()) as u64)
}

pub(super) fn result_of(
    w: &mut Windows,
    m: &mut Machine,
    at: u64,
    status: u32,
    then: Act,
    data: &[u64],
) -> Result<(u32, u64), Out> {
    match w.ke().io.going.get(&at).and_then(|g| g.done) {
        Some(d) => Ok(d),
        None if status != st::PENDING => {
            w.say_once(m, format!("a driver returned {status:#x} for a request without completing it"), Sure::Exact);
            Err(w.sleep_until_ready(
                m,
                None,
                kernel_step!(is_done),
                then,
                data,
                "a request that its driver has not completed".into(),
            ))
        }
        None => {
            Err(w.sleep_until_ready(m, None, kernel_step!(is_done), then, data, "a driver to handle a request".into()))
        }
    }
}

pub(super) fn forget(w: &mut Windows, m: &mut Machine, at: u64) {
    w.k().io.going.remove(&at);
    w.free_pool(m, at);
}

impl Windows {
    fn device_behind(&self, m: &Machine, id: u32) -> Option<u64> {
        self.ke.as_ref()?;
        match self.ob(id)? {
            Ob::File(f) => match f.body {
                Body::Own(fo) => Some(peek_n(m, fo + 8, 8)),
                _ => None,
            },
            Ob::Made(at) => Some(*at),
            Ob::Device(_) => self.own_device(id),
            _ => None,
        }
    }

    pub fn device_sd(&self, m: &Machine, id: u32) -> Option<crate::windows::secure::Sd> {
        let at = self.device_behind(m, id)?;
        crate::windows::secure::Sd::read(&self.ke().io.devices.values().find(|d| d.at == at)?.sd)
    }

    pub fn set_device_sd(&mut self, m: &mut Machine, id: u32, a: &A) -> Option<R> {
        let at = self.device_behind(m, id)?;
        self.ke().io.devices.values().find(|d| d.at == at)?;
        Some(set_security(self, m, &[at, a[1], a[2]]).map(|v| v as u32))
    }

    pub fn open_own(&mut self, m: &mut Machine, a: &A, at: &Attr, want: &Want) -> Option<R> {
        self.ke.as_ref()?;
        if let Some(r) = self.over_filters(m, a, at, want) {
            return Some(r);
        }
        let (device, rest) = if at.root != 0 {
            let root = self.handle(m, at.root as u64).ok()?.obj;
            let Some(Ob::File(f)) = self.ob(root) else { return None };
            let Body::Own(fo) = f.body else { return None };
            (peek_n(m, fo + 8, 8), at.name.clone().unwrap_or_default())
        } else {
            let Ok(Walk::Device(id, rest)) = self.named(m, at) else { return None };
            (self.own_device(id)?, rest)
        };
        Some(self.open_device_of(m, a, at, want, device, &rest))
    }

    fn open_device_of(&mut self, m: &mut Machine, a: &A, at: &Attr, want: &Want, device: u64, rest: &str) -> R {
        let flags = peek_n(m, device + dev::FLAGS, 4) as u32;
        if flags & 0x80 != 0 || self.is_leaving(m, device).is_some() {
            return Err(Out::St(st::NO_SUCH_DEVICE));
        }
        if flags & 8 != 0 && peek_n(m, device + 4, 4) != 0 {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        // names below a device are checked by its driver, unless FILE_DEVICE_SECURE_OPEN is set
        let name = rest.trim_start_matches('\\');
        let sd = self
            .ke()
            .io
            .devices
            .values()
            .find(|d| d.at == device)
            .and_then(|d| crate::windows::secure::Sd::read(&d.sd));
        if let Some(sd) = sd.filter(|_| name.is_empty() || peek_n(m, device + dev::TRAITS, 4) & 0x100 != 0) {
            self.judge(m, &sd, want.access, &kinds::map("File"), 0)?;
        }
        let fo = self.new_file(m, device, rest, want).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        let full = format!("{}{rest}", self.device_name(device));
        self.open_file_of(m, a, at, want, device, fo, &full, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_file_of(
        &mut self,
        m: &mut Machine,
        a: &A,
        at: &Attr,
        want: &Want,
        device: u64,
        fo: u64,
        full: &str,
        hint: Option<(u64, u64)>,
    ) -> R {
        let Some(sec) = self.pool(m, 0x100, tag(b"IoSe"), false, true) else {
            self.free_file(m, fo);
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        };
        let f = File {
            access: kinds::rights("File", want.access),
            share: want.share,
            options: want.options,
            ..File::new(full, full, Body::Own(fo))
        };
        let access = f.access;
        let id = self.new_obj(Ob::File(Box::new(f)));
        Arc::make_mut(&mut self.k().things).insert(fo, Thing::File(id));
        self.k().io.files.insert(fo, id);
        let n = (peek_n(m, device + 4, 4) as u32).wrapping_add(1);
        m.cpu.poke(device + 4, &n.to_le_bytes());
        m.cpu.poke(sec, &Bytes::new().u64(0).u64(sec + 0x20).u32(access).u32(0).0);
        m.cpu.poke(sec + 0x20, &Bytes::new().u64(0).u32(0).u32(0).u32(0).u32(0).u32(access).u32(access).0);
        if let Some(t) = {
            let p = self.procs[&m.pid()].token;
            self.show_object(m, p)
        } {
            m.cpu.poke(sec + 0x20 + 0x20, &Bytes::new().u64(0).u32(0).u32(0).u64(t).u64(m.pid() as u64).0);
        }
        let going = Going::quiet(m);
        let args = [
            sec,
            (want.how as u64) << 24 | want.options as u64,
            want.attributes as u64 | (want.share as u64) << 16,
            want.ea.1 as u64,
        ];
        let data = [id as u64, fo, sec, a[0], a[3], access as u64, at.flags as u64, self.current.0 as u64];
        self.keep_call(m);
        self.k().fs.hint = hint;
        let extra = hint.map_or(0, |h| h.1);
        let out = self.ask_driver(
            m,
            id,
            fo,
            [0; 3],
            args,
            going,
            |_, m, i| {
                // IRP_CREATE_OPERATION, IRP_SYNCHRONOUS_API, IRP_DEFER_IO_COMPLETION
                m.cpu.poke(i + irp::FLAGS, &0x884u32.to_le_bytes());
                m.cpu.poke(i + irp::USER, &extra.to_le_bytes());
            },
            kernel_step!(opened),
            &data,
        );
        if let Out::St(_) = out {
            self.drop_call(m);
            self.free_pool(m, sec);
            self.hold(id);
            self.undo_open(m, id, fo)
        }
        Err(out)
    }

    fn undo_open(&mut self, m: &mut Machine, id: u32, fo: u64) {
        self.over_closed(m, fo);
        let device = peek_n(m, fo + 8, 8);
        let n = (peek_n(m, device + 4, 4) as u32).saturating_sub(1);
        m.cpu.poke(device + 4, &n.to_le_bytes());
        self.free_file(m, fo);
        if let Some(Ob::File(f)) = self.objs.get_mut(id).map(|o| &mut o.kind) {
            f.body = Body::Dev(Dev::Null)
        }
        self.unref(m, id)
    }

    fn drop_call(&mut self, m: &Machine) {
        if let Some(c) = self.k().misc.calls.get_mut(&m.tid()) {
            c.pop();
        }
    }

    fn keep_call(&mut self, m: &Machine) {
        let c = self.current;
        let tid = m.tid();
        self.k().misc.calls.entry(tid).or_default().push(c)
    }

    fn end_call(&mut self, m: &mut Machine, status: u32) -> Ans {
        let tid = m.tid();
        let c = self.k().misc.calls.get_mut(&tid).and_then(|c| c.pop());
        match c {
            Some((nr, a)) if !Self::in_kernel(m) => {
                self.close_call(m, nr, a, Ok(status));
                Err(Out::Set)
            }
            _ => Ok(status as u64),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn file_request(
        &mut self,
        m: &mut Machine,
        id: u32,
        fo: u64,
        r: Req,
        kind: [u8; 3],
        args: [u64; 4],
        input: (u64, u64),
        out: (u64, u64),
        how: u32,
    ) -> R {
        let sync = matches!(self.ob(id), Some(Ob::File(f)) if f.waits());
        let (pid, tid) = (m.pid(), m.tid());
        let mut g = Going { req: Some(r), pid, tid, out, buffer: 0, done: None, late: false, between: false };
        let most = 1u64 << 28;
        if input.1 > most || out.1 > most {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        let (mut flags, mut sys_buf, mut mdl) = (0u32, 0, 0);
        let user = match how {
            0 => {
                let n = input.1.max(out.1);
                if n > 0 {
                    let data = m.cpu.read_vec(input.0, input.1 as usize)?;
                    if out.1 > 0 {
                        m.cpu.probe_write(out.0, out.1 as usize)?
                    }
                    sys_buf = self.pool(m, n, tag(b"IoSB"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
                    m.cpu.poke(sys_buf, &data);
                    flags = 0x10 | 0x20 | if out.1 > 0 { 0x40 } else { 0 }
                }
                out.0
            }
            1 | 2 => {
                let data = if input.1 > 0 { m.cpu.read_vec(input.0, input.1 as usize)? } else { vec![] };
                if out.1 > 0 {
                    mdl = self.locked_mdl(m, out.0, out.1, how == 2)?
                }
                if input.1 > 0 {
                    let Some(b) = self.pool(m, input.1, tag(b"IoSB"), false, true) else {
                        if mdl != 0 {
                            self.free_pool(m, mdl);
                        }
                        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
                    };
                    sys_buf = b;
                    m.cpu.poke(sys_buf, &data);
                    flags = 0x10 | 0x20
                }
                out.0
            }
            _ => {
                if matches!(kind[0], 12..=14) {
                    out.0
                } else {
                    out.0.max(input.0)
                }
            }
        };
        g.buffer = sys_buf;
        if !matches!(how, 0) {
            g.out = (0, 0)
        }
        self.hold(r.file);
        self.hold(r.event);
        self.keep_call(m);
        let data = [sync as u64, r.file as u64, r.event as u64];
        let out = self.ask_driver(
            m,
            id,
            fo,
            kind,
            args,
            g,
            |_, m, i| {
                m.cpu.poke(i + irp::FLAGS, &flags.to_le_bytes());
                m.cpu.poke(i + irp::SYSTEM, &sys_buf.to_le_bytes());
                m.cpu.poke(i + irp::MDL, &mdl.to_le_bytes());
                m.cpu.poke(i + irp::USER, &user.to_le_bytes());
                m.cpu.poke(i + irp::IOSB, &r.iosb.to_le_bytes());
            },
            kernel_step!(requested),
            &data,
        );
        if let Out::St(_) = out {
            self.drop_call(m);
            for at in [sys_buf, mdl] {
                self.free_pool(m, at);
            }
            self.unref(m, data[1] as u32);
            self.unref(m, data[2] as u32)
        }
        Err(out)
    }

    fn locked_mdl(&mut self, m: &mut Machine, at: u64, len: u64, write: bool) -> Result<u64, Out> {
        if write {
            m.cpu.probe_write(at, len as usize)?
        } else {
            m.cpu.read_u8(at).map(|_| ())?
        }
        let n = ((at & 4095) + len).div_ceil(4096);
        let b = self.pool(m, 0x30 + n * 8, tag(b"Mdl "), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        m.cpu.poke(b + 8, &((0x30 + n * 8) as u16).to_le_bytes());
        m.cpu.poke(b + 0x20, &Bytes::new().u64(at & !4095).u32(len as u32).u32((at & 4095) as u32).0);
        if let Err(e) = self.lock_mdl(m, b, write) {
            self.free_pool(m, b);
            return Err(e);
        }
        Ok(b)
    }

    pub fn own_file(&self, f: &File) -> Option<u64> {
        match f.body {
            Body::Own(fo) => Some(fo),
            _ => None,
        }
    }

    pub fn control_own(
        &mut self,
        m: &mut Machine,
        id: u32,
        fo: u64,
        r: Req,
        c: &crate::windows::control::Control,
        fs: bool,
    ) -> R {
        let args = [c.out_len, c.in_len, c.code as u64, c.input];
        self.file_request(
            m,
            id,
            fo,
            r,
            [if fs { 13 } else { 14 }, 0, 0],
            args,
            (c.input, c.in_len),
            (c.out, c.out_len),
            c.code & 3,
        )
    }

    pub fn read_own(&mut self, m: &mut Machine, id: u32, fo: u64, r: Req, buf: u64, len: u64, off: u64) -> R {
        let how = self.file_way(m, fo);
        let off = self.place_in(m, fo, off);
        self.file_request(m, id, fo, r, [3, 0, 0], [len, 0, off, 0], (0, 0), (buf, len), if how == 1 { 2 } else { how })
    }

    pub fn write_own(&mut self, m: &mut Machine, id: u32, fo: u64, r: Req, buf: u64, len: u64, off: u64) -> R {
        let how = self.file_way(m, fo);
        let off = self.place_in(m, fo, off);
        match how {
            0 => self.file_request(m, id, fo, r, [4, 0, 0], [len, 0, off, 0], (buf, len), (0, 0), 0),
            1 => self.file_request(m, id, fo, r, [4, 0, 0], [len, 0, off, 0], (0, 0), (buf, len), 1),
            _ => self.file_request(m, id, fo, r, [4, 0, 0], [len, 0, off, 0], (buf, len), (0, 0), 3),
        }
    }

    pub fn flush_own(&mut self, m: &mut Machine, id: u32, fo: u64, r: Req) -> R {
        self.file_request(m, id, fo, r, [9, 0, 0], [0; 4], (0, 0), (0, 0), 3)
    }

    fn place_in(&self, m: &Machine, fo: u64, off: u64) -> u64 {
        if off == u64::MAX - 1 {
            peek_n(m, fo + 0x68, 8)
        } else {
            off
        }
    }

    fn file_way(&self, m: &Machine, fo: u64) -> u32 {
        let d = self.related(m, fo);
        match peek_n(m, d + dev::FLAGS, 4) {
            f if f & 4 != 0 => 0,
            f if f & 0x10 != 0 => 1,
            _ => 3,
        }
    }

    pub fn close_file_own(&mut self, m: &mut Machine, h: u64) -> Option<R> {
        self.ke.as_ref()?;
        let e = self.handle(m, h).ok().filter(|e| !e.protect)?;
        // a kernel handle belongs to the system process, regardless of the caller
        let kernel = (h as u32 as i32) < 0 && Self::in_kernel(m);
        let o = self.objs.get(e.obj).filter(|o| o.handles == 1)?;
        let Ob::File(f) = &o.kind else { return None };
        let fo = self.own_file(f)?;
        let (pid, n) = if kernel { (SYSTEM, h as u32 & 0x7fff_ffff) } else { (self.holder(m), h as u32) };
        // the object stays until the driver has seen the close
        self.hold(e.obj);
        self.k().io.closing = e.obj;
        let r = self.close_in(m, pid, n);
        self.k().io.closing = 0;
        if let Err(x) = r {
            self.unref(m, e.obj);
            return Some(Err(x));
        }
        self.close_now(m, fo).map(|r| r.map(|s| s as u32))
    }

    /// The last handle went away without NtClose, for example with its process. The driver is told
    /// in a system thread.
    pub fn close_own(&mut self, m: &mut Machine, id: u32, fo: u64) {
        if self.ke.is_none() || self.ke().io.closing == id || self.ke().io.files.get(&fo) != Some(&id) {
            return;
        }
        self.hold(id);
        self.add_job(m, kernel_step!(cleanup), "", &[id as u64, fo, 18]);
    }

    pub fn file_dies(&mut self, m: &mut Machine, fo: u64) {
        let id = self.ke().io.files.get(&fo).copied().unwrap_or(0);
        if id != 0 && matches!(self.ob(id), Some(Ob::File(f)) if matches!(f.body, Body::Own(x) if x == fo)) {
            if self.k().misc.dying.insert(fo) {
                self.tell_drivers(m, news::Fact::Closes { id, fo })
            }
            return;
        }
        self.free_file(m, fo);
        if self.ke().shown.get(&id) == Some(&fo) {
            Arc::make_mut(&mut self.k().shown).remove(&id);
            self.k().misc.let_go.remove(&id);
            self.unref(m, id)
        }
    }

    fn free_file(&mut self, m: &mut Machine, fo: u64) {
        if let Some(id) = self.k().io.files.remove(&fo) {
            self.k().misc.let_go.remove(&id);
        }
        self.k().misc.dying.remove(&fo);
        Arc::make_mut(&mut self.k().things).remove(&fo);
        let name = peek_n(m, fo + 0x60, 8);
        if self.piece_of(name).is_some_and(|p| p.0 == name) {
            self.free_pool(m, name);
        }
        self.free_pool(m, fo - ob::HEAD);
    }

    pub fn close_now(&mut self, m: &mut Machine, fo: u64) -> Option<Ans> {
        let id = self.ke().io.files.get(&fo).copied()?;
        self.keep_call(m);
        Some(self.cleanup_step(m, id, fo, 18, CALL))
    }

    pub fn cleanup_step(&mut self, m: &mut Machine, id: u32, fo: u64, major: u8, inside: u64) -> Ans {
        let g = Going { between: inside == NEWS, ..Going::quiet(m) };
        let out = self.ask_driver(
            m,
            id,
            fo,
            [major, 0, 0],
            [0; 4],
            g,
            |_, m, i| _ = m.cpu.poke(i + irp::FLAGS, &0x404u32.to_le_bytes()),
            kernel_step!(cleaned),
            &[id as u64, fo, major as u64, inside],
        );
        if !matches!(out, Out::St(_)) {
            return Err(out);
        }
        m.note("the request to close a file could not be created, so its driver is not notified", Sure::Partial);
        if major == 18 && self.is_wanted(m, id, fo) {
            self.handles_left(m, id, fo);
            return self.after_end(m, inside);
        }
        closed(self, m, id, fo, inside)
    }

    fn is_wanted(&self, m: &Machine, id: u32, fo: u64) -> bool {
        self.refs(m, fo) > 1 || self.objs.get(id).is_some_and(|o| o.handles > 0)
    }

    fn handles_left(&mut self, m: &mut Machine, id: u32, fo: u64) {
        if self.objs.get(id).is_some_and(|o| o.handles > 0) {
            return self.unref(m, id);
        }
        self.k().misc.let_go.insert(id);
        self.deref(m, fo);
    }

    fn after_end(&mut self, m: &mut Machine, inside: u64) -> Ans {
        match inside {
            CALL => self.end_call(m, 0),
            JOB => self.job_done(m),
            _ => self.news_over(m),
        }
    }
}

/// Where a driver is told of the end of a file: in the closing call, in a job of the system, or
/// between two instructions of the thread that releases the last pointer.
const CALL: u64 = 0;
const JOB: u64 = 1;
pub const NEWS: u64 = 2;
fn cleanup(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    if w.ke().io.files.get(&a[1]) != Some(&(a[0] as u32)) {
        return w.job_done(m);
    }
    w.cleanup_step(m, a[0] as u32, a[1], a[2] as u8, JOB)
}

fn cleaned(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (at, id, fo, major, inside) = (a[0], a[1] as u32, a[2], a[3], a[4]);
    result_of(w, m, at, *a.last().unwrap() as u32, kernel_step!(cleaned), &a[..5])?;
    forget(w, m, at);
    w.unref(m, id);
    if major == 18 {
        if !w.is_wanted(m, id, fo) {
            return w.cleanup_step(m, id, fo, 2, inside);
        }
        w.handles_left(m, id, fo);
        return w.after_end(m, inside);
    }
    closed(w, m, id, fo, inside)
}

fn closed(w: &mut Windows, m: &mut Machine, id: u32, fo: u64, inside: u64) -> Ans {
    w.over_closed(m, fo);
    let device = peek_n(m, fo + 8, 8);
    let n = (peek_n(m, device + 4, 4) as u32).saturating_sub(1);
    m.cpu.poke(device + 4, &n.to_le_bytes());
    w.free_file(m, fo);
    w.unref(m, id);
    if n == 0 {
        w.maybe_leaves(m, device);
        if w.ke().io.devices.values().any(|d| d.at == device && d.gone) {
            w.deref(m, device);
        }
    }
    w.after_end(m, inside)
}

fn opened(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let [at, id, fo, sec, to, iosb, access, flags, _] = a[..9] else { unreachable!() };
    let (status, info) = result_of(w, m, at, *a.last().unwrap() as u32, kernel_step!(opened), &a[..9])?;
    forget(w, m, at);
    w.free_pool(m, sec);
    let id = id as u32;
    if status >> 30 == 3 {
        w.undo_open(m, id, fo);
        return w.end_call(m, status);
    }
    let h = w.new_handle(m, id, access as u32, flags as u32);
    w.unref(m, id);
    m.cpu.poke(to, &h.to_le_bytes());
    m.cpu.poke(iosb, &Bytes::new().u64(status as u64).u64(info).0);
    w.end_call(m, status)
}

fn requested(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (at, sync, file, event) = (a[0], a[1] != 0, a[2] as u32, a[3] as u32);
    let status = *a.last().unwrap() as u32;
    let done = w.ke().io.going.get(&at).and_then(|g| g.done);
    if done.is_none() && !sync {
        if let Some(g) = w.k().io.going.get_mut(&at) {
            g.late = true;
            let iosb = g.req.as_ref().map_or(0, |r| r.iosb);
            m.cpu.poke(iosb, &st::PENDING.to_le_bytes());
        }
        return w.end_call(m, st::PENDING);
    }
    let (s, info) = result_of(w, m, at, status, kernel_step!(requested), &a[..4])?;
    let Some(g) = w.k().io.going.remove(&at) else { return w.end_call(m, s) };
    let (pid, tid) = (g.pid, g.tid);
    if let Some(r) = &g.req {
        w.end_io(m, r, pid, tid, s, info, false)
    }
    w.free_pool(m, at);
    w.unref(m, file);
    w.unref(m, file);
    w.unref(m, event);
    w.end_call(m, s)
}

fn copied(w: &mut Windows, m: &mut Machine, from: u64, len: u64, room: u64) -> Option<u64> {
    let b = w.pool(m, room.max(1), tag(b"IoSB"), false, true)?;
    let mut part = vec![0; len.min(1 << 20) as usize];
    let mut done = 0;
    while done < len {
        let n = (len - done).min(part.len() as u64) as usize;
        let got = m.cpu.peek(from.wrapping_add(done), &mut part[..n]);
        m.cpu.poke(b + done, &part[..got]);
        if got < n {
            break;
        }
        done += n as u64
    }
    Some(b)
}

fn no_irp(w: &mut Windows, m: &mut Machine, at: u64) -> Ans {
    let b = peek_n(m, at + irp::SYSTEM, 8);
    if b != 0 {
        w.free_pool(m, b);
    }
    w.free_pool(m, at);
    Ok(0)
}

fn build_control(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let [code, device, input, in_len, out, out_len, internal, event, iosb] = a[..9] else { unreachable!() };
    let (code, in_len, out_len) = (code as u32, in_len as u32 as u64, out_len as u32 as u64);
    let stack = peek_n(m, device + dev::STACK, 1).max(1);
    let Some(at) = w.new_irp(m, stack) else { return Ok(0) };
    let p = Windows::next_place(m, at);
    m.cpu.poke(p, &[if internal as u8 != 0 { 15 } else { 14 }]);
    m.cpu.poke(
        p + place::ARGS,
        &Bytes::new().u64(out_len).u64(in_len).u64(code as u64).u64(if code & 3 == 3 { input } else { 0 }).0,
    );
    match code & 3 {
        0 => {
            let n = in_len.max(out_len);
            if n > 0 {
                let Some(b) = copied(w, m, input, in_len, n) else { return no_irp(w, m, at) };
                m.cpu.poke(at + irp::SYSTEM, &b.to_le_bytes());
                m.cpu.poke(at + irp::USER, &out.to_le_bytes());
                m.cpu.poke(at + irp::FLAGS, &(0x30u32 | if out_len > 0 { 0x40 } else { 0 }).to_le_bytes());
            }
        }
        1 | 2 => {
            if in_len > 0 {
                let Some(b) = copied(w, m, input, in_len, in_len) else { return no_irp(w, m, at) };
                m.cpu.poke(at + irp::SYSTEM, &b.to_le_bytes());
                m.cpu.poke(at + irp::FLAGS, &0x30u32.to_le_bytes());
            }
            if out_len > 0 {
                let Ok(l) = w.locked_mdl(m, out, out_len, false) else { return no_irp(w, m, at) };
                m.cpu.poke(at + irp::MDL, &l.to_le_bytes());
            }
        }
        _ => _ = m.cpu.poke(at + irp::USER, &out.to_le_bytes()),
    }
    finish_build(w, m, at, event, iosb);
    Ok(at)
}

fn finish_build(w: &mut Windows, m: &mut Machine, at: u64, event: u64, iosb: u64) {
    m.cpu.poke(at + irp::IOSB, &iosb.to_le_bytes());
    m.cpu.poke(at + irp::EVENT, &event.to_le_bytes());
    let e = w.side(m).ethread;
    m.cpu.poke(at + irp::THREAD, &e.to_le_bytes());
}

fn build_plain(w: &mut Windows, m: &mut Machine, a: &[u64], event: u64, iosb: u64) -> Ans {
    let (major, device, buf, len) = (a[0] as u8, a[1], a[2], a[3] as u32 as u64);
    let stack = peek_n(m, device + dev::STACK, 1).max(1);
    let Some(at) = w.new_irp(m, stack) else { return Ok(0) };
    let p = Windows::next_place(m, at);
    m.cpu.poke(p, &[major]);
    let off = if a[4] == 0 { 0 } else { peek_n(m, a[4], 8) };
    m.cpu.poke(p + place::ARGS, &Bytes::new().u64(len).u64(0).u64(off).u64(0).0);
    if matches!(major, 3 | 4) {
        let flags = peek_n(m, device + dev::FLAGS, 4);
        if flags & 4 != 0 {
            let Some(b) = copied(w, m, buf, if major == 4 { len } else { 0 }, len) else { return no_irp(w, m, at) };
            m.cpu.poke(at + irp::SYSTEM, &b.to_le_bytes());
            m.cpu.poke(at + irp::USER, &buf.to_le_bytes());
            m.cpu.poke(at + irp::FLAGS, &(0x30u32 | if major == 3 { 0x40 } else { 0 }).to_le_bytes());
        } else if flags & 0x10 != 0 && len > 0 {
            let Ok(l) = w.locked_mdl(m, buf, len, false) else { return no_irp(w, m, at) };
            m.cpu.poke(at + irp::MDL, &l.to_le_bytes());
        } else {
            m.cpu.poke(at + irp::USER, &buf.to_le_bytes());
        }
    }
    finish_build(w, m, at, event, iosb);
    Ok(at)
}

fn attach(w: &mut Windows, m: &mut Machine, from: u64, to: u64) -> u64 {
    let below = w.top_of(m, to);
    m.cpu.poke(below + dev::ABOVE, &from.to_le_bytes());
    let n = peek_n(m, below + dev::STACK, 1) as u8;
    m.cpu.poke(from + dev::STACK, &[n.wrapping_add(1)]);
    let more = peek_n(m, from + dev::MORE, 8);
    m.cpu.poke(more + 0x30, &below.to_le_bytes());
    for o in [0x98, 0x130] {
        let v = peek_n(m, below + o, 2) as u16;
        m.cpu.poke(from + o, &v.to_le_bytes());
    }
    below
}

fn device_pointer(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let name = text(m, a[0])?;
    let Some(at) = w.device_by_path(&name) else {
        if let Some(r) = w.real_first(m, &name, kernel_step!(device_pointer), &a[..4]) {
            return r;
        }
        let Walk::Device(..) = w.walk(0, &name, true)? else { return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)) };
        let at = w.played_device(m, &name)?;
        return point_to(w, m, &name, at, a).map(|_| 0);
    };
    let (fo, id) = point_to(w, m, &name, at, a)?;
    let g = Going::quiet(m);
    let out = w.ask_driver(
        m,
        id,
        fo,
        [0; 3],
        [0, 1 << 24 | 0x40, 0, 0],
        g,
        |_, m, i| _ = m.cpu.poke(i + irp::FLAGS, &0x884u32.to_le_bytes()),
        kernel_step!(pointer_done),
        &[fo, a[2], a[3], id as u64],
    );
    if let Out::St(_) = out {
        no_pointer(w, m, fo, id, &a[2..4])
    }
    Err(out)
}

fn no_pointer(w: &mut Windows, m: &mut Machine, fo: u64, id: u32, to: &[u64]) {
    w.undo_open(m, id, fo);
    for to in to {
        m.cpu.poke(*to, &[0; 8]);
    }
}

fn point_to(w: &mut Windows, m: &mut Machine, name: &str, at: u64, a: &[u64]) -> Result<(u64, u32), Out> {
    let want = Want { access: a[1] as u32, options: 0x40, how: 1, ..Default::default() };
    let fo = w.new_file(m, at, "", &want).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    let f = File { access: want.access, options: want.options, ..File::new(name, name, Body::Own(fo)) };
    let id = w.new_obj(Ob::File(Box::new(f)));
    w.hold(id);
    w.k().misc.let_go.insert(id);
    Arc::make_mut(&mut w.k().things).insert(fo, Thing::File(id));
    w.k().io.files.insert(fo, id);
    let n = (peek_n(m, at + 4, 4) as u32).wrapping_add(1);
    m.cpu.poke(at + 4, &n.to_le_bytes());
    let top = w.top_of(m, at);
    m.cpu.poke(a[2], &fo.to_le_bytes());
    m.cpu.poke(a[3], &top.to_le_bytes());
    Ok((fo, id))
}

fn pointer_done(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (status, _) = result_of(w, m, a[0], *a.last().unwrap() as u32, kernel_step!(pointer_done), &a[..5])?;
    forget(w, m, a[0]);
    w.unref(m, a[4] as u32);
    if status >> 30 == 3 {
        no_pointer(w, m, a[1], a[4] as u32, &a[2..4]);
        return Err(Out::St(status));
    }
    let device = {
        let d = peek_n(m, a[1] + 8, 8);
        w.top_of(m, d)
    };
    m.cpu.poke(a[2], &a[1].to_le_bytes());
    m.cpu.poke(a[3], &device.to_le_bytes());
    Ok(0)
}

fn link(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (name, to) = (text(m, a[0])?, text(m, a[1])?);
    match w.make_link(m, &name, &to) {
        Err(Out::St(st::OBJECT_NAME_COLLISION)) => {
            let old = w.link_of_played(&name).ok_or(Out::St(st::OBJECT_NAME_COLLISION))?;
            w.drop_name(m, &name);
            m.note(format!("the driver replaces the system link {name}"), Sure::Partial);
            w.make_link(m, &name, &to).or_else(|e| w.make_link(m, &name, &old).and(Err(e)))?
        }
        r => r?,
    }
    Ok(0)
}

/// Device timers share one KTIMER that fires once a second. Its DPC calls every device whose timer
/// runs.
fn io_clock(w: &mut Windows, m: &mut Machine) -> Ans {
    let (clock, wanted) = (w.ke().io.clock, w.ke().io.timers.values().any(|t| t.2));
    if clock != 0 {
        let runs = w.ke().ke.timers.contains_key(&clock);
        if runs && !wanted {
            w.disarm(m, clock);
        } else if !runs && wanted {
            w.arm(m, clock, -10_000_000, 1_000_000_000, clock + 0x40);
        }
        return Ok(0);
    }
    if !wanted {
        return Ok(0);
    }
    let at = w.pool(m, 0x90, tag(b"IoTi"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    let (timer, dpc) = (at, at + 0x40);
    m.cpu.poke(timer, &Bytes::new().u8(8).u8(0).u8(16).u8(0).u32(0).u64(timer + 8).u64(timer + 8).0);
    let f = w.symbol("IopTimerDispatch").unwrap_or(0);
    m.cpu.poke(dpc, &Bytes::new().u8(0x13).u8(1).u16(0).u32(0).u64(0).u64(0).u64(f).0);
    w.k().io.clock = at;
    w.arm(m, timer, -10_000_000, 1_000_000_000, dpc);
    Ok(0)
}

fn io_ticks(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let i = a[0];
    let next = w.ke().io.timers.iter().filter(|t| t.1 .2).nth(i as usize).map(|(d, t)| (*d, t.0, t.1));
    let Some((device, f, context)) = next else { return Ok(0) };
    let what = format!("device timer {}", w.place_name(f));
    Err(w.call(m, "IopTimerDispatch", &what, f, &[device, context], kernel_step!(io_ticks), &[i + 1]))
}

fn not_told(w: &mut Windows, m: &mut Machine, text: &str) -> Ans {
    w.say_once(m, text.into(), Sure::Partial);
    Ok(0)
}

pub const ROWS: Rows = &[
    ("IoCreateDevice", create_device),
    ("IoCreateDeviceSecure", |w, m, a| create_device(w, m, &[a[0], a[1], a[2], a[3], a[4], a[5], a[8]])),
    ("WdmlibIoCreateDeviceSecure", |w, m, a| create_device(w, m, &[a[0], a[1], a[2], a[3], a[4], a[5], a[8]])),
    ("IoDeleteDevice", delete_device),
    ("IoCreateSymbolicLink", link),
    ("IoCreateUnprotectedSymbolicLink", link),
    ("IoDeleteSymbolicLink", |w, m, a| {
        let name = text(m, a[0])?;
        if w.drop_name(m, &name) {
            Ok(0)
        } else {
            Err(Out::St(st::OBJECT_NAME_NOT_FOUND))
        }
    }),
    ("IofCallDriver", call_driver),
    ("PoCallDriver", call_driver),
    ("IofCompleteRequest", |w, m, a| complete(w, m, &a[..1])),
    ("IoAllocateIrp", |w, m, a| Ok(w.new_irp(m, a[0] as u8 as u64).unwrap_or(0))),
    ("IoAllocateIrpEx", |w, m, a| Ok(w.new_irp(m, a[1] as u8 as u64).unwrap_or(0))),
    ("IopAllocateIrpExReturn", |w, m, a| Ok(w.new_irp(m, a[1] as u8 as u64).unwrap_or(0))),
    ("IoSetIoCompletionEx", post),
    ("IoSetIoCompletion", post),
    ("IopQueueThreadIrp", |w, _, a| {
        if w.ke().io.queued.len() < 100_000 {
            w.k().io.queued.insert(a[0]);
        }
        Ok(0)
    }),
    ("IoInitializeIrp", |w, m, a| {
        w.fill_irp(m, a[0], a[1] as u16 as u64, a[2] as u8 as u64);
        Ok(0)
    }),
    ("IoInitializeIrpEx", |w, m, a| {
        w.fill_irp(m, a[0], a[2] as u16 as u64, a[3] as u8 as u64);
        Ok(0)
    }),
    ("IoReuseIrp", |w, m, a| {
        let (size, n) = (peek_n(m, a[0] + 2, 2), peek_n(m, a[0] + irp::COUNT, 1));
        w.fill_irp(m, a[0], size, n);
        m.cpu.poke(a[0] + irp::STATUS, &(a[1] as u32).to_le_bytes());
        Ok(0)
    }),
    ("IoFreeIrp", |w, m, a| {
        w.free_pool(m, a[0]);
        Ok(0)
    }),
    ("IoBuildDeviceIoControlRequest", build_control),
    ("IoBuildSynchronousFsdRequest", |w, m, a| build_plain(w, m, a, a[5], a[6])),
    ("IoBuildAsynchronousFsdRequest", |w, m, a| build_plain(w, m, a, 0, a[5])),
    ("IoAttachDeviceToDeviceStack", |w, m, a| Ok(attach(w, m, a[0], a[1]))),
    ("IoAttachDeviceToDeviceStackSafe", |w, m, a| {
        let below = attach(w, m, a[0], a[1]);
        m.cpu.poke(a[2], &below.to_le_bytes());
        Ok(0)
    }),
    ("IoAttachDevice", |w, m, a| {
        let name = text(m, a[1])?;
        let Some(to) = w.device_by_path(&name) else {
            return unknown(format!("{name} belongs to Windows itself and has no emulated driver"));
        };
        let below = attach(w, m, a[0], to);
        m.cpu.poke(a[2], &below.to_le_bytes());
        Ok(0)
    }),
    ("IoDetachDevice", |_, m, a| {
        let up = peek_n(m, a[0] + dev::ABOVE, 8);
        m.cpu.poke(a[0] + dev::ABOVE, &[0; 8]);
        if up != 0 {
            let more = peek_n(m, up + dev::MORE, 8);
            m.cpu.poke(more + 0x30, &[0; 8]);
        }
        Ok(0)
    }),
    ("IoGetAttachedDevice", |w, m, a| Ok(w.top_of(m, a[0]))),
    ("IoGetAttachedDeviceReference", |w, m, a| {
        let at = w.top_of(m, a[0]);
        w.add_ref(m, at, 1);
        Ok(at)
    }),
    ("IoGetLowerDeviceObject", |w, m, a| {
        let more = peek_n(m, a[0] + dev::MORE, 8);
        let at = peek_n(m, more + 0x30, 8);
        if at != 0 {
            w.add_ref(m, at, 1);
        }
        Ok(at)
    }),
    ("IoGetDeviceAttachmentBaseRef", |w, m, a| {
        let mut at = a[0];
        for _ in 0..64 {
            let more = peek_n(m, at + dev::MORE, 8);
            match peek_n(m, more + 0x30, 8) {
                0 => break,
                b => at = b,
            }
        }
        w.add_ref(m, at, 1);
        Ok(at)
    }),
    ("IoGetRelatedDeviceObject", |w, m, a| Ok(w.related(m, a[0]))),
    ("IoGetDeviceObjectPointer", device_pointer),
    ("IoRegisterShutdownNotification", |w, _, a| {
        w.k().io.shutdown.push((a[0], false));
        Ok(0)
    }),
    ("IoRegisterLastChanceShutdownNotification", |w, _, a| {
        w.k().io.shutdown.push((a[0], true));
        Ok(0)
    }),
    ("IoUnregisterShutdownNotification", |w, _, a| {
        w.k().io.shutdown.retain(|s| s.0 != a[0]);
        Ok(0)
    }),
    ("IoAllocateWorkItem", |w, m, a| {
        let at = w.pool(m, 0x50, tag(b"IoWI"), false, true).unwrap_or(0);
        m.cpu.poke(at + 0x28, &a[0].to_le_bytes());
        Ok(at)
    }),
    ("IoInitializeWorkItem", |_, m, a| {
        m.cpu.poke(a[1], &[0; 0x50]);
        m.cpu.poke(a[1] + 0x28, &a[0].to_le_bytes());
        Ok(0)
    }),
    ("IoUninitializeWorkItem", |_, _, _| Ok(0)),
    ("IoSizeofWorkItem", |_, _, _| Ok(0x50)),
    ("IoFreeWorkItem", |w, m, a| {
        w.free_pool(m, a[0]);
        Ok(0)
    }),
    ("IoQueueWorkItem", |w, m, a| queue_item(w, m, a, 1)),
    ("IoQueueWorkItemEx", |w, m, a| queue_item(w, m, a, 2)),
    ("IoTryQueueWorkItem", |w, m, a| queue_item(w, m, a, 1).map(|_| 1)),
    ("IoCancelIrp", |w, m, a| {
        let at = a[0];
        m.cpu.poke(at + irp::CANCEL, &[1]);
        let f = peek_n(m, at + irp::ROUTINE, 8);
        if f == 0 {
            return Ok(0);
        }
        m.cpu.poke(at + irp::ROUTINE, &[0; 8]);
        let irql = Windows::irql(m);
        m.cpu.poke(at + irp::CANCEL_IRQL, &[irql as u8]);
        let place = peek_n(m, at + irp::STACK, 8);
        let device = peek_n(m, place + place::DEVICE, 8);
        // the cancel routine releases the cancel lock itself
        w.k().misc.cancel_lock = true;
        let what = format!("cancel routine {}", w.place_name(f));
        Err(w.cut_in(m, "IoCancelIrp", &what, f, &[device, at], kernel_step!(canceled), &[], DISPATCH, None))
    }),
    ("IoAcquireCancelSpinLock", |w, m, a| {
        let old = Windows::irql(m);
        m.cpu.poke(a[0], &[old as u8]);
        m.cpu.regs.sys[sys::CR8] = DISPATCH;
        w.k().misc.cancel_lock = true;
        Ok(0)
    }),
    ("IoReleaseCancelSpinLock", |w, m, a| {
        w.k().misc.cancel_lock = false;
        m.cpu.regs.sys[sys::CR8] = a[0] & 15;
        m.yield_now();
        Ok(0)
    }),
    ("IoIs32bitProcess", |w, m, _| Ok((w.procs.get(&m.pid()).is_some_and(|p| p.bits == 32)) as u64)),
    ("IoWMIRegistrationControl", |w, m, a| {
        if a[1] as u32 & 0xffff == 1 {
            w.k().misc.wmi.push(a[0])
        }
        let _ = m;
        Ok(0)
    }),
    ("IoWMIWriteEvent", |_, _, _| Err(Out::St(st::UNSUCCESSFUL))),
    ("IoAllocateErrorLogEntry", |w, m, a| {
        let n = a[1] as u8 as u64;
        if !(0x30..=0xf0).contains(&n) {
            return Ok(0);
        }
        Ok(w.pool(m, n + 0x20, tag(b"IoEr"), false, true).map_or(0, |p| p + 0x20))
    }),
    ("IoWriteErrorLogEntry", |w, m, a| {
        let code = peek_n(m, a[0] + 0xc, 4);
        m.note(format!("a driver writes error {code:#x} to the event log"), Sure::Exact);
        w.free_pool(m, a[0].wrapping_sub(0x20));
        Ok(0)
    }),
    ("IoFreeErrorLogEntry", |w, m, a| {
        w.free_pool(m, a[0].wrapping_sub(0x20));
        Ok(0)
    }),
    ("IoInitializeTimer", |w, _, a| {
        w.k().io.timers.insert(a[0], (a[1], a[2], false));
        Ok(0)
    }),
    ("IoStartTimer", |w, m, a| {
        if let Some(t) = w.k().io.timers.get_mut(&a[0]) {
            t.2 = true
        }
        io_clock(w, m)
    }),
    ("IopTimerDispatch", |w, m, _| io_ticks(w, m, &[0])),
    ("IoStopTimer", |w, m, a| {
        if let Some(t) = w.k().io.timers.get_mut(&a[0]) {
            t.2 = false
        }
        io_clock(w, m)
    }),
    ("IoVerifyVolume", |_, _, _| unknown("volume verification is not supported")),
    ("IoCheckShareAccess", |_, _, _| Err(Out::Real)),
    ("IoSetTopLevelIrp", |w, m, a| {
        let e = w.side(m).ethread;
        w.set(m, e, "_ETHREAD", "TopLevelIrp", a[0]);
        Ok(0)
    }),
    ("IoGetTopLevelIrp", |w, m, _| {
        let e = w.side(m).ethread;
        Ok(w.kget(m, e, "_ETHREAD", "TopLevelIrp").unwrap_or(0))
    }),
    ("IoIsSystemThread", |w, _, a| w.tid_at(a[0]).map(|t| w.tasks.get(&t).is_some_and(|t| t.pid == SYSTEM) as u64)),
    ("IoIsWdmVersionAvailable", |_, _, a| Ok(((a[0] as u8, a[1] as u8) <= (6, 0x40)) as u64)),
    ("IoGetConfigurationInformation", |w, m, _| {
        let at = match w.ke().misc.config {
            0 => {
                let at = w.pool(m, 0x40, tag(b"IoCf"), false, true).unwrap_or(0);
                m.cpu.poke(at, &Bytes::new().u32(1).to(0x20).u32(0x28).0);
                w.k().misc.config = at;
                at
            }
            at => at,
        };
        Ok(at)
    }),
    ("IoInvalidateDeviceState", |w, m, _| {
        not_told(w, m, "a driver reports a changed device state, which is not queried here")
    }),
    ("IoInvalidateDeviceRelations", |w, m, _| {
        not_told(w, m, "a driver reports changed child devices, which are not queried here")
    }),
    ("IoRequestDeviceEject", |w, m, _| {
        not_told(w, m, "a driver requests the ejection of a device, which is not carried out here")
    }),
    ("IoSynchronousInvalidateDeviceRelations", |w, m, _| {
        not_told(w, m, "a driver reports changed child devices, which are not queried here")
    }),
    ("IoReportTargetDeviceChange", |w, m, _| {
        not_told(w, m, "a driver reports a device change, which is not passed on here")
    }),
    ("IoReportTargetDeviceChangeAsynchronous", |w, m, _| {
        not_told(w, m, "a driver reports a device change, which is not passed on here")
    }),
    ("IoUnregisterFileSystem", |_, _, _| Ok(0)),
    ("IoRegisterBootDriverCallback", |w, m, a| w.keep_callback(m, "boot driver", a[0], a[1])),
    ("IoUnregisterBootDriverCallback", |w, _, a| {
        w.drop_callback("boot driver", a[0]);
        Ok(0)
    }),
    ("IoRegisterPlugPlayNotification", |w, m, a| {
        let h = w.keep_callback(m, "plug and play", a[4], a[5])?;
        if a[0] as u32 == 2 {
            w.wants_class(m, a[2], a[1] & 1 != 0)
        }
        m.cpu.poke(a[6], &h.to_le_bytes());
        Ok(0)
    }),
    ("IoUnregisterPlugPlayNotification", |w, _, a| {
        w.drop_callback("plug and play", a[0]);
        Ok(0)
    }),
    ("IoUnregisterPlugPlayNotificationEx", |w, _, a| {
        w.drop_callback("plug and play", a[0]);
        Ok(0)
    }),
    ("IoRegisterContainerNotification", |w, m, a| {
        let h = w.keep_callback(m, "session", a[1], 0)?;
        m.cpu.poke(a[4], &h.to_le_bytes());
        Ok(0)
    }),
    ("IoUnregisterContainerNotification", |w, _, a| {
        w.drop_callback("session", a[0]);
        Ok(0)
    }),
    ("IoGetContainerInformation", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
    ("IoStartPacket", |_, _, _| unknown("the older request queue interface (StartIo) is not supported")),
    ("IoStartNextPacket", |_, _, _| unknown("the older request queue interface (StartIo) is not supported")),
    ("IoGetActivityIdIrp", |_, _, _| Err(Out::St(st::NOT_FOUND))),
    ("IoSetActivityIdIrp", |_, _, _| Ok(0)),
    ("IoPropagateActivityIdToThread", |_, _, _| Err(Out::St(st::NOT_FOUND))),
    ("IoClearActivityIdThread", |_, _, _| Ok(0)),
    ("IoGetActivityIdThread", |_, _, _| Ok(0)),
    ("IoSetActivityIdThread", |_, _, _| Ok(0)),
    ("IoGetDiskDeviceObject", |w, m, a| {
        if w.ke().fs.volume == 0 || a[0] != w.ke().fs.volume {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let disk = w.ke().fs.disk;
        w.add_ref(m, disk, 1);
        m.cpu.poke(a[1], &disk.to_le_bytes());
        Ok(0)
    }),
    ("IoQueryFileDosDeviceName", |w, m, a| {
        let name = w.object_path(m, a[0]);
        let dos = w.dos_path(&name);
        let t = to_wide(&dos);
        let at =
            w.pool(m, 16 + t.len() as u64 + 2, tag(b"IoNm"), true, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        m.cpu.poke(
            at,
            &Bytes::new().u16(t.len() as u16).u16((t.len() as u16).saturating_add(2)).u32(0).u64(at + 16).raw(&t).0,
        );
        m.cpu.poke(a[1], &at.to_le_bytes());
        Ok(0)
    }),
    ("IoVolumeDeviceToDosName", |w, m, a| {
        let to = a[1];
        w.put_text(m, to, "C:");
        Ok(0)
    }),
    ("IoVolumeDeviceToGuidPath", |w, m, a| {
        let t = format!(r"\??\{}", crate::windows::root::VOLUME_ID);
        w.put_text(m, a[1], &t);
        Ok(0)
    }),
    ("IoAcquireVpbSpinLock", |_, m, a| {
        let old = Windows::irql(m);
        m.cpu.poke(a[0], &[old as u8]);
        m.cpu.regs.sys[sys::CR8] = DISPATCH;
        Ok(0)
    }),
    ("IoReleaseVpbSpinLock", |_, m, a| {
        m.cpu.regs.sys[sys::CR8] = a[0] & 15;
        m.yield_now();
        Ok(0)
    }),
    ("IoCancelFileOpen", |_, _, _| Ok(0)),
    ("IoEnumerateDeviceObjectList", |w, m, a| {
        let all: Vec<u64> = w
            .ke()
            .io
            .devices
            .values()
            .filter(|d| !d.gone && peek_n(m, d.at + dev::DRIVER, 8) == a[0])
            .map(|d| d.at)
            .collect();
        m.cpu.poke(a[3], &(all.len() as u32).to_le_bytes());
        if (a[2] as u32 as usize) < all.len() * 8 {
            return Err(Out::St(st::BUFFER_TOO_SMALL));
        }
        for (i, at) in all.iter().enumerate() {
            w.add_ref(m, *at, 1);
            m.cpu.poke(a[1] + i as u64 * 8, &at.to_le_bytes());
        }
        Ok(0)
    }),
];

fn canceled(w: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    w.k().misc.cancel_lock = false;
    Ok(1)
}

fn queue_item(w: &mut Windows, m: &mut Machine, a: &[u64], kind: u64) -> Ans {
    let device = peek_n(m, a[0] + 0x28, 8);
    if matches!(w.kobj(device), Some(Thing::Device(_))) {
        w.add_ref(m, device, 1);
    }
    w.add_work(m, [a[1], a[3], a[0], kind]).map(|_| 0)
}
