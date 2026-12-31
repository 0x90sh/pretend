//! WinEvent hooks (`SetWinEventHook`) for windows of this and other processes.

use super::callback::{act, Act, Data, Mail, Step};
use super::msg::How;
use super::*;
use pretend_keep::Keep;

pub const FOREGROUND: u32 = 3;
pub const MENU_START: u32 = 4;
pub const MENU_END: u32 = 5;
pub const POPUP_START: u32 = 6;
pub const POPUP_END: u32 = 7;
pub const CAPTURE_START: u32 = 8;
pub const CAPTURE_END: u32 = 9;
pub const SMALL_START: u32 = 0x16;
pub const SMALL_END: u32 = 0x17;
pub const CREATED: u32 = 0x8000;
pub const DESTROYED: u32 = 0x8001;
pub const SHOWN: u32 = 0x8002;
pub const HIDDEN: u32 = 0x8003;
pub const ORDER: u32 = 0x8004;
pub const FOCUS: u32 = 0x8005;
pub const STATE: u32 = 0x800a;
pub const PLACE: u32 = 0x800b;
pub const NAME: u32 = 0x800c;
pub const CLOAKED: u32 = 0x8017;
pub const UNCLOAKED: u32 = 0x8018;

pub const WINDOW: i32 = 0;
pub const CLIENT: i32 = -4;
pub const CARET: i32 = -8;

const NOT_THREAD: u32 = 1;
const NOT_PROCESS: u32 = 2;
const INSIDE: u32 = 4;
const WANTED: u64 = user::INFO as u64 + 0x764;

#[derive(Clone, Debug, Keep)]
pub struct Watch {
    handle: u32,
    first: u32,
    last: u32,
    proc: u64,
    pid: u32,
    tid: u32,
    flags: u32,
    owner: u32,
    owner_pid: u32,
    module: u64,
    library: Option<Arc<str>>,
    loaded: BTreeMap<u32, u64>,
}

pub type Told = [u64; 5];

impl Windows {
    pub fn tell_event(&mut self, m: &mut Machine, event: u32, hwnd: u32, object: i32, kid: i32) {
        if self.win.watches.is_empty() {
            return;
        }
        let (tid, pid) = match self.win.windows.get(&hwnd) {
            Some(x) if x.tid != 0 => (x.tid, x.pid),
            _ => (m.tid(), m.pid()),
        };
        let time = self.ticks(m) as u64;
        let fits = |x: &&Watch| {
            (x.first..=x.last).contains(&event)
                && (x.pid == 0 || x.pid == pid)
                && (x.tid == 0 || x.tid == tid)
                && !(x.flags & NOT_THREAD != 0 && x.owner == tid)
                && !(x.flags & NOT_PROCESS != 0 && x.owner_pid == pid)
        };
        let all: Vec<Watch> = self.win.watches.iter().filter(fits).cloned().collect();
        for x in all {
            let told = [x.handle as u64, event as u64, hwnd as u64, place::pair(object, kid), time << 32 | tid as u64];
            let inside = x.flags & INSIDE != 0
                && (x.owner_pid == m.pid() || x.library.is_some() && x.loaded.get(&m.pid()) != Some(&0));
            if inside && self.task(m).gui {
                self.task(m).told.push(told)
            } else {
                self.tell_away(m, x.owner, told)
            }
        }
    }

    fn tell_away(&mut self, m: &mut Machine, owner: u32, [handle, event, hwnd, part, when]: Told) {
        let mail = Mail { to: hwnd as u32, msg: event as u32, wparam: part, data: Data::Num(when) };
        self.send_away(m, owner, mail, How::Event(handle as u32));
    }

    pub fn told_steps(&mut self, m: &Machine) -> Vec<Step> {
        let all = std::mem::take(&mut self.task(m).told);
        let run: Act = window_step!(
            |w, m, [handle, event, hwnd, part, when, ..]| w.run_inside(m, [handle, event, hwnd, part, when])
        );
        callback::keeping(all.iter().map(|t| act(run, t)).collect())
    }

    pub fn after_events(&mut self, m: &mut Machine, r: R) -> R {
        let v = match r {
            Err(Out::Raw(v)) => v,
            r => return r,
        };
        if self.tasks.get(&m.tid()).is_none_or(|t| t.told.is_empty()) {
            return Err(Out::Raw(v));
        }
        let mut steps = self.told_steps(m);
        steps.push(msg::ends_with(v));
        self.run_steps(m, steps)
    }

    fn run_inside(&mut self, m: &mut Machine, told: Told) -> Result<(), Out> {
        let [handle, event, hwnd, part, when] = told;
        let pid = m.pid();
        let Some(x) = self.win.watches.iter().find(|x| x.handle as u64 == handle).cloned() else { return Ok(()) };
        let proc = match x.loaded.get(&pid) {
            _ if x.owner_pid == pid => x.proc,
            Some(0) => {
                self.tell_away(m, x.owner, told);
                return Ok(());
            }
            Some(base) => x.proc.wrapping_sub(x.module).wrapping_add(*base),
            None => {
                let keep: Act = window_step!(|w, m, a| {
                    let (base, pid) = (w.value(m), m.pid());
                    if let Some(x) = w.win().watches.iter_mut().find(|x| x.handle as u64 == a[0]) {
                        x.loaded.insert(pid, base);
                    }
                    w.run_inside(m, [a[0], a[1], a[2], a[3], a[4]])
                });
                self.next(m, vec![act(keep, &told)]);
                return self.load_library(m, &x.library.clone().unwrap_or_default(), "");
            }
        };
        let b = Bytes::new().u64(proc).u64(handle).u64(event).u64(hwnd).u64(part).u64(when);
        self.enter_user(m, callback::EVENT, &b.0)
    }

    pub fn run_event(&mut self, m: &mut Machine, handle: u32, mail: &Mail) -> Result<(), Out> {
        let Some(x) = self.win.watches.iter().find(|x| x.handle == handle) else { return Ok(()) };
        let when = if let Data::Num(n) = mail.data { n } else { 0 };
        let b = Bytes::new().u64(x.proc).u64(handle as u64).u64(mail.msg as u64).u64(mail.to as u64).u64(mail.wparam);
        let b = b.u32(when as u32).u32((when >> 32) as u32);
        self.enter_user(m, callback::EVENT, &b.0)
    }

    fn show_watches(&mut self, m: &mut Machine) {
        let bits = if self.win.watches.is_empty() { 0u32 } else { u32::MAX };
        let shared = self.desktop.shared;
        m.cpu.object_write(shared, WANTED, &bits.to_le_bytes())
    }

    pub fn no_more_watches(&mut self, m: &mut Machine, tid: u32) {
        let gone: Vec<u32> = self.win.watches.iter().filter(|x| x.owner == tid).map(|x| x.handle).collect();
        if gone.is_empty() {
            return;
        }
        self.win().watches.retain(|x| x.owner != tid);
        for h in gone {
            self.drop_user_handle(m, h)
        }
        self.show_watches(m)
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserSetWinEventHook", |w, m, a| {
        let [first, last, module, name, proc, pid, tid, flags, ..] = *a;
        let (first, last, flags) = (first as u32, last as u32, flags as u32);
        if proc == 0 {
            return station::fail(w, m, 1427);
        }
        if first > last {
            return station::fail(w, m, 1426);
        }
        if flags & INSIDE != 0 {
            if module == 0 {
                return station::fail(w, m, 1428);
            }
        }
        if tid as u32 != 0 && w.tasks.get(&(tid as u32)).is_none_or(|t| t.ended) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let desk = w.desk_of(m).id;
        w.queue(m);
        let Some(handle) = w.new_user_handle(m, win::EVENTS, 0, m.pid(), desk) else { return station::fail(w, m, 8) };
        let library = hook::large_name(m, name)?.filter(|n| !n.is_empty());
        let (owner, owner_pid) = (m.tid(), m.pid());
        let x = Watch {
            handle,
            first,
            last,
            proc,
            pid: pid as u32,
            tid: tid as u32,
            flags,
            owner,
            owner_pid,
            module,
            library,
            loaded: BTreeMap::new(),
        };
        w.win().watches.push(x);
        w.show_watches(m);
        Err(Out::Raw(handle as u64))
    }),
    ("UserUnhookWinEvent", |w, m, a| {
        let h = a[0] as u32;
        let Some(i) = w.win.watches.iter().position(|x| x.handle == h) else {
            return station::fail(w, m, station::INVALID_HANDLE);
        };
        w.win().watches.remove(i);
        w.drop_user_handle(m, h);
        w.show_watches(m);
        Err(Out::Raw(1))
    }),
    ("UserNotifyWinEvent", |w, m, a| {
        let h = w.hwnd(m, a[1])?;
        w.tell_event(m, a[0] as u32, h, a[2] as i32, a[3] as i32);
        Err(Out::Raw(1))
    }),
];
