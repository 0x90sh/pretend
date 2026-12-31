//! Message, keyboard, mouse and shell hooks, as set with `SetWindowsHookEx`.

use super::callback::{act, Act, Data, Hooked, Mail, Step};
use super::msg::How;
use super::*;
use pretend_keep::Keep;

pub mod wh {
    pub const FILTER: i32 = -1;
    pub const RECORD: i32 = 0;
    pub const PLAYBACK: i32 = 1;
    pub const KEYBOARD: i32 = 2;
    pub const MESSAGE: i32 = 3;
    pub const CALL: i32 = 4;
    pub const CBT: i32 = 5;
    pub const SYSTEM_FILTER: i32 = 6;
    pub const MOUSE: i32 = 7;
    pub const DEBUG: i32 = 9;
    pub const SHELL: i32 = 10;
    pub const IDLE: i32 = 11;
    pub const RETURN: i32 = 12;
    pub const LOW_KEYBOARD: i32 = 13;
    pub const LOW_MOUSE: i32 = 14;
}

#[derive(Clone, Debug, Keep)]
pub struct Hook {
    pub handle: u32,
    pub kind: i32,
    pub tid: u32,
    pub owner: u32,
    pub pid: u32,
    pub proc: u64,
    pub ansi: bool,
    module: u64,
    library: Option<Arc<str>>,
    loaded: BTreeMap<u32, u64>,
}

impl Hook {
    fn low(&self) -> bool {
        self.kind >= wh::LOW_KEYBOARD
    }

    fn fits(&self, tid: u32, pid: u32) -> bool {
        self.tid == tid
            || self.tid == 0
                && !self.low()
                && (self.pid == pid || self.library.is_some() && self.loaded.get(&pid) != Some(&0))
    }
}

const NEXT: u64 = 0x830;
const KINDS: u64 = 0x838;
const RUNNING: u64 = 0x858;
const LOW_LIMIT: u64 = 300_000_000;

impl Windows {
    pub fn hook_of(&self, m: &Machine, kind: i32) -> Option<u32> {
        let (tid, pid) = (m.tid(), m.pid());
        self.win.hooks.iter().rev().find(|h| h.kind == kind && h.fits(tid, pid)).map(|h| h.handle)
    }

    fn older_hook(&self, m: &Machine, handle: u32) -> Option<u32> {
        let all = &self.win.hooks;
        let i = all.iter().position(|h| h.handle == handle)?;
        let (tid, pid) = (m.tid(), m.pid());
        let fits = |h: &&Hook| h.kind == all[i].kind && (h.low() || h.fits(tid, pid));
        all[..i].iter().rev().find(fits).map(|h| h.handle)
    }

    pub fn run_hook(&mut self, m: &mut Machine, handle: u32, code: u32, what: &Hooked) -> Result<(), Out> {
        self.set_value(m, 0);
        let Some(h) = self.win.hooks.iter().find(|h| h.handle == handle).cloned() else { return Ok(()) };
        if h.low() && h.owner != m.tid() {
            // low-level hooks run in the thread that installed them, with a short timeout
            let mail = Mail { to: 0, msg: 0, wparam: 0, data: Data::Hook(handle, code, Arc::new(what.clone())) };
            let number = self.send_away(m, h.owner, mail, How::Waits);
            self.next(m, vec![act(window_step!(msg::answer), &[number, m.now() + LOW_LIMIT, h.owner as u64])]);
            return Ok(());
        }
        let mut proc = h.proc;
        if h.pid != m.pid() && !h.low() {
            match h.loaded.get(&m.pid()) {
                Some(0) => return Ok(()),
                Some(base) => proc = proc.wrapping_sub(h.module).wrapping_add(*base),
                None => {
                    let path = h.library.clone().unwrap_or_default();
                    let keep: Act = window_step!(|w, m, a| {
                        let base = w.value(m);
                        let pid = m.pid();
                        if let Some(h) = w.win().hooks.iter_mut().find(|h| h.handle as u64 == a[0]) {
                            h.loaded.insert(pid, base);
                        }
                        w.set_value(m, 0);
                        Ok(())
                    });
                    self.next(m, vec![act(keep, &[handle as u64]), Step::Hook(handle, code, Arc::new(what.clone()))]);
                    return self.load_library(m, &path, "");
                }
            }
        }
        let teb = self.task(m).teb;
        let before = [m.cpu.read_u64(teb + NEXT).unwrap_or(0), m.cpu.read_u64(teb + RUNNING).unwrap_or(0)];
        self.queue(m).hooks.push(handle);
        let more = self.older_hook(m, handle).unwrap_or(0) as u64;
        m.cpu.poke(teb + NEXT, &more.to_le_bytes());
        m.cpu.poke(teb + RUNNING, &((h.kind as u16 as u32) << 16 | h.ansi as u32).to_le_bytes());
        let done: Act = window_step!(|w, m, a| {
            w.queue(m).hooks.pop();
            let teb = w.task(m).teb;
            m.cpu.poke(teb + NEXT, &a[0].to_le_bytes());
            m.cpu.poke(teb + RUNNING, &a[1].to_le_bytes());
            Ok(())
        });
        self.next(m, vec![act(done, &before)]);
        self.call_hook(m, h.kind, code, proc, h.ansi, what)
    }

    pub fn hook_step(&self, m: &Machine, kind: i32, code: u32, what: Hooked) -> Option<Step> {
        Some(Step::Hook(self.hook_of(m, kind)?, code, Arc::new(what)))
    }

    pub fn show_hooks(&mut self, m: &mut Machine, tid: u32) {
        let Some((teb, pid)) = self.tasks.get(&tid).filter(|t| t.gui && !t.ended).map(|t| (t.teb, t.pid)) else {
            return;
        };
        let bits = self.win.hooks.iter().filter(|h| h.fits(tid, pid)).fold(0u32, |b, h| b | 1u32 << (h.kind + 1));
        self.inside(m, pid, |_, m| {
            m.cpu.poke(teb + KINDS, &bits.to_le_bytes());
        });
        self.show_queue(m, tid)
    }

    fn hooks_changed(&mut self, m: &mut Machine, h: &Hook) {
        let all: Vec<u32> = if h.tid != 0 { vec![h.tid] } else { self.win.queues.keys().copied().collect() };
        for t in all {
            self.show_hooks(m, t)
        }
    }

    pub fn no_more_hooks(&mut self, m: &mut Machine, tid: u32) {
        let gone: Vec<Hook> = self.win.hooks.iter().filter(|h| h.owner == tid || h.tid == tid).cloned().collect();
        for h in gone {
            self.win().hooks.retain(|x| x.handle != h.handle);
            self.drop_user_handle(m, h.handle);
            self.hooks_changed(m, &h)
        }
    }

    pub fn shell_step(&self, m: &Machine, code: u32, wparam: u64, lparam: u64) -> Option<Step> {
        self.hook_step(m, wh::SHELL, code, Hooked::Plain { wparam, lparam })
    }
}

pub fn hook_message(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let msg = m.cpu.read_vec(a[3], 0x30)?;
    w.run_hook(m, a[0] as u32, a[1] as u32, &Hooked::Message { remove: a[2] != 0, msg })
}

pub fn hook_plain(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    w.run_hook(m, a[0] as u32, a[1] as u32, &Hooked::Plain { wparam: a[2], lparam: a[3] })
}

pub fn next_call(w: &mut Windows, m: &mut Machine, mail: Mail, answer: Option<u64>, then: Step) -> R {
    let running = w.queue(m).hooks.last().copied();
    let Some(next) = running.and_then(|h| w.older_hook(m, h)) else { return Err(Out::Raw(0)) };
    let what = Arc::new(Hooked::Mail { mail, answer });
    w.run_steps(m, vec![Step::Hook(next, 0, what), then])
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserSetWindowsHookEx", set_hook),
    ("UserUnhookWindowsHookEx", |w, m, a| {
        let h = a[0] as u32;
        let Some(i) = w.win.hooks.iter().position(|x| x.handle == h) else { return station::fail(w, m, 1404) };
        let hook = w.win().hooks.remove(i);
        w.drop_user_handle(m, h);
        w.hooks_changed(m, &hook);
        Err(Out::Raw(1))
    }),
    ("UserSetWindowsHookAW", |w, m, a| {
        let kind = a[0] as u32 as i32;
        let tid = m.tid();
        let before = w.win.hooks.iter().rev().find(|h| h.kind == kind && h.tid == tid).map_or(0, |h| h.handle);
        let bad = Out::Raw(u64::MAX);
        let mut all: A = Default::default();
        all[2..6].copy_from_slice(&[tid as u64, a[0], a[1], a[2]]);
        let new = match set_hook(w, m, &all) {
            Err(Out::Raw(0)) => return Err(bad),
            Err(Out::Raw(h)) => h,
            r => return r,
        };
        // for these two kinds the legacy call returns the new hook, for the others the previous one
        Err(Out::Raw(if matches!(kind, wh::FILTER | wh::KEYBOARD) { new } else { before as u64 }))
    }),
    ("UserUnhookWindowsHook", |w, m, a| {
        let kind = a[0] as u32 as i32;
        if !(-1..=14).contains(&kind) {
            return station::fail(w, m, 1426);
        }
        let tid = m.tid();
        let Some(i) = w.win.hooks.iter().rposition(|h| h.kind == kind && h.proc == a[1] && h.owner == tid) else {
            return station::fail(w, m, 1431);
        };
        let hook = w.win().hooks.remove(i);
        w.drop_user_handle(m, hook.handle);
        w.hooks_changed(m, &hook);
        Err(Out::Raw(1))
    }),
    ("UserCallNextHookEx", |w, m, a| {
        let running = w.queue(m).hooks.last().copied();
        let Some(next) = running.and_then(|h| w.older_hook(m, h)) else { return Err(Out::Raw(0)) };
        let what = match w.win.hooks.iter().find(|h| h.handle == next).map(|h| h.kind) {
            Some(wh::LOW_KEYBOARD) => Hooked::Low { wparam: a[1], data: m.cpu.read_vec(a[2], 0x18)? },
            Some(wh::LOW_MOUSE) => Hooked::Low { wparam: a[1], data: m.cpu.read_vec(a[2], 0x20)? },
            _ => Hooked::Plain { wparam: a[1], lparam: a[2] },
        };
        w.run_steps(m, vec![Step::Hook(next, a[0] as u32, Arc::new(what))])
    }),
    ("UserCallMsgFilter", |w, m, a| {
        let all = [wh::SYSTEM_FILTER, wh::FILTER].map(|k| w.hook_of(m, k).unwrap_or(0) as u64);
        let ask: Act = window_step!(|w, m, a| {
            if w.value(m) as u32 != 0 || a[0] == 0 {
                return Ok(());
            }
            hook_message(w, m, a)
        });
        let step = |h: u64| act(ask, &[h, a[1], 0, a[0]]);
        w.run_steps(m, vec![step(all[0]), step(all[1])])
    }),
];

fn set_hook(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [module, name, tid, kind, proc, ansi, ..] = *a;
    let (tid, kind) = (tid as u32, kind as u32 as i32);
    if !(-1..=14).contains(&kind) {
        return station::fail(w, m, 1426);
    }
    if proc == 0 {
        return station::fail(w, m, 1427);
    }
    if tid != 0 && matches!(kind, wh::RECORD | wh::PLAYBACK | wh::SYSTEM_FILTER | wh::LOW_KEYBOARD | wh::LOW_MOUSE) {
        return station::fail(w, m, 1429);
    }
    if tid != 0 && w.tasks.get(&tid).is_none_or(|t| t.ended) {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let other = tid != 0 && w.tasks.get(&tid).is_some_and(|t| t.pid != m.pid());
    if (tid == 0 && kind < wh::LOW_KEYBOARD || other) && module == 0 {
        return station::fail(w, m, 1428);
    }
    match kind {
        // journal hooks no longer exist in Windows 11
        wh::RECORD | wh::PLAYBACK => return station::fail(w, m, station::DENIED),
        wh::DEBUG => w.partial(m, "debug hooks (WH_DEBUG) are installed but never called"),
        _ => {}
    }
    let library = match large_name(m, name)? {
        Some(n) if !n.is_empty() => Some(n),
        _ => None,
    };
    let (desk, owner, pid) = (w.desk_of(m).id, m.tid(), m.pid());
    let Some(handle) = w.new_user_handle(m, win::HOOK, 0, owner, desk) else { return station::fail(w, m, 8) };
    w.queue(m);
    let h = Hook { handle, kind, tid, owner, pid, proc, ansi: ansi & 2 != 0, module, library, loaded: BTreeMap::new() };
    w.win().hooks.push(h.clone());
    w.hooks_changed(m, &h);
    Err(Out::Raw(handle as u64))
}

pub fn large_name(m: &mut Machine, at: u64) -> Result<Option<Arc<str>>, Out> {
    if at == 0 || m.cpu.read_u64(at + 8)? == 0 {
        return Ok(None);
    }
    Ok(Some(text(m, at)?.into()))
}
