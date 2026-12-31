//! Desktop state besides the windows: the shell and its listeners, the foreground, and desktop
//! handles.

use super::station::{fail, INVALID_HANDLE, INVALID_PARAMETER};
use super::*;

const SHELL: usize = 0;
const TASKS: usize = 1;
const PROGRAMS: usize = 2;
const SHELL_AT: u32 = 0x18;

impl Windows {
    pub fn shell_posts(&mut self, m: &mut Machine, code: u32, wparam: u64) {
        if self.win.listeners.is_empty() {
            return;
        }
        let msg = self.gui.names.add("SHELLHOOK") as u32;
        for h in self.win.listeners.clone() {
            if let Some(tid) = self.win.windows.get(&h).map(|x| x.tid) {
                self.post_to(m, tid, h, msg, code as u64, wparam);
            }
        }
    }

    fn set_shell(&mut self, m: &mut Machine, which: usize, h: u32) {
        let desk = self.desk_of(m);
        let at = self.win.windows.get(&h).map_or(0, |x| x.at as u64);
        if let Some(d) = self.win().desks.values_mut().find(|d| d.id == desk.id) {
            d.shell[which] = h
        }
        self.heap_write(m, desk.info + SHELL_AT + 8 * which as u32, &at.to_le_bytes())
    }

    pub fn shell_forgets(&mut self, m: &mut Machine, h: u32) {
        self.win().listeners.retain(|x| *x != h);
        let all: Vec<(u32, usize)> = self
            .win
            .desks
            .values()
            .flat_map(|d| d.shell.iter().enumerate().filter(|s| *s.1 == h).map(|s| (d.id, s.0)))
            .collect();
        for (id, which) in all {
            let d = self.win().desks.values_mut().find(|d| d.id == id).unwrap();
            d.shell[which] = 0;
            let at = d.info + SHELL_AT + 8 * which as u32;
            self.heap_write(m, at, &[0; 8])
        }
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserSetShellWindowEx", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let list = w.hwnd(m, a[1])?;
        if w.desk_of(m).shell[SHELL] != 0 {
            return fail(w, m, station::DENIED);
        }
        w.set_shell(m, SHELL, w.win.top_of(h));
        w.set_shell(m, PROGRAMS, w.win.top_of(list));
        Err(Out::Raw(1))
    }),
    ("UserSetProgmanWindow", |w, m, a| choose(w, m, a[0], PROGRAMS)),
    ("UserSetTaskmanWindow", |w, m, a| choose(w, m, a[0], TASKS)),
    ("UserRegisterTasklist", |w, m, a| {
        w.hwnd(m, a[0])?;
        Err(Out::Raw(1))
    }),
    ("UserRegisterShellHookWindow", |w, m, a| {
        let Ok(h) = w.hwnd(m, a[0]) else { return Err(Out::Raw(0)) };
        let new = !w.win.listeners.contains(&h);
        if new {
            w.win().listeners.push(h)
        }
        Err(Out::Raw(new as u64))
    }),
    ("UserDeregisterShellHookWindow", |w, _, a| {
        w.win().listeners.retain(|x| *x != a[0] as u32);
        Err(Out::Raw(1))
    }),
    // there is no user to interrupt, so every program may take the foreground
    ("UserCanCurrentThreadChangeForeground", |_, _, _| Err(Out::Raw(1))),
    ("UserSetProcessLaunchForegroundPolicy", |w, m, a| {
        if !w.procs.contains_key(&(a[0] as u32)) {
            return fail(w, m, INVALID_PARAMETER);
        }
        Err(Out::Raw(1))
    }),
    ("UserSetBrokeredForeground", |w, m, a| {
        let known = w.hwnd(m, a[0]).is_ok();
        fail(w, m, if known { 5 } else { INVALID_PARAMETER })
    }),
    ("UserSetObjectInformation", |w, m, a| {
        let [h, class, buf, size, ..] = *a;
        let Ok(x) = w.handle(m, h) else { return Err(Out::Raw(0)) };
        if !matches!(w.ob(x.obj), Some(Ob::Station(_) | Ob::Desktop)) {
            return fail(w, m, 1);
        }
        if class as u32 != 1 {
            return fail(w, m, INVALID_PARAMETER);
        }
        if (size as u32) < 12 {
            return fail(w, m, 13);
        }
        let Ok(inherit) = m.cpu.read_u32(buf) else { return fail(w, m, 998) };
        if let Some(x) = w.own_handle(m, h) {
            x.inherit = inherit != 0
        }
        Err(Out::Raw(1))
    }),
    ("UserGetInputDesktop", |w, m, _| {
        let id = w.gui.input;
        Err(Out::Raw(w.new_handle(m, id, 0x200_0000, 0)))
    }),
    ("UserOpenThreadDesktop", |w, m, a| {
        let Some(t) = w.tasks.get(&(a[0] as u32)).filter(|t| !t.ended) else { return fail(w, m, INVALID_PARAMETER) };
        let (pid, own) = (t.pid, t.desktop);
        let own = if own != 0 { own } else { w.procs.get(&pid).map_or(0, |p| p.seat.1) };
        let Ok(id) = w.handle_in(m, pid, own).map(|h| h.obj) else { return fail(w, m, INVALID_HANDLE) };
        Err(Out::Raw(w.new_handle(m, id, a[3] as u32, if a[2] != 0 { OBJ_INHERIT } else { 0 })))
    }),
    ("UserTransformPoint", |_, m, a| {
        let p = [m.cpu.read_u32(a[0])?, m.cpu.read_u32(a[0] + 4)?];
        let p = p.map(|v| scaled(v, a[1], a[2]));
        m.cpu.write(a[0], &Bytes::new().u32(p[0]).u32(p[1]).0)?;
        Err(Out::Raw(1))
    }),
    ("UserTransformRect", |_, m, a| {
        for i in 0..4 {
            let v = m.cpu.read_u32(a[0] + i * 4)?;
            m.cpu.write_u32(a[0] + i * 4, scaled(v, a[1], a[2]))?
        }
        Err(Out::Raw(1))
    }),
];

fn scaled(v: u32, from: u64, to: u64) -> u32 {
    let dots = |c: u64| match (c >> 8 & 0x1ff) as i64 {
        0 => 96,
        n => n,
    };
    let (v, from, to) = (v as i32 as i64, dots(from), dots(to));
    ((v * to * 2 + from * v.signum()) / (from * 2)) as u32
}

fn choose(w: &mut Windows, m: &mut Machine, h: u64, which: usize) -> R {
    let h = if h == 0 { 0 } else { w.hwnd(m, h)? };
    w.set_shell(m, which, h);
    Err(Out::Raw(1))
}
