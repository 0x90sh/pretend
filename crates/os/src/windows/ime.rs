//! Input method contexts and the "Default IME" window of each thread. No input method is installed,
//! but every window still has a context, whose contents imm32 manages.

use super::callback::{act, num, send, Act, Create, Data, Hooked, Kind, Step};
use super::hook::{hook_plain, wh};
use super::win::{style::*, Window};
use super::*;
use pretend_keep::Keep;

#[derive(Clone, Keep)]
pub struct Context {
    tid: u32,
    pid: u32,
    at: u32,
    data: u64,
}

const KIND: u8 = 0x11;
const LEN: u32 = 0x40;
const DATA: u32 = 0x18;
const MOST: usize = 10_000;

const CS_IME: u32 = 0x1_0000;
/// `WM_IME_SYSTEM` and the `wParam` codes used here.
const SYSTEM: u32 = 0x287;
const ACTIVE: u64 = 0x17;
const NOT_ACTIVE: u64 = 0x18;
const LOAD: u64 = 0x21;
const TEXT_SERVICES: usize = 58;
const ENDS: u32 = 5 << 16 | 4;

fn method(layout: u64) -> Vec<u8> {
    const UNICODE_AT_CARET: u32 = 0x9_0000;
    let b = Bytes::new().u64(layout).u32(4).u32(UNICODE_AT_CARET).to(0x24).raw(&to_wide("MSCTFIME UI")).to(0x4c);
    let b = b.u32(2).u32(0xa_0000).u32(0x4_0000).to(0xbc).raw(&to_wide("msctf.dll"));
    b.to(0x15c).u32(2).0
}

impl Windows {
    fn new_input(&mut self, m: &mut Machine, tid: u32, data: u64) -> Option<u32> {
        if self.win.contexts.len() >= MOST {
            return None;
        }
        let pid = self.tasks.get(&tid)?.pid;
        let desk = self.desk_of(m).id;
        let at = self.heap_take(LEN)?;
        let Some(h) = self.new_user_handle(m, KIND, at, tid, desk) else {
            self.heap_give(at, LEN);
            return None;
        };
        self.heap_write(m, at, &Bytes::new().u64(h as u64).u64(at as u64).u64(0).u64(data).to(LEN as usize).0);
        self.win().contexts.insert(h, Context { tid, pid, at, data });
        Some(h)
    }

    pub fn first_input(&mut self, m: &mut Machine, tid: u32) -> u32 {
        let Some(q) = self.win.queues.get(&tid) else { return 0 };
        if q.context != 0 || q.no_input {
            return q.context;
        }
        let h = self.new_input(m, tid, 0).unwrap_or(0);
        if let Some(q) = self.win().queues.get_mut(&tid) {
            q.context = h
        }
        h
    }

    pub fn ime_window(&self, tid: u32) -> u32 {
        self.win.queues.get(&tid).map_or(0, |q| q.ime)
    }

    fn writes(&self, x: &Window) -> bool {
        let own = self
            .win
            .classes
            .get(&x.class)
            .is_none_or(|c| c.style & CS_IME != 0 || matches!(&*c.name, "IME" | "#32768"));
        x.proc != 0
            && !x.dying
            && !own
            && x.style & CHILD == 0
            && self.win.class_of(x.parent).is_some_and(|c| &*c.name != "Message")
    }

    pub fn of_ime(&self, tid: u32, h: u32) -> bool {
        let ime = self.ime_window(tid);
        let owner = |h: &u32| self.win.windows.get(h).map(|x| x.owner).filter(|o| *o != 0);
        ime != 0 && std::iter::successors(Some(h), owner).take(200).any(|o| o == ime)
    }

    fn ime_above(&mut self, m: &mut Machine, ime: u32, owner: u32) {
        let Some(parent) = self.win.windows.get(&owner).map(|x| x.parent) else { return };
        let all = self.win.windows.get(&parent).map_or(vec![], |p| p.children.clone());
        let place = |h: u32| all.iter().position(|x| *x == h);
        if place(ime) < place(owner) {
            return;
        }
        let tid = m.tid();
        let mut after =
            all.iter().take_while(|x| **x != owner).filter(|x| !self.of_ime(tid, **x)).last().copied().unwrap_or(0);
        for h in [ime]
            .into_iter()
            .chain(all.iter().copied().filter(|x| *x != ime && self.of_ime(tid, *x)).collect::<Vec<_>>())
        {
            self.link(m, h, parent, after);
            after = h
        }
    }

    pub fn ime_step(&mut self, m: &Machine, h: u32, on: bool) -> Option<Step> {
        let q = self.win().queues.get_mut(&m.tid()).filter(|q| q.ime != 0)?;
        q.services = true;
        Some(num(q.ime, SYSTEM, if on { ACTIVE } else { NOT_ACTIVE }, h as u64))
    }

    pub fn services_step(&self, m: &Machine, h: u32) -> Option<Step> {
        let q = self.win.queues.get(&m.tid()).filter(|q| q.services)?;
        let what = if h == q.ime { 1 } else { 4 };
        let tell: Act = window_step!(|w, m, a| match w.desktop.procs.get(TEXT_SERVICES).copied().unwrap_or(0) {
            0 => Ok(()),
            to => w.plain_hook(m, ENDS, [a[0], a[1]], 0, to),
        });
        Some(act(tell, &[h as u64, what]))
    }

    fn other_writer(&self, tid: u32, not: u32) -> Option<u32> {
        self.win.windows.values().find(|x| x.tid == tid && x.hwnd != not && self.writes(x)).map(|x| x.hwnd)
    }

    fn end_ime(&mut self, m: &mut Machine, ime: u32) -> Vec<Step> {
        let end: Act = window_step!(|w, m, a| {
            let destroy = act(window_step!(window::destroy), &[a[0]]);
            let hook = w.hook_of(m, wh::CBT).filter(|_| w.win.windows.contains_key(&(a[0] as u32)));
            let if_allowed: Act =
                window_step!(|w, m, a| if w.value(m) == 0 { window::destroy(w, m, a) } else { Ok(()) });
            let s = match hook {
                Some(k) => vec![act(window_step!(hook_plain), &[k as u64, 4, a[0], 0]), act(if_allowed, &[a[0]])],
                None => vec![destroy],
            };
            w.next(m, s);
            Ok(())
        });
        self.services_step(m, ime).into_iter().chain([act(end, &[ime as u64])]).collect()
    }

    fn drop_input(&mut self, m: &mut Machine, h: u32) {
        if let Some(c) = self.win().contexts.remove(&h) {
            self.heap_give(c.at, LEN);
            self.drop_user_handle(m, h)
        }
    }

    pub fn no_more_contexts(&mut self, m: &mut Machine, tid: u32) {
        let all: Vec<u32> = self.win.contexts.iter().filter(|c| c.1.tid == tid).map(|c| *c.0).collect();
        for h in all {
            self.drop_input(m, h)
        }
    }

    fn give_input(&mut self, m: &mut Machine, h: u32, to: u32) -> bool {
        let new = self.win.windows.get(&h).is_some_and(|x| x.input != to);
        if new {
            self.change(m, h, |x| x.input = to)
        }
        new
    }
}

pub fn follow(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (h, tid, pid) = (a[0] as u32, m.tid(), m.pid());
    let Some(q) = w.win.queues.get(&tid).filter(|q| q.ime == 0 && !q.no_input) else { return Ok(()) };
    let context = q.context;
    let Some(near) = w.win.windows.get(&h).filter(|x| w.writes(x)).cloned() else { return Ok(()) };
    let name = Kind::Name("IME".into());
    let Some(id) = w.find_class(pid, 0, &name) else { return Ok(()) };
    let c = w.win.classes[&id].clone();
    let style = POPUP | DISABLED;
    let mut x = Window::new(id, tid, pid, near.desk);
    (x.parent, x.owner, x.born, x.input) = (near.parent, h, h, context);
    (x.style, x.proc, x.module, x.extra) = (style | CLIPSIBLINGS, c.proc, c.module, c.window_extra);
    let Some(ime) = w.add_window(m, x) else { return Ok(()) };
    if let Some(q) = w.win().queues.get_mut(&tid) {
        q.ime = ime
    }
    let title = Some(Kind::Name("Default IME".into()));
    let create = Arc::new(Create {
        param: 0,
        module: c.module,
        menu: 0,
        parent: h,
        place: [0; 4],
        style,
        name: title,
        class: name,
        ex: 0,
    });
    let me = ime as u64;
    let mut steps = vec![];
    if let Some(hook) = w.hook_of(m, wh::CBT) {
        w.unlink(m, ime);
        let ask: Act = window_step!(|w, m, a| {
            if w.value(m) != 0 {
                w.remove_window(m, a[0] as u32)
            }
            Ok(())
        });
        steps.push(Step::Hook(hook, 3, Arc::new(Hooked::Create { hwnd: ime, create: create.clone(), after: 0 })));
        steps.push(act(ask, &[me]))
    }
    let link: Act = window_step!(|w, m, a| {
        let above = w.win.windows.get(&(a[0] as u32)).map(|x| x.parent);
        if let Some(p) = above {
            w.link(m, a[0] as u32, p, a[1] as u32)
        }
        Ok(())
    });
    let extra: Act = window_step!(|w, m, a| if w.win.windows.contains_key(&(a[0] as u32)) {
        w.extra_bytes(m, a[1] as u32)
    } else {
        Ok(())
    });
    let keep: Act = window_step!(|w, m, a| {
        let at = w.value(m);
        if w.win.windows.contains_key(&(a[0] as u32)) {
            w.change(m, a[0] as u32, |x| x.extra_at = at)
        }
        Ok(())
    });
    let inside: Act = window_step!(|w, m, a| if w.win.windows.contains_key(&(a[0] as u32)) {
        window::first_inside(w, m, a)
    } else {
        Ok(())
    });
    let sizes: Act = window_step!(|w, m, a| {
        let s = w.win.windows.get(&(a[0] as u32)).map_or(vec![], |x| place::sizes(w, x));
        w.next(m, s);
        Ok(())
    });
    steps.extend([act(link, &[me, h as u64]), act(extra, &[me, c.window_extra as u64]), act(keep, &[me])]);
    steps.extend([send(ime, 0x81, 0, Data::Create(create.clone())), act(inside, &[me])]);
    steps.extend([send(ime, 1, 0, Data::Create(create)), act(sizes, &[me]), num(ime, SYSTEM, LOAD, 0)]);
    w.next(m, steps);
    Ok(())
}

pub fn leaves(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (h, tid) = (a[0] as u32, m.tid());
    let ime = w.ime_window(tid);
    if h == ime || w.win.windows.get(&ime).is_none_or(|x| x.dying) {
        return Ok(());
    }
    match w.other_writer(tid, h) {
        Some(o) if w.win.windows[&ime].owner == h => w.change(m, ime, |x| x.owner = o),
        Some(_) => {}
        None => {
            let s = w.end_ime(m, ime);
            w.next(m, s)
        }
    }
    Ok(())
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserCreateInputContext", |w, m, a| {
        if a[0] == 0 {
            return Err(Out::Raw(0));
        }
        w.queue(m);
        let tid = m.tid();
        w.first_input(m, tid);
        match w.new_input(m, tid, a[0]) {
            Some(h) => Err(Out::Raw(h as u64)),
            None => station::fail(w, m, 8),
        }
    }),
    ("UserDestroyInputContext", |w, m, a| {
        let (h, tid) = (a[0] as u32, m.tid());
        let own = w.win.contexts.get(&h).is_some_and(|c| c.tid == tid);
        let first = w.first_input(m, tid);
        if !own || h == first {
            return Err(Out::Raw(0));
        }
        let all: Vec<u32> = w.win.windows.values().filter(|x| x.input == h).map(|x| x.hwnd).collect();
        for x in all {
            w.give_input(m, x, first);
        }
        w.drop_input(m, h);
        Err(Out::Raw(1))
    }),
    ("UserQueryInputContext", |w, m, a| {
        let Some(c) = w.win.contexts.get(&(a[0] as u32)).cloned() else {
            return station::fail(w, m, station::INVALID_HANDLE);
        };
        Err(Out::Raw(match a[1] as u32 {
            0 => c.pid as u64,
            1 => c.tid as u64,
            2 => w.ime_window(c.tid) as u64,
            3 => w.first_input(m, c.tid) as u64,
            n => return unknown(format!("unsupported input context query {n}")),
        }))
    }),
    ("UserUpdateInputContext", |w, m, a| {
        let (h, pid) = (a[0] as u32, m.pid());
        let Some(c) = w.win().contexts.get_mut(&h).filter(|c| c.pid == pid) else {
            return station::fail(w, m, station::INVALID_HANDLE);
        };
        if a[1] as u32 != 0 || c.data != 0 {
            return Err(Out::Raw(0));
        }
        c.data = a[2];
        let at = c.at;
        w.heap_write(m, at + DATA, &a[2].to_le_bytes());
        Err(Out::Raw(1))
    }),
    // window, context, flags; returns 1 when the focused window got another context, 2 on failure
    ("UserAssociateInputContext", |w, m, a| {
        const CHILDREN: u32 = 1;
        const FIRST: u32 = 0x10;
        const ONLY_WITH: u32 = 0x20;
        let (Ok(h), flags) = (w.hwnd(m, a[0]), a[2] as u32) else { return Err(Out::Raw(2)) };
        let tid = w.win.windows[&h].tid;
        let to = if flags & FIRST != 0 { w.first_input(m, tid) } else { a[1] as u32 };
        if tid != m.tid() || to != 0 && w.win.contexts.get(&to).is_none_or(|c| c.tid != tid) {
            return Err(Out::Raw(2));
        }
        let mut all = vec![h];
        if flags & CHILDREN != 0 {
            all.extend(w.win.below(h).into_iter().filter(|c| w.win.windows[c].tid == tid))
        }
        let focus = w.hands(m).focus;
        let mut seen = false;
        for h in all {
            if flags & ONLY_WITH != 0 && w.win.windows[&h].input == 0 {
                continue;
            }
            seen |= w.give_input(m, h, to) && h == focus
        }
        Err(Out::Raw(seen as u64))
    }),
    ("UserBuildHimcList", |w, m, a| {
        let tid = if a[0] as u32 == 0 { m.tid() } else { a[0] as u32 };
        let pid = m.pid();
        let any = tid == u32::MAX;
        let all: Vec<u32> =
            w.win.contexts.iter().filter(|c| c.1.pid == pid && (any || c.1.tid == tid)).map(|c| *c.0).collect();
        m.cpu.write_u32(a[3], all.len() as u32)?;
        if (a[1] as u32 as usize) < all.len() {
            return Ok(st::BUFFER_TOO_SMALL);
        }
        let b = all.iter().fold(Bytes::new(), |b, h| b.u64(*h as u64));
        m.cpu.write(a[2], &b.0)?;
        Ok(st::SUCCESS)
    }),
    ("UserDisableThreadIme", |w, m, a| {
        w.queue(m);
        let (tid, pid) = (a[0] as u32, m.pid());
        let tid = if tid == 0 { m.tid() } else { tid };
        for q in w.win().queues.values_mut().filter(|q| q.pid == pid && (tid == u32::MAX || q.tid == tid)) {
            q.no_input = true
        }
        let ime = w.ime_window(m.tid());
        let mut s = if ime != 0 { w.end_ime(m, ime) } else { vec![] };
        s.push(msg::ends_with(1));
        w.run_steps(m, s)
    }),
    ("UserSetImeOwnerWindow", |w, m, a| {
        let (h, tid) = (w.hwnd(m, a[0])?, m.tid());
        if h != w.ime_window(tid) {
            return Err(Out::Raw(0));
        }
        let of = w.win.windows.get(&(a[1] as u32)).filter(|x| x.tid == tid).map(|x| w.win.top_of(x.hwnd));
        if let Some(o) = of.or_else(|| w.other_writer(tid, h)) {
            w.change(m, h, |x| x.owner = o);
            w.ime_above(m, h, o)
        }
        Err(Out::Raw(1))
    }),
    ("UserGetIMEShowStatus", |_, _, _| Err(Out::Raw(1))),
    ("UserCheckImeShowStatusInThread", |_, _, _| Err(Out::Raw(1))),
    ("UserNotifyIMEStatus", |_, _, _| Err(Out::Raw(1))),
    ("UserGetImeInfoEx", |w, m, a| {
        let layout = m.cpu.read_u64(a[0])?;
        w.layout_by(m, 0);
        if a[1] as u32 != 0 || w.win.layouts.iter().all(|l| l.id != layout) {
            return Err(Out::Raw(0));
        }
        m.cpu.write(a[0], &method(layout))?;
        Err(Out::Raw(1))
    }),
    ("UserSetImeInfoEx", |_, _, _| Err(Out::Raw(0))),
    ("UserSetThreadLayoutHandles", |_, _, _| Err(Out::Raw(1))),
    ("UserGetImeHotKey", |w, m, _| station::fail(w, m, 1419)),
    ("UserGetAppImeLevel", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        Err(Out::Raw(w.win.windows[&h].input_level as u64))
    }),
    ("UserSetAppImeLevel", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        if w.win.windows[&h].pid != m.pid() {
            return Err(Out::Raw(0));
        }
        w.win().windows.get_mut(&h).unwrap().input_level = a[1] as u32;
        Err(Out::Raw(1))
    }),
];
