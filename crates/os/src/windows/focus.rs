//! Foreground window, keyboard focus and mouse capture. Threads joined with `AttachThreadInput`
//! share this state.

use super::callback::{act, num, Act, Hooked, Step};
use super::hook::hook_plain;
use super::msg::{ends_with, How};
use super::place::Pos;
use super::win::style::*;
use super::*;
use pretend_keep::Keep;

#[derive(Clone, Default, Keep)]
pub struct Hands {
    pub focus: u32,
    pub active: u32,
    pub capture: u32,
    pub cursor: u64,
    pub cursor_hidden: i32,
    pub caret: Option<(u32, [i32; 4], i32)>,
    pub caret_at: [i32; 2],
    pub down: BTreeSet<u8>,
    pub on: BTreeSet<u8>,
    pub layout: u64,
    pub accent: u16,
    pub menu_key: bool,
    pub title_click: bool,
    pub track: Option<input::Track>,
    pub click: Option<(u32, u32, u32, [i32; 2])>,
}

impl Hands {
    pub fn forget(&mut self, h: u32) {
        for x in [&mut self.focus, &mut self.active, &mut self.capture] {
            if *x == h {
                *x = 0
            }
        }
        if self.caret.is_some_and(|c| c.0 == h) {
            self.take_caret();
        }
        if self.track.as_ref().is_some_and(|t| t.hwnd == h) {
            self.track = None
        }
    }

    pub fn take_caret(&mut self) -> Option<(u32, [i32; 4], i32)> {
        let c = self.caret.take();
        if let Some((_, [x, y, ..], _)) = c {
            self.caret_at = [x, y]
        }
        c
    }
}

pub const PLAIN: u32 = 1;
pub const CLICK: u32 = 2;
pub const RAISED: u32 = 0x100;

impl Windows {
    pub fn hands(&mut self, m: &Machine) -> &mut Hands {
        self.queue(m);
        self.hands_of(m.tid())
    }

    pub fn hands_of(&mut self, tid: u32) -> &mut Hands {
        let with = self.leader(tid);
        self.win().hands.entry(with).or_default()
    }

    pub fn see_hands(&self, tid: u32) -> Option<&Hands> {
        self.win.hands.get(&self.leader(tid))
    }

    pub fn leader(&self, tid: u32) -> u32 {
        self.win.joined.iter().filter(|j| j.contains(&tid)).filter_map(|j| j.first().copied()).next().unwrap_or(tid)
    }

    fn share(&self, a: u32, b: u32) -> bool {
        self.leader(a) == self.leader(b)
    }

    pub fn show_hands(&mut self, m: &mut Machine) {
        let all = self
            .win
            .joined
            .iter()
            .find(|j| j.contains(&m.tid()))
            .map_or(vec![m.tid()], |j| j.iter().copied().collect());
        for t in all {
            self.show_queue(m, t)
        }
    }

    pub fn focus_steps(&mut self, m: &mut Machine, to: u32) -> Vec<Step> {
        let old = self.hands(m).focus;
        let Some(h) = self.hook_of(m, 5).filter(|_| old != to || to == 0) else {
            return vec![act(window_step!(set_focus), &[to as u64])];
        };
        vec![
            act(window_step!(hook_plain), &[h as u64, 9, to as u64, old as u64]),
            act(window_step!(if_allowed), &[0, to as u64]),
        ]
    }

    pub fn activate_steps(&mut self, m: &mut Machine, to: u32, how: u32) -> Vec<Step> {
        let old = self.hands(m).active;
        let there = old == to && (to == 0 || self.win.front == to);
        let Some(h) = self.hook_of(m, 5).filter(|_| to != 0 && !there) else {
            return vec![act(window_step!(set_active), &[to as u64, how as u64])];
        };
        vec![
            act(window_step!(hook_activate), &[h as u64, to as u64, (how & 0xff == CLICK) as u64, old as u64]),
            act(window_step!(if_allowed), &[1, to as u64, how as u64]),
        ]
    }

    pub fn reach_steps(&mut self, m: &mut Machine, to: u32) -> Vec<Step> {
        let top = self.win.top_of(to);
        let mut steps =
            if to != 0 && self.hands(m).active != top { self.activate_steps(m, top, PLAIN) } else { vec![] };
        steps.extend(self.focus_steps(m, to));
        steps
    }

    pub fn next_active(&self, h: u32) -> u32 {
        let s = &self.win;
        let Some(w) = s.windows.get(&h) else { return 0 };
        let usable = |x: &win::Window| {
            x.tid == w.tid
                && x.style & (VISIBLE | DISABLED | MINIMIZE) == VISIBLE
                && x.ex & (EX_NOACTIVATE | EX_TOOLWINDOW) == 0
                && !x.dying
        };
        let good = |x: &u32| *x != h && s.windows.get(x).is_some_and(usable);
        if good(&w.owner) {
            return w.owner;
        }
        s.windows.get(&w.parent).and_then(|p| p.children.iter().copied().find(good)).unwrap_or(0)
    }

    fn tell_thread(&mut self, m: &mut Machine, h: u32, front: bool) {
        let Some(tid) = self.win.windows.get(&h).map(|x| x.tid).filter(|t| *t != 0) else { return };
        let mail = callback::Mail { to: h, msg: 0, wparam: 0, data: callback::Data::Num(0) };
        self.send_away(m, tid, mail, if front { How::Front } else { How::Behind });
    }
}

fn hook_activate(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    w.run_hook(m, a[0] as u32, 5, &Hooked::Activate { hwnd: a[1] as u32, mouse: a[2] != 0, old: a[3] as u32 })
}

fn if_allowed(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    if w.value(m) == 0 {
        let step =
            if a[0] == 0 { act(window_step!(set_focus), &a[1..]) } else { act(window_step!(set_active), &a[1..]) };
        w.next(m, vec![step])
    }
    Ok(())
}

fn set_focus(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let to = a[0] as u32;
    let old = std::mem::replace(&mut w.hands(m).focus, to);
    w.show_hands(m);
    if old == to {
        return Ok(());
    }
    let mut steps = vec![];
    if old != 0 {
        steps.push(num(old, 8, to as u64, 0));
        steps.extend(w.ime_step(m, old, false))
    }
    if to != 0 {
        let still: Act = window_step!(|w, m, a| {
            if w.hands(m).focus as u64 == a[0] {
                w.tell_event(m, event::FOCUS, a[0] as u32, event::CLIENT, 0);
                let ime = w.ime_step(m, a[0] as u32, true);
                w.next(m, ime.into_iter().chain([num(a[0] as u32, 7, a[1], 0)]).collect())
            }
            Ok(())
        });
        steps.push(act(still, &[to as u64, old as u64]))
    }
    w.next(m, steps);
    Ok(())
}

fn tell_app(w: &Windows, m: &Machine, h: u32, on: bool, other: u32) -> Vec<Step> {
    let parent = w.win.windows.get(&h).map_or(0, |x| x.parent);
    let all = w.win.windows.get(&parent).map_or(&[][..], |p| &p.children);
    let mine = |c: &&u32| w.win.windows.get(c).is_some_and(|x| x.tid == m.tid());
    all.iter().filter(mine).map(|c| num(*c, 0x1c, on as u64, other as u64)).collect()
}

fn set_active(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (to, how) = (a[0] as u32, a[1] as u32);
    let (old, front) = (w.hands(m).active, w.win.front);
    if to != 0 && !w.win.windows.contains_key(&to) || old == to && (front == to || to == 0) {
        return Ok(());
    }
    let before = w.win.windows.get(&front).map(|f| (f.pid, f.tid));
    let mut steps = vec![];
    if old != 0 && old != to {
        let small = w.win.windows.get(&old).is_some_and(|x| x.style & MINIMIZE != 0) as u64;
        steps.push(num(old, 0x86, 0, to as u64));
        steps.push(num(old, 6, small << 16, to as u64))
    }
    let store: Act = window_step!(|w, m, a| {
        let to = a[0] as u32;
        w.hands(m).active = to;
        w.set_front(m, to);
        if w.win.windows.contains_key(&to) {
            let owner = |h: &u32| w.win.windows.get(h).map(|x| x.owner).filter(|o| *o != 0);
            let row: Vec<u32> = std::iter::successors(Some(to), owner).take(200).collect();
            for h in row {
                w.change(m, h, |x| x.last_active = to)
            }
            w.tell_event(m, event::FOREGROUND, to, event::WINDOW, 0)
        }
        w.show_hands(m);
        Ok(())
    });
    steps.push(act(store, &[to as u64]));
    if to == 0 {
        steps.push(act(window_step!(set_focus), &[0]));
        w.next(m, steps);
        return Ok(());
    }
    if before.is_some_and(|b| !w.share(b.1, m.tid())) {
        w.tell_thread(m, front, false)
    }
    if how & RAISED == 0 {
        steps.push(act(
            window_step!(|w, m, a| {
                let h = a[0] as u32;
                let messages = w.desk_of(m).messages;
                let s = &w.win;
                let beside = s.windows.get(&h).and_then(|x| s.windows.get(&x.parent)).map_or(&[][..], |p| &p.children);
                let mail = s.windows.get(&h).is_some_and(|x| x.parent == messages);
                if mail
                    || beside
                        .iter()
                        .take_while(|c| **c != h)
                        .any(|c| s.windows.get(c).is_some_and(|x| x.style & VISIBLE != 0))
                {
                    let s = w.place_steps(Pos::only(h, 0));
                    w.next(m, s)
                }
                Ok(())
            }),
            &[to as u64],
        ))
    }
    let mail = w.win.windows[&to].parent == w.desk_of(m).messages;
    if !mail && before.is_none_or(|b| b.0 != m.pid()) {
        steps.extend(tell_app(w, m, to, true, before.map_or(0, |b| b.1)))
    }
    let small = w.win.windows[&to].style & MINIMIZE != 0;
    steps.push(num(to, 0x86, 1, old as u64));
    steps.push(num(to, 6, (how & 0xff) as u64 | (small as u64) << 16 | (small as u64) << 21, old as u64));
    let choose: Act = window_step!(|w, m, a| {
        let (active, focus) = (w.hands(m).active, w.hands(m).focus);
        let small = w.win.windows.get(&active).is_none_or(|x| x.style & MINIMIZE != 0);
        if active as u64 == a[0] && !small && (focus == 0 || w.win.top_of(focus) != active) {
            let s = w.focus_steps(m, active);
            w.next(m, s)
        }
        Ok(())
    });
    steps.push(act(choose, &[to as u64]));
    w.next(m, steps);
    Ok(())
}

pub fn told(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (h, front) = (a[0] as u32, a[1] != 0);
    let now = w.win.windows.get(&w.win.front).map(|x| (x.tid, x.pid));
    if front {
        let s = w.activate_steps(m, h, PLAIN);
        w.next(m, s);
        return Ok(());
    }
    if now.is_some_and(|n| n.0 == m.tid()) {
        return Ok(());
    }
    let old = std::mem::take(&mut w.hands(m).active);
    let mut s = vec![];
    if old != 0 {
        s.extend([num(old, 0x86, 0, 0), num(old, 6, 0, 0)]);
        if now.is_none_or(|n| n.1 != m.pid()) {
            s.extend(tell_app(w, m, old, false, now.map_or(0, |n| n.0)))
        }
    }
    s.push(act(window_step!(set_focus), &[0]));
    w.show_hands(m);
    w.next(m, s);
    Ok(())
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserSetFocus", set_focus_call),
    ("UserSetActiveWindow", |w, m, a| {
        if a[0] as u32 == 0 {
            return Err(Out::Raw(w.hands(m).active as u64));
        }
        let to = w.hwnd(m, a[0])?;
        if !w.share(w.win.windows[&to].tid, m.tid()) {
            return Err(Out::Raw(0));
        }
        let to = w.win.top_of(to);
        let old = w.hands(m).active;
        let mut steps = w.activate_steps(m, to, PLAIN);
        steps.push(ends_with(old as u64));
        w.run_steps(m, steps)
    }),
    ("UserSetForegroundWindow", |w, m, a| {
        let to = w.hwnd(m, a[0])?;
        let to = w.win.top_of(to);
        if !w.share(w.win.windows[&to].tid, m.tid()) {
            let front = w.win.front;
            if front != to {
                w.tell_thread(m, front, false);
                w.set_front(m, to);
                w.tell_thread(m, to, true)
            }
            return Err(Out::Raw(1));
        }
        let mut steps = w.activate_steps(m, to, PLAIN);
        steps.push(ends_with(1));
        w.run_steps(m, steps)
    }),
    ("UserGetForegroundWindow", |w, _, _| Err(Out::Raw(w.win.front as u64))),
    ("UserAllowSetForegroundWindow", |w, m, a| {
        let pid = a[0] as u32;
        if pid != u32::MAX && !w.procs.contains_key(&pid) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        Err(Out::Raw(1))
    }),
    ("UserLockSetForegroundWindow", |w, m, a| {
        if !matches!(a[0] as u32, 1 | 2) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        Err(Out::Raw(1))
    }),
    ("UserAttachThreadInput", join),
    ("UserThreadMessageQueueAttached", |w, m, a| {
        let tid = if a[0] as u32 == 0 { m.tid() } else { a[0] as u32 };
        Err(Out::Raw(w.win.joined.iter().any(|j| j.contains(&tid)) as u64))
    }),
    ("UserSetCapture", |w, m, a| {
        let to = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
        if to != 0 && !w.share(w.win.windows[&to].tid, m.tid()) {
            return station::fail(w, m, station::DENIED);
        }
        change_capture(w, m, to, None)
    }),
    ("UserReleaseCapture", |w, m, _| change_capture(w, m, 0, Some(1))),
    ("UserGetThreadState", thread_state),
    ("UserSetThreadState", |_, _, _| Err(Out::Raw(1))),
    ("UserGetGUIThreadInfo", gui_thread),
    ("UserEnableWindow", enable),
];

fn join(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (from, to, on) = (a[0] as u32, a[1] as u32, a[2] as u32 != 0);
    let bad = |w: &Windows, t: u32| w.tasks.get(&t).is_none_or(|x| x.ended);
    if from == to || bad(w, from) || bad(w, to) {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let same = w.share(from, to);
    if on && (!w.win.queues.contains_key(&from) || !w.win.queues.contains_key(&to)) || !on && !same {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let [mine, other] = [from, to].map(|t| w.leader(t));
    if on {
        if !same {
            let gone = w.win().hands.remove(&mine).unwrap_or_default();
            let all: Vec<u32> = [other, mine]
                .iter()
                .flat_map(|l| w.win.joined.iter().find(|j| j[0] == *l).cloned().unwrap_or(vec![*l]))
                .collect();
            let s = w.win();
            s.joined.retain(|j| j[0] != mine && j[0] != other);
            s.joined.push(all);
            let h = s.hands.entry(other).or_default();
            if h.active == 0 {
                (h.active, h.focus, h.capture) = (gone.active, gone.focus, gone.capture)
            }
            if h.caret.is_none() {
                h.caret = gone.caret
            }
        }
    } else {
        let hands = w.see_hands(from).cloned().unwrap_or_default();
        let s = w.win();
        for j in &mut s.joined {
            j.retain(|t| *t != from)
        }
        s.joined.retain(|j| j.len() > 1);
        let owner = |s: &win::State, h: u32| s.windows.get(&h).map_or(0, |x| x.tid);
        let part = |s: &win::State, mine: bool| {
            let keep = |h: u32| if (owner(s, h) == from) == mine { h } else { 0 };
            let caret = hands.caret.filter(|c| keep(c.0) != 0);
            Hands {
                focus: keep(hands.focus),
                active: keep(hands.active),
                capture: keep(hands.capture),
                caret,
                ..hands.clone()
            }
        };
        let (own, rest) = (part(s, true), part(s, false));
        let left = if mine == from { to } else { mine };
        let left = s.joined.iter().find(|j| j.contains(&left)).map_or(left, |j| j[0]);
        s.hands.insert(from, own);
        s.hands.insert(left, rest);
    }
    w.show_queue(m, from);
    w.show_queue(m, to);
    Err(Out::Raw(1))
}

fn set_focus_call(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let to = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
    let old = w.hands(m).focus;
    if to != 0 {
        if !w.share(w.win.windows[&to].tid, m.tid()) {
            return station::fail(w, m, station::DENIED);
        }
        let mut h = to;
        while let Some(x) = w.win.windows.get(&h).filter(|x| x.parent != 0) {
            if x.style & (DISABLED | MINIMIZE) != 0 {
                return station::fail(w, m, station::INVALID_PARAMETER);
            }
            h = x.parent
        }
    }
    let mut steps = w.reach_steps(m, to);
    steps.push(ends_with(old as u64));
    w.run_steps(m, steps)
}

pub fn change_capture(w: &mut Windows, m: &mut Machine, to: u32, value: Option<u64>) -> R {
    let old = std::mem::replace(&mut w.hands(m).capture, to);
    let value = value.unwrap_or(old as u64);
    if old == 0 {
        return Err(Out::Raw(value));
    }
    w.run_steps(m, vec![num(old, 0x215, 0, to as u64), ends_with(value)])
}

fn enable(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    let yes = a[1] as u32 != 0;
    let was = w.win.windows[&h].style & DISABLED != 0;
    let mut s = vec![];
    if !yes {
        s.push(num(h, 0x1f, 0, 0))
    }
    if yes == was {
        let keep: Act = window_step!(|w, m, a| {
            let h = a[0] as u32;
            w.change(m, h, |x| if a[1] != 0 { x.style &= !DISABLED } else { x.style |= DISABLED });
            w.tell_event(m, event::STATE, h, event::WINDOW, 0);
            if a[1] == 0 && w.hands(m).focus == h {
                let s = w.focus_steps(m, 0);
                w.next(m, s)
            }
            Ok(())
        });
        s.push(act(keep, &[h as u64, yes as u64]));
        s.push(num(h, 0xa, yes as u64, 0))
    }
    s.push(ends_with(was as u64));
    w.run_steps(m, s)
}

fn thread_state(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let hands = w.hands(m).clone();
    let q = w.queue(m).clone();
    let handled = q.handled.last();
    Err(Out::Raw(match a[0] as u32 {
        0 => hands.focus as u64,
        1 => hands.active as u64,
        2 => hands.capture as u64,
        5 => (w.wake_bits(m.tid()) & 7 != 0) as u64,
        6 => hands.cursor,
        7 => q.last.2,
        // ISMEX_NOTIFY, ISMEX_CALLBACK, ISMEX_SEND, and ISMEX_REPLIED as a flag
        8 => handled.map_or(0, |s| {
            let how = match s.how {
                How::No => 2,
                How::Calls(..) => 4,
                _ => 1,
            };
            how | if s.replied { 8 } else { 0 }
        }),
        9 => q.last.0 as u64,
        0xe => 1,
        0x10 => handled.map_or(0, |s| s.from as u64),
        3 => w.ime_window(m.tid()) as u64,
        4 => w.first_input(m, m.tid()) as u64,
        0xa | 0xb | 0xd | 0xf => 0,
        n => return unknown(format!("unsupported GUI thread state {n:#x}")),
    }))
}

fn gui_thread(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    if m.cpu.read_u32(a[1])? != 0x48 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let tid = match a[0] as u32 {
        0 => w.win.windows.get(&w.win.front).map_or(m.tid(), |x| x.tid),
        t => t,
    };
    if w.tasks.get(&tid).is_none_or(|t| t.ended) {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let q = w.see_hands(tid).cloned().unwrap_or_default();
    let (caret, [x, y, cx, cy], hidden) = q.caret.unwrap_or_default();
    let menu = w.win.queues.get(&tid).and_then(|q| q.open_menu.as_ref());
    let alone = menu.is_some_and(|o| o.levels.first().is_some_and(|l| l.window != 0));
    let flags = (q.caret.is_some() && hidden <= 0) as u32 | (menu.is_some() as u32) << 2 | (alone as u32) << 4;
    let menu = menu.map_or(0, |o| o.owner);
    let b = Bytes::new().u32(0x48).u32(flags).u64(q.active as u64).u64(q.focus as u64).u64(q.capture as u64);
    let b = b.u64(menu as u64).u64(0).u64(caret as u64).raw(&win::rect_bytes(&[
        x,
        y,
        x.wrapping_add(cx),
        y.wrapping_add(cy),
    ]));
    m.cpu.write(a[1], &b.0)?;
    Err(Out::Raw(1))
}
