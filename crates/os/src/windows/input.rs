//! Keyboard and mouse input. It passes low-level hooks, hotkeys and raw input before it enters a
//! thread's queue, where it becomes messages.

use super::callback::{act, num, Act, Data, Hooked, Mail, Step};
use super::focus::{CLICK, PLAIN};
use super::hook::wh;
use super::layout::{self, Given, Layout};
use super::msg::{How, Msg};
use super::win::style::*;
use super::win::{read_rect, rect_bytes, Rect};
use super::*;
use pretend_keep::Keep;

pub const DOWN: u32 = 0x201;
pub const UP: u32 = 0x202;
const MOVE: u32 = 0x200;
const WHEEL: u32 = 0x20a;
const X_DOWN: u32 = 0x20b;
const WHEEL_SIDE: u32 = 0x20e;
/// `VK_PACKET`, for characters that no key produces.
pub const PACKET: u8 = 0xe7;
const NEAR: i32 = 2;
const DOUBLE: u32 = 500;
const REST: u32 = 400;
const HOVER: u64 = 0xfffa;
const DOUBLE_CLICKS: u32 = 8;
const TAKEN: u32 = 1409;
const LOW_LIMIT: u64 = 300_000_000;

#[derive(Clone, Debug, Keep)]
pub enum Input {
    Key { vk: u8, scan: u16, down: bool, typed: Option<char>, extra: u64 },
    Mouse { window: u32, msg: u32, data: u16, at: [i32; 2], extra: u64 },
    Focus(u32),
    Select(u32, bool),
    Menu(u32, u32),
    Slide(u32, i32),
    Ready(Msg, u8, Option<char>),
}

impl Input {
    pub fn key(vk: u8, down: bool) -> Input {
        Input::Key { vk, scan: 0, down, typed: None, extra: 0 }
    }

    pub fn mouse(window: u32, msg: u32, at: [i32; 2]) -> Input {
        Input::Mouse { window, msg, data: 0, at, extra: 0 }
    }

    pub fn bits(&self) -> u32 {
        match self {
            Input::Key { .. } => msg::KEY,
            Input::Mouse { msg: MOVE, .. } => msg::MOVED,
            Input::Mouse { .. } => msg::MOUSE,
            Input::Ready(p, ..) if (0x100..0x110).contains(&p.msg) => msg::KEY,
            Input::Ready(p, ..) if matches!(p.msg, MOVE | 0xa0) => msg::MOVED,
            Input::Ready(..) => msg::MOUSE,
            _ => msg::KEY | msg::MOUSE,
        }
    }

    pub fn window(&self) -> u32 {
        match self {
            Input::Key { .. } => 0,
            Input::Mouse { window: h, .. }
            | Input::Focus(h)
            | Input::Select(h, _)
            | Input::Menu(h, _)
            | Input::Slide(h, _) => *h,
            Input::Ready(p, ..) => p.hwnd,
        }
    }
}

#[derive(Clone, Debug, Keep)]
pub struct Coming {
    from: u32,
    to: Option<u32>,
    input: Input,
}

#[derive(Clone, Debug, Keep)]
pub struct HotKey {
    pub hwnd: u32,
    pub tid: u32,
    id: u32,
    held: u32,
    vk: u32,
}

#[derive(Clone, Debug, Keep)]
pub struct Track {
    pub hwnd: u32,
    how: u32,
    wait: u32,
    at: [i32; 2],
}

mod tme {
    pub const HOVER: u32 = 1;
    pub const LEAVE: u32 = 2;
    pub const FRAME: u32 = 0x10;
    pub const QUERY: u32 = 0x4000_0000;
    pub const CANCEL: u32 = 0x8000_0000;
}

pub fn point(a: i32, b: i32) -> u64 {
    (a as u16 as u32 | (b as u16 as u32) << 16) as u64
}

fn near(a: [i32; 2], b: [i32; 2]) -> bool {
    a[0].abs_diff(b[0]) <= NEAR as u32 && a[1].abs_diff(b[1]) <= NEAR as u32
}

impl Windows {
    pub fn come(&mut self, m: &mut Machine, from: u32, to: Option<u32>, input: Vec<Input>) {
        self.win().coming.extend(input.into_iter().map(|input| Coming { from, to, input }));
        self.let_in(m)
    }

    pub fn let_in(&mut self, m: &mut Machine) {
        while self.win.held_up.is_none() {
            let Some(c) = self.win().coming.pop_front() else { return };
            let i = &c.input;
            let low = match i {
                Input::Key { vk, scan, down, .. } => {
                    let system = !matches!(vk, 0x12 | 0xa4 | 0xa5) && self.is_down(layout::ALT)
                        || matches!(vk, 0x12 | 0xa4 | 0xa5) && *down;
                    let (scan, system) = (self.whole_scan(m, *vk, *scan), system && !self.is_down(layout::CTRL));
                    // LLKHF_EXTENDED, LLKHF_INJECTED, LLKHF_ALTDOWN, LLKHF_UP
                    let flags = (scan >> 8 != 0) as u32 | 0x10 | (system as u32) << 5 | (!down as u32) << 7;
                    let b = Bytes::new()
                        .u32(sided(*vk, scan) as u32)
                        .u32(scan as u32 & 0xff)
                        .u32(flags)
                        .u32(self.ticks(m))
                        .u64(extra_of(i));
                    self.low_hook(wh::LOW_KEYBOARD).map(|h| (h, 0x100 + !down as u64 + if system { 4 } else { 0 }, b.0))
                }
                Input::Mouse { msg, data, at, extra, .. } => {
                    let b = Bytes::new()
                        .u32(at[0] as u32)
                        .u32(at[1] as u32)
                        .u32((*data as u32) << 16)
                        .u32(1)
                        .u32(self.ticks(m))
                        .u32(0)
                        .u64(*extra);
                    self.low_hook(wh::LOW_MOUSE).map(|h| (h, *msg as u64, b.0))
                }
                _ => None,
            };
            let Some(((handle, owner), wparam, data)) = low else {
                self.arrive(m, c.to, c.input);
                continue;
            };
            self.win().coming.push_front(c);
            let what = Hooked::Low { wparam, data };
            let mail = Mail { to: 0, msg: 0, wparam: 0, data: Data::Hook(handle, 0, Arc::new(what)) };
            let number = self.send_away(m, owner, mail, How::Input);
            self.win().held_up = Some((number, m.now() + LOW_LIMIT));
        }
    }

    pub fn hook_has_seen(&mut self, m: &mut Machine, number: u64, value: u64) {
        if self.win.held_up.is_none_or(|h| h.0 != number) {
            return;
        }
        self.win().held_up = None;
        let Some(c) = self.win().coming.pop_front() else { return };
        if value == 0 {
            self.arrive(m, c.to, c.input)
        }
        self.let_in(m);
        self.bump(m, c.from, 0)
    }

    fn low_hook(&self, kind: i32) -> Option<(u32, u32)> {
        self.win.hooks.iter().rev().find(|h| h.kind == kind).map(|h| (h.handle, h.owner))
    }

    fn whole_scan(&mut self, m: &mut Machine, vk: u8, scan: u16) -> u16 {
        let far = matches!(vk, 0x21..=0x28 | 0x2d | 0x2e);
        match scan {
            0 if vk != PACKET => {
                let s = self.layout(m).scan_of(vk) as u16;
                if far {
                    s | 0xe000
                } else {
                    s
                }
            }
            s => s,
        }
    }

    fn hold_for_all(&mut self, vk: u8, down: bool) {
        let s = self.win();
        hold(&mut s.down, &mut s.on, vk, down);
        if down {
            s.hit.extend([vk, Layout::either_side(vk)])
        }
    }

    pub fn is_down(&self, vk: u8) -> bool {
        self.win.down.contains(&vk)
    }

    fn arrive(&mut self, m: &mut Machine, tid: Option<u32>, i: Input) {
        let front = |w: &Windows| w.win.windows.get(&w.win.front).map(|x| x.tid);
        let to = match &i {
            Input::Key { vk, scan, down, extra, .. } => {
                let scan = self.whole_scan(m, *vk, *scan);
                let vk = sided(*vk, scan);
                self.hold_for_all(vk, *down);
                if *down && self.shortcut(m, vk) {
                    return;
                }
                if self.raw_key(m, vk, scan, *down, *extra) {
                    return;
                }
                tid.or_else(|| front(self))
            }
            Input::Mouse { window, msg, data, at, extra } => {
                let old = self.win.cursor;
                self.win().cursor = self.inside_clip(*at);
                if let Some((vk, down)) = button(*msg, *data) {
                    self.hold_for_all(vk, down)
                }
                if self.raw_mouse(m, *msg, *data, [at[0].wrapping_sub(old[0]), at[1].wrapping_sub(old[1])], *extra) {
                    return;
                }
                let root = self.desk_of_front();
                let under = if *window != 0 { *window } else { self.window_at(root, self.win.cursor) };
                tid.or_else(|| self.win.windows.get(&under).map(|x| x.tid))
            }
            _ => tid.or_else(|| front(self)),
        };
        let Some(tid) = to.filter(|t| self.win.queues.contains_key(t)) else { return };
        let bits = i.bits();
        let at = self.win.cursor;
        if let Some(q) = self.win().queues.get_mut(&tid) {
            // consecutive mouse moves collapse into the last one
            match (q.input.back_mut(), &i) {
                (
                    Some(Input::Mouse { window: a, msg: MOVE, at: old, .. }),
                    Input::Mouse { window: b, msg: MOVE, .. },
                ) if a == b => *old = at,
                _ => q.input.push_back(i),
            }
        }
        self.bump(m, tid, bits)
    }

    pub fn desk_of_front(&self) -> u32 {
        let front = self.win.top_of(self.win.front);
        self.win
            .windows
            .get(&front)
            .map(|x| x.parent)
            .filter(|p| *p != 0)
            .unwrap_or_else(|| self.win.desks.values().next().map_or(0, |d| d.root))
    }

    fn inside_clip(&self, at: [i32; 2]) -> [i32; 2] {
        let c = self.win.clip.unwrap_or([0, 0, user::WIDTH, user::HEIGHT]);
        [at[0].clamp(c[0], (c[2] - 1).max(c[0])), at[1].clamp(c[1], (c[3] - 1).max(c[1]))]
    }

    fn move_mouse(&mut self, m: &mut Machine, at: [i32; 2]) {
        let at = self.inside_clip(at);
        if at != self.win.cursor {
            self.arrive(m, None, Input::mouse(0, MOVE, at))
        }
    }

    fn shortcut(&mut self, m: &mut Machine, vk: u8) -> bool {
        if self.no_hot_keys() {
            return false;
        }
        let bit = |k: &[u8], b: u32| if k.iter().any(|k| self.is_down(*k)) { b } else { 0 };
        let held = bit(&[layout::ALT], 1) | bit(&[layout::CTRL], 2) | bit(&[layout::SHIFT], 4) | bit(&[0x5b, 0x5c], 8);
        let key = Layout::either_side(vk) as u32;
        let Some(k) = self.win.hot.iter().find(|k| k.vk == key && k.held & 0xf == held).cloned() else { return false };
        self.post_to(m, k.tid, k.hwnd, 0x312, k.id as u64, (k.vk << 16 | held) as u64)
    }

    /// The steps that turn an input into messages. `code` is passed to hooks: 0 (`HC_ACTION`) when
    /// the message is removed, 3 (`HC_NOREMOVE`) when it is only peeked at.
    pub fn input_steps(&mut self, m: &mut Machine, i: &Input, code: u32) -> Vec<Step> {
        match *i {
            Input::Key { vk, scan, down, typed, extra } => {
                vec![act(
                    window_step!(key),
                    &[vk as u64, scan as u64, down as u64, typed.map_or(0, |c| c as u64), extra],
                )]
            }
            Input::Mouse { window, msg, data, at, extra } => {
                let (root, at) = (self.desk_of_front(), if msg == MOVE { self.win.cursor } else { at });
                let h = if window != 0 { window } else { self.window_at(root, at) };
                vec![act(
                    window_step!(mouse),
                    &[h as u64, msg as u64, at[0] as u32 as u64, at[1] as u32 as u64, data as u64, extra, code as u64],
                )]
            }
            Input::Focus(h) => {
                let top = self.win.top_of(h);
                let mut s = vec![];
                if self.hands(m).active != top || self.win.front != top {
                    s = self.activate_steps(m, top, PLAIN)
                }
                let there = self.hands(m).focus;
                if !(h == top && there != 0 && self.win.under(there, top)) {
                    s.extend(self.focus_steps(m, h))
                }
                s
            }
            // EM_SETSEL
            Input::Select(h, all) => vec![num(h, 0xb1, if all { 0 } else { u32::MAX as u64 }, u64::MAX)],
            Input::Menu(h, id) => self.choose_in_bar(m, h, id),
            Input::Slide(h, at) => {
                let Some(x) = self.win.windows.get(&h) else { return vec![] };
                let tell = |what: u32| {
                    num(
                        x.parent,
                        0x114 + (x.style >> 1 & 1),
                        what as u64 | (at as u16 as u64 * (what != 8) as u64) << 16,
                        h as u64,
                    )
                };
                vec![num(h, 0x405, 1, at as u32 as u64), tell(5), tell(4), tell(8)]
            }
            Input::Ready(..) => vec![],
        }
    }

    pub fn message_hook(&mut self, m: &Machine, p: &Msg, code: u32) -> Option<Vec<Step>> {
        let hook = self.hook_step(m, wh::KEYBOARD, code, Hooked::Plain { wparam: p.wparam, lparam: p.lparam })?;
        let seen: Act = window_step!(|w, m, a| {
            let no = w.value(m) != 0;
            let q = w.queue(m);
            let is_it = |i: &Input| matches!(i, Input::Ready(p, ..) if [p.msg as u64, p.wparam, p.lparam] == a[1..4]);
            let Some(i) = q.input.iter().position(is_it) else { return Ok(()) };
            let Input::Ready(p, seen, _) = &mut q.input[i] else { return Ok(()) };
            *seen = a[0] as u8 + 1;
            if !no {
                return Ok(());
            }
            let p = p.clone();
            q.input.remove(i);
            // HCBT_KEYSKIPPED
            let s = w.hook_step(m, wh::CBT, 7, Hooked::Plain { wparam: p.wparam, lparam: p.lparam });
            w.next(m, s.into_iter().collect());
            Ok(())
        });
        Some(vec![hook, act(seen, &[code as u64, p.msg as u64, p.wparam, p.lparam])])
    }

    fn is_message(&mut self, m: &mut Machine, hwnd: u32, msg: u32, wparam: u64, lparam: u64, extra: u64, seen: u8) {
        let (time, at) = (self.ticks(m), self.win.cursor);
        let q = self.queue(m);
        let after = q.input.iter().take_while(|i| matches!(i, Input::Ready(..))).count();
        q.input.insert(after, Input::Ready(Msg { hwnd, msg, wparam, lparam, time, at, typed: 0, extra }, seen, None))
    }

    fn held_marks(&mut self, m: &Machine) -> u64 {
        let down = &self.hands(m).down;
        [(1, 1), (2, 2), (layout::SHIFT, 4), (layout::CTRL, 8), (4, 0x10), (5, 0x20), (6, 0x40)]
            .iter()
            .filter(|k| down.contains(&k.0))
            .map(|k| k.1)
            .sum()
    }
}

fn sided(vk: u8, scan: u16) -> u8 {
    match vk {
        layout::SHIFT => 0xa0 + (scan as u8 == 0x36) as u8,
        layout::CTRL | layout::ALT => 0xa0 + (vk - layout::SHIFT) * 2 + (scan >> 8 == 0xe0) as u8,
        k => k,
    }
}

fn extra_of(i: &Input) -> u64 {
    match i {
        Input::Key { extra, .. } | Input::Mouse { extra, .. } => *extra,
        _ => 0,
    }
}

fn button(msg: u32, data: u16) -> Option<(u8, bool)> {
    let vk = match (msg - MOVE).checked_sub(1)? / 3 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ if matches!(msg, X_DOWN | 0x20c) => 4 + data.clamp(1, 2) as u8,
        _ => return None,
    };
    Some((vk, msg % 3 == DOWN % 3))
}

fn hold(held: &mut BTreeSet<u8>, on: &mut BTreeSet<u8>, vk: u8, down: bool) {
    let both = Layout::either_side(vk);
    for k in std::iter::once(vk).chain((both != vk).then_some(both)) {
        if down {
            if held.insert(k) && !on.remove(&k) {
                on.insert(k);
            }
        } else if k == vk || !held.contains(&(vk ^ 1)) {
            held.remove(&k);
        }
    }
}

fn key(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (vk, down) = (a[0] as u8, a[2] != 0);
    let scan = w.whole_scan(m, vk, a[1] as u16);
    let both = Layout::either_side(vk);
    let h = w.hands(m);
    let (focus, active) = (h.focus, h.active);
    let (alt, ctrl, again) =
        (h.down.contains(&layout::ALT) || both == layout::ALT, h.down.contains(&layout::CTRL), h.down.contains(&vk));
    hold(&mut h.down, &mut h.on, sided(vk, scan), down);
    let to = if focus != 0 { focus } else { active };
    if to == 0 {
        return Ok(());
    }
    let system = focus == 0 || alt && !ctrl || vk == 0x79;
    let msg = 0x100 + !down as u32 + if system { 4 } else { 0 };
    let far = matches!(scan >> 8, 0xe0);
    let state = if down { (again as u32) << 30 } else { 3 << 30 };
    let bits = 1 | (scan as u32 & 0xff) << 16 | (far as u32) << 24 | ((system && alt) as u32) << 29 | state;
    w.is_message(m, to, msg, both as u64, bits as u64, a[4], 0);
    if let Some(Input::Ready(_, _, typed)) = w.queue(m).input.iter_mut().rfind(|i| matches!(i, Input::Ready(..))) {
        *typed = char::from_u32(a[3] as u32).filter(|_| a[3] != 0)
    }
    if vk == 0x70 && down {
        // WM_KEYF1
        w.post_to(m, m.tid(), to, 0x4d, 0, 0);
    }
    Ok(())
}

fn mouse(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (h, msg, at) = (a[0] as u32, a[1] as u32, [a[2] as u32 as i32, a[3] as u32 as i32]);
    if let Some((vk, down)) = button(msg, a[4] as u16) {
        let h = w.hands(m);
        hold(&mut h.down, &mut h.on, vk, down)
    }
    let wheel = matches!(msg, WHEEL | WHEEL_SIDE);
    let mut a = a;
    let capture = w.hands(m).capture;
    if capture != 0 && !wheel {
        (a[0], a[7]) = (capture as u64, 1);
        w.after_hook(m, window_step!(ready_for_capture), &a);
    } else if w.win.windows.contains_key(&h) {
        w.next(m, vec![num(h, 0x84, 0, point(at[0], at[1])), act(window_step!(part), &a)])
    }
    Ok(())
}

impl Windows {
    fn after_hook(&mut self, m: &mut Machine, rest: Act, a: &[u64; 8]) {
        self.set_value(m, 0);
        let hook = self.mouse_hook(m, wh::MOUSE, a[6] as u32, a);
        self.next(m, hook.into_iter().chain([act(rest, a)]).collect())
    }

    fn mouse_hook(&self, m: &Machine, kind: i32, code: u32, a: &[u64; 8]) -> Option<Step> {
        let b = Bytes::new()
            .u32(a[2] as u32)
            .u32(a[3] as u32)
            .u64(a[0])
            .u32(a[7] as u32)
            .u32(0)
            .u64(a[5])
            .u32((a[4] as u32) << 16)
            .u32(0)
            .0;
        self.hook_step(m, kind, code, Hooked::Mouse { wparam: a[1], data: b })
    }

    fn hook_refuses(&mut self, m: &mut Machine, a: &[u64; 8]) -> bool {
        let no = self.value(m) != 0;
        if no {
            // HCBT_CLICKSKIPPED
            let s = self.mouse_hook(m, wh::CBT, 6, a);
            self.next(m, s.into_iter().collect())
        }
        no
    }
}

fn ready_for_capture(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    if w.hook_refuses(m, &a) {
        return Ok(());
    }
    let c = w.win.windows.get(&(a[0] as u32)).map_or([0; 4], |x| x.client);
    let place = point((a[2] as i32).wrapping_sub(c[0]), (a[3] as i32).wrapping_sub(c[1]));
    let marks = w.held_marks(m) | (a[4] & 0xffff) << 16;
    w.is_message(m, a[0] as u32, a[1] as u32, marks, place, a[5], a[6] as u8 + 1);
    Ok(())
}

fn part(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (h, msg, at) = (a[0] as u32, a[1] as u32, [a[2] as u32 as i32, a[3] as u32 as i32]);
    let part = w.value(m) as u16 as i16;
    let part = w.button_at(m, h, at).filter(|_| part == trim::part::TITLE).unwrap_or(part);
    let mut a = a;
    a[7] = part as i32 as u32 as u64;
    if part == -1 {
        let (root, me) = (w.desk_of_front(), m.tid());
        let all = w.windows_at(root, at);
        let below =
            all.iter().skip_while(|o| **o != h).skip(1).find(|o| w.win.windows.get(o).is_some_and(|o| o.tid == me));
        let Some(next) = below else { return Ok(()) };
        a[0] = *next as u64;
        return mouse(w, m, a);
    }
    let off = |h: u32| w.win.windows.get(&h).is_some_and(|x| x.style & DISABLED != 0);
    if off(h) || off(w.win.top_of(h)) {
        w.next(m, vec![num(h, 0x20, h as u64, point(-2, msg as i32))]);
        return Ok(());
    }
    if matches!(msg, WHEEL | WHEEL_SIDE) {
        let marks = w.held_marks(m) | (a[4] & 0xffff) << 16;
        w.is_message(m, h, msg, marks, point(at[0], at[1]), a[5], 0);
        return Ok(());
    }
    if msg == MOVE {
        w.leaves(m, h, part);
        w.rests(m, h, at)
    }
    w.after_hook(m, window_step!(goes_to_window), &a);
    Ok(())
}

fn goes_to_window(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    if w.hook_refuses(m, &a) {
        return Ok(());
    }
    let (h, msg, at, part) = (a[0] as u32, a[1] as u32, [a[2] as u32 as i32, a[3] as u32 as i32], a[7] as u32 as i32);
    let Some(x) = w.win.windows.get(&h).cloned() else { return Ok(()) };
    let (top, me) = (w.win.top_of(h), m.tid());
    let mut steps = vec![];
    if button(msg, a[4] as u16).is_some_and(|b| b.1) {
        let mut c = x;
        while c.style & CHILD != 0 && c.ex & EX_NOPARENTNOTIFY == 0 {
            let Some(p) = w.win.windows.get(&c.parent).filter(|p| p.tid == me).cloned() else { break };
            steps.push(num(
                p.hwnd,
                0x210,
                msg as u64,
                point(at[0].wrapping_sub(p.client[0]), at[1].wrapping_sub(p.client[1])),
            ));
            c = p
        }
        if w.hands(m).active != top || w.win.front != top {
            let answer: Act = window_step!(|w, m, a| {
                let v = w.value(m) as u32;
                // MA_NOACTIVATE and MA_NOACTIVATEANDEAT
                if !matches!(v, 3 | 4) {
                    let s = w.activate_steps(m, a[0] as u32, CLICK);
                    w.next(m, s)
                }
                w.queue(m).eaten = matches!(v, 2 | 4);
                Ok(())
            });
            steps.extend([num(h, 0x21, top as u64, point(part, msg as i32)), act(answer, &[top as u64])])
        }
    }
    steps.extend([num(h, 0x20, h as u64, point(part, msg as i32)), act(window_step!(is_ready), &a)]);
    w.next(m, steps);
    Ok(())
}

fn is_ready(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (h, msg, at, part) = (a[0] as u32, a[1] as u32, [a[2] as u32 as i32, a[3] as u32 as i32], a[7] as u32 as i32);
    let Some(c) = w.win.windows.get(&h).map(|x| x.client) else { return Ok(()) };
    if std::mem::take(&mut w.queue(m).eaten) {
        return Ok(());
    }
    let class = w.win.class_of(h).map_or(0, |c| c.style);
    let now = w.ticks(m);
    let mut sent = msg;
    if button(msg, a[4] as u16).is_some_and(|b| b.1) {
        let click = &mut w.hands(m).click;
        let again = click.is_some_and(|c| c.0 == h && c.1 == msg && now.wrapping_sub(c.2) <= DOUBLE && near(c.3, at));
        *click = if again { None } else { Some((h, msg, now, at)) };
        if again && (class & DOUBLE_CLICKS != 0 || part != 1) {
            sent += 2
        }
    }
    let marks = w.held_marks(m) | (a[4] & 0xffff) << 16;
    let seen = a[6] as u8 + 1;
    if part == 1 {
        w.is_message(m, h, sent, marks, point(at[0].wrapping_sub(c[0]), at[1].wrapping_sub(c[1])), a[5], seen)
    } else {
        w.is_message(m, h, sent - 0x160, part as u16 as u64 | marks & !0xffff, point(at[0], at[1]), a[5], seen)
    }
    Ok(())
}

impl Windows {
    fn leaves(&mut self, m: &mut Machine, h: u32, part: i16) {
        let Some(t) = self.hands(m).track.clone().filter(|t| t.how & tme::LEAVE != 0) else { return };
        if t.hwnd == h && (t.how & tme::FRAME != 0) == (part != 1) {
            return;
        }
        self.hands(m).track = None;
        self.win().timers.retain(|x| !(x.system && x.id == HOVER && x.hwnd == t.hwnd));
        self.post_to(m, m.tid(), t.hwnd, if t.how & tme::FRAME != 0 { 0x2a2 } else { 0x2a3 }, 0, 0);
    }

    fn rests(&mut self, m: &mut Machine, h: u32, at: [i32; 2]) {
        let Some(t) =
            self.hands(m).track.as_mut().filter(|t| t.hwnd == h && t.how & tme::HOVER != 0 && !near(t.at, at))
        else {
            return;
        };
        t.at = at;
        let wait = t.wait;
        self.win().timers.retain(|x| !(x.system && x.id == HOVER && x.hwnd == h));
        self.system_timer(m, h, HOVER, wait)
    }

    pub fn has_rested(&mut self, m: &mut Machine, p: &Msg) -> bool {
        if p.msg != 0x118 || p.wparam != HOVER {
            return false;
        }
        self.win().timers.retain(|x| !(x.system && x.id == HOVER && x.hwnd == p.hwnd));
        let Some(t) = self.hands(m).track.as_mut().filter(|t| t.hwnd == p.hwnd && t.how & tme::HOVER != 0) else {
            return true;
        };
        t.how &= !tme::HOVER;
        let (how, at) = (t.how, t.at);
        if how & tme::LEAVE == 0 {
            self.hands(m).track = None
        }
        let marks = self.held_marks(m);
        let c = self.win.windows.get(&p.hwnd).map_or([0; 4], |x| x.client);
        if how & tme::FRAME != 0 {
            self.post_to(m, m.tid(), p.hwnd, 0x2a0, 2, point(at[0], at[1]));
        } else {
            self.post_to(m, m.tid(), p.hwnd, 0x2a1, marks, point(at[0].wrapping_sub(c[0]), at[1].wrapping_sub(c[1])));
        }
        true
    }
}

fn track(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let b = m.cpu.read_vec(a[0], 24)?;
    let d = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    if d(0) != 24 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let how = d(4);
    if how & tme::QUERY != 0 {
        let t = w.hands(m).track.clone();
        let (how, h, wait) = t.map_or((0, 0, 0), |t| (t.how, t.hwnd, t.wait));
        m.cpu.write(a[0], &Bytes::new().u32(24).u32(how).u64(h as u64).u32(wait).u32(0).0)?;
        return Err(Out::Raw(1));
    }
    if how & !(tme::HOVER | tme::LEAVE | tme::FRAME | tme::CANCEL) != 0 {
        return station::fail(w, m, station::INVALID_FLAGS);
    }
    let h = w.hwnd(m, d(8) as u64)?;
    let kinds = how & (tme::HOVER | tme::LEAVE);
    if how & tme::CANCEL != 0 {
        let gone = w.hands(m).track.as_mut().filter(|t| t.hwnd == h).map(|t| {
            t.how &= !kinds;
            t.how & (tme::HOVER | tme::LEAVE) == 0
        });
        if gone == Some(true) {
            w.hands(m).track = None
        }
        if kinds & tme::HOVER != 0 {
            w.win().timers.retain(|x| !(x.system && x.id == HOVER && x.hwnd == h))
        }
        return Err(Out::Raw(1));
    }
    let (root, at) = (w.desk_of(m).root, w.win.cursor);
    let c = w.win.windows[&h].client;
    let inside = at[0] >= c[0] && at[0] < c[2] && at[1] >= c[1] && at[1] < c[3];
    if w.window_at(root, at) != h || inside == (how & tme::FRAME != 0) {
        if kinds & tme::LEAVE != 0 {
            w.post_to(m, m.tid(), h, if how & tme::FRAME != 0 { 0x2a2 } else { 0x2a3 }, 0, 0);
        }
        return Err(Out::Raw(1));
    }
    let wait = if matches!(d(16), 0 | u32::MAX) { REST } else { d(16) };
    let old =
        w.hands(m).track.take().filter(|t| t.hwnd == h && t.how & tme::FRAME == how & tme::FRAME).map_or(0, |t| t.how);
    w.hands(m).track = Some(Track { hwnd: h, how: old | how, wait, at });
    if kinds & tme::HOVER != 0 {
        w.win().timers.retain(|x| !(x.system && x.id == HOVER && x.hwnd == h));
        w.system_timer(m, h, HOVER, wait)
    }
    Err(Out::Raw(1))
}

fn translate(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let p = Msg::read(m, a[0])?;
    let system = match p.msg {
        0x100 => false,
        0x104 => true,
        0x101 | 0x105 => return Err(Out::Raw(1)),
        _ => return Err(Out::Raw(0)),
    };
    w.translate_key(m, &p, system);
    Err(Out::Raw(1))
}

impl Windows {
    pub fn translate_key(&mut self, m: &mut Machine, p: &Msg, system: bool) {
        let k = p.wparam as u8;
        let typed = self.queue(m).typed.filter(|t| t.0 == k).map(|t| t.1);
        let l = self.layout(m);
        let given = match typed {
            Some(c) => Given::Chars(c.encode_utf16(&mut [0; 2]).to_vec()),
            None => {
                let h = self.hands(m);
                l.given(k, |k| h.down.contains(&k), |k| h.on.contains(&k))
            }
        };
        let (chars, count) = self.after_accent(m, &l, given, false);
        let kind = if system { 0x106 } else { 0x102 } + (count < 0) as u32;
        for c in chars {
            self.post_to(m, m.tid(), p.hwnd, kind, c as u64, p.lparam);
            self.win().typed += 1;
            let n = self.win.typed;
            if let Some(p) = self.queue(m).posted.back_mut() {
                p.typed = n
            }
        }
    }

    pub fn key_state(&mut self, m: &Machine, k: u8) -> u64 {
        let h = self.hands(m);
        (if h.down.contains(&k) { 0xffff_ff80 } else { 0 }) | h.on.contains(&k) as u64
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserTranslateMessage", translate),
    ("UserSendInput", send_input),
    ("UserGetKeyState", |w, m, a| Err(Out::Raw(w.key_state(m, a[0] as u8)))),
    ("UserGetAsyncKeyState", |w, _, a| {
        let k = a[0] as u8;
        let hit = w.win().hit.remove(&k) as u64;
        Err(Out::Raw(if w.is_down(k) { 0xffff_8000 } else { 0 } | hit))
    }),
    ("UserGetKeyboardState", |w, m, a| {
        let h = w.hands(m);
        let b: Vec<u8> = (0..=255).map(|k| (h.down.contains(&k) as u8) << 7 | h.on.contains(&k) as u8).collect();
        m.cpu.write(a[0], &b)?;
        Err(Out::Raw(1))
    }),
    ("UserSetKeyboardState", |w, m, a| {
        let Ok(b) = m.cpu.read_vec(a[0], 256) else { return station::fail(w, m, 998) };
        let with = |bit: u8| (0..=255u8).filter(|k| b[*k as usize] & bit != 0).collect();
        let h = w.hands(m);
        (h.down, h.on) = (with(0x80), with(1));
        Err(Out::Raw(1))
    }),
    ("UserTrackMouseEvent", track),
    ("UserRegisterHotKey", |w, m, a| {
        let hwnd = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
        if hwnd != 0 && w.win.windows[&hwnd].tid != m.tid() {
            return station::fail(w, m, 1408);
        }
        let (id, held, vk) = (a[1] as u32, a[2] as u32, a[3] as u32);
        if held & !0x400f != 0 {
            return station::fail(w, m, station::INVALID_FLAGS);
        }
        let s = w.win();
        if s.hot.iter().any(|k| k.vk == vk && k.held & 0xf == held & 0xf) {
            return station::fail(w, m, TAKEN);
        }
        s.hot.push(HotKey { hwnd, tid: m.tid(), id, held, vk });
        w.queue(m);
        Err(Out::Raw(1))
    }),
    ("UserUnregisterHotKey", |w, m, a| {
        let hwnd = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
        let (tid, id, before) = (m.tid(), a[1] as u32, w.win.hot.len());
        w.win().hot.retain(|k| !(k.hwnd == hwnd && k.id == id && k.tid == tid));
        if w.win.hot.len() == before {
            return station::fail(w, m, 1419);
        }
        Err(Out::Raw(1))
    }),
    ("UserGetCursorPos", |w, m, a| {
        let at = w.win.cursor;
        if m.cpu.write(a[0], &Bytes::new().u32(at[0] as u32).u32(at[1] as u32).0).is_err() {
            return station::fail(w, m, 998);
        }
        Err(Out::Raw(1))
    }),
    ("UserSetCursorPos", |w, m, a| {
        w.move_mouse(m, [a[0] as i32, a[1] as i32]);
        Err(Out::Raw(1))
    }),
    ("UserClipCursor", |w, m, a| {
        let all: Rect = [0, 0, user::WIDTH, user::HEIGHT];
        w.win().clip = if a[0] == 0 { None } else { win::both(&read_rect(m, a[0])?, &all) };
        let at = w.win.cursor;
        w.move_mouse(m, at);
        Err(Out::Raw(1))
    }),
    ("UserGetClipCursor", |w, m, a| {
        let r = w.win.clip.unwrap_or([0, 0, user::WIDTH, user::HEIGHT]);
        m.cpu.write(a[0], &rect_bytes(&r))?;
        Err(Out::Raw(1))
    }),
    ("UserBlockInput", |w, m, _| station::fail(w, m, station::DENIED)),
    ("UserGetDoubleClickTime", |_, _, _| Err(Out::Raw(DOUBLE as u64))),
    ("UserSetDoubleClickTime", |w, m, _| {
        w.interactive(m)?;
        w.partial(m, "the double-click time stays unchanged");
        Err(Out::Raw(1))
    }),
    ("UserSwapMouseButton", |_, _, _| Err(Out::Raw(0))),
];

fn send_input(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let n = a[0] as u32;
    if n == 0 || n > 10_000 || a[2] as u32 != 40 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let mut all = vec![];
    let mut cursor = w.win.cursor;
    for i in 0..n as u64 {
        let b = m.cpu.read_vec(a[1] + i * 40, 40)?;
        let word = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let d = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let extra = u64::from_le_bytes(b[32..40].try_into().unwrap());
        match d(0) {
            0 => {
                let (x, y, data, flags) = (d(8) as i32, d(12) as i32, d(16) as u16, d(20));
                if flags & 1 != 0 {
                    let part = |v: i32, all: i32| ((v as i64 * all as i64 + 0x8000) / 0x1_0000) as i32;
                    let at = if flags & 0x8000 != 0 {
                        [part(x, user::WIDTH), part(y, user::HEIGHT)]
                    } else {
                        [cursor[0].wrapping_add(x), cursor[1].wrapping_add(y)]
                    };
                    cursor = w.inside_clip(at);
                    all.push(Input::Mouse { window: 0, msg: MOVE, data: 0, at: cursor, extra })
                }
                const PARTS: [(u32, u32); 10] = [
                    (2, DOWN),
                    (4, UP),
                    (8, 0x204),
                    (0x10, 0x205),
                    (0x20, 0x207),
                    (0x40, 0x208),
                    (0x80, X_DOWN),
                    (0x100, 0x20c),
                    (0x800, WHEEL),
                    (0x1000, WHEEL_SIDE),
                ];
                for (_, msg) in PARTS.iter().filter(|p| flags & p.0 != 0) {
                    all.push(Input::Mouse {
                        window: 0,
                        msg: *msg,
                        data: if *msg >= WHEEL { data } else { 0 },
                        at: cursor,
                        extra,
                    })
                }
            }
            1 => {
                let (vk, scan, flags) = (word(8), word(10), d(12));
                let down = flags & 2 == 0;
                all.push(if flags & 4 != 0 {
                    Input::Key { vk: PACKET, scan, down, typed: char::from_u32(scan as u32), extra }
                } else {
                    let far = if flags & 1 != 0 { 0xe000 } else { 0 };
                    let (scan, vk) = if flags & 8 != 0 {
                        let s = scan & 0xff | far;
                        (s, w.layout(m).key_of(s as u32))
                    } else {
                        (if scan & 0xff != 0 { scan & 0xff | far } else { 0 }, vk as u8)
                    };
                    Input::Key { vk, scan, down, typed: None, extra }
                })
            }
            _ => {}
        }
    }
    w.come(m, m.tid(), None, all);
    w.run_steps(m, vec![act(window_step!(hooks_have_seen), &[n as u64])])
}

fn hooks_have_seen(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    if w.has_sent(m) {
        w.next(m, vec![act(window_step!(msg::take_sent), &[]), act(window_step!(hooks_have_seen), &a)]);
        return Ok(());
    }
    let me = m.tid();
    let inside = !w.queue(m).hooks.is_empty();
    if let Some((_, until)) = w.win.held_up.filter(|_| !inside && w.win.coming.iter().any(|c| c.from == me)) {
        let count = w.queue(m).count;
        return Err(w.sleep(
            m,
            sync::Kind::Again(sync::Cond::Queue(me, count)),
            false,
            Some(until),
            "a global input hook".into(),
        ));
    }
    w.set_value(m, a[0]);
    Ok(())
}
