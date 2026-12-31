//! The desktop as seen from outside: windows as text, and the actions a user could take. An action
//! becomes input in the queue of the thread that owns the window, which turns it into messages in
//! the order a real desktop does.

use super::ask::{self, control, Control, Inners};
use super::input::{Input, DOWN, PACKET, UP};
use super::layout::{self, Layout};
use super::paint::{Drawn, Place};
use super::sync::{Cond, Kind};
use super::win::{style::*, Rect};
use super::*;
use crate::machine::Os;
use pretend_keep::Keep;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pane {
    pub hwnd: u32,
    pub class: String,
    pub id: i64,
    pub text: String,
    pub visible: bool,
    pub enabled: bool,
    pub focused: bool,
    pub front: bool,
    pub default: bool,
    pub password: bool,
    pub checked: Option<Check>,
    pub entries: Vec<String>,
    pub chosen: Vec<u32>,
    pub range: Option<[i32; 3]>,
    pub rect: Rect,
    pub pid: u32,
    pub tid: u32,
    pub proc: u64,
    pub dialog: u64,
    pub owner: u32,
    pub menu: Vec<Entry>,
    pub drawn: Vec<Drawn>,
    pub children: Vec<Pane>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    No,
    Yes,
    Between,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: u32,
    pub text: String,
    pub enabled: bool,
    pub checked: bool,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Act {
    Type {
        window: u32,
        text: String,
        add: bool,
    },
    /// A left click in the middle of the window or at a place inside it. With `window` 0 the place
    /// is in screen coordinates.
    Click {
        window: u32,
        at: Option<[i32; 2]>,
    },
    Choose {
        window: u32,
        entry: u32,
    },
    Menu {
        window: u32,
        id: u32,
    },
    Key {
        window: u32,
        key: String,
    },
    Close {
        window: u32,
    },
}

/// Lists all windows. A copy of the machine is asked, because only a window knows its content and
/// looking must not change the state.
pub fn list(m: &mut Machine) -> Vec<Pane> {
    let Os::Windows(w) = &m.sys.os else { return vec![] };
    if w.win.windows.is_empty() {
        return vec![];
    }
    let inner = ask::ask_all(m);
    m.with_os(|os, m| if let Os::Windows(w) = os { Arc::make_mut(w).screen(m, &inner) } else { vec![] })
}

pub fn waits_for_user(m: &mut Machine) -> Option<String> {
    let Os::Windows(w) = &m.sys.os else { return None };
    let tids = w.idle();
    if tids.is_empty() || w.win.asking {
        return None;
    }
    let mut all = w.open_menus(&tids);
    all.extend(list(m).iter().filter(|p| p.visible && p.enabled && tids.contains(&p.tid)).map(line));
    if all.is_empty() {
        return Some(format!("waits for a message, but no window is visible (thread {})", tids[0]));
    }
    Some(format!("waits for the user: {}", all.join("; ")))
}

#[derive(Clone, Default, Keep)]
pub struct Quiet {
    seen: u64,
    events: u64,
    since: u64,
    alone: u64,
    ticks: u32,
    told: u32,
}

/// Detects a program that waits for the user although a clock or a blinking cursor keeps it busy.
/// Each report doubles the time until the next one.
pub fn only_ticks(m: &mut Machine) -> Option<String> {
    const SECOND: u64 = 1_000_000_000;
    let Os::Windows(w) = &m.sys.os else { return None };
    if w.win.windows.is_empty() || w.win.asking {
        return None;
    }
    let tids = w.idle();
    let can = |x: &win::Window| {
        x.style & (VISIBLE | CHILD | DISABLED) == VISIBLE && tids.contains(&x.tid) && x.rect[2] > x.rect[0]
    };
    if !w.win.windows.values().any(can) {
        return None;
    }
    let (now, log) = (m.now(), &m.sys.log);
    let events = log.len() - log.calls.iter().sum::<u64>();
    let seen = w.appearance();
    let mut q = w.win.quiet.clone();
    if q.events != events || q.alone == 0 {
        (q.events, q.alone, q.told) = (events, now, 0)
    }
    if q.seen != seen || q.alone == now {
        (q.seen, q.since, q.ticks) = (seen, now, 0)
    }
    q.ticks += 1;
    let times = 1 << q.told.min(20);
    let still = q.ticks >= 10 && now - q.since >= 10 * SECOND * times;
    let stop = still || now - q.alone >= 180 * SECOND * times;
    if stop {
        (q.told, q.since, q.alone, q.ticks) = (q.told + 1, now, now, 0)
    }
    if let Os::Windows(w) = &mut m.sys.os {
        Arc::make_mut(w).win().quiet = q
    }
    if !stop {
        return None;
    }
    let who = waits_for_user(m)?;
    let Os::Windows(w) = &m.sys.os else { return None };
    let never = tids.iter().any(|t| w.win.queues.get(t).is_some_and(|q| q.draws_never()));
    Some(format!(
        "{who}, {}",
        if still && never {
            UNDRAWN
        } else if still {
            TICKS
        } else {
            CHANGES
        }
    ))
}

pub const TICKS: &str = "timers wake it repeatedly, but nothing changes";
pub const UNDRAWN: &str = "it is repeatedly told to draw its window, but never reports that it has";
pub const CHANGES: &str = "timers keep it busy, but only its own windows change";

/// Finds a window by handle (`0x..`), control id or text. The foreground window and visible windows
/// take precedence.
pub fn find(all: &[Pane], what: &str) -> Option<u32> {
    fn every<'a>(p: &'a Pane, out: &mut Vec<&'a Pane>) {
        out.push(p);
        p.children.iter().for_each(|c| every(c, out))
    }
    let mut list = vec![];
    all.iter().for_each(|p| {
        let from = list.len();
        every(p, &mut list);
        if p.front {
            list.rotate_left(from)
        }
    });
    list.sort_by_key(|p| !p.visible);
    let handle = what.strip_prefix("0x").and_then(|h| u32::from_str_radix(h, 16).ok());
    let id = what.parse::<i64>().ok();
    let plain = |t: &str| t.replace('&', "").trim().to_lowercase();
    let hit =
        |p: &&&Pane| if handle.is_some() { handle == Some(p.hwnd) } else { id.is_some_and(|i| i != 0 && i == p.id) };
    let text = || list.iter().find(|p| plain(&p.text) == plain(what));
    list.iter().find(hit).or_else(text).map(|p| p.hwnd)
}

pub fn find_drawn(all: &[Pane], what: &str) -> Option<(u32, [i32; 2])> {
    fn every<'a>(p: &'a Pane, out: &mut Vec<(&'a Pane, &'a Drawn)>) {
        if p.visible {
            out.extend(p.drawn.iter().map(|d| (p, d)));
            p.children.iter().for_each(|c| every(c, out))
        }
    }
    let mut list = vec![];
    all.iter().for_each(|p| every(p, &mut list));
    let what = simple(what);
    if what.is_empty() {
        return None;
    }
    let same = list.iter().find(|(_, d)| simple(&d.text) == what);
    let mut parts = list.iter().filter(|(_, d)| simple(&d.text).contains(&what));
    let part = parts.next().filter(|_| parts.next().is_none());
    same.or(part).map(|(p, d)| (p.hwnd, [d.rect[0].midpoint(d.rect[2]), d.rect[1].midpoint(d.rect[3])]))
}

pub fn act_on(m: &mut Machine, a: &Act) -> Result<(), String> {
    m.with_os(|os, m| {
        if let Os::Windows(w) = os {
            Arc::make_mut(w).act(m, a)
        } else {
            Err("the emulated machine has no windows".into())
        }
    })
}

pub fn line(p: &Pane) -> String {
    let mut parts = vec![];
    fn inside(p: &Pane, out: &mut Vec<String>) {
        for c in p.children.iter().filter(|c| c.visible) {
            if out.len() >= 30 {
                return;
            }
            let id = if c.id != 0 { format!(" {}", c.id) } else { String::new() };
            let mut notes = vec![];
            let mut note = |yes: bool, t: &'static str| {
                if yes {
                    notes.push(t)
                }
            };
            note(!c.enabled, "disabled");
            note(c.default, "default");
            note(c.password, "password");
            note(c.checked == Some(Check::Yes), "checked");
            note(c.checked == Some(Check::Between), "half checked");
            note(c.focused, "has the keys");
            let place = c.range.map(|r| range_text(&r));
            notes.extend(place.as_deref());
            let notes = if notes.is_empty() { String::new() } else { format!(" ({})", notes.join(", ")) };
            out.push(format!("{}{id} \"{}\"{notes}", c.class, short(&c.text)));
            inside(c, out)
        }
    }
    inside(p, &mut parts);
    let mut read = vec![];
    fn texts<'a>(p: &'a Pane, out: &mut Vec<&'a str>) {
        out.extend(p.drawn.iter().map(|d| &*d.text));
        p.children.iter().filter(|c| c.visible).for_each(|c| texts(c, out))
    }
    texts(p, &mut read);
    if !read.is_empty() {
        let t: Vec<String> = read.iter().take(20).map(|t| format!("\"{}\"", short(t))).collect();
        parts.push(format!("drawn {}{}", t.join(" "), if read.len() > 20 { " ..." } else { "" }))
    }
    let what = if parts.is_empty() { String::new() } else { format!(": {}", parts.join(", ")) };
    format!("window {:#x} \"{}\" ({}){what}", p.hwnd, short(&p.text), p.class)
}

pub fn range_text(r: &[i32; 3]) -> String {
    format!("stands at {}, from {} to {}", r[0], r[1], r[2])
}

fn simple(t: &str) -> String {
    t.chars().filter(|c| !c.is_whitespace() && *c != '&').flat_map(char::to_lowercase).collect()
}

fn short(t: &str) -> String {
    let one = t.replace(['\r', '\n'], " ");
    if one.chars().count() > 120 {
        one.chars().take(117).chain("...".chars()).collect()
    } else {
        one
    }
}

impl Windows {
    fn screen(&mut self, m: &mut Machine, known: &Inners) -> Vec<Pane> {
        let roots: Vec<u32> = self.win.desks.values().map(|d| d.root).collect();
        let mut tops: Vec<u32> =
            roots.iter().filter_map(|r| self.win.windows.get(r)).flat_map(|r| r.children.clone()).collect();
        tops.retain(|h| {
            let Some(x) = self.win.windows.get(h) else { return false };
            x.fnid != menu_loop::FNID && x.console.is_none() && (self.win.visible(*h) || !self.of_ime(x.tid, *h))
        });
        tops.sort_by_key(|h| !self.win.visible(*h));
        tops.into_iter().filter_map(|h| self.pane(m, h, 0, known)).collect()
    }

    fn pane(&mut self, m: &mut Machine, h: u32, deep: u32, known: &Inners) -> Option<Pane> {
        let x = self.win.windows.get(&h).filter(|_| deep < 100)?.clone();
        let class = self.win.class_of(h).map_or(String::new(), |c| c.name.to_string());
        let child = x.style & CHILD != 0;
        let kind = control(&x, &class);
        let inner = known.get(&h).cloned().unwrap_or_default();
        let focused = self.see_hands(x.tid).is_some_and(|q| q.focus == h);
        let dialog = if x.dialog && x.extra_at != 0 { self.dialog_function(m, &x) } else { 0 };
        let children = x.children.iter().filter_map(|c| self.pane(m, *c, deep + 1, known)).collect();
        let text = inner.text.unwrap_or_else(|| x.text.as_deref().unwrap_or("").to_string());
        let password = kind == Control::Edit && x.style & 0x20 != 0;
        let mut drawn = if password { vec![] } else { self.draw.texts.lines(Place::Window(h)) };
        if !drawn.is_empty() {
            let said: Vec<String> = inner.entries.iter().chain([&text]).map(|t| simple(t)).collect();
            drawn.retain(|d| !said.iter().any(|s| s.contains(&simple(&d.text))))
        }
        Some(Pane {
            hwnd: h,
            id: if child { x.id as u32 as i32 as i64 } else { 0 },
            text,
            visible: self.win.visible(h),
            enabled: x.style & DISABLED == 0,
            focused,
            front: !child && self.win.front == h,
            default: kind == Control::Button && x.style & 0xf == 1,
            password,
            checked: inner.checked,
            entries: inner.entries,
            chosen: inner.chosen,
            range: inner.range,
            rect: x.rect,
            pid: x.pid,
            tid: x.tid,
            proc: x.proc,
            dialog,
            owner: x.owner,
            menu: if child { inner.tools } else { self.entries(x.menu, 0) },
            drawn,
            children,
            class,
        })
    }

    pub fn entries(&self, menu: u32, deep: u32) -> Vec<Entry> {
        let Some(x) = self.win.menus.get(&menu).filter(|_| deep < 25) else { return vec![] };
        let one = |i: &menu::Item| Entry {
            id: if i.sub != 0 && i.id == i.sub { 0 } else { i.id },
            text: i.text.as_deref().unwrap_or("").to_string(),
            enabled: i.usable(),
            checked: i.checked(),
            entries: self.entries(i.sub, deep + 1),
        };
        x.items.iter().map(one).collect()
    }

    fn appearance(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::hash::DefaultHasher::new();
        for x in self.win.windows.values() {
            (x.hwnd, x.style, x.rect, &x.text).hash(&mut h)
        }
        for (_, l) in self.draw.texts.in_windows() {
            l.iter().for_each(|d| (d.rect, &d.text).hash(&mut h))
        }
        self.win.front.hash(&mut h);
        h.finish()
    }

    fn idle(&self) -> Vec<u32> {
        let waits = |t: &&Task| {
            let on = t.wait.as_ref().map(|w| &w.kind);
            matches!(on, Some(Kind::Again(Cond::Queue(..) | Cond::Either(..)))) && !t.frames.iter().any(|f| f.sending())
        };
        self.tasks.values().filter(|t| !t.ended).filter(waits).map(|t| t.tid).collect()
    }

    fn open_menus(&self, tids: &[u32]) -> Vec<String> {
        let menus = tids.iter().filter_map(|t| self.win.queues.get(t)?.open_menu.as_ref()?.levels.first());
        let one = |l: &menu_loop::Level| {
            let all = self.entries(l.menu, 0);
            let texts: Vec<String> = all
                .iter()
                .filter(|e| e.enabled && !e.text.is_empty())
                .map(|e| format!("{} \"{}\"", e.id, e.text))
                .collect();
            format!("an open menu with {}", texts.join(", "))
        };
        menus.map(one).collect()
    }

    pub fn act(&mut self, m: &mut Machine, a: &Act) -> Result<(), String> {
        let (window, needs_enabled) = match a {
            Act::Type { window, .. } | Act::Click { window, .. } | Act::Choose { window, .. } => (*window, true),
            Act::Menu { window, .. } | Act::Key { window, .. } | Act::Close { window } => (*window, false),
        };
        if let Act::Click { window: 0, at: Some(at) } = a {
            let h = self.window_at(self.desk_of_front(), *at);
            let Some(tid) = self.win.windows.get(&h).filter(|x| x.parent != 0).map(|x| x.tid) else {
                return Err(format!("there is no window at {}, {} on the screen", at[0], at[1]));
            };
            self.queue_input(m, tid, [DOWN, UP].map(|msg| Input::mouse(0, msg, *at)).into());
            return Ok(());
        }
        let h = if window == 0 { self.win.front } else { window };
        let Some(x) = self.window(h as u64).cloned() else {
            return Err(if window == 0 {
                "no window is in the foreground".into()
            } else {
                format!("there is no window {window:#x}")
            });
        };
        let h = x.hwnd;
        let top = self.win.top_of(h);
        if !self.win.visible(h) {
            return Err(format!("window {h:#x} is not visible"));
        }
        let off = |w: &Windows, h: u32| w.win.windows.get(&h).is_some_and(|x| x.style & DISABLED != 0);
        let open = self.win.queues.get(&x.tid).and_then(|q| q.open_menu.as_ref()?.levels.first()).map(|l| l.menu);
        let early = self.win.queues.get(&x.tid).is_some_and(|q| !q.input.is_empty());
        if off(self, top) && !early {
            let other = self.win.windows.values().find(|o| o.owner == top && o.style & VISIBLE != 0).map(|o| o.hwnd);
            return Err(match other {
                Some(o) => format!("window {top:#x} is blocked by the window {o:#x}, which has to be handled first"),
                None => format!("window {top:#x} is disabled"),
            });
        }
        if needs_enabled && !early && off(self, h) {
            return Err(format!("window {h:#x} is disabled"));
        }
        let keys = self.layout_by(m, 0);
        let mut input = vec![];
        match a {
            Act::Type { text, add, .. } => {
                let to = self.edit_inside(h);
                input.push(Input::Focus(to));
                if self.control(to) == Control::Edit {
                    input.push(Input::Select(to, !add))
                }
                if text.is_empty() && !add {
                    input.extend(press(0x2e))
                }
                input.extend(text.replace("\r\n", "\n").chars().flat_map(|c| type_char(&keys, c)))
            }
            Act::Click { at, .. } => {
                let c = x.client;
                let place = match at {
                    Some([dx, dy]) => [c[0].wrapping_add(*dx), c[1].wrapping_add(*dy)],
                    None => [c[0].midpoint(c[2]), c[1].midpoint(c[3])],
                };
                input.extend([DOWN, UP].map(|msg| Input::mouse(h, msg, place)))
            }
            Act::Choose { entry, .. } if self.control(h) == Control::Slider => {
                input.extend([Input::Focus(h), Input::Slide(h, *entry as i32)])
            }
            Act::Choose { entry, .. } => {
                if *entry > 10_000 {
                    return Err(format!("entry {entry} is too far down in the list"));
                }
                input.push(Input::Focus(h));
                input.extend(press(0x24));
                (0..*entry).for_each(|_| input.extend(press(0x28)))
            }
            Act::Menu { id, .. } if self.control(h) == Control::Tools => {
                self.post_to(m, x.tid, x.parent, 0x111, *id as u64 & 0xffff, h as u64);
                return Ok(());
            }
            Act::Menu { id, .. } => {
                let menu = open.unwrap_or(self.win.windows[&top].menu);
                let Some((menu, i)) = self.find_item(menu, *id, false, 0) else {
                    return Err(format!("there is no entry {id} in the menu of window {top:#x}"));
                };
                if !self.win.menus[&menu].items[i].usable() {
                    return Err(format!("entry {id} is disabled"));
                }
                if open.is_some() {
                    self.queue_input(m, x.tid, vec![]);
                    if let Some(o) = self.win().queues.get_mut(&x.tid).and_then(|q| q.open_menu.as_mut()) {
                        o.choice = Some(*id)
                    }
                    return Ok(());
                }
                input.push(Input::Menu(top, *id))
            }
            Act::Key { key, .. } => {
                let keys = key_names(&keys, key)?;
                if h != top || self.win.front != top {
                    input.push(Input::Focus(h))
                }
                input.extend(keys)
            }
            Act::Close { window: 0 } if early => input.extend(key_names(&keys, "Alt+F4")?),
            Act::Close { .. } => {
                self.post_to(m, x.tid, top, 0x112, 0xf060, 0);
                return Ok(());
            }
        }
        self.queue_input(m, x.tid, input);
        Ok(())
    }

    fn queue_input(&mut self, m: &mut Machine, tid: u32, input: Vec<Input>) {
        self.win().quiet = Quiet::default();
        self.come(m, 0, Some(tid), input);
        self.bump(m, tid, 0)
    }

    fn edit_inside(&self, h: u32) -> u32 {
        let is_edit = |h: &u32| self.control(*h) == Control::Edit;
        if is_edit(&h) {
            return h;
        }
        self.win.below(h).into_iter().find(is_edit).unwrap_or(h)
    }

    pub fn control(&self, h: u32) -> Control {
        match (self.win.windows.get(&h), self.win.class_of(h)) {
            (Some(x), Some(c)) => control(x, &c.name),
            _ => Control::Other,
        }
    }

    fn dialog_function(&mut self, m: &mut Machine, x: &win::Window) -> u64 {
        let at = x.extra_at;
        let wide = self.procs.get(&x.pid).is_none_or(|p| p.bits == 64);
        self.inside(m, x.pid, |_, m| {
            let state = m.cpu.read_u64(at + 8).unwrap_or(0);
            m.cpu.read_n(state, if wide { 8 } else { 4 }).unwrap_or(0)
        })
    }
}

fn press(vk: u8) -> [Input; 2] {
    [true, false].map(|down| Input::key(vk, down))
}

/// The keys for a character. One that no key produces is sent as `VK_PACKET`, as `SendInput` does.
fn type_char(keys: &Layout, c: char) -> Vec<Input> {
    let c = if c == '\n' { '\r' } else { c };
    match keys.key_for(c as u32 as u16).filter(|_| c as u32 <= 0xffff) {
        Some((vk, held)) => {
            let with =
                [(1, layout::SHIFT), (2, layout::CTRL), (4, layout::ALT)].into_iter().filter(|h| held & h.0 != 0);
            let hold = |down| with.clone().map(move |h| Input::key(h.1, down));
            hold(true).chain(press(vk)).chain(hold(false)).collect()
        }
        None => [true, false].map(|down| Input::Key { vk: PACKET, scan: 0, down, typed: Some(c), extra: 0 }).to_vec(),
    }
}

fn key_names(keys: &Layout, t: &str) -> Result<Vec<Input>, String> {
    let named = |n: &str| -> Option<u8> {
        let low = n.to_ascii_lowercase();
        if let Some(f) = low.strip_prefix('f').and_then(|f| f.parse::<u8>().ok()).filter(|f| (1..=24).contains(f)) {
            return Some(0x6f + f);
        }
        let mut chars = n.chars();
        if let (Some(c), None) = (chars.next(), chars.next()) {
            return keys.key_for(c.to_ascii_lowercase() as u32 as u16).map(|k| k.0);
        }
        Some(match low.as_str() {
            "enter" | "return" => 0xd,
            "esc" | "escape" => 0x1b,
            "tab" => 9,
            "space" => 0x20,
            "backspace" => 8,
            "delete" | "del" => 0x2e,
            "insert" => 0x2d,
            "home" => 0x24,
            "end" => 0x23,
            "pageup" => 0x21,
            "pagedown" => 0x22,
            "left" => 0x25,
            "up" => 0x26,
            "right" => 0x27,
            "down" => 0x28,
            "shift" => 0x10,
            "ctrl" | "control" => 0x11,
            "alt" => 0x12,
            _ => return None,
        })
    };
    let parts: Vec<&str> = if t.len() > 1 { t.split('+').map(str::trim).collect() } else { vec![t] };
    let keys: Option<Vec<u8>> = parts.iter().map(|p| named(p)).collect();
    let Some(keys) = keys else { return Err(format!("there is no key \"{t}\"")) };
    let Some((last, held)) = keys.split_last() else { return Err("there is no key to press".into()) };
    let hold = |down: bool| move |vk: &u8| Input::key(*vk, down);
    Ok(held.iter().map(hold(true)).chain(press(*last)).chain(held.iter().rev().map(hold(false))).collect())
}
