//! The modal loop of an open menu. It takes all keyboard and mouse input of its thread until an item
//! is chosen or the menu is canceled.

use super::callback::{act, num, send, Act, Data, Hooked, Step};
use super::hook::wh;
use super::input::Input;
use super::menu::{Item, CHECKED, GRAYED, HIGHLIGHT, OWN_DRAWN, SEPARATOR};
use super::menu_place::{CALLBACK, EDGE};
use super::msg::{self, ends_with, Found, Msg};
use super::place::{border, unpair, CAPTION_HEIGHT};
use super::sync::{Cond, Kind};
use super::win::{moved, rect_bytes, style::*, Rect, Window};
use super::*;
use pretend_keep::Keep;

mod how {
    pub const RIGHT_BUTTON: u32 = 2;
    pub const NO_NOTIFY: u32 = 0x80;
    pub const RETURN: u32 = 0x100;
    pub const KNOWN: u32 = 0x1_fdff;
}

const OPENS: u32 = 0x10;
const PICKED: u32 = 0x8000;
const SYSTEM: u32 = 0x2000;
const BY_PLACE: u32 = 0x800_0000;
const REST: u64 = 0xfffe;
const REST_TIME: u64 = 400_000_000;
const MOST_LEVELS: usize = 25;
pub const FNID: u16 = 0x29c;

#[derive(Clone, Debug, Default, Keep)]
pub struct Open {
    pub owner: u32,
    flags: u32,
    bar: bool,
    pub levels: Vec<Level>,
    next: u32,
    at: Option<[i32; 2]>,
    not: Option<Rect>,
    pub choice: Option<u32>,
    run: Option<(u32, u32)>,
    over: bool,
    broken: bool,
    idle: bool,
    quit: Option<u32>,
    now: Option<Msg>,
}

#[derive(Clone, Debug, Default, Keep)]
pub struct Level {
    pub menu: u32,
    pub window: u32,
    pub chosen: Option<u32>,
    pub scroll: i32,
}

impl Windows {
    fn menu_here(&mut self, m: &Machine) -> Option<&mut Open> {
        self.queue(m).open_menu.as_mut()
    }

    fn menu_entry(&self, menu: u32, i: u32) -> Option<&Item> {
        self.win.menus.get(&menu)?.items.get(i as usize)
    }

    fn system_bar(&self, h: u32) -> u32 {
        let inner = self.win.windows.get(&h).map_or(0, |x| x.system_menu);
        self.win
            .menus
            .iter()
            .find(|x| inner != 0 && x.1.items.first().is_some_and(|i| i.sub == inner))
            .map_or(0, |x| *x.0)
    }

    fn is_system(&self, o: &Open, menu: u32) -> bool {
        let outer = self.system_bar(o.owner);
        o.bar && outer != 0 && (menu == outer || self.win.windows.get(&o.owner).is_some_and(|x| x.system_menu == menu))
    }

    pub fn popup_steps(
        &mut self,
        m: &mut Machine,
        owner: u32,
        menu: u32,
        flags: u32,
        at: [i32; 2],
        not: Option<Rect>,
    ) -> Vec<Step> {
        self.queue(m).open_menu = Some(Open { owner, flags, at: Some(at), not, ..Open::default() });
        let tells = flags & how::NO_NOTIFY == 0;
        let mut s = if tells { vec![num(owner, 0x211, 1, 0)] } else { vec![] };
        s.extend([act(window_step!(takes_mouse), &[owner as u64]), num(owner, 0x20, owner as u64, 2)]);
        if tells {
            s.extend([num(owner, 0x116, menu as u64, 0), num(owner, 0x117, menu as u64, 0)])
        }
        s.extend(self.shows(menu, false));
        s.extend([act(window_step!(turn), &[]), act(window_step!(said), &[])]);
        s
    }

    fn bar_steps(&mut self, m: &mut Machine, h: u32, open: Open, then: Vec<Step>) -> Vec<Step> {
        let x = &self.win.windows[&h];
        let (bar, has_system) = (if x.style & CHILD == 0 { x.menu } else { 0 }, x.style & SYSMENU != 0);
        self.queue(m).open_menu = Some(Open { owner: h, bar: true, ..open });
        let me = h as u64;
        let mut s = vec![];
        if has_system {
            s.extend([
                act(window_step!(|w, m, a| w.load_system_menu(m, a[0] as u32)), &[me]),
                act(window_step!(|w, m, a| w.set_system_menu(m, a[0] as u32)), &[me]),
            ])
        }
        let first: Act = window_step!(|w, m, a| {
            let menu = if a[1] != 0 { a[1] as u32 } else { w.system_bar(a[0] as u32) };
            if let Some(o) = w.menu_here(m) {
                o.levels = vec![Level { menu, ..Level::default() }]
            }
            w.next(m, vec![num(a[0] as u32, 0x116, menu as u64, 0)]);
            Ok(())
        });
        s.extend([
            num(h, 0x211, 0, 0),
            act(window_step!(takes_mouse), &[me]),
            num(h, 0x20, me, 2),
            act(first, &[me, bar as u64]),
        ]);
        s.extend(then);
        s.extend([act(window_step!(turn), &[]), ends_with(0)]);
        s
    }

    pub fn key_menu(&mut self, m: &mut Machine, h: u32, letter: u32) -> Vec<Step> {
        if self.queue(m).open_menu.is_some() {
            return vec![];
        }
        let has = |w: &Windows, h: u32| {
            w.win.windows.get(&h).is_some_and(|x| x.style & CHILD == 0 && (x.menu != 0 || x.style & SYSMENU != 0))
        };
        let (top, active) = (self.win.top_of(h), self.hands(m).active);
        let Some(h) = [top, active].into_iter().find(|h| has(self, *h)) else { return vec![] };
        let begin: Act = window_step!(|w, m, a| {
            let s = match a[0] as u32 {
                0 => {
                    let Some(menu) = w.menu_here(m).and_then(|o| o.levels.first()).map(|l| l.menu) else {
                        return Ok(());
                    };
                    match w.next_entry(menu, None, true) {
                        Some(i) => w.select(m, 0, i, 0),
                        None => vec![],
                    }
                }
                0x20 => w.open_system(m, true),
                c => w.letter(m, c, true),
            };
            w.next(m, s);
            Ok(())
        });
        self.bar_steps(m, h, Open::default(), vec![act(begin, &[letter as u64])])
    }

    pub fn mouse_menu(&mut self, m: &mut Machine, h: u32, system: bool, at: [i32; 2]) -> Vec<Step> {
        if self.queue(m).open_menu.is_some() || !self.hands(m).down.contains(&1) {
            return vec![];
        }
        let begin: Act = window_step!(|w, m, a| {
            let h = a[0] as u32;
            let bar = w.win.windows.get(&h).map_or(0, |x| x.menu);
            let s = if a[1] != 0 {
                w.open_system(m, false)
            } else {
                match w.menu_entry_at(h, bar, unpair(a[2])) {
                    Some(i) => w.press(m, 0, i),
                    None => w.menu_over(m),
                }
            };
            w.next(m, s);
            Ok(())
        });
        self.bar_steps(m, h, Open::default(), vec![act(begin, &[h as u64, system as u64, place::pair(at[0], at[1])])])
    }

    pub fn title_menu(&mut self, m: &mut Machine, h: u32, at: [i32; 2]) -> Vec<Step> {
        if self.queue(m).open_menu.is_some() || self.win.windows[&h].style & SYSMENU == 0 {
            return vec![];
        }
        let begin: Act = window_step!(|w, m, _| {
            let s = w.open_system(m, false);
            w.next(m, s.into_iter().skip(1).collect());
            Ok(())
        });
        self.bar_steps(m, h, Open { at: Some(at), ..Open::default() }, vec![act(begin, &[])])
    }

    pub fn choose_in_bar(&mut self, m: &mut Machine, h: u32, id: u32) -> Vec<Step> {
        if self.queue(m).open_menu.is_some() || !self.win.windows.contains_key(&h) {
            return vec![];
        }
        self.bar_steps(m, h, Open { choice: Some(id), ..Open::default() }, vec![])
    }

    fn open_system(&mut self, m: &mut Machine, first: bool) -> Vec<Step> {
        let Some(owner) = self.menu_here(m).map(|o| o.owner) else { return vec![] };
        let menu = self.system_bar(owner);
        if menu == 0 {
            return self.menu_over(m);
        }
        if let Some(o) = self.menu_here(m) {
            o.levels = vec![Level { menu, ..Level::default() }]
        }
        let mut s = self.select(m, 0, 0, 0);
        s.extend(self.opens(m, 0, first));
        s
    }

    fn next_entry(&self, menu: u32, from: Option<u32>, forward: bool) -> Option<u32> {
        let items = &self.win.menus.get(&menu)?.items;
        let end = (items.len() as u32).checked_sub(1)?;
        let turned = |i: u32| if forward { i } else { end - i };
        let start = from.map_or(0, |f| turned(f.min(end)) + 1);
        (0..=end).map(|i| turned((start + i) % (end + 1))).find(|i| items[*i as usize].kind & SEPARATOR == 0)
    }

    fn select(&mut self, m: &mut Machine, level: usize, i: u32, how: u32) -> Vec<Step> {
        let Some(l) = self.menu_here(m).and_then(|o| o.levels.get_mut(level)) else { return vec![] };
        let old = l.chosen.replace(i);
        let l = l.clone();
        let (menu, window) = (l.menu, l.window);
        let mut s = vec![];
        if old == Some(i) {
            return s;
        }
        let scroll = self.scrolled_to(&l, i);
        let fresh = scroll != l.scroll;
        if let Some(l) = self.menu_here(m).and_then(|o| o.levels.get_mut(level)) {
            l.scroll = scroll
        }
        s.extend(self.light(m, menu, Some(i)));
        if fresh {
            s.extend(self.popup_look(m, window, menu).unwrap_or_default())
        }
        let own = |w: &Windows, i: &u32| w.menu_entry(menu, *i).is_some_and(|x| x.kind & OWN_DRAWN != 0);
        for i in [old, Some(i)].into_iter().flatten().filter(|i| own(self, i)) {
            s.push(act(window_step!(draw_entry), &[window as u64, menu as u64, i as u64, 2]))
        }
        s.extend(self.tells_choice(m, level, how));
        s
    }

    fn tells_choice(&mut self, m: &mut Machine, level: usize, how: u32) -> Option<Step> {
        let o = self.menu_here(m)?.clone();
        let l = o.levels.get(level)?;
        let i = l.chosen?;
        let x = self.menu_entry(l.menu, i)?;
        let (id, opens) = if x.sub != 0 { (i, OPENS) } else { (x.id, 0) };
        let system = if self.is_system(&o, l.menu) { SYSTEM } else { 0 };
        let flags =
            HIGHLIGHT | x.state & (GRAYED | CHECKED) | x.kind & (OWN_DRAWN | SEPARATOR | 4) | opens | system | how;
        Some(num(o.owner, 0x11f, id as u64 & 0xffff | (flags as u64) << 16, l.menu as u64))
    }

    fn light(&mut self, m: &mut Machine, menu: u32, i: Option<u32>) -> Vec<Step> {
        let Some(x) = self.win().menus.get_mut(&menu) else { return vec![] };
        let mut changed = vec![];
        for (n, e) in x.items.iter_mut().enumerate() {
            let new = e.state & !HIGHLIGHT | if Some(n as u32) == i { HIGHLIGHT } else { 0 };
            if std::mem::replace(&mut e.state, new) != new {
                changed.push(n as u32)
            }
        }
        changed.sort_by_key(|n| Some(*n) == i);
        self.show_menu(m, menu);
        self.choice_look(m, menu, &changed)
    }

    fn opens(&mut self, m: &mut Machine, level: usize, first: bool) -> Vec<Step> {
        let Some(o) = self.menu_here(m).cloned() else { return vec![] };
        let Some(l) = o.levels.get(level).filter(|_| o.levels.len() < MOST_LEVELS) else { return vec![] };
        let Some(i) = l.chosen else { return vec![] };
        let Some(sub) =
            self.menu_entry(l.menu, i).filter(|x| x.usable()).map(|x| x.sub).filter(|s| self.win.menus.contains_key(s))
        else {
            return vec![];
        };
        let mut s = vec![];
        if o.flags & how::NO_NOTIFY == 0 {
            s.push(num(o.owner, 0x117, sub as u64, i as u64 | (self.is_system(&o, sub) as u64) << 16))
        }
        s.extend(self.shows(sub, first));
        s
    }

    fn shows(&self, menu: u32, first: bool) -> [Step; 2] {
        [act(window_step!(measure), &[menu as u64]), act(window_step!(appears), &[menu as u64, first as u64])]
    }

    fn closes(&mut self, m: &mut Machine, from: usize) -> Vec<Step> {
        let Some(o) = self.menu_here(m).cloned() else { return vec![] };
        let mut s = vec![];
        for (n, l) in o.levels.iter().enumerate().skip(from).rev().filter(|l| l.1.window != 0) {
            if n > 0 || o.flags & how::NO_NOTIFY == 0 {
                s.push(num(
                    o.owner,
                    0x125,
                    l.menu as u64,
                    if self.is_system(&o, l.menu) { (SYSTEM as u64) << 16 } else { 0 },
                ))
            }
            s.push(act(window_step!(disappears), &[l.window as u64]))
        }
        s
    }

    fn menu_over(&mut self, m: &mut Machine) -> Vec<Step> {
        if let Some(o) = self.menu_here(m) {
            o.over = true
        }
        vec![]
    }

    pub fn break_menu(&mut self, m: &mut Machine) {
        if let Some(o) = self.menu_here(m) {
            (o.over, o.broken) = (true, true);
            self.bump(m, m.tid(), 0)
        }
    }

    fn takes(&mut self, m: &mut Machine, level: usize) -> Vec<Step> {
        let Some(l) = self.menu_here(m).and_then(|o| o.levels.get(level).cloned()) else { return vec![] };
        match l.chosen.and_then(|i| Some((i, self.menu_entry(l.menu, i)?.clone()))) {
            Some((_, x)) if x.sub != 0 && x.usable() => self.opens(m, level, true),
            Some((i, x)) if x.usable() => {
                if let Some(o) = self.menu_here(m) {
                    o.run = Some((l.menu, i))
                }
                vec![]
            }
            _ => self.menu_over(m),
        }
    }

    pub fn menu_ends(&mut self, m: &mut Machine) -> Vec<Step> {
        let Some(o) = self.menu_here(m).cloned() else { return vec![] };
        let mouse = act(window_step!(gives_mouse), &[o.owner as u64]);
        let mut s;
        if !o.bar {
            s = self.closes(m, 0);
            s.insert(self.closes(m, 1).len(), mouse)
        } else if o.broken {
            s = vec![mouse];
            s.extend(self.closes(m, 1))
        } else {
            s = self.closes(m, 1);
            s.push(mouse)
        }
        let tells = o.flags & how::NO_NOTIFY == 0;
        s.extend([act(window_step!(is_closed), &[]), num(o.owner, 0x11f, 0xffff_0000, 0)]);
        if tells {
            s.push(num(o.owner, 0x212, !o.bar as u64, 0))
        }
        let after: Act = window_step!(|w, m, a| {
            let [owner, menu, i, flags, root, system, ..] = a;
            w.tell_event(m, event::MENU_END, owner as u32, event::WINDOW, 0);
            let Some(id) = w.menu_entry(menu as u32, i as u32).map(|x| x.id as u64) else { return Ok(()) };
            let by_place = w.win.menus.get(&(root as u32)).is_some_and(|x| x.style & BY_PLACE != 0);
            if flags as u32 & how::RETURN != 0 {
                w.queue(m).menu_value = id;
            } else if system != 0 {
                w.post_to(m, m.tid(), owner as u32, 0x112, id, 0);
            } else if by_place {
                w.post_to(m, m.tid(), owner as u32, 0x126, i, menu);
            } else {
                w.post_to(m, m.tid(), owner as u32, 0x111, id & 0xffff, 0);
            }
            Ok(())
        });
        self.queue(m).menu_value = (o.flags & how::RETURN == 0) as u64;
        let (menu, i) = o.run.unwrap_or_default();
        let root = o.levels.first().map_or(0, |l| l.menu);
        let system = o.run.is_some() && self.is_system(&o, menu);
        s.extend([
            act(after, &[o.owner as u64, menu as u64, i as u64, o.flags as u64, root as u64, system as u64]),
            act(window_step!(msg::take_sent), &[]),
        ]);
        s
    }

    pub fn menu_order(&mut self, m: &mut Machine, h: u32, msg: u32, wparam: u64) -> Option<Vec<Step>> {
        let o = self.menu_here(m)?.clone();
        let level = o.levels.iter().position(|l| l.window == h).filter(|_| h != 0)?;
        let menu = o.levels[level].menu;
        let (mut s, answer) = match msg {
            // MN_SELECTITEM: returns the state of the item
            0x1e5 => {
                let i = wparam as u32;
                let x = self.menu_entry(menu, i).cloned();
                let line = x.as_ref().is_some_and(|x| x.kind & SEPARATOR != 0);
                match x {
                    Some(x) if !line => (
                        self.select(m, level, i, PICKED),
                        HIGHLIGHT | x.state & (GRAYED | CHECKED) | if x.sub != 0 { OPENS } else { 0 },
                    ),
                    _ if !line && i != u32::MAX => (vec![], 0),
                    _ => {
                        if let Some(l) = self.menu_here(m).and_then(|o| o.levels.get_mut(level)) {
                            l.chosen = None
                        }
                        let mut s = self.light(m, menu, None);
                        if line {
                            s.push(num(o.owner, 0x11f, ((PICKED | SEPARATOR | GRAYED) as u64) << 16, menu as u64))
                        }
                        (s, if line { GRAYED } else { 0 })
                    }
                }
            }
            // MN_SELECTFIRSTVALIDITEM
            0x1e7 => {
                let i = self.next_entry(menu, None, true)?;
                (self.select(m, level, i, PICKED), i)
            }
            // MN_OPENHIERARCHY: returns the window of the new menu
            0x1e3 if o.levels.len() == level + 1 => {
                let mut s = self.opens(m, level, false);
                let window: Act = window_step!(|w, m, a| {
                    let h = w.menu_here(m).and_then(|o| o.levels.get(a[0] as usize)).map_or(0, |l| l.window);
                    w.set_value(m, h as u64);
                    Ok(())
                });
                s.push(act(window, &[level as u64 + 1]));
                return Some(s);
            }
            // MN_CLOSEHIERARCHY
            0x1e4 => (self.closes(m, level + 1), 0),
            0x1f3 => (self.menu_ends(m), 0),
            _ => return None,
        };
        s.push(ends_with(answer as u64));
        Some(s)
    }

    fn menu_key(&mut self, m: &mut Machine, p: &Msg) -> Vec<Step> {
        let Some(o) = self.menu_here(m).cloned() else { return vec![] };
        let Some((last, l)) = o.levels.iter().enumerate().next_back() else { return vec![] };
        let in_bar = l.window == 0;
        let vk = p.wparam as u8;
        match vk {
            0x12 | 0x79 => self.menu_over(m),
            0x1b if last == 0 => self.menu_over(m),
            0x1b => self.goes_back(m, last),
            0x25 if last > 0 && !(o.bar && last == 1) => self.goes_back(m, last),
            0x25 if o.bar => self.along(m, false),
            0x27 if !in_bar
                && l.chosen.and_then(|i| self.menu_entry(l.menu, i)).is_some_and(|x| x.sub != 0 && x.usable()) =>
            {
                self.opens(m, last, true)
            }
            0x27 if o.bar => self.along(m, true),
            0x26 | 0x28 if in_bar => self.opens(m, last, true),
            0x26 | 0x28 => match self.next_entry(l.menu, l.chosen, vk == 0x28) {
                Some(i) => self.select(m, last, i, 0),
                None => vec![],
            },
            0xd => self.takes(m, last),
            0x70 => {
                let Some((i, x)) = l.chosen.and_then(|i| Some((i, self.menu_entry(l.menu, i)?))) else { return vec![] };
                let id = if x.sub != 0 { i } else { x.id };
                let help = self.win.menus.get(&l.menu).map_or(0, |x| x.help);
                let at = self.win.cursor;
                let b = Bytes::new()
                    .u32(0x28)
                    .u32(2)
                    .u32(id)
                    .u32(0)
                    .u64(l.menu as u64)
                    .u64(help as u64)
                    .u32(at[0] as u32)
                    .u32(at[1] as u32);
                vec![send(o.owner, 0x53, 0, Data::Block(b.0.into()))]
            }
            0x23 | 0x24 | 0x25 | 0x27 => vec![],
            _ => {
                self.translate_key(m, p, p.msg == 0x104);
                vec![]
            }
        }
    }

    fn goes_back(&mut self, m: &mut Machine, last: usize) -> Vec<Step> {
        let mut s = self.closes(m, last);
        s.extend(self.tells_choice(m, last - 1, 0));
        s
    }

    fn along(&mut self, m: &mut Machine, forward: bool) -> Vec<Step> {
        let Some(o) = self.menu_here(m).cloned() else { return vec![] };
        let bar = &o.levels[0];
        let next = bar.chosen.and_then(|c| {
            let i = self.next_entry(bar.menu, Some(c), forward)?;
            (i != c && (i > c) == forward).then_some(i)
        });
        let was_open = o.levels.len() > 1;
        if let Some(i) = next {
            let mut s = if was_open { self.goes_back_to_bar(m) } else { vec![] };
            s.extend(self.select(m, 0, i, 0));
            if was_open {
                s.extend(self.opens(m, 0, true))
            }
            return s;
        }
        let (own, system) = (self.win.windows.get(&o.owner).map_or(0, |x| x.menu), self.system_bar(o.owner));
        let other = if bar.menu == system { own } else { system };
        let b = Bytes::new().u64(bar.menu as u64).u64(other as u64).u64(o.owner as u64);
        let there: Act = window_step!(|w, m, a| {
            let back = w.frame(m).back.clone();
            let handle = |i: usize| back.get(i..i + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
            let (menu, window, was_open, forward) = (handle(8), handle(16), a[0] != 0, a[1] != 0);
            if !w.win.menus.contains_key(&menu) || !w.win.windows.contains_key(&window) {
                return Ok(());
            }
            let s = if was_open { w.goes_back_to_bar(m) } else { vec![] };
            w.next(
                m,
                s.into_iter()
                    .chain([act(window_step!(other_bar), &[menu as u64, window as u64, a[0], forward as u64])])
                    .collect(),
            );
            Ok(())
        });
        vec![
            send(o.owner, 0x213, if forward { 0x27 } else { 0x25 }, Data::Block(b.0.into())),
            act(there, &[was_open as u64, forward as u64]),
        ]
    }

    fn goes_back_to_bar(&mut self, m: &mut Machine) -> Vec<Step> {
        let mut s = self.closes(m, 1);
        s.extend(self.tells_choice(m, 0, 0));
        s
    }

    fn letter(&mut self, m: &mut Machine, c: u32, first: bool) -> Vec<Step> {
        let Some(o) = self.menu_here(m).cloned() else { return vec![] };
        let Some((last, l)) = o.levels.iter().enumerate().next_back() else { return vec![] };
        if l.window == 0 && c == 0x20 {
            return self.open_system(m, true);
        }
        let low = |c: char| c.to_lowercase().next().unwrap_or(c);
        let wanted = char::from_u32(c).map(low);
        let Some(menu) = self.win.menus.get(&l.menu) else { return vec![] };
        let fits = |i: &Item| i.kind & SEPARATOR == 0 && i.letter().map(low) == wanted;
        let all: Vec<u32> = menu.items.iter().enumerate().filter(|i| fits(i.1)).map(|i| i.0 as u32).collect();
        let how = if l.window == 0 { 0 } else { PICKED };
        if let [_, _, ..] = all[..] {
            let next = all.iter().find(|i| l.chosen.is_none_or(|c| **i > c)).unwrap_or(&all[0]);
            return self.select(m, last, *next, how);
        }
        if let Some(i) = all.first() {
            if !menu.items[*i as usize].usable() {
                return self.menu_over(m);
            }
            let mut s = self.select(m, last, *i, how);
            let opens: Act = window_step!(|w, m, a| {
                let sub = w.menu_here(m).and_then(|o| o.levels.get(a[0] as usize).cloned());
                let sub = sub.and_then(|l| w.menu_entry(l.menu, l.chosen?)).is_some_and(|x| x.sub != 0);
                let s = if sub { w.opens(m, a[0] as usize, a[1] != 0) } else { w.takes(m, a[0] as usize) };
                w.next(m, s);
                Ok(())
            });
            s.push(act(opens, &[last as u64, (l.window == 0) as u64]));
            return s;
        }
        let kind = if l.window == 0 { 0 } else { OPENS } | if self.is_system(&o, l.menu) { SYSTEM } else { 0 };
        let answered: Act = window_step!(|w, m, a| {
            let v = w.value(m) as u32;
            let i = v & 0xffff;
            let known = w.menu_here(m).and_then(|o| o.levels.get(a[0] as usize)).map(|l| l.menu);
            let known = known.is_some_and(|menu| w.menu_entry(menu, i).is_some());
            let s = match v >> 16 {
                1 => w.menu_over(m),
                2 if known => {
                    let mut s = w.select(m, a[0] as usize, i, PICKED);
                    s.extend(w.takes(m, a[0] as usize));
                    s
                }
                3 if known => w.select(m, a[0] as usize, i, PICKED),
                _ if a[1] != 0 => w.menu_over(m),
                _ => vec![],
            };
            w.next(m, s);
            Ok(())
        });
        vec![
            num(o.owner, 0x120, c as u64 | (kind as u64) << 16, l.menu as u64),
            act(answered, &[last as u64, first as u64]),
        ]
    }

    fn menu_under(&self, o: &Open, at: [i32; 2]) -> Option<(usize, Option<u32>)> {
        let hit = |r: &Rect| (r[0]..r[2]).contains(&at[0]) && (r[1]..r[3]).contains(&at[1]);
        let on = |l: &Level| match self.win.windows.get(&if l.window != 0 { l.window } else { o.owner }) {
            Some(x) if l.window != 0 => hit(&x.rect),
            Some(x) => x.menu == l.menu && hit(&self.bar_of(x)),
            None => false,
        };
        let (n, l) = o.levels.iter().enumerate().rev().find(|l| on(l.1))?;
        Some((n, self.menu_entry_at(o.owner, l.menu, at)))
    }

    fn menu_mouse(&mut self, m: &mut Machine, p: &Msg, posted: bool) -> Vec<Step> {
        let Some(o) = self.menu_here(m).cloned() else { return vec![] };
        let under = self.menu_under(&o, p.at);
        let kind = if p.msg < 0x100 { p.msg + 0x160 } else { p.msg };
        let right = o.flags & how::RIGHT_BUTTON != 0;
        match (kind, under) {
            (0x200, Some((n, Some(i)))) if o.levels[n].chosen != Some(i) => {
                let in_bar = o.levels[n].window == 0;
                if in_bar && o.levels.len() > 1 {
                    return self.press(m, n, i);
                }
                let mut s = self.closes(m, n + 1);
                s.extend(self.select(m, n, i, PICKED));
                let window = o.levels[n].window;
                let due = m.now() + REST_TIME;
                self.win().timers.retain(|t| t.hwnd != window || t.id != REST);
                if self.menu_entry(o.levels[n].menu, i).is_some_and(|x| x.sub != 0) && window != 0 {
                    let t = msg::Timer {
                        hwnd: window,
                        tid: m.tid(),
                        id: REST,
                        proc: 0,
                        period: REST_TIME,
                        due,
                        ready: false,
                        system: true,
                    };
                    self.win().timers.push(t)
                }
                s
            }
            (0x201 | 0x203, None) | (0x204 | 0x206 | 0x207 | 0x209, None) => {
                let p = p.clone();
                let q = self.queue(m);
                if posted {
                    q.posted.push_front(p)
                } else {
                    let msg = if kind % 3 == 2 { kind - 2 } else { kind };
                    q.input.push_front(Input::mouse(0, msg, p.at))
                }
                self.menu_over(m)
            }
            (0x201 | 0x203, Some((n, Some(i)))) => self.press(m, n, i),
            (0x204 | 0x206, Some((n, Some(i)))) if right => self.press(m, n, i),
            (0x202, Some((n, Some(i)))) => self.mouse_up(m, n, i),
            (0x205, Some((n, Some(i)))) if right => self.mouse_up(m, n, i),
            _ => vec![],
        }
    }

    fn press(&mut self, m: &mut Machine, n: usize, i: u32) -> Vec<Step> {
        let Some(o) = self.menu_here(m).cloned() else { return vec![] };
        let l = &o.levels[n];
        let is_open = o.levels.len() > n + 1;
        if l.chosen == Some(i) && is_open {
            return if l.window == 0 { self.menu_over(m) } else { vec![] };
        }
        let mut s = self.closes(m, n + 1);
        s.extend(self.select(m, n, i, if l.window == 0 { 0 } else { PICKED }));
        s.extend(self.opens(m, n, false));
        s
    }

    fn mouse_up(&mut self, m: &mut Machine, n: usize, i: u32) -> Vec<Step> {
        let Some(l) = self.menu_here(m).and_then(|o| o.levels.get(n).cloned()) else { return vec![] };
        if !self.menu_entry(l.menu, i).is_some_and(|x| x.usable() && x.sub == 0) {
            return vec![];
        }
        let mut s = if l.chosen == Some(i) { vec![] } else { self.select(m, n, i, PICKED) };
        s.extend(self.takes(m, n));
        s
    }

    fn menu_window(&mut self, m: &mut Machine, owner: u32) -> Option<u32> {
        let (class, c) = self.win.classes.iter().find(|c| &*c.1.name == "#32768")?;
        let (class, proc) = (*class, self.proc_of(c));
        let top = self.win.top_of(owner);
        let mut x = Window::new(class, m.tid(), m.pid(), self.win.windows.get(&owner)?.desk);
        x.parent = self.win.windows.get(&top).map_or(0, |x| x.parent);
        x.owner = top;
        x.style = POPUP | CLIPSIBLINGS | BORDER;
        x.ex = EX_DLGMODALFRAME | EX_TOPMOST | EX_TOOLWINDOW | EX_WINDOWEDGE;
        x.fnid = FNID;
        x.proc = proc;
        self.add_window(m, x)
    }

    fn way_to(&self, menu: u32, id: u32, deep: usize) -> Option<Vec<(u32, u32)>> {
        let items = &self.win.menus.get(&menu).filter(|_| deep < MOST_LEVELS)?.items;
        let mut all = items.iter().enumerate().map(|(i, x)| (i as u32, x));
        all.find_map(|(i, x)| {
            if x.sub == 0 {
                return (x.id == id).then(|| vec![(menu, i)]);
            }
            let mut way = self.way_to(x.sub, id, deep + 1)?;
            way.insert(0, (menu, i));
            Some(way)
        })
    }
}

fn takes_mouse(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let old = std::mem::replace(&mut w.hands(m).capture, a[0] as u32);
    if old != 0 && old != a[0] as u32 {
        w.next(m, vec![num(old, 0x215, 0, a[0])])
    }
    Ok(())
}

fn gives_mouse(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    if w.hands(m).capture == a[0] as u32 {
        w.hands(m).capture = 0;
        w.next(m, vec![num(a[0] as u32, 0x215, 0, 0)])
    }
    Ok(())
}

fn said(w: &mut Windows, m: &mut Machine, _: [u64; 8]) -> Result<(), Out> {
    let v = w.queue(m).menu_value;
    w.set_value(m, v);
    Ok(())
}

fn other_bar(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (menu, owner) = (a[0] as u32, a[1] as u32);
    let before = w.menu_here(m).and_then(|o| o.levels.first()).map(|l| l.menu);
    let mut s = before.map_or(vec![], |l| w.light(m, l, None));
    let Some(o) = w.menu_here(m) else { return Ok(()) };
    o.owner = owner;
    o.levels = vec![Level { menu, ..Level::default() }];
    let Some(i) = w.next_entry(menu, None, a[3] != 0) else { return Ok(()) };
    s.extend(w.select(m, 0, i, 0));
    if a[2] != 0 {
        s.extend(w.opens(m, 0, true))
    }
    w.next(m, s);
    Ok(())
}

fn measure(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let Some(owner) = w.menu_here(m).map(|o| o.owner) else { return Ok(()) };
    let Some(window) = w.menu_window(m, owner) else { return Ok(()) };
    let last = w.menu_here(m).map_or(0, |o| std::mem::replace(&mut o.next, window));
    w.remove_window(m, last);
    let mut s = w.popup_asks(m, owner, window, a[0] as u32);
    s.push(act(window_step!(measure_own), &a));
    w.next(m, s);
    Ok(())
}

fn measure_own(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let menu = a[0] as u32;
    let Some(owner) = w.menu_here(m).map(|o| o.owner) else { return Ok(()) };
    let items = w.win.menus.get(&menu).map_or(vec![], |x| x.items.clone());
    let mut s = vec![];
    for (i, x) in items
        .iter()
        .enumerate()
        .filter(|(_, x)| x.measured.is_none() && (x.kind & OWN_DRAWN != 0 || x.picture == CALLBACK))
    {
        let b = Bytes::new().u32(1).u32(0).u32(x.id).u32(0).u32(16).u32(0).u64(x.data).0;
        s.push(send(owner, 0x2c, 0, Data::Block(b.into())));
        let keep: Act = window_step!(|w, m, a| {
            let back = w.frame(m).back.clone();
            let n =
                |i: usize| back.get(i..i + 4).map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap())).clamp(0, 0x7fff);
            let size = [n(12), n(16)];
            if let Some(x) = w.win().menus.get_mut(&(a[0] as u32)).and_then(|x| x.items.get_mut(a[1] as usize)) {
                x.measured = Some(size)
            }
            Ok(())
        });
        s.push(act(keep, &[a[0], i as u64]))
    }
    w.next(m, s);
    Ok(())
}

fn appears(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let menu = a[0] as u32;
    let Some(o) = w.menu_here(m).cloned() else { return Ok(()) };
    let window = o.next;
    let (Some(x), Some(owner), true) =
        (w.win.menus.get(&menu), w.win.windows.get(&o.owner), w.win.windows.contains_key(&window))
    else {
        w.menu_over(m);
        return Ok(());
    };
    if x.items.is_empty() && o.levels.is_empty() {
        w.menu_over(m);
        return Ok(());
    }
    let (_, inner) = w.popup_entries(x);
    let size = [inner[0].saturating_add(2 * EDGE), w.popup_height(x, inner[1]) + 2 * EDGE];
    let at = match o.levels.last() {
        Some(l) if l.window != 0 => {
            let entry = w.menu_rect(0, l.menu, l.chosen.unwrap_or(0)).unwrap_or([0; 4]);
            w.beside(size, &w.win.windows.get(&l.window).map_or([0; 4], |x| x.rect), &entry)
        }
        Some(l) if o.at.is_none() => {
            let below = if w.is_system(&o, l.menu) {
                let b = border(owner.style, owner.ex);
                let (x, y) = (owner.rect[0].saturating_add(b), owner.rect[1].saturating_add(b));
                [x, y, x, y.saturating_add(CAPTION_HEIGHT)]
            } else {
                w.menu_rect(o.owner, l.menu, l.chosen.unwrap_or(0)).unwrap_or([0; 4])
            };
            w.popup_place([below[0], below[3]], size, 0x40, Some(below))
        }
        _ => w.popup_place(o.at.unwrap_or([0; 2]), size, o.flags, o.not),
    };
    let rect = [at[0], at[1], at[0].saturating_add(size[0]), at[1].saturating_add(size[1])];
    w.change(m, window, |x| {
        x.style |= VISIBLE;
        x.rect = rect;
        x.client = [rect[0] + EDGE, rect[1] + EDGE, rect[2] - EDGE, rect[3] - EDGE]
    });
    let parent = w.win.windows[&window].parent;
    w.link(m, window, parent, 0);
    w.tell_event(m, event::CREATED, window, event::WINDOW, 0);
    if o.levels.iter().all(|l| l.window == 0) {
        w.tell_event(m, event::MENU_START, o.owner, event::WINDOW, 0)
    }
    w.tell_event(m, event::SHOWN, window, event::WINDOW, 0);
    w.tell_event(m, event::POPUP_START, window, event::CLIENT, 0);
    let level = o.levels.len();
    if let Some(o) = w.menu_here(m) {
        o.next = 0;
        o.levels.push(Level { menu, window, chosen: None, scroll: 0 })
    }
    let mut s = w.popup_look(m, window, menu).unwrap_or_else(|| {
        w.draw_menu(m, menu, true);
        vec![]
    });
    let items = &w.win.menus[&menu].items;
    let own = items.iter().enumerate().filter(|(_, x)| x.kind & OWN_DRAWN != 0 || x.picture == CALLBACK);
    s.extend(own.map(|(i, _)| act(window_step!(draw_entry), &[window as u64, menu as u64, i as u64, 1])));
    if let Some(i) = w.next_entry(menu, None, true).filter(|_| a[1] != 0) {
        let choose: Act = window_step!(|w, m, a| {
            let s = w.select(m, a[0] as usize, a[1] as u32, 0);
            w.next(m, s);
            Ok(())
        });
        s.push(act(choose, &[level as u64, i as u64]))
    }
    w.next(m, s);
    Ok(())
}

fn disappears(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let window = a[0] as u32;
    if !w.win.windows.contains_key(&window) {
        return Ok(());
    }
    w.tell_event(m, event::POPUP_END, window, event::CLIENT, 0);
    w.tell_event(m, event::HIDDEN, window, event::WINDOW, 0);
    w.tell_event(m, event::DESTROYED, window, event::WINDOW, 0);
    let Some(o) = w.menu_here(m) else { return Ok(()) };
    let menu = o.levels.iter().find(|l| l.window == window).map(|l| l.menu);
    o.levels.retain(|l| l.window != window);
    w.remove_window(m, window);
    if let Some(menu) = menu {
        w.light(m, menu, None);
    }
    Ok(())
}

fn is_closed(w: &mut Windows, m: &mut Machine, _: [u64; 8]) -> Result<(), Out> {
    let Some(o) = w.queue(m).open_menu.take() else { return Ok(()) };
    if o.quit.is_some() {
        w.queue(m).quit = o.quit
    }
    w.remove_window(m, o.next);
    let mut s = vec![];
    for l in &o.levels {
        if l.window != 0 {
            w.remove_window(m, l.window)
        }
        s.extend(w.light(m, l.menu, None))
    }
    w.next(m, s);
    Ok(())
}

fn draw_entry(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (window, menu, i) = (a[0] as u32, a[1] as u32, a[2] as u32);
    let Some(owner) = w.menu_here(m).map(|o| o.owner) else { return Ok(()) };
    let (Some(x), Some(at)) = (w.menu_entry(menu, i).cloned(), w.win.windows.get(&window).map(|x| x.client)) else {
        return Ok(());
    };
    let Some(r) = w.menu_rect(0, menu, i) else { return Ok(()) };
    let mut r = moved(&r, -at[0], -at[1]);
    if x.picture == CALLBACK && x.kind & OWN_DRAWN == 0 {
        let s = x.measured.unwrap_or([0; 2]);
        r = [r[0] + 19, r[1] + 1, r[0] + 19 + s[0], r[1] + 1 + s[1]]
    }
    let dc = w.new_window_dc(m, window, 0, None);
    let bit = |mine: u32, theirs: u32| if x.state & mine != 0 { theirs } else { 0 };
    let state =
        0x100 | bit(HIGHLIGHT, 1) | bit(1, 2) | bit(2, 4) | bit(CHECKED, 8) | if x.is_default() { 0x20 } else { 0 };
    let b = Bytes::new()
        .u32(1)
        .u32(0)
        .u32(x.id)
        .u32(a[3] as u32)
        .u32(state)
        .u32(0)
        .u64(menu as u64)
        .u64(dc)
        .raw(&rect_bytes(&r))
        .u64(x.data);
    let done: Act = window_step!(|w, m, a| {
        w.release_dc(m, a[0]);
        Ok(())
    });
    w.next(m, vec![send(owner, 0x2b, 0, Data::Block(b.0.into())), act(done, &[dc])]);
    Ok(())
}

fn turn(w: &mut Windows, m: &mut Machine, _: [u64; 8]) -> Result<(), Out> {
    let Some(o) = w.menu_here(m).cloned() else { return Ok(()) };
    let again = |s: Vec<Step>| s.into_iter().chain([act(window_step!(turn), &[])]).collect();
    if w.has_sent(m) {
        w.next(m, again(vec![act(window_step!(msg::take_sent), &[])]));
        return Ok(());
    }
    let there = w.win.windows.contains_key(&o.owner) && o.levels.iter().all(|l| w.win.menus.contains_key(&l.menu));
    if o.over || o.run.is_some() || o.levels.is_empty() || !there {
        let s = w.menu_ends(m);
        w.next(m, again(s));
        return Ok(());
    }
    if let Some(id) = o.choice {
        if let Some(o) = w.menu_here(m) {
            o.choice = None
        }
        w.next(m, again(vec![act(window_step!(goes_to), &[id as u64])]));
        return Ok(());
    }
    let before = w.queue(m).posted.len();
    match w.look_at_all(m) {
        Found::First(s) => w.next(m, again(s)),
        Found::Msg(p) => {
            let q = w.queue(m);
            q.last = (p.time, p.at, p.extra);
            let posted = q.posted.len() < before;
            let bytes = p.bytes();
            if let Some(o) = w.menu_here(m) {
                // WM_PAINT, WM_TIMER and WM_SYSTIMER do not count as activity
                o.idle &= matches!(p.msg, 0xf | 0x113 | 0x118);
                o.now = Some(p)
            }
            // MSGF_MENU
            let hook = w.hook_step(m, wh::FILTER, 2, Hooked::Message { remove: false, msg: bytes });
            let first = hook.unwrap_or(ends_with(0));
            w.next(m, again(vec![first, act(window_step!(handles), &[posted as u64])]))
        }
        Found::Nothing if !o.idle => {
            if let Some(o) = w.menu_here(m) {
                o.idle = true
            }
            let window = o.levels.last().map_or(0, |l| l.window);
            w.next(m, again(vec![num(o.owner, 0x121, 2, window as u64)]))
        }
        Found::Nothing => {
            let count = w.queue(m).count;
            return Err(w.sleep(
                m,
                Kind::Again(Cond::Queue(m.tid(), count)),
                false,
                None,
                "a choice in its menu".into(),
            ));
        }
    }
    Ok(())
}

fn handles(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let taken = w.value(m) as u32 != 0;
    let Some(p) = w.menu_here(m).and_then(|o| o.now.take()).filter(|_| !taken) else { return Ok(()) };
    let s = match p.msg {
        0x100 | 0x104 => {
            let window = w.menu_here(m).and_then(|o| o.levels.last()).map_or(0, |l| l.window);
            let mut s = if window != 0 { vec![num(window, p.msg, p.wparam, 0)] } else { vec![] };
            s.extend(w.menu_key(m, &p));
            s
        }
        0x101 | 0x105 => vec![],
        0x102 | 0x106 => w.letter(m, p.wparam as u16 as u32, false),
        0x200..=0x209 | 0xa0..=0xa9 => w.menu_mouse(m, &p, a[0] != 0),
        0x12 => {
            if let Some(o) = w.menu_here(m) {
                o.quit = Some(p.wparam as u32)
            }
            vec![]
        }
        0x118 if p.wparam == REST => {
            w.win().timers.retain(|t| t.hwnd != p.hwnd || t.id != REST);
            match w.menu_here(m).and_then(|o| Some((o.levels.iter().position(|l| l.window == p.hwnd)?, o.levels.len())))
            {
                Some((n, all)) if n + 1 == all => w.opens(m, n, false),
                _ => vec![],
            }
        }
        _ => w.dispatch_steps(m, &p),
    };
    w.next(m, s);
    Ok(())
}

/// Navigates to an item from outside. The menus on the way open one after another, since the program
/// may change each of them when it opens.
fn goes_to(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let Some(o) = w.menu_here(m).filter(|o| !o.over).cloned() else { return Ok(()) };
    let way = o.levels.first().and_then(|l| w.way_to(l.menu, a[0] as u32, 0));
    let Some(way) = way.filter(|_| a[1] < MOST_LEVELS as u64) else {
        w.menu_over(m);
        return Ok(());
    };
    let same = |n: usize| {
        o.levels[n].chosen == Some(way[n].1) && o.levels.get(n + 1).map(|l| l.menu) == way.get(n + 1).map(|x| x.0)
    };
    let n = (0..way.len() - 1).take_while(|n| *n + 1 < o.levels.len() && same(*n)).count();
    let mut s = w.closes(m, n + 1);
    s.extend(w.select(m, n, way[n].1, if o.levels[n].window == 0 { 0 } else { PICKED }));
    if n + 1 == way.len() {
        let take: Act = window_step!(|w, m, a| {
            let s = w.takes(m, a[0] as usize);
            w.next(m, s);
            Ok(())
        });
        s.push(act(take, &[n as u64]))
    } else {
        s.extend(w.opens(m, n, false));
        s.push(act(window_step!(goes_to), &[a[0], a[1] + 1]))
    }
    w.next(m, s);
    Ok(())
}

pub fn track(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let flags = a[1] as u32;
    let menu = w.menu(m, a[0])?;
    let h = w.hwnd(m, a[4])?;
    if flags & !how::KNOWN != 0 {
        return station::fail(w, m, 1004);
    }
    let not = match a[5] {
        0 => None,
        p if m.cpu.read_u32(p)? != 0x14 => return station::fail(w, m, station::INVALID_PARAMETER),
        p => Some(win::read_rect(m, p + 4)?),
    };
    if w.queue(m).open_menu.is_some() {
        return station::fail(w, m, 1446);
    }
    let steps = w.popup_steps(m, h, menu, flags, [a[2] as i32, a[3] as i32], not);
    w.run_steps(m, steps)
}
