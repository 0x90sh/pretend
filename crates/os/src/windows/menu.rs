//! Menus and accelerator tables as data. The behavior of an open menu is in [`menu_loop`].

use super::callback::{act, num, Act, Step};
use super::msg::{ends_with, Msg};
use super::*;
use pretend_keep::Keep;

pub const MENU_LEN: u32 = 0x40;
const ITEM_LEN: usize = 0x70;
const MOST_ITEMS: usize = 0x4000;

pub const SEPARATOR: u32 = 0x800;
pub const OWN_DRAWN: u32 = 0x100;
pub const GRAYED: u32 = 3;
pub const CHECKED: u32 = 8;
pub const HIGHLIGHT: u32 = 0x80;
const DEFAULT: u32 = 0x1000;
const WINDOWS_PICTURE: u32 = 0x2000_0000;

#[derive(Clone, Debug, Default, Keep)]
pub struct Item {
    pub kind: u32,
    pub state: u32,
    pub id: u32,
    pub sub: u32,
    marks: [u64; 2],
    pub text: Option<Arc<str>>,
    pub data: u64,
    pub picture: u64,
    pub words: [i32; 2],
    pub measured: Option<[i32; 2]>,
    pub themed_size: Option<[i32; 2]>,
    pub parts: Option<[u32; 8]>,
}

impl Item {
    pub fn is_default(&self) -> bool {
        self.state & DEFAULT != 0
    }

    pub fn letter(&self) -> Option<char> {
        let mut t = self.text.as_deref()?;
        let first = t.chars().next();
        while let Some((_, rest)) = t.split_once('&') {
            match rest.strip_prefix('&') {
                Some(r) => t = r,
                None => return rest.chars().next(),
            }
        }
        first
    }

    pub fn usable(&self) -> bool {
        self.state & GRAYED == 0 && self.kind & SEPARATOR == 0
    }

    pub fn checked(&self) -> bool {
        self.state & CHECKED != 0
    }
}

#[derive(Clone, Default, Keep)]
pub struct Menu {
    pub at: u32,
    pub pid: u32,
    popup: bool,
    pub items: Vec<Item>,
    list: (u32, u32),
    pub style: u32,
    data: u64,
    brush: u64,
    pub help: u32,
    pub height: u32,
    pub themed: bool,
    pub widths: [u32; 5],
}

#[derive(Clone, Keep)]
pub struct Keys {
    pub pid: u32,
    list: Vec<(u8, u16, u16)>,
}

impl Windows {
    fn new_menu(&mut self, m: &mut Machine, popup: bool) -> R {
        let desk = self.desk_of(m).id;
        let pid = m.pid();
        let Some(at) = self.heap_take(MENU_LEN) else { return station::fail(self, m, 8) };
        let Some(h) = self.new_user_handle(m, win::MENU, at, pid, desk) else { return station::fail(self, m, 8) };
        self.win().menus.insert(h, Menu { at, pid, popup, ..Menu::default() });
        self.show_menu(m, h);
        Err(Out::Raw(h as u64))
    }

    pub fn menu(&mut self, m: &mut Machine, h: u64) -> Result<u32, Out> {
        if self.win.menus.contains_key(&(h as u32)) {
            Ok(h as u32)
        } else {
            Err(self.no(m, 1401))
        }
    }

    pub fn show_menu(&mut self, m: &mut Machine, h: u32) {
        let Some(x) = self.win.menus.get(&h).cloned() else { return };
        let start = x.items.len() * ITEM_LEN;
        let texts: Vec<Option<Vec<u8>>> = x.items.iter().map(|i| i.text.as_ref().map(|t| to_wide(t))).collect();
        let need = start + texts.iter().flatten().map(|t| t.len() + 2).sum::<usize>();
        self.heap_give(x.list.0, x.list.1);
        let list = if need == 0 { 0 } else { self.heap_take(need as u32).unwrap_or(0) };
        if list != 0 {
            let (mut items, mut tail) = (Bytes::new(), Bytes::new());
            for (n, (i, t)) in x.items.iter().zip(&texts).enumerate() {
                let sub = self.win.menus.get(&i.sub).map_or(0, |s| s.at as u64);
                let text = t.as_ref().map_or(0, |_| list as u64 + (start + tail.0.len()) as u64);
                let len = t.as_ref().map_or(0, |t| t.len() as u32 / 2);
                items = items.u32(i.kind).u32(i.state).u32(i.id).u32(0).u64(sub).u64(i.marks[0]).u64(i.marks[1]);
                items = items.u64(text).u32(len).u32(0).u64(i.data).to(n * ITEM_LEN + 0x60).u64(i.picture).u64(0);
                if let Some(t) = t {
                    tail = tail.raw(t).u16(0)
                }
            }
            self.heap_write(m, list, &items.raw(&tail.0).0)
        }
        let count = if list == 0 { 0 } else { x.items.len() as u32 };
        let b = Bytes::new().u64(h as u64).u64(x.at as u64).u64(x.data).u64(x.brush).u64(list as u64);
        let b = b.u32(x.style | x.popup as u32).u32(count).u32(x.help).u32(x.height).to(MENU_LEN as usize);
        self.heap_write(m, x.at, &b.0);
        if let Some(x) = self.win().menus.get_mut(&h) {
            x.list = (list, need as u32)
        }
    }

    pub fn find_item(&self, h: u32, item: u32, by_place: bool, deep: u32) -> Option<(u32, usize)> {
        let x = self.win.menus.get(&h).filter(|_| deep < 25)?;
        if by_place {
            return ((item as usize) < x.items.len()).then_some((h, item as usize));
        }
        for (i, e) in x.items.iter().enumerate() {
            let below = if e.sub != 0 { self.find_item(e.sub, item, false, deep + 1) } else { None };
            if below.is_some() {
                return below;
            }
            if e.id == item && item != u32::MAX {
                return Some((h, i));
            }
        }
        None
    }

    pub fn drop_menu(&mut self, m: &mut Machine, h: u32) {
        let Some(x) = self.win().menus.remove(&h) else { return };
        self.heap_give(x.list.0, x.list.1);
        self.heap_give(x.at, MENU_LEN);
        self.drop_user_handle(m, h);
        for i in x.items.iter().filter(|i| i.sub != 0) {
            self.drop_menu(m, i.sub)
        }
        let used: Vec<u32> = self.win.windows.values().filter(|w| w.menu == h).map(|w| w.hwnd).collect();
        for w in used {
            self.change(m, w, |w| w.menu = 0)
        }
    }

    fn holds_menu(&self, root: u32, h: u32, deep: u32) -> bool {
        root == h
            || deep > 25
            || self
                .win
                .menus
                .get(&root)
                .is_some_and(|x| x.items.iter().any(|i| i.sub != 0 && self.holds_menu(i.sub, h, deep + 1)))
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserCreateMenu", |w, m, _| w.new_menu(m, false)),
    ("UserCreatePopupMenu", |w, m, _| w.new_menu(m, true)),
    ("UserDestroyMenu", |w, m, a| {
        let h = w.menu(m, a[0])?;
        w.drop_menu(m, h);
        Err(Out::Raw(1))
    }),
    ("UserThunkedMenuItemInfo", item_info),
    ("UserThunkedMenuInfo", menu_info),
    ("UserEnableMenuItem", |w, m, a| change_state(w, m, a, GRAYED)),
    ("UserCheckMenuItem", |w, m, a| change_state(w, m, a, CHECKED)),
    ("UserHiliteMenuItem", |w, m, a| {
        w.hwnd(m, a[0])?;
        let h = w.menu(m, a[1])?;
        let flags = a[3] as u32;
        let Some((menu, i)) = w.find_item(h, a[2] as u32, flags & 0x400 != 0, 0) else { return Err(Out::Raw(0)) };
        let x = &mut w.win().menus.get_mut(&menu).unwrap().items[i];
        let new = x.state & !HIGHLIGHT | flags & HIGHLIGHT;
        let changed = std::mem::replace(&mut x.state, new) != new;
        w.show_menu(m, menu);
        if changed {
            let mut s = w.choice_look(m, menu, &[i as u32]);
            s.push(msg::ends_with(1));
            return w.run_steps(m, s);
        }
        Err(Out::Raw(1))
    }),
    ("UserRemoveMenu", |w, m, a| remove(w, m, a, false)),
    ("UserDeleteMenu", |w, m, a| remove(w, m, a, true)),
    ("UserSetMenuDefaultItem", |w, m, a| {
        let h = w.menu(m, a[0])?;
        let found = w.find_item(h, a[1] as u32, a[2] as u32 != 0, 0).filter(|f| f.0 == h).map(|f| f.1);
        if found.is_none() && a[1] as u32 != u32::MAX {
            return Err(Out::Raw(0));
        }
        w.set_default(m, h, found);
        Err(Out::Raw(1))
    }),
    ("UserSetMenu", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let menu = if a[1] == 0 { 0 } else { w.menu(m, a[1])? };
        if w.win.windows[&h].style & win::style::CHILD != 0 {
            return station::fail(w, m, 1436);
        }
        w.change(m, h, |x| x.menu = menu);
        let steps = place::frame_changed(w, h);
        w.run_steps(m, steps)
    }),
    ("UserDrawMenuBar", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let steps = place::frame_changed(w, h);
        w.run_steps(m, steps)
    }),
    ("UserGetSystemMenu", system_menu),
    ("UserSetSysMenu", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        w.set_system_menu(m, h)?;
        Err(Out::Raw(1))
    }),
    ("UserSetSystemMenu", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let menu = w.menu(m, a[1])?;
        w.change(m, h, |x| x.system_menu = menu);
        Err(Out::Raw(1))
    }),
    ("UserSetDialogSystemMenu", |_, _, _| Err(Out::Raw(1))),
    ("UserTrackPopupMenuEx", menu_loop::track),
    ("UserEndMenu", |w, m, _| {
        w.break_menu(m);
        Err(Out::Raw(1))
    }),
    ("UserCreateAcceleratorTable", |w, m, a| {
        let n = a[1] as u32 as usize;
        if n == 0 || n > MOST_ITEMS {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let b = m.cpu.read_vec(a[0], n * 6)?;
        let word = |c: &[u8], i: usize| u16::from_le_bytes([c[i], c[i + 1]]);
        let list = b.chunks(6).map(|c| (c[0] & 0x7f, word(c, 2), word(c, 4))).collect();
        let (desk, pid) = (w.desk_of(m).id, m.pid());
        let Some(h) = w.new_user_handle(m, win::KEYS, 0, pid, desk) else { return station::fail(w, m, 8) };
        w.win().keys.insert(h, Keys { pid, list });
        Err(Out::Raw(h as u64))
    }),
    ("UserCopyAcceleratorTable", |w, m, a| {
        let Some(k) = w.win.keys.get(&(a[0] as u32)).cloned() else { return station::fail(w, m, 1403) };
        if a[1] == 0 {
            return Err(Out::Raw(k.list.len() as u64));
        }
        let n = k.list.len().min(a[2] as u32 as usize);
        let b = k.list[..n].iter().fold(Bytes::new(), |b, k| b.u8(k.0).u8(0).u16(k.1).u16(k.2));
        m.cpu.write(a[1], &b.0)?;
        Err(Out::Raw(n as u64))
    }),
    ("UserDestroyAcceleratorTable", |w, m, a| {
        if w.win().keys.remove(&(a[0] as u32)).is_none() {
            return station::fail(w, m, 1403);
        }
        w.drop_user_handle(m, a[0] as u32);
        Err(Out::Raw(1))
    }),
    ("UserTranslateAccelerator", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let Some(k) = w.win.keys.get(&(a[1] as u32)).cloned() else { return station::fail(w, m, 1403) };
        let p = Msg::read(m, a[2])?;
        let down = &w.hands(m).down;
        let bit = |k: u8, b: u8| if down.contains(&k) { b } else { 0 };
        let held = bit(0x10, 4) | bit(0x11, 8) | bit(0x12, 0x10);
        let fits = |(flags, key, _): &&(u8, u16, u16)| {
            p.wparam as u16 == *key
                && match p.msg {
                    0x100 | 0x104 => flags & 1 != 0 && flags & 0x1c == held,
                    // WM_CHAR, WM_SYSCHAR
                    0x102 | 0x106 => flags & 1 == 0 && (flags & 0x10 != 0) == (p.msg == 0x106),
                    _ => false,
                }
        };
        let Some((.., cmd)) = k.list.iter().find(fits) else { return Err(Out::Raw(0)) };
        let mut s = shortcut_steps(w, m, h, *cmd);
        s.push(ends_with(1));
        w.run_steps(m, s)
    }),
];

fn menu_info(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.menu(m, a[0])?;
    let b = m.cpu.read_vec(a[1], 0x28)?;
    let d = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let n = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let what = d(4);
    let x = w.win().menus.get_mut(&h).unwrap();
    for (bit, to, v) in [(0x10, &mut x.style, d(8) & 0xfc00_0000), (1, &mut x.height, d(12)), (4, &mut x.help, d(0x18))]
    {
        if what & bit != 0 {
            *to = v
        }
    }
    for (bit, to, v) in [(2, &mut x.brush, n(0x10)), (8, &mut x.data, n(0x20))] {
        if what & bit != 0 {
            *to = v
        }
    }
    w.show_menu(m, h);
    Err(Out::Raw(1))
}

fn item_info(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.menu(m, a[0])?;
    let (item, by_place, new) = (a[1] as u32, a[2] as u32 != 0, a[3] as u32 != 0);
    let b = m.cpu.read_vec(a[4], 0x50)?;
    let d = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let n = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let what = d(4);
    let text = if a[5] == 0 || m.cpu.read_u64(a[5] + 8)? == 0 { None } else { Some(text(m, a[5])?) };
    let (menu, place) = match w.find_item(h, item, by_place, 0) {
        Some(f) => f,
        None if new => (h, usize::MAX),
        None => return station::fail(w, m, 1456),
    };
    let sub = if what & 4 != 0 { Some(n(0x18) as u32).filter(|s| w.win.menus.contains_key(s)).unwrap_or(0) } else { 0 };
    if sub != 0 && w.holds_menu(sub, menu, 0) {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let items = &w.win.menus[&menu].items;
    if new && items.len() >= MOST_ITEMS {
        return station::fail(w, m, 8);
    }
    let mut x = if new { Item::default() } else { items[place].clone() };
    let old = x.sub;
    if what & 0x10 != 0 {
        x.kind = d(8);
        let picture = x.kind & 4 != 0;
        x.picture = if picture { n(0x38) } else { 0 };
        x.text = text.as_deref().filter(|_| !picture && x.kind & SEPARATOR == 0).map(Into::into)
    }
    if what & 0x40 != 0 {
        x.text = text.as_deref().map(Into::into)
    }
    if what & 0x100 != 0 {
        x.kind = d(8)
    }
    if what & 1 != 0 {
        x.state = d(12)
    }
    if what & 2 != 0 {
        x.id = d(0x10)
    }
    if what & 4 != 0 {
        x.sub = sub
    }
    if what & 8 != 0 {
        x.marks = [n(0x20), n(0x28)]
    }
    if what & 0x20 != 0 {
        x.data = n(0x30)
    }
    if what & 0x80 != 0 {
        x.picture = n(0x48)
    }
    // an item without any content is a separator, which cannot be selected
    if x.text.is_none() && x.picture == 0 && x.kind & 0x104 == 0 {
        x.kind |= SEPARATOR
    }
    if x.kind & SEPARATOR != 0 {
        x.state |= GRAYED
    }
    x.state = x.state & !WINDOWS_PICTURE | if menu_place::of_windows(x.picture) { WINDOWS_PICTURE } else { 0 };
    (x.measured, x.parts, x.themed_size) = (None, None, None);
    w.measure_entry(m, &mut x);
    let items = &mut w.win().menus.get_mut(&menu).unwrap().items;
    if new {
        items.insert(place.min(items.len()), x)
    } else {
        items[place] = x
    }
    if old != 0 && old != sub && what & 4 != 0 {
        w.drop_menu(m, old)
    }
    w.show_menu(m, menu);
    Err(Out::Raw(1))
}

fn change_state(w: &mut Windows, m: &mut Machine, a: &A, bits: u32) -> R {
    let h = w.menu(m, a[0])?;
    let flags = a[2] as u32;
    let Some((menu, i)) = w.find_item(h, a[1] as u32, flags & 0x400 != 0, 0) else {
        return Err(Out::Raw(u32::MAX as u64));
    };
    let x = &mut w.win().menus.get_mut(&menu).unwrap().items[i];
    let old = x.state & bits;
    x.state = x.state & !bits | flags & bits;
    w.show_menu(m, menu);
    Err(Out::Raw(old as u64))
}

fn remove(w: &mut Windows, m: &mut Machine, a: &A, below: bool) -> R {
    let h = w.menu(m, a[0])?;
    let Some((menu, i)) = w.find_item(h, a[1] as u32, a[2] as u32 & 0x400 != 0, 0) else { return Err(Out::Raw(0)) };
    let x = w.win().menus.get_mut(&menu).unwrap().items.remove(i);
    if below && x.sub != 0 {
        w.drop_menu(m, x.sub)
    }
    w.show_menu(m, menu);
    Err(Out::Raw(1))
}

fn system_menu(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    let old = w.win.windows[&h].system_menu;
    if a[1] as u32 != 0 {
        w.drop_menu(m, old);
        w.change(m, h, |x| x.system_menu = 0);
        return Err(Out::Raw(0));
    }
    if old != 0 || w.win.windows[&h].style & win::style::SYSMENU == 0 {
        return Err(Out::Raw(old as u64));
    }
    let answer: Act = window_step!(|w, m, a| {
        let menu = w.win.windows.get(&(a[0] as u32)).map_or(0, |x| x.system_menu);
        w.set_value(m, menu as u64);
        Ok(())
    });
    w.run_steps(
        m,
        vec![act(window_step!(|w, m, a| w.load_system_menu(m, a[0] as u32)), &[h as u64]), act(answer, &[h as u64])],
    )
}

impl Windows {
    pub fn load_system_menu(&mut self, m: &mut Machine, h: u32) -> Result<(), Out> {
        if self.win.windows.get(&h).is_none_or(|x| x.system_menu != 0) {
            return Ok(());
        }
        let keep: Act = window_step!(|w, m, a| {
            let outer = w.value(m) as u32;
            let menu = w.win.menus.get(&outer).and_then(|x| x.items.first()).map_or(outer, |i| i.sub);
            w.change(m, a[0] as u32, |x| x.system_menu = menu);
            for i in w.win().menus.get_mut(&menu).map_or(&mut [][..], |x| &mut x.items) {
                i.picture = match i.id {
                    0xf060 => 8,
                    0xf120 => 9,
                    0xf030 => 10,
                    0xf020 => 11,
                    _ => continue,
                };
                i.state |= WINDOWS_PICTURE
            }
            // MNS_CHECKORBMP
            if let Some(x) = w.win().menus.get_mut(&menu) {
                x.style = 0x400_0000
            }
            w.show_menu(m, menu);
            Ok(())
        });
        self.next(m, vec![act(window_step!(|w, m, _| w.load_menu(m, 0, 0x10)), &[]), act(keep, &[h as u64])]);
        Ok(())
    }

    pub fn set_system_menu(&mut self, m: &mut Machine, h: u32) -> Result<(), Out> {
        use win::style::*;
        const NO_CLOSE: u32 = 0x200;
        let Some(x) = self.win.windows.get(&h) else { return Ok(()) };
        let (menu, style) = (x.system_menu, x.style);
        let closes = self.win.class_of(h).is_none_or(|c| c.style & NO_CLOSE == 0);
        let (small, large) = (style & MINIMIZE != 0, style & MAXIMIZE != 0);
        let can = |id: u32| match id {
            0xf120 => small || large,
            0xf010 => !large,
            0xf000 => style & THICKFRAME != 0 && !small && !large,
            0xf020 => style & MINIMIZEBOX != 0 && !small,
            0xf030 => style & MAXIMIZEBOX != 0 && !large,
            _ => closes,
        };
        let Some(x) = self.win().menus.get_mut(&menu) else { return Ok(()) };
        for i in x.items.iter_mut().filter(|i| matches!(i.id, 0xf120 | 0xf010 | 0xf000 | 0xf020 | 0xf030 | 0xf060)) {
            i.state = i.state & !GRAYED | if can(i.id) { 0 } else { GRAYED }
        }
        self.show_menu(m, menu);
        Ok(())
    }

    fn set_default(&mut self, m: &mut Machine, h: u32, place: Option<usize>) {
        let Some(mut x) = self.win().menus.remove(&h) else { return };
        for (i, e) in x.items.iter_mut().enumerate().filter(|(i, e)| e.is_default() != (Some(*i) == place)) {
            e.state = e.state & !DEFAULT | if Some(i) == place { DEFAULT } else { 0 };
            self.measure_entry(m, e)
        }
        self.win().menus.insert(h, x);
        self.show_menu(m, h)
    }
}

fn shortcut_steps(w: &mut Windows, m: &mut Machine, h: u32, cmd: u16) -> Vec<Step> {
    let x = &w.win.windows[&h];
    let bar = if x.style & win::style::CHILD == 0 { x.menu } else { 0 };
    let ask = |root: u32, menu: u32, system: bool| {
        let place = w.win.menus[&root].items.iter().position(|i| w.holds_menu(i.sub, menu, 0)).unwrap_or(0);
        vec![num(h, 0x116, root as u64, 0), num(h, 0x117, menu as u64, place as u64 | (system as u64) << 16)]
    };
    let send: Act = window_step!(|w, m, a| {
        let [h, menu, id, msg, ..] = a;
        let on = |x: &Menu| x.items.iter().find(|i| i.id == id as u32).is_some_and(|i| i.usable());
        if menu == 0 || w.win.menus.get(&(menu as u32)).is_some_and(on) {
            let (wp, lp) = if msg == 0x111 { (0x1_0000 | id, 0) } else { (id, 0x1_0000) };
            w.next(m, vec![num(h as u32, msg as u32, wp, lp)])
        }
        Ok(())
    });
    let end = |menu: u32, msg: u64| act(send, &[h as u64, menu as u64, cmd as u64, msg]);
    for (root, msg) in [(bar, 0x111), (x.system_menu, 0x112)] {
        if let Some((menu, _)) = w.find_item(root, cmd as u32, false, 0).filter(|_| root != 0) {
            let mut s = ask(root, menu, msg == 0x112);
            s.push(end(menu, msg));
            return s;
        }
    }
    let _ = m;
    vec![end(0, 0x111)]
}
