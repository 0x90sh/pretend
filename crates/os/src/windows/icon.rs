//! Cursors, icons and the caret.

use super::emblems::{self, Picture};
use super::pictures::Bitmap;
use super::*;
use pretend_keep::Keep;

#[derive(Clone, Default, Debug, Keep)]
pub struct Icon {
    pub pid: u32,
    pub cursor: bool,
    pub hot: [i16; 2],
    pub size: [i32; 2],
    bits: u32,
    pub from: From,
    shared: bool,
    order: u64,
    pub picture: Option<Arc<Picture>>,
    pub steps: Arc<[u32]>,
    /// How long each step is shown, in 1/60 of a second.
    rates: Arc<[u32]>,
}

#[derive(Clone, Default, Debug, PartialEq, Keep)]
pub struct From {
    pub module: Arc<str>,
    pub number: u32,
    text: Arc<str>,
}

impl From {
    fn read(m: &mut Machine, module: u64, name: u64) -> Result<From, Out> {
        let module = if module != 0 && m.cpu.read_u64(module + 8)? != 0 { text(m, module)? } else { String::new() };
        let n = if name != 0 { m.cpu.read_u64(name + 8)? } else { 0 };
        let named = if n >> 16 != 0 { text(m, name)? } else { String::new() };
        Ok(From { module: module.into(), number: if n >> 16 == 0 { n as u32 } else { 0 }, text: named.into() })
    }

    fn same(&self, other: &From) -> bool {
        fn short(t: &str) -> &str {
            let t = t.rsplit(['\\', '/']).next().unwrap_or("");
            if t.len() >= 6 && t.is_char_boundary(6) && t[..6].eq_ignore_ascii_case("user32") {
                "USER32"
            } else {
                t
            }
        }
        let same = self.module.eq_ignore_ascii_case(&other.module)
            || short(&self.module) == "USER32" && short(&other.module) == "USER32";
        same && self.number == other.number && self.text.eq_ignore_ascii_case(&other.text)
    }
}

const CURSORS: [u32; 16] = [
    0x7f00, 0x7f01, 0x7f02, 0x7f03, 0x7f04, 0x7f80, 0x7f81, 0x7f82, 0x7f83, 0x7f84, 0x7f85, 0x7f86, 0x7f88, 0x7f89,
    0x7f8a, 0x7f8b,
];

const ICONS: [u32; 7] = [0x7f00, 0x7f01, 0x7f02, 0x7f03, 0x7f04, 0x7f05, 0x7f06];
const FIRST_CURSOR: u32 = 3;
const FIRST_ICON: u32 = 0x2b;
const LEN: u32 = 0x100;

impl Windows {
    pub fn system_cursors(&mut self, m: &mut Machine) {
        let all = CURSORS.iter().enumerate().map(|(i, n)| (FIRST_CURSOR + i as u32 * 2, *n, true));
        let all: Vec<_> =
            all.chain(ICONS.iter().enumerate().map(|(i, n)| (FIRST_ICON + i as u32 * 2, *n, false))).collect();
        for (place, n, cursor) in all {
            let at = self.heap_take(LEN).unwrap_or(0);
            let h = self.fixed_user_handle(m, place, win::CURSOR, at);
            let icon = Icon {
                cursor,
                hot: [if cursor { 0 } else { 16 }; 2],
                size: [32, 32],
                bits: 32,
                from: From { module: "USER32".into(), number: n, ..From::default() },
                ..Icon::default()
            };
            self.win().icons.insert(h, icon);
        }
    }

    pub fn drop_icon(&mut self, h: u32) {
        if let Some(p) = self.win().icons.remove(&h).and_then(|i| i.picture) {
            self.draw().held -= p.weight()
        }
    }

    pub fn system_cursor(&self, n: u32) -> u64 {
        let place = CURSORS.iter().position(|c| *c == n).map_or(0, |i| FIRST_CURSOR + i as u32 * 2);
        self.win
            .icons
            .range(..=0xffff_ffff)
            .find(|(h, i)| **h & 0xffff == place && i.pid == 0)
            .map_or(0, |i| *i.0 as u64)
    }

    pub fn icon(&mut self, m: &mut Machine, h: u64) -> Result<Icon, Out> {
        match self.win.icons.get(&(h as u32)) {
            Some(i) => Ok(i.clone()),
            None => Err(self.no(m, 1402)),
        }
    }
}

fn one(_: &mut Windows, _: &mut Machine, _: &A) -> R {
    Err(Out::Raw(1))
}

fn tell(m: &mut Machine, at: u64, t: &str) -> Result<(), Out> {
    let (room, to) = (m.cpu.read_u16(at + 2)? as usize, m.cpu.read_u64(at + 8)?);
    let b: Vec<u8> = t.encode_utf16().take(room).flat_map(u16::to_le_bytes).collect();
    m.cpu.write(to, &b)?;
    m.cpu.write(at, &(b.len() as u16 / 2).to_le_bytes())?;
    Ok(())
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserFindExistingCursorIcon", |w, m, a| {
        w.desk_of(m);
        let from = From::read(m, a[0], a[1])?;
        let cursor = m.cpu.read_u32(a[2] + 8)? == 1;
        let size = [m.cpu.read_u32(a[2] + 12)?, m.cpu.read_u32(a[2] + 16)?].map(|v| v as i32);
        let pid = m.pid();
        let fits = |i: &Icon| {
            let own = i.pid == pid && i.shared && (0..2).all(|k| size[k] == 0 || size[k] == i.size[k]);
            i.cursor == cursor && (i.pid == 0 || own) && i.from.same(&from)
        };
        Err(Out::Raw(
            w.win
                .icons
                .iter()
                .filter(|x| fits(x.1))
                .max_by_key(|x| (x.1.pid == 0, x.1.order))
                .map_or(0, |x| *x.0 as u64),
        ))
    }),
    ("UserCreateEmptyCursorObject", |w, m, _| {
        let desk = w.desk_of(m).id;
        let pid = m.pid();
        let Some(at) = w.heap_take(LEN) else { return station::fail(w, m, 8) };
        let Some(h) = w.new_user_handle(m, win::CURSOR, at, pid, desk) else { return station::fail(w, m, 8) };
        w.win().icons.insert(h, Icon { pid, size: [32, 32], ..Icon::default() });
        Err(Out::Raw(h as u64))
    }),
    ("UserSetCursorIconDataEx", |w, m, a| {
        const SHARED: i32 = 4;
        const MOVES: i32 = 8;
        const MOST_STEPS: u32 = 1000;
        w.icon(m, a[0])?;
        let b = m.cpu.read_vec(a[3], 0x88)?;
        let d = |i: usize| i32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let long = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        if d(0x18) & MOVES == 0 && (d(0x54) == 0 || d(0x58) == 0) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let from = From::read(m, a[1], a[2])?;
        w.order += 1;
        let order = w.order;
        let (mut steps, mut rates) = (vec![], vec![]);
        if d(0x18) & MOVES != 0 {
            let (all, order) = ((d(0x64) as u32).min(MOST_STEPS), (d(0x60) as u32).min(MOST_STEPS));
            let list = long(0x68);
            for i in 0..order as u64 {
                let k = if long(0x70) != 0 { m.cpu.read_u32(list.wrapping_add(long(0x70)) + i * 4)? } else { i as u32 };
                if k < all {
                    steps.push(m.cpu.read_u64(list + k as u64 * 8)? as u32);
                    rates.push(if long(0x78) != 0 {
                        m.cpu.read_u32(list.wrapping_add(long(0x78)) + i * 4)?
                    } else {
                        0
                    })
                }
            }
        }
        let (mask, color) = (w.take_bitmap(m, long(0x20))?, w.take_bitmap(m, long(0x28))?);
        w.delete(m, long(0x30) as u32);
        let fits = |p: &Picture| p.size()[0] == p.mask.size[0] && p.size()[1] <= p.mask.size[1];
        let new = mask.map(|mask| Picture { mask, color }).filter(fits);
        if let Some(p) = &new {
            w.keep(m, p.weight() as usize)?;
            w.draw().held += p.weight()
        }
        let old = w.win().icons.get_mut(&(a[0] as u32)).and_then(|i| i.picture.take());
        w.draw().held -= old.map_or(0, |p| p.weight());
        let i = w.win().icons.get_mut(&(a[0] as u32)).unwrap();
        i.cursor = d(0x10) as u16 == 1;
        i.bits = d(0x50) as u32;
        (i.from, i.shared, i.order) = (from, d(0x18) & SHARED != 0, order);
        i.size = new.as_ref().map_or([d(0x54), d(0x58)], |p| p.size());
        i.hot = if i.cursor { [d(0x1c) as i16, (d(0x1c) >> 16) as i16] } else { i.size.map(|v| (v / 2) as i16) };
        i.picture = new.map(Arc::new);
        if let Some(first) = steps.first().and_then(|h| w.win.icons.get(h)).cloned() {
            let i = w.win().icons.get_mut(&(a[0] as u32)).unwrap();
            (i.hot, i.size, i.bits) = (first.hot, first.size, first.bits);
            (i.steps, i.rates) = (steps.into(), rates.into())
        }
        Err(Out::Raw(1))
    }),
    ("UserDestroyCursor", |w, m, a| {
        let i = w.icon(m, a[0])?;
        if i.pid == m.pid() && !i.shared {
            w.drop_icon(a[0] as u32);
            w.drop_user_handle(m, a[0] as u32)
        }
        Err(Out::Raw(1))
    }),
    ("UserGetIconInfo", |w, m, a| {
        w.icon(m, a[0])?;
        let p = w.emblem(m, a[0] as u32, 0);
        let i = w.icon(m, a[0])?;
        let upper = p
            .as_ref()
            .filter(|p| p.color.is_some() && a[5] as u32 == 0)
            .map(|p| Bitmap { size: p.size(), ..p.mask.clone() });
        let mask = pictures::handed(w, m, upper.as_ref().or(p.as_ref().map(|p| &p.mask)))?;
        let color = pictures::handed(w, m, p.as_ref().and_then(|p| p.color.as_ref()))?;
        let b =
            Bytes::new().u32(!i.cursor as u32).u32(i.hot[0] as u32).u32(i.hot[1] as u32).u32(0).u64(mask).u64(color);
        m.cpu.write(a[1], &b.0)?;
        if a[2] != 0 {
            tell(m, a[2], &i.from.module)?
        }
        if a[3] != 0 {
            tell(m, a[3], &i.from.text)?;
            if i.from.number != 0 {
                m.cpu.write(a[3], &1u16.to_le_bytes())?;
                m.cpu.write_u64(a[3] + 8, i.from.number as u64)?
            }
        }
        if a[4] != 0 {
            m.cpu.write_u32(a[4], i.bits)?
        }
        Err(Out::Raw(1))
    }),
    ("UserGetIconSize", |w, m, a| {
        let i = w.icon(m, a[0])?;
        m.cpu.write_u32(a[2], i.size[0] as u32)?;
        m.cpu.write_u32(a[3], i.size[1] as u32 * 2)?;
        Err(Out::Raw(1))
    }),
    ("UserGetCursorFrameInfo", |w, m, a| {
        let i = w.icon(m, a[0])?;
        let k = a[1] as u32 as usize;
        let (h, rate, count) = match i.steps.len() {
            0 => (a[0], 0, 1),
            n if k < n => (i.steps[k] as u64, i.rates[k], n as u32),
            _ => return Err(Out::Raw(0)),
        };
        m.cpu.write_u32(a[2], rate)?;
        m.cpu.write_u32(a[3], count)?;
        Err(Out::Raw(h))
    }),
    ("UserDrawIconEx", emblems::draw),
    ("UserInternalGetWindowIcon", |w, m, a| {
        w.hwnd(m, a[0])?;
        Err(Out::Raw(0))
    }),
    ("UserSetCursor", |w, m, a| {
        let c = a[0] as u32;
        if c != 0 && !w.win.icons.contains_key(&c) {
            return station::fail(w, m, 1402);
        }
        Err(Out::Raw(std::mem::replace(&mut w.hands(m).cursor, c as u64)))
    }),
    ("UserGetCursor", |w, m, _| Err(Out::Raw(w.hands(m).cursor))),
    ("UserShowCursor", |w, m, a| {
        let q = w.hands(m);
        q.cursor_hidden += if a[0] as u32 != 0 { -1 } else { 1 };
        Err(Out::Raw(-(q.cursor_hidden as i64) as u32 as u64))
    }),
    ("UserHideCursorNoCapture", |_, _, _| Err(Out::Raw(0))),
    ("UserGetCursorInfo", |w, m, a| {
        if m.cpu.read_u32(a[0])? != 24 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let (c, at) = (w.hands(m).cursor, w.win.cursor);
        m.cpu.write(a[0], &Bytes::new().u32(24).u32(1).u64(c).u32(at[0] as u32).u32(at[1] as u32).0)?;
        Err(Out::Raw(1))
    }),
    ("UserCreateCaret", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        if w.win.windows[&h].tid != m.tid() {
            return Err(Out::Raw(0));
        }
        no_caret(w, m);
        let size = match a[1] {
            0 | 1 => [2, 3].map(|i| if a[i] as i32 == 0 { 1 } else { a[i] as i32 }),
            b => match w.thing(b).map(|t| &t.thing) {
                Some(gdi::Thing::Bitmap(b)) => b.size,
                _ => [0; 2],
            },
        };
        let hands = w.hands(m);
        let [x, y] = hands.caret_at;
        hands.caret = Some((h, [x, y, size[0], size[1]], 1));
        w.tell_event(m, event::CREATED, h, event::CARET, 0);
        Err(Out::Raw(1))
    }),
    (
        "UserDestroyCaret",
        |w, m, _| if no_caret(w, m) { Err(Out::Raw(1)) } else { station::fail(w, m, station::DENIED) },
    ),
    ("UserSetCaretPos", |w, m, a| {
        let Some(c) = &mut w.hands(m).caret else { return station::fail(w, m, station::DENIED) };
        let to = [a[0] as i32, a[1] as i32];
        if c.1[..2] != to {
            c.1[..2].copy_from_slice(&to);
            let h = c.0;
            w.tell_event(m, event::PLACE, h, event::CARET, 0)
        }
        Err(Out::Raw(1))
    }),
    ("UserGetCaretPos", |w, m, a| {
        let hands = w.hands(m);
        let [x, y] = hands.caret.map_or(hands.caret_at, |c| [c.1[0], c.1[1]]);
        m.cpu.write(a[0], &Bytes::new().u32(x as u32).u32(y as u32).0)?;
        Err(Out::Raw(1))
    }),
    ("UserShowCaret", |w, m, a| caret_count(w, m, a, -1)),
    ("UserHideCaret", |w, m, a| caret_count(w, m, a, 1)),
    ("UserGetCaretBlinkTime", |_, _, _| Err(Out::Raw(530))),
    ("UserSetCaretBlinkTime", one),
];

fn no_caret(w: &mut Windows, m: &mut Machine) -> bool {
    let Some((h, _, hidden)) = w.hands(m).take_caret() else { return false };
    if hidden == 0 {
        w.tell_event(m, event::HIDDEN, h, event::CARET, 0)
    }
    w.tell_event(m, event::DESTROYED, h, event::CARET, 0);
    true
}

fn caret_count(w: &mut Windows, m: &mut Machine, a: &A, by: i32) -> R {
    let h = a[0] as u32;
    let Some(c) = &mut w.hands(m).caret else { return station::fail(w, m, station::DENIED) };
    if h != 0 && c.0 != h {
        return Err(Out::Raw(0));
    }
    let (h, old) = (c.0, c.2);
    c.2 = (old + by).max(0);
    if (old == 0) != (c.2 == 0) {
        w.tell_event(m, if old == 0 { event::HIDDEN } else { event::SHOWN }, h, event::CARET, 0)
    }
    Err(Out::Raw(1))
}
