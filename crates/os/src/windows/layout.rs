//! Keyboard layouts, read from the layout libraries of Windows (`KBDUS.DLL` and others).

use super::*;
use crate::pe::Pe;
use pretend_keep::Keep;

pub const SHIFT: u8 = 0x10;
pub const CTRL: u8 = 0x11;
pub const ALT: u8 = 0x12;
pub const CAPS: u8 = 0x14;

/// Special values in the character table (`WCH_NONE` and others).
const NONE: u16 = 0xf000;
const DEAD: u16 = 0xf001;
const LIGATURE: u16 = 0xf002;
const CAPLOK: u8 = 1;
const CAPLOK_ALTGR: u8 = 4;
/// `KLLF_ALTGR`: the right ALT key also acts as CTRL.
const HAS_ALTGR: u32 = 1;
const MOST: usize = 0x400;

const NUMBERS: [(u8, u8); 11] = [
    (0x60, 0x2d),
    (0x61, 0x23),
    (0x62, 0x28),
    (0x63, 0x22),
    (0x64, 0x25),
    (0x65, 0xc),
    (0x66, 0x27),
    (0x67, 0x24),
    (0x68, 0x26),
    (0x69, 0x21),
    (0x6e, 0x2e),
];

#[derive(Clone, Debug, Default, Keep)]
struct Row {
    attributes: u8,
    chars: Vec<u16>,
    dead: Vec<u16>,
}

#[derive(Clone, Debug, Default, Keep)]
pub struct Layout {
    pub id: u64,
    pub name: Arc<str>,
    keys: Vec<u16>,
    e0: Vec<(u8, u16)>,
    e1: Vec<(u8, u16)>,
    held: Vec<(u8, u8)>,
    columns: Vec<u8>,
    rows: BTreeMap<u8, Row>,
    accents: Vec<(u16, u16, u16)>,
    names: [BTreeMap<u8, Arc<str>>; 2],
    dead_names: Vec<(u16, Arc<str>)>,
    ligatures: Vec<(u8, u16, Vec<u16>)>,
    flags: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Given {
    Nothing,
    Chars(Vec<u16>),
    Accent(u16),
}

struct Look<'a> {
    pe: Pe,
    d: &'a [u8],
}

impl Look<'_> {
    fn n<const N: usize>(&self, rva: u64) -> Option<[u8; N]> {
        let at = self.pe.offset(u32::try_from(rva).ok()?)?;
        self.d.get(at..at + N)?.try_into().ok()
    }

    fn b(&self, rva: u64) -> Option<u8> {
        self.n::<1>(rva).map(|b| b[0])
    }

    fn w(&self, rva: u64) -> Option<u16> {
        self.n(rva).map(u16::from_le_bytes)
    }

    fn d(&self, rva: u64) -> Option<u32> {
        self.n(rva).map(u32::from_le_bytes)
    }

    fn p(&self, rva: u64) -> Option<u64> {
        let v = u64::from_le_bytes(self.n(rva)?);
        Some(if v == 0 { 0 } else { v.wrapping_sub(self.pe.base) })
    }

    fn text(&self, rva: u64) -> Option<Vec<u16>> {
        (0..256).map(|i| self.w(rva + i * 2)).take_while(|c| *c != Some(0)).collect()
    }
}

impl Layout {
    fn read(d: &[u8], at: Option<u64>) -> Option<Layout> {
        let pe = Pe::read(d).ok()?;
        let start = pe.exports(d).first().map(|e| e.rva);
        let x = Look { pe, d };
        let table = match at {
            Some(t) => t,
            // the only export returns the table address: lea rax, [rip + ..]
            None => {
                let e = start? as u64;
                if x.n::<3>(e)? != [0x48, 0x8d, 5] {
                    return None;
                }
                (e + 7).wrapping_add(x.d(e + 3)? as i32 as i64 as u64)
            }
        };
        let [mods, chars, dead, names, names_ext, dead_names, keys] =
            [0, 1, 2, 3, 4, 5, 6].map(|i| x.p(table + i * 8).unwrap_or(0));
        let count = x.b(table + 0x38)? as u64;
        let mut l = Layout { flags: x.d(table + 0x50)?, ..Layout::default() };
        l.keys = (0..count).map(|i| x.w(keys + i * 2)).collect::<Option<_>>()?;
        for (list, at) in [(&mut l.e0, x.p(table + 0x40)?), (&mut l.e1, x.p(table + 0x48)?)] {
            for i in (0..MOST as u64).take_while(|_| at != 0) {
                let (scan, key) = (x.b(at + i * 4)?, x.w(at + i * 4 + 2)?);
                if scan == 0 {
                    break;
                }
                list.push((scan, key))
            }
        }
        let held = x.p(mods)?;
        for i in 0..32 {
            let (key, bit) = (x.b(held + i * 2)?, x.b(held + i * 2 + 1)?);
            if key == 0 {
                break;
            }
            l.held.push((key, bit))
        }
        l.columns = (0..=x.w(mods + 8)? as u64).take(64).map(|i| x.b(mods + 10 + i)).collect::<Option<_>>()?;
        for t in 0..32 {
            let (rows, n, size) =
                (x.p(chars + t * 16)?, x.b(chars + t * 16 + 8)? as u64, x.b(chars + t * 16 + 9)? as u64);
            if rows == 0 {
                break;
            }
            let mut last = 0;
            for i in 0..MOST as u64 {
                let at = rows + i * size;
                let (key, attributes) = (x.b(at)?, x.b(at + 1)?);
                if key == 0 {
                    break;
                }
                let line: Vec<u16> = (0..n).map(|c| x.w(at + 2 + c * 2)).collect::<Option<_>>()?;
                if key == 0xff {
                    l.rows.entry(last).or_default().dead = line
                } else {
                    last = key;
                    l.rows.entry(key).or_insert(Row { attributes, chars: line, dead: vec![] });
                }
            }
        }
        for i in (0..MOST as u64).take_while(|_| dead != 0) {
            let both = x.d(dead + i * 8)?;
            if both == 0 {
                break;
            }
            l.accents.push(((both >> 16) as u16, both as u16, x.w(dead + i * 8 + 4)?))
        }
        for (list, at) in l.names.iter_mut().zip([names, names_ext]) {
            for i in (0..MOST as u64).take_while(|_| at != 0) {
                let scan = x.b(at + i * 16)?;
                if scan == 0 {
                    break;
                }
                list.insert(scan, String::from_utf16_lossy(&x.text(x.p(at + i * 16 + 8)?)?).into());
            }
        }
        for i in (0..MOST as u64).take_while(|_| dead_names != 0) {
            let at = x.p(dead_names + i * 8)?;
            if at == 0 {
                break;
            }
            let t = x.text(at)?;
            let Some((first, rest)) = t.split_first() else { break };
            l.dead_names.push((*first, String::from_utf16_lossy(rest).into()))
        }
        let (most, size, at) = (x.b(table + 0x54)? as u64, x.b(table + 0x55)? as u64, x.p(table + 0x58)?);
        for i in (0..MOST as u64).take_while(|_| at != 0 && size > 4) {
            let e = at + i * size;
            let key = x.b(e)?;
            if key == 0 {
                break;
            }
            let chars: Vec<u16> = (0..most).map(|c| x.w(e + 4 + c * 2)).collect::<Option<_>>()?;
            l.ligatures.push((key, x.w(e + 2)?, chars.into_iter().filter(|c| *c != NONE).collect()))
        }
        Some(l)
    }

    pub fn key_of(&self, scan: u32) -> u8 {
        let after = |l: &[(u8, u16)]| l.iter().find(|e| e.0 as u32 == scan & 0xff).map_or(0, |e| e.1 as u8);
        match scan >> 8 {
            0 => self.keys.get(scan as usize).map_or(0, |k| *k as u8),
            0xe0 => after(&self.e0),
            0xe1 => after(&self.e1),
            _ => 0,
        }
    }

    pub fn scan_of(&self, key: u8) -> u32 {
        let one = |key: u8| {
            let plain = self.keys.iter().position(|k| *k as u8 == key && key != 0 && key != 0xff).map(|i| i as u32);
            let after = |l: &[(u8, u16)], first: u32| l.iter().find(|e| e.1 as u8 == key).map(|e| first | e.0 as u32);
            plain.or_else(|| after(&self.e0, 0xe000)).or_else(|| after(&self.e1, 0xe100))
        };
        let key = match key {
            SHIFT..=ALT => 0xa0 + (key - SHIFT) * 2,
            k => k,
        };
        let number = || NUMBERS.iter().find(|n| n.0 == key).and_then(|n| one(n.1));
        one(key).or_else(number).unwrap_or(0)
    }

    pub fn either_side(key: u8) -> u8 {
        match key {
            0xa0..=0xa5 => SHIFT + (key - 0xa0) / 2,
            k => k,
        }
    }

    fn column(&self, bits: u8) -> Option<usize> {
        self.columns.get(bits as usize).filter(|c| **c != 0xf).map(|c| *c as usize)
    }

    pub fn given(&self, key: u8, down: impl Fn(u8) -> bool, on: impl Fn(u8) -> bool) -> Given {
        if let Some(n) = NUMBERS.iter().find(|n| n.0 == key).filter(|n| n.0 != 0x6e) {
            return Given::Chars(vec![b'0' as u16 + n.0 as u16 - 0x60]);
        }
        let mut bits = self.held.iter().filter(|h| down(h.0)).fold(0, |b, h| b | h.1);
        if bits & 6 == 4 {
            bits &= !4
        }
        let Some(row) = self.rows.get(&key) else { return self.by_ctrl(key, bits) };
        let lock = match bits & !1 {
            0 => row.attributes & CAPLOK,
            6 => row.attributes & CAPLOK_ALTGR,
            _ => 0,
        };
        if on(CAPS) && lock != 0 {
            bits ^= 1
        }
        let Some(c) = self.column(bits).filter(|c| *c < row.chars.len()) else { return self.by_ctrl(key, bits) };
        match row.chars[c] {
            NONE => self.by_ctrl(key, bits),
            DEAD => Given::Accent(row.dead.get(c).copied().unwrap_or(0)),
            LIGATURE => Given::Chars(
                self.ligatures.iter().find(|l| l.0 == key && l.1 as usize == c).map_or(vec![], |l| l.2.clone()),
            ),
            x => Given::Chars(vec![x]),
        }
    }

    fn by_ctrl(&self, key: u8, bits: u8) -> Given {
        if bits & 6 == 2 && key.is_ascii_uppercase() {
            return Given::Chars(vec![key as u16 & 0x1f]);
        }
        Given::Nothing
    }

    pub fn together(&self, accent: u16, letter: u16) -> Option<u16> {
        self.accents.iter().find(|a| (a.0, a.1) == (accent, letter)).map(|a| a.2)
    }

    /// The key for a character and the modifiers it needs: 1 SHIFT, 2 CTRL, 4 ALT.
    pub fn key_for(&self, c: u16) -> Option<(u8, u8)> {
        let bits = |column: usize| self.columns.iter().position(|x| *x as usize == column).map(|b| b as u8);
        let accent = |r: &Row, i: usize| r.chars[i] == DEAD && r.dead.get(i) == Some(&c);
        let found = self.rows.iter().filter_map(|(k, r)| {
            let i = (0..r.chars.len()).find(|i| r.chars[*i] == c && c < NONE || accent(r, *i))?;
            Some((*k, bits(i)?))
        });
        let best = found.min_by_key(|(_, b)| (b.count_ones(), *b));
        let ctrl = || (1..27).contains(&c).then_some((0x40 + c as u8, 2));
        best.filter(|b| b.1 & 6 != 2).or_else(ctrl).or(best)
    }

    pub fn plain(&self, key: u8) -> Option<(u16, bool)> {
        match self.given(key, |_| false, |_| false) {
            Given::Chars(c) => c.first().map(|c| (*c, false)),
            Given::Accent(c) => Some((c, true)),
            Given::Nothing => None,
        }
    }

    pub fn name_of(&self, scan: u8, far: bool, any_side: bool) -> String {
        let key = self.key_of(scan as u32 | if far { 0xe000 } else { 0 });
        let (scan, far) = if any_side && matches!(key, 0xa0..=0xa5) {
            (self.scan_of(0xa0 + (key - 0xa0) / 2 * 2) as u8, false)
        } else {
            (scan, far)
        };
        if let Some(t) = self.names[far as usize].get(&scan) {
            return t.to_string();
        }
        match self.plain(self.key_of(scan as u32)) {
            Some((c, true)) => self.dead_names.iter().find(|d| d.0 == c).map_or(String::new(), |d| d.1.to_string()),
            Some((c, false)) => char::from_u32(c as u32).map_or(String::new(), |c| c.to_uppercase().collect()),
            None => String::new(),
        }
    }

    pub fn has_altgr(&self) -> bool {
        self.flags & HAS_ALTGR != 0
    }
}

impl Windows {
    pub fn layout(&mut self, m: &mut Machine) -> Arc<Layout> {
        let id = self.hands(m).layout;
        self.layout_by(m, id)
    }

    pub fn layout_given(&mut self, m: &mut Machine, id: u64) -> Option<Arc<Layout>> {
        if id == 0 {
            return Some(self.layout(m));
        }
        Some(self.layout_by(m, id)).filter(|l| l.id as u32 == id as u32)
    }

    pub fn layout_by(&mut self, m: &mut Machine, id: u64) -> Arc<Layout> {
        if self.win.layouts.is_empty() {
            let file = m.sys.world.files.find("/C:/Windows/System32/kbdus.dll");
            let first = file.and_then(|f| self.read_layout(m, f, None, DEFAULT, "00000409")).unwrap_or_else(|| {
                self.partial(m, "kbdus.dll is missing, so keys produce no characters");
                Layout { id: DEFAULT, name: "00000409".into(), ..Layout::default() }
            });
            self.win().layouts.push(Arc::new(first))
        }
        let all = &self.win.layouts;
        all.iter().find(|l| l.id == id).unwrap_or(&all[0]).clone()
    }

    fn read_layout(
        &self,
        m: &mut Machine,
        file: crate::vfs::Id,
        at: Option<u64>,
        id: u64,
        name: &str,
    ) -> Option<Layout> {
        let d = m.file_whole(file)?;
        Some(Layout { id, name: name.into(), ..Layout::read(&d, at)? })
    }

    fn layout_ids(&mut self, m: &mut Machine) -> Vec<u64> {
        let first = self.layout(m).id;
        std::iter::once(first).chain(self.win.layouts.iter().map(|l| l.id).filter(|i| *i != first)).collect()
    }
}

const DEFAULT: u64 = 0x409_0409;

pub const CALLS: &[(&str, Call)] = &[
    ("UserGetKeyboardLayout", |w, m, a| {
        let tid = if a[0] == 0 { m.tid() } else { a[0] as u32 };
        if !w.tasks.get(&tid).is_some_and(|t| !t.ended) {
            return Err(Out::Raw(0));
        }
        let id = w.see_hands(tid).map_or(0, |h| h.layout);
        Err(Out::Raw(w.layout_by(m, id).id))
    }),
    ("UserGetKeyboardLayoutList", |w, m, a| {
        let all = w.layout_ids(m);
        let room = a[0] as u32 as usize;
        if room == 0 || a[1] == 0 {
            return Err(Out::Raw(all.len() as u64));
        }
        let n = room.min(all.len());
        let b = all[..n].iter().fold(Bytes::new(), |b, l| b.u64(*l));
        m.cpu.write(a[1], &b.0)?;
        Err(Out::Raw(n as u64))
    }),
    ("UserGetKeyboardLayoutName", |w, m, a| {
        let l = w.layout(m);
        match win::put_text(m, a[0], &l.name) {
            Err(Out::Raw(_)) => Err(Out::Raw(1)),
            r => r,
        }
    }),
    ("UserActivateKeyboardLayout", |w, m, a| {
        let old = w.layout(m).id;
        let all: Vec<u64> = w.win.layouts.iter().map(|l| l.id).collect();
        let now = all.iter().position(|l| *l == old).unwrap_or(0);
        let new = match a[0] {
            0 => all[(now + all.len() - 1) % all.len()],
            1 => all[(now + 1) % all.len()],
            id => match all.iter().find(|l| **l as i32 as u32 == id as u32) {
                Some(l) => *l,
                None => return Err(Out::Raw(0)),
            },
        };
        w.hands(m).layout = new;
        Err(Out::Raw(old))
    }),
    ("UserLoadKeyboardLayoutEx", |w, m, a| {
        let id = a[6] as u32 as i32 as i64 as u64;
        let name = text(m, a[5])?;
        if w.layout_by(m, id).id != id {
            let node = w.file(m, a[0], 0)?.1.node();
            let Some(l) = node.and_then(|n| w.read_layout(m, n, Some(a[1] & 0xffff), id, &name)) else {
                w.partial(m, format!("keyboard layout {name} could not be read"));
                return Err(Out::Raw(0));
            };
            w.win().layouts.push(Arc::new(l))
        }
        if a[7] as u32 & 1 != 0 {
            w.hands(m).layout = id
        }
        Err(Out::Raw(id))
    }),
    ("UserUnloadKeyboardLayout", |w, m, a| {
        let id = a[0];
        if w.win.layouts.len() < 2 || w.layout_by(m, id).id != id {
            return Err(Out::Raw(0));
        }
        let s = w.win();
        s.layouts.retain(|l| l.id != id);
        let first = s.layouts[0].id;
        s.hands.values_mut().filter(|h| h.layout == id).for_each(|h| h.layout = first);
        Err(Out::Raw(1))
    }),
    ("UserGetKeyboardType", |_, _, a| Err(Out::Raw([4, 0, 12][(a[0] as u32).min(2) as usize]))),
    ("UserMapVirtualKeyEx", |w, m, a| {
        let Some(l) = w.layout_given(m, a[2]) else { return Err(Out::Raw(0)) };
        let code = a[0] as u32;
        let key = |code: u32| if code <= 0xff { l.scan_of(code as u8) } else { 0 };
        let known = |k: u8| if k == 0xff { 0 } else { k as u32 };
        Err(Out::Raw(match a[1] as u32 {
            0 => Some(key(code)).filter(|s| *s < 0xe100).unwrap_or(0) & 0xff,
            1 => known(Layout::either_side(l.key_of(code))),
            2 if code <= 0xff => match l.plain(code as u8) {
                Some((c, accent)) => {
                    char::from_u32(c as u32).map_or(0, |c| c.to_uppercase().next().unwrap_or(c) as u32)
                        | (accent as u32) << 31
                }
                None => 0,
            },
            3 => known(l.key_of(code)),
            4 => key(code),
            _ => return station::fail(w, m, station::INVALID_PARAMETER),
        } as u64))
    }),
    ("UserVkKeyScanEx", |w, m, a| {
        let Some(l) = w.layout_given(m, a[1]) else { return Err(Out::Raw(u32::MAX as u64)) };
        Err(Out::Raw(l.key_for(a[0] as u16).map_or(u32::MAX as u64, |(k, bits)| k as u64 | (bits as u64) << 8)))
    }),
    ("UserToUnicodeEx", |w, m, a| {
        let keys = m.cpu.read_vec(a[2], 256)?;
        let room = a[4] as u32 as i32;
        if a[1] >> 15 & 1 != 0 || room == 0 {
            return Err(Out::Raw(0));
        }
        let Some(l) = w.layout_given(m, a[6]) else { return Err(Out::Raw(0)) };
        let given = l.given(a[0] as u8, |k| keys[k as usize] & 0x80 != 0, |k| keys[k as usize] & 1 != 0);
        let (chars, count) = w.after_accent(m, &l, given, a[5] as u32 & 4 != 0);
        let b: Vec<u8> = chars.iter().take(room.max(0) as usize).flat_map(|c| c.to_le_bytes()).collect();
        m.cpu.write(a[3], &b)?;
        if chars.len() < room as usize {
            m.cpu.write(a[3] + b.len() as u64, &[0, 0])?
        }
        Err(Out::Raw(count as i64 as u64))
    }),
    ("UserGetKeyNameText", |w, m, a| {
        let l = w.layout(m);
        let name = l.name_of((a[0] >> 16) as u8, a[0] >> 24 & 1 != 0, a[0] >> 25 & 1 != 0);
        let mut b = to_wide(&name);
        if (a[2] as i32) < 0 {
            return station::fail(w, m, station::NOACCESS);
        }
        b.truncate((a[2] as u32 as usize).saturating_sub(1) * 2);
        if a[2] as u32 != 0 && !name.is_empty() {
            m.cpu.write(a[1], &[&b[..], &[0, 0]].concat())?
        }
        Err(Out::Raw(b.len() as u64 / 2))
    }),
    ("UserSetImeHotKey", |_, _, _| Err(Out::Raw(1))),
];

impl Windows {
    pub fn after_accent(&mut self, m: &mut Machine, l: &Layout, given: Given, only_look: bool) -> (Vec<u16>, i32) {
        let before = self.hands(m).accent;
        let (chars, count, now) = match (given, before) {
            (Given::Nothing, a) => (vec![], 0, a),
            (Given::Accent(c), 0) => (vec![c], -1, c),
            (Given::Accent(c), a) => match l.together(a, c) {
                Some(b) => (vec![b], 1, 0),
                None => (vec![a, c], 2, 0),
            },
            (Given::Chars(c), 0) => {
                let n = c.len() as i32;
                (c, n, 0)
            }
            (Given::Chars(c), a) => match c.first().and_then(|c| l.together(a, *c)) {
                Some(b) => (vec![b], 1, 0),
                None => {
                    let both = [&[a], &c[..]].concat();
                    let n = both.len() as i32;
                    (both, n, 0)
                }
            },
        };
        if !only_look {
            self.hands(m).accent = now
        }
        (chars, count)
    }
}
