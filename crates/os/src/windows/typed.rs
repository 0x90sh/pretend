//! Console input: key events that programs insert themselves, and the input given to the program
//! from outside. It is read as lines, characters or events.

use super::console::{Console, End, Obj};
use super::file::{Body, File};
use super::*;

/// `INPUT_RECORD`.
pub type Record = [u8; 20];
/// A byte that is not a character on its own is kept as this value plus the byte until it is read.
const RAW: u16 = 0xdc00;
const ENTER: u16 = 13;
const CTRL_Z: u16 = 26;

pub fn key(c: u16, down: bool) -> Record {
    let vk = match c {
        97..=122 => c - 32,
        8 | 9 | 13 | 27 | 32 | 48..=57 | 65..=90 => c,
        _ => 0,
    };
    let b = Bytes::new().u16(1).u16(0).u32(down as u32).u16(1).u16(vk).u16(0).u16(c).u32(0);
    b.0.try_into().unwrap()
}

fn letter(r: &Record) -> u16 {
    u16::from_le_bytes([r[14], r[15]])
}

fn typed(r: &Record) -> Option<u16> {
    (r[0] == 1 && r[4] != 0).then(|| letter(r)).filter(|c| *c != 0)
}

fn is_raw(c: u16) -> bool {
    (RAW + 128..RAW + 256).contains(&c)
}

fn next(b: &[u8]) -> Option<(Vec<u16>, usize)> {
    match *b.first()? {
        b'\n' => return Some((vec![ENTER], 1)),
        b'\r' => return Some((vec![ENTER], 1 + (b.get(1) == Some(&b'\n')) as usize)),
        _ => {}
    }
    let start = &b[..b.len().min(4)];
    let good = std::str::from_utf8(start).map_or_else(|e| e.valid_up_to(), |t| t.len());
    Some(match std::str::from_utf8(&start[..good]).unwrap().chars().next() {
        Some(c) => (c.encode_utf16(&mut [0; 2]).to_vec(), c.len_utf8()),
        None => (vec![RAW + b[0] as u16], 1),
    })
}

fn ends(c: u16, wake: u32) -> bool {
    c == ENTER || c < 32 && wake >> c & 1 != 0
}

fn line(b: &[u8], wake: u32) -> (Vec<u16>, usize) {
    let (mut t, mut at) = (vec![], 0);
    while let Some((k, n)) = next(&b[at..]) {
        at += n;
        t.extend(&k);
        if ends(k[0], wake) {
            break;
        }
    }
    (t, at)
}

fn corrected(t: &[u16]) -> Vec<u16> {
    let mut v: Vec<u16> = vec![];
    for c in t {
        match c {
            8 => {
                v.pop();
            }
            0x7f => {
                let word = v.iter().rposition(|c| *c != 32).map_or(0, |n| n + 1);
                v.truncate(v[..word].iter().rposition(|c| *c == 32).map_or(0, |n| n + 1))
            }
            10 => {}
            _ => v.push(*c),
        }
    }
    v
}

impl Console {
    fn take_typed(&mut self, wake: u32) -> Option<Vec<u16>> {
        let lines = self.in_mode & 2 != 0;
        let n = if lines {
            self.typed.iter().position(|r| typed(r).is_some_and(|c| ends(c, wake)))? + 1
        } else {
            self.typed.len()
        };
        let t: Vec<u16> = Arc::make_mut(&mut self.typed).drain(..n).filter_map(|r| typed(&r)).collect();
        Some(t).filter(|t| !t.is_empty())
    }

    fn finish(&mut self, mut t: Vec<u16>, wake: u32) -> Vec<u16> {
        let (cooked, lines, echo) = (self.in_mode & 1 != 0, self.in_mode & 2 != 0, self.in_mode & 4 != 0);
        if !lines {
            return t;
        }
        let entered = t.last() == Some(&ENTER);
        if cooked {
            t = corrected(&t)
        }
        if echo {
            let mut shown = String::new();
            for c in char::decode_utf16(t.iter().copied().filter(|c| !ends(*c, wake))) {
                match c.unwrap_or('\u{fffd}') {
                    c if c < ' ' && c != '\t' => shown.extend(['^', (c as u8 + 64) as char]),
                    c => shown.push(c),
                }
            }
            self.screen(0).write(&shown);
        }
        if entered && cooked {
            t.push(10);
            self.screen(0).write("\r\n");
        } else if entered && echo {
            self.screen(0).write("\r");
        }
        t
    }

    /// Ctrl+Z at the start of a line ends the input for file reads.
    pub fn at_end(&mut self) -> bool {
        let end = self.cut.is_empty() && self.rest.first() == Some(&CTRL_Z);
        if end {
            self.rest = Default::default()
        }
        end
    }

    pub fn take_wide(&mut self, most: usize) -> Vec<u16> {
        let n = most.min(self.rest.len());
        self.place += n as u64;
        Arc::make_mut(&mut self.rest).drain(..n).map(|c| if is_raw(c) { 0xfffd } else { c }).collect()
    }

    pub fn take_bytes(&mut self, m: &mut Machine, most: usize) -> Vec<u8> {
        let (mut out, mut n) = (self.cut.to_vec(), 0);
        while out.len() < most && n < self.rest.len() {
            let two = (0xd800..0xdc00).contains(&self.rest[n]) && self.rest.get(n + 1).is_some_and(|c| !is_raw(*c));
            let part = &self.rest[n..n + 1 + two as usize];
            if is_raw(part[0]) {
                out.push(part[0] as u8)
            } else {
                for c in char::decode_utf16(part.iter().copied()) {
                    out.extend(codepages::bytes(m, self.in_cp, c.unwrap_or('\u{fffd}')))
                }
            }
            n += part.len()
        }
        Arc::make_mut(&mut self.rest).drain(..n);
        self.cut = Arc::new(out.split_off(most.min(out.len())));
        self.place += out.len() as u64;
        out
    }
}

pub fn fill(w: &mut Windows, m: &mut Machine, con: u32, first: &[u16], wake: u32) -> Result<(), Out> {
    let c = w.cons.entry(con).or_default();
    if !c.rest.is_empty() || !c.cut.is_empty() {
        return Ok(());
    }
    let (keys, place) = if let Some(t) = c.take_typed(wake) {
        (t, m.sys.world.input.pos)
    } else if con != 1 {
        return Err(w.sleep_until(
            m,
            sync::Cond::Key(con),
            false,
            None,
            "a key in a console that is not visible".into(),
        ));
    } else {
        let i = &mut m.sys.world.input;
        let from = (i.pos as usize).min(i.data.len());
        i.starved |= from == i.data.len();
        let (t, n) = line(&i.data[from..], wake);
        i.pos = (from + n) as u64;
        (t, from as u64)
    };
    let t = [first, &keys].concat();
    c.rest = Arc::new(if keys.is_empty() { vec![] } else { c.finish(t, wake) });
    c.place = place;
    keys_changed(w, m, con);
    Ok(())
}

pub fn count(w: &Windows, m: &Machine, con: u32) -> u32 {
    let mut n = w.cons.get(&con).map_or(0, |c| c.typed.len());
    if con == 1 {
        let i = &m.sys.world.input;
        let mut left = i.data.get(i.pos as usize..).unwrap_or(&[]);
        while let Some((k, used)) = next(left).filter(|_| n < 1 << 17) {
            n += k.len() * 2;
            left = &left[used..]
        }
    }
    n as u32
}

pub fn events(w: &mut Windows, m: &mut Machine, con: u32, most: usize, wide: bool, keep: bool) -> Vec<Record> {
    let c = w.cons.entry(con).or_default();
    let (cp, keys) = (c.in_cp, c.typed.clone());
    let (mut out, mut n, mut at) = (vec![], 0, m.sys.world.input.pos);
    while n < keys.len() && out.len() < most {
        out.extend(parts(m, cp, keys[n], wide));
        n += 1
    }
    if out.is_empty() && con == 1 {
        let data = m.sys.world.input.data.clone();
        while let Some((k, used)) = data.get(at as usize..).and_then(next).filter(|_| out.len() < most) {
            for down in [true, false] {
                for c in &k {
                    out.extend(parts(m, cp, key(*c, down), wide))
                }
            }
            at += used as u64
        }
    }
    let left = out.split_off(most.min(out.len()));
    if !keep {
        let typed = Arc::make_mut(&mut w.cons.entry(con).or_default().typed);
        typed.splice(..n, left);
        m.sys.world.input.pos = at;
        keys_changed(w, m, con)
    }
    out.iter_mut().filter(|r| r[0] == 1 && is_raw(letter(r))).for_each(|r| r[15] = 0);
    out
}

fn parts(m: &mut Machine, cp: u32, r: Record, wide: bool) -> Vec<Record> {
    let c = letter(&r);
    if wide || r[0] != 1 || c < 128 {
        return vec![r];
    }
    let b = if is_raw(c) { vec![c as u8] } else { codepages::units(m, cp, &[c]) };
    let with = |b: u8| {
        let mut r = r;
        r[14..16].copy_from_slice(&(if b < 128 { b as u16 } else { RAW + b as u16 }).to_le_bytes());
        r
    };
    b.into_iter().map(with).collect()
}

pub fn widened(m: &mut Machine, cp: u32, r: &mut Record) {
    if r[0] == 1 && r[14] > 127 {
        let c = codepages::text(m, cp, &r[14..15]).0.encode_utf16().next().unwrap_or(RAW + r[14] as u16);
        r[14..16].copy_from_slice(&c.to_le_bytes())
    }
}

pub fn keys_changed(w: &mut Windows, m: &mut Machine, con: u32) {
    let i = &m.sys.world.input;
    let Some(c) = w.cons.get(&con) else { return };
    let some = !c.typed.is_empty() || con == 1 && i.pos < i.data.len() as u64;
    let here = |f: &File| matches!(f.body, Body::Con(e) if e == End { what: Obj::Input, con }) && f.signaled != some;
    let ids: Vec<u32> = w.objs.iter().filter(|(_, o)| matches!(&o.kind, Ob::File(f) if here(f))).map(|x| x.0).collect();
    for id in ids {
        w.file_mut(id).signaled = some;
        if some {
            w.signal(m, id)
        }
    }
}
