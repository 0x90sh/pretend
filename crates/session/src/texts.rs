//! `strings`: the texts in memory, those the program uses first. Rust and Go store texts back to
//! back without a terminator, so they are cut where code or data gives a length.

use crate::expr::Expr;
use crate::flow;
use crate::names::Names;
use crate::origin::value_text;
use crate::say::{count, some, text, Reply};
use crate::session::{Res, Session};
use pretend_core::arch::Arch;
use pretend_core::lift::{tell, On};
use pretend_core::mem::{R, W, X};
use pretend_os::Machine;
use serde_json::{json, Value};
use std::collections::BTreeSet;

const LEAST: usize = 5;
const LEAST_USED: usize = 2;
const MOST_KEPT: usize = 64 << 20;
const MOST_SHOWN: usize = 4096;
const MOST_CODE: u64 = 2 << 20;
const NEAR: u64 = 40;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Aim {
    to: u64,
    from: u64,
    sure: bool,
}

#[derive(Default)]
struct Aims {
    code: Vec<Aim>,
    data: Vec<(u64, u64)>,
    small: Vec<(u64, u64)>,
}

impl Aims {
    fn code(&self, to: u64) -> &[Aim] {
        let i = self.code.partition_point(|a| a.to < to);
        &self.code[i..i + self.code[i..].partition_point(|a| a.to == to)]
    }

    fn data(&self, to: u64) -> &[(u64, u64)] {
        let i = self.data.partition_point(|a| a.0 < to);
        &self.data[i..i + self.data[i..].partition_point(|a| a.0 == to)]
    }

    fn inside(&self, from: u64, to: u64) -> Vec<u64> {
        let c = self.code[self.code.partition_point(|a| a.to <= from)..]
            .iter()
            .take_while(|a| a.to < to)
            .filter(|a| a.sure)
            .map(|a| a.to);
        let d = self.data[self.data.partition_point(|a| a.0 <= from)..].iter().take_while(|a| a.0 < to).map(|a| a.0);
        c.chain(d).collect::<BTreeSet<_>>().into_iter().collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Code,
    Data,
    Rest,
    Private,
    Chance,
}

const KINDS: [(Kind, &str); 5] = [
    (Kind::Code, "used by code"),
    (Kind::Data, "by data"),
    (Kind::Rest, "others in the file"),
    (Kind::Private, "in private memory"),
    (Kind::Chance, "between instructions by chance"),
];

struct Found {
    kind: Kind,
    lib: bool,
    from: u64,
    at: u64,
    text: String,
}

pub(crate) fn good(c: u8) -> bool {
    (32..127).contains(&c) || c == 9
}

fn next_text(b: &[u8], mut i: usize, end: usize) -> Option<(usize, usize, usize)> {
    while i < end.min(b.len()) {
        let n = b[i..].iter().take_while(|c| good(**c)).count();
        if n >= LEAST {
            return Some((i, n, 1));
        }
        if n == 1 {
            let w = b[i..].chunks_exact(2).take_while(|c| good(c[0]) && c[1] == 0).count();
            if w >= LEAST {
                return Some((i, w, 2));
            }
        }
        i += n + 1
    }
    None
}

fn of_x86(at: u64, b: &[u8], new: usize, bits: u32, zones: &[(u64, u64)], bases: &[u64], out: &mut Vec<Aim>) {
    let (low, high) = (zones.first().map_or(0, |z| z.0), zones.last().map_or(0, |z| z.1));
    let inside = |to: u64| {
        let i = zones.partition_point(|z| z.0 <= to);
        to >= low && to < high && i > 0 && to < zones[i - 1].1
    };
    for i in 1..b.len().saturating_sub(3).min(new + 1) {
        let v = u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let (form, here) = (b[i - 1], at + i as u64);
        let op = if i > 1 { b[i - 2] } else { 0 };
        let rex = bits == 64 && i > 2 && b[i - 3] & 0xf0 == 0x40;
        if bits == 64 && form & 0xc7 == 5 {
            let to = (here + 4).wrapping_add_signed(v as i32 as i64);
            if inside(to) {
                out.push(Aim { to, from: here.saturating_sub(2 + rex as u64), sure: op == 0x8d })
            }
        }
        for base in bases {
            let to = base.wrapping_add(v as u64) & if bits == 32 { u32::MAX as u64 } else { u64::MAX };
            if inside(to) {
                let sure =
                    if *base == 0 { matches!(form, 0x68 | 0xb8..=0xbf) } else { op == 0x8d && form & 0xc0 == 0x80 };
                out.push(Aim { to, from: here.saturating_sub(if *base == 0 { 1 } else { 2 }), sure })
            }
        }
    }
}

pub fn with_length(s: &str) -> Option<(&str, &str)> {
    s.rsplit_once(':').filter(|(a, _)| {
        let last = a.rsplit(':').next().unwrap_or("").trim();
        !last.is_empty() && !(last.starts_with(['u', 'i']) && matches!(&last[1..], "8" | "16" | "32" | "64"))
    })
}

pub struct TextAt {
    pub at: Expr,
    pub len: Option<Expr>,
}

impl TextAt {
    pub fn read(&self, m: &mut Machine, at: u64) -> String {
        let Some(len) = &self.len else { return value_text(&mut m.cpu, at) };
        let Some(n) = len.eval(m) else { return "?".into() };
        let mut b = vec![0; n.min(1000) as usize];
        let k = m.cpu.peek(at, &mut b);
        if k == 0 && n > 0 {
            return "?".into();
        }
        text(&b[..k], 60)
    }
}

impl Session {
    pub fn text_at(&mut self, s: &str) -> Res<TextAt> {
        match with_length(s) {
            Some((x, n)) => {
                let (at, len) = (self.expr(x)?, self.expr(n)?);
                Ok(TextAt { at, len: Some(len) })
            }
            _ => Ok(TextAt { at: self.expr(s)?, len: None }),
        }
    }

    /// Passes the used memory of these ranges to `f` in pieces. They overlap so that nothing is cut
    /// in two; the last argument says how many bytes are new.
    pub fn pieces(&mut self, list: &[(u64, u64)], mut f: impl FnMut(u64, &[u8], usize)) -> Res<()> {
        for (a, b) in list {
            let mut at = *a;
            while let Some((from, to)) = self.m.cpu.mem.next_used(at, *b, 1 << 20) {
                self.brake.check()?;
                let mut buf = vec![0; ((*b).min(to + 256) - from) as usize];
                let k = self.m.cpu.peek(from, &mut buf);
                f(from, &buf[..k], (to - from) as usize);
                at = to
            }
        }
        Ok(())
    }

    fn aims(&mut self, mine: impl Fn(u64) -> bool) -> Res<Aims> {
        let zones: Vec<(u64, u64, u8)> = self
            .m
            .cpu
            .mem
            .regions()
            .filter(|g| g.prot & (R | W | X) != 0 && mine(g.start))
            .map(|g| (g.start, g.end, g.prot))
            .collect();
        let all: Vec<(u64, u64)> = zones.iter().map(|z| (z.0, z.1)).collect();
        let code: Vec<(u64, u64)> = zones.iter().filter(|z| z.2 & X != 0).map(|z| (z.0, z.1)).collect();
        let data: Vec<(u64, u64)> = zones
            .iter()
            .filter(|z| z.2 & X == 0 || z.2 & W != 0)
            .filter(|z| Names::module_of(&self.m, z.0).is_some())
            .map(|z| (z.0, z.1))
            .collect();
        let (arch, bits) = (self.m.cpu.regs.arch, self.m.cpu.regs.bits);
        let mut v = Aims::default();
        if arch == Arch::X86 {
            for z in code {
                let bits = self.names.bits_at(&mut self.m, z.0);
                let mut bases = vec![];
                if all.first().is_some_and(|a| a.0 <= u32::MAX as u64) {
                    bases.push(0)
                }
                if let Some(x) = Names::module_of(&self.m, z.0).filter(|_| bits == 32) {
                    bases.extend(self.names.tables_of(&mut self.m, &x).iter().map(|t| t.0))
                }
                self.pieces(&[z], |at, b, new| of_x86(at, b, new, bits, &all, &bases, &mut v.code))?
            }
        } else {
            let mut left = MOST_CODE;
            for (a, b) in code {
                let b = b.min(a.saturating_add(left));
                left -= b - a;
                self.aims_of_others(a, b, &mut v)?
            }
        }
        let (w, big) = (bits as usize / 8, self.m.cpu.regs.big());
        let (low, high) = (all.first().map_or(0, |a| a.0), all.last().map_or(0, |a| a.1));
        self.pieces(&data, |at, b, new| {
            for (i, x) in b[..new.min(b.len())].chunks_exact(w).enumerate() {
                let n = x
                    .iter()
                    .enumerate()
                    .fold(0u64, |n, (k, x)| n | (*x as u64) << (8 * if big { w - 1 - k } else { k }));
                if n >= low && n < high {
                    v.data.push((n, at + (i * w) as u64))
                }
            }
        })?;
        v.code.sort();
        v.code.dedup();
        v.data.sort();
        v.small.sort();
        Ok(v)
    }

    fn aims_of_others(&mut self, a: u64, b: u64, v: &mut Aims) -> Res<()> {
        let arch = self.m.cpu.regs.arch;
        let (tag, step) = (self.way_of_code(a), pretend_text::step(&self.m.cpu.regs));
        let mut starts = BTreeSet::from([a]);
        let (mut at, mut far) = (a, a);
        let (mut over, mut wait) = (false, false);
        while at < b {
            let mut c = [0; 24];
            let n = self.m.cpu.peek(at, &mut c);
            let told = tell(&self.m.cpu.regs, self.m.cpu.profile.feat, at | tag, &c[..n]);
            if over && !wait && c[..4] != [0; 4] {
                starts.insert(at);
                over = false
            }
            wait = false;
            if let Some(t) = &told {
                let to = t.to.map(|t| arch.code_at(t));
                match (t.on, to) {
                    // a call to the next few bytes only reads the program counter
                    (On::Call, Some(to)) if to < at || to - at > 8 => {
                        starts.insert(to);
                    }
                    (On::Branch | On::Jump, Some(to)) if to > at && to - at < 1 << 16 => far = far.max(to),
                    (On::Ret | On::Jump, _) if at >= far => (over, wait) = (true, t.delayed),
                    _ => {}
                }
            }
            at += told.map_or(step as u64, |t| t.len as u64)
        }
        starts.extend(self.names.starts(&mut self.m, a));
        starts.extend(self.names.main(&mut self.m).map(|m| arch.code_at(m.0)));
        let starts: Vec<u64> = starts.into_iter().filter(|s| *s >= a && *s < b).chain([b]).collect();
        for s in starts.windows(2) {
            self.brake.check()?;
            let (tag, x) = (self.way_of_code(s[0]), self.fixed(s[0]));
            for (from, seen) in flow::walk(&mut self.m.cpu, s[0], s[1], tag, &x) {
                match seen.made {
                    Some((_, n)) if n < 0x1000 => v.small.push((from, n)),
                    Some((_, to)) if to.wrapping_sub(from) > 16 => v.code.push(Aim { to, from, sure: true }),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn is_long(&mut self, aims: &Aims, at: u64, n: u64) -> bool {
        let w = self.m.cpu.regs.bits as usize / 8;
        if aims.data(at).iter().take(8).any(|d| crate::expr::peek_n(&mut self.m.cpu, d.1 + w as u64, w) == Some(n)) {
            return true;
        }
        for a in aims.code(at).iter().filter(|a| a.sure).take(8) {
            let start = self.m.cpu.mem.region(a.from).map_or(a.from, |g| g.start);
            let near = a.from.saturating_sub(NEAR).max(start)..a.from.saturating_add(NEAR);
            if self.m.cpu.regs.arch != Arch::X86 {
                let i = aims.small.partition_point(|s| s.0 < near.start);
                if aims.small[i..].iter().take_while(|s| s.0 < near.end).any(|s| s.1 == n) {
                    return true;
                }
                continue;
            }
            let mut b = [0; 2 * NEAR as usize];
            let k = self.m.cpu.peek(near.start, &mut b);
            let whole = (n as u32).to_le_bytes();
            let short = |x: &[u8]| n < 128 && x[2] as u64 == n && (x[1] == 0x6a || x[0] == 0x83 && x[1] >= 0xf8);
            if b[..k].windows(4).any(|x| x == whole) || b[..k].windows(3).any(short) {
                return true;
            }
        }
        false
    }

    fn cut_text(&mut self, aims: &Aims, at: u64, n: usize) -> Vec<(u64, usize)> {
        let end = at + n as u64;
        let inside = aims.inside(at, end);
        let starts: Vec<u64> = [at].into_iter().chain(inside.iter().copied()).collect();
        let mut borders = BTreeSet::from([at, end]);
        for (i, s) in starts.iter().enumerate() {
            if let Some(e) = starts[i + 1..].iter().take(4).find(|e| self.is_long(aims, *s, **e - *s)) {
                borders.extend([*s, *e])
            }
        }
        let b: Vec<u64> = borders.into_iter().collect();
        let mut v: Vec<(u64, usize)> = b.windows(2).map(|x| (x[0], (x[1] - x[0]) as usize)).collect();
        if v.len() == 1 && aims.code(at).is_empty() && aims.data(at).is_empty() {
            if let Some(s) = inside.iter().find(|s| !aims.code(**s).is_empty()).filter(|s| end - **s >= LEAST as u64) {
                if s - at < LEAST as u64 {
                    v.clear()
                }
                v.push((*s, (end - s) as usize))
            }
        }
        v
    }

    pub fn strings(&mut self, part: &str, r: &mut Reply, max: usize) -> Res<Value> {
        let mods = self.modules();
        let is = |name: &str, p: &str| {
            name.eq_ignore_ascii_case(p) || name.split('.').next().is_some_and(|n| n.eq_ignore_ascii_case(p))
        };
        let (place, part) = match part.split_once('!') {
            Some((p, t)) if p == "*" || mods.iter().any(|m| is(&m.name, p)) => (p.to_string(), t),
            Some((p, t))
                if p.split_once(':').is_some_and(|(a, n)| self.addr(a).is_ok() && crate::expr::number(n).is_some()) =>
            {
                (p.to_string(), t)
            }
            _ => (String::new(), part),
        };
        // as in `strings:*!PART`, a star alone stands for all
        let part = if part == "*" { String::new() } else { part.to_lowercase() };
        let range = match place.split_once(':') {
            Some((a, n)) => {
                let a = self.addr(a)?;
                Some((a, a.saturating_add(crate::expr::number(n).unwrap_or(0))))
            }
            None => None,
        };
        let named = !place.is_empty() && place != "*" && range.is_none();
        let own = self.names.own(&mut self.m);
        let mine: Vec<(u64, u64, bool)> = mods
            .iter()
            .map(|m| (m.base, m.base + m.size, if named { is(&m.name, &place) } else { !own.is_other(m.base) }))
            .collect();
        let in_file = |a: u64| mine.iter().find(|m| a >= m.0 && a < m.1);
        let fits = |a: u64| match range {
            Some((from, to)) => a >= from && a < to,
            None if place == "*" => true,
            None => in_file(a).map_or(!named, |m| m.2),
        };

        let (mut raw, mut kept) = (vec![], 0);
        let (mut other, mut total) = (0u64, 0u64);
        let list = self.readable();
        self.pieces(&list, |at, b, new| {
            let mut i = 0;
            while let Some((k, n, w)) = next_text(b, i, new) {
                i = k + n * w;
                let (a, t): (u64, Vec<u8>) = (at + k as u64, b[k..k + n * w].iter().step_by(w).copied().collect());
                if !fits(a) {
                    other += String::from_utf8_lossy(&t).to_lowercase().contains(&part) as u64
                } else if kept < MOST_KEPT {
                    kept += n;
                    raw.push((a, t, w, b[(k + n * w).min(b.len())..].iter().take(w).all(|x| *x == 0)))
                }
            }
        })?;
        let code: Vec<(u64, u64)> =
            self.m.cpu.mem.regions().filter(|g| g.prot & X != 0).map(|g| (g.start, g.end)).collect();
        let aims = self.aims(|a| in_file(a).is_none_or(|m| m.2))?;
        let (mut v, mut chance): (Vec<Found>, u64) = Default::default();
        let word = self.m.cpu.regs.bits as u64 / 8;
        for (at, t, w, ends) in raw {
            self.brake.check()?;
            let p = at - at % word;
            if w == 1
                && at + t.len() as u64 <= p + word
                && crate::expr::peek_n(&mut self.m.cpu, p, word as usize)
                    .is_some_and(|x| self.m.cpu.mem.region(x).is_some())
            {
                continue;
            }
            let cut = if w == 1 { self.cut_text(&aims, at, t.len()) } else { vec![(at, t.len())] };
            let several = cut.len() > 1;
            for (a, n) in cut {
                let from = aims.code(a).iter().find(|x| own.has(x.from)).or(aims.code(a).first()).map(|x| x.from);
                let to = aims.data(a).first().map(|x| x.1);
                if n < if from.or(to).is_some() { LEAST_USED } else { LEAST } {
                    continue;
                }
                let mut k = (a - at) as usize;
                let (mut a, mut n) = (a, n);
                // a length prefix, as in Pascal and newer Rust
                if n > LEAST && t[k] as usize == n - 1 {
                    (a, k, n) = (a + w as u64, k + 1, n - 1)
                }
                let mut text = String::from_utf8_lossy(&t[k..k + n]).into_owned();
                let Some(p) = text.to_lowercase().find(&part) else { continue };
                let kind = match (from, to) {
                    _ if code.iter().any(|c| a >= c.0 && a < c.1) && !(from.or(to).is_some() && (ends || several)) => {
                        Kind::Chance
                    }
                    (Some(_), _) => Kind::Code,
                    (_, Some(_)) => Kind::Data,
                    _ if in_file(a).is_some() => Kind::Rest,
                    _ => Kind::Private,
                };
                if kind == Kind::Chance && place.is_empty() && part.is_empty() {
                    chance += 1;
                    continue;
                }
                if p > 60 && !part.is_empty() {
                    text.drain(..p - 30);
                    a += ((p - 30) * w) as u64
                }
                text.truncate(MOST_SHOWN);
                total += 1;
                v.push(Found {
                    kind,
                    lib: from.is_some_and(|f| !own.has(f)),
                    from: from.or(to).unwrap_or(0),
                    at: a,
                    text,
                })
            }
        }
        v.sort_by_key(|f| (f.kind, f.lib, if f.kind == Kind::Code { f.from } else { 0 }, f.at));

        let of = |k: Kind| v.iter().filter(|f| f.kind == k).count() as u64;
        let mut parts: Vec<String> = KINDS
            .iter()
            .map(|(k, name)| (of(*k), name))
            .filter(|x| x.0 > 0)
            .map(|(n, name)| format!("{} {name}", count(n)))
            .collect();
        if chance > 0 {
            parts.push(format!("{} {}, left out", count(chance), KINDS[4].1))
        }
        let with = if part.is_empty() { String::new() } else { format!(" with {part:?}") };
        let split = if parts.is_empty() { String::new() } else { format!(": {}", parts.join(", ")) };
        r.line(format!("{} in memory{with}{split}", some(total, "string")));
        if other > 0 {
            r.line(format!("{} more elsewhere: strings:*!{part}", count(other)));
        }
        let room = max.saturating_sub(r.lines.len()).max(2);
        let shown = if v.len() > room { room - 1 } else { v.len() };
        let plain = mods.first().map_or(String::new(), |m| format!("{}+0x", m.name));
        for f in &v[..shown] {
            let name = match f.kind {
                Kind::Code => self
                    .names
                    .of(&mut self.m, f.from)
                    .map_or(format!("   used at {:#x}", f.from), |n| format!("   used at {n}")),
                _ => self
                    .names
                    .of(&mut self.m, f.at)
                    .filter(|n| !n.starts_with(&plain))
                    .map_or(String::new(), |n| format!("   {n}")),
            };
            r.line(format!("{:#x}  {}{name}", f.at, text(f.text.as_bytes(), 200)));
        }
        if v.len() > shown {
            r.line(format!("... {} more: strings:PART, or a higher --lines", count((v.len() - shown) as u64)));
        }
        let list = v.iter().take(max.max(1000)).map(|f| {
            let mut o = json!({"at": f.at, "text": f.text});
            if f.kind == Kind::Code {
                o["used"] = f.from.into()
            }
            o
        });
        Ok(list.collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_code_points_to() {
        let find = |bits, zones: &[(u64, u64)], bases: &[u64], b: &[u8]| {
            let mut v = vec![];
            of_x86(0x1000, b, b.len(), bits, zones, bases, &mut v);
            v
        };
        // lea rsi, [rip+0xff9]
        let v = find(64, &[(0x2000, 0x3000)], &[], &[0x48, 0x8d, 0x35, 0xf9, 0x0f, 0, 0]);
        assert_eq!(v, [Aim { to: 0x2000, from: 0x1000, sure: true }]);
        // push 0x402010
        let v = find(32, &[(0x402000, 0x403000)], &[0], &[0x68, 0x10, 0x20, 0x40, 0]);
        assert_eq!(v, [Aim { to: 0x402010, from: 0x1000, sure: true }]);
        // lea eax, [ebx-0x10]
        let v = find(32, &[(0x2000, 0x3000)], &[0x2100], &[0x8d, 0x83, 0xf0, 0xff, 0xff, 0xff]);
        assert_eq!(v, [Aim { to: 0x20f0, from: 0x1000, sure: true }]);
    }

    #[test]
    fn texts_in_bytes() {
        assert_eq!(next_text(b"\0\x01ab\0login\0", 0, 11), Some((5, 5, 1)));
        assert_eq!(next_text(b"\0l\0o\0g\0i\0n\0\0", 0, 12), Some((1, 5, 2)));
        assert_eq!(next_text(b"abcd\0", 0, 5), None);
    }
}
