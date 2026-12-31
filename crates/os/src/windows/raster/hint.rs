//! An interpreter for TrueType instructions, written from the OpenType specification and using its
//! names. Positions are in 1/64 pixels, directions in 1/16384.

use super::letter::{components, i16_at, simple, u16_at, Face, Outline, Point};

pub struct Program {
    twilight: usize,
    store: usize,
    functions: usize,
    control: Vec<i32>,
}

impl Program {
    pub fn new(f: &Face) -> Option<Program> {
        let m = f.table(b"maxp");
        if m.len() < 32 || f.table(b"glyf").is_empty() {
            return None;
        }
        let n = |i: usize| u16_at(m, i) as usize;
        Some(Program {
            twilight: n(16) + 4,
            store: n(18),
            functions: n(20),
            control: f.table(b"cvt ").chunks_exact(2).map(|b| i16_at(b, 0)).collect(),
        })
    }
}

type V = [i32; 2];
const ONE: i32 = 0x4000;

#[derive(Clone, Copy)]
enum Round {
    To(i32, i32, i32),
    Off,
}

const GRID: Round = Round::To(64, 0, 32);

#[derive(Clone, Copy)]
struct State {
    along: V,
    dual: V,
    free: V,
    rp: [usize; 3],
    zp: [usize; 3],
    times: i32,
    round: Round,
    min: i32,
    cut: i32,
    single: i32,
    single_cut: i32,
    base: i32,
    shift: i32,
    flip: bool,
    /// Bit 0 disables glyph programs, bit 1 makes them ignore the graphics state set by the size
    /// program.
    control: u32,
}

const FRESH: State = State {
    along: [ONE, 0],
    dual: [ONE, 0],
    free: [ONE, 0],
    rp: [0; 3],
    zp: [1; 3],
    times: 1,
    round: GRID,
    min: 64,
    cut: 68,
    single: 0,
    single_cut: 0,
    base: 9,
    shift: 3,
    flip: true,
    control: 0,
};

#[derive(Clone, Default)]
struct Zone {
    units: Vec<V>,
    old: Vec<V>,
    now: Vec<V>,
    touched: Vec<u8>,
    on: Vec<bool>,
    ends: Vec<usize>,
    parts: bool,
}

impl Zone {
    fn of(n: usize) -> Zone {
        Zone {
            units: vec![[0; 2]; n],
            old: vec![[0; 2]; n],
            now: vec![[0; 2]; n],
            touched: vec![0; n],
            on: vec![true; n],
            ends: vec![],
            parts: false,
        }
    }
}

#[derive(Clone)]
pub struct Sized {
    size: i32,
    em: i32,
    control: Vec<i32>,
    store: Vec<i32>,
    functions: Vec<Option<(bool, usize, usize)>>,
    start: State,
    twilight: Zone,
}

struct Run<'a> {
    s: &'a mut Sized,
    g: State,
    glyph: Zone,
    stack: Vec<i32>,
    left: u32,
    codes: [&'a [u8]; 2],
}

fn mul_div(a: i64, b: i64, c: i64) -> i64 {
    let n = a * b;
    if c == 0 {
        return 0;
    }
    (n.abs() + c.abs() / 2) / c.abs() * n.signum() * c.signum()
}

fn unit(v: [i64; 2]) -> V {
    let len = ((v[0] * v[0] + v[1] * v[1]) as f64).sqrt();
    if len == 0. {
        [ONE, 0]
    } else {
        v.map(|x| (x as f64 / len * ONE as f64).round() as i32)
    }
}

fn less(a: V, b: V) -> V {
    [a[0].wrapping_sub(b[0]), a[1].wrapping_sub(b[1])]
}

fn dot(a: V, b: V) -> i32 {
    let n = a[0] as i64 * b[0] as i64 + a[1] as i64 * b[1] as i64;
    ((n + 0x2000 + (n >> 63)) >> 14) as i32
}

fn length(c: &[u8], i: usize) -> usize {
    match c[i] {
        0x40 => 2 + c.get(i + 1).map_or(0, |n| *n as usize),
        0x41 => 2 + c.get(i + 1).map_or(0, |n| *n as usize * 2),
        o @ 0xb0..=0xb7 => o as usize - 0xb0 + 2,
        o @ 0xb8..=0xbf => (o as usize - 0xb8 + 1) * 2 + 1,
        _ => 1,
    }
}

impl Sized {
    pub fn new(f: &Face, size: i32) -> Option<Sized> {
        let p = f.hints.as_ref()?;
        let mut s = Sized {
            size,
            em: f.em,
            control: p.control.iter().map(|v| mul_div(*v as i64, size as i64, f.em as i64) as i32).collect(),
            store: vec![0; p.store],
            functions: vec![None; p.functions.max(1)],
            start: FRESH,
            twilight: Zone::of(p.twilight),
        };
        let codes = [f.table(b"fpgm"), f.table(b"prep")];
        for (i, c) in codes.iter().enumerate() {
            let mut r = Run { g: FRESH, glyph: Zone::of(4), stack: vec![], left: 1_000_000, codes, s: &mut s };
            r.go(c, i == 1, 0, c.len(), 0)?;
            let g = r.g;
            if i == 1 && g.control & 2 == 0 {
                s.start = State {
                    along: FRESH.along,
                    dual: FRESH.dual,
                    free: FRESH.free,
                    rp: FRESH.rp,
                    zp: FRESH.zp,
                    times: 1,
                    ..g
                }
            }
            s.start.control = g.control
        }
        Some(s)
    }

    fn points(&self) -> i32 {
        (self.size + 32) >> 6
    }

    fn scaled(&self, v: i32) -> i32 {
        mul_div(v as i64, self.size as i64, self.em as i64) as i32
    }

    pub fn glyph(&self, f: &Face, g: u32) -> Option<(Outline, i32)> {
        let z = self.shape(f, g, 0)?;
        let n = z.now.len() - 4;
        let at = z.now[n][0];
        let mut out = vec![];
        let mut from = 0;
        for e in &z.ends {
            out.push(
                (from..e + 1)
                    .map(|i| Point { x: (z.now[i][0] - at) as f32 / 64., y: z.now[i][1] as f32 / 64., on: z.on[i] })
                    .collect(),
            );
            from = e + 1
        }
        Some((out, (z.now[n + 1][0] - at + 32) >> 6))
    }

    fn shape(&self, f: &Face, g: u32, deep: u32) -> Option<Zone> {
        let b = f.shape(g);
        let ends = |g: u32| {
            let ((advance, side), b) = (f.advance(g), f.shape(g));
            let left = if b.is_empty() { 0 } else { i16_at(b, 2) - side };
            [[left, 0], [left + advance, 0], [0, 0], [0, 0]]
        };
        let mut z = Zone::default();
        let mut code: &[u8] = &[];
        let scale = |v: V| v.map(|v| self.scaled(v));
        if b.len() >= 10 && i16_at(b, 0) >= 0 {
            let s = simple(b)?;
            z.units = s.points.iter().map(|p| [p.x as i32, p.y as i32]).collect();
            z.on = s.points.iter().map(|p| p.on).collect();
            (z.ends, code) = (s.ends, s.code);
            z.units.extend(ends(g));
            z.old = z.units.iter().map(|v| scale(*v)).collect()
        } else if b.len() >= 10 {
            if deep > 5 {
                return None;
            }
            let mut mine = ends(g);
            let mut placed: Option<[V; 4]> = None;
            let all = components(b);
            for c in &all {
                let p = self.shape(f, c.glyph, deep + 1)?;
                let n = p.now.len() - 4;
                let turn = |v: V| {
                    let [a, b, k, d] = c.matrix;
                    if [a, b, k, d] == [1., 0., 0., 1.] {
                        v
                    } else {
                        [
                            (v[0] as f32 * a + v[1] as f32 * k).round() as i32,
                            (v[0] as f32 * b + v[1] as f32 * d).round() as i32,
                        ]
                    }
                };
                let new: Vec<V> = p.now[..n].iter().map(|v| turn(*v)).collect();
                let by = if c.by_points {
                    less(*z.now.get(c.x as u16 as usize)?, *new.get(c.y as u16 as usize)?)
                } else {
                    let v = scale([c.x, c.y]);
                    if c.round {
                        v.map(|v| (v + 32) & -64)
                    } else {
                        v
                    }
                };
                let from = z.now.len();
                z.now.extend(new.iter().map(|v| [v[0] + by[0], v[1] + by[1]]));
                z.on.extend(&p.on[..n]);
                z.ends.extend(p.ends.iter().map(|e| e + from));
                if c.my_metrics {
                    mine = ends(c.glyph);
                    placed = p.now[n..].try_into().ok()
                }
                if z.now.len() > 10_000 {
                    return None;
                }
            }
            z.old = std::mem::take(&mut z.now);
            z.old.extend(placed.unwrap_or(mine.map(scale)));
            (z.units, z.parts) = (z.old.clone(), true);
            code = after(b)
        } else {
            z.units.extend(ends(g));
            z.old = z.units.iter().map(|v| scale(*v)).collect()
        }
        z.on.extend([true; 4]);
        z.touched = vec![0; z.units.len()];
        z.now = z.old.clone();
        let n = z.now.len() - 4;
        for i in 0..4 {
            z.now[n + i] = z.now[n + i].map(|v| (v + 32) & -64)
        }
        if code.is_empty() || self.start.control & 1 != 0 {
            return Some(z);
        }
        let mut s = self.clone();
        let mut r = Run {
            g: self.start,
            glyph: z,
            stack: vec![],
            left: 300_000,
            codes: [f.table(b"fpgm"), f.table(b"prep")],
            s: &mut s,
        };
        r.go(code, false, 0, code.len(), 0)?;
        Some(r.glyph)
    }
}

fn after(b: &[u8]) -> &[u8] {
    let mut at = 10;
    loop {
        let f = u16_at(b, at);
        at += 4 + if f & 1 != 0 { 4 } else { 2 };
        at += match f {
            f if f & 8 != 0 => 2,
            f if f & 0x40 != 0 => 4,
            f if f & 0x80 != 0 => 8,
            _ => 0,
        };
        if f & 0x20 == 0 || at >= b.len() {
            let n = if f & 0x100 != 0 { u16_at(b, at) as usize } else { 0 };
            return b.get(at + 2..at + 2 + n).unwrap_or(&[]);
        }
    }
}

impl Run<'_> {
    fn pop(&mut self) -> Option<i32> {
        self.stack.pop()
    }

    fn push(&mut self, v: i32) -> Option<()> {
        self.stack.push(v);
        (self.stack.len() < 20_000).then_some(())
    }

    fn zone(&mut self, i: usize) -> &mut Zone {
        if self.g.zp[i] == 0 {
            &mut self.s.twilight
        } else {
            &mut self.glyph
        }
    }

    fn now(&mut self, z: usize, p: usize) -> Option<V> {
        self.zone(z).now.get(p).copied()
    }

    fn old(&mut self, z: usize, p: usize) -> Option<V> {
        self.zone(z).old.get(p).copied()
    }

    fn before(&mut self, (z, p): (usize, usize), (y, q): (usize, usize)) -> Option<i32> {
        let dual = self.g.dual;
        if self.g.zp[z] == 0 || self.g.zp[y] == 0 || self.glyph.parts {
            return Some(dot(less(self.old(z, p)?, self.old(y, q)?), dual));
        }
        let u = &self.glyph.units;
        let d = less(*u.get(p)?, *u.get(q)?);
        let n = d[0] as i64 * dual[0] as i64 + d[1] as i64 * dual[1] as i64;
        Some(mul_div(n, self.s.size as i64, self.s.em as i64 * ONE as i64) as i32)
    }

    fn shift(&mut self, z: usize, p: usize, d: i32) -> Option<()> {
        let (f, a) = (self.g.free, self.g.along);
        let both = (f[0] as i64 * a[0] as i64 + f[1] as i64 * a[1] as i64) >> 14;
        // the two vectors are almost perpendicular, so the movement is limited
        let both = if both.abs() < 0x400 {
            if both < 0 {
                -(ONE as i64)
            } else {
                ONE as i64
            }
        } else {
            both
        };
        let zone = self.zone(z);
        let v = zone.now.get_mut(p)?;
        for k in 0..2 {
            if f[k] != 0 {
                v[k] = v[k].wrapping_add(mul_div(d as i64, f[k] as i64, both) as i32);
                zone.touched[p] |= 1 << k
            }
        }
        Some(())
    }

    fn round(&self, v: i32) -> i32 {
        let Round::To(period, phase, limit) = self.g.round else { return v };
        let one = |v: i32| (v - phase + limit).div_euclid(period) * period + phase;
        if v >= 0 {
            let r = one(v);
            if r < 0 {
                phase
            } else {
                r
            }
        } else {
            let r = -one(-v);
            if r > 0 {
                -phase
            } else {
                r
            }
        }
    }

    fn super_round(&mut self, v: i32, whole: i32) {
        let period = match v >> 6 & 3 {
            0 => whole / 2,
            1 => whole,
            _ => whole * 2,
        };
        let phase = period * (v >> 4 & 3) / 4;
        let limit = match v & 15 {
            0 => period - 1,
            t => (t - 4) * period / 8,
        };
        self.g.round = Round::To(period.max(1), phase, limit)
    }

    fn way(&mut self, across: bool, old: bool) -> Option<V> {
        let (p, q) = (self.pop()? as usize, self.pop()? as usize);
        self.between(p, q, across, old)
    }

    fn between(&mut self, p: usize, q: usize, across: bool, old: bool) -> Option<V> {
        let d = if old { less(self.old(1, q)?, self.old(2, p)?) } else { less(self.now(1, q)?, self.now(2, p)?) };
        if d == [0, 0] {
            return Some([ONE, 0]);
        }
        let v = unit(d.map(|v| v as i64));
        Some(if across { [-v[1], v[0]] } else { v })
    }

    fn each(&mut self, mut f: impl FnMut(&mut Self, usize) -> Option<()>) -> Option<()> {
        for _ in 0..std::mem::replace(&mut self.g.times, 1) {
            let p = self.pop()? as usize;
            let _ = f(self, p);
        }
        Some(())
    }

    fn led(&mut self, first: bool) -> Option<(usize, usize, V)> {
        let (z, p) = if first { (0, self.g.rp[1]) } else { (1, self.g.rp[2]) };
        let went = less(self.now(z, p)?, self.old(z, p)?);
        let d = dot(went, self.g.along);
        let (f, a) = (self.g.free, self.g.along);
        let both = (f[0] as i64 * a[0] as i64 + f[1] as i64 * a[1] as i64) >> 14;
        let both = if both.abs() < 0x400 { ONE as i64 } else { both };
        Some((self.g.zp[z], p, f.map(|f| mul_div(d as i64, f as i64, both) as i32)))
    }

    fn delta(&mut self, more: i32, points: bool) -> Option<()> {
        for _ in 0..self.pop()?.clamp(0, 10_000) {
            let (p, a) = (self.pop()? as usize, self.pop()?);
            if self.g.base + more + (a >> 4 & 15) != self.s.points() {
                continue;
            }
            let n = (a & 15) - 8;
            let d = (if n >= 0 { n + 1 } else { n }) * 64 >> self.g.shift.clamp(0, 6);
            if points {
                let _ = self.shift(0, p, d);
            } else if let Some(c) = self.s.control.get_mut(p) {
                *c += d
            }
        }
        Some(())
    }

    fn smooth(&mut self, k: usize) {
        let z = &mut self.glyph;
        let mut from = 0;
        for e in z.ends.clone() {
            let (a, n) = (from, e + 1 - from);
            from = e + 1;
            let moved: Vec<usize> = (a..a + n).filter(|i| z.touched[*i] >> k & 1 != 0).collect();
            let Some(first) = moved.first() else { continue };
            for (i, p) in moved.iter().enumerate() {
                let q = moved.get(i + 1).unwrap_or(first);
                let (lo, hi) = if z.units[*p][k] <= z.units[*q][k] { (*p, *q) } else { (*q, *p) };
                let mut j = p + 1;
                loop {
                    if j == a + n {
                        j = a
                    }
                    if j == *q {
                        break;
                    }
                    let u = z.units[j][k];
                    let (ul, uh) = (z.units[lo][k], z.units[hi][k]);
                    z.now[j][k] = if u <= ul {
                        z.now[lo][k] + z.old[j][k] - z.old[lo][k]
                    } else if u >= uh {
                        z.now[hi][k] + z.old[j][k] - z.old[hi][k]
                    } else {
                        z.now[lo][k]
                            + mul_div((u - ul) as i64, (z.now[hi][k] - z.now[lo][k]) as i64, (uh - ul) as i64) as i32
                    };
                    j += 1
                }
            }
        }
    }

    fn skip(&self, c: &[u8], mut i: usize, other: bool) -> usize {
        let mut deep = 0;
        while i < c.len() {
            let now = i;
            i += length(c, i);
            match c[now] {
                0x58 => deep += 1,
                0x1b if deep == 0 && other => return i,
                0x59 if deep == 0 => return i,
                0x59 => deep -= 1,
                _ => {}
            }
        }
        i
    }

    fn distance(&self, org: i32, d: i32, min: bool) -> i32 {
        if !min {
            d
        } else if org >= 0 {
            d.max(self.g.min)
        } else {
            d.min(-self.g.min)
        }
    }

    fn call(&mut self, n: i32, deep: u32) -> Option<()> {
        let (size, a, b) = (*self.s.functions.get(usize::try_from(n).ok()?)?)?;
        let c = self.codes[size as usize];
        self.go(c, size, a, b, deep + 1)
    }

    fn go(&mut self, c: &[u8], of_size: bool, mut i: usize, end: usize, deep: u32) -> Option<()> {
        if deep > 60 {
            return None;
        }
        while i < end {
            self.left = self.left.checked_sub(1)?;
            let (op, at) = (c[i], i);
            i += length(c, i);
            let bit = op & 1 != 0;
            match op {
                0x00..=0x05 => {
                    let v = if bit { [ONE, 0] } else { [0, ONE] };
                    if op < 4 {
                        (self.g.along, self.g.dual) = (v, v)
                    }
                    if !(2..4).contains(&op) {
                        self.g.free = v
                    }
                }
                0x06 | 0x07 => {
                    let v = self.way(bit, false)?;
                    (self.g.along, self.g.dual) = (v, v)
                }
                0x08 | 0x09 => self.g.free = self.way(bit, false)?,
                0x0a | 0x0b => {
                    let y = self.pop()? as i16 as i64;
                    let v = unit([self.pop()? as i16 as i64, y]);
                    if bit {
                        self.g.free = v
                    } else {
                        (self.g.along, self.g.dual) = (v, v)
                    }
                }
                0x0c | 0x0d => {
                    let v = if bit { self.g.free } else { self.g.along };
                    self.push(v[0])?;
                    self.push(v[1])?
                }
                0x0e => self.g.free = self.g.along,
                0x0f => {
                    let n: Vec<usize> = (0..5).map(|_| self.pop().map(|v| v as usize)).collect::<Option<_>>()?;
                    let (b1, b0, a1, a0) =
                        (self.now(0, n[0])?, self.now(0, n[1])?, self.now(1, n[2])?, self.now(1, n[3])?);
                    let (a, b, d) = (
                        less(a1, a0).map(|v| v as i64),
                        less(b1, b0).map(|v| v as i64),
                        less(b0, a0).map(|v| v as i64),
                    );
                    let turn = a[0] * b[1] - a[1] * b[0];
                    let v = if turn != 0 {
                        let t = d[0] * b[1] - d[1] * b[0];
                        [a0[0] + mul_div(t, a[0], turn) as i32, a0[1] + mul_div(t, a[1], turn) as i32]
                    } else {
                        [0, 1].map(|k| (a0[k] + a1[k] + b0[k] + b1[k]) / 4)
                    };
                    let z = self.zone(2);
                    *z.now.get_mut(n[4])? = v;
                    z.touched[n[4]] = 3
                }
                0x10..=0x12 => self.g.rp[op as usize - 0x10] = self.pop()? as usize,
                0x13..=0x15 => self.g.zp[op as usize - 0x13] = self.pop()?.clamp(0, 1) as usize,
                0x16 => self.g.zp = [self.pop()?.clamp(0, 1) as usize; 3],
                0x17 => self.g.times = self.pop()?.clamp(0, 10_000),
                0x18 => self.g.round = GRID,
                0x19 => self.g.round = Round::To(64, 32, 32),
                0x1a => self.g.min = self.pop()?,
                0x1b => i = self.skip(c, i, false),
                0x1c => i = usize::try_from(at as i64 + self.pop()? as i64).ok()?,
                0x1d => self.g.cut = self.pop()?,
                0x1e => self.g.single_cut = self.pop()?,
                0x1f => self.g.single = self.pop().map(|v| self.s.scaled(v))?,
                0x20 => {
                    let v = *self.stack.last()?;
                    self.push(v)?
                }
                0x21 | 0x4f | 0x7e | 0x7f | 0x85 | 0x8d => {
                    self.pop()?;
                }
                0x22 => self.stack.clear(),
                0x23 => {
                    let n = self.stack.len();
                    if n < 2 {
                        return None;
                    }
                    self.stack.swap(n - 1, n - 2)
                }
                0x24 => self.push(self.stack.len() as i32)?,
                0x25 | 0x26 => {
                    let k = self
                        .stack
                        .len()
                        .checked_sub(1 + usize::try_from(*self.stack.last()?).ok()?)
                        .filter(|k| k + 1 < self.stack.len());
                    self.pop();
                    let v = if bit { *self.stack.get(k?)? } else { self.stack.remove(k?) };
                    self.push(v)?
                }
                0x27 => {
                    let (p, q) = (self.pop()? as usize, self.pop()? as usize);
                    let d = dot(less(self.now(0, q)?, self.now(1, p)?), self.g.along) / 2;
                    self.shift(1, p, d)?;
                    self.shift(0, q, -d)?
                }
                0x29 => {
                    let p = self.pop()? as usize;
                    let f = self.g.free;
                    *self.zone(0).touched.get_mut(p)? &= !((f[0] != 0) as u8 | ((f[1] != 0) as u8) << 1)
                }
                0x2a => {
                    let (n, times) = (self.pop()?, self.pop()?);
                    for _ in 0..times {
                        self.call(n, deep)?
                    }
                }
                0x2b => {
                    let n = self.pop()?;
                    self.call(n, deep)?
                }
                0x2c => {
                    let n = usize::try_from(self.pop()?).ok()?;
                    let from = i;
                    while *c.get(i)? != 0x2d {
                        i += length(c, i)
                    }
                    *self.s.functions.get_mut(n)? = Some((of_size, from, i));
                    i += 1
                }
                0x2d => return Some(()),
                0x2e | 0x2f => {
                    let p = self.pop()? as usize;
                    let d = dot(self.now(0, p)?, self.g.along);
                    self.shift(0, p, if bit { self.round(d) - d } else { 0 })?;
                    (self.g.rp[0], self.g.rp[1]) = (p, p)
                }
                0x30 | 0x31 => self.smooth(!bit as usize),
                0x32 | 0x33 => {
                    let (.., d) = self.led(bit)?;
                    let f = self.g.free;
                    self.each(|r, p| {
                        let z = r.zone(2);
                        let v = z.now.get_mut(p)?;
                        *v = [v[0] + d[0], v[1] + d[1]];
                        z.touched[p] |= (f[0] != 0) as u8 | ((f[1] != 0) as u8) << 1;
                        Some(())
                    })?
                }
                0x34..=0x37 => {
                    let n = self.pop()? as usize;
                    let (zone, q, d) = self.led(bit)?;
                    let all = self.g.zp[2];
                    let z = self.zone(2);
                    let part = if op < 0x36 && all == 1 {
                        let e = *z.ends.get(n)?;
                        (if n == 0 { 0 } else { z.ends[n - 1] + 1 })..e + 1
                    } else {
                        0..if all == 1 { z.now.len() - 4 } else { z.now.len() }
                    };
                    for p in part.filter(|p| (all, *p) != (zone, q)) {
                        let v = &mut z.now[p];
                        *v = [v[0] + d[0], v[1] + d[1]];
                        if op < 0x36 {
                            z.touched[p] |= (d[0] != 0) as u8 | ((d[1] != 0) as u8) << 1
                        }
                    }
                }
                0x38 => {
                    let d = self.pop()?;
                    let f = self.g.free;
                    self.each(|r, p| {
                        let z = r.zone(2);
                        let v = z.now.get_mut(p)?;
                        for k in 0..2 {
                            if f[k] != 0 {
                                v[k] += mul_div(d as i64, f[k] as i64, ONE as i64) as i32;
                                z.touched[p] |= 1 << k
                            }
                        }
                        Some(())
                    })?
                }
                0x39 => {
                    let [_, a, b] = self.g.rp;
                    let whole = self.before((1, b), (0, a));
                    let (from, to) = (self.now(0, a), self.now(1, b));
                    self.each(|r, p| {
                        let (from, to, whole) = (from?, to?, whole?);
                        let was = r.before((2, p), (0, a))?;
                        let along = r.g.along;
                        let is = dot(less(r.now(2, p)?, from), along);
                        let all = dot(less(to, from), along);
                        let new =
                            if whole != 0 { mul_div(was as i64, all as i64, whole as i64) as i32 } else { was + all };
                        r.shift(2, p, new - is)
                    })?
                }
                0x3a | 0x3b => {
                    let (d, p) = (self.pop()?, self.pop()? as usize);
                    let q = self.g.rp[0];
                    if self.g.zp[1] == 0 {
                        let v = self.old(0, q)?;
                        let f = self.g.free;
                        let new = [0, 1].map(|k| v[k] + mul_div(d as i64, f[k] as i64, ONE as i64) as i32);
                        let z = self.zone(1);
                        (*z.old.get_mut(p)?, z.now[p]) = (new, new)
                    }
                    let is = dot(less(self.now(1, p)?, self.now(0, q)?), self.g.along);
                    self.shift(1, p, d - is)?;
                    (self.g.rp[1], self.g.rp[2]) = (q, p);
                    if bit {
                        self.g.rp[0] = p
                    }
                }
                0x3c => {
                    let q = self.now(0, self.g.rp[0]);
                    self.each(|r, p| {
                        let d = dot(less(r.now(1, p)?, q?), r.g.along);
                        r.shift(1, p, -d)
                    })?
                }
                0x3d => self.g.round = Round::To(32, 0, 16),
                0x3e | 0x3f => {
                    let (n, p) = (self.pop()? as usize, self.pop()? as usize);
                    let mut d = self.s.control.get(n).copied().unwrap_or(0);
                    if self.g.zp[0] == 0 {
                        let f = self.g.free;
                        let new = f.map(|f| mul_div(d as i64, f as i64, ONE as i64) as i32);
                        let z = self.zone(0);
                        (*z.old.get_mut(p)?, z.now[p]) = (new, new)
                    }
                    let is = dot(self.now(0, p)?, self.g.along);
                    if bit {
                        if (d - is).abs() > self.g.cut {
                            d = is
                        }
                        d = self.round(d)
                    }
                    self.shift(0, p, d - is)?;
                    (self.g.rp[0], self.g.rp[1]) = (p, p)
                }
                0x40 | 0xb0..=0xb7 => {
                    for v in c.get(at + if op == 0x40 { 2 } else { 1 }..i)? {
                        self.push(*v as i32)?
                    }
                }
                0x41 | 0xb8..=0xbf => {
                    for v in c.get(at + if op == 0x41 { 2 } else { 1 }..i)?.chunks_exact(2) {
                        self.push(i16_at(v, 0))?
                    }
                }
                0x42 => {
                    let (v, n) = (self.pop()?, self.pop()? as usize);
                    if let Some(s) = self.s.store.get_mut(n) {
                        *s = v
                    }
                }
                0x43 => {
                    let n = self.pop()? as usize;
                    self.push(self.s.store.get(n).copied().unwrap_or(0))?
                }
                0x44 | 0x70 => {
                    let (v, n) = (self.pop()?, self.pop()? as usize);
                    let v = if op == 0x70 { self.s.scaled(v) } else { v };
                    if let Some(s) = self.s.control.get_mut(n) {
                        *s = v
                    }
                }
                0x45 => {
                    let n = self.pop()? as usize;
                    self.push(self.s.control.get(n).copied().unwrap_or(0))?
                }
                0x46 | 0x47 => {
                    let p = self.pop()? as usize;
                    let v = if bit {
                        dot(self.old(2, p).unwrap_or_default(), self.g.dual)
                    } else {
                        dot(self.now(2, p).unwrap_or_default(), self.g.along)
                    };
                    self.push(v)?
                }
                0x48 => {
                    let (d, p) = (self.pop()?, self.pop()? as usize);
                    let is = dot(self.now(2, p)?, self.g.along);
                    self.shift(2, p, d - is)?;
                    if self.g.zp[2] == 0 {
                        self.s.twilight.old[p] = self.s.twilight.now[p]
                    }
                }
                0x49 | 0x4a => {
                    let (p, q) = (self.pop()? as usize, self.pop()? as usize);
                    let v = if bit {
                        dot(less(self.now(0, q)?, self.now(1, p)?), self.g.along)
                    } else {
                        self.before((0, q), (1, p))?
                    };
                    self.push(v)?
                }
                0x4b | 0x4c => self.push(self.s.points())?,
                0x4d => self.g.flip = true,
                0x4e => self.g.flip = false,
                0x50..=0x55 | 0x5a | 0x5b | 0x60..=0x63 | 0x8b | 0x8c => {
                    let (b, a) = (self.pop()?, self.pop()?);
                    let v = match op {
                        0x50 => (a < b) as i32,
                        0x51 => (a <= b) as i32,
                        0x52 => (a > b) as i32,
                        0x53 => (a >= b) as i32,
                        0x54 => (a == b) as i32,
                        0x55 => (a != b) as i32,
                        0x5a => (a != 0 && b != 0) as i32,
                        0x5b => (a != 0 || b != 0) as i32,
                        0x60 => a.wrapping_add(b),
                        0x61 => a.wrapping_sub(b),
                        0x62 => (a as i64 * 64).checked_div(b as i64)? as i32,
                        0x63 => mul_div(a as i64, b as i64, 64) as i32,
                        0x8b => a.max(b),
                        _ => a.min(b),
                    };
                    self.push(v)?
                }
                0x56 | 0x57 | 0x5c | 0x64..=0x6f => {
                    let v = self.pop()?;
                    let v = match op {
                        0x56 => (self.round(v) & 64 != 0) as i32,
                        0x57 => (self.round(v) & 64 == 0) as i32,
                        0x5c => (v == 0) as i32,
                        0x64 => v.wrapping_abs(),
                        0x65 => v.wrapping_neg(),
                        0x66 => v & -64,
                        0x67 => v.wrapping_add(63) & -64,
                        0x68..=0x6b => self.round(v),
                        _ => v,
                    };
                    self.push(v)?
                }
                0x58 => {
                    if self.pop()? == 0 {
                        i = self.skip(c, i, true)
                    }
                }
                0x59 => {}
                0x5d => self.delta(0, true)?,
                0x71 | 0x72 => self.delta((op as i32 - 0x70) * 16, true)?,
                0x73..=0x75 => self.delta((op as i32 - 0x73) * 16, false)?,
                0x5e => self.g.base = self.pop()?,
                0x5f => self.g.shift = self.pop()?,
                0x76 | 0x77 => {
                    let v = self.pop()?;
                    self.super_round(v, if bit { 45 } else { 64 })
                }
                0x78 | 0x79 => {
                    let (on, d) = (self.pop()? != 0, self.pop()?);
                    if on != bit {
                        i = usize::try_from(at as i64 + d as i64).ok()?
                    }
                }
                0x7a => self.g.round = Round::Off,
                0x7c => self.g.round = Round::To(64, 0, 63),
                0x7d => self.g.round = Round::To(64, 0, 0),
                0x80 => self.each(|r, p| {
                    let v = r.glyph.on.get_mut(p)?;
                    *v = !*v;
                    Some(())
                })?,
                0x81 | 0x82 => {
                    let (hi, lo) = (self.pop()? as usize, self.pop()? as usize);
                    self.glyph.on.get_mut(lo..hi + 1)?.fill(bit)
                }
                0x86 | 0x87 => {
                    let (p, q) = (self.pop()? as usize, self.pop()? as usize);
                    self.g.dual = self.between(p, q, bit, true)?;
                    self.g.along = self.between(p, q, bit, false)?
                }
                // GETINFO: the rasterizer version, without smoothing
                0x88 => {
                    let v = self.pop()?;
                    self.push(if v & 1 != 0 { 37 } else { 0 })?
                }
                0x89 => {
                    while *c.get(i)? != 0x2d {
                        i += length(c, i)
                    }
                    i += 1
                }
                0x8a => {
                    let k = self.stack.len().checked_sub(3)?;
                    self.stack[k..].rotate_left(1)
                }
                0x8e => {
                    let (s, v) = (self.pop()?, self.pop()?);
                    if (1..=2).contains(&s) {
                        self.g.control = self.g.control & !(1 << (s - 1)) | ((v != 0) as u32) << (s - 1)
                    }
                }
                0xc0..=0xff => {
                    let near = op >= 0xe0;
                    let n = if near { Some(self.pop()? as usize) } else { None };
                    let (p, q) = (self.pop()? as usize, self.g.rp[0]);
                    let mut told = n.map(|n| self.s.control.get(n).copied().unwrap_or(0));
                    if let Some(t) = &mut told {
                        if (t.abs() - self.g.single).abs() < self.g.single_cut {
                            *t = if *t >= 0 { self.g.single } else { -self.g.single }
                        }
                        if self.g.zp[1] == 0 {
                            let (v, f) = (self.old(0, q)?, self.g.free);
                            let new = [0, 1].map(|k| v[k] + mul_div(*t as i64, f[k] as i64, ONE as i64) as i32);
                            let z = self.zone(1);
                            (*z.old.get_mut(p)?, z.now[p]) = (new, new)
                        }
                    }
                    let mut was = self.before((1, p), (0, q))?;
                    if !near && (was.abs() - self.g.single).abs() < self.g.single_cut {
                        was = if was >= 0 { self.g.single } else { -self.g.single }
                    }
                    let is = dot(less(self.now(1, p)?, self.now(0, q)?), self.g.along);
                    let mut d = match told {
                        Some(mut t) => {
                            if self.g.flip && (was ^ t) < 0 {
                                t = -t
                            }
                            if op & 4 != 0 && self.g.zp[0] == self.g.zp[1] && (t - was).abs() > self.g.cut {
                                t = was
                            }
                            t
                        }
                        None => was,
                    };
                    if op & 4 != 0 {
                        d = self.round(d)
                    }
                    d = self.distance(was, d, op & 8 != 0);
                    self.shift(1, p, d - is)?;
                    (self.g.rp[1], self.g.rp[2]) = (q, p);
                    if op & 16 != 0 {
                        self.g.rp[0] = p
                    }
                }
                _ => return None,
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_programs() {
        let mut s = Sized {
            size: 768,
            em: 2048,
            control: vec![100, -30],
            store: vec![0; 4],
            functions: vec![None; 2],
            start: FRESH,
            twilight: Zone::of(4),
        };
        let mut z = Zone::of(4);
        z.units = vec![[0, 0], [300, 0], [600, 0], [0, 0]];
        z.old = vec![[0, 0], [113, 0], [225, 0], [0, 0]];
        z.now = z.old.clone();
        let start = [0xb0, 0, 0x2c, 0x60, 0x2d];
        let c = [0xb5, 9, 1, 2, 3, 3, 0, 0x2a, 0x17];
        let mut r = Run { g: FRESH, glyph: z, stack: vec![], left: 1000, codes: [&start, &c], s: &mut s };
        r.go(&start, false, 0, start.len(), 0).unwrap();
        r.go(&c, true, 0, c.len(), 0).unwrap();
        assert_eq!((r.stack.clone(), r.g.times), (vec![], 15));
        r.g.times = 1;
        let c = [0xb0, 0, 0x2e, 0xb0, 2, 0x2f, 0xb1, 0, 2, 0x11, 0x12, 0xb0, 1, 0x39];
        r.go(&c, true, 0, c.len(), 0).unwrap();
        assert_eq!(r.glyph.now, [[0, 0], [127, 0], [256, 0], [0, 0]]);
        r.codes[1] = &[0xb8, 0xff, 0xfd, 0x1c];
        assert!(r.go(r.codes[1], true, 0, 4, 0).is_none());
    }
}
