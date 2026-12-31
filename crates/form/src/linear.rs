//! Answers questions about bytes by elimination and enumeration, without a solver. Whatever is
//! linear over xor (shifts, checksums, carryless products) becomes equations over single bits, and
//! each byte counts with the values it may have.

use crate::dag::{ones, Dag, Node, F, N};
use crate::smt::{Answer, Byte};
use pretend_core::code::FxMap;
use std::collections::{HashMap, HashSet};

/// The values of a byte, or a function from a byte to one bit, as a mask of 256 bits.
pub type Set = [u64; 4];
/// A sum of bits without carry, as a mask of their numbers. Bit 0 is the constant 1, and there are
/// no zero words at the end.
type Sum = Vec<u64>;
/// `None` if the bit is more than a sum.
type Bit = Option<Sum>;

const NONE: u32 = u32::MAX;
const MANY: u32 = u32::MAX - 1;
const MOST_BYTES: usize = 256;
const MOST_WORDS: usize = 1 << 27;

pub fn has(s: &Set, b: u8) -> bool {
    s[b as usize / 64] >> (b % 64) & 1 == 1
}

fn all(s: &Set) -> impl Iterator<Item = u8> + '_ {
    (0..=255).filter(|b| has(s, *b))
}

/// The values that each byte below the roots can have by the bits that are known of it.
pub fn possible(d: &Dag, roots: &[N]) -> FxMap<u32, Set> {
    let inputs = d.cone(roots).into_iter().filter(|n| d.at(*n).f == F::In);
    inputs.map(|n| (d.at(n).a, by_bits(d, n))).collect()
}

fn by_bits(d: &Dag, n: N) -> Set {
    let (may, must) = (d.may(n), d.must(n) & 0xff);
    (0..=255u8).filter(|b| *b as u64 & may | must == *b as u64).fold([0; 4], |mut s: Set, b| {
        s[b as usize / 64] |= 1 << (b % 64);
        s
    })
}

fn add_set(a: &mut Set, b: &Set) {
    a.iter_mut().zip(b).for_each(|(a, b)| *a ^= b)
}

fn lowest(s: &Set) -> Option<u8> {
    (0..4).find(|k| s[*k] != 0).map(|k| (64 * k) as u8 + s[k].trailing_zeros() as u8)
}

fn bit(s: &[u64], i: usize) -> bool {
    s.get(i / 64).is_some_and(|x| x >> (i % 64) & 1 == 1)
}

fn flip(s: &mut Sum, i: usize) {
    if s.len() <= i / 64 {
        s.resize(i / 64 + 1, 0)
    }
    s[i / 64] ^= 1 << (i % 64)
}

fn highest(s: &[u64]) -> Option<usize> {
    (0..s.len()).rev().find(|k| s[*k] != 0).map(|k| 64 * k + 63 - s[k].leading_zeros() as usize)
}

fn constant(v: bool) -> Sum {
    if v {
        vec![1]
    } else {
        vec![]
    }
}

fn add(a: &Sum, b: &Sum) -> Sum {
    let (a, b) = if a.len() < b.len() { (b, a) } else { (a, b) };
    let mut r = a.clone();
    r.iter_mut().zip(b).for_each(|(a, b)| *a ^= b);
    while r.last() == Some(&0) {
        r.pop();
    }
    r
}

fn fixed(a: &Sum) -> Option<bool> {
    match a[..] {
        [] => Some(false),
        [1] => Some(true),
        _ => None,
    }
}

fn not(a: &Bit) -> Bit {
    a.as_ref().map(|a| add(a, &vec![1]))
}

fn xor(a: &Bit, b: &Bit) -> Bit {
    Some(add(a.as_ref()?, b.as_ref()?))
}

fn and(a: &Bit, b: &Bit) -> Bit {
    for (x, y) in [(a, b), (b, a)] {
        match x.as_ref().and_then(fixed) {
            Some(false) => return Some(vec![]),
            Some(true) => return y.clone(),
            None => {}
        }
    }
    match fixed(&add(a.as_ref()?, b.as_ref()?))? {
        false => a.clone(),
        true => Some(vec![]),
    }
}

fn pick(c: &Bit, a: &Bit, b: &Bit) -> Bit {
    if a.is_some() && a == b {
        return a.clone();
    }
    match (c.as_ref().and_then(fixed), a, b) {
        (Some(c), ..) => return if c { a.clone() } else { b.clone() },
        (None, Some(x), Some(y)) if fixed(&add(x, y)) == Some(true) => return xor(b, c),
        _ => {}
    }
    match (a.as_ref().and_then(fixed), b.as_ref().and_then(fixed)) {
        (Some(false), _) => and(&not(c), b),
        (_, Some(false)) => and(c, a),
        (Some(true), _) => not(&and(&not(c), &not(b))),
        (_, Some(true)) => not(&and(c, &not(a))),
        _ => None,
    }
}

fn plus(a: &[Bit], b: &[Bit], c: bool) -> Vec<Bit> {
    let mut c = Some(constant(c));
    a.iter()
        .zip(b)
        .map(|(a, b)| {
            let half = xor(a, b);
            let r = xor(&half, &c);
            // the carry is a where a and b are equal, else the incoming one
            c = pick(&half, &c, a);
            r
        })
        .collect()
}

fn entry(t: &[u64], at: &[Bit], w: usize) -> Vec<Bit> {
    let Some(at) = at.iter().map(|b| b.as_ref()).collect::<Option<Vec<&Sum>>>() else { return vec![None; w] };
    let base = at.iter().enumerate().fold(0, |b, (i, s)| b | ((fixed(s) == Some(true)) as usize) << i);
    let free: Vec<usize> = (0..at.len()).filter(|i| fixed(at[*i]).is_none()).collect();
    let one: Vec<u64> = free.iter().map(|i| t[base | 1 << i] ^ t[base]).collect();
    let more = (0..1usize << free.len()).fold(0, |more, s| {
        let set = |k: &usize| s >> k & 1 == 1;
        let i = (0..free.len()).filter(set).fold(base, |i, k| i | 1 << free[k]);
        more | t[i] ^ (0..free.len()).filter(set).fold(t[base], |v, k| v ^ one[k])
    });
    let sum = |i: usize| {
        free.iter()
            .zip(&one)
            .filter(|x| x.1 >> i & 1 == 1)
            .fold(constant(t[base] >> i & 1 == 1), |r, (k, _)| add(&r, at[*k]))
    };
    (0..w).map(|i| (more >> i & 1 == 0).then(|| sum(i))).collect()
}

struct Bits {
    may: Vec<Set>,
    of: Vec<Vec<(usize, Set)>>,
    byte: Vec<usize>,
}

impl Bits {
    fn new(may: Vec<Set>) -> Bits {
        Bits { of: vec![vec![]; may.len()], may, byte: vec![] }
    }

    fn sum(&mut self, k: usize, mut f: Set) -> Sum {
        let may = &self.may[k];
        let mut r = vec![];
        f.iter_mut().zip(may).for_each(|(f, m)| *f &= m);
        if lowest(may).is_some_and(|b| has(&f, b)) {
            add_set(&mut f, may);
            r = vec![1]
        }
        for (i, s) in &self.of[k] {
            if has(&f, lowest(s).unwrap()) {
                add_set(&mut f, s);
                flip(&mut r, *i)
            }
        }
        if f != [0; 4] {
            self.byte.push(k);
            self.of[k].push((self.byte.len(), f));
            flip(&mut r, self.byte.len())
        }
        r
    }

    fn row(&mut self, r: &Row) -> Sum {
        r.of.iter().fold(constant(r.c), |all, (k, f)| add(&all, &self.sum(*k, *f)))
    }

    fn rows(&self, sums: &[Sum]) -> Vec<Row> {
        let mut f = vec![[0; 4]; self.byte.len() + 1];
        self.of.iter().flatten().for_each(|(i, s)| f[*i] = *s);
        let row = |s: &Sum| {
            let mut of: HashMap<usize, Set> = HashMap::new();
            (1..f.len()).filter(|i| bit(s, *i)).for_each(|i| add_set(of.entry(self.byte[i - 1]).or_default(), &f[i]));
            Row { c: bit(s, 0), of: of.into_iter().collect() }
        };
        sums.iter().map(row).collect()
    }
}

pub struct Letter {
    pub i: u32,
    pub may: Set,
    now: u8,
    wish: Option<(u8, u8)>,
}

/// Functions of single bytes that add up to 0 with the constant, each with the index of its byte.
#[derive(Clone)]
pub struct Row {
    c: bool,
    of: Vec<(usize, Set)>,
}

pub struct Equations {
    pub letters: Vec<Letter>,
    pub rows: Vec<Row>,
}

struct Part {
    n: Node,
    v: u64,
    at: [u32; 3],
}

struct Way {
    parts: Vec<Part>,
    only: Vec<u32>,
    letters: Vec<Letter>,
    tables: HashMap<u32, Vec<u64>>,
    bits: Bits,
    sums: Vec<Sum>,
    rest: Vec<(u32, bool)>,
    work: usize,
}

impl Way {
    fn sums(&mut self, k: u32, done: &[Option<Vec<Bit>>]) -> Vec<Bit> {
        let (w, v) = (self.parts[k as usize].n.w, self.parts[k as usize].v);
        match self.only[k as usize] {
            NONE => (0..w).map(|i| Some(constant(v >> i & 1 == 1))).collect(),
            MANY => done[k as usize].clone().unwrap_or_else(|| vec![None; w as usize]),
            b => {
                let t = &self.tables[&k];
                let mut f = vec![[0; 4]; w as usize];
                t.iter().enumerate().for_each(|(x, v)| {
                    f.iter_mut().enumerate().for_each(|(i, f)| f[x / 64] |= (v >> i & 1) << (x % 64))
                });
                f.into_iter().map(|f| Some(self.bits.sum(b as usize, f))).collect()
            }
        }
    }

    fn bits_of(&mut self, d: &Dag, k: usize, done: &[Option<Vec<Bit>>]) -> Vec<Bit> {
        let (n, at) = (self.parts[k].n, self.parts[k].at);
        let w = n.w as usize;
        let mut x: Vec<Vec<Bit>> = (0..n.parts().count()).map(|i| self.sums(at[i], done)).collect();
        self.work += x.iter().flatten().map(|b| b.as_ref().map_or(1, |s| s.len() + 1)).sum::<usize>();
        let two = |f: fn(&Bit, &Bit) -> Bit| x[0].iter().zip(&x[1]).map(|(a, b)| f(a, b)).collect();
        match n.f {
            F::And => two(and),
            F::Or => two(|a, b| not(&and(&not(a), &not(b)))),
            F::Xor => two(xor),
            F::Add => plus(&x[0], &x[1], false),
            F::Sub => {
                let b: Vec<Bit> = x[1].iter().map(not).collect();
                plus(&x[0], &b, true)
            }
            F::Mul => {
                let mut r = vec![Some(vec![]); w];
                for (i, b) in x[1].iter().enumerate().filter(|b| b.1.as_ref().and_then(fixed) != Some(false)) {
                    self.work += w * w / 8;
                    let row: Vec<Bit> =
                        (0..w).map(|j| if j < i { Some(vec![]) } else { and(&x[0][j - i], b) }).collect();
                    r = plus(&r, &row, false)
                }
                r
            }
            F::Cat => {
                let mut l = x.pop().unwrap();
                l.extend(x.pop().unwrap());
                l
            }
            F::Cut => x[0][n.b as usize..n.b as usize + w].to_vec(),
            F::Sext => {
                let mut r = x.pop().unwrap();
                r.resize(w, r.last().unwrap().clone());
                r
            }
            F::Table => {
                let t = &d.tables[n.b as usize].v;
                self.work += t.len();
                entry(t, &x[0], w)
            }
            F::Pick => (0..w).map(|i| pick(&x[0][0], &x[1][i], &x[2][i])).collect(),
            _ => vec![None; w],
        }
    }
}

fn value(d: &Dag, p: &Part, v: &[u64], x: u8) -> u64 {
    match p.n.f {
        F::In => x as u64,
        F::Con => p.v,
        _ => d.calc(&p.n, v[p.at[0] as usize], v[p.at[1] as usize], v[p.at[2] as usize]) & ones(p.n.w),
    }
}

pub fn values(d: &Dag, roots: &[N], bytes: &[Byte]) -> Option<FxMap<u32, Set>> {
    match begin(d, roots, bytes) {
        Ok((w, _)) => Some(w.letters.iter().map(|l| (l.i, l.may)).collect()),
        Err(Answer::Never) => None,
        Err(_) => Some(possible(d, roots)),
    }
}

fn begin(d: &Dag, roots: &[N], bytes: &[Byte]) -> Result<(Way, Vec<(u32, bool)>), Answer> {
    let open = |why: &str| Err(Answer::Open(why.into()));
    let cone = d.cone(roots);
    let place = |n: N| cone.binary_search(&n).unwrap() as u32;
    let mut w = Way {
        parts: vec![],
        only: vec![],
        letters: vec![],
        tables: HashMap::new(),
        bits: Bits::new(vec![]),
        sums: vec![],
        rest: vec![],
        work: 0,
    };
    for n in &cone {
        let x = *d.at(*n);
        let mut at = [0; 3];
        at.iter_mut().zip(x.parts()).for_each(|(a, p)| *a = place(p));
        let only = if x.f == F::In {
            let Some(b) = bytes.iter().find(|b| b.i == x.a) else { return open("a byte is missing") };
            if x.w != 8 {
                return open("an input is not a byte");
            }
            w.letters.push(Letter { i: x.a, now: d.val(*n) as u8, wish: b.wish, may: by_bits(d, *n) });
            w.letters.len() as u32 - 1
        } else {
            at[..x.parts().count()].iter().fold(NONE, |all, p| match (all, w.only[*p as usize]) {
                (a, NONE) => a,
                (NONE, b) => b,
                (a, b) if a == b => a,
                _ => MANY,
            })
        };
        w.only.push(only);
        w.parts.push(Part { n: x, v: d.val(*n), at })
    }
    if w.letters.len() > MOST_BYTES {
        return open("too many bytes");
    }

    let (mut atoms, mut had) = (vec![], HashSet::new());
    let mut work: Vec<(u32, bool)> = roots.iter().map(|r| (place(*r), true)).collect();
    while let Some((k, yes)) = work.pop() {
        if !had.insert((k, yes)) {
            continue;
        }
        let x = &w.parts[k as usize];
        match x.n.f {
            F::Con if (x.v == 1) != yes => return Err(Answer::Never),
            F::Con => {}
            F::And if yes => work.extend([(x.at[0], yes), (x.at[1], yes)]),
            F::Or if !yes => work.extend([(x.at[0], yes), (x.at[1], yes)]),
            F::Xor if d.number(x.n.b) == Some(1) => work.push((x.at[0], !yes)),
            _ => atoms.push((k, yes)),
        }
    }

    let mut wanted: HashSet<u32> = atoms.iter().map(|a| a.0).collect();
    for (x, _) in w.parts.iter().zip(&w.only).filter(|p| *p.1 == MANY) {
        wanted.extend(&x.at[..x.n.parts().count()])
    }
    let mut own: Vec<Vec<u32>> = vec![vec![]; w.letters.len()];
    for (k, o) in w.only.iter().enumerate().filter(|o| *o.1 < MANY) {
        own[*o as usize].push(k as u32)
    }
    let mut v: Vec<u64> = w.parts.iter().map(|p| p.v).collect();
    for (b, own) in own.iter().enumerate() {
        let asks: Vec<&(u32, bool)> = atoms.iter().filter(|a| w.only[a.0 as usize] == b as u32).collect();
        let known = std::mem::take(&mut w.letters[b].may);
        for x in 0..=255u8 {
            for k in own {
                v[*k as usize] = value(d, &w.parts[*k as usize], &v, x);
                if wanted.contains(k) {
                    w.tables.entry(*k).or_default().push(v[*k as usize])
                }
            }
            if has(&known, x) && asks.iter().all(|(k, yes)| (v[*k as usize] == 1) == *yes) {
                w.letters[b].may[x as usize / 64] |= 1 << (x % 64)
            }
        }
        if w.letters[b].may == [0; 4] {
            return Err(Answer::Never);
        }
    }
    w.bits = Bits::new(w.letters.iter().map(|l| l.may).collect());
    atoms.retain(|a| w.only[a.0 as usize] == MANY);
    Ok((w, atoms))
}

fn read(d: &Dag, roots: &[N], bytes: &[Byte]) -> Result<Way, Answer> {
    let (mut w, atoms) = begin(d, roots, bytes)?;
    let mut last = vec![0; w.parts.len()];
    for (k, x) in w.parts.iter().enumerate() {
        x.at[..x.n.parts().count()].iter().for_each(|a| last[*a as usize] = k)
    }
    atoms.iter().for_each(|(k, _)| last[*k as usize] = usize::MAX);
    let mut done = vec![None; w.parts.len()];
    let yes: HashSet<u32> = atoms.iter().filter(|a| a.1).map(|a| a.0).collect();
    for k in 0..w.parts.len() {
        if w.only[k] != MANY || w.work > MOST_WORDS {
            continue;
        }
        let (n, at) = (w.parts[k].n, w.parts[k].at);
        if n.f == F::Eq && yes.contains(&(k as u32)) {
            let (a, b) = (w.sums(at[0], &done), w.sums(at[1], &done));
            let same: Vec<Bit> = a.iter().zip(&b).map(|(a, b)| xor(a, b)).collect();
            w.sums.extend(same.iter().flatten().cloned());
            done[k] = Some(vec![same.iter().all(|s| s.is_some()).then(|| vec![1])])
        } else {
            done[k] = Some(w.bits_of(d, k, &done))
        }
        for a in at[..n.parts().count()].iter().map(|a| *a as usize).filter(|a| last[*a] == k) {
            done[a] = None
        }
    }
    for (k, yes) in atoms {
        match done[k as usize].as_ref().and_then(|b| b[0].as_ref()) {
            Some(s) => w.sums.push(if yes { add(s, &vec![1]) } else { s.clone() }),
            None => w.rest.push((k, yes)),
        }
    }
    Ok(w)
}

pub fn equations(d: &Dag, roots: &[N], bytes: &[Byte]) -> Option<Equations> {
    let w = read(d, roots, bytes).ok()?;
    w.rest.is_empty().then(|| Equations { rows: w.bits.rows(&w.sums), letters: w.letters })
}

impl Equations {
    pub fn join(&mut self, k: usize, o: &Equations) -> bool {
        if self.rows.len() != o.rows.len() {
            return false;
        }
        let both: Vec<Set> =
            self.letters.iter().zip(&o.letters).map(|(a, b)| std::array::from_fn(|i| a.may[i] & b.may[i])).collect();
        let (was, may) = (self.letters[k].may, o.letters[k].may);
        let mut new = vec![];
        for (a, b) in self.rows.iter().zip(&o.rows) {
            let mut f = vec![[0; 4]; both.len()];
            a.of.iter().chain(&b.of).filter(|x| x.0 != k).for_each(|(i, s)| add_set(&mut f[*i], s));
            let mut c = a.c != b.c;
            for (f, both) in f.iter().zip(&both) {
                match std::array::from_fn(|i| f[i] & both[i]) {
                    [0, 0, 0, 0] => {}
                    f if f == *both => c = !c,
                    _ => return false,
                }
            }
            let own = |r: &Row| r.of.iter().find(|x| x.0 == k).map_or([0; 4], |x| x.1);
            let (old, mut there) = (own(a), own(b));
            if c {
                add_set(&mut there, &may)
            }
            let f = std::array::from_fn(|i| old[i] & was[i] | there[i] & may[i] & !was[i]);
            let of = a.of.iter().filter(|x| x.0 != k).copied().chain([(k, f)]).collect();
            new.push(Row { c: a.c, of })
        }
        self.rows = new;
        self.letters[k].may = std::array::from_fn(|i| was[i] | may[i]);
        true
    }

    pub fn solve(&self, most: u64) -> Option<Vec<u8>> {
        let steps = steps(&self.letters, &self.rows, None).ok()?;
        let mut g = Going {
            d: &Dag::default(),
            parts: &[],
            steps: &steps,
            now: vec![0; steps.len()],
            v: vec![],
            work: 0,
            most,
            nice: true,
        };
        g.all().filter(|found| *found)?;
        let mut r = vec![0; steps.len()];
        steps.iter().zip(&g.now).for_each(|(s, b)| r[s.byte] = *b);
        Some(r)
    }
}

pub fn solve(d: &Dag, roots: &[N], bytes: &[Byte], most: u64) -> Answer {
    let w = match read(d, roots, bytes) {
        Ok(w) => w,
        Err(a) => return a,
    };
    let steps = match steps(&w.letters, &w.bits.rows(&w.sums), Some(&w)) {
        Ok(s) => s,
        Err(a) => return a,
    };
    let v = w.parts.iter().map(|p| p.v).collect();
    let mut g = Going { d, parts: &w.parts, steps: &steps, now: vec![0; steps.len()], v, work: 0, most, nice: true };
    let name = |s: &Step| bytes.iter().find(|x| x.i == w.letters[s.byte].i).unwrap().name.clone();
    match g.all() {
        Some(true) => Answer::Is(steps.iter().zip(&g.now).map(|(s, b)| (name(s), *b)).collect()),
        Some(false) => Answer::Never,
        None => Answer::Open("too many values to enumerate".into()),
    }
}

struct Step {
    byte: usize,
    rows: Vec<(bool, Vec<(usize, Set)>)>,
    by: HashMap<u64, Vec<(u8, bool)>>,
    parts: Vec<u32>,
    asks: Vec<(u32, bool)>,
}

fn steps(letters: &[Letter], rows: &[Row], w: Option<&Way>) -> Result<Vec<Step>, Answer> {
    let words = letters.len().div_ceil(64);
    let mut asks: Vec<Vec<u64>> = vec![];
    for r in rows {
        let mut s = vec![0; words];
        r.of.iter().for_each(|(b, _)| s[b / 64] |= 1 << (b % 64));
        asks.push(s)
    }
    if let Some(w) = w {
        let mut of: Vec<Vec<u64>> = vec![vec![0; words]; w.parts.len()];
        for (k, x) in w.parts.iter().enumerate() {
            match w.only[k] {
                NONE => {}
                MANY => {
                    let (l, r) = of.split_at_mut(k);
                    x.at[..x.n.parts().count()]
                        .iter()
                        .for_each(|a| r[0].iter_mut().zip(&l[*a as usize]).for_each(|(x, y)| *x |= y))
                }
                b => of[k][b as usize / 64] |= 1 << (b % 64),
            }
        }
        asks.extend(w.rest.iter().map(|r| of[r.0 as usize].clone()))
    }
    let mut left: Vec<usize> = (0..letters.len()).collect();
    let mut order: Vec<usize> = vec![];
    let mut begun = vec![false; asks.len()];
    while !left.is_empty() {
        let mut score = vec![(0u32, 0u32); letters.len()];
        for (a, begun) in asks.iter().zip(&begun) {
            let open: u32 = a.iter().map(|x| x.count_ones()).sum();
            for b in left.iter().filter(|b| open > 0 && bit(a, **b)) {
                score[*b].0 += (open == 1) as u32;
                score[*b].1 += *begun as u32
            }
        }
        let (i, b) = left.iter().copied().enumerate().max_by_key(|(_, b)| (score[*b], std::cmp::Reverse(*b))).unwrap();
        left.remove(i);
        order.push(b);
        for (a, begun) in asks.iter_mut().zip(&mut begun).filter(|a| bit(a.0, b)) {
            a[b / 64] ^= 1 << (b % 64);
            *begun = true
        }
    }

    let mut bits = Bits::new(letters.iter().map(|l| l.may).collect());
    let sums: Vec<Sum> = rows.iter().map(|r| bits.row(r)).collect();
    let mut rank = vec![0; letters.len()];
    order.iter().enumerate().for_each(|(k, b)| rank[*b] = k);
    let mut list: Vec<usize> = (1..=bits.byte.len()).collect();
    list.sort_by_key(|i| (rank[bits.byte[i - 1]], *i));
    let mut place = vec![0; list.len() + 1];
    list.iter().enumerate().for_each(|(p, i)| place[*i] = p + 1);
    let mut top: Vec<Option<Sum>> = vec![None; place.len()];
    for s in sums {
        let mut x = constant(bit(&s, 0));
        (1..place.len()).filter(|i| bit(&s, *i)).for_each(|i| flip(&mut x, place[i]));
        while let Some(h) = highest(&x) {
            if h == 0 {
                return Err(Answer::Never);
            }
            match &top[h] {
                Some(r) => x = add(&x, r),
                None => {
                    top[h] = Some(x);
                    break;
                }
            }
        }
    }

    let mut steps: Vec<Step> = order
        .iter()
        .map(|b| Step { byte: *b, rows: vec![], by: HashMap::new(), parts: vec![], asks: vec![] })
        .collect();
    let back = |x: &Sum| {
        let mut s = constant(bit(x, 0));
        list.iter().enumerate().filter(|(p, _)| bit(x, p + 1)).for_each(|(_, i)| flip(&mut s, *i));
        s
    };
    let (ends, sums): (Vec<usize>, Vec<Sum>) = top
        .iter()
        .enumerate()
        .filter_map(|(h, x)| Some((rank[bits.byte[list.get(h.checked_sub(1)?)? - 1]], back(x.as_ref()?))))
        .unzip();
    for (k, r) in ends.into_iter().zip(bits.rows(&sums)) {
        steps[k].rows.push((r.c, r.of.into_iter().map(|(b, f)| (rank[b], f)).collect()))
    }
    if steps.iter().any(|s| s.rows.len() > 64) {
        return Err(Answer::Open("too many equations".into()));
    }
    for (k, s) in steps.iter_mut().enumerate() {
        let x = &letters[s.byte];
        let nice = |b: u8| x.wish.is_none_or(|(a, z)| (a..=z).contains(&b));
        let mut may: Vec<u8> = all(&x.may).collect();
        may.sort_by_key(|b| (!nice(*b), *b != x.now));
        for b in may {
            let key = s
                .rows
                .iter()
                .enumerate()
                .fold(0, |key, (i, r)| key | (r.1.iter().any(|(at, f)| *at == k && has(f, b)) as u64) << i);
            s.by.entry(key).or_default().push((b, nice(b)))
        }
    }
    let Some(w) = w else { return Ok(steps) };
    let mut need = vec![false; w.parts.len()];
    w.rest.iter().for_each(|r| need[r.0 as usize] = true);
    for (k, x) in w.parts.iter().enumerate().rev() {
        if need[k] {
            x.at[..x.n.parts().count()].iter().for_each(|a| need[*a as usize] = true)
        }
    }
    let mut level = vec![0; w.parts.len()];
    for (k, x) in w.parts.iter().enumerate().filter(|(k, _)| need[*k] && w.only[*k] != NONE) {
        level[k] = match w.only[k] {
            MANY => x.at[..x.n.parts().count()].iter().map(|a| level[*a as usize]).max().unwrap(),
            b => rank[b as usize],
        };
        steps[level[k]].parts.push(k as u32)
    }
    w.rest.iter().for_each(|(k, yes)| steps[level[*k as usize]].asks.push((*k, *yes)));
    Ok(steps)
}

struct Going<'a> {
    d: &'a Dag,
    parts: &'a [Part],
    steps: &'a [Step],
    now: Vec<u8>,
    v: Vec<u64>,
    work: u64,
    most: u64,
    nice: bool,
}

impl Going<'_> {
    fn all(&mut self) -> Option<bool> {
        if self.go(0)? {
            return Some(true);
        }
        let more = self.steps.iter().any(|s| s.by.values().flatten().any(|v| !v.1));
        self.nice = false;
        if more {
            self.go(0)
        } else {
            Some(false)
        }
    }

    fn go(&mut self, k: usize) -> Option<bool> {
        let Some(s) = self.steps.get(k) else { return Some(true) };
        let key = s.rows.iter().enumerate().fold(0, |key, (i, (c, parts))| {
            let sum = parts.iter().filter(|(at, f)| *at < k && has(f, self.now[*at])).count() & 1 == 1;
            key | ((*c ^ sum) as u64) << i
        });
        self.work += s.rows.len() as u64 + 1;
        for (b, nice) in s.by.get(&key).into_iter().flatten() {
            if self.nice && !nice {
                break;
            }
            self.now[k] = *b;
            self.work += s.parts.len() as u64 + 1;
            if self.work > self.most {
                return None;
            }
            for p in &s.parts {
                self.v[*p as usize] = value(self.d, &self.parts[*p as usize], &self.v, *b)
            }
            if s.asks.iter().all(|(p, yes)| (self.v[*p as usize] == 1) == *yes) && self.go(k + 1)? {
                return Some(true);
            }
        }
        Some(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(n: u32, wish: Option<(u8, u8)>) -> Vec<Byte> {
        (0..n).map(|i| Byte { i, name: i.to_string(), wish }).collect()
    }

    fn check(d: &Dag, roots: &[N], bytes: &[Byte]) -> Option<Vec<u8>> {
        match solve(d, roots, bytes, 1 << 22) {
            Answer::Is(v) => {
                let mut b = vec![0; bytes.len()];
                v.iter().for_each(|(n, x)| b[n.parse::<usize>().unwrap()] = *x);
                let mut e = vec![];
                d.eval(&d.cone(roots), |i| b[i as usize], &mut e);
                assert!(roots.iter().all(|r| e[*r as usize] == 1), "{b:x?}");
                Some(b)
            }
            Answer::Never => None,
            Answer::Open(w) => panic!("{w}"),
        }
    }

    #[test]
    fn letters_of_an_alphabet() {
        let abc = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let list: Vec<u64> = (0..=255u8).map(|b| abc.iter().position(|a| *a == b).unwrap_or(255) as u64).collect();
        let text = b"K7QW2MZX9ARTLHB3VDN8";
        let make = |d: &mut Dag, text: &[u8]| {
            let (mut a, mut b) = (d.con(0x1234_5678_9abc, 64), d.con(77, 64));
            let mut held = vec![];
            for (i, x) in text.iter().enumerate() {
                let n = d.input(i as u32, *x);
                let n = d.table(n, list.clone(), 8);
                let top = d.con(32, 8);
                held.push(d.ult(n, top));
                let n = d.zext(n, 64);
                for (v, k) in [(&mut a, 13), (&mut b, 27)] {
                    let (x, y) = (d.shl_by(*v, k), d.shr_by(*v, 64 - k + 3));
                    let x = d.xor(x, y);
                    let y = d.shr_by(x, 5);
                    let x = d.xor(x, y);
                    *v = d.xor(x, n)
                }
            }
            (a, b, held)
        };
        let mut d = Dag::default();
        let (a, b, _) = make(&mut d, text);
        let (want_a, want_b) = (d.val(a), d.val(b));
        let mut d = Dag::default();
        let (a, b, mut roots) = make(&mut d, &[b'A'; 20]);
        let (x, y) = (d.con(want_a, 64), d.con(want_b, 64));
        roots.extend([d.eq(a, x), d.eq(b, y)]);
        let got = check(&d, &roots, &bytes(20, Some((0x21, 0x7e)))).unwrap();
        assert!(got.iter().all(|b| abc.contains(b)));
        let bit = d.cut(a, 0, 1);
        let other = if want_a & 1 == 1 { d.not(bit) } else { bit };
        roots.push(other);
        assert_eq!(check(&d, &roots, &bytes(20, None)), None)
    }

    #[test]
    fn a_checksum_with_wishes() {
        let mut d = Dag::default();
        let list: Vec<u64> = (0..256u64)
            .map(|i| (0..8).fold(i, |c, _| if c & 1 == 1 { c >> 1 ^ 0xedb8_8320 } else { c >> 1 }))
            .collect();
        let mut sum = d.con(0xffff_ffff, 32);
        for i in 0..8 {
            let b = d.input(i, b'A');
            let b = d.zext(b, 32);
            let i = d.xor(sum, b);
            let i = d.cut(i, 0, 8);
            let (t, rest) = (d.table(i, list.clone(), 32), d.shr_by(sum, 8));
            sum = d.xor(rest, t)
        }
        let want = d.con(0x1234_5678, 32);
        let right = d.eq(sum, want);
        let b = check(&d, &[right], &bytes(8, Some((0x21, 0x7e)))).unwrap();
        assert!(b.iter().all(|b| (0x21..=0x7e).contains(b)), "{b:x?}")
    }

    #[test]
    fn known_bits_rule_out_values() {
        let mut d = Dag::default();
        let digit = d.open_input(0, 8, 0x31, 0x3f, 0x30);
        let square = d.mul(digit, digit);
        let mut is = |k: u64| {
            let k = d.con(k, 8);
            d.eq(square, k)
        };
        // the squares of 0x35 and of 1, 0x7f, 0x81 and 0xff
        let (inside, outside) = (is(0xf9), is(1));
        assert_eq!(check(&d, &[inside], &bytes(1, None)), Some(vec![0x35]));
        assert_eq!(check(&d, &[outside], &bytes(1, None)), None);
        let mut d = Dag::default();
        let x = d.open_input(0, 16, 0, u64::MAX, 0);
        let (square, k) = (d.mul(x, x), d.con(0x101 * 0x101, 16));
        let root = d.eq(square, k);
        assert!(matches!(solve(&d, &[root], &bytes(1, None), 1 << 22), Answer::Open(_)))
    }

    #[test]
    fn few_values_are_gone_through() {
        let mut d = Dag::default();
        let (mut roots, mut v) = (vec![], vec![]);
        for i in 0..3 {
            let b = d.input(i, b'1');
            let (low, high) = (d.con(b'0' as u64, 8), d.con(b'9' as u64, 8));
            let (a, b2) = (d.ult(b, low), d.ult(high, b));
            roots.extend([d.not(a), d.not(b2)]);
            let x = d.sub(b, low);
            v.push(d.zext(x, 32))
        }
        let (s, p) = (d.add(v[0], v[1]), d.mul(v[0], v[1]));
        let (s, p) = (d.add(s, v[2]), d.mul(p, v[2]));
        let (x, y) = (d.con(17, 32), d.con(108, 32));
        roots.extend([d.eq(s, x), d.eq(p, y)]);
        let mut b = check(&d, &roots, &bytes(3, None)).unwrap();
        b.sort();
        assert_eq!(b, b"269");
        let y = d.con(109, 32);
        let e = d.eq(p, y);
        roots.push(e);
        assert_eq!(check(&d, &roots, &bytes(3, None)), None)
    }
}
