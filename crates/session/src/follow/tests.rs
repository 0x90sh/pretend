//! Checks the formulas against the engine: random instructions are followed once and then run again
//! with other input, whose results the formulas have to predict.

use super::*;
use iced_x86::{Decoder, DecoderOptions, Mnemonic};
use pretend_core::arch::kinds;
use pretend_core::cpu::Exit;
use pretend_core::mem::{Back, Mem, R, W, X};
use std::panic::{catch_unwind, AssertUnwindSafe};

const CODE: u64 = 0x4_0000;
const DATA: u64 = 0x1_0000;
const MID: u64 = DATA + 0x800;

struct Dice(u64);
impl Dice {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn of(&mut self, n: u64) -> u64 {
        (self.next() >> 20) % n
    }

    fn value(&mut self) -> u64 {
        let v = self.next();
        match self.of(7) {
            0 | 1 => v,
            2 => v & 0xff,
            3 => v as i8 as u64,
            4 => 1 << (v & 63),
            5 => v & 7,
            _ => [0, 1, u64::MAX, 0x7fff_ffff, 0x8000_0000, 1 << 63, 0xffff_ffff, 0x80][(v >> 9) as usize % 8],
        }
    }

    fn one<T: Copy>(&mut self, l: &[T]) -> T {
        l[self.of(l.len() as u64) as usize]
    }
}

fn x86(d: &mut Dice, wide: bool, evex: bool) -> Vec<u8> {
    let mut b = vec![];
    if evex && d.of(2) == 0 {
        let (map, pp) = (d.one(&[1, 1, 2, 2, 3, 5, 6]), d.next() as u8 & 0x7c | 4 | d.one(&[1, 1, 1, 0, 2, 3]));
        let (mask, length) = (d.one(&[0, 0, 0, 1, 2, 0x81]), d.one(&[0x40, 0x40, 0x40, 0x20, 0, 0x50]));
        let (r, low) = (d.next() as u8, d.of(8) as u8);
        b.extend([0x62, r & 0x90 | 0x60 | map, pp | (r & 1) << 7, mask | length | 8, d.next() as u8]);
        match d.of(3) {
            0 => b.extend([0x40 | r & 0x38 | d.one(&[3, 5, 6, 7]), low]),
            _ => b.push(0xc0 | r & 0x38 | low),
        }
        b.extend(d.next().to_le_bytes());
        return b;
    }
    let op = d.next() as u8;
    let kind = d.of(12);
    if d.of(10) == 0 {
        return vec![0x70 | op & 15, d.of(24) as u8];
    }
    if kind >= 10 {
        let (map, pp) = (1 + d.of(3) as u8, d.one(&[1, 1, 1, 0, 2, 3]));
        b.extend([0xc4, 0xe0 | map, d.next() as u8 & 0xbc | 0x40 | pp, op])
    } else {
        for p in [0x66, 0xf2, 0xf3] {
            if d.of(6) == 0 {
                b.push(p)
            }
        }
        if wide && d.of(2) == 0 {
            b.push(0x40 | d.next() as u8 & 0b1100)
        }
        match kind {
            0..=4 => b.push(op),
            5..=7 => b.extend([0x0f, op]),
            8 => b.extend([0x0f, 0x38, op]),
            _ => b.extend([0x0f, 0x3a, d.one(&[op & 0x1f, 0x40 | op & 0x1f, 0x60 | op & 3])]),
        }
    }
    let r = d.next() as u8 & 0x38;
    let p = d.one(&[3, 5, 6, 7]);
    match d.of(5) {
        0 | 1 => b.push(0xc0 | r | d.next() as u8 & 7),
        2 => b.extend([0x40 | r | p, d.next() as u8]),
        3 => b.extend([0x44 | r, d.next() as u8 & 0xf8 | p, d.next() as u8]),
        _ => b.push(0xc0 | r | d.of(4) as u8),
    }
    let imm = d.value() & if d.of(3) == 0 { 0xffff_ffff } else { 0x3f };
    b.extend(imm.to_le_bytes());
    b
}

struct Shot {
    at: u64,
    regs: Regs,
    data: Vec<u8>,
    r: [N; reg::COUNT],
    v: [[N; 32]; reg::HALVES],
    flags: Option<[N; 6]>,
    mem: Vec<N>,
    conds: usize,
    taken: bool,
}

fn data(c: &Cpu) -> Vec<u8> {
    let mut b = vec![0; 0x1000];
    c.peek(DATA, &mut b);
    b
}

struct Team {
    c: Box<Cpu>,
    dice: Dice,
    name: &'static str,
    good: Vec<u32>,
    way: Vec<u64>,
    saves: bool,
    steps: u64,
    states: u64,
    formulas: u64,
    broken: u64,
    lost: BTreeMap<String, u64>,
}

impl Team {
    fn new(name: &'static str, wide: bool, seed: u64) -> Team {
        let mut m = Mem::new();
        m.map(DATA, 0x1000, R | W, Back::Zero, 0, 0, DATA);
        m.map(CODE, 0x1000, R | X, Back::Zero, 0, 0, CODE);
        let mut c = Cpu::new(m);
        c.profile.avx512 = wide;
        kinds::find(name).unwrap().start_below(&mut c.regs);
        c.keep_all(true);
        Team {
            c,
            dice: Dice(seed),
            name,
            good: vec![],
            way: vec![],
            saves: false,
            steps: 0,
            states: 0,
            formulas: 0,
            broken: 0,
            lost: BTreeMap::new(),
        }
    }

    fn x86(&self) -> bool {
        self.c.regs.arch == Arch::X86
    }

    fn back(&mut self, regs: &Regs, data: &[u8], count: u64) {
        self.c.regs = regs.clone();
        self.c.poke(DATA, data);
        self.c.icount = count;
        (self.c.midway, self.c.again) = (false, false)
    }

    fn start(&mut self) -> (Regs, Vec<u8>, Vec<From>) {
        let (x, wide) = (self.x86(), self.c.profile.avx512);
        let d = &mut self.dice;
        let k = kinds::find(self.name).unwrap();
        let mut regs = Regs { bits: k.bits, ..Default::default() };
        if !x || d.of(8) == 0 {
            k.start_below(&mut regs)
        }
        let m = if regs.bits == 32 { 0xffff_ffff } else { u64::MAX };
        let all: Vec<u8> =
            if !x { (0..reg::ZERO).chain(reg::G16..reg::FN).collect() } else { (0..regs.bits as u8 / 4).collect() };
        let mut from = vec![];
        for r in all {
            let pointer = if x { (3..8).contains(&r) } else { d.of(2) == 0 };
            let (m, size) =
                if regs.arch == Arch::S390x && r >= reg::G16 { (0xffff_ffff, 4) } else { (m, regs.bits as u64 / 8) };
            regs.r[r as usize] = if pointer { MID + d.of(8) * 8 } else { d.value() & m };
            if d.of(if pointer { 10 } else { 2 }) == 0 {
                let n = if pointer { 0 } else { d.of(size) as u8 };
                let lo = if d.of(3) != 0 { 0 } else { d.of(n as u64 + 1) as u8 };
                from.push(From::Reg(r, lo, n + 1 - lo));
                if n < 2 && !pointer && d.of(2) == 0 {
                    regs.r[r as usize] &= 0xff
                }
            }
        }
        if !x {
            (reg::FN..reg::X0).for_each(|r| regs.r[r as usize] = d.of(2))
        }
        regs.set_arith(d.next());
        for i in (0..16u8).chain(reg::V16..reg::VECS as u8) {
            let sort = d.of(3);
            let v: [u64; 4] = std::array::from_fn(|_| match sort {
                0 => d.value(),
                1 => d.next(),
                _ => d.next() & 0x0303_0303_0303_0303,
            });
            let half = regs.arch == Arch::Sparc;
            regs.v[i as usize].0 = if x { v } else { [v[0], if half { 0 } else { v[1] }, 0, 0] };
            if d.of(3) == 0 {
                from.push(From::Vec(i, 0, 1 + d.of(if half { 8 } else { 16 }) as u8))
            }
        }
        if wide {
            for k in reg::K0..reg::K0 + 8 {
                regs.r[k as usize] = d.value();
                if d.of(4) == 0 {
                    from.push(From::Reg(k, 0, 1 + d.of(8) as u8))
                }
            }
            for i in (0..16).chain(reg::V16..reg::VECS as u8).map(|i| i + reg::VECS as u8) {
                regs.set_half(i as usize, pretend_core::cpu::V(std::array::from_fn(|_| d.next())));
                if d.of(4) == 0 {
                    from.push(From::Vec(i, 0, 1 + d.of(32) as u8))
                }
            }
        }
        let mut b: Vec<u8> = (0..0x1000).map(|_| d.next() as u8).collect();
        let k = d.of(4) as usize * 8;
        let l = b[0x800..0x840].to_vec();
        b[0x800 + k..0x840 + k].copy_from_slice(&l);
        from.push(From::Mem(MID + d.of(32), 1 + d.of(40)));
        (regs, b, from)
    }

    fn word(&mut self) -> Vec<u8> {
        if self.x86() {
            return x86(&mut self.dice, self.c.regs.bits == 64, self.c.profile.avx512);
        }
        let d = &mut self.dice;
        let near = !self.good.is_empty() && d.of(4) != 0;
        let w = if near { (0..1 + d.of(4)).fold(d.one(&self.good), |w, _| w ^ 1 << d.of(32)) } else { d.next() as u32 };
        [w.to_le_bytes(), (d.next() as u32).to_le_bytes()].concat()
    }

    fn length(&mut self, code: &[u8]) -> Option<usize> {
        let r = &self.c.regs;
        if !self.x86() {
            let t = pretend_core::lift::tell(r, 0, r.pc, code)?;
            return (!t.ops.iter().any(|o| matches!(o.k, K::Fn | K::Big) && uses::new(o) == Some(uses::New::Random)))
                .then_some(t.len as usize);
        }
        let i = Decoder::with_ip(r.bits, code, r.pc, DecoderOptions::NONE).decode();
        self.saves |= matches!(
            i.mnemonic(),
            Mnemonic::Xsave
                | Mnemonic::Xsavec
                | Mnemonic::Xsaveopt
                | Mnemonic::Xsave64
                | Mnemonic::Xsavec64
                | Mnemonic::Xsaveopt64
        );
        (!i.is_invalid()
            && !matches!(i.mnemonic(), Mnemonic::Rdtsc | Mnemonic::Rdtscp | Mnemonic::Rdrand | Mnemonic::Rdseed))
        .then_some(i.len())
    }

    fn grow(&mut self, regs: &Regs, data: &[u8], n: usize) {
        self.back(regs, data, 0);
        self.c.poke(CODE, &[0; 0x1000]);
        self.way.clear();
        self.saves = false;
        let mut used = [false; 0x1000];
        for _ in 0..400 {
            if self.way.len() == n {
                break;
            }
            let code = self.word();
            let pc = self.c.regs.pc;
            let at = self.c.regs.arch.code_at(pc);
            let Some(len) = self.length(&code) else { continue };
            let o = (at - CODE) as usize;
            if used[o..o + len].iter().any(|u| *u) {
                break;
            }
            let (old, was, count) = (self.c.regs.clone(), self::data(&self.c), self.c.icount);
            self.c.poke(at, &code[..len]);
            let e = self.c.run(count + 1);
            let next = self.c.regs.arch.code_at(self.c.regs.pc);
            if e != Exit::Limit || self.c.icount != count + 1 || !(CODE..CODE + 0xf00).contains(&next) {
                self.back(&old, &was, count);
                self.c.poke(at, &[0; 16][..len]);
                continue;
            }
            used[o..o + len].fill(true);
            if len == 4 && self.good.len() < 4000 {
                self.good.push(u32::from_le_bytes(code[..4].try_into().unwrap()))
            }
            self.way.push(pc)
        }
        let (end, n) = (self.c.regs.clone(), self.way.len() as u64);
        self.back(regs, data, 0);
        let same = (1..=n).all(|i| self.c.run(i) == Exit::Limit) && self.c.regs == end;
        self.c.keep_all(false);
        self.back(regs, data, 0);
        if !same || self.c.run(n) != Exit::Limit || self.c.regs.pc != end.pc {
            self.way.clear()
        }
        self.c.keep_all(true)
    }

    fn text(&self, pc: u64) -> String {
        let mut b = [0; 16];
        self.c.peek(self.c.regs.arch.code_at(pc), &mut b);
        if self.x86() {
            let i = Decoder::with_ip(self.c.regs.bits, &b, pc, DecoderOptions::NONE).decode();
            return format!("{i}  {:02x?}", &b[..i.len()]);
        }
        let t = pretend_core::lift::tell(&self.c.regs, 0, pc, &b);
        let ops: Vec<String> = t
            .iter()
            .flat_map(|t| &t.ops)
            .map(|o| {
                if matches!(o.k, K::Fn | K::Big) {
                    pretend_core::arch::fun(o.v).0.to_string()
                } else {
                    format!("{:?}", o.k)
                }
            })
            .collect();
        format!("{}  {:x}", ops.join(" "), u32::from_le_bytes(b[..4].try_into().unwrap()))
    }

    fn list(&self, way: &[u64]) -> String {
        way.iter().map(|p| format!("{p:x} {}\n", self.text(*p))).collect()
    }

    fn round(&mut self) {
        let (mut regs, mem, from) = self.start();
        regs.pc = CODE | (regs.arch == Arch::Arm && self.dice.of(2) == 0) as u64;
        let n = 1 + self.dice.of(24) as usize;
        self.grow(&regs, &mem, n);
        let n = self.way.len() as u64;
        if n == 0 {
            return;
        }
        self.back(&regs, &mem, 0);
        let mut f = Follower::bare(from.clone());
        for x in &from {
            f.place(&mut self.c, x)
        }
        let whole = self.dice.of(3) == 0;
        self.c.keep_all(!whole);
        let mut shots: Vec<Shot> = vec![];
        while self.c.icount < n {
            let at = if whole { n } else { self.c.icount + 1 };
            f.start(&mut self.c);
            self.c.flush();
            let Ok(e) = catch_unwind(AssertUnwindSafe(|| self.c.run_observed(at, &mut f))) else {
                panic!("{} at {:x}, start {:x?}\n{}", self.name, f.pc, regs.r, self.list(&self.way))
            };
            f.stop(&mut self.c);
            assert_eq!(
                e,
                Exit::Limit,
                "{} to {at}, {} done, at {:x}, start {:x?}\n{}",
                self.name,
                self.c.icount,
                self.c.regs.pc,
                regs.r,
                self.list(&self.way)
            );
            let r = &self.c.regs;
            f.old.flags = [r.fl_k, r.fl_a, r.fl_b, r.fl_r];
            let flags = (f.now.flags != Flags::Plain).then(|| f.all_flags());
            for (i, n) in flags.iter().flatten().enumerate() {
                assert_eq!(
                    f.dag.val(*n),
                    r.arith() >> PLACES[i] & 1,
                    "{} flag {i} at {:x} {n:?}, {}\n{}",
                    self.name,
                    f.pc,
                    show(&f.dag, *n, 5),
                    self.list(&self.way)
                )
            }
            let mem = (0..0x1000).step_by(32).flat_map(|i| f.shades.read(DATA + i, 32).unwrap_or_default()).collect();
            shots.push(Shot {
                at,
                regs: r.clone(),
                data: data(&self.c),
                r: f.now.r,
                v: f.now.v,
                flags,
                mem,
                conds: f.conds.len(),
                taken: !f.taken.is_empty(),
            })
        }
        self.steps += n;
        for (pc, n) in &f.taken {
            let s = self.text(*pc);
            *self
                .lost
                .entry(
                    if self.x86() { s.split(' ').next().unwrap() } else { s.split("  ").next().unwrap() }.to_string(),
                )
                .or_default() += n
        }
        let mut roots: Vec<N> = f.conds.iter().map(|c| c.n).collect();
        for s in &shots {
            roots.extend(
                s.r.iter()
                    .chain(s.v.iter().flatten())
                    .chain(s.flags.iter().flatten())
                    .chain(&s.mem)
                    .filter(|n| **n != 0),
            )
        }
        roots.sort_unstable();
        roots.dedup();
        let cone = f.dag.cone(&roots);
        let first: Vec<u8> = f.inputs.iter().map(|s| *place(&s.0, &mut regs.clone(), &mut mem.clone())).collect();
        for _ in 0..4 {
            let mut input = first.clone();
            for _ in 0..1 + self.dice.of(4) {
                let i = self.dice.of(input.len() as u64) as usize;
                input[i] = match self.dice.of(3) {
                    0 => input[i] ^ 1 << self.dice.of(8),
                    1 => self.dice.of(16) as u8,
                    _ => self.dice.next() as u8,
                }
            }
            let (mut regs, mut mem, mut v) = (regs.clone(), mem.clone(), vec![]);
            for (s, b) in f.inputs.iter().zip(&input) {
                *place(&s.0, &mut regs, &mut mem) = *b
            }
            f.dag.eval(&cone, |i| input[i as usize], &mut v);
            self.back(&regs, &mem, 0);
            self.compare(&f, &v, &shots)
        }
        self.c.keep_all(true)
    }

    fn compare(&mut self, f: &Follower, v: &[u64], shots: &[Shot]) {
        let whole = shots[0].at > 1;
        let broken = f.conds.iter().position(|c| v[c.n as usize] == 0);
        let start = self.c.regs.clone();
        for s in shots {
            if s.taken {
                return;
            }
            let what = |t: &Team| {
                let n = if whole { t.way.len() } else { s.at as usize };
                format!("{} to {n}\n{}start {:x?}", t.name, t.list(&t.way[..n]), start.r)
            };
            if let Some(b) = broken.filter(|b| *b < s.conds) {
                let c = &f.conds[b];
                let what = |t: &Team| format!("{}\n{c:?} {}", what(t), show(&f.dag, c.n, 5));
                if whole {
                    return;
                }
                let e = self.c.run(s.at);
                self.broken += 1;
                match c.kind {
                    Kind::Way if c.other != 0 => {
                        assert_eq!((e, self.c.regs.pc), (Exit::Limit, c.other), "{}", what(self))
                    }
                    Kind::Sound => assert!(matches!(e, Exit::Fault(_)), "{e:?} {}", what(self)),
                    _ => {}
                }
                return;
            }
            assert_eq!((self.c.run(s.at), self.c.regs.pc), (Exit::Limit, s.regs.pc), "{}", what(self));
            self.states += 1;
            self.formulas += s.r.iter().filter(|n| **n != 0).count() as u64;
            let is = |n: N, old: u64| if n == 0 { old } else { v[n as usize] };
            let c = &self.c;
            let own = |r: &usize| !(whole && (reg::T0..=reg::TA).contains(&(*r as u8)));
            for r in (0..reg::COUNT).filter(own) {
                let (now, old) = (c.regs.r[r], s.regs.r[r]);
                assert_eq!(
                    now,
                    is(s.r[r], old),
                    "register {r}: {now:x}, was {old:x}, {}\n{}",
                    show(&f.dag, s.r[r], 5),
                    what(self)
                )
            }
            for r in (0..reg::HALVES).filter(|r| !(reg::V0..reg::V16).contains(&((*r % reg::VECS) as u8))) {
                let (now, old) = (c.regs.half(r), s.regs.half(r));
                let (now, old) = (now.bytes(), old.bytes());
                for i in 0..32 {
                    assert_eq!(
                        now[i] as u64,
                        is(s.v[r][i], old[i] as u64),
                        "vector {r} byte {i}, was {}, {}\n{}",
                        old[i],
                        show(&f.dag, s.v[r][i], 5),
                        what(self)
                    )
                }
            }
            for i in 0..6 * self.x86() as usize {
                let (now, old) = (c.regs.arith() >> PLACES[i] & 1, s.regs.arith() >> PLACES[i] & 1);
                let n = s.flags.map_or(0, |f| f[i]);
                assert_eq!(now, is(n, old), "flag {i}, was {old}, {}\n{}", show(&f.dag, n, 5), what(self))
            }
            for (i, b) in data(c).iter().enumerate().filter(|_| !self.saves) {
                assert_eq!(
                    *b as u64,
                    is(s.mem[i], s.data[i] as u64),
                    "memory {i:x}, was {}, {}\n{}",
                    s.data[i],
                    show(&f.dag, s.mem[i], 5),
                    what(self)
                )
            }
        }
    }
}

fn place<'a>(s: &Source, regs: &'a mut Regs, mem: &'a mut [u8]) -> &'a mut u8 {
    match *s {
        Source::Mem(at) => &mut mem[(at - DATA) as usize],
        Source::Reg(r, i) if r >= VECTORS => {
            let n = (r - VECTORS) as usize;
            let v = if n < reg::VECS { &mut regs.v[n] } else { &mut regs.high.all_mut()[n - reg::VECS] };
            &mut v.bytes_mut()[i as usize]
        }
        Source::Reg(r, i) => unsafe { &mut *(&mut regs.r[r as usize] as *mut u64 as *mut u8).add(i as usize) },
        _ => unreachable!(),
    }
}

fn show(d: &Dag, n: N, deep: u32) -> String {
    let x = d.at(n);
    match x.f {
        _ if n == 0 => "none".into(),
        F::Con => format!("{:x}:{}", d.val(n), x.w),
        F::In => format!("in{}", x.a),
        _ if deep == 0 => "..".into(),
        _ => format!(
            "{:?}:{}({}; {} {})",
            x.f,
            x.w,
            x.parts().map(|p| show(d, p, deep - 1)).collect::<Vec<_>>().join(", "),
            x.b,
            x.c
        ),
    }
}

/// `PRETEND_SEED` and `PRETEND_ROUNDS` change what is tried.
fn run(name: &'static str, wide: bool, rounds: u64) {
    let ask = |n: &str, or| std::env::var(n).ok().and_then(|s| s.parse().ok()).unwrap_or(or);
    let rounds = ask("PRETEND_ROUNDS", rounds);
    let mut t = Team::new(name, wide, ask("PRETEND_SEED", 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    (0..rounds).for_each(|_| t.round());
    println!(
        "{name}: {} instructions, {} states compared with {} formulas, {} other ways",
        t.steps, t.states, t.formulas, t.broken
    );
    let mut l: Vec<_> = t.lost.into_iter().collect();
    l.sort_by_key(|x| std::cmp::Reverse(x.1));
    println!(
        "  taken as they were: {}",
        l.iter().take(80).map(|(s, n)| format!("{s} {n}")).collect::<Vec<_>>().join(", ")
    );
    assert!(t.states > rounds)
}

#[test]
fn a_mask_of_a_comparison_keeps_the_upper_half() {
    let mut t = Team::new("x64", false, 1);
    // pcmpistrm xmm1, xmm2, 0
    t.c.poke(CODE, &[0x66, 0x0f, 0x3a, 0x62, 0xca, 0]);
    t.c.regs.pc = CODE;
    let from = [From::Vec(0, 4, 4), From::Vec(0, 20, 4)];
    let mut f = Follower::bare(from.to_vec());
    from.iter().for_each(|x| f.place(&mut t.c, x));
    let old = f.now.v[0];
    f.start(&mut t.c);
    assert_eq!(t.c.run_observed(1, &mut f), Exit::Limit);
    f.stop(&mut t.c);
    assert!(old[4] != 0 && old[20] != 0 && f.now.v[0][..16] == [0; 16]);
    assert_eq!(f.now.v[0][16..], old[16..])
}

#[test]
fn formulas_of_x64_are_right() {
    run("x64", false, 3000)
}

#[test]
fn formulas_of_wide_registers_are_right() {
    run("x64", true, 3000)
}

#[test]
fn formulas_of_x86_are_right() {
    run("x86", false, 3000)
}

#[test]
fn formulas_of_others_are_right() {
    for name in kinds::all().filter(|n| !["x64", "x86", "x16"].contains(n)) {
        run(name, false, 300)
    }
}
