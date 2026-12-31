//! Checks the register tables of `build`. Every operation runs twice, with different values in
//! everything its entry does not name, and then compiled and interpreted; the results must agree.

use super::build::{is_everything, uses, FL};
use super::Jit;
use crate::arch::{kinds, mode, Arch};
use crate::code::{key, Block, Step};
use crate::cpu::*;
use crate::interp::handler;
use crate::ir::*;
use crate::mem::{Mem, R, W, X};
use crate::vec::VOp;
use crate::x86sys;
use std::cell::Cell;
use std::collections::HashMap;

const DATA: u64 = 0x10_0000;
const SIZE: usize = 0x2000;
const CODE: u64 = 0x20_0000;
const BLOCKS: u64 = 0x4000_0000;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 20) % n
    }

    fn value(&mut self, bits: u32) -> u64 {
        let v = match self.below(8) {
            0..=3 => DATA + 0x100 + self.below(SIZE as u64 - 0x200) / 16 * 16,
            4 => DATA + self.below(SIZE as u64),
            5 => self.below(70),
            6 => 1 << self.below(64),
            _ => self.next(),
        };
        if bits == 64 {
            v
        } else {
            v as u32 as u64
        }
    }

    fn reg(&mut self, r: u8, bits: u32) -> u64 {
        if (reg::FN..=reg::FV).contains(&r) || r == reg::X0 {
            self.below(2)
        } else {
            self.value(bits)
        }
    }

    fn vector(&mut self) -> V {
        V([self.next(), self.next(), self.below(9), self.next()])
    }
}

type Id = (u8, u16, u8);
fn id(o: &Op) -> Id {
    match o.k {
        K::V | K::Pure | K::Fn | K::Big => (o.k as u8, o.v, o.im as u8),
        K::Help => (o.k as u8, o.v, if o.help() == Help::Str { o.c } else { 0 }),
        _ => (o.k as u8, 0, o.sz | (o.im as u8) << 6 | ((o.fl != 0) as u8) << 7),
    }
}

fn name(o: &Op) -> String {
    match o.k {
        K::V => format!("{:?}", o.vop()),
        K::Pure => format!("{:?}", o.pure()),
        K::Help => format!("{:?}", o.help()),
        K::Fn | K::Big => format!("{:?} {}", o.k, crate::arch::fun(o.v).0),
        k => format!("{k:?}"),
    }
}

fn machine() -> Box<Cpu> {
    let mut m = Mem::new();
    m.wide = true;
    m.map_zero(DATA, SIZE as u64, R | W);
    m.map_zero(CODE, 0x1000, R | X);
    m.map_zero(BLOCKS, 1 << 30, R | X);
    Cpu::new(m)
}

fn bytes(c: &Cpu) -> Vec<u8> {
    let mut b = vec![0; SIZE];
    assert_eq!(c.peek_real(DATA, &mut b), SIZE);
    b
}

fn once(c: &mut Cpu, o: &Op) -> (bool, Option<Fault>, bool) {
    c.fault = None;
    (c.code_hit, c.again, c.watch_hit) = (false, false, None);
    (c.outside.used, c.outside.rounds) = (0, 0);
    let host = crate::fpu::enter(c.regs.mxcsr);
    let stop = unsafe { handler(o)(c, o) };
    crate::fpu::sync(c);
    drop(host);
    (stop, c.fault, c.again)
}

fn is_last(o: &Op) -> bool {
    o.k == K::Big && o.im || o.k == K::Help && matches!(o.help(), Help::Popf | Help::Iret | Help::FarJump)
}

fn rest(r: &Regs) -> Regs {
    let mut n = r.clone();
    (n.r, n.pc) = ([0; reg::COUNT], 0);
    (n.fl_k, n.fl_a, n.fl_b, n.fl_r) = (0, 0, 0, 0);
    n
}

fn table(c: &mut Cpu, rng: &mut Rng, o: &Op) -> Result<(), String> {
    let old = c.regs.clone();
    if is_everything(o) {
        once(c, o);
        let same = old.kind() == c.regs.kind() && (old.fx ^ c.regs.fx) & TF == 0;
        return if is_last(o) || same {
            Ok(())
        } else {
            Err("changes how code is read, and the block does not end".into())
        };
    }
    let u = uses(o);
    let given = u.reads | if o.can_fault() { u.writes } else { 0 };
    let mem = o.can_fault().then(|| bytes(c));
    let (time, dice) = (c.icount, c.profile.rng);
    let one = once(c, o);
    let (first, first_mem) = (c.regs.clone(), mem.as_ref().map(|_| bytes(c)));
    if let Some(m) = &mem {
        c.poke_real(DATA, m);
    }

    let mut other = old.clone();
    for r in (0..reg::COUNT as u8).filter(|r| *r != reg::ZERO && given & 1 << r == 0) {
        other.r[r as usize] = rng.reg(r, old.bits)
    }
    if given & FL == 0 {
        other.set_arith(!old.arith())
    }
    (other.pc, c.icount) = (old.pc ^ 0x5550, time + 12345);
    let named = |i: u8| match o.k {
        K::V if o.vop().info().to_gpr => [o.a, o.b, o.c].contains(&i),
        K::V => [o.a, o.b, o.c, o.d].contains(&i),
        K::Fn => [o.d, o.a, o.b, o.c].into_iter().zip(o.args()).any(|(r, how)| r == i && how >= arg::V),
        K::VLoad | K::VStore => o.d == i,
        _ => true,
    };
    for i in (0..reg::VECS as u8).filter(|i| !named(*i)) {
        other.v[i as usize] = rng.vector();
        other.high.set(i as usize, rng.vector())
    }
    (c.regs, c.profile.rng) = (other.clone(), dice);
    let two = once(c, o);
    let second_mem = mem.as_ref().map(|_| bytes(c));
    let second = std::mem::replace(&mut c.regs, first.clone());
    c.icount = time;
    c.fault = one.1;

    if one != two {
        return Err(format!("ends as {one:?} and as {two:?}, by something that is not named"));
    }
    for r in (0..reg::COUNT as u8).filter(|r| *r != reg::ZERO) {
        let i = r as usize;
        if u.writes & 1 << r == 0 {
            if first.r[i] != old.r[i] || second.r[i] != other.r[i] {
                return Err(format!("writes {}, which is not named", reg_name(r)));
            }
        } else if first.r[i] != second.r[i] {
            return Err(format!("{} depends on something that is not named", reg_name(r)));
        }
    }
    let fl = |r: &Regs| [r.fl_k, r.fl_a, r.fl_b, r.fl_r];
    if u.writes & FL == 0 {
        if fl(&first) != fl(&old) || fl(&second) != fl(&other) {
            return Err("writes flags, which are not named".into());
        }
    } else if first.arith() != second.arith() {
        return Err("the flags depend on something that is not named".into());
    }
    for i in 0..reg::VECS {
        let writes = match o.k {
            K::V | K::Fn => o.d as usize == i && named(o.d) && !(o.k == K::Fn && o.args()[0] < arg::V),
            K::VLoad => o.d as usize == i,
            K::Help => true,
            _ => false,
        };
        let whole = |r: &Regs| r.zmm(i);
        if !writes && (whole(&first) != whole(&old) || whole(&second) != whole(&other)) {
            return Err(format!("writes vector {i}, which is not named"));
        }
        if writes && whole(&first) != whole(&second) {
            return Err(format!("vector {i} depends on something that is not named"));
        }
    }
    let (mut a, mut b) = (rest(&first), rest(&second));
    (a.v, b.v) = ([V::default(); reg::VECS], [V::default(); reg::VECS]);
    (a.high, b.high) = Default::default();
    if a != b {
        return Err("other state depends on something that is not named".into());
    }
    if a.kind() != old.kind() || (a.fx ^ old.fx) & TF != 0 {
        return Err("changes how code is read".into());
    }
    if first_mem != second_mem {
        return Err("memory depends on something that is not named".into());
    }
    if let Some(m) = first_mem {
        c.poke_real(DATA, &m);
    }
    Ok(())
}

fn put(c: &mut Cpu, pc: u64, ops: Vec<Op>, term: Term) {
    let b = Block {
        key: key(pc, c.regs.kind()),
        steps: ops.iter().map(|o| Step { f: handler(o), op: *o }).collect(),
        marks: [Mark { op: 0, len: 1, off: 0, slot: false, mode: c.regs.mode & mode::CODE }].into(),
        term,
        flow: Flow::Jump,
        pc,
        at: pc,
        len: 0,
        extra: 0,
        bytes: [].into(),
        brk: false,
        touch: Default::default(),
        touches: Default::default(),
        epoch: Cell::new(c.epoch),
        zone: Default::default(),
        link: Cell::new([std::ptr::null_mut(); 2]),
        ways: Default::default(),
        heat: Default::default(),
        need: Default::default(),
        left: Default::default(),
        region: Default::default(),
        checked: Default::default(),
        wait: Default::default(),
        lost: Default::default(),
        noted: Default::default(),
        spent: Default::default(),
        homes: Default::default(),
    };
    c.code.add(Box::into_raw(Box::new(b)))
}

fn region(c: &mut Cpu, rng: &mut Rng, ops: &[Op], case: u64) -> Result<(), String> {
    let want = c.regs.clone();
    let at = |n: u64| BLOCKS + case * 0x100 + n * 0x20;
    let movi = |d: u8, v: u64| Op { imm: v as i64, ..Op::new(K::Movi, 8, d, reg::ZERO, reg::ZERO) };
    let every = |d: u8, v: VOp| Op { v: v as u16, fl: 1, c: d, ..Op::new(K::V, 32, d, d, d) };
    let lasts = |r: &u8| !(16..=32).contains(r);
    let (t0, t1) = (reg::T0, reg::T1);
    let mut before = vec![movi(t0, rng.value(64)), movi(t1, rng.value(64))];
    let k = [K::Add, K::Sub, K::Xor, K::Inc, K::Shl, K::Adc, K::SetFl][rng.below(7) as usize];
    let (d, imm) = if k == K::SetFl { (reg::ZERO, ALL as i64) } else { (t0, 0) };
    before.push(Op { fl: fl::ALL, imm, ..Op::new(k, 1 << rng.below(4), d, t0, t1) });
    before.extend((0..reg::COUNT as u8).filter(lasts).map(|r| movi(r, want.r[r as usize])));
    before.extend((0..reg::VECS as u8).map(|d| every(d, VOp::Mov)));
    let mut any = || loop {
        let r = rng.below(reg::COUNT as u64) as u8;
        if lasts(&r) {
            break r;
        }
    };
    let (x, y) = (any(), any());
    c.code.clear();
    put(c, at(0), before, if rng.below(3) == 0 { Term::IfReg(x, at(1), at(4)) } else { Term::Jump(at(1)) });
    put(c, at(1), ops.to_vec(), Term::IfReg(y, at(2), at(3)));
    put(c, at(2), vec![movi(t0, 0)], Term::Jump(at(3)));
    put(c, at(3), (0..reg::VECS as u8).map(|d| every(d, VOp::Addb)).collect(), Term::Out(Out::Halt, at(5)));
    put(c, at(4), vec![movi(t0, 0)], Term::Jump(at(1)));

    let mut start = want.clone();
    for r in (0..reg::COUNT as u8).filter(|r| *r != reg::ZERO) {
        start.r[r as usize] = rng.reg(r, 64)
    }
    start.set_arith(rng.next());
    start.pc = at(0);
    let (mem, time, profile) = (bytes(c), c.icount, c.profile.clone());
    let mut ends = vec![];
    for jit in [None, Some(Jit::new().unwrap())] {
        (c.code.jit, c.code.hot, c.code.sync) = (jit, 0, true);
        (c.regs, c.icount, c.profile) = (start.clone(), time, profile.clone());
        c.flush();
        for b in c.code.blocks.values().flatten() {
            unsafe { (**b).epoch.set(c.epoch) }
        }
        let runs = c.code.lane.runs;
        let e = c.run(time + 1000);
        ends.push((e, c.icount, c.regs.normal(), bytes(c), c.profile.clone()));
        if !ops.iter().any(is_last) && (e == Exit::Halt && c.regs.pc != at(5) || c.code.count != 5) {
            return Err(format!("is not what ran: {e:?} at {:x}", c.regs.pc));
        }
        if jit.is_some() && c.code.lane.runs == runs {
            return Err("was not compiled".into());
        }
        c.regs.mode &= !mode::PAGED;
        c.poke_real(DATA, &mem);
    }
    (c.icount, c.profile) = (time, profile);
    c.code.clear();
    let (a, b) = (&ends[0], &ends[1]);
    if a == b {
        return Ok(());
    }
    let regs = (0..reg::COUNT)
        .filter(|r| a.2.r[*r] != b.2.r[*r])
        .map(|r| format!("{} {:x} {:x}", reg_name(r as u8), a.2.r[r], b.2.r[r]));
    let (regs, flags) = (regs.collect::<Vec<_>>(), (a.2.fl_r, b.2.fl_r));
    let vecs: Vec<_> = (0..reg::VECS).filter(|r| a.2.v[*r] != b.2.v[*r]).map(|r| (r, a.2.v[r].0, b.2.v[r].0)).collect();
    let state = (rest(&a.2) != rest(&b.2), a.3 != b.3, a.4 != b.4);
    Err(format!("interpreted {:?} {}, compiled {:?} {}, registers {regs:?}, flags {flags:x?}, vectors {vecs:x?}, other state, memory, profile {state:?}", a.0, a.1 - time, b.0, b.1 - time))
}

fn guess(rng: &mut Rng, x86: bool, found: &[[u8; 16]]) -> [u8; 16] {
    let mut b = [0u8; 16];
    if !found.is_empty() && rng.below(2) == 0 {
        b = found[rng.below(found.len() as u64) as usize];
        for _ in 0..1 + rng.below(4) {
            let i = rng.below(if x86 { 48 } else { 32 }) as usize;
            b[i / 8] ^= 1 << (i % 8)
        }
        return b;
    }
    b[..8].copy_from_slice(&rng.next().to_le_bytes());
    b[8..].copy_from_slice(&rng.next().to_le_bytes());
    if x86 {
        let mut v: Vec<u8> = vec![];
        if rng.below(3) == 0 {
            v.push([0x66, 0xf2, 0xf3, 0x67, 0x48, 0x2e, 0x64, 0x41][rng.below(8) as usize])
        }
        match rng.below(8) {
            0 | 1 => v.push(0x0f),
            2 => v.extend([0x0f, 0x38]),
            3 => v.extend([0x0f, 0x3a]),
            4 => v.extend([0xc4, 0xe1 + rng.below(3) as u8, rng.next() as u8]),
            5 | 6 => v.extend([0x62, rng.next() as u8 & 0xf7, rng.next() as u8 | 4, rng.next() as u8]),
            _ => {}
        }
        b.copy_within(..16 - v.len(), v.len());
        b[..v.len()].copy_from_slice(&v)
    }
    b
}

fn direct(rng: &mut Rng) -> Vec<Op> {
    let mut ops: Vec<Op> = [reg::T0, reg::T1]
        .map(|t| Op { imm: rng.value(64) as i64, ..Op::new(K::Movi, 8, t, reg::ZERO, reg::ZERO) })
        .into();
    let gpr = |rng: &mut Rng| [0, 1, 2, 3, 5, 6, 7, 8, 15, 16, 17][rng.below(11) as usize];
    let n = crate::vec::all().count() as u64;
    let v = rng.below(n + 40);
    if v >= n {
        let mut o = Op {
            v: rng.below(Pure::LAST as u64) as u16,
            c: gpr(rng),
            ..Op::new(K::Pure, 4 << rng.below(2), gpr(rng), gpr(rng), gpr(rng))
        };
        if !matches!(o.pure(), Pure::Crc32 | Pure::Pdep | Pure::Pext) {
            o.fl = rng.below(256) as u8
        }
        ops.push(o);
        return ops;
    }
    let i = crate::vec::all().nth(v as usize).unwrap().info();
    let any = |rng: &mut Rng| if i.mm_a || i.mm_d { rng.below(8) } else { rng.below(reg::VECS as u64) } as u8;
    let (d, a, b, c) =
        (if i.to_gpr { gpr(rng) } else { any(rng) }, any(rng), if i.gpr_b { gpr(rng) } else { any(rng) }, any(rng));
    ops.push(Op {
        v: v as u16,
        c,
        imm: rng.below(256) as i64,
        fl: rng.below(2) as u8,
        ..Op::new(K::V, 16 << rng.below(2), d, a, b)
    });
    ops
}

#[derive(Default)]
struct Count {
    table: u32,
    region: u32,
}

#[derive(Default)]
struct Found {
    seen: HashMap<Id, Count>,
    table: HashMap<(Id, u8), u32>,
    bad: HashMap<Id, String>,
    cases: u64,
    big: HashMap<(u8, &'static str), u8>,
}

fn processor(k: &kinds::Kind, tries: u64, all: &mut Found) {
    let mut c = machine();
    let seed = std::env::var("PRETEND_SEED").map_or(0, |s| s.parse().unwrap());
    let mut rng = Rng(k.name.bytes().fold(0x9e37_79b9 + seed, |h, b| h.wrapping_mul(31).wrapping_add(b as u64)));
    let mut good: Vec<[u8; 16]> = vec![];
    k.begin(&mut c);
    let (begin, feat) = (c.regs.clone(), c.profile.feat);
    let x86 = k.arch == Arch::X86;
    let fill: Vec<u8> = (0..SIZE).map(|_| rng.next() as u8).collect();
    for n in 0..tries {
        c.regs = begin.clone();
        if rng.below(4) == 0 {
            c.regs.mode &= !mode::KERNEL
        } else if x86 && rng.below(2) == 0 {
            c.regs.mode |= x86sys::SEGS | if k.bits == 16 { x86sys::SP16 | x86sys::CODE16 } else { 0 }
        }
        c.profile.feat = feat ^ if !x86 && rng.below(4) == 0 { rng.below(64) } else { 0 };
        if !x86 && rng.below(3) == 0 {
            c.regs.mode ^= (rng.below(256) as u16) * mode::OWN
        }
        for r in (0..reg::COUNT as u8).filter(|r| *r != reg::ZERO) {
            c.regs.r[r as usize] = rng.reg(r, k.bits)
        }
        for i in 0..reg::VECS {
            c.regs.v[i] = rng.vector();
            if c.profile.avx512 {
                c.regs.high.set(i, rng.vector())
            }
        }
        c.regs.set_arith(rng.next());
        if x86 && rng.below(4) == 0 {
            c.regs.fx ^= DF
        }
        let pc = CODE + 0x100 + (matches!(k.arch, Arch::Arm | Arch::Mips) && rng.below(2) == 0) as u64;
        c.regs.pc = pc;
        let b = guess(&mut rng, x86, &good);
        c.poke_real(CODE + 0x100, &b);
        let made = k.bits == 64 && x86 && rng.below(8) == 0;
        let ops = if made {
            direct(&mut rng)
        } else {
            let Ok(code) = crate::lift::lift(&mut c, pc, 1) else { continue };
            code.ops
        };
        if n % 64 == 0 {
            c.poke_real(DATA, &fill);
        }
        let whole = c.regs.clone();
        let mut new = false;
        for o in &ops {
            for (f, v) in [("d", o.d), ("a", o.a), ("b", o.b), ("c", o.c)] {
                if v >= 64 {
                    all.big.insert((o.k as u8, f), v);
                }
            }
            let (e, some) = (all.seen.entry(id(o)).or_default(), rng.below(16) == 0);
            new |= e.table == 0;
            let number = if matches!(o.k, K::Fn | K::Help) { o.imm as u8 & 31 } else { 0 };
            let of = all.table.entry((id(o), number)).or_default();
            if *of < 40 || some {
                *of += 1;
                e.table += 1;
                if let Err(e) = table(&mut c, &mut rng, o) {
                    all.bad
                        .entry(id(o))
                        .or_insert_with(|| format!("{}: {} {e}\n    {o:?}\n    of {b:02x?}", k.name, name(o)));
                }
            } else {
                once(&mut c, o);
            }
            if c.fault.is_some() || c.again {
                break;
            }
        }
        if new {
            good.push(b)
        }
        if !made && ops.iter().any(|o| all.seen.get(&id(o)).is_none_or(|e| e.region < 2)) {
            ops.iter().for_each(|o| all.seen.entry(id(o)).or_default().region += 1);
            c.regs = whole;
            all.cases += 1;
            if let Err(e) = region(&mut c, &mut rng, &ops, all.cases) {
                let what = format!(
                    "{}: {b:02x?} {e}\n    {:?}\n    {:?}",
                    k.name,
                    ops.iter().map(name).collect::<Vec<_>>(),
                    ops.last()
                );
                ops.iter().for_each(|o| _ = all.bad.entry(id(o)).or_insert_with(|| what.clone()));
            }
        }
        c.regs = begin.clone();
        if n % 16 == 0 {
            c.flush()
        }
    }
}

#[test]
fn the_tables_name_every_register() {
    let tries = std::env::var("PRETEND_TRIES").map_or(10_000, |t| t.parse().unwrap());
    let only = std::env::var("PRETEND_ONLY").unwrap_or_default();
    let mut all = Found::default();
    for k in kinds::all().chain([crate::model::AVX512]).filter(|k| k.contains(&only)) {
        let t = std::time::Instant::now();
        let had = (all.seen.len(), all.cases);
        let k = kinds::find(k).unwrap();
        processor(&k, if k.arch == Arch::X86 { tries } else { 10 * tries }, &mut all);
        let k = k.name;
        println!(
            "{k}: {} new operations, {} regions, {:.1} s",
            all.seen.len() - had.0,
            all.cases - had.1,
            t.elapsed().as_secs_f64()
        )
    }
    let mut lines: Vec<&String> = all.bad.values().collect();
    lines.sort();
    lines.dedup();
    lines.iter().take(60).for_each(|l| println!("{l}"));
    println!("fields that are no register: {:?}", all.big);
    let there = |k: &[K], v: u16| all.seen.keys().any(|i| k.iter().any(|k| *k as u8 == i.0) && i.1 == v);
    for a in crate::arch::ARCHS {
        let funs = a.family().map_or(&[][..], |f| f.funs).iter().enumerate();
        let lack: Vec<_> = funs
            .filter(|(i, _)| !there(&[K::Fn, K::Big], crate::arch::fun_number(a, *i as u16)))
            .map(|(_, f)| f.0)
            .collect();
        println!("{a:?} not seen: {}", lack.join(" "))
    }
    let kinds: Vec<_> = (0..=K::Big as u8)
        .filter(|k| !all.seen.keys().any(|i| i.0 == *k))
        .map(|k| unsafe { std::mem::transmute::<u8, K>(k) })
        .collect();
    let helps: Vec<_> = (0..Help::LAST as u16)
        .filter(|v| !there(&[K::Help], *v))
        .map(|v| unsafe { std::mem::transmute::<u16, Help>(v) })
        .collect();
    let pures: Vec<_> = (0..Pure::LAST as u16)
        .filter(|v| !there(&[K::Pure], *v))
        .map(|v| unsafe { std::mem::transmute::<u16, Pure>(v) })
        .collect();
    let vops: Vec<_> = crate::vec::all().filter(|v| !there(&[K::V], *v as u16)).collect();
    let wide = [crate::arch::WIDE, crate::arch::WIDE_MEM].iter().all(|v| there(&[K::Fn, K::Big], *v));
    assert!(wide || !only.is_empty(), "no operation of AVX-512 was seen");
    println!("not seen: {vops:?} {kinds:?} {helps:?} {pures:?}");
    assert!(lines.is_empty(), "{} operations are not as the tables say", lines.len());
}
