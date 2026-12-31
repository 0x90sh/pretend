//! The values that the registers of a function hold according to its own code. Most processors build
//! an address in two or three steps, or load it from a table that a register points to.

use pretend_core::arch::{gpr, Arch};
use pretend_core::cpu::reg;
use pretend_core::ir::{Flow, Op, Term, K};
use pretend_core::lift::{lift, tell, On, Told};
use pretend_core::mem::{W, X};
use pretend_core::Cpu;
use std::collections::{HashMap, HashSet};

const MOST_INSNS: usize = 50_000;
const MOST_ROUNDS: usize = 12;
const MOST_KEPT: usize = 64;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Has {
    Num(u64),
    Stack(i64),
    Other,
}

#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Seen {
    pub made: Option<(u8, u64)>,
    pub place: Option<u64>,
    pub to: Option<u64>,
}

#[derive(Clone, Default, Debug)]
pub struct Fixed {
    pub tables: Vec<(u64, u64)>,
    pub base: Option<(u8, u64)>,
}

impl Fixed {
    fn has(&self, at: u64) -> bool {
        self.tables.iter().any(|t| at >= t.0 && at < t.1)
    }
}

#[derive(Clone, PartialEq)]
struct Run {
    r: [Has; reg::COUNT],
    kept: Vec<(i64, Has)>,
}

impl Run {
    fn new() -> Run {
        let mut r = [Has::Other; reg::COUNT];
        r[reg::ZERO as usize] = Has::Num(0);
        Run { r, kept: vec![] }
    }

    fn get(&self, r: u8) -> Has {
        self.r.get(r as usize).copied().unwrap_or(Has::Other)
    }

    fn num(&self, r: u8) -> Option<u64> {
        match self.get(r) {
            Has::Num(n) => Some(n),
            _ => None,
        }
    }

    fn join(&mut self, o: &Run) {
        for (a, b) in self.r.iter_mut().zip(&o.r) {
            if a != b {
                *a = Has::Other
            }
        }
        self.kept.retain(|k| o.kept.contains(k))
    }

    fn step(&mut self, c: &mut Cpu, ops: &[Op], x: &Fixed) -> Seen {
        let mut seen = Seen::default();
        for o in ops {
            let small =
                o.sz == 4 && !matches!(o.k, K::Load | K::Store) || o.im && matches!(o.k, K::Lea | K::Load | K::Store);
            let cut = |v: u64| if c.regs.bits == 32 || small { v as u32 as u64 } else { v };
            let (a, reg_b) = (self.get(o.a), self.get(o.b));
            let b = if o.im { Has::Num(o.imm as u64) } else { reg_b };
            let sum = |a: Has, b: Has, by: i64| match (a, b) {
                (Has::Num(x), Has::Num(y)) => Has::Num(cut(x.wrapping_add(y).wrapping_add(by as u64))),
                (Has::Stack(x), Has::Num(y)) | (Has::Num(y), Has::Stack(x)) => {
                    Has::Stack(x.wrapping_add(y as i64).wrapping_add(by))
                }
                _ => Has::Other,
            };
            let two = |f: fn(u64, u64) -> u64| match (a, b) {
                (Has::Num(x), Has::Num(y)) => Has::Num(cut(f(x, y))),
                _ => Has::Other,
            };
            let far = match reg_b {
                Has::Num(n) => Has::Num(n.wrapping_shl(o.c as u32 & 63)),
                Has::Stack(n) if o.c == 0 => Has::Stack(n),
                _ => Has::Other,
            };
            let at = sum(a, far, o.imm);
            let new = match o.k {
                K::Movi => Has::Num(cut(o.imm as u64)),
                K::Mov => match a {
                    Has::Num(n) => Has::Num(cut(n)),
                    a => a,
                },
                K::Sext32 => match a {
                    Has::Num(n) => Has::Num(if c.regs.bits == 32 { n as u32 as u64 } else { n as i32 as u64 }),
                    a => a,
                },
                K::Bswap => match a {
                    Has::Num(n) => Has::Num(n.swap_bytes() >> (64 - 8 * o.sz.clamp(1, 8) as u32)),
                    _ => Has::Other,
                },
                K::Lea => at,
                K::Add => sum(a, b, 0),
                K::Sub => match b {
                    Has::Num(n) => sum(a, Has::Num(n.wrapping_neg()), 0),
                    _ => Has::Other,
                },
                K::And if matches!(a, Has::Stack(_)) => Has::Other,
                K::Or if o.a == o.b && !o.im => a,
                K::Or => match (a, b) {
                    (x, Has::Num(0)) | (Has::Num(0), x) => x,
                    _ => two(|a, b| a | b),
                },
                K::And => two(|a, b| a & b),
                K::Xor => two(|a, b| a ^ b),
                K::Shl => two(|a, b| a.checked_shl(b as u32).unwrap_or(0)),
                K::Shr => two(|a, b| a.checked_shr(b as u32).unwrap_or(0)),
                K::Rol if o.sz >= 4 => match (a, b) {
                    (Has::Num(x), Has::Num(n)) => Has::Num(if o.sz == 4 {
                        (x as u32).rotate_left(n as u32) as u64
                    } else {
                        x.rotate_left(n as u32)
                    }),
                    _ => Has::Other,
                },
                K::Load => match at {
                    Has::Num(p) if p >= 0x1000 => {
                        seen.place = Some(p);
                        let stays = x.has(p) || c.mem.region(p).is_some_and(|g| g.prot & W == 0 || g.prot & X != 0);
                        let (mut b, n) = ([0; 8], o.sz.min(8) as usize);
                        if stays && c.peek(p, &mut b[..n]) == n {
                            Has::Num(u64::from_le_bytes(b))
                        } else {
                            Has::Other
                        }
                    }
                    Has::Stack(p) => {
                        let kept = self.kept.iter().find(|k| k.0 == p).map(|k| k.1);
                        let base = x.base.filter(|b| b.0 == o.d).map(|b| Has::Num(b.1));
                        kept.or(base).unwrap_or(Has::Other)
                    }
                    _ => Has::Other,
                },
                K::Store => {
                    match at {
                        Has::Num(p) if p >= 0x1000 => seen.place = Some(p),
                        Has::Stack(p) => {
                            self.kept.retain(|k| {
                                (k.0 - p).unsigned_abs() >= 8 && k.0 != p
                                    || (k.0 - p).unsigned_abs() >= o.sz as u64 && c.regs.bits == 32
                            });
                            if o.sz as usize * 8 == c.regs.bits as usize
                                && self.kept.len() < MOST_KEPT
                                && self.get(o.d) != Has::Other
                            {
                                self.kept.push((p, self.get(o.d)));
                                self.kept.sort_by_key(|k| k.0)
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                _ => Has::Other,
            };
            let t = pretend_core::shade::of_op(o);
            (0..reg::COUNT).filter(|r| t.writes.r >> r & 1 != 0).for_each(|r| self.r[r] = Has::Other);
            if (o.d as usize) < reg::COUNT && o.d != reg::ZERO && t.writes.r >> o.d & 1 != 0 {
                self.r[o.d as usize] = new;
                if !(16..32).contains(&o.d) && o.d != reg::NEXT && o.d < reg::FN {
                    seen.made = if let Has::Num(n) = new { Some((o.d, n)).filter(|_| !x.has(n)) } else { None }
                }
            }
        }
        seen
    }

    fn called(&mut self, keeps: u64) {
        (0..reg::COUNT).filter(|r| keeps >> r & 1 == 0 && *r != reg::ZERO as usize).for_each(|r| self.r[r] = Has::Other)
    }
}

fn keeps(arch: Arch, bits: u32) -> u64 {
    let of = |v: &[std::ops::RangeInclusive<u8>]| v.iter().cloned().flatten().fold(0, |m, r| m | 1 << gpr(r));
    match arch {
        Arch::X86 => of(&[3..=7]),
        Arch::Mips if bits == 32 => of(&[16..=23, 29..=30]),
        Arch::Mips => of(&[16..=23, 28..=30]),
        Arch::Ppc => of(&[1..=2, 13..=31]),
        Arch::Sparc => of(&[14..=14, 16..=31]),
        Arch::S390x => of(&[6..=13, 15..=15]),
        Arch::Arm => of(&[4..=11, 13..=13]),
        Arch::Arm64 => of(&[19..=29, 31..=31]),
        Arch::Riscv => of(&[2..=4, 8..=9, 18..=27]),
        Arch::M68k => of(&[2..=7, 10..=15]),
        _ => 0,
    }
}

fn one(c: &mut Cpu, at: u64) -> Option<Told> {
    if c.regs.arch != Arch::X86 {
        let mut b = [0; 24];
        let n = c.peek(c.regs.arch.code_at(at), &mut b);
        return tell(&c.regs, c.profile.feat, at, &b[..n]);
    }
    let x = lift(c, at, 1).ok()?;
    let (to, by) = match x.term {
        Term::Jump(t) => (Some(t), None),
        Term::Cond(_, t, _) | Term::IfReg(_, t, _) => (Some(t), None),
        Term::Reg(r) => (None, Some(r)),
        Term::Out(..) => (None, None),
    };
    let on = match (x.term, x.flow) {
        (Term::Out(..), _) => On::System,
        (_, Flow::Call) => On::Call,
        (_, Flow::Ret) => On::Ret,
        (Term::Cond(..) | Term::IfReg(..), _) => On::Branch,
        (Term::Jump(t), _) if t == at + x.len as u64 => On::Next,
        _ => On::Jump,
    };
    Some(Told { len: x.len as u8, on, to: to.filter(|_| on != On::Next), by, delayed: false, ops: x.ops })
}

/// The end of the table behind a `tbb` or `tbh` instruction of ARM, and where its entries lead. The
/// table ends where the nearest of them begins, or after `most` entries.
pub fn cases(c: &mut Cpu, at: u64, most: usize) -> Option<(u64, Vec<u64>)> {
    let at = c.regs.arch.code_at(at);
    let half = |c: &mut Cpu, p: u64, n: usize| crate::expr::peek_n(c, p, n);
    if c.regs.arch != Arch::Arm || half(c, at, 2)? != 0xe8df {
        return None;
    }
    let size = match half(c, at + 2, 2)? & 0xfff0 {
        0xf000 => 1,
        0xf010 => 2,
        _ => return None,
    };
    let table = at + 4;
    let (mut to, mut end) = (vec![], u64::MAX);
    while to.len() < most {
        let p = table + (to.len() * size) as u64;
        let next = p + size as u64;
        let t = table + 2 * half(c, p, size)?;
        if next > end || t < next {
            break;
        }
        end = end.min(t);
        to.push(t)
    }
    (!to.is_empty()).then(|| ((table + (to.len() * size) as u64).next_multiple_of(2), to))
}

pub fn walk(c: &mut Cpu, start: u64, end: u64, tag: u64, x: &Fixed) -> HashMap<u64, Seen> {
    let (arch, bits) = (c.regs.arch, c.regs.bits);
    let mut list: Vec<(u64, Told)> = vec![];
    let mut p = start;
    let mut tables: HashMap<u64, Vec<u64>> = HashMap::new();
    while p < end && list.len() < MOST_INSNS {
        let cases = if tag != 0 { cases(c, p, 4096) } else { None };
        match one(c, p | tag) {
            Some(t) => {
                let n = t.len as u64;
                list.push((p, t));
                let at = p;
                p += n;
                if let Some((end, to)) = cases {
                    tables.insert(at, to);
                    p = end
                }
            }
            None => p += c.regs.family().insn.0 as u64,
        }
    }
    let inside = |t: u64| (start..end).contains(&arch.code_at(t));
    let aims: HashSet<u64> = list
        .iter()
        .filter(|i| i.1.on != On::Call)
        .filter_map(|i| i.1.to)
        .chain(tables.values().flatten().copied())
        .filter(|t| inside(*t))
        .map(|t| arch.code_at(t))
        .collect();
    let mut first = Run::new();
    first.r[c.regs.sp_reg()] = Has::Stack(0);
    match arch {
        Arch::Mips => first.r[gpr(25) as usize] = Has::Num(start),
        Arch::Ppc if bits == 64 => first.r[12] = Has::Num(start),
        _ => {}
    }
    if let Some((r, v)) = x.base {
        first.r[r as usize] = Has::Num(v)
    }
    let mut small: HashMap<u64, Option<Vec<Op>>> = HashMap::new();
    let keeps = keeps(arch, bits);
    let mut into: HashMap<u64, Run> = HashMap::from([(start, first)]);
    // the state where the way is unknown: behind a jump through a table, or in an exception handler
    let mut lost: Option<Run> = None;
    let mut out = HashMap::new();
    for round in 0.. {
        if round == MOST_ROUNDS {
            return HashMap::new();
        }
        let mut changed = false;
        let mut join = |into: &mut Option<Run>, run: &Run| match into {
            Some(i) => {
                let old = i.clone();
                i.join(run);
                changed |= *i != old
            }
            None => {
                *into = Some(run.clone());
                changed = true
            }
        };
        let mut now: Option<Run> = None;
        // a jump whose delay slot has not run yet
        let mut wait: Option<usize> = None;
        for k in 0..list.len() {
            let at = list[k].0;
            if at == start || aims.contains(&at) || now.is_none() {
                let mut i = into.remove(&at);
                if let Some(n) = &now {
                    join(&mut i, n)
                } else if i.is_none() && !aims.contains(&at) {
                    i.clone_from(&lost)
                }
                now = i.clone();
                if let Some(i) = i {
                    into.insert(at, i);
                }
            }
            let Some(run) = &mut now else { continue };
            let t = &list[k].1;
            let mut seen = run.step(c, &t.ops, x);
            seen.to =
                t.by.and_then(|r| run.num(r)).map(|t| arch.code_at(t)).filter(|_| t.to.is_none() && t.on != On::Ret);
            out.insert(at, seen);
            run.r[16..32].fill(Has::Other);
            if t.delayed {
                wait = Some(k);
                continue;
            }
            let t = &list[wait.take().unwrap_or(k)].1;
            let next = at + list[k].1.len as u64;
            let to = t.to.map(|t| arch.code_at(t));
            match t.on {
                On::Next | On::System => {}
                On::Call if to.is_some_and(|t| t >= next && t - next < 4) => {}
                On::Call => {
                    let f = to.and_then(|t| small.entry(t).or_insert_with(|| tiny(c, t | tag)).clone());
                    match f {
                        Some(ops) => {
                            seen.made = run.step(c, &ops, x).made;
                            out.insert(at, seen);
                        }
                        None => run.called(keeps),
                    }
                    if arch == Arch::X86 {
                        if let Has::Stack(n) = run.r[reg::RSP as usize] {
                            run.r[reg::RSP as usize] = Has::Stack(n + 4)
                        }
                    }
                    join(&mut lost, run)
                }
                On::Branch | On::Jump => {
                    for t in tables.get(&at).into_iter().flatten().filter(|t| aims.contains(t)) {
                        let mut i = into.remove(t);
                        join(&mut i, run);
                        into.extend(i.map(|i| (*t, i)))
                    }
                    if let Some(t) = to.filter(|t| aims.contains(t)) {
                        let mut i = into.remove(&t);
                        join(&mut i, run);
                        into.extend(i.map(|i| (t, i)))
                    } else if to.is_none() {
                        join(&mut lost, run)
                    }
                    if t.on == On::Jump {
                        now = None
                    }
                }
                On::Ret => now = None,
            }
        }
        if !changed {
            break;
        }
    }
    out
}

fn tiny(c: &mut Cpu, at: u64) -> Option<Vec<Op>> {
    let mut ops = vec![];
    let (mut p, mut last) = (at, false);
    for _ in 0..4 {
        let t = one(c, p)?;
        if last {
            ops.extend(t.ops);
            return Some(ops).filter(|v| c.regs.arch == Arch::X86 || plain(v));
        }
        match t.on {
            On::Next => ops.extend(t.ops),
            On::Ret if t.delayed => last = true,
            On::Ret => {
                return Some(ops).filter(|v| {
                    plain(v) || c.regs.arch == Arch::X86 && v.iter().filter(|o| o.can_fault()).count() == 1
                });
            }
            _ => return None,
        }
        p += t.len as u64
    }
    None
}

fn plain(v: &[Op]) -> bool {
    v.iter().all(|o| !o.can_fault())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_core::arch::kinds;

    fn cpu(name: &str, code: &[u8]) -> Box<Cpu> {
        let mut c = Cpu::new(pretend_core::Mem::new());
        kinds::find(name).unwrap().start(&mut c.regs);
        c.mem.map_zero(0x1000, 0x1000, 7);
        c.mem.map_zero(0x2000, 0x2000, 3);
        c.poke(0x1000, code);
        c
    }

    fn words(v: &[u32], big: bool) -> Vec<u8> {
        v.iter().flat_map(|w| if big { w.to_be_bytes() } else { w.to_le_bytes() }).collect()
    }

    #[test]
    fn a_table_on_mips() {
        // lui gp, 1 / addiu gp, gp, -0x7000 / addu gp, gp, t9 / move s0, gp / addiu sp, sp, -32 / lw
        // t9, -0x7f00(s0) / jalr t9 / nop / lw at, -0x7efc(s0) / jr ra / addiu a1, at, 0x795
        let code = [
            0x3c1c_0001u32,
            0x279c_9000,
            0x0399_e021,
            0x0380_8025,
            0x27bd_ffe0,
            0x8e19_8100,
            0x0320_f809,
            0,
            0x8e01_8104,
            0x03e0_0008,
            0x2425_0795,
        ];
        let mut c = cpu("mips", &words(&code, true));
        c.poke(0x2100, &words(&[0x1234, 0x3000], true));
        let x = Fixed { tables: vec![(0x2100, 0x2108)], base: None };
        let v = walk(&mut c, 0x1000, 0x102c, 0, &x);
        assert_eq!(v[&0x1014], Seen { made: Some((gpr(25), 0x1234)), place: Some(0x2100), to: None });
        assert_eq!(v[&0x1018].to, Some(0x1234));
        assert_eq!(v[&0x1028].made, Some((5, 0x3795)));
        let v = walk(&mut c, 0x1000, 0x102c, 0, &Fixed::default());
        assert_eq!(v[&0x1018].to, None);
    }

    #[test]
    fn addresses_on_others() {
        let run = |name: &str, code: &[u32], big: bool, base| {
            let mut c = cpu(name, &words(code, big));
            walk(&mut c, 0x1000, 0x1010, 0, &Fixed { tables: vec![], base })
        };
        // addi a0, gp, -0x10
        assert_eq!(run("riscv64", &[0xff01_8513], false, Some((3, 0x2810)))[&0x1000].made, Some((10, 0x2800)));
        // ldr r0, [pc] / add r0, pc, r0 / the distance
        assert_eq!(run("arm", &[0xe59f_0000, 0xe08f_0000, 0xff4], false, None)[&0x1004].made, Some((0, 0x2000)));
        // sethi l7 / call 0x1020 / add l7, l7, 0xfc / ld [l7 + 4], o0, and at 0x1020: retl / add l7,
        // o7, l7
        let mut code = vec![0x2f00_0004, 0x4000_0007, 0xae05_e0fc, 0xd005_e004];
        code.resize(8, 0);
        code.extend([0x81c3_e008, 0xae03_c017]);
        assert_eq!(run("sparc", &code, true, None)[&0x100c].place, Some(0x2104));
    }

    #[test]
    fn tables_of_thumb_jumps() {
        // movw r1, #0x3800 / movt r1, #0x4002 / tbb [pc, r0] / 3 entries and a zero / adds r1, #4 / bx
        // lr / str r0, [r1] / bx lr
        let code = [0xf643u16, 0x0100, 0xf2c4, 0x0102, 0xe8df, 0xf000, 0x0402, 0x0002, 0x3104, 0x4770, 0x6008, 0x4770];
        let b: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut c = cpu("cortexm", &b);
        assert_eq!(cases(&mut c, 0x1008, 4096), Some((0x1010, vec![0x1010, 0x1014, 0x1010])));
        assert_eq!(cases(&mut c, 0x1008, 1), Some((0x100e, vec![0x1010])));
        assert_eq!(cases(&mut c, 0x1000, 9), None);
        let v = walk(&mut c, 0x1000, 0x1018, 1, &Fixed::default());
        assert_eq!((v[&0x1010].made, v[&0x1014].place), (Some((1, 0x4002_3804)), Some(0x4002_3800)));
        assert!(!v.contains_key(&0x100c))
    }

    #[test]
    fn where_two_ways_meet() {
        // cbz x0, 1f / mov x1, #0x2000 / mov x2, #0x3000 / b 2f / 1: mov x1, #0x2000 / mov x2,
        // #0x3008 / 2: add x3, x1, #8 / add x4, x2, #8 / ret
        let code = [
            0xb400_0080u32,
            0xd284_0001,
            0xd286_0002,
            0x1400_0003,
            0xd284_0001,
            0xd286_0102,
            0x9100_2023,
            0x9100_2044,
            0xd65f_03c0,
        ];
        let mut c = cpu("arm64", &words(&code, false));
        let v = walk(&mut c, 0x1000, 0x1024, 0, &Fixed::default());
        assert_eq!((v[&0x1018].made, v[&0x101c].made), (Some((3, 0x2008)), None));
    }

    #[test]
    fn a_table_on_x86() {
        // call 0x1020 / add ebx, 0xffb / lea eax, [ebx+0x10] / ret, and at 0x1020: mov ebx, [esp] /
        // ret
        let mut code = vec![0xe8, 0x1b, 0, 0, 0, 0x81, 0xc3, 0xfb, 0xf, 0, 0, 0x8d, 0x43, 0x10, 0xc3];
        code.resize(0x20, 0xcc);
        code.extend([0x8b, 0x1c, 0x24, 0xc3]);
        let mut c = cpu("x86", &code);
        let v = walk(&mut c, 0x1000, 0x100f, 0, &Fixed::default());
        assert_eq!(v[&0x100b].made, Some((0, 0x2010)));
    }
}
