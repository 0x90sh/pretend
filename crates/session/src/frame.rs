//! The stack frame of a function, recovered from its own code. It serves programs without unwind
//! tables on processors where a call leaves the return address in a register.

use pretend_core::cpu::reg;
use pretend_core::ir::{Op, K};
use pretend_core::lift::{tell, On, Told};
use pretend_core::Cpu;
use std::collections::HashSet;

const FAR: u64 = 0x4000;
const BEFORE: u64 = 64;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Has {
    Was(u8),
    Stack(i64),
    Num(i64),
    High(u8),
    Pair(u8, u8),
    Other,
}

#[derive(Debug, PartialEq)]
pub struct Frame {
    pub from: (usize, i64),
    pub kept: Vec<(usize, i64)>,
    pub sure: bool,
}

struct Run {
    r: [Has; reg::COUNT],
    kept: Vec<(usize, i64)>,
}

impl Run {
    fn new(sp: usize) -> Run {
        let mut r = std::array::from_fn(|i| Has::Was(i as u8));
        r[sp] = Has::Stack(0);
        r[reg::ZERO as usize] = Has::Num(0);
        Run { r, kept: vec![] }
    }

    fn step(&mut self, ops: &[Op], w: usize) {
        for o in ops {
            let get = |r: u8| self.r.get(r as usize).copied().unwrap_or(Has::Other);
            let (a, b) = (get(o.a), if o.im { Has::Num(o.imm) } else { get(o.b) });
            let sum = |a: Has, b: Has, by: i64| match (a, b) {
                (Has::Stack(x), Has::Num(y)) | (Has::Num(y), Has::Stack(x)) => {
                    Has::Stack(x.wrapping_add(y).wrapping_add(by))
                }
                (Has::Num(x), Has::Num(y)) => Has::Num(x.wrapping_add(y).wrapping_add(by)),
                _ => Has::Other,
            };
            let far = match get(o.b) {
                Has::Num(x) => Has::Num(x.wrapping_shl(o.c as u32)),
                _ => Has::Other,
            };
            let new = match o.k {
                K::Movi => Has::Num(o.imm),
                K::Mov | K::Bswap => a,
                K::Shl => match (a, b) {
                    (Has::Was(r), Has::Num(32)) => Has::High(r),
                    _ => Has::Other,
                },
                K::Or => match (a, b) {
                    (Has::High(h), Has::Was(l)) => Has::Pair(l, h),
                    (x, Has::Num(0)) | (Has::Num(0), x) => x,
                    _ => Has::Other,
                },
                K::Add => sum(a, b, 0),
                K::Sub => match b {
                    Has::Num(y) => sum(a, Has::Num(y.wrapping_neg()), 0),
                    _ => Has::Other,
                },
                K::Lea => sum(a, far, o.imm),
                K::Store => {
                    let Has::Stack(at) = sum(a, far, o.imm) else { continue };
                    let put: &[(u8, i64)] = match (get(o.d), o.sz as usize) {
                        (Has::Was(r), n) if n == w => &[(r, at)],
                        (Has::Pair(l, h), n) if n == 2 * w => &[(l, at), (h, at + w as i64)],
                        _ => &[],
                    };
                    for (r, at) in put {
                        if !self.kept.iter().any(|k| k.0 == *r as usize) {
                            self.kept.push((*r as usize, *at))
                        }
                    }
                    continue;
                }
                _ => Has::Other,
            };
            let t = pretend_core::shade::of_op(o);
            (0..reg::COUNT).filter(|r| t.writes.r >> r & 1 != 0).for_each(|r| self.r[r] = Has::Other);
            if (o.d as usize) < reg::COUNT && t.writes.r >> o.d & 1 != 0 {
                self.r[o.d as usize] = new
            }
        }
    }
}

fn reaches(one: impl Fn(u64) -> Option<Told>, from: u64, to: u64) -> bool {
    let mut seen = HashSet::new();
    let mut work = vec![from];
    while let Some(mut a) = work.pop() {
        while seen.insert(a) {
            if a == to {
                return true;
            }
            let Some(t) = one(a) else { break };
            a += t.len as u64;
            if t.on != On::Call {
                work.extend(t.to)
            }
            if matches!(t.on, On::Ret | On::Jump) {
                if t.delayed && a == to {
                    return true;
                }
                break;
            }
        }
    }
    false
}

pub fn frame(c: &mut Cpu, pc: u64) -> Option<Frame> {
    let (arch, feat, w, sp) = (c.regs.arch, c.profile.feat, c.regs.word(), c.regs.sp_reg());
    let step = c.regs.family().insn.0 as u64;
    let end = arch.code_at(pc);
    let tag = pc & !end;
    let mut from = end;
    let mut code = vec![];
    while from > 0 && end - from < FAR {
        let a = (from - 1) & !0xfff;
        let mut b = vec![0; (from - a) as usize];
        if c.peek(a, &mut b) < b.len() {
            break;
        }
        b.append(&mut code);
        code = b;
        from = a
    }
    let len = code.len();
    code.resize(len + FAR as usize, 0);
    let more = c.peek(end, &mut code[len..]);
    code.truncate(len + more);
    let regs = &c.regs;
    let one = |a: u64| -> Option<Told> { tell(regs, feat, a | tag, code.get((a - from) as usize..)?) };
    let room = |t: &Told| {
        let mut r = Run::new(sp);
        r.step(&t.ops, w);
        matches!(r.r[sp], Has::Stack(x) if x < 0)
    };
    let made = (1..=(end - from) / step)
        .map(|k| end - k * step)
        .find(|a| one(*a).is_some_and(|t| t.on == On::Next && room(&t)))?;
    let mut start = from.max(made.saturating_sub(BEFORE));
    let mut a = start;
    while a < made {
        match one(a) {
            Some(t) if t.on == On::Next => a += t.len as u64,
            Some(t) => {
                a += t.len as u64;
                if t.delayed {
                    a += one(a).map_or(step, |t| t.len as u64)
                }
                start = a
            }
            None => {
                a += step;
                start = a
            }
        }
    }
    if a != made {
        start = made
    }
    let mut run = Run::new(sp);
    let (mut deep, mut left) = (run.r, None);
    let mut a = start;
    let (mut over, mut sure) = (false, true);
    while a < end {
        let t = one(a)?;
        let was = run.r;
        run.step(&t.ops, w);
        match (was[sp], run.r[sp]) {
            (Has::Stack(old), Has::Stack(new)) if new < old => left = None,
            (Has::Stack(old), Has::Stack(new)) if new == old => {}
            (_, Has::Stack(_)) if left.is_none_or(|x| a - x > BEFORE) => (deep, left) = (was, Some(a)),
            _ => {}
        }
        if matches!(t.on, On::Call | On::Branch) {
            left = None
        }
        let ends = matches!(t.on, On::Ret | On::Jump);
        if (over || ends && !t.delayed) && left.take().is_some() {
            run.r = deep
        }
        sure &= t.on != On::Ret;
        over = ends && t.delayed;
        a += t.len as u64
    }
    let at = |r: usize| if let Has::Stack(x) = run.r[r] { Some((r, x)) } else { None };
    let from = at(sp).or_else(|| run.kept.iter().find_map(|k| at(k.0)))?;
    Some(Frame { from, kept: run.kept, sure: sure || reaches(one, start, end) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_core::arch::kinds;

    fn after(name: &str, code: &[u8]) -> (i64, i64) {
        let mut c = Cpu::new(pretend_core::Mem::new());
        kinds::find(name).unwrap().start(&mut c.regs);
        c.mem.map_zero(0x1000, 0x1000, 7);
        c.poke(0x1000, code);
        let f = frame(&mut c, 0x1000 + code.len() as u64).unwrap();
        assert_eq!(f.from.0, c.regs.sp_reg());
        let link = c.regs.link().unwrap() as usize;
        (f.from.1, f.kept.iter().find(|k| k.0 == link).unwrap().1)
    }

    #[test]
    fn every_processor() {
        // addiu sp, sp, -32 / sw ra, 28(sp)
        assert_eq!(after("mips", &[0x27, 0xbd, 0xff, 0xe0, 0xaf, 0xbf, 0, 0x1c]), (-32, -4));
        // stp x29, x30, [sp, #-32]!
        assert_eq!(after("arm64", &[0xfd, 0x7b, 0xbe, 0xa9]), (-32, -24));
        // push {r4, lr}
        assert_eq!(after("arm", &[0x10, 0x40, 0x2d, 0xe9]), (-8, -4));
        // stwu r1, -16(r1) / mflr r0 / stw r0, 20(r1)
        assert_eq!(after("ppc", &[0x94, 0x21, 0xff, 0xf0, 0x7c, 8, 2, 0xa6, 0x90, 1, 0, 0x14]), (-16, 4));
        // stmg r14, r15, 112(r15) / lay r15, -160(r15)
        assert_eq!(after("s390x", &[0xeb, 0xef, 0xf0, 0x70, 0, 0x24, 0xe3, 0xf0, 0xff, 0x60, 0xff, 0x71]), (-160, 112));
        // c.addi sp, -32 / c.sdsp ra, 24(sp)
        assert_eq!(after("riscv64", &[1, 0x11, 6, 0xec]), (-32, -8));
    }

    #[test]
    fn behind_an_early_return() {
        // addiu sp, sp, -32 / sw ra, 28(sp) / jr ra / addiu sp, sp, 32 / nop
        let code = [0x27bd_ffe0u32, 0xafbf_001c, 0x03e0_0008, 0x27bd_0020, 0].map(|x| x.to_be_bytes()).concat();
        assert_eq!(after("mips", &code), (-32, -4));
        assert_eq!(after("mips", &code[..8]), (-32, -4));
    }

    #[test]
    fn room_of_any_size() {
        // addiu sp, sp, -32 / sw ra, 28(sp) / sw fp, 24(sp) / move fp, sp / subu sp, sp, v0 / move
        // sp, fp / lw fp, 24(sp) / jr ra / addiu sp, sp, 32 / nop
        let code = [
            0x27bd_ffe0u32,
            0xafbf_001c,
            0xafbe_0018,
            0x03a0_f025,
            0x03a2_e823,
            0x03c0_e825,
            0x8fbe_0018,
            0x03e0_0008,
            0x27bd_0020,
            0,
        ];
        let mut c = Cpu::new(pretend_core::Mem::new());
        kinds::find("mips").unwrap().start(&mut c.regs);
        c.mem.map_zero(0x1000, 0x1000, 7);
        c.poke(0x1000, &code.map(|x| x.to_be_bytes()).concat());
        for n in [5, 9, 10] {
            let f = frame(&mut c, 0x1000 + 4 * n).unwrap();
            assert_eq!(f.from, (pretend_core::arch::gpr(30) as usize, -32), "after {n}")
        }
    }
}
