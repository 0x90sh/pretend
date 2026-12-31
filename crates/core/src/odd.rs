//! Finds the access that ended with [`Fault::Align`] by examining the instruction again, since the
//! check before an access knows only a part of it.

use crate::arch::{Arch, ALIGNED, RAISE_IF};
use crate::cpu::reg::NEXT;
use crate::cpu::{Access, Cpu, Exit, Fault};
use crate::interp::{address, Observer};
use crate::ir::{Op, K};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Odd {
    pub at: u64,
    pub len: u32,
    pub access: Access,
}

struct Steps(usize);
impl Observer for Steps {
    fn before(&mut self, _: &mut Cpu, _: &Op) {
        self.0 += 1
    }
}

fn same_place(a: &Op, b: &Op) -> bool {
    (a.a, a.b, a.imm) == (b.a, b.b, b.imm)
}

impl Cpu {
    pub(crate) fn not_aligned(&mut self, at: u64, len: u64, access: Access) -> Fault {
        self.odd = Some(Odd { at, len: len as u32, access });
        Fault::Align
    }

    pub fn odd_access(&mut self) -> Odd {
        let here = Odd { at: self.regs.arch.code_at(self.regs.pc), len: 0, access: Access::Run };
        let Ok(b) = self.make_block(self.regs.pc, 1) else { return here };
        let (mut steps, pass) = (Steps(0), std::mem::replace(&mut self.pass, true));
        self.odd = None;
        let e = self.run_observed(self.icount + 1, &mut steps);
        self.pass = pass;
        if let Some(o) = self.odd.take() {
            return o;
        }
        let Some((check, rest)) = b.steps.get(steps.0.wrapping_sub(1)..).and_then(|s| s.split_first()) else {
            return here;
        };
        if e != Exit::Fault(Fault::Align) || check.op.k != K::Fn {
            return here;
        }
        let known = (check.op.v == ALIGNED).then(|| (self.regs.r[check.op.a as usize], check.op.imm as u32 + 1));
        // the 68000 performs them one after the other, so the read fails and not the write
        let at_once = self.regs.arch != Arch::M68k;
        for (i, s) in rest.iter().enumerate() {
            let o = &s.op;
            let writes = |x: &crate::code::Step| matches!(x.op.k, K::Store | K::StoreIf) && same_place(&x.op, o);
            let (write, len) = match o.k {
                K::Load | K::LoadIf => (at_once && rest[i..].iter().any(writes), o.sz as u32),
                K::VLoad => (false, o.c as u32),
                K::Store | K::StoreIf => (true, o.sz as u32),
                K::VStore => (true, o.c as u32),
                K::Big => (true, 0),
                _ => continue,
            };
            let at = match known {
                Some((at, _)) if o.a != check.op.a || o.k == K::Big => at,
                _ => address(self, o),
            };
            return Odd {
                at,
                len: len.max(known.map_or(0, |k| k.1)),
                access: if write { Access::Write } else { Access::Read },
            };
        }
        let to = rest
            .iter()
            .find(|s| s.op.k == K::Mov && s.op.d == NEXT && check.op.v == RAISE_IF)
            .map(|s| self.regs.r[s.op.a as usize]);
        Odd { at: known.map(|k| k.0).or(to).unwrap_or(here.at), ..here }
    }
}
