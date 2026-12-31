//! Functions whose bytes are not their code: protection replaced them by an entry to something else.

use crate::session::Session;
use iced_x86::{Decoder, FlowControl, Mnemonic as M};
use pretend_core::arch::Arch;

pub struct Hidden {
    /// How many instructions lead away from the function.
    pub first: usize,
    /// The instruction that leads away, and where to.
    pub site: Option<u64>,
    pub to: Option<u64>,
    pub odd: usize,
    pub all: usize,
}

const MOST_READ: usize = 600;
const FEWEST: usize = 8;

/// Instructions that only the kernel has a use for.
fn is_kernels(m: M) -> bool {
    use M::*;
    matches!(m, In | Out | Insb | Insw | Insd | Outsb | Outsw | Outsd | Hlt | Cli | Sti | Iret | Iretd | Iretq)
}

/// Instructions that belong to a time before compilers.
fn is_odd(m: M) -> bool {
    use M::*;
    matches!(
        m,
        Into | Daa
            | Das
            | Aaa
            | Aas
            | Aam
            | Aad
            | Arpl
            | Bound
            | Les
            | Lds
            | Retf
            | Salc
            | Xlatb
            | Cmc
            | Loop
            | Loope
            | Loopne
            | Jcxz
            | Jecxz
            | Jrcxz
            | Fcomp
            | Fsubr
            | Fdivr
            | Ficomp
            | Fidivr
            | Fisubr
            | Fbld
            | Fbstp
    )
}

impl Session {
    pub fn protected_hint(&self, f: u64) -> String {
        format!(
            "What it does with its arguments: pretend trace {0} formula:{f:#x}. It can be called: pretend call {0} {f:#x} 1 2",
            self.id
        )
    }

    /// Whether the bytes from here on look like data, although a function begins there.
    pub fn hides(&mut self, from: u64, end: u64, bits: u32) -> Option<Hidden> {
        let c = &mut self.m.cpu;
        if c.regs.arch != Arch::X86 {
            return None;
        }
        let mut b = vec![0; ((end - from).min(MOST_READ as u64)) as usize];
        let n = c.peek(from, &mut b);
        let mut d = Decoder::with_ip(bits, &b[..n], from, 0);
        let (mut odd, mut all, mut away) = (0, 0, None);
        while d.can_decode() {
            let i = d.decode();
            if i.is_invalid() && n - d.position() < 15 {
                break;
            }
            all += 1;
            let m = i.mnemonic();
            odd += (i.is_invalid() || is_odd(m) || from >> 63 == 0 && is_kernels(m)) as usize;
            let goes = matches!(i.flow_control(), FlowControl::Call | FlowControl::UnconditionalBranch);
            if goes && away.is_none() && all <= 6 {
                away = Some((all, i.near_branch_target(), i.ip()))
            }
        }
        if all < FEWEST || odd < 3 || odd * 14 < all {
            return None;
        }
        Some(Hidden {
            first: away.map_or(3, |a| a.0),
            site: away.map(|a| a.2),
            to: away.map(|a| a.1).filter(|t| *t != 0),
            odd,
            all,
        })
    }
}
