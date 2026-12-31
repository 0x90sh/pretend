//! Disassembly for all processors: iced for x86, Capstone for the others. Length and control flow
//! come from the engine itself, which also covers instructions the disassembler does not know.

use capstone::{Capstone, Endian, ExtraMode, Mode};
use pretend_core::arch::Arch;
use pretend_core::cpu::Regs;
pub use pretend_core::lift::On;
use pretend_core::lift::{tell, Told};
use std::cell::RefCell;
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct Insn {
    pub len: usize,
    pub text: String,
    pub on: On,
    pub to: Option<u64>,
    /// The next instruction still runs before the jump (delay slot).
    pub delayed: bool,
    pub told: Option<Told>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Way {
    arch: Arch,
    n: u8,
    wide: bool,
    big: bool,
    short: bool,
}

thread_local! {
    static OPEN: RefCell<HashMap<Way, Option<Capstone>>> = RefCell::new(HashMap::new());
}

fn modes(w: Way) -> &'static [(Mode, &'static [ExtraMode])] {
    use ExtraMode::*;
    match (w.arch, w.wide) {
        (Arch::Arm64, _) => &[(Mode::Arm, &[])],
        (Arch::Arm, _) if w.short => &[(Mode::Thumb, &[V8]), (Mode::Thumb, &[MClass]), (Mode::Thumb, &[V8, MClass])],
        (Arch::Arm, _) => &[(Mode::Arm, &[V8]), (Mode::Arm, &[])],
        (Arch::Riscv, true) => &[(Mode::RiscV64, &[RiscVC])],
        (Arch::Riscv, _) => &[(Mode::RiscV32, &[RiscVC])],
        (Arch::Mips, true) if w.short => &[(Mode::Mips64, &[Micro])],
        (Arch::Mips, _) if w.short => &[(Mode::Mips32, &[Micro]), (Mode::Mips32R6, &[Micro])],
        (Arch::Mips, true) => &[(Mode::Mips64, &[])],
        (Arch::Mips, _) => &[(Mode::Mips32, &[]), (Mode::Mips32R6, &[]), (Mode::Mips2, &[])],
        (Arch::Ppc, true) => &[(Mode::Mode64, &[])],
        (Arch::Ppc, _) => &[(Mode::Mode32, &[]), (Mode::Mode64, &[])],
        (Arch::Sparc, true) => &[(Mode::V9, &[])],
        (Arch::Sparc, _) => &[(Mode::Default, &[]), (Mode::V9, &[])],
        (Arch::S390x, _) => &[(Mode::Default, &[])],
        (Arch::M68k, _) => &[(Mode::M68k040, &[]), (Mode::M68k020, &[]), (Mode::M68k000, &[])],
        (Arch::Tricore, _) => &[(Mode::TriCore162, &[])],
        (Arch::X86, _) => &[],
    }
}

fn open(w: Way) -> Option<Capstone> {
    use capstone::Arch as A;
    let (mode, extra) = modes(w).get(w.n as usize)?;
    let arch = match w.arch {
        Arch::X86 => return None,
        Arch::Arm64 => A::ARM64,
        Arch::Arm => A::ARM,
        Arch::Riscv => A::RISCV,
        Arch::Mips => A::MIPS,
        Arch::Ppc => A::PPC,
        Arch::Sparc => A::SPARC,
        Arch::S390x => A::SYSZ,
        Arch::M68k => A::M68K,
        Arch::Tricore => A::TRICORE,
    };
    let end = if w.big { Endian::Big } else { Endian::Little };
    Capstone::new_raw(arch, *mode, extra.iter().copied(), Some(end))
        .or_else(|_| Capstone::new_raw(arch, *mode, extra.iter().copied(), None))
        .ok()
}

fn capstone(r: &Regs, feat: u64, pc: u64, b: &[u8], len: Option<usize>) -> Option<(String, usize)> {
    let at = r.arch.code_at(pc);
    let big = match r.arch {
        // instructions are little-endian whatever the data are
        Arch::Arm64 | Arch::Riscv | Arch::Tricore => false,
        Arch::Arm => r.mode & pretend_core::arch::arm::kind::BE32 != 0,
        Arch::Sparc | Arch::S390x | Arch::M68k => true,
        _ => r.big(),
    };
    let short = matches!(r.arch, Arch::Arm | Arch::Mips) && pc & 1 != 0;
    let _ = feat;
    OPEN.with(|o| {
        let mut o = o.borrow_mut();
        let mut w = Way { arch: r.arch, n: 0, wide: r.bits == 64, big, short };
        while (w.n as usize) < modes(w).len() {
            if let Some(cs) = o.entry(w).or_insert_with(|| open(w)) {
                if let Ok(l) = cs.disasm_count(b, at, 1) {
                    if let Some(i) = l.iter().next().filter(|i| len.is_none_or(|n| n == i.len())) {
                        let (m, a) = (i.mnemonic().unwrap_or(""), i.op_str().unwrap_or(""));
                        return Some((if a.is_empty() { m.to_string() } else { format!("{m} {a}") }, i.len()));
                    }
                }
            }
            w.n += 1
        }
        None
    })
}

pub fn read(r: &Regs, feat: u64, pc: u64, b: &[u8]) -> Option<Insn> {
    if b.is_empty() {
        return None;
    }
    if r.arch == Arch::X86 {
        return x86(r.bits, feat, pc, b);
    }
    let t = tell(r, feat, pc, b)?;
    let len = t.len as usize;
    let text = match capstone(r, feat, pc, &b[..len], Some(len)) {
        Some((t, _)) => t,
        None => format!("[{}]", b[..len].iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")),
    };
    let text = match t.to {
        Some(to) if r.arch == Arch::Riscv => {
            let from = text.rfind([' ', ',']).map_or(0, |i| i + 1);
            let last = text[from..].trim_start_matches('-');
            if last.starts_with(|c: char| c.is_ascii_digit()) {
                format!("{}{to:#x}", &text[..from])
            } else {
                text
            }
        }
        _ => text,
    };
    Some(Insn { len, text, on: t.on, to: t.to, delayed: t.delayed, told: Some(t) })
}

pub fn foreign(r: &Regs, pc: u64, b: &[u8]) -> Option<String> {
    capstone(r, 0, pc, b, None).map(|x| x.0)
}

pub fn step(r: &Regs) -> usize {
    r.family().insn.0 as usize
}

pub fn x86_text(i: &iced_x86::Instruction) -> String {
    use iced_x86::{Formatter, Mnemonic, NasmFormatter, OpKind};
    let mut s = String::new();
    let mut f = NasmFormatter::new();
    f.options_mut().set_hex_prefix("0x");
    f.options_mut().set_hex_suffix("");
    f.options_mut().set_uppercase_hex(false);
    f.options_mut().set_branch_leading_zeros(false);
    f.options_mut().set_space_after_operand_separator(false);
    f.options_mut().set_rip_relative_addresses(false);
    let counted = matches!(
        i.mnemonic(),
        Mnemonic::Imul
            | Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::Cmp
            | Mnemonic::Mov
            | Mnemonic::Push
            | Mnemonic::Adc
            | Mnemonic::Sbb
    );
    let small = (0..i.op_count()).any(|k| {
        let v = match i.op_kind(k) {
            OpKind::Immediate32 | OpKind::Immediate8to32 => i.immediate(k) as i32 as i64,
            OpKind::Immediate32to64 | OpKind::Immediate8to64 | OpKind::Immediate64 => i.immediate(k) as i64,
            _ => 0,
        };
        (-0x1000..0).contains(&v)
    });
    f.options_mut().set_signed_immediate_operands(counted && small);
    f.format(i, &mut s);
    s
}

fn x86(bits: u32, feat: u64, pc: u64, b: &[u8]) -> Option<Insn> {
    use iced_x86::{Decoder, FlowControl as F};
    let i = Decoder::with_ip(bits, &b[..b.len().min(15)], pc, pretend_core::model::decoder(feat)).decode();
    if i.is_invalid() {
        return None;
    }
    let text = x86_text(&i);
    let on = match i.flow_control() {
        F::Next => On::Next,
        F::ConditionalBranch => On::Branch,
        F::UnconditionalBranch | F::IndirectBranch => On::Jump,
        F::Call | F::IndirectCall
            if matches!(i.mnemonic(), iced_x86::Mnemonic::Syscall | iced_x86::Mnemonic::Sysenter) =>
        {
            On::System
        }
        F::Call | F::IndirectCall => On::Call,
        F::Return => On::Ret,
        _ => On::System,
    };
    Some(Insn {
        len: i.len(),
        text,
        on,
        to: Some(i.near_branch_target()).filter(|t| *t != 0),
        delayed: false,
        told: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(name: &str, pc: u64, b: &[u8]) -> Option<Insn> {
        let k = pretend_core::arch::kinds::find(name)?;
        let mut r = Regs::default();
        k.start(&mut r);
        read(&r, 0, pc, b)
    }

    fn look(name: &str, pc: u64, b: &[u8]) -> (String, usize, On, Option<u64>) {
        let i = at(name, pc, b).unwrap_or_else(|| panic!("{name} knows {b:02x?} not"));
        (i.text, i.len, i.on, i.to)
    }

    #[test]
    fn x86() {
        assert_eq!(look("x64", 0x1000, &[0xe8, 1, 0, 0, 0]), ("call 0x1006".into(), 5, On::Call, Some(0x1006)));
        assert_eq!(look("x16", 0x100, &[0x74, 0xfe]).2, On::Branch);
        assert!(at("x64", 0, &[0x06]).is_none());
    }

    #[test]
    fn riscv() {
        assert_eq!(look("riscv64", 0x1000, &[0x05, 0x45]), ("c.li a0, 1".into(), 2, On::Next, None));
        assert_eq!(look("riscv64", 0x1000, &[0x82, 0x80]).2, On::Ret);
        assert_eq!(look("riscv64", 0x1000, &[0xef, 0, 0, 0x01]).3, Some(0x1010));
        assert_eq!(
            look("riscv64", 0x1000, &[0x63, 0x08, 0xb5, 0]),
            ("beq a0, a1, 0x1010".into(), 4, On::Branch, Some(0x1010))
        );
        assert_eq!(look("riscv64", 0x1000, &[0x13, 0x55, 0x75, 0x28]).1, 4);
        assert!(at("riscv64", 0x1000, &[0, 0]).is_none());
    }

    #[test]
    fn order_of_bytes() {
        for (name, pc, b, text, to) in [
            ("arm", 0x1000, 0x000000eb_u32, "bl #0x1008", Some(0x1008)),
            ("arm", 0x1000, 0x010081e2, "add r0, r1, #1", None),
            ("armbe", 0x1000, 0x010081e2, "add r0, r1, #1", None),
            ("armbe32", 0x1000, 0xe2810001, "add r0, r1, #1", None),
            ("armbe32", 0x1001, 0x1c480000, "adds r0, r1, #1", None),
            ("armbe32", 0x1001, 0xf000f802, "bl #0x1008", Some(0x1009)),
            ("armbe", 0x1001, 0x481c0000, "adds r0, r1, #1", None),
            ("cortexm", 0x1001, 0x00f002f8, "bl #0x1008", Some(0x1009)),
            ("arm64", 0x1000, 0x20040091, "add x0, x1, #1", None),
            ("arm64be", 0x1000, 0x20040091, "add x0, x1, #1", None),
            ("mips", 0x1000, 0x24020001, "addiu $v0, $zero, 1", None),
            ("mipsel", 0x1000, 0x01000224, "addiu $v0, $zero, 1", None),
            ("ppc", 0x1000, 0x38600001, "li r3, 1", None),
            ("ppc64el", 0x1000, 0x01006038, "li r3, 1", None),
            ("sparc", 0x1000, 0x90102001, "mov 1, %o0", None),
            ("s390x", 0x1000, 0xa7290001, "lghi %r2, 1", None),
            ("m68k", 0x1000, 0x70010000, "moveq #$1, d0", None),
            ("tricore", 0x1000, 0x7b100020, "movh d2, #1", None),
        ] {
            let i = look(name, pc, &b.to_be_bytes());
            assert_eq!((i.0.as_str(), i.3), (text, to), "{name}");
        }
    }
}
