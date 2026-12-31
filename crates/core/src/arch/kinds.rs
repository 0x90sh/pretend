//! Processors by name, with their byte order and other fixed properties.

use super::{arm, mode, models, Arch};
use crate::cpu::{Cpu, Regs};
use crate::model::{can, Has};

#[derive(Clone, Copy)]
pub struct Kind {
    pub name: &'static str,
    pub arch: Arch,
    pub bits: u32,
    /// Bits of `Regs::mode`, including kernel privileges, which programs under an operating system
    /// do not get.
    pub mode: u16,
    pub feat: u64,
    pub model: Option<&'static str>,
}

const K: u16 = mode::KERNEL;
const B: u16 = mode::KERNEL | mode::BIG;
const fn kind(name: &'static str, arch: Arch, bits: u32, mode: u16) -> Kind {
    Kind { name, arch, bits, mode, feat: 0, model: None }
}

static KINDS: [Kind; 24] = [
    kind("x64", Arch::X86, 64, K),
    kind("x86", Arch::X86, 32, K),
    kind("x16", Arch::X86, 16, K),
    kind("arm64", Arch::Arm64, 64, K),
    kind("arm64be", Arch::Arm64, 64, B),
    kind("arm", Arch::Arm, 32, K),
    kind("armbe", Arch::Arm, 32, B),
    kind("armbe32", Arch::Arm, 32, B | arm::kind::BE32),
    kind("cortexm", Arch::Arm, 32, K | arm::kind::M),
    kind("riscv64", Arch::Riscv, 64, K),
    kind("riscv32", Arch::Riscv, 32, K),
    kind("mips", Arch::Mips, 32, B),
    kind("mipsel", Arch::Mips, 32, K),
    kind("mips64", Arch::Mips, 64, B),
    kind("mips64el", Arch::Mips, 64, K),
    kind("ppc", Arch::Ppc, 32, B),
    kind("ppcel", Arch::Ppc, 32, K),
    kind("ppc64", Arch::Ppc, 64, B),
    kind("ppc64el", Arch::Ppc, 64, K),
    kind("sparc", Arch::Sparc, 32, B),
    kind("sparc64", Arch::Sparc, 64, B),
    kind("s390x", Arch::S390x, 64, B),
    kind("m68k", Arch::M68k, 32, B),
    kind("tricore", Arch::Tricore, 32, K),
];

fn there() -> impl Iterator<Item = &'static Kind> {
    KINDS.iter().filter(|k| k.arch == Arch::X86 || k.arch.family().is_some())
}

pub fn all() -> impl Iterator<Item = &'static str> {
    there().map(|k| k.name)
}

impl Kind {
    pub fn machine(&self) -> Option<u16> {
        Some(match (self.arch, self.bits) {
            (Arch::X86, 64) => 62,
            (Arch::X86, 32) => 3,
            (Arch::Arm64, _) => 183,
            (Arch::Arm, _) => 40,
            (Arch::Riscv, _) => 243,
            (Arch::Mips, _) => 8,
            (Arch::Ppc, 32) => 20,
            (Arch::Ppc, _) => 21,
            (Arch::Sparc, 32) => 2,
            (Arch::Sparc, _) => 43,
            (Arch::S390x, _) => 22,
            (Arch::M68k, _) => 4,
            (Arch::Tricore, _) => 44,
            _ => return None,
        })
    }

    pub fn begin(&self, c: &mut Cpu) {
        self.start(&mut c.regs);
        c.profile.feat |= self.feat;
        if let Some(m) = self.model {
            c.become_model(m);
        }
    }

    pub fn start(&self, r: &mut Regs) {
        self.start_in(r, self.mode)
    }

    pub fn start_below(&self, r: &mut Regs) {
        self.start_in(r, self.mode & !mode::KERNEL)
    }

    fn start_in(&self, r: &mut Regs, mode: u16) {
        r.arch = self.arch;
        r.bits = self.bits;
        r.mode = mode;
        r.fx = 2;
        (self.arch.names().unwrap().reset)(r);
        r.mode |= mode
    }
}

pub fn find(name: &str) -> Option<Kind> {
    let n = name.to_ascii_lowercase().replace(['-', '_'], "");
    let n = match n.as_str() {
        "amd64" | "x8664" => "x64",
        "i386" | "i686" | "ia32" | "x8632" => "x86",
        "8086" | "x8616" | "i8086" => "x16",
        "aarch64" | "armv8" => "arm64",
        "aarch64be" => "arm64be",
        "arm32" | "armv7" | "armel" | "thumb" => "arm",
        "thumbm" | "armm" | "mclass" => "cortexm",
        "armeb" | "thumbeb" => "armbe",
        "rv64" | "riscv" => "riscv64",
        "rv32" => "riscv32",
        "mipsbe" | "mips32" | "mipseb" => "mips",
        "mipsle" | "mips32el" => "mipsel",
        "mips64be" => "mips64",
        "mips64le" => "mips64el",
        "powerpc" | "ppc32" | "ppcbe" => "ppc",
        "ppcle" | "powerpcle" => "ppcel",
        "powerpc64" | "ppc64be" => "ppc64",
        "ppc64le" | "powerpc64le" => "ppc64el",
        "sparcv8" | "sparc32" => "sparc",
        "sparcv9" => "sparc64",
        "s390" | "z" | "zarch" => "s390x",
        "68k" => "m68k",
        n => n,
    };
    if let Some(k) = there().find(|k| k.name == n) {
        return Some(*k);
    }
    let one = |arch, bits, mode, m| {
        there()
            .find(|k| (k.arch, k.bits, k.mode & arm::kind::M) == (arch, bits, mode))
            .map(|k| Kind { model: Some(m), ..*k })
    };
    if let Some(m) = crate::model::find(n) {
        return one(Arch::X86, if m.has() == 0 || can(m.has(), Has::Lm) { 64 } else { 32 }, 0, m.name);
    }
    let m = models::find(n).or_else(|| models::find(&format!("m{n}")))?;
    one(m.arch, m.bits, m.mode, m.name)
}

pub fn name(arch: Arch, bits: u32) -> &'static str {
    there().find(|k| k.arch == arch && k.bits == bits).map_or("?", |k| k.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn by_name() {
        let f = |n| find(n).map(|k| (k.name, k.model));
        assert_eq!(f("AArch64"), Some(("arm64", None)));
        assert_eq!(f("Cortex-M4"), Some(("cortexm", Some("cortex_m4"))));
        assert_eq!(f("cortex-a53"), Some(("arm64", Some("a53"))));
        assert_eq!(f("68040"), Some(("m68k", Some("m68040"))));
        assert_eq!(f("tc27x"), Some(("tricore", Some("tc27x"))));
        assert_eq!((f("haswell"), f("486")), (Some(("x64", Some("haswell"))), Some(("x86", Some("486")))));
        assert_eq!(f("power9"), Some(("ppc64", Some("power9_v2_0"))));
        assert_eq!((f("z80"), f("max"), f("")), (None, None, None))
    }
}
