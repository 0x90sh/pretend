//! Processor models by name, listed in `models.txt`; x86 has its own in [`crate::model`]. A model
//! only rejects missing instructions if the family has a feature bit for them.

use super::{arm, m68k, mips, ppc, riscv, sparc, tricore, Arch};
use crate::cpu::Cpu;
use std::sync::OnceLock;

pub struct Model {
    pub arch: Arch,
    pub bits: u32,
    pub name: &'static str,
    pub number: u64,
    pub feat: u64,
    pub mode: u16,
}

fn word(arch: Arch, w: &str) -> (u64, u16) {
    let feat = match (arch, w) {
        (Arch::Arm, "m") => return (0, arm::kind::M),
        (Arch::Arm, "v4") => arm::feat::NO_V5 | arm::feat::NO_V7,
        (Arch::Arm, "v6") => arm::feat::NO_V7,
        (Arch::Arm, "nofp") => arm::feat::NO_FP,
        (Arch::Arm, "regions") => arm::feat::REGIONS,
        (Arch::Mips, "r6") => mips::feat::R6,
        (Arch::Mips, "vr54") => mips::feat::VR54,
        (Arch::Mips, "fixed") => mips::feat::FIXED,
        (Arch::Mips, "2e") => mips::feat::LOONGSON_E,
        (Arch::Mips, "2f") => mips::feat::LOONGSON_F,
        (Arch::Ppc, "spe") => ppc::feat::SPE,
        (Arch::Ppc, "mac") => ppc::feat::MAC,
        (Arch::Ppc, "old") => ppc::feat::OLD,
        (Arch::Ppc, "soft") => ppc::feat::SOFT,
        (Arch::Ppc, "zones") => ppc::feat::ZONES,
        (Arch::Ppc, "440") => ppc::feat::E440,
        (Arch::Ppc, "mas") => ppc::feat::E500,
        (Arch::Ppc, "plain") => ppc::feat::NONE,
        (Arch::Ppc, "hashed") => ppc::feat::HASHED,
        (Arch::Sparc, "sun4v") => sparc::feat::SUN4V,
        _ => panic!("{w:?} in models.txt means nothing"),
    };
    (feat, 0)
}

fn all() -> &'static [Model] {
    static ALL: OnceLock<Vec<Model>> = OnceLock::new();
    ALL.get_or_init(|| {
        let (mut out, mut arch, mut bits) = (vec![], Arch::X86, 0);
        for line in include_str!("models.txt").lines().filter(|l| !l.starts_with('#')) {
            let mut words = line.split_whitespace();
            if !line.starts_with(' ') {
                (arch, bits) = Arch::by_name(words.next().unwrap()).expect("a processor");
            }
            for w in words {
                let mut parts = w.split(':');
                let first = parts.next().unwrap();
                let (name, number) =
                    first.split_once('=').map_or((first, 0), |(n, v)| (n, u64::from_str_radix(v, 16).unwrap()));
                let own = match arch {
                    Arch::M68k => m68k::MODELS,
                    Arch::Tricore => tricore::MODELS,
                    _ => &[],
                };
                let mut m = Model {
                    arch,
                    bits,
                    name,
                    number,
                    feat: own.iter().find(|x| x.0 == name).map_or(0, |x| x.1),
                    mode: 0,
                };
                for (f, mode) in parts.map(|w| word(arch, w)) {
                    m.feat |= f;
                    m.mode |= mode
                }
                out.push(m)
            }
        }
        out
    })
}

pub fn of(arch: Arch, bits: u32) -> &'static [Model] {
    let a = all();
    let here = |m: &Model| m.arch == arch && m.bits == bits;
    let from = a.iter().position(here).unwrap_or(a.len());
    &a[from..from + a[from..].iter().take_while(|m| here(m)).count()]
}

fn plain(s: &str) -> String {
    s.to_ascii_lowercase().replace(['-', '_', ' '], "")
}

fn place(list: &[Model], name: &str) -> Option<usize> {
    let n = plain(name);
    let n = if list.first().is_some_and(|m| m.arch == Arch::Arm64) {
        n.strip_prefix("cortex").unwrap_or(&n).to_string()
    } else {
        n
    };
    let version = |m: &Model| {
        plain(m.name)
            .strip_prefix(&n)
            .and_then(|r| r.strip_prefix('v'))
            .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
    };
    list.iter().position(|m| plain(m.name) == n).or_else(|| list.iter().rposition(version))
}

pub fn find(name: &str) -> Option<&'static Model> {
    let (mut found, mut rest) = (None, all());
    while let Some(first) = rest.first() {
        let list = of(first.arch, first.bits);
        if let Some(i) = place(list, name) {
            if found.is_some() {
                return None;
            }
            found = Some(&list[i])
        }
        rest = &rest[list.len()..]
    }
    found
}

pub fn names(arch: Arch, bits: u32) -> Vec<&'static str> {
    if arch == Arch::X86 {
        crate::model::MODELS.iter().map(|m| m.name).collect()
    } else {
        of(arch, bits).iter().map(|m| m.name).collect()
    }
}

impl Cpu {
    pub fn become_model(&mut self, name: &str) -> bool {
        if self.regs.arch == Arch::X86 {
            self.profile.set_model(name)
        } else {
            choose(self, name)
        }
    }

    pub fn model_name(&self) -> &'static str {
        if self.regs.arch == Arch::X86 {
            self.profile.model().name
        } else {
            chosen(self).map_or("", |m| m.name)
        }
    }
}

pub fn chosen(c: &Cpu) -> Option<&'static Model> {
    of(c.regs.arch, c.regs.bits).get((c.profile.model as usize).checked_sub(1)?)
}

fn choose(c: &mut Cpu, name: &str) -> bool {
    let list = of(c.regs.arch, c.regs.bits);
    let Some(i) = place(list, name) else { return false };
    let (m, r) = (&list[i], &mut c.regs);
    c.profile.model = i as u16 + 1;
    c.profile.feat = m.feat;
    if m.arch == Arch::Arm && (r.mode ^ m.mode) & arm::kind::M != 0 {
        let mode = r.mode & !arm::kind::M | m.mode;
        *r = crate::cpu::Regs { arch: r.arch, bits: r.bits, mode, fx: r.fx, ..Default::default() };
        (r.family().reset)(r)
    }
    let own = match (m.arch, m.bits) {
        (Arch::Arm, _) => "midr",
        (Arch::Arm64, _) => "midr_el1",
        (Arch::Mips, _) => "prid",
        (Arch::Ppc, _) => "pvr",
        (Arch::Sparc, 64) => "ver",
        (Arch::Sparc, _) => {
            sparc::known_as(r, m.number);
            return true;
        }
        (Arch::Riscv, _) => {
            riscv::known_as(r, m.number);
            return true;
        }
        (Arch::Tricore, _) => "cpu_id",
        _ => return true,
    };
    let s = r.family().slot(own).expect("a register with the number of the processor");
    r.write_slot(s, m.number as u128);
    true
}

#[cfg(test)]
mod tests {
    use super::super::kinds;
    use super::*;
    use crate::mem::Mem;

    #[test]
    fn who_they_are() {
        for m in all() {
            let k = kinds::all().filter_map(kinds::find).find(|k| k.arch == m.arch && k.bits == m.bits).unwrap();
            let mut c = Cpu::new(Mem::new());
            k.start(&mut c.regs);
            assert!(choose(&mut c, m.name) && chosen(&c).unwrap().name == m.name, "{}", m.name);
            let own = ["midr", "midr_el1", "prid", "pvr", "ver", "misa", "cpu_id"]
                .iter()
                .find_map(|n| c.regs.family().slot(n));
            let psr = |c: &Cpu| c.regs.read_slot(c.regs.family().slot("psr").unwrap()) as u64;
            match own {
                Some(s) => assert_eq!(c.regs.read_slot(s) as u64, m.number, "{}", m.name),
                None if m.arch == Arch::Sparc => assert_eq!(psr(&c) >> 24, m.number >> 24, "{}", m.name),
                None => {}
            }
        }
        assert_eq!(find("Cortex-M4").unwrap().mode, arm::kind::M);
        assert_eq!(
            (find("power9").unwrap().name, find("e500v2").unwrap().feat),
            ("power9_v2_0", ppc::feat::SPE | ppc::feat::E500)
        );
        assert!(find("max").is_none() && find("z80").is_none() && find("").is_none())
    }
}
