//! Floating point numbers: parsing and printing them, guessing whether bytes hold one, and where
//! functions of each processor take and return them.

use crate::expr;
use crate::timeline::Edit;
use pretend_core::arch::Arch;
use pretend_core::cpu::{Cpu, Regs, F80};

pub fn read(s: &str) -> Option<(f64, u8)> {
    let (t, n) = match s.split_once(':') {
        Some(("f64", t)) => (t, 8),
        Some(("f32", t)) => (t, 4),
        _ => (s, 8),
    };
    let digit = t.trim_start_matches(['-', '+']).starts_with(|c: char| c.is_ascii_digit());
    let named = t.len() < s.len();
    let good = named || digit && t.contains(['.', 'e']);
    Some((t.parse().ok().filter(|_| good)?, n))
}

pub fn bits(x: f64, size: u8) -> u64 {
    if size == 4 {
        (x as f32).to_bits() as u64
    } else {
        x.to_bits()
    }
}

pub fn from_bits(v: u64, size: u8) -> f64 {
    if size == 4 {
        f32::from_bits(v as u32) as f64
    } else {
        f64::from_bits(v)
    }
}

pub fn show(x: f64, size: u8) -> String {
    if size == 4 {
        format!("{:?}", x as f32)
    } else {
        format!("{x:?}")
    }
}

pub fn likely(v: u64, size: u8) -> bool {
    let x = from_bits(v, size).abs();
    let text = v.to_le_bytes()[..size as usize].iter().all(|b| (0x20..0x7f).contains(b));
    let (least, most) = if size == 4 { (1e-4, 1e7) } else { (1e-9, 1e15) };
    !text && x > least && x < most
}

pub fn all_in(b: &[u8], big: bool) -> Option<(Vec<f64>, u8)> {
    [8u8, 4].into_iter().find_map(|n| {
        let parts = b.chunks_exact(n as usize);
        if b.len() < n as usize || !parts.remainder().is_empty() {
            return None;
        }
        let v: Vec<u64> =
            parts.map(|c| if big { c.iter().fold(0, |v, b| v << 8 | *b as u64) } else { expr::num(c) }).collect();
        (likely(v[0], n) && v.iter().all(|v| *v == 0 || likely(*v, n)))
            .then(|| (v.iter().map(|v| from_bits(*v, n)).collect(), n))
    })
}

pub fn list(v: &[f64], size: u8) -> String {
    let n = v.iter().rposition(|x| *x != 0.0).map_or(1, |i| i + 1);
    v[..n].iter().take(8).map(|x| show(*x, size)).collect::<Vec<_>>().join(", ")
}

pub fn beside(b: &[u8], big: bool) -> String {
    all_in(b, big).map_or(String::new(), |(v, n)| format!("   {}", list(&v, n)))
}

pub fn of_x87(x: F80) -> f64 {
    let e = (x.se & 0x7fff) as i32 - 16383 - 63;
    let v = if x.se & 0x7fff == 0x7fff {
        if x.m << 1 == 0 {
            f64::INFINITY
        } else {
            f64::NAN
        }
    } else {
        x.m as f64 * 2f64.powi(e / 2) * 2f64.powi(e - e / 2)
    };
    if x.se >> 15 == 1 {
        -v
    } else {
        v
    }
}

pub struct Way {
    names: Vec<String>,
    apart: bool,
    taken: u32,
    came: (usize, usize),
}

impl Way {
    pub fn of(r: &Regs, windows: bool, go: bool, soft: bool) -> Way {
        let named = |p: &str, l: &mut dyn Iterator<Item = u32>| l.map(|i| format!("{p}{i}")).collect::<Vec<_>>();
        let (names, apart) = match (r.arch, r.bits) {
            _ if soft => (vec![], false),
            (Arch::X86, 64) if go => (named("xmm", &mut (0..15)), true),
            (Arch::X86, 64) => (named("xmm", &mut (0..if windows { 4 } else { 8 })), !windows),
            (Arch::Arm64 | Arch::Arm, _) => (named("d", &mut (0..8)), true),
            (Arch::Riscv, _) => (named("fa", &mut (0..8)), true),
            (Arch::Mips, 64) => (named("f", &mut (12..20)), false),
            // only for arguments that come before any integer argument
            (Arch::Mips, _) => (named("f", &mut (12..15).step_by(2)), false),
            (Arch::Ppc, 32) => (named("f", &mut (1..9)), true),
            (Arch::Ppc, _) => (named("f", &mut (1..14)), false),
            (Arch::S390x, _) => (named("f", &mut (0..7).step_by(2)), true),
            (Arch::Sparc, 64) => (named("d", &mut (0..31).step_by(2)), false),
            _ => (vec![], false),
        };
        Way { names, apart, taken: 0, came: (0, 0) }
    }

    pub fn other(&mut self) {
        self.came.1 += 1
    }

    pub fn put(&mut self, r: &Regs, x: f64, size: u8, words: &mut Vec<u64>) -> Result<Vec<Edit>, String> {
        let v = bits(x, size);
        let (reals, all) = (self.came.0, self.came.1);
        self.came = (reals + 1, all + 1);
        let mut name = match (r.arch, r.bits) {
            // single-precision arguments fill the gaps left by doubles
            (Arch::Arm, _) if !self.names.is_empty() => {
                let (n, step) = if size == 4 { (1, 1) } else { (3, 2) };
                let k = (0..16).step_by(step).find(|k| self.taken >> k & n == 0);
                self.taken |= k.map_or(0, |k| n << k);
                k.map(|k| if size == 4 { format!("s{k}") } else { format!("d{}", k / 2) })
            }
            (Arch::Mips, 32) if reals != all => None,
            (Arch::Ppc, _) => self.names.get(reals).cloned(),
            _ => self.names.get(if self.apart { reals } else { all }).cloned(),
        };
        if self.apart && name.is_none() {
            return Err(format!(
                "at most {} floating-point arguments are supported, as many as fit into registers",
                self.names.len()
            ));
        }
        if !self.apart {
            match (r.bits, size) {
                (64, _) | (_, 4) => words.push(v),
                _ => {
                    if matches!(r.arch, Arch::Arm | Arch::Mips | Arch::Tricore) && words.len() % 2 == 1 {
                        words.push(0)
                    }
                    let (low, high) = (v as u32 as u64, v >> 32);
                    words.extend(if r.big() { [high, low] } else { [low, high] })
                }
            }
        }
        let v = match r.arch {
            Arch::Ppc => bits(x, 8),
            Arch::Riscv if size == 4 => v | !0 << 32,
            Arch::S390x if size == 4 => v << 32,
            _ => v,
        };
        if r.arch == Arch::X86 {
            let i = name.take().and_then(|n| n[3..].parse().ok());
            return Ok(i.map(|i| Edit::Vec(i, 0, [v.to_le_bytes(), [0; 8]].concat())).into_iter().collect());
        }
        let mut e: Vec<Edit> = name.iter().map(|n| Edit::Named(n.clone(), v)).collect();
        if r.arch == Arch::Mips && r.bits == 32 && size == 8 && !e.is_empty() {
            e.insert(0, Edit::Named(format!("f{}", 13 + 2 * reals), v >> 32))
        }
        Ok(e)
    }

    pub fn count(&self) -> u64 {
        if self.apart {
            self.came.0 as u64
        } else {
            0
        }
    }
}

pub fn result(c: &Cpu, soft: bool) -> Option<(String, u64)> {
    let r = &c.regs;
    let name = match (r.arch, r.bits) {
        (Arch::X86, 64) => return Some(("xmm0".into(), expr::num(&r.v[0].bytes()[..8]))),
        (Arch::X86, _) => {
            let x = r.x87;
            let k = x.top as usize & 7;
            return (x.used >> k & 1 == 1).then(|| ("st0".into(), of_x87(x.st[k]).to_bits()));
        }
        _ if soft => return None,
        (Arch::M68k, _) => {
            let v = r.read_slot(r.family().slot("fp0")?);
            let v = of_x87(F80 { m: v as u64, se: (v >> 64) as u16, ..Default::default() }).to_bits();
            // most compilers return in d0 and d1 instead
            return likely(v, 8).then(|| ("fp0".into(), v));
        }
        (Arch::Arm64 | Arch::Arm | Arch::Sparc, _) => "d0",
        (Arch::Riscv, _) => "fa0",
        (Arch::Ppc, _) => "f1",
        (Arch::Mips | Arch::S390x, _) => "f0",
        _ => return None,
    };
    let one = |n: &str| Some(r.read_slot(r.family().slot(n)?) as u64);
    let v = one(name)?;
    let pair = r.arch == Arch::Mips && r.bits == 32 && v >> 32 == 0;
    Some((name.into(), if pair { v | one("f1")? << 32 } else { v }))
}

pub fn in_two(r: &Regs, soft: bool, sizes: &[u8]) -> Option<(f64, u8)> {
    if sizes.is_empty() || !soft && !matches!((r.arch, r.bits), (Arch::M68k | Arch::Tricore, _) | (Arch::Mips, 32)) {
        return None;
    }
    let i = r.family().ret as usize;
    let (a, b) = (r.r[i] as u32 as u64, r.r[i + 1] as u32 as u64);
    let (v, n) = match () {
        _ if sizes.iter().all(|n| *n == 4) => (a, 4),
        _ if r.bits == 64 => (r.r[i], 8),
        _ if r.big() => (a << 32 | b, 8),
        _ => (b << 32 | a, 8),
    };
    (likely(v, n) || soft && v == 0).then(|| (from_bits(v, n), n))
}

pub fn told(r: &Regs, v: u64, sizes: &[u8]) -> Option<(f64, u8)> {
    let short = !sizes.is_empty() && sizes.iter().all(|n| *n == 4);
    if v == 0 {
        return sizes.first().map(|n| (0.0, if short { *n } else { 8 }));
    }
    let half = match r.arch {
        Arch::S390x | Arch::Sparc if v as u32 == 0 || short => Some(v >> 32),
        Arch::Riscv if v >> 32 == 0xffff_ffff => Some(v as u32 as u64),
        Arch::Riscv | Arch::Ppc | Arch::S390x | Arch::Sparc | Arch::M68k => None,
        Arch::X86 if r.bits == 32 => None,
        _ => (v >> 32 == 0 || short).then_some(v as u32 as u64),
    };
    let half = half.filter(|h| likely(*h, 4) || short).map(|h| (from_bits(h, 4), 4));
    let x = f64::from_bits(v);
    let long = likely(v, 8).then_some((x, if short && x as f32 as f64 == x { 4 } else { 8 }));
    if short {
        half.or(long)
    } else {
        long.or(half)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_a_floating_point_number() {
        let good = [
            ("32.0", (32.0, 8)),
            ("-1.5", (-1.5, 8)),
            ("1e-3", (0.001, 8)),
            ("f32:32", (32.0, 4)),
            ("f64:-7", (-7.0, 8)),
        ];
        good.iter().for_each(|(s, x)| assert_eq!(read(s), Some(*x), "{s}"));
        for s in ["32", "0x10", "f64:0x1000", "f64:rsp+8", "eax", "1.2.3", "e5"] {
            assert_eq!(read(s), None, "{s}")
        }
        assert_eq!(all_in(&[592.463f64.to_le_bytes(), [0; 8]].concat(), false), Some((vec![592.463, 0.0], 8)));
        assert_eq!(all_in(&1.5f32.to_be_bytes(), true), Some((vec![1.5], 4)));
        for b in
            [*b"KT-35B  ", 5u64.to_le_bytes(), 0x7fff_1234_5678u64.to_le_bytes(), 0xa4ab40u64.to_le_bytes(), [0; 8]]
        {
            assert_eq!(all_in(&b, false), None, "{b:?}")
        }
    }
}
