//! Where a function takes its arguments from and what it leaves behind.

use crate::Ty;
use pretend_keep::Keep;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub enum Spot {
    /// General register by its number in the instruction set. The stack pointer is 4 on x86 and 31 on 64-bit ARM.
    Reg(u8),
    Vec(u8),
    /// Distance from the stack pointer at the entry of the callee, where the return address is at 0.
    Stack(i32),
    /// Register of the x87 stack by its distance from the top.
    St(u8),
    /// Mask register of AVX-512.
    Mask(u8),
    /// The control word of x87, 16 bits.
    Control,
    /// Control and status of the vector unit, 32 bits.
    Mxcsr,
    /// The status word of x87, 16 bits.
    Status,
    /// The arithmetic flags at their places in EFLAGS, as a 32-bit value.
    Flags,
}

/// A set of general, vector and mask registers. Of the vector registers up to 15 only the lowest 128 bits
/// count, because that is what a convention can keep, and of the others all.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default, Keep)]
pub struct RegSet {
    pub r: u32,
    pub v: u32,
    pub k: u8,
}

impl RegSet {
    /// Every register of x86 that a set can have, the stack pointer included.
    pub const X86: RegSet = RegSet { r: 0xffff, v: u32::MAX, k: u8::MAX };
    /// Those that came with AVX-512. No convention keeps them, and new code does not save them for a caller.
    pub const RARE: RegSet = RegSet { r: 0, v: 0xffff_0000, k: u8::MAX };

    /// General and vector registers, one bit for each.
    pub const fn new(r: u32, v: u32) -> RegSet {
        RegSet { r, v, k: 0 }
    }

    /// The set with one register. It is empty for a place that is none.
    pub const fn of(s: Spot) -> RegSet {
        match s {
            Spot::Reg(n) if n < 32 => RegSet { r: 1 << n, v: 0, k: 0 },
            Spot::Vec(n) if n < 32 => RegSet { r: 0, v: 1 << n, k: 0 },
            Spot::Mask(n) if n < 8 => RegSet { r: 0, v: 0, k: 1 << n },
            _ => RegSet { r: 0, v: 0, k: 0 },
        }
    }

    pub const fn is_empty(self) -> bool {
        self.r == 0 && self.v == 0 && self.k == 0
    }

    pub const fn has(self, s: Spot) -> bool {
        !self.both(RegSet::of(s)).is_empty()
    }

    pub const fn both(self, o: RegSet) -> RegSet {
        RegSet { r: self.r & o.r, v: self.v & o.v, k: self.k & o.k }
    }

    pub const fn either(self, o: RegSet) -> RegSet {
        RegSet { r: self.r | o.r, v: self.v | o.v, k: self.k | o.k }
    }

    pub const fn without(self, o: RegSet) -> RegSet {
        RegSet { r: self.r & !o.r, v: self.v & !o.v, k: self.k & !o.k }
    }

    pub fn add(&mut self, s: Spot) {
        *self = self.either(RegSet::of(s))
    }

    pub fn remove(&mut self, s: Spot) {
        *self = self.without(RegSet::of(s))
    }

    /// The registers by their numbers, general ones first and masks last.
    pub fn spots(self) -> impl Iterator<Item = Spot> {
        let all = (0..32).map(Spot::Reg).chain((0..32).map(Spot::Vec)).chain((0..8).map(Spot::Mask));
        all.filter(move |s| self.has(*s))
    }
}

impl FromIterator<Spot> for RegSet {
    fn from_iter<T: IntoIterator<Item = Spot>>(all: T) -> RegSet {
        all.into_iter().fold(RegSet::default(), |set, s| set.either(RegSet::of(s)))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub struct Part {
    pub at: Spot,
    pub ty: Ty,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Keep)]
pub struct Abi {
    pub params: Vec<Part>,
    pub rets: Vec<Part>,
    /// Registers with the same value after a call. The stack pointer is not listed.
    pub keeps: RegSet,
    /// Bytes of arguments that the callee removes from the stack.
    pub pops: u32,
    /// Takes more arguments than listed.
    pub more: bool,
    /// Nothing tells for sure how many bytes the callee removes, so `pops` is only an assumption. The
    /// caller must not depend on it.
    pub loose: bool,
}

pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;

/// The conventions that compilers use.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Conv {
    Win64,
    SysV64,
    Cdecl,
    Stdcall,
    Thiscall,
    Fastcall,
}

impl Conv {
    pub const fn keeps(self) -> RegSet {
        match self {
            Conv::Win64 => RegSet::new(0xf0e8, 0xffc0),
            Conv::SysV64 => RegSet::new(0xf028, 0),
            _ => RegSet::new(0xe8, 0),
        }
    }

    /// The registers for the first integer arguments.
    pub const fn regs(self) -> &'static [u8] {
        match self {
            Conv::Win64 => &[RCX, RDX, 8, 9],
            Conv::SysV64 => &[RDI, RSI, RDX, RCX, 8, 9],
            Conv::Thiscall => &[RCX],
            Conv::Fastcall => &[RCX, RDX],
            _ => &[],
        }
    }

    pub fn abi(self, params: &[Ty], ret: Option<Ty>) -> Abi {
        let vectors = match self {
            Conv::Win64 => 4,
            Conv::SysV64 => 8,
            _ => 0,
        };
        let word = if matches!(self, Conv::Win64 | Conv::SysV64) { 8 } else { 4 };
        let (mut ints, mut vecs, mut stack) = (0, 0, 0);
        let mut list = vec![];
        for (i, ty) in params.iter().enumerate() {
            if self == Conv::Win64 {
                (ints, vecs, stack) = (i, i, 8 * i as i32)
            }
            let at = if ty.is_int() && ints < self.regs().len() {
                ints += 1;
                Spot::Reg(self.regs()[ints - 1])
            } else if !ty.is_int() && vecs < vectors {
                vecs += 1;
                Spot::Vec(vecs as u8 - 1)
            } else {
                let size = (ty.bytes() as i32 + word - 1) / word * word;
                stack += size;
                Spot::Stack(word + stack - size)
            };
            list.push(Part { at, ty: *ty })
        }
        let rets = match ret {
            None => vec![],
            Some(Ty::I64) if !matches!(self, Conv::Win64 | Conv::SysV64) => {
                vec![Part { at: Spot::Reg(RAX), ty: Ty::I32 }, Part { at: Spot::Reg(RDX), ty: Ty::I32 }]
            }
            Some(ty) if ty.is_int() => vec![Part { at: Spot::Reg(RAX), ty }],
            // everything but 64-bit Windows and Linux returns numbers on the x87 stack
            Some(ty) if ty == Ty::F80 || ty.is_float() && !matches!(self, Conv::Win64 | Conv::SysV64) => {
                vec![Part { at: Spot::St(0), ty: Ty::F80 }]
            }
            Some(ty) => vec![Part { at: Spot::Vec(0), ty }],
        };
        let pops = if matches!(self, Conv::Stdcall | Conv::Thiscall | Conv::Fastcall) { stack as u32 } else { 0 };
        Abi { params: list, rets, keeps: self.keeps(), pops, ..Abi::default() }
    }
}

const NAMES64: [&str; 16] =
    ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

impl std::fmt::Display for Spot {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Spot::Reg(n @ 0..=15) => f.write_str(NAMES64[*n as usize]),
            Spot::Reg(n) => write!(f, "r{n}"),
            Spot::Vec(n) => write!(f, "xmm{n}"),
            Spot::Stack(n) => write!(f, "stack{n:+}"),
            Spot::St(n) => write!(f, "st{n}"),
            Spot::Mask(n) => write!(f, "k{n}"),
            Spot::Control => f.write_str("control"),
            Spot::Mxcsr => f.write_str("mxcsr"),
            Spot::Status => f.write_str("status"),
            Spot::Flags => f.write_str("flags"),
        }
    }
}

impl std::str::FromStr for Spot {
    type Err = ();
    fn from_str(s: &str) -> Result<Spot, ()> {
        if let Some(i) = NAMES64.iter().position(|n| *n == s) {
            return Ok(Spot::Reg(i as u8));
        }
        if let Some(n) = s.strip_prefix('r').and_then(|n| n.parse::<u8>().ok()).filter(|n| (16..32).contains(n)) {
            return Ok(Spot::Reg(n));
        }
        if let Some(n) = s.strip_prefix("xmm").and_then(|n| n.parse().ok()).filter(|n| *n < 32) {
            return Ok(Spot::Vec(n));
        }
        if let Some(n) = s.strip_prefix("stack").and_then(|n| n.parse().ok()) {
            return Ok(Spot::Stack(n));
        }
        let small = |p: &str| s.strip_prefix(p).and_then(|n| n.parse().ok()).filter(|n| *n < 8);
        if let Some(at) = small("st").map(Spot::St).or(small("k").map(Spot::Mask)) {
            return Ok(at);
        }
        match s {
            "flags" => Ok(Spot::Flags),
            "control" => Ok(Spot::Control),
            "mxcsr" => Ok(Spot::Mxcsr),
            "status" => Ok(Spot::Status),
            _ => Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_register_has_its_own_name_and_place_in_a_set() {
        let all: Vec<Spot> =
            (0..32).map(Spot::Reg).chain((0..32).map(Spot::Vec)).chain((0..8).map(Spot::Mask)).collect();
        for s in &all {
            assert_eq!(s.to_string().parse(), Ok(*s));
            assert_eq!(all.iter().copied().filter(|o| RegSet::of(*s).has(*o)).collect::<Vec<Spot>>(), [*s])
        }
        assert_eq!(all.iter().copied().collect::<RegSet>().spots().collect::<Vec<Spot>>(), all);
        assert_eq!("r32".parse::<Spot>(), Err(()));
        for s in [Spot::Reg(32), Spot::Vec(32), Spot::Mask(8), Spot::Stack(8), Spot::St(0), Spot::Flags] {
            assert!(RegSet::of(s).is_empty(), "{s}")
        }
    }

    #[test]
    fn sets_are_combined_for_every_kind_of_register() {
        let all = |l: &[Spot]| l.iter().copied().collect::<RegSet>();
        let (a, b) = ([Spot::Reg(3), Spot::Vec(20), Spot::Mask(1)], [Spot::Reg(3), Spot::Vec(21), Spot::Mask(1)]);
        assert_eq!(all(&a).both(all(&b)), all(&[Spot::Reg(3), Spot::Mask(1)]));
        assert_eq!(all(&a).either(all(&b)), all(&[Spot::Reg(3), Spot::Vec(20), Spot::Vec(21), Spot::Mask(1)]));
        assert_eq!(all(&a).without(all(&b)), all(&[Spot::Vec(20)]));
        let mut one = all(&a);
        one.remove(Spot::Vec(20));
        one.add(Spot::Mask(7));
        assert_eq!(one, all(&[Spot::Reg(3), Spot::Mask(1), Spot::Mask(7)]))
    }
}
