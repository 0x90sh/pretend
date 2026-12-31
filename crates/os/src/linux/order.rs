//! Byte order of numbers in program memory. All reads and writes of the layer go through this
//! module, which a test enforces.

use crate::machine::Machine;
use pretend_core::cpu::Fault;
use pretend_core::{Cpu, Regs};

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Order {
    big: bool,
}

pub trait Num: Copy {
    type Bytes;
    fn bytes(self, big: bool) -> Self::Bytes;
}

macro_rules! nums {
    ($($t:ident $n:literal)*) => {
        $(impl Num for $t {
            type Bytes = [u8; $n];
            fn bytes(self, big: bool) -> [u8; $n] {
                if big { self.to_be_bytes() } else { self.to_le_bytes() }
            }
        })*
        impl Order {
            $(pub fn $t(self, b: &[u8]) -> $t {
                let b = b[..$n].try_into().expect("as many as asked for");
                if self.big { $t::from_be_bytes(b) } else { $t::from_le_bytes(b) }
            })*
        }
    };
}

impl<T: Num> Num for &T {
    type Bytes = T::Bytes;
    fn bytes(self, big: bool) -> T::Bytes {
        (*self).bytes(big)
    }
}
nums!(u16 2 i16 2 u32 4 i32 4 u64 8 i64 8 u128 16);

#[derive(Clone, Copy)]
pub struct Cut([u8; 16], usize);
impl std::ops::Deref for Cut {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0[..self.1]
    }
}

impl IntoIterator for Cut {
    type Item = u8;
    type IntoIter = std::iter::Take<std::array::IntoIter<u8, 16>>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter().take(self.1)
    }
}

impl Order {
    pub const LITTLE: Order = Order { big: false };
    pub const BIG: Order = Order { big: true };
    pub fn by(r: &Regs) -> Order {
        Order { big: r.big() }
    }

    pub fn here(m: &Machine) -> Order {
        Self::by(&m.cpu.regs)
    }

    pub fn big(self) -> bool {
        self.big
    }

    pub fn of<T: Num>(self, v: T) -> T::Bytes {
        v.bytes(self.big)
    }

    pub fn cut(self, v: impl Into<u128>, n: usize) -> Cut {
        let v = v.into();
        Cut(if self.big { (v << (128 - 8 * n)).to_be_bytes() } else { v.to_le_bytes() }, n)
    }

    pub fn num(self, b: &[u8]) -> u128 {
        let mut v = [0; 16];
        if self.big {
            v[16 - b.len()..].copy_from_slice(b);
            return u128::from_be_bytes(v);
        }
        v[..b.len()].copy_from_slice(b);
        u128::from_le_bytes(v)
    }

    pub fn bits(self, v: u64, long: usize) -> [u8; 8] {
        self.of(if self.big && long == 4 { v.rotate_left(32) } else { v })
    }

    pub fn from_bits(self, b: &[u8], long: usize) -> u64 {
        let v = self.u64(b);
        if self.big && long == 4 {
            v.rotate_left(32)
        } else {
            v
        }
    }
}

pub trait Words {
    fn get_u16(&mut self, at: u64) -> Result<u16, Fault>;
    fn get_u32(&mut self, at: u64) -> Result<u32, Fault>;
    fn get_u64(&mut self, at: u64) -> Result<u64, Fault>;
    fn get_n(&mut self, at: u64, n: usize) -> Result<u64, Fault>;
    fn set_n(&mut self, at: u64, v: u64, n: usize) -> Result<(), Fault>;
    fn set_u32(&mut self, at: u64, v: u32) -> Result<(), Fault>;
    fn set_u64(&mut self, at: u64, v: u64) -> Result<(), Fault>;
}

impl Words for Cpu {
    fn get_u16(&mut self, at: u64) -> Result<u16, Fault> {
        self.get_n(at, 2).map(|v| v as u16)
    }

    fn get_u32(&mut self, at: u64) -> Result<u32, Fault> {
        self.get_n(at, 4).map(|v| v as u32)
    }

    fn get_u64(&mut self, at: u64) -> Result<u64, Fault> {
        self.get_n(at, 8)
    }

    fn get_n(&mut self, at: u64, n: usize) -> Result<u64, Fault> {
        let mut b = [0; 8];
        self.read(at, &mut b[..n]).map(|_| self.regs.number(&b[..n]))
    }

    fn set_n(&mut self, at: u64, v: u64, n: usize) -> Result<(), Fault> {
        self.write(at, &self.regs.bytes_of(v, n)[..n])
    }

    fn set_u32(&mut self, at: u64, v: u32) -> Result<(), Fault> {
        self.set_n(at, v as u64, 4)
    }

    fn set_u64(&mut self, at: u64, v: u64) -> Result<(), Fault> {
        self.set_n(at, v, 8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_orders() {
        let (l, b) = (Order::LITTLE, Order::BIG);
        assert_eq!((l.of(0x1234u16), b.of(0x1234u16)), ([0x34, 0x12], [0x12, 0x34]));
        assert_eq!(
            (&l.cut(0x1_2345_6789u64, 4)[..], &b.cut(0x1_2345_6789u64, 4)[..]),
            (&[0x89, 0x67, 0x45, 0x23][..], &[0x23, 0x45, 0x67, 0x89][..])
        );
        for o in [l, b] {
            assert_eq!((o.num(&o.cut(0xabcdefu64, 3)), o.u32(&o.of(77u32)), o.i64(&o.of(-5i64))), (0xabcdef, 77, -5));
            assert_eq!((o.from_bits(&o.bits(0x1_0000_0002, 4), 4), o.from_bits(&o.bits(6, 8), 8)), (0x1_0000_0002, 6));
        }
        assert_eq!((b.bits(1, 4), b.bits(1, 8)), ([0, 0, 0, 1, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0, 0, 1]));
    }

    #[test]
    fn nobody_else_does_it() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/linux");
        for f in std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()) {
            let name = f.file_name().unwrap().to_str().unwrap().to_string();
            let text = std::fs::read_to_string(&f).unwrap();
            for (i, l) in text.lines().enumerate() {
                let word = [
                    "le_bytes",
                    ".read_u16(",
                    ".read_u32(",
                    ".read_u64(",
                    ".read_n(",
                    ".write_n(",
                    ".write_u32(",
                    ".write_u64(",
                ]
                .iter()
                .find(|w| l.contains(**w));
                assert!(
                    word.is_none() || ["order.rs", "frame.rs"].contains(&&name[..]),
                    "{name}:{}: {}",
                    i + 1,
                    l.trim()
                )
            }
        }
    }
}
