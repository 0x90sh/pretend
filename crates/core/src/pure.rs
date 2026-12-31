//! Pure functions of registers. Undefined flags follow Intel processors.

use crate::cpu::*;
use crate::ir::Pure;

fn pf(v: u64) -> u64 {
    ((v as u8).count_ones() as u64 & 1 ^ 1) << 2
}

fn zsp(v: u64, sz: u8) -> u64 {
    pf(v) | ((v & mask(sz) == 0) as u64) << 6 | (v >> (sz as u32 * 8 - 1) & 1) << 7
}

pub fn pure(p: Pure, sz: u8, a: u64, b: u64, c: u64, old: u64) -> (u64, u64) {
    let m = mask(sz);
    let bits = sz as u64 * 8;
    match p {
        Pure::Bsf | Pure::Bsr => {
            // b is the old destination, which is kept when the source is zero
            let s = a & m;
            if s == 0 {
                return (b, ZF | pf(0));
            }
            let v = if p == Pure::Bsf { s.trailing_zeros() as u64 } else { 63 - s.leading_zeros() as u64 };
            (v, pf(v))
        }
        Pure::Tzcnt | Pure::Lzcnt => {
            let s = a & m;
            let v = if s == 0 {
                bits
            } else if p == Pure::Tzcnt {
                s.trailing_zeros() as u64
            } else {
                s.leading_zeros() as u64 - (64 - bits)
            };
            (v, (s == 0) as u64 | ((v == 0) as u64) << 6)
        }
        Pure::Popcnt => ((a & m).count_ones() as u64, ((a & m == 0) as u64) << 6),
        Pure::Pdep => {
            let (mut v, mut k) = (0, 0);
            let mut left = b & m;
            while left != 0 {
                let bit = left & left.wrapping_neg();
                if a >> k & 1 == 1 {
                    v |= bit
                }
                k += 1;
                left ^= bit;
            }
            (v, old)
        }
        Pure::Pext => {
            let (mut v, mut k) = (0, 0);
            let mut left = b & m;
            while left != 0 {
                let bit = left & left.wrapping_neg();
                v |= ((a & bit != 0) as u64) << k;
                k += 1;
                left ^= bit;
            }
            (v, old)
        }
        Pure::Andn => {
            let v = !a & b & m;
            (v, zsp(v, sz) & !PF)
        }
        Pure::Blsi => {
            let s = a & m;
            let v = s & s.wrapping_neg();
            (v, zsp(v, sz) & !PF | (s != 0) as u64)
        }
        Pure::Blsmsk => {
            let s = a & m;
            let v = (s ^ s.wrapping_sub(1)) & m;
            (v, zsp(v, sz) & !PF | (s == 0) as u64)
        }
        Pure::Blsr => {
            let s = a & m;
            let v = s & s.wrapping_sub(1) & m;
            (v, zsp(v, sz) & !PF | (s == 0) as u64)
        }
        Pure::Bextr => {
            let (from, len) = (b & 0xff, b >> 8 & 0xff);
            let v = if from >= bits { 0 } else { (a & m) >> from };
            let v = if len >= 64 { v } else { v & ((1 << len) - 1) };
            (v, ((v == 0) as u64) << 6)
        }
        Pure::Bzhi => {
            let n = b & 0xff;
            let v = if n >= bits { a & m } else { a & ((1 << n) - 1) };
            (v, zsp(v, sz) & !PF | (n >= bits) as u64)
        }
        Pure::Crc32 => {
            let mut crc = a as u32;
            for i in 0..sz {
                crc ^= (b >> (8 * i) & 0xff) as u32;
                for _ in 0..8 {
                    crc = crc >> 1 ^ if crc & 1 == 1 { 0x82f6_3b78 } else { 0 }
                }
            }
            (crc as u64, old)
        }
        Pure::Shld | Pure::Shrd => {
            let n = c & if sz == 8 { 63 } else { 31 };
            let (a, b) = (a & m, b & m);
            if n == 0 {
                return (a, old);
            }
            let left = p == Pure::Shld;
            let (v, cf) = if sz == 2 {
                // a 16 bit double shift by more than 16 continues with the pair repeated
                let x = a as u128 | (b as u128) << 16 | (a as u128) << 32;
                if left {
                    let r = x << n;
                    ((r >> 32) as u64 & m, (r >> 48) as u64 & 1)
                } else {
                    ((x >> n) as u64 & m, (x >> (n - 1)) as u64 & 1)
                }
            } else if left {
                ((a << n | b >> (bits - n)) & m, a >> (bits - n) & 1)
            } else {
                ((a >> n | b << (bits - n)) & m, a >> (n - 1) & 1)
            };
            let top = |x: u64| x >> (bits - 1) & 1;
            let of = if left { top(a ^ a << 1) } else { top(a) ^ b & 1 };
            (v, zsp(v, sz) | cf | of << 11)
        }
        Pure::Adcx | Pure::Adox => {
            let bit = if p == Pure::Adcx { CF } else { OF };
            let cin = (old & bit != 0) as u128;
            let s = (a & m) as u128 + (b & m) as u128 + cin;
            (s as u64 & m, old & !bit | if s >> bits != 0 { bit } else { 0 })
        }
        Pure::Aaa | Pure::Aas => {
            let adjust = a & 15 > 9 || old & AF != 0;
            let mut v = a & 0xffff;
            if adjust {
                v = if p == Pure::Aaa { v + 0x106 } else { v.wrapping_sub(0x106) } & 0xffff
            }
            v &= 0xff0f;
            (v, if adjust { AF | CF } else { 0 } | zsp(v & 0xff, 1))
        }
        Pure::Aam => {
            let al = a & 0xff;
            let v = al.checked_div(b).unwrap_or(0) << 8 | al.checked_rem(b).unwrap_or(0);
            (v, zsp(v, 1))
        }
        Pure::Aad => {
            let (x, y) = (a & 0xff, (a >> 8 & 0xff).wrapping_mul(b) & 0xff);
            let v = x + y & 0xff;
            (v, flags_of(Fk::Add as u64 | 1 << 8, x, y, v))
        }
        Pure::Daa | Pure::Das => {
            let al = a & 0xff;
            let sub = p == Pure::Das;
            let (mut v, mut f) = (al, 0);
            if al & 15 > 9 || old & AF != 0 {
                let carry = if sub { al < 6 } else { al > 0xf9 };
                v = if sub { v.wrapping_sub(6) } else { v + 6 } & 0xff;
                f |= AF | (carry || old & CF != 0) as u64;
            }
            if al > 0x99 || old & CF != 0 {
                v = if sub { v.wrapping_sub(0x60) } else { v + 0x60 } & 0xff;
                f |= CF
            }
            (a & 0xff00 | v, f | zsp(v, 1))
        }
        Pure::LAST => unreachable!(),
    }
}
