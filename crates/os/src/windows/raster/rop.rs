//! Ternary raster operations. The code is a truth table, indexed by 4 for the pattern, 2 for the
//! source and 1 for the destination.

pub const NOTHING: u8 = 0xaa;
pub const COPY: u8 = 0xcc;
pub const PATTERN: u8 = 0xf0;
pub const AND: u8 = 0x88;
pub const XOR: u8 = 0x66;

pub fn needs_pattern(r: u8) -> bool {
    r >> 4 != r & 15
}

pub fn needs_source(r: u8) -> bool {
    r >> 2 & 0x33 != r & 0x33
}

pub fn needs_goal(r: u8) -> bool {
    r >> 1 & 0x55 != r & 0x55
}

pub fn one(r: u8, p: u32, s: u32, d: u32) -> u32 {
    match r {
        COPY => s,
        PATTERN => p,
        0x5a => p ^ d,
        0x66 => s ^ d,
        0x88 => s & d,
        0xee => s | d,
        _ => {
            let bit = |i: u8| if r >> i & 1 != 0 { u32::MAX } else { 0 };
            let two = |i: u8| bit(i) & !d | bit(i + 1) & d;
            let low = two(0) & !s | two(2) & s;
            let high = two(4) & !s | two(6) & s;
            low & !p | high & p
        }
    }
}

pub fn row(r: u8, p: &[u32], s: &[u32], d: &mut [u32], all: u32) {
    let two =
        |a: &[u32], d: &mut [u32], f: fn(u32, u32) -> u32| d.iter_mut().zip(a).for_each(|(d, a)| *d = f(*a, *d) & all);
    match r {
        0 => d.fill(0),
        0xff => d.fill(all),
        COPY => d.copy_from_slice(s),
        PATTERN => d.copy_from_slice(p),
        0x55 => d.iter_mut().for_each(|d| *d = !*d & all),
        0x5a => two(p, d, |p, d| p ^ d),
        0x66 => two(s, d, |s, d| s ^ d),
        0x88 => two(s, d, |s, d| s & d),
        0xee => two(s, d, |s, d| s | d),
        _ => d.iter_mut().zip(p.iter().zip(s)).for_each(|(d, (p, s))| *d = one(r, *p, *s, *d) & all),
    }
}

/// The 16 pen modes, starting at `R2_BLACK`, as ternary codes with the pen as the pattern.
pub fn of_pen(rop2: u32) -> u8 {
    let r = (rop2.clamp(1, 16) - 1) as u8;
    r & 3 | (r & 3) << 2 | (r & 12) << 2 | (r & 12) << 4
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_the_names_say() {
        let (p, s, d) = (0b1111_0000, 0b1100_1100, 0b1010_1010);
        for r in 0..=255u8 {
            assert_eq!(one(r, p, s, d) as u8, r)
        }
        assert_eq!([needs_pattern(0xcc), needs_source(0xcc), needs_goal(0xcc)], [false, true, false]);
        assert_eq!([needs_pattern(0x5a), needs_source(0x5a), needs_goal(0x5a)], [true, false, true]);
        assert_eq!([1, 13, 7, 11, 16].map(of_pen), [0, 0xf0, 0x5a, 0xaa, 0xff]);
    }
}
