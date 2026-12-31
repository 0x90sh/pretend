use super::*;

/// Bit 8 of imm, above the immediate of the instruction: the lengths have 64 bits.
pub const WIDE: i64 = 0x100;

pub unsafe fn pcmpstr<const LENS: bool, const MASK: bool>(c: &mut Cpu, o: &Op) -> bool {
    let imm = o.imm as u32;
    let words = imm & 1 != 0;
    let n = if words { 8 } else { 16 };
    let read = |v: V| -> [i32; 16] {
        std::array::from_fn(|i| match imm & 3 {
            _ if i >= n => 0,
            0 => v.bytes()[i] as i32,
            2 => v.bytes()[i] as i8 as i32,
            k => {
                let w = (v.0[i / 4] >> (i % 4 * 16)) as u16;
                if k == 1 {
                    w as i32
                } else {
                    w as i16 as i32
                }
            }
        })
    };
    let (a, b) = (read(get(c, o.a)), read(get(c, o.b)));
    let len = |v: &[i32; 16], r: u8| {
        if LENS {
            let r = c.regs.r[r as usize];
            let r = if o.imm & WIDE != 0 { r as i64 } else { r as i32 as i64 };
            r.unsigned_abs().min(n as u64) as usize
        } else {
            v[..n].iter().position(|x| *x == 0).unwrap_or(n)
        }
    };
    let (la, lb) = (len(&a, reg::RAX), len(&b, reg::RDX));
    let all = (1u32 << n) - 1;
    let bits = |f: &dyn Fn(usize) -> bool, n: usize| (0..n).fold(0u32, |r, i| r | (f(i) as u32) << i);
    let found = match imm >> 2 & 3 {
        0 => bits(&|j| a[..la].contains(&b[j]), lb),
        1 => bits(&|j| a[..la & !1].chunks_exact(2).any(|r| r[0] <= b[j] && b[j] <= r[1]), lb),
        2 => bits(&|i| if i < la && i < lb { a[i] == b[i] } else { i >= la && i >= lb }, n),
        _ => bits(&|j| (0..la.min(n - j)).all(|i| j + i < lb && a[i] == b[j + i]), n),
    };
    let r = match imm >> 4 & 3 {
        1 => !found & all,
        3 => found ^ ((1u32 << lb) - 1),
        _ => found,
    };
    let last = imm & 0x40 != 0;
    if MASK {
        let mut v = V::default();
        if last {
            let w = 16 / n;
            for i in 0..16 {
                v.bytes_mut()[i] = ((r >> (i / w) & 1) as u8).wrapping_neg()
            }
        } else {
            v.0[0] = r as u64
        }
        put(c, o, v)
    } else {
        let i = match (r, last) {
            (0, _) => n as u32,
            (_, true) => 31 - r.leading_zeros(),
            _ => r.trailing_zeros(),
        };
        c.regs.r[o.d as usize] = i as u64
    }
    let f = (r != 0) as u64 * CF | (lb < n) as u64 * ZF | (la < n) as u64 * SF | (r & 1 != 0) as u64 * OF;
    c.regs.set_arith(f);
    false
}
