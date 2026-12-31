//! The stubs through which a program calls functions of other files. Their form is fixed by
//! compilers and linkers and differs per processor.

use pretend_os::elf::{number, Elf};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum To {
    Slot(u64),
    Name(u64),
}

pub fn by_linker(name: &str) -> Option<&str> {
    let found = ["plt_pic32.", "plt_call32.", "plt_call."].iter().find_map(|k| name.split_once(k)).map(|p| p.1);
    let n = found.or_else(|| name.strip_prefix("__plt_"))?;
    Some(n.split(['+', '@']).next().unwrap()).filter(|n| !n.is_empty())
}

pub fn code(e: &Elf) -> (u16, bool) {
    (e.machine, e.big && e.machine != 183 && !(e.machine == 40 && e.flags & 0x80_0000 != 0))
}

pub fn one((machine, big): (u16, bool), toc: u64, c: &[u8], at: u64) -> Option<(To, u64)> {
    let w = |i: u64| number(c, big, 4 * i, 4).map_or(0, |v| v as u32);
    let low = |v: u32| v as i16 as i64 as u64;
    let high = |v: u32| (v << 16) as i32 as i64 as u64;
    let to = |at: u64, n: u64| Some((To::Slot(at), n));
    match machine {
        // ARM64: adrp x16 ; ldr x17, [x16, n]
        183 if w(0) & 0x9f00_001f == 0x9000_0010 && w(1) & 0xffc0_03ff == 0xf940_0211 => {
            let pages = (((w(0) >> 5 & 0x7_ffff) << 2 | w(0) >> 29 & 3) << 11) as i32 >> 11;
            to((at & !4095).wrapping_add_signed((pages as i64) << 12).wrapping_add((w(1) >> 10 & 0xfff) as u64 * 8), 16)
        }
        // ARM: add ip, pc, a ; add ip, ip, b ; ldr pc, [ip, c]!
        40 if w(0) & 0xffff_f000 == 0xe28f_c000 => {
            let part = |v: u32| (v & 0xff).rotate_right(v >> 7 & 30);
            let mut slot = (at as u32).wrapping_add(8).wrapping_add(part(w(0)));
            let mut i = 1;
            while i < 4 && w(i) & 0xffff_f000 == 0xe28c_c000 {
                slot = slot.wrapping_add(part(w(i)));
                i += 1
            }
            if w(i) & 0xffff_f000 != 0xe5bc_f000 {
                return None;
            }
            to(slot.wrapping_add(w(i) & 0xfff) as u64, 4 * i + 4)
        }
        // RISC-V: auipc t3, a ; ld t3, b(t3)
        243 if w(0) & 0xfff == 0xe17 && matches!(w(1) & 0xf_ffff, 0xe_3e03 | 0xe_2e03) => {
            to(at.wrapping_add_signed((w(0) & !0xfff) as i32 as i64 + (w(1) as i32 >> 20) as i64), 16)
        }
        // MIPS: the dynamic linker looks the function up by its number
        8 if matches!(w(0), 0x8f99_8010 | 0xdf99_8010)
            && w(1) >> 16 == 0x03e0
            && w(2) == 0x0320_f809
            && matches!(w(3) >> 16, 0x2418 | 0x3418 | 0x6418) =>
        {
            Some((To::Name((w(3) & 0xffff) as u64), 16))
        }
        // or lui t7, a ; lw t9, b(t7)
        8 if w(0) >> 16 == 0x3c0f && w(1) >> 16 == 0x8df9 => to(high(w(0)).wrapping_add(low(w(1))) & 0xffff_ffff, 16),
        // PowerPC: lis r11, a ; lwz r11, b(r11) ; mtctr r11 ; bctr
        20 if w(0) >> 16 == 0x3d60 && w(1) >> 16 == 0x816b && w(2) == 0x7d69_03a6 && w(3) == 0x4e80_0420 => {
            to(high(w(0)).wrapping_add(low(w(1))) & 0xffff_ffff, 16)
        }
        // std r2, 24(r1) ; addis r12, r2, a ; ld r12, b(r12), where some parts may be missing
        21 => {
            let mut slot = toc;
            for i in 0..3 {
                match w(i) {
                    0xf841_0018 | 0xf841_0028 => {}
                    v if matches!(v >> 16, 0x3d82 | 0x3d62) => slot = slot.wrapping_add(high(v)),
                    v if matches!(v >> 16, 0xe982 | 0xe98c | 0xe98b) && v & 3 == 0 => {
                        return to(slot.wrapping_add(low(v)), 4 * i + 12)
                    }
                    _ => return None,
                }
            }
            None
        }
        // s390x: larl r1, a ; lg r1, 0(r1) ; br r1
        22 if c.starts_with(&[0xc0, 0x10]) && c.get(6..14) == Some(&[0xe3, 0x10, 0x10, 0, 0, 4, 7, 0xf1]) => {
            let half = i32::from_be_bytes(c[2..6].try_into().unwrap());
            to(at.wrapping_add_signed(2 * half as i64), 32)
        }
        _ => None,
    }
}

pub fn all(e: &Elf, code: &[u8], at: u64, mut found: impl FnMut(To, u64, u64)) {
    let toc = e.sections.iter().find(|s| s.name == ".got").map_or(0, |s| s.addr.wrapping_add(0x8000));
    let step = if e.machine == 22 { 2 } else { 4 };
    let mut i = 0;
    while i < code.len() {
        let start = at.wrapping_add(i as u64);
        let Some((to, n)) = one(self::code(e), toc, &code[i..], start) else {
            i += step;
            continue;
        };
        match e.machine {
            // bti c
            183 if code[..i].ends_with(&0xd503_245fu32.to_le_bytes()) => found(to, start.wrapping_sub(4), n + 4),
            // Thumb code enters through bx pc
            40 if i >= 4 && code[i - 4..i - 2] == [0x78, 0x47] => {
                found(to, start.wrapping_sub(4), 4);
                found(to, start, n)
            }
            _ => found(to, start, n),
        }
        i += n as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_form() {
        let is = |machine, big: bool, w: &[u32], at, want| {
            let c: Vec<u8> = w.iter().flat_map(|v| if big { v.to_be_bytes() } else { v.to_le_bytes() }).collect();
            assert_eq!(one((machine, big), 0x2_8000, &c, at), want, "{machine} {w:x?}")
        };
        is(183, false, &[0xd000_00f0, 0xf946_4a11, 0x9132_4210, 0xd61f_0220], 0x1e10, Some((To::Slot(0x1_fc90), 16)));
        is(183, false, &[0xf0ff_fff0, 0xf940_0211], 0x5000, Some((To::Slot(0x4000), 16)));
        is(40, false, &[0xe28f_c600, 0xe28c_ca10, 0xe5bc_fabc], 0x400, Some((To::Slot(0x1_0ec4), 12)));
        is(243, false, &[0x0000_2e17, 0xff8e_3e03, 0x000e_0367, 0x13], 0x1000, Some((To::Slot(0x2ff8), 16)));
        is(8, true, &[0x8f99_8010, 0x03e0_7825, 0x0320_f809, 0x2418_036d], 0, Some((To::Name(0x36d), 16)));
        is(8, false, &[0xdf99_8010, 0x03e0_7825, 0x0320_f809, 0x6418_0012], 0, Some((To::Name(0x12), 16)));
        is(8, false, &[0x3c0f_0042, 0x8df9_fff0, 0x0320_0008, 0x25f8_fff0], 0, Some((To::Slot(0x41_fff0), 16)));
        is(20, true, &[0x3d60_0004, 0x816b_da78, 0x7d69_03a6, 0x4e80_0420], 0, Some((To::Slot(0x3_da78), 16)));
        is(21, false, &[0xf841_0018, 0x3d82_0001, 0xe98c_8010, 0x7d89_03a6], 0, Some((To::Slot(0x3_0010), 20)));
        is(21, false, &[0xf841_0018, 0xe982_8010, 0x7d89_03a6, 0x4e80_0420], 0, Some((To::Slot(0x2_0010), 16)));
        is(21, true, &[0xf841_0028, 0x3d62_0000, 0xe98b_0008, 0x7d89_03a6], 0, Some((To::Slot(0x2_8008), 20)));
        let s390 = [0xc0, 0x10, 0, 0, 0x17, 0x40, 0xe3, 0x10, 0x10, 0, 0, 4, 7, 0xf1];
        assert_eq!(one((22, true), 0, &s390, 0xe170), Some((To::Slot(0x1_0ff0), 32)));
        for m in [183, 40, 243, 8, 20, 21, 22] {
            assert_eq!((one((m, false), 0, &[], 0), one((m, true), 0, &[0; 16], 0)), (None, None))
        }
    }

    #[test]
    fn names_of_linkers() {
        assert_eq!(by_linker("00008000.got2.plt_pic32.fgets"), Some("fgets"));
        assert_eq!(by_linker("0000001b.plt_call.puts+0"), Some("puts"));
        assert_eq!(by_linker("__plt_strcspn"), Some("strcspn"));
        assert_eq!(by_linker("explain_plt"), None);
    }
}
