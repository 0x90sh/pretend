//! Memory protection unit of the Cortex-R, chapter B5 of the ARMv7-A/R manual (DDI 0406C): 16
//! regions with access rights and no address translation.

use super::sys::*;
use crate::arch::tables::{Bad, Found, Walk, Who};
use crate::cpu::{Access, Cpu, Regs};
use crate::mem::Why;

const COUNT: u64 = 16;
pub const NUMBER: usize = 192;
const REGIONS: usize = NUMBER + 1;
pub const TYPE: u64 = COUNT << 8;

pub fn place(r: &Regs, m: u32, op2: u32) -> Option<(usize, u32)> {
    let at = REGIONS + 3 * r.sys[NUMBER] as usize;
    Some(match (m, op2) {
        (1, 0) => (at, !31),
        (1, 2) => (at + 1, 0xff3f),
        (1, 4) => (at + 2, 0x173f),
        (2, 0) => (NUMBER, COUNT as u32 - 1),
        _ => return None,
    })
}

/// All enabled regions as base, size in bits, disabled subregions and rights. The highest number
/// comes first because it takes priority.
fn regions(r: &Regs) -> impl Iterator<Item = (u64, u32, u64, u64)> + '_ {
    (0..COUNT as usize).rev().filter_map(|i| {
        let s = &r.sys;
        let (base, size, rights) = (s[REGIONS + 3 * i], s[REGIONS + 3 * i + 1], s[REGIONS + 3 * i + 2]);
        let bits = (size >> 1 & 31) as u32 + 1;
        // the manual leaves a misaligned base undefined, here such a region is ignored
        (size & 1 == 1 && bits >= 5 && base & ((1 << bits) - 1) == 0).then_some((
            base >> bits,
            bits,
            if bits >= 8 { size >> 8 } else { 0 },
            rights,
        ))
    })
}

pub fn walk(c: &Cpu, at: u64, access: Option<Access>, who: Who) -> Walk {
    let (r, at) = (&c.regs, at as u32 as u64);
    let (found, control) = (Ok(Found { real: at, entry: 0, mark: None }), word(r, SCTLR_AT));
    let Some(access) = access else { return found };
    let user = who == Who::User || r.sys[CTRL] & 31 == 0x10;
    let Some((.., rights)) = regions(r)
        .find(|(base, bits, out, _)| at >> bits == *base && (*bits < 8 || out >> (at >> (bits - 3) & 7) & 1 == 0))
    else {
        // without a matching region the access faults, unless SCTLR.BR enables the background map
        // for privileged code
        let runs = at < 0x8000_0000 || at >= 0xf000_0000 && control >> 13 & 1 == 1;
        return if user || control >> 17 & 1 == 0 {
            Err(Bad(Why::Missing, 0))
        } else if access == Access::Run && !runs {
            Err(Bad(Why::Refused, 13))
        } else {
            found
        };
    };
    let (system, program) = match rights >> 8 & 7 {
        1 => (2, 0),
        2 => (2, 1),
        3 => (2, 2),
        5 => (1, 0),
        6 => (1, 1),
        _ => (0, 0),
    };
    let (may, need) = (if user { program } else { system }, if access == Access::Write { 2 } else { 1 });
    if may < need || access == Access::Run && rights >> 12 & 1 == 1 {
        Err(Bad(Why::Refused, 13))
    } else {
        found
    }
}

pub fn uneven(r: &Regs, at: u64) -> bool {
    regions(r)
        .any(|(base, bits, out, _)| (bits < 12 || bits < 15 && out != 0) && (base << bits ^ at) >> bits.max(12) == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::tables::place;
    use crate::arch::{mode, Arch};
    use crate::cpu::Fault;
    use crate::mem::{Mem, R, W, X};
    use Access::{Read, Run, Write};

    const ALL: u32 = 3 << 8;

    fn on(control: u32, list: &[(u32, u32, u32, u32)]) -> Box<Cpu> {
        let mut m = Mem::new();
        m.map_zero(0, 0x10_0000, R | W | X);
        let mut c = Cpu::new(m);
        c.regs = Regs { arch: Arch::Arm, bits: 32, mode: mode::KERNEL, ..Default::default() };
        (c.regs.family().reset)(&mut c.regs);
        assert!(c.become_model("cortex_r5"));
        for (i, (base, bits, out, rights)) in list.iter().enumerate() {
            for (m, op2, v) in
                [(2, 0, i as u32), (1, 0, *base), (1, 2, out << 8 | (bits - 1) << 1 | 1), (1, 4, *rights)]
            {
                let (at, may) = super::place(&c.regs, m, op2).unwrap();
                c.regs.sys[at] = (v & may) as u64
            }
        }
        c.regs.sys[SCTLR_AT] = (control | 1) as u64;
        paging(&mut c.regs);
        assert!(c.paged());
        c
    }

    fn why(c: &mut Cpu, at: u64, access: Access, who: Who) -> Option<u8> {
        walk(c, at, Some(access), who).err().map(|b| b.1)
    }

    #[test]
    fn rights_of_a_region() {
        for (ap, system, program) in
            [(0, 0, 0), (1, 2, 0), (2, 2, 1), (3, 2, 2), (4, 0, 0), (5, 1, 0), (6, 1, 1), (7, 0, 0)]
        {
            for (who, may) in [(Who::Now, system), (Who::User, program)] {
                let mut c = on(0, &[(0x5000, 12, 0, ap << 8), (0x6000, 12, 0, ap << 8 | 0x1000)]);
                let bad = |ok| if ok { None } else { Some(13) };
                assert_eq!(why(&mut c, 0x5123, Read, who), bad(may > 0), "{ap}");
                assert_eq!(why(&mut c, 0x5123, Run, who), bad(may > 0), "{ap}");
                assert_eq!(why(&mut c, 0x5123, Write, who), bad(may > 1), "{ap}");
                assert_eq!(why(&mut c, 0x6123, Read, who), bad(may > 0), "{ap}");
                assert_eq!(why(&mut c, 0x6123, Run, who), Some(13), "{ap}")
            }
        }
    }

    #[test]
    fn the_highest_number_counts() {
        let mut c = on(0, &[(0, 32, 0, ALL), (0x5100, 8, 2, 5 << 8), (0x5200, 5, 0, 0)]);
        for (at, want) in [
            (0x50ff, None),
            (0x5100, Some(13)),
            (0x511f, Some(13)),
            (0x5120, None),
            (0x5140, Some(13)),
            (0x51ff, Some(13)),
            (0x5200, Some(13)),
            (0x5220, None),
        ] {
            assert_eq!(why(&mut c, at, Write, Who::Now), want, "{at:x}")
        }
        assert!(uneven(&c.regs, 0x5fff) && !uneven(&c.regs, 0x6000));
        let mut c = on(0, &[(0x5100, 12, 0, ALL), (0x6000, 4, 0, ALL)]);
        assert_eq!((why(&mut c, 0x5100, Read, Who::Now), why(&mut c, 0x6000, Read, Who::Now)), (Some(0), Some(0)));
        assert!(!uneven(&c.regs, 0x5000) && !uneven(&c.regs, 0x6000))
    }

    #[test]
    fn memory_without_a_region() {
        assert_eq!(why(&mut on(0, &[]), 0x5000, Read, Who::Now), Some(0));
        let mut c = on(1 << 17, &[]);
        for (at, access, want) in [
            (0x5000, Run, None),
            (0x9000_0000, Write, None),
            (0x9000_0000, Run, Some(13)),
            (0xffff_0000, Run, Some(13)),
        ] {
            assert_eq!(why(&mut c, at, access, Who::Now), want, "{at:x}")
        }
        assert_eq!(why(&mut c, 0x5000, Read, Who::User), Some(0));
        assert_eq!(why(&mut on(1 << 17 | 1 << 13, &[]), 0xffff_0000, Run, Who::Now), None);
        c.regs.sys[SCTLR_AT] = 0;
        paging(&mut c.regs);
        assert!(!c.paged())
    }

    #[test]
    fn an_access_over_a_border() {
        let mut c = on(0, &[(0x5000, 12, 0, ALL), (0x5100, 5, 0, 5 << 8), (0x5200, 5, 0, 0)]);
        let bad = |at, access| Err(Fault::Page { at, access, why: Why::Refused });
        let mut b = [0; 64];
        assert_eq!(c.read(0x50f0, &mut b), Ok(()));
        assert_eq!(c.read(0x51f0, &mut b), bad(0x5200, Read));
        assert_eq!(c.write(0x50f0, &[1; 32]), bad(0x5100, Write));
        assert_eq!(c.read(0x50f0, &mut b[..1]).map(|_| b[0]), Ok(0));
        assert_eq!(c.fetch(0x51f0, &mut b), Ok(16));
        assert_eq!(c.fetch(0x5204, &mut b).map(|_| ()), bad(0x5204, Run));
        assert_eq!(place(&mut c, 0x6000, Read), Err(Fault::Page { at: 0x6000, access: Read, why: Why::Missing }))
    }

    #[test]
    fn registers_of_the_regions() {
        let mut c = on(0, &[]);
        let code: [u32; 10] = [
            0xee060f12, 0xee061f11, 0xee062f51, 0xee063f91, 0xee164f12, 0xee165f11, 0xee166f51, 0xee167f91, 0xee108f90,
            0xe7f000f0,
        ];
        c.regs.sys[SCTLR_AT] = 0;
        paging(&mut c.regs);
        code.iter().enumerate().for_each(|(i, w)| c.write(0x1000 + 4 * i as u64, &w.to_le_bytes()).unwrap());
        c.regs.r[..4].copy_from_slice(&[0x17, 0x1234_567f, 0xffff_ffff, 0xffff_ffff]);
        c.regs.pc = 0x1000;
        c.run(100);
        assert_eq!(c.regs.r[4..9], [7, 0x1234_5660, 0xff3f, 0x173f, 0x1000]);
        assert_eq!(regions(&c.regs).count(), 0, "a base inside of 4 GB")
    }
}
