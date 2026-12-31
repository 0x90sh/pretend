//! Address space segments and the software-managed TLB, after "MIPS Architecture For Programrs",
//! volume III. Until the program clears ERL after a reset, addresses are not translated.

use super::cp0::*;
use super::*;
use crate::arch::tables::{Bad, Found, Walk};
use crate::mem::Why;

/// Flag for the exception code: no entry matched, which uses the separate refill handler.
pub const REFILL: u8 = 0x80;
pub const COUNT: usize = 64;

pub fn size(new: bool) -> u32 {
    if new {
        48
    } else {
        42
    }
}

pub fn writable(new: bool) -> u64 {
    3 << 62 | (1 << size(new)) - 1 & !0x1fff | NONE | ASID
}

const REAL: u32 = 36;
const ASID: u64 = 0xff;
const NONE: u64 = 1 << 10;
/// Bits of the page mask. An entry is stored as EntryHi, both EntryLo values and the compare mask,
/// which is 0 for unused entries.
const MASK: u64 = 0x1fff_e000;
const G: u64 = 1;
const V: u64 = 2;
const D: u64 = 4;
const XI: u64 = 1 << 62;
const RI: u64 = 1 << 63;

pub fn grain(c: &Cpu) -> u64 {
    c.regs.sys[PAGE_GRAIN] | if c.profile.feat & feat::R6 != 0 { 0xc800_0000 } else { 0 }
}

pub fn level(r: &Regs) -> u64 {
    let s = r.sys[STATUS];
    if s & (st::EXL | st::ERL) != 0 || r.sys[DDR] != 0 {
        0
    } else {
        (s & st::KSU) >> 3
    }
}

fn matches(e: &[u64; 4], at: u64, asid: u64) -> bool {
    e[3] != 0 && (e[0] ^ at) & e[3] == 0 && (e[1] & G != 0 || (e[0] ^ asid) & ASID == 0)
}

pub fn walk(c: &Cpu, at: u64, access: Option<Access>) -> Walk {
    let r = &c.regs;
    let (s, wide) = (r.sys[STATUS], r.bits == 64);
    let real = |real| Ok(Found { real, entry: 0, mark: None });
    let v = if wide { at } else { at as i32 as i64 as u64 };
    let at = if wide { at } else { at as u32 as u64 };
    let here = || c.mem.prot(at).is_some();
    let error = s & st::ERL != 0;
    if error && (v < 1 << 31 || here()) {
        return real(at);
    }
    let store = access == Some(Access::Write);
    let bad = |why, n: u8| Err(Bad(why, n));
    let wrong = || bad(Why::Refused, 4 + store as u8);
    let (level, short, fixed) = (level(r), v as i32 as i64 as u64 == v, c.profile.feat & feat::FIXED != 0);
    // the segment decides who may access it, and where it points if the TLB is not used
    let (who, to) = match (v >> 62, v as u32 >> 29) {
        (3, 4 | 5) if short => (0, Some(v & 0x1fff_ffff)),
        (3, 6) if short => (1, fixed.then_some(at)),
        (3, 7) if short => (0, fixed.then_some(at)),
        (2, _) => (0, Some(v & (1 << REAL) - 1)),
        (0, _) => (2, fixed.then(|| at + 0x4000_0000)),
        (1, _) => (1, None),
        _ => (0, None),
    };
    let size = if v >> 62 == 2 { REAL..59 } else { size(c.profile.feat & feat::R6 != 0)..62 };
    if !short && (s >> [7, 6, 5][who as usize] & 1 == 0 || v >> size.start & ((1 << size.len()) - 1) != 0)
        || level > who
    {
        return wrong();
    }
    if let Some(to) = to {
        return real(if who == 0 && here() { at } else { to });
    }
    let code = if store { 3 } else { 2 };
    let Some(e) = r.maps.all().iter().find(|e| matches(e, at, r.sys[ENTRY_HI])) else {
        return bad(Why::Missing, code | REFILL);
    };
    // an entry covers two pages, each half as large as the mask
    let half = (!e[3] & MASK | 0x1fff) + 1 >> 1;
    let lo = e[if at & half != 0 { 2 } else { 1 }];
    let found = Found { real: lo >> 6 << 12 & (1 << REAL) - 1 & !(half - 1) | at & (half - 1), entry: lo, mark: None };
    if lo & V == 0 {
        return bad(Why::Missing, code);
    }
    let own = |n| if grain(c) >> 27 & 1 == 1 { n } else { code };
    match access {
        Some(Access::Write) if lo & D == 0 => bad(Why::Refused, 1),
        Some(Access::Read) if lo & RI != 0 => bad(Why::Refused, own(19)),
        Some(Access::Run) if lo & XI != 0 => bad(Why::Refused, own(20)),
        _ => Ok(found),
    }
}

pub fn elsewhere(c: &mut Cpu, at: u64) -> bool {
    if c.regs.sys[MACHINE] == 0 || !walk(c, at, None).is_ok_and(|f| f.real != at && c.mem.prot(f.real).is_some()) {
        return false;
    }
    c.regs.mode |= mode::PAGED;
    c.flush();
    true
}

pub fn change(c: &mut Cpu, f: impl FnOnce(&mut Regs, u64)) {
    let what = |r: &Regs| {
        if r.mode & mode::PAGED == 0 {
            [0; 4]
        } else {
            [1 + level(r), r.sys[STATUS] & 0xe4, r.sys[ENTRY_HI] & ASID, r.sys[PAGE_GRAIN]]
        }
    };
    let old = what(&c.regs);
    f(&mut c.regs, c.icount);
    let new = what(&c.regs);
    if old[1..] != new[1..] || (old[0] == 0) != (new[0] == 0) {
        c.flush()
    } else if old[0] < new[0] {
        c.empty()
    }
}

pub unsafe fn tlb(c: &mut Cpu, o: &Op) -> bool {
    let (r, new) = (&mut c.regs, c.profile.feat & feat::R6 != 0);
    let index = r.sys[INDEX] as usize % COUNT;
    match o.imm {
        8 => {
            let at = r.sys[ENTRY_HI];
            r.sys[INDEX] =
                r.maps.all().iter().position(|e| matches(e, at, at)).map_or(r.sys[INDEX] | 1 << 31, |i| i as u64);
            return false;
        }
        1 => {
            let e = r.maps.get(index);
            change(c, |r, _| {
                let new = if e[3] == 0 { [NONE, 0, 0, 0] } else { [e[0], e[1], e[2], !e[3] & MASK] };
                [r.sys[ENTRY_HI], r.sys[ENTRY_LO], r.sys[ENTRY_LO + 8], r.sys[PAGE_MASK]] = new
            });
            return false;
        }
        3 | 4 => {
            let asid = r.sys[ENTRY_HI];
            for i in 0..r.maps.all().len() {
                let e = r.maps.get(i);
                if o.imm == 4 || e[1] & G == 0 && (e[0] ^ asid) & ASID == 0 {
                    r.maps.set(i, [0; 4])
                }
            }
        }
        n => {
            let i = if n == 6 { random(r, c.icount) as usize } else { index };
            let (hi, mask) = (r.sys[ENTRY_HI], r.sys[PAGE_MASK] & MASK);
            let (a, b) = (r.sys[ENTRY_LO], r.sys[ENTRY_LO + 8]);
            // an entry is only global if both halves are, and bits below the page size read as 0
            let one = |lo: u64| lo & !(mask >> 13 << 6 | G) | a & b & G;
            let page = writable(new) & !0x1fff & !mask;
            r.maps.set(i, if hi & NONE != 0 { [0; 4] } else { [hi, one(a), one(b), page] })
        }
    }
    if c.paged() {
        c.flush()
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::handler::{self, What};
    use crate::arch::tables::{walk as ask, Who};
    use crate::cpu::Exit;
    use crate::mem::{Mem, R, W, X};

    const READ: Access = Access::Read;
    const WRITE: Access = Access::Write;
    const RUN: Access = Access::Run;

    fn machine(bits: u32, feat: u64, code: &[u32]) -> Box<Cpu> {
        let mut m = Mem::new();
        m.wide = true;
        m.map_zero(0, 0x10_0000, R | W | X);
        let mut c = Cpu::new(m);
        c.regs = Regs { arch: Arch::Mips, bits, mode: mode::KERNEL | mode::BIG, ..Default::default() };
        (FAMILY.reset)(&mut c.regs);
        c.profile.feat = feat;
        for at in (0..0x10_0000u64).step_by(0x1000) {
            c.poke(at + 0x10, &(0xaa00_0000 | at as u32).to_be_bytes());
        }
        put(&mut c, 0x1000, code);
        c.regs.pc = kseg0(bits) + 0x1000;
        c
    }

    fn put(c: &mut Cpu, at: u64, code: &[u32]) {
        c.poke_real(at, &code.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<_>>());
    }

    fn kseg0(bits: u32) -> u64 {
        if bits == 64 {
            0xffff_ffff_8000_0000
        } else {
            0x8000_0000
        }
    }

    fn r(c: &mut Cpu, i: u8) -> &mut u64 {
        &mut c.regs.r[gpr(i) as usize]
    }

    fn begin(c: &mut Cpu, status: u64) {
        change(c, |r, _| {
            r.sys[STATUS] = status;
            sync(r)
        })
    }

    fn enter(c: &mut Cpu, i: usize, hi: u64, lo: [u64; 2], mask: u64) {
        let s = &mut c.regs.sys;
        (s[INDEX], s[ENTRY_HI], s[ENTRY_LO], s[ENTRY_LO + 8], s[PAGE_MASK]) = (i as u64, hi, lo[0], lo[1], mask);
        unsafe { tlb(c, &Op { imm: 2, ..Op::new(K::Big, 8, ZERO, ZERO, ZERO) }) };
    }

    fn go(c: &Cpu, at: u64, a: Access) -> Result<u64, u8> {
        ask(c, at, Some(a), Who::Now).map(|f| f.real).map_err(|b| b.1)
    }

    #[test]
    fn parts_at_the_start() {
        for bits in [32, 64] {
            let mut c = machine(bits, 0, &[0x8c82_0000, 0x8ca3_0000, 0xd]);
            c.regs.pc = 0x1000;
            (*r(&mut c, 4), *r(&mut c, 5)) = (0x5010, kseg0(bits) + 0x2000_0000 + 0x6010);
            assert_eq!(c.run(1), Exit::Limit);
            assert!(!c.paged());
            assert_eq!(c.run(9), Exit::Int(3));
            assert_eq!((*r(&mut c, 2) as u32, *r(&mut c, 3) as u32, c.paged()), (0xaa00_5000, 0xaa00_6000, true));
            let mut c = machine(bits, 0, &[0x8c82_0000, 0xd]);
            c.map(kseg0(bits) + 0x5000, 0x1000, R | W, crate::mem::Back::Zero, 0, 0, 0);
            *r(&mut c, 4) = kseg0(bits) + 0x5010;
            assert_eq!(c.run(9), Exit::Int(3));
            assert_eq!(*r(&mut c, 2), 0)
        }
        let mut c = machine(32, 0, &[0x8c82_0000, 0xd]);
        c.regs = Regs { arch: Arch::Mips, bits: 32, mode: mode::BIG, pc: 0x1000, ..Default::default() };
        (FAMILY.reset)(&mut c.regs);
        *r(&mut c, 4) = 0x8000_5010;
        assert!(matches!(c.run(9), Exit::Fault(Fault::Page { why: Why::Unmapped, .. })));
    }

    #[test]
    fn entries() {
        let mut c = machine(32, 0, &[]);
        begin(&mut c, 0);
        c.regs.sys[PAGE_GRAIN] = 3 << 30;
        enter(&mut c, 5, 0x40_2007, [5 << 6 | D | V, 6 << 6 | V | RI | XI], 0);
        assert_eq!([READ, WRITE, RUN].map(|a| go(&c, 0x40_2123, a)), [Ok(0x5123); 3]);
        assert_eq!([READ, WRITE, RUN].map(|a| go(&c, 0x40_3000, a)), [Err(2), Err(1), Err(2)]);
        c.regs.sys[PAGE_GRAIN] |= 1 << 27;
        assert_eq!([READ, RUN].map(|a| go(&c, 0x40_3000, a)), [Err(19), Err(20)]);
        assert_eq!([READ, WRITE].map(|a| go(&c, 0x40_4000, a)), [Err(2 | REFILL), Err(3 | REFILL)]);
        c.regs.sys[ENTRY_HI] = 8;
        assert_eq!(go(&c, 0x40_2000, READ), Err(2 | REFILL));
        enter(&mut c, 6, 0x40_2007, [G, 7 << 6 | V | G], 0);
        c.regs.sys[ENTRY_HI] = 8;
        assert_eq!((go(&c, 0x40_2000, WRITE), go(&c, 0x40_3004, READ)), (Err(3), Ok(0x7004)));
        enter(&mut c, 0, 0xc010_0008, [0x20 << 6 | V, 0x30 << 6 | V], 0x1_e000);
        assert_eq!((go(&c, 0xc010_abcd, READ), go(&c, 0xc011_abcd, READ)), (Ok(0x2_abcd), Ok(0x3_abcd)));
    }

    #[test]
    fn who_may() {
        let all = [Ok(0x5000); 3];
        for (status, want) in [
            (0, all),
            (1 << 3, [Ok(0x5000), Err(4), Ok(0x5000)]),
            (2 << 3, [Ok(0x5000), Err(4), Err(4)]),
            (2 << 3 | st::EXL, all),
        ] {
            let mut c = machine(32, 0, &[]);
            begin(&mut c, status);
            enter(&mut c, 0, 0x40_0000, [5 << 6 | V | G; 2], 0);
            enter(&mut c, 1, 0xc000_0000, [5 << 6 | V | G; 2], 0);
            assert_eq!([0x40_0000, 0x8000_5000, 0xc000_0000].map(|at| go(&c, at, READ)), want, "{status:#x}")
        }
    }

    #[test]
    fn long_addresses() {
        let mut c = machine(64, 0, &[]);
        begin(&mut c, 0);
        enter(&mut c, 0, 3 << 62 | 0x12_3456_6000, [5 << 6 | V | G; 2], 0);
        enter(&mut c, 1, 0xffff_ffff_c000_0000, [6 << 6 | V | G; 2], 0);
        let ask =
            |c: &Cpu| [3 << 62 | 0x12_3456_6000, 9 << 60 | 0x5000, 0xffff_ffff_c000_0000].map(|at| go(c, at, READ));
        assert_eq!(ask(&c), [Err(4), Err(4), Ok(0x6000)]);
        begin(&mut c, 1 << 7);
        assert_eq!(ask(&c), [Ok(0x5000), Ok(0x5000), Ok(0x6000)]);
        assert_eq!([3 << 62 | 1 << 45, 9 << 60 | 1 << 36].map(|at| go(&c, at, WRITE)), [Err(5); 2])
    }

    #[test]
    fn instructions() {
        let run = |c: &mut Cpu, w: u32| {
            put(c, 0x1000, &[w, 0xd]);
            c.regs.pc = 0x8000_1000;
            assert_eq!(c.run(c.icount + 9), Exit::Int(3), "{w:#x}")
        };
        let mut c = machine(32, 0, &[]);
        enter(&mut c, 9, 0x40_2007, [5 << 6 | V | G, 6 << 6 | V], 0);
        run(&mut c, 0x4200_0008);
        assert_eq!(c.regs.sys[INDEX], 9);
        c.regs.sys[ENTRY_HI] = 0x40_2008;
        run(&mut c, 0x4200_0008);
        assert_eq!(c.regs.sys[INDEX], 1 << 31 | 9);
        run(&mut c, 0x4200_0001);
        let s = &c.regs.sys;
        assert_eq!([s[ENTRY_HI], s[ENTRY_LO], s[ENTRY_LO + 8], s[PAGE_MASK]], [0x40_2007, 5 << 6 | V, 6 << 6 | V, 0]);
        c.regs.sys[WIRED] = 62;
        c.regs.sys[ENTRY_HI] = 0x80_2008;
        run(&mut c, 0x4200_0006);
        assert!(c.regs.maps.all()[62..].iter().any(|e| e[0] == 0x80_2008));
        let used = |c: &Cpu| c.regs.maps.all().iter().filter(|e| e[3] != 0).count();
        run(&mut c, 0x4200_0003);
        assert_eq!((used(&c), c.regs.maps.get(9)[3] != 0), (1, true));
        run(&mut c, 0x4200_0004);
        assert_eq!(used(&c), 0);
        let mut c = machine(32, feat::FIXED, &[0x4200_0002]);
        assert_eq!(c.run(9), Exit::Fault(Fault::Invalid));
        begin(&mut c, 0);
        assert_eq!((go(&c, 0x1234, READ), go(&c, 0xc000_1234, READ)), (Ok(0x4000_1234), Ok(0xc000_1234)))
    }

    #[test]
    fn handlers() {
        const BD: u64 = 1 << 31;
        for bits in [32, 64] {
            let mut c = machine(bits, 0, &[0x1000_0002, 0x8c82_0000]);
            begin(&mut c, 0);
            *r(&mut c, 4) = 0x1234_5678;
            let e = c.run(9);
            let Exit::Fault(f @ Fault::Page { why: Why::Missing, .. }) = e else { panic!("{e:?}") };
            assert!(handler::ready(&mut c, What::Fault(f)));
            let from = c.regs.at();
            handler::enter(&mut c, What::Fault(f), from).unwrap();
            let s = &c.regs.sys;
            assert_eq!((c.regs.pc, s[EPC] as u32, s[CAUSE]), (kseg0(bits), 0x8000_1000, BD | 2 << 2));
            assert_eq!(
                (s[BAD_ADDRESS], s[ENTRY_HI], s[CONTEXT], s[STATUS]),
                (0x1234_5678, 0x1234_4000, 0x9_1a20, st::EXL)
            );
            put(&mut c, 0, &[0x4200_0006, 0x4200_0018]);
            put(&mut c, 0x100c, &[0xd]);
            put(&mut c, 0x5678, &[77]);
            (c.regs.sys[ENTRY_LO], c.regs.sys[ENTRY_LO + 8]) = (0, 5 << 6 | V);
            c.regs.sys[ENTRY_HI] = 0x1234_4000;
            assert_eq!(c.run(20), Exit::Int(3));
            assert_eq!((*r(&mut c, 2), c.regs.sys[STATUS]), (77, 0));
            assert!(!handler::listens(&c.regs, 5));
            begin(&mut c, st::IE | 1 << 13);
            let pc = c.regs.pc;
            handler::enter(&mut c, What::Line(5), pc).unwrap();
            assert_eq!((c.regs.pc, c.regs.sys[EPC], c.regs.sys[CAUSE] & 0xff7c), (kseg0(bits) + 0x180, pc, 1 << 13));
            assert!(!handler::listens(&c.regs, 5));
        }
        let mut c = machine(32, 0, &[0xcc02_fc44, 0]);
        begin(&mut c, 0);
        (c.regs.pc, *r(&mut c, 4)) = (0x8000_1001, 0x40_0000);
        let e = c.run(9);
        let Exit::Fault(f) = e else { panic!("{e:?}") };
        let from = c.regs.at();
        handler::enter(&mut c, What::Fault(f), from).unwrap();
        assert_eq!((c.regs.sys[EPC], c.regs.sys[CAUSE], c.regs.pc), (0x8000_1001, BD | 2 << 2, 0x8000_0000));
    }
}
