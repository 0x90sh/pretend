//! 32-bit address translation: BATs, segments and the hashed page table, and the software-loaded
//! TLBs of the 603 and 745x. The tables are read whenever the engine does not know a page yet, so
//! stale TLB entries are not modeled.

use super::*;
use crate::arch::tables::{entry, forget, Bad, Found, Walk};
use crate::mem::Why;

/// Kind of the fault, combined with the bit of DSISR, SRR1 or ESR that reports it, counted from the
/// top.
pub const STORAGE: u8 = 0;
pub const SEGMENT: u8 = 1 << 6;
pub const MISS: u8 = 2 << 6;
pub const NO_ENTRY: u8 = 3 << 6;
pub const NOTHING: u8 = 1;
pub const NO_CODE: u8 = 3;
pub const RIGHTS: u8 = 4;
const DEVICE: u8 = 5;
pub const NO_BIT: u8 = 63;

pub const IR: u64 = 1 << 5;
pub const DR: u64 = 1 << 4;
const STEN: u64 = 1 << 26;
const XAEN: u64 = 1 << 17;
const V: u64 = 1 << 31;
const H: u64 = 1 << 6;
const R: u64 = 1 << 8;
const C: u64 = 1 << 7;

pub fn own(r: &Regs, n: u16) -> u64 {
    place(n, r.bits == 64).map_or(0, |p| r.sys[p])
}

pub fn put(r: &mut Regs, n: u16, v: u64) {
    if let Some(p) = place(n, r.bits == 64) {
        r.sys[p] = v
    }
}

pub fn unit(c: &Cpu) -> u64 {
    c.profile.feat & feat::UNIT
}

pub fn real(real: u64) -> Walk {
    Ok(Found { real, entry: 0, mark: None })
}

pub fn refused(n: u8) -> Walk {
    Err(Bad(Why::Refused, n))
}

pub fn walk(c: &Cpu, at: u64, access: Option<Access>) -> Walk {
    let r = &c.regs;
    let on = r.sys[MSR_AT] & if access == Some(Access::Run) { IR } else { DR } != 0;
    match unit(c) {
        feat::E440 | feat::E500 if r.sys[ON] != 0 => entries::walk(c, at, access, on),
        feat::E440 | feat::E500 | feat::NONE => real(at),
        _ if r.bits == 64 && on => server::walk(c, at, access),
        _ if r.bits == 64 => real(at & !(15 << 60)),
        _ if !on => real(at),
        feat::ZONES => entries::zones(c, at, access),
        _ => classic(c, at as u32 as u64, access),
    }
}

fn may(key: bool, pp: u64, store: bool) -> bool {
    match (key, pp & 3) {
        (true, 0) => false,
        (_, 3) | (true, 1) => !store,
        _ => true,
    }
}

fn high(c: &Cpu, lo: u64) -> u64 {
    if c.profile.feat == 0 && own(&c.regs, 1008) & XAEN != 0 {
        (lo & 0xe00) << 24 | (lo & 4) << 30
    } else {
        0
    }
}

fn block(c: &Cpu, at: u64, run: bool, user: bool) -> Option<(u64, bool, u64)> {
    let r = &c.regs;
    let words = |n: u16| (own(r, n), own(r, n + 1));
    let found = |hi: u64, lo: u64, inside: u64| {
        ((hi ^ at) & 0xfffe_0000 & !inside == 0).then_some(lo & 0xfffe_0000 & !inside | at & inside)
    };
    if c.profile.feat & feat::OLD != 0 {
        // the 601 keeps the size in the lower word and shares the BATs between code and data
        return (0..4).map(|i| words(528 + 2 * i)).filter(|w| w.1 >> 6 & 1 == 1).find_map(|(hi, lo)| {
            let key = hi >> if user { 2 } else { 3 } & 1 == 1;
            found(hi, lo, (lo & 0x3f) << 17 | 0x1_ffff).map(|to| (to, key, hi))
        });
    }
    let first = if run { [528, 560] } else { [536, 568] };
    let all = (0..8).map(|i| words(first[i / 4] + 2 * (i as u16 % 4)));
    all.filter(|w| w.0 >> !user as u32 & 1 == 1)
        .find_map(|(hi, lo)| found(hi, lo, (hi & 0x1ffc) << 15 | 0x1_ffff).map(|to| (to | high(c, lo), true, lo)))
}

pub fn groups(r: &Regs, at: u64) -> ([u64; 2], u64) {
    let (vsid, page, table) = (r.sys[SEGS + (at >> 28) as usize] & 0xff_ffff, at >> 12 & 0xffff, own(r, 25));
    let hash = vsid & 0x7_ffff ^ page;
    let group = |h: u64| table & 0xffff_0000 | (h >> 10 & table & 0x1ff) << 16 | (h & 0x3ff) << 6;
    ([group(hash), group(!hash)], V | vsid << 7 | page >> 10)
}

pub fn sets(c: &Cpu) -> u64 {
    match unit(c) {
        feat::SOFT => 32,
        _ if c.profile.feat == 0 && c.regs.bits == 32 && own(&c.regs, 1008) & STEN != 0 => 64,
        _ => 0,
    }
}

fn number(at: u64, sets: u64, way: u64, run: bool) -> usize {
    ((at >> 12 & (sets - 1)) | way << 6 | (run as u64) << 7) as usize
}

fn classic(c: &Cpu, at: u64, access: Option<Access>) -> Walk {
    let r = &c.regs;
    let (user, run, store) = (r.mode & mode::KERNEL == 0, access == Some(Access::Run), access == Some(Access::Write));
    if let Some((to, key, pp)) = block(c, at, run, user) {
        return if access.is_none() || may(key, pp, store) { real(to) } else { refused(RIGHTS) };
    }
    let segment = r.sys[SEGS + (at >> 28) as usize];
    if segment >> 31 == 1 {
        // a direct-store segment, of which only bus unit ID 7fh refers to memory
        return match segment >> 20 & 0x1ff {
            0x7f => real((segment & 15) << 28 | at & 0xfff_ffff),
            _ => refused(if run { NO_CODE } else { DEVICE }),
        };
    }
    let code = c.profile.feat & feat::OLD != 0;
    if run && segment >> 28 & 1 == 1 && !code {
        return refused(NO_CODE);
    }
    let ((groups, want), sets) = (groups(r, at), sets(c));
    let (lo, mark) = if sets != 0 {
        let mut ways = (0..2).map(|w| r.maps.get(number(at, sets, w, run)));
        let Some(e) = ways.find(|e| e[2] == at & 0xfff_f000 | 1 && e[0] & !H == want) else {
            return Err(Bad(Why::Missing, MISS));
        };
        (e[1], None)
    } else {
        let mut all = [(groups[0], want), (groups[1], want | H)]
            .into_iter()
            .flat_map(|(g, w)| (0..8).map(move |i| (g + 8 * i, w)));
        let Some((e, _)) = all.find(|(e, w)| entry(c, *e, 4, true) == *w) else {
            return Err(Bad(Why::Missing, NOTHING));
        };
        let lo = entry(c, e + 4, 4, true);
        let new = R | if store { C } else { 0 };
        (lo, (lo & new != new).then_some((e + 4, 4, (new as u32).swap_bytes() as u64)))
    };
    let found = Found { real: lo & 0xffff_f000 | at & 0xfff | high(c, lo), entry: lo, mark };
    let key = segment >> if user { 29 } else { 30 } & 1 == 1;
    match access {
        None => real(found.real),
        Some(_) if !may(key, lo, store) => refused(RIGHTS),
        _ if run && lo & 8 != 0 && !code => refused(NO_CODE),
        // with a software-loaded TLB, the program sets the changed bit itself
        _ if store && sets != 0 && lo & C == 0 => refused(MISS),
        _ => Ok(found),
    }
}

pub fn change(c: &mut Cpu, f: impl FnOnce(&mut Cpu)) {
    let what = |c: &Cpu| (c.regs.mode & (mode::PAGED | mode::KERNEL), c.regs.sys[MSR_AT] & (IR | DR));
    let old = what(c);
    f(c);
    if old != what(c) && (old.0 | c.regs.mode) & mode::PAGED != 0 {
        c.flush()
    }
}

pub fn matters(n: u16, wide: bool) -> bool {
    match n {
        25 | 48 => true,
        318 | 319 | 464 => wide,
        _ => !wide && matches!(n, 528..=543 | 560..=575 | 633 | 634 | 944 | 945 | 1008 | 1012),
    }
}

pub unsafe fn spr_maps(c: &mut Cpu, o: &Op) -> bool {
    spr_put(c, o);
    if (o.imm >> 16) as u16 == 1012 && unit(c) == feat::E500 {
        entries::clear(c)
    }
    forget(c, o)
}

pub unsafe fn segment_put(c: &mut Cpu, o: &Op) -> bool {
    let i = if o.imm < 16 { o.imm as u64 } else { reg!(c, o.b) >> 28 & 15 };
    c.regs.sys[SEGS + i as usize] = reg!(c, o.a);
    forget(c, o)
}

pub unsafe fn tlb_drop(c: &mut Cpu, o: &Op) -> bool {
    let (at, sets) = (reg!(c, o.a), if unit(c) == feat::SOFT { 32 } else { 64 });
    if !c.regs.maps.all().is_empty() {
        for i in 0..4 {
            c.regs.maps.set(number(at, sets, i & 1, i & 2 != 0), [0; 4])
        }
    }
    forget(c, o)
}

pub unsafe fn tlb_load(c: &mut Cpu, o: &Op) -> bool {
    let (at, run, soft, r) = (reg!(c, o.a), o.imm == 1, unit(c) == feat::SOFT, &mut c.regs);
    let (hi, way, sets) = if soft {
        (own(r, if run { 981 } else { 977 }), own(r, 27) >> 17 & 1, 32)
    } else {
        (own(r, 981) | V, at & 1, 64)
    };
    let e = if hi & V != 0 { [hi, own(r, 982), at & 0xfff_f000 | 1, 0] } else { [0; 4] };
    r.maps.set(number(at, sets, way, run), e);
    forget(c, o)
}

pub fn victim(c: &Cpu, at: u64, run: bool) -> u64 {
    let empty = (0..2).find(|w| c.regs.maps.get(number(at, sets(c), *w, run))[2] == 0);
    empty.unwrap_or(c.icount & 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::handler::{self, What};
    use crate::arch::tables::{walk as ask, Who};
    use crate::cpu::Exit;
    use crate::mem::{self, Mem};

    const READ: Access = Access::Read;
    const WRITE: Access = Access::Write;
    const RUN: Access = Access::Run;
    const TRAP: u32 = 0x7fe0_0008;
    const DONE: Exit = Exit::Fault(Fault::Trap(0x700));
    const PR: u64 = 1 << 14;
    const NO: Result<u64, u8> = Err(RIGHTS);

    fn machine(bits: u32, feat: u64, code: &[u32]) -> Box<Cpu> {
        let mut m = Mem::new();
        m.map_zero(0, 0x20_0000, mem::R | mem::W | mem::X);
        let mut c = Cpu::new(m);
        c.regs = Regs { arch: Arch::Ppc, bits, mode: mode::KERNEL | mode::BIG, pc: 0x1000, ..Default::default() };
        (FAMILY.reset)(&mut c.regs);
        c.profile.feat = feat;
        for at in (0..0x20_0000u64).step_by(0x1000) {
            c.poke(at + 0x10, &(0xaa00_0000 | at as u32).to_be_bytes());
        }
        code_at(&mut c, 0x1000, code);
        c
    }

    fn code_at(c: &mut Cpu, at: u64, code: &[u32]) {
        c.poke_real(at, &code.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<_>>());
    }

    fn long(c: &mut Cpu, at: u64, w: &[u64]) {
        c.poke_real(at, &w.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<_>>());
    }

    fn x(xo: u32, d: u32, a: u32, b: u32) -> u32 {
        31 << 26 | d << 21 | a << 16 | b << 11 | xo << 1
    }

    fn mtspr(n: u32, r: u32) -> u32 {
        x(467, r, n & 31, n >> 5)
    }

    fn r(c: &mut Cpu, i: u32) -> &mut u64 {
        &mut c.regs.r[g(i) as usize]
    }

    fn now(c: &mut Cpu, msr: u64) {
        change(c, |c| set_msr(&mut c.regs, msr))
    }

    fn kernel(c: &mut Cpu, code: &[u32]) {
        let old = msr(&c.regs);
        now(c, 0);
        code_at(c, 0x1000, &[code, &[TRAP]].concat());
        c.regs.pc = 0x1000;
        let e = c.run(c.icount + 99);
        assert_eq!(e, DONE, "{code:x?}");
        now(c, old)
    }

    fn go(c: &Cpu, at: u64) -> [Result<u64, u8>; 3] {
        [READ, WRITE, RUN].map(|a| ask(c, at, Some(a), Who::Now).map(|f| f.real).map_err(|b| b.1))
    }

    #[test]
    fn blocks() {
        let mut c = machine(
            32,
            0,
            &[mtspr(536, 3), mtspr(537, 4), x(83, 5, 0, 0), 0x60a5_0010, x(146, 5, 0, 0), 0x80e6_0000, TRAP],
        );
        for (i, v) in [(3, 0x4000_0002), (4, 2), (6, 0x4000_5010)] {
            *r(&mut c, i) = v
        }
        assert_eq!(c.run(4), Exit::Limit);
        assert!(!c.paged());
        assert_eq!(c.run(9), DONE);
        assert_eq!(*r(&mut c, 7), 0xaa00_5000);
        now(&mut c, IR | DR);
        put(&mut c.regs, 536, 0x4000_0006);
        assert_eq!((go(&c, 0x4003_0000)[0], go(&c, 0x4004_0000)[0]), (Ok(0x3_0000), Err(NOTHING)));
        for (pp, read, write) in [(0, NO, NO), (1, Ok(0), NO), (2, Ok(0), Ok(0)), (3, Ok(0), NO)] {
            put(&mut c.regs, 537, pp);
            assert_eq!(go(&c, 0x4000_0000), [read, write, Err(NOTHING)])
        }
        now(&mut c, IR | DR | PR);
        assert_eq!(go(&c, 0x4000_0000), [Err(NOTHING); 3]);
        now(&mut c, IR | DR);
        put(&mut c.regs, 1008, XAEN);
        put(&mut c.regs, 537, 0xa06);
        assert_eq!(go(&c, 0x4000_0000)[0], Ok(0xb_0000_0000));
        let mut c = machine(32, feat::OLD, &[]);
        now(&mut c, IR | DR);
        put(&mut c.regs, 528, 0x4000_0004);
        put(&mut c.regs, 529, 0x4_0041);
        assert_eq!(go(&c, 0x4002_0010), [Ok(0x6_0010); 3]);
        now(&mut c, IR | DR | PR);
        assert_eq!(go(&c, 0x4002_0010), [NO; 3])
    }

    fn hashed(feat: u64, segment: u64, lo: u64, second: bool) -> Box<Cpu> {
        let mut c = machine(32, feat, &[]);
        c.regs.sys[SEGS + 4] = segment | 0x123;
        put(&mut c.regs, 25, 0x1_0000);
        let (groups, want) = groups(&c.regs, 0x4000_5000);
        assert_eq!((groups, want), ([0x1_0000 | 0x126 << 6, 0x1_0000 | 0x2d9 << 6], 0x8000_9180));
        long(&mut c, groups[second as usize] + 16, &[(want | (second as u64) << 6) << 32 | 0x9000 | lo]);
        now(&mut c, IR | DR);
        c
    }

    #[test]
    fn a_hashed_table() {
        let mut c = hashed(0, 0, 2, false);
        for (access, want) in [(READ, 0x9102), (WRITE, 0x9182)] {
            assert_eq!(c.place(0x4000_5010, access), Ok(0x9010));
            assert_eq!(entry(&c, 0x1_4994, 4, true), want)
        }
        assert_eq!(go(&c, 0x4000_6000), [Err(NOTHING); 3]);
        assert_eq!(go(&hashed(0, 0, 2, true), 0x4000_5010), [Ok(0x9010); 3]);
        let (all, read) = ([Ok(0x9000); 3], [Ok(0x9000), NO, Ok(0x9000)]);
        for (pp, kernel, user) in [(0, all, [NO; 3]), (1, all, read), (2, all, all), (3, read, read)] {
            let mut c = hashed(0, 1 << 29, pp, false);
            assert_eq!(go(&c, 0x4000_5000), kernel);
            now(&mut c, IR | DR | PR);
            assert_eq!(go(&c, 0x4000_5000), user)
        }
        for (segment, lo) in [(1 << 28, 2), (0, 10)] {
            assert_eq!(go(&hashed(0, segment, lo, false), 0x4000_5000), [Ok(0x9000), Ok(0x9000), Err(NO_CODE)]);
            assert_eq!(go(&hashed(feat::OLD, segment, lo, false), 0x4000_5000), all)
        }
        for (segment, want) in
            [(1 << 31, [Err(DEVICE), Err(DEVICE), Err(NO_CODE)]), (0x87f0_0000, [Ok(0x3000_5000); 3])]
        {
            let mut c = hashed(0, 0, 2, false);
            c.regs.sys[SEGS + 4] = segment | 3;
            assert_eq!(go(&c, 0x4000_5000), want)
        }
    }

    #[test]
    fn entries_for_a_page() {
        let mut c = hashed(feat::SOFT, 0, 2, false);
        assert_eq!(go(&c, 0x4000_5000), [Err(MISS); 3]);
        for (way, at, lo) in [(0, 0x4000_5000, 0x7182), (1, 0x4002_5000, 0x9002)] {
            for (n, v) in [(977, 0x8000_9180), (981, 0x8000_9180), (982, lo), (27, way << 17)] {
                put(&mut c.regs, n, v)
            }
            *r(&mut c, 6) = at;
            kernel(&mut c, &[x(978, 0, 0, 6), x(1010, 0, 0, 6)])
        }
        assert_eq!(go(&c, 0x4000_5010), [Ok(0x7010); 3]);
        assert_eq!(go(&c, 0x4002_5010), [Ok(0x9010), Err(MISS), Ok(0x9010)]);
        kernel(&mut c, &[x(306, 0, 0, 6)]);
        assert_eq!((go(&c, 0x4000_5010), go(&c, 0x4002_5010)), ([Err(MISS); 3], [Err(MISS); 3]));
        let mut c = hashed(0, 0, 2, false);
        assert_eq!(go(&c, 0x4000_5010)[0], Ok(0x9010));
        put(&mut c.regs, 1008, STEN);
        assert_eq!(go(&c, 0x4000_5010)[0], Err(MISS));
        put(&mut c.regs, 981, 0x9180);
        for (at, lo) in [(0x4000_5000, 0x7182), (0x4004_5001, 0x8182)] {
            put(&mut c.regs, 982, lo);
            *r(&mut c, 6) = at;
            kernel(&mut c, &[x(978, 0, 0, 6)])
        }
        assert_eq!((go(&c, 0x4000_5010)[1], go(&c, 0x4004_5010)[1]), (Ok(0x7010), Ok(0x8010)))
    }

    const NONE: Result<u64, u8> = Err(NO_ENTRY | NO_BIT);
    const CLOSED: Result<u64, u8> = Err(STORAGE | NO_BIT);

    fn enter(c: &mut Cpu, i: u64, words: &[u64]) {
        *r(c, 4) = i;
        for (n, w) in words.iter().enumerate().rev() {
            *r(c, 3) = *w;
            kernel(c, &[x(978, 3, 4, n as u32)])
        }
    }

    #[test]
    fn zones() {
        let mut c = machine(32, feat::ZONES, &[]);
        put(&mut c.regs, 945, 7);
        enter(&mut c, 9, &[0x4000_0000 | 2 << 7 | 0x40, 0x2_0000 | 0x100 | 5 << 4]);
        let (page, all) = ([Ok(0x2_3010), Ok(0x2_3010), CLOSED], [Ok(0x2_3010); 3]);
        for (zone, kernel, user) in [(0, page, [Err(9); 3]), (1, page, page), (2, all, page), (3, all, all)] {
            put(&mut c.regs, 944, zone << 20);
            now(&mut c, IR | DR);
            assert_eq!(go(&c, 0x4000_3010), kernel);
            now(&mut c, IR | DR | PR);
            assert_eq!(go(&c, 0x4000_3010), user)
        }
        now(&mut c, IR | DR);
        assert_eq!(go(&c, 0x4000_4010), [NONE; 3]);
        *r(&mut c, 6) = 0x4000_3010;
        kernel(&mut c, &[x(914, 7, 0, 6) | 1, x(946, 8, 4, 0)]);
        assert_eq!((*r(&mut c, 7), *r(&mut c, 8), c.regs.r[cr(0) as usize] & 15), (9, 0x4000_0140, 2));
        put(&mut c.regs, 945, 8);
        assert_eq!(go(&c, 0x4000_3010), [NONE; 3]);
        for hi in [0x4000_0000 | 1 << 7 | 0x60, 0x4000_0000 | 0x40] {
            enter(&mut c, 9, &[hi, 0x2_0300]);
            assert_eq!(go(&c, 0x4000_0010), [Err(0); 3])
        }
        kernel(&mut c, &[x(370, 0, 0, 0)]);
        assert_eq!(go(&c, 0x4000_0010), [NONE; 3])
    }

    #[test]
    fn a_440() {
        let mut c = machine(32, feat::E440, &[]);
        *r(&mut c, 3) = 0x250;
        kernel(&mut c, &[x(978, 3, 4, 0)]);
        assert!(!c.paged());
        enter(&mut c, 0, &[0x250, 0, 7]);
        assert!(c.paged());
        put(&mut c.regs, 946, 5);
        enter(&mut c, 1, &[0x4000_0310, 0x9000, 0x0f]);
        assert_eq!((go(&c, 0x5010), go(&c, 0x4000_0010)), ([Ok(0x5010); 3], [NONE; 3]));
        now(&mut c, IR | DR);
        assert_eq!((go(&c, 0x5010), go(&c, 0x4000_0010)), ([NONE; 3], [NONE; 3]));
        put(&mut c.regs, 48, 5);
        assert_eq!(go(&c, 0x4000_0010), [Ok(0x9010); 3]);
        now(&mut c, IR | DR | PR);
        assert_eq!(go(&c, 0x4000_0010), [Ok(0x9010), CLOSED, CLOSED]);
        *r(&mut c, 6) = 0x4000_0010;
        for (space, found) in [(0, 0), (1, 2)] {
            put(&mut c.regs, 946, space << 16 | 5);
            kernel(&mut c, &[x(914, 7, 0, 6) | 1]);
            assert_eq!(c.regs.r[cr(0) as usize] & 15, found)
        }
        assert_eq!(*r(&mut c, 7), 1);
        let mut c = machine(32, feat::E440, &[]);
        enter(&mut c, 1, &[0x4000_0210, 0x9000, 0x3f]);
        code_at(&mut c, 0x1000, &[0x4c00_012c, TRAP]);
        c.regs.pc = 0x1000;
        let e = c.run(c.icount + 9);
        assert!(matches!(e, Exit::Fault(Fault::Page { at: 0x1004, access: RUN, why: Why::Missing })), "{e:?}")
    }

    fn mas(c: &Cpu) -> [u64; 4] {
        [624, 625, 626, 627].map(|n| own(&c.regs, n))
    }

    fn with_mas(c: &mut Cpu, v: [u64; 4], code: u32) {
        (0..4).for_each(|i| put(&mut c.regs, 624 + i, v[i as usize]));
        kernel(c, &[code])
    }

    #[test]
    fn an_e500() {
        const VALID: u64 = 1 << 31;
        let write = x(978, 0, 0, 0);
        let mut c = machine(32, feat::E500, &[]);
        with_mas(&mut c, [1 << 28, VALID | 1 << 30 | 0x500, 0, 0x15], write);
        assert!(c.paged());
        let small = [2 << 16, VALID | 5 << 16 | 1 << 12 | 0x100, 0x4000_5000, 0x9000 | 0x1b];
        with_mas(&mut c, small, write);
        with_mas(&mut c, [1 << 28 | 3 << 16, VALID | 0x200, 0x5000_0000, 0x2_0000 | 0x3f], write);
        assert_eq!((go(&c, 0x4000_5010), go(&c, 0x5000_3010)), ([NONE; 3], [Ok(0x2_3010); 3]));
        now(&mut c, IR | DR);
        assert_eq!((go(&c, 0x4000_5010), go(&c, 0x5010)), ([NONE; 3], [NONE; 3]));
        put(&mut c.regs, 633, 5);
        assert_eq!(go(&c, 0x4000_5010), [Ok(0x9010), CLOSED, Ok(0x9010)]);
        now(&mut c, IR | DR | PR);
        assert_eq!(go(&c, 0x4000_5010), [Ok(0x9010), Ok(0x9010), CLOSED]);
        with_mas(&mut c, [2 << 16, 0, 0x4000_5000, 0], x(946, 0, 0, 0));
        assert_eq!(mas(&c), small);
        put(&mut c.regs, 630, 5 << 16 | 1);
        *r(&mut c, 6) = 0x4000_5010;
        with_mas(&mut c, [0; 4], x(914, 0, 0, 6));
        assert_eq!(mas(&c)[1..], small[1..]);
        put(&mut c.regs, 630, 5 << 16);
        with_mas(&mut c, [0; 4], x(914, 0, 0, 6));
        assert_eq!(mas(&c)[1] & VALID, 0);
        now(&mut c, 0);
        let there = |c: &Cpu| c.regs.maps.all().iter().filter(|e| e[0] & VALID != 0).count();
        for (at, left) in [(0x5000_0000, 3), (0x5000_0008, 2), (0xc, 2), (0x4000_5000, 1)] {
            *r(&mut c, 6) = at;
            kernel(&mut c, &[x(786, 0, 0, 6)]);
            assert_eq!(there(&c), left, "{at:#x}")
        }
        for (code, which, left) in [
            (x(18, 3, 0, 6), 5 << 16, 2),
            (x(18, 3, 0, 6), 5 << 16 | 1, 1),
            (x(18, 1, 0, 0), 5 << 16, 1),
            (x(18, 0, 0, 0), 0, 1),
            (mtspr(1012, 5), 0, 1),
        ] {
            with_mas(&mut c, small, write);
            assert_eq!(there(&c), 2);
            put(&mut c.regs, 630, which);
            (*r(&mut c, 5), *r(&mut c, 6)) = (4, 0x4000_5000);
            kernel(&mut c, &[code]);
            assert_eq!(there(&c), left, "{code:#x} {which:#x}")
        }
    }

    fn tree(leaf: u64) -> Box<Cpu> {
        let mut c = machine(64, 0, &[]);
        const HEAD: u64 = 2 << 61 | 5 << 5 | 13;
        long(&mut c, 0x1_0000, &[1 << 63, 0x1_1000]);
        long(&mut c, 0x1_1000, &[HEAD | 0x2_0000]);
        long(&mut c, 0x1_1050, &[HEAD | 0x2_0000]);
        for (at, next) in [(0x2_0000, 0x1_2000), (0x1_2000 + 0x100 * 8, 0x1_3000), (0x1_3000, 0x1_4000)] {
            long(&mut c, at, &[1 << 63 | next | 9])
        }
        long(&mut c, 0x1_4028, &[3 << 62 | leaf]);
        for (n, v) in [(464, 0x1_0000), (318, 1 << 22 | 1 << 20), (48, 5)] {
            put(&mut c.regs, n, v)
        }
        now(&mut c, IR | DR);
        c
    }

    const TREE: u64 = 0x40_0000_5010;
    #[test]
    fn trees() {
        const NO_X: Result<u64, u8> = Err(NO_CODE);
        let at = Ok(0x9010);
        for (bits, kernel, user) in [
            (0xf, [at; 3], [NO; 3]),
            (4, [at, NO, NO_X], [at, NO, NO_X]),
            (1, [NO, NO, at], [NO, NO, at]),
            (0x27, [at, at, NO_X], [at, at, NO_X]),
        ] {
            let mut c = tree(0x9000 | bits);
            assert_eq!((go(&c, TREE), go(&c, 3 << 62 | TREE)), (kernel, kernel), "{bits:#x}");
            now(&mut c, IR | DR | PR);
            assert_eq!(go(&c, TREE), user, "{bits:#x}")
        }
        let mut c = tree(0x9007);
        for (access, want) in [(READ, 0x9107), (WRITE, 0x9187)] {
            assert_eq!(c.place(TREE, access), Ok(0x9010));
            assert_eq!(entry(&c, 0x1_4028, 8, true), 3 << 62 | want)
        }
        assert_eq!(go(&c, TREE + 0x1000), [Err(NOTHING); 3]);
        assert_eq!(go(&c, 1 << 52 | TREE), [Err(SEGMENT | NO_BIT); 3]);
        long(&mut c, 0x1_3008, &[3 << 62 | 0x20_0007]);
        assert_eq!(go(&c, 0x40_0020_5010)[0], Ok(0x20_5010));
        put(&mut c.regs, 48, 0x100);
        assert_eq!(go(&c, TREE), [Err(12); 3]);
        put(&mut c.regs, 319, 1);
        assert_eq!(go(&c, 1 << 62 | TREE), [Err(0); 3]);
        now(&mut c, DR);
        assert_eq!(go(&c, 0xc000_0000_0000_5010)[2], Ok(0x5010))
    }

    fn segment(c: &mut Cpu, i: u64, at: u64, what: u64) {
        (*r(c, 4), *r(c, 5)) = (at | 1 << 27 | i, what);
        kernel(c, &[x(402, 5, 0, 4)])
    }

    #[test]
    fn segments_of_64_bit() {
        let (page, all) = ([Ok(0x9010), NO, Ok(0x9010)], [Ok(0x9010); 3]);
        for (pp, kernel, user) in [
            (0, all, [NO; 3]),
            (1, all, page),
            (2, all, all),
            (3, page, page),
            (1 << 63 | 2, page, [NO; 3]),
            (6, [all[0], all[0], Err(NO_CODE)], [all[0], all[0], Err(NO_CODE)]),
        ] {
            for second in [false, true] {
                let mut c = machine(64, feat::HASHED, &[]);
                put(&mut c.regs, 25, 0x4_0000);
                segment(&mut c, 3, 0x7_4000_0000, 0x12_3000 | 1 << 10);
                let hash = if second { !0x126 & 0x7ff } else { 0x126 };
                long(&mut c, 0x4_0000 + (hash << 7) + 0x20, &[0x12_3000 | (second as u64) << 1 | 1, 0x9000 | pp]);
                now(&mut c, IR | DR);
                assert_eq!(go(&c, 0x7_4000_5010), kernel, "{pp:#x}");
                assert_eq!(
                    (go(&c, 0x7_4000_6000), go(&c, 0x7_5000_5010)),
                    ([Err(NOTHING); 3], [Err(SEGMENT | NO_BIT); 3])
                );
                now(&mut c, IR | DR | PR);
                assert_eq!(go(&c, 0x7_4000_5010), user, "{pp:#x}")
            }
        }
        let mut c = machine(64, 0, &[]);
        long(&mut c, 0x1_0000, &[0x4_0000]);
        put(&mut c.regs, 464, 0x1_0000);
        segment(&mut c, 0, 0x300_0000_0000, 1 << 62 | 0x123 << 24 | 0x110);
        let at = 0x370_0012_3010;
        let group = 0x4_0000 + (0x131 << 7);
        long(&mut c, group, &[((0x123 << 40 | 0x70_0012_0000) >> 23) << 7 | 5, 0x3_1002]);
        now(&mut c, DR);
        assert_eq!(go(&c, at)[0], Err(NOTHING));
        long(&mut c, group + 8, &[1 << 58 | 0x3_1002]);
        assert_eq!(c.place(at, WRITE), Ok(0x3_3010));
        assert_eq!(entry(&c, group + 8, 8, true), 1 << 58 | 0x3_1182);
        *r(&mut c, 6) = at;
        kernel(&mut c, &[x(915, 7, 0, 4), x(851, 8, 0, 4), x(979, 9, 0, 6) | 1]);
        let word = 1 << 62 | 0x123 << 24 | 0x110;
        assert_eq!([7, 8, 9].map(|i| *r(&mut c, i)), [0x300_0800_0000, word, word]);
        assert_eq!(c.regs.r[cr(0) as usize] & 15, 2);
        for (code, there) in
            [(x(498, 0, 0, 0), true), (x(434, 0, 0, 6), false), (x(466, 5, 0, 6), false), (x(498, 4, 0, 0), false)]
        {
            segment(&mut c, 0, 0x300_0000_0000, word);
            segment(&mut c, 1, 0x700_0000_0000, word);
            kernel(&mut c, &[code]);
            assert_eq!(go(&c, at)[0].is_ok(), there, "{code:#x}")
        }
        segment(&mut c, 0, 0x300_0000_0000, word | 1 << 9);
        now(&mut c, IR | DR);
        assert_eq!(go(&c, at)[2], Err(NO_CODE));
        put(&mut c.regs, 318, 1 << 22);
        assert_eq!(go(&c, at), [Err(0); 3])
    }

    fn taken<const N: usize>(c: &mut Cpu, own_ones: [u16; N]) -> (u64, [u64; N]) {
        let e = c.run(c.icount + 9);
        let Exit::Fault(f) = e else { panic!("{e:?}") };
        assert!(handler::ready(c, What::Fault(f)), "{f:?}");
        let from = c.regs.at();
        handler::enter(c, What::Fault(f), from).unwrap();
        (c.regs.pc, own_ones.map(|n| own(&c.regs, n)))
    }

    const LOAD: u32 = 0x80e4_0000;
    const STORE: u32 = 0x90e4_0000;
    const RFI: u32 = 0x4c00_0064;
    fn again(c: &mut Cpu, code: u32, at: u64) {
        code_at(c, 0x1000, &[code, TRAP]);
        c.regs.pc = 0x1000;
        *r(c, 4) = at
    }

    #[test]
    fn handlers_of_32_bit() {
        const EE: u64 = 1 << 15;
        let mut c = hashed(0, 0, 3, false);
        for (code, at, why) in [(LOAD, 0x4000_6014, 1 << 30), (STORE, 0x4000_5010, 0x0a00_0000)] {
            now(&mut c, DR | EE);
            again(&mut c, code, at);
            assert_eq!(taken(&mut c, [18, 19, 26, 27]), (0x300, [why, at, 0x1000, DR | EE]));
            assert_eq!(msr(&c.regs), 0);
        }
        now(&mut c, IR);
        c.regs.pc = 0x4000_6010;
        assert_eq!(taken(&mut c, [26, 27]), (0x400, [0x4000_6010, 1 << 30 | IR]));
        put(&mut c.regs, 26, 0x4000_5010);
        code_at(&mut c, 0x400, &[RFI]);
        code_at(&mut c, 0x9010, &[TRAP]);
        assert_eq!(c.run(c.icount + 9), DONE);
        assert_eq!((c.regs.pc, msr(&c.regs)), (0x4000_5010, IR));
        now(&mut c, DR | 1 << 6);
        assert!(!handler::ready(&mut c, What::Call));
        now(&mut c, 0);
        assert!(!handler::listens(&c.regs, 0));
        now(&mut c, EE);
        assert!(handler::listens(&c.regs, 0) && !handler::listens(&c.regs, 2));
        for (line, to) in [(0, 0x500), (1, 0x900)] {
            handler::enter(&mut c, What::Line(line), 0x1000).unwrap();
            assert_eq!(c.regs.pc, to)
        }
    }

    #[test]
    fn handlers_for_a_missing_page() {
        let mut c = hashed(feat::SOFT, 1 << 30, 2, false);
        now(&mut c, DR);
        *r(&mut c, 1) = 77;
        again(&mut c, STORE, 0x4000_5010);
        let (key, way, store) = (1 << 19, 1 << 17, 1 << 16);
        let (to, [miss, first, one, two, status]) = taken(&mut c, [976, 977, 978, 979, 27]);
        assert_eq!((to, miss, first, one, two), (0x1200, 0x4000_5010, 0x8000_9180, 0x1_4980, 0x1_b640));
        assert_eq!((status & !way, *r(&mut c, 1)), (key | store | DR, 0));
        (*r(&mut c, 2), *r(&mut c, 3), *r(&mut c, 7)) = (one, miss, 0x55);
        code_at(&mut c, 0x1_4980 + 20, &[0x9182]);
        code_at(&mut c, 0x1200, &[0x8022_0014, mtspr(982, 1), x(978, 0, 0, 3), RFI]);
        assert_eq!(c.run(c.icount + 9), DONE);
        assert_eq!((*r(&mut c, 1), entry(&c, 0x9010, 4, true)), (77, 0x55));
        let mut c = hashed(0, 0, 2, false);
        put(&mut c.regs, 1008, STEN);
        now(&mut c, DR);
        again(&mut c, LOAD, 0x4000_5010);
        let (to, [miss, first, status]) = taken(&mut c, [980, 981, 27]);
        assert_eq!((to, miss & !1, first, status), (0x1100, 0x4000_5010, 0x9180, DR));
    }

    #[test]
    fn handlers_of_small_processors() {
        let mut c = machine(32, feat::ZONES, &[]);
        put(&mut c.regs, 982, 0x3_0000);
        now(&mut c, DR);
        again(&mut c, STORE, 0x4000_5010);
        assert_eq!(taken(&mut c, [981, 980, 26, 27]), (0x3_1100, [0x4000_5010, 1 << 23, 0x1000, DR]));
        now(&mut c, 1 << 17);
        assert!(handler::listens(&c.regs, 2) && !handler::listens(&c.regs, 0));
        let pc = c.regs.pc;
        handler::enter(&mut c, What::Line(2), pc).unwrap();
        assert_eq!((c.regs.pc, own(&c.regs, 990), own(&c.regs, 991)), (0x3_0100, pc, 1 << 17));
        let mut c = machine(32, feat::E440, &[]);
        enter(&mut c, 0, &[0x250, 0, 7]);
        put(&mut c.regs, 63, 0x3_0000);
        put(&mut c.regs, 413, 0x2340);
        now(&mut c, 0);
        again(&mut c, LOAD, 0x4000_5010);
        assert_eq!(taken(&mut c, [61, 62, 26]), (0x3_2340, [0x4000_5010, 0, 0x1000]));
        let mut c = machine(32, feat::E500, &[]);
        with_mas(&mut c, [1 << 28, 3 << 30 | 0x500, 0, 0x3f], x(978, 0, 0, 0));
        for (n, v) in [(628, 0x104), (48, 5), (413, 0x2340)] {
            put(&mut c.regs, n, v)
        }
        now(&mut c, 0);
        again(&mut c, LOAD, 0x4000_5010);
        assert_eq!(
            taken(&mut c, [61, 625, 626, 630]),
            (0x2340, [0x4000_5010, 1 << 31 | 5 << 16 | 0x100, 0x4000_5004, 5 << 16])
        )
    }

    #[test]
    fn handlers_of_64_bit() {
        const SF: u64 = 1 << 63;
        let mut c = tree(0x9004);
        for (code, at, to, why) in [
            (LOAD, TREE + 0x1000, 0x300, 1 << 30),
            (STORE, TREE, 0x300, 0x0a00_0000),
            (LOAD, 1 << 52, 0x380, 0x0a00_0000),
        ] {
            now(&mut c, DR);
            again(&mut c, code, at);
            assert_eq!(taken(&mut c, [18, 19, 26, 27]), (to, [why, at, 0x1000, SF | DR]))
        }
        long(&mut c, 0x1_2000, &[1 << 63 | 0x1_5000 | 9]);
        long(&mut c, 0x1_5000, &[1 << 63 | 0x1_6000 | 9]);
        long(&mut c, 0x1_6000, &[3 << 62 | 0x1001, 0, 0, 0, 3 << 62 | 0x3001]);
        let how = own(&c.regs, 318);
        put(&mut c.regs, 318, how | 3 << 23);
        code_at(&mut c, 0x1000, &[0x4400_0002, TRAP]);
        now(&mut c, IR | DR);
        c.regs.pc = 0;
        assert_eq!(c.run(c.icount + 1), Exit::Syscall);
        assert!(handler::ready(&mut c, What::Call));
        handler::enter(&mut c, What::Call, 0).unwrap();
        assert_eq!((c.regs.pc, msr(&c.regs), own(&c.regs, 26)), (0xc000_0000_0000_4c00, SF | IR | DR, 4))
    }
}
