//! Dynamic address translation, chapter 3 of "z/Architecture Principles of Operation" (SA22-7832):
//! region, segment and page tables, and 1 MB and 2 GB frames if enabled in control register 0,
//! followed by prefixing and low-address protection. Access register mode is not implemented and is
//! reported when used.

use super::*;
use crate::arch::tables::{entry, with_rights, without, Bad, Found, Walk, Who};
use crate::cpu::Access;
use crate::mem::{split_pages, Why};

const DAT: u64 = 1 << 58;
const LOW: u64 = 1 << 28;
const SPACES: u64 = 1 << 26;
const LARGE: u64 = 1 << 23;
const NO_CODE: u64 = 1 << 20;

const REAL: u8 = 1;
const PRIMARY: u8 = 2;
const SECONDARY: u8 = 3;
const HOME: u8 = 4;

// Faults are interruption codes. Protection faults add flags in the layout of the translation
// exception identification.
const ADDRESS: u8 = 5;
const SEGMENT: u8 = 0x10;
const PAGE: u8 = 0x11;
const FORM: u8 = 0x12;
const KIND: u8 = 0x38;
const BY_TABLE: u8 = 4;
const BY_LOW: u8 = 0x80;
const BY_CODE: u8 = 0x84;

fn usual(r: &Regs, run: bool) -> u8 {
    let w = r.sys[PSW];
    match w >> 46 & 3 {
        _ if w & DAT == 0 => REAL,
        3 => HOME,
        2 if !run => SECONDARY,
        _ => PRIMARY,
    }
}

fn root(r: &Regs, space: u8) -> u64 {
    match space {
        REAL => 0x20,
        PRIMARY => r.sys[1],
        SECONDARY => r.sys[7],
        _ => r.sys[13],
    }
}

/// Prefixing swaps the first 8 KB with the 8 KB at the prefix.
fn absolute(r: &Regs, at: u64) -> u64 {
    match at & !0x1fff {
        0 => at + r.sys[PREFIX],
        a if a == r.sys[PREFIX] => at & 0x1fff,
        _ => at,
    }
}

struct Stop(u8, u64);

fn steps(c: &Cpu, at: u64, root: u64) -> Result<(u64, u64, u64), Stop> {
    let look =
        |place: u64| if c.mem.prot(place).is_some() { Ok(entry(c, place, 8, true)) } else { Err(Stop(ADDRESS, 0)) };
    if root & 0x20 != 0 {
        return Ok((at, 0, 0));
    }
    let large = c.regs.sys[0] & LARGE != 0;
    let mut level = root >> 2 & 3;
    if level < 3 && at >> (31 + 11 * level) != 0 {
        return Err(Stop(KIND, 0));
    }
    let (mut table, mut first, mut last, mut forbids) = (root, 0, root & 3, 0);
    loop {
        let why = if level == 0 { SEGMENT } else { 0x3c - level as u8 };
        let shift = 20 + 11 * level;
        let i = at >> shift & 0x7ff;
        if i >> 9 < first || i >> 9 > last {
            return Err(Stop(why, 0));
        }
        let place = (table & !0xfff) + i * 8;
        let e = look(place)?;
        if e & 0x20 != 0 {
            return Err(Stop(why, place));
        }
        if e >> 2 & 3 != level || level == 0 && e & 0x10 != 0 && root & 0x100 != 0 {
            return Err(Stop(FORM, place));
        }
        if large || level == 0 {
            forbids |= e & 0x200
        }
        if large && level < 2 && e & 0x400 != 0 {
            let low = (1 << shift) - 1;
            return Ok((e & !low | at & low, e, forbids | e & 0x100));
        }
        if level == 0 {
            let place = (e & !0x7ff) + (at >> 12 & 255) * 8;
            let p = look(place)?;
            return match p {
                _ if p & 0x400 != 0 => Err(Stop(PAGE, place)),
                _ if p & 0x800 != 0 => Err(Stop(FORM, place)),
                _ => Ok((p & !0xfff | at & 0xfff, p, forbids | p & 0x300)),
            };
        }
        (table, first, last, level) = (e, e >> 6 & 3, e & 3, level - 1)
    }
}

pub fn walk(c: &Cpu, at: u64, access: Option<Access>, who: Who) -> Walk {
    let r = &c.regs;
    let space = if who == Who::User { c.outside.space } else { usual(r, access == Some(Access::Run)) };
    let root = root(r, space);
    let bad = |why| Err(Bad(Why::Refused, why));
    // low-address protection is checked before the tables; a private space is exempt
    if access == Some(Access::Write) && uneven(r, at) && at & 0xe00 == 0 && root & 0x100 == 0 {
        return bad(BY_LOW);
    }
    let (real, entry, forbids) = steps(c, at, root).map_err(|Stop(why, _)| Bad(Why::Missing, why))?;
    match access {
        Some(Access::Write) if forbids & 0x200 != 0 => bad(BY_TABLE),
        Some(Access::Run) if forbids & 0x100 != 0 && r.sys[0] & NO_CODE != 0 => bad(BY_CODE),
        _ => Ok(Found { real: absolute(r, real), entry, mark: None }),
    }
}

pub fn uneven(r: &Regs, at: u64) -> bool {
    r.sys[0] & LOW != 0 && at < 0x2000
}

type View = (u64, u64, u64);
pub fn view(r: &Regs) -> View {
    let any = r.sys[PREFIX] | (r.mode & mode::PAGED) as u64 | (r.sys[0] & (LOW | LARGE | NO_CODE)) << 32;
    (any, root(r, usual(r, true)), root(r, usual(r, false)))
}

pub fn changed(c: &mut Cpu, before: View) {
    sync(&mut c.regs);
    let now = view(&c.regs);
    if (now.0, now.1) != (before.0, before.1) {
        c.flush()
    } else if now != before {
        c.empty()
    }
}

pub fn sync(r: &mut Regs) {
    let w = r.sys[PSW];
    let any = w & DAT != 0 || r.sys[PREFIX] != 0 || r.sys[0] & LOW != 0;
    r.mode = r.mode & !mode::PAGED | if any { mode::PAGED } else { 0 };
    if w & DAT != 0 && w >> 46 & 3 == 1 {
        r.mode = r.mode & !CALL | NONE
    }
}

fn there<T>(c: &mut Cpu, space: u8, at: u64, f: impl FnOnce(&mut Cpu) -> Res<T>) -> Res<T> {
    c.outside.space = space;
    with_rights(c, at);
    let r = f(c);
    without(c);
    r
}

pub fn read_real(c: &mut Cpu, at: u64, n: usize) -> Res<u64> {
    there(c, REAL, at, |c| read_num(c, at, n))
}

pub fn write_real(c: &mut Cpu, at: u64, v: u64, n: usize) -> Res {
    there(c, REAL, at, |c| write_num(c, at, v, n))
}

pub fn set_space(c: &mut Cpu, space: u64) -> Res {
    if space > 3 {
        return Err(SPEC);
    }
    if c.regs.sys[PSW] & DAT == 0 || c.regs.sys[0] & SPACES == 0 {
        return Err(SPECIAL);
    }
    if space == 3 && c.regs.mode & mode::KERNEL == 0 {
        return Err(Fault::Protection);
    }
    let before = view(&c.regs);
    // PSW encoding of primary (0), secondary (1), access register (2) and home (3) mode
    c.regs.sys[PSW] = c.regs.sys[PSW] & !(3 << 46) | [0, 2, 1, 3][space as usize] << 46;
    changed(c, before);
    Ok(())
}

pub fn between(c: &mut Cpu, to: u64, from: u64, regs: u32, back: bool) -> Res {
    let r = &c.regs;
    let (n, key) = (length(c, regs as u8 >> 4), r.r[regs as usize & 15] >> 4 & 15);
    if r.sys[PSW] & DAT == 0 || r.sys[0] & SPACES == 0 || r.sys[PSW] >> 46 & 1 != 0 {
        return Err(SPECIAL);
    }
    if r.mode & mode::KERNEL == 0 && r.sys[3] >> (31 - key) & 1 == 0 {
        return Err(Fault::Protection);
    }
    let (here, other) = if back { (SECONDARY, PRIMARY) } else { (PRIMARY, SECONDARY) };
    let (mut b, all) = ([0; 256], n.min(256) as usize);
    for (a, n) in split_pages(from, all) {
        let i = a.wrapping_sub(from) as usize;
        there(c, other, a, |c| c.read(a, &mut b[i..i + n]))?
    }
    for (a, n) in split_pages(to, all) {
        there(c, here, a, |c| c.probe_write(a, n))?
    }
    for (a, n) in split_pages(to, all) {
        let i = a.wrapping_sub(to) as usize;
        there(c, here, a, |c| c.write(a, &b[i..i + n]))?
    }
    set_cc(&mut c.regs, if n > 256 { 3 } else { 0 });
    Ok(())
}

pub fn real_address(c: &mut Cpu, d: u8, at: u64, wide: bool) -> Res {
    let wide = wide || c.regs.mode & (A24 | A31) == 0;
    let w = c.regs.sys[PSW];
    // LRA uses the tables even if translation is off. A machine without any tables returns the
    // address itself
    let root = match (root(&c.regs, [PRIMARY, PRIMARY, SECONDARY, HOME][(w >> 46 & 3) as usize]), w & DAT) {
        (0, 0) => 0x20,
        (root, _) => root,
    };
    let (v, cc) = match steps(c, at, root) {
        Ok((real, ..)) => (real, 0),
        Err(Stop(why @ (ADDRESS | FORM), _)) => return Err(Fault::Trap(why as u32)),
        Err(Stop(SEGMENT, place)) if place != 0 => (place, 1),
        Err(Stop(PAGE, place)) => (place, 2),
        Err(Stop(why, _)) => {
            put_low(&mut c.regs.r[d as usize], 1 << 31 | why as u32);
            set_cc(&mut c.regs, 3);
            return Ok(());
        }
    };
    if wide {
        c.regs.r[d as usize] = v
    } else if v >> 31 != 0 {
        return Err(SPECIAL);
    } else {
        put_low(&mut c.regs.r[d as usize], v as u32)
    }
    set_cc(&mut c.regs, cc);
    Ok(())
}

pub fn test(c: &mut Cpu, at: u64) -> Res {
    let cc = match walk(c, at, Some(Access::Read), Who::Now) {
        Err(Bad(_, why @ (ADDRESS | FORM))) => return Err(Fault::Trap(why as u32)),
        Err(_) => 3,
        Ok(_) => {
            read_num(c, at, 1)?;
            c.probe_write(at, 1).is_err() as u64
        }
    };
    set_cc(&mut c.regs, cc);
    Ok(())
}

pub fn end_page(c: &mut Cpu, table: u64, page: u64) -> Res {
    let at = (table & !0x7ff) + (page >> 12 & 255) * 8;
    let v = read_real(c, at, 8)?;
    write_real(c, at, v | 0x400, 8)?;
    c.flush();
    Ok(())
}

pub fn end_entries(c: &mut Cpu, table: u64, which: u64) -> Res {
    if which & 0xf_f000 != 0 {
        return Err(SPEC);
    }
    if which & 0x800 == 0 {
        let first = which >> (20 + 11 * (table >> 2 & 3)) & 0x7ff;
        for i in first..=(first + (which & 0x7ff)).min(0x7ff) {
            let at = (table & !0xfff) + i * 8;
            let v = read_real(c, at, 8)?;
            write_real(c, at, v | 0x20, 8)?
        }
    }
    c.flush();
    Ok(())
}

pub fn number_at(c: &Cpu, at: u64, access: Access) -> (u32, u64) {
    let who = if c.outside.space != 0 { Who::User } else { Who::Now };
    match walk(c, at, Some(access), who) {
        Err(Bad(Why::Refused, why)) => (4, why as u64),
        Err(Bad(_, why)) => (why as u32, 0),
        Ok(_) => (4, 0),
    }
}

pub fn put(c: &mut Cpu, at: u64, v: u64, n: usize) -> bool {
    c.poke_real(c.regs.sys[PREFIX] + at, &v.to_be_bytes()[8 - n..]) == n
}

pub fn noted(c: &mut Cpu, at: u64, access: Access) {
    let (n, forbids) = number_at(c, at, access);
    if n == ADDRESS as u32 || n == FORM as u32 {
        return;
    }
    let kind = if access == Access::Write { 0x400 } else { 0x800 };
    let space = match if c.outside.space != 0 { c.outside.space } else { usual(&c.regs, access == Access::Run) } {
        SECONDARY => 2,
        HOME => 3,
        _ => 0,
    };
    put(c, 0xa8, at & !0xfff | kind | forbids | space, 8);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::tables::place;
    use crate::mem::{Mem, R, W, X};
    use Access::{Read, Run, Write};

    const FIRST: u64 = 0x1_0000;
    const SECOND: u64 = 0x1_4000;
    const THIRD: u64 = 0x1_8000;
    const SEGMENTS: u64 = 0x1_c000;
    const PAGES: u64 = 0x2_0000;

    fn on(root: u64, t: &[(u64, u64)]) -> Box<Cpu> {
        let mut m = Mem::new();
        m.map_zero(0, 0x10_0000, R | W | X);
        let mut c = Cpu::new(m);
        c.regs = Regs { arch: Arch::S390x, bits: 64, mode: mode::KERNEL, ..Default::default() };
        (FAMILY.reset)(&mut c.regs);
        c.regs.sys[1] = root;
        let old = [
            (FIRST, SECOND | 0xf),
            (SECOND, THIRD | 0xb),
            (THIRD, SEGMENTS | 7),
            (SEGMENTS, PAGES),
            (PAGES + 8 * 0x45, 0x5000),
        ];
        old.iter().chain(t).for_each(|(at, v)| _ = c.poke_real(*at, &v.to_be_bytes()));
        set_psw(&mut c.regs, 0x0400_0001_8000_0000);
        assert!(c.paged());
        c
    }

    fn why(c: &mut Cpu, at: u64, access: Access) -> Option<(u32, u64)> {
        place(c, at, access).err().map(|_| number_at(c, at, access))
    }

    fn long(c: &Cpu, at: u64) -> u64 {
        entry(c, at, 8, true)
    }

    #[test]
    fn tables_of_every_depth() {
        for (root, far) in [(SEGMENTS, 31), (THIRD | 7, 42), (SECOND | 0xb, 53), (FIRST | 0xf, 64)] {
            let mut c = on(root, &[]);
            assert_eq!(place(&mut c, 0x4_5678, Read), Ok(0x5678), "{root:x}");
            if far < 64 {
                assert_eq!(why(&mut c, 1 << far | 0x4_5678, Read), Some((0x38, 0)), "{root:x}")
            }
        }
        let top = [
            (FIRST + 0x3ff8, SECOND | 0xf),
            (SECOND + 0x3ff8, THIRD | 0xb),
            (THIRD + 0x3ff8, SEGMENTS | 7),
            (SEGMENTS + 0x3ff8, PAGES),
            (PAGES + 0x7f8, 0x7000),
        ];
        assert_eq!(place(&mut on(FIRST | 0xf, &top), !0xffe, Read), Ok(0x7001))
    }

    #[test]
    fn ends_of_the_tables() {
        for (at, root, e, want) in [
            (0x2000_0000, SEGMENTS, (0, 0), 0x10),
            (0x2000_0000, THIRD | 7, (THIRD, SEGMENTS | 4), 0x10),
            (0, THIRD | 7, (THIRD, SEGMENTS | 0x47), 0x10),
            (0x200 << 31, THIRD | 4, (0, 0), 0x3b),
            (0x200 << 31, SECOND | 0xb, (SECOND, THIRD | 8), 0x3b),
            (0x200 << 42, SECOND | 8, (0, 0), 0x3a),
            (0x200 << 53, FIRST | 0xc, (0, 0), 0x39),
            (0, SEGMENTS, (SEGMENTS, PAGES | 0x20), 0x10),
            (0, THIRD | 7, (THIRD, SEGMENTS | 0x27), 0x3b),
            (0, SECOND | 0xb, (SECOND, THIRD | 0x2b), 0x3a),
            (0, FIRST | 0xf, (FIRST, SECOND | 0x2f), 0x39),
            (0x4_5000, SEGMENTS, (PAGES + 8 * 0x45, 0x5400), 0x11),
            (0, SEGMENTS, (SEGMENTS, PAGES | 4), 0x12),
            (0, THIRD | 7, (THIRD, SEGMENTS | 0xb), 0x12),
            (0x4_5000, SEGMENTS, (PAGES + 8 * 0x45, 0x5800), 0x12),
            (0, SEGMENTS | 0x100, (SEGMENTS, PAGES | 0x10), 0x12),
            (0, SEGMENTS, (SEGMENTS, 0x1000_0000), 5),
            (0, 0x1000_0000, (0, 0), 5),
        ] {
            assert_eq!(why(&mut on(root, &[e]), at, Read), Some((want, 0)), "{at:x} {root:x} {e:x?}")
        }
    }

    #[test]
    fn what_entries_forbid() {
        let page = |more: u64| (PAGES + 8 * 0x45, 0x5000 | more);
        for (e, cr0, may) in [
            (page(0), 0, "rwx"),
            (page(0x200), 0, "rx"),
            (page(0x100), 0, "rwx"),
            (page(0x100), NO_CODE, "rw"),
            ((SEGMENTS, PAGES | 0x200), 0, "rx"),
            ((THIRD, SEGMENTS | 0x207), 0, "rwx"),
            ((THIRD, SEGMENTS | 0x207), LARGE, "rx"),
        ] {
            let mut c = on(THIRD | 7, &[e]);
            c.regs.sys[0] |= cr0;
            for (access, sign, number, teid) in
                [(Read, 'r', 0, 0), (Write, 'w', 4, 0x4_5404), (Run, 'x', 0x84, 0x4_5884)]
            {
                let bad = why(&mut c, 0x4_5010, access);
                assert_eq!(bad, (!may.contains(sign)).then_some((4, number)), "{e:x?} {cr0:x} {access:?}");
                if bad.is_some() {
                    noted(&mut c, 0x4_5010, access);
                    assert_eq!(long(&c, 0xa8), teid)
                }
            }
        }
    }

    #[test]
    fn large_frames() {
        let mut c = on(THIRD | 7, &[(SEGMENTS + 8, 0x30_0400), (THIRD + 8, 0x8000_0407), (THIRD + 16, 0x607)]);
        assert_eq!(why(&mut c, 0x12_3456, Read), Some((5, 0)));
        c.regs.sys[0] |= LARGE | NO_CODE;
        assert_eq!(place(&mut c, 0x12_3456, Write), Ok(0x32_3456));
        assert_eq!(place(&mut c, 0x8012_3456, Run), Ok(0x8012_3456));
        assert_eq!(
            (place(&mut c, 0x1_0012_3456, Read), why(&mut c, 0x1_0012_3456, Write)),
            (Ok(0x12_3456), Some((4, 4)))
        );
        c.poke_real(SEGMENTS + 8, &0x30_0500u64.to_be_bytes());
        assert_eq!(why(&mut c, 0x12_3456, Run), Some((4, 0x84)))
    }

    #[test]
    fn spaces() {
        let mut c = on(
            SEGMENTS,
            &[(0x3_0000, 0x3_4000), (0x3_4000 + 8 * 0x45, 0x6000), (0x3_8000, 0x3_c000), (0x3_c000 + 8 * 0x45, 0x7000)],
        );
        (c.regs.sys[7], c.regs.sys[13]) = (0x3_0000, 0x3_8000);
        for (space, data, code) in [(0, 0x5000, 0x5000), (2, 0x6000, 0x5000), (3, 0x7000, 0x7000)] {
            set_psw(&mut c.regs, 0x0400_0001_8000_0000 | space << 46);
            assert_eq!((place(&mut c, 0x4_5000, Read), place(&mut c, 0x4_5000, Run)), (Ok(data), Ok(code)));
            noted(&mut c, 0, Read);
            assert_eq!(long(&c, 0xa8), 0x800 | space)
        }
        assert_eq!(read_real(&mut c, 0x3_0000, 8), Ok(0x3_4000));
        c.regs.sys[13] = 0x20;
        assert_eq!(place(&mut c, 0x4_5000, Read), Ok(0x4_5000));
        set_psw(&mut c.regs, 0x0400_4001_8000_0000);
        assert_eq!(c.regs.mode & (CALL | NONE), NONE)
    }

    #[test]
    fn low_memory() {
        let mut c = on(SEGMENTS, &[(PAGES, 0), (PAGES + 8, 0x1000), (PAGES + 8 * 0x46, 0)]);
        c.regs.sys[PREFIX] = 0x8000;
        assert_eq!((place(&mut c, 0x1010, Write), place(&mut c, 0x4_6010, Write)), (Ok(0x9010), Ok(0x8010)));
        c.regs.sys[0] |= LOW;
        for (at, ok) in [
            (0, false),
            (0x1ff, false),
            (0x200, true),
            (0x1000, false),
            (0x11ff, false),
            (0x1200, true),
            (0x4_6000, true),
        ] {
            assert_eq!(why(&mut c, at, Write), (!ok).then_some((4, 0x80)), "{at:x}");
            assert!(place(&mut c, at, Read).is_ok())
        }
        assert!(uneven(&c.regs, 0x1fff) && !uneven(&c.regs, 0x2000));
        c.regs.sys[1] |= 0x100;
        assert_eq!(why(&mut c, 0, Write), None);
        set_psw(&mut c.regs, 0x0000_0001_8000_0000);
        c.regs.sys[0] = 0;
        assert_eq!([0x1010, 0x8010, 0xa010].map(|at| place(&mut c, at, Read)), [Ok(0x9010), Ok(0x10), Ok(0xa010)])
    }

    #[test]
    fn questions_and_ends() {
        let mut c = on(
            THIRD | 7,
            &[
                (THIRD + 8, 0x20),
                (SEGMENTS + 8, PAGES | 0x20),
                (PAGES + 8, 0x5400),
                (PAGES + 16, 0x5200),
                (PAGES + 24, 0x1_8000_5000),
            ],
        );
        let mut ask = |at, wide, size| {
            c.regs.mode = c.regs.mode & !A31 | if size == 31 { A31 } else { 0 };
            c.regs.r[4] = u64::MAX;
            real_address(&mut c, 4, at, wide).map(|_| (c.regs.r[4], cc(&c.regs)))
        };
        let upper = 0xffff_ffff_0000_0000;
        assert_eq!(ask(0x4_5010, false, 64), Ok((0x5010, 0)));
        assert_eq!(ask(0x4_5010, false, 31), Ok((upper | 0x5010, 0)));
        assert_eq!(ask(0x10_0000, true, 64), Ok((SEGMENTS + 8, 1)));
        assert_eq!(ask(0x1000, true, 64), Ok((PAGES + 8, 2)));
        assert_eq!(ask(0x8000_0000, true, 64), Ok((upper | 0x8000_003b, 3)));
        assert_eq!((ask(0x3000, true, 31), ask(0x3000, false, 31)), (Ok((0x1_8000_5000, 0)), Err(SPECIAL)));
        for (at, n) in [(0x4_5000, 0), (0x2000, 1), (0x1000, 3), (0x10_0000, 3)] {
            test(&mut c, at).unwrap();
            assert_eq!(cc(&c.regs), n, "{at:x}")
        }
        end_page(&mut c, PAGES, 0x4_5000).unwrap();
        assert_eq!(why(&mut c, 0x4_5000, Read), Some((0x11, 0)));
        end_entries(&mut c, SEGMENTS, 0x20_0001).unwrap();
        end_entries(&mut c, SEGMENTS, 0x800).unwrap();
        assert_eq!([0, 8, 16, 24, 32].map(|i| long(&c, SEGMENTS + i)), [PAGES, PAGES | 0x20, 0x20, 0x20, 0]);
        end_entries(&mut c, THIRD | 4, 0).unwrap();
        assert_eq!((long(&c, THIRD), why(&mut c, 0, Read)), (SEGMENTS | 0x27, Some((0x3b, 0))));
        assert_eq!(end_entries(&mut c, THIRD, 0x1000), Err(SPEC))
    }
}
