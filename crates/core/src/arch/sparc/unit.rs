//! SPARC V8 reference MMU, after appendix H of the SPARC Architecture Manual, Version 8. There is no
//! TLB, so a flush only reports that the tables changed.

use super::*;
use crate::arch::tables::{entry, Bad, Found, Walk, Who};
use crate::mem::Why;

pub const CONTROL: usize = 19;
pub const POINTER: usize = 20;
pub const CONTEXT: usize = 21;
pub const STATUS: usize = 22;
pub const ADDRESS: usize = 23;
pub const ON: u64 = 1;
const NO_FAULT: u64 = 2;
const USED: u32 = 0x20;
const MODIFIED: u32 = 0x40;
const NOTHING: u8 = 1 << 2;
const RIGHTS: u8 = 2 << 2;
const SYSTEM: u8 = 3 << 2;
const TABLE: u8 = 4 << 2;

fn usual(r: &Regs, run: bool) -> u8 {
    (if run { 8 } else { 10 }) | (r.mode & mode::KERNEL != 0) as u8
}

fn steps(c: &Cpu, at: u32, last: u8) -> Result<(u32, u64, u8), Bad> {
    let s = &c.regs.sys;
    let table = |v: u32| ((v & !3) as u64) << 4;
    let mut place = table(s[POINTER] as u32) + 4 * s[CONTEXT];
    let mut level = 0;
    loop {
        let e = if c.mem.prot(place).is_some() { entry(c, place, 4, true) as u32 } else { 3 };
        match e & 3 {
            0 => return Err(Bad(Why::Missing, NOTHING | level)),
            2 => return Ok((e, place, level)),
            1 if level == last && level < 3 => return Ok((e, place, level)),
            1 if level < 3 => {}
            _ => return Err(Bad(Why::Missing, TABLE | level)),
        }
        place = table(e) + 4 * [at >> 24, at >> 18 & 63, at >> 12 & 63][level as usize] as u64;
        level += 1
    }
}

/// ASI 8 and 9 are user and supervisor code, 10 and 11 user and supervisor data.
fn look(c: &Cpu, at: u64, access: Option<Access>, asi: u8) -> Walk {
    let (e, place, level) = steps(c, at as u32, 3)?;
    let low = (u32::MAX >> [0, 8, 14, 20][level as usize]) as u64;
    let real = ((e & !0xff) as u64) << 4 & !low | at & low;
    let Some(access) = access else { return Ok(Found { real, entry: e as u64, mark: None }) };
    let system = asi & 1 != 0;
    let rights = match e >> 2 & 7 {
        0 => 4,
        1 => 6,
        2 => 5,
        3 => 7,
        4 => 1,
        5 => {
            if system {
                6
            } else {
                4
            }
        }
        _ if !system => return Err(Bad(Why::Refused, SYSTEM | level)),
        6 => 5,
        _ => 7,
    };
    let write = access == Access::Write;
    let need = match (asi > 9, write) {
        (true, false) => 4,
        (true, true) => 2,
        (false, false) => 1,
        (false, true) => 3,
    };
    if rights & need != need {
        return Err(Bad(Why::Refused, RIGHTS | level));
    }
    let bits = (USED | if write { MODIFIED } else { 0 }) & !e;
    Ok(Found { real, entry: e as u64, mark: (bits != 0).then_some((place + 3, 1, bits as u64)) })
}

pub fn walk(c: &Cpu, at: u64, access: Option<Access>, who: Who) -> Walk {
    let r = &c.regs;
    let asi = if who == Who::User { c.outside.space } else { usual(r, access == Some(Access::Run)) };
    if r.sys[CONTROL] & ON == 0 || r.bits == 64 || asi > 11 {
        return Ok(Found { real: at, entry: 0, mark: None });
    }
    look(c, at, access, asi)
}

pub fn noted(c: &mut Cpu, at: u64, access: Access, asi: u8) {
    if c.regs.bits == 64 {
        return;
    }
    let asi = if asi == 0 { usual(&c.regs, access == Access::Run) } else { asi };
    let Err(Bad(_, why)) = look(c, at, Some(access), asi) else { return };
    let kind = (asi & 1) as u64 | if asi < 10 { 2 } else { 0 } | if access == Access::Write { 4 } else { 0 };
    let new = (why as u64 & 3) << 8 | kind << 5 | why as u64 & 0x1c | 2;
    let rank = |v: u64| match (v >> 2 & 7, v >> 5 & 7) {
        (0, _) => 0,
        (4.., _) => 3,
        (_, 2 | 3) => 1,
        _ => 2,
    };
    let s = &mut c.regs.sys;
    let old = s[STATUS];
    if rank(new) >= rank(old) {
        s[STATUS] = new | (rank(new) == rank(old)) as u64;
        s[ADDRESS] = at as u32 as u64
    }
}

/// The no-fault bit lets every access continue except supervisor instruction fetches.
pub fn goes_on(c: &mut Cpu, at: u64, access: Access) -> bool {
    let asi = c.outside.space;
    let yes = c.regs.bits == 32 && c.regs.sys[CONTROL] & NO_FAULT != 0 && access != Access::Run && asi != 9;
    if yes {
        noted(c, at, access, asi)
    }
    yes
}

pub fn other_rights(c: &mut Cpu, before: u16) {
    if (c.regs.mode ^ before) & mode::KERNEL != 0 && c.paged() {
        c.empty()
    }
}

pub fn get(c: &mut Cpu, asi: u8, at: u32) -> Result<u64, Fault> {
    if matches!(asi, 3 | 0x18) {
        let kind = at >> 8 & 15;
        let last = if kind < 4 { 3 - kind as u8 } else { 3 };
        return Ok(match steps(c, at, last) {
            Ok((e, _, level)) if kind < 4 && level == last || kind == 4 => e as u64,
            _ => 0,
        });
    }
    let s = &mut c.regs.sys;
    Ok(match at >> 8 {
        0 => s[state::PSR] & 0xff00_0000 | s[CONTROL],
        1 => s[POINTER],
        2 => s[CONTEXT],
        3 => std::mem::take(&mut s[STATUS]),
        4 => s[ADDRESS],
        _ => return Err(Fault::Invalid),
    })
}

pub fn put(c: &mut Cpu, asi: u8, at: u32, v: u64) -> Result<(), Fault> {
    if !matches!(asi, 3 | 0x18) {
        match at >> 8 {
            0 => state::set_control(&mut c.regs, v),
            1 => c.regs.sys[POINTER] = v & 0xffff_fffc,
            2 => c.regs.sys[CONTEXT] = v & 0xffff,
            3 | 4 => {}
            _ => return Err(Fault::Invalid),
        }
    }
    c.flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::tables::place;
    use crate::mem::{Mem, R, W, X};

    fn machine(bits: u32, t: &[(u64, u32)]) -> Box<Cpu> {
        let mut m = Mem::new();
        m.map_zero(0, 0x10000, R | W | X);
        let mut c = Cpu::new(m);
        c.regs = Regs { arch: Arch::Sparc, bits, mode: mode::KERNEL, ..Default::default() };
        (FAMILY.reset)(&mut c.regs);
        c.regs.sys[CONTEXT] = 3;
        t.iter().for_each(|(at, v)| _ = c.poke_real(*at, &v.to_be_bytes()));
        c
    }

    fn on(t: &[(u64, u32)]) -> Box<Cpu> {
        let mut c = machine(32, t);
        put(&mut c, 4, 0, ON).unwrap();
        assert!(c.paged());
        c
    }

    fn word(c: &Cpu, at: u64) -> u32 {
        entry(c, at, 4, true) as u32
    }

    const PAGE: u32 = 2;
    const NEXT: u32 = 1;
    const ALL: u32 = 3 << 2;

    #[test]
    fn pages_of_every_size() {
        let mut c = on(&[
            (3 * 4, 0x400 >> 4 | NEXT),
            (0x400 + 0x10 * 4, 0x0200_0000 >> 4 | ALL | PAGE),
            (0x400 + 0x11 * 4, 0x800 >> 4 | NEXT),
            (0x800 + 4, 0x0308_0000 >> 4 | ALL | PAGE),
            (0x800 + 8, 0xa00 >> 4 | NEXT),
            (0xa00 + 5 * 4, 0x7000 >> 4 | ALL | PAGE),
        ]);
        assert_eq!(place(&mut c, 0x1012_3456, Access::Read), Ok(0x0212_3456));
        assert_eq!(place(&mut c, 0x1107_1234, Access::Read), Ok(0x030b_1234));
        assert_eq!(place(&mut c, 0x1108_5678, Access::Run), Ok(0x7678));
        assert_eq!((word(&c, 0x440), word(&c, 0x804), word(&c, 0xa14)), (0x20_002e, 0x30_802e, 0x72e));
        assert_eq!(place(&mut c, 0x1108_5678, Access::Write), Ok(0x7678));
        assert_eq!(word(&c, 0xa14), 0x76e);
        c.poke_real(0xa18, &0xf123_450e_u32.to_be_bytes());
        c.poke_real(4 * 4, &0xe000_000e_u32.to_be_bytes());
        assert_eq!(place(&mut c, 0x1108_6010, Access::Read), Ok(0xf_1234_5010));
        put(&mut c, 4, 0x200, 4).unwrap();
        assert_eq!(place(&mut c, 0x8765_4321, Access::Read), Ok(0xe_8765_4321));
        put(&mut c, 0x19, 0x100, 0x100).unwrap();
        assert!(place(&mut c, 0x8765_4321, Access::Read).is_err());
        c.poke_real(0x1010, &0x0000_000e_u32.to_be_bytes());
        assert_eq!(place(&mut c, 0x8765_4321, Access::Read), Ok(0x8765_4321))
    }

    #[test]
    fn rights_of_every_kind() {
        use Access::{Read, Run, Write};
        for (kind, user, system) in [
            (0, "r", "r"),
            (1, "rw", "rw"),
            (2, "rx", "rx"),
            (3, "rwx", "rwx"),
            (4, "x", "x"),
            (5, "r", "rw"),
            (6, "", "rx"),
            (7, "", "rwx"),
        ] {
            let mut c = on(&[
                (3 * 4, 0x400 >> 4 | NEXT),
                (0x400, 0x800 >> 4 | NEXT),
                (0x800, 0xa00 >> 4 | NEXT),
                (0xa04, 0x500 | kind << 2 | PAGE),
            ]);
            for (s, may) in [(true, system), (false, user)] {
                c.regs.sys[state::PSR] = if s { state::psr::S } else { 0 };
                state::sync(&mut c.regs);
                for (access, sign, space) in [(Read, 'r', 0), (Write, 'w', 4), (Run, 'x', 2)] {
                    let ok = place(&mut c, 0x1010, access).is_ok();
                    assert_eq!(ok, may.contains(sign), "{kind} {s} {access:?}");
                    if !ok {
                        noted(&mut c, 0x1010, access, 0);
                        let why = if kind > 5 && !s { 3 } else { 2 };
                        assert_eq!(
                            get(&mut c, 4, 0x300),
                            Ok(3 << 8 | (space + s as u64) << 5 | why << 2 | 2),
                            "{kind} {s} {access:?}"
                        );
                        assert_eq!((get(&mut c, 4, 0x400), get(&mut c, 4, 0x300)), (Ok(0x1010), Ok(0)))
                    }
                }
            }
        }
    }

    #[test]
    fn what_is_not_there() {
        let mut c = on(&[
            (3 * 4, 0x400 >> 4 | NEXT),
            (0x400 + 4, 0x800 >> 4 | NEXT),
            (0x800 + 4, 0xa00 >> 4 | NEXT),
            (0xa04, 3),
            (0xa08, 0x551),
            (0x408, 0x8000_0001),
        ]);
        for (at, status) in [
            (0, 0x126),
            (0x0100_0000, 0x226),
            (0x0104_0000, 0x326),
            (0x0104_1000, 0x332),
            (0x0104_2000, 0x332),
            (0x0200_0000, 0x232),
        ] {
            noted(&mut c, at, Access::Read, 0);
            assert_eq!(get(&mut c, 4, 0x300), Ok(status), "{at:x}")
        }
        c.regs.sys[CONTEXT] = 9;
        noted(&mut c, 0, Access::Read, 0);
        assert_eq!(c.regs.sys[STATUS], 0x026);
        noted(&mut c, 4, Access::Write, 0);
        noted(&mut c, 8, Access::Run, 0);
        assert_eq!((c.regs.sys[STATUS], c.regs.sys[ADDRESS]), (0x0a7, 4));
        c.regs.sys[CONTEXT] = 3;
        noted(&mut c, 0x0104_1000, Access::Read, 0);
        assert_eq!((c.regs.sys[STATUS], c.regs.sys[ADDRESS]), (0x332, 0x0104_1000))
    }

    #[test]
    fn questions_about_the_tables() {
        let mut c = on(&[
            (3 * 4, 0x400 >> 4 | NEXT),
            (0x400, 0x800 >> 4 | NEXT),
            (0x800, 0xa00 >> 4 | NEXT),
            (0xa04, 0x506),
            (0x804, 0x1_0006),
        ]);
        for (at, want) in [
            (0x1000, [0x506, 0xa1, 0x81, 0x41, 0x506]),
            (0x4_0000, [0, 0x1_0006, 0x81, 0x41, 0x1_0006]),
            (0x8_0000, [0, 0, 0x81, 0x41, 0]),
        ] {
            let got: Vec<u64> = (0..5).map(|n| get(&mut c, 3, at | n << 8).unwrap()).collect();
            assert_eq!(got, want, "{at:x}")
        }
        assert_eq!((get(&mut c, 3, 0x500), get(&mut c, 4, 0x500)), (Ok(0), Err(Fault::Invalid)))
    }

    #[test]
    fn v9_has_no_tables() {
        let mut c = machine(64, &[]);
        c.regs.sys[CONTROL] = ON;
        assert_eq!(walk(&c, 0x1234, Some(Access::Write), Who::Now).map(|w| w.real).ok(), Some(0x1234));
        noted(&mut c, 0, Access::Read, 0);
        assert_eq!(c.regs.sys[STATUS], 0)
    }
}
