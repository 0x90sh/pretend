//! Cases with expected values taken from the manuals or computed by hand.

use super::*;
use crate::cpu::Exit;
use crate::jit::Jit;
use crate::mem::{Mem, R, W, X};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;

fn bytes(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn run(feat: u64, code: &str, data: &str, set: impl Fn(&mut Regs)) -> (Exit, Box<Cpu>) {
    let one = |fast: bool| {
        let mut m = Mem::new();
        m.map_zero(CODE, 0x1000, R | W | X);
        m.map_zero(DATA, 0x1000, R | W);
        let mut c = Cpu::new(m);
        c.regs = Regs { arch: Arch::M68k, bits: 32, mode: mode::BIG | mode::KERNEL, ..Default::default() };
        (FAMILY.reset)(&mut c.regs);
        c.profile.feat = feat;
        (c.regs.r[8], c.regs.r[15]) = (DATA, DATA + 0x80);
        c.poke(CODE, &bytes(&format!("{code} 4afc")));
        c.poke(DATA, &bytes(data));
        set(&mut c.regs);
        (FAMILY.enter)(&mut c.regs, CODE);
        if fast {
            c.code.jit = Some(Jit::new().unwrap());
            (c.code.sync, c.code.hot) = (true, 0)
        }
        (c.run(1000), c)
    };
    let ((e, c), (e2, c2)) = (one(false), one(true));
    assert_eq!((e, c.regs.pc, c.icount, get_sr(&c.regs)), (e2, c2.regs.pc, c2.icount, get_sr(&c2.regs)), "{code}");
    assert_eq!((&c.regs.r[..16], c.regs.fsr), (&c2.regs.r[..16], c2.regs.fsr), "{code}");
    assert_eq!(at(&c, DATA, 0x100), at(&c2, DATA, 0x100), "{code}");
    (e, c)
}

fn at(c: &Cpu, a: u64, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    c.peek(a, &mut b);
    b
}

fn float(c: &Cpu, a: u64) -> f64 {
    f64::from_be_bytes(at(c, a, 8).try_into().unwrap())
}

const END: Exit = Exit::Fault(Fault::Invalid);

#[test]
fn numbers_as_text() {
    let (e, c) = run(0, "8340 0000 8581 3030", "", |r| (r.r[0], r.r[1], r.r[2]) = (0x3337, 0xffff_ffff, 0xaaaa_aaaa));
    assert_eq!((e, c.regs.r[1], c.regs.r[2]), (END, 0xffff_ff37, 0xaaaa_3337));
    let (_, c) = run(0, "8348 0001", "3132", |r| (r.r[8], r.r[9]) = (DATA + 2, DATA + 0x11));
    assert_eq!((at(&c, DATA + 0x10, 1), c.regs.r[8], c.regs.r[9]), (vec![0x13], DATA, DATA + 0x10));
    let (_, c) = run(0, "8388 0100", "31", |r| (r.r[8], r.r[9]) = (DATA + 1, DATA + 0x12));
    assert_eq!((at(&c, DATA + 0x10, 2), c.regs.r[8], c.regs.r[9]), (vec![4, 1], DATA, DATA + 0x10));
}

#[test]
fn traps_and_returns() {
    for (code, sr, want) in [
        ("4e76", 0x2702, Some(7)),
        ("4e76", 0x271d, None),
        ("57fc", 0x2704, Some(7)),
        ("56fa 1234", 0x2704, None),
        ("50fb 1234 5678", 0x2700, Some(7)),
    ] {
        let (e, c) = run(0, code, "", |r| set_sr(r, sr));
        assert_eq!(e, want.map_or(END, |n| Exit::Fault(Fault::Trap(n))), "{code}");
        assert_eq!(
            c.regs.pc,
            if want.is_some() { CODE } else { CODE + code.replace(' ', "").len() as u64 / 2 },
            "{code}"
        );
    }
    let (e, c) = run(0, "4e77 4e71 4e71", "ffff 00010004", |r| r.r[15] = DATA);
    assert_eq!((e, c.regs.pc, get_sr(&c.regs), c.regs.r[15]), (END, CODE + 6, 0x271f, DATA + 6));
    let (_, c) = run(0, "4e73 4e71 4e71", "001f 00010004 0080", |r| (r.r[15], r.sys[STACKS]) = (DATA, 0x7000));
    assert_eq!((c.regs.pc, get_sr(&c.regs), c.regs.r[15], c.regs.sys[STACKS + 2]), (CODE + 6, 0x1f, 0x7000, DATA + 8));
    let (_, c) = run(0, "4e73 4e71 4e71", "3000 00000000 1064 0000 2700 00010004 2018 12345678", |r| {
        set_sr(r, 0x2700);
        (r.r[15], r.sys[STACKS + 1]) = (DATA, DATA + 10)
    });
    assert_eq!(
        (c.regs.pc, get_sr(&c.regs), c.regs.r[15], c.regs.sys[STACKS + 1]),
        (CODE + 6, 0x2700, DATA + 8, DATA + 22)
    );
    assert_eq!(run(0, "4e73", "2700 00010004 f000", |r| r.r[15] = DATA).0, Exit::Fault(Fault::Trap(14)));
    assert_eq!(run(0, "4e73", "", |r| set_sr(r, 0)).0, Exit::Fault(Fault::Protection));
}

#[test]
fn even_addresses() {
    for (feat, want) in [(feat::M68000, Exit::Fault(Fault::Align)), (feat::M68020, END)] {
        assert_eq!(run(feat, "3028 0001", "123456", |_| ()).0, want, "{feat:x}");
    }
    let (e, c) = run(0, "4ed0", "", |r| r.r[8] = CODE + 1);
    assert_eq!((e, c.regs.pc), (Exit::Fault(Fault::Align), CODE + 1));
}

#[test]
fn multiply_and_accumulate() {
    let v5 = feat::CFV4E;
    let acc = |c: &Cpu| (mac::get(&c.regs, 0), mac::get_ext(&c.regs, 0) & 0xffff);
    let signed = |r: &mut Regs| (r.r[0], r.r[1], r.r[2], r.sys[MACSR]) = (0xffff_fffd, 5, 2, 0);
    assert_eq!(acc(&run(v5, "a200 0800", "", signed).1), (0xffff_fff1, 0xffff));
    assert_eq!(acc(&run(v5, "a200 0800 a400 0900", "", signed).1), (0xffff_fff7, 0xffff));
    let fraction =
        |r: &mut Regs| (r.r[0], r.r[1], r.r[2], r.sys[MACSR]) = (0x4000_0000, 0x4000_0000, 0x2000_0000, 0x20);
    assert_eq!(acc(&run(v5, "a200 0800", "", fraction).1).0, 0x2000_0000);
    assert_eq!(acc(&run(v5, "a200 0800 a400 0900", "", fraction).1).0, 0x1000_0000);
    let (_, c) = run(v5, "a200 0800", "", |r| (r.r[0], r.r[1], r.sys[MACSR]) = (0xc000_0000, 0x4000_0000, 0x20));
    assert_eq!((acc(&c).0, c.regs.sys[MACSR] & 0xf), (0xe000_0000, 8));
}

#[test]
fn state_of_the_float_unit() {
    let start = |r: &mut Regs| r.fsr = 0;
    let (_, c) = run(0, "f23c 4000 00000007 f23c 4021 fffffffe f210 7400", "", start);
    assert_eq!((float(&c, DATA), c.regs.fsr >> 16 & 0xff), (1.0, 0x83));
    let (_, c) = run(0, "f23c 4000 00000007 f23c 4025 00000002 f210 7400", "", start);
    assert_eq!((float(&c, DATA), c.regs.fsr >> 16 & 0xff), (-1.0, 4));
    let (_, c) = run(0, "f23c 4000 00000001 f23c 4020 00000000", "", start);
    assert_eq!(c.regs.fsr, 0x0200_0410);
    let (_, c) = run(0, "f23c 4000 00000001 f23c 4020 00000003", "", start);
    assert_eq!(c.regs.fsr, 0x0000_0208);
    let (e, c) = run(0, "f23c 4000 00000001 f23c 4020 00000000", "", |r| (r.fsr, r.fcr) = (0, 0x400));
    assert_eq!(
        (e, c.regs.pc, fpu::get(&c.regs, 0)),
        (Exit::Fault(Fault::Trap(50)), CODE + 8, 0x3fff_8000_0000_0000_0000)
    );
    let (_, c) =
        run(0, "f23c 4880 3fff0000 c0000000 00000000 f210 7480 f23c 550e 4480f0cf064dd592 f228 7500 0008", "", start);
    assert_eq!((float(&c, DATA), float(&c, DATA + 8)), (1.5, -0.8522008497671888));
}

/// Paging is enabled with the supervisor tables at DATA and the user tables at DATA + 200h. `t`
/// holds offsets from DATA and their values.
fn paged(feat: u64, big: bool, t: &[(u64, u32)]) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(DATA, 0x4000, R | W | X);
    let mut c = Cpu::new(m);
    c.regs = Regs { arch: Arch::M68k, bits: 32, mode: mode::BIG | mode::KERNEL, ..Default::default() };
    (FAMILY.reset)(&mut c.regs);
    c.profile.feat = feat;
    t.iter().for_each(|(at, v)| _ = c.poke_real(DATA + at, &v.to_be_bytes()));
    for (n, v) in [(3, if big { 0xc000 } else { 0x8000 }), (0x806, DATA + 0x200), (0x807, DATA)] {
        c.regs.sys[control_at(n)] = v
    }
    entered(&mut c);
    assert!(c.paged());
    c
}

fn long_at(c: &Cpu, a: u64) -> u32 {
    let mut b = [0; 4];
    c.peek_real(DATA + a, &mut b);
    u32::from_be_bytes(b)
}

#[test]
fn three_levels_of_tables() {
    use crate::arch::tables::{place, walk, Bad, Who};
    use crate::cpu::Access;
    use crate::mem::Why;
    use unit::wrong::*;
    let refused = |c: &mut Cpu, at: u64, a: Access, who: Who, n: u8| {
        let why = if matches!(n, FLAT | WRITE | SYSTEM) { Why::Refused } else { Why::Missing };
        assert_eq!(walk(c, at, Some(a), who).err(), Some(Bad(why, n)), "{at:x} {a:?} {who:?}")
    };
    let (at, way) = (0xaabb_0000u64, [(0x55 * 4, DATA as u32 + 0x402), (0x400 + 0x2e * 4, DATA as u32 + 0x603)]);
    let page = |n: u64| 0x600 + (0x30 + n) * 4;
    let mut c = paged(
        feat::M68040,
        false,
        &[
            &way[..],
            &[
                (page(0), 0x0012_3001),
                (page(1), 0x0045_6083),
                (page(2), 0x0045_7005),
                (page(3), DATA as u32 + 0x702),
                (0x700, 0x0077_7003),
                (page(4), DATA as u32 + 0x706),
                (0x704, DATA as u32 + 0x702),
                (page(5), 0x0045_6000),
            ],
        ]
        .concat(),
    );
    assert_eq!(place(&mut c, at + 0x123, Access::Read), Ok(0x12_3123));
    assert_eq!(
        (long_at(&c, 0x55 * 4) & 8, long_at(&c, 0x400 + 0x2e * 4) & 8, long_at(&c, page(0))),
        (8, 8, 0x0012_3009)
    );
    assert_eq!(place(&mut c, at + 0x123, Access::Write), Ok(0x12_3123));
    assert_eq!(long_at(&c, page(0)), 0x0012_3019);
    assert_eq!(place(&mut c, at + 0x1ffe, Access::Run), Ok(0x45_6ffe));
    assert_eq!(place(&mut c, at + 0x3010, Access::Write), Ok(0x77_7010));
    assert_eq!((long_at(&c, 0x700), long_at(&c, page(3))), (0x0077_701b, DATA as u32 + 0x702));
    refused(&mut c, at + 0x2000, Access::Write, Who::Now, WRITE);
    refused(&mut c, at + 0x4000, Access::Read, Who::Now, INDIRECT);
    refused(&mut c, at + 0x5000, Access::Read, Who::Now, PAGE);
    refused(&mut c, at + 0x100_0000, Access::Read, Who::Now, POINTER);
    refused(&mut c, 0, Access::Read, Who::Now, ROOT);
    refused(&mut c, at, Access::Read, Who::User, ROOT);
    c.poke_real(DATA + 0x200 + 0x55 * 4, &(DATA as u32 + 0x406).to_be_bytes());
    refused(&mut c, at + 0x1000, Access::Read, Who::User, SYSTEM);
    refused(&mut c, at, Access::Write, Who::User, WRITE);

    let mut c = paged(feat::M68060, true, &[&way[..], &[(0x600 + 0x18 * 4, 0x0012_3001)]].concat());
    assert_eq!(place(&mut c, at + 0x1123, Access::Read), Ok(0x12_3123));
    assert_eq!(place(&mut c, at + 0x123, Access::Read), Ok(0x12_2123));
}

#[test]
fn places_without_tables() {
    use crate::arch::tables::place;
    use crate::cpu::Access;
    let mut c = paged(feat::M68040, false, &[]);
    for (n, v) in [(6, 0x800f_c000), (4, 0xc000_8000), (7, 0xa000_c004)] {
        c.regs.sys[control_at(n)] = v
    }
    assert_eq!(place(&mut c, 0x8512_3456, Access::Write), Ok(0x8512_3456));
    assert!(place(&mut c, 0x8512_3456, Access::Run).is_err() && place(&mut c, 0x9012_3456, Access::Read).is_err());
    assert!(place(&mut c, 0xc000_0000, Access::Run).is_err() && place(&mut c, 0xa000_0000, Access::Write).is_err());
    assert_eq!(place(&mut c, 0xa000_0000, Access::Read), Ok(0xa000_0000));
    set_sr(&mut c.regs, 0);
    assert_eq!(place(&mut c, 0xc000_0000, Access::Run), Ok(0xc000_0000));
    c.regs.sys[control_at(3)] = 0;
    entered(&mut c);
    assert!(c.paged() && place(&mut c, 0xa000_0000, Access::Write).is_err());
    assert_eq!(place(&mut c, 0x1234_5678, Access::Write), Ok(0x1234_5678));
    c.regs.sys[control_at(7)] = 0;
    entered(&mut c);
    assert!(!c.paged());
    let (_, c) = run(feat::CFV4E, "4e7b 0004", "", |r| r.r[0] = 0xffff_c004);
    assert_eq!(crate::arch::tables::walk(&c, 0, Some(Access::Write), crate::arch::tables::Who::Now).unwrap().real, 0);
}

#[test]
fn a_question_about_a_place() {
    let set = |r: &mut Regs| {
        r.r[8] = 0x0000_1234;
        (r.sys[control_at(0x806)], r.sys[control_at(0x807)], r.sys[control_at(1)]) = (DATA + 0x200, DATA, 5)
    };
    let mut t = vec![0; 0x700];
    for (at, v) in [(0u64, DATA as u32 + 0x402), (0x400, DATA as u32 + 0x603), (0x604, 0x0065_4741)] {
        t[at as usize..at as usize + 4].copy_from_slice(&v.to_be_bytes())
    }
    let t: String = t.iter().map(|b| format!("{b:02x}")).collect();
    let (_, c) = run(feat::M68040, "f568 4e7a 0805 f548 4e7a 1805", &t, set);
    assert_eq!((c.regs.r[0], c.regs.r[1]), (0x65_4741, 0x65_4751));
    let (_, c) = run(feat::M68040, "f568 4e7a 0805", "", set);
    assert_eq!(c.regs.r[0], 0);
    let (_, c) = run(feat::M68040, "f568 4e7a 0805", "", |r| {
        set(r);
        r.sys[control_at(6)] = 0xffc000
    });
    assert_eq!(c.regs.r[0], 3);
    let (e, c) = run(feat::M68060, "f5c8", "", set);
    assert_eq!((e, c.regs.r[8]), (END, 0x1234));
    assert_eq!(run(feat::M68040, "f568", "", |r| set_sr(r, 0)).0, Exit::Fault(Fault::Protection));
}
