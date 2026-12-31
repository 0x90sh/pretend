//! Accesses across the border between memory and devices, or between pieces of a page, happen
//! completely or not at all.

use pretend_core::cpu::{Access, Cpu, Exit, Fault};
use pretend_core::cuts::Cut;
use pretend_core::jit::Jit;
use pretend_core::mem::{Back, Mem, Why, R, W, X};
use pretend_core::outside::Wish;

const CODE: u64 = 0x1_0000;
const RAM: u64 = 0x2_0000;
const DEVICE: u64 = RAM + 0x1000;

fn machine(code: &[u8], fast: bool) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | X);
    m.map_zero(RAM, 0x1000, R | W);
    m.map(DEVICE, 0x1000, R | W, Back::Device(1), 0, 0, DEVICE);
    let mut c = Cpu::new(m);
    c.poke(CODE, code);
    if fast {
        c.code.jit = Some(Jit::new().unwrap());
        (c.code.sync, c.code.hot) = (true, 0)
    }
    c.regs.pc = CODE;
    c.poke(RAM + 0xff0, &[0x11; 16]);
    c
}

fn step(c: &mut Cpu, device: &mut [u8; 16], refuse: bool) -> (Exit, Vec<Wish>) {
    let mut asked = vec![];
    let e = match c.run(c.icount + 1) {
        Exit::Fault(Fault::Outside(w)) => c.finish(w, |_, w| {
            asked.push(w);
            let mut b = [0; 8];
            match w {
                Wish::Read { at, len } => {
                    b[..len as usize].copy_from_slice(&device[(at - DEVICE) as usize..][..len as usize])
                }
                Wish::Write { .. } if refuse => return None,
                Wish::Write { at, len, value } => device[(at - DEVICE) as usize..][..len as usize]
                    .copy_from_slice(&value.to_le_bytes()[..len as usize]),
                w => panic!("{w:?}"),
            }
            Some(u64::from_le_bytes(b))
        }),
        e => e,
    };
    (e, asked)
}

fn ram(c: &Cpu) -> [u8; 16] {
    let mut b = [0; 16];
    c.peek(RAM + 0xff0, &mut b);
    b
}

#[test]
fn a_write_over_the_end_of_memory_is_whole() {
    for code in [
        &[0x48, 0x89, 0x03][..],
        &[0x48, 0x01, 0x03],
        &[0x48, 0x87, 0x03],
        &[0xf3, 0x0f, 0x7f, 0x03],
        &[0xf0, 0x48, 0x0f, 0xc1, 0x03],
    ] {
        for fast in [false, true] {
            let what = format!("{code:02x?} {fast}");
            let mut c = machine(code, fast);
            (c.regs.r[3], c.regs.r[0]) = (DEVICE - 4, 0x0202_0202_0303_0303);
            c.regs.v[0].bytes_mut()[..16].copy_from_slice(&[7; 16]);
            let (mut device, before) = ([0x44; 16], c.regs.clone());
            let (e, _) = step(&mut c, &mut device, true);
            assert!(matches!(e, Exit::Fault(Fault::Outside(Wish::Write { .. }))), "{what}: {e:?}");
            assert_eq!((ram(&c), c.regs.normal() == before.normal(), c.icount), ([0x11; 16], true, 0), "{what}");
            let (e, _) = step(&mut c, &mut device, false);
            assert_eq!((e, c.icount), (Exit::Limit, 1), "{what}");
            let mut old = [0x11; 8];
            old[4..].fill(0x44);
            let new = match code[code.len() - 2] {
                0x01 | 0xc1 => u64::from_le_bytes(old).wrapping_add(0x0202_0202_0303_0303),
                0x7f => 0x0707_0707_0707_0707,
                _ => 0x0202_0202_0303_0303,
            };
            let mut have = [0; 8];
            have[..4].copy_from_slice(&ram(&c)[12..]);
            have[4..].copy_from_slice(&device[..4]);
            assert_eq!(u64::from_le_bytes(have), new, "{what}");
            assert!(ram(&c)[..12] == [0x11; 12] && (code[1] == 0x0f || device[4..] == [0x44; 12]), "{what}")
        }
    }
}

#[test]
fn a_piece_that_cannot_be_written_stops_the_whole_write() {
    for (at, fast) in [(0x100, false), (0x100, true), (0xff8, false), (0xff8, true)] {
        let mut c = machine(&[0xc5, 0xfe, 0x7f, 0x03], fast);
        c.regs.v[0].bytes_mut().fill(7);
        c.regs.r[3] = RAM + at;
        let last = RAM + at + 24;
        c.map(DEVICE, 0x1000, R | W, Back::Zero, 0, 0, DEVICE);
        assert!(c.cut(last, 1, |c| Some(Cut { prot: R, ..c.unwrap() })));
        let mut asked = 0;
        let e = match c.run(1) {
            Exit::Fault(Fault::Outside(w)) => c.finish(w, |_, _| {
                asked += 1;
                Some(0)
            }),
            e => e,
        };
        assert_eq!(e, Exit::Fault(Fault::Page { at: last, access: Access::Write, why: Why::Denied }), "{at:x} {fast}");
        assert_eq!(asked, 0);
        let mut b = [1; 8];
        c.peek(RAM + at, &mut b);
        assert_eq!(b, if at == 0x100 { [0; 8] } else { [0x11; 8] })
    }
}
