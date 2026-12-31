//! Code at addresses that need all 64 bits must run as anywhere else, and never be confused with
//! code whose address differs only in the upper bits.

use pretend_core::arch::kinds;
use pretend_core::cpu::{Access, Cpu, Exit, Fault};
use pretend_core::jit::Jit;
use pretend_core::mem::{Mem, Why, R, W, X};
use pretend_core::x86sys;

const LOW: u64 = 0x10_0000;
const STACK: u64 = 0x8_0000;
const TIMES: u64 = 1000;

struct Case {
    kind: &'static str,
    sum: &'static str,
    code: &'static [u32],
    add: usize,
    far: &'static [u64],
}

const CASES: [Case; 6] = [
    Case {
        kind: "ppc64",
        sum: "r3",
        code: &[
            0x3860_0000,
            0x3880_03e8,
            0x4800_0015,
            0x3884_ffff,
            0x2c24_0000,
            0x4082_fff4,
            0x4800_0000,
            0x3863_0003,
            0x4e80_0020,
        ],
        add: 7,
        far: &[0xc000_0000_0010_0000, 0x8000_0000_0010_0000, 0x0012_3456_0010_0000],
    },
    Case {
        kind: "mips64",
        sum: "v0",
        code: &[
            0x6402_0000,
            0x6404_03e8,
            0x0411_0006,
            0,
            0x6484_ffff,
            0x1480_fffc,
            0,
            0x1000_ffff,
            0,
            0x03e0_0008,
            0x6442_0003,
        ],
        add: 10,
        far: &[0x9000_0000_0010_0000, 0x9800_0000_0010_0000, 0xffff_ffff_8010_0000],
    },
    Case {
        kind: "s390x",
        sum: "r2",
        code: &[0xa729_0000, 0xa749_03e8, 0xa7e5_0008, 0xa747_fffe, 0xa7f4_0000, 0x0707_0707, 0xa72b_0003, 0x07fe_07fe],
        add: 6,
        far: &[0x0123_4567_0010_0000, 0xfedc_ba98_0010_0000],
    },
    Case {
        kind: "sparc64",
        sum: "o0",
        code: &[
            0x9010_2000,
            0x9210_23e8,
            0x4000_0007,
            0x0100_0000,
            0x92a2_6001,
            0x12bf_fffd,
            0x0100_0000,
            0x1080_0000,
            0x0100_0000,
            0x81c3_e008,
            0x9002_2003,
        ],
        add: 10,
        far: &[0xfff0_0000_0010_0000, 0x0007_ffff_0010_0000],
    },
    Case {
        kind: "riscv64",
        sum: "a0",
        code: &[0x0000_0513, 0x3e80_0593, 0x0100_00ef, 0xfff5_8593, 0xfe05_9ce3, 0x0000_006f, 0x0035_0513, 0x0000_8067],
        add: 6,
        far: &[0x00ab_cdef_0010_0000, 0xffab_cdef_0010_0000],
    },
    Case {
        kind: "arm64",
        sum: "x0",
        code: &[0xd280_0000, 0xd280_7d01, 0x9400_0004, 0xf100_0421, 0x54ff_ffc1, 0x1400_0000, 0x9100_0c00, 0xd65f_03c0],
        add: 6,
        far: &[0x000f_0000_0010_0000, 0xffff_8000_0010_0000, 0xfff0_0000_0010_0000],
    },
];

/// The x86 case: `xor eax,eax; mov ecx,1000; again: call f; dec ecx; jnz again; jmp $; f: add eax,3;
/// ret`
const X86: [u8; 22] =
    [0x31, 0xc0, 0xb9, 0xe8, 3, 0, 0, 0xe8, 6, 0, 0, 0, 0xff, 0xc9, 0x75, 0xf7, 0xeb, 0xfe, 0x83, 0xc0, 3, 0xc3];

fn machine(kind: &str, fast: bool) -> Box<Cpu> {
    let mut m = Mem::new();
    m.wide = true;
    m.map_zero(STACK, 0x1000, R | W);
    let mut c = Cpu::new(m);
    kinds::find(kind).unwrap().begin(&mut c);
    if fast {
        c.code.jit = Some(Jit::new().unwrap());
        (c.code.sync, c.code.hot) = (true, 3)
    }
    c
}

impl Case {
    fn put(&self, c: &mut Cpu, at: u64, n: u32) {
        c.mem.map_zero(at, 0x1000, R | X);
        let words =
            self.code
                .iter()
                .enumerate()
                .map(|(i, w)| if i == self.add { w - 3 * self.one() + n * self.one() } else { *w });
        let bytes: Vec<u8> = words
            .flat_map(|w| if c.regs.big() || self.kind == "s390x" { w.to_be_bytes() } else { w.to_le_bytes() })
            .collect();
        assert_eq!(c.poke(at, &bytes), bytes.len());
    }

    fn one(&self) -> u32 {
        match self.kind {
            "riscv64" => 1 << 20,
            "arm64" => 1 << 10,
            _ => 1,
        }
    }

    fn run(&self, c: &mut Cpu, at: u64) -> (Exit, u64, u64) {
        c.regs.pc = at;
        let e = c.run(c.icount + 20 * TIMES);
        (e, c.regs.read_slot(c.regs.family().slot(self.sum).unwrap()) as u64, c.regs.pc.wrapping_sub(at))
    }
}

#[test]
fn code_runs_at_every_address() {
    for case in &CASES {
        let mut want = None;
        for fast in [false, true] {
            for at in std::iter::once(&LOW).chain(case.far) {
                let mut c = machine(case.kind, fast);
                case.put(&mut c, *at, 3);
                let had = case.run(&mut c, *at);
                assert_eq!((had.0, had.1), (Exit::Limit, 3 * TIMES), "{} at {at:x}, {fast}", case.kind);
                assert_eq!(*want.get_or_insert(had), had, "{} at {at:x}, {fast}", case.kind);
                assert!(
                    !fast || c.code.lane.insns > 10 * TIMES,
                    "{} at {at:x}: {} compiled",
                    case.kind,
                    c.code.lane.insns
                );
            }
        }
    }
}

#[test]
fn upper_bits_are_part_of_an_address() {
    for case in &CASES {
        for fast in [false, true] {
            let mut c = machine(case.kind, fast);
            let all: Vec<u64> = std::iter::once(LOW).chain(case.far.iter().copied()).collect();
            for (i, at) in all.iter().enumerate() {
                case.put(&mut c, *at, 3 + i as u32)
            }
            for _ in 0..3 {
                for (i, at) in all.iter().enumerate() {
                    let had = case.run(&mut c, *at);
                    assert_eq!((had.0, had.1), (Exit::Limit, (3 + i as u64) * TIMES), "{} at {at:x}, {fast}", case.kind)
                }
            }
        }
    }
}

#[test]
fn x86_has_48_or_57_bits() {
    let run = |fast: bool, more: bool, at: u64| {
        let mut c = machine("x64", fast);
        if more {
            c.regs.sys[x86sys::at::CR4] |= 1 << 12
        }
        c.mem.map_zero(at, 0x1000, R | X);
        c.poke(at, &X86);
        (c.regs.pc, c.regs.r[4]) = (at, STACK + 0x800);
        (c.run(20 * TIMES), c.regs.r[0])
    };
    for fast in [false, true] {
        for (at, bits) in [
            (LOW, 48),
            (0xffff_8000_0010_0000, 48),
            (0x00ab_cdef_0010_0000, 57),
            (0xff12_3456_0010_0000, 57),
            (0x01ab_cdef_0010_0000, 64),
            (0x9000_0000_0010_0000, 64),
        ] {
            for more in [false, true] {
                let no = Fault::Page { at, access: Access::Run, why: Why::NonCanonical };
                let want =
                    if bits <= if more { 57 } else { 48 } { (Exit::Limit, 3 * TIMES) } else { (Exit::Fault(no), 0) };
                assert_eq!(run(fast, more, at), want, "{at:x}, {more}, {fast}")
            }
        }
    }
}
