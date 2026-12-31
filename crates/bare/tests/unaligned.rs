//! Misaligned addresses are reported with the access that caused them.

use pretend_bare::{number, on, Access, End, Machine, R, W, X};
use std::cell::Cell;
use std::rc::Rc;
use Access::{Read, Run, Write};

const CODE: u64 = 0x10000;
const DATA: u64 = 0x20000;

type Case = (&'static str, &'static str, &'static [u8], &'static [(&'static str, u64)], (u64, u32, Access));

const CASES: &[Case] = &[
    ("mips", "", &[0x8c, 0x88, 0, 1], &[("a0", DATA)], (DATA + 1, 4, Read)),
    ("mips", "", &[0xac, 0x88, 0, 1], &[("a0", DATA)], (DATA + 1, 4, Write)),
    ("mips", "", &[0xc0, 0x88, 0, 1], &[("a0", DATA)], (DATA + 1, 4, Read)),
    ("mips", "", &[0xe0, 0x88, 0, 1], &[("a0", DATA)], (DATA + 1, 4, Write)),
    ("mips", "", &[1, 0, 0, 8, 0, 0, 0, 0], &[("t0", DATA + 2)], (DATA + 2, 0, Run)),
    ("mips", "", &[1, 0, 0, 8, 0xa4, 0x88, 0, 1], &[("t0", CODE), ("a0", DATA)], (DATA + 1, 2, Write)),
    ("riscv64", "", &[0xaf, 0x22, 0x05, 0x10], &[("a0", DATA + 2)], (DATA + 2, 4, Read)),
    ("riscv64", "", &[0xaf, 0x22, 0x65, 0x18], &[("a0", DATA + 2)], (DATA + 2, 4, Write)),
    ("riscv64", "", &[0xaf, 0x22, 0x65, 0x00], &[("a0", DATA + 2)], (DATA + 2, 4, Write)),
    ("sparc", "", &[0xd2, 0x02, 0x20, 1], &[("o0", DATA)], (DATA + 1, 4, Read)),
    ("sparc", "", &[0xd2, 0x22, 0x20, 1], &[("o0", DATA)], (DATA + 1, 4, Write)),
    ("sparc", "", &[0xd4, 0x1a, 0x20, 4], &[("o0", DATA)], (DATA + 4, 8, Read)),
    ("sparc", "", &[0x81, 0xc2, 0x20, 1, 1, 0, 0, 0], &[("o0", DATA)], (DATA + 1, 0, Run)),
    ("ppc", "", &[0x7c, 0x60, 0x20, 0x28], &[("r4", DATA + 2)], (DATA + 2, 4, Read)),
    ("ppc", "", &[0x7c, 0x60, 0x21, 0x2d], &[("r4", DATA + 2)], (DATA + 2, 4, Write)),
    ("arm", "", &[0x9f, 0x0f, 0x91, 0xe1], &[("r1", DATA + 2)], (DATA + 2, 4, Read)),
    ("arm", "", &[0x92, 0x0f, 0x81, 0xe1], &[("r1", DATA + 2)], (DATA + 2, 4, Write)),
    ("arm", "", &[0x11, 0xff, 0x2f, 0xe1], &[("r1", CODE + 6)], (CODE + 6, 0, Run)),
    ("arm64", "", &[0x20, 0x7c, 0x5f, 0xc8], &[("x1", DATA + 4)], (DATA + 4, 8, Read)),
    ("arm64", "", &[0x22, 0x7c, 0xa0, 0xc8], &[("x1", DATA + 4)], (DATA + 4, 8, Write)),
    ("arm64", "", &[0x20, 0, 0x1f, 0xd6], &[("x1", CODE + 6)], (CODE + 6, 0, Run)),
    ("m68k", "m68000", &[0x30, 0x10], &[("a0", DATA + 1)], (DATA + 1, 2, Read)),
    ("m68k", "m68000", &[0x30, 0x80], &[("a0", DATA + 1)], (DATA + 1, 2, Write)),
    ("m68k", "m68000", &[0x52, 0x50], &[("a0", DATA + 1)], (DATA + 1, 2, Read)),
    ("m68k", "m68000", &[0x4e, 0xd0], &[("a0", CODE + 5)], (CODE + 5, 0, Run)),
    ("tricore", "", &[0x54, 0x20], &[("a2", DATA + 1)], (DATA + 1, 4, Read)),
    ("tricore", "", &[0x74, 0x20], &[("a2", DATA + 1)], (DATA + 1, 4, Write)),
    ("s390x", "", &[0xba, 0x12, 0x30, 0], &[("r3", DATA + 2)], (DATA + 2, 4, Write)),
    ("s390x", "", &[0xe3, 0x40, 0x30, 0, 0, 0x8f], &[("r3", DATA + 8)], (DATA + 8, 16, Read)),
];

#[test]
fn the_access_is_named() {
    let mut wrong = vec![];
    for (i, (name, model, code, regs, want)) in CASES.iter().enumerate() {
        for hooked in [false, true] {
            let mut m = Machine::new(name).unwrap();
            if !model.is_empty() {
                m.set_model(model).unwrap()
            }
            m.map(CODE, 0x1000, R | X).unwrap();
            m.map(DATA, 0x1000, R | W | X).unwrap();
            m.write(CODE, code).unwrap();
            for (r, v) in *regs {
                m.set_reg(r, *v).unwrap()
            }
            let seen = Rc::new(Cell::new(None));
            let s = seen.clone();
            if hooked {
                m.hook(on::INTERRUPT, 1, 0, move |_, e| {
                    assert_eq!(e.at, number::ALIGN as u64);
                    s.set(Some((e.value, e.len, [Read, Write, Run][e.more as usize])));
                    false
                });
            }
            let end = m.run(CODE, &[], 4);
            let got = if let End::Align { at, len, access } = end { Some((at, len, access)) } else { None };
            if got != Some(*want) || hooked && seen.get() != got {
                wrong.push(format!(
                    "{i} {name} {code:x?}: {end:x?}, the hook heard {:x?}, but it is {want:x?}",
                    seen.get()
                ))
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}
