//! A machine does the same whether an observer looks or not.

use pretend_core::cpu::{Access, Cpu, Exit, Fault};
use pretend_core::interp::Observer;
use pretend_core::mem::{Mem, R, X};
use pretend_core::shade::Regset;

const CODE: u64 = 0x1_0000;
const NOTHING: u64 = 0x5_0000;

/// By operations, instructions, blocks, borders, and with and without labels.
struct Look<const HOW: u8>;
impl<const HOW: u8> Observer for Look<HOW> {
    const OPS: bool = HOW == 0;
    const BLOCKS: bool = HOW == 2;
    const BORDERS: bool = HOW == 3;
    const SPARSE: bool = HOW >= 4;
    fn live(&self) -> Regset {
        if HOW == 4 {
            Regset::ALL
        } else {
            Regset::NONE
        }
    }
}

fn machine(code: &[u8]) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | X);
    let mut c = Cpu::new(m);
    c.poke(CODE, code);
    (c.regs.pc, c.regs.r[6]) = (CODE, NOTHING);
    c
}

#[test]
fn a_read_modify_write_faults_as_a_write() {
    // add [rsi], eax and add eax, [rsi]
    for (code, want) in [([0x01, 0x06], Access::Write), ([0x03, 0x06], Access::Read)] {
        let look = |e: Exit| match e {
            Exit::Fault(Fault::Page { at, access, .. }) => (at, access),
            e => panic!("{e:?}"),
        };
        let run = |f: fn(&mut Cpu) -> Exit| look(f(&mut machine(&code)));
        let all = [
            run(|c| c.run(10)),
            run(|c| c.run_observed(10, &mut Look::<0>)),
            run(|c| c.run_observed(10, &mut Look::<1>)),
            run(|c| c.run_observed(10, &mut Look::<2>)),
            run(|c| c.run_observed(10, &mut Look::<3>)),
            run(|c| c.run_observed(10, &mut Look::<4>)),
            run(|c| c.run_observed(10, &mut Look::<5>)),
        ];
        assert_eq!(all, [(NOTHING, want); 7])
    }
}
