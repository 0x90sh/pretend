//! Functions of a language that keeps to a convention of its own on every system.

use pretend_recover::world::Plain;
use pretend_recover::{recover_moving, Area, Options, World};
use pretend_ssa::abi::{Conv, Part};
use pretend_ssa::check::check;
use pretend_ssa::text::print;
use pretend_ssa::{Abi, End, Func, Op, Spot, Ty};

const AT: u64 = 0x40_1000;
const CALLED: u64 = 0x40_2000;
/// The call in the first function.
const CALL: u64 = AT + 4;
const RESULTS: [Spot; 2] = [Spot::Reg(0), Spot::Reg(3)];

/// A program for Windows whose functions keep what those of Linux keep, except for rbx, which has a result.
struct Own(Plain);

fn convention() -> Abi {
    let mut keeps = Conv::SysV64.keeps();
    keeps.remove(RESULTS[1]);
    Abi { rets: RESULTS.map(|at| Part { at, ty: Ty::I64 }).to_vec(), keeps, ..Abi::default() }
}

impl World for Own {
    fn bits(&self) -> u32 {
        self.0.bits()
    }
    fn windows(&self) -> bool {
        self.0.windows()
    }
    fn conv(&self) -> Conv {
        Conv::SysV64
    }
    fn area(&self, at: u64) -> Area {
        self.0.area(at)
    }
    fn code(&self, at: u64, to: &mut [u8]) -> usize {
        self.0.code(at, to)
    }
    fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
        self.0.fixed(at, to)
    }
    fn private(&self, at: u64, to: &mut [u8]) -> bool {
        self.0.private(at, to)
    }
    fn import(&self, at: u64) -> Option<u64> {
        self.0.import(at)
    }
    fn abi(&self, at: u64) -> Option<Abi> {
        (at == CALLED).then(convention)
    }
    fn calculated(&self, from: u64) -> Option<Abi> {
        (from == CALL).then(convention)
    }
    fn is_whole(&self, at: u64) -> bool {
        at == CALLED
    }
}

/// What the function returns, if that is a result of its call.
fn returned(f: &Func) -> Vec<Op> {
    f.blocks
        .iter()
        .find_map(|b| if let End::Ret(all) = &b.end { Some(all) } else { None })
        .map_or(vec![], |all| all.iter().map(|v| f.op(*v)).collect())
}

#[test]
fn a_called_function_leaves_a_result_in_a_register_that_the_platform_keeps() {
    let calls: [&[u8]; 2] = [&[0xe8, 0xf7, 0x0f, 0, 0], &[0xff, 0xd0]];
    for call in calls {
        // push rbx / mov rbx, rdi / call, with the address or with rax / mov rax, rbx / pop rbx / ret
        let mut code = vec![0x53, 0x48, 0x89, 0xfb];
        code.extend(call);
        code.extend([0x48, 0x89, 0xd8, 0x5b, 0xc3]);
        // mov dword [rdi], 5 / ret, which leaves rbx alone
        let called = vec![0xc7, 7, 5, 0, 0, 0, 0xc3];
        let parts = vec![(AT, code, Area::Program, true), (CALLED, called, Area::Program, true)];
        let w = Own(Plain { bits: 64, windows: true, parts });
        let (r, why) = recover_moving(&w, AT, &(0x40_0000..0x40_3000), &Options::default()).unwrap();
        let text = print(&r.f);
        assert_eq!((why, check(&r.f)), (None, vec![]), "{text}");
        assert_eq!(r.f.calls[0].abi, convention(), "{text}");
        assert_eq!(returned(&r.f), [Op::Get(1)], "{text}");
        assert!(r.f.notes.iter().all(|n| !n.contains("convention keeps")), "{:?}", r.f.notes)
    }
}
