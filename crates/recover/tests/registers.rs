//! Values in registers around calls, most of all those that only AVX-512 has: what the code of the called
//! function does to them decides.

use pretend_recover::world::Plain;
use pretend_recover::{recover, Area, Options, World};
use pretend_ssa::abi::{Conv, Part};
use pretend_ssa::check::check;
use pretend_ssa::eval::{run, Left, Outside, W};
use pretend_ssa::text::print;
use pretend_ssa::{Abi, Call, Func, Mem, Native, Spot, Ty};
use std::collections::BTreeMap;

const AT: u64 = 0x40_1000;
const CALLED: u64 = 0x40_2000;
/// Where the called function may go on.
const LAST: u64 = 0x40_3000;
/// Where rdi points to.
const DATA: u64 = 0x1_0000;

/// push rbx / mov rbx, rdi / vmovdqu64 zmm17, [rdi] / kmovq k3, [rdi + 64] / lea rdi, [rdi + 128] / call
/// vmovdqu64 [rbx + 192], zmm17 / kmovq [rbx + 256], k3 / pop rbx / ret
const HOLDS: &str = "534889fb62e1fe486f0fc4e1f8905f40488dbf80000000e8e40f0000\
                     62e1fe487f4b03c4e1f8919b000100005bc3";

const VALUES: [Spot; 2] = [Spot::Vec(17), Spot::Mask(3)];

/// Code, and the addresses of functions with a prototype that only has the first argument.
struct Told(Plain, Vec<u64>);

impl World for Told {
    fn bits(&self) -> u32 {
        self.0.bits()
    }
    fn windows(&self) -> bool {
        self.0.windows()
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
        let params = vec![Part { at: Spot::Reg(7), ty: Ty::I64 }];
        self.1.contains(&at).then(|| Abi { params, keeps: Conv::SysV64.keeps(), ..Abi::default() })
    }
}

fn recovered(parts: &[(u64, &str)], told: &[u64]) -> (Func, String) {
    let part = |x: &(u64, &str)| {
        let b = (0..x.1.len() / 2).map(|i| u8::from_str_radix(&x.1[2 * i..2 * i + 2], 16).unwrap()).collect();
        (x.0, b, Area::Program, true)
    };
    let w = Plain { bits: 64, windows: false, parts: parts.iter().map(part).collect() };
    let f = recover(&Told(w, told.to_vec()), AT, &Options::default()).unwrap().f;
    let text = print(&f);
    assert_eq!(check(&f), Vec::<String>::new(), "{text}");
    (f, text)
}

/// Memory, and a called function that changes the values if they are given to it.
struct Around {
    mem: BTreeMap<u64, u8>,
    change: fn(u64) -> u64,
}

impl Outside for Around {
    fn stack(&self) -> u64 {
        0x7f_0ff8
    }

    fn load(&mut self, _: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        to.iter_mut().zip(at..).for_each(|(b, a)| *b = self.mem.get(&a).copied().unwrap_or(0));
        Ok(())
    }

    fn store(&mut self, _: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        self.mem.extend((at..).zip(from.iter().copied()));
        Ok(())
    }

    fn call(&mut self, _: &Func, c: &Call, args: &[W]) -> Result<Vec<W>, String> {
        let given = |at: Spot| c.abi.params.iter().zip(args).find(|x| x.0.at == at).map(|x| x.1.map(self.change));
        c.abi.rets.iter().map(|p| given(p.at).ok_or(format!("{} does not get its old value", p.at))).collect()
    }

    fn native(&mut self, _: &Func, n: &Native, _: &[W]) -> Result<Vec<W>, String> {
        Err(format!("the instruction at {:#x} stays", n.at))
    }
}

/// What the caller stores after the call: eight parts of the vector, and the mask.
fn stored(f: &Func, text: &str, change: fn(u64) -> u64) -> [u64; 9] {
    let first = |i: u64| 0x0101_0101_0101_0101 * (i + 1);
    let mem = (0..9).flat_map(|i| (DATA + 8 * i..).zip(first(i).to_le_bytes())).collect();
    let mut out = Around { mem, change };
    assert_eq!(f.abi.params.iter().map(|p| p.at).collect::<Vec<Spot>>(), [Spot::Reg(7)], "{text}");
    let left = run(f, &[[DATA, 0, 0, 0, 0, 0, 0, 0]], &mut out, 1000);
    assert!(matches!(left, Ok(Left::Ret(_))), "{left:?}\n{text}");
    std::array::from_fn(|i| {
        let mut b = [0; 8];
        out.load(Mem::FLAT, DATA + 192 + 8 * i as u64, &mut b).unwrap();
        u64::from_le_bytes(b)
    })
}

#[test]
fn values_live_through_a_call_that_leaves_them_alone() {
    // mov dword [rdi], 5 / ret
    let (f, text) = recovered(&[(AT, HOLDS), (CALLED, "c70705000000c3")], &[]);
    let c = &f.calls[0].abi;
    let is_named = |s: &Spot| c.params.iter().chain(&c.rets).any(|p| p.at == *s);
    assert!(!VALUES.iter().any(is_named), "{text}");
    assert!(f.notes.iter().all(|n| !n.contains("after the call")), "{text}");
    // what the call keeps is only listed for registers that new code of that function could save
    assert!(!VALUES.iter().any(|s| c.keeps.has(*s)), "{text}");
    assert_eq!(stored(&f, &text, |v| v), std::array::from_fn(|i| 0x0101_0101_0101_0101 * (i as u64 + 1)))
}

#[test]
fn a_called_function_takes_and_returns_them() {
    let all = [
        // vpaddq zmm17, zmm17, zmm17 / kaddq k3, k3, k3 / mov dword [rdi], 5 / ret
        "62a1f540d4c9c4e1e44adbc70705000000c3",
        // cmp dword [rdi], 0 / je +11 / vpxord zmm17, zmm17, zmm17 / kxorq k3, k3, k3 / mov dword [rdi], 5 / ret
        "833f00740b62a17540efc9c4e1e447dbc70705000000c3",
    ];
    // a prototype cannot name them, so the code has the last word
    for (called, told) in all.into_iter().flat_map(|c| [(c, vec![]), (c, vec![CALLED])]) {
        let (f, text) = recovered(&[(AT, HOLDS), (CALLED, called)], &told);
        let c = &f.calls[0].abi;
        for (s, ty) in VALUES.into_iter().zip([Ty::V512, Ty::I64]) {
            for list in [&c.params, &c.rets] {
                assert!(list.iter().any(|p| (p.at, p.ty) == (s, ty)), "{s} in {called}\n{text}")
            }
        }
        assert!(f.notes.iter().all(|n| !n.contains("after the call")), "{text}");
        let twice = std::array::from_fn(|i| 0x0202_0202_0202_0202 * (i as u64 + 1));
        assert_eq!(stored(&f, &text, |v| v.wrapping_mul(2)), twice, "{text}")
    }
}

#[test]
fn nothing_is_left_of_them_after_a_call_that_is_not_known() {
    // jmp rax
    let (f, text) = recovered(&[(AT, HOLDS), (CALLED, "ffe0")], &[]);
    for s in VALUES {
        let what = format!("{s} is not known after the call");
        assert!(f.notes.iter().any(|n| n.contains(&what)), "{text}")
    }
}

/// sub rsp, 8 / vpaddd zmm0, zmm0, zmm0 / call CALLED / call LAST / add rsp, 8 / ret
const BETWEEN: &str = "4883ec0862f17d48fec0e8f10f0000e8ec1f00004883c408c3";

#[test]
fn a_value_goes_from_one_called_function_to_the_next() {
    // vmovdqu64 zmm17, [rdi] / ret, and vmovdqu64 [rdi], zmm17 / ret
    let (f, text) = recovered(&[(AT, BETWEEN), (CALLED, "62e1fe486f0fc3"), (LAST, "62e1fe487f0fc3")], &[]);
    let is_named = |all: &[Part]| all.iter().any(|p| (p.at, p.ty) == (VALUES[0], Ty::V512));
    assert!(is_named(&f.calls[0].abi.rets) && is_named(&f.calls[1].abi.params), "{text}");
    assert!(!is_named(&f.abi.params), "{text}")
}

/// push rbx / mov rbx, rdi / mov rcx, [rdi] / lea rdi, [rdi + 128] / call / mov [rbx + 192], rcx / pop rbx / ret
const USES_RCX: &str = "534889fb488b0f488dbf80000000e8ed0f000048898bc00000005bc3";
/// cmp dword [rdi], 0 / je +11 / push rcx / mov ecx, 1 / add rsp, 8 / ret / push rcx / pop rcx / nop / jmp LAST
const TWO_ENDS: &str = "833f00740b51b9010000004883c408c3515990e9e80f0000";

/// On one way back the register is 1, on the other it has what the function at the end leaves there.
#[test]
fn a_function_at_the_end_has_a_say() {
    // mov dword [rdi], 5 / ret, and the same behind cmp dword [rdi], 0 / jne +5 / mov ecx, 2
    for last in ["c70705000000c3", "833f007505b902000000c70705000000c3"] {
        let (f, text) = recovered(&[(AT, USES_RCX), (CALLED, TWO_ENDS), (LAST, last)], &[LAST]);
        let c = &f.calls[0].abi;
        for list in [&c.params, &c.rets] {
            assert!(list.iter().any(|p| p.at == Spot::Reg(1)), "{text}")
        }
        assert!(f.notes.iter().all(|n| !n.contains("after the call")), "{text}")
    }
}
