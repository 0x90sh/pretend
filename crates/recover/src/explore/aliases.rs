//! The same memory by different addresses: what an index, a rounded address or a pointer of other code
//! does to a place that the function also uses by its own address.

use super::value::{first_of, Room, Values};
use super::{lows, recover};
use crate::world::Plain;
use crate::{Area, Options, Recovered};
use pretend_core::code::FxMap;
use pretend_ssa::check::check;
use pretend_ssa::eval::{self, word, Left, Outside, W};
use pretend_ssa::text::print;
use pretend_ssa::{Build, Call, Func, Mem, Native, Op, Place, Spot, Ty, Val, ENTRY};

const AT: u64 = 0x50_0000;
/// The stack pointer at the entry, right after a call.
const STACK: u64 = 0x6fff_fff8;
const AREAS: [Area; 2] = [Area::Program, Area::Hidden];

struct Around(FxMap<u64, u8>);

impl Outside for Around {
    fn stack(&self) -> u64 {
        STACK
    }

    fn load(&mut self, _: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        to.iter_mut().enumerate().for_each(|(i, b)| *b = self.0.get(&(at + i as u64)).copied().unwrap_or(0xcc));
        Ok(())
    }

    fn store(&mut self, _: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        self.0.extend(from.iter().enumerate().map(|(i, b)| (at + i as u64, *b)));
        Ok(())
    }

    fn call(&mut self, _: &Func, _: &Call, _: &[W]) -> Result<Vec<W>, String> {
        Err("a call was left".into())
    }

    /// Only knows XCHG with 64 bits in memory, and REP STOSD between STD and CLD.
    fn native(&mut self, _: &Func, n: &Native, args: &[W]) -> Result<Vec<W>, String> {
        match (&n.code[..], &n.ins[..]) {
            ([0xfd | 0xfc], _) => Ok(vec![]),
            ([0xf3, 0xab], _) => {
                let (count, to, v) = (args[0][0], args[1][0], args[2][0] as u32);
                for i in 0..count {
                    self.store(Mem::FLAT, to - 4 * i, &v.to_le_bytes())?
                }
                Ok(vec![word(0), word(to - 4 * count)])
            }
            (_, [Place::Address(_), Place::Operand(_)]) => {
                let mut old = [0; 8];
                self.load(Mem::FLAT, args[0][0], &mut old)?;
                self.store(Mem::FLAT, args[0][0], &args[1][0].to_le_bytes())?;
                Ok(vec![word(u64::from_le_bytes(old))])
            }
            _ => Err("a native instruction was left".into()),
        }
    }
}

fn recovered(bits: u32, hex: &str, area: Area) -> Recovered {
    let code = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    let w = Plain { bits, windows: false, parts: vec![(AT, code, area, true)] };
    let r = recover(&w, AT, &Options::default()).unwrap();
    let text = print(&r.f);
    assert!(check(&r.f).is_empty() && r.open.is_empty(), "{:?} {:?}\n{text}", check(&r.f), r.open);
    r
}

/// Compares the recovered function with what the code returns for its first two arguments.
fn same(hex: &str, args: &[(u64, u32)], is: impl Fn(u64, u32) -> u32) {
    for area in AREAS {
        let f = recovered(64, hex, area).f;
        for &(a, b) in args {
            let given = |at: Spot| match at {
                Spot::Reg(7) => word(a),
                Spot::Reg(6) => word(b as u64),
                _ => word(0xa5a5_a5a5_a5a5_a5a5),
            };
            let given: Vec<W> = f.abi.params.iter().map(|p| given(p.at)).collect();
            match eval::run(&f, &given, &mut Around(FxMap::default()), 10_000) {
                Ok(Left::Ret(r)) if !r.is_empty() => {
                    assert_eq!(r[0][0] as u32, is(a, b), "{area:?} {a:#x} {b:#x}\n{}", print(&f))
                }
                other => panic!("{area:?} {a:#x} {b:#x}: {other:?}\n{}", print(&f)),
            }
        }
    }
}

/// sub rsp, 28h / mov dword [rsp+8], 5 / lea rax, [rsp+18h] / mov ecx, edi / sub rax, rcx / mov [rax], esi
/// / mov eax, [rsp+8] / add rsp, 28h / ret
#[test]
fn an_index_that_is_subtracted() {
    let code = "4883ec28c744240805000000488d44241889f94829c889308b4424084883c428c3";
    same(code, &[(0, 77), (4, 77), (0x10, 77), (0x18, 77)], |a, b| if a == 0x10 { b } else { 5 })
}

/// sub rsp, 48h / mov dword [rsp+10h], 5 / lea rax, [rsp+1ch] / and rax, -32 / mov [rax], esi
/// / mov eax, [rsp+10h] / add rsp, 48h / ret
#[test]
fn an_address_that_is_rounded_down() {
    let code = "4883ec48c744241005000000488d44241c4883e0e089308b4424104883c448c3";
    same(code, &[(0, 77), (1, 78)], |_, b| b);
    // the same, but the address goes to 600000h and comes back from there
    let code = "4883ec48c744241005000000488d44241c4883e0e04889042500006000488b3c250000600089378b4424104883c448c3";
    same(code, &[(0, 77), (1, 78)], |_, b| b)
}

/// sub rsp, 28h / mov dword [rsp+8], 5 / mov rcx, -2 / the loop: mov [rsp+rcx*4+10h], esi / inc rcx
/// / cmp ecx, edi / jl / mov eax, [rsp+8] / add rsp, 28h / ret
#[test]
fn a_counter_that_starts_below_zero() {
    let code = "4883ec28c74424080500000048c7c1feffffff89748c1048ffc139f97cf58b4424084883c428c3";
    same(code, &[(0, 77), (3, 77), (5, 78), (0xffff_fff0, 79)], |_, b| b)
}

/// sub rsp, 28h / mov dword [rsp+8], 5 / lea rax, [rsp+20h] / mov ecx, edi / mov edx, esi / and edx, 3
/// / inc edx / the loop: sub rax, rcx / mov [rax], esi / dec edx / jnz / mov eax, [rsp+8] / add rsp, 28h / ret
#[test]
fn an_address_that_gets_lower_in_every_round() {
    let code = "4883ec28c744240805000000488d44242089f989f283e203ffc24829c88930ffca75f78b4424084883c428c3";
    let is = |a: u64, b: u32| if (1..=(b as u64 & 3) + 1).any(|n| n * a == 0x18) { b } else { 5 };
    same(code, &[(0x18, 0x40), (0xc, 0x40), (0xc, 0x41), (8, 0x41), (8, 0x42), (4, 0x43), (0, 0x43)], is)
}

/// mov dword [rsp-20h], 5 / lea rax, [rsp-8] / mov ecx, edi / mov edx, esi / and edx, 3 / inc edx
/// / the loop: sub rax, rcx / mov [rax], esi / dec edx / jnz / mov eax, [rsp-20h] / ret
#[test]
fn a_function_that_reserves_no_memory() {
    let code = "c74424e005000000488d4424f889f989f283e203ffc24829c88930ffca75f78b4424e0c3";
    let is = |a: u64, b: u32| if (1..=(b as u64 & 3) + 1).any(|n| n * a == 0x18) { b } else { 5 };
    same(code, &[(0x18, 0x40), (0xc, 0x40), (0xc, 0x41), (8, 0x42), (0, 0x43)], is)
}

/// sub rsp, 418h / mov dword [rsp+8], 5 / lea rax, [rsp+410h] / the loop: sub rax, 4 / mov [rax], esi / dec edi
/// / jnz / mov eax, [rsp+8] / add rsp, 418h / ret
#[test]
fn an_address_that_gets_lower_by_small_steps() {
    let code = "4881ec18040000c744240805000000488d8424100400004883e8048930ffcf75f68b4424084881c418040000c3";
    same(code, &[(1, 77), (0x101, 77), (0x102, 77), (0x103, 78)], |a, b| if a < 0x102 { 5 } else { b })
}

/// sub rsp, 28h / mov dword [rsp+8], 5 / xor ecx, ecx / the loop: dec rcx / mov [rsp+rcx*4+18h], esi / dec edi
/// / jnz / mov eax, [rsp+8] / add rsp, 28h / ret
#[test]
fn a_counter_that_goes_down_from_zero() {
    let code = "4883ec28c74424080500000031c948ffc989748c18ffcf75f58b4424084883c428c3";
    let is = |a: u64, b: u32| if a < 4 { 5 } else { b };
    same(code, &[(1, 77), (3, 77), (4, 77), (5, 78)], is);
    // mov dword [rsp], 0 / the loop: sub dword [rsp], 1 / movsxd rcx, dword [rsp] in place of the register
    let code = "4883ec28c744240805000000c7042400000000832c240148630c2489748c18ffcf75f08b4424084883c428c3";
    same(code, &[(1, 77), (3, 77), (4, 77), (5, 78)], is)
}

/// sub rsp, 448h / mov [rsp], edi / lea rdx, [rsp+440h] / mov ecx, esi / the loop: sub rdx, 8 / mov qword [rdx], 0
/// / dec ecx / jnz / mov eax, [rsp] / add rsp, 448h / ret
#[test]
fn a_pointer_that_goes_down_many_times() {
    let code = "4881ec48040000893c24488d94244004000089f14883ea0848c70200000000ffc975f18b04244881c448040000c3";
    same(code, &[(77, 1), (77, 135), (77, 136)], |a, b| if b == 136 { 0 } else { a as u32 })
}

/// sub rsp, 28h / mov dword [rsp+38h], 5 / lea rax, [rsp+40h] / the loop: sub rax, 8 / mov [rax], esi / dec edi
/// / jnz / mov eax, [rsp+38h] / add rsp, 28h / ret
#[test]
fn a_pointer_that_goes_down_from_the_arguments() {
    let code = "4883ec28c744243805000000488d4424404883e8088930ffcf75f68b4424384883c428c3";
    same(code, &[(1, 77), (2, 78)], |_, b| b);
    // lea rax, [rsp+38h] / test edi, edi / je L / mov ecx, edi / and ecx, 3 / shl ecx, 4 / sub rax, rcx
    // / L: mov [rax], esi in place of the loop
    let code = "4883ec28c744243805000000488d44243885ff740b89f983e103c1e1044829c889308b4424384883c428c3";
    same(code, &[(0, 77), (1, 77), (2, 77), (4, 78)], |a, b| if a & 3 == 0 { b } else { 5 })
}

/// sub rsp, 28h / mov dword [rsp+38h], 5 / lea rax, [rsp+8] / test edi, edi / jne L / lea rax, [rsp+38h]
/// / L: mov [rax], esi / mov eax, [rsp+38h] / add rsp, 28h / ret
#[test]
fn a_pointer_to_a_local_or_an_argument() {
    let code = "4883ec28c744243805000000488d44240885ff7505488d44243889308b4424384883c428c3";
    same(code, &[(0, 77), (1, 77), (0, 78)], |a, b| if a == 0 { b } else { 5 })
}

/// sub rsp, 28h / mov dword [rsp+38h], 5 / lea rax, [rsp+8] / mov [600000h], rax / mov ecx, edi / and ecx, 3
/// / shl ecx, 4 / lea rdx, [rsp+38h] / sub rdx, rcx / mov [rsp+8], rdx / mov rax, [600000h] / mov rax, [rax]
/// / mov [rax], esi / mov eax, [rsp+38h] / add rsp, 28h / ret
#[test]
fn an_address_in_shared_memory_that_leads_to_an_argument() {
    let code = "4883ec28c744243805000000488d442408488904250000600089f983e103c1e104488d5424384829ca4889542408\
                488b042500006000488b0089308b4424384883c428c3";
    same(code, &[(0, 77), (2, 77), (3, 77), (4, 78)], |a, b| if a & 3 == 0 { b } else { 5 })
}

/// sub rsp, 48h / lea rdx, [rsp+40h] / mov dword [rsp+8], 1 / D: mov eax, [rsp+8] / cmp eax, 1 / je A / cmp eax, 2
/// / je B / jmp D / A: mov ecx, 1 / mov r8d, 2 / dec edi / cmovz ecx, r8d / mov [rsp+8], ecx / dec rdx
/// / mov [rdx], sil / jmp D / B: movzx eax, byte [rsp+3fh] / add rsp, 48h / ret
#[test]
fn a_buffer_that_is_filled_from_its_end_leaves_the_state_alone() {
    let code = "4883ec48488d542440c7442408010000008b44240883f801740783f802741febf0b90100000041b802000000ffcf\
                410f44c8894c240848ffca408832ebd30fb644243f4883c448c3";
    same(code, &[(1, 77), (3, 0x178)], |_, b| b & 0xff);
    let text = print(&recovered(64, code, Area::Program).f);
    assert!(!text.contains("stack -0x40"), "{text}")
}

/// sub rsp, 28h / mov dword [rsp+8], 5 / mov dword [rsp+4], -2 / the loop: movsxd rcx, [rsp+4]
/// / mov [rsp+rcx*4+10h], esi / inc dword [rsp+4] / cmp [rsp+4], edi / jl / mov eax, [rsp+8] / add rsp, 28h / ret
#[test]
fn a_counter_in_a_local_that_starts_below_zero() {
    let code = "4883ec28c744240805000000c7442404feffffff48634c240489748c10ff442404397c24047ced8b4424084883c428c3";
    same(code, &[(0, 77), (3, 77), (5, 78), (0xffff_fff0, 79)], |_, b| b)
}

/// sub rsp, 28h / mov [rsp+8], esi / mov dword [rsp+4], 0 / the loop: sub dword [rsp+4], 1 / movsxd rcx, [rsp+4]
/// / mov eax, [rsp+rcx*4+10h] / dec edi / jnz / lea rdx, [rsp+4] / mov [600000h], rdx / add rsp, 28h / ret
#[test]
fn a_counter_that_others_know_later_reads_below_zero() {
    let code = "4883ec2889742408c744240400000000836c24040148634c24048b448c10ffcf75ee\
                488d54240448891425000060004883c428c3";
    let is = |n: u64| move |a: u64, b: u32| if a == n { b } else { -3i32 as u32 };
    same(code, &[(2, 77), (2, 78), (3, 77)], is(2));
    // the same, but it starts at 1
    same(&code.replacen("c744240400000000", "c744240401000000", 1), &[(3, 77), (4, 77)], is(3));
    // the loop: mov edx, [rsp+4] / sub edx, 1 / mov [rsp+4], edx / mov [r8], edi / movsxd rcx, [rsp+4]
    // / mov eax, [rsp+rcx*4+10h] / dec edi / jnz, so that the index is loaded again
    let code = "4883ec2889742408c7442404000000004c8b0425080060008b54240483ea018954240441893848634c24048b448c10ffcf75e5\
                488d54240448891425000060004883c428c3";
    same(code, &[(2, 77), (3, 77)], is(2))
}

/// sub rsp, 28h / mov [rsp+8], esi / mov dword [rsp+4], -2 / mov r8, [600008h] / lea rdx, [rsp+4]
/// / mov [600000h], rdx / the loop: mov [r8], edi / movsxd rcx, [rsp+4] / mov eax, [rsp+rcx*4+10h]
/// / inc dword [rsp+4] / dec edi / jnz / add rsp, 28h / ret
const COUNTS_UP: &str = "4883ec2889742408c7442404feffffff4c8b042508006000488d542404\
                         488914250000600041893848634c24048b448c10ff442404ffcf75ec4883c428c3";

#[test]
fn a_counter_that_others_know_starts_below_zero() {
    same(COUNTS_UP, &[(1, 77), (1, 78), (2, 77)], |a, b| if a == 1 { b } else { 0xcccc_cccc })
}

/// What is below an array stays with the function if the index starts at 0 and only gets larger, and also if it
/// goes around, with mov edx, [rsp+4] / dec edx / and edx, 3 / mov [rsp+4], edx in place of the inc.
#[test]
fn a_counter_that_others_know_stays_above_zero() {
    let up = COUNTS_UP.replacen("feffffff", "00000000", 1);
    let around = up.replacen("ff442404ffcf75ec", "8b542404ffca83e20389542404ffcf75e3", 1);
    for code in [up, around] {
        same(&code, &[(1, 77), (2, 77)], |_, _| 0xcccc_cccc);
        for area in AREAS {
            let text = print(&recovered(64, &code, area).f);
            assert!(!text.contains("stack -0x20"), "{area:?}\n{text}")
        }
    }
}

/// sub rsp, 28h / mov dword [rsp+8], 5 / mov ecx, edi / mov eax, esi / lea rdi, [rsp+18h] / std / rep stosd / cld
/// / mov eax, [rsp+8] / add rsp, 28h / ret
#[test]
fn memory_that_is_filled_from_its_end() {
    let code = "4883ec28c74424080500000089f989f0488d7c2418fdf3abfc8b4424084883c428c3";
    same(code, &[(1, 77), (4, 77), (5, 77), (6, 78)], |a, b| if a < 5 { 5 } else { b })
}

/// sub rsp, 18h / mov dword [rsp+8], 5 / lea rax, [rsp+8] / xchg [600000h], rax / mov rax, [600000h]
/// / mov [rax], esi / mov eax, [rsp+8] / add rsp, 18h / ret
#[test]
fn an_address_that_an_exchange_leaves_in_memory() {
    let code = "4883ec18c744240805000000488d4424084887042500006000488b04250000600089308b4424084883c418c3";
    same(code, &[(0, 77), (1, 78)], |_, b| b)
}

/// mov dword [rsp+8], 5 / lea rax, [rsp+8] / mov [600000h], rax / mov [rdi], esi / mov eax, [rsp+8] / ret
#[test]
fn a_pointer_from_the_caller_to_an_argument() {
    let code = "c744240805000000488d442408488904250000600089378b442408c3";
    let there = STACK + 8;
    same(code, &[(there, 77), (0x50_0000, 77), (there + 0x40, 77)], |a, b| if a == there { b } else { 5 })
}

/// sub rsp, 18h / mov dword [rsp+8], 5 / (lea rax, [rsp+8] / mov [600000h], rax) / lock add [rsp+8], edi, or
/// xchg [rsp+8], edi / mov eax, [rsp+8], or mov eax, edi / add rsp, 18h / ret
#[test]
fn a_lock_counts_for_a_place_that_others_know() {
    let is_kept = |hex: &str, area: Area| print(&recovered(64, hex, area).f).contains("native");
    let (alone, known, swapped) = (
        "4883ec18c744240805000000f0017c24088b4424084883c418c3",
        "4883ec18c744240805000000488d4424084889042500006000f0017c24088b4424084883c418c3",
        "4883ec18c744240805000000488d4424084889042500006000877c240889f84883c418c3",
    );
    for area in AREAS {
        assert!(!is_kept(alone, area) && is_kept(known, area), "{area:?}")
    }
    // hidden code uses the instruction to move values
    assert_eq!(AREAS.map(|a| is_kept(swapped, a)), [true, false])
}

/// push ebx / mov eax, [700000h] / call eax, and then ret, add esp, 4 / ret, or mov ebx, eax / pop ebx / ret
#[test]
fn a_register_of_the_caller_as_an_argument() {
    for (end, pops, given) in [("c3", 4, true), ("83c404c3", 0, true), ("89c35bc3", 0, false)] {
        let f = recovered(32, &format!("53a100007000ffd0{end}"), Area::Program).f;
        let (text, c) = (print(&f), &f.calls[0]);
        assert_eq!((c.abi.pops, c.abi.loose), (pops, false), "{text}");
        let passed = c.abi.params.iter().position(|p| p.at == Spot::Stack(4)).map(|i| c.args[i + 1]);
        let own = f.abi.params.iter().position(|p| p.at == Spot::Reg(3)).map(|i| f.block(ENTRY).params[i]);
        assert_eq!((passed.is_some(), passed), (given, own.filter(|_| given)), "{text}")
    }
}

/// The stack in use ends in every part of it at a place of its own.
#[test]
fn the_end_of_the_stack_in_use() {
    let w = Plain { bits: 64, windows: false, parts: vec![] };
    let mut f = Func::new(AT, 64);
    let mut g = Values::new(&w, Build::new(&mut f, ENTRY), Ty::V256);
    let room = |under: i64, of: usize| Room {
        under,
        sites: vec![],
        align: 16,
        loose: false,
        low: 0,
        of,
        base: Val::NONE,
        call: None,
    };
    g.rooms = vec![room(-0x40, 0), room(first_of(0) - 0x20, 1)];
    let mut at = |n: i64| g.op(Op::Stack(n), Ty::I64, &[]);
    let (near, inner) = (at(-0x28), at(first_of(1) - 8));
    assert_eq!(lows::floor(&g, near, -8), Some(-0x28));
    assert_eq!(lows::floor(&g, inner, -8), Some(-0x40));
    assert_eq!(lows::floor(&g, inner, first_of(0)), Some(first_of(0) - 0x20));
    assert_eq!(lows::floor(&g, inner, first_of(1) - 0x10), Some(first_of(1) - 8));
    assert_eq!(lows::floor(&g, near, first_of(0)), None)
}
