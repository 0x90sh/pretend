//! Addresses that are mixed with numbers of any size.

#[allow(dead_code)]
mod common;

use common::Bench;
use pretend_ssa::{abi::Conv, check::check, Bb, Build, End, Func, Mem, Op, Part, Spot, Ty, ENTRY};

/// Values around the limits of a displacement, and numbers that are no distance at all.
const FAR: [i64; 14] = [
    0x7fff_fff0,
    0x7fff_ffff,
    0x8000_0000,
    -0x8000_0000,
    -0x8000_0001,
    0x4000_0000,
    -0x4000_0000,
    0x100_0000,
    -0x100_0000,
    0xff_fff0,
    0x1234_5678_9abc_def0,
    -0x1234_5678_9abc_def0,
    i64::MAX,
    i64::MIN,
];

/// The address of the stack or of the image plus `n`, back at a real place through a register, and
/// with the distance `more` in between. The new code does not stand where the function was.
fn function(bits: u32, conv: Conv, stack: bool, n: i64, more: i64) -> Func {
    let mut f = Func::new(if bits == 64 { 0x1_4000_3000 } else { 0x40_3000 }, bits);
    let word = f.word();
    f.abi = conv.abi(&[word, word], None);
    f.abi.rets = [0, 1, 2].map(|n| Part { at: Spot::Reg(n), ty: word }).to_vec();
    f.abi.params = [1, 2].map(|n| Part { at: Spot::Reg(n), ty: word }).to_vec();
    let (x, y) = (f.new_param(ENTRY, word), f.new_param(ENTRY, word));
    let mut b = Build::new(&mut f, Bb(0));
    let at = if stack { b.stack(n) } else { b.image((0x1_4000_8100i64.wrapping_add(n)) as u64 & word.mask()) };
    let near = if stack { b.stack(0x10) } else { b.image(if bits == 64 { 0x1_4000_8100 } else { 0x40_8100 }) };
    let back = |b: &mut Build, n: i64| {
        let k = b.with(Op::Xor, x, n as u64);
        b.bin(Op::Xor, k, x)
    };
    let place = back(&mut b, if stack { 0x10i64.wrapping_sub(n) } else { n.wrapping_neg() });
    let real = if bits == 32 && !stack { near } else { b.bin(Op::Add, at, place) };
    let one = b.load(Mem::FLAT, word, real);
    let away = back(&mut b, more.wrapping_neg());
    let sum = b.bin(Op::Add, near, away);
    let sum = b.with(Op::Add, sum, more as u64);
    b.store(Mem::FLAT, sum, y);
    let scaled = b.with(Op::Shl, y, 2);
    let two = b.bin(Op::Add, at, scaled);
    let two = b.with(Op::Add, two, more as u64);
    b.f.block_mut(ENTRY).end = End::Ret(vec![one, two, at]);
    f
}

#[test]
fn distances_of_any_size() {
    for (bits, windows, conv) in [(64, true, Conv::Win64), (64, false, Conv::SysV64), (32, true, Conv::Cdecl)] {
        let mut bench = Bench::new(bits, windows);
        // with 32 bits the largest numbers are small distances again
        let far = |n: &&i64| bits == 64 || (**n as i32).unsigned_abs() > 1 << 20;
        for (i, n) in FAR.iter().filter(far).enumerate() {
            for more in [0, 0x7fff_ff00, -0x7fff_ff00, 0x3fff_ffff, 0x7fff_ffff] {
                for stack in [true, false] {
                    let f = function(bits, conv, stack, *n, more);
                    assert_eq!(check(&f), Vec::<String>::new());
                    let r = bench.compare(&f, 3 * i as u64 + 1, &[]);
                    assert!(matches!(r, Ok(true)), "{bits} {n:#x} {more:#x} {stack} {r:?}\n{}", text(&f))
                }
            }
        }
    }
}

fn text(f: &Func) -> String {
    pretend_ssa::text::print(f)
}

#[test]
fn a_stack_far_away_is_refused_as_the_place_to_go_on() {
    let mut f = function(64, Conv::Win64, true, i64::MAX, 0);
    let sp = f.new_inst(Op::Stack(i64::MAX - 7), Ty::I64, &[], 0);
    let to = f.new_inst(Op::Image(0x1_4000_9000), Ty::I64, &[], 0);
    f.block_mut(ENTRY).insts.extend([sp, to]);
    f.block_mut(ENTRY).end = End::Lost(to, vec![(Spot::Reg(4), sp)]);
    assert!(pretend_emit::emit(&f, &Default::default()).is_err())
}
