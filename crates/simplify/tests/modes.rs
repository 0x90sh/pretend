//! Equal operations on floating-point numbers on both sides of a change of the control registers.

mod hide;

use hide::Dice;
use pretend_simplify::{simplify, Settings};
use pretend_ssa::abi::{Conv, Part, Spot};
use pretend_ssa::check::check;
use pretend_ssa::random::same;
use pretend_ssa::real::{Float, Order, Round, Turn};
use pretend_ssa::{text, Bb, Build, Edge, End, Func, Native, Op, Ty, Val, ENTRY};

struct Maker<'a> {
    b: Build<'a>,
    /// Two numbers and the same as the type of x87.
    x: [Val; 2],
    long: [Val; 2],
}

impl Maker<'_> {
    /// Another way of rounding, for both kinds of registers.
    fn rounding(&mut self, how: u64) {
        let (v, w) = (self.b.con(Ty::I32, 0x1f80 | how << 13), self.b.con(Ty::I16, 0x37f | how << 10));
        for n in [Native::mxcsr(0, v), Native::control(0, w)] {
            self.b.f.natives.push(n);
            let n = self.b.f.natives.len() as u32 - 1;
            self.b.effect(Op::Native(n));
        }
    }

    /// One of a few operations whose result depends on the rounding, as an integer.
    fn number(&mut self, which: usize) -> Val {
        let (b, [x, y], [p, q]) = (&mut self.b, self.x, self.long);
        let v = match which {
            0 => b.pure(Op::Float(Float::Div), Ty::F64, &[x, y]),
            1 => b.pure(Op::Float(Float::Sqrt), Ty::F64, &[x]),
            2 => return b.pure(Op::Turn(Turn::ToS(Round::Now)), Ty::I64, &[x]),
            3 => {
                let r = b.pure(Op::Float(Float::Div), Ty::F80, &[p, q]);
                b.pure(Op::Turn(Turn::Real), Ty::F64, &[r])
            }
            _ => {
                let d = b.pure(Op::Float(Float::Div), Ty::F64, &[x, y]);
                let c = b.pure(Op::Fcmp(Order::Lt), Ty::I1, &[d, x]);
                return b.zext(c, Ty::I64);
            }
        };
        self.b.pure(Op::Raw, Ty::I64, &[v])
    }

    fn sum(&mut self, a: Val, b: Val) -> Val {
        let a = self.b.with(Op::Rol, a, 7);
        self.b.bin(Op::Xor, a, b)
    }
}

/// The result has one bit for each operation that came out differently.
fn function(d: &mut Dice, shape: usize) -> Func {
    let mut f = Func::new(0x1000, 64);
    f.modes = true;
    f.abi = Conv::Win64.abi(&[Ty::I64; 2], Some(Ty::I64));
    f.abi.rets = vec![Part { at: Spot::Reg(0), ty: Ty::I64 }];
    let v: Vec<Val> = (0..2).map(|_| f.new_param(ENTRY, Ty::I64)).collect();
    let others: Vec<Bb> = (0..if shape == 0 { 0 } else { 3 }).map(|_| f.new_block(0)).collect();
    let (which, first) = (d.below(5), d.below(4) as u64);
    let second = (first + 1 + d.below(3) as u64) % 4;
    let b = Build::new(&mut f, ENTRY);
    let mut m = Maker { b, x: [v[0]; 2], long: [v[0]; 2] };
    for (i, v) in v.iter().enumerate() {
        // small numbers whose quotients and roots do not end
        let n = m.b.with(Op::And, *v, 0xff);
        let n = m.b.with(Op::Or, n, 3);
        m.x[i] = m.b.pure(Op::Turn(Turn::FromS), Ty::F64, &[n]);
        m.long[i] = m.b.pure(Op::Turn(Turn::Real), Ty::F80, &[m.x[i]]);
    }
    let third = m.b.pure(Op::Real(3.7f64.to_bits()), Ty::F64, &[]);
    m.x[0] = m.b.pure(Op::Float(Float::Div), Ty::F64, &[m.x[0], third]);
    m.rounding(first);
    let a = m.number(which);
    match shape {
        0 => {
            m.rounding(second);
            let b = m.number(which);
            let r = m.sum(a, b);
            f.block_mut(ENTRY).end = End::Ret(vec![r])
        }
        // behind one or both sides of a branch, which end in the same way
        1 | 2 => {
            let c = m.b.with(Op::And, v[1], 1);
            let c = m.b.with(Op::Ne, c, 0);
            let mut ends = vec![];
            for (i, b) in others[..2].iter().enumerate() {
                m.b.go(*b);
                if i == 0 || shape == 2 {
                    m.rounding(if i == 0 { second } else { (second + 1) % 4 })
                }
                ends.push(m.number(which))
            }
            let to = |b: Bb, args: Vec<Val>| Edge { to: b, args };
            let p = f.new_param(others[2], Ty::I64);
            f.block_mut(ENTRY).end = End::If(c, to(others[0], vec![]), to(others[1], vec![]));
            for (b, v) in others.iter().zip(ends) {
                f.block_mut(*b).end = End::Jump(to(others[2], vec![v]))
            }
            let mut b = Build::new(&mut f, others[2]);
            let r = b.with(Op::Rol, a, 7);
            let r = b.bin(Op::Xor, r, p);
            f.block_mut(others[2]).end = End::Ret(vec![r])
        }
        // the first round of a loop has another rounding than the others
        _ => {
            let [head, out, _] = others[..] else { unreachable!() };
            let zero = m.b.con(Ty::I64, 0);
            m.b.go(head);
            let (i, s) = (m.b.f.new_param(head, Ty::I64), m.b.f.new_param(head, Ty::I64));
            let r = m.number(which);
            let s = m.sum(s, r);
            m.rounding(second);
            let i = m.b.with(Op::Add, i, 1);
            let c = m.b.with(Op::Ult, i, 3);
            f.block_mut(ENTRY).end = End::Jump(Edge { to: head, args: vec![zero, a] });
            let (back, on) = (Edge { to: head, args: vec![i, s] }, Edge { to: out, args: vec![] });
            f.block_mut(head).end = End::If(c, back, on);
            f.block_mut(out).end = End::Ret(vec![s]);
            f.block_mut(others[2]).end = End::Ret(vec![s])
        }
    }
    f
}

#[test]
fn rounding_is_not_mixed_up() {
    let mut d = Dice(5);
    let (mut compared, mut different) = (0, 0);
    for round in 0..160 {
        let f = function(&mut d, round % 4);
        let bad: Vec<String> = check(&f).into_iter().filter(|b| !b.starts_with("b3")).collect();
        assert_eq!(bad, Vec::<String>::new(), "{}", text::print(&f));
        let mut g = f.clone();
        simplify(&mut g, &Settings::default()).unwrap();
        // without the changes of the registers the results are not the same
        let mut plain = f.clone();
        for b in &mut plain.blocks {
            b.insts.retain(|v| !matches!(f.op(*v), Op::Native(_)))
        }
        for i in 0..12 {
            match same(&f, &g, i) {
                Ok(done) => compared += done as usize,
                Err(e) => panic!("round {round}: {e}\n{}\n{}", text::print(&f), text::print(&g)),
            }
        }
        different += (0..12).any(|i| same(&f, &plain, i).is_err()) as usize
    }
    assert!(compared > 1500 && different > 100, "{compared} compared, {different} depend on the rounding")
}
