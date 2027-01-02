//! Floating-point operations as the processor defines them. The engine calculates every result, so
//! rounding, NaNs and the x87 functions are those of the original instructions.

use crate::eval::{from_bytes, word, W};
use crate::Ty;
use pretend_core::cpu::Exit;
use pretend_core::mem::{R, W as WRITE, X};
use pretend_core::{Cpu, Mem, V};
use pretend_keep::Keep;
use std::cell::RefCell;
use std::collections::HashMap;

/// How a number is rounded.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub enum Round {
    /// As the control register says at this moment.
    Now,
    Near,
    Down,
    Up,
    Zero,
}

/// Results are rounded as the control register says. For [`Ty::F80`] its precision counts too.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub enum Float {
    Add,
    Sub,
    Mul,
    Div,
    /// The second argument if one is not a number, or if both are zero.
    Min,
    Max,
    Sqrt,
    Neg,
    Abs,
    /// The first two multiplied, plus the third, rounded once.
    Fma,
    /// The same with the third subtracted.
    Fms,
    /// The third minus the product.
    Fnma,
    /// The negative product minus the third.
    Fnms,
    /// To a whole number.
    Round(Round),
    /// These exist only for [`Ty::F80`]. An argument that is too large comes back unchanged.
    Sin,
    Cos,
    Tan,
    /// The angle of the first argument (y) and the second (x).
    Atan,
    /// The first argument times the binary logarithm of the second.
    Log,
    /// The same for the second argument plus 1.
    Log1,
    /// 2 to the power of the argument, minus 1.
    Exp1,
    /// The first argument times 2 to the power of the second, which is cut to a whole number.
    Scale,
    Exponent,
    Significand,
}

impl Float {
    pub const fn count(self) -> usize {
        match self {
            Float::Add | Float::Sub | Float::Mul | Float::Div | Float::Min | Float::Max => 2,
            Float::Atan | Float::Log | Float::Log1 | Float::Scale => 2,
            Float::Fma | Float::Fms | Float::Fnma | Float::Fnms => 3,
            _ => 1,
        }
    }

    pub const fn is_for(self, ty: Ty) -> bool {
        match self {
            Float::Min | Float::Max | Float::Fma | Float::Fms | Float::Fnma | Float::Fnms => {
                matches!(ty, Ty::F32 | Ty::F64)
            }
            Float::Add | Float::Sub | Float::Mul | Float::Div | Float::Sqrt => ty.is_float(),
            Float::Neg | Float::Abs | Float::Round(_) => ty.is_float(),
            _ => matches!(ty, Ty::F80),
        }
    }

    /// Whether the control register changes the result. A fixed rounding depends on it only for
    /// denormals that are taken as zero, which counts for constants alone.
    pub const fn uses_mode(self) -> bool {
        !matches!(self, Float::Neg | Float::Abs)
            && !matches!(self, Float::Round(Round::Near | Round::Down | Round::Up | Round::Zero))
    }
}

/// Comparisons of floating-point numbers. All but the last are false if one side is not a number.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub enum Order {
    Eq,
    Lt,
    Le,
    /// One side is not a number.
    Un,
}

/// Conversions between numbers of different types.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub enum Turn {
    /// From a signed or unsigned integer.
    FromS,
    FromU,
    /// To a signed integer. What does not fit becomes the smallest one.
    ToS(Round),
    /// To an unsigned integer. What does not fit becomes the largest one.
    ToU(Round),
    /// To another floating-point type.
    Real,
    /// Integers in vectors, the scalar operations are [`crate::Op::Zext`] and its neighbors.
    Zext,
    Sext,
    Trunc,
    /// To a smaller integer, limited to what fits: signed, signed to unsigned, unsigned.
    SatS,
    SatSU,
    SatU,
}

impl Turn {
    pub const fn fits(self, from: Ty, to: Ty) -> bool {
        let wide_int = to.is_int() && to.bits() >= 8;
        match self {
            Turn::FromS | Turn::FromU => from.is_int() && from.bits() >= 8 && to.is_float(),
            Turn::ToS(_) => from.is_float() && wide_int,
            Turn::ToU(_) => matches!(from, Ty::F32 | Ty::F64) && wide_int,
            Turn::Real => from.is_float() && to.is_float(),
            Turn::Zext | Turn::Sext => from.is_int() && wide_int && from.bits() < to.bits(),
            _ => from.is_int() && wide_int && from.bits() > to.bits(),
        }
    }

    pub const fn uses_mode(self) -> bool {
        matches!(self, Turn::FromS | Turn::FromU | Turn::Real | Turn::ToS(Round::Now) | Turn::ToU(Round::Now))
    }
}

/// The control registers for floating-point numbers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Control {
    pub cw: u16,
    pub mxcsr: u32,
}

impl Default for Control {
    fn default() -> Control {
        Control { cw: 0x37f, mxcsr: 0x1f80 }
    }
}

impl Control {
    fn x87(self, r: Round) -> u16 {
        match r {
            Round::Now => self.cw,
            r => self.cw & !0xc00 | field(r) << 10,
        }
    }

    fn sse(self, r: Round) -> Round {
        match r {
            Round::Now => [Round::Near, Round::Down, Round::Up, Round::Zero][(self.mxcsr >> 13 & 3) as usize],
            r => r,
        }
    }
}

const fn field(r: Round) -> u16 {
    match r {
        Round::Down => 1,
        Round::Up => 2,
        Round::Zero => 3,
        _ => 0,
    }
}

const CODE: u64 = 0x10_0000;
const DATA: u64 = 0x20_0000;

struct Machine {
    c: Box<Cpu>,
    /// Where each instruction was put.
    at: HashMap<Vec<u8>, u64>,
    end: u64,
}

thread_local! {
    static MACHINE: RefCell<Option<Machine>> = const { RefCell::new(None) };
}

fn with<T>(code: &[u8], k: Control, set: impl FnOnce(&mut Cpu), get: impl FnOnce(&Cpu) -> T) -> T {
    MACHINE.with_borrow_mut(|m| {
        let m = m.get_or_insert_with(|| {
            let mut mem = Mem::new();
            mem.map_zero(CODE, 0x2000, R | WRITE | X);
            mem.map_zero(DATA, 0x1000, R | WRITE);
            Machine { c: Cpu::new(mem), at: HashMap::new(), end: CODE }
        });
        let at = *m.at.entry(code.to_vec()).or_insert_with(|| {
            let at = m.end;
            m.c.poke(at, code);
            m.end += code.len() as u64;
            at
        });
        // an operation has a result and no exceptions, whatever the control registers ask for
        m.c.regs = pretend_core::Regs { bits: 64, pc: at, mxcsr: k.mxcsr | 0x1f80, ..Default::default() };
        m.c.regs.x87.cw = k.cw | 0x3f;
        set(&mut m.c);
        let e = m.c.run(m.c.icount + 1);
        debug_assert_eq!(e, Exit::Limit, "{code:02x?}");
        get(&m.c)
    })
}

/// Runs an instruction with its arguments in the first vector registers and the result in the first.
fn sse(code: &[u8], k: Control, a: &[W]) -> W {
    let set = |c: &mut Cpu| a.iter().enumerate().for_each(|(i, w)| c.regs.v[i] = V([w[0], 0, 0, 0]));
    word(with(code, k, set, |c| c.regs.v[0].0[0]))
}

/// The same for x87, the first argument is on top. Gives the register with the given number.
fn x87(code: &[u8], k: Control, a: &[W], out: u8) -> W {
    let set = |c: &mut Cpu| {
        a.iter().enumerate().for_each(|(i, w)| {
            (c.regs.x87.st[i].m, c.regs.x87.st[i].se) = (w[0], w[1] as u16);
            c.regs.x87.used |= 1 << i
        })
    };
    with(code, k, set, |c| {
        let v = &c.regs.x87.st[(c.regs.x87.top.wrapping_add(out) & 7) as usize];
        [v.m, v.se as u64, 0, 0, 0, 0, 0, 0]
    })
}

/// Loads a number from memory as x87 does, `n` is its size.
fn fld(code: [u8; 2], v: u64, k: Control) -> W {
    let code = [code[0], code[1], 0x25, 0, 0, 0x20, 0];
    with(
        &code,
        k,
        |c| {
            c.poke(DATA, &v.to_le_bytes());
        },
        |c| {
            let v = &c.regs.x87.st[c.regs.x87.top as usize & 7];
            [v.m, v.se as u64, 0, 0, 0, 0, 0, 0]
        },
    )
}

fn fstp(code: [u8; 2], v: &W, k: Control) -> u64 {
    let code = [code[0], code[1], 0x25, 0, 0, 0x20, 0];
    with(
        &code,
        k,
        |c| {
            c.poke(DATA, &[0; 8]);
            (c.regs.x87.st[0].m, c.regs.x87.st[0].se, c.regs.x87.used) = (v[0], v[1] as u16, 1)
        },
        |c| {
            let mut b = [0; 8];
            c.peek(DATA, &mut b);
            u64::from_le_bytes(b)
        },
    )
}

/// The result of an operation on arguments of this type.
pub fn float(op: Float, ty: Ty, a: &[W], k: Control) -> W {
    if ty == Ty::F80 {
        let code: &[u8] = match op {
            Float::Add => &[0xd8, 0xc1],
            Float::Mul => &[0xd8, 0xc9],
            Float::Sub => &[0xd8, 0xe1],
            Float::Div => &[0xd8, 0xf1],
            Float::Sqrt => &[0xd9, 0xfa],
            Float::Neg => &[0xd9, 0xe0],
            Float::Abs => &[0xd9, 0xe1],
            Float::Round(_) => &[0xd9, 0xfc],
            Float::Sin => &[0xd9, 0xfe],
            Float::Cos => &[0xd9, 0xff],
            Float::Exp1 => &[0xd9, 0xf0],
            Float::Scale => &[0xd9, 0xfd],
            Float::Significand => &[0xd9, 0xf4],
            Float::Exponent => return x87(&[0xd9, 0xf4], k, a, 1),
            Float::Tan => {
                // the instruction pushes a 1 if it did something
                return with(
                    &[0xd9, 0xf2],
                    k,
                    |c| (c.regs.x87.st[0].m, c.regs.x87.st[0].se, c.regs.x87.used) = (a[0][0], a[0][1] as u16, 1),
                    |c| [c.regs.x87.st[0].m, c.regs.x87.st[0].se as u64, 0, 0, 0, 0, 0, 0],
                );
            }
            Float::Atan => return x87(&[0xd9, 0xf3], k, &[a[1], a[0]], 0),
            Float::Log => return x87(&[0xd9, 0xf1], k, &[a[1], a[0]], 0),
            Float::Log1 => return x87(&[0xd9, 0xf9], k, &[a[1], a[0]], 0),
            _ => return [0; 8],
        };
        let k = if let Float::Round(r) = op { Control { cw: k.x87(r), ..k } } else { k };
        return x87(code, k, a, 0);
    }
    let double = ty == Ty::F64;
    let p = if double { 0xf2 } else { 0xf3 };
    let top = 1u64 << (ty.bits() - 1);
    match op {
        Float::Neg => word(a[0][0] ^ top),
        Float::Abs => word(a[0][0] & !top),
        Float::Sqrt => sse(&[p, 0x0f, 0x51, 0xc0], k, a),
        Float::Fma | Float::Fms | Float::Fnma | Float::Fnms => {
            let n = match op {
                Float::Fma => 0xa9,
                Float::Fms => 0xab,
                Float::Fnma => 0xad,
                _ => 0xaf,
            };
            sse(&[0xc4, 0xe2, if double { 0xf1 } else { 0x71 }, n, 0xc2], k, a)
        }
        Float::Round(r) => {
            let how = if r == Round::Now { 4 } else { field(r) as u8 };
            sse(&[0x66, 0x0f, 0x3a, 0x0a + double as u8, 0xc0, how], k, a)
        }
        _ => {
            let n = match op {
                Float::Add => 0x58,
                Float::Mul => 0x59,
                Float::Sub => 0x5c,
                Float::Min => 0x5d,
                Float::Div => 0x5e,
                Float::Max => 0x5f,
                _ => return [0; 8],
            };
            sse(&[p, 0x0f, n, 0xc1], k, a)
        }
    }
}

/// A number of a smaller type without any loss, or zero for a denormal if the control says so.
fn double(ty: Ty, v: u64, k: Control) -> f64 {
    let flush = k.mxcsr & 0x40 != 0;
    if ty == Ty::F32 {
        let n = f32::from_bits(v as u32);
        (if flush && n.is_subnormal() { 0f32.copysign(n) } else { n }) as f64
    } else {
        let n = f64::from_bits(v);
        if flush && n.is_subnormal() {
            0f64.copysign(n)
        } else {
            n
        }
    }
}

pub fn order(o: Order, ty: Ty, a: &W, b: &W, k: Control) -> bool {
    use std::cmp::Ordering::*;
    let r = if ty == Ty::F80 {
        let set = |c: &mut Cpu| {
            (c.regs.x87.st[0].m, c.regs.x87.st[0].se) = (a[0], a[1] as u16);
            (c.regs.x87.st[1].m, c.regs.x87.st[1].se) = (b[0], b[1] as u16);
            c.regs.x87.used = 3
        };
        let flags = with(&[0xdb, 0xe9], Control::default(), set, |c| c.regs.arith());
        match (flags & 4 != 0, flags & 0x40 != 0, flags & 1 != 0) {
            (true, ..) => None,
            (_, true, _) => Some(Equal),
            (.., less) => Some(if less { Less } else { Greater }),
        }
    } else {
        double(ty, a[0], k).partial_cmp(&double(ty, b[0], k))
    };
    match o {
        Order::Eq => r == Some(Equal),
        Order::Lt => r == Some(Less),
        Order::Le => matches!(r, Some(Less | Equal)),
        Order::Un => r.is_none(),
    }
}

fn rounded(v: f64, r: Round) -> f64 {
    match r {
        Round::Down => v.floor(),
        Round::Up => v.ceil(),
        Round::Zero => v.trunc(),
        _ => v.round_ties_even(),
    }
}

pub fn turn(t: Turn, from: Ty, to: Ty, a: &W, k: Control) -> W {
    let (v, w) = (a[0], to.bits());
    let sign = crate::fold::signed(v, if from.is_int() { from } else { Ty::I64 });
    match t {
        Turn::FromS if to == Ty::F80 => fld([0xdf, 0x2c], sign as u64, k),
        Turn::FromS => {
            let code = [if to == Ty::F64 { 0xf2 } else { 0xf3 }, 0x48, 0x0f, 0x2a, 0xc0];
            word(with(&code, k, |c| c.regs.r[0] = sign as u64, |c| c.regs.v[0].0[0]))
        }
        Turn::FromU if from != Ty::I64 || v >> 63 == 0 => turn(Turn::FromS, Ty::I64, to, a, k),
        Turn::FromU if to == Ty::F80 => {
            let half = turn(Turn::FromS, Ty::I64, to, &word(v >> 1), k);
            let low = turn(Turn::FromS, Ty::I64, to, &word(v & 1), k);
            let all = Control { cw: 0x37f, ..k };
            let whole = float(Float::Add, to, &[half, half], all);
            float(Float::Add, to, &[whole, low], all)
        }
        Turn::FromU => {
            // the lowest bit stays in the half as a mark, so rounding goes the same way
            let half = turn(Turn::FromS, Ty::I64, to, &word(v >> 1 | v & 1), k);
            float(Float::Add, to, &[half, half], k)
        }
        Turn::ToS(r) => {
            let least = 1u64 << (w - 1);
            let n = if from == Ty::F80 {
                let n = fstp([0xdf, 0x3c], a, Control { cw: k.x87(r), ..k });
                return word(if crate::fold::signed(n & to.mask(), to) as u64 == n { n & to.mask() } else { least });
            } else {
                rounded(double(from, v, k), k.sse(r))
            };
            let limit = least as f64;
            word(if n >= -limit && n < limit { n as i64 as u64 & to.mask() } else { least })
        }
        Turn::ToU(r) => {
            let n = rounded(double(from, v, k), k.sse(r));
            let limit = 2f64.powi(w as i32);
            word(if n > -1.0 && n < limit { n as u64 } else { to.mask() })
        }
        Turn::Real => match (from, to) {
            (Ty::F32, Ty::F64) => sse(&[0xf3, 0x0f, 0x5a, 0xc0], k, &[*a]),
            (Ty::F64, Ty::F32) => sse(&[0xf2, 0x0f, 0x5a, 0xc0], k, &[*a]),
            (Ty::F32, Ty::F80) => fld([0xd9, 0x04], v, k),
            (Ty::F64, Ty::F80) => fld([0xdd, 0x04], v, k),
            (Ty::F80, Ty::F32) => word(fstp([0xd9, 0x1c], a, k)),
            (Ty::F80, Ty::F64) => word(fstp([0xdd, 0x1c], a, k)),
            _ => *a,
        },
        Turn::Zext | Turn::Trunc => word(v & to.mask()),
        Turn::Sext => word(sign as u64 & to.mask()),
        Turn::SatS => {
            let most = (to.mask() >> 1) as i64;
            word(sign.clamp(-most - 1, most) as u64 & to.mask())
        }
        Turn::SatSU => word(sign.clamp(0, to.mask() as i64) as u64),
        Turn::SatU => word(v.min(to.mask())),
    }
}

/// The result if it is the same whatever the control registers say.
pub fn settled(run: impl Fn(Control) -> W) -> Option<W> {
    let first = run(Control::default());
    let same = |n: u16| {
        let precision = [0x300, 0x200, 0][n as usize / 8];
        let (round, flush) = (n & 3, if n & 4 != 0 { 0x8040 } else { 0 });
        let c = Control { cw: 0x7f | precision | round << 10, mxcsr: 0x1f80 | (round as u32) << 13 | flush };
        run(c) == first
    };
    (1..24).all(same).then_some(first)
}

/// The bytes of a number of this type.
pub fn cut(v: &W, ty: Ty) -> W {
    from_bytes(&crate::eval::bytes(v)[..ty.bytes() as usize])
}
