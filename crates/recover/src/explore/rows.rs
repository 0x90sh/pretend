//! Conditions that are the same for every row of a table in constant memory. Code can choose a row by
//! the clock or by an argument, but a remainder and a masked value have few possible values. Each of
//! them is tried, so nothing is assumed about the program. A self-check that skips empty blocks loses
//! the way for them like this if its table has none.

use super::value::Leaf;
use super::{Effect, Run, Walk};
use crate::World;
use iced_x86::Mnemonic;
use pretend_core::code::FxMap;
use pretend_ssa::eval::{self, word, Left, Outside, W};
use pretend_ssa::{Call, End, Func, Mem, Native, Op, Place, Space, Spot, Ty, Val, ENTRY};

/// Rows of a table, and values between the row and the condition.
const MOST_ROWS: u64 = 1 << 16;
const MOST_VALUES: usize = 100;

/// Constant memory and nothing else.
struct Fixed<'a>(&'a dyn World);

impl Outside for Fixed<'_> {
    fn stack(&self) -> u64 {
        0
    }
    fn load(&mut self, _: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        self.0.fixed(at, to).then_some(()).ok_or_else(String::new)
    }
    fn store(&mut self, _: Mem, _: u64, _: &[u8]) -> Result<(), String> {
        Err(String::new())
    }
    fn call(&mut self, _: &Func, _: &Call, _: &[W]) -> Result<Vec<W>, String> {
        Err(String::new())
    }
    fn native(&mut self, _: &Func, _: &Native, _: &[W]) -> Result<Vec<W>, String> {
        Err(String::new())
    }
}

/// A calculation with the number of the row as its only parameter.
struct Rows {
    f: Func,
    /// What the parameter stands for, and how many values that can have.
    row: Option<(Val, u64)>,
    done: FxMap<Val, Option<Val>>,
}

impl Walk<'_> {
    /// The value of a condition, if it is the same for every row that can be chosen.
    pub(super) fn in_all_rows(&mut self, r: &Run, c: Val) -> Option<bool> {
        if let Some(known) = self.rows.get(&c) {
            return *known;
        }
        let all = self.try_all_rows(r, c);
        self.rows.insert(c, all);
        all
    }

    fn try_all_rows(&self, r: &Run, c: Val) -> Option<bool> {
        let mut t = Rows { f: Func::new(0, self.w.bits()), row: None, done: FxMap::default() };
        let v = self.by_row(r, &mut t, c)?;
        let (_, most) = t.row?;
        t.f.block_mut(ENTRY).end = End::Ret(vec![v]);
        let mut first = None;
        for n in 0..most {
            let Ok(Left::Ret(now)) = eval::run(&t.f, &[word(n)], &mut Fixed(self.w), MOST_VALUES as u64 * 2) else {
                return None;
            };
            let now = now[0][0] & 1 == 1;
            if *first.get_or_insert(now) != now {
                return None;
            }
        }
        first
    }

    /// Copies a value that is calculated from a row and constant memory.
    fn by_row(&self, r: &Run, t: &mut Rows, v: Val) -> Option<Val> {
        if let Some(done) = t.done.get(&v) {
            return *done;
        }
        if t.done.len() > MOST_VALUES || !self.g.ty(v).is_int() {
            return None;
        }
        let i = *self.g.inst(v);
        let new = match (i.op, self.g.leaf_of(v)) {
            (Op::Con(_), _) => Some(t.add(i.op, i.ty, &[])),
            (_, Some(Leaf::Load(_, _, at, m))) if m.space == Space::Flat => {
                self.by_row(r, t, at).map(|at| t.add(Op::Load(Mem::FLAT), i.ty, &[at]))
            }
            (_, Some(Leaf::Out(n, _))) => self.divisor(r, n, v).and_then(|most| t.row(v, i.ty, most)),
            (Op::Param | Op::Undef | Op::Stack(_), _) => None,
            (op, _) if op.is_pure() => {
                let args: Option<Vec<Val>> = i.a[..op.count()].iter().map(|a| self.by_row(r, t, *a)).collect();
                match (args, op, (op.count() == 2).then(|| self.g.number(i.a[1])).flatten()) {
                    (Some(args), ..) => Some(t.add(op, i.ty, &args)),
                    (None, Op::RemU, Some(k)) => t.row(v, i.ty, k),
                    (None, Op::And, Some(k)) => t.row(v, i.ty, k.checked_add(1)?),
                    _ => None,
                }
            }
            _ => None,
        };
        t.done.insert(v, new);
        new
    }

    /// The constant that a division leaves this remainder of.
    fn divisor(&self, r: &Run, n: u32, v: Val) -> Option<u64> {
        let (_, Effect::Native(of, outs)) = self.source(Some(r), n, v)? else { return None };
        let k = outs.iter().position(|x| *x == v)?;
        let is_rest = matches!(of.outs.get(k)?.0, Place::Fixed(Spot::Reg(2)));
        let by = of.ins.iter().position(|p| matches!(p, Place::Operand(0))).map(|k| of.args[k])?;
        let fits = matches!(self.g.ty(by), Ty::I32 | Ty::I64);
        (is_rest && fits && super::steady::name(&of.code, self.w.bits()) == Mnemonic::Div)
            .then(|| self.g.number(by))
            .flatten()
    }
}

impl Rows {
    fn add(&mut self, op: Op, ty: Ty, args: &[Val]) -> Val {
        let v = self.f.new_inst(op, ty, args, 0);
        self.f.block_mut(ENTRY).insts.push(v);
        v
    }

    /// The parameter. A second place that depends on something else is too much.
    fn row(&mut self, v: Val, ty: Ty, most: u64) -> Option<Val> {
        if self.row.is_some() || most == 0 || most > MOST_ROWS {
            return None;
        }
        self.row = Some((v, most));
        Some(self.f.new_param(ENTRY, ty))
    }
}
