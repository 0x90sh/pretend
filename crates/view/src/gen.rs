//! Values as expressions of C. An expression can have a wider type than its value or another sign,
//! so what is known about its number is kept beside it, and a cast is added only where that matters.

use crate::arm::{Arm, ENTRY_SP};
use crate::ex::{Arena, Show, B, E, X};
use crate::graph::Graph;
use crate::kind::{common, plain, promoted, Kinds, INT, T};
use crate::place::{low_zeros, Area};
use crate::plan::{is_free, Plan};
use pretend_image::Names;
use pretend_ssa::fold::{bits, signed};
use pretend_ssa::{Func, Op, Order, To, Ty, Val};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::rc::Rc;

/// Strings of the program by address, and whether their characters are wide.
pub type Texts<'a> = &'a dyn Fn(u64) -> Option<(String, bool)>;

/// Which number an expression must have: any that ends with the right bits, the unsigned one, or
/// the signed one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Want {
    Any,
    U,
    S,
}

#[derive(Clone, Copy, Debug)]
pub struct Got {
    pub e: E,
    /// It has the unsigned value.
    pub u: bool,
    /// It has the signed value.
    pub s: bool,
    /// The unsigned value is not larger than this.
    pub max: u64,
}

impl Got {
    fn all(e: E) -> Got {
        Got { e, u: true, s: true, max: u64::MAX }
    }
}

pub struct Var {
    /// Empty if it only gets a number.
    pub name: Rc<str>,
    pub t: T,
    /// Used for more than addresses.
    pub counts: bool,
    pub param: Option<u32>,
    /// Points to several elements.
    pub many: bool,
}

pub struct Gen<'a> {
    pub f: &'a Func,
    pub g: &'a Graph,
    pub p: Plan,
    pub k: Kinds<'a>,
    pub x: Arena,
    pub names: &'a Names,
    pub texts: Texts<'a>,
    pub loaded: (Range<u64>, u64),
    /// For functions of 64-bit ARM.
    pub arm: Option<&'a Arm<'a>>,
    pub vars: Vec<Var>,
    /// In the order of their addresses.
    pub stack: Vec<Area>,
    pub globals: BTreeMap<u64, Area>,
    pub used: BTreeSet<Rc<str>>,
    /// Places in memory that the text mentions.
    pub shown: BTreeSet<Rc<str>>,
    /// The arguments of a call are not certain.
    pub guessed: bool,
    pub undefined: bool,
    pub bounds: HashMap<Val, u64>,
    pub zeros: Vec<u8>,
}

const fn mask(w: u32) -> u64 {
    if w >= 64 {
        u64::MAX
    } else {
        (1 << w) - 1
    }
}

/// Largest number of a type.
fn most_of(t: T) -> u64 {
    match t {
        T::Bool => 1,
        T::Int(b, s) => mask((b as u32 - s as u32).min(64)),
        _ => u64::MAX,
    }
}

/// All bits below the highest one that is set.
fn filled(n: u64) -> u64 {
    if n == 0 {
        0
    } else {
        u64::MAX >> n.leading_zeros()
    }
}

impl<'a> Gen<'a> {
    pub fn new(f: &'a Func, g: &'a Graph, p: Plan, names: &'a Names, texts: Texts<'a>) -> Gen<'a> {
        Gen {
            f,
            g,
            p,
            k: Kinds { types: &names.types, all: vec![], word: f.bits, arm: false },
            x: Arena::default(),
            names,
            texts,
            loaded: (0..0, 0),
            arm: None,
            vars: vec![],
            stack: vec![],
            globals: BTreeMap::new(),
            used: BTreeSet::new(),
            shown: BTreeSet::new(),
            guessed: false,
            undefined: false,
            bounds: HashMap::new(),
            zeros: low_zeros(f, g),
        }
    }

    pub fn unsigned(&self, bits: u32) -> T {
        T::Int(bits as u8, false)
    }

    /// The largest unsigned number that a value can be.
    pub fn bound(&mut self, v: Val) -> u64 {
        let f = self.f;
        *self.bounds.entry(v).or_insert_with(|| bits(f, v).may() & f.ty(v).mask())
    }

    pub fn variable(&mut self, v: Val) -> Got {
        let w = self.p.web[v.0 as usize];
        let Some(t) = self.vars.get(w as usize).map(|v| v.t) else {
            self.undefined = true;
            return Got::all(self.x.word("undefined", plain(self.f.ty(v), false)));
        };
        let e = self.x.add(X::Var(w), t);
        let max = self.bound(v);
        self.settled(e, self.f.ty(v), max)
    }

    /// What the type of an expression tells about its number.
    pub fn settled(&self, e: E, ty: Ty, max: u64) -> Got {
        let w = ty.bits();
        if !ty.is_int() {
            return Got::all(e);
        }
        let max = max.min(ty.mask());
        let small = max <= mask(w - 1);
        let (u, s) = match self.x.t(e) {
            _ if w == 1 => (true, false),
            T::Bool => (true, true),
            T::Int(b, signed) if b as u32 == w => (!signed || small, signed || small),
            T::Int(..) => (false, false),
            _ => (true, small),
        };
        Got { e, u, s, max }
    }

    pub fn value(&mut self, v: Val, want: Want) -> Got {
        let ty = self.f.ty(v);
        if let Op::Con(n) = self.f.op(v) {
            return self.literal(n, ty.bits(), want);
        }
        let mut g = if self.p.inline[v.0 as usize] || is_free(self.f, self.f.op(v)) {
            self.expression(v, want)
        } else {
            self.variable(v)
        };
        if let (T::Real(n), true) = (self.x.t(g.e), ty.is_vector()) {
            let name = if n == 4 { "_mm_set_ss" } else { "_mm_set_sd" };
            g.e = self.x.call(name, vec![g.e], T::Vec(ty.bits() as u16, n))
        }
        self.need(g, ty.bits(), want, ty.is_int())
    }

    fn need(&mut self, g: Got, w: u32, want: Want, int: bool) -> Got {
        let max = g.max.min(mask(w));
        match want {
            _ if !int => g,
            Want::U if !g.u => {
                let e = self.cast(g.e, self.unsigned(w));
                Got { e, u: true, s: max <= mask(w - 1), max }
            }
            Want::S if !g.s && w == 1 => {
                let (a, b) = (self.x.num(-1, Show::Auto), self.x.num(0, Show::Auto));
                Got { e: self.x.add(X::If(g.e, a, b), INT), u: false, s: true, max }
            }
            Want::S if !g.s => {
                let e = self.cast(g.e, T::Int(w as u8, true));
                Got { e, u: max <= mask(w - 1), s: true, max }
            }
            _ => g,
        }
    }

    /// Without a cast that would change nothing.
    pub fn cast(&mut self, e: E, t: T) -> E {
        if self.x.t(e) == t {
            return e;
        }
        let small = |x: T| if let T::Int(b, _) = x { b as u32 } else { 0 };
        let mut e = e;
        // only the last cast counts if it is not wider than the one before
        while let X::Cast(a) = *self.x.x(e) {
            let (inner, own) = (self.x.t(a), self.x.t(e));
            let wide = small(t) > 0 && small(own) >= small(t) && matches!(inner, T::Int(..));
            let pointers = matches!((t, own, inner), (T::Ptr(_), T::Ptr(_), T::Ptr(_)));
            if !wide && !pointers {
                break;
            }
            e = a;
            if self.x.t(e) == t {
                return e;
            }
        }
        self.x.add(X::Cast(e), t)
    }

    /// Pointers become numbers.
    pub fn whole(&mut self, g: Got) -> Got {
        match self.x.t(g.e) {
            T::Ptr(_) => Got { e: self.cast(g.e, self.unsigned(self.f.bits)), ..g },
            _ => g,
        }
    }

    pub fn literal(&mut self, n: u64, w: u32, want: Want) -> Got {
        if w == 1 {
            let e = self.x.word(if n != 0 { "true" } else { "false" }, T::Bool);
            return self.need(Got { e, u: true, s: false, max: n }, 1, want, true);
        }
        let n = n & mask(w);
        let low = signed(n, Ty::int(w).unwrap_or(Ty::I64));
        let near = match w {
            64 => low < 0 && low > i32::MIN as i64,
            32 => low < 0 && low > -0x1_0000,
            _ => low < 0 && low > -0x10,
        };
        let minus = low < 0 && (want == Want::S || want == Want::Any && near);
        let e = self.x.num(if minus { low as i128 } else { n as i128 }, Show::Auto);
        Got { e, u: !minus, s: minus || low >= 0, max: n }
    }

    /// An exact number in the full width of its value.
    fn widened(&mut self, g: Got, w: u32) -> Got {
        let e = self.cast(g.e, T::Int(w as u8, !g.u));
        Got { e, ..g }
    }

    /// `+ - * & | ^` for numbers with this width.
    pub fn arith(&mut self, b: B, l: Got, r: Got, w: u32) -> Got {
        let (l, r) = (self.whole(l), self.whole(r));
        let t = common(self.x.t(l.e), self.x.t(r.e));
        let T::Int(c, sign) = t else { return Got { u: false, s: false, ..l } };
        let most = match b {
            B::And if l.u && r.u => Some(l.max.min(r.max)),
            B::And if l.u => Some(l.max),
            B::And if r.u => Some(r.max),
            B::Or | B::Xor if l.u && r.u => Some(filled(l.max | r.max)),
            B::Add if l.u && r.u => l.max.checked_add(r.max),
            B::Mul if l.u && r.u => l.max.checked_mul(r.max),
            _ => None,
        };
        let most = most.filter(|m| *m <= mask(w) && *m <= most_of(t));
        let small = |m: u64| m <= mask(w - 1);
        if (c as u32) < w {
            let exact = l.u && r.u && most.is_some();
            let signs = l.s && r.s && sign && matches!(b, B::And | B::Or | B::Xor);
            if !exact && !signs {
                let (l, r) = match self.x.number(l.e) {
                    None => (self.widened(l, w), r),
                    Some(_) => (l, self.widened(r, w)),
                };
                return self.arith(b, l, r, w);
            }
            let e = self.x.bin(b, l.e, r.e, t);
            let max = most.unwrap_or(mask(w));
            return Got { e, u: exact, s: signs || small(max), max };
        }
        let e = self.x.bin(b, l.e, r.e, t);
        let max = most.unwrap_or(mask(w));
        let own = c as u32 == w;
        let u = most.is_some() || own && !sign;
        Got { e, u, s: u && small(max) || own && sign, max }
    }

    pub fn left(&mut self, l: Got, n: u32, w: u32) -> Got {
        if n == 0 {
            return l;
        }
        let l = self.whole(l);
        let most = Some(l.max).filter(|m| l.u && n < 64 && *m <= u64::MAX >> n).map(|m| m << n);
        let t = promoted(self.x.t(l.e));
        let T::Int(c, sign) = t else { return l };
        let most = most.filter(|m| *m <= mask(w) && *m <= most_of(t) && n < c as u32);
        if (c as u32) < w && most.is_none() {
            let l = self.widened(l, w);
            return self.left(l, n, w);
        }
        let k = self.x.num(n as i128, Show::Auto);
        let e = self.x.bin(B::Shl, l.e, k, t);
        let max = most.unwrap_or(mask(w));
        let own = c as u32 == w;
        let u = most.is_some() || own && !sign;
        Got { e, u, s: u && max <= mask(w - 1) || own && sign, max }
    }

    pub fn right(&mut self, v: Val, n: u32) -> Got {
        let g = self.value(v, Want::U);
        let mut g = self.whole(g);
        if n >= self.k.bits(promoted(self.x.t(g.e))) {
            g = self.widened(g, self.f.ty(v).bits())
        }
        let k = self.x.num(n as i128, Show::Auto);
        let e = self.x.bin(B::Shr, g.e, k, promoted(self.x.t(g.e)));
        let max = g.max.checked_shr(n).unwrap_or(0);
        Got { e, u: true, s: max <= mask(self.f.ty(v).bits() - 1), max }
    }

    fn helper(&mut self, name: &str, w: u32, args: Vec<E>, max: u64) -> Got {
        let e = self.x.call(&format!("{name}{w}"), args, self.unsigned(w));
        Got { e, u: true, s: max <= mask(w - 1), max }
    }

    fn unary(&mut self, c: char, v: Val, w: u32) -> Got {
        let g = self.value(v, Want::Any);
        let g = self.whole(g);
        let t = promoted(self.x.t(g.e));
        let T::Int(b, sign) = t else { return g };
        if (b as u32) < w {
            let g = self.widened(g, w);
            let e = self.x.add(X::Un(c, g.e), self.x.t(g.e));
            return self.settled(e, Ty::int(w).unwrap_or(Ty::I64), u64::MAX);
        }
        let e = self.x.add(X::Un(c, g.e), t);
        let own = b as u32 == w;
        Got { e, u: own && !sign, s: own && sign, max: mask(w) }
    }

    fn shift(&mut self, op: Op, v: Val) -> Got {
        let (a, n) = (self.f.args(v)[0], self.f.args(v)[1]);
        let w = self.f.ty(v).bits();
        let sar = op == Op::Sar;
        let fixed = self.f.con(n);
        if self.bound(n) >= w as u64 && fixed.is_none_or(|n| n >= w as u64) {
            let g = self.value(a, if sar { Want::S } else { Want::Any });
            let g = self.whole(g);
            let k = self.value(n, Want::U);
            let name = match op {
                Op::Shl => "shl",
                Op::Shr => "shr",
                _ => "sar",
            };
            let e = self.x.call(&format!("{name}{w}"), vec![g.e, k.e], T::Int(w as u8, sar));
            return Got { e, u: !sar, s: sar, max: mask(w) };
        }
        if let (Op::Shl, Some(n)) = (op, fixed) {
            let g = self.value(a, Want::Any);
            return self.left(g, n as u32, w);
        }
        let k = self.value(n, Want::U);
        if op == Op::Shl {
            let g = self.value(a, Want::Any);
            let mut g = self.whole(g);
            if self.k.bits(promoted(self.x.t(g.e))) < w {
                g = self.widened(g, w)
            }
            let t = promoted(self.x.t(g.e));
            let e = self.x.bin(B::Shl, g.e, k.e, t);
            return self.settled(e, self.f.ty(v), u64::MAX);
        }
        let g = self.value(a, if sar { Want::S } else { Want::U });
        let mut g = self.whole(g);
        if self.bound(n) >= self.k.bits(promoted(self.x.t(g.e))) as u64 {
            g = self.widened(g, w)
        }
        let e = self.x.bin(B::Shr, g.e, k.e, promoted(self.x.t(g.e)));
        let max = if g.u { g.max >> fixed.unwrap_or(0) } else { mask(w) };
        Got { e, u: g.u, s: sar || max <= mask(w - 1), max }
    }

    fn high(&mut self, v: Val, sign: bool) -> Got {
        let (a, b) = (self.f.args(v)[0], self.f.args(v)[1]);
        let w = self.f.ty(v).bits();
        let want = if sign { Want::S } else { Want::U };
        let l = self.value(a, want);
        let l = self.whole(l);
        let r = self.value(b, want);
        let mut r = self.whole(r).e;
        let wide = T::Int(if w < 32 { 32 } else { 2 * w as u8 }, sign);
        let l = self.cast(l.e, wide);
        // one unsigned factor would make the product unsigned, and the shift would lose its sign
        if sign && !common(wide, self.x.t(r)).is_signed() {
            r = self.cast(r, wide)
        }
        let t = common(wide, self.x.t(r));
        let e = self.x.bin(B::Mul, l, r, t);
        let k = self.x.num(w as i128, Show::Auto);
        let e = self.x.bin(B::Shr, e, k, t);
        Got { e, u: !sign, s: sign, max: mask(w) }
    }

    fn divided(&mut self, op: Op, v: Val) -> Got {
        let (a, b) = (self.f.args(v)[0], self.f.args(v)[1]);
        let w = self.f.ty(v).bits();
        let how = if matches!(op, Op::DivU | Op::DivS) { B::Div } else { B::Rem };
        let sign = matches!(op, Op::DivS | Op::RemS);
        let want = if sign { Want::S } else { Want::U };
        let l = self.value(a, want);
        let mut l = self.whole(l);
        let r = self.value(b, want);
        let mut r = self.whole(r);
        if sign {
            (l, r) = self.both_signed(l, r, w)
        }
        let mut t = common(self.x.t(l.e), self.x.t(r.e));
        // the lowest number of a narrower type divided by -1 has no room in that type
        let by_minus = !r.u && self.f.con(b).is_none_or(|n| signed(n, self.f.ty(b)) == -1);
        if op == Op::DivS && by_minus && !l.u && self.k.bits(t) < w {
            l = self.widened(l, w);
            t = common(self.x.t(l.e), self.x.t(r.e))
        }
        let e = self.x.bin(how, l.e, r.e, t);
        let u = l.u && r.u;
        let max = match how {
            _ if !u => mask(w),
            B::Div => l.max,
            _ => l.max.min(r.max.saturating_sub(1)),
        };
        Got { e, u, s: sign || max <= mask(w - 1), max }
    }

    /// Makes sure that signed numbers are not compared or divided as unsigned ones.
    fn both_signed(&mut self, l: Got, r: Got, w: u32) -> (Got, Got) {
        if common(self.x.t(l.e), self.x.t(r.e)).is_signed() || l.u && r.u {
            return (l, r);
        }
        let mut fix = |g: Got| {
            let sign = promoted(self.x.t(g.e)).is_signed();
            Got { e: if sign { g.e } else { self.cast(g.e, T::Int(w as u8, true)) }, ..g }
        };
        (fix(l), fix(r))
    }

    /// An expression that may be written twice.
    fn is_atom(&self, v: Val) -> bool {
        let mut v = v;
        while self.p.inline[v.0 as usize] {
            match self.f.op(v) {
                Op::Zext | Op::Trunc | Op::Sext => v = self.f.args(v)[0],
                _ => return false,
            }
        }
        true
    }

    fn compare(&mut self, b: B, l: Val, r: Val, want: Want) -> E {
        let f = self.f;
        let (w, ty) = (f.ty(l).bits(), f.ty(l));
        if f.con(l).is_some() && f.con(r).is_none() {
            return self.compare(b.mirrored(), r, l, want);
        }
        if w == 1 {
            // a single bit that is set is -1 as a signed number
            return self.compare_bits(if want == Want::S { b.mirrored() } else { b }, l, r);
        }
        if let (Want::U, Some(n)) = (want, f.con(r)) {
            if let Some(e) = self.range(b, l, n, w) {
                return e;
            }
        }
        // `a - b == 0` and `x > -1`
        let mut b = b;
        let mut con = f.con(r);
        if let (Want::S, Some(n)) = (want, con) {
            match (b, signed(n, ty)) {
                (B::Gt, -1) => (b, con) = (B::Ge, Some(0)),
                (B::Le, -1) => (b, con) = (B::Lt, Some(0)),
                _ => {}
            }
        }
        if let (B::Eq | B::Ne, Some(n)) = (b, con) {
            if let Some(e) = self.compare_places(b, l, n) {
                return e;
            }
        }
        let x = self.value(l, want);
        let is_ptr = |g: &Self, e: E| matches!(g.x.t(e), T::Ptr(_));
        if is_ptr(self, x.e) && want != Want::S {
            if con == Some(0) {
                let zero = self.x.num(0, Show::Auto);
                return self.x.bin(b, x.e, zero, INT);
            }
            if con.is_none() {
                let y = self.value(r, want);
                if is_ptr(self, y.e) {
                    return self.x.bin(b, x.e, y.e, INT);
                }
            }
        }
        let mut x = self.whole(x);
        if let Some(n) = con {
            if want == Want::Any && !x.u && !x.s {
                x = self.need(x, w, Want::U, true)
            }
            let how = match want {
                Want::Any if x.u => Want::U,
                Want::Any => Want::S,
                w => w,
            };
            let mut y = self.literal(n, w, how);
            let c = self.x.t(x.e);
            if matches!(c, T::Int(8, _)) && (0x20..0x7f).contains(&n) {
                y.e = self.x.num(n as i128, Show::Char)
            }
            if how == Want::S {
                (x, y) = self.both_signed(x, y, w)
            }
            return self.x.bin(b, x.e, y.e, INT);
        }
        let y = self.value(r, want);
        let mut y = self.whole(y);
        let c = common(self.x.t(x.e), self.x.t(y.e));
        match want {
            Want::Any => {
                let own = self.k.bits(c) == w;
                // numbers below 0 become others in a type that is unsigned and narrower than the values
                let signs = x.s && y.s && (c.is_signed() || self.k.bits(c) > w);
                if !(own || x.u && y.u || signs) {
                    x = self.need(x, w, Want::U, true);
                    y = self.need(y, w, Want::U, true)
                }
            }
            Want::S => (x, y) = self.both_signed(x, y, w),
            Want::U => {}
        }
        self.x.bin(b, x.e, y.e, INT)
    }

    fn compare_bits(&mut self, b: B, l: Val, r: Val) -> E {
        let x = self.value(l, Want::Any).e;
        match (b, self.f.con(r)) {
            (B::Eq, Some(1)) | (B::Ne, Some(0)) => x,
            (B::Eq, Some(0)) | (B::Ne, Some(1)) => self.x.negated(x),
            _ => {
                let y = self.value(r, Want::Any).e;
                self.x.bin(b, x, y, INT)
            }
        }
    }

    /// `x - 'a' < 26` as a range.
    fn range(&mut self, b: B, l: Val, n: u64, w: u32) -> Option<E> {
        let f = self.f;
        let ty = f.ty(l);
        let args = f.args(l).to_vec();
        let more = match f.op(l) {
            Op::Add => f.con(args[1])?.wrapping_neg() & mask(w),
            Op::Sub => f.con(args[1])?,
            _ => return None,
        };
        if !self.p.inline[l.0 as usize] || !self.is_atom(args[0]) || n == 0 {
            return None;
        }
        // from the first to the last number inside, or outside if `out`
        let (last, out) = match b {
            B::Lt => (n - 1, false),
            B::Le => (n, false),
            B::Gt => (n, true),
            B::Ge => (n - 1, true),
            _ => return None,
        };
        let high = more.wrapping_add(last) & mask(w);
        let want = if high >= more {
            Want::U
        } else if signed(high, ty) >= signed(more, ty) {
            Want::S
        } else {
            return None;
        };
        let (from, to) = if out { (B::Lt, B::Gt) } else { (B::Ge, B::Le) };
        let mut side = |b: B, n: u64| {
            let x = self.value(args[0], want);
            let x = self.whole(x);
            let mut y = self.literal(n, w, want);
            if matches!(self.x.t(x.e), T::Int(8, _)) && (0x20..0x7f).contains(&n) {
                y.e = self.x.num(n as i128, Show::Char)
            }
            let (x, y) = if want == Want::S { self.both_signed(x, y, w) } else { (x, y) };
            self.x.bin(b, x.e, y.e, INT)
        };
        if last == 0 {
            return Some(side(if out { B::Ne } else { B::Eq }, more));
        }
        // the lowest number needs no comparison
        if want == Want::U && more == 0 {
            return Some(side(to, high));
        }
        let (l, r) = (side(from, more), side(to, high));
        Some(self.x.bin(if out { B::Either } else { B::Both }, l, r, INT))
    }

    fn select(&mut self, v: Val, want: Want) -> Got {
        let f = self.f;
        let (ty, w) = (f.ty(v), f.ty(v).bits());
        let a = f.args(v).to_vec();
        if let Some(g) = self.extreme(&a, ty) {
            return g;
        }
        let c = self.condition(a[0]);
        let l = self.value(a[1], want);
        let r = self.value(a[2], want);
        if !ty.is_int() {
            let t = self.x.t(l.e);
            return Got::all(self.x.add(X::If(c, l.e, r.e), t));
        }
        let (tl, tr) = (self.x.t(l.e), self.x.t(r.e));
        if w == 1 {
            let e = self.x.add(X::If(c, l.e, r.e), T::Bool);
            return Got { e, u: true, s: false, max: 1 };
        }
        if matches!(tl, T::Ptr(_)) && (tl == tr || self.x.is_zero(r.e)) {
            let e = self.x.add(X::If(c, l.e, r.e), tl);
            return Got { e, u: l.u && r.u, s: l.s && r.s, max: l.max.max(r.max) };
        }
        let (mut l, r) = (self.whole(l), self.whole(r));
        let mut t = common(self.x.t(l.e), self.x.t(r.e));
        let max = l.max.max(r.max);
        let good = |g: &Self, l: Got| match t {
            T::Int(b, _) if b as u32 == w => true,
            T::Int(_, sign) => l.u && r.u || l.s && r.s && (sign || g.x.t(l.e) == g.x.t(r.e)),
            _ => false,
        };
        if !good(self, l) {
            l = Got { e: self.cast(l.e, T::Int(w as u8, !l.u)), ..l };
            t = common(self.x.t(l.e), self.x.t(r.e))
        }
        let e = self.x.add(X::If(c, l.e, r.e), t);
        match t {
            T::Int(b, _) if b as u32 == w => self.settled(e, ty, max),
            T::Int(_, sign) => Got { e, u: l.u && r.u, s: l.s && r.s && (sign || max <= mask(w - 1)), max },
            _ => Got { e, u: false, s: false, max },
        }
    }

    /// Smallest, largest and absolute number.
    fn extreme(&mut self, a: &[Val], ty: Ty) -> Option<Got> {
        let f = self.f;
        let w = ty.bits();
        if !ty.is_int() || w == 1 || !self.p.inline[a[0].0 as usize] {
            return None;
        }
        let c = f.args(a[0]).to_vec();
        let sign = match f.op(a[0]) {
            Op::Slt | Op::Sle => true,
            Op::Ult | Op::Ule => false,
            _ => return None,
        };
        let same = |x: Val, y: Val| x == y || f.con(x).is_some() && f.con(x) == f.con(y);
        let neg = |x: Val, y: Val| f.op(x) == Op::Neg && f.args(x)[0] == y && self.p.inline[x.0 as usize];
        if sign && f.con(c[1]) == Some(0) && c[0] == a[2] && neg(a[1], a[2]) && self.is_atom(a[2]) {
            let g = self.value(a[2], Want::S);
            let own = self.x.t(g.e);
            let e = self.x.call("abs", vec![g.e], self.unsigned(self.k.bits(promoted(own))));
            let max = if g.u { g.max } else { 1 << (self.k.bits(own).min(w) - 1) };
            return Some(Got { e, u: true, s: max <= mask(w - 1), max });
        }
        let name = match (same(a[1], c[0]) && same(a[2], c[1]), same(a[1], c[1]) && same(a[2], c[0])) {
            (true, _) => "min",
            (_, true) => "max",
            _ => return None,
        };
        let want = if sign { Want::S } else { Want::U };
        let l = self.value(c[0], want);
        let l = self.whole(l);
        let r = self.value(c[1], want);
        let r = self.whole(r);
        let (l, r) = if sign { self.both_signed(l, r, w) } else { (l, r) };
        let t = common(self.x.t(l.e), self.x.t(r.e));
        let e = self.x.call(name, vec![l.e, r.e], t);
        let max = if name == "min" && l.u && r.u { l.max.min(r.max) } else { l.max.max(r.max) };
        Some(Got { e, u: l.u && r.u, s: l.s && r.s, max })
    }

    /// Something that is 0 or not.
    pub fn condition(&mut self, v: Val) -> E {
        let e = self.value(v, Want::Any).e;
        self.truth(e)
    }

    /// `x & 8` is enough where only 0 matters.
    pub fn truth(&mut self, e: E) -> E {
        match self.x.x(e).clone() {
            X::Bin(B::Ne, l, r) if self.x.is_zero(r) && matches!(self.x.x(l), X::Bin(B::And, ..)) => l,
            X::Bin(b @ (B::Both | B::Either), l, r) => {
                let (x, y) = (self.truth(l), self.truth(r));
                if (x, y) == (l, r) {
                    e
                } else {
                    self.x.bin(b, x, y, INT)
                }
            }
            _ => e,
        }
    }

    /// An expression that can be assigned to something of this type.
    pub fn fit(&mut self, v: Val, t: T) -> E {
        let ty = self.f.ty(v);
        let w = ty.bits();
        match t {
            T::Real(n) if ty.is_vector() => self.scalar(v, if n == 4 { Ty::F32 } else { Ty::F64 }),
            T::Ptr(_) => {
                let g = self.value(v, Want::Any);
                if self.x.is_zero(g.e) {
                    return g.e;
                }
                self.cast(g.e, t)
            }
            T::Int(b, sign) => {
                let want = match b as u32 > w {
                    true if sign => Want::S,
                    true => Want::U,
                    false => Want::Any,
                };
                let g = self.value(v, want);
                self.whole(g).e
            }
            T::Bool if self.f.con(v).is_some_and(|n| n < 2) => {
                self.x.word(if self.f.con(v) == Some(0) { "false" } else { "true" }, T::Bool)
            }
            T::Bool if w > 1 => {
                let g = self.value(v, Want::U);
                if g.max > 1 {
                    let zero = self.x.num(0, Show::Auto);
                    return self.x.bin(B::Ne, g.e, zero, INT);
                }
                g.e
            }
            _ => self.value(v, Want::Any).e,
        }
    }

    fn expression(&mut self, v: Val, want: Want) -> Got {
        let f = self.f;
        let (op, ty, w) = (f.op(v), f.ty(v), f.ty(v).bits());
        let a = |i: usize| f.args(v)[i];
        if ty.is_int() && w > 1 && ty == f.word() && matches!(op, Op::Add | Op::Sub | Op::Stack(_) | Op::Image(_)) {
            if let Some(e) = self.address(v) {
                return self.settled(e, ty, u64::MAX);
            }
        }
        let bit = |e: E| Got { e, u: true, s: false, max: 1 };
        let max = self.bound(v);
        let g = match op {
            Op::Con(n) => return self.literal(n, w, want),
            Op::Undef => {
                self.undefined = true;
                return Got::all(self.x.word("undefined", plain(ty, false)));
            }
            Op::Stack(n) => {
                let n = if self.arm.is_some() { n.wrapping_sub(ENTRY_SP) } else { n };
                let t = self.unsigned(w);
                let l = Got::all(self.x.word("__entry_sp", t));
                let r = self.literal(n.unsigned_abs(), w, Want::U);
                return self.arith(if n < 0 { B::Sub } else { B::Add }, l, r, w);
            }
            Op::Image(n) => {
                let e = self.x.num(n as i128, Show::Hex);
                Got { e, u: true, s: false, max: n }
            }
            Op::And | Op::Or | Op::Xor | Op::Not if ty.is_vector() => self.vector_bits(v),
            Op::And if w == 1 => {
                let (l, r) = (self.value(a(0), Want::Any).e, self.value(a(1), Want::Any).e);
                bit(self.x.bin(B::Both, l, r, INT))
            }
            Op::Or if w == 1 => {
                let (l, r) = (self.value(a(0), Want::Any).e, self.value(a(1), Want::Any).e);
                bit(self.x.bin(B::Either, l, r, INT))
            }
            Op::Not | Op::Neg if w == 1 && op == Op::Not => {
                let e = self.value(a(0), Want::Any).e;
                bit(self.x.negated(e))
            }
            Op::Add | Op::Sub | Op::Xor if w == 1 => {
                let (l, r) = (self.value(a(0), Want::Any).e, self.value(a(1), Want::Any).e);
                bit(self.x.bin(B::Ne, l, r, INT))
            }
            _ if w == 1 && !(op.is_compare() || matches!(op, Op::Trunc | Op::Fcmp(_) | Op::Select)) => {
                return self.odd_bit(v)
            }
            Op::Add | Op::Sub => self.sum(v, op == Op::Sub),
            Op::Mul => {
                let (l, r) = (self.value(a(0), Want::Any), self.value(a(1), Want::Any));
                self.arith(B::Mul, l, r, w)
            }
            Op::And => {
                let l = self.value(a(0), Want::Any);
                let r = match f.con(a(1)) {
                    Some(n) => self.masked(n, w),
                    None => self.value(a(1), Want::Any),
                };
                self.arith(B::And, l, r, w)
            }
            Op::Or | Op::Xor => {
                let l = self.value(a(0), Want::Any);
                let r = match f.con(a(1)) {
                    Some(n) => {
                        let e = self.x.num(n as i128, Show::Hex);
                        Got { e, u: true, s: n <= mask(w - 1), max: n }
                    }
                    None => self.value(a(1), Want::Any),
                };
                self.arith(if op == Op::Or { B::Or } else { B::Xor }, l, r, w)
            }
            Op::Not => self.unary('~', a(0), w),
            Op::Neg => self.unary('-', a(0), w),
            Op::HighU | Op::HighS => self.high(v, op == Op::HighS),
            Op::DivU | Op::DivS | Op::RemU | Op::RemS => self.divided(op, v),
            Op::Shl | Op::Shr | Op::Sar => self.shift(op, v),
            Op::Rol | Op::Ror => {
                let g = self.value(a(0), Want::Any);
                let g = self.whole(g);
                let k = match f.con(a(1)) {
                    Some(n) => self.x.num(n as i128, Show::Auto),
                    None => {
                        let k = self.value(a(1), Want::Any);
                        self.whole(k).e
                    }
                };
                self.helper(if op == Op::Rol { "rol" } else { "ror" }, w, vec![g.e, k], mask(w))
            }
            Op::Bswap => {
                let g = self.value(a(0), Want::Any);
                let g = self.whole(g);
                self.helper("bswap", w, vec![g.e], mask(w))
            }
            Op::Popcnt | Op::Clz | Op::Ctz => {
                let name = match op {
                    Op::Popcnt => "popcnt",
                    Op::Clz => "lzcnt",
                    _ => "tzcnt",
                };
                let g = self.value(a(0), Want::Any);
                let g = self.whole(g);
                self.helper(name, w, vec![g.e], w as u64)
            }
            Op::Eq | Op::Ne => bit(self.compare(if op == Op::Eq { B::Eq } else { B::Ne }, a(0), a(1), Want::Any)),
            Op::Ult => bit(self.compare(B::Lt, a(0), a(1), Want::U)),
            Op::Ule => bit(self.compare(B::Le, a(0), a(1), Want::U)),
            Op::Slt => bit(self.compare(B::Lt, a(0), a(1), Want::S)),
            Op::Sle => bit(self.compare(B::Le, a(0), a(1), Want::S)),
            Op::Select => return self.select(v, want),
            Op::Zext => {
                let g = self.value(a(0), Want::U);
                let g = self.whole(g);
                Got { s: g.max <= mask(w - 1), ..g }
            }
            Op::Sext => {
                let g = self.value(a(0), Want::S);
                let g = self.whole(g);
                let small = g.u && g.max < 1 << (f.ty(a(0)).bits() - 1);
                Got { u: small, s: true, max: if small { g.max } else { mask(w) }, ..g }
            }
            Op::Trunc => self.cut(a(0), w),
            Op::Load(m) => {
                let e = self.lvalue(a(0), m, ty, want == Want::S);
                if w == 1 && self.x.t(e) != T::Bool {
                    let one = self.x.num(1, Show::Auto);
                    return bit(self.x.bin(B::And, e, one, INT));
                }
                self.settled(e, ty, u64::MAX)
            }
            Op::Get(_) => self.result(v),
            Op::Fcmp(o) => bit(self.ordered(o, a(0), a(1))),
            _ => self.lanes(v),
        };
        // what is known about the bits counts only where the number is the unsigned one
        if g.u && max < g.max && ty.is_int() {
            return Got { max, s: g.s || max <= mask(w - 1), ..g };
        }
        if ty.is_int() && w > 1 && !g.u && g.s && max <= mask(w - 1) {
            return Got { u: true, max, ..g };
        }
        g
    }

    /// Operations on single bits that nothing else covers.
    fn odd_bit(&mut self, v: Val) -> Got {
        let op = self.f.op(v);
        let g = match op {
            Op::Load(m) => {
                let e = self.lvalue(self.f.args(v)[0], m, Ty::I1, false);
                let one = self.x.num(1, Show::Auto);
                self.x.bin(B::And, e, one, INT)
            }
            Op::Get(_) => self.result(v).e,
            Op::Neg | Op::Sext | Op::Zext | Op::Rol | Op::Ror | Op::Sar | Op::Bswap | Op::Popcnt => {
                self.value(self.f.args(v)[0], Want::Any).e
            }
            _ => {
                let args: Vec<E> = self.f.args(v).to_vec().iter().map(|a| self.value(*a, Want::Any).e).collect();
                let name = pretend_ssa::text::word_of(op).unwrap_or("bit".into()).replace('.', "_");
                self.x.call(&format!("{name}1"), args, T::Bool)
            }
        };
        Got { e: g, u: true, s: false, max: 1 }
    }

    fn cut(&mut self, a: Val, w: u32) -> Got {
        let g = self.value(a, Want::Any);
        let g = self.whole(g);
        let max = g.max.min(mask(w));
        if w == 1 {
            if g.u && g.max <= 1 {
                return Got { max, ..g };
            }
            let one = self.x.num(1, Show::Auto);
            let t = promoted(self.x.t(g.e));
            return Got { e: self.x.bin(B::And, g.e, one, t), u: true, s: false, max: 1 };
        }
        let exact = g.u && g.max <= mask(w);
        match self.x.t(g.e) {
            T::Int(b, sign) if b as u32 == w => {
                let small = exact && max <= mask(w - 1);
                Got { e: g.e, u: !sign || small, s: sign || small, max }
            }
            _ => Got { e: g.e, u: exact, s: exact && max <= mask(w - 1), max },
        }
    }

    /// A constant that selects bits.
    fn masked(&mut self, n: u64, w: u32) -> Got {
        let rest = !n & mask(w);
        if w >= 32 && rest <= 0xffff && rest != 0 {
            let k = self.x.num(rest as i128, Show::Hex);
            // the sign fills the upper half in 64 bits
            let e = self.x.add(X::Un('~', k), INT);
            return Got { e, u: false, s: true, max: n };
        }
        let e = self.x.num(n as i128, Show::Hex);
        Got { e, u: true, s: n <= mask(w - 1), max: n }
    }

    fn sum(&mut self, v: Val, minus: bool) -> Got {
        let f = self.f;
        let w = f.ty(v).bits();
        let (a, b) = (f.args(v)[0], f.args(v)[1]);
        let (l, sub) = match (f.op(b), self.p.inline[b.0 as usize]) {
            (Op::Con(n), _) => {
                let low = signed(n, f.ty(v));
                let small = match w {
                    64 => low > i32::MIN as i64,
                    32 => low > -0x1_0000,
                    _ => true,
                };
                let l = self.value(a, Want::Any);
                let (n, minus) = if low < 0 && small { (low.unsigned_abs(), !minus) } else { (n, minus) };
                let k = self.literal(n, w, Want::U);
                return self.arith(if minus { B::Sub } else { B::Add }, l, k, w);
            }
            (Op::Neg, true) => (self.value(a, Want::Any), !minus),
            _ => (self.value(a, Want::Any), minus),
        };
        let b = if sub != minus { f.args(b)[0] } else { b };
        // `-a + b`
        if let (X::Un('-', x), false) = (self.x.x(l.e).clone(), sub) {
            if self.k.bits(self.x.t(x)) == w {
                let r = self.value(b, Want::Any);
                let l = self.settled(x, f.ty(v), u64::MAX);
                return self.arith(B::Sub, r, l, w);
            }
        }
        let r = self.value(b, Want::Any);
        self.arith(if sub { B::Sub } else { B::Add }, l, r, w)
    }

    fn ordered(&mut self, o: Order, a: Val, b: Val) -> E {
        let x = self.value(a, Want::Any).e;
        if o == Order::Un && a == b {
            return self.x.call("isnan", vec![x], INT);
        }
        let y = self.value(b, Want::Any).e;
        let how = match o {
            Order::Eq => B::Eq,
            Order::Lt => B::Lt,
            Order::Le => B::Le,
            Order::Un => return self.x.call("isunordered", vec![x, y], INT),
        };
        match self.x.number(x).is_some() || matches!(self.x.x(x), X::Word(_)) {
            true => self.x.bin(how.mirrored(), y, x, INT),
            false => self.x.bin(how, x, y, INT),
        }
    }

    /// The result of a call or native instruction that is used only once.
    fn result(&mut self, v: Val) -> Got {
        let from = self.f.args(v)[0];
        let ty = self.f.ty(v);
        let e = match self.f.op(from) {
            Op::Call(c) => self.call(c, Some(from)),
            Op::Native(c) => self.native(c),
            _ => self.x.word("undefined", plain(ty, false)),
        };
        self.typed(e, ty)
    }

    /// The flags of a call whose type is that of its result.
    pub fn typed(&mut self, e: E, ty: Ty) -> Got {
        match self.x.t(e) {
            T::Int(b, sign) if ty.is_int() && (b as u32) < ty.bits() => {
                // below 0 the unsigned value is a large one
                let max = if sign { ty.mask() } else { most_of(T::Int(b, sign)) };
                Got { e, u: !sign, s: true, max }
            }
            _ => self.settled(e, ty, u64::MAX),
        }
    }

    pub fn in_file(&self, at: u64) -> u64 {
        let (range, base) = &self.loaded;
        if range.contains(&at) {
            (at - range.start).wrapping_add(*base)
        } else {
            at
        }
    }

    pub fn function_name(&mut self, at: u64) -> Rc<str> {
        let known = self.names.functions.get(&at).filter(|f| !f.name.is_empty());
        match known {
            // the library in front of the name of an import
            Some(f) => f.name.rsplit('!').next().unwrap_or(&f.name).into(),
            None => format!("sub_{:x}", self.in_file(at)).into(),
        }
    }

    /// `at` is nothing for a call that takes the place of the function.
    pub fn call(&mut self, n: u32, at: Option<Val>) -> E {
        let f = self.f;
        let c = &f.calls[n as usize];
        let known = match c.to {
            To::Code(a) | To::Import(a) => self.names.functions.get(&a),
            To::Value => None,
        };
        let skip = c.args.len() - c.abi.params.len();
        let mut given = &c.args[skip..];
        if c.abi.more {
            // the last ones are there only because they could be
            while let [rest @ .., last] = given {
                if f.op(*last) != Op::Undef {
                    break;
                }
                given = rest
            }
        }
        let proto = known.and_then(|k| k.proto.as_ref());
        let proto = proto.filter(|p| p.params.len() == c.abi.params.len() || p.more && p.params.len() <= given.len());
        let mut args = vec![];
        for (i, v) in given.iter().enumerate() {
            let t = proto.and_then(|p| p.params.get(i)).map(|p| self.k.of(&p.1));
            let fits = |t: &T| match t {
                T::Real(_) => !f.ty(*v).is_int(),
                T::Void | T::Other(_) => false,
                T::Vec(b, _) => *b as u32 == f.ty(*v).bits(),
                t => f.ty(*v).is_int() && self.k.bits(*t) <= f.ty(*v).bits(),
            };
            let e = match t.filter(fits) {
                Some(t) => self.fit(*v, t),
                None if f.ty(*v).is_vector() => self.lone(*v),
                None => self.value(*v, Want::Any).e,
            };
            args.push(e)
        }
        if c.abi.more && proto.is_none() {
            self.guessed = true;
            args.push(self.x.word("...", T::Void))
        }
        let ret = proto.map(|p| self.k.of(&p.ret)).filter(|t| !matches!(t, T::Void | T::Other(_)));
        let first = c.abi.rets.first().map(|p| p.ty);
        let gets = at.map(|v| self.p.gets.get(&v).map_or(&[][..], |l| l));
        let used = gets.is_none_or(|l| l.iter().any(|g| f.op(*g) == Op::Get(0)));
        let nothing = at.is_none() && proto.is_some_and(|p| matches!(self.k.of(&p.ret), T::Void));
        let t = match (ret, first.filter(|_| !nothing)) {
            (Some(t @ T::Real(_)), Some(ty)) if !ty.is_int() => t,
            (Some(t), Some(ty)) if ty.is_int() && !matches!(t, T::Real(_) | T::Vec(..)) => t,
            (_, Some(ty)) if used => plain(ty, false),
            _ => T::Void,
        };
        let e = match c.to {
            To::Code(a) | To::Import(a) => {
                let name = self.function_name(a);
                self.x.call(&name, args, t)
            }
            To::Value => {
                let g = self.value(c.args[0], Want::Any);
                self.x.add(X::Through(g.e, args), t)
            }
        };
        self.x.acts.insert(e);
        if c.effects.stops {
            self.x.stops.insert(e);
        }
        e
    }
}
