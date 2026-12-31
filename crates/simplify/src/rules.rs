//! Rewriting rules as text, such as `x + y - 2 * (x & y) => x ^ y`. A rule is proven before it is
//! used, for all values or for the numbers at one place.
//!
//! Operators, the ones that bind least first: `? :`, comparisons (`==`, `!=`, `<u`, `<=u`, `>u`, `>=u` and the same
//! with `s`), `|`, `^`, `&`, shifts (`<<`, `>>`, the arithmetic `>>>`, `rol`, `ror`), `+ -`, `*`, and `~ -`. Names in
//! capitals only stand for numbers, and `if` adds a condition on them. Functions: `zext8` to `zext64`, `sext16` to
//! `sext64`, `trunc8` to `trunc32`, `bswap`, `popcnt`, `clz`, `ctz`.

use crate::prove::{self, Answer};
use crate::trees::sweep;
use crate::Settings;
use pretend_core::code::FxMap;
use pretend_form::brake::{lock, Brake};
use pretend_ssa::fold::number;
use pretend_ssa::shape::{self, Shape};
use pretend_ssa::{Build, Func, Op, Ty, Val, ENTRY};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proof {
    /// Holds for every value.
    Proven,
    /// Held in all tries, and the solver did not find a proof. Such a rule is only used where the numbers
    /// of the function give one.
    Tried(u32),
    /// Taken as it is, because the author of the rule says so.
    Trusted,
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub name: String,
    pub text: String,
    /// The width it holds for, or every width.
    pub ty: Option<Ty>,
    pub proof: Proof,
    body: Arc<Body>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Name(usize),
    Number(u64),
    Op(Op),
}

/// A part of a rule. Its type is the number of a class of parts that all have the same one.
#[derive(Clone, Debug)]
struct Term {
    kind: Kind,
    a: Vec<usize>,
    class: usize,
}

#[derive(Debug, Default)]
struct Body {
    terms: Vec<Term>,
    left: usize,
    right: usize,
    when: Option<usize>,
    /// Names, and whether they only match numbers.
    names: Vec<(String, bool)>,
    /// The type of each class, if it does not depend on the function.
    fixed: Vec<Option<Ty>>,
    /// Types for the classes with which the rule holds.
    valid: Vec<Vec<Ty>>,
    /// The ones among them that have no proof.
    tried: Vec<Vec<Ty>>,
    /// Whether there is a proof for these types and numbers.
    told: Mutex<FxMap<Numbers, bool>>,
}

/// Types for the classes, and the names that are numbers.
type Numbers = (Vec<Ty>, Vec<Option<u64>>);

const INTS: [Ty; 4] = [Ty::I8, Ty::I16, Ty::I32, Ty::I64];
/// The most work of the solver for the proof of a rule with one choice of its widths.
const WORK: u64 = 16 * prove::WORK;
const TRIES: u32 = 4_000;
const MOST_TERMS: usize = 200;
const MOST_DEPTH: usize = 60;
/// Orders of the sides of operations that are tried for one place.
const MOST_ORDERS: usize = 256;
/// Proofs for the numbers at a place that are looked for each time the rules are used.
const MOST_ASKED: usize = 16;
const MOST_TOLD: usize = 1 << 12;

/// Rules for shapes that no normal form covers.
const OWN: &[(&str, &str, Option<Ty>)] = &[
    ("rotate left 32", "(x << (n & 31)) | (x >> (32 - n & 31)) => x rol n", Some(Ty::I32)),
    ("rotate right 32", "(x >> (n & 31)) | (x << (32 - n & 31)) => x ror n", Some(Ty::I32)),
    ("rotate left 32, negated", "(x << (n & 31)) | (x >> (-n & 31)) => x rol n", Some(Ty::I32)),
    ("rotate right 32, negated", "(x >> (n & 31)) | (x << (-n & 31)) => x ror n", Some(Ty::I32)),
    ("rotate left 64", "(x << (n & 63)) | (x >> (64 - n & 63)) => x rol n", Some(Ty::I64)),
    ("rotate right 64", "(x >> (n & 63)) | (x << (64 - n & 63)) => x ror n", Some(Ty::I64)),
    ("rotate left 64, negated", "(x << (n & 63)) | (x >> (-n & 63)) => x rol n", Some(Ty::I64)),
    ("rotate right 64, negated", "(x >> (n & 63)) | (x << (-n & 63)) => x ror n", Some(Ty::I64)),
    ("rotation twice", "(x rol n) rol k => x rol (n + k)", None),
    ("rotation there and back", "(x rol n) ror n => x", None),
    ("rotation back and there", "(x ror n) rol n => x", None),
    ("a mask over the width of a rotation", "x rol (n & 31) => x rol n", Some(Ty::I32)),
    ("a mask over the width of a rotation, right", "x ror (n & 31) => x ror n", Some(Ty::I32)),
    ("a mask over the width of a rotation, 64", "x rol (n & 63) => x rol n", Some(Ty::I64)),
    ("a mask over the width of a rotation, right, 64", "x ror (n & 63) => x ror n", Some(Ty::I64)),
];

/// The rules that are always used.
pub fn own() -> &'static [Rule] {
    static ALL: OnceLock<Vec<Rule>> = OnceLock::new();
    ALL.get_or_init(|| OWN.iter().filter_map(|(n, t, ty)| Rule::new(n, t, *ty, true).ok()).collect())
}

impl Rule {
    /// Refuses a rule that does not hold, with values that show it.
    pub fn new(name: &str, text: &str, ty: Option<Ty>, trust: bool) -> Result<Rule, String> {
        Rule::checked(name, text, ty, (!trust).then_some(WORK))
    }

    /// `work` is the most for the solver, or nothing if the rule is taken as it is.
    fn checked(name: &str, text: &str, ty: Option<Ty>, work: Option<u64>) -> Result<Rule, String> {
        let mut body = parse(text, ty).map_err(|e| format!("{e} in \"{text}\""))?;
        let ways = body.ways(ty);
        if ways.is_empty() {
            return Err(format!("no types fit in \"{text}\""));
        }
        let mut proof = Proof::Trusted;
        if let Some(work) = work {
            proof = Proof::Proven;
            for types in ways {
                let bit = types.contains(&Ty::I1) && ty != Some(Ty::I1) && body.fixed.iter().all(|t| t.is_none());
                match body.holds(&types, work) {
                    Ok(p) => {
                        if let Proof::Tried(n) = p {
                            proof = Proof::Tried(if let Proof::Tried(least) = proof { least.min(n) } else { n });
                            body.tried.push(types.clone())
                        }
                        body.valid.push(types)
                    }
                    Err(_) if bit => {}
                    Err(e) => return Err(format!("\"{text}\" is wrong: {e}")),
                }
            }
            if body.repeats() {
                return Err(format!("the result of \"{text}\" fits the rule again, so it would never end"));
            }
        } else {
            body.valid = ways
        }
        Ok(Rule { name: name.into(), text: text.into(), ty, proof, body: Arc::new(body) })
    }
}

impl Body {
    /// All types that the classes can have.
    fn ways(&self, ty: Option<Ty>) -> Vec<Vec<Ty>> {
        let open: Vec<usize> = (0..self.fixed.len()).filter(|c| self.fixed[*c].is_none()).collect();
        let main = open.iter().copied().find(|c| *c == self.terms[self.left].class).or(open.first().copied());
        let mut ways: Vec<Vec<Ty>> = vec![self.fixed.iter().map(|t| t.unwrap_or(Ty::I1)).collect()];
        for c in open.iter().take(3) {
            let some = Some(*c) == main && ty.is_some();
            let mut list: Vec<Ty> = if some { ty.into_iter().collect() } else { INTS.to_vec() };
            if open.len() == 1 && !some {
                list.push(Ty::I1)
            }
            ways = ways
                .iter()
                .flat_map(|w| {
                    list.iter().map(move |t| {
                        let mut w = w.clone();
                        w[*c] = *t;
                        w
                    })
                })
                .collect()
        }
        ways.retain(|w| self.terms.iter().all(|t| self.fits(t, w)));
        ways
    }

    fn fits(&self, t: &Term, types: &[Ty]) -> bool {
        let bits = |t: usize| types[self.terms[t].class].bits();
        match t.kind {
            Kind::Op(Op::Zext | Op::Sext) => bits(t.a[0]) < types[t.class].bits(),
            Kind::Op(Op::Trunc) => bits(t.a[0]) > types[t.class].bits(),
            Kind::Op(Op::Bswap) => types[t.class].bits() >= 16,
            Kind::Op(Op::Shl | Op::Shr | Op::Sar | Op::Rol | Op::Ror | Op::Mul) => types[t.class] != Ty::I1,
            _ => true,
        }
    }

    /// Both sides as a function of the names, except for those that are numbers.
    fn function(&self, types: &[Ty], numbers: &[Option<u64>], and_when: bool) -> (Func, Vec<Val>, Val) {
        let mut f = Func::new(0, 64);
        let class = |n: usize| self.terms.iter().find(|t| t.kind == Kind::Name(n)).map_or(0, |t| t.class);
        let name = |n: usize| match numbers.get(n) {
            Some(Some(k)) => Build::new(&mut f, ENTRY).con(types[class(n)], *k),
            _ => f.new_param(ENTRY, types[class(n)]),
        };
        let names: Vec<Val> = (0..self.names.len()).map(name).collect();
        let mut b = Build::new(&mut f, ENTRY);
        let (l, r) = (self.build(&mut b, self.left, types, &names), self.build(&mut b, self.right, types, &names));
        let mut e = b.bin(Op::Eq, l, r);
        if let Some(w) = self.when.filter(|_| and_when) {
            let w = self.build(&mut b, w, types, &names);
            let not = b.un(Op::Not, w);
            e = b.bin(Op::Or, not, e)
        }
        (f, names, e)
    }

    fn build(&self, b: &mut Build, t: usize, types: &[Ty], names: &[Val]) -> Val {
        let x = &self.terms[t];
        let ty = types[x.class];
        match x.kind {
            Kind::Name(n) => names[n],
            Kind::Number(n) => b.con(ty, n),
            Kind::Op(op) => {
                let a: Vec<Val> = x.a.iter().map(|a| self.build(b, *a, types, names)).collect();
                b.pure(op, ty, &a)
            }
        }
    }

    fn holds(&self, types: &[Ty], work: u64) -> Result<Proof, String> {
        let (f, names, e) = self.function(types, &[], true);
        if f.con(e) == Some(1) {
            return Ok(Proof::Proven);
        }
        let values = |of: &dyn Fn(Val) -> u64| {
            let n = |t: usize| self.terms.iter().find(|x| x.kind == Kind::Name(t)).map_or(0, |x| x.class);
            let all = self.names.iter().enumerate().map(|(i, x)| {
                let v = of(names[i]);
                format!("{}: {} = {v:#x}", x.0, pretend_ssa::text::name_of(types[n(i)]))
            });
            let v: Vec<u64> = names.iter().map(|n| of(*n)).collect();
            let side = |t| self.number(t, types, &v).map_or("nothing".into(), |v| format!("{v:#x}"));
            let all = all.collect::<Vec<_>>().join(", ");
            format!("with {all} the left side is {} and the right one {}", side(self.left), side(self.right))
        };
        match prove::always(&f, e, work) {
            Answer::Yes(_) => Ok(Proof::Proven),
            Answer::No(v) => Err(values(&|n| v.iter().find(|x| x.0 == n).map_or(0, |x| x.1))),
            Answer::Unknown => {
                // numbers that fulfill a condition are rare, so they are looked for on their own
                let mut dice = 0x9e37_79b9_7f4a_7c15u64;
                let mut roll = || {
                    dice = (dice ^ dice >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(27);
                    dice >> 7
                };
                let mut held = 0;
                for _ in 0..TRIES {
                    let v: Vec<u64> = names
                        .iter()
                        .map(|n| {
                            let (r, m) = (roll(), f.ty(*n).mask());
                            m & match r % 6 {
                                0 => (r >> 8) % 70,
                                1 => 1 << (r >> 8 & 63),
                                2 => u64::MAX >> (r >> 8 & 63),
                                3 => u64::MAX << (r >> 8 & 63),
                                _ => roll() ^ roll() << 31,
                            }
                        })
                        .collect();
                    if self.when.is_some_and(|w| self.number(w, types, &v) != Some(1)) {
                        continue;
                    }
                    let (l, r) = (self.number(self.left, types, &v), self.number(self.right, types, &v));
                    if l.is_some() && l != r {
                        return Err(values(&|n| v[names.iter().position(|x| *x == n).unwrap()]));
                    }
                    held += 1
                }
                if held == 0 {
                    return Err("no numbers were found that fulfill its condition".into());
                }
                Ok(Proof::Tried(held))
            }
        }
    }

    fn holds_with(&self, with: &Numbers) -> bool {
        let told = lock(&self.told).get(with).copied();
        told.unwrap_or_else(|| {
            let (f, _, e) = self.function(&with.0, &with.1, true);
            let holds = f.con(e) == Some(1) || matches!(prove::always(&f, e, prove::WORK), Answer::Yes(_));
            let mut told = lock(&self.told);
            if told.len() >= MOST_TOLD {
                told.clear()
            }
            told.insert(with.clone(), holds);
            holds
        })
    }

    fn number(&self, t: usize, types: &[Ty], names: &[u64]) -> Option<u64> {
        let x = &self.terms[t];
        let ty = types[x.class];
        match x.kind {
            Kind::Name(n) => Some(names[n]),
            Kind::Number(n) => Some(n & ty.mask()),
            Kind::Op(op) => {
                let mut v = [0; 3];
                for (v, a) in v.iter_mut().zip(&x.a) {
                    *v = self.number(*a, types, names)?
                }
                number(op, ty, types[self.terms[x.a[0]].class], v[0], v[1], v[2])
            }
        }
    }

    /// Whether the rule can be used on its own result.
    fn repeats(&self) -> bool {
        self.valid.iter().any(|types| {
            let (f, ..) = self.function(types, &[], false);
            let mut b = f.clone();
            let mut b = Build::new(&mut b, ENTRY);
            let names = f.block(ENTRY).params.clone();
            let r = self.build(&mut b, self.right, types, &names);
            self.matches(b.f, r).is_some_and(|m| {
                m.names.iter().zip(&names).all(|(m, n)| *m == Bound::Is(*n)) || {
                    // the same names at other places, as in `x + y => y + x`
                    let l = self.build(&mut b, self.left, types, &names);
                    self.matches(b.f, l).is_some()
                        && m.names.iter().all(|x| matches!(x, Bound::Is(v) if names.contains(v)))
                }
            })
        })
    }

    fn matches(&self, f: &Func, v: Val) -> Option<Match> {
        let mut m = Match { names: vec![Bound::Open; self.names.len()], types: self.fixed.clone(), left: MOST_ORDERS };
        if !self.fit(f, vec![(self.left, v)], &mut m) {
            return None;
        }
        let types = m.types();
        if !self.valid.contains(&types) {
            return None;
        }
        if let Some(w) = self.when {
            let of = |b: &Bound| if let Bound::Number(n) = b { *n } else { 0 };
            let names: Vec<u64> = m.names.iter().map(of).collect();
            if self.number(w, &types, &names) != Some(1) {
                return None;
            }
        }
        Some(m)
    }

    /// The number that a part of the left side is, if it has no names.
    fn closed(&self, t: usize, types: &[Option<Ty>]) -> Option<u64> {
        let x = &self.terms[t];
        let ty = types[x.class]?;
        match x.kind {
            Kind::Name(_) => None,
            Kind::Number(n) => Some(n & ty.mask()),
            Kind::Op(op) => {
                let mut v = [0; 3];
                for (v, a) in v.iter_mut().zip(&x.a) {
                    *v = self.closed(*a, types)?
                }
                number(op, ty, types[self.terms[*x.a.first()?].class]?, v[0], v[1], v[2])
            }
        }
    }

    fn fit(&self, f: &Func, mut open: Vec<(usize, Val)>, m: &mut Match) -> bool {
        while let Some((t, v)) = open.pop() {
            let x = &self.terms[t];
            let ty = f.ty(v);
            match m.types[x.class] {
                Some(t) if t != ty => return false,
                _ => m.types[x.class] = Some(ty),
            }
            if let Kind::Name(n) = x.kind {
                let new = match f.con(v) {
                    Some(k) => Bound::Number(k),
                    None if self.names[n].1 => return false,
                    None => Bound::Is(v),
                };
                if m.names[n] != Bound::Open && m.names[n] != new {
                    return false;
                }
                m.names[n] = new;
                continue;
            }
            if let Some(k) = self.closed(t, &m.types) {
                if f.con(v) != Some(k) {
                    return false;
                }
                continue;
            }
            let Kind::Op(op) = x.kind else { return false };
            let args = f.args(v);
            let is = f.op(v);
            // the two ways to write a negation and a complement
            let is_number = |a: usize, n: u64| self.closed(a, &m.types) == Some(n);
            let same = match (op, is) {
                (Op::Neg, Op::Sub) if f.con(args[0]) == Some(0) => Some((x.a[0], args[1])),
                (Op::Not, Op::Xor) if f.con(args[1]) == Some(ty.mask()) => Some((x.a[0], args[0])),
                (Op::Sub, Op::Neg) if is_number(x.a[0], 0) => Some((x.a[1], args[0])),
                (Op::Xor, Op::Not) if is_number(x.a[1], ty.mask()) => Some((x.a[0], args[0])),
                _ => None,
            };
            if let Some(p) = same {
                open.push(p);
                continue;
            }
            if is != op {
                // `x - 5` and `x + -5` are the same
                let other = matches!((op, is), (Op::Add, Op::Sub) | (Op::Sub, Op::Add));
                let Some(k) = args.get(1).and_then(|a| f.con(*a)).filter(|_| other) else { return false };
                let k = k.wrapping_neg() & ty.mask();
                let number = match self.terms[x.a[1]].kind {
                    Kind::Name(n) if self.names[n].1 => {
                        if m.names[n] != Bound::Open && m.names[n] != Bound::Number(k) {
                            return false;
                        }
                        m.names[n] = Bound::Number(k);
                        true
                    }
                    _ => self.closed(x.a[1], &m.types) == Some(k),
                };
                if !number {
                    return false;
                }
                open.push((x.a[0], args[0]));
                continue;
            }
            if op.commutes() && args[0] != args[1] && m.left > 0 {
                m.left -= 1;
                let old = m.clone();
                let mut one = open.clone();
                one.extend([(x.a[0], args[0]), (x.a[1], args[1])]);
                if self.fit(f, one, m) {
                    return true;
                }
                *m = Match { left: m.left, ..old };
                open.extend([(x.a[0], args[1]), (x.a[1], args[0])]);
                continue;
            }
            open.extend(x.a.iter().copied().zip(args.iter().copied()).rev())
        }
        true
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Bound {
    Open,
    Is(Val),
    Number(u64),
}

#[derive(Clone, Debug)]
struct Match {
    names: Vec<Bound>,
    types: Vec<Option<Ty>>,
    left: usize,
}

impl Match {
    fn types(&self) -> Vec<Ty> {
        self.types.iter().map(|t| t.unwrap_or(Ty::I1)).collect()
    }
}

/// Decides where a rule without a proof can be used.
struct Asked<'a> {
    brake: &'a Brake,
    with: Vec<(&'a str, Numbers)>,
    /// Texts of rules that fit somewhere and are not used there.
    without: Vec<&'a str>,
}

impl<'a> Asked<'a> {
    fn holds(&mut self, r: &'a Rule, m: &Match) -> bool {
        let types = m.types();
        if !r.body.tried.contains(&types) {
            return true;
        }
        let number = |b: &Bound| if let Bound::Number(k) = b { Some(*k) } else { None };
        let one = (r.text.as_str(), (types, m.names.iter().map(number).collect::<Vec<_>>()));
        // without a number it is the question that had no answer before
        let mut asks = one.1 .1.iter().any(|k| k.is_some()) && !self.brake.on();
        if asks && !self.with.contains(&one) {
            // what other functions asked does not count, or the result would depend on their order
            asks = self.with.len() < MOST_ASKED;
            if asks {
                self.with.push(one.clone())
            }
        }
        let holds = asks && r.body.holds_with(&one.1);
        if !holds && !self.without.contains(&one.0) {
            self.without.push(one.0)
        }
        holds
    }
}

/// Uses the rules once at every place where they fit.
pub fn run(f: &mut Func, s: &Settings) -> usize {
    let mut by: FxMap<Op, Vec<&Rule>> = FxMap::default();
    for r in s.rules.iter().chain(own()) {
        if let Kind::Op(op) = r.body.terms[r.body.left].kind {
            by.entry(op).or_default().push(r);
            // these are written in more than one way
            let others: &[Op] = match op {
                Op::Add | Op::Neg => &[Op::Sub],
                Op::Sub => &[Op::Add, Op::Neg],
                Op::Not => &[Op::Xor],
                Op::Xor => &[Op::Not],
                _ => &[],
            };
            others.iter().for_each(|o| by.entry(*o).or_default().push(r))
        }
    }
    let mut asked = Asked { brake: &s.brake, with: vec![], without: vec![] };
    let order = Shape::of(f).order;
    let scratch = f.new_block(0);
    let mut new: FxMap<Val, Val> = FxMap::default();
    for b in order {
        if s.brake.on() {
            break;
        }
        let old = std::mem::take(&mut f.block_mut(b).insts);
        let mut all = Vec::with_capacity(old.len());
        for v in old {
            let near = by.get(&f.op(v)).into_iter().flatten().copied();
            let found = near.filter_map(|r| Some((r, r.body.matches(f, v)?))).find(|(r, m)| asked.holds(*r, m));
            if let Some((r, m)) = found {
                let types = m.types();
                let from = f.inst(v).from;
                let mut b = Build::new(f, scratch);
                b.from = from;
                let class = |n: usize| r.body.terms.iter().find(|t| t.kind == Kind::Name(n)).map_or(0, |t| t.class);
                let names: Vec<Val> = m
                    .names
                    .iter()
                    .enumerate()
                    .map(|(i, x)| match x {
                        Bound::Is(v) => *v,
                        Bound::Number(k) => b.con(types[class(i)], *k),
                        Bound::Open => Val::NONE,
                    })
                    .collect();
                let to = r.body.build(&mut b, r.body.right, &types, &names);
                all.append(&mut f.block_mut(scratch).insts);
                if to != v {
                    new.insert(v, to);
                    if let Some(n) = f.names.remove(&v) {
                        f.names.entry(to).or_insert(n);
                    }
                }
            }
            all.push(v)
        }
        f.block_mut(b).insts = all
    }
    f.blocks.pop();
    for t in asked.without {
        let note = format!(
            "The rule \"{t}\" fits, but there is no proof for the values here, so it is not used. \
             With trust=True it is"
        );
        if !f.notes.contains(&note) {
            f.notes.push(note)
        }
    }
    shape::replace(f, &new);
    if !new.is_empty() {
        sweep(f);
    }
    new.len()
}

struct Parser<'a> {
    words: Vec<&'a str>,
    at: usize,
    depth: usize,
    body: Body,
    /// Classes that turned out to be the same.
    same: Vec<usize>,
}

fn words(text: &str) -> Result<Vec<&str>, String> {
    const SIGNS: [&str; 33] = [
        ">>>", "<=u", "<=s", ">=u", ">=s", "=>", "<<", ">>", "==", "!=", "<u", "<s", ">u", ">s", "&&", "||", "+", "-",
        "*", "&", "|", "^", "~", "!", "(", ")", "?", ":", ",", "<=", ">=", "<", ">",
    ];
    let mut all = vec![];
    let mut rest = text.trim_start();
    while let Some(c) = rest.chars().next() {
        let long = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(rest.len());
        let n = if long > 0 {
            long
        } else {
            let sign = |s: &&&str| {
                // `x <u y` is a sign, `x <under` is not
                let next = rest[s.len().min(rest.len())..].chars().next();
                rest.starts_with(**s) && !(s.ends_with(['u', 's']) && next.is_some_and(|c| c.is_alphanumeric()))
            };
            SIGNS.iter().find(sign).ok_or_else(|| format!("\"{c}\" means nothing"))?.len()
        };
        all.push(&rest[..n]);
        rest = rest[n..].trim_start()
    }
    Ok(all)
}

fn parse(text: &str, ty: Option<Ty>) -> Result<Body, String> {
    let mut p = Parser { words: words(text)?, at: 0, depth: 0, body: Body::default(), same: vec![] };
    if ty.is_some_and(|t| !t.is_int()) {
        return Err("a rule is about integers".into());
    }
    let left = p.choice()?;
    let known = p.body.names.len();
    p.want("=>")?;
    let right = p.choice()?;
    if let Some(n) = p.body.names.get(known) {
        return Err(format!("\"{}\" is not on the left side", n.0));
    }
    p.alike(left, right)?;
    if p.eat("if") {
        let w = p.logic()?;
        if let Some(n) = p.body.names.get(known) {
            return Err(format!("\"{}\" is not on the left side", n.0));
        }
        let mut open = vec![w];
        while let Some(t) = open.pop() {
            if let Kind::Name(n) = p.body.terms[t].kind {
                if !p.body.names[n].1 {
                    return Err(format!(
                        "a condition is about numbers, and \"{}\" can be any value",
                        p.body.names[n].0
                    ));
                }
            }
            open.extend(&p.body.terms[t].a)
        }
        p.fix(w, Ty::I1)?;
        p.body.when = Some(w)
    }
    if let Some(w) = p.words.get(p.at) {
        return Err(format!("\"{w}\" is too much"));
    }
    (p.body.left, p.body.right) = (left, right);
    if !matches!(p.body.terms[left].kind, Kind::Op(_)) || p.numeric(left) {
        return Err("the left side has to be an operation on a value".into());
    }
    let mut open = vec![left];
    while let Some(t) = open.pop() {
        let of = &p.body.terms[t];
        if matches!(of.kind, Kind::Op(_)) && p.numeric(t) && p.named(t) {
            return Err("a number that is calculated from others can only be on the right side".into());
        }
        open.extend(&of.a)
    }
    // the classes that are left get numbers in a row
    let mut now: FxMap<usize, usize> = FxMap::default();
    let mut fixed = vec![];
    for i in 0..p.body.terms.len() {
        let c = p.class(p.body.terms[i].class);
        let n = *now.entry(c).or_insert_with(|| {
            fixed.push(p.body.fixed[c]);
            fixed.len() - 1
        });
        p.body.terms[i].class = n
    }
    p.body.fixed = fixed;
    if p.body.fixed.iter().filter(|t| t.is_none()).count() > 3 {
        return Err("too many types that are not known, use functions such as zext32".into());
    }
    Ok(p.body)
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &'a str {
        self.words.get(self.at).copied().unwrap_or("")
    }

    fn eat(&mut self, w: &str) -> bool {
        let yes = self.peek() == w;
        self.at += yes as usize;
        yes
    }

    fn want(&mut self, w: &str) -> Result<(), String> {
        if self.eat(w) {
            return Ok(());
        }
        let is = self.peek();
        Err(format!("expected \"{w}\", found {}", if is.is_empty() { "the end".into() } else { format!("\"{is}\"") }))
    }

    /// Whether there is no name for any value in it.
    fn numeric(&self, t: usize) -> bool {
        let x = &self.body.terms[t];
        !matches!(x.kind, Kind::Name(n) if !self.body.names[n].1) && x.a.iter().all(|a| self.numeric(*a))
    }

    fn named(&self, t: usize) -> bool {
        let x = &self.body.terms[t];
        matches!(x.kind, Kind::Name(_)) || x.a.iter().any(|a| self.named(*a))
    }

    fn class(&self, mut c: usize) -> usize {
        while self.same[c] != c {
            c = self.same[c]
        }
        c
    }

    fn put(&mut self, kind: Kind, a: Vec<usize>) -> Result<usize, String> {
        if self.body.terms.len() >= MOST_TERMS {
            return Err("too many operations".into());
        }
        let class = self.same.len();
        self.same.push(class);
        self.body.fixed.push(None);
        self.body.terms.push(Term { kind, a, class });
        Ok(self.body.terms.len() - 1)
    }

    fn alike(&mut self, a: usize, b: usize) -> Result<(), String> {
        let (a, b) = (self.class(self.body.terms[a].class), self.class(self.body.terms[b].class));
        if a == b {
            return Ok(());
        }
        let ty = match (self.body.fixed[a], self.body.fixed[b]) {
            (Some(x), Some(y)) if x != y => return Err(format!("{} and {} bits together", x.bits(), y.bits())),
            (x, y) => x.or(y),
        };
        self.same[b] = a;
        self.body.fixed[a] = ty;
        Ok(())
    }

    fn fix(&mut self, t: usize, ty: Ty) -> Result<(), String> {
        let c = self.class(self.body.terms[t].class);
        match self.body.fixed[c] {
            Some(x) if x != ty => Err(format!("{} bits where {} are expected", x.bits(), ty.bits())),
            _ => {
                self.body.fixed[c] = Some(ty);
                Ok(())
            }
        }
    }

    fn two(&mut self, op: Op, a: usize, b: usize) -> Result<usize, String> {
        self.alike(a, b)?;
        let t = self.put(Kind::Op(op), vec![a, b])?;
        if op.is_compare() {
            self.fix(t, Ty::I1)?
        } else {
            self.alike(t, a)?
        }
        Ok(t)
    }

    fn deeper<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, String>) -> Result<T, String> {
        self.depth += 1;
        if self.depth > MOST_DEPTH {
            return Err("too deep".into());
        }
        let r = f(self);
        self.depth -= 1;
        r
    }

    /// A condition of `if`, with `and`, `or` and `not`.
    fn logic(&mut self) -> Result<usize, String> {
        let mut a = self.both()?;
        while self.eat("or") || self.eat("||") {
            let b = self.both()?;
            self.fix(a, Ty::I1)?;
            a = self.two(Op::Or, a, b)?
        }
        Ok(a)
    }

    fn both(&mut self) -> Result<usize, String> {
        let mut a = self.negated()?;
        while self.eat("and") || self.eat("&&") {
            let b = self.negated()?;
            self.fix(a, Ty::I1)?;
            a = self.two(Op::And, a, b)?
        }
        Ok(a)
    }

    fn negated(&mut self) -> Result<usize, String> {
        if self.eat("not") {
            let a = self.deeper(|p| p.negated())?;
            self.fix(a, Ty::I1)?;
            let t = self.put(Kind::Op(Op::Not), vec![a])?;
            self.alike(t, a)?;
            return Ok(t);
        }
        self.choice()
    }

    fn choice(&mut self) -> Result<usize, String> {
        let c = self.compare()?;
        if !self.eat("?") {
            return Ok(c);
        }
        self.fix(c, Ty::I1)?;
        let a = self.deeper(|p| p.choice())?;
        self.want(":")?;
        let b = self.deeper(|p| p.choice())?;
        self.alike(a, b)?;
        let t = self.put(Kind::Op(Op::Select), vec![c, a, b])?;
        self.alike(t, a)?;
        Ok(t)
    }

    fn compare(&mut self) -> Result<usize, String> {
        let a = self.binary(0)?;
        let (op, turned) = match self.peek() {
            "==" => (Op::Eq, false),
            "!=" => (Op::Ne, false),
            "<u" => (Op::Ult, false),
            "<=u" => (Op::Ule, false),
            "<s" => (Op::Slt, false),
            "<=s" => (Op::Sle, false),
            ">u" => (Op::Ult, true),
            ">=u" => (Op::Ule, true),
            ">s" => (Op::Slt, true),
            ">=s" => (Op::Sle, true),
            w @ ("<" | ">" | "<=" | ">=") => return Err(format!("\"{w}\" needs u or s for unsigned or signed")),
            _ => return Ok(a),
        };
        self.at += 1;
        let b = self.binary(0)?;
        if turned {
            self.two(op, b, a)
        } else {
            self.two(op, a, b)
        }
    }

    fn binary(&mut self, level: usize) -> Result<usize, String> {
        const LEVELS: [&[(&str, Op)]; 6] = [
            &[("|", Op::Or)],
            &[("^", Op::Xor)],
            &[("&", Op::And)],
            &[("<<", Op::Shl), (">>", Op::Shr), (">>>", Op::Sar), ("rol", Op::Rol), ("ror", Op::Ror)],
            &[("+", Op::Add), ("-", Op::Sub)],
            &[("*", Op::Mul)],
        ];
        let Some(ops) = LEVELS.get(level) else { return self.unary() };
        let mut a = self.binary(level + 1)?;
        while let Some((_, op)) = ops.iter().find(|o| o.0 == self.peek()) {
            self.at += 1;
            let b = self.binary(level + 1)?;
            a = self.two(*op, a, b)?
        }
        Ok(a)
    }

    fn unary(&mut self) -> Result<usize, String> {
        let op = match self.peek() {
            "~" | "!" => Op::Not,
            "-" => Op::Neg,
            _ => return self.single(),
        };
        let bit = self.peek() == "!";
        self.at += 1;
        let a = self.deeper(|p| p.unary())?;
        if bit {
            self.fix(a, Ty::I1)?
        }
        let t = self.put(Kind::Op(op), vec![a])?;
        self.alike(t, a)?;
        Ok(t)
    }

    fn single(&mut self) -> Result<usize, String> {
        let w = self.peek();
        self.at += 1;
        if w == "(" {
            let t = self.deeper(|p| p.choice())?;
            self.want(")")?;
            return Ok(t);
        }
        let first = w.chars().next().ok_or("something is missing at the end")?;
        if first.is_ascii_digit() {
            let n = match w.strip_prefix("0x") {
                Some(h) => u64::from_str_radix(h, 16),
                None => w.parse(),
            };
            return self.put(Kind::Number(n.map_err(|_| format!("\"{w}\" is no number"))?), vec![]);
        }
        if !first.is_ascii_alphabetic() && first != '_' {
            return Err(format!("\"{w}\" is not expected here"));
        }
        if self.peek() == "(" {
            self.at += 1;
            let a = self.deeper(|p| p.choice())?;
            self.want(")")?;
            let plain = [("bswap", Op::Bswap), ("popcnt", Op::Popcnt), ("clz", Op::Clz), ("ctz", Op::Ctz)];
            if let Some((_, op)) = plain.iter().find(|p| p.0 == w) {
                let t = self.put(Kind::Op(*op), vec![a])?;
                self.alike(t, a)?;
                return Ok(t);
            }
            let size = |p: &str| w.strip_prefix(p).and_then(|n| n.parse().ok()).and_then(Ty::int);
            let all = [("zext", Op::Zext), ("sext", Op::Sext), ("trunc", Op::Trunc)];
            let Some((op, ty)) = all.iter().find_map(|(p, op)| Some((*op, size(p)?))) else {
                return Err(format!("\"{w}\" is no function"));
            };
            let t = self.put(Kind::Op(op), vec![a])?;
            self.fix(t, ty)?;
            return Ok(t);
        }
        let number = first.is_ascii_uppercase();
        let n = self.body.names.iter().position(|n| n.0 == w).unwrap_or_else(|| {
            self.body.names.push((w.into(), number));
            self.body.names.len() - 1
        });
        // every use of a name has the same type
        let old = self.body.terms.iter().position(|t| t.kind == Kind::Name(n));
        let t = self.put(Kind::Name(n), vec![])?;
        if let Some(o) = old {
            self.alike(o, t)?
        }
        Ok(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::check::check;
    use pretend_ssa::random::same;
    use pretend_ssa::text;

    fn rule(t: &str, ty: Option<Ty>) -> Result<Rule, String> {
        Rule::new("test", t, ty, false)
    }

    #[test]
    fn right_and_wrong_rules() {
        for (t, ty) in [
            ("x + y - 2 * (x & y) => x ^ y", None),
            ("(x | y) + (x & y) => x + y", None),
            ("~(~x & ~y) => x | y", None),
            ("(x & A) | (x & B) => x & (A | B)", None),
            ("(x + A) + B => x + (A + B)", None),
            ("x * A >> B => x if A == 1 << B and B == 0 and A == 1", None),
            ("x <u y ? x - y : x - y => x - y", None),
            ("!(x <s y) => x >=s y", None),
            ("trunc8(zext32(x) + 1) => x + 1", None),
            ("(x ^ -1) + 1 => -x", None),
            ("x >> A & 1 != 0 => x & (1 << A) != 0", Some(Ty::I8)),
        ] {
            let r = rule(t, ty);
            assert!(r.is_ok(), "{t}: {r:?}")
        }
        for (t, part) in [
            ("x + y => x | y", "the left side is"),
            ("(x + A) + B => x + (A - B)", "the left side is"),
            ("x << A >> A => x", "the left side is"),
            ("x + y => y + x", "never end"),
            ("x => x + 1", "has to be an operation"),
            ("x + y => x + z", "\"z\" is not on the left"),
            ("x < y => 1", "unsigned or signed"),
            ("x + => x", "not expected"),
            ("x + 1", "expected \"=>\""),
            ("x + 1 => x if x == 1", "a condition is about numbers"),
            ("x + $ => x", "means nothing"),
            ("zext32(x) + zext64(x) => 1", "together"),
        ] {
            let e = rule(t, None).err();
            assert!(e.as_ref().is_some_and(|e| e.contains(part)), "{t}: {e:?}")
        }
        assert!(rule(&format!("{}x => x", "(".repeat(500)), None).is_err())
    }

    #[test]
    fn own_rules_hold() {
        assert_eq!(own().len(), OWN.len());
        for (n, t, ty) in OWN {
            // sums of distances take a solver too long at full width
            let r = Rule::new(n, t, ty.or(Some(Ty::I8)), false).unwrap();
            println!("{n}: {:?}", r.proof)
        }
    }

    const CODE: &str = "func 0x1000 64 ?
abi (rcx: i32, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32, v1: i32) @0x1000
  v2: i32 = con 0x5
  v3: i32 = con 0xfffffff9
  v4: i32 = and v1 v0
  v5: i32 = sub v0 v2
  v6: i32 = add v5 v3
  v7: i32 = or v4 v6
  v8: i32 = con 0x1f
  v9: i32 = con 0x0
  v10: i32 = sub v9 v1
  v11: i32 = and v10 v8
  v12: i32 = and v1 v8
  v13: i32 = shl v7 v12
  v14: i32 = shr v7 v11
  v15: i32 = or v14 v13
  ret v15
";

    #[test]
    fn rules_are_used() {
        let mut f = text::parse(CODE).unwrap();
        let rules = vec![
            rule("(x + A) + B => x + (A + B)", None).unwrap(),
            rule("y & x | z => (y | z) & (x | z)", None).unwrap(),
        ];
        let s = Settings { rules, ..Settings::default() };
        let n = run(&mut f, &s);
        let t = text::print(&f);
        assert_eq!(check(&f), Vec::<String>::new(), "{t}");
        assert!(n >= 3 && t.contains("con 0xfffffff4") && t.contains(" rol ") && !t.contains("shl"), "{n}: {t}")
    }

    /// The function after the rules were used once, and how often one fitted.
    fn used(rules: Vec<Rule>, body: &str) -> (usize, Func) {
        let head = "func 0x1000 64 ?\nabi (rcx: i32, rdx: i32) -> (rax: i32) keeps f0e8 ffc0\nb0(v0: i32, v1: i32)\n";
        let before = text::parse(&format!("{head}{body}")).unwrap();
        let mut f = before.clone();
        let n = run(&mut f, &Settings { rules, ..Settings::default() });
        assert_eq!(check(&f), Vec::<String>::new());
        (0..12).for_each(|i| assert_eq!(same(&before, &f, i), Ok(true), "{}", text::print(&f)));
        (n, f)
    }

    #[test]
    fn a_rule_without_a_proof_is_not_used() {
        // wrong for the only number with this square, which random numbers do not find
        let text = "zext64(x) * zext64(x) == 0x61c8863bffe6cc61 ? x : 1 => 1";
        let r = Rule::checked("square", text, Some(Ty::I32), Some(0)).unwrap();
        assert!(matches!(r.proof, Proof::Tried(n) if n > 1_000), "{:?}", r.proof);
        let body = "  v2: i64 = zext v0\n  v3: i64 = mul v2 v2\n  v4: i64 = con 0x61c8863bffe6cc61
  v5: i1 = eq v3 v4\n  v6: i32 = con 0x1\n  v7: i32 = select v5 v0 v6\n  ret v7\n";
        let (n, f) = used(vec![r], body);
        assert!(n == 0 && f.notes.len() == 1 && f.notes[0].contains(text), "{n} {:?}", f.notes);
        // the author can still say that it holds
        let (n, f) = used(vec![Rule::new("square", text, Some(Ty::I32), true).unwrap()], body);
        assert!(n == 1 && f.notes.is_empty(), "{n} {:?}", f.notes)
    }

    #[test]
    fn numbers_can_prove_a_rule_at_one_place() {
        let tried = |text: &str| {
            let mut r = Rule::new("test", text, None, true).unwrap();
            let b = Arc::get_mut(&mut r.body).unwrap();
            b.tried = b.valid.clone();
            r
        };
        // right where A and B have no bit in common
        let rules = || vec![tried("(x & A) + B => (x & A) | B"), tried("x * y + x => x * (y + 1)")];
        let body = "  v2: i32 = con 0xf0\n  v3: i32 = con 0xf\n  v4: i32 = and v0 v2\n  v5: i32 = add v4 v3
  v6: i32 = con 0x10\n  v7: i32 = and v1 v2\n  v8: i32 = add v7 v6\n  v9: i32 = xor v5 v8\n  ret v9\n";
        let (n, f) = used(rules(), body);
        let t = text::print(&f);
        assert!(n == 1 && t.matches(" = or ").count() == 1 && t.matches(" = add ").count() == 1, "{n}: {t}");
        assert_eq!(f.notes.len(), 1, "{:?}", f.notes);
        // no number is known here, so there is nothing new to prove
        let (n, f) = used(rules(), "  v2: i32 = mul v0 v1\n  v3: i32 = add v2 v0\n  ret v3\n");
        assert_eq!((n, f.notes.len()), (0, 1));
        // each function can only ask for a few numbers, and the same ones only count once
        let ask = |all: std::ops::Range<u32>| {
            let mut t = String::from("  v2: i32 = con 0xf00\n  v3: i32 = and v0 v2\n");
            let mut last = 3;
            for (i, k) in all.clone().chain(all).enumerate() {
                let v = 4 + 3 * i;
                t += &format!("  v{v}: i32 = con {k:#x}\n  v{}: i32 = add v3 v{v}\n", v + 1);
                t += &format!("  v{}: i32 = xor v{} v{last}\n", v + 2, v + 1);
                last = v + 2
            }
            used(rules(), &(t + &format!("  ret v{last}\n"))).0
        };
        assert_eq!((ask(1..5), ask(1..41)), (8, 2 * MOST_ASKED))
    }
}
