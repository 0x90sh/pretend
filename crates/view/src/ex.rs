//! Expressions as a reader sees them, and how they are written.

use crate::arm::intrinsic;
use crate::kind::{promoted, Kinds, INT, T};
use std::collections::HashSet;
use std::rc::Rc;

pub type E = u32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum B {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Shl,
    Shr,
    And,
    Or,
    Xor,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Both,
    Either,
}

impl B {
    pub fn sign(self) -> &'static str {
        match self {
            B::Add => "+",
            B::Sub => "-",
            B::Mul => "*",
            B::Div => "/",
            B::Rem => "%",
            B::Shl => "<<",
            B::Shr => ">>",
            B::And => "&",
            B::Or => "|",
            B::Xor => "^",
            B::Eq => "==",
            B::Ne => "!=",
            B::Lt => "<",
            B::Le => "<=",
            B::Gt => ">",
            B::Ge => ">=",
            B::Both => "&&",
            B::Either => "||",
        }
    }

    fn rank(self) -> u8 {
        match self {
            B::Mul | B::Div | B::Rem => 12,
            B::Add | B::Sub => 11,
            B::Shl | B::Shr => 10,
            B::Lt | B::Le | B::Gt | B::Ge => 9,
            B::Eq | B::Ne => 8,
            B::And => 7,
            B::Xor => 6,
            B::Or => 5,
            B::Both => 4,
            B::Either => 3,
        }
    }

    pub fn is_compare(self) -> bool {
        matches!(self, B::Eq | B::Ne | B::Lt | B::Le | B::Gt | B::Ge)
    }

    /// The same with both sides changed.
    pub fn mirrored(self) -> B {
        match self {
            B::Lt => B::Gt,
            B::Le => B::Ge,
            B::Gt => B::Lt,
            B::Ge => B::Le,
            b => b,
        }
    }

    fn opposite(self) -> Option<B> {
        Some(match self {
            B::Eq => B::Ne,
            B::Ne => B::Eq,
            B::Lt => B::Ge,
            B::Le => B::Gt,
            B::Gt => B::Le,
            B::Ge => B::Lt,
            _ => return None,
        })
    }

    fn is_bits(self) -> bool {
        matches!(self, B::And | B::Or | B::Xor)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Show {
    /// Small numbers decimal, large ones hexadecimal.
    Auto,
    Hex,
    Char,
}

#[derive(Clone, PartialEq, Debug)]
pub enum X {
    Var(u32),
    Num(i128, Show),
    /// Anything that is written as it is.
    Word(Rc<str>),
    /// One of `- ~ ! * &`.
    Un(char, E),
    Bin(B, E, E),
    If(E, E, E),
    Cast(E),
    Index(E, E),
    Field(E, Rc<str>),
    Arrow(E, Rc<str>),
    Call(Rc<str>, Vec<E>),
    /// A call of what an expression points to.
    Through(E, Vec<E>),
    List(Vec<E>),
    /// An argument with a name in front.
    Named(Rc<str>, E),
}

#[derive(Clone, PartialEq, Debug)]
pub struct Node {
    pub x: X,
    pub t: T,
}

#[derive(Default)]
pub struct Arena {
    pub all: Vec<Node>,
    /// Calls and accesses that must not be left out, and those that never come back.
    pub acts: HashSet<E>,
    pub stops: HashSet<E>,
    /// Calls whose result depends on memory.
    pub reads: HashSet<E>,
    /// Words that give the content of memory. The name of an array is only its address.
    pub places: HashSet<Rc<str>>,
}

/// Names of what stands behind [`X::Var`].
pub type Names<'a> = &'a dyn Fn(u32) -> Rc<str>;

impl Arena {
    pub fn add(&mut self, x: X, t: T) -> E {
        self.all.push(Node { x, t });
        self.all.len() as u32 - 1
    }

    pub fn x(&self, e: E) -> &X {
        &self.all[e as usize].x
    }

    pub fn t(&self, e: E) -> T {
        self.all[e as usize].t
    }

    pub fn word(&mut self, s: &str, t: T) -> E {
        self.add(X::Word(s.into()), t)
    }

    pub fn bin(&mut self, b: B, l: E, r: E, t: T) -> E {
        self.add(X::Bin(b, l, r), t)
    }

    pub fn call(&mut self, name: &str, args: Vec<E>, t: T) -> E {
        self.add(X::Call(name.into(), args), t)
    }

    /// A literal with the type that C gives it.
    pub fn num(&mut self, n: i128, how: Show) -> E {
        let hex = is_hex(n, how);
        let t = match n {
            _ if n >= i32::MIN as i128 && n <= i32::MAX as i128 => INT,
            _ if hex && n >= 0 && n <= u32::MAX as i128 => T::Int(32, false),
            _ if n <= i64::MAX as i128 => T::Int(64, true),
            _ => T::Int(64, false),
        };
        self.add(X::Num(n, how), t)
    }

    pub fn number(&self, e: E) -> Option<i128> {
        match self.x(e) {
            X::Num(n, _) => Some(*n),
            _ => None,
        }
    }

    pub fn is_zero(&self, e: E) -> bool {
        self.number(e) == Some(0)
    }

    pub fn args(&self, e: E) -> Vec<E> {
        match self.x(e) {
            X::Var(_) | X::Num(..) | X::Word(_) => vec![],
            X::Un(_, a) | X::Cast(a) | X::Field(a, _) | X::Arrow(a, _) | X::Named(_, a) => vec![*a],
            X::Bin(_, a, b) | X::Index(a, b) => vec![*a, *b],
            X::If(a, b, c) => vec![*a, *b, *c],
            X::Call(_, l) | X::List(l) => l.clone(),
            X::Through(f, l) => std::iter::once(*f).chain(l.iter().copied()).collect(),
        }
    }

    /// The same operation with other operands, in the order of `args`.
    fn with_args(&mut self, e: E, a: &[E]) -> E {
        let x = match self.x(e).clone() {
            X::Un(c, _) => X::Un(c, a[0]),
            X::Cast(_) => X::Cast(a[0]),
            X::Field(_, n) => X::Field(a[0], n),
            X::Arrow(_, n) => X::Arrow(a[0], n),
            X::Named(n, _) => X::Named(n, a[0]),
            X::Bin(b, ..) => X::Bin(b, a[0], a[1]),
            X::Index(..) => X::Index(a[0], a[1]),
            X::If(..) => X::If(a[0], a[1], a[2]),
            X::Call(n, _) => X::Call(n, a.to_vec()),
            X::List(_) => X::List(a.to_vec()),
            X::Through(..) => X::Through(a[0], a[1..].to_vec()),
            x => x,
        };
        self.instead(e, x, self.t(e))
    }

    /// The same expression with another type.
    pub fn retyped(&mut self, e: E, t: T) -> E {
        self.instead(e, self.x(e).clone(), t)
    }

    /// Adds what takes the place of an expression, with the same effects.
    fn instead(&mut self, e: E, x: X, t: T) -> E {
        let new = self.add(x, t);
        for marked in [&mut self.acts, &mut self.stops, &mut self.reads] {
            if marked.contains(&e) {
                marked.insert(new);
            }
        }
        new
    }

    /// Puts something else in the place of parts of an expression.
    pub fn replaced(&mut self, e: E, by: &dyn Fn(&Arena, E) -> Option<E>) -> E {
        if let Some(n) = by(self, e) {
            return n;
        }
        let old = self.args(e);
        let new: Vec<E> = old.iter().map(|a| self.replaced(*a, by)).collect();
        if old == new {
            e
        } else {
            self.with_args(e, &new)
        }
    }

    /// Calls the function for every variable in an expression, in the order of the text.
    pub fn vars(&self, e: E, f: &mut dyn FnMut(u32)) {
        match self.x(e) {
            X::Var(v) => f(*v),
            _ => self.args(e).into_iter().for_each(|a| self.vars(a, f)),
        }
    }

    pub fn uses(&self, e: E, v: u32) -> bool {
        let mut found = false;
        self.vars(e, &mut |x| found |= x == v);
        found
    }

    pub fn size(&self, e: E) -> usize {
        1 + self.args(e).into_iter().map(|a| self.size(a)).sum::<usize>()
    }

    /// Something else happens when the expression is evaluated.
    pub fn does(&self, e: E) -> bool {
        self.acts.contains(&e) || self.args(e).into_iter().any(|a| self.does(a))
    }

    /// The value depends on nothing but variables.
    pub fn is_plain(&self, e: E) -> bool {
        let own = match self.x(e) {
            X::Un('&', a) if matches!(self.x(*a), X::Word(_)) => return true,
            X::Un('*', _) | X::Index(..) | X::Arrow(..) | X::Field(..) | X::Through(..) | X::Named(..) => false,
            X::Call(n, _) => {
                let marked = self.acts.contains(&e) || self.reads.contains(&e);
                !marked && !n.contains("load") && !n.starts_with("__")
            }
            X::Word(w) => !self.places.contains(w),
            _ => true,
        };
        own && self.args(e).into_iter().all(|a| self.is_plain(a))
    }

    pub fn same(&self, a: E, b: E) -> bool {
        if a == b {
            return true;
        }
        if self.t(a) != self.t(b) {
            return false;
        }
        let equal = match (self.x(a), self.x(b)) {
            (X::Un(x, _), X::Un(y, _)) => x == y,
            (X::Bin(x, ..), X::Bin(y, ..)) => x == y,
            (X::Field(_, x), X::Field(_, y)) | (X::Arrow(_, x), X::Arrow(_, y)) => x == y,
            (X::Call(x, _), X::Call(y, _)) => x == y,
            (X::If(..), X::If(..)) | (X::Cast(_), X::Cast(_)) | (X::Index(..), X::Index(..)) => true,
            (X::Through(..), X::Through(..)) | (X::List(_), X::List(_)) => true,
            (X::Var(x), X::Var(y)) => return x == y,
            (X::Num(x, _), X::Num(y, _)) => return x == y,
            (X::Word(x), X::Word(y)) => return x == y,
            _ => false,
        };
        let (p, q) = (self.args(a), self.args(b));
        equal && p.len() == q.len() && p.iter().zip(&q).all(|(a, b)| self.same(*a, *b))
    }

    /// The opposite of a condition.
    pub fn negated(&mut self, e: E) -> E {
        match self.x(e).clone() {
            X::Un('!', a) => a,
            X::Word(w) if &*w == "true" => self.word("false", T::Bool),
            X::Word(w) if &*w == "false" => self.word("true", T::Bool),
            X::Bin(b, l, r) => {
                let real = matches!(self.t(l), T::Real(_)) || matches!(self.t(r), T::Real(_));
                match b {
                    // a comparison with something that is not a number is false both ways
                    b if b.is_compare() && (!real || matches!(b, B::Eq | B::Ne)) => {
                        let t = self.t(e);
                        self.bin(b.opposite().unwrap_or(b), l, r, t)
                    }
                    B::Both | B::Either if self.turns(l) && self.turns(r) => {
                        let (l, r) = (self.negated(l), self.negated(r));
                        self.bin(if b == B::Both { B::Either } else { B::Both }, l, r, INT)
                    }
                    _ => self.add(X::Un('!', e), INT),
                }
            }
            _ => self.add(X::Un('!', e), INT),
        }
    }

    /// The opposite is as short as the condition itself.
    fn turns(&self, e: E) -> bool {
        match self.x(e) {
            X::Un('!', _) => true,
            X::Bin(b, l, r) if b.is_compare() => {
                let real = matches!(self.t(*l), T::Real(_)) || matches!(self.t(*r), T::Real(_));
                !real || matches!(b, B::Eq | B::Ne)
            }
            X::Bin(B::Both | B::Either, l, r) => self.turns(*l) && self.turns(*r),
            _ => false,
        }
    }

    pub fn show(&self, e: E, kinds: &Kinds, names: Names) -> String {
        let mut s = String::new();
        self.write(&mut s, e, kinds, names);
        s
    }

    /// How strongly the parts of an expression are bound to each other, 14 if nothing can come between them.
    pub fn rank(&self, e: E) -> u8 {
        match self.x(e) {
            X::If(..) => 2,
            X::Bin(b, ..) => b.rank(),
            X::Un(..) | X::Cast(_) => 13,
            X::Num(n, _) if *n < 0 => 13,
            // a literal with a minus sign or a cast in front
            X::Word(w) if w.starts_with(['-', '(']) => 13,
            _ => 14,
        }
    }

    fn write_in(&self, s: &mut String, e: E, wrap: bool, kinds: &Kinds, names: Names) {
        if wrap {
            s.push('(')
        }
        self.write(s, e, kinds, names);
        if wrap {
            s.push(')')
        }
    }

    fn write_list(&self, s: &mut String, l: &[E], kinds: &Kinds, names: Names) {
        for (i, a) in l.iter().enumerate() {
            if i > 0 {
                s.push_str(", ")
            }
            self.write(s, *a, kinds, names)
        }
    }

    /// Whether an operand needs parentheses. More than C asks for where most readers would have to
    /// think about the order.
    fn wraps(&self, b: B, child: E, left: Option<E>) -> bool {
        let (own, rank) = (b.rank(), self.rank(child));
        let X::Bin(c, first, _) = self.x(child) else { return rank < own };
        let right = left.is_some();
        if b.is_compare() && c.is_compare() {
            return true;
        }
        if let (true, Some(l)) = (*c == b, left) {
            if matches!(b, B::Both | B::Either) {
                return false;
            }
            // the order makes no difference as long as nothing is widened on the way
            let t = self.t(child);
            let even = matches!(t, T::Int(..)) && [l, *first].iter().all(|e| promoted(self.t(*e)) == t);
            return !(even && (b.is_bits() || matches!(b, B::Add | B::Mul)));
        }
        if rank < own || rank == own && right {
            return true;
        }
        let shift = |b: B| matches!(b, B::Shl | B::Shr);
        *c != b && (b.is_bits() || *c == B::Both || shift(*c) && b.is_compare()) || shift(b)
    }

    fn write(&self, s: &mut String, e: E, kinds: &Kinds, names: Names) {
        match self.x(e) {
            X::Var(v) => s.push_str(&names(*v)),
            X::Num(n, how) => s.push_str(&number(*n, *how)),
            X::Word(w) => s.push_str(w),
            X::Un(c, a) => {
                s.push(*c);
                // two signs next to each other would be another operator
                let twice = matches!((c, self.x(*a)), ('-' | '&', X::Un(d, _)) if c == d);
                let minus = *c == '-' && matches!(self.x(*a), X::Num(n, _) if *n < 0);
                let minus = minus || *c == '-' && matches!(self.x(*a), X::Word(w) if w.starts_with('-'));
                self.write_in(s, *a, self.rank(*a) < 13 || twice || minus, kinds, names)
            }
            X::Bin(b, l, r) => {
                self.write_in(s, *l, self.wraps(*b, *l, None), kinds, names);
                s.push(' ');
                s.push_str(b.sign());
                s.push(' ');
                self.write_in(s, *r, self.wraps(*b, *r, Some(*l)), kinds, names)
            }
            X::If(c, a, b) => {
                self.write_in(s, *c, self.rank(*c) < 5, kinds, names);
                s.push_str(" ? ");
                self.write_in(s, *a, self.rank(*a) <= 2, kinds, names);
                s.push_str(" : ");
                self.write_in(s, *b, self.rank(*b) < 2, kinds, names)
            }
            X::Cast(a) => {
                s.push('(');
                s.push_str(&kinds.name(self.t(e)));
                s.push(')');
                self.write_in(s, *a, self.rank(*a) < 13, kinds, names)
            }
            X::Index(a, i) => {
                self.write_in(s, *a, self.rank(*a) < 14, kinds, names);
                s.push('[');
                self.write(s, *i, kinds, names);
                s.push(']')
            }
            X::Field(a, f) | X::Arrow(a, f) => {
                self.write_in(s, *a, self.rank(*a) < 14, kinds, names);
                s.push_str(if matches!(self.x(e), X::Field(..)) { "." } else { "->" });
                s.push_str(f)
            }
            X::Call(f, l) => {
                let arm = if kinds.arm { intrinsic(f) } else { None };
                let (f, last) = arm.as_ref().map_or((&**f, ""), |x| (&x.0[..], x.1));
                s.push_str(f);
                s.push('(');
                self.write_list(s, l, kinds, names);
                if !last.is_empty() {
                    s.push_str(if l.is_empty() { "" } else { ", " });
                    s.push_str(last)
                }
                s.push(')')
            }
            X::Through(f, l) => {
                self.write_in(s, *f, self.rank(*f) < 14, kinds, names);
                s.push('(');
                self.write_list(s, l, kinds, names);
                s.push(')')
            }
            X::Named(n, a) => {
                s.push_str(n);
                s.push_str(" = ");
                self.write(s, *a, kinds, names)
            }
            X::List(l) => {
                s.push('{');
                self.write_list(s, l, kinds, names);
                s.push('}')
            }
        }
    }
}

fn is_hex(n: i128, how: Show) -> bool {
    let a = n.unsigned_abs();
    match how {
        Show::Char => false,
        Show::Hex => a > 9,
        Show::Auto => a >= 1024 && !(a.is_multiple_of(1000) && a <= 10_000_000),
    }
}

pub fn number(n: i128, how: Show) -> String {
    let sign = if n < 0 { "-" } else { "" };
    let a = n.unsigned_abs();
    match how {
        // as a literal without a sign these would be unsigned
        _ if n == i32::MIN as i128 => "INT32_MIN".into(),
        _ if n == i64::MIN as i128 => "INT64_MIN".into(),
        _ if n < i32::MIN as i128 && a <= u32::MAX as u128 && is_hex(n, how) => format!("-{a:#x}LL"),
        Show::Char if (0x20..0x7f).contains(&n) => match n as u8 {
            c @ (b'\'' | b'\\') => format!("'\\{}'", c as char),
            c => format!("'{}'", c as char),
        },
        Show::Char if n == 10 => "'\\n'".into(),
        Show::Char if n == 13 => "'\\r'".into(),
        Show::Char if n == 9 => "'\\t'".into(),
        _ if is_hex(n, if how == Show::Char { Show::Auto } else { how }) => format!("{sign}{a:#x}"),
        _ => format!("{sign}{a}"),
    }
}

/// Text as a literal, cut if it is long.
pub fn quoted(text: &str, wide: bool) -> String {
    const LONGEST: usize = 80;
    let mut s = String::from(if wide { "L\"" } else { "\"" });
    for (i, c) in text.chars().enumerate() {
        if i == LONGEST {
            s.push_str("\"...");
            return s;
        }
        match c {
            '"' | '\\' => {
                s.push('\\');
                s.push(c)
            }
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => s.push_str(&format!("\\x{:02x}", c as u32)),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_memory() {
        let mut x =
            Arena { places: ["count", "_state", "1.5f"].into_iter().map(Rc::from).collect(), ..Arena::default() };
        let plain =
            [("count", false), ("_state", false), ("1.5f", false), ("0.25f", true), ("as_float(0x7fc00001)", true)];
        for (name, want) in plain {
            let e = x.word(name, INT);
            assert_eq!(x.is_plain(e), want, "{name}");
            let to = x.add(X::Un('&', e), T::Ptr(0));
            assert!(x.is_plain(to), "{name}")
        }
    }

    #[test]
    fn effects_stay_with_another_type() {
        let mut x = Arena::default();
        let e = x.call("make", vec![], T::Int(64, false));
        x.acts.insert(e);
        x.stops.insert(e);
        let p = x.retyped(e, T::Ptr(0));
        assert!(x.does(p) && x.stops.contains(&p) && !x.is_plain(p));
        assert_eq!(x.t(p), T::Ptr(0))
    }
}
