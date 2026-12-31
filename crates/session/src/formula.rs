//! Formulas as text, and rows of similar formulas as loops.

use crate::dag::{ones, Dag, F, N};
use pretend_core::code::FxMap;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sign {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Not,
    Neg,
    Shl,
    Shr,
    Sar,
    Rol,
    DivU,
    DivS,
    RemU,
    RemS,
    HighU,
    HighS,
    Low,
    Swap,
    Sext,
    Pick,
    /// A lookup in the table at this address.
    Table(u64),
    // for comparisons the width is that of both sides
    Eq,
    Ne,
    Lt,
    Ge,
    Slt,
    Sge,
}

impl Sign {
    /// The number that changes nothing as the second operand.
    fn neutral(self, w: u8) -> Option<u64> {
        match self {
            Sign::Add | Sign::Sub | Sign::Xor | Sign::Or | Sign::Shl | Sign::Shr | Sign::Rol => Some(0),
            Sign::Mul => Some(1),
            Sign::And => Some(ones(w)),
            _ => None,
        }
    }

    pub fn turns(self) -> bool {
        matches!(self, Sign::Add | Sign::Mul | Sign::And | Sign::Or | Sign::Xor | Sign::Eq | Sign::Ne)
    }

    /// Whether the result can be larger than its width, so that the width has to be visible.
    fn wraps(self) -> bool {
        matches!(self, Sign::Add | Sign::Sub | Sign::Mul | Sign::Not | Sign::Neg | Sign::Shl)
    }

    /// Whether the highest bits of its operands matter.
    fn sees_all(self) -> bool {
        use Sign::*;
        self.compares() || matches!(self, Shr | Sar | DivU | DivS | RemU | RemS | HighU | HighS)
    }

    fn compares(self) -> bool {
        matches!(self, Sign::Eq | Sign::Ne | Sign::Lt | Sign::Ge | Sign::Slt | Sign::Sge)
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum Tree {
    Num(u64, u8),
    /// `n` bytes of an input, the lowest first or, if `turned`, last.
    In {
        of: u32,
        at: u64,
        n: u8,
        turned: bool,
    },
    Item(usize),
    Op(Sign, u8, Vec<Tree>),
}

pub struct Reader<'a> {
    pub d: &'a Dag,
    /// Input and position of every input byte.
    pub names: &'a [(u32, u64)],
    pub items: &'a FxMap<N, usize>,
    pub tables: &'a HashMap<u32, u64>,
}

impl Reader<'_> {
    pub fn tree(&self, n: N) -> Tree {
        match self.items.get(&n) {
            Some(i) => Tree::Item(*i),
            None => self.whole(n),
        }
    }

    pub fn whole(&self, n: N) -> Tree {
        let (d, x) = (self.d, *self.d.at(n));
        let w = x.w;
        let two = |s: Sign, w: u8| Tree::Op(s, w, vec![self.tree(x.a), self.tree(x.b)]);
        match x.f {
            F::Con => Tree::Num(d.val(n), w),
            F::In => {
                let (of, at) = self.names[x.a as usize];
                Tree::In { of, at, n: 1, turned: false }
            }
            F::Xor if d.number(x.b) == Some(ones(w)) => match self.tree(x.a) {
                Tree::Op(s, k, p) if w == 1 && s.compares() => Tree::Op(against(s), k, p),
                t => Tree::Op(Sign::Not, w, vec![t]),
            },
            F::And => two(Sign::And, w),
            F::Or => two(Sign::Or, w),
            F::Xor => two(Sign::Xor, w),
            F::Add => two(Sign::Add, w),
            F::Sub if d.number(x.a) == Some(0) => Tree::Op(Sign::Neg, w, vec![self.tree(x.b)]),
            F::Sub => two(Sign::Sub, w),
            F::Mul => two(Sign::Mul, w),
            F::HighU => two(Sign::HighU, w),
            F::HighS => two(Sign::HighS, w),
            F::DivU => two(Sign::DivU, w),
            F::DivS => two(Sign::DivS, w),
            F::RemU => two(Sign::RemU, w),
            F::RemS => two(Sign::RemS, w),
            F::Shl => two(Sign::Shl, w),
            F::Shr => two(Sign::Shr, w),
            F::Sar => two(Sign::Sar, w),
            F::Eq => two(Sign::Eq, x.c as u8),
            F::Ult => two(Sign::Lt, x.c as u8),
            F::Slt => two(Sign::Slt, x.c as u8),
            F::Sext if x.b == 1 => Tree::Op(Sign::Neg, w, vec![self.tree(x.a)]),
            F::Sext => Tree::Op(Sign::Sext, x.b as u8, vec![self.tree(x.a)]),
            F::Pick => Tree::Op(Sign::Pick, w, vec![self.tree(x.a), self.tree(x.b), self.tree(x.c)]),
            F::Table => Tree::Op(Sign::Table(self.tables.get(&x.b).copied().unwrap_or(0)), w, vec![self.tree(x.a)]),
            F::Cut => self.cut(x.a, x.b as u8, w),
            F::Cat => {
                let (mut parts, mut rest) = (vec![], n);
                while let F::Cat = d.at(rest).f {
                    parts.push(d.at(rest).a);
                    rest = d.at(rest).b
                }
                parts.push(rest);
                parts.reverse();
                self.parts(&parts)
            }
        }
    }

    /// The position of a part in a word, in bits.
    fn place_in(&self, word: N, part: N) -> Option<i32> {
        let (mut n, mut at) = (self.d.at(word).a, self.d.width(word) as i32);
        while let F::Cat = self.d.at(n).f {
            at -= self.d.width(self.d.at(n).a) as i32;
            if self.d.at(n).a == part {
                return Some(at);
            }
            n = self.d.at(n).b
        }
        (n == part).then_some(0)
    }

    fn cut(&self, of: N, lo: u8, n: u8) -> Tree {
        let (w, t) = (self.d.width(of), self.tree(of));
        if n == 1 && lo == w - 1 {
            return Tree::Op(Sign::Slt, w, vec![t, Tree::Num(0, w)]);
        }
        let t = if lo == 0 { t } else { Tree::Op(Sign::Shr, w, vec![t, Tree::Num(lo as u64, w)]) };
        match n {
            _ if lo + n == w => t,
            8 | 16 | 32 => Tree::Op(Sign::Low, n, vec![t]),
            _ => Tree::Op(Sign::And, w, vec![t, Tree::Num(ones(n), w)]),
        }
    }

    /// The parts of a formula, the lowest first.
    fn parts(&self, all: &[N]) -> Tree {
        let d = self.d;
        let mut all = all;
        while let Some((l, rest)) = all.split_last().filter(|x| !x.1.is_empty() && d.number(*x.0) == Some(0)) {
            let _ = l;
            all = rest
        }
        if let [one] = all {
            return self.tree(*one);
        }
        let w: u8 = all.iter().map(|n| d.width(*n)).sum();
        let input =
            |n: &N| (d.at(*n).f == F::In && !self.items.contains_key(n)).then(|| self.names[d.at(*n).a as usize]);
        if let Some(b) = all.iter().map(input).collect::<Option<Vec<_>>>() {
            let (of, at, n) = (b[0].0, b[0].1, b.len() as u64);
            let up = b.iter().zip(0..).all(|(b, i)| *b == (of, at.wrapping_add(i)));
            let down = b.iter().zip(0..).all(|(b, i)| *b == (of, at.wrapping_sub(i)));
            if up || down {
                return Tree::In { of, at: if up { at } else { at + 1 - n }, n: n as u8, turned: down };
            }
        }
        let cut_of = |n: N| {
            let x = d.at(n);
            (x.f == F::Cut && !d.is_word(n) && !self.items.contains_key(&n)).then_some((x.a, x.b as i32))
        };
        let words: Vec<N> = all.iter().filter_map(|n| cut_of(*n)).map(|x| x.0).filter(|n| d.is_word(*n)).collect();
        let from = |n: N| {
            let byte = || words.iter().find_map(|w| self.place_in(*w, n).map(|at| (*w, at)));
            cut_of(n).or_else(byte).unwrap_or((n, 0))
        };
        if let Some(0) = d.number(all[0]) {
            let t = self.parts(&all[1..]);
            return Tree::Op(Sign::Shl, w, vec![t, Tree::Num(d.width(all[0]) as u64, w)]);
        }
        let (x, lo) = from(all[0]);
        if let [_, high] = all {
            let n = d.width(*high);
            if from(*high) == (x, 0) && lo == n as i32 && d.width(x) == w {
                return Tree::Op(Sign::Rol, w, vec![self.tree(x), Tree::Num((w - n) as u64, w)]);
            }
        }
        if d.width(x) == w && w % 8 == 0 && all.len() == w as usize / 8 {
            let turned = |(i, n): (usize, &N)| d.width(*n) == 8 && from(*n) == (x, w as i32 - 8 * (i as i32 + 1));
            if all.iter().enumerate().all(turned) {
                return Tree::Op(Sign::Swap, w, vec![self.tree(x)]);
            }
        }
        let (mut at, mut mask, mut set, mut same) = (0, 0u64, 0u64, None);
        let mut list = vec![];
        for n in all {
            let k = d.width(*n);
            match d.number(*n) {
                Some(v) => set |= v << at,
                None => {
                    let (x, lo) = from(*n);
                    list.push((*n, at));
                    mask |= ones(k) << at;
                    let own = Some((x, lo - at as i32));
                    same = if list.len() == 1 || same == own { own } else { None }
                }
            }
            at += k
        }
        let num = |v: u64| Tree::Num(v, w);
        let mut t = match same {
            Some((x, by)) => {
                let (own, t) = (d.width(x), self.tree(x));
                let (t, there) = match by {
                    0 => (t, ones(own)),
                    1.. => (Tree::Op(Sign::Shr, own, vec![t, Tree::Num(by as u64, own)]), ones(own) >> by),
                    _ => (Tree::Op(Sign::Shl, w, vec![t, num(-by as u64)]), ones(own) << -by),
                };
                let there = there & ones(w);
                if there & !(mask | set) == 0 {
                    t
                } else {
                    Tree::Op(Sign::And, w, vec![t, num(mask)])
                }
            }
            None => {
                let one = |(n, at): &(N, u8)| match at {
                    0 => self.tree(*n),
                    _ => Tree::Op(Sign::Shl, w, vec![self.tree(*n), num(*at as u64)]),
                };
                let first = one(&list[0]);
                list[1..].iter().fold(first, |t, x| Tree::Op(Sign::Or, w, vec![t, one(x)]))
            }
        };
        if set != 0 {
            t = Tree::Op(Sign::Or, w, vec![t, num(set)])
        }
        t
    }
}

fn against(s: Sign) -> Sign {
    match s {
        Sign::Eq => Sign::Ne,
        Sign::Ne => Sign::Eq,
        Sign::Lt => Sign::Ge,
        Sign::Ge => Sign::Lt,
        Sign::Slt => Sign::Sge,
        _ => Sign::Slt,
    }
}

impl Tree {
    pub fn leaves<'a>(&'a self, v: &mut Vec<&'a Tree>) {
        match self {
            Tree::Op(_, _, p) => p.iter().for_each(|t| t.leaves(v)),
            t => v.push(t),
        }
    }
}

/// A formula with holes, and for each hole what filled it in every round.
#[derive(Clone, PartialEq, Debug)]
pub enum Shape {
    Hole(Vec<Tree>),
    Op(Sign, u8, Vec<Shape>),
}

impl Shape {
    pub fn of(t: &Tree) -> Shape {
        match t {
            Tree::Op(s, w, p) => Shape::Op(*s, *w, p.iter().map(Shape::of).collect()),
            t => Shape::Hole(vec![t.clone()]),
        }
    }

    /// Adds round `k`, or leaves the shape in an undefined state if the formula does not fit.
    fn grow(&mut self, t: &Tree, k: usize, fuel: &mut u32) -> bool {
        *fuel = fuel.saturating_sub(1);
        if *fuel == 0 {
            return false;
        }
        if let (Shape::Op(s, w, p), Tree::Op(q, v, o)) = (&mut *self, t) {
            if (*s, *w, p.len()) == (*q, *v, o.len()) {
                let old = p.clone();
                let mixed = |p: &[Shape]| p.iter().map(Shape::mixed).sum::<usize>();
                let fits = p.iter_mut().zip(o).all(|(p, o)| p.grow(o, k, fuel));
                if fits && (!s.turns() || mixed(p) <= mixed(&old)) {
                    return true;
                }
                if s.turns() {
                    let mut turned = old.clone();
                    let also = turned[0].grow(&o[1], k, fuel) && turned[1].grow(&o[0], k, fuel);
                    if also && (!fits || mixed(&turned) < mixed(p)) {
                        *p = turned;
                        return true;
                    }
                }
                if fits {
                    return true;
                }
                *p = old
            }
        }
        // a step that changes nothing is missing, either in this round or in all before it
        let mut ways: Vec<Shape> = vec![];
        if let Shape::Op(s, w, p) = &*self {
            if let ([x, Shape::Hole(c)], Some(v)) = (&p[..], s.neutral(*w)) {
                if c.iter().all(|c| matches!(c, Tree::Num(..))) {
                    let (mut x, mut c) = (x.clone(), c.clone());
                    if x.grow(t, k, fuel) {
                        c.push(Tree::Num(v, *w));
                        ways.push(Shape::Op(*s, *w, vec![x, Shape::Hole(c)]))
                    }
                }
            }
        }
        if let Tree::Op(s, w, o) = t {
            if let ([y, Tree::Num(c, cw)], Some(v)) = (&o[..], s.neutral(*w)) {
                let mut own = self.clone();
                if own.grow(y, k, fuel) {
                    let mut all = vec![Tree::Num(v, *cw); k];
                    all.push(Tree::Num(*c, *cw));
                    ways.push(Shape::Op(*s, *w, vec![own, Shape::Hole(all)]))
                }
            }
        }
        if let Some(s) = ways.into_iter().min_by_key(|s| s.size()) {
            *self = s;
            return true;
        }
        if matches!(t, Tree::Op(..)) {
            return false;
        }
        if let Shape::Hole(v) = self {
            v.push(t.clone());
            return true;
        }
        false
    }

    pub fn with(&self, t: &Tree, k: usize) -> Option<Shape> {
        let mut s = self.clone();
        s.grow(t, k, &mut 4000).then_some(s)
    }

    /// Holes that are filled with different things, such as a table in one round and an input in another.
    fn mixed(&self) -> usize {
        let kind = |t: &Tree| match t {
            Tree::In { of, .. } => (1, *of),
            t => (matches!(t, Tree::Num(..)) as u32 + 2, 0),
        };
        match self {
            Shape::Hole(c) => c.iter().any(|t| kind(t) != kind(&c[0])) as usize,
            Shape::Op(_, _, p) => p.iter().map(|p| p.mixed()).sum(),
        }
    }

    fn size(&self) -> usize {
        match self {
            Shape::Hole(_) => 0,
            Shape::Op(_, _, p) => 1 + p.iter().map(|p| p.size()).sum::<usize>(),
        }
    }

    /// Whether it has a sum or another operation whose result depends on the width.
    pub fn wraps(&self) -> bool {
        match self {
            Shape::Hole(_) => false,
            Shape::Op(s, _, p) => s.wraps() || p.iter().any(|p| p.wraps()),
        }
    }
}

/// Text and how tightly it binds: 10 for a single word, less for operators.
pub struct Said(pub String, pub u8);

impl Said {
    pub fn word(s: impl Into<String>) -> Said {
        Said(s.into(), 10)
    }

    fn within(self, level: u8) -> String {
        if self.1 >= level {
            self.0
        } else {
            format!("({})", self.0)
        }
    }
}

pub fn number(v: u64, w: u8) -> String {
    let minus = v.wrapping_neg() & ones(w);
    match v {
        0..=9 => v.to_string(),
        _ if w > 8 && minus < 1 << (w / 2) && minus < 0x1_0000 => format!("-{}", number(minus, 64)),
        _ => format!("{v:#x}"),
    }
}

/// A place where the width of an operand always has to be visible.
const MARKED: u8 = u8::MAX;

/// Writes a formula, `within` bits wide or 0 if that does not matter. `leaf` writes what is in a hole.
pub fn text(s: &Shape, within: u8, leaf: &mut dyn FnMut(&[Tree]) -> Said) -> Said {
    let (sign, w, p) = match s {
        Shape::Hole(c) => return leaf(c),
        Shape::Op(s, w, p) => (*s, *w, p),
    };
    let inside = match sign {
        Sign::Low => 0,
        s if w < 32 && s.sees_all() => MARKED,
        _ => w,
    };
    let mut part = |i: usize| text(&p[i], if sign == Sign::Pick && i == 0 { 1 } else { inside }, leaf);
    let r = match sign {
        Sign::Add => {
            let (a, b) = (part(0).within(7), part(1).within(8));
            match b.strip_prefix('-') {
                Some(b) => Said(format!("{a} - {b}"), 7),
                None => Said(format!("{a} + {b}"), 7),
            }
        }
        Sign::Sub => Said(format!("{} - {}", part(0).within(7), part(1).within(8)), 7),
        Sign::Mul => Said(format!("{} * {}", part(0).within(8), part(1).within(9)), 8),
        Sign::DivU => Said(format!("{} / {}", part(0).within(8), part(1).within(9)), 8),
        Sign::DivS => Said(format!("{} /s {}", part(0).within(8), part(1).within(9)), 8),
        Sign::RemU => Said(format!("{} % {}", part(0).within(8), part(1).within(9)), 8),
        Sign::RemS => Said(format!("{} %s {}", part(0).within(8), part(1).within(9)), 8),
        Sign::Shl => Said(format!("{} << {}", part(0).within(9), part(1).within(9)), 6),
        Sign::Shr => Said(format!("{} >> {}", part(0).within(9), part(1).within(9)), 6),
        Sign::Sar => Said(format!("{} >>s {}", part(0).within(9), part(1).within(9)), 6),
        Sign::And if w == 1 => Said(format!("{} and {}", part(0).within(2), part(1).within(2)), 1),
        Sign::Or if w == 1 => Said(format!("{} or {}", part(0).within(2), part(1).within(2)), 1),
        Sign::Not if w == 1 => Said(format!("not {}", part(0).within(9)), 2),
        Sign::And => Said(format!("{} & {}", part(0).within(9), part(1).within(9)), 5),
        Sign::Or => Said(format!("{} | {}", part(0).within(9), part(1).within(9)), 3),
        Sign::Xor if w == 1 => Said(format!("{} != {}", part(0).within(9), part(1).within(9)), 2),
        Sign::Xor => {
            // a row of the same operation needs no parentheses
            let a = match &p[0] {
                Shape::Op(Sign::Xor, ..) => part(0).0,
                _ => part(0).within(9),
            };
            Said(format!("{a} ^ {}", part(1).within(9)), 4)
        }
        Sign::Not => Said(format!("~{}", part(0).within(9)), 9),
        Sign::Neg => Said(format!("-{}", part(0).within(9)), 9),
        Sign::Rol => Said::word(format!("rol{w}({}, {})", part(0).0, part(1).0)),
        Sign::HighU => Said::word(format!("high{w}({} * {})", part(0).within(8), part(1).within(9))),
        Sign::HighS => Said::word(format!("high{w}s({} * {})", part(0).within(8), part(1).within(9))),
        Sign::Low => Said::word(format!("u{w}({})", part(0).0)),
        Sign::Swap => Said::word(format!("swap{w}({})", part(0).0)),
        Sign::Sext => Said::word(format!("i{w}({})", part(0).0)),
        Sign::Pick => Said::word(format!("if({}, {}, {})", part(0).0, part(1).0, part(2).0)),
        Sign::Table(at) => Said::word(format!("{at:#x}[{}]", part(0).0)),
        Sign::Eq => Said(format!("{} == {}", part(0).within(3), part(1).within(3)), 2),
        Sign::Ne => Said(format!("{} != {}", part(0).within(3), part(1).within(3)), 2),
        Sign::Lt => Said(format!("{} < {}", part(0).within(3), part(1).within(3)), 2),
        Sign::Ge => Said(format!("{} >= {}", part(0).within(3), part(1).within(3)), 2),
        Sign::Slt => Said(format!("{} <s {}", part(0).within(3), part(1).within(3)), 2),
        Sign::Sge => Said(format!("{} >=s {}", part(0).within(3), part(1).within(3)), 2),
    };
    if !sign.wraps() || within == 0 || within == w {
        return r;
    }
    match w {
        8 | 16 | 32 | 64 => Said::word(format!("u{w}({})", r.0)),
        _ => Said(format!("{} & {:#x}", r.within(9), ones(w)), 5),
    }
}

/// `rounds` repetitions of `shapes`, with the numbers of all rows, one round after another.
pub struct Loop {
    pub rows: Vec<usize>,
    pub rounds: usize,
    pub shapes: Vec<Shape>,
}

pub struct Line {
    /// Lines with different tags never match.
    pub tag: u64,
    pub pc: u64,
    /// A result that others refer to, as opposed to a question.
    pub value: bool,
    pub tree: Tree,
}

const MOST_ROWS: usize = 64;

/// Finds rows that repeat, one after another or in groups.
fn fold(rows: &[Line], own: &[usize]) -> Vec<Loop> {
    let mut out = vec![];
    let mut at = 0;
    let row = |i: usize| &rows[own[i]];
    while at < own.len() {
        let mut best: Option<Loop> = None;
        for p in 1..=MOST_ROWS.min((own.len() - at) / 3) {
            if (0..p).any(|j| row(at + j).tag != row(at + j + p).tag || row(at + j).tag != row(at + j + 2 * p).tag) {
                continue;
            }
            let mut shapes: Vec<Shape> = (at..at + p).map(|i| Shape::of(&row(i).tree)).collect();
            let mut k = 1;
            while at + (k + 1) * p <= own.len() {
                let next = |j: usize| row(at + k * p + j);
                let one = |(j, s): (usize, &Shape)| {
                    if next(j).tag == row(at + j).tag {
                        s.with(&next(j).tree, k)
                    } else {
                        None
                    }
                };
                let Some(more) = shapes.iter().enumerate().map(one).collect() else { break };
                shapes = more;
                k += 1
            }
            if k >= 3 && best.as_ref().is_none_or(|b| k * p > b.rows.len()) {
                best = Some(Loop { rows: own[at..at + k * p].to_vec(), rounds: k, shapes })
            }
        }
        let alone = || Loop { rows: vec![own[at]], rounds: 1, shapes: vec![Shape::of(&row(at).tree)] };
        let l = best.unwrap_or_else(alone);
        at += l.rows.len();
        out.push(l)
    }
    out
}

/// Questions that are asked again and again at the same place, whatever happens in between.
fn gather(rows: &[Line], own: &[usize]) -> Vec<Loop> {
    let mut out: Vec<Loop> = vec![];
    let mut last: HashMap<(u64, u64), usize> = HashMap::new();
    for i in own {
        let key = (rows[*i].tag, rows[*i].pc);
        if let Some(l) = last.get(&key).map(|k| &mut out[*k]) {
            if let Some(s) = l.shapes[0].with(&rows[*i].tree, l.rounds) {
                l.shapes = vec![s];
                l.rows.push(*i);
                l.rounds += 1;
                continue;
            }
        }
        last.insert(key, out.len());
        out.push(Loop { rows: vec![*i], rounds: 1, shapes: vec![Shape::of(&rows[*i].tree)] })
    }
    out
}

/// Folds rows into loops. If rounds differ in the questions they ask, results and questions are
/// folded on their own.
pub fn loops(rows: &[Line]) -> Vec<Loop> {
    let all: Vec<usize> = (0..rows.len()).collect();
    let length = |l: &[Loop]| l.iter().map(|l| l.shapes.len() + (l.rounds > 1) as usize).sum::<usize>();
    let whole = fold(rows, &all);
    let (values, questions): (Vec<usize>, Vec<usize>) = all.into_iter().partition(|i| rows[*i].value);
    let mut apart = fold(rows, &values);
    apart.extend(gather(rows, &questions));
    if length(&whole) <= FEW_LINES || length(&apart) * 3 >= length(&whole) * 2 {
        return whole;
    }
    apart.sort_by_key(|l| l.rows[0]);
    apart
}

const FEW_LINES: usize = 12;

/// Start and step, if the numbers grow evenly.
pub fn even(v: &[u64], w: u8) -> Option<(u64, u64)> {
    let step = v.get(1)?.wrapping_sub(v[0]) & ones(w);
    v.windows(2).all(|p| p[1].wrapping_sub(p[0]) & ones(w) == step).then_some((v[0], step))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(s: &Shape, k: usize) -> String {
        let mut leaf = |c: &[Tree]| {
            assert_eq!(c.len(), k);
            Said::word(match (&c[0], c.last().unwrap()) {
                (Tree::Num(a, w), Tree::Num(b, _)) if a == b => number(*a, *w),
                (Tree::Num(..), _) => "K".into(),
                (Tree::In { .. }, _) => "in".into(),
                (Tree::Item(..), _) => "item".into(),
                _ => unreachable!(),
            })
        };
        text(s, 0, &mut leaf).0
    }

    fn read(d: &Dag, n: N) -> Tree {
        let names: Vec<(u32, u64)> = (0..16).map(|i| (0, i)).collect();
        Reader { d, names: &names, items: &FxMap::default(), tables: &HashMap::new() }.tree(n)
    }

    fn line(tag: u64, tree: Tree) -> Line {
        Line { tag, pc: tag, value: tag == 1, tree }
    }

    #[test]
    fn rounds_with_steps_that_do_nothing() {
        let mut d = Dag::to_read();
        let rows: Vec<Line> = (0..8u32)
            .map(|i| {
                let x = d.input(i, 0x41);
                // round 0 has neither a rotation nor a sum
                let k = d.con(if i == 3 { 0 } else { 0x90 + 3 * i as u64 }, 8);
                let x = d.xor(x, k);
                let x = d.rol_by(x, i as u8);
                let k = d.con(7 * i as u64, 8);
                let x = d.add(x, k);
                line(1, read(&d, x))
            })
            .collect();
        let l = loops(&rows);
        assert_eq!((l.len(), l[0].rounds), (1, 8));
        assert_eq!(said(&l[0].shapes[0], 8), "rol8(in ^ K, K) + K");
    }

    #[test]
    fn rounds_keep_tables_and_inputs_apart() {
        let input = |of: u32, at: u64| Tree::In { of, at, n: 1, turned: false };
        let two = |s: Sign, a: Tree, b: Tree| Tree::Op(s, 8, vec![a, b]);
        let round = |i: u64| {
            let x = two(Sign::Xor, input(1, i), Tree::Num(0x90 + 3 * i, 8));
            let x = if i == 0 { x } else { two(Sign::Add, x, Tree::Num(7 * i, 8)) };
            // the first round has its sides the other way round
            if i == 0 {
                two(Sign::Eq, x, input(0, i))
            } else {
                two(Sign::Eq, input(0, i), x)
            }
        };
        let l = loops(&(0..5).map(|i| line(1, round(i))).collect::<Vec<_>>());
        assert_eq!((l.len(), l[0].rounds, l[0].shapes[0].mixed()), (1, 5, 0));
    }

    #[test]
    fn groups_of_rows() {
        let row = |i: u64| [line(1, Tree::Num(i, 8)), line(2, Tree::Item(i as usize))];
        let rows: Vec<Line> = [line(3, Tree::Num(0, 8))].into_iter().chain((0..5).flat_map(row)).collect();
        let l: Vec<_> = loops(&rows).iter().map(|l| (l.rows[0], l.rounds, l.shapes.len())).collect();
        assert_eq!(l, [(0, 1, 1), (1, 5, 2)]);
    }

    #[test]
    fn rounds_with_different_questions() {
        let mut rows = vec![];
        for i in 0..30u64 {
            rows.push(line(1, Tree::Num(i, 8)));
            rows.extend((0..i * i % 5).map(|k| line(2 + k, Tree::Num(i, 8))))
        }
        let l: Vec<_> = loops(&rows).iter().map(|l| (l.rows[0], l.rounds, l.shapes.len())).collect();
        assert_eq!(l, [(0, 30, 1), (2, 24, 1), (5, 12, 1), (6, 12, 1), (7, 12, 1)]);
    }

    #[test]
    fn words_and_their_parts() {
        let mut d = Dag::to_read();
        let b: Vec<N> = (0..4).map(|i| d.input(i, 0x41 + i as u8)).collect();
        let x = b[1..].iter().fold(b[0], |l, h| d.cat(*h, l));
        let x = d.word(x);
        let k = d.con(0x5bd1_e995, 32);
        let y = d.xor(x, k);
        let r = d.rol_by(y, 7);
        let parts: Vec<N> = (0..4).map(|i| d.byte(r, i)).collect();
        let again = parts[1..].iter().fold(parts[0], |l, h| d.cat(*h, l));
        assert_eq!(again, r);
        assert_eq!(said(&Shape::of(&read(&d, r)), 1), "rol32(in ^ 0x5bd1e995, 7)");
        let turned = b[..3].iter().rev().fold(b[3], |l, h| d.cat(*h, l));
        assert_eq!(read(&d, turned), Tree::In { of: 0, at: 0, n: 4, turned: true });
        let (h, m) = (d.shr_by(x, 9), d.con(0x3f, 32));
        let n = d.and(h, m);
        assert_eq!(said(&Shape::of(&read(&d, n)), 1), "(in >> 9) & 0x3f");
    }
}
