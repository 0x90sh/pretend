//! Statements as lines of text.

use crate::ex::{Show, B, E, X};
use crate::gen::Gen;
use crate::graph::NONE;
use crate::kind::{promoted, T};
use crate::place::Area;
use crate::plan::entry;
use crate::tree::{lists_of, parts_of, Case, Item, List, Loop, Tree, What};
use crate::vars::Header;
use crate::{Listing, Options, Variable};
use pretend_image::types::Type;
use pretend_ssa::{Op, Val};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

/// Deeper statements are not moved further to the right.
const DEEPEST: usize = 24;
/// Longest line for a branch without braces.
const ONE_LINE: usize = 100;

/// Characters that end a line or change the direction of the text.
fn breaks(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}')
}

pub struct Line {
    text: String,
    from: u64,
}

enum Step {
    /// The rest of a list from this statement on.
    Items(List, usize, usize),
    /// What comes after the first branch.
    Else(List, usize),
    Close(usize, String),
}

struct Printer<'a, 'b> {
    g: &'a Gen<'b>,
    t: &'a Tree,
    /// Variables that are declared where they are set first: list and place in it.
    here: HashSet<(List, usize)>,
    in_loop: HashSet<(List, usize)>,
    names: Vec<Rc<str>>,
    out: Vec<Line>,
    /// Lines that are kept. The others are only counted.
    most: usize,
    count: usize,
}

pub fn print(g: &Gen, t: &Tree, h: &Header, o: &Options) -> Listing {
    let names = g.vars.iter().map(|v| v.name.clone()).collect();
    let (here, in_loop) = (HashSet::new(), HashSet::new());
    let mut p = Printer { g, t, here, in_loop, names, out: vec![], most: o.most_lines, count: 0 };
    p.notes();
    p.globals();
    p.line(0, format!("{} {{", p.headline(h)), g.f.at);
    let top = p.declared();
    p.locals(&top);
    p.statements();
    p.line(0, "}".into(), 0);
    let mut out = String::new();
    for l in &p.out {
        if o.addresses {
            match l.from {
                0 => out += &format!("{:12}", ""),
                at => out += &format!("{at:<10x}  "),
            }
        }
        out += &l.text;
        out.push('\n')
    }
    if p.count > p.out.len() {
        let more = p.count - p.out.len();
        out += &format!("// cut here: {more} more lines, the function has {} in total\n", p.count)
    }
    let ty = |i: usize| g.k.of_kind(g.vars[i].t);
    let known = p.names.iter().zip(&g.p.webs).enumerate().filter(|x| !x.1 .0.is_empty());
    let mut names: Vec<Variable> =
        known.map(|(i, (n, w))| Variable { name: n.to_string(), values: w.clone(), ty: ty(i) }).collect();
    let mut places: BTreeMap<i64, Vec<Val>> = BTreeMap::new();
    for v in g.f.blocks.iter().flat_map(|b| &b.insts) {
        if let Op::Stack(n) = g.f.op(*v) {
            places.entry(n).or_default().push(*v)
        }
    }
    for a in g.stack.iter().filter(|a| g.shown.contains(&a.name)) {
        let Some(values) = places.remove(&a.start) else { continue };
        names.push(Variable { name: a.name.to_string(), values, ty: a.ty.clone() })
    }
    let globals = p.outside().map(|a| (a.start as u64, a.name.to_string(), a.ty.clone())).collect();
    let ret = h.rets.first().map_or(Type::Void, |r| g.k.of_kind(r.1));
    Listing { text: out, names, ret, globals }
}

impl Printer<'_, '_> {
    fn line(&mut self, indent: usize, text: String, from: u64) {
        self.count += 1;
        if self.out.len() < self.most {
            let mut t = " ".repeat(4 * indent.min(DEEPEST));
            // names and notes come from the program and must not look like lines of their own
            if text.chars().any(breaks) {
                t.extend(text.chars().map(|c| if breaks(c) { '?' } else { c }))
            } else {
                t += &text
            }
            self.out.push(Line { text: t, from })
        }
    }

    fn name(&self, v: u32) -> Rc<str> {
        self.names.get(v as usize).map_or("undefined".into(), |n| n.clone())
    }

    fn show(&self, e: E) -> String {
        self.g.x.show(e, &self.g.k, &|v| self.name(v))
    }

    fn notes(&mut self) {
        let f = self.g.f;
        let own = self.g.names.functions.get(&f.at).map(|f| f.note.clone()).filter(|n| !n.is_empty());
        let mut all: Vec<String> = own.into_iter().chain(f.notes.iter().cloned()).collect();
        if self.g.guessed {
            all.push("the arguments of calls with \"...\" are guesses".into())
        }
        for l in all.iter().flat_map(|n| n.lines()) {
            self.line(0, format!("// {l}"), 0)
        }
    }

    /// The variables outside of the function, each once.
    fn outside(&self) -> impl Iterator<Item = &Area> {
        let mut seen = HashSet::new();
        let shown = self.g.globals.values().filter(|a| self.g.shown.contains(&a.name));
        shown.filter(move |a| !self.g.names.functions.contains_key(&(a.start as u64)) && seen.insert(a.name.clone()))
    }

    fn globals(&mut self) {
        let mut by_type: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut order = vec![];
        for a in self.outside() {
            let (word, rest) = split(&self.g.k.declare(&a.name, &a.ty));
            let l = by_type.entry(word.clone()).or_default();
            if l.is_empty() {
                order.push(word)
            }
            l.push(rest)
        }
        for word in order {
            let all = by_type[&word].join(", ");
            self.line(0, format!("extern {word} {all};"), 0)
        }
    }

    fn headline(&self, h: &Header) -> String {
        let f = self.g.f;
        let ret = match &h.rets[..] {
            [] => "void ".to_string(),
            [(0, t, _)] => self.g.k.variable("", *t),
            all => {
                let all: Vec<String> =
                    all.iter().map(|(_, t, s)| format!("{}; ", self.g.k.variable(&self.g.register(*s), *t))).collect();
                format!("struct {{ {}}} ", all.concat())
            }
        };
        let usual = self.usual_places();
        let mut params = vec![];
        for (i, v) in entry(f).iter().enumerate() {
            let w = self.g.p.web[v.0 as usize];
            let given = h.proto.as_ref().and_then(|p| p.params.get(i));
            let text = match (self.g.vars.get(w as usize).filter(|_| w != NONE), given) {
                (Some(v), _) => self.g.k.variable(&v.name, v.t),
                (None, Some((n, t))) => {
                    let n = if n.is_empty() { format!("a{}", i + 1) } else { n.clone() };
                    self.g.k.declare(&n, t)
                }
                _ => self.g.k.variable(&format!("a{}", i + 1), crate::kind::plain(f.ty(*v), false)),
            };
            match f.abi.params.get(i) {
                Some(p) if !usual => params.push(format!("{text} /*{}*/", self.g.register(p.at))),
                _ => params.push(text),
            }
        }
        if h.proto.as_ref().is_some_and(|p| p.more) || f.abi.more {
            params.push("...".into())
        }
        let known = self.g.names.functions.get(&f.at).map(|f| f.name.clone()).filter(|n| !n.is_empty());
        let name = known
            .or(Some(f.name.clone()).filter(|n| !n.is_empty()))
            .unwrap_or(format!("sub_{:x}", self.g.in_file(f.at)));
        let params = if params.is_empty() { "void".into() } else { params.join(", ") };
        format!("{ret}{name}({params})")
    }

    /// The parameters are where a compiler puts them.
    fn usual_places(&self) -> bool {
        use pretend_ssa::abi::Conv;
        let f = self.g.f;
        if self.g.arm.is_some() {
            return crate::arm::is_usual(&f.abi);
        }
        let types: Vec<_> = f.abi.params.iter().map(|p| p.ty).collect();
        let all = if f.bits == 64 { &[Conv::Win64, Conv::SysV64][..] } else { &[Conv::Cdecl, Conv::Fastcall][..] };
        all.iter().any(|c| {
            let same = |p: &pretend_ssa::Part, q: &pretend_ssa::Part| p.at == q.at;
            c.abi(&types, None).params.iter().zip(&f.abi.params).all(|(p, q)| same(p, q))
        })
    }

    /// Decides where variables are declared. Returns those that have to be at the start.
    fn declared(&mut self) -> Vec<u32> {
        struct Seen {
            last: usize,
            at: Option<(List, usize, bool)>,
        }
        let mut seen: BTreeMap<u32, Seen> = BTreeMap::new();
        let mut order = vec![];
        let mut end = vec![0usize; self.t.lists.len()];
        let mut loops: HashMap<(List, usize), usize> = HashMap::new();
        let mut n = 0;
        let mut work = vec![(0, 0, None)];
        while let Some((l, i, from)) = work.pop() {
            if let Some(at) = from {
                loops.insert(at, n);
            }
            let Some(item) = self.t.lists[l as usize].get(i) else {
                end[l as usize] = n;
                continue;
            };
            n += 1;
            let mut note = |v: u32, at: Option<(List, usize, bool)>| {
                let new = || {
                    order.push(v);
                    Seen { last: n, at }
                };
                seen.entry(v).or_insert_with(new).last = n;
            };
            if let What::Loop(Loop { init: Some((v, e)), .. }) = &item.what {
                self.g.x.vars(*e, &mut |v| note(v, None));
                note(*v, Some((l, i, true)))
            }
            for e in parts_of(&item.what) {
                self.g.x.vars(e, &mut |v| note(v, None))
            }
            match &item.what {
                What::Set(v, _) => note(*v, Some((l, i, false))),
                What::Many(all, _) => all.iter().flatten().for_each(|v| note(*v, Some((l, i, false)))),
                _ => {}
            }
            let is_loop = matches!(item.what, What::Loop(_));
            work.push((l, i + 1, is_loop.then_some((l, i))));
            work.extend(lists_of(&item.what).into_iter().rev().map(|l| (l, 0, None)))
        }
        let mut top = vec![];
        for (v, s) in &seen {
            if self.g.vars.get(*v as usize).is_none_or(|v| v.param.is_some()) {
                continue;
            }
            let good = match s.at {
                Some((l, _, false)) => s.last <= end[l as usize],
                Some((l, i, true)) => s.last <= loops.get(&(l, i)).copied().unwrap_or(0),
                None => false,
            };
            match s.at.filter(|_| good) {
                Some((l, i, inner)) => {
                    let set = if inner { &mut self.in_loop } else { &mut self.here };
                    set.insert((l, i));
                }
                None => top.push(*v),
            }
        }
        // several results are declared together or not at all
        let all: Vec<(List, usize)> = self.here.iter().copied().collect();
        for at in all {
            if let What::Many(l, _) = &self.t.lists[at.0 as usize][at.1].what {
                let own = |v: &u32| seen[v].at == Some((at.0, at.1, false)) && !top.contains(v);
                if !l.iter().flatten().all(own) {
                    self.here.remove(&at);
                    top.extend(l.iter().flatten().filter(|v| own(v)).copied().collect::<Vec<_>>())
                }
            }
        }
        let first: HashSet<u32> = top.into_iter().collect();
        let (top, rest): (Vec<u32>, Vec<u32>) = order.into_iter().partition(|v| first.contains(v));
        self.number(top.iter().chain(&rest));
        top
    }

    /// Variables without a name are numbered in the order of the text.
    fn number<'v>(&mut self, all: impl Iterator<Item = &'v u32>) {
        let mut n = 0;
        for v in all {
            while self.names.get(*v as usize).is_some_and(|n| n.is_empty()) {
                n += 1;
                let name: Rc<str> = format!("v{n}").into();
                if !self.g.used.contains(&name) {
                    self.names[*v as usize] = name
                }
            }
        }
    }

    fn locals(&mut self, top: &[u32]) {
        let mut lines: Vec<(String, Vec<String>)> = vec![];
        let mut add = |text: String| {
            let (word, rest) = split(&text);
            match lines.iter_mut().find(|l| l.0 == word) {
                Some(l) => l.1.push(rest),
                None => lines.push((word, vec![rest])),
            }
        };
        for a in self.g.stack.iter().filter(|a| self.g.shown.contains(&a.name)) {
            add(self.g.k.declare(&a.name, &a.ty))
        }
        for v in top {
            add(self.g.k.variable(&self.name(*v), self.g.vars[*v as usize].t))
        }
        for (word, all) in lines {
            self.line(1, format!("{word} {};", all.join(", ")), 0)
        }
    }

    fn statements(&mut self) {
        let mut work = vec![Step::Items(0, 0, 1)];
        while let Some(s) = work.pop() {
            match s {
                Step::Close(indent, text) => self.line(indent, text, 0),
                Step::Items(l, i, indent) => {
                    if i < self.t.lists[l as usize].len() {
                        work.push(Step::Items(l, i + 1, indent));
                        self.item(l, i, indent, &mut work)
                    }
                }
                Step::Else(l, indent) => {
                    if let [Item { what: What::If(c, yes, no), from }] = &self.t.lists[l as usize][..] {
                        self.line(indent, format!("}} else if ({}) {{", self.show(*c)), *from);
                        self.branches(*yes, *no, indent, &mut work)
                    } else {
                        self.line(indent, "} else {".into(), 0);
                        work.push(Step::Close(indent, "}".into()));
                        work.push(Step::Items(l, 0, indent + 1))
                    }
                }
            }
        }
    }

    fn branches(&self, yes: List, no: List, indent: usize, work: &mut Vec<Step>) {
        if self.t.lists[no as usize].is_empty() {
            work.push(Step::Close(indent, "}".into()))
        } else {
            work.push(Step::Else(no, indent))
        }
        work.push(Step::Items(yes, 0, indent + 1))
    }

    fn item(&mut self, l: List, i: usize, indent: usize, work: &mut Vec<Step>) {
        let t = self.t;
        let Item { what, from } = &t.lists[l as usize][i];
        match what {
            What::If(c, yes, no) => {
                let c = self.show(*c);
                if let ([one], true) = (&t.lists[*yes as usize][..], t.lists[*no as usize].is_empty()) {
                    let declared = self.here.contains(&(*yes, 0));
                    let text = self.simple(one, (*yes, 0)).filter(|t| t.len() + c.len() < ONE_LINE && !declared);
                    if let Some(s) = text {
                        return self.line(indent, format!("if ({c}) {s}"), *from);
                    }
                }
                self.line(indent, format!("if ({c}) {{"), *from);
                self.branches(*yes, *no, indent, work)
            }
            What::Loop(x) => self.round(x, (l, i), indent, *from, work),
            What::Switch(e, all) => {
                self.line(indent, format!("switch ({}) {{", self.show(*e)), *from);
                work.push(Step::Close(indent, "}".into()));
                let chars = matches!(self.g.x.t(*e), T::Int(8, _));
                for c in all.iter().rev() {
                    work.push(Step::Items(c.body, 0, indent + 1));
                    work.push(Step::Close(indent, self.case(c, chars)))
                }
            }
            What::Label(n) => self.line(indent.saturating_sub(1), format!("{}:", label(*n)), 0),
            What::Note(n) => self.line(indent, format!("// {n}"), *from),
            What::Stop => {
                let before = i.checked_sub(1).map(|i| &t.lists[l as usize][i].what);
                // what never comes back says so itself
                if !matches!(before, Some(What::Do(e)) if self.g.x.stops.contains(e)) {
                    self.line(indent, "__unreachable();".into(), *from)
                }
            }
            _ => {
                if let Some(s) = self.simple(&t.lists[l as usize][i], (l, i)) {
                    self.line(indent, s, *from)
                }
            }
        }
    }

    fn case(&self, c: &Case, chars: bool) -> String {
        let how = |n: u64| if chars && (0x20..0x7f).contains(&n) { Show::Char } else { Show::Auto };
        let all: Vec<String> =
            c.values.iter().map(|n| format!("case {}:", crate::ex::number(*n as i128, how(*n)))).collect();
        let other = if c.other { vec!["default:".to_string()] } else { vec![] };
        all.into_iter().chain(other).collect::<Vec<_>>().join(" ")
    }

    fn round(&mut self, x: &Loop, at: (List, usize), indent: usize, from: u64, work: &mut Vec<Step>) {
        let test = x.test.map(|e| self.show(e));
        let empty = self.t.lists[x.body as usize].is_empty();
        let head = match (&x.init, &x.step, &test) {
            (None, None, _) if x.last => "do".to_string(),
            (None, None, None) => "while (1)".into(),
            (None, None, Some(c)) => format!("while ({c})"),
            (init, step, c) => {
                let declared = self.in_loop.contains(&at);
                let init = init.map_or(String::new(), |(v, e)| self.set(v, e, declared));
                let step = step.map_or(String::new(), |(v, e)| self.set(v, e, false));
                format!("for ({init}; {}; {step})", c.as_deref().unwrap_or(""))
            }
        };
        if empty && !x.last {
            return self.line(indent, format!("{head};"), from);
        }
        self.line(indent, format!("{head} {{"), from);
        let end = match &test {
            Some(c) if x.last => format!("}} while ({c});"),
            _ => "}".into(),
        };
        work.push(Step::Close(indent, end));
        work.push(Step::Items(x.body, 0, indent + 1))
    }

    /// Statements on one line.
    fn simple(&self, item: &Item, at: (List, usize)) -> Option<String> {
        let declared = self.here.contains(&at);
        Some(match &item.what {
            What::Set(v, e) => format!("{};", self.set(*v, *e, declared)),
            What::Put(to, e) => {
                let place = self.show(*to);
                match self.changed(*e, &|l| self.g.x.same(l, *to)) {
                    // `*p++` counts the pointer, not what is there
                    Some(s) if !s.starts_with(' ') && self.g.x.rank(*to) < 14 => format!("({place}){s};"),
                    Some(s) => format!("{place}{s};"),
                    None => format!("{place} = {};", self.show(*e)),
                }
            }
            What::Many(all, e) => {
                let one = |v: &Option<u32>| match v {
                    None => "_".to_string(),
                    Some(v) if declared => self.g.k.variable(&self.name(*v), self.g.vars[*v as usize].t),
                    Some(v) => self.name(*v).to_string(),
                };
                let all: Vec<String> = all.iter().map(one).collect();
                format!("{{{}}} = {};", all.join(", "), self.show(*e))
            }
            What::Do(e) if self.g.x.stops.contains(e) => format!("{}; // does not return", self.show(*e)),
            What::Do(e) | What::Lost(e) => format!("{};", self.show(*e)),
            What::Break => "break;".into(),
            What::Continue => "continue;".into(),
            What::Goto(n) => format!("goto {};", label(*n)),
            What::Return(l) => match &l[..] {
                [] => "return;".into(),
                [e] => format!("return {};", self.show(*e)),
                l => {
                    let all: Vec<String> = l.iter().map(|e| self.show(*e)).collect();
                    format!("return {{{}}};", all.join(", "))
                }
            },
            _ => return None,
        })
    }

    fn set(&self, v: u32, e: E, declared: bool) -> String {
        let name = self.name(v);
        if declared {
            return format!("{} = {}", self.g.k.variable(&name, self.g.vars[v as usize].t), self.show(e));
        }
        match self.changed(e, &|l| *self.g.x.x(l) == X::Var(v)) {
            Some(s) => format!("{name}{s}"),
            None => format!("{name} = {}", self.show(e)),
        }
    }

    /// ` += x` and so on, if the first operand is what is written.
    fn changed(&self, e: E, own: &dyn Fn(E) -> bool) -> Option<String> {
        let x = &self.g.x;
        let X::Bin(b, l, r) = x.x(e) else { return None };
        if b.is_compare() || matches!(b, B::Both | B::Either) {
            return None;
        }
        let whole = |e: E| matches!(x.t(e), T::Int(..));
        let turns = matches!(b, B::Add | B::Mul | B::And | B::Or | B::Xor);
        let sign = b.sign();
        let text = |r: E| match (b, x.number(r)) {
            (B::Add, Some(1)) => "++".to_string(),
            (B::Sub, Some(1)) => "--".into(),
            _ => format!(" {sign}= {}", self.show(r)),
        };
        if own(*l) {
            return Some(text(*r));
        }
        if turns && own(*r) && whole(*l) && whole(*r) {
            return Some(text(*l));
        }
        // `v = v + a + b`
        let X::Bin(c, first, a) = x.x(*l) else { return None };
        let width = self.g.k.bits(x.t(*first));
        let wide = |e: E| whole(e) && self.g.k.bits(promoted(x.t(e))) >= width;
        if c == b && turns && *b != B::Mul && own(*first) && whole(*first) && wide(*a) && wide(*r) {
            return Some(format!(" {sign}= {} {sign} {}", self.wrapped(*b, *a), self.wrapped(*b, *r)));
        }
        None
    }

    /// An operand in parentheses if it needs them.
    fn wrapped(&self, b: B, e: E) -> String {
        let s = self.show(e);
        match self.g.x.x(e) {
            X::Bin(c, ..) if *c != b || b == B::Sub => format!("({s})"),
            X::If(..) => format!("({s})"),
            _ => s,
        }
    }
}

pub fn label(n: u32) -> String {
    format!("L{n}")
}

/// The type in front of a declaration and the rest: `u32` and `*p[4]`.
fn split(text: &str) -> (String, String) {
    let at = text.find(['*', '(', '[']).unwrap_or(text.len());
    let at = text[..at].trim_end().len();
    let word = if at < text.len() && text[at..].trim_start().starts_with('*') {
        at
    } else {
        text[..at].rfind(' ').unwrap_or(0)
    };
    (text[..word].trim().to_string(), text[word..].trim().to_string())
}
