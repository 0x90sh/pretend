//! From the text to a list of simple steps.

use super::{Known, Res, C, INT};
use pretend_ssa::eval::{from_bytes, word, W};
use pretend_ssa::real::turn;
use pretend_ssa::{Mem, Space, Turn, Ty};

#[derive(Clone, Debug)]
pub enum Ex {
    Num(i128, C),
    Real(W, Ty),
    Text,
    Undefined,
    /// The stack pointer at the start.
    Entry,
    Var(usize),
    /// Below the stack pointer if negative.
    Area(i64, C),
    /// Above the stack pointer.
    Arg(u64, C),
    Un(char, Box<Ex>),
    Bin(String, Box<Ex>, Box<Ex>),
    If(Box<Ex>, Box<Ex>, Box<Ex>),
    Cast(C, Mem, Box<Ex>),
    Index(Box<Ex>, Box<Ex>),
    Field(Box<Ex>, String),
    Set(String, Box<Ex>, Box<Ex>),
    Call(String, Vec<Ex>),
    Named(String, Box<Ex>),
    List(Vec<Ex>),
}

#[derive(Debug)]
pub enum Code {
    Do(Ex),
    Many(Vec<Option<usize>>, Ex),
    Jump(usize),
    Unless(Ex, usize),
    Switch(Ex, Vec<(i128, usize)>, usize),
    Ret(Vec<Ex>),
    Lost(Vec<Ex>),
    Stop,
}

pub struct Program {
    pub code: Vec<Code>,
    pub vars: Vec<(String, C)>,
    pub params: usize,
    pub rets: Vec<C>,
}

#[derive(Clone, PartialEq, Debug)]
enum Tok {
    Name(String),
    Num(String),
    Char(u32),
    Text(String),
    Sign(String),
    End,
}

fn tokens(s: &str) -> Res<Vec<Tok>> {
    const SIGNS: [&str; 24] = [
        "...", "<<=", ">>=", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=",
        "^=", "++", "--", "->", "+", "-",
    ];
    let c: Vec<char> = s.chars().collect();
    let (mut out, mut i) = (vec![], 0);
    while i < c.len() {
        let rest = |n: usize| c[i..(i + n).min(c.len())].iter().collect::<String>();
        if c[i].is_whitespace() {
            i += 1
        } else if rest(2) == "//" {
            while i < c.len() && c[i] != '\n' {
                i += 1
            }
        } else if rest(2) == "/*" {
            while rest_at(&c, i) != "*/" {
                i += 1
            }
            i += 2
        } else if c[i].is_ascii_digit() || c[i] == '.' && c.get(i + 1).is_some_and(|c| c.is_ascii_digit()) {
            let from = i;
            let hex = rest(2) == "0x";
            while i < c.len() {
                let exponent = matches!(c[i], '+' | '-') && matches!(c[i - 1], 'e' | 'p') && !(hex && c[i - 1] == 'e');
                if !(c[i].is_ascii_alphanumeric() || c[i] == '.' || exponent) {
                    break;
                }
                i += 1
            }
            out.push(Tok::Num(c[from..i].iter().collect()))
        } else if c[i].is_alphanumeric() || c[i] == '_' {
            let from = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1
            }
            out.push(Tok::Name(c[from..i].iter().collect()))
        } else if c[i] == '\'' {
            let (n, len) = match (c[i + 1], c[i + 2]) {
                ('\\', 'n') => (10, 4),
                ('\\', 'r') => (13, 4),
                ('\\', 't') => (9, 4),
                ('\\', x) => (x as u32, 4),
                (x, _) => (x as u32, 3),
            };
            out.push(Tok::Char(n));
            i += len
        } else if c[i] == '"' {
            let from = i;
            i += 1;
            while c[i] != '"' {
                i += 1 + (c[i] == '\\') as usize
            }
            i += 1;
            out.push(Tok::Text(c[from..i].iter().collect()))
        } else {
            let s = [3, 2].iter().map(|n| rest(*n)).find(|s| SIGNS.contains(&&s[..])).unwrap_or(rest(1));
            i += s.len();
            out.push(Tok::Sign(s))
        }
    }
    out.push(Tok::End);
    Ok(out)
}

fn rest_at(c: &[char], i: usize) -> String {
    c[i..(i + 2).min(c.len())].iter().collect()
}

struct Parser {
    t: Vec<Tok>,
    i: usize,
    known: Known,
    areas: std::collections::HashMap<String, C>,
    p: Program,
    /// Places of jumps out of loops and switches, and back to the start of a loop.
    breaks: Vec<Vec<usize>>,
    again: Vec<Vec<usize>>,
    labels: std::collections::HashMap<String, usize>,
    jumps: Vec<(usize, String)>,
}

pub fn program(text: &str) -> Res<Program> {
    let p = Program { code: vec![], vars: vec![], params: 0, rets: vec![] };
    let mut m = Parser {
        t: tokens(text)?,
        i: 0,
        known: Default::default(),
        areas: Default::default(),
        p,
        breaks: vec![],
        again: vec![],
        labels: Default::default(),
        jumps: vec![],
    };
    m.function().map_err(|e| {
        let near: Vec<String> =
            m.t[m.i.saturating_sub(4)..(m.i + 4).min(m.t.len())].iter().map(|t| format!("{t:?}")).collect();
        format!("{e} near {}", near.join(" "))
    })?;
    for (at, l) in &m.jumps {
        m.p.code[*at] = Code::Jump(*m.labels.get(l).ok_or(format!("no label {l}"))?)
    }
    Ok(m.p)
}

fn base(name: &str) -> Option<C> {
    Some(match name {
        "void" => C::Void,
        "bool" => C::Bool,
        "int" => INT,
        "float" => C::Real(Ty::F32),
        "double" => C::Real(Ty::F64),
        "__m128i" | "__m128" | "__m128d" => C::Vec(128),
        "__m256i" | "__m256" | "__m256d" => C::Vec(256),
        "__m512i" | "__m512" | "__m512d" => C::Vec(512),
        n => {
            let bits = n[1..].parse().ok().filter(|b| [8, 16, 32, 64, 128].contains(b))?;
            match &n[..1] {
                "u" => C::Int(bits, false),
                "s" => C::Int(bits, true),
                _ => return None,
            }
        }
    })
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.t[self.i]
    }

    fn next(&mut self) -> Tok {
        self.i += 1;
        self.t[self.i - 1].clone()
    }

    fn is(&self, s: &str) -> bool {
        matches!(self.peek(), Tok::Sign(x) | Tok::Name(x) if x == s)
    }

    fn eat(&mut self, s: &str) -> bool {
        let hit = self.is(s);
        self.i += hit as usize;
        hit
    }

    fn need(&mut self, s: &str) -> Res<()> {
        self.eat(s).then_some(()).ok_or(format!("{s} is missing"))
    }

    fn name(&mut self) -> Res<String> {
        match self.next() {
            Tok::Name(n) => Ok(n),
            t => Err(format!("{t:?} is no name")),
        }
    }

    fn starts_type(&self) -> bool {
        let words = ["const", "volatile", "long", "__seg_fs", "__seg_gs"];
        matches!(self.peek(), Tok::Name(n) if words.contains(&&n[..]) || !n.is_empty() && n.is_ascii() && base(n).is_some())
    }

    /// The type in front of the names, and how memory of it is accessed.
    fn word(&mut self) -> Res<(C, Mem)> {
        let mut m = Mem::FLAT;
        loop {
            let n = self.name()?;
            match &n[..] {
                "const" => {}
                "volatile" => m.hard = true,
                "__seg_fs" => m.space = Space::Fs,
                "__seg_gs" => m.space = Space::Gs,
                "long" => {
                    self.need("double")?;
                    return Ok((C::Real(Ty::F80), m));
                }
                n => return Ok((base(n).ok_or(format!("{n} is no type"))?, m)),
            }
        }
    }

    fn stars(&mut self, t: C) -> C {
        let mut t = t;
        while self.eat("*") {
            t = C::Ptr(Box::new(t))
        }
        t
    }

    /// The name and the brackets behind it.
    fn declarator(&mut self, t: &C) -> Res<(String, C)> {
        let t = self.stars(t.clone());
        let n = self.name()?;
        if self.eat("[") {
            let size = if let Tok::Num(_) = self.peek() { self.number()? } else { Ex::Num(0, INT) };
            self.need("]")?;
            let Ex::Num(size, _) = size else { return Err("a size".into()) };
            return Ok((n, C::Arr(Box::new(t), size as u64)));
        }
        Ok((n, t))
    }

    fn declare(&mut self, n: String, t: C) {
        if ["g_", "stack_", "arg_", "return_address"].iter().any(|p| n.starts_with(p)) {
            self.areas.insert(n, t);
        } else {
            self.known.insert(n.clone(), self.p.vars.len());
            self.p.vars.push((n, t))
        }
    }

    fn function(&mut self) -> Res<()> {
        while self.eat("extern") {
            let (t, _) = self.word()?;
            loop {
                let (n, t) = self.declarator(&t)?;
                self.declare(n, t);
                if !self.eat(",") {
                    break;
                }
            }
            self.need(";")?
        }
        if self.eat("struct") {
            self.need("{")?;
            while !self.eat("}") {
                let (t, _) = self.word()?;
                let (_, t) = self.declarator(&t)?;
                self.p.rets.push(t);
                self.need(";")?
            }
        } else {
            let (t, _) = self.word()?;
            let t = self.stars(t);
            if t != C::Void {
                self.p.rets.push(t)
            }
        }
        self.name()?;
        self.need("(")?;
        if self.is("void") && self.t[self.i + 1] == Tok::Sign(")".into()) {
            self.i += 1
        }
        while !self.eat(")") {
            if self.eat("...") {
                continue;
            }
            let (t, _) = self.word()?;
            let (n, t) = self.declarator(&t)?;
            self.declare(n, t);
            self.p.params += 1;
            self.eat(",");
        }
        self.need("{")?;
        while !self.eat("}") {
            self.statement()?
        }
        (self.next() == Tok::End).then_some(()).ok_or("something behind the function".into())
    }

    fn push(&mut self, c: Code) -> usize {
        self.p.code.push(c);
        self.p.code.len() - 1
    }

    fn here(&self) -> usize {
        self.p.code.len()
    }

    fn many(&mut self) -> Res<()> {
        let mut all = vec![];
        while !self.eat("}") {
            if self.eat("_") {
                all.push(None)
            } else {
                if self.starts_type() {
                    let (t, _) = self.word()?;
                    let (n, t) = self.declarator(&t)?;
                    self.declare(n, t);
                    self.i -= 1
                }
                let n = self.name()?;
                all.push(Some(*self.known.get(&n).ok_or(format!("{n} is not declared"))?))
            }
            self.eat(",");
        }
        self.need("=")?;
        let e = self.expression(0)?;
        self.need(";")?;
        self.push(Code::Many(all, e));
        Ok(())
    }

    /// An assignment, with the declaration of its variable or without.
    fn simple(&mut self) -> Res<()> {
        if self.starts_type() {
            let (t, _) = self.word()?;
            loop {
                let (n, t) = self.declarator(&t)?;
                self.declare(n.clone(), t);
                if self.eat("=") {
                    let e = self.expression(0)?;
                    let to = Ex::Var(self.known[&n]);
                    self.push(Code::Do(Ex::Set("=".into(), Box::new(to), Box::new(e))));
                }
                if !self.eat(",") {
                    return Ok(());
                }
            }
        }
        let from = self.i;
        let e = self.expression(0)?;
        let op = match self.peek() {
            Tok::Sign(s) if s.ends_with('=') && !matches!(&s[..], "==" | "<=" | ">=" | "!=") => s.clone(),
            Tok::Sign(s) if matches!(&s[..], "++" | "--") => {
                let op = format!("{}=", &s[..1]);
                // in C this would be a step of the pointer
                if self.t[from] == Tok::Sign("*".into()) {
                    return Err("a step of a pointer".into());
                }
                self.i += 1;
                self.push(Code::Do(Ex::Set(op, Box::new(e), Box::new(Ex::Num(1, INT)))));
                return Ok(());
            }
            _ => {
                self.push(Code::Do(e));
                return Ok(());
            }
        };
        self.i += 1;
        let v = self.expression(0)?;
        self.push(Code::Do(Ex::Set(op, Box::new(e), Box::new(v))));
        Ok(())
    }

    fn body(&mut self) -> Res<()> {
        if self.eat("{") {
            while !self.eat("}") {
                self.statement()?
            }
            return Ok(());
        }
        if self.eat(";") {
            return Ok(());
        }
        self.statement()
    }

    fn set_jumps(&mut self, all: Vec<usize>, to: usize) {
        all.into_iter().for_each(|i| self.p.code[i] = Code::Jump(to))
    }

    fn statement(&mut self) -> Res<()> {
        if let (Tok::Name(n), Tok::Sign(s)) = (self.peek().clone(), &self.t[self.i + 1]) {
            if s == ":" && n.starts_with('L') {
                self.i += 2;
                self.labels.insert(n, self.p.code.len());
                return Ok(());
            }
        }
        if self.eat("{") {
            return self.many();
        }
        if self.eat("if") {
            self.need("(")?;
            let c = self.expression(0)?;
            self.need(")")?;
            let test = self.push(Code::Stop);
            self.body()?;
            let mut end = self.here();
            if self.eat("else") {
                let skip = self.push(Code::Stop);
                end = self.here();
                self.body()?;
                self.p.code[skip] = Code::Jump(self.here())
            }
            self.p.code[test] = Code::Unless(c, end);
            return Ok(());
        }
        if self.is("while") || self.is("for") || self.is("do") {
            return self.round();
        }
        if self.eat("switch") {
            return self.switch();
        }
        if self.eat("break") {
            let i = self.push(Code::Stop);
            self.breaks.last_mut().ok_or("break outside of a loop")?.push(i);
            return self.need(";");
        }
        if self.eat("continue") {
            let i = self.push(Code::Stop);
            self.again.last_mut().ok_or("continue outside of a loop")?.push(i);
            return self.need(";");
        }
        if self.eat("goto") {
            let l = self.name()?;
            let i = self.push(Code::Stop);
            self.jumps.push((i, l));
            return self.need(";");
        }
        if self.eat("return") {
            let mut all = vec![];
            if self.eat("{") {
                while !self.eat("}") {
                    all.push(self.expression(0)?);
                    self.eat(",");
                }
            } else if !self.is(";") {
                all.push(self.expression(0)?)
            }
            self.push(Code::Ret(all));
            return self.need(";");
        }
        if self.is("__unresolved_jump") {
            let Ex::Call(_, all) = self.expression(0)? else { return Err("a jump".into()) };
            self.push(Code::Lost(all));
            return self.need(";");
        }
        if self.is("__unreachable") {
            self.expression(0)?;
            self.push(Code::Stop);
            return self.need(";");
        }
        self.simple()?;
        self.need(";")
    }

    fn round(&mut self) -> Res<()> {
        self.breaks.push(vec![]);
        self.again.push(vec![]);
        let kind = self.name()?;
        let (start, next);
        if kind == "do" {
            start = self.here();
            self.body()?;
            next = self.here();
            self.need("while")?;
            self.need("(")?;
            let c = self.expression(0)?;
            self.need(")")?;
            self.need(";")?;
            let end = self.here() + 2;
            self.push(Code::Unless(c, end));
            self.push(Code::Jump(start));
        } else {
            self.need("(")?;
            let mut step = vec![];
            if kind == "for" && !self.eat(";") {
                self.simple()?;
                self.need(";")?
            }
            start = self.here();
            let c = if self.is(";") || self.is(")") { None } else { Some(self.expression(0)?) };
            let test = c.is_some().then(|| self.push(Code::Stop));
            if kind == "for" {
                self.need(";")?;
                if !self.is(")") {
                    let from = self.here();
                    self.simple()?;
                    step = self.p.code.split_off(from)
                }
            }
            self.need(")")?;
            self.body()?;
            next = self.here();
            self.p.code.extend(step);
            self.push(Code::Jump(start));
            if let (Some(i), Some(c)) = (test, c) {
                self.p.code[i] = Code::Unless(c, self.here())
            }
        }
        let end = self.here();
        let (b, a) = (self.breaks.pop().unwrap_or_default(), self.again.pop().unwrap_or_default());
        self.set_jumps(b, end);
        self.set_jumps(a, next);
        Ok(())
    }

    fn switch(&mut self) -> Res<()> {
        self.need("(")?;
        let e = self.expression(0)?;
        self.need(")")?;
        self.need("{")?;
        let at = self.push(Code::Stop);
        self.breaks.push(vec![]);
        let (mut all, mut other) = (vec![], None);
        while !self.eat("}") {
            if self.eat("case") {
                let Ex::Num(n, _) = self.unary()? else { return Err("a case".into()) };
                all.push((n, self.here()));
                self.need(":")?
            } else if self.eat("default") {
                other = Some(self.here());
                self.need(":")?
            } else {
                self.statement()?
            }
        }
        let end = self.here();
        self.p.code[at] = Code::Switch(e, all, other.unwrap_or(end));
        let b = self.breaks.pop().unwrap_or_default();
        self.set_jumps(b, end);
        Ok(())
    }

    fn expression(&mut self, least: u32) -> Res<Ex> {
        let mut l = self.unary()?;
        loop {
            let Tok::Sign(s) = self.peek().clone() else { return Ok(l) };
            let rank = match &s[..] {
                "*" | "/" | "%" => 12,
                "+" | "-" => 11,
                "<<" | ">>" => 10,
                "<" | "<=" | ">" | ">=" => 9,
                "==" | "!=" => 8,
                "&" => 7,
                "^" => 6,
                "|" => 5,
                "&&" => 4,
                "||" => 3,
                "?" => 2,
                _ => return Ok(l),
            };
            if rank < least {
                return Ok(l);
            }
            self.i += 1;
            if s == "?" {
                let a = self.expression(0)?;
                self.need(":")?;
                let b = self.expression(2)?;
                l = Ex::If(Box::new(l), Box::new(a), Box::new(b))
            } else {
                let r = self.expression(rank + 1)?;
                l = Ex::Bin(s, Box::new(l), Box::new(r))
            }
        }
    }

    fn unary(&mut self) -> Res<Ex> {
        for c in ['-', '~', '!', '*', '&'] {
            if self.eat(&c.to_string()) {
                let a = self.unary()?;
                // a negative number is a number
                return Ok(match (c, a) {
                    ('-', Ex::Num(n, C::Int(b, false))) => Ex::Num((1i128 << b) - n, C::Int(b, false)),
                    ('-', Ex::Num(n, t)) => Ex::Num(-n, t),
                    ('-', Ex::Real(w, t)) => {
                        let mut w = w;
                        match t {
                            Ty::F80 => w[1] ^= 0x8000,
                            t => w[0] ^= 1 << (t.bits() - 1),
                        }
                        Ex::Real(w, t)
                    }
                    (c, a) => Ex::Un(c, Box::new(a)),
                });
            }
        }
        if self.is("(") {
            self.i += 1;
            if self.starts_type() {
                let (t, m) = self.word()?;
                let t = self.stars(t);
                self.need(")")?;
                let a = self.unary()?;
                return Ok(Ex::Cast(t, m, Box::new(a)));
            }
            self.i -= 1
        }
        let mut e = self.primary()?;
        loop {
            if self.eat("[") {
                let i = self.expression(0)?;
                self.need("]")?;
                e = Ex::Index(Box::new(e), Box::new(i))
            } else if self.eat(".") {
                e = Ex::Field(Box::new(e), self.name()?)
            } else {
                return Ok(e);
            }
        }
    }

    fn number(&mut self) -> Res<Ex> {
        let Tok::Num(s) = self.next() else { return Err("a number".into()) };
        let hex = s.strip_prefix("0x");
        if let Some(h) = hex.filter(|h| !h.contains(['p', '.'])) {
            let long = h.ends_with("LL");
            let n = i128::from_str_radix(h.trim_end_matches('L'), 16).map_err(|e| format!("{s}: {e}"))?;
            if long {
                return Ok(Ex::Num(n, C::Int(64, true)));
            }
            return Ok(Ex::Num(n, literal_type(n, true)));
        }
        if let Some(h) = hex {
            // sixty-four bits with the first one before the dot
            let (m, e) = h.trim_end_matches('L').split_once('p').ok_or("an exponent")?;
            let digits: String = m.chars().filter(|c| *c != '.').skip(1).collect();
            let m = (1u64 << 63) | u64::from_str_radix(&format!("{digits:0<16}"), 16).map_err(|e| e.to_string())? >> 1;
            let e: i32 = e.parse().map_err(|_| "an exponent")?;
            return Ok(Ex::Real([m, (e + 16383) as u64, 0, 0, 0, 0, 0, 0], Ty::F80));
        }
        if !s.contains(['.', 'e']) {
            let n: i128 = s.parse().map_err(|e| format!("{s}: {e}"))?;
            return Ok(Ex::Num(n, literal_type(n, false)));
        }
        Ok(match (s.strip_suffix('f'), s.strip_suffix('L')) {
            (Some(s), _) => Ex::Real(word(s.parse::<f32>().map_err(|e| e.to_string())?.to_bits() as u64), Ty::F32),
            (_, Some(s)) => {
                let v = s.parse::<f64>().map_err(|e| e.to_string())?.to_bits();
                Ex::Real(turn(Turn::Real, Ty::F64, Ty::F80, &word(v), Default::default()), Ty::F80)
            }
            _ => Ex::Real(word(s.parse::<f64>().map_err(|e| e.to_string())?.to_bits()), Ty::F64),
        })
    }

    fn primary(&mut self) -> Res<Ex> {
        match self.peek().clone() {
            Tok::Num(_) => return self.number(),
            Tok::Char(n) => {
                self.i += 1;
                return Ok(Ex::Num(n as i128, INT));
            }
            Tok::Text(s) => {
                self.i += 1;
                return Ok(Ex::Named(s, Box::new(Ex::Text)));
            }
            _ => {}
        }
        if self.eat("(") {
            let e = self.expression(0)?;
            self.need(")")?;
            return Ok(e);
        }
        if self.eat("...") {
            return Ok(Ex::Var(usize::MAX));
        }
        if self.eat("{") {
            let mut all = vec![];
            while !self.eat("}") {
                all.push(self.expression(0)?);
                self.eat(",");
            }
            return Ok(Ex::List(all));
        }
        let n = self.name()?;
        if self.eat("(") {
            let mut all = vec![];
            while !self.eat(")") {
                let named = matches!((self.peek(), &self.t[self.i + 1]), (Tok::Name(_), Tok::Sign(s)) if s == "=");
                if named {
                    let n = self.name()?;
                    self.i += 1;
                    all.push(Ex::Named(n, Box::new(self.expression(0)?)))
                } else {
                    all.push(self.expression(0)?)
                }
                self.eat(",");
            }
            return Ok(Ex::Call(n, all));
        }
        if let Some(i) = self.known.get(&n) {
            return Ok(Ex::Var(*i));
        }
        if let Some(t) = self.areas.get(&n) {
            let hex = |p: &str| n.strip_prefix(p).and_then(|s| i64::from_str_radix(s, 16).ok());
            if n == "return_address" {
                return Ok(Ex::Arg(0, t.clone()));
            }
            if let Some(at) = hex("arg_") {
                return Ok(Ex::Arg(at as u64, t.clone()));
            }
            let at = hex("stack_").map(|n| -n).or(hex("g_")).ok_or(format!("{n} has no address"))?;
            return Ok(Ex::Area(at, t.clone()));
        }
        Ok(match &n[..] {
            "true" => Ex::Num(1, C::Bool),
            "false" => Ex::Num(0, C::Bool),
            "INT32_MIN" => Ex::Num(i32::MIN as i128, INT),
            "INT64_MIN" => Ex::Num(i64::MIN as i128, C::Int(64, true)),
            "undefined" => Ex::Undefined,
            "__entry_sp" => Ex::Entry,
            "INFINITY" => Ex::Real(word(0x7f80_0000), Ty::F32),
            "NAN" => Ex::Real(word(0x7fc0_0000), Ty::F32),
            "_MM_FROUND_RINT" => Ex::Num(4, INT),
            "_MM_FROUND_NINT" => Ex::Num(0, INT),
            "_MM_FROUND_FLOOR" => Ex::Num(1, INT),
            "_MM_FROUND_CEIL" => Ex::Num(2, INT),
            "_MM_FROUND_TRUNC" => Ex::Num(3, INT),
            "M_PIl" => constant([0x35, 0xc2, 0x68, 0x21, 0xa2, 0xda, 0x0f, 0xc9, 0x00, 0x40]),
            "M_LN2l" => constant([0xac, 0x79, 0xcf, 0xd1, 0xf7, 0x17, 0x72, 0xb1, 0xfe, 0x3f]),
            "M_LOG2El" => constant([0xbc, 0xf0, 0x17, 0x5c, 0x29, 0x3b, 0xaa, 0xb8, 0xff, 0x3f]),
            _ => return Err(format!("{n} is not declared")),
        })
    }
}

fn constant(b: [u8; 10]) -> Ex {
    Ex::Real(from_bytes(&b), Ty::F80)
}

fn literal_type(n: i128, hex: bool) -> C {
    match n {
        _ if n < 1 << 31 => INT,
        _ if hex && n < 1 << 32 => C::Int(32, false),
        _ if n < 1 << 63 => C::Int(64, true),
        _ => C::Int(64, false),
    }
}
