//! An interpreter for the subset of JavaScript in proxy auto-config scripts (`FindProxyForURL`).
//! Scripts are untrusted: values live in the vectors of [`Run`], so cycles cannot leak, and
//! [`Purse`] is charged before every step and allocation.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::rc::Rc;

pub struct Pc<'a> {
    pub lookup: &'a mut (dyn FnMut(&str) -> Option<Ipv4Addr> + Send),
    pub ip: Ipv4Addr,
    pub weekday: usize,
}

#[derive(Debug, PartialEq)]
pub enum Bad {
    Wrong(String),
    Missing(String),
}

type R<T> = Result<T, Bad>;
fn short(s: impl Into<String>) -> String {
    s.into().chars().take(200).collect()
}

fn wrong<T>(s: impl Into<String>) -> R<T> {
    Err(Bad::Wrong(short(s)))
}

fn missing<T>(s: impl Into<String>) -> R<T> {
    Err(Bad::Missing(short(s)))
}

/// Work budget of a script. A step costs [`STEP`], everything else one unit per byte.
const WORK: usize = 50_000_000;
const STEP: usize = 16;
const LOOKUP: usize = 50_000;
const MEMORY: usize = 32 << 20;
const TEXT: usize = 1 << 20;
/// Maximum nesting depth, and a stack size that is sufficient for it.
const DEEP: usize = 2000;
const STACK: usize = 64 << 20;

struct Purse {
    work: usize,
    room: usize,
    deep: usize,
}

impl Purse {
    fn pay(&mut self, n: usize) -> R<()> {
        match self.work.checked_sub(n) {
            Some(w) => {
                self.work = w;
                Ok(())
            }
            None => missing("it takes too long"),
        }
    }

    fn step(&mut self) -> R<()> {
        self.pay(STEP)
    }

    fn make(&mut self, n: usize) -> R<()> {
        self.pay(n)?;
        match self.room.checked_sub(n) {
            Some(r) => {
                self.room = r;
                Ok(())
            }
            None => missing("it needs too much memory"),
        }
    }

    fn text(&mut self, n: usize) -> R<()> {
        if n > TEXT {
            missing("a string of more than one million characters")
        } else {
            self.make(n + 32)
        }
    }

    fn enter(&mut self) -> R<()> {
        self.deep += 1;
        if self.deep > DEEP {
            missing(format!("more than {DEEP} nested expressions or calls"))
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
enum Tok {
    Num(f64),
    Str(Rc<str>),
    Name(Rc<str>),
    Op(&'static str),
    End,
}

impl Tok {
    fn show(&self) -> String {
        match self {
            Tok::Num(n) => number(*n),
            Tok::Str(s) => format!("{:?}", short(&**s)),
            Tok::Name(s) => short(&**s),
            Tok::Op(o) => o.to_string(),
            Tok::End => "the end".into(),
        }
    }
}

const OPS: &[&str] = &[
    ">>>=", "===", "!==", ">>>", "<<=", ">>=", "=>", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "*=",
    "/=", "%=", "&=", "|=", "^=", "<<", ">>", "{", "}", "(", ")", "[", "]", ";", ",", "<", ">", "+", "-", "*", "/",
    "%", "&", "|", "^", "!", "~", "?", ":", "=", ".",
];

type E = u32;
type S = u32;
enum Ex {
    Is(V),
    Name(Rc<str>),
    List(Vec<E>),
    Map(Vec<(Rc<str>, E)>),
    Fun(u32),
    Of(E, E),
    Call(E, Vec<E>),
    One(&'static str, E),
    Two(&'static str, E, E),
    Set(E, &'static str, E, bool),
    If(E, E, E),
}

enum St {
    Ex(E),
    Fun(u32),
    Var(Vec<(Rc<str>, Option<E>)>),
    If(Vec<(E, S)>, Option<S>),
    For(Option<S>, Option<E>, Option<E>, S, bool),
    Each(Rc<str>, E, S, bool),
    Switch(E, Vec<(Option<E>, Vec<S>)>),
    Return(Option<E>),
    Break,
    Next,
    Block(Vec<S>),
    Throw(E),
    Try(Vec<S>, Option<(Option<Rc<str>>, Vec<S>)>, Vec<S>),
}

struct Fun {
    name: Option<Rc<str>>,
    args: Vec<Rc<str>>,
    body: Vec<S>,
    all: bool,
    inner: bool,
}

#[derive(Default)]
struct Tree {
    ex: Vec<Ex>,
    st: Vec<St>,
    funs: Vec<Fun>,
}

struct Scope {
    own: BTreeMap<Rc<str>, V>,
    outer: Option<u32>,
}

#[derive(Clone, Debug)]
enum V {
    None,
    Null,
    Bool(bool),
    Num(f64),
    Str(Rc<str>),
    List(u32),
    Map(u32),
    Fun(u32),
    Own(&'static str),
    Method(u32),
}

const VALUE: usize = size_of::<V>();
const ENTRY: usize = 80;

enum End {
    Break,
    Next,
    Return(V),
    Throw(V),
    Bad(Bad),
}

type Do<T> = Result<T, End>;
impl From<Bad> for End {
    fn from(b: Bad) -> End {
        End::Bad(b)
    }
}

pub fn run(script: &str, url: &str, host: &str, pc: Pc) -> R<Option<String>> {
    std::thread::scope(|s| {
        let t = std::thread::Builder::new().stack_size(STACK).spawn_scoped(s, || ask(script, url, host, pc));
        match t.map(|t| t.join()) {
            Ok(Ok(r)) => r,
            _ => missing("it could not be run"),
        }
    })
}

fn ask(script: &str, url: &str, host: &str, pc: Pc) -> R<Option<String>> {
    let mut purse = Purse { work: WORK, room: MEMORY, deep: 0 };
    let list = tokens(script, &mut purse)?;
    let mut p = Parser { list, at: 0, purse, tree: Tree::default(), wants_all: false };
    let mut all = vec![];
    while p.list[p.at] != Tok::End {
        all.push(p.statement()?)
    }
    let Parser { purse, tree, .. } = p;
    let top = Scope { own: BTreeMap::new(), outer: None };
    let mut r = Run {
        pc,
        purse,
        tree: &tree,
        lists: vec![],
        maps: vec![],
        funs: vec![],
        methods: vec![],
        scopes: vec![top],
        known: BTreeMap::new(),
    };
    let done = r.block(&all, 0).map(|_| V::None);
    r.last(done)?;
    let find = ["FindProxyForURLEx", "FindProxyForURL"].iter().find_map(|n| r.scopes[0].own.get(*n).cloned());
    let Some(f) = find else { return wrong("it has no FindProxyForURL") };
    r.purse.make(url.len() + host.len())?;
    let done = r.call(f, vec![V::Str(url.into()), V::Str(host.into())]);
    Ok(match r.last(done)? {
        V::Str(s) => Some(s.to_string()),
        _ => None,
    })
}

fn tokens(s: &str, purse: &mut Purse) -> R<Vec<Tok>> {
    let s = s.trim_start_matches('\u{feff}');
    purse.make(4 * s.len())?;
    let c: Vec<char> = s.chars().collect();
    let (mut i, mut out) = (0, vec![]);
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    while i < c.len() {
        let x = c[i];
        if x.is_whitespace() {
            i += 1;
            continue;
        }
        if x == '/' && at(i + 1) == '/' {
            while i < c.len() && c[i] != '\n' {
                i += 1
            }
            continue;
        }
        if x == '/' && at(i + 1) == '*' {
            i += 2;
            while i < c.len() && !(c[i] == '*' && at(i + 1) == '/') {
                i += 1
            }
            i += 2;
            continue;
        }
        purse.step()?;
        purse.make(size_of::<Tok>())?;
        let from = i;
        out.push(if x == '"' || x == '\'' {
            let mut t = String::new();
            i += 1;
            while at(i) != x {
                if i >= c.len() || c[i] == '\n' {
                    return wrong("an unterminated string");
                }
                if c[i] != '\\' {
                    t.push(c[i]);
                    i += 1;
                    continue;
                }
                let n = match at(i + 1) {
                    'x' => 2,
                    'u' => 4,
                    _ => 0,
                };
                if n > 0 {
                    let hex: String = (i + 2..i + 2 + n).map(at).collect();
                    let Ok(v) = u32::from_str_radix(&hex, 16) else {
                        return wrong(format!("an invalid escape sequence \\{}{hex}", at(i + 1)));
                    };
                    t.push(char::from_u32(v).unwrap_or('\u{fffd}'))
                } else {
                    match at(i + 1) {
                        'n' => t.push('\n'),
                        'r' => t.push('\r'),
                        't' => t.push('\t'),
                        '0' => t.push('\0'),
                        '\n' => {}
                        o => t.push(o),
                    }
                }
                i += 2 + n
            }
            i += 1;
            purse.make(t.len())?;
            Tok::Str(t.into())
        } else if x.is_ascii_digit() || x == '.' && at(i + 1).is_ascii_digit() {
            let hex = x == '0' && matches!(at(i + 1), 'x' | 'X');
            i += if hex { 2 } else { 0 };
            while at(i).is_ascii_hexdigit() && (hex || at(i).is_ascii_digit()) || !hex && at(i) == '.' {
                i += 1
            }
            let t: String = c[from..i].iter().collect();
            let v = if hex { u64::from_str_radix(&t[2..], 16).ok().map(|v| v as f64) } else { t.parse().ok() };
            let Some(v) = v else { return wrong(format!("an invalid number {}", short(t))) };
            Tok::Num(v)
        } else if x.is_alphabetic() || x == '_' || x == '$' {
            while at(i).is_alphanumeric() || matches!(at(i), '_' | '$') {
                i += 1
            }
            purse.make(4 * (i - from))?;
            Tok::Name(c[from..i].iter().collect::<String>().into())
        } else {
            // a slash that cannot be a division starts a regular expression
            let value = match out.last() {
                Some(Tok::Num(_) | Tok::Str(_) | Tok::Op(")" | "]" | "}")) => true,
                Some(Tok::Name(n)) => &**n != "return",
                _ => false,
            };
            if x == '/' && !value {
                return missing("a regular expression pattern (/.../)");
            }
            let Some(op) = OPS.iter().find(|o| o.chars().enumerate().all(|(k, y)| at(i + k) == y)) else {
                return wrong(format!("an unexpected character {x}"));
            };
            i += op.len();
            Tok::Op(op)
        })
    }
    out.push(Tok::End);
    Ok(out)
}

struct Parser {
    list: Vec<Tok>,
    at: usize,
    purse: Purse,
    tree: Tree,
    wants_all: bool,
}

const LEVELS: &[&[&str]] = &[
    &["||"],
    &["&&"],
    &["|"],
    &["^"],
    &["&"],
    &["==", "!=", "===", "!=="],
    &["<", ">", "<=", ">=", "in"],
    &["<<", ">>", ">>>"],
    &["+", "-"],
    &["*", "/", "%"],
];

impl Parser {
    fn node(&mut self, e: Ex) -> R<E> {
        let more = match &e {
            Ex::List(l) | Ex::Call(_, l) => 4 * l.len(),
            Ex::Map(l) => 24 * l.len(),
            _ => 0,
        };
        self.purse.make(size_of::<Ex>() + more)?;
        self.tree.ex.push(e);
        Ok(self.tree.ex.len() as u32 - 1)
    }

    fn take(&mut self, op: &str) -> bool {
        let yes = matches!(&self.list[self.at], Tok::Op(o) if *o == op);
        self.at += yes as usize;
        yes
    }

    fn word(&mut self, w: &str) -> bool {
        let yes = matches!(&self.list[self.at], Tok::Name(n) if &**n == w);
        self.at += yes as usize;
        yes
    }

    fn unexpected<T>(&self, what: &str) -> R<T> {
        wrong(format!("{} where {what} is expected", self.list[self.at].show()))
    }

    fn need(&mut self, op: &str) -> R<()> {
        if self.take(op) {
            Ok(())
        } else {
            self.unexpected(op)
        }
    }

    fn name(&mut self) -> R<Rc<str>> {
        let Tok::Name(n) = self.list[self.at].clone() else { return self.unexpected("a name") };
        self.at += 1;
        Ok(n)
    }

    fn inside<T>(&mut self, f: impl FnOnce(&mut Parser) -> R<T>) -> R<T> {
        self.purse.step()?;
        self.purse.enter()?;
        let r = f(self);
        self.purse.deep -= 1;
        r
    }

    fn block(&mut self) -> R<Vec<S>> {
        self.need("{")?;
        let mut all = vec![];
        while !self.take("}") {
            all.push(self.statement()?)
        }
        Ok(all)
    }

    fn function(&mut self, name: Option<Rc<str>>) -> R<u32> {
        self.need("(")?;
        let mut args = vec![];
        while !self.take(")") {
            self.purse.make(VALUE)?;
            args.push(self.name()?);
            self.take(",");
        }
        let outer = std::mem::take(&mut self.wants_all);
        let body = self.block()?;
        let all = std::mem::replace(&mut self.wants_all, outer);
        self.purse.make(size_of::<Fun>())?;
        self.tree.funs.push(Fun { name, args, body, all, inner: false });
        Ok(self.tree.funs.len() as u32 - 1)
    }

    fn vars(&mut self) -> R<Option<St>> {
        if !(self.word("var") || self.word("let") || self.word("const")) {
            return Ok(None);
        }
        let mut all = vec![];
        loop {
            self.purse.make(VALUE)?;
            let name = self.name()?;
            let v = if self.take("=") { Some(self.set()?) } else { None };
            all.push((name, v));
            if !self.take(",") {
                return Ok(Some(St::Var(all)));
            }
        }
    }

    fn statement(&mut self) -> R<S> {
        let s = self.inside(|p| p.one_statement())?;
        self.keep(s)
    }

    fn keep(&mut self, s: St) -> R<S> {
        self.purse.make(size_of::<St>() + 8)?;
        self.tree.st.push(s);
        Ok(self.tree.st.len() as u32 - 1)
    }

    fn one_statement(&mut self) -> R<St> {
        if matches!(self.list[self.at], Tok::Op("{")) {
            return Ok(St::Block(self.block()?));
        }
        if self.take(";") {
            return Ok(St::Block(vec![]));
        }
        if self.word("function") {
            let name = self.name()?;
            return Ok(St::Fun(self.function(Some(name))?));
        }
        if self.word("if") {
            let mut all = vec![];
            loop {
                self.purse.make(16)?;
                all.push((self.brackets()?, self.statement()?));
                if !self.word("else") {
                    return Ok(St::If(all, None));
                }
                if !self.word("if") {
                    return Ok(St::If(all, Some(self.statement()?)));
                }
            }
        }
        if self.word("while") {
            let c = self.brackets()?;
            return Ok(St::For(None, Some(c), None, self.statement()?, false));
        }
        if self.word("do") {
            let body = self.statement()?;
            if !self.word("while") {
                return wrong("do without while");
            }
            let c = self.brackets()?;
            self.take(";");
            return Ok(St::For(None, Some(c), None, body, true));
        }
        if self.word("for") {
            return self.for_loop();
        }
        if self.word("switch") {
            let v = self.brackets()?;
            self.need("{")?;
            let mut all: Vec<(Option<E>, Vec<S>)> = vec![];
            while !self.take("}") {
                self.purse.make(40)?;
                if self.word("case") {
                    all.push((Some(self.ex()?), vec![]));
                    self.need(":")?
                } else if self.word("default") {
                    all.push((None, vec![]));
                    self.need(":")?
                } else {
                    let s = self.statement()?;
                    let Some(last) = all.last_mut() else { return wrong("switch without case") };
                    last.1.push(s)
                }
            }
            return Ok(St::Switch(v, all));
        }
        if self.word("try") {
            let body = self.block()?;
            let caught = if self.word("catch") {
                let name = if self.take("(") { Some(self.name()?) } else { None };
                if name.is_some() {
                    self.need(")")?
                }
                Some((name, self.block()?))
            } else {
                None
            };
            let last = if self.word("finally") { self.block()? } else { vec![] };
            return Ok(St::Try(body, caught, last));
        }
        let s = if self.word("throw") {
            St::Throw(self.ex()?)
        } else if self.word("return") {
            let more = !matches!(self.list[self.at], Tok::Op(";" | "}") | Tok::End);
            St::Return(if more { Some(self.ex()?) } else { None })
        } else if self.word("break") {
            St::Break
        } else if self.word("continue") {
            St::Next
        } else if let Some(v) = self.vars()? {
            v
        } else {
            for w in ["class", "with", "async", "import", "export"] {
                if self.word(w) {
                    return missing(w);
                }
            }
            St::Ex(self.ex()?)
        };
        self.take(";");
        Ok(s)
    }

    fn for_loop(&mut self) -> R<St> {
        self.need("(")?;
        let from = self.at;
        let named = self.word("var") || self.word("let") || self.word("const");
        if let (Tok::Name(n), Some(Tok::Name(w))) = (self.list[self.at].clone(), self.list.get(self.at + 1).cloned()) {
            if matches!(&*w, "in" | "of") {
                self.at += 2;
                let all = self.ex()?;
                self.need(")")?;
                return Ok(St::Each(n, all, self.statement()?, &*w == "of"));
            }
        }
        self.at = from;
        let first = if named {
            self.vars()?
        } else if matches!(self.list[self.at], Tok::Op(";")) {
            None
        } else {
            Some(St::Ex(self.ex()?))
        };
        let first = first.map(|s| self.keep(s)).transpose()?;
        self.need(";")?;
        let c = if self.take(";") { None } else { Some(self.ex()?) };
        if c.is_some() {
            self.need(";")?
        }
        let step = if self.take(")") { None } else { Some(self.ex()?) };
        if step.is_some() {
            self.need(")")?
        }
        Ok(St::For(first, c, step, self.statement()?, false))
    }

    fn brackets(&mut self) -> R<E> {
        self.need("(")?;
        let e = self.ex()?;
        self.need(")")?;
        Ok(e)
    }

    fn ex(&mut self) -> R<E> {
        let mut e = self.set()?;
        while self.take(",") {
            let b = self.set()?;
            e = self.node(Ex::Two(",", e, b))?
        }
        Ok(e)
    }

    fn set(&mut self) -> R<E> {
        self.inside(|p| p.one_set())
    }

    fn one_set(&mut self) -> R<E> {
        let c = self.binary(0)?;
        if self.take("?") {
            let yes = self.set()?;
            self.need(":")?;
            let no = self.set()?;
            return self.node(Ex::If(c, yes, no));
        }
        let how = match &self.list[self.at] {
            Tok::Op(o @ ("=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=" | ">>>=")) => {
                &o[..o.len() - 1]
            }
            Tok::Op("=>") => return missing("an arrow function (=>)"),
            _ => return Ok(c),
        };
        self.at += 1;
        let new = self.set()?;
        self.node(Ex::Set(c, how, new, false))
    }

    fn operator(&self) -> Option<(&'static str, usize)> {
        let t = match &self.list[self.at] {
            Tok::Op(o) => *o,
            Tok::Name(w) => &**w,
            _ => return None,
        };
        LEVELS.iter().enumerate().find_map(|(n, ops)| ops.iter().find(|o| **o == t).map(|o| (*o, n)))
    }

    fn binary(&mut self, least: usize) -> R<E> {
        let mut e = self.unary()?;
        while let Some((op, level)) = self.operator().filter(|o| o.1 >= least) {
            self.purse.step()?;
            self.at += 1;
            let b = self.binary(level + 1)?;
            e = self.node(Ex::Two(op, e, b))?
        }
        Ok(e)
    }

    fn unary(&mut self) -> R<E> {
        for op in ["!", "-", "+", "~"] {
            if self.take(op) {
                let e = self.inside(|p| p.unary())?;
                return self.node(Ex::One(op, e));
            }
        }
        for (op, how) in [("++", "+"), ("--", "-")] {
            if self.take(op) {
                let (e, one) = (self.inside(|p| p.unary())?, self.node(Ex::Is(V::Num(1.)))?);
                return self.node(Ex::Set(e, how, one, false));
            }
        }
        if self.word("typeof") {
            let e = self.inside(|p| p.unary())?;
            return self.node(Ex::One("typeof", e));
        }
        let mut e = self.first()?;
        loop {
            self.purse.step()?;
            if self.take(".") {
                let name = V::Str(self.name()?);
                let k = self.node(Ex::Is(name))?;
                e = self.node(Ex::Of(e, k))?
            } else if self.take("[") {
                let k = self.ex()?;
                self.need("]")?;
                e = self.node(Ex::Of(e, k))?
            } else if self.take("(") {
                let args = self.list_to(")")?;
                e = self.node(Ex::Call(e, args))?
            } else if let Some(how) = [("++", "+"), ("--", "-")].iter().find(|o| self.take(o.0)).map(|o| o.1) {
                let one = self.node(Ex::Is(V::Num(1.)))?;
                e = self.node(Ex::Set(e, how, one, true))?
            } else {
                return Ok(e);
            }
        }
    }

    fn list_to(&mut self, end: &str) -> R<Vec<E>> {
        let mut all = vec![];
        while !self.take(end) {
            if end == "]" && self.take(",") {
                all.push(self.node(Ex::Is(V::None))?);
                continue;
            }
            all.push(self.set()?);
            if !self.take(",") {
                self.need(end)?;
                break;
            }
        }
        Ok(all)
    }

    fn first(&mut self) -> R<E> {
        let t = self.list[self.at].clone();
        self.at += (t != Tok::End) as usize;
        let e = match t {
            Tok::Num(n) => Ex::Is(V::Num(n)),
            Tok::Str(s) => Ex::Is(V::Str(s)),
            Tok::Op("(") => {
                let e = self.ex()?;
                self.need(")")?;
                return Ok(e);
            }
            Tok::Op("[") => Ex::List(self.list_to("]")?),
            Tok::Op("{") => {
                let mut all = vec![];
                while !self.take("}") {
                    let k: Rc<str> = match self.list[self.at].clone() {
                        Tok::Str(s) | Tok::Name(s) => s,
                        Tok::Num(n) => number(n).into(),
                        _ => return self.unexpected("a name"),
                    };
                    self.at += 1;
                    self.need(":")?;
                    all.push((k, self.set()?));
                    self.take(",");
                }
                Ex::Map(all)
            }
            Tok::Name(n) => match &*n {
                "true" | "false" => Ex::Is(V::Bool(&*n == "true")),
                "null" => Ex::Is(V::Null),
                "undefined" => Ex::Is(V::None),
                "function" => {
                    let name = if let Tok::Name(_) = self.list[self.at] { Some(self.name()?) } else { None };
                    let f = self.function(name)?;
                    let new = &mut self.tree.funs[f as usize];
                    new.inner = new.name.is_some();
                    Ex::Fun(f)
                }
                "new" | "this" | "delete" | "void" => return missing(&*n),
                _ => {
                    self.wants_all |= &*n == "arguments";
                    Ex::Name(n)
                }
            },
            t => return wrong(format!("{} where a value is expected", t.show())),
        };
        self.node(e)
    }
}

fn number(n: f64) -> String {
    if n.is_infinite() {
        if n > 0. { "Infinity" } else { "-Infinity" }.into()
    } else {
        format!("{n}")
    }
}

fn str(s: impl AsRef<str>) -> V {
    V::Str(s.as_ref().into())
}

fn read_number(s: &str) -> f64 {
    let s = s.trim();
    match s.strip_prefix("0x") {
        _ if s.is_empty() => 0.,
        Some(h) => u64::from_str_radix(h, 16).map_or(f64::NAN, |v| v as f64),
        None if s.contains(|c: char| c.is_alphabetic() && c != 'e' && c != 'E') => f64::NAN,
        None => s.parse().unwrap_or(f64::NAN),
    }
}

fn whole(n: f64) -> i32 {
    if n.is_finite() {
        n.trunc().rem_euclid(4_294_967_296.) as u32 as i32
    } else {
        0
    }
}

impl V {
    fn yes(&self) -> bool {
        match self {
            V::None | V::Null => false,
            V::Bool(b) => *b,
            V::Num(n) => *n != 0. && !n.is_nan(),
            V::Str(s) => !s.is_empty(),
            _ => true,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            V::None => "undefined",
            V::Bool(_) => "boolean",
            V::Num(_) => "number",
            V::Str(_) => "string",
            V::Fun(_) | V::Own(_) | V::Method(_) => "function",
            V::Null | V::List(_) | V::Map(_) => "object",
        }
    }
}

const OWN: &[&str] = &[
    "isPlainHostName",
    "dnsDomainIs",
    "localHostOrDomainIs",
    "isResolvable",
    "isResolvableEx",
    "dnsResolve",
    "dnsResolveEx",
    "myIpAddress",
    "myIpAddressEx",
    "dnsDomainLevels",
    "isInNet",
    "isInNetEx",
    "shExpMatch",
    "getClientVersion",
    "alert",
    "weekdayRange",
    "dateRange",
    "timeRange",
    "parseInt",
    "parseFloat",
    "Number",
    "String",
    "Boolean",
    "isNaN",
];

const OTHERS: &[&str] = &[
    "Date",
    "Math",
    "RegExp",
    "Array",
    "Object",
    "JSON",
    "Error",
    "Function",
    "eval",
    "isFinite",
    "encodeURIComponent",
    "decodeURIComponent",
];

const OF_TEXT: &[&str] = &[
    "toLowerCase",
    "toUpperCase",
    "toString",
    "valueOf",
    "trim",
    "charAt",
    "charCodeAt",
    "indexOf",
    "lastIndexOf",
    "includes",
    "startsWith",
    "endsWith",
    "substring",
    "slice",
    "substr",
    "split",
    "replace",
    "concat",
];

const OF_LIST: &[&str] = &["push", "pop", "join", "toString", "sort", "indexOf", "includes", "concat", "slice"];
const NOT_BUILT: &[&str] = &[
    "match",
    "search",
    "replaceAll",
    "normalize",
    "localeCompare",
    "padStart",
    "padEnd",
    "repeat",
    "at",
    "codePointAt",
    "trimStart",
    "trimEnd",
    "reverse",
    "shift",
    "unshift",
    "splice",
    "map",
    "filter",
    "forEach",
    "some",
    "every",
    "find",
    "findIndex",
    "reduce",
    "lastIndexOf",
    "toFixed",
    "hasOwnProperty",
    "call",
    "apply",
    "bind",
    "keys",
    "constructor",
    "prototype",
];

struct Run<'a, 'p> {
    pc: Pc<'p>,
    purse: Purse,
    tree: &'a Tree,
    lists: Vec<Vec<V>>,
    maps: Vec<BTreeMap<Rc<str>, V>>,
    funs: Vec<(u32, u32)>,
    methods: Vec<(V, &'static str)>,
    scopes: Vec<Scope>,
    known: BTreeMap<String, Option<Ipv4Addr>>,
}

impl Run<'_, '_> {
    fn last(&mut self, r: Do<V>) -> R<V> {
        match r {
            Ok(v) | Err(End::Return(v)) => Ok(v),
            Err(End::Bad(b)) => Err(b),
            Err(End::Throw(v)) => wrong(&*self.text(&v)?),
            Err(End::Break | End::Next) => wrong("a break or continue outside of a loop"),
        }
    }

    fn new_text(&mut self, s: &str) -> R<V> {
        self.purse.text(s.len())?;
        Ok(str(s))
    }

    fn new_list(&mut self, l: Vec<V>) -> R<V> {
        self.purse.make(VALUE)?;
        self.lists.push(l);
        Ok(V::List(self.lists.len() as u32 - 1))
    }

    fn own(&mut self, scope: u32, name: &Rc<str>, v: V) -> R<()> {
        self.purse.pay(name.len())?;
        self.purse.make(ENTRY)?;
        self.scopes[scope as usize].own.insert(name.clone(), v);
        Ok(())
    }

    fn text(&mut self, v: &V) -> R<Rc<str>> {
        Ok(match v {
            V::Str(s) => s.clone(),
            V::List(l) => {
                let mut out = String::new();
                self.join(*l, ",", &mut vec![], &mut out)?;
                self.purse.text(out.len())?;
                out.into()
            }
            v => {
                let s = match v {
                    V::None => "undefined".into(),
                    V::Null => "null".into(),
                    V::Bool(b) => b.to_string(),
                    V::Num(n) => number(*n),
                    V::Map(_) => "[object Object]".into(),
                    _ => String::from("function"),
                };
                self.purse.text(s.len())?;
                s.into()
            }
        })
    }

    /// Joins the elements of a list. A list inside itself yields nothing, as in browsers.
    fn join(&mut self, l: u32, by: &str, inside: &mut Vec<u32>, out: &mut String) -> R<()> {
        self.purse.pay(4 * inside.len())?;
        if inside.contains(&l) {
            return Ok(());
        }
        self.purse.enter()?;
        inside.push(l);
        for i in 0..self.lists[l as usize].len() {
            self.purse.step()?;
            if i > 0 {
                self.append(out, by)?
            }
            match self.lists[l as usize][i].clone() {
                V::None | V::Null => {}
                V::List(k) => self.join(k, ",", inside, out)?,
                v => {
                    let t = self.text(&v)?;
                    self.append(out, &t)?
                }
            }
        }
        inside.pop();
        self.purse.deep -= 1;
        Ok(())
    }

    fn append(&mut self, out: &mut String, t: &str) -> R<()> {
        if out.len() + t.len() > TEXT {
            return missing("a string of more than one million characters");
        }
        self.purse.make(t.len())?;
        out.push_str(t);
        Ok(())
    }

    fn number(&mut self, v: &V) -> R<f64> {
        Ok(match v {
            V::Null => 0.,
            V::Bool(b) => *b as u32 as f64,
            V::Num(n) => *n,
            V::Str(_) | V::List(_) => {
                let t = self.text(v)?;
                self.purse.pay(t.len())?;
                read_number(&t)
            }
            _ => f64::NAN,
        })
    }

    fn same(&mut self, a: &V, b: &V) -> R<bool> {
        Ok(match (a, b) {
            (V::None, V::None) | (V::Null, V::Null) => true,
            (V::Bool(a), V::Bool(b)) => a == b,
            (V::Num(a), V::Num(b)) => a == b,
            (V::Str(a), V::Str(b)) => {
                self.purse.pay(if a.len() == b.len() { a.len() } else { 0 })?;
                a == b
            }
            (V::List(a), V::List(b)) | (V::Map(a), V::Map(b)) | (V::Fun(a), V::Fun(b)) => a == b,
            _ => false,
        })
    }

    fn like(&mut self, a: &V, b: &V) -> R<bool> {
        Ok(match (a, b) {
            (V::None | V::Null, V::None | V::Null) => true,
            (V::None | V::Null, _) | (_, V::None | V::Null) => false,
            (V::Str(_), V::Str(_)) => self.same(a, b)?,
            (V::Str(_), V::List(_)) | (V::List(_), V::Str(_)) => {
                let (a, b) = (self.text(a)?, self.text(b)?);
                self.same(&V::Str(a), &V::Str(b))?
            }
            (V::Bool(_) | V::Num(_), V::Bool(_) | V::Num(_) | V::Str(_) | V::List(_))
            | (V::Str(_) | V::List(_), V::Bool(_) | V::Num(_)) => self.number(a)? == self.number(b)?,
            _ => self.same(a, b)?,
        })
    }

    fn two(&mut self, op: &str, a: V, b: V) -> R<V> {
        let plain = |v: &V| matches!(v, V::Num(_) | V::Bool(_) | V::Null | V::None);
        Ok(match op {
            "," => b,
            "==" => V::Bool(self.like(&a, &b)?),
            "!=" => V::Bool(!self.like(&a, &b)?),
            "===" => V::Bool(self.same(&a, &b)?),
            "!==" => V::Bool(!self.same(&a, &b)?),
            "+" if !plain(&a) || !plain(&b) => {
                let (a, b) = (self.text(&a)?, self.text(&b)?);
                self.purse.text(a.len() + b.len())?;
                V::Str(format!("{a}{b}").into())
            }
            "<" | ">" | "<=" | ">=" => {
                let (a, b) = if op.starts_with('>') { (b, a) } else { (a, b) };
                V::Bool(if let (V::Str(a), V::Str(b)) = (&a, &b) {
                    self.purse.pay(a.len().min(b.len()))?;
                    if op.len() == 2 {
                        a <= b
                    } else {
                        a < b
                    }
                } else {
                    let (a, b) = (self.number(&a)?, self.number(&b)?);
                    if op.len() == 2 {
                        a <= b
                    } else {
                        a < b
                    }
                })
            }
            "in" => {
                let k = self.text(&a)?;
                V::Bool(match &b {
                    V::Map(m) => {
                        self.purse.pay(k.len())?;
                        self.maps[*m as usize].contains_key(&k)
                    }
                    V::List(l) => (0. ..self.lists[*l as usize].len() as f64).contains(&self.number(&a)?),
                    _ => return wrong("in without an object"),
                })
            }
            _ => {
                let (a, b) = (self.number(&a)?, self.number(&b)?);
                let (x, y) = (whole(a), whole(b));
                V::Num(match op {
                    "+" => a + b,
                    "-" => a - b,
                    "*" => a * b,
                    "/" => a / b,
                    "%" => a % b,
                    "&" => (x & y) as f64,
                    "|" => (x | y) as f64,
                    "^" => (x ^ y) as f64,
                    "<<" => x.wrapping_shl(y as u32) as f64,
                    ">>" => x.wrapping_shr(y as u32) as f64,
                    ">>>" => (x as u32).wrapping_shr(y as u32) as f64,
                    o => return missing(format!("the operator {o}")),
                })
            }
        })
    }

    fn block(&mut self, all: &[S], scope: u32) -> Do<()> {
        // function declarations are hoisted
        let tree = self.tree;
        for s in all {
            if let St::Fun(f) = &tree.st[*s as usize] {
                let v = self.function(*f, scope)?;
                self.own(scope, tree.funs[*f as usize].name.as_ref().unwrap(), v)?
            }
        }
        all.iter().try_for_each(|s| self.run(*s, scope))
    }

    fn function(&mut self, f: u32, scope: u32) -> R<V> {
        self.purse.make(size_of::<(u32, u32)>())?;
        self.funs.push((f, scope));
        Ok(V::Fun(self.funs.len() as u32 - 1))
    }

    fn run(&mut self, s: S, scope: u32) -> Do<()> {
        self.purse.step()?;
        self.purse.enter()?;
        let r = self.one_statement(s, scope);
        self.purse.deep -= 1;
        r
    }

    fn one_statement(&mut self, s: S, scope: u32) -> Do<()> {
        let tree = self.tree;
        match &tree.st[s as usize] {
            St::Fun(_) => {}
            St::Ex(e) => _ = self.value(*e, scope)?,
            St::Var(all) => {
                for (n, e) in all {
                    let x = match e {
                        Some(e) => self.value(*e, scope)?,
                        None if self.scopes[scope as usize].own.contains_key(n) => continue,
                        None => V::None,
                    };
                    self.own(scope, n, x)?
                }
            }
            St::If(all, no) => {
                for (c, yes) in all {
                    if self.value(*c, scope)?.yes() {
                        return self.run(*yes, scope);
                    }
                }
                if let Some(no) = no {
                    self.run(*no, scope)?
                }
            }
            St::For(first, c, next, body, late) => {
                if let Some(f) = first {
                    self.run(*f, scope)?
                }
                let mut late = *late;
                loop {
                    let go =
                        std::mem::take(&mut late) || c.map_or(Ok(true), |c| self.value(c, scope).map(|x| x.yes()))?;
                    if !go || !self.turn(*body, scope)? {
                        break;
                    }
                    if let Some(n) = next {
                        self.value(*n, scope)?;
                    }
                }
            }
            St::Each(n, all, body, of) => {
                let all: Vec<V> = match self.value(*all, scope)? {
                    V::List(l) => {
                        let l = l as usize;
                        self.purse.make(VALUE * self.lists[l].len())?;
                        if *of {
                            self.lists[l].clone()
                        } else {
                            (0..self.lists[l].len()).map(|i| self.new_text(&i.to_string())).collect::<R<_>>()?
                        }
                    }
                    V::Map(m) if !*of => {
                        self.purse.make(VALUE * self.maps[m as usize].len())?;
                        self.maps[m as usize].keys().cloned().map(V::Str).collect()
                    }
                    V::Str(s) if *of => {
                        self.purse.make((VALUE + 24) * s.len())?;
                        s.chars().map(|c| str(c.encode_utf8(&mut [0; 4]))).collect()
                    }
                    _ => vec![],
                };
                for x in all {
                    self.put(n, x, scope)?;
                    if !self.turn(*body, scope)? {
                        break;
                    }
                }
            }
            St::Switch(x, all) => {
                let x = self.value(*x, scope)?;
                let mut from = None;
                for (i, (c, _)) in all.iter().enumerate() {
                    if let Some(c) = c {
                        let c = self.value(*c, scope)?;
                        if self.same(&c, &x)? {
                            from = Some(i);
                            break;
                        }
                    }
                }
                let from = from.or(all.iter().position(|c| c.0.is_none())).unwrap_or(all.len());
                for (_, body) in &all[from..] {
                    match self.block(body, scope) {
                        Err(End::Break) => break,
                        r => r?,
                    }
                }
            }
            St::Return(e) => {
                let x = e.map_or(Ok(V::None), |e| self.value(e, scope))?;
                return Err(End::Return(x));
            }
            St::Break => return Err(End::Break),
            St::Next => return Err(End::Next),
            St::Block(all) => self.block(all, scope)?,
            St::Throw(e) => {
                let x = self.value(*e, scope)?;
                return Err(End::Throw(x));
            }
            St::Try(body, caught, last) => {
                let mut r = self.block(body, scope);
                if let Some((name, body)) = caught {
                    let e = match r {
                        Err(End::Throw(v)) => Ok(v),
                        Err(End::Bad(Bad::Wrong(e))) => {
                            let e = self.new_text(&e)?;
                            self.purse.make(2 * ENTRY)?;
                            self.maps.push([("message".into(), e.clone()), ("description".into(), e)].into());
                            Ok(V::Map(self.maps.len() as u32 - 1))
                        }
                        r => Err(r),
                    };
                    r = match e {
                        Ok(e) => {
                            if let Some(n) = name {
                                self.own(scope, n, e)?
                            }
                            self.block(body, scope)
                        }
                        Err(r) => r,
                    }
                }
                if !matches!(r, Err(End::Bad(Bad::Missing(_)))) {
                    self.block(last, scope)?
                }
                r?
            }
        }
        Ok(())
    }

    fn turn(&mut self, body: S, scope: u32) -> Do<bool> {
        match self.run(body, scope) {
            Err(End::Break) => Ok(false),
            Ok(()) | Err(End::Next) => Ok(true),
            Err(e) => Err(e),
        }
    }

    fn home(&mut self, n: &str, scope: u32) -> R<u32> {
        let mut at = scope;
        loop {
            self.purse.pay(n.len() + 4)?;
            let s = &self.scopes[at as usize];
            match s.outer {
                Some(o) if !s.own.contains_key(n) => at = o,
                _ => return Ok(at),
            }
        }
    }

    fn put(&mut self, n: &Rc<str>, x: V, scope: u32) -> R<()> {
        let at = self.home(n, scope)?;
        match self.scopes[at as usize].own.get_mut(n) {
            Some(old) => {
                *old = x;
                Ok(())
            }
            None => self.own(at, n, x),
        }
    }

    fn named(&mut self, n: &str, scope: u32) -> R<Option<V>> {
        let at = self.home(n, scope)?;
        if let Some(x) = self.scopes[at as usize].own.get(n) {
            return Ok(Some(x.clone()));
        }
        Ok(match n {
            "NaN" => Some(V::Num(f64::NAN)),
            "Infinity" => Some(V::Num(f64::INFINITY)),
            _ => OWN.iter().find(|o| **o == n).map(|o| V::Own(o)),
        })
    }

    fn value(&mut self, e: E, scope: u32) -> Do<V> {
        self.purse.step()?;
        self.purse.enter()?;
        let r = self.one_value(e, scope);
        self.purse.deep -= 1;
        r
    }

    fn values(&mut self, all: &[E], scope: u32) -> Do<Vec<V>> {
        self.purse.make(VALUE * all.len())?;
        all.iter().map(|e| self.value(*e, scope)).collect()
    }

    fn one_value(&mut self, e: E, scope: u32) -> Do<V> {
        let tree = self.tree;
        Ok(match &tree.ex[e as usize] {
            Ex::Is(x) => x.clone(),
            Ex::Name(n) => match self.named(n, scope)? {
                Some(x) => x,
                None if OTHERS.contains(&&**n) => missing(&**n)?,
                None => wrong(format!("{} is not defined", short(&**n)))?,
            },
            Ex::List(l) => {
                let l = self.values(l, scope)?;
                self.new_list(l)?
            }
            Ex::Map(l) => {
                let mut all = BTreeMap::new();
                for (k, e) in l {
                    self.purse.pay(k.len())?;
                    self.purse.make(ENTRY)?;
                    all.insert(k.clone(), self.value(*e, scope)?);
                }
                self.purse.make(ENTRY)?;
                self.maps.push(all);
                V::Map(self.maps.len() as u32 - 1)
            }
            Ex::Fun(f) => self.function(*f, scope)?,
            Ex::Of(o, k) => {
                let (o, k) = (self.value(*o, scope)?, self.value(*k, scope)?);
                self.of(&o, &k)?
            }
            Ex::Call(f, args) => {
                if let Ex::Of(o, k) = &tree.ex[*f as usize] {
                    let (o, k) = (self.value(*o, scope)?, self.value(*k, scope)?);
                    if let Some(name) = self.function_of(&o, &k)? {
                        let args = self.values(args, scope)?;
                        return Ok(self.method(&o, name, &args)?);
                    }
                    let f = self.of(&o, &k)?;
                    let args = self.values(args, scope)?;
                    return self.call(f, args);
                }
                let f = self.value(*f, scope)?;
                let args = self.values(args, scope)?;
                self.call(f, args)?
            }
            Ex::One("typeof", e) => match &tree.ex[*e as usize] {
                Ex::Name(n) => match self.named(n, scope)? {
                    Some(x) => str(x.kind()),
                    None if OTHERS.contains(&&**n) => missing(&**n)?,
                    None => str("undefined"),
                },
                _ => str(self.value(*e, scope)?.kind()),
            },
            Ex::One(op, e) => {
                let x = self.value(*e, scope)?;
                match *op {
                    "!" => V::Bool(!x.yes()),
                    "-" => V::Num(-self.number(&x)?),
                    "+" => V::Num(self.number(&x)?),
                    _ => V::Num(!whole(self.number(&x)?) as f64),
                }
            }
            // evaluated in a loop, because scripts contain long operator chains
            Ex::Two(..) => {
                let (mut row, mut first) = (vec![], e);
                while let Ex::Two(op, a, b) = &tree.ex[first as usize] {
                    self.purse.step()?;
                    row.push((*op, *b));
                    first = *a
                }
                let mut x = self.value(first, scope)?;
                for (op, b) in row.into_iter().rev() {
                    if op == "&&" && !x.yes() || op == "||" && x.yes() {
                        continue;
                    }
                    let b = self.value(b, scope)?;
                    x = if matches!(op, "&&" | "||") { b } else { self.two(op, x, b)? }
                }
                x
            }
            Ex::If(c, yes, no) => {
                let c = self.value(*c, scope)?.yes();
                self.value(if c { *yes } else { *no }, scope)?
            }
            Ex::Set(to, how, e, old) => {
                let place = match &tree.ex[*to as usize] {
                    Ex::Name(n) => Err(n),
                    Ex::Of(o, k) => Ok((self.value(*o, scope)?, self.value(*k, scope)?)),
                    _ => wrong("a value where a name is expected")?,
                };
                let before = match &place {
                    _ if how.is_empty() => V::None,
                    Err(_) => self.value(*to, scope)?,
                    Ok((o, k)) => self.of(o, k)?,
                };
                let new = self.value(*e, scope)?;
                let before = if *old { V::Num(self.number(&before)?) } else { before };
                let new = if how.is_empty() { new } else { self.two(how, before.clone(), new)? };
                match place {
                    Err(n) => self.put(n, new.clone(), scope)?,
                    Ok((V::Map(m), k)) => {
                        let k = self.text(&k)?;
                        self.purse.pay(k.len())?;
                        self.purse.make(ENTRY)?;
                        self.maps[m as usize].insert(k, new.clone());
                    }
                    Ok((V::List(l), k)) => {
                        let i = self.number(&k)?;
                        if !(0. ..4e9).contains(&i) || i.fract() != 0. {
                            missing("a list with non-numeric indexes")?
                        }
                        let (l, i) = (l as usize, i as usize);
                        let more = (i + 1).saturating_sub(self.lists[l].len());
                        self.purse.make(more.saturating_mul(VALUE))?;
                        if more > 0 {
                            self.lists[l].resize(i + 1, V::None)
                        }
                        self.lists[l][i] = new.clone()
                    }
                    Ok((o, _)) => wrong(format!("a new property of {}", o.kind()))?,
                }
                if *old {
                    before
                } else {
                    new
                }
            }
        })
    }

    fn function_of(&mut self, o: &V, k: &V) -> R<Option<&'static str>> {
        let V::Str(k) = k else { return Ok(None) };
        let all = match o {
            V::Str(_) => OF_TEXT,
            V::List(_) => OF_LIST,
            V::Num(_) | V::Bool(_) => &["toString", "valueOf"],
            _ => return Ok(None),
        };
        let name = all.iter().find(|n| ***n == **k).copied();
        if name.is_none() && NOT_BUILT.contains(&&**k) {
            return missing(format!("{k} of a {}", if let V::List(_) = o { "list" } else { o.kind() }));
        }
        Ok(name)
    }

    fn of(&mut self, o: &V, k: &V) -> R<V> {
        if let Some(name) = self.function_of(o, k)? {
            self.purse.make(size_of::<(V, &str)>())?;
            self.methods.push((o.clone(), name));
            return Ok(V::Method(self.methods.len() as u32 - 1));
        }
        let place = |n: f64| if (0. ..4e9).contains(&n) && n.fract() == 0. { Some(n as usize) } else { None };
        Ok(match o {
            V::Map(m) => {
                let k = self.text(k)?;
                self.purse.pay(k.len())?;
                self.maps[*m as usize].get(&k).cloned().unwrap_or(V::None)
            }
            V::None | V::Null => {
                let (k, o) = (self.text(k)?, self.text(o)?);
                return wrong(format!("{} of {o}", short(&*k)));
            }
            V::Str(s) => match k {
                V::Str(k) if &**k == "length" => {
                    self.purse.pay(s.len())?;
                    V::Num(s.encode_utf16().count() as f64)
                }
                k => {
                    let i = place(self.number(k)?);
                    self.purse.pay(s.len())?;
                    match i.and_then(|i| s.chars().nth(i)) {
                        Some(c) => self.new_text(c.encode_utf8(&mut [0; 4]))?,
                        None => V::None,
                    }
                }
            },
            V::List(l) => match k {
                V::Str(k) if &**k == "length" => V::Num(self.lists[*l as usize].len() as f64),
                k => {
                    let i = place(self.number(k)?);
                    i.and_then(|i| self.lists[*l as usize].get(i)).cloned().unwrap_or(V::None)
                }
            },
            _ => V::None,
        })
    }

    fn call(&mut self, f: V, args: Vec<V>) -> Do<V> {
        self.purse.step()?;
        match f {
            V::Fun(me) => {
                let (f, outer) = self.funs[me as usize];
                let tree = self.tree;
                let f = &tree.funs[f as usize];
                self.purse.make(size_of::<Scope>())?;
                self.scopes.push(Scope { own: BTreeMap::new(), outer: Some(outer) });
                let scope = self.scopes.len() as u32 - 1;
                if let Some(n) = f.name.as_ref().filter(|_| f.inner) {
                    self.own(scope, n, V::Fun(me))?
                }
                if f.all {
                    self.purse.make(VALUE * args.len())?;
                    let all = self.new_list(args.clone())?;
                    self.own(scope, &"arguments".into(), all)?
                }
                let mut args = args.into_iter();
                for n in &f.args {
                    self.own(scope, n, args.next().unwrap_or(V::None))?
                }
                match self.block(&f.body, scope) {
                    Ok(()) => Ok(V::None),
                    Err(End::Return(x)) => Ok(x),
                    Err(e) => Err(e),
                }
            }
            V::Own(n) => Ok(self.given(n, &args)?),
            V::Method(k) => {
                let (o, name) = self.methods[k as usize].clone();
                Ok(self.method(&o, name, &args)?)
            }
            v => Ok(wrong(format!("a call of {}, which is not a function", v.kind()))?),
        }
    }

    fn resolve(&mut self, name: &str) -> R<Option<Ipv4Addr>> {
        self.purse.pay(name.len())?;
        if let Ok(ip) = name.parse() {
            return Ok(Some(ip));
        }
        if name.is_empty() || name.len() > 255 {
            return Ok(None);
        }
        if let Some(ip) = self.known.get(name) {
            return Ok(*ip);
        }
        self.purse.pay(LOOKUP)?;
        let ip = (self.pc.lookup)(name);
        self.known.insert(name.into(), ip);
        Ok(ip)
    }

    fn argument(&mut self, a: &[V], i: usize) -> R<Rc<str>> {
        self.text(a.get(i).unwrap_or(&V::None))
    }

    fn given(&mut self, name: &str, a: &[V]) -> R<V> {
        let first = self.argument(a, 0)?;
        self.purse.pay(first.len())?;
        Ok(match name {
            "isPlainHostName" => V::Bool(!first.contains('.')),
            "dnsDomainIs" => V::Bool(first.ends_with(&*self.argument(a, 1)?)),
            "localHostOrDomainIs" => {
                let full = self.argument(a, 1)?;
                self.purse.pay(full.len())?;
                V::Bool(first == full || !first.contains('.') && full.split('.').next() == Some(&first))
            }
            "isResolvable" | "isResolvableEx" => V::Bool(self.resolve(&first)?.is_some()),
            "dnsResolve" | "dnsResolveEx" => match self.resolve(&first)? {
                Some(ip) => self.new_text(&ip.to_string())?,
                None => V::Bool(false),
            },
            "myIpAddress" | "myIpAddressEx" => self.new_text(&self.pc.ip.to_string())?,
            "dnsDomainLevels" => V::Num(first.matches('.').count() as f64),
            "isInNet" => {
                let (net, mask) = (self.argument(a, 1)?.parse::<Ipv4Addr>(), self.argument(a, 2)?.parse::<Ipv4Addr>());
                match (self.resolve(&first)?, net, mask) {
                    (Some(i), Ok(n), Ok(m)) => V::Bool(u32::from(i) & u32::from(m) == u32::from(n) & u32::from(m)),
                    _ => V::Bool(false),
                }
            }
            "isInNetEx" => {
                let all = self.argument(a, 1)?;
                self.purse.pay(all.len())?;
                let (net, bits) = all.split_once('/').unwrap_or((&all, "32"));
                match (self.resolve(&first)?, net.parse::<Ipv4Addr>(), bits.parse::<u32>()) {
                    (Some(i), Ok(n), Ok(b @ 1..=32)) => V::Bool((u32::from(i) ^ u32::from(n)) >> (32 - b) == 0),
                    _ => V::Bool(false),
                }
            }
            "shExpMatch" => {
                let pattern = self.argument(a, 1)?;
                V::Bool(self.fits(&pattern, &first)?)
            }
            "getClientVersion" => str("1.0"),
            "alert" => V::None,
            "weekdayRange" => {
                const DAYS: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
                let today = self.pc.weekday;
                let mut days = vec![];
                for i in 0..a.len().min(4) {
                    let d = self.argument(a, i)?;
                    if i == a.len() - 1 && &*d == "GMT" {
                        break;
                    }
                    let Some(d) = DAYS.iter().position(|x| **x == *d) else { return Ok(V::Bool(false)) };
                    days.push(d)
                }
                V::Bool(match days[..] {
                    [d] => today == d,
                    [from, to] if from <= to => (from..=to).contains(&today),
                    [from, to] => today >= from || today <= to,
                    _ => false,
                })
            }
            // Windows returns false for both
            "dateRange" | "timeRange" => V::Bool(false),
            "parseInt" => {
                let base = match a.get(1) {
                    Some(b) => whole(self.number(b)?),
                    None => 0,
                };
                let t = first.trim();
                let (minus, t) = t.strip_prefix('-').map_or((false, t), |t| (true, t));
                let (t, base) = match (t.strip_prefix("0x"), base) {
                    (Some(t), 0 | 16) => (t, 16),
                    (_, 0) => (t, 10),
                    (_, b @ 2..=36) => (t, b as u32),
                    _ => return Ok(V::Num(f64::NAN)),
                };
                let mut n = None;
                for d in t.chars().map_while(|c| c.to_digit(base)) {
                    n = Some(n.unwrap_or(0.) * base as f64 + d as f64)
                }
                V::Num(n.map_or(f64::NAN, |n: f64| if minus { -n } else { n }))
            }
            "parseFloat" | "Number" => V::Num(self.number(a.first().unwrap_or(&V::Num(0.)))?),
            "String" => {
                if a.is_empty() {
                    str("")
                } else {
                    V::Str(first)
                }
            }
            "Boolean" => V::Bool(a.first().is_some_and(|v| v.yes())),
            "isNaN" => V::Bool(self.number(a.first().unwrap_or(&V::None))?.is_nan()),
            n => return missing(format!("a call of {n}")),
        })
    }

    fn fits(&mut self, pattern: &str, s: &str) -> R<bool> {
        self.purse.pay(4 * (pattern.len() + s.len()))?;
        let (p, s): (Vec<char>, Vec<char>) = (pattern.chars().collect(), s.chars().collect());
        // where to resume on a mismatch: after the last star, one character further
        let (mut i, mut k, mut star) = (0, 0, None);
        while k < s.len() {
            self.purse.pay(1)?;
            if p.get(i) == Some(&'*') {
                i += 1;
                star = Some((i, k))
            } else if p.get(i).is_some_and(|c| *c == '?' || *c == s[k]) {
                (i, k) = (i + 1, k + 1)
            } else if let Some((at, from)) = star {
                (i, k) = (at, from + 1);
                star = Some((at, from + 1))
            } else {
                return Ok(false);
            }
        }
        Ok(p[i..].iter().all(|c| *c == '*'))
    }

    fn place(&mut self, a: &[V], i: usize, len: usize, or: usize, back: bool) -> R<usize> {
        let n = match a.get(i) {
            None | Some(V::None) => return Ok(or),
            Some(v) => self.number(v)?,
        };
        let n = if n.is_nan() { 0. } else { n };
        Ok((if n < 0. && back { len as f64 + n } else { n }).clamp(0., len as f64) as usize)
    }

    fn method(&mut self, o: &V, name: &'static str, a: &[V]) -> R<V> {
        self.purse.step()?;
        match o {
            V::Str(s) => self.of_text(s, name, a),
            V::List(l) => self.of_list(*l as usize, name, a),
            o if name == "toString" && a.is_empty() => Ok(V::Str(self.text(o)?)),
            o if name == "valueOf" => Ok(o.clone()),
            o => missing(format!("{name} of a {}", o.kind())),
        }
    }

    fn of_text(&mut self, s: &Rc<str>, name: &str, a: &[V]) -> R<V> {
        self.purse.pay(s.len())?;
        let part = |r: &mut Self, from: usize, to: usize| {
            let at = |n: usize| s.char_indices().nth(n).map_or(s.len(), |x| x.0);
            let from = at(from.min(to));
            r.purse.pay(s.len())?;
            r.new_text(&s[from..at(to).max(from)])
        };
        let find = |hit: Option<usize>| V::Num(hit.map_or(-1., |b| s[..b].chars().count() as f64));
        let len = || s.chars().count();
        Ok(match name {
            "toString" | "valueOf" => V::Str(s.clone()),
            "toLowerCase" => {
                self.purse.make(3 * s.len())?;
                str(s.to_lowercase())
            }
            "toUpperCase" => {
                self.purse.make(3 * s.len())?;
                str(s.to_uppercase())
            }
            "trim" => self.new_text(s.trim())?,
            "charAt" | "charCodeAt" => {
                let i = a.first().map_or(Ok(0.), |v| self.number(v))?;
                let c = if (0. ..4e9).contains(&i) { s.chars().nth(i as usize) } else { None };
                match (name, c) {
                    ("charAt", Some(c)) => self.new_text(c.encode_utf8(&mut [0; 4]))?,
                    ("charAt", None) => str(""),
                    (_, c) => V::Num(c.map_or(f64::NAN, |c| c as u32 as f64)),
                }
            }
            "indexOf" | "lastIndexOf" | "includes" | "startsWith" | "endsWith" => {
                let t = self.argument(a, 0)?;
                self.purse.pay(t.len())?;
                match name {
                    "indexOf" => {
                        let from = self.place(a, 1, len(), 0, false)?;
                        let from = s.char_indices().nth(from).map_or(s.len(), |x| x.0);
                        find(s[from..].find(&*t).map(|i| i + from))
                    }
                    "lastIndexOf" => find(s.rfind(&*t)),
                    "includes" => V::Bool(s.contains(&*t)),
                    "startsWith" => V::Bool(s.starts_with(&*t)),
                    _ => V::Bool(s.ends_with(&*t)),
                }
            }
            "substring" => {
                let n = len();
                let (x, y) = (self.place(a, 0, n, 0, false)?, self.place(a, 1, n, n, false)?);
                part(self, x.min(y), x.max(y))?
            }
            "slice" => {
                let n = len();
                let (x, y) = (self.place(a, 0, n, 0, true)?, self.place(a, 1, n, n, true)?);
                part(self, x, y)?
            }
            "substr" => {
                let n = len();
                let from = self.place(a, 0, n, 0, true)?;
                let long = self.place(a, 1, n, n, false)?;
                part(self, from, (from + long).min(n))?
            }
            "split" => {
                let mut all = vec![];
                if matches!(a.first(), None | Some(V::None)) {
                    self.purse.make(VALUE)?;
                    all.push(V::Str(s.clone()))
                } else {
                    let by = self.argument(a, 0)?;
                    self.purse.pay(by.len())?;
                    let mut left = &**s;
                    while !(by.is_empty() && left.is_empty()) {
                        self.purse.make(VALUE)?;
                        let end =
                            if by.is_empty() { left.chars().next().map(|c| c.len_utf8()) } else { left.find(&*by) };
                        all.push(self.new_text(&left[..end.unwrap_or(left.len())])?);
                        let Some(end) = end else { break };
                        left = &left[end + by.len()..]
                    }
                }
                self.new_list(all)?
            }
            "replace" => {
                let from = self.argument(a, 0)?;
                if let Some(V::Fun(_)) = a.get(1) {
                    return missing("replace with a function");
                }
                let to = self.argument(a, 1)?;
                self.purse.pay(from.len())?;
                self.purse.text(s.len() + to.len())?;
                str(s.replacen(&*from, &to, 1))
            }
            "concat" => {
                let mut out = String::new();
                self.append(&mut out, s)?;
                for v in a {
                    let t = self.text(v)?;
                    self.append(&mut out, &t)?
                }
                self.new_text(&out)?
            }
            n => return missing(format!("{n} of a string")),
        })
    }

    fn of_list(&mut self, l: usize, name: &str, a: &[V]) -> R<V> {
        let len = self.lists[l].len();
        Ok(match name {
            "push" => {
                self.purse.make(VALUE * a.len())?;
                self.lists[l].extend(a.iter().cloned());
                V::Num(self.lists[l].len() as f64)
            }
            "pop" => self.lists[l].pop().unwrap_or(V::None),
            "join" | "toString" => {
                let by = if name == "toString" || matches!(a.first(), None | Some(V::None)) {
                    ",".into()
                } else {
                    self.argument(a, 0)?
                };
                let mut out = String::new();
                self.join(l as u32, &by, &mut vec![], &mut out)?;
                self.new_text(&out)?
            }
            "sort" => {
                if !matches!(a.first(), None | Some(V::None)) {
                    return missing("sort with a function");
                }
                self.purse.make(2 * VALUE * len)?;
                let mut all = vec![];
                let mut signs = 0;
                for v in self.lists[l].clone() {
                    let last = matches!(v, V::None);
                    let t = self.text(&v)?;
                    signs += t.len() + STEP;
                    all.push((last, t, v))
                }
                self.purse.pay(signs.saturating_mul(2 + len.max(1).ilog2() as usize))?;
                all.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.encode_utf16().cmp(b.1.encode_utf16())));
                self.lists[l] = all.into_iter().map(|x| x.2).collect();
                V::List(l as u32)
            }
            "indexOf" | "includes" => {
                let want = a.first().cloned().unwrap_or(V::None);
                let mut hit = None;
                for i in 0..len {
                    self.purse.pay(4)?;
                    let v = self.lists[l][i].clone();
                    if self.same(&v, &want)? {
                        hit = Some(i);
                        break;
                    }
                }
                if name == "includes" {
                    V::Bool(hit.is_some())
                } else {
                    V::Num(hit.map_or(-1., |i| i as f64))
                }
            }
            "concat" => {
                let long = |r: &Self, v: &V| if let V::List(k) = v { r.lists[*k as usize].len() } else { 1 };
                let n = a.iter().fold(len, |n, v| n.saturating_add(long(self, v)));
                self.purse.make(n.saturating_mul(VALUE))?;
                let mut all = self.lists[l].clone();
                for v in a {
                    match v {
                        V::List(k) => all.extend(self.lists[*k as usize].iter().cloned()),
                        v => all.push(v.clone()),
                    }
                }
                self.new_list(all)?
            }
            "slice" => {
                let (from, to) = (self.place(a, 0, len, 0, true)?, self.place(a, 1, len, len, true)?);
                let from = from.min(to);
                self.purse.make(VALUE * (to - from))?;
                let part = self.lists[l][from..to].to_vec();
                self.new_list(part)?
            }
            n => return missing(format!("{n} of a list")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(script: &str, host: &str) -> R<Option<String>> {
        let mut lookup = |n: &str| (n == "here.test").then_some(Ipv4Addr::new(10, 1, 2, 3));
        run(
            script,
            &format!("http://{host}/a/b?c"),
            host,
            Pc { lookup: &mut lookup, ip: Ipv4Addr::new(192, 168, 7, 9), weekday: 3 },
        )
    }

    fn body(b: &str) -> R<Option<String>> {
        ask(&format!("function FindProxyForURL(u, h) {{ {b} }}"), "h")
    }

    fn says(b: &str) -> String {
        body(b).map_or_else(|e| format!("{e:?}"), |s| s.unwrap_or_default())
    }

    fn is(value: &str) -> String {
        ask(&format!("function FindProxyForURL(url, host) {{ return '' + ({value}); }}"), "www.a.test")
            .map_or_else(|e| format!("{e:?}"), |s| s.unwrap())
    }

    fn too_much(b: &str) {
        let t = std::time::Instant::now();
        let r = body(b);
        let long = t.elapsed();
        assert!(matches!(r, Err(Bad::Missing(_))), "{b}: {:.200}", format!("{r:?}"));
        assert!(long.as_millis() < 3000, "{b}: {long:?}");
        println!("{long:?} {r:?} {b:.60}");
    }

    #[test]
    fn harm_list_inside_itself() {
        assert_eq!(says("var a = [1]; a.push(a); a.push(2); return '' + a"), "1,,2");
        assert_eq!(says("var a = [1]; a.push(a); return a.join('-')"), "1-");
        assert_eq!(says("var a = []; a.push(a); return a == '' ? 'same' : 'other'"), "same");
        assert_eq!(says("var a = [2, 1]; a.push(a); a.sort(); return 'x' + a.length"), "x3");
        assert_eq!(says("var a = [], b = [a, 1]; a.push(b); return '' + a + b"), ",1,1");
        assert_eq!(says("var m = {}; m.m = m; return '' + m.m.m"), "[object Object]");
    }

    #[test]
    fn harm_doubling() {
        too_much("var l = [1, 2, 3]; for (var i = 0; i < 40; i++) l = l.concat(l); return 'x'");
        too_much("var l = [1]; for (var i = 0; i < 40; i++) l = l.concat(l, l, l, l); return 'x'");
        too_much("var t = 'abc'; for (var i = 0; i < 40; i++) t += t; return t");
        too_much("var t = 'abc'; for (var i = 0; i < 40; i++) t = t.concat(t, t); return t");
        too_much("var t = 'abc'; for (var i = 0; i < 40; i++) t = [t, t].join(t); return t");
        too_much("var t = 'abc'; for (var i = 0; i < 40; i++) t = t.replace('b', t); return t");
        too_much("var l = [1]; for (var i = 0; i < 60; i++) l = [l, l]; return '' + l");
        too_much("var l = [1]; for (var i = 0; i < 60; i++) l = [l, l]; return l == '1' ? 'a' : 'b'");
        too_much("var a = []; a[3000000000] = 1; return 'x'");
        too_much("var all = []; for (var i = 0; i < 1000; i++) { var a = []; a[99999] = 1; all.push(a) } return 'x'");
    }

    #[test]
    fn harm_one_text_many_times() {
        let long = "var t = 'abcdefgh'; while (t.length < 1000000) t += t; ";
        assert_eq!(
            says("var t = 'abcdefgh'; while (t.length < 500000) t += t; return 'x' + (t.length > 500000)"),
            "xtrue"
        );
        for b in [
            "var l = []; for (var i = 0; i < 50000; i++) l.push(t); return l.join('')",
            "return t.concat(t, t, t, t, t, t, t, t)",
            "return t.replace('a', t + 'x')",
        ] {
            too_much(&format!("{}{b}", long.replace("1000000", "500000")))
        }
        for b in [
            "var l = []; for (var i = 0; i < 1000; i++) l.push(t.split('')); return 'x'",
            "var l = []; for (var i = 0; i < 1000; i++) l.push(t.substring(i)); return 'x'",
        ] {
            too_much(&format!("{}{b}", long.replace("1000000", "500000")))
        }
    }

    #[test]
    fn harm_much_work_in_a_step() {
        let long = "var t = 'abcdefgh'; while (t.length < 500000) t += t; var n = 0; for (var i = 0; i < 300000; i++) ";
        for b in [
            "t.toUpperCase()",
            "n += t.indexOf('x')",
            "n += t.length",
            "n += t == t + ''",
            "t.charAt(400000)",
            "t.split('x')",
            "shExpMatch(t, '*a*b*x')",
            "n += +t",
            "parseInt(t)",
            "dnsDomainIs(t, 'x')",
            "isInNet(t, t, t)",
            "[t, t].sort()",
            "[t].indexOf('x')",
            "t < t",
            "t.lastIndexOf('x')",
            "({}[t])",
            "dnsResolve('a' + i + '.test')",
            "t.trim()",
        ] {
            too_much(&format!("{long}{b}; return 'x' + n"))
        }
        too_much("var p = '', s = ''; for (var i = 0; i < 300000; i++) { s += 'a'; p += 'a' } return 'x' + shExpMatch(s, '*' + p + 'b*' + p)");
        too_much("var l = []; for (var i = 0; i < 100000; i++) l.push(i); for (var i = 0; i < 100000; i++) l.sort(); return 'x'");
        too_much("while (true) {}");
        too_much("for (;;) try { nobody() } catch (e) { }");
    }

    #[test]
    fn harm_deep_values() {
        for b in [
            "var a = 1; for (var i = 0; i < 200000; i++) a = [a]; return 'x'",
            "var a = 1; for (var i = 0; i < 200000; i++) a = {a: a}; return 'x'",
            "var f = null; for (var i = 0; i < 200000; i++) f = (function (g) { return function () { return g } })(f); return 'x'",
            "var f = 'a'.trim; for (var i = 0; i < 200000; i++) f = [f].join; return 'x'",
        ] {
            let r = body(b);
            assert!(matches!(&r, Err(Bad::Missing(_))) || r == Ok(Some("x".into())), "{b}: {r:?}")
        }
        assert_eq!(says("var a = 1; for (var i = 0; i < 20000; i++) a = [a]; return 'x'"), "x");
        assert_eq!(says("var a = 1; for (var i = 0; i < 1000; i++) a = [a]; return 'x' + a"), "x1");
        too_much("var a = 1; for (var i = 0; i < 20000; i++) a = [a]; return 'x' + a");
        too_much("return FindProxyForURL(u, h)");
        assert_eq!(says("return (function f(n) { return n ? f(n - 1) : 'deep' })(200)"), "deep");
    }

    #[test]
    fn harm_nothing_is_left() {
        let t: Rc<str> = "kept".into();
        let mut pc = |_: &str| None;
        let purse = Purse { work: WORK, room: MEMORY, deep: 0 };
        let mut tree = Tree::default();
        tree.ex.push(Ex::Is(V::Str(t.clone())));
        tree.st.push(St::Ex(0));
        tree.funs.push(Fun { name: Some("f".into()), args: vec![], body: vec![0], all: true, inner: true });
        tree.st.push(St::Fun(0));
        let pc = Pc { lookup: &mut pc, ip: Ipv4Addr::LOCALHOST, weekday: 0 };
        let top = Scope { own: BTreeMap::new(), outer: None };
        let mut r = Run {
            pc,
            purse,
            tree: &tree,
            lists: vec![],
            maps: vec![],
            funs: vec![],
            methods: vec![],
            scopes: vec![top],
            known: BTreeMap::new(),
        };
        assert!(r.block(&[1, 0], 0).is_ok());
        r.own(0, &"t".into(), V::Str(t.clone())).unwrap();
        assert!(r.call(V::Fun(0), vec![V::Str(t.clone())]).is_ok());
        assert!(Rc::strong_count(&t) > 3);
        drop(r);
        drop(tree);
        assert_eq!(Rc::strong_count(&t), 1);
    }

    #[test]
    fn harm_deep_scripts() {
        let row = |first: &str| format!("({first}{})", " + 1".repeat(3000));
        let mut e = "1".to_string();
        for _ in 0..40 {
            e = row(&e)
        }
        assert_eq!(says(&format!("return 'x' + {e}")), "x120001");
        for (open, close) in [
            ("(", ")"),
            ("[", "]"),
            ("{a: ", "}"),
            ("!", ""),
            ("- ", ""),
            ("f(", ")"),
            ("1 ? 1 : ", ""),
            ("a = ", ""),
            ("function () { return ", "}"),
            ("typeof ", ""),
            ("1 + (", ")"),
        ] {
            for n in [300, 5000, 100_000] {
                let r = body(&format!("return {}1{}", open.repeat(n), close.repeat(n)));
                assert!(r.is_err() || n == 300, "{open} {n}")
            }
        }
        for s in
            ["if (h) ", "{ ", "while (h) ", "try { ", "for (;;) ", "do ", "switch (h) { case 1: ", "function f() { "]
        {
            assert!(body(&s.repeat(100_000)).is_err(), "{s}")
        }
        assert_eq!(says(&format!("if (h == 1) {{}} {} else return 'x'", "else if (h == 2) {} ".repeat(3000))), "x");
        assert_eq!(says(&format!("return {} 'x'", "h == 'a' || ".repeat(5000))), "x");
        assert!(matches!(body(&format!("return h{}", ".a".repeat(100_000))), Err(_)));
        assert!(matches!(body(&";".repeat(3_000_000)), Err(Bad::Missing(_))));
        assert!(matches!(body(&"var a = 'b'; ".repeat(300_000)), Err(Bad::Missing(_))));
    }

    #[test]
    fn usual_scripts() {
        let s = "var p = 'PROXY p:80', direct = \"DIRECT\"; /* a list */ var near = ['a.test', 'b.test'];
            function FindProxyForURL(url, host) {
                host = host.toLowerCase(); // letters
                if (isPlainHostName(host) || isInNet(host, '10.0.0.0', '255.0.0.0')) return direct;
                for (var i = 0; i < near.length; i++) if (dnsDomainIs(host, '.' + near[i])) { return p + '; ' + direct }
                switch (host) { case 'x': case 'y.test': return 'SOCKS s:1080'; default: }
                return url.substring(0, 5) == 'http:' ? 'PROXY q' : null;
            }";
        for (host, want) in [
            ("pc", "DIRECT"),
            ("here.test", "DIRECT"),
            ("www.B.test", "PROXY p:80; DIRECT"),
            ("y.test", "SOCKS s:1080"),
            ("else.test", "PROXY q"),
        ] {
            assert_eq!(ask(s, host).unwrap().unwrap(), want, "{host}")
        }
    }

    #[test]
    fn a_large_one() {
        let names: Vec<String> = (0..20_000).map(|i| format!("'name{i}.example.test'")).collect();
        let s = format!("var all = [{}]; function FindProxyForURL(u, h) {{ for (var i = 0; i < all.length; i++) if (dnsDomainIs(h, all[i])) return 'PROXY p' + i; return 'DIRECT' }}", names.join(",\n"));
        assert!(s.len() > 500_000);
        assert_eq!(ask(&s, "www.name19999.example.test").unwrap().unwrap(), "PROXY p19999");
        assert_eq!(ask(&s, "other.test").unwrap().unwrap(), "DIRECT");
    }

    #[test]
    fn values() {
        for (e, want) in [
            ("1 + 2 * 3 - 4 / 2", "5"),
            ("'a' + 1 + 2", "a12"),
            ("1 + 2 + 'a'", "3a"),
            ("7 % 4 << 2 | 1", "13"),
            ("-1 >>> 28", "15"),
            ("'10' == 10", "true"),
            ("'10' === 10", "false"),
            ("null == undefined", "true"),
            ("typeof nobody", "undefined"),
            ("typeof [1]", "object"),
            ("!'' && !0", "true"),
            ("[1, 2, [3, 4]]", "1,2,3,4"),
            ("{a: 5}.a + {'b c': 6}['b c']", "11"),
            ("'abcdef'.substr(-3, 2)", "de"),
            ("'abcdef'.slice(1, -1)", "bcde"),
            ("'abcdef'.substring(4, 1)", "bcd"),
            ("'a.b.c'.split('.').join('-')", "a-b-c"),
            ("'abcabc'.lastIndexOf('b')", "4"),
            ("'abcabc'.indexOf('b', 2)", "4"),
            ("'aa'.replace('a', 'b')", "ba"),
            ("parseInt('12px') + parseInt('0x1f')", "43"),
            ("parseInt('z') ", "NaN"),
            ("0.5 + .25", "0.75"),
            ("(function (x) { return x * 2 })(21)", "42"),
            ("(1, 2)", "2"),
            ("true ? 1 : 2", "1"),
            ("'a' in {a: 1}", "true"),
            ("'b' < 'a'", "false"),
            ("shExpMatch(url, '*/a/*')", "true"),
            ("shExpMatch(host, '*.b.*')", "false"),
            ("shExpMatch(host, 'www.?.t*t')", "true"),
            ("dnsDomainLevels(host)", "2"),
            ("localHostOrDomainIs('www', 'www.a.test')", "true"),
            ("dnsResolve('here.test')", "10.1.2.3"),
            ("dnsResolve('no.test')", "false"),
            ("myIpAddress()", "192.168.7.9"),
            ("isInNetEx('here.test', '10.1.0.0/16')", "true"),
            ("weekdayRange('MON', 'FRI')", "true"),
            ("weekdayRange('SAT', 'MON')", "false"),
            ("timeRange(0, 23)", "false"),
            ("[3, 1, 2].sort()", "1,2,3"),
            ("[undefined, null, 3, 'b', 10].sort()", "10,3,b,,"),
            ("[,1].length", "2"),
            ("[1,,2]", "1,,2"),
            ("[1,].length", "1"),
            ("'abc'.charAt(-1) + 'abc'.charAt(1)", "b"),
            ("'abc'.a", "undefined"),
            ("'abc'[1]", "b"),
            ("[5] * 2", "10"),
            ("'ab'.split('')", "a,b"),
            ("''.split('').length", "0"),
            ("''.split('a').length", "1"),
            ("'a,b,'.split(',').length", "3"),
            ("[1, 2].concat(3, [4, 5])", "1,2,3,4,5"),
            ("[1, 2, 3].slice(-2)", "2,3"),
            ("[1, 2, 1].indexOf(1)", "0"),
            ("'\\x41\\u0042\\n'.length", "3"),
            ("(5).toString()", "5"),
            ("[1, [2]].toString()", "1,2"),
            ("'äöü'.toUpperCase().charAt(1)", "Ö"),
            ("typeof 'a'.trim", "function"),
        ] {
            assert_eq!(is(e), want, "{e}")
        }
    }

    #[test]
    fn statements() {
        for (b, want) in [
            ("var t = ''; for (var k in {a: 1, b: 2}) t += k; return t", "ab"), ("var t = ''; for (var k of [4, 5]) t += k; return t", "45"),
            ("var n = 0; do { n++; if (n == 2) continue; if (n > 4) break } while (true); return 'n' + n", "n5"),
            ("var a = []; a[2] = 1; a.push(4); var i = 0; return a.length + ' ' + i++ + ' ' + ++i", "4 0 2"),
            ("var a = [1, 2], i = 0; a[i++] += 5; return a.join() + i", "6,21"),
            ("function f(n) { return n < 2 ? 1 : n * f(n - 1) } return '' + f(5)", "120"),
            ("function count() { var n = 0; return function () { return ++n } } var c = count(); c(); return '' + c()", "2"),
            ("function all() { return arguments.length + ':' + arguments[1] } return all(1, 'b', 3)", "3:b"), ("later = 'x'; return later", "x"), ("return", ""),
            ("try { nobody() } catch (e) { return 'caught' } finally { h = 'x' }", "caught"), ("try { nobody() } catch (e) { return typeof e.message }", "string"),
            ("var n = 1; try { try { throw 'a' } finally { n++ } } catch (e) { return e + n }", "a2"), ("return f(); function f() { return 'later' }", "later"),
            ("switch (3) { case 1: return 'a'; default: return 'd'; case 2: return 'b' }", "d"), ("if (0) return 'a'; else if (0) return 'b'; else return 'c'", "c"),
        ] {
            assert_eq!(says(b), want, "{b}")
        }
    }

    #[test]
    fn what_does_not_run() {
        for (b, word) in [
            ("return f()", "f is not defined"),
            ("return (", "expected"),
            ("return null.a", "a of null"),
            ("throw 'x'", "x"),
            ("return h()", "not a function"),
            ("break", "outside of a loop"),
            ("return 'a", "unterminated"),
            ("h.a = 1", "new property"),
        ] {
            assert!(matches!(body(b), Err(Bad::Wrong(e)) if e.contains(word)), "{b}: {:?}", body(b))
        }
        for (b, word) in [
            ("return /a/.test(h)", "pattern"),
            ("return new Date()", "new"),
            ("return h.normalize()", "normalize of a string"),
            ("return typeof Date", "Date"),
            ("return [1].map(h)", "map of a list"),
            ("try { new Date() } catch (e) { return 'x' }", "new"),
            ("return (x) => x", "=>"),
        ] {
            assert!(matches!(body(b), Err(Bad::Missing(e)) if e.contains(word)), "{b}: {:?}", body(b))
        }
        assert_eq!(ask("var a = 1;", "h"), Err(Bad::Wrong("it has no FindProxyForURL".into())));
        assert_eq!(body("return 5"), Ok(None));
    }
}
