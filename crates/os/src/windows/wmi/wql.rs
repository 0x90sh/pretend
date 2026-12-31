//! WMI queries: object paths, and WQL with `SELECT`, `ASSOCIATORS OF` and `REFERENCES OF`.

use super::cim::{self, Class, BOOL, PATH, TEXT, TIME};
use super::object::{Object, Value};
use super::*;

#[derive(Debug, PartialEq)]
pub struct Place {
    pub class: String,
    pub keys: Vec<(String, Value)>,
    /// `=@`, the only object of a singleton class.
    pub only: bool,
}

impl Place {
    pub fn read(path: &str) -> Option<(Option<String>, Place)> {
        let (space, rest) = match path.strip_prefix(r"\\").or_else(|| path.strip_prefix("//")) {
            Some(_) => path.split_once(':').map(|(s, r)| (Some(s.to_string()), r))?,
            None => (None, path),
        };
        let end = rest.find(|c: char| !c.is_alphanumeric() && c != '_').unwrap_or(rest.len());
        let (class, keys) = rest.split_at(end);
        let mut p = Place { class: class.into(), keys: vec![], only: false };
        let one = keys.strip_prefix('=');
        if keys.is_empty() || one == Some("@") {
            p.only = !keys.is_empty();
            return Some((space, p));
        }
        let words = words(one.or(keys.strip_prefix('.'))?)?;
        let mut words = words.into_iter();
        let mut name = String::new();
        loop {
            if one.is_none() {
                let (Word::Name(n), Word::Sign("=")) = (words.next()?, words.next()?) else { return None };
                name = n
            }
            let v = words.next()?.value()?;
            p.keys.push((std::mem::take(&mut name), v));
            match words.next() {
                None => return Some((space, p)),
                Some(Word::Sign(",")) if one.is_none() => {}
                _ => return None,
            }
        }
    }

    pub fn is(&self, o: &Object) -> Result<bool, u32> {
        if self.only {
            return if o.class.single { Ok(true) } else { Err(no::PATH) };
        }
        let keys: Vec<usize> = o.class.keys().collect();
        if keys.len() != self.keys.len() {
            return Err(no::PATH);
        }
        for (name, v) in &self.keys {
            let i = if name.is_empty() {
                Some(keys[0])
            } else {
                keys.iter().copied().find(|i| o.class.properties[*i].name.eq_ignore_ascii_case(name))
            };
            let i = i.ok_or(no::PATH)?;
            let kind = &o.class.properties[i].kind;
            let v = v.clone().fit(kind).ok_or(no::PATH)?;
            let same = match (&v, &o.values[i]) {
                (Value::Text(a), Value::Text(b)) if kind.base == PATH => same_place(a, b),
                (Value::Text(a), Value::Text(b)) => a.to_lowercase() == b.to_lowercase(),
                (a, b) => a == b,
            };
            if !same {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn same_place(a: &str, b: &str) -> bool {
    let read = |p| {
        let mut p = Place::read(p)?.1;
        p.class = p.class.to_lowercase();
        p.keys.iter_mut().for_each(|k| {
            k.0 = k.0.to_lowercase();
            k.1 = Value::from(k.1.text().map_or_else(|| k.1.int().unwrap_or(0).to_string(), |t| t.to_lowercase()))
        });
        p.keys.sort_by(|a, b| a.0.cmp(&b.0));
        Some(p)
    };
    match (read(a), read(b)) {
        (Some(a), Some(b)) => {
            a.class == b.class && (a == b || a.keys.len() == 1 && b.keys.len() == 1 && a.keys[0].1 == b.keys[0].1)
        }
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Word {
    Name(String),
    Text(String),
    Number(String),
    Place(String),
    Sign(&'static str),
}

impl Word {
    fn is(&self, name: &str) -> bool {
        matches!(self, Word::Name(n) if n.eq_ignore_ascii_case(name))
    }

    fn value(&self) -> Option<Value> {
        Some(match self {
            Word::Text(t) => t.as_str().into(),
            Word::Number(n) => match n.parse::<i64>().ok().or_else(|| n.parse::<u64>().ok().map(|n| n as i64)) {
                Some(n) => Value::Int(n),
                None => Value::Real(n.parse::<f64>().ok()?.to_bits()),
            },
            Word::Name(n) if n.eq_ignore_ascii_case("true") => true.into(),
            Word::Name(n) if n.eq_ignore_ascii_case("false") => false.into(),
            Word::Name(n) if n.eq_ignore_ascii_case("null") => Value::Null,
            _ => return None,
        })
    }
}

const SIGNS: &[&str] = &["<=", ">=", "<>", "!=", "=", "<", ">", "(", ")", ",", "*", "."];
fn words(s: &str) -> Option<Vec<Word>> {
    let c: Vec<char> = s.chars().collect();
    let (mut at, mut all) = (0, vec![]);
    while let Some(&x) = c.get(at) {
        if x.is_whitespace() {
            at += 1;
            continue;
        }
        let from = at;
        let run = |at: usize, f: fn(char) -> bool| at + c[at..].iter().take_while(|c| f(**c)).count();
        if x == '"' || x == '\'' {
            let mut t = String::new();
            at += 1;
            loop {
                let mut y = *c.get(at)?;
                if y == x {
                    break;
                }
                if y == '\\' {
                    at += 1;
                    y = *c.get(at)?
                }
                t.push(y);
                at += 1
            }
            at += 1;
            all.push(Word::Text(t))
        } else if x == '{' {
            let mut quote = None;
            loop {
                at += 1;
                match (*c.get(at)?, quote) {
                    ('}', None) => break,
                    ('\\', Some(_)) => at += 1,
                    (q @ ('"' | '\''), None) => quote = Some(q),
                    (q, Some(open)) if q == open => quote = None,
                    _ => {}
                }
            }
            all.push(Word::Place(c[from + 1..at].iter().collect::<String>().trim().into()));
            at += 1
        } else if x.is_alphabetic() || x == '_' {
            at = run(at, |c| c.is_alphanumeric() || c == '_');
            all.push(Word::Name(c[from..at].iter().collect()))
        } else if x.is_ascii_digit() || x == '-' && c.get(at + 1).is_some_and(|c| c.is_ascii_digit()) {
            at = run(at + 1, |c| c.is_ascii_alphanumeric() || c == '.');
            all.push(Word::Number(c[from..at].iter().collect()))
        } else {
            let sign = SIGNS.iter().find(|s| s.chars().eq(c[at..].iter().take(s.len()).copied()))?;
            at += sign.len();
            all.push(Word::Sign(sign))
        }
    }
    Some(all)
}

#[derive(Debug)]
pub enum Test {
    All(Vec<Test>),
    Any(Vec<Test>),
    Not(Box<Test>),
    Is(Vec<String>, &'static str, Value),
}

#[derive(Debug)]
pub struct Select {
    pub columns: Vec<String>,
    pub class: String,
    pub test: Option<Test>,
    /// The polling interval in milliseconds.
    pub within: Option<u64>,
}

struct Parser {
    words: Vec<Word>,
    at: usize,
}

const DEEPEST: u32 = 100;
impl Parser {
    fn peek(&self) -> Option<&Word> {
        self.words.get(self.at)
    }

    fn next(&mut self) -> Option<Word> {
        self.at += 1;
        self.words.get(self.at - 1).cloned()
    }

    fn takes(&mut self, name: &str) -> bool {
        let yes = self.peek().is_some_and(|w| w.is(name) || matches!(w, Word::Sign(s) if *s == name));
        self.at += yes as usize;
        yes
    }

    fn name(&mut self) -> Option<String> {
        match self.next()? {
            Word::Name(n) => Some(n),
            _ => None,
        }
    }

    fn select(&mut self) -> Result<Select, u32> {
        let mut columns = vec![];
        if !self.takes("*") {
            loop {
                let mut n = self.name().ok_or(no::QUERY)?;
                while self.takes(".") {
                    n += ".";
                    n += &self.name().ok_or(no::QUERY)?
                }
                if n.eq_ignore_ascii_case("count") && self.takes("(") {
                    return Err(no::SUPPORT);
                }
                columns.push(n);
                if !self.takes(",") {
                    break;
                }
            }
        }
        let mut read = || -> Option<Select> {
            let columns = std::mem::take(&mut columns);
            if !self.takes("from") {
                return None;
            }
            let class = self.name()?;
            let mut within = None;
            if self.takes("within") {
                let Word::Number(n) = self.next()? else { return None };
                within = Some((n.parse::<f64>().ok()?.clamp(0.0, 1e9) * 1000.0) as u64)
            }
            let test = if self.takes("where") { Some(self.any(0)?) } else { None };
            (self.at == self.words.len()).then_some(Select { columns, class, test, within })
        };
        read().ok_or(no::QUERY)
    }

    fn any(&mut self, deep: u32) -> Option<Test> {
        let mut list = vec![self.all(deep)?];
        while self.takes("or") {
            list.push(self.all(deep)?)
        }
        Some(if list.len() == 1 { list.pop()? } else { Test::Any(list) })
    }

    fn all(&mut self, deep: u32) -> Option<Test> {
        let mut list = vec![self.one(deep)?];
        while self.takes("and") {
            list.push(self.one(deep)?)
        }
        Some(if list.len() == 1 { list.pop()? } else { Test::All(list) })
    }

    fn one(&mut self, deep: u32) -> Option<Test> {
        if deep > DEEPEST {
            return None;
        }
        if self.takes("not") {
            return Some(Test::Not(Box::new(self.one(deep + 1)?)));
        }
        if self.takes("(") {
            let t = self.any(deep + 1)?;
            return self.takes(")").then_some(t);
        }
        if let Some(v) = self.peek().and_then(|w| w.value()) {
            self.at += 1;
            let op = match self.compare()? {
                "<" => ">",
                ">" => "<",
                "<=" => ">=",
                ">=" => "<=",
                op => op,
            };
            return Some(Test::Is(self.property()?, op, v));
        }
        let p = self.property()?;
        if self.takes("is") {
            let not = self.takes("not");
            return self.takes("null").then_some(Test::Is(p, if not { "<>" } else { "=" }, Value::Null));
        }
        for op in ["like", "isa"] {
            if self.takes(op) {
                let Word::Text(t) = self.next()? else { return None };
                return Some(Test::Is(p, op, t.into()));
            }
            if self.words.get(self.at + 1).is_some_and(|w| w.is(op)) && self.takes("not") {
                self.at += 1;
                let Word::Text(t) = self.next()? else { return None };
                return Some(Test::Not(Box::new(Test::Is(p, op, t.into()))));
            }
        }
        let op = self.compare()?;
        Some(Test::Is(p, op, self.next()?.value()?))
    }

    fn property(&mut self) -> Option<Vec<String>> {
        let mut p = vec![self.name()?];
        while self.takes(".") {
            p.push(self.name()?)
        }
        Some(p)
    }

    fn compare(&mut self) -> Option<&'static str> {
        match self.next()? {
            Word::Sign("!=") => Some("<>"),
            Word::Sign(s @ ("=" | "<>" | "<" | ">" | "<=" | ">=")) => Some(s),
            _ => None,
        }
    }
}

impl Test {
    pub fn check(&self, c: &Class) -> Result<(), u32> {
        match self {
            Test::All(l) | Test::Any(l) => l.iter().try_for_each(|t| t.check(c)),
            Test::Not(t) => t.check(c),
            Test::Is(p, op, v) => {
                if p[0].starts_with("__") {
                    return Ok(());
                }
                let kind = &c.properties[c.place(&p[0]).ok_or(no::QUERY)?].kind;
                let number =
                    p.len() == 1 && !kind.list && !matches!(kind.base, TEXT | TIME | PATH | BOOL | cim::OBJECT);
                if number
                    && !matches!(*op, "like" | "isa")
                    && v.clone().fit(kind).is_none()
                    && !matches!(v, Value::Real(_))
                {
                    return Err(no::QUERY);
                }
                Ok(())
            }
        }
    }

    pub fn must(&self, name: &str) -> Option<&Value> {
        match self {
            Test::Is(p, "=", v) if p.len() == 1 && p[0].eq_ignore_ascii_case(name) => Some(v),
            Test::All(l) => l.iter().find_map(|t| t.must(name)),
            _ => None,
        }
    }

    pub fn names(&self, property: &str) -> bool {
        match self {
            Test::All(l) | Test::Any(l) => l.iter().any(|t| t.names(property)),
            Test::Not(t) => t.names(property),
            Test::Is(p, ..) => p[0].eq_ignore_ascii_case(property),
        }
    }

    pub fn holds(&self, o: &Object) -> bool {
        match self {
            Test::All(l) => l.iter().all(|t| t.holds(o)),
            Test::Any(l) => l.iter().any(|t| t.holds(o)),
            Test::Not(t) => !t.holds(o),
            Test::Is(p, op, v) => {
                let mut o = o;
                for name in &p[..p.len() - 1] {
                    let Value::Object(inner) = o.get(name) else { return false };
                    o = inner
                }
                let name = &p[p.len() - 1];
                if *op == "isa" {
                    let of = v.text().unwrap_or("");
                    return match o.get(name) {
                        Value::Object(x) => x.class.is(of),
                        _ => name.eq_ignore_ascii_case("__this") && o.class.is(of),
                    };
                }
                match system(&o.class, name) {
                    Some(mine) => compare(&mine, op, v, TEXT),
                    None => match o.class.place(name) {
                        Some(i) => compare(&o.values[i], op, v, o.class.properties[i].kind.base),
                        None => false,
                    },
                }
            }
        }
    }
}

fn system(c: &Class, name: &str) -> Option<Value> {
    Some(match &*name.to_ascii_lowercase() {
        "__class" => (&*c.name).into(),
        "__superclass" => c.line.last().map(|n| &**n).into(),
        "__dynasty" => (&**c.line.first().unwrap_or(&c.name)).into(),
        _ => return None,
    })
}

fn compare(mine: &Value, op: &str, v: &Value, kind: u16) -> bool {
    use std::cmp::Ordering::*;
    if *mine == Value::Null || *v == Value::Null {
        let both = mine == v;
        return match op {
            "=" => both,
            "<>" => !both,
            _ => false,
        };
    }
    if let Value::List(l) = mine {
        return l.iter().any(|x| compare(x, op, v, kind));
    }
    let text = |v: &Value| match v {
        Value::Text(t) => t.to_lowercase(),
        Value::Bool(b) => b.to_string(),
        v => v.int().unwrap_or(0).to_string(),
    };
    if op == "like" {
        let (t, p) = (text(mine), text(v));
        return like(&t.chars().collect::<Vec<_>>(), &p.chars().collect::<Vec<_>>());
    }
    let order = match kind {
        TIME => time(&text(mine)).zip(time(&text(v))).map_or_else(|| text(mine).cmp(&text(v)), |(a, b)| a.cmp(&b)),
        TEXT | PATH => text(mine).cmp(&text(v)),
        _ => {
            let real =
                |v: &Value| if let Value::Real(b) = v { f64::from_bits(*b) } else { v.int().unwrap_or(0) as f64 };
            let as_mine = v.clone().fit(&cim::Kind::new(kind));
            match (mine, as_mine.as_ref().unwrap_or(v)) {
                (Value::Real(_), v) | (v, Value::Real(_)) => real(mine)
                    .partial_cmp(&real(if v == mine { as_mine.as_ref().unwrap_or(v) } else { v }))
                    .unwrap_or(Less),
                (a, b) if kind == 21 => (a.int().unwrap_or(0) as u64).cmp(&(b.int().unwrap_or(0) as u64)),
                (a, b) => a.int().unwrap_or(0).cmp(&b.int().unwrap_or(0)),
            }
        }
    };
    match op {
        "=" => order == Equal,
        "<>" => order != Equal,
        "<" => order == Less,
        ">" => order == Greater,
        "<=" => order != Greater,
        _ => order != Less,
    }
}

/// The `LIKE` operator: `%` is any string, `_` one character, `[a-c]` one of a set, `[^a]` none of
/// it.
fn like(t: &[char], p: &[char]) -> bool {
    let step = |at: usize| -> (usize, Option<char>) {
        match p[at] {
            '[' => match p[at..].iter().position(|c| *c == ']') {
                Some(n) if n > 1 => (at + n + 1, None),
                _ => (at + 1, Some('[')),
            },
            c => (at + 1, Some(c)),
        }
    };
    let fits = |at: usize, c: char| match step(at) {
        (_, Some('_')) => true,
        (_, Some(x)) => x == c,
        (end, None) => {
            let set = &p[at + 1..end - 1];
            let (not, set) = set.strip_prefix(&['^']).map_or((false, set), |s| (true, s));
            let mut i = 0;
            let mut found = false;
            while i < set.len() {
                let to = if set.get(i + 1) == Some(&'-') && i + 2 < set.len() { i + 2 } else { i };
                found |= (set[i]..=set[to]).contains(&c);
                i = to + 1
            }
            found != not
        }
    };
    let open = |mut set: Vec<bool>| {
        for i in 0..p.len() {
            if set[i] && p[i] == '%' {
                set[i + 1] = true
            }
        }
        set
    };
    let mut now = vec![false; p.len() + 1];
    now[0] = true;
    now = open(now);
    for c in t {
        let mut next = vec![false; p.len() + 1];
        for i in (0..p.len()).filter(|i| now[*i]) {
            if p[i] == '%' {
                next[i] = true
            } else if fits(i, *c) {
                next[step(i).0] = true
            }
        }
        now = open(next)
    }
    now[p.len()]
}

/// `20261221210036.500000+060` or `12/21/2026` in microseconds since the year 0.
fn time(t: &str) -> Option<i64> {
    let number = |s: &str| s.parse::<i64>().ok();
    let day = |y: i64, m: i64, d: i64| {
        let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
        365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1
    };
    if t.len() >= 14 && t.is_ascii() && t.as_bytes()[..14].iter().all(|c| c.is_ascii_digit()) {
        let of = |a: usize, b: usize| t.get(a..b).and_then(number);
        let seconds = day(of(0, 4)?, of(4, 6)?, of(6, 8)?) * 86400 + of(8, 10)? * 3600 + of(10, 12)? * 60 + of(12, 14)?;
        let away = t.get(21..25).and_then(|s| number(s.trim_start_matches('+'))).unwrap_or(0);
        return Some((seconds - away * 60) * 1_000_000 + of(15, 21).unwrap_or(0));
    }
    let mut parts = t.split_whitespace().next()?.split('/');
    let (m, d, y) = (number(parts.next()?)?, number(parts.next()?)?, number(parts.next()?)?);
    Some(day(y, m, d) * 86_400_000_000)
}

type Found_ = Result<Vec<Found>, Why>;

pub fn class(space: &str, name: &str, none: u32) -> Result<Arc<Class>, Why> {
    match cim::find(space, name) {
        Some(c) => Ok(c),
        None if cim::known(space, name) => {
            Err(Why::No(No::Unknown(format!("WMI class {name} has no known definition"))))
        }
        None => Err(Why::Code(none)),
    }
}

pub fn at(w: &mut Windows, m: &mut Machine, here: &str, path: &str) -> Result<Found, Why> {
    if path.is_empty() {
        return Ok(Found::Class(Default::default()));
    }
    let (space, p) = Place::read(path).ok_or(Why::Code(no::PATH))?;
    let here = match space {
        Some(s) => cim::space(&s).ok_or(Why::Code(no::NAMESPACE))?,
        None => here,
    };
    if p.keys.is_empty() && !p.only {
        return class(here, &p.class, no::NOT_FOUND).map(Found::Class);
    }
    let c = class(here, &p.class, no::CLASS)?;
    if c.is_abstract {
        return Err(Why::Code(no::CLASS));
    }
    p.is(&Object::new(&c)).map_err(Why::Code)?;
    let one = facts::one(w, m, here, &c, &p)?.ok_or(Why::Code(no::NOT_FOUND))?;
    Ok(Found::Object(Arc::new(one), true))
}

pub fn classes(here: &str, of: &str, depth: u32) -> Found_ {
    if !of.is_empty() {
        class(here, of, no::CLASS)?;
    }
    let below = |c: &Class| match (of.is_empty(), depth) {
        (true, 1) => c.line.is_empty(),
        (true, _) => true,
        (_, 1) => c.line.last().is_some_and(|n| n.eq_ignore_ascii_case(of)),
        _ => c.is(of) && !c.name.eq_ignore_ascii_case(of),
    };
    Ok(cim::all(here).into_iter().filter(|c| below(c)).map(Found::Class).collect())
}

fn objects(
    w: &mut Windows,
    m: &mut Machine,
    here: &str,
    c: &Arc<Class>,
    deep: bool,
    test: Option<&Test>,
) -> Result<Vec<Object>, Why> {
    let mut list = vec![];
    let all = cim::all(here);
    for x in all.iter().filter(|x| x.name == c.name || deep && x.is(&c.name)) {
        if x.is_abstract {
            continue;
        }
        match facts::all(w, m, here, x, test) {
            Ok(Some(l)) => list.extend(l.into_iter().filter(|o| test.is_none_or(|t| t.holds(o)))),
            Ok(None) if x.name == c.name => return Err(facts::not_built(&x.name)),
            Ok(None) => w.partial(m, format!("WMI omits the objects of class {}, which is not supported", x.name)),
            Err(Why::Code(_)) if x.name != c.name => {}
            Err(e) => return Err(e),
        }
    }
    Ok(list)
}

pub fn all(w: &mut Windows, m: &mut Machine, here: &str, of: &str, deep: bool) -> Found_ {
    let c = class(here, of, no::CLASS)?;
    Ok(objects(w, m, here, &c, deep, None)?.into_iter().map(|o| Found::Object(Arc::new(o), true)).collect())
}

pub fn select(query: &str) -> Result<Select, u32> {
    let mut p = Parser { words: words(query).ok_or(no::QUERY)?, at: 0 };
    if !p.takes("select") {
        return Err(no::QUERY);
    }
    p.select()
}

pub fn ask(w: &mut Windows, m: &mut Machine, here: &str, query: &str) -> Found_ {
    let mut p = Parser { words: words(query).ok_or(Why::Code(no::QUERY))?, at: 0 };
    let first = p.next();
    let is = |n: &str| first.as_ref().is_some_and(|f| f.is(n));
    if is("associators") || is("references") {
        return linked(w, m, here, is("references"), &mut p);
    }
    if !is("select") {
        return Err(Why::Code(no::QUERY));
    }
    let q = p.select().map_err(Why::Code)?;
    if q.class.eq_ignore_ascii_case("meta_class") {
        let holds = |c: &Arc<Class>| q.test.as_ref().is_none_or(|t| t.holds(&Object::new(c)));
        return Ok(cim::all(here).into_iter().filter(holds).map(Found::Class).collect());
    }
    let c = class(here, &q.class, no::CLASS)?;
    if let Some(t) = &q.test {
        t.check(&c).map_err(Why::Code)?
    }
    if q.within.is_some() {
        return Err(Why::Code(no::QUERY));
    }
    if q.columns.iter().any(|n| !n.starts_with("__") && c.place(n).is_none()) {
        return Err(Why::Code(no::QUERY));
    }
    Ok(shown(&q.columns, objects(w, m, here, &c, true, q.test.as_ref())?))
}

pub fn shown(columns: &[String], list: Vec<Object>) -> Vec<Found> {
    if columns.is_empty() {
        return list.into_iter().map(|o| Found::Object(Arc::new(o), true)).collect();
    }
    let has = |n: &str| columns.iter().any(|c| c.eq_ignore_ascii_case(n));
    let (path, keys) = (has("__path"), has("__path") || has("__relpath"));
    let mut made: BTreeMap<Arc<str>, (Vec<usize>, Arc<Class>)> = BTreeMap::new();
    let one = |o: Object| {
        let (which, class) = made.entry(o.class.name.clone()).or_insert_with(|| {
            let c = &o.class;
            let which: Vec<usize> = (0..c.properties.len())
                .filter(|i| has(&c.properties[*i].name) || keys && c.properties[*i].key)
                .collect();
            let mut some = c.only(&which);
            some.line = vec![];
            some.properties.iter_mut().for_each(|p| p.from = 0);
            (which, Arc::new(some))
        });
        Found::Object(Arc::new(o.only(which, class)), path)
    };
    list.into_iter().map(one).collect()
}

fn linked(w: &mut Windows, m: &mut Machine, here: &str, links: bool, p: &mut Parser) -> Found_ {
    let wrong = || Why::Code(no::QUERY);
    let (true, Some(Word::Place(path))) = (p.takes("of"), p.next()) else { return Err(wrong()) };
    let (mut assoc, mut result, mut role, mut result_role) = (None, None, None, None);
    let (mut classes_only, mut keys_only) = (false, false);
    if p.takes("where") {
        while let Some(x) = p.next() {
            if x.is("ClassDefsOnly") {
                classes_only = true;
                continue;
            }
            if x.is("KeysOnly") {
                keys_only = true;
                continue;
            }
            if !p.takes("=") {
                return Err(wrong());
            }
            let v = match p.next().ok_or_else(wrong)? {
                Word::Name(n) | Word::Text(n) => n,
                _ => return Err(wrong()),
            };
            let to = match () {
                _ if x.is("AssocClass") && !links => &mut assoc,
                _ if x.is("ResultClass") => &mut result,
                _ if x.is("Role") => &mut role,
                _ if x.is("ResultRole") && !links => &mut result_role,
                _ if x.is("RequiredQualifier") || x.is("RequiredAssocQualifier") => continue,
                _ => return Err(wrong()),
            };
            *to = Some(v)
        }
    }
    if classes_only && result.is_some() {
        return Err(wrong());
    }
    let Found::Object(from, _) = at(w, m, here, &path)? else { return Err(wrong()) };
    let mine = from.path();
    let is = |c: &Class, n: &Option<String>| n.as_ref().is_none_or(|n| c.is(n));
    let same = |p: &str, n: &Option<String>| n.as_ref().is_none_or(|n| n.eq_ignore_ascii_case(p));
    let holds = |k: &cim::Kind, c: &Class| {
        k.base == PATH
            && (k.class.is_empty() || c.is(&k.class) || cim::find(here, &k.class).is_some_and(|x| x.is(&c.name)))
    };
    let mut found: Vec<Found> = vec![];
    for c in cim::all(here) {
        if !c.link
            || c.is_abstract
            || !is(&c, if links { &result } else { &assoc })
            || !c.properties.iter().any(|p| p.key && holds(&p.kind, &from.class))
        {
            continue;
        }
        let list = match facts::links(w, m, here, &c, &from) {
            Ok(Some(l)) => l,
            Ok(None) => {
                w.partial(m, format!("WMI omits the links of class {}, which is not supported", c.name));
                continue;
            }
            Err(Why::Code(_)) => continue,
            Err(e) => return Err(e),
        };
        for l in list {
            let sides: Vec<usize> = c.keys().filter(|i| c.properties[*i].kind.base == PATH).collect();
            let of = |i: usize| l.values[i].text().unwrap_or("");
            let Some(me) =
                sides.iter().copied().find(|i| same_place(of(*i), &mine) && same(&c.properties[*i].name, &role))
            else {
                continue;
            };
            if links {
                found.push(Found::Object(Arc::new(l), true));
                continue;
            }
            for i in sides.into_iter().filter(|i| *i != me && same(&c.properties[*i].name, &result_role)) {
                let Some((_, place)) = Place::read(of(i)) else { continue };
                let Some(other) = cim::find(here, &place.class).filter(|c| is(c, &result)) else { continue };
                if let Some(o) = facts::one(w, m, here, &other, &place)? {
                    let o = Found::Object(Arc::new(o), true);
                    if !found.contains(&o) {
                        found.push(o)
                    }
                }
            }
        }
    }
    if classes_only {
        let mut list: Vec<Arc<Class>> = vec![];
        for f in &found {
            let Found::Object(o, _) = f else { continue };
            if !list.iter().any(|c| c.name == o.class.name) {
                list.push(o.class.clone())
            }
        }
        return Ok(list.into_iter().map(Found::Class).collect());
    }
    if keys_only {
        for f in &mut found {
            if let Found::Object(o, _) = f {
                let o = Arc::make_mut(o);
                for (v, p) in o.values.iter_mut().zip(&o.class.properties) {
                    if !p.key {
                        *v = Value::Null
                    }
                }
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn questions() {
        let c = cim::find(r"root\cimv2", "Win32_LogicalDisk").unwrap();
        let mut o = Object::new(&c);
        o.set("DeviceID", "C:");
        o.set("DriveType", 3);
        o.set("Size", 512_000_000_000u64);
        o.set("Compressed", false);
        let holds = |t: &str| {
            let q = select(&format!("select * from Win32_LogicalDisk where {t}")).unwrap();
            let t = q.test.unwrap();
            t.check(&c).map(|_| t.holds(&o))
        };
        for t in [
            "DeviceID='c:'",
            "ProviderName <> 'x'",
            "ProviderName = NULL and DeviceID is not null",
            "not ProviderName = 'x'",
            "DriveType = '3'",
            "Compressed = 'false' and Compressed = 0 and Compressed = FALSE",
            "'C:' = DeviceID",
            "(DeviceID = 'Q:') or (deviceid = \"C:\")",
            "Size > 1000 and Size > '1000' and 1000 < Size",
            "DeviceID like '%:' and DeviceID like '[a-c]_' and not DeviceID like 'C' and DeviceID like '[^d]:'",
            "__CLASS = 'Win32_LogicalDisk' and __this isa 'CIM_LogicalDevice'",
        ] {
            assert_eq!(holds(t), Ok(true), "{t}")
        }
        assert_eq!(holds("DeviceID = 3"), Ok(false));
        assert_eq!((holds("DriveType = 'abc'"), holds("None = 1")), (Err(no::QUERY), Err(no::QUERY)));
        for t in [
            "select from",
            "select * from",
            "select * from a where",
            "select top 1 * from a",
            "select * from a;",
            "select * from a where b = 'x",
        ] {
            assert_eq!(select(t).err(), Some(no::QUERY), "{t}")
        }
        assert_eq!(select("select count(*) from a").err(), Some(no::SUPPORT));
        assert_eq!(select("select * from a within 0.5 where b.c = 1").unwrap().within, Some(500));
    }

    #[test]
    fn places() {
        let (space, p) = Place::read(r#"\\.\root\cimv2:CIM_DataFile.Name="c:\\a\"b.txt""#).unwrap();
        assert_eq!(
            (space.as_deref(), &*p.class, &p.keys[0]),
            (Some(r"\\.\root\cimv2"), "CIM_DataFile", &("Name".into(), "c:\\a\"b.txt".into()))
        );
        assert!(same_place(r#"Win32_A.X="1",Y=2"#, r#"\\pc\root\cimv2:win32_a.y=2,x="1""#));
        assert!(same_place(r#"Win32_A="q""#, r#"Win32_A.K="Q""#) && !same_place(r#"Win32_A="q""#, r#"Win32_B="q""#));
        assert!(Place::read("Win32_A.X").is_none() && Place::read("Win32_A.=1").is_none());
        assert!(
            time("20261221210036.500000+060") < time("20261221200036.500001+000")
                && time("01/02/2020") > time("20191231000000.000000+000")
        );
    }
}
