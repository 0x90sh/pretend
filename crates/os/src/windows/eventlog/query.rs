//! Event log queries: the subset of XPath that the service supports, and XML lists of such queries.

use super::binxml::{kind, time_of, Node, Val};
use crate::windows::manifest::xml;

pub const BAD: u32 = 15001;
pub const NO_PATH: u32 = 15000;
const NO_XML: u32 = 15008;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    Same,
    Other,
    Less,
    LessSame,
    More,
    MoreSame,
}

#[derive(Clone, Debug, PartialEq)]
enum Word {
    Number(f64, i128),
    Text(String),
}

#[derive(Clone, Debug, PartialEq)]
enum Test {
    Both(Box<[Test; 2]>),
    One(Box<[Test; 2]>),
    There(Vec<Step>),
    Is(Vec<Step>, Op, Word),
    Place(Op, f64),
    /// Milliseconds between a time and another one, or now.
    Since(Vec<Step>, Option<u64>, Op, f64),
    Bits(Vec<Step>, u64),
    Never,
}

#[derive(Clone, Debug, PartialEq)]
struct Step {
    name: String,
    attr: bool,
    tests: Vec<Test>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Path(Vec<Step>);

const DEEP: usize = 32;

struct Reader<'a> {
    t: &'a [u8],
    at: usize,
    deep: usize,
}

impl Reader<'_> {
    fn gap(&mut self) {
        while self.t.get(self.at).is_some_and(|c| c.is_ascii_whitespace()) {
            self.at += 1
        }
    }

    fn next(&mut self) -> u8 {
        self.gap();
        self.t.get(self.at).copied().unwrap_or(0)
    }

    fn is(&mut self, c: &str) -> bool {
        self.gap();
        let yes = self.t[self.at..].starts_with(c.as_bytes());
        self.at += if yes { c.len() } else { 0 };
        yes
    }

    fn must(&mut self, c: &str) -> Option<()> {
        self.is(c).then_some(())
    }

    fn name(&mut self) -> Option<String> {
        if self.is("*") {
            return Some("*".into());
        }
        let from = self.at;
        let fits = |c: &u8| c.is_ascii_alphanumeric() || b"_-.:".contains(c) || *c > 127;
        while self.t.get(self.at).is_some_and(fits) {
            self.at += 1
        }
        let t = std::str::from_utf8(&self.t[from..self.at]).ok()?;
        t.starts_with(|c: char| c.is_alphabetic() || c == '_').then(|| t.to_string())
    }

    fn word(&mut self, w: &str) -> bool {
        self.gap();
        let at = self.at;
        if self.name().as_deref() == Some(w) {
            return true;
        }
        self.at = at;
        false
    }

    fn path(&mut self) -> Option<Vec<Step>> {
        let mut out = vec![];
        loop {
            let attr = self.is("@");
            let mut step = Step { name: self.name()?, attr, tests: vec![] };
            while self.is("[") {
                step.tests.push(self.either()?);
                self.must("]")?
            }
            out.push(step);
            if !self.is("/") {
                return Some(out);
            }
        }
    }

    fn either(&mut self) -> Option<Test> {
        self.deep += 1;
        if self.deep > DEEP {
            return None;
        }
        let mut a = self.both()?;
        while self.word("or") {
            a = Test::One(Box::new([a, self.both()?]))
        }
        self.deep -= 1;
        Some(a)
    }

    fn both(&mut self) -> Option<Test> {
        let mut a = self.one()?;
        while self.word("and") {
            a = Test::Both(Box::new([a, self.one()?]))
        }
        Some(a)
    }

    fn op(&mut self) -> Option<Op> {
        [
            ("!=", Op::Other),
            ("<=", Op::LessSame),
            (">=", Op::MoreSame),
            ("=", Op::Same),
            ("<", Op::Less),
            (">", Op::More),
        ]
        .into_iter()
        .find(|o| self.is(o.0))
        .map(|o| o.1)
    }

    fn literal(&mut self) -> Option<Word> {
        let c = self.next();
        if c == b'\'' || c == b'"' {
            let from = self.at + 1;
            let n = self.t[from..].iter().position(|x| *x == c)?;
            self.at = from + n + 1;
            return Some(Word::Text(std::str::from_utf8(&self.t[from..from + n]).ok()?.into()));
        }
        let from = self.at;
        self.at += (c == b'-') as usize;
        while self.t.get(self.at).is_some_and(|c| c.is_ascii_digit() || *c == b'.') {
            self.at += 1
        }
        if self.t.get(self.at).is_some_and(|c| c.is_ascii_alphanumeric()) {
            return None;
        }
        let t = std::str::from_utf8(&self.t[from..self.at]).ok()?;
        let whole = t.parse::<i128>().ok();
        if whole.is_some_and(|n| n > u64::MAX as i128) {
            return None;
        }
        let n: f64 = t.parse().ok()?;
        Some(Word::Number(n, whole.unwrap_or(i128::MIN)))
    }

    fn number(&mut self) -> Option<f64> {
        match self.literal()? {
            Word::Number(n, _) => Some(n),
            Word::Text(t) => t.parse().ok(),
        }
    }

    fn one(&mut self) -> Option<Test> {
        if self.is("(") {
            let t = self.either()?;
            self.must(")")?;
            return Some(t);
        }
        if matches!(self.next(), b'\'' | b'"' | b'-' | b'0'..=b'9') {
            self.literal()?;
            return Some(Test::Never);
        }
        let at = self.at;
        if let Some(n) = self.name().filter(|n| n != "*") {
            if self.is("(") {
                return self.function(&n);
            }
        }
        self.at = at;
        let p = self.path()?;
        let Some(op) = self.op() else { return Some(Test::There(p)) };
        Some(Test::Is(p, op, self.literal()?))
    }

    fn function(&mut self, name: &str) -> Option<Test> {
        Some(match name {
            "position" => {
                self.must(")")?;
                match self.op() {
                    Some(op) => Test::Place(op, self.number()?),
                    None => Test::Never,
                }
            }
            "true" | "false" => {
                self.must(")")?;
                Test::Never
            }
            "timediff" => {
                let p = self.path().filter(|p| p.len() == 1)?;
                let to = if self.is(",") {
                    let Word::Text(t) = self.literal()? else { return None };
                    Some(time_of(&t)?)
                } else {
                    None
                };
                self.must(")")?;
                Test::Since(p, to, self.op()?, self.number()?)
            }
            "band" => {
                let p = self.path()?;
                self.must(",")?;
                let Word::Number(_, n) = self.literal()? else { return None };
                self.must(")")?;
                Test::Bits(p, u64::try_from(n).ok()?)
            }
            _ => return None,
        })
    }
}

fn holds<T: PartialOrd>(a: T, op: Op, b: T) -> bool {
    match op {
        Op::Same => a == b,
        Op::Other => a != b,
        Op::Less => a < b,
        Op::LessSame => a <= b,
        Op::More => a > b,
        Op::MoreSame => a >= b,
    }
}

enum Spot<'a> {
    Node(&'a Node),
    Val(&'a Val),
}

impl Spot<'_> {
    fn val(&self) -> Option<&Val> {
        match self {
            Spot::Node(n) => n.val(),
            Spot::Val(v) => Some(v),
        }
    }

    fn number(&self) -> Option<i128> {
        let v = self.val()?;
        if matches!(v.kind, 3 | 5 | 7 | 9) || v.number().is_none() {
            return v.show().trim().parse().ok();
        }
        v.number().map(|n| n as i128)
    }

    fn is(&self, op: Op, w: &Word) -> bool {
        match w {
            Word::Number(n, i128::MIN) => self.number().is_some_and(|v| holds(v as f64, op, *n)),
            Word::Number(_, n) => self.number().is_some_and(|v| holds(v, op, *n)),
            Word::Text(t) => {
                let Some(v) = self.val() else { return false };
                match (v.kind, time_of(t)) {
                    (kind::TIME, Some(t)) => v.number().is_some_and(|v| holds(v, op, t)),
                    (kind::TIME, None) => false,
                    _ => holds(&*v.show(), op, t),
                }
            }
        }
    }
}

fn walk<'a>(n: &'a Node, way: &[Step], now: u64, found: &mut dyn FnMut(Spot<'a>) -> bool) -> bool {
    let Some((step, rest)) = way.split_first() else { return found(Spot::Node(n)) };
    let fits = |name: &str| step.name == "*" || step.name == name;
    if step.attr {
        return rest.is_empty() && n.attrs.iter().filter(|a| fits(&a.0)).any(|a| found(Spot::Val(&a.1)));
    }
    n.nodes()
        .filter(|k| fits(&k.name))
        .enumerate()
        .any(|(i, k)| step.tests.iter().all(|t| t.fits(k, i + 1, now)) && walk(k, rest, now, found))
}

impl Test {
    fn fits(&self, n: &Node, place: usize, now: u64) -> bool {
        match self {
            Test::Both(t) => t.iter().all(|t| t.fits(n, place, now)),
            Test::One(t) => t.iter().any(|t| t.fits(n, place, now)),
            Test::There(p) => walk(n, p, now, &mut |_| true),
            Test::Is(p, op, w) => walk(n, p, now, &mut |s| s.is(*op, w)),
            Test::Place(op, p) => holds(place as f64, *op, *p),
            Test::Since(p, to, op, ms) => walk(n, p, now, &mut |s| {
                let t = s.val().filter(|v| v.kind == kind::TIME).and_then(|v| v.number());
                t.is_some_and(|t| holds((to.unwrap_or(now) as f64 - t as f64) / 10_000.0, *op, *ms))
            }),
            Test::Bits(p, bits) => walk(n, p, now, &mut |s| s.number().is_some_and(|v| v as u64 & bits != 0)),
            Test::Never => false,
        }
    }
}

impl Path {
    pub fn read(t: &str) -> Result<Path, u32> {
        let mut r = Reader { t: t.as_bytes(), at: 0, deep: 0 };
        if matches!(r.next(), b'\'' | b'"' | b'0'..=b'9') && r.literal().is_some() && r.next() == 0 {
            return Ok(Path(vec![Step { name: String::new(), attr: false, tests: vec![] }]));
        }
        r.at = 0;
        let p = r.path();
        r.gap();
        match p {
            Some(p) if r.at == t.len() => Ok(Path(p)),
            _ => Err(r.at as u32),
        }
    }

    pub fn all(&self) -> bool {
        matches!(&self.0[..], [s] if matches!(&*s.name, "*" | "Event") && !s.attr && s.tests.is_empty())
    }

    pub fn fits(&self, event: &Node, now: u64) -> bool {
        let Some((step, rest)) = self.0.split_first() else { return false };
        !step.attr
            && (step.name == "*" || step.name == event.name)
            && step.tests.iter().all(|t| t.fits(event, 1, now))
            && walk(event, rest, now, &mut |_| true)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Part {
    pub log: String,
    pub wanted: Vec<Path>,
    pub not: Vec<Path>,
}

pub fn read(log: &str, t: &str) -> Result<Vec<Part>, [u32; 3]> {
    const SYNTAX: u32 = 15019;
    let path = |t: &str| Path::read(t).map_err(|at| [BAD, SYNTAX, at]);
    let mut out: Vec<Part> = vec![];
    if !t.trim_start().starts_with('<') {
        if log.is_empty() {
            return Err([NO_PATH, 0, 0]);
        }
        return Ok(vec![Part { log: log.into(), wanted: vec![path(t)?], not: vec![] }]);
    }
    let list = xml(t).filter(|l| l.name == "QueryList").ok_or([NO_XML, 0, 0])?;
    for q in list.kids.iter().filter(|k| k.name == "Query") {
        if !q.kids.iter().any(|s| s.name == "Select") {
            return Err([BAD, 0, 0]);
        }
        for s in &q.kids {
            let name = s.get("Path").or(q.get("Path")).unwrap_or(log);
            if name.is_empty() {
                return Err([NO_PATH, 0, 0]);
            }
            let p = path(s.text.trim())?;
            let i = out.iter().position(|o| o.log.eq_ignore_ascii_case(name)).unwrap_or_else(|| {
                out.push(Part { log: name.into(), wanted: vec![], not: vec![] });
                out.len() - 1
            });
            match &*s.name {
                "Select" => out[i].wanted.push(p),
                "Suppress" => out[i].not.push(p),
                _ => return Err([BAD, 0, 0]),
            }
        }
    }
    if out.is_empty() {
        return Err([BAD, 0, 0]);
    }
    Ok(out)
}

impl Part {
    pub fn all(&self) -> bool {
        self.not.is_empty() && self.wanted.iter().any(|p| p.all())
    }

    pub fn fits(&self, event: &Node, now: u64) -> bool {
        self.wanted.iter().any(|p| p.fits(event, now)) && !self.not.iter().any(|p| p.fits(event, now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::eventlog::binxml::Kid;
    fn event() -> Node {
        let mut s = Node::new("System");
        s.add(Node::new("Provider").with("Name", Val::text("x")));
        s.add(Node::new("EventID").say(Val::of(kind::U16, "4624")));
        s.add(Node::new("Keywords").say(Val::of(kind::HEX64, "0x8000000000000000")));
        s.add(Node::new("TimeCreated").with("SystemTime", Val::of(kind::TIME, "2026-01-02T00:00:00Z")));
        let mut d = Node::new("EventData");
        d.add(Node::new("Data").with("Name", Val::text("a")).say(Val::text("7")));
        d.add(Node::new("Data").with("Name", Val::text("b")).say(Val::text("some")));
        Node { name: "Event".into(), attrs: vec![], kids: vec![Kid::Node(s), Kid::Node(d)] }
    }

    #[test]
    fn questions() {
        let now = time_of("2026-01-02T01:00:00Z").unwrap();
        let yes = "*|Event|*/System|Event/*/EventID|Event/System/Provider/@Name|*[System[EventID=4624]]|*[System/EventID=4624 and EventData]|* [ System [ EventID > 5 ] ] |*[(System[EventID=1]) or (System[EventID='4624'])]|\
            *[System[band(Keywords,9223372036854775808)]]|*[System[Keywords='0x8000000000000000']]|*[System[Keywords=9223372036854775808]]|*[System[TimeCreated[timediff(@SystemTime) <= 3600000]]]|*[System[TimeCreated[@SystemTime>='2026-01-01T00:00:00.000Z']]]|\
            *[EventData[Data[@Name='a']='7']]|*[EventData[Data[@Name='a']>5]]|*[EventData[Data='some']]|*[EventData[Data[@Name='a'] and (Data='some')]]|Event/EventData/Data[position()=2]|*[System[EventID!=1]]|*[System[Provider[@Name='y' or @Name='x']]]";
        for q in yes.split('|') {
            assert!(Path::read(q).unwrap().fits(&event(), now), "{q}")
        }
        let no = "5|'a'|*[5]|Foo|*[System[@x]]|*[System[Level]]|*[System[EventID<1.5]]|*[System[EventID=-1]]|*[System[TimeCreated[timediff(@SystemTime) < 3600000]]]|*[System[true()]]|*[System[Level-2=4]]|*[System[TimeCreated[@SystemTime>'garbage']]]|Event/EventData/Data[@Name='x']";
        for q in no.split('|') {
            assert!(!Path::read(q).unwrap().fits(&event(), now), "{q}")
        }
        let bad = "nonsense[;*[;*[System[EventID=]];*[System[EventID='x]];*[System[EventID=1];*];;*[System[Level=a]];*[System[foo(EventID)=1]];*[System[EventID=1 and]];//x;/Event;./Event;Event | Event;*[not(System)];\
            *[System[EventID==1]];*[System[Level=0x4]];*[System[1=Level]];*[System[Level*2=4]];*[System[band(Level,Task)]];*[System[timediff(TimeCreated/@SystemTime)<5]];*[System[EventID=1 AND Level=2]];*[System[.=1]];*[System[Keywords=99999999999999999999999]]";
        for q in bad.split(';') {
            assert!(Path::read(q).is_err(), "{q}")
        }
        assert!(Path::read(&"*[(".repeat(5000)).is_err());
    }

    #[test]
    fn lists() {
        let t = "<QueryList><Query Id='0' Path='System'><Select>*</Select><Select Path='Application'>*[System[Level=2]]</Select><Suppress>*[System[EventID=4624]]</Suppress></Query></QueryList>";
        let p = read("", t).unwrap();
        assert_eq!(
            p.iter().map(|p| (&*p.log, p.wanted.len(), p.not.len())).collect::<Vec<_>>(),
            [("System", 1, 1), ("Application", 1, 0)]
        );
        assert!(!p[0].all() && !p[0].fits(&event(), 0));
        assert_eq!(read("", "<QueryList><Query Id='0'>"), Err([NO_XML, 0, 0]));
        assert_eq!(read("", "*"), Err([NO_PATH, 0, 0]));
        assert_eq!(read("System", "nonsense[").unwrap_err()[0], BAD);
    }
}
