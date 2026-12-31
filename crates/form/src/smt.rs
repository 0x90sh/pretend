//! Formulas as SMT-LIB2, and the external solver process that answers them.

use crate::brake::{lock, Brake};
use crate::dag::{ones, Dag, Node, F, N};
use crate::linear::{self, has, Set};
use crate::python::{python_name, Private};
use pretend_core::code::FxMap;
use std::fmt::Write;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const GET: &str = "pip install z3-solver";

/// An input of a formula. All inputs of a question about bytes are 8 bits wide.
pub struct Byte {
    pub i: u32,
    pub name: String,
    pub wish: Option<(u8, u8)>,
}

/// Asks whether all `roots` can hold, with or without the wishes. `None` when they clearly cannot.
pub fn question(d: &Dag, roots: &[N], bytes: &[Byte], wishes: bool) -> Option<String> {
    let mut may = linear::values(d, roots, bytes)?;
    for b in bytes {
        let s = may.entry(b.i).or_insert([u64::MAX; 4]);
        if let Some((from, to)) = b.wish.filter(|_| wishes) {
            (0..=255).filter(|v| !(from..=to).contains(v)).for_each(|v| s[v as usize / 64] &= !(1 << (v % 64)))
        }
        if *s == [0; 4] {
            return None;
        }
    }
    let (d, roots) = d.under(roots, &may);
    roots.iter().all(|r| d.number(*r) != Some(0)).then(|| write(&d, &roots, bytes, &may, ""))
}

pub fn text(d: &Dag, roots: &[N], bytes: &[Byte], note: &str) -> String {
    write(d, roots, bytes, &linear::possible(d, roots), note)
}

fn write(d: &Dag, roots: &[N], bytes: &[Byte], may: &FxMap<u32, Set>, note: &str) -> String {
    let mut s = String::from("(set-option :produce-models true)\n(set-logic QF_BV)\n");
    note.lines().for_each(|l| _ = writeln!(s, "; {l}"));
    for b in bytes {
        _ = writeln!(s, "(declare-fun {} () (_ BitVec 8))", b.name)
    }
    let name = |i: u32| bytes.iter().position(|b| b.i == i).map_or("?".into(), |p| bytes[p].name.clone());
    assertions(&mut s, d, roots, &name);
    for b in bytes {
        let Some(set) = may.get(&b.i).filter(|s| **s != [u64::MAX; 4]) else { continue };
        let edge = |v: u8, next: Option<u8>| has(set, v) && next.is_none_or(|n| !has(set, n));
        let from = (0..=255u8).filter(|v| edge(*v, v.checked_sub(1)));
        let to = (0..=255u8).filter(|v| edge(*v, v.checked_add(1)));
        let rows: String =
            from.zip(to).map(|(a, z)| format!(" (and (bvule #x{a:02x} {0}) (bvule {0} #x{z:02x}))", b.name)).collect();
        _ = writeln!(s, "(assert (or false{rows}))")
    }
    s += "(check-sat)\n(get-value (";
    bytes.iter().for_each(|b| _ = write!(s, "{} ", b.name));
    s += "))\n(exit)\n";
    s
}

/// The formulas below the roots, and that each root holds.
fn assertions(s: &mut String, d: &Dag, roots: &[N], name: &dyn Fn(u32) -> String) {
    let cone = d.cone(roots);
    // the work of the solver depends on the text, so names say nothing about what else is in `d`
    let place: FxMap<N, usize> = cone.iter().enumerate().map(|(i, n)| (*n, i)).collect();
    let mut tables: Vec<u32> = vec![];
    for t in cone.iter().map(|n| d.at(*n)).filter(|n| n.f == F::Table).map(|n| n.b) {
        if tables.contains(&t) {
            continue;
        }
        let x = &d.tables[t as usize];
        let (k, i) = (x.v.len().trailing_zeros(), tables.len());
        _ = writeln!(s, "(define-fun t{i} ((i (_ BitVec {k}))) (_ BitVec {}) {})", x.w, entries(&x.v, x.w));
        tables.push(t)
    }
    let table = |t: u32| tables.iter().position(|x| *x == t).unwrap_or(0);
    let is = |n: N| match d.number(n) {
        Some(v) if d.width(n) == 1 => (v == 1).to_string(),
        Some(v) => number(v, d.width(n)),
        None if d.at(n).f == F::In => name(d.at(n).a),
        None => format!("n{}", place[&n]),
    };
    let bits = |n: N| match d.number(n) {
        None if d.width(n) == 1 => format!("(ite {} #b1 #b0)", is(n)),
        Some(v) => number(v, d.width(n)),
        None => is(n),
    };
    for n in cone.iter().filter(|n| d.number(**n).is_none() && d.at(**n).f != F::In) {
        let x = d.at(*n);
        let sort = if x.w == 1 { "Bool".into() } else { format!("(_ BitVec {})", x.w) };
        _ = writeln!(s, "(define-fun n{} () {sort} {})", place[n], formula(x, &is, &bits, &table, d))
    }
    for r in roots {
        _ = writeln!(s, "(assert {})", is(*r))
    }
}

fn number(v: u64, w: u8) -> String {
    if w % 4 == 0 {
        format!("#x{v:00$x}", w as usize / 4)
    } else {
        format!("#b{v:00$b}", w as usize)
    }
}

fn formula(
    x: &Node,
    is: &dyn Fn(N) -> String,
    bits: &dyn Fn(N) -> String,
    table: &dyn Fn(u32) -> usize,
    d: &Dag,
) -> String {
    let one = x.w == 1;
    let two = |op: &str| {
        let t = format!("({op} {} {})", bits(x.a), bits(x.b));
        if one {
            format!("(= {t} #b1)")
        } else {
            t
        }
    };
    let truth = |op: &str| format!("({op} {} {})", is(x.a), is(x.b));
    let high = |op: &str| {
        let up = |n| format!("((_ {op} {}) {})", x.w, bits(n));
        let t = format!("((_ extract {} {}) (bvmul {} {}))", 2 * x.w - 1, x.w, up(x.a), up(x.b));
        if one {
            format!("(= {t} #b1)")
        } else {
            t
        }
    };
    match x.f {
        F::In | F::Con => unreachable!("these have no formula"),
        F::Xor if one && d.number(x.b) == Some(1) => format!("(not {})", is(x.a)),
        F::And if one => truth("and"),
        F::Or if one => truth("or"),
        F::Xor if one => truth("xor"),
        F::And => two("bvand"),
        F::Or => two("bvor"),
        F::Xor => two("bvxor"),
        F::Add => two("bvadd"),
        F::Sub => two("bvsub"),
        F::Mul => two("bvmul"),
        F::HighU => high("zero_extend"),
        F::HighS => high("sign_extend"),
        F::DivU => two("bvudiv"),
        F::RemU => two("bvurem"),
        F::DivS => two("bvsdiv"),
        F::RemS => two("bvsrem"),
        F::Shl => two("bvshl"),
        F::Shr => two("bvlshr"),
        F::Sar => two("bvashr"),
        F::Eq => truth("="),
        F::Ult => format!("(bvult {} {})", bits(x.a), bits(x.b)),
        F::Slt => format!("(bvslt {} {})", bits(x.a), bits(x.b)),
        F::Cat => format!("(concat {} {})", bits(x.a), bits(x.b)),
        F::Cut if one => format!("(= ((_ extract {0} {0}) {1}) #b1)", x.b, is(x.a)),
        F::Cut => format!("((_ extract {} {}) {})", x.b + x.w as u32 - 1, x.b, is(x.a)),
        F::Sext => format!("((_ sign_extend {}) {})", x.w as u32 - x.b, bits(x.a)),
        F::Pick => format!("(ite {} {} {})", is(x.a), is(x.b), is(x.c)),
        F::Table if one => format!("(= (t{} {}) #b1)", table(x.b), bits(x.a)),
        F::Table => format!("(t{} {})", table(x.b), bits(x.a)),
    }
}

fn entries(v: &[u64], w: u8) -> String {
    if v.iter().all(|x| *x == v[0]) {
        return number(v[0], w);
    }
    let (l, h) = v.split_at(v.len() / 2);
    let k = l.len().trailing_zeros();
    format!("(ite (= ((_ extract {k} {k}) i) #b1) {} {})", entries(h, w), entries(l, w))
}

#[derive(Clone, Debug)]
pub enum Solver {
    Program(PathBuf),
    Python,
}

static FOUND: Mutex<Option<Solver>> = Mutex::new(None);

const LOOK: &str = "import sysconfig as s, importlib.util as u
for n in (s.get_default_scheme(), s.get_preferred_scheme('user')): print(s.get_path('scripts', n), s.get_path('data', n) + '/bin', sep='\\n')
print('z3' if u.find_spec('z3') and u.find_spec('z3.z3core') else '')";
const ASK: &str = "import sys, z3
z3.set_param('timeout', int(sys.argv[1])); z3.set_param('memory_max_size', int(sys.argv[2]))
q, get, names = open(sys.argv[3], encoding='utf8').read().partition('(get-value')
say = lambda t: z3.Z3_eval_smtlib2_string(z3.main_ctx().ref(), t)
a = say(q)
print(a, say(get + names) if a.startswith('sat') else '')";
/// Between two questions in one file.
const MARK: &str = "; next question";
const ASK_EACH: &str = "import sys, z3
z3.set_param('memory_max_size', int(sys.argv[1]))
for i, q in enumerate(open(sys.argv[2], encoding='utf8').read().split('; next question')[1:]):
    q, get, names = q.partition('(get-value')
    c = z3.Context()
    say = lambda t: z3.Z3_eval_smtlib2_string(c.ref(), t)
    a = say(q)
    print(a, say(get + names.replace('(reset)', '')) if 'unsat' not in a and 'sat' in a else '', flush=True)";
fn python(code: &str) -> Command {
    let mut c = Command::new(python_name());
    c.args(["-I", "-X", "utf8", "-c", code]).stdin(Stdio::null()).stderr(Stdio::null());
    c
}

impl Solver {
    pub fn find() -> Option<Solver> {
        let mut found = lock(&FOUND);
        if found.as_ref().is_none_or(|s| matches!(s, Solver::Program(p) if !p.is_file())) {
            *found = Solver::look()
        }
        found.clone()
    }

    fn look() -> Option<Solver> {
        if let Some(p) = std::env::var_os("PRETEND_SOLVER").map(PathBuf::from) {
            return p.is_file().then_some(Solver::Program(p));
        }
        let among = |dirs: &mut dyn Iterator<Item = PathBuf>| {
            dirs.map(|d| d.join(format!("z3{}", std::env::consts::EXE_SUFFIX))).find(|p| p.is_file())
        };
        // a relative entry would resolve against the folder of the caller
        let path = std::env::var_os("PATH").unwrap_or_default();
        if let Some(p) = among(&mut std::env::split_paths(&path).filter(|p| p.is_absolute())) {
            return Some(Solver::Program(p));
        }
        let said = python(LOOK).output().ok()?.stdout;
        let said = String::from_utf8_lossy(&said);
        match among(&mut said.lines().map(PathBuf::from).filter(|p| p.is_absolute())) {
            Some(p) => Some(Solver::Program(p)),
            None => (said.lines().last() == Some("z3")).then_some(Solver::Python),
        }
    }

    fn start(&self, room: &Private, n: usize, text: &str, time: Duration) -> Result<Run, String> {
        let file = room.0.join(format!("{n}.smt2"));
        std::fs::write(&file, text).map_err(|e| format!("cannot write the formula: {e}"))?;
        // the solver also ends on its own, should this process be gone
        let s = time.as_secs() + 2;
        let mut c = match self {
            Solver::Program(p) => {
                let mut c = Command::new(p);
                c.args([format!("-T:{s}"), format!("-memory:{MEMORY}")]);
                c
            }
            Solver::Python => {
                let mut c = python(ASK);
                c.args([(1000 * s).to_string(), MEMORY.to_string()]);
                c
            }
        };
        let c = c.arg(&file).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
        let mut c = c.map_err(|e| format!("z3 did not start: {e}"))?;
        let mut from = c.stdout.take().unwrap();
        let out = std::thread::spawn(move || {
            let mut s = String::new();
            _ = from.read_to_string(&mut s);
            s
        });
        Ok(Run { c, out: Some(out) })
    }

    /// What the solver writes about a file with several questions, until its end or the brake.
    fn say(&self, text: &str, brake: &Brake) -> Option<String> {
        let room = Private::new().ok()?;
        let file = room.0.join("all.smt2");
        std::fs::write(&file, text).ok()?;
        let mut c = match self {
            Solver::Program(p) => {
                let mut c = Command::new(p);
                c.arg(format!("-memory:{MEMORY}"));
                c
            }
            Solver::Python => {
                let mut c = python(ASK_EACH);
                c.arg(MEMORY.to_string());
                c
            }
        };
        let mut c = c.arg(&file).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
        let mut from = c.stdout.take()?;
        let out = std::thread::spawn(move || {
            let (mut all, mut part) = (vec![], [0; 4096]);
            while let Ok(n @ 1..) = from.read(&mut part) {
                all.extend(&part[..n])
            }
            String::from_utf8_lossy(&all).into_owned()
        });
        let mut run = Run { c, out: Some(out) };
        while !run.done() && !brake.on() {
            std::thread::sleep(Duration::from_millis(2))
        }
        // what was answered before that counts
        _ = run.c.kill();
        run.out.take()?.join().ok()
    }

    pub fn begin(&self, texts: [Option<String>; 2], time: Duration) -> Result<Question, String> {
        let room = Private::new().map_err(|e| format!("cannot create a directory for the formula: {e}"))?;
        let mut runs = [None, None];
        for (i, t) in texts.iter().enumerate() {
            if let Some(t) = t {
                runs[i] = Some(self.start(&room, i, t, time)?)
            }
        }
        Ok(Question {
            asked: texts.map(|t| t.is_some()),
            runs,
            said: [None, None],
            t0: Instant::now(),
            time,
            patience: time,
            _room: room,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Inputs with which it holds.
    Is(Vec<(u32, u64)>),
    Never,
    /// The work was not enough. The same question always ends like that.
    Open,
    /// Nothing was said, because the brake was on, the solver failed, or there is none.
    Stopped,
}

/// What the solver does for one gate, in the unit that it counts its work in. It counts almost
/// nothing while it takes a formula apart into gates, but needs time and memory for it.
const GATE: u64 = 40;
/// Times that the solver may end without any answer before nothing else is asked.
const MOST_FAILED: usize = 3;

/// The work for a formula that the solver does not count itself, from the number of its gates.
pub fn price(d: &Dag, root: N) -> u64 {
    // how many of the lowest bits of a value matter
    let mut need: FxMap<N, u8> = FxMap::default();
    need.insert(root, d.width(root));
    let mut gates = 0u64;
    for n in d.cone(&[root]).iter().rev().filter(|n| d.number(**n).is_none()) {
        let (x, h) = (d.at(*n), need.get(n).copied().unwrap_or(0));
        let (w, h64) = (x.w as u64, h as u64);
        let set = |n: N| d.number(n).map(|v| (v & ones(h)).count_ones() as u64);
        gates += match x.f {
            _ if h == 0 => 0,
            F::In | F::Con | F::Cat | F::Cut | F::Sext => 0,
            F::Mul => h64 * set(x.a).or(set(x.b)).unwrap_or(h64),
            F::HighU | F::HighS => 4 * w * w,
            F::DivU | F::RemU | F::DivS | F::RemS => 8 * w * w,
            F::Shl | F::Shr | F::Sar if d.number(x.b).is_none() => 8 * w,
            F::Table => d.tables[x.b as usize].v.len() as u64 * h64,
            F::Eq | F::Ult | F::Slt => x.c as u64,
            _ => h64,
        };
        for (i, p) in x.parts().enumerate() {
            let m = match x.f {
                _ if h == 0 => 0,
                F::And | F::Or | F::Xor | F::Add | F::Sub | F::Mul => h,
                F::Shl if i == 0 => h,
                F::Pick if i > 0 => h,
                F::Cut => x.b as u8 + h,
                F::Cat if i == 0 => h.saturating_sub(x.c as u8),
                F::Cat => h,
                _ => u8::MAX,
            };
            let old = need.entry(p).or_insert(0);
            *old = m.min(d.width(p)).max(*old)
        }
    }
    gates * GATE
}

/// Asks for each formula of one bit on its own whether it can be 1. `work` is the most for each of
/// them, as the solver counts it: the same everywhere, however busy the computer is. Next to each
/// answer is the work it took, with its [`price`].
pub fn each(d: &Dag, roots: &[N], work: u64, brake: &Brake) -> Vec<(Verdict, u64)> {
    let mut all = vec![(Verdict::Stopped, 0); roots.len()];
    let Some(solver) = Solver::find() else { return all };
    let mut left = vec![];
    for (i, r) in roots.iter().enumerate() {
        match price(d, *r) {
            p if p > work => all[i].0 = Verdict::Open,
            p => left.push((i, p)),
        }
    }
    let mut failed = 0;
    while !left.is_empty() && failed < MOST_FAILED && !brake.on() {
        let text: String = left.iter().map(|(i, _)| alone(d, *i, roots[*i], work)).collect();
        answers(&solver.say(&text, brake).unwrap_or_default(), &mut all);
        left.iter().for_each(|(i, p)| all[*i].1 += p);
        // one that ends the solver takes the later ones with it, so they are asked again
        let done = left.iter().take_while(|x| all[x.0].0 != Verdict::Stopped).count();
        failed += (done == 0) as usize;
        left.drain(..done.max(1));
        left.iter().for_each(|x| all[x.0] = (Verdict::Stopped, 0))
    }
    all
}

/// The question with the number `i` between others.
fn alone(d: &Dag, i: usize, root: N, work: u64) -> String {
    // 0 would be no limit
    let work = work.max(1);
    let mut s = format!("{MARK}\n(set-option :rlimit {work})\n(set-option :produce-models true)\n(echo \"= {i}\")\n");
    let name = |i: u32| format!("x{i}");
    let nodes: Vec<N> = d.cone(&[root]).into_iter().filter(|n| d.at(*n).f == F::In).collect();
    let inputs: Vec<Node> = nodes.iter().map(|n| *d.at(*n)).collect();
    for (x, n) in inputs.iter().zip(&nodes) {
        let sort = if x.w == 1 { "Bool".into() } else { format!("(_ BitVec {})", x.w) };
        _ = writeln!(s, "(declare-fun x{} () {sort})", x.a);
        let (sure, is) = (!d.may(*n) & ones(x.w) | d.must(*n), d.must(*n));
        _ = match x.w {
            _ if sure == 0 => Ok(()),
            1 if is == 1 => writeln!(s, "(assert x{})", x.a),
            1 => writeln!(s, "(assert (not x{}))", x.a),
            w => writeln!(s, "(assert (= (bvand x{} {}) {}))", x.a, number(sure, w), number(is, w)),
        }
    }
    assertions(&mut s, d, &[root], &name);
    s += "(check-sat)\n(get-info :rlimit)\n";
    if !inputs.is_empty() {
        s += "(get-value (";
        inputs.iter().for_each(|x| _ = write!(s, "x{} ", x.a));
        s += "))\n"
    }
    s + "(reset)\n"
}

fn answers(said: &str, all: &mut [(Verdict, u64)]) {
    for part in said.split("= ").skip(1) {
        let (i, rest) = part.split_once(char::is_whitespace).unwrap_or((part, ""));
        let Some(v) = i.trim().parse().ok().and_then(|i: usize| all.get_mut(i)) else { continue };
        let mut words = rest.split(|c: char| c.is_whitespace() || "()\"".contains(c)).filter(|w| !w.is_empty());
        let say = match words.next() {
            Some("unsat") => Verdict::Never,
            Some("sat") => {
                let words: Vec<&str> = words.collect();
                let pairs = words.windows(2).filter_map(|p| {
                    let n = p[0].strip_prefix('x')?.parse().ok()?;
                    let v = match p[1] {
                        "true" => 1,
                        "false" => 0,
                        v if v.starts_with("#x") => u64::from_str_radix(&v[2..], 16).ok()?,
                        v if v.starts_with("#b") => u64::from_str_radix(&v[2..], 2).ok()?,
                        _ => return None,
                    };
                    Some((n, v))
                });
                Verdict::Is(pairs.collect())
            }
            Some("unknown") => Verdict::Open,
            _ => Verdict::Stopped,
        };
        let took = rest.split(":rlimit").nth(1).and_then(|r| r.trim_start().split(')').next()?.trim().parse().ok());
        *v = (say, took.unwrap_or(0))
    }
}

pub struct Question {
    runs: [Option<Run>; 2],
    asked: [bool; 2],
    said: [Option<Answer>; 2],
    t0: Instant,
    time: Duration,
    patience: Duration,
    _room: Private,
}

impl Question {
    pub fn age(&self) -> Duration {
        self.t0.elapsed()
    }

    pub fn answer(&mut self) -> Option<Answer> {
        for i in 0..2 {
            if self.said[i].is_none() && self.runs[i].as_mut().is_some_and(|r| r.done()) {
                self.said[i] = Some(self.runs[i].take().unwrap().answer());
                self.patience = self.patience.min(2 * self.age() + Duration::from_secs(1))
            }
        }
        let gone = |i: usize| self.said[i].is_some() || !self.asked[i];
        match &self.said {
            [Some(a @ Answer::Is(_)), _] => return Some(a.clone()),
            [_, Some(Answer::Never)] => return Some(Answer::Never),
            [_, Some(a)] if gone(0) => return Some(a.clone()),
            [Some(a), None] if !self.asked[1] => return Some(a.clone()),
            _ => {}
        }
        if self.age() > if self.said[1].is_some() { self.patience } else { self.time } {
            return Some(self.said[1].take().unwrap_or(Answer::Open(late(self.age()))));
        }
        None
    }

    pub fn wait(&mut self, time: Duration, brake: &Brake) -> Result<Option<Answer>, String> {
        let end = Instant::now() + time;
        loop {
            let a = self.answer();
            if a.is_some() || Instant::now() >= end {
                return Ok(a);
            }
            brake.check()?;
            std::thread::sleep(Duration::from_millis(2))
        }
    }
}

pub fn late(t: Duration) -> String {
    match t.as_secs() {
        0 => "the time ran out before z3 had an answer".into(),
        n => format!("z3 had no answer after {n} s"),
    }
}

const MEMORY: u32 = 2048;

struct Run {
    c: Child,
    out: Option<std::thread::JoinHandle<String>>,
}

impl Run {
    fn done(&mut self) -> bool {
        self.out.as_ref().is_none_or(|o| o.is_finished())
    }

    fn answer(mut self) -> Answer {
        read(&self.out.take().and_then(|o| o.join().ok()).unwrap_or_default())
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        _ = self.c.kill();
        _ = self.c.wait();
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    Is(Vec<(String, u8)>),
    Never,
    Open(String),
}

fn read(s: &str) -> Answer {
    let (first, rest) = s.trim_start().split_once('\n').unwrap_or((s.trim(), ""));
    match first.trim() {
        "sat" => {
            let mut w =
                rest.split(|c: char| c.is_whitespace() || "()".contains(c)).filter(|w| !w.is_empty() && *w != "_");
            let mut v = vec![];
            while let (Some(n), Some(x)) = (w.next(), w.next()) {
                let x = match x.split_at_checked(2) {
                    Some(("#x", h)) => u8::from_str_radix(h, 16).ok(),
                    Some(("#b", b)) => u8::from_str_radix(b, 2).ok(),
                    Some(("bv", d)) => d.parse().ok().inspect(|_| _ = w.next()),
                    _ => None,
                };
                match x {
                    Some(x) => v.push((n.to_string(), x)),
                    None => return Answer::Open(format!("an unreadable answer: {}", crate::say::short(rest))),
                }
            }
            Answer::Is(v)
        }
        "unsat" => Answer::Never,
        "" => Answer::Open("it ended without an answer".into()),
        "unknown" | "timeout" => Answer::Open("the solver gave up".into()),
        e => Answer::Open(crate::say::short(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solver() -> Option<Solver> {
        let s = Solver::find();
        if s.is_none() {
            eprintln!("skipped, there is no solver: {GET}")
        }
        s
    }

    fn bytes() -> Vec<Byte> {
        (0..8).map(|i| Byte { i, name: format!("in_{i}"), wish: Some((0x20, 0x7e)) }).collect()
    }

    fn ask(s: &Solver, d: &Dag, roots: &[N], b: &[Byte], wishes: bool) -> Answer {
        let t = [question(d, roots, b, true).filter(|_| wishes), Some(text(d, roots, b, "a note"))];
        s.begin(t, Duration::from_secs(60)).unwrap().wait(Duration::from_secs(70), &Brake::default()).unwrap().unwrap()
    }

    fn dice(seed: u64) -> impl FnMut(usize) -> usize {
        let mut x = seed;
        move |n| {
            x = (x ^ x >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(27);
            (x >> 20) as usize % n
        }
    }

    fn heap(dice: &mut impl FnMut(usize) -> usize) -> (Dag, Vec<N>) {
        let mut d = Dag::default();
        let mut all: Vec<N> = (0..8).map(|i| d.input(i, dice(256) as u8)).collect();
        let list: Vec<u64> = (0..256).map(|_| dice(1 << 16) as u64).collect();
        while all.len() < 160 {
            let (a, b, c) = (all[dice(all.len())], all[dice(all.len())], all[dice(all.len())]);
            let w = d.width(a);
            let b = if d.width(b) < w { d.zext(b, w) } else { d.cut(b, 0, w) };
            let c = if dice(3) == 0 {
                d.con(dice(256) as u64 & ones(w), w)
            } else if d.width(c) < w {
                d.sext(c, w)
            } else {
                d.cut(c, 0, w)
            };
            let n = match dice(22) {
                0 => d.and(a, b),
                1 => d.or(a, c),
                2 => d.xor(a, c),
                3 => d.add(a, c),
                4 => d.sub(a, b),
                5 => d.mul(a, c),
                6 => d.wide(F::HighU, a, b),
                7 => d.wide(F::HighS, a, b),
                8 => d.wide(F::DivU, a, c),
                9 => d.wide(F::RemU, a, c),
                10 => d.wide(F::DivS, a, c),
                11 => d.wide(F::RemS, a, c),
                12 | 13 if w > 1 => {
                    let few = d.con(15 & ones(w), w);
                    let k = d.and(b, few);
                    d.shift([F::Shl, F::Shr, F::Sar][dice(3)], a, k)
                }
                14 => d.eq(a, b),
                15 => d.ult(a, b),
                16 => d.slt(a, b),
                17 if w <= 32 => d.cat(a, b),
                18 if w < 64 => d.sext(a, w + 1 + dice(64 - w as usize) as u8),
                19 if w > 1 => {
                    let lo = dice(w as usize - 1) as u8;
                    d.cut(a, lo, 1 + dice((w - lo) as usize) as u8)
                }
                20 => {
                    let bit = d.cut(b, 0, 1);
                    d.pick(bit, a, c)
                }
                _ if w >= 8 => {
                    let i = d.cut(a, 0, 8);
                    d.table(i, list.clone(), 16)
                }
                _ => d.not(a),
            };
            all.push(n)
        }
        (d, all)
    }

    #[test]
    fn less_room_changes_no_value() {
        let mut dice = dice(77);
        for _ in 0..300 {
            let (d, all) = heap(&mut dice);
            let few: Vec<(u8, u8)> = (0..8)
                .map(|_| (dice(256) as u8, [1, 10, 26, 256][dice(4)]))
                .map(|(a, n): (u8, usize)| (a, a.saturating_add((n - 1) as u8)))
                .collect();
            let set = |(a, z): (u8, u8)| {
                (a..=z).fold([0; 4], |mut s: Set, v| {
                    s[v as usize / 64] |= 1 << (v % 64);
                    s
                })
            };
            let (small, new) = d.under(&all, &few.iter().enumerate().map(|(i, r)| (i as u32, set(*r))).collect());
            let (big_cone, small_cone) = (d.cone(&all), small.cone(&new));
            let (mut x, mut y) = (vec![], vec![]);
            for _ in 0..20 {
                let now: Vec<u8> = few.iter().map(|(a, z)| a + dice((z - a) as usize + 1) as u8).collect();
                d.eval(&big_cone, |i| now[i as usize], &mut x);
                small.eval(&small_cone, |i| now[i as usize], &mut y);
                for (a, b) in all.iter().zip(&new) {
                    assert_eq!(x[*a as usize], y[*b as usize], "{:?} {now:?} {few:?}", d.at(*a));
                    assert_eq!(y[*b as usize] & !small.may(*b), 0, "{:?} {now:?} {few:?}", d.at(*a))
                }
            }
        }
    }

    #[test]
    fn a_solver_reads_them_as_they_are_meant() {
        let Some(s) = solver() else { return };
        let mut dice = dice(0x1234_5678_9abc_def1);
        for _ in 0..12 {
            let (mut d, all) = heap(&mut dice);
            let now: Vec<u8> = (0..8).map(|_| dice(256) as u8).collect();
            let (cone, mut v) = (d.cone(&all), vec![]);
            d.eval(&cone, |i| now[i as usize], &mut v);
            let mut is = vec![];
            for n in all {
                let x = d.con(v[n as usize], d.width(n));
                is.push(d.eq(n, x))
            }
            for (i, v) in now.iter().enumerate() {
                let (n, v) = (d.input(i as u32, 0), d.con(*v as u64, 8));
                is.push(d.eq(n, v))
            }
            assert_eq!(
                ask(&s, &d, &is, &bytes(), false),
                Answer::Is((0..8).map(|i| (format!("in_{i}"), now[i])).collect())
            );
        }
    }

    #[test]
    fn several_questions_at_once() {
        if solver().is_none() {
            return;
        }
        let mut d = Dag::to_read();
        let (x, b) = (d.open_input(3, 32, 7, u64::MAX, 0), d.open_input(4, 1, 1, 1, 0));
        let (one, three) = (d.con(1, 32), d.con(3, 32));
        let y = d.add(x, one);
        let p = d.mul(x, y);
        let odd = d.cut(p, 0, 1);
        let m = d.mul(x, three);
        let nine = d.con(9, 32);
        let e = d.eq(m, nine);
        let both = d.and(e, b);
        let ask = |roots: &[N], work: u64, brake: &Brake| each(&d, roots, work, brake);
        let all = ask(&[odd, both], 1 << 24, &Brake::default());
        assert_eq!((&all[0].0, &all[1].0), (&Verdict::Never, &Verdict::Is(vec![(3, 3), (4, 1)])));
        assert!(all.iter().all(|x| (1..1 << 24).contains(&x.1)), "{all:?}");
        // neither the order nor what else is asked makes a difference
        assert_eq!(ask(&[both, odd, odd], 1 << 24, &Brake::default()), [1, 0, 0].map(|i| all[i].clone()));
        // 6 divides n * (n * n + 11), which takes the solver a while
        let (zero, six, eleven) = (d.con(0, 22), d.con(6, 32), d.con(11, 32));
        let n = d.cut(x, 0, 10);
        let n = d.cat(zero, n);
        let p = d.mul(n, n);
        let p = d.add(p, eleven);
        let p = d.mul(n, p);
        let r = d.wide(F::RemU, p, six);
        let r = d.cut(r, 0, 2);
        let two = d.con(2, 2);
        let hard = d.eq(r, two);
        let ask = |roots: &[N], work: u64, brake: &Brake| each(&d, roots, work, brake);
        let most = price(&d, hard);
        assert_eq!(ask(&[hard], most - 1, &Brake::default()), [(Verdict::Open, 0)]);
        let said = ask(&[hard, odd], most, &Brake::default());
        assert!(said[0].0 == Verdict::Open && said[0].1 >= 2 * most && said[1] == all[0], "{said:?}");
        assert_eq!(ask(&[hard], 1 << 24, &Brake::default())[0].0, Verdict::Never);
        let brake = Brake::default();
        brake.pull("a test");
        assert_eq!(ask(&[odd], 1 << 24, &brake), [(Verdict::Stopped, 0)])
    }

    #[test]
    fn known_bits_are_a_part_of_the_question() {
        let mut d = Dag::to_read();
        let (x, on, off) =
            (d.open_input(0, 32, 7, u64::MAX, 0), d.open_input(1, 1, 1, 1, 1), d.open_input(2, 1, 0, 0, 0));
        let one = d.con(1, 32);
        let y = d.add(x, one);
        let p = d.mul(x, y);
        // one of two neighbors is even
        let odd = d.cut(p, 0, 1);
        let even = d.not(odd);
        let roots = [d.or(off, odd), d.xor(on, even)];
        let told = [alone(&d, 0, roots[0], 1), alone(&d, 1, roots[1], 1)];
        assert!(told[0].contains("(assert (not x2))") && told[1].contains("(assert x1)"), "{told:?}");
        if solver().is_some() {
            let said = each(&d, &roots, 1 << 24, &Brake::default());
            assert!(said.iter().all(|x| x.0 == Verdict::Never), "{said:?}")
        }
        let mut d = Dag::default();
        let digit = d.open_input(0, 8, 0x31, 0x3f, 0x30);
        let (square, one) = (d.mul(digit, digit), d.con(1, 8));
        let root = d.eq(square, one);
        assert!(text(&d, &[root], &bytes()[..1], "").contains("(and (bvule #x30 in_0) (bvule in_0 #x3f))"));
        assert_eq!(question(&d, &[root], &bytes()[..1], false), None);
        // the same next to more bytes than are looked at one by one
        let sum = (1..=256).fold(digit, |sum, i| {
            let b = d.input(i, 0);
            d.xor(sum, b)
        });
        let root = d.eq(sum, one);
        let all: Vec<Byte> = (0..=256).map(|i| Byte { i, name: format!("in_{i}"), wish: None }).collect();
        let asked = question(&d, &[root], &all, false).unwrap();
        assert!(asked.contains("(and (bvule #x30 in_0) (bvule in_0 #x3f))"), "{asked}")
    }

    #[test]
    fn a_hard_question_ends_in_time() {
        let Some(s) = solver() else { return };
        let mut d = Dag::default();
        let input: Vec<N> = (0..8).map(|i| d.input(i, 1)).collect();
        let half = |d: &mut Dag, b: &[N]| {
            let n = b[1..].iter().fold(b[0], |n, b| d.cat(*b, n));
            d.zext(n, 64)
        };
        let (x, y) = (half(&mut d, &input[..4]), half(&mut d, &input[4..]));
        let (p, want) = (d.mul(x, y), d.con(3_037_000_493 * 4_093_082_899, 64));
        let right = d.eq(p, want);
        let t = Instant::now();
        let mut q = s.begin([None, Some(text(&d, &[right], &bytes(), ""))], Duration::from_millis(300)).unwrap();
        assert_eq!(q.wait(Duration::from_millis(50), &Brake::default()), Ok(None));
        let a = q.wait(Duration::from_secs(5), &Brake::default()).unwrap().unwrap();
        assert!(matches!(a, Answer::Open(_)), "{a:?}");
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed())
    }

    #[test]
    fn a_checksum_is_solved() {
        let Some(s) = solver() else { return };
        let mut d = Dag::default();
        let input: Vec<N> = (0..8).map(|i| d.input(i, b'A')).collect();
        let list: Vec<u64> = (0..256u64)
            .map(|i| (0..8).fold(i, |c, _| if c & 1 == 1 { c >> 1 ^ 0xedb8_8320 } else { c >> 1 }))
            .collect();
        let mut sum = d.con(0xffff_ffff, 32);
        for b in input {
            let b = d.zext(b, 32);
            let i = d.xor(sum, b);
            let i = d.cut(i, 0, 8);
            let (t, rest) = (d.table(i, list.clone(), 32), d.shr_by(sum, 8));
            sum = d.xor(rest, t)
        }
        let want = d.con(0x1234_5678, 32);
        let right = d.eq(sum, want);
        let Answer::Is(v) = ask(&s, &d, &[right], &bytes(), true) else { panic!("no answer") };
        assert!(v.iter().all(|x| (0x20..0x7f).contains(&x.1)), "{v:?}");
        let (cone, mut e) = (d.cone(&[right]), vec![]);
        d.eval(&cone, |i| v[i as usize].1, &mut e);
        assert_eq!(e[right as usize], 1);
        let other = d.not(right);
        assert_eq!(ask(&s, &d, &[right, other], &bytes(), true), Answer::Never)
    }
}
