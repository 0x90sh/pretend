//! Expressions over a moment: `eax==5 and [rdi]!=0`, `u8:input[0]`, `[rsp+8]`, `arg0`. Values are
//! unsigned 64-bit numbers that remember their width; a memory operand without a width takes that of
//! the other side, so `al==[rbx+rcx]` compares one byte.

use crate::say::short;
use pretend_core::arch::{Arch, Slot};
use pretend_core::cpu::{reg, Regs, AF, CF, OF, PF, SF, V, ZF};
use pretend_core::Cpu;
use pretend_os::{Machine, Os};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Num(u64),
    /// General register, shift, width in bytes.
    Reg(u8, u8, u8),
    Pc,
    Flags,
    Flag(u64),
    Seg(u8),
    /// Vector register, first byte, width in bytes.
    Vec(u8, u8, u8),
    Slot(Slot, u8),
    /// Memory at an address, its width in bytes (0 if not given), and whether it is signed.
    Mem(Box<Expr>, u8, bool),
    Input(Box<Expr>, u8),
    Arg(u8),
    Count,
    Thread,
    Un(char, Box<Expr>),
    Bin(Op, Box<Expr>, Box<Expr>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Op {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Slt,
    Sle,
    Sgt,
    Sge,
    BitOr,
    Xor,
    BitAnd,
    Shl,
    Shr,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

#[derive(Clone, Copy, Default)]
pub struct Over<'a> {
    pub writes: &'a [(u64, Vec<u8>)],
    pub fresh: &'a [(u64, u64)],
}

impl Over<'_> {
    pub fn peek(&self, c: &mut Cpu, at: u64, b: &mut [u8]) -> usize {
        let mut n = c.peek(at, b);
        while let Some(f) = self.fresh.iter().find(|f| n < b.len() && (f.0..f.1).contains(&(at + n as u64))) {
            let end = b.len().min((f.1 - at) as usize);
            b[n..end].fill(0);
            n = end;
            n += c.peek(at + n as u64, &mut b[n..])
        }
        for (w, d) in self.writes {
            let (from, to) = (at.max(*w), (at + n as u64).min(w + d.len() as u64));
            if from < to {
                b[(from - at) as usize..(to - at) as usize].copy_from_slice(&d[(from - w) as usize..(to - w) as usize])
            }
        }
        n
    }
}

pub struct Env<'a> {
    pub input: Arc<Vec<u8>>,
    pub windows: bool,
    pub go: (u64, u64),
    pub thread: u32,
    pub ahead: u64,
    pub over: Over<'a>,
}

impl Env<'_> {
    pub fn of(m: &Machine) -> Env<'static> {
        let windows = matches!(m.sys.os, Os::Windows(_));
        Env {
            input: m.sys.world.input.data.clone(),
            windows,
            go: m.sys.go,
            thread: m.tid(),
            ahead: 0,
            over: Over::default(),
        }
    }
}

pub type Find<'a> = &'a dyn Fn(&str) -> Option<u64>;

const REGS: [&str; 16] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "8", "9", "10", "11", "12", "13", "14", "15"];

pub fn reg_named(n: &str) -> Option<(u8, u8, u8)> {
    let find = |s: &str| REGS.iter().position(|r| *r == s).map(|i| i as u8);
    if let Some(x) = n.strip_prefix('r') {
        if let Some(i) = find(x) {
            return Some((i, 0, 8));
        }
        for (end, w) in [("d", 4), ("w", 2), ("b", 1)] {
            if let Some(i) = x.strip_suffix(end).and_then(find).filter(|i| *i > 7) {
                return Some((i, 0, w));
            }
        }
        return None;
    }
    if let Some(i) = n.strip_prefix('e').and_then(find).filter(|i| *i < 8) {
        return Some((i, 0, 4));
    }
    if let Some(i) = find(n).filter(|i| *i < 8) {
        return Some((i, 0, 2));
    }
    let b = n.as_bytes();
    if b.len() == 2 && b"abcd".contains(&b[0]) {
        let i = [0, 3, 1, 2][(b[0] - b'a') as usize];
        return match b[1] {
            b'l' => Some((i, 0, 1)),
            b'h' => Some((i, 8, 1)),
            _ => None,
        };
    }
    if let (b'k', Some(i @ b'0'..=b'7'), 2) = (b[0], b.get(1), b.len()) {
        return Some((reg::K0 + i - b'0', 0, 8));
    }
    match n {
        "spl" => Some((4, 0, 1)),
        "bpl" => Some((5, 0, 1)),
        "sil" => Some((6, 0, 1)),
        "dil" => Some((7, 0, 1)),
        "fs_base" => Some((reg::FSB, 0, 8)),
        "gs_base" => Some((reg::GSB, 0, 8)),
        _ => None,
    }
}

/// Number and size of a vector register of x86.
pub fn vector_named(n: &str) -> Option<(u8, usize)> {
    let sizes = [("xmm", 16), ("ymm", 32), ("zmm", 64)];
    let (i, w) = sizes.into_iter().find_map(|(p, w)| Some((n.strip_prefix(p)?, w)))?;
    let i = i.parse::<u8>().ok().filter(|i| *i < 32)?;
    Some((if i < 16 { i } else { i - 16 + reg::V16 }, w))
}

/// The first `n` bytes of a vector register.
pub fn vector_bytes(regs: &pretend_core::Regs, i: u8, n: usize) -> Vec<u8> {
    let [low, high] = if n > 32 { regs.zmm(i as usize) } else { [regs.v[i as usize], V::default()] };
    [low.bytes().as_slice(), high.bytes()].concat()[..n].to_vec()
}

pub fn reg_of(arch: Arch, n: &str) -> Option<Expr> {
    if arch == Arch::X86 {
        return reg_named(n).map(|(r, s, w)| Expr::Reg(r, s, w));
    }
    let f = arch.names()?;
    let s = f.slot(n).or_else(|| match n {
        "sp" => Some(Slot::R(f.sp, 0, 64)),
        "lr" if f.link != reg::ZERO => Some(Slot::R(f.link, 0, 64)),
        "flags" => Some(Slot::Flags),
        _ => None,
    })?;
    Some(match s {
        Slot::R(r, from, n @ (8 | 16 | 32 | 64)) if from % 8 == 0 => Expr::Reg(r, from, n / 8),
        Slot::V(r, from, n) => Expr::Vec(r, from, n),
        Slot::Pc => Expr::Pc,
        s => Expr::Slot(s, 8),
    })
}

pub fn reg_text(arch: Arch, r: u8, shift: u8, wide: u8) -> String {
    let Some(f) = arch.names().filter(|_| arch != Arch::X86) else { return x86_text(r, shift, wide) };
    let all = || f.regs.iter().chain(f.more);
    let exact = |s: &Slot| *s == Slot::R(r, shift, wide * 8);
    let holds =
        |s: &Slot| matches!(s, Slot::R(k, from, n) if *k == r && *from <= shift && from + n >= shift + 8 * wide);
    let n = all()
        .find(|x| exact(&x.1))
        .or_else(|| all().find(|x| holds(&x.1)))
        .or_else(|| all().find(|x| matches!(x.1, Slot::R(k, ..) if k == r)));
    n.map_or_else(|| if r >= reg::FN { "flags".into() } else { format!("register {r}") }, |x| x.0.to_string())
}

/// The name of a register or, for the number of an upper half, of the 512-bit register around it.
pub fn vec_text(arch: Arch, r: u8) -> String {
    let Some(f) = arch.names().filter(|_| arch != Arch::X86) else {
        let (slot, up) = (r % reg::VECS as u8, r >= reg::VECS as u8);
        let i = if slot < reg::V16 { slot } else { slot - reg::V16 + 16 };
        return format!("{}mm{i}", if up { 'z' } else { 'x' });
    };
    f.regs
        .iter()
        .chain(f.more)
        .filter(|x| matches!(x.1, Slot::V(k, ..) if k == r))
        .max_by_key(|x| if let Slot::V(_, _, n) = x.1 { n } else { 0 })
        .map_or(format!("vector {r}"), |x| x.0.to_string())
}

fn x86_text(r: u8, shift: u8, wide: u8) -> String {
    let long = |i: u8| if i < 8 { format!("r{}", REGS[i as usize]) } else { format!("r{i}") };
    let all = (0..16).flat_map(|i| {
        let (l, x) = (long(i), REGS[i as usize]);
        let rest = if i < 8 {
            vec![format!("e{x}"), x.to_string()]
        } else {
            vec![format!("{l}d"), format!("{l}w"), format!("{l}b")]
        };
        std::iter::once(l).chain(rest)
    });
    if (reg::K0..reg::K0 + 8).contains(&r) {
        return format!("k{}", r - reg::K0);
    }
    let short = ["al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "spl", "bpl", "sil", "dil", "fs_base", "gs_base"]
        .map(String::from);
    all.chain(short).find(|n| reg_named(n) == Some((r, shift, wide))).unwrap_or(format!("register {r}"))
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(u64),
    Name(String),
    Sym(&'static str),
}

/// Limits the parts of one expression and the nesting of brackets. The tree is walked recursively,
/// so its depth has to be bounded.
const MOST_PARTS: usize = 1000;
const MOST_DEPTH: u32 = 64;

fn scan(s: &str, find: Option<Find>) -> Result<Vec<Tok>, String> {
    const SYMS: [&str; 27] = [
        "s<=", "s>=", "s<", "s>", "==", "!=", "<=", ">=", "<<", ">>", "&&", "||", "+", "-", "*", "/", "%", "&", "|",
        "^", "~", "<", ">", "(", ")", "[", "]",
    ];
    let b = s.as_bytes();
    let mut v = vec![];
    let mut i = 0;
    'next: while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if v.len() >= MOST_PARTS {
            return Err(format!("the expression is too long, the limit is {MOST_PARTS} numbers, names and operators"));
        }
        if let Some(find) = find {
            let start =
                i + s[i..].split_once(':').filter(|(w, _)| width_word(w).is_some()).map_or(0, |(w, _)| w.len() + 1);
            let sum = |n: &str| n.rsplit_once('+').is_some_and(|p| number(p.1).is_some());
            let ends = crate::mangled::ends(&s[start..]).into_iter().rev().map(|n| start + n);
            let known = ends.filter(|end| !sum(&s[start..*end])).find(|end| find(&s[start..*end]).is_some());
            if let Some(end) = known.or_else(|| crate::mangled::end(&s[start..]).map(|n| start + n)) {
                v.push(Tok::Name(format!("{}`{}", &s[i..start], &s[start..end])));
                i = end;
                continue;
            }
        }
        for y in SYMS {
            if s[i..].starts_with(y) {
                v.push(Tok::Sym(y));
                i += y.len();
                continue 'next;
            }
        }
        if b[i] == b'\'' || b[i] == b'"' {
            let q = b[i];
            let end = b[i + 1..].iter().position(|c| *c == q).ok_or("missing closing quote")? + i + 1;
            let t = &b[i + 1..end];
            if t.is_empty() || t.len() > 8 {
                return Err("a string in an expression has 1 to 8 characters".into());
            }
            let mut n = [0; 8];
            n[..t.len()].copy_from_slice(t);
            v.push(Tok::Num(u64::from_le_bytes(n)));
            i = end + 1;
            continue;
        }
        if b[i] == b'`' {
            let end = b[i + 1..].iter().position(|c| *c == b'`').ok_or("missing closing `")? + i + 1;
            v.push(Tok::Name(format!("`{}", &s[i + 1..end])));
            i = end + 1;
            continue;
        }
        let start = i;
        // the ! in kernel32!Sleep belongs to the name, the one in eax!=0 does not
        while i < b.len()
            && (b[i].is_ascii_alphanumeric() || b"_.$@!:?".contains(&b[i]) || b[i] >= 0x80)
            && !b[i..].starts_with(b"!=")
        {
            i += 1
        }
        if start == i {
            return Err(format!("unexpected {:?} in {:?}", s[i..].chars().next().unwrap_or(' '), short(s)));
        }
        let w = &s[start..i];
        v.push(match number(w) {
            Some(n) => Tok::Num(n),
            None => Tok::Name(w.into()),
        })
    }
    Ok(v)
}

pub fn number(w: &str) -> Option<u64> {
    let w = w.replace('_', "");
    if let Some(h) = w.strip_prefix("0x").or(w.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).ok();
    }
    if let Some(h) = w.strip_prefix("0b") {
        return u64::from_str_radix(h, 2).ok();
    }
    w.parse().ok()
}

fn width_word(w: &str) -> Option<(u8, bool)> {
    Some(match w {
        "u8" | "byte" => (1, false),
        "u16" | "word" => (2, false),
        "u32" | "dword" => (4, false),
        "u64" | "qword" => (8, false),
        "i8" => (1, true),
        "i16" => (2, true),
        "i32" => (4, true),
        "i64" => (8, true),
        _ => return None,
    })
}

struct Parser<'a> {
    t: Vec<Tok>,
    i: usize,
    depth: u32,
    find: Find<'a>,
    arch: Arch,
}

const LEVELS: &[&[(&str, Op)]] = &[
    &[("or", Op::Or), ("||", Op::Or)],
    &[("and", Op::And), ("&&", Op::And)],
    &[
        ("==", Op::Eq),
        ("!=", Op::Ne),
        ("<=", Op::Le),
        (">=", Op::Ge),
        ("<", Op::Lt),
        (">", Op::Gt),
        ("s<=", Op::Sle),
        ("s>=", Op::Sge),
        ("s<", Op::Slt),
        ("s>", Op::Sgt),
    ],
    &[("|", Op::BitOr)],
    &[("^", Op::Xor)],
    &[("&", Op::BitAnd)],
    &[("<<", Op::Shl), (">>", Op::Shr)],
    &[("+", Op::Add), ("-", Op::Sub)],
    &[("*", Op::Mul), ("/", Op::Div), ("%", Op::Rem)],
];

const SUMS: usize = 7;

impl Parser<'_> {
    fn sym(&mut self, s: &str) -> bool {
        let hit = match self.t.get(self.i) {
            Some(Tok::Sym(x)) => *x == s,
            Some(Tok::Name(n)) => n == s,
            _ => false,
        };
        self.i += hit as usize;
        hit
    }

    fn level(&mut self, l: usize) -> Result<Expr, String> {
        if l == LEVELS.len() {
            return self.unary();
        }
        let a = self.level(l + 1)?;
        self.level_from(l, a)
    }

    fn level_from(&mut self, l: usize, mut a: Expr) -> Result<Expr, String> {
        'more: loop {
            for (s, op) in LEVELS[l] {
                if self.sym(s) {
                    let b = self.level(l + 1)?;
                    let (x, y) = fit(a, b);
                    a = Expr::Bin(*op, Box::new(x), Box::new(y));
                    continue 'more;
                }
            }
            return Ok(a);
        }
    }

    fn unary(&mut self) -> Result<Expr, String> {
        self.depth += 1;
        if self.depth > MOST_DEPTH {
            return Err(format!("brackets or operators are nested too deeply, the limit is {MOST_DEPTH}"));
        }
        let e = self.unary_in();
        self.depth -= 1;
        e
    }

    fn unary_in(&mut self) -> Result<Expr, String> {
        for (s, c) in [("-", '-'), ("~", '~'), ("not", '!')] {
            if self.sym(s) {
                return Ok(Expr::Un(c, Box::new(self.unary()?)));
            }
        }
        self.atom()
    }

    fn inside(&mut self, end: &str) -> Result<Expr, String> {
        let e = self.level(0)?;
        if self.sym(end) {
            Ok(e)
        } else {
            Err(format!("missing {end}"))
        }
    }

    fn atom(&mut self) -> Result<Expr, String> {
        let t = self.t.get(self.i).cloned().ok_or("unexpected end of the expression")?;
        self.i += 1;
        match t {
            Tok::Num(n) => Ok(Expr::Num(n)),
            Tok::Sym("(") => self.inside(")"),
            Tok::Sym("[") => Ok(Expr::Mem(Box::new(self.inside("]")?), 0, false)),
            Tok::Sym(s) => Err(format!("unexpected {s:?}")),
            Tok::Name(n) => self.name(&n),
        }
    }

    fn name(&mut self, n: &str) -> Result<Expr, String> {
        if n.len() > 4096 {
            return Err(format!("the name {:?} is too long", short(n)));
        }
        if let Some(n) = n.strip_prefix('`') {
            return (self.find)(n).map(Expr::Num).ok_or_else(|| format!("unknown name {:?}", short(n)));
        }
        let word = width_word;
        if let Some((w, rest)) = n.split_once(':').and_then(|(a, b)| Some((word(a)?, b))) {
            let e = if rest.is_empty() {
                self.unary()?
            } else {
                let first = match number(rest) {
                    Some(n) => Expr::Num(n),
                    None if !rest.starts_with('`') && rest.matches(':').count() > 8 => {
                        return Err(format!("too many : in {:?}", short(n)))
                    }
                    None => self.name(rest)?,
                };
                let first = self.level_from(SUMS + 1, first)?;
                self.level_from(SUMS, first)?
            };
            return Ok(match e {
                Expr::Input(i, _) => Expr::Input(i, w.0),
                Expr::Mem(at, 0, _) => Expr::Mem(at, w.0, w.1),
                e => Expr::Mem(Box::new(e), w.0, w.1),
            });
        }
        if let Some(w) = word(n) {
            if self.sym("[") {
                return Ok(Expr::Mem(Box::new(self.inside("]")?), w.0, w.1));
            }
        }
        let low = n.to_ascii_lowercase();
        if let Some(e) = reg_of(self.arch, &low) {
            let mask = self.arch == Arch::X86 && matches!(e, Expr::Reg(reg::K0.., ..));
            return Ok((self.find)(n).filter(|_| mask).map_or(e, Expr::Num));
        }
        let x86 = self.arch == Arch::X86;
        let flag = |f| Ok(Expr::Flag(f));
        match low.as_str() {
            "pc" => return Ok(Expr::Pc),
            "rip" | "eip" if x86 => return Ok(Expr::Pc),
            "eflags" | "rflags" | "flags" if x86 => return Ok(Expr::Flags),
            "gsbase" if x86 => return Ok(Expr::Reg(pretend_core::cpu::reg::GSB as u8, 0, 8)),
            "fsbase" if x86 => return Ok(Expr::Reg(pretend_core::cpu::reg::FSB as u8, 0, 8)),
            "zf" if x86 => return flag(ZF),
            "cf" if x86 => return flag(CF),
            "sf" if x86 => return flag(SF),
            "of" if x86 => return flag(OF),
            "pf" if x86 => return flag(PF),
            "af" if x86 => return flag(AF),
            "count" | "now" => return Ok(Expr::Count),
            "thread" | "tid" => return Ok(Expr::Thread),
            "ret" => return Ok(Expr::Reg(self.arch.names().map_or(0, |f| f.ret), 0, 8)),
            "true" => return Ok(Expr::Num(1)),
            "false" => return Ok(Expr::Num(0)),
            "input" | "stdin" => {
                if self.sym("[") {
                    return Ok(Expr::Input(Box::new(self.inside("]")?), 1));
                }
                return Err("the input needs a position: input[0]".into());
            }
            _ => {}
        }
        if low == "arg" {
            for (open, close) in [("[", "]"), ("(", ")")] {
                if self.sym(open) {
                    return match self.inside(close)? {
                        Expr::Num(i) if i < 32 => Ok(Expr::Arg(i as u8)),
                        _ => Err("arg0 to arg31 are the arguments of a function at its first instruction".into()),
                    };
                }
            }
        }
        if let Some(i) = low.strip_prefix("arg").and_then(|i| i.parse().ok()).filter(|i| *i < 32) {
            return Ok(Expr::Arg(i));
        }
        if let Some(i) = ["es", "cs", "ss", "ds", "fs", "gs"].iter().position(|s| *s == low).filter(|_| x86) {
            return Ok(Expr::Seg(i as u8));
        }
        if let Some((r, part)) = low.split_once('.').filter(|_| !x86) {
            if let Some(Expr::Vec(r, a, all)) = reg_of(self.arch, r) {
                let (w, k) = part.split_once('.').unwrap_or((part, "0"));
                let w = word(w).map(|w| w.0).ok_or("the form is v0.u32.1")?;
                let k: u8 = k.parse().ok().filter(|k: &u8| *k < all / w).ok_or("the register has no such element")?;
                return Ok(Expr::Vec(r, a + k * w, w));
            }
        }
        if x86 {
            let mut p = low.split('.');
            if let Some((i, size)) = p.next().and_then(vector_named) {
                let w = p.next().map_or(Some(8), |w| word(w).map(|w| w.0)).ok_or("the form is xmm0.u32.1")?;
                let k: u8 = p
                    .next()
                    .map_or(Some(0), |k| k.parse().ok())
                    .filter(|k| *k < size.max(32) as u8 / w)
                    .ok_or("the register has no such element")?;
                let up = if k * w >= 32 { reg::VECS as u8 } else { 0 };
                return Ok(Expr::Vec(i + up, k * w % 32, w));
            }
        }
        (self.find)(n).map(Expr::Num).ok_or_else(|| format!("{n:?} is neither a register nor a known name"))
    }
}

fn width(e: &Expr) -> u8 {
    match e {
        Expr::Reg(_, _, w) | Expr::Input(_, w) | Expr::Mem(_, w, _) | Expr::Slot(_, w) => *w,
        Expr::Vec(_, _, w) => (*w).min(8),
        Expr::Un(_, e) => width(e),
        Expr::Bin(op, a, b) if *op as u8 >= Op::BitOr as u8 => width(a).max(width(b)),
        _ => 0,
    }
}

fn fit(a: Expr, b: Expr) -> (Expr, Expr) {
    let one = |x: Expr, w: u8| match x {
        Expr::Mem(at, 0, s) if w != 0 => Expr::Mem(at, w, s),
        x => x,
    };
    let (wa, wb) = (width(&a), width(&b));
    (one(a, wb), one(b, wa))
}

impl Expr {
    pub fn parse(s: &str, arch: Arch, find: Find) -> Result<Expr, String> {
        let plain = Expr::parsed(scan(s, None), s, arch, find);
        if plain.is_ok() || s.len() > 1000 {
            return plain;
        }
        let long = Expr::parsed(scan(s, Some(find)), s, arch, find);
        if long.is_ok() || s.contains("::") || s.contains(".(") {
            long
        } else {
            plain
        }
    }

    fn parsed(t: Result<Vec<Tok>, String>, s: &str, arch: Arch, find: Find) -> Result<Expr, String> {
        let mut p = Parser { t: t?, i: 0, depth: 0, find, arch };
        if p.t.is_empty() {
            return Err("the expression is empty".into());
        }
        let e = p.level(0)?;
        match p.t.get(p.i) {
            None => Ok(e),
            Some(Tok::Num(n)) => Err(format!("unexpected {n} in {:?}", short(s))),
            Some(Tok::Name(t)) => Err(format!("unexpected {:?} in {:?}", short(t), short(s))),
            Some(Tok::Sym(t)) => Err(format!("unexpected {t} in {:?}", short(s))),
        }
    }

    pub fn eval_in(&self, c: &mut Cpu, e: &Env) -> Option<u64> {
        Some(match self {
            Expr::Num(n) => *n,
            Expr::Reg(r, s, w) => c.regs.r[*r as usize] >> s & pretend_core::cpu::mask(*w),
            Expr::Pc => c.regs.at(),
            Expr::Flags => c.regs.eflags(),
            Expr::Flag(f) => (c.regs.arith() & f != 0) as u64,
            Expr::Seg(i) => c.regs.seg[*i as usize] as u64,
            Expr::Vec(r, at, w) => {
                let v = c.regs.half(*r as usize);
                let b = v.bytes();
                num(&b[*at as usize..][..(*w).min(8) as usize])
            }
            Expr::Slot(s, _) => c.regs.read_slot(*s) as u64,
            Expr::Mem(a, w, signed) => {
                let at = a.eval_in(c, e)?;
                let w = if *w == 0 { c.regs.bits as u8 / 8 } else { *w };
                let mut b = [0; 8];
                if e.over.peek(c, at, &mut b[..w as usize]) < w as usize {
                    return None;
                }
                let v = c.regs.number(&b[..w as usize]);
                if *signed {
                    pretend_core::cpu::sext(v, w) as u64
                } else {
                    v
                }
            }
            Expr::Input(i, w) => {
                let i = i.eval_in(c, e)? as usize;
                num(e.input.get(i..i.checked_add(*w as usize)?)?)
            }
            Expr::Arg(i) => arg_over(c, e.over, e.windows, e.go, *i as usize)?,
            Expr::Count => c.icount + e.ahead,
            Expr::Thread => e.thread as u64,
            Expr::Un(kind, x) => {
                let v = x.eval_in(c, e)?;
                match kind {
                    '-' => v.wrapping_neg(),
                    '~' => {
                        let w = width(x);
                        !v & if w == 0 { u64::MAX } else { pretend_core::cpu::mask(w) }
                    }
                    _ => (v == 0) as u64,
                }
            }
            Expr::Bin(op, a, b) => {
                let x = a.eval_in(c, e)?;
                match op {
                    Op::And if x == 0 => return Some(0),
                    Op::Or if x != 0 => return Some(1),
                    _ => {}
                }
                let y = b.eval_in(c, e)?;
                let w = match (width(a), width(b)) {
                    (0, 0) => 8,
                    (0, w) | (w, 0) => w,
                    (v, w) => v.min(w),
                };
                let s = |v| pretend_core::cpu::sext(v, w);
                match op {
                    Op::Or | Op::And => (y != 0) as u64,
                    // -1 matches at every width
                    Op::Eq => (x == y || (matches!(**b, Expr::Un('-', _)) && s(x) == s(y))) as u64,
                    Op::Ne => (x != y && !(matches!(**b, Expr::Un('-', _)) && s(x) == s(y))) as u64,
                    Op::Lt => (x < y) as u64,
                    Op::Le => (x <= y) as u64,
                    Op::Gt => (x > y) as u64,
                    Op::Ge => (x >= y) as u64,
                    Op::Slt => (s(x) < s(y)) as u64,
                    Op::Sle => (s(x) <= s(y)) as u64,
                    Op::Sgt => (s(x) > s(y)) as u64,
                    Op::Sge => (s(x) >= s(y)) as u64,
                    Op::BitOr => x | y,
                    Op::Xor => x ^ y,
                    Op::BitAnd => x & y,
                    Op::Shl => x.checked_shl(y as u32).unwrap_or(0),
                    Op::Shr => x.checked_shr(y as u32).unwrap_or(0),
                    Op::Add => x.wrapping_add(y),
                    Op::Sub => x.wrapping_sub(y),
                    Op::Mul => x.wrapping_mul(y),
                    Op::Div => x.checked_div(y)?,
                    Op::Rem => x.checked_rem(y)?,
                }
            }
        })
    }

    pub fn of_thread(&self) -> bool {
        match self {
            Expr::Thread => true,
            Expr::Mem(a, ..) | Expr::Input(a, _) | Expr::Un(_, a) => a.of_thread(),
            Expr::Bin(_, a, b) => a.of_thread() || b.of_thread(),
            _ => false,
        }
    }

    pub fn eval(&self, m: &mut Machine) -> Option<u64> {
        let e = Env::of(m);
        self.eval_in(&mut m.cpu, &e)
    }

    pub fn is_true(&self, m: &mut Machine) -> bool {
        self.eval(m).is_some_and(|v| v != 0)
    }

    pub fn every(&self) -> Vec<&Expr> {
        match self {
            Expr::Bin(Op::And, a, b) => [a.every(), b.every()].concat(),
            e => vec![e],
        }
    }

    pub fn width(&self) -> u8 {
        width(self)
    }

    /// Whether memory is read at an address that is itself read from memory.
    pub fn is_nested(&self) -> bool {
        fn reads(e: &Expr) -> bool {
            match e {
                Expr::Mem(..) => true,
                Expr::Un(_, a) => reads(a),
                Expr::Bin(_, a, b) => reads(a) || reads(b),
                _ => false,
            }
        }
        reads(self)
    }

    /// The expression with a bracket around every part.
    pub fn text(&self, arch: Arch) -> String {
        match self {
            Expr::Num(n) if *n < 10 => n.to_string(),
            Expr::Num(n) => format!("{n:#x}"),
            Expr::Reg(r, s, w) => reg_text(arch, *r, *s, *w),
            Expr::Pc => "pc".into(),
            Expr::Arg(i) => format!("arg{i}"),
            Expr::Mem(a, w, signed) => {
                let a = a.text(arch);
                let a = if a.starts_with('(') { a } else { format!("({a})") };
                match w {
                    0 => format!("[{}]", &a[1..a.len() - 1]),
                    w => format!("{}{}:{a}", if *signed { 'i' } else { 'u' }, w * 8),
                }
            }
            Expr::Un(c, a) => format!("{c}{}", a.text(arch)),
            Expr::Bin(op, a, b) => {
                let sign = LEVELS.iter().flat_map(|l| l.iter()).find(|x| x.1 == *op).map_or("?", |x| x.0);
                format!("({} {sign} {})", a.text(arch), b.text(arch))
            }
            _ => "...".into(),
        }
    }

    pub fn sized(self, bits: u32) -> Expr {
        match self {
            Expr::Mem(a, 0, s) => Expr::Mem(a, bits as u8 / 8, s),
            e => e,
        }
    }
}

pub fn num(b: &[u8]) -> u64 {
    let mut v = [0; 8];
    v[..b.len()].copy_from_slice(b);
    u64::from_le_bytes(v)
}

pub fn arg(m: &mut Machine, i: usize) -> Option<u64> {
    let windows = matches!(m.sys.os, Os::Windows(_));
    arg_in(&mut m.cpu, windows, m.sys.go, i)
}

pub fn arg_in(c: &mut Cpu, windows: bool, go: (u64, u64), i: usize) -> Option<u64> {
    arg_over(c, Over::default(), windows, go, i)
}

fn arg_over(c: &mut Cpu, over: Over, windows: bool, go: (u64, u64), i: usize) -> Option<u64> {
    let r = &c.regs;
    if r.arch == Arch::X86 && (go.0..go.1).contains(&r.pc) {
        return crate::golang::REGS.get(i).map(|k| r.r[*k]);
    }
    match arg_place(r, windows, i) {
        ArgIn::Reg(k) => Some(r.r[k as usize]),
        ArgIn::Mem(at) => {
            let (mut b, w) = ([0; 8], r.word());
            (over.peek(c, at, &mut b[..w]) == w).then(|| c.regs.number(&b[..w]))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ArgIn {
    Reg(u8),
    Mem(u64),
}

pub fn arg_place(r: &Regs, windows: bool, i: usize) -> ArgIn {
    let regs: &[u8] = match (r.arch, r.bits, windows) {
        (Arch::X86, 64, true) => &[1, 2, 8, 9],
        (Arch::X86, 64, false) => &[7, 6, 2, 1, 8, 9],
        (Arch::X86, ..) => &[],
        // 32-bit programs use the older calling convention, which passes four
        (Arch::Mips, 64, _) => &[4, 5, 6, 7, 8, 9, 10, 11],
        _ => r.family().args,
    };
    if let Some(k) = regs.get(i) {
        return ArgIn::Reg(*k);
    }
    // Windows and some others reserve stack space for register arguments as well
    let w = r.word() as u64;
    let (from, room) = match (r.arch, r.bits) {
        (Arch::X86, 64) if windows => (8, true),
        (Arch::X86, _) => (w, false),
        (Arch::M68k, _) => (4, false),
        (Arch::Mips, 32) => (0, true),
        (Arch::Ppc, 32) => (8, false),
        (Arch::Ppc, _) => (if r.big() { 48 } else { 32 }, r.big()),
        (Arch::S390x, _) => (160, false),
        (Arch::Sparc, 32) => (68, true),
        (Arch::Sparc, _) => (2047 + 128, true),
        _ => (0, false),
    };
    let n = if room { i } else { i - regs.len() } as u64;
    ArgIn::Mem(r.sp().wrapping_add(from + w * n))
}

fn reads(ops: &[pretend_core::ir::Op], of: impl Fn(&pretend_core::shade::Regset) -> u64, temp: u64) -> Vec<u8> {
    let (mut read, mut set) = (0u64, 0u64);
    for o in ops {
        let t = pretend_core::shade::of_op(o);
        read |= Some(of(&t.reads)).filter(|r| *r != u64::MAX).unwrap_or(0) & !set;
        set |= of(&t.writes)
    }
    (0..64).filter(|r| (read & !temp) >> r & 1 != 0).collect()
}

pub fn registers_read(ops: &[pretend_core::ir::Op]) -> Vec<u8> {
    const TEMPS: u64 = 0xffff << reg::T0 | 1 << reg::ZERO | u64::MAX << reg::COUNT;
    reads(ops, |s| s.r, TEMPS)
}

pub fn vectors_read(ops: &[pretend_core::ir::Op]) -> Vec<u8> {
    reads(ops, |s| s.v, 0xff << reg::V0 | u64::MAX << reg::VECS)
}

pub fn return_address(c: &mut Cpu) -> Option<u64> {
    let Some(l) = c.regs.link() else {
        let (sp, w) = (c.regs.sp(), c.regs.word());
        return peek_n(c, sp, w);
    };
    // SPARC stores the address of the call itself, and its delay slot has already run
    Some(c.regs.r[l as usize].wrapping_add(if c.regs.arch == Arch::Sparc { 8 } else { 0 }))
}

pub fn peek_n(c: &mut Cpu, at: u64, n: usize) -> Option<u64> {
    let mut b = [0; 8];
    (c.peek(at, &mut b[..n]) == n).then(|| c.regs.number(&b[..n]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_core::mem::{Mem, R, W};
    use pretend_os::world::World;

    #[test]
    fn wide_registers_have_names() {
        let mut m = Machine::new(Mem::new(), Os::Bare, World::new(false));
        m.cpu.regs.set_half(reg::VECS + 1, pretend_core::cpu::V([0x9_0000_0008, 0xb_0000_000a, 0, 7]));
        m.cpu.regs.r[reg::K0 as usize + 2] = 0x55;
        let mut v =
            |s: &str| Expr::parse(s, Arch::X86, &|_: &str| None).unwrap_or_else(|e| panic!("{s}: {e}")).eval(&mut m);
        for (s, want) in [("zmm1.u32.9", 9), ("zmm1.u64.7", 7), ("k2", 0x55), ("k2 & 4", 4), ("zmm17.u8.63", 0)] {
            assert_eq!(v(s), Some(want), "{s}")
        }
    }

    #[test]
    fn values() {
        let mut mem = Mem::new();
        mem.map_zero(0x1000, 0x1000, R | W);
        let mut w = World::new(false);
        w.input.data = Arc::new(b"AB".to_vec());
        let mut m = Machine::new(mem, Os::Bare, w);
        m.cpu.poke(0x1010, &[0x5b, 0xff, 0xff, 0xff, 1]);
        m.cpu.regs.r[0] = 0x1234_5678_9abc_de5b;
        m.cpu.regs.r[3] = 0x1000;
        m.cpu.regs.r[1] = 0x10;
        let find = |n: &str| (n == "main" || n == "a.so!f+1").then_some(0x1010);
        let mut v = |s: &str| Expr::parse(s, Arch::X86, &find).unwrap_or_else(|e| panic!("{s}: {e}")).eval(&mut m);
        for (s, want) in [
            ("1+2*3", 7),
            ("(1+2)*3", 9),
            ("al", 0x5b),
            ("ah==0xde", 1),
            ("al==[rbx+rcx]", 1),
            ("eax==[rbx+rcx]", 0),
            ("ax", 0xde5b),
            ("u16:0x1010", 0xff5b),
            ("i8:[rbx+0x11]", u64::MAX),
            ("dword [rbx+rcx]", 0xffff_ff5b),
            ("byte [main]", 0x5b),
            ("input[1]=='B' and not zf", 1),
            ("u16:input[0]", 0x4241),
            ("eax==5 and [0]!=0", 0),
            ("i8:0x1011 == -1", 1),
            ("al s> -1", 1),
            ("[0x1011] s< 0 or 1", 1),
            ("`a.so!f+1`", 0x1010),
            ("rcx<<4|1", 0x101),
            ("u8:rbx+0x10", 0x5b),
            ("u8:rbx+rcx*1", 0x5b),
            ("(u8:rbx+rcx)+1", 0x5c),
            ("u8:0x1011-1", 0x5b),
            ("u8:(rbx+rcx)+1", 0x5c),
            ("u8:[rbx+rcx]+1", 0x5c),
            ("i32:rbx+rcx == -165", 1),
            ("u16:0x1010 & 0xff", 0x5b),
            ("0x10 >= rcx", 1),
            ("~al", 0xa4),
        ] {
            assert_eq!(v(s), Some(want), "{s}");
        }
        assert_eq!(v("[0]"), None);
        assert_eq!(v("1/0"), None);
        for s in ["", "1+", "(1", "foo", "input", "1 2", "[rax", "'"] {
            assert!(Expr::parse(s, Arch::X86, &find).is_err(), "{s}");
        }
        assert_eq!(v(&format!("1{}", "+1".repeat(499))), Some(500));
        assert_eq!(v(&format!("{}1{}", "(".repeat(60), ")".repeat(60))), Some(1));
    }

    #[test]
    fn how_an_expression_was_read() {
        let read = |s: &str| {
            let e = Expr::parse(s, Arch::X86, &|_| None).unwrap();
            (e.text(Arch::X86), e.is_nested())
        };
        assert_eq!(read("u32:u32:esp+4+64"), ("u32:(u32:((esp + 4) + 0x40))".into(), true));
        assert_eq!(read("u32:(esp+4)+64"), ("(u32:(esp + 4) + 0x40)".into(), true));
        assert_eq!(read("[[rsp+8]+64]"), ("[[rsp + 8] + 0x40]".into(), true));
        assert_eq!(read("rsp+8"), ("(rsp + 8)".into(), false));
    }

    #[test]
    fn endless_expressions_are_refused() {
        for s in ["1+", "(", "[", "-", "~", "not ", "u8:", "u8:[", "input[", "1-", "(1)+", "ä", "\0"] {
            let e = Expr::parse(&s.repeat(300_000), Arch::X86, &|_| None).unwrap_err();
            assert!(e.len() < 500, "{s}: {e}");
        }
    }
}
