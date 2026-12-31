//! Functions as text and back. One line per instruction, so that a part can be read or changed
//! without the rest.

use crate::abi::{Abi, Part, RegSet, Spot};
use crate::real::{Float, Order, Round, Turn};
use crate::wide::{Alu, Cmp};
use crate::{Bb, Block, Call, Edge, Effects, End, Func, Inst, Level, Mem, Native, Op, Place, Space, To, Ty, Val};
use iced_x86::{Decoder, DecoderOptions};
use std::borrow::Cow;
use std::fmt::Write;

const TYPES: [(Ty, &str); 11] = [
    (Ty::I1, "i1"),
    (Ty::I8, "i8"),
    (Ty::I16, "i16"),
    (Ty::I32, "i32"),
    (Ty::I64, "i64"),
    (Ty::F32, "f32"),
    (Ty::F64, "f64"),
    (Ty::F80, "f80"),
    (Ty::V128, "v128"),
    (Ty::V256, "v256"),
    (Ty::V512, "v512"),
];

const PLAIN: [(Op, &str); 43] = [
    (Op::Undef, "undef"),
    (Op::Add, "add"),
    (Op::Sub, "sub"),
    (Op::Mul, "mul"),
    (Op::HighU, "highu"),
    (Op::HighS, "highs"),
    (Op::DivU, "divu"),
    (Op::DivS, "divs"),
    (Op::RemU, "remu"),
    (Op::RemS, "rems"),
    (Op::And, "and"),
    (Op::Or, "or"),
    (Op::Xor, "xor"),
    (Op::Not, "not"),
    (Op::Neg, "neg"),
    (Op::Shl, "shl"),
    (Op::Shr, "shr"),
    (Op::Sar, "sar"),
    (Op::Rol, "rol"),
    (Op::Ror, "ror"),
    (Op::Bswap, "bswap"),
    (Op::Popcnt, "popcnt"),
    (Op::Clz, "clz"),
    (Op::Ctz, "ctz"),
    (Op::Eq, "eq"),
    (Op::Ne, "ne"),
    (Op::Ult, "ult"),
    (Op::Ule, "ule"),
    (Op::Slt, "slt"),
    (Op::Sle, "sle"),
    (Op::Select, "select"),
    (Op::Zext, "zext"),
    (Op::Sext, "sext"),
    (Op::Trunc, "trunc"),
    (Op::Raw, "raw"),
    (Op::Splat, "splat"),
    (Op::Alloc, "alloc"),
    (Op::Release, "release"),
    (Op::PickBytes, "pickbytes"),
    (Op::Lane(0), "lane"),
    (Op::Put(0), "put"),
    (Op::Load(Mem::FLAT), "load"),
    (Op::Store(Mem::FLAT), "store"),
];

const FLOATS: [(Float, &str); 22] = [
    (Float::Add, "fadd"),
    (Float::Sub, "fsub"),
    (Float::Mul, "fmul"),
    (Float::Div, "fdiv"),
    (Float::Min, "fmin"),
    (Float::Max, "fmax"),
    (Float::Sqrt, "fsqrt"),
    (Float::Neg, "fneg"),
    (Float::Abs, "fabs"),
    (Float::Fma, "fma"),
    (Float::Fms, "fms"),
    (Float::Fnma, "fnma"),
    (Float::Fnms, "fnms"),
    (Float::Sin, "fsin"),
    (Float::Cos, "fcos"),
    (Float::Tan, "ftan"),
    (Float::Atan, "fatan"),
    (Float::Log, "flog"),
    (Float::Log1, "flog1"),
    (Float::Exp1, "fexp1"),
    (Float::Scale, "fscale"),
    (Float::Exponent, "fexponent"),
];

const ORDERS: [(Order, &str); 4] = [(Order::Eq, "feq"), (Order::Lt, "flt"), (Order::Le, "fle"), (Order::Un, "funo")];

const ROUNDS: [(Round, &str); 5] =
    [(Round::Now, "now"), (Round::Near, "near"), (Round::Down, "down"), (Round::Up, "up"), (Round::Zero, "zero")];

const TURNS: [(Turn, &str); 9] = [
    (Turn::FromS, "froms"),
    (Turn::FromU, "fromu"),
    (Turn::Real, "real"),
    (Turn::Zext, "zext"),
    (Turn::Sext, "sext"),
    (Turn::Trunc, "trunc"),
    (Turn::SatS, "sats"),
    (Turn::SatSU, "satsu"),
    (Turn::SatU, "satu"),
];

const ALUS: [(Alu, &str); 23] = [
    (Alu::Add, "add"),
    (Alu::Sub, "sub"),
    (Alu::Mul, "mul"),
    (Alu::HighU, "highu"),
    (Alu::HighS, "highs"),
    (Alu::HighR, "highr"),
    (Alu::AddSatU, "addsatu"),
    (Alu::AddSatS, "addsats"),
    (Alu::SubSatU, "subsatu"),
    (Alu::SubSatS, "subsats"),
    (Alu::MinU, "minu"),
    (Alu::MinS, "mins"),
    (Alu::MaxU, "maxu"),
    (Alu::MaxS, "maxs"),
    (Alu::AvgU, "avgu"),
    (Alu::Abs, "abs"),
    (Alu::Shl, "shl"),
    (Alu::Shr, "shr"),
    (Alu::Sar, "sar"),
    (Alu::Rol, "rol"),
    (Alu::Ror, "ror"),
    (Alu::Popcnt, "popcnt"),
    (Alu::Clz, "clz"),
];

const CMPS: [(Cmp, &str); 6] =
    [(Cmp::Eq, "eq"), (Cmp::Ne, "ne"), (Cmp::Ult, "ult"), (Cmp::Ule, "ule"), (Cmp::Slt, "slt"), (Cmp::Sle, "sle")];

const LEVELS: [(Level, &str); 5] = [
    (Level::Sse2, "sse2"),
    (Level::Sse4, "sse4"),
    (Level::Avx, "avx"),
    (Level::Avx2, "avx2"),
    (Level::Avx512, "avx512"),
];

fn say<T: PartialEq>(all: &[(T, &'static str)], v: T) -> &'static str {
    all.iter().find(|x| x.0 == v).map_or("?", |x| x.1)
}

fn find<T: Copy>(all: &[(T, &str)], s: &str) -> Option<T> {
    all.iter().find(|x| x.1 == s).map(|x| x.0)
}

fn float(f: Float) -> String {
    match f {
        Float::Round(r) => format!("fround.{}", say(&ROUNDS, r)),
        Float::Significand => "fsignificand".into(),
        f => say(&FLOATS, f).into(),
    }
}

fn turn(t: Turn) -> String {
    match t {
        Turn::ToS(r) => format!("tos.{}", say(&ROUNDS, r)),
        Turn::ToU(r) => format!("tou.{}", say(&ROUNDS, r)),
        t => say(&TURNS, t).into(),
    }
}

/// The word for an operation on floating-point numbers or lanes.
fn special(op: Op) -> Option<String> {
    Some(match op {
        Op::Float(f) => float(f),
        Op::Fcmp(o) => say(&ORDERS, o).into(),
        Op::Turn(t) => format!("turn.{}", turn(t)),
        Op::Each(l, Alu::Float(f)) => format!("each.{}.{}", name_of(l), float(f)),
        Op::Each(l, a) => format!("each.{}.{}", name_of(l), say(&ALUS, a)),
        Op::EachCmp(l, Cmp::Float(o)) => format!("eachcmp.{}.{}", name_of(l), say(&ORDERS, o)),
        Op::EachCmp(l, c) => format!("eachcmp.{}.{}", name_of(l), say(&CMPS, c)),
        Op::EachTurn(a, b, t) => format!("eachturn.{}.{}.{}", name_of(a), name_of(b), turn(t)),
        Op::Spread(l) => format!("spread.{}", name_of(l)),
        Op::Signs(l) => format!("signs.{}", name_of(l)),
        Op::Blend(l) => format!("blend.{}", name_of(l)),
        Op::Pick(l) => format!("pick.{}", name_of(l)),
        Op::Pick2(l) => format!("pick2.{}", name_of(l)),
        Op::Compress(l) => format!("compress.{}", name_of(l)),
        Op::Expand(l) => format!("expand.{}", name_of(l)),
        Op::LoadMask(m, l) => format!("loadmask.{}{}", name_of(l), memory(m)),
        Op::StoreMask(m, l) => format!("storemask.{}{}", name_of(l), memory(m)),
        _ => return None,
    })
}

fn read_float(p: &[&str]) -> Option<Float> {
    match p {
        ["fround", r] => find(&ROUNDS, r).map(Float::Round),
        ["fsignificand"] => Some(Float::Significand),
        [w] => find(&FLOATS, w),
        _ => None,
    }
}

fn read_turn(p: &[&str]) -> Option<Turn> {
    match p {
        ["tos", r] => find(&ROUNDS, r).map(Turn::ToS),
        ["tou", r] => find(&ROUNDS, r).map(Turn::ToU),
        [w] => find(&TURNS, w),
        _ => None,
    }
}

fn read_memory(p: &[&str]) -> Option<Mem> {
    let mut m = Mem::FLAT;
    for p in p {
        match *p {
            "fs" => m.space = Space::Fs,
            "gs" => m.space = Space::Gs,
            "hard" => m.hard = true,
            _ => return None,
        }
    }
    Some(m)
}

fn read_special(name: &str) -> Option<Op> {
    let p: Vec<&str> = name.split('.').collect();
    if let Some(f) = read_float(&p) {
        return Some(Op::Float(f));
    }
    if let ([w], Some(o)) = (&p[..], find(&ORDERS, p[0])) {
        return Some(Op::Fcmp(o)).filter(|_| !w.is_empty());
    }
    if p[0] == "turn" {
        return read_turn(&p[1..]).map(Op::Turn);
    }
    let l = type_of(p.get(1)?)?;
    let rest = &p[2..];
    Some(match p[0] {
        "each" => Op::Each(l, read_float(rest).map(Alu::Float).or(find(&ALUS, rest.first()?))?),
        "eachcmp" => Op::EachCmp(l, find(&ORDERS, rest.first()?).map(Cmp::Float).or(find(&CMPS, rest.first()?))?),
        "eachturn" => Op::EachTurn(l, type_of(rest.first()?)?, read_turn(&rest[1..])?),
        "loadmask" => Op::LoadMask(read_memory(rest)?, l),
        "storemask" => Op::StoreMask(read_memory(rest)?, l),
        w if rest.is_empty() => match w {
            "spread" => Op::Spread(l),
            "signs" => Op::Signs(l),
            "blend" => Op::Blend(l),
            "pick" => Op::Pick(l),
            "pick2" => Op::Pick2(l),
            "compress" => Op::Compress(l),
            "expand" => Op::Expand(l),
            _ => return None,
        },
        _ => return None,
    })
}

pub fn name_of(ty: Ty) -> &'static str {
    TYPES.iter().find(|t| t.0 == ty).unwrap().1
}

pub fn type_of(s: &str) -> Option<Ty> {
    TYPES.iter().find(|t| t.1 == s).map(|t| t.0)
}

/// The word for an operation that has nothing but arguments.
pub fn word_of(op: Op) -> Option<Cow<'static, str>> {
    PLAIN.iter().find(|o| o.0 == op).map(|o| o.1.into()).or_else(|| special(op).map(Cow::from))
}

pub fn op_of(s: &str) -> Option<Op> {
    let plain = PLAIN.iter().find(|o| o.1 == s).map(|o| o.0).filter(|o| !matches!(o, Op::Lane(_) | Op::Put(_)));
    plain.or_else(|| read_special(s))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn memory(m: Mem) -> String {
    let s = match m.space {
        Space::Flat => "",
        Space::Fs => ".fs",
        Space::Gs => ".gs",
    };
    format!("{s}{}", if m.hard { ".hard" } else { "" })
}

fn signed(n: i64) -> String {
    format!("{}{:#x}", if n < 0 { "-" } else { "" }, n.unsigned_abs())
}

fn effects(e: Effects) -> String {
    [(e.reads, " reads"), (e.writes, " writes"), (e.stops, " stops"), (e.state, " state")]
        .iter()
        .filter(|x| x.0)
        .map(|x| x.1)
        .collect()
}

fn rest(a: &Abi) -> String {
    format!(
        " keeps {:x} {:x}{}{}{}{}",
        a.keeps.r,
        a.keeps.v,
        if a.keeps.k != 0 { format!(" masks {:x}", a.keeps.k) } else { String::new() },
        if a.pops != 0 { format!(" pops {}", a.pops) } else { String::new() },
        if a.loose { " loose" } else { "" },
        if a.more { " more" } else { "" }
    )
}

fn list<T>(all: impl IntoIterator<Item = T>, show: impl Fn(T) -> String) -> String {
    format!("({})", all.into_iter().map(show).collect::<Vec<_>>().join(", "))
}

fn place(p: &Place) -> String {
    match p {
        Place::Operand(n) => format!("op{n}"),
        Place::Address(n) => format!("at{n}"),
        Place::Fixed(s) => s.to_string(),
    }
}

fn call(c: &Call) -> String {
    let (to, skip) = match c.to {
        To::Code(a) => (format!("code {a:#x}"), 0),
        To::Import(a) => (format!("import {a:#x}"), 0),
        To::Value => (c.args.first().map_or("value".into(), |v| format!("value v{}", v.0)), 1),
    };
    format!(
        "{to} sp {} {} -> {}{}{}",
        signed(c.sp),
        list(c.abi.params.iter().zip(&c.args[skip.min(c.args.len())..]), |(p, v)| format!("{}: v{}", p.at, v.0)),
        list(&c.abi.rets, |p| format!("{}: {}", p.at, name_of(p.ty))),
        rest(&c.abi),
        effects(c.effects)
    )
}

fn edge(e: &Edge) -> String {
    format!("b{}{}", e.to.0, list(&e.args, |v| format!("v{}", v.0)))
}

/// One instruction without its address.
pub fn inst(f: &Func, v: Val) -> String {
    let i = f.inst(v);
    let ty = name_of(i.ty);
    let args: String = i.a[..i.op.count()].iter().map(|a| format!(" v{}", a.0)).collect();
    let what = match i.op {
        Op::Param => "param".into(),
        Op::Con(n) => format!("con {n:#x}"),
        Op::Real(n) => format!("real {n:#x}"),
        Op::Wide(n) => format!("wide {}", hex(&f.wide[n as usize][..i.ty.bytes() as usize])),
        Op::Shuffle(n) => format!("shuffle {}{args}", hex(&f.shuffles[n as usize])),
        Op::Stack(n) => format!("stack {}", signed(n)),
        Op::Image(n) => format!("image {n:#x}"),
        Op::Lane(n) => format!("lane {n}{args}"),
        Op::Put(n) => format!("put {n}{args}"),
        Op::Load(m) => format!("load{}{args}", memory(m)),
        Op::Store(m) => format!("store{}{args}", memory(m)),
        Op::Call(n) => return format!("v{} = call {}", v.0, call(&f.calls[n as usize])),
        Op::Native(n) => {
            let n = &f.natives[n as usize];
            return format!(
                "v{} = native {} {} at {:#x} {} -> {}{}",
                v.0,
                hex(&n.code),
                mnemonic(&n.code, f.bits),
                n.at,
                list(n.ins.iter().zip(&n.args), |(p, v)| format!("{}: v{}", place(p), v.0)),
                list(&n.outs, |(p, t)| format!("{}: {}", place(p), name_of(*t))),
                effects(n.effects)
            );
        }
        Op::Get(n) => format!("get {n}{args}"),
        op => format!("{}{args}", word_of(op).unwrap_or("?".into())),
    };
    format!("v{}: {ty} = {what}", v.0)
}

fn mnemonic(code: &[u8], bits: u32) -> String {
    let i = Decoder::new(bits, code, DecoderOptions::NONE).decode();
    format!("{:?}", i.mnemonic()).to_lowercase()
}

pub fn end(f: &Func, e: &End) -> String {
    match e {
        End::Open => "open".into(),
        End::Jump(e) => format!("jump {}", edge(e)),
        End::If(c, a, b) => format!("if v{} {} {}", c.0, edge(a), edge(b)),
        End::Switch(c, all, other) => {
            let mut s = format!("switch v{}", c.0);
            all.iter().for_each(|(n, e)| write!(s, " {n:#x}: {}", edge(e)).unwrap());
            if let Some(e) = other {
                write!(s, " else {}", edge(e)).unwrap()
            }
            s
        }
        End::Ret(all) => format!("ret{}", all.iter().map(|v| format!(" v{}", v.0)).collect::<String>()),
        End::Tail(n) => format!("tail {}", call(&f.calls[*n as usize])),
        End::Stop => "stop".into(),
        End::Lost(to, all) => format!("lost v{} {}", to.0, list(all, |(s, v)| format!("{s}: v{}", v.0))),
    }
}

pub fn print(f: &Func) -> String {
    let mut s = String::new();
    writeln!(s, "func {:#x} {} {}", f.at, f.bits, if f.name.is_empty() { "?" } else { &f.name }).unwrap();
    let part = |p: &Part| format!("{}: {}", p.at, name_of(p.ty));
    writeln!(s, "abi {} -> {}{}", list(&f.abi.params, part), list(&f.abi.rets, part), rest(&f.abi)).unwrap();
    if f.level != Level::Sse2 {
        writeln!(s, "level {}", say(&LEVELS, f.level)).unwrap()
    }
    if f.modes {
        writeln!(s, "modes").unwrap()
    }
    if f.low != 0 {
        writeln!(s, "low {}", signed(f.low)).unwrap()
    }
    f.notes.iter().for_each(|n| writeln!(s, "note {}", n.replace('\n', " ")).unwrap());
    f.names.iter().for_each(|(v, n)| writeln!(s, "name v{} {n}", v.0).unwrap());
    for b in f.ids() {
        let x = f.block(b);
        let params = list(&x.params, |v| format!("v{}: {}", v.0, name_of(f.ty(*v))));
        writeln!(s, "b{}{params} @{:#x}", b.0, x.from).unwrap();
        for v in &x.insts {
            let from = f.inst(*v).from;
            let at = if from != 0 { format!(" @{from:#x}") } else { String::new() };
            writeln!(s, "  {}{at}", inst(f, *v)).unwrap()
        }
        writeln!(s, "  {}", end(f, &x.end)).unwrap()
    }
    s
}

struct Words<'a> {
    all: Vec<&'a str>,
    at: usize,
}

type Res<T> = Result<T, String>;

impl<'a> Words<'a> {
    fn new(s: &'a str) -> Words<'a> {
        let (mut all, mut from) = (vec![], None);
        for (i, c) in s.char_indices() {
            let single = "(),:=@".contains(c);
            if single || c.is_whitespace() {
                if let Some(a) = from.take() {
                    all.push(&s[a..i])
                }
                if single {
                    all.push(&s[i..i + 1])
                }
            } else if from.is_none() {
                from = Some(i)
            }
        }
        if let Some(a) = from {
            all.push(&s[a..])
        }
        Words { all, at: 0 }
    }

    fn peek(&self) -> &'a str {
        self.all.get(self.at).copied().unwrap_or("")
    }

    fn next(&mut self) -> &'a str {
        self.at += 1;
        self.all.get(self.at - 1).copied().unwrap_or("")
    }

    fn eat(&mut self, w: &str) -> bool {
        let yes = self.peek() == w;
        self.at += yes as usize;
        yes
    }

    fn want(&mut self, w: &str) -> Res<()> {
        let got = self.next();
        if got == w {
            Ok(())
        } else {
            Err(format!("expected \"{w}\", found \"{got}\""))
        }
    }

    fn num(&mut self) -> Res<u64> {
        let w = self.next();
        number(w).ok_or_else(|| format!("\"{w}\" is no number"))
    }

    fn distance(&mut self) -> Res<i64> {
        let w = self.next();
        let (minus, n) = w.strip_prefix('-').map_or((false, w), |n| (true, n));
        let n = number(n).ok_or_else(|| format!("\"{w}\" is no number"))? as i64;
        Ok(if minus { n.wrapping_neg() } else { n })
    }

    fn val(&mut self) -> Res<Val> {
        let w = self.next();
        w.strip_prefix('v').and_then(|n| n.parse().ok()).map(Val).ok_or_else(|| format!("\"{w}\" is no value"))
    }

    fn ty(&mut self) -> Res<Ty> {
        let w = self.next();
        type_of(w).ok_or_else(|| format!("\"{w}\" is no type"))
    }

    fn list<T>(&mut self, mut one: impl FnMut(&mut Self) -> Res<T>) -> Res<Vec<T>> {
        self.want("(")?;
        let mut all = vec![];
        while !self.eat(")") {
            all.push(one(self)?);
            if !self.eat(",") {
                self.want(")")?;
                break;
            }
        }
        Ok(all)
    }

    fn spot(&mut self) -> Res<Spot> {
        let w = self.next();
        w.parse().map_err(|_| format!("\"{w}\" is no register or stack slot"))
    }

    fn place(&mut self) -> Res<Place> {
        let w = self.peek();
        let n = |p: &str| w.strip_prefix(p).and_then(|n| n.parse().ok());
        if let Some(p) = n("op").map(Place::Operand).or(n("at").map(Place::Address)) {
            self.at += 1;
            return Ok(p);
        }
        self.spot().map(Place::Fixed)
    }

    fn rest(&mut self, a: &mut Abi) -> Res<()> {
        self.want("keeps")?;
        let mut half = || {
            let w = self.next();
            u32::from_str_radix(w, 16).map_err(|_| format!("\"{w}\" is no set of registers"))
        };
        a.keeps = RegSet::new(half()?, half()?);
        if self.eat("masks") {
            let w = self.next();
            a.keeps.k = u8::from_str_radix(w, 16).map_err(|_| format!("\"{w}\" is no set of masks"))?
        }
        if self.eat("pops") {
            a.pops = self.num()? as u32
        }
        a.loose = self.eat("loose");
        a.more = self.eat("more");
        Ok(())
    }

    fn effects(&mut self) -> Effects {
        Effects {
            reads: self.eat("reads"),
            writes: self.eat("writes"),
            stops: self.eat("stops"),
            state: self.eat("state"),
        }
    }

    fn edge(&mut self) -> Res<Edge> {
        let w = self.next();
        let to = w.strip_prefix('b').and_then(|n| n.parse().ok()).ok_or_else(|| format!("\"{w}\" is no block"))?;
        Ok(Edge { to: Bb(to), args: self.list(|w| w.val())? })
    }
}

fn number(w: &str) -> Option<u64> {
    match w.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => w.parse().ok(),
    }
}

fn unhex(s: &str) -> Res<Vec<u8>> {
    let bad = || format!("\"{s}\" is no list of bytes");
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err(bad());
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad())).collect()
}

struct Reader {
    f: Func,
    seen: Vec<bool>,
    /// Types of call arguments are those of the values, which may come later in the text.
    late: Vec<(u32, usize)>,
}

const MOST: u32 = 1 << 26;

impl Reader {
    fn set(&mut self, v: Val, i: Inst) -> Res<()> {
        if v.0 >= MOST {
            return Err(format!("v{} is too large", v.0));
        }
        let n = v.0 as usize;
        if self.f.insts.len() <= n {
            let none = Inst { op: Op::Undef, ty: Ty::I1, a: [Val::NONE; 3], from: 0 };
            self.f.insts.resize(n + 1, none);
            self.seen.resize(n + 1, false)
        }
        if std::mem::replace(&mut self.seen[n], true) {
            return Err(format!("v{n} is defined twice"));
        }
        self.f.insts[n] = i;
        Ok(())
    }

    fn call(&mut self, w: &mut Words) -> Res<u32> {
        let mut args = vec![];
        let to = match w.next() {
            "code" => To::Code(w.num()?),
            "import" => To::Import(w.num()?),
            "value" => {
                args.push(w.val()?);
                To::Value
            }
            x => return Err(format!("\"{x}\" is no target, use code, import or value")),
        };
        let skip = args.len();
        w.want("sp")?;
        let sp = w.distance()?;
        let mut abi = Abi::default();
        for (at, v) in w.list(|w| Ok((w.spot()?, w.want(":")?, w.val()?)).map(|x| (x.0, x.2)))? {
            abi.params.push(Part { at, ty: Ty::I1 });
            args.push(v)
        }
        w.want("->")?;
        abi.rets = w.list(|w| {
            let at = w.spot()?;
            w.want(":")?;
            Ok(Part { at, ty: w.ty()? })
        })?;
        w.rest(&mut abi)?;
        let effects = w.effects();
        self.f.calls.push(Call { to, abi, args, sp, effects });
        let n = self.f.calls.len() as u32 - 1;
        self.late.push((n, skip));
        Ok(n)
    }

    fn native(&mut self, w: &mut Words) -> Res<u32> {
        let code = unhex(w.next())?;
        if !w.eat("at") {
            // the name follows from the bytes
            w.next();
            w.want("at")?
        }
        let at = w.num()?;
        let (mut ins, mut args) = (vec![], vec![]);
        w.list(|w| {
            ins.push(w.place()?);
            w.want(":")?;
            args.push(w.val()?);
            Ok(())
        })?;
        w.want("->")?;
        let outs = w.list(|w| {
            let p = w.place()?;
            w.want(":")?;
            Ok((p, w.ty()?))
        })?;
        self.f.natives.push(Native { code, at, ins, args, outs, effects: w.effects() });
        Ok(self.f.natives.len() as u32 - 1)
    }

    fn inst(&mut self, w: &mut Words) -> Res<Val> {
        let v = w.val()?;
        let mut ty = Ty::I1;
        if w.eat(":") {
            ty = w.ty()?
        }
        w.want("=")?;
        let name = w.next();
        let mut parts = name.split('.');
        let op = match parts.next().unwrap_or("") {
            "con" => Op::Con(w.num()?),
            "wide" => {
                let b = unhex(w.next())?;
                if b.len() != ty.bytes() as usize {
                    return Err(format!("a constant of this type has {} bytes", ty.bytes()));
                }
                let mut all = [0; 64];
                all[..b.len()].copy_from_slice(&b);
                self.f.wide.push(all);
                Op::Wide(self.f.wide.len() as u32 - 1)
            }
            "real" => Op::Real(w.num()?),
            "shuffle" => {
                self.f.shuffles.push(unhex(w.next())?);
                Op::Shuffle(self.f.shuffles.len() as u32 - 1)
            }
            "stack" => Op::Stack(w.distance()?),
            "image" => Op::Image(w.num()?),
            "lane" => Op::Lane(w.num()? as u8),
            "put" => Op::Put(w.num()? as u8),
            "get" => Op::Get(w.num()? as u32),
            "call" => Op::Call(self.call(w)?),
            "native" => Op::Native(self.native(w)?),
            word @ ("load" | "store") => {
                let rest: Vec<&str> = parts.collect();
                let m = read_memory(&rest).ok_or_else(|| format!("\"{name}\" is no kind of memory"))?;
                if word == "load" {
                    Op::Load(m)
                } else {
                    Op::Store(m)
                }
            }
            _ => op_of(name).ok_or_else(|| format!("\"{name}\" is no operation"))?,
        };
        let mut a = [Val::NONE; 3];
        for x in &mut a[..op.count()] {
            *x = w.val()?
        }
        let from = if w.eat("@") { w.num()? } else { 0 };
        self.set(v, Inst { op, ty, a, from })?;
        Ok(v)
    }

    fn end(&mut self, w: &mut Words) -> Res<Option<End>> {
        let start = w.at;
        Ok(Some(match w.next() {
            "open" => End::Open,
            "jump" => End::Jump(w.edge()?),
            "if" => End::If(w.val()?, w.edge()?, w.edge()?),
            "switch" => {
                let (v, mut all, mut other) = (w.val()?, vec![], None);
                while w.at < w.all.len() {
                    if w.eat("else") {
                        other = Some(w.edge()?);
                        break;
                    }
                    let n = w.num()?;
                    w.want(":")?;
                    all.push((n, w.edge()?))
                }
                End::Switch(v, all, other)
            }
            "ret" => {
                let mut all = vec![];
                while w.at < w.all.len() {
                    all.push(w.val()?)
                }
                End::Ret(all)
            }
            "tail" => End::Tail(self.call(w)?),
            "stop" => End::Stop,
            "lost" => {
                let v = w.val()?;
                End::Lost(
                    v,
                    w.list(|w| {
                        let s = w.spot()?;
                        w.want(":")?;
                        Ok((s, w.val()?))
                    })?,
                )
            }
            _ => {
                w.at = start;
                return Ok(None);
            }
        }))
    }

    fn line(&mut self, l: &str) -> Res<()> {
        let mut w = Words::new(l);
        let first = w.peek();
        match first {
            "func" => {
                w.next();
                (self.f.at, self.f.bits) = (w.num()?, w.num()? as u32);
                if !matches!(self.f.bits, 32 | 64) {
                    return Err("a function has 32 or 64 bits".into());
                }
                let name = l.trim().splitn(4, ' ').nth(3).unwrap_or("?").trim();
                self.f.name = if name == "?" { String::new() } else { name.into() };
                return Ok(());
            }
            "abi" => {
                w.next();
                let part = |w: &mut Words| {
                    let at = w.spot()?;
                    w.want(":")?;
                    Ok(Part { at, ty: w.ty()? })
                };
                let params = w.list(part)?;
                w.want("->")?;
                self.f.abi = Abi { params, rets: w.list(part)?, ..Abi::default() };
                return w.rest(&mut self.f.abi);
            }
            "level" => {
                w.next();
                let l = w.next();
                self.f.level = find(&LEVELS, l).ok_or_else(|| format!("\"{l}\" is no level"))?;
                return Ok(());
            }
            "modes" => {
                self.f.modes = true;
                return Ok(());
            }
            "low" => {
                w.next();
                self.f.low = w.distance()?;
                return Ok(());
            }
            "note" => {
                self.f.notes.push(l.trim()[4..].trim().into());
                return Ok(());
            }
            "name" => {
                w.next();
                let v = w.val()?;
                self.f.names.insert(v, w.next().into());
                return Ok(());
            }
            _ => {}
        }
        if first.starts_with('b') && first[1..].parse() == Ok(self.f.blocks.len()) {
            w.next();
            let params = w.list(|w| {
                let v = w.val()?;
                w.want(":")?;
                Ok((v, w.ty()?))
            })?;
            let from = if w.eat("@") { w.num()? } else { 0 };
            for (v, ty) in &params {
                self.set(*v, Inst { op: Op::Param, ty: *ty, a: [Val::NONE; 3], from })?
            }
            self.f.blocks.push(Block { params: params.into_iter().map(|p| p.0).collect(), from, ..Block::default() });
            return Ok(());
        }
        let last = self.f.blocks.len().checked_sub(1).ok_or("an instruction before the first block")?;
        if self.f.blocks[last].end != End::Open {
            return Err("an instruction after the end of its block, or a block with the wrong number".into());
        }
        if let Some(e) = self.end(&mut w)? {
            self.f.blocks[last].end = e
        } else {
            let v = self.inst(&mut w)?;
            self.f.blocks[last].insts.push(v)
        }
        match w.peek() {
            "" => Ok(()),
            x => Err(format!("\"{x}\" is too much")),
        }
    }
}

/// Reads what [`print`] writes. The numbers of the values stay the same.
pub fn parse(s: &str) -> Res<Func> {
    let mut r = Reader { f: Func { bits: 64, ..Func::default() }, seen: vec![], late: vec![] };
    for (i, l) in s.lines().enumerate() {
        if !l.trim().is_empty() {
            r.line(l).map_err(|e| format!("line {}: {e}", i + 1))?
        }
    }
    let n = r.f.insts.len();
    let ok = |v: &Val| r.seen.get(v.0 as usize) == Some(&true);
    let mut bad = None;
    let mut see = |v: &Val| {
        if !ok(v) {
            bad = bad.or(Some(v.0))
        }
    };
    for b in r.f.ids() {
        r.f.block(b).insts.iter().flat_map(|v| r.f.args(*v)).for_each(&mut see);
        r.f.block(b).end.each(|v| see(&v))
    }
    r.f.calls.iter().flat_map(|c| &c.args).for_each(&mut see);
    if let Some(v) = bad {
        return Err(format!("v{v} is used but never defined"));
    }
    if r.f.blocks.iter().flat_map(|b| b.end.edges()).any(|e| e.to.0 as usize >= r.f.blocks.len()) {
        return Err("a jump to a block that does not exist".into());
    }
    if r.f.blocks.is_empty() {
        return Err("a function has at least one block".into());
    }
    debug_assert_eq!(n, r.seen.len());
    for (c, skip) in std::mem::take(&mut r.late) {
        let types: Vec<Ty> = r.f.calls[c as usize].args[skip..].iter().map(|v| r.f.ty(*v)).collect();
        r.f.calls[c as usize].abi.params.iter_mut().zip(types).for_each(|(p, t)| p.ty = t)
    }
    Ok(r.f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::check;
    use crate::eval::{run, word, Left, Outside, W};

    struct Nothing;
    impl Outside for Nothing {
        fn stack(&self) -> u64 {
            0x7fff_0008
        }
        fn load(&mut self, _: Mem, _: u64, _: &mut [u8]) -> Result<(), String> {
            Err("no memory".into())
        }
        fn store(&mut self, _: Mem, _: u64, _: &[u8]) -> Result<(), String> {
            Err("no memory".into())
        }
        fn call(&mut self, _: &Func, c: &Call, args: &[W]) -> Result<Vec<W>, String> {
            Ok(vec![args[args.len() - 1]; c.abi.rets.len()])
        }
        fn native(&mut self, _: &Func, _: &Native, _: &[W]) -> Result<Vec<W>, String> {
            Err("no native code".into())
        }
    }

    const SUM: &str = "func 0x140001000 64 sum of numbers
abi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0
note an example
name v0 count
b0(v0: i64) @0x140001000
  v1: i64 = con 0x0
  jump b1(v0, v1)
b1(v2: i64, v3: i64) @0x140001010
  v4: i64 = add v3 v2 @0x140001010
  v5: i64 = con 0x1
  v6: i64 = sub v2 v5
  v7: i1 = eq v6 v1
  if v7 b2() b1(v6, v4)
b2() @0x0
  v8 = call code 0x140002000 sp -0x28 (rcx: v4) -> (rax: i64) keeps f0e8 ffc0 reads writes
  v9: i64 = get 0 v8
  v10: v128 = wide 01000000000000000000000000000000
  v11: i64 = lane 0 v10
  v12: i64 = add v9 v11
  v13 = native 48f7f1 div at 0x140001020 (op0: v0, rax: v9, rdx: v11) -> (rax: i64, rdx: i64) state
  ret v12
";

    #[test]
    fn text_and_back() {
        let f = parse(SUM).unwrap();
        assert_eq!(print(&f), SUM);
        assert_eq!(check(&f), Vec::<String>::new());
        assert!(parse(&SUM.replace("v12\n", "v14\n")).is_err());
        assert!(!check(&parse(&SUM.replace("add v9 v11", "add v9 v13")).unwrap()).is_empty());
    }

    #[test]
    fn sets_with_every_register_are_text_too() {
        for keeps in ["f0e8 ffc0ffc0", "f0e8 0 masks fe", "0 ffff0000 masks 1"] {
            let s = SUM.replace("keeps f0e8 ffc0 reads", &format!("keeps {keeps} pops 8 more reads"));
            let f = parse(&s).unwrap();
            assert_eq!(print(&f), s);
            assert_eq!(f.calls[0].abi.keeps.has(Spot::Vec(31)), !keeps.contains(" 0 "));
            assert_eq!(f.calls[0].abi.keeps.has(Spot::Mask(0)), keeps.ends_with(" 1"))
        }
        assert!(parse(&SUM.replace("ffc0 reads", "ffc0 masks 100 reads")).is_err())
    }

    #[test]
    fn runs() {
        let f = parse(&SUM.lines().filter(|l| !l.contains("native")).collect::<Vec<_>>().join("\n")).unwrap();
        let r = run(&f, &[word(10)], &mut Nothing, 1000).unwrap();
        assert_eq!(r, Left::Ret(vec![word(56)]));
    }

    #[test]
    fn a_loop_without_instructions_ends() {
        let f =
            parse("func 0x1000 64 f\nabi () -> () keeps f0e8 ffc0\nb0()\n  jump b1()\nb1()\n  jump b1()\n").unwrap();
        assert_eq!(run(&f, &[], &mut Nothing, 1000), Ok(Left::Long))
    }

    #[test]
    fn floats_and_vectors() {
        use crate::random::{func, same, Wish};
        use crate::Level;
        let (mut compared, mut seen) = (0, std::collections::BTreeSet::new());
        for seed in 0..300 {
            let level = [Level::Sse2, Level::Sse4, Level::Avx, Level::Avx2, Level::Avx512][seed as usize % 5];
            let f = func(seed, &Wish::wide(if seed % 3 == 0 { 32 } else { 64 }, 40, level));
            let s = print(&f);
            assert_eq!(check(&f), Vec::<String>::new(), "{s}");
            let g = parse(&s).unwrap();
            assert_eq!(print(&g), s);
            compared += same(&f, &g, seed).unwrap_or_else(|e| panic!("{seed}: {e}")) as u32;
            seen.extend(s.lines().filter_map(|l| l.split(" = ").nth(1)?.split(' ').next()).map(String::from));
        }
        assert!(compared > 250 && seen.len() > 200, "{compared} {}", seen.len())
    }

    /// Results that follow from the definition of the instructions.
    #[test]
    fn values() {
        let run = |s: &str| {
            let s = format!("func 0x1000 64 ?\nabi () -> (rax: i64) keeps 0 0\nb0() @0x1000\n{s}");
            let f = parse(&s).unwrap();
            assert_eq!(check(&f), Vec::<String>::new());
            match super::super::eval::run(&f, &[], &mut Nothing, 1000).unwrap() {
                Left::Ret(v) => v[0][0],
                x => panic!("{x:?}"),
            }
        };
        let real = |op: &str, a: f64, b: f64| {
            let (a, b) = (a.to_bits(), b.to_bits());
            f64::from_bits(run(&format!(
                "v0: f64 = real {a:#x}\nv1: f64 = real {b:#x}\nv2: f64 = {op} v0 v1\nv3: i64 = raw v2\nret v3"
            )))
        };
        assert_eq!((real("fadd", 1.5, 2.25), real("fdiv", 1.0, 3.0)), (3.75, 1.0 / 3.0));
        assert_eq!((real("fmin", f64::NAN, 2.0), real("fmax", 0.0, -0.0).to_bits()), (2.0, 1 << 63));
        let whole = |v: f64, t: &str| {
            run(&format!("v0: f64 = real {:#x}\nv1: f80 = turn.real v0\nv2: i64 = turn.{t} v1\nret v2", v.to_bits()))
                as i64
        };
        assert_eq!((whole(2.5, "tos.now"), whole(-2.5, "tos.down"), whole(3.9, "tos.zero")), (2, -3, 3));
        assert_eq!((whole(1e30, "tos.zero"), whole(-7.0, "tos.up")), (i64::MIN, -7));
        let up = |v: u64, ty: &str| {
            run(&format!(
                "v0: i64 = con {v:#x}\nv1: {ty} = turn.fromu v0\nv2: f64 = turn.real v1\nv3: i64 = raw v2\nret v3"
            ))
        };
        for v in [u64::MAX, 1 << 63, (1 << 63) + 1025, 77] {
            assert_eq!([up(v, "f64"), up(v, "f80")], [(v as f64).to_bits(); 2]);
        }
        let lanes = |op: &str, a: &str, b: &str| {
            run(&format!(
                "v0: v128 = wide {a}{a}\nv1: v128 = wide {b}{b}\nv2: v128 = {op} v0 v1\nv3: i64 = lane 0 v2\nret v3"
            ))
            .to_le_bytes()
        };
        assert_eq!(lanes("each.i8.addsatu", "ff01800000000010", "0202800100000010"), [255, 3, 255, 1, 0, 0, 0, 32]);
        assert_eq!(lanes("each.i16.mins", "ff7f0080ffff0000", "0000000000000100"), [0, 0, 0, 0x80, 255, 255, 0, 0]);
        assert_eq!(
            lanes("pickbytes", "0780010000000000", "1011121314151617"),
            [0x17, 0, 0x11, 0x10, 0x10, 0x10, 0x10, 0x10]
        )
    }
}
