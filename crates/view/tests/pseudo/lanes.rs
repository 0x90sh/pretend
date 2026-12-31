//! What the names of helpers and intrinsics mean.

use super::{common, num, plain, promoted, turned, Res, C, INT, V};
use pretend_ssa::eval::{bytes, from_bytes, word, W};
use pretend_ssa::real::{float, order, Control};
use pretend_ssa::wide::{mask_of, value};
use pretend_ssa::{Alu, Cmp, Float, Func, Op, Order, Round, Turn, Ty};

/// Bits, operation and lane of `_mm256_add_epi32`.
pub fn split(name: &str) -> Option<(u32, &str, &str)> {
    let rest = name.strip_prefix("_mm")?;
    let (bits, rest) = match (rest.strip_prefix("256_"), rest.strip_prefix("512_")) {
        (Some(r), _) => (256, r),
        (_, Some(r)) => (512, r),
        _ => (128, rest.strip_prefix('_')?),
    };
    let (op, lane) = rest.rsplit_once('_').unwrap_or((rest, ""));
    Some((bits, op, lane))
}

pub fn lane(s: &str) -> Option<Ty> {
    Some(match s.trim_end_matches('x') {
        "epi8" | "epu8" => Ty::I8,
        "epi16" | "epu16" => Ty::I16,
        "epi32" | "epu32" => Ty::I32,
        "epi64" | "epu64" => Ty::I64,
        "ps" | "ss" => Ty::F32,
        "pd" | "sd" => Ty::F64,
        _ => return None,
    })
}

/// `u32x4`, `s8`, `f64x2`: signed, lane and number of lanes.
fn short(s: &str) -> Option<(bool, Ty, u32)> {
    let (l, n) = s.split_once('x').unwrap_or((s, "1"));
    let bits: u32 = l.get(1..)?.parse().ok()?;
    let ty = match &l[..1] {
        "f" => [Ty::F32, Ty::F64, Ty::F80].into_iter().find(|t| t.bits() == bits)?,
        "v" => Ty::of_bytes(bits / 8)?,
        _ => Ty::int(bits)?,
    };
    Some((l.starts_with('s'), ty, n.parse().ok()?))
}

const HELPERS: [(&str, Op); 9] = [
    ("rol", Op::Rol),
    ("ror", Op::Ror),
    ("bswap", Op::Bswap),
    ("popcnt", Op::Popcnt),
    ("lzcnt", Op::Clz),
    ("tzcnt", Op::Ctz),
    ("shl", Op::Shl),
    ("shr", Op::Shr),
    ("sar", Op::Sar),
];

fn helper(name: &str) -> Option<(Op, u32)> {
    let at = name.find(|c: char| c.is_ascii_digit())?;
    let op = HELPERS.iter().find(|h| h.0 == &name[..at])?.1;
    Some((op, name[at..].parse().ok()?))
}

const MATH: [(&str, Float); 11] = [
    ("sqrt", Float::Sqrt),
    ("fabs", Float::Abs),
    ("fma", Float::Fma),
    ("fms", Float::Fms),
    ("fnma", Float::Fnma),
    ("fnms", Float::Fnms),
    ("rint", Float::Round(Round::Now)),
    ("roundeven", Float::Round(Round::Near)),
    ("floor", Float::Round(Round::Down)),
    ("ceil", Float::Round(Round::Up)),
    ("trunc", Float::Round(Round::Zero)),
];

const X87: [(&str, Float); 10] = [
    ("fsin", Float::Sin),
    ("fcos", Float::Cos),
    ("ftan", Float::Tan),
    ("fpatan", Float::Atan),
    ("fyl2x", Float::Log),
    ("fyl2xp1", Float::Log1),
    ("f2xm1", Float::Exp1),
    ("fscale", Float::Scale),
    ("fexponent", Float::Exponent),
    ("fsignificand", Float::Significand),
];

fn math(name: &str) -> Option<(Float, Ty)> {
    if let Some(x) = X87.iter().find(|x| x.0 == name) {
        return Some((x.1, Ty::F80));
    }
    for (end, ty) in [("", Ty::F64), ("f", Ty::F32), ("l", Ty::F80)] {
        if let Some(x) = MATH.iter().find(|x| name.strip_suffix(end) == Some(x.0)) {
            return Some((x.1, ty));
        }
    }
    None
}

/// Between two float types.
const AS: [(&str, Ty); 5] =
    [("as_float", Ty::F32), ("as_double", Ty::F64), ("as_u32", Ty::I32), ("as_u64", Ty::I64), ("as_f80", Ty::F80)];

pub fn type_of(name: &str, arg: &mut dyn FnMut(usize) -> Res<C>) -> Res<C> {
    if let Some((op, b)) = helper(name) {
        return Ok(C::Int(b, op == Op::Sar));
    }
    if let Some((_, t)) = math(name) {
        return Ok(C::Real(t));
    }
    if let Some(a) = AS.iter().find(|a| a.0 == name) {
        return Ok(plain(a.1));
    }
    match name {
        "min" | "max" => return Ok(common(&arg(0)?, &arg(1)?)),
        "abs" => return Ok(unsigned(&arg(0)?)),
        "_mm_cvtsi128_si32" | "_mm_extract_epi32" => return Ok(INT),
        "_mm_cvtsi128_si64" | "_mm_extract_epi64" => return Ok(C::Int(64, true)),
        _ => {}
    }
    if name.contains("cvtss_f32") {
        return Ok(C::Real(Ty::F32));
    }
    if name.contains("cvtsd_f64") {
        return Ok(C::Real(Ty::F64));
    }
    if let Some(l) = name.strip_prefix("lane_at_").or(name.strip_prefix("lane_")) {
        return Ok(plain(short(l).ok_or("an unknown lane")?.1));
    }
    if let Some((b, op, how)) = split(name).filter(|s| s.1.contains("movemask") || s.2 == "mask") {
        let l = lane(op.rsplit('_').next().unwrap_or("")).or(lane(&op.replace("movepi", "epi"))).unwrap_or(Ty::I8);
        return Ok(if how == "mask" { plain(mask_of(vector(b), l)) } else { INT });
    }
    Ok(split(name).map_or(INT, |s| C::Vec(s.0)))
}

fn unsigned(t: &C) -> C {
    match promoted(t) {
        C::Int(b, _) => C::Int(b, false),
        t => t,
    }
}

fn vector(b: u32) -> Ty {
    Ty::of_bytes(b / 8).unwrap_or(Ty::V128)
}

fn alu(op: &str, how: &str, l: Ty) -> Option<Alu> {
    let u = how.starts_with("epu");
    let real = l.is_float();
    Some(match op {
        "add" if real => Alu::Float(Float::Add),
        "sub" if real => Alu::Float(Float::Sub),
        "mul" if real => Alu::Float(Float::Mul),
        "div" => Alu::Float(Float::Div),
        "min" if real => Alu::Float(Float::Min),
        "max" if real => Alu::Float(Float::Max),
        "sqrt" => Alu::Float(Float::Sqrt),
        "abs" if real => Alu::Float(Float::Abs),
        "neg" => Alu::Float(Float::Neg),
        "fmadd" => Alu::Float(Float::Fma),
        "fmsub" => Alu::Float(Float::Fms),
        "fnmadd" => Alu::Float(Float::Fnma),
        "fnmsub" => Alu::Float(Float::Fnms),
        "add" => Alu::Add,
        "sub" => Alu::Sub,
        "mullo" | "mul" => Alu::Mul,
        "mulhi" if u => Alu::HighU,
        "mulhi" | "mulhi_signed" => Alu::HighS,
        "mulhrs" => Alu::HighR,
        "adds" if u => Alu::AddSatU,
        "adds" | "adds_signed" => Alu::AddSatS,
        "subs" if u => Alu::SubSatU,
        "subs" | "subs_signed" => Alu::SubSatS,
        "min" if u => Alu::MinU,
        "min" => Alu::MinS,
        "max" if u => Alu::MaxU,
        "max" => Alu::MaxS,
        "avg" => Alu::AvgU,
        "abs" => Alu::Abs,
        "sllv" | "slli" | "shl" => Alu::Shl,
        "srlv" | "srli" | "shr" => Alu::Shr,
        "srav" | "srai" | "sar" => Alu::Sar,
        "rolv" | "rol" => Alu::Rol,
        "rorv" | "ror" => Alu::Ror,
        "popcnt" => Alu::Popcnt,
        "lzcnt" => Alu::Clz,
        _ => return None,
    })
}

fn splat(b: u32, l: Ty, v: u64) -> W {
    let mut out = [0u8; 64];
    let n = l.bytes() as usize;
    out[..b as usize / 8].chunks_exact_mut(n).for_each(|c| c.copy_from_slice(&v.to_le_bytes()[..n]));
    from_bytes(&out)
}

struct Lanes {
    k: Control,
    ws: Vec<W>,
}

impl Lanes {
    fn op(&self, op: Op, ty: Ty, of: &[Ty], a: &[W]) -> Res<V> {
        self.with(&Func::default(), op, ty, of, a)
    }

    fn with(&self, f: &Func, op: Op, ty: Ty, of: &[Ty], a: &[W]) -> Res<V> {
        let w = value(f, op, ty, of, a, self.k).ok_or(format!("{op:?} is no operation on lanes"))?;
        Ok(V { t: plain(ty), w })
    }

    /// The lanes of the first where a bit is set, and those of the second elsewhere.
    fn blend(&self, l: Ty, b: u32, m: u64, yes: W, no: W) -> Res<V> {
        let v = vector(b);
        self.op(Op::Blend(l), v, &[mask_of(v, l), v, v], &[word(m), yes, no])
    }

    fn shuffle(&self, b: u32, list: Vec<usize>, x: W, y: W, of: u32) -> Res<V> {
        let half = of as usize / 8;
        let list = list.into_iter().map(|p| if p >= 2 * half { 255 } else { p as u8 }).collect();
        let f = Func { shuffles: vec![list], ..Func::default() };
        self.with(&f, Op::Shuffle(0), vector(b), &[vector(of), vector(of)], &[x, y])
    }
}

/// Bytes for the numbers of lanes with this size, a negative one for zero.
fn by_lanes(list: impl Iterator<Item = i128>, n: usize) -> Vec<usize> {
    list.flat_map(|p| (0..n).map(move |i| if p < 0 { 255 } else { p as usize * n + i })).collect()
}

pub fn intrinsic(name: &str, args: &[V], list: &[i128], k: Control) -> Res<V> {
    let a = |i: usize| args.get(i).ok_or(format!("{name} needs more arguments"));
    let ty_of = |i: usize| a(i).map(|v| if let C::Vec(b) = v.t { vector(b) } else { Ty::V128 });
    if let Some((op, b)) = helper(name) {
        let ty = Ty::int(b).ok_or("an unknown width")?;
        let x = turned(a(0)?, &C::Int(b, false)).w[0];
        let y = args.get(1).map_or(0, |v| v.int() as u64);
        // a count is not cut to the width
        let y = if matches!(op, Op::Rol | Op::Ror) { y } else { y.min(b as u64) };
        let n = pretend_ssa::fold::number(op, ty, ty, x, y, 0).ok_or("no number")?;
        return Ok(num(C::Int(b, op == Op::Sar), n as u128));
    }
    if let Some((o, t)) = math(name) {
        let ws: Vec<W> = args.iter().map(|v| turned(v, &C::Real(t)).w).collect();
        return Ok(V { t: C::Real(t), w: float(o, t, &ws, k) });
    }
    if let Some(x) = AS.iter().find(|x| x.0 == name) {
        let v = a(0)?;
        let w = if let C::Int(..) = v.t { turned(v, &C::Int(x.1.bits(), false)).w } else { v.w };
        return Ok(V { t: plain(x.1), w });
    }
    match name {
        "abs" => return Ok(num(unsigned(&a(0)?.t), a(0)?.int().unsigned_abs())),
        "isnan" | "isunordered" => {
            let (x, y) = (a(0)?, args.last().ok_or("an argument")?);
            let C::Real(t) = common(&x.t, &y.t) else { return Err("isnan of a number".into()) };
            let (x, y) = (turned(x, &C::Real(t)), turned(y, &C::Real(t)));
            return Ok(num(INT, order(Order::Un, t, &x.w, &y.w, k) as u128));
        }
        "as_long_double" => {
            return Ok(V { t: C::Real(Ty::F80), w: [a(0)?.w[0], a(1)?.w[0], 0, 0, 0, 0, 0, 0] });
        }
        "_MM_SHUFFLE" => {
            let n = args.iter().fold(0, |n, v| n << 2 | v.int());
            return Ok(num(INT, n as u128));
        }
        _ => {}
    }
    // a number becomes a parameter of the largest type with its sign
    let whole = |v: &V| if let C::Int(1..=64, _) = v.t { word(v.int() as u64) } else { v.w };
    let m = Lanes { k, ws: args.iter().map(whole).collect() };
    let raw = |i: usize| a(i).map(|v| whole(v)[0]);
    if !name.starts_with("_mm") {
        return own(name, args, list, &m);
    }
    let (b, op, how) = split(name).ok_or(format!("{name} is unknown"))?;
    let v = vector(b);
    let l = lane(how);
    if let ("mask_blend", Some(l)) = (op, l) {
        return m.blend(l, b, raw(0)?, m.ws[2], m.ws[1]);
    }
    if let (Some(rest), Some(l)) = (op.strip_prefix("maskz_"), l) {
        if rest == "mov" {
            return m.blend(l, b, raw(0)?, m.ws[1], [0; 8]);
        }
        if let Some(o) = [("compress", Op::Compress(l)), ("expand", Op::Expand(l))].iter().find(|o| o.0 == rest) {
            return m.op(o.1, v, &[Ty::I64, v, v], &[m.ws[0], m.ws[1], [0; 8]]);
        }
        let inner = intrinsic(&name.replacen("maskz_", "", 1), &args[1..], list, k)?;
        return m.blend(l, b, raw(0)?, inner.w, [0; 8]);
    }
    if let (Some(rest), Some(l)) = (op.strip_prefix("mask_"), l) {
        if let Some(o) = [("compress", Op::Compress(l)), ("expand", Op::Expand(l))].iter().find(|o| o.0 == rest) {
            return m.op(o.1, v, &[Ty::I64, v, v], &[m.ws[1], m.ws[2], m.ws[0]]);
        }
        let inner = intrinsic(&name.replacen("mask_", "", 1), &args[2..], list, k)?;
        return m.blend(l, b, raw(1)?, inner.w, m.ws[0]);
    }
    if let Some(l) = l {
        if let Some(o) = alu(op, how, l) {
            let mut ws = m.ws.clone();
            if matches!(op, "slli" | "srli" | "srai" | "rol" | "ror") {
                ws[1] = splat(b, l, raw(1)?)
            }
            return m.op(Op::Each(l, o), v, &vec![v; ws.len()], &ws);
        }
        match op {
            "round" | "roundscale" => {
                let r = [Round::Near, Round::Down, Round::Up, Round::Zero, Round::Now][raw(1)? as usize];
                return m.op(Op::Each(l, Alu::Float(Float::Round(r))), v, &[v], &m.ws[..1]);
            }
            "set1" => {
                let x = if l.is_float() { turned(a(0)?, &C::Real(l)).w[0] } else { a(0)?.int() as u64 };
                return Ok(V { t: C::Vec(b), w: splat(b, l, x) });
            }
            "set" | "setr" => {
                let mut out = [0; 64];
                let n = l.bytes() as usize;
                if args.len() != b as usize / 8 / n {
                    return Err(format!("{name} with {} arguments", args.len()));
                }
                for (i, x) in args.iter().enumerate() {
                    let i = if op == "set" { args.len() - 1 - i } else { i };
                    let x = if l.is_float() { turned(x, &C::Real(l)).w[0] } else { x.int() as u64 };
                    out[i * n..(i + 1) * n].copy_from_slice(&x.to_le_bytes()[..n])
                }
                return Ok(V { t: C::Vec(b), w: from_bytes(&out) });
            }
            "cmpeq" | "cmplt" | "cmple" | "cmpunord" | "cmpgt" => {
                let c = match op {
                    "cmpeq" if l.is_float() => Cmp::Float(Order::Eq),
                    "cmpeq" => Cmp::Eq,
                    "cmplt" => Cmp::Float(Order::Lt),
                    "cmple" => Cmp::Float(Order::Le),
                    "cmpunord" => Cmp::Float(Order::Un),
                    _ => Cmp::Slt,
                };
                let ws = if op == "cmpgt" { [m.ws[1], m.ws[0]] } else { [m.ws[0], m.ws[1]] };
                let mask = m.op(Op::EachCmp(l, c), mask_of(v, l), &[v, v], &ws)?;
                return m.op(Op::Spread(l), v, &[mask_of(v, l)], &[mask.w]);
            }
            "movm" => return m.op(Op::Spread(l), v, &[mask_of(v, l)], &m.ws),
            "movemask" => {
                let l = Ty::int(l.bits()).unwrap_or(Ty::I8);
                let r = m.op(Op::Signs(l), mask_of(v, l), &[v], &m.ws)?;
                return Ok(num(INT, r.w[0] as u128));
            }
            "blendv" => {
                let signs = m.op(Op::Signs(Ty::int(l.bits()).unwrap_or(Ty::I8)), mask_of(v, l), &[v], &m.ws[2..])?;
                return m.blend(l, b, signs.w[0], m.ws[1], m.ws[0]);
            }
            "permutevar" => return m.op(Op::Pick(l), v, &[v, v], &[m.ws[1], m.ws[0]]),
            "permutexvar" => return m.op(Op::Pick(l), v, &[v, v], &m.ws),
            "permutex2var" => return m.op(Op::Pick2(l), v, &[v, v, v], &[m.ws[1], m.ws[0], m.ws[2]]),
            "unpacklo" | "unpackhi" => {
                let (n, per) = (b as i128 / l.bits() as i128, 128 / l.bits() as i128);
                let from = if op == "unpacklo" { 0 } else { per / 2 };
                let list = (0..n).map(|i| i / per * per + from + i % per / 2 + i % 2 * n);
                return m.shuffle(b, by_lanes(list, l.bytes() as usize), m.ws[0], m.ws[1], b);
            }
            "shuffle" if l == Ty::I8 => return m.op(Op::PickBytes, v, &[v, v], &[m.ws[1], m.ws[0]]),
            "shuffle" if l.bits() == 32 => {
                let (n, i) = (b as i128 / 32, args[args.len() - 1].int());
                let two = if l.is_float() { n } else { 0 };
                let list = (0..n).map(|p| p / 4 * 4 + (i >> (p % 4 * 2) & 3) + if p % 4 > 1 { two } else { 0 });
                return m.shuffle(b, by_lanes(list, 4), m.ws[0], m.ws[1.min(args.len() - 2)], b);
            }
            "blend" => {
                let (n, i) = (b as i128 / l.bits() as i128, a(2)?.int());
                let list = (0..n).map(|p| p + if i >> (p % 8) & 1 != 0 { n } else { 0 });
                return m.shuffle(b, by_lanes(list, l.bytes() as usize), m.ws[0], m.ws[1], b);
            }
            "alignr" => {
                let n = raw(2)? as usize;
                let size = b as usize / 8;
                let list = (0..size).map(|i| {
                    let k = i % 16 + n;
                    i / 16 * 16 + k % 16 + if k < 16 { size } else { 0 }
                });
                return m.shuffle(b, list.collect(), m.ws[0], m.ws[1], b);
            }
            "extract" => {
                let i = raw(1)? as usize * l.bytes() as usize;
                let mut n = [0; 8];
                n[..l.bytes() as usize].copy_from_slice(&bytes(&m.ws[0])[i..i + l.bytes() as usize]);
                let n = u64::from_le_bytes(n) as u128;
                return Ok(num(C::Int(l.bits().max(32), true), n));
            }
            "insert" => {
                let (i, n) = (raw(2)? as usize * l.bytes() as usize, l.bytes() as usize);
                let mut to = bytes(&m.ws[0]);
                to[i..i + n].copy_from_slice(&(a(1)?.int() as u64).to_le_bytes()[..n]);
                return Ok(V { t: C::Vec(b), w: from_bytes(&to) });
            }
            _ => {}
        }
        if let Some(from) = op.strip_prefix("cvt") {
            // `cvttps_epi32` cuts, `cvtsepi32_epi8` and `cvtusepi32_epi8` limit
            let known = |s: &str| lane(s).map(|l| (l, s.starts_with("epu")));
            let tries = [("", 0), ("t", 1), ("s", 2), ("us", 3)];
            let (from, how_from) =
                tries.iter().find_map(|(p, n)| Some((known(from.strip_prefix(p)?)?, *n))).ok_or(name)?;
            let to_u = how.starts_with("epu");
            let r = if how_from == 1 { Round::Zero } else { Round::Now };
            let t = match (from.0.is_float(), l.is_float(), how_from) {
                (true, true, _) => Turn::Real,
                (true, false, _) if to_u => Turn::ToU(r),
                (true, false, _) => Turn::ToS(r),
                (false, true, _) if from.1 => Turn::FromU,
                (false, true, _) => Turn::FromS,
                (_, _, 2) => Turn::SatS,
                (_, _, 3) => Turn::SatU,
                _ if l.bits() < from.0.bits() => Turn::Trunc,
                _ if from.1 => Turn::Zext,
                _ => Turn::Sext,
            };
            let of = ty_of(0)?;
            // the prefix has the size of the larger one
            let n = b / from.0.bits().max(l.bits());
            let to = vector((n * l.bits()).max(128));
            if of.bits() != (n * from.0.bits()).max(128) {
                return Err(format!("{name} with {of:?}"));
            }
            return m.op(Op::EachTurn(from.0, l, t), to, &[of], &m.ws);
        }
    }
    if let Some((l, "mask")) = lane(op.rsplit('_').next().unwrap_or("")).map(|l| (l, how)) {
        // `cmpeq_epi32_mask`
        let (c, lane_name) = op.rsplit_once('_').ok_or(name)?;
        let u = lane_name.starts_with("epu");
        let c = match (c, l.is_float()) {
            ("cmpeq", true) => Cmp::Float(Order::Eq),
            ("cmplt", true) => Cmp::Float(Order::Lt),
            ("cmple", true) => Cmp::Float(Order::Le),
            ("cmpunord", true) => Cmp::Float(Order::Un),
            ("cmpeq", _) => Cmp::Eq,
            ("cmpneq", _) => Cmp::Ne,
            ("cmplt", _) if u => Cmp::Ult,
            ("cmple", _) if u => Cmp::Ule,
            ("cmplt", _) => Cmp::Slt,
            ("cmple", _) => Cmp::Sle,
            _ => return Err(format!("{name} is unknown")),
        };
        return m.op(Op::EachCmp(l, c), mask_of(v, l), &[v, v], &m.ws);
    }
    let part = |i: usize, n: usize| from_bytes(&bytes(&m.ws[0])[i * n..(i + 1) * n]);
    let insert = |i: usize, n: usize| {
        let mut to = bytes(&m.ws[0]);
        to[i * n..(i + 1) * n].copy_from_slice(&bytes(&m.ws[1])[..n]);
        Ok(V { t: C::Vec(b), w: from_bytes(&to) })
    };
    let shift = |n: usize, left: bool| {
        let size = b as usize / 8;
        let list = (0..size).map(|i| {
            let k = i % 16;
            let to = if left { k.checked_sub(n) } else { Some(k + n).filter(|k| *k < 16) };
            to.map_or(255, |k| i / 16 * 16 + k)
        });
        m.shuffle(b, list.collect(), m.ws[0], m.ws[0], b)
    };
    let full = &name[name.find('_').map_or(0, |_| 0)..];
    let tail = full.trim_start_matches("_mm").trim_start_matches(|c: char| c.is_ascii_digit()).trim_start_matches('_');
    Ok(match tail {
        "setzero_ps" | "setzero_pd" => V { t: C::Vec(b), w: [0; 8] },
        t if t.starts_with("setzero_si") => V { t: C::Vec(b), w: [0; 8] },
        "set_ss" => V { t: C::Vec(b), w: turned(a(0)?, &C::Real(Ty::F32)).w },
        "set_sd" => V { t: C::Vec(b), w: turned(a(0)?, &C::Real(Ty::F64)).w },
        "cvtsi32_si128" => V { t: C::Vec(b), w: word(a(0)?.int() as u32 as u64) },
        "cvtsi64_si128" => V { t: C::Vec(b), w: word(a(0)?.int() as u64) },
        "cvtsi128_si32" => num(INT, m.ws[0][0] as u128),
        "cvtsi128_si64" => num(C::Int(64, true), m.ws[0][0] as u128),
        "cvtss_f32" => V { t: C::Real(Ty::F32), w: part(0, 4) },
        "cvtsd_f64" => V { t: C::Real(Ty::F64), w: part(0, 8) },
        "extracti128_si256" | "extracti32x4_epi32" => V { t: C::Vec(128), w: part(raw(1)? as usize, 16) },
        "extracti64x4_epi64" => V { t: C::Vec(256), w: part(raw(1)? as usize, 32) },
        "inserti128_si256" | "inserti32x4" => return insert(raw(2)? as usize, 16),
        "inserti64x4" => return insert(raw(2)? as usize, 32),
        "srli_si128" | "bsrli_epi128" => return shift(raw(1)? as usize, false),
        "slli_si128" | "bslli_epi128" => return shift(raw(1)? as usize, true),
        "movepi8_mask" | "movepi16_mask" | "movepi32_mask" | "movepi64_mask" => {
            let l = lane(&format!("epi{}", &tail[6..tail.len() - 5])).ok_or(name)?;
            return m.op(Op::Signs(l), mask_of(v, l), &[v], &m.ws);
        }
        t if t.starts_with("castsi") || t.starts_with("zextsi") => {
            let to: u32 = t.rsplit("_si").next().and_then(|n| n.parse().ok()).ok_or(name)?;
            turned(a(0)?, &C::Vec(to))
        }
        t if t.starts_with("broadcast_v") => return m.op(Op::Splat, v, &[ty_of(0)?], &m.ws),
        t if t.starts_with("from_") => {
            let (_, l, _) = short(&t[5..]).ok_or(name)?;
            let x = turned(a(0)?, &if l.is_float() { C::Real(l) } else { C::Int(l.bits(), false) });
            V { t: C::Vec(b), w: x.w }
        }
        _ => return Err(format!("{name} is unknown")),
    })
}

/// Names that are no intrinsics.
fn own(name: &str, args: &[V], list: &[i128], m: &Lanes) -> Res<V> {
    let unknown = || format!("{name} is unknown");
    let of = if let Some(C::Vec(b)) = args.first().map(|v| &v.t) { *b } else { 128 };
    if let Some(l) = name.strip_prefix("shuffle_") {
        let (_, l, n) = short(l).ok_or_else(unknown)?;
        let y = m.ws.get(1).copied().unwrap_or(m.ws[0]);
        return m.shuffle(n * l.bits(), by_lanes(list.iter().copied(), l.bytes() as usize), m.ws[0], y, of);
    }
    let at = |i: usize| args.get(i).map(|v| v.w[0] as usize).ok_or_else(unknown);
    if let Some(l) = name.strip_prefix("lane_at_") {
        let l = short(l).ok_or_else(unknown)?.1;
        let i = at(1)?;
        return Ok(V { t: plain(l), w: from_bytes(&bytes(&m.ws[0])[i..i + l.bytes() as usize]) });
    }
    if let Some(l) = name.strip_prefix("lane_") {
        let l = short(l).ok_or_else(unknown)?.1;
        let i = at(1)? * l.bytes() as usize;
        return Ok(V { t: plain(l), w: from_bytes(&bytes(&m.ws[0])[i..i + l.bytes() as usize]) });
    }
    if let Some(l) = name.strip_prefix("insert_") {
        let (l, unit) = l.strip_prefix("at_").map_or((l, false), |l| (l, true));
        let l = short(l).ok_or_else(unknown)?.1;
        let n = l.bytes() as usize;
        let i = at(2)? * if unit { 1 } else { n };
        let x = if l.is_int() { turned(&args[1], &C::Int(l.bits(), false)) } else { turned(&args[1], &plain(l)) };
        let mut to = bytes(&m.ws[0]);
        to[i..i + n].copy_from_slice(&bytes(&x.w)[..n]);
        return Ok(V { t: C::Vec(of), w: from_bytes(&to) });
    }
    if name == "pick_u64x2" {
        return m.op(Op::Pick(Ty::I64), Ty::V128, &[Ty::V128; 2], &m.ws);
    }
    if let Some(rest) = name.strip_prefix("cvt_") {
        let p: Vec<&str> = rest.split('_').collect();
        let (from, to) = (short(p[0]).ok_or_else(unknown)?, short(p.get(1).ok_or_else(unknown)?).ok_or_else(unknown)?);
        let r = match p.get(2) {
            Some(&"rint") => Round::Now,
            Some(&"roundeven") => Round::Near,
            Some(&"floor") => Round::Down,
            Some(&"ceil") => Round::Up,
            _ => Round::Zero,
        };
        let t = match (from.1.is_float(), to.1.is_float(), p.get(2)) {
            (true, true, _) => Turn::Real,
            (true, _, _) if to.0 => Turn::ToS(r),
            (true, _, _) => Turn::ToU(r),
            (_, true, _) if from.0 => Turn::FromS,
            (_, true, _) => Turn::FromU,
            (_, _, Some(&"sat")) => match (from.0, to.0) {
                (true, true) => Turn::SatS,
                (true, false) => Turn::SatSU,
                _ => Turn::SatU,
            },
            _ if to.1.bits() < from.1.bits() => Turn::Trunc,
            _ if from.0 => Turn::Sext,
            _ => Turn::Zext,
        };
        return m.op(Op::EachTurn(from.1, to.1, t), vector(to.2 * to.1.bits()), &[vector(of)], &m.ws);
    }
    // `rol_u8x16`
    let (op, l) = name.rsplit_once('_').ok_or_else(unknown)?;
    let (_, l, n) = short(l).ok_or_else(unknown)?;
    let how = if matches!(op, "adds" | "subs" | "mulhi") { "epu" } else { "" };
    let o = alu(op, how, l).ok_or_else(unknown)?;
    let v = vector(n * l.bits());
    m.op(Op::Each(l, o), v, &vec![v; m.ws.len()], &m.ws)
}
