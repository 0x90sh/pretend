//! Floating-point numbers and vectors: operators where C has them, the names of the intrinsics where
//! there is one, and names with the type and number of the lanes for the rest.

use crate::ex::{Show, B, E, X};
use crate::gen::{Gen, Got, Want};
use crate::kind::{plain, INT, T};
use pretend_ssa::wide::{get, lanes_of};
use pretend_ssa::{Alu, Cmp, Float, Op, Order, Round, Turn, Ty, Val};

fn prefix(ty: Ty) -> &'static str {
    match ty {
        Ty::V512 => "_mm512",
        Ty::V256 => "_mm256",
        _ => "_mm",
    }
}

/// `epi32`, `ps` and so on.
fn signed_lane(l: Ty) -> &'static str {
    match l {
        Ty::I8 => "epi8",
        Ty::I16 => "epi16",
        Ty::I32 => "epi32",
        Ty::I64 => "epi64",
        Ty::F32 => "ps",
        _ => "pd",
    }
}

fn unsigned_lane(l: Ty) -> &'static str {
    match l {
        Ty::I8 => "epu8",
        Ty::I16 => "epu16",
        Ty::I32 => "epu32",
        Ty::I64 => "epu64",
        l => signed_lane(l),
    }
}

/// `u32`, `f64` and so on.
fn short(l: Ty) -> String {
    match l {
        Ty::F32 | Ty::F64 | Ty::F80 => format!("f{}", l.bits()),
        l if l.is_vector() => format!("v{}", l.bits()),
        l => format!("u{}", l.bits()),
    }
}

fn count(v: Ty, l: Ty) -> u32 {
    v.bytes() / l.bytes()
}

/// `u32x4`
fn many(v: Ty, l: Ty) -> String {
    format!("{}x{}", short(l), count(v, l))
}

fn vector(v: Ty, l: Ty) -> T {
    T::Vec(v.bits() as u16, if l.is_float() { l.bytes() as u8 } else { 0 })
}

fn rounding(r: Round) -> &'static str {
    match r {
        Round::Now => "rint",
        Round::Near => "roundeven",
        Round::Down => "floor",
        Round::Up => "ceil",
        Round::Zero => "trunc",
    }
}

fn round_flag(r: Round) -> &'static str {
    match r {
        Round::Now => "_MM_FROUND_RINT",
        Round::Near => "_MM_FROUND_NINT",
        Round::Down => "_MM_FROUND_FLOOR",
        Round::Up => "_MM_FROUND_CEIL",
        Round::Zero => "_MM_FROUND_TRUNC",
    }
}

/// The constant with these bits.
pub fn real(bits: u64, ty: Ty) -> String {
    let (nan, inf, plain, text) = if ty == Ty::F32 {
        let v = f32::from_bits(bits as u32);
        (v.is_nan(), v.is_infinite(), 0x7fc0_0000, format!("{v:?}f"))
    } else {
        let v = f64::from_bits(bits);
        (v.is_nan(), v.is_infinite(), 0x7ff8 << 48, format!("{v:?}"))
    };
    match (nan, inf) {
        (true, _) if bits == plain => "NAN".into(),
        (true, _) => format!("{}({bits:#x})", if ty == Ty::F32 { "as_float" } else { "as_double" }),
        (_, true) if text.starts_with('-') => "-INFINITY".into(),
        (_, true) => "INFINITY".into(),
        _ => text,
    }
}

/// The same for the ten bytes of x87.
fn long_real(b: &[u8]) -> String {
    let m = u64::from_le_bytes(b[..8].try_into().unwrap_or_default());
    let top = u16::from_le_bytes([b[8], b[9]]);
    let (sign, e) = (if top >> 15 != 0 { "-" } else { "" }, (top & 0x7fff) as i32);
    if m == 0 && e == 0 {
        return format!("{sign}0.0L");
    }
    if e == 0x7fff || m >> 63 == 0 {
        return match m {
            0x8000_0000_0000_0000 if e == 0x7fff => format!("{sign}INFINITY"),
            _ => format!("as_long_double({m:#x}, {top:#x})"),
        };
    }
    // the value is m * 2^p
    let p = e - 16383 - 63;
    match (m, p) {
        (0xc90f_daa2_2168_c235, -62) => return format!("{sign}M_PIl"),
        (0xb172_17f7_d1cf_79ac, -64) => return format!("{sign}M_LN2l"),
        (0xb8aa_3b29_5c17_f0bc, -63) => return format!("{sign}M_LOG2El"),
        _ => {}
    }
    let low = m.trailing_zeros() as i32;
    let (n, q) = (m >> low, p + low);
    if n < 1 << 53 && (-1000..900).contains(&q) {
        let v = n as f64 * 2f64.powi(q);
        // few digits, so the decimal number is exact
        if v < 1e6 && q >= -10 || q >= 0 && v < 1e15 {
            return format!("{sign}{v:?}L");
        }
        return format!("(long double){sign}{v:?}");
    }
    let digits = format!("{:016x}", m << 1);
    let digits = digits.trim_end_matches('0');
    let dot = if digits.is_empty() { "" } else { "." };
    format!("{sign}0x1{dot}{digits}p{:+}L", p + 63)
}

impl Gen<'_> {
    fn exact(&mut self, e: E, ty: Ty) -> Got {
        self.typed(e, ty)
    }

    pub fn vector_bits(&mut self, v: Val) -> Got {
        let (f, ty) = (self.f, self.f.ty(v));
        let (a, b) = (f.args(v)[0], f.args(v).get(1).copied());
        let x = self.value(a, Want::Any).e;
        let t = self.x.t(x);
        let how = match f.op(v) {
            Op::And => B::And,
            Op::Or => B::Or,
            Op::Xor => B::Xor,
            _ => {
                let e = self.x.add(X::Un('~', x), t);
                return self.exact(e, ty);
            }
        };
        let y = match b {
            Some(b) => self.value(b, Want::Any).e,
            None => x,
        };
        let e = self.x.bin(how, x, y, t);
        self.exact(e, ty)
    }

    /// A vector whose lanes have this type, which matters for constants.
    fn arg(&mut self, v: Val, lane: Ty) -> E {
        match self.f.op(v) {
            Op::Wide(n) if self.f.ty(v).is_vector() => self.constant(n, self.f.ty(v), Some(lane)),
            _ => self.value(v, Want::Any).e,
        }
    }

    /// One bit for every lane.
    fn mask(&mut self, v: Val) -> E {
        match self.f.con(v) {
            Some(n) => self.x.num(n as i128, Show::Hex),
            None => self.value(v, Want::Any).e,
        }
    }

    fn constant(&mut self, n: u32, ty: Ty, lane: Option<Ty>) -> E {
        let b = self.f.wide[n as usize];
        let b = &b[..ty.bytes() as usize];
        let p = prefix(ty);
        let t = T::Vec(ty.bits() as u16, lane.filter(|l| l.is_float()).map_or(0, |l| l.bytes() as u8));
        if b.iter().all(|x| *x == 0) {
            let zero = match (t, ty) {
                (T::Vec(_, 4), _) => "ps".to_string(),
                (T::Vec(_, 8), _) => "pd".to_string(),
                _ => format!("si{}", ty.bits()),
            };
            return self.x.call(&format!("{p}_setzero_{zero}"), vec![], t);
        }
        let repeats = |l: Ty| (1..count(ty, l) as usize).all(|i| get(b, l, i) == get(b, l, 0));
        let sizes = [Ty::I8, Ty::I16, Ty::I32, Ty::I64];
        let own = lane.unwrap_or(Ty::I32);
        let one = Some(own).filter(|l| lane.is_some() && repeats(*l));
        let l = one.or_else(|| sizes.into_iter().find(|l| repeats(*l)).filter(|_| !own.is_float()));
        let (name, l, n) = match l {
            Some(l) => ("set1", l, 1),
            None => ("setr", own, count(ty, own) as usize),
        };
        let args = (0..n).map(|i| self.lane_constant(get(b, l, i), l)).collect();
        let more = if l == Ty::I64 && ty != Ty::V512 && name == "set1" { "x" } else { "" };
        // there is none for two numbers of 64 bits
        let (name, args): (_, Vec<E>) = match (name, l) {
            ("setr", Ty::I64) => ("set", Vec::into_iter(args).rev().collect()),
            _ => (name, args),
        };
        let more = if name == "set" && l == Ty::I64 && ty != Ty::V512 { "x" } else { more };
        self.x.call(&format!("{p}_{name}_{}{more}", signed_lane(l)), args, t)
    }

    fn lane_constant(&mut self, n: u64, l: Ty) -> E {
        if l.is_float() {
            return self.x.word(&real(n, l), plain(l, false));
        }
        let small = pretend_ssa::fold::signed(n, l);
        let minus = (-0x1000..0).contains(&small) && l != Ty::I8 || small == -1;
        self.x.num(if minus { small as i128 } else { n as i128 }, Show::Auto)
    }

    /// The type of the only number in a vector whose rest is 0 or anything.
    pub fn lone_type(&self, v: Val) -> Option<T> {
        let f = self.f;
        if !self.p.inline[v.0 as usize] {
            let w = self.p.web[v.0 as usize];
            return self.vars.get(w as usize).map(|v| v.t).filter(|t| matches!(t, T::Real(_)) && f.ty(v).is_vector());
        }
        let x = *f.args(v).get(1).filter(|_| f.op(v) == Op::Put(0))?;
        (f.ty(x).is_float() && self.is_empty(f.args(v)[0])).then(|| plain(f.ty(x), false))
    }

    fn is_empty(&self, v: Val) -> bool {
        match self.f.op(v) {
            Op::Undef => true,
            Op::Wide(n) => self.f.wide[n as usize].iter().all(|b| *b == 0),
            _ => false,
        }
    }

    /// A vector that is passed on, as a number if there is only one in it.
    pub fn lone(&mut self, v: Val) -> E {
        match self.lone_type(v) {
            Some(T::Real(n)) => self.scalar(v, if n == 4 { Ty::F32 } else { Ty::F64 }),
            _ => self.value(v, Want::Any).e,
        }
    }

    /// The lowest number of a vector.
    pub fn scalar(&mut self, v: Val, ty: Ty) -> E {
        if let Op::Wide(n) = self.f.op(v) {
            let bits = get(&self.f.wide[n as usize], ty, 0);
            return self.x.word(&real(bits, ty), plain(ty, false));
        }
        let e = self.value(v, Want::Any).e;
        let (set, name) = if ty == Ty::F32 { ("_mm_set_ss", "cvtss_f32") } else { ("_mm_set_sd", "cvtsd_f64") };
        if let X::Call(n, l) = self.x.x(e) {
            if &**n == set {
                return l[0];
            }
        }
        let name = format!("{}_{name}", prefix(self.f.ty(v)));
        self.x.call(&name, vec![e], plain(ty, false))
    }

    /// Everything that is not about whole numbers alone.
    pub fn lanes(&mut self, v: Val) -> Got {
        let f = self.f;
        let (op, ty) = (f.op(v), f.ty(v));
        let a = f.args(v).to_vec();
        let of = a.first().map_or(ty, |a| f.ty(*a));
        let e = match op {
            Op::Real(n) => self.x.word(&real(n, ty), plain(ty, false)),
            Op::Wide(n) if ty == Ty::F80 => {
                let text = long_real(&f.wide[n as usize]);
                self.x.word(&text, plain(ty, false))
            }
            Op::Wide(n) => self.constant(n, ty, None),
            Op::Raw => return self.raw(v, a[0]),
            Op::Float(o) => self.float(o, ty, &a),
            Op::Turn(t) => return self.turned(t, a[0], ty),
            Op::Each(l, alu) => self.each(l, alu, ty, &a),
            Op::EachCmp(l, c) => {
                let (x, y) = (self.arg(a[0], l), self.arg(a[1], l));
                let lane = if matches!(c, Cmp::Ult | Cmp::Ule) { unsigned_lane(l) } else { signed_lane(l) };
                let name = format!("{}_cmp{}_{lane}_mask", prefix(of), compare_name(c));
                let e = self.x.call(&name, vec![x, y], plain(ty, false));
                return Got { e, u: true, s: lanes_of(of, l) <= ty.mask() >> 1, max: lanes_of(of, l) };
            }
            Op::EachTurn(from, to, t) => self.each_turn(from, to, t, ty, a[0]),
            Op::Spread(l) => self.spread(l, ty, a[0]),
            Op::Signs(l) => {
                let x = self.arg(a[0], l);
                let name = match (l, of) {
                    (_, Ty::V512) | (Ty::I16, _) => format!("{}_movepi{}_mask", prefix(of), l.bits()),
                    (Ty::I8, _) => format!("{}_movemask_epi8", prefix(of)),
                    (l, _) => format!("{}_movemask_{}", prefix(of), if l.bits() == 32 { "ps" } else { "pd" }),
                };
                let max = lanes_of(of, l);
                // these are numbers with a sign, the others are masks
                let t = if name.contains("movemask") { INT } else { plain(ty, false) };
                let e = self.x.call(&name, vec![x], t);
                // zeros are above the lanes, so only the last one of 32 is the sign
                let full = t == INT && max == Ty::I32.mask();
                return Got { e, u: !full, s: full || max <= ty.mask() >> 1, max };
            }
            Op::Blend(l) => self.blend(l, ty, &a),
            Op::Splat if of.is_vector() => {
                let x = self.value(a[0], Want::Any).e;
                self.x.call(&format!("{}_broadcast_v{}", prefix(ty), of.bits()), vec![x], vector(ty, Ty::I32))
            }
            Op::Splat => {
                let g = self.value(a[0], Want::Any);
                let x = self.whole(g).e;
                let more = if of == Ty::I64 && ty != Ty::V512 { "x" } else { "" };
                self.x.call(&format!("{}_set1_{}{more}", prefix(ty), signed_lane(of)), vec![x], vector(ty, of))
            }
            Op::Shuffle(n) => self.shuffle(&f.shuffles[n as usize], ty, a[0], a[1]),
            Op::Pick(l) => {
                let (i, x) = (self.arg(a[0], int_of(l)), self.arg(a[1], l));
                match (ty, l.bits()) {
                    (Ty::V128, 32) => self.x.call("_mm_permutevar_ps", vec![x, i], vector(ty, l)),
                    (Ty::V128, 64) => self.x.call("pick_u64x2", vec![i, x], vector(ty, l)),
                    _ => {
                        let name = format!("{}_permutexvar_{}", prefix(ty), signed_lane(l));
                        self.x.call(&name, vec![i, x], vector(ty, l))
                    }
                }
            }
            Op::Pick2(l) => {
                let i = self.arg(a[0], int_of(l));
                let (x, y) = (self.arg(a[1], l), self.arg(a[2], l));
                let name = format!("{}_permutex2var_{}", prefix(ty), signed_lane(l));
                self.x.call(&name, vec![x, i, y], vector(ty, l))
            }
            Op::PickBytes => {
                let (i, x) = (self.arg(a[0], Ty::I8), self.arg(a[1], Ty::I8));
                self.x.call(&format!("{}_shuffle_epi8", prefix(ty)), vec![x, i], vector(ty, Ty::I8))
            }
            Op::Compress(l) | Op::Expand(l) => {
                let how = if matches!(op, Op::Compress(_)) { "compress" } else { "expand" };
                let m = self.mask(a[0]);
                let x = self.arg(a[1], l);
                self.masked_call(how, l, ty, m, vec![x], a[2])
            }
            Op::Lane(n) => return self.lane(n as u32, v, a[0]),
            Op::Put(_) => self.put(v),
            Op::LoadMask(_, l) => {
                let p = self.value(a[0], Want::Any).e;
                let m = self.mask(a[1]);
                self.masked_call("loadu", l, ty, m, vec![p], a[2])
            }
            op => {
                let args = a.iter().map(|a| self.value(*a, Want::Any).e).collect();
                let name = pretend_ssa::text::word_of(op).unwrap_or("unknown".into()).replace('.', "_");
                self.x.call(&name, args, plain(ty, false))
            }
        };
        self.exact(e, ty)
    }

    /// `_mm_mask_name_lane(rest, mask, args)`, or the form that fills with zeros.
    fn masked_call(&mut self, name: &str, l: Ty, ty: Ty, mask: E, args: Vec<E>, rest: Val) -> E {
        let (p, lane) = (prefix(ty), signed_lane(l));
        let t = vector(ty, l);
        if self.is_empty(rest) {
            let all = std::iter::once(mask).chain(args).collect();
            return self.x.call(&format!("{p}_maskz_{name}_{lane}"), all, t);
        }
        let r = self.arg(rest, l);
        let all = [r, mask].into_iter().chain(args).collect();
        self.x.call(&format!("{p}_mask_{name}_{lane}"), all, t)
    }

    /// A store of the lanes in a mask.
    pub fn store_mask(&mut self, v: Val, l: Ty) -> E {
        let a = self.f.args(v).to_vec();
        let p = self.value(a[0], Want::Any).e;
        let m = self.mask(a[1]);
        let x = self.arg(a[2], l);
        let name = format!("{}_mask_storeu_{}", prefix(self.f.ty(a[2])), signed_lane(l));
        self.x.call(&name, vec![p, m, x], T::Void)
    }

    fn raw(&mut self, v: Val, a: Val) -> Got {
        let ty = self.f.ty(v);
        if let (Op::Load(m), true) = (self.f.op(a), self.p.inline[a.0 as usize]) {
            let e = self.lvalue(self.f.args(a)[0], m, ty, false);
            return self.settled(e, ty, u64::MAX);
        }
        let g = self.value(a, Want::Any);
        let g = self.whole(g);
        let name = match ty {
            Ty::F32 => "as_float".into(),
            Ty::F64 => "as_double".into(),
            t => format!("as_{}", short(t)),
        };
        let e = self.x.call(&name, vec![g.e], plain(ty, false));
        self.exact(e, ty)
    }

    fn math(&mut self, name: &str, ty: Ty, args: Vec<E>) -> E {
        let end = match ty {
            Ty::F32 => "f",
            Ty::F80 => "l",
            _ => "",
        };
        self.x.call(&format!("{name}{end}"), args, plain(ty, false))
    }

    fn float(&mut self, o: Float, ty: Ty, a: &[Val]) -> E {
        let args: Vec<E> = a.iter().map(|a| self.value(*a, Want::Any).e).collect();
        let t = plain(ty, false);
        let how = match o {
            Float::Add => B::Add,
            Float::Sub => B::Sub,
            Float::Mul => B::Mul,
            Float::Div => B::Div,
            Float::Neg => return self.x.add(X::Un('-', args[0]), t),
            Float::Min => return self.x.call("min", args, t),
            Float::Max => return self.x.call("max", args, t),
            Float::Sqrt => return self.math("sqrt", ty, args),
            Float::Abs => return self.math("fabs", ty, args),
            Float::Fma => return self.math("fma", ty, args),
            Float::Fms => return self.math("fms", ty, args),
            Float::Fnma => return self.math("fnma", ty, args),
            Float::Fnms => return self.math("fnms", ty, args),
            Float::Round(r) => return self.math(rounding(r), ty, args),
            Float::Sin => return self.x.call("fsin", args, t),
            Float::Cos => return self.x.call("fcos", args, t),
            Float::Tan => return self.x.call("ftan", args, t),
            Float::Atan => return self.x.call("fpatan", args, t),
            Float::Log => return self.x.call("fyl2x", args, t),
            Float::Log1 => return self.x.call("fyl2xp1", args, t),
            Float::Exp1 => return self.x.call("f2xm1", args, t),
            Float::Scale => return self.x.call("fscale", args, t),
            Float::Exponent => return self.x.call("fexponent", args, t),
            Float::Significand => return self.x.call("fsignificand", args, t),
        };
        self.x.bin(how, args[0], args[1], t)
    }

    fn turned(&mut self, t: Turn, a: Val, ty: Ty) -> Got {
        let from = self.f.ty(a);
        let e = match t {
            Turn::FromS | Turn::FromU => {
                let g = self.value(a, if t == Turn::FromS { Want::S } else { Want::U });
                let mut e = self.whole(g).e;
                if t == Turn::FromS && !g.u && !self.x.t(e).is_signed() {
                    e = self.cast(e, T::Int(from.bits() as u8, true))
                }
                self.x.add(X::Cast(e), plain(ty, false))
            }
            Turn::ToS(r) | Turn::ToU(r) => {
                let mut e = self.value(a, Want::Any).e;
                if r != Round::Zero {
                    e = self.math(rounding(r), from, vec![e])
                }
                let sign = matches!(t, Turn::ToS(_));
                let e = self.x.add(X::Cast(e), T::Int(ty.bits() as u8, sign));
                return Got { e, u: !sign, s: sign, max: ty.mask() };
            }
            _ => {
                let e = self.value(a, Want::Any).e;
                self.x.add(X::Cast(e), plain(ty, false))
            }
        };
        self.exact(e, ty)
    }

    /// The number in every lane of a constant.
    fn splat_of(&self, v: Val, l: Ty) -> Option<u64> {
        let Op::Wide(n) = self.f.op(v) else { return None };
        let b = &self.f.wide[n as usize];
        let first = get(b, l, 0);
        (0..count(self.f.ty(v), l) as usize).all(|i| get(b, l, i) == first).then_some(first)
    }

    fn each(&mut self, l: Ty, alu: Alu, ty: Ty, a: &[Val]) -> E {
        let (p, t) = (prefix(ty), vector(ty, l));
        let (s, u) = (signed_lane(l), unsigned_lane(l));
        let small = matches!(l, Ty::I8 | Ty::I16);
        let name = match alu {
            Alu::Add => Some(format!("add_{s}")),
            Alu::Sub => Some(format!("sub_{s}")),
            Alu::Mul if l != Ty::I8 => Some(format!("mullo_{s}")),
            Alu::HighU if l == Ty::I16 => Some("mulhi_epu16".into()),
            Alu::HighS if l == Ty::I16 => Some("mulhi_epi16".into()),
            Alu::HighR if l == Ty::I16 => Some("mulhrs_epi16".into()),
            Alu::AddSatU if small => Some(format!("adds_{u}")),
            Alu::AddSatS if small => Some(format!("adds_{s}")),
            Alu::SubSatU if small => Some(format!("subs_{u}")),
            Alu::SubSatS if small => Some(format!("subs_{s}")),
            Alu::MinU => Some(format!("min_{u}")),
            Alu::MinS => Some(format!("min_{s}")),
            Alu::MaxU => Some(format!("max_{u}")),
            Alu::MaxS => Some(format!("max_{s}")),
            Alu::AvgU if small => Some(format!("avg_{u}")),
            Alu::Abs => Some(format!("abs_{s}")),
            Alu::Shl | Alu::Shr | Alu::Sar if l != Ty::I8 => {
                let name = [("sll", Alu::Shl), ("srl", Alu::Shr)].iter().find(|n| n.1 == alu).map_or("sra", |n| n.0);
                if let Some(n) = self.splat_of(a[1], l).filter(|n| *n < 256) {
                    let x = self.arg(a[0], l);
                    let k = self.x.num(n as i128, Show::Auto);
                    return self.x.call(&format!("{p}_{name}i_{s}"), vec![x, k], t);
                }
                Some(format!("{name}v_{s}"))
            }
            Alu::Rol | Alu::Ror if !small => {
                let name = if alu == Alu::Rol { "rol" } else { "ror" };
                if let Some(n) = self.splat_of(a[1], l) {
                    let x = self.arg(a[0], l);
                    let k = self.x.num((n % l.bits() as u64) as i128, Show::Auto);
                    return self.x.call(&format!("{p}_{name}_{s}"), vec![x, k], t);
                }
                Some(format!("{name}v_{s}"))
            }
            Alu::Popcnt => Some(format!("popcnt_{s}")),
            Alu::Clz if !small => Some(format!("lzcnt_{s}")),
            Alu::Float(o) => match o {
                Float::Add => Some(format!("add_{s}")),
                Float::Sub => Some(format!("sub_{s}")),
                Float::Mul => Some(format!("mul_{s}")),
                Float::Div => Some(format!("div_{s}")),
                Float::Min => Some(format!("min_{s}")),
                Float::Max => Some(format!("max_{s}")),
                Float::Sqrt => Some(format!("sqrt_{s}")),
                Float::Fma => Some(format!("fmadd_{s}")),
                Float::Fms => Some(format!("fmsub_{s}")),
                Float::Fnma => Some(format!("fnmadd_{s}")),
                Float::Fnms => Some(format!("fnmsub_{s}")),
                Float::Abs if ty == Ty::V512 => Some(format!("abs_{s}")),
                Float::Round(r) => {
                    let x = self.arg(a[0], l);
                    let how = self.x.word(round_flag(r), INT);
                    let name = if ty == Ty::V512 { "roundscale" } else { "round" };
                    return self.x.call(&format!("{p}_{name}_{s}"), vec![x, how], t);
                }
                _ => None,
            },
            _ => None,
        };
        let args = a.iter().map(|a| self.arg(*a, l)).collect();
        let own = || format!("{}_{}", own_name(alu), many(ty, l));
        let name = name.map_or_else(own, |n| format!("{p}_{n}"));
        self.x.call(&name, args, t)
    }

    fn each_turn(&mut self, from: Ty, to: Ty, t: Turn, ty: Ty, a: Val) -> E {
        let of = self.f.ty(a);
        let x = self.arg(a, from);
        let wider = to.bits() > from.bits();
        let n = count(of, from).min(count(ty, to));
        // intrinsics take and give the smallest vector that has room
        let fits = |v: Ty, l: Ty| v.bits() == (n * l.bits()).max(128);
        let name = match (t, from, to) {
            (Turn::Zext, ..) => Some(format!("cvt{}_{}", unsigned_lane(from), signed_lane(to))),
            (Turn::Sext | Turn::Trunc, ..) => Some(format!("cvt{}_{}", signed_lane(from), signed_lane(to))),
            (Turn::SatS, ..) => Some(format!("cvts{}_{}", signed_lane(from), signed_lane(to))),
            (Turn::SatU, ..) => Some(format!("cvtus{}_{}", signed_lane(from), signed_lane(to))),
            (Turn::FromS, Ty::I32 | Ty::I64, _) => Some(format!("cvt{}_{}", signed_lane(from), signed_lane(to))),
            (Turn::FromU, Ty::I32 | Ty::I64, _) => Some(format!("cvt{}_{}", unsigned_lane(from), signed_lane(to))),
            (Turn::Real, Ty::F32, Ty::F64) => Some("cvtps_pd".into()),
            (Turn::Real, Ty::F64, Ty::F32) => Some("cvtpd_ps".into()),
            (Turn::ToS(r @ (Round::Now | Round::Zero)), _, Ty::I32 | Ty::I64) => {
                let t = if r == Round::Zero { "t" } else { "" };
                Some(format!("cvt{t}{}_{}", signed_lane(from), signed_lane(to)))
            }
            (Turn::ToU(r @ (Round::Now | Round::Zero)), _, Ty::I32 | Ty::I64) => {
                let t = if r == Round::Zero { "t" } else { "" };
                Some(format!("cvt{t}{}_{}", signed_lane(from), unsigned_lane(to)))
            }
            _ => None,
        };
        if let Some(n) = name.filter(|_| fits(of, from) && fits(ty, to)) {
            let p = prefix(if wider || ty.bits() > of.bits() { ty } else { of });
            return self.x.call(&format!("{p}_{n}"), vec![x], vector(ty, to));
        }
        let kind = match t {
            Turn::FromS | Turn::Sext => format!("s{}_{}", from.bits(), many(ty, to)),
            Turn::ToS(r) => format!("{}_s{}x{}_{}", short(from), to.bits(), count(ty, to), rounding(r)),
            Turn::ToU(r) => format!("{}_{}_{}", short(from), many(ty, to), rounding(r)),
            Turn::SatS => format!("s{}_s{}x{}_sat", from.bits(), to.bits(), count(ty, to)),
            Turn::SatSU => format!("s{}_{}_sat", from.bits(), many(ty, to)),
            Turn::SatU => format!("{}_{}_sat", short(from), many(ty, to)),
            _ => format!("{}_{}", short(from), many(ty, to)),
        };
        self.x.call(&format!("cvt_{kind}"), vec![x], vector(ty, to))
    }

    fn spread(&mut self, l: Ty, ty: Ty, a: Val) -> E {
        let f = self.f;
        if let (Op::EachCmp(c, how), true) = (f.op(a), self.p.inline[a.0 as usize]) {
            let (x, y) = (f.args(a)[0], f.args(a)[1]);
            if f.ty(x) == ty && c.bits() == l.bits() {
                let (p, s, t) = (prefix(ty), signed_lane(c), vector(ty, c));
                let (name, flip, not) = match how {
                    Cmp::Eq => ("cmpeq", false, false),
                    Cmp::Ne => ("cmpeq", false, true),
                    Cmp::Slt => ("cmpgt", true, false),
                    Cmp::Sle => ("cmpgt", false, true),
                    Cmp::Float(Order::Eq) => ("cmpeq", false, false),
                    Cmp::Float(Order::Lt) => ("cmplt", false, false),
                    Cmp::Float(Order::Le) => ("cmple", false, false),
                    Cmp::Float(Order::Un) => ("cmpunord", false, false),
                    _ => ("", false, false),
                };
                if !name.is_empty() {
                    let (x, y) = if flip { (y, x) } else { (x, y) };
                    let args = vec![self.arg(x, c), self.arg(y, c)];
                    let e = self.x.call(&format!("{p}_{name}_{s}"), args, t);
                    return if not { self.x.add(X::Un('~', e), t) } else { e };
                }
            }
        }
        let m = self.mask(a);
        self.x.call(&format!("{}_movm_{}", prefix(ty), signed_lane(int_of(l))), vec![m], vector(ty, int_of(l)))
    }

    fn blend(&mut self, l: Ty, ty: Ty, a: &[Val]) -> E {
        let f = self.f;
        let (p, t) = (prefix(ty), vector(ty, l));
        if let (Op::Signs(s), true) = (f.op(a[0]), self.p.inline[a[0].0 as usize]) {
            let by = f.args(a[0])[0];
            if f.ty(by) == ty && s.bits() == l.bits() && l.bits() != 16 && ty != Ty::V512 {
                let args = vec![self.arg(a[2], l), self.arg(a[1], l), self.arg(by, int_of(l))];
                let lane = match l.bits() {
                    8 => "epi8",
                    32 => "ps",
                    _ => "pd",
                };
                return self.x.call(&format!("{p}_blendv_{lane}"), args, t);
            }
        }
        let m = self.mask(a[0]);
        // the operation and the mask are one instruction
        if let (Op::Each(o, _), true) = (f.op(a[1]), self.p.inline[a[1].0 as usize]) {
            let e = self.value(a[1], Want::Any).e;
            if let (X::Call(name, args), true) = (self.x.x(e).clone(), o == l) {
                if let Some(rest) = name.strip_prefix(p) {
                    let mut all = args;
                    all.insert(0, m);
                    if self.is_empty(a[2]) {
                        return self.x.call(&format!("{p}_maskz{rest}"), all, t);
                    }
                    let r = self.arg(a[2], l);
                    all.insert(0, r);
                    return self.x.call(&format!("{p}_mask{rest}"), all, t);
                }
            }
            if self.is_empty(a[2]) {
                return self.x.call(&format!("{p}_maskz_mov_{}", signed_lane(l)), vec![m, e], t);
            }
            let r = self.arg(a[2], l);
            return self.x.call(&format!("{p}_mask_blend_{}", signed_lane(l)), vec![m, r, e], t);
        }
        let x = self.arg(a[1], l);
        if self.is_empty(a[2]) {
            return self.x.call(&format!("{p}_maskz_mov_{}", signed_lane(l)), vec![m, x], t);
        }
        let r = self.arg(a[2], l);
        self.x.call(&format!("{p}_mask_blend_{}", signed_lane(l)), vec![m, r, x], t)
    }

    fn lane(&mut self, n: u32, v: Val, a: Val) -> Got {
        let (ty, of) = (self.f.ty(v), self.f.ty(a));
        if n == 0 && ty.is_float() {
            let e = self.scalar(a, ty);
            return self.exact(e, ty);
        }
        let x = self.value(a, Want::Any).e;
        let i = n / ty.bytes();
        let k = self.x.num(i as i128, Show::Auto);
        if !n.is_multiple_of(ty.bytes()) {
            let k = self.x.num(n as i128, Show::Auto);
            let e = self.x.call(&format!("lane_at_{}", short(ty)), vec![x, k], plain(ty, false));
            return self.exact(e, ty);
        }
        let signed = T::Int(ty.bits() as u8, true);
        let e = match (of, ty, i) {
            (Ty::V128, Ty::I32, 0) => self.x.call("_mm_cvtsi128_si32", vec![x], signed),
            (Ty::V128, Ty::I64, 0) => self.x.call("_mm_cvtsi128_si64", vec![x], signed),
            (Ty::V128, Ty::I32 | Ty::I64, _) => {
                self.x.call(&format!("_mm_extract_{}", signed_lane(ty)), vec![x, k], signed)
            }
            (Ty::V128, Ty::I8 | Ty::I16, _) => {
                let e = self.x.call(&format!("_mm_extract_{}", signed_lane(ty)), vec![x, k], INT);
                return Got { e, u: true, s: false, max: ty.mask() };
            }
            (_, Ty::V128 | Ty::V256, 0) => {
                let name = format!("{}_castsi{}_si{}", prefix(of), of.bits(), ty.bits());
                self.x.call(&name, vec![x], plain(ty, false))
            }
            (Ty::V256, Ty::V128, _) => self.x.call("_mm256_extracti128_si256", vec![x, k], plain(ty, false)),
            (Ty::V512, Ty::V128, _) => self.x.call("_mm512_extracti32x4_epi32", vec![x, k], plain(ty, false)),
            (Ty::V512, Ty::V256, _) => self.x.call("_mm512_extracti64x4_epi64", vec![x, k], plain(ty, false)),
            _ => self.x.call(&format!("lane_{}", short(ty)), vec![x, k], plain(ty, false)),
        };
        self.exact(e, ty)
    }

    /// A vector made from parts.
    fn put(&mut self, v: Val) -> E {
        let (f, ty) = (self.f, self.f.ty(v));
        let part = f.ty(f.args(v)[1]);
        // the parts of a vector that is put together completely
        let (n, mut left) = (count(ty, part), vec![None; count(ty, part).min(64) as usize]);
        let mut at = v;
        while let Op::Put(i) = f.op(at) {
            let (base, x) = (f.args(at)[0], f.args(at)[1]);
            if f.ty(x) != part || !(i as u32).is_multiple_of(part.bytes()) || at != v && !self.p.inline[at.0 as usize] {
                break;
            }
            let place = &mut left[i as usize / part.bytes() as usize];
            *place = place.or(Some(x));
            at = base
        }
        if !part.is_vector() && n > 1 && left.iter().all(|x| x.is_some()) {
            let args = left.iter().rev().flatten().map(|x| self.part(*x)).collect();
            let more = if part == Ty::I64 && ty != Ty::V512 { "x" } else { "" };
            let name = format!("{}_set_{}{more}", prefix(ty), signed_lane(part));
            return self.x.call(&name, args, vector(ty, part));
        }
        let Op::Put(i) = f.op(v) else { return self.x.word("undefined", plain(ty, false)) };
        let (base, x) = (f.args(v)[0], f.args(v)[1]);
        let i = i as u32;
        if i == 0 && self.is_empty(base) {
            let x = self.part(x);
            let undefined = f.op(base) == Op::Undef;
            let name = match (ty, part) {
                (Ty::V128, Ty::F32) => "_mm_set_ss".into(),
                (Ty::V128, Ty::F64) => "_mm_set_sd".into(),
                (Ty::V128, Ty::I32) => "_mm_cvtsi32_si128".into(),
                (Ty::V128, Ty::I64) => "_mm_cvtsi64_si128".into(),
                (_, p) if p.is_vector() => {
                    let how = if undefined { "cast" } else { "zext" };
                    format!("{}_{how}si{}_si{}", prefix(ty), p.bits(), ty.bits())
                }
                _ => format!("{}_from_{}", prefix(ty), short(part)),
            };
            return self.x.call(&name, vec![x], vector(ty, part));
        }
        let b = self.value(base, Want::Any).e;
        let x = self.part(x);
        if !i.is_multiple_of(part.bytes()) {
            let k = self.x.num(i as i128, Show::Auto);
            return self.x.call(&format!("insert_at_{}", short(part)), vec![b, x, k], vector(ty, part));
        }
        let k = self.x.num((i / part.bytes()) as i128, Show::Auto);
        let name = match (ty, part) {
            (Ty::V128, p) if p.is_int() => format!("_mm_insert_{}", signed_lane(p)),
            (Ty::V256, Ty::V128) => "_mm256_inserti128_si256".into(),
            (Ty::V512, Ty::V128) => "_mm512_inserti32x4".into(),
            (Ty::V512, Ty::V256) => "_mm512_inserti64x4".into(),
            (_, p) => format!("insert_{}", short(p)),
        };
        self.x.call(&name, vec![b, x, k], vector(ty, part))
    }

    fn part(&mut self, v: Val) -> E {
        let g = self.value(v, Want::Any);
        self.whole(g).e
    }

    fn shuffle(&mut self, list: &[u8], ty: Ty, a: Val, b: Val) -> E {
        let half = self.f.ty(a).bytes() as usize;
        let same = ty == self.f.ty(a);
        // the largest lanes that stay in one piece
        let whole = |n: usize| {
            list.chunks_exact(n).all(|c| {
                let zero = c.iter().all(|p| *p as usize >= 2 * half);
                zero || (c[0] as usize).is_multiple_of(n)
                    && c.iter().enumerate().all(|(i, p)| *p as usize == c[0] as usize + i)
            })
        };
        let n = [8, 4, 2].into_iter().find(|n| whole(*n)).unwrap_or(1);
        let l = Ty::int(8 * n as u32).unwrap_or(Ty::I8);
        let lanes: Vec<Option<usize>> =
            list.chunks_exact(n).map(|c| Some(c[0] as usize).filter(|p| *p < 2 * half).map(|p| p / n)).collect();
        if same {
            if let Some(e) = self.known_shuffle(list, &lanes, l, ty, a, b) {
                return e;
            }
        }
        let first = lanes.iter().all(|p| p.is_none_or(|p| p < half / n));
        let mut args = vec![self.value(a, Want::Any).e];
        if !first && a != b {
            args.push(self.value(b, Want::Any).e)
        }
        // both are the same, so one of them is enough
        let turn = |p: usize| if a == b { p % (half / n) } else { p };
        let list = lanes.iter().map(|p| self.x.num(p.map_or(-1, |p| turn(p) as i128), Show::Auto)).collect();
        args.push(self.x.add(X::List(list), T::Void));
        self.x.call(&format!("shuffle_{}", many(ty, l)), args, vector(ty, l))
    }

    fn known_shuffle(&mut self, list: &[u8], lanes: &[Option<usize>], l: Ty, ty: Ty, a: Val, b: Val) -> Option<E> {
        let p = prefix(ty);
        let (n, size) = (lanes.len(), l.bytes() as usize);
        let per = 16 / size;
        let t = vector(ty, l);
        // places in the same 16 bytes, those of the second vector after the first
        let local = |i: usize, at: Option<usize>, per: usize, n: usize| {
            let at = at?;
            let (from, at) = (at / n, at % n);
            (at / per == i / per).then_some(from * per + at % per)
        };
        let pattern = |list: &[Option<usize>], per: usize| -> Option<Vec<usize>> {
            let n = list.len();
            let first: Option<Vec<usize>> = (0..per).map(|i| local(i, list[i], per, n)).collect();
            let first = first?;
            (0..n).all(|i| local(i, list[i], per, n) == Some(first[i % per])).then_some(first)
        };
        if let Some(q) = pattern(lanes, per) {
            for (name, from) in [("unpacklo", 0), ("unpackhi", per / 2)] {
                for (x, y, flip) in [(a, b, false), (b, a, true)] {
                    let of = |i: usize| (from + i / 2) + if (i % 2 == 1) != flip { per } else { 0 };
                    if (0..per).all(|i| q[i] == of(i)) {
                        let args = vec![self.arg(x, l), self.arg(y, l)];
                        return Some(self.x.call(&format!("{p}_{name}_{}", signed_lane(l)), args, t));
                    }
                }
            }
        }
        let quads: Vec<Option<usize>> = list.chunks_exact(4).map(|c| Some(c[0] as usize / 4)).collect();
        let by_four = size >= 4 && lanes.iter().all(|p| p.is_some());
        if let Some(q) = pattern(&quads, 4).filter(|_| by_four) {
            let from = |v: usize| if v < 4 { a } else { b };
            let sides = [from(q[0]), from(q[1]), from(q[2]), from(q[3])];
            let how = format!("_MM_SHUFFLE({}, {}, {}, {})", q[3] % 4, q[2] % 4, q[1] % 4, q[0] % 4);
            let how = self.x.word(&how, INT);
            if sides.iter().all(|s| *s == sides[0]) {
                let x = self.arg(sides[0], Ty::I32);
                return Some(self.x.call(&format!("{p}_shuffle_epi32"), vec![x, how], vector(ty, Ty::I32)));
            }
            if sides[0] == sides[1] && sides[2] == sides[3] && ty != Ty::V512 {
                let args = vec![self.arg(sides[0], Ty::F32), self.arg(sides[2], Ty::F32), how];
                return Some(self.x.call(&format!("{p}_shuffle_ps"), args, vector(ty, Ty::F32)));
            }
        }
        // every lane stays where it is, only the side changes
        if size > 1 && ty != Ty::V512 && lanes.iter().enumerate().all(|(i, p)| p.is_some_and(|p| p % n == i)) {
            let mask = (0..n.min(8)).filter(|i| lanes[*i].is_some_and(|p| p >= n)).fold(0u32, |m, i| m | 1 << i);
            let repeats = (0..n).all(|i| (lanes[i].unwrap_or(0) >= n) == (mask >> (i % 8) & 1 != 0));
            let lane = match l {
                Ty::I16 => "epi16",
                Ty::I32 => "ps",
                _ => "pd",
            };
            if repeats {
                let args = vec![self.arg(a, l), self.arg(b, l), self.x.num(mask as i128, Show::Hex)];
                return Some(self.x.call(&format!("{p}_blend_{lane}"), args, t));
            }
        }
        self.shifted(list, ty, a, b)
    }

    /// Whole vectors shifted by bytes, 16 of them at a time.
    fn shifted(&mut self, list: &[u8], ty: Ty, a: Val, b: Val) -> Option<E> {
        let (p, size) = (prefix(ty), list.len());
        let t = vector(ty, Ty::I8);
        let kind = |x: usize| if x >= 2 * size { 2 } else { x / size };
        for n in 1..16 {
            // `from` gives the lower part of the result, `more` the bytes above
            let mut sides = [None, None];
            let good = (0..size).all(|i| {
                let (block, k) = (i / 16 * 16, i % 16 + n);
                let x = list[i] as usize;
                let side = &mut sides[k / 16];
                let own = *side.get_or_insert(kind(x)) == kind(x);
                own && (kind(x) == 2 || x % size == block + k % 16)
            });
            let (true, [Some(low), Some(high)]) = (good, sides) else { continue };
            let of = |k: usize| if k == 0 { a } else { b };
            let bytes = |g: &mut Self, n: usize| g.x.num(n as i128, Show::Auto);
            return Some(match (low, high) {
                (2, 2) => return None,
                (low, 2) => {
                    let args = vec![self.arg(of(low), Ty::I8), bytes(self, n)];
                    let name = if ty == Ty::V128 { "srli_si128" } else { "bsrli_epi128" };
                    self.x.call(&format!("{p}_{name}"), args, t)
                }
                (2, high) => {
                    let args = vec![self.arg(of(high), Ty::I8), bytes(self, 16 - n)];
                    let name = if ty == Ty::V128 { "slli_si128" } else { "bslli_epi128" };
                    self.x.call(&format!("{p}_{name}"), args, t)
                }
                (low, high) => {
                    let args = vec![self.arg(of(high), Ty::I8), self.arg(of(low), Ty::I8), bytes(self, n)];
                    self.x.call(&format!("{p}_alignr_epi8"), args, t)
                }
            });
        }
        None
    }
}

fn int_of(l: Ty) -> Ty {
    Ty::int(l.bits()).unwrap_or(Ty::I32)
}

fn compare_name(c: Cmp) -> &'static str {
    match c {
        Cmp::Eq | Cmp::Float(Order::Eq) => "eq",
        Cmp::Ne => "neq",
        Cmp::Ult | Cmp::Slt | Cmp::Float(Order::Lt) => "lt",
        Cmp::Ule | Cmp::Sle | Cmp::Float(Order::Le) => "le",
        Cmp::Float(Order::Un) => "unord",
    }
}

/// For lanes that have no intrinsic.
fn own_name(alu: Alu) -> &'static str {
    match alu {
        Alu::Mul => "mul",
        Alu::HighU => "mulhi",
        Alu::HighS => "mulhi_signed",
        Alu::HighR => "mulhrs",
        Alu::AddSatU => "adds",
        Alu::AddSatS => "adds_signed",
        Alu::SubSatU => "subs",
        Alu::SubSatS => "subs_signed",
        Alu::AvgU => "avg",
        Alu::Shl => "shl",
        Alu::Shr => "shr",
        Alu::Sar => "sar",
        Alu::Rol => "rol",
        Alu::Ror => "ror",
        Alu::Clz => "lzcnt",
        Alu::Float(Float::Neg) => "neg",
        Alu::Float(Float::Abs) => "abs",
        _ => "lanes",
    }
}
