//! What is particular to functions of 64-bit ARM: names of registers, types and intrinsics, and the
//! instructions that stay as they are.

use crate::ex::{E, X};
use crate::gen::{Gen, Want};
use crate::kind::{INT, T};
use pretend_ssa::{Abi, Native, Place, Spot, Ty};

pub struct Arm<'a> {
    /// The text of an instruction by its address and bytes.
    pub text: &'a dyn Fn(u64, &[u8]) -> Option<String>,
}

/// Where the stack pointer is at the entry, as the distance of [`pretend_ssa::Op::Stack`].
pub const ENTRY_SP: i64 = 8;

pub fn register(s: Spot) -> String {
    match s {
        Spot::Reg(31) => "sp".into(),
        Spot::Reg(n) => format!("x{n}"),
        Spot::Vec(n) => format!("v{n}"),
        Spot::Stack(n) => format!("stack{:+}", n as i64 - ENTRY_SP),
        Spot::Flags => "nzcv".into(),
        s => s.to_string(),
    }
}

/// The type of a vector by its bits and the bytes of its floating-point numbers.
pub fn vector(bits: u16, lane: u8) -> Option<&'static str> {
    match (bits, lane) {
        (128, 4) => Some("float32x4_t"),
        (128, 8) => Some("float64x2_t"),
        (128, _) => Some("uint8x16_t"),
        _ => None,
    }
}

/// The intrinsic that does the same as one of x86 with the same operands, and what comes behind them.
pub fn intrinsic(name: &str) -> Option<(String, &'static str)> {
    let rest = name.strip_prefix("_mm_")?;
    let whole = match rest {
        "setzero_si128" => Some("vdupq_n_u64"),
        "setzero_ps" => Some("vdupq_n_f32"),
        "setzero_pd" => Some("vdupq_n_f64"),
        "cvtsi128_si32" => Some("vgetq_lane_s32"),
        "cvtsi128_si64" => Some("vgetq_lane_s64"),
        "cvtss_f32" => Some("vgetq_lane_f32"),
        "cvtsd_f64" => Some("vgetq_lane_f64"),
        _ => None,
    };
    if let Some(name) = whole {
        return Some((name.into(), "0"));
    }
    let (op, lane) = rest.rsplit_once('_')?;
    let (kind, bits) = match lane {
        "epi8" => ('s', 8),
        "epi16" => ('s', 16),
        "epi32" => ('s', 32),
        "epi64" | "epi64x" => ('s', 64),
        "epu8" => ('u', 8),
        "epu16" => ('u', 16),
        "epu32" => ('u', 32),
        "epu64" => ('u', 64),
        "ps" => ('f', 32),
        "pd" => ('f', 64),
        _ => return None,
    };
    let (op, kind) = match (op, kind) {
        ("add", _) => ("vaddq", kind),
        ("sub", _) => ("vsubq", kind),
        ("mullo", _) | ("mul", 'f') => ("vmulq", kind),
        ("div", 'f') => ("vdivq", kind),
        ("sqrt", 'f') => ("vsqrtq", kind),
        // for numbers that are none both processors have their own rules
        ("min", 's' | 'u') => ("vminq", kind),
        ("max", 's' | 'u') => ("vmaxq", kind),
        ("abs", 's') => ("vabsq", kind),
        ("adds", 's' | 'u') => ("vqaddq", kind),
        ("subs", 's' | 'u') => ("vqsubq", kind),
        ("avg", 'u') => ("vrhaddq", kind),
        ("cmpeq", _) => ("vceqq", kind),
        ("cmpgt", _) => ("vcgtq", kind),
        ("cmplt", 'f') => ("vcltq", kind),
        ("cmple", 'f') => ("vcleq", kind),
        ("slli", 's') => ("vshlq_n", 's'),
        ("srli", 's') => ("vshrq_n", 'u'),
        ("srai", 's') => ("vshrq_n", 's'),
        ("set1", _) => ("vdupq_n", kind),
        // x86 fills up narrow lanes with zeros
        ("extract", 's') => ("vgetq_lane", if bits < 32 { 'u' } else { 's' }),
        ("unpacklo", _) => ("vzip1q", kind),
        ("unpackhi", _) => ("vzip2q", kind),
        _ => return None,
    };
    Some((format!("{op}_{kind}{bits}"), ""))
}

/// Whether the parameters are where the convention puts them, without a gap.
pub fn is_usual(a: &Abi) -> bool {
    let (mut regs, mut vecs, mut stack) = (0, 0, 0);
    a.params.iter().all(|p| {
        let (n, next) = match p.at {
            Spot::Reg(n) if n < 8 => (n as i64, &mut regs),
            Spot::Vec(n) if n < 8 => (n as i64, &mut vecs),
            Spot::Stack(n) => ((n as i64 - ENTRY_SP) / 8, &mut stack),
            _ => return false,
        };
        *next += 1;
        n == *next - 1
    })
}

/// A conversion to an integer: the type of the number, the function that rounds it, and the integer.
fn to_whole(w: u32) -> Option<(Ty, &'static str, T)> {
    let ty = [Ty::F32, Ty::F64].into_iter().nth((w >> 22 & 3) as usize)?;
    let round = match w & 0x7f3e_fc00 {
        0x1e38_0000 => "",
        0x1e20_0000 => "roundeven",
        0x1e28_0000 => "ceil",
        0x1e30_0000 => "floor",
        0x1e24_0000 => "round",
        _ => return None,
    };
    Some((ty, round, T::Int(if w >> 31 == 0 { 32 } else { 64 }, w >> 16 & 1 == 0)))
}

impl Gen<'_> {
    pub fn arm_native(&mut self, n: &Native, t: T, arm: &Arm) -> E {
        let word = n.code.get(..4).and_then(|b| b.try_into().ok()).map_or(0, u32::from_le_bytes);
        if let (Some((ty, round, to)), [v]) = (to_whole(word), &n.args[..]) {
            // the instruction limits the result to what fits, and compilers use it for the cast of C
            let mut e = self.scalar(*v, ty);
            if !round.is_empty() {
                let end = if ty == Ty::F32 { "f" } else { "" };
                e = self.x.call(&format!("{round}{end}"), vec![e], T::Real(ty.bytes() as u8))
            }
            let e = self.cast(e, to);
            // the upper half of the register is 0
            return if let T::Int(32, true) = to { self.cast(e, T::Int(32, false)) } else { e };
        }
        let text = (arm.text)(n.at, &n.code).unwrap_or_else(|| {
            let bytes: Vec<String> = n.code.iter().map(|b| format!("{b:02x}")).collect();
            format!("bytes {}", bytes.join(" "))
        });
        let mut args = vec![self.x.word(&format!("\"{text}\""), INT)];
        for (p, v) in n.ins.iter().zip(&n.args) {
            let e = self.value(*v, Want::Any).e;
            let name = match p {
                Place::Fixed(s) => register(*s),
                Place::Operand(k) | Place::Address(k) => format!("op{k}"),
            };
            args.push(self.x.add(X::Named(name.as_str().into(), e), INT))
        }
        self.x.call("asm", args, t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{listing_of_arm, Options};
    use pretend_image::types::Types;
    use pretend_image::Names;
    use pretend_ssa::{Build, Effects, End, Func, Mem, Op, Part, ENTRY};

    #[test]
    fn intrinsics_with_the_same_operands() {
        let of = |n: &str| intrinsic(n).map(|x| x.0);
        assert_eq!(of("_mm_add_epi32").as_deref(), Some("vaddq_s32"));
        assert_eq!(of("_mm_srli_epi16").as_deref(), Some("vshrq_n_u16"));
        assert_eq!(of("_mm_mul_pd").as_deref(), Some("vmulq_f64"));
        assert_eq!(intrinsic("_mm_cvtsd_f64"), Some(("vgetq_lane_f64".into(), "0")));
        assert_eq!((of("_mm_min_ps"), of("_mm_shuffle_epi8"), of("sub_4010")), (None, None, None))
    }

    #[test]
    fn narrow_lanes_are_numbers_without_a_sign() {
        let text = "func 0x1000 64 ?
abi (xmm0: v128) -> (rax: i32) keeps f0e8 ffc0
b0(v0: v128)
  v1: i8 = lane 3 v0
  v2: i32 = zext v1
  v3: i16 = lane 4 v0
  v4: i32 = zext v3
  v5: i32 = lane 8 v0
  v6: i32 = add v2 v4
  v7: i32 = add v6 v5
  ret v7";
        let f = pretend_ssa::text::parse(text).unwrap();
        let names = Names { types: Types::new(8, false), ..Names::default() };
        let arm = Arm { text: &|_, _| None };
        let l = listing_of_arm(&f, &names, &Options::default(), &|_| None, &arm);
        for call in ["vgetq_lane_u8(a1, 3)", "vgetq_lane_u16(a1, 2)", "vgetq_lane_s32(a1, 2)"] {
            assert!(l.text.contains(call), "no {call} in\n{}", l.text)
        }
    }

    #[test]
    fn parameters_in_their_order() {
        let is = |all: &[Spot]| {
            let params = all.iter().map(|at| Part { at: *at, ty: Ty::I64 }).collect();
            is_usual(&Abi { params, ..Abi::default() })
        };
        assert!(is(&[Spot::Reg(0), Spot::Reg(1), Spot::Vec(0), Spot::Stack(8), Spot::Stack(16)]));
        assert!(!is(&[Spot::Reg(1)]) && !is(&[Spot::Reg(0), Spot::Vec(1)]) && !is(&[Spot::Reg(8)]))
    }

    #[test]
    fn a_function_with_the_names_of_the_processor() {
        // stores x1 below the stack pointer, passes on its address, and converts the number in v0
        let mut f = Func::new(0x1000, 64);
        let part = |at, ty| Part { at, ty };
        f.abi.params = vec![part(Spot::Reg(1), Ty::I64), part(Spot::Vec(0), Ty::V128)];
        f.abi.rets = vec![part(Spot::Reg(0), Ty::I64)];
        let (x, v) = (f.new_param(ENTRY, Ty::I64), f.new_param(ENTRY, Ty::V128));
        let native = |code: u32, at: Spot, arg, outs| Native {
            code: code.to_le_bytes().to_vec(),
            at: 0x1000,
            ins: vec![Place::Fixed(at)],
            args: vec![arg],
            outs,
            effects: Effects { state: true, ..Effects::NONE },
        };
        let mut b = Build::new(&mut f, ENTRY);
        let to = b.stack(-8);
        b.store(Mem::FLAT, to, x);
        b.f.natives.push(native(0xd503_3bbf, Spot::Reg(2), to, vec![]));
        // fcvtzs x0, d0
        b.f.natives.push(native(0x9e78_0000, Spot::Vec(0), v, vec![(Place::Fixed(Spot::Reg(0)), Ty::I64)]));
        b.effect(Op::Native(0));
        let n = b.effect(Op::Native(1));
        let r = b.get(n, 0, Ty::I64);
        f.block_mut(ENTRY).end = End::Ret(vec![r]);
        let names = Names { types: Types::new(8, false), ..Names::default() };
        let text = |_: u64, _: &[u8]| Some("dmb ish".to_string());
        let arm = Arm { text: &text };
        let l = listing_of_arm(&f, &names, &Options::default(), &|_| None, &arm);
        assert!(l.text.contains("/*x1*/") && l.text.contains("/*v0*/"), "{}", l.text);
        assert!(l.text.contains("asm(\"dmb ish\", x2 = ") && l.text.contains("stack_10"), "{}", l.text);
        assert!(l.text.contains("(s64)"), "{}", l.text)
    }
}
