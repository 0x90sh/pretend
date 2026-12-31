//! Which operation a vector instruction is, by its name. Its SSE, VEX and EVEX forms have the same
//! name apart from the first letter.

use iced_x86::Mnemonic;
use pretend_ssa::{Alu, Float, Round, Turn, Ty};
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Logic {
    And,
    /// The first operand is inverted.
    Andn,
    Or,
    Xor,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Dup {
    Low,
    Even,
    Odd,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum What {
    /// Lanes of two operands.
    Each(Ty, Alu),
    /// Lanes of the last operand.
    Map(Ty, Alu),
    Logic(Logic, Ty),
    /// All lanes by the same count.
    Shift(Ty, Alu),
    /// The whole register by bytes.
    ShiftBytes {
        left: bool,
    },
    Scalar(Ty, Float),
    Round(Ty),
    RoundOne(Ty),
    Equal(Ty),
    Greater(Ty),
    Compare(Ty),
    CompareOne(Ty),
    /// Sets the flags.
    Order(Ty),
    /// The order of the operands as in the name.
    Fma(Ty, Float, u8),
    FmaOne(Ty, Float, u8),
    /// Even and odd lanes.
    FmaMix(Ty, [Float; 2], u8),
    AddSub(Ty),
    /// Neighbors in both operands.
    Pairs(Ty, Alu),
    Unpack(Ty, bool),
    Pack(Ty, Ty, Turn),
    Extend(Ty, Ty, Turn),
    Convert(Ty, Ty, Turn),
    ConvertOne(Ty, Ty),
    ToInt(Ty, Turn),
    FromInt(Ty, Turn),
    /// Lanes of one or two operands by an immediate, within 16 bytes.
    Shuffle1(Ty),
    Shuffle2(Ty),
    ShuffleHalf(bool),
    Align,
    Dup(Dup),
    Insert,
    /// Lanes by an immediate or by numbers.
    Permute(Ty),
    PermuteHalves,
    PickBytes,
    BlendBy(Ty),
    BlendSigns(Ty),
    /// A part, and the lanes that a mask selects.
    Splat(Ty, Ty),
    MulEven(bool),
    MulPairs,
    MulBytes,
    Sign(Ty),
    Signs(Ty),
    Test,
    TestSigns(Ty),
    MaskMove(Ty),
    MaskBytes,
    /// A whole register or its place in memory.
    Move(Ty),
    /// An extract or insert of a part, whose mask selects these lanes.
    Extract(Ty, Ty),
    InsertPart(Ty, Ty),
    /// Comparisons to a mask by an immediate, signed or not.
    CompareBy(Ty, bool),
    /// Lanes without a common bit, or with one.
    TestBits(Ty, bool),
    /// A truth table of three operands.
    Ternary(Ty),
    /// Lanes of two tables. The destination has the numbers, or else the first table.
    Permute2(Ty, bool),
    AlignLanes(Ty),
    Quarters(Ty),
    Compress(Ty),
    Expand(Ty),
    BlendMask(Ty),
    MaskToLanes(Ty),
    LanesToMask(Ty),
    SplatMask(Ty, Ty),
    Narrow(Ty, Ty, Turn),
    /// Shifts of two lanes as one, by an immediate or by lanes.
    Funnel {
        lane: Ty,
        left: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum OnMasks {
    Move,
    Add,
    /// The last field inverts the result.
    Logic(Logic, bool),
    Not,
    Shift(bool),
    Join,
    OrTest,
    Test,
}

fn letter(c: &str) -> Option<Ty> {
    Some(match c {
        "b" => Ty::I8,
        "w" => Ty::I16,
        "d" => Ty::I32,
        "q" => Ty::I64,
        _ => return None,
    })
}

/// The type in the name of a floating-point instruction, and whether it is about all lanes.
fn real(s: &str) -> Option<(Ty, bool)> {
    Some(match s {
        "ps" => (Ty::F32, true),
        "pd" => (Ty::F64, true),
        "ss" => (Ty::F32, false),
        "sd" => (Ty::F64, false),
        _ => return None,
    })
}

/// The integer lanes with the size of these.
pub fn whole(ty: Ty) -> Ty {
    match ty {
        Ty::F32 => Ty::I32,
        Ty::F64 => Ty::I64,
        ty => ty,
    }
}

fn convert(name: &str) -> Option<What> {
    let (cut, name) = name.strip_prefix('t').map_or((false, name), |n| (true, n));
    let (from, to) = name.split_once('2')?;
    let int = |s: &str| {
        Some(match s {
            "dq" => (Ty::I32, true),
            "udq" => (Ty::I32, false),
            "qq" => (Ty::I64, true),
            "uqq" => (Ty::I64, false),
            _ => return None,
        })
    };
    let how = if cut { Round::Zero } else { Round::Now };
    let to_int = |signed: bool| if signed { Turn::ToS(how) } else { Turn::ToU(how) };
    let from_int = |signed: bool| if signed { Turn::FromS } else { Turn::FromU };
    if let Some((from, signed)) = int(from) {
        return Some(What::Convert(from, real(to)?.0, from_int(signed)));
    }
    if matches!(from, "si" | "usi") {
        return Some(What::FromInt(real(to)?.0, from_int(from == "si")));
    }
    let (from, all) = real(from)?;
    if matches!(to, "si" | "usi") {
        return Some(What::ToInt(from, to_int(to == "si")));
    }
    if let Some((to, signed)) = int(to) {
        return Some(What::Convert(from, to, to_int(signed)));
    }
    let to = real(to)?.0;
    Some(if all { What::Convert(from, to, Turn::Real) } else { What::ConvertOne(from, to) })
}

fn fused(name: &str) -> Option<What> {
    let (name, ty) = name.split_at_checked(name.len().checked_sub(2)?)?;
    let (ty, all) = real(ty)?;
    let (op, order) = name.split_at_checked(name.len().checked_sub(3)?)?;
    let order = match order {
        "132" => 0,
        "213" => 1,
        "231" => 2,
        _ => return None,
    };
    let op = match op {
        "madd" => Float::Fma,
        "msub" => Float::Fms,
        "nmadd" => Float::Fnma,
        "nmsub" => Float::Fnms,
        "maddsub" => return Some(What::FmaMix(ty, [Float::Fms, Float::Fma], order)),
        "msubadd" => return Some(What::FmaMix(ty, [Float::Fma, Float::Fms], order)),
        _ => return None,
    };
    Some(if all { What::Fma(ty, op, order) } else { What::FmaOne(ty, op, order) })
}

fn with_real(name: &str) -> Option<What> {
    let (stem, ty) = name.split_at_checked(name.len().checked_sub(2)?)?;
    let (ty, all) = real(ty)?;
    let op = match stem {
        "add" => Float::Add,
        "sub" => Float::Sub,
        "mul" => Float::Mul,
        "div" => Float::Div,
        "min" => Float::Min,
        "max" => Float::Max,
        "sqrt" if all => return Some(What::Map(ty, Alu::Float(Float::Sqrt))),
        "sqrt" => Float::Sqrt,
        "round" | "rndscale" => return Some(if all { What::Round(ty) } else { What::RoundOne(ty) }),
        "cmp" => return Some(if all { What::Compare(ty) } else { What::CompareOne(ty) }),
        "comi" | "ucomi" => return Some(What::Order(ty)),
        "and" => return Some(What::Logic(Logic::And, ty)),
        "andn" => return Some(What::Logic(Logic::Andn, ty)),
        "or" => return Some(What::Logic(Logic::Or, ty)),
        "xor" => return Some(What::Logic(Logic::Xor, ty)),
        "addsub" => return Some(What::AddSub(ty)),
        "hadd" => return Some(What::Pairs(ty, Alu::Float(Float::Add))),
        "hsub" => return Some(What::Pairs(ty, Alu::Float(Float::Sub))),
        "unpckl" => return Some(What::Unpack(ty, false)),
        "unpckh" => return Some(What::Unpack(ty, true)),
        "shuf" => return Some(What::Shuffle2(ty)),
        "permil" => return Some(What::Shuffle1(ty)),
        "perm" => return Some(What::Permute(ty)),
        "blend" => return Some(What::BlendBy(ty)),
        "blendv" => return Some(What::BlendSigns(ty)),
        "broadcast" => return Some(What::Splat(ty, ty)),
        "movmsk" => return Some(What::Signs(ty)),
        "maskmov" => return Some(What::MaskMove(ty)),
        "test" => return Some(What::TestSigns(ty)),
        "movu" | "mova" | "movnt" if all => return Some(What::Move(ty)),
        "permi2" => return Some(What::Permute2(ty, true)),
        "permt2" => return Some(What::Permute2(ty, false)),
        "blendm" => return Some(What::BlendMask(ty)),
        "compress" => return Some(What::Compress(ty)),
        "expand" => return Some(What::Expand(ty)),
        _ => return None,
    };
    Some(if all { What::Each(ty, Alu::Float(op)) } else { What::Scalar(ty, op) })
}

fn with_letter(name: &str) -> Option<What> {
    let (stem, l) = name.split_at_checked(name.len().checked_sub(1)?)?;
    let l = letter(l)?;
    let op = match stem {
        "padd" => Alu::Add,
        "psub" => Alu::Sub,
        "pmull" => Alu::Mul,
        "pmulhu" => Alu::HighU,
        "pmulh" => Alu::HighS,
        "pmulhrs" => Alu::HighR,
        "paddus" => Alu::AddSatU,
        "padds" => Alu::AddSatS,
        "psubus" => Alu::SubSatU,
        "psubs" => Alu::SubSatS,
        "pminu" => Alu::MinU,
        "pmins" => Alu::MinS,
        "pmaxu" => Alu::MaxU,
        "pmaxs" => Alu::MaxS,
        "pavg" => Alu::AvgU,
        "psllv" => Alu::Shl,
        "psrlv" => Alu::Shr,
        "psrav" => Alu::Sar,
        "prolv" => Alu::Rol,
        "prorv" => Alu::Ror,
        "pabs" => return Some(What::Map(l, Alu::Abs)),
        "popcnt" => return Some(What::Map(l, Alu::Popcnt)),
        "plzcnt" => return Some(What::Map(l, Alu::Clz)),
        "psll" => return Some(What::Shift(l, Alu::Shl)),
        "psrl" => return Some(What::Shift(l, Alu::Shr)),
        "psra" => return Some(What::Shift(l, Alu::Sar)),
        "prol" => return Some(What::Shift(l, Alu::Rol)),
        "pror" => return Some(What::Shift(l, Alu::Ror)),
        "pcmpeq" => return Some(What::Equal(l)),
        "pcmpgt" => return Some(What::Greater(l)),
        "psign" => return Some(What::Sign(l)),
        "phadd" => return Some(What::Pairs(l, Alu::Add)),
        "phsub" => return Some(What::Pairs(l, Alu::Sub)),
        "phadds" => return Some(What::Pairs(l, Alu::AddSatS)),
        "phsubs" => return Some(What::Pairs(l, Alu::SubSatS)),
        "pbroadcast" => return Some(What::Splat(l, l)),
        "pblend" => return Some(What::BlendBy(l)),
        "perm" => return Some(What::Permute(l)),
        "pmaskmov" => return Some(What::MaskMove(l)),
        "pand" => return Some(What::Logic(Logic::And, l)),
        "pandn" => return Some(What::Logic(Logic::Andn, l)),
        "por" => return Some(What::Logic(Logic::Or, l)),
        "pxor" => return Some(What::Logic(Logic::Xor, l)),
        "pcmp" => return Some(What::CompareBy(l, true)),
        "pcmpu" => return Some(What::CompareBy(l, false)),
        "ptestm" => return Some(What::TestBits(l, true)),
        "ptestnm" => return Some(What::TestBits(l, false)),
        "pternlog" => return Some(What::Ternary(l)),
        "permi2" => return Some(What::Permute2(l, true)),
        "permt2" => return Some(What::Permute2(l, false)),
        "align" => return Some(What::AlignLanes(l)),
        "pcompress" => return Some(What::Compress(l)),
        "pexpand" => return Some(What::Expand(l)),
        "pblendm" => return Some(What::BlendMask(l)),
        "pmovm2" => return Some(What::MaskToLanes(l)),
        "pshld" | "pshldv" => return Some(What::Funnel { lane: l, left: true }),
        "pshrd" | "pshrdv" => return Some(What::Funnel { lane: l, left: false }),
        _ => return None,
    };
    Some(What::Each(l, op))
}

const PARTS: [(&str, fn(Ty, Ty) -> What); 4] = [
    ("broadcast", What::Splat),
    ("extract", What::Extract),
    ("insert", What::InsertPart),
    ("shuf", |_, l| What::Quarters(l)),
];

/// A part of a vector like `64x4`, and its lanes.
fn parted(name: &str) -> Option<(Ty, Ty)> {
    Some(match name {
        "128" => (Ty::V128, Ty::I64),
        "32x2" => (Ty::I64, Ty::I32),
        "32x4" => (Ty::V128, Ty::I32),
        "64x2" => (Ty::V128, Ty::I64),
        "32x8" => (Ty::V256, Ty::I32),
        "64x4" => (Ty::V256, Ty::I64),
        _ => return None,
    })
}

fn find(name: &str) -> Option<What> {
    let extend = |n: &str, t: Turn| Some(What::Extend(letter(n.get(..1)?)?, letter(n.get(1..2)?)?, t));
    if let Some(n) = name.strip_prefix("cvt") {
        return convert(n);
    }
    if let Some(n) = name.strip_prefix("pmovsx") {
        return extend(n, Turn::Sext);
    }
    if let Some(n) = name.strip_prefix("pmovzx") {
        return extend(n, Turn::Zext);
    }
    let moved = |rest: &str| {
        if let Some(l) = rest.strip_suffix("2m") {
            return Some(What::LanesToMask(letter(l)?));
        }
        let (letters, how) = match rest.len() {
            2 => (rest, Turn::Trunc),
            3 => (rest.strip_prefix('s')?, Turn::SatS),
            _ => (rest.strip_prefix("us")?, Turn::SatU),
        };
        Some(What::Narrow(letter(letters.get(..1)?)?, letter(letters.get(1..)?)?, how))
    };
    if let Some(w) = name.strip_prefix("pmov").and_then(moved) {
        return Some(w);
    }
    for (start, make) in PARTS {
        let part = name.strip_prefix(start).and_then(|n| n.strip_prefix(['f', 'i']));
        if let Some((part, lane)) = part.and_then(parted) {
            return Some(make(part, lane));
        }
    }
    let known = match name {
        "pand" => What::Logic(Logic::And, Ty::I32),
        "pandn" => What::Logic(Logic::Andn, Ty::I32),
        "por" => What::Logic(Logic::Or, Ty::I32),
        "pxor" => What::Logic(Logic::Xor, Ty::I32),
        "pslldq" => What::ShiftBytes { left: true },
        "psrldq" => What::ShiftBytes { left: false },
        "punpcklbw" => What::Unpack(Ty::I8, false),
        "punpcklwd" => What::Unpack(Ty::I16, false),
        "punpckldq" => What::Unpack(Ty::I32, false),
        "punpcklqdq" => What::Unpack(Ty::I64, false),
        "punpckhbw" => What::Unpack(Ty::I8, true),
        "punpckhwd" => What::Unpack(Ty::I16, true),
        "punpckhdq" => What::Unpack(Ty::I32, true),
        "punpckhqdq" => What::Unpack(Ty::I64, true),
        "packsswb" => What::Pack(Ty::I16, Ty::I8, Turn::SatS),
        "packssdw" => What::Pack(Ty::I32, Ty::I16, Turn::SatS),
        "packuswb" => What::Pack(Ty::I16, Ty::I8, Turn::SatSU),
        "packusdw" => What::Pack(Ty::I32, Ty::I16, Turn::SatSU),
        "pshufd" => What::Shuffle1(Ty::I32),
        "pshuflw" => What::ShuffleHalf(false),
        "pshufhw" => What::ShuffleHalf(true),
        "pshufb" => What::PickBytes,
        "palignr" => What::Align,
        "movddup" => What::Dup(Dup::Low),
        "movsldup" => What::Dup(Dup::Even),
        "movshdup" => What::Dup(Dup::Odd),
        "insertps" => What::Insert,
        "perm2f128" | "perm2i128" => What::PermuteHalves,
        "movdqa" | "movdqu" | "lddqu" | "movntdqa" | "movntdq" | "movdqa32" | "movdqu32" => What::Move(Ty::I32),
        "movdqa64" | "movdqu64" => What::Move(Ty::I64),
        "movdqu8" => What::Move(Ty::I8),
        "movdqu16" => What::Move(Ty::I16),
        "pbroadcastmb2q" => What::SplatMask(Ty::I8, Ty::I64),
        "pbroadcastmw2d" => What::SplatMask(Ty::I16, Ty::I32),
        "pblendvb" => What::BlendSigns(Ty::I8),
        "pmuludq" => What::MulEven(false),
        "pmuldq" => What::MulEven(true),
        "pmaddwd" => What::MulPairs,
        "pmaddubsw" => What::MulBytes,
        "pmovmskb" => What::Signs(Ty::I8),
        "ptest" => What::Test,
        "maskmovdqu" => What::MaskBytes,
        _ => return name.strip_prefix('f').and_then(fused).or_else(|| with_real(name)).or_else(|| with_letter(name)),
    };
    Some(known)
}

fn name(m: Mnemonic) -> String {
    format!("{m:?}").to_lowercase()
}

static TABLE: LazyLock<Vec<Option<What>>> =
    LazyLock::new(|| Mnemonic::values().map(|m| find(name(m).trim_start_matches('v'))).collect());

fn find_masks(name: &str) -> Option<(OnMasks, Ty)> {
    let rest = name.strip_prefix('k')?;
    let (from, to) = match rest {
        "unpckbw" => return Some((OnMasks::Join, Ty::I16)),
        "unpckwd" => return Some((OnMasks::Join, Ty::I32)),
        "unpckdq" => return Some((OnMasks::Join, Ty::I64)),
        _ => rest.split_at_checked(rest.len().checked_sub(1)?)?,
    };
    let what = match from {
        "mov" => OnMasks::Move,
        "add" => OnMasks::Add,
        "and" => OnMasks::Logic(Logic::And, false),
        "andn" => OnMasks::Logic(Logic::Andn, false),
        "or" => OnMasks::Logic(Logic::Or, false),
        "xor" => OnMasks::Logic(Logic::Xor, false),
        "xnor" => OnMasks::Logic(Logic::Xor, true),
        "not" => OnMasks::Not,
        "shiftl" => OnMasks::Shift(true),
        "shiftr" => OnMasks::Shift(false),
        "ortest" => OnMasks::OrTest,
        "test" => OnMasks::Test,
        _ => return None,
    };
    Some((what, letter(to)?))
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Step {
    Zero,
    Ones,
    Operand(u8),
    Not(u8),
    /// Two smaller tables.
    Join(Logic, u8, u8),
}

/// The shortest way to calculate every truth table of three operands. Bit `a * 4 + b * 2 + c` of a
/// table is the result for these three bits.
static TERNARY: LazyLock<Vec<Step>> = LazyLock::new(|| {
    let mut found = vec![(0, Step::Zero), (0xff, Step::Ones)];
    found.extend([0xf0, 0xcc, 0xaa].into_iter().enumerate().map(|(n, t)| (t, Step::Operand(n as u8))));
    let mut by_cost: Vec<Vec<(u8, Step)>> = vec![found];
    let mut all: Vec<Option<Step>> = vec![None; 256];
    by_cost[0].iter().for_each(|(t, s)| all[*t as usize] = Some(*s));
    while all.contains(&None) {
        let cost = by_cost.len();
        let mut new = vec![];
        let mut add = |t: u8, s: Step| {
            if all[t as usize].is_none() {
                all[t as usize] = Some(s);
                new.push((t, s))
            }
        };
        by_cost[cost - 1].iter().for_each(|(t, _)| add(!t, Step::Not(*t)));
        for left in 0..cost {
            for (x, _) in &by_cost[left] {
                for (y, _) in &by_cost[cost - 1 - left] {
                    add(x & y, Step::Join(Logic::And, *x, *y));
                    add(x | y, Step::Join(Logic::Or, *x, *y));
                    add(x ^ y, Step::Join(Logic::Xor, *x, *y))
                }
            }
        }
        by_cost.push(new)
    }
    all.into_iter().flatten().collect()
});

pub fn ternary(table: u8) -> Step {
    TERNARY[table as usize]
}

static MASKS: LazyLock<Vec<Option<(OnMasks, Ty)>>> =
    LazyLock::new(|| Mnemonic::values().map(|m| find_masks(&name(m))).collect());

/// An instruction on mask registers and the bits of them that it uses.
pub fn on_masks(m: Mnemonic) -> Option<(OnMasks, Ty)> {
    MASKS.get(m as usize).copied().flatten()
}

pub fn what(m: Mnemonic) -> Option<What> {
    TABLE.get(m as usize).copied().flatten()
}
