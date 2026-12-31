//! Finds vector instructions by name and operands, so that the choice of an instruction does not
//! need a constant for every encoding and size.

use iced_x86::{Code, EncodingKind, OpCodeOperandKind};
use pretend_ssa::{Func, Op, Place, Space, Spot, Val, ENTRY};
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Enc {
    Legacy,
    Vex,
    Evex,
}

/// Operands as letters: x, y, z and k for registers, d and q for general registers with 32 and 64
/// bits, m for memory, i for a number. Capital letters stand for a register or memory.
pub type Shape = [u8; 6];

struct Table {
    names: [HashMap<String, Vec<(Shape, Code)>>; 3],
    codes: HashMap<Code, (String, Shape)>,
}

fn letter(k: OpCodeOperandKind) -> Option<u8> {
    let s = format!("{k:?}");
    let c = match s.split('_').next()? {
        "xmm" | "xmmp3" => b'x',
        "ymm" => b'y',
        "zmm" => b'z',
        "k" | "kp1" => b'k',
        "r32" => b'd',
        "r64" => b'q',
        "mem" => return Some(b'm'),
        s if s.starts_with("imm") => return Some(b'i'),
        _ => return None,
    };
    Some(if s.contains("or_mem") { c.to_ascii_uppercase() } else { c })
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = Table { names: Default::default(), codes: HashMap::new() };
        for c in Code::values() {
            let i = c.op_code();
            let e = match i.encoding() {
                EncodingKind::Legacy => Enc::Legacy,
                EncodingKind::VEX => Enc::Vex,
                EncodingKind::EVEX => Enc::Evex,
                _ => continue,
            };
            let mut s = [0; 6];
            if i.op_count() > 5 || !i.is_instruction() {
                continue;
            }
            let all: Option<Vec<u8>> = i.op_kinds().iter().map(|k| letter(*k)).collect();
            let Some(all) = all.filter(|a| a.iter().any(|c| b"xyzkXYZK".contains(c))) else { continue };
            s[..all.len()].copy_from_slice(&all);
            let name = format!("{:?}", i.mnemonic()).to_lowercase();
            let name = if e == Enc::Legacy { &name[..] } else { name.strip_prefix('v').unwrap_or(&name) };
            t.codes.insert(c, (name.to_string(), s));
            t.names[e as usize].entry(name.to_string()).or_default().push((s, c))
        }
        t
    })
}

/// The instruction with this name for operands with these letters. The last operand that is no
/// number can be memory if there is such a form.
pub fn find(e: Enc, name: &str, ops: &[u8]) -> Option<Code> {
    let list = table().names[e as usize].get(name)?;
    let one = |s: u8, c: u8| s.eq_ignore_ascii_case(&c) || c == b'm' && s.is_ascii_uppercase();
    let fits =
        |s: &&(Shape, Code)| ops.iter().enumerate().all(|(i, c)| one(s.0[i], *c)) && s.0.get(ops.len()) == Some(&0);
    let last = ops.iter().rposition(|c| *c != b'i' && *c != b'm')?;
    let mut all = list.iter().filter(fits);
    let first = all.clone().next()?;
    Some(all.find(|s| s.0[last].is_ascii_uppercase()).unwrap_or(first).1)
}

/// The same instruction with the encoding that clears the rest of a register, for operands with
/// these letters. The first operand comes twice if the second value is true.
pub fn vex(c: Code, ops: &[u8]) -> Option<(Code, bool)> {
    let (name, shape) = table().codes.get(&c)?;
    again(Enc::Vex, name, &sized(shape, ops))
}

/// The same with the encoding that knows 32 registers.
pub fn evex(c: Code, ops: &[u8]) -> Option<(Code, bool)> {
    let (name, shape) = table().codes.get(&c)?;
    again(Enc::Evex, newer(name), &sized(shape, ops))
}

/// The letters with what is in memory: `D` and `Q` for integers of this size and `X` for a vector.
/// An instruction for both kinds has two encodings, and nothing else tells them apart.
fn sized(shape: &Shape, ops: &[u8]) -> Vec<u8> {
    let count = shape.iter().take_while(|c| **c != 0).count();
    let old = |i: usize| (i + count).checked_sub(ops.len()).map_or(0, |i| shape[i]);
    let one = |(i, c): (usize, &u8)| match old(i) {
        s @ (b'D' | b'Q') if *c == b'm' => s,
        b'X' | b'Y' | b'Z' if *c == b'm' => b'X',
        _ => *c,
    };
    ops.iter().enumerate().map(one).collect()
}

/// Whether [`evex`] has something for all operands that the instruction can have.
pub fn has_evex(c: Code) -> bool {
    if c.op_code().encoding() == EncodingKind::EVEX {
        return true;
    }
    let Some((name, shape)) = table().codes.get(&c) else { return false };
    let ops: Vec<u8> = shape.iter().take_while(|c| **c != 0).map(|c| c.to_ascii_lowercase()).collect();
    again(Enc::Evex, newer(name), &ops).is_some()
}

/// The lanes that a mask selects in an instruction that treats all of them alike.
pub fn masked_lanes(c: Code) -> Option<u32> {
    const NAMES: [&str; 19] = [
        "padd", "psub", "pmul", "pmin", "pmax", "pavg", "pabs", "psll", "psrl", "psra", "prol", "pror", "add", "sub",
        "mul", "div", "min", "max", "sqrt",
    ];
    let name = &table().codes.get(&c)?.0;
    if !NAMES.iter().any(|n| name.starts_with(n)) {
        return None;
    }
    let is_int = name.starts_with('p');
    match name.as_bytes().last()? {
        b'b' => Some(1),
        b'w' => Some(2),
        b's' => Some(4),
        b'd' if is_int => Some(4),
        b'd' | b'q' => Some(8),
        _ => None,
    }
}

/// The operands of an instruction that this module knows.
pub fn shape(c: Code) -> Option<Shape> {
    table().codes.get(&c).map(|x| x.1)
}

fn again(e: Enc, name: &str, ops: &[u8]) -> Option<(Code, bool)> {
    let list = table().names[e as usize].get(name)?;
    let fits = |s: &Shape, ops: &[u8]| {
        let one = |(a, b): (&u8, &u8)| match b {
            b'D' | b'Q' => a == b,
            b'X' => b"mXYZ".contains(a),
            b'm' => *a == b'm' || a.is_ascii_uppercase(),
            _ => a.eq_ignore_ascii_case(b),
        };
        s.iter().zip(ops).all(one) && s.get(ops.len()) == Some(&0)
    };
    if let Some(x) = list.iter().find(|x| fits(&x.0, ops)) {
        return Some((x.1, false));
    }
    let twice: Vec<u8> = ops.first().into_iter().chain(ops).copied().collect();
    list.iter().find(|x| fits(&x.0, &twice)).map(|x| (x.1, true))
}

/// The name of an instruction with 32 registers, where that differs.
fn newer(name: &str) -> &str {
    match name {
        "pand" => "pandd",
        "pandn" => "pandnd",
        "por" => "pord",
        "pxor" => "pxord",
        "movdqa" => "movdqa32",
        "movdqu" => "movdqu32",
        "extractf128" => "extractf32x4",
        "extracti128" => "extracti32x4",
        "insertf128" => "insertf32x4",
        "inserti128" => "inserti32x4",
        "roundss" => "rndscaless",
        "roundsd" => "rndscalesd",
        "roundps" => "rndscaleps",
        "roundpd" => "rndscalepd",
        n => n,
    }
}

/// An instruction that was chosen before registers are. It is kept as a native instruction without
/// code, and all of this is in its address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Chosen {
    pub code: Code,
    pub imm: Option<u8>,
    /// The first two arguments may change places.
    pub commutes: bool,
    /// The last argument selects lanes, the others keep the first argument or become 0.
    pub masked: bool,
    pub zero: bool,
    /// Where the memory is that the instruction accesses, if it does.
    pub space: Space,
}

const MARK: u64 = 1 << 63;

impl Chosen {
    pub fn plain(code: Code, imm: Option<u8>) -> Chosen {
        Chosen { code, imm, commutes: false, masked: false, zero: false, space: Space::Flat }
    }

    pub fn pack(self) -> u64 {
        let bit = |b: bool, n: u32| (b as u64) << n;
        let imm = self.imm.map_or(0, |n| 1 << 32 | (n as u64) << 24);
        let space = match self.space {
            Space::Flat => 0,
            Space::Fs => 1 << 36,
            Space::Gs => 2 << 36,
        };
        MARK | self.code as u64 | imm | bit(self.commutes, 33) | bit(self.masked, 34) | bit(self.zero, 35) | space
    }

    pub fn of(n: &pretend_ssa::Native) -> Option<Chosen> {
        if n.at & MARK == 0 || !n.code.is_empty() {
            return None;
        }
        Some(Chosen {
            code: Code::try_from((n.at & 0xffff) as usize).ok()?,
            imm: (n.at >> 32 & 1 != 0).then_some((n.at >> 24) as u8),
            commutes: n.at >> 33 & 1 != 0,
            masked: n.at >> 34 & 1 != 0,
            zero: n.at >> 35 & 1 != 0,
            space: [Space::Flat, Space::Fs, Space::Gs][(n.at >> 36 & 3).min(2) as usize],
        })
    }
}

/// Whether the value is in a mask register.
pub fn is_mask(f: &Func, v: Val) -> bool {
    let i = f.inst(v);
    match i.op {
        Op::Get(k) => match f.op(i.a[0]) {
            Op::Native(n) => {
                matches!(f.natives[n as usize].outs.get(k as usize), Some((Place::Fixed(Spot::Mask(_)), _)))
            }
            Op::Call(n) => f.calls[n as usize].abi.rets.get(k as usize).is_some_and(|p| matches!(p.at, Spot::Mask(_))),
            _ => false,
        },
        Op::Param => {
            let at = f.block(ENTRY).params.iter().position(|p| *p == v);
            at.and_then(|n| f.abi.params.get(n)).is_some_and(|p| matches!(p.at, Spot::Mask(_)))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Another encoding of an instruction reads as many bytes and works in the same modes.
    #[test]
    fn encodings_agree_about_memory() {
        let (mut wrong, mut count) = (vec![], 0);
        for (c, (name, shape)) in &table().codes {
            let old = c.op_code();
            let ops: Vec<u8> = shape.iter().take_while(|c| **c != 0).copied().collect();
            let place = ops.iter().position(|c| *c == b'm' || c.is_ascii_uppercase());
            let (EncodingKind::Legacy, Some(place)) = (old.encoding(), place) else { continue };
            let mut ops: Vec<u8> = ops.iter().map(|c| c.to_ascii_lowercase()).collect();
            ops[place] = b'm';
            for (new, _) in [vex(*c, &ops), evex(*c, &ops)].into_iter().flatten() {
                count += 1;
                let (size, now) = (old.memory_size().size(), new.op_code().memory_size().size());
                if size != now || old.mode32() && !new.op_code().mode32() {
                    wrong.push(format!("{name}: {c:?} with {size} bytes becomes {new:?} with {now}"))
                }
            }
        }
        wrong.sort();
        assert!(wrong.is_empty(), "{} of {count}\n{}", wrong.len(), wrong.join("\n"));
        assert!(count >= 480, "{count}")
    }
}
