//! Conventions of functions from a declaration or from the tables of known functions, and the arguments
//! that a format asks for.

use super::guess::{has_go, is_go};
use super::scene::Scene;
use crate::golang;
use crate::known::{self, Kind, Reader};
use pretend_image::types::{Conv as Said, Proto, Type, Types};
use pretend_ssa::abi::Conv;
use pretend_ssa::{Abi, End, Func, Op, Part, RegSet, Spot, Ty};

pub fn conv(bits: u32, windows: bool) -> Conv {
    match (bits, windows) {
        (64, true) => Conv::Win64,
        (64, false) => Conv::SysV64,
        _ => Conv::Cdecl,
    }
}

/// The convention around the code at an address. Functions of Go have no room for their arguments above the return
/// address, and are otherwise closer to that of Linux on every system.
pub fn conv_at(s: &Scene, at: u64) -> Conv {
    if is_go(s, at) {
        Conv::SysV64
    } else {
        conv(s.bits, s.windows)
    }
}

/// The registers that every function of a program leaves as they were.
pub fn kept(s: &Scene) -> RegSet {
    if has_go(s) {
        golang::KEEPS
    } else {
        conv(s.bits, s.windows).keeps()
    }
}

/// Why new code for a function cannot take the place of the old one although it does the same.
pub fn tied(s: &Scene, f: &Func) -> Option<&'static str> {
    let calls = f
        .blocks
        .iter()
        .any(|b| matches!(b.end, End::Tail(_)) || b.insts.iter().any(|v| matches!(f.op(*v), Op::Call(_))));
    (calls && is_go(s, f.at)).then_some(
        "the runtime of Go looks up callers in tables that do not have new code, so a function that calls others stays",
    )
}

fn whole(bytes: u32) -> Option<Ty> {
    [Ty::I8, Ty::I16, Ty::I32, Ty::I64].into_iter().find(|t| t.bytes() == bytes)
}

/// How a declared type travels. Nothing if the convention divides it over several registers.
fn travels(t: &Type, types: &Types, bits: u32, windows: bool) -> Option<Ty> {
    let word = if bits == 64 { Ty::I64 } else { Ty::I32 };
    Some(match types.plain(t) {
        Type::Float(4 | 8) if bits == 64 => Ty::V128,
        Type::Float(4) => Ty::I32,
        Type::Float(8) => Ty::I64,
        Type::Float(_) => return None,
        Type::Pointer(_) | Type::Function(_) | Type::Array(..) => word,
        Type::Const(t) => return travels(t, types, bits, windows),
        t @ Type::Named(_) => match types.size(t)? {
            n @ (1 | 2 | 4 | 8) if windows && bits == 64 => whole(n)?,
            _ if windows && bits == 64 => word,
            n @ (1 | 2 | 4) if bits == 32 => whole(n)?,
            _ => return None,
        },
        t => whole(types.size(t)?)?,
    })
}

pub fn declared(p: &Proto, types: &Types, bits: u32, windows: bool) -> Option<Abi> {
    let c = match p.conv {
        _ if bits == 64 => conv(bits, windows),
        Said::Plain | Said::Cdecl => Conv::Cdecl,
        Said::Stdcall => Conv::Stdcall,
        Said::Fastcall => Conv::Fastcall,
        Said::Thiscall => Conv::Thiscall,
    };
    let mut params = vec![];
    let ret = match types.plain(&p.ret) {
        Type::Void => None,
        Type::Float(_) if bits == 32 => None,
        t @ Type::Named(_) if types.size(t).is_some_and(|n| n > 8 || !n.is_power_of_two()) => {
            let word = if bits == 64 { Ty::I64 } else { Ty::I32 };
            params.push(word);
            Some(word)
        }
        t => Some(travels(t, types, bits, windows)?),
    };
    for x in &p.params {
        params.push(travels(&x.1, types, bits, windows)?)
    }
    let mut abi = c.abi(&params, ret);
    if p.more {
        abi.pops = 0;
        any_arguments(&mut abi, c)
    }
    Some(abi)
}

/// Functions with a variable number of arguments may read every register for arguments.
fn any_arguments(abi: &mut Abi, c: Conv) {
    abi.more = true;
    if c == Conv::SysV64 && !abi.params.iter().any(|p| p.at == Spot::Reg(0)) {
        abi.params.push(Part { at: Spot::Reg(0), ty: Ty::I64 })
    }
}

/// The convention of a library function from the tables of known functions.
pub fn library(library: &str, name: &str, bits: u32, windows: bool) -> Option<Abi> {
    let full = if library.is_empty() { name.to_string() } else { format!("{library}!{name}") };
    let f = known::function(&full).or_else(|| known::function(name))?;
    let mut reader = Reader::plain(bits as u8 / 8);
    reader.windows = windows;
    let of = |r: &mut Reader, t: &'static str| -> Option<Ty> {
        let k = r.kind(t);
        Some(match &k {
            Kind::Real(_) if bits == 64 => Ty::V128,
            Kind::Guid | Kind::Struct(_) | Kind::Array(..) => {
                let n = r.size(&k).0 as u32;
                match whole(n) {
                    Some(t) if t.bits() <= bits => t,
                    _ if windows && bits == 64 => Ty::I64,
                    _ => return None,
                }
            }
            _ => whole(r.size(&k).0 as u32)?,
        })
    };
    let mut params = vec![];
    for (_, t) in &f.args {
        params.push(of(&mut reader, t)?)
    }
    let ret = match f.back {
        "" | "void" | "-" => None,
        "f32" | "f64" if bits == 32 => None,
        t => Some(of(&mut reader, t)?),
    };
    let c = match conv(bits, windows) {
        Conv::Cdecl if windows && !f.more && !is_c(library, &f) => Conv::Stdcall,
        c => c,
    };
    let mut abi = c.abi(&params, ret);
    if f.more {
        any_arguments(&mut abi, c)
    }
    Some(abi)
}

/// The C runtime keeps to the convention of C, the functions of the system remove their arguments.
fn is_c(library: &str, f: &known::Function) -> bool {
    let l = library.to_lowercase();
    ["ucrt", "msvc", "vcruntime", "api-ms-win-crt"].iter().any(|p| l.starts_with(p)) || known::sign(&f.name).is_none()
}

pub fn never_returns(name: &str) -> bool {
    let bare = name.rsplit('!').next().unwrap_or(name).trim_start_matches('_');
    const LIST: [&str; 27] = [
        "ExitProcess",
        "ExitThread",
        "FatalExit",
        "FatalAppExitA",
        "FatalAppExitW",
        "FreeLibraryAndExitThread",
        "RtlExitUserProcess",
        "RtlExitUserThread",
        "RtlRaiseStatus",
        "RtlFailFast",
        "exit",
        "Exit",
        "quick_exit",
        "abort",
        "terminate",
        "CxxThrowException",
        "invoke_watson",
        "invalid_parameter_noinfo_noreturn",
        "report_gsfailure",
        "report_rangecheckfailure",
        "stack_chk_fail",
        "assert_fail",
        "chk_fail",
        "longjmp",
        "siglongjmp",
        "cxa_throw",
        "cxa_rethrow",
    ];
    LIST.contains(&bare)
}

const LONGEST_FORMAT: usize = 4096;

/// How many arguments the text of a format asks for. Nothing if it does not look like a format.
fn asks_for(t: &str, known: bool) -> Option<usize> {
    if !known && !t.contains('%') || t.chars().any(|c| c.is_control() && !c.is_whitespace() && c != '\x1b') {
        return None;
    }
    let (mut n, mut rest) = (0, t);
    while let Some(i) = rest.find('%') {
        rest = &rest[i + 1..];
        let end = rest.find(|c: char| !"-+ #0123456789.*lhzjtLIwq'".contains(c))?;
        let kind = rest[end..].chars().next()?;
        if kind != '%' {
            if !kind.is_ascii_alphabetic() && kind != '[' {
                return None;
            }
            n += 1 + rest[..end].matches('*').count()
        }
        rest = &rest[end + 1..]
    }
    Some(n)
}

/// The number of arguments after the declared ones, if the last declared one is a constant format.
/// `known` says that the function is one that takes a format.
pub fn formatted(s: &Scene, text: u64, known: bool) -> Option<usize> {
    let mut b = vec![0; LONGEST_FORMAT];
    let n = s.mem.peek(text, &mut b);
    if n < 4 || s.rights(text, 1) & pretend_core::mem::W != 0 {
        return None;
    }
    if b[1] == 0 && b[0] != 0 {
        let w: Vec<u16> = b[..n].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let end = w.iter().position(|c| *c == 0)?;
        return asks_for(&String::from_utf16(&w[..end]).ok()?, known);
    }
    let end = b[..n].iter().position(|c| *c == 0)?;
    asks_for(std::str::from_utf8(&b[..end]).ok()?, known)
}

pub fn takes_format(name: &str) -> bool {
    name.contains("printf") || name.contains("scanf")
}

/// Whether an argument of a call to a function with a variable number of them is really one, when it
/// is known that `more` follow the first `fixed` ones.
pub fn is_passed(at: Spot, c: Conv, fixed: usize, more: usize) -> bool {
    let nth = c.regs().iter().position(|n| at == Spot::Reg(*n));
    match (at, nth) {
        (Spot::Reg(_), Some(i)) => i < fixed + more,
        // AL holds the number of vectors on Linux
        (Spot::Reg(_), None) => true,
        // the callee looks for all of them in the general registers
        (Spot::Vec(_), _) if c == Conv::Win64 => false,
        (Spot::Vec(n), _) => (n as usize) < fixed + more,
        (Spot::Stack(n), _) => {
            let word = if matches!(c, Conv::Win64 | Conv::SysV64) { 8 } else { 4 };
            // a number with a fraction takes two words of 32 bits
            let most = fixed + more * if word == 4 { 2 } else { 1 };
            let first = if c == Conv::SysV64 { 8 - 8 * c.regs().len() as i32 } else { word };
            ((n - first) / word) < most as i32
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_functions_have_the_convention_of_their_library() {
        let a = library("KERNEL32.dll", "Sleep", 32, true).unwrap();
        assert_eq!((a.pops, a.params[0].at), (4, Spot::Stack(4)));
        let a = library("KERNEL32.dll", "Sleep", 64, true).unwrap();
        assert_eq!((a.pops, a.params[0].at), (0, Spot::Reg(1)));
        let a = library("libc.so.6", "strlen", 64, false).unwrap();
        assert_eq!((a.params[0].at, a.rets[0].at), (Spot::Reg(7), Spot::Reg(0)));
        assert!(
            never_returns("__stack_chk_fail") && never_returns("KERNEL32.dll!ExitProcess") && !never_returns("puts")
        );
    }

    #[test]
    fn formats_tell_the_number_of_arguments() {
        assert_eq!(asks_for("helper(%u)\n", false), Some(1));
        assert_eq!(asks_for("%-*.*f %% %5lld %[a-z]", false), Some(5));
        assert_eq!((asks_for("done", false), asks_for("done", true)), (None, Some(0)));
        assert_eq!((asks_for("100%", true), asks_for("\u{1}%d", true)), (None, None));
        let c = Conv::Win64;
        assert!(is_passed(Spot::Reg(2), c, 1, 1) && !is_passed(Spot::Reg(8), c, 1, 1));
        assert!(is_passed(Spot::Stack(0x28), c, 1, 4) && !is_passed(Spot::Stack(0x30), c, 1, 4));
        assert!(is_passed(Spot::Stack(8), Conv::SysV64, 1, 6) && !is_passed(Spot::Stack(8), Conv::SysV64, 1, 5));
        assert!(is_passed(Spot::Stack(8), Conv::Cdecl, 1, 1) && !is_passed(Spot::Stack(16), Conv::Cdecl, 1, 1));
    }

    #[test]
    fn declarations_become_conventions() {
        let mut t = Types::new(8, true);
        let list = pretend_image::decl::read("double f(int a, double b, char *c, ...);", &mut t).unwrap();
        let Type::Function(p) = &list[0].1 else { panic!() };
        let a = declared(p, &t, 64, true).unwrap();
        let spots: Vec<Spot> = a.params.iter().map(|p| p.at).collect();
        assert_eq!(spots, [Spot::Reg(1), Spot::Vec(1), Spot::Reg(8)]);
        assert!(a.more && a.rets[0].at == Spot::Vec(0));
    }
}
