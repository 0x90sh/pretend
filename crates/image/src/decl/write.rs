//! Prints types and definitions as C.

use super::PLAIN_BYTES;
use crate::types::{Conv, Def, Field, Look, Proto, Type, Types};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// Who reads the text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reader {
    Compiler,
    /// The parser of IDA, where `_DWORD` is a keyword.
    Ida,
}

/// Definition of one name. `known` marks those that a reader may have already.
pub(crate) struct Piece {
    pub name: String,
    pub text: String,
    pub known: bool,
}

/// The declaration of a function on one line, for compilers of Windows programs.
pub fn function(name: &str, p: &Proto) -> String {
    function_for(name, p, true)
}

/// The same for the compilers of one platform. Those for Linux do not know `__declspec`.
pub fn function_for(name: &str, p: &Proto, windows: bool) -> String {
    let front = match (p.returns, windows) {
        (true, _) => "",
        (_, true) => "__declspec(noreturn) ",
        _ => "__attribute__((noreturn)) ",
    };
    format!("{front}{}", prototype(name, p))
}

/// The same for IDA, which has its own word for functions that do not return.
pub(crate) fn ida_function(name: &str, p: &Proto) -> String {
    prototype(&format!("{}{name}", if p.returns { "" } else { "__noreturn " }), p)
}

fn prototype(name: &str, p: &Proto) -> String {
    declare(with_params(&format!("{}{name}", convention(p.conv)), p), &p.ret)
}

/// The declaration of a variable, a field or a parameter.
pub fn variable(name: &str, t: &Type) -> String {
    declare(name.to_string(), t)
}

fn with_params(name: &str, p: &Proto) -> String {
    let mut params: Vec<String> = p.params.iter().map(|(n, t)| variable(n, t)).collect();
    if p.more {
        params.push("...".into())
    } else if params.is_empty() {
        params.push("void".into())
    }
    format!("{name}({})", params.join(", "))
}

fn convention(c: Conv) -> &'static str {
    match c {
        Conv::Plain => "",
        Conv::Cdecl => "__cdecl ",
        Conv::Stdcall => "__stdcall ",
        Conv::Fastcall => "__fastcall ",
        Conv::Thiscall => "__thiscall ",
    }
}

fn declare(inner: String, t: &Type) -> String {
    let base = match t {
        Type::Pointer(x) => {
            return match pointee(x) {
                Type::Function(p) => declare(with_params(&format!("({}*{inner})", convention(p.conv)), p), &p.ret),
                Type::Array(..) => declare(format!("(*{inner})"), x),
                _ => declare(format!("*{inner}"), x),
            }
        }
        Type::Const(x) => match &**x {
            Type::Pointer(_) if inner.is_empty() => return declare("const".into(), x),
            Type::Pointer(_) => return declare(format!("const {inner}"), x),
            Type::Array(e, n) => return declare(inner, &Type::Array(Box::new(Type::Const(e.clone())), *n)),
            x => return format!("const {}", declare(inner, x)),
        },
        Type::Array(x, 0) if !inner.ends_with(']') => return declare(format!("{inner}[]"), x),
        Type::Array(x, n) => return declare(format!("{inner}[{n}]"), x),
        Type::Function(p) => return prototype(&inner, p),
        Type::Unknown(n) => match PLAIN_BYTES.iter().find(|p| p.1 == *n) {
            Some(p) => p.0,
            None => return declare(format!("{inner}[{n}]"), &Type::Unknown(1)),
        },
        Type::Void => "void",
        Type::Bool => "bool",
        Type::Char => "char",
        Type::Wchar(_) => "wchar_t",
        Type::Int { bytes, signed } => match (bytes, signed) {
            (1, true) => "signed char",
            (1, false) => "unsigned char",
            (2, true) => "short",
            (2, false) => "unsigned short",
            (8, true) => "long long",
            (8, false) => "unsigned long long",
            (16, true) => "__int128",
            (16, false) => "unsigned __int128",
            (_, true) => "int",
            (_, false) => "unsigned int",
        },
        Type::Float(4) => "float",
        Type::Float(8) => "double",
        Type::Float(_) => "long double",
        Type::Named(n) => n,
    };
    if inner.is_empty() {
        base.into()
    } else {
        format!("{base} {inner}")
    }
}

fn pointee(t: &Type) -> &Type {
    match t {
        Type::Const(x) if matches!(**x, Type::Array(..)) => x,
        t => t,
    }
}

/// Every definition of a set of types, in an order that a compiler accepts.
pub fn definitions(types: &Types) -> String {
    text(types, &[])
}

/// Definitions with everything that they and `more` use.
pub(crate) fn text(types: &Types, more: &[&Type]) -> String {
    let all = pieces(types, more, Reader::Compiler);
    let standard = |p: &Piece| INTS.contains(&&p.name[..]) || STANDARD.contains(&&p.name[..]);
    let mut known = all.iter().filter(|p| p.known && !standard(p)).peekable();
    let mut out = String::new();
    if known.peek().is_some() {
        let name = if types.windows { "_WINDOWS_" } else { "__PRETEND_TYPES__" };
        let _ = writeln!(out, "#ifndef {name}\n#define {name}");
        known.for_each(|p| out += &p.text);
        out += "#endif\n\n"
    }
    all.iter().filter(|p| !p.known).for_each(|p| out += &p.text);
    let uses = |names: &[&str]| all.iter().any(|p| names.contains(&&p.name[..]));
    let says = |word: &str| {
        let shown = more.iter().map(|t| variable("", t));
        shown.chain([out.clone()]).any(|t| t.split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| w == word))
    };
    let files = [
        ("stdint.h", uses(&INTS)),
        ("stddef.h", uses(&["size_t", "ptrdiff_t"]) || says("wchar_t")),
        ("stdbool.h", says("bool")),
        ("stdio.h", uses(&["FILE"])),
    ];
    let mut head: String = files.iter().filter(|f| f.1).map(|f| format!("#include <{}>\n", f.0)).collect();
    // words of the compilers for Windows, others only have the attributes
    for word in CONVENTIONS.iter().filter(|w| !types.for_windows() && says(w)) {
        let attribute = word.trim_matches('_');
        let _ = writeln!(head, "#ifndef {word}\n#define {word} __attribute__(({attribute}))\n#endif");
    }
    head + &out
}

const INTS: [&str; 10] =
    ["int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "intptr_t", "uintptr_t"];
const STANDARD: [&str; 4] = ["size_t", "ptrdiff_t", "FILE", "_IO_FILE"];
const CONVENTIONS: [&str; 4] = ["__cdecl", "__stdcall", "__fastcall", "__thiscall"];
/// The common names that are `long` in the headers of Windows.
pub(crate) const LONGS: [&str; 12] = [
    "LONG",
    "HRESULT",
    "NTSTATUS",
    "LSTATUS",
    "KPRIORITY",
    "DWORD",
    "ULONG",
    "COLORREF",
    "LCID",
    "ACCESS_MASK",
    "DEVICE_TYPE",
    "REGSAM",
];

pub(crate) fn pieces(types: &Types, more: &[&Type], reader: Reader) -> Vec<Piece> {
    let mut w = Writer {
        look: types.look(),
        reader,
        done: BTreeSet::new(),
        inlined: inlined(types),
        plain: BTreeMap::new(),
        declared: vec![],
        out: vec![],
    };
    for name in types.all.keys() {
        w.name(name)
    }
    for t in more {
        w.uses(t, false)
    }
    let mut out = std::mem::take(&mut w.declared);
    if reader == Reader::Compiler {
        for (name, bytes) in &w.plain {
            let t = Type::Int { bytes: *bytes, signed: false };
            out.push(Piece { name: name.to_string(), text: format!("typedef {};\n", variable(name, &t)), known: true })
        }
    }
    out.append(&mut w.out);
    out
}

/// Types of unnamed fields, which are written inside of the struct around them.
pub(crate) fn inlined(types: &Types) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for d in types.all.values().chain(types.look().known.iter().flat_map(|k| k.all.values())) {
        let Def::Struct { fields, .. } = d else {
            continue;
        };
        for f in fields.iter().filter(|f| f.name.is_empty()) {
            if let Type::Named(n) = &f.ty {
                out.insert(n.clone());
            }
        }
    }
    out
}

struct Writer<'a> {
    look: Look<'a>,
    reader: Reader,
    done: BTreeSet<String>,
    inlined: BTreeSet<String>,
    plain: BTreeMap<&'static str, u8>,
    declared: Vec<Piece>,
    out: Vec<Piece>,
}

impl Writer<'_> {
    /// Writes what has to come before a use of the type. With `whole` its size is needed too.
    fn uses(&mut self, t: &Type, whole: bool) {
        match t {
            Type::Pointer(t) => self.uses(t, false),
            Type::Const(t) => self.uses(t, whole),
            Type::Array(t, _) => self.uses(t, true),
            Type::Function(p) => {
                self.uses(&p.ret, false);
                p.params.iter().for_each(|x| self.uses(&x.1, false))
            }
            Type::Unknown(n) => {
                let p = PLAIN_BYTES.iter().find(|p| p.1 == *n).unwrap_or(&PLAIN_BYTES[0]);
                self.plain.insert(p.0, p.1 as u8);
            }
            Type::Named(n) => match self.look.find(n) {
                Some(Def::Struct { union, .. }) => {
                    let known = !self.look.own.all.contains_key(n);
                    if !self.declared.iter().any(|d| d.name == *n) {
                        let word = if *union { "union" } else { "struct" };
                        let text = format!("typedef {word} {n} {n};\n");
                        self.declared.push(Piece { name: n.clone(), text, known })
                    }
                    if whole || known {
                        self.name(n)
                    }
                }
                Some(Def::Alias(x)) => {
                    self.name(n);
                    if whole {
                        self.uses(x, true)
                    }
                }
                Some(_) => self.name(n),
                None => {}
            },
            _ => {}
        }
    }

    fn name(&mut self, name: &str) {
        let Some(def) = self.look.find(name).filter(|_| !self.inlined.contains(name)) else {
            return;
        };
        if !self.done.insert(name.to_string()) {
            return;
        }
        let known = !self.look.own.all.contains_key(name);
        let text = match def {
            Def::Alias(t) => {
                self.uses(t, false);
                let long = known && self.look.own.windows && LONGS.contains(&name) && matches!(t, Type::Int { .. });
                match t {
                    Type::Int { signed, .. } if long => {
                        format!("typedef {}long {name};\n", if *signed { "" } else { "unsigned " })
                    }
                    t => format!("typedef {};\n", variable(name, t)),
                }
            }
            Def::Enum { base, values } => {
                let kind = match self.look.plain(base) {
                    Type::Int { bytes: 4, signed: true } => String::new(),
                    t => format!(" : {}", variable("", t)),
                };
                let mut s = format!("enum {name}{kind}\n{{\n");
                for (n, v) in values {
                    let _ = match v {
                        -9..=9 => writeln!(s, "    {n} = {v},"),
                        v if *v < 0 => writeln!(s, "    {n} = -{:#x},", v.unsigned_abs()),
                        v => writeln!(s, "    {n} = {v:#x},"),
                    };
                }
                s += "};\n";
                if self.reader == Reader::Compiler {
                    let _ = writeln!(s, "typedef enum {name} {name};");
                }
                s
            }
            Def::Struct { size, fields, union } => {
                self.uses(&Type::Named(name.to_string()), false);
                if def.declared_only() {
                    return;
                }
                self.needs(fields, 0);
                let wide = fields.iter().map(|f| self.look.align(&f.ty)).max().unwrap_or(1);
                let align = self.look.align(&Type::Named(name.to_string()));
                let word = if *union { "union" } else { "struct" };
                let extra = match (align > wide, self.look.own.windows) {
                    (false, _) => String::new(),
                    (_, true) => format!("__declspec(align({align})) "),
                    _ => format!("__attribute__((aligned({align}))) "),
                };
                let mut s = format!("{word} {extra}{name}\n{{\n");
                self.fields(&mut s, *size, fields, *union, align, 1);
                s += "};\n";
                if align < wide {
                    s = format!("#pragma pack(push, {align})\n{s}#pragma pack(pop)\n")
                }
                s
            }
        };
        self.out.push(Piece { name: name.to_string(), text, known })
    }

    fn needs(&mut self, fields: &[Field], deep: u32) {
        for f in fields {
            match (&f.ty, f.name.is_empty() && deep < 32) {
                (Type::Named(n), true) => {
                    if let Some(Def::Struct { fields, .. }) = self.look.find(n) {
                        self.needs(fields, deep + 1)
                    }
                }
                _ => self.uses(&f.ty, true),
            }
        }
    }

    /// Fields with gaps in between, so that the usual layout puts everything in its place.
    fn fields(&self, s: &mut String, size: u32, fields: &[Field], union: bool, limit: u32, deep: usize) {
        let pad = "    ".repeat(deep);
        let gap = |s: &mut String, at: u64, to: u64| {
            let _ = writeln!(s, "{pad}unsigned char gap{at:x}[{}];", to - at);
        };
        // position in bits, and the open unit of bit fields: place, bytes, used bits
        let (mut pos, mut unit): (u64, Option<(u64, u64, u64)>) = (0, None);
        let windows = self.look.own.windows;
        for f in fields {
            let at = f.at as u64;
            let bytes = self.look.size(&f.ty).unwrap_or(0) as u64;
            let align = self.look.align(&f.ty).min(limit).max(1) as u64;
            if union {
                pos = at * 8;
                unit = None
            }
            let line = |name: &str, bits: u64| format!("{pad}{} : {bits};\n", variable(name, &f.ty));
            let Some((first, bits)) = f.bits.map(|b| (b.0 as u64, b.1 as u64)) else {
                let now = pos.div_ceil(8);
                unit = None;
                if at < now {
                    let _ =
                        writeln!(s, "{pad}/* {} at {at:#x} overlaps the field before it */", variable(&f.name, &f.ty));
                    continue;
                }
                if at != now.next_multiple_of(align) {
                    gap(s, now, at)
                }
                pos = (at + bytes) * 8;
                match (&f.ty, f.name.is_empty() && deep < 32) {
                    (Type::Named(n), true) if matches!(self.look.find(n), Some(Def::Struct { .. })) => {
                        let Some(Def::Struct { size, fields, union }) = self.look.find(n) else {
                            continue;
                        };
                        let _ = writeln!(s, "{pad}{}\n{pad}{{", if *union { "union" } else { "struct" });
                        self.fields(s, *size, fields, *union, limit, deep + 1);
                        let _ = writeln!(s, "{pad}}};");
                    }
                    _ => {
                        let _ = writeln!(s, "{pad}{};", variable(&f.name, &f.ty));
                    }
                }
                continue;
            };
            if windows {
                let mut used = match unit {
                    Some((a, b, used)) if a == at && b == bytes && first >= used => used,
                    old => {
                        let mut now = pos.div_ceil(8);
                        if old.is_some_and(|u| u.1 == bytes) && !union {
                            *s += &line("", 0);
                            now = now.next_multiple_of(align)
                        }
                        if at > now && at != now.next_multiple_of(align) {
                            gap(s, now, at)
                        }
                        0
                    }
                };
                if first > used {
                    *s += &line("", first - used);
                    used = first
                }
                *s += &line(&f.name, bits);
                unit = Some((at, bytes, used + bits));
                pos = (at + bytes) * 8
            } else {
                let to = at * 8 + first;
                if to >= pos + 64 || to > pos && pos.is_multiple_of(8) && to.is_multiple_of(8) {
                    gap(s, pos.div_ceil(8), to / 8);
                    pos = to & !7
                }
                while pos < to {
                    let n = (to - pos).min(bytes * 8 - pos % (bytes * 8).max(1)).max(1);
                    *s += &line("", n);
                    pos += n
                }
                *s += &line(&f.name, bits);
                pos = to + bits
            }
        }
        let now = if union {
            fields.iter().map(|f| f.at as u64 + self.look.size(&f.ty).unwrap_or(0) as u64).max().unwrap_or(0)
        } else {
            pos.div_ceil(8)
        };
        if now.next_multiple_of(limit as u64) < size as u64 {
            if union {
                gap(s, 0, size as u64)
            } else {
                gap(s, now, size as u64)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decl::read;

    #[test]
    fn each_platform_gets_words_that_its_compilers_know() {
        let given = "__declspec(noreturn) void __stdcall leave(int code); typedef int (__fastcall *Ask)(int);";
        for windows in [true, false] {
            let mut types = Types::new(4, windows);
            let known = read(given, &mut types).unwrap();
            let (name, ty) = &known[0];
            let Type::Function(p) = ty else { panic!("{ty:?}") };
            let line = function_for(name, p, windows);
            assert_eq!(line.starts_with("__declspec(noreturn) "), windows, "{line}");
            assert_eq!(line.starts_with("__attribute__((noreturn)) "), !windows, "{line}");
            let all = format!("{}{line};", text(&types, &[ty]));
            for word in ["stdcall", "fastcall"] {
                let made = format!("#define __{word} __attribute__(({word}))\n");
                assert_eq!(all.contains(&made), !windows, "{all}")
            }
            let mut again = Types::new(4, windows);
            assert_eq!(read(&all, &mut again).as_ref(), Ok(&known), "{all}");
            assert_eq!(types.all, again.all);
            assert!(!text(&Types::default(), &[ty]).contains("#define"))
        }
    }
}
