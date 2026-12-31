//! C declarations: reads and writes them.

mod lex;
mod write;

use crate::types::{Conv, Def, Field, Look, Proto, Type, Types};
use lex::{wrong, Tok};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::OnceLock;

pub use write::{definitions, function, function_for, variable};
pub(crate) use write::{ida_function, inlined, pieces, text, Reader, LONGS};

/// Names that need no declaration, for one size of pointers and one platform.
pub(crate) fn known(pointer: u8, windows: bool) -> &'static Types {
    static SETS: [OnceLock<Types>; 4] = [const { OnceLock::new() }; 4];
    let wide = pointer != 4;
    SETS[wide as usize | (windows as usize) << 1].get_or_init(|| {
        let mut t = Types::new(if wide { 8 } else { 4 }, windows);
        let read = parse(include_str!("known.h"), &mut t, None);
        debug_assert_eq!(read.map(|v| v.len()), Ok(0));
        t
    })
}

/// Adds the structs, unions, enums and typedefs of a text and returns the functions and variables
/// it declares.
pub fn read(text: &str, types: &mut Types) -> Result<Vec<(String, Type)>, String> {
    let mut new = types.clone();
    let out = parse(text, &mut new, Some(known(types.pointer, types.windows)))?;
    *types = new;
    Ok(out)
}

/// `_DWORD` and its relatives.
pub(crate) const PLAIN_BYTES: [(&str, u32); 5] =
    [("_BYTE", 1), ("_WORD", 2), ("_DWORD", 4), ("_QWORD", 8), ("_OWORD", 16)];

const DEEP: u32 = 100;
const LARGEST: u64 = i32::MAX as u64;

fn parse(text: &str, types: &mut Types, known: Option<&'static Types>) -> Result<Vec<(String, Type)>, String> {
    let mut set = vec!["__PRETEND__"];
    if types.pointer != 4 {
        set.push("_WIN64")
    }
    if types.windows {
        set.push("_WIN32")
    }
    let tokens = lex::split(text, &set)?;
    let places = tokens.iter().map(|t| (t.line, t.column)).collect();
    let toks = Rc::new(tokens.into_iter().map(|t| t.tok).collect::<Vec<_>>());
    let mut consts = BTreeMap::new();
    for d in known.iter().flat_map(|k| k.all.values()).chain(types.all.values()) {
        if let Def::Enum { values, .. } = d {
            consts.extend(values.iter().cloned())
        }
    }
    let mut r = Parser {
        toks,
        places,
        i: 0,
        types,
        known,
        pack: 0,
        packs: vec![],
        consts,
        new: BTreeMap::new(),
        loose: BTreeMap::new(),
        out: vec![],
        deep: 0,
    };
    r.everything()?;
    r.finish()?;
    Ok(r.out)
}

struct Parser<'a> {
    toks: Rc<Vec<Tok>>,
    places: Vec<(u32, u32)>,
    i: usize,
    types: &'a mut Types,
    known: Option<&'static Types>,
    pack: u32,
    packs: Vec<(Option<String>, u32)>,
    consts: BTreeMap<String, i64>,
    /// Names defined by this text, with the size and alignment they had before.
    new: BTreeMap<String, Option<(u32, u32)>>,
    /// Structs that were only mentioned so far.
    loose: BTreeMap<String, bool>,
    out: Vec<(String, Type)>,
    deep: u32,
}

#[derive(Default, Clone, Copy)]
struct Marks {
    typedef: bool,
    no_return: bool,
    packed: bool,
    align: u32,
    conv: Option<Conv>,
}

impl Marks {
    fn add(&mut self, m: Marks) {
        self.typedef |= m.typedef;
        self.no_return |= m.no_return;
        self.packed |= m.packed;
        self.align = self.align.max(m.align);
        self.conv = m.conv.or(self.conv)
    }
}

enum Op {
    Pointer(bool),
    Array(u32),
    Function(Conv, Vec<(String, Type)>, bool),
}

struct Raw {
    name: String,
    ty: Type,
    bits: Option<u32>,
    align: u32,
}

fn conv(word: &str) -> Option<Conv> {
    Some(match word {
        "__cdecl" | "_cdecl" | "cdecl" | "WINAPIV" | "CDECL" => Conv::Cdecl,
        "__stdcall" | "_stdcall" | "WINAPI" | "NTAPI" | "CALLBACK" | "APIENTRY" | "PASCAL" | "STDMETHODCALLTYPE" => {
            Conv::Stdcall
        }
        "__fastcall" | "_fastcall" | "FASTCALL" => Conv::Fastcall,
        "__thiscall" => Conv::Thiscall,
        "__clrcall" | "__vectorcall" | "__usercall" | "__userpurge" => Conv::Plain,
        _ => return None,
    })
}

/// Words without a meaning for the layout.
fn is_noise(w: &str) -> bool {
    const NOISE: [&str; 44] = [
        "volatile",
        "register",
        "static",
        "extern",
        "inline",
        "__inline",
        "__inline__",
        "__forceinline",
        "auto",
        "restrict",
        "__restrict",
        "__restrict__",
        "__unaligned",
        "UNALIGNED",
        "__ptr64",
        "__ptr32",
        "__w64",
        "__sptr",
        "__uptr",
        "__extension__",
        "FAR",
        "NEAR",
        "far",
        "near",
        "_far",
        "_near",
        "IN",
        "OUT",
        "OPTIONAL",
        "EXTERN_C",
        "NTSYSAPI",
        "NTKERNELAPI",
        "WINBASEAPI",
        "WINUSERAPI",
        "WINADVAPI",
        "NTSYSCALLAPI",
        "DECLSPEC_IMPORT",
        "FORCEINLINE",
        "constexpr",
        "__volatile__",
        "_Atomic",
        "typename",
        "mutable",
        "__hidden",
    ];
    NOISE.contains(&w)
}

/// `_In_`, `_Out_writes_(n)` and the like.
fn is_note(w: &str) -> bool {
    const NOTES: [&str; 12] = [
        "_In",
        "_Out",
        "_Inout",
        "_Ret",
        "_Pre",
        "_Post",
        "_Must",
        "_Reserved",
        "_Field",
        "_Success",
        "_IRQL",
        "_Function",
    ];
    NOTES.iter().any(|n| w.strip_prefix(n).is_some_and(|r| r.starts_with('_') || r == "_"))
        || w.starts_with("__drv_")
        || matches!(w, "__in" | "__out" | "__inout" | "__in_opt" | "__out_opt" | "__inout_opt")
}

impl Parser<'_> {
    fn tok(&self) -> &Tok {
        &self.toks[self.i.min(self.toks.len() - 1)]
    }

    fn after(&self, k: usize) -> &Tok {
        &self.toks[(self.i + k).min(self.toks.len() - 1)]
    }

    fn fail<T>(&self, what: impl std::fmt::Display) -> Result<T, String> {
        self.fail_at(self.i, what)
    }

    fn fail_at<T>(&self, i: usize, what: impl std::fmt::Display) -> Result<T, String> {
        let (line, column) = self.places[i.min(self.places.len() - 1)];
        Err(wrong(line, column, what))
    }

    fn seen(&self) -> String {
        match self.tok() {
            Tok::Name(n) => format!("{n:?}"),
            Tok::Num(n) => format!("{n}"),
            Tok::Text => "a text or a number with a fraction".into(),
            Tok::Op(o) => format!("{o:?}"),
            Tok::Pack(..) => "#pragma pack".into(),
            Tok::End => "the end of the text".into(),
        }
    }

    fn is(&self, op: &str) -> bool {
        matches!(self.tok(), Tok::Op(o) if *o == op)
    }

    fn take(&mut self, op: &str) -> bool {
        let yes = self.is(op);
        self.i += yes as usize;
        yes
    }

    fn need(&mut self, op: &str) -> Result<(), String> {
        if self.take(op) {
            return Ok(());
        }
        self.fail(format!("expected {op:?} instead of {}", self.seen()))
    }

    fn word(&self) -> Option<&str> {
        match self.tok() {
            Tok::Name(n) => Some(n),
            _ => None,
        }
    }

    fn look(&self) -> Look<'_> {
        Look { own: self.types, known: self.known }
    }

    /// Skips from an opening bracket behind the closing one.
    fn skip_brackets(&mut self) -> Result<(), String> {
        let from = self.i;
        let mut open = 0;
        loop {
            match self.tok() {
                Tok::Op("(" | "{" | "[") => open += 1,
                Tok::Op("[[") => open += 2,
                Tok::Op(")" | "}" | "]") => open -= 1,
                Tok::Op("]]") => open -= 2,
                Tok::End => return self.fail_at(from, "this bracket is not closed"),
                _ => {}
            }
            self.i += 1;
            if open <= 0 {
                return Ok(());
            }
        }
    }

    fn deeper(&mut self) -> Result<(), String> {
        self.deep += 1;
        if self.deep > DEEP {
            return self.fail("this declaration is nested too deeply");
        }
        Ok(())
    }

    fn everything(&mut self) -> Result<(), String> {
        let mut open = 0;
        loop {
            match self.tok() {
                Tok::End if open > 0 => return self.fail("a closing '}' is missing"),
                Tok::End => return Ok(()),
                Tok::Op(";") => self.i += 1,
                Tok::Op("}") if open > 0 => {
                    open -= 1;
                    self.i += 1
                }
                Tok::Pack(..) => self.pack(),
                Tok::Name(n) if n == "extern" && *self.after(1) == Tok::Text => {
                    self.i += 2;
                    open += self.take("{") as u32
                }
                Tok::Name(n) if matches!(&n[..], "_Static_assert" | "static_assert" | "C_ASSERT") => {
                    self.i += 1;
                    self.skip_brackets()?
                }
                Tok::Name(n) if n == "using" => {
                    self.i += 1;
                    let name = self.name("a name for the type")?;
                    self.need("=")?;
                    let ty = self.type_name()?;
                    self.define(name, Def::Alias(ty))?
                }
                Tok::Name(n) if n == "template" || n == "namespace" => {
                    let what = format!("{n} is C++ and not supported, only plain declarations");
                    return self.fail(what);
                }
                _ => self.declaration()?,
            }
        }
    }

    fn pack(&mut self) {
        let Tok::Pack(change, place, value) = self.tok().clone() else {
            return;
        };
        self.i += 1;
        match change {
            1 => self.packs.push((place, self.pack)),
            -1 => {
                let at = match &place {
                    Some(p) => self.packs.iter().rposition(|x| x.0.as_ref() == Some(p)),
                    None => self.packs.len().checked_sub(1),
                };
                if let Some(at) = at {
                    self.pack = self.packs[at].1;
                    self.packs.truncate(at)
                }
            }
            _ => {}
        }
        if let Some(v) = value {
            self.pack = v
        }
    }

    fn name(&mut self, what: &str) -> Result<String, String> {
        let Some(n) = self.word() else {
            return self.fail(format!("expected {what} instead of {}", self.seen()));
        };
        let mut n = n.to_string();
        self.i += 1;
        while self.is("::") {
            self.i += 1;
            let Some(more) = self.word() else {
                return self.fail("a name has to follow after '::'");
            };
            n = format!("{n}::{more}");
            self.i += 1
        }
        Ok(n)
    }

    fn declaration(&mut self) -> Result<(), String> {
        let from = self.i;
        let (base, marks) = self.specifiers("")?;
        if self.take(";") {
            return Ok(());
        }
        loop {
            let at = self.i;
            let (name, ty, more) = self.declarator(&base)?;
            if name.is_empty() {
                return self.fail_at(at, format!("expected a name instead of {}", self.seen()));
            }
            let ty = match ty {
                Type::Function(mut p) => {
                    p.returns &= !(marks.no_return || more.no_return);
                    if let Some(c) = marks.conv.filter(|_| p.conv == Conv::Plain) {
                        p.conv = c
                    }
                    Type::Function(p)
                }
                t => t,
            };
            if marks.typedef {
                self.alias(name, ty)?
            } else {
                if ty == Type::Void {
                    return self.fail_at(at, format!("{name:?} can not be void"));
                }
                self.out.push((name, ty))
            }
            if self.is("{") && self.i > from {
                self.skip_brackets()?;
                return Ok(());
            }
            if self.take("=") {
                while !matches!(self.tok(), Tok::Op("," | ";") | Tok::End) {
                    if matches!(self.tok(), Tok::Op("(" | "{" | "[")) {
                        self.skip_brackets()?
                    } else {
                        self.i += 1
                    }
                }
            }
            if *self.tok() == Tok::End {
                self.i = self.toks.len() - 1;
                return Ok(());
            }
            if !self.take(",") {
                return self.need(";");
            }
        }
    }

    fn alias(&mut self, name: String, ty: Type) -> Result<(), String> {
        if matches!(&ty, Type::Named(n) if *n == name) || PLAIN_BYTES.iter().any(|p| p.0 == name) {
            return Ok(());
        }
        self.define(name, Def::Alias(ty))
    }

    fn define(&mut self, name: String, def: Def) -> Result<(), String> {
        let old = self.look().find(&name);
        if old == Some(&def) {
            return Ok(());
        }
        if self.new.contains_key(&name) && old.is_some_and(|o| !o.declared_only()) {
            return self.fail_at(self.i.saturating_sub(1), format!("{name:?} is defined twice in different ways"));
        }
        if !self.new.contains_key(&name) {
            let t = Type::Named(name.clone());
            let before = self.types.all.get(&name).and(self.look().size(&t).map(|s| (s, self.look().align(&t))));
            self.new.insert(name.clone(), before);
        }
        if self.types.all.contains_key(&name) && self.contains(&def, &name) {
            return self.fail_at(self.i.saturating_sub(1), format!("{name:?} would contain itself"));
        }
        self.types.align.remove(&name);
        self.types.all.insert(name, def);
        Ok(())
    }

    fn contains(&self, def: &Def, name: &str) -> bool {
        let mut seen = BTreeSet::new();
        let mut list = vec![def];
        while let Some(d) = list.pop() {
            let parts: Vec<&Type> = match d {
                Def::Struct { fields, .. } => fields.iter().map(|f| f.ty.element()).collect(),
                Def::Enum { .. } => vec![],
                Def::Alias(t) => vec![t.element()],
            };
            for t in parts {
                let Type::Named(n) = t else {
                    continue;
                };
                if n == name {
                    return true;
                }
                if seen.insert(n) {
                    list.extend(self.look().find(n))
                }
            }
        }
        false
    }

    fn type_name(&mut self) -> Result<Type, String> {
        let (base, _) = self.specifiers("")?;
        let at = self.i;
        let (name, ty, _) = self.declarator(&base)?;
        if !name.is_empty() {
            return self.fail_at(at, "a type without a name is expected here");
        }
        Ok(ty)
    }

    /// Words such as `const`, `__declspec(...)` and calling conventions. Returns whether there was one.
    fn mark(&mut self, m: &mut Marks) -> Result<bool, String> {
        if self.is("[[") {
            m.no_return |= matches!(self.after(1), Tok::Name(n) if n == "noreturn");
            self.skip_brackets()?;
            return Ok(true);
        }
        let Some(w) = self.word().map(str::to_string) else {
            return Ok(false);
        };
        if let Some(c) = conv(&w) {
            m.conv = Some(c)
        } else if matches!(
            &w[..],
            "__declspec" | "_declspec" | "__attribute__" | "__attribute" | "alignas" | "_Alignas"
        ) {
            self.i += 1;
            return self.attributes(w.contains("lignas"), m).map(|_| true);
        } else if matches!(&w[..], "_Noreturn" | "__noreturn" | "DECLSPEC_NORETURN" | "noreturn") {
            m.no_return = true
        } else if w == "typedef" {
            m.typedef = true
        } else if is_note(&w) {
            self.i += 1;
            if self.is("(") {
                self.skip_brackets()?
            }
            return Ok(true);
        } else if !is_noise(&w) || matches!(&w[..], "far" | "near" | "auto" | "IN" | "OUT") && self.ends_name() {
            return Ok(false);
        }
        self.i += 1;
        Ok(true)
    }

    /// Whether the word is the last one of a declaration, which makes it a name.
    fn ends_name(&self) -> bool {
        matches!(self.after(1), Tok::Op("," | ";" | ")" | "[" | "=" | ":"))
    }

    fn attributes(&mut self, align: bool, m: &mut Marks) -> Result<(), String> {
        let from = self.i;
        self.need("(")?;
        let mut open = 1;
        while open > 0 {
            match self.tok().clone() {
                Tok::End => return self.fail_at(from, "this bracket is not closed"),
                Tok::Op("(") => open += 1,
                Tok::Op(")") => open -= 1,
                Tok::Name(n) => match n.trim_matches('_') {
                    "noreturn" => m.no_return = true,
                    "packed" => m.packed = true,
                    "align" | "aligned" => {
                        self.i += 1;
                        let at = self.i;
                        let n = if self.take("(") { self.constant()? } else { 16 };
                        if !(1..=8192).contains(&n) || n & (n - 1) != 0 {
                            return self.fail_at(at, "an alignment is a power of two up to 8192");
                        }
                        m.align = m.align.max(n as u32);
                        open += 1;
                        continue;
                    }
                    "stdcall" => m.conv = Some(Conv::Stdcall),
                    "cdecl" => m.conv = Some(Conv::Cdecl),
                    "fastcall" => m.conv = Some(Conv::Fastcall),
                    "thiscall" => m.conv = Some(Conv::Thiscall),
                    _ if align => {
                        let n = self.constant()?;
                        m.align = m.align.max(n.clamp(1, 8192) as u32);
                        continue;
                    }
                    _ => {}
                },
                Tok::Num(n) if align => m.align = m.align.max(n.clamp(1, 8192) as u32),
                _ => {}
            }
            self.i += 1
        }
        Ok(())
    }

    /// The type in front of a declarator. `outer` names the struct around it.
    fn specifiers(&mut self, outer: &str) -> Result<(Type, Marks), String> {
        self.deeper()?;
        let from = self.i;
        let mut m = Marks::default();
        let mut ty: Option<Type> = None;
        let mut constant = false;
        let (mut signed, mut long, mut short, mut int) = (None, 0, false, false);
        loop {
            if self.mark(&mut m)? {
                continue;
            }
            let Some(w) = self.word().map(str::to_string) else {
                break;
            };
            let free = ty.is_none() && signed.is_none() && long == 0 && !short && !int;
            match &w[..] {
                "const" | "CONST" | "__const" => constant = true,
                "signed" | "__signed" | "__signed__" => signed = Some(true),
                "unsigned" => signed = Some(false),
                "long" => long += 1,
                "short" => short = true,
                "int" => int = true,
                "__int8" | "__int16" | "__int32" | "__int64" | "__int128" | "_int64" if ty.is_none() => {
                    let bytes = w.trim_start_matches(|c: char| !c.is_ascii_digit());
                    let bytes = if w.ends_with("t8") { 1 } else { bytes.parse::<u32>().unwrap_or(64) as u8 / 8 };
                    ty = Some(Type::Int { bytes, signed: true })
                }
                "char" if ty.is_none() => ty = Some(Type::Char),
                "double" if ty.is_none() => ty = Some(Type::Float(8)),
                "struct" | "class" | "union" | "enum" if free => {
                    ty = Some(self.tagged(&w, outer, &mut m)?);
                    continue;
                }
                _ if !free => break,
                "void" => ty = Some(Type::Void),
                "bool" | "_Bool" => ty = Some(Type::Bool),
                "wchar_t" | "__wchar_t" => ty = Some(Type::Wchar(if self.types.windows { 2 } else { 4 })),
                "char16_t" => ty = Some(Type::Wchar(2)),
                "char32_t" => ty = Some(Type::Wchar(4)),
                "char8_t" => ty = Some(Type::Int { bytes: 1, signed: false }),
                "float" => ty = Some(Type::Float(4)),
                "_TBYTE" => ty = Some(Type::Float(10)),
                _ => {
                    if let Some(p) = PLAIN_BYTES.iter().find(|p| p.0 == w) {
                        ty = Some(Type::Unknown(p.1))
                    } else {
                        let at = self.i;
                        let name = self.name("a type")?;
                        if self.look().find(&name).is_none() && !self.loose.contains_key(&name) {
                            return self.unknown(at, &name);
                        }
                        ty = Some(Type::Named(name));
                        continue;
                    }
                }
            }
            self.i += 1
        }
        let long_bytes = if self.types.windows || self.types.pointer == 4 { 4 } else { 8 };
        let ty = match ty {
            Some(Type::Char) if signed.is_some() => Type::Int { bytes: 1, signed: signed == Some(true) },
            Some(Type::Int { bytes, .. }) => Type::Int { bytes, signed: signed != Some(false) },
            Some(Type::Float(8)) if long > 0 => Type::Float(match (self.types.windows, self.types.pointer) {
                (true, _) => 8,
                (_, 4) => 12,
                _ => 16,
            }),
            Some(t) => t,
            None if signed.is_some() || long > 0 || short || int => {
                let bytes = match long {
                    _ if short => 2,
                    0 => 4,
                    1 => long_bytes,
                    _ => 8,
                };
                Type::Int { bytes, signed: signed != Some(false) }
            }
            None if self.i == from => return self.fail(format!("expected a type instead of {}", self.seen())),
            None => return self.fail(format!("the type is missing in front of {}", self.seen())),
        };
        self.deep -= 1;
        Ok((if constant { Type::Const(Box::new(ty)) } else { ty }, m))
    }

    fn unknown<T>(&self, at: usize, name: &str) -> Result<T, String> {
        let next_is_name = matches!(self.tok(), Tok::Name(_) | Tok::Op("*"));
        if !next_is_name && self.is("(") {
            return self.fail_at(at, format!("the type of {name:?} is missing, or {name:?} is an unknown type"));
        }
        let names = self.look().own.all.keys().chain(self.known.iter().flat_map(|k| k.all.keys()));
        let near = names.map(|n| (distance(n, name), n)).filter(|x| x.0 <= 2 && x.0 * 2 < name.len()).min();
        let hint = near.map_or(String::new(), |n| format!(", did you mean {:?}?", n.1));
        self.fail_at(at, format!("unknown type {name:?}{hint}"))
    }

    /// The name that the declaration gives to the struct whose body starts here.
    fn name_behind(&self) -> Option<String> {
        let (mut i, mut open) = (self.i, 0);
        while *self.toks.get(i)? != Tok::Op("{") {
            i += 1
        }
        loop {
            match self.toks.get(i)? {
                Tok::Op("{") => open += 1,
                Tok::Op("}") => open -= 1,
                Tok::Op(";") if open == 0 => return None,
                Tok::Name(n) if open == 0 && matches!(&n[..], "__attribute__" | "__declspec") => {
                    let mut round = 0;
                    loop {
                        i += 1;
                        match self.toks.get(i)? {
                            Tok::Op("(") => round += 1,
                            Tok::Op(")") => round -= 1,
                            _ => {}
                        }
                        if round <= 0 {
                            break;
                        }
                    }
                }
                Tok::Name(n) if open == 0 && conv(n).is_none() && !is_noise(n) && n != "const" => {
                    return Some(n.clone())
                }
                Tok::Op(":" | "[" | "(") if open == 0 => {}
                Tok::Op("*") if open == 0 => {
                    let n = match self.toks.get(i + 1)? {
                        Tok::Name(n) => n,
                        _ => return None,
                    };
                    return Some(format!("_{n}"));
                }
                _ => {}
            }
            i += 1
        }
    }

    fn tagged(&mut self, word: &str, outer: &str, m: &mut Marks) -> Result<Type, String> {
        self.i += 1;
        let typedef = m.typedef;
        let mut own = Marks::default();
        while self.mark(&mut own)? {}
        let scoped = word == "enum" && matches!(self.word(), Some("class" | "struct"));
        self.i += scoped as usize;
        let at = self.i;
        let given = if self.word().is_some() { Some(self.name("a name")?) } else { None };
        while given.is_some() && self.mark(&mut own)? {}
        let body = self.is("{") || self.is(":") && (word != "enum" || !matches!(self.after(2), Tok::Op(";")));
        if !body {
            let Some(name) = given else {
                return self.fail(format!("expected a name or '{{' after {word}"));
            };
            m.add(own);
            if self.look().find(&name).is_none() {
                self.loose.insert(name.clone(), word == "union");
            }
            return Ok(Type::Named(name));
        }
        let name = match given {
            Some(n) => n,
            None => match (self.name_behind(), typedef) {
                (Some(n), true) => n,
                (Some(n), _) if outer.is_empty() => format!("{}_type", n.trim_start_matches('_')),
                (Some(n), _) => format!("{outer}_{}", n.trim_start_matches('_')),
                (None, _) if word == "enum" => match self.after(1) {
                    Tok::Name(first) => format!("enum_{first}"),
                    _ => return self.fail_at(at, "this enum needs a name"),
                },
                (None, _) => {
                    let n = (0..).map(|n| format!("{outer}_part{n}")).find(|n| !self.new.contains_key(n));
                    n.unwrap_or_default()
                }
            },
        };
        if word == "enum" {
            let def = self.enumeration()?;
            self.define(name.clone(), def)?;
        } else {
            self.body(&name, word == "union", own)?
        }
        Ok(Type::Named(name))
    }

    fn enumeration(&mut self) -> Result<Def, String> {
        let mut given = None;
        if self.take(":") {
            let at = self.i;
            let (t, _) = self.specifiers("")?;
            let t = self.look().plain(&t).clone();
            if !matches!(t, Type::Int { .. } | Type::Char | Type::Bool | Type::Wchar(_)) {
                return self.fail_at(at, "the values of an enum need an integer type");
            }
            given = Some(t)
        }
        self.need("{")?;
        let mut values: Vec<(String, i64)> = vec![];
        let mut next: i128 = 0;
        while !self.take("}") {
            let name = self.name("the name of a value or '}'")?;
            if self.take("=") {
                next = self.constant()?
            }
            if values.iter().any(|v| v.0 == name) && values.len() < 4096 {
                return self.fail_at(self.i - 1, format!("{name:?} is there twice"));
            }
            self.consts.insert(name.clone(), next as i64);
            values.push((name, next as i64));
            next += 1;
            if !self.take(",") && !self.is("}") {
                return self.fail(format!("expected ',' or '}}' instead of {}", self.seen()));
            }
        }
        let fits = |low: i64, high: i64| values.iter().all(|v| (low..=high).contains(&v.1));
        let base = given.unwrap_or(if fits(i32::MIN as i64, i32::MAX as i64) {
            Type::Int { bytes: 4, signed: true }
        } else if fits(0, u32::MAX as i64) || self.types.windows {
            Type::Int { bytes: 4, signed: false }
        } else {
            Type::Int { bytes: 8, signed: values.iter().any(|v| v.1 < 0) }
        });
        Ok(Def::Enum { base, values })
    }

    fn body(&mut self, name: &str, union: bool, mut own: Marks) -> Result<(), String> {
        self.deeper()?;
        let from = self.i;
        let mut raw: Vec<Raw> = vec![];
        if self.take(":") {
            loop {
                while matches!(self.word(), Some("public" | "private" | "protected" | "virtual")) {
                    self.i += 1
                }
                let at = self.i;
                let base = Type::Named(self.name("the name of a base")?);
                if self.look().size(&base).is_none() {
                    return self.fail_at(at, "the base has to be defined first");
                }
                raw.push(Raw { name: format!("baseclass_{}", raw.len()), ty: base, bits: None, align: 0 });
                if !self.take(",") {
                    break;
                }
            }
        }
        self.need("{")?;
        self.loose.insert(name.to_string(), union);
        while !self.take("}") {
            if matches!(self.tok(), Tok::Pack(..)) {
                self.pack();
                continue;
            }
            if matches!(self.word(), Some("public" | "private" | "protected")) && *self.after(1) == Tok::Op(":") {
                self.i += 2;
                continue;
            }
            if self.take(";") {
                continue;
            }
            self.fields(name, &mut raw)?
        }
        while self.mark(&mut own)? {}
        let (def, align) = self.layout(name, raw, union, own).or_else(|e| self.fail_at(from, e))?;
        self.define(name.to_string(), def.clone())?;
        self.loose.remove(name);
        if let Def::Struct { size, fields, .. } = &def {
            if self.look().suggested(*size, fields) != align {
                self.types.align.insert(name.to_string(), align);
            }
        }
        self.deep -= 1;
        Ok(())
    }

    fn fields(&mut self, outer: &str, raw: &mut Vec<Raw>) -> Result<(), String> {
        if matches!(self.word(), Some("virtual" | "friend" | "operator")) || self.is("~") {
            return self.fail("functions inside of structs are not supported, use pointers to functions");
        }
        let (base, marks) = self.specifiers(outer)?;
        if self.take(";") {
            // an unnamed struct or union, its fields belong to the struct around it
            let inside =
                matches!(&base, Type::Named(n) if n.starts_with(outer) && n[outer.len()..].starts_with("_part"));
            if inside {
                raw.push(Raw { name: String::new(), ty: base, bits: None, align: marks.align })
            }
            return Ok(());
        }
        loop {
            let at = self.i;
            let (name, ty, more) =
                if self.is(":") { (String::new(), base.clone(), Marks::default()) } else { self.declarator(&base)? };
            if matches!(ty, Type::Function(_)) {
                return self.fail_at(at, "functions inside of structs are not supported, use pointers to functions");
            }
            let mut bits = None;
            if self.take(":") {
                let size = self.look().size(&ty).unwrap_or(0) as i128 * 8;
                let whole = matches!(
                    self.look().plain(&ty),
                    Type::Int { .. } | Type::Char | Type::Bool | Type::Unknown(_)
                ) || matches!(self.look().plain(&ty), Type::Named(n) if matches!(self.look().find(n), Some(Def::Enum{..})));
                let n = self.constant()?;
                if !whole || n < 0 || n > size.min(64) || n == 0 && !name.is_empty() {
                    return self.fail_at(at, format!("{n} bits do not fit into the type of {name:?}"));
                }
                bits = Some(n as u32)
            } else if name.is_empty() {
                return self.fail_at(at, format!("expected the name of a field instead of {}", self.seen()));
            } else if self.look().size(&ty).is_none() {
                let kind = write::variable(&name, &ty);
                return self
                    .fail_at(at, format!("the size of {kind:?} is not known, define its type first or use a pointer"));
            }
            if !name.is_empty() && raw.len() < 4096 && raw.iter().any(|r| r.name == name) {
                return self.fail_at(at, format!("the field {name:?} is there twice"));
            }
            raw.push(Raw { name, ty, bits, align: marks.align.max(more.align) });
            if !self.take(",") {
                return self.need(";");
            }
        }
    }

    fn layout(&self, outer: &str, raw: Vec<Raw>, union: bool, own: Marks) -> Result<(Def, u32), String> {
        let look = self.look();
        let limit = match (own.packed, self.pack) {
            (true, _) => 1,
            (_, 0) => u32::MAX,
            (_, n) => n,
        };
        let mut fields: Vec<Field> = vec![];
        let mut align = own.align.max(1);
        // position in bits, and for Windows the open unit of bit fields as place, size and used bits
        let (mut pos, mut end, mut unit): (u64, u64, Option<(u64, u64, u64)>) = (0, 0, None);
        for r in raw {
            let size = look.size(&r.ty).ok_or_else(|| format!("the size of {:?} is not known", r.name))? as u64;
            let a = look.align(&r.ty).min(limit).max(r.align) as u64;
            if union {
                pos = 0;
                unit = None
            }
            let place = match r.bits {
                None => {
                    let at = pos.div_ceil(8).next_multiple_of(a);
                    pos = (at + size) * 8;
                    unit = None;
                    Some((at, None))
                }
                Some(0) => {
                    if !self.types.windows || unit.is_some() {
                        pos = pos.next_multiple_of(a * 8)
                    }
                    unit = None;
                    None
                }
                Some(n) if self.types.windows => {
                    let n = n as u64;
                    let (at, _, used) = match unit {
                        Some(u) if u.1 == size && u.2 + n <= size * 8 => u,
                        _ => {
                            let at = pos.div_ceil(8).next_multiple_of(a);
                            pos = (at + size) * 8;
                            (at, size, 0)
                        }
                    };
                    unit = Some((at, size, used + n));
                    Some((at, Some((used as u8, n as u8))))
                }
                Some(n) => {
                    let (n, whole) = (n as u64, size * 8);
                    if limit != 1 && pos / whole != (pos + n - 1) / whole {
                        pos = pos.next_multiple_of(whole)
                    }
                    let mut at = pos / whole * size;
                    if pos + n > (at + size) * 8 {
                        at = pos / 8
                    }
                    let first = pos - at * 8;
                    if first + n > whole {
                        return Err(format!("the bits of {:?} cross the border of its type", r.name));
                    }
                    pos += n;
                    Some((at, Some((first as u8, n as u8))))
                }
            };
            end = end.max(pos.div_ceil(8));
            if end > LARGEST {
                return Err(format!("{outer:?} is too large"));
            }
            let Some((at, bits)) = place else {
                continue;
            };
            if r.bits.is_none() || !r.name.is_empty() || self.types.windows {
                align = align.max(a as u32)
            }
            if r.bits.is_some() && r.name.is_empty() || is_gap(&r.name, at as u32, &r.ty) {
                continue;
            }
            fields.push(Field { name: r.name, at: at as u32, ty: r.ty, bits })
        }
        let mut size = end.next_multiple_of(align as u64);
        if size == 0 && fields.is_empty() {
            // an empty struct has a size, 0 is for structs that are only declared
            size = 1
        }
        if size > LARGEST {
            return Err(format!("{outer:?} is too large"));
        }
        Ok((Def::Struct { size: size as u32, fields, union }, align))
    }

    fn constant(&mut self) -> Result<i128, String> {
        let toks = self.toks.clone();
        let mut i = self.i;
        let v = lex::value(&toks, &mut i, 0, &mut |_, at| self.named_value(at));
        self.i = i;
        v.or_else(|e| self.fail(e))
    }

    fn named_value(&mut self, at: &mut usize) -> Option<Result<i128, String>> {
        let back = self.i;
        self.i = *at;
        let v = match (self.tok().clone(), self.after(1).clone()) {
            (Tok::Name(n), next) if n == "sizeof" => {
                self.i += 1;
                let open = next == Tok::Op("(");
                self.i += open as usize;
                Some(self.type_name().and_then(|t| match self.look().size(&t) {
                    Some(s) => {
                        if open {
                            self.need(")")?
                        }
                        Ok(s as i128)
                    }
                    None => self.fail("the size of this type is not known"),
                }))
            }
            (Tok::Name(n), _) => {
                let v = self.consts.get(&n).copied();
                self.i += 1;
                Some(match (v, &n[..]) {
                    (Some(v), _) => Ok(v as i128),
                    (_, "true") => Ok(1),
                    (_, "false" | "NULL" | "nullptr") => Ok(0),
                    _ => self.fail_at(self.i - 1, format!("{n:?} is not a known constant")),
                })
            }
            (Tok::Op("("), Tok::Name(n)) if self.starts_type(&n) => {
                self.i += 1;
                let cast = self.type_name().and_then(|t| self.need(")").map(|_| t));
                Some(cast.and_then(|t| {
                    let toks = self.toks.clone();
                    let mut i = self.i;
                    let v = lex::value(&toks, &mut i, 12, &mut |_, at| self.named_value(at))?;
                    self.i = i;
                    Ok(match self.look().plain(&t) {
                        Type::Int { bytes: 1, signed: true } | Type::Char => v as i8 as i128,
                        Type::Int { bytes: 1, .. } => v as u8 as i128,
                        Type::Int { bytes: 2, signed: true } => v as i16 as i128,
                        Type::Int { bytes: 2, .. } => v as u16 as i128,
                        Type::Int { bytes: 4, signed: true } => v as i32 as i128,
                        Type::Int { bytes: 4, .. } => v as u32 as i128,
                        _ => v,
                    })
                }))
            }
            _ => None,
        };
        if v.is_some() {
            *at = self.i
        }
        self.i = back;
        v
    }

    fn starts_type(&self, w: &str) -> bool {
        const WORDS: [&str; 24] = [
            "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "bool", "_Bool", "struct",
            "union", "enum", "class", "const", "CONST", "wchar_t", "__int8", "__int16", "__int32", "__int64",
            "__int128", "char16_t",
        ];
        WORDS.contains(&w)
            || conv(w).is_some()
            || is_noise(w)
            || is_note(w)
            || PLAIN_BYTES.iter().any(|p| p.0 == w)
            || self.look().find(w).is_some()
            || self.loose.contains_key(w)
    }

    /// Name and type of what is declared, the name is empty if there is none.
    fn declarator(&mut self, base: &Type) -> Result<(String, Type, Marks), String> {
        let mut ops = vec![];
        let mut marks = Marks::default();
        let (name, late) = self.declarator_in(&mut ops, &mut marks)?;
        marks.conv = late.or(marks.conv);
        let mut ty = base.clone();
        for op in ops.into_iter().rev() {
            ty = match op {
                Op::Pointer(false) => Type::Pointer(Box::new(ty)),
                Op::Pointer(true) => Type::Const(Box::new(Type::Pointer(Box::new(ty)))),
                Op::Array(_) if matches!(ty, Type::Function(_) | Type::Void) => {
                    return self.fail("an array can not have elements of this type");
                }
                Op::Array(n) => Type::Array(Box::new(ty), n),
                Op::Function(..) if matches!(ty, Type::Function(_) | Type::Array(..)) => {
                    return self.fail("a function can only return a pointer to this type");
                }
                Op::Function(conv, params, more) => {
                    Type::Function(Box::new(Proto { conv, ret: ty, params, more, returns: true }))
                }
            }
        }
        Ok((name, ty, marks))
    }

    /// Collects what surrounds the name from the inside out. Returns the name, and a convention that
    /// belongs to the function around a pointer: `(__stdcall *name)`.
    fn declarator_in(&mut self, ops: &mut Vec<Op>, marks: &mut Marks) -> Result<(String, Option<Conv>), String> {
        self.deeper()?;
        let mut pointers = vec![];
        let (mut late, mut near) = (None, None);
        loop {
            if self.take("*") || self.take("&") || self.take("&&") {
                late = near.take().or(late);
                pointers.push(false)
            } else if matches!(self.word(), Some("const" | "CONST")) {
                self.i += 1;
                if let Some(p) = pointers.last_mut() {
                    *p = true
                }
            } else {
                let mut m = Marks::default();
                if !self.mark(&mut m)? {
                    break;
                }
                near = m.conv.or(near);
                marks.add(Marks { conv: None, ..m })
            }
            if pointers.len() > DEEP as usize {
                return self.fail("these are too many pointers");
            }
        }
        let mut name = String::new();
        let group = self.is("(")
            && match self.after(1) {
                Tok::Op("*" | "&" | "(" | "[") => true,
                Tok::Name(n) => conv(n).is_some() || !self.starts_type(n),
                _ => false,
            };
        if group {
            self.i += 1;
            let (n, c) = self.declarator_in(ops, marks)?;
            name = n;
            near = c.or(near);
            self.need(")")?
        } else if self.word().is_some() {
            name = self.name("a name")?
        }
        if self.is("@") {
            return self.fail("registers of parameters (@<ecx>) are not supported, leave them out");
        }
        loop {
            if self.take("[") {
                let n = if self.is("]") { 0 } else { self.constant()? };
                if !(0..=LARGEST as i128).contains(&n) {
                    return self.fail("this is not a possible number of elements");
                }
                self.need("]")?;
                ops.push(Op::Array(n as u32))
            } else if self.is("(") {
                let (params, more) = self.params()?;
                ops.push(Op::Function(near.take().unwrap_or_default(), params, more));
            } else {
                let mut m = Marks::default();
                if !self.mark(&mut m)? {
                    break;
                }
                marks.add(m)
            }
        }
        // `int __stdcall *f()` puts the convention in front of the result
        if let (Some(Op::Function(c @ Conv::Plain, ..)), Some(l), false) = (ops.last_mut(), late, group) {
            *c = l;
            late = None
        }
        ops.extend(pointers.into_iter().rev().map(Op::Pointer));
        self.deep -= 1;
        Ok((name, late.or(near)))
    }

    fn params(&mut self) -> Result<(Vec<(String, Type)>, bool), String> {
        self.need("(")?;
        let mut v: Vec<(String, Type)> = vec![];
        if self.take(")") {
            return Ok((v, false));
        }
        loop {
            if self.take("...") {
                self.need(")")?;
                return Ok((v, true));
            }
            let (base, _) = self.specifiers("")?;
            let at = self.i;
            let (name, ty, _) = self.declarator(&base)?;
            let ty = match ty {
                Type::Array(t, _) => Type::Pointer(t),
                Type::Const(t) if matches!(*t, Type::Array(..)) => match *t {
                    Type::Array(t, _) => Type::Pointer(Box::new(Type::Const(t))),
                    _ => Type::Pointer(Box::new(Type::Void)),
                },
                t @ Type::Function(_) => Type::Pointer(Box::new(t)),
                t => t,
            };
            if *self.look().plain(&ty) == Type::Void {
                if v.is_empty() && name.is_empty() && self.take(")") {
                    return Ok((v, false));
                }
                return self.fail_at(at, "a parameter can not be void");
            }
            if !name.is_empty() && v.iter().any(|p| p.0 == name) {
                return self.fail_at(at, format!("the parameter {name:?} is there twice"));
            }
            v.push((name, ty));
            if self.take("=") {
                self.constant()?;
            }
            if self.take(")") {
                return Ok((v, false));
            }
            if !self.take(",") {
                return self.fail(format!("expected ',' or ')' instead of {}", self.seen()));
            }
        }
    }

    /// Keeps structs that were only mentioned, and finds places that depend on an old size.
    fn finish(&mut self) -> Result<(), String> {
        for (name, union) in std::mem::take(&mut self.loose) {
            if self.look().find(&name).is_none() {
                self.types.all.insert(name, Def::Struct { size: 0, fields: vec![], union });
            }
        }
        let look = self.look();
        let mut changed = BTreeSet::new();
        for (name, before) in &self.new {
            let t = Type::Named(name.clone());
            if before.is_some() && *before != look.size(&t).map(|s| (s, look.align(&t))) {
                changed.insert(&name[..]);
            }
        }
        for (name, def) in self.types.all.iter().filter(|x| !changed.is_empty() && !self.new.contains_key(x.0)) {
            let Def::Struct { fields, .. } = def else {
                continue;
            };
            for f in fields {
                let mut t = f.ty.element();
                loop {
                    match t {
                        Type::Named(n) if changed.contains(&n[..]) => {
                            return Err(format!(
                                "the size of {n:?} changes, and {name:?} contains it: give the definition of {name:?} too"
                            ));
                        }
                        Type::Named(n) => match look.find(n) {
                            Some(Def::Alias(x)) => t = x.element(),
                            _ => break,
                        },
                        _ => break,
                    }
                }
            }
        }
        Ok(())
    }
}

/// Fields that the writer adds to keep the places of the others, such as `gap1c`.
fn is_gap(name: &str, at: u32, ty: &Type) -> bool {
    let bytes = matches!(ty.element(), Type::Char | Type::Unknown(1) | Type::Int { bytes: 1, .. });
    bytes && name.strip_prefix("gap").is_some_and(|n| u32::from_str_radix(n, 16) == Ok(at))
}

fn distance(a: &str, b: &str) -> usize {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len().abs_diff(b.len()) > 2 || a.len() > 64 {
        return usize::MAX;
    }
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.iter().enumerate() {
        let mut corner = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let cost = corner + (!x.eq_ignore_ascii_case(y)) as usize;
            corner = row[j + 1];
            row[j + 1] = cost.min(row[j] + 1).min(corner + 1)
        }
    }
    row[b.len()]
}
