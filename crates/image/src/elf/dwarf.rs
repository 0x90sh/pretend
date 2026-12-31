//! Debug information for functions, variables and types that are known by name. The lines of new code
//! are those of a text beside the program, which names the original instructions.

use super::unwind::{long, register, signed};
use crate::decl::inlined;
use crate::types::{Def, Field, Look, Type};
use crate::{lines, At, Function, Local, Names};
use std::collections::{BTreeMap, BTreeSet};

/// All that `write` can return.
pub const SECTIONS: [&str; 6] =
    [".debug_info", ".debug_abbrev", ".debug_line", ".debug_loc", ".debug_ranges", ".debug_aranges"];

const PRODUCER: &str = "Pretend";
const VERSION: u16 = 4;
/// Bytes of the unit before its first entry.
const HEAD: usize = 11;
const DEEP: u32 = 64;

const ARRAY: u16 = 0x01;
const ENUMERATION: u16 = 0x04;
const PARAMETER: u16 = 0x05;
const MEMBER: u16 = 0x0d;
const POINTER: u16 = 0x0f;
const UNIT: u16 = 0x11;
const STRUCTURE: u16 = 0x13;
const SUBROUTINE: u16 = 0x15;
const TYPEDEF: u16 = 0x16;
const UNION: u16 = 0x17;
const MORE_PARAMETERS: u16 = 0x18;
const SUBRANGE: u16 = 0x21;
const BASE: u16 = 0x24;
const CONST: u16 = 0x26;
const ENUMERATOR: u16 = 0x28;
const FUNCTION: u16 = 0x2e;
const VARIABLE: u16 = 0x34;

const AT_LOCATION: u16 = 0x02;
const AT_NAME: u16 = 0x03;
const AT_SIZE: u16 = 0x0b;
const AT_BIT_SIZE: u16 = 0x0d;
const AT_LINES: u16 = 0x10;
const AT_LOW: u16 = 0x11;
const AT_HIGH: u16 = 0x12;
const AT_LANGUAGE: u16 = 0x13;
const AT_VALUE: u16 = 0x1c;
const AT_PRODUCER: u16 = 0x25;
const AT_PROTOTYPED: u16 = 0x27;
const AT_COUNT: u16 = 0x37;
const AT_MEMBER: u16 = 0x38;
const AT_DECLARATION: u16 = 0x3c;
const AT_ENCODING: u16 = 0x3e;
const AT_EXTERNAL: u16 = 0x3f;
const AT_FRAME: u16 = 0x40;
const AT_TYPE: u16 = 0x49;
const AT_RANGES: u16 = 0x55;
const AT_BIT: u16 = 0x6b;
const AT_NEVER_RETURNS: u16 = 0x87;

const C99: u8 = 0x0c;
/// Encodings of the types that everything else consists of.
const BOOL: u8 = 2;
const REAL: u8 = 4;
const SIGNED: u8 = 5;
const SIGNED_CHAR: u8 = 6;
const UNSIGNED: u8 = 7;
const UNSIGNED_CHAR: u8 = 8;
const UTF: u8 = 0x10;

/// Steps of expressions: an address, the contents of a register, a register and a distance, the same
/// with the frame, a register with a high number, and the stack pointer that the caller gets back.
const ADDRESS: u8 = 0x03;
const IN_REGISTER: u8 = 0x50;
const NEAR_REGISTER: u8 = 0x70;
const IN_ANY_REGISTER: u8 = 0x90;
const IN_FRAME: u8 = 0x91;
const CALLER: u8 = 0x9c;

enum Value<'a> {
    Text(&'a str),
    Address(u64),
    Byte(u8),
    Word(u32),
    Number(u64),
    Signed(i64),
    Yes,
    Place(Vec<u8>),
    /// A distance in another section.
    Offset(usize),
    Type(usize),
}

impl Value<'_> {
    fn form(&self) -> u8 {
        match self {
            Value::Address(_) => 0x01,
            Value::Word(_) => 0x06,
            Value::Text(_) => 0x08,
            Value::Byte(_) => 0x0b,
            Value::Signed(_) => 0x0d,
            Value::Number(_) => 0x0f,
            Value::Type(_) => 0x13,
            Value::Offset(_) => 0x17,
            Value::Place(_) => 0x18,
            Value::Yes => 0x19,
        }
    }
}

type Parts<'a> = Vec<(u16, Value<'a>)>;

fn typed<'a>(t: Option<usize>) -> Option<(u16, Value<'a>)> {
    t.map(|t| (AT_TYPE, Value::Type(t)))
}

fn named(name: &str) -> Option<(u16, Value<'_>)> {
    (!name.is_empty()).then_some((AT_NAME, Value::Text(name)))
}

/// A type whose parts are numbers of other types. Nothing stands for `void` and for what is not known.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Base(&'static str, u8, u8),
    Pointer(Option<usize>),
    Const(Option<usize>),
    Array(usize, u32),
    Named(String),
    Function(Option<usize>, Vec<Option<usize>>, bool),
}

struct Out<'a> {
    wide: bool,
    look: Look<'a>,
    info: Vec<u8>,
    /// Kind of entry, whether others lie in it, attributes and their forms, with a number for each.
    shapes: BTreeMap<(u16, bool, Vec<(u16, u8)>), u64>,
    locations: Vec<u8>,
    types: Vec<Kind>,
    numbers: BTreeMap<Kind, usize>,
    /// Fields that get the place of a type.
    open: Vec<(usize, usize)>,
}

impl<'a> Out<'a> {
    fn address(&self, v: u64) -> Vec<u8> {
        super::file::number(v, self.wide)
    }

    fn word(&self) -> u8 {
        if self.wide {
            8
        } else {
            4
        }
    }

    fn entry(&mut self, tag: u16, has_children: bool, parts: Parts) {
        let shape = (tag, has_children, parts.iter().map(|p| (p.0, p.1.form())).collect());
        let next = self.shapes.len() as u64 + 1;
        let number = *self.shapes.entry(shape).or_insert(next);
        long(&mut self.info, number);
        for (_, v) in parts {
            match v {
                Value::Text(s) => {
                    self.info.extend(s.bytes().filter(|b| *b != 0));
                    self.info.push(0)
                }
                Value::Address(a) => self.info.extend(self.address(a)),
                Value::Byte(b) => self.info.push(b),
                Value::Word(n) => self.info.extend(n.to_le_bytes()),
                Value::Number(n) => long(&mut self.info, n),
                Value::Signed(n) => signed(&mut self.info, n),
                Value::Yes => {}
                Value::Place(b) => {
                    long(&mut self.info, b.len() as u64);
                    self.info.extend(b)
                }
                Value::Offset(n) => self.info.extend((n as u32).to_le_bytes()),
                Value::Type(t) => {
                    self.open.push((self.info.len(), t));
                    self.info.extend([0; 4])
                }
            }
        }
    }

    fn end(&mut self) {
        self.info.push(0)
    }

    fn number(&mut self, k: Kind) -> usize {
        if let Some(n) = self.numbers.get(&k) {
            return *n;
        }
        self.types.push(k.clone());
        self.numbers.insert(k, self.types.len() - 1);
        self.types.len() - 1
    }

    fn integer(&self, bytes: u8, is_signed: bool) -> Kind {
        let by_width = |narrow, wide| if self.wide { wide } else { narrow };
        let (name, kind) = match (bytes, is_signed) {
            (1, true) => ("signed char", SIGNED_CHAR),
            (1, false) => ("unsigned char", UNSIGNED_CHAR),
            (2, true) => ("short", SIGNED),
            (2, false) => ("unsigned short", UNSIGNED),
            (8, true) => (by_width("long long", "long"), SIGNED),
            (8, false) => (by_width("unsigned long long", "unsigned long"), UNSIGNED),
            (16, true) => ("__int128", SIGNED),
            (16, false) => ("unsigned __int128", UNSIGNED),
            (_, true) => ("int", SIGNED),
            (_, false) => ("unsigned int", UNSIGNED),
        };
        Kind::Base(name, kind, bytes)
    }

    fn ty(&mut self, t: &Type, deep: u32) -> Option<usize> {
        if deep > DEEP {
            return None;
        }
        let kind = match t {
            Type::Void => return None,
            Type::Bool => Kind::Base("bool", BOOL, 1),
            Type::Char => Kind::Base("char", SIGNED_CHAR, 1),
            Type::Wchar(2) => Kind::Base("char16_t", UTF, 2),
            Type::Wchar(n) => Kind::Base("wchar_t", SIGNED, *n),
            Type::Int { bytes, signed } => self.integer(*bytes, *signed),
            Type::Float(4) => Kind::Base("float", REAL, 4),
            Type::Float(8) => Kind::Base("double", REAL, 8),
            Type::Float(n) => Kind::Base("long double", REAL, *n),
            Type::Unknown(n @ (1 | 2 | 4 | 8)) => self.integer(*n as u8, false),
            Type::Unknown(n) => {
                let byte = self.integer(1, false);
                Kind::Array(self.number(byte), *n)
            }
            Type::Pointer(t) => Kind::Pointer(self.ty(t, deep + 1)),
            Type::Const(t) => Kind::Const(self.ty(t, deep + 1)),
            Type::Array(t, n) => Kind::Array(self.ty(t, deep + 1)?, *n),
            Type::Named(n) => {
                self.look.find(n)?;
                Kind::Named(n.clone())
            }
            Type::Function(p) => {
                let params = p.params.iter().map(|x| self.param(&x.1, deep + 1)).collect();
                Kind::Function(self.ty(&p.ret, deep + 1), params, p.more)
            }
        };
        Some(self.number(kind))
    }

    /// A parameter that is written as an array or a function is a pointer.
    fn param(&mut self, t: &Type, deep: u32) -> Option<usize> {
        let to = match t {
            Type::Array(t, _) => self.ty(t, deep),
            Type::Function(_) => self.ty(t, deep),
            t => return self.ty(t, deep),
        };
        Some(self.number(Kind::Pointer(to)))
    }

    fn definition(&mut self, k: Kind, hidden: &BTreeSet<String>) {
        match k {
            Kind::Base(name, kind, bytes) => {
                let size = (AT_SIZE, Value::Byte(bytes));
                self.entry(BASE, false, vec![(AT_NAME, Value::Text(name)), (AT_ENCODING, Value::Byte(kind)), size])
            }
            Kind::Pointer(t) => {
                let size = (AT_SIZE, Value::Byte(self.word()));
                self.entry(POINTER, false, [size].into_iter().chain(typed(t)).collect())
            }
            Kind::Const(t) => self.entry(CONST, false, typed(t).into_iter().collect()),
            Kind::Array(t, n) => {
                self.entry(ARRAY, true, typed(Some(t)).into_iter().collect());
                self.entry(SUBRANGE, false, vec![(AT_COUNT, Value::Number(n as u64))]);
                self.end()
            }
            Kind::Function(ret, params, more) => {
                let has_params = more || !params.is_empty();
                let known = [(AT_PROTOTYPED, Value::Yes)];
                self.entry(SUBROUTINE, has_params, known.into_iter().chain(typed(ret)).collect());
                params.into_iter().for_each(|p| self.entry(PARAMETER, false, typed(p).into_iter().collect()));
                if more {
                    self.entry(MORE_PARAMETERS, false, vec![])
                }
                if has_params {
                    self.end()
                }
            }
            Kind::Named(name) => self.by_name(&name, hidden),
        }
    }

    fn by_name(&mut self, name: &str, hidden: &BTreeSet<String>) {
        let look = self.look;
        let Some(def) = look.find(name) else { return };
        match def {
            Def::Alias(t) => {
                let to = self.ty(t, 0);
                self.entry(TYPEDEF, false, named(name).into_iter().chain(typed(to)).collect())
            }
            Def::Enum { base, values } => {
                let size = (AT_SIZE, Value::Number(look.size(base).unwrap_or(4) as u64));
                let base = self.ty(base, 0);
                self.entry(
                    ENUMERATION,
                    !values.is_empty(),
                    named(name).into_iter().chain([size]).chain(typed(base)).collect(),
                );
                for (n, v) in values {
                    self.entry(ENUMERATOR, false, vec![(AT_NAME, Value::Text(n)), (AT_VALUE, Value::Signed(*v))])
                }
                if !values.is_empty() {
                    self.end()
                }
            }
            Def::Struct { size, fields, union } => {
                let tag = if *union { UNION } else { STRUCTURE };
                if def.declared_only() {
                    let only = [(AT_DECLARATION, Value::Yes)];
                    return self.entry(tag, false, named(name).into_iter().chain(only).collect());
                }
                let shown = if hidden.contains(name) { "" } else { name };
                let size = (AT_SIZE, Value::Number(*size as u64));
                self.entry(tag, !fields.is_empty(), named(shown).into_iter().chain([size]).collect());
                fields.iter().for_each(|f| self.member(f, *union));
                if !fields.is_empty() {
                    self.end()
                }
            }
        }
    }

    fn member(&mut self, f: &Field, union: bool) {
        let ty = self.ty(&f.ty, 0);
        let mut parts: Parts = named(&f.name).into_iter().chain(typed(ty)).collect();
        match f.bits {
            Some((first, bits)) => {
                parts.push((AT_BIT, Value::Number(f.at as u64 * 8 + first as u64)));
                parts.push((AT_BIT_SIZE, Value::Number(bits as u64)))
            }
            None if union => {}
            None => parts.push((AT_MEMBER, Value::Number(f.at as u64))),
        }
        self.entry(MEMBER, false, parts)
    }

    /// `framed` is a function whose caller the unwind data finds at every instruction, which also leads
    /// to its variables while the stack pointer moves.
    fn function(&mut self, at: u64, f: &Function, framed: bool) {
        let locals = locals(f);
        let mut parts: Parts = vec![
            (AT_NAME, Value::Text(&f.name)),
            (AT_EXTERNAL, Value::Yes),
            (AT_LOW, Value::Address(at)),
            (AT_HIGH, Value::Word(f.size)),
        ];
        if framed {
            parts.push((AT_FRAME, Value::Place(vec![CALLER])))
        }
        if let Some(p) = &f.proto {
            parts.push((AT_PROTOTYPED, Value::Yes));
            parts.extend(typed(self.ty(&p.ret, 0)));
            if !p.returns {
                parts.push((AT_NEVER_RETURNS, Value::Yes))
            }
        }
        let more = f.proto.as_ref().is_some_and(|p| p.more);
        let has_parts = more || !locals.is_empty();
        self.entry(FUNCTION, has_parts, parts);
        let (params, others): (Vec<Local>, Vec<Local>) = locals.into_iter().partition(|l| l.param.is_some());
        params.iter().for_each(|l| self.variable(PARAMETER, at, f, l, framed));
        if more {
            self.entry(MORE_PARAMETERS, false, vec![])
        }
        others.iter().for_each(|l| self.variable(VARIABLE, at, f, l, framed));
        if has_parts {
            self.end()
        }
    }

    fn variable(&mut self, tag: u16, at: u64, f: &Function, l: &Local, framed: bool) {
        let ty = if tag == PARAMETER { self.param(&l.ty, 0) } else { self.ty(&l.ty, 0) };
        let mut parts: Parts = named(&l.name).into_iter().chain(typed(ty)).collect();
        let places = l.places.iter().map(|p| (p.0, p.1.min(f.size), p.2)).filter(|p| p.0 < p.1);
        let places: Vec<(u32, u32, At)> = places.collect();
        match places[..] {
            [] => {}
            [(0, to, place)] if to == f.size => parts.push((AT_LOCATION, Value::Place(self.place(f, place, framed)))),
            _ => {
                parts.push((AT_LOCATION, Value::Offset(self.locations.len())));
                for &(from, to, place) in &places {
                    let place = self.place(f, place, framed);
                    let range = [from, to].map(|o| self.address(at + o as u64)).concat();
                    self.locations.extend(range);
                    self.locations.extend((place.len() as u16).to_le_bytes());
                    self.locations.extend(place)
                }
                self.locations.extend(vec![0; 2 * self.word() as usize])
            }
        }
        self.entry(tag, false, parts)
    }

    fn place(&self, f: &Function, at: At, framed: bool) -> Vec<u8> {
        let mut b = vec![];
        match at {
            At::Reg(n) => b.push(IN_REGISTER + register(n & 15, self.wide)),
            At::Vec(n) => match vector(n & 31, self.wide) {
                n @ 0..32 => b.push(IN_REGISTER + n),
                n => b.extend([IN_ANY_REGISTER, n]),
            },
            At::Frame(d) if framed => {
                b.push(IN_FRAME);
                signed(&mut b, d as i64 - f.frame as i64 - self.word() as i64)
            }
            At::Frame(d) => {
                b.push(NEAR_REGISTER + register(f.pointer.unwrap_or(4) & 15, self.wide));
                signed(&mut b, d as i64)
            }
        }
        b
    }
}

/// Number of a vector register.
fn vector(n: u8, wide: bool) -> u8 {
    match n {
        n if !wide => 21 + (n & 7),
        0..16 => 17 + n,
        n => 67 + n - 16,
    }
}

/// Parameters first and in order, also those that only the prototype has.
fn locals(f: &Function) -> Vec<Local> {
    let mut all: Vec<Local> = f.locals.iter().filter(|l| !l.name.is_empty()).cloned().collect();
    for (i, (name, ty)) in (0..).zip(f.proto.iter().flat_map(|p| &p.params)) {
        if !all.iter().any(|l| l.param == Some(i) || !name.is_empty() && l.name == *name) {
            all.push(Local { name: name.clone(), ty: ty.clone(), param: Some(i), places: vec![] })
        }
    }
    all.sort_by_key(|l| l.param.unwrap_or(u32::MAX));
    all
}

/// The program that makes the table of lines.
fn line_table(file: &str, functions: &[(u64, &Function)], origins: &BTreeMap<u64, Vec<(u32, u32)>>, w: u8) -> Vec<u8> {
    // instructions of any length, every row starts a statement, and the lengths of the usual steps
    let mut head = vec![1, 1, 1, -3i8 as u8, 12, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, 0];
    head.extend(file.bytes().filter(|b| *b != 0));
    // no folder, time or length, and no further file
    head.extend([0, 0, 0, 0, 0]);
    let mut b = vec![];
    for (at, f) in functions {
        let Some(places) = origins.get(at) else { continue };
        b.extend([0, 1 + w, 2]);
        b.extend(&at.to_le_bytes()[..w as usize]);
        let (mut place, mut line) = (0, 1);
        for (p, l) in places {
            b.push(2);
            long(&mut b, (p - place) as u64);
            b.push(3);
            signed(&mut b, *l as i64 - line as i64);
            b.push(1);
            (place, line) = (*p, *l)
        }
        b.push(2);
        long(&mut b, (f.size - place) as u64);
        b.extend([0, 1, 1])
    }
    let len = (2 + 4 + head.len() + b.len()) as u32;
    [&len.to_le_bytes()[..], &VERSION.to_le_bytes(), &(head.len() as u32).to_le_bytes(), &head, &b].concat()
}

/// Whether the first unit was made here.
pub fn is_own(info: &[u8]) -> bool {
    info.get(HEAD).is_some_and(|n| *n == 1) && info[HEAD + 1..].starts_with(PRODUCER.as_bytes())
}

/// Names and contents of the sections, none if nothing is known but names. `framed` has the functions
/// whose caller the unwind data finds.
pub fn write(names: &Names, stem: &str, wide: bool, framed: &BTreeSet<u64>) -> Vec<(&'static str, Vec<u8>)> {
    let is_known = |f: &Function| f.proto.is_some() || !f.locals.is_empty() || !f.lines.is_empty();
    let functions = names.functions.iter().filter(|(_, f)| f.size > 0 && !f.name.is_empty() && is_known(f));
    let functions: Vec<(u64, &Function)> = functions.map(|(at, f)| (*at, f)).collect();
    let data = names.data.iter().filter(|(_, d)| !d.name.is_empty());
    let data: Vec<(u64, &str, &Type)> = data.filter_map(|(at, d)| Some((*at, &d.name[..], d.ty.as_ref()?))).collect();
    if functions.is_empty() && data.is_empty() {
        return vec![];
    }
    let origins = lines::of(names).places;
    let file = lines::file(stem);
    let look = names.types.look();
    let mut o = Out {
        wide,
        look,
        info: vec![0; HEAD],
        shapes: BTreeMap::new(),
        locations: vec![],
        types: vec![],
        numbers: BTreeMap::new(),
        open: vec![],
    };
    let mut unit = vec![
        (AT_PRODUCER, Value::Text(PRODUCER)),
        (AT_LANGUAGE, Value::Byte(C99)),
        (AT_NAME, Value::Text(if origins.is_empty() { stem } else { &file })),
        (AT_LOW, Value::Address(0)),
    ];
    if !functions.is_empty() {
        unit.push((AT_RANGES, Value::Offset(0)))
    }
    if !origins.is_empty() {
        unit.push((AT_LINES, Value::Offset(0)))
    }
    o.entry(UNIT, true, unit);
    let hidden = inlined(&names.types);
    for name in names.types.all.keys().filter(|n| !hidden.contains(*n)) {
        o.number(Kind::Named(name.clone()));
    }
    functions.iter().for_each(|(at, f)| o.function(*at, f, framed.contains(at)));
    for (at, name, ty) in &data {
        let ty = o.ty(ty, 0);
        let place = [vec![ADDRESS], o.address(*at)].concat();
        let known = [(AT_EXTERNAL, Value::Yes), (AT_LOCATION, Value::Place(place))];
        o.entry(VARIABLE, false, named(name).into_iter().chain(typed(ty)).chain(known).collect())
    }
    // a definition can need further types
    let mut places = vec![];
    while let Some(k) = o.types.get(places.len()).cloned() {
        places.push(o.info.len() as u32);
        o.definition(k, &hidden)
    }
    o.end();
    for (field, ty) in std::mem::take(&mut o.open) {
        o.info[field..field + 4].copy_from_slice(&places[ty].to_le_bytes())
    }
    let len = o.info.len() as u32 - 4;
    o.info[..4].copy_from_slice(&len.to_le_bytes());
    o.info[4..6].copy_from_slice(&VERSION.to_le_bytes());
    o.info[HEAD - 1] = o.word();

    let mut shapes: Vec<_> = o.shapes.iter().map(|(shape, number)| (*number, shape)).collect();
    shapes.sort();
    let mut abbreviations = vec![];
    for (number, (tag, has_children, parts)) in shapes {
        long(&mut abbreviations, number);
        long(&mut abbreviations, *tag as u64);
        abbreviations.push(*has_children as u8);
        for (name, form) in parts {
            long(&mut abbreviations, *name as u64);
            long(&mut abbreviations, *form as u64)
        }
        abbreviations.extend([0, 0])
    }
    abbreviations.push(0);

    let pairs = |to_end: bool| -> Vec<u8> {
        let one = |(at, f): &(u64, &Function)| {
            let second = if to_end { at + f.size as u64 } else { f.size as u64 };
            [o.address(*at), o.address(second)].concat()
        };
        functions.iter().flat_map(one).chain(vec![0; 2 * o.word() as usize]).collect()
    };
    // the rows of the last table begin at a multiple of their size
    let head = [&2u16.to_le_bytes()[..], &[0, 0, 0, 0, o.word(), 0]].concat();
    let filled = (4 + head.len()).next_multiple_of(2 * o.word() as usize);
    let mut by_address = vec![0; filled];
    by_address[4..4 + head.len()].copy_from_slice(&head);
    by_address.extend(pairs(false));
    let len = by_address.len() as u32 - 4;
    by_address[..4].copy_from_slice(&len.to_le_bytes());

    let mut all = vec![(SECTIONS[0], o.info.clone()), (SECTIONS[1], abbreviations)];
    if !origins.is_empty() {
        all.push((SECTIONS[2], line_table(&file, &functions, &origins, o.word())))
    }
    if !functions.is_empty() {
        all.extend([(SECTIONS[3], o.locations.clone()), (SECTIONS[4], pairs(true)), (SECTIONS[5], by_address)])
    }
    all.retain(|s| !s.1.is_empty());
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Conv, Proto, Types};
    use crate::Data;

    struct Reader<'a> {
        b: &'a [u8],
        at: usize,
    }

    impl Reader<'_> {
        fn num(&mut self, n: usize) -> u64 {
            let mut v = [0; 8];
            v[..n].copy_from_slice(&self.b[self.at..self.at + n]);
            self.at += n;
            u64::from_le_bytes(v)
        }

        fn long(&mut self, is_signed: bool) -> i64 {
            let (mut v, mut shift) = (0, 0);
            loop {
                let b = self.num(1) as i64;
                v |= (b & 0x7f) << shift;
                shift += 7;
                if b & 0x80 == 0 {
                    return if is_signed && b & 0x40 != 0 { v | -1 << shift } else { v };
                }
            }
        }

        fn text(&mut self) -> String {
            let len = self.b[self.at..].iter().position(|b| *b == 0).unwrap();
            self.at += len + 1;
            String::from_utf8(self.b[self.at - len - 1..self.at - 1].to_vec()).unwrap()
        }
    }

    #[derive(Debug, Default)]
    struct Item {
        depth: usize,
        tag: u16,
        name: String,
        numbers: BTreeMap<u16, i64>,
        place: Vec<u8>,
    }

    type Parts = Vec<(&'static str, Vec<u8>)>;

    fn part<'a>(all: &'a Parts, name: &str) -> &'a [u8] {
        all.iter().find(|p| p.0 == name).map_or(&[], |p| &p.1[..])
    }

    /// All entries by their place, read with the table of their shapes.
    fn items(all: &Parts, wide: bool) -> BTreeMap<i64, Item> {
        let mut shapes = BTreeMap::new();
        let mut r = Reader { b: part(all, ".debug_abbrev"), at: 0 };
        loop {
            let number = r.long(false);
            if number == 0 {
                break;
            }
            let (tag, has_children, mut parts) = (r.long(false) as u16, r.num(1) == 1, vec![]);
            loop {
                match (r.long(false) as u16, r.long(false)) {
                    (0, 0) => break,
                    p => parts.push(p),
                }
            }
            shapes.insert(number, (tag, has_children, parts));
        }
        assert_eq!(r.at, r.b.len());

        let b = part(all, ".debug_info");
        assert!(is_own(b) && !is_own(&b[1..]) && !is_own(&[]));
        let mut r = Reader { b, at: 0 };
        let word = if wide { 8 } else { 4 };
        assert_eq!((r.num(4) as usize, r.num(2), r.num(4), r.num(1)), (b.len() - 4, 4, 0, word as u64));
        let (mut out, mut depth) = (BTreeMap::new(), 0);
        while r.at < b.len() {
            let at = r.at as i64;
            let number = r.long(false);
            if number == 0 {
                depth -= 1;
                continue;
            }
            let (tag, has_children, parts) = &shapes[&number];
            let mut item = Item { depth, tag: *tag, ..Item::default() };
            for (name, form) in parts {
                let number = match form {
                    0x01 => r.num(word) as i64,
                    0x06 | 0x13 | 0x17 => r.num(4) as i64,
                    0x08 => {
                        let text = r.text();
                        if *name == AT_NAME {
                            item.name = text
                        }
                        0
                    }
                    0x0b => r.num(1) as i64,
                    0x0d | 0x0f => r.long(*form == 0x0d),
                    0x18 => {
                        let len = r.long(false);
                        item.place = (0..len).map(|_| r.num(1) as u8).collect();
                        len
                    }
                    0x19 => 1,
                    form => panic!("form {form:#x}"),
                };
                item.numbers.insert(*name, number);
            }
            depth += *has_children as usize;
            out.insert(at, item);
        }
        assert_eq!(depth, 0);
        out
    }

    fn int() -> Type {
        Type::Int { bytes: 4, signed: true }
    }

    fn pointer(t: Type) -> Type {
        Type::Pointer(Box::new(t))
    }

    fn known() -> Names {
        let mut types = Types::new(8, false);
        let field = |name: &str, at, ty, bits| Field { name: name.into(), at, ty, bits };
        let name = |n: &str| Type::Named(n.into());
        let node = vec![
            field("next", 0, pointer(name("node")), None),
            field("low", 8, int(), Some((0, 3))),
            field("high", 8, int(), Some((3, 29))),
            field("", 16, name("inside"), None),
        ];
        let inside =
            vec![field("real", 0, Type::Float(8), None), field("bytes", 0, Type::Array(int().into(), 2), None)];
        types.all.insert("node".into(), Def::Struct { size: 24, fields: node, union: false });
        types.all.insert("inside".into(), Def::Struct { size: 8, fields: inside, union: true });
        types
            .all
            .insert("color".into(), Def::Enum { base: int(), values: vec![("RED".into(), -1), ("BLUE".into(), 300)] });

        let params =
            vec![("first".to_string(), pointer(name("node"))), ("rest".to_string(), Type::Array(int().into(), 4))];
        let proto = Proto { conv: Conv::Plain, ret: int(), params, more: true, returns: true };
        let local = |name: &str, ty, param, places| Local { name: name.into(), ty, param, places };
        let locals = vec![
            local("sum", name("color"), None, vec![(4, 90, At::Reg(3)), (90, 100, At::Vec(15))]),
            local("own", Type::Unknown(12), None, vec![(0, 100, At::Frame(16))]),
            local("first", pointer(name("node")), Some(0), vec![(0, 1, At::Reg(7))]),
        ];
        let lines = vec![(5, 0x9000), (9, 0x9040), (40, 0x9010)];
        let new = Function {
            name: "new".into(),
            proto: Some(proto),
            size: 100,
            locals,
            frame: 0x28,
            lines,
            ..Function::default()
        };
        let mut names = Names { types, ..Names::default() };
        names.functions.insert(0x5000, new);
        names.functions.insert(0x1000, Function { name: "only a name".into(), size: 9, ..Function::default() });
        let table = Data {
            name: "table".into(),
            ty: Some(Type::Array(Type::Const(name("color").into()).into(), 2)),
            ..Data::default()
        };
        names.data.insert(0x7000, table);
        names
    }

    #[test]
    fn functions_variables_and_types_refer_to_each_other() {
        for wide in [true, false] {
            let all = write(&known(), "a.new", wide, &[0x5000].into());
            let items = items(&all, wide);
            let find = |name: &str| items.values().find(|i| i.name == name).unwrap_or_else(|| panic!("{name}"));
            let to = |i: &Item| i.numbers.get(&AT_TYPE).map(|t| &items[t]);
            for i in items.values().filter(|i| i.numbers.contains_key(&AT_TYPE)) {
                let kinds = [ARRAY, ENUMERATION, POINTER, STRUCTURE, SUBROUTINE, TYPEDEF, UNION, BASE, CONST];
                assert!(to(i).is_some_and(|t| t.depth == 1 && kinds.contains(&t.tag)), "{i:?}")
            }
            assert_eq!(items.values().next().unwrap().name, "a.new.lst");
            assert!(items.values().all(|i| i.name != "only a name" && i.name != "inside"));

            let new = find("new");
            assert_eq!((new.numbers[&AT_LOW], new.numbers[&AT_HIGH], &to(new).unwrap().name[..]), (0x5000, 100, "int"));
            assert_eq!(new.place, [CALLER]);
            let parts: Vec<(u16, &str)> =
                items.values().filter(|i| i.depth == 2 && i.tag != MEMBER).map(|i| (i.tag, &i.name[..])).collect();
            let own = [
                (PARAMETER, "first"),
                (PARAMETER, "rest"),
                (MORE_PARAMETERS, ""),
                (VARIABLE, "sum"),
                (VARIABLE, "own"),
            ];
            assert_eq!(parts[..5], own);
            // an array is handed over as a pointer, and nothing is known about its place
            let rest = find("rest");
            assert_eq!((to(rest).unwrap().tag, rest.numbers.get(&AT_LOCATION)), (POINTER, None));
            let node = find("node");
            assert_eq!((node.tag, to(to(find("first")).unwrap()).unwrap().name.as_str()), (STRUCTURE, "node"));
            assert_eq!((find("high").numbers[&AT_BIT], find("high").numbers[&AT_BIT_SIZE]), (8 * 8 + 3, 29));
            let unnamed = items.values().find(|i| i.tag == MEMBER && i.name.is_empty()).unwrap();
            assert_eq!((unnamed.numbers[&AT_MEMBER], to(unnamed).unwrap().tag), (16, UNION));
            assert_eq!(["RED", "BLUE"].map(|n| find(n).numbers[&AT_VALUE]), [-1, 300]);

            // the frame begins below the address to return to
            let word = if wide { 8 } else { 4 };
            let own = 16 - 0x28 - word;
            assert_eq!(find("own").place, [IN_FRAME, own as u8 & 0x7f]);
            let table = [vec![ADDRESS], super::super::file::number(0x7000, wide)].concat();
            assert_eq!(find("table").place, table);

            // without unwind data the place depends on the stack pointer, or on the register that keeps it
            for (pointer, base) in [(None, if wide { 7 } else { 4 }), (Some(5), if wide { 6 } else { 5 })] {
                let mut names = known();
                names.functions.get_mut(&0x5000).unwrap().pointer = pointer;
                let items = self::items(&write(&names, "a", wide, &BTreeSet::new()), wide);
                let own = items.values().find(|i| i.name == "own").unwrap();
                assert_eq!(own.place, [NEAR_REGISTER + base, 16])
            }
        }
    }

    #[test]
    fn a_variable_that_moves_has_a_list_of_places() {
        let all = write(&known(), "a", true, &BTreeSet::new());
        let items = items(&all, true);
        let at = items.values().find(|i| i.name == "sum").unwrap().numbers[&AT_LOCATION];
        let mut r = Reader { b: part(&all, ".debug_loc"), at: at as usize };
        let mut rows = vec![];
        loop {
            let (from, to) = (r.num(8), r.num(8));
            if (from, to) == (0, 0) {
                break;
            }
            let len = r.num(2);
            rows.push((from, to, (0..len).map(|_| r.num(1) as u8).collect::<Vec<u8>>()))
        }
        // rbx, and the last register of the first sixteen vectors
        assert_eq!(rows, [(0x5004, 0x505a, vec![0x53]), (0x505a, 0x5064, vec![0x90, 32])]);
        let mut r = Reader { b: part(&all, ".debug_ranges"), at: 0 };
        assert_eq!([(); 4].map(|_| r.num(8)), [0x5000, 0x5064, 0, 0]);
        let ranges = part(&all, ".debug_aranges");
        let mut r = Reader { b: ranges, at: 16 };
        assert_eq!((ranges.len(), [(); 4].map(|_| r.num(8))), (48, [0x5000, 100, 0, 0]))
    }

    #[test]
    fn lines_are_those_of_the_text() {
        let names = known();
        for wide in [true, false] {
            let all = write(&names, "a", wide, &BTreeSet::new());
            let b = part(&all, ".debug_line");
            let mut r = Reader { b, at: 0 };
            assert_eq!((r.num(4) as usize, r.num(2)), (b.len() - 4, 4));
            let head = r.num(4) as usize;
            let start = r.at + head;
            r.at += 6 + 12 + 1;
            assert_eq!(r.text(), "a.lst");
            r.at = start;
            let (mut at, mut line, mut rows, mut is_open) = (0, 1, vec![], true);
            while is_open {
                match r.num(1) {
                    0 => {
                        let len = r.num(1) as usize;
                        match r.num(1) {
                            1 => is_open = false,
                            2 => at = r.num(len - 1),
                            step => panic!("step {step}"),
                        }
                    }
                    1 => rows.push((at, line)),
                    2 => at += r.long(false) as u64,
                    3 => line += r.long(true),
                    step => panic!("step {step}"),
                }
            }
            assert_eq!((r.at, at), (b.len(), 0x5064));
            let text = lines::of(&names).text;
            let shown = rows.iter().map(|(at, line)| (*at, text.lines().nth(*line as usize - 1).unwrap().trim()));
            let want = [
                (0x5000, "0x5000  new"),
                (0x5005, "0x5005  from 0x9000"),
                (0x5009, "0x5009  from 0x9040"),
                (0x5028, "0x5028  from 0x9010"),
            ];
            assert_eq!(shown.collect::<Vec<_>>(), want)
        }
    }

    #[test]
    fn names_alone_need_nothing() {
        let mut names = Names::default();
        names.functions.insert(0x1000, Function { name: "f".into(), size: 9, ..Function::default() });
        assert!(write(&names, "a", true, &BTreeSet::new()).is_empty())
    }
}
