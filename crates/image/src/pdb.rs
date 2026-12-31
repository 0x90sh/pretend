//! Writes symbol files for Windows programs: functions with prototypes, parameters and variables,
//! global data, all types, and the original instructions behind new code as lines of a text.

mod source;
mod tpi;

use crate::decl::inlined;
use crate::types::{Conv, Def, Proto, Type, Types};
use crate::{lines, msf, At, Function, Local, Names};
use std::collections::BTreeMap;
use tpi::{number, Records, Tpi};

/// What a symbol file says about its program.
pub struct Program<'a> {
    pub wide: bool,
    pub base: u64,
    pub guid: [u8; 16],
    pub age: u32,
    pub time: u32,
    /// The section headers as they are in the file, 40 bytes each.
    pub sections: &'a [u8],
    pub name: &'a str,
}

const S_END: u16 = 0x0006;
const S_FRAMEPROC: u16 = 0x1012;
const S_OBJNAME: u16 = 0x1101;
const S_CONSTANT: u16 = 0x1107;
const S_UDT: u16 = 0x1108;
const S_GDATA32: u16 = 0x110d;
const S_PUB32: u16 = 0x110e;
const S_GPROC32: u16 = 0x1110;
const S_REGREL32: u16 = 0x1111;
const S_PROCREF: u16 = 0x1125;
const S_COMPILE3: u16 = 0x113c;
const S_LOCAL: u16 = 0x113e;
const S_DEFRANGE_REGISTER: u16 = 0x1141;
const S_DEFRANGE_FRAMEPOINTER_REL: u16 = 0x1142;
const S_DEFRANGE_REGISTER_REL: u16 = 0x1145;
/// Longest range that one record can describe.
const RANGE: u32 = 0xf000;
const LONGEST_NAME: usize = 4000;
/// Place of the first name in a table of strings, behind the empty one.
const FIRST_STRING: u32 = 1;

const INFO: usize = 1;
const TPI: usize = 2;
const DBI: usize = 3;
const IPI: usize = 4;
const GLOBALS: usize = 5;
const PUBLICS: usize = 6;
const RECORDS: usize = 7;
const MODULE: usize = 8;
const SECTIONS: usize = 9;
const STRINGS: usize = 10;
const TPI_HASH: usize = 11;
const IPI_HASH: usize = 12;

/// The hash for names in all tables of a symbol file.
fn hash_text(b: &[u8]) -> u32 {
    let (whole, rest) = b.as_chunks::<4>();
    let mut h = whole.iter().fold(0, |h, w| h ^ u32::from_le_bytes(*w));
    let (pairs, last) = rest.as_chunks::<2>();
    pairs.iter().for_each(|w| h ^= u16::from_le_bytes(*w) as u32);
    last.iter().for_each(|b| h ^= *b as u32);
    h |= 0x2020_2020;
    h ^= h >> 11;
    h ^ h >> 16
}

fn name_bytes(n: &str) -> Vec<u8> {
    let mut end = n.len().min(LONGEST_NAME);
    while !n.is_char_boundary(end) {
        end -= 1
    }
    let mut b: Vec<u8> = n[..end].bytes().filter(|b| *b != 0).collect();
    b.push(0);
    b
}

fn low(n: usize) -> [u8; 2] {
    (n.min(0xffff) as u16).to_le_bytes()
}

#[derive(Default)]
struct Out(Vec<u8>);

impl Out {
    fn half(&mut self, v: u16) -> &mut Out {
        self.0.extend(v.to_le_bytes());
        self
    }

    fn word(&mut self, v: u32) -> &mut Out {
        self.0.extend(v.to_le_bytes());
        self
    }

    fn bytes(&mut self, b: &[u8]) -> &mut Out {
        self.0.extend(b);
        self
    }

    fn align(&mut self) {
        self.0.resize(self.0.len().next_multiple_of(4), 0)
    }

    /// Adds a symbol and returns where it is.
    fn symbol(&mut self, kind: u16, fill: impl FnOnce(&mut Out)) -> u32 {
        let at = self.0.len();
        self.half(0).half(kind);
        fill(self);
        self.align();
        let n = (self.0.len() - at - 2) as u16;
        self.0[at..at + 2].copy_from_slice(&n.to_le_bytes());
        at as u32
    }

    fn set(&mut self, at: u32, v: u32) {
        self.0[at as usize..][..4].copy_from_slice(&v.to_le_bytes())
    }
}

struct Section {
    from: u32,
    size: u32,
    flags: u32,
}

fn sections(headers: &[u8]) -> Vec<Section> {
    let word = |h: &[u8; 40], at: usize| u32::from_le_bytes(h[at..at + 4].try_into().unwrap());
    let one = |h| Section { from: word(h, 12), size: word(h, 8).max(word(h, 16)), flags: word(h, 36) };
    headers.as_chunks::<40>().0.iter().map(one).collect()
}

/// `public` are further addresses with a name and nothing else, such as jumps to functions that moved.
pub fn write(p: &Program, names: &Names, public: &[(u64, String)]) -> Result<Vec<u8>, String> {
    let sections = sections(p.sections);
    let place = |at: u64| -> Option<(u16, u32)> {
        let rva = u32::try_from(at.checked_sub(p.base)?).ok()?;
        let i = sections.iter().position(|s| rva >= s.from && rva - s.from < s.size)?;
        Some((i as u16 + 1, rva - sections[i].from))
    };
    let types = &names.types;
    let mut tpi = Tpi::new(types.look());
    let hidden = inlined(types);
    for name in types.all.keys().filter(|n| !hidden.contains(*n)) {
        tpi.index(&Type::Named(name.clone()), true);
    }

    let mut publics: BTreeMap<(u16, u32, String), bool> = BTreeMap::new();
    let mut records = Out::default();
    let mut globals: Vec<(String, u32)> = vec![];
    let mut module = Out::default();
    module.word(4);
    let stem = p.name.rsplit_once('.').map_or(p.name, |n| n.0);
    let object = format!("{stem}.obj");
    let origins = lines::of(names).places;
    let source = (!origins.is_empty()).then(|| lines::file(stem));
    let source = source.as_deref();
    let mut lines = Out::default();
    if source.is_some() {
        source::files(&mut lines)
    }
    module.symbol(S_OBJNAME, |o| {
        o.word(0).bytes(&name_bytes(&object));
    });
    module.symbol(S_COMPILE3, |o| {
        o.word(0).half(if p.wide { 0xd0 } else { 7 });
        [0, 1, 0, 0, 0, 1, 0, 0].iter().for_each(|v| {
            o.half(*v);
        });
        o.bytes(b"Pretend\0");
    });
    for (at, f) in &names.functions {
        let places = origins.get(at);
        let Some(at) = place(*at).filter(|_| !f.name.is_empty()) else {
            continue;
        };
        if let Some(l) = places {
            source::lines(&mut lines, at, f.size, l)
        }
        publics.insert((at.0, at.1, f.name.clone()), true);
        let from = procedure(&mut module, &mut tpi, types, p.wide, at, f);
        let r = records.symbol(S_PROCREF, |o| {
            o.word(0).word(from).half(1).bytes(&name_bytes(&f.name));
        });
        globals.push((f.name.clone(), r))
    }
    for (at, d) in &names.data {
        let Some(at) = place(*at).filter(|_| !d.name.is_empty()) else {
            continue;
        };
        publics.insert((at.0, at.1, d.name.clone()), false);
        if let Some(t) = &d.ty {
            let t = tpi.index(t, true);
            let r = records.symbol(S_GDATA32, |o| {
                o.word(t).word(at.1).half(at.0).bytes(&name_bytes(&d.name));
            });
            globals.push((d.name.clone(), r))
        }
    }
    for (at, name) in public {
        if let Some((s, o)) = place(*at) {
            publics.entry((s, o, name.clone())).or_insert(sections[s as usize - 1].flags >> 29 & 1 != 0);
        }
    }
    tpi.complete();
    for name in std::mem::take(&mut tpi.used) {
        let t = tpi.index(&Type::Named(name.clone()), true);
        let r = records.symbol(S_UDT, |o| {
            o.word(t).bytes(&name_bytes(&name));
        });
        if let Some(Def::Enum { values, .. }) = types.find(&name) {
            for (n, v) in values {
                let r = records.symbol(S_CONSTANT, |o| {
                    o.word(t);
                    number(&mut o.0, *v as i128);
                    o.bytes(&name_bytes(n));
                });
                globals.push((n.clone(), r))
            }
        }
        globals.push((name, r))
    }
    let mut named = vec![];
    let mut map = Out::default();
    // the keys are sorted by section and place, as the map of addresses has to be
    for ((section, at, name), code) in &publics {
        let r = records.symbol(S_PUB32, |o| {
            o.word(if *code { 2 } else { 0 }).word(*at).half(*section).bytes(&name_bytes(name));
        });
        map.word(r);
        named.push((name.clone(), r))
    }

    let mut streams = vec![vec![]; 13];
    (streams[TPI], streams[TPI_HASH]) = tpi.records.streams(TPI_HASH as u16);
    (streams[IPI], streams[IPI_HASH]) = Records::default().streams(IPI_HASH as u16);
    streams[GLOBALS] = table(globals);
    let table = table(named);
    let mut o = Out::default();
    o.word(table.len() as u32).word(map.0.len() as u32);
    [0; 5].iter().for_each(|v| {
        o.word(*v);
    });
    o.bytes(&table).bytes(&map.0);
    streams[PUBLICS] = o.0;
    streams[RECORDS] = records.0;
    streams[DBI] = modules(p, &sections, module.0.len(), lines.0.len(), &object, source);
    module.bytes(&lines.0).word(0);
    streams[MODULE] = module.0;
    streams[SECTIONS] = p.sections[..sections.len() * 40].to_vec();
    streams[STRINGS] = strings(source);
    streams[INFO] = info(p);
    msf::write(&streams)
}

/// The identity of the file and the number of the stream with strings.
fn info(p: &Program) -> Vec<u8> {
    const NAME: &[u8] = b"/names\0";
    let mut o = Out::default();
    o.word(20000404).word(p.time).word(p.age).bytes(&p.guid);
    o.word(NAME.len() as u32).bytes(NAME);
    let slots = 8;
    let slot = (hash_text(&NAME[..NAME.len() - 1]) as u16) as u32 % slots;
    o.word(1).word(slots).word(1).word(1 << slot).word(0).word(0).word(STRINGS as u32);
    // no more flags than the version of the type records
    o.word(0).word(20140508);
    o.0
}

/// A table of strings, which are found by their hash.
fn strings(name: Option<&str>) -> Vec<u8> {
    let name = name.map_or(vec![], name_bytes);
    let mut o = Out::default();
    o.word(0xeffe_effe).word(1).word(FIRST_STRING + name.len() as u32).bytes(&[0]).bytes(&name);
    match name.split_last() {
        Some((_, text)) => {
            let odd = hash_text(text) % 2;
            o.word(2).word(FIRST_STRING * (1 - odd)).word(FIRST_STRING * odd).word(1);
        }
        None => {
            o.word(1).word(0).word(0);
        }
    }
    o.0
}

fn modules(
    p: &Program,
    sections: &[Section],
    symbols: usize,
    lines: usize,
    object: &str,
    source: Option<&str>,
) -> Vec<u8> {
    let count = source.is_some() as u16;
    let mut list = Out::default();
    let contribution = |o: &mut Out, i: usize, s: &Section| {
        o.half(i as u16 + 1).half(0).word(0).word(s.size).word(s.flags).half(0).half(0).word(0).word(0);
    };
    list.word(0);
    let code = sections.iter().position(|s| s.flags >> 29 & 1 != 0).unwrap_or(0);
    match sections.get(code) {
        Some(s) => contribution(&mut list, code, s),
        None => {
            list.bytes(&[0; 28]);
        }
    }
    list.half(0).half(MODULE as u16).word(symbols as u32).word(0).word(lines as u32).half(count).half(0);
    list.word(0).word(0).word(0);
    list.bytes(&name_bytes(object)).bytes(&name_bytes(object));
    list.align();

    let mut parts = Out::default();
    parts.word(0xeffe_0000 + 19970605);
    sections.iter().enumerate().for_each(|(i, s)| contribution(&mut parts, i, s));

    let mut map = Out::default();
    map.half(sections.len() as u16 + 1).half(sections.len() as u16 + 1);
    for (i, s) in sections.iter().enumerate() {
        let flags = 0x108 | (s.flags >> 30 & 1) as u16 | (s.flags >> 31 << 1) as u16 | (s.flags >> 29 & 1) as u16 * 4;
        map.half(flags).half(0).half(0).half(i as u16 + 1).half(0xffff).half(0xffff).word(0).word(s.size);
    }
    map.half(0x208).half(0).half(0).half(sections.len() as u16 + 1).half(0xffff).half(0xffff).word(0).word(u32::MAX);

    let mut files = Out::default();
    files.half(1).half(count).half(0).half(count);
    if let Some(name) = source {
        files.word(0).bytes(&name_bytes(name));
        files.align()
    }
    let edit = strings(None);
    let mut extra = Out::default();
    for k in 0..11 {
        extra.half(if k == 5 { SECTIONS as u16 } else { 0xffff });
    }

    let mut o = Out::default();
    o.word(u32::MAX).word(19990903).word(p.age).half(GLOBALS as u16).half(0x8e00).half(PUBLICS as u16).half(0);
    o.half(RECORDS as u16).half(0);
    for n in [list.0.len(), parts.0.len(), map.0.len(), files.0.len(), 0, 0, extra.0.len(), edit.len()] {
        o.word(n as u32);
    }
    o.half(0).half(if p.wide { 0x8664 } else { 0x14c }).word(0);
    for part in [&list.0, &parts.0, &map.0, &files.0, &edit, &extra.0] {
        o.bytes(part);
    }
    o.0
}

/// The table that finds symbols by name.
fn table(list: Vec<(String, u32)>) -> Vec<u8> {
    const SLOTS: usize = 4096;
    let mut slots: Vec<Vec<(String, u32)>> = vec![vec![]; SLOTS];
    for (n, at) in list {
        let n = name_bytes(&n);
        let n = &n[..n.len() - 1];
        slots[hash_text(n) as usize % SLOTS].push((String::from_utf8_lossy(n).into_owned(), at))
    }
    let (mut records, mut bits, mut first) = (Out::default(), [0u32; SLOTS / 32 + 1], Out::default());
    for (i, s) in slots.iter_mut().enumerate().filter(|s| !s.1.is_empty()) {
        bits[i / 32] |= 1 << (i % 32);
        // the offset counts records of 12 bytes, the size they have in the memory of the reader
        first.word(records.0.len() as u32 / 8 * 12);
        s.sort_by_cached_key(|(n, at)| (n.len(), n.to_ascii_lowercase(), *at));
        for (_, at) in s {
            records.word(*at + 1).word(1);
        }
    }
    let mut o = Out::default();
    o.word(u32::MAX).word(0xeffe_0000 + 19990810).word(records.0.len() as u32);
    o.word((bits.len() * 4 + first.0.len()) as u32).bytes(&records.0);
    bits.iter().for_each(|b| {
        o.word(*b);
    });
    o.bytes(&first.0);
    o.0
}

fn procedure(o: &mut Out, tpi: &mut Tpi, types: &Types, wide: bool, at: (u16, u32), f: &Function) -> u32 {
    let ty = match &f.proto {
        Some(p) => tpi.index(&Type::Function(Box::new(p.clone())), true),
        None => tpi::NONE,
    };
    let locals = locals(f, types, wide);
    let base = register(f.pointer.unwrap_or(4), if wide { 8 } else { 4 }, wide);
    // debuggers do not show both kinds of variables in one function
    let ranges = locals.iter().any(|l| whole(l, f.size).is_none());
    let never = f.proto.as_ref().is_some_and(|p| !p.returns);
    let from = o.symbol(S_GPROC32, |o| {
        o.word(0).word(0).word(0).word(f.size).word(0).word(f.size).word(ty).word(at.1).half(at.0);
        o.bytes(&[(never as u8) << 3 | (ranges as u8) << 7]).bytes(&name_bytes(&f.name));
    });
    o.symbol(S_FRAMEPROC, |o| {
        // the register that variables and parameters are relative to, only these have a number here
        let kind = match (wide, f.pointer) {
            (true, None) => 1,
            (_, Some(5)) => 2,
            (true, Some(13)) | (false, Some(3)) => 3,
            _ => 0,
        };
        o.word(f.frame).word(0).word(0).word(0).word(0).half(0).word(kind << 14 | kind << 16);
    });
    for l in &locals {
        let t = tpi.index(&l.ty, true);
        if let Some(d) = whole(l, f.size).filter(|_| !ranges) {
            o.symbol(S_REGREL32, |o| {
                o.word(d as u32).word(t).half(base).bytes(&name_bytes(&l.name));
            });
            continue;
        }
        let gone = l.places.is_empty();
        o.symbol(S_LOCAL, |o| {
            o.word(t).half(l.param.is_some() as u16 | (gone as u16) << 8).bytes(&name_bytes(&l.name));
        });
        let size = types.size(&l.ty).unwrap_or(8);
        for &(a, b, place) in &l.places {
            let b = b.min(f.size.max(1));
            for a in (a..b).step_by(RANGE as usize) {
                let range = |o: &mut Out| {
                    o.word(at.1 + a).half(at.0).half((b - a).min(RANGE) as u16);
                };
                match place {
                    At::Frame(d) if wide && f.pointer.is_none() => {
                        o.symbol(S_DEFRANGE_FRAMEPOINTER_REL, |o| range(o.word(d as u32)))
                    }
                    At::Frame(d) => o.symbol(S_DEFRANGE_REGISTER_REL, |o| range(o.half(base).half(0).word(d as u32))),
                    At::Reg(n) => o.symbol(S_DEFRANGE_REGISTER, |o| range(o.half(register(n, size, wide)).half(0))),
                    At::Vec(n) => o.symbol(S_DEFRANGE_REGISTER, |o| range(o.half(vector(n)).half(0))),
                };
            }
        }
    }
    let end = o.symbol(S_END, |_| {});
    o.set(from + 8, end);
    from
}

/// The place on the stack that a variable has nearly all the time, which every reader understands.
fn whole(l: &Local, size: u32) -> Option<i32> {
    match l.places[..] {
        [(a, b, At::Frame(d))] if (b.saturating_sub(a)) as u64 * 8 >= size as u64 * 6 && size > 1 => Some(d),
        _ => None,
    }
}

/// Parameters first and in order, also those of the prototype that nothing is known about.
fn locals(f: &Function, types: &Types, wide: bool) -> Vec<Local> {
    let mut v: Vec<Local> = f.locals.clone();
    if let Some(p) = &f.proto {
        let entry = entry(p, types, wide);
        for (i, (name, ty)) in p.params.iter().enumerate() {
            if name.is_empty() || v.iter().any(|l| l.param == Some(i as u32) || l.name == *name) {
                continue;
            }
            // true at the first instruction, where no other register has the stack pointer yet
            let known = entry[i].filter(|at| f.pointer.is_none() || !matches!(at, At::Frame(_)));
            let places = known.map(|at| (0, 1, at)).into_iter().collect();
            v.push(Local { name: name.clone(), ty: ty.clone(), param: Some(i as u32), places })
        }
    }
    v.retain(|l| !l.name.is_empty());
    v.sort_by_key(|l| l.param.map_or(u32::MAX, |p| p));
    v
}

/// Where the parameters are when the function starts.
fn entry(p: &Proto, types: &Types, wide: bool) -> Vec<Option<At>> {
    let size = |t: &Type| types.size(t).unwrap_or(0);
    let is_struct =
        |t: &Type| matches!(types.plain(t), Type::Named(n) if matches!(types.find(n), Some(Def::Struct { .. })));
    let hidden = is_struct(&p.ret) && !matches!(size(&p.ret), 1 | 2 | 4 | 8);
    let mut regs = match p.conv {
        _ if wide => vec![],
        Conv::Fastcall => vec![2, 1],
        Conv::Thiscall => vec![1],
        _ => vec![],
    };
    let mut stack: i32 = if hidden { 8 } else { 4 };
    let one = |(i, (_, t)): (usize, &(String, Type))| {
        if wide {
            let i = i + hidden as usize;
            let by_pointer = is_struct(t) && !matches!(size(t), 1 | 2 | 4 | 8);
            return match (i, types.plain(t)) {
                _ if by_pointer => None,
                (0..4, Type::Float(_)) => Some(At::Vec(i as u8)),
                (0..4, _) => Some(At::Reg([1, 2, 8, 9][i])),
                _ => Some(At::Frame(8 + 8 * i as i32)),
            };
        }
        if size(t) <= 4 && !matches!(types.plain(t), Type::Float(_)) && !is_struct(t) {
            if let Some(r) = regs.pop() {
                return Some(At::Reg(r));
            }
        }
        let at = stack;
        stack = at.saturating_add(size(t).next_multiple_of(4) as i32);
        Some(At::Frame(at))
    };
    p.params.iter().enumerate().map(one).collect()
}

/// Number of a general register or its lower part in symbol files.
fn register(n: u8, size: u32, wide: bool) -> u16 {
    let n = n as u16 & 15;
    match (size, n) {
        (1, 0..4) => 1 + n,
        (1, 4..8) if wide => [327, 326, 324, 325][n as usize - 4],
        (2, 0..8) => 9 + n,
        (0..=4, 0..8) => 17 + n,
        (_, 0..8) if !wide => 17 + n,
        (1, _) => 344 + n - 8,
        (2, _) => 352 + n - 8,
        (0..=4, _) => 360 + n - 8,
        (_, 0..8) => [328, 330, 331, 329, 335, 334, 332, 333][n as usize],
        _ => 336 + n - 8,
    }
}

fn vector(n: u8) -> u16 {
    let n = n as u16 & 31;
    match n {
        0..8 => 154 + n,
        8..16 => 252 + n - 8,
        _ => 694 + n - 16,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The register of a variable in one place on the stack, that of one which moves, and the flags.
    fn bases(wide: bool, pointer: Option<u8>) -> (u16, Option<u16>, u32) {
        let types = Types::new(if wide { 8 } else { 4 }, true);
        let local =
            |to| Local { name: "v".into(), ty: Type::Unknown(4), param: None, places: vec![(4, to, At::Frame(16))] };
        let records = |to| {
            let f = Function { name: "f".into(), size: 100, pointer, locals: vec![local(to)], ..Function::default() };
            let mut o = Out::default();
            procedure(&mut o, &mut Tpi::new(types.look()), &types, wide, (1, 0), &f);
            let (mut all, mut at) = (BTreeMap::new(), 0);
            while at + 4 <= o.0.len() {
                let half = |i: usize| u16::from_le_bytes([o.0[at + i], o.0[at + i + 1]]);
                let (n, kind) = (half(0) as usize + 2, half(2));
                all.insert(kind, o.0[at + 4..at + n].to_vec());
                at += n
            }
            all
        };
        let half = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
        let (whole, part) = (records(100), records(20));
        let frame = &whole[&S_FRAMEPROC];
        let flags = half(frame, 22) as u32 | (half(frame, 24) as u32) << 16;
        assert_eq!(part.contains_key(&S_DEFRANGE_FRAMEPOINTER_REL), wide && pointer.is_none());
        (half(&whole[&S_REGREL32], 8), part.get(&S_DEFRANGE_REGISTER_REL).map(|b| half(b, 0)), flags)
    }

    #[test]
    fn variables_are_relative_to_the_register_of_the_frame() {
        assert_eq!(bases(true, None), (335, None, 1 << 14 | 1 << 16));
        assert_eq!(bases(true, Some(5)), (334, Some(334), 2 << 14 | 2 << 16));
        assert_eq!(bases(true, Some(3)), (329, Some(329), 0));
        assert_eq!(bases(false, None), (21, Some(21), 0));
        assert_eq!(bases(false, Some(5)), (22, Some(22), 2 << 14 | 2 << 16));
        assert_eq!(bases(false, Some(6)), (23, Some(23), 0));
    }

    #[test]
    fn every_vector_register_has_its_own_number() {
        let all: Vec<u16> = [0, 7, 8, 15, 16, 24, 31].map(vector).to_vec();
        assert_eq!(all, [154, 161, 252, 259, 694, 702, 709]);
    }

    fn word(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    /// The streams of a file that `msf` has written.
    fn streams(file: &[u8]) -> Vec<Vec<u8>> {
        let words = |b: &[u8]| -> Vec<usize> { b.as_chunks::<4>().0.iter().map(|w| word(w, 0) as usize).collect() };
        let block = word(file, 32) as usize;
        let read = |list: &[usize], len: usize| {
            let mut b: Vec<u8> = list.iter().flat_map(|n| file[n * block..][..block].to_vec()).collect();
            b.truncate(len);
            b
        };
        let len = word(file, 44) as usize;
        let map = words(&read(&[word(file, 52) as usize], len.div_ceil(block) * 4));
        let directory = words(&read(&map, len));
        let (count, mut at) = (directory[0], 1 + directory[0]);
        let one = |len: &usize| {
            let from = at;
            at += len.div_ceil(block);
            read(&directory[from..at], *len)
        };
        directory[1..=count].iter().map(one).collect()
    }

    #[test]
    fn lines_lead_from_new_code_to_the_original_instructions() {
        let mut section = b".text\0\0\0".to_vec();
        [0x1000u32, 0x1000, 0x1000, 0x400, 0, 0, 0, 0x6000_0020].iter().for_each(|v| section.extend(v.to_le_bytes()));
        let mut n = Names { types: Types::new(8, true), ..Names::default() };
        let new = |lines| Function { name: "new".into(), size: 0x30, lines, ..Function::default() };
        let write = |n: &Names| {
            let sections = &section[..];
            let base = 0x1_4000_0000;
            let p = Program { wide: true, base, guid: [1; 16], age: 1, time: 0, sections, name: "a.new.pdb" };
            streams(&write(&p, n, &[]).unwrap())
        };
        n.functions.insert(0x1_4000_1100, new(vec![]));
        let without = write(&n);
        // the sizes of the lines and the number of files of the first module
        let about = |s: &[Vec<u8>]| (word(&s[DBI], 64 + 44) as usize, s[DBI][64 + 48]);
        assert_eq!(about(&without), (0, 0));

        n.functions.insert(0x1_4000_1100, new(vec![(4, 0x1_4000_7000), (0x20, 0x1_4000_7010)]));
        let with = write(&n);
        let (len, files) = about(&with);
        let module = &with[MODULE];
        assert_eq!((files, module.len()), (1, without[MODULE].len() + len));
        let own = &module[module.len() - 4 - len..module.len() - 4];
        // kind, length, name and no checksum, then kind, length, place, section, size, file, count, length
        let words: Vec<u32> = own.as_chunks::<4>().0.iter().map(|w| word(w, 0)).collect();
        assert_eq!(words[..15], [0xf4, 8, 1, 0, 0xf2, 48, 0x100, 1, 0x30, 0, 3, 36, 0, words[13], 4]);
        let text = lines::of(&n).text;
        let shown = |line: u32| text.lines().nth((line & 0xff_ffff) as usize - 1).unwrap().trim();
        assert_eq!(shown(words[13]), "0x140001100  new");
        assert_eq!(shown(words[15]), "0x140001104  from 0x140007000");
        assert_eq!((words[16], shown(words[17])), (0x20, "0x140001120  from 0x140007010"));
        assert!(with[STRINGS][12..].starts_with(b"\0a.new.lst\0"));
        assert!(with[DBI].windows(10).any(|w| w == b"a.new.lst\0"));
    }
}
