//! Type records.

use super::{hash_text, low, name_bytes};
use crate::decl::LONGS;
use crate::types::{Conv, Def, Field, Look, Proto, Type};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const FIRST: u32 = 0x1000;
const BUCKETS: u32 = 0x3ffff;
const PART: usize = 0xf000;

const LF_MODIFIER: u16 = 0x1001;
const LF_POINTER: u16 = 0x1002;
const LF_PROCEDURE: u16 = 0x1008;
const LF_ARGLIST: u16 = 0x1201;
const LF_FIELDLIST: u16 = 0x1203;
const LF_BITFIELD: u16 = 0x1205;
const LF_INDEX: u16 = 0x1404;
const LF_ENUMERATE: u16 = 0x1502;
const LF_ARRAY: u16 = 0x1503;
const LF_STRUCTURE: u16 = 0x1505;
const LF_UNION: u16 = 0x1506;
const LF_ENUM: u16 = 0x1507;
const LF_MEMBER: u16 = 0x150d;
const FORWARD: u16 = 0x80;

pub const NONE: u32 = 0;
const VOID: u32 = 3;

/// The table of the CRC that the records are hashed with.
const CRC: [u32; 256] = {
    let mut t = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { c >> 1 ^ 0xedb8_8320 } else { c >> 1 };
            k += 1
        }
        t[i] = c;
        i += 1
    }
    t
};

fn hash_bytes(b: &[u8]) -> u32 {
    b.iter().fold(0, |c, x| c >> 8 ^ CRC[(c as u8 ^ x) as usize])
}

pub fn number(out: &mut Vec<u8>, v: i128) {
    match v {
        0..0x8000 => out.extend((v as u16).to_le_bytes()),
        -0x80..0 => {
            out.extend(0x8000u16.to_le_bytes());
            out.push(v as u8)
        }
        -0x8000..0 => {
            out.extend(0x8001u16.to_le_bytes());
            out.extend((v as i16).to_le_bytes())
        }
        0..0x1_0000 => {
            out.extend(0x8002u16.to_le_bytes());
            out.extend((v as u16).to_le_bytes())
        }
        -0x8000_0000..0 => {
            out.extend(0x8003u16.to_le_bytes());
            out.extend((v as i32).to_le_bytes())
        }
        0..0x1_0000_0000 => {
            out.extend(0x8004u16.to_le_bytes());
            out.extend((v as u32).to_le_bytes())
        }
        v => {
            out.extend(if v < 0 { 0x8009u16 } else { 0x800a }.to_le_bytes());
            out.extend((v as u64).to_le_bytes())
        }
    }
}

fn pad(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0xf0 + (4 - out.len() % 4) as u8)
    }
}

/// Records with their hashes, as both type streams have them.
#[derive(Default)]
pub struct Records {
    bytes: Vec<u8>,
    hashes: Vec<u32>,
    places: Vec<(u32, u32)>,
    known: HashMap<Vec<u8>, u32>,
}

impl Records {
    /// Definitions of structs and enums are hashed by name, so that declarations find them.
    fn add(&mut self, kind: u16, body: &[u8], name: Option<&str>) -> u32 {
        let mut r = vec![0, 0];
        r.extend(kind.to_le_bytes());
        r.extend(body);
        pad(&mut r);
        let n = (r.len() - 2) as u16;
        r[..2].copy_from_slice(&n.to_le_bytes());
        if let Some(i) = self.known.get(&r) {
            return *i;
        }
        let index = FIRST + self.hashes.len() as u32;
        let at = self.bytes.len() as u32;
        if self.places.last().is_none_or(|p| at / 8192 != p.1 / 8192) {
            self.places.push((index, at))
        }
        self.hashes.push(name.map_or_else(|| hash_bytes(&r), |n| hash_text(n.as_bytes())) % BUCKETS);
        self.bytes.extend(&r);
        self.known.insert(r, index);
        index
    }

    /// The stream and the stream with its hashes, which gets the number `hash`.
    pub fn streams(&self, hash: u16) -> (Vec<u8>, Vec<u8>) {
        let mut extra: Vec<u8> = self.hashes.iter().flat_map(|h| h.to_le_bytes()).collect();
        let values = extra.len() as u32;
        self.places.iter().for_each(|(i, at)| extra.extend([i.to_le_bytes(), at.to_le_bytes()].concat()));
        let all = extra.len() as u32;
        let mut s = vec![];
        for v in [20040203, 56, FIRST, FIRST + self.hashes.len() as u32, self.bytes.len() as u32] {
            s.extend(v.to_le_bytes())
        }
        s.extend(hash.to_le_bytes());
        s.extend(0xffffu16.to_le_bytes());
        for v in [4, BUCKETS, 0, values, values, all - values, all, 0] {
            s.extend(v.to_le_bytes())
        }
        s.extend(&self.bytes);
        (s, extra)
    }
}

pub struct Tpi<'a> {
    pub look: Look<'a>,
    pub records: Records,
    /// Typedefs and structs that were needed, own ones or not.
    pub used: BTreeSet<String>,
    forward: BTreeMap<String, u32>,
    full: BTreeMap<String, u32>,
    busy: BTreeSet<String>,
}

fn words(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

impl<'a> Tpi<'a> {
    pub fn new(look: Look<'a>) -> Tpi<'a> {
        Tpi {
            look,
            records: Records::default(),
            used: BTreeSet::new(),
            forward: BTreeMap::new(),
            full: BTreeMap::new(),
            busy: BTreeSet::new(),
        }
    }

    fn wide(&self) -> bool {
        self.look.word() == 8
    }

    fn simple(t: &Type) -> Option<u32> {
        Some(match t {
            Type::Void => VOID,
            Type::Bool => 0x30,
            Type::Char => 0x70,
            Type::Wchar(2) => 0x71,
            Type::Wchar(_) => 0x7b,
            Type::Int { bytes: 1, signed: true } => 0x10,
            Type::Int { bytes: 1, .. } | Type::Unknown(1) => 0x20,
            Type::Int { bytes: 2, signed: true } => 0x11,
            Type::Int { bytes: 2, .. } | Type::Unknown(2) => 0x21,
            Type::Int { bytes: 8, signed: true } => 0x13,
            Type::Int { bytes: 8, .. } | Type::Unknown(8) => 0x23,
            Type::Int { bytes: 16, signed: true } => 0x14,
            Type::Int { bytes: 16, .. } => 0x24,
            Type::Int { signed: true, .. } => 0x74,
            Type::Int { .. } => 0x75,
            Type::Unknown(4) => 0x22,
            Type::Float(4) => 0x40,
            Type::Float(8) => 0x41,
            Type::Float(_) => 0x42,
            _ => return None,
        })
    }

    /// Number of the type. With `whole` a struct is the definition, otherwise a declaration is enough.
    pub fn index(&mut self, t: &Type, whole: bool) -> u32 {
        self.index_in(t, whole, 0)
    }

    fn index_in(&mut self, t: &Type, whole: bool, deep: u32) -> u32 {
        if deep > 64 {
            return NONE;
        }
        if let Some(i) = Self::simple(t) {
            return i;
        }
        match t {
            Type::Pointer(x) => self.pointer(x, 0, deep),
            Type::Const(x) => match &**x {
                Type::Pointer(x) => self.pointer(x, 0x400, deep),
                Type::Array(e, n) => self.index_in(&Type::Array(Box::new(Type::Const(e.clone())), *n), whole, deep + 1),
                x => {
                    let inner = self.index_in(x, whole, deep + 1);
                    let mut b = words(&[inner]);
                    b.extend(1u16.to_le_bytes());
                    self.records.add(LF_MODIFIER, &b, None)
                }
            },
            Type::Array(e, n) => {
                let inner = self.index_in(e, true, deep + 1);
                let bytes = self.look.size(e).unwrap_or(0) as i128 * *n as i128;
                self.array(inner, bytes)
            }
            Type::Unknown(n) => self.array(0x20, *n as i128),
            Type::Function(p) => self.procedure(p, deep),
            Type::Named(n) => self.named(n, whole, deep),
            _ => NONE,
        }
    }

    fn array(&mut self, element: u32, bytes: i128) -> u32 {
        let mut b = words(&[element, if self.wide() { 0x23 } else { 0x22 }]);
        number(&mut b, bytes);
        b.push(0);
        self.records.add(LF_ARRAY, &b, None)
    }

    fn pointer(&mut self, to: &Type, flags: u32, deep: u32) -> u32 {
        let to = self.index_in(to, false, deep + 1);
        let (mode, attributes) = if self.wide() { (0x600, 0x1000c) } else { (0x400, 0x800a) };
        if to < 0x100 && to != NONE && flags == 0 {
            return mode | to;
        }
        self.records.add(LF_POINTER, &words(&[to, attributes | flags]), None)
    }

    fn procedure(&mut self, p: &Proto, deep: u32) -> u32 {
        let mut args: Vec<u32> = p.params.iter().map(|x| self.index_in(&x.1, true, deep + 1)).collect();
        if p.more {
            args.push(NONE)
        }
        let ret = self.index_in(&p.ret, true, deep + 1);
        args.insert(0, args.len() as u32);
        let list = self.records.add(LF_ARGLIST, &words(&args), None);
        let conv = match p.conv {
            _ if self.wide() => 0,
            Conv::Plain | Conv::Cdecl => 0,
            Conv::Fastcall => 4,
            Conv::Stdcall => 7,
            Conv::Thiscall => 0xb,
        };
        let mut b = words(&[ret]);
        b.extend([conv, 0]);
        b.extend((args.len() as u16 - 1).to_le_bytes());
        b.extend(list.to_le_bytes());
        self.records.add(LF_PROCEDURE, &b, None)
    }

    fn named(&mut self, name: &str, whole: bool, deep: u32) -> u32 {
        let Some(def) = self.look.find(name) else {
            return if whole { NONE } else { VOID };
        };
        self.used.insert(name.to_string());
        match def {
            Def::Alias(Type::Int { bytes: 4, signed }) if LONGS.contains(&name) => match name {
                "HRESULT" => 8,
                _ if *signed => 0x12,
                _ => 0x22,
            },
            Def::Alias(t) => self.index_in(t, whole, deep + 1),
            Def::Enum { base, values } => {
                if let Some(i) = self.full.get(name) {
                    return *i;
                }
                let members = values.iter().map(|(n, v)| {
                    let mut b = LF_ENUMERATE.to_le_bytes().to_vec();
                    b.extend(3u16.to_le_bytes());
                    number(&mut b, *v as i128);
                    b.extend(name_bytes(n));
                    b
                });
                let list = self.list(members.collect());
                let base = self.index_in(base, true, deep + 1);
                let mut b = low(values.len()).to_vec();
                b.extend(0u16.to_le_bytes());
                b.extend(words(&[base, list]));
                b.extend(name_bytes(name));
                let i = self.records.add(LF_ENUM, &b, Some(name));
                self.full.insert(name.to_string(), i);
                i
            }
            Def::Struct { size, fields, union } => {
                if !whole || def.declared_only() || self.busy.contains(name) {
                    if let Some(i) = self.forward.get(name) {
                        return *i;
                    }
                    let i = self.structure(name, 0, NONE, 0, FORWARD, *union);
                    self.forward.insert(name.to_string(), i);
                    return i;
                }
                if let Some(i) = self.full.get(name) {
                    return *i;
                }
                self.busy.insert(name.to_string());
                let mut members = vec![];
                self.members(fields, 0, &mut members, deep);
                let count = members.len();
                let list = self.list(members);
                self.busy.remove(name);
                let i = self.structure(name, count, list, *size, 0, *union);
                self.full.insert(name.to_string(), i);
                i
            }
        }
    }

    fn structure(&mut self, name: &str, count: usize, list: u32, size: u32, flags: u16, union: bool) -> u32 {
        let mut b = low(count).to_vec();
        b.extend(flags.to_le_bytes());
        b.extend(words(&[list, 0, 0][..if union { 1 } else { 3 }]));
        number(&mut b, size as i128);
        b.extend(name_bytes(name));
        self.records.add(if union { LF_UNION } else { LF_STRUCTURE }, &b, Some(name).filter(|_| flags & FORWARD == 0))
    }

    /// Fields of unnamed structs and unions count as fields of the one around them.
    fn members(&mut self, fields: &[Field], from: u32, out: &mut Vec<Vec<u8>>, deep: u32) {
        for f in fields {
            let at = from.saturating_add(f.at);
            if let (true, Type::Named(n), true) = (f.name.is_empty(), &f.ty, deep < 32) {
                if let Some(Def::Struct { fields, .. }) = self.look.find(n) {
                    self.members(fields, at, out, deep + 1);
                    continue;
                }
            }
            let mut ty = self.index_in(&f.ty, true, deep + 1);
            if let Some((first, bits)) = f.bits {
                let mut b = words(&[ty]);
                b.extend([bits, first]);
                ty = self.records.add(LF_BITFIELD, &b, None)
            }
            let mut b = LF_MEMBER.to_le_bytes().to_vec();
            b.extend(3u16.to_le_bytes());
            b.extend(ty.to_le_bytes());
            number(&mut b, at as i128);
            b.extend(name_bytes(&f.name));
            out.push(b)
        }
    }

    /// One record has less than 64 KB, longer lists continue in another one that has to exist first.
    fn list(&mut self, members: Vec<Vec<u8>>) -> u32 {
        let mut parts = vec![vec![]];
        for mut m in members {
            pad(&mut m);
            if parts[parts.len() - 1].len() + m.len() > PART {
                parts.push(vec![])
            }
            parts.last_mut().unwrap().extend(m)
        }
        let mut next = None;
        for mut p in parts.into_iter().rev() {
            if let Some(n) = next {
                p.extend(LF_INDEX.to_le_bytes());
                p.extend([0, 0]);
                p.extend(u32::to_le_bytes(n))
            }
            next = Some(self.records.add(LF_FIELDLIST, &p, None))
        }
        next.unwrap_or(NONE)
    }

    /// Adds the definition of everything that was only declared so far.
    pub fn complete(&mut self) {
        loop {
            let open: Vec<String> = self
                .forward
                .keys()
                .filter(|n| !self.full.contains_key(*n) && self.look.find(n).is_some_and(|d| !d.declared_only()))
                .cloned()
                .collect();
            if open.is_empty() {
                return;
            }
            for n in open {
                self.index(&Type::Named(n), true);
            }
        }
    }
}
