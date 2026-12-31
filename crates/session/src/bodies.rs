//! The functions in a stretch of code: where they begin and end, what they call and which numbers
//! and tables they use.

use iced_x86::{Decoder, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};
use pretend_core::arch::Arch;
use pretend_core::ir::K;
use pretend_core::lift::{tell, On};
use pretend_core::mem::X;
use pretend_core::Cpu;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MOST: usize = 100_000;
const MOST_CODE: u64 = 64 << 20;
const LONGEST: u64 = 1 << 18;
/// Instructions before the jump of a function that has no code of its own.
const MOST_BEFORE: usize = 8;

pub const SHA2: u16 = 1;
pub const SHA2_WIDE: u16 = 2;
pub const MD5: u16 = 4;
pub const SHA1: u16 = 8;
pub const CHACHA: u16 = 16;
pub const AES: u16 = 32;
pub const TEA: u16 = 64;
pub const BASE64: u16 = 128;
/// A table with 256 entries, as RC4 has.
pub const TABLE: u16 = 256;
/// Leads out of its section, as functions do that a protector moved into a virtual machine.
pub const HIDDEN: u16 = 512;
pub const APLIB: u16 = 1024;
pub const DEFLATE: u16 = 2048;
pub const LZNT1: u16 = 4096;

#[derive(Clone, Default, Debug)]
pub struct Body {
    pub end: u64,
    pub calls: Vec<u64>,
    /// Functions close behind it that it jumps to. They are only in `calls` if a table says where it ends.
    pub jumps: Vec<u64>,
    /// Addresses it takes of other functions.
    pub takes: Vec<u64>,
    pub signs: u16,
    /// The part of the signs that its instructions really use. The address of a table can also be the
    /// end of the one before it.
    pub uses: u16,
    pub loops: bool,
    /// Only `jmp` to the last of `calls`.
    pub thunk: bool,
    pub turns: Vec<u32>,
    /// The first places in memory it uses.
    pub data: Vec<u64>,
    /// Reads the limit of the stack, as code does that reserves large frames.
    pub limit: bool,
    pub long: u32,
    /// Registers with the first arguments, for 32-bit x86. Empty if all are on the stack.
    pub first: &'static [u8],
}

/// What shows that the code of a function is somewhere else.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Left {
    /// It goes away with one of its first instructions, and code follows that nothing can reach then.
    Rest,
    /// It is only a jump, and nothing else leads there. A function that only calls another one looks the same.
    Jump,
}

/// Bytes that stand between functions.
fn is_filler(b: u8) -> bool {
    matches!(b, 0 | 0x90 | 0xcc)
}

/// Whether the bytes of a function are ordinary code up to the last one, which ends it.
pub fn is_whole(b: &[u8], at: u64, bits: u32) -> bool {
    let end = at + b.len() as u64;
    let (mut last, mut count) = (FlowControl::Next, 0);
    for i in &mut Decoder::with_ip(bits, b, at, 0) {
        let away = |t: u64| t < at || t >= end;
        // a jump out of the function is its last instruction
        if i.is_invalid()
            || i.next_ip() < end && i.flow_control() == FlowControl::UnconditionalBranch && away(i.near_branch_target())
        {
            return false;
        }
        (last, count) = (i.flow_control(), count + 1)
    }
    count > 3 && matches!(last, FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch)
}

fn number(v: u64) -> u16 {
    match v as u32 {
        _ if v >> 32 != 0 => match v {
            0x6a09_e667_f3bc_c908 | 0x428a_2f98_d728_ae22 | 0xcbbb_9d5d_c105_9ed8 => SHA2_WIDE,
            0x3320_646e_6170_7865 | 0x6b20_6574_7962_2d32 => CHACHA,
            0xefcd_ab89_6745_2301 => MD5 | SHA1,
            0xbb67_ae85_6a09_e667 => SHA2,
            _ => 0,
        },
        0x6a09_e667 | 0xbb67_ae85 | 0x428a_2f98 | 0xc671_78f2 | 0xc105_9ed8 => SHA2,
        0xd76a_a478 | 0xe8c7_b756 | 0xeb86_d391 => MD5,
        0x6745_2301 | 0xefcd_ab89 => MD5 | SHA1,
        0x5a82_7999 | 0xca62_c1d6 | 0x8f1b_bcdc | 0xc3d2_e1f0 => SHA1,
        0x6170_7865 | 0x3320_646e | 0x7962_2d32 | 0x6b20_6574 => CHACHA,
        0x9e37_79b9 | 0x61c8_8647 | 0xc6ef_3720 => TEA,
        0xff | 0x100 => TABLE,
        0x7d00 | 0x7cff => APLIB,
        0xfff | 0x1000 => LZNT1,
        _ => 0,
    }
}

fn table(b: &[u8]) -> u16 {
    let Some(first) = b.get(..8).map(|b| u64::from_le_bytes(b.try_into().unwrap())) else { return 0 };
    let words = (first as u32, (first >> 32) as u32);
    match b {
        [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, ..] | [0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, ..] => return AES,
        // the lengths of deflate, in one, two or four bytes
        [3, 4, 5, 6, 7, 8, 9, 10, ..] | [3, 0, 4, 0, 5, 0, 6, 0, ..] | [3, 0, 0, 0, 4, 0, 0, 0, 5, ..] => {
            return DEFLATE
        }
        _ if b.starts_with(b"ABCDEFGH") || b.starts_with(b"expand 3") => {
            return if b[0] == b'A' { BASE64 } else { CHACHA }
        }
        _ => {}
    }
    match words {
        (0x428a_2f98, 0x7137_4491) | (0x6a09_e667, 0xbb67_ae85) | (0xc105_9ed8, 0x367c_d507) => SHA2,
        (0xd728_ae22, 0x428a_2f98) | (0xf3bc_c908, 0x6a09_e667) | (0xc105_9ed8, 0xcbbb_9d5d) => SHA2_WIDE,
        (0xd76a_a478, 0xe8c7_b756) => MD5,
        (0x6745_2301, 0xefcd_ab89) => MD5 | SHA1,
        (0x5a82_7999, 0x5a82_7999) => SHA1,
        (0xa563_63c6, 0x847c_7cf8) | (0xc663_63a5, 0xf87c_7c84) | (0x6363_63a5, _) => AES,
        (0x5051_f4a7, _) | (0x51f4_a750, _) => AES,
        _ => 0,
    }
}

#[derive(Clone)]
pub struct Code {
    /// Stretches of executable memory, each with its section.
    parts: Vec<(u64, Vec<u8>)>,
    pub bodies: BTreeMap<u64, Body>,
    /// Where conditional jumps go on in another section, as compilers do for ways that are rarely taken.
    ways: BTreeSet<u64>,
    /// Places in the middle of a function from a table that other functions call.
    entries: BTreeSet<u64>,
    pub cut: bool,
}

struct Reader<'a> {
    c: &'a mut Cpu,
    base: u64,
    bits: u32,
    known: BTreeMap<u64, u64>,
    starts: BTreeSet<u64>,
    ways: BTreeSet<u64>,
    data: HashMap<u64, u16>,
}

fn at(parts: &[(u64, Vec<u8>)], a: u64) -> Option<&[u8]> {
    let i = parts.partition_point(|p| p.0 <= a).checked_sub(1)?;
    parts[i].1.get((a - parts[i].0) as usize..).filter(|b| !b.is_empty())
}

impl Code {
    /// Reads the code of the given ranges. `known` holds functions whose bounds come from tables.
    pub fn read(c: &mut Cpu, bits: u32, ranges: &[(u64, u64)], known: BTreeMap<u64, u64>, more: &[u64]) -> Code {
        let mut parts = vec![];
        let (mut left, mut cut) = (MOST_CODE, false);
        for (from, to) in ranges {
            let list: Vec<(u64, u64)> = c
                .mem
                .regions()
                .filter(|g| g.prot & X != 0 && g.start < *to && g.end > *from)
                .map(|g| (g.start.max(*from), g.end.min(*to)))
                .collect();
            for (a, b) in list {
                let n = (b - a).min(left);
                cut |= n < b - a;
                left -= n;
                let mut d = vec![0; n as usize];
                let k = c.peek(a, &mut d);
                d.truncate(k);
                parts.push((a, d))
            }
        }
        parts.sort_by_key(|p| p.0);
        let mut starts: BTreeSet<u64> = known.keys().copied().chain(more.iter().copied()).collect();
        if c.regs.arch == Arch::X86 {
            for (from, d) in &parts {
                for i in memchr(d, 0xe8).filter(|i| i + 5 <= d.len()) {
                    let to = (from + i as u64 + 5)
                        .wrapping_add_signed(i32::from_le_bytes(d[i + 1..i + 5].try_into().unwrap()) as i64);
                    starts.insert(if bits == 32 { to as u32 as u64 } else { to });
                }
            }
        }
        let base = ranges.first().map_or(0, |r| r.0);
        let mut bodies = BTreeMap::new();
        let mut list: Vec<u64> = starts.iter().copied().collect();
        let mut r = Reader { c, base, bits, known, starts, ways: BTreeSet::new(), data: HashMap::new() };
        while let Some(a) = list.pop() {
            if bodies.len() >= MOST {
                cut = true;
                break;
            }
            if bodies.contains_key(&a) || r.inside(a) {
                continue;
            }
            let Some(b) = r.body(&parts, a) else { continue };
            list.extend(b.calls.iter().chain(&b.takes).filter(|t| !bodies.contains_key(*t)));
            bodies.insert(a, b);
        }
        let mut entries = BTreeSet::new();
        for a in r.known.keys().chain(more) {
            let Some(b) = bodies.get(a) else { continue };
            entries.extend(b.calls.iter().copied().filter(|c| !(*a..b.end).contains(c) && r.inside(*c)))
        }
        let mut code = Code { ways: r.ways, parts, bodies, entries, cut };
        code.trim();
        code
    }

    /// Without tables a function may seem to go on where the next one begins.
    fn trim(&mut self) {
        let starts: Vec<u64> = self.bodies.keys().copied().collect();
        for w in starts.windows(2) {
            if let Some(b) = self.bodies.get_mut(&w[0]) {
                b.end = b.end.min(w[1])
            }
        }
    }

    fn part_of(&self, a: u64) -> Option<(u64, u64)> {
        let p = self.parts[..self.parts.partition_point(|p| p.0 <= a)].last()?;
        Some((p.0, p.0 + p.1.len() as u64))
    }

    /// Sections that functions of other sections jump into, which is where protectors keep their
    /// virtual machine.
    pub fn guarded(&self) -> Vec<(u64, u64)> {
        let mut v = vec![];
        for (a, b) in self.bodies.iter().filter(|b| b.1.signs & HIDDEN != 0) {
            let home = self.part_of(*a);
            v.extend(b.calls.iter().filter_map(|c| self.part_of(*c)).filter(|p| Some(*p) != home))
        }
        v.sort();
        v.dedup();
        v
    }

    /// Whether most of a section is functions that can be read from the first byte to the last, as a
    /// compiler leaves them. Byte code, and code in pieces that jump to each other, is something else.
    pub fn is_ordinary(&self, part: (u64, u64), bits: u32) -> bool {
        let used = self.bytes(part.0, (part.1 - part.0) as usize).iter().filter(|b| !is_filler(**b)).count();
        // such a way ends with its first jump or return
        let ends = |i: &Instruction| {
            use FlowControl::*;
            matches!(i.flow_control(), Return | UnconditionalBranch | IndirectBranch)
        };
        let of_ways = self.ways.range(part.0..part.1).filter(|w| !self.bodies.contains_key(*w)).map(|w| {
            let code = self.bytes(*w, (part.1 - *w).min(LONGEST) as usize);
            let last = Decoder::with_ip(bits, code, *w, 0).into_iter().take_while(|i| !i.is_invalid()).find(ends);
            (*w, last.map_or(*w, |i| i.next_ip()))
        });
        let mut list: Vec<(u64, u64)> = self.bodies.range(part.0..part.1).map(|b| (*b.0, b.1.end)).collect();
        list.extend(of_ways);
        list.sort_unstable();
        let (mut whole, mut upto) = (0, part.0);
        for (a, end) in list {
            let code = self.bytes(a, (end.min(part.1).saturating_sub(a)) as usize);
            let filler = code.iter().rev().take_while(|b| matches!(b, 0xcc | 0x90)).count();
            let code = &code[..code.len() - filler];
            let end = a + code.len() as u64;
            // tables may name all code of a virtual machine as one function, although others go into the middle of it
            if self.entries.range(a..end.max(a)).next().is_none() && is_whole(code, a, bits) {
                whole += end.saturating_sub(upto.max(a)) as usize
            }
            upto = upto.max(end)
        }
        2 * whole > used
    }

    /// Whether a function has its code in another section now, and what tells that.
    pub fn left(&self, a: u64, end: Option<u64>, bits: u32) -> Option<Left> {
        let all = self.bytes(a, end.map_or(LONGEST, |e| e.saturating_sub(a)) as usize);
        let mut first = Decoder::with_ip(bits, all, a, 0).into_iter().take(MOST_BEFORE);
        let jump = first.find(|i| i.is_invalid() || i.flow_control() != FlowControl::Next);
        let i = jump.filter(|i| i.flow_control() == FlowControl::UnconditionalBranch)?;
        let to = i.near_branch_target();
        if self.part_of(to) == self.part_of(a) || self.ways.contains(&a) {
            return None;
        }
        let only_jumps = i.ip() == a;
        let behind = all.get((i.next_ip() - a) as usize..).unwrap_or(&[]);
        // linkers make tables of jumps
        let is_jump = |a: u64| self.bytes(a, 1) == [0xe9];
        let above = |n: u64| is_jump(a.wrapping_sub(n * 5));
        if only_jumps && (behind.first() == Some(&0xe9) || above(1) && above(2)) {
            return None;
        }
        let next = behind.iter().position(|b| !is_filler(*b)).map(|n| i.next_ip() + n as u64);
        // without a table it may be the next function
        let is_start = |n: u64| n % 16 == 0 || self.bodies.contains_key(&n) || self.ways.contains(&n);
        if next.is_some_and(|n| end.is_some() || !is_start(n)) {
            return Some(Left::Rest);
        }
        (only_jumps && self.is_only(to, a)).then_some(Left::Jump)
    }

    /// Whether nothing but the function at `by` leads to a place.
    fn is_only(&self, to: u64, by: u64) -> bool {
        let mut others = self.bodies.iter().filter(|b| *b.0 != by && *b.0 != to);
        !self.ways.contains(&to) && !others.any(|b| b.1.calls.contains(&to))
    }

    pub fn holds(&self, a: u64) -> bool {
        at(&self.parts, a).is_some()
    }

    pub fn bytes(&self, a: u64, n: usize) -> &[u8] {
        at(&self.parts, a).map_or(&[], |b| &b[..n.min(b.len())])
    }

    /// Whether the function repeats something, by itself or in what it calls.
    pub fn loops(&self, a: u64, deep: u32) -> bool {
        self.bodies.get(&a).is_some_and(|b| {
            b.loops || b.signs & HIDDEN != 0 || deep > 0 && b.calls.iter().take(20).any(|c| self.loops(*c, deep - 1))
        })
    }

    pub fn signs(&self, a: u64, deep: u32) -> u16 {
        self.bodies.get(&a).map_or(0, |b| {
            let inner = |x: u16, c: &u64| x | self.signs(*c, deep - 1);
            b.signs | if deep > 0 { b.calls.iter().take(20).fold(0, inner) } else { 0 }
        })
    }

    pub fn end_of(&self, a: u64) -> u64 {
        self.bodies.get(&a).map_or(a + 1, |b| b.end)
    }
}

fn memchr(d: &[u8], x: u8) -> impl Iterator<Item = usize> + '_ {
    d.iter().enumerate().filter(move |b| *b.1 == x).map(|b| b.0)
}

impl Reader<'_> {
    fn inside(&self, a: u64) -> bool {
        self.known.range(..a).next_back().is_some_and(|k| a < *k.1)
    }

    fn refers(&mut self, a: u64) -> u16 {
        if a < 0x1_0000 || self.data.len() > 1 << 20 {
            return 0;
        }
        if let Some(s) = self.data.get(&a) {
            return *s;
        }
        let mut b = [0; 16];
        let n = self.c.peek(a, &mut b);
        let s = table(&b[..n]);
        self.data.insert(a, s);
        s
    }

    fn body(&mut self, parts: &[(u64, Vec<u8>)], a: u64) -> Option<Body> {
        let code = at(parts, a)?;
        let end = self.known.get(&a).copied();
        let mut b =
            if self.c.regs.arch == Arch::X86 { self.x86(parts, code, a, end) } else { self.other(code, a, end) }?;
        b.calls.sort();
        b.calls.dedup();
        b.takes.sort();
        b.takes.dedup();
        Some(b)
    }

    fn x86(&mut self, parts: &[(u64, Vec<u8>)], code: &[u8], a: u64, end: Option<u64>) -> Option<Body> {
        let mut b = Body::default();
        let most = end.map_or(LONGEST, |e| e - a).min(code.len() as u64);
        let mut d = Decoder::with_ip(self.bits, &code[..most as usize], a, 0);
        let mut i = Instruction::default();
        let mut far = a;
        let home = parts[..parts.partition_point(|p| p.0 <= a)].last().map_or(0, |p| p.0);
        let runs = |t: u64| at(parts, t).is_some();
        let leaves = |long: u32, t: u64| {
            long <= 24 && parts[..parts.partition_point(|p| p.0 <= t)].last().is_some_and(|p| p.0 != home)
        };
        let mut tables: Vec<(Register, u16)> = vec![];
        let mut ended = false;
        let mut info = InstructionInfoFactory::new();
        // which of EAX, ECX and EDX are read before they are written
        let (mut begins, mut read, mut set) = (self.bits == 32, [false; 3], [false; 3]);
        while d.can_decode() {
            d.decode_out(&mut i);
            if i.is_invalid() {
                if b.long == 0 {
                    return None;
                }
                break;
            }
            b.long += 1;
            if begins {
                begins = b.long < 16 && i.flow_control() == FlowControl::Next;
                for u in info.info(&i).used_registers().iter().filter(|_| i.mnemonic() != Mnemonic::Push) {
                    let fixed = i.op_count() == 2
                        && matches!(i.mnemonic(), Mnemonic::Or | Mnemonic::And)
                        && matches!(i.op1_kind(), OpKind::Immediate8to32)
                        && matches!(i.immediate8to32(), 0 | -1);
                    let k = match u.register().full_register32() {
                        Register::EAX => 0,
                        Register::ECX => 1,
                        Register::EDX => 2,
                        _ => continue,
                    };
                    match u.access() {
                        OpAccess::Read | OpAccess::ReadWrite | OpAccess::CondRead => read[k] |= !set[k] && !fixed,
                        _ => {}
                    }
                    set[k] = true
                }
            }
            let (p, next, t) = (i.ip(), i.next_ip(), i.near_branch_target());
            let mut over = false;
            match i.flow_control() {
                FlowControl::Next => {}
                FlowControl::Call => {
                    if t != next && runs(t) {
                        b.calls.push(t);
                        if leaves(b.long, t) {
                            b.signs |= HIDDEN
                        }
                    }
                }
                FlowControl::ConditionalBranch => {
                    b.loops |= t <= p && t >= a || end.is_some_and(|e| t < a || t >= e);
                    if t > p && t - p < 0x1_0000 {
                        far = far.max(t)
                    }
                    if leaves(0, t) && runs(t) {
                        self.ways.insert(t);
                    }
                }
                FlowControl::UnconditionalBranch => {
                    let out = end.map_or(t < a || t > p + 0x1000, |e| t < a || t >= e);
                    b.loops |= !out && t <= p;
                    if out && runs(t) {
                        b.calls.push(t);
                        b.thunk = b.long == 1;
                        if leaves(b.long, t) {
                            b.signs |= HIDDEN
                        }
                    } else if t > p {
                        far = far.max(t);
                        if end.is_none() && self.starts.contains(&t) {
                            b.jumps.push(t)
                        }
                    }
                    over = true
                }
                FlowControl::IndirectCall | FlowControl::XbeginXabortXend => {}
                _ => over = true,
            }
            b.loops |= i.has_rep_prefix() || i.has_repne_prefix();
            match i.mnemonic() {
                Mnemonic::Aesenc
                | Mnemonic::Aesdec
                | Mnemonic::Aeskeygenassist
                | Mnemonic::Vaesenc
                | Mnemonic::Vaesdec => b.signs |= AES,
                Mnemonic::Sha256rnds2 => b.signs |= SHA2,
                Mnemonic::Sha1rnds4 => b.signs |= SHA1,
                Mnemonic::Rol | Mnemonic::Ror if i.op1_kind() == OpKind::Immediate8 && b.turns.len() < 64 => {
                    let n = i.immediate8() as u32 & 31;
                    b.turns.push(if i.mnemonic() == Mnemonic::Ror { 32 - n } else { n })
                }
                _ => {}
            }
            for k in 0..i.op_count() {
                match i.op_kind(k) {
                    OpKind::Memory => {
                        for r in [i.memory_base(), i.memory_index()] {
                            b.uses |= tables.iter().filter(|t| t.0 == r).fold(0, |v, t| v | t.1)
                        }
                        b.limit |= matches!(i.memory_segment(), Register::GS) && i.memory_displacement64() == 0x10;
                        let bare = i.memory_base() == Register::None && i.memory_index() == Register::None;
                        let to = if i.is_ip_rel_memory_operand() {
                            i.ip_rel_memory_address()
                        } else {
                            i.memory_displacement64()
                        };
                        if i.is_ip_rel_memory_operand() || bare || self.bits == 32 {
                            if i.mnemonic() == Mnemonic::Lea && runs(to) {
                                b.takes.push(to)
                            }
                            let sign = self.refers(to);
                            b.signs |= sign;
                            match i.mnemonic() {
                                Mnemonic::Lea if sign != 0 => tables.push((i.op0_register(), sign)),
                                Mnemonic::Lea => {}
                                _ => b.uses |= sign,
                            }
                            if b.data.len() < 4 && i.mnemonic() != Mnemonic::Lea {
                                b.data.push(to)
                            }
                        } else if self.bits == 64 && to > 0x1000 && to >> 31 == 0 {
                            // tables addressed relative to the start of the image
                            let sign = self.refers(self.base.wrapping_add(to));
                            (b.signs, b.uses) = (b.signs | sign, b.uses | sign)
                        }
                        let sign = number(to as u32 as u64) & !(TABLE | APLIB | LZNT1);
                        (b.signs, b.uses) = (b.signs | sign, b.uses | sign)
                    }
                    OpKind::Immediate8
                    | OpKind::Immediate8to32
                    | OpKind::Immediate32
                    | OpKind::Immediate32to64
                    | OpKind::Immediate64
                    | OpKind::Immediate8to64 => {
                        let v = i.immediate(k);
                        let v = if i.op_kind(k) == OpKind::Immediate64 { v } else { v as u32 as u64 };
                        let sign = number(v);
                        (b.signs, b.uses) = (b.signs | sign, b.uses | sign);
                        if v > 0x1_0000 {
                            if runs(v) {
                                b.takes.push(v)
                            } else if self.bits == 32 || v >> 32 == 0 {
                                b.signs |= self.refers(v)
                            }
                        }
                    }
                    _ => {}
                }
            }
            b.end = next;
            ended = over;
            if over && end.is_none() && next > far {
                break;
            }
        }
        // it goes on in the function behind it
        b.loops |= !ended && end.is_some();
        b.end = end.unwrap_or(b.end);
        b.first = match read {
            [true, ..] => &[0, 2, 1],
            [_, _, true] => &[1, 2],
            [_, true, _] => &[1],
            _ => &[],
        };
        Some(b)
    }

    fn other(&mut self, code: &[u8], a: u64, end: Option<u64>) -> Option<Body> {
        let mut b = Body { loops: false, ..Body::default() };
        let (arch, feat) = (self.c.regs.arch, self.c.profile.feat);
        let from = arch.code_at(a);
        let most = end.map_or(LONGEST, |e| e - a).min(code.len() as u64);
        let (mut p, mut far) = (0, from);
        let mut made: HashMap<u8, u64> = HashMap::new();
        while p < most {
            let pc = from + p;
            let Some(t) = tell(&self.c.regs, feat, pc | a & 1, &code[p as usize..]).filter(|t| t.len > 0) else {
                if b.long == 0 {
                    return None;
                }
                break;
            };
            b.long += 1;
            for o in &t.ops {
                let v = match o.k {
                    K::Movi => o.imm as u64,
                    K::Add | K::Or if o.im => match made.get(&o.a) {
                        Some(x) if o.k == K::Add => x.wrapping_add(o.imm as u64),
                        Some(x) => x | o.imm as u64,
                        None => continue,
                    },
                    _ => {
                        made.remove(&o.d);
                        continue;
                    }
                };
                made.insert(o.d, v);
                b.signs |= number(v) | self.refers(v)
            }
            b.uses = b.signs;
            let to = t.to.map(|t| arch.code_at(t));
            let over = matches!(t.on, On::Ret | On::Jump);
            if let Some(to) = to {
                let out = end.map_or(to < from || to > pc + 0x1000, |e| to < from || to >= e);
                if t.on == On::Call || out && over {
                    b.calls.push(to)
                } else {
                    b.loops |= to <= pc;
                    far = far.max(to)
                }
            }
            p += t.len as u64;
            b.end = from + p + if t.delayed { 4 } else { 0 };
            if over && end.is_none() && from + p > far {
                break;
            }
        }
        b.end = end.unwrap_or(b.end);
        Some(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_core::mem::{Mem, R};
    use pretend_os::world::World as Outside;
    use pretend_os::{Machine, Os};

    #[test]
    fn jumps_to_a_function_close_by_are_kept() {
        let mut mem = Mem::new();
        mem.map_zero(0x40_1000, 0x1000, R | X);
        let mut m = Machine::new(mem, Os::Bare, Outside::new(false));
        // xor ecx, ecx; jmp 401030h, then a function between them and the one behind it
        m.cpu.poke(0x40_1010, &[0x31, 0xc9, 0xe9, 0x19, 0, 0, 0]);
        m.cpu.poke(0x40_1020, &[0xc3]);
        m.cpu.poke(0x40_1030, &[0xff, 0xc1, 0xc3]);
        let known = BTreeMap::from([(0x40_1030, 0x40_1033)]);
        let read = Code::read(&mut m.cpu, 64, &[(0x40_1000, 0x40_2000)], known, &[0x40_1010, 0x40_1020]);
        let b = &read.bodies[&0x40_1010];
        assert_eq!((b.end, &b.calls[..], &b.jumps[..]), (0x40_1020, &[][..], &[0x40_1030][..]))
    }

    #[test]
    fn ordinary_code_in_another_section_is_told_from_hidden_code() {
        let (text, other) = ((0x40_1000, 0x40_2000), (0x40_3000, 0x40_4000));
        let code = |here: &[u8], there: &[u8], end: Option<u64>, starts: &[u64]| {
            let mut mem = Mem::new();
            mem.map_zero(text.0, 0x1000, R | X);
            mem.map_zero(other.0, 0x1000, R | X);
            let mut m = Machine::new(mem, Os::Bare, Outside::new(false));
            m.cpu.poke(text.0, here);
            m.cpu.poke(other.0, there);
            let known: BTreeMap<u64, u64> = end.iter().map(|e| (text.0, *e)).collect();
            let c = Code::read(&mut m.cpu, 32, &[(text.0, other.1)], known, &[&[text.0], starts].concat());
            (c.is_ordinary(other, 32), c.left(text.0, end, 32))
        };
        // xor ecx, ecx; jmp to the first function of the other section
        let read = |there: &[u8], behind: &[u8], end: Option<u64>, starts: &[u64]| {
            let here = [&[0x31, 0xc9, 0xe9, 0xf9, 0x1f, 0, 0], behind].concat();
            code(&here, there, end, &[&[other.0, other.0 + 16], starts].concat())
        };
        // mov eax, [esp + 8]; add eax, 5; shl eax, 2; ret, two times
        let plain = [0x8b, 0x44, 0x24, 8, 0x83, 0xc0, 5, 0xc1, 0xe0, 2, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc];
        let two = [plain, plain].concat();
        assert_eq!(read(&two, &[0xcc; 9], None, &[]), (true, None));
        // the same in front of many bytes that are no function
        assert_eq!(read(&[&two[..], &[0x5b; 200]].concat(), &[0xcc; 9], None, &[]), (false, None));
        // old code behind the jump, with a table that tells that it belongs to the function, and without
        let old = [0x83, 0xec, 0x20, 0xc3];
        assert_eq!(read(&two, &old, Some(text.0 + 11), &[]), (true, Some(Left::Rest)));
        assert_eq!(read(&two, &old, None, &[]), (true, Some(Left::Rest)));
        // or it is the next function
        assert_eq!(read(&two, &old, None, &[text.0 + 7]), (true, None));
        assert_eq!(read(&two, &[&[0xcc; 9], &old[..]].concat(), None, &[]), (true, None));

        // jmp to the other section, alone, in a table of a linker, and to a function that others call too
        let jump = [0xe9, 0xfb, 0x1f, 0, 0];
        assert_eq!(code(&jump, &two, None, &[]).1, Some(Left::Jump));
        assert_eq!(code(&[&jump[..], &old].concat(), &two, None, &[]).1, Some(Left::Rest));
        assert_eq!(code(&[jump, [0xe9, 0x06, 0x20, 0, 0]].concat(), &two, None, &[]).1, None);
        // mov eax, 1; call the same function; ret
        let calls = [&jump[..], &[0xcc; 11], &[0xb8, 1, 0, 0, 0, 0xe8, 0xe6, 0x1f, 0, 0, 0xc3]].concat();
        assert_eq!(code(&calls, &two, None, &[text.0 + 16]).1, None);
    }

    #[test]
    fn one_function_in_a_table_can_be_all_of_the_hidden_code() {
        let (text, other) = ((0x40_1000, 0x40_2000), (0x40_3000, 0x40_4000));
        let read = |to: u8| {
            let mut mem = Mem::new();
            mem.map_zero(text.0, 0x1000, R | X);
            mem.map_zero(other.0, 0x1000, R | X);
            let mut m = Machine::new(mem, Os::Bare, Outside::new(false));
            // pushfq; push rdi; call into the other section
            m.cpu.poke(text.0, &[0x9c, 0x57, 0xe8, to - 7, 0x20, 0, 0, 0x90, 0xc3]);
            // pop rax; jmp over 3 bytes; xor eax, 5; add rsp, 16; ret, two times
            let part = [0x58, 0xeb, 3, 0x90, 0x90, 0x90, 0x83, 0xf0, 5, 0x48, 0x83, 0xc4, 16, 0xc3, 0x90, 0x90];
            m.cpu.poke(other.0, &[part, part].concat());
            let known = BTreeMap::from([(text.0, text.0 + 9), (other.0, other.0 + 32)]);
            Code::read(&mut m.cpu, 64, &[(text.0, other.1)], known, &[]).is_ordinary(other, 64)
        };
        assert!(!read(16));
        // nothing goes into the middle
        assert!(read(0x80))
    }

    #[test]
    fn rare_ways_in_another_section_are_ordinary() {
        let (text, rare) = ((0x40_1000, 0x40_2000), (0x40_3000, 0x40_4000));
        let mut mem = Mem::new();
        mem.map_zero(text.0, 0x1000, R | X);
        mem.map_zero(rare.0, 0x1000, R | X);
        let mut m = Machine::new(mem, Os::Bare, Outside::new(false));
        // push ebx; mov ebx, [esp+8]; cmp ebx, 5; jg 403010h; lea eax, [ebx+ebx*4]; pop ebx; ret
        let hot = [0x53, 0x8b, 0x5c, 0x24, 8, 0x83, 0xfb, 5, 0x0f, 0x8f, 2, 0x20, 0, 0, 0x8d, 4, 0x9b, 0x5b, 0xc3];
        m.cpu.poke(text.0, &hot);
        // call 403000h; ret
        m.cpu.poke(text.0 + 32, &[0xe8, 0xdb, 0x1f, 0, 0, 0xc3]);
        // jmp 401040h, and right behind it the rare way of 401000h
        m.cpu.poke(rare.0, &[0xe9, 0x3b, 0xe0, 0xff, 0xff]);
        // mov eax, ebx; neg eax; add eax, 3; shl eax, 1; pop ebx; ret
        m.cpu.poke(rare.0 + 16, &[0x89, 0xd8, 0xf7, 0xd8, 0x83, 0xc0, 3, 0xd1, 0xe0, 0x5b, 0xc3]);
        m.cpu.poke(text.0 + 64, &[0x31, 0xc0, 0x40, 0xc3]);
        let c = Code::read(&mut m.cpu, 32, &[(text.0, rare.1)], BTreeMap::new(), &[text.0, text.0 + 32]);
        assert!(c.is_ordinary(rare, 32));
        // the rare way does not count as a function that is only a jump
        assert!(c.left(text.0, None, 32).is_none() && c.left(rare.0 + 16, None, 32).is_none());
    }
}
