//! Finds the instructions of a program that nothing is known about, to change what they refer to.

use crate::New;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::BTreeSet;

pub struct Area<'a> {
    pub from: u64,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Use {
    /// Direct call or jump.
    Branch,
    /// `lea` with an address relative to the instruction pointer.
    Address,
    /// Memory operand relative to the instruction pointer.
    Memory,
}

/// A 32-bit field that is relative to the end of its instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ref {
    pub at: u64,
    pub field: u64,
    pub end: u64,
    pub to: u64,
    pub how: Use,
}

const NEW: u8 = 0;
const START: u8 = 1;
const INSIDE: u8 = 2;
const CLOSED: u8 = 3;
/// First byte of a closed range, where other code may arrive.
const GATE: u8 = 4;

pub struct Scan<'a> {
    areas: Vec<Area<'a>>,
    marks: Vec<Vec<u8>>,
    bits: u32,
    /// Fields that move with the program, sorted.
    moves: &'a [u64],
    open: Vec<u64>,
    pub refs: Vec<Ref>,
    /// Instructions with a number that can be an address, and the number.
    pub numbers: Vec<(u64, u64)>,
    /// Instructions that lead out of the code that is looked at, and where they lead.
    pub strays: Vec<(u64, u64)>,
    /// Functions whose old code stays behind so many changed bytes.
    pub kept: Vec<(u64, u32)>,
    /// Ranges of old code that is only looked at where something leads into it.
    pub left: Vec<(u64, u64)>,
}

/// What is known about the code that stays.
#[derive(Default)]
pub struct Found {
    pub refs: Vec<Ref>,
    pub numbers: Vec<(u64, u64)>,
    pub strays: Vec<(u64, u64)>,
    /// Functions of the patch that nothing leads to.
    pub unused: Vec<u64>,
}

enum End {
    Stop,
    Next,
}

fn ends(i: &Instruction) -> End {
    match i.flow_control() {
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch | FlowControl::Return => End::Stop,
        FlowControl::Exception | FlowControl::Interrupt if i.len() == 1 || i.is_invalid() => End::Stop,
        FlowControl::Exception => End::Stop,
        _ => End::Next,
    }
}

fn target(i: &Instruction) -> Option<u64> {
    let near = matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64);
    (i.op_count() > 0 && near).then(|| i.near_branch_target())
}

impl<'a> Scan<'a> {
    /// Ranges in `closed` are not looked at.
    pub fn new(areas: Vec<Area<'a>>, wide: bool, moves: &'a [u64], closed: &[(u64, u64)]) -> Scan<'a> {
        let mut marks: Vec<Vec<u8>> = areas.iter().map(|a| vec![NEW; a.bytes.len()]).collect();
        for (a, m) in areas.iter().zip(&mut marks) {
            for (from, to) in closed {
                let place = |x: &u64| x.saturating_sub(a.from).min(m.len() as u64) as usize;
                let (first, end) = (place(from), place(to));
                if first < end {
                    m[first..end].fill(CLOSED);
                    if *from >= a.from {
                        m[first] = GATE
                    }
                }
            }
        }
        let bits = if wide { 64 } else { 32 };
        Scan {
            areas,
            marks,
            bits,
            moves,
            open: vec![],
            refs: vec![],
            numbers: vec![],
            strays: vec![],
            kept: vec![],
            left: vec![],
        }
    }

    fn find(&self, at: u64) -> Option<(usize, usize)> {
        let i = self.areas.iter().position(|a| at >= a.from && at - a.from < a.bytes.len() as u64)?;
        Some((i, (at - self.areas[i].from) as usize))
    }

    /// Whether code was found there.
    pub fn reached(&self, at: u64) -> bool {
        self.find(at).is_some_and(|(a, o)| matches!(self.marks[a][o], START | INSIDE))
    }

    /// The first whole instruction behind the changed bytes of a function. What is left of the one in front of it is
    /// no code, unless something led there.
    fn rest(&mut self, from: u64, changed: u32) -> Option<u64> {
        let (area, o) = self.find(from)?;
        let mut d = Decoder::new(self.bits, &self.areas[area].bytes[o..], DecoderOptions::NONE);
        while d.position() < changed as usize {
            if !d.can_decode() || matches!(ends(&d.decode()), End::Stop) {
                return None;
            }
        }
        let left = &mut self.marks[area][o + changed as usize..o + d.position()];
        left.iter_mut().filter(|m| **m == NEW).for_each(|m| *m = INSIDE);
        Some(from + d.position() as u64)
    }

    /// Follows the code from these addresses, then looks for functions in what is left.
    pub fn run(&mut self, starts: impl IntoIterator<Item = u64>) {
        self.open.extend(starts);
        self.follow();
        for (from, changed) in std::mem::take(&mut self.kept) {
            let rest = self.rest(from, changed);
            self.open.extend(rest);
            self.follow()
        }
        for (from, to) in std::mem::take(&mut self.left) {
            let Some((a, o)) = self.find(from) else { continue };
            let left = self.marks[a][o..].iter_mut().take((to - from) as usize);
            left.filter(|m| **m == NEW).for_each(|m| *m = INSIDE)
        }
        for i in 0..self.areas.len() {
            self.gaps(i)
        }
    }

    fn follow(&mut self) {
        while let Some(at) = self.open.pop() {
            if let Some((i, o)) = self.find(at) {
                let list = self.stretch(i, o, false).unwrap_or_default();
                self.take(i, &list)
            }
        }
    }

    /// Instructions from a place to the next jump or known code. In `strict` mode everything has to fit.
    fn stretch(&mut self, area: usize, from: usize, strict: bool) -> Option<Vec<(Instruction, usize)>> {
        let (start, bytes, marks) = (self.areas[area].from, self.areas[area].bytes, &self.marks[area]);
        let mut d = Decoder::with_ip(self.bits, &bytes[from..], start + from as u64, DecoderOptions::NONE);
        let (mut out, mut fits) = (vec![], true);
        let mut i = Instruction::default();
        while d.can_decode() {
            let o = from + d.position();
            match marks[o] {
                NEW => {}
                START | GATE => return Some(out),
                _ => return if strict { None } else { Some(out) },
            }
            d.decode_out(&mut i);
            let bad = i.is_invalid() || marks[o..o + i.len()].iter().any(|m| *m != NEW);
            fits &= i.is_invalid() || self.fits(&d, &i);
            if bad || strict && !(fits && self.sound(&i)) {
                // an instruction that begins in front of a closed range needs its first bytes
                let gate = marks[o..].iter().take(i.len()).position(|m| *m == GATE);
                if let Some(gate) = gate.filter(|_| !strict && fits && !i.is_invalid()) {
                    // a prefix without a register belongs to the instruction behind it
                    let alone = gate == 1 && self.bits == 64 && matches!(bytes[o], 0x40 | 0x48);
                    self.strays.push((i.ip(), start + (o + gate + !alone as usize) as u64))
                }
                return if strict { None } else { Some(out) };
            }
            let at = d.get_constant_offsets(&i);
            let field = match (at.has_immediate() && at.immediate_size() == 4, at.has_displacement()) {
                (true, _) if target(&i).is_some() => at.immediate_offset(),
                (_, true) if i.is_ip_rel_memory_operand() => at.displacement_offset(),
                _ => usize::MAX,
            };
            out.push((i, field));
            if let End::Stop = ends(&i) {
                return Some(out);
            }
        }
        if strict {
            None
        } else {
            Some(out)
        }
    }

    /// Whether all moving fields in an instruction are its operands.
    fn fits(&self, d: &Decoder, i: &Instruction) -> bool {
        let first = self.moves.partition_point(|m| *m < i.ip());
        let c = d.get_constant_offsets(i);
        self.moves[first..].iter().take_while(|m| **m < i.next_ip()).all(|m| {
            let at = (m - i.ip()) as usize;
            c.has_displacement() && c.displacement_offset() == at
                || c.has_immediate() && c.immediate_offset() == at
                || c.has_immediate2() && c.immediate_offset2() == at
        })
    }

    /// Whether an instruction with fitting fields looks like one and not like data: branches go to code.
    fn sound(&self, i: &Instruction) -> bool {
        !i.is_privileged() && target(i).is_none_or(|t| self.find(t).is_some_and(|(a, o)| self.marks[a][o] != INSIDE))
    }

    fn take(&mut self, area: usize, list: &[(Instruction, usize)]) {
        let from = self.areas[area].from;
        for (i, field) in list {
            let o = (i.ip() - from) as usize;
            self.marks[area][o..o + i.len()].fill(INSIDE);
            self.marks[area][o] = START;
            for k in 0..i.op_count() {
                let number = match i.op_kind(k) {
                    OpKind::Memory if !i.is_ip_rel_memory_operand() => i.memory_displacement64(),
                    OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64 => i.immediate(k),
                    _ => 0,
                };
                if number > 0xffff {
                    self.numbers.push((i.ip(), number))
                }
            }
            let branch = target(i);
            if let Some(t) = branch {
                self.open.push(t)
            }
            let data = i.is_ip_rel_memory_operand().then(|| i.ip_rel_memory_address());
            if let Some(t) = branch.or(data) {
                let leaves = match self.find(t) {
                    Some((a, o)) => matches!(self.marks[a][o], GATE | CLOSED),
                    None => branch.is_some(),
                };
                if leaves {
                    self.strays.push((i.ip(), t))
                }
            }
            let (to, how) = match branch {
                Some(t) => (t, Use::Branch),
                None if i.is_ip_rel_memory_operand() => {
                    let how = if i.mnemonic() == Mnemonic::Lea { Use::Address } else { Use::Memory };
                    (i.ip_rel_memory_address(), how)
                }
                None => continue,
            };
            if *field != usize::MAX {
                self.refs.push(Ref { at: i.ip(), field: i.ip() + *field as u64, end: i.next_ip(), to, how })
            }
        }
    }

    fn gaps(&mut self, area: usize) {
        let mut at = 0;
        let len = self.areas[area].bytes.len();
        while at < len {
            if self.marks[area][at] != NEW {
                at += 1;
                continue;
            }
            let b = &self.areas[area].bytes[at..];
            let skip = match b {
                [0xcc | 0x90, ..] => 1,
                [0, 0, ..] => 2,
                _ => 0,
            };
            if skip > 0 {
                at += skip;
                continue;
            }
            match self.stretch(area, at, true) {
                Some(list) if !list.is_empty() => {
                    at += list.iter().map(|i| i.0.len()).sum::<usize>();
                    self.take(area, &list);
                    self.follow()
                }
                _ => at = (at + 1).next_multiple_of(16),
            }
        }
    }
}

/// Whether new code can run on behind its last byte.
pub fn goes_on(new: &New, wide: bool) -> bool {
    let (mut open, mut seen) = (vec![0], BTreeSet::new());
    while let Some(at) = open.pop() {
        let Some(code) = new.bytes.get(at..).filter(|_| seen.insert(at)) else { continue };
        if code.is_empty() {
            return true;
        }
        let i = Decoder::with_ip(if wide { 64 } else { 32 }, code, at as u64, DecoderOptions::NONE).decode();
        // a field that is filled in later leads out of this code
        let is_open = new.fixes.iter().any(|x| (at..at + i.len()).contains(&(x.at as usize)));
        let jumps = i.flow_control() != FlowControl::Call && !is_open;
        open.extend(target(&i).filter(|_| jumps).map(|t| t as usize));
        if let (End::Next, false) = (ends(&i), i.is_invalid()) {
            open.push(at + i.len())
        }
    }
    false
}

/// Bytes that a function takes, seen from its first instruction. Jumps behind `limit` leave it.
pub fn extent(area: &Area, wide: bool, start: u64, limit: u64) -> u32 {
    let limit = limit.min(area.from + area.bytes.len() as u64);
    let mut seen = BTreeSet::new();
    let (mut open, mut end) = (vec![start], start);
    while let Some(at) = open.pop() {
        if at < start || at >= limit || seen.contains(&at) || seen.len() > 100_000 {
            continue;
        }
        let bytes = &area.bytes[(at - area.from) as usize..(limit - area.from) as usize];
        let mut d = Decoder::with_ip(if wide { 64 } else { 32 }, bytes, at, DecoderOptions::NONE);
        while d.can_decode() && seen.insert(d.ip()) {
            let i = d.decode();
            if i.is_invalid() {
                break;
            }
            end = end.max(i.next_ip());
            if let Some(t) = target(&i).filter(|_| i.flow_control() != FlowControl::Call) {
                open.push(t)
            }
            if let End::Stop = ends(&i) {
                break;
            }
        }
    }
    (end - start) as u32
}

/// How many of the first `most` bytes belong to the function that starts with this code, as far as its
/// own instructions tell.
pub fn own_start(code: &[u8], wide: bool, most: usize) -> usize {
    let decoder = |from: usize| {
        let bits = if wide { 64 } else { 32 };
        Decoder::with_ip(bits, code.get(from..).unwrap_or(&[]), from as u64, DecoderOptions::NONE)
    };
    let (mut d, mut end) = (decoder(0), 0);
    let mut later: BTreeSet<usize> = BTreeSet::new();
    while end < most && d.can_decode() {
        let i = d.decode();
        if i.is_invalid() {
            return most;
        }
        end = i.next_ip() as usize;
        let jump = target(&i).filter(|t| i.flow_control() != FlowControl::Call && *t <= most as u64);
        later.extend(jump.map(|t| t as usize));
        // a single breakpoint is a part of the function, more of them are filler
        let passes = i.flow_control() == FlowControl::Interrupt && code.get(end) != Some(&0xcc);
        if passes || matches!(ends(&i), End::Next) {
            continue;
        }
        let Some(to) = later.range(end..).next().copied() else {
            break;
        };
        // skipped bytes are junk of the function, unless they are a function of their own
        let mut skipped = decoder(end).into_iter().take_while(|i| !i.is_invalid() && i.next_ip() <= to as u64);
        if skipped.any(|i| i.flow_control() != FlowControl::Interrupt && matches!(ends(&i), End::Stop)) {
            break;
        }
        (d, end) = (decoder(to), to)
    }
    end.min(most)
}

/// Whether the bytes from `from` to `to` only fill the space between functions.
pub fn is_filler(code: &[u8], wide: bool, from: usize, to: usize) -> bool {
    let mut at = from;
    while at < to {
        let rest = code.get(at..).unwrap_or(&[]);
        if rest.first() == Some(&0xcc) {
            at += 1;
            continue;
        }
        // the end of a section
        if code.len() >= to && rest.iter().all(|b| *b == 0) {
            return true;
        }
        let i = Decoder::with_ip(if wide { 64 } else { 32 }, rest, 0, DecoderOptions::NONE).decode();
        // assemblers fill 32-bit code with lea esi, [esi]
        let same = i.mnemonic() == Mnemonic::Lea
            && i.memory_base() == i.op0_register()
            && i.memory_index() == Register::None
            && i.memory_displacement64() == 0;
        if i.is_invalid() || !same && i.mnemonic() != Mnemonic::Nop {
            return false;
        }
        at += i.len()
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_code_behind_a_jump_begins_with_a_whole_instruction() {
        // push rbx; mov rax, N; ret, where N has a jump to 1022h in it, and a function at 1020h
        let mut code = vec![0xcc; 0x30];
        code[..13].copy_from_slice(&[0x40, 0x53, 0x48, 0xb8, 0, 0x74, 0x1b, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3]);
        let strays = |code: &[u8], kept: &[(u64, u32)], starts: &[u64]| {
            let areas = vec![Area { from: 0x1000, bytes: code }];
            let mut s = Scan::new(areas, true, &[], &[(0x1000, 0x1005), (0x1020, 0x1030)]);
            s.kept = kept.to_vec();
            s.run(starts.iter().copied());
            (s.strays.clone(), s.reached(0x100c))
        };
        assert_eq!(strays(&code, &[], &[]).0, [(0x1005, 0x1022)]);
        assert_eq!(strays(&code, &[(0x1000, 5)], &[]), (vec![], true));
        // something leads into the middle of that instruction
        assert_eq!(strays(&code, &[(0x1000, 5)], &[0x1005]).0, [(0x1005, 0x1022)]);
        // xor eax, eax; ret, and nothing goes on behind it
        code[..3].copy_from_slice(&[0x31, 0xc0, 0xc3]);
        assert_eq!(strays(&code, &[(0x1000, 5)], &[]).0, [(0x1005, 0x1022)])
    }

    #[test]
    fn short_jumps_out_of_the_code_are_found() {
        // jmp +0x0e; then a function that nothing leads to: call into nothing; ret
        let mut bytes = vec![0xcc; 0x40];
        bytes[..2].copy_from_slice(&[0xeb, 0x0e]);
        bytes[0x30..0x36].copy_from_slice(&[0xe8, 0xcb, 0x0f, 0, 0, 0xc3]);
        let area = Area { from: 0x1000, bytes: &bytes };
        let mut s = Scan::new(vec![area], true, &[], &[(0x1008, 0x1020)]);
        s.run([0x1000, 0x1030]);
        s.strays.sort();
        assert_eq!(s.strays, [(0x1000, 0x1010), (0x1030, 0x2000)]);
        assert_eq!(s.refs.iter().map(|r| r.at).collect::<Vec<_>>(), [0x1030])
    }

    #[test]
    fn code_that_runs_into_a_replaced_function_counts() {
        // nothing leads to the first function: xor ecx, ecx; call 1030h; nops up to the replaced one
        let mut bytes = vec![0xcc; 0x40];
        bytes[..7].copy_from_slice(&[0x31, 0xc9, 0xe8, 0x29, 0, 0, 0]);
        bytes[7..0x10].fill(0x90);
        bytes[0x30] = 0xc3;
        let mut s = Scan::new(vec![Area { from: 0x1000, bytes: &bytes }], true, &[], &[(0x1010, 0x1020)]);
        s.run([0x1030]);
        assert_eq!(s.refs.iter().map(|r| (r.at, r.to)).collect::<Vec<_>>(), [(0x1002, 0x1030)]);
        assert!(s.strays.is_empty() && !s.reached(0x1010))
    }

    #[test]
    fn an_instruction_that_reaches_into_a_replaced_function_counts() {
        // mov eax, 1 from 100eh to 1013h; ret
        let mut bytes = vec![0x90; 0x20];
        bytes[0xe..0x14].copy_from_slice(&[0xb8, 1, 0, 0, 0, 0xc3]);
        let strays = |moves: &[u64]| {
            let mut s = Scan::new(vec![Area { from: 0x1000, bytes: &bytes }], true, moves, &[(0x1010, 0x1015)]);
            s.run([0x1008]);
            s.strays
        };
        assert_eq!(strays(&[]), [(0x100e, 0x1011)]);
        // an address in the middle of the number shows that this is data
        assert!(strays(&[0x1010]).is_empty())
    }

    #[test]
    fn a_prefix_in_front_of_a_replaced_place_leads_to_its_start() {
        // push rbx with a prefix at 100fh, or push r11
        for (prefix, to) in [(0x48, 0x1010), (0x41, 0x1011)] {
            let mut bytes = vec![0x90; 0x20];
            bytes[0xf..0x11].copy_from_slice(&[prefix, 0x53]);
            let mut s = Scan::new(vec![Area { from: 0x1000, bytes: &bytes }], true, &[], &[(0x1010, 0x1016)]);
            s.run([0x1008]);
            assert_eq!(s.strays, [(0x100f, to)])
        }
    }
}
