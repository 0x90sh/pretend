//! What new code needs in every kind of program: a place, its fields, and names.

pub mod again;

use crate::code::{goes_on, is_filler, own_start};
use crate::{Fix, FixKind, FixTo, Function, Names, New};
use std::collections::BTreeSet;

/// Bytes of the jump that replaces a function.
pub const JUMP: u32 = 5;
pub const ALIGN: u32 = 16;
/// Bytes of the longest instruction.
const LONGEST: u64 = 15;
const NO_ROOM: &str = "a jump does not fit there";

/// A function with new code. `to` is its place, which is `at` if it did not move.
#[derive(Clone)]
pub struct Piece<'a> {
    pub new: &'a New,
    pub at: u64,
    /// Bytes at the old place that change.
    pub room: u32,
    /// Length of the instructions.
    pub code: u32,
    pub to: u64,
    pub moves: bool,
    /// Bytes that surely are its own, if its size is not known and the jump may reach into the next function.
    tight: Option<u32>,
    /// Nothing is written to the old place.
    gone: bool,
}

impl Piece<'_> {
    pub fn covers(&self, at: u64) -> bool {
        at >= self.at && at - self.at < self.tight.unwrap_or(self.room) as u64
    }

    /// The part of the program around the old place disappears.
    pub fn leaves(&mut self, lost: bool) {
        self.moves |= lost && self.room >= JUMP;
        self.gone = lost
    }

    /// The bytes that change if something enters the old code behind them.
    pub fn kept(&self) -> Option<(u64, u32)> {
        (self.new.room > self.room).then_some((self.at, self.room))
    }

    /// Where old code is left that nothing needs, as far as is known.
    pub fn left(&self) -> Option<(u64, u64)> {
        (self.new.old > self.room).then_some((self.at + self.room as u64, self.at + self.new.old as u64))
    }

    /// Where the program goes on behind the new code. A part of a function that is a jump leads elsewhere.
    pub fn next(&self, wide: bool) -> Option<u64> {
        self.new.back.filter(|_| goes_on(self.new, wide))
    }

    /// Bytes at the new place. A part of a function needs a jump back there.
    pub fn size(&self) -> usize {
        self.new.bytes.len() + if self.new.back.is_some() { JUMP as usize } else { 0 }
    }

    /// The code for its place. `target` finds the address of what a field refers to.
    pub fn bytes(&self, base: u64, target: impl Fn(u64) -> u64) -> Vec<u8> {
        let mut b = self.new.bytes.clone();
        for x in &self.new.fixes {
            let to = match x.to {
                FixTo::Here(o) => self.to + o as u64,
                FixTo::At(a) => target(a),
            };
            let v = match x.kind {
                FixKind::Relative { more } => to.wrapping_sub(self.to + x.at as u64 + 4 + more as u64),
                FixKind::Absolute32 | FixKind::Absolute64 => to,
                FixKind::Image32 => to.wrapping_sub(base),
            };
            let len = width(x.kind);
            b[x.at as usize..][..len].copy_from_slice(&v.to_le_bytes()[..len])
        }
        if let Some(back) = self.new.back.filter(|_| self.moves) {
            let from = self.to + self.size() as u64;
            b.push(0xe9);
            b.extend((back.wrapping_sub(from) as u32).to_le_bytes())
        }
        b
    }

    /// What replaces the old bytes: the code itself or a jump, and nothing behind it.
    pub fn old_place(&self, code: &[u8]) -> Vec<u8> {
        let mut b = vec![0xcc; self.room as usize];
        if self.moves {
            b[0] = 0xe9;
            b[1..5].copy_from_slice(&(self.to.wrapping_sub(self.at + JUMP as u64) as u32).to_le_bytes())
        } else {
            b[..code.len()].copy_from_slice(code)
        }
        b
    }
}

pub fn width(k: FixKind) -> usize {
    if k == FixKind::Absolute64 {
        8
    } else {
        4
    }
}

/// Decides which functions can be replaced, and which of them fit at their old place. `end` is the
/// end of the section around an address, `problem` finds fields that this program can not have.
pub fn choose<'a>(
    list: &'a [New],
    end: impl Fn(u64) -> Option<u64>,
    byte: impl Fn(u64) -> Option<u8>,
    problem: impl Fn(&Fix) -> Option<String>,
    is_slot: impl Fn(u64) -> bool,
    refused: &mut Vec<(u64, String)>,
) -> Result<Vec<Piece<'a>>, String> {
    let mut out: Vec<Piece> = vec![];
    for new in list {
        let (at, len) = (new.at, new.bytes.len());
        if new.bytes.is_empty() {
            return Err(format!("the new code for {at:#x} is empty"));
        }
        if end(at).is_none() {
            return Err(format!("the program has no code at {at:#x}"));
        }
        let bad = |x: &&Fix| x.at as usize + width(x.kind) > len || matches!(x.to, FixTo::Here(o) if o as usize > len);
        if let Some(x) = new.fixes.iter().find(bad) {
            return Err(format!("the new code for {at:#x} has a wrong fix at {:#x}", x.at));
        }
        let code = if new.data == 0 || new.data as usize > len { len as u32 } else { new.data };
        out.push(Piece { new, at, room: new.room, code, to: at, moves: false, tight: None, gone: false })
    }
    out.sort_by_key(|p| p.at);
    if let Some(two) = out.windows(2).find(|x| x[0].at == x[1].at) {
        return Err(format!("there is more than one new function for {:#x}", two[0].at));
    }
    let next: Vec<u64> = out.iter().skip(1).map(|p| p.at).chain([u64::MAX]).collect();
    let mut fits = |(p, next): (&mut Piece, u64)| {
        let end = end(p.at).unwrap_or(p.at).min(next);
        p.room = p.room.min((end - p.at).min(u32::MAX as u64) as u32);
        // constants for vector instructions keep their alignment only from an aligned start
        let aligned = p.code as usize == p.new.bytes.len() || p.at.is_multiple_of(ALIGN as u64);
        p.moves = p.new.bytes.len() > p.room as usize || !aligned;
        if !p.moves || p.room >= JUMP {
            return true;
        }
        let old: Vec<u8> = (0..JUMP as u64 + LONGEST).map_while(|k| byte(p.at.checked_add(k)?)).collect();
        // instructions this short have the same length in 32-bit and 64-bit code
        let (wide, jump) = (p.at > u32::MAX as u64, JUMP as usize);
        let own = own_start(&old, wide, jump);
        p.tight = (p.new.room == 0 && !is_filler(&old, wide, own, jump)).then_some(own.max(1) as u32);
        let good = end - p.at >= JUMP as u64 && (p.new.room == 0 || is_filler(&old, wide, p.room as usize, jump));
        p.room = JUMP;
        if !good {
            refused.push((p.at, NO_ROOM.into()))
        }
        good
    };
    let mut out: Vec<Piece> =
        out.into_iter().zip(next).filter_map(|(mut p, n)| fits((&mut p, n)).then_some(p)).collect();
    loop {
        let trouble = |p: &Piece| {
            p.new.fixes.iter().find_map(|x| {
                if let FixTo::At(to) = x.to {
                    if !is_slot(to) && out.iter().any(|o| o.covers(to) && o.at != to) {
                        return Some(format!("its new code uses {to:#x} in the middle of a replaced function"));
                    }
                }
                problem(x)
            })
        };
        let Some((i, why)) = out.iter().enumerate().find_map(|(i, p)| Some((i, trouble(p)?))) else {
            return Ok(out);
        };
        refused.push((out.remove(i).at, why))
    }
}

/// Keeps old code that something else enters behind its start. Then only a jump goes to the start,
/// or the function stays as it is if the jump would be in the way or reach into the next function.
/// Whether anything changed.
pub fn keep_entered(
    pieces: &mut Vec<Piece>,
    users: impl IntoIterator<Item = (String, u64)>,
    notes: &mut Vec<String>,
    refused: &mut Vec<(u64, String)>,
) -> bool {
    let before = pieces.len();
    pieces.retain(|p| {
        let bad = p.tight.is_some() && !p.gone;
        if bad {
            refused.push((p.at, NO_ROOM.into()))
        }
        !bad
    });
    let mut changed = pieces.len() != before;
    for (who, to) in users {
        let Some(i) = pieces.iter().position(|p| p.covers(to) && p.at != to) else { continue };
        changed = true;
        let at = pieces[i].at;
        if to - at < JUMP as u64 {
            pieces.remove(i);
            refused.push((at, format!("{who} leads to {to:#x}, where the jump to the new code would be")))
        } else {
            (pieces[i].room, pieces[i].moves) = (JUMP, true);
            let part =
                if pieces[i].new.back.is_some() { ". An exception does not get through the new one" } else { "" };
            notes.push(format!("the old code of {at:#x} stays: {who} leads to {to:#x}{part}"))
        }
    }
    changed
}

/// Where an instruction outside arrives. A prefix that stays in front of a replaced place is no harm if the new
/// code there begins with an instruction that works the same with it.
pub fn arrival(pieces: &[Piece], (at, to): (u64, u64)) -> u64 {
    let same = |p: &Piece| match p.new.bytes[..] {
        _ if p.moves => true,
        [0xe8 | 0xe9 | 0x50..=0x5f, ..] => true,
        [0xff, m, ..] => matches!(m >> 3 & 7, 2 | 4 | 6),
        _ => false,
    };
    let is_changed = to.wrapping_sub(at) == 1 && pieces.iter().any(|p| p.at == to && !same(p));
    to + is_changed as u64
}

/// The function around an address, for a reader.
pub fn whose(names: &Names, at: u64) -> String {
    let near = names.functions.range(..=at).next_back();
    let f = near.filter(|(from, f)| at == **from || at - **from < f.size as u64);
    f.filter(|f| !f.1.name.is_empty()).map_or(String::new(), |f| format!(" in {}", f.1.name))
}

/// The names with the addresses of the new file, and the names of jumps at old places. `size` gets
/// an address and where the next function starts.
pub fn rename(
    names: &Names,
    pieces: &[Piece],
    there: impl Fn(u64) -> bool,
    starts: impl IntoIterator<Item = u64>,
    size: impl Fn(u64, u64) -> u32,
) -> (Names, Vec<(u64, String)>) {
    let mut out = Names { types: names.types.clone(), ..Names::default() };
    let mut jumps = vec![];
    for p in pieces {
        let mut f = names.functions.get(&p.at).cloned().unwrap_or_default();
        if f.name.is_empty() {
            // parts of functions that are replaced in place have no name of their own
            if !p.moves {
                continue;
            }
            f.name = format!("func_{:x}", p.at)
        }
        if p.moves && there(p.at) {
            jumps.push((p.at, format!("j_{}", f.name)))
        }
        f.size = p.code;
        out.functions.insert(p.to, f);
    }
    let known: BTreeSet<u64> = names.functions.keys().copied().chain(starts).collect();
    let stays = |at: u64| there(at) && !pieces.iter().any(|p| p.at == at);
    for (at, f) in names.functions.iter().filter(|x| stays(*x.0)) {
        let mut f: Function = f.clone();
        // its new code was refused
        f.forget_new_code();
        if f.size == 0 {
            f.size = size(*at, known.range(at + 1..).next().copied().unwrap_or(u64::MAX))
        }
        out.functions.insert(*at, f);
    }
    let live = |at: &u64| there(*at) && !pieces.iter().any(|p| p.covers(*at));
    out.data = names.data.iter().filter(|x| live(x.0)).map(|x| (*x.0, x.1.clone())).collect();
    out.notes = names.notes.iter().filter(|x| live(x.0)).map(|x| (*x.0, x.1.clone())).collect();
    (out, jumps)
}

/// Name of the file without its folder and its last ending.
pub fn stem(name: &str) -> &str {
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    name.rsplit_once('.').map_or(name, |n| n.0)
}

pub fn some<T>(list: &[T], show: impl Fn(&T) -> String) -> String {
    let first: Vec<String> = list.iter().take(5).map(show).collect();
    let more = if list.len() > 5 { format!(" and {} more", list.len() - 5) } else { String::new() };
    first.join(", ") + &more
}

pub fn u16_at(d: &[u8], at: usize) -> u16 {
    at.checked_add(2).and_then(|e| d.get(at..e)).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}

pub fn u32_at(d: &[u8], at: usize) -> u32 {
    at.checked_add(4).and_then(|e| d.get(at..e)).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn u64_at(d: &[u8], at: usize) -> u64 {
    u32_at(d, at) as u64 | (u32_at(d, at.saturating_add(4)) as u64) << 32
}

pub fn put(d: &mut [u8], at: usize, b: &[u8]) -> bool {
    match at.checked_add(b.len()).and_then(|e| d.get_mut(at..e)) {
        Some(to) => {
            to.copy_from_slice(b);
            true
        }
        None => false,
    }
}

pub fn put32(d: &mut [u8], at: usize, v: u32) {
    put(d, at, &v.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_that_stays_only_fits_some_instructions() {
        // jmp [rip], call, push rbx, and xor eax, eax, which gets another size
        for (bytes, to) in [
            (vec![0xff, 0x25, 0, 0, 0, 0], 16),
            (vec![0xe8, 0, 0, 0, 0], 16),
            (vec![0x53; 6], 16),
            (vec![0x31, 0xc0], 17),
        ] {
            let new = New { at: 16, bytes, ..New::default() };
            let code = new.bytes.len() as u32;
            let mut p = [Piece { new: &new, at: 16, room: 6, code, to: 16, moves: false, tight: None, gone: false }];
            assert_eq!((arrival(&p, (15, 16)), arrival(&p, (14, 16)), arrival(&p, (15, 17))), (to, 16, 17));
            p[0].moves = true;
            assert_eq!(arrival(&p, (15, 16)), 16)
        }
    }

    #[test]
    fn a_jump_never_reaches_into_the_next_function() {
        let cases: [(&[u8], u32, bool); 14] = [
            // ret, and a function right behind it: xor eax, eax; ret
            (&[0xc3, 0x31, 0xc0, 0xc3, 0xcc, 0xcc], 0, false),
            (&[0xc3, 0x0f, 0x1f, 0x80, 0, 0, 0, 0, 0xc3], 0, true),
            (&[0xb8, 1, 0, 0, 0, 0xc3], 0, true),
            // je +2; xor eax, eax; ret
            (&[0x74, 0x02, 0x31, 0xc0, 0xc3], 0, true),
            // a jump over a byte of junk, over a function, and to another function
            (&[0xeb, 0x01, 0xe8, 0x31, 0xc0, 0xc3], 0, true),
            (&[0xeb, 0x01, 0xc3, 0x31, 0xc0, 0xc3], 0, false),
            (&[0xeb, 0x20, 0x31, 0xc0, 0xc3], 0, false),
            // a breakpoint and ret, then filler or a function
            (&[0xcc, 0xc3, 0xcc, 0xcc, 0xcc, 0x55], 0, true),
            (&[0xcc, 0xc3, 0x31, 0xc0, 0xc3], 0, false),
            (&[0xcc, 0xcc, 0xcc, 0x31, 0xc0, 0xc3], 0, false),
            // nothing but zeros, and data that begins with some
            (&[0xc3, 0, 0, 0, 0, 0, 0], 0, true),
            (&[0xc3, 0, 0, 0, 0, 0, 0xf0, 0x3f], 0, false),
            // the size is known
            (&[0x31, 0xc0, 0xc3, 0x66, 0x90, 0xc3], 3, true),
            (&[0x31, 0xc0, 0xc3, 0x31, 0xc0, 0xc3], 3, false),
        ];
        for (at, (code, room, fits)) in [0x401000u64, 0x1_4000_1000].into_iter().flat_map(|at| cases.map(|c| (at, c))) {
            let new = [New { at, room, bytes: vec![0xc3; 7], ..New::default() }];
            let byte = |a: u64| code.get((a - at) as usize).copied();
            let mut refused = vec![];
            let mut all = choose(&new, |_| Some(at + 0x1000), byte, |_| None, |_| false, &mut refused).unwrap();
            // a place that disappears needs no jump
            let mut lost = all.clone();
            lost.iter_mut().for_each(|p| p.leaves(true));
            assert!(!keep_entered(&mut lost, [], &mut vec![], &mut vec![]) && lost.len() == all.len());

            assert_eq!(keep_entered(&mut all, [], &mut vec![], &mut refused), room == 0 && !fits);
            assert_eq!((all.len(), refused.len()), (fits as usize, !fits as usize), "{at:#x} {code:x?}");
            assert!(all.iter().all(|p| p.moves && p.room == JUMP))
        }
    }

    #[test]
    fn a_place_that_disappears_leaves_the_next_function_alone() {
        // ret, and a function right behind it that other new code calls
        let code = [0xc3u8, 0x31, 0xc0, 0xc3];
        let fixes = vec![Fix { at: 1, kind: FixKind::Relative { more: 0 }, to: FixTo::At(0x401001) }];
        let new = [
            New { at: 0x401000, bytes: vec![0xc3; 7], ..New::default() },
            New { at: 0x401100, room: 16, bytes: vec![0xe8, 0, 0, 0, 0, 0xc3], fixes, ..New::default() },
        ];
        let byte = |a: u64| code.get((a - 0x401000) as usize).copied();
        let mut refused = vec![];
        let mut all = choose(&new, |_| Some(0x402000), byte, |_| None, |_| false, &mut refused).unwrap();
        assert!(all.len() == 2 && refused.is_empty(), "{refused:?}");
        let next = || [("a name".to_string(), 0x401001)];
        all[0].leaves(true);
        assert!(!keep_entered(&mut all, next(), &mut vec![], &mut refused) && all.len() == 2);

        // the part around it stays after all
        all[0].leaves(false);
        assert!(keep_entered(&mut all, next(), &mut vec![], &mut refused));
        assert_eq!((all.len(), all[0].at, refused.len(), refused[0].0), (1, 0x401100, 1, 0x401000))
    }

    #[test]
    fn a_refused_function_has_no_lines_of_new_code() {
        let made = Function { name: "f".into(), size: 0x50, lines: vec![(0, 0x401000)], ..Function::default() };
        let given = Function { name: "g".into(), size: 0x20, ..Function::default() };
        let functions = [(0x401000, made), (0x401100, given.clone())].into();
        let names = Names { functions, ..Names::default() };
        let (out, jumps) = rename(&names, &[], |_| true, [], |_, _| 9);
        let old = Function { name: "f".into(), size: 9, ..Function::default() };
        assert_eq!((&out.functions[&0x401000], &out.functions[&0x401100], jumps.len()), (&old, &given, 0))
    }

    #[test]
    fn a_part_of_a_function_that_has_to_move_jumps_back() {
        // call [rel 402000h] in the place of a call and the byte behind it
        let fixes = vec![Fix { at: 2, kind: FixKind::Relative { more: 0 }, to: FixTo::At(0x402000) }];
        let (bytes, back) = (vec![0xff, 0x15, 0, 0, 0, 0], Some(0x401006));
        let new = [New { at: 0x401000, room: 6, bytes, data: 6, fixes, back, ..New::default() }];
        let (mut notes, mut refused) = (vec![], vec![]);
        let mut all = choose(&new, |_| Some(0x402000), |_| None, |_| None, |_| false, &mut refused).unwrap();
        // it stays where it is as long as nothing enters it
        assert!(!all[0].moves);
        assert_eq!(all[0].bytes(0x400000, |a| a), [0xff, 0x15, 0xfa, 0x0f, 0, 0]);

        assert!(keep_entered(&mut all, [("something".to_string(), 0x401005)], &mut notes, &mut refused));
        assert!(all[0].moves && refused.is_empty() && notes[0].contains("exception"), "{notes:?} {refused:?}");
        all[0].to = 0x403000;
        let code = all[0].bytes(0x400000, |a| a);
        // jmp 401006h
        assert_eq!(code, [0xff, 0x15, 0xfa, 0xef, 0xff, 0xff, 0xe9, 0xfb, 0xdf, 0xff, 0xff]);
        assert_eq!((code.len(), all[0].old_place(&code)), (all[0].size(), vec![0xe9, 0xfb, 0x1f, 0, 0]))
    }
}
