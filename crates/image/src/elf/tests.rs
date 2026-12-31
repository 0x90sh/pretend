//! Small programs that are built in memory, each with one thing that new code could break.

use super::*;
use crate::New;

/// Where libraries are in the run that new code comes from.
const RUN: u64 = 0x7fff_0000_0000;

struct Load {
    flags: u32,
    at: u64,
    from: u64,
    b: Vec<u8>,
    size: u64,
}

struct Plain {
    wide: bool,
    /// Loaded at any address.
    moves: bool,
    entry: u64,
    /// Place of the program header table, 0 for the one behind the header.
    table: u64,
    loads: Vec<Load>,
    /// Kind, address, length and alignment of other segments.
    parts: Vec<(u32, u64, u64, u64)>,
}

impl Plain {
    /// Every part is at the place in the file that its address says.
    fn new(wide: bool, loads: Vec<(u32, u64, Vec<u8>)>) -> Plain {
        let load = |(flags, at, b): (u32, u64, Vec<u8>)| Load { flags, at, from: at, size: b.len() as u64, b };
        let loads = loads.into_iter().map(load).collect();
        Plain { wide, moves: true, entry: 0x1000, table: 0, loads, parts: vec![] }
    }

    fn file(&self) -> Vec<u8> {
        let shape = if self.wide { &WIDE } else { &NARROW };
        let part = |(kind, at, len, align): &(u32, u64, u64, u64)| {
            let l = self.loads.iter().find(|l| *at >= l.at && *at - l.at < l.size).unwrap();
            let from = l.from + (at - l.at);
            Segment { kind: *kind, flags: 4, from, at: *at, len: *len, size: *len, align: *align }
        };
        let mut rows: Vec<Segment> = self.parts.iter().map(part).collect();
        let load = |l: &Load| {
            let (flags, from, at, len, size) = (l.flags, l.from, l.at, l.b.len() as u64, l.size);
            Segment { kind: LOAD, flags, from, at, len, size, align: PAGE }
        };
        rows.extend(self.loads.iter().map(load));
        let mut d = vec![];
        for l in &self.loads {
            d.resize(d.len().max(l.from as usize + l.b.len()), 0);
            put(&mut d, l.from as usize, &l.b);
        }
        let table = if self.table == 0 { shape.header } else { self.table };
        let (class, machine) = if self.wide { (2, 62u16) } else { (1, 3) };
        put(&mut d, 0, &[0x7f, b'E', b'L', b'F', class, 1, 1]);
        put(&mut d, 16, &[if self.moves { 3 } else { 2 }, machine].map(u16::to_le_bytes).concat());
        put(&mut d, 24, &number(self.entry, self.wide));
        put(&mut d, shape.segments, &number(table, self.wide));
        let counts = [shape.segment as u16, rows.len() as u16, shape.section as u16, 0, 0];
        put(&mut d, shape.counts, &counts.map(u16::to_le_bytes).concat());
        put(&mut d, table as usize, &rows.iter().flat_map(|s| s.bytes(self.wide)).collect::<Vec<u8>>());
        d
    }

    fn with(&self, p: &Patch) -> (Made, File) {
        changed(&self.file(), p)
    }
}

fn changed(file: &[u8], p: &Patch) -> (Made, File) {
    let made = make(file, "a", p, &Names::default()).unwrap();
    let f = File::read(&made.file).unwrap();
    (made, f)
}

fn filled(len: usize, with: u8, parts: &[(usize, &[u8])]) -> Vec<u8> {
    let mut b = vec![with; len];
    parts.iter().for_each(|(at, x)| b[*at..at + x.len()].copy_from_slice(x));
    b
}

/// Numbers of the size of an address.
fn words(wide: bool, list: &[u64]) -> Vec<u8> {
    list.iter().flat_map(|v| number(*v, wide)).collect()
}

/// The dynamic table with its end.
fn tags(wide: bool, list: &[(u64, u64)]) -> Vec<u8> {
    let rows: Vec<u64> = list.iter().chain(&[(0, 0)]).flat_map(|t| [t.0, t.1]).collect();
    words(wide, &rows)
}

/// Seven bytes of new code that return.
fn new(at: u64, room: u32) -> New {
    New { at, room, bytes: vec![0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3], ..New::default() }
}

fn says(m: &Made, text: &str) {
    assert!(m.notes.iter().any(|n| n.contains(text)), "{text:?} {:?}", m.notes)
}

/// Where a 32-bit field leads that is relative to its end.
fn leads(f: &File, field: u64) -> u64 {
    let b = f.slice(field, 4).unwrap();
    f.cut((field + 4).wrapping_add(i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64))
}

#[test]
fn places_of_the_short_table_in_replaced_code_go() {
    for wide in [true, false] {
        let w = if wide { 8 } else { 4 };
        let bit = |at: u64| 2 << ((at - 0x1018 - w) / w);
        let rows = words(wide, &[0x1018, 1 | bit(0x1020) | bit(0x1040), 0x3000, 1 | 2]);
        let table = tags(wide, &[(36, 0x2100), (35, 4 * w), (37, w)]);
        let mut p = Plain::new(
            wide,
            vec![
                (5, 0x1000, filled(0x100, 0xcc, &[(0, &[0xc3])])),
                (4, 0x2000, filled(0x200, 0, &[(0, &table), (0x100, &rows)])),
                (6, 0x3000, vec![0; 0x20]),
            ],
        );
        p.parts.push((DYNAMIC, 0x2000, table.len() as u64, 8));
        let old = File::read(&p.file()).unwrap().packed();
        assert_eq!(old, BTreeSet::from([0x1018, 0x1020, 0x1040, 0x3000, 0x3000 + w]));
        let (_, f) = p.with(&Patch { new: vec![new(0x1010, 0x20)], ..Patch::default() });
        assert_eq!(f.packed(), BTreeSet::from([0x1040, 0x3000, 0x3000 + w]));
        assert_eq!(f.slice(0x1010, 7).unwrap(), new(0, 0).bytes);
    }
}

#[test]
fn any_place_can_leave_the_short_table() {
    let mut seed = 1u32;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as u64
    };
    for i in 0..60 {
        let wide = i % 2 == 0;
        let w = if wide { 8 } else { 4 };
        let mut rows = vec![];
        for _ in 0..12 {
            rows.push(0x10000 + next() % 0x1000 * w);
            rows.extend((0..next() % 4).map(|_| (next() << 32 | next()) & (next() << 32 | next()) | 1))
        }
        let table = tags(wide, &[(36, 0x2100), (35, rows.len() as u64 * w)]);
        let content = filled(0x400, 0, &[(0, &table), (0x100, &words(wide, &rows))]);
        let mut p = Plain::new(wide, vec![(4, 0x2000, content)]);
        p.parts.push((DYNAMIC, 0x2000, table.len() as u64, 8));
        let mut f = File::read(&p.file()).unwrap();
        let (gone, stay): (BTreeSet<u64>, BTreeSet<u64>) = f.packed().into_iter().partition(|_| next() % 3 == 0);
        f.unlist(&gone);
        assert_eq!(f.packed(), stay)
    }
}

#[test]
fn the_table_of_segments_is_found_after_a_part_before_it_goes() {
    for (wide, moves) in [(true, true), (true, false), (false, false)] {
        let code = filled(0x1000, 0xcc, &[(0, &[0xc3])]);
        let data = filled(0x400, 0, &[(0, &[1, 2, 3])]);
        let parts = vec![(5, 0x1000, code), (5, 0x2000, vec![0xcc; 0x1000]), (6, 0x3000, data)];
        let p = Plain { moves, table: 0x3100, ..Plain::new(wide, parts) };
        let (made, f) = p.with(&Patch { remove: vec![(0x2000, 0x3000)], ..Patch::default() });
        says(&made, "segments removed: 0x2000");
        assert_eq!(f.table().0, 0x2100);
        assert_eq!(f.loads().map(|s| (s.at, s.from)).collect::<Vec<_>>(), [(0x1000, 0x1000), (0x3000, 0x2000)]);
        assert_eq!(f.slice(0x3000, 3).unwrap(), [1, 2, 3])
    }
}

#[test]
fn code_that_a_jump_does_not_reach_is_refused() {
    let old = [0x31, 0xc0, 0xc3];
    let code = filled(0x100, 0xcc, &[(0, &[0xc3]), (0x10, &old), (0x40, &old), (0x60, &old)]);
    let mut p = Plain::new(true, vec![(5, 0x1000, code), (6, 0x3000, vec![0; 16])]);
    p.loads[1].size = 3 << 30;
    // lea rax, [rip + end of the data]; ret
    let to = FixTo::At(0x3000 + (3 << 30) - 16);
    let far = New {
        bytes: vec![0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3],
        fixes: vec![Fix { at: 3, kind: FixKind::Relative { more: 0 }, to }],
        ..new(0x1060, 0x10)
    };
    let (made, f) = p.with(&Patch { new: vec![new(0x1010, 0), new(0x1040, 0x10), far], ..Patch::default() });
    let mut refused: Vec<u64> = made.refused.iter().map(|r| r.0).collect();
    refused.sort();
    assert_eq!(refused, [0x1010, 0x1060], "{:?}", made.refused);
    assert!(made.refused.iter().all(|r| r.1.contains("does not reach")), "{:?}", made.refused);
    assert_eq!((f.slice(0x1010, 3).unwrap(), f.slice(0x1060, 3).unwrap()), (&old[..], &old[..]));
    assert_eq!((f.slice(0x1040, 7).unwrap(), f.loads().count()), (&new(0, 0).bytes[..], 2))
}

#[test]
fn notes_stay_if_the_table_of_segments_can_move() {
    let code = filled(0x100, 0xcc, &[(0, &[0xc3]), (0x10, &[0x31, 0xc0, 0xc3]), (0x40, &[0x31, 0xc0, 0xc3])]);
    let mut p = Plain::new(true, vec![(5, 0x1000, code), (4, 0x2000, vec![0; 0x40])]);
    p.parts = vec![(NOTE, 0x2000, 0x20, 8), (NOTE, 0x2020, 0x20, 4), (PROPERTY, 0x2000, 0x20, 8)];
    let kinds = |f: &File| f.segments.iter().map(|s| (s.kind, s.align)).collect::<Vec<_>>();
    let one = |at| Patch { new: vec![new(at, 0)], ..Patch::default() };
    let load = (LOAD, PAGE);
    let (_, f) = p.with(&one(0x1010));
    assert_eq!(kinds(&f), [(NOTE, 8), (NOTE, 4), (PROPERTY, 8), load, load, load]);
    let new = f.loads().last().copied().unwrap();
    assert_eq!((f.table().0, new.at, new.from), (new.from, 0x3000, 0x3000));

    // here older kernels would not find it, so what a note says twice goes first
    p.loads[1].from = 0x6000;
    let (made, f) = p.with(&one(0x1010));
    assert_eq!(kinds(&f), [(NOTE, 8), (NOTE, 4), load, load, load]);
    // the new segment has room for more
    let (_, f) = changed(&made.file, &one(0x1040));
    assert_eq!(kinds(&f), [(NOTE, 8), (NOTE, 4), load, load, load]);
    p.parts.pop();
    assert_eq!(kinds(&p.with(&one(0x1010)).1), [(NOTE, 8), load, load, load])
}

/// A library with symbols for a function at 0x1010, whose kind is not told, and for data at 0x3000.
fn library(wide: bool) -> Plain {
    let shape = if wide { &WIDE } else { &NARROW };
    let w = if wide { 8 } else { 4 };
    let row = |name, info, section, at| SymbolRow { name, info, other: 0, section, at, size: 0 }.bytes(wide);
    let symbols = [row(0, 0, 0, 0), row(1, 0x10, 1, 0x1010), row(9, 0x11, 2, 0x3000)].concat();
    let strings = b"\0handler\0base\0";
    // the function, what is behind its start, and the function again
    let more = [(1, 0), (1, 0x20), (2, 0x1010u64.wrapping_sub(0x3000))];
    let mut relocs = vec![];
    for (i, (symbol, more)) in (0..).zip(more) {
        let kind = symbol << (if wide { 32 } else { 8 }) | WHOLE as u64;
        relocs.extend(words(wide, &[0x3000 + i * w, kind]));
        relocs.extend(words(wide, &[more][..wide as usize]))
    }
    let data = if wide { vec![0; 0x20] } else { filled(0x20, 0, &[(0, &words(wide, &more.map(|m| m.1)))]) };
    let [at, len, each, _] = shape.relocs;
    let lists = [(at, 0x2300), (len, relocs.len() as u64), (each, shape.reloc)];
    let table = tags(wide, &[&[(5, 0x2200), (6, 0x2100), (10, strings.len() as u64)][..], &lists].concat());
    let tables: [(usize, &[u8]); 4] = [(0, &table), (0x100, &symbols), (0x200, strings), (0x300, &relocs)];
    let code = filled(0x100, 0xcc, &[(0, &[0xc3]), (0x10, &[0x31, 0xc0]), (0x30, &[0x31, 0xc0, 0xc3])]);
    let loads = vec![(5, 0x1000, code), (4, 0x2000, filled(0x400, 0, &tables)), (6, 0x3000, data)];
    let mut p = Plain::new(wide, loads);
    p.parts.push((DYNAMIC, 0x2000, table.len() as u64, 8));
    p
}

#[test]
fn addresses_with_symbols_follow_the_function() {
    for wide in [true, false] {
        let (made, f) = library(wide).with(&Patch { new: vec![new(0x1010, 0x30)], ..Patch::default() });
        says(&made, "the old code of 0x1010 stays");
        let to = made.moved[0].1;
        assert_eq!((made.moved.len(), f.symbol(1).unwrap().at), (1, to));
        assert_eq!(f.relocs().iter().map(|r| f.leads_to(r).unwrap()).collect::<Vec<_>>(), [to, 0x1030, to]);
        assert_eq!(f.slice(0x1030, 3).unwrap(), [0x31, 0xc0, 0xc3]);
        assert_eq!((leads(&f, 0x1011), f.slice(to, 7).unwrap()), (to, &new(0, 0).bytes[..]))
    }
}

#[test]
fn a_part_stays_if_something_leads_there_that_cannot_change() {
    let patch = Patch { new: vec![new(0x2000, 0x20)], remove: vec![(0x2000, 0x3000)], ..Patch::default() };
    // a short jump to 2000h, then a long one
    for (jump, stays) in [(&[0xeb, 0x0e][..], true), (&[0xe9, 0x0b, 0, 0, 0][..], false)] {
        let code = filled(0x1000, 0xcc, &[(0xff0, jump)]);
        let p = Plain { entry: 0x1ff0, ..Plain::new(true, vec![(5, 0x1000, code), (5, 0x2000, vec![0xc3; 0x100])]) };
        let (made, f) = p.with(&patch);
        assert_eq!(made.stays, stays, "{:?}", made.notes);
        if stays {
            says(&made, "it is used from 0x1ff0");
            assert_eq!(leads(&f, 0x2001), made.moved[0].1)
        } else {
            assert_eq!((leads(&f, 0x1ff1), f.loads().count()), (made.moved[0].1, 2))
        }
    }
}

#[test]
fn a_part_that_stays_keeps_the_function_behind_a_short_one() {
    // two functions of three bytes at 2000h, of which the unwind data may have the second one
    let old = [0x31, 0xc0, 0xc3, 0x31, 0xc9, 0xc3];
    // jmp 2000h, then jmp 2080h
    let cases = [([0xe9, 0xfb, 0x0f, 0, 0], 0x2003u64, false), ([0xe9, 0x7b, 0x10, 0, 0], 0x2080, true)];
    for (jump, known, stays) in cases {
        let start = (known.wrapping_sub(0x3000) as u32).to_le_bytes();
        let table = [&[1u8, 0x1b, 3, 0x3b][..], &[0; 4], &1u32.to_le_bytes(), &start, &[0; 4]].concat();
        let code = filled(0x100, 0xcc, &[(0, &jump)]);
        let hidden = filled(0x100, 0xcc, &[(0, &old), (0x80, &[0xc3])]);
        let mut p = Plain::new(true, vec![(5, 0x1000, code), (5, 0x2000, hidden), (4, 0x3000, table)]);
        p.parts.push((UNWIND, 0x3000, 20, 4));
        let patch = Patch { new: vec![new(0x2000, 0)], remove: vec![(0x2000, 0x3000)], ..Patch::default() };
        let (made, f) = p.with(&patch);
        assert_eq!((made.stays, made.moved.is_empty()), (stays, stays), "{:?} {:?}", made.notes, made.refused);
        if stays {
            assert_eq!((made.refused[0].0, f.slice(0x2000, 6).unwrap()), (0x2000, &old[..]))
        } else {
            assert_eq!((leads(&f, 0x1001), made.refused.len()), (made.moved[0].1, 0))
        }
    }
}

#[test]
fn what_the_loader_calls_keeps_its_code() {
    for (wide, tag) in [(true, 12), (true, 13), (false, 12), (false, 13)] {
        let table = tags(wide, &[(tag, 0x1018)]);
        let old = [0x31, 0xc0, 0xc3];
        let code = filled(0x100, 0xcc, &[(0, &[0xc3]), (0x10, &old), (0x18, &old)]);
        let mut p = Plain::new(wide, vec![(5, 0x1000, code), (4, 0x2000, table.clone())]);
        p.parts.push((DYNAMIC, 0x2000, table.len() as u64, 8));
        let (made, f) = p.with(&Patch { new: vec![new(0x1010, 0x20)], ..Patch::default() });
        says(&made, "the old code of 0x1010 stays: the loader leads to 0x1018");
        assert_eq!((made.moved.len(), f.slice(0x1018, 3).unwrap()), (1, &old[..]))
    }
}

#[test]
fn code_behind_a_changed_place_keeps_a_part() {
    // six bytes that change, then jmp 2010h
    let code = filled(0x100, 0xcc, &[(0, &[0x90; 6]), (6, &[0xe9, 0x05, 0x10, 0, 0])]);
    let p = Plain::new(true, vec![(5, 0x1000, code), (5, 0x2000, vec![0xc3; 0x100])]);
    let place = New { at: 0x1000, room: 6, bytes: vec![0x90; 6], back: Some(0x1006), ..New::default() };
    let (made, _) = p.with(&Patch { new: vec![place], remove: vec![(0x2000, 0x3000)], ..Patch::default() });
    assert!(made.stays, "{:?}", made.notes);
    says(&made, "it is used from 0x1006")
}

#[test]
fn addresses_relative_to_the_table_of_slots_keep_a_part() {
    // lea eax, [ebx - 1000h]; ret
    let code = |more: i32| [&[0x8du8, 0x83][..], &more.to_le_bytes(), &[0xc3]].concat();
    let cases = [
        (true, 0x3000, -0x1000, true),
        (false, 0x3000, -0x1000, true),
        (true, 0x3000, 0x10000, false),
        // so short a distance is no address elsewhere
        (true, 0x1080, 0xf80, true),
    ];
    for (moves, got, more, stays) in cases {
        let table = tags(false, &[(3, got)]);
        let code = filled(0x100, 0xcc, &[(0, &code(more))]);
        let loads =
            vec![(5, 0x1000, code), (5, 0x2000, vec![0xc3; 0x100]), (6, 0x3000, vec![0; 16]), (4, 0x4000, table)];
        let mut p = Plain { moves, ..Plain::new(false, loads) };
        p.parts.push((DYNAMIC, 0x4000, 16, 4));
        let (made, _) = p.with(&Patch { remove: vec![(0x2000, 0x3000)], ..Patch::default() });
        assert_eq!(made.stays, stays, "{:?}", made.notes)
    }
}

#[test]
fn a_jump_does_not_end_in_the_next_function() {
    // two functions of three bytes, first with nothing but the entries, then with a table for searching
    let near = |to: u64, from: u64| (to.wrapping_sub(from) as u32).to_le_bytes();
    let entry = |at: u64, to: u64| {
        let head = [0x10u32.to_le_bytes(), near(at + 4, 0x2010)].concat();
        [head, [near(to, at + 8), 3u32.to_le_bytes(), [0; 4]].concat()].concat()
    };
    let common = [&[0x10u8, 0, 0, 0, 0, 0, 0, 0, 1][..], b"zR\0", &[1, 0x78, 0x10, 1, 0x1b, 0, 0, 0]].concat();
    let all = [common, entry(0x2024, 0x1013), entry(0x2038, 0x1010)].concat();
    let listed = [&[1u8, 0x1b, 0xff, 0xff][..], &near(0x2010, 0x2004), &[0; 8], &all, &[0; 4]].concat();
    let numbers = [near(0x2010, 0x2004), 1u32.to_le_bytes(), near(0x1013, 0x2000), [0; 4]].concat();
    let searched = [&[1u8, 0x1b, 3, 0x3b][..], &numbers].concat();
    for (data, starts) in [(listed, &[0x1013, 0x1010][..]), (searched, &[0x1013][..])] {
        for wide in [true, false] {
            // the second one begins with nops, which look like the space between functions
            let old = [0x31, 0xc0, 0xc3, 0x90, 0x90, 0xc3];
            let code = filled(0x100, 0xcc, &[(0, &[0xc3]), (0x10, &old)]);
            let mut p = Plain::new(wide, vec![(5, 0x1000, code), (4, 0x2000, data.clone())]);
            p.parts.push((UNWIND, 0x2000, data.len() as u64, 4));
            assert_eq!(File::read(&p.file()).unwrap().unwind_starts(), starts);
            let (made, f) = p.with(&Patch { new: vec![new(0x1010, 0)], ..Patch::default() });
            assert_eq!(made.refused.iter().map(|r| r.0).collect::<Vec<_>>(), [0x1010]);
            assert!(made.refused[0].1.contains("the unwind data of another function"), "{:?}", made.refused);
            assert_eq!(f.slice(0x1010, 6).unwrap(), old)
        }
    }
}

#[test]
fn functions_of_32_bit_programs_move() {
    let base = 0x804_8000;
    // call 10h; ret, then xor eax, eax; ret
    let start = [0xe8, 0x0b, 0, 0, 0, 0xc3];
    let code = filled(0x100, 0xcc, &[(0, &start), (0x10, &[0x31, 0xc0, 0xc3])]);
    let entry = base + 0x1000;
    let mut p =
        Plain { moves: false, entry, ..Plain::new(false, vec![(5, entry, code), (6, base + 0x2000, vec![0; 16])]) };
    (p.loads[0].from, p.loads[1].from) = (0x1000, 0x2000);
    let mut names = Names::default();
    names.functions.insert(entry + 0x10, crate::Function { name: "zero".into(), ..Default::default() });
    let patch = Patch { new: vec![new(entry + 0x10, 0)], ..Patch::default() };
    let made = make(&p.file(), "a", &patch, &names).unwrap();
    let f = File::read(&made.file).unwrap();
    let to = made.moved[0].1;
    assert_eq!((leads(&f, entry + 1), leads(&f, entry + 0x11), f.entry()), (to, to, entry));
    assert_eq!(f.slice(to, 7).unwrap(), new(0, 0).bytes);
    let symbols: Vec<(String, u64)> = sections::old_symbols(&f).into_iter().map(|s| (s.name, s.at)).collect();
    assert_eq!(symbols, [("j_zero".to_string(), entry + 0x10), ("zero".to_string(), to)])
}

#[test]
fn a_program_gets_more_imports() {
    for wide in [true, false] {
        let shape = if wide { &WIDE } else { &NARROW };
        let strings = b"\0write\0libc.so.6\0GLIBC_2.2.5\0";
        let row = |name, info| SymbolRow { name, info, ..SymbolRow::default() }.bytes(wide);
        let symbols = [row(0, 0), row(1, 0x12)].concat();
        let kind = 1 << (if wide { 32 } else { 8 }) | SLOT as u64;
        let relocs = words(wide, &[0x3000, kind, 0][..if wide { 3 } else { 2 }]);
        let hashes = [1u32, 2, 1, 0, 0].map(u32::to_le_bytes).concat();
        let halves = |l: &[u16]| l.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        let need = [[7u32, 16, 0].map(u32::to_le_bytes).concat(), 0x0969_1a75u32.to_le_bytes().to_vec()].concat();
        let need = [halves(&[1, 1]), need, halves(&[0, 2]), [17u32, 0].map(u32::to_le_bytes).concat()].concat();
        let [at, len, each, _] = shape.relocs;
        let table = [
            (1, 7),
            (4, 0x2380),
            (5, 0x2280),
            (6, 0x2200),
            (10, strings.len() as u64),
            (at, 0x2300),
            (len, relocs.len() as u64),
            (each, shape.reloc),
            (0x6fff_fff0, 0x23a0),
            (0x6fff_fffe, 0x23c0),
            (0x6fff_ffff, 1),
        ];
        let table = tags(wide, &table);
        let tables: [(usize, &[u8]); 8] = [
            (0, &table),
            (0x180, b"/lib/ld.so\0"),
            (0x200, &symbols),
            (0x280, strings),
            (0x300, &relocs),
            (0x380, &hashes),
            (0x3a0, &halves(&[0, 2])),
            (0x3c0, &need),
        ];
        let code = filled(0x100, 0xcc, &[(0, &[0xc3])]);
        let loads = vec![(5, 0x1000, code), (4, 0x2000, filled(0x400, 0, &tables)), (6, 0x3000, vec![0; 16])];
        let mut p = Plain { moves: wide, ..Plain::new(wide, loads) };
        p.parts = vec![(INTERP, 0x2180, 11, 1), (DYNAMIC, 0x2000, table.len() as u64, 8)];

        // a call through each slot
        let call = |at: u64, to: &[u64]| {
            let kind = if wide { FixKind::Relative { more: 0 } } else { FixKind::Absolute32 };
            let fixes = to.iter().zip(0..).map(|(to, i)| Fix { at: 6 * i + 2, kind, to: FixTo::At(*to) });
            let bytes = [[0xff, 0x15, 0, 0, 0, 0].repeat(to.len()), vec![0xc3]].concat();
            New { bytes, fixes: fixes.collect(), ..new(at, 0x20) }
        };
        let import = |at: u64, library: &str, name: &str| (RUN + at, library.to_string(), name.to_string());
        let imports = vec![
            import(0, "libc.so.6", "read@GLIBC_2.2.5"),
            import(8, "libc.so.6", "write"),
            import(16, "libm.so.6", "cos"),
            import(24, "libm.so.6", "sin"),
        ];
        let patch = Patch { new: vec![call(0x1010, &[RUN, RUN + 8, RUN + 16])], imports, ..Patch::default() };
        let (made, f) = p.with(&patch);
        assert!(made.refused.is_empty() && made.moved.is_empty(), "{:?}", made.refused);
        says(&made, "new imports: read of libc.so.6, cos of libm.so.6");
        let slots = |f: &File| {
            let name = |r: &Reloc| (f.symbol(r.symbol as u64).unwrap().name, r.at);
            f.relocs().iter().map(name).collect::<Vec<(String, u64)>>()
        };
        let one = |name: &str, at: u64| (name.to_string(), at);
        let slot = |f: &File, field: u64| match wide {
            true => leads(f, field),
            false => u32::from_le_bytes(f.slice(field, 4).unwrap().try_into().unwrap()) as u64,
        };
        let [read, write, cos] = [0x1012, 0x1018, 0x101e].map(|at| slot(&f, at));
        assert_eq!(slots(&f), [one("write", 0x3000), one("read", read), one("cos", cos)]);
        assert_eq!(write, 0x3000);
        let around = |at: u64| f.loads().find(|s| s.has(at)).unwrap().flags;
        assert_eq!((around(read), around(cos), around(f.tag(6).unwrap())), (6, 6, 5));
        let libraries = |f: &File| {
            let names = f.tag(5).unwrap();
            let rows = f.dynamic_rows().into_iter().filter(|r| r.0 == 1);
            rows.map(|r| text(&f.b, f.place(names + r.1).unwrap() as u64)).collect::<Vec<_>>()
        };
        assert_eq!(libraries(&f), ["libc.so.6", "libm.so.6"]);
        assert_eq!(f.slice(f.tag(0x6fff_fff0).unwrap(), 8).unwrap(), halves(&[0, 2, 2, 1]));
        let named = |n: &str| f.sections.iter().find(|s| s.name == n).unwrap();
        let symbols = named(".dynsym");
        assert_eq!((symbols.at, symbols.size, f.dynamic_symbols()), (f.tag(6).unwrap(), 4 * shape.symbol, 4));
        assert_eq!(f.sections[symbols.link as usize].name, ".dynstr");
        assert_eq!(f.slice(f.tag(4).unwrap() + 4, 4).unwrap(), 4u32.to_le_bytes());
        assert_eq!(f.segment(DYNAMIC).unwrap().at, named(".dynamic").at);

        let (new, imports) = (vec![call(0x1010, &[RUN + 8])], vec![import(8, "libc.so.6", "write")]);
        let patch = Patch { new, imports, remove: vec![(0x3000, 0x4000)], ..Patch::default() };
        assert!(p.with(&patch).0.stays, "new code reads the slot there");

        // what is there now counts as known, and a version that is new gets a number of its own
        let imports = vec![import(0, "libm.so.6", "cos"), import(8, "libm.so.6", "sin@GLIBC_2.27")];
        let patch = Patch { new: vec![call(0x1040, &[RUN, RUN + 8])], imports, ..Patch::default() };
        let (_, f) = changed(&made.file, &patch);
        assert_eq!((slot(&f, 0x1042), slots(&f).len()), (cos, 4));
        assert_eq!(slots(&f)[3], one("sin", slot(&f, 0x1048)));
        assert_eq!(libraries(&f), ["libc.so.6", "libm.so.6"]);
        assert_eq!(f.slice(f.tag(0x6fff_fff0).unwrap(), 10).unwrap(), halves(&[0, 2, 2, 1, 3]));
        assert_eq!(f.tag(0x6fff_ffff), Some(2))
    }
}

/// Entries for code and the table for searching them, whose address comes next. Each range of code has
/// an address, a length, and the address of a table for exceptions or 0.
fn entries(wide: bool, at: u64, list: &[(u64, u32, u64)]) -> (Vec<u8>, u64) {
    let near = |to: u64, from: u64| (to.wrapping_sub(from) as u32).to_le_bytes();
    let [stack, back, word] = if wide { [7u8, 16, 8] } else { [4, 8, 4] };
    let head =
        [&[28u8, 0, 0, 0, 0, 0, 0, 0, 1][..], b"zPLR\0", &[1, word.wrapping_neg() & 0x7f, back, 7, 0x1b]].concat();
    let forms = [0x1b, 0x1b, 12, stack, word, 0x80 | back, 1, 0, 0];
    let mut b = [&head[..], &near(HANDLER, at + 19), &forms].concat();
    let mut rows = vec![];
    for (from, len, table) in list {
        let o = b.len() as u64;
        rows.push((*from, at + o));
        b.extend(
            [20u32.to_le_bytes(), (o as u32 + 4).to_le_bytes(), near(*from, at + o + 8), len.to_le_bytes()].concat(),
        );
        b.push(4);
        b.extend(if *table == 0 { [0; 4] } else { near(*table, at + o + 17) });
        // behind the first byte the stack pointer is a word lower
        b.extend([0x41, 14, 2 * word])
    }
    b.extend([0; 4]);
    let table = at + b.len() as u64;
    rows.sort();
    b.extend([[1, 0x1b, 3, 0x3b], near(at, table + 4), (rows.len() as u32).to_le_bytes()].concat());
    rows.iter().for_each(|(from, entry)| b.extend([near(*from, table), near(*entry, table)].concat()));
    (b, table)
}

/// What handles exceptions, and its table for one of the functions.
const HANDLER: u64 = 0x1080;
const HANDLED: u64 = 0x2800;

/// Three functions with unwind data, the second one catches exceptions itself.
fn catches(wide: bool) -> Plain {
    let old = [0x31, 0xc0, 0xc3];
    let code = filled(0x100, 0xcc, &[(0, &[0xc3]), (0x10, &old), (0x40, &old), (0x70, &old), (0x80, &old)]);
    let (b, table) = entries(wide, 0x2100, &[(0x1010, 0x20, 0), (0x1040, 0x20, HANDLED), (0x1070, 3, 0)]);
    let len = 0x2100 + b.len() as u64 - table;
    let mut p = Plain::new(wide, vec![(5, 0x1000, code), (4, 0x2000, filled(0x900, 0, &[(0x100, &b)]))]);
    p.parts.push((UNWIND, table, len, 4));
    p
}

/// `push rbx`, nops, `pop rbx` and `ret`, with the way to the caller. Up to 32 bytes stay at their place.
fn pushes(wide: bool, at: u64, len: u32) -> New {
    let word = if wide { 8 } else { 4 };
    let steps: [(u32, u8, u8, i32); 5] =
        [(0, 0, 4, word), (1, 0, 4, 2 * word), (1, 1, 3, 2 * word), (len - 1, 0, 4, word), (len - 1, 2, 3, 0)];
    let step = |(at, kind, r, n): (u32, u8, u8, i32)| [&at.to_le_bytes()[..], &[kind, r], &n.to_le_bytes()].concat();
    let bytes = [vec![0x53], vec![0x90; len as usize - 3], vec![0x5b, 0xc3]].concat();
    New { at, room: 0x20, bytes, unwind: steps.into_iter().flat_map(step).collect(), ..New::default() }
}

/// Address, length and whether it catches exceptions, for all code with unwind data.
fn described(f: &File) -> Vec<(u64, u64, bool)> {
    let all = frames::read(f).unwrap().list;
    let mut all: Vec<_> = all.iter().map(|e| (e.from, e.len, e.handles)).collect();
    all.sort();
    // debuggers go by the section, and the rest by the table
    let of = |name: &str| f.sections.iter().find(|s| s.name == name).map(|s| (s.at, s.size));
    let table = f.segment(UNWIND).map(|s| (s.at, s.size));
    assert_eq!((of(".eh_frame_hdr"), of(".eh_frame").unwrap().0), (table, frames::read(f).unwrap().start));
    assert_eq!(f.unwind_starts(), all.iter().map(|e| e.0).collect::<Vec<_>>());
    all
}

#[test]
fn new_code_gets_unwind_data_next_to_the_old() {
    for wide in [true, false] {
        let p = catches(wide);
        let (made, f) = p.with(&Patch { new: vec![pushes(wide, 0x1010, 40)], ..Patch::default() });
        assert!(!made.notes.iter().any(|n| n.contains("exception")), "{:?}", made.notes);
        let to = made.moved[0].1;
        // only the jump is left of the old code
        assert_eq!(described(&f), [(0x1010, 5, false), (0x1040, 0x20, true), (0x1070, 3, false), (to, 40, false)]);

        let all = frames::read(&f).unwrap();
        let target = |n: &frames::Near| {
            let b = f.slice(n.at, 4).unwrap();
            f.cut(n.at.wrapping_add(i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64))
        };
        assert_eq!(all.commons[0].near.iter().map(target).collect::<Vec<_>>(), [HANDLER]);
        let old = all.list.iter().find(|e| e.from == 0x1040).unwrap();
        assert_eq!(old.near.iter().map(target).collect::<Vec<_>>(), [0x1040, HANDLED]);
        let new = all.list.iter().find(|e| e.from == to).unwrap();
        let word = if wide { 8 } else { 4 };
        assert_eq!(f.slice(new.at + 16, 9).unwrap(), [0, 0x41, 14, 2 * word, 0x83, 2, 0x66, 14, word]);
        assert_eq!(f.slice(new.at + 25, 1).unwrap(), [0xc3]);

        // code that stays at its place loses the old entry
        let (made, f) = p.with(&Patch { new: vec![pushes(wide, 0x1010, 10)], ..Patch::default() });
        assert!(made.moved.is_empty() && f.loads().count() == 3);
        assert_eq!(described(&f), [(0x1010, 10, false), (0x1040, 0x20, true), (0x1070, 3, false)])
    }
}

/// The same in a static program: only a section tells where the unwind data is, which the program registers itself.
fn registers(wide: bool) -> Vec<u8> {
    let mut p = catches(wide);
    let end = p.parts.pop().unwrap().1;
    let shape = if wide { &WIDE } else { &NARROW };
    let mut d = p.file();
    let strings = b"\0.eh_frame\0.names\0";
    let names = Section { kind: STRINGS, from: d.len() as u64, size: strings.len() as u64, ..Section::default() };
    let (kind, flags) = (CODE, IS_THERE);
    let data = Section { kind, flags, at: 0x2100, from: 0x2100, size: end - 0x2100, ..Section::default() };
    d.extend(strings);
    let table = number(d.len() as u64, wide);
    [(0, Section::default()), (1, data), (11, names)].iter().for_each(|(name, s)| d.extend(s.bytes(*name, wide)));
    put(&mut d, shape.sections, &table);
    put(&mut d, shape.counts + 6, &[3u16, 2].map(u16::to_le_bytes).concat());
    d
}

#[test]
fn a_program_that_registers_its_unwind_data_finds_the_new_one() {
    for wide in [true, false] {
        let mut file = registers(wide);
        // whether the address of each function in the old data is still there
        let known = |f: &File| [0, 1, 2].map(|i| f.slice(0x2100 + 32 + 24 * i + 8, 4).unwrap() != [0; 4]);
        assert_eq!(known(&File::read(&file).unwrap()), [true; 3]);
        let moves = New { room: 0x10, ..pushes(wide, 0x1070, 40) };
        // code that stays at its place is only new in the second round
        for (new, there) in [(moves, [true; 3]), (pushes(wide, 0x1010, 10), [false, true, true])] {
            let (made, f) = changed(&file, &Patch { new: vec![new], ..Patch::default() });
            assert!(!made.notes.iter().any(|n| n.contains("exception")), "{:?}", made.notes);
            assert_eq!((known(&f), described(&f).len()), (there, 4));
            assert_eq!(f.segments.iter().filter(|s| s.kind == UNWIND).count(), 1);
            file = made.file
        }
    }
}

#[test]
fn unwind_data_of_new_code_is_no_sign_of_exceptions() {
    for wide in [true, false] {
        let code = filled(0x100, 0xcc, &[(0, &[0xc3]), (0x10, &[0x31, 0xc0, 0xc3])]);
        let mut file = Plain::new(wide, vec![(5, 0x1000, code)]).file();
        // the third change needs another place for the code
        for len in [40, 40, 60, 60] {
            let (made, f) = changed(&file, &Patch { new: vec![pushes(wide, 0x1010, len)], ..Patch::default() });
            assert!(!made.notes.iter().any(|n| n.contains("exception")), "{:?}", made.notes);
            let to = made.moved[0].1;
            let all = frames::read(&f).unwrap().list;
            assert!(f.segment(UNWIND).is_none() && all.iter().any(|e| (e.from, e.len) == (to, len as u64)));
            file = made.file
        }
    }
}

#[test]
fn unwind_data_alone_does_not_move_the_table_of_segments_out_of_sight() {
    let patch = Patch { new: vec![pushes(true, 0x1010, 10)], ..Patch::default() };
    let mut p = catches(true);
    p.loads[1].from = 0x6000;
    let (made, f) = p.with(&patch);
    says(&made, "new code has no unwind data");
    assert_eq!((f.loads().count(), f.table().0, made.refused.len()), (2, WIDE.header, 0));
    assert_eq!(f.slice(0x1010, 10).unwrap(), patch.new[0].bytes)
}

#[test]
fn an_exception_does_not_pass_the_handlers_of_the_old_code() {
    let p = catches(true);
    let new = vec![pushes(true, 0x1010, 40), pushes(true, 0x1040, 40)];
    let (made, f) = p.with(&Patch { new: new.clone(), ..Patch::default() });
    let to = made.moved[0].1;
    says(&made, "can not pass through the new code of 0x1040, the old code handles some itself");
    assert_eq!(described(&f), [(0x1010, 5, false), (0x1040, 5, true), (0x1070, 3, false), (to, 40, false)]);
    // the next change does not forget it
    let (again, f) = changed(&made.file, &Patch { new, ..Patch::default() });
    says(&again, "can not pass");
    assert_eq!(described(&f).len(), 4)
}

#[test]
fn unwind_data_that_is_not_understood_stays_as_it_is() {
    let old = catches(true);
    let table = old.parts[0].1;
    let patch = Patch { new: vec![pushes(true, 0x1010, 40)], ..Patch::default() };
    // a wrong form of the addresses, an entry that the table has and the data does not, and a step with an address
    for (o, b) in [(0x100 + 24, 0x2bu8), (0x100 + 32 + 4, 9), (0x100 + 32 + 21, 1)] {
        let mut p = catches(true);
        p.loads[1].b[o] = b;
        let (made, f) = p.with(&patch);
        says(&made, "new code has no unwind data");
        assert_eq!((f.segment(UNWIND).unwrap().at, made.moved.len()), (table, 1), "{o:#x}")
    }
    // the loader changes an address in the data
    let mut p = catches(true);
    let rows = tags(true, &[(36, 0x2700), (35, 8), (37, 8)]);
    put(&mut p.loads[1].b, 0, &rows);
    put(&mut p.loads[1].b, 0x700, &words(true, &[0x2108]));
    p.parts.push((DYNAMIC, 0x2000, rows.len() as u64, 8));
    assert!(frames::read(&File::read(&p.file()).unwrap()).is_none())
}

#[test]
fn the_same_change_again_changes_nothing() {
    for wide in [true, false] {
        let new = |at: u64, len: u32| Patch { new: vec![pushes(wide, at, len), new(0x1070, 0)], ..Patch::default() };
        let (first, f) = catches(wide).with(&new(0x1010, 40));
        let [(_, to), (_, other)] = first.moved[..] else { panic!("{:?}", first.moved) };
        let earlier = |file: &[u8]| crate::earlier(file).iter().map(|e| (e.at, e.new, e.size)).collect::<Vec<_>>();
        assert_eq!(earlier(&first.file), [(0x1010, to, 40), (0x1070, other, 7)]);
        let loads = f.loads().count();

        // both addresses mean the function
        let mut last = first.file.clone();
        for round in 0..10 {
            let at = if round % 2 == 0 { 0x1010 } else { to };
            let (made, f) = changed(&last, &new(at, 40));
            assert_eq!((made.file.len(), f.loads().count()), (first.file.len(), loads), "{round}");
            assert!(round == 0 || made.file == last, "{round}");
            assert_eq!((earlier(&made.file), described(&f).len()), (earlier(&first.file), 4));
            assert_eq!(leads(&f, 0x1011), to);
            last = made.file
        }

        // longer code gets another place in the same segment, where it stays
        let (longer, f) = changed(&last, &new(0x1010, 60));
        let [(0x1010, there), (0x1070, _)] = longer.moved[..] else { panic!("{:?}", longer.moved) };
        assert_eq!((leads(&f, 0x1011), leads(&f, to + 1), f.loads().count()), (there, there, loads));
        let code = f.sections.iter().filter(|s| s.flags & IS_CODE != 0 && there >= s.at && there + 60 <= s.at + s.size);
        assert_eq!(code.count(), 1);
        let (made, f) = changed(&longer.file, &new(0x1010, 60));
        assert_eq!((made.file.len(), f.loads().count()), (longer.file.len(), loads));
        assert_eq!(earlier(&made.file), [(0x1010, there, 60), (0x1070, other, 7)]);
        // shorter code does not need another one
        let (made, _) = changed(&made.file, &new(0x1010, 30));
        assert_eq!(earlier(&made.file)[0], (0x1010, there, 30))
    }
}

#[test]
fn the_record_is_found_after_the_first_part_goes() {
    let code = filled(0x100, 0xcc, &[(0, &[0xc3]), (0x10, &[0x31, 0xc0, 0xc3])]);
    let p = Plain { entry: 0x2000, ..Plain::new(true, vec![(5, 0x1000, vec![0xc3; 0x100]), (5, 0x2000, code)]) };
    let (made, f) = p.with(&Patch { new: vec![new(0x2010, 0)], remove: vec![(0x1000, 0x2000)], ..Patch::default() });
    assert_eq!(f.base(), 0x2000, "{:?}", made.notes);
    assert_eq!(crate::earlier(&made.file).iter().map(|e| (e.at, e.new)).collect::<Vec<_>>(), made.moved)
}

#[test]
fn a_table_of_segments_that_goes_does_not_end_in_code_from_before() {
    let old = [0x31, 0xc0, 0xc3];
    let code = filled(0x100, 0xcc, &[(0, &[0xc3]), (0x10, &old), (0x40, &old)]);
    let mut p = Plain::new(true, vec![(5, 0x1000, code), (4, 0x2000, vec![0; 0x400])]);
    // room for one more segment
    p.table = 0x2000;
    let mut file = p.file();
    put(&mut file, WIDE.counts + 2, &3u16.to_le_bytes());
    let one = |at| Patch { new: vec![new(at, 0)], ..Patch::default() };
    let (made, f) = changed(&file, &one(0x1010));
    let to = made.moved[0].1;
    assert_eq!(f.table().0, 0x2000);
    let (made, f) = changed(&made.file, &Patch { remove: vec![(0x2000, 0x3000)], ..one(0x1040) });
    says(&made, "segments removed: 0x2000");
    assert_eq!((f.slice(to, 7).unwrap(), leads(&f, 0x1011)), (&new(0, 0).bytes[..], to));
    assert_eq!(f.slice(made.moved[0].1, 7).unwrap(), new(0, 0).bytes)
}

#[test]
fn constants_of_new_code_that_stays_are_not_code() {
    let old = [0x31, 0xc0, 0xc3];
    let code = filled(0x100, 0xcc, &[(0, &[0xc3]), (0x10, &old), (0x40, &old)]);
    let p = Plain::new(true, vec![(5, 0x1000, code)]);
    let one = |number: &[u8]| {
        let bytes = filled(0x20, 0x90, &[(0xf, &[0xc3]), (0x10, number)]);
        Patch { new: vec![New { bytes, data: 0x10, ..new(0x1010, 0) }], ..Patch::default() }
    };
    let to = p.with(&one(&[])).0.moved[0].1;
    // looks like a call of the other function
    let number = [&[0xe8][..], &(0x1040u32.wrapping_sub(to as u32 + 0x15)).to_le_bytes(), &[0xc3]].concat();
    let (made, _) = p.with(&one(&number));
    // a jump into the middle keeps that code
    let jump = [&[0xe9][..], &(to as u32 + 8 - 0x1065).to_le_bytes()].concat();
    let (made, _) = changed(&made.file, &Patch { bytes: vec![(0x1060, jump)], ..one(&number) });
    says(&made, "the old code of");
    assert_ne!(made.moved[0].1, to);
    let (_, f) = changed(&made.file, &Patch { new: vec![new(0x1040, 0)], ..Patch::default() });
    assert_eq!(f.slice(to + 0x10, 6).unwrap(), number)
}

#[test]
fn debug_information_of_the_program_stays() {
    let mut names = Names::default();
    let lines = vec![(0, 0x1010)];
    names.functions.insert(0x1010, crate::Function { name: "f".into(), lines, ..Default::default() });
    let patch = Patch { new: vec![pushes(true, 0x1010, 40)], ..Patch::default() };
    let made = make(&catches(true).file(), "a.new", &patch, &names).unwrap();
    let f = File::read(&made.file).unwrap();
    let info = f.sections.iter().position(|s| s.name == ".debug_info").unwrap();
    assert!(f.sections.iter().filter(|s| s.name.starts_with(".debug_")).all(|s| s.flags == 0 && s.size > 0));

    // it is made again as long as it comes from here
    let next = make(&made.file, "a.new", &patch, &names).unwrap();
    let count = |file: &[u8]| File::read(file).unwrap().sections.iter().filter(|s| s.name == ".debug_info").count();
    assert_eq!((count(&next.file), next.file.len()), (1, made.file.len()));
    let mut other = made.file.clone();
    let at = f.sections[info].from as usize;
    other[at + 12] = b'X';
    let next = make(&other, "a.new", &patch, &names).unwrap();
    says(&next, "a.lst has the lines");
    let f = File::read(&next.file).unwrap();
    let kept = f.sections.iter().find(|s| s.name == ".debug_info").unwrap();
    assert_eq!((count(&next.file), next.file[kept.from as usize + 12]), (1, b'X'))
}
