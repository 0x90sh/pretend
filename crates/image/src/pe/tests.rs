//! Small programs that are built in memory, each with one thing that new code could break.

mod rounds;

use super::*;
use crate::{Data, Function, New};

const SLOT: u64 = 0xffff_0000_0000;

struct Plain {
    wide: bool,
    /// Place of the header.
    nt: usize,
    entry: u32,
    flags: u16,
    dirs: Vec<(usize, u32, u32)>,
    /// Name, flags, address and content of the sections.
    parts: Vec<(&'static str, u32, u32, Vec<u8>)>,
}

impl Plain {
    fn new(wide: bool, parts: Vec<(&'static str, u32, u32, Vec<u8>)>) -> Plain {
        Plain { wide, nt: 0x80, entry: 0x1000, flags: 0, dirs: vec![], parts }
    }

    fn at(&self, rva: u32) -> u64 {
        rva as u64 + if self.wide { 0x1_4000_0000 } else { 0x40_0000 }
    }

    /// Adds relocations for these addresses.
    fn relocated(mut self, at: u32, list: &[u32]) -> Plain {
        let kind = if self.wide { DIR64 } else { HIGHLOW };
        let table = relocation_table(&list.iter().map(|r| (*r, (kind, 0))).collect());
        self.dirs.push((RELOC, at, table.len() as u32));
        self.parts.push((".reloc", READ | S_DISCARD, at, table));
        self
    }

    fn file(&self) -> Vec<u8> {
        let fixed = if self.wide { 112 } else { 96 };
        let (magic, machine) = if self.wide { (0x20bu16, 0x8664u16) } else { (0x10b, 0x14c) };
        let mut opt = vec![0; fixed + 128];
        put(&mut opt, 0, &magic.to_le_bytes());
        put32(&mut opt, 16, self.entry);
        match self.wide {
            true => put(&mut opt, 24, &self.at(0).to_le_bytes()),
            false => put(&mut opt, 28, &(self.at(0) as u32).to_le_bytes()),
        };
        for (at, v) in [(32, 0x1000), (36, 0x200), (56, 0x1_0000), (60, 0x400), (68, 3), (fixed - 4, 16)] {
            put32(&mut opt, at, v)
        }
        put(&mut opt, 70, &self.flags.to_le_bytes());
        for (i, at, len) in &self.dirs {
            put32(&mut opt, fixed + i * 8, *at);
            put32(&mut opt, fixed + i * 8 + 4, *len)
        }
        let mut d = b"MZ".to_vec();
        d.resize(self.nt, 0);
        put32(&mut d, 0x3c, self.nt as u32);
        d.extend(b"PE\0\0");
        d.extend(machine.to_le_bytes());
        d.extend((self.parts.len() as u16).to_le_bytes());
        d.extend([0; 12]);
        d.extend((opt.len() as u16).to_le_bytes());
        d.extend(0x22u16.to_le_bytes());
        d.extend(opt);
        let mut raw = 0x400;
        for (name, flags, rva, b) in &self.parts {
            let mut n = [0; 8];
            n[..name.len()].copy_from_slice(name.as_bytes());
            d.extend(n);
            let len = (b.len() as u32).next_multiple_of(0x200);
            d.extend(words(&[b.len() as u32, *rva, len, raw, 0, 0, 0, *flags]));
            raw += len
        }
        d.resize(0x400, 0);
        for part in &self.parts {
            d.extend(&part.3);
            d.resize(d.len().next_multiple_of(0x200), 0)
        }
        d
    }

    fn with(&self, p: &Patch) -> (Made, File) {
        let made = make(&self.file(), "a.exe", p, &Names::default()).unwrap();
        let f = File::read(&made.file).unwrap();
        (made, f)
    }
}

fn words(list: &[u32]) -> Vec<u8> {
    list.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn filled(len: usize, with: u8, parts: &[(usize, &[u8])]) -> Vec<u8> {
    let mut b = vec![with; len];
    parts.iter().for_each(|(at, x)| b[*at..at + x.len()].copy_from_slice(x));
    b
}

/// Seven bytes of new code that return.
fn new(at: u64, room: u32) -> New {
    New { at, room, bytes: vec![0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3], ..New::default() }
}

/// `call [slot]; ret` with the slot of an import.
fn call(at: u64) -> New {
    New {
        bytes: vec![0xff, 0x15, 0, 0, 0, 0, 0xc3],
        fixes: vec![Fix { at: 2, kind: FixKind::Relative { more: 0 }, to: FixTo::At(SLOT) }],
        ..new(at, 0)
    }
}

fn has(f: &File, name: &str) -> bool {
    f.sections.iter().any(|s| s.title() == name)
}

#[test]
fn names_behind_a_removed_section_stay() {
    let code = || filled(0x20, 0xcc, &[(0, &[0xc3])]);
    let parts =
        vec![(".text", CODE, 0x1000, code()), (".junk", CODE, 0x2000, code()), (".data", WRITE, 0x3000, vec![1; 16])];
    let p = Plain::new(true, parts);
    let mut names = Names::default();
    for (at, name) in [(0x2000, "variable_that_goes"), (0x3000, "variable_that_stays")] {
        names.data.insert(p.at(at), Data { name: name.into(), ..Data::default() });
    }
    let patch = Patch { remove: vec![(p.at(0x2000), p.at(0x3000))], ..Patch::default() };
    let made = make(&p.file(), "a.exe", &patch, &names).unwrap();
    let f = File::read(&made.file).unwrap();
    assert!(!has(&f, ".junk"), "{:?}", made.notes);
    let holds = |b: &[u8], name: &str| b.windows(name.len()).any(|w| w == name.as_bytes());
    for b in [&made.file, &made.beside[0].1] {
        assert!(holds(b, "variable_that_stays") && !holds(b, "variable_that_goes"));
    }
    // the first byte of the second section
    assert_eq!((u32_at(&f.symbols, 8), u16_at(&f.symbols, 12), f.sections[1].rva), (0, 2, 0x3000));
}

#[test]
fn only_the_slots_of_imports_are_writable() {
    let text = filled(0x20, 0xcc, &[(0, &[0xc3]), (0x10, &[0x31, 0xc0, 0xc3])]);
    let p = Plain::new(true, vec![(".text", CODE, 0x1000, text)]);
    let call = New { unwind: vec![1, 0, 0, 0], ..call(p.at(0x1010)) };
    let imports_of = vec![(SLOT, "KERNEL32.dll".into(), "GetTickCount".into())];
    let (made, f) = p.with(&Patch { new: vec![call], imports: imports_of, ..Patch::default() });
    let can_write = |rva: u32| f.sections[f.find(rva).unwrap()].flags & S_WRITE != 0;
    let slot = imports(&f)[0].slot;
    assert!(can_write(slot));
    for d in [IMPORT, EXCEPTION, DEBUG] {
        assert!(f.dir(d).0 != 0 && !can_write(f.dir(d).0), "{d}");
    }
    assert!(!can_write(exceptions(&f)[0].2));
    let to = (made.moved[0].1 - f.base) as u32;
    assert_eq!(to + 6 + f.u32(to + 2), slot);
}

#[test]
fn an_import_gets_a_new_slot_if_the_old_one_goes() {
    let text = filled(0x20, 0xcc, &[(0, &[0xc3]), (0x10, &[0x31, 0xc0, 0xc3])]);
    let name = 0x20c0u64.to_le_bytes();
    let parts: [(usize, &[u8]); 5] = [
        (0, &words(&[0x2040, 0, 0, 0x2060, 0x2080])),
        (0x40, &name),
        (0x60, b"KERNEL32.dll"),
        (0x80, &name),
        (0xc2, b"GetTickCount"),
    ];
    let mut p =
        Plain::new(true, vec![(".text", CODE, 0x1000, text), (".junk", WRITE, 0x2000, filled(0x100, 0, &parts))]);
    p.dirs = vec![(IMPORT, 0x2000, 40)];
    let there = imports(&File::read(&p.file()).unwrap());
    assert_eq!((&there[0].name[..], there[0].slot), ("GetTickCount", 0x2080));

    let imports_of = vec![(SLOT, "KERNEL32.dll".into(), "GetTickCount".into())];
    let remove = vec![(p.at(0x2000), p.at(0x3000))];
    let (made, f) = p.with(&Patch { new: vec![call(p.at(0x1010))], imports: imports_of, remove, ..Patch::default() });
    assert!(!has(&f, ".junk"), "{:?}", made.notes);
    let all: Vec<(String, u32)> = imports(&f).into_iter().map(|i| (i.name, i.slot)).collect();
    let to = (made.moved[0].1 - f.base) as u32;
    assert_eq!(all, [("GetTickCount".to_string(), to + 6 + f.u32(to + 2))]);
}

/// A program with allowed targets of calls and of long jumps, a table for the kernel, and the wish for
/// a shadow stack.
fn guarded(wide: bool, arrives: u32) -> Plain {
    let size = if wide { 8 } else { 4 };
    let place = |x: Field| if wide { x.1 } else { x.0 };
    let base = Plain::new(wide, vec![]).at(0);
    let mut b = vec![0; 0x700];
    put32(&mut b, 0, 0x140);
    let mut word = |x: Field, v: u64| put(&mut b, place(x) as usize, &v.to_le_bytes()[..size]);
    word(GUARD_TABLE, base + 0x2200);
    word(GUARD_COUNT, 2);
    word(LONG_JUMP_TABLE, base + 0x2300);
    word(LONG_JUMP_COUNT, 1);
    word(DYNAMIC_TABLE, base + 0x2400);
    put32(&mut b, place(GUARD_FLAGS) as usize, 0x1001_0500);
    put32(&mut b, place(DYNAMIC) as usize, 0x77);
    put(&mut b, 0x200, &[0, 0x10, 0, 0, 0, 0x10, 0x10, 0, 0, 0xa]);
    put32(&mut b, 0x300, arrives);
    put(&mut b, 0x500, &words(&[0, 0, 0, MORE_FLAGS, 4, 0x2600, 0]));
    put32(&mut b, 0x600, 5);
    let text = filled(0x60, 0xcc, &[(0, &[0xc3]), (0x10, &[0x31, 0xc0, 0xc3]), (0x30, &[0x31, 0xc0, 0xc3])]);
    let mut p = Plain::new(wide, vec![(".text", CODE, 0x1000, text), (".rdata", READ, 0x2000, b)]);
    p.flags = 0x4000;
    p.dirs = vec![(LOAD_CONFIG, 0x2000, 0x140), (DEBUG, 0x2500, 28)];
    p.relocated(0x3000, &[GUARD_TABLE, LONG_JUMP_TABLE, DYNAMIC_TABLE].map(|x| 0x2000 + place(x)))
}

#[test]
fn the_load_configuration_fits_to_the_new_code() {
    // push rax; ret, or a plain return
    let (own, plain) = ([0x50, 0xc3], [0x90, 0xc3]);
    for (wide, arrives, last) in [(true, 0x1014, own), (false, 0x1014, own), (true, 0x1050, plain)] {
        let p = guarded(wide, arrives);
        let code = |at: u32| New { bytes: [&[0x90; 0x12][..], &last].concat(), ..new(p.at(at), 0x10) };
        let (made, f) = p.with(&Patch { new: vec![code(0x1010), code(0x1030)], ..Patch::default() });
        let to: Vec<u32> = made.moved.iter().map(|m| (m.1 - f.base) as u32).collect();
        assert_eq!(to.len(), 2, "{:?}", made.refused);
        // only the first one was allowed, and nothing is in front of its new code
        let list = Guard::read(&f).unwrap().list;
        assert_eq!(list.into_iter().collect::<Vec<_>>(), [(0x1000, vec![0]), (0x1010, vec![0xa]), (to[0], vec![2])]);

        let field = |x: Field| config(&f, x, 4).unwrap();
        let moves = relocations(&f).unwrap();
        assert_eq!((f.word(field(DYNAMIC_TABLE)), f.u32(field(DYNAMIC))), (0, 0));
        assert!(!moves.contains_key(&field(DYNAMIC_TABLE)) && moves.contains_key(&field(GUARD_TABLE)));

        let replaced = arrives == 0x1014;
        assert_eq!(f.u32(field(GUARD_FLAGS)) & HAS_LONG_JUMPS == 0, replaced);
        assert_eq!(moves.contains_key(&field(LONG_JUMP_TABLE)), !replaced);
        assert_eq!(long_jumps(&f), if replaced { vec![] } else { vec![arrives] });
        assert_eq!(f.u32(0x2600), if last == own { 4 } else { 5 });
    }
}

#[test]
fn a_jump_does_not_reach_into_the_next_function() {
    // xor eax, eax; nop; xor eax, eax; ret: only the unwind data tells that something begins at 1013h
    let text = filled(0x20, 0xcc, &[(0, &[0xc3]), (0x10, &[0x31, 0xc0, 0x90, 0x31, 0xc0, 0xc3])]);
    for is_part in [false, true] {
        let mut data = vec![0; 0x200];
        put(&mut data, 0, &words(&[0x1010, 0x1013, 0x2100, 0x1013, 0x1016, 0x2110]));
        put(&mut data, 0x100, &[1, 0, 0, 0]);
        put(&mut data, 0x110, &[if is_part { 0x21 } else { 1 }, 0, 0, 0]);
        put(&mut data, 0x114, &words(&[0x1010, 0x1013, 0x2100]));
        let mut p = Plain::new(true, vec![(".text", CODE, 0x1000, text.clone()), (".pdata", READ, 0x2000, data)]);
        p.dirs = vec![(EXCEPTION, 0x2000, 24)];
        let (made, _) = p.with(&Patch { new: vec![new(p.at(0x1010), 0)], ..Patch::default() });
        assert_eq!((made.moved.len(), made.refused.len()), if is_part { (1, 0) } else { (0, 1) });
        assert!(is_part || made.refused[0].1.contains("unwind data"), "{:?}", made.refused);
    }
}

#[test]
fn names_and_handlers_of_exceptions_are_starts_too() {
    let text = filled(0x20, 0xcc, &[(0, &[0xc3]), (0x10, &[0x31, 0xc0, 0x90, 0x31, 0xc0, 0xc3])]);
    let mut data = vec![0; 0x90];
    put(&mut data, 0, &words(&[0x48]));
    put(&mut data, 0x40, &words(&[0x40_2080, 1]));
    put(&mut data, 0x80, &words(&[0x1013]));
    let mut p = Plain::new(false, vec![(".text", CODE, 0x1000, text), (".rdata", READ, 0x2000, data)]);
    let mut names = Names::default();
    let next = Function { name: "next".into(), ..Function::default() };
    names.functions.insert(p.at(0x1013), next);
    let patch = Patch { new: vec![new(p.at(0x1010), 0)], ..Patch::default() };
    let named = make(&p.file(), "a.exe", &patch, &names).unwrap();
    p.dirs = vec![(LOAD_CONFIG, 0x2000, 0x48)];
    let (listed, _) = p.with(&patch);
    for (made, why) in [(named, "name of another function"), (listed, "handlers for exceptions")] {
        assert!(made.moved.is_empty() && made.refused[0].1.contains(why), "{:?}", made.refused);
    }
}

#[test]
fn a_return_to_an_address_from_the_code_itself_is_found() {
    let cases: [(&[u8], bool); 5] = [
        // sub rsp, 28h; call; add rsp, 28h; ret
        (&[0x48, 0x83, 0xec, 0x28, 0xe8, 0, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3], false),
        // push rbp; mov rbp, rsp; call; lea rsp, [rbp]; pop rbp; ret
        (&[0x55, 0x48, 0x89, 0xe5, 0xe8, 0, 0, 0, 0, 0x48, 0x8d, 0x65, 0, 0x5d, 0xc3], false),
        // mov [rcx], rax; ret
        (&[0x48, 0x89, 0x01, 0xc3], false),
        (&[0x50, 0xc3], true),
        // sub rsp, 28h; mov [rsp+18h], rax; mov rax, [rsp]; lea rsp, [rsp+18h]; ret
        (
            &[
                0x48, 0x83, 0xec, 0x28, 0x48, 0x89, 0x44, 0x24, 0x18, 0x48, 0x8b, 0x04, 0x24, 0x48, 0x8d, 0x64, 0x24,
                0x18, 0xc3,
            ],
            true,
        ),
    ];
    for (code, own) in cases {
        assert_eq!(returns_elsewhere(code, true), own, "{code:x?}")
    }
}

#[test]
fn addresses_outside_of_a_large_program_are_not_near_all_of_it() {
    let from = 0x1_4000_0000;
    let (small, large) = (from + 0x1_0000, from + 0x7000_0000);
    assert!(is_near(from - REACH, from, small) && !is_near(from - REACH - 1, from, small));
    assert!(is_near(from, from, large) && is_near(large - 1, from, large));
    assert!(!is_near(from - REACH, from, large) && !is_near(large + REACH - 1, from, large));
}

/// A function from 1010h to 1050h with a frame register, and one that jumps to 1020h.
fn unwound() -> Plain {
    let parts: [(usize, &[u8]); 4] =
        [(0, &[0xc3]), (0x10, &[0xc3]), (0x20, &[0x31, 0xc0, 0xc3]), (0x60, &[0xe9, 0xbb, 0xff, 0xff, 0xff])];
    let mut data = vec![0; 0x200];
    put(&mut data, 0, &words(&[0x1010, 0x1050, 0x2100, 0x1060, 0x1065, 0x2110]));
    put(&mut data, 0x100, &[1, 0, 0, 5]);
    put(&mut data, 0x110, &[1, 0, 0, 0]);
    let text = filled(0x70, 0xcc, &parts);
    let mut p = Plain::new(true, vec![(".text", CODE, 0x1000, text), (".pdata", READ, 0x2000, data)]);
    p.dirs = vec![(EXCEPTION, 0x2000, 24)];
    p
}

#[test]
fn old_code_that_still_runs_keeps_its_unwind_data() {
    let p = unwound();
    let whole = New { unwind: vec![1, 0, 0, 0], ..new(p.at(0x1010), 0x40) };
    let (made, f) = p.with(&Patch { new: vec![whole], ..Patch::default() });
    let rows = exceptions(&f);
    let to = (made.moved[0].1 - f.base) as u32;
    assert_eq!(rows[..2], [(0x1010, 0x1050, 0x2100), (0x1060, 0x1065, 0x2110)], "{:?}", made.notes);
    assert_eq!((rows.len(), rows[2].0, rows[2].1), (3, to, to + 7));

    // a few instructions at the start that go on in the old code
    let start = New { bytes: vec![0x90; 6], back: Some(p.at(0x1016)), ..new(p.at(0x1010), 6) };
    let (_, f) = p.with(&Patch { new: vec![start], ..Patch::default() });
    assert_eq!(exceptions(&f), [(0x1010, 0x1050, 0x2100), (0x1060, 0x1065, 0x2110)]);
}

#[test]
fn unwind_data_never_overlaps() {
    let p = unwound();
    let middle = New { unwind: vec![1, 0, 0, 0], ..new(p.at(0x1020), 0x10) };
    let (made, f) = p.with(&Patch { new: vec![middle], ..Patch::default() });
    assert!(made.moved.is_empty(), "{:?}", made.notes);
    let rows = exceptions(&f);
    assert_eq!(rows.len(), 4);
    assert_eq!((rows[0], rows[1].0, rows[1].1), ((0x1010, 0x1020, 0x2100), 0x1020, 0x1027));
    // the rest leads to the function, whose prologue has set up the stack
    assert_eq!((rows[2].0, rows[2].1, f.slice(rows[2].2, 4)), (0x1030, 0x1050, Some(&[0x21, 0, 0, 5][..])));
    assert_eq!(chain(&f, rows[2])[1..], [(0x1010, 0x1050, 0x2100)]);
}

#[test]
fn callbacks_for_threads_lead_to_the_new_code() {
    let text = filled(0x20, 0xcc, &[(0, &[0xc3]), (0x10, &[0xc3])]);
    let base = 0x1_4000_0000u64;
    let table = |index: u64, list: u64, calls: &[u64]| {
        let all = [&[0, 0, base + index, base + list, 0, 0, 0, 0][..], calls].concat();
        all.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>()
    };
    // the directory goes away with its section, which holds a callback of its own and a replaced one
    let calls = [base + 0x2100, base + 0x1010, base + 0x2120, 0];
    let junk = filled(0x130, 0xcc, &[(0, &table(0x3000, 0x2040, &calls)), (0x100, &[0xc3]), (0x120, &[0xc3])]);
    let parts = vec![
        (".text", CODE, 0x1000, text.clone()),
        (".junk", CODE, 0x2000, junk),
        (".data", WRITE, 0x3000, vec![0; 8]),
    ];
    let mut p = Plain::new(true, parts).relocated(0x4000, &[0x2010, 0x2018, 0x2040, 0x2048, 0x2050]);
    p.dirs.push((TLS, 0x2000, 40));
    let remove = vec![(p.at(0x2000), p.at(0x3000))];
    let both = vec![new(p.at(0x1010), 0), new(p.at(0x2120), 0x10)];
    let (made, f) = p.with(&Patch { new: both, remove, ..Patch::default() });
    assert!(!has(&f, ".junk") && made.moved.len() == 2, "{:?}", made.notes);
    let list = (f.word(f.dir(TLS).0 + 24) - f.base) as u32;
    assert_eq!([0, 8, 16].map(|i| f.word(list + i)), [made.moved[0].1, made.moved[1].1, 0]);
    assert!(relocations(&f).unwrap().contains_key(&(list + 8)));

    // the list stays, and no relocation tells that it holds an address
    let own = table(0x4000, 0x2040, &[base + 0x3000, 0]);
    let parts = vec![
        (".text", CODE, 0x1000, text),
        (".rdata", READ, 0x2000, own),
        (".junk", CODE, 0x3000, filled(0x20, 0xcc, &[(0, &[0xc3])])),
        (".data", WRITE, 0x4000, vec![0; 8]),
    ];
    let mut p = Plain::new(true, parts);
    p.dirs.push((TLS, 0x2000, 40));
    let remove = vec![(p.at(0x3000), p.at(0x4000))];
    let (made, f) = p.with(&Patch { new: vec![new(p.at(0x3000), 0x10)], remove, ..Patch::default() });
    assert!(!has(&f, ".junk") && made.moved[0].1 != p.at(0x3000), "{:?}", made.notes);
    assert_eq!(f.word(0x2040), made.moved[0].1);
}

/// A replaced function in a removed section: what can not lead to the new place keeps the section.
#[test]
fn a_removed_section_stays_for_what_can_not_change() {
    let base = 0x1_4000_0000u64;
    let short: &[u8] = &[0xeb, 0x0e];
    let near: &[u8] = &[0xe9, 0x0b, 0, 0, 0];
    // cmp byte ptr [2000h], 90h; ret
    let reads: &[u8] = &[0x80, 0x3d, 0x09, 0, 0, 0, 0x90, 0xc3];
    let plain: &[u8] = &[0xc3];
    let cases = [
        (short, 0, false, true),
        (near, 0, false, false),
        (reads, 0, false, true),
        (plain, base + 0x2000, false, true),
        (plain, base + 0x2000, true, false),
    ];
    for (i, (code, value, moves, stays)) in cases.into_iter().enumerate() {
        let parts = vec![
            (".text", CODE, 0x1000, filled(0x1000, 0xcc, &[(0xff0, code)])),
            (".junk", CODE, 0x2000, filled(0x20, 0xcc, &[(0, plain)])),
            (".data", WRITE, 0x3000, value.to_le_bytes().to_vec()),
        ];
        let mut p = Plain::new(true, parts);
        if moves {
            p = p.relocated(0x4000, &[0x3000])
        }
        p.entry = 0x1ff0;
        let remove = vec![(p.at(0x2000), p.at(0x3000))];
        let patch = Patch { new: vec![new(p.at(0x2000), 0x10)], remove, loose: true, ..Patch::default() };
        let (made, f) = p.with(&patch);
        assert_eq!((made.stays, has(&f, ".junk")), (stays, stays), "{i}: {:?}", made.notes);
        let to = made.moved[0].1;
        if !stays && value != 0 {
            assert_eq!(f.word(0x3000), to)
        }
        if code == near {
            assert_eq!(f.base + 0x1ff5 + f.u32(0x1ff1) as u64, to)
        }
    }
}

#[test]
fn a_section_that_stays_keeps_the_function_behind_a_short_one() {
    // the program starts with a jump to 2010h, and 2001h has a function that nothing names
    let text = filled(0x20, 0xcc, &[(0, &[0xe9, 0x0b, 0x10, 0, 0])]);
    let old: &[u8] = &[0xc3, 0x31, 0xc0, 0xc3];
    let junk = filled(0x20, 0xcc, &[(0, old), (0x10, &[0xc3])]);
    let p = Plain::new(true, vec![(".text", CODE, 0x1000, text), (".junk", CODE, 0x2000, junk)]);
    let remove = vec![(p.at(0x2000), p.at(0x3000))];
    let (made, f) = p.with(&Patch { new: vec![new(p.at(0x2000), 0)], remove, ..Patch::default() });
    assert!(made.stays && made.moved.is_empty() && made.refused.len() == 1, "{:?}", made.notes);
    assert_eq!(f.slice(0x2000, 4), Some(old));
}

#[test]
fn a_function_in_a_removed_section_needs_no_room_for_a_jump() {
    // jmp 2000h, and there: push rbx; push 1; ret
    let text = filled(0x20, 0xcc, &[(0, &[0xe9, 0xfb, 0x0f, 0, 0])]);
    let junk = filled(0x30, 0xcc, &[(0, &[0x53, 0x68, 1, 0, 0, 0, 0xc3])]);
    // unwind data, a name and an allowed target of calls behind the start of the function
    let cases = [
        (0x2001, 0x2000, 0x2000, 0),
        (0x2006, 0x2000, 0x2000, 0x10),
        (0x2020, 0x2003, 0x2000, 0),
        (0x2020, 0x2000, 0x2003, 0),
    ];
    for (unwound, named, called, room) in cases {
        let mut data = vec![0; 0x200];
        put(&mut data, 0, &words(&[unwound, unwound + 8, 0x31c0]));
        put32(&mut data, 0x100, 0xa0);
        put(&mut data, 0x100 + GUARD_TABLE.1 as usize, &0x1_4000_31e0u64.to_le_bytes());
        put32(&mut data, 0x100 + GUARD_COUNT.1 as usize, 2);
        put(&mut data, 0x1c0, &[1, 0, 0, 0]);
        put(&mut data, 0x1e0, &words(&[0x1000, called]));
        let parts = vec![
            (".text", CODE, 0x1000, text.clone()),
            (".junk", CODE, 0x2000, junk.clone()),
            (".pdata", READ, 0x3000, data),
        ];
        let mut p = Plain::new(true, parts);
        p.flags = 0x4000;
        p.dirs = vec![(EXCEPTION, 0x3000, 12), (LOAD_CONFIG, 0x3100, 0xa0)];
        let mut names = Names::default();
        names.functions.insert(p.at(named), Function { name: "f".into(), ..Function::default() });
        let remove = vec![(p.at(0x2000), p.at(0x3000))];
        let patch = Patch { new: vec![new(p.at(0x2000), room)], remove, ..Patch::default() };
        let made = make(&p.file(), "a.exe", &patch, &names).unwrap();
        let f = File::read(&made.file).unwrap();
        assert!(made.refused.is_empty() && !has(&f, ".junk"), "{:?} {:?}", made.refused, made.notes);
        assert!(!made.notes.iter().any(|n| n.contains("stays")), "{:?}", made.notes);
        assert_eq!(f.base + 0x1005 + f.u32(0x1001) as u64, made.moved[0].1)
    }
}

#[test]
fn a_section_stays_if_a_changed_place_in_it_goes_on_there() {
    // jmp 2000h, and there six bytes that change in front of a ret
    let text = filled(0x20, 0xcc, &[(0, &[0xe9, 0xfb, 0x0f, 0, 0])]);
    let junk = filled(0x20, 0xcc, &[(0, &[0xff, 0x15, 0, 0, 0, 0, 0xc3])]);
    let p = Plain::new(true, vec![(".text", CODE, 0x1000, text), (".junk", CODE, 0x2000, junk)]);
    let part = New { bytes: vec![0x90; 6], back: Some(p.at(0x2006)), ..new(p.at(0x2000), 6) };
    let remove = vec![(p.at(0x2000), p.at(0x3000))];
    let (made, f) = p.with(&Patch { new: vec![part], remove, ..Patch::default() });
    assert!(made.stays && f.slice(0x2006, 1) == Some(&[0xc3][..]), "{:?}", made.notes);
}

#[test]
fn sections_can_be_closer_than_the_alignment_of_the_data() {
    let text = filled(0x20, 0xcc, &[(0, &[0xc3]), (0x10, &[0x31, 0xc0, 0xc3])]);
    let parts = vec![
        (".text", CODE, 0x400, text),
        (".rdata", READ, 0x600, vec![1; 0x104]),
        (".data", WRITE, 0x708, vec![2; 16]),
    ];
    let mut p = Plain::new(true, parts);
    p.entry = 0x400;
    let mut file = p.file();
    for at in [32, 36] {
        put32(&mut file, p.nt + 24 + at, 8)
    }
    let patch = Patch { new: vec![new(p.at(0x410), 0)], ..Patch::default() };
    let made = make(&file, "a.exe", &patch, &Names::default()).unwrap();
    let f = File::read(&made.file).unwrap();
    assert_eq!((f.sections[1].end(), made.moved[0].1 % ALIGN as u64), (0x704, 0));
    assert_eq!(earlier(&made.file).iter().map(|e| (e.at, e.new)).collect::<Vec<_>>(), made.moved);
}

#[test]
fn half_an_instruction_behind_a_jump_is_no_code() {
    // push rbx; mov rax, N; ret, where N has a jump to 1032h in it, and xor eax, eax; nops; ret
    let first: &[u8] = &[0x40, 0x53, 0x48, 0xb8, 0, 0x74, 0x1b, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3];
    let second: &[u8] = &[0x31, 0xc0, 0x90, 0x90, 0x90, 0x90, 0xc3];
    let text = filled(0x40, 0xcc, &[(0, &[0xc3]), (0x10, first), (0x30, second)]);
    let p = Plain::new(true, vec![(".text", CODE, 0x1000, text)]);
    let long = |at: u32, room: u32, old: u32| New { bytes: vec![0x90; 0x20], old, ..new(p.at(at), room) };
    let (made, _) = p.with(&Patch { new: vec![long(0x1010, 5, 13), long(0x1030, 7, 0)], ..Patch::default() });
    assert!(made.refused.is_empty() && made.moved.len() == 2, "{:?} {:?}", made.refused, made.notes)
}

#[test]
fn old_code_behind_a_jump_only_counts_if_something_leads_there() {
    // five nops; call 2000h; ret, and in front of it a ret or a jump to the call
    let old: &[u8] = &[0x90, 0x90, 0x90, 0x90, 0x90, 0xe8, 0xe6, 0x0f, 0, 0, 0xc3];
    for (first, stays) in [(&[0xc3][..], false), (&[0xeb, 0x13], true)] {
        let text = filled(0x20, 0xcc, &[(0, first), (0x10, old)]);
        let junk = filled(0x20, 0xcc, &[(0, &[0xc3])]);
        let p = Plain::new(true, vec![(".text", CODE, 0x1000, text), (".junk", CODE, 0x2000, junk)]);
        let part = New { bytes: vec![0x90; 0x20], old: 11, ..new(p.at(0x1010), 5) };
        let remove = vec![(p.at(0x2000), p.at(0x3000))];
        let (made, f) = p.with(&Patch { new: vec![part], remove, ..Patch::default() });
        assert_eq!((made.stays, has(&f, ".junk")), (stays, stays), "{:?}", made.notes)
    }
}

#[test]
fn code_behind_a_replaced_part_counts() {
    // nothing else leads to 1016h: cli; jmp 2000h
    let rest: &[u8] = &[0xfa, 0xe9, 0xe4, 0x0f, 0, 0];
    let text = filled(0x20, 0xcc, &[(0, &[0xc3]), (0x10, &[0xff, 0x15, 0, 0, 0, 0]), (0x16, rest)]);
    let junk = filled(0x20, 0xcc, &[(0, &[0xc3])]);
    let p = Plain::new(true, vec![(".text", CODE, 0x1000, text), (".junk", CODE, 0x2000, junk)]);
    let part = New { bytes: vec![0x90; 6], back: Some(p.at(0x1016)), ..new(p.at(0x1010), 6) };
    let remove = vec![(p.at(0x2000), p.at(0x3000))];
    let (made, f) = p.with(&Patch { new: vec![part], remove, ..Patch::default() });
    assert!(made.stays && has(&f, ".junk"), "{:?}", made.notes);
    // jmp [slot]; two nops, and nothing goes on behind it
    let fix = Fix { at: 2, kind: FixKind::Relative { more: 0 }, to: FixTo::At(p.at(0x1000)) };
    let jump = vec![0xff, 0x25, 0, 0, 0, 0, 0x90, 0x90];
    let part = New { bytes: jump, fixes: vec![fix], back: Some(p.at(0x1018)), ..new(p.at(0x1010), 8) };
    let text = filled(0x20, 0xcc, &[(0, &[0xc3]), (0x10, &[0x90; 8]), (0x18, &[0xe9, 0xe3, 0x0f, 0, 0])]);
    let junk = filled(0x20, 0xcc, &[(0, &[0xc3])]);
    let p = Plain::new(true, vec![(".text", CODE, 0x1000, text), (".junk", CODE, 0x2000, junk)]);
    let remove = vec![(p.at(0x2000), p.at(0x3000))];
    let (made, f) = p.with(&Patch { new: vec![part], remove, loose: true, stay: vec![], ..Patch::default() });
    assert!(!made.stays && !has(&f, ".junk"), "{:?}", made.notes)
}

#[test]
fn a_table_of_call_targets_leaves_a_removed_section() {
    let mut b = vec![0; 0x100];
    put32(&mut b, 0, 0x100);
    put(&mut b, GUARD_TABLE.1 as usize, &0x1_4000_3000u64.to_le_bytes());
    put32(&mut b, GUARD_COUNT.1 as usize, 1);
    let parts = vec![
        (".text", CODE, 0x1000, vec![0xc3; 4]),
        (".rdata", READ, 0x2000, b),
        (".junk", READ, 0x3000, words(&[0x1000])),
    ];
    let mut p = Plain::new(true, parts).relocated(0x4000, &[0x2000 + GUARD_TABLE.1]);
    p.flags = 0x4000;
    p.dirs.push((LOAD_CONFIG, 0x2000, 0x100));
    let remove = vec![(p.at(0x3000), p.at(0x4000))];
    let (made, f) = p.with(&Patch { remove, ..Patch::default() });
    assert!(!has(&f, ".junk"), "{:?}", made.notes);
    assert_eq!(Guard::read(&f).map(|g| g.list.into_keys().collect::<Vec<_>>()), Some(vec![0x1000]));
}

#[test]
fn new_code_in_the_place_of_a_removed_section_moves_with_the_program() {
    let text = filled(0x20, 0xcc, &[(0, &[0xc3]), (0x10, &[0xc3])]);
    let junk = filled(0x20, 0xcc, &[(0, &[0xc3])]);
    let parts = vec![(".text", CODE, 0x1000, text), (".junk", CODE, 0x2000, junk)];
    let p = Plain::new(false, parts).relocated(0x3000, &[0x1018]);
    // mov eax, 401000h; ret
    let moves = New {
        bytes: vec![0xb8, 0, 0, 0, 0, 0xc3],
        fixes: vec![Fix { at: 1, kind: FixKind::Absolute32, to: FixTo::At(p.at(0x1000)) }],
        ..new(p.at(0x1010), 0)
    };
    let remove = vec![(p.at(0x2000), p.at(0x3000))];
    let (made, f) = p.with(&Patch { new: vec![moves, new(p.at(0x2000), 0x10)], remove, ..Patch::default() });
    assert_eq!(made.moved[0], (p.at(0x1010), p.at(0x2000)), "{:?}", made.notes);
    assert!(relocations(&f).unwrap().contains_key(&0x2001));
    assert_eq!(f.u32(0x2001) as u64, p.at(0x1000))
}

#[test]
fn bytes_behind_the_headers_do_not_change_the_last_one() {
    let mut p = Plain::new(true, vec![(".text", CODE, 0x1000, vec![0xc3; 0x20])]);
    p.nt = 0x84;
    let mut file = p.file();
    // free after the header of one more section, but the headers move up to a multiple of 8
    let end = p.nt + 24 + 240 + 2 * 40;
    file[end..end + 4].fill(0xff);
    let made = make(&file, "a.exe", &Patch::default(), &Names::default()).unwrap();
    let f = File::read(&made.file).unwrap();
    assert_eq!(f.sections.iter().map(|s| s.flags).collect::<Vec<_>>(), [CODE, READ]);
}

#[test]
fn a_directory_that_claims_to_be_huge_is_no_reason_to_fill_the_memory() {
    let mut p = unwound();
    p.dirs = vec![(EXCEPTION, 0x2000, u32::MAX)];
    let code = New { unwind: vec![1, 0, 0, 0], ..new(p.at(0x1010), 0) };
    let (made, f) = p.with(&Patch { new: vec![code], ..Patch::default() });
    assert!(made.file.len() < 0x4000 && exceptions(&f).iter().any(|e| p.at(e.0) == made.moved[0].1));
}
