//! Programs that get new code more than once.

use super::*;

/// `call 1010h; call 1030h; ret`, and three functions of six bytes with unwind data.
fn program() -> Plain {
    let old: &[u8] = &[0x31, 0xc0, 0x90, 0x90, 0x90, 0xc3];
    let calls: &[u8] = &[0xe8, 0x0b, 0, 0, 0, 0xe8, 0x26, 0, 0, 0, 0xc3];
    let text = filled(0x80, 0xcc, &[(0, calls), (0x10, old), (0x30, old), (0x50, old)]);
    let mut data = vec![0; 0x200];
    for (i, at) in [0x1010, 0x1030, 0x1050].into_iter().enumerate() {
        put(&mut data, i * 12, &words(&[at, at + 6, 0x2100 + i as u32 * 16]));
        put(&mut data, 0x100 + i * 16, &[1, 0, 0, 0]);
    }
    let mut p = Plain::new(true, vec![(".text", CODE, 0x1000, text), (".pdata", READ, 0x2000, data)]);
    p.dirs = vec![(EXCEPTION, 0x2000, 36)];
    p
}

/// Code of this length whose last instructions return a number.
fn code(at: u64, len: usize, number: u8) -> New {
    let mut bytes = vec![0x90; len];
    bytes[len - 3..].copy_from_slice(&[0xb0, number, 0xc3]);
    New { at, room: 6, bytes, unwind: vec![1, 0, 0, 0], ..New::default() }
}

fn change(file: &[u8], new: Vec<New>, names: &Names) -> (Made, File) {
    let made = make(file, "a.exe", &Patch { new, ..Patch::default() }, names).unwrap();
    assert!(made.refused.is_empty(), "{:?}", made.refused);
    let f = File::read(&made.file).unwrap();
    (made, f)
}

fn named(at: u64, name: &str) -> Names {
    let f = Function { name: name.into(), ..Function::default() };
    Names { functions: [(at, f)].into(), ..Names::default() }
}

/// Where the call or jump at an address leads.
fn leads(f: &File, at: u32) -> u32 {
    (at + 5).wrapping_add(f.u32(at + 1))
}

/// Where the code of a function is now.
fn place(p: &Plain, made: &Made, at: u64) -> u32 {
    let all = earlier(&made.file);
    (all.iter().find(|e| e.at == at).unwrap().new - p.at(0)) as u32
}

fn holds(b: &[u8], name: &str) -> bool {
    b.windows(name.len()).any(|w| w == name.as_bytes())
}

#[test]
fn ten_changes_are_as_large_as_one() {
    let p = program();
    assert!(earlier(&p.file()).is_empty());
    let new = |first: u64, second: u64, number: u8| {
        let mut calls = code(second, 0x28, number);
        calls.bytes[..5].copy_from_slice(&[0xe8, 0, 0, 0, 0]);
        calls.fixes = vec![Fix { at: 1, kind: FixKind::Relative { more: 0 }, to: FixTo::At(first) }];
        // the last one fits where it is
        vec![code(first, 0x20 - number as usize, number), calls, code(p.at(0x1050), 4, number)]
    };
    let name = "name_from_the_first_time";
    let (first, old) = change(&p.file(), new(p.at(0x1010), p.at(0x1030), 0), &named(p.at(0x1010), name));
    let places = earlier(&first.file);
    assert_eq!(places.iter().map(|e| e.at).collect::<Vec<_>>(), [0x1010, 0x1030, 0x1050].map(|at| p.at(at)));
    assert_eq!(places[2].new, places[2].at);
    let [a, b] = [0, 1].map(|i| (places[i].new - old.base) as u32);

    let sizes = |f: &File| (f.sections.len(), f.symbols.len(), f.texts.len(), exceptions(f).len());
    let mut file = first.file.clone();
    for number in 1..=10 {
        let by_old_place = number % 2 == 0;
        let at = |i: usize| if by_old_place { places[i].at } else { places[i].new };
        let (made, f) = change(&file, new(at(0), at(1), number), &Names::default());
        assert_eq!((made.file.len(), sizes(&f)), (first.file.len(), sizes(&old)), "{number}");
        assert_eq!(made.moved.len(), if by_old_place { 2 } else { 0 });
        assert_eq!([0x1000, 0x1010, b].map(|at| leads(&f, at)), [a; 3]);
        assert_eq!([0x1005, 0x1030].map(|at| leads(&f, at)), [b; 2]);
        let now = earlier(&made.file);
        for (e, was) in now.iter().zip(&places) {
            assert_eq!((e.at, e.new), (was.at, was.new));
            let from = (e.new - f.base) as u32;
            let end = from + e.size;
            assert_eq!(f.slice(end - 3, 3), Some(&[0xb0, number, 0xc3][..]));
            assert!(exceptions(&f).iter().any(|x| (x.0, x.1) == (from, end)))
        }
        assert!(now.len() == 3 && holds(&made.beside[0].1, name));
        file = made.file
    }
}

#[test]
fn code_that_grows_stays_in_the_same_section() {
    let p = program();
    let [a, b, c] = [0x1010, 0x1030, 0x1050].map(|at| p.at(at));
    let next = |made: &Made, new: New| change(&made.file, vec![new], &Names::default());
    let (made, f) = change(&p.file(), vec![code(a, 0x20, 1), code(b, 0x20, 1)], &Names::default());
    let (first, second, count) = (place(&p, &made, a), place(&p, &made, b), f.sections.len());
    assert_eq!(second, first + 0x20);

    // nothing is behind the second one
    let (made, _) = next(&made, code(b, 0x60, 2));
    assert_eq!((place(&p, &made, b), &made.moved[..]), (second, &[(b, p.at(second))][..]));
    // the first one has to go behind it, and whatever leads to one of its places goes there directly
    let behind = second + 0x60;
    let (made, f) = next(&made, code(a, 0x40, 3));
    assert_eq!(place(&p, &made, a), behind);
    assert_eq!([0x1000, 0x1010, first].map(|at| leads(&f, at)), [behind; 3]);
    // what it left is enough for another one
    let (made, f) = next(&made, code(c, 0x10, 4));
    assert_eq!((place(&p, &made, c), leads(&f, first)), (first + 0x10, behind));
    assert_eq!(f.slice(first + 0x1d, 3), Some(&[0xb0, 4, 0xc3][..]));
    // each of its places means the function
    for (at, number) in [(a, 5), (p.at(first), 6), (p.at(behind), 7)] {
        let (made, f) = next(&made, code(at, 0x40, number));
        assert_eq!((place(&p, &made, a), f.sections.len(), f.sections[count - 1].size), (behind, count, 0xc0));
        assert_eq!(f.slice(behind + 0x3d, 3), Some(&[0xb0, number, 0xc3][..]))
    }
}

#[test]
fn functions_that_grow_together_do_not_meet() {
    let p = program();
    let [a, b] = [0x1010, 0x1030].map(|at| p.at(at));
    let (made, _) = change(&p.file(), vec![code(a, 0x20, 1), code(b, 0x20, 1)], &Names::default());
    let first = place(&p, &made, a);
    let (made, f) = change(&made.file, vec![code(a, 0x40, 2), code(b, 0x60, 3)], &Names::default());
    let [a, b] = [a, b].map(|at| place(&p, &made, at));
    assert_eq!([a, b], [first + 0x80, first + 0x20]);
    assert_eq!(f.slice(a + 0x3d, 3), Some(&[0xb0, 2, 0xc3][..]));
    assert_eq!(f.slice(b + 0x5d, 3), Some(&[0xb0, 3, 0xc3][..]))
}

#[test]
fn a_jump_of_a_function_that_the_record_does_not_know_stays() {
    let p = program();
    let [a, b, c] = [0x1010, 0x1030, 0x1050].map(|at| p.at(at));
    let (made, _) = change(&p.file(), vec![code(a, 0x20, 1), code(b, 0x20, 1)], &Names::default());
    let left = place(&p, &made, a) + 0x10;
    let (made, _) = change(&made.file, vec![code(a, 0x40, 2)], &Names::default());
    // something else put a function into the free room
    let bytes = vec![(p.at(left), vec![0x31, 0xc0, 0x90, 0x90, 0x90, 0xc3])];
    let new = vec![code(c, 0x10, 3), code(p.at(left), 0x10, 4)];
    let made = make(&made.file, "a.exe", &Patch { new, bytes, ..Patch::default() }, &Names::default()).unwrap();
    let f = File::read(&made.file).unwrap();
    let to = place(&p, &made, p.at(left));
    assert_eq!((leads(&f, left), f.slice(to + 0xd, 3)), (to, Some(&[0xb0, 4, 0xc3][..])))
}

#[test]
fn a_function_without_an_old_place_is_known_by_its_code() {
    let jump: &[u8] = &[0xe9, 0x0b, 0, 0, 0];
    let parts = vec![
        (".text", CODE, 0x1000, filled(0x1000, 0xcc, &[(0xff0, jump)])),
        (".junk", CODE, 0x2000, filled(0x20, 0xcc, &[(0, &[0xc3])])),
    ];
    let mut p = Plain::new(true, parts);
    p.entry = 0x1ff0;
    let remove = vec![(p.at(0x2000), p.at(0x3000))];
    let (made, f) = p.with(&Patch { new: vec![code(p.at(0x2000), 0x10, 1)], remove, ..Patch::default() });
    let all = earlier(&made.file);
    assert!(!has(&f, ".junk") && all.len() == 1 && all[0].at == all[0].new, "{:?} {all:?}", made.notes);

    let (made, new) = change(&made.file, vec![code(all[0].new, 0x18, 2)], &Names::default());
    assert_eq!(earlier(&made.file), [Earlier { size: 0x18, ..all[0] }]);
    let at = (all[0].new - new.base) as u32;
    assert_eq!((leads(&new, 0x1ff0), new.sections.len()), (at, f.sections.len()));
    assert_eq!(new.slice(at + 0x15, 3), Some(&[0xb0, 2, 0xc3][..]));
}

#[test]
fn room_of_code_that_something_enters_is_not_free() {
    let p = program();
    let (a, c) = (p.at(0x1010), p.at(0x1050));
    let (made, _) = change(&p.file(), vec![code(a, 0x20, 1)], &Names::default());
    let first = place(&p, &made, a);
    // a jump into the middle of the new code
    let jump = [&[0xe9][..], &(first + 8 - 0x1065).to_le_bytes()].concat();
    let patch = Patch { new: vec![code(a, 0x20, 2)], bytes: vec![(p.at(0x1060), jump)], ..Patch::default() };
    let made = make(&made.file, "a.exe", &patch, &Names::default()).unwrap();
    assert!(made.notes.iter().any(|n| n.contains("the old code of")), "{:?}", made.notes);
    let second = place(&p, &made, a);
    assert_eq!(second, first + 0x20);

    let (made, f) = change(&made.file, vec![code(c, 0x10, 3)], &Names::default());
    assert_eq!((place(&p, &made, c), leads(&f, 0x1060)), (second + 0x20, first + 8));
    assert_eq!(f.slice(first + 0x1d, 3), Some(&[0xb0, 1, 0xc3][..]));
}

#[test]
fn constants_of_code_that_stays_are_not_code() {
    let p = program();
    let (a, b) = (p.at(0x1010), p.at(0x1030));
    let first = 0x3000u32;
    // looks like a call of the second function
    let number = [&[0xe8][..], &0x1030u32.wrapping_sub(first + 0x15).to_le_bytes(), &[0xc3]].concat();
    let mut new = New { data: 0x10, ..code(a, 0x20, 1) };
    new.bytes[0xf] = 0xc3;
    new.bytes[0x10..0x16].copy_from_slice(&number);
    let (made, _) = change(&p.file(), vec![new], &Names::default());
    assert_eq!(place(&p, &made, a), first);
    // a jump into the middle keeps that code
    let jump = [&[0xe9][..], &(first + 8 - 0x1065).to_le_bytes()].concat();
    let patch = Patch { new: vec![code(a, 0x20, 2)], bytes: vec![(p.at(0x1060), jump)], ..Patch::default() };
    let made = make(&made.file, "a.exe", &patch, &Names::default()).unwrap();
    assert_ne!(place(&p, &made, a), first);
    let (_, f) = change(&made.file, vec![code(b, 0x10, 3)], &Names::default());
    assert_eq!(f.slice(first + 0x10, 6), Some(&number[..]))
}

#[test]
fn a_symbol_without_a_name_takes_no_text() {
    let p = program();
    let at = p.at(0x1010);
    let mut names = named(at, "name_from_the_first_time");
    names.data.insert(p.at(0x2080), Data { note: "a note".into(), ..Data::default() });
    let (made, first) = change(&p.file(), vec![code(at, 0x20, 1)], &names);
    let (_, f) = change(&made.file, vec![code(at, 0x20, 2)], &names);
    assert_eq!((f.symbols.len(), f.texts.len()), (first.symbols.len(), first.texts.len()))
}

#[test]
fn a_new_name_replaces_the_one_from_before() {
    let p = program();
    let at = p.at(0x1010);
    // a name that belongs to the program
    let file = change(&p.file(), vec![], &named(p.at(0x1000), "name_of_the_program")).0.file;
    let (made, _) = change(&file, vec![code(at, 0x20, 1)], &named(at, "name_from_the_first_time"));
    let (made, f) = change(&made.file, vec![code(at, 0x20, 2)], &named(at, "name_from_the_second_time"));
    let count = |name: &str| made.file.windows(name.len()).filter(|w| *w == name.as_bytes()).count();
    assert_eq!((count("name_of_the_program"), count("name_from_the_first_time")), (1, 0));
    // one for the code and one for the jump
    assert_eq!((count("name_from_the_second_time"), f.symbols.len()), (2, 3 * 18));
    assert!(!holds(&made.beside[0].1, "name_from_the_first_time"));
}

#[test]
fn relocations_belong_to_the_last_code() {
    let text = filled(0x20, 0xcc, &[(0, &[0xc3]), (0x10, &[0x31, 0xc0, 0x90, 0x90, 0x90, 0xc3])]);
    let p = Plain::new(false, vec![(".text", CODE, 0x1000, text)]).relocated(0x2000, &[0x1018]);
    let mut file = p.file();
    for filler in [6, 2, 9] {
        // mov eax, 401000h; ret
        let bytes = [&vec![0x90; filler as usize][..], &[0xb8, 0, 0, 0, 0, 0xc3]].concat();
        let fixes = vec![Fix { at: filler + 1, kind: FixKind::Absolute32, to: FixTo::At(p.at(0x1000)) }];
        let new = New { at: p.at(0x1010), room: 6, bytes, fixes, ..New::default() };
        let (made, f) = change(&file, vec![new], &Names::default());
        let to = (made.moved[0].1 - f.base) as u32;
        let own: Vec<u32> = relocations(&f).unwrap().into_keys().filter(|at| *at >= to).collect();
        assert_eq!((own, f.u32(to + filler + 1) as u64), (vec![to + filler + 1], p.at(0x1000)));
        file = made.file
    }
}
