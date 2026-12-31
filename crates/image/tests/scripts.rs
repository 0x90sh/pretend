//! Runs the scripts for disassemblers against stand-ins that only know documented functions.
//! Without Python the tests do nothing.

use pretend_image::decl::read;
use pretend_image::types::{Type, Types};
use pretend_image::{make, script, At, Data, Function, Local, Names, New, Patch};
use std::path::Path;
use std::process::Command;

const BASE: u64 = 0x1_4000_0000;

fn names() -> Names {
    let mut types = Types::new(8, true);
    let text = "
        typedef enum { Light, Heavy = 5 } Class;
        struct shape {
            struct shape *next;
            unsigned kind : 3, closed : 1;
            union { float area; DWORD raw; };
            Class weight;
            int (*draw)(struct shape *self);
        };
        int weigh(struct shape *s, int factor);
        struct shape first[2];";
    let mut known = read(text, &mut types).unwrap().into_iter();
    let Some((name, Type::Function(proto))) = known.next() else { panic!() };
    let mut n = Names { types, ..Names::default() };
    let int = Type::Int { bytes: 4, signed: true };
    let local = |name: &str, ty: &Type, param, place| {
        let (name, ty) = (name.to_string(), ty.clone());
        Local { name, ty, param, places: vec![place] }
    };
    let locals = vec![
        local("s", &proto.params[0].1, Some(0), (0, 0x20, At::Reg(1))),
        local("sum", &int, None, (0x10, 0x30, At::Reg(0))),
        local("scale", &Type::Float(8), None, (0x13, 0x30, At::Vec(6))),
        local("buffer", &Type::Unknown(16), None, (8, 0x30, At::Frame(0x20))),
    ];
    let note = "Says \"\\n\" */ twice.\nAnd ends with \\".to_string();
    let lines = vec![(0, 0x1_4000_9000)];
    let f = Function { name, proto: Some(*proto), size: 0x40, locals, frame: 0x48, lines, note, ..Function::default() };
    n.functions.insert(BASE + 0x1000, f);
    n.data.insert(BASE + 0x3000, Data { name: "first".into(), ty: known.next().map(|k| k.1), note: String::new() });
    n.notes.insert(BASE + 0x1004, "here".into());
    n
}

/// What the script with this ending does, line by line.
fn run(end: &str, stand_in: &str) -> Option<String> {
    let python = ["python3", "python"].into_iter().find(|p| {
        let out = Command::new(p).args(["-c", "print(7)"]).output();
        out.is_ok_and(|o| o.stdout.starts_with(b"7"))
    });
    let Some(python) = python else {
        eprintln!("skipped, there is no Python");
        return None;
    };
    let all = script::beside("new", BASE, &names(), &[]);
    let (name, text) = all.into_iter().find(|f| f.0 == format!("new{end}")).unwrap();
    let to = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&to, text).unwrap();
    let stand_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/scripts").join(stand_in);
    let out = Command::new(python).arg(stand_in).arg(&to).env("PYTHONIOENCODING", "utf-8").output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let shown = String::from_utf8_lossy(&out.stdout).replace('\r', "");
    assert!(!shown.contains("not set"), "{shown}");
    Some(shown)
}

fn has(shown: &str, lines: &[&str]) {
    for l in lines {
        assert!(shown.lines().any(|x| x == *l), "no {l:?} in\n{shown}")
    }
}

#[test]
fn ida_finds_every_variable() {
    let Some(shown) = run(".py", "ida.py") else { return };
    has(
        &shown,
        &[
            "SetType 0x7ff600001000 int weigh(shape *s, int factor);",
            "SetType 0x7ff600003000 shape first[2];",
            "set_cmt 0x7ff600001004 here 0x0",
            "member 0x20 buffer",
            "define_local_var 0x7ff600001010 0x7ff600001030 rax sum",
            "rename_lvar 0x7ff600001000 v1 sum",
            "rename_lvar 0x7ff600001000 v2 scale",
            "rename_lvar 0x7ff600001000 v3 buffer",
        ],
    )
}

#[test]
fn ghidra_gets_types_and_variables() {
    let Some(shown) = run("_ghidra.py", "ghidra.py") else { return };
    has(
        &shown,
        &[
            "value Class Heavy 5",
            "field shape 0 *shape 8 next",
            "bits shape 8 4 3 u4 1 closed",
            "field shape 16 Class 4 weight",
            "field shape 24 *function_0 8 draw",
            "definition function_0 i4 *shape self",
            "name weigh",
            "result i4",
            "parameters *shape s i4 factor",
            "variable sum 13 i4 RAX",
            "variable scale 16 f8 XMM6",
            "variable buffer b1[16] -40",
            "clear 0x103000 0x10303f",
            "data 0x103000 shape[2]",
            "label 0x103000 first",
            "line 0x101004 here",
        ],
    )
}

#[test]
fn binary_ninja_gets_types_and_variables() {
    let Some(shown) = run("_binja.py", "binary_ninja.py") else { return };
    has(
        &shown,
        &[
            "type Class enum4 [('Light', 0), ('Heavy', 5)]",
            "function type i4(*struct shape:32 s, i4 factor)",
            "stack -40 u16 buffer",
            "variable v1 i4 sum",
            "variable v2 f8 scale",
            "data 0x3000 struct shape:32[2]",
            "symbol data 0x3000 first",
            "comment 0x1004 here",
        ],
    );
    let shape = shown.lines().rfind(|l| l.starts_with("type shape struct32")).unwrap();
    assert!(shape.contains("8 u4 kind_closed, 12 union ") && shape.contains(":4 part_c, 16 "), "{shape}")
}

#[test]
fn the_header_keeps_notes_in_comments() {
    let header = script::header("new", &names());
    assert!(
        header.contains("/* Says \"\\n\" * / twice. */\n/* And ends with \\ */\n/* 0x140001000 */ int weigh("),
        "{header}"
    );
    let all = script::beside("new", BASE, &names(), &[]);
    assert_eq!(all[0].0, "new.py");
    let origins = all.iter().find(|f| f.0 == "new.lst").unwrap();
    assert!(String::from_utf8_lossy(&origins.1).ends_with("0x140001000  weigh\n    0x140001000  from 0x140009000\n"));
}

#[test]
fn scripts_count_from_the_lowest_segment_that_stays() {
    // two segments with code, each at the place in the file that its address says
    let mut file = vec![0; 0x1000];
    file.extend([0xc3; 0x100]);
    file.resize(0x2000, 0);
    file.extend([0xcc; 0x100]);
    let mut put = |at: usize, b: &[u8]| file[at..at + b.len()].copy_from_slice(b);
    put(0, b"\x7fELF\x02\x01\x01");
    for (at, n) in [(16, 3u16), (18, 62), (54, 56), (56, 2), (58, 64)] {
        put(at, &n.to_le_bytes())
    }
    put(24, &[0x2000u64, 64].map(u64::to_le_bytes).concat());
    for (row, at) in [(64, 0x1000u64), (120, 0x2000)] {
        put(row, &[1u32, 5].map(u32::to_le_bytes).concat());
        put(row + 8, &[at, at, at, 0x100, 0x100, 0x1000].map(u64::to_le_bytes).concat())
    }
    put(0x2000, &[0xc3]);
    put(0x2010, &[0x31, 0xc0, 0xc3]);
    let base = |remove: Vec<(u64, u64)>| {
        let new = New { at: 0x2010, bytes: vec![0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3], ..New::default() };
        let p = Patch { new: vec![new], remove, ..Patch::default() };
        let made = make(&file, "new", &p, &Names::default()).unwrap();
        let texts = made.beside.into_iter().filter(|f| f.0.ends_with(".py"));
        let texts = texts.map(|f| String::from_utf8(f.1).unwrap());
        let line = |t: String| t.lines().find(|l| l.starts_with("BASE = ")).unwrap().to_string();
        texts.map(line).collect::<Vec<_>>()
    };
    assert_eq!(base(vec![]), ["BASE = 0x1000"; 3]);
    assert_eq!(base(vec![(0x1000, 0x2000)]), ["BASE = 0x2000"; 3])
}
