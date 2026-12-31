//! New code, names and symbols in Windows programs that are compiled for the test. Without a
//! compiler for Windows the tests do nothing.

use pretend_image::decl::read;
use pretend_image::types::{Conv, Proto, Type, Types};
use pretend_image::{make, rebased, At, Data, Fix, FixKind, FixTo, Function, Local, Made, Names, New, Patch};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn folder(name: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn text(c: &mut Command) -> Option<String> {
    let out = c.output().ok()?;
    let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        panic!("{c:?}: {} {all}", out.status)
    }
    Some(all.replace('\r', ""))
}

/// Compiles a program and returns the addresses of its functions.
fn compile(source: &str, to: &Path, wide: bool, more: &[&str]) -> Option<BTreeMap<String, u64>> {
    if !cfg!(windows) || Command::new("clang").arg("--version").output().is_err() {
        eprintln!("skipped, there is no compiler");
        return None;
    }
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/programs").join(source);
    let map = to.with_extension("map");
    let target = if wide { "--target=x86_64-pc-windows-msvc" } else { "--target=i686-pc-windows-msvc" };
    let mut c = Command::new("clang");
    c.args([target, "-O1", "-fno-inline", "-w", "-fuse-ld=lld", "-o"]).arg(to).arg(from).args(more);
    c.arg(format!("-Wl,/map:{}", map.display()));
    let out = c.output().ok()?;
    if !out.status.success() {
        eprintln!("skipped, the compiler does not work: {}", String::from_utf8_lossy(&out.stderr));
        return None;
    }
    let map = std::fs::read_to_string(map).unwrap();
    let row = |l: &str| {
        let w: Vec<&str> = l.split_whitespace().collect();
        let at = u64::from_str_radix(w.get(2)?, 16).ok()?;
        Some((if wide { w[1] } else { w[1].trim_start_matches('_') }.to_string(), at))
    };
    Some(map.lines().filter(|l| l.contains(':')).filter_map(row).collect())
}

const SLOT: u64 = 0xffff_0000_0000;

/// `weigh` with 1000 more, a call of a new import, and a constant behind the code.
fn weigh(at: u64, check: u64, wide: bool) -> New {
    let (bytes, unwind): (&[u8], &[u8]) = if wide {
        (
            b"\x48\x83\xec\x28\x48\x89\x4c\x24\x30\x89\x54\x24\x38\xff\x15____\x48\x8b\x4c\x24\x30\x8b\x54\x24\x38\
              \x8b\x01\x0f\xaf\xc2\x03\x41\x04\x03\x05____\x89\xc1\xe8____\x48\x83\xc4\x28\xc3",
            &[1, 4, 1, 0, 4, 0x42, 0, 0],
        )
    } else {
        (
            b"\x56\x8b\x74\x24\x08\xff\x15____\x8b\x06\x0f\xaf\x44\x24\x0c\x03\x46\x04\x03\x05____\x50\xe8____\
              \x83\xc4\x04\x5e\xc3",
            &[],
        )
    };
    let mut bytes = bytes.to_vec();
    let code = bytes.len() as u32;
    bytes.resize(bytes.len().next_multiple_of(4), 0xcc);
    let data = bytes.len() as u32;
    bytes.extend(1000u32.to_le_bytes());
    let holes: Vec<u32> = (0..bytes.len() - 3).filter(|i| &bytes[*i..i + 4] == b"____").map(|i| i as u32).collect();
    let near = FixKind::Relative { more: 0 };
    let far = if wide { near } else { FixKind::Absolute32 };
    let fixes = vec![
        Fix { at: holes[0], kind: far, to: FixTo::At(SLOT) },
        Fix { at: holes[1], kind: far, to: FixTo::Here(data) },
        Fix { at: holes[2], kind: near, to: FixTo::At(check) },
    ];
    New { at, room: 0, bytes, data: code, fixes, unwind: unwind.to_vec(), ..New::default() }
}

fn names(at: &BTreeMap<String, u64>, wide: bool) -> Names {
    let mut types = Types::new(if wide { 8 } else { 4 }, true);
    let text = "
        typedef enum { Light, Medium = 5, Heavy } Class;
        struct point { int x, y; };
        struct shape {
            struct shape *next;
            struct point corners[4];
            unsigned kind : 3, closed : 1;
            union { float area; DWORD raw; };
            Class weight;
            int (__stdcall *draw)(struct shape *self, const wchar_t *title);
        };
        int weigh(struct point *p, int factor);
        int check(int value);
        int twist(int value);
        void run(void);
        volatile int seed;
        int area_of(struct shape s, struct point p, double scale, int a, int b, char *name);
        int (*table[2])(struct point *p, int factor);";
    let known = read(text, &mut types).unwrap();
    let mut n = Names { types, ..Names::default() };
    for (name, ty) in known {
        let Some(at) = at.get(&name) else {
            continue;
        };
        match ty {
            Type::Function(p) => {
                n.functions.insert(*at, Function { name, proto: Some(*p), ..Function::default() });
            }
            ty => {
                n.data.insert(*at, Data { name, ty: Some(ty), note: "given".into() });
            }
        }
    }
    let f = n.functions.get_mut(&at["weigh"]).unwrap();
    let local = |name: &str, ty: &str, param, places| Local {
        name: name.into(),
        ty: read(&format!("{ty};"), &mut Types::new(8, true)).unwrap_or_default().pop().map_or(Type::Void, |t| t.1),
        param,
        places,
    };
    f.note = "Adds 1000 to the weight.".into();
    f.frame = if wide { 0x28 } else { 4 };
    let point = Type::Pointer(Box::new(Type::Named("point".into())));
    f.locals = vec![
        Local { ty: point, ..local("p", "int x", Some(0), vec![(0, 13, At::Reg(1)), (13, 55, At::Frame(0x30))]) },
        local("factor", "int x", Some(1), vec![(0, 0x40, At::Frame(0x38))]),
        local("sum", "int x", None, vec![(0x1d, 0x30, At::Reg(0))]),
    ];
    n
}

fn save(to: &Path, made: &Made) {
    std::fs::write(to, &made.file).unwrap();
    for (name, b) in &made.beside {
        std::fs::write(to.parent().unwrap().join(name), b).unwrap()
    }
}

fn has(file: &[u8], section: &str) -> bool {
    let nt = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let n = file[nt + 6] as usize;
    let table = nt + 24 + u16::from_le_bytes([file[nt + 20], file[nt + 21]]) as usize;
    (0..n).any(|i| file[table + i * 40..].starts_with(section.as_bytes()))
}

fn patched(source: &Path, at: &BTreeMap<String, u64>, wide: bool, name: &str) -> Made {
    let file = std::fs::read(source).unwrap();
    let twist: &[u8] = if wide { b"\x8d\x41\x2a\xc3" } else { b"\x8b\x44\x24\x04\x83\xc0\x2a\xc3" };
    let patch = Patch {
        new: vec![
            weigh(at["weigh"], at["check"], wide),
            New { at: at["twist"], room: 16, bytes: twist.to_vec(), ..New::default() },
        ],
        imports: vec![(SLOT, "KERNEL32.dll".into(), "GetCurrentThreadId".into())],
        remove: vec![(at["junk"], at["junk"] + 0x5000)],
        ..Patch::default()
    };
    let made = make(&file, name, &patch, &names(at, wide)).unwrap();
    assert_eq!(made.moved.len(), 1, "{:?}", made.notes);
    assert!(has(&file, ".junk") && !has(&made.file, ".junk"), "{:?}", made.notes);
    made
}

const BEFORE: &str = "48 52 105\n80\n";
const AFTER: &str = "1048 1052 43\ncaught after 3 calls\n";

/// Where the header of a program wants it to be loaded.
fn base_of(file: &[u8], wide: bool) -> u64 {
    let nt = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let b: [u8; 8] = file[nt + if wide { 48 } else { 52 }..][..8].try_into().unwrap();
    u64::from_le_bytes(b) & if wide { u64::MAX } else { u32::MAX as u64 }
}

fn program(wide: bool, name: &str, more: &[&str]) {
    let dir = folder(name);
    let from = dir.join("plain.exe");
    let Some(at) = compile("windows.c", &from, wide, more) else {
        return;
    };
    assert_eq!(text(&mut Command::new(&from)).unwrap(), BEFORE);
    let made = patched(&from, &at, wide, "clean.exe");
    let to = dir.join("clean.exe");
    save(&to, &made);
    let after = text(&mut Command::new(&to)).unwrap();
    assert_eq!(after, AFTER, "{:?}", made.notes);
    let script = String::from_utf8(made.beside.iter().find(|b| b.0 == "clean.py").unwrap().1.clone()).unwrap();
    assert!(script.contains(if wide { "\"sum\", 0x1d, 0x30, \"rax\"" } else { "\"sum\", 0x1d, 0x30, \"eax\"" }));

    // a second change of the changed file, now only names
    let again = make(&made.file, "again.exe", &Patch::default(), &Names::default()).unwrap();
    let to = dir.join("again.exe");
    save(&to, &again);
    assert_eq!(text(&mut Command::new(&to)).unwrap(), after);
    assert_eq!(again.file.len(), made.file.len());

    // the same change in the program at an address of its own
    let file = std::fs::read(&from).unwrap();
    let base = 0x1240_0000;
    let there = dir.join("rebased.exe");
    std::fs::write(&there, rebased(&file, base).unwrap()).unwrap();
    let by = base.wrapping_sub(base_of(&file, wide));
    let at: BTreeMap<String, u64> = at.iter().map(|(n, a)| (n.clone(), a.wrapping_add(by))).collect();
    let made = patched(&there, &at, wide, "still.exe");
    let made = make(&made.file, "still.exe", &Patch { still: true, ..Patch::default() }, &Names::default()).unwrap();
    save(&dir.join("still.exe"), &made);
    assert_eq!(base_of(&made.file, wide), base);
    assert_eq!(text(&mut Command::new(dir.join("still.exe"))).unwrap(), after, "{:?}", made.notes);
    assert!(rebased(&file, 0x1000).is_err() && rebased(&made.file, base + 0x1_0000).is_err());
}

#[test]
fn a_program_with_64_bits() {
    program(true, "exe64", &["-Xclang", "-cfguard", "-Wl,/guard:cf", "-Wl,/manifest:embed"]);
}

#[test]
fn a_program_with_32_bits() {
    program(false, "exe32", &[]);
}

#[test]
fn libraries_are_loaded_twice() {
    for wide in [true, false] {
        let dir = folder(if wide { "dll64" } else { "dll32" });
        let from = dir.join("plain.dll");
        let Some(at) = compile("windows.c", &from, wide, &["-shared", "-DDLL"]) else {
            return;
        };
        compile("host.c", &dir.join("host.exe"), wide, &[]).unwrap();
        let made = patched(&from, &at, wide, "clean.dll");
        save(&dir.join("clean.dll"), &made);
        std::fs::write(dir.join("other.dll"), &made.file).unwrap();
        let mut c = Command::new(dir.join("host.exe"));
        let out = text(c.arg(dir.join("clean.dll")).arg(dir.join("other.dll"))).unwrap();
        assert_eq!(out, AFTER.repeat(2), "{:?}", made.notes);
    }
}

/// `twist` jumps into the section that shall go. Only new code calls it, or nothing.
#[test]
fn code_that_stays_keeps_what_it_needs() {
    for wide in [true, false] {
        let from = folder(if wide { "stay64" } else { "stay32" }).join("plain.exe");
        let Some(at) = compile("windows.c", &from, wide, &[]) else {
            return;
        };
        let (junk, twist, run) = (at["junk"], at["twist"], at["run"]);
        let jump = [&[0xe9][..], &(junk as u32).wrapping_sub(twist as u32 + 5).to_le_bytes()].concat();
        let p = Patch { bytes: vec![(twist, jump)], ..Patch::default() };
        let hidden = make(&std::fs::read(&from).unwrap(), "hidden.exe", &p, &Names::default()).unwrap().file;
        let room = at.values().filter(|a| **a > run).min().unwrap() - run;
        let quiet = New { at: run, room: room as u32, bytes: vec![0x31, 0xc0, 0xc3], ..New::default() };
        let remove = vec![(junk, junk + 0x5000)];
        let mut p = Patch { new: vec![quiet], remove, stay: vec![twist], ..Patch::default() };
        let gone = make(&hidden, "clean.exe", &p, &Names::default()).unwrap();
        assert!(!has(&gone.file, ".junk") && gone.unused == [twist], "{:?}", gone.notes);

        let kept = |p: &Patch| {
            let made = make(&hidden, "clean.exe", p, &Names::default()).unwrap();
            assert!(has(&made.file, ".junk") && made.stays && made.unused.is_empty(), "{:?}", made.notes);
            assert!(made.notes.iter().any(|n| n.contains(&format!("{twist:#x} ({junk:#x})"))), "{:?}", made.notes);
        };
        // without a table of all addresses, something unknown may call it
        p.loose = true;
        kept(&p);
        p.loose = false;
        p.new.push(weigh(at["weigh"], twist, wide));
        p.imports = vec![(SLOT, "KERNEL32.dll".into(), "GetCurrentThreadId".into())];
        kept(&p);
    }
}

/// A section goes only if nothing leads there, and old code only if nothing enters it.
#[test]
fn everything_that_leads_somewhere_counts() {
    for (wide, more) in [(true, vec![]), (false, vec![]), (true, vec!["-DEXPORTED"]), (false, vec!["-DEXPORTED"])] {
        let name = format!("lead{}{}", if wide { 64 } else { 32 }, more.len());
        let from = folder(&name).join("plain.exe");
        let Some(at) = compile("windows.c", &from, wide, &more) else {
            return;
        };
        let file = std::fs::read(&from).unwrap();
        let (junk, check, twist, table) = (at["junk"], at["check"], at["twist"], at["table"]);
        let jump = |from: u64, to: u64| {
            (from, [&[0xe9][..], &(to as u32).wrapping_sub(from as u32 + 5).to_le_bytes()].concat())
        };
        let pointer = |to: u64| (table, to.to_le_bytes()[..if wide { 8 } else { 4 }].to_vec());
        let made = |bytes: Vec<(u64, Vec<u8>)>, stay: Vec<u64>| {
            let changed = make(&file, "changed.exe", &Patch { bytes, ..Patch::default() }, &Names::default()).unwrap();
            let zero = New { at: check, room: 32, bytes: vec![0x31, 0xc0, 0xc3], ..New::default() };
            let p = Patch { new: vec![zero], remove: vec![(junk, junk + 0x5000)], stay, ..Patch::default() };
            make(&changed.file, "clean.exe", &p, &Names::default()).unwrap()
        };
        let says = |m: &Made, what: String| assert!(m.notes.iter().any(|n| n.contains(&what)), "{what}: {:?}", m.notes);
        let (plain, exported) = (made(vec![], vec![]), !more.is_empty());
        assert_eq!(has(&plain.file, ".junk"), exported, "{:?}", plain.notes);
        if exported {
            says(&plain, "an export leads there".into());
            continue;
        }
        // an address in data
        let m = made(vec![pointer(junk + 16)], vec![]);
        assert!(has(&m.file, ".junk") && m.stays);
        says(&m, format!("it is used from {table:#x} ({:#x})", junk + 16));
        let m = made(vec![pointer(check + 16)], vec![]);
        assert!(!has(&m.file, ".junk") && m.moved.len() == 1 && m.refused.is_empty());
        says(&m, format!("the old code of {check:#x} stays: the address at {table:#x} leads to {:#x}", check + 16));

        // a function that stays starts in the old code of one that is replaced
        let m = made(vec![jump(twist, check + 16), jump(check + 16, junk)], vec![twist]);
        assert!(has(&m.file, ".junk") && m.moved.len() == 1 && m.unused.is_empty());
        says(&m, format!("the old code of {check:#x} stays: the instruction at {twist:#x} leads to {:#x}", check + 16));
        says(&m, format!("it is used from {:#x} ({junk:#x})", check + 16));

        // there is no room for the jump to the new code
        let m = made(vec![jump(twist, check + 2)], vec![]);
        assert!(m.moved.is_empty() && m.refused.len() == 1 && m.refused[0].0 == check, "{:?}", m.refused);
        assert!(m.refused[0].1.contains(&format!("the instruction at {twist:#x} leads to {:#x}", check + 2)));
    }
}

/// The protector's section is in front of the resources and relocations, which move up. The program
/// starts at another function, one call is changed in place, and there is no room for more headers
/// before the old DOS program goes.
#[test]
fn sections_close_the_gap() {
    for wide in [true, false] {
        let dir = folder(if wide { "gap64" } else { "gap32" });
        let from = dir.join("plain.exe");
        let more = ["-nostdlib", "-lkernel32", "-Wl,/entry:first,/subsystem:console,/manifest:embed"];
        let Some(at) = compile("gap.c", &from, wide, &more) else {
            return;
        };
        let get = |n: &str| at[n];
        let junk = get("junk") & !0xfff;
        let file = std::fs::read(&from).unwrap();
        assert_eq!(Command::new(&from).status().unwrap().code(), Some(1));
        let mut call = vec![0xb8];
        call.extend(77u32.to_le_bytes());
        call.push(0xc3);
        let jump = Patch {
            new: vec![New {
                at: get("unused"),
                bytes: [&[0x90; 100][..], &[0xe9], &[0; 4]].concat(),
                fixes: vec![Fix { at: 101, kind: FixKind::Relative { more: 0 }, to: FixTo::At(get("second")) }],
                ..New::default()
            }],
            bytes: vec![(get("part"), call)],
            remove: vec![(junk, junk + 0x5000)],
            entry: Some(get("unused")),
            ..Patch::default()
        };
        let made = make(&file, "clean.exe", &jump, &Names::default()).unwrap();
        save(&dir.join("clean.exe"), &made);
        assert!(!has(&made.file, ".junk") && made.file.len() + 0x4000 < file.len(), "{:?}", made.notes);
        let code = Command::new(dir.join("clean.exe")).status().unwrap().code();
        assert_eq!(code, Some(77 + '<' as i32), "{:?}", made.notes);

        // the section stays when code still needs it
        let first = Patch { remove: jump.remove.clone(), ..Patch::default() };
        let made = make(&file, "kept.exe", &first, &Names::default()).unwrap();
        assert!(has(&made.file, ".junk") && made.notes.iter().any(|n| n.contains(".junk stays")), "{:?}", made.notes);
    }
}

/// A driver without any import gets one. What it needs while other memory is not there stays in memory.
#[test]
fn drivers_keep_their_code_in_memory() {
    let dir = folder("sys64");
    let from = dir.join("plain.sys");
    let more = ["-nostdlib", "-Wl,/driver,/subsystem:native,/entry:DriverEntry"];
    let Some(at) = compile("driver.c", &from, true, &more) else {
        return;
    };
    let patch = Patch {
        new: vec![weigh(at["weigh"], at["check"], true)],
        imports: vec![(SLOT, "ntoskrnl.exe".into(), "PsGetCurrentThreadId".into())],
        ..Patch::default()
    };
    let names = Names { types: Types::new(8, true), ..Names::default() };
    let made = make(&std::fs::read(&from).unwrap(), "clean.sys", &patch, &names).unwrap();
    save(&dir.join("clean.sys"), &made);
    assert_eq!(made.moved.len(), 1, "{:?}", made.notes);
    assert!(made.file.windows(13).any(|w| w == b"ntoskrnl.exe\0"));
    let i = made.file.windows(8).position(|w| w == b".text1\0\0").unwrap();
    assert_eq!(made.file[i + 36..i + 40], 0x6800_0020u32.to_le_bytes());
}

#[test]
fn broken_files_are_errors() {
    let dir = folder("broken");
    let from = dir.join("plain.exe");
    let Some(at) = compile("windows.c", &from, true, &[]) else {
        return;
    };
    let file = std::fs::read(&from).unwrap();
    let patch = Patch { new: vec![weigh(at["weigh"], at["check"], true)], ..Patch::default() };
    let names = names(&at, true);
    let mut seed = 1u32;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize
    };
    for i in 0..100 {
        let mut b = file.clone();
        for _ in 0..4 {
            let at = next() % if i % 2 == 0 { 0x400 } else { b.len() };
            b[at] = next() as u8
        }
        if i % 5 == 0 {
            b.truncate(next() % file.len())
        }
        let _ = make(&b, "x.exe", &patch, &names);
    }
}

#[test]
fn many_symbols() {
    let mut types = Types::new(8, true);
    let mut text = String::from("enum Codes {");
    (0..9000).for_each(|i| text += &format!("CODE_{i} = {},", i * 7919 - 9000));
    text += "};\nstruct Large {";
    (0..5000).for_each(|i| text += &format!("struct Small{} *link_{i}; int number_{i};", i % 2000));
    text += "};\n";
    (0..2000).for_each(|i| text += &format!("struct Small{i} {{ int a[{}]; struct Large *up; }};\n", i + 1));
    read(&text, &mut types).unwrap();
    let mut n = Names { types, ..Names::default() };
    let count = 30000u64;
    for i in 0..count {
        let to = Type::Pointer(Box::new(Type::Named(format!("Small{}", i % 2000))));
        let int = Type::Int { bytes: 4, signed: true };
        let params = vec![("x".into(), to), ("y".into(), int.clone())];
        let proto = Some(Proto { conv: Conv::Plain, ret: int, params, more: false, returns: true });
        let f = Function { name: format!("function_{i}"), proto, size: 16, ..Function::default() };
        n.functions.insert(0x1_4000_1000 + i * 16, f);
    }
    let mut section = b".text\0\0\0".to_vec();
    [0x80000u32, 0x1000, 0x80000, 0x400, 0, 0, 0, 0x6000_0020].iter().for_each(|v| section.extend(v.to_le_bytes()));
    section.extend(b".data\0\0\0");
    [0x1000u32, 0x81000, 0x1000, 0x80400, 0, 0, 0, 0xc000_0040].iter().for_each(|v| section.extend(v.to_le_bytes()));
    let program = pretend_image::pdb::Program {
        wide: true,
        base: 0x1_4000_0000,
        guid: [7; 16],
        age: 1,
        time: 0,
        sections: &section,
        name: "many.pdb",
    };
    let b = pretend_image::pdb::write(&program, &n, &[]).unwrap();
    let to = folder("many").join("many.pdb");
    std::fs::write(&to, &b).unwrap();
    if Command::new("llvm-pdbutil").arg("--version").output().is_err() {
        return;
    }
    let out = text_of(&["dump", "-types", "-globals", "-publics", "-symbols"], &to);
    assert_eq!(out.matches("S_GPROC32").count(), 30000);
    assert!(!out.contains("forward ref (-> <") && !out.contains("error"));
    for i in [0, 77, count - 1] {
        let name = format!("-global-name=function_{i}");
        let found = text_of(&["dump", "-globals", &name], &to);
        assert!(
            found.contains(&format!("S_GPROC32 [size = 52] `function_{i}`")) || found.contains("S_PROCREF"),
            "{found}"
        )
    }
}

fn text_of(args: &[&str], file: &Path) -> String {
    text(Command::new("llvm-pdbutil").args(args).arg(file)).unwrap()
}
