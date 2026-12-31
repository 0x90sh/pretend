//! Exceptions that pass through new code in a Linux program, also after further changes. Without a
//! compiler the test does nothing.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use pretend_image::{earlier, make, Fix, FixKind, FixTo, Function, Names, New, Patch};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn output(program: &Path) -> String {
    let out = Command::new(program).output().unwrap();
    assert!(out.status.success(), "{program:?} {:?}", out.status);
    String::from_utf8(out.stdout).unwrap()
}

/// `middle` with other registers and a larger frame, and the way to its caller after each step.
fn middle(at: u64, room: u32, thrower: u64) -> New {
    let start = b"\x53\x41\x54\x48\x83\xec\x48\x89\xfb\xe8____\x44\x8d\x24\x00\x8d\x7b\x01\xe8____";
    let bytes = [&start[..], b"\x44\x01\xe0\x48\x83\xc4\x48\x41\x5c\x5b\xc3"].concat();
    let steps: [(u32, u8, u8, i32); 11] = [
        (0, 0, 4, 8),
        (1, 0, 4, 16),
        (1, 1, 3, 16),
        (3, 0, 4, 24),
        (3, 1, 12, 24),
        (7, 0, 4, 96),
        (33, 0, 4, 24),
        (35, 0, 4, 16),
        (35, 2, 12, 0),
        (36, 0, 4, 8),
        (36, 2, 3, 0),
    ];
    let step = |(at, kind, r, n): (u32, u8, u8, i32)| [&at.to_le_bytes()[..], &[kind, r], &n.to_le_bytes()].concat();
    let fixes = [10, 22].map(|at| Fix { at, kind: FixKind::Relative { more: 0 }, to: FixTo::At(thrower) }).to_vec();
    New { at, room, bytes, fixes, unwind: steps.into_iter().flat_map(step).collect(), ..New::default() }
}

#[test]
fn an_exception_passes_through_new_code() {
    // a static program registers its unwind data itself
    ["dynamic", "static"].into_iter().for_each(passes)
}

fn passes(kind: &str) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("unwind");
    std::fs::create_dir_all(&dir).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/programs/unwind.cpp");
    let from = dir.join(kind);
    let more = if kind == "static" { &["-static"][..] } else { &[] };
    let compiled = Command::new("c++").args(["-O1", "-o"]).arg(&from).arg(source).args(more).output();
    let symbols = Command::new("nm").arg("-S").arg(&from).output();
    let (Ok(compiled), Ok(symbols)) = (compiled, symbols) else { return };
    if !compiled.status.success() {
        eprintln!("skipped, the compiler does not work: {}", String::from_utf8_lossy(&compiled.stderr));
        return;
    }
    let symbols = String::from_utf8(symbols.stdout).unwrap();
    // address and size
    let find = |name: &str| {
        let row = symbols.lines().find(|l| l.split(' ').next_back() == Some(name)).unwrap();
        let mut numbers = row.split(' ').map(|w| u64::from_str_radix(w, 16).unwrap());
        (numbers.next().unwrap(), numbers.next().unwrap())
    };
    let ((at, size), (thrower, _)) = (find("middle"), find("thrower"));
    // with a jump to the new code, and at the old place if it fits there
    for room in [0, size as u32] {
        rounds(&from, middle(at, room, thrower))
    }
}

/// Puts new code into the program again and again, and compares what it prints.
fn rounds(from: &Path, new: New) {
    let (to, want) = (from.with_extension("clean"), output(from));
    assert!(want.contains("thrown\n") && want.contains("destroyed\n"));
    let mut names = Names::default();
    let lines = vec![(0, new.at)];
    names.functions.insert(new.at, Function { name: "middle".into(), lines, ..Function::default() });
    let patch = Patch { new: vec![new], ..Patch::default() };
    let mut file = std::fs::read(from).unwrap();
    let mut len = 0;
    for round in 0..4 {
        let made = make(&file, "middle.clean", &patch, &names).unwrap();
        assert!(made.refused.is_empty() && made.notes.is_empty(), "{:?} {:?}", made.refused, made.notes);
        assert_eq!(earlier(&made.file).len(), 1);
        std::fs::write(&to, &made.file).unwrap();
        std::fs::set_permissions(&to, PermissionsExt::from_mode(0o755)).unwrap();
        assert_eq!(output(&to), want, "{from:?} {round}");
        if let Ok(out) = Command::new("readelf").args(["-W", "--debug-dump=frames,info,line"]).arg(&to).output() {
            assert!(!String::from_utf8_lossy(&out.stderr).contains("arning"), "{:?}", out.stderr)
        }
        assert!(round == 0 || made.file.len() == len, "{round}");
        (len, file) = (made.file.len(), made.file)
    }
}
