//! New code and names in Linux programs that are compiled for the test. They only run on Linux,
//! elsewhere the tests look at the files. Without a compiler the tests do nothing.

use pretend_image::{make, Fix, FixKind, FixTo, Function, Made, Names, New, Patch};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn run(program: &str, args: &[&str], file: &Path) -> Option<String> {
    let out = Command::new(program).args(args).arg(file).output().ok()?;
    let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(!all.contains("warning") && !all.contains("error"), "{program} {args:?} {file:?}: {all}");
    Some(all)
}

/// Compiles the program and returns the addresses of its functions.
fn compile(to: &Path, more: &[&str]) -> Option<BTreeMap<String, u64>> {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/programs/linux.c");
    let mut c = Command::new("clang");
    c.args(["--target=x86_64-linux-gnu", "-O1", "-nostdlib", "-fuse-ld=lld", "-Wl,-z,separate-code", "-w", "-o"]);
    let out = c.arg(to).arg(from).args(more).output().ok()?;
    if !out.status.success() {
        eprintln!("skipped, the compiler does not work: {}", String::from_utf8_lossy(&out.stderr));
        return None;
    }
    Some(symbols(to).unwrap_or_default().into_iter().map(|(name, at, _)| (name, at)).collect())
}

/// Name, address and size of all symbols.
fn symbols(file: &Path) -> Option<Vec<(String, u64, u64)>> {
    let text = run("llvm-readelf", &["--symbols", "--wide"], file)?;
    let row = |l: &str| {
        let w: Vec<&str> = l.split_whitespace().collect();
        Some((w.get(7)?.to_string(), u64::from_str_radix(w[1], 16).ok()?, w[2].parse().ok()?))
    };
    Some(text.lines().filter_map(row).collect())
}

/// `weigh` with 1000 more, a constant behind the code, and a call.
fn weigh(at: u64, check: u64) -> New {
    let mut bytes = b"\x0f\xaf\x37\x03\x77\x04\x03\x35____\x89\xf7\xe9____\xcc".to_vec();
    bytes.extend(1000u32.to_le_bytes());
    let near = FixKind::Relative { more: 0 };
    let fixes = vec![Fix { at: 8, kind: near, to: FixTo::Here(20) }, Fix { at: 15, kind: near, to: FixTo::At(check) }];
    New { at, bytes, data: 19, fixes, ..New::default() }
}

fn patch(at: &BTreeMap<String, u64>) -> (Patch, Names) {
    let twist = New { at: at["twist"], room: 9, bytes: b"\x8d\x47\x2a\xc3".to_vec(), ..New::default() };
    let p = Patch { new: vec![weigh(at["weigh"], at["check"]), twist], ..Patch::default() };
    let mut n = Names::default();
    for name in ["weigh", "check"] {
        n.functions.insert(at[name], Function { name: format!("my_{name}"), ..Function::default() });
    }
    (p, n)
}

fn save(to: PathBuf, made: &Made) -> PathBuf {
    std::fs::write(&to, &made.file).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&to, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    to
}

fn output(program: &Path) -> Option<String> {
    let out = cfg!(target_os = "linux").then(|| Command::new(program).output().unwrap())?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn programs_and_libraries() {
    let kinds: [(&str, &[&str]); 4] = [
        ("static", &["-static"]),
        ("pie", &["-fPIC", "-pie", "-Wl,-dynamic-linker=/lib64/ld-linux-x86-64.so.2"]),
        ("packed", &["-fPIC", "-pie", "-Wl,-dynamic-linker=/lib64/ld-linux-x86-64.so.2,-z,pack-relative-relocs"]),
        ("library", &["-fPIC", "-shared"]),
    ];
    for (kind, more) in kinds {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("linux");
        std::fs::create_dir_all(&dir).unwrap();
        let from = dir.join(kind);
        let Some(at) = compile(&from, more) else {
            return;
        };
        let mut plain = std::fs::read(&from).unwrap();
        plain.extend(b"data behind the program");
        let (p, n) = patch(&at);
        let made = make(&plain, kind, &p, &n).unwrap();
        assert!(made.file.ends_with(b"data behind the program"));
        let to = save(dir.join(format!("{kind}.clean")), &made);
        let old: BTreeMap<String, u64> = made.moved.iter().map(|m| (format!("{:#x}", m.0), m.1)).collect();
        let new = old[&format!("{:#x}", at["weigh"])];
        run("llvm-readelf", &["--all", "--wide"], &to);
        let names = symbols(&to).unwrap();
        for want in [("my_weigh", new, 19), ("j_my_weigh", at["weigh"], 5), ("my_check", at["check"], 9)] {
            assert!(names.iter().any(|s| (s.0.as_str(), s.1) == (want.0, want.1)), "{want:?} {names:?}");
        }
        assert!(names.iter().any(|s| s.0 == "twist") && names.iter().all(|s| s.0 != "weigh" || s.1 == new));
        if let Some(text) = output(&to).filter(|_| kind != "library") {
            assert_eq!(output(&from).unwrap(), "48\n52\n77\n");
            assert_eq!(text, "1048\n1052\n47\n", "{kind}: {:?}", made.notes);
        }

        // damaged files are errors or stay odd, they do not stop the tool
        let mut seed = 1u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as usize
        };
        for i in 0..200 {
            let mut b = plain.clone();
            for _ in 0..4 {
                let area = [0x400, b.len()][i % 2];
                b[[0, 0x7000][i % 4 / 3] + next() % area.min(0x140)] = next() as u8;
                b[next() % area] = next() as u8
            }
            if i % 5 == 0 {
                b.truncate(next() % plain.len())
            }
            let _ = make(&b, kind, &p, &n);
        }

        // the segment of the first change goes, its only function gets another place
        if matches!(kind, "pie" | "packed") {
            let old = (new & !0xfff, (new | 0xfff) + 1);
            let p = Patch { new: vec![weigh(new, at["check"])], remove: vec![old], ..Patch::default() };
            let moved = make(&made.file, kind, &p, &n).unwrap();
            assert!(moved.notes.iter().any(|n| n.contains("segments removed")), "{:?}", moved.notes);
            let to = save(dir.join(format!("{kind}.moved")), &moved);
            run("llvm-readelf", &["--all", "--wide"], &to);
            assert!(output(&to).is_none_or(|t| t == "1048\n1052\n47\n"));
            let p = Patch { remove: vec![old], ..Patch::default() };
            let same = make(&made.file, kind, &p, &n).unwrap();
            assert!(same.notes.iter().any(|n| n.contains("it is used from")), "{:?}", same.notes);
        }

        // without section headers, a second change
        let mut bare = made.file.clone();
        bare[40..48].fill(0);
        bare[58..64].fill(0);
        let again = make(&bare, kind, &p, &n).unwrap();
        let to = save(dir.join(format!("{kind}.again")), &again);
        run("llvm-readelf", &["--all", "--wide"], &to);
        if let Some(text) = output(&to).filter(|_| kind != "library") {
            assert_eq!(text, "1048\n1052\n47\n", "{kind}: {:?}", again.notes);
        }
    }
}
