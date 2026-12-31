//! New code in Linux programs that calls a function of a library which the program did not import. The
//! 64-bit program runs on Linux, elsewhere the test looks at the files. Without a compiler it does nothing.

use pretend_image::{make, Fix, FixKind, FixTo, Names, New, Patch};
use std::path::Path;
use std::process::Command;

const RUN: u64 = 0x7fff_0000_0000;

fn compile(target: &str, to: &Path, more: &[&str]) -> bool {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/programs/imports.c");
    let mut c = Command::new("clang");
    c.args([target, "-O1", "-nostdlib", "-fuse-ld=lld", "-w", "-o"]).arg(to).arg(from).args(more);
    let done = c.output().is_ok_and(|o| o.status.success());
    if !done {
        eprintln!("skipped, the compiler does not work")
    }
    done
}

fn read(args: &[&str], file: &Path) -> Option<String> {
    let out = Command::new("llvm-readelf").args(args).arg("--wide").arg(file).output().ok()?;
    let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(!all.contains("warning") && !all.contains("error"), "{args:?} {file:?}: {all}");
    Some(all)
}

#[test]
fn new_code_calls_a_function_that_was_not_imported() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("imports");
    let wide: &[&str] = &["-fPIC", "-pie", "-Wl,-dynamic-linker=/lib64/ld-linux-x86-64.so.2"];
    let narrow: &[&str] = &["-fno-pic", "-no-pie", "-Wl,-dynamic-linker=/lib/ld-linux.so.2"];
    for (bits, target, more) in [(64, "--target=x86_64-linux-gnu", wide), (32, "--target=i386-linux-gnu", narrow)] {
        let dir = dir.join(bits.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let (library, from, to) = (dir.join("libnumbers.so"), dir.join("program"), dir.join("program.clean"));
        if !compile(target, &library, &["-DLIBRARY", "-fPIC", "-shared", "-Wl,-soname,libnumbers.so"]) {
            return;
        }
        if !compile(target, &from, &[more, &[library.to_str().unwrap()]].concat()) {
            return;
        }
        let Some(symbols) = read(&["--symbols"], &from) else {
            return;
        };
        let row = symbols.lines().find(|l| l.ends_with(" pick")).unwrap();
        let at = u64::from_str_radix(row.split_whitespace().nth(1).unwrap(), 16).unwrap();
        // sub rsp, 8; call [four]; add rsp, 8; ret, and the same for 32-bit code
        let (bytes, field, kind) = if bits == 64 {
            (b"\x48\x83\xec\x08\xff\x15____\x48\x83\xc4\x08\xc3".to_vec(), 6, FixKind::Relative { more: 0 })
        } else {
            (b"\x83\xec\x0c\xff\x15____\x83\xc4\x0c\xc3".to_vec(), 5, FixKind::Absolute32)
        };
        let new = New { at, bytes, fixes: vec![Fix { at: field, kind, to: FixTo::At(RUN) }], ..New::default() };
        let imports = vec![(RUN, "libnumbers.so".to_string(), "four".to_string())];
        let patch = Patch { new: vec![new], imports, ..Patch::default() };
        let made = make(&std::fs::read(&from).unwrap(), "program", &patch, &Names::default()).unwrap();
        assert!(made.refused.is_empty(), "{:?}", made.refused);
        std::fs::write(&to, &made.file).unwrap();
        read(&["--all"], &to);
        let relocs = read(&["--relocations"], &to).unwrap();
        assert!(relocs.lines().any(|l| l.contains("GLOB_DAT") && l.contains(" four")), "{relocs}");
        #[cfg(target_os = "linux")]
        if bits == 64 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&to, PermissionsExt::from_mode(0o755)).unwrap();
            let code = |p: &Path| Command::new(p).env("LD_LIBRARY_PATH", &dir).status().unwrap().code();
            assert_eq!((code(&from), code(&to)), (Some(3), Some(4)), "{:?}", made.notes)
        }
    }
}
