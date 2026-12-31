//! Debug information of new code in a Linux program, looked at with a tool that knows the format.
//! Without a compiler the test does nothing.

use pretend_image::types::{Conv, Proto, Type, Types};
use pretend_image::{decl, make, At, Data, Function, Local, Names, New, Patch};
use std::path::Path;
use std::process::Command;

const TYPES: &str = "
struct point { int x, y; };
enum color { RED = -1, BLUE = 300 };
typedef int (*handler)(struct point *p, ...);
struct list {
    struct list *next;
    unsigned low : 3, high : 29;
    union { double real; unsigned char bytes[8]; };
    handler of[2];
};
";

fn tool(name: &str, args: &[&str], file: &Path) -> Option<(bool, String)> {
    let out = Command::new(name).args(args).arg(file).output().ok()?;
    Some((
        out.status.success(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    ))
}

fn pointer(name: &str) -> Type {
    Type::Pointer(Box::new(Type::Named(name.into())))
}

#[test]
fn a_reader_understands_the_debug_information() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("debug");
    std::fs::create_dir_all(&dir).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/programs/linux.c");
    for (bits, target) in [(64, "--target=x86_64-linux-gnu"), (32, "--target=i386-linux-gnu")] {
        let (from, to) = (dir.join(format!("program{bits}")), dir.join(format!("program{bits}.clean")));
        // the calls to the system in this program are for 64 bits, it only has to compile
        let mut c = Command::new("clang");
        c.args([target, "-O1", "-nostdlib", "-static", "-fuse-ld=lld", "-w", "-o"]).arg(&from).arg(&source);
        if !c.output().is_ok_and(|o| o.status.success()) {
            eprintln!("skipped, the compiler does not work for {bits} bits");
            continue;
        }
        let Some((_, symbols)) = tool("llvm-readelf", &["--symbols", "--wide"], &from) else { return };
        let find = |name: &str| {
            let row = symbols.lines().find(|l| l.split_whitespace().next_back() == Some(name)).unwrap();
            u64::from_str_radix(row.split_whitespace().nth(1).unwrap(), 16).unwrap()
        };
        let at = find("weigh");

        let mut names = Names { types: Types::new(bits / 8, false), ..Names::default() };
        decl::read(TYPES, &mut names.types).unwrap();
        let int = || Type::Int { bytes: 4, signed: true };
        let params = vec![("p".to_string(), pointer("point")), ("factor".to_string(), int())];
        let proto = Proto { conv: Conv::Plain, ret: int(), params, more: false, returns: true };
        let local = |name: &str, ty, param, places| Local { name: name.into(), ty, param, places };
        let locals = vec![
            local("p", pointer("point"), Some(0), vec![(0, 3, At::Reg(7)), (3, 7, At::Reg(3))]),
            local("all", Type::Named("list".into()), None, vec![(0, 9, At::Frame(8))]),
            local("shade", Type::Named("color".into()), None, vec![]),
        ];
        let (name, lines) = ("weigh".to_string(), vec![(0, at), (4, at + 9)]);
        names
            .functions
            .insert(at, Function { name, proto: Some(proto), locals, lines, frame: 0x18, ..Function::default() });
        let table = Data { name: "table".into(), ty: Some(Type::Array(pointer("list").into(), 2)), ..Data::default() };
        names.data.insert(find("table"), table);

        // the way to the caller is the same everywhere
        let word = bits as i32 / 8;
        let unwind = [&[0u8, 0, 0, 0, 0, 4][..], &word.to_le_bytes()].concat();
        let new =
            New { at, bytes: vec![0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x31, 0xc0, 0xc3], unwind, ..New::default() };
        let made = make(
            &std::fs::read(&from).unwrap(),
            "program.clean",
            &Patch { new: vec![new], ..Patch::default() },
            &names,
        );
        let made = made.unwrap();
        std::fs::write(&to, &made.file).unwrap();

        let Some((good, text)) = tool("llvm-dwarfdump", &["--verify"], &to) else { return };
        assert!(good && text.contains("No errors"), "{text}");
        let (_, text) = tool("llvm-dwarfdump", &["--debug-info", "--debug-line", "--eh-frame"], &to).unwrap();
        let place = made.moved[0].1;
        for want in [
            "(\"weigh\")",
            "\"point *\"",
            "DW_OP_call_frame_cfa",
            "(\"program.lst\")",
            "(\"list\")",
            "(-1)",
            "DW_OP_addr",
        ] {
            assert!(text.contains(want), "{want}\n{text}")
        }
        // the row of the table with the lines, and the range of the entry in the unwind data
        let line = text.lines().find(|l| l.starts_with(&format!("{:#018x}", place + 4))).unwrap();
        assert!(line.contains("is_stmt"), "{line}");
        assert!(text.contains(&format!("pc={place:08x}...{:08x}", place + 9)), "{text}")
    }
}
