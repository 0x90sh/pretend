//! Small functions with the text that they have to give. `LISTINGS=write` writes the texts anew.

use pretend_image::types::{Type, Types};
use pretend_image::{decl, Data, Function, Local, Names};
use pretend_ssa::{Func, Val};
use pretend_view::{listing, Options};
use std::collections::BTreeMap;
use std::path::Path;

/// Declarations in C, those with an address in front give a name to what is there.
fn known(text: &str) -> (Names, BTreeMap<u64, String>) {
    let mut names = Names { types: Types::new(8, true), ..Names::default() };
    let mut texts = BTreeMap::new();
    let (placed, free): (Vec<&str>, Vec<&str>) = text.lines().partition(|l| l.starts_with("0x"));
    decl::read(&free.join("\n"), &mut names.types).unwrap();
    for l in placed {
        let (at, rest) = l.split_once(' ').unwrap();
        let at = u64::from_str_radix(&at[2..], 16).unwrap();
        if let Some(n) = rest.strip_prefix("// ") {
            names.notes.insert(at, n.to_string());
            continue;
        }
        if let Some(s) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            texts.insert(at, s.replace("\\n", "\n").replace("\\\"", "\""));
            continue;
        }
        let (name, ty) = decl::read(rest, &mut names.types).unwrap().remove(0);
        if let Type::Function(p) = ty {
            names.functions.insert(at, Function { name, proto: Some(*p), ..Function::default() });
        } else {
            names.data.insert(at, Data { name, ty: Some(ty), note: String::new() });
        }
    }
    (names, texts)
}

#[test]
fn small_functions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/listings");
    let mut all: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    all.sort();
    let mut wrong = String::new();
    for path in all {
        let text = std::fs::read_to_string(&path).unwrap().replace('\r', "");
        let (head, want) = text.split_once("--- view\n").unwrap();
        let (names, function) = head.split_once("--- function\n").unwrap();
        let (names, texts) = known(names.trim_start_matches("--- names\n"));
        let f = pretend_ssa::text::parse(function).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let o = Options { addresses: path.ends_with("switch.txt"), ..Options::default() };
        let got = listing(&f, &names, &o, &|at| texts.get(&at).map(|s| (s.clone(), false))).text;
        if std::env::var("LISTINGS").is_ok_and(|v| v == "write") {
            std::fs::write(&path, format!("{head}--- view\n{got}")).unwrap()
        } else if got != want {
            wrong += &format!("{}\n{got}\n", path.display())
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

#[test]
fn names_stay_on_their_line() {
    let f = "func 0x140001000 64 ?\nabi () -> () keeps f0e8 ffc0\nb0() @0x140001000\n  ret\n";
    let f = pretend_ssa::text::parse(f).unwrap();
    let mut names = Names { types: Types::new(8, true), ..Names::default() };
    let name = "f(void) {\n}\r\u{2028}\u{202e}// ".to_string();
    names.functions.insert(f.at, Function { name, ..Function::default() });
    let text = pretend_view::view(&f, &names, &Options::default());
    assert_eq!(text, "void f(void) {?}???// (void) {\n}\n")
}

#[test]
fn flags_of_the_system_are_read_and_written_by_name() {
    let f = "func 0x140001000 64 ?
abi () -> () keeps f0e8 ffc0
b0() @0x140001000
  v0 = native 9c pushfq at 0x140001000 () -> (flags: i32) state
  v1: i32 = get 0 v0
  v2 = native fa cli at 0x140001001 () -> () reads writes state
  v3 = native 9d popfq at 0x140001002 (flags: v1) -> () reads writes state
  ret
";
    let f = pretend_ssa::text::parse(f).unwrap();
    let text = listing(&f, &Names::default(), &Options::default(), &|_| None).text;
    for n in ["__readeflags()", "_disable();", "__writeeflags("] {
        assert!(text.contains(n), "{n} in {text}")
    }
}

#[test]
fn names_tell_what_they_mean() {
    let f = "func 0x7ff600001000 64 ?
abi (rcx: i64) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i64) @0x7ff600001000
  v1: i64 = stack -0x28
  v2: i32 = load v0
  v3: i32 = store v1 v2
  v4 = call code 0x7ff600002000 sp -0x58 (rcx: v1) -> (rax: i32) keeps f0e8 ffc0 reads writes
  v5: i32 = get 0 v4
  v6: i64 = image 0x7ff600004010
  v7: i32 = load v6
  v8: i32 = mul v5 v7
  v9: i32 = store v6 v8
  ret v8
";
    let mut f = pretend_ssa::text::parse(f).unwrap();
    let o = Options { loaded: (0x7ff600000000..0x7ff600010000, 0x140000000), ..Options::default() };
    let l = listing(&f, &Names::default(), &o, &|_| None);
    for n in ["sub_140001000(", "sub_140002000(", "g_140004010"] {
        assert!(l.text.contains(n), "{n} in {}", l.text)
    }
    let int = Type::Int { bytes: 4, signed: false };
    assert_eq!((&l.ret, l.text.contains("\nu32 sub_")), (&int, true));
    assert_eq!(l.globals.iter().map(|g| (g.0, &g.1[..])).collect::<Vec<_>>(), [(0x7ff600004010, "g_140004010")]);
    let place = l.names.iter().find(|v| v.name == "stack_28").unwrap();
    assert_eq!((&place.values[..], l.text.contains("stack_28")), (&[Val(1)][..], true));
    let result = l.names.iter().find(|v| v.values.contains(&Val(8))).unwrap();
    assert!(l.text.contains(&format!("return {};", result.name)), "{}", l.text);

    // the names of the text can be given to the values, which gives the same text
    for v in &l.names {
        v.values.iter().for_each(|x| drop(f.names.insert(*x, v.name.clone())))
    }
    assert_eq!(listing(&f, &Names::default(), &o, &|_| None).text, l.text);
    f.names.insert(Val(1), "both".into());
    let mut names = Names { types: Types::new(8, true), ..Names::default() };
    let local = Local { name: "both".into(), ty: Type::Array(int.into(), 2), param: None, places: vec![] };
    names.functions.insert(f.at, Function { name: "f".into(), locals: vec![local], ..Function::default() });
    let text = listing(&f, &names, &o, &|_| None).text;
    assert!(text.contains("u32 both[2];") && !text.contains("stack_28"), "{text}");
}

#[test]
fn named_values_have_a_line_of_their_own() {
    let f = "func 0x140001000 64 ?
abi (rcx: i32, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32, v1: i32) @0x140001000
  v2: i32 = xor v0 v1
  v3: i32 = con 0x7
  v4: i32 = mul v2 v3
  v5 = call code 0x140002000 sp -0x28 (rcx: v0) -> (rax: i32) keeps f0e8 ffc0 reads writes
  v6: i32 = get 0 v5
  v7: i32 = add v4 v6
  ret v7
";
    let mut f = pretend_ssa::text::parse(f).unwrap();
    let text = |f: &Func| listing(f, &Names::default(), &Options::default(), &|_| None).text;
    assert!(text(&f).contains(") * 7"), "{}", text(&f));
    f.names.extend([(Val(4), "product".to_string()), (Val(6), "rest".to_string())]);
    let t = text(&f);
    assert!(t.contains("product = (a1 ^ a2) * 7;") && t.contains("rest = sub_140002000("), "{t}");
    assert!(t.contains("return product + rest;"), "{t}")
}

/// Blocks with one operation each, `end` gives how they go on.
fn many_blocks(n: usize, end: impl Fn(usize) -> String) -> String {
    let mut t = String::from("func 0x140001000 64 ?\nabi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0\n");
    t += "b0(v0: i64, v1: i64) @0x140001000\n  jump b1(v0)\n";
    for b in 1..n {
        let v = b * 10;
        t += &format!("b{b}(v{v}: i64) @0x{:x}\n  v{}: i64 = con {:#x}\n", 0x140001000 + b * 16, v + 1, b * 77 + 3);
        t += &format!("  v{}: i64 = xor v{v} v{}\n  v{}: i1 = ult v{} v1\n", v + 2, v + 1, v + 3, v + 2);
        t += &format!("  {}\n", end(b))
    }
    t + &format!("b{n}(v{0}: i64) @0x141001000\n  ret v{0}\n", n * 10)
}

#[test]
fn large_functions() {
    const N: usize = 20_000;
    let to = |b: usize, from: usize| format!("b{b}(v{})", from * 10 + 2);
    let choice = |b: usize, x: usize, y: usize| format!("if v{} {} {}", b * 10 + 3, to(x, b), to(y, b));
    // one after the other, one in the other, loops in loops, jumps into the middle of loops
    let chain = many_blocks(N, |b| choice(b, b + 1, (b + 2).min(N)));
    let nested = many_blocks(N, |b| choice(b, b + 1, if b % 2 == 0 { N } else { N - b / 2 }));
    let loops = many_blocks(N, |b| choice(b, b + 1, if b > N / 2 { N - b + 1 } else { b + 1 }));
    let tangle = many_blocks(N, |b| choice(b, b + 1, b * 7919 % N + 1));
    let switch = many_blocks(N, |b| {
        if b > 1 {
            return format!("jump {}", to(1, b));
        }
        let cases: Vec<String> = (2..N).map(|c| format!("{c:#x}: {}", to(c, b))).collect();
        format!("switch v12 {} else {}", cases.join(" "), to(N, b))
    });
    for (name, t) in [("chain", chain), ("nested", nested), ("loops", loops), ("tangle", tangle), ("switch", switch)] {
        let f = pretend_ssa::text::parse(&t).unwrap_or_else(|e| panic!("{name}: {e}"));
        let time = std::time::Instant::now();
        let text = pretend_view::view(&f, &Names::default(), &Options::default());
        let last = text.lines().last().unwrap();
        println!("{name}: {:?}, {last}", time.elapsed());
        assert_eq!(text.lines().count(), 401, "{name}");
        assert!(last.starts_with("// cut here: "), "{name}: {last}")
    }
}
