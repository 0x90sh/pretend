//! Reading and writing C declarations.

use pretend_image::decl::{definitions, function, read, variable};
use pretend_image::types::{Conv, Def, Type, Types};
use std::process::Command;

fn types(text: &str, pointer: u8, windows: bool) -> (Types, Vec<(String, Type)>) {
    let mut t = Types::new(pointer, windows);
    let v = read(text, &mut t).unwrap_or_else(|e| panic!("{e}\n{text}"));
    (t, v)
}

fn places(t: &Types, name: &str) -> (u32, Vec<(String, u32, Option<(u8, u8)>)>) {
    let Some(Def::Struct { size, fields, .. }) = t.find(name) else {
        panic!("no struct {name}");
    };
    (*size, fields.iter().map(|f| (f.name.clone(), f.at, f.bits)).collect())
}

const MANY: &str = r#"
#ifndef GUARD_H
#define GUARD_H
#include <windows.h>
#define NAME_LENGTH (8 * 2)
enum Kind : unsigned char { None, First = 1, Second = First << 1, Last = 0x80 };
typedef enum { Red, Green = 5, Blue } Color;
struct Node; // declared before it is known
typedef struct _Item {
    struct Node *owner;
    char name[NAME_LENGTH];         /* text */
    unsigned flags : 3, state : 5;
    unsigned int : 0;
    unsigned int rest : 9;
    union {
        DWORD number;
        struct { WORD low, high; };
        float fraction;
    };
    enum Kind kind;
    Color color;
    __int64 stamps[2][3];
    int (__stdcall *callback)(struct _Item *item, const wchar_t *text, ...);
    struct { uint8_t a; uint32_t b; } inner;
} Item, *PItem;
struct Node { Node *next, *prev; Item item; LIST_ENTRY links; };
#pragma pack(push, 1)
struct Packed { char a; int b; short c; PItem *d; };
struct Tight { int a; int b; };
#pragma pack(pop)
struct Holder { char c; struct Tight t; char d; struct Packed p; };
struct __declspec(align(32)) Wide { int a; double b; };
struct Places { char a; char gap1[0x1f]; int far; _BYTE gap24[12]; };
#endif
NTSTATUS NTAPI NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes);
__declspec(noreturn) void __cdecl leave(int code);
int WINAPI wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE previous, _In_ LPWSTR line, _In_ int show);
char *(*table[4])(void), value = 'x';
extern "C" { const char *const names[] = { "a", "b" }; }
void (*signal(int number, void (*handler)(int)))(int);
"#;

#[test]
fn declarations_in_many_forms() {
    let (t, v) = types(MANY, 8, true);
    let (size, fields) = places(&t, "_Item");
    let at = |n: &str| fields.iter().find(|f| f.0 == n).unwrap_or_else(|| panic!("{n}"));
    assert_eq!((at("flags").1, at("flags").2), (24, Some((0, 3))));
    assert_eq!((at("state").1, at("state").2), (24, Some((3, 5))));
    assert_eq!((at("rest").1, at("rest").2), (28, Some((0, 9))));
    assert_eq!((at("").1, at("kind").1, at("color").1, at("stamps").1), (32, 36, 40, 48));
    assert_eq!((at("callback").1, at("inner").1, size), (96, 104, 112));
    assert_eq!(places(&t, "Packed").0, 15);
    assert_eq!(places(&t, "Holder").1.iter().map(|f| f.1).collect::<Vec<_>>(), [0, 1, 9, 10]);
    assert_eq!((places(&t, "Wide").0, places(&t, "Places").0), (32, 48));
    assert_eq!(places(&t, "Places").1.len(), 2);

    let show: Vec<String> = v.iter().map(|(n, t)| variable(n, t)).collect();
    assert_eq!(show[1], "void __cdecl leave(int code)");
    assert_eq!(show[2], "int __stdcall wWinMain(HINSTANCE instance, HINSTANCE previous, LPWSTR line, int show)");
    assert_eq!(show[3], "char *(*table[4])(void)");
    assert_eq!(show[5], "const char *const names[]");
    assert_eq!(show[6], "void (*signal(int number, void (*handler)(int)))(int)");
    let Type::Function(p) = &v[1].1 else { panic!() };
    assert_eq!((p.returns, p.conv), (false, Conv::Cdecl));
    assert_eq!(function("leave", p), "__declspec(noreturn) void __cdecl leave(int code)");
}

#[test]
fn written_definitions_read_the_same() {
    for (pointer, windows) in [(8, true), (4, true), (8, false), (4, false)] {
        let (t, _) = types(MANY, pointer, windows);
        let text = definitions(&t);
        let (again, _) = types(&text, pointer, windows);
        assert_eq!(t.all, again.all, "{text}");
        assert_eq!(t.align, again.align, "{text}");
        assert_eq!(text, definitions(&again));
    }
}

#[test]
fn errors_name_the_place() {
    let fails = |text: &str| read(text, &mut Types::new(8, true)).unwrap_err();
    assert_eq!(
        fails("struct A {\n    DWROD x;\n};"),
        "line 2, column 5: unknown type \"DWROD\", did you mean \"DWORD\"?"
    );
    assert_eq!(
        fails("struct A { struct B b; };"),
        "line 1, column 21: the size of \"B b\" is not known, define its type first or use a pointer"
    );
    for text in [
        "int a",
        "int a[",
        "struct A { int x",
        "int f(int",
        "/*",
        "enum { }",
        "int x : 3;",
        "#if 1",
        "struct A { int f(); };",
        "}",
        "int ((((x",
        "'",
    ] {
        let _ = read(text, &mut Types::new(8, true));
    }
    let mut t = Types::new(8, true);
    read("struct In { int a; }; struct Out { In x; int y; };", &mut t).unwrap();
    assert!(read("struct In { int a, b; };", &mut t).unwrap_err().contains("Out"));
    read("struct In { int a, b; }; struct Out { In x; int y; };", &mut t).unwrap();
    assert!(read("struct In { Out x; };", &mut t).unwrap_err().contains("itself"));
    assert_eq!(t.size(&Type::Named("Out".into())), Some(12));
}

/// The layout is the one of a real compiler.
#[test]
fn layout_of_a_compiler() {
    let names = ["_Item", "Node", "Packed", "Holder", "Wide", "Places"];
    for (target, pointer, windows) in [
        ("x86_64-pc-windows-msvc", 8, true),
        ("i686-pc-windows-msvc", 4, true),
        ("x86_64-linux-gnu", 8, false),
        ("i686-linux-gnu", 4, false),
    ] {
        let (t, _) = types(MANY, pointer, windows);
        let mut text = definitions(&t).replace("#include", "//");
        text += "typedef __SIZE_TYPE__ size_type;\n";
        // compiled as C++, where the checks can use the names without struct
        text = format!(
            "typedef unsigned char uint8_t; typedef unsigned int uint32_t; {}{text}",
            if windows { "" } else { "#define __cdecl\n#define __stdcall\n" }.replacen("#define", "\n#define", 1)
        );
        for n in names {
            let (size, fields) = places(&t, n);
            text += &format!("static_assert(sizeof({n}) == {size}, \"\");\n");
            for (f, at, _) in fields.iter().filter(|f| f.2.is_none() && !f.0.is_empty()) {
                text += &format!("static_assert(__builtin_offsetof({n}, {f}) == {at}, \"\");\n")
            }
        }
        let file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("layout-{target}.cpp"));
        std::fs::write(&file, &text).unwrap();
        let target = format!("--target={target}");
        let run = Command::new("clang").args([&target, "-fsyntax-only", "-w", "-ffreestanding"]).arg(&file).output();
        let Ok(out) = run else {
            eprintln!("skipped, there is no clang");
            return;
        };
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
}
