//! The emitted code reads like the output of a compiler.

#[allow(dead_code)]
mod common;

use common::{listing, Map};
use pretend_emit::{emit, Emitted, Fix, Kind, Options, Target, Where};
use pretend_ssa::{check::check, text::parse, Func};

fn code(text: &str, map: Map) -> (Func, Emitted, String) {
    let f = parse(text).unwrap();
    assert_eq!(check(&f), Vec::<String>::new());
    let e = emit(&f, &Options { windows: map.windows, base: map.image }).unwrap();
    let s = listing(&e, map.code(), map);
    let s: Vec<&str> = s.lines().map(|l| l.split_once(": ").unwrap().1).collect();
    (f, e, s.join("\n"))
}

fn same(got: &str, want: &str) {
    assert_eq!(got, want.trim(), "\n{got}")
}

#[test]
fn loops_end_with_one_jump() {
    let (_, e, s) = code(LOOP, Map::new(64, true));
    same(
        &s,
        "
test edx, edx
jle short 0x14000101a
mov r8d, edx
xor r9d, r9d
xor eax, eax
add eax, [rcx+r9*4]
add r9, 1
cmp r9, r8
jne short 0x14000100c
ret
xor eax, eax
ret",
    );
    assert_eq!((e.data as usize, e.frame), (e.bytes.len(), 0))
}

#[test]
fn switches_have_the_table_of_their_system() {
    let ways = "
mov eax, 0xa
ret
mov eax, 0x14
ret
mov eax, 0x1e
ret
xor eax, eax
ret
int3
int3
int3";
    let windows = "
cmp ecx, 4
ja short 0x14000102e
mov r8d, ecx
lea r9, [rel 0x140000000]
mov eax, [r9+r8*4+0x1034]
add rax, r9
jmp rax";
    let linux = "
cmp ecx, 4
ja short 0x14000102a
mov r8d, ecx
lea r9, [rel 0x140001030]
movsxd rax, [r9+r8*4]
add rax, r9
jmp rax";
    let (_, e, s) = code(SWITCH, Map::new(64, true));
    same(&s, &format!("{windows}{ways}"));
    assert_eq!(e.fixes.iter().filter(|f| f.kind == Kind::Image32 && f.at >= e.data).count(), 5);
    same(&code(SWITCH, Map::new(64, false)).2, &format!("{linux}{ways}"))
}

#[test]
fn a_frame_is_like_that_of_a_compiler() {
    let (_, e, s) = code(REAL, Map::new(64, true));
    same(
        &s,
        "
push rbx
push rbp
push rsi
push rdi
sub rsp, 0x38
mov rsi, rcx
mov edi, edx
mov dword [rsp+0x20], 0
xor ebp, ebp
xor ebx, ebx
cmp ebp, edi
jge short 0x14000103a
movsxd rcx, ebp
mov ecx, [rsi+rcx*4]
lea rdx, [rsp+0x20]
call 0x140002000
test eax, eax
je short 0x140001035
add ebx, [rsp+0x20]
add ebp, 1
jmp short 0x140001019
mov eax, ebx
add rsp, 0x38
pop rdi
pop rsi
pop rbp
pop rbx
ret",
    );
    // the steps from the last one to the first: sub, then rdi, rsi, rbp, rbx
    assert_eq!(e.unwind, [1, 8, 5, 0, 8, 0x62, 4, 0x70, 3, 0x60, 2, 0x50, 1, 0x30, 0, 0]);
    assert_eq!(e.frame, 0x58);
    assert_eq!(e.fixes, [Fix { at: 0x29, kind: Kind::Relative { more: 0 }, to: Target::At(0x140002000) }]);
    assert_eq!(e.lines, [(0xd, 0x140001000), (0x19, 0x140001020), (0x20, 0x140001030), (0x31, 0x140001040)]);
    let var = |name: &str| e.vars.iter().find(|v| v.name == name).unwrap();
    assert_eq!(var("count").param, Some(1));
    assert!(var("count").places.iter().all(|p| p.2 == Where::Reg(7)));
    assert!(var("sum").places.iter().any(|p| p.0 <= 0x31 && p.1 > 0x31 && p.2 == Where::Reg(3)))
}

#[test]
fn code_with_32_bits_pushes_arguments() {
    let (_, e, s) = code(NARROW, Map::new(32, true));
    same(
        &s,
        "
push ebx
push ebp
mov ecx, [esp+0xc]
mov ebp, [ecx*4+0x408000]
mov eax, ebp
mul dword [esp+0x10]
mov ebx, edx
imul ebp, [esp+0x14]
add ebx, ebp
mov [ecx*4+0x408000], eax
mov ebp, eax
push ebx
push ebp
call dword [0x408f20]
mov eax, ebp
mov edx, ebx
pop ebp
pop ebx
ret 0xc",
    );
    assert!(e.unwind.is_empty() && e.fixes.iter().all(|f| f.kind == Kind::Absolute32))
}

/// The first call has its argument where the original code pushed it, also if another one has none.
#[test]
fn a_call_without_arguments_may_be_anywhere() {
    let (.., s) = code(BARE, Map::new(32, true));
    same(
        &s,
        "
push ebx
push ebp
sub esp, 0x10
mov ebp, [0x408f20]
mov eax, [esp+0x1c]
mov [esp], eax
mov dword [esp+4], 0x408f20
call ebp
mov ebx, eax
call ebp
mov ecx, eax
mov eax, ebx
add eax, ecx
add esp, 0x10
pop ebp
pop ebx
ret",
    )
}

/// What a function that never comes back does with the registers does not matter.
#[test]
fn a_call_without_a_way_back_saves_nothing() {
    let (.., s) = code(STOPS, Map::new(64, true));
    same(
        &s,
        "
sub rsp, 0x28
test rcx, rcx
je short 0x140001011
mov rax, [rcx]
add rsp, 0x28
ret
call 0x140002000
int3",
    );
    let f = parse(&STOPS.replace("-> (rax: i64)", "-> (rax: i64, rax: i64)").replace("ret v4", "ret v4 v0"));
    let e = emit(&f.unwrap(), &Options { windows: true, base: 0 }).err();
    assert_eq!(e.as_deref(), Some("a convention has two values in rax"))
}

/// Nobody knows where the stack pointer is after such a call.
#[test]
fn a_callee_may_remove_any_number_of_bytes() {
    let (.., s) = code(LOOSE, Map::new(32, true));
    same(
        &s,
        "
push ebp
push esi
sub esp, 8
mov ecx, [0x408f20]
mov ebp, [esp+0x14]
mov [esp], ebp
mov esi, esp
call ecx
mov esp, esi
add eax, ebp
add esp, 8
pop esi
pop ebp
ret",
    )
}

#[test]
fn numbers_stay_in_vector_registers() {
    let (.., s) = code(DOT, Map::new(64, true));
    same(
        &s,
        "
test r8d, r8d
jle short 0x140001028
mov r8d, r8d
xor r9d, r9d
xorps xmm0, xmm0
movsd xmm1, [rcx+r9*8]
mulsd xmm1, [rdx+r9*8]
addsd xmm0, xmm1
add r9, 1
cmp r9, r8
jne short 0x14000100e
ret
xorps xmm0, xmm0
ret",
    )
}

#[test]
fn lanes_are_masked_within_the_operation() {
    let (.., s) = code(MASKED, Map::new(64, true));
    same(
        &s,
        "
xor r9d, r9d
vmovups zmm0, [rdx+r9]
vxorps xmm1, xmm1, xmm1
vcmpltps k1, zmm1, zmm0
vmovups zmm1, [rcx+r9]
vmulps zmm1{k1}, zmm0, zmm1
vmovups [rcx+r9], zmm1
add r9, 0x40
cmp r9, r8
jb short 0x140001003
vzeroupper
ret",
    )
}

#[test]
fn memory_of_unknown_size_needs_a_frame_pointer() {
    let (_, e, s) = code(GROW, Map::new(64, false));
    same(
        &s,
        "
push rbx
push rbp
push rsi
mov rbp, rsp
mov rax, rcx
mov rbx, rdx
mov rsi, rsp
lea r9, [rbx+0xf]
and r9, 0xfffffffffffffff0
sub rsp, r9
mov r9, rsp
mov rcx, r9
mov rdx, rax
call 0x140006000
mov rsp, rsi
sub rsp, 0x20
mov rcx, rsp
mov [rcx], rax
mov rdx, rbx
call 0x140006010
mov rsp, rbp
pop rsi
pop rbp
pop rbx
ret",
    );
    assert_eq!(e.pointer, Some(5));
    let (.., s) = code(GROW, Map::new(64, true));
    let (_, s) = s.split_once("and r9, 0xfffffffffffffff0\n").unwrap();
    let (s, _) = s.split_once("\nmov rcx, r9").unwrap();
    same(
        s,
        "
cmp r9, 0x1000
jb short 0x140001041
sub rsp, 0x1000
test [rsp], eax
sub r9, 0x1000
cmp r9, 0x1000
jae short 0x140001027
sub rsp, r9
test [rsp], eax
lea r9, [rsp+0x20]",
    )
}

/// The original code would find other memory where its stack ended.
#[test]
fn memory_of_unknown_size_is_refused_before_original_code() {
    let end = |s: &str| GROW.replace("  ret v10", s);
    let f = parse(&end("  v11: i64 = con 0x140002000\n  v12: i64 = stack 0x0\n  lost v11 (rsp: v12)")).unwrap();
    assert_eq!(check(&f), Vec::<String>::new());
    let e = emit(&f, &Options { windows: true, base: 0 }).unwrap_err();
    assert!(e.contains("memory whose size is not known"), "{e}")
}

/// So many numbers at once need registers 16 to 31, whose instructions have another encoding.
#[test]
fn integers_in_memory_keep_their_size() {
    for (ty, bytes, size) in [("i64", 8, "qword"), ("i32", 4, "dword")] {
        let mut text = String::from("func 0x140001000 64 many\nabi (rcx: i64) -> (xmm0: f64) keeps f0e8 ffc0\n");
        text += "level avx512\nb0(v0: i64) @0x140001000\n";
        for i in 0..24 {
            let v = 10 * (i + 1);
            text += &format!("  v{v}: i64 = con {:#x}\n  v{}: i64 = add v0 v{v}\n", i * bytes, v + 1);
            text += &format!("  v{}: {ty} = load v{}\n  v{}: f64 = turn.froms v{}\n", v + 2, v + 1, v + 3, v + 2)
        }
        text += "  v300: f64 = fadd v13 v23\n";
        for i in 2..24 {
            text += &format!("  v{}: f64 = fadd v{} v{}\n", 299 + i, 298 + i, 10 * (i + 1) + 3)
        }
        text += "  ret v322\n";
        let (.., s) = code(&text, Map::new(64, true));
        let all: Vec<&str> = s.lines().filter(|l| l.starts_with("vcvtsi2sd")).collect();
        assert_eq!(all.len(), 24, "{s}");
        assert!(all.iter().any(|l| l.starts_with("vcvtsi2sd xmm16")), "{s}");
        assert!(all.iter().all(|l| l.contains(&format!(", {size} ["))), "{s}")
    }
}

#[test]
fn numbers_with_80_bits_use_the_stack_of_x87() {
    let (.., s) = code(LONG, Map::new(64, false));
    same(
        &s,
        "
fld tword [rsp+8]
fmul st0
fld tword [rsp+0x18]
fmul st0
faddp
fsqrt
fld tword [rsp+8]
fdivrp
fld tword [rsp+0x18]
fpatan
ret",
    );
    let (.., s) = code(TRUNC, Map::new(32, true));
    same(
        &s,
        "
sub esp, 0x2c
fld qword [esp+0x30]
fnstcw [esp]
movzx eax, word [esp]
or eax, 0xc00
mov [esp+2], ax
fldcw [esp+2]
fistp qword [esp+0x10]
fldcw [esp]
mov eax, [esp+0x10]
mov edx, [esp+0x14]
add esp, 0x2c
ret",
    )
}

/// The original code aligned its stack, so its distance at the call is not known.
#[test]
fn an_aligned_stack_for_arguments() {
    let (_, _, s) = code(EVEN, Map::new(32, true));
    same(
        &s,
        "
push ebx
push ebp
mov ebp, esp
and esp, 0xfffffff0
mov ebx, [ebp+0xc]
mov eax, [ebx]
sub esp, 8
push ebx
push eax
call 0x402000
add esp, 0x10
add eax, ebx
mov esp, ebp
pop ebp
pop ebx
ret",
    )
}

/// The called function gets one of the two addresses directly and may find the other one in memory.
#[test]
fn addresses_of_a_local_and_of_an_argument_have_a_note() {
    let notes = |text: &str| code(text, Map::new(64, true)).1.notes;
    let direct = BOTH.replace("(rcx: v2, rdx: v2)", "(rcx: v2, rdx: v3)");
    let stored = BOTH.replace("store v2 v1", "store v2 v3");
    assert_eq!(notes(BOTH), Vec::<String>::new());
    for text in [direct, stored] {
        let n = notes(&text);
        assert!(n.len() == 1 && n[0].contains("0x140001010"), "{n:?}")
    }
}

const EVEN: &str = "func 0x401000 32 even
abi (stack+4: i32) -> (rax: i32) keeps e8 0
b0(v0: i32) @0x401000
  v1: i32 = load v0
  v2 = call code 0x402000 sp 0x0 (stack+4: v1, stack+8: v0) -> (rax: i32) keeps e8 0 reads writes state
  v3: i32 = get 0 v2
  v4: i32 = add v3 v0
  ret v4
";

const BOTH: &str = "func 0x140001000 64 both
abi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64) @0x140001000
  v2: i64 = stack -0x28
  v3: i64 = stack 0x10
  v4: i64 = store v2 v1
  v5: i64 = store v3 v0
  v6: i64 = call code 0x140006000 sp -0x68 (rcx: v2, rdx: v2) -> (rax: i64) keeps f0e8 ffc0 reads writes state @0x140001010
  v7: i64 = get 0 v6
  v8: i64 = add v7 v1
  ret v8
";

const DOT: &str = "func 0x140001000 64 dot
abi (rcx: i64, rdx: i64, r8: i32) -> (xmm0: f64) keeps f0e8 ffc0
b0(v0: i64, v1: i64, v2: i32) @0x140001000
  v3: i32 = con 0x0
  v4: i64 = con 0x0
  v5: f64 = raw v4
  v6: i1 = sle v2 v3
  if v6 b3(v5) b1()
b1() @0x140001010
  v7: i64 = zext v2
  jump b2(v4, v5)
b2(v8: i64, v9: f64) @0x140001020
  v10: i64 = con 0x3
  v11: i64 = shl v8 v10
  v12: i64 = add v0 v11
  v13: f64 = load v12
  v14: i64 = add v1 v11
  v15: f64 = load v14
  v16: f64 = fmul v13 v15
  v17: f64 = fadd v9 v16
  v18: i64 = con 0x1
  v19: i64 = add v8 v18
  v20: i1 = eq v19 v7
  if v20 b3(v17) b2(v19, v17)
b3(v21: f64) @0x140001030
  ret v21
";

const MASKED: &str = "func 0x140001000 64 masked
abi (rcx: i64, rdx: i64, r8: i64) -> () keeps f0e8 ffc0
level avx512
b0(v0: i64, v1: i64, v2: i64) @0x140001000
  v4: i64 = con 0x0
  v20: i32 = con 0x0
  v21: v512 = splat v20
  jump b1(v4)
b1(v5: i64) @0x140001010
  v6: i64 = add v1 v5
  v7: v512 = load v6
  v8: i16 = eachcmp.f32.flt v21 v7
  v12: i64 = add v0 v5
  v9: v512 = load v12
  v10: v512 = each.f32.fmul v7 v9
  v11: v512 = blend.f32 v8 v10 v9
  v13: v512 = store v12 v11
  v14: i64 = con 0x40
  v15: i64 = add v5 v14
  v16: i1 = ult v15 v2
  if v16 b1(v15) b2()
b2() @0x140001020
  ret
";

const LONG: &str = "func 0x140001000 64 long
abi (stack+8: f80, stack+24: f80) -> (st0: f80) keeps f028 0
b0(v0: f80, v1: f80) @0x140001000
  v2: f80 = fmul v0 v0
  v3: f80 = fmul v1 v1
  v4: f80 = fadd v2 v3
  v5: f80 = fsqrt v4
  v6: f80 = fdiv v0 v5
  v7: f80 = fatan v6 v1
  ret v7
";

const TRUNC: &str = "func 0x401000 32 trunc
abi (stack+4: f64) -> (rax: i32, rdx: i32) keeps e8 0
b0(v0: f64) @0x401000
  v1: f80 = turn.real v0
  v2: i64 = turn.tos.zero v1
  v3: i32 = trunc v2
  v4: i64 = con 0x20
  v5: i64 = shr v2 v4
  v6: i32 = trunc v5
  ret v3 v6
";

const NARROW: &str = "func 0x401000 32 scale
abi (stack+4: i32, stack+8: i64) -> (rax: i32, rdx: i32) keeps e8 0 pops 12
b0(v0: i32, v1: i64) @0x401000
  v2: i32 = image 0x408000
  v3: i32 = con 0x2
  v4: i32 = shl v0 v3
  v5: i32 = add v2 v4
  v6: i32 = load v5
  v7: i64 = zext v6
  v8: i64 = mul v7 v1
  v9: i32 = trunc v8
  v10: i64 = con 0x20
  v11: i64 = shr v8 v10
  v12: i32 = trunc v11
  v13: i32 = store v5 v9
  v14 = call import 0x408f20 sp -0x10 (stack+4: v9, stack+8: v12) -> () keeps e8 0 pops 8 reads writes state
  ret v9 v12
";

const LOOP: &str = "func 0x140001000 64 sum
abi (rcx: i64, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i64, v1: i32) @0x140001000
  v2: i32 = con 0x0
  v3: i1 = sle v1 v2
  if v3 b3(v2) b1()
b1() @0x140001010
  v4: i64 = con 0x0
  v5: i64 = zext v1
  jump b2(v4, v2)
b2(v6: i64, v7: i32) @0x140001020
  v8: i64 = con 0x2
  v9: i64 = shl v6 v8
  v10: i64 = add v0 v9
  v11: i32 = load v10
  v12: i32 = add v7 v11
  v13: i64 = con 0x1
  v14: i64 = add v6 v13
  v15: i1 = eq v14 v5
  if v15 b3(v12) b2(v14, v12)
b3(v16: i32) @0x140001030
  ret v16
";

const SWITCH: &str = "func 0x140001000 64 pick
abi (rcx: i32) -> (rax: i32) keeps f0e8 ffc0
b0(v0: i32) @0x140001000
  switch v0 0x0: b1() 0x1: b2() 0x2: b3() 0x3: b1() 0x4: b2() else b4()
b1() @0x140001010
  v1: i32 = con 0xa
  ret v1
b2() @0x140001020
  v2: i32 = con 0x14
  ret v2
b3() @0x140001030
  v3: i32 = con 0x1e
  ret v3
b4() @0x140001040
  v4: i32 = con 0x0
  ret v4
";

const REAL: &str = "func 0x140001000 64 total
abi (rcx: i64, rdx: i32) -> (rax: i32) keeps f0e8 ffc0
name v1 count
name v7 sum
b0(v0: i64, v1: i32) @0x140001000
  v2: i32 = con 0x0
  v3: i64 = stack -0x18
  v4: i32 = store v3 v2 @0x140001000
  jump b1(v2, v2)
b1(v6: i32, v7: i32) @0x140001020
  v8: i1 = slt v6 v1 @0x140001020
  if v8 b2() b5()
b2() @0x140001030
  v9: i64 = sext v6
  v10: i64 = con 0x2
  v11: i64 = shl v9 v10
  v12: i64 = add v0 v11
  v13: i32 = load v12 @0x140001030
  v14 = call code 0x140002000 sp -0x48 (rcx: v13, rdx: v3) -> (rax: i32) keeps f0e8 ffc0 reads writes
  v15: i32 = get 0 v14
  v16: i1 = eq v15 v2
  if v16 b4(v7) b3()
b3() @0x140001040
  v17: i32 = load v3
  v18: i32 = add v7 v17 @0x140001040
  jump b4(v18)
b4(v19: i32) @0x140001050
  v20: i32 = con 0x1
  v21: i32 = add v6 v20
  jump b1(v21, v19)
b5() @0x140001060
  ret v7
";

const GROW: &str = "func 0x140001000 64 grow
abi (rcx: i64, rdx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64, v1: i64) @0x140001000
  v2: i64 = alloc v1
  v3: i64 = call code 0x140006000 sp 0x0 (rcx: v2, rdx: v0) -> (rax: i64) keeps f0e8 ffc0 reads writes state
  v4: i64 = get 0 v3
  v5: i64 = release v2
  v6: i64 = con 0x20
  v7: i64 = alloc v6
  v8: i64 = store v7 v4
  v9: i64 = call code 0x140006010 sp 0x0 (rcx: v7, rdx: v1) -> (rax: i64) keeps f0e8 ffc0 reads writes state
  v10: i64 = get 0 v9
  ret v10
";

const LOOSE: &str = "\
func 0x140001000 32
abi (stack+4: i32) -> (rax: i32) keeps e8 0
b0(v0: i32)
  v1: i32 = con 0x408f20
  v2: i32 = load v1
  v3: i32 = stack -0x10
  v4: i32 = store v3 v0
  v5 = call value v2 sp -0x10 () -> (rax: i32) keeps e8 0 loose more reads writes state
  v6: i32 = get 0 v5
  v7: i32 = add v6 v0
  ret v7
";

const BARE: &str = "\
func 0x140001000 32
abi (stack+4: i32) -> (rax: i32) keeps e8 0
b0(v0: i32)
  v1: i32 = con 0x408f20
  v2: i32 = load v1
  v3: i32 = stack -0x8
  v4: i32 = store v3 v0
  v5: i32 = stack -0x4
  v6: i32 = store v5 v1
  v7 = call value v2 sp -0x8 () -> (rax: i32) keeps e8 0 more reads writes state
  v8: i32 = get 0 v7
  v9 = call value v2 sp 0x0 () -> (rax: i32) keeps e8 0 more reads writes state
  v10: i32 = get 0 v9
  v11: i32 = add v8 v10
  ret v11
";

const STOPS: &str = "\
func 0x140001000 64
abi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0
b0(v0: i64)
  v1: i64 = con 0x0
  v2: i1 = eq v0 v1
  if v2 b1() b2()
b1()
  v3 = call code 0x140002000 sp -0x28 () -> () keeps 0 0 reads writes stops state
  stop
b2()
  v4: i64 = load v0
  ret v4
";
