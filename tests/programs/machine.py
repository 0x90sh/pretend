"""Programs that check a text of 8 characters inside of a small virtual machine, or in flattened code.

source(KIND, SEED) returns C for MSVC, GCC and Clang. The rules are always the same:
    text[0] - '0' < text[1] - '0'                       a rule about two characters
    rol8(text[i] ^ KEY[i], i & 7) + 7 * i == WANT[i]    for every character, the first wrong one ends it
"""

import random

TEXT = b"3Zeichen"
KINDS = ["stack", "registers", "threaded", "flat"]


def rol(v, n):
    return (v << n | v >> (8 - n)) & 255 if n else v


def tables(seed):
    r = random.Random(seed)
    key = [r.randrange(1, 256) for _ in range(8)]
    return key, [(rol(c ^ k, i & 7) + 7 * i) & 255 for i, (c, k) in enumerate(zip(TEXT, key))]


# r0 is always 0 at the start
CHECK = [
    ("text", 1, 0, 0), ("text", 2, 0, 1), ("num", 3, 0x30), ("sub", 1, 1, 3), ("sub", 2, 2, 3),
    ("below", 1, 2, "good"), ("jump", "bad"),
    "good", ("num", 4, 0), ("num", 5, 8), ("num", 6, 7), ("num", 7, 255), ("num", 8, 1), ("jump", "loop"),
    "loop", ("text", 1, 4, 0), ("key", 2, 4, 0), ("xor", 1, 1, 2),
    ("and", 9, 4, 6), ("shl", 10, 1, 9), ("sub", 11, 5, 9), ("shr", 11, 1, 11), ("or", 1, 10, 11), ("and", 1, 1, 7),
    ("mul", 12, 4, 6), ("add", 1, 1, 12), ("and", 1, 1, 7), ("want", 2, 4, 0), ("equal", 1, 2, "next"), ("jump", "bad"),
    "next", ("add", 4, 4, 8), ("below", 4, 5, "loop"), ("num", 1, 1), ("end", 1),
    "bad", ("num", 1, 0), ("end", 1),
]
OPS = ["num", "text", "key", "want", "add", "sub", "mul", "xor", "and", "or", "shl", "shr", "below", "equal", "jump", "end"]


def assemble(order):
    """The program as bytes: operation, registers, then a number of 32 or a target of 16 bits."""
    size = {"num": 6, "end": 2, "jump": 3, "below": 5, "equal": 5}
    at, places = 0, {}
    for x in CHECK:
        if isinstance(x, str):
            places[x] = at
        else:
            at += size.get(x[0], 4)
    out = b""
    for x in CHECK:
        if isinstance(x, str):
            continue
        op, rest = x[0], x[1:]
        b = bytes([order.index(op)])
        for i, v in enumerate(rest):
            b += places[v].to_bytes(2, "little") if isinstance(v, str) else v.to_bytes(4 if op == "num" and i else 1, "little")
        out += b
    return out, places


COMMON = """
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#if defined(_MSC_VER)
#define ALONE __declspec(noinline)
#else
#define ALONE __attribute__((noinline))
#endif
typedef uint32_t u32;
typedef uint8_t u8;
static const u8 KEY[8] = {%s};
static const u8 WANT[8] = {%s};
"""
# fgets of glibc copies pieces whose size depends on where the line ends, and then every character depends on all others
MAIN = """
int main(int n, char **a) {
    char line[16] = {0};
    const char *text = n > 1 ? a[1] : fread(line, 1, sizeof line - 1, stdin) ? line : "";
    if (strcspn(text, "\\n") != 8) { puts("8 characters"); return 2; }
    puts(check((const u8 *)text) ? "right" : "wrong");
    return 0;
}
"""


def numbers(b):
    return ", ".join(str(x) for x in b)


def stack_code():
    """The same check for a machine without registers: every value goes over a stack."""
    code, fix, places = [], [], {}

    def put(*b):
        code.extend(b)

    for x in CHECK:
        if isinstance(x, str):
            places[x] = len(code)
            continue
        op, r = x[0], x[1:]
        if op == "num":
            put(0, *r[1].to_bytes(4, "little"), 2, r[0])
        elif op in ("text", "key", "want"):
            put(1, r[1], 0, *r[2].to_bytes(4, "little"), 6, 3 + ("text", "key", "want").index(op), 2, r[0])
        elif op in ("below", "equal"):
            put(1, r[0], 1, r[1], 14 if op == "below" else 15)
            fix.append((len(code), r[2]))
            put(0, 0)
        elif op == "jump":
            put(16)
            fix.append((len(code), r[0]))
            put(0, 0)
        elif op == "end":
            put(1, r[0], 17)
        else:
            put(1, r[1], 1, r[2], 6 + ["add", "sub", "mul", "xor", "and", "or", "shl", "shr"].index(op), 2, r[0])
    for at, name in fix:
        code[at:at + 2] = places[name].to_bytes(2, "little")
    return bytes(code)


STACK = """
static const u8 CODE[] = {%s};
ALONE int check(const u8 *text) {
    u32 s[16], v[16] = {0}, *p = s;
    const u8 *c = CODE;
    for (;;) {
        switch (*c++) {
        case 0: *p++ = c[0] | c[1] << 8 | c[2] << 16 | (u32)c[3] << 24; c += 4; break;
        case 1: *p++ = v[*c++]; break;
        case 2: v[*c++] = *--p; break;
        case 3: p[-1] = text[p[-1]]; break;
        case 4: p[-1] = KEY[p[-1]]; break;
        case 5: p[-1] = WANT[p[-1]]; break;
        case 6: p--; p[-1] += *p; break;
        case 7: p--; p[-1] -= *p; break;
        case 8: p--; p[-1] *= *p; break;
        case 9: p--; p[-1] ^= *p; break;
        case 10: p--; p[-1] &= *p; break;
        case 11: p--; p[-1] |= *p; break;
        case 12: p--; p[-1] <<= *p & 31; break;
        case 13: p--; p[-1] >>= *p & 31; break;
        case 14: p -= 2; c = p[0] < p[1] ? CODE + (c[0] | c[1] << 8) : c + 2; break;
        case 15: p -= 2; c = p[0] == p[1] ? CODE + (c[0] | c[1] << 8) : c + 2; break;
        case 16: c = CODE + (c[0] | c[1] << 8); break;
        default: return (int)p[-1];
        }
    }
}
"""

# x + y, x - y and x ^ y without the operation itself
MIXED = """
#define ADD(x, y) (((x) | (y)) + ((x) & (y)))
#define SUB(x, y) (((x) & ~(y)) - (~(x) & (y)))
#define XOR(x, y) (((x) | (y)) - ((x) & (y)))
#define BELOW(x, y) (((~(x) & (y)) | (~((x) ^ (y)) & ((x) - (y)))) >> 31)
#define SAME(x, y) (1 ^ ((((x) ^ (y)) | (0u - ((x) ^ (y)))) >> 31))
"""

# registers are stored encrypted, the key of the byte code depends on everything read since the last jump
REGISTERS = """
static const u8 CODE[] = {%(code)s};
typedef struct M { u32 v[16], pc, k, done; const u8 *text; } M;
#define START(at) ((at) * 0x9e3779b1u ^ 0x%(first)xu)
static volatile u32 secret = 0x%(secret)xu;
static u8 b1(M *m) {
    u8 x = (u8)(CODE[m->pc] ^ (m->k >> 11));
    m->k = m->k * 0x343fdu + ((m->pc ^ x) + 0x269ec3u);
    m->pc = ADD(m->pc, 1u);
    return x;
}
static u32 b2(M *m) { u32 l = b1(m); return l | (u32)b1(m) << 8; }
static u32 b4(M *m) { u32 l = b2(m); return l | b2(m) << 16; }
static u32 get(M *m, u32 r) { return XOR(m->v[r & 15], secret + (r & 15) * 0x1003f1u); }
static void set(M *m, u32 r, u32 x) { m->v[r & 15] = XOR(x, secret + (r & 15) * 0x1003f1u); }
static void go(M *m, u32 yes, u32 to) { m->pc = (to & (0u - yes)) | (m->pc & ~(0u - yes)); m->k = yes ? START(to) : m->k; }
static void op_num(M *m) { u32 d = b1(m); set(m, d, b4(m)); }
static void op_text(M *m) { u32 d = b1(m), a = b1(m); set(m, d, m->text[get(m, a) + b1(m)]); }
static void op_key(M *m) { u32 d = b1(m), a = b1(m); set(m, d, KEY[get(m, a) + b1(m)]); }
static void op_want(M *m) { u32 d = b1(m), a = b1(m); set(m, d, WANT[get(m, a) + b1(m)]); }
#define TWO(name, how) static void name(M *m) { u32 d = b1(m), x = get(m, b1(m)), y = get(m, b1(m)); set(m, d, how); }
TWO(op_add, ADD(x, y)) TWO(op_sub, SUB(x, y)) TWO(op_mul, x * y) TWO(op_xor, XOR(x, y))
TWO(op_and, x & y) TWO(op_or, x | y) TWO(op_shl, x << (y & 31)) TWO(op_shr, x >> (y & 31))
static void op_below(M *m) { u32 x = get(m, b1(m)), y = get(m, b1(m)), to = b2(m); go(m, BELOW(x, y), to); }
static void op_equal(M *m) { u32 x = get(m, b1(m)), y = get(m, b1(m)), to = b2(m); go(m, SAME(x, y), to); }
static void op_jump(M *m) { u32 to = b2(m); go(m, 1, to); }
static void op_end(M *m) { m->v[0] = get(m, b1(m)); m->done = 1; }
static void (*const OPS[16])(M *) = {%(ops)s};
static uintptr_t table[16];
ALONE int check(const u8 *text) {
    M m;
    u32 i;
    memset(&m, 0, sizeof m);
    m.text = text;
    for (i = 0; i < 16; i++) set(&m, i, 0);
    m.k = START(0);
    for (i = 0; i < 16; i++) table[i] = (uintptr_t)OPS[i] ^ secret * (i + 3);
    while (!m.done) {
        i = b1(&m) & 15;
        ((void (*)(M *))(table[i] ^ secret * (i + 3)))(&m);
    }
    return (int)m.v[0];
}
"""

# every handler finds the next one itself
THREADED = """
static const u8 CODE[] = {%(code)s};
typedef struct M { u32 v[16]; const u8 *text; } M;
typedef u32 (*Op)(M *, const u8 *);
static const Op OPS[16];
#define NEXT(c) return OPS[*(c) ^ 0x%(key)x](m, (c) + 1)
#define TO(c) (CODE + ((c)[0] | (c)[1] << 8))
static u32 op_num(M *m, const u8 *c) { m->v[c[0]] = c[1] | c[2] << 8 | c[3] << 16 | (u32)c[4] << 24; NEXT(c + 5); }
static u32 op_text(M *m, const u8 *c) { m->v[c[0]] = m->text[m->v[c[1]] + c[2]]; NEXT(c + 3); }
static u32 op_key(M *m, const u8 *c) { m->v[c[0]] = KEY[m->v[c[1]] + c[2]]; NEXT(c + 3); }
static u32 op_want(M *m, const u8 *c) { m->v[c[0]] = WANT[m->v[c[1]] + c[2]]; NEXT(c + 3); }
#define TWO(name, op) static u32 name(M *m, const u8 *c) { m->v[c[0]] = m->v[c[1]] op m->v[c[2]]; NEXT(c + 3); }
TWO(op_add, +) TWO(op_sub, -) TWO(op_mul, *) TWO(op_xor, ^) TWO(op_and, &) TWO(op_or, |) TWO(op_shl, <<) TWO(op_shr, >>)
static u32 op_below(M *m, const u8 *c) { const u8 *n = m->v[c[0]] < m->v[c[1]] ? TO(c + 2) : c + 4; NEXT(n); }
static u32 op_equal(M *m, const u8 *c) { const u8 *n = m->v[c[0]] == m->v[c[1]] ? TO(c + 2) : c + 4; NEXT(n); }
static u32 op_jump(M *m, const u8 *c) { const u8 *n = TO(c); NEXT(n); }
static u32 op_end(M *m, const u8 *c) { return m->v[c[0]]; }
static const Op OPS[16] = {%(ops)s};
ALONE int check(const u8 *text) {
    M m;
    memset(&m, 0, sizeof m);
    m.text = text;
    return (int)OPS[CODE[0] ^ 0x%(key)x](&m, CODE + 1);
}
"""

# the order of the blocks is hidden in a state, and conditions that are always true lead to junk
FLAT = """
static volatile u32 seed = 0x%(secret)xu;
ALONE int check(const u8 *text) {
    u32 state = 0x%(s0)xu, i = 0, x = 0, y = 0, junk = seed, n = 0;
    for (;;) {
        switch (state) {
        case 0x%(s0)xu: x = SUB((u32)text[0], 0x30u); y = SUB((u32)text[1], 0x30u);
            state = (junk * (junk + 1) & 1) ? 0x%(s7)xu : 0x%(s1)xu; break;
        case 0x%(s1)xu: state = 0x%(s6)xu ^ ((0u - BELOW(x, y)) & (0x%(s6)xu ^ 0x%(s2)xu)); break;
        case 0x%(s2)xu: x = XOR((u32)text[i], (u32)KEY[i]); n = i & 7; junk = ADD(junk, x * 3);
            state = ((x * x + x) & 1) ? 0x%(s7)xu : 0x%(s3)xu; break;
        case 0x%(s3)xu: x = ((x << n) | (x >> (8 - n))) & 255; state = 0x%(s4)xu; break;
        case 0x%(s4)xu: x = ADD(x, 7 * i) & 255; y = WANT[i]; i = ADD(i, 1u); state = 0x%(s5)xu; break;
        case 0x%(s5)xu: state = SAME(x, y) ? (i < 8 ? 0x%(s2)xu : 0x%(s8)xu) : 0x%(s6)xu; break;
        case 0x%(s6)xu: return 0;
        case 0x%(s8)xu: return 1;
        default: junk ^= text[i & 7] * 0x1000193u; seed = junk; state = 0x%(s1)xu; break;
        }
    }
}
"""


def source(kind, seed=1):
    key, want = tables(seed)
    r = random.Random(seed + 1)
    text = COMMON % (numbers(key), numbers(want)) + MIXED
    order = OPS[:]
    r.shuffle(order)
    ops = ", ".join("op_" + x for x in order)
    code, places = assemble(order)
    if kind == "stack":
        text += STACK % numbers(stack_code())
    elif kind == "threaded":
        k = r.randrange(16)
        plain = bytearray(code)
        at = 0
        size = {"num": 6, "end": 2, "jump": 3, "below": 5, "equal": 5}
        while at < len(plain):
            op = order[plain[at]]
            plain[at] ^= k
            at += size.get(op, 4)
        text += THREADED % dict(code=numbers(plain), key=k, ops=ops)
    elif kind == "registers":
        first = r.randrange(1 << 32)
        out, at, k = bytearray(code), 0, first
        starts = set(places.values())
        while at < len(code):
            if at in starts or at == 0:
                k = (at * 0x9E3779B1 ^ first) & 0xFFFFFFFF
            n = {"num": 6, "end": 2, "jump": 3, "below": 5, "equal": 5}.get(order[code[at]], 4)
            for _ in range(n):
                out[at] = code[at] ^ (k >> 11 & 255)
                k = (k * 0x343FD + ((at ^ code[at]) + 0x269EC3)) & 0xFFFFFFFF
                at += 1
        text += REGISTERS % dict(code=numbers(out), first=first, secret=r.randrange(1 << 32), ops=ops)
    else:
        states = r.sample(range(1 << 28, 1 << 32), 9)
        text += FLAT % dict({f"s{i}": s for i, s in enumerate(states)}, secret=r.randrange(1 << 32))
    return text + MAIN


if __name__ == "__main__":
    import sys

    print(source(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1))
