"""Reference calculation for SPARC where Unicorn has no result or a wrong one.

Covers quad numbers, VIS and the additions of VIS 3. Every instruction is calculated in Python with
integers, following "The SPARC Architecture Manual, Version 9" (quad), "UltraSPARC Architecture
2005" (VIS 1 and 2) and "Oracle SPARC Architecture 2011" (VIS 3, FMA). This module replaces Unicorn
in the comparison.
"""
import math
from fractions import Fraction
import sparc_

NV, OF, UF, DZ, NX = 16, 8, 4, 2, 1
# bits of the exponent and of the fraction
S, D, Q = (8, 23), (11, 52), (15, 112)
ALL = (1 << 64) - 1


def bits(f):
    return 1 + f[0] + f[1]


def parts(v, f):
    """Kind ('nan', 'snan', 'inf' or 'num'), sign and value of a number."""
    e, m = v >> f[1] & (1 << f[0]) - 1, v & (1 << f[1]) - 1
    s = v >> (f[0] + f[1])
    if e == (1 << f[0]) - 1:
        return ('inf' if m == 0 else 'nan' if m >> (f[1] - 1) else 'snan'), s, m
    base = (1 << (f[0] - 1)) - 1 + f[1]
    m, e = (m, 1) if e == 0 else (m | 1 << f[1], e)
    return 'num', s, Fraction(m) * Fraction(2) ** (e - base)


def widen(v, a, b):
    """Converts a NaN to another format and makes it quiet, keeping the upper fraction bits."""
    m = v & (1 << a[1]) - 1 | 1 << (a[1] - 1)
    m = m << (b[1] - a[1]) if b[1] >= a[1] else m >> (a[1] - b[1])
    return (v >> (a[0] + a[1])) << (b[0] + b[1]) | (1 << b[0]) - 1 << b[1] | m


def pack(x, sign, f, way, trap_uf, exact=True):
    """Encodes a value. Returns its bits and the exceptions.

    `way` is 0 for nearest, 1 for zero, 2 for up and 3 for down. `exact` is False if the value is
    slightly too small, as with roots.
    """
    top = sign << (f[0] + f[1])
    if x == 0 and exact:
        return top, 0
    least = 1 - ((1 << (f[0] - 1)) - 1)
    e = x.numerator.bit_length() - x.denominator.bit_length()
    if Fraction(2) ** e > x:
        e -= 1
    tiny = e < least
    e = max(e, least)
    q = x / Fraction(2) ** (e - f[1])
    m = q.numerator // q.denominator
    rest = q - m
    odd = rest != 0 or not exact
    half = Fraction(1, 2)
    up = {0: rest > half or rest == half and (m & 1 or not exact), 1: False, 2: odd and not sign, 3: odd and sign}[way]
    m += bool(up)
    flags = NX if odd else 0
    if tiny and (odd or trap_uf):
        flags |= UF
    if m >> (f[1] + 1):
        m >>= 1
        e += 1
    most = (1 << (f[0] - 1)) - 1
    if e > most:
        far = {0: True, 1: False, 2: not sign, 3: bool(sign)}[way]
        return top | ((1 << f[0]) - 1 << f[1] if far else ((1 << f[0]) - 1 << f[1]) - 1), OF | NX
    if m >> f[1] == 0:
        return top | m, flags
    return top | (e + most << f[1]) + (m - (1 << f[1])), flags


def own_nan(f):
    """Result of an invalid operation: all bits set except the sign."""
    return (1 << (f[0] + f[1])) - 1


def nans(values, f, to):
    """The resulting NaN: a signaling one first, and the last one of the same kind (V9, B.2.2)."""
    kinds = [parts(v, f)[0] for v in values]
    for k in ('snan', 'nan'):
        for v, x in list(zip(values, kinds))[::-1]:
            if x == k:
                return widen(v, f, to), NV if 'snan' in kinds else 0
    return None


def arith(op, a, b, f, to, way, tu):
    r = nans([a, b], f, to)
    if r:
        return r
    (ka, sa, x), (kb, sb, y) = parts(a, f), parts(b, f)
    if op == 'sub':
        sb ^= 1
    s = sa ^ sb
    if op in ('add', 'sub'):
        if 'inf' in (ka, kb):
            if ka == kb and sa != sb:
                return own_nan(to), NV
            return parts_inf(sa if ka == 'inf' else sb, to), 0
        v = (-x if sa else x) + (-y if sb else y)
        if v == 0:
            return pack(Fraction(0), sa if sa == sb else int(way == 3), to, way, tu)
        return pack(abs(v), int(v < 0), to, way, tu)
    if op == 'mul':
        if 'inf' in (ka, kb):
            if ka == 'num' and x == 0 or kb == 'num' and y == 0:
                return own_nan(to), NV
            return parts_inf(s, to), 0
        return pack(x * y, s, to, way, tu)
    if ka == 'inf':
        return (own_nan(to), NV) if kb == 'inf' else (parts_inf(s, to), 0)
    if kb == 'inf':
        return s << (bits(to) - 1), 0
    if y == 0:
        return (own_nan(to), NV) if x == 0 else (parts_inf(s, to), DZ)
    return pack(x / y, s, to, way, tu)


def parts_inf(s, f):
    return s << (f[0] + f[1]) | (1 << f[0]) - 1 << f[1]


def root(a, f, way, tu):
    r = nans([a], f, f)
    if r:
        return r
    k, s, x = parts(a, f)
    if k == 'num' and x == 0:
        return a, 0
    if s:
        return own_nan(f), NV
    if k == 'inf':
        return a, 0
    e = 2 * (bits(f) + (1 << f[0]))
    n = x * Fraction(2) ** e
    m = math.isqrt(n.numerator // n.denominator)
    return pack(Fraction(m) / Fraction(2) ** (e // 2), 0, f, way, tu, m * m == n)


def convert(a, f, to, way, tu):
    r = nans([a], f, to)
    if r:
        return r
    k, s, x = parts(a, f)
    return (parts_inf(s, to), 0) if k == 'inf' else pack(x, s, to, way, tu)


def to_int(a, f, n):
    k, s, x = parts(a, f)
    least, most = -(1 << (n - 1)), (1 << (n - 1)) - 1
    if k != 'num':
        return (least if s else most) & (1 << n) - 1, NV
    v = x.numerator // x.denominator
    v2 = -v if s else v
    if not least <= v2 <= most:
        return (least if s else most) & (1 << n) - 1, NV
    return v2 & (1 << n) - 1, NX if v != x else 0


def compare(a, b, f, loud):
    (ka, sa, x), (kb, sb, y) = parts(a, f), parts(b, f)
    if 'nan' in ka or 'nan' in kb:
        return 3, NV if loud or 'snan' in (ka, kb) else 0
    v = [(-1 if s else 1) * (Fraction(2) ** 20000 if k == 'inf' else x) for k, s, x in ((ka, sa, x), (kb, sb, y))]
    return (0 if v[0] == v[1] else 1 if v[0] < v[1] else 2), 0


def fused(a, b, c, f, way, tu, minus):
    """a * b + c or a * b - c with a single rounding."""
    r = nans([a, b, c], f, f)
    (ka, sa, x), (kb, sb, y), (kc, sc, z) = (parts(v, f) for v in (a, b, c))
    zero = 'inf' in (ka, kb) and (ka == 'num' and x == 0 or kb == 'num' and y == 0)
    if r:
        return r[0], r[1] | (NV if zero else 0)
    sc ^= minus
    s = sa ^ sb
    if zero or 'inf' in (ka, kb) and kc == 'inf' and s != sc:
        return own_nan(f), NV
    if 'inf' in (ka, kb, kc):
        return parts_inf(s if 'inf' in (ka, kb) else sc, f), 0
    v = (-1 if s else 1) * x * y + (-1 if sc else 1) * z
    if v == 0:
        return (s if s == sc else int(way == 3)) << (bits(f) - 1), 0
    return pack(abs(v), int(v < 0), f, way, tu)


def cut(v, n, size):
    return [v >> (size * (n - 1 - i)) & (1 << size) - 1 for i in range(n)]


def glue(p, size):
    v = 0
    for x in p:
        v = v << size | x & (1 << size) - 1
    return v


def signed(v, n):
    v &= (1 << n) - 1
    return v - (1 << n) if v >> (n - 1) else v


def cut_s(v, n, size):
    return [signed(x, size) for x in cut(v, n, size)]


def limit(v, a, b):
    return max(a, min(b, v))


def pictures(k, a, b, sa, sb, d, gsr):
    """VIS instructions with opf 0x31 to 0x7f.

    They use double (a, b) and single (sa, sb) operands. Returns None for an instruction that is not
    implemented here.
    """
    a8, b16, one = cut(sa, 4, 8), cut_s(b, 4, 16), k & 1 and k >= 0x50
    scale = gsr >> 3 & 31
    if k == 0x31:
        return glue([x * y + 128 >> 8 for x, y in zip(a8, b16)], 16)
    if k in (0x33, 0x35):
        y = cut_s(sb, 2, 16)[k == 0x35]
        return glue([x * y + 128 >> 8 for x in a8], 16)
    if k == 0x36:
        return glue([(x >> 8) * y + 128 >> 8 for x, y in zip(cut_s(a, 4, 16), b16)], 16)
    if k == 0x37:
        return glue([(x & 255) * y + 0x8000 >> 16 for x, y in zip(cut(a, 4, 16), b16)], 16)
    if k == 0x38:
        return glue([(x >> 8) * y * 256 for x, y in zip(cut_s(sa, 2, 16), cut_s(sb, 2, 16))], 32)
    if k == 0x39:
        return glue([(x & 255) * y for x, y in zip(cut(sa, 2, 16), cut_s(sb, 2, 16))], 32)
    if k == 0x3a:
        return glue([x << 8 | limit((y << scale) >> 23, 0, 255) for x, y in zip(cut(a, 2, 32), cut_s(b, 2, 32))], 32)
    if k == 0x3b:
        return glue([limit((y << (scale & 15)) >> 7, 0, 255) for y in b16], 8)
    if k == 0x3d:
        return glue([limit((y << scale) >> 16, -0x8000, 0x7fff) for y in cut_s(b, 2, 32)], 16)
    if k == 0x3e:
        return d + sum(abs(x - y) for x, y in zip(cut(a, 8, 8), cut(b, 8, 8))) & ALL
    both = cut(a, 8, 8) + cut(b, 8, 8)
    if k == 0x48:
        return glue(both[gsr & 7:][:8], 8)
    if k == 0x4c:
        return glue([both[i] for i in cut(gsr >> 32, 8, 4)], 8)
    if k == 0x4b:
        return glue([x for p in zip(cut(sa, 4, 8), cut(sb, 4, 8)) for x in p], 8)
    if k == 0x4d:
        return glue([x << 4 for x in cut(sb, 4, 8)], 16)
    if k in (0x21, 0x23, 0x25, 0x27, 0x29, 0x2b, 0x2d, 0x2f):
        n = 32 if k & 4 else 16
        kind = (k & 8, k & 2)
        u, s, c = cut(a, 64 // n, n), cut_s(a, 64 // n, n), [x % n for x in cut(b, 64 // n, n)]
        most = (1 << (n - 1)) - 1
        f = {(0, 0): lambda x, y, z: x << z, (0, 2): lambda x, y, z: x >> z, (8, 0): lambda x, y, z: limit(y << z, -most - 1, most), (8, 2): lambda x, y, z: y >> z}[kind]
        return glue([f(*p) for p in zip(u, s, c)], n)
    if k == 0x40:
        return glue([x + y + 1 >> 1 for x, y in zip(cut_s(a, 4, 16), b16)], 16)
    if k == 0x44:
        t = [x + y for x, y in zip(cut(a, 4, 16), cut(b, 4, 16))]
        return glue([(x & 0xffff) + (x >> 16) for x in t], 16)
    if k in (0x42, 0x46):
        return (a + b if k == 0x42 else a - b) & ALL
    if 0x50 <= k < 0x60:
        x, y, size = (sa, sb, 32) if one else (a, b, 64)
        n = 32 if k & 2 else 16
        r = [p - q if k & 4 else p + q for p, q in zip(cut_s(x, size // n, n), cut_s(y, size // n, n))]
        most = (1 << (n - 1)) - 1
        return glue([limit(v, -most - 1, most) for v in r] if k & 8 else r, n)
    if 0x60 <= k < 0x80:
        x, y, all1 = (sa, sb, 0xffffffff) if one else (a, b, ALL)
        name = ('fzero', 'fnor', 'fandnot2', 'fnot2', 'fandnot1', 'fnot1', 'fxor', 'fnand', 'fand', 'fxnor', 'fsrc1', 'fornot2', 'fsrc2', 'fornot1', 'for', 'fone')[k >> 1 & 15]
        return {'fzero': 0, 'fnor': ~(x | y), 'fandnot2': x & ~y, 'fnot2': ~y, 'fandnot1': ~x & y, 'fnot1': ~x, 'fxor': x ^ y, 'fnand': ~(x & y), 'fand': x & y,
                'fxnor': ~(x ^ y), 'fsrc1': x, 'fornot2': x | ~y, 'fsrc2': y, 'fornot1': ~x | y, 'for': x | y, 'fone': all1}[name] & all1
    return None


# the edge masks of a line for addresses from 0 on, as in the tables of the manual
LEFT = {8: [0xff, 0x7f, 0x3f, 0x1f, 0xf, 7, 3, 1], 4: [0xf, 7, 3, 1], 2: [3, 1]}
RIGHT = {8: [0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff], 4: [8, 0xc, 0xe, 0xf], 2: [2, 3]}
LEFT_LOW = {8: [0xff, 0xfe, 0xfc, 0xf8, 0xf0, 0xe0, 0xc0, 0x80], 4: [0xf, 0xe, 0xc, 8], 2: [3, 2]}
RIGHT_LOW = {8: [1, 3, 7, 0xf, 0x1f, 0x3f, 0x7f, 0xff], 4: [1, 3, 7, 0xf], 2: [1, 3]}


def edge(k, a, b):
    n = 8 >> (k >> 2)
    step = 8 // n
    left, right = (LEFT_LOW, RIGHT_LOW) if k & 2 else (LEFT, RIGHT)
    v = left[n][(a & 7) // step]
    return v & right[n][(b & 7) // step] if a >> 3 == b >> 3 else v


def array(size, a, n):
    n = min(n, 5)
    x, y, z = a >> 11 & 0x7ff, a >> 33 & 0x7ff, a >> 55 & 0x1ff
    v = x & 3 | (y & 3) << 2 | (z & 1) << 4 | (x >> 2 & 15) << 5 | (y >> 2 & 15) << 9 | (z >> 1 & 15) << 13
    v |= (x >> 6 & (1 << n) - 1) << 17 | (y >> 6 & (1 << n) - 1) << 17 + n | (z >> 5 & 15) << 17 + 2 * n
    return v << size


def flags_sub(a, b):
    out = 0
    for i, n in ((0, 32), (4, 64)):
        x, y = a & (1 << n) - 1, b & (1 << n) - 1
        r = x - y & (1 << n) - 1
        over = signed(x, n) - signed(y, n) != signed(r, n)
        out |= ((r >> (n - 1)) << 3 | (r == 0) << 2 | over << 1 | (x < y)) << i
    return out


def flags_add(a, b, c):
    out = 0
    for i, n in ((0, 32), (4, 64)):
        x, y = a & (1 << n) - 1, b & (1 << n) - 1
        r = x + y + c & (1 << n) - 1
        over = signed(x, n) + signed(y, n) + c != signed(r, n)
        out |= ((r >> (n - 1)) << 3 | (r == 0) << 2 | over << 1 | (x + y + c) >> n) << i
    return out


def times(a, b):
    """Product without carries."""
    v = 0
    for i in range(64):
        if b >> i & 1:
            v ^= a << i
    return v


class Trap(Exception):
    pass


class Exact:
    """Replaces `judge.Side` for the instructions that `Words` names."""

    def __init__(self, a):
        self.a = a
        self.at = {r[0]: i for i, r in enumerate(a.regs)}

    def data(self, base):
        self.base = base

    def run(self, code, regs, count, thumb):
        w = int.from_bytes(code[:4], 'big')
        r = [int.from_bytes(regs[16 * i:16 * i + 16], 'little') for i in range(len(self.a.regs))]
        self.r = r
        try:
            kind, intr = ('ok', None) if self.step(w) else ('invalid', None)
        except Trap as t:
            kind, intr = 'intr', t.args[0]
        r[self.at['pc']], r[self.at['npc']] = 0x10004, 0x10008
        return kind, intr, b''.join(v.to_bytes(16, 'little') for v in r) if kind == 'ok' else b'', None

    def get(self, i):
        return self.r[self.at['goli'[i // 8] + str(i % 8)]] if i else 0

    def put(self, i, v):
        if i:
            self.r[self.at['goli'[i // 8] + str(i % 8)]] = v & ALL

    def f(self, i, f):
        """Reads the register in field `i` as a number of format `f`."""
        if f == S:
            return self.r[self.at[f'd{i & 30}']] >> (0 if i & 1 else 32) & 0xffffffff
        n = i & 30 | (i & 1) << 5
        if f == D:
            return self.r[self.at[f'd{n}']]
        if n & 2:
            raise Trap(34)
        return self.r[self.at[f'd{n}']] << 64 | self.r[self.at[f'd{n + 2}']]

    def set(self, i, f, v):
        if f == S:
            k = self.at[f'd{i & 30}']
            s = 0 if i & 1 else 32
            self.r[k] = self.r[k] & ~(0xffffffff << s) | v << s
            return
        n = i & 30 | (i & 1) << 5
        if f == D:
            self.r[self.at[f'd{n}']] = v
            return
        if n & 2:
            raise Trap(34)
        self.r[self.at[f'd{n}']], self.r[self.at[f'd{n + 2}']] = v >> 64, v & ALL

    def way(self):
        """The rounding mode. GSR.IRND applies if GSR.IM is set."""
        g = self.r[self.at['gsr']]
        return g >> 25 & 3 if g >> 27 & 1 else self.r[self.at['fsr']] >> 30 & 3

    def done(self, flags):
        k = self.at['fsr']
        v = self.r[k]
        if v >> 23 & flags & 31:
            raise Trap(33)
        self.r[k] = v & ~(0x1c000 | 31) | flags | flags << 5

    def step(self, w):
        op, o, rd, a, b, f = w >> 30, w >> 19 & 63, w >> 25 & 31, w >> 14 & 31, w & 31, w >> 5 & 511
        fsr = self.r[self.at['fsr']]
        tu, way = fsr >> 25 & 1, self.way()
        if op != 2:
            return False
        if o == 0x34:
            two = {0x40: 'add', 0x44: 'sub', 0x48: 'mul', 0x4c: 'div'}.get(f & 0x1fc)
            fmt = {1: S, 2: D, 3: Q}.get(f & 3)
            if two and fmt:
                self.check(rd, a, b, fmt)
                r, g = arith(two, self.f(a, fmt), self.f(b, fmt), fmt, fmt, way, tu)
                self.done(g)
                self.set(rd, fmt, r)
            elif f in (0x69, 0x6e):
                x, to = (S, D) if f == 0x69 else (D, Q)
                self.check(rd, None, None, to)
                r, g = arith('mul', self.f(a, x), self.f(b, x), x, to, way, tu)
                self.done(g)
                self.set(rd, to, r)
            elif f in (0x29, 0x2a, 0x2b):
                self.check(rd, None, b, fmt)
                r, g = root(self.f(b, fmt), fmt, way, tu)
                self.done(g)
                self.set(rd, fmt, r)
            elif f in (1, 2, 3, 5, 6, 7, 9, 10, 11):
                self.check(rd, None, b, fmt)
                v, sign = self.f(b, fmt), 1 << (bits(fmt) - 1)
                self.r[self.at['fsr']] = fsr & ~(0x1c000 | 31)
                self.set(rd, fmt, v if f < 4 else v ^ sign if f < 8 else v & ~sign)
            elif f in (0xc6, 0xc7, 0xc9, 0xcb, 0xcd, 0xce):
                x, to = {0xc6: (D, S), 0xc7: (Q, S), 0xc9: (S, D), 0xcb: (Q, D), 0xcd: (S, Q), 0xce: (D, Q)}[f]
                self.check(rd, None, None, to)
                self.check(None, None, b, x)
                r, g = convert(self.f(b, x), x, to, way, tu)
                self.done(g)
                self.set(rd, to, r)
            elif f in (0x81, 0x82, 0x83, 0xd1, 0xd2, 0xd3):
                n = 64 if f < 0xd0 else 32
                self.check(None, None, b, fmt)
                r, g = to_int(self.f(b, fmt), fmt, n)
                self.done(g)
                self.set(rd, D if n == 64 else S, r)
            elif f in (0x84, 0x88, 0x8c, 0xc4, 0xc8, 0xcc):
                to, n = {4: S, 8: D, 12: Q}[f & 15], 64 if f < 0xc0 else 32
                self.check(rd, None, None, to)
                v = signed(self.f(b, D if n == 64 else S), n)
                r, g = pack(Fraction(abs(v)), int(v < 0), to, way, tu)
                self.done(g)
                self.set(rd, to, r)
            elif f in (0x51, 0x52, 0x59, 0x5a, 0x61, 0x62, 0x65, 0x66, 0x71, 0x72):
                x, y = self.f(a, fmt), self.f(b, fmt)
                kind = f & 0x1fc
                if kind == 0x58:
                    r, g = arith('mul', x, y, fmt, fmt, way, tu)
                    nan = nans([x, y], fmt, fmt)
                else:
                    r, g = arith('sub' if kind == 0x64 else 'add', x, y, fmt, fmt, way, tu)
                    nan = nans([x, y], fmt, fmt)
                    if kind != 0x50 and not nan and g & NV == 0 and parts(x, fmt)[0] == parts(y, fmt)[0] == 'num':
                        r, g = self.half(x, y, fmt, kind, way, tu)
                        self.done(g)
                        self.set(rd, fmt, r)
                        return True
                if kind in (0x50, 0x58, 0x70) and not nan and g & NV == 0:
                    r ^= 1 << (bits(fmt) - 1)
                self.done(g)
                self.set(rd, fmt, r)
            elif f == 0x79:
                x, y = self.f(a, S), self.f(b, S)
                r, g = arith('mul', x, y, S, D, way, tu)
                if not nans([x, y], S, D) and g & NV == 0:
                    r ^= 1 << 63
                self.done(g)
                self.set(rd, D, r)
            else:
                return False
            return True
        if o == 0x35:
            fmt = {1: S, 2: D, 3: Q}.get(f & 3)
            if f in (0x51, 0x52, 0x53, 0x55, 0x56, 0x57) and rd < 4:
                self.check(None, a, b, fmt)
                r, g = compare(self.f(a, fmt), self.f(b, fmt), fmt, f & 4)
                self.done(g)
                k, s = self.at['fsr'], 10 if rd == 0 else 30 + 2 * rd
                self.r[k] = self.r[k] & ~(3 << s) | r << s
                return True
            return False
        if o == 0x37:
            k, fmt, c = w >> 7 & 3, {1: S, 2: D}.get(w >> 5 & 3), w >> 9 & 31
            if not fmt:
                return False
            x, y, z = self.f(a, fmt), self.f(b, fmt), self.f(c, fmt)
            r, g = fused(x, y, z, fmt, way, tu, int(k in (1, 2)))
            if k & 2 and not nans([x, y, z], fmt, fmt) and g & NV == 0:
                r ^= 1 << (bits(fmt) - 1)
            self.done(g)
            self.set(rd, fmt, r)
            return True
        if o != 0x36:
            return False
        x, y, g = self.get(a), self.get(b), self.at['gsr']
        gsr = self.r[g]
        if f < 12:
            self.put(rd, edge(f, x, y))
            if f & 1 == 0:
                self.r[self.at['ccr']] = flags_sub(x, y)
        elif f in (0x10, 0x12, 0x14):
            self.put(rd, array((f & 7) // 2, x, y))
        elif f in (0x18, 0x1a, 0x19):
            v = x + y & ALL
            self.r[g] = gsr & 0xffffffff | (v & 0xffffffff) << 32 if f == 0x19 else gsr & ~7 | (v if f == 0x18 else -v) & 7
            self.put(rd, v if f == 0x19 else v & ~7)
        elif f in (0x11, 0x13):
            c = self.r[self.at['ccr']] >> 4 & 1
            self.put(rd, x + y + c)
            if f == 0x13:
                self.r[self.at['ccr']] = flags_add(x, y, c)
        elif f == 0x16:
            self.put(rd, x * y >> 64)
        elif f in (0x115, 0x116):
            self.put(rd, times(x, y) >> (64 if f == 0x116 else 0))
        elif f == 0x17:
            self.put(rd, 64 - y.bit_length())
        elif f == 0x81:
            self.r[g] = gsr & ~(7 << 25) | (w & 7) << 25
        elif f == 0x110:
            self.put(rd, self.f(b, D))
        elif f in (0x111, 0x113):
            v = self.f(b, S)
            self.put(rd, signed(v, 32) if f == 0x113 else v)
        elif f == 0x118:
            self.set(rd, D, y)
        elif f == 0x119:
            self.set(rd, S, y & 0xffffffff)
        elif f in (0x20, 0x22, 0x24, 0x26, 0x28, 0x2a, 0x2c, 0x2e):
            n = 32 if f & 4 else 16
            test = {0: lambda p, q: p <= q, 2: lambda p, q: p != q, 8: lambda p, q: p > q, 10: lambda p, q: p == q}[f & 10]
            self.put(rd, glue([test(p, q) for p, q in zip(cut_s(self.f(a, D), 64 // n, n), cut_s(self.f(b, D), 64 // n, n))], 1))
        elif f == 0x3f:
            self.put(rd, sum(abs(p - q) for p, q in zip(cut(self.f(a, D), 8, 8), cut(self.f(b, D), 8, 8))))
        else:
            r = pictures(f, self.f(a, D), self.f(b, D), self.f(a, S), self.f(b, S), self.f(rd, D), gsr)
            if r is None:
                return False
            self.set(rd, S if f in (0x3b, 0x3d) or f >= 0x50 and f & 1 else D, r)
        return True

    def half(self, x, y, f, kind, way, tu):
        """Half of a sum or difference with a single rounding.

        The negated forms -(a + b) and -(a * b + c) change the sign after rounding, as compilers
        expect.
        """
        (_, sa, p), (_, sb, q) = parts(x, f), parts(y, f)
        sb ^= kind == 0x64
        v = ((-p if sa else p) + (-q if sb else q)) / 2
        neg = kind == 0x70
        r, g = pack(abs(v), int(v < 0) if v else sa if sa == sb else int(way == 3), f, way, tu)
        return r ^ (neg << (bits(f) - 1)), g

    def check(self, rd, a, b, f):
        """Traps if a quad register does not start at a multiple of 4 and so does not exist."""
        if f == Q and any(i is not None and i & 2 for i in (rd, a, b)):
            raise Trap(34)


FP1 = {1, 2, 3, 5, 6, 7, 9, 10, 11, 0x29, 0x2a, 0x2b, 0x41, 0x42, 0x43, 0x45, 0x46, 0x47, 0x49, 0x4a, 0x4b, 0x4d, 0x4e, 0x4f, 0x51, 0x52, 0x59, 0x5a, 0x61, 0x62, 0x65, 0x66, 0x69, 0x6e, 0x71,
       0x72, 0x79, 0x81, 0x82, 0x83, 0x84, 0x88, 0x8c, 0xc4, 0xc6, 0xc7, 0xc8, 0xc9, 0xcb, 0xcc, 0xcd, 0xce, 0xd1, 0xd2, 0xd3}
VIS = set(range(12)) | {0x10, 0x12, 0x14, 0x18, 0x19, 0x1a, 0x11, 0x13, 0x16, 0x17, 0x20, 0x22, 0x24, 0x26, 0x28, 0x2a, 0x2c, 0x2e, 0x21, 0x23, 0x25, 0x27, 0x29, 0x2b, 0x2d, 0x2f}
VIS |= {0x31, 0x33, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3d, 0x3e, 0x3f, 0x40, 0x42, 0x44, 0x46, 0x48, 0x4b, 0x4c, 0x4d, 0x81, 0x110, 0x111, 0x113, 0x115, 0x116, 0x118, 0x119} | set(range(0x50, 0x80))


class Words:
    """Names of the instructions that are implemented here."""

    def disasm_lite(self, code, at, count=0):
        for i in range(0, len(code) - 3, 4):
            w = int.from_bytes(code[i:i + 4], 'big')
            o, f, rd = w >> 19 & 63, w >> 5 & 511, w >> 25 & 31
            if w >> 30 != 2:
                return
            if o == 0x34 and f in FP1:
                n = f'fp0.{f:x}'
            elif o == 0x35 and f in sparc_.COMPARE and rd < 4:
                n = f'fp1.{f:x}'
            elif o == 0x36 and f in VIS and (f != 0x81 or w >> 3 & 3 == 0 and w >> 14 & 31 == 0 and rd == 0):
                n = 'vis.' + sparc_.VIS.get(f, f'{f:x}')
            elif o == 0x37 and w >> 5 & 3 in (1, 2):
                n = f'fma.{w >> 5 & 15:x}'
            else:
                return
            yield at + i, 4, n, f'rd {rd} rs1 {w >> 14 & 31} rs3 {w >> 9 & 31} rs2 {w & 31}'
            if count and i // 4 + 1 >= count:
                return


def small_quad(rnd):
    """Random upper half of a quad number. Few exponents avoid too many infinite results."""
    k = rnd.random()
    if k < .5:
        return rnd.getrandbits(1) << 63 | rnd.choice([0, 1, 2, 0x3fff, 0x3ffe, 0x4000, 0x4010, 0x4070, 0x3f90, 0x43fe, 0x407e, 0x3c01, 0x3f81, 0x403e, 0x401e, 0x7ffe, 0x7fff]) << 48 | rnd.choice([0, 0, 1, 1 << 47, (1 << 48) - 1, rnd.getrandbits(48)])
    return sparc_.double(rnd)


def processors():
    p = sparc_.sparc('sparc64-exact', 64, 5)
    p.side, p.cs = Exact, Words()
    at = {r[0]: i for i, r in enumerate(p.regs)}
    for i in range(0, 32, 4):
        p.regs[at[f'd{2 * i}']] = (f'd{2 * i}', 0, small_quad, 64)
    p.regs[at['gsr']] = ('gsr', 0, lambda rnd: rnd.getrandbits(32) << 32 | rnd.getrandbits(8) | rnd.choice([0, 0, 0, rnd.getrandbits(3) << 25]), 64)
    p.known = p.same = None
    p.leave = lambda name: name == '?'
    near = p.fix

    def fix(n, regs):
        regs = bytearray(near(n, regs))
        if n.startswith(('vis.edge', 'vis.array')):
            x = int.from_bytes(regs[16 * at['g1']:][:8], 'little')
            for k, name in enumerate('goli'):
                for i in range(name == 'g', 8, 2):
                    v = x + i & ALL if n.startswith('vis.edge') else i
                    regs[16 * at[f'{name}{i}']:16 * at[f'{name}{i}'] + 8] = v.to_bytes(8, 'little')
        return bytes(regs)
    p.fix = fix
    return [p]
