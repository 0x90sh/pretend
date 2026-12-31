"""Reference calculation for the FPU of the 68881 to 68060 and of ColdFire.

It uses fractions and only the rules in the manuals. Unicorn has no exception bits, is wrong for
numbers that are not normalized and for NaN and infinity in several instructions, and does not limit
the exponent of short results. Where it differs from the engine, this module decides: a difference
is only accepted if the engine gives exactly this result, including all bits of FPSR.

Transcendental functions are calculated with 400 bits, see `value`.
"""
import functools
from fractions import Fraction as Fr
from math import isqrt

SNAN, OPERR, OVFL, UNFL, DZ, INEX, IDE, BSUN = 0x4000, 0x2000, 0x1000, 0x800, 0x400, 0x200, 0x100, 0x8000
N, Z, I, NAN = 1 << 27, 1 << 26, 1 << 25, 1 << 24
OWN = 0x7fff << 64 | (1 << 64) - 1
SIGN, INF = 1 << 79, 0x7fff << 64
FLOAT = {0: 'move', 1: 'int', 2: 'sinh', 3: 'intrz', 4: 'sqrt', 6: 'lognp1', 8: 'etoxm1', 9: 'tanh', 10: 'atan', 12: 'asin', 13: 'atanh', 14: 'sin', 15: 'tan',
         16: 'etox', 17: 'twotox', 18: 'tentox', 20: 'logn', 21: 'log10', 22: 'log2', 24: 'abs', 25: 'cosh', 26: 'neg', 28: 'acos', 29: 'cos', 30: 'getexp', 31: 'getman',
         32: 'div', 33: 'mod', 34: 'add', 35: 'mul', 36: 'sgldiv', 37: 'rem', 38: 'scale', 39: 'sglmul', 40: 'sub', 56: 'cmp', 58: 'tst',
         0x40: 'smove', 0x41: 'ssqrt', 0x44: 'dmove', 0x45: 'dsqrt', 0x58: 'sabs', 0x5a: 'sneg', 0x5c: 'dabs', 0x5e: 'dneg',
         0x60: 'sdiv', 0x62: 'sadd', 0x63: 'smul', 0x64: 'ddiv', 0x66: 'dadd', 0x67: 'dmul', 0x68: 'ssub', 0x6c: 'dsub', **{48 + i: 'sincos' for i in range(8)}}
COLD = {0, 1, 3, 4, 0x18, 0x1a, 0x20, 0x22, 0x23, 0x28, 0x38, 0x3a, *(k for k in FLOAT if k > 63)}
CURVES = {2, 6, 8, 9, 10, 12, 13, 14, 15, 16, 17, 18, 20, 21, 22, 25, 28, 29, *range(48, 56)}


def processors():
    return []


def two(n):
    return Fr(1 << n) if n >= 0 else Fr(1, 1 << -n)


def log2(v):
    e = v.numerator.bit_length() - v.denominator.bit_length()
    return e if v >= two(e) else e - 1


class Num:
    def __init__(self, bits):
        """Decodes an 80-bit register. The integer bit is ignored for infinity and NaN."""
        self.bits, self.neg = bits, bits >> 79 & 1
        e, m = bits >> 64 & 0x7fff, bits & (1 << 64) - 1
        self.v = Fr(0)
        if e == 0x7fff:
            self.kind = 'nan' if m & (1 << 63) - 1 else 'inf'
        else:
            self.v = m * two(e - 16383 - 63)
            self.kind = 'num' if m else 'zero'

    @property
    def signed(self):
        return -self.v if self.neg else self.v


def exact(neg, v):
    """Encodes a number that can be represented exactly."""
    if not v:
        return neg << 79
    e = max(log2(v), -16383)
    m = v / two(e - 63)
    assert m.denominator == 1 and m < 1 << 64
    return neg << 79 | (e + 16383) << 64 | int(m)


def rounded(neg, v, digits, low, high, mode, flush=False):
    """Returns (bits, exceptions). `mode` is 0 for nearest, 1 for zero, 2 for down and 3 for up."""
    e, exc = log2(v), 0
    up = mode == 3 and not neg or mode == 2 and neg
    if e < low:
        exc |= UNFL
        if flush:
            return neg << 79 | (exact(0, two(low)) if up else 0), exc | INEX
    q = v / two(max(e, low) - digits + 1)
    n, rest = int(q), q - int(q)
    if v / two(e - digits + 1) % 1:
        lost = True
    else:
        lost = False
    if rest:
        exc |= INEX
        n += rest > Fr(1, 2) or rest == Fr(1, 2) and n & 1 if mode == 0 else up
    v = n * two(max(e, low) - digits + 1)
    if v >= two(high + 1):
        exc |= OVFL
        if not lost and not flush:
            exc &= ~INEX
        if flush:
            exc |= INEX
        if mode == 0 or up:
            return neg << 79 | INF, exc
        v = (2 - two(1 - digits)) * two(high)
    return exact(neg, v), exc


# precision, smallest and largest exponent
FULL, SINGLE, DOUBLE, SHORT = (64, -16383, 16383), (24, -126, 127), (53, -1022, 1023), (24, -16383, 16383)


def root(v):
    """Enough digits of a square root, and one more that marks an inexact result."""
    e = log2(v) // 2
    q = v / two(2 * e - 400)
    n = isqrt(int(q))
    return (n if n * n == q else n + Fr(1, 2)) * two(e - 200)


def calc(op, dst, src, fpcr, cold):
    """Returns (bits, exceptions, quotient or None) of an operation."""
    mode = fpcr >> 4 & 3
    p = fpcr >> 6 & 3
    to = (SINGLE if p & 1 else DOUBLE) if cold else (FULL, SINGLE, DOUBLE, FULL)[p]
    if op & 0x40:
        to = DOUBLE if op & 4 else SINGLE
        op = {0x40: 0, 0x44: 0, 0x41: 4, 0x45: 4}.get(op, op & 0x3b)
    exc = 0
    x, y = Num(dst), Num(src)
    all_ = [x, y] if op in (0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x38) else [y]
    if cold:
        for n in all_:
            if n.kind == 'num' and n.v < two(-1022):
                exc |= IDE | (0 if fpcr & IDE else INEX)
                n.kind, n.v = 'zero', Fr(0)
    nans = [n for n in all_ if n.kind == 'nan']
    if nans:
        if cold:
            return OWN, exc | SNAN, None
        return nans[0].bits | 1 << 62, SNAN if any(not n.bits >> 62 & 1 for n in nans) else 0, None

    def out(neg, v, to=to):
        if not v:
            return neg << 79, exc, None
        b, e = rounded(neg, v, *to, mode, cold)
        return b, exc | (e & ~INEX if cold and e & fpcr & UNFL else e), None
    wrong = OWN, exc | OPERR, None
    sign = (x.neg ^ y.neg) << 79
    kx, ky = x.kind, y.kind
    if op in (0, 0x18, 0x1a, 0x3a):
        neg = {0: y.neg, 0x3a: y.neg, 0x18: 0, 0x1a: 1 - y.neg}[op]
        if op == 0x3a:
            return y.bits if ky != 'zero' else neg << 79, exc, None
        return (neg << 79 | INF, exc, None) if ky == 'inf' else out(neg, y.v)
    if op in (1, 3):
        if ky != 'num':
            return (y.neg << 79 | (INF if ky == 'inf' else 0)), exc, None
        m = 1 if op == 3 else mode
        n, rest = int(y.v), y.v % 1
        if rest:
            exc |= INEX
            n += (rest > Fr(1, 2) or rest == Fr(1, 2) and n & 1) if m == 0 else m == 3 and not y.neg or m == 2 and y.neg
        return out(y.neg, Fr(n), DOUBLE if cold else FULL)
    if op == 4:
        if ky == 'zero' or ky == 'inf' and not y.neg:
            return y.neg << 79 | (INF if ky == 'inf' else 0), exc, None
        return wrong if y.neg else out(0, root(y.v))
    if op in (0x1e, 0x1f):
        if ky != 'num':
            return wrong if ky == 'inf' else (y.neg << 79, exc, None)
        e = log2(y.v)
        return out(int(e < 0), Fr(abs(e))) if op == 0x1e else out(y.neg, y.v / two(e))
    if op in CURVES:
        r = curve(op, y, exc)
        return r if r[0] is not None else out(*value(op, y))
    if op == 0x38:
        if kx == ky == 'inf' and x.neg == y.neg or kx == ky == 'zero' or kx == ky == 'num' and x.signed == y.signed:
            return x.neg << 79, exc, None
        if kx == 'inf' or ky == 'inf':
            less = kx == 'inf' and x.neg or ky == 'inf' and not y.neg and kx != 'inf' or ky == 'inf' and kx == 'inf' and x.neg
        else:
            less = x.signed < y.signed
        return int(bool(less)) << 79 | 1, exc, None
    if op in (0x22, 0x28):
        yn = y.neg ^ (op == 0x28)
        if kx == 'inf' or ky == 'inf':
            if kx == ky and x.neg != yn:
                return wrong
            return (x.neg if kx == 'inf' else yn) << 79 | INF, exc, None
        v = x.signed + (-y.v if yn else y.v)
        if not v:
            return (x.neg if x.neg == yn and kx == ky == 'zero' else int(mode == 2)) << 79, exc, None
        return out(int(v < 0), abs(v))
    if op in (0x23, 0x27):
        if {kx, ky} == {'inf', 'zero'}:
            return wrong
        if 'inf' in (kx, ky):
            return sign | INF, exc, None
        a, b = x.v, y.v
        if op == 0x27:
            # only the first 24 bits of each operand are used
            a, b = [n and int(n / two(log2(n) - 23)) * two(log2(n) - 23) for n in (a, b)]
        return out(sign >> 79, a * b, SHORT if op == 0x27 else to)
    if op in (0x20, 0x24):
        if kx == ky and kx != 'num':
            return wrong
        if kx == 'inf' or ky == 'zero':
            return sign | INF, exc | (DZ if ky == 'zero' and kx != 'inf' else 0), None
        if ky == 'inf':
            return sign, exc, None
        return out(sign >> 79, x.v / y.v, SHORT if op == 0x24 else to)
    if op in (0x21, 0x25):
        if kx == 'inf' or ky == 'zero':
            return wrong
        q = 0
        if ky == 'inf' or kx == 'zero':
            neg, r = x.neg, x.v
        else:
            q = x.v / y.v
            n = int(q)
            if op == 0x25:
                n += q % 1 > Fr(1, 2) or q % 1 == Fr(1, 2) and n & 1
            r, q = x.v - n * y.v, n & 127
            neg = x.neg ^ (r < 0)
        b, e, _ = out(int(neg), abs(r))
        return b, e, q | (x.neg ^ y.neg) << 7
    if op == 0x26:
        if ky == 'inf':
            return wrong
        if kx != 'num':
            return x.neg << 79 | (INF if kx == 'inf' else 0), exc, None
        n = min(int(y.v), 70000)
        return out(x.neg, x.v * two(-n if y.neg else n))
    raise ValueError(op)


def curve(op, y, exc):
    """Values of a transcendental function that are exact."""
    k, neg, v = y.kind, y.neg, y.v
    one = 0x3fff << 64 | 1 << 63
    wrong = OWN, exc | OPERR, None
    if k == 'zero':
        if op in (2, 6, 8, 9, 10, 12, 13, 14, 15):
            return neg << 79, exc, None
        if op in (0x10, 0x11, 0x12, 0x19, 0x1d):
            return one, exc, None
        if op in (0x14, 0x15, 0x16):
            return SIGN | INF, exc | DZ, None
    if k == 'inf':
        if op in (0xe, 0xf, 0x1d, 0xc, 0xd, 0x1c) or op >= 48 or neg and op in (6, 0x14, 0x15, 0x16):
            return wrong
        if op in (8, 9) and (neg or op == 9):
            return neg << 79 | one, exc, None
        if op == 10:
            return None, exc, None
        if op in (0x10, 0x11, 0x12) and neg:
            return 0, exc, None
        return (neg if op != 0x19 else 0) << 79 | INF, exc, None
    if op in (0x14, 0x15, 0x16) and neg or op == 6 and neg and v > 1 or op in (12, 13, 28) and v > 1:
        return wrong
    if v == 1 and (op == 13 or op == 6 and neg):
        return neg << 79 | INF, exc | DZ, None
    if v == 1 and op == 28 and not neg or op in (0x14, 0x15, 0x16) and v == 1:
        return 0, exc, None
    return None, exc, None


P = 400


def cut(a, n):
    return a // n if a >= 0 else -(-a // n)


@functools.lru_cache(None)
def pi():
    """Pi with enough bits for the largest number, scaled by 2^17000."""
    one = 1 << 17000

    def small(n):
        t = one // n
        s, k, sign = t, 1, 1
        while t:
            t //= n * n
            k += 2
            sign = -sign
            s += sign * (t // k)
        return s
    return 4 * (4 * small(5) - small(239))


def series(x, by):
    s = t = 1 << P
    k = 0
    while t:
        t = cut(cut(t * x, 1 << P), by(k))
        s += t
        k += 1
    return s


def odd(x, sign=1):
    """x + x^3/3 + x^5/5 + ..., with alternating signs if `sign` is -1."""
    t = r = x
    k, s = 1, 1
    while t:
        t = cut(t * x * x, 1 << 2 * P)
        k += 2
        s *= sign
        r += s * cut(t, k)
    return r


def e_to(x):
    n = (abs(x) >> P).bit_length() + 10
    s = series(x >> n, lambda k: k + 1)
    for _ in range(n):
        s = s * s >> P
    return s


@functools.lru_cache(None)
def ln2():
    return 2 * odd((1 << P) // 3)


def ln(v):
    e = log2(v)
    m = int(v / two(e) * (1 << P))
    return 2 * odd((m - (1 << P) << P) // (m + (1 << P))) + e * ln2()


def turned(v):
    """Sine and cosine of v >= 0."""
    half = pi() // 2
    x = int(v * (1 << 17000))
    n = (x + half // 2) // half
    r = x - n * half >> 17000 - P
    r2 = -(r * r >> P)
    s, c = cut(r * series(r2, lambda k: (2 * k + 2) * (2 * k + 3)), 1 << P), series(r2, lambda k: (2 * k + 1) * (2 * k + 2))
    return ((s, c), (c, -s), (-s, -c), (-c, s))[n % 4]


def arc(x):
    """Arctangent of x >= 0."""
    if x > 1 << P:
        return (pi() >> 17001 - P) - arc((1 << 2 * P) // x)
    for _ in range(4):
        x = (x << P) // ((1 << P) + isqrt((1 << 2 * P) + x * x))
    return odd(x, -1) << 4


def value(op, y):
    """Returns (sign, value) of a transcendental function at a point that `curve` does not cover."""
    if y.kind == 'inf':
        return y.neg, Fr(pi() >> 17001 - P, 1 << P)
    neg, v, x, one = y.neg, y.v, y.signed, 1 << P
    done = lambda r: (int(r < 0), Fr(abs(r), one))
    e = log2(v)
    tiny = two(-300)
    if e < -110 and op not in (0x1c, 0x14, 0x15, 0x16):
        if op in (0x10, 0x11, 0x12):
            return 0, 1 - tiny if neg else 1 + tiny
        if op in (0x19, 0x1d):
            return 0, 1 + tiny if op == 0x19 else 1 - tiny
        more = op in (2, 12, 13, 15) or op == 8 and not neg or op == 6 and neg
        return neg, v * (1 + tiny if more else 1 - tiny)
    if op == 0x11 and x.denominator == 1 and e < 21:
        return 0, two(int(x))
    if op in (0x10, 0x11, 0x12, 8, 2, 0x19) and e > 16:
        if op == 8 and neg:
            return 1, 1 - tiny
        return neg if op == 2 else 0, two(-40000 if neg and op not in (2, 0x19) else 40000) * (1 + tiny)
    if op == 8 and neg and v > 200:
        return 1, 1 - tiny
    f = int(x * one)
    if op == 0x12 and x.denominator == 1:
        return 0, Fr(10) ** int(x)
    if op in (0x11, 0x12, 0x10):
        g = f if op == 0x10 else f * (ln2() if op == 0x11 else ln(Fr(10))) >> P
        return 0, Fr(e_to(g), one) if g >= 0 else Fr(one, e_to(-g))
    if op == 8:
        return done(e_to(f) - one)
    if op in (2, 0x19, 9):
        if op == 9 and e > 8:
            return neg, 1 - tiny
        a = Fr(e_to(abs(f)), one)
        b = 1 / a
        return neg if op != 0x19 else 0, (a - b) / 2 if op == 2 else (a + b) / 2 if op == 0x19 else (a - b) / (a + b)
    if op == 6:
        return done(ln(1 + x))
    if op in (0x14, 0x15, 0x16):
        if op == 0x16 and v == two(e):
            return int(e < 0), Fr(abs(e))
        for k in range(30):
            if op == 0x15 and v == 10 ** k:
                return 0, Fr(k)
        by = {0x14: one, 0x15: ln(Fr(10)), 0x16: ln2()}[op]
        return done(cut(ln(v) << P, by))
    if op == 13:
        return neg, Fr(ln((1 + v) / (1 - v)), 2 * one)
    half = pi() >> 17001 - P
    if op == 10:
        return neg, Fr(arc(int(v * one)), one) if e < 150 else Fr(half, one) - 1 / v
    if op in (12, 0x1c):
        r = half if v == 1 else arc(int(v * one * one) // isqrt(int((1 - v * v) * one * one)))
        return (neg, Fr(r, one)) if op == 12 else (0, Fr(half + r if neg else half - r, one))
    s, c = turned(v)
    if op == 0x1d:
        return done(c)
    if neg:
        s = -s
    return done(s if op == 0xe else cut(s << P, c))


def cc(bits):
    n = Num(bits)
    return n.neg * N | (n.kind == 'zero') * Z | (n.kind == 'inf') * I | (n.kind == 'nan') * NAN


def fpsr(old, exc, cold, cond=None, q=None):
    s = old & 0x0fffffff & ~0xff00 | exc
    if cond is not None:
        s = s & 0xffffff | cond
    if q is not None:
        s = s & ~0xff0000 | q << 16
    if exc & (BSUN | SNAN | OPERR):
        s |= 0x80
    if exc & OVFL:
        s |= 0x40
    if exc & UNFL and exc & INEX:
        s |= 0x20
    if exc & DZ:
        s |= 0x10
    if exc & (INEX if cold else INEX | OVFL | IDE):
        s |= 8
    return s


def trap(exc, fpcr, cold):
    """Vector of the exception that is raised, or None."""
    for bit, n in ((BSUN, 48), (SNAN, 54), (OPERR, 52), (OVFL, 53), (UNFL, 51), (DZ, 50), (INEX, 49), (IDE, 55 if cold else 49)):
        if exc & fpcr & bit:
            return n
    return None


def widen(v, e, m):
    """Converts a single or double to 80 bits."""
    s, f, d = v >> (e + m) & 1, v >> m & (1 << e) - 1, v & (1 << m) - 1
    if f == (1 << e) - 1:
        return s << 79 | INF | (d << (63 - m) | 1 << 63 if d else 0)
    return exact(s, Fr(d) * two(2 - (1 << (e - 1)) - m) if f == 0 else Fr(d | 1 << m) * two(f - (1 << (e - 1)) + 1 - m))


def narrow(bits, e, m):
    """Converts 80 bits to a single or double that can represent the value."""
    n, bias = Num(bits), (1 << (e - 1)) - 1
    top = n.neg << (e + m)
    if n.kind in ('inf', 'nan'):
        return top | ((1 << e) - 1) << m | ((bits & (1 << 63) - 1) >> (63 - m) if n.kind == 'nan' else 0)
    if n.kind == 'zero':
        return top
    x = max(log2(n.v), 1 - bias)
    d = int(n.v / two(x - m))
    return top | (d if d < 1 << m else (x + bias) << m | d - (1 << m))


def load(b, kind, cold=False):
    """Converts bytes of memory or of a register to 80 bits.

    `kind` is 0 for long, 1 single, 2 extended, 4 word, 5 double and 6 byte.
    """
    v = int.from_bytes(b, 'big')
    if kind == 1:
        return widen(v, 8, 23) if not cold or v >> 23 & 255 or not v << 9 & 0xffffffff else (v >> 31) << 79 | 1
    if kind == 5:
        return widen(v, 11, 52)
    if kind == 2:
        return v >> 80 << 64 | v & (1 << 64) - 1
    v = int.from_bytes(b, 'big', signed=True)
    return exact(int(v < 0), Fr(abs(v)))


def store(bits, kind, fpcr, cold):
    """Returns (bytes, exceptions) of FMOVE to memory."""
    n, exc, mode = Num(bits), 0, fpcr >> 4 & 3
    if cold and n.kind == 'num' and n.v < two(-1022):
        exc, n.kind, n.v = IDE | (0 if fpcr & IDE else INEX), 'zero', Fr(0)
    loud = n.kind == 'nan' and not bits >> 62 & 1
    if kind in (1, 2, 5):
        if n.kind == 'nan':
            exc |= SNAN if loud or cold else 0
            r = OWN if cold else bits | 1 << 62
        elif n.kind == 'num':
            r, e = rounded(n.neg, n.v, *{1: SINGLE, 2: FULL, 5: DOUBLE}[kind], mode, cold)
            exc |= e & ~INEX if cold and e & fpcr & UNFL else e
        else:
            r = n.neg << 79 | (INF if n.kind == 'inf' else 0)
        if kind == 2:
            return (r >> 64 << 80 | r & (1 << 64) - 1).to_bytes(12, 'big'), exc
        return narrow(r, *((8, 23) if kind == 1 else (11, 52))).to_bytes(4 if kind == 1 else 8, 'big'), exc
    size = {0: 4, 4: 2, 6: 1}[kind]
    top = 1 << (8 * size - 1)
    if n.kind == 'nan':
        if cold:
            return b'\xff' * size, exc | SNAN | OPERR
        return ((bits | 1 << 62) & (1 << 64) - 1).to_bytes(8, 'big')[:size], exc | (SNAN if loud else OPERR)
    if n.kind == 'inf':
        v = top * 2
    else:
        v, rest = int(n.v), n.v % 1
        v += (rest > Fr(1, 2) or rest == Fr(1, 2) and v & 1) if mode == 0 else bool(rest) and (mode == 3 and not n.neg or mode == 2 and n.neg)
        if rest:
            exc |= INEX
    v = -v if n.neg else v
    if not -top <= v < top:
        exc = exc & ~INEX | OPERR
        v = -top if n.neg else top - 1
    return v.to_bytes(size, 'big', signed=True), exc


def reg(a, name, regs=None):
    i = [r[0] for r in a.regs].index(name)
    return int.from_bytes((regs or a.case[1])[16 * i:16 * i + 16], 'little')


def memory(a, at, n, changes=None):
    """Bytes as they were before the case, or with `changes` applied."""
    from judge import CODE, DATA, LEN
    code, base = a.case[0], a.case[2]
    if CODE <= at and at + n <= CODE + 0x4000:
        return (code + bytes(0x4000 - len(code)))[at - CODE:at - CODE + n]
    if not DATA <= at <= DATA + LEN - n:
        return None
    return bytes((changes or {}).get(at - DATA + i, base[at - DATA + i]) for i in range(n))


def place(a, w, at, size):
    """Address of an operand whose extension words begin at `at`, without full extension words."""
    from judge import CODE
    code, m, r = a.case[0], w >> 3 & 7, w & 7
    word = int.from_bytes(code[at:at + 2], 'big', signed=True)
    if m < 7:
        v = reg(a, f'a{r}')
        if m < 6:
            return (v + {2: 0, 3: 0, 4: -size - (size == 1 and r == 7 and a.feat & 1), 5: word}[m]) & 0xffffffff
    elif r < 2:
        return word & 0xffffffff if r == 0 else int.from_bytes(code[at:at + 4], 'big')
    else:
        v = CODE + at
        if r == 2:
            return v + word & 0xffffffff
    n = reg(a, ('a' if word & 0x8000 else 'd') + str(word >> 12 & 7))
    if not word & 0x800:
        n = (n & 0xffff ^ 0x8000) - 0x8000
    return v + (n << (word >> 9 & 3)) + ((word & 0xff ^ 0x80) - 0x80) & 0xffffffff


def dump(a, regs, changes, cold, at='a6'):
    """The FPU registers as stored by the code after the case."""
    n = 8 if cold else 12
    b = memory(a, reg(a, at, regs), 8 * n, changes)
    return b and [b[i:i + n] for i in range(0, 8 * n, n)]


def control(a, w, which, out, cold):
    """Checks FMOVE and FMOVEM of FPCR, FPSR and FPIAR, which always have this order in memory."""
    p, m, n = len(a.before), w >> 3 & 7, which.bit_count()
    fpsr_ = reg(a, 'd6') & 0x0ffffff8
    kind, _, _, end, changes = a.case[4]
    if kind != 'ok' or n == 0 or m < 2 and n > 1:
        return None
    if out:
        want = b''.join(v.to_bytes(4, 'big') for bit, v in ((4, reg(a, 'd7') & 0xfff0), (2, fpsr_), (1, 0)) if which & bit)
        if m < 2:
            return w & 15 == 7 or reg(a, 'da'[m] + str(w & 7), end) == int.from_bytes(want, 'big')
        at = place(a, w, p + 4, 4 * n)
        return reg(a, 'd7', end) == fpsr_ and (memory(a, at, 4 * n, changes) == want or abs(at - reg(a, 'a6', end)) < 112 or None)
    if m < 2:
        b = reg(a, 'da'[m] + str(w & 7)).to_bytes(4, 'big')
    elif w & 63 == 60:
        b = a.case[0][p + 4:p + 8]
    else:
        b = memory(a, place(a, w, p + 4, 4 * n), 4 * n)
    if b is None:
        return None
    if which & 2:
        fpsr_ = int.from_bytes(b[4 * (which >> 2):][:4], 'big') & 0x0ffffff8
    return reg(a, 'd7', end) == fpsr_ and dump(a, end, changes, cold) == dump(a, None, None, cold, 'a5')


def check(a, cold):
    """True if the result of the engine is correct, None if this cannot be decided here."""
    code, start, base, t, o = a.case
    p = len(a.before)
    w, x = (int.from_bytes(code[p + i:p + i + 2], 'big') for i in (0, 2))
    op, kind, d, c = x & 0x7f, x >> 10 & 7, x >> 7 & 7, x >> 13
    if w & 0xffc0 == 0xf200 and c in (4, 5):
        return control(a, w, kind, c == 5, cold)
    if w & 0xff80 == 0xf280 or w & 0xff00 in (0xf400, 0xfb00):
        return o[0] == 'ok' and dump(a, o[3], o[4], cold) == dump(a, None, None, cold, 'a5') or None
    if w & 0xffc0 != 0xf200 or c not in (0, 2, 3) or c > 0 and kind in (3, 7) or c and w & 0x38 == 8 or c < 3 and op not in (COLD if cold else FLOAT):
        return None
    fpcr, old = reg(a, 'd7') & 0xfff0, reg(a, 'd6') & 0x0ffffff8
    size = 8 if cold else 12
    first = memory(a, reg(a, 'a5'), 8 * size)
    regs = [first[i:i + size] for i in range(0, 8 * size, size)]
    get = lambda b: load(b, 5 if cold else 2)
    sz = (4, 4, 12, 12, 2, 8, 1, 0)[kind]
    m = w >> 3 & 7
    at = None if c == 0 or m == 0 or w & 63 == 60 else place(a, w, p + 4, sz)
    if m == 0 and sz > 4 and c or c == 3 and w & 63 > 57:
        return None
    kindo, no, _, end, changes = o
    if c == 3:
        want, exc = store(get(regs[d]), kind, fpcr, cold)
        cond = q = None
    else:
        if c == 0:
            src = get(regs[kind])
        else:
            if m == 0:
                b = reg(a, f'd{w & 7}').to_bytes(4, 'big')[4 - sz:] if sz <= 4 else None
            elif w & 63 == 60:
                b = code[p + 4 + (sz == 1):][:sz]
            else:
                b = memory(a, at, sz)
            if b is None or len(b) < sz:
                return None
            src = load(b, kind, cold)
        both = 48 <= op < 56
        try:
            if both:
                v, e, _ = calc(0x1d, 0, src, fpcr, cold)
            bits, exc, q = calc(0xe if both else op, get(regs[d]), src, fpcr, cold)
        except ValueError:
            return None
        if both:
            regs[op & 7] = (v >> 64 << 80 | v & (1 << 64) - 1).to_bytes(12, 'big')
            exc |= e
        cond = cc(bits)
        if op not in (0x38, 0x3a):
            regs[d] = narrow(bits, 11, 52).to_bytes(8, 'big') if cold else (bits >> 64 << 80 | bits & (1 << 64) - 1).to_bytes(12, 'big')
    if kindo in ('read', 'write') or (kindo, no) == ('trap', 11):
        return None
    n = trap(exc, fpcr, cold)
    if n:
        return (kindo, no) == ('trap', n)
    if kindo != 'ok' or reg(a, 'd7', end) != fpsr(old, exc, cold, cond, q) or dump(a, end, changes, cold) != regs:
        return False
    if c < 3:
        return True
    if m == 0:
        return w & 7 == 7 or reg(a, f'd{w & 7}', end).to_bytes(4, 'big')[4 - sz:] == want
    return memory(a, at, sz, changes) == want or abs(at - reg(a, 'a6', end)) < 96 or None
