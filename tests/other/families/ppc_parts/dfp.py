"""Decimal floating point, Book I chapter 5. Capstone does not know these instructions."""
import decimal as D
import struct

# opcodes 59 (64-bit) and 63 (128-bit), by the 10 bits of the X form
EXACT = {2: 'dadd', 34: 'dmul', 130: 'dcmpo', 162: 'dtstex', 258: 'dctdp', 290: 'dctfix', 322: 'ddedpd', 354: 'dxex', 514: 'dsub', 546: 'ddiv', 642: 'dcmpu', 674: 'dtstsf', 675: 'dtstsfi', 770: 'drsp',
         802: 'dcffix', 834: 'denbcd', 866: 'diex'}
NINE = {66: 'dscli', 98: 'dscri', 194: 'dtstdc', 226: 'dtstdg'}
EIGHT = {3: 'dqua', 35: 'drrnd', 67: 'dquai', 99: 'drintx', 227: 'drintn'}
LONG = {'dctdp': 'dctqpq', 'drsp': 'drdpq'}
FRONT = 16 * 2


def named(w):
    if w >> 26 not in (59, 63):
        return None
    xo = w >> 1 & 0x3ff
    n = EXACT.get(xo) or NINE.get(xo & 511) or EIGHT.get(xo & 255)
    if not n:
        return '?'
    if w >> 26 == 63:
        n = LONG.get(n, n + 'q')
    return n + '.' * (w & 1)


def setup(a):
    a.take = lambda w: named(w) not in (None, '?')
    a.named = named
    a.words = lambda rnd: words(a, rnd)
    a.tell = lambda case: tell(a, case)
    a.wrap = (1, 0, lambda *x: wrap(a, *x))
    a.same = lambda name, reg, uc, own: status(a, name, own) if reg == 'fpscr' else reg == 'cr1' and name[-1] == '.' and own == a.case[4][3][16 * index(a, 'fpscr') + 3] >> 4


def words(a, rnd):
    k = rnd.random()
    xo = rnd.choice(list(EXACT)) if k < .6 else rnd.choice(list(NINE)) | rnd.getrandbits(1) << 9 if k < .75 else rnd.choice(list(EIGHT)) | rnd.getrandbits(2) << 8
    op = rnd.choice([59, 63])
    r = [rnd.getrandbits(5) & (31 if op == 59 or rnd.random() < .3 else 30) for _ in 'dab']
    if xo in (258, 290, 322, 354, 770, 802, 834) and rnd.random() < .95:
        r[1] &= {322: 24, 834: 16}.get(xo, 0)
    if op == 59 and rnd.random() < .3 or named(op << 26 | xo << 1)[:2] in ('dt', 'dc') and rnd.random() < .7:
        r[0] &= 0x1c
    return (op << 26 | r[0] << 21 | r[1] << 16 | r[2] << 11 | xo << 1 | (rnd.random() < .2)).to_bytes(4, a.order)


def group(v):
    """Encodes three digits in 10 bits.

    Digits above 7 only keep their lowest bit, and two bits of the other digits move to the free
    positions.
    """
    d = [v // 100, v // 10 % 10, v % 10]
    big = [x > 7 for x in d]
    two, one = [x >> 1 & 3 for x in d], [x & 1 for x in d]
    if not any(big):
        return two[0] << 8 | one[0] << 7 | two[1] << 5 | one[1] << 4 | two[2] << 1 | one[2]
    what = tuple(big)
    p, s, w = {(0, 0, 1): (two[0], two[1], 0), (0, 1, 0): (two[0], two[2], 1), (1, 0, 0): (two[2], two[1], 2), (1, 1, 0): (two[2], 0, 3), (1, 0, 1): (two[1], 1, 3), (0, 1, 1): (two[0], 2, 3),
               (1, 1, 1): (0, 3, 3)}[what]
    return p << 8 | one[0] << 7 | s << 5 | one[1] << 4 | 8 | w << 1 | one[2]


def pack(neg, e, m, bits):
    """Encodes a number. `e` is the biased exponent, or 'inf', 'nan' or 'snan'."""
    more, groups = {32: (6, 2), 64: (8, 5), 128: (12, 11)}[bits]
    t = sum(group(m // 1000 ** i % 1000) << 10 * i for i in range(groups))
    if isinstance(e, str):
        g = {'inf': 30 << more, 'nan': 31 << more, 'snan': 31 << more | 1 << more - 1}[e]
    else:
        first, high = m // 1000 ** groups % 10, e >> more
        g = (24 | high << 1 | first & 1 if first > 7 else high << 3 | first) << more | e & (1 << more) - 1
    return neg << bits - 1 | g << 10 * groups | t


def number(rnd, bits, near):
    digits, bias, top = {32: (7, 101, 191), 64: (16, 398, 767), 128: (34, 6176, 12287)}[bits]
    k = rnd.random()
    if k < .06:
        return pack(rnd.getrandbits(1), rnd.choice(['inf', 'nan', 'snan']), rnd.randrange(10 ** rnd.randrange(digits)), bits)
    if k < .1:
        return rnd.getrandbits(bits)
    n = rnd.choice([0, 1, 1, 2, 3, digits // 2, digits - 1, digits, digits])
    m = rnd.choice([rnd.randrange(10 ** n), 10 ** n - 1, 10 ** max(n - 1, 0), 5 * 10 ** max(n - 1, 0), rnd.randrange(10 ** (n // 2)) * 10 ** (n - n // 2), rnd.randrange(10 ** n) // 10 * 10 + 5]) % 10 ** digits
    e = near + rnd.randrange(-digits - 3, digits + 4) if rnd.random() < .7 else rnd.choice([0, 1, 2, top, top - 1, top - digits, bias, bias + 1, bias - 1, bias - digits, rnd.randrange(top + 1), digits])
    return pack(rnd.getrandbits(1), max(0, min(top, e)), m, bits)


def wrap(a, name, word, regs, rnd):
    """Sets the decimal rounding mode by code."""
    regs = bytearray(regs)
    base = next(i for i, r in enumerate(a.regs) if r[0] == 'f0')
    q = word >> 26 == 63
    bias = {False: (398, 767), True: (6176, 12287)}[q]
    near = rnd.choice([bias[0], bias[0], 0, bias[1], rnd.randrange(bias[1])])
    d, x, y = (word >> s & 31 for s in (21, 16, 11))
    n = name.rstrip('.')
    n = n[:-1] if q and n not in ('dctqpq', 'drdpq') else n

    def put(r, v, two=False):
        for i, h in enumerate([v >> 64, v & (1 << 64) - 1] if two else [v]):
            struct.pack_into('<Q', regs, 16 * (base + (r + i & 31)), h)
    for i in range(0, 32, 2):
        if q:
            put(i, number(rnd, 128, near), True)
        else:
            put(i, number(rnd, 64, near))
            put(i + 1, number(rnd, 64, near))
    if n in ('drrnd', 'dtstsf'):
        put(x, rnd.randrange(40) | (rnd.getrandbits(58) << 6 if rnd.random() < .2 else 0))
    if n == 'diex':
        put(x, rnd.choice([-1, -2, -3, -4, 0, 1, bias[1], bias[1] + 1, rnd.randrange(bias[1]), rnd.randrange(bias[1])]) & (1 << 64) - 1)
    if n == 'dcffix':
        put(y, rnd.choice([rnd.getrandbits(64), rnd.getrandbits(40), rnd.getrandbits(8), 0, 1 << 63, (1 << 64) - 1, rnd.randrange(10 ** 5) * 10 ** 13]))
    if n == 'dctdp':
        put(y, number(rnd, 32, 101) | (rnd.getrandbits(32) << 32 if rnd.random() < .3 else 0))
    if n == 'dctqpq':
        put(y, number(rnd, 64, 398))
    if n == 'drsp' or n == 'drdpq':
        near = bias[0] + rnd.randrange(-440, 440) if q else bias[0] + rnd.randrange(-115, 115)
        put(y, number(rnd, 128 if q else 64, near), q)
    if n == 'dctfix':
        put(y, number(rnd, 128 if q else 64, bias[0] + rnd.randrange(-8, 12)), q)
    if n == 'denbcd':
        k = 32 if q else 16
        v = sum(rnd.choice([0, 9, rnd.randrange(10)]) << 4 * i for i in range(k))
        if word >> 20 & 1:
            v = v & ~15 | rnd.choice([12, 13, 15, 10, 11, 14, 12, 13, rnd.randrange(16)])
        if rnd.random() < .06:
            v ^= rnd.getrandbits(4) << 4 * rnd.randrange(k)
        put(y, v, q)
    t = next(i for i in range(32) if i >> 1 not in (d >> 1, x >> 1, y >> 1))
    old = int.from_bytes(regs[16 * index(a, 'fpscr'):][:4], 'little')
    put(t, rnd.choice([0, 0, *range(8)]) << 32 | old)
    return (63 << 26 | 1 << 25 | t << 11 | 711 << 1).to_bytes(4, a.order), b'', bytes(regs)


def unpack(v, bits):
    """Returns (sign, exponent of the last digit or 'inf', 'nan' or 'snan', digits)."""
    more, groups, bias = {32: (6, 2, 101), 64: (8, 5, 398), 128: (12, 11, 6176)}[bits]
    t = 10 * groups
    g, low = v >> t + more & 31, v >> t & (1 << more) - 1
    m = sum(BACK[v >> 10 * i & 0x3ff] * 1000 ** i for i in range(groups))
    neg = v >> bits - 1 & 1
    if g >= 30:
        return neg, 'inf' if g == 30 else 'snan' if low >> more - 1 & 1 else 'nan', m
    first, high = (8 | g & 1, g >> 1 & 3) if g >> 3 == 3 else (g & 7, g >> 3)
    return neg, (high << more | low) - bias, m + first * 1000 ** groups


BACK = {group(v): v for v in range(1000)}
# the redundant encodings of the same digits, with two bits that are ignored
BACK.update({v | k << 8: BACK[v] for v in range(256) for k in range(1, 4) if v in BACK and v >> 1 & 7 == 7 and v >> 5 & 3 == 3})
WAYS = ['ROUND_HALF_EVEN', 'ROUND_DOWN', 'ROUND_CEILING', 'ROUND_FLOOR', 'ROUND_HALF_UP', 'ROUND_HALF_DOWN', 'ROUND_UP', 'ROUND_05UP']


def operands(a):
    """The decoded contents of the three registers, and the rounding mode."""
    word = a.around[1]
    q = word >> 26 == 63
    out = []
    for s in (21, 16, 11):
        r = word >> s & 31
        v = a.start(f'f{r}')
        out.append(unpack(v << 64 | a.start(f'f{r + 1 & 31}'), 128) if q else unpack(v, 64))
    return out, a.start(f'f{a.around[0] >> 11 & 31}') >> 32 & 7


def tell(a, case):
    a.start = lambda n: int.from_bytes(case[1][16 * index(a, n):][:8], 'little')
    a.around = [int.from_bytes(case[0][i:i + 4], a.order) for i in (0, 4)]
    word = a.around[1]
    x, how = operands(a)
    p, q = (a.start(f'f{word >> s & 31}') for s in (16, 11))
    return [f'      a {x[1]} {p:x}, b {x[2]} {q:x}, DRN {how} {WAYS[how]}']


def python(n):
    neg, e, m = n
    return D.Decimal(('-' if neg else '') + 'Infinity') if e == 'inf' else D.Decimal((neg, tuple(map(int, str(m))), {'nan': 'n', 'snan': 'N'}.get(e, e)))


def context(how, digits=99, least=-9999, most=9999, clamp=0):
    return D.Context(prec=digits, Emin=least, Emax=most, clamp=clamp, traps=[], rounding=getattr(D, WAYS[how]))


def status(a, name, own):
    """Checks the result, its exceptions and its class against the `decimal` module of Python.

    Unicorn does not report decimal operations in FPSCR and always rounds to nearest.
    """
    word = a.around[1]
    q = word >> 26 == 63
    n = name.rstrip('.')
    n = n[:-1] if q and n not in ('dctqpq', 'drdpq') else n
    after = lambda r: int.from_bytes(a.case[4][3][16 * index(a, r):][:8], 'little')
    d, x, y = (word >> s & 31 for s in (21, 16, 11))
    before, raw = a.start('fpscr'), a.start(f'f{y}')
    own &= 0xffffffff
    if n in ('dscli', 'dscri', 'dxex', 'diex', 'ddedpd'):
        return own == before
    if n[:4] in ('dcmp', 'dtst'):
        cr = after(f'cr{d >> 2}')
        rest = own & ~0xf000
        return own >> 12 & 15 == cr and (rest == before or n[:4] == 'dcmp' and cr == 1 and rest & 0xa0000000 == 0xa0000000)
    (_, u, w), how = operands(a)
    if n == 'dctdp':
        w = unpack(raw & 0xffffffff, 32)
    if n == 'dctqpq':
        w = unpack(raw, 64)
    ours = after(f'f{d}')
    bits = {'drsp': 32, 'drdpq': 64}.get(n, 128 if q else 64)
    if bits == 128 and n != 'dctfix':
        ours = ours << 64 | after(f'f{d + 1}')
    digits, least, most = {32: (7, -95, 96), 64: (16, -383, 384), 128: (34, -6143, 6144)}[bits]
    rmc = word >> 9 & 3 | (word >> 16 & 1) << 2 if n[:4] == 'drin' else word >> 9 & 3
    chosen = [0, 1, 4, how, 2, 3, 6, 5][rmc]
    c = e = context(how, digits, least, most, 1)
    special = lambda v: v[1] in ('nan', 'snan')
    wrong = False
    if n == 'dctfix':
        neg, k, m = w
        if isinstance(k, str):
            wrong, r = True, -2 ** 63 if neg or k != 'inf' else 2 ** 63 - 1
        else:
            e = context(how, 7000)
            r = int(python(w).quantize(D.Decimal(1), context=e)) if m else 0
            if not -2 ** 63 <= r < 2 ** 63:
                wrong, r = True, -2 ** 63 if neg else 2 ** 63 - 1
        inexact = not wrong and bool(e.flags[D.Inexact])
        up = inexact and abs(r) > python(w).copy_abs()
        return ours == r & 2 ** 64 - 1 and own & 0x3e000000 == inexact << 25 | wrong << 29 and own >> 17 & 3 == inexact | up << 1 and own >> 8 & 1 == wrong
    if n in ('dadd', 'dsub', 'dmul', 'ddiv'):
        r = {'dadd': c.add, 'dsub': c.subtract, 'dmul': c.multiply, 'ddiv': c.divide}[n](python(u), python(w))
    elif n == 'dcffix':
        r = c.create_decimal(raw - (raw >> 63 << 64))
    elif n in ('drsp', 'drdpq', 'dctdp', 'dctqpq'):
        if special(w):
            wrong = q and w[1] == 'snan'
            r = python((w[0], 'nan' if q else w[1], w[2] % 10 ** (digits - 1)))
        elif w[1] == 'inf':
            r = python(w)
        else:
            r = c.plus(python(w)) if w[2] else python((w[0], max(least - digits + 1, min(most - digits + 1, w[1])), 0))
    elif n == 'denbcd':
        v = raw << 64 | a.start(f'f{y + 1}') if q else raw
        signed = word >> 20 & 1
        sign, v = (v & 15, v >> 4) if signed else (12, v)
        wrong = sign < 10 or any(h > '9' for h in f'{v:x}')
        r = D.Decimal('nan') if wrong else python((int(sign in (11, 13)), 0, int(f'{v:x}')))
    elif special(w) or n == 'dqua' and special(u):
        r = c.add(python(u if n == 'dqua' else (0, 0, 0)), python(w))
    elif n in ('dqua', 'dquai'):
        k = u[1] if n == 'dqua' else (x ^ 16) - 16
        if (k == 'inf') != (w[1] == 'inf'):
            wrong, r = True, D.Decimal('nan')
        elif k == 'inf':
            r = python(w)
        else:
            e = context(chosen, digits)
            r = python(w).quantize(D.Decimal((0, (1,), k)), context=e)
    elif n == 'drrnd':
        k = a.start(f'f{x}') & 63
        r = python(w)
        if w[1] != 'inf' and 0 < k < len(str(w[2])):
            e = context(chosen, k)
            r = e.plus(r)
            if r.as_tuple().exponent > most - digits + 1:
                wrong, r, e = True, D.Decimal('nan'), c
    else:
        r = python(w)
        if w[1] != 'inf' and w[1] < 0:
            e = context(chosen)
            r = r.quantize(D.Decimal(1), context=e)
    flags = {D.Inexact: 25, D.DivisionByZero: 26, D.Overflow: 28}
    want = sum(bool(e.flags[f]) << b for f, b in flags.items()) if n != 'drintn' else 0
    want |= (bool(e.flags[D.Subnormal]) and bool(e.flags[D.Inexact])) << 27
    want |= (wrong or bool(e.flags[D.InvalidOperation])) << 29
    neg, k, m = unpack(ours, bits)
    kind = 17 if k in ('nan', 'snan') else 9 if k == 'inf' and neg else 5 if k == 'inf' else (18 if neg else 2) if m == 0 else (24 if neg else 20) if k + len(str(m)) - 1 < least else 8 if neg else 4
    causes = own & 0x1f80700
    if own >> 12 & 31 != kind or own & 0x3e000000 != want or want >> 25 & 1 != own >> 17 & 1:
        return False
    if own >> 29 & 1 != (causes != 0) or own >> 31 & 1 != (own & 0x1e000000 | causes != 0):
        return False
    v = python((neg, k, m))
    if r.is_nan() or v.is_nan():
        return r.is_nan() and v.is_nan() and r.is_snan() == v.is_snan() and m == int(''.join(map(str, r.as_tuple().digits)) or 0)
    return v.compare_total(r) == 0


def known(a, name, word, what):
    n = name.rstrip('.')
    if what == 'missing':
        return n in ('dquaq', 'drrndq', 'dtstsfiq') and (word >> 21 | word >> 11) & 1 == 1
    if what == 'registers cr':
        return n[:7] == 'dtstsfi' and word >> 21 & 1 == 1
    if what not in ('registers f', 'registers cr,f'):
        return False
    (_, u, w), how = operands(a)
    if n[:5] in ('dscli', 'dscri'):
        return isinstance(u[1], str)
    if n[:4] == 'diex' or n[:6] == 'ddedpd' or n == 'drsp' and isinstance(w[1], str):
        return isinstance(w[1], str) and w[2] != 0
    return n[:4] in ('dadd', 'dsub', 'dmul', 'ddiv', 'dqua', 'drrn', 'drin', 'drsp', 'dcff', 'dctf') and how != 0 or n in ('drdpq', 'denbcd', 'denbcdq')


def index(a, name):
    return next(i for i, r in enumerate(a.regs) if r[0] == name)
