"""PowerPC and Power ISA.

The manuals are "Power ISA" 3.0 C and 3.1, the "Programming Environments Manual" for 32-bit
processors, those of AltiVec and SPE, and the "PPC440 Core User's Manual".

Unicorn 2.1.4 only opens these processors as big-endian, but MSR[LE] switches data and code to
little-endian. There is one 64-bit model, a POWER10 without the 8-byte instructions. Vector
registers are not exposed, so they are loaded before the instruction and stored after it, see
`wrap`.
"""
import math, re, struct
import capstone as C
import unicorn as U
from unicorn import ppc_const as P
from arches import Arch
from ppc_parts import dfp, small

VIRTUAL = 1

SPR32 = {*range(256, 259), *range(260, 280), 282, 284, 285, 287, *range(528, 544), *range(560, 576), *range(928, 931), *range(936, 943), *range(944, 947), *range(951, 959), *range(980, 985),
         *range(1008, 1012), *range(1013, 1020), 1023, 1, 8, 9, 18, 19, 22, 25, 26, 27}
SPR64 = {1, 8, 9, 13, 17, 18, 19, 22, *range(26, 30), 31, 48, 61, *range(128, 132), 136, 144, 153, 157, 159, 256, 259, 268, 269, *range(272, 276), 282, 284, 285, 287, 446,
         *range(768, 777), *range(779, 783), *range(784, 793), *range(795, 799), *range(800, 807), 815, 848, *range(888, 891), *range(892, 897), 1023}

SPR_E500 = {1, 8, 9, 22, 26, 27, 48, 58, 59, 61, 62, 63, 256, 268, 269, *range(272, 280), 284, 285, 286, 287, 304, 308, 309, 310, 312, 313, 316, 317, 336, 340, *range(400, 416),
            *range(512, 518), 528, 529, 530, 531, *range(570, 576), 604, 605, *range(624, 629), 630, 633, 634, 688, 689, 702, 944, 947, 948, *range(1008, 1014), 1015, 1023}
SPR_440 = {1, 8, 9, 22, 26, 27, 48, 58, 59, 61, 62, 63, 256, 268, 269, *range(272, 280), 284, 285, 286, 287, 304, 308, 309, 310, *range(312, 320), 336, 340, *range(400, 416), 570, 571, 572,
           574, 575, 604, 605, *range(880, 889), *range(912, 922), *range(923, 928), 946, 947, 979, 1011}
SPR_405 = {1, 8, 9, 26, 27, 256, 268, 269, *range(272, 280), 284, 285, 287, 944, 945, *range(947, 952), *range(953, 958), *range(979, 983), 984, 986, 987, 990, 991, 1008, 1010, 1012, 1013, 1014, 1015,
           1018, 1019}
SPR_601 = {0, 1, 4, 5, 6, 8, 9, 18, 19, 20, 21, 22, 25, 26, 27, 272, 273, 274, 275, 282, 287, *range(528, 536), 1008, 1009, 1010, 1013}


def ppc(name, bits, little=False, model=None, msr=0x2000, feat=0, unit=0, extra=0, vec=False, sprs=None, signal=False, decimal=False):
    r = [('msr', P.UC_PPC_REG_MSR, msr | little, 64), ('pc', P.UC_PPC_REG_PC, 'pc', bits)]
    r += [(f'r{i}', getattr(P, f'UC_PPC_REG_{i}'), 'g', bits) for i in range(32)]
    r += [(n, getattr(P, 'UC_PPC_REG_' + n.upper()), 'g', bits) for n in ('lr', 'ctr')]
    r += [(f'cr{i}', getattr(P, f'UC_PPC_REG_CR{i}'), lambda rnd: rnd.choice([8, 4, 2, 9, 5, 3, rnd.getrandbits(4)]), 4) for i in range(8)]
    r += [(f'f{i}', getattr(P, f'UC_PPC_REG_FPR{i}'), number, 64) for i in range(32)]
    r += [('fpscr', P.UC_PPC_REG_FPSCR, fpscr, 64)]

    def setup(uc):
        uc.ctl_set_tlb_mode(U.UC_TLB_VIRTUAL)

    intr = {96: 'invalid', 2: 'protection', 6: ('invalid', 'trap 1792', 'trap 1793'), 8: 'syscall', 5: 'align', 95: 'invalid', 94: 'invalid', 92: 'invalid'}
    order = 'little' if little else 'big'
    cs = (C.CS_MODE_64 if bits == 64 else C.CS_MODE_32) | (C.CS_MODE_LITTLE_ENDIAN if little else C.CS_MODE_BIG_ENDIAN) | extra
    nop = (0x60000000).to_bytes(4, order)
    a = Arch(name, (U.UC_ARCH_PPC, (U.UC_MODE_PPC64 if bits == 64 else U.UC_MODE_PPC32) | U.UC_MODE_BIG_ENDIAN), (C.CS_ARCH_PPC, cs),
                bits, r, nop=nop, mode=4 | (not little), feat=feat | unit << 4, model=model, setup=setup, intr=intr, known=lambda *x: known_vector(a, *x) or small.known(a, *x) or decimal and dfp.known(a, *x) or known(a, *x), order=order, alone=alone, wrap=(1, 1, plain(order, bits)), fix=fix)
    a.same = lambda *x: same(a, *x)
    a.sprs = sprs or (SPR64 if bits == 64 else SPR32)
    a.vec, a.signal = vec, signal
    a.take = lambda w: vectors(bits == 64, w >> 26, w >> 1 & 0x3ff) == vec
    if vec:
        a.wrap, a.data = for_vectors(order, bits == 64), data(order)
        a.tell = lambda case: tell(a, case)
    if feat == 0:
        a.named = lambda w: named(bits, w)
    small.setup(a, feat, signal)
    if decimal:
        dfp.setup(a)
    if feat == 1:
        intr[7] = 'invalid'
    return a


MEMORY = {6, 7, 38, 39, 71, 103, 135, 167, 199, 231, 359, 487, 12, 13, 45, 51, 76, 77, 109, 115, 140, 141, 173, 179, 205, 211, 237, 243, 268, 269, 300, 301, 307, 332, 364, 396,
          397, 403, 428, 429, 435, 524, 588, 652, 716, 780, 781, 812, 813, 844, 876, 908, 909, 940, 941, 972, 1004}
IN, OUT, EACH = 0x100000, 0x10f000, 64
KINDS = ('single', 'double', 'quad', 'bcd', 'text', 'few', 'edge', 'random')


def vectors(wide, op, xo):
    old = op == 31 and xo in MEMORY and xo & 63 in (6, 7, 38, 39)
    return op == 4 or old or wide and (op in (57, 60, 61) or op == 63 and xo & 0x3f in (4, 5, 36, 37) or op == 31 and xo in MEMORY)


def numbers(kind, rnd):
    """Random 16 bytes, with element 0 at the top."""
    from judge import small
    many = lambda n, e, m: sum(small(rnd, e, m) << i * (128 // n) for i in range(n))
    if kind == 'single':
        return many(4, 8, 23) if rnd.random() < .85 else many(8, 5, 10)
    if kind == 'double':
        if rnd.random() < .3:
            return number(rnd) << 64 | number(rnd)
        return many(2, 11, 52)
    if kind == 'quad':
        v = small(rnd, 15, 112)
        if rnd.random() < .7:
            return v
        return v & (1 << 128) - (1 << rnd.choice([48, 60, 87, 100])) if rnd.random() < .8 else rnd.getrandbits(40) << 64
    if kind == 'bcd':
        n = rnd.choice([31, 31, 16, 7, 3, 1, 0])
        v = sum(rnd.choice([0, 9, rnd.randrange(10)]) << 4 * i for i in range(1, n + 1)) | rnd.choice([12, 13, 15, 11, 10, 14, 12, 13, rnd.randrange(16)])
        return v if rnd.random() < .95 else v ^ rnd.getrandbits(4) << 4 * rnd.randrange(32)
    if kind == 'text':
        if rnd.random() < .5:
            return sum((0x30 | rnd.randrange(10)) << 16 * i for i in range(1, 8)) | rnd.choice([0x2b, 0x2d, 0x2b, 0x2d, 0x30])
        zone = rnd.choice([0x30, 0xf0])
        return sum((zone | rnd.randrange(10)) << 8 * i for i in range(1, 16)) | (rnd.choice([0x30, 0x70]) if zone == 0x30 else rnd.randrange(8, 16) << 4) | rnd.randrange(10)
    if kind == 'few':
        w = rnd.choice([8, 8, 16, 32, 64])
        return sum(rnd.choice([rnd.randrange(128), rnd.randrange(32), rnd.randrange(8)]) << i * w for i in range(128 // w)) & ~(255 << 64) | rnd.randrange(-20, 34) % 256 << 64
    if kind == 'edge':
        w = rnd.choice([8, 16, 32, 64, 128])
        top = (1 << w) - 1
        same = rnd.random() < .3
        v = [rnd.choice([0, 1, top, top >> 1, (top >> 1) + 1, 2, top - 1, rnd.getrandbits(w)]) for i in range(128 // w)]
        return sum((v[0] if same else v[i]) << i * w for i in range(128 // w))
    return rnd.getrandbits(128)


def data(order):
    def fill(rnd, base):
        return b''.join(numbers(k, rnd).to_bytes(16, order) for k in KINDS for _ in range(EACH)) + base[16 * EACH * len(KINDS):]
    return fill


def operands(wide, word):
    """The registers an instruction reads, numbered as in VSX. The last one is the target."""
    op, (t, a, b, c) = word >> 26, (word >> s & 31 for s in (21, 16, 11, 6))
    if op in (4, 63):
        return a + 32, b + 32, (c if op == 4 and word & 32 else t) + 32, t + 32
    if op == 60:
        t, a, b, c = t | (word & 1) << 5, a | (word & 4) << 3, b | (word & 2) << 4, c | (word & 8) << 2
        return a, b, c if word >> 4 & 3 == 3 else t, t
    if op == 61:
        t |= (word & 8) << 2 if word & 3 == 1 else 32
    else:
        t |= 32 if not wide or op == 57 or word >> 1 & 63 in (6, 7, 38, 39) else (word & 1) << 5
    return t, t ^ 32 if wide else t, t, t


def for_vectors(order, wide):
    """Loads three operands before the instruction, and stores the target and VSCR after it."""
    def wrap(name, word, regs, rnd):
        used = {word >> s & 31 for s in (21, 16, 11, 6)}
        free = rnd.sample([i for i in range(3, 32) if i not in used], 6)
        regs = bytearray(regs)
        kinds = [k for k, s in (('quad', 'qp'), ('single', 'sp'), ('double', 'dp'), ('single', 'fp'), ('bcd', 'bcd'), ('bcd', 'bcd'), ('text', 'bcd'), ('few', 'bcd')) if s in name]
        for i, r in enumerate(free):
            k = KINDS.index(rnd.choice(kinds or ['edge', 'random', 'few'])) if rnd.random() < .85 else rnd.randrange(len(KINDS))
            at = IN + 16 * (EACH * k + rnd.randrange(EACH)) if i < 3 else OUT + 64 * i + 16 * rnd.randrange(4)
            struct.pack_into('<Q', regs, 16 * (2 + r), at)
        how = (0x7c000218, 0x7c000318) if wide else (0x7c0000ce, 0x7c0001ce)
        move = lambda store, v, r: how[store] | (v & 31) << 21 | r << 11 | (v >> 5 if wide else 0)
        *read, t = operands(wide, word)
        x = (t + 1 & 31) + 32
        front = [move(0, v, r) for v, r in zip(read, free)]
        behind = [move(1, t, free[3])] + [move(1, t ^ 32, free[4])] * wide + [0x10000604 | (x & 31) << 21, move(1, x, free[5])]
        return tuple(b''.join(w.to_bytes(4, order) for w in ws) for ws in (front, behind)) + (bytes(regs),)
    return 3, 4 if wide else 3, wrap


def tell(a, case):
    code, start, t, o = case
    words = [int.from_bytes(code[i:i + 4], a.order) for i in range(0, 32, 4)]
    at = lambda w: int.from_bytes(start[16 * (2 + (w >> 11 & 31)):][:16], 'little') - IN
    out = [f'      operand  {int.from_bytes(a.base[at(w):at(w) + 16], a.order):032x}' for w in words[:3]]
    for w, n in zip([w for w in words[4:] if w >> 26 == 31], ('target', 'other half', 'vscr') if a.bits == 64 else ('target', 'vscr')):
        p = at(w)
        x, y = (int.from_bytes(bytes((d or {}).get(i, a.base[i]) for i in range(p, p + 16)), a.order) for d in (t[3], o[4]))
        if x != y:
            out += [f'      {n} unicorn {x:032x}', f'      {n} engine  {y:032x}']
    return out


def real(a, name, word):
    """Name of a one-operand instruction that has bits set in its unused field."""
    if name == '?' and word >> 26 == 60:
        for off in (31 << 16, 1, 3 << 21, 3 << 21 | 1, 31 << 16 | 1, 31 << 16 | 3 << 21, 31 << 16 | 3 << 21 | 1):
            for i in C.Cs(*a.cs).disasm_lite((word & ~off).to_bytes(4, a.order), 0, 1):
                return i[2]
    return name


def known_vector(a, name, word, what):
    if not a.vec:
        return False
    name = real(a, name, word)
    if name == '?' and word >> 26 == 4 and word & 63 < 32 and word & 1 and a.bits == 32:
        return True
    if name == '?' and what == 'missing':
        return word >> 26 == 4 and (word & 63 in (50, 58) or word & 0x7ff in TWINS) or word >> 26 == 60 and (word >> 3 & 255 in (27, 91, 123, 219, 251) or word >> 2 & 0x1ff == 180)
    if name == 'xxspltib' and what == 'missing':
        return True
    if what == 'missing':
        return name in ENDS and word >> 16 & 31 > ENDS[name] or name[:5] == 'xsrqp' and word >> 16 & 1 == 0 and word >> 9 & 3 in (1, 2)
    if name[:4] == 'vext' and name[-2:] in ('lx', 'rx') and what == 'registers r':
        return int.from_bytes(a.case[1][16 * (2 + (word >> 16 & 31)):][:1], 'little') & 15 > {'b': 15, 'h': 14, 'w': 12}[name[-3]]
    if name == '?' and word >> 26 == 4 and (word & 0x7ff in NEW or word & 0x7ff == 0x681 or word & 63 == 35):
        return True
    if name[:5] == 'xsrqp' and word >> 16 & 1 == 0 and word >> 9 & 3 == 3 and a.start('fpscr') & 1:
        return True
    if name in ('xscvqpdp', 'xscvqpdpo'):
        return True
    return what == 'memory' and fine(a, name, word)


ENDS = {'vextractuh': 14, 'vextractuw': 12, 'vextractd': 8, 'vinserth': 14, 'vinsertw': 12, 'vinsertd': 8, 'xxextractuw': 12, 'xxinsertw': 12}

NEW = {1665, 1857, 257, 321, 649, 713, 905, 969, 455, 647, 903, 1479, 1671, 1927, 5, 11, 139, 203, 261, 267, 395, 459, 517, 651, 715, 773, 907, 971, 1547, 1675, 1739, 1803, 1931, 1995}

# opcode 4 numbers that no instruction has, or only one of version 3.1; Unicorn ignores one of the 11
# bits and runs the neighbor
TWINS = {3, 9, 13, 15, 67, 69, 73, 75, 77, 79, 129, 131, 141, 143, 193, 195, 207, 257, 259, 262, 265, 269, 271, 321, 323, 325, 326, 329, 331, 333, 335, 385, 387, 390, 393, 397, 399,
         451, 463, 515, 519, 521, 523, 527, 579, 581, 583, 585, 587, 591, 641, 643, 645, 655, 707, 709, 716, 719, 769, 771, 775, 777, 779, 783, 835, 837, 839, 841, 843, 847, 897, 899,
         901, 963, 965, 972, 975, 1029, 1033, 1035, 1037, 1093, 1097, 1099, 1101, 1103, 1157, 1161, 1221, 1225, 1231, 1283, 1285, 1286, 1293, 1347, 1349, 1350, 1357, 1359, 1411, 1413,
         1414, 1472, 1477, 1481, 1485, 1487, 1539, 1543, 1545, 1548, 1607, 1609, 1612, 1615, 1667, 1669, 1673, 1728, 1731, 1733, 1743, 1797, 1799, 1801, 1804, 1861, 1863, 1868, 1929,
         1984}


def cut(v, n, all=128):
    """The elements of n bits, from the top."""
    return [v >> i & (1 << n) - 1 for i in range(all - n, -1, -n)]


def floats(v, n):
    return [struct.unpack('<f' if n == 32 else '<d', x.to_bytes(n // 8, 'little'))[0] for x in cut(v, n)]


def fine(a, name, word):
    """True if the results differ only in ways that were checked and where the engine is right."""
    x, y = targets(a)
    if x == y:
        return True
    if name.startswith('bcd'):
        cr = a.case[4][3][16 * CR6]
        if name in ('bcdadd.', 'bcdsub.') and y in (12, 15) and x == 13:
            return True
        if name in ('bcdtrunc.', 'bcdutrunc.') and operand(a, 0) >> 64 & 0xffff > 31:
            return True
        return cr == 1 or cr & 1 and name == 'bcdcfsq.' or name == 'bcdcpsgn.' and (word >> 21 ^ word >> 11) & 31 == 0
    if name in ('xsmaxcdp', 'xsmincdp', 'xsmaxjdp', 'xsminjdp') and word & 7 != 7:
        return True
    if name in ('vrlwnm', 'vrlwmi'):
        return all(u == e or (v >> 16 | v >> 8) & 32 for u, e, v in zip(cut(x, 32), cut(y, 32), cut(operand(a, 1), 32)))
    if name == 'xscvdpsp' and y & (1 << 64) - 1 == 0:
        x, y = x >> 96 << 96, y >> 96 << 96
    elif name in ('xscvdpsxws', 'xscvdpuxws') and y & (1 << 64) - 1 == 0:
        x, y = (v & 0xffffffff << 64 for v in (x, y))
    elif name in ('xvcvdpsp', 'xvcvsxdsp', 'xvcvuxdsp', 'xvcvdpsxws', 'xvcvdpuxws'):
        x, y = (v & ~(0xffffffff << 64 | 0xffffffff) for v in (x, y))
    elif name.startswith(('xs', 'lxs', 'mtvsr', 'mtfpr', 'mffpr', '?')) and 'qp' not in name and y & (1 << 64) - 1 == 0:
        x, y = (v >> 64 << 64 for v in (x, y))
    if x == y or name == 'xscvspdpn' and x == y | 1 << 115:
        return True
    # with VSCR[NJ] subnormal numbers count as 0, as operands too (Book I 6.6.2)
    if name in VMX_FLOATS and name not in ESTIMATES:
        ops = [operand(a, i) for i in range(3 if word & 32 else 2)][name in ONE:]
        return any(w >> 23 & 255 == 0 and w & 0x7fffff for v in ops for w in cut(v, 32))
    if name in ESTIMATES:
        return estimates(name, operand(a, 1), y)
    if re.match('x[sv]cv(sp|dp)[su]x[wd]s|xscvqp[su][wd]z', name):
        n = 32 if 'xw' in name and name != 'xscvqpswz' else 64
        big = [((1 << b) - (1 << w - 1), (1 << w - 1) - 1) for b, w in ((32, 32), (64, 64), (64, 32))] + [(0, (1 << 32) - 1), (0, (1 << 64) - 1)]
        return all(u == e or (u, e) in big for u, e in zip(cut(x, n), cut(y, n)))
    if name[:4] in ('xsnm', 'xvnm') and a.start('fpscr') & 2:
        n = 128 if 'qp' in name else 32 if name.endswith('sp') else 64
        if n == 32 and name[1] == 's':
            x, y = (narrow(v >> 64) for v in (x, y))
        inf = {32: 0xff << 24, 64: 0x7ff << 53, 128: 0x7fff << 113}[n]
        return all(abs(u - e) < 2 or u + e == 1 << n - 1 | 1 or inf in (u << 1 & (1 << n) - 1, e << 1 & (1 << n) - 1) for u, e in zip(cut(x, n), cut(y, n)))
    return bool(re.match('xsn?m(add|sub)[am]sp', name)) and abs(x - y) == 1 << 93


def estimates(name, b, y):
    """True if the estimates are close enough. Their last digits depend on the processor."""
    f, n = ESTIMATES[name], 32 if name.endswith('fp') or name[:2] == 'xv' and name.endswith('sp') else 64
    flush = name[0] == 'v'
    for v, e in list(zip(floats(b, n), floats(y, n)))[:1 if name[:2] == 'xs' else None]:
        if flush and abs(v) < 2 ** -126:
            v = math.copysign(0., v)
        try:
            want = f(v)
        except OverflowError:
            want = math.inf
        except (ValueError, ZeroDivisionError):
            if not (math.isnan(e) or math.isinf(e) and v == 0):
                return False
            continue
        if math.isnan(want):
            good = math.isnan(e)
        elif flush and abs(want) < 2 ** -126:
            good = e == 0
        else:
            good = e == want or abs(want) >= 2 ** 127.999 and n == 32 and abs(e) > 2 ** 127.9 or abs(e - want) <= max(abs(want) / 4096, 2 ** -1074 if n == 64 else 2 ** -149)
        if not good:
            return False
    return True


def narrow(v):
    return int.from_bytes(struct.pack('<f', struct.unpack('<d', v.to_bytes(8, 'little'))[0]), 'little')


def operand(a, i):
    """The i-th operand of the word. If two operands use the same register, the last load counts."""
    same = [w for w in a.around[:3] if (w ^ a.around[i]) & 0xffe00001 == 0]
    p = int.from_bytes(a.case[1][16 * (2 + (same[-1] >> 11 & 31)):][:8], 'little') - IN
    return int.from_bytes(a.base[p:p + 16], a.order)


VMX_FLOATS = set('vaddfp vsubfp vmaddfp vnmsubfp vmaxfp vminfp vrefp vrsqrtefp vexptefp vlogefp vrfin vrfiz vrfip vrfim vcmpeqfp vcmpgtfp vcmpgefp vcmpbfp vcmpeqfp. vcmpgtfp. vcmpgefp. vcmpbfp.'.split())
ONE = set('vrefp vrsqrtefp vexptefp vlogefp vrfin vrfiz vrfip vrfim'.split())
inverse, root = lambda v: 1 / v, lambda v: 1 / math.sqrt(v)
ESTIMATES = {'vexptefp': lambda v: 2. ** v, 'vlogefp': lambda v: v if v == math.inf else math.log2(v), 'vrefp': inverse, 'vrsqrtefp': root, 'xsredp': inverse, 'xsresp': inverse,
             'xvredp': inverse, 'xvresp': inverse, 'xsrsqrtedp': root, 'xsrsqrtesp': root, 'xvrsqrtedp': root, 'xvrsqrtesp': root}


def targets(a):
    """The first register stored after the last case, in Unicorn and in the engine."""
    _, start, _, t, o = a.case
    p = int.from_bytes(start[16 * (2 + (a.around[4] >> 11 & 31)):][:8], 'little') - IN
    return [int.from_bytes(bytes((d or {}).get(k, a.base[k]) for k in range(p, p + 16)), a.order) for d in (t[3], o[4])]


CR6 = 2 + 32 + 2 + 6


def plain(order, bits):
    """Moves XER by code, since Unicorn does not expose its carry and overflow bits."""
    def wrap(name, word, regs, rnd):
        used = {word >> s & 31 for s in (21, 16, 11, 6)}
        a, b = rnd.sample([i for i in range(3, 32) if i not in used], 2)
        regs = bytearray(regs)
        at = 16 * (2 + a)
        regs[at:at + 16] = xer(rnd, bits).to_bytes(16, 'little')
        return (0x7c0103a6 | a << 21).to_bytes(4, order), (0x7c0102a6 | b << 21).to_bytes(4, order), bytes(regs)
    return wrap


def xer(rnd, bits):
    v = rnd.getrandbits(3) << 29 | rnd.choice([0, 1, 4, 5, 8, 12, 17, 32])
    return v | rnd.getrandbits(2) << 18 if bits == 64 else v


def fpscr(rnd):
    return (rnd.randrange(4) if rnd.random() < .5 else 0)


def number(rnd):
    """Random doubles, half of them representable as singles, and integers."""
    from judge import small
    k = rnd.random()
    if k < .4:
        return small(rnd, 11, 52)
    if k < .9:
        v = small(rnd, 8, 23)
        s, e, m = v >> 31, v >> 23 & 255, v & 0x7fffff
        if e == 0:
            return struct.unpack('<Q', struct.pack('<d', struct.unpack('<f', struct.pack('<I', v))[0]))[0]
        return s << 63 | (2047 if e == 255 else e - 127 + 1023) << 52 | m << 29
    return rnd.choice([rnd.getrandbits(64), rnd.getrandbits(32), rnd.getrandbits(8)])


def decimal(v):
    """True for 31 decimal digits and a sign."""
    return v & 15 > 9 and all(v >> 4 * i & 15 < 10 for i in range(1, 32))


def same(a, name, reg, uc, own):
    if reg == 'memory':
        return False
    if a.vec:
        name = real(a, name, a.around[3])
    if name == '?' and not a.vec:
        word = a.around[len(a.around) > 1]
        if a.bits == 64 and dfp.named(word) not in (None, '?'):
            return reg[0] == 'f' or reg[:2] == 'cr'
    if name == 'addex.' and reg == 'cr0':
        return True
    if name == 'fcmpo' and reg == 'fpscr':
        uc = uc & ~(1 << 16) | own & 1 << 16
    if name[:5] in ('divde', 'divwe'):
        return reg[0] == 'r' and own ^ uc == 1 << 19
    single = name.rstrip('.') in SINGLE or name[:2] == 'xs' and name[-2:] == 'sp'
    if a.vec and (reg[0] == 'f' and reg != 'fpscr' or reg == 'cr6' and name in VMX_FLOATS):
        return fine(a, name, a.around[3])
    if name[:4] in ('xsma', 'xsmi') and name[-3:] in ('cdp', 'jdp') and a.around[3] & 7 != 7:
        return True
    if name in ('bcdcpsgn.', 'bcdctsq.') and (a.around[3] >> 21 ^ a.around[3] >> 11) & 31 == 0:
        return True
    if name == 'xststdcsp' and reg[:2] in ('cr', 'fp') and operand(a, 1) >> 115 & 0xffe == 0xffe and own ^ uc in (1, 1 << 12):
        return True
    if name in ('bcdadd.', 'bcdsub.') and own == 1 and any(not decimal(operand(a, i)) for i in (0, 1)) or name in ('bcdtrunc.', 'bcdutrunc.') and own ^ uc == 1 and operand(a, 0) >> 64 & 0xffff > 31:
        return True
    if a.vec and name == '?' and a.around[3] >> 26 == 4 and a.around[3] & 0x7ff in NEW:
        return True
    if name == 'bcdus.' and own ^ uc == 1 and operand(a, 1) == 0:
        return True
    if name in ('xscmpoqp', 'xscmpuqp', 'xscmpexpqp', 'xscmpodp', 'xscmpudp') or name[:3] == 'bcd' and name != 'bcdsetsgn.' or name == 'bcdsetsgn.' and own == 1:
        if reg[:2] == 'cr' and (own == 1 and (uc & 1 or name == 'bcdsetsgn.') or name in ('bcdus.', 'bcdutrunc.') and own & 4 and uc in (own ^ 12, own ^ 6)):
            return True
        if reg == 'fpscr' and own >> 12 & 15 == 1:
            uc &= ~0xe000
    if reg == 'fpscr' and a.rows:
        return (own ^ uc) & ~0x1ff700 & 0xffffffff & ~(1 << 24) == 0
    if reg == 'fpscr':
        # Unicorn never sets FR (Book I 4.2.2, bit 45)
        if own & 1 << 17:
            own &= ~(1 << 18)
        if name.startswith('fcti'):
            own, uc = own & ~0x1f000, uc & ~0x1f000
        if single and own & 0x10000 and own & 0xc000 and not uc & 0x10000:
            own &= ~0x10000
        if name.startswith('mtfsf'):
            own, uc = own & ~(3 << 17), uc & ~(3 << 17 | 1 << 11)
        if name.startswith(('fnm', 'xsnm')) and a.start('fpscr') & 2 or name.startswith(('fcfids', 'fcfidu')):
            own, uc = own & ~(0x1f000 | 1 << 28), uc & ~(0x1f000 | 1 << 28)
        if own & (1 << 24 | 1 << 20) and ('madd' in name or 'msub' in name) and uc & 1 << 23:
            own |= 1 << 23
        if 'sqrt' in name and own & 1 << 24 and uc & 1 << 9:
            own, uc = own & ~(1 << 24 | 1 << 9), uc & ~(1 << 24 | 1 << 9)
        if name.startswith('xv'):
            own, uc = own & ~(3 << 17 | 0x1f000), uc & ~(3 << 17 | 0x1f000)
            if uc >> 25 & 1 or uc >> 28 & 1 or uc >> 7 & 0xfe:
                own &= uc | ~(1 << 24 | 1 << 26 | 1 << 27)
        if name in ESTIMATES and own >> 26 & 1 and not uc >> 26 & 1:
            own &= ~(1 << 26 | (0 if uc >> 31 else 1 << 31))
        return own & 0xffffffff == uc
    if reg[0] == 'f' and name.startswith('fnm') and a.start('fpscr') & 2:
        d = abs(own - uc)
        return d in (1, 1 << 29) or single and d > 1 << 29 and d & d - 1 == 0 and own >> 52 & 0x7ff < 0x381 or single and {own & ~(1 << 63), uc & ~(1 << 63)} == {0, 0x36a0 << 48} or {own & ~(1 << 63), uc & ~(1 << 63)} == {0x7ff << 52, 0x47efffffe0000000 if single else 0x7fefffffffffffff}
    if reg[0] == 'f' and single and name[1] in 'mn':
        return abs(own - uc) == 1 << 29
    if reg[0] == 'f' and name.startswith('fctiw'):
        return own & 0xffffffff == uc & 0xffffffff
    return False


SINGLE = 'fadds fsubs fmuls fdivs fsqrts fres frsqrtes fmadds fmsubs fnmadds fnmsubs frsp fcfids fcfidus'.split()


def fix(name, regs):
    """Makes the operands of single precision arithmetic valid singles (Book I 4.3.5.1)."""
    if name.rstrip('.') not in SINGLE[:11]:
        return regs
    regs = bytearray(regs)
    for i in range(44, 76):
        v = struct.unpack_from('<Q', regs, 16 * i)[0]
        s, e, m = v >> 63, v >> 52 & 2047, v >> 29 & 0x7fffff
        if e != 2047 and not 897 <= e <= 1150:
            v = (e & 255) << 52 | m << 29 if 0 < e & 255 < 255 else 0
            v += 896 << 52 if v else 0
        struct.pack_into('<Q', regs, 16 * i, s << 63 | v & ((1 << 63) - (1 << 29)))
    return bytes(regs)


MORE31 = {520: 'subfco', 522: 'addco', 552: 'subfo', 616: 'nego', 648: 'subfeo', 650: 'addeo', 712: 'subfzeo', 714: 'addzeo', 744: 'subfmeo', 745: 'mulldo', 746: 'addmeo', 747: 'mullwo', 778: 'addo',
          905: 'divdeuo', 907: 'divweuo', 937: 'divdeo', 939: 'divweo', 969: 'divduo', 971: 'divwuo', 1001: 'divdo', 1003: 'divwo', 170: 'addex', 426: 'addex', 682: 'addex', 938: 'addex',
          886: 'msgsync', 276: 'lqarx', 182: 'stqcx', 512: 'mcrxr', 310: 'eciwx', 438: 'ecowx'}
MORE63 = {32: 'fcmpo', 142: 'fctiwu', 143: 'fctiwuz', 942: 'fctidu', 943: 'fctiduz', 846: 'fcfid', 974: 'fcfidu'}
MORE59 = {846: 'fcfids', 974: 'fcfidus'}
MORE4 = {1025: 'bcdadd.', 1537: 'bcdadd.', 1089: 'bcdsub.', 1601: 'bcdsub.', 1: 'vmul10cuq', 65: 'vmul10ecuq', 513: 'vmul10uq', 577: 'vmul10euq'}


def named(bits, w):
    op, xo = w >> 26, w >> 1 & 0x3ff
    if op == 4:
        return MORE4.get(w & 0x7ff) if bits == 64 else None
    n = {31: MORE31, 59: MORE59, 63: MORE63}.get(op, {}).get(xo)
    return n and n + '.' * (w & 1)


def alone(name):
    """True for instructions that are left out of sequences.

    These are instructions with a known difference, which would affect the following ones, and those
    that end a sequence.
    """
    start = ('stwcx', 'stdcx', 'sthcx', 'stbcx', 'stqcx', 'lq', 'stq', 'lwar', 'ldar', 'lhar', 'lbar', 'wait', 'rfi', 'hrfi', 'sc', 'slb', 'tlb', 'fre', 'fcti', 'fnm', 'frsqrte',
             'divde', 'divwe', 'addex', 'fcmpo', 'fcfid', 'eciwx', 'ecowx', 'xs', 'xv', 'xx', 'dcbz', 'darn', 'evl', 'evs', 'lmw', 'lsw', 'stsw', 'msgs', 'stop', 'nap', 'doze', 'sleep', 'rvwinkle', 'cmpd', 'cmpld', 'icbtls')
    return name == '?' or name.startswith(start) or name[-2:] == 'at' or name[:2] == 'bd' and 'ctr' in name or name.rstrip('.') in ('mr', *SINGLE, 'dozi', *small.OLD.values()) or 'mac' in name or \
        name[:2] in ('mf', 'mt') and name[2:] not in ('cr', 'ocrf', 'crf', 'lr', 'ctr', 'xer')


def known(a, name, word, what):
    bits, op, xo = a.bits, word >> 26, word >> 1 & 0x3ff
    n = word >> 16 & 31 | word >> 6 & 0x3e0
    # unaligned reservations, atomic memory operations and 16-byte accesses raise an alignment
    # interrupt (Book II 4.6, Book I 3.3.4)
    if what.startswith('align') and (name.startswith(('st', 'l')) and (name[-3:] in ('cx.', 'arx') or name[-2:] == 'at') or op in (56, 62)):
        return True
    spr = op == 31 and xo in (339, 371, 467)
    if name == 'mfpvr' and (a.model or a.feat):
        return True
    if op == 31 and xo == 371 and a.bits == 32 and n not in (268, 269):
        return True
    if spr and (what.startswith('ok, not') or n not in a.sprs):
        return True
    if what == 'missing' and (name[:2] == 'bd' and 'ctr' in name or name == 'lmw' or bits == 32 and name in ('cmpd', 'cmpdi', 'cmpld', 'cmpldi') or bits == 64 and name in ('mfsr', 'mtsr', 'mfsrin', 'mtsrin')):
        return True
    if name == '?' and what == 'missing' and (op in (58, 62) and word & 3 == 3 or op in (57, 61) and word & 3 == 0 and word >> 21 & 1):
        return True
    if name in ('?', 'stqcx') and what == 'missing' and op == 31 and word >> 1 & 0x3ff in (150, 182, 214, 694, 726) and not word & 1 or name in ('eciwx', 'ecowx'):
        return True
    if name == '?' and what == 'missing' and bits == 32 and op == 31 and word >> 1 & 0x3ff in (0, 32) and word >> 21 & 1:
        return True
    if name == '?' and what == 'missing' and (op == 17 or op == 63 and word >> 1 & 255 in (3, 35) and (word >> 21 | word >> 11) & 1):
        return True
    if name == '?' and what == 'missing' and op == 19 and (word & 62 == 0 or word >> 1 & 0x3ff == 528 and not word >> 23 & 1):
        return True
    if (name == 'mr' or name[:4] == 'wait' and word >> 21 & 3) and what == 'registers pc,r':
        return True
    if name in ('mtmsr', 'mtmsrd', 'rfi') and what == 'ok, not intr 68':
        return True
    if spr and n in (22, 268, 269, 4, 5, 6, 20, 21):
        return True
    if bits == 32 and name.startswith('mffsc'):
        return True
    if name[0] == 'b' and what == 'fetch, not ok' or name.startswith('st') and what == 'write, not ok' or name == 'dcbz' and what == 'write, not ok':
        return True
    if name.startswith('mtfs') and what.startswith('ok, not'):
        return True
    if name.startswith('fcti') and what in ('registers f', 'registers f,fpscr'):
        return True
    # 1 / 0 sets ZX and gives infinity with the sign of the 0 (Book I 4.6.6.1)
    if name.rstrip('.') in ('fre', 'fres') and 'fpscr' in what:
        return True
    if name in ('stwat', 'stdat', 'lwat', 'ldat') and word >> 11 & 31 in (5, 7, 28) and what in ('memory', 'registers r'):
        return True
    if name == 'icbtls' and what == 'missing' and a.feat & 2 and word >> 1 & 0x3ff == 486:
        return True
    if name == 'tlbrehi' and what == 'registers r':
        return True
    if name.startswith(('slb', 'tlbie')) and what.startswith('ok, not'):
        return True
    return False


def processors():
    P64 = 0x8000000002802000
    return [
        ppc('ppc64-be', 64, msr=P64),
        ppc('ppc64-le', 64, True, msr=P64),
        ppc('ppc64-dfp', 64, msr=P64, decimal=True),
        ppc('ppc64-dfple', 64, True, msr=P64, decimal=True),
        ppc('ppc-be', 32, msr=0x2002000),
        ppc('ppc-le', 32, True, msr=0x2002000),
        ppc('ppc64-vec', 64, msr=P64, vec=True),
        ppc('ppc64-vecle', 64, True, msr=P64, vec=True),
        ppc('ppc-vec', 32, msr=0x2002000, vec=True),
        ppc('ppc-vecle', 32, True, msr=0x2002000, vec=True),
        ppc('ppc-e500', 32, model=P.UC_CPU_PPC32_E500V2_V10, msr=0x2000000, feat=1, unit=4, sprs=SPR_E500),
        ppc('ppc-spe', 32, model=P.UC_CPU_PPC32_E500V2_V10, msr=0x2000000, feat=1, unit=4, sprs=SPR_E500, signal=True),
        ppc('ppc-440', 32, model=P.UC_CPU_PPC32_440EPX, feat=2, unit=3, sprs=SPR_440),
        ppc('ppc-405', 32, model=P.UC_CPU_PPC32_405D4, feat=2, unit=2, sprs=SPR_405),
        ppc('ppc-601', 32, model=P.UC_CPU_PPC32_601_V0, feat=4, sprs=SPR_601),
    ]
