"""Motorola 68000 family and ColdFire.

The manuals are the "M68000 Family Programmer's Reference Manual" and the "ColdFire Family
Programmer's Reference Manual".

The model constants of Unicorn 2.1.4 are off by one: UC_CPU_M68K_M5206 selects a 68000,
UC_CPU_M68K_M68000 a 68020 and so on, and M5206 follows the 68060. The numbers used here are those
of the model that is actually selected.
"""
import capstone as C
import unicorn as U
from unicorn import m68k_const as MK
from arches import Arch
import m68k_float
from m68k_float import CURVES, FLOAT

# bits of `feat` in crates/core/src/arch/m68k/mod.rs
(M68, M10, M20, CALLM, NOT60, M40, MSP, FPU, CF_A, CF_AP, CF_B, CF_C, USP) = (1 << i for i in range(13))
EMAC, CF_FPU, M30, M60 = 1 << 14, 1 << 15, 1 << 17, 1 << 18
MODELS = {
    '68000': (0, C.CS_MODE_M68K_000, M68 | NOT60 | USP),
    '68020': (1, C.CS_MODE_M68K_020, M68 | M10 | M20 | CALLM | NOT60 | MSP | FPU | USP),
    '68030': (2, C.CS_MODE_M68K_030, M68 | M10 | M20 | NOT60 | MSP | FPU | USP | M30),
    '68040': (3, C.CS_MODE_M68K_040, M68 | M10 | M20 | NOT60 | M40 | MSP | FPU | USP),
    '68060': (4, C.CS_MODE_M68K_060, M68 | M10 | M20 | M40 | M60 | FPU | USP),
    '5206': (5, C.CS_MODE_M68K_040, CF_A),
    '5208': (6, C.CS_MODE_M68K_040, CF_A | CF_AP | EMAC | USP),
    'cfv4e': (7, C.CS_MODE_M68K_040, CF_A | CF_B | CF_FPU | EMAC | USP),
    'any': (8, C.CS_MODE_M68K_040, CF_A | CF_AP | CF_B | CF_C | CF_FPU | EMAC | USP | M20),
}


def reg(n):
    return getattr(MK, 'UC_M68K_REG_' + n.upper())


def address(rnd):
    from judge import DATA, LEN, value
    k = rnd.random()
    if k < .75:
        return DATA + LEN // 2 + rnd.randrange(-0x400, 0x400) * 16
    if k < .9:
        return DATA + LEN // 2 + rnd.randrange(-0x1000, 0x1000)
    return value(rnd, 32)


def common(cold):
    r = [('pc', reg('pc'), 'pc', 32), ('sr', reg('sr'), lambda rnd: 0x2700 | rnd.getrandbits(5), 16)]
    if not cold:
        r += [('cr_usp', reg('cr_usp'), address, 32), ('cr_msp', reg('cr_msp'), address, 32)]
    r += [('a7', reg('a7'), 'sp', 32)]
    r += [(f'd{i}', reg(f'd{i}'), 'g', 32) for i in range(8)]
    r += [(f'a{i}', reg(f'a{i}'), address, 32) for i in range(7)]
    return r


INTR = {3: 'invalid', 4: 'invalid', 5: 'divide', 6: 'trap 6', 7: 'trap 7', 8: 'protection', 10: 'trap 10', 11: 'trap 11', 32: 'syscall', 55: 'trap 55', 257: 'halt'}
INTR.update({n: f'int {n}' for n in range(33, 48)})


def numbers(rnd, base):
    """Fills the data area. The first 24 KiB hold 80-bit numbers in 96 bits.

    Every following 16 bytes are an address, a number in another format, a small number or
    unchanged.
    """
    from judge import DATA, LEN, small
    base = bytearray(base)
    for i in range(0, 0x6000, 12):
        base[i:i + 12] = extended(rnd)
    for i in range(0x6000, LEN, 16):
        k = rnd.random()
        if k < .25:
            v = b''.join((DATA + LEN // 2 + rnd.randrange(-0x1000, 0x1000) * 4).to_bytes(4, 'big') for _ in range(4))
        elif k < .4:
            v = extended(rnd)
        elif k < .55:
            v = small(rnd, 11, 52).to_bytes(8, 'big') * 2
        elif k < .65:
            v = small(rnd, 8, 23).to_bytes(4, 'big') * 4
        elif k < .75:
            v = rnd.randrange(-15, 40).to_bytes(4, 'big', signed=True) * 4
        else:
            continue
        base[i:i + len(v)] = v
    return bytes(base)


def extended(rnd):
    """A random 80-bit number in 96 bits, mostly with a valid integer bit."""
    from judge import small
    k = rnd.random()
    if k < .3:
        v = small(rnd, 11, 52)
        s, e, m = v >> 63, v >> 52 & 0x7ff, v & (1 << 52) - 1
        if rnd.random() < .5:
            m &= -1 << 29
        e = e - 1023 + 16383 if 0 < e < 0x7ff else 0x7fff if e else 0
        m = m << 11 | (e != 0) << 63
    else:
        v = small(rnd, 15, 63)
        s, e, m = v >> 78, v >> 63 & 0x7fff, v & (1 << 63) - 1
        m |= (e != 0) << 63
        if rnd.random() < .02:
            m ^= 1 << 63
        if e == 0x7fff and rnd.random() < .6:
            m = 1 << 63
    return (s << 95 | e << 80 | m).to_bytes(12, 'big')


def hangs(w, x):
    """STOP, HALT, BKPT and some undefined words never return or end the process."""
    return w in (0x4e72, 0x4ac8) or w >> 3 == 0x4848 >> 3 or w == 0x4e7b and x & 0xfff == 0 or 0xf2a0 <= w < 0xf2c0 or 0xfbc0 <= w


def whole(a, code):
    w, x = code[0] << 8 | code[1], code[2] << 8 | code[3]
    return w >= 0xf000 or hangs(w, x) or a.feat & EMAC and w >> 12 == 10 and w & 0x1c0 != 0x140


def operand(code, at, w, sz):
    """Offset after the extension words of an operand, and whether one has a reserved form."""
    m, r = w >> 3 & 7, w & 7
    if m == 5 or m == 7 and r in (0, 2) or m == 7 and r == 4 and sz < 4:
        return at + 2, False
    if m == 7 and r in (1, 4):
        return at + 4, False
    if m != 6 and (m, r) != (7, 3):
        return at, False
    x = int.from_bytes(code[at:at + 2], 'big')
    if not x & 0x100:
        return at + 2, False
    base, how = x >> 4 & 3, x & 7
    bad = x & 8 or base == 0 or how == 4 or x & 0x40 and how > 4
    return at + 2 + (0, 0, 2, 4)[base] + (0, 0, 2, 4)[how & 3], bool(bad)


def cold_index(a, code):
    """True for an index that ColdFire does not have.

    These are the full extension word, a 16-bit index, and a scale of 8 without an FPU.
    """
    w = int.from_bytes(code[:2], 'big')
    k = w >> 12
    at = 4 if k == 0 and not w & 0x100 else 2
    end = operand(code, at, w, (0, 1, 4, 2)[k] if 1 <= k <= 3 else 4)[0]
    index = lambda m, r: m == 6 or (m, r) == (7, 3)
    bad = lambda x: x & 9 != 8 or x & 6 == 6 and not a.feat & CF_FPU
    return index(w >> 3 & 7, w & 7) and bad(code[at]) or 1 <= k <= 3 and index(w >> 6 & 7, w >> 9 & 7) and bad(code[end])


def reserved(code):
    """True if the instruction has a full extension word that the manual does not define."""
    w = int.from_bytes(code[:2], 'big')
    k = w >> 12
    if 1 <= k <= 3:
        at, bad = operand(code, 2, w, (0, 1, 4, 2)[k])
        return bad or operand(code, at, w >> 3 & 0x38 | w >> 9 & 7, 1)[1]
    at = 2
    if k == 0 and not w & 0x100:
        at = 6 if w >> 6 & 3 == 2 and w >> 9 & 7 not in (4, 7) else 4
    if w & 0xff80 in (0x4c00, 0x4880, 0x4c80) or w & 0xf8c0 == 0xe8c0 or k == 15:
        at = 4
    return operand(code, at, w, 1 << (w >> 6 & 3))[1]


def float_words(code):
    """Name and length of a floating point instruction."""
    w, x = code[0] << 8 | code[1], code[2] << 8 | code[3]
    kind, fmt = w >> 6 & 7, x >> 10 & 7

    def end(at, sz):
        if w & 63 == 60:
            return at + max(sz, 2)
        return operand(code, at, w, 4)[0]
    if kind == 0:
        c = x >> 13
        if c in (0, 2):
            n = FLOAT.get(x & 0x7f)
            if c == 2 and fmt == 7:
                return 'fmovecr', '', 4
            if n:
                return f'f{n}.' + ('r' if c == 0 else 'lsxpwdb'[fmt]), '', 4 if c == 0 else end(4, (4, 4, 12, 12, 2, 8, 1)[fmt])
        if c == 3:
            return 'fmove out.' + 'lsxpwdbq'[fmt], '', end(4, 4)
        if c in (4, 5):
            return 'fmove control ' + ('in', 'out')[c - 4], '', end(4, 4 * fmt.bit_count())
        if c in (6, 7):
            return 'fmovem ' + ('in', 'out')[c - 6], '', end(4, 4)
        return None
    if kind == 1:
        m, r = w >> 3 & 7, w & 7
        return ('fdbcc', '', 6) if m == 1 else ('ftrapcc', '', (6, 8, 4)[r - 2]) if m == 7 and r in (2, 3, 4) else ('fscc', '', end(4, 1))
    if kind in (2, 3):
        return 'fbcc', '', 4 if kind == 2 else 6
    if kind in (4, 5):
        return ('fsave', 'frestore')[kind - 4], '', end(2, 4)
    return None


def words(a, code):
    """Names and lengths of instructions that Capstone gets wrong or lacks, as those of ColdFire."""
    w, x = code[0] << 8 | code[1], code[2] << 8 | code[3]
    if w & 0xfe00 == 0xf200:
        return float_words(code)
    if w & 0xff00 == 0xf400:
        return 'cpushl' if not a.feat & M68 else 'cpush' if w & 0x20 else 'cinv', '', 2
    if w & 0xff00 == 0xfb00 and not a.feat & M68:
        return 'wddata', '', operand(code, 2, w, (1, 2, 4, 4)[w >> 6 & 3])[0]
    if w & 0xffc0 == 0xf600:
        return 'move16', '', 4 if w & 0x38 == 0x20 else 6
    if w & 0xff00 == 0xf500:
        return 'pflush' if w & 0xe0 == 0 else 'ptest', '', 2
    n = w >> 6 & 7
    if w & 0xb1f0 == 0x8100:
        return 'abcd' if w >> 14 & 1 else 'sbcd', '', 2
    if w & 0xf1ff == 0x13c:
        return 'btst', '', 4
    if a.feat & M68:
        return None
    if w & 0xf100 == 0x7100:
        return ('mvs.b', 'mvs.w', 'mvz.b', 'mvz.w')[n & 3], '', operand(code, 2, w, 1 + (n & 1))[0]
    if w & 0xf1c0 == 0xa140:
        return 'mov3q', '', operand(code, 2, w, 4)[0]
    if w >> 12 == 10 and w & 0x100:
        what = {4: 'to ', 6: 'from ', 7: 'movclr '}.get(n, '?') + ('acc', 'acc', 'acc', 'acc', 'macsr', 'accext01', 'mask', 'accext23')[w >> 9 & 7]
        if w & 0xf9f0 == 0xa110:
            what = 'acc to acc'
        return what, '', operand(code, 2, w, 4)[0] if n == 4 and w & 0x30 != 0x10 else 2
    if w >> 12 == 10:
        what = ('msac' if x & 0x100 else 'mac') + ('.l' if x & 0x800 else '.w')
        if w & 0x30:
            return what + ' load', '', operand(code, 4, w, 4)[0]
        return what + (' two' if x & 1 else ''), '', 4
    for k, t in (0xc0, 'bitrev'), (0x2c0, 'byterev'), (0x4c0, 'ff1'), (0x4c80, 'sats'):
        if w & 0xfff8 == k:
            return t, '', 2
    return None


def digits(a, w):
    """True if the operands of ABCD, SBCD or NBCD are decimal numbers."""
    code, start, base, *_ = a.case
    names = [r[0] for r in a.regs]
    reg = lambda n: int.from_bytes(start[16 * names.index(n):][:4], 'little')

    def byte(n):
        if w & 0x38 == 0:
            return reg(f'd{n}') & 255
        at = reg(f'a{n}') - (1 if mode == 4 else 0)
        return base[at + (int.from_bytes(code[2:4], 'big') if mode == 5 else 0) & 0xffff]
    mode = w >> 3 & 7
    if w >> 12 == 4:
        both = [byte(w & 7)] if mode < 6 else [255]
    else:
        mode = 4 if mode else 0
        both = [byte(w & 7), byte(w >> 9 & 7)] if w & 7 != w >> 9 & 7 or not mode else [255]
    return all(d < 10 for v in both for d in divmod(v, 16))


def has_operand(a, w):
    """True if the manual allows this kind of operand for the instruction.

    Covers only the instructions for which Unicorn accepts more.
    """
    k, n, m, r = w >> 12, w >> 6 & 7, w >> 3 & 7, w & 7
    alterable = m != 1 and (m < 7 or r < 2)
    control = m in (2, 5, 6) or m == 7 and r < 4
    if not a.feat & M68:
        if k in (8, 9, 12, 13) and n in (0, 1, 4, 5) or w & 0xffc0 == 0x4ac0 and not a.feat & CF_B:
            return False
        if k in (8, 9, 11, 12, 13) and n in (4, 5, 6) and m < 2:
            return n == 6 and m == 0 and k in (9, 11, 13)
        if k == 0:
            if w & 0xff80 == 0xc00 and not a.feat & CF_B:
                return False
            return w & 0xfff8 in (0xc0, 0x2c0, 0x4c0) or alterable and w & 0x138 != 0x108
        if w & 0xfdc0 == 0x44c0:
            return m == 0 or m == 7 and r == 4
        if k == 10:
            return not w & 0x100 or (alterable or m == 1 if n == 5 else m < 2 or m == 7 and r == 4 or w & 0x3c == 0x10 and w < 0xa800)
        if k == 14:
            return m == 0
    # the 68060 leaves MOVEP and CMP2 to software
    if k == 0 and (w & 0x138 == 0x108 or w & 0x9c0 == 0xc0 and a.feat & M60):
        return a.feat & NOT60
    if k == 0 and not a.feat & M20 and w & 0x1c0 == 0xc0:
        return False
    if k == 0 and not a.feat & M10 and w & 0xf00 == 0xe00:
        return False
    if k == 4 and n == 7:
        return control or m == 0 and w >> 9 & 7 == 4 and a.feat & (M20 | CF_A)
    if k == 4 and n in (4, 6):
        return m != 1 and (n == 6 or a.feat & M20)
    if k == 4:
        what = w >> 6 & 0x3f
        if what in (0x21, 0x3a, 0x3b):
            return control
        if what in (0x13, 0x1b, 0x30, 0x31):
            return m != 1
        if what in (0x28, 0x29, 0x2a):
            return m != 1 and (a.feat & (M20 | CF_A) or alterable) or a.feat & (M20 | CF_A) and what > 0x28
        if what == 0xb and not a.feat & (M10 | CF_A):
            return False
        return alterable
    if k == 0:
        if (w & 0x100 or w >> 9 & 7 == 4) and n & 3 == 0:
            return m != 1 and (m < 7 or r < (5 if w & 0x100 else 4))
        return alterable
    if k in (1, 2, 3):
        to, at = w >> 6 & 7, w >> 9 & 7
        return not (to == 7 and at > 1 or k == 1 and (to == 1 or m == 1))
    if k in (8, 9, 12, 13) and n in (4, 5, 6):
        return alterable and m
    if k in (8, 9, 11, 12, 13) and n not in (3, 7) and m == 1:
        return k in (9, 11, 13) and n in (1, 2)
    if k in (8, 12) and n in (3, 7):
        return m != 1
    if k == 11 and n in (4, 5, 6):
        return alterable or m == 1
    if k == 5 and n & 3 != 3:
        return alterable or m == 1 and n & 3
    if k == 5:
        return alterable
    if k == 14:
        return alterable and m or w & 0x800
    return True


def known(a, name, w, what):
    if w == 0x4e73:
        return True
    if w & 0xf0f8 == 0x50f8 and w & 7 in (2, 3, 4):
        return True
    if what.startswith('align, not') and (name in ('fbcc', 'fdbcc') or w >> 12 == 6 or w & 0xf0f8 == 0x50c8 or w & 0xff80 == 0x4e80 or w in (0x4e74, 0x4e75, 0x4e77)):
        return True
    if (w & 0xff00 == 0xf400 or w & 0xffb8 == 0xf588) and what == 'ok, not trap 11':
        return True
    if w & 0xf1f0 in (0x8140, 0x8180) and a.feat & M20:
        return True
    if a.before[:1] == b'\xa9' and mac_known(a, name, w, what) or a.before[:1] == b'\xf2' and float_known(a, name, w, what):
        return True
    if (what == 'missing' or what.startswith('trap 10')) and (reserved(a.case[0]) if a.feat & M20 else not a.feat & M68 and cold_index(a, a.case[0])):
        return True
    if w & 0xf9f8 == 0xd0 and what == 'registers a':
        return True
    # the postincrement applies to the stack pointer from before the new SR
    if w == 0x46df and what == 'registers a':
        return True
    if w & 0xb130 == 0x9100 and w & 8 and 7 in (w & 7, w >> 9 & 7) and w >> 6 & 3 == 0 or w & 0xb1f8 == 0x8108 and 7 in (w & 7, w >> 9 & 7) or w in (0x4827, 0x481f, 0xadf, 0xae7):
        return True
    if not a.feat & MSP and (w in (0x7c, 0x27c, 0xa7c) or w & 0xffc0 == 0x46c0) and what == 'registers a':
        return True
    if w & 0xfcc0 == 0xe0c0 and bool(w & 8) != bool(w & 0x200):
        return True
    if w & 0xffc0 == 0xe1c0 and what == 'registers sr':
        return True
    if w & 0xf1f0 == 0x8100 and a.case[0][2:4] != a.behind[:2] or w & 0xf1ff == 0x13c and a.case[0][4:6] != a.behind[:2]:
        return True
    if what == 'missing' and not has_operand(a, w):
        return True
    # 32-bit multiplications and divisions of ColdFire take no index and no absolute address
    if what == 'missing' and not a.feat & M68 and w & 0xff80 == 0x4c00 and w >> 3 & 7 > 5:
        return True
    if w & 0xf100 == 0xa000 and w & 0x38 not in (0, 8, 16, 24, 32, 40) or what.startswith('trap 10') and not has_operand(a, w):
        return True
    x = int.from_bytes(a.case[0][2:4], 'big')
    if what == 'registers sr' and (w & 0xf0f8 == 0x50c8 and 2 < x < 2 + len(a.behind) or w >> 12 == 6 and (0 < w & 0xff < len(a.behind) or w & 0xff == 0 and 2 < x < 2 + len(a.behind))):
        return True
    if what == 'missing' and (w & 0xf9c0 == 0xc0 and x & 0x7ff or w & 0xff00 == 0xe00 and x & 0x7ff or w & 0xf9c0 == 0x8c0 and x & 0xfe38
                              or w & 0xf8c0 == 0xe8c0 and x & (0xf000 if w >> 8 & 7 in (0, 2, 4, 6) else 0x8000)):
        return True
    # MOVES of the address register that its operand changes is undefined; real processors store the
    # changed value
    if w & 0xff00 == 0xe00 and w >> 3 & 7 in (3, 4) and x >> 12 == 8 | w & 7 and what in ('memory', 'registers a'):
        return True
    if w & 0xf180 == 0x7180 and what == 'registers d':
        return True
    if (w & 0xb1f0 == 0x8100 or w & 0xffc0 == 0x4800) and not digits(a, w):
        return True
    return False


def rows(a, code):
    """True for instructions that are left out of sequences.

    These are the ones that `known` decides by the word alone, and those that depend on register
    values.
    """
    w = code[0] << 8 | code[1]
    k = w >> 12
    byte = w >> 6 & 3 == 0
    return (not has_operand(a, w) or (reserved(code) if a.feat & M20 else not a.feat & M68 and cold_index(a, code))
            or w & 0xf0f8 == 0x50f8 and w & 7 > 1 or w & 0xf1f0 in (0x8140, 0x8180, 0x8100, 0xc100) or w & 0xf9c0 == 0xc0
            or w & 0xffc0 in (0x4800, 0x46c0, 0x40c0) or w in (0x7c, 0x27c, 0xa7c) or w & 0xf8c0 == 0xe0c0 or w & 0xf180 == 0x7180
            or k == 6 and (code[1] & 1 if code[1] not in (0, 255) else code[3 if code[1] == 0 else 5] & 1)
            or w & 0xf0f8 == 0x50c8 and code[3] & 1 or w & 0xff80 == 0x4e80 or w in (0x4e74, 0x4e75)
            or k in (9, 13) and byte and w & 0x130 == 0x100 and w & 8 or w & 0xff00 in (0xa00, 0xc00, 0xe00) and byte)


def same(a, name, reg, uc, own):
    if a.before[:1] == b'\xf2' and reg == 'd7':
        right = m68k_float.check(a, not a.feat & M68)
        if right is not None:
            return right
    if a.before[:1] == b'\xf2' and reg[0] == 'd' and (reg == 'd7' or name == 'fmove control out') and not (uc ^ own) & 0x0f000000 and (name[:4] in ('fmod', 'frem') or not uc & 0xf0ffffff):
        return True
    if a.before[:1] == b'\xf2' and reg == 'd7' and name.startswith('fmove out') and own & 0x0f000000 == at_start(a, 'd6') & 0x0f000000:
        return True
    if a.theirs and (reg == 'd7' or name == 'from macsr') and uc ^ own == 0x40 and not own & 0x20:
        return True
    if reg == 'sr' and not a.feat & M68:
        return True
    if reg == 'sr' and uc & (0xf71f if a.feat & MSP else 0xf71f if a.feat & M20 else 0xa71f if a.feat & M68 else 0xb71f) == own:
        return True
    if reg == 'd7' and not a.feat & M68 and name == 'move.w' and uc & 0xffffb71f == own:
        return True
    # Unicorn's flags are only up to date behind an instruction that reads them
    if reg != 'sr' or uc >> 5 != own >> 5:
        return False
    code, end = a.case[0], a.case[3][2]
    at = code.rfind(a.behind)
    return at < 0 or not at + len(a.behind) <= int.from_bytes(end[:4], 'little') - 0x10000 <= 32


def alone(name):
    return name in ('?', 'rte', 'stop', 'bkpt')


def processor(name, more=''):
    model, cs, feat = MODELS[name]
    return Arch(f'm68k-{name}{more}', (U.UC_ARCH_M68K, U.UC_MODE_BIG_ENDIAN), (C.CS_ARCH_M68K, cs | C.CS_MODE_BIG_ENDIAN), 32,
                common(not feat & M68), unit=10, nop=bytes.fromhex('4e71'), mode=5, feat=feat, model=model, intr=INTR, alone=alone, order='big')


def mac(n):
    """The MAC unit. All of its state that a case can change is moved through data registers."""
    a = processor(n, 'mac')
    a.regs = [r if r[0] not in ('d3', 'd7') else (*r[:2], mask if r[0] == 'd3' else mode, 32) for r in a.regs]
    names = [r[0] for r in a.regs]
    at = 16 * names.index('d7')

    def theirs(regs):
        """Inverts the bit for unsigned numbers, which Unicorn has the wrong way round."""
        return regs if regs[at] & 0x20 else regs[:at] + bytes([regs[at] ^ 0x40]) + regs[at + 1:]
    a.theirs = theirs
    # D7 to MACSR, D3 to MASK, D6 and D5 to ACC0 and ACC1, D4 to ACCext01, and back with ACC2 and
    # ACC3
    a.before, a.behind, a.extra = bytes.fromhex('a907ad03a106a305ab04'), bytes.fromhex('ab84a186a385a582a783a987'), 11
    a.avoid = lambda code: code[0] >> 4 != 10 or code[0] & 1 and code[1] & 0xc0 == 0x40 or takes_d7(code)
    return a


def takes_d7(code):
    """True if the instruction uses D7, which holds MACSR and differs in Unicorn, see `theirs`."""
    w, x = code[0] << 8 | code[1], code[2] << 8 | code[3]
    if w & 0x100:
        return w & 0x1ff == 0x107
    return 7 in ((w >> 9 & 7 | w >> 3 & 8, w & 15) if w & 0x30 == 0 else (x >> 12, x & 15))


def fpu(n):
    """The FPU. Its registers are loaded from memory and stored there, and FPSR is moved to D7."""
    from judge import DATA, LEN
    a = processor(n, 'f')
    how = {
        'd7': lambda rnd: rnd.choice([0, 0, 0x10, 0x20, 0x30]) | (rnd.choice([0, 0, 0, 0x40, 0x80]) if a.feat & M68 else rnd.choice([0, 0, 0x40])) | (rnd.random() < .05) * rnd.getrandbits(8) << 8,
        'd6': lambda rnd: rnd.getrandbits(4) << 24 if rnd.random() < .5 else rnd.choice([0, 1, 2, 4, 8]) << 24,
        'a5': lambda rnd: DATA + rnd.randrange(0x6000 // 12 - 8) * 12,
        'a6': lambda rnd: DATA + LEN // 2 + rnd.randrange(-0x400, 0x400) * 16,
    }
    a.unit = 12
    a.regs = [(*r[:2], how.get(r[0], r[2]), r[3]) for r in a.regs]
    # FMOVEM (A5),FP0-FP7; D7 to FPCR, D6 to FPSR; and back with FMOVEM FP0-FP7,-(A6); FPSR to D7
    a.before = bytes.fromhex('f215d0fff2079000f2068800')
    a.behind = bytes.fromhex('f226e0ff' if a.feat & M68 else 'f216f0ff') + bytes.fromhex('f207a800')
    a.extra = 5

    def avoid(code):
        w = code[0] << 8 | code[1]
        long = w & 0x38 == 0x30 or w & 0x3f == 0x3b
        return w >> 12 != 15 or hangs(w, 0) or w & 0xfe00 == 0xf000 or w & 0xffc0 == 0xf200 and long and code[4] & 1 or w & 0xffff == 0xf23c and code[2] >> 2 in (0x12, 0x13, 0x1a, 0x1b)

    def draw(rnd):
        w = bytearray(rnd.randbytes(12))
        w[0] = 0xf2 if rnd.random() < .97 else 0xf0 | w[0] & 15
        k = rnd.random()
        if w[0] == 0xf2 and k < .8:
            w[1] &= 0x3f
            w[2] = (w[2] & 0x1f) | (0x40 if k < .5 else 0)
            w[3] = w[3] & 0x80 | rnd.choice(list(FLOAT if a.feat & M68 or rnd.random() < .05 else m68k_float.COLD))
        return bytes(w)
    a.avoid, a.words = avoid, draw
    if not a.feat & M68:
        a.data = doubles
    return a


def doubles(rnd, base):
    """Like `numbers`, but with 64-bit numbers at the start."""
    from judge import small
    return b''.join(small(rnd, 11, 52).to_bytes(8, 'big') for _ in range(0x6000 // 8)) + numbers(rnd, base)[0x6000:]


def at_start(a, name):
    i = [r[0] for r in a.regs].index(name)
    return int.from_bytes(a.case[1][16 * i:16 * i + 16], 'little')


def fp_of(a, answer, i):
    """FPi as stored by the code after the case: sign, exponent, mantissa."""
    regs, changes = (answer[2], answer[3]) if len(answer) == 4 else (answer[3], answer[4])
    from judge import DATA
    at = int.from_bytes(regs[16 * [r[0] for r in a.regs].index('a6'):][:4], 'little') - DATA + 12 * i
    b = bytes((changes or {}).get(at + k, a.case[2][at + k] if 0 <= at + k < len(a.case[2]) else 0) for k in range(12))
    return b[0] >> 7, (b[0] & 0x7f) << 8 | b[1], int.from_bytes(b[4:], 'big')


def last_places(x, y):
    """Distance of two numbers in units of the last place, or None."""
    if x[0] != y[0] or 0x7fff in (x[1], y[1]) or 0 in (x[1], y[1]):
        return 0 if x == y else None
    return abs((x[1] << 63) + (x[2] & (1 << 63) - 1) - (y[1] << 63) - (y[2] & (1 << 63) - 1))


def movem_right(w, x):
    """True for a valid FMOVEM. The register list is reversed only for predecrement addressing."""
    if w & 0x38 == (0x18 if x & 0x2000 else 0x20) or not x & 0x2000 and w & 0x3f > 59 or x & 0x2000 and w & 0x3f > 57:
        return False
    return (x & 0x1000 == 0) == (w & 0x38 == 0x20) and not x & 0x700 and (not x & 0x800 or not x & 0x8f)


def cold_has(w, x):
    """True if the FPU of ColdFire has the instruction.

    It lacks functions beyond arithmetic, 80-bit numbers, indexed and absolute operands, moves of
    several control registers at once, FScc, FDBcc and FTRAPcc.
    """
    kind, c, fmt, m, r = w >> 6 & 7, x >> 13, x >> 10 & 7, w >> 3 & 7, w & 7
    near = m in (2, 3, 4, 5) or m == 7 and r == 2
    if kind:
        return kind != 1
    if c in (0, 2):
        return x & 0x7f in m68k_float.COLD and (c == 0 or fmt in (0, 1, 4, 5, 6) and (near or m == 0 and fmt != 5))
    if c == 3:
        return fmt in (0, 1, 4, 5, 6) and (m in (2, 3, 4, 5) or m == 0 and fmt != 5)
    if c in (4, 5):
        return fmt.bit_count() == 1 and (m == 0 or m == 1 and fmt == 1 or near and (c == 4 or m != 7))
    return c > 5 and m in (2, 5) + (7,) * (c == 6 and r == 2) and x & 0x1f00 == 0x1000


def float_has(w, x):
    """True if the 68881 has the operands of the instruction.

    Results only go to alterable operands, FPCR and FPSR not to address registers, and several
    control registers only to memory.
    """
    c, fmt, m, r = x >> 13, x >> 10 & 7, w >> 3 & 7, w & 7
    if w >> 6 & 7 or c not in (3, 4, 5):
        return True
    if c == 3 and (m == 1 or fmt in (2, 3, 5, 7) and m == 0 or m == 7 and r > 1):
        return False
    if c > 3 and (fmt == 0 or m == 1 and fmt != 1 or fmt.bit_count() > 1 and (m < 2 or m == 7 and r > 3)):
        return False
    return c == 4 or m < 7 and (m != 1 or c == 5) or r < 2


def float_known(a, name, w, what):
    code, start, base, t, o = a.case
    x = code[len(a.before) + 2] << 8 | code[len(a.before) + 3]
    if m68k_float.check(a, not a.feat & M68):
        return True
    if not a.feat & M68 and (name == 'wddata' and (what == 'missing' or 'not protection' in what) or w & 0xffc0 == 0xf2c0 and what.endswith('not trap 11')):
        return True
    if not a.feat & M68 and name in ('fsave', 'frestore'):
        return True
    if what.startswith('trap 11, not') and (x & 0x7f > 63 and x >> 13 in (0, 2) and not a.feat & M40 or not float_has(w, x) if a.feat & M68 else not cold_has(w, x)):
        return True
    if what == 'missing' and (a.feat & M68 and not a.feat & M40 and x >> 13 in (2, 3) and x >> 10 & 7 in (3, 7) or name == 'ptest'):
        return True
    # conditions from 16 on raise an exception for unordered operands
    if name in ('fbcc', 'fscc', 'fdbcc', 'ftrapcc') and what.startswith('trap 48, not'):
        fpcr, fpsr = m68k_float.reg(a, 'd7'), m68k_float.reg(a, 'd6')
        return (w if name == 'fbcc' else x) & 16 != 0 and fpcr & 0x8000 != 0 and fpsr & 0x1000000 != 0
    if name == 'ftrapcc' and what.startswith('trap 7, not'):
        return True
    if x & 0x7f == 8 and what == 'ok, not trap 11':
        return True
    if name == 'fmovecr' and (what == 'registers d' or w & 63):
        return True
    if name == 'move16' and x & 0x8fff != 0x8000:
        return True
    if what.startswith('trap 11, not') and x >> 13 == 2 and x & 0x7f not in FLOAT:
        return True
    if name in ('fscc', 'fdbcc', 'ftrapcc') and x > 31 or name[:6] == 'fmovem' and what.startswith('trap 11, not') and not movem_right(w, x) or name in ('cinv', 'cpush') and what == 'missing':
        return True
    m, r = w >> 3 & 7, w & 7
    if name in ('fsave', 'frestore') and operand(code[len(a.before):], 2, w, 4)[1]:
        return True
    if name == 'pflush' and w < 0xf520 and what == 'ok, not trap 11':
        return True
    if name == 'frestore' and what == 'registers a' and m == 3:
        i = 16 * [n[0] for n in a.regs].index(f'a{r}')
        return int.from_bytes(a.case[4][3][i:i + 4], 'little') - int.from_bytes(a.case[1][i:i + 4], 'little') != 4
    if name == 'frestore' and (what in ('registers d', 'memory', 'trap 14, not ok') or m in (0, 1, 4) or m == 7 and r > 3):
        return True
    if name == 'fsave' and (m in (0, 1, 3) or m == 7 and r > 1):
        return True
    if name == 'fmove out.q' and what.startswith('trap 55, not') or what == 'trap 11, not trap 55':
        return True
    if a.feat & M68 and x & 0x7f in CURVES and x >> 13 in (0, 2) and what == 'memory':
        far = [last_places(fp_of(a, t, i), fp_of(a, o, i)) for i in range(8)]
        return None not in far and sum(1 for f in far if f) <= (2 if x & 0x78 == 0x30 else 1) and max(far) <= 4
    return False


def mac_known(a, name, w, what):
    """Errors of Unicorn 2.1.4 in the MAC unit, compared with the pseudocode of the manual.

    - MSAC adds instead of subtracting.
    - Signed 32-bit numbers are treated as unsigned, and signed products are reported as too large too
      often.
    - The product of two fractions is not doubled, and the limits for reading signed numbers and
      fractions are wrong.
    - Calculations continue when an accumulator is already at its limit.
    - MASK is applied even if bit 5 is clear, and (An)+ with MASK masks the wrong address.
    - Instructions for two accumulators are missing, or found where a register number is meant.
    - With a load, some of the bits 7 to 4 are taken for the number of Rx.

    This leaves unsigned numbers, and moves without a limit, to compare.
    """
    code, start, *_ = a.case
    s, more = start[16 * [r[0] for r in a.regs].index('d7'):][:2]
    x = code[12] << 8 | code[13]
    if name[:3] in ('mac', 'msa') and (s & 0x60 != 0x40 or x & 0x100 or 'two' in name or s & 0x80 and more & 15):
        return True
    if 'load' in name and (not x & 0x20 or w & 0x38 == 0x18 or x >> 12 != x >> 4 & 14 or x & 0xc0 == 0x40 or a.feat & CF_C and x & 3):
        return True
    return name.startswith(('to macsr', 'acc to')) or s & 0x80 and s & 0x60 != 0x40


def mode(rnd):
    """A random MACSR, often for unsigned numbers."""
    return rnd.choice([0x40, 0x50, 0xc0, 0xd0, 0x40, 0x50, 0xc0, 0xd0, 0, 0x10, 0x20, 0x30, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xe0]) | rnd.getrandbits(4) << 8 | rnd.getrandbits(4)


def mask(rnd):
    return rnd.choice([0xffffffff, 0xffff, 0xfff0, rnd.getrandbits(32)])


def processors():
    r = [mac(n) for n in ('5208', 'cfv4e', 'any')] + [fpu(n) for n in ('68020', '68030', '68040', '68060', 'cfv4e', 'any')]
    for n in MODELS:
        a = processor(n)
        a.avoid, a.extra = lambda code, a=a: whole(a, code), 1
        # AND #$1f,CCR and MOVE SR,D7
        a.behind = bytes.fromhex('023c001f' if a.feat & M68 else '40c7')
        r.append(a)
    for a in r:
        a.data = a.data or numbers
        a.reads = lambda code, a=a: words(a, code)
        a.same = lambda *x, a=a: same(a, *x)
        a.apart = lambda code, a=a: rows(a, code)
        a.known = lambda name, word, what, a=a: known(a, name, word >> 8 * max(4, a.unit) - 16, what)
    return r
