"""Infineon TriCore.

The manual is the "TriCore Architecture Manual", volumes 1 and 2.

Unicorn 2.1.4 always emulates a TC27X, because the call that selects a model has no list for
TriCore. The number is only read before the first use of the processor, so `choose` writes it to its
place in memory.

Unicorn does not report traps but goes through the table at BTV, as a processor does. BTV points to
unmapped memory here, so PC shows the class of a trap and d15 its identification number.
"""
import ctypes, random, struct
import capstone as C
import unicorn as U
from unicorn import tricore_const as T
from arches import Arch
from judge import CODE, DATA, LEN, small, value

# bits of `feat` in crates/core/src/arch/tricore/mod.rs
V13, V131, V16, V161, V162, MMU = (1 << i for i in range(6))
MODELS = {'1796': (0, C.CS_MODE_TRICORE_130, V13), '1797': (1, C.CS_MODE_TRICORE_131, V13 | V131), '27x': (2, C.CS_MODE_TRICORE_161, V13 | V131 | V16 | V161)}
TABLE = 0x20000000
AREAS = 256
place = None
rnd = random.Random(1)


def raw(uc):
    return ctypes.string_at(uc._uch, 4096)


def choose(uc, model):
    global place
    if place is None:
        found = None
        for m in (5, 6, 9):
            x = U.Uc(U.UC_ARCH_MIPS, U.UC_MODE_MIPS32 | U.UC_MODE_BIG_ENDIAN)
            old = raw(x)
            x.ctl_set_cpu_model(m)
            new = raw(x)
            at = {i for i in range(0, 4096, 4) if old[i:i + 4] != new[i:i + 4] and int.from_bytes(new[i:i + 4], 'little') == m}
            found = at if found is None else found & at
        place, = found
    ctypes.memmove(uc._uch.value + place, model.to_bytes(4, 'little'), 4)


def fill(rnd, base):
    """The first 16 KiB are context save areas, each with the address of the next one."""
    b = bytearray(base)
    for i in range(AREAS):
        link = (DATA >> 6) + (i + 1) % AREAS | (rnd.choice([0x500000, 0]) | rnd.getrandbits(8) << 24 | rnd.getrandbits(1) << 23)
        b[i * 64:i * 64 + 4] = struct.pack('<I', link)
    return bytes(b)


def area(rnd):
    return (DATA >> 6) + rnd.randrange(AREAS)


def address(rnd):
    k = rnd.random()
    if k < .75:
        return DATA + LEN // 2 + rnd.randrange(-0x800, 0x800) * (4 if k < .6 else rnd.choice([1, 2, 64]))
    if k < .85:
        return rnd.randrange(1, 0x100) * 2 << 16 | rnd.randrange(0x200)
    return value(rnd, 32)


def second(rnd):
    """A random value for the odd register of a pair, often a length or step and an index."""
    k = rnd.random()
    if k < .5:
        n = rnd.choice([8, 16, 64, 256, 0x400, rnd.randrange(1, 0x400) * 2])
        return n << 16 | rnd.randrange(n) & rnd.choice([~0, ~1, ~3, ~7])
    return rnd.getrandbits(32) if k < .6 else address(rnd)


def psw(rnd):
    v = 0xb80 if rnd.random() < .7 else 0xb80 | rnd.getrandbits(7)
    if rnd.random() < .1:
        v ^= rnd.choice([1 << 7, 1 << 8, 1 << 9, 1 << 10, 1 << 11])
    return v


def bit(rnd):
    return rnd.getrandbits(1)


def top(rnd):
    return rnd.getrandbits(32)


def reg(n):
    return getattr(T, 'UC_TRICORE_REG_' + n.upper())


def registers(numbers='g'):
    r = [('pc', T.UC_TRICORE_REG_PC, 'pc', 32), ('psw', T.UC_TRICORE_REG_PSW, psw, 32)]
    r += [(f'd{i}', reg(f'd{i}'), numbers, 32) for i in range(16)]
    r += [(f'a{i}', reg(f'a{i}'), second if i & 1 else address, 32) for i in range(16)]
    r += [('psw_usb_c', T.UC_TRICORE_REG_PSW_USB_C, bit, 32), ('psw_usb_v', T.UC_TRICORE_REG_PSW_USB_V, bit, 32), ('psw_usb_sv', T.UC_TRICORE_REG_PSW_USB_SV, bit, 32),
          ('psw_usb_av', T.UC_TRICORE_REG_PSW_USB_AV, bit, 32), ('psw_usb_sav', T.UC_TRICORE_REG_PSW_USB_SAV, bit, 32)]
    r += [('fcx', T.UC_TRICORE_REG_FCX, lambda x: 0 if x.random() < .03 else area(x), 32), ('lcx', T.UC_TRICORE_REG_LCX, lambda x: area(x) if x.random() < .9 else 0, 32),
          ('pcxi', T.UC_TRICORE_REG_PCXI, lambda x: 0 if x.random() < .03 else area(x) | x.choice([0x500000, 0]) | x.getrandbits(8) << 24 | x.getrandbits(1) << 23, 32),
          ('icr', T.UC_TRICORE_REG_ICR, lambda x: x.getrandbits(8) | x.getrandbits(1) << 8, 32), ('btv', T.UC_TRICORE_REG_BTV, TABLE, 32),
          ('biv', T.UC_TRICORE_REG_BIV, 0, 32), ('isp', T.UC_TRICORE_REG_ISP, 0x1000, 32), ('syscon', T.UC_TRICORE_REG_SYSCON, 0, 32)]
    return r


def layout(v, ul, pie, pcpn):
    return v >> ul & 1, v >> pcpn & 255


def ended(kind, start, regs):
    """Converts a trap to the names of the engine.

    PC shows its class and d15 its identification number.
    """
    if kind != 'fetch' or len(regs) < 18 * 16:
        return kind
    pc, no = int.from_bytes(regs[:16], 'little'), int.from_bytes(regs[17 * 16:18 * 16], 'little')
    if pc & ~0xe0 != TABLE:
        return kind
    c = pc >> 5 & 7
    if (c, no) in ((2, 1), (2, 2)):
        return 'invalid'
    return {(2, 4): 'align', (1, 1): 'protection'}.get((c, no), f'trap {c << 8 | no}')


def theirs(regs):
    """Moves V, SV, AV and SAV to bit 31, where Unicorn has them."""
    b = bytearray(regs)
    for i, r in enumerate(REGS):
        if r[0] in ('psw_usb_v', 'psw_usb_sv', 'psw_usb_av', 'psw_usb_sav'):
            b[16 * i:16 * i + 4] = struct.pack('<I', b[16 * i] << 31)
    return bytes(b)


REGS = registers()


def processor(name):
    model, cs, feat = MODELS[name]
    a = Arch(f'tricore-{name}', (U.UC_ARCH_TRICORE, U.UC_MODE_LITTLE_ENDIAN), (C.CS_ARCH_TRICORE, cs), 32, REGS, unit=4, nop=bytes(2), mode=4, feat=feat, model=model)
    a.choose, a.data, a.ended, a.theirs = choose, fill, ended, theirs
    md = C.Cs(*a.cs)

    def words(code):
        w = int.from_bytes(code, 'little')
        if w & 0xf03ff000 == 0 and w >> 22 in SYSTEM.get(code[0], ()):
            return SYSTEM[code[0]][w >> 22] + f' {code[0]:02x}', '', 4
        for i in md.disasm_lite(code, CODE, 1):
            return f'{i[2]} {code[0]:02x}', i[3], i[1]

    def same(name, r, uc, own):
        if r == 'psw':
            return not (uc ^ own) & 0x07ffffff
        if r == 'psw_usb_c':
            return bool(uc) == own
        if model < 2 and r == 'pcxi':
            return not (uc ^ own) & ~0x300000
        # Unicorn has the bits of ICR and PCXI at their positions from before 1.6.1
        if model == 2 and r == 'pcxi':
            return not (uc ^ own) & 0xfffff and layout(uc, 22, 23, 24) == layout(own, 20, 21, 22)
        if model == 2 and r == 'icr':
            return True
        if r in ('psw_usb_v', 'psw_usb_sv', 'psw_usb_av', 'psw_usb_sav'):
            return uc >> 31 == own
        return False
    def draw(rnd):
        k = rnd.random()
        if k < .03:
            return struct.pack('<I', 0x0d | rnd.choice(list(SYSTEM[0x0d])) << 22 | rnd.getrandbits(4) << 8)
        if k < .06:
            return struct.pack('<I', rnd.choice([0x4d, 0xcd]) | rnd.choice(CORE) << 12 | rnd.getrandbits(4) << (28 if k < .045 else 8))
        return b'\x2f\0\0\0' if k < .061 else rnd.randbytes(4)
    a.words = draw
    a.reads, a.same, a.apart = words, same, lambda code: rows(a, code)
    a.known = lambda name, w, what: known(a, name, w, what)
    return a


def start(a, n):
    """A register before the instruction: `n` is a data register, or an address register + 16."""
    return int.from_bytes(a.case[1][16 * (n + 2):16 * (n + 2) + 4], 'little')


SYSTEM = {0x0d: dict(zip((0, 3, 4, 5, 6, 7, 8, 9, 12, 13, 14, 15, 18, 19, 20, 21, 22), 'nop fret debug rfm ret rfe svlcx rslcx enable disable restore disable.d dsync isync trapv trapsv wait'.split())),
          0x2f: {0: 'rstv'}}
CORE = [0xfe00, 0xfe04, 0xfe08, 0xfe14, 0xfe18, 0xfe20, 0xfe24, 0xfe28, 0xfe2c, 0xfe38, 0xfe3c]
NOT_THERE = {'wait', 'disable.d', 'ftoq31', 'ftoq31z', 'ftou', 'q31tof', 'cachei.i'}
MEMORY = {'ld', 'st', 'swap', 'ldmst', 'swapmsk', 'cmpswap', 'fcall', 'fcalla', 'fcalli', 'fret', 'ldlcx', 'lducx', 'stlcx', 'stucx'}


def known(a, name, w, what):
    op, first = w & 0xff, name.split()[0]
    s1, s2, s3, d, n = w >> 8 & 15, w >> 12 & 15, w >> 24 & 15, w >> 28, w >> 21 & 7
    fcx = int.from_bytes(a.case[1][16 * 39:16 * 39 + 4], 'little')
    if what.startswith('align, not') and first.split('.')[0] in MEMORY or what.startswith('trap 263, not') or what.startswith('protection, not'):
        return True
    if first == 'syscall' and what.endswith('not ok'):
        return True
    lcx = int.from_bytes(a.case[1][16 * 40:16 * 40 + 4], 'little')
    if ended(a.case[3][0], b'', a.case[3][2]) == ('trap 772' if fcx == 0 else 'trap 769' if fcx == lcx else '') and (what[:4] in ('miss', 'trap', 'alig', 'prot') or first in NOT_THERE):
        return True
    if what.startswith('trap 515, not') and op in (0x49, 0x69, 0x4b, 0xe5, 0x57, 0xd7, 0xd2, 0x23, 0xfb, 0xb7, 0x37):
        return True
    if op in (0x97, 0xd7) and first in ('insert', 'imask'):
        return True
    if what == 'missing' and op in (0x37, 0xb7, 0x57, 0xd7, 0x17, 0x97) and first in ('insert', 'imask', 'extr', 'extr.u'):
        width, pos = w >> 16 & 31, w >> 23 & 31
        if op & 0x7f == 0x57:
            pos = start(a, s3) & 31
        if op & 0x7f == 0x17:
            pos, width = start(a, s3) & 31, start(a, s3 + 1) & 31
        return pos + width > 32 or width == 0 and first[0] == 'e'
    if first == 'dextr' and (w >> 23 & 31 if op == 0x77 else start(a, s3) & 31) == 0:
        return True
    if what == 'missing' and op in (0xb3, 0x83, 0xa3, 0xc3, 0xe3, 0x93, 0x43, 0x63) and w >> 17 & 1:
        return True
    if what == 'missing' and first in ('mfcr', 'mtcr'):
        return True
    if first == 'mfcr' and what == 'registers d' and a.case[3][2][16 * d:16 * d + 4] == a.case[1][16 * d:16 * d + 4]:
        return True
    if op == 0x8c or name == 'ld.bu 09' and what == 'registers d':
        return True
    if what == 'registers a' and first == 'ld.a' and (s1 == s2 or op == 0x29 and s1 == s2 | 1) or first == 'ld.da' and s1 >> 1 == s2 >> 1:
        return True
    if first == 'bisr' and what.startswith('registers icr'):
        return a.case[4][3][16 * 42] == w >> (8 if op == 0xe0 else 12) & 255
    if not a.feat & V131 and what in ('registers psw_usb_v', 'registers psw_usb_sv,psw_usb_v') and (first in ('dvinit.b', 'dvinit.h') or first in ('dvinit.bu', 'dvinit.hu') and start(a, s2) >> 31):
        return True
    if first == 'muls.u' and op == 0x73 and start(a, s1) * start(a, s2) >> 63:
        return True
    # the target is read before a11 is written
    if op == 0x2d and s1 == 11 and what == 'registers pc':
        return True
    if (first == 'updfl' or name == '?' and op == 0x4b and w >> 20 & 0xff == 12) and not a.before:
        return True
    if name == '?' and what == 'missing' and op == 0xc5 and w >> 26 & 3 == 1:
        return True
    if first in ('swap.w', 'ldmst', 'swapmsk.w', 'cmpswap.w') and what == 'missing' and op == 0x69 and w >> 26 & 3 == 2:
        return True
    if op in (0x29, 0xa9, 0x69) and w >> 26 & 3 == 1:
        index, length = start(a, 16 + s2 + 1) & 0xffff, start(a, 16 + s2 + 1) >> 16
        off = (w >> 28 << 6 | w >> 16 & 63) - (w >> 31 << 10)
        if what == 'registers a' and index + off + length < 0:
            return True
        if first in ('ld.w', 'st.w', 'ld.d', 'st.d', 'ld.da', 'st.da') and index + (8 if '.d' in first else 4) > length:
            return True
    if first == 'ret' and what == 'registers psw' and not (psw_of(a, 3) ^ psw_of(a, 4)) & 0x04ffffff:
        return True
    if name == '?' and what == 'missing' and op in (0x46, 0xdc, 0x17, 0x97, 0xd7, 0x57, 0x77, 0x67, 0x45, 0x65, 0x2f, 0x29, 0x69, 0x49, 0xa9, 0xd5):
        return True
    if first == 'trapsv' and what == 'trap 1282, not trap 1281' or (first in ('trapv', 'trapsv', 'rfm') or name == '?' and op == 0x0d) and what == 'registers pc':
        return True
    if not a.feat & V16 and what == 'missing' and (first in ('fcall', 'fcalla', 'fcalli', 'fret') or op in (0x61, 0xe1)):
        return True
    if first.startswith('tlb') and what == 'missing':
        return True
    return False


def rows(a, code):
    """True for instructions that are left out of sequences.

    These are the ones that `known` decides by the word alone, and those that depend on register
    values.
    """
    w = int.from_bytes(code[:4], 'little')
    op, s1, s2, s3, n = w & 0xff, w >> 8 & 15, w >> 12 & 15, w >> 24 & 15, w >> 22 & 63
    if op in (0x09, 0x89, 0x49, 0x19, 0x59, 0x99, 0xb9, 0xc9, 0xb5, 0xf9) and w >> 16 & 3 and rnd.random() < .9 or op in (0x05, 0x85, 0x45, 0x25, 0xa5, 0x65, 0xe5, 0x15) and rnd.random() < .9:
        return True
    return (op in (0x97, 0xd7, 0x17, 0x57, 0x37, 0xb7, 0x77, 0x8c, 0xe0, 0xad, 0x75, 0x46, 0xdc, 0x4d, 0xcd)
            or op in (0xb3, 0x83, 0xa3, 0xc3, 0xe3, 0x93, 0x43, 0x63) and w >> 17 & 1 or op in (0x29, 0xa9, 0x69) or op in (0x49, 0x09, 0xc4) and s1 | 1 == s2 | 1 or op == 0x09 and n == 17
            or op == 0x23 and w >> 16 & 0x40 and (s3 | w >> 28) & 1 or op == 0x33 and n & 8 and (s3 | w >> 28) & 1 or op in (0xd2, 0xfb, 0x4b) or op == 0x73 and w >> 16 & 0xfff == 0x88
            or op == 0x2d and s1 == 11 or op == 0xb3 and w >> 23 & 1 or op == 0x4b and w >> 20 & 0xff in (0x2a, 0x3a, 0x4a, 0x5a)
            or op == 0x0d and n in (5, 15, 20, 21, 22)
            or not a.feat & V16 and (op in (0x61, 0xe1) or op == 0x2d and w >> 18 & 0x3ff == 4 or op == 0 and s2 == 7 or op == 0x0d and n == 3))


def psw_of(a, side):
    r = a.case[side][2 if side == 3 else 3]
    return int.from_bytes(r[16:20], 'little')


FLOATS = {0x4b: dict(zip((0, 4, 5, 12, *range(16, 26)), 'cmp mul div updfl ftoi ftoq31 ftou ftoiz itof q31tof utof ftouz ftoq31z qseed'.split())),
          0x6b: {2: 'add', 3: 'sub', 6: 'madd', 7: 'msub'}}


def float_name(w):
    n = w[2] >> 4
    return FLOATS.get(w[0], {}).get(n if w[0] == 0x6b else n | w[3] << 4 & 255)


def number(rnd):
    k = rnd.random()
    return small(rnd, 8, 23) if k < .9 else rnd.getrandbits(32) if k < .95 else rnd.randrange(-300, 300) & 0xffffffff


def floats(name):
    """Floating point instructions.

    The flags in PSW are only correct if they are moved with MTCR and MFCR. Unicorn always rounds to
    nearest.
    """
    a = processor(name)
    a.name += 'f'
    a.regs = [r if r[0] != 'd14' else (*r[:2], lambda x: 0xb80 | x.getrandbits(6) << 26, 32) if r[0] != 'psw' else (*r[:2], 0xb80, 32) for r in registers(number)]
    # MTCR PSW, D14 and MFCR D15, PSW
    a.before, a.behind, a.extra = struct.pack('<I', 0x0fe04ecd), struct.pack('<I', 0xffe0404d), 2

    def draw(rnd):
        w = rnd.getrandbits(32) & 0xf000ff00
        k = rnd.randrange(18)
        if k < 4:
            return struct.pack('<I', w | 0x6b | (2, 3, 6, 7)[k] << 20 | rnd.getrandbits(4) << 24)
        return struct.pack('<I', w | 0x4b | (0, 4, 5, 12, *range(16, 26))[k - 4] << 20)
    a.words = draw
    a.avoid = lambda w: not float_name(w)
    a.reads = lambda w: (float_name(w), '', 4)

    def same(name, r, uc, own):
        if name == 'updfl' and r == 'd15':
            return not (uc ^ own) & (start(a, a.case[0][5] & 15) >> 8 & 0xfc) << 24
        return r.startswith('psw')
    a.same = same
    a.known = lambda name, w, what: known(a, name, w, what) or name in NOT_THERE or name[-1] == 'z' and not a.feat & V131
    return a


def processors():
    return [processor(n) for n in MODELS] + [floats(n) for n in MODELS]
