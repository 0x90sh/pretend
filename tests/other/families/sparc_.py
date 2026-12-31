"""SPARC.

The manuals are "The SPARC Architecture Manual", Version 8 and Version 9, and "UltraSPARC
Architecture 2005" for VIS and the window registers.

Unicorn exposes only the general registers and the program counter, and starts without floating
point and without the privilege to enable it. Its state is therefore read and written directly in
the memory of this process. The offsets were found by running instructions and observing what
changes, and apply to version 2.1.4. `SparcSide` checks the most important ones at the start.
"""
import ctypes, os, struct
import capstone as C
import unicorn as U
from unicorn import sparc_const as S
from arches import Arch

CODE = 0x10000
# offsets in the saved context of Unicorn, for 32 and 64 bits
OLD = dict(size=0xb00, word=4, pc=0x28, npc=0x2c, y=0x30, op=0x40, icc=0x48, fsr=0x4c, f=0x50, cwp=0xd0, wim=0xd4, tbr=0xd8, s=0xdc, ps=0xe0, et=0xe4, level=0xe8, ef=0xf0, window=0xf8, way=0xa61)
NEW = dict(size=0x20c0, word=8, pc=0x48, npc=0x50, y=0x58, op=0x78, icc=0x88, fsr=0x90, f=0x98, cwp=0x198, tba=0x1a0, pil=0x1a8, window=0x1b8, way=0x1b39, xcc=0x1c40, asi=0x1c44,
           pstate=0x1c48, tl=0x1c4c, cansave=0x1c54, canrestore=0x1c58, otherwin=0x1c5c, wstate=0x1c60, cleanwin=0x1c64, trap=0x1b40, fprs=0x1f68, gsr=0x1f90)


def op3(o, rd, rs1, imm):
    return 2 << 30 | rd << 25 | o << 19 | rs1 << 14 | 1 << 13 | imm & 0x1fff


class SparcSide:
    """Replaces `judge.Side` and accesses the state of Unicorn in memory."""

    def __init__(self, a):
        import judge
        self.judge, self.a = judge, a
        self.new = a.bits == 64
        self.p = p = NEW if self.new else OLD
        os.environ['UC_IGNORE_REG_BREAK'] = '1'
        self.uc = uc = U.Uc(U.UC_ARCH_SPARC, (U.UC_MODE_SPARC64 if self.new else U.UC_MODE_SPARC32) | U.UC_MODE_BIG_ENDIAN)
        uc.ctl_set_cpu_model(a.model)
        uc.mem_map(judge.CODE, 0x4000)
        uc.mem_map(judge.DATA, judge.LEN, 3)
        uc.mem_map(0x7ffe0000, 0x2000)
        uc.mem_write(0x7ffe0000, struct.pack('>II', op3(0x28 if self.new else 0x29, 1, 2 if self.new else 0, 0), 1 << 24))
        self.at = self.find()
        self.intr = None

        def hit(uc, n, _):
            self.intr = n
            uc.emu_stop()
        uc.hook_add(U.UC_HOOK_INTR, hit)
        self.mem = (ctypes.c_char * judge.LEN)()
        state = bytearray(ctypes.string_at(self.at, p['size']))
        put = lambda k, v, n=4: state.__setitem__(slice(p[k], p[k] + n), v.to_bytes(n, 'little'))
        kernel = a.mode & 4
        put('op', 1)
        if self.new:
            put('pstate', 0x14 if kernel else 0x12)
            put('fprs', 4)
            put('cleanwin', 7)
        else:
            put('s', kernel >> 2)
            put('ps', kernel >> 2)
            put('et', 0 if kernel else 1)
            put('ef', 1)
        self.fresh = bytes(state)
        w = p['word']
        self.where = {}
        for i in range(32):
            self.where['goli'[i // 8] + str(i % 8)] = (i * w if i < 8 else p['window'] + (i - 8) * w, w)
        for k in ('pc', 'npc'):
            self.where[k] = (p[k], w)
        for k in ('y', 'wim', 'tbr', 'asi', 'fprs', 'cansave', 'canrestore', 'otherwin', 'cleanwin', 'wstate', 'tl', 'pil', 'pstate'):
            if k in p:
                self.where[k] = (p[k], 4)
        for k in ('gsr', 'tba'):
            if k in p:
                self.where[k] = (p[k], 8)
        for i in range(32 if self.new else 16):
            self.where[f'd{2 * i}'] = (p['f'] + 8 * i, 8)

    def find(self):
        """Locates the state, which begins with the global registers. Copies of it are ignored."""
        w, uc = self.p['word'], self.uc
        marks = [0x5a17c0de ^ i * 0x01010101 for i in range(1, 8)]
        for i, v in enumerate(marks):
            uc.reg_write(S.UC_SPARC_REG_G1 + i, v)
        pat, found = b''.join(v.to_bytes(w, 'little') for v in marks), []
        for line in open('/proc/self/maps'):
            f = line.split()
            a, b = (int(x, 16) for x in f[0].split('-'))
            if 'rw' not in f[1] or len(f) > 5 and f[5].startswith('[v') or b - a > 1 << 28:
                continue
            d = ctypes.string_at(a, b - a)
            i = d.find(pat)
            while i >= 0:
                found.append(a + i - w)
                i = d.find(pat, i + 1)
        live = []
        for a in found:
            old = ctypes.string_at(a + w, w)
            ctypes.memmove(a + w, (0x2222).to_bytes(w, 'little'), w)
            if uc.reg_read(S.UC_SPARC_REG_G1) == 0x2222:
                live.append(a)
            ctypes.memmove(a + w, old, w)
        assert len(live) == 1, 'the state of Unicorn was not found, only version 2.1.4 is supported'
        return live[0]

    def data(self, base):
        self.base = base
        self.uc.mem_write(self.judge.DATA, base)

    def run(self, code, regs, count, thumb):
        uc, h, p, lib = self.uc, self.uc._uch, self.p, self.judge.uclib
        state = bytearray(self.fresh)
        new = self.new
        for i, r in enumerate(self.a.regs):
            v = int.from_bytes(regs[16 * i:16 * i + 16], 'little')
            n = r[0]
            if n in self.where:
                at, w = self.where[n]
                state[at:at + w] = (v & (1 << 8 * w) - 1).to_bytes(w, 'little')
            elif n in ('ccr', 'icc'):
                state[p['icc']:p['icc'] + 4] = ((v & 15) << 20).to_bytes(4, 'little')
                if new:
                    state[p['xcc']:p['xcc'] + 4] = ((v >> 4) << 20).to_bytes(4, 'little')
            elif n == 'fsr':
                state[p['fsr']:p['fsr'] + p['word']] = v.to_bytes(p['word'], 'little')
                state[p['way']] = [0, 3, 2, 1][v >> 30 & 3]
        ctypes.memmove(self.at, bytes(state), p['size'])
        self.intr = None
        lib.uc_mem_write(h, ctypes.c_uint64(CODE), code, ctypes.c_size_t(len(code)))
        uc.ctl_flush_tb()
        e = lib.uc_emu_start(h, ctypes.c_uint64(CODE), ctypes.c_uint64(0xfffffff0), ctypes.c_uint64(0), ctypes.c_size_t(count))
        kind = 'intr' if self.intr is not None else self.judge.ERRORS.get(e, f'error {e}')
        intr = self.intr
        s = ctypes.string_at(self.at, p['size'])
        out = bytearray()
        if kind in ('ok', 'fetch'):
            word = lambda k, n=4: int.from_bytes(s[p[k]:p[k] + n], 'little')
            for n, *_ in self.a.regs:
                if n in self.where:
                    at, w = self.where[n]
                    if n[0] in 'oli' and n[1:].isdigit():
                        at = self.windowed(s, n, at, word('cwp'))
                    v = int.from_bytes(s[at:at + w], 'little')
                elif n in ('ccr', 'icc'):
                    v = self.codes(s, word('op'))
                elif n == 'fsr':
                    v = word('fsr', p['word'])
                elif n == 'cwp':
                    v = 7 - word('cwp') if new else word('cwp')
                elif n in ('tpc', 'tnpc', 'tstate', 'tt'):
                    at = p['trap'] + 0x20 * word('tl') + 8 * ('tpc', 'tnpc', 'tstate', 'tt').index(n)
                    v = int.from_bytes(s[at:at + (4 if n == 'tt' else 8)], 'little')
                elif n == 'psr':
                    v = 4 << 24 | word('cwp') | self.codes(s, word('op')) << 20 | word('ef') << 12 | word('level') << 8 | word('s') << 7 | word('ps') << 6 | word('et') << 5
                else:
                    v = 0
                out += v.to_bytes(16, 'little')
        lib.uc_mem_read(h, ctypes.c_uint64(self.judge.DATA), self.mem, ctypes.c_size_t(self.judge.LEN))
        now, diff = self.mem.raw, None
        if now != self.base:
            diff = {i: now[i] for q in range(0, self.judge.LEN, 256) if now[q:q + 256] != self.base[q:q + 256] for i in range(q, q + 256) if now[i] != self.base[i]}
            uc.mem_write(self.judge.DATA, self.base)
        return kind, intr, bytes(out), diff

    def windowed(self, s, n, at, cwp):
        """Offset of a register in the current window.

        The eight windows form a ring, and the in registers of the last one are stored separately.
        """
        w = self.p['word']
        return at + cwp * 16 * w

    def codes(self, s, op):
        """Returns the condition codes.

        Unicorn calculates them only when they are used, so this runs an instruction that reads
        them.
        """
        p = self.p
        if op != 1:
            if not self.new:
                ctypes.memmove(self.at + p['s'], (1).to_bytes(4, 'little'), 4)
            self.uc.emu_start(0x7ffe0000, 0xfffffff0, 0, 1)
            v = int.from_bytes(ctypes.string_at(self.at + p['word'], p['word']), 'little')
            return v if self.new else v >> 20 & 15
        v = int.from_bytes(s[p['icc']:p['icc'] + 4], 'little') >> 20 & 15
        return v | (int.from_bytes(s[p['xcc']:p['xcc'] + 4], 'little') >> 20 & 15) << 4 if self.new else v


VIS = {0: 'edge8', 1: 'edge8n', 2: 'edge8l', 3: 'edge8ln', 4: 'edge16', 5: 'edge16n', 6: 'edge16l', 7: 'edge16ln', 8: 'edge32', 9: 'edge32n', 10: 'edge32l', 11: 'edge32ln',
       0x10: 'array8', 0x12: 'array16', 0x14: 'array32', 0x18: 'alignaddr', 0x19: 'bmask', 0x1a: 'alignaddrl', 0x20: 'fcmple16', 0x22: 'fcmpne16', 0x24: 'fcmple32', 0x26: 'fcmpne32',
       0x28: 'fcmpgt16', 0x2a: 'fcmpeq16', 0x2c: 'fcmpgt32', 0x2e: 'fcmpeq32', 0x31: 'fmul8x16', 0x33: 'fmul8x16au', 0x35: 'fmul8x16al', 0x36: 'fmul8sux16', 0x37: 'fmul8ulx16',
       0x38: 'fmuld8sux16', 0x39: 'fmuld8ulx16', 0x3a: 'fpack32', 0x3b: 'fpack16', 0x3d: 'fpackfix', 0x3e: 'pdist', 0x48: 'faligndata', 0x4b: 'fpmerge', 0x4c: 'bshuffle', 0x4d: 'fexpand'}
MEM = {0: 'ld', 1: 'ldub', 2: 'lduh', 3: 'ldd', 4: 'st', 5: 'stb', 6: 'sth', 7: 'std', 8: 'ldsw', 9: 'ldsb', 10: 'ldsh', 11: 'ldx', 13: 'ldstub', 14: 'stx', 15: 'swap', 0x20: 'ldf', 0x23: 'lddf', 0x24: 'stf', 0x27: 'stdf', 0x10: 'lduwa', 0x11: 'lduba', 0x12: 'lduha', 0x13: 'ldda', 0x14: 'stwa', 0x15: 'stba', 0x16: 'stha', 0x17: 'stda', 0x18: 'ldswa', 0x19: 'ldsba', 0x1a: 'ldsha', 0x1b: 'ldxa',
       0x1d: 'ldstuba', 0x1e: 'stxa', 0x1f: 'swapa', 0x22: 'ldqf', 0x26: 'stqf', 0x2d: 'prefetch', 0x30: 'ldfa', 0x32: 'ldqfa', 0x33: 'lddfa', 0x34: 'stfa', 0x36: 'stqfa', 0x37: 'stdfa',
       0x3c: 'casa', 0x3d: 'prefetcha', 0x3e: 'casxa', 0x21: 'ldfsr', 0x25: 'stfsr'}
OPS = {0x20: 'taddcc', 0x21: 'tsubcc', 0x22: 'taddcctv', 0x23: 'tsubcctv', 0x24: 'mulscc', 0x28: 'rdasr', 0x29: 'rdpsr', 0x2a: 'rdpr', 0x2b: 'flushw', 0x30: 'wrasr', 0x31: 'saved', 0x32: 'wrpr',
       0x33: 'wrtbr', 0x39: 'return', 0x3a: 'trap', 0x3b: 'flush', 0x3e: 'done', 0x18: 'addxcc', 0x1c: 'subxcc', 0x08: 'addx', 0x0c: 'subx', 0x2e: 'popc',
       0x1a: 'umulcc', 0x1b: 'smulcc', 0x1e: 'udivcc', 0x1f: 'sdivcc'}
OLD_OPS = {0x2a: 'rdwim', 0x2b: 'rdtbr', 0x31: 'wrpsr', 0x32: 'wrwim', 0x39: 'rett', 0x3e: 'umac', 0x3f: 'smac'}

FP = {1, 5, 9, 0x29, 0x2a, 0x2b, 0x41, 0x42, 0x43, 0x45, 0x46, 0x47, 0x49, 0x4a, 0x4b, 0x4d, 0x4e, 0x4f, 0x69, 0x6e, 0xc4, 0xc6, 0xc7, 0xc8, 0xc9, 0xcb, 0xcc, 0xcd, 0xce, 0xd1, 0xd2, 0xd3}
FP_NEW = FP | {2, 3, 6, 7, 10, 11, 0x81, 0x82, 0x83, 0x84, 0x88, 0x8c}
COMPARE = {0x51, 0x52, 0x53, 0x55, 0x56, 0x57}
MOVES = {cc << 6 | t for cc in (0, 1, 2, 3, 4, 6) for t in (1, 2, 3)} | {c << 5 | t for c in (1, 2, 3, 5, 6, 7) for t in (5, 6, 7)}
QUAD = {0x2b, 0x43, 0x47, 0x4b, 0x4f, 0x6e, 0x83, 0x8c, 0xc7, 0xcb, 0xcc, 0xcd, 0xce, 0xd3}
QUAD_COMPARE = {0x53, 0x57}
# ASIs that every V9 processor has, or that UltraSPARC adds for programs
SPACES = {4, 0xc, 0x10, 0x11, 0x18, 0x19, 0x80, 0x81, 0x82, 0x83, 0x88, 0x89, 0x8a, 0x8b, 0xc0, 0xc8, 0xd0, 0xd1, 0xd2, 0xd3, 0xd8, 0xd9, 0xda, 0xdb, 0xe0, 0xe1, 0xe2, 0xe3, 0xea, 0xeb, 0xf0, 0xf1, 0xf8, 0xf9}
PLAIN = {4, 0xc, 0x10, 0x11, 0x18, 0x19, 0x80, 0x81, 0x88, 0x89}
TWIN = {0x24, 0x2c, 0x26, 0x2e, 0x27, 0x2f, 0xe2, 0xe3, 0xea, 0xeb}
LATER = {2: {9, 0xd, 0x2c, 0x2d, 0x2e, 0x2f, 0x36, 0x37}, 3: {8, 11, 14, 0x18, 0x1b, 0x1e, 0x22, 0x26, 0x2d, 0x32, 0x36, 0x3d, 0x3e}}


class Named:
    """Names from the opcode fields, and those of Capstone for the rest.

    Instructions that no model has get no name.
    """

    def __init__(self, new):
        self.new = new
        self.cs = C.Cs(C.CS_ARCH_SPARC, C.CS_MODE_BIG_ENDIAN | (C.CS_MODE_V9 if new else 0))

    def name(self, w):
        n = self.full(w)
        k, o, rd = w >> 30, w >> 19 & 63, w >> 25 & 31
        if self.new and (k == 2 and (o in (0x19, 0x1d) or o == 0x2e and w >> 14 & 31 or o == 0x35 and w >> 5 & 511 in COMPARE and rd > 3 or o == 0x3a and (rd > 15 or w & 0x800) or
                                     o == 0x2f and w >> 10 & 3 == 0) or k == 3 and o in (0x21, 0x25) and rd > 1 or k == 0 and w >> 22 & 7 == 3 and w >> 28 & 1):
            return ''
        return '' if n and self.different(n, w) else n

    def different(self, n, w):
        if n.startswith(('fp0.', 'fp1.')) and int(n[4:], 16) in QUAD | QUAD_COMPARE:
            return True
        if self.new:
            asi, base = w >> 5 & 255, n.split('.')[0]
            if base in ALTERNATE and '.r' not in n:
                return base in ('ldqfa', 'stqfa') or asi not in PLAIN and not (base in ('lddfa', 'stdfa') and asi in SPACES or base in ('ldda', 'stda') and asi in TWIN)
            return base in WRONG or n in WRONG or base in ('ldqf', 'stqf', 'flushw', 'rdasr4', 'rdasr22', 'rdasr23', 'rdasr24', 'rdasr25') or n[2:4] == '1.' and int(n[4:], 16) & 0x13 == 3 or n in ('fp0.3', 'fp0.7', 'fp0.b')
        return n in ('umac', 'smac', 'rdpsr', 'wrtbr') or n.startswith('rdasr') and n != 'rdasr0' or n in ALTERNATE and w >> 5 & 255 not in (10, 11)

    def full(self, w):
        k, o = w >> 30, w >> 19 & 63
        f = w >> 5 & 511
        if not self.new and (k == 0 and w >> 22 & 7 not in (2, 4, 6) or k > 1 and o in LATER[k]):
            return ''
        if k == 3 and o in MEM:
            n = MEM[o]
            if self.new and (o & 0x10) and o not in (0x2d, 0x3d):
                n += '.r' if w >> 13 & 1 else f'.{w >> 5 & 255:x}' if w >> 5 & 255 in SPACES else '.low' if w >> 5 & 255 < 0x80 else '.high'
            return n
        if k == 2:
            if o == 0x36 and self.new:
                if 0x50 <= f < 0x58 or 0x60 <= f < 0x80:
                    return f'vis.{f:x}'
                return VIS.get(f, '')
            if o in (0x34, 0x35):
                good = f in COMPARE or self.new and f in MOVES if o & 1 else f in (FP_NEW if self.new else FP)
                return f'fp{o & 1}.{f:x}' if good else ''
            if not self.new and o in OLD_OPS:
                return OLD_OPS[o]
            if o in (0x28, 0x2a):
                return OPS[o] + str(w >> 14 & 31)
            if o in (0x30, 0x32):
                return OPS[o] + str(w >> 25 & 31)
            return OPS.get(o)
        return None

    def disasm_lite(self, code, at, count=0):
        for i in range(0, len(code) - 3, 4):
            if count and i // 4 >= count:
                break
            w = int.from_bytes(code[i:i + 4], 'big')
            n, t = self.name(w), None
            if n == '':
                return
            for _, _, m, s in self.cs.disasm_lite(code[i:i + 4], at + i, 1):
                n, t = n or m, f'{m} {s}'
            if n is None:
                return
            yield at + i, 4, n, t or f'{w >> 30} op3 {w >> 19 & 63:x} rd {w >> 25 & 31} rs1 {w >> 14 & 31} ' + (f'{w & 0x1fff:x}' if w >> 13 & 1 else f'rs2 {w & 31} ({w >> 5 & 255:x})')


def double(rnd):
    from judge import small, vector
    k = rnd.random()
    if k < .55:
        return small(rnd, 11, 52)
    if k < .85:
        return small(rnd, 8, 23) << 32 | small(rnd, 8, 23)
    return vector(rnd, 64)


def fsr(new):
    def f(rnd):
        v = rnd.getrandbits(2) << 30 | (rnd.getrandbits(5) << 23 if rnd.random() < .1 else 0) | rnd.getrandbits(2) << 10 | rnd.getrandbits(5) << 5 | rnd.choice([0, 0x4000, 0x8001, 31, 4])
        return v | rnd.getrandbits(6) << 32 if new else v | 4 << 17
    return f


def gsr(rnd):
    return rnd.getrandbits(32) << 32 | rnd.getrandbits(8)


def sparc(name, bits, model, mode=0, feat=0, slot=False):
    new, kernel = bits == 64, mode & 4
    r = [] if new else [('psr', 0, 0x40010c0 if kernel else 0x4001020, 32)]
    r += [('cwp', 0, 7 if new else 0, 5), ('pc', 0, 'pc', bits), ('npc', 0, (lambda rnd: rnd.randrange(0x4000, 0x7000) * 4) if slot else CODE + 4, bits)]
    r += [(n + str(i), 0, 'g', bits) for n in 'goli' for i in range(n == 'g', 8)]
    r += [('y', 0, lambda rnd: rnd.choice([0, 0, rnd.getrandbits(3), rnd.getrandbits(32), 0xffffffff]), 32), ('fsr', 0, fsr(new), 38 if new else 32)]
    r += [(f'd{2 * i}', 0, double, 64) for i in range(32 if new else 16)]
    if new:
        r += [('ccr', 0, lambda rnd: rnd.getrandbits(8), 8), ('asi', 0, lambda rnd: rnd.choice([0x80, 0x80, 0x88, 0x81, 0x89, 0xf0, 0xd0, 0xd2, 0xd8, 0xe2, rnd.getrandbits(8)]), 8)]
        r += [('gsr', 0, gsr, 64), ('fprs', 0, 7, 3), ('canrestore', 0, lambda rnd: rnd.randrange(0 if kernel else 1, 7 if kernel else 6), 3), ('cansave', 0, 0, 3), ('otherwin', 0, 0, 3)]
        r += [('cleanwin', 0, 7, 3)]
        if kernel:
            r += [('wstate', 0, lambda rnd: rnd.getrandbits(6), 6), ('tl', 0, lambda rnd: rnd.randrange(1, 5), 3), ('pil', 0, lambda rnd: rnd.getrandbits(4), 4), ('tba', 0, lambda rnd: rnd.getrandbits(49) << 15, 64)]
            r += [('tpc', 0, 0, 64), ('tnpc', 0, 0, 64), ('tstate', 0, 0, 64), ('tt', 0, 0, 9), ('pstate', 0, 0x14, 12)]
    else:
        r += [('icc', 0, lambda rnd: rnd.getrandbits(4), 4), ('wim', 0, lambda rnd: 1 << (rnd.randrange(8) if kernel else rnd.randrange(3, 7)), 8)]
        if kernel:
            r += [('tbr', 0, lambda rnd: rnd.getrandbits(20) << 12, 32)]
    intr = {i: f'trap {i}' for i in range(512)}
    intr |= {16: 'invalid', 40: 'divide', 52: 'align', 53: 'align', 54: 'align', 56: 'align', 57: 'align'} if new else {2: 'invalid', 7: 'align', 42: 'divide'}
    at = {x[0]: i for i, x in enumerate(r)}

    def fix(n, regs):
        if not new:
            return regs
        regs = bytearray(regs)
        regs[16 * at['cansave']] = 6 - regs[16 * at['canrestore']]
        return bytes(regs)

    def same(n, reg, uc, own):
        if reg == 'fprs':
            return (uc ^ own) & 4 == 0
        if reg == 'gsr':
            return (uc ^ own) & 0xffffffff0e0000ff == 0
        if reg in PLACES:
            v = uc & PLACES[reg]
            return own == v or reg == 'tl' and own == min(v, 5)
        if reg == 'pstate':
            return (uc ^ own) & 0xf1f == 0
        if reg == 'npc' and uc == 1:
            return True
        # a negative NaN converts to the lowest number (V9, B.5), in Unicorn to the highest; which of
        # two NaNs is propagated follows V9, B.2.2, in Unicorn the x87
        if reg[0] == 'd' and n.startswith('fp0.') and int(n[4:], 16) in TWO:
            return nan(uc, 64) and nan(own, 64) if int(n[4:], 16) in (0x42, 0x46, 0x4a, 0x4e, 0x69) else all(a == b or nan(a, 32) and nan(b, 32) for a, b in halves(uc, own))
        if n in ('fp0.81', 'fp0.82'):
            return (uc, own) == ((1 << 63) - 1, 1 << 63)
        return n in ('fp0.d1', 'fp0.d2') and all(a == b or (a, b) == (0x7fffffff, 0x80000000) for a, b in halves(uc, own))

    return Arch(name, None, Named(new), bits, r, nop=bytes.fromhex('01000000'), mode=1 | mode, feat=feat, model=model, intr=intr, known=known(new), order='big', fix=fix, same=same, alone=alone, side=SparcSide)


def nan(v, bits):
    e, m = (0x7f800000, 0x7fffffff) if bits == 32 else (0x7ff << 52, (1 << 63) - 1)
    return v & m > e


def halves(uc, own):
    return [(uc >> 32, own >> 32), (uc & 0xffffffff, own & 0xffffffff)]


def alone(name):
    base, _, space = name.partition('.')
    return name == '?' or base in ALTERNATE and space not in ('', '80', '81', '88', '89')


def known(new):
    names = Named(new)

    def old(name, word, what):
        name = names.full(word) or name
        rd, rs1, asi = word >> 25 & 31, word >> 14 & 31, word >> 5 & 255
        f = word >> 5 & 511
        # Unicorn has no quad precision and raises the trap with which a system would emulate it;
        # here it is calculated directly
        if name.startswith('fp') and f in (QUAD_COMPARE if name[2] == '1' else QUAD):
            return True
        if word >> 30 == 3 and word >> 19 & 63 in (0x22, 0x26) and what == 'missing':
            return True
        if name.startswith('rdasr') and name != 'rdasr0' and what.startswith('registers'):
            return True
        # TBR.tt is read-only (V8, 4.2)
        if name == 'wrtbr' and what == 'registers tbr':
            return True
        if name in ('lddf', 'stdf') and what.startswith('align'):
            return True
        if name == 'fp0.c9' and what in ('registers fsr', 'trap 8, not ok'):
            return True
        # with its trap enabled, underflow covers every tiny result, even an exact one (V8, 4.4)
        if name.startswith('fp0') and what == 'trap 8, not ok':
            return True
        if name == 'stfsr' and what == 'registers fsr':
            return True
        if name == 'rdpsr':
            return True
        if name in ALTERNATE and asi not in (10, 11):
            return True
        return False

    def f(name, word, what):
        rd, rs1, asi, f = word >> 25 & 31, word >> 14 & 31, word >> 5 & 255, word >> 5 & 511
        k, o, imm = word >> 30, word >> 19 & 63, word >> 13 & 1
        if what == 'missing' and (k == 2 and (o in (0x19, 0x1d) or o == 0x2e and rs1 or o == 0x35 and f in COMPARE and rd > 3 or o == 0x3a and (rd > 15 or word & 0x800)) or k == 3 and o in (0x21, 0x25) and rd > 1):
            return True
        if k == 2 and (o == 0x2f and word >> 10 & 3 == 0 or o == 0x35 and f & 0x19f in (5, 6, 7)) and what == 'missing' or k == 0 and word >> 22 & 7 == 3 and word >> 28 & 1:
            return True
        name = names.full(word) or name
        base = name.split('.')[0]
        if name.startswith(('fp0.', 'fp1.')) and (f in QUAD_COMPARE or f & 3 == 3 if name[2] == '1' else f in QUAD | {3, 7, 11}) or base in ('ldqf', 'stqf', 'ldqfa', 'stqfa'):
            return True
        if name == 'fp0.c9' and what in ('registers fsr', 'trap 33, not ok') or name.startswith('fp0.') and what == 'trap 33, not ok':
            return True
        if name == 'stfsr' and what == 'registers fsr':
            return True
        if name in ('rdasr22', 'rdasr23', 'rdasr25') and what == 'trap 17, not ok':
            return True
        if name in ('rdasr4', 'rdasr24') and what.startswith('registers'):
            return True
        # wrong in Unicorn, `sparc64-exact` compares them with the manual instead
        if (base in WRONG or name in WRONG) and what.startswith('registers'):
            return True
        if name in ('rdpr26', 'wrpr26', 'rdpr31', 'wrpr16'):
            return True
        if name in ('rdpr4', 'wrasr15'):
            return True
        if name == 'flushw' and 'trap 128' in what:
            return True
        if what in ('read, not ok', 'write, not ok'):
            return True
        if base in ('lddf', 'stdf', 'lddfa', 'stdfa') and what.startswith('align'):
            return True
        if base in ALTERNATE:
            if what == 'ok, not trap 104':
                return True
            if what == 'align, not trap 55':
                return True
            if what in ('read, not trap 104', 'write, not trap 104', 'trap 48, not read', 'trap 48, not write'):
                return True
            if what.startswith('missing') and not imm and asi < 0x80:
                return True
            if base == 'stda' and (imm or asi in TWIN) and what in ('memory', 'ok, not align', 'write, not align'):
                return True
            if base in ('lddfa', 'stdfa') and what == 'missing' and rd & 15 > 1:
                return True
            if what in ('trap 48, not ok', 'trap 48, not trap 50', 'trap 48, not trap 104', 'align, not trap 50', 'align, not ok', 'trap 48, not trap 63', 'align, not trap 63', 'trap 48, not trap 55') and (imm or asi not in (0x80, 0x81, 0x88, 0x89)):
                return True
        return False
    return f if new else old


PLACES = {'tpc': ~3, 'tnpc': ~3, 'tstate': (1 << 40) - 1, 'tt': 0x1ff, 'tba': ~0x7fff, 'tl': 7, 'pil': 15, 'cansave': 7, 'canrestore': 7, 'cleanwin': 7, 'otherwin': 7, 'wstate': 63}
WRONG = {'vis.54', 'vis.55', 'vis.56', 'array8', 'array16', 'array32', 'bshuffle', 'fcmpgt16', 'fcmpgt32', 'fcmple16', 'fcmple32', 'fexpand', 'fpmerge', 'fmul8x16', 'fmul8x16au', 'fmul8x16al', 'fmul8ulx16', 'fmuld8sux16', 'fmuld8ulx16'}
WRONG |= {n for n in VIS.values() if n.startswith('edge')}

TWO = {0x41, 0x42, 0x45, 0x46, 0x49, 0x4a, 0x4d, 0x4e, 0x69}
ALTERNATE = {n for k, n in MEM.items() if k & 0x10}


def processors():
    return [sparc('sparc', 32, 0, 4), sparc('sparc-slot', 32, 0, 4, slot=True), sparc('sparc64-slot', 64, 5, slot=True), sparc('sparc-user', 32, 0), sparc('sparc-leon', 32, 12, 4), sparc('sparc64', 64, 5), sparc('sparc64-kernel', 64, 5, 4), sparc('sparc64-niagara', 64, 15, 4, 1)]
