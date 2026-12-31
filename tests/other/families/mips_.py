"""MIPS.

The manuals are "MIPS Architecture For Programmers", volumes I to IV, Release 5 and 6.

Unicorn exposes only some of the registers. The others (HI and LO of all accumulators, the control
registers of floating point, DSP and MSA, and the vector registers) are read from and written to the
saved context. Their offsets were found by experiment and apply to version 2.1.4.

Unicorn runs a jump and its delay slot as one step, so both sides run one more instruction than
requested, a NOP.
"""
import ctypes
import capstone as C
import unicorn as U
from unicorn import mips_const as M
from arches import Arch

# offsets in the saved context of Unicorn, for 32 and 64 bits
PLACES = {32: dict(hi=172, lo=188, word=4, dsp=220, local=252, msa=256, f=592, fcsr=1120, round=1105, flush=1108, mround=261, mflush=264),
          64: dict(hi=304, lo=336, word=8, dsp=400, local=456, msa=464, f=864, fcsr=1392, round=1377, flush=1380, mround=469, mflush=472)}
ROUND = [0, 3, 2, 1]


def side(a):
    from judge import CODE, DATA, ERRORS, LEN, Side, uclib

    class MipsSide(Side):
        def __init__(self, a):
            whole, a.regs = a.regs, [r for r in a.regs if isinstance(r[1], int)]
            super().__init__(a)
            a.regs = whole
            self.where = PLACES[a.bits]
            self.api = [i for i, r in enumerate(whole) if isinstance(r[1], int)]
            self.own = [(i, r[1][0], r[1][1]) for i, r in enumerate(whole) if not isinstance(r[1], int)]
            self.name = {r[0]: i for i, r in enumerate(whole)}
            self.work = self.uc.context_save()
            self.size = self.work.size
            self.all = (ctypes.c_char * (16 * len(whole)))()

        def run(self, code, regs, count, thumb):
            uc, h = self.uc, self.uc._uch
            self.intr = None
            at = ctypes.cast(self.work.context, ctypes.c_void_p).value
            ctypes.memmove(at, ctypes.cast(self.fresh.context, ctypes.c_void_p).value, self.size)
            for i, place, n in self.own:
                ctypes.memmove(at + place, regs[16 * i:16 * i + n], n)
            v = int.from_bytes(regs[16 * self.name['fcsr']:][:4], 'little') if 'fcsr' in self.name else 0
            ctypes.memmove(at + self.where['round'], bytes([ROUND[v & 3]]), 1)
            ctypes.memmove(at + self.where['flush'], bytes([v >> 24 & 1]), 1)
            if 'msacsr' in self.name:
                v = int.from_bytes(regs[16 * self.name['msacsr']:][:4], 'little')
                ctypes.memmove(at + self.where['mround'], bytes([ROUND[v & 3]]), 1)
                ctypes.memmove(at + self.where['mflush'], bytes([v >> 24 & 1] * 2), 2)
            uc.context_restore(self.work)
            uclib.uc_mem_write(h, ctypes.c_uint64(CODE), code, ctypes.c_size_t(len(code)))
            for j, i in enumerate(self.api):
                ctypes.memmove(ctypes.addressof(self.vals) + 16 * j, regs[16 * i:16 * i + 16], 16)
            uclib.uc_reg_write_batch(h, self.ids, self.ptrs, self.n)
            uc.ctl_flush_tb()
            e = uclib.uc_emu_start(h, ctypes.c_uint64(CODE | thumb), ctypes.c_uint64(0x7ffffff0), ctypes.c_uint64(0), ctypes.c_size_t(count))
            ctypes.memset(self.vals, 0, 16 * self.n)
            uclib.uc_reg_read_batch(h, self.ids, self.ptrs, self.n)
            uclib.uc_context_save(h, self.work.context)
            ctypes.memset(self.all, 0, len(self.all))
            to = ctypes.addressof(self.all)
            for j, i in enumerate(self.api):
                ctypes.memmove(to + 16 * i, ctypes.addressof(self.vals) + 16 * j, 16)
            for i, place, n in self.own:
                ctypes.memmove(to + 16 * i, at + place, n)
            kind = ERRORS.get(e, f'error {e}')
            if self.intr is not None:
                kind = 'intr'
            uclib.uc_mem_read(h, ctypes.c_uint64(DATA), self.mem, ctypes.c_size_t(LEN))
            now = self.mem.raw
            diff = None
            if now != self.base:
                diff = {i: now[i] for p in range(0, LEN, 256) if now[p:p + 256] != self.base[p:p + 256] for i in range(p, p + 256) if now[i] != self.base[i]}
                uc.mem_write(DATA, self.base)
            r = kind, self.intr, self.all.raw, diff
            if kind == 'fetch' and self.a.feat & MIPS16:
                self.__init__(self.a)
                self.data(self.base)
            return r
    return MipsSide(a)


CU1, FR, MX = 1 << 29, 1 << 26, 1 << 24
R6, MIPS16, LOONGSON_E, LOONGSON_F, VR54 = 1, 2, 4, 8, 16


def signed(rnd, plain):
    """A random 32-bit number, sign-extended as in a 64-bit register.

    Without `plain`, some numbers use all 64 bits.
    """
    from judge import value
    if not plain and rnd.random() < .4:
        return value(rnd, 64)
    v = value(rnd, 32)
    return v | 0xffffffff << 32 if v >> 31 else v


def mips(name, model, big=True, bits=32, fp=True, fr=False, dsp=0, msa=False, feat=0, nan=False, micro=False, cs=0, plain=False, nop=bytes(4), short=False):
    p = PLACES[bits]
    cs |= C.CS_MODE_MICRO if micro and not short else 0
    feat |= MIPS16 if short else 0
    status = 0x400004 | (CU1 if fp else 0) | (FR if fr else 0) | (MX if dsp else 0)
    w = p['word']
    g = (lambda rnd: signed(rnd, plain)) if bits == 64 else 'g'
    r = [('pc', M.UC_MIPS_REG_PC, 'pc', bits), ('status', M.UC_MIPS_REG_CP0_STATUS, status, 32)]
    r += [(str(i), M.UC_MIPS_REG_0 + i, g, bits) for i in range(1, 32)]
    r6 = feat & R6
    if not r6:
        for i in range(4 if dsp else 1):
            r += [(f'hi{i}', (p['hi'] + w * i, w), g, bits), (f'lo{i}', (p['lo'] + w * i, w), g, bits)]
    if dsp:
        r += [('dspcontrol', (p['dsp'], 4), lambda rnd: dspcontrol(rnd, bits), 32)]
    if fp:
        nan = nan or r6
        r += [('fcsr', (p['fcsr'], 4), lambda rnd: fcsr(rnd, nan, r6), 32)]
        if msa:
            r += [('config5', M.UC_MIPS_REG_CP0_CONFIG3, 1 << 27, 32, 'skip'), ('msacsr', (p['msa'], 4), msacsr, 32)]
        for i in range(32):
            if msa:
                r += [(f'w{i}', (p['f'] + 16 * i, 16), 'v', 128)]
            else:
                r += [(f'f{i}', (p['f'] + 16 * i, 8 if fr else 4), (lambda rnd: number(rnd)) if fr else 'v', 64 if fr else 32)]

    def setup(uc):
        e = 'big' if big else 'little'
        code = b''.join(x.to_bytes(4, e) for x in ([0x40886000] + ([0x40898005] if msa else []) + [0, 0]))
        from judge import CODE
        uc.mem_write(CODE, code)
        uc.reg_write(M.UC_MIPS_REG_T0, status)
        uc.reg_write(M.UC_MIPS_REG_T1, 1 << 27)
        uc.emu_start(CODE, 0x7ffffff0, 0, len(code) // 4)

    intr = {12: ('align', 'read', 'fetch'), 13: ('align', 'write'), 16: 'int 1', 17: 'syscall', 18: 'int 3', 19: 'trap 11', 20: 'invalid', 21: 'overflow', 22: 'trap 13',
            23: 'trap 15', 26: ('read', 'fetch'), 27: 'write', 33: 'trap 26', 34: 'trap 21', 35: 'trap 14'}
    order = 'big' if big else 'little'
    names = C.CS_ARCH_MIPS, cs | (C.CS_MODE_BIG_ENDIAN if big else 0)
    if short:
        names = Short()
    elif feat & ~R6 or bits == 64 and dsp:
        names = Named(dsp, *names)
    return Arch(name, (U.UC_ARCH_MIPS, (U.UC_MODE_MIPS64 if bits == 64 else U.UC_MODE_MIPS32) | (U.UC_MODE_BIG_ENDIAN if big else 0)),
                names, bits, r, nop=nop, mode=4 | big, feat=feat, thumb=int(micro),
                model=model, setup=setup, intr=intr, known=short_known if short else micro_known if micro else mips_known if bits == 32 or plain else (lambda *a: mips_known(*a) or mips_wide(*a) or dsp and wide_known(*a) or feat & ~R6 and maker_known(*a)), alone=mips_alone if bits == 32 else lambda n: mips_alone(n) or n in WIDE, same=mips_same, order=order, side=side, more=1, leave=(lambda n: n == '?') if short else leave(dsp, msa, dsp != 1), fix=short_fix if short else None,
                group=lambda n: 'r' if n.isdigit() else n.rstrip('0123456789'))


def dspcontrol(rnd, bits):
    v = rnd.randrange(64) | rnd.randrange(33) << 7 | rnd.getrandbits(1) << 13 | rnd.getrandbits(1) << 14 | rnd.getrandbits(4) << 24
    if rnd.random() < .2:
        v |= rnd.getrandbits(8) << 16
    return v


def fcsr(rnd, nan, r6):
    v = rnd.choice([0, 0, 1, 2, 3]) | rnd.getrandbits(5) << 2
    if rnd.random() < .1 and not r6:
        v |= 1 << 24
    if rnd.random() < .1:
        v |= rnd.getrandbits(5) << 7
    if not r6:
        v |= rnd.getrandbits(1) << 23 | rnd.getrandbits(7) << 25
    return v | (3 << 18 if nan else 0)


def msacsr(rnd):
    v = rnd.choice([0, 0, 1, 2, 3]) | rnd.getrandbits(5) << 2
    if rnd.random() < .1:
        v |= 1 << 24
    if rnd.random() < .15:
        v |= rnd.getrandbits(5) << 7 | rnd.getrandbits(1) << 18
    return v


def number(rnd):
    """A random double, or a pair of singles."""
    from judge import small
    if rnd.random() < .45:
        return small(rnd, 11, 52)
    return small(rnd, 8, 23) | small(rnd, 8, 23) << 32


def leave(dsp, msa, r2=True):
    def f(name):
        if name in NOWHERE or not r2 and name in DSP2:
            return True
        if not dsp and (name.endswith(('.qb', '.ph', '.qbl', '.qbr', '.phl', '.phr', '.qbla', '.qbra', '.l.w')) or name.startswith(DSP)):
            return True
        return not msa and (name[-2:] in ('.b', '.h', '.w', '.d', '.v') and name.split('.')[0] in MSA or name in ('lsa', 'dlsa') or name.endswith('msa'))
    return f


NOWHERE = {'bc2f', 'bc2fl', 'bc2t', 'bc2tl', 'mfc2', 'mtc2', 'dmfc2', 'dmtc2', 'cfc2', 'ctc2', 'mfhc2', 'mthc2', 'lwc2', 'ldc2', 'swc2', 'sdc2'}
DSP2 = set('''absq_s.qb addu.ph addu_s.ph adduh.qb adduh_r.qb append prepend balign cmpgdu.eq.qb cmpgdu.lt.qb cmpgdu.le.qb dpa.w.ph dps.w.ph mulsa.w.ph dpax.w.ph dpsx.w.ph
dpaqx_s.w.ph dpaqx_sa.w.ph dpsqx_s.w.ph dpsqx_sa.w.ph mul.ph mul_s.ph mulq_s.ph mulq_s.w mulq_rs.w precr.qb.ph precr_sra.ph.w precr_sra_r.ph.w shra.qb shra_r.qb shrav.qb
shrav_r.qb shrl.ph shrlv.ph subu.ph subu_s.ph subuh.qb subuh_r.qb addqh.ph addqh_r.ph addqh.w addqh_r.w subqh.ph subqh_r.ph subqh.w subqh_r.w'''.split())
DSP = ('extr', 'extp', 'rddsp', 'wrdsp', 'shilo', 'mthlip', 'bposge', 'insv', 'lwx', 'lhx', 'lbux', 'append', 'prepend', 'balign', 'addsc', 'addwc', 'modsub', 'raddu', 'bitrev',
       'addq', 'subq', 'shll', 'shra', 'absq', 'mulq', 'muls', 'maq', 'dpa', 'dps', 'mulsaq', 'mulsa')
MSA = set('''add_a adds_a adds_s adds_u addv addvi and andi asub_s asub_u ave_s ave_u aver_s aver_u bclr bclri binsl binsli binsr binsri bmnz bmnzi bmz bmzi bneg bnegi bnz
bsel bseli bset bseti bz ceq ceqi cle_s cle_u clei_s clei_u clt_s clt_u clti_s clti_u copy_s copy_u div_s div_u dotp_s dotp_u dpadd_s dpadd_u dpsub_s dpsub_u fadd fcaf fceq fclass
fcle fclt fcne fcor fcueq fcule fcult fcun fcune fdiv fexdo fexp2 fexupl fexupr ffint_s ffint_u ffql ffqr fill flog2 fmadd fmax fmax_a fmin fmin_a fmsub fmul frcp frint frsqrt
fsaf fseq fsle fslt fsne fsor fsqrt fsub fsueq fsule fsult fsun fsune ftint_s ftint_u ftq ftrunc_s ftrunc_u hadd_s hadd_u hsub_s hsub_u ilvev ilvl ilvod ilvr insert insve ld ldi
madd_q maddr_q maddv max_a max_s max_u maxi_s maxi_u min_a min_s min_u mini_s mini_u mod_s mod_u move msub_q msubr_q msubv mul_q mulr_q mulv nloc nlzc nor nori or ori pckev pckod pcnt
sat_s sat_u shf sld sldi sll slli splat splati sra srai srar srari srl srli srlr srlri st subs_s subs_u subsus_u subsuu_s subv subvi vshf xor xori'''.split())

ALONE = {'?', 'sc', 'scd', 'll', 'cfc1', 'ctc1', 'cfcmsa', 'ctcmsa', 'di', 'ei', 'wait', 'insv', 'lsa', 'dlsa', 'adds_a.d', 'subs_s.d', 'sat_s.d', 'flog2.w', 'flog2.d', 'swm16', 'swm32',
         'lwm32', 'jr', 'long svrs', 'copy_u.d'}


def mips_alone(name):
    return name in ALONE | LIKELY or name.startswith(('mfc0', 'mtc0', 'dmfc0', 'dmtc0', 'rdhwr', 'eret', 'deret', 'bc0', 'bc1', 'bc3', 'cmpgdu', 'cmpu', 'cmp.'))


LIKELY = {'beql', 'bnel', 'blezl', 'bgtzl', 'bltzl', 'bgezl', 'bltzall', 'bgezall', 'bc1fl', 'bc1tl', 'beqzl', 'bnezl'}


def mips_same(name, reg, uc, own):
    return reg == 'pc' and (uc == 0 or own >> 31 and uc == 0x10004 or name in LIKELY and own == uc + 4)


def mips_known(name, word, what):
    if what == 'halt, not ok':
        return True
    if name in LIKELY | {'?'} and what == 'registers pc':
        return True
    if name in ('sc', 'scd') and what.startswith('align'):
        return True
    if (word >> 26 == 0x13 or word >> 26 == 0x1f and word & 63 == 10) and what in ('read, not ok', 'write, not ok'):
        return True
    if name in ('mfc0', 'dmfc0', 'cfc1') and what == 'registers r' and (name != 'cfc1' or word >> 11 & 31 not in (25, 26, 28, 31)):
        return True
    if what == 'trap 26, not ok':
        return True
    if name in ('mtc0', 'dmtc0') and word >> 11 & 31 == 12 and what.startswith('registers'):
        return True
    if what == 'registers dspcontrol' and (word >> 11 & 31 == 0 or word >> 16 & 31 == 0):
        return True
    if name in ('lsa', 'dlsa') and what == 'registers r':
        return True
    if name == 'subs_s.d' and what == 'registers w':
        return True
    # logB of IEEE 754-2008: a quiet NaN raises nothing, zero is a division by zero
    if name.startswith('flog2') and what in ('registers msacsr', 'registers msacsr,w', 'registers w', 'trap 14, not ok', 'ok, not trap 14'):
        return True
    if name == 'ctc1' and word >> 11 & 31 in (26, 28) and what in ('registers fcsr', 'trap 15, not ok'):
        return True
    if name == 'adds_a.d' and what == 'registers w':
        return True
    if name == 'sat_s.d' and word >> 16 & 63 == 63:
        return True
    if name in ('bovc', 'bnvc') and word >> 16 & 0x3ff == 0:
        return True
    if name == 'copy_u.d' and what == 'registers r':
        return True
    if name == 'cfcmsa' and word >> 11 & 31 == 0:
        return True
    if word >> 21 in (0x208, 0x20c):
        return True
    if name in ('ll', 'sc') and word >> 26 == 0x1f and word & 0x40:
        return True
    if name == 'insv' and what == 'registers r':
        return True
    # with the underflow trap enabled the manual wants it for exact results as well
    if name in ('add.s', 'add.d', 'sub.s', 'sub.d', 'add.ps', 'sub.ps', 'mul.s', 'mul.d', 'mul.ps', 'div.s', 'div.d', 'cvt.s.d') or name[:5] in ('madd.', 'msub.', 'nmadd', 'nmsub', 'maddf', 'msubf'):
        if what == 'trap 15, not ok':
            return True
    if name.startswith(('jr', 'jalr', 'jic', 'jialc')) and what.startswith('align'):
        return True
    return False


WIDE = {'sra', 'srav', 'add', 'addi', 'sub', 'neg', 'addu', 'subu', 'negu', 'move', 'madd', 'maddu', 'msub', 'msubu', 'mult', 'multu', 'div', 'divu'}


def mips_wide(name, word, what):
    return name in WIDE and (
        what.startswith('registers') or 'overflow' in what)


def maker_known(name, word, what):
    op, f = word >> 26, word & 63
    if op == 0 and f in (8, 9) and what.startswith('align'):
        return True
    if name.startswith(('rotr', 'drotr')):
        return True
    if op == 0 and f in (3, 7, 32, 33, 34, 35) or op == 28 and f in (0, 1, 4, 5):
        return True
    if (op, f) in ((31, 0x22), (28, 0x1c)) and what == 'registers r':
        return True
    return op == 18 and (word >> 21 & 31, f) in ((25, 1), (29, 1), (27, 2), (28, 8), (29, 8), (25, 9), (27, 9), (29, 9), (26, 12), (27, 12), (26, 13), (27, 13), (26, 15))


def wide_known(name, word, what):
    f, k = word & 63, word >> 6 & 31
    if word >> 26 == 31 and (f, k) == (0x38, 31) and what == 'registers dspcontrol':
        return True
    if word >> 26 == 31 and k in {20: (0, 1, 4, 5), 21: (30, 31), 23: (16, 18), 52: (0, 1, 6, 25, 27), 53: (3,), 60: (*range(8), 10, 11, *range(14, 24), 27)}.get(f, ()):
        return True
    return name.startswith(('maq_sa', 'subuh', 'mthlip', 'insv')) or word >> 26 == 0 and 16 <= f <= 19 or maker_known(name, word, what)


def micro_known(name, word, what):
    if name in ('swm16', 'swm32', 'lwm32') and (name != 'lwm32' or what in ('missing', 'read, not ok')):
        return True
    if word >> 26 == 0x11 and word >> 16 & 15 == 10 and what != 'missing':
        return True
    if name in ('ll', 'sc', 'j', 'jal') and what == 'missing':
        return True
    if word >> 26 == 0x11 and word >> 16 & 31 in (3, 11) and what.startswith('align'):
        return True
    return mips_known(name, 0, what)


class Named:
    """Capstone, with names made from the opcode fields for words it does not know."""

    def __init__(self, dsp, *cs):
        self.dsp, self.cs, self.order = dsp, C.Cs(*cs), 'big' if cs[1] & C.CS_MODE_BIG_ENDIAN else 'little'

    def disasm_lite(self, code, at, n):
        some = False
        for i in self.cs.disasm_lite(code, at, n):
            some = True
            yield i
        if some or n > 1:
            return
        w = int.from_bytes(code[:4], self.order)
        op, f, s, t, d, k = w >> 26, w & 63, w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31
        if op == 31 and (f in (12, 13) and (d or k) or f & 59 == 17 and k & 7 < 3 and k < 24 and d or f & 59 == 18 and k & 7 != 2 and s or f & 59 == 16 and k == 20 and t or f == 59 or f & 59 == 49 and k not in (0, 1, 3, 16)
                         or f & 59 in (48, 56) and d > 3 and (f < 56 or k not in (18, 19))):
            return
        if op in (28, 31) and k and not self.dsp or op == 0 and f in (5, 21) or op == 18 and f > 31:
            return
        if op in (0, 28, 31):
            more = op == 0 and k < 16 or op == 31 and f & 0x30 in (0x10, 0x30)
            yield at, 4, f'op{op}.{f:02x}' + (f'.{k}' if more else ''), ''
        elif op == 18:
            yield at, 4, f'cop2.{s:02x}' + (f'.{f:02x}' if s > 15 else ''), ''


class Short:
    """Names of MIPS16e instructions, which Capstone does not decode."""
    OPS = '''addiusp la b jal beqz bnez shift ld addiu addiu8 slti sltiu i8 li cmpi sd lb lh lwsp lw lbu lhu lwpc lwu sb sh swsp sw addu rr extend i64'''.split()
    I8 = 'bteqz btnez swrasp adjsp svrs move ? move'.split()
    RR = '''jr sdbbp slt sltu sllv break srlv srav dsrl ? cmp neg and or xor not mfhi cnvt mflo dsra dsllv ? dsrlv dsrav mult multu div divu dmult dmultu ddiv ddivu'''.split()

    def disasm_lite(self, code, at, n):
        h, k = int.from_bytes(code[:2], 'big'), int.from_bytes(code[2:4], 'big')
        size, text = 2, ''
        name = self.OPS[h >> 11]
        if name == 'jal':
            size = 4
        elif name == 'extend':
            size, text, h = 4, 'long ', k
            name = self.OPS[h >> 11]
            if name in ('jal', 'extend', 'rr', 'addu') or name == 'i8' and h >> 8 & 7 > 4 or name == 'shift' and (h >> 2 & 7 or int.from_bytes(code[:2], 'big') & 63):
                return
            if h & 0xe0 and name in ('addiusp', 'la', 'b', 'beqz', 'bnez', 'addiu8', 'slti', 'sltiu', 'li', 'cmpi', 'lwsp', 'lwpc', 'swsp'):
                return
        if name == 'rr':
            name = self.RR[h & 31]
        elif name == 'i8':
            name = self.I8[h >> 8 & 7]
        if '?' not in name and name not in ('ld', 'sd', 'lwu', 'i64') and name[:2] not in ('ds', 'dm', 'dd'):
            yield at, size, text + name, ''


def short_fix(name, regs):
    if name != 'jr':
        return regs
    from judge import CODE
    regs = bytearray(regs)
    for i in [*range(2, 8), 16, 17, 31]:
        at = 16 * (i + 1)
        regs[at:at + 4] = (CODE + 0x100 + 4 * regs[at] + (regs[at + 1] & 1)).to_bytes(4, 'little')
    return bytes(regs)


def short_known(name, word, what):
    if name in ('long svrs', 'jr') and what == 'missing':
        return True
    return mips_known('jr' if name == 'jr' else '', 0, what)


def processors():
    m2, r6 = C.CS_MODE_MIPS32, C.CS_MODE_MIPS32R6
    return [
        # 24Kf, 32 registers of 32 bits
        mips('mips-be', 8, cs=m2),
        # 34Kf, registers of 64 bits, little-endian
        mips('mips-le', 9, big=False, fr=True, dsp=1, cs=m2),
        # 74Kf, both revisions of the DSP module
        mips('mips-dsp', 10, dsp=2, cs=m2),
        # P5600: Release 5, MSA, NaN as in IEEE 754-2008
        mips('mips-msa', 13, big=False, fr=True, msa=True, nan=True, cs=m2),
        mips('mips-r6', 14, fr=True, feat=R6, cs=r6),
        # M14Kc: microMIPS without floating point; a long NOP follows every instruction, then a short
        # one
        mips('mips-micro', 12, fp=False, micro=True, cs=m2),
        mips('mips-micro-le', 12, big=False, fp=False, micro=True, cs=m2, nop=b'\0\x0c'),
        mips('mips-micro-r6', 14, fr=True, micro=True, feat=R6, cs=r6),
        # 24Kf with MIPS16e
        mips('mips-16', 8, micro=True, short=True, nop=b'\x65\0'),
        # generic Release 2, then I6400: Release 6 with MSA
        mips('mips64-be', 5, bits=64, fr=True, cs=C.CS_MODE_MIPS64),
        mips('mips64-le', 5, big=False, bits=64, fr=True, plain=True, cs=C.CS_MODE_MIPS64),
        # vendor extensions: VR5432, Loongson 2E and 2F
        mips('mips64-vr54', 1, bits=64, fr=True, feat=VR54, cs=C.CS_MODE_MIPS64),
        mips('mips64-2e', 10, big=False, bits=64, fr=True, feat=LOONGSON_E, cs=C.CS_MODE_MIPS64),
        mips('mips64-2f', 11, big=False, bits=64, fr=True, feat=LOONGSON_F, cs=C.CS_MODE_MIPS64),
        mips('mips64-dsp', 12, bits=64, fr=True, dsp=2, cs=C.CS_MODE_MIPS64),
        mips('mips64-r6', 8, big=False, bits=64, fr=True, msa=True, feat=R6, cs=C.CS_MODE_MIPS64 | r6),
    ]
