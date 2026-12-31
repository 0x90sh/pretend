"""32-bit ARM.

The manuals are DDI 0406 (ARMv7-A and ARMv7-R), DDI 0487 (the AArch32 parts of Armv8) and DDI 0553
(Armv8-M).
"""
import capstone as C
import unicorn as U
from unicorn import arm_const as A
from arches import Arch

CONDITIONS = ('eq', 'ne', 'hs', 'lo', 'mi', 'pl', 'vs', 'vc', 'hi', 'ls', 'ge', 'lt', 'gt', 'le')
WHOLE = {'mls', 'muls', 'lsls', 'umlals', 'smlals', 'umulls', 'smulls', 'vmls', 'vfmls', 'cls', 'vcls', 'movs', 'teq', 'svc', 'hvc', 'dls', 'wls', 'le',
         'vceq', 'vcge', 'vcgt', 'vcle', 'vclt', 'vacge', 'vacgt', 'vacle', 'vaclt', 'vseleq', 'vselge', 'vselgt', 'vselvs'}


def arm_key(name):
    name = name.split('.w')[0]
    n, dot, rest = name.partition('.')
    if n not in WHOLE and n[-2:] in CONDITIONS and len(n) > 2:
        n = n[:-2]
    return n + dot + rest


def status(low, thumb, m):
    def make(rnd):
        v = rnd.getrandbits(5) << 27 | (0 if m else rnd.getrandbits(4) << 16) | low
        if thumb and rnd.random() < .25:
            c, e = rnd.randrange(15), rnd.randrange(1, 16)
            if c == 14:
                e = 1 << rnd.randrange(4)
            it = c << 4 | e
            v |= (it & 3) << 25 | (it >> 2) << 10
        return v
    return make


def control(m, short):
    def make(rnd):
        if rnd.random() < .3:
            return 0
        v = rnd.getrandbits(4) << 28 | rnd.choice([0, 0, rnd.getrandbits(2)]) << 24 | rnd.choice([0, rnd.getrandbits(2)]) << 22 | rnd.choice([0, 0, 0x9f, rnd.getrandbits(5)])
        if short and rnd.random() < .5:
            v |= rnd.randrange(8) << 16
        return v if m else v | rnd.getrandbits(1) << 27 | (rnd.random() < .1) << 26
    return make


def arm(name, uc, thumb=0, m=False, big=False, code_big=False, model=None, mode=0, feat=0, fp=32, short=False):
    # mode bits: 1 big-endian, 4 privileged, 0x2000 big-endian code, 0x1000 M profile
    low = (1 << 24 if m else 0x1d3 | thumb << 5) | big << 9
    r = [('pc', A.UC_ARM_REG_PC, 'pc', 32)] + [(f'r{i}', A.UC_ARM_REG_R0 + i, 'g', 32) for i in range(13)]
    r += [('sp', A.UC_ARM_REG_SP, 'sp', 32), ('lr', A.UC_ARM_REG_LR, 'g', 32)]
    r += [('cpsr', A.UC_ARM_REG_XPSR if m else A.UC_ARM_REG_CPSR, status(low, thumb, m), 32)]
    if fp:
        r += [(f'd{i}', getattr(A, f'UC_ARM_REG_D{i}'), 'v', 64) for i in range(fp)]
        r += [('fpscr', A.UC_ARM_REG_FPSCR, control(m, short), 32)]
    if not m:
        r += [('spsr', A.UC_ARM_REG_SPSR, lambda rnd: rnd.getrandbits(5) << 27 | rnd.choice([0x10, 0x13, 0x1f, 0x30, 0x1d3]), 32)]

    def setup(uc):
        if fp and not m:
            uc.reg_write(A.UC_ARM_REG_FPEXC, 1 << 30)

    intr = {1: 'invalid', 2: 'syscall', 3: 'fetch', 4: 'align', 7: ('int 3', 'trap 3'), 8: 'trap 8', 11: ('int 11', 'trap 11'), 13: ('int 13', 'trap 13'), 17: 'invalid', 18: 'invalid'}
    cs = (C.CS_MODE_THUMB if thumb else C.CS_MODE_ARM) | (C.CS_MODE_MCLASS if m else 0) | C.CS_MODE_V8 | (C.CS_MODE_BIG_ENDIAN if code_big else 0)
    nop = bytes.fromhex('00bf' if thumb else '00f020e3')
    if code_big:
        nop = nop[::-1]
    return Arch(name, (U.UC_ARCH_ARM, uc | (U.UC_MODE_THUMB if thumb else 0)), (C.CS_ARCH_ARM, cs), 32, r, code=5, nop=nop, mode=mode | big | (0x1000 if m else 0) | 4,
                feat=feat, thumb=thumb, model=model, setup=setup, intr=intr, known=(lambda *a: arm_known_m(*a, no_fp=not fp)) if m else arm_known_t32 if thumb else arm_known_short if short else arm_known_a32, same=arm_same_m if m else None if model == A.UC_CPU_ARM_MAX else arm_same_old, group=arm_group, order='big' if code_big else 'little', key=arm_key)


def arm_group(r):
    return r[0] if r[0] in 'rd' else r


def beyond(w):
    d, kind, low = w >> 12 & 15 | w >> 18 & 16, w >> 8 & 15, w >> 4 & 15
    if not w >> 23 & 1:
        n = {7: 1, 10: 2, 6: 3, 2: 4, 8: 2, 9: 3, 3: 4, 4: 3, 5: 5, 0: 4, 1: 7}.get(kind, 0)
    elif kind >> 2 == 3:
        n = 1 + (low >> 1 & 1) if kind & 3 == 0 else (kind & 3) * (1 + (low >> 1 & 1)) + 1
    else:
        size = kind >> 2
        n = (kind & 3) * (2 if size and low >> size & 1 else 1) + 1
    return d + n > 32


def unassigned(w):
    # unallocated encodings; Unicorn checks fewer bits than it should
    size, op, u = w >> 20 & 3, w >> 8 & 15, w >> 24 & 1
    if w >> 25 & 7 == 6 and op in (14, 15) or w >> 25 == 0b1111110 and op == 13 and u:
        return True
    if w >> 16 & 0xfbf == 0xeb3 and w >> 6 & 0x3d == 0x25:
        return True
    if w >> 25 != 0b1111001:
        return False
    if not w >> 23 & 1:
        return u and op == 13 and w >> 4 & 1 and size > 1
    return u and (size < 3 and op in (9, 11, 13) or size == 3 and w >> 16 & 3 == 1 and w >> 6 & 31 == 10)


def arm_known(name, word, what):
    if name == '?' and what.startswith('missing') and (unassigned(word) or word >> 24 == 0xf4 and beyond(word)):
        return True
    # an exclusive access checks its alignment first, even when nothing is reserved
    if name.startswith(('strex', 'stlex', 'ldrex', 'ldaex', 'lda', 'stl')) and what.startswith('align'):
        return True
    if name == 'wfi':
        return True
    if name.startswith(('vld', 'vst')) and what.startswith('missing') and beyond(word):
        return True
    if name.startswith(('vld', 'vst')) and word >> 16 & 15 == 15 and what.startswith(('write, not', 'registers d')):
        return True
    if name == 'vcmla.f32' and word >> 25 & 1 and not word >> 6 & 1 and what.startswith('registers'):
        return True
    # fixed-point numbers convert to the nearest float whatever FPSCR says (A8.8.307)
    if name.startswith(('vcvt.f32.', 'vcvt.f64.')) and word >> 23 & 31 == 29 and word >> 17 & 7 == 5 and what.startswith('registers'):
        return True
    if name in ('ldc', 'ldcl', 'stc', 'stcl') and word >> 8 & 15 == 14:
        return True
    if name == 'vmrs' and word >> 16 & 15 in (0, 5, 6, 7) or name == 'mrc' and word >> 8 & 15 == 15 and word >> 16 & 15 == 0:
        return True
    if name == 'mrrc' and word & 15 == 14 and what.startswith('registers') and 'cpsr' not in what:
        return True
    if name in ('mrc', 'mcr') and word >> 16 & 15 == 3 and what.startswith('missing'):
        return True
    if name in ('mrc', 'mcr') and word >> 16 & 15 in (8, 10) and what.startswith('missing'):
        return True
    if name == 'vmrs' and word >> 12 & 15 == 15:
        return True
    if name.startswith('vmov') and word >> 25 & 7 in (6, 7) and word >> 9 & 7 == 5 and word >> 12 & 15 == 15 and word >> 20 & 1 and what.startswith('registers'):
        return True
    if name in ('vmsr', 'mrrc', 'mcrr') and 15 in (word >> 12 & 15, word >> 16 & 15 if name != 'vmsr' else 0) and what.startswith('missing'):
        return True
    if name.startswith(('vzip', 'vuzp', 'vtrn')) and (word >> 12 & 15, word >> 22 & 1) == (word & 15, word >> 5 & 1):
        return True
    if name == 'bkpt' and what == 'registers cpsr':
        return True
    return False


def arm_known_a32(name, word, what):
    if word >> 28 == 15:
        return arm_known(name, word, what)
    # every data-processing instruction with S and r15 restores the saved status (B9.3.20), Unicorn
    # does so for two
    if word >> 26 & 3 == 0 and word >> 20 & 1 and word >> 12 & 15 == 15 and word >> 23 & 3 != 2 and word >> 21 & 15 not in (2, 13) and what.startswith('registers'):
        return True
    if word >> 26 & 3 in (0, 1) and word >> 16 & 15 == 15 and (what.startswith('write, not') or what == 'registers pc' and (word >> 21 & 1 or not word >> 24 & 1)):
        return True
    return arm_known(name, word, what)


def arm_known_short(name, word, what):
    if name in ('vmov.f64', 'vabs.f64', 'vneg.f64', 'vsqrt.f64') and what.startswith('registers d'):
        return True
    return arm_known_a32(name, word, what)


def as_a32(w):
    w = (w & 0xffff) << 16 | w >> 16
    if w >> 24 & 0xef == 0xef:
        return w & 0xffffff | (0xf2 | w >> 28 & 1) << 24
    return w & 0xffffff | 0xf4 << 24 if w >> 24 == 0xf9 else w


def arm_known_t32(name, word, what):
    if name in ('b', 'bl', 'blx', 'bx', 'cbz', 'cbnz', 'tbb', 'tbh', 'pop') and what == 'registers cpsr':
        return True
    into = word >> 11 & 31 > 28 and (word >> 28 == 15 or word >> 24 & 15 == 15 and name not in ('cmp', 'cmn', 'tst', 'teq'))
    if (into or word & 15 == 15 and name.startswith(('vld', 'vst'))) and what in ('registers cpsr', 'registers cpsr,pc'):
        return True
    if name == 'setend':
        return True
    if name == '?' and word >> 4 & 0xff1 == 0xf80 and word & 15 == 15 and what.startswith('missing'):
        return True
    if word & 0xfe00 == 0xf800 and word & 15 != 15 and word >> 16 & 0xfcf == 15 or word & 0xfffb == 0x47f8 or word & 0xffff == 0x477c:
        return True
    if name in ('tbb', 'tbh') and word >> 16 & 15 == 15:
        return True
    if word & 0xff70 == 0xf320 and word >> 16 & 0x30 and not word >> 16 & 0xf0c0:
        return True
    if name == 'mrrc' and what.startswith('registers pc') or name in ('mrs', 'msr') and word >> 21 & 1 and what == 'registers pc':
        return True
    if name.startswith('ldrd') and word >> 28 == word >> 24 & 15:
        return True
    if name in ('ldrd', 'strd') and word & 15 == 15 and (word >> 5 & 1 or what.startswith('write, not')):
        return True
    return arm_known(name, as_a32(word), what)


def arm_known_m(name, word, what, no_fp=False):
    if name.startswith(('vld1', 'vld2', 'vld3', 'vld4', 'vst1', 'vst2', 'vst3', 'vst4')) and what.startswith('missing'):
        return True
    if name.startswith(('v', 'fldm', 'fstm')) and what.startswith('missing') and (no_fp or name in ('vmrs', 'vmsr')):
        return True
    # ARMv8.1-M reuses ORRS with r15 for CSEL and long shifts, and VLDM from r15 for VSCCLRM
    if (word & 0xfff0 == 0xea50 and word >> 16 & 15 == 15 or word & 0xff1f == 0xec1f) and what.startswith(('missing', 'NO RULE')):
        return True
    if word & 0xffaf == 0xed2f and what.startswith('missing') or name == 'msr' and word & 13 == 13 or name == 'mrs' and word >> 24 & 13 == 13:
        return True
    if word >> 24 & 15 == 15 and (word >> 9 & 127 == 0b1111101 or name == 'mrs') and what.startswith('missing'):
        return True
    if word >> 11 & 31 == 0b11110 and word >> 16 & 0xd001 == 0xc000 and what.startswith('missing'):
        return True
    return arm_known_t32(name, word, what)


def arm_same_old(name, reg, uc, own):
    if reg == 'fpscr':
        return own ^ uc == 1 << 19
    if reg not in ('cpsr', 'spsr'):
        return False
    writes = name.startswith(('msr', 'ldm', 'rfe', 'cps')) or name.endswith('s')
    return not (own ^ uc) & ~(0x7f0340 if writes else 0x700000)


def arm_same_m(name, reg, uc, own):
    return reg == 'cpsr' and own & ~0xf0000 == uc


def processors():
    be, be8, mc = U.UC_MODE_BIG_ENDIAN, U.UC_MODE_ARMBE8, U.UC_MODE_MCLASS
    return [
        arm('arm', 0, model=A.UC_CPU_ARM_MAX),
        arm('arm-thumb', 0, thumb=1, model=A.UC_CPU_ARM_MAX),
        arm('arm-a15', 0, model=A.UC_CPU_ARM_CORTEX_A15),
        arm('arm-a15t', 0, thumb=1, model=A.UC_CPU_ARM_CORTEX_A15),
        arm('arm-a8', 0, model=A.UC_CPU_ARM_CORTEX_A8, short=True),
        arm('arm-r5f', 0, model=A.UC_CPU_ARM_CORTEX_R5F, fp=16),
        arm('arm-1176', 0, model=A.UC_CPU_ARM_1176, fp=16, feat=2, short=True),
        arm('arm-926', 0, model=A.UC_CPU_ARM_926, fp=16, feat=2, short=True),
        arm('arm-be', be, big=True, code_big=True, mode=0x2000, fp=16, feat=2, short=True),
        arm('arm-be8', be8, big=True, model=A.UC_CPU_ARM_MAX),
        arm('arm-be8t', be8, thumb=1, big=True, model=A.UC_CPU_ARM_MAX),
        arm('arm-m', mc, thumb=1, m=True, fp=16),
        arm('arm-m3', mc, thumb=1, m=True, model=A.UC_CPU_ARM_CORTEX_M3, fp=0, feat=4),
        arm('arm-m4', mc, thumb=1, m=True, model=A.UC_CPU_ARM_CORTEX_M4, fp=16),
        arm('arm-m7', mc, thumb=1, m=True, model=A.UC_CPU_ARM_CORTEX_M7, fp=16),
    ]
