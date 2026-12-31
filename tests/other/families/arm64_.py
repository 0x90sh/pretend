"""64-bit ARM.

The manual is the "Arm Architecture Reference Manual for A-profile architecture", DDI 0487.
"""
import capstone as C
import unicorn as U
from unicorn import arm64_const as A
from arches import Arch

BIG, KERNEL = 1, 4
KEYS = [f'ap{k}key{h}_el1' for k in ('ia', 'ib', 'da', 'db', 'ga') for h in ('lo', 'hi')]
# SCTLR_EL1 with pointer authentication on: EnIA (31), EnIB (30), EnDA (27), EnDB (13)
SIGNED = 0xc50838 | 1 << 31 | 1 << 30 | 1 << 27 | 1 << 13
# TCR_EL1: the top byte is ignored (37, 38), in the upper half for data only (52); 39-bit and 48-bit
# addresses
TAGGED = 1 << 37 | 1 << 38 | 1 << 52 | 25 | 16 << 16


def key(i):
    return 0x0123456789abcdef * (2 * i + 1) & (1 << 64) - 1


def sysreg(op0, op1, n, m, op2, rt, read=False):
    return 0xd5000000 | read << 21 | op0 << 19 | op1 << 16 | n << 12 | m << 8 | op2 << 5 | rt


def words(uc, *w):
    uc.mem_write(0x10000, b''.join(x.to_bytes(4, 'little') for x in w))
    uc.ctl_flush_tb()
    uc.emu_start(0x10000, 1 << 62, 0, len(w))


def to_user(uc):
    """Switches from EL1, where Unicorn starts, to EL0.

    As on Linux, programs may clean caches and read the virtual counter.
    """
    uc.reg_write(A.UC_ARM64_REG_X0, 0xc50838 | 1 << 14 | 1 << 15 | 1 << 26)
    uc.reg_write(A.UC_ARM64_REG_X1, 0x10000)
    uc.reg_write(A.UC_ARM64_REG_X2, 2)
    words(uc, sysreg(3, 0, 1, 0, 0, 0), sysreg(3, 0, 4, 0, 1, 1), sysreg(3, 0, 14, 1, 0, 2), sysreg(3, 0, 4, 0, 0, 31), 0xd69f03e0)


def signed(uc):
    for at, v in (((1, 1, 3, 6, 0), 0x30431), ((1, 1, 3, 4, 0), 0x30080000000)):
        uc.reg_write(A.UC_ARM64_REG_CP_REG, (*at, v))
    for i in range(10):
        uc.reg_write(A.UC_ARM64_REG_X0, key(i))
        words(uc, sysreg(3, 0, 2, 1 + i // 4, i % 4, 0))
    uc.reg_write(A.UC_ARM64_REG_X0, SIGNED)
    words(uc, sysreg(3, 0, 1, 0, 0, 0))


def tagged(uc):
    signed(uc)
    uc.reg_write(A.UC_ARM64_REG_X0, TAGGED)
    words(uc, sysreg(3, 0, 2, 0, 2, 0))


def with_tag(rnd):
    from judge import value
    v = value(rnd, 64)
    return v ^ rnd.getrandbits(8) << 56 if rnd.random() < .5 else v


def processor(name, model, mode=KERNEL, setup=None, more=(), extra=None, fill='g', decided=None, alike=None):
    half = 1 << 19 if model != A.UC_CPU_ARM64_A72 else 0
    r = list(more)
    r += [('pc', A.UC_ARM64_REG_PC, 'pc', 64)]
    r += [(f'x{i}', getattr(A, f'UC_ARM64_REG_X{i}'), fill, 64) for i in range(31)]
    r += [('sp', A.UC_ARM64_REG_SP, 'sp', 64)]
    r += [(f'v{i}', getattr(A, f'UC_ARM64_REG_Q{i}'), 'v', 128) for i in range(32)]
    r += [('nzcv', A.UC_ARM64_REG_NZCV, lambda rnd: rnd.getrandbits(4) << 28, 32),
          ('fpcr', A.UC_ARM64_REG_FPCR, lambda rnd: 0 if rnd.random() < .4 else rnd.getrandbits(4) << 23 | rnd.getrandbits(1) << 22 | rnd.getrandbits(1) * half, 32),
          ('fpsr', A.UC_ARM64_REG_FPSR, lambda rnd: 0 if rnd.random() < .7 else rnd.choice([0x08000000, 0x9f, 0x10]), 32),
          ('tpidr_el0', A.UC_ARM64_REG_TPIDR_EL0, 'g', 64), ('tpidrro_el0', A.UC_ARM64_REG_TPIDRRO_EL0, 'g', 64)]
    if mode & KERNEL:
        r += [(n.lower(), getattr(A, 'UC_ARM64_REG_' + n), fill, 64) for n in ('TPIDR_EL1', 'TTBR0_EL1', 'TTBR1_EL1', 'MAIR_EL1', 'PAR_EL1', 'ELR_EL1', 'FAR_EL1')]
    big = mode & BIG
    intr = {1: 'invalid', 2: 'syscall', 4: 'align', 7: 'int 3', 13: 'trap 13', **(extra or {})}
    return Arch(name, (U.UC_ARCH_ARM64, U.UC_MODE_ARM | (U.UC_MODE_BIG_ENDIAN if big else 0)), (C.CS_ARCH_ARM64, C.CS_MODE_ARM), 64, r,
                nop=bytes.fromhex('1f2003d5'), mode=mode, model=model, setup=setup, intr=intr, known=decided or (known if half else before_half), same=alike or same, alone=alone)


def alone(name):
    if name in ('br', 'blr') or name.startswith(('bra', 'blra', 'ret', 'eret', 'pac')):
        return True
    return name in ('?', 'mrs', 'at', 'wfi') or name.startswith(('ldsm', 'stsm', 'ldar', 'ldapr', 'ldapur', 'ldlar', 'stlr', 'stllr', 'stlur', 'stxr', 'stlxr', 'stxp', 'stlxp'))


def same(name, reg, uc, own):
    # a signed non-canonical address gets the bit below the highest one flipped (AddPAC), 62 or with
    # a free top byte 54; Unicorn flips the highest one
    return name.startswith('pac') and uc ^ own in (3 << 62, 1 << 54)


def same_tags(name, reg, uc, own):
    half = name.startswith('paci') and own >> 55 & 1 == 1 and uc >> 55 & 1 == 0 and (uc ^ own) & (1 << 48) - 1 == 0
    return half or same(name, reg, uc, own)


COUNT = {sysreg(*r, 0, True) for r in (
    (3, 3, 14, 0, 1), (3, 3, 14, 0, 2), (3, 3, 14, 2, 0), (3, 3, 14, 3, 0), (3, 3, 2, 4, 0), (3, 3, 2, 4, 1),
    (3, 3, 9, 12, 0), (3, 3, 9, 12, 6), (3, 3, 9, 12, 7),
    (2, 0, 0, 2, 0), (2, 0, 1, 3, 4))}


def known(name, word, what):
    if name == 'mrs' and what == 'registers x':
        if word >> 12 in (0xd5380, 0xd5390, 0xd53b0) or word & ~31 in COUNT:
            return True
    if name == 'wfi' and what == 'halt, not ok':
        return True
    if word & ~31 == 0xd5300100 and what == 'missing':
        return True
    if name == 'at' and what == 'registers par_el' or word & ~31 == 0xd5181000 and what.startswith('trap 12288'):
        return True
    # signed minimum and maximum in memory: Unicorn compares 1, 2 and 4 bytes as unsigned
    if name.startswith(('ldsm', 'stsm')) and word >> 30 != 3 and what == 'memory':
        return True
    # LDAR and the like need an aligned address, as before FEAT_LSE2; Unicorn accepts any
    if any(word & m == v for m, v in ((0x3fa00000, 0x08800000), (0x3ffffc00, 0x38bfc000), (0x3f200c00, 0x19000000))) and what.startswith('align'):
        return True
    if name.startswith(('stxr', 'stlxr', 'stxp', 'stlxp')) and what == 'read, not align':
        return True
    if (word & 0xff7e0c00 == 0x5e700800 or word & 0xbff8fc00 == 0x2f00fc00 or word & 0xdffffc00 == 0x5ef8f800) and what == 'missing':
        return True
    if word & 0xbf7ffc00 in (0x0e70c800, 0x0e70f800) and what == 'missing':
        return True
    if word & ~31 in (0xd50b7c20, 0xd50b7d20) and what.startswith('ok, not ('):
        return True
    if word & 0xfff0fc00 == 0x5f10fc00 and what == 'registers v':
        return True
    if word & 0xff009400 == 0x2f001000 and what == 'registers fpsr':
        return True
    return False


def before_half(name, word, what):
    return known(name, word, what) or word & ~31 == 0xd51b4400 and what == 'registers fpcr'


def with_tags(name, word, what):
    return known(name, word, what) or name.startswith(('stxr', 'stlxr', 'stxp', 'stlxp')) and what == 'read, not ok'


def processors():
    top = A.UC_CPU_ARM64_MAX
    keys = [(n, A.UC_ARM64_REG_TPIDR_EL1, key(i), 64, 'skip') for i, n in enumerate(KEYS)] + [('sctlr_el1', A.UC_ARM64_REG_TPIDR_EL1, SIGNED, 64, 'skip')]
    far = {3: ('ok', 'fetch'), 4: ('align', 'read', 'write')}
    return [processor('arm64', top), processor('arm64-a72', A.UC_CPU_ARM64_A72), processor('arm64-be', top, KERNEL | BIG),
            processor('arm64-user', top, 0, to_user), processor('arm64-signed', top, KERNEL, signed, keys, far),
            processor('arm64-tagged', top, KERNEL, tagged, keys + [('tcr_el1', A.UC_ARM64_REG_TPIDR_EL1, TAGGED, 64, 'skip')], far, with_tag, with_tags, same_tags)]
