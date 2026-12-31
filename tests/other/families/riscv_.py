"""RISC-V. The manual is "The RISC-V Instruction Set Manual", volumes I and II."""
import capstone as C
import unicorn as U
from unicorn import riscv_const as RV
from arches import Arch


def riscv(bits):
    r = [('pc', RV.UC_RISCV_REG_PC, 'pc', bits)]
    r += [(f'x{i}', getattr(RV, f'UC_RISCV_REG_X{i}'), 'g', bits) for i in range(1, 32)]
    r += [(f'f{i}', getattr(RV, f'UC_RISCV_REG_F{i}'), lambda rnd: riscv_float(rnd), 64) for i in range(32)]
    r += [('fflags', RV.UC_RISCV_REG_FFLAGS, lambda rnd: rnd.getrandbits(5), 5), ('frm', RV.UC_RISCV_REG_FRM, lambda rnd: rnd.randrange(5), 3)]

    def setup(uc):
        # the floating point unit is off after a reset
        uc.reg_write(RV.UC_RISCV_REG_MSTATUS, 0x6000)

    intr = {2: 'invalid', 3: 'int 3', 4: 'align', 6: 'align', 8: 'syscall', 9: 'syscall', 11: 'syscall'}
    n = f'riscv{bits}'
    return Arch(n, (U.UC_ARCH_RISCV, U.UC_MODE_RISCV64 if bits == 64 else U.UC_MODE_RISCV32),
                  (C.CS_ARCH_RISCV, (C.CS_MODE_RISCV64 if bits == 64 else C.CS_MODE_RISCV32) | C.CS_MODE_RISCVC),
                  bits, r, nop=bytes.fromhex('13000000'), mode=4, setup=setup, intr=intr, known=riscv_known, fix=riscv_fix, same=riscv_same, alone=riscv_alone)


def riscv_fix(name, regs):
    """NaN-boxes the operands of single precision instructions.

    Unicorn does not check that the upper bits of a single are all ones (volume I, "NaN Boxing of
    Narrower Values").
    """
    if '.s' not in name and name not in ('fsw', 'c.fswsp', 'c.fsw'):
        return regs
    regs = bytearray(regs)
    for i in range(32, 64):
        regs[16 * i + 4:16 * i + 8] = b'\xff' * 4
    return bytes(regs)


def riscv_same(name, reg, uc, own):
    return reg[0] == 'f' and own >> 32 == 0xffffffff and (own & 0xffffffff == uc or name == 'fmv.w.x' and (own ^ uc) & 0xffffffff == 0)


def riscv_alone(name):
    return name == '?' or '.s' in name or name.startswith(('sc.', 'fmin', 'fmax', 'rd', 'csr', 'c.ebreak', 'fsw', 'c.fsw', 'flw', 'c.flw', 'fmv.x.w', 'fmv.w.x', 'fsrm', 'fscsr', 'fsflags', 'frflags'))


def riscv_known(name, word, what):
    if name.startswith('sc.') and what.startswith('align'):
        return True
    if name in ('c.slli', 'c.srli', 'c.srai') and what == 'missing':
        return True
    if name == '?' and word & 0xe003 == 0x8000:
        return True
    # a number wins over any NaN since version 2.2 of the F extension
    if name[:4] in ('fmin', 'fmax') and what == 'registers f':
        return True
    if name.startswith(('fmadd', 'fmsub', 'fnmadd', 'fnmsub')) and what == 'registers fflags':
        return True
    counter = word >> 20
    if word & 0x7f == 0x73 and (counter in (0xc00, 0xc01, 0xc02, 0xb00, 0xb02) or counter & ~0x80 in (0xc00, 0xc01, 0xc02, 0xb00, 0xb02)) and what == 'registers x':
        return True
    return False


def riscv_float(rnd):
    from judge import small
    if rnd.random() < .5:
        return small(rnd, 11, 52)
    v = small(rnd, 8, 23)
    return v | (0xffffffff << 32 if rnd.random() < .9 else 0)


def processors():
    return [riscv(64), riscv(32)]
