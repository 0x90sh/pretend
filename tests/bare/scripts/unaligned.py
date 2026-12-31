"""Misaligned accesses: the error, the number a hook receives and the program counter afterwards.

Each case runs one instruction, with and without a hook.
"""
import unicorn as u
from unicorn import arm64_const, arm_const, m68k_const, mips_const, ppc_const, riscv_const, sparc_const

CODE, DATA = 0x10000, 0x20000
BIG = u.UC_MODE_BIG_ENDIAN
MIPS = (u.UC_ARCH_MIPS, u.UC_MODE_MIPS32 | BIG, mips_const.UC_MIPS_REG_PC, mips_const.UC_MIPS_REG_4, mips_const.UC_MIPS_REG_8)
RISCV = (u.UC_ARCH_RISCV, u.UC_MODE_RISCV64, riscv_const.UC_RISCV_REG_PC, riscv_const.UC_RISCV_REG_A0, riscv_const.UC_RISCV_REG_T0)
SPARC = (u.UC_ARCH_SPARC, u.UC_MODE_SPARC32 | BIG, sparc_const.UC_SPARC_REG_PC, sparc_const.UC_SPARC_REG_O0, sparc_const.UC_SPARC_REG_O1)
PPC = (u.UC_ARCH_PPC, u.UC_MODE_PPC32 | BIG, ppc_const.UC_PPC_REG_PC, ppc_const.UC_PPC_REG_4, ppc_const.UC_PPC_REG_3)
ARM = (u.UC_ARCH_ARM, u.UC_MODE_ARM, arm_const.UC_ARM_REG_PC, arm_const.UC_ARM_REG_R1, arm_const.UC_ARM_REG_R0)
ARM64 = (u.UC_ARCH_ARM64, u.UC_MODE_ARM, arm64_const.UC_ARM64_REG_PC, arm64_const.UC_ARM64_REG_X1, arm64_const.UC_ARM64_REG_X0)

CASES = [
    ("lw", MIPS, "8c880000", DATA + 1, 0), ("lh", MIPS, "84880000", DATA + 1, 0), ("sw", MIPS, "ac880000", DATA + 1, 0), ("sh", MIPS, "a4880000", DATA + 1, 0),
    ("lwc1", MIPS, "c4800000", DATA + 2, 0), ("swc1", MIPS, "e4800000", DATA + 2, 0), ("sdc1", MIPS, "f4800000", DATA + 2, 0),
    ("sw behind a jump", MIPS, "01000008ac880000", DATA + 1, CODE + 0x100), ("lw behind a jump", MIPS, "010000088c890000", DATA + 1, CODE + 0x100),
    ("jr", MIPS, "0100000800000000", 0, CODE + 0x102), ("lr.w", RISCV, "af220510", DATA + 2, 0), ("amoadd.w", RISCV, "af226500", DATA + 2, 0),
    ("ld", SPARC, "d2022000", DATA + 1, 0), ("st", SPARC, "d2222000", DATA + 1, 0),
    ("lwarx", PPC, "7c602028", DATA + 2, 0), ("ldrex", ARM, "9f0f91e1", DATA + 2, 0), ("ldxr", ARM64, "207c5fc8", DATA + 4, 0),
]
errors = {v: k for k, v in vars(u).items() if k.startswith("UC_ERR_")}

for name, (arch, mode, pc, first, second), code, at, value in CASES:
    for hooked in ("", "stops", "mends"):
        m = u.Uc(arch, mode)
        m.mem_map(CODE, 0x1000)
        m.mem_map(DATA, 0x1000)
        m.mem_write(CODE, bytes.fromhex(code))
        m.reg_write(first, at)
        m.reg_write(second, value)
        heard = []
        if hooked:
            m.hook_add(u.UC_HOOK_INTR, lambda uc, n, d: (heard.append((n, hex(uc.reg_read(pc)))), uc.emu_stop() if hooked == "stops" else uc.reg_write(first, DATA)))
        try:
            m.emu_start(CODE, CODE + len(code) // 2, count=9)
            how = "ran"
        except u.UcError as e:
            how = errors[e.errno]
        if len(heard) > 3:
            heard = [heard[0], len(heard)]
        if arch == u.UC_ARCH_MIPS:
            where, heard = "", [n for n, _ in heard]
        else:
            where = hex(m.reg_read(pc))
        print(f"{name:18}", f"{hooked:6}", how, where, heard)
