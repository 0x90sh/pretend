"""Memory protection of a Cortex-R5.

Covers overlapping regions of all sizes, disabled subregions, all access rights, code that may not
be executed, addresses outside of all regions with and without the background region, and reads,
writes and jumps in privileged and in user mode. All words of memory are `mov r7, number`, which
identifies their address. Regions below 32 bytes are not tested, since a Cortex-R5 does not have
them.
"""
import struct
import zlib

import unicorn as u
from unicorn import arm_const as a

RAM, CODE = 0x100000, 0x4000
PICTURE = struct.pack(f"<{RAM // 4}I", *(0xE3A07000 | zlib.crc32(struct.pack("<I", i)) & 0xFFF for i in range(RAM // 4)))


def c6(m, op2, t, load=False):
    return 0xEE060F10 | t << 12 | op2 << 5 | m | load << 20


def play(r):
    regions = {}
    pool = [r.randrange(0x5000, RAM) & -32 for _ in range(3)]
    for n in r.sample(range(16), r.randrange(1, 9)):
        bits = r.choice([5, 6, 7, 8, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 32, r.randrange(5, 33)])
        base = r.choice(pool) ^ (r.choice([0, 32, 256, 4096]) if r.random() < 0.3 else 0)
        if r.random() < 0.95:
            base &= -(1 << bits)
        out = r.getrandbits(8) if r.random() < 0.4 else 0
        rights = r.choice([0, 1, 2, 3, 3, 3, 5, 6, r.randrange(8)]) << 8 | (0x1000 if r.random() < 0.2 else 0) | r.getrandbits(6)
        regions[n] = base, out << 8 | bits - 1 << 1 | (r.random() < 0.95), rights
    if r.random() < 0.95:
        regions[15] = CODE, 11 << 1 | 1, 3 << 8
    on, start, user = r.random() < 0.97, r.random() < 0.5, r.random() < 0.4
    way, n = r.choice(["read", "read", "write", "write", "jump", "read as a program", "write as a program", "two words"]), r.randrange(3)
    va = r.choice(pool) + r.choice([0, r.randrange(0, 64, 4), r.randrange(0, 0x1000, 4), r.randrange(0x1000), -4])
    align = 4 if way in ("jump", "two words") else (4, 1, 2)[n]
    va = va % (RAM - 16) & -align
    parts = any(size & 1 and (base ^ va) >> max(10, (size >> 1 & 31) + 1) == 0 and (size >> 1 & 31) < (12 if size >> 8 else 9) for base, size, _ in regions.values())
    code, words = [], []
    for i, (base, size, rights) in sorted(regions.items()):
        for m, op2, v in ((2, 0, i), (1, 0, base), (1, 2, size), (1, 4, rights)):
            code += [None, c6(m, op2, 2)]
            words.append(v)
    code += [None, 0xEE012F10]
    words.append(0x00C50078 | on | start << 17)
    code += [c6(1, 0, 3, True), c6(1, 2, 4, True), c6(1, 4, 5, True), 0xEE106F90]
    if user:
        # msr cpsr_c, #0x10
        code.append(0xE321F010)
    code.append({
        "read": (0xE5901000, 0xE5D01000, 0xE1D010B0)[n],
        "write": (0xE5801000, 0xE5C01000, 0xE1C010B0)[n],
        "read as a program": (0xE4B01000, 0xE4F01000, 0xE4B01000)[n],
        "write as a program": (0xE4A01000, 0xE4E01000, 0xE4A01000)[n],
        "two words": 0xE8900102,
        "jump": 0xE12FFF10,
    }[way])
    count = len(code) + (way == "jump")
    table = iter(range(len(words)))
    code = [0xE59F2000 | (len(code) + next(table)) * 4 - i * 4 - 8 if w is None else w for i, w in enumerate(code)]

    uc = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_ARM)
    uc.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_R5F)
    uc.mem_map(0, RAM)
    uc.mem_write(0, PICTURE)
    uc.mem_write(CODE, struct.pack(f"<{len(code + words)}I", *code, *words))
    uc.reg_write(a.UC_ARM_REG_R0, va)
    uc.reg_write(a.UC_ARM_REG_R1, r.getrandbits(32))
    before = uc.mem_read(0, RAM)
    told, at = [], []
    uc.hook_add(u.UC_HOOK_INTR, lambda uc, n, _: (told.append(n), at.append(uc.reg_read(a.UC_ARM_REG_PC)), uc.emu_stop()))
    try:
        uc.emu_start(CODE, 0xFFFFFFF0, count=count)
        end = "ok" if not told else f"exception {told}"
    except u.UcError as e:
        end = f"error {e.errno} {told}"
    after = uc.mem_read(0, RAM)
    changed = [] if before == after else [f"{i:x}: {x:02x} {y:02x}" for i, (x, y) in enumerate(zip(before, after)) if x != y]
    got = [uc.reg_read(getattr(a, f"UC_ARM_REG_R{i}")) for i in range(9)] + at[:1]
    text = ", ".join(f"{i}: {base:x} {size:x} {rights:x}" for i, (base, size, rights) in sorted(regions.items()))
    return {
        "what": f"{way} {align} at {va:#x} {'program' if user else 'system'}{'' if on else ' off'}{' start' if start else ''}{' parts' if parts else ''}, regions {text}",
        "end": end,
        "registers": [hex(x) for x in got],
        "changed": changed,
    }


def reason(x, y):
    """Explains differences according to chapter B5 of the ARMv7-A/R manual."""
    if "jump" in x["what"] and " parts," in x["what"] and x["end"] == "exception [3]" and y["end"] == "ok":
        return "code in 1 KB with mixed access rights: Unicorn never runs it"
    if "jump" in x["what"] and x["end"] == "exception [3]" and y["end"] == "ok" and int(x["registers"][-1], 16) == int(x["registers"][0], 16) + 4:
        return "a jump to the last instruction before memory that may not be executed: Unicorn also checks the next one"
    if "write" in x["what"] and " parts," in x["what"] and x["end"] == "exception [4]" and y["end"] == "ok" and int(x["registers"][0], 16) % 4:
        return "a misaligned write to 1 KB with mixed access rights: Unicorn denies it"
    if "two words" in x["what"] and x["end"] == y["end"] == "exception [4]" and x["registers"][:1] + x["registers"][2:] == y["registers"][:1] + y["registers"][2:]:
        return "the registers after a load that was aborted halfway: undefined in the manual"
