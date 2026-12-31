"""Address segments and TLB of MIPS, for ../tables.py."""
import struct

import unicorn as u
from unicorn import mips_const as M

RAM, CODE = 0x100000, 0x10000
R = [getattr(M, f"UC_MIPS_REG_{i}") for i in range(32)]
KSEG0 = 0xFFFFFFFF80000000
EHB = 0xC0
ERL = 4


def picture():
    """Memory in which every word identifies its address and is an executable addiu."""
    return b"".join(struct.pack(">I", 0x24000000 | (2, 3, 5, 6)[i >> 16] << 16 | i & 0xFFFF) for i in range(RAM // 4))


class Form:
    def __init__(self, bits, model, inhibit):
        self.bits, self.model, self.inhibit = bits, model, inhibit

    def accesses(self, R):
        """Runs random accesses on one machine with one random table.

        All random values of an access are drawn before it runs.
        """
        wide = self.bits == 64
        mfc, mtc = (0x40200000, 0x40A00000) if wide else (0x40000000, 0x40800000)
        to = lambda reg, d, sel=0: mtc | reg << 16 | d << 11 | sel
        uc = u.Uc(u.UC_ARCH_MIPS, (u.UC_MODE_MIPS64 if wide else u.UC_MODE_MIPS32) | u.UC_MODE_BIG_ENDIAN)
        uc.ctl_set_cpu_model(self.model)
        uc.mem_map(0, RAM)
        image = PICTURE
        uc.mem_write(0, image)
        low = (1 << self.bits) - 1

        def kernel(at, words, regs):
            for r, v in regs.items():
                uc.reg_write(REGS[r], v & low)
            uc.reg_write(M.UC_MIPS_REG_CP0_STATUS, 0x20000000 | ERL)
            uc.mem_write(at, struct.pack(f">{len(words)}I", *words))
            uc.emu_start((KSEG0 | at) & low, (KSEG0 | at + 4 * len(words)) & low)

        def entry(i, hi, lo0, lo1, mask, how=2):
            kernel(0x400, [to(8, 10), to(9, 2), to(10, 3), 0x40800000 | 11 << 16 | 5 << 11, 0x40800000 | 12 << 16, EHB, 0x42000000 | how, EHB, 0, 0],
                   {8: hi, 9: lo0, 10: lo1, 11: mask, 12: i})

        inhibit = R.choice([0, 1, 2, 3, 3]) if self.inhibit else 0
        kernel(0x300, [0x40800000 | 8 << 16 | 5 << 11 | 1, EHB, 0, 0], {8: inhibit << 30 | R.randrange(2) << 27})
        top = 62 if wide else 30
        entry(0, CODE, CODE >> 6 | 7, (CODE | 0x1000) >> 6 | 7, 0)
        seen, asids = [], [R.randrange(256) for _ in range(2)]
        for i in range(1, 14):
            mask = R.choice([0, 0, 0, 0, 0x6000, 0x6000, 0x1E000, 0x7E000, 0x1FE000, 0x7FE000, 0x1FFFE000])
            if seen and R.random() < 0.5:
                va = R.choice(seen) ^ 1 << R.randrange(13, 24)
            elif wide and R.random() < 0.5:
                va = R.choice([0, 0, 1, 3]) << 62 | R.getrandbits(R.choice([32, 40, 42]))
            else:
                va = R.choice([R.getrandbits(31), 0xC0000000 | R.getrandbits(30)])
                va |= 0xFFFFFFFF00000000 if wide and va >> 31 else 0
            if va >> 14 == CODE >> 14:
                continue
            seen.append(va)
            glob = R.random() < 0.3
            lo = []
            for _ in range(2):
                lo.append(R.randrange(RAM >> 12) << 6 | R.randrange(8) << 3 | (R.random() < 0.7) << 2 | (R.random() < 0.9) << 1 | glob | (R.random() < 0.15) << top | (R.random() < 0.15) << top + 1)
            entry(i, va & ~0x1FFF | R.choice(asids), *lo, mask)
        for _ in range(40):
            what = R.choice(["read", "read", "byte", "write", "store", "run", "probe", "get"])
            va = R.choice(seen) ^ (R.choice([0, 0, 0, 1 << R.randrange(12, 28)]) | R.randrange(1 << 13))
            if R.random() < 0.15:
                va = R.choice([0x80000000, 0xA0000000, 0xE0000000, 0]) | R.randrange(RAM)
                va |= 0xFFFFFFFF00000000 if wide and va >> 31 else 0
            elif wide and R.random() < 0.1:
                va = R.choice([2 << 62 | R.randrange(8) << 59 | R.randrange(RAM), va | 1 << R.randrange(36, 62), va ^ R.randrange(1, 4) << 62])
            va &= ~3 if what not in ("byte", "store") else ~0
            asid, exl = R.choice(asids), R.random() < 0.15
            level = R.choice([0, 0, 0, 1, 2, 2])
            status = 0x20000000 | level << 3 | exl << 1 | (R.randrange(8) << 5 if wide and R.random() < 0.7 else 0xE0 if wide else 0)
            if what in ("probe", "get"):
                if what == "probe":
                    va &= ~(1 << 63) if wide and va >> 62 == 2 else ~0
                    kernel(0x500, [to(8, 10), EHB, 0x42000008, EHB, 0x40020000, 0x40030000, 0, 0], {8: va & ~0x1FFF | asid})
                else:
                    kernel(0x500, [0x40880000, EHB, 0x42000001, EHB, mfc | 2 << 16 | 10 << 11, mfc | 3 << 16 | 2 << 11, mfc | 5 << 16 | 3 << 11, 0x40000000 | 6 << 16 | 5 << 11, 0, 0], {8: R.randrange(14)})
                yield f"{what} {va:#x} {asid}", " ".join(hex(uc.reg_read(REGS[r])) for r in ((2, 3) if what == "probe" else (2, 3, 5, 6)))
                continue
            kernel(0x500, [to(8, 10), EHB, 0, 0], {8: asid})
            for r, v in {4: va, 7: 0x11223344, 2: 1, 3: 1, 5: 1, 6: 1}.items():
                uc.reg_write(REGS[r], v)
            uc.reg_write(M.UC_MIPS_REG_CP0_STATUS, status)
            told = []
            h = uc.hook_add(u.UC_HOOK_INTR, lambda uc, n, _: (told.append(n), uc.emu_stop()))
            at = va if what == "run" else CODE
            uc.mem_write(CODE, struct.pack(">I", {"read": 0x8C820000, "byte": 0x90820000, "write": 0xAC870000, "store": 0xA0870000, "run": 0}[what]))
            try:
                uc.emu_start(at, at + 8, count=1)
                end = f"exception {told}" if told else "ok"
            except u.UcError as e:
                end = f"exception {told}" if told else f"error {e.errno}"
            uc.hook_del(h)
            if end == "ok":
                now = bytes(uc.mem_read(0, RAM))
                same = 0 if now[:0x1000] == image[:0x1000] else None
                changed = [p for p in range(0x1000, RAM, 0x1000) if p != CODE and now[p:p + 0x1000] != image[p:p + 0x1000]]
                if changed:
                    p = changed[0]
                    end += " written " + ", ".join(hex(p + i) for i in range(0x1000) if now[p + i] != image[p + i])
                    uc.mem_write(p, image[p:p + 0x1000])
                else:
                    end += " " + " ".join(hex(uc.reg_read(REGS[r])) for r in (2, 3, 5, 6))
            uc.mem_write(CODE, image[CODE:CODE + 4])
            yield f"{what} {va:#x} asid {asid} {'kernel supervisor user'.split()[level]}{' exl' if exl else ''}{f' x{status >> 5 & 7}' if wide else ''} inhibit {inhibit}", end

    def known(self, what, theirs, ours):
        return None


REGS, PICTURE = R, picture()
FORMS = {
    "mips32": Form(32, M.UC_CPU_MIPS32_P5600, True),
    "mips32-24k": Form(32, M.UC_CPU_MIPS32_24KF, False),
    "mips64": Form(64, M.UC_CPU_MIPS64_MIPS64R2_GENERIC, False),
    "mips64-r6": Form(64, M.UC_CPU_MIPS64_I6400, True),
}
