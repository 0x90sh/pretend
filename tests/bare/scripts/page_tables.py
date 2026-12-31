"""Random page tables of ARM64, ARM and RISC-V: access rights and translated addresses."""
import random
import struct
import zlib

import unicorn as u
from unicorn import arm64_const as a64, arm_const as a32, riscv_const as rv

RAM, CODE, TABLES = 0x800000, 0x10000, 0x400000
R = random.Random(5)


class Tables:
    """Page tables with `levels` levels of `step` index bits, for pages of `1 << page` bytes."""

    def __init__(self, step, page, levels, size, first=None):
        self.step, self.page, self.levels, self.size = step, page, levels, size
        self.mem, self.at = {}, TABLES
        self.root = self.new(first)

    def new(self, bits=None):
        n = max((1 << (bits or self.step)) * self.size, 1 << 10)
        at = (self.at + n - 1) & -n
        self.at = at + n
        return at

    def put(self, va, level, leaf, link):
        """Sets the entry of an address at a level.

        `link` creates an entry that points to the next table.
        """
        t = self.root
        for i in range(self.levels):
            shift = self.page + self.step * (self.levels - 1 - i)
            at = t + (va >> shift & (1 << self.step) - 1) * self.size
            if i == level:
                self.mem[at] = leaf
                return
            old = self.mem.get(at)
            if old is None or old[1] is None:
                old = self.mem[at] = (link(t2 := self.new()), t2)
            t = old[1]

    def write(self, uc):
        for at, (v, _) in self.mem.items():
            uc.mem_write(at, v.to_bytes(self.size, "little"))


def picture(words):
    """Memory in which every word identifies its address and is an executable instruction."""
    return struct.pack(f"<{RAM // 4}I", *(words(zlib.crc32(struct.pack("<I", i))) for i in range(RAM // 4)))


def run(arch, mode, model, regs, code, image, tables, count, results):
    """Runs one access on a new machine and describes the result."""
    uc = u.Uc(arch, mode)
    if model is not None:
        uc.ctl_set_cpu_model(model)
    uc.mem_map(0, RAM)
    uc.mem_write(0, image)
    uc.mem_write(TABLES, bytes(tables.at - TABLES))
    tables.write(uc)
    uc.mem_write(CODE, b"".join(x.to_bytes(4, "little") for x in code))
    before = zlib.crc32(uc.mem_read(0, RAM))
    for r, v in regs.items():
        uc.reg_write(r, v)
    if arch == u.UC_ARCH_ARM64:
        try:
            # Unicorn uses 32-bit tables unless SCR_EL3.RW says that the level below is 64-bit
            uc.cpr_write(3, 6, 1, 1, 0, 1 << 10)
        except u.UcError:
            pass
    told = []
    uc.hook_add(u.UC_HOOK_INTR, lambda uc, n, _: (told.append(n), uc.emu_stop()))
    try:
        uc.emu_start(CODE, 0x700000, count=count)
        end = "ok" if not told else f"exception {told}"
    except u.UcError as e:
        end = f"error {e.errno} {told}"
    if not told and end == "ok":
        end += " " + " ".join(hex(uc.reg_read(r)) for r in results)
    changed = zlib.crc32(uc.mem_read(0, RAM)) != before
    return end + (" written" if changed else "")


def report(name, n, what, end):
    print(f"{name} {n} {what}: {end}")


def long_tables(granule, bits, chance=0.1, far=True):
    """Random entries of LPAE and ARMv8. Returns the tables and the addresses worth testing."""
    step = granule - 3
    levels = -(-(bits - granule) // step)
    t = Tables(step, granule, levels, 8, bits - granule - step * (levels - 1))
    flags = lambda p, *all: sum(b for b in all if R.random() < p)
    link = lambda at: at | 3 | flags(chance, 1 << 59, 1 << 60, 1 << 61, 1 << 62)
    seen = []
    for _ in range(14):
        va = R.getrandbits(bits) if R.random() < 0.6 or not seen else seen[-1] ^ 1 << R.randrange(granule, bits)
        depth = R.choice([levels - 1] * 4 + [max(levels - 2, 0), max(levels - 3, 0)])
        real = levels - 1 - depth
        if real == 2 and granule != 12:
            depth, real = depth + 1, 1
        shift = granule + step * real
        pa = R.randrange(RAM) >> shift << shift
        e = pa | (1 if real else 3) | R.randrange(4) << 6 | R.randrange(8) << 2 | R.randrange(4) << 8
        e |= flags(0.92, 1 << 10) | flags(0.25, 1 << 53, 1 << 54)
        if R.random() < 0.05:
            e &= ~1
        if R.random() < 0.05 and far:
            e |= 1 << R.choice([33, 38, 45])
        t.put(va, depth, (e, None), link)
        seen.append(va)
    t.put(CODE, levels - 1, (CODE >> granule << granule | 3 | 3 << 6 | 1 << 10, None), lambda at: at | 3)
    return t, seen


msr = lambda op1, n, m, op2, t: 0xD5180000 | op1 << 16 | n << 12 | m << 8 | op2 << 5 | t
mrs = lambda *a: msr(*a) | 1 << 21
ISB, ERET = 0xD5033FDF, 0xD69F03E0
SHAPES = {"read": 0xF9400020, "write": 0xF9000020, "byte": 0x39000020, "ldtr": 0xF8400820, "sttr": 0xF8000820}


def arm64(n):
    granule = R.choice([12, 12, 12, 14, 16])
    bits, high = R.randrange(max(25, granule + 5), 49), R.random() < 0.3
    # Unicorn accepts addresses that are out of range, a processor does not
    size = R.choice([5, 5, 5, 0, 1])
    t, seen = long_tables(granule, bits, far=size == 5)
    low_t = t
    if high:
        low_t, _ = long_tables(granule, bits, 0)
        low_t.mem = {a + 0x180000: ((v[0] + 0x180000 if v[1] else v[0]), None) for a, v in low_t.mem.items()}
        t.mem.update(low_t.mem)
    root0 = low_t.root + (0x180000 if high else 0)
    tcr = (64 - bits) * 0x10001 | {12: 0, 14: 2, 16: 1}[granule] << 14 | {12: 2, 14: 1, 16: 3}[granule] << 30
    tcr |= size << 32 | R.randrange(4) << 37
    sctlr = 0x30D00800 | 1 | R.choice([0, 0, 0, 1 << 19])
    image = PICTURES["arm64"]
    x = [getattr(a64, f"UC_ARM64_REG_X{i}") for i in range(29)]
    for k in range(12):
        va = R.choice(seen) & -(1 << granule) | R.randrange(1 << granule) & ~7
        if R.random() < 0.1:
            va ^= 1 << R.randrange(granule, 56)
        if high:
            va |= -1 << bits & (1 << 64) - 1
        if R.random() < 0.15:
            va = va & (1 << 56) - 1 | R.randrange(256) << 56
        user = R.random() < 0.4
        what = R.choice(["read", "read", "write", "byte", "run"] + ([] if user else ["ldtr", "sttr", "at"]))
        code = [msr(0, 2, 0, 0, 10), msr(0, 2, 0, 1, 11), msr(0, 2, 0, 2, 12), msr(0, 10, 2, 0, 13), ISB, msr(0, 1, 0, 0, 14), ISB]
        regs = {x[10]: root0, x[11]: t.root, x[12]: tcr, x[13]: 0xFF_44_0C_08_04_BB_00_EE, x[14]: sctlr, x[1]: va, x[0]: 0x1122334455667788}
        pan = not user and R.random() < 0.3
        if pan:
            code.append(0xD500419F)
        if user or what == "run":
            code += [msr(0, 4, 0, 0, 15), msr(0, 4, 0, 1, 16), ERET]
            regs |= {x[15]: 0 if user else 5, x[16]: va if what == "run" else CODE + 4 * len(code)}
        out = [x[5], x[0]]
        if what == "at":
            code += [0xD5087800 | R.randrange(4) << 5 | 1, ISB, mrs(0, 7, 4, 0, 0)]
        elif what != "run":
            code.append(SHAPES[what])
        count = len(code) + (what == "run")
        end = run(u.UC_ARCH_ARM64, u.UC_MODE_ARM, a64.UC_CPU_ARM64_MAX, regs, code, image, t, count, out)
        report("arm64", f"{n}.{k}", f"{granule} {bits} {what} {va:#x} {'user' if user else 'kernel'}{' pan' if pan else ''}", end)


mcr = lambda n, m, op2, t: 0xEE000F10 | n << 16 | t << 12 | op2 << 5 | m
SHAPES32 = {"read": 0xE5910000, "write": 0xE5810000, "half": 0xE1C100B0, "ldrt": 0xE4B10000, "strt": 0xE4A10000}


def short_tables(kind, late):
    """Random sections, large and small pages.

    `kind` selects the `new` or `old` format of entries. `late` adds entries that the kernel may not
    execute.
    """
    t = Tables(12, 20, 1, 4, 12)
    second, seen = {}, []
    for _ in range(16):
        va = R.getrandbits(32) if R.random() < 0.6 or not seen else seen[-1] ^ 1 << R.randrange(12, 26)
        i, domain = va >> 20, R.choice([0, 0, 0, 1, 2]) << 5
        at = t.root + 4 * i
        rights = R.randrange(4)
        more = 0 if kind == "old" else R.choice([0, 0, 1])
        never = kind == "new" and R.random() < 0.2
        if R.random() < 0.35 and at not in second:
            e = (R.randrange(RAM) >> 20 << 20) | 2 | domain | rights << 10 | more << 15 | never << 4
            if late and R.random() < 0.2:
                e |= 1
            if kind == "new" and R.random() < 0.15:
                e = e & 0xFF00FE1F & ~(0xF << 5) | 1 << 18
            t.mem[at] = (e, None)
        elif at in second or at not in t.mem:
            if at not in second:
                second[at] = t.new(8)
                t.mem[at] = (second[at] | 1 | domain | (late and R.random() < 0.1) << 2, None)
            e = R.randrange(RAM) >> 12 << 12
            if R.random() < 0.3:
                e = e & ~0xFFFF | 1 | never << 15
                where = [(va >> 12 & 0xF0) + j for j in range(16)]
            else:
                e |= 2 | (never if kind == "new" else 0)
                where = [va >> 12 & 255]
            e |= rights * 0x55 << 4 if kind == "old" else rights << 4 | more << 9
            for j in where:
                t.mem[second[at] + 4 * j] = (e, None)
        seen.append(va)
    at = t.root
    t.mem[at] = (2 | (1 << 15 | 3 << 10 if kind == "new" else 3 << 10), None)
    return t, seen


def arm(n):
    # with WXN writable memory never executes, which Unicorn ignores for short descriptors
    form = R.choice(["new", "new", "old", "long"])
    ttbcr = 0
    model = {"new": R.choice([a32.UC_CPU_ARM_CORTEX_A8, a32.UC_CPU_ARM_CORTEX_A15, a32.UC_CPU_ARM_1176]), "old": a32.UC_CPU_ARM_926, "long": a32.UC_CPU_ARM_CORTEX_A15}[form]
    if form == "long":
        t, seen = long_tables(12, 32, far=False)
        ttbcr = 1 << 31
    else:
        t, seen = short_tables(form, model == a32.UC_CPU_ARM_CORTEX_A15)
        if form == "new" and R.random() < 0.3:
            ttbcr = R.randrange(1, 4)
    late = model not in (a32.UC_CPU_ARM_926, a32.UC_CPU_ARM_1176)
    sctlr = 0x50078 | (0 if form == "old" else 1 << 23) | 1 | (R.choice([0, 1 << 29]) if form == "new" and late else 0) | (R.choice([0, 1 << 19, 1 << 20]) if form == "long" else 0)
    image = PICTURES["arm"]
    r = [getattr(a32, f"UC_ARM_REG_R{i}") for i in range(13)]
    for k in range(12):
        va = (R.choice(seen) & ~0xFFF | R.randrange(4096) & ~3) ^ (1 << R.randrange(12, 32) if R.random() < 0.1 else 0)
        user = R.random() < 0.4
        what = R.choice(["read", "read", "write", "half", "run"] + ([] if user else ["ldrt", "strt"] + (["at"] if late else [])))
        code = [mcr(2, 0, 0, 2), mcr(2, 0, 1, 3)] + ([] if form == "old" else [mcr(2, 0, 2, 4)]) + [mcr(3, 0, 0, 5), mcr(1, 0, 0, 6)]
        regs = {r[2]: t.root, r[3]: t.root, r[4]: ttbcr, r[5]: R.choice([0x15, 0x1D, 0x11, 0x15]) | 0x55555540, r[6]: sctlr, r[1]: va, r[0]: 0x11223344}
        if user:
            code.append(0xE321F010)
        if what == "run":
            code.append(0xE12FFF11)
        elif what == "at":
            code += [0xEE070F18 | R.randrange(4) << 5 | 1 << 12, 0xEE170F14] + ([] if form == "long" else [0xE3C00C02])
        else:
            code.append(SHAPES32[what])
        end = run(u.UC_ARCH_ARM, u.UC_MODE_ARM, model, regs, code, image, t, len(code) + (what == "run"), [r[5], r[0]])
        report("arm", f"{n}.{k}", f"{form} {what} {va:#x} {'user' if user else 'kernel'}", end)


csrw = lambda c, r: c << 20 | r << 15 | 1 << 12 | 0x73
MRET = 0x30200073


def riscv(n):
    wide = R.random() < 0.7
    levels, step, size = (R.choice([3, 4]), 9, 8) if wide else (2, 10, 4)
    bits, image = 12 + step * levels, PICTURES["riscv"]
    x = [getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32)]
    t, seen = Tables(step, 12, levels, size), []
    for _ in range(14):
        va = R.getrandbits(bits) if R.random() < 0.6 or not seen else seen[-1] ^ 1 << R.randrange(12, bits)
        depth = R.choice([levels - 1] * 4 + [levels - 2, max(levels - 3, 0)])
        shift = 12 + step * (levels - 1 - depth)
        pa = R.randrange(RAM) >> shift << shift
        if R.random() < 0.05:
            pa |= 1 << 12
        e = pa >> 2 | 1 | R.choice([1, 2, 3, 3, 4, 5, 5, 7, 7]) << 1 | R.choice([0, 16]) | R.choice([0, 0x40, 0xC0, 0xC0])
        if R.random() < 0.05:
            e &= ~1
        t.put(va, depth, (e, None), lambda at: at >> 2 | 1)
        seen.append(va)
    for k in range(12):
        va = R.choice(seen) & ~0xFFF | R.randrange(4096) & ~7
        if wide and va >> bits - 1:
            va |= -1 << bits & (1 << 64) - 1
        if R.random() < 0.1:
            va ^= 1 << R.randrange(12, 64 if wide else 32)
        level = R.choice([0, 1, 1, 3])
        what = R.choice(["read", "write", "run"]) if level < 3 else R.choice(["read", "write"])
        t.put(CODE, levels - 1, (CODE >> 2 | 0xCB | (16 if level == 0 else 0), None), lambda at: at >> 2 | 1)
        status = level << 11 | R.choice([0, 1 << 18]) | R.choice([0, 1 << 19])
        before = R.choice([0, 1])
        if level == 3:
            status = before << 11 | 1 << 17 | R.choice([0, 1 << 18]) | R.choice([0, 1 << 19])
        code = [csrw(0x180, 10), csrw(0x300, 11)]
        satp = t.root >> 12 | ({3: 8, 4: 9}[levels] << 60 if wide else 1 << 31)
        regs = {x[10]: satp, x[11]: status, x[6]: va, x[7]: 0x11223344}
        if level < 3:
            code += [csrw(0x341, 12), MRET]
            regs[x[12]] = va if what == "run" else CODE + 4 * len(code)
        if what != "run":
            code.append((3 if wide else 2) << 12 | 6 << 15 | (5 << 7 | 0x03 if what == "read" else 7 << 20 | 0x23))
        end = run(u.UC_ARCH_RISCV, u.UC_MODE_RISCV64 if wide else u.UC_MODE_RISCV32, None, regs, code, image, t, len(code) + (what == "run"), [x[5]])
        report("riscv", f"{n}.{k}", f"{bits} {what} {va:#x} level {level}", end)


PICTURES = {
    "arm64": picture(lambda h: 0xD2800005 | (h & 0xFFFF) << 5),
    "arm": picture(lambda h: 0xE3A05000 | h & 0xFFF),
    "riscv": picture(lambda h: (h & 0xFFF) << 20 | 0x293),
}
if __name__ == "__main__":
    for i in range(25):
        arm64(i)
        arm(i)
        riscv(i)
