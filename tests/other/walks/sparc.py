"""Page tables of a SPARC V8 (LEON3).

Covers contexts, three levels of tables and entries that end the walk early, all eight kinds of
access rights, reads, writes, jumps and atomic accesses in supervisor and in user mode, the address
spaces for user data and for memory without translation, probes, and the fault status. All words of
memory are `add %g0, number, %g7`, which identifies their address.
"""
import struct
import zlib

import unicorn as u
from unicorn import sparc_const as s

RAM, CODE, TABLES, CONTEXTS = 0x100000, 0x4000, 0x80000, 0x90000
PICTURE = struct.pack(f">{RAM // 4}I", *(0x8E002000 | zlib.crc32(struct.pack("<I", i)) & 0xFFF for i in range(RAM // 4)))
NOP = 0x01000000
LEVELS = ((24, 8), (18, 6), (12, 6))


def alt(op3, rd, rs1, asi, rs2=0):
    return 3 << 30 | rd << 25 | op3 << 19 | rs1 << 14 | asi << 5 | rs2


class Tables:
    def __init__(self, r):
        self.r, self.mem, self.at = r, {}, TABLES

    def new(self, bits):
        size = 4 << bits
        self.at = (self.at + size - 1) & -size
        self.at += size
        return self.at - size

    def put(self, place, va, wrong):
        """Builds the tables that lead from an entry of the context table to a page."""
        r = self.r
        for level in range(4):
            if place in self.mem and (level == 3 or self.mem[place] & 3 != 1):
                return
            if place not in self.mem and (level == 3 or wrong and r.random() < 0.2):
                kind = 2 if not wrong or r.random() < 0.9 else r.choice([0, 1, 3])
                size = 1 << (32, 24, 18, 12)[level]
                real = (r.randrange(0x10, 0x60) << 12 if wrong else CODE) & -size
                self.mem[place] = real >> 4 | r.choice([0, 0x80]) | r.choice([0, 0x20, 0x60]) | (r.choice([3, 3, 3, r.randrange(8)]) if wrong else 3) << 2 | kind
                return
            if place not in self.mem:
                self.mem[place] = self.new(LEVELS[level][1]) >> 4 | 1
            shift, bits = LEVELS[level]
            place = (self.mem[place] & ~3) << 4 | (va >> shift & (1 << bits) - 1) << 2


def play(r):
    t = Tables(r)
    context = r.choice([0, 0, 1, r.randrange(256)])
    pool = [r.getrandbits(32) & -0x1000 for _ in range(3)]
    pool += [(pool[0] ^ 1 << r.randrange(12, 32)) & -0x1000 for _ in range(2)]
    pool.append((pool[1] + 0x1000) & 0xFFFFFFFF)
    root = CONTEXTS + 4 * context
    if r.random() < 0.05:
        t.mem[root] = 0xE
    t.put(root, CODE, False)
    pool = [va & ~0xF00000 if r.random() < 0.7 else va for va in pool]
    for va in pool:
        if va >> 12 != CODE >> 12:
            t.put(root, va, True)
    va = r.choice(pool) + r.choice([0, r.randrange(0, 0x1000, 4), 0xFF8, 0xFFC, r.randrange(0x1000)])
    system = r.random() < 0.6
    ways = ["read", "read", "write", "write", "jump", "swap", "bytes at once"]
    if system:
        ways += ["read of the program", "write of the program", "read without tables", "write without tables", "probe", "probe", "read as code"]
    way = r.choice(ways)
    n = r.choice([0, 1, 2, 3])
    asi = r.choice([3, 0x18]) if way == "probe" else 0
    if way in ("jump", "swap", "probe"):
        n = 0
    if "without" in way:
        va = r.randrange(0x10000, 0x60000)
    align = {0: 4, 1: 1, 2: 2, 3: 8}[n]
    if way == "bytes at once":
        align = 1
    if way == "probe":
        va = va & -0x1000 | r.randrange(5) << 8
    elif r.random() < 0.97 or way == "jump":
        va &= -align
    on = r.random() < 0.95

    code = [alt(0x14, 1, 5, 4), alt(0x14, 2, 6, 4), alt(0x14, 3, 0, 4), NOP, NOP, NOP]
    if not system:
        # wr %g0, -4064, %psr: enables floating point and traps
        code += [0x81883020, NOP, NOP, NOP]
    count = len(code)
    load, store = 0x10 | n, 0x14 | n
    code.append({
        "read": lambda: alt(n, 18, 16, 0),
        "write": lambda: alt(4 | n, 18, 16, 0),
        "jump": lambda: 0x81C00000 | 16 << 14 | 1 << 13,
        "swap": lambda: alt(0xF, 18, 16, 0),
        "bytes at once": lambda: alt(0xD, 18, 16, 0),
        "read of the program": lambda: alt(load, 18, 16, 0xA),
        "write of the program": lambda: alt(store, 18, 16, 0xA),
        "read without tables": lambda: alt(load, 18, 16, 0x20),
        "write without tables": lambda: alt(store, 18, 16, 0x20),
        "read as code": lambda: alt(load, 18, 16, r.choice([8, 9])),
        "probe": lambda: alt(0x10, 18, 16, asi),
    }[way]())
    count += 1
    if way == "jump":
        code.append(NOP)

    uc = u.Uc(u.UC_ARCH_SPARC, u.UC_MODE_SPARC32 | u.UC_MODE_BIG_ENDIAN)
    uc.ctl_set_cpu_model(s.UC_CPU_SPARC32_LEON3)
    uc.mem_map(0, RAM)
    uc.mem_write(0, PICTURE)
    uc.mem_write(TABLES, bytes(0x20000))
    for at, v in t.mem.items():
        uc.mem_write(at, struct.pack(">I", v))
    uc.mem_write(CODE, struct.pack(f">{len(code)}I", *code))
    uc.reg_write(s.UC_SPARC_REG_PSR, 0x10E0 if r.random() < 0.9 else 0x10C0)
    for name, v in dict(G1=CONTEXTS >> 4, G2=context, G3=on | 0, G5=0x100, G6=0x200, L0=va, L2=r.getrandbits(32), L3=r.getrandbits(32)).items():
        uc.reg_write(getattr(s, f"UC_SPARC_REG_{name}"), v)
    before = uc.mem_read(0, RAM)
    told = []
    uc.hook_add(u.UC_HOOK_INTR, lambda uc, n, _: (told.append(n), uc.emu_stop()))
    try:
        uc.emu_start(CODE, va + 4 if way == "jump" else CODE + 0x800, count=0 if way == "jump" else count)
        end = "ok" if not told else f"trap {told}"
    except u.UcError as e:
        end = f"error {e.errno} {told}"
    after = uc.mem_read(0, RAM)
    changed = [] if before == after else [f"{i * 4:x}: {before[i * 4:i * 4 + 4].hex()} {after[i * 4:i * 4 + 4].hex()}" for i in range(RAM // 4) if before[i * 4:i * 4 + 4] != after[i * 4:i * 4 + 4]]
    names = ("G7", "L0", "L2", "L3", "PC")
    got = [hex(uc.reg_read(getattr(s, f"UC_SPARC_REG_{n}")) & 0xFFFFFFFF) for n in names]
    if system and end != "ok":
        # status and address of the fault: lda [%g5]4, %o0 ; lda [%g6]4, %o1
        uc.reg_write(s.UC_SPARC_REG_G5, 0x300)
        uc.reg_write(s.UC_SPARC_REG_G6, 0x400)
        uc.mem_write(CODE + 0x100, struct.pack(">2I", alt(0x10, 8, 5, 4), alt(0x10, 9, 6, 4)))
        try:
            uc.emu_start(CODE + 0x100, CODE + 0x108, count=2)
            got += [hex(uc.reg_read(getattr(s, f"UC_SPARC_REG_{n}")) & 0xFFFFFFFF) for n in ("O0", "O1")]
        except u.UcError as e:
            got += [f"status: error {e.errno}"]
    return {
        "what": f"{way} {align} at {va:#x} {'system' if system else 'user'} context {context}{'' if on else ' off'} asi {asi}{", one entry for 4 GB" if t.mem[root] & 3 == 2 else ""}",
        "end": end,
        "registers": got,
        "changed": changed,
    }


def status(x):
    """Removes from the registers what Unicorn does not report in the fault status.

    This is the level of an entry that denies the access, the offset in the page, and the bit for a
    status that was overwritten before it was read.
    """
    r = x["registers"]
    if len(r) < 7:
        return r
    v, at = int(r[5], 16), int(r[6], 16)
    return r[:5] + [v & ~(0x301 if v >> 2 & 7 in (2, 3) else 1), at & -0x1000]


def reason(a, b):
    """Explains differences by appendix H of "The SPARC Architecture Manual, Version 8"."""
    if all(a[k] == b[k] for k in ("end", "changed")) and status(a) == status(b):
        return "the status of a fault: Unicorn reports level 0 for an entry that denies the access, and no offset in the page"
    if "one entry" in a["what"]:
        return "a 4 GB page in the context table: not supported by Unicorn"
    if "as code" in a["what"]:
        return "a load from the address space for code: Unicorn raises the trap for instruction accesses, and searches another memory"
    if "jump" in a["what"] and b["end"] == "ok" and "ffc" in a["what"]:
        return "a run that ends after a page: Unicorn runs one instruction too many"
    if "jump" in a["what"] and a["end"] == b["end"] == "ok" and a["registers"] == b["registers"] and set(a["changed"]) < set(b["changed"]) and "ff8" in a["what"]:
        return "the last instructions of a page: Pretend reads code ahead, which marks the next page as used"
    if "probe" in a["what"] and int(a["registers"][2], 16) & 3 == 2 and b["registers"][2] == "0x0" and a["end"] == b["end"]:
        return "a probe for one level if the walk ends before it: 0 in the manual, the last entry in Unicorn"
