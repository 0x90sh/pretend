"""Page tables of the 68040.

Covers pages of 4 and 8 KB, indirect entries, the transparent translation registers, and reads,
writes, jumps, MOVES and PTEST in supervisor and in user mode. Any part of the tables may be
invalid. All words of memory are `moveq`, which identifies their address.
"""
import struct
import zlib

import unicorn as u
from unicorn import m68k_const as m

RAM, CODE, TABLES = 0x100000, 0x4000, 0x80000
ROOTS = (TABLES, TABLES + 0x200)
PICTURE = struct.pack(f">{RAM // 2}H", *(0x7E00 | zlib.crc32(struct.pack("<I", i)) & 0xFF for i in range(RAM // 2)))


class Tables:
    def __init__(self, r, big):
        self.r, self.big, self.mem, self.at, self.far = r, big, {}, TABLES + 0x400, set()

    def new(self, size):
        self.at = (self.at + size - 1) & -size
        self.at += size
        return self.at - size

    def entry(self, wrong):
        """Lower bits of a table entry."""
        r = self.r
        return r.choice([0, 1]) if r.random() < wrong else r.choice([2, 3]) | (4 if r.random() < wrong else 0) | r.choice([0, 0, 8])

    def put(self, root, va, page, wrong):
        shift = 12 + self.big
        table = root
        for at, size in ((va >> 25, 0x200), (va >> 18 & 0x7F, 0x100 >> self.big)):
            place = table + at * 4
            if place not in self.mem:
                self.mem[place] = self.new(size) | self.entry(wrong)
            table = self.mem[place] & -size & 0xFFFFFFFF
        place = table + (va >> shift & (0x3F >> self.big)) * 4
        r = self.r
        kind = r.random()
        if wrong and kind < 0.15:
            far = self.new(4)
            self.mem[place] = far | 2
            self.far.add(va)
            place = far
            if r.random() < 0.15:
                page |= 2
        if page & 3 != 2:
            page |= r.choice([1, 3]) if r.random() >= wrong / 2 else 0
        self.mem[place] = page
        if va == CODE:
            for at in table_way(self.mem, root, va, self.big):
                self.mem[at] |= 8


def table_way(mem, root, va, big):
    one = root + (va >> 25) * 4
    two = (mem[one] & -0x200) + (va >> 18 & 0x7F) * 4
    return one, two, (mem[two] & -(0x100 >> big)) + (va >> 12 + big & (0x3F >> big)) * 4


def play(r):
    big = r.random() < 0.5
    size = 0x1000 << big
    t = Tables(r, big)
    pool = [r.getrandbits(32) & -size for _ in range(3)]
    pool += [(pool[0] ^ 1 << r.randrange(12 + big, 32)) & -size for _ in range(2)]
    pool.append((pool[1] + size) & 0xFFFFFFFF)
    pool = [va for va in pool if va >> 16 or va >> 12 < 0x3 or va >> 12 > 5]
    seen = {}
    for root in ROOTS:
        t.put(root, CODE, CODE | (0 if r.random() < 0.9 else 8), 0)
        for va in pool:
            if (root, va) in seen or r.random() < 0.1:
                continue
            seen[root, va] = 1
            bits = r.choice([0, 0, 0, 4, 0x80, 0x84]) | r.choice([0, 8, 0x18, 0x10]) | r.choice([0, 0x20, 0x40, 0x60, 0x300, 0x400])
            t.put(root, va, r.randrange(0x10, 0x60 if r.random() < 0.95 else 0x1000) << 12 & -size | bits, 0.1)
    for a in r.sample(pool, 1):
        off = r.choice([0, r.randrange(0, size, 4), r.randrange(0, size, 2), size - 2, size - 4, size - 1, r.randrange(size)])
        va = (a + off) & 0xFFFFFFFF
    system = r.random() < 0.6
    ways = ["read", "read", "write", "write", "jump"] + (["moves to", "moves from", "ptestr", "ptestw"] if system else [])
    way = r.choice(ways)
    sz = r.choice([1, 2, 4])
    if way == "jump":
        va = va & ~1 if va & 0xFFE != 0xFFE else va & ~3
    flat = [0] * 4
    for i in range(4):
        if r.random() < 0.15:
            mask = r.choice([0, 0, 1 << r.randrange(8), r.getrandbits(8)])
            flat[i] = (va >> 24 ^ (mask & r.getrandbits(8))) << 24 | mask << 16 | (0x8000 if r.random() < 0.9 else 0) | r.randrange(4) << 13 | r.choice([0, 0, 4]) | r.choice([0, 0x20, 0x300])
            if way != "jump" and i < 2 and va >> 24 == 0:
                flat[i] &= ~0x8000
    on = r.random() < 0.95
    function = r.choice([1, 2, 5, 6, 1, 5, 1, 5])

    code = b""
    movec = lambda n, v: struct.pack(">HIHH", 0x203C, v, 0x4E7B, n)
    for n, v in [(0x807, ROOTS[1]), (0x806, ROOTS[0]), (4, flat[0]), (5, flat[1]), (6, flat[2]), (7, flat[3]), (0, function), (1, function), (3, (0x8000 if on else 0) | (0x4000 if big else 0))]:
        code += movec(n, v)
    count = 18
    # lea va,a0 ; move.l #...,d1
    code += struct.pack(">HIHI", 0x41F9, va, 0x223C, r.getrandbits(32))
    count += 2
    if not system:
        # move #0,sr
        code += b"\x46\xfc\x00\x00"
        count += 1
    n = {1: 0, 2: 1, 4: 2}[sz]
    code += {
        "read": lambda: struct.pack(">H", 0x1210 + [0, 0x2000, 0x1000][n]),
        "write": lambda: struct.pack(">H", 0x1081 + [0, 0x2000, 0x1000][n]),
        "jump": lambda: b"\x4e\xd0",
        "moves to": lambda: struct.pack(">HH", 0x0E10 | n << 6, 0x1800),
        "moves from": lambda: struct.pack(">HH", 0x0E10 | n << 6, 0x1000),
        "ptestr": lambda: b"\xf5\x68",
        "ptestw": lambda: b"\xf5\x48",
    }[way]()
    count += 2 if way == "jump" else 1

    uc = u.Uc(u.UC_ARCH_M68K, u.UC_MODE_BIG_ENDIAN)
    # the constants of Unicorn are off by one
    uc.ctl_set_cpu_model(m.UC_CPU_M68K_M68040 if "pretend" in u.Uc.__module__ else m.UC_CPU_M68K_M68030)
    uc.mem_map(0, RAM)
    uc.mem_write(0, PICTURE)
    uc.mem_write(TABLES, bytes(0x10000))
    for at, v in t.mem.items():
        uc.mem_write(at, struct.pack(">I", v & 0xFFFFFFFF))
    uc.mem_write(CODE, code)
    uc.reg_write(m.UC_M68K_REG_SR, 0x2700)
    before = uc.mem_read(0, RAM)
    told = []
    uc.hook_add(u.UC_HOOK_INTR, lambda uc, n, _: (told.append(n), uc.emu_stop()))
    try:
        uc.emu_start(CODE, CODE + 0x800, count=count)
        end = "ok" if not told else f"exception {told}"
    except u.UcError as e:
        end = f"error {e.errno} {told}"
    after = uc.mem_read(0, RAM)
    changed = [] if before == after else [f"{i * 4:x}: {before[i * 4:i * 4 + 4].hex()} {after[i * 4:i * 4 + 4].hex()}" for i in range(RAM // 4) if before[i * 4:i * 4 + 4] != after[i * 4:i * 4 + 4]]
    return {
        "what": f"{way} {sz} at {va:#x} {'system' if system else 'user'} function {function} pages of {size >> 10} KB{'' if on else ' off'}, flat {[hex(v) for v in flat]}{' entry elsewhere' if any(y & -size in t.far for y in (va, va + sz - 1 & 0xFFFFFFFF)) else ''}",
        "end": end,
        "registers": [hex(uc.reg_read(getattr(m, f"UC_M68K_REG_{n}"))) for n in ("D0", "D1", "D7", "A0", "PC", "SR", "CR_MMUSR")],
        "changed": changed,
    }


def reason(a, b):
    """Explains differences according to the "M68040 User's Manual"."""
    if "elsewhere" in a["what"]:
        return "an indirect entry: Unicorn writes the used and modified bits to the first entry, and treats a second indirection as a page"
    state = [int(x["registers"][-1], 16) for x in (a, b)]
    if all(a[k] == b[k] for k in ("end", "changed")) and int(a["registers"][5], 16) | 4 == int(b["registers"][5], 16) and a["registers"][1][-2:] == "00":
        return "a zero byte: Unicorn takes the zero flag from the whole register if the program stops there"
    if "jump" in a["what"] and all(a[k] == b[k] for k in ("end", "changed")) and a["registers"][2] == b["registers"][2] == "0x0" and [int(x["registers"][5], 16) & 4 for x in (a, b)] == [0, 4]:
        return "moveq #0 at the target of the jump: Unicorn does not set the zero flag if the program stops there"
    if "ptest" in a["what"] and all(a[k] == b[k] for k in ("end", "changed")) and a["registers"][:-1] == b["registers"][:-1]:
        if state[0] | 0x10 == state[1]:
            return "PTESTW, the modified bit: the instruction sets it, Unicorn returns the previous value"
        if state == [4, 0]:
            return "PTEST of a page that is not present: the other bits are undefined"
        if state[0] == 4 and "ptestw" in a["what"]:
            return "PTESTW of a write-protected page: Unicorn does not return its address"
    if a["end"] == b["end"] and a["registers"][:-1] == b["registers"][:-1] and set(a["changed"]) > set(b["changed"]) and len(a["changed"]) == len(b["changed"]) + 1:
        old, new = (int(x, 16) for x in (set(a["changed"]) - set(b["changed"])).pop().split(" ")[1:])
        if old & 0xFF00FF00 == 0x7E007E00 and a["end"] in ("exception [2]", "error 7 []"):
            return "a failing write across the end of a page: Unicorn completes the first half"
        if old | 8 == new and ("ptestw" in a["what"] or a["end"] == "exception [2]"):
            return "a write that is denied: Unicorn marks the page as used, the manual does not"
    if a["end"] == b["end"] and a["registers"][:-1] == b["registers"][:-1] and set(a["changed"]) < set(b["changed"]):
        return "a write below a write-protected table: Unicorn stops the table search there, the manual combines the bits of all levels"
    if b["end"] == "exception [2]" and "write" in a["what"] or "moves to" in a["what"]:
        flat = [int(x.strip(" ']"), 16) for x in a["what"].split("[")[1].split(",")][2:]
        va = int(a["what"].split(" at ")[1].split(" ")[0], 16)
        if any(x & 0x8004 == 0x8004 and (x >> 24 ^ va >> 24) & ~(x >> 16) & 0xFF == 0 for x in flat):
            return "write protection in a transparent translation register: Unicorn ignores it"
