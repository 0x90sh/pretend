"""Address translation of the z/Architecture.

Covers segment tables and up to three levels of region tables, their lengths, invalid and malformed
entries, protection, the primary, secondary and home space, low addresses, the prefix, and the
instructions that query tables or invalidate entries. All words of memory are `lghi %r2, number`,
which identifies their address.
"""
import struct
import zlib

import unicorn as u
from unicorn import s390x_const as s

RAM, CODE, TABLES = 0x100000, 0x4000, 0x70000
PICTURE = struct.pack(f">{RAM // 4}I", *(0xA7290000 | zlib.crc32(struct.pack("<I", i)) & 0x7FFF for i in range(RAM // 4)))
DAT, PROBLEM, ONLY_31 = 1 << 58, 1 << 48, 1 << 32
LOW, SPACES, LARGE, NO_CODE = 1 << 28, 1 << 26, 1 << 23, 1 << 20


class Tables:
    def __init__(self, r):
        self.r, self.mem, self.at = r, {}, TABLES

    def new(self, size, align):
        self.at = (self.at + align - 1) & -align
        self.at += size
        return self.at - size

    def table(self, kind, quarter, wrong):
        """Creates a region or segment table that contains this quarter.

        Returns its address, combined with its type and length.
        """
        r = self.r
        last = r.randrange(quarter, 4) if r.random() < 0.3 else quarter
        at = self.new((last + 1) << 12, 0x1000)
        if wrong and r.random() < 0.08:
            last = r.randrange(4)
        return at | kind << 2 | last

    def put(self, root, va, wrong):
        r = self.r
        level, table = root >> 2 & 3, root
        maybe = lambda p, v: v if wrong and r.random() < p else 0
        while True:
            place = (table & ~0xFFF) + (va >> 20 + 11 * level & 0x7FF) * 8
            if level == 0:
                break
            if place not in self.mem:
                quarter = va >> 20 + 11 * (level - 1) + 9 & 3
                e = self.table(level - 1, quarter, wrong)
                e = e & ~0xC | level << 2 | (r.randrange(quarter + 1) if r.random() < 0.3 else maybe(0.05, r.randrange(4))) << 6
                e ^= maybe(0.03, 0x20) | maybe(0.03, 4 << r.randrange(2)) | maybe(0.05, 0x200) | maybe(0.03, 0x400)
                if e & 0x400 and level == 1 and r.random() < 0.7:
                    e &= 0x7FF
                self.mem[place] = e
            table, level = self.mem[place], level - 1
        if place not in self.mem:
            e = self.new(0x800, 0x800) ^ (maybe(0.04, 0x20) | maybe(0.03, 4 << r.randrange(2)) | maybe(0.1, 0x200) | maybe(0.05, 0x10))
            if maybe(0.05, 1):
                e = 0x400 | e & 0x3FF
            self.mem[place] = e
        place = (self.mem[place] & ~0x7FF) + (va >> 12 & 255) * 8
        if place not in self.mem and place >= TABLES:
            real = r.randrange(0x10, 0x60) << 12 if wrong else CODE
            self.mem[place] = real | maybe(0.2, 0x200) | maybe(0.08, 0x400) | maybe(0.03, 0x800) | maybe(0.15, 0x100)


def ends(read, root, va, large):
    """Result of a table walk: the number of the interruption, or 0 if it reaches a page."""
    if root & 0x20:
        return 0
    level, last = root >> 2 & 3, root & 3
    if level < 3 and va >> 31 + 11 * level:
        return 0x38
    first, table = 0, root
    while True:
        why, i = 0x3C - level if level else 0x10, va >> 20 + 11 * level & 0x7FF
        if not first <= i >> 9 <= last:
            return why
        e = read((table & -0x1000) + i * 8)
        if e is None:
            return 5
        if e & 0x20:
            return why
        if e >> 2 & 3 != level or level == 0 and e & 0x10 and root & 0x100:
            return 0x12
        if large and level < 2 and e & 0x400:
            return 0
        if level == 0:
            break
        table, first, last, level = e, e >> 6 & 3, e & 3, level - 1
    e = read((e & -0x800) + (va >> 12 & 255) * 8)
    return 5 if e is None else 0x11 if e & 0x400 else 0x12 if e & 0x800 else 0


def play(r):
    t = Tables(r)
    small, problem = r.random() < 0.15, r.random() < 0.3
    cr0 = 0x60000 | (LOW if r.random() < 0.15 else 0) | (SPACES if r.random() < 0.95 else 0) | (LARGE if r.random() < 0.06 else 0) | (NO_CODE if r.random() < 0.3 else 0)
    space = r.choice([0, 0, 0, 2, 3])
    roots, pools = [], []
    for i in range(3):
        kind = r.choice([0, 0, 1, 1, 2, 3])
        bits = 31 if small else (31, 42, 53, 64)[kind]
        some = [r.getrandbits(bits) & -0x1000 for _ in range(2)]
        some += [some[0] ^ 1 << r.randrange(12, bits), (some[1] + 0x1000) % (1 << bits)]
        if cr0 & LOW:
            some += [0, 0x1000]
        first = r.choice(some)
        root = t.table(kind, max(va >> 20 + 11 * kind + 9 & 3 for va in some + [CODE]), False)
        if r.random() < 0.04:
            root ^= r.randrange(4)
        t.put(root, CODE, False)
        for va in some:
            t.put(root, va, True)
        if r.random() < 0.1:
            root |= 0x100
        if r.random() < 0.03:
            root |= 0x20
            some = [r.randrange(0x60) << 12]
        if kind < 3 and not small and r.random() < 0.05:
            some = [first | 1 << r.randrange(bits, 64)]
        roots.append(root)
        pools.append(some)
    primary, secondary, home = range(3)
    here = {0: primary, 2: secondary, 3: home}[space]
    inside = lambda i, n: r.choice(pools[i]) + r.choice([0, r.randrange(0x1000), r.randrange(0, 0x1000, 8), 0x1000 - r.randrange(1, max(n, 2)), 0x1F0])
    va, other = inside(here, 8), CODE + 0x900
    ways = ["read", "read", "write", "write", "write", "jump", "copy to", "copy from", "test"]
    if not problem:
        ways += ["lra", "lrag", "lray", "ipte", "idte", "tables and ptlb", "stura", "lura", "sacf"]
    if space in (0, 2):
        ways += ["mvcp", "mvcs"]
    way, n = r.choice(ways), r.randrange(4)
    regs = {"R2": r.getrandbits(64), "R4": r.getrandbits(64), "R6": other, "R7": r.choice([0, 1, 40, 256, 300]), "R8": r.choice([0, 0x10, 0xF0]), "R9": 0}
    lg = "e32050000004"
    if way == "jump":
        va = inside({3: home}.get(space, primary), 4) & -4
        code = ["07f5", ""]
    elif way in ("mvcp", "mvcs"):
        regs["R6"], va = (inside(secondary, 300), inside(primary, 300)) if way == "mvcp" else (inside(primary, 300), inside(secondary, 300))
        code = [("da" if way == "mvcp" else "db") + "7850006000"]
    elif way in ("ipte", "tables and ptlb"):
        some = [p for p in t.mem if p & 0x7FF == (va >> 12 & 255) * 8]
        place = r.choice(some or [RAM - 8])
        regs["R6"], regs["R7"] = place & -0x800, va
        code = [lg, "b2210067", lg] if way == "ipte" else [lg, "e36090000024", "b20d0000", lg]
        if way != "ipte":
            regs["R6"], regs["R9"] = r.randrange(0x10, 0x60) << 12, place
    elif way == "idte":
        i = r.choice([here, r.randrange(3)])
        kind = roots[i] >> 2 & 3
        regs["R6"], regs["R8"] = roots[i], roots[i]
        regs["R7"] = va & 0x7FF << 20 + 11 * kind | r.choice([0, 0, 1, 3, 0x800])
        code = [lg, "b98e8067", lg]
    elif way == "sacf":
        x = r.choice([0, 1, 3])
        va = inside({0: primary, 1: secondary, 3: home}[x], 8)
        code = [f"b2790{x}00", lg]
    elif way in ("stura", "lura"):
        va = r.randrange(0x10, 0x60) << 12 | r.randrange(0, 0x1000, 8)
        code = [{"stura": ("b2460025", "b9250025"), "lura": ("b24b0025", "b9050025")}[way][n & 1]]
    else:
        code = [{
            "read": ("e32050000090", "e32050000091", "e32050000016", lg)[n],
            "write": ("42205000", "40205000", "50205000", "e32050000024")[n],
            "copy to": "d26350006000",
            "copy from": "d26360005000",
            "test": "e50150000000",
            "lra": "b1405000",
            "lrag": "e34050000003",
            "lray": "e34050000013",
        }[way]]
    if small:
        va &= 0x7FFFFFFF
    prefix = 0
    if not problem and r.random() < 0.3:
        prefix = r.choice([0x8000, 0x20000])
        # spx 0(%r1)
        code = ["b2101000"] + code
    count = len(code)
    on = way in ("sacf", "mvcp", "mvcs") or r.random() < 0.97
    psw = (DAT if on else 0) | space << 46 | (PROBLEM if problem else 0) | 1 << 31 | (0 if small else ONLY_31)
    cr3 = r.choice([0x80000000, 0xFFFF0000])

    uc = u.Uc(u.UC_ARCH_S390X, u.UC_MODE_BIG_ENDIAN)
    uc.ctl_set_cpu_model(s.UC_CPU_S390X_MAX)
    uc.mem_map(0, RAM)
    uc.mem_write(0, PICTURE)
    uc.mem_write(TABLES, bytes(RAM - TABLES))
    for at, v in t.mem.items():
        uc.mem_write(at, struct.pack(">Q", v))
    uc.mem_write(CODE, bytes.fromhex("".join(code)))
    uc.mem_write(CODE + 0x800, struct.pack(">I", prefix))
    for name, v in dict(regs, PSWM=psw, R1=CODE + 0x800, R5=va, CR0=cr0, CR1=roots[0], CR3=cr3, CR7=roots[1], CR13=roots[2]).items():
        uc.reg_write(getattr(s, f"UC_S390X_REG_{name}"), v)
    before = uc.mem_read(0, RAM)
    read = lambda at: struct.unpack(">Q", before[at : at + 8])[0] if at < RAM else None
    data = {"sacf": {"0": roots[0], "1": roots[1], "3": roots[2]}.get(code[-2][5:6] if len(code) > 1 else "0"), "mvcp": roots[0], "mvcs": roots[1], "jump": roots[{3: 2}.get(space, 0)]}.get(way, roots[here])
    size = {"copy to": 100, "copy from": 100, "read": 1 << n, "write": 1 << n, "test": 1, "mvcp": min(max(regs["R7"], 1), 256), "mvcs": min(max(regs["R7"], 1), 256)}.get(way, 8)
    found = [ends(read, data, at, cr0 & LARGE) for at in (va, va + size - 1 & (1 << 64) - 1)] 
    if way[:3] == "mvc":
        found += [ends(read, roots[1 if way == "mvcp" else 0], at, cr0 & LARGE) for at in (regs["R6"], regs["R6"] + size - 1)]
    told, at = [], []
    uc.hook_add(u.UC_HOOK_INTR, lambda uc, n, _: (told.append(n), at.append(uc.reg_read(s.UC_S390X_REG_PC)), uc.emu_stop()))
    try:
        uc.emu_start(CODE, CODE + 0xF00, count=count)
        end = "ok" if not told else f"interruption {told}"
    except u.UcError as e:
        end = f"error {e.errno} {told}"
    after = uc.mem_read(0, RAM)
    changed = [] if before == after else [f"{i * 8:x}: {before[i * 8:i * 8 + 8].hex()} {after[i * 8:i * 8 + 8].hex()}" for i in range(RAM // 8) if before[i * 8:i * 8 + 8] != after[i * 8:i * 8 + 8]]
    got = [uc.reg_read(getattr(s, f"UC_S390X_REG_{n}")) for n in ("R2", "R4", "PSWM", "PC")]
    got[3:] = at or got[3:]
    more = [f"{'prefix ' + hex(prefix) if prefix else ''}", "31 bit" if small else "", "problem" if problem else "", "low" if cr0 & LOW else "", "large" if cr0 & LARGE else "", "" if on else "off"]
    return {
        "what": f"{way} {n} at {va:#x} space {space} cr0 {cr0:x} roots {[hex(x) for x in roots]} r6 {regs['R6']:x} r7 {regs['R7']:x} r8 {regs['R8']:x} cr3 {cr3:x} code goes on at {CODE + sum(map(len, code[:-1])) // 2:x} tables say {' '.join(f'{x:x}' for x in found)} " + " ".join(x for x in more if x),
        "end": end,
        "registers": list(map(hex, got)),
        "changed": changed,
    }


def parts(x):
    """Changes in memory, without and with the stored identification of a fault."""
    return [c for c in x["changed"] if not c.split(":")[0].endswith("a8") or int(c.split(":")[0], 16) & 0x1FFF != 0xA8], x["changed"]


def reason(a, b):
    """Explains differences by chapters 3, 6 and 10 of "z/Architecture Principles of Operation"."""
    what = a["what"]
    way, say = what.split()[0], [int(x, 16) for x in what.split("tables say ")[1].split() if x in ("0", "5", "10", "11", "12", "38", "39", "3a", "3b")]
    (left, all_left), (right, all_right) = parts(a), parts(b)
    if "large" in what:
        return "frames of 1 MB and 2 GB, and protection by a region table: not supported by Unicorn"
    if way in ("mvcp", "mvcs") and "problem" in what and a["end"] != "ok":
        return "MVCP and MVCS in the problem state: the manual checks the key, Unicorn never allows them"
    if way in ("mvcp", "mvcs") and all(a[k] == b[k] for k in ("end", "registers")) and left != right and [c.split(":")[0] for c in left] == [c.split(":")[0] for c in right]:
        return "MVCP and MVCS with overlapping operands: Unicorn moves them in pieces, Pretend reads everything first"
    if way == "test" and "problem" in what:
        return "TPROT in the problem state: an interruption in the manual, Unicorn executes it"
    if way == "sacf" and not int(what.split("cr0 ")[1].split()[0], 16) & SPACES:
        return "SACF without a secondary space: an interruption in the manual, Unicorn executes it"
    if a["end"] != "ok" and b["end"][:5] == "error":
        return "unmapped memory: an interruption in Unicorn, Pretend ends the run"
    if way in ("lra", "lray", "lrag"):
        if say[0] in (0x10, 0x11) and a["end"] == b["end"] == "ok" and left == right:
            return "LRA at an invalid entry: its address and condition code 1 or 2 in the manual, the interruption number and 3 in Unicorn"
        if say[0] in (5, 0x12) and a["end"] == "ok" and b["end"] != "ok":
            return "LRA at a malformed entry: an interruption in the manual, its number as the result in Unicorn"
        if all((int(x, 16) ^ int(y, 16)) & 0xFFFFFFFF == 0 for x, y in zip(a["registers"], b["registers"])) and a["changed"] == b["changed"]:
            return "LRA without an address, or with a 31-bit one: the manual keeps the upper half of the register"
        if "prefix" in what and (int(a["registers"][1], 16) ^ int(b["registers"][1], 16)) & 0xFFFFFFFF == int(what.split("prefix ")[1].split()[0], 16):
            return "LRA: the real address in the manual, one with the prefix in Unicorn"
        if " off" in what:
            return "LRA with translation off: the manual uses the tables anyway"
    if "low" in what and int(what.split(" at ")[1].split()[0], 16) & 7 and "80 " in " ".join(all_left).replace("83", "80").replace("82", "80") + " " and a["end"] != b["end"]:
        return "a misaligned store to a page that is protected at its start: Unicorn denies the whole page"
    if way == "jump" and b["end"] == "ok" and what.split(" at ")[1].split()[0][-3:] == "ffc":
        return "a run that ends after a page: Unicorn runs one instruction too many"
    if way == "idte" and a["end"] == "ok" and int(b["registers"][3], 16) == int(what.split("code goes on at ")[1].split()[0], 16):
        return "IDTE that removes the page of its own code: Unicorn runs what it has already read"
    if a["end"] == b["end"] and a["registers"] == b["registers"] and left == right == all_right:
        if way == "test":
            return "TPROT: Unicorn stores the identification of a fault that does not occur"
        if 5 in say or 0x12 in say:
            return "a fault without an identification in the manual: Unicorn stores one"
