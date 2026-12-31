"""Task switches of x86.

Covers far jumps, far calls and `iret`, with and without a task gate, between 16-bit and 32-bit
states, with and without page tables, and with random errors in everything involved.
"""
import struct

import unicorn as u
from unicorn import x86_const as x

GDT, LDT, A, B, CODE_A, CODE_B = 0x7000, 0x7800, 0x8000, 0x9000, 0x1000, 0x2000
TABLES = 0x20000


def desc(base, limit, kind, more):
    return struct.pack("<HHBBBB", limit & 0xFFFF, base & 0xFFFF, base >> 16 & 255, kind, limit >> 16 & 15 | more << 4, base >> 24)


def state(wide, r, cr3, ip, flags, regs, segs, ldt):
    if wide:
        words = [0] * 7 + [cr3, ip, flags, *regs, *segs, ldt, 0]
        return struct.pack("<26I", *(w | (r.getrandbits(16) << 16 if 18 <= i <= 24 else 0) for i, w in enumerate(words)))
    return struct.pack("<22H", *[0] * 7, ip & 0xFFFF, flags & 0xFFFF, *(v & 0xFFFF for v in regs), *segs[:4], ldt)


def play(r):
    rare = lambda p, a, b: a() if r.random() < p else b
    wide_a, wide_b = r.random() < 0.9, r.random() < 0.9
    paged = r.random() < 0.4
    user = r.random() < 0.3
    by = r.choice(["jump", "call", "iret"])
    gate = by != "iret" and r.random() < 0.3
    flat = 0xFFFFF
    table = {
        1: desc(0, flat, 0x9B, 0xC), 2: desc(0, flat, 0x93, 0xC), 3: desc(0, flat, 0xFB, 0xC), 4: desc(0, flat, 0xF3, 0xC),
        5: desc(A, 0x67 if wide_a else 0x2B, 0x89 if wide_a else 0x81, 0),
        8: desc(LDT, 0x1F, 0x82, 0), 9: desc(0, 0xFFFF, 0x9B, 0), 10: desc(0, 0xFFFF, 0x92, 0), 11: desc(0, flat, 0x9E, 0xC),
        12: desc(0, flat, 0x12, 0xC), 13: desc(0, flat, 0x90, 0xC), 14: desc(0, flat, 0x98, 0xC), 15: desc(0, flat, 0x1A, 0xC), 16: desc(0x100, 0x7FF, 0x92, 0x4),
    }
    kind = (0x89 if wide_b else 0x81) | (2 if by == "iret" else 0)
    table[6] = desc(B, rare(0.05, lambda: r.choice([0x2A, 0x2B, 0x66, 0x40]), 0x67 if wide_b else 0x2B),
                    rare(0.12, lambda: r.choice([kind ^ 2, kind ^ 0x80, 0x82, 0x85, 0x8C, kind | 0x60]), kind), 0)
    target = rare(0.05, lambda: r.choice([0x34, 0, 0xFFF8, 0x20, 0x100, 0x35]), 0x30)
    table[7] = struct.pack("<HHBBH", 0, target, 0, rare(0.05, lambda: r.choice([0x05, 0xE5]), 0x85), 0)
    gdt = b"".join(table.get(i, bytes(8)) for i in range(17))
    ldt = bytes(8) + desc(0, flat, 0x93, 0xC) + desc(0, flat, 0x9A, 0xC) + desc(0, flat, 0xF2, 0xC)

    bad = [0, 0x60, 0x68, 0x70, 0x78, 0x80, 0x0C, 0x14, 0x1C, 0x24, 0x200, 0x28, 0x40, 0x50, 0x10, 0x23, 0x08, 0x1B]
    good = (0x1B, 0x23) if user else (0x08, 0x10)
    if not user and not wide_b and r.random() < 0.5:
        good = (0x48, 0x50)
    segs = [good[1], good[0], good[1], good[1], good[1], good[1]]
    if not user and r.random() < 0.1:
        segs[1] = 0x58
    if r.random() < 0.3:
        segs[r.randrange(6)] = r.choice(bad)
    if r.random() < 0.1:
        segs[r.choice([0, 3, 4, 5])] = 0
    link = rare(0.1, lambda: r.choice([0x34, 0, 0x200, 0x28, 0x10]), 0x30)
    flags = (r.choice([2, 0x202, 0x246, 0x8D7, 0x4002, 0x3002]) | (r.getrandbits(22) if r.random() < 0.1 else 0)) & ~0x20100
    regs = lambda: [r.getrandbits(32) for _ in range(4)] + [r.choice([0x5F00, 0x5F03, 0x5E80])] + [r.getrandbits(32) for _ in range(3)]
    root = TABLES if not paged or r.random() < 0.5 else TABLES + 0x10000
    old_b = state(wide_b, r, root, rare(0.05, lambda: 0x80000000, CODE_B), flags, regs(), segs, rare(0.2, lambda: r.choice([0x40, 0x40, 0x44, 0x10, 0x200]), 0))
    old_a = bytearray(r.getrandbits(8) for _ in range(104))
    old_a[0x1C:0x20], old_a[0x60:0x68] = struct.pack("<I", TABLES), bytes(8)
    if by == "iret":
        old_a[:2] = struct.pack("<H", link)

    uc = u.Uc(u.UC_ARCH_X86, u.UC_MODE_32)
    uc.mem_map(0, 0x40000)
    uc.mem_write(GDT, gdt)
    uc.mem_write(LDT, ldt)
    uc.mem_write(B, old_b)
    for t in (TABLES, TABLES + 0x10000):
        uc.mem_write(t, struct.pack("<2I", t + 0x1000 | 7, 0))
        rows = [i << 12 | 7 for i in range(64)]
        if t != TABLES:
            rows[5] = 0x15007
            if r.random() < 0.2:
                rows[r.choice([2, 5, 7, 9])] = 0
            if r.random() < 0.1:
                rows[r.choice([2, 5, 7, 9])] &= ~2
        uc.mem_write(t + 0x1000, struct.pack("<64I", *rows))
    sel = 0x38 if gate else target
    away = {"jump": b"\xea", "call": b"\x9a"}
    if by == "iret":
        go = b"\x9c\x81\x0c\x24\x00\x40\x00\x00\x9d\xcf"
    else:
        go = away[by] + struct.pack("<IH", r.getrandbits(16), sel)
    behind = r.choice([b"\xf4", b"\x43\x50\xf4", go + b"\x47\xf4"])
    uc.mem_write(CODE_A, b"\x66\xb8\x28\x00\x0f\x00\xd8" + go + behind)
    there = [b"\x90\xf4", b"\x41\x50\xf4", b"\x41\x50\xcf", b"\x41\xea\x00\x00\x00\x00\x28\x00\x42\xf4", b"\x9a\x00\x00\x00\x00\x28\x00\x42\xf4", b"\x46\xcf\x4e\xcf"]
    uc.mem_write(CODE_B, r.choice(there).ljust(32, b"\xf4"))

    uc.reg_write(x.UC_X86_REG_GDTR, (0, GDT, len(gdt) - 1, 0))
    uc.reg_write(x.UC_X86_REG_CR3, TABLES)
    uc.reg_write(x.UC_X86_REG_CR0, 0x80010001 if paged else 1)
    uc.reg_write(x.UC_X86_REG_CS, 8)
    for s in (x.UC_X86_REG_SS, x.UC_X86_REG_DS, x.UC_X86_REG_ES, x.UC_X86_REG_FS, x.UC_X86_REG_GS):
        uc.reg_write(s, 0x10)
    uc.mem_write(A, bytes(old_a))
    names = [x.UC_X86_REG_EAX, x.UC_X86_REG_ECX, x.UC_X86_REG_EDX, x.UC_X86_REG_EBX, x.UC_X86_REG_ESP, x.UC_X86_REG_EBP, x.UC_X86_REG_ESI, x.UC_X86_REG_EDI]
    for k in names:
        uc.reg_write(k, r.getrandbits(32))
    uc.reg_write(x.UC_X86_REG_ESP, 0x5D00)
    told = []
    uc.hook_add(u.UC_HOOK_INTR, lambda uc, n, _: (told.append(n), uc.emu_stop()))
    try:
        uc.emu_start(CODE_A, 0x3FFF0, count=40)
        end = "ok" if not told else f"exception {told}"
    except u.UcError as e:
        end = f"error {e.errno} {told}"
    more = [x.UC_X86_REG_EIP, x.UC_X86_REG_EFLAGS, x.UC_X86_REG_CS, x.UC_X86_REG_SS, x.UC_X86_REG_DS, x.UC_X86_REG_ES, x.UC_X86_REG_FS, x.UC_X86_REG_GS]
    more += [x.UC_X86_REG_CR0, x.UC_X86_REG_CR2, x.UC_X86_REG_CR3]
    what = f"{by} {'gate ' if gate else ''}{32 if wide_a else 16} to {32 if wide_b else 16} bit{' paged' if paged else ''}{' user' if user else ''}"
    return {
        "what": f"{what} segments {[hex(s) for s in segs]} flags {flags:#x} descriptor {table[6].hex()} target {target:#x} link {link:#x}",
        "end": end,
        "registers": [hex(uc.reg_read(k)) for k in names],
        "state": [hex(uc.reg_read(k)) for k in more],
        "task": [hex(v) for v in uc.reg_read(x.UC_X86_REG_TR)[:3]] + [hex(v) for v in uc.reg_read(x.UC_X86_REG_LDTR)[:3]],
        "tables": uc.mem_read(GDT, 0x90).hex() + uc.mem_read(LDT, 0x20).hex(),
        "old": uc.mem_read(A, 104).hex(),
        "new": uc.mem_read(B, 104).hex(),
        "stack": uc.mem_read(0x5C80, 0x300).hex() + uc.mem_read(0x15C80, 0x300).hex(),
    }


def used(tables):
    return bytes(v | (i % 8 == 5 and v & 0x10) >> 4 for i, v in enumerate(bytes.fromhex(tables)))


def reason(a, b):
    """Explains differences according to volume 3 of the Intel manual.

    The chapters are "Task Management" and "Interrupt and Exception Handling".
    """
    if " 16 " in a["what"].split("segments")[0].replace("16 to", " 16 ").replace("to 16", " 16 "):
        return "a 16-bit state: Unicorn stores registers and loads segments four bytes apart instead of two"
    if a["end"] == "exception [11]" and b["end"] == "exception [12]" and b["registers"] == a["registers"]:
        return "a stack segment that is not present: exception 12 in the manual, 11 in Unicorn"
    if b["end"] == "exception [14]" and int(b["state"][9], 16) >> 12 == GDT >> 12:
        return "a segment table that cannot be written: Unicorn has already done a part, or does not write the accessed bits"
    a, b, why = {**a, "state": [int(v, 16) for v in a["state"]]}, {**b, "state": [int(v, 16) for v in b["state"]]}, []
    if a["end"] == b["end"] != "ok" and a["state"][0] in range(CODE_A, CODE_A + 0x40) and a["state"][0] != b["state"][0]:
        a["state"][0] = b["state"][0]
        why.append("a fault in the new task: Unicorn stays at the instruction of the old task instead of the first one of the new task")
    if a["end"] == "exception [10]" and b["end"] == "exception [13]" and " target 0x34 " in a["what"].replace("0x35", "0x34"):
        return "a task in the local table: exception 13 in the manual, 10 in Unicorn"
    for f, text in ((3 << 19, "Unicorn does not load VIF and VIP from the state"), (1 << 16, "Unicorn keeps RF set after an instruction")):
        saw = {}
        for x in (a, b):
            old, new = bytearray.fromhex(x["old"]), bytearray.fromhex(x["new"])
            saw[id(x)] = (x["state"][1], old[0x26], new[0x26])
            x["state"][1] &= ~f
            old[0x26], new[0x26] = old[0x26] & ~(f >> 16), new[0x26] & ~(f >> 16)
            x["old"], x["new"] = old.hex(), new.hex()
        if len(set(saw.values())) > 1:
            why.append(text)
    if a["tables"] != b["tables"] and used(a["tables"]) == used(b["tables"]):
        a["tables"] = b["tables"]
        why.append("Unicorn does not set the accessed bits of the segments of the new task")
    if a["task"][3] != b["task"][3] and int(b["task"][3], 16) & ~4 == int(a["task"][3], 16):
        a["task"] = b["task"]
        why.append("a local table whose selector refers to the table itself: Unicorn drops that bit of the selector")
    if a["state"][9] != b["state"][9] and a["state"][9] >> 12 == b["state"][9] >> 12:
        a["state"][9] = b["state"][9]
        why.append("the manual does not define which of several unmapped bytes comes first")
    return " and ".join(why) if why and a == b else None
