"""Packs a program with the code of wrap.c, as packers do: the sections are empty in the file, their content is
encrypted in a section of the packer, and the imports are loaded by hand. The program calls them through code of the
packer, which returns one byte behind the call.

    wrap(program, stub, out)        stub is wrap.c, compiled without a runtime
    wrap(program, stub, out, ".vm") the packer begins in this section of the program and leaves it readable, as protectors
                                    do that keep their machine and their packer together (Windows)
"""

import struct

KEY = 0x5A3C71E9


def u16(d, at):
    return struct.unpack_from("<H", d, at)[0]


def u32(d, at):
    return struct.unpack_from("<I", d, at)[0]


def u64(d, at):
    return struct.unpack_from("<Q", d, at)[0]


def hide(d):
    return bytes(b ^ (KEY >> i % 4 * 8 & 255) ^ (i * 7 & 255) for i, b in enumerate(d))


def hide_code(d):
    key, out = KEY & 255, bytearray()
    for b in d:
        out.append(b ^ key)
        key = key * 5 + 3 & 255
    return bytes(out)


def sections(d):
    pe = u32(d, 60)
    at = pe + 24 + u16(d, pe + 20)
    for i in range(u16(d, pe + 6)):
        s = at + 40 * i
        yield s, d[s : s + 8].rstrip(b"\0").decode(), u32(d, s + 8), u32(d, s + 12), u32(d, s + 16), u32(d, s + 20)


def up(n, to):
    return (n + to - 1) // to * to


def library_calls(d):
    """The calls in .text that go through the import table: position in the file, address, address of the slot."""
    dirs = u32(d, 60) + 24 + 112
    first, end = u32(d, dirs + 96), u32(d, dirs + 96) + u32(d, dirs + 100)
    size, rva, raw = next((min(size, raw_size), rva, raw) for _, n, size, rva, raw_size, raw in sections(d) if n == ".text")
    for i in range(size - 6):
        slot = rva + i + 6 + struct.unpack_from("<i", d, raw + i + 2)[0]
        if d[raw + i : raw + i + 2] == b"\xff\x15" and first <= slot < end and slot % 8 == 0:
            yield raw + i, rva + i, slot


def wrap_pe(d, stub, shared=None):
    d, pe = bytearray(d), u32(d, 60)
    code = {n: stub[raw : raw + size] for _, n, size, _, _, raw in sections(stub)}
    first, second = code[".text"], code[".two"]
    opt, align = pe + 24, u32(d, pe + 24 + 32)
    base = up(u32(d, opt + 56), align)
    dirs = opt + 112
    entry, imports = u32(d, opt + 16), u32(d, dirs + 8)
    pack = bytearray(0x400)
    calls = list(library_calls(d))
    for slot in sorted({c[2] for c in calls}):
        at = base + len(pack)
        # inc qword [rsp]; jmp [slot]
        pack += b"\x48\xff\x04\x24\xff\x25" + struct.pack("<i", slot - at - 10) + bytes(6)
        for raw, rva, _ in (c for c in calls if c[2] == slot):
            d[raw : raw + 6] = b"\xe8" + struct.pack("<i", at - rva - 5) + b"\x0f"
    parts = []
    for s, name, size, rva, raw_size, raw in list(sections(d)):
        if name in (".rsrc", ".reloc", shared):
            continue
        body = bytes(d[raw : raw + min(raw_size, size)])
        parts.append((rva, base + len(pack), len(body), 0))
        pack += hide(body)
        struct.pack_into("<II", d, s + 16, 0, 0)
        struct.pack_into("<I", d, s + 36, 0xE0000080)
    pack += bytes(-len(pack) % 16)
    go = base + 0x3C0
    at_first = base + len(pack) + (stub_entry(stub) - 0x1000)
    if shared:
        s, size, rva, raw = next((s, size, rva, raw) for s, n, size, rva, _, raw in sections(d) if n == shared)
        go = rva + up(size, 16)
        at_first = go + 32 + (stub_entry(stub) - 0x1000)
        body = bytes(d[raw : raw + size]).ljust(go + 32 - rva, b"\0") + first
        assert len(body) <= up(size, align), "no room behind the code of the section"
        d += bytes(-len(d) % 512)
        struct.pack_into("<IIII", d, s + 8, len(body), rva, up(len(body), 512), len(d))
        d += body
    else:
        pack += first + bytes(-len(first) % 16)
    at_second = base + len(pack)
    pack += hide_code(second)
    # the job at 0, the import table of the packer at 0x200, the first instructions at 0x3c0
    struct.pack_into("<6I", pack, 0, entry, imports, at_second, len(second), KEY, len(parts))
    for i, p in enumerate(parts):
        struct.pack_into("<4I", pack, 24 + 16 * i, *p)
    slots = 24 + 16 * 8
    names = [b"LoadLibraryA", b"GetProcAddress"]
    struct.pack_into("<5I", pack, 0x200, base + 0x240, 0, 0, base + 0x260, base + slots)
    pack[0x260:0x26D] = b"KERNEL32.dll\0"
    at = 0x280
    for i, n in enumerate(names):
        for to in (0x240, slots):
            struct.pack_into("<Q", pack, to + 8 * i, base + at)
        pack[at + 2 : at + 2 + len(n)] = n
        at += 32
    start = b"\x48\x8d\x0d" + struct.pack("<i", base - go - 7) + b"\x48\x8d\x15" + struct.pack("<i", -go - 14) + b"\xe9" + struct.pack("<i", at_first - go - 19)
    if shared:
        at = len(d) - len(body) + go - rva
        d[at : at + len(start)] = start
    else:
        pack[go - base : go - base + len(start)] = start
    last = max(s for s, *_ in sections(d)) + 40
    raw = up(len(d), 512)
    d[last : last + 40] = struct.pack("<8sIIIIIIHHI", b".pack", len(pack), base, up(len(pack), 512), raw, 0, 0, 0, 0, 0xE0000060)
    struct.pack_into("<H", d, pe + 6, u16(d, pe + 6) + 1)
    struct.pack_into("<H", d, pe + 22, u16(d, pe + 22) | 1)
    struct.pack_into("<H", d, opt + 70, u16(d, opt + 70) & ~0x4060)
    struct.pack_into("<I", d, opt + 16, go)
    struct.pack_into("<I", d, opt + 56, base + up(len(pack), align))
    for i in (1, 3, 5, 6, 10, 12):
        struct.pack_into("<II", d, dirs + 8 * i, 0, 0)
    struct.pack_into("<II", d, dirs + 8, base + 0x200, 40)
    return bytes(d) + bytes(raw - len(d)) + bytes(pack) + bytes(-len(pack) % 512)


def stub_entry(stub):
    return u32(stub, u32(stub, 60) + 40)


def wrap_elf(d, stub):
    parts = {}
    names = u64(stub, 40) + 64 * u16(stub, 62)
    text = u64(stub, names + 24)
    for i in range(u16(stub, 60)):
        h = u64(stub, 40) + 64 * i
        n = stub[text + u32(stub, h) :].split(b"\0")[0].decode()
        parts[n] = (u64(stub, h + 16), u64(stub, h + 24), u64(stub, h + 32))
    out = bytearray(stub)
    second, job = parts[".two"], parts[".job"][0]
    out[second[1] : second[1] + second[2]] = hide_code(stub[second[1] : second[1] + second[2]])
    load = next(h for h in range(u64(stub, 32), 1 << 20, 56) if u32(stub, h) == 1 and u64(stub, h + 16) <= job < u64(stub, h + 16) + u64(stub, h + 40) + 4096)
    at = u64(stub, load + 8) + job - u64(stub, load + 16)
    body, rows = bytearray(56 + 40 * 8), []
    head, count = 0, u16(d, 56)
    for i in range(count):
        h = u64(d, 32) + 56 * i
        if u32(d, h) != 1:
            continue
        off, to, size, whole, flags = u64(d, h + 8), u64(d, h + 16), u64(d, h + 32), u64(d, h + 40), u32(d, h + 4)
        if off <= u64(d, 32) < off + size:
            head = to + u64(d, 32) - off
        rows.append((to, len(body), size, whole, (flags & 4) >> 2 | flags & 2 | (flags & 1) << 2))
        body += hide(d[off : off + size])
    struct.pack_into("<7Q", body, 0, u64(d, 24), second[0] - job & 0xFFFFFFFFFFFFFFFF, second[2], KEY, head, count, len(rows))
    for i, r in enumerate(rows):
        struct.pack_into("<5Q", body, 56 + 40 * i, *r)
    out = out[:at].ljust(at, b"\0") + body
    size = at + len(body) - u64(stub, load + 8)
    struct.pack_into("<QQ", out, load + 32, size, size)
    struct.pack_into("<Q", out, 40, 0)
    struct.pack_into("<HHH", out, 58, 0, 0, 0)
    return bytes(out)


def wrap(program, stub, out, shared=None):
    d, s = open(program, "rb").read(), open(stub, "rb").read()
    with open(out, "wb") as f:
        f.write(wrap_pe(d, s, shared) if d[:2] == b"MZ" else wrap_elf(d, s))
