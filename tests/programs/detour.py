"""Leads the imports of a program that was built with detour.c through code in its section .far, which protectors do
with the imports of a program.

    python tests/programs/detour.py FILE

`call [slot]` becomes a call into .far, with a saved register before it or a byte behind it that never runs,
`jmp [slot]` and loading a slot into a register become calls as well. How long every place is stays the same.
"""

import struct
import sys

from wrap import sections, u16, u32

KEY = 0x2468ACE
ROOM = 0x4000


class Program:
    def __init__(self, d):
        self.d, pe = bytearray(d), u32(d, 60)
        self.wide = u16(d, pe + 24) == 0x20B
        self.dirs = pe + 24 + (112 if self.wide else 96)
        self.base = 0 if self.wide else u32(d, pe + 24 + 28)
        self.parts = {n: (rva, size, raw, raw_size, at) for at, n, size, rva, raw_size, raw in sections(d)}
        self.pe = pe
        first = u32(d, self.dirs + 96)
        self.slots = range(first, first + u32(d, self.dirs + 100), 8 if self.wide else 4)
        rva, size, raw, _, _ = self.parts[".far"]
        room = self.d.index(b"room for detour.py", raw)
        assert room < raw + size
        self.d[room : room + ROOM] = b"\xcc" * ROOM
        self.next, self.end = rva + room - raw + 15 & ~15, rva + room - raw + ROOM
        self.raw = raw - rva
        self.moved, self.fixed = {}, []

    def exported(self, name):
        place = lambda rva: next(rva - p[0] + p[2] for p in self.parts.values() if p[0] <= rva < p[0] + p[3])
        t = place(u32(self.d, self.dirs))
        names, numbers, functions = (place(u32(self.d, t + at)) for at in (32, 36, 28))
        for i in range(u32(self.d, t + 24)):
            at = place(u32(self.d, names + 4 * i))
            if self.d[at : self.d.index(0, at)] == name:
                return u32(self.d, functions + 4 * u16(self.d, numbers + 2 * i))
        raise KeyError(name)

    def slot(self, rva, raw, field):
        """The slot that the field of an instruction names, which ends right behind it."""
        v = struct.unpack_from("<i", self.d, raw + field)[0]
        to = rva + field + 4 + v if self.wide else v - self.base
        return to if to in self.slots else None

    def add(self, build):
        """Puts code into .far. `build` gets its address and returns its bytes, and where addresses in it stand."""
        at = self.next
        b, fixed = build(at)
        assert at + len(b) <= self.end, "no room in .far"
        self.d[at + self.raw : at + self.raw + len(b)] = b
        self.fixed += [at + x for x in fixed]
        self.next = at + len(b) + 15 & ~15
        return at


def load(p, at, before, r, slot):
    """mov r, [slot], and r + KEY - KEY without a change of the flags"""
    code, fixed = bytearray(before), []
    code += (bytes([0x48 | r >> 3 << 2]) if p.wide else b"") + bytes([0x8B, (r & 7) << 3 | 5])
    fixed.append(len(code))
    code += struct.pack("<i", slot - at - len(code) - 4) if p.wide else struct.pack("<I", slot + p.base)
    for n in KEY, -KEY:
        code += (bytes([0x48 | r >> 3 << 2 | r >> 3]) if p.wide else b"") + bytes([0x8D, 0x80 | (r & 7) * 9]) + (b"\x24" if r & 7 == 4 else b"") + struct.pack("<i", n)
    return bytes(code), [] if p.wide else fixed


def change(path):
    with open(path, "rb") as f:
        p = Program(f.read())
    d, W = p.d, b"\x48" if p.wide else b""
    word = 8 if p.wide else 4
    rva, size, raw, _, _ = p.parts[".text"]
    done = {"call": 0, "jump": 0, "load": 0}
    old = []

    def go(at, to):
        return b"\xe8" + struct.pack("<i", to - at - 5)

    def pushed(slot, jump):
        # on the stack: the way back into the place, the saved register. After it: the way back, or nothing
        def build(at):
            b, fixed = load(p, at, b"", 3, slot)
            if jump:
                # xchg rbx, [rsp + word]; lea rsp, [rsp + word]; ret
                return b + W + b"\x87\x5c\x24" + bytes([word]) + W + b"\x8d\x64\x24" + bytes([word]) + b"\xc3", fixed
            # xchg rbx, [rsp]; xchg rbx, [rsp + word]; ret
            return b + W + b"\x87\x1c\x24" + W + b"\x87\x5c\x24" + bytes([word]) + b"\xc3", fixed

        return p.add(build)

    def behind(slot):
        def build(at):
            # push rbx; the address; xchg rbx, [rsp]; inc [rsp + word]; ret
            b, fixed = load(p, at, b"\x53", 3, slot)
            return b + W + b"\x87\x1c\x24" + W + b"\xff\x44\x24" + bytes([word]) + b"\xc3", fixed

        return p.add(build)

    def loaded(slot, r, more):
        def build(at):
            # xchg r, [rsp]; lea r, [r + more]; xchg r, [rsp]; the address; ret
            x = W and bytes([0x48 | r >> 3 << 2])
            swap = x + bytes([0x87, (r & 7) << 3 | 4, 0x24])
            step = (W and bytes([0x48 | r >> 3 << 2 | r >> 3])) + bytes([0x8D, 0x40 | (r & 7) * 9]) + (b"\x24" if r & 7 == 4 else b"") + bytes([more])
            b, fixed = load(p, at, swap + step + swap, r, slot)
            return b + b"\xc3", fixed

        return p.add(build)

    i = 0
    while i < size - 7:
        at, b = rva + i, d[raw + i : raw + i + 3]
        kind, length, field, r = None, 6, 2, 0
        if b[0] == 0xFF and b[1] in (0x15, 0x25):
            kind = "call" if b[1] == 0x15 else "jump"
        elif p.wide and b[0] in (0x48, 0x4C) and b[1] == 0x8B and b[2] & 0xC7 == 5:
            kind, length, field, r = "load", 7, 3, b[2] >> 3 & 7 | (b[0] & 4) << 1
        elif not p.wide and b[0] == 0x8B and b[1] & 0xC7 == 5:
            kind, r = "load", b[1] >> 3
        elif not p.wide and b[0] == 0xA1:
            kind, length, field = "load", 5, 1
        slot = kind and p.slot(at, raw + i, field)
        if not slot:
            i += 1
            continue
        old.append(at + field)
        if kind == "load":
            new = go(at, loaded(slot, r, length - 5)) + b"\x0f\x0b"[: length - 5]
        elif kind == "call" and done["call"] % 2:
            new = go(at, behind(slot)) + b"\x0f"
        else:
            new = b"\x53" + go(at + 1, pushed(slot, kind == "jump"))
        d[raw + i : raw + i + length] = new
        done[kind] += 1
        i += length
    mix, moved = p.exported(b"mix"), None
    # its body goes on in .far: the only call of `mix`
    for i in range(mix - rva + raw, mix - rva + raw + 200):
        to = i - raw + rva + 5 + struct.unpack_from("<i", d, i + 1)[0]
        if d[i] == 0xE8 and p.parts[".far"][0] <= to < p.parts[".far"][0] + p.parts[".far"][1]:
            moved = to
            break
    at = mix - rva + raw
    d[at : at + 16] = b"\xe9" + struct.pack("<i", moved - mix - 5) + b"\xd7\xf5\x27\x2f\xd7\xf5\x27\x2f\xd7\xf5\x27"
    if not p.wide:
        relocate(p, old)
    struct.pack_into("<I", d, p.pe + 88, 0)
    with open(path, "wb") as f:
        f.write(d)
    return done


def relocate(p, old):
    """Addresses that moved from .text to .far take their entries in the table along."""
    t, raw = u32(p.d, p.dirs + 40), None
    raw = next(x[2] - x[0] for x in p.parts.values() if x[0] <= t < x[0] + x[3])
    at, end, list = t + raw, t + raw + u32(p.d, p.dirs + 44), set()
    while at < end:
        page, size = u32(p.d, at), u32(p.d, at + 4)
        list |= {page + (e & 0xFFF) for (e,) in struct.iter_unpack("<H", p.d[at + 8 : at + size]) if e >> 12 == 3}
        at += size
    list = sorted(list - set(old) | set(p.fixed))
    out = b""
    for page in sorted({x & ~0xFFF for x in list}):
        e = [0x3000 | x & 0xFFF for x in list if x & ~0xFFF == page]
        e += [0] * (len(e) % 2)
        out += struct.pack("<II", page, 8 + 2 * len(e)) + struct.pack(f"<{len(e)}H", *e)
    room = next(x[3] - (t - x[0]) for x in p.parts.values() if x[0] <= t < x[0] + x[3])
    assert len(out) <= room, "no room for the addresses"
    p.d[t + raw : t + raw + room] = out.ljust(room, b"\0")
    struct.pack_into("<I", p.d, p.dirs + 44, len(out))


if __name__ == "__main__":
    print(change(sys.argv[1]))
