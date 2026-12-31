"""Takes the code of `first` and `second` away from a program that was built with elsewhere.c.

    python tests/programs/elsewhere.py FILE
"""

import struct
import sys

# bytes that no compiler writes
ODD = bytes.fromhex("d7f5272f")
ROOM, MIDDLE = 48, 16


def change(path):
    with open(path, "rb") as f:
        d = bytearray(f.read())
    word = lambda at: struct.unpack_from("<I", d, at)[0]
    pe = word(60)
    count, size = struct.unpack_from("<H", d, pe + 6)[0], struct.unpack_from("<H", d, pe + 20)[0]
    table = pe + 24 + size
    # name, size, address, size in the file, place in the file
    parts = [struct.unpack_from("<8sIIII", d, table + 40 * i) for i in range(count)]
    homes = {p[0].rstrip(b"\0"): p[2] for p in parts}

    def place(rva):
        return next(rva - p[2] + p[4] for p in parts if p[2] <= rva < p[2] + p[3])

    wide = struct.unpack_from("<H", d, pe + 24)[0] == 0x20B
    exports = place(word(pe + 24 + (112 if wide else 96)))
    functions, names, numbers = (place(word(exports + at)) for at in (28, 32, 36))
    found = {}
    for i in range(word(exports + 24)):
        at = place(word(names + 4 * i))
        number = struct.unpack_from("<H", d, numbers + 2 * i)[0]
        found[bytes(d[at:d.index(0, at)])] = word(functions + 4 * number)

    def jump(rva, to):
        struct.pack_into("<Bi", d, place(rva), 0xE9, to - rva - 5)

    first, second = found[b"first"], found[b"second"]
    assert abs(first - second) >= ROOM, "the functions are too short"
    for rva in first, second:
        d[place(rva):place(rva) + ROOM] = ODD * (ROOM // 4)
    jump(first, homes[b".one"])
    jump(first + MIDDLE, homes[b".two"])
    jump(second, first + MIDDLE)

    d[pe + 88:pe + 92] = bytes(4)
    sum16 = 0
    for (w,) in struct.iter_unpack("<H", d + bytes(len(d) % 2)):
        sum16 += w
        sum16 = (sum16 & 0xFFFF) + (sum16 >> 16)
    struct.pack_into("<I", d, pe + 88, sum16 + len(d))
    with open(path, "wb") as f:
        f.write(d)


if __name__ == "__main__":
    change(sys.argv[1])
