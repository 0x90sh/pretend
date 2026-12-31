"""IBM z/Architecture. The manual is "z/Architecture Principles of Operation" (SA22-7832)."""
import struct
import capstone as C
import unicorn as U
from unicorn import s390x_const as S
from arches import Arch

# all opcodes LLVM knows, by the first byte. One dot: only four more bits, two dots: the last byte
CODES = {
    'one': '0506070a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242528292a2b2c2d2e2f30313233343538393a3b3c3d3e3f404142434445464748494a'
           '4b4c4d4e4f50515455565758595a5b5c5d5e5f606768696a6b6c6d6e6f707178797a7b7c7d7e7f8082838485868788898a8b8c8d8e8f909192939495969798999a'
           '9ba8a9acadaeafb1b6b7babbbdbebfd0d1d2d3d4d5d6d7d9dadbdcdddedfe1e2e8e9eaeeeff0f1f2f3f8f9fafbfcfd',
    '01': '010204070a0b0c0d0eff',
    'a5.': '0123456789abcdef', 'a7.': '0123456789abcdef', 'c0.': '01456789abcdef', 'c2.': '014589abcdef', 'c4.': '245678bcdef',
    'c6.': '0245678acdef', 'c8.': '01245', 'cc.': '68abdf',
    'b2': '0204050607080910111214191d2122242526272a2b2d2e2f404146484a4b4d4e4f505254555758595a5d5e7677787c7da5a6a7b0b1b2b8b9bd999c9de8fa',
    'b3': '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f24404142434445464748494a4b4c4d57'
          '5f6570717273747576848c90919294959698999a9c9d9ea0a1a2a4a5a6a8a9aaacadaec1cd',
    'b9': '000102030405060708090a0b0c0d0f10111213141617181a1b1c1d191f202125262730313846606164656667727374757677808182838485868788898d9091'
          '929394959697989b9d9fb0b1b2b3bdbebfc8c9cacbcdcfd8d9dadbdddfe0e1e2e4e5e6e7e8e9eaebecedf2f4f5f6f7f8f9fafbfd',
    'e3..': '020406080c0d0e090a0b0f121415161718191a1b1c1d1e1f2021242526'
            '2a2e2f303132343638393a3b3c3e3f464748494c4d5051535455565758595a5b5c5e5f7071727375767778797a7b7c80818283848586'
            '8788898e8f90919495969798999c9d9fc0c2c3c4c6c7c8cacbcdcf',
    'e5': '44484c545558595c5d0a',
    'eb..': '040a0b0c0d0f141c1d2021232425262b2c2d2f30313e44454c5152545556576a6e7a7e80818e8f9096989a9bc0dcdddedfe0e1e2e3e4e6e7e8eaf2f3f4f6f7f8fa',
    'ec..': '424445464e5154555657595d646576777c7d7e7fd8d9dadbe4e5f6f7fcfdfeff',
    'ed..': '0405060708090a0b0c0d0e0f10111214151718191a1b1c1d1e1f2464656667',
    'e7..': '000102030405060708090a0b0e12131a1b21222730333637383a3e3f4a4d505253565c5f6061626465666768696a6b6c6d6e6f707273747577787a7c7d7e7f80818284'
            '858a8c8d8e8f9495979e9fa1a2a3a4a5a6a7a9aaabacadaeafb4b8b9bbbcbdbfc0c1c2c3c4c5c7cacbcccecfd4d5d6d7d8d9dbdedfe2e3e5e7e8eaebeeeff0f1f2f3f5f7f8f9fbfcfdfeff',
}
KEYS = []
for k, v in CODES.items():
    n = 1 if k[-1] == '.' and k[-2] != '.' else 2
    KEYS += [(k, v[i:i + n]) for i in range(0, len(v), n)]
DECIMAL = {0xf0, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd}
EVEN1 = {'one': {0x1c, 0x1d, 0x5c, 0x5d, 0x8c, 0x8d, 0x8e, 0x8f}, 'b9': {0x0d, 0x1d, 0x83, 0x86, 0x87, 0x96, 0x97, 0x90, 0x91, 0x92, 0x93, 0xbd, 0xbf, 0xec},
         'b2': {0xa5}, 'e3..': {0x0d, 0x1d, 0x5c, 0x84, 0x86, 0x87, 0x96, 0x97, 0x8e, 0x8f}}
EVEN2 = {'one': {0x0e, 0x0f, 0xa8, 0xa9, 0xbb}, 'b9': {0xb0, 0xb1, 0xb2, 0xb3}, 'b2': {0x41, 0xa6, 0xa7}, 'eb..': {0x31, 0x3e, 0x8e, 0x8f}}
PAIRS = {5, 6, 7, 0x16, 0x40, 0x41, 0x42, 0x43, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x65, 0x76, 0x92, 0x96, 0x9a, 0x9e, 0xa2, 0xa6, 0xaa, 0xae}


def put(w, at, n, v):
    """Sets n bits at position `at`, counted from the left of 48 bits."""
    s = 48 - at - n
    return w & ~(((1 << n) - 1) << s) | (v & (1 << n) - 1) << s


def word(rnd):
    """A random instruction whose fields are valid more often than by chance."""
    key, sub = rnd.choice(KEYS)
    n, p = int(sub, 16), rnd.random
    w = rnd.getrandbits(48)
    first = n if key == 'one' else int(key[:2], 16)
    w = put(w, 0, 8, first)
    if key.endswith('..'):
        w = put(w, 40, 8, n)
    elif key != 'one':
        w = put(w, 12, 4, n) if key[-1] == '.' else put(w, 8, 8, n)
    wide = first in (0xb2, 0xb3, 0xb9)
    if p() < .85:
        a, b = (24, 28) if wide else (8, 12)
        if n in EVEN1.get(key, ()):
            w = put(w, a + 3, 1, 0)
        if n in EVEN2.get(key, ()):
            w = put(put(w, a + 3, 1, 0), b + 3, 1, 0)
        if first == 0xb3 and n in PAIRS:
            w = put(put(w, 26, 1, 0), 30, 1, 0)
    if (0x40 <= first < 0x80 or first in (0xe3, 0xed, 0xe7, 0xb1)) and p() < .6:
        w = put(w, 12, 4, 0)
    if first in (0xe3, 0xeb) or first == 0xed and n >= 0x64:
        w = put(w, 32, 8, rnd.choice([0, 0, 0, 255]) if p() < .8 else rnd.choice([1, 2, 0x20, 0x7f, 0x80, 0xc3]))
    if first in (0xe3, 0xeb, 0xc8, 0xb2) and p() < .5:
        w = put(w, 28, 4, 0)
    if first in (0xc4, 0xc6) and p() < .9:
        w = put(w, 16, 32, 0x78000 + rnd.randrange(0x7f00) & (-1 if p() < .3 else -4))
    if first == 0xb3 and 0x44 <= n < 0xaf and p() < .7:
        w = put(put(w, 16, 4, rnd.choice([0, 1, 3, 4, 5, 6, 7])), 20, 4, rnd.choice([0, 4]))
    if first in DECIMAL:
        n1, n2 = w >> 36 & 15, w >> 32 & 15
        if first in (0xfc, 0xfd) and p() < .9:
            n2 = rnd.randrange(8)
            n1 = min(15, n2 + rnd.randrange(1, 9))
        elif first == 0xf0:
            n2 = rnd.choice([0, 5, 9, rnd.randrange(16)])
        w = put(put(w, 8, 4, n1), 12, 4, n2)
        w = put(w, 20, 12, rnd.randrange(64) * 16 + 15 - n1)
        w = put(w, 36, 12, rnd.randrange(80) if first == 0xf0 else rnd.randrange(64) * 16 + 15 - n2)
    elif 0xd0 <= first <= 0xf3 and key == 'one' and p() < .4:
        w = put(w, 32, 4, w >> 28)
        w = put(w, 36, 12, (w >> 16 & 0xfff) + rnd.choice([0, 1, 2, -1, -2, 8, 5]))
    if first in (0xde, 0xdf) and p() < .8:
        w = put(w, 8, 8, rnd.randrange(32))
    if first in (0xe1, 0xe2, 0xe9, 0xea) and key == 'one' and p() < .8:
        w = put(w, 8, 8, rnd.randrange(32) if first > 0xe2 else rnd.randrange(32) * 2 + 1)
    if first in (0x4e, 0x4f) and p() < .8:
        w = put(w, 20, 12, rnd.randrange(64) * 8)
    if first == 0xe7:
        w = vector_word(rnd, n, w)
    return w.to_bytes(6, 'big')


def vector_word(rnd, n, w):
    p = rnd.random
    if p() < .85:
        w = put(w, 32, 4, rnd.randrange(16) if n in (0x00, 0x08, 0x40) else rnd.randrange(5))
    if n > 0x4b and p() < .85:
        w = put(w, 24, 4, rnd.randrange(16))
        w = put(w, 28, 4, rnd.choice([0, 0, 0, 8, 4, 12]) if n not in (0x8c, 0x8d, 0xca, 0xcb) else 0)
        if 0x8a <= n <= 0xbf:
            w = put(w, 20, 4, rnd.randrange(5))
        if n in (0x8e, 0x8f, 0x9e, 0x9f):
            w = put(put(w, 20, 4, 3), 28, 4, rnd.choice([0, 8]))
        if n in (0x72, 0x77):
            w = put(w, 24, 8, rnd.randrange(16))
        if 0xc0 <= n <= 0xef and not 0xd4 <= n < 0xe0:
            w = put(w, 32, 4, 3)
    if n in FLOATS and p() < .8:
        w = put(w, 36, 4, 0)
    if n == 0x46:
        w = put(put(w, 18, 3, 0), 26, 3, 0)
    if n == 0x4d:
        w = put(w, 16, 12, 0)
    if n in (0x36, 0x3e) and p() < .9:
        w = put(put(w, 36, 1, 0), 37, 1, rnd.getrandbits(1))
    if n in (0x12, 0x13, 0x1a, 0x1b):
        w = put(w, 32, 4, rnd.randrange(4))
    return w


def digits(rnd, n):
    """A random packed decimal number of n bytes, often small."""
    k = rnd.randrange(1, 2 * n)
    s = '0' * (2 * n - 1 - k) + ''.join(rnd.choice('0123456789') for _ in range(k))
    s += rnd.choice('ccccddddfabe') if rnd.random() < .97 else rnd.choice('0123456789')
    return bytes.fromhex(s)


def data(rnd, base):
    """Fills the data area with blocks of numbers and texts in the formats of this processor."""
    from judge import small
    out = bytearray(base)
    for at in range(0, len(out), 16):
        k = (at >> 9) % 11
        if k == 0:
            v = digits(rnd, 16)
        elif k == 1:
            v = digits(rnd, 8) + digits(rnd, 8) if rnd.random() < .5 else digits(rnd, 4) + digits(rnd, 4) + digits(rnd, 8)
        elif k == 2:
            v = b''.join(small(rnd, 8, 23).to_bytes(4, 'big') for _ in range(4))
        elif k in (3, 4):
            v = b''.join(small(rnd, 11, 52).to_bytes(8, 'big') for _ in range(2))
        elif k == 5:
            v = small(rnd, 15, 112).to_bytes(16, 'big')
        elif k == 6:
            v = bytes(rnd.choice(b'\0abcab' if at & 16 else b'\0\0\0\1') for _ in range(16))
        elif k == 7:
            v = b''.join(rnd.choice([0, 1, 2, 7, 0x7fff, 0x8000, 0xffff, rnd.getrandbits(16)]).to_bytes(2, 'big') for _ in range(8))
        elif k == 8:
            t = ''.join(rnd.choice(['a', 'z', '\u00e4', '\u20ac', '\U0001f600']) for _ in range(16))
            v = t.encode(['utf-8', 'utf-16-be', 'utf-32-be'][(at >> 5) % 3])[:16].ljust(16, b'\0')
        elif k == 9:
            v = bytes(rnd.choice(b'\x20\x20\x20\x21\x22\x40\x6b\x4b\x5c') for _ in range(16))
        else:
            continue
        out[at:at + 16] = v
    return bytes(out)


class Checks(tuple):
    """Matches every program interruption, since Unicorn has one number for all of them."""

    def __contains__(self, have):
        return have in ('protection', 'divide', 'overflow', 'align', 'read', 'write', 'fetch') or have.startswith('trap')

    def __repr__(self):
        return 'an interruption'


def number(rnd):
    from judge import small
    k = rnd.random()
    if k < .5:
        return small(rnd, 11, 52)
    if k < .8:
        return small(rnd, 8, 23) << 32 | rnd.getrandbits(32)
    return small(rnd, 15, 112) >> 64 if k < .95 else 0


FLOATS = {0x4a, 0x8e, 0x8f, 0x9e, 0x9f, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc7, 0xca, 0xcb, 0xcc, 0xce, 0xe2, 0xe3, 0xe5, 0xe7, 0xe8, 0xea, 0xeb, 0xee, 0xef}

TARGETS = [bytes([x, 0]) for x in (0xd2, 0xd5, 0xd7, 0xdc, 0xd4, 0xd6, 0xd1, 0xd3, 0x95, 0x92, 0x91, 0x94, 0x96, 0x97, 0xdd, 0x18, 0xf2, 0x0a, 0x44, 0x5a)]
last = []


def is_vector(name):
    return name[0] in 'vw' or name == 'lcbb'


def row(name, code):
    """Adds code around an instruction for state that Unicorn does not expose.

    Only the left halves of 16 vector registers are exposed, so a vector instruction runs between
    loads and stores of all of them. A rounding mode written to its register from outside has no
    effect, so an instruction sets it.

    Returns the code, the number of instructions and the offset of the tested instruction.
    """
    last[:] = [code]
    rounding = b'\xb2\xb8\0' + bytes([[0, 0, 1, 2, 3, 7][sum(code) % 6]])
    if code[0] in (0xb3, 0xed):
        return rounding + code, 2, 4
    if name == 'exrl' and code[2] & 7:
        t = TARGETS[code[2] % len(TARGETS)]
        return code[:2] + b'\0\0\0\3' + t + code[2:6], (1, 1) if t[0] in (0xd2, 0xd4, 0xd5, 0xd6, 0xd7, 0xdc, 0xdd) else (2, 2) if t[0] == 10 else (2, 1), 0
    if not is_vector(name):
        return None
    f = lambda op, a, b, d, rxb: bytes([0xe7, a << 4 | b, 0xd0 | d >> 8, d & 255, rxb, op])
    if code[5] in (0x74, 0x7c, 0x7e):
        x, v3, v1 = code[4], code[2] >> 4, code[1] >> 4
        same = bytes([0xe7, v3 << 4 | v3, 0, 7, (x & 2) << 2 | (x & 2) << 1, 0x4d])
        return f(0x36, 0, 15, 0, 0) + f(0x36, 0, 15, 256, 12) + same + code[:6] + bytes([0xe7, v1 << 4, 0xd0, 0, x & 8, 0x0e]), 5, 18
    if code[5] in FLOATS and code[4] & 15 == 0:
        return rounding + f(0x36, 0, 15, 0, 0) + code[:6] + f(0x3e, 0, 15, 0, 0), 4, 10
    return f(0x36, 0, 15, 0, 0) + f(0x36, 0, 15, 256, 12) + code[:6] + f(0x3e, 0, 15, 0, 0) + f(0x3e, 0, 15, 256, 12), 5, 12


def fix(name, regs):
    r0, = struct.unpack_from('<Q', regs, 16)
    if name in ('srst', 'clst', 'mvst', 'srstu'):
        return regs[:16] + struct.pack('<QQ', r0 & (0xffff if name == 'srstu' else 0xff), 0) + regs[32:]
    if name in ('cvb', 'cvby', 'tp') and last:
        b = last[0][2] >> 4
        d = (last[0][2] & 15) << 8 | last[0][3]
        at = 0x100000 + 0x1600 * (1 + r0 % 10) + (r0 >> 8 & 15) * 16 + 8 - d
        return regs[:16 * (b + 1)] + struct.pack('<QQ', at, 0) + regs[16 * (b + 2):]
    if name == 'csst' and last:
        w, out = last[0], bytearray(regs)
        put = lambda r, v: struct.pack_into('<QQ', out, 16 * (r + 1), v, 0)
        for at, n in ((2, 0x103100), (4, 0x103200)):
            if w[at] >> 4 > 1:
                put(w[at] >> 4, n + (r0 >> 16 & 15) * 16 * (at & 2) - ((w[at] & 15) << 8 | w[at + 1]))
        put(0, r0 % 3 | (r0 >> 8) % 5 << 8)
        put(1, 0x103000 + (r0 >> 24 & 7) * 16)
        return bytes(out)
    if not is_vector(name):
        return regs
    at, = struct.unpack_from('<Q', regs, 16 * 14)
    at = 0x100000 + (at * 0x9e3779b1 >> 9) % 0xf00 * 16
    return regs[:16 * 14] + struct.pack('<QQ', at, 0) + regs[16 * 15:]


def processor(name, model=None, bits=64, kernel=True):
    psw = {64: 0x180000000, 31: 0x80000000, 24: 0}[bits] | (0 if kernel else 1 << 48)

    def general(rnd):
        from judge import value
        v = value(rnd, 64)
        return v if bits == 64 or v >> 32 or rnd.random() < .7 else v | rnd.getrandbits(32) << 32
    reg = lambda n: getattr(S, 'UC_S390X_REG_' + n.upper())
    r = [('pc', S.UC_S390X_REG_PC, 'pc', 64)]
    r += [(f'r{i}', reg(f'r{i}'), general, 64) for i in range(16)]
    r += [('pswm', reg('pswm'), lambda rnd: psw | rnd.randrange(4) << 44, 64), ('fpc', reg('fpc'), lambda rnd: rnd.choice([0, 0, 0x80000, 0xf80000]), 32)]
    r += [(f'f{i}', reg(f'f{i}'), number, 64) for i in range(16)]
    r += [(f'a{i}', reg(f'a{i}'), lambda rnd: rnd.getrandbits(32), 32) for i in range(16)]

    def setup(uc):
        # enables the additional floating point registers and the vector registers
        uc.reg_write(S.UC_S390X_REG_CR0, 0x60000)

    # mode bits: 1 big-endian data, 8 and 16 for 31-bit and 24-bit addresses, 4 privileged
    mode = 1 | {64: 0, 31: 8, 24: 16}[bits] | (4 if kernel else 0)
    a = Arch(name, (U.UC_ARCH_S390X, U.UC_MODE_BIG_ENDIAN), (C.CS_ARCH_SYSZ, C.CS_MODE_BIG_ENDIAN), 64, r, unit=6, nop=b'\x07\x07', mode=mode, model=model, setup=setup,
                intr={2: 'syscall', 3: Checks(['interruption'])}, known=lambda *x: known(a, *x), order='big', fix=fix,
                alone=lambda n: alone(n) or bits != 64 and n.startswith(('la', 'mv', 'cl', 'cu', 'sr', 'tr', 'ck', 'ba')), words=word, row=row, data=data)
    a.other_half = None
    a.same = lambda *x: same(a, *x)
    return a


def alone(name):
    return name == '?' or name in NEW or name in MACHINE or name in DECIDED or name in PARTLY or name.startswith(('loc', 'bi', 'v', 'w', 'clfit', 'clgit') + CONVERT) or name.endswith('rl')


CONVERT = ('cfebr', 'cfdbr', 'cfxbr', 'cgebr', 'cgdbr', 'cgxbr', 'clfebr', 'clfdbr', 'clfxbr', 'clgebr', 'clgdbr', 'clgxbr')


def no_number(v, bits=64):
    """True for NaN as a short number, a long number or the first half of an extended number."""
    if bits == 64 and (v >> 48 & 0x7fff == 0x7fff or v >> 52 & 0x7ff == 0x7ff and v << 12 & (1 << 64) - 1):
        return True
    return v >> (bits - 32) & 0x7fffffff > 0x7f800000


def same(a, name, reg, uc, own):
    """True for differences where the manual confirms the engine, judging by the values."""
    if a.name[-3:] in ('-31', '-24') and reg[0] in 'pr' and reg != 'pswm':
        low = (1 << int(a.name[-2:])) - 1
        if (uc ^ own) & low == 0 and (reg == 'pc' or name.startswith(('la', 'mv', 'cl', 'cu', 'sr', 'tr', 'ck', 'ba'))):
            return True
    fpu = name.rstrip('sa').endswith(('br', 'eb', 'db', 'xb')) or name.endswith('sb')
    if fpu and reg == 'memory':
        old = lambda m, at, n: int.from_bytes(bytes(m.get(at + i, a.base[at + i]) for i in range(n)), 'big')
        for at in {k & ~3 for k in {**uc, **own}}:
            x, y, u, v = old(uc, at, 4), old(own, at, 4), old(uc, at & ~7, 8), old(own, at & ~7, 8)
            if name.endswith('gdb') and (u, v) in (((1 << 63) - 1, 1 << 63), ((1 << 64) - 1, 0)):
                continue
            if x != y and not (no_number(x, 32) and no_number(y, 32)) and not (no_number(u) and no_number(v)):
                return False
        return True
    if fpu and reg[0] == 'f' and reg != 'fpc':
        r = int(reg[1:])
        if name.endswith('gdb') and (uc, own) in (((1 << 63) - 1, 1 << 63), ((1 << 64) - 1, 0)):
            return True
        if no_number(uc) and no_number(own):
            a.other_half = r + 2
            return True
        return name.endswith(('xbr', 'xbra')) and a.other_half == r
    if reg == 'pswm' and name.startswith(CONVERT):
        return own >> 44 & 3 == 3 and uc >> 44 & 3 in (1, 2) and uc | 3 << 44 == own
    if reg[0] == 'r' and name.startswith(CONVERT):
        least = 0 if name[1] == 'l' else 1 << 31 if name[1] == 'f' else 1 << 63
        return own ^ uc in (0xffffffff, (1 << 64) - 1) and own & (0xffffffff if name[1 + (name[1] == 'l')] == 'f' else (1 << 64) - 1) == least
    if reg == 'fpc' and name.startswith(('ma', 'ms', 'vfm', 'vfnm', 'wfm', 'wfnm')) and own == uc | 0x800000:
        return True
    if reg == 'fpc' and name[0] in 'vw':
        return uc == own | 0x80000
    if reg == 'pswm' and name[0] == 's' and own >> 44 & 3 == 3 and own ^ uc == 2 << 44:
        return True
    if reg == 'pswm' and name[0] == 'a' and own ^ uc == 3 << 44 and uc >> 44 & 3 == 0:
        return True
    if name in ('ahhhr', 'ahhlr', 'shhhr', 'shhlr') and reg == 'pswm':
        return own >> 44 & 3 == 3
    return False


# not in any model of Unicorn 2.1.4
NEW = set('''mgrk msgrkc msrkc mg mgh agh sgh msc msgc vmslg vllezlf lzrf lzrg llzrgf cvdg cvbg lmd mc trte trtre ntstg lgg llgfsg irbm
vbperm vnn voc vnx vpopctb vpopcth vpopctf vpopctg iac bsm bassm cpya ectg wflld vlde vled wflrx cvb cvby ssar esar epair esair ssair vfa vfs vfm vfd vfma vfms vfnma vfnms epar
vlrl vstrl vlrlr vstrlr sqxbr ap sp zap cp mp dp srp ed edmk trtt trto trot troo kmac kmf kmo kmctr km kmc kimd klmd pcc palb ts'''.split())
MACHINE = set('''diag msch siga sigp ssch sske stcps stcrw stsch stsi tpi tsch rrbe iske idte csch hsch rsch rchp sal schm xsch servc chsc
mvcs mvcp pfmf essa crdte tb'''.split())
# Where Unicorn deviates from the manual, with the difference to expect. None: any difference.
DECIDED = {
    'lder': 'registers f', 'lae': 'registers a', 'laey': 'registers a',
    'risbhg': 'registers r', 'risblg': 'registers r',
    'stmh': 'memory',
    'csst': 'registers r',
    'wftcidb': 'memory', 'wflpdb': 'memory', 'wflndb': 'memory', 'wflcdb': 'memory',
    'vistrf': None, 'vistrh': None, 'vistrfs': None, 'vistrhs': None,
    'km': 'memory', 'kmc': 'memory', 'kimd': 'memory', 'klmd': 'memory', 'kmac': 'memory', 'pckmo': 'memory',
    'trot': None, 'trto': None,
    'pka': None, 'pku': None,
    'cghrl': 'registers pswm', 'chrl': 'registers pswm',
    'vcksm': None,
    'lcbb': 'registers r', 'lra': 'registers r', 'lray': 'registers r',
    'stck': 'memory', 'stckf': 'memory', 'stcke': 'memory', 'stpt': 'memory', 'stidp': 'memory', 'stfl': 'memory',
    'ecag': 'registers r', 'stfle': None,
    'ectg': None,
    'vstl': None,
    'ltebr': 'registers fpc', 'ltdbr': 'registers fpc', 'ltxbr': 'registers fpc',
}
PARTLY = set('''csp cspg lura lurag stura sturg cksm vftci tprot ipte icm icmy icmh clm clmy clmh lra lray sac sacf rnsbg rosbg rxsbg unpk unpka unpku mvcin ex exrl epsw
lpsw lpswe ssm stosm stnsm lpp clst pku mdebr mdeb mxdbr mxdb mvclu clclu'''.split())
UNNAMED = {
    0xb30c: 'mdebr', 0xb324: 'lder', 0xb226: 'epar', 0xb227: 'esar', 0xb24b: 'lura', 0xb246: 'stura', 0xb241: 'cksm', 0xb250: 'csp', 0xb98a: 'cspg', 0xb2a6: 'cu21',
    0xb2a7: 'cu12', 0xb9b0: 'cu14', 0xb9b1: 'cu24', 0xb9b2: 'cu41', 0xb9b3: 'cu42', 0xb990: 'trtt', 0xb991: 'trto', 0xb992: 'trot', 0xb993: 'troo', 0xb221: 'ipte',
    0xe7f8: 'vceq', 0xe7f9: 'vchl', 0xe7fb: 'vch', 0xe795: 'vpkls', 0xe797: 'vpks', 0xe777: 'vsldb', 0xe74d: 'vrepb', 0xb302: 'ltebr', 0xb312: 'ltdbr', 0xb342: 'ltxbr',
    0xe7ee: 'vfmin', 0xe7ef: 'vfmax', 0xe79e: 'vfnms', 0xe79f: 'vfnma', 0xb9e0: 'locfhr', 0xb22a: 'rrbe', 0xb22b: 'sske', 0xb276: 'xsch', 0xb214: 'servc', 0xe727: 'lcbb', 0xb307: 'mxdbr', 0xb25d: 'clst', 0xb248: 'palb',
}
Z15 = (0xb964, 0xb965, 0xb966, 0xb967, 0xb974, 0xb975, 0xb976, 0xb977, 0xb9e1, 0xb9e5, 0xb9f5, 0xb9f0, 0xb9e3, 0xb9c0, 0xe50a)


def known(a, name, w, what):
    """True for differences where the manual confirms the engine, judging by the instruction."""
    field = lambda at, n: w >> (48 - at - n) & (1 << n) - 1
    if name == '?':
        first = field(0, 16) if field(0, 8) != 0xe7 else 0xe700 | field(40, 8)
        if first in Z15:
            return first != 0xb9e1 or field(16, 1) == 1
        name = 'ts' if first >> 8 == 0x93 else UNNAMED.get(first, '?')
    if name.startswith(('clfit', 'clgit')) and what.startswith(('ok, not', 'trap 65287')):
        return field(16, 1) == 1
    if what.startswith('ok, not'):
        if a.name.endswith('-24') and name.endswith('rl'):
            return True
        if name in NEW or name[:2] in ('vf', 'wf') and any(x in name for x in ('sb', 'xb', 'min', 'max', 'nm', 'fk')):
            return True
        if name in ('vclgd', 'vcgd', 'vcdg', 'vcdlg', 'wclgd', 'wcgd', 'wcdg', 'wcdlg'):
            return True
        if name in ('csp', 'cspg', 'lura', 'lurag', 'stura', 'sturg', 'cksm') and field(28, 4) == 0:
            return True
        if name == 'csst' or name in ('vfce', 'vfch', 'vfche') and field(32, 4) == 4:
            return True
        return name.startswith(('loc', 'bi')) or name == 'vstl' or name == 'vftci' and field(32, 4) == 4
    if what == 'missing':
        return name in MACHINE
    if what.startswith('trap 6'):
        if name.endswith('rl') or name in ('vceq', 'vch', 'vchl', 'vpks', 'vpkls', 'vistr', 'vrepb', 'vreph', 'vrepf', 'vrepg', 'vsldb'):
            return True
        return name in ('ex', 'exrl', 'lpsw', 'lpswe', 'ssm', 'stosm', 'stnsm', 'mvclu', 'clclu', 'unpku', 'pku', 'lpp', 'lura', 'lurag', 'stura', 'sturg', 'clst')
    if name == 'tprot' and what.startswith('protection'):
        return True
    if name == 'ipte':
        return what.startswith('read, not') and a.name[-3:] in ('-31', '-24')
    if name in ('icm', 'icmy', 'icmh', 'clm', 'clmy', 'clmh') and what.startswith('read, not'):
        return field(12, 4) == 0
    if what.startswith('trap 19'):
        return name in ('lra', 'lray', 'sac', 'sacf')
    if name in ('icm', 'icmy', 'icmh'):
        return field(12, 4) in ((9, 10, 11, 13, 14) if name != 'icmh' else (5, 7, 9, 10, 11, 13, 14)) and what == 'registers pswm'
    if name in ('rnsbg', 'rosbg', 'rxsbg'):
        return field(16, 1) == 1 and what == 'registers pswm'
    if name == 'unpk':
        return what == 'memory' and (field(12, 4) and field(8, 4) > 2 * field(12, 4) - 2 or field(16, 4) == field(32, 4))
    if name in ('unpka', 'unpku', 'mvcin'):
        return what == 'memory' and field(16, 4) == field(32, 4)
    if name in ('trtt', 'trto', 'trot', 'troo', 'tre', 'cu12', 'cu14', 'cu21', 'cu24', 'cu41', 'cu42'):
        return abs(field(28, 4) - field(24, 4)) < 2 or name in DECIDED or name.startswith('cu') and a.name[-3:] in ('-31', '-24') and what.startswith(('read, not', 'write, not', 'registers'))
    if name == 'exrl' and what[:5] in ('read,', 'write'):
        return True
    if name == 'cksm':
        return a.name[-3:] in ('-31', '-24') or field(24, 4) | 1 == field(28, 4) | 1
    if name in ('mvcle', 'clcle', 'mvclu', 'clclu'):
        return a.name[-3:] in ('-31', '-24') or name[-1] == 'u' and what == 'registers r'
    if name in ('mdebr', 'mdeb', 'mxdbr', 'mxdb'):
        return what in ('registers f', 'registers fpc', 'registers f,fpc')
    if name in DECIDED:
        return DECIDED[name] in (None, what)
    return name.startswith('locfhr') and what == 'registers r'


def processors():
    z14, most = S.UC_CPU_S390X_Z14, S.UC_CPU_S390X_MAX
    return [processor('s390x'), processor('s390x-max', most), processor('s390x-z14', z14), processor('s390x-user', most, kernel=False),
            processor('s390x-31', most, 31), processor('s390x-24', most, 24)]
