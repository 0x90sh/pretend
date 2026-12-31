"""Runs clang 18 and corrects its errors for the Motorola 68000. Requires Capstone and llc-18.

    python tests/other/m68k_mend.py clang --target=m68k-unknown-linux-gnu -mcpu=68020 -O2 -c FILE.c -o FILE.o

- `a[i]` loses the index if the array is in the stack frame, and stores to a global variable on the
  68020 are relative to the program counter, which no processor of the family supports. Both are
  correct if the address is in a register, so the LLVM IR takes the addresses from an empty `asm`.
- Adjacent loads and stores of the frame are merged into one MOVEM, even if the registers have an
  order that MOVEM does not support. The pass that does this is left out.
- AND with an address register, which does not exist, destroys the data register of the same number.
  It is replaced by an addition with a marker, and later by code that uses a data register.
- A function that returns a structure removes the pointer to it from the stack, which its caller does
  not expect. The pointer is left there.
- 16-bit values spilled to the frame are moved with 32 bits and overwrite their neighbors.
- A 32-bit division names d0 for the remainder instead of the register of the quotient.
- Scc produces 0xff, but the code after it expects 1. An AND with 1 is added.
- Copies with MOVE, which changes the condition codes, are placed between a comparison and the
  instructions that use its result. The condition codes are saved around them, and the code is laid
  out again.
"""
import os, re, struct, subprocess, sys
import capstone as C

KEEP = int(os.environ.get('PRETEND_KEEP', '0x300fff0'), 0)
KEEP2 = KEEP + 4
MARK = 0x5a660000
NEUTRAL = {'movea', 'movem', 'lea', 'pea', 'exg', 'nop', 'link', 'unlk', 'bra', 'adda', 'suba'}


def addresses(text):
    out, n = [], 0
    for line in text.split('\n'):
        if m := re.match(r'(  %[\w.]+)( = alloca (?:\[|%).*)', line):
            far = '%far.' + m[1].strip()[1:]
            out += [f'  {far}{m[2]}', f'{m[1]} = call ptr asm "", "=a,0"(ptr {far})']
            continue
        if m := re.match(r'(  store .*, ptr )(@[\w.]+)(, .*)', line):
            n += 1
            out.append(f'  %put.{n} = call ptr asm "", "=a,0"(ptr {m[2]})')
            line = f'{m[1]}%put.{n}{m[3]}'
        out.append(line.replace('call void @llvm.trap()', 'call void asm sideeffect "illegal", ""()'))
    return '\n'.join(out)


def slots(part):
    small = {int(m[1]) + 8 for m in re.finditer(r'type: spill-slot, offset: (-?\d+), size: 2,', part)}
    part = re.sub(r'MOVM32pm (-?\d+), \$a6', lambda m: m[0].replace('32', '16', 1) if int(m[1]) in small else m[0], part)
    return re.sub(r'MOVM32mp (\d+), (-?\d+), \$a6', lambda m: m[0].replace('32', '16', 1) if int(m[2]) in small else m[0], part)


def machine(text):
    text = ''.join(slots(p) for p in re.split(r'(?m)^(?=name: )', text))
    text = re.sub(r'(\$a\d) = AND32di \1(\(tied-def 0\))?, (\d+)', lambda m: f'{m[1]} = ADD32ai {m[1]}, {MARK | int(m[3])}', text)
    text = re.sub(r' *\$a1 = MOV32aj \$sp.*\n *\$sp = frame-destroy ADD32ai \$sp, 4,.*\n *MOV32ja \$sp, \$a1.*\n', '', text)
    text = re.sub(r'\$(d\d) = MOV16dc \$noreg', r'$w\1 = MOV16dc $ccr', text)
    return text.replace('MOV16cd killed $noreg', 'MOV16cd killed $wd0')


def flags(file):
    b = bytearray(open(file, 'rb').read())
    off, = struct.unpack_from('>I', b, 32)
    size, num = struct.unpack_from('>HH', b, 46)
    secs = [list(struct.unpack_from('>10I', b, off + i * size)) for i in range(num)]
    k = next(i for i, s in enumerate(secs) if s[1] == 1 and s[2] & 4 and s[5])
    assert sum(1 for s in secs if s[1] == 1 and s[2] & 4 and s[5]) == 1, 'expected one section with code'
    code = bytes(b[secs[k][4]:secs[k][4] + secs[k][5]])
    dis = C.Cs(C.CS_ARCH_M68K, C.CS_MODE_BIG_ENDIAN | C.CS_MODE_M68K_020)
    ins, at = [], 0
    while at < len(code):
        i = next(dis.disasm(code[at:at + 24], at, 1), None)
        assert i, f'{at:x}: {code[at:at + 8].hex()} is not an instruction'
        ins.append((at, bytes(code[at:at + i.size]), i.mnemonic.split('.')[0]))
        at += i.size
    index = {a: n for n, (a, _, _) in enumerate(ins)}
    named = {o for s in secs if s[1] == 4 and s[7] == k for i in range(s[5] // 12) for o, in [struct.unpack_from('>I', b, s[4] + 12 * i)]}

    uses, sets, copy, target, fixed, after = [], [], [], [], [], []
    for a, c, m in ins:
        w, = struct.unpack_from('>H', c)
        cond, t = w >> 8 & 15, None
        if w >> 12 == 6:
            d = struct.unpack('>b', c[1:2])[0]
            d = struct.unpack_from('>h', c, 2)[0] if d == 0 else struct.unpack_from('>i', c, 2)[0] if d == -1 else d
            t = a + 2 + d
        call = m in ('jsr', 'bsr', 'rts', 'jmp', 'illegal', 'trap')
        to_ccr = w & 0xffc0 == 0x44c0
        uses.append(w >> 12 == 6 and cond > 1 or w & 0xf0c0 == 0x50c0 and cond > 1 or w & 0xffc0 == 0x42c0)
        copy.append(m in ('move', 'moveq') and not to_ccr and w & 0xffc0 != 0x42c0)
        if w & 0xf1ff == 0xd1fc and struct.unpack_from('>I', c, 2)[0] >> 16 == MARK >> 16:
            r = w >> 9 & 7
            c = struct.pack('>HIHHIHHI', 0x23c0, KEEP2, 0x2008 | r, 0x0280, struct.unpack_from('>H', c, 4)[0], 0x2040 | r << 9, 0x2039, KEEP2)
            ins[len(sets)] = a, c, 'and'
            m = 'and'
        if w & 0xffc0 == 0x4c40 and c[2] & 0x84 == 0 and c[3] == 0:
            ins[len(sets)] = a, c[:3] + bytes([c[2] >> 4]) + c[4:], m
        sets.append(not uses[-1] and not copy[-1] and m not in NEUTRAL and not (w & 0xf0c0 == 0x50c0) or call)
        near = t is None and w & 63 == 0x3a and m in ('lea', 'pea', 'jsr', 'jmp', 'move', 'movea', 'cmp', 'add', 'sub', 'and', 'or') and a + 2 not in named
        assert not near or len(c) == 4 or w >> 12 in (1, 2, 3), f'{a:x}: {c.hex()}'
        fixed.append(a + 2 + struct.unpack_from('>h', c, 2)[0] if near else None)
        target.append(t)
        length = len(c) if m != 'and' or w & 0xf1ff != 0xd1fc else 6
        after.append([] if m in ('rts', 'jmp', 'illegal') else [t] if w >> 8 == 0x60 else [a + length] + ([t] if t is not None and w >> 8 != 0x61 else []))
    live = [False] * (len(ins) + 1)
    more = True
    while more:
        more = False
        for n in range(len(ins) - 1, -1, -1):
            v = uses[n] or not sets[n] and any(live[index[a]] for a in after[n] if a in index)
            more |= v != live[n]
            live[n] = v
    out_live = [any(live[index[a]] for a in after[n] if a in index) for n in range(len(ins))]

    new, parts, pos = {}, [], 0
    for n, (a, c, m) in enumerate(ins):
        w, = struct.unpack_from('>H', c)
        one = w & 0xf0f8 == 0x50c0
        assert w & 0xf0c0 != 0x50c0 or one or w & 0xf8 == 0xc8, f'{a:x}: Scc to memory'
        bad = (copy[n] or one) and out_live[n]
        new[a] = pos
        head = struct.pack('>HI', 0x42f9, KEEP) if bad and not one else b''
        tail = struct.pack('>HI', 0x44f9, KEEP) if bad else b''
        if one:
            tail = (struct.pack('>HI', 0x42f9, KEEP) if bad else b'') + struct.pack('>HH', 0x200 | w & 7, 1) + tail
        body = c[:1] + b'\0\0\0' if target[n] is not None else c
        parts.append((pos + len(head), head, body, tail))
        pos += len(head) + len(body) + len(tail)
    new[len(code)] = pos
    text = bytearray()
    for n, (p, head, body, tail) in enumerate(parts):
        if target[n] is not None:
            body = body[:2] + struct.pack('>h', new[target[n]] - p - 2)
        if fixed[n] is not None:
            body = body[:2] + struct.pack('>h', new[fixed[n]] - p - 2) + body[4:]
        text += head + body + tail

    where = lambda v: new[v] if v in new else next(parts[index[a]][0] + v - a for a in range(v, -1, -1) if a in index)
    table = next(s for s in secs if s[1] == 2)
    inside = []
    for i in range(table[5] // 16):
        p = table[4] + 16 * i
        _, v, _, info, _, shn = struct.unpack_from('>IIIBBH', b, p)
        inside.append(shn == k and info & 15 == 3)
        if shn == k:
            struct.pack_into('>I', b, p + 4, where(v))
    for s in secs:
        if s[1] != 4:
            continue
        for i in range(s[5] // 12):
            p = s[4] + 12 * i
            o, info, add = struct.unpack_from('>IIi', b, p)
            if s[7] == k:
                a = next(a for a in range(o, -1, -1) if a in index)
                o = parts[index[a]][0] + o - a
            if inside[info >> 8]:
                assert info & 255 in (1, 2, 3, 13), 'unexpected relocation relative to its own section'
                add = where(add)
            struct.pack_into('>IIi', b, p, o, info, add)
    while len(b) % 16:
        b.append(0)
    struct.pack_into('>II', b, off + k * size + 16, len(b), len(text))
    open(file, 'wb').write(b + text)


def main(cc):
    out = cc[cc.index('-o') + 1]
    ll = out + '.ll'
    subprocess.run([{'-c': '-S', out: ll}.get(a, a) for a in cc] + ['-emit-llvm'], check=True)
    text = addresses(open(ll).read())
    open(ll, 'w').write(text)
    cpu = next(a[6:] for a in cc if a.startswith('-mcpu='))
    level = next((a for a in cc if a in ('-O0', '-O1', '-O2', '-O3')), '-O2')
    llc = ['llc-18', '-mcpu=M' + cpu, level, '-relocation-model=static']
    subprocess.run(llc + ['-stop-before=m68k-collapse-movem', ll, '-o', out + '.mir'], check=True)
    text = machine(open(out + '.mir').read())
    open(out + '.mir', 'w').write(text)
    subprocess.run(llc + ['-start-after=m68k-collapse-movem', '-filetype=obj', out + '.mir', '-o', out], check=True)
    flags(out)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except subprocess.CalledProcessError as e:
        sys.exit(e.returncode)
