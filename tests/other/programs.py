"""Runs C programs on every processor without an operating system.

    bash tools/w.sh run bash tests/other/programs.sh [NAME...] [--only TEXT] [--opt O2,O3] [-v]

Compares the output with that of the same program on the host. Every program runs interpreted and
compiled.

NAME is a key of `TARGETS`, --only selects the sources in `programs/` whose path contains TEXT.
Requires clang and the lld that comes with Rust.
"""
import argparse, concurrent.futures, glob, os, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'programs')
OUT = os.environ.get('PRETEND_CASES', '/tmp') + '/programs'

# name: (name in the engine, target of clang, options of clang, options of the engine)
TARGETS = {
    'riscv64': ('riscv64', 'riscv64', '-march=rv64gc -mabi=lp64d -mcmodel=medany', ''),
    'riscv64b': ('riscv64', 'riscv64', '-march=rv64gc_zba_zbb_zbs_zicond_zcb -mabi=lp64d -mcmodel=medany', ''),
    'riscv32': ('riscv32', 'riscv32', '-march=rv32gc -mabi=ilp32d -DNOWIDE', ''),
    'riscv32i': ('riscv32', 'riscv32', '-march=rv32i -mabi=ilp32 -DSOFTDIV -DNOATOMIC -DNOPOINT', ''),
    'arm64': ('arm64', 'aarch64', '-mno-outline-atomics', ''),
    'arm64v8': ('arm64', 'aarch64', '-march=armv8.6-a+crypto', ''),
    'arm64be': ('arm64', 'aarch64_be', '-mno-outline-atomics', ''),
    'arm': ('arm', 'armv7a-none-eabihf', '-marm -mcpu=cortex-a15 -DNOWIDE', ''),
    'armv4': ('arm', 'armv4t-none-eabi', '-marm -DSOFTDIV -DNOATOMIC -DNOPOINT -DNOWIDE', 'feat=3'),
    'armv8': ('arm', 'armv8a-none-eabihf', '-marm -DNOWIDE', ''),
    'armbe': ('arm', 'armebv7a-none-eabihf', '-marm -mcpu=cortex-a15 -DNOWIDE -Wl,--be8', ''),
    'armbe32': ('arm', 'armebv7a-none-eabihf', '-marm -mcpu=cortex-a15 -DNOWIDE', 'mode=0x2001'),
    'thumb': ('arm', 'armv7a-none-eabihf', '-mthumb -mcpu=cortex-a15 -DNOWIDE', ''),
    'thumb1': ('arm', 'armv6m-none-eabi', '-mthumb -DSOFTDIV -DNOATOMIC -DNOPOINT -DNOWIDE', 'mode=0x1000'),
    'cortexm4': ('arm', 'armv7em-none-eabihf', '-mthumb -mcpu=cortex-m4 -DNOPOINT -DNOWIDE', 'mode=0x1000'),
    'cortexm33': ('arm', 'armv8m.main-none-eabihf', '-mthumb -mcpu=cortex-m33 -DNOPOINT -DNOWIDE', 'mode=0x1000'),
    'mips': ('mips', 'mips', '-march=mips32r2 -mno-abicalls -G0 -DNOWIDE', ''),
    'mipsel': ('mips', 'mipsel', '-march=mips32r2 -mno-abicalls -G0 -DNOWIDE', ''),
    'mips1': ('mips', 'mips', '-march=mips2 -mno-abicalls -G0 -DNOWIDE', ''),
    'mips32r6': ('mips', 'mips', '-march=mips32r6 -mno-abicalls -G0 -DNOWIDE', 'feat=1 mode=9'),
    'mips64': ('mips64', 'mips64', '-march=mips64r2 -mno-abicalls -G0', ''),
    'mips64el': ('mips64', 'mips64el', '-march=mips64r2 -mno-abicalls -G0', ''),
    'mips64r6': ('mips64', 'mips64el', '-march=mips64r6 -mno-abicalls -G0', 'feat=1'),
    'micromips': ('mips', 'mips', '-march=mips32r2 -mmicromips -mno-abicalls -G0 -DNOWIDE -DNOPOINT', ''),
    'mips16': ('mips', 'mips', '-march=mips32r2 -mips16 -mno-abicalls -G0 -msoft-float -DNOATOMIC -DNOPOINT', 'feat=2'),
    'mipsmsa': ('mips', 'mips', '-march=mips32r5 -mmsa -mfp64 -mno-abicalls -G0 -DNOWIDE', 'mode=9'),
    'ppc': ('ppc', 'ppc32', '-DNOWIDE', ''),
    'ppcle': ('ppc', 'ppc32le', '-mcpu=pwr9 -DNOWIDE', ''),
    'ppcle8': ('ppc', 'ppc32le', '-mcpu=pwr8 -mno-vsx -DNOWIDE', ''),
    'ppcvec': ('ppc', 'ppc32', '-mcpu=7450 -maltivec -DNOWIDE', ''),
    'ppc64': ('ppc64', 'ppc64', '-mabi=elfv2 -mcpu=970', 'r12=entry'),
    'ppc64le': ('ppc64', 'ppc64le', '-mcpu=pwr8', 'r12=entry'),
    'ppc64p9': ('ppc64', 'ppc64le', '-mcpu=pwr9', 'r12=entry'),
    'sparc64': ('sparc64', 'sparcv9', '-mcpu=v9 -mcmodel=medlow', 'sp=0x7f0ef801'),
    'sparc64t4': ('sparc64', 'sparcv9', '-mcpu=niagara4 -mcmodel=medlow', 'sp=0x7f0ef801'),
    'sparc': ('sparc', 'sparc', '-mcpu=v8 -DNOWIDE -DNOATOMIC', ''),
    'sparcplus': ('sparc64', 'sparc', '-mcpu=v9 -DNOWIDE', 'mode=17'),
    'leon': ('sparc', 'sparc', '-mcpu=leon4 -DNOWIDE', ''),
    's390x': ('s390x', 's390x', '-march=z10 -DNOWIDEU', ''),
    's390xv': ('s390x', 's390x', '-march=z13 -mzvector', ''),
    's390x14': ('s390x', 's390x', '-march=z14', ''),
    's390x15': ('s390x', 's390x', '-march=z15', ''),
    # clang 18 miscompiles these in several ways, m68k_mend.py repairs the result
    'm68k': ('m68k', 'm68k', '-mcpu=68020 -DSOFTDIV -DNOATOMIC -DNOPOINT', ''),
    'm68000': ('m68k', 'm68k', '-mcpu=68000 -DSOFTDIV -DNOATOMIC -DNOPOINT', ''),
}


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, **k)


def defines(name):
    return tuple(f for f in TARGETS[name][2].split() if f.startswith('-D'))


def native(src, flags):
    exe = f"{OUT}/{os.path.basename(src)}{''.join(flags)}.host"
    p = sh('clang', '-w', '-O1', '-ffp-contract=off', '-DHOST', *flags, src, '-o', exe)
    if p.returncode:
        sys.exit(p.stderr)
    return sh(exe).stdout


def link(obj, out):
    """Links one object file to a program at 0x10000, for processors that lld does not support."""
    b = bytearray(open(obj, 'rb').read())
    big = b[5] == 2
    e = '>' if big else '<'
    assert b[4] == 1, 'only 32-bit files are supported'
    shoff, = struct.unpack_from(e + 'I', b, 32)
    size, num, strs = struct.unpack_from(e + 'HHH', b, 46)
    machine, = struct.unpack_from(e + 'H', b, 18)
    secs = [struct.unpack_from(e + '10I', b, shoff + i * size) for i in range(num)]
    base, image, at = 0x10000, bytearray(), {}
    for i, s in enumerate(secs):
        if s[2] & 2:
            while len(image) % max(16, s[8]):
                image.append(0)
            at[i] = base + len(image)
            image += bytes(s[5]) if s[1] == 8 else b[s[4]:s[4] + s[5]]
    names = {}
    sym = next(s for s in secs if s[1] == 2)
    syms = []
    text = secs[sym[6]][4]
    for i in range(sym[5] // 16):
        nm, val, _, _, _, shn = struct.unpack_from(e + 'IIIBBH', b, sym[4] + 16 * i)
        end = b.index(0, text + nm)
        n = b[text + nm:end].decode()
        a = val if shn == 0xfff1 else at.get(shn, 0) + val
        if shn == 0 and n:
            raise SystemExit(f'{obj}: undefined symbol {n}')
        syms.append(a)
        names[n] = a
    for s in secs:
        if s[1] != 4 or s[7] not in at:
            continue
        for k in range(s[5] // 12):
            off, info, add = struct.unpack_from(e + 'IIi', b, s[4] + 12 * k)
            v, t, p = syms[info >> 8] + add, info & 255, at[s[7]] + off
            i = p - base
            old, = struct.unpack_from(e + 'I', image + bytes(4), i)
            if machine == 4:
                w, rel = {1: (4, 0), 2: (2, 0), 3: (1, 0), 4: (4, 1), 5: (2, 1), 6: (1, 1), 13: (4, 1), 14: (2, 1)}[t]
                v = v - p if rel and image[i - 2:i] != b'\x4e\xb9' else v
                image[i:i + w] = (v & (1 << 8 * w) - 1).to_bytes(w, 'big')
                continue
            new = {3: v, 23: v, 7: old & 0xc0000000 | (v - p >> 2 & 0x3fffffff), 8: old & 0xffc00000 | (v - p >> 2 & 0x3fffff), 18: old & 0xc0000000 | (v - p >> 2 & 0x3fffffff),
                   9: old & 0xffc00000 | v >> 10 & 0x3fffff, 12: old & 0xfffffc00 | v & 0x3ff, 11: old & 0xffffe000 | v & 0x1fff, 6: v - p}[t]
            struct.pack_into(e + 'I', image, i, new & 0xffffffff)
    rows, texts = bytearray(16), bytearray(1)
    for i in range(1, sym[5] // 16):
        nm, _, length, info, other, shn = struct.unpack_from(e + 'IIIBBH', b, sym[4] + 16 * i)
        n = b[text + nm:b.index(0, text + nm)]
        rows += struct.pack(e + 'IIIBBH', len(texts) if n else 0, syms[i], length, info, other, shn and 1)
        texts += n + b'\0'
    end = 0x1000 + len(image)
    tables = bytes(40) + struct.pack(e + '10I', 0, 1, 7, base, 0x1000, len(image), 0, 0, 16, 0)
    tables += struct.pack(e + '10I', 0, 2, 0, 0, end, len(rows), 3, 1, 4, 16) + struct.pack(e + '10I', 0, 3, 0, 0, end + len(rows), len(texts), 0, 0, 1, 0)
    head = b[:16] + struct.pack(e + 'HHIIIIIHHHHHH', 2, machine, 1, names['_start'], 52, end + len(rows) + len(texts), 0, 52, 32, 1, 40, 4, 0)
    head += struct.pack(e + '8I', 1, 0x1000, base, base, len(image), len(image), 7, 0x1000)
    open(out, 'wb').write(head + bytes(0x1000 - len(head)) + image + rows + texts + tables)


def one(name, src, opt, want, verbose):
    own, target, flags, extra = TARGETS[name]
    prog = os.path.basename(src)[:-2]
    exe = f'{OUT}/{prog}.{name}.{opt}'
    flags = flags.split()
    if '-DNOPOINT' in flags and prog.startswith('point'):
        return []
    cc = ['clang', f'--target={target}' + ('' if '-none' in target else '-unknown-linux-gnu' if target not in ('riscv32', 'riscv64') else '-unknown-elf'), '-' + opt, '-w', '-ffreestanding', '-fno-pic', '-static',
          '-ffp-contract=off', '-fno-builtin', '-fno-stack-protector', '-fno-asynchronous-unwind-tables', '-nostdlib', '-c', src, '-o', exe + '.o'] + flags
    if target == 'm68k':
        cc = [os.environ.get('PRETEND_UC', os.path.expanduser('~/.cache/pretend/ucvenv')) + '/bin/python', HERE + '/m68k_mend.py'] + cc
    p = sh(*cc)
    if p.returncode:
        return [f'{prog} {name} {opt}: does not compile: ' + p.stderr[:300]]
    if target in ('m68k', 'sparc'):
        link(exe + '.o', exe)
    else:
        p = sh(os.environ['PRETEND_LLD'], '-flavor', 'gnu', '-static', '-e', '_start', '--image-base=0x10000', '-Ttext=0x10000', '--no-dynamic-linker', *[f[4:] for f in flags if f.startswith('-Wl,')], exe + '.o', '-o', exe)
        if p.returncode:
            return [f'{prog} {name} {opt}: does not link: ' + p.stderr[:300]]
    bad = []
    for jit in '01':
        r = sh(os.environ['PRETEND_JUDGE'], 'elf', exe, own, f'jit={jit}', *extra.split())
        how = 'compiled' if jit == '1' else 'interpreted'
        if r.stdout != want:
            diff = [f'expected {a}, got {b}' for a, b in zip(want.split('\n'), r.stdout.split('\n') + [''] * 99) if a != b]
            bad.append(f'{prog} {name} {opt} {how}: {len(diff)} lines differ, first {diff[0] if diff else "?"}; {r.stderr.strip()[-300:]}')
        elif verbose:
            print('ok', prog, name, opt, how, r.stderr.strip()[-60:])
    return bad


def main():
    p = argparse.ArgumentParser()
    p.add_argument('names', nargs='*')
    p.add_argument('--only', default='')
    p.add_argument('--opt', default='O0,O1,O2,O3,Os')
    p.add_argument('-v', action='store_true')
    a = p.parse_args()
    os.makedirs(OUT, exist_ok=True)
    srcs = [s for s in sorted(glob.glob(SRC + '/*.c')) if a.only in s]
    want = {(s, f): native(s, f) for s in srcs for f in {defines(n) for n in a.names or TARGETS}}
    # clang itself crashes on this one
    left = {('mips16', 'whole.c')}
    jobs = [(n, s, o, want[s, defines(n)], a.v) for n in a.names or TARGETS for s in srcs for o in a.opt.split(',') if (n, os.path.basename(s)) not in left]
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        for j, r in zip(jobs, ex.map(lambda j: one(*j), jobs)):
            bad += len(r) > 0
            for t in r:
                print('FAILED', t)
    print(f'{len(jobs) - bad} of {len(jobs)} passed')
    sys.exit(bad > 0)


if __name__ == '__main__':
    main()
