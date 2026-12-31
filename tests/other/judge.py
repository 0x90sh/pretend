"""Compares the engine with Unicorn, instruction by instruction.

    bash tools/w.sh run bash tests/other/run.sh ARCH [--count N] [--seed N] [--only TEXT] [--jit]
                                [--len N] [--show N] [--list] [--word HEX] [--also REGISTERS]

ARCH is a name from `arches.py`, several names separated by commas, or `all`. --help lists all
options. The test is meant for processors that the host does not have.

Every case consists of a few random bytes of code, random registers and a 64 KiB data area. Half of
the words are valid instructions with a few bits changed, so that rare forms are covered as well.

A difference does not prove an error in the engine. The manual of the processor decides. Differences
that were checked are listed in the `known` function of each family.

Unicorn and Capstone are only used by this test, in a virtual environment that `run.sh` creates. The
test runs on Linux, because Unicorn 2.1.4 ends its process at the first instruction on Windows 11.
"""
import argparse, collections, ctypes, os, random, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import arches
import capstone
import unicorn
from unicorn.unicorn_py3.unicorn import uclib

CODE, DATA, LEN = 0x10000, 0x100000, 0x10000
MOST = 256
KINDS = ['ok', 'syscall', 'int', 'halt', 'invalid', 'protection', 'divide', 'overflow', 'align', 'trap',
         'read', 'write', 'fetch', 'NO RULE', 'other']
UC_KIND = {'UC_ERR_OK': 'ok', 'UC_ERR_INSN_INVALID': 'invalid', 'UC_ERR_READ_UNMAPPED': 'read', 'UC_ERR_READ_PROT': 'read',
           'UC_ERR_WRITE_UNMAPPED': 'write', 'UC_ERR_WRITE_PROT': 'write', 'UC_ERR_FETCH_UNMAPPED': 'fetch', 'UC_ERR_FETCH_PROT': 'fetch',
           'UC_ERR_READ_UNALIGNED': 'align', 'UC_ERR_WRITE_UNALIGNED': 'align', 'UC_ERR_FETCH_UNALIGNED': 'align', 'UC_ERR_EXCEPTION': 'intr'}
ERRORS = {getattr(unicorn.unicorn_const, n): k for n, k in UC_KIND.items()}


def value(rnd, bits):
    """Random value of a general register, often an address or a boundary value."""
    k = rnd.random()
    top = (1 << bits) - 1
    if k < .40:
        return DATA + LEN // 2 + rnd.randrange(-0x400, 0x400) * 16
    if k < .45:
        return DATA + LEN // 2 + rnd.randrange(-0x1000, 0x1000)
    if k < .60:
        return rnd.randrange(0, 80)
    if k < .65:
        return -rnd.randrange(1, 80) & top
    if k < .75:
        return rnd.choice([0, 1, top, top >> 1, (top >> 1) + 1, 0x7fffffff, 0x80000000, 0xffffffff, 0x8000, 0xff, 0x100000000]) & top
    if k < .85:
        return rnd.getrandbits(32) & top
    return rnd.getrandbits(bits)


def small(rnd, e, m):
    """Random floating point number, near 1 or at a boundary.

    It has `e` exponent bits and `m` fraction bits.
    """
    s, k, bias = rnd.getrandbits(1), rnd.random(), (1 << (e - 1)) - 1
    if k < .5:
        x = bias + rnd.randrange(-6, 7)
    elif k < .62:
        x = bias + rnd.randrange(0, min(70, bias))
    elif k < .72:
        x = 0
    elif k < .82:
        x = (1 << e) - 1
    else:
        x = rnd.getrandbits(e)
    f = rnd.choice([0, 0, rnd.getrandbits(m), rnd.getrandbits(m), rnd.getrandbits(3) << (m - 3), (1 << m) - 1, 1 << (m - 1)])
    return s << (e + m) | x << m | f


def vector(rnd, bits):
    k = rnd.random()
    if k < .3:
        return rnd.getrandbits(bits)
    if k < .4:
        return rnd.choice([0, (1 << bits) - 1, int('80' * (bits // 8), 16), int('7f' * (bits // 8), 16)])
    e, m = rnd.choice([(8, 23), (8, 23), (11, 52), (11, 52), (5, 10)])
    w = 1 + e + m
    v = 0
    for i in range(max(1, bits // w)):
        v |= small(rnd, e, m) << (i * w)
    return v & ((1 << bits) - 1)


class Side:
    """Runs cases in Unicorn for one processor."""

    def __init__(self, a):
        self.a = a
        self.uc = unicorn.Uc(a.uc[0], a.uc[1])
        if a.model is not None:
            a.choose(self.uc, a.model) if a.choose else self.uc.ctl_set_cpu_model(a.model)
        self.uc.mem_map(CODE, 0x4000, a.code)
        self.uc.mem_map(a.room, LEN, 3)
        self.intr = None

        def hit(uc, n, _):
            self.intr = n
            uc.emu_stop()
        self.uc.hook_add(unicorn.UC_HOOK_INTR, hit)
        if a.setup:
            a.setup(self.uc)
        n = len(a.regs)
        self.vals = (ctypes.c_char * (16 * n))()
        base = ctypes.addressof(self.vals)
        self.ids = (ctypes.c_int * n)(*[r[1] for r in a.regs])
        self.ptrs = (ctypes.c_void_p * n)(*[base + 16 * i for i in range(n)])
        self.n = n
        self.mem = (ctypes.c_char * LEN)()
        self.fresh = self.uc.context_save()

    def data(self, base):
        self.base = base
        self.uc.mem_write(self.a.room, base)

    def run(self, code, regs, count, thumb):
        uc, h = self.uc, self.uc._uch
        self.intr = None
        uc.context_restore(self.fresh)
        uclib.uc_mem_write(h, ctypes.c_uint64(CODE), code, ctypes.c_size_t(len(code)))
        ctypes.memmove(self.vals, regs, len(regs))
        uclib.uc_reg_write_batch(h, self.ids, self.ptrs, self.n)
        uc.ctl_flush_tb()
        e = uclib.uc_emu_start(h, ctypes.c_uint64(CODE | thumb), ctypes.c_uint64(1 << 62 if self.a.bits == 64 else 0xfffffff0), ctypes.c_uint64(0), ctypes.c_size_t(count))
        ctypes.memset(self.vals, 0, 16 * self.n)
        uclib.uc_reg_read_batch(h, self.ids, self.ptrs, self.n)
        kind = ERRORS.get(e, f'error {e}')
        if self.intr is not None:
            kind = 'intr'
        uclib.uc_mem_read(h, ctypes.c_uint64(self.a.room), self.mem, ctypes.c_size_t(LEN))
        now = self.mem.raw
        diff = None
        if now != self.base:
            diff = {i: now[i] for p in range(0, LEN, 256) if now[p:p + 256] != self.base[p:p + 256] for i in range(p, p + 256) if now[i] != self.base[i]}
            uc.mem_write(self.a.room, self.base)
        return kind, self.intr, self.vals.raw, diff


def reader(a):
    return capstone.Cs(*a.cs) if isinstance(a.cs, tuple) else a.cs


def make(a, args, rnd):
    """Yields (code, regs, name, number of instructions, offset of the tested instruction)."""
    cs = reader(a)
    pool, names, odd = {}, collections.Counter(), []

    def name(code):
        own = a.named and a.named(int.from_bytes(code[:a.unit], a.order))
        if own:
            return None if own == '?' else (own, '', a.unit)
        n = a.reads(code) if a.reads else None
        if n:
            return n
        for i in cs.disasm_lite(code, CODE, 1):
            return a.key(i[2]), i[3], i[1]
        return None

    tries = max(200000, args.count * 4)
    start = time.time()
    for k in range(tries):
        if time.time() - start > args.gather:
            break
        if k % 2 and pool:
            w = bytearray(rnd.choice(pool[rnd.choice(list(pool))]) if k % 4 == 1 else rnd.choice(odd or [bytes(a.unit)]))
            for _ in range(rnd.randrange(1, 5)):
                b = rnd.randrange(a.unit * 8)
                w[b // 8] ^= 1 << b % 8
            w = bytes(w)
        else:
            w = a.words(rnd) if a.words else rnd.randbytes(a.unit)
        if a.take and not a.take(int.from_bytes(w, a.order)) or a.avoid and a.avoid(w) or args.len > 1 and a.apart and a.apart(w):
            continue
        n = name(w)
        key = n[0] if n else '?'
        if args.only and args.only != '?' and args.only not in key or a.leave and a.leave(key):
            continue
        if key == '?':
            if len(odd) < 4000:
                odd.append(w)
            elif rnd.random() < .1:
                odd[rnd.randrange(len(odd))] = w
            continue
        have = pool.setdefault(key, [])
        names[key] += 1
        if len(have) < 400:
            have.append(w)
        elif rnd.random() < .2:
            have[rnd.randrange(400)] = w
    if odd and not args.known and args.only in (None, '?'):
        pool['?'] = odd
    if args.word:
        w = bytes.fromhex(args.word)
        w = w + bytes(max(0, a.unit - len(w)))
        pool = {(name(w) or ('?',))[0]: [w]}
    if args.only == '?':
        pool = {k: v for k, v in pool.items() if k == '?'}
    keys = sorted(k for k in pool if args.len == 1 or not a.alone(k))
    if not keys:
        sys.exit('no matching instructions')
    fill = a.nop * (32 // len(a.nop))
    for i in range(args.count):
        words, first = [], None
        for j in range(args.len):
            k = keys[i % len(keys)] if j == 0 else rnd.choice(keys)
            w = rnd.choice(pool[k])
            n = name(w)
            first = first or k
            words.append(w[:n[2]] if n and (a.behind or not args.word) else w)
        while len(words) > 1 and a.behind and sum(map(len, words)) > 32 - len(a.before + a.behind):
            words.pop()
        code = body = b''.join(words)
        code = a.before + body + (b'' if '?' in (first, k) else a.behind)
        word = int.from_bytes(body[:a.unit], a.order)
        row = a.row(first, code) if a.row and args.len == 1 else None
        code, count, at = row or (code, args.len + a.more + a.extra + (a.wrap[0] + a.wrap[1] if a.wrap else 0), 0)
        count = count if isinstance(count, tuple) else (count, count)
        code = (code + fill[len(code) % len(a.nop):])[:32]
        regs = bytearray()
        for r in a.regs:
            how, bits = r[2], r[3]
            if how == 'pc':
                v = CODE | a.thumb
            elif how == 'g':
                v = value(rnd, bits)
            elif how == 'v':
                v = vector(rnd, bits)
            elif how == 'sp':
                v = DATA + LEN // 2 + rnd.randrange(-64, 64) * 16
            elif callable(how):
                v = how(rnd)
            else:
                v = how
            regs += v.to_bytes(16, 'little')
        regs = a.fix(first, bytes(regs)) if a.fix else bytes(regs)
        if a.wrap:
            before, behind, regs = a.wrap[2](first, word, regs, rnd)
            code = (before + body + behind + fill)[:32]
        yield code, regs, first, count, at


def engine(a, base, cases, jit, where):
    """Runs all cases in one process of the engine."""
    src, dst = os.path.join(where, a.name + '.in'), os.path.join(where, a.name + '.out')
    with open(src, 'wb') as f:
        f.write(f"arch={a.name.split('-')[0]} mode={a.mode} feat={a.feat} jit={int(jit)} code={CODE:#x} data={a.room:#x} len={LEN} regs={','.join(r[0] for r in a.regs)}\n".encode())
        f.write(base)
        for code, regs, _, count, _ in cases:
            f.write(code + struct.pack('<Q', count[1]) + regs)
    exe = os.path.join(ROOT, 'target', 'release', 'pretend-judge' + ('.exe' if os.name == 'nt' else ''))
    exe = os.environ.get('PRETEND_JUDGE', exe)
    p = subprocess.run([exe, 'run', src, dst], capture_output=True, text=True)
    if p.returncode:
        sys.exit(f'the engine exited with code {p.returncode}: {p.stderr[-2000:]}')
    out, pos, n = open(dst, 'rb').read(), 0, 16 * len(a.regs)
    for _ in cases:
        kind, no, at = struct.unpack_from('<IIQ', out, pos)
        regs = out[pos + 16:pos + 16 + n]
        pos += 16 + n
        m, = struct.unpack_from('<I', out, pos)
        ds = struct.unpack_from(f'<{min(m, MOST)}I', out, pos + 4)
        pos += 4 + 4 * min(m, MOST)
        yield KINDS[kind], no, at, regs, {d & 0xffffff: d >> 24 for d in ds} if m else None


def worker(name, base, cases, conn, first):
    a = arches.ALL[name]
    s = (a.side or Side)(a)
    s.data(base)
    for i in range(first, len(cases)):
        conn.send((i, None))
        conn.send((i, s.run(cases[i][0], a.theirs(cases[i][1]) if a.theirs else cases[i][1], cases[i][3][0], a.thumb)))
    conn.close()


def unicorn_side(a, base, cases):
    """Runs the cases in a separate process, because some words end Unicorn itself."""
    import multiprocessing as mp
    res, first = [None] * len(cases), 0
    while first < len(cases):
        here, there = mp.Pipe(False)
        p = mp.Process(target=worker, args=(a.name, base, cases, there, first))
        p.start()
        there.close()
        at = first
        try:
            while True:
                if not here.poll(5):
                    p.kill()
                    break
                at, r = here.recv()
                if r is not None:
                    res[at] = r
                    at += 1
        except EOFError:
            pass
        p.join()
        if at < len(cases):
            res[at] = ('crash', None, b'', None)
            at += 1
        first = at
    return res


def compare(a, args, where):
    rnd = random.Random(args.seed * 1000003 + sum(a.name.encode()))
    base = rnd.randbytes(LEN)
    base = bytearray(base)
    for i in range(0, LEN, 64):
        base[i:i + 8] = struct.pack('<d', rnd.choice([0., 1.5, -2., 1e300, 3.25, float('inf')]))
    a.rows = args.len > 1
    base = a.data(rnd, base) if a.data else bytes(base)
    a.base = base
    cases = list(make(a, args, rnd))
    t0 = time.time()
    theirs = unicorn_side(a, base, cases)
    t1 = time.time()
    ours = list(engine(a, base, cases, args.jit, where))
    t2 = time.time()
    stat = collections.defaultdict(collections.Counter)
    bad = collections.defaultdict(list)
    regs = a.regs
    skip = {i for i, r in enumerate(regs) if len(r) > 4 and r[4] == 'skip'}
    for (code, start, name, _, place), t, o in zip(cases, theirs, ours):
        code = code[place:]
        tk, intr, tr, tm = t
        ok, no, at, r, m = o
        c = stat[name]
        c['all'] += 1
        a.case = code, start, base, t, o
        if tk == 'crash' or tk.startswith('error'):
            c['no answer'] += 1
            continue
        want = tk
        if tk == 'intr':
            want = a.intr.get(intr, f'intr {intr}')
        if a.ended:
            want = a.ended(want, start, tr)
        if any(x == 'fetch' for x in (want if isinstance(want, tuple) else (want,))) and ok == 'ok':
            want = 'ok'
        if want == 'fetch' and ok == 'align' and args.len > 1:
            want = ok
        if ok == 'write' and want in ('ok', 'fetch') and CODE <= at < CODE + LEN:
            c['both invalid'] += 1
            continue
        what = None
        if want == 'ok' and ok == 'fetch' and at == 0xfffffff0 and a.bits == 32 or want != 'invalid' and ok == 'write' and CODE <= at < CODE + 0x4000:
            c['valid'] += 1
            c['known'] += 1
            continue
        if want == 'invalid':
            c['both invalid' if ok == 'invalid' else 'only here'] += 1
            if ok != 'invalid':
                bad[name, 'only here'].append((code, start, t, o))
            continue
        if isinstance(want, tuple) and ok in ('NO RULE', 'invalid'):
            c['both invalid'] += 1
            continue
        c['valid'] += 1
        a.around = [int.from_bytes(code[i:i + a.unit], a.order) for i in range(0, len(code), a.unit)]
        have = ok if ok not in ('int', 'trap') else f'{ok} {no}'
        diff = []
        if tr != r and tr:
            diff = [i for i in range(len(regs)) if i not in skip and tr[16 * i:16 * i + 16] != r[16 * i:16 * i + 16]]
        if a.same and diff:
            a.start = lambda n: next(int.from_bytes(start[16 * i:16 * i + 16], 'little') for i, r in enumerate(regs) if r[0] == n)
            diff = [i for i in diff if not a.same(name, regs[i][0], int.from_bytes(tr[16 * i:16 * i + 16], 'little'), int.from_bytes(r[16 * i:16 * i + 16], 'little'))]
        if isinstance(want, tuple) and ok == 'ok' and not diff:
            want = 'ok'
        if have != want and not (isinstance(want, tuple) and have in want):
            what = 'missing' if ok in ('NO RULE', 'invalid') else f'{have}, not {want}'
        elif ok in ('ok', 'syscall', 'int', 'halt'):
            if ok != 'ok':
                diff = [i for i in diff if regs[i][2] != 'pc']
            if diff:
                what = 'registers ' + ','.join(sorted({a.group(regs[i][0]) for i in diff}))
            elif m and len(m) == MOST and tm and all(tm.get(k) == v for k, v in m.items()) and sorted(tm)[:MOST] == sorted(m):
                pass
            elif (tm or {}) != (m or {}) and not (a.same and a.same(name, 'memory', tm or {}, m or {})):
                what = 'memory'
        if what and a.known and args.len == 1 and a.known(name, int.from_bytes(code[a.front:][:max(4, a.unit)], a.order), what):
            c['known'] += 1
            continue
        if what:
            c['missing' if what == 'missing' else 'different'] += 1
            bad[name, what].append((code, start, t, o))
        else:
            c['equal'] += 1
    return stat, bad, (t1 - t0, t2 - t1), len(cases)


def explain(a, case, also, rows=1):
    code, start, t, o = case
    cs = reader(a)
    word = code[a.front:][:a.unit]
    text = '; '.join(f'{m} {s}' for _, _, m, s in cs.disasm_lite(word, CODE, 1)) or '?'
    if a.named:
        text = a.named(int.from_bytes(word, a.order)) or text
    out = [f'    {word.hex()} {code[a.unit:12].hex() if a.row else ""} {text}   unicorn {t[0]} {t[1] if t[1] is not None else ""}, engine {o[0]} {o[1] or ""} {o[2]:#x}']
    if rows > 1 and not a.named:
        out += [f'        {code[at - CODE:at - CODE + n].hex()}  {m} {s}' for at, n, m, s in reader(a).disasm_lite(code, CODE, rows)][1:]
    at = lambda b, i: int.from_bytes(b[16 * i:16 * i + 16], 'little')
    for i, r in enumerate(a.regs):
        x, y, z = at(start, i), at(t[2], i), at(o[3], i)
        if y != z and t[2]:
            out.append(f'      {r[0]:8} was {x:x}, unicorn {y:x}, engine {z:x}')
        elif r[0] in also or r[0] in text.replace('{', ' ').replace('}', ' ').replace('.', ' ').replace(',', ' ').replace('[', ' ').replace(']', ' ').replace('$', '').replace('%', '').split():
            out.append(f'      {r[0]:8} was {x:x}')
    if (t[3] or {}) != (o[4] or {}):
        x, y = t[3] or {}, o[4] or {}
        there = [k for k in sorted({**x, **y}) if x.get(k) != y.get(k)][:16]
        f = lambda d: ' '.join(f'{k:x}:{d[k]:02x}' for k in there if k in d)
        out.append(f'      memory   unicorn {f(x)} | engine {f(y)}')
    if a.rows and a.named:
        # Capstone would stop at the first word it does not know
        row = [(w, next(cs.disasm_lite(w, CODE), None)) for w in (code[i:i + a.unit] for i in range(a.front, len(code), a.unit))]
        out += ['      ' + '; '.join(f'{i[2]} {i[3]}' if i else a.named(int.from_bytes(w, a.order)) or w.hex() for w, i in row)]
    if a.tell:
        out += a.tell(case)
    return '\n'.join(out)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('arch')
    p.add_argument('--count', type=int, default=30000)
    p.add_argument('--seed', type=int, default=1)
    p.add_argument('--len', type=int, default=1, help='number of instructions per case')
    p.add_argument('--only', help='only instructions whose name contains this text, ? for those without a name')
    p.add_argument('--known', action='store_true', help='skip words that Capstone does not know')
    p.add_argument('--jit', action='store_true')
    p.add_argument('--show', type=int, default=1, help='number of examples per finding')
    p.add_argument('--also', default='', help='registers to print in every example, separated by commas')
    p.add_argument('--most', type=int, default=40, help='maximum number of findings to print')
    p.add_argument('--list', action='store_true', help='print the statistics of every name')
    p.add_argument('--word', help='test only this instruction or sequence, given as hexadecimal bytes')
    p.add_argument('--gather', type=float, default=8, help='seconds to spend on collecting instructions')
    args = p.parse_args()
    where = os.environ.get('PRETEND_CASES') or os.path.join(ROOT, 'target', 'other')
    os.makedirs(where, exist_ok=True)
    fail = False
    for n in arches.ALL if args.arch == 'all' else args.arch.split(','):
        a = arches.ALL[n]
        stat, bad, t, count = compare(a, args, where)
        total = sum(stat.values(), collections.Counter())
        valid = max(1, total['valid'])
        full = sum(1 for c in stat.values() if c['valid'] and not c['missing'] and not c['different'])
        of = sum(1 for c in stat.values() if c['valid'])
        print(f"{n}: {count} cases, {total['valid']} valid for Unicorn: {100 * total['equal'] / valid:.2f} % equal, "
              f"{100 * total['missing'] / valid:.2f} % missing, {100 * total['different'] / valid:.2f} % different, {100 * total['known'] / valid:.2f} % known differences; "
              f"{full} of {of} names without findings; {total['both invalid']} invalid in both, {total['only here']} valid only in the engine, "
              f"{total['no answer']} without a result (Unicorn {t[0]:.1f} s, engine {t[1]:.1f} s)", flush=True)
        if args.list:
            for k in sorted(stat):
                print(f'  {k:16}', dict(stat[k]))
        found = sorted(bad.items(), key=lambda x: (x[0][1] == 'only here', -len(x[1])))
        for (name, what), cases in found[:args.most]:
            print(f'  {name}: {what}, {len(cases)} times')
            for c in cases[:args.show]:
                print(explain(a, c, args.also.split(','), args.len))
        if len(found) > args.most:
            print(f'  and {len(found) - args.most} more findings')
        fail |= bool(total['missing'] or total['different'])
    sys.exit(fail)


if __name__ == '__main__':
    main()
