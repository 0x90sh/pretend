"""Small PowerPC processors.

Covers the signal processing engine of the e500, which Capstone does not know, multiply-accumulate
of the 405 and 440, and the POWER instructions of the 601. `ppc_.py` lists the manuals.

Unicorn exposes only the lower halves of the registers, so all 64 bits are loaded from memory and
stored there.
"""
import struct
import ppc_ as main


def spread(text):
    """Parses `number:name,name,,name` into names by number. Empty names are left out."""
    out = {}
    for part in text.split():
        n, names = part.split(':')
        for i, name in enumerate(names.split(',')):
            if name:
                out[int(n) + i] = name
    return out


SPE = spread('''512:evaddw,,evaddiw,,evsubfw,,evsubifw,,evabs,evneg,evextsb,evextsh,evrndw,evcntlzw,evcntlsw,brinc,,evand,evandc,,,,evxor,evor,evnor,eveqv,,evorc,,,evnand
    544:evsrwu,evsrws,evsrwiu,evsrwis,evslw,,evslwi,,evrlw,evsplati,evrlwi,evsplatfi,evmergehi,evmergelo,evmergehilo,evmergelohi,evcmpgtu,evcmpgts,evcmpltu,evcmplts,evcmpeq
    632:evsel,evsel,evsel,evsel,evsel,evsel,evsel,evsel,evfsadd,evfssub,,,evfsabs,evfsnabs,evfsneg,,evfsmul,evfsdiv,,,evfscmpgt,evfscmplt,evfscmpeq
    656:evfscfui,evfscfsi,evfscfuf,evfscfsf,evfsctui,evfsctsi,evfsctuf,evfsctsf,evfsctuiz,,evfsctsiz,,evfststgt,evfststlt,evfststeq
    704:efsadd,efssub,,,efsabs,efsnabs,efsneg,,efsmul,efsdiv,,,efscmpgt,efscmplt,efscmpeq,efscfd,efscfui,efscfsi,efscfuf,efscfsf,efsctui,efsctsi,efsctuf,efsctsf,efsctuiz,,efsctsiz,,efststgt,efststlt,efststeq
    736:efdadd,efdsub,efdcfuid,efdcfsid,efdabs,efdnabs,efdneg,,efdmul,efddiv,efdctuidz,efdctsidz,efdcmpgt,efdcmplt,efdcmpeq,efdcfs,efdcfui,efdcfsi,efdcfuf,efdcfsf,efdctui,efdctsi,efdctuf,efdctsf,efdctuiz
    762:efdctsiz,,efdtstgt,efdtstlt,efdtsteq
    768:evlddx,evldd,evldwx,evldw,evldhx,evldh,,,evlhhesplatx,evlhhesplat,,,evlhhousplatx,evlhhousplat,evlhhossplatx,evlhhossplat,evlwhex,evlwhe,,,evlwhoux,evlwhou,evlwhosx,evlwhos,evlwwsplatx,evlwwsplat
    796:evlwhsplatx,evlwhsplat 800:evstddx,evstdd,evstdwx,evstdw,evstdhx,evstdh 816:evstwhex,evstwhe,,,evstwhox,evstwho,,,evstwwex,evstwwe,,,evstwwox,evstwwo
    1027:evmhessf,,,,evmhossf,evmheumi,evmhesmi,,evmhesmf,evmhoumi,evmhosmi,,evmhosmf 1059:evmhessfa,,,,evmhossfa,evmheumia,evmhesmia,,evmhesmfa,evmhoumia,evmhosmia,,evmhosmfa
    1095:evmwhssf,evmwlumi,,,,evmwhumi,evmwhsmi,,evmwhsmf,,,,evmwssf,,,,,evmwumi,evmwsmi,,evmwsmf 1127:evmwhssfa,evmwlumia,,,,evmwhumia,evmwhsmia,,evmwhsmfa,,,,evmwssfa,,,,,evmwumia,evmwsmia,,evmwsmfa
    1216:evaddusiaaw,evaddssiaaw,evsubfusiaaw,evsubfssiaaw,evmra,,evdivws,evdivwu,evaddumiaaw,evaddsmiaaw,evsubfumiaaw,evsubfsmiaaw
    1280:evmheusiaaw,evmhessiaaw,,evmhessfaaw,evmhousiaaw,evmhossiaaw,,evmhossfaaw,evmheumiaaw,evmhesmiaaw,,evmhesmfaaw,evmhoumiaaw,evmhosmiaaw,,evmhosmfaaw
    1320:evmhegumiaa,evmhegsmiaa,,evmhegsmfaa,evmhogumiaa,evmhogsmiaa,,evmhogsmfaa 1344:evmwlusiaaw,evmwlssiaaw 1352:evmwlumiaaw,evmwlsmiaaw 1363:evmwssfaa 1368:evmwumiaa,evmwsmiaa,,evmwsmfaa
    1408:evmheusianw,evmhessianw,,evmhessfanw,evmhousianw,evmhossianw,,evmhossfanw,evmheumianw,evmhesmianw,,evmhesmfanw,evmhoumianw,evmhosmianw,,evmhosmfanw
    1448:evmhegumian,evmhegsmian,,evmhegsmfan,evmhogumian,evmhogsmian,,evmhogsmfan 1472:evmwlusianw,evmwlssianw 1480:evmwlumianw,evmwlsmianw 1491:evmwssfan 1496:evmwumian,evmwsmian,,evmwsmfan''')
MACS = {(x | oe << 9) << 1 | rc: n + 'o' * oe + '.' * rc for x, n in spread('''8:mulhhwu 12:machhwu 40:mulhhw 44:machhw 46:nmachhw 76:machhwsu 108:machhws 110:nmachhws 136:mulchwu 140:macchwu 168:mulchw
    172:macchw 174:nmacchw 204:macchwsu 236:macchws 238:nmacchws 392:mullhwu 396:maclhwu 424:mullhw 428:maclhw 430:nmaclhw 460:maclhwsu 492:maclhws 494:nmaclhws''').items()
        for oe in (0, 1) for rc in (0, 1) if not oe or 'mac' in n}


def setup(a, feat, signal):
    """Sets up a processor for its additional instructions.

    `feat` is as in the engine: 1 signal processing, 2 multiply-accumulate, 4 POWER instructions.
    """
    if feat == 1:
        a.take = lambda w: (w >> 26 == 4) == signal
        a.named = lambda w: SPE.get(w & 0x7ff, '?') if w >> 26 == 4 else None
    if signal:
        a.wrap, a.data = (4, 3, wrap), main.data('big')
        a.tell = lambda case: tell(a, case)
        a.words = signals
    if feat == 2:
        a.take = None
        a.named = lambda w: MACS.get(w & 0x7ff, '?') if w >> 26 == 4 else None
        a.words = lambda rnd: (4 << 26 | rnd.getrandbits(15) << 11 | rnd.choice(list(MACS))).to_bytes(4, 'big') if rnd.random() < .1 else rnd.randbytes(4)

    if feat == 4:
        a.wrap = (2, 2, wrap_old)
        a.named = old_name
        a.tell = lambda case: tell_old(a, case)
        a.words = lambda rnd: (31 << 26 | rnd.getrandbits(16) << 11 | rnd.choice(list(OLD)) << 1 | rnd.getrandbits(1)).to_bytes(4, 'big') if rnd.random() < .1 else rnd.randbytes(4)


# POWER instructions that the 601 still has, in opcode 31
OLD = {x | oe << 9: n + 'o' * oe for x, n in spread('''29:maskg 107:mul 152:slq,sle 184:sliq 216:sllq,sleq 248:slliq 264:doz 277:lscbx 331:div 360:abs 363:divs 488:nabs
    531:clcs 537:rrib 541:maskir 664:srq,sre 696:sriq 728:srlq,sreq 760:srliq 920:sraq,srea 952:sraiq''').items() for oe in (0, 1) if not oe or n in ('mul', 'doz', 'div', 'abs', 'divs', 'nabs')}


def old_name(w):
    if w >> 26 == 31 and w >> 1 & 0x3ff in OLD:
        return OLD[w >> 1 & 0x3ff] + '.' * (w & 1)
    return {9: 'dozi', 22: 'rlmi' + '.' * (w & 1)}.get(w >> 26)


def wrap_old(name, word, regs, rnd):
    """Moves XER and MQ by code."""
    used = {word >> s & 31 for s in (21, 16, 11, 6)}
    a, b, c, d = rnd.sample([i for i in range(3, 32) if i not in used], 4)
    regs = bytearray(regs)
    struct.pack_into('<Q', regs, 16 * (2 + a), rnd.getrandbits(3) << 29 | rnd.choice([0, 1, 4, 5, 8, 12, 17, 32]))
    code = lambda *ws: b''.join(w.to_bytes(4, 'big') for w in ws)
    return code(0x7c0103a6 | a << 21, 0x7c0003a6 | b << 21), code(0x7c0102a6 | c << 21, 0x7c0002a6 | d << 21), bytes(regs)


def tell_old(a, case):
    code, start, t, o = case
    words = [int.from_bytes(code[i:i + 4], 'big') for i in range(0, 20, 4)]
    reg = lambda b, i: int.from_bytes(b[16 * (2 + i):][:16], 'little')
    d, x, y, s = (words[2] >> s & 31 for s in (21, 16, 11, 6))
    xer, mq, xer2, mq2 = (words[i] >> 21 & 31 for i in (0, 1, 3, 4))
    out = [f'      r{d} {reg(start, d):x}  r{x} {reg(start, x):x}  r{y} {reg(start, y):x}  xer {reg(start, xer):x}  mq {reg(start, mq):x}']
    return out + [f'      {n}  xer {reg(b, xer2):x}  mq {reg(b, mq2):x}' for n, b in (('unicorn', t[2]), ('engine ', o[3]))]


def signals(rnd):
    xo = rnd.choice(list(SPE)) if rnd.random() < .9 else rnd.getrandbits(11)
    a, b = (rnd.getrandbits(5) if rnd.random() < .6 else 0 for _ in 'ab')
    return (4 << 26 | rnd.getrandbits(5) << 21 | a << 16 | b << 11 | xo).to_bytes(4, 'big')


def wrap(name, word, regs, rnd):
    """Sets the accumulator to the target and stores it after the instruction.

    Alternatively, sets SPEFSCR before the instruction and reads it afterwards.
    """
    d, a, b = (word >> s & 31 for s in (21, 16, 11))
    *p, t = rnd.sample([i for i in range(3, 32) if i not in (d, a, b)], 6)
    regs = bytearray(regs)

    def put(r, v):
        struct.pack_into('<Q', regs, 16 * (2 + r), v)
    kind = 'double' if name[:3] == 'efd' or name == 'efscfd' else 'single' if 'f' in name[:3] else ''
    for i, r in enumerate(p):
        k = main.KINDS.index(kind or rnd.choice(['edge', 'edge', 'random', 'few'])) if rnd.random() < .85 else rnd.randrange(len(main.KINDS))
        put(r, main.IN + 16 * (main.EACH * k + rnd.randrange(main.EACH)) + 8 * rnd.randrange(2) if i < 3 else main.OUT + 64 * i + 8 * rnd.randrange(4))
    ev = lambda xo, d, a, b: 4 << 26 | d << 21 | a << 16 | b << 11 | xo
    nop = 0x60000000
    front = [ev(769, d, p[0], 0), ev(769, a, p[1], 0), ev(769, b, p[2], 0)]
    if name[:3] in ('evl', 'evs') and 768 <= word & 0x7ff < 832:
        put(a, main.IN + rnd.randrange(0x4000))
        front = [nop if d in (a, b) else front[0], nop, nop]
        if not word & 1 and b != a:
            put(b, rnd.choice([0, 8, 16, 2, 1, 0xfffffff8, 0x100]))
    if rnd.random() < (.9 if 'f' in name[:3] else .1 if name[-2:] == 'mi' else .5):
        put(t, rnd.randrange(4) | (rnd.getrandbits(32) & 0xff3fff00 if rnd.random() < .3 else 0))
        front.append(0x7c0003a6 | t << 21 | 16 << 11)
        behind = [ev(801, d, p[3], 0), 0x7c0002a6 | t << 21 | 16 << 11, nop]
    else:
        front.append(ev(1220, t, d, 0))
        behind = [ev(801, d, p[3], 0), ev(1224, t, t, 0), ev(801, t, p[4], 0)]
    return tuple(b''.join(w.to_bytes(4, 'big') for w in ws) for ws in (front, behind)) + (bytes(regs),)


def tell(a, case):
    code, start, t, o = case
    words = [int.from_bytes(code[i:i + 4], 'big') for i in range(0, 32, 4)]
    reg = lambda r: int.from_bytes(start[16 * (2 + r):][:16], 'little')
    at = lambda w: reg(w >> 16 & 31) - main.IN
    out = [f'      operand  {a.base[at(w):at(w) + 8].hex()}' for w in words[:3] if w >> 26 == 4]
    out.append(f'      status   {reg(words[3] >> 21 & 31):x}' if words[3] >> 26 == 31 else '      accumulator')
    for w, n in ((words[5], 'target'), (words[7], 'accumulator')):
        if w >> 26 == 4:
            x, y = (bytes((d or {}).get(i, a.base[i]) for i in range(at(w), at(w) + 8)).hex() for d in (t[3], o[4]))
            if x != y:
                out += [f'      {n} unicorn {x}', f'      {n} engine  {y}']
    return out


def known(a, name, word, what):
    """True for a known difference.

    Unicorn follows the IEEE rules, always rounds to nearest and does not report anything in
    SPEFSCR. In the manual, infinities, NaN and numbers that are not normalized are invalid operands
    with results of their own.
    """
    if 'mac' in name:
        return a.feat & 15 == 2 and what in ('registers r', 'registers cr,r') and sums(a, name, word)
    if a.feat & 15 == 4 and what.startswith('registers'):
        return power(a, name, word)
    if not a.signal:
        return False
    x, y = halves(a)
    if name in ('evldh', 'evldhx'):
        return x >> 32 == y & 0xffff0000 and x & y & 0xffff == y & 0xffff
    if name in ('evslw', 'evsrwu', 'evsrws'):
        return x == 0
    if name in ('evlwhsplat', 'evlwhsplatx'):
        return x >> 32 == y >> 32 and x & 0xffffffff == y >> 32 & 0xffff0000 | y >> 32 & 0xffff | y & 0xffff
    if name == 'evrndw':
        return x & 0xffff0000ffff0000 == 0 == y & 0xffff0000ffff
    if what in ('memory', 'registers r', 'registers cr', 'registers cr,r') and name[:3] in ('evf', 'efs', 'efd'):
        return points(a, name, word)
    return False


def sums(a, name, word):
    """Recalculates the signed sums, which Unicorn discards."""
    _, start, _, t, o = a.case
    reg = lambda b, i: int.from_bytes(b[16 * (2 + i):][:16], 'little')
    d, x, y = (reg(start, word >> s & 31) for s in (21, 16, 11))
    kind, tail = name.strip('n').replace('mac', '')[:3], name.split('hw')[1]
    x, y = x >> 16 if kind[0] == 'h' else x & 0xffff, y >> 16 if kind[:2] in ('hh', 'ch') else y & 0xffff
    s = lambda v, n: v - (1 << n) if v >> n - 1 & 1 else v
    if 'u' in tail:
        r, least, most = d + x * y, 0, (1 << 32) - 1
    else:
        r, least, most = s(d, 32) + s(x, 16) * s(y, 16) * (-1 if name[0] == 'n' else 1), -1 << 31, (1 << 31) - 1
    far = not least <= r <= most
    if 's' in tail:
        r = max(least, min(most, r))
    r &= 0xffffffff
    if reg(o[3], word >> 21 & 31) != r:
        return False
    x = reg(o[3], a.around[2] >> 21 & 31)
    if 'o' in tail and (x >> 30 & 1 != far or far and not x >> 31):
        return False
    cr = int.from_bytes(o[3][16 * CR0:][:16], 'little')
    return '.' not in tail or cr == (8 if r >> 31 else 4 if r else 2) | x >> 31


CR0 = 2 + 32 + 2


def power(a, name, word):
    """Recalculates instructions where Unicorn deviates from the "PowerPC 601 User's Manual".

    These are unsigned products and quotients, reversed differences, masks that are one too large
    and shifts to zero.
    """
    _, start, _, t, o = a.case
    reg = lambda b, i: int.from_bytes(b[16 * (2 + i):][:16], 'little')
    f = [word >> s & 31 for s in (21, 16, 11)]
    d, x, y = (reg(start, i) for i in f)
    mq = reg(start, a.around[1] >> 21 & 31)
    s = lambda v, n=32: v - (1 << n) if v >> n - 1 & 1 else v
    ones, n, far = (1 << 32) - 1, y & 31, y >> 5 & 1
    base, to, over = name.rstrip('.'), f[0], None
    if base == 'lscbx':
        after = [w >> 21 & 31 for w in a.around[3:5]]
        u, v = (reg(b, after[0]) for b in (t[2], o[3]))
        cr, n = int.from_bytes(o[3][16 * CR0:][:16], 'little'), v & 127
        hit = u != v or n and int.from_bytes(t[2][16 * CR0:][:16], 'little') & 2
        if v - u not in (0, 1) or '.' in name and cr & 14 != (2 if hit else 0) and n:
            return False
        for i in range(0, n, 4):
            r, k = f[0] + i // 4 & 31, 8 * max(0, 4 - (n - i))
            if (i + 4 <= n - (v - u)) and r not in f[1:] + after and reg(t[2], r) >> k != reg(o[3], r) >> k:
                return False
        return True
    if base[-1] == 'o' and base != 'o':
        base, over = base[:-1], False
    if base in ('doz', 'dozi'):
        y = s(word & 0xffff, 16) & ones if base == 'dozi' else y
        r = 0 if s(x) > s(y) else s(y) - s(x)
        over = over is not None and r > ones >> 1
    elif base == 'mul':
        p = s(x) * s(y)
        r, mq, over = p >> 32, p & ones, over is not None and not -1 << 31 <= p < 1 << 31
    elif base in ('div', 'divs'):
        p = s(x << 32 | mq, 64) if base == 'div' else s(x)
        if y == 0:
            return True
        r = abs(p) // abs(s(y)) * (1 if (p < 0) == (s(y) < 0) else -1)
        if not -1 << 31 <= r < 1 << 31:
            return over is None or reg(o[3], a.around[3] >> 21 & 31) >> 30 & 3 == 3
        mq, over = p - r * s(y) & ones, False
    elif base == 'maskg':
        to, r, i = f[1], 0, d & 31
        while True:
            r |= 1 << 31 - i
            if i == n:
                break
            i = i + 1 & 31
        if (n + 1 & 31) == d & 31:
            r = ones
    elif base == 'srea':
        to, r, mq, turned = f[1], s(d) >> n, (d >> n | d << 32 - n) & ones, d << 32 - n & ones
        if reg(o[3], a.around[3] >> 21 & 31) >> 29 & 1 != (d >> 31 and turned != 0):
            return False
    elif base in ('srq', 'srlq', 'sraq', 'slq', 'sllq'):
        to, left = f[1], base[1] == 'l'
        turned = (d << n | d >> 32 - n if left else d >> n | d << 32 - n) & ones
        m = ones << n & ones if left else ones >> n
        if base == 'sraq':
            r = s(d) >> (31 if far else n)
        elif base[2] == 'l':
            r = mq & m if far else turned & m | mq & ~m
        else:
            r = 0 if far else turned & m
        mq = mq if base[2] == 'l' else turned
    else:
        return False
    r &= ones
    xer = reg(o[3], a.around[3] >> 21 & 31)
    if reg(o[3], to) != r or reg(o[3], a.around[4] >> 21 & 31) != mq or over and xer >> 30 & 3 != 3:
        return False
    cr = int.from_bytes(o[3][16 * CR0:][:16], 'little')
    return '.' not in name or cr == (8 if r >> 31 else 4 if r else 2) | xer >> 31


def halves(a):
    """The target as stored by Unicorn and by the engine."""
    _, start, _, t, o = a.case
    at = int.from_bytes(start[16 * (2 + (a.around[5] >> 16 & 31)):][:16], 'little') - main.IN
    return (int.from_bytes(bytes((m or {}).get(i, a.base[i]) for i in range(at, at + 8)), 'big') for m in (t[3], o[4]))


def points(a, name, word):
    _, start, _, t, o = a.case
    reg = lambda b, i: int.from_bytes(b[16 * (2 + i):][:16], 'little')
    d, status = word >> 21 & 31, a.around[3] >> 21 & 31
    with_status = a.around[3] >> 26 == 31
    if any(reg(t[2], i) != reg(o[3], i) and i != d and not (with_status and i == status) for i in range(32)):
        return False
    at = lambda w: reg(start, w >> 16 & 31) - main.IN
    x, y = halves(a)
    ops = {}
    for w in a.around[:3]:
        ops[w >> 21 & 31] = int.from_bytes(a.base[at(w):at(w) + 8], 'big')
    ra, rb = ops[word >> 16 & 31], ops[word >> 11 & 31]
    if with_status and reg(start, status) & 3 and reg(o[3], status) & 0x21 << 16 | 0x200000:
        return True
    double = name[:3] == 'efd' and name != 'efdcfs' or name == 'efscfd'
    e, m = (11, 52) if double else (8, 23)
    n = 1 + e + m
    top = (1 << e) - 1
    odd = lambda v: v >> m & top == top or v >> m & top == 0 and v & (1 << m) - 1 != 0
    parts = [0] if double or name[:2] == 'ef' else [32, 0]
    if name[:4] not in ('efsc', 'efdc', 'evfs') or 'cf' not in name or name in ('efscfd', 'efdcfs'):
        if any(odd(v >> s & (1 << n) - 1) for s in parts for v in ((rb,) if 'ct' in name or 'cf' in name else (ra, rb))):
            return True
    if x == y:
        return True
    if name[:7] == 'evfscts' and x & 0xffffffff == y & 0xffffffff and x >> 31 == 0x1ffffffff:
        return True
    if name[-2:] == 'sf':
        # a signed fraction has 31 bits behind the point, in Unicorn 32
        i = lambda v: v - (1 << 32) if v >> 31 & 1 else v
        for s in [0] if name[1] == 'f' else [32, 0]:
            if 'ct' in name:
                u, v = i(x >> s & 0xffffffff), i(y >> s & 0xffffffff)
                if u != v and not u - 1 <= 2 * v <= u + 1 and u not in (0x7fffffff, -0x80000000):
                    return False
            else:
                u, v = (x, y) if double else (x >> s & 0xffffffff, y >> s & 0xffffffff)
                if u != v and u + (1 << m) != v:
                    return False
        return True
    e, m = (11, 52) if name[:3] == 'efd' else (8, 23)
    n, top = 1 + e + m, (1 << e) - 1
    for s in [0] if n == 64 or name[:2] == 'ef' else [32, 0]:
        u, v = x >> s & (1 << n) - 1, y >> s & (1 << n) - 1
        far = u & (1 << n - 1) - 1 == top << m and v == u - 1
        if u != v and not far and not (u >> m & top <= 1 and v & (1 << n - 1) - 1 == 0) and not ('div' in name and rb >> s & (1 << n - 1) - 1 == 0):
            return False
    return True
