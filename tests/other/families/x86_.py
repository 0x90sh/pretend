"""x86 without an operating system.

`pretend-judge forms` compares the instructions that programs use with a real processor, which is
the better reference. This comparison covers 16-bit code, privileged instructions and everything
that Unicorn may support and the engine does not.
"""
import capstone as C
import unicorn as U
from unicorn import x86_const as X
from arches import Arch

CF, PF, AF, ZF, SF, OF = 1, 4, 16, 64, 128, 2048
# flags that the manual leaves undefined
OPEN = [(('and', 'or', 'xor', 'test', 'andn'), AF), (('shl', 'shr', 'sar', 'sal', 'shld', 'shrd'), AF | OF | CF), (('rol', 'ror', 'rcl', 'rcr'), OF),
        (('mul', 'imul'), SF | ZF | AF | PF), (('div', 'idiv'), CF | PF | AF | ZF | SF | OF), (('bt', 'btc', 'btr', 'bts'), OF | SF | AF | PF),
        (('bsf', 'bsr'), CF | OF | SF | AF | PF), (('tzcnt', 'lzcnt'), OF | SF | AF | PF), (('aam', 'aad'), OF | AF | CF), (('aaa', 'aas'), OF | SF | ZF | PF),
        (('daa', 'das'), OF), (('bzhi', 'blsi', 'blsr', 'blsmsk'), AF | PF), (('bextr',), AF | SF | PF)]
OPEN = {n: m for names, m in OPEN for n in names}


def near(a, b):
    small, large = lambda v: v & 0x7f800000 == 0, lambda v: v & 0x7f800000 == 0x7f800000 or v & 0x7fffffff == 0x7f7fffff
    return a == b or small(a) and small(b) or large(a) or large(b) or abs(a - b) < 1 << 10


def number(rnd):
    """A random 80-bit number, mostly near 1."""
    k = rnd.random()
    e = 16383 + rnd.randrange(-6, 40) if k < .8 else rnd.choice([0, 0x7fff, rnd.getrandbits(15)])
    return rnd.getrandbits(1) << 79 | e << 64 | (0 if e == 0 and k < .9 else 1 << 63 | rnd.choice([0, rnd.getrandbits(63), rnd.getrandbits(8) << 55]))


def same(name, reg, uc, own):
    if reg[:2] == 'st' and name.startswith('pf') and all(near(uc >> s & 0xffffffff, own >> s & 0xffffffff) for s in (0, 32)):
        return True
    if reg[:2] == 'st' and own >> 64 == 0xffff and uc & (1 << 64) - 1 == own & (1 << 64) - 1 or reg == 'fptag' and name[0] != 'f':
        return True
    if reg == 'eflags' and name.startswith('iret'):
        return (uc ^ own) & ~0x10000 == 0
    return reg == 'eflags' and (uc ^ own) & ~OPEN.get(name.split()[-1], 0) == 0


def known(name, word, what):
    n = name.split()[-1]
    # Unicorn stops after every iteration of a repeated instruction and counts it as one
    if name.startswith('rep'):
        return True
    if n[0] == 'f' and what.startswith(('registers', 'memory')) or n in ('ldmxcsr', 'fxsave') and what.startswith('protection'):
        return True
    if n in ('stmxcsr', 'ldmxcsr', 'lfence', 'mfence', 'sfence') and word & 0xffffff in (0xae0f66, 0xae0ff2, 0xae0ff3):
        return True
    if n in ('sidt',) and what == 'memory' or n == 'sysret' and what == 'missing':
        return True
    if n in ('retf', 'retfq', 'iret', 'iretd', 'iretq') and what.endswith('not read'):
        return True
    if n == 'cpuid' or n == 'stmxcsr' and what == 'memory' or n == 'fxrstor':
        return True
    if n == 'push' and what == 'memory' or n in ('cmpxchg', 'bsf', 'bsr') and what.startswith('registers r'):
        return True
    if what in ('protection, not ok', 'protection, not read', 'protection, not write') and (n.endswith(('ps', 'pd', 'dqa', 'dqu')) or n.startswith(('p', 'cvt', 'movnt', 'mova', 'unpck', 'aes', 'sha', 'round', 'mpsadbw', 'pack'))):
        return True
    # Unicorn decodes the VEX and XOP prefixes but executes the legacy forms, without the second
    # source; `pretend-judge forms` compares AVX with a real processor
    if n[0] in 'vk' and n not in ('verr', 'verw') or word & 0xff == 0x8f:
        return True
    if n == 'ret' and what in ('registers rsp', 'registers esp'):
        return True
    if n[:5] in ('rcpps', 'rcpss', 'rsqrt'):
        return True
    if n.startswith('clflush') and what == 'read, not ok' or 'lock' in name and what == 'missing' or n == 'fxrstor' and what == 'missing':
        return True
    if n in ('rdtsc', 'rdtscp', 'rdseed', 'rdrand', 'rdpmc'):
        return True
    if n == 'hlt' and what == 'halt, not ok':
        return True
    if n in ('syscall', 'sysenter') and what.startswith(('syscall', 'other')):
        return True
    if n in ('xabort', 'xbegin', 'tpause', 'umonitor', 'umwait') and what == 'missing':
        return True
    if what == 'write, not read' or n in ('movsldup', 'movshdup') and what.startswith('protection') or n in ('iret', 'iretd') and what == 'protection, not fetch':
        return True
    if name == 'lock neg' and what == 'registers eflags':
        return True
    return False


def x86(bits):
    r = [({64: 'rip', 32: 'eip', 16: 'ip'}[bits], {64: X.UC_X86_REG_RIP, 32: X.UC_X86_REG_EIP, 16: X.UC_X86_REG_EIP}[bits], 'pc' if bits != 16 else 0, bits)]
    names = ['ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp', 'sp']
    p = 'r' if bits == 64 else 'e'
    w = 64 if bits == 64 else 32
    how = (lambda rnd: rnd.getrandbits(16) if rnd.random() < .9 else rnd.getrandbits(32)) if bits == 16 else 'g'
    r += [(p + n, getattr(X, f'UC_X86_REG_{p}{n}'.upper()), 'sp' if n == 'sp' and bits != 16 else how, w) for n in names]
    if bits == 64:
        r += [(f'r{i}', getattr(X, f'UC_X86_REG_R{i}'), 'g', 64) for i in range(8, 16)]
    r += [('eflags', X.UC_X86_REG_EFLAGS, lambda rnd: 2 | rnd.getrandbits(12) & 0xcd5 | 0x200 * rnd.getrandbits(1), 32)]
    if bits == 16:
        r += [(n, getattr(X, f'UC_X86_REG_{n}'.upper()), 0x1000 if n == 'cs' else lambda rnd: 0x2000 + rnd.choice([0, 0, 0, 1, 0x10, 0x100]), 16) for n in ('cs', 'ds', 'es', 'ss', 'fs', 'gs')]
    r += [(n, getattr(X, f'UC_X86_REG_{n}'.upper()), 'skip', 32, 'skip') for n in ()]
    r += [(f'xmm{i}', getattr(X, f'UC_X86_REG_XMM{i}'), 'v', 128) for i in range(8)]
    r += [('fpcw', X.UC_X86_REG_FPCW, 0x37f, 16), ('fpsw', X.UC_X86_REG_FPSW, 0, 16), ('fptag', X.UC_X86_REG_FPTAG, 0, 16)]
    r += [(f'st{i}', getattr(X, f'UC_X86_REG_ST{i}'), number, 80) for i in range(8)]
    r += [(n, getattr(X, f'UC_X86_REG_{n}'.upper()), d, 64) for n, d in (('cr0', 0x11 if bits != 16 else 0x10), ('cr2', 0), ('cr3', 0), ('cr4', 0x50200 if bits != 16 else 0x200), ('dr0', 0), ('dr7', 0x400))]
    intr = {n: f'int {n}' for n in range(256)}
    intr |= {0: 'divide', 1: 'int 1', 3: 'int 3', 4: ('overflow', 'int 4'), 5: ('trap 5', 'other', 'int 5'), 6: ('invalid', 'int 6'), 7: ('trap 7', 'int 7'), 13: ('protection', 'int 13'), 14: ('read', 'int 14'), 16: ('trap 16', 'int 16')}
    mode = {64: U.UC_MODE_64, 32: U.UC_MODE_32, 16: U.UC_MODE_16}[bits]
    cs = {64: C.CS_MODE_64, 32: C.CS_MODE_32, 16: C.CS_MODE_16}[bits]
    return Arch({64: 'x64', 32: 'x86', 16: 'x16'}[bits] + '-sys', (U.UC_ARCH_X86, mode), (C.CS_ARCH_X86, cs), bits if bits == 64 else 32, r, unit=12, nop=b'\x90',
                mode=4, intr=intr, same=same, known=known, room=0x20000 if bits == 16 else 0x100000, group=lambda n: n.rstrip('0123456789') if n.startswith(('xmm', 'mm')) else n)


def processors():
    return [x86(16), x86(32), x86(64)]
