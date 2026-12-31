"""Calls single functions on 16 processors, with counts and traces of what they do."""
import json
import os
import random
import zlib

import unicorn as u
from unicorn import arm64_const, arm_const, mips_const, ppc_const, riscv_const, s390x_const, sparc_const, x86_const

CODE, DATA, STACK, BACK = 0x100000, 0x200000, 0x300000, 0x7770000
B = u.UC_MODE_BIG_ENDIAN
# arch, mode, bits, byte order, constants, arguments, result, stack, return address (None: on the
# stack)
CPUS = {
    "x64": (u.UC_ARCH_X86, u.UC_MODE_64, 64, "little", x86_const, "rdi rsi", "rax", "rsp", None),
    "x86": (u.UC_ARCH_X86, u.UC_MODE_32, 32, "little", x86_const, "", "eax", "esp", None),
    "arm": (u.UC_ARCH_ARM, u.UC_MODE_ARM, 32, "little", arm_const, "r0 r1", "r0", "sp", "lr"),
    "thumb": (u.UC_ARCH_ARM, u.UC_MODE_THUMB, 32, "little", arm_const, "r0 r1", "r0", "sp", "lr"),
    "armbe": (u.UC_ARCH_ARM, u.UC_MODE_ARM | B, 32, "big", arm_const, "r0 r1", "r0", "sp", "lr"),
    "arm64": (u.UC_ARCH_ARM64, u.UC_MODE_ARM, 64, "little", arm64_const, "x0 x1", "x0", "sp", "x30"),
    "mips": (u.UC_ARCH_MIPS, u.UC_MODE_MIPS32 | B, 32, "big", mips_const, "a0 a1", "v0", "sp", "ra"),
    "mipsel": (u.UC_ARCH_MIPS, u.UC_MODE_MIPS32, 32, "little", mips_const, "a0 a1", "v0", "sp", "ra"),
    "mips64": (u.UC_ARCH_MIPS, u.UC_MODE_MIPS64 | B, 64, "big", mips_const, "a0 a1", "v0", "sp", "ra"),
    "ppc": (u.UC_ARCH_PPC, u.UC_MODE_PPC32 | B, 32, "big", ppc_const, "3 4", "3", "1", "lr"),
    "ppc64": (u.UC_ARCH_PPC, u.UC_MODE_PPC64 | B, 64, "big", ppc_const, "3 4", "3", "1", "lr"),
    "riscv32": (u.UC_ARCH_RISCV, u.UC_MODE_RISCV32, 32, "little", riscv_const, "a0 a1", "a0", "sp", "ra"),
    "riscv64": (u.UC_ARCH_RISCV, u.UC_MODE_RISCV64, 64, "little", riscv_const, "a0 a1", "a0", "sp", "ra"),
    "sparc": (u.UC_ARCH_SPARC, u.UC_MODE_SPARC32 | B, 32, "big", sparc_const, "o0 o1", "o0", "o6", "o7"),
    "sparc64": (u.UC_ARCH_SPARC, u.UC_MODE_SPARC64 | B, 64, "big", sparc_const, "o0 o1", "o0", "o6", "o7"),
    "s390x": (u.UC_ARCH_S390X, B, 64, "big", s390x_const, "r2 r3", "r2", "r15", "r14"),
}
ALL = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "code.json")))


class Function:
    def __init__(self, name):
        self.name = name
        self.arch, mode, self.bits, self.order, const, args, ret, sp, lr = CPUS[name]
        code = bytes.fromhex(ALL[name]["code"])
        self.uc = u.Uc(self.arch, mode)
        reg = lambda n: getattr(const, f"UC_{const.__name__.split('.')[-1][:-6].upper()}_REG_{n.upper()}")
        self.args, self.ret, self.sp, self.lr = [reg(n) for n in args.split()], reg(ret), reg(sp), lr and reg(lr)
        for at in (CODE, DATA, STACK, BACK):
            self.uc.mem_map(at, 0x10000)
        # Unicorn loses track of a delay slot when it stops right behind one, so it runs two more
        # nops
        self.end = BACK + (8 if self.arch == u.UC_ARCH_MIPS else 0)
        self.uc.mem_write(CODE, code)

    def number(self, v, size=None):
        return (v & (1 << 8 * (size or self.bits // 8)) - 1).to_bytes(size or self.bits // 8, self.order)

    def __call__(self, what, *args, **k):
        uc, sp = self.uc, STACK + 0x8000
        if self.lr is None:
            words = [BACK] + (list(args) if not self.args else [])
            uc.mem_write(sp, b"".join(self.number(w) for w in words))
        else:
            uc.reg_write(self.lr, BACK - (8 if self.arch == u.UC_ARCH_SPARC else 0))
        # 64-bit SPARC biases the stack pointer by 2047 bytes
        uc.reg_write(self.sp, sp - (2047 if self.name == "sparc64" else 0))
        for r, v in zip(self.args, args):
            uc.reg_write(r, v)
        uc.emu_start(CODE + ALL[self.name]["at"][what] | (self.name == "thumb"), self.end, **k)
        return uc.reg_read(self.ret) & 0xffffffff


for name in CPUS:
    # Unicorn has only 32-bit models for PPC64, stops MIPS64 and s390x with an exception, and breaks
    # returns on SPARC when hooks are set
    if name in ("mips64", "ppc64", "sparc", "sparc64", "s390x"):
        continue
    f, rnd = Function(name), random.Random(name)
    uc, there = f.uc, ALL[name]["at"]
    data = rnd.randbytes(300)
    uc.mem_write(DATA, data)
    print(name, "crc", hex(f("crc", DATA, 300)), f("crc", DATA, 300) == zlib.crc32(data))

    log, blocks = [], []
    hooks = [uc.hook_add(u.UC_HOOK_CODE, lambda uc, at, n, _: at < BACK and log.append(("run", at, n))),
             uc.hook_add(u.UC_HOOK_BLOCK, lambda uc, at, n, _: at < BACK and blocks.append((at, n))),
             uc.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, lambda uc, kind, at, n, v, _: log.append((kind, at, n, v)))]
    words = [rnd.getrandbits(32) for _ in range(6)]
    uc.mem_write(DATA, b"".join(f.number(w, 4) for w in words))
    f("scramble", DATA, DATA + 8)
    print(name, "scramble", uc.mem_read(DATA, 8).hex(), len(log), zlib.crc32(repr(log).encode()), log[:3], len(blocks))
    del log[:]
    print(name, "text", f("text", DATA + 0x100, 4207849484) and "", bytes(uc.mem_read(DATA + 0x100, 12)), len(log), zlib.crc32(repr(log).encode()))
    for h in hooks:
        uc.hook_del(h)

    f = Function(name)
    uc, seen = f.uc, []
    a = [rnd.randrange(-1000, 1000) for _ in range(40)]
    uc.mem_write(DATA, b"".join(f.number(x, 4) for x in a))
    h = uc.hook_add(u.UC_HOOK_MEM_WRITE, lambda uc, kind, at, n, v, _: seen.append((at - DATA, n, v)), None, DATA + 16, DATA + 31)
    moves = f("sort", DATA, 40)
    uc.hook_del(h)
    print(name, "sort", moves, bytes(uc.mem_read(DATA, 160)) == b"".join(f.number(x, 4) for x in sorted(a)), len(seen), seen[:4])

    if "wide" in there:
        uc.mem_write(DATA, b"".join(f.number(rnd.getrandbits(64), 8) for _ in range(2)))
        f("wide", DATA + 64, DATA)
        print(name, "wide", uc.mem_read(DATA + 64, 24).hex())
    uc.mem_write(DATA, data)
    f("crc", DATA, 300, count=100)
    old = uc.context_save()
    uc.emu_start(uc.reg_read(u_pc := getattr(__import__("unicorn." + CPUS[name][4].__name__.split(".")[-1], fromlist=["x"]), "UC_%s_REG_%s" % (
        CPUS[name][4].__name__.split(".")[-1][:-6].upper(), {"x64": "RIP", "x86": "EIP"}.get(name, "PC")))) | (name == "thumb"), f.end)
    one = uc.reg_read(f.ret)
    uc.context_restore(old)
    uc.emu_start(uc.reg_read(u_pc) | (name == "thumb"), f.end)
    print(name, "again", one == uc.reg_read(f.ret), one & 0xffffffff == zlib.crc32(data))
    try:
        f("crc", 0x5550000, 3)
        print("?")
    except u.UcError as e:
        print(name, e, hex(uc.reg_read(u_pc) - CODE))
