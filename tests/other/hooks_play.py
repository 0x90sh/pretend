"""Runs random x86 programs with random hooks on the module that `import unicorn` provides.

    python tests/other/hooks_play.py SEED COUNT

Prints one line of JSON per program with all events and the final state. `hooks.py` runs this script
with Unicorn and with Pretend and compares the results.
"""
import json
import random
import struct
import sys

from unicorn import *
from unicorn.x86_const import *

CODE, DATA, STACK, FUNC, NONE = 0x10000, 0x20000, 0x30000, 0x18000, 0x700000
REGS = [UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX, UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI]
E = [UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_EBX, UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_ESI, UC_X86_REG_EDI]


class Program:
    """Instructions put together from bytes, so that no assembler is needed."""

    def __init__(self, rnd, bits):
        self.rnd, self.wide, self.out, self.at = rnd, bits == 64, b"", []
        self.rex = b"\x48" if self.wide else b""

    def add(self, b):
        self.at.append(len(self.out))
        self.out += b

    def mem(self, reg):
        """Operand [esi + disp8] or [edi + disp8], both of which point to data."""
        return bytes([0x40 | (reg & 7) << 3 | self.rnd.choice([6, 7]), self.rnd.randrange(0, 0x78)])

    def one(self):
        r, rex = self.rnd, self.rex
        reg = r.choice([0, 1, 2, 3])
        imm = struct.pack("<i", r.randrange(-1 << 31, 1 << 31))
        kinds = [
            lambda: rex + b"\x8b" + self.mem(reg), lambda: rex + b"\x89" + self.mem(reg), lambda: b"\x8a" + self.mem(reg), lambda: b"\x88" + self.mem(reg),
            lambda: b"\x66\x8b" + self.mem(reg), lambda: b"\x66\x89" + self.mem(reg), lambda: b"\x0f\xb6" + self.mem(reg), lambda: b"\x0f\xbf" + self.mem(reg),
            lambda: rex + bytes([r.choice([0x01, 0x29, 0x31, 0x21, 0x09])]) + self.mem(reg), lambda: rex + bytes([r.choice([0x03, 0x2b, 0x33, 0x23, 0x3b])]) + self.mem(reg),
            lambda: b"\x81" + self.mem(r.randrange(8)) + imm, lambda: b"\xc7" + self.mem(0) + imm, lambda: bytes([0x50 + reg]), lambda: bytes([0x50 + reg]), lambda: bytes([0x58 + reg]),
            lambda: rex + b"\x01" + bytes([0xc0 | reg << 3 | r.randrange(4)]), lambda: rex + b"\x81" + bytes([0xc0 | reg]) + imm, lambda: rex + b"\xff" + bytes([0xc0 | reg]),
            lambda: rex + b"\x0f\xaf" + bytes([0xc0 | reg << 3 | r.randrange(4)]) + b"NEXT" + rex + b"\xff" + bytes([0xc0 | reg]) + b"NEXT" + rex + b"\x01" + bytes([0xc0 | reg]), lambda: b"\x0f\x10" + self.mem(r.randrange(8)), lambda: b"\x0f\x11" + self.mem(r.randrange(8)),
            lambda: b"\x0f\x28" + bytes([0xc0 | r.randrange(64)]), lambda: b"\x66\x0f\xef" + bytes([0xc0 | r.randrange(64)]), lambda: b"\xa4", lambda: b"\xaa", lambda: b"\xf0" + rex + b"\x01" + self.mem(reg),
            lambda: rex + b"\x87" + self.mem(reg), lambda: rex + b"\x0f\xb1" + self.mem(reg), lambda: b"\x90", lambda: b"\xdb" + self.mem(0) + b"NEXT" + b"\xdd" + self.mem(3), lambda: b"\xe8FUNC",
            lambda: bytes([0x70 + r.choice([0, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 14, 15])]) + b"JUMP", lambda: bytes([0x70 + r.choice([2, 3, 4, 5, 8, 9, 12, 15])]) + b"JUMP", lambda: b"\xebJUMP",
        ]
        rare = [lambda: b"\xcd" + bytes([r.randrange(0x20, 0x100)]), lambda: b"\xcc", lambda: b"\x0f\xa2", lambda: b"\xe4" + bytes([r.randrange(256)]), lambda: b"\xe6" + bytes([r.randrange(256)]),
                lambda: rex + b"\x8b\x04\x25" + struct.pack("<I", NONE) if self.wide else b"\xa1" + struct.pack("<I", NONE),
                lambda: rex + b"\x89\x04\x25" + struct.pack("<I", NONE + 0x1000 * r.randrange(3)) if self.wide else b"\xa3" + struct.pack("<I", NONE), lambda: b"\x0f\x0b", lambda: b"\xf4",
                lambda: b"\x88\x04\x25" + struct.pack("<I", CODE) if self.wide else b"\xa2" + struct.pack("<I", CODE)]
        if self.wide:
            rare.append(lambda: b"\x0f\x05")
        return r.choice(rare if r.random() < 0.06 else kinds)()

    def build(self, n):
        jumps = []
        for _ in range(n):
            b = self.one()
            if b.endswith(b"JUMP"):
                jumps.append((len(self.out), len(self.at)))
                b = b[:-4] + b"\0"
            b = b.replace(b"NEXT", b"")
            if b.endswith(b"FUNC"):
                b = b[:-4] + struct.pack("<i", FUNC - (CODE + len(self.out) + 5))
            self.add(b)
        end = len(self.out)
        for at, i in jumps:
            # forward only, so that every program ends
            to = self.rnd.choice((self.at + [end])[i + 1:i + 9])
            self.out = self.out[:at + 1] + bytes([min(to - at - 2, 127) if to - at - 2 < 128 else 0]) + self.out[at + 2:]
        return self.out


def play(seed):
    rnd = random.Random(seed)
    bits = rnd.choice([64, 64, 32])
    uses = [k for k in ("code", "block", "read", "write", "fault", "intr", "cpuid", "ports", "syscall", "invalid", "act", "late") if rnd.random() < 0.45]
    how = rnd.random()
    count = rnd.randrange(1, 30) if how < 0.25 else 0
    p = Program(rnd, bits)
    code = p.build(rnd.randrange(6, 40))
    if count or {"code", "act", "late"} & set(uses):
        # Unicorn loses all flags at a hooked cpuid or syscall when every instruction is hooked as
        # well
        code = code.replace(b"\x0f\xa2", b"\x66\x90").replace(b"\x0f\x05", b"\x66\x90")
    uc = Uc(UC_ARCH_X86, UC_MODE_64 if bits == 64 else UC_MODE_32)
    uc.mem_map(CODE, 0x9000)
    uc.mem_map(DATA, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(STACK, 0x2000)
    uc.mem_write(CODE, code.ljust(0x9000, b"\xf4"))
    uc.mem_write(FUNC, (b"\x48" if bits == 64 else b"") + b"\x83\xc0\x07\xc3")
    uc.mem_write(DATA, bytes(rnd.getrandbits(8) for _ in range(0x200)))
    uc.mem_write(DATA + 0x1F80, bytes(rnd.getrandbits(8) for _ in range(0x80)))
    source = DATA + 0x1FA0 if rnd.random() < 0.2 else DATA
    R = REGS if bits == 64 else E
    for i in range(8):
        uc.reg_write(R[i], rnd.getrandbits(bits) if i not in (4, 6, 7) else {4: STACK + 0x1800, 6: source, 7: DATA + 0x80}[i])
    for i in range(8):
        uc.reg_write(UC_X86_REG_XMM0 + i, rnd.getrandbits(128))
    pc = UC_X86_REG_RIP if bits == 64 else UC_X86_REG_EIP
    heard = []
    ends = CODE + len(code)

    def say(*v):
        heard.append(v)
        if len(heard) > 3000:
            uc.emu_stop()

    def span():
        k = rnd.random()
        if k < 0.6:
            return 1, 0
        base = rnd.choice([CODE, DATA, STACK + 0x1700])
        a = base + rnd.randrange(0x80)
        return a, a + rnd.choice([0, 0, 3, 40, 0x100])

    added = []
    if "code" in uses:
        added.append(uc.hook_add(UC_HOOK_CODE, lambda u, a, n, d: say("code", a, n, u.reg_read(pc), d), 7, *span()))
    if "block" in uses:
        added.append(uc.hook_add(UC_HOOK_BLOCK, lambda u, a, n, d: say("block", a, n), None))
    for k, t in (("read", UC_HOOK_MEM_READ), ("write", UC_HOOK_MEM_WRITE)):
        if k in uses:
            added.append(uc.hook_add(t, lambda u, x, a, n, v, d, k=k: say(k, x == (UC_MEM_READ if k == "read" else UC_MEM_WRITE), a, n, v, u.reg_read(pc)), None, *span()))
    if "fault" in uses:
        brings = rnd.random() < 0.7

        def fault(u, x, a, n, v, d):
            say("fault", x == UC_MEM_READ_UNMAPPED, x == UC_MEM_WRITE_UNMAPPED, a, n, v)
            if brings:
                u.mem_map(a & ~4095, 0x1000)
            return brings

        uc.hook_add(UC_HOOK_MEM_UNMAPPED, fault)
    if "intr" in uses:
        uc.hook_add(UC_HOOK_INTR, lambda u, n, d: say("intr", n, u.reg_read(pc)))
    if "cpuid" in uses or b"\x0f\xa2" in code:
        skip = True

        def cpuid(u, d):
            say("cpuid", u.reg_read(pc))
            if skip:
                u.reg_write(UC_X86_REG_EAX, 1234)
            return skip

        uc.hook_add(UC_HOOK_INSN, cpuid, None, 1, 0, UC_X86_INS_CPUID)
    if "ports" in uses:
        uc.hook_add(UC_HOOK_INSN, lambda u, port, n, d: (say("in", port, n), 0x5a)[1], None, 1, 0, UC_X86_INS_IN)
        uc.hook_add(UC_HOOK_INSN, lambda u, port, n, v, d: say("out", port, n, v), None, 1, 0, UC_X86_INS_OUT)
    if "syscall" in uses and bits == 64:
        uc.hook_add(UC_HOOK_INSN, lambda u, d: say("syscall", u.reg_read(pc)), None, 1, 0, UC_X86_INS_SYSCALL)
    if "invalid" in uses:
        def invalid(u, d):
            say("invalid", u.reg_read(pc))
            u.reg_write(pc, u.reg_read(pc) + 2)
            return True

        uc.hook_add(UC_HOOK_INSN_INVALID, invalid)
    if "act" in uses:
        at = CODE + rnd.choice(p.at)
        what = rnd.choice(["stop", "jump", "reg", "mem", "code"])
        target = CODE + rnd.choice([a for a in p.at + [len(code)] if a > at - CODE] or [len(code)])
        value = rnd.getrandbits(32)
        done = []

        def act(u, a, n, d):
            if done:
                return
            done.append(1)
            say("act", what, a)
            if what == "stop":
                u.emu_stop()
            elif what == "jump":
                u.reg_write(pc, target)
            elif what == "reg":
                u.reg_write(R[2], value)
            elif what == "mem":
                u.mem_write(DATA + value % 0x80, b"\x11\x22\x33")
            elif len(code) - (a + n - CODE) >= 1:
                nxt = next((x for x in p.at if x > a - CODE), None)
                if nxt is not None:
                    u.mem_write(CODE + nxt, b"\x90" * (next((x for x in p.at if x > nxt), len(code)) - nxt))

        uc.hook_add(UC_HOOK_CODE, act, None, at, at)
    late = CODE + rnd.choice(p.at)
    if "late" in uses and added:
        uc.hook_add(UC_HOOK_CODE, lambda u, a, n, d: (say("away", a), u.hook_del(added.pop())) if added else None, None, late, late)
    until = CODE + rnd.choice(p.at[1:] or [0]) if 0.25 < how < 0.45 else ends
    rounds = []
    start = CODE
    for _ in range(rnd.choice([1, 1, 1, 3])):
        try:
            uc.emu_start(start, until, 3000000, count)
            if uc.query(UC_QUERY_TIMEOUT):
                return {"seed": seed, "endless": True}
            rounds.append(["ok"])
        except UcError as e:
            rounds.append([[n for n in dir(sys.modules["unicorn"]) if n.startswith("UC_ERR_") and getattr(sys.modules["unicorn"], n) == e.errno][0]])
        start = uc.reg_read(pc)
        rounds[-1].append(start)
        if rounds[-1][0] != "ok" or not CODE <= start < ends:
            break
    left = [uc.reg_read(r) for r in R] + [uc.reg_read(UC_X86_REG_XMM0 + i) for i in range(8)] + [uc.reg_read(UC_X86_REG_EFLAGS) & 0xcc5]
    memory = bytes(uc.mem_read(DATA, 0x200)).hex() + bytes(uc.mem_read(DATA + 0x1F80, 0x80)).hex() + bytes(uc.mem_read(STACK + 0x1700, 0x200)).hex()
    own = b"\x88\x04\x25" + struct.pack("<I", CODE) in code or b"\xa2" + struct.pack("<I", CODE) in code
    return {"seed": seed, "bits": bits, "own": own, "code": code.hex(), "uses": uses, "count": count, "until": until, "heard": heard, "rounds": rounds, "left": left, "memory": memory}


if __name__ == "__main__":
    first, n = int(sys.argv[1]), int(sys.argv[2])
    for s in range(first, first + n):
        try:
            print(json.dumps(play(s)), flush=True)
        except Exception as e:
            print(json.dumps({"seed": s, "error": f"{type(e).__name__}: {e}"}), flush=True)
