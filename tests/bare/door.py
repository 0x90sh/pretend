"""Tests pretend_machine, and pretend_unicorn the way a script for Unicorn uses it."""
import json
import os
import pickle
import struct
import sys
import traceback

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "python"))
from pretend_machine import Bad, Machine, models, processors  # noqa: E402

CODE = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts", "code.json")))
tests = []
test = tests.append


def raises(kind, f, *a, **k):
    try:
        f(*a, **k)
    except kind as e:
        return e
    raise AssertionError(f"{f} did not raise {kind.__name__}")


@test
def machine():
    m = Machine("x64")
    m.map(0x1000, 0x1000, "rx", b"\x48\x8b\x07\x48\x01\xf0\x48\x89\x07\x90")
    m.rdi, m.rsi = 0x5000, 7
    end = m.run(0x1000, until=0x1009)
    assert end.kind == "memory" and end.at == 0x5000 and end.access == "read" and end.len == 8, end
    seen = []
    m.on("no_read | no_write")(lambda m, e: m.map(e.at & ~0xFFF, 0x1000))
    m.on("write", at=(0x5000, 0x5FFF))(lambda m, e: seen.append((e.pc, e.at, e.value, e.data)))
    end = m.run(0x1000, until=0x1009)
    assert end.kind == "address" and m.rax == 7 and seen == [(0x1006, 0x5000, 7, struct.pack("<Q", 7))], (end, seen)
    s = m.snapshot()
    m.rax = 0
    m.write(0x5000, b"\xff" * 8)
    m.restore(s)
    assert m.rax == 7 and m.read(0x5000, 8) == struct.pack("<Q", 7)
    n = Machine.load(m.save())
    assert n.rax == 7 and n.regions() == m.regions()
    raises(Bad, m.map, 1, 0x1000)


@test
def errors_come_out_of_hooks():
    m = Machine("x64")
    m.map(0x1000, 0x1000, "rx", b"\x90\x90\x90")

    @m.on("code")
    def f(m, e):
        raise KeyError(e.at)

    assert raises(KeyError, m.run, 0x1000, until=0x1003).args == (0x1000,)


@test
def events_can_be_kept():
    m = Machine("x64")
    m.map(0x1000, 0x1000, "rx", b"\x48\x89\x07\x48\x89\x47\x08\x90")
    m.map(0x5000, 0x1000, "rw")
    m.rax, m.rdi = 0x1122334455667788, 0x5000
    seen = []
    m.hook("write | code", lambda m, e: seen.append(e))
    m.run(0x1000, until=0x1007)
    [m.run(0x1000, until=0x1007) for _ in range(20)]
    assert [(e.kind, e.at, e.data) for e in seen[:4]] == [("code", 0x1000, b""), ("write", 0x5000, struct.pack("<Q", m.rax)), ("code", 0x1003, b""), ("write", 0x5008, struct.pack("<Q", m.rax))]


@test
def answers_of_hooks():
    m = Machine("x64")
    m.map(0x1000, 0x1000, "rx", b"\xe4\x10\x90")
    for answer in (lambda m, e: 0x77, lambda m, e: setattr(e, "value", 0x77)):
        i = m.hook("port_in", answer)
        assert m.run(0x1000, until=0x1002) == "address" and m.rax == 0x77
        m.unhook(i)
        m.rax = 0
    m.hook("port_in", lambda m, e: "no number")
    raises(ValueError, m.run, 0x1000, until=0x1002)


@test
def wrong_requests_say_why():
    m, arm = Machine("x64"), Machine("arm64")
    m.map(0x1000, 0x1000, "rx", b"\x90\x90\x90")
    for part, kind, f, *args in (
        ("r, w and x", Bad, m.map, 0x5000, 0x1000, "read"), ("on_insn", Bad, m.hook, "insn", print), ("unknown event", Bad, m.hook, "codes", print), ("not a valid place", Bad, m.hook, "code", print, "main"),
        ("not a valid place", Bad, m.hook, "code", print, (1, 2, 3)), ("snapshot()", Bad, m.restore, m.context()), ("context()", Bad, m.set_context, m.snapshot()), ("another processor", Bad, m.restore, arm.snapshot()),
        ("only exist on x86", Bad, arm.msr, 0x10), ("own handlers", Bad, setattr, Machine("tricore"), "deliver", True), ("deliver", Bad, arm.interrupt, 0), ("pretend_hook_word", Bad, arm.hook_insn, "mov", print), ("pretend_hook_insn", Bad, m.hook_insn, (1, 1), print),
        ("no register", AttributeError, getattr, m.reg, "x0"), ("no register", AttributeError, setattr, m, "raxx", 1), ("no register", Bad, m.reg.__getitem__, "x0"), ("bytes", TypeError, m.write, 0x1000, 5),
        ("number 999", Bad, m.read_reg, 999), ("no processor", Bad, models, "z80"),
    ):  # fmt: skip
        assert part in str(raises(kind, f, *args)), (part, raises(kind, f, *args))
    assert not hasattr(m.reg, "x0") and hasattr(m.reg, "rax")
    n = m.hook("code", lambda m, e: m.run(0x1000, until=0x1003))
    assert "100 times" in str(raises(Bad, m.run, 0x1000, until=0x1003))
    m.unhook(n)
    assert m.run(0x1000, until=0x1003) == "address"
    m = Machine("mips")
    m.map(0x1000, 0x1000, "rwx", b"\xac\x88\0\1")
    m.a0 = 0x1800
    assert "write of 4 bytes at 0x1801" in str(m.run(0x1000))


@test
def bare_numbers_are_no_other_register():
    from pretend_unicorn import UC_ARCH_ARM64, UC_ARCH_X86, UC_ERR_ARG, UC_HOOK_INSN, UC_MODE_64, UC_MODE_ARM, Uc, UcError, arm64_const, x86_const

    x86, arm = Uc(UC_ARCH_X86, UC_MODE_64), Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for uc, own in (x86, "UC_X86_REG_"), (arm, "UC_ARM64_REG_"):
        for n in range(1000):
            e = raises(UcError, uc.reg_read, n)
            assert e.errno == UC_ERR_ARG and own in str(e), e
            raises(UcError, uc.reg_write, n, 0)
            raises(UcError, uc.hook_add, UC_HOOK_INSN, print, None, 1, 0, n)
        for n in range(100):
            assert "UC_CPU_" in str(raises(UcError, uc.ctl_set_cpu_model, n))
    assert "UC_ARM64_REG_" in str(raises(UcError, arm.reg_read, x86_const.UC_X86_REG_RAX))
    raises(UcError, x86.ctl_set_cpu_model, arm64_const.UC_CPU_ARM64_A72)
    x86.ctl_set_cpu_model(x86_const.UC_CPU_X86_HASWELL)
    assert x86.ctl_get_cpu_model() == x86_const.UC_CPU_X86_HASWELL


@test
def every_processor_starts():
    for p in processors():
        m = Machine(p)
        m.map(0x1000, 0x1000)
        assert m.reg.keys() and Machine.load(m.save()).processor == p, p


@test
def script_for_unicorn():
    from pretend_unicorn import UC_ARCH_X86, UC_ERR_READ_UNMAPPED, UC_MEM_READ, UC_MODE_64, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError
    from pretend_unicorn import UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_INTR, UC_HOOK_MEM_READ, UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE
    from pretend_unicorn.x86_const import UC_X86_INS_SYSCALL, UC_X86_REG_EAX, UC_X86_REG_GDTR, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RIP, UC_X86_REG_XMM0

    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(0x10000, 0x2000)
    uc.mem_map(0x20000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    # mov rax, [rdi]; inc rax; mov [rdi + 8], rax; int 0x80; syscall; mov rcx, [0x500000]; nop
    code = b"\x48\x8b\x07\x48\xff\xc0\x48\x89\x47\x08\xcd\x80\x0f\x05\x48\x8b\x0c\x25\x00\x00\x50\x00\x90"
    uc.mem_write(0x10000, code)
    uc.mem_write(0x20000, struct.pack("<Q", 41))
    uc.reg_write(UC_X86_REG_RDI, 0x20000)
    heard = []
    uc.hook_add(UC_HOOK_CODE, lambda u, a, n, d: heard.append(("code", a - 0x10000, n, d)), "mine")
    uc.hook_add(UC_HOOK_BLOCK, lambda u, a, n, d: heard.append(("block", a - 0x10000, n)))
    uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, lambda u, t, a, n, v, d: heard.append(("read" if t == UC_MEM_READ else "write", a, n, v)), None, 0x20000, 0x20FFF)
    uc.hook_add(UC_HOOK_INTR, lambda u, n, d: heard.append(("int", n)))
    uc.hook_add(UC_HOOK_INSN, lambda u, d: heard.append(("syscall", u.reg_read(UC_X86_REG_RIP) - 0x10000)), None, 1, 0, UC_X86_INS_SYSCALL)
    e = raises(UcError, uc.emu_start, 0x10000, 0x10000 + len(code))
    assert e.errno == UC_ERR_READ_UNMAPPED and "UC_ERR_READ_UNMAPPED" in str(e)
    want = [
        ("block", 0, 12), ("code", 0, 3, "mine"), ("read", 0x20000, 8, 0), ("code", 3, 3, "mine"), ("code", 6, 4, "mine"), ("write", 0x20008, 8, 42), ("code", 10, 2, "mine"), ("int", 0x80),
        ("block", 12, 2), ("code", 12, 2, "mine"), ("syscall", 12), ("block", 14, 9), ("code", 14, 8, "mine"),
    ]  # fmt: skip
    assert heard == want, heard
    assert uc.reg_read(UC_X86_REG_RIP) == 0x1000E and uc.reg_read(UC_X86_REG_EAX) == 42

    def bring(u, t, a, n, v, d):
        u.mem_map(a & ~0xFFF, 0x1000)
        u.mem_write(a, b"\x07")
        return True

    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, bring)
    uc.emu_start(0x1000E, 0x10000 + len(code))
    assert uc.reg_read(UC_X86_REG_RCX) == 7
    c = pickle.loads(pickle.dumps(uc.context_save()))
    uc.reg_write(UC_X86_REG_RAX, 0)
    uc.reg_write(UC_X86_REG_GDTR, (0, 0x1000, 0x7F, 0))
    uc.reg_write(UC_X86_REG_XMM0, 1 << 127)
    assert uc.reg_read(UC_X86_REG_XMM0) == 1 << 127 and uc.reg_read(UC_X86_REG_GDTR) == (0, 0x1000, 0x7F, 0)
    assert c.reg_read(UC_X86_REG_RAX) == 42
    uc.context_restore(c)
    assert uc.reg_read(UC_X86_REG_RAX) == 42 and uc.reg_read(UC_X86_REG_XMM0) == 0


def with_handlers(name):
    """A machine with the kernel of handlers.S, which handles its exceptions, and its symbols."""
    b = CODE["handlers"][name]
    m = Machine(name)
    m.map(0x100000, 0x10000, "rwx", bytes.fromhex(b["code"]))
    m.map(0x200000, 0x200000, "rw")
    m.deliver = True
    return m, b["at"]


@test
def handlers_of_arm64():
    m, at = with_handlers("arm64")
    # 2 MB pages: code for user mode, data for the kernel, then nothing
    m.write(0x3f0000, struct.pack("<Q", 0x3f1003))
    m.write(0x3f1000, struct.pack("<QQ", 0x4C1, 0x200401))
    m.ttbr0_el1, m.tcr_el1, m.sctlr_el1 = 0x3f0000, 25 | 5 << 32, m.sctlr_el1 | 1
    assert m.run(at["start"], until=at["wait"]).kind == "address"
    u = at["user"]
    log = list(struct.iter_unpack("<4Q", m.read(0x200000, 6 * 32)))
    assert [x[:2] for x in log] == [(0x56000007, u + 4), (0xF2000009, u + 4), (0x2000000, u + 8), (0x2000000, u + 12), (0x92000046, u + 20), (0x56000063, u + 28)], [hex(v) for x in log for v in x]
    assert log[4][2] == 0x500000 and not any(x[3] for x in log)
    assert m.interrupt(0) and m.run().kind == "halt"
    assert m.x21 == 0x77 and m.elr_el1 == at["wait"] and m.pstate & 0x3CF == 0x3C5
    assert not m.interrupt(0)


@test
def handlers_of_riscv():
    for name, n in ("riscv64", 8), ("riscv32", 4):
        m, at = with_handlers(name)
        u, kind = at["user"], "<4Q" if n == 8 else "<4I"
        if n == 8:
            m.write(0x3f0000, struct.pack("<Q", 0x3f1 << 10 | 1))
            m.write(0x3f1000, struct.pack("<Q", 0xDF))
            m.satp = 8 << 60 | 0x3f0
        else:
            m.write(0x3f0000, struct.pack("<I", 0xDF))
            m.satp = 1 << 31 | 0x3f0
        assert m.run(at["start"], until=at["wait"]).kind == "address"
        log = list(struct.iter_unpack(kind, m.read(0x200000, 5 * 4 * n)))
        assert [x[:3] for x in log] == [(8, u, 0), (3, u + 4, u + 4), (2, u + 6, 0xFFFFFFFF), (2, u + 10, 0x30501073), (15, u + 18, 0x500000)], [hex(v) for x in log for v in x]
        assert not m.interrupt(11) and m.interrupt(7) and m.run().kind == "halt"
        assert m.mcause == 1 << 8 * n - 1 | 7 and m.mepc == at["wait"], (hex(m.mcause), hex(m.mepc))


@test
def handlers_of_mips():
    for name in "mips", "mips64":
        m, at = with_handlers(name)
        assert m.run(at["start"], until=at["wait"]).kind == "address"
        u = at["user"]
        log = [(c & 0x8000007C, *x) for c, *x in struct.iter_unpack(">4I", m.read(0x200000, 6 * 16))]
        assert [x[:2] for x in log] == [(8 << 2, u), (9 << 2, u + 4), (10 << 2, u + 8), (11 << 2, u + 12), (1 << 31 | 3 << 2, u + 20), (12 << 2, u + 32)], [hex(v) for x in log for v in x]
        assert log[4][2] == 0x500000 and all(x[3] & 0x1F == 0x13 for x in log)
        assert not m.interrupt(4) and m.interrupt(5) and m.run().kind == "halt"
        assert m.s5 == 0x77 and m.epc & 0xFFFFFFFF == at["wait"]


@test
def handlers_of_ppc():
    for name in "ppc", "ppc64":
        m, at = with_handlers(name)
        one = m.read(at["table"], 0x100)
        m.map(0, 0x1000, "rwx", one * 16)
        if name == "ppc64":
            m.write(0x3f0000, struct.pack(">2Q", 1 << 63, 0x3f1000))
            for a, v in (0x3f1050, 1 << 61 | 0x3f2000 | 5 << 5 | 5), (0x3f2000, 1 << 63 | 0x3f3009), (0x3f3000, 1 << 63 | 0x3f4009), (0x3f4000, 3 << 62 | 7):
                m.write(a, struct.pack(">Q", v))
        assert m.run(at["start"], until=at["user"]).kind == "address"
        m = Machine.load(m.save())
        m.deliver = True
        assert m.run(until=at["wait"]).kind == "address"
        u = at["user"]
        log = list(struct.iter_unpack(">4I", m.read(0x200000, 5 * 16)))
        assert [x[:3] for x in log] == [(0xC00, u + 4, 0xC030), (0x700, u + 4, 0x2C030), (0x700, u + 8, 0x8C030), (0x700, u + 12, 0x4C030), (0x300, u + 20, 0xC030)], [hex(v) for x in log for v in x]
        assert log[4][3] == 0x500000
        assert not m.interrupt(3) and m.interrupt(0) and m.run(count=40).kind == "count"
        assert m.r21 == 0x77 and m.pc == at["wait"]


@test
def handlers_of_arm():
    m, at = with_handlers("arm")
    m.write(0x3f0000, struct.pack("<4I", *(i << 20 | 0xC02 for i in range(4))))
    m.ttbr0, m.dacr, m.sctlr = 0x3f0000, 1, m.sctlr | 1
    assert m.run(at["start"], until=at["wait"]).kind == "address"
    u = at["user"]
    log = struct.unpack("<19I", m.read(0x200000, 76))
    assert log == (2, 0x10, 0x93, u + 4, 3, 0x10, 0x197, u + 8, 2, 1, 0x10, 0x9B, u + 12, 4, 0x10, 0x197, u + 24, 0x805, 0x500000), [hex(v) for v in log]
    assert m.interrupt(0) and m.run(count=10).kind == "count"
    assert m.r9 == 0x77 and m.pc == at["wait"] and m.cpsr & 31 == 16


@test
def handlers_of_a_cortex_m():
    m, at = with_handlers("cortex-m")
    m.vtor, m.sp = at["table"], 0x300000
    assert m.run(at["start"], until=at["wait"]).kind == "address"
    u = at["user"]
    log = struct.unpack("<8I", m.read(0x200000, 32))
    process = log[0]
    assert log == (process, 0xFFFFFFFD, 11, u + 2, process, u + 4, 3, 0xFFFFFFFD), [hex(v) for v in log]
    assert m.r1 == 0x22 and m.ipsr == 0 and m.control == 3 and m.sp == process + 32 and m.msp == 0x300000
    before = m.xpsr
    assert m.interrupt(15) and m.ipsr == 15 and not m.interrupt(16)
    assert m.run(count=10).kind == "count"
    assert (m.pc, m.ipsr, m.sp, m.xpsr) == (at["wait"], 0, process + 32, before) and m.r5 == 0x77


@test
def reads_over_the_end_of_memory():
    from pretend_unicorn import UC_ARCH_X86, UC_HOOK_MEM_UNMAPPED, UC_MODE_64, Uc
    from pretend_unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RSI

    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(0x10000, 0x1000)
    uc.mem_map(0x20000, 0x1000)
    uc.mem_write(0x10000, b"\x48\x8b\x06\x48\x89\x46\x01")
    uc.mem_write(0x20FFC, b"\x01\x02\x03\x04")
    uc.reg_write(UC_X86_REG_RSI, 0x20FFC)
    asked = []
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, lambda u, t, a, n, v, d: (asked.append(a), u.mem_map(a & ~0xFFF, 0x1000), True)[2])
    uc.emu_start(0x10000, 0x10007)
    assert asked == [0x21000] and uc.reg_read(UC_X86_REG_RAX) == 0x04030201, (asked, hex(uc.reg_read(UC_X86_REG_RAX)))
    assert uc.mem_read(0x20FFD, 8) == b"\x01\x02\x03\x04\0\0\0\0"


if __name__ == "__main__":
    bad = 0
    for t in tests:
        try:
            t()
            print("ok", t.__name__)
        except Exception:
            bad += 1
            print("FAILED", t.__name__)
            traceback.print_exc()
    sys.exit(bool(bad))
