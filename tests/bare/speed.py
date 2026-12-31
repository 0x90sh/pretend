"""Compares the speed of Unicorn and Pretend by running the same Python code on both.

    python tests/bare/speed.py [--rounds N]

Both engines take turns for N rounds (default 5) in processes of their own, with three runs per value
and round. The best run counts, which evens out processors with cores of different speed. The
programs are those of crates/bench: register arithmetic, SHA-256, sorting and a bytecode interpreter.
Prints a Markdown table.

Requires `cargo build --release -p pretend-bare` and Unicorn 2.1.4 in the Python that runs the script.
PRETEND_LIB names the library if it is not in target/release.
"""
import argparse
import json
import math
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GUEST = os.path.join(ROOT, "crates", "bench", "guest")
CODE, DATA, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x7FFF0000
PROGRAMS = {"g_mix": 12_000_000, "g_sha": 60_000, "g_sort": 40, "g_vm": 2_500_000}
# loop: add rax, rbx; mov [rsi], rax; dec rcx; jnz loop
LOOP = b"\x48\x01\xd8\x48\x89\x06\x48\xff\xc9\x75\xf5"


def symbols():
    with open(os.path.join(GUEST, "guest.sym")) as f:
        return {name: int(at, 16) for at, name in (line.split() for line in f)}


def image():
    with open(os.path.join(GUEST, "guest.bin"), "rb") as f:
        return f.read()


def best(runs, f, *args):
    times = []
    for _ in range(runs):
        begin = time.perf_counter()
        f(*args)
        times.append(time.perf_counter() - begin)
    return min(times)


def measure(engine, runs):
    if engine == "pretend":
        sys.path.insert(0, os.path.join(ROOT, "python"))
        import pretend_unicorn

        pretend_unicorn.install()
    from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_64, Uc
    from unicorn.unicorn_const import UC_CTL_CONTEXT_CPU, UC_CTL_CONTEXT_MEMORY, UC_CTL_CONTEXT_MODE, UC_CTL_IO_WRITE
    from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP

    def machine():
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.mem_map(CODE, 0x10000)
        uc.mem_map(DATA, 0x4000000)
        uc.mem_map(STACK, 0x10000)
        return uc

    def program(name, n):
        uc = machine()
        uc.mem_write(CODE, guest)
        sp = STACK + 0xF000 - 8
        uc.mem_write(sp, STOP.to_bytes(8, "little"))
        for reg, value in ((UC_X86_REG_RSP, sp), (UC_X86_REG_RDI, n), (UC_X86_REG_RSI, DATA)):
            uc.reg_write(reg, value)
        uc.emu_start(places[name], STOP)

    def loop(uc, count):
        uc.reg_write(UC_X86_REG_RCX, count)
        uc.emu_start(CODE, CODE + len(LOOP))

    def hooked(kind, callback):
        uc = looping()
        uc.hook_add(kind, callback)
        return best(runs, loop, uc, 50_000)

    def looping():
        uc = machine()
        uc.mem_write(CODE, LOOP)
        uc.reg_write(UC_X86_REG_RSI, DATA)
        return uc

    def restore():
        for _ in range(2_000):
            uc.context_restore(state)
            loop(uc, 250)

    def create():
        for _ in range(500):
            machine()

    def read():
        for _ in range(200_000):
            uc.reg_read(UC_X86_REG_RAX)

    guest, places, out = image(), symbols(), {}
    for name, n in PROGRAMS.items():
        out[name] = best(runs, program, name, n)
    out["code"] = hooked(UC_HOOK_CODE, lambda uc, at, size, data: None) / 200_000
    out["code_read"] = hooked(UC_HOOK_CODE, lambda uc, at, size, data: uc.reg_read(UC_X86_REG_RAX)) / 200_000
    out["write"] = hooked(UC_HOOK_MEM_WRITE, lambda uc, kind, at, size, value, data: None) / 50_000
    out["create"] = best(runs, create) / 500
    uc = looping()
    out["read"] = best(runs, read) / 200_000
    uc.ctl(UC_CTL_CONTEXT_MODE, UC_CTL_IO_WRITE, UC_CTL_CONTEXT_CPU | UC_CTL_CONTEXT_MEMORY)
    state = uc.context_save()
    out["restore"] = best(runs, restore) / 2_000
    return out


def instructions():
    """The number of instructions each program executes."""
    sys.path.insert(0, os.path.join(ROOT, "python"))
    from pretend_machine import Machine

    out = {}
    for name, n in PROGRAMS.items():
        m = Machine("x64")
        m.map(CODE, 0x10000, "rx", image())
        m.map(DATA, 0x4000000, "rw")
        m.map(STACK, 0x10000, "rw")
        m.rsp, m.rdi, m.rsi = STACK + 0xF000 - 8, n, DATA
        m.write(m.rsp, STOP.to_bytes(8, "little"))
        m.run(symbols()[name], until=STOP)
        out[name] = m.count
    return out


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--rounds", type=int, default=5, help="rounds per engine, the best run counts")
    a.add_argument("--engine", choices=("unicorn", "pretend"), help=argparse.SUPPRESS)
    a = a.parse_args()
    if a.engine:
        return print(json.dumps(measure(a.engine, 3)))
    rounds = {"unicorn": [], "pretend": []}
    for _ in range(a.rounds):
        for engine, results in rounds.items():
            results.append(json.loads(subprocess.check_output([sys.executable, __file__, "--engine", engine], text=True)))
    theirs, ours = ({key: min(r[key] for r in results) for key in results[0]} for results in rounds.values())
    count = instructions()

    def speed(t):
        return math.exp(sum(math.log(count[p] / t[p]) for p in PROGRAMS) / len(PROGRAMS)) / 1e6

    def micro(t):
        return f"{t * 1e6:.2f} µs" if t < 1e-5 else f"{t * 1e6:.0f} µs"

    print("| | Unicorn | Pretend | |\n|---|---:|---:|---:|")
    print(f"| Compiled code | {speed(theirs):,.0f} M instr/s | {speed(ours):,.0f} M instr/s | {speed(ours) / speed(theirs):.1f}x |")
    for key, text in (
        ("restore", "Restore a snapshot and run 1,000 instructions"),
        ("create", "Create a machine"),
        ("read", "Read a register"),
        ("code_read", "Code hook that reads a register"),
        ("code", "Empty code hook"),
        ("write", "Empty memory hook"),
    ):
        print(f"| {text} | {micro(theirs[key])} | {micro(ours[key])} | {theirs[key] / ours[key]:.1f}x |")
    print("\n" + ", ".join(f"{p}: {count[p] / theirs[p] / 1e6:,.0f} and {count[p] / ours[p] / 1e6:,.0f}" for p in PROGRAMS), file=sys.stderr)


if __name__ == "__main__":
    main()
