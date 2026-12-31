"""Compiles the C and assembly files of this folder into code.json.

Only needed after a change to them.

    bash tools/w.sh run python3 tests/bare/scripts/build.py

Requires clang, LLVM 18 and the lld that comes with Rust.
"""
import json
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TARGETS = {
    "x64": "x86_64-linux-gnu", "x86": "i686-linux-gnu", "arm": "armv7a-linux-gnueabi -marm -mfloat-abi=soft", "thumb": "thumbv7m-none-eabi", "armbe": "armebv6-linux-gnueabi -marm -mfloat-abi=soft",
    "arm64": "aarch64-linux-gnu", "mips": "mips-linux-gnu -mno-abicalls -fno-pic", "mipsel": "mipsel-linux-gnu -mno-abicalls -fno-pic", "mips64": "mips64-linux-gnuabi64 -mips3 -mno-abicalls -fno-pic",
    "ppc": "powerpc-linux-gnu", "ppc64": "powerpc64-linux-gnu -mabi=elfv2", "riscv32": "riscv32-linux-gnu -march=rv32imac -mabi=ilp32", "riscv64": "riscv64-linux-gnu -march=rv64imac -mabi=lp64",
    "sparc": "sparc-linux-gnu -mcpu=v8 -DSMALL", "sparc64": "sparc64-linux-gnu", "s390x": "s390x-linux-gnu -march=z10",
}
FLAGS = "-ffreestanding -fno-builtin -fno-asynchronous-unwind-tables -fno-stack-protector -nostdlib -fno-vectorize -fno-slp-vectorize".split()


def run(*a):
    p = subprocess.run(a, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    return p.stdout


LLD = run("rustc", "--print", "sysroot").strip() + "/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"

out = {}
with tempfile.TemporaryDirectory() as d:
    o, b = os.path.join(d, "o"), os.path.join(d, "b")
    for name, target in TARGETS.items():
        run("clang", "--target=" + target.split()[0], *target.split()[1:], *FLAGS, "-Os", "-c", os.path.join(HERE, "code.c"), "-o", o)
        if ".text'" in run("llvm-readelf-18", "-r", "-W", o):
            run(LLD, "-flavor", "gnu", "-Ttext=0x100000", "-e", "0", o, "-o", b)
            o = b + "2"
            os.rename(b, o)
        run("llvm-objcopy-18", "-O", "binary", "-j", ".text", o, b)
        at = {n: int(a, 16) & 0xfffff for a, _, n in (x.split() for x in run("llvm-nm-18", o).splitlines() if " T " in x)}
        out[name] = {"code": open(b, "rb").read().hex(), "at": at}
    script = os.path.join(d, "ld")
    open(script, "w").write("""SECTIONS { /DISCARD/ : { *(.ARM.*) } . = 0x08000000; .text : { *(.vectors) *(.text*) *(.rodata*) } data_from = ALIGN(4);
        .data 0x20000000 : AT(data_from) { data_to = .; *(.data*) . = ALIGN(4); data_end = .; } .bss : { *(.bss*) . = ALIGN(4); bss_end = .; } stack_top = 0x20000c00; }""")
    run("clang", "--target=thumbv7m-none-eabi", *FLAGS, "-Os", "-c", os.path.join(HERE, "firmware.c"), "-o", o)
    run(LLD, "-flavor", "gnu", "-T", script, o, "-o", o + ".elf")
    run("llvm-objcopy-18", "-O", "binary", o + ".elf", b)
    out["firmware"] = open(b, "rb").read().hex()
    out["handlers"] = {}
    for name, target in {
        "arm64": "aarch64-none-elf", "arm": "armv7a-none-eabi -marm", "cortex-m": "thumbv7m-none-eabi",
        "riscv64": "riscv64-none-elf -march=rv64gc", "riscv32": "riscv32-none-elf -march=rv32gc", "mips": "mips-none-elf -mips32r2", "mips64": "mips64-none-elf -mips64r2",
        "ppc": "powerpc-none-elf", "ppc64": "powerpc64-none-elf -mabi=elfv2",
    }.items():
        run("clang", "--target=" + target.split()[0], *target.split()[1:], "-c", os.path.join(HERE, "handlers.S"), "-o", o)
        run(LLD, "-flavor", "gnu", "--image-base=0x100000", "-Ttext=0x100000", "-e", "start", o, "-o", o + ".elf")
        run("llvm-objcopy-18", "-O", "binary", "-j", ".text", o + ".elf", b)
        at = {n: int(a, 16) for a, _, n in (x.split() for x in run("llvm-nm-18", o + ".elf").splitlines()) if n in ("start", "user", "wait", "table")}
        out["handlers"][name] = {"code": open(b, "rb").read().hex(), "at": at}
json.dump(out, open(os.path.join(HERE, "code.json"), "w"), indent=1)
print({n: len(v if isinstance(v, str) else v["code"]) // 2 for n, v in out.items() if n != "handlers"})
