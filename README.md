<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img alt="Pretend" src="docs/images/logo.svg" width="340">
  </picture>
</h1>

Pretend is an emulator built for agentic workflows. It runs Windows and Linux programs, kernel drivers and firmware, keeps every moment, and lets you go back, change it and ask *why* incredibly fast.

| Before | After `pretend clean` |
|:---:|:---:|
| <img alt="Graph of the interpreter that runs the byte code" src="docs/images/before.png" width="330"> | <img alt="The rules as readable C, with names" src="docs/images/after.png" width="470"> |

An [anticheat](docs/examples/anticheat.c) that hides its rules in byte code, opened in IDA. 8,963 instructions of the interpreter became 34 operations, checked against the original and written back into a program that runs.

## 1,520 runs in 0.09 seconds

![A graph in the style of IDA: at each of 16 letters the run forks into 95 variants, and one goes on](docs/images/forks.svg)

A [Windows program](docs/examples/door.c) stops where it checks the first letter of a password. An agent forks the run there, tries all 95 characters, keeps the one that gets through, and forks again. Every small box is a real run. Nothing starts over, because every moment of a run can be visited again, changed and continued.

```python
m = s.at("first main+0x3d")
for i in range(16):
    m = m.each(f"u8:rsp+{0x20 + i}", range(32, 127)).until("main+0x53").where("ecx==eax").only()
```

## Faster than Unicorn, and your Unicorn scripts just run

![Navigation bands of IDA: how far Unicorn is when Pretend has finished the same work](docs/images/race.svg)

```sh
python -m pretend_unicorn your_script.py
```

Same hooks, same names, no changes. Code runs between 1.2 times (plain arithmetic) and 9 times (sorting) as fast, and `python tests/bare/speed.py` measures it on your machine. Pretend has an engine and a JIT of its own, and where Unicorn strays from the hardware, [it follows the hardware](docs/unicorn-compatibility.md#intentional-differences). You also get snapshots by the thousand, AVX-512, and `origin`, `trace` and `try` for raw code. The engine alone is a library for Rust, C and Python.

## Teach it your tricks

A protector that nobody has seen before? Recovered functions are in an SSA form that you change from Python. This pass knows that `x³ - x` is always divisible by 3:

```python
@clean_pass
def never_taken(f):
    for b in f.blocks:
        if b.end == "if" and b.args[0].op in ("eq", "ne"):
            rest, two = b.args[0].args
            if rest.op == "remu" and rest.args[1].const == 3 and two.const == 2:
                b.choose(b.args[0].op == "ne")
```

```diff
  u32 level(u32 a1) {
-     u32 v1 = a1 % 0x640;
-     if ((v1 * v1 - 1) * v1 % 3 != 2) return (a1 & 0xf) * 3 + 1;
-     return a1 ^ 0x5bd1e995;
+     return (a1 & 0xf) * 3 + 1;
  }
```

A mistake does not get far. Rules are proven when they are loaded, passes are compared with the original, and one that is wrong is thrown out together with the input that shows it:

```text
NOT USED: pass too_simple: it changes what the function does: rax is 0x31 instead of 0x1 with rcx = 0x10
```

System calls, instructions, library functions and network peers that are missing are [added the same way](docs/guide.md#rules-teach).

## What is inside

![Pretend as a function in IDA: load, run, then ask, recover or fork](docs/images/engine.svg)

It runs compilers, Node.js, Python, .NET, PowerShell and Git with the same output as a real system.

| | |
|---|---|
| Windows | programs for x86 and x86-64, [kernel drivers](docs/drivers.md) for x86-64 |
| Linux | x86, x86-64, ARM, AArch64, RISC-V, MIPS, PowerPC, s390x |
| Raw code and firmware | all of these, Thumb, Cortex-M, SPARC, 68k, TriCore |

## Get started

You need Rust, a C compiler and Docker, on Windows or Linux.

```sh
cargo build --release -p pretend
docker build -t pretend:local .
target/release/pretend run ./program
```

The second command builds the container that programs run in, without any network. `--here` works without Docker, but then the emulator is the only barrier. Read [SECURITY.md](SECURITY.md) before you open malware, and then the [guide](docs/guide.md).

---

Pretend is young and was so far only tested on one PC, see the [known gaps](docs/guide.md#known-gaps). Reports and pull requests are [welcome](CONTRIBUTING.md). Licensed under the [GPLv3](LICENSE), with these [third-party components](docs/licenses.md). The files it writes are [free to use](docs/licenses.md#files-that-pretend-writes) without conditions.
