# Unicorn Compatibility

[Unicorn](https://www.unicorn-engine.org) is a widely used library for emulating raw machine code. Pretend implements its Python interface on top of its own engine, so existing scripts run unmodified:

```
python -m pretend_unicorn script.py [arguments]
```

Alternatively, change the imports:

```python
from pretend_unicorn import *               # from unicorn import *
from pretend_unicorn.x86_const import *     # from unicorn.x86_const import *
```

Use the names of registers and constants instead of their numeric values. The values differ, and a script that passes a bare number gets an error rather than a different register.

New code is shorter with `pretend_machine`:

```python
from pretend_machine import Machine

m = Machine("x64")
m.map(0x1000, 0x1000, "rx", b"\x48\xff\xc0")     # inc rax
m.rax = 41
m.run(0x1000, until=0x1003)
print(m.rax)                                    # 42
```

## Beyond the Unicorn interface

- Snapshots are nearly free, and thousands of them share their memory.
- `pretend open code.bin --raw --arch arm64` makes raw code available to all commands: `origin`, `try`, `trace`, `calls`.
- With `m.deliver = True` exceptions reach the handlers of the guest, and `m.interrupt(n)` raises interrupts (all processors except TriCore).
- AVX2, BMI and FMA are supported. The processor model `alderlake-avx512` (`UC_CPU_X86_ALDERLAKE_AVX512`) adds AVX-512 with `zmm0` to `zmm31` and `k0` to `k7`. Other models treat these instructions as invalid.
- Cortex-M includes the interrupt controller, SysTick and the cycle counter.
- Hardware breakpoints of x86 work.
- Missing instructions can be implemented in Python.

## Intentional differences

Where Unicorn 2.1.4 deviates from the architecture, Pretend follows the hardware. The cases most likely to affect a script:

| Situation | Unicorn 2.1.4 | Pretend |
|---|---|---|
| Flags read inside a hook | stale after a fault, lost after `cpuid` and `syscall` with a code hook | current |
| Code modified by a hook | the old code runs until the end of the block | takes effect immediately |
| An instruction that writes to its own page | starts twice | runs once |
| Access that crosses the end of mapped memory | partially executed | faults without side effects |
| Memory hook with a range | only the first byte of an access is compared | the whole access |
| Invalid instruction in a block hook | reported length 0xF1F1F1F1 | the actual length |
| Signaling NaN with `fld` | not quieted | quieted |
| `rep movsb` and similar | the code hook runs once per iteration | once per instruction |
| AArch64 `LDSMIN`, `LDSMAX` below 64 bit | wrong result | correct |
| Thumb instructions skipped by an IT block | not counted | counted |
| AArch64 page tables | 32 bit format until `SCR_EL3.RW` is set | 64 bit format |
| ARM `SCTLR.WXN` with short descriptors | ignored | enforced |
| PowerPC `lmw`, `lswi`, `dcbz`, s390x `mvc`, `xc` | no memory hooks | hooks run |
| PowerPC 32 bit, guarded or unreadable pages | executable | not executable |
| MIPS, misaligned access | the program counter becomes 0 | reports the instruction |
| 68k `moveq #0` as the last instruction | zero flag missing | set |
| TriCore system calls | silently ignored | reported |

## Not supported

- The binary interface of `unicorn.h`. C programs use `crates/bare/include/pretend.h`.
- x86: segment limits on ordinary accesses, I/O breakpoints, XOP, FMA4, the AVX-512 extensions of Xeon Phi (ER, PF, 4FMAPS, 4VNNIW).
- ARM: SVE, SME, MTE, MOPS, stage 2 translation, MVE, the Cortex-M memory protection unit.
- PowerPC: transactional memory, most of ISA 3.1, hypervisor guests, address translation of e200, e5500 and e6500.
- MIPS: segmentation control and EVA, 1 KB pages, the hardware page table walker.
- s390x: hexadecimal and decimal floating point, crypto, access registers, storage keys, I/O interruptions.
- SPARC V9 address translation, and the memory management unit of the 68030.

Unsupported instructions stop the run and are reported.
