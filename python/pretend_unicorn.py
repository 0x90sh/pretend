"""Runs scripts written for Unicorn with the engine of Pretend.

Scripts run unmodified:

    python -m pretend_unicorn script.py [arguments]

Alternatively, change the imports:

    from pretend_unicorn import *                   # from unicorn import *
    from pretend_unicorn.x86_const import *         # from unicorn.x86_const import *

This module was written from the observed behavior of the public interface. Constants have the names
of Unicorn but different values, so a script that passes 35 instead of UC_X86_REG_RAX gets an error.

Intentional differences are listed in `docs/unicorn-compatibility.md`.
"""

import sys

if __name__ == "__main__":
    import pretend_unicorn

    sys.exit(pretend_unicorn._main())

import ctypes
import itertools
import types
import weakref

import pretend_machine as _rm
from pretend_machine import Bad, Event, Machine, lib

__version__ = "2.1.4"
_U64 = (1 << 64) - 1

_const = {}


def _names(prefix, names, start=0, step=lambda i: i):
    for i, n in enumerate(names.split()):
        _const[f"UC_{prefix}{n}"] = step(i + start)


_const.update(UC_API_MAJOR=2, UC_API_MINOR=1, UC_API_PATCH=4, UC_API_EXTRA=255, UC_VERSION_MAJOR=2, UC_VERSION_MINOR=1, UC_VERSION_PATCH=4, UC_VERSION_EXTRA=255)
_const.update(UC_SECOND_SCALE=1000000, UC_MILISECOND_SCALE=1000)
_names("ARCH_", "ARM ARM64 MIPS X86 PPC SPARC M68K RISCV S390X TRICORE MAX", 1)
_names("ERR_", "OK NOMEM ARCH HANDLE MODE VERSION READ_UNMAPPED WRITE_UNMAPPED FETCH_UNMAPPED HOOK INSN_INVALID MAP WRITE_PROT READ_PROT FETCH_PROT ARG "
       "READ_UNALIGNED WRITE_UNALIGNED FETCH_UNALIGNED HOOK_EXIST RESOURCE EXCEPTION OVERFLOW")
_names("MEM_", "READ WRITE FETCH READ_UNMAPPED WRITE_UNMAPPED FETCH_UNMAPPED WRITE_PROT READ_PROT FETCH_PROT READ_AFTER", 16)
_names("HOOK_", "INTR INSN CODE BLOCK MEM_READ_UNMAPPED MEM_WRITE_UNMAPPED MEM_FETCH_UNMAPPED MEM_READ_PROT MEM_WRITE_PROT MEM_FETCH_PROT MEM_READ MEM_WRITE "
       "MEM_FETCH MEM_READ_AFTER INSN_INVALID EDGE_GENERATED TCG_OPCODE TLB_FILL", 0, lambda i: 1 << i)
for _n, _p in {"MEM_UNMAPPED": "MEM_READ_UNMAPPED MEM_WRITE_UNMAPPED MEM_FETCH_UNMAPPED", "MEM_PROT": "MEM_READ_PROT MEM_WRITE_PROT MEM_FETCH_PROT",
               "MEM_READ_INVALID": "MEM_READ_UNMAPPED MEM_READ_PROT", "MEM_WRITE_INVALID": "MEM_WRITE_UNMAPPED MEM_WRITE_PROT",
               "MEM_FETCH_INVALID": "MEM_FETCH_UNMAPPED MEM_FETCH_PROT", "MEM_VALID": "MEM_READ MEM_WRITE MEM_FETCH"}.items():
    _const["UC_HOOK_" + _n] = sum(_const["UC_HOOK_" + x] for x in _p.split())
_const["UC_HOOK_MEM_INVALID"] = _const["UC_HOOK_MEM_UNMAPPED"] | _const["UC_HOOK_MEM_PROT"]
_names("QUERY_", "MODE PAGE_SIZE ARCH TIMEOUT", 1)
_names("CTL_", "UC_MODE UC_PAGE_SIZE UC_ARCH UC_TIMEOUT UC_USE_EXITS UC_EXITS_CNT UC_EXITS CPU_MODEL TB_REQUEST_CACHE TB_REMOVE_CACHE TB_FLUSH TLB_FLUSH TLB_TYPE "
       "TCG_BUFFER_SIZE CONTEXT_MODE")
_const.update(UC_CTL_IO_NONE=0, UC_CTL_IO_WRITE=1, UC_CTL_IO_READ=2, UC_CTL_IO_READ_WRITE=3, UC_CTL_CONTEXT_CPU=1, UC_CTL_CONTEXT_MEMORY=2, UC_TLB_CPU=0, UC_TLB_VIRTUAL=1)
_const.update(UC_PROT_NONE=0, UC_PROT_READ=1, UC_PROT_WRITE=2, UC_PROT_EXEC=4, UC_PROT_ALL=7, UC_TCG_OP_SUB=0, UC_TCG_OP_FLAG_CMP=1, UC_TCG_OP_FLAG_DIRECT=2)
_const.update(UC_MODE_LITTLE_ENDIAN=0, UC_MODE_BIG_ENDIAN=1 << 30, UC_MODE_ARM=0, UC_MODE_THUMB=1 << 4, UC_MODE_MCLASS=1 << 5, UC_MODE_V8=1 << 6, UC_MODE_ARMBE8=1 << 10,
              UC_MODE_ARM926=1 << 7, UC_MODE_ARM946=1 << 8, UC_MODE_ARM1176=1 << 9, UC_MODE_MICRO=1 << 4, UC_MODE_MIPS3=1 << 5, UC_MODE_MIPS32R6=1 << 6, UC_MODE_MIPS32=1 << 2,
              UC_MODE_MIPS64=1 << 3, UC_MODE_16=1 << 1, UC_MODE_32=1 << 2, UC_MODE_64=1 << 3, UC_MODE_PPC32=1 << 2, UC_MODE_PPC64=1 << 3, UC_MODE_QPX=1 << 4, UC_MODE_SPARC32=1 << 2,
              UC_MODE_SPARC64=1 << 3, UC_MODE_V9=1 << 4, UC_MODE_RISCV32=1 << 2, UC_MODE_RISCV64=1 << 3)
globals().update(_const)

_WORDS = {
    "OK": "No error", "NOMEM": "Memory not mapped, or not enough of it", "ARCH": "Architecture not supported", "HANDLE": "Unknown handle", "MODE": "Mode not supported by this architecture",
    "VERSION": "Version mismatch", "READ_UNMAPPED": "Invalid memory read", "WRITE_UNMAPPED": "Invalid memory write",
    "FETCH_UNMAPPED": "Invalid memory fetch", "HOOK": "Unknown kind of hook", "INSN_INVALID": "Invalid instruction", "MAP": "Invalid memory mapping",
    "WRITE_PROT": "Memory is not writable", "READ_PROT": "Memory is not readable", "FETCH_PROT": "Memory is not executable", "ARG": "Invalid argument",
    "READ_UNALIGNED": "Misaligned read", "WRITE_UNALIGNED": "Misaligned write", "FETCH_UNALIGNED": "Misaligned instruction address", "HOOK_EXIST": "Hook already exists",
    "RESOURCE": "Not enough resources", "EXCEPTION": "Unhandled CPU exception", "OVERFLOW": "Buffer is too small",
}
_ERRORS = {_const["UC_ERR_" + n]: f"{w} (UC_ERR_{n})" for n, w in _WORDS.items()}


class UcError(Exception):
    def __init__(self, errno, more=None):
        super().__init__(errno)
        self.errno, self.more = errno, more

    def __str__(self):
        return _ERRORS.get(self.errno, f"error {self.errno}") + (f": {self.more}" if self.more else "")


def uc_version():
    return UC_API_MAJOR, UC_API_MINOR, UC_API_MAJOR << 24 | UC_API_MINOR << 16 | UC_API_PATCH << 8 | UC_API_EXTRA


def version_bind():
    return UC_API_MAJOR, UC_API_MINOR, UC_API_MAJOR << 8 | UC_API_MINOR


def debug():
    return "pretend-" + lib.version().decode()


_ENGINE = {UC_ARCH_ARM: "arm", UC_ARCH_ARM64: "arm64", UC_ARCH_MIPS: "mips", UC_ARCH_X86: "x64", UC_ARCH_PPC: "ppc", UC_ARCH_SPARC: "sparc", UC_ARCH_M68K: "m68k", UC_ARCH_RISCV: "riscv64",
           UC_ARCH_S390X: "s390x", UC_ARCH_TRICORE: "tricore"}


def _processor(arch, mode):
    """Name of the engine's processor for an architecture and mode of Unicorn."""
    if arch not in _ENGINE:
        raise UcError(UC_ERR_ARCH)
    big, m = mode & UC_MODE_BIG_ENDIAN, mode & ~UC_MODE_BIG_ENDIAN
    wide, narrow = m & 8, m & 4
    name = None
    if arch == UC_ARCH_X86:
        name = {UC_MODE_16: "x16", UC_MODE_32: "x86", UC_MODE_64: "x64"}.get(m)
        name = None if big else name
    elif arch == UC_ARCH_ARM64:
        name = "arm64be" if big else "arm64"
    elif arch == UC_ARCH_ARM:
        # without BE8 the code is big-endian as well
        name = "cortexm" if m & UC_MODE_MCLASS else "armbe" if m & UC_MODE_ARMBE8 else "armbe32" if big else "arm"
    elif arch == UC_ARCH_MIPS:
        name = "mips" + ("64" if wide else "") + ("" if big else "el")
    elif arch == UC_ARCH_PPC and (wide or narrow):
        name = "ppc" + ("64" if wide else "") + ("" if big else "el")
    elif arch == UC_ARCH_SPARC and (wide or narrow) and big:
        name = "sparc" + ("64" if wide else "")
    elif arch == UC_ARCH_M68K and big:
        name = "m68k"
    elif arch == UC_ARCH_RISCV and (wide or narrow):
        name = "riscv64" if wide else "riscv32"
    elif arch == UC_ARCH_S390X and big:
        name = "s390x"
    elif arch == UC_ARCH_TRICORE:
        name = "tricore"
    if name is None:
        raise UcError(UC_ERR_MODE)
    if name not in _rm.processors():
        raise UcError(UC_ERR_ARCH)
    return name


def uc_arch_supported(arch):
    return arch in _ENGINE and _ENGINE[arch] in _rm.processors()


_n = lambda fmt, *r: [fmt.format(i) for i in range(*r)]
_OTHER = {
    # Unicorn's name: the engine's name, or None for a register that reads as zero
    "X86": {"cr1": None, "fcs": None, "fds": None, "msr": None, "gdtr": None, "idtr": None, "dr4": "dr6", "dr5": "dr7"},
    "RISCV": {**{f"hpmcounter{i}{h}": None for i in range(3, 32) for h in ("", "h")}, **{n: None for n in "cycleh timeh instreth mcycle mcycleh minstret minstreth ustatus uie utvec uscratch uepc "
              "ucause utval uip mstatush mucounteren mscounteren mhcounteren mbadaddr hstatus hedeleg hideleg hie htvec htval hip htinst hgatp htimedelta htimedeltah hcounteren sedeleg sideleg".split()},
              "sbadaddr": "stval", "sptbr": "satp"},
    "ARM": {"esr": None, "cp_reg": None},
    "ARM64": {n: None for n in "elr_el0 esr_el0 far_el0 vbar_el0 sp_el3 cp_reg".split()},
    "MIPS": {n: None for n in [f"cc{i}" for i in range(8)] + "dspcarry dspccond dspefi dspoutflag dspoutflag16_19 dspoutflag20 dspoutflag21 dspoutflag22 dspoutflag23 dsppos dspscount mpl0 mpl1 mpl2 "
             "p0 p1 p2".split()},
}
_PREFIX = {"ARM": UC_ARCH_ARM, "ARM64": UC_ARCH_ARM64, "MIPS": UC_ARCH_MIPS, "X86": UC_ARCH_X86, "PPC": UC_ARCH_PPC, "SPARC": UC_ARCH_SPARC, "M68K": UC_ARCH_M68K, "RISCV": UC_ARCH_RISCV,
           "S390X": UC_ARCH_S390X, "TRICORE": UC_ARCH_TRICORE}
# every processor has its own range of numbers, far from those of Unicorn, so that a mix-up is
# noticed
_BASE, _INSN_BASE, _MODEL_BASE = 1000, 2_000_000, 3_000_000


def _not_ours(n, what, example):
    return UcError(UC_ERR_ARG, f"{n} is not a {what} of this processor. The constants have other values than in Unicorn, use names such as {example}")


class _Names:
    """The registers and constants of one processor."""

    def __init__(self, prefix):
        arch = _PREFIX[prefix]
        self.prefix, self.arch = prefix, arch
        engine = Machine(_ENGINE[arch]).reg.keys() if uc_arch_supported(arch) else []
        self.engine = {n: n for n in engine} | _OTHER.get(prefix, {})
        self.numbers = {n: arch * _BASE + 1 + i for i, n in enumerate(self.engine)}
        self.names = {v: k for k, v in self.numbers.items()}

    def constants(self):
        p = f"UC_{self.prefix}_"
        c = {f"{p}REG_{n.upper()}": v for n, v in self.numbers.items()}
        c[p + "REG_INVALID"], c[p + "REG_ENDING"] = 0, self.arch * _BASE + len(self.numbers) + 1
        for i, n in enumerate(_INSNS.get(self.prefix, "").split()):
            c[f"{p}INS_{n}"] = _insn_base(self.arch) + i
        for kind, processor in _MODELS[self.prefix].items():
            c.update({f"UC_CPU_{kind}_{n}": _model_base(kind) + i for i, n in enumerate(_models(processor) + ["ENDING"])})
        return c


_USUAL = {"X86": "HASWELL", "ARM64": "A72", "MIPS": "74KF R4000", "PPC": "7457A_V1_2 POWER10_V1_0", "SPARC": "LEON3 SUN_ULTRASPARC_IV", "M68K": "CFV4E",
          "RISCV": "SIFIVE_U34 SIFIVE_U54", "S390X": "QEMU", "TRICORE": "TC27X"}
_INSNS = {"X86": "IN OUT SYSCALL SYSENTER CPUID INVALID ENDING", "ARM64": "MRS MSR SYS SYSL INVALID ENDING"}
_MODELS = {"ARM": {"ARM": "arm"}, "ARM64": {"ARM64": "arm64"}, "M68K": {"M68K": "m68k"}, "MIPS": {"MIPS32": "mips", "MIPS64": "mips64"}, "PPC": {"PPC32": "ppc", "PPC64": "ppc64"},
           "RISCV": {"RISCV32": "riscv32", "RISCV64": "riscv64"}, "S390X": {"S390X": "s390x"}, "SPARC": {"SPARC32": "sparc", "SPARC64": "sparc64"}, "TRICORE": {"TRICORE": "tricore"}, "X86": {"X86": "x64"}}


def _insn_base(arch):
    return _INSN_BASE + arch * _BASE


def _model_base(kind):
    return _MODEL_BASE + _BASE * [k for v in _MODELS.values() for k in v].index(kind)


def _models(processor):
    return [n.upper().replace("-", "_") for n in _rm.models(processor)]


_known = {}
_insns = {_insn_base(UC_ARCH_X86) + i: n.lower() for i, n in enumerate(_INSNS["X86"].split())}


def _insn_number(name):
    name = name.lower()
    n = next((k for k, v in _insns.items() if v == name), None)
    if n is None:
        n = max(_insns) + 1
        _insns[n] = name
    return n


def _registers(prefix):
    if prefix not in _known:
        _known[prefix] = _Names(prefix)
    return _known[prefix]


def _of(arch):
    return _registers(next(p for p, a in _PREFIX.items() if a == arch))


class uc_tb(ctypes.Structure):
    _fields_ = [("pc", ctypes.c_uint64), ("icount", ctypes.c_uint16), ("size", ctypes.c_uint16)]

    def __iter__(self):
        return iter((self.pc, self.icount, self.size))


TBStruct = uc_tb


class uc_tlb_entry:
    """Filled in by a hook for UC_HOOK_TLB_FILL."""

    def __init__(self, paddr, perms):
        self.paddr, self.perms = paddr, perms


class _X86Msr(int):
    pass


_CODE, _BLOCK, _READ, _WRITE, _LOADED = (_rm.KINDS[k] for k in "code block read write loaded".split())
_FAULTS = {
    _rm.KINDS["no_read"]: (UC_HOOK_MEM_READ_UNMAPPED, UC_MEM_READ_UNMAPPED), _rm.KINDS["no_write"]: (UC_HOOK_MEM_WRITE_UNMAPPED, UC_MEM_WRITE_UNMAPPED),
    _rm.KINDS["no_run"]: (UC_HOOK_MEM_FETCH_UNMAPPED, UC_MEM_FETCH_UNMAPPED), _rm.KINDS["not_read"]: (UC_HOOK_MEM_READ_PROT, UC_MEM_READ_PROT),
    _rm.KINDS["not_write"]: (UC_HOOK_MEM_WRITE_PROT, UC_MEM_WRITE_PROT), _rm.KINDS["not_run"]: (UC_HOOK_MEM_FETCH_PROT, UC_MEM_FETCH_PROT),
}
_PAGES = {"arm": 1024, "armbe": 1024, "armbe32": 1024, "cortexm": 1024, "arm64": 1024, "arm64be": 1024, "sparc64": 8192, "tricore": 16384}
_ALWAYS = sum(_rm.KINDS[k] for k in "syscall port_in port_out interrupt invalid".split()) | sum(_FAULTS)
_NO_READ, _NO_WRITE, _NO_RUN, _NOT_READ, _NOT_WRITE, _NOT_RUN = (_rm.KINDS[k] for k in "no_read no_write no_run not_read not_write not_run".split())
_ASKED = [UC_HOOK_INTR, UC_HOOK_INSN_INVALID, UC_HOOK_INSN] + [h for h, _ in _FAULTS.values()]
_BECAUSE = {_const["UC_HOOK_MEM_" + n]: _const["UC_ERR_" + n] for n in "READ_UNMAPPED WRITE_UNMAPPED FETCH_UNMAPPED READ_PROT WRITE_PROT FETCH_PROT".split()}
_PAGE = next(n for n, name in _rm.NUMBERS.items() if name == "page")
_ODD = next(n for n, name in _rm.NUMBERS.items() if name == "align")
_SYSCALL, _IN, _OUT, _INTR, _INVALID = (_rm.KINDS[k] for k in "syscall port_in port_out interrupt invalid".split())


def _inside(h, at):
    return h.begin > h.end or h.begin <= at <= h.end


class _Hook:
    __slots__ = ("kind", "call", "user", "begin", "end", "what", "flags", "ids")


class Uc:
    def __init__(self, arch, mode, cpu=None):
        self._m = None
        self._arch, self._mode, self._model = arch, mode, cpu
        self._m = Machine(_processor(arch, mode))
        self._names = _of(arch)
        self._numbers = {}
        self._hooks, self._next = {}, itertools.count(1)
        self._by_kind = {}
        self._exits, self._timeout, self._timed_out, self._helped = None, 0, False, False
        self._rest, self._pages, self._plain = [], set(), None
        self._page = _PAGES.get(_processor(arch, mode), 4096)
        self._virtual, self._context_mode, self._deep, self._dark = False, UC_CTL_CONTEXT_CPU, 0, False
        self._big = "little"
        if mode & UC_MODE_BIG_ENDIAN or arch in (UC_ARCH_SPARC, UC_ARCH_S390X, UC_ARCH_M68K):
            self._big = "big"
        me = weakref.ref(self)
        if cpu is not None:
            self.ctl_set_cpu_model(cpu)
        self._m.hook(_ALWAYS, lambda m, e: me()._always(e))
        _start(self)

    def emu_start(self, begin, until, timeout=0, count=0):
        m = self._m
        exits = [until] if self._exits is None else list(self._exits)
        thumb = 1 if self._arch == UC_ARCH_ARM else 0
        if self._exits is None and begin & ~thumb == until & ~thumb:
            _set_pc(self, begin)
            return
        self._timed_out = self._helped = self._asked = False
        self._fault, self._because = UC_HOOK_MEM_READ_UNMAPPED, None if self._arch == UC_ARCH_X86 else UC_ERR_EXCEPTION
        self._timeout = timeout
        self._deep += 1
        try:
            end = m.run(begin, exits, count, timeout / 1e6 if timeout else None)
        except Bad as e:
            raise UcError(UC_ERR_ARG, e) from None
        finally:
            self._deep -= 1
        self._timed_out = end.kind == "time"
        err = self._error(end)
        if err != UC_ERR_OK:
            raise UcError(err, None if err != UC_ERR_INSN_INVALID or end.kind == "invalid" else str(end))

    def _error(self, end):
        k = end.kind
        if k in ("address", "count", "time", "asked", "halt"):
            return UC_ERR_OK
        if k == "memory":
            if end.access == "run" and self._deep == 0:
                _set_pc(self, end.at)
            if end.code == 6:
                return UC_ERR_NOMEM
            if end.code in (4, 5) and not self._virtual:
                return self._because or UC_ERR_EXCEPTION
            if self._helped:
                return UC_ERR_MAP
            return _BECAUSE[self._fault]
        return self._because or (UC_ERR_INSN_INVALID if k in ("invalid", "unknown") else UC_ERR_EXCEPTION)

    def emu_stop(self):
        self._asked = True
        self._m.stop()

    def _always(self, e):
        k, m = e.kind_bit, self._m
        if k == _INTR and (e.at == _PAGE or e.at == 14 and e.len and self._arch == UC_ARCH_X86):
            return self._tables(e)
        if k in _FAULTS:
            return self._missing(e)
        if self._arch != UC_ARCH_X86:
            return self._trap(e)
        if k == _INTR:
            hooks = self._for(UC_HOOK_INTR, e.pc)
            for h in hooks:
                h.call(self, e.at, h.user)
            return bool(hooks)
        if k == _SYSCALL:
            what = UC_X86_INS_SYSENTER if e.at else UC_X86_INS_SYSCALL
            if what == UC_X86_INS_SYSCALL and self._arch == UC_ARCH_X86:
                # SYSCALL overwrites both registers on a processor, but not in Unicorn
                m.reg["rcx"], m.reg["r11"] = e.value, e.more
            hooks = [h for h in self._for(UC_HOOK_INSN, e.pc) if h.what == what]
            if hooks:
                behind = m.pc
                m.pc = e.pc
                for h in hooks:
                    h.call(self, h.user)
                if m.pc == e.pc:
                    m.pc = behind
            return True
        if k == _INVALID:
            return any([h.call(self, h.user) for h in self._for(UC_HOOK_INSN_INVALID, e.pc)])
        v = 0
        for h in self._for(UC_HOOK_INSN, e.pc):
            if k == _IN and h.what == UC_X86_INS_IN:
                v = h.call(self, e.at, e.len, h.user) or 0
            elif k == _OUT and h.what == UC_X86_INS_OUT:
                h.call(self, e.at, e.len, e.value, h.user)
        return (v, 0) if k == _IN else True

    def _tables(self, e):
        """Reports an access denied by the page tables as an exception, not to memory hooks."""
        n = {
            UC_ARCH_X86: 14, UC_ARCH_RISCV: (13, 15, 12)[e.value % 3], UC_ARCH_MIPS: _MIPS_PAGE.get(e.len & 127), UC_ARCH_PPC: _PPC_PAGE[e.len >> 6 & 3][e.value % 3],
            UC_ARCH_M68K: 2, UC_ARCH_SPARC: (9, 9, 1)[e.value % 3], UC_ARCH_S390X: 3,
        }.get(self._arch, 3 if e.value == 2 else 4)  # fmt: skip
        if e.value == 2 and self._arch not in (UC_ARCH_X86, UC_ARCH_S390X):
            self._m.pc = e.more
        if self._arch == UC_ARCH_SPARC:
            if not self._m.reg["psr"] >> 5 & 1:
                self._because, self._dark = (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED, UC_ERR_FETCH_UNMAPPED)[e.value % 3], True
                return False
            self._m.pc = self._m.reg["npc"]
        hooks = self._for(UC_HOOK_INTR, e.pc)
        for h in hooks:
            h.call(self, n, h.user)
        self._dark = not hooks
        return bool(hooks)

    def _trap(self, e):
        """Reports a trap of a processor other than x86 with the number that Unicorn uses for it."""
        m, k, at, t = self._m, e.kind_bit, e.pc, _TRAPS.get((self._arch, self._mode & 8), _TRAPS[self._arch])
        bit = self._arch == UC_ARCH_ARM and m.reg["cpsr"] >> 5 & 1
        text, odd = m.text(at), k == _INTR and e.at == _ODD
        behind = m.pc if m.pc != at else at + (text[1] if text else 2 if bit or self._arch == UC_ARCH_M68K else 4)
        if k == _SYSCALL:
            n = t["call"]
        elif k == _INVALID:
            n = t["invalid"]
        else:
            n = t.get(_rm.NUMBERS.get(e.at), t["other"](e.at))
            if odd and self._arch == UC_ARCH_MIPS:
                self._because, n = (UC_ERR_WRITE_UNALIGNED, 13) if e.more == 1 else (UC_ERR_READ_UNALIGNED, 12)
            elif odd and e.more == 2 and self._arch == UC_ARCH_ARM64:
                n = 1
        seen = at if n is None or t["at"](k, n) else behind
        if m.pc != seen:
            m.pc = seen | bit
        if n is None:
            self._because = UC_ERR_INSN_INVALID
            return any([h.call(self, h.user) for h in self._for(UC_HOOK_INSN_INVALID, at)])
        hooks = self._for(UC_HOOK_INTR, at)
        if not hooks:
            return self._arch == UC_ARCH_TRICORE
        for h in hooks:
            h.call(self, n, h.user)
        if odd and self._arch == UC_ARCH_MIPS:
            return False
        if m.pc == seen:
            if k == _INVALID and seen == at:
                return self._asked
            if odd and seen == at:
                return True
            m.pc = behind | bit
        return True

    def _for(self, kind, at):
        return [h for h in self._by_kind.get(kind, ()) if _inside(h, at)]

    def hook_add(self, htype, callback, user_data=None, begin=1, end=0, aux1=0, aux2=0):
        h = _Hook()
        h.call, h.user, h.begin, h.end, h.what, h.flags, h.ids, h.kind = callback, user_data, begin, end, aux1, aux2, [], htype
        m, at = self._m, (begin, end)
        me = weakref.ref(self)
        own = 0
        for bit in (1 << i for i in range(18)):
            if not htype & bit:
                continue
            if bit in (UC_HOOK_INTR, UC_HOOK_INSN_INVALID):
                own |= bit
            elif bit == UC_HOOK_INSN:
                ids = self._insn(h, at, me)
                if ids is None:
                    own |= bit
                else:
                    h.ids += ids
            elif bit in (UC_HOOK_CODE, UC_HOOK_BLOCK):
                h.ids.append(self._listen(_CODE if bit == UC_HOOK_CODE else _BLOCK, callback, user_data, at))
            elif bit in (UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ_AFTER):
                kind, access = {UC_HOOK_MEM_READ: (_READ, UC_MEM_READ), UC_HOOK_MEM_WRITE: (_WRITE, UC_MEM_WRITE), UC_HOOK_MEM_READ_AFTER: (_LOADED, UC_MEM_READ_AFTER)}[bit]
                h.ids.append(self._listen(kind, self._access(callback, access, user_data, me, begin, end), None, at))
            elif bit == UC_HOOK_MEM_FETCH:
                pass
            elif bit == UC_HOOK_EDGE_GENERATED:
                f = lambda m, e: callback(me(), me()._tb(e.at, e.len), me()._tb(e.more, e.value), user_data)
                h.ids.append(self._quick(_rm.KINDS["edge"], f, at))
            elif bit == UC_HOOK_TCG_OPCODE:
                f = lambda m, e: callback(me(), e.pc, e.value, e.more, e.len, user_data)
                h.ids.append(self._quick(_rm.KINDS["compare"], f, at))
            elif bit == UC_HOOK_TLB_FILL:
                h.ids.append(m.hook(_rm.KINDS["page"], lambda m, e: me()._fill(callback, user_data, e), at))
            else:
                own |= bit
        if own:
            for bit in _ASKED:
                if own & bit:
                    self._by_kind.setdefault(bit, []).append(h)
        n = next(self._next)
        self._hooks[n] = h
        return n

    def _quick(self, kind, f, at):
        """Adds a hook whose return value is ignored, with as little overhead as possible."""
        m, bad, stop, handle = self._m, self._m._bad, lib.stop, self._m._h

        def call(_, e, user):
            try:
                f(m, e.contents)
            except BaseException as x:
                bad.append(x)
                stop(handle)
            return 1

        c = _rm._CALL(call)
        return m._hooked(lib.hook(m._h, kind, *at, c, None), c)

    def _listen(self, kind, callback, user, at):
        """Adds a hook for the most frequent events: instructions, blocks and accesses."""
        m, me, bad, stop, handle = self._m, weakref.ref(self), self._m._bad, lib.stop, self._m._h
        if kind in (_CODE, _BLOCK):

            def call(_, at, n, value, data, key):
                try:
                    callback(me(), at, n, user)
                except BaseException as x:
                    bad.append(x)
                    stop(handle)

        else:

            def call(_, at, n, value, data, key):
                try:
                    callback(at, n, value, data)
                except BaseException as x:
                    bad.append(x)
                    stop(handle)

        c = _rm._PLAIN(call)
        return m._hooked(lib.hook_plain(m._h, kind, *at, c, None), c)

    def _access(self, callback, access, user, me, begin, end):
        """Reports accesses in pieces of at most 8 bytes, with 8-byte values signed.

        The range of a hook applies to the start of each piece.
        """
        order = self._big
        all_, first, last = begin > end, begin, end

        def piece(at, part):
            if all_ or first <= at <= last:
                callback(me(), access, at, len(part), int.from_bytes(part, order, signed=len(part) == 8) if access != UC_MEM_READ else 0, user)

        def f(at, n, v, data):
            if n <= 8:
                if all_ or first <= at <= last:
                    callback(me(), access, at, n, v - (1 << 64) if v >> 63 and n == 8 else v, user)
                return
            data, uc = ctypes.string_at(data, n) if data else bytes(n), me()
            uc._rest = []
            for i in range(0, n, 8):
                part = data[i:i + 8]
                need = i - 1 if access == UC_MEM_WRITE else i
                if i and access != UC_MEM_READ_AFTER and (uc._rest or not uc._there(at + need, _NO_WRITE if access == UC_MEM_WRITE else _NO_READ)):
                    uc._rest.append(lambda at=at + i, part=part: piece(at, part))
                else:
                    piece(at + i, part)

        return f

    def _missing(self, e):
        if self._dark:
            self._dark = False
            return False
        k, v = e.kind_bit, e.value
        if e.more:
            # a read-modify-write: Unicorn reports the read, a processor the write
            k, v = {_NO_WRITE: _NO_READ, _NOT_WRITE: _NOT_READ}[k], 0
            if k == _NOT_READ and "r" in next((r for a, b, r in self._m.regions() if a <= e.at <= b), "r"):
                k, v = _NOT_WRITE, e.value
        kind, access = _FAULTS[k]
        self._fault = kind
        at, n = e.at, e.len
        if k in (_NO_RUN, _NOT_RUN):
            self._m.pc = at
        edge = (at | self._small - 1) + 1
        if at + n > edge and self._there(at, k):
            if k in (_NO_WRITE, _NOT_WRITE):
                data, here = e.data, edge - at
                if here % 8 == 0:
                    part = data[here:here + 8]
                    self._helped = self._ask(kind, access, edge, len(part), int.from_bytes(part, self._big, signed=len(part) == 8))
                for i in range(here, min(n, (here + 7) & ~7)):
                    self._helped = self._ask(kind, access, at + i, 1, data[i] if i < len(data) else 0)
                    if self._helped:
                        break
                return self._then()
            at, v = edge, 0
        self._helped = self._ask(kind, access, at, min(n, 8), v - (1 << 64) if n >= 8 and v >> 63 else v)
        return self._then()

    def _then(self):
        rest, self._rest = self._rest, []
        if self._helped:
            for f in rest:
                f()
        return self._helped

    def _ask(self, kind, access, at, n, v):
        return any(h.call(self, access, at, n, v, h.user) for h in self._for(kind, at))

    def _there(self, at, k):
        need = "w" if k in (_NO_WRITE, _NOT_WRITE) else "r"
        page = at // self._small, need
        if page not in self._pages:
            if not any(a <= at <= b and need in r for a, b, r in self._m.regions()):
                return False
            self._pages.add(page)
        return True

    def _fill(self, callback, user, e):
        t = uc_tlb_entry(e.value, UC_PROT_ALL)
        access = (UC_MEM_READ, UC_MEM_WRITE, UC_MEM_FETCH)[e.len]
        return (t.paddr, t.perms) if callback(self, e.at, access, t, user) else False

    def _insn(self, h, at, me):
        call, user, m = h.call, h.user, self._m
        if self._arch == UC_ARCH_X86:
            if h.what in (UC_X86_INS_IN, UC_X86_INS_OUT, UC_X86_INS_SYSCALL, UC_X86_INS_SYSENTER):
                return None
            if h.what in _insns:
                try:
                    return [m.hook_insn(_insns[h.what], lambda m, e: bool(call(me(), user)), at)]
                except Bad as x:
                    raise UcError(UC_ERR_ARG, x) from None
        if self._arch == UC_ARCH_ARM64 and h.what in _A64:
            mask, value = _A64[h.what]

            def f(m, e):
                w = e.value & 0xffffffff
                name = "xzr" if w & 31 == 31 else f"x{w & 31}"
                cp = uc_arm64_cp_reg(w >> 12 & 15, w >> 8 & 15, w >> 19 & 3, w >> 16 & 7, w >> 5 & 7, m.reg[name])
                return bool(call(me(), self._names.numbers[name], cp, user))

            return [m.hook_insn((mask, value), f, at)]
        raise _not_ours(h.what, "hookable instruction", "UC_X86_INS_CPUID")

    def hook_del(self, handle):
        h = self._hooks.pop(handle)
        for i in h.ids:
            self._m.unhook(i)
        for v in self._by_kind.values():
            if h in v:
                v.remove(h)

    def _mapped(self, f, other=None):
        try:
            return f()
        except Bad as e:
            t = str(e)
            raise UcError(other or (UC_ERR_MAP if "already" in t else UC_ERR_NOMEM if "limit" in t else UC_ERR_ARG), t) from None

    def mem_map(self, address, size, perms=7):
        assert perms & ~7 == 0, f"unexpected perms bitmask {perms}"
        self._whole(address, size)
        self._mapped(lambda: self._m.map(address, size, perms))

    def mem_map_ptr(self, address, size, perms, ptr):
        assert perms & ~7 == 0, f"unexpected perms bitmask {perms}"
        p = ptr if isinstance(ptr, int) else ctypes.cast(ptr, ctypes.c_void_p).value
        self._mapped(lambda: self._m.map_host(address, (p, size), perms))
        self._m._keep["ptr", address] = ptr

    def mmio_map(self, address, size, read_cb, read_ud, write_cb, write_ud):
        me = weakref.ref(self)
        r = (lambda m, at, n: read_cb(me(), at, n, read_ud)) if read_cb else None
        w = (lambda m, at, n, v: write_cb(me(), at, n, v, write_ud)) if write_cb else None
        self._whole(address, size)
        self._mapped(lambda: self._m.device(address, size, r, w))

    def _whole(self, address, size):
        if address % self._small or size % self._small or size == 0:
            raise UcError(UC_ERR_ARG, f"address and size must be multiples of {self._small}, and size must not be 0")

    def mem_unmap(self, address, size):
        self._whole(address, size)
        self._pages.clear()
        self._mapped(lambda: self._m.unmap(address, size), UC_ERR_NOMEM)

    def mem_protect(self, address, size, perms=7):
        assert perms & ~7 == 0, f"unexpected perms bitmask {perms}"
        self._whole(address, size)
        self._pages.clear()
        self._mapped(lambda: self._m.protect(address, size, perms), UC_ERR_NOMEM)

    def mem_regions(self):
        for a, b, r in self._m.regions():
            yield a, b, _rm.rights(r)

    def mem_read(self, address, size):
        try:
            return bytearray(self._m.read(address, size))
        except Bad as e:
            raise UcError(UC_ERR_READ_UNMAPPED, e) from None

    def mem_write(self, address, data):
        try:
            self._m.write(address, data)
        except Bad as e:
            raise UcError(UC_ERR_WRITE_UNMAPPED, e) from None

    def _where(self, reg_id):
        n = self._numbers.get(reg_id)
        if n is None:
            name = self._names.names.get(reg_id)
            if name is None:
                raise _not_ours(reg_id, "register", next(k for k in self._names.constants() if "_REG_" in k and "INVALID" not in k))
            engine = self._names.engine[name]
            n = (self._m.number(engine) if engine else -1, name, _SPECIAL.get((self._arch, name)))
            self._numbers[reg_id] = n
        return n

    def reg_read(self, reg_id, aux=None):
        return _read(self, self._m, reg_id, aux)

    def reg_write(self, reg_id, value):
        _write(self, self._m, reg_id, value)

    def reg_read_batch(self, reg_data):
        return tuple(self.reg_read(*r) if isinstance(r, tuple) else self.reg_read(r) for r in reg_data)

    def reg_write_batch(self, reg_data):
        for r, v in reg_data:
            self.reg_write(r, v)

    def msr_read(self, msr_id):
        return self.reg_read(self._only(UC_ARCH_X86, "msr"), msr_id)

    def msr_write(self, msr_id, value):
        self.reg_write(self._only(UC_ARCH_X86, "msr"), (msr_id, value))

    def _cp(self, a):
        if self._arch == UC_ARCH_ARM:
            coproc, opc1, crn, crm, opc2, el, is_64 = a
            return self._only(UC_ARCH_ARM, "cp_reg"), (coproc, is_64, el, crn, crm, opc1, opc2)
        op0, op1, crn, crm, op2 = a
        return self._only(UC_ARCH_ARM64, "cp_reg"), (crn, crm, op0, op1, op2)

    def cpr_read(self, *a):
        """Reads a coprocessor or system register.

        ARM: coproc, opc1, crn, crm, opc2, el, is_64. ARM64: op0, op1, crn, crm, op2.
        """
        return self.reg_read(*self._cp(a))

    def cpr_write(self, *a):
        """Writes a coprocessor or system register: the arguments of `cpr_read`, then the value."""
        reg, which = self._cp(a[:-1])
        self.reg_write(reg, (*which, a[-1]))

    def _only(self, arch, name):
        if self._arch != arch:
            raise UcError(UC_ERR_ARG, "this processor does not have these registers")
        return _of(arch).numbers[name]

    def context_save(self):
        c = UcContext(self)
        self.context_update(c)
        return c

    def context_update(self, context):
        context._take(self)

    def context_restore(self, context):
        context._give(self)

    def query(self, prop):
        if prop == UC_QUERY_MODE:
            thumb = self._arch == UC_ARCH_ARM and self._m.reg["cpsr"] & 0x20
            return UC_MODE_THUMB if thumb else self._mode & (UC_MODE_16 | UC_MODE_32 | UC_MODE_64) if self._arch == UC_ARCH_X86 else self._mode
        if prop == UC_QUERY_PAGE_SIZE:
            return self._page
        if prop == UC_QUERY_ARCH:
            return self._arch
        if prop == UC_QUERY_TIMEOUT:
            return int(self._timed_out)
        raise UcError(UC_ERR_ARG)

    @property
    def errno(self):
        return UC_ERR_OK

    def _tb(self, at, size):
        n = left = 0
        while left < size:
            t = self._m.text(at + left)
            if not t:
                break
            left += t[1]
            n += 1
        return uc_tb(at, n, size)

    def ctl_get_mode(self):
        return self._mode

    @property
    def _small(self):
        """Granularity of memory mappings in bytes."""
        return min(self._page, 4096)

    def ctl_get_page_size(self):
        return self._page

    def ctl_set_page_size(self, val):
        if self._arch != UC_ARCH_ARM or val not in (1024, 2048, 4096, 8192, 16384):
            raise UcError(UC_ERR_ARG, f"unsupported page size, the current size is {self._page} bytes")
        self._page = val

    def ctl_get_arch(self):
        return self._arch

    def ctl_get_timeout(self):
        return self._timeout

    def ctl_exits_enabled(self, enable):
        self._exits = [] if enable else None

    def ctl_get_exits_cnt(self):
        return len(self.ctl_get_exits())

    def ctl_get_exits(self):
        if self._exits is None:
            raise UcError(UC_ERR_ARG, "exits are not enabled")
        return tuple(self._exits)

    def ctl_set_exits(self, exits):
        if self._exits is None:
            raise UcError(UC_ERR_ARG, "exits are not enabled")
        self._exits = sorted(set(exits))

    def ctl_get_cpu_model(self):
        return self._models_from() + self._models().index(self._usual()) if self._model is None else self._model

    def _usual(self):
        """The model that Unicorn uses by default."""
        if self._arch == UC_ARCH_ARM:
            old = next((n for n in ("926", "946", "1176") if self._mode & _const["UC_MODE_ARM" + n]), "CORTEX_A15")
            return "CORTEX_M33" if self._mode & UC_MODE_MCLASS else old
        return next(n for n in _USUAL[self._names.prefix].split() if n in self._models())

    def ctl_set_cpu_model(self, model):
        names, first = self._models(), self._models_from()
        if not first <= model < first + len(names):
            raise _not_ours(model, "model", f"UC_CPU_{self._kind()}_{names[0]}")
        self._m.model = names[model - first]
        self._model = model
        self._pages.clear()

    def _models(self):
        return _models(self._m.processor)

    def _kind(self):
        """The part of the model constants that names the processor, for example MIPS64."""
        kinds = list(_MODELS[self._names.prefix])
        return kinds[-1 if self._mode & 8 else 0]

    def _models_from(self):
        return _model_base(self._kind())

    def ctl_remove_cache(self, lbound, ubound):
        self._m.forget_code()

    def ctl_request_cache(self, addr):
        size, n = ctypes.c_uint32(), ctypes.c_uint32()
        if lib.block(self._m._h, addr, ctypes.byref(size), ctypes.byref(n)) < 0:
            raise UcError(UC_ERR_ARG, lib.error().decode())
        return uc_tb(addr, n.value, size.value)

    def ctl_flush_tb(self):
        self._m.forget_code()

    def ctl_flush_tlb(self):
        if self._virtual:
            self._m.forget_pages()

    def ctl_tlb_mode(self, mode):
        if mode not in (UC_TLB_CPU, UC_TLB_VIRTUAL):
            raise UcError(UC_ERR_ARG)
        self._virtual = mode == UC_TLB_VIRTUAL
        self._m.own_pages(self._virtual)
        if self._virtual and not self._plain:
            me = weakref.ref(self)
            asked = lambda: any(h.kind & UC_HOOK_TLB_FILL for h in me()._hooks.values())
            self._plain = self._m.hook(_rm.KINDS["page"], lambda m, e: False if asked() else (e.at & ~4095, 7))

    ctl_set_tlb_mode = ctl_tlb_mode

    def ctl_get_tcg_buffer_size(self):
        return 1 << 30

    def ctl_set_tcg_buffer_size(self, size):
        pass

    def ctl_context_mode(self, mode):
        self._context_mode = mode

    def ctl(self, ctl, op, *args):
        get, change = {
            UC_CTL_UC_MODE: (self.ctl_get_mode, None), UC_CTL_UC_PAGE_SIZE: (self.ctl_get_page_size, self.ctl_set_page_size), UC_CTL_UC_ARCH: (self.ctl_get_arch, None),
            UC_CTL_UC_TIMEOUT: (self.ctl_get_timeout, None), UC_CTL_UC_USE_EXITS: (None, self.ctl_exits_enabled), UC_CTL_UC_EXITS_CNT: (self.ctl_get_exits_cnt, None),
            UC_CTL_UC_EXITS: (self.ctl_get_exits, self.ctl_set_exits), UC_CTL_CPU_MODEL: (self.ctl_get_cpu_model, self.ctl_set_cpu_model),
            UC_CTL_TB_REQUEST_CACHE: (self.ctl_request_cache, None), UC_CTL_TB_REMOVE_CACHE: (None, self.ctl_remove_cache), UC_CTL_TB_FLUSH: (None, self.ctl_flush_tb),
            UC_CTL_TLB_FLUSH: (None, self.ctl_flush_tlb), UC_CTL_TLB_TYPE: (None, self.ctl_tlb_mode), UC_CTL_TCG_BUFFER_SIZE: (self.ctl_get_tcg_buffer_size, self.ctl_set_tcg_buffer_size),
            UC_CTL_CONTEXT_MODE: (None, self.ctl_context_mode),
        }.get(ctl, (None, None))
        f = get if op & UC_CTL_IO_READ else change
        if f is None:
            raise UcError(UC_ERR_ARG)
        return f(*args)


def _set_pc(uc, at):
    if uc._arch == UC_ARCH_X86:
        uc._m.reg["rip"] = at - (uc._m.reg["cs_base"] if uc._mode & UC_MODE_16 else 0)
    else:
        uc._m.pc = at


def _table(name):
    """Accessors for gdtr, idtr, ldtr and tr as (selector, base, limit, flags)."""
    parts = (name if name in ("ldtr", "tr") else None, name + "_base", name + "_limit", name + "_flags" if name in ("ldtr", "tr") else None)

    def get(m, aux):
        return tuple(m.reg[p] if p else 0 for p in parts)

    def put(m, v):
        for p, x in zip(parts, v):
            if p:
                m.reg[p] = x

    return get, put


def _x87(name):
    def get(m, aux):
        v = m.reg[name]
        return v & _U64, v >> 64

    return get, lambda m, v: m.reg.__setitem__(name, v[0] & _U64 | v[1] << 64)


def _by_number(name, most):
    """Accessors for a system register given by its numbers. Writes take the value after them."""

    def find(m, v):
        try:
            return m.number(name(*v[:most]))
        except (Bad, TypeError):
            raise UcError(UC_ERR_ARG, f"unknown system register {v}") from None

    def put(m, v):
        m.write_reg(find(m, v), v[most])

    return lambda m, aux: m.read_reg(find(m, tuple(aux or ()))), lambda m, v: put(m, tuple(v))


def _cut(name, bits):
    """Accessors for the lower bits of a wider register of the engine."""
    return lambda m, aux: m.reg[name] & (1 << bits) - 1, lambda m, v: m.reg.__setitem__(name, v)


def _msr():
    def get(m, aux):
        if aux is None:
            raise UcError(UC_ERR_ARG, "the number of the model specific register is missing")
        return m.msr(aux)

    return get, lambda m, v: m.set_msr(*v)


def _ip():
    return lambda m, aux: m.reg["rip"], lambda m, v: m.reg.__setitem__("rip", v)


_SPECIAL = {(UC_ARCH_X86, n): _table(n) for n in ("gdtr", "idtr", "ldtr", "tr")}
_SPECIAL.update({(UC_ARCH_X86, f"fp{i}"): _x87(f"fp{i}") for i in range(8)})
_SPECIAL.update({(UC_ARCH_X86, n): _cut(n, bits) for n, bits in (("flags", 16), ("ip", 16), ("eflags", 32), ("eip", 32))})
_SPECIAL.update({(UC_ARCH_MIPS, f"f{i}"): _cut(f"w{i}", 64) for i in range(32)})
_SPECIAL[UC_ARCH_X86, "msr"] = _msr()
_SPECIAL[UC_ARCH_ARM64, "cp_reg"] = _by_number(lambda crn, crm, op0, op1, op2: f"s{op0}_{op1}_c{crn}_c{crm}_{op2}", 5)
_SPECIAL[UC_ARCH_ARM, "cp_reg"] = _by_number(lambda cp, wide, sec, crn, crm, op1, op2: f"p{cp}_{op1}_c{crn}_c{crm}_{op2}", 7)


def _read(uc, m, reg_id, aux):
    n, name, special = uc._where(reg_id)
    if special:
        return special[0](m, aux)
    return m.read_reg(n) if n >= 0 else 0


def _write(uc, m, reg_id, value):
    n, name, special = uc._where(reg_id)
    if special:
        special[1](m, value)
    elif n >= 0:
        m.write_reg(n, value)


_same = lambda n: n
_MIPS_PAGE = {1: 25, 2: 26, 3: 27, 4: 12, 5: 13, 19: 37, 20: 36}
_PPC_PAGE = ((2, 2, 3), (65, 65, 66), (79, 80, 78), (13, 13, 14))
_TRAPS = {
    UC_ARCH_ARM: dict(call=2, invalid=None, other=lambda n: {3: 7, 11: None}.get(n, n), align=4, at=lambda k, n: n in (4, 7)),
    UC_ARCH_ARM64: dict(call=2, invalid=1, other=lambda n: 7 if n == 3 else n, align=4, protection=1, at=lambda k, n: n in (1, 4, 7)),
    UC_ARCH_MIPS: dict(call=17, invalid=20, other=lambda n: {1: 16, 3: 18, 11: 19, 13: 22, 14: 35, 15: 23, 21: 34, 26: 33}.get(n, n), overflow=21,
                       at=lambda k, n: k != _SYSCALL),
    UC_ARCH_PPC: dict(call=8, invalid=96, other=lambda n: 6 if n >> 8 == 7 else n, align=5, protection=6, at=lambda k, n: False),
    UC_ARCH_SPARC: dict(call=0x88, invalid=None, other=_same, align=7, divide=42, protection=3, at=lambda k, n: False),
    (UC_ARCH_SPARC, UC_MODE_SPARC64): dict(call=0x100, invalid=None, other=_same, align=52, divide=40, protection=55, at=lambda k, n: False),
    UC_ARCH_RISCV: dict(call=8, invalid=2, other=lambda n: None if n == 3 else n, align=4, protection=2, at=lambda k, n: False),
    UC_ARCH_S390X: dict(call=2, invalid=3, other=lambda n: 3, align=3, divide=3, overflow=3, protection=3, at=lambda k, n: True),
    UC_ARCH_M68K: dict(call=32, invalid=4, other=_same, align=3, divide=5, protection=8, at=lambda k, n: True),
    UC_ARCH_TRICORE: dict(call=0x601, invalid=None, other=_same, align=0x202, protection=0x101, at=lambda k, n: False),
}


class uc_arm64_cp_reg:
    """An ARM64 system register: crn, crm, op0, op1, op2 and the value."""

    def __init__(self, crn=0, crm=0, op0=0, op1=0, op2=0, val=0):
        self.crn, self.crm, self.op0, self.op1, self.op2, self.val = crn, crm, op0, op1, op2, val

    def __iter__(self):
        return iter((self.crn, self.crm, self.op0, self.op1, self.op2, self.val))


# mask and value of the ARM64 instructions that can be hooked: MRS, MSR, SYS, SYSL
_A64 = {_insn_base(UC_ARCH_ARM64) + i: x for i, x in enumerate([(0xfff00000, 0xd5300000), (0xfff00000, 0xd5100000), (0xfff80000, 0xd5080000), (0xfff80000, 0xd5280000)])}


def _start(uc):
    """Sets the initial state of a processor in Unicorn.

    It identifies itself as the default model, but no features of other models in its family are
    removed.
    """
    m, name = uc._m, uc._usual()
    if uc._model is None and uc._arch not in (UC_ARCH_X86, UC_ARCH_M68K, UC_ARCH_TRICORE):
        m.model = name
    if uc._arch == UC_ARCH_ARM and uc._mode & (UC_MODE_THUMB | UC_MODE_MCLASS) == UC_MODE_THUMB:
        m.reg["cpsr"] |= 0x20


class UcContext:
    """Saved registers. They can be read, written and pickled on their own."""

    def __init__(self, uc=None):
        self._uc, self._held, self._memory, self._bytes = None, None, None, None
        if uc is not None:
            self._arch, self._mode = uc._arch, uc._mode

    @property
    def arch(self):
        return self._arch

    @property
    def mode(self):
        return self._mode

    @property
    def size(self):
        return len(self._spare()._m.save())

    def _take(self, uc):
        self._arch, self._mode, self._uc = uc._arch, uc._mode, None
        self._held = uc._m.context() if uc._context_mode & UC_CTL_CONTEXT_CPU else None
        self._memory = uc._m.snapshot() if uc._context_mode & UC_CTL_CONTEXT_MEMORY else None

    def _give(self, uc):
        if uc._arch != self._arch or uc._mode != self._mode:
            raise UcError(UC_ERR_ARG, "the context belongs to another processor")
        if self._memory:
            uc._pages.clear()
            uc._m.restore(self._memory)
        if self._uc:
            self._held = self._uc._m.context()
        if self._held:
            uc._m.set_context(self._held)

    def _spare(self):
        if self._uc is None:
            self._uc = Uc(self._arch, self._mode)
            if self._bytes:
                self._uc._m = Machine.load(self._bytes)
            elif self._held:
                self._uc._m.set_context(self._held)
        return self._uc

    def reg_read(self, reg_id, aux=None):
        return self._spare().reg_read(reg_id, aux)

    def reg_write(self, reg_id, value):
        self._spare().reg_write(reg_id, value)

    def reg_read_batch(self, reg_data):
        return self._spare().reg_read_batch(reg_data)

    def reg_write_batch(self, reg_data):
        self._spare().reg_write_batch(reg_data)

    @property
    def context(self):
        return self

    def __getstate__(self):
        return self._arch, self._mode, self._spare()._m.save()

    def __setstate__(self, s):
        self.__init__()
        self._arch, self._mode, self._bytes = s
        self._held = Machine.load(self._bytes).context()


def ucsubclass(c):
    return c


_FILES = {"arm": "ARM", "arm64": "ARM64", "m68k": "M68K", "mips": "MIPS", "ppc": "PPC", "riscv": "RISCV", "s390x": "S390X", "sparc": "SPARC", "tricore": "TRICORE", "x86": "X86"}


class _Constants(types.ModuleType):
    """The constants of a processor, created on first access."""

    def __init__(self, name, prefix):
        super().__init__(name)
        self.__dict__["_prefix"] = prefix

    def _fill(self):
        self.__dict__.update(_registers(self._prefix).constants())
        self.__dict__["__all__"] = [n for n in self.__dict__ if n.startswith("UC_")]

    def __getattr__(self, name):
        if "__all__" not in self.__dict__ and (name == "__all__" or name.startswith("UC_")):
            self._fill()
            if name in self.__dict__:
                return self.__dict__[name]
        if name.startswith("UC_X86_INS_") and self._prefix == "X86":
            n = self.__dict__[name] = _insn_number(name[11:])
            return n
        raise AttributeError(f"{self.__name__} has no {name}")

    def __dir__(self):
        if "__all__" not in self.__dict__:
            self._fill()
        return self.__all__


def _modules(root):
    me = sys.modules[__name__]
    general = types.ModuleType(root + ".unicorn_const")
    general.__dict__.update(_const)
    out = {root: me, root + ".unicorn_const": general, root + ".unicorn": me, root + ".unicorn_py3": me}
    for n, p in _FILES.items():
        out[f"{root}.{n}_const"] = _Constants(f"{root}.{n}_const", p)
    return out


def install():
    """Makes `import unicorn` return this module."""
    mods = _modules("unicorn")
    sys.modules.update(mods)
    for n, m in mods.items():
        if n.count(".") == 1:
            setattr(sys.modules[__name__], n.split(".")[1], m)


_mine = _modules(__name__)
sys.modules.update(_mine)
for _k, _v in _mine.items():
    if _k.endswith("_const"):
        globals()[_k.split(".")[1]] = _v
__path__ = []
globals().update({k: v for k, v in _registers("X86").constants().items() if "_INS_" in k})
__all__ = [n for n in _const] + ["Uc", "UcContext", "UcError", "uc_version", "uc_arch_supported", "version_bind", "debug", "ucsubclass", "uc_arm64_cp_reg"]


def _main():
    import runpy

    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__.strip())
        return
    sys.argv = sys.argv[1:]
    sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(sys.argv[0])))
    install()
    runpy.run_path(sys.argv[0], run_name="__main__")

