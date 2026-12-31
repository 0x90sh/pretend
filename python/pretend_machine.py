"""A processor and memory without an operating system.

Intended for raw code, firmware, single functions and fuzzing.

    from pretend_machine import Machine
    m = Machine("x64")
    m.map(0x1000, 0x1000, "rx", code)
    m.map(0x8000, 0x1000, "rw")
    m.rdi = 0x8000
    end = m.run(0x1000, until=0x1000 + len(code))
    print(end, hex(m.rax))

Hooks:

    @m.on("write", at=(0x8000, 0x8fff))
    def seen(m, e):
        print(hex(e.pc), "writes", hex(e.value), "to", hex(e.at))

    @m.on("no_read | no_write")         # maps the missing memory, the instruction runs again
    def missing(m, e):
        m.map(e.at & ~0xFFF, 0x1000)

A hook that returns False has not handled the event, which ends the run. Hooks for an instruction by
name (`on_insn`) let it run unless they return True. A hook for "port_in" returns the number that
the program reads.

The engine is a shared library, `pretend_bare.dll` or `libpretend_bare.so`. It is looked up in
PRETEND_LIB, next to this file, next to the program `pretend`, and where `cargo build --release`
puts it.
"""

import ctypes
import os
import shutil
import sys
import threading
from ctypes import POINTER, byref, c_char_p, c_int, c_size_t, c_uint8, c_uint32, c_uint64, c_void_p

__all__ = ["Machine", "End", "Event", "Bad", "KINDS", "processors", "models"]

KINDS = {n: 1 << i for i, n in enumerate(
    "code block read write loaded no_read no_write no_run not_read not_write not_run interrupt syscall port_in port_out "
    "invalid insn edge compare page".split())}
RIGHTS = {"r": 1, "w": 2, "x": 4}
ENDS = [None, "address", "count", "time", "asked", "halt", "memory", "interrupt", "syscall", "port", "invalid", "unknown", "align", "shutdown"]
ACCESS = ["read", "write", "run"]
WHY = ["access failed", "not mapped", "access not allowed", "invalid address", "no page table entry", "denied by the page tables", "memory limit reached"]
# traps of processors other than x86 that have no number of their own
NUMBERS = {0xffffffff - i: n for i, n in enumerate("protection divide overflow align float page".split())}
EVERYWHERE = (1, 0)


class Bad(Exception):
    """An invalid request. The message gives the reason."""


class Event(ctypes.Structure):
    """What a hook receives. An event can be kept after the hook has returned.

    The meaning of `at`, `len`, `value` and `more` depends on the kind, see
    `crates/bare/include/pretend.h`.
    """

    _fields_ = [("kind_bit", c_uint32), ("len", c_uint32), ("pc", c_uint64), ("at", c_uint64), ("value", c_uint64), ("more", c_uint64), ("_data", c_void_p), ("_size", c_size_t)]
    _kept = b""

    @property
    def kind(self):
        return next((n for n, b in KINDS.items() if b == self.kind_bit), "?")

    @property
    def data(self):
        """All bytes of an access, in memory order."""
        return ctypes.string_at(self._data, self._size) if self._data else self._kept

    def _keep(self):
        self._kept, self._data = self.data, None

    def __repr__(self):
        return f"<{self.kind} at={self.at:#x} len={self.len} value={self.value:#x} pc={self.pc:#x}>"


class _End(ctypes.Structure):
    _fields_ = [("kind", c_uint32), ("access", c_uint32), ("at", c_uint64), ("len", c_uint32), ("more", c_uint32)]


class _Region(ctypes.Structure):
    _fields_ = [("first", c_uint64), ("last", c_uint64), ("rights", c_uint32)]


class End:
    """How a run ended. It can be compared with a kind: `m.run(...) == "address"`."""

    def __init__(self, e, pc):
        self.kind, self.at, self.len, self.code, self.pc = ENDS[e.kind], e.at, e.len, e.more, pc
        self.access = ACCESS[e.access]

    def __eq__(self, o):
        return self.kind == (o.kind if isinstance(o, End) else o)

    def __hash__(self):
        return hash(self.kind)

    def __repr__(self):
        return f"<End {self}>"

    def __str__(self):
        k, at = self.kind, f"at {self.pc:#x}"
        if k == "memory":
            return f"memory {at}: {self.access} of {self.len} bytes at {self.at:#x}, {WHY[self.code]}"
        if k == "interrupt":
            what = NUMBERS.get(self.at, f"number {self.at:#x}, code {self.code:#x}")
            return f"interrupt {at}: {what}, not handled"
        if k == "align":
            what = f"a jump to {self.at:#x}" if self.access == "run" else f"{self.access} of {self.len} bytes at {self.at:#x}"
            return f"align {at}: {what}, misaligned address"
        if k == "port":
            return f"port {at}: {self.access} of {self.len} bytes, port {self.at:#x}, not handled"
        more = {"unknown": ": the engine does not implement this instruction", "invalid": ": not an instruction of this processor", "shutdown": ": an exception while a double fault was being reported",
                "syscall": ": not handled"}
        return f"{k} {at}{more.get(k, '')}"


_MAIN = threading.main_thread().ident
_ANSWERS = KINDS["port_in"] | KINDS["page"]
_event, _uses = Event.from_buffer_copy, sys.getrefcount
_CALL = ctypes.CFUNCTYPE(c_int, c_void_p, POINTER(Event), c_void_p)
_PLAIN = ctypes.CFUNCTYPE(None, c_void_p, c_uint64, c_uint32, c_uint64, c_void_p, c_void_p)
_READ = ctypes.CFUNCTYPE(c_uint64, c_void_p, c_uint64, c_uint32, c_void_p)
_WRITE = ctypes.CFUNCTYPE(None, c_void_p, c_uint64, c_uint32, c_uint64, c_void_p)

_U32, _U64, _P, _S, _N = c_uint32, c_uint64, c_void_p, c_char_p, c_size_t
_FUNCTIONS = {
    "version": (_S,), "error": (_S,), "processors": (_S,), "new": (_P, _S), "free": (None, _P), "models": (_S, _S), "set_model": (c_int, _P, _S), "model": (_S, _P),
    "map": (c_int, _P, _U64, _U64, _U32), "map_host": (c_int, _P, _U64, _U64, _U32, _P), "map_device": (c_int, _P, _U64, _U64, _P, _P, _P, _P),
    "unmap": (c_int, _P, _U64, _U64), "protect": (c_int, _P, _U64, _U64, _U32), "regions": (_N, _P, POINTER(_Region), _N),
    "read": (c_int, _P, _U64, _P, _N), "write": (c_int, _P, _U64, _P, _N), "read_virtual": (c_int, _P, _U64, _P, _N), "write_virtual": (c_int, _P, _U64, _P, _N),
    "translate": (c_int, _P, _U64, POINTER(_U64)), "own_pages": (c_int, _P, c_int), "forget_pages": (c_int, _P, _U64, _U64), "forget_code": (c_int, _P),
    "limit_memory": (c_int, _P, _U64), "reg_number": (c_int, _P, _S), "reg_name": (_S, _P, _U32), "reg_size": (c_int, _P, _U32), "reg": (_U64, _P, _U32),
    "set_reg": (c_int, _P, _U32, _U64), "reg_bytes": (c_int, _P, _U32, _P, _N), "set_reg_bytes": (c_int, _P, _U32, _P, _N), "msr": (_U64, _P, _U32), "set_msr": (c_int, _P, _U32, _U64),
    "regs": (c_int, _P, POINTER(_U32), POINTER(_U64), _N), "set_regs": (c_int, _P, POINTER(_U32), POINTER(_U64), _N),
    "pc": (_U64, _P), "count": (_U64, _P), "text": (_S, _P, _U64, POINTER(_U32)), "block": (c_int, _P, _U64, POINTER(_U32), POINTER(_U32)), "hook": (_U32, _P, _U32, _U64, _U64, _CALL, _P), "hook_plain": (_U32, _P, _U32, _U64, _U64, _PLAIN, _P),
    "hook_insn": (_U32, _P, _S, _U64, _U64, _CALL, _P), "hook_word": (_U32, _P, _U32, _U32, _U32, _U64, _U64, _CALL, _P), "unhook": (c_int, _P, _U32),
    "run": (c_int, _P, POINTER(_U64), POINTER(_U64), _N, _U64, _U64, POINTER(_End)), "stop": (c_int, _P), "deliver": (c_int, _P, c_int), "interrupt": (c_int, _P, _U32),
    "context": (_P, _P), "context_take": (c_int, _P, _P), "set_context": (c_int, _P, _P), "context_free": (None, _P), "snapshot": (_P, _P), "restore": (c_int, _P, _P),
    "snapshot_free": (None, _P), "save": (_P, _P, POINTER(_N)), "bytes_free": (None, _P, _N), "load": (_P, _P, _N),
}


def _places():
    name = {"win32": "pretend_bare.dll", "darwin": "libpretend_bare.dylib"}.get(sys.platform, "libpretend_bare.so")
    if os.environ.get("PRETEND_LIB"):
        yield os.environ["PRETEND_LIB"]
    here = os.path.dirname(os.path.abspath(__file__))
    yield os.path.join(here, name)
    program = os.environ.get("PRETEND_BIN") or shutil.which("pretend")
    if program:
        yield os.path.join(os.path.dirname(os.path.abspath(program)), name)
        yield os.path.join(os.path.dirname(os.path.abspath(program)), "..", "lib", name)
    target = os.environ.get("CARGO_TARGET_DIR") or os.path.join(here, "..", "target")
    yield os.path.join(target, "release", name)


class _Library:
    def __init__(self):
        self.lib = None

    def __getattr__(self, name):
        places = list(_places())
        path = next((p for p in places if os.path.isfile(p)), None)
        if path is None:
            raise Bad("the library of the engine was not found. Searched: " + ", ".join(places))
        lib = ctypes.CDLL(os.path.abspath(path))
        for n, (res, *args) in _FUNCTIONS.items():
            f = getattr(lib, "pretend_" + n)
            f.restype, f.argtypes = res, args
            setattr(self, n, f)
        self.path = os.path.abspath(path)
        return self.__dict__[name]


lib = _Library()


def _check(r):
    if r < 0:
        raise Bad(lib.error().decode())
    return r


def _there(p):
    if not p:
        raise Bad(lib.error().decode())
    return p


def processors():
    """Names of all supported processors."""
    return lib.processors().decode().split()


def models(processor="x64"):
    """CPU models of a processor, such as "486", "haswell" and "epyc" for x86."""
    return _there(lib.models(str(processor).encode())).decode().split()


def rights(r):
    if isinstance(r, int):
        return r
    if set(r) - set("rwx-"):
        raise Bad(f'rights consist of the letters r, w and x, as in "rw", not {r!r}')
    return sum(RIGHTS[c] for c in set(r) - {"-"})


def kinds(k):
    if isinstance(k, int):
        return k
    names = k.replace("|", " ").replace(",", " ").split() if isinstance(k, str) else k
    for n in names:
        if n not in KINDS:
            raise Bad(f'unknown event "{n}". The events are: {", ".join(KINDS)}')
        if n == "insn":
            raise Bad('use on_insn("cpuid") or hook_insn for hooks on one kind of instruction')
    return sum(KINDS[n] for n in set(names))


def place(at):
    """Converts an address, a range or a pair of addresses to (first, last), both inclusive."""
    if at is None:
        return EVERYWHERE
    if isinstance(at, int):
        return at, at
    if isinstance(at, range) and len(at):
        return at[0], at[-1]
    if isinstance(at, (tuple, list)) and len(at) == 2 and all(isinstance(a, int) for a in at):
        return tuple(at)
    raise Bad(f"{at!r} is not a valid place, expected an address, a range or a pair of addresses (first, last)")


class Registers:
    """All registers by name: `m.reg["rax"]`, `m.reg.rax`, `dict(m.reg)`.

    System registers of ARM can also be given by number: `s3_3_c13_c0_2` with 64 bits,
    `p15_0_c13_c0_3` with 32.
    """

    def __init__(self, m):
        self.__dict__["m"] = m

    def __getattr__(self, name):
        if name not in self:
            raise AttributeError(f'{self.m.processor} has no register "{name}"')
        return self[name]

    def __setattr__(self, name, v):
        self[name] = v

    def __getitem__(self, name):
        return self.m.read_reg(self.m.number(name))

    def __setitem__(self, name, v):
        self.m.write_reg(self.m.number(name), v)

    def keys(self):
        i, out = 0, []
        while (n := lib.reg_name(self.m._h, i)) is not None:
            out.append(n.decode())
            i += 1
        return out

    def __iter__(self):
        return iter(self.keys())

    def __contains__(self, name):
        return lib.reg_number(self.m._h, name.encode()) >= 0


class _Held:
    """A library object that is freed together with its Python object."""

    _p = None

    def __init__(self, p, free):
        self._p, self._free = _there(p), free

    def __del__(self):
        if self._p:
            self._free(self._p)
            self._p = None


class Context(_Held):
    """All registers of a machine."""


class Snapshot(_Held):
    """A whole machine: registers, memory and time."""


class Machine:
    _own = ("_h", "_keep", "_bad", "_numbers", "_wide", "_deep", "_deliver", "_stops", "reg", "processor")

    def __init__(self, processor="x64", model=None, _handle=None):
        set_ = object.__setattr__
        for n, v in (("_keep", {}), ("_bad", []), ("_numbers", {}), ("_wide", {}), ("_deep", 0), ("_deliver", False), ("_stops", ((), None)), ("reg", Registers(self)), ("processor", processor)):
            set_(self, n, v)
        set_(self, "_h", None)
        set_(self, "_h", _handle or _there(lib.new(str(processor).encode())))
        if model:
            self.model = model

    @property
    def model(self):
        """CPU model. It determines the result of cpuid and the valid instructions. See `models`."""
        return lib.model(self._h).decode()

    @model.setter
    def model(self, name):
        _check(lib.set_model(self._h, str(name).encode()))

    def __del__(self):
        h = self.__dict__.get("_h")
        if h:
            object.__setattr__(self, "_h", None)
            lib.free(h)

    def number(self, name):
        """Number of a register, which is the same in all machines of a processor."""
        n = self._numbers.get(name)
        if n is None:
            n = self._numbers[name] = _check(lib.reg_number(self._h, name.encode()))
        return n

    def read_reg(self, n):
        size = self._wide.get(n)
        if size is None:
            size = _check(lib.reg_size(self._h, n))
            size = self._wide[n] = size if size > 8 else 0
        if not size:
            return lib.reg(self._h, n)
        b = (c_uint8 * size)()
        lib.reg_bytes(self._h, n, b, size)
        return int.from_bytes(b, "little")

    def write_reg(self, n, v):
        size = _check(lib.reg_size(self._h, n))
        v = int(v) & (1 << 8 * size) - 1
        if size <= 8:
            _check(lib.set_reg(self._h, n, v))
        else:
            _check(lib.set_reg_bytes(self._h, n, v.to_bytes(size, "little"), size))

    def __getattr__(self, name):
        if name.startswith("_") or lib.reg_number(self._h, name.encode()) < 0:
            raise AttributeError(f'a machine has no attribute "{name}", and {self.processor} has no register with this name')
        return self.read_reg(self.number(name))

    def __setattr__(self, name, v):
        if name in self._own or name in ("deliver", "model"):
            object.__setattr__(self, name, v)
        elif lib.reg_number(self._h, name.encode()) >= 0:
            self.write_reg(self.number(name), v)
        else:
            raise AttributeError(f'{self.processor} has no register "{name}"')

    def msr(self, n):
        """Reads a model specific register of x86."""
        if not self.processor.startswith("x"):
            raise Bad(f"model specific registers only exist on x86, this machine is {self.processor}")
        return lib.msr(self._h, n)

    def set_msr(self, n, v):
        _check(lib.set_msr(self._h, n, v))

    @property
    def pc(self):
        """Address of the next instruction, or of the current one inside a hook."""
        return lib.pc(self._h)

    @pc.setter
    def pc(self, v):
        self.reg["pc" if "pc" in self.reg else "rip"] = v

    @property
    def count(self):
        """Instructions executed so far, which is also the clock of the machine."""
        return lib.count(self._h)

    def map(self, at, len, rights_="rwx", data=None):
        """Maps zeroed memory, or `data` followed by zeros."""
        _check(lib.map(self._h, at, len, rights(rights_)))
        if data:
            self.write(at, data)

    def map_host(self, at, memory, rights_="rwx"):
        """Maps memory of this Python process, shared in both directions.

        `memory` is a writable buffer (bytearray, mmap, ctypes array) that starts at a page
        boundary, or a pair (address, length).
        """
        if isinstance(memory, tuple):
            p, n = memory
        else:
            n = len(memoryview(memory).cast("B"))
            memory = (c_uint8 * n).from_buffer(memory)
            p = ctypes.addressof(memory)
        _check(lib.map_host(self._h, at, n, rights(rights_), p))
        self._keep["host", at] = memory

    def device(self, at, len, read=None, write=None):
        """Maps device registers.

        `read(m, offset, len)` returns a number. `write(m, offset, len, value)` receives one.
        """
        r = _READ(lambda _, a, n, u: self._guard(lambda: int(read(self, a, n) or 0) & (1 << 64) - 1, 0)) if read else None
        w = _WRITE(lambda _, a, n, v, u: self._guard(lambda: write(self, a, n, v), None)) if write else None
        _check(lib.map_device(self._h, at, len, ctypes.cast(r, c_void_p) if r else None, None, ctypes.cast(w, c_void_p) if w else None, None))
        self._keep["device", at] = (r, w)

    def unmap(self, at, len):
        _check(lib.unmap(self._h, at, len))

    def protect(self, at, len, rights_):
        _check(lib.protect(self._h, at, len, rights(rights_)))

    def regions(self):
        """All mapped memory as (first address, last address, rights)."""
        n = lib.regions(self._h, None, 0)
        r = (_Region * n)()
        n = min(n, lib.regions(self._h, r, n))
        return [(x.first, x.last, "".join(c for c, b in RIGHTS.items() if x.rights & b)) for x in r[:n]]

    def read(self, at, len, virtual=False):
        b = ctypes.create_string_buffer(len)
        _check((lib.read_virtual if virtual else lib.read)(self._h, at, b, len))
        return b.raw

    def write(self, at, data, virtual=False):
        if isinstance(data, int):
            raise TypeError(f"write expects bytes. For a number, use ({data:#x}).to_bytes(8, 'little')")
        data = bytes(data)
        _check((lib.write_virtual if virtual else lib.write)(self._h, at, data, len(data)))

    def translate(self, at):
        """Translates an address through the page tables of the program."""
        to = c_uint64()
        _check(lib.translate(self._h, at, byref(to)))
        return to.value

    def own_pages(self, yes=True):
        """Lets hooks for "page" translate addresses. They return (physical address, rights)."""
        _check(lib.own_pages(self._h, yes))

    def forget_pages(self, first=0, last=(1 << 64) - 1):
        _check(lib.forget_pages(self._h, first, last))

    def forget_code(self):
        """Has to be called after code in memory from `map_host` was changed."""
        _check(lib.forget_code(self._h))

    def limit_memory(self, n):
        _check(lib.limit_memory(self._h, n))

    def text(self, at):
        """Disassembles the instruction at an address. Returns its text and length, or None."""
        n = c_uint32()
        s = lib.text(self._h, at, byref(n))
        return None if s is None else (s.decode(), n.value)

    def _guard(self, f, other):
        # an error in a hook ends the run and is raised by `run`
        try:
            return f()
        except BaseException as e:
            self._bad.append(e)
            lib.stop(self._h)
            return other

    def _wrap(self, f, insn):
        def heard(e):
            mine = _event(e)
            r = f(self, mine)
            if _uses(mine) > 2:
                mine._keep()
            if insn:
                return r is True
            if r is False:
                return 0
            if r is None or r is True:
                if mine.kind_bit & _ANSWERS:
                    e.value, e.more = mine.value, mine.more
            elif isinstance(r, tuple):
                e.value, e.more = r[0], rights(r[1])
            else:
                e.value = int(r) & (1 << 64) - 1
            return 1

        def call(_, e, user):
            return self._guard(lambda: heard(e.contents), 0)

        return _CALL(call)

    def _hooked(self, id, call):
        if not id:
            raise Bad(lib.error().decode())
        self._keep[id] = call
        return id

    def hook(self, what, f, at=None):
        """Calls `f(m, event)` for the given kinds of events. Returns a number for `unhook`."""
        c = self._wrap(f, False)
        return self._hooked(lib.hook(self._h, kinds(what), *place(at), c, None), c)

    def hook_insn(self, what, f, at=None):
        """Calls `f(m, event)` before every instruction of one kind.

        `what` is the name of an x86 instruction, (mask, value) for the first 4 bytes on other
        processors, or (mask, value, length).
        """
        c = self._wrap(f, True)
        if isinstance(what, str):
            return self._hooked(lib.hook_insn(self._h, what.encode(), *place(at), c, None), c)
        mask, value, *n = what
        return self._hooked(lib.hook_word(self._h, mask, value, n[0] if n else 4, *place(at), c, None), c)

    def on(self, what, at=None):
        """Decorator form of `hook`."""
        return lambda f: (self.hook(what, f, at), f)[1]

    def on_insn(self, what, at=None):
        return lambda f: (self.hook_insn(what, f, at), f)[1]

    def unhook(self, id):
        _check(lib.unhook(self._h, id))
        self._keep["old"] = self._keep.pop(id, None)

    def run(self, start=None, until=(), count=0, seconds=None):
        """Runs from `start`, or continues from the current address.

        The run ends when one of the addresses in `until` is next, when `count` instructions have
        run, or after `seconds`.
        """
        until = (until,) if isinstance(until, int) else tuple(until)
        if until != self._stops[0]:
            self._stops = until, (c_uint64 * len(until))(*until)
        stops = self._stops[1]
        begin = byref(c_uint64(start)) if start is not None else None
        # Ctrl+C is only delivered between two calls, so a long run is split into slices
        slices = seconds is None and self._deep == 0 and not 0 < count < 1_000_000 and threading.get_ident() == _MAIN
        last = self.count + count if slices and count else 0
        micros = 250_000 if slices else max(1, int(seconds * 1e6)) if seconds is not None else 0
        e = _End()
        self._deep += 1
        try:
            while True:
                r = lib.run(self._h, begin, stops, len(until), count, micros, byref(e))
                if self._bad:
                    raise self._bad.pop(0)
                if r < 0:
                    raise Bad(lib.error().decode())
                if not (slices and r == 3):
                    break
                begin = None
                if self.pc in until:
                    e.kind = ENDS.index("address")
                    break
                if count and last <= self.count:
                    e.kind = ENDS.index("count")
                    break
                count = last - self.count if count else 0
        finally:
            self._deep -= 1
            self._bad.clear()
        return End(e, self.pc)

    def step(self, count=1):
        return self.run(count=count)

    def stop(self):
        """Ends the run before the next instruction. May be called from other threads."""
        lib.stop(self._h)

    @property
    def deliver(self):
        """Sends unhandled exceptions to the program's own handlers. Not supported on TriCore."""
        return self._deliver

    @deliver.setter
    def deliver(self, yes):
        _check(lib.deliver(self._h, bool(yes)))
        self._deliver = bool(yes)

    def interrupt(self, number):
        """Raises an external interrupt. Returns False if the program does not accept it now.

        `number` is the vector on x86, the exception on Cortex-M, the cause on RISC-V, the line on
        MIPS, the level on 68k and SPARC, and the code on s390x. On PowerPC, 0 is external, 1 the
        timer and 2 critical. On other ARM processors, 0 is IRQ, 1 FIQ and 2 SError.
        """
        return _check(lib.interrupt(self._h, number)) == 1

    def context(self):
        """Saves all registers, for `set_context`."""
        return Context(lib.context(self._h), lib.context_free)

    def set_context(self, x):
        if not isinstance(x, Context):
            raise Bad(f"set_context expects the result of context(), not {x!r}")
        _check(lib.set_context(self._h, x._p))

    def snapshot(self):
        """Saves the whole machine. This is cheap, since unmodified pages are shared."""
        return Snapshot(lib.snapshot(self._h), lib.snapshot_free)

    def restore(self, s):
        if not isinstance(s, Snapshot):
            raise Bad(f"restore expects the result of snapshot(), not {s!r}")
        _check(lib.restore(self._h, s._p))

    def save(self):
        """Serializes the machine to bytes: registers, memory and time."""
        n = c_size_t()
        p = _there(lib.save(self._h, byref(n)))
        try:
            return ctypes.string_at(p, n.value)
        finally:
            lib.bytes_free(p, n.value)

    @classmethod
    def load(cls, data):
        h = _there(lib.load(bytes(data), len(data)))
        n = data[8]
        return cls(bytes(data[9:9 + n]).decode(), _handle=h)
