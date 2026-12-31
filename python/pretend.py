"""Python interface of Pretend.

Rules, for `pretend teach`:

    from pretend import syscall, function, at, instruction, network, PASS

    @syscall("NtQueryLicenseValue")
    def license_value(m, name, kind, data, size, needed):
        if name.text() != "Kernel-ProductInfo":
            return m.STATUS_OBJECT_NAME_NOT_FOUND
        kind.u32 = 4
        data.u32 = 48
        needed.u32 = 4
        return 0

Scripts, for `pretend script` or standalone. Standalone scripts need the program `pretend` on the
path or in PRETEND_BIN:

    from pretend import session
    s = session()
    m = s.at("main@0").each("input[0]", range(256)).until("check").where("al==[rbx]").only()
    print(m.run())
"""

import base64
import inspect
import io
import json
import os
import re
import signal
import socket
import struct
import sys
import threading
import time
import traceback


class _Pass:
    def __repr__(self):
        return "PASS"


PASS = _Pass()
"""Returned by a rule to keep the default behavior."""

STATUS = {
    "STATUS_SUCCESS": 0, "STATUS_PENDING": 0x103, "STATUS_MORE_ENTRIES": 0x105, "STATUS_TIMEOUT": 0x102,
    "STATUS_NO_MORE_ENTRIES": 0x8000001A, "STATUS_BUFFER_OVERFLOW": 0x80000005, "STATUS_NO_MORE_FILES": 0x80000006,
    "STATUS_UNSUCCESSFUL": 0xC0000001, "STATUS_NOT_IMPLEMENTED": 0xC0000002, "STATUS_INVALID_INFO_CLASS": 0xC0000003,
    "STATUS_INFO_LENGTH_MISMATCH": 0xC0000004, "STATUS_ACCESS_VIOLATION": 0xC0000005, "STATUS_INVALID_HANDLE": 0xC0000008,
    "STATUS_INVALID_PARAMETER": 0xC000000D, "STATUS_NO_SUCH_FILE": 0xC000000F, "STATUS_END_OF_FILE": 0xC0000011,
    "STATUS_NO_MEMORY": 0xC0000017, "STATUS_ACCESS_DENIED": 0xC0000022, "STATUS_BUFFER_TOO_SMALL": 0xC0000023,
    "STATUS_OBJECT_TYPE_MISMATCH": 0xC0000024, "STATUS_OBJECT_NAME_INVALID": 0xC0000033,
    "STATUS_OBJECT_NAME_NOT_FOUND": 0xC0000034, "STATUS_OBJECT_NAME_COLLISION": 0xC0000035,
    "STATUS_OBJECT_PATH_NOT_FOUND": 0xC000003A, "STATUS_PORT_NOT_SET": 0xC0000353, "STATUS_NOT_FOUND": 0xC0000225,
    "STATUS_NOT_SUPPORTED": 0xC00000BB, "STATUS_CONNECTION_REFUSED": 0xC0000236, "STATUS_NETWORK_UNREACHABLE": 0xC000023C,
}
ERRNO = {
    "EPERM": 1, "ENOENT": 2, "ESRCH": 3, "EINTR": 4, "EIO": 5, "ENXIO": 6, "EBADF": 9, "ECHILD": 10, "EAGAIN": 11,
    "ENOMEM": 12, "EACCES": 13, "EFAULT": 14, "EEXIST": 17, "ENODEV": 19, "ENOTDIR": 20, "EISDIR": 21, "EINVAL": 22,
    "EMFILE": 24, "ENOTTY": 25, "ENOSPC": 28, "ESPIPE": 29, "EROFS": 30, "EPIPE": 32, "ERANGE": 34, "ENOSYS": 38,
    "ENOTEMPTY": 39, "ENOTSOCK": 88, "EOPNOTSUPP": 95, "EADDRINUSE": 98, "ENETUNREACH": 101, "ECONNRESET": 104,
    "ENOTCONN": 107, "ETIMEDOUT": 110, "ECONNREFUSED": 111, "EINPROGRESS": 115,
}


def _number(fmt):
    size = struct.calcsize(fmt)

    def get(self):
        return struct.unpack((">" if self.m.big else "<") + fmt, self.m.read(self, size))[0]

    def put(self, v):
        mask = (1 << 8 * size) - 1
        if fmt[-1] in "fd":
            self.m.write(self, struct.pack((">" if self.m.big else "<") + fmt, v))
        else:
            self.m.write(self, (int(v) & mask).to_bytes(size, "big" if self.m.big else "little"))

    return property(get, put)


class Val(int):
    """An integer that also works as an address: `p.u32`, `p.text()`, `p.bytes(16)`."""

    def __new__(cls, v, m):
        o = int.__new__(cls, v)
        o.m = m
        return o

    u8, u16, u32, u64 = map(_number, "BHIQ")
    i8, i16, i32, i64 = map(_number, "bhiq")
    f32, f64 = map(_number, "fd")

    @property
    def ptr(self):
        return Val(self.u64 if self.m.bits == 64 else self.u32, self.m)

    @ptr.setter
    def ptr(self, v):
        if self.m.bits == 64:
            self.u64 = v
        else:
            self.u32 = v

    @property
    def signed(self):
        n = self.m.bits
        return int(self) - (1 << n) if self >> (n - 1) & 1 else int(self)

    @property
    def int32(self):
        v = int(self) & 0xFFFFFFFF
        return v - (1 << 32) if v >> 31 else v

    def __add__(self, o):
        return Val(int(self) + int(o), self.m)

    def __sub__(self, o):
        return Val(int(self) - int(o), self.m)

    def bytes(self, n):
        return self.m.read(self, n)

    read = bytes

    def write(self, data):
        self.m.write(self, data)

    def _until(self, zero, most):
        """Reads up to a terminator of one or two bytes.

        No read crosses into the next page, which may be unmapped.
        """
        out, at, w, n = bytearray(), int(self), len(zero), 256
        while len(out) < most:
            from_ = len(out) // w * w
            part = self.m.read(at, min(n, 4096 - at % 4096))
            out += part
            at += len(part)
            i = out.find(zero, from_)
            while i % w and i > 0:
                i = out.find(zero, i + 1)
            if i >= 0:
                return bytes(out[: min(i, most)])
            n = 4096
        return bytes(out[:most])

    def cstr(self, max=65536):
        """Bytes up to the terminating zero."""
        return self._until(b"\0", max)

    def text(self, max=65536):
        """The string at this address. On Windows, UTF-16 and UNICODE_STRING are detected."""
        if self == 0:
            return ""
        if self.m.windows:
            head = self.m.peek(self, 16)
            if len(head) == 16:
                n, cap = struct.unpack("<HH", head[:4])
                p = struct.unpack("<Q", head[8:])[0] if self.m.bits == 64 else struct.unpack("<I", head[4:8])[0]
                if n <= cap and n % 2 == 0 and p > 0xFFFF:
                    s = self.m.peek(p, n)
                    if len(s) == n:
                        return s.decode("utf-16-le", "replace")
            if len(head) > 3 and head[1] == 0 and head[0]:
                return self.wide(max)
        return self.cstr(max).decode("utf-8", "replace")

    def wide(self, max=65536):
        return self._until(b"\0\0", 2 * max).decode("utf-16-le", "replace")


class Operand:
    """One operand of an instruction.

    `value` can be read and set, `size` is in bytes. `bytes` has the order of memory for memory
    operands and is little-endian for registers.
    """

    def __init__(self, m, d):
        self.m, self.kind, self.name, self.size, self.addr = m, d["kind"], d.get("name"), d["size"], d.get("addr")
        self._value = d.get("value")

    @property
    def bytes(self):
        if self.kind == "mem":
            return self.m.read(self.addr, self.size)
        if self.kind == "reg":
            return self.m._get("regbytes", self.name)
        return int(self._value).to_bytes(max(self.size, 8), "little")[: self.size]

    @bytes.setter
    def bytes(self, b):
        if self.kind == "mem":
            self.m.write(self.addr, b)
        else:
            self.m._ask({"setbytes": [self.name, bytes(b).hex()]})

    @property
    def _order(self):
        return "big" if self.kind == "mem" and self.m.big else "little"

    @property
    def value(self):
        return int.from_bytes(self.bytes, self._order) if self.kind != "imm" else int(self._value)

    @value.setter
    def value(self, v):
        self.bytes = (int(v) & ((1 << 8 * self.size) - 1)).to_bytes(self.size, self._order)


class Instruction:
    def __init__(self, m, d):
        self.name, self.text = d["name"], d["text"]
        self.bytes = bytes.fromhex(d["bytes"])
        self.ops = [Operand(m, o) for o in d["ops"]]


_REGS = {"rip", "eip", "pc", "eflags", "rflags", "zf", "cf", "sf", "of", "pf", "af", "fs_base", "gs_base"}
for _r in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
    _REGS |= {"r" + _r, "e" + _r, _r}
for _i in range(8, 16):
    _REGS |= {f"r{_i}", f"r{_i}d", f"r{_i}w", f"r{_i}b"}
_REGS |= {"al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "sil", "dil", "bpl", "spl"}
_REGS |= {f"k{_i}" for _i in range(8)}


class _Keep:
    """State of the rules. It belongs to the moment: going back in time restores the old values."""

    def __init__(self, m):
        self._m = m

    def _text(self, name):
        return self._m._get("keep", name, {"keep": [name]})

    def get(self, name, other=None):
        v = self._text(name)
        return other if v is None else json.loads(v)

    def __getitem__(self, name):
        v = self._text(name)
        if v is None:
            raise KeyError(name)
        return json.loads(v)

    def __setitem__(self, name, v):
        self._m._ask({"keep": [name, json.dumps(v)]})

    def __delitem__(self, name):
        self._m._ask({"keep": [name, None]})

    def __contains__(self, name):
        return self._text(name) is not None


class Live:
    """The paused machine inside a rule. Registers are attributes: `m.rax`, `m.eax = 1`."""

    def __init__(self, ask, info):
        d = self.__dict__
        d["_send"], d["_known"], d["_late"], d["keep"] = ask, info["known"], [], _Keep(self)
        for k in ("bits", "windows", "now", "big", "x86"):
            d[k] = info[k]

    def _tell(self, q):
        if self._late:
            q["late"] = self._late.copy()
            self._late.clear()
        return self._send(q)

    def _ask(self, q):
        """Sends a request that changes the machine."""
        self._known.clear()
        return self._tell(q)

    def _get(self, kind, what, q=None):
        """Sends a request that only reads, and caches the answer."""
        k = f"{kind} {what}"
        if k in self._known:
            return _plain(self._known[k])
        v = self._known[k] = self._tell(q or {kind: what})
        return v

    def read(self, at, n):
        b = self.peek(at, n)
        if len(b) < n:
            raise MemoryError(f"only {len(b)} of {n} bytes can be read at {int(at):#x}")
        return b

    def peek(self, at, n):
        """Like `read`, but returns only the bytes that are mapped instead of failing."""
        at, n = int(at), int(n)
        k = f"read {at} {n}"
        return _plain(self._known[k]) if k in self._known else self._tell({"read": [at, n]})

    def write(self, at, data):
        self._ask({"write": [int(at), bytes(data).hex()]})

    def alloc(self, n):
        """Allocates zeroed memory in the program, for example for results."""
        return Val(self._ask({"alloc": int(n)}), self)

    def at(self, addr):
        return Val(addr, self)

    def eval(self, text):
        """Evaluates an expression as used in conditions: `m.eval("[rsp+8]")`."""
        return Val(self._get("eval", text), self)

    def input(self, n=1):
        """Takes the next bytes of standard input. Returns fewer or none at its end."""
        return self._ask({"input": int(n)})

    def output(self, data, error=False):
        """Writes to the standard output of the program, or to its standard error."""
        data = data.encode() if isinstance(data, str) else bytes([data & 255]) if isinstance(data, int) else bytes(data)
        self._ask({"output": [2 if error else 1, data.hex()]})

    def exit(self, code=0):
        """Ends the program."""
        self._ask({"exit": int(code)})

    def interrupt(self, number):
        """Raises an external interrupt in raw code, delivered as soon as the program allows it."""
        self._ask({"interrupt": int(number)})

    def pause(self, *why):
        """Stops the run here for inspection. The next run continues."""
        self._ask({"pause": " ".join(str(w) for w in why)})

    def say(self, *text):
        """Adds a remark to the log of the session."""
        self._ask({"say": " ".join(map(str, text))})

    def file(self, path):
        """Contents of a file inside the machine, or None if it does not exist."""
        return self._ask({"file": path})

    def write_file(self, path, data):
        self._ask({"setfile": [path, bytes(data).hex()]})

    def last_error(self, code):
        """Sets the value of GetLastError after this call (Windows)."""
        self._ask({"last_error": int(code)})

    def __getattr__(self, n):
        if n in STATUS:
            return STATUS[n]
        if n in ERRNO:
            return -ERRNO[n]
        if not self.x86 and not n.startswith(("arg", "_")):
            v = self._get("reg", n.lower())
            return v if isinstance(v, bytes) else Val(v, self)
        if n.lower() in _REGS or n.startswith("arg"):
            return Val(self._get("eval", n.lower()), self)
        if n.startswith(("xmm", "ymm", "zmm")):
            return self._get("regbytes", n)
        raise AttributeError(n)

    def __setattr__(self, n, v):
        if not self.x86:
            whole = isinstance(v, int)
            self._ask({"set": [n.lower(), v & 0xFFFFFFFFFFFFFFFF]} if whole else {"setbytes": [n.lower(), bytes(v).hex()]})
        elif n.startswith(("xmm", "ymm", "zmm")):
            self._ask({"setbytes": [n, bytes(v).hex()]})
        elif n.lower() in _REGS:
            self._known.clear()
            self._late.append([n.lower(), int(v) & 0xFFFFFFFFFFFFFFFF])
        else:
            raise AttributeError(f"the machine has no register {n}")


_rules = []

_FORMS = {
    "at": (0, 0, "def rule(m)"),
    "instruction": (1, 1, "def rule(m, insn)"),
    "network": (1, 2, "def rule(m, data) or def rule(m, host, data)"),
    "device": (3, 3, "def rule(m, at, size, value)"),
    "port": (3, 3, "def rule(m, port, size, value)"),
    "path": (0, 0, "def rule(j)"),
}


def _rule(kind, name, **more):
    if callable(name):
        raise TypeError(f'@{kind} needs a name or an address: @{kind}("...")')

    def add(f):
        ps = list(inspect.signature(f).parameters.values())
        args = [p.name for p in ps[1:]]
        least, most, form = _FORMS.get(kind, (0, 99, "def rule(m, ...)"))
        if not ps or not least <= len(args) <= most:
            raise TypeError(f"{f.__name__}{inspect.signature(f)} does not fit @{kind}, expected {form}")
        _rules.append({"kind": kind, "name": str(name) if not isinstance(name, int) else hex(name), "args": args, "f": f, "doc": f.__name__, **more})
        return f

    return add


def syscall(name):
    """Answers a system call. The function receives `m` and as many arguments as it declares."""
    return _rule("syscall", name)


def function(name, stdcall=None):
    """Replaces a library function, given as `module!name`.

    Functions of system libraries on 32-bit Windows remove their arguments from the stack (stdcall).
    `stdcall=False` changes that.
    """
    return _rule("function", name, stdcall=stdcall)


def at(address, when=None):
    """Runs before the instruction at an address or function. May change registers and memory."""
    return _rule("at", address, when=when)


def instruction(name):
    """Implements an instruction that the engine does not know.

    The function receives `m` and the instruction, with its operands in `ops`. In the Windows kernel
    this also works for `rdmsr` and `wrmsr`, where PASS leaves the instruction to the machine.
    """
    return _rule("instruction", name)


def device(address, size=0x1000):
    """Simulates the registers of a device in code without an operating system.

    The function receives `m`, the address, the size in bytes and the value. The value is None for a
    read, and the function then returns the result.
    """
    return _rule("device", f"{address:#x}+{size:#x}")


class Registers:
    """A device whose registers keep what the program writes, a start for a model of any device.

        clock = Registers(0x40023800, 0x400, ready={0x00: 0x02020000})

        @clock.writes(0x40)
        def enabled(m, value): ...

    `reset` holds the first values, `ready` bits that always read as 1, `clear` bits that always
    read as 0, all by the offset of the register. A function for reads returns the value, one for
    writes may return the value to keep.
    """

    def __init__(self, base, size=0x400, reset=None, ready=None, clear=None):
        self.base, self.size, self.reset = base, size, reset or {}
        self.ready, self.clear, self._reads, self._writes = ready or {}, clear or {}, {}, {}
        _rules.append({
            "kind": "device", "name": f"{base:#x}+{size:#x}", "args": ["at", "size", "value"], "f": self._rule,
            "doc": f"{type(self).__name__.lower()} at {base:#x}",
        })

    def reads(self, offset):
        return lambda f: self._reads.setdefault(offset, f)

    def writes(self, offset):
        return lambda f: self._writes.setdefault(offset, f)

    def get(self, m, offset):
        return m.keep.get(f"{self.base + offset:#x}", self.reset.get(offset, 0))

    def set(self, m, offset, value):
        m.keep[f"{self.base + offset:#x}"] = value & 0xFFFFFFFF

    def _rule(self, m, at, size, value):
        low = (at - self.base) % 4
        offset, shift, mask = at - self.base - low, 8 * low, (1 << 8 * size) - 1
        if value is None:
            v = self._reads[offset](m) if offset in self._reads else self.get(m, offset)
            v = (0 if v is None else int(v)) | self.ready.get(offset, 0)
            return (v & ~self.clear.get(offset, 0)) >> shift & mask
        new = self.get(m, offset) & ~(mask << shift) | (value & mask) << shift
        if offset in self._writes:
            kept = self._writes[offset](m, new)
            new = new if kept is None else int(kept)
        self.set(m, offset, new)


class Uart(Registers):
    """A serial port: what the program sends becomes its output, standard input is what it receives.

        Uart(0x40004400, data=0x04, status=0x00, received=0x20, free=0xC0)

    `received` are the status bits for a byte that waits, `free` those for an empty transmitter. The
    function given to `sends` gets each byte instead of the output. `feed(m, data)` lets bytes arrive
    from anywhere, and `interrupt` is raised for each of them.
    """

    def __init__(self, base, data, status, received, free=0, interrupt=None, size=0x400, input=True, **more):
        super().__init__(base, size, **more)
        self.data, self.received, self.free, self.interrupt, self.input = data, received, free, interrupt, input
        self._sent = None
        self.reads(data)(self._take)
        self.writes(data)(self._send)
        self.reads(status)(lambda m: self.get(m, status) & ~received | free | (received if self._waits(m) else 0))

    def sends(self, f):
        self._sent = f
        return f

    def feed(self, m, data):
        m.keep[f"{self.base:#x} waits"] = self._queue(m) + data.hex()
        if self.interrupt is not None:
            for _ in data:
                m.interrupt(self.interrupt)

    def _queue(self, m):
        return m.keep.get(f"{self.base:#x} waits", "")

    def _waits(self, m):
        if not self._queue(m) and self.input:
            m.keep[f"{self.base:#x} waits"] = m.input(1).hex()
        return self._queue(m) != ""

    def _take(self, m):
        if not self._waits(m):
            return 0
        q = self._queue(m)
        m.keep[f"{self.base:#x} waits"] = q[2:]
        return int(q[:2], 16)

    def _send(self, m, value):
        b = value & 0xFF
        self._sent(m, b) if self._sent else m.output(bytes([b]))


class Timer(Registers):
    """A timer that counts instructions: `count` is the offset of its counter.

    `every` is the number of instructions per step, and `done` a dictionary with the offset of the
    status register and the bits that are set once the counter has reached the value at `limit`. A
    write to that register clears them and begins to count anew.
    """

    def __init__(self, base, count, every=1, limit=None, done=None, size=0x400, **more):
        super().__init__(base, size, **more)
        self.count, self.every, self.limit = count, max(int(every), 1), limit
        self.reads(count)(self._now)
        self.writes(count)(lambda m, v: self._start(m, v))
        for offset, bits in (done or {}).items():
            self.reads(offset)(lambda m, o=offset, b=bits: self.get(m, o) | (b if self._over(m) else 0))
            self.writes(offset)(lambda m, v: self._start(m, 0))

    def _start(self, m, value):
        m.keep[f"{self.base:#x} from"] = m.now - value * self.every
        return value

    def _steps(self, m):
        return (m.now - m.keep.get(f"{self.base:#x} from", 0)) // self.every

    def _now(self, m):
        top = self.get(m, self.limit) if self.limit is not None else 0
        return self._steps(m) % (top + 1) if top else self._steps(m) & 0xFFFFFFFF

    def _over(self, m):
        return self.limit is not None and self._steps(m) > self.get(m, self.limit)


class Flash(Registers):
    """The controller of a flash memory: never busy, unlocked by any key.

    The flash itself is memory. A write to it needs no model, and `erase(m, start, size)` fills a
    sector with 0xFF from the function that recognizes the command.
    """

    def __init__(self, base, status, busy=0, control=None, locked=0, size=0x400, **more):
        clear = {status: busy, **({control: locked} if control is not None else {})}
        super().__init__(base, size, clear=clear, **more)

    def erase(self, m, start, size):
        m.write(start, b"\xff" * size)


def port(number, count=1):
    """Simulates `count` x86 I/O ports starting at `number` (in and out), like `device`."""
    return _rule("port", f"{number:#x}+{count:#x}")


def network(host, raw=False):
    """Simulates the other side of connections to `host:port`, where `*` is a wildcard.

    The function receives `m`, the host if it has three parameters, and the bytes the program sent,
    which are b"" on connect. It returns bytes, None to stay silent, or (bytes, True) to close the
    connection afterwards.

    TLS is terminated first, so the function works with plain text. `raw=True` leaves it untouched.
    """
    if isinstance(host, str) and ":" not in host and not host.endswith("*"):
        host += ":*"
    if isinstance(host, str) and host.startswith("localhost:"):
        host = "127.0.0.1" + host[9:]
    return _rule("network", host, raw=raw)


def simplify(before, after, width=None, trust=False):
    """Rewrites recovered functions: `simplify("x + y - 2*(x & y)", "x ^ y")`.

    It works as a statement and above a function. A name stands for any value, one in capitals only
    for a constant, and `if` after the second text adds a condition on constants. The rule is proven
    for every width when it is taught, or for `width` bits, and a wrong one is refused with values
    that show it. One without a proof is only used where the numbers in the code prove it.
    `trust=True` skips the proof and uses the rule everywhere.
    """
    _rules.append({
        "kind": "simplify", "name": f"{before} => {after}", "args": [], "f": None, "doc": f"{before} => {after}",
        "width": width, "trust": bool(trust),
    })
    return lambda f: f


def clean_pass(f=None, trust=False):
    """Changes recovered functions: `@clean_pass` above `def rule(f)`, where `f` is a `Code`.

    The pass runs after the built-in simplification of every function that `lift` recovers, and again
    after it has worked on the changes. Pretend refuses the changes if the function would do something
    else afterwards. With `@clean_pass(trust=True)` only calls decide that and no made-up values, for a
    pass that knows more about the program. A pass that needs more than 5 s of processor time for a
    function, or 25 s on the clock, is left out until its file is taught again.
    """
    if f is None:
        return lambda f: clean_pass(f, trust)
    _rules.append({"kind": "pass", "name": f.__name__, "args": ["f"], "f": f, "doc": f.__name__, "trust": bool(trust)})
    return f


def path(where):
    """Says where a jump goes that recovery cannot follow: `@path` above `def rule(j)`, where `j` is a `Jump`.

    `@path` alone is asked about every jump or call that would stay open, `@path(0x401234)` or
    `@path("check+0x40")` about one jump, which may also be a conditional one, before anything else is
    tried there. The rule returns

    - an address, or several: it goes there and nowhere else,
    - `{term: number}` or `{term: [numbers]}`: this value is always one of these. The targets are
      calculated from it, which is the better answer because it is easier to get right,
    - `j.keys("rsi", "stack-0x10:8")`: the function is followed again, and copies of the same code
      stay apart that have other values there,
    - None if it does not know.

    What a rule says counts as true. `lift` names it below the code, and compares the result with the
    calls of the run.
    """
    if callable(where):
        return _rule("path", "every open jump")(where)
    return _rule("path", where)


class _Tree:
    """What `Term` and `Value` have in common: they are made of `args`."""

    def walk(self):
        """This value and everything that it is made of, each once."""
        seen, work = {}, [self]
        while work:
            t = work.pop()
            if id(t) not in seen:
                seen[id(t)] = t
                work += reversed(t.args)
        return list(seen.values())

    def find(self, *ops):
        """Those of them with one of these operations: `j.target.find("load")`."""
        return [t for t in self.walk() if t.op in ops]


class Term(_Tree):
    """A value at a `Jump`, made of other ones.

    `op` is the word of the operation as in a `Value`, or `start` (what a place holds when the function
    begins), `join` (what it holds where ways meet at `at`), `load` (`args[0]` is the address), `out`
    (a result of the instruction or call at `at`) and `after` (what a place holds after it). `place` is
    that place, `const` the number if it is known, `args` what it is made of.
    """

    def __init__(self, jump, row):
        self._jump = jump
        self.op, self.type, self._args, self.const, self.place, self.at, self._text = row

    def __repr__(self):
        return self._show(5)

    def _show(self, deep):
        if self.op == "con":
            return f"{self.const:#x}"
        if self.op == "stack":
            return f"stack{self.const - (self.const >> 63 << 64):+#x}"
        if self.place or self.op == "out":
            return f"<{self._text}>"
        return f"{self.op}({', '.join(a._show(deep - 1) for a in self.args) if deep else '...'})"

    @property
    def args(self):
        return [self._jump._terms[a] for a in self._args]

    def leaves(self):
        """What it depends on and is not known."""
        return [t for t in self.walk() if not t._args and t.const is None]


_WORDS = {
    64: "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split(),
    32: "eax ecx edx ebx esp ebp esi edi".split(),
}


class Jump:
    """A jump or call without a known target, inside of a `path` rule.

    `at` is its address, `call` whether it is a call, `target` the `Term` that it goes to (a `select`
    between two addresses, if `@path(ADDRESS)` names a jump with a condition), `went` where
    it went in the runs so far, `why` the reason why it is open, which is empty for `@path(ADDRESS)`.
    `j["rsi"]` and `j["stack-0x10"]` are the values of registers and of memory that belongs to the
    function, distances count from the stack pointer at its start. `places` lists what is known.
    """

    def __init__(self, ask, d):
        self._ask, self.at, self.call, self.why, self.went, self.bits = ask, d["at"], d["call"], d["why"], d["went"], d["bits"]
        self._terms = [Term(self, v) for v in d["values"]]
        self.target = self._terms[d["target"]]
        self.places = {n: self._terms[v] for n, v in zip(_WORDS[self.bits], d["registers"])}
        self.places.update((n, self._terms[v]) for n, v in d["words"])

    def __repr__(self):
        return f"<{'call' if self.call else 'jump'} at {self.at:#x} to {self.target!r}>"

    def __getitem__(self, place):
        for n, t in self.places.items():
            if place in (n, n.partition(":")[0]):
                return t
        raise KeyError(f"nothing is known about {place}, only about {', '.join(self.places)}")

    def read(self, address, size):
        """Memory of the moment that the function is recovered from. Shorter if it ends before."""
        return self._ask({"read": [address, size]})

    def now(self, term):
        """What a `load` finds in this memory, or None if its address is not known or nothing is there."""
        at, size = term.args[0].const if term.op == "load" else None, int(term.type[1:]) + 7 >> 3
        b = b"" if at is None else self.read(at, size)
        return int.from_bytes(b, "little") if len(b) == size else None

    def word(self, address, size=None):
        """A number from there, as wide as an address or with `size` bytes."""
        size = size or self.bits // 8
        b = self.read(address, size)
        if len(b) < size:
            raise ValueError(f"nothing is mapped at {address + len(b):#x}")
        return int.from_bytes(b, "little")

    def keys(self, *places):
        """The answer that copies of the same code stay apart which differ in these places."""
        return {"keys": list(places)}

    def _answer(self, a):
        whole = 0xFFFFFFFFFFFFFFFF
        numbers = lambda v: [int(v) & whole] if isinstance(v, int) else [int(n) & whole for n in v]  # noqa: E731
        if a is None or a is PASS:
            return None
        if not isinstance(a, dict):
            return {"to": numbers(a)}
        if not a or list(a) == ["keys"]:
            return a or None
        if not all(isinstance(t, Term) for t in a):
            raise TypeError(f"returned {a!r}, expected addresses, {{term: numbers}}, j.keys(...) or None")
        return {"are": [[self._terms.index(t), numbers(v)] for t, v in a.items()]}


_COMPARES = ("eq", "ne", "ult", "ule", "slt", "sle")
_ACCESSES = ("load", "store", "loadmask", "storemask")


def _type(op, args, other):
    """The type of a new value for which none is given."""
    if op in _COMPARES:
        return "i1"
    word = op.split(".")[0] if isinstance(op, str) else None
    if word in _ACCESSES[1:]:
        if args and isinstance(args[-1], Value):
            return args[-1].type
        raise ValueError(f'a number needs a type here, for example new("{op}", ..., type="i32")')
    # these make something else out of their arguments
    if word in (None, "load", "trunc", "zext", "sext", "raw", "splat", "lane", "turn", "eachturn"):
        return other
    return next((a.type for a in args[op == "select":] if isinstance(a, Value)), other)


def _const(op, type, v):
    """The number of a value, cut to its type."""
    if v is None:
        return None
    if op == "shuffle":
        return bytes(v)
    if op == "real" and isinstance(v, float):
        v = struct.pack("<f" if type == "f32" else "<d", v)
    if isinstance(v, (bytes, bytearray)):
        v = int.from_bytes(v, "little")
    return int(v) & (1 << int(type[1:])) - 1 if op in ("con", "image", "real", "wide") else v


def _sent(op, type, const):
    """The same for the engine, which reads no numbers of more than 64 bits."""
    if op == "wide" and const is not None:
        const = const.to_bytes(int(type[1:]) + 7 >> 3, "little")
    return "h:" + const.hex() if isinstance(const, bytes) else const


class Value(_Tree):
    """A value of a recovered function, the result of one operation.

    `op` is its word (add, load, call, con, param, ...) as `lift --show ir` writes it, so `load` is not
    `load.gs`, which adds the base of a segment to the address. `type` is one of i1 to i64, f32, f64, f80
    and v128 to v512, `args` the values it is made of, and `at` the address of the original instruction.
    `const` is the number of a constant, the distance of a stack slot or the address of an image. For
    `real` and `wide` it has the bits of the number or vector, and for `shuffle` it is the list as bytes.
    """

    def __init__(self, code, block, row):
        self._code, self.block = code, block
        self.id, self.op, self.type, self._args, const, self.at = row
        self.const = _const(self.op, self.type, _plain(const))

    def __repr__(self):
        more = "" if self.const is None else f" {self.const.hex() if isinstance(self.const, bytes) else hex(self.const)}"
        return f"v{self.id} = {self.op}{more} {' '.join(f'v{a}' for a in self._args)}".rstrip()

    @property
    def args(self):
        return [self._code[a] for a in self._args]

    @property
    def users(self):
        """The values that are made of this one."""
        return [v for v in self._code.values() if self.id in v._args]

    @property
    def name(self):
        return self._code.names.get(self.id)

    @name.setter
    def name(self, text):
        self._code.names[self.id] = text
        self._code._edits.append(["name", self.id, text])

    def set(self, op, *args, const=None):
        """Makes this value the result of another operation: `v.set("xor", x, y)`."""
        args, const = self._code._list(op, self.type, args, self), _const(op, self.type, const)
        self._code._edits.append(["set", self.id, op, args, _sent(op, self.type, const)])
        self.op, self._args, self.const = op, args, const

    def become(self, other):
        """Uses another value, or a number, wherever this one was used."""
        n = self._code._value(other, self.type, self)
        self._code._edits.append(["use", self.id, n])
        swap = lambda l: [n if a == self.id else a for a in l]  # noqa: E731
        for v in self._code.values():
            v._args = swap(v._args)
        for b in self._code.blocks:
            b._with = swap(b._with)
            for w in b.ways:
                w._args = swap(w._args)

    def new(self, op, *args, type=None, const=None):
        """A new value right before this one: `v.new("and", x, 0xff)`.

        `v.new("load", address, type="i32")` reads memory and `v.new("store", address, x)` writes it. A
        number that is stored needs a type as well.
        With another value in place of the word its operation is done again, which also works for a call:
        `v.new(call, x, y)`, or without arguments with its own.
        """
        return self._code._new(self, self.block, op, args, type or _type(op, args, self.type), const)

    def remove(self):
        """Takes the operation out of the function. Nothing may use its result once the pass is done."""
        if self.op == "param":
            raise ValueError(f"v{self.id} is a parameter and cannot be removed")
        if self._code._all.pop(self.id, None) is None:
            raise ValueError(f"v{self.id} was removed already")
        self._code._gone[self.id] = self
        self._code._edits.append(["remove", self.id])
        self.block.values.remove(self)


class Way:
    """Where the end of a block goes: the block `to`, `args` for its parameters, and the `numbers` of a
    switch that lead there, None for all others."""

    def __init__(self, block, to, args, numbers=None):
        self._block, self._to, self._args, self.numbers = block, to, args, numbers

    def __repr__(self):
        return f"{self.to!r}({', '.join(f'v{a}' for a in self._args)})"

    @property
    def to(self):
        return self._block._code._block(self._to)

    @property
    def args(self):
        return [self._block._code[a] for a in self._args]

    def go(self, to, *args):
        """Leads this way to another block, with values for its parameters."""
        self._to, self._args = to.id, self._block._values(to, args)
        self._block._code._edits.append(["way", self._block.id, self._block.ways.index(self), to.id, self._args])


class Block:
    """A stretch without jumps. `end` is jump, if, switch, ret, tail, stop or open.

    `ways` are the `Way`s out of it, for an `if` the first one is taken when the condition holds, and
    `to` only the blocks that they lead to. Other ways are set with `jump`, `branch`, `switch`, `ret`
    and `stop`. A way to a block with parameters is given as `(block, value, ...)`.
    """

    def __init__(self, code, d):
        self._code, self.id, self.at, self.end, self._with = code, d["id"], d["at"], d["end"], d["with"]
        self.params = [Value(code, self, v) for v in d["params"]]
        self.values = [Value(code, self, v) for v in d["values"]]
        numbers = d["numbers"] + [None] * len(d["to"])
        self.ways = [Way(self, to, args, n) for (to, args), n in zip(d["to"], numbers)]

    def __repr__(self):
        return f"b{self.id}"

    @property
    def to(self):
        return [w.to for w in self.ways]

    @property
    def args(self):
        """What the end uses: the condition, or the results."""
        return [self._code[a] for a in self._with]

    @property
    def into(self):
        """The blocks that lead here."""
        return [b for b in self._code.blocks if any(w._to == self.id for w in b.ways)]

    def new(self, op, *args, type=None, const=None):
        """A new value at the end of the block, as `Value.new`."""
        return self._code._new(None, self, op, args, type or _type(op, args, self._code.word), const)

    def param(self, type, values):
        """A new parameter: `b.param("i32", {block: value})` with a value for each block in `b.into`."""
        p = self._code._add(self, [self._code._next(), "param", type, [], None, self.at])
        self.params.append(p)
        given = [[b.id, self._code._value(v, type, None, b)] for b, v in values.items()]
        self._code._edits.append(["param", p.id, self.id, type, given])
        for b, v in given:
            for w in self._code._block(b).ways:
                w._args = w._args + [v] * (w._to == self.id)
        return p

    def choose(self, truth):
        """Removes the condition at the end: only one of the two ways is ever taken."""
        self._code._edits.append(["choose", self.id, bool(truth)])
        self.end, self._with, self.ways = "jump", [], [self.ways[0 if truth else 1]]

    def split(self, value):
        """Moves everything from a value on to a new block, and jumps there. Returns the new block."""
        new = self._code._empty(self._code._next(), value.at)
        self._code._edits.append(["split", self.id, value.id, new.id])
        i = self.values.index(value)
        self.values, new.values = self.values[:i], self.values[i:]
        new.end, new._with, new.ways = self.end, self._with, self.ways
        for x in new.values + new.ways:
            setattr(x, "_block" if isinstance(x, Way) else "block", new)
        self.end, self._with, self.ways = "jump", [], [Way(self, new.id, [])]
        return new

    def copy(self):
        """A second version of the block that nothing leads to yet: `way.go(b.copy(), *way.args)`.

        Later blocks get what they need from the version that was run.
        """
        new = self._code._empty(self._code._next(), self.at)
        now = {v.id: self._code._next() for v in self.params + self.values}
        self._code._edits.append(["copy", self.id, new.id, [[a, b] for a, b in now.items()]])
        swap = lambda l: [now.get(a, a) for a in l]  # noqa: E731
        for old, l in (self.params, new.params), (self.values, new.values):
            l += [self._code._add(new, [now[v.id], v.op, v.type, swap(v._args), v.const, v.at]) for v in old]
        new.end, new._with = self.end, swap(self._with)
        new.ways = [Way(new, w._to, swap(w._args), w.numbers) for w in self.ways]
        return new

    def jump(self, to, *args):
        """Ends the block with a jump."""
        self._end("jump", [], [(to, *args)], lambda w: w)

    def branch(self, condition, yes, no):
        """Ends the block with a condition: `b.branch(v, (x, a), y)`."""
        self._end("if", [condition], [yes, no], lambda w: [condition.id, *w])

    def switch(self, value, ways, other=None):
        """Ends the block with a switch: `b.switch(v, {1: x, 2: (y, a)}, other=z)`."""
        end = lambda w: [value.id, [[n, *w[2 * i:2 * i + 2]] for i, n in enumerate(ways)], w[2 * len(ways):] or None]  # noqa: E731
        self._end("switch", [value], [*ways.values()] + [other] * (other is not None), end, list(ways))

    def ret(self, *values):
        """Ends the function here with these results."""
        self._end("ret", values, [], lambda w: [[v.id for v in values]])

    def stop(self):
        """Says that the end of this block is never reached."""
        self._end("stop", [], [], lambda w: [])

    def _values(self, to, args):
        if len(args) != len(to.params):
            raise ValueError(f"{to!r} has {len(to.params)} parameters, not {len(args)}")
        return [self._code._value(a, p.type, None, self) for a, p in zip(args, to.params)]

    def _end(self, end, uses, ways, write, numbers=()):
        ways = [w if isinstance(w, tuple) else (w,) for w in ways]
        ways = [(w[0].id, self._values(w[0], w[1:])) for w in ways]
        self._code._edits.append(["end", self.id, [end, *write([x for w in ways for x in w])]])
        numbers = [*numbers] + [None] * len(ways)
        self.end, self._with, self.ways = end, [v.id for v in uses], [Way(self, *w, n) for w, n in zip(ways, numbers)]


class Code:
    """A recovered function inside of a `clean_pass`: `at`, `name`, `bits`, `word` (the type of an address) and `blocks`."""

    def __init__(self, ask, d):
        self._ask, self.at, self.name, self.bits, self._edits, self._last = ask, d["at"], d["name"], d["bits"], [], 0
        self.word = f"i{self.bits}"
        self.names = {v: n for v, n in d["names"]}
        self.blocks = [Block(self, b) for b in d["blocks"]]
        self._all = {v.id: v for b in self.blocks for v in b.params + b.values}
        # removed values, which others may use until the pass has changed them too
        self._gone = {}

    @property
    def params(self):
        return self.blocks[0].params

    def __getitem__(self, i):
        return self._all.get(i) or self._gone[i]

    def values(self, op=None, *more):
        """All values, or those with one of these operations: `for v in f.values("add", "sub")`."""
        return [v for v in self._all.values() if op is None or v.op == op or v.op in more]

    def read(self, address, size):
        """Memory of the moment that the function is recovered from. Shorter if it ends before."""
        return self._ask({"read": [address, size]})

    def block(self):
        """A new empty block. It needs an end, and a way that leads there."""
        b = self._empty(self._next(), 0)
        self._edits.append(["block", b.id, 0])
        return b

    def _next(self):
        self._last -= 1
        return self._last

    def _block(self, i):
        return next(b for b in self.blocks if b.id == i)

    def _empty(self, i, at):
        self.blocks.append(Block(self, {"id": i, "at": at, "end": "open", "with": [], "to": [], "numbers": [], "params": [], "values": []}))
        return self.blocks[-1]

    def _add(self, block, row):
        v = self._all[row[0]] = Value(self, block, row)
        return v

    def _new(self, before, block, op, args, type, const):
        # a place in front of a value, or the end of a block
        place = {"end": block.id} if before is None else before.id
        if isinstance(op, Value):
            old = op
            args = [self._value(a, self[b].type, before, block) for a, b in zip(args, old._args)] if args else old._args
            v = self._add(block, [self._next(), old.op, old.type, args, old.const, old.at])
            self._edits.append(["again", v.id, place, old.id, args])
        else:
            if op.split(".")[0] in _ACCESSES[1:] and args and isinstance(args[-1], Value):
                type = args[-1].type
            elif op in ("stack", "image"):
                type = self.word
            args = self._list(op, type, args, before, block)
            v = self._add(block, [self._next(), op, type, args, const, before.at if before else block.at])
            self._edits.append(["new", v.id, place, op, type, args, _sent(op, type, v.const)])
        l = block.values
        l.insert(len(l) if before is None else l.index(before) if before in l else 0, v)
        return v

    def _list(self, op, type, args, before, block=None):
        """The arguments of an operation. A number gets the type that it needs there."""
        types = [type] * len(args)
        if op in _COMPARES:
            types = [next((a.type for a in args if isinstance(a, Value)), type)] * len(args)
        elif op.split(".")[0] in _ACCESSES:
            types[:1] = [self.word]
        elif op == "select":
            types[:1] = ["i1"]
        return [self._value(a, t, before, block) for a, t in zip(args, types)]

    def _value(self, v, type, before, block=None):
        if isinstance(v, Value):
            return v.id
        op = "real" if type in ("f32", "f64") else "con" if type[0] == "i" else "wide"
        if type == "f80" and not isinstance(v, bytes):
            raise TypeError("a number of the type f80 is given by its 10 bytes")
        # next to numbers with a fraction, 5 means 5.0 and not these bits
        v = v if isinstance(v, bytes) else float(v) if op == "real" else int(v)
        return self._new(before, block or before.block, op, (), type, v).id


# the worker: one JSON line in, one out, questions in between

def _plain(v):
    """Decodes bytes, which are transferred as hexadecimal text with the prefix `h:`."""
    return bytes.fromhex(v[2:]) if isinstance(v, str) and v.startswith("h:") else v


class _TooLong(BaseException):
    pass


class _Limit:
    """Ends a pass that takes too long, but never in the middle of a message to the engine."""

    def __init__(self, longest=25):
        # seconds on the clock. The engine itself gives up after 30
        self.longest = longest
        self.on = self.whole = self.late = False
        self.waited = None

    def _over(self, *_):
        if self.whole:
            self.late = True
        elif self.on:
            raise _TooLong

    def _watch(self, seconds, done, main):
        used, begun, pause = time.process_time(), time.monotonic(), min(0.1, seconds)
        while not done.wait(pause):
            busy, long = time.process_time() - used > seconds, time.monotonic() - begun
            if busy or long > self.longest:
                self.waited, pause = None if busy else round(long), 2
                # unlike _thread.interrupt_main, a real signal also ends a sleep
                if hasattr(signal, "pthread_kill"):
                    signal.pthread_kill(main, signal.SIGINT)
                else:
                    signal.raise_signal(signal.SIGINT)

    def within(self, seconds, f, *args):
        """Calls a function that may use this much processor time."""
        done = threading.Event()
        t = threading.Thread(target=self._watch, args=(seconds, done, threading.get_ident()), daemon=True)
        self.late, self.waited = False, None
        before = signal.signal(signal.SIGINT, self._over)
        try:
            t.start()
            self.on = True
            try:
                return f(*args)
            finally:
                self.on = False
        finally:
            done.set()
            t.join()
            signal.signal(signal.SIGINT, before)

    def message(self, f, *args):
        """Calls a function that is not stopped halfway."""
        self.whole = True
        try:
            r = f(*args)
        finally:
            self.whole = False
        if self.late and self.on:
            raise _TooLong
        return r


def _worker():
    lines = sys.stdin
    out = sys.stdout
    said, limit = [], _Limit()
    # a rule that reads input would take the messages of the engine
    sys.stdin = io.StringIO()

    class Said:
        def write(self, t):
            said.append(t)

        def flush(self):
            pass

    sys.stdout = Said()

    def send(o):
        out.write(json.dumps(o) + "\n")
        out.flush()

    def heard(q):
        send(q)
        return lines.readline()

    def ask(q):
        a = json.loads(limit.message(heard, q))
        if "error" in a:
            raise ValueError(a["error"])
        return _plain(a.get("value"))

    loaded = {}
    for line in lines:
        r = json.loads(line)
        if "do" not in r:
            continue  # the answer to a question of a rule that was stopped
        said.clear()
        try:
            if r["do"] == "load":
                _rules.clear()
                scope = {"__name__": "rules", "__file__": r["file"], **{f.__name__: f for f in (syscall, function, at, instruction, device, port, network, simplify, clean_pass, path, Registers, Uart, Timer, Flash)}, "PASS": PASS}
                exec(compile(r["source"], r["file"], "exec"), scope)
                loaded[r["id"]] = (list(_rules), scope)
                rules = [{k: v for k, v in x.items() if k != "f"} for x in _rules]
                names = [n for n, f in scope.items() if inspect.isfunction(f) and f.__module__ == "rules"]
                send({"done": rules, "functions": names, "said": "".join(said)})
            elif r["do"] == "rule":
                rule = loaded[r["id"]][0][r["rule"]]
                m = Live(ask, r)
                if rule["kind"] == "instruction":
                    args = [Instruction(m, r["insn"])]
                elif rule["kind"] == "network":
                    args = [r["host"], bytes.fromhex(r["data"])][2 - len(rule["args"]):]
                else:
                    args = [None if a is None else Val(a, m) for a in r["args"]]
                try:
                    v = rule["f"](m, *args[: len(rule["args"])])
                except Exception as e:
                    if rule["kind"] != "network" or r["data"]:
                        raise
                    v = None
                    said.append(f"the rule failed on connect and sent nothing ({type(e).__name__}: {e})")
                more = {"said": "".join(said), "late": m._late}
                if v is PASS:
                    send({"done": "pass", **more})
                elif rule["kind"] == "network":
                    v, close = v if isinstance(v, tuple) else (v, False)
                    v = v.encode() if isinstance(v, str) else v
                    if v is not None and not isinstance(v, (bytes, bytearray)):
                        raise TypeError(f"{rule['doc']} returned {v!r}, expected bytes, None or (bytes, True)")
                    send({"done": None if v is None else bytes(v).hex(), "close": close, **more})
                else:
                    if v is not None and not isinstance(v, int):
                        raise TypeError(f"{rule['doc']} returned {v!r}, expected a number, None or PASS")
                    send({"done": None if v is None else int(v) & 0xFFFFFFFFFFFFFFFF, **more})
            elif r["do"] in ("pass", "path"):
                try:
                    f = loaded[r["id"]][0][r["rule"]]["f"]
                    if r["do"] == "pass":
                        c = Code(ask, r["about"])
                        limit.within(r["seconds"], f, c)
                        done = {"answer": c._edits}
                    else:
                        j = Jump(ask, r["about"])
                        done = {"answer": limit.within(r["seconds"], lambda: j._answer(f(j)))}
                except _TooLong:
                    done = {"slow": True, "waited": limit.waited}
                except Exception as e:
                    own = [x.lineno for x in traceback.extract_tb(e.__traceback__) if x.filename == r["file"]]
                    done = {"failed": f"{type(e).__name__}: {e}" + (f", line {own[-1]} of {r['file']}" if own else "")}
                send({"done": done, "said": "".join(said)})
            elif r["do"] == "function":
                f = loaded[r["id"]][1][r["name"]]
                v = f(*[_plain(a) for a in r["args"]])
                plain = lambda v: "h:" + bytes(v).hex() if isinstance(v, (bytes, bytearray)) else v  # noqa: E731
                send({"done": [plain(x) for x in v] if isinstance(v, (tuple, list)) else plain(v), "said": "".join(said)})
        except Exception:
            t = traceback.format_exc().splitlines()
            keep = [i for i, x in enumerate(t) if f'"{r.get("file", "")}"' in x or "rules" in x]
            send({"failed": "\n".join(t[(keep[0] if keep else 0):]), "said": "".join(said)})


class Error(Exception):
    """Raised when a command fails. The message states the reason and what to do."""


class Answer:
    """Result of a command. `str(a)` is the text, `a["name"]` the data."""

    def __init__(self, text, data):
        self.text, self.data = text, data

    def __str__(self):
        return self.text.rstrip()

    __repr__ = __str__

    def __getitem__(self, k):
        return self.data[k]

    def get(self, k, other=None):
        return self.data.get(k, other)


def _pack(v):
    if isinstance(v, (bytes, bytearray)):
        return {"b64": base64.b64encode(bytes(v)).decode()}
    if isinstance(v, range):
        return [int(x) for x in v]
    if isinstance(v, (list, tuple)):
        return [_pack(x) for x in v]
    return v.name if isinstance(v, Moment) else v


_DATED = re.compile(r"(.+)@(\d{4}-\d\d?-\d\d?(?:[ T][\d:]+)?)")


def _file(inside, content, date=None):
    f = {"path": inside, "b64": base64.b64encode(bytes(content)).decode()}
    return {**f, "date": date} if date else f


def _local(text):
    """`INSIDE=LOCAL`, `INSIDE=LOCAL@DATE` or `LOCAL`, as on the command line. A folder is taken whole."""
    date = None
    inside, _, local = text.partition("=")
    if not local or os.path.exists(text):
        inside, local = os.path.basename(os.path.normpath(text)), text
    if not os.path.exists(local) and (m := _DATED.fullmatch(local)):
        local, date = m.groups()
        inside = inside if inside != os.path.basename(text) else os.path.basename(local)
    if not os.path.exists(local):
        raise Error(f"files={text!r}: there is no file {local} here. Write INSIDE=LOCAL, or give the content: files={{INSIDE: b'...'}}")
    out = []
    folders = [("", local)] if os.path.isdir(local) else []
    if not folders:
        with io.open(local, "rb") as f:
            return [_file(inside, f.read(), date)]
    for folder, _, names in sorted(os.walk(local)):
        for n in sorted(names):
            path = os.path.join(folder, n)
            with io.open(path, "rb") as f:
                out.append(_file(inside + "/" + os.path.relpath(path, local).replace(os.sep, "/"), f.read(), date))
    return out


def _files(v):
    """Files for the machine, in every form that `files=` takes."""
    if isinstance(v, (str, os.PathLike)):
        return _local(os.fspath(v))
    if isinstance(v, dict) and not ("path" in v and "b64" in v):
        out = []
        for inside, x in v.items():
            x, date = x if isinstance(x, tuple) else (x, None)
            if isinstance(x, (str, os.PathLike)):
                out += [{**f, "date": date} if date else f for f in _local(f"{inside}={os.fspath(x)}")]
            elif isinstance(x, (bytes, bytearray, memoryview)):
                out.append(_file(inside, x, date))
            else:
                raise Error(f"files={{{inside!r}: ...}} takes the content as bytes or the name of a local file, not {type(x).__name__}")
        return out
    if isinstance(v, dict):
        return [v]
    if isinstance(v, (list, tuple)):
        return [f for x in v for f in _files(x)]
    raise Error(f"files= takes INSIDE=LOCAL, a list of them, or {{INSIDE: content}}, not {type(v).__name__}")


def _sets(v):
    """Changes for `set=`: a text, a list of them, or a dict. `file:X=@LOCAL` takes the content of a local file."""
    if isinstance(v, dict):
        return [_sets(f"{k}=hex:{bytes(x).hex()}" if isinstance(x, (bytes, bytearray)) else f"{k}={x}") for k, x in v.items()]
    if isinstance(v, (list, tuple)):
        return [_sets(x) for x in v]
    to, at, local = v.partition("=@") if isinstance(v, str) else (v, "", "")
    if not at or not (to.startswith("file:") or to.strip() in ("input", "stdin")):
        return v
    try:
        with io.open(local.strip(), "rb") as f:
            return f"{to}=hex:{f.read().hex()}"
    except OSError as e:
        raise Error(f"set={v!r}: cannot read {local.strip()}: {e.strerror}") from None


class Connection:
    """A connection to the engine. `close()`, or the end of a `with` block, also ends the process behind it."""

    p = s = r = w = None
    _cut = False

    def __init__(self, addr=None):
        addr = addr or os.environ.get("PRETEND_ADDR")
        if not addr:
            import subprocess

            try:
                self.p = subprocess.Popen([os.environ.get("PRETEND_BIN", "pretend"), "pipe"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            except OSError as e:
                raise Error(f"cannot start the program pretend ({e}). Set PRETEND_BIN to its path") from None
            self.r, self.w = self.p.stdout, self.p.stdin
            return
        kind, where = addr.split(":", 1)
        if kind == "unix":
            self.s = socket.socket(socket.AF_UNIX)
            self.s.connect(where)
            token = None
        else:
            host, port, token = where.split(":")
            self.s = socket.create_connection((host, int(port)))
        self.r = self.w = self.s.makefile("rwb")
        if token:
            self.w.write(json.dumps({"token": token}).encode() + b"\n")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        for f in filter(None, (self.w, self.r, self.s)):
            try:
                f.close()
            except OSError:
                pass  # the other side has ended before
        if self.p:
            import subprocess

            try:
                self.p.wait(5)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        self.p = self.s = self.r = self.w = None

    def do(self, cmd, **args):
        if not self.w or self._cut:
            why = "is closed" if not self.w else "lost the answer to a command that was interrupted"
            raise Error(f"this connection {why}. pretend.session(NAME) makes a new one to the same session")
        if args.get("files") is not None:
            args["files"] = _files(args["files"])
        if args.get("set") is not None:
            args["set"] = _sets(args["set"])
        if isinstance(args.get("root"), (str, os.PathLike)):
            args["root"] = os.path.abspath(args["root"])
        args = {k: _pack(v) for k, v in args.items() if v is not None}
        q = json.dumps({"cmd": cmd, "args": args}).encode() + b"\n"
        try:
            self.w.write(q)
            self.w.flush()
            line = self.r.readline()
        except BaseException as e:
            # after Ctrl+C the next command would read the answer to this one
            self._cut = not isinstance(e, Exception)
            raise
        if not line:
            raise Error("the engine closed the connection")
        a = json.loads(line)
        if not a["ok"]:
            raise Error(a["text"].strip().removeprefix("error: "))
        return Answer(a["text"], a["data"])


def _saved(a):
    """The bytes of an answer that `save=` writes."""
    raw = (a.data or {}).get("raw") or {}
    if "b64" not in raw:
        raise Error("this answer has no bytes to save. Use x:ADDR:N, file:, output, picture or dump:")
    return base64.b64decode(raw["b64"])


def _place(x):
    return hex(x) if isinstance(x, int) else x


_MOMENT = re.compile(r"start|now|t\d+|(main|t\d+)@.*|(first|last|after) .*")


class Session:
    """A session of the engine. Its methods are the commands, with their options as keywords.

    `save=` names a local file, as on the command line. With `save=True` the answer carries the bytes
    in `["raw"]` instead. A `with` block around `pretend.open(...)` closes the session at its end, one
    around `session(...)` only the connection.
    """

    def __init__(self, c, id, own=False, opened=False):
        self.c, self.id, self._own, self._opened = c, id, own, opened

    def __repr__(self):
        return self.id

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        try:
            if self._opened:
                self.close()
        except Error:
            # an error inside of the block says more
            if kind is None:
                raise
        finally:
            if self._own:
                self.c.close()

    def close(self):
        """Ends the session, and the connection if it was made for it."""
        self._opened = False
        try:
            self.c.do("open", close=self.id)
        finally:
            if self._own:
                self.c.close()

    def do(self, cmd, **args):
        save = args.get("save")
        if save is None or isinstance(save, bool):
            return self.c.do(cmd, session=self.id, **args)
        save = os.fspath(save)
        folder = cmd == "clean" and (save.endswith(("/", os.sep)) or os.path.isdir(save))
        # the symbols of a new program are found by its name, and in a folder every file keeps its own
        args["save"] = "/" if folder else os.path.basename(save) if cmd == "clean" else True
        a = self.c.do(cmd, session=self.id, **args)
        data = _saved(a)
        if folder:
            os.makedirs(save, exist_ok=True)
            save = os.path.join(save, os.path.basename(a["raw"]["name"]))
        # in the folder of the old program, names that were not given are those of its own files: all of them if only
        # a folder was named, otherwise those from the first library on
        own = [os.path.basename(x["name"]) for x in a["raw"].get("beside") or []]
        first = [os.path.basename(x["name"]) for x in a["raw"].get("more") or []][:1]
        own = own + [os.path.basename(save)] if folder else own[own.index(first[0]):] if first else []
        for p in [os.path.join(os.path.dirname(save), n) for n in own]:
            if os.path.exists(p):
                raise Error(f"{p} exists already and may be an original, so nothing was written. A new folder as save= takes all files")
        with io.open(save, "wb") as f:
            f.write(data)
            # many instructions come in parts, each names the moment where the next one starts
            while cmd == "trace" and a.get("then") and a["steps"] < (args.get("count") or 0):
                more = self.c.do(cmd, session=self.id, **{**args, "at": a["then"], "count": args["count"] - a["steps"]})
                f.write(_saved(more))
                a.data.update(steps=a["steps"] + more["steps"], then=more["then"] if more["steps"] else None)
        for x in a["raw"].get("beside") or []:
            with io.open(os.path.join(os.path.dirname(save), os.path.basename(x["name"])), "wb") as f:
                f.write(base64.b64decode(x["b64"]))
        return a

    def run(self, *place, at=None, **o):
        """Runs until a place is reached.

        A single argument that names a moment, such as "start", is the starting point instead. Together
        with watch=, when=, event= or hit= it has to be written as at= or until=.
        Options: until=, when=, hit=, count=, event=, watch=, guess=, expect=, set=
        """
        if len(place) == 1 and at is None and _MOMENT.fullmatch(str(place[0])):
            if any(o.get(k) is not None for k in ("watch", "when", "event", "hit")):
                raise Error(f'run("{place[0]}", ...) could begin or end there, write at="{place[0]}" or until="{place[0]}"')
            at, place = place[0], ()
        if place:
            o["until"] = [_place(p) for p in place]
        return self.do("run", at=at and str(at), **o)

    def look(self, *what, at=None, **o):
        return self.do("look", what=list(what), at=at and str(at), **o)

    def calls(self, filter=None, **o):
        return self.do("calls", filter=filter, **o)

    def trace(self, what="all", **o):
        return self.do("trace", what=_place(what), **o)

    def steps(self, at="now", count=100_000):
        """Yields one dict per instruction, for any count: at, pc, thread, text, and what applies of
        regs, vectors and flags (new values of what it changed) and reads and writes ([address,
        length, value]). A dict with `start` gives all registers of a thread before its next step.
        """
        at = str(at)
        while count > 0 and at:
            a = self.trace("steps", at=at, count=count, save=True)
            yield from map(json.loads, base64.b64decode(a["raw"]["b64"]).splitlines())
            if not a["steps"]:
                break
            count, at = count - a["steps"], a["then"]

    def origin(self, what, **o):
        return self.do("origin", what=_place(what), **o)

    def try_(self, at="now", **o):
        return self.do("try", at=str(at), **o)

    def solve(self, place, **o):
        return self.do("solve", place=_place(place), **o)

    def call(self, function, *args, **o):
        return self.do("call", function=_place(function), args=list(args), **o)

    def teach(self, source=None, name="rules.py", forget=None, keep=None, file=None):
        """Adds rules: the name of a Python file, as on the command line, or source code."""
        named = isinstance(source, os.PathLike) or isinstance(source, str) and re.fullmatch(r"[^\n]+\.pyw?\s*", source)
        if file is None and named:
            file, source = os.fspath(source).strip(), None
        if file is not None:
            try:
                with io.open(file, encoding="utf-8") as f:
                    source, name = f.read(), os.path.basename(file)
            except OSError as e:
                raise Error(f"cannot read the rules in {file} ({e.strerror}). The first argument is a file name or source code") from None
        return self.do("teach", source=source, file=name if source else None, forget=forget, keep=keep)

    def note(self, name=None, value=None, at=None, **o):
        """Names a moment or a value. `note(save="work.pretend")` writes the whole session to a file."""
        return self.do("note", name=name, value=value, at=at and str(at), **o)

    def lift(self, *functions, **o):
        """Without functions: those that look hidden. One: its code in `["code"]`. Many: how each went."""
        return self.do("lift", functions=[_place(f) for f in functions], **o)

    def name(self, target=None, name=None, type=None, note=None, **o):
        """Names a function, a variable or a value. `names` takes many at once, a dict or lines of text."""
        many = o.pop("names", None)
        if isinstance(many, dict):
            many = "".join(f"{_place(k)} {v}\n" for k, v in many.items())
        for k, v in (("from", many), ("types", o.pop("types", None))):
            if v is not None:
                o[k] = {"name": k, **_pack(v.encode() if isinstance(v, str) else v)}
        return self.do("name", target=target if target is None else _place(target), name=name, type=type, note=note, **o)

    def clean(self, save=None, name=None, functions=None, **o):
        """Makes a program with the recovered functions. `save` is a file name, the others go beside it. A folder
        (`out/`) takes all files under their own names.

        With `name` instead nothing is written, and `["raw"]` of the answer has the program of this name.
        `force` takes the words of the option: handlers, address, unchecked, known-wrong.
        """
        if isinstance(functions, (str, int)):
            functions = [functions]
        o["functions"] = [_place(f) for f in functions] if functions else None
        if save is None:
            return self.c.do("clean", session=self.id, save=name, **o)
        return self.do("clean", save=save, **o)

    def at(self, moment="now"):
        return Moment(self, self.look("moment", at=moment)["at"])

    def value(self, expr, at=None):
        return self.look(expr, at=at)["values"][0]

    def read(self, addr, n, at=None):
        return bytes.fromhex(self.look(f"x:{addr}:{n}", at=at)["values"][0])

    def picture(self, window=None, at=None):
        """The visible windows, or one of them, as the bytes of a PNG file."""
        what = "picture" if window is None else f"picture:{_place(window)}"
        return base64.b64decode(self.do("look", what=[what], at=at and str(at))["raw"]["b64"])


class Moment:
    """A moment of a session. Its methods never change it but return new moments."""

    def __init__(self, s, name):
        self.s, self.name = s, name

    def __str__(self):
        return self.name

    def __repr__(self):
        return f"{self.s.id} {self.name}"

    def value(self, expr):
        return self.s.value(expr, at=self)

    def read(self, addr, n):
        return self.s.read(addr, n, at=self)

    def picture(self, window=None):
        return self.s.picture(window, at=self)

    def look(self, *what, **o):
        return self.s.look(*what, at=self, **o)

    def call(self, function, *args, **o):
        return self.s.call(function, *args, at=self, **o)

    def run(self, *place, **o):
        """Continues from here. The answer contains the new moment in `["at"]`."""
        return self.s.run(*place, at=self, **o)

    def set(self, **changes):
        """Starts a new branch with changes.

        Examples: `set(eax=1)`, `set(**{"input[0]": 65, "u32:0x404000": 7})`.
        """
        return Moment(self.s, self.s.run(at=self, set=[f"{k}={v}" for k, v in changes.items()], count="+0")["at"])

    def each(self, what, values):
        """Creates many variants, each with one value for `what`."""
        return Variants(self, what, values)


class Variants:
    def __init__(self, base, what, values):
        self.base, self.o, self.rows = base, {"set": what, "values": list(values)}, None

    def _with(self, **o):
        v = Variants.__new__(Variants)
        v.base, v.o, v.rows = self.base, {**self.o, **o}, None
        return v

    def until(self, addr, hit=None):
        return self._with(until=_place(addr), hit=hit)

    def where(self, cond):
        return self._with(where=cond)

    def show(self, *exprs):
        return self._with(show=list(exprs))

    def limit(self, count):
        return self._with(limit=count)

    def run(self):
        if self.rows is None:
            o = dict(self.o)
            what, values = o.pop("set"), o.pop("values")
            a = self.base.s.do("try", at=str(self.base), each=what, values=[_pack(v) for v in values], keep=True, **o)
            self.rows = [Variant(self, r) for r in a["rows"]]
        return self.rows

    def __iter__(self):
        return iter(self.run())

    def __len__(self):
        return len(self.run())

    def only(self):
        """The single remaining variant. Raises Error if there are none or several."""
        r = self.run()
        if len(r) != 1:
            raise Error(f"expected one variant, but {len(r)} are left: {[x.tried for x in r[:8]]}")
        return r[0]

    def best(self, key):
        return max(self.run(), key=key)


class Variant(Moment):
    """One variant.

    `tried` is the value, `shown` the expressions, `state` the result and output, and `start()` the
    moment right after the change.
    """

    def __init__(self, v, row):
        super().__init__(v.base.s, row["at"])
        self.tried, self.shown, self.state, self.first = row["value"], row.get("shown", []), row["state"], row["start"]

    def __repr__(self):
        return f"{self.name} {self.tried!r}: {self.state}{' ' + str(self.shown) if self.shown else ''}"

    def start(self):
        return Moment(self.s, self.first)

    def end(self):
        return Moment(self.s, self.name)


def _brief(kind, e, tb):
    """Prints an error of a script without the frames of this module."""
    own = [f for f in traceback.extract_tb(tb) if f.filename != __file__]
    print("".join(traceback.format_list(own) + traceback.format_exception_only(kind, e)).rstrip(), file=sys.stderr)


if os.environ.get("PRETEND_SESSION"):
    sys.excepthook = _brief


def session(id=None, addr=None):
    """The session the script was started for, or the one with the given name."""
    return Session(Connection(addr), id or os.environ.get("PRETEND_SESSION") or "last", own=True)


def open(file, **o):  # noqa: A001
    """Opens a program: `open("crackme", stdin=b"AAAA", args=["x"], files={"in.txt": b"..."})`.

    `files` also takes `"INSIDE=LOCAL"` as on the command line, or a list of such texts.
    """
    with io.open(file, "rb") as f:
        data = f.read()
    c = Connection()
    try:
        a = c.do("open", file={"name": os.path.basename(file), "b64": base64.b64encode(data).decode()}, **o)
    except BaseException:
        c.close()
        raise
    return Session(c, a["session"], own=True, opened=True)


if __name__ == "__main__":
    # rules import this module by name and must see the same lists
    sys.modules["pretend"] = sys.modules["__main__"]
    _worker()
