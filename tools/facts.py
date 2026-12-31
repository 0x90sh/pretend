"""Writes crates/os/src/linux/facts.txt: constants that differ between processors.

    python3 -I tools/facts.py ROOT

Covers errors, signals, flags, options and requests, read with clang from the public headers of the
C library and the kernel. ROOT contains the unpacked packages libc6-dev-*-cross and
linux-libc-dev-*-cross. Only numbers are taken. Runs on Linux.
"""
import os
import re
import subprocess
import sys

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "crates", "os", "src", "linux")
ROOT = sys.argv[1]
X86 = "x86_64-linux-gnu"
WAYS = {"arm": "aarch64-linux-gnu", "mips": "mips-linux-gnu", "ppc": "powerpc-linux-gnu"}
LIBC = "errno signal fcntl poll termios sys/mman sys/socket sys/resource".split()
KERNEL = "asm/termbits asm/termios asm/ioctls asm/sockios linux/sockios linux/if_tun linux/fs linux/random linux/types".split()
KINDS = {
    "errno": (LIBC, r"E(?!CHO|XTPROC)[A-Z0-9]+"),
    "sig": (LIBC, r"SIG(HUP|INT|QUIT|ILL|TRAP|ABRT|BUS|FPE|KILL|USR1|SEGV|USR2|PIPE|ALRM|TERM|STKFLT|CHLD|CONT|STOP|TSTP|TTIN|TTOU|URG|XCPU|XFSZ|VTALRM|PROF|WINCH|IO|PWR|SYS)"),
    "code": (LIBC, r"SI_(TIMER|MESGQ|ASYNCIO)"),
    "act": (LIBC, r"SA_(NOCLDSTOP|NOCLDWAIT|SIGINFO|ONSTACK|RESTART|NODEFER|RESETHAND)"),
    "how": (LIBC, r"SIG_(BLOCK|UNBLOCK|SETMASK)"),
    "open": (LIBC, r"O_(CREAT|EXCL|NOCTTY|TRUNC|APPEND|NONBLOCK|DSYNC|ASYNC|DIRECT|LARGEFILE|DIRECTORY|NOFOLLOW|NOATIME|CLOEXEC|PATH|SYNC|TMPFILE)"),
    "map": (LIBC, r"MAP_(FIXED|ANONYMOUS|GROWSDOWN|DENYWRITE|EXECUTABLE|LOCKED|NORESERVE|POPULATE|NONBLOCK|STACK|HUGETLB|FIXED_NOREPLACE)"),
    "lock": (LIBC, r"MCL_\w+"),
    "poll": (LIBC, r"POLL(IN|PRI|OUT|ERR|HUP|NVAL|RDNORM|RDBAND|WRNORM|WRBAND|MSG|RDHUP)"),
    "level": (LIBC, r"SOL_SOCKET"),
    "type": (LIBC, r"SOCK_(STREAM|DGRAM|RAW|RDM|SEQPACKET|DCCP|PACKET)"),
    "option": (LIBC, r"SO_(?!SECURITY)[A-Z0-9_]+"),
    "fcntl": (LIBC, r"F_(GETLK|SETLK|SETLKW|GETLK64|SETLK64|SETLKW64|GETOWN|SETOWN|GETSIG|SETSIG)"),
    "flock": (LIBC, r"F_(RDLCK|WRLCK|UNLCK)"),
    "limit": (LIBC, r"RLIMIT_(?!NLIMITS|OFILE)[A-Z]+"),
    "ioctl": (KERNEL, r"(TC(?!SA|[IO]|G?S?ETX)[A-Z]+2?|TIOC(?!M_|SER|PKT_|[GS]LCK|[GS]SOFT)[A-Z0-9_]+|FIO[A-Z]+|SIOC[A-Z0-9]+|FS_IOC_[A-Z0-9_]+|FI[A-Z]+|BLK[A-Z]+|TUN[A-Z]+|RND[A-Z]+)"),
    "iflag": (LIBC, r"IGNBRK|BRKINT|IGNPAR|PARMRK|INPCK|ISTRIP|INLCR|IGNCR|ICRNL|IUCLC|IXON|IXANY|IXOFF|IMAXBEL|IUTF8"),
    "oflag": (LIBC, r"OPOST|OLCUC|ONLCR|OCRNL|ONOCR|ONLRET|OFILL|OFDEL|NL1|CR1|CR2|TAB1|TAB2|BS1|VT1|FF1"),
    "cflag": (LIBC, r"CS6|CS7|CSTOPB|CREAD|PARENB|PARODD|HUPCL|CLOCAL|CMSPAR|CRTSCTS"),
    "lflag": (LIBC, r"ISIG|ICANON|XCASE|ECHO|ECHOE|ECHOK|ECHONL|NOFLSH|TOSTOP|ECHOCTL|ECHOPRT|ECHOKE|FLUSHO|PENDIN|IEXTEN|EXTPROC"),
    "speed": (LIBC, r"B[0-9]+"),
    "cc": (LIBC, r"V(INTR|QUIT|ERASE|KILL|EOF|TIME|MIN|SWTC|START|STOP|SUSP|EOL|REPRINT|DISCARD|WERASE|LNEXT|EOL2)"),
}
SKIP = {"EDEADLOCK", "EWOULDBLOCK", "ENOTSUP", "TIOCINQ", "SIOCINQ", "TIOCOUTQ", "SO_TIMESTAMP", "SO_TIMESTAMPNS", "SO_TIMESTAMPING", "SO_RCVTIMEO", "SO_SNDTIMEO", "SO_GET_FILTER"}
OWN = {"O_SYNC": "O_SYNC & ~O_DSYNC", "O_TMPFILE": "O_TMPFILE & ~O_DIRECTORY"}
FIX = {
    (X86, "O_LARGEFILE"): 0x8000, ("aarch64-linux-gnu", "O_LARGEFILE"): 0x20000,
    **{(t, n): 12 + i for t in (X86, "aarch64-linux-gnu") for i, n in enumerate(("F_GETLK64", "F_SETLK64", "F_SETLKW64"))},
    ("mips-linux-gnu", "SIGSTKFLT"): 7,
}
HEX = ("ioctl", "open", "map", "act", "iflag", "oflag", "cflag", "lflag")


def clang(target, args, text):
    root = f"{ROOT}/usr/{target}/include"
    dirs = [root] if os.path.isdir(root) else [f"/usr/{target}/include"] if target != X86 else ["/usr/include/" + X86, "/usr/include"]
    own = subprocess.check_output(["clang", "-print-resource-dir"], text=True).strip() + "/include"
    inc = [x for d in [own, *dirs] for x in ("-isystem", d)]
    return subprocess.run(["clang", f"--target={target}", "-w", "-D_GNU_SOURCE", "-nostdinc", *inc, *args, "-xc", "-", "-o", "-"], input=text, text=True, capture_output=True)


def values(target):
    out = {}
    for kind, (headers, want) in KINDS.items():
        head = "".join(f"#if __has_include(<{h}.h>)\n#include <{h}.h>\n#endif\n" for h in headers)
        names = re.findall(r"^#define (\w+) (?!\s*$)", clang(target, ["-E", "-dM"], head).stdout, re.M)
        some = sorted({n for n in names if re.fullmatch(want, n) and n not in SKIP})
        while True:
            r = clang(target, ["-S", "-ferror-limit=0"], head + "".join(f"unsigned long long pretend_{n} = (unsigned)({OWN.get(n, n)});\n" for n in some))
            if r.returncode == 0:
                break
            bad = set(re.findall(r"pretend_(\w+) =", r.stderr))
            if not bad:
                sys.exit(r.stderr[:3000])
            some = [n for n in some if n not in bad]
        for name, body in re.findall(r"^pretend_(\w+):\s*(.*?)(?=^\s*\.size)", r.stdout, re.M | re.S):
            parts = [int(x, 0) for x in re.findall(r"\.(?:quad|xword|8byte|4byte|long|word|int)\s+(-?\w+)", body)]
            out[kind, name] = max(parts, default=0) & 0xffffffff
    fixed = {("sig", n): v for (t, n), v in FIX.items() if t == target and n[:3] == "SIG"}
    return out | {(k, n): FIX[target, n] for k, n in out if (target, n) in FIX} | fixed


def plain(v):
    """Converts a request to its number on x86, by its direction and size alone."""
    way = v >> 29
    return v if way == 0 else (way >> 2 & 1) << 30 | (way >> 1 & 1) << 31 | v & 0x1fffffff


base = values(X86)
got = {w: values(t) for w, t in WAYS.items()}
for t in ("mips64-linux-gnuabi64", "powerpc64le-linux-gnu", "s390x-linux-gnu"):
    twin, way = values(t), {"m": "mips", "p": "ppc"}.get(t[0])
    print(t, "besides", {k[1]: (v, twin[k]) for k, v in (got[way] if way else base).items() if twin.get(k, v) != v})
with open(os.path.join(HERE, "facts.txt"), "w", encoding="utf-8", newline="\n") as f:
    f.write("# Generated by tools/facts.py: kind, name, then the values on x86, arm, mips and ppc.\n")
    for kind in KINDS:
        rows = [(v, n, [got[w].get((kind, n)) for w in WAYS]) for (k, n), v in base.items() if k == kind and (v or kind not in ("ioctl", "open", "act"))]

        def same(v, r, w):
            return r is None or v == r or kind == "ioctl" and w != "arm" and plain(r) == v

        out = [x for x in rows if not all(same(x[0], r, w) for r, w in zip(x[2], WAYS))]
        out += [x for x in rows if x not in out and any(r is not None and r == y[2][i] for y in out for i, r in enumerate(x[2]))]

        def show(x):
            return "-" if x is None else hex(x) if kind in HEX else str(x if x < 1 << 31 else x - (1 << 32))

        for v, n, r in sorted(out):
            f.write(" ".join([kind, n, show(v), *map(show, r)]) + "\n")
