"""Runs the test drivers in the emulator and compares their output with the expected output.

    python tests/drivers/run.py [NAME...] [--exe target/release/examples/drv.exe]
                                [--tool target/release/pretend.exe] [--show]

expected/NAME.txt has one line for each line the driver prints, and a last line that says how the
run ends. A line that starts with ~ is a regular expression. The sources explain where expected
values come from.

Requires the WDK, Visual Studio and these builds:

    cargo build --release -p pretend
    cargo build --release -p pretend-os --example drv
"""
import argparse, hashlib, importlib.util, json, os, re, struct, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = os.path.join(ROOT, "target", "drv")
TRAP = r"ioctl:\\.\PdTrap:%#x"
GUARD = r"ioctl:\\.\PdGuard:%#x"
SCENES = {
    "hello": ("hello", [r"ioctl:\\.\PdHello:0x222004=0102ff", r"ioctl:\\.\PdHello:0x222000=01", r"release:\\.\PdHello", "UNLOAD"]),
    "pure": ("pure", ["UNLOAD"]),
    "life": ("life", ["UNLOAD"]),
    "state": ("state", []),
    "watch": ("watch", ["process:guarded.exe", "handle:guarded.exe", "process:forbidden.exe", "image:version.dll", r"registry:HKLM\Software\Test\Locked=0102",
                        r"registry:HKLM\Software\Test\Free=0102", "end:guarded.exe", "UNLOAD"]),
    "work": ("work", ["PLUG", r"ioctl:\\?\ROOT#WORK#0000#{5f3c7a11-1b2c-4d5e-8f90-a1b2c3d4e5f6}:0x222006=010203",
                      r"ioctl:\\?\ROOT#WORK#0000#{5f3c7a11-1b2c-4d5e-8f90-a1b2c3d4e5f6}:0x22200b=010203",
                      r"release:\\?\ROOT#WORK#0000#{5f3c7a11-1b2c-4d5e-8f90-a1b2c3d4e5f6}", "UNLOAD"]),
    "packed": ("packed", [r"ioctl:\\.\PdHello:0x222004=0102ff", r"release:\\.\PdHello", "UNLOAD"]),
    "guard": ("guard", [GUARD % 0x222400]),
    "edges": ("edges", ["UNLOAD"]),
    "late": ("late", ["UNLOAD"]),
    "sign": ("sign", ["UNLOAD"]),
    "ktm": ("ktm", ["UNLOAD"]),
    "kflt": ("kflt", ["UNLOAD"]),
    "listen": ("listen", ["etw:*", "UNLOAD"]),
}
for i in [*range(10), 11, 12]:
    SCENES["trap%d" % i] = ("trap", [TRAP % (0x222400 + 4 * i)])
PROGRAMS = {"ask": "hello", "conn": "net", "file": "filter", "walk": "roam"}
TAUGHT = {"taught": "state"}
INSTALLS = {"installs": ["--admin"], "service": ["--service", "PdInstaller"]}
WATCHED = {"reads": "state"}
VIEWED = {"views": "shut"}
FOLLOWED = {"follows": "hello"}
LISTENED = {"listens": "listen"}
RETURNED = {"returns": "hello"}
CLEANED = {"cleans": ("flat", [], []), "regains": ("moved", [r"ioctl:\\.\PdMoved:0x222004=hex:6d6172626c65", r"ioctl:\\.\PdMoved:0x222008=hex:030000000800000005000000"], [["hex:6d6172626c65", "6"], ["hex:0800000002000000", "2", "0"]])}


def program(name):
    """Compiles a user mode program with the compiler of tests/windows."""
    src, out = os.path.join(HERE, name + ".c"), os.path.join(OUT, name + ".exe")
    if os.path.exists(out) and os.path.getmtime(out) > os.path.getmtime(src):
        return ""
    spec = importlib.util.spec_from_file_location("windows_tests", os.path.join(ROOT, "tests", "windows", "run.py"))
    windows = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(windows)
    cl, env = windows.compiler(64)
    p = subprocess.run([str(cl), "/nologo", "/O1", "/MT", "/D_CRT_SECURE_NO_WARNINGS", "/D_WINSOCK_DEPRECATED_NO_WARNINGS", src, "/Fe:" + out, "/Fo:" + out + ".obj", "ws2_32.lib"], capture_output=True, env=env, cwd=OUT)
    return "" if p.returncode == 0 else p.stdout.decode("latin1")


def asker(tool):
    """Returns a function that runs a command of `pretend` and returns its answer as data."""
    env = {**os.environ, "PRETEND_HOME": os.path.join(ROOT, "target", "pretend-home-drivers"), "PRETEND_PLACE": "here", "PRETEND_SYSROOT": os.environ.get("PRETEND_SYSROOT", "C:/")}

    def ask(*a):
        p = subprocess.run([tool, *a, "--json"], capture_output=True, cwd=ROOT, env=env)
        try:
            return json.loads(p.stdout)
        except ValueError:
            return {"error": (p.stdout + p.stderr).decode("utf8", "replace")[-600:]}

    return ask


def taught(tool, name):
    """Output of the driver with custom rules, reduced to the lines that show their answers."""
    ask = asker(tool)
    r = ask("open", os.path.join(OUT, TAUGHT[name] + ".sys"))
    s = r.get("session") or r.get("id")
    if not s:
        return ["open: %s" % r]
    ask("teach", s, os.path.join(HERE, "answers.py"))
    ask("run", s)
    said = [m[1] for e in ask("calls", s, "--kind", "process", "--lines", "400").get("rows", []) for m in [re.search(r'^prints "(.*)"', e.get("text", ""))] if m]
    ask("close", s)
    return [l for l in said if re.match("system calls go|cr0", l)] or ["nothing"]


def meet(tool, name):
    """Runs the program with the driver loaded.

    Returns the lines of the driver, then those of the program and the end of the run.
    """
    ask, driver = asker(tool), PROGRAMS[name]
    path = "C:\\%s.sys" % driver
    r = ask("open", os.path.join(OUT, name + ".exe"), "--files", "%s=%s" % (path, os.path.join(OUT, driver + ".sys")), *(["--net", "play"] if name == "conn" else []))
    s = r.get("session") or r.get("id")
    if not s:
        return ["open: %s" % r]
    r = ask("run", s, "--set", "load:" + path)
    said = []
    for e in ask("calls", s, "--kind", "process", "--lines", "400").get("rows", []):
        m = re.search(r'^prints "(.*)"', e.get("text", ""))
        if m:
            said.append("driver: " + m[1].replace('\\"', '"').replace("\\\\", "\\"))
    said += (r.get("printed") or "").splitlines()
    ask("close", s)
    end = r.get("result") or r.get("error") or "?"
    return said + [re.sub(r"\s+", " ", re.split(r",? after [\d,]+ instructions|   s\d+ ", end)[0])]


def signature(covered):
    """A PKCS #7 message with the hash of a file, signed with a self-signed certificate."""
    def der(tag, *parts):
        b = b"".join(parts)
        return bytes([tag]) + (bytes([len(b)]) if len(b) < 128 else b"\x82" + len(b).to_bytes(2, "big")) + b

    def seq(*parts):
        return der(0x30, *parts)

    def oid(h):
        return der(6, bytes.fromhex(h))

    def digest(b):
        return der(4, hashlib.sha256(b).digest())

    def made(b):
        info = seq(sha256, digest(b))
        return pow(int.from_bytes(b"\0\1" + b"\xff" * (253 - len(info)) + b"\0" + info, "big"), secret, n).to_bytes(256, "big")

    with open(os.path.join(ROOT, "crates", "os", "src", "tls", "keys.bin"), "rb") as f:
        keys = f.read()
    p, q = (int.from_bytes(keys[i:i + 128], "big") for i in (256, 384))
    n, secret = p * q, pow(65537, -1, (p - 1) * (q - 1))
    sha256, rsa, both = (seq(oid(h), b"\5\0") for h in ("608648016503040201", "2a864886f70d010101", "2a864886f70d01010b"))
    indirect = oid("2b060104018237020104")
    name = seq(der(0x31, seq(oid("550403"), der(12, b"PdTest"))))
    days = seq(der(23, b"200101000000Z"), der(23, b"400101000000Z"))
    public = seq(rsa, der(3, b"\0", seq(der(2, b"\0", n.to_bytes(256, "big")), der(2, b"\1\0\1"))))
    use = der(0xa3, seq(seq(oid("551d25"), der(4, seq(oid("2b06010505070303"))))))
    body = seq(der(0xa0, der(2, b"\2")), der(2, b"\7"), both, name, days, name, public, use)
    cert = seq(body, both, der(3, b"\0", made(body)))
    content = seq(oid("2b06010401823702010f"), seq(der(3, b"\0"))) + seq(sha256, digest(covered))
    fields = seq(oid("2a864886f70d010903"), der(0x31, indirect)) + seq(oid("2a864886f70d010904"), der(0x31, digest(content)))
    signer = seq(der(2, b"\1"), seq(name, der(2, b"\7")), sha256, der(0xa0, fields), rsa, der(4, made(der(0x31, fields))))
    inner = seq(indirect, der(0xa0, seq(content)))
    return seq(oid("2a864886f70d010702"), der(0xa0, seq(der(2, b"\1"), der(0x31, sha256), inner, der(0xa0, cert), der(0x31, signer))))


def sign(path, out, real=True):
    """Writes a copy with a signature, or only with the hash of the file in place of one."""
    d = bytearray(open(path, "rb").read())
    d += bytes(-len(d) % 8)
    pe = struct.unpack_from("<I", d, 0x3c)[0]
    sum_, entry = pe + 24 + 64, pe + 24 + 112 + 32
    covered = bytes(d[:sum_] + d[sum_ + 4:entry] + d[entry + 8:])
    b = signature(covered) if real else hashlib.sha256(covered).digest()
    b += bytes(-len(b) % 8)
    struct.pack_into("<II", d, entry, len(d), len(b) + 8)
    with open(out, "wb") as f:
        f.write(bytes(d) + struct.pack("<IHH", len(b) + 8, 0x200, 2) + b)


def installs(tool, name):
    """Output of svc.exe about the drivers it installs. As a service it writes to a file."""
    ask = asker(tool)
    good = os.path.join(OUT, "hello-signed.sys")
    r = ask("open", os.path.join(OUT, "svc.exe"), *INSTALLS[name], "--files", r"C:\plain.sys=" + os.path.join(OUT, "hello.sys"), "--files", r"C:\signed.sys=" + good, "--files", r"C:\hashed.sys=" + os.path.join(OUT, "hello-hashed.sys"))
    s = r.get("session", "?")
    # the signer is unknown to the kernel, which accepts it only in test mode
    r = ask("run", s, "--set", r'registry:HKLM\System\CurrentControlSet\Control\SystemStartOptions="TESTSIGNING"')
    log = os.path.join(OUT, name + ".log")
    if name == "service":
        ask("look", s, r"file:C:\svc.log", "--save", log)
        said = open(log).read() if os.path.exists(log) else "nothing"
    else:
        said = r.get("printed") or "nothing"
    ask("close", s)
    return said.splitlines() + [re.sub(r"\s+", " ", re.split(r" after ", r.get("result") or str(r))[0])]


def reads(tool, name):
    """What `pretend trace asks` reports for a driver.

    Returns the names of what it read, without values that vary.
    """
    ask = asker(tool)
    s = ask("open", os.path.join(OUT, WATCHED[name] + ".sys")).get("session", "?")
    ask("run", s)
    rows = ask("trace", s, "asks", "--lines", "400").get("rows", [])
    ask("close", s)
    return [re.sub(r"\d+ names", "many names", r["what"]) for r in rows] or ["nothing"]


def views(tool, name):
    """What `pretend trace report` and `pretend trace map` report, without moments and addresses."""
    ask = asker(tool)
    s = ask("open", os.path.join(OUT, VIEWED[name] + ".sys")).get("session", "?")
    ask("run", s)
    before = ask("trace", s, "report")
    ask("run", s, "--set", r"ioctl:\\.\PdShut:0x222400")
    r, m = ask("trace", s, "report"), ask("trace", s, "map")
    ask("close", s)
    out = ["%s, %s: %s, %d times" % (x["group"], x["about"], ", ".join(x["names"]), x["times"]) for k in ("asked", "read", "set_up", "outside") for x in r.get(k, [])]
    for when, x in [("before", before), ("behind", r)]:
        out += ["unused %s the request: %s, %s" % (when, u["what"], u["try"]) for u in x.get("unused", [])]
    for x in m.get("decisions", []):
        way = "both ways" if not x["one_way"] else "one way, the other ran" if x["other_ran"] else "one way, the other never ran"
        out.append("decides: %s: %s, %d times, %s" % (x["asked"], x["how"], x["times"], way))
    return [re.sub(r"shut\.sys\+0x\w+", "shut.sys+X", l) for l in out] or ["nothing: %s %s" % (r.get("error"), m.get("error"))]


def follows(tool, name):
    """Finds the origin of a value in kernel memory, and stops when it is written.

    The value is the number of bytes that a driver returns for a request.
    """
    ask = asker(tool)
    s = ask("open", os.path.join(OUT, FOLLOWED[name] + ".sys")).get("session", "?")
    ready = re.search(r"main@[\d,]+", str(ask("run", s)))
    send = ("--set", r"ioctl:\\.\PdHello:0x222004=hex:0102ff")
    ask("run", s, *send)
    said = " ".join(str(r) for r in ask("calls", s, "hello", "--lines", "60").get("rows", []))
    irp = re.findall(r"IRP_MJ_DEVICE_CONTROL.*?\((0x\w+), (0x\w+)", said)
    if not irp:
        return ["no request: " + said[-300:]]
    # IRP.IoStatus.Information
    at = int(irp[-1][1], 16) + 0x38
    o, w = ask("origin", s, "u64:%#x" % at), ask("run", s, "--at", ready[0].replace(",", ""), "--watch", "x:%#x:8" % at, *send)
    ask("close", s)
    hide = lambda t: re.sub(r"0x[0-9a-f]{12,}", "ADDRESS", re.sub(r"(main|t\d+)@[\d,]+", "MOMENT", str(t)))
    steps = ["%s: %s" % (x.get("insn", "?"), x["text"]) for x in o.get("steps", [])]
    return ["value: " + hide(o.get("value", o))] + [hide(x) for x in steps] + ["stops: " + re.split(r"\s{2,}s\d", hide(w.get("result", w)))[0].strip()]


def listens(tool, name):
    """What a driver writes to a trace session that exists before the driver is loaded."""
    ask = asker(tool)
    s = ask("open", os.path.join(OUT, LISTENED[name] + ".sys")).get("session", "?")
    r = ask("run", s, "--set", "etw:*")
    # without the parenthesis the search for the address of this function matches as well
    rows = ask("calls", s, "EtwWrite*|WmiTraceMessage(", "--lines", "40").get("rows", [])
    ask("close", s)
    return [r["text"] for r in rows] or ["nothing: %s" % r]


def returns(tool, name):
    """Where a driver goes on behind the calls that `pretend calls` lists."""
    ask = asker(tool)
    s = ask("open", os.path.join(OUT, RETURNED[name] + ".sys")).get("session", "?")
    ask("run", s)
    said = []
    for f in ("ExAllocatePool2", "IoCreateDevice"):
        at = ask("calls", s, f).get("rows", [{}])[0].get("at", "?")
        a = ask("look", s, "code:pc:1", "--at", "after %s" % at)
        said.append("%s: %s%s" % (f, a["values"][0][0]["text"], "" if a["count"] == at else " later") if "values" in a else "%s: %s" % (f, a))
    ask("close", s)
    return said


def cleans(tool, name):
    """Recovers functions, writes a new driver and compares what both print and answer."""
    ask = asker(tool)
    driver, asked, given = CLEANED[name]
    new = os.path.join(OUT, "clean-%s.sys" % driver)
    if os.path.exists(new):
        os.remove(new)

    def run(path):
        s = ask("open", path).get("session", "?")
        ask("run", s)
        for q in asked:
            ask("run", s, "--set", q)
        # the last argument is the number that DbgPrint shows
        said = ["%08x" % (r["args"][2] & 0xffffffff) for r in ask("calls", s, "DbgPrint").get("rows", [])]
        rows = [r.get("text", "") for r in ask("calls", s, "request").get("rows", [])]
        return s, said + [r for r in rows if r.startswith("request(")]

    s, old = run(os.path.join(OUT, driver + ".sys"))
    listed = ask("lift", s).get("functions", [])
    found = [re.split("[:,]", f["why"])[0] for f in listed]
    if given:
        # the thread that sent the request runs without the rights of the kernel
        for f, args in zip(listed, given):
            r = ask("call", s, "%#x" % f["at"], *args)
            found.append("called: %08x" % (r["ret"] & 0xffffffff) if r.get("back") else "called: %s" % r.get("result", r))
    l, c = ask("lift", s, "hidden", "--check", "20"), ask("clean", s, "--save", new)
    n, again = run(new)
    ask("close", s), ask("close", n)
    # how many random calls come back depends on the types that are known
    state = [f.get("state", "?").split(" and ")[0] for f in l.get("functions", [])] or [str(l.get("error"))]
    told = re.findall("the same results of .* made by hand", str(c))[:1]
    return found + state + told + ["replaced: %d" % len(c.get("functions", [])), "prints the same: %s" % (bool(old) and old == again), *again]


def pack():
    """Encrypts hello.sys for packed.c, a driver that decrypts and starts it."""
    d, key, b = open(os.path.join(OUT, "hello.sys"), "rb").read(), 0x5eed1234, bytearray()
    for c in d:
        key = (key * 1664525 + 1013904223) & 0xffffffff
        b.append(c ^ key >> 24)
    with open(os.path.join(OUT, "packed.h"), "w") as f:
        f.write("#define PACKED_KEY 0x5eed1234\nstatic const unsigned char Packed[] = {%s};\n" % ",".join(map(str, b)))


def build(name):
    if name == "packed":
        e = build("hello")
        if e:
            return e
        pack()
    src, out = os.path.join(HERE, name + ".c"), os.path.join(OUT, name + ".sys")
    if os.path.exists(out) and os.path.getmtime(out) > os.path.getmtime(src):
        return ""
    bash = r"C:\Program Files\Git\bin\bash.exe"
    p = subprocess.run([bash, "tools/drv.sh", out.replace("\\", "/"), src.replace("\\", "/"), "/I" + OUT.replace("\\", "/")], cwd=ROOT, capture_output=True)
    if p.returncode == 0 and name == "moved":
        sys.path.insert(0, os.path.join(ROOT, "tests", "programs"))
        import elsewhere

        elsewhere.change(out)
    return "" if p.returncode == 0 else p.stdout.decode("latin1") + p.stderr.decode("latin1")


def play(exe, scene):
    driver, steps = SCENES[scene]
    cmd = [exe, "--seconds", "50"]
    for s in steps:
        cmd += ["--plug"] if s == "PLUG" else ["--unload"] if s == "UNLOAD" else ["--do", s]
    p = subprocess.run(cmd + [os.path.join(OUT, driver + ".sys")], cwd=ROOT, capture_output=True, env={"PRETEND_SYSROOT": "C:/", **os.environ})
    lines = p.stdout.decode("utf8", "replace").splitlines()
    said = []
    for l in lines:
        m = re.match(r'\s*\d+\s+\d+\s+(?:prints "(.*)"|(request\(|open process\(|load library\(|set value\().*\) = (.*))$', l)
        if m:
            said.append(m[1].replace('\\"', '"') if m[1] is not None else m[2][:-1] + ": " + m[3].replace("  [Yours]", ""))
    end = lines[-1] if lines else "nothing, code %#x %s" % (p.returncode & 0xffffffff, p.stderr.decode("utf8", "replace")[-300:])
    return said + [re.sub(r" after \d+ instructions.*", "", end)]


def same(want, got):
    return re.fullmatch(want[1:], got) is not None if want.startswith("~") else want == got


def main():
    a = argparse.ArgumentParser()
    a.add_argument("names", nargs="*")
    a.add_argument("--exe", default=os.path.join(ROOT, "target", "release", "examples", "drv.exe"))
    a.add_argument("--tool", default=os.path.join(ROOT, "target", "release", "pretend.exe"))
    a.add_argument("--show", action="store_true", help="print the output of every driver")
    a = a.parse_args()
    sys.stdout.reconfigure(encoding="utf8")
    exe = os.path.abspath(a.exe)
    drivers = {**{n: s[0] for n, s in SCENES.items()}, **PROGRAMS, **TAUGHT, **WATCHED, **VIEWED, **FOLLOWED, **LISTENED, **RETURNED, **{n: c[0] for n, c in CLEANED.items()}, **{n: "hello" for n in INSTALLS}}
    names = [n for n in drivers if not a.names or n in a.names or drivers[n] in a.names]
    os.makedirs(OUT, exist_ok=True)
    t, bad = time.time(), 0
    for d, how in sorted({(drivers[n], build) for n in names} | {(n, program) for n in names if n in PROGRAMS} | {("svc", program) for n in names if n in INSTALLS}, key=lambda x: x[0]):
        e = how(d)
        if e:
            sys.exit("%s.c does not compile:\n%s" % (d, e))
    if any(n in INSTALLS for n in names):
        sign(os.path.join(OUT, "hello.sys"), os.path.join(OUT, "hello-signed.sys"))
        sign(os.path.join(OUT, "hello.sys"), os.path.join(OUT, "hello-hashed.sys"), False)
    if any(n not in SCENES for n in names):
        subprocess.run([os.path.abspath(a.tool), "status"], capture_output=True, env={**os.environ, "PRETEND_HOME": os.path.join(ROOT, "target", "pretend-home-drivers"), "PRETEND_PLACE": "here"})
    with ThreadPoolExecutor(3) as pool:
        ways = [(PROGRAMS, meet), (TAUGHT, taught), (WATCHED, reads), (VIEWED, views), (FOLLOWED, follows), (LISTENED, listens), (RETURNED, returns), (CLEANED, cleans), (INSTALLS, installs)]
        results = list(pool.map(lambda n: next((how(os.path.abspath(a.tool), n) for l, how in ways if n in l), None) or play(exe, n), names))
    results = list(results)
    if any(n not in SCENES for n in names):
        subprocess.run([os.path.abspath(a.tool), "stop"], capture_output=True, env={**os.environ, "PRETEND_HOME": os.path.join(ROOT, "target", "pretend-home-drivers"), "PRETEND_PLACE": "here"})
    for n, got in zip(names, results):
        path = os.path.join(HERE, "expected", n + ".txt")
        want = open(path, encoding="utf8").read().splitlines() if os.path.exists(path) else []
        wrong = [(i + 1, w, g) for i, (w, g) in enumerate(zip(want + ["(nothing)"] * len(got), got + ["(nothing)"] * len(want))) if (w, g) != ("(nothing)",) * 2 and not same(w, g)]
        print("%-8s %s" % (n, "ok, %d lines" % len(got) if not wrong else "FAILED, %d of %d lines differ" % (len(wrong), max(len(got), len(want)))))
        bad += bool(wrong)
        for i, w, g in wrong[:6]:
            print("   line %d\n      expected %s\n      got      %s" % (i, w, g))
        if a.show:
            print("\n".join("   | " + l for l in got))
    print("%d of %d passed, %.0f s" % (len(names) - bad, len(names), time.time() - t))
    sys.exit(bad > 0)


if __name__ == "__main__":
    main()
