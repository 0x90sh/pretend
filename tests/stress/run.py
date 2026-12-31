"""Runs large real programs natively and in the emulator and compares their output.

    python tests/stress/run.py [NAME...]                        Windows programs of the host
    bash tools/w.sh run python3 tests/stress/run.py [NAME...]   Linux programs in WSL

--record   write the native output to expected/, for hosts that cannot run a program (Linux only)
--jobs N   number of programs that run at the same time (default 3)
--quick    skip the second run in the emulator, which has to be identical to the first
--keep     keep the engine and the temporary folder

The programs process sources from this repository, stay in a temporary folder and only communicate
with themselves. Requires `cargo build --release -p pretend`.
"""
import concurrent.futures
import difflib
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
WIN = os.name == "nt"
SYS = "windows" if WIN else "linux"
if WIN:
    PROGRAM = os.environ.get("PRETEND_BIN") or os.path.join(ROOT, "target", "release", "pretend.exe")
else:
    PROGRAM = os.environ.get("PRETEND_BIN") or os.path.join(os.path.expanduser("~/.cache/pretend"), os.path.basename(ROOT), "release", "pretend")
DIR = tempfile.mkdtemp(prefix="pretend-stress-")
ENV = dict(os.environ, PRETEND_HOME=os.path.join(DIR, "home"), PRETEND_PLACE="here", MSYS_NO_PATHCONV="1")
GIT = r"C:\Program Files\Git"
DESK = r"C:\Users\alex\Desktop"
CASES = {}
READY = threading.Lock()


def case(*systems):
    def add(f):
        if SYS in systems:
            CASES[f.__name__] = f
        return f
    return add


def here(name):
    return os.path.join(HERE, name)


def copied(name, files, folder=DIR):
    """Copies files to a folder of their own, without the rest of the installation."""
    d = os.path.join(folder, name)
    os.makedirs(d, exist_ok=True)
    for f in files:
        shutil.copy2(f, d)
    return d


class Real:
    """A native run.

    A case returns None instead if the host cannot run it and the recorded output is used.
    """

    def __init__(self, argv, cwd=None, made=()):
        self.argv, self.cwd, self.made = argv, cwd, made


@case("windows", "linux")
def python():
    if not WIN:
        return Real(["/usr/bin/python3", "-X", "utf8", here("work.py")]), ["/usr/bin/python3", "--files", "/tmp/work.py=" + here("work.py"), "--", "-X", "utf8", "/tmp/work.py"]
    base = sys.base_prefix
    d = copied("py", glob.glob(base + "/*.dll") + [base + "/python.exe", here("work.py")])
    shutil.copytree(base + "/DLLs", d + "/DLLs", ignore=shutil.ignore_patterns("*.pdb", "t*8*", "_test*"))
    shutil.copytree(base + "/Lib", d + "/Lib", ignore=shutil.ignore_patterns("site-packages", "test", "idlelib", "tkinter", "ensurepip", "__pycache__", "turtledemo", "lib2to3"))
    return Real([base + "/python.exe", "-X", "utf8", here("work.py")]), [d + "/python.exe", "--files", d, "--", "-X", "utf8", "work.py"]


@case("windows", "linux")
def node():
    exe = shutil.which("node")
    to = DESK + r"\work.js" if WIN else "/tmp/work.js"
    return Real([exe, here("work.js")]), [exe, "--files", to + "=" + here("work.js"), "--", to]


@case("windows", "linux")
def go():
    exe = os.path.join(DIR, "work-go" + (".exe" if WIN else ""))
    subprocess.run(["go", "build", "-o", exe, here("work.go")], check=True, cwd=DIR)
    return Real([exe]), [exe]


TOOLS = """bash sh cat cut sort uniq awk gawk grep sed seq head tail tr paste comm xargs find wc tar gzip md5sum split ls cmp tac kill sleep
sha256sum sha1sum timeout printf expr test od date basename dirname readlink yes dd rm mkdir ln mktemp echo touch env which perl true false""".split()


def msys(script, name):
    """The shell of Git for Windows, in the layout of its installation.

    Some of its programs do not start on every host, so the output recorded on Linux is used.
    """
    usr = GIT + r"\usr"
    d = copied("bin", glob.glob(usr + r"\bin\msys-*.dll") + [f"{usr}\\bin\\{t}.exe" for t in TOOLS if os.path.exists(f"{usr}\\bin\\{t}.exe")])
    etc = os.path.join(DIR, "etc")
    os.makedirs(etc, exist_ok=True)
    with open(etc + "/fstab", "w", newline="\n") as f:
        f.write("none / cygdrive binary,posix=0,noacl,user 0 0\nnone /tmp usertemp binary,posix=0,noacl 0 0\n")
    more = [f"{usr}\\bin={d}", f"{GIT}\\etc={etc}", f"C:\\work\\{name}={here(name)}"]
    path = "PATH=" + ";".join([GIT + r"\mingw64\bin", usr + r"\bin", r"C:\WINDOWS\system32", r"C:\WINDOWS"])
    if name == "git.sh":
        big = {"gcmcore.dll", "libskiasharp.dll", "av_libglesv2.dll", "libharfbuzzsharp.dll"}
        g = copied("git", [f"{GIT}\\mingw64\\bin\\{t}.exe" for t in ("git", "git-receive-pack", "git-upload-pack", "git-upload-archive")] + [f for f in glob.glob(GIT + r"\mingw64\bin\lib*.dll") + glob.glob(GIT + r"\mingw64\bin\z*.dll") if os.path.basename(f).lower() not in big])
        more += [f"{GIT}\\mingw64\\bin={g}", f"{GIT}\\mingw64\\share\\git-core={GIT}\\mingw64\\share\\git-core"]
        core = GIT + r"\mingw64\libexec\git-core"
        more += [f"{core}={copied('core', [f for f in glob.glob(core + '/*') if os.path.isfile(f) and not f.endswith(('.exe', '.dll'))])}"]
    if name == "work.pl":
        more += [f"{usr}\\share\\perl5={usr}\\share\\perl5", f"{usr}\\lib\\perl5={usr}\\lib\\perl5"]
    exe = f"{d}\\{script[0]}.exe"
    return None, [exe, "--path", f"{usr}\\bin\\{script[0]}.exe", *[x for m in more for x in ("--files", m)], "--env", path, "--env", "MSYSTEM=MINGW64", "--", *script[1:], f"/c/work/{name}"]


@case("windows", "linux")
def shell():
    if WIN:
        return msys(["bash"], "work.sh")
    return Real(["/bin/bash", here("work.sh")]), ["/bin/bash", "--files", "/tmp/work.sh=" + here("work.sh"), "--", "/tmp/work.sh"]


@case("windows", "linux")
def git():
    if WIN:
        return msys(["bash"], "git.sh")
    return Real(["/bin/bash", here("git.sh")]), ["/bin/bash", "--files", "/tmp/git.sh=" + here("git.sh"), "--", "/tmp/git.sh"]


@case("windows", "linux")
def perl():
    if WIN:
        return msys(["perl"], "work.pl")
    return Real(["/usr/bin/perl", here("work.pl")]), ["/usr/bin/perl", "--files", "/tmp/work.pl=" + here("work.pl"), "--", "/tmp/work.pl"]


@case("windows")
def powershell():
    exe = os.path.join(ENV["PRETEND_SYSROOT"], r"Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    a = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]
    return Real(["powershell.exe", *a, here("work.ps1")]), [exe, "--files", DESK + r"\work.ps1=" + here("work.ps1"), "--", *a, DESK + r"\work.ps1"]


@case("windows")
def sevenzip():
    """Packs a folder with several threads into an archive that has to be identical to the byte."""
    z = r"C:\Program Files\7-Zip"
    d = copied("7z", [z + "/7z.exe", z + "/7z.dll"])
    os.makedirs(d + "/in", exist_ok=True)
    for f in sorted(glob.glob(ROOT + "/docs/*.md") + glob.glob(ROOT + "/crates/core/src/*.rs")):
        shutil.copy(f, d + "/in")
    a = ["a", "-mx=7", "-mmt=4", "-mtm=off", "-mtr=off", "-bso0", "-bsp0", "x.7z", "in"]
    r = copied("7zr", [])
    shutil.copytree(d + "/in", r + "/in", dirs_exist_ok=True)
    return Real([z + "/7z.exe", *a], r, ["x.7z"]), [d + "/7z.exe", "--files", d, "--", *a]


@case("windows")
def compiler():
    """Runs cl.exe and link.exe on C++ code that uses much of the standard library.

    The object file contains the name of its folder, which is therefore the same in the emulator.
    """
    out = subprocess.run([r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe", "-latest", "-property", "installationPath"], capture_output=True, text=True).stdout.strip()
    vc = sorted(glob.glob(out + r"\VC\Tools\MSVC\*"))[-1]
    kit = r"C:\Program Files (x86)\Windows Kits\10"
    v = max((os.path.basename(p) for p in glob.glob(kit + r"\Include\10.*") if os.path.exists(kit + "/Lib/" + os.path.basename(p) + "/um/x64/kernel32.lib")), key=lambda s: [int(x) for x in s.split(".")])
    env = dict(INCLUDE=";".join([vc + r"\include"] + [f"{kit}\\Include\\{v}\\{x}" for x in ("ucrt", "um", "shared")]), LIB=";".join([vc + r"\lib\x64"] + [f"{kit}\\Lib\\{v}\\{x}\\x64" for x in ("ucrt", "um")]))
    b = vc + r"\bin\Hostx64\x64"
    r = copied("clr", [here("work.cpp")])
    a = ["/nologo", "/Brepro", "/O2", "/EHsc", "/std:c++17", "work.cpp", "/Fe:w.exe", "/link", "/Brepro"]
    real = subprocess.run([b + r"\cl.exe", *a[:-2], "/showIncludes", *a[-2:]], cwd=r, env={**os.environ, **env}, capture_output=True)
    assert real.returncode == 0, real.stdout[-500:]
    heads = sorted({os.path.normpath(m.decode()) for m in re.findall(rb"(?mi)(c:\\[^\r\n]*?)\r?$", real.stdout) if os.path.isfile(m)})
    tree = os.path.join(DIR, "cltree")
    libs = [f"{vc}\\lib\\x64\\{x}.lib" for x in ("libcmt", "libcpmt", "libvcruntime", "oldnames", "libconcrt")] + [f"{kit}\\Lib\\{v}\\{x}.lib" for x in (r"ucrt\x64\libucrt", r"um\x64\kernel32", r"um\x64\uuid")]
    tools = [f for f in glob.glob(b + r"\*.dll") + glob.glob(b + r"\*.exe") if re.match(r"(cl|c1xx|c2|link|cvtres|mspdb|mspft|msobj|tbbmalloc|vcruntime|msvcp|mspdbsrv)", os.path.basename(f), re.I)] + glob.glob(b + r"\10*\*ui.dll")
    for f in heads + libs + tools:
        if os.path.exists(f):
            to = os.path.join(tree, os.path.relpath(f, "C:\\"))
            os.makedirs(os.path.dirname(to), exist_ok=True)
            shutil.copy(f, to)
    files = [f"C:\\Program Files={tree}\\Program Files", f"C:\\Program Files (x86)={tree}\\Program Files (x86)", f"{r}\\work.cpp=" + here("work.cpp")]
    keep = os.path.join(DIR, "clreal")
    shutil.copytree(r, keep, dirs_exist_ok=True)
    return Real([keep + r"\w.exe"], keep, ["work.obj", "w.exe"]), [b + r"\cl.exe", "--path", b + r"\cl.exe", *[x for f in files for x in ("--files", f)], "--env", "INCLUDE=" + env["INCLUDE"], "--env", "LIB=" + env["LIB"], "--cwd", r, "--", *a]


@case("windows")
def roslyn():
    """The C# compiler of the .NET SDK, itself a large .NET program."""
    base = r"C:\Program Files\dotnet"
    sdk = max(glob.glob(base + r"\sdk\*"), key=lambda s: [int(x) for x in re.findall(r"\d+", os.path.basename(s))])
    major = os.path.basename(sdk).split(".")[0]
    run = max(glob.glob(f"{base}\\shared\\Microsoft.NETCore.App\\{major}.*"), key=lambda s: [int(x) for x in re.findall(r"\d+", os.path.basename(s))])
    ref = f"{base}\\packs\\Microsoft.NETCore.App.Ref"
    refs = sorted(glob.glob(ref + f"\\{major}.*\\ref\\net*\\System.*.dll")) or sorted(glob.glob(run + r"\System.*.dll"))
    names = ("System.Runtime.dll", "System.Console.dll", "System.Linq.dll", "System.Collections.dll", "System.Private.CoreLib.dll")
    refs = [r for r in refs if os.path.basename(r) in names]
    src = copied("cs", refs + [here("work.cs")])
    csc = sdk + r"\Roslyn\bincore"
    a = ["exec", csc + r"\csc.dll", "-nologo", "-deterministic", "-optimize", "-preferreduilang:en-US", "-pathmap:" + src + "=C:\\w", "-out:w.dll", *["-r:" + os.path.basename(r) for r in refs], "work.cs"]
    a2 = [x for x in a if not x.startswith("-pathmap")]
    bin2 = copied("bincore", [f for f in glob.glob(csc + r"\*") if os.path.isfile(f)])
    host = glob.glob(f"{base}\\host\\fxr\\{major}.*")
    files = [f"{csc}={bin2}", f"{run}={run}", r"C:\w=" + src] + [f"{h}={h}" for h in host]
    return Real([base + r"\dotnet.exe", *a], src, ["w.dll"]), [base + r"\dotnet.exe", "--path", base + r"\dotnet.exe", *[x for f in files for x in ("--files", f)], "--cwd", r"C:\w", "--", *a2]


@case("linux")
def gcc():
    """Runs g++ and everything it starts: cc1plus, as, collect2, ld."""
    r = copied("gcc", [here("work.cpp")])
    a = ["-O1", "-std=c++17", "-pthread", "-o", "w", "work.cpp"]
    return Real(["/usr/bin/g++", *a], r, ["w"]), ["/usr/bin/g++", "--files", "/tmp/w/work.cpp=" + here("work.cpp"), "--cwd", "/tmp/w", "--", *a]


@case("linux")
def cpp():
    exe = os.path.join(DIR, "work-cpp")
    subprocess.run(["g++", "-O1", "-std=c++17", "-pthread", "-o", exe, here("work.cpp")], check=True)
    return Real([exe]), [exe]


@case("linux")
def java():
    r = copied("java", [here("Work.java")])
    a = ["-XX:+UseSerialGC", "-Xmx256m", "Work.java"]
    exe = os.path.realpath("/usr/bin/java")
    return Real([exe, *a], r), [exe, "--files", "/tmp/w/Work.java=" + here("Work.java"), "--cwd", "/tmp/w", "--memory", "4096", "--", *a]


@case("linux")
def ruby():
    return Real(["/usr/bin/ruby", here("work.rb")]), ["/usr/bin/ruby", "--files", "/tmp/work.rb=" + here("work.rb"), "--", "/tmp/work.rb"]


@case("linux")
def php():
    return Real(["/usr/bin/php", here("work.php")]), ["/usr/bin/php", "--files", "/etc/php=/etc/php", "--files", "/tmp/work.php=" + here("work.php"), "--", "/tmp/work.php"]


def tell(*a, time=900):
    p = subprocess.run([PROGRAM, *a], capture_output=True, env=ENV, timeout=time)
    return (p.stdout + p.stderr).decode("utf-8", "replace")


def saved(s, what, at="end"):
    to = os.path.join(DIR, "out-" + s + "-" + hashlib.md5(what.encode()).hexdigest()[:6])
    said = tell("look", s, what, "--at", at, "--save", to)
    if not os.path.exists(to):
        return b"" if "saved" not in said and ("nothing" in said or "no bytes" in said or "empty" in said) else ("? " + said).encode()
    with open(to, "rb") as f:
        return f.read()


def real(name, how, record):
    """Returns the native output and the files that were created."""
    file = here(f"expected/{name}.txt")
    if how is None:
        with open(file, encoding="utf-8") as f:
            return f.read(), []
    # started from PowerShell 7, Windows PowerShell would look for its modules in the wrong folders
    env = {k: v for k, v in os.environ.items() if k.lower() != "psmodulepath"} | {"PYTHONDONTWRITEBYTECODE": "1"}
    p = subprocess.run(how.argv, cwd=how.cwd or DIR, capture_output=True, stdin=subprocess.DEVNULL, timeout=300, env=env)
    t = p.stdout.decode("utf-8", "replace").replace("\r\n", "\n") + f"exit code {p.returncode & 0xffffffff}\n"
    if p.stderr.strip():
        t += "errors: " + p.stderr.decode("utf-8", "replace").strip()[:600] + "\n"
    if record and not WIN:
        os.makedirs(here("expected"), exist_ok=True)
        with open(file, "w", encoding="utf-8", newline="\n") as f:
            f.write(t)
    made = []
    for m in how.made:
        with open(os.path.join(how.cwd, m), "rb") as f:
            made.append((m, f.read()))
    return t, made


def one(name, opt):
    with READY:
        how, a = CASES[name]()
    want, made = real(name, how, "--record" in opt)
    if "--record" in opt:
        return True, f"recorded {name}, {want.count(chr(10))} lines"
    t0 = time.time()
    said = tell("open", *a)
    m = re.match(r"(s\d+) ", said)
    if not m:
        return False, f"FAILED {name}: cannot be opened: {said[:500]}"
    s = m.group(1)
    t1 = time.time()
    said = tell("run", s, "--time", "600")
    t2 = time.time()
    code = re.search(r"exit code (\d+)", said)
    count = re.search(r"after ([\d,]+) instructions", said)
    got = saved(s, "output").decode("utf-8", "replace").replace("\r\n", "\n") + (f"exit code {code.group(1)}\n" if code else said[:900] + "\n")
    if name == "compiler":
        ok = "exit code 0" in got
        got = want if ok else got
    err = saved(s, "errors").decode("utf-8", "replace").replace("\r\n", "\n").strip()
    if err:
        got += "errors: " + err[:600] + "\n"
    notes, good = [], got == want
    if not good:
        d = list(difflib.unified_diff(want.splitlines(), got.splitlines(), "real", "machine", lineterm="", n=0))
        notes += ["    " + x[:230] for x in d[2:24]]
    for f, b in made:
        g = saved(s, "file:" + f)
        if g != b:
            good = False
            k = next((i for i, (x, y) in enumerate(zip(b, g)) if x != y), min(len(b), len(g)))
            notes.append(f"    {f}: differs from byte {k:#x} on, {len(b)} bytes on the host, {len(g)} in the emulator {g[:60] if len(g) < 200 else ''}")
        else:
            notes.append(f"    {f}: identical, {len(b):,} bytes")
    t3 = time.time()
    if "--quick" not in opt:
        r = tell("look", s, "repeats", time=1800)
        if "all is the same" not in r:
            good = False
            notes.append("    " + r[:600])
    line = f"{'ok    ' if good else 'FAILED'} {name:<11} open {t1 - t0:5.1f} s   run {t2 - t1:6.1f} s   again {time.time() - t3:6.1f} s   {count.group(1) if count else '?':>16} instructions   {s}"
    if "--keep" not in opt:
        tell("open", "--close", s)
    return good, "\n".join([line, *notes])


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    opt = {a for a in sys.argv[1:] if a.startswith("--")}
    if not opt <= {"--record", "--jobs", "--quick", "--keep"}:
        print(__doc__, "\nAvailable programs:", " ".join(CASES))
        return
    names = [a for a in sys.argv[1:] if not a.startswith("--") and not a.isdigit()] or list(CASES)
    jobs = next((int(b) for a, b in zip(sys.argv, sys.argv[1:]) if a == "--jobs"), 3)
    bad = 0
    try:
        with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
            work = {pool.submit(one, n, opt): n for n in names}
            for f in concurrent.futures.as_completed(work):
                try:
                    good, text = f.result()
                except Exception as e:  # noqa: BLE001
                    good, text = False, f"FAILED {work[f]}: {type(e).__name__}: {str(e)[:900]}"
                bad += not good
                print(text, flush=True)
    finally:
        if "--keep" in opt:
            print("engine kept, PRETEND_HOME=" + ENV["PRETEND_HOME"])
        else:
            tell("stop")
            shutil.rmtree(DIR, ignore_errors=True)
    print(f"{len(names) - bad} of {len(names)} passed")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
