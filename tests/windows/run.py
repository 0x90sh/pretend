"""Builds the test programs, runs them on the host and in the emulator and compares the results.

    python tests/windows/run.py [-32 | -64] [-v] [NAME...]

-v prints up to 60 differing lines per output instead of 6. Comments at the top of a source control
its test:

  // args: a b       command line
  // input: text\\n   standard input
  // libs: user32    libraries
  // cl: /X          compiler options
  // link: /X        linker options
  // only: 64        width
  // quiet           opens windows: on the host it runs on a hidden desktop
  // act: click OK   user input when the program waits, only in the emulator
  // says: text      expected output, for `act` or if the program must not run on the host, in which
                     case nothing is compared with the host
  // elevated        runs as administrator, only in the emulator. These programs clear event logs, add
                     services and change policies, so they must never be started on a real system
  // outside         on the host it runs outside of the package that the shell belongs to
  // plain           output is not compared with the host, only between the runs in the emulator
  // seeds: 1 7      emulates several computers, see the option --seed of the example `win`

Every program runs three times in the emulator: twice as a whole, and once in pieces with a copy of
the whole machine between them. All three have to agree.

Requires Visual Studio and this build:

    cargo build --release -p pretend-os --example win
"""
import sys
sys.stdout.reconfigure(encoding="utf8", errors="replace")
import os, re, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
OUT = TOP / "target" / "win-tests"
WIN = TOP / "target" / "release" / "examples" / "win.exe"
LOW = subprocess.BELOW_NORMAL_PRIORITY_CLASS


def newest(pattern, need):
    found = [p for p in Path("C:/").glob(pattern) if (p / need).exists()]
    return max(found, key=lambda p: [int(x) for x in re.findall(r"\d+", p.name)])


def compiler(bits):
    arch = "x64" if bits == 64 else "x86"
    vc = newest("Program Files*/Microsoft Visual Studio/2022/*/VC/Tools/MSVC/*", f"lib/{arch}/libcmt.lib")
    kit = Path("C:/Program Files (x86)/Windows Kits/10")
    sdk = newest("Program Files (x86)/Windows Kits/10/Include/10*", "um/windows.h").name
    env = dict(os.environ)
    env["INCLUDE"] = ";".join(map(str, [vc / "include", *(kit / "Include" / sdk / d for d in ("ucrt", "um", "shared", "winrt"))]))
    env["LIB"] = ";".join(map(str, [vc / "lib" / arch, kit / "Lib" / sdk / "ucrt" / arch, kit / "Lib" / sdk / "um" / arch]))
    env["PATH"] = f"{vc / 'bin/Hostx64' / arch};{vc / 'bin/Hostx64/x64'};{env['PATH']}"
    return vc / "bin/Hostx64" / arch / "cl.exe", env


def note(src, key, default=""):
    m = re.search(rf"^// {key}: (.*)$", src, re.M)
    return m[1].strip() if m else default


def build(path, bits, cl):
    out = OUT / str(bits)
    exe = out / f"{path.stem}.exe"
    src = path.read_text("utf8")
    parts = [path, *(path.parent / p for p in re.findall(r'^#include "(tools/.*)"', src, re.M))]
    if exe.exists() and exe.stat().st_mtime > max(p.stat().st_mtime for p in parts):
        return exe
    work = out / f"{path.stem}.d"
    work.mkdir(parents=True, exist_ok=True)
    libs = [f"{x}.lib" for x in note(src, "libs").split()]
    if path.suffix == ".rs":
        cmd, env = ["rustc", "+1.95.0-x86_64-pc-windows-msvc", "-O", "-o", exe, path], None
    elif path.suffix == ".cs":
        csc = "C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        cmd, env = [csc, "/nologo", "/o", f"/platform:x{64 if bits == 64 else 86}", f"/out:{exe}", path], None
    else:
        more = ["/EHsc", "/std:c++17"] if path.suffix == ".cpp" else []
        cmd = [cl[0], "/nologo", "/O1", "/W3", "/wd4312", "/wd4311", "/D_CRT_SECURE_NO_WARNINGS", *more, *note(src, "cl").split()]
        cmd, env = [*cmd, path, f"/Fe:{exe}", "/link", *libs, *note(src, "link").split()], cl[1]
    r = subprocess.run(list(map(str, cmd)), cwd=work, env=env, capture_output=True, creationflags=LOW)
    if r.returncode:
        raise RuntimeError(f"build failed: {(r.stdout + r.stderr).decode('mbcs', 'replace')}")
    return exe


def marked(src, word):
    return re.search(rf"^// {word}$", src, re.M) is not None


def notes(src, key):
    return re.findall(rf"^// {key}: (.*)$", src, re.M)


def outside(exe, args, work):
    """Starts a program outside of the package of the current shell.

    A shell from a package has its own view of the user registry, and the COM service does not see
    what is written there. PowerShell from the Microsoft Store starts programs that do not belong to
    its package.
    """
    shell = shutil.which("pwsh")
    if not shell:
        return subprocess.run([str(exe), *args], capture_output=True, timeout=60, cwd=work, creationflags=LOW)
    out, err = work / "out.txt", work / "err.txt"
    of = f"-ArgumentList {','.join(repr(a) for a in args)}" if args else ""
    line = f"$p = Start-Process -FilePath '{exe}' {of} -WorkingDirectory '{work}' -RedirectStandardOutput '{out}' -RedirectStandardError '{err}' -PassThru; $null = $p.Handle; $p.WaitForExit(); exit $p.ExitCode"
    r = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", line], capture_output=True, timeout=90, creationflags=LOW)
    r.stdout, r.stderr = out.read_bytes(), err.read_bytes()
    return r


def native(exe, args, data, quiet, free=False, again=False):
    saved = exe.with_suffix(".native")
    if not again and saved.exists() and saved.stat().st_mtime > exe.stat().st_mtime:
        return eval(saved.read_text("utf8"))
    work = exe.with_suffix(".run")
    work.mkdir(exist_ok=True)
    if free:
        r = outside(exe, args, work)
    else:
        r = subprocess.run([*map(str, quiet), str(exe), *args], input=data, capture_output=True, timeout=60, cwd=work, creationflags=LOW)
    r = r.returncode, r.stdout, r.stderr
    saved.write_text(repr(r), "utf8")
    return r


def machine(exe, args, data, acts, seed, elevated):
    acts = [x for a in acts for x in ("--act", a)]
    env = {**os.environ, "PRETEND_ADMIN": "1"} if elevated else None
    r = subprocess.run([str(WIN), "--check", "--seed", seed, *acts, str(exe), *args], input=data, capture_output=True, creationflags=LOW, timeout=600, env=env)
    err, _, told = r.stderr.partition(b"\n[check")
    return r.returncode, r.stdout, err, told.decode("utf8", "replace")


def one(path, bits, cl):
    src = path.read_text("utf8")
    if note(src, "only", str(bits)) != str(bits):
        return None
    args, data = note(src, "args").split(), note(src, "input").replace("\\n", "\n").encode()
    try:
        exe = build(path, bits, cl)
        acts = notes(src, "act")
        elevated = marked(src, "elevated")
        told = acts or elevated or "// says:" in src
        ask = lambda again: native(exe, args, data, [OUT / "64" / "quiet.exe"] if marked(src, "quiet") else [], marked(src, "outside"), again)
        real = (0, "\n".join(notes(src, "says")).encode(), b"") if told else ask(False)
        runs = [machine(exe, args, data, acts, seed, elevated) for seed in note(src, "seeds", "1").split()]
        say = [x for run in runs for x in compare(src, real, *run)]
        if say and not told:
            real = ask(True)
            say = [x for run in runs for x in compare(src, real, *run)]
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        return path.stem, bits, False, str(e)[:3000]
    return path.stem, bits, not say, "\n  ".join(say) if say else runs[0][3].split("\n")[0].strip(" ]")


def compare(src, real, code, out, err, told):
    say = []
    if not marked(src, "plain"):
        if real[0] & 0xFFFFFFFF != code & 0xFFFFFFFF:
            say.append(f"exit code {code & 0xFFFFFFFF:#x} instead of {real[0] & 0xFFFFFFFF:#x}")
        for what, a, b in (("output", real[1], out), ("error output", real[2], err)):
            a, b = a.decode("utf8", "replace").splitlines(), b.decode("utf8", "replace").splitlines()
            wrong = [(i, x, y) for i, (x, y) in enumerate(zip(a + [None] * len(b), b + [None] * len(a))) if x != y]
            say += [f"{what} line {i + 1}:\n    host     {x}\n    emulator {y}" for i, x, y in wrong[: 60 if "-v" in sys.argv else 6]]
            if wrong:
                say.append(f"{len(wrong)} lines differ, {len(a)} lines on the host, {len(b)} in the emulator")
    if not told.startswith(" same"):
        say.append(told[:1500])
    return say


def main():
    names = [a for a in sys.argv[1:] if not a.startswith("-")]
    widths = [b for b in (64, 32) if f"-{b}" in sys.argv] or [64, 32]
    files = sorted(p for p in HERE.iterdir() if p.suffix in (".c", ".cpp", ".cs", ".rs") and (not names or p.stem in names))
    good = every = 0
    (OUT / "64").mkdir(parents=True, exist_ok=True)
    build(HERE / "tools" / "quiet.c", 64, compiler(64))
    for bits in widths:
        (OUT / str(bits)).mkdir(parents=True, exist_ok=True)
        cl = compiler(bits)
        with ThreadPoolExecutor(3) as pool:
            for r in pool.map(lambda p: one(p, bits, cl), files):
                if r:
                    every += 1
                    good += r[2]
                    print(f"{'ok' if r[2] else 'FAILED'} {r[0]} {r[1]}: {r[3]}", flush=True)
    print(f"{good} of {every} passed")


if __name__ == "__main__":
    main()
