"""Compares individual Windows functions in the emulator with the host.

    python tests/api/run.py [AREA | FILE | FUNCTION ...] [-32 | -64] [-v]

Each block T(NAME) in a C file exercises one function, see api.h. On the host the programs run on a
hidden desktop. They must not access the network, change accounts, settings or files outside their
directory, or print anything specific to the host.
"""
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "windows"))
import run as W  # noqa: E402

OUT = HERE.parent.parent / "target" / "api-tests"


def blocks(out):
    """Output of each block, and the name of the block that was still running at the end."""
    said, name = {}, None
    for line in out.decode("utf8", "replace").splitlines():
        if line.startswith("[") and name is None:
            name, now = line[1:], []
        elif line == "]" and name:
            said[name], name = now, None
        elif name:
            now.append(line)
    return said, name


def run(cmd, cwd, limit):
    try:
        r = subprocess.run(list(map(str, cmd)), stdin=subprocess.DEVNULL, capture_output=True, cwd=cwd, timeout=limit, creationflags=W.LOW)
        return r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        return e.stdout or b"", b"timed out"


def native(exe):
    saved = exe.with_suffix(".native")
    if not saved.exists() or saved.stat().st_mtime < exe.stat().st_mtime:
        work = exe.with_suffix(".run")
        work.mkdir(exist_ok=True)
        out, err = run([W.OUT / "64" / "quiet.exe", exe], work, 120)
        said, left = blocks(out)
        if left or not said:
            raise RuntimeError(f"{left or 'it'} does not finish on the host. {err.decode('utf8', 'replace')[:500]}")
        saved.write_text(repr(said), "utf8")
    return eval(saved.read_text("utf8"))


def machine(exe, names):
    """Runs all blocks in the emulator. If one stops the machine, the next run starts after it."""
    said, stops, todo = {}, {}, list(names)
    while todo:
        out, err = run([W.WIN, "--limit", 6 * 10**9, exe, todo[0]], None, 300)
        got, left = blocks(out)
        said.update(got)
        left = left or (None if got else todo[0])
        if left not in todo:
            break
        stops[left] = err.decode("utf8", "replace").strip()[-600:]
        todo = todo[todo.index(left) + 1 :]
    return said, stops


def one(path, bits, cl):
    exe = OUT / str(bits) / f"{path.parent.name}-{path.stem}.exe"
    if not exe.exists() or exe.stat().st_mtime < max(path.stat().st_mtime, (HERE / "api.h").stat().st_mtime):
        work = exe.with_suffix(".d")
        work.mkdir(parents=True, exist_ok=True)
        libs = [f"{x}.lib" for x in W.note(path.read_text("utf8"), "libs").split()]
        flags = ["/nologo", "/O1", "/W3", "/wd4312", "/wd4311", "/wd4996", "/D_CRT_SECURE_NO_WARNINGS", f"/I{HERE}"]
        r = subprocess.run(list(map(str, [cl[0], *flags, path, f"/Fe:{exe}", "/link", *libs])), cwd=work, env=cl[1], capture_output=True, creationflags=W.LOW)
        if r.returncode:
            raise RuntimeError((r.stdout + r.stderr).decode("mbcs", "replace")[-3000:])
    real = native(exe)
    return real, *machine(exe, real)


def attempt(path, bits, cl):
    try:
        return one(path, bits, cl)
    except (RuntimeError, OSError) as e:
        return str(e)[:3000]


def main():
    words = [a for a in sys.argv[1:] if not a.startswith("-")]
    files = sorted(HERE.glob("*/*.c"))
    where = {n: p for p in files for n in re.findall(r"^T\((\w+)\)", p.read_text("utf8"), re.M)}
    chosen = [p for p in files if not words or {p.parent.name, p.stem} & {*words} or any(where.get(w) == p for w in words)]
    only = {w for w in words if w in where}
    (W.OUT / "64").mkdir(parents=True, exist_ok=True)
    W.build(HERE.parent / "windows" / "tools" / "quiet.c", 64, W.compiler(64))
    results = {}
    for bits in [b for b in (64, 32) if f"-{b}" in sys.argv] or [64, 32]:
        cl = W.compiler(bits)
        with ThreadPoolExecutor(3) as pool:
            for p, r in zip(chosen, pool.map(lambda p: attempt(p, bits, cl), chosen)):
                if isinstance(r, str):
                    print(f"failed: {p.parent.name}/{p.name} {bits}: {r}", flush=True)
                    results[f"{p.parent.name}/{p.name}"] = ["failed"]
                    continue
                real, said, stops = r
                for n in [n for n in real if not only or n in only]:
                    way = "same" if said.get(n) == real[n] else "stops" if n in stops else "different"
                    results.setdefault(n, []).append(way)
                    if way == "same":
                        continue
                    print(f"{way} {n} {bits}  ({p.parent.name}/{p.name})")
                    if n in stops:
                        print("    " + stops[n].replace("\n", "\n    "))
                        continue
                    a, b = real[n], said.get(n, [])
                    wrong = [(x, y) for x, y in zip(a + [None] * len(b), b + [None] * len(a)) if x != y]
                    for x, y in wrong[: 40 if "-v" in sys.argv else 4]:
                        print(f"    host     {x}\n    emulator {y}")
    good = sum({*w} == {"same"} for w in results.values())
    print(f"{good} of {len(results)} functions match")


if __name__ == "__main__":
    main()
