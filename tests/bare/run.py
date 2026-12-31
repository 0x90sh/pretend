"""Tests the C and Python interfaces of the machine without an operating system.

    python tests/bare/run.py                            on Windows
    bash tools/w.sh run python3 tests/bare/run.py       on Linux

Requires `cargo build --release -p pretend-bare` and a C compiler: Visual Studio on Windows, gcc on
Linux.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
WIN = os.name == "nt"
OUT = os.path.join(os.environ.get("CARGO_TARGET_DIR") or os.path.join(ROOT, "target"), "release")
LIB = os.environ.setdefault("PRETEND_LIB", os.path.join(OUT, "pretend_bare.dll" if WIN else "libpretend_bare.so"))
with tempfile.TemporaryDirectory(prefix="pretend-bare-") as d:
    exe = os.path.join(d, "door.exe" if WIN else "door")
    src, inc = os.path.join(HERE, "door.c"), os.path.join(ROOT, "crates", "bare", "include")
    if WIN:
        p = [x.replace("\\", "/") for x in (exe, src, "/I" + inc, LIB + ".lib")]
        subprocess.run([r"C:\Program Files\Git\bin\bash.exe", "tools/cl.sh", "64", *p, "/W3", "/WX"], check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
    else:
        subprocess.run(["gcc", "-std=c99", "-Wall", "-Wextra", "-Werror", "-O1", "-I" + inc, src, LIB, "-o", exe], check=True)
    env = dict(os.environ, PATH=os.path.dirname(LIB) + os.pathsep + os.environ["PATH"], LD_LIBRARY_PATH=os.path.dirname(LIB))
    c = subprocess.run([exe], env=env, capture_output=True, text=True)
    print("ok door.c" if c.returncode == 0 else f"FAILED door.c ({c.returncode}): {c.stdout}{c.stderr}", flush=True)
p = subprocess.run([sys.executable, os.path.join(HERE, "door.py")])
sys.exit(c.returncode != 0 or p.returncode != 0)
