"""Runs the scripts in `scripts/` with Unicorn and with Pretend and compares their output.

    bash tools/w.sh run python3 tests/bare/same.py [NAME...]

Requires `cargo build --release -p pretend-bare`, and Unicorn 2.1.4 in the virtual environment that
`tests/other/run.sh` creates.
"""
import difflib
import glob
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
THEIRS = os.path.expanduser("~/.cache/pretend/ucvenv/bin/python")
OURS = "import sys, runpy; sys.path.insert(0, sys.argv[2]); import pretend_unicorn; pretend_unicorn.install(); runpy.run_path(sys.argv[1], run_name='__main__')"
os.environ.setdefault("PRETEND_LIB", os.path.join(os.environ.get("CARGO_TARGET_DIR") or os.path.join(ROOT, "target"), "release", "libpretend_bare.so"))

bad = 0
for path in sorted(glob.glob(os.path.join(HERE, "scripts", "*.py"))):
    name = os.path.basename(path)[:-3]
    if name == "build" or sys.argv[1:] and name not in sys.argv[1:]:
        continue
    both = []
    for line in ([THEIRS, path], [sys.executable, "-c", OURS, path, os.path.join(ROOT, "python")]):
        p = subprocess.run(line, capture_output=True, text=True, timeout=120)
        both.append([x for x in (p.stdout + p.stderr).splitlines() if "WARNING" not in x] + [f"exit {p.returncode}"])
    if both[0] == both[1]:
        print("ok", name, len(both[0]), "lines")
    else:
        bad += 1
        print("FAILED", name)
        print("\n".join(list(difflib.unified_diff(*both, "Unicorn", "Pretend", lineterm="", n=0))[:40]))
sys.exit(bool(bad))
