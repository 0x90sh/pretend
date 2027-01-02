"""Fills the memory of small containers. The engine has to stop the program and to keep all sessions.

    python tests/bombs/full.py [IMAGE]

IMAGE is pretend:local if nothing else is given. Each case gets a container of its own, which is removed at the end.
"""

import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

IMAGE = sys.argv[1] if len(sys.argv) > 1 else "pretend:local"
# MB of the container, PRETEND_MEMORY, MB that another process holds
CASES = {"limit": (2048, 27000, 0), "helper": (2048, None, 600), "both": (1024, 27000, 200)}
HOLD = "import time; b = b'x' * ({} << 20); time.sleep(300)"
# keeps everything that it reads
EAT = ["/usr/bin/tail", "--memory", "20000", "--", "/dev/zero"]


def docker(*a):
    p = subprocess.run(["docker", *a], capture_output=True, text=True, encoding="utf-8", timeout=100)
    return (p.stdout + p.stderr).strip()


def case(name):
    mb, limit, held = CASES[name]
    box = f"pretend-full-{name}-{os.getpid()}"
    limits = ["--memory", f"{mb}m", "--memory-swap", f"{mb}m", "--network", "none", "--tmpfs", "/tmp:mode=1777"]
    asked = ["--env", f"PRETEND_MEMORY={limit}"] if limit else []
    said = docker("run", "-d", "--init", "--name", box, *limits, *asked, IMAGE)
    try:
        if held:
            docker("exec", "-d", box, "python3", "-c", HOLD.format(held))
        time.sleep(2)
        docker("exec", box, "pretend", "open", "/bin/true")
        said = docker("exec", box, "pretend", "open", *EAT)
        ran = docker("exec", box, "pretend", "run", "s2", "--time", "60")
        left = docker("exec", box, "pretend", "open")
        bad = [] if "memory" in ran.split("\n")[0] and ran.startswith("limit") else ["the wrong end"]
        bad += [] if left.startswith("2 sessions") else ["sessions are gone"]
        bad += [] if bool(limit) == ("is too much" in said) else ["the lowered limit"]
        return bad, ran.split("\n")[0]
    finally:
        docker("rm", "-f", box)


def main():
    with ThreadPoolExecutor() as p:
        done = dict(zip(CASES, p.map(case, CASES)))
    for name, (bad, ran) in done.items():
        print(f"{'BAD: ' + ', '.join(bad) if bad else 'ok'} {name}  {ran}")
    return any(bad for bad, _ in done.values())


if __name__ == "__main__":
    sys.exit(main())
