"""Compares what scripts with hooks observe in Unicorn and in Pretend.

    bash tools/w.sh run bash tests/other/hooks.sh [COUNT] [SEED] [-v]

Runs COUNT random programs (default 2000) from `hooks_play.py` with both and compares every event,
every register and the memory. -v prints up to 40 differences instead of 6. Intentional differences
are listed in `reason`.

`hooks.sh` provides a Python with Unicorn and sets PRETEND_LIB.
"""
import collections
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
CODE = 0x10000
PLAY = os.path.join(HERE, "hooks_play.py")
words = [a for a in sys.argv[1:] if a[0] != "-"]
COUNT, SEED = int((words + ["2000"])[0]), int((words + ["", "1"])[1] or 1) if len(words) > 1 else 1


def run(ours, first, n):
    env = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "..", "python"))
    out = {}
    # a case that crashes the interpreter must not hide the others
    while n > 0:
        r = subprocess.run([sys.executable] + (["-m", "pretend_unicorn"] if ours else []) + [PLAY, str(first), str(n)], capture_output=True, text=True, env=env)
        rows = [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]
        out.update((x["seed"], x) for x in rows)
        done = len(rows)
        if done < n:
            out[first + done] = {"seed": first + done, "error": f"the process died ({r.returncode}) {r.stderr[-200:]}"}
            done += 1
        first, n = first + done, n - done
    return out


def reason(u, o):
    """Explains an intentional difference between two results. Returns None for any other."""
    if "error" in u:
        return "Unicorn: " + u["error"][:60]
    codes = bytes.fromhex(u["code"])
    if any(x[:2] == ["act", "code"] for x in u["heard"]):
        return "a hook changes code ahead of the program: Unicorn runs the old code to the end of the block"
    if u["rounds"][-1][0] != "ok" and (u["count"] or {"code", "act", "late"} & set(u["uses"])) and all(u[k] == o[k] for k in ("rounds", "heard", "memory")) and u["left"][:16] == o["left"][:16]:
        return "flags after an error with a hook on every instruction: Unicorn loses the carry flag, without the hook both agree"
    end = u["rounds"][-1][-1]
    if u["rounds"][-1][0] in ("UC_ERR_WRITE_UNMAPPED", "UC_ERR_READ_UNMAPPED") and all(u[k] == o[k] for k in ("rounds", "heard")) and u["left"][:8] == o["left"][:8]:
        return "a failing access across the end of the memory: Unicorn completes the first half, a processor does not"
    if u["count"] and isinstance(end, int) and codes[max(0, end - CODE - 3):][:2] == b"\x0f\xaf" and u["left"][:16] == o["left"][:16]:
        return "a count that ends right after a multiplication: the zero flag is undefined there"
    if any(x[0] == "act" for x in u["heard"]) and all(u[k] == o[k] for k in ("rounds", "heard", "memory")) and u["left"][:16] == o["left"][:16]:
        return "flags after a hook on one instruction that changes something: Unicorn loses them, with a second hook on every instruction both agree"
    if u["own"]:
        return "an instruction that writes to its own page: Unicorn starts, reports and counts it twice and loses the carry flag"
    return None


def plain(x, stale):
    """Normalizes details of an event that Unicorn reports differently."""
    if x[0] == "code" and x[2] == 0xF1F1F1F1:
        return x[:2] + [2] + x[3:]
    if stale and x[0] in ("read", "write"):
        return x[:-1]
    if x[0] == "fault":
        return x[:3] + [x[3] & (1 << 52) - 1] + x[4:]
    return x


def differs(u, o):
    if u.get("count"):
        u["heard"] = [x for i, x in enumerate(u["heard"]) if x[0] != "block" or i == 0 or u["heard"][i - 1] != x]
        if len(u["heard"]) == len(o["heard"]) + 1 and u["heard"][-1][0] == "block":
            u["heard"].pop()
    if "error" in o:
        return "error"
    if "endless" in u or "endless" in o:
        return None if "endless" in u and "endless" in o else "endless"
    for r in (u, o):
        stale = any(x[0] == "invalid" for x in r["heard"])
        if stale and r["rounds"][-1][0] != "ok":
            r["rounds"][-1].pop()
            r["left"][16] = 0
        r["heard"] = [plain(x, stale) for x in r["heard"]]
    for k in ("rounds", "heard", "left", "memory"):
        if u[k] != o[k]:
            return k
    return None


step = max(1, COUNT // (2 * (os.cpu_count() or 4) // 3))
parts = [(SEED * 1000000 + i, min(step, COUNT - i)) for i in range(0, COUNT, step)]
with ThreadPoolExecutor(max(2, (os.cpu_count() or 4) // 2)) as pool:
    theirs = [pool.submit(run, False, *p) for p in parts]
    ours = [pool.submit(run, True, *p) for p in parts]
    A, B = {}, {}
    [A.update(f.result()) for f in theirs]
    [B.update(f.result()) for f in ours]
same, known, bad = 0, collections.Counter(), []
for s in sorted(A):
    u, o = A[s], B[s]
    d = differs(u, o) if "error" not in u else "error"
    if not d:
        same += 1
    elif r := reason(u, o):
        known[r] += 1
    else:
        bad.append((d, s))
events = sum(len(x.get("heard", ())) for x in A.values())
print(f"{len(A)} programs, {events} events: {same} equal, {sum(known.values())} with a known difference, {len(bad)} different")
for r, n in known.most_common():
    print(f"  {n:5} {r}")
kinds = collections.Counter(d for d, _ in bad)
if bad:
    print("  first difference:", dict(kinds))
for d, s in bad[: 40 if "-v" in sys.argv else 6]:
    u, o = A[s], B[s]
    print(f"\nseed {s}, {d}, {o.get('bits')} bit, {' '.join(o.get('uses', ()))}, count {o.get('count')}, until {o.get('until', 0):#x}\n  {o.get('code')}")
    if d in ("error", "endless"):
        print("  ", o.get("error"))
        continue
    print("  ends:", u["rounds"], o["rounds"])
    if d != "rounds" or u["heard"] != o["heard"]:
        i = next((i for i, (x, y) in enumerate(zip(u["heard"], o["heard"])) if x != y), min(len(u["heard"]), len(o["heard"])))
        show = lambda h: [" ".join(hex(v) if isinstance(v, int) and not isinstance(v, bool) else str(v) for v in x) for x in h[max(0, i - 2):i + 4]]
        print(f"  event {i} of {len(u['heard'])} and {len(o['heard'])}\n    unicorn {show(u['heard'])}\n    pretend {show(o['heard'])}")
    if u["left"] != o["left"]:
        print("  registers:", [(i, hex(x), hex(y)) for i, (x, y) in enumerate(zip(u["left"], o["left"])) if x != y])
sys.exit(bool(bad))
