"""Compares address translation and access rights of Unicorn and Pretend.

    bash tools/w.sh run bash tests/other/tables.sh [FORM...] [--count N] [--seed N] [--show N]

Random accesses to random tables run with both, through the same Python interface. FORM is a kind of
table, by default all of them run.

A difference does not prove an error in the engine. The manual of the processor decides. Differences
that were checked are explained by the `known` or `reason` function of the form.
"""
import argparse
import collections
import importlib
import json
import os
import random
import signal
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
PART = 500


class Whole:
    """A form in a module of its own.

    `play(random)` runs one case and returns its final state. `reason(unicorn, ours)` explains an
    intentional difference between two of them, or returns None.
    """

    def __init__(self, unit):
        self.unit = unit

    def accesses(self, rnd):
        case = self.unit.play(random.Random(rnd.getrandbits(64)))
        yield case.pop("what"), f"{case['end']} {json.dumps(case)}"

    def known(self, what, *ends):
        return self.unit.reason(*({"what": what, **json.loads(e[e.index("{"):])} for e in ends))


def forms():
    out = {}
    for m in ("mips", "ppc"):
        out.update(importlib.import_module("walks." + m).FORMS)
    for name, m in {"m68k": "m68k", "sparc": "sparc", "s390x": "s390x", "arm-regions": "arm", "x86-tasks": "x86"}.items():
        out[name] = Whole(importlib.import_module("walks." + m))
    return out


def play(name, seed, count):
    """Prints one line per access with the access and its result."""
    form = forms()[name]
    rnd, n = random.Random(f"{name} {seed}"), 0
    while n < count:
        signal.alarm(20)
        for what, end in form.accesses(rnd):
            print(f"{what}\t{end}", flush=True)
            n += 1


def side(ours, name, seed, count):
    code = "import sys; sys.path[:0] = [sys.argv.pop(1), sys.argv.pop(1)]\n"
    if ours:
        code += "import pretend_unicorn; pretend_unicorn.install()\n"
    code += "import tables; tables.play(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]))"
    line = [sys.executable, "-c", code, HERE, os.path.join(os.path.dirname(os.path.dirname(HERE)), "python"), name, str(seed), str(count)]
    return subprocess.Popen(line, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("form", nargs="*")
    a.add_argument("--count", type=int, default=3000)
    a.add_argument("--seed", type=int, default=1)
    a.add_argument("--show", type=int, default=6)
    a = a.parse_args()
    all_forms, bad = forms(), 0
    for name in a.form or all_forms:
        known, same, differ, ends, part, done, broken = collections.Counter(), 0, [], collections.Counter(), 0, 0, 0
        while done < a.count:
            runs = [side(ours, name, a.seed * 1000 + part, min(PART, a.count - done)) for ours in (False, True)]
            texts = [r.communicate() for r in runs]
            theirs, ours = ([x.split("\t") for x in t.splitlines()] for t, _ in texts)
            if runs[0].returncode < 0:
                # Unicorn takes the whole process down, what it did before still counts
                broken, ours = broken + 1, ours[:len(theirs)]
            elif runs[0].returncode or runs[1].returncode:
                sys.exit(f"{name}: one of the two sides failed\n" + "\n".join(err[-2000:] for _, err in texts))
            if [x[0] for x in theirs] != [x[0] for x in ours]:
                sys.exit(f"{name}: the two sides ran different accesses")
            part, done = part + 1, done + len(theirs)
            for (what, t), (_, o) in zip(theirs, ours):
                why = t != o and all_forms[name].known(what, t, o)
                if t == o:
                    same += 1
                    ends[t.split()[0] if t[0].isalpha() else "register"] += 1
                elif why:
                    known[why] += 1
                else:
                    differ.append((what, t, o))
        print(f"{name}: {done} accesses, {same} equal, {sum(known.values())} known, {len(differ)} different   ({', '.join(f'{n} {k}' for k, n in ends.most_common())})")
        if broken:
            print(f"  Unicorn crashed {broken} times")
        for why, n in known.most_common():
            print(f"  known {n}: {why}")
        for what, t, o in differ[:a.show]:
            print(f"  {what}\n    Unicorn {t}\n    Pretend {o}")
        bad += len(differ)
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
