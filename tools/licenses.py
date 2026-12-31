"""Checks docs/licenses.md against the dependencies of the workspace.

Every dependency needs an allowed license and an entry in the list, and the list must not have any
other entries. The license texts inside each package are checked as well, and its code is searched
for the GPL and related licenses.

    python tools/licenses.py                prints problems and exits with 1 if there are any
    python tools/licenses.py --list         prints the table for docs/licenses.md
    python tools/licenses.py --texts FILE   writes the license texts of everything in the product to
                                            FILE, which has to be included in releases
"""
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED = {"MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause", "BSD-1-Clause", "ISC", "0BSD", "Zlib", "Unicode-3.0", "Unlicense", "NCSA"}
DELIVERED = {"pretend", "pretend-bare"}
# a license by the words of its text; the first match counts, since some texts contain others
TEXTS = [
    ("NCSA", r"University of Illinois/NCSA"),
    ("BSD-3-Clause", r"Redistribution and use in source.*(Neither the name|endorse or promote)"),
    ("BSD-2-Clause", r"Redistribution and use in source and binary forms.*binary form must"),
    ("BSD-1-Clause", r"Redistribution and use in source"),
    ("Apache-2.0", r"Apache License"),
    ("MIT", r"Permission is hereby granted, free of charge"),
    ("ISC", r"Permission to use, copy, modify, and(/or)? distribute"),
    ("Zlib", r"provided .as-is.*altered source versions"),
    ("Unicode-3.0", r"UNICODE LICENSE V3"),
    ("Unlicense", r"free and unencumbered software"),
]
NEVER = re.compile(rb"GNU (LESSER |AFFERO |LIBRARY )?GENERAL PUBLIC LICENSE|Mozilla Public License|Boost Software License|SPDX-License-Identifier:[^\n]*(GPL|MPL|SSPL|BUSL)", re.I)
# regalloc2 was relicensed from Firefox with the consent of its authors
ALLOWED_BY_ITS_AUTHORS = b"subsequently relicensed it to Apache-2.0 WITH LLVM-exception"
CODE = (".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".inc", ".s", ".asm", ".def", ".td", ".isle")


def fine(license):
    """True if one side of an OR is allowed, with everything it requires."""
    if not license:
        return False
    t = license.replace("/", " OR ").strip()
    m = re.fullmatch(r"\((.*?)\) AND (.*)", t)
    if m:
        return fine(m.group(1)) and fine(m.group(2))
    return any(all(p.strip(" ()") in ALLOWED for p in side.split(" AND ")) for side in re.split(r"\s+OR\s+", t))


def inside(folder):
    """The licenses whose texts are in a package, and the files that are not allowed."""
    found, bad = set(), []
    for at, _, files in os.walk(folder):
        for f in files:
            text = re.search(r"licen[sc]e|copying|copyright|notice|third.?party", f, re.I) and not f.endswith(".py")
            if not text and not f.endswith(CODE):
                continue
            with open(os.path.join(at, f), "rb") as o:
                d = o.read()
            low = d.lower()
            if any(w in low for w in (b"public license", b"software license", b"spdx-")) and NEVER.search(d) and ALLOWED_BY_ITS_AUTHORS not in b" ".join(d.replace(b"*", b"").split()):
                bad.append(os.path.relpath(os.path.join(at, f), folder).replace("\\", "/"))
            elif text and not f.endswith(CODE):
                t = " ".join(d.decode("utf-8", "replace").split())
                kind = next((n for n, words in TEXTS if re.search(words, t, re.I)), None)
                if kind or len(t) > 1500:
                    found.add(kind or f"an unknown text ({f})")
    return found, bad


def texts(folder):
    for at, _, files in sorted(os.walk(folder)):
        for f in sorted(files):
            if re.match(r"(un)?licen[sc]e|copying|copyright|notice", f, re.I) and not f.endswith((*CODE, ".py")):
                with open(os.path.join(at, f), encoding="utf-8", errors="replace") as o:
                    t = o.read().strip()
                if t:
                    yield os.path.relpath(os.path.join(at, f), folder).replace("\\", "/"), t


def write_texts(packages, to):
    """Writes each text once, with all packages that contain it."""
    by, none = {}, []
    for x in sorted(packages, key=lambda x: (x["name"], x["version"])):
        name = f"{x['name']} {x['version']} ({x['license']})"
        found = list(texts(os.path.dirname(x["manifest_path"])))
        if not found:
            none.append(f"{name}, by {', '.join(x['authors']) or 'its contributors'}, {x['repository'] or ''}")
        for _, t in found:
            by.setdefault(t, [])
            if name not in by[t]:
                by[t].append(name)
    line = "=" * 100
    out = ["Pretend includes the packages listed below. Their licenses require the following texts to be distributed with it."]
    out += [f"{line}\n" + "\n".join(names) + f"\n{line}\n\n{t}" for t, names in sorted(by.items(), key=lambda e: e[1])]
    if none:
        out.append(f"{line}\nThese packages do not include a license text. The texts of the licenses they name are printed above:\n{line}\n\n" + "\n".join(none))
    with open(to, "w", encoding="utf-8", newline="\n") as o:
        o.write("\n\n\n".join(out) + "\n")
    print(f"{len(packages)} packages, {len(by)} texts, {len(none)} packages without a text")


def main():
    p = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if p.returncode:
        sys.exit(p.stderr)
    d = json.loads(p.stdout)
    own = set(d["workspace_members"])
    by = {x["id"]: x for x in d["packages"]}
    nodes = {n["id"]: n for n in d["resolve"]["nodes"]}
    seen, todo = set(), [i for i in own if by[i]["name"] in DELIVERED]
    while todo:
        i = todo.pop()
        if i not in seen:
            seen.add(i)
            macro = any("proc-macro" in t["kind"] for t in by[i]["targets"])
            todo += [] if macro else [x["pkg"] for x in nodes[i]["deps"] if any(k["kind"] is None for k in x["dep_kinds"])]
    others = [x for x in d["packages"] if x["id"] not in own]
    if "--texts" in sys.argv:
        return write_texts([x for x in others if x["id"] in seen], sys.argv[sys.argv.index("--texts") + 1])
    with ThreadPoolExecutor() as pool:
        read = dict(zip((x["id"] for x in others), pool.map(lambda x: inside(os.path.dirname(x["manifest_path"])), others)))
    rows, extra, wrong = {}, {}, []
    for x in others:
        name = f"{x['name']} {x['version']}"
        if not x["source"]:
            wrong.append(f"{name} is a path dependency and does not come from crates.io")
        macro = any("proc-macro" in t["kind"] for t in x["targets"])
        where = "delivered" if x["id"] in seen and not macro else "only while building or testing"
        rows.setdefault((where, x["license"]), []).append(name)
        found, bad = read[x["id"]]
        more = {n for n in found if n not in re.split(r"[ /()]+", x["license"] or "")}
        if more:
            extra[name] = more
        wrong += [f"{name}: {f} has a license that is not allowed" for f in bad]
    if "--list" in sys.argv:
        print("| License | Packages |\n|---|---|")
        for (where, license), v in sorted(rows.items(), key=lambda r: (r[0][0], str(r[0][1]))):
            print(f"| {license}{'' if where == 'delivered' else ', ' + where} | {', '.join(sorted(v))} |")
        for n, v in sorted(extra.items()):
            print(f"{n} also has the text of {', '.join(sorted(v))}")
        return
    doc = open(os.path.join(ROOT, "docs", "licenses.md"), encoding="utf-8").read()
    table = doc[doc.index("| License | Packages |"):doc.index("| Package | Also has the text of |")]
    second = doc[doc.index("| Package | Also has the text of |"):doc.index("## Other components")]
    also = {m[0]: set(m[1].split(", ")) for m in re.findall(r"^\| ([\w-]+ \d[\w.+-]*) \| ([^|]+) \|", second, re.M)}
    lines = {}
    for license, v in re.findall(r"^\| ([^|]+) \| ([^|]+) \|$", table, re.M):
        lines.update({n: license.strip() for n in v.strip().split(", ")})
    for (where, license), v in rows.items():
        for n in v:
            right = f"{license}{'' if where == 'delivered' else ', ' + where}"
            if not fine(license):
                wrong.append(f"{n}: license {license} is not allowed")
            if n not in lines:
                wrong.append(f"{n} ({right}) is not listed in docs/licenses.md")
            elif lines[n] != right:
                wrong.append(f"{n} is listed in docs/licenses.md under {lines[n]}, but its license is {right}")
    for n in sorted(extra.keys() | also.keys()):
        have, says = extra.get(n, set()), also.get(n, set())
        wrong += [f"{n}: the package has the text of {x}, which docs/licenses.md does not mention" for x in have - says]
        wrong += [f"{n}: docs/licenses.md mentions {x}, but the package has no such text" for x in says - have]
        wrong += [f"{n}: {x} is not allowed" for x in have if x not in ALLOWED]
    used = {n for v in rows.values() for n in v}
    wrong += [f"{x} is listed in docs/licenses.md but not used" for x in lines if x not in used and re.search(r" \d+\.", x)]
    print("\n".join(sorted(wrong)) or f"{len(used)} dependencies, all allowed and listed")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
