"""Updates the lists of COM classes and interfaces from the Windows installation of the host.

    python tools/classes.py LIST

LIST is the list of files that `pretend` keeps in `.pretend/windows.txt`. Only entries that belong
to one of these files are taken, and only if the file is a part of Windows, so nothing of other products
or specific to the host. `tools/foreign.py` checks that for all tables. Existing
entries of `classes.txt` are not changed.
"""
import collections
import contextlib
import os
import re
import sys
import winreg

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEXT = os.path.join(HERE, "crates", "os", "src", "windows", "classes.txt")
FACES = os.path.join(HERE, "crates", "os", "src", "windows", "interfaces.txt")
VIEWS = {"64": winreg.KEY_WOW64_64KEY, "32": winreg.KEY_WOW64_32KEY}
ID = re.compile(r"\{([0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})\}$")
SERVICES = "SYSTEM\\CurrentControlSet\\Services\\"
TOKENS = ("b77a5c561934e089", "b03f5f7f11d50a3a", "31bf3856ad364e35")
# Printer drivers and Windows Security are updated apart from the rest. Many programs bring the numbered
# sound libraries of DirectX, which are worth having: an entry only counts where its file is there.
FINE = re.compile(r"\\(spool\\drivers|securityhealth)\\|\\(xaudio2|xactengine\d)_\d+\.dll$", re.I)


def keys(k):
    i = 0
    while True:
        try:
            yield winreg.EnumKey(k, i)
        except OSError:
            return
        i += 1


def values(k, name):
    out, i = {}, 0
    try:
        with winreg.OpenKey(k, name) as h:
            while True:
                n, v, _ = winreg.EnumValue(h, i)
                out[n.lower()] = v if isinstance(v, str) else str(v)
                i += 1
    except OSError:
        return out


def text(v):
    """Formats a value as one field of a line."""
    v = " ".join((v or "").replace("|", "/").split())
    return "" if v.startswith("@") else v


def of_windows(command):
    """True if the file belongs to Windows itself.

    Such a file has a second name in the component store, or does not exist on the host. Drivers and
    other products in the Windows folder have only one name.
    """
    p = os.path.expandvars(command or "").lower().strip('" ').removeprefix("\\\\?\\")
    p = re.sub(r'(\.\w{2,3})["\s].*', r"\1", p)
    if not p.startswith("c:\\windows\\") or "\\driverstore\\" in p:
        return False
    return not os.path.exists(p) or os.stat(p).st_nlink > 1 or "\\securityhealth\\" in p


def foreign(command):
    """Returns the file of a command if it belongs to another product than Windows.

    A file of Windows has a second name in the component store, wherever it is. One that is not there
    counts as foreign only outside of the Windows folder, where the optional parts of Windows are.
    """
    p = os.path.expandvars(command.strip()).strip('" ').removeprefix("\\\\?\\").removeprefix("\\??\\")
    p = re.sub(r"(?i)^(\\systemroot|(?=system32\\|syswow64\\))\\?", lambda _: os.environ["SystemRoot"] + "\\", p)
    p = re.sub(r'(?i)(\.(?:exe|dll|ocx|ax|tlb|olb|sys|cpl|prm))(["\s\\].*)?$', r"\1", p)
    p = os.path.normpath(p if "\\" in p else os.path.join(os.environ["SystemRoot"], "System32", p))
    if FINE.search(p):
        return None
    for f in (p, p.replace("Program Files\\", "Program Files (x86)\\")):
        if os.path.exists(f):
            return None if os.stat(f).st_nlink > 1 else f
    return None if p.lower().startswith(os.environ["SystemRoot"].lower() + "\\") else p


def main():
    lines = open(sys.argv[1], encoding="utf8").read().splitlines()
    files = {l.split(" ", 1)[1].split("\t")[0].lower().replace("/", "\\") for l in lines if " " in l}
    names = {f.rsplit("\\", 1)[-1] for f in files}

    def place(v):
        """`system32\\ole32.dll` for a file of Windows, the 64-bit one if there are two."""
        if v and foreign(v):
            return None
        v = re.sub(r'(\.\w{2,3})["\s].*', r"\1", os.path.expandvars(v or "").strip(' "'))
        v = os.path.normpath(v).lower()
        v = v.removeprefix("c:\\")
        if "\\" not in v:
            v = "windows\\system32\\" + v
        v = v.replace("windows\\syswow64\\", "windows\\system32\\").replace("program files (x86)\\", "program files\\")
        narrow = v.replace("system32\\", "syswow64\\").replace("program files\\", "program files (x86)\\")
        return v.removeprefix("windows\\") if v in files or narrow in files else None

    old = open(TEXT, encoding="utf8").read()
    head, rest = old.split("\n[", 1)
    head = head.split("\n# Made")[0] + "\n# Made by tools/classes.py, which keeps existing entries."
    parts = re.split(r"\n(?=\[)", "[" + rest.rstrip("\n"))
    group = collections.OrderedDict((p.split("\n", 1)[0], p.split("\n")[1:]) for p in parts)
    known = {l[:36].upper() for g, ls in group.items() if g.split(" ")[0] in ("[library", "[net", "[clr", "[server") for l in ls}
    group.pop("[absent]")
    group = collections.OrderedDict((g, ls) for g, ls in group.items() if not g.startswith("[service"))
    progs = {l.split("|")[0].lower() for l in group["[names]"]}

    apps = {}
    root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\AppID")
    for k in filter(ID.match, keys(root)):
        v = values(root, k)
        if v.get("localservice"):
            with contextlib.suppress(OSError):
                image = values(winreg.HKEY_LOCAL_MACHINE, SERVICES + v["localservice"]).get("imagepath", "")
                if of_windows(re.sub(r"(?i)^(%systemroot%|\\systemroot|(?=system32))\\?", lambda _: "C:\\Windows\\", image)):
                    apps[k.upper()] = f"[app {k.upper()[1:-1]}|{v['localservice']}]"
        elif v.get("dllsurrogate") == "":
            apps[k.upper()] = f"[app {k.upper()[1:-1]}]"

    # class: name, program ids, and what serves it for programs of each width
    found, led, others = {}, [], set()
    for bits, view in VIEWS.items():
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\CLSID", 0, winreg.KEY_READ | view)
        for k in keys(root):
            m = ID.match(k)
            if not m:
                continue
            lib, server = values(root, k + r"\InprocServer32"), values(root, k + r"\LocalServer32")
            serve = None
            if "assembly" in lib and "class" in lib:
                a = lib["assembly"]
                if "codebase" not in lib and a.lower().endswith(TOKENS) and a.split(",")[0].lower() + ".dll" in names:
                    serve = f"[net {a}|{lib.get('runtimeversion', '')}", lib["class"]
            elif (f := place(lib.get(""))) and "mscoree" not in f:
                serve = f"[library {f}|{text(lib.get('threadingmodel'))}", None
            elif "mscoree" in lib.get("", "").lower() and "class" not in lib:
                file = values(root, k + r"\Server").get("", "").lower()
                if file.rsplit("\\", 1)[-1] in names or not file:
                    versions = ",".join(v for v in keys(winreg.OpenKey(root, k + r"\InprocServer32")) if v[0].isdigit())
                    serve = f"[clr {file}|{text(lib.get('threadingmodel'))}|{versions}", None
            elif (f := place(server.get(""))):
                serve = f"[server {f}", None
            ours = lib.get("") or server.get("")
            app = apps.get(values(root, k).get("appid", "").upper())
            if ours and foreign(ours):
                others.add(m[1].upper())
            if app and (serve or not ours):
                led.append((app, m[1].upper(), "" if serve else text(values(root, k).get(""))))
            if serve is None and not of_windows(ours):
                continue
            c = found.setdefault(m[1].upper(), {"serve": {}})
            c["name"] = text(values(root, k).get(""))
            c["prog"] = [text(values(root, f"{k}\\{n}").get("")) for n in ("ProgID", "VersionIndependentProgID")]
            c["serve"][bits] = serve

    # a class of another product can be without a file in one of the views
    for app, i, name in led:
        ls = group.setdefault(app, []) if i not in others else None
        if ls is not None and not any(l[:36] == i for l in ls):
            ls.append(f"{i}|{name}".rstrip("|"))

    absent, new = set(), 0
    for i, c in sorted(found.items()):
        if i in known:
            continue
        serve = {b: s for b, s in c["serve"].items() if s}
        if not serve:
            absent.add(i[:8])
            continue
        new += 1
        both = len(set(serve.values())) == 1 and len(serve) == 2
        for b, (g, net) in list(serve.items())[: 1 if both else 2]:
            only = "" if both or g.startswith("[server") else f"|{b}"
            fields = [i, net] if net else [i, c["name"]]
            fields += c["prog"] if not net else [c["prog"][0]]
            line = "|".join(fields).rstrip("|")
            ls = group.setdefault(g + only + "]", [])
            line in ls or ls.append(line)
        known.add(i)

    root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes")
    for p in keys(root):
        m = ID.match(values(root, p + r"\CLSID").get("", "").strip())
        if m and m[1].upper() in known and p.lower() not in progs and "|" not in p:
            group["[names]"].append(f"{p}|{m[1].upper()}")

    types = {tuple(l.split("|")[:2]) for l in group["[types]"]}
    root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\TypeLib")
    for k in keys(root):
        m = ID.match(k)
        for v in keys(winreg.OpenKey(root, k)) if m else ():
            path = f"{k}\\{v}"
            for lang in keys(winreg.OpenKey(root, path)):
                at = [re.sub(r"\\\d+$", "", values(root, f"{path}\\{lang}\\{w}").get("", "")) for w in ("win32", "win64")]
                tail = [re.search(r"(\\\d+)?$", values(root, f"{path}\\{lang}\\{w}").get("", ""))[0] for w in ("win32", "win64")]
                real = [(f + t) if (f := place(a)) else "" for a, t in zip(at, tail)]
                if any(real) and (m[1].upper(), v) not in types:
                    flags = values(root, path + "\\FLAGS").get("", "0")
                    group["[types]"].append("|".join([m[1].upper(), v, lang, flags, text(values(root, path).get("")), *real]))
    types = {(l.split("|")[0], l.split("|")[1]) for l in group["[types]"]}
    libs = {t[0] for t in types}

    have = {l[:36] for g, ls in group.items() if g.startswith("[proxy") for l in ls}
    carry = set(found) | known
    faces = collections.defaultdict(list)
    root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\Interface")
    for k in keys(root):
        m = ID.match(k)
        p = m and ID.match(values(root, k + r"\ProxyStubClsid32").get("", "").strip())
        if not p or p[1].upper() not in carry or m[1].upper() in have:
            continue
        lib = values(root, k + r"\TypeLib")
        t = ID.match(lib.get("", "").strip())
        if p[1].upper().startswith("0002042") and not k.startswith("{000204") and not (t and t[1].upper() in libs):
            continue
        t = f"{t[1].upper()} {lib.get('version', '')}" if t and t[1].upper() in libs else ""
        n = values(root, k + r"\NumMethods").get("", "")
        faces[p[1].upper()].append("|".join([m[1].upper(), text(values(root, k).get("")), n, t]).rstrip("|"))

    kinds = ["library", "net", "clr", "server", "app", "proxy", "names]", "types]"]
    order = sorted(group, key=lambda g: (kinds.index(g[1:].split(" ")[0]), g.lower() if g[1:].split(" ")[0] != "proxy" else ""))
    out = [head]
    for g in order:
        out += [g, *(sorted(group[g], key=str.lower) if g != "[types]" else group[g])]
    out.append("[absent]")
    short = sorted(absent)
    out += [" ".join(short[i:i + 12]) for i in range(0, len(short), 12)]
    open(TEXT, "w", encoding="utf8", newline="\n").write("\n".join(out) + "\n")
    with open(FACES, "w", encoding="utf8", newline="\n") as f:
        f.write("# COM interfaces, grouped by their proxy class. Made by tools/classes.py.\n")
        f.write("# IID, name, number of methods, type library.\n")
        for p, ls in sorted(faces.items()):
            f.write(f"[{p}]\n" + "\n".join(sorted(ls)) + "\n")
    print(f"{new} new classes, {sum(map(len, faces.values()))} interfaces, {len(absent)} classes whose files are not in the list")


if __name__ == "__main__":
    main()
