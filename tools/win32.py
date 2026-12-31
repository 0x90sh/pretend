"""Writes crates/session/src/win32.txt and com.txt, which describe the Windows API.

    python tools/win32.py FOLDER_OF_windows-sys FOLDER_OF_windows

The files list the parameters and results of functions and COM methods, for `trace` and `calls`.
They are made from the packages windows-sys and windows (Microsoft, MIT or Apache-2.0). Cargo stores
them in ~/.cargo/registry/src when a project uses them.

Format of the lines:

  F NAME LIBRARY RESULT NAME:TYPE,NAME:TYPE     function, with ",..." at the end if it takes more
  S NAME FIELD:TYPE,FIELD:TYPE                  structure, U for a union. PACK comes before the fields
                                                if it is packed, NAME@32 is the 32-bit version.
  E NAME TYPE NAME=NUMBER,NAME=NUMBER           enumeration, B for flags that can be combined
  G NAME NUMBER                                 class or interface
  I NAME NUMBER BASE                            interface with all methods of BASE and these:
   NAME RESULT NAME:TYPE,NAME:TYPE              its next method, without the object itself

Types: u8 .. u64, i8 .. i64, usize, isize, f32, f64, bool, str8, str16, guid, handle, code, void,
[N]TYPE, &TYPE (read), *TYPE (written), and the names of E and S.
"""
import collections
import math
import re
import sys
from pathlib import Path

BASE = {
    "windows_sys::core::PCWSTR": "&str16", "windows_sys::core::PCSTR": "&str8", "windows_sys::core::PWSTR": "*str16", "windows_sys::core::PSTR": "*str8",
    "windows_sys::core::BOOL": "bool", "windows_sys::core::GUID": "guid", "windows_sys::core::HRESULT": "HRESULT", "windows_sys::core::HSTRING": "handle",
    "windows_sys::core::BSTR": "&str16", "windows_sys::core::IUnknown": "handle", "windows_sys::core::IInspectable": "handle",
    "windows_core::PCWSTR": "&str16", "windows_core::PCSTR": "&str8", "windows_core::PWSTR": "*str16", "windows_core::PSTR": "*str8",
    "windows_core::BOOL": "bool", "windows_core::GUID": "guid", "windows_core::HRESULT": "HRESULT", "windows_core::BSTR": "&str16", "windows_core::HSTRING": "hstring",
    "core::ffi::c_void": "void", "bool": "u8",
}
HUNGARIAN = "rgsz rg bstr str punk pdisp phk pfl lpfl lplpsz lplpwsz lpwsz lpcsz lpsz lpcb lpdw lplp lpfn lpb lpp lpv lp ppsz ppwsz ppv pp pwsz pcwsz psz pcb pcch pdw pfn pul pus ph pw pv pb pf p cch cb dw ul us sz wsz fn h fl f b n c l u w i".split()
WORDS = "heap", "win32", "use", "perfile", "peruser", "persession", "call", "flow", "flat", "fscontrol", "fsinformation", "preparsed", "num", "rguid", "strlen"

root = Path(sys.argv[1]) / "src" / "Windows"
functions, structs, consts, alias, ids = {}, {}, collections.defaultdict(dict), {}, {}
open_ended = set()
older = {}


def clean(t):
    t = re.sub(r"\s+", "", t)
    m = re.fullmatch(r"\*(const|mut)(.*)", t)
    if m:
        inner = clean(m[2])
        return ("&" if m[1] == "const" else "*") + inner
    m = re.fullmatch(r"\[(.*);(\w+)\]", t)
    if m:
        return f"[{m[2]}]{clean(m[1])}"
    if t.startswith("Option<unsafeextern"):
        return "code"
    m = re.fullmatch(r"&(.*)|(?:core::mem::ManuallyDrop|Option|windows_core::(?:Ref|OutRef|Param))<(?:'_,)?(.*)>", t)
    if m:
        return clean(m[1] or m[2])
    return BASE.get(t) or t.rsplit("::", 1)[-1]


def fields(body):
    out, depth, cur = [], 0, ""
    for c in body:
        depth += c in "([<" and 1 or -(c in ")]>")
        if c == "," and depth <= 0:
            out.append(cur)
            cur = ""
        else:
            cur += c
    return [x.strip() for x in [*out, cur] if x.strip()]


words = collections.Counter()
for f in sorted(root.rglob("mod.rs")):
    text = f.read_text("utf8")
    text = re.sub(r"->\s*", "-> ", text).replace("->", "\u2192")
    for m in re.finditer(r'link!\("([^"]+)" "(\w+)"(?: "[^"]+")? fn (\w+)\((.*?)\)(?: \u2192 (.*?))?\);', text):
        params = [p.split(":", 1) for p in fields(m[4]) if p != "..."]
        functions[m[3]] = m[1], clean(m[5]) if m[5] else "void", [(a.strip(), clean(b)) for a, b in params]
        if "..." in fields(m[4]):
            open_ended.add(m[3])
    for m in re.finditer(r"pub type (\w+) = (.*?);", text):
        alias[m[1]] = "handle" if re.sub(r"\s", "", m[2]) == "*mutcore::ffi::c_void" else clean(m[2])
    for m in re.finditer(r"pub const (\w+): (.*?) = (-?(?:0x[0-9A-F]+|\d+))_?(?:[ui]\d+|usize|isize)?(?: as _)?;", text):
        consts[clean(m[2])].setdefault(m[1], int(m[3], 0))
    for m in re.finditer(r"pub const (\w+): [\w:]*GUID = [\w:]*from_u128\(0x([0-9a-f_]+)\)", text):
        ids.setdefault(m[2].replace("_", ""), m[1])
    for m in re.finditer(r"((?:#\[[^\n]*\]\n)*)pub (struct|union) (\w+) \{\n(.*?)\n\}", text, re.S):
        pack = re.search(r"packed\((\d+)\)", m[1])
        only = re.findall(r'target_arch = "(\w+)"', m[1])
        list_ = [x.split(":", 1) for x in fields(re.sub(r"pub |#\[.*?\]", "", m[4]))]
        one = m[2][0].upper(), pack and pack[1], [(a.strip(), clean(b)) for a, b in list_]
        if not only or "x86_64" in only:
            structs[m[3]] = one
        if "x86" in only:
            older[m[3]] = one
for name in [*structs, *functions, *(n for c in consts.values() for n in c)]:
    for w in re.findall(r"[A-Z][a-z]+|[A-Z]+(?![a-z])", name.replace("_", " ")):
        words[w.lower()] += 1
for _, _, l in [*structs.values(), *older.values()]:
    for n, _ in l:
        for w in re.findall(r"[A-Z][a-z]+|[A-Z]{2,}(?![a-z])", n):
            words[w.lower()] += 1


def odd(s):
    """How unusual a name is, judging by its words. Infinite if something is left over."""
    best = [0.0] + [math.inf] * len(s)
    for i in range(1, len(s) + 1):
        for k in range(max(0, i - 20), i):
            if words[w := s[k:i]] > 1 or w.isdigit():
                best[i] = min(best[i], best[k] + math.log(100_000 / (words[w] + 1)))
    return best[len(s)]


def plain(n):
    """Removes a Hungarian prefix: dwdesiredaccess is desiredaccess, but pointer stays pointer."""
    if len(n) < 4 or words[n] > 1 or n.startswith(WORDS):
        return n
    cost, _, h = min((odd(n[len(h) :]), -len(h), h) for h in ["", *HUNGARIAN] if n.startswith(h) and len(n) > len(h) + 1)
    rest = n[len(h) :] if cost < math.inf else n
    return rest + "size" if h.endswith(("cb", "cch")) and rest != n and not re.search("size|len|count|bytes", rest) else rest


def named(params):
    """Names and types of parameters. cnames next to rgsznames becomes namescount."""
    out = []
    for n, t in params:
        n = plain(n.removeprefix("r#").lower())
        out.append(f"{n + 'count' if any(o.startswith(n + ':') for o in out) else n}:{kind(t)}")
    return ",".join(out)


PRIMITIVE = {"hstring", "u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64", "usize", "isize", "f32", "f64", "bool", "str8", "str16", "guid", "handle", "code", "void"}
want, seen, faces = [], set(), {}


def kind(t):
    m = re.match(r"([&*]|\[\w+\])(.*)", t)
    if m:
        return m[1] + kind(m[2])
    while t in alias and t not in consts and alias[t] != t:
        t = alias[t]
        if t[0] in "&*[":
            return kind(t)
    if t in PRIMITIVE or t in faces or t in ("IUnknown", "IInspectable") or t in ("GENERIC", "SC_MANAGER", "SERVICE_RIGHTS", "WM", "INTERNET_FLAG", "INTERNET_OPEN_TYPE"):
        return t
    if t in consts or t in structs:
        if t not in seen:
            seen.add(t)
            want.append(t)
        return t
    return "handle"


def fits(name, param, t):
    """Assigns enumerations that the package only has as plain numbers."""
    if t in ("&void", "*void") and re.match("h(internet|session|connect|request|file|module|instance)$|h.*handle$", param):
        return "handle"
    if t == "u32" and param.endswith("desiredaccess"):
        return "GENERIC" if "File" in name else "SC_MANAGER" if "SCManager" in name else "SERVICE_RIGHTS" if "Service" in name else t
    if t == "u32" and param in ("msg", "umsg", "message") and functions[name][0] == "USER32.dll".lower():
        return "WM"
    if name in ("socket", "WSASocketW", "WSASocketA") and param in ("af", "protocol"):
        return "ADDRESS_FAMILY" if param == "af" else "IPPROTO"
    if name.startswith("Internet") and param == "dwflags" or name.startswith("HttpOpenRequest") and param == "dwflags":
        return "INTERNET_FLAG"
    if name.startswith("InternetOpen") and param == "dwaccesstype":
        return "INTERNET_OPEN_TYPE"
    return t


def rest(lines):
    """Adds the structures requested since the last call to `lines`. Returns the enumerations."""
    groups, i = {}, 0
    while i < len(want):
        t = want[i]
        i += 1
        if t in consts:
            under = alias.get(t, "i32")
            groups[t] = under if under in PRIMITIVE else "handle", consts[t]
        if t in structs:
            for name, (k, pack, list_) in (t, structs[t]), (t + "@32", older.get(t, structs[t])):
                if name == t or t in older:
                    lines.append(f"{k} {name} " + (f"PACK{pack} " if pack else "") + ",".join(f"{n}:{kind(x)}" for n, x in list_))
    want.clear()
    return groups


def lists(lines, groups):
    for t, (under, names) in groups.items():
        bits = int(re.sub(r"\D", "", under) or 64)
        best = {}
        like = collections.Counter(n.split("_")[0] for n in names)
        for n, v in sorted(names.items(), key=lambda x: (not x[0].endswith("_SUCCESS"), not re.match("S_(OK|FALSE)$|E_", x[0]), -like[x[0].split("_")[0]], len(x[0]), x[0])):
            best.setdefault(v & ((1 << bits) - 1), n)
        one = [v for v in best if v and v & (v - 1) == 0]
        flags = len(one) > 1 and (SEQUENCE.search(t) or t == "GENERIC" or len(one) * 2 > len(best) and not {1, 2, 3} <= {*best})
        # no flag at all is not the zero of another group, such as SECURITY_ANONYMOUS among FILE_ATTRIBUTE_ names
        if flags and 0 in best and not re.match("NO|.*none$", best[0], re.I) and like[best[0].split("_")[0]] < max(like.values()):
            del best[0]
        lines.append(f"{'B' if flags else 'E'} {t} {under} " + ",".join(f"{n}={v:x}" for v, n in sorted(best.items())))


def write(name, source, lines):
    out = Path(__file__).resolve().parent.parent / "crates" / "session" / "src" / name
    out.write_text(f"# Made by tools/win32.py from {source}. Copyright (c) Microsoft Corporation, MIT or Apache-2.0.\n" + "\n".join(lines) + "\n", "utf8", newline="\n")
    print(name, sum(l[0] in "F " for l in lines), "functions,", sum(l[0] in "SU" for l in lines), "structures,", sum(l[0] in "EB" for l in lines), "lists of names,", out.stat().st_size >> 10, "KB")


more, wrapped = collections.defaultdict(dict), {}
for f in sorted((Path(sys.argv[2]) / "src" / "Windows").rglob("mod.rs")):
    text = f.read_text("utf8")
    for m in re.finditer(r"pub struct (\w+)\(pub (.*?)\);", text):
        if m[1] not in alias and m[1] not in structs:
            alias[m[1]] = "handle" if "c_void" in m[2] else clean(m[2])
    for m in re.finditer(r"pub const (\w+): (\w+) = \2\((-?(?:0x[0-9A-Fa-f]+|\d+))_?(?:[ui]\d+|usize|isize)?(?: as _)?\);", text):
        more[m[2]].setdefault(m[1], int(m[3], 0))
    for m in re.finditer(r"((?:#\[[^\n]*\]\n)*)pub (struct|union) (\w+) \{\n(.*?)\n\}", text, re.S):
        if m[3] not in structs and not m[3].endswith("_Vtbl"):
            pack = re.search(r"packed\((\d+)\)", m[1])
            structs[m[3]] = m[2][0].upper(), pack and pack[1], [(a.strip(), clean(b)) for a, b in (x.split(":", 1) for x in fields(re.sub(r"pub |#\[.*?\]", "", m[4])))]
    number = {m[1]: m[2].replace("_", "") for m in re.finditer(r"define_interface!\((\w+),\s*\w+,\s*0x([0-9a-f_]+)\)", text)}
    told = {}
    for m in re.finditer(r"pub trait (\w+)_Impl[^{]*\{\n(.*?)\n\}", text, re.S):
        for n, a, r in re.findall(r"fn (\w+)\(&self(?:, )?(.*?)\)(?: -> (.*?))?;", m[2]):
            told[m[1], n] = {x.split(":", 1)[0].strip(): clean(x.split(":", 1)[1]) for x in fields(a)}, clean(re.sub(r"^windows_core::Result<(.*)>$", r"\1", r))
    params = {(m[2], m[1]): [x.split(":", 1)[0].strip() for x in fields(m[3])][1:] for m in re.finditer(r'extern "system" fn (\w+)<Identity: (\w+)_Impl, const OFFSET: isize>\((.*?)\)', text)}
    for m in re.finditer(r"pub struct (\w+)_Vtbl \{\n(.*?)\n\}", text, re.S):
        name, methods, base, twice = m[1], [], "", False
        for l in m[2].split("\n"):
            l = l.strip()
            if l.startswith("#["):
                twice = l.startswith("#[cfg(not(")
                continue
            if b := re.match(r"pub base__: (?:\w+::)*(\w+)_Vtbl", l):
                base = b[1]
            elif g := re.match(r'pub (\w+): unsafe extern "system" fn\((.*)\)(?: -> (.*))?,$', l):
                types = [clean(x) for x in fields(g[2])][1:]
                names = params.get((name, g[1]), [f"p{i + 1}" for i in range(len(types))])
                own, result = told.get((name, g[1]), ({}, ""))
                for i, n in enumerate(names):
                    kind_ = own.get(n) or (result if types[i] == "**void" and i == len(names) - 1 else "")
                    kind_ = kind_ if kind_ == "&str16" else kind_.lstrip("&*")
                    if types[i] in ("*void", "**void", "&*void") and kind_ not in ("", "()", "void"):
                        types[i] = types[i][:-5] + kind_
                methods.append((g[1], clean(g[3]) if g[3] else "void", [*zip(names, types)]))
            elif not twice:
                methods.append((l.split(":")[0], "void", []))
            twice = False
        if name in number:
            faces[name if name not in faces else f"{name}@{number[name]}"] = number[name], base, methods
    for m in re.finditer(r"pub unsafe fn (\w+)(?:<[^(]*>)?\(([^\n]*)\)(?: -> ([^\n]*?))?\s*(?:where\n(.*?))?\{\n\s+windows_core::link!", text, re.S):
        bound = {k: clean(v) for k, v in re.findall(r"(P\d+): (.*),\n", m[4] or "")}
        own = {n.strip(): clean(t) for n, t in (x.split(":", 1) for x in fields(m[2]) if ":" in x)}
        wrapped[m[1]] = {n: bound.get(t, t) for n, t in own.items()}, clean(re.sub(r"^windows_core::Result<(.*)>$", r"\1", m[3] or ""))
for name, (own, result) in wrapped.items():
    if name in functions:
        params = functions[name][2]
        for i, (n, t) in enumerate(params):
            face = (own.get(n) or (result if i == len(params) - 1 else "")).lstrip("*")
            if t in ("*void", "**void", "handle", "*handle") and face in {*faces, "IUnknown"}:
                params[i] = n, ("*" if t[0] == "*" and t != "*void" else "") + face
consts = {**more, **consts}

lines = []
for name, (lib, ret, params) in sorted(functions.items()):
    lines.append(f"F {name} {lib.rsplit('.', 1)[0].lower()} {kind(ret)} " + named((n, fits(name, n, t)) for n, t in params) + (",..." if name in open_ended else ""))
for t in "ADDRESS_FAMILY", "IPPROTO":
    kind(t)
consts["WIN32_ERROR"].update({n: v for n, v in consts["u32"].items() if n.startswith("NERR_") and v})
kind("WIN32_ERROR"), kind("WSA_ERROR"), kind("HRESULT"), kind("NTSTATUS")
SEQUENCE = re.compile("FLAG|ACCESS|RIGHTS|STYLE|MASK|ATTRIBUTES|PROTECTION|OPTIONS")
groups = {
    "WM": ("u32", {n: v for n, v in consts["u32"].items() if n.startswith("WM_") and v < 0x400}),
    "SC_MANAGER": ("u32", {n: v for n, v in consts["u32"].items() if n.startswith("SC_MANAGER_")}),
    "SERVICE_RIGHTS": ("u32", {n: v for n, v in consts["u32"].items() if n in "SERVICE_ALL_ACCESS SERVICE_CHANGE_CONFIG SERVICE_ENUMERATE_DEPENDENTS SERVICE_INTERROGATE SERVICE_PAUSE_CONTINUE SERVICE_QUERY_CONFIG SERVICE_QUERY_STATUS SERVICE_START SERVICE_STOP SERVICE_USER_DEFINED_CONTROL"}),
    "INTERNET_FLAG": ("u32", {n: v for n, v in consts["u32"].items() if n.startswith("INTERNET_FLAG_")}),
    "INTERNET_OPEN_TYPE": ("u32", {n: v for n, v in consts["u32"].items() if n.startswith("INTERNET_OPEN_TYPE_")}),
    "WINHTTP_ERROR": ("u32", {n: v for n, v in consts["u32"].items() if n.startswith("ERROR_WINHTTP_")}),
    "INTERNET_ERROR": ("u32", {n: v for n, v in consts["u32"].items() if n.startswith(("ERROR_INTERNET_", "ERROR_HTTP_"))}),
    "GENERIC": ("u32", {n: v for t in ("GENERIC_ACCESS_RIGHTS", "FILE_ACCESS_RIGHTS") for n, v in consts[t].items()}),
}
groups |= rest(lines)
lists(lines, groups)
lines += [f"G {n} {v}" for v, n in sorted(ids.items(), key=lambda x: x[1])]
write("win32.txt", "windows-sys", lines)

lines = """I IUnknown 0000000000000000c000000000000046 -
 QueryInterface HRESULT riid:&guid,object:**void
 AddRef u32 -
 Release u32 -
I IInspectable af86e2e0b12d4c6a9c5ad7aa65101e90 IUnknown
 GetIids HRESULT count:*u32,iids:**guid
 GetRuntimeClassName HRESULT name:*hstring
 GetTrustLevel HRESULT level:*i32""".split("\n")
for name, (number, base, methods) in sorted(faces.items()):
    lines.append(f"I {name} {number} {base}")
    for n, back, params in methods:
        lines.append(f" {n} {kind(back)} " + named(params))
lists(lines, rest(lines))
write("com.txt", "windows", lines)
