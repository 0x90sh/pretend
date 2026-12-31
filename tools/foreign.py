"""Finds entries of the Windows tables that belong to other products.

    python tools/foreign.py

The tables in `crates/os/src/windows` were read from real installations, and those also have programs
of other makers. Run this on the computer that new entries come from, before they are committed. It only
reads, and ends with 1 if it finds something. An entry whose product is not installed here goes unnoticed.
"""
import os
import re
import sys
import winreg

from classes import SERVICES, TEXT, VIEWS, foreign, keys, values

TABLES = ("types.txt", "classes.txt", "interfaces.txt", "hive.txt", "runtime.txt", "services.txt", "eventlog/table.txt")
ID = re.compile(r"\b[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\b")


def of_class(i):
    """The files behind a class or a type library."""
    for view in VIEWS.values():
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\Classes", 0, winreg.KEY_READ | view)
        for part in ("InprocServer32", "LocalServer32", "InprocHandler32"):
            yield values(root, f"CLSID\\{{{i}}}\\{part}").get("")
        try:
            lib = winreg.OpenKey(root, f"TypeLib\\{{{i}}}")
        except OSError:
            continue
        for version in keys(lib):
            for lang in keys(winreg.OpenKey(lib, version)):
                for width in ("win32", "win64"):
                    yield values(lib, f"{version}\\{lang}\\{width}").get("")


def of_line(table, line):
    """What a line names, each with the files behind it."""
    name = line.split("|")[0].strip()
    if table == "services.txt":
        k = winreg.HKEY_LOCAL_MACHINE
        dll = values(k, f"{SERVICES}{name}\\Parameters").get("servicedll")
        yield name, [dll or values(k, SERVICES + name).get("imagepath")]
    elif table != "eventlog/table.txt":
        for i in ID.findall(line):
            yield i.upper(), of_class(i)
    elif line[0] != " " and "|" in line and not name.startswith(("Microsoft-Windows-", "Microsoft-Antimalware-", "sd")):
        yield name, [f.replace("~", "%SystemRoot%\\System32\\").replace("^", "%SystemRoot%\\") for f in line.strip().split("|")[2:5]]


def main():
    found, seen = 0, set()
    for table in TABLES:
        for n, line in enumerate(open(os.path.join(os.path.dirname(TEXT), table), encoding="utf8"), 1):
            for name, files in () if line.startswith("#") else of_line(table, line):
                if name in seen:
                    continue
                seen.add(name)
                files = [foreign(f) for f in files if f]
                if files and all(files):
                    found += 1
                    print(f"{table}:{n}: {line.strip()[:120]}\n    {files[0]}")
    print(f"{len(seen)} classes, services and publishers, {found} of other products")
    return found > 0


if __name__ == "__main__":
    sys.exit(main())
