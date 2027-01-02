"""Tests all commands end to end with small programs, through the command line, Python and MCP.

    bash tools/w.sh run python3 tests/session/run.py [TEXT...]      Linux programs, engine in WSL
    python tests/session/run.py [TEXT...]                           Windows programs, engine on the host

TEXT selects the tests whose names contain it. Requires `cargo build --release -p pretend`. The
tests start an engine of their own (PRETEND_HOME) and stop it at the end.
"""

import base64
import contextlib
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
WIN = os.name == "nt"
sys.path[:0] = [os.path.join(ROOT, "python"), os.path.join(ROOT, "tests", "programs")]


def binary():
    if os.environ.get("PRETEND_BIN"):
        return os.environ["PRETEND_BIN"]
    if WIN:
        return os.path.join(ROOT, "target", "release", "pretend.exe")
    return os.path.join(os.path.expanduser("~/.cache/pretend"), os.path.basename(ROOT), "release", "pretend")


PROGRAM = binary()
DIR = tempfile.mkdtemp(prefix="pretend-session-")
os.environ.update(PRETEND_HOME=os.path.join(DIR, "home"), PRETEND_PLACE="here", PRETEND_BIN=PROGRAM)

import machine as machines  # noqa: E402
import pretend  # noqa: E402


def build(name, *more, bits="64", tag="", folder="tests/programs"):
    plus = os.path.exists(os.path.join(ROOT, folder, name + ".cpp"))
    src = os.path.join(ROOT, folder, name + (".cpp" if plus else ".c"))
    out = os.path.join(DIR, name + tag + bits + (".exe" if WIN else ""))
    if WIN:
        bash = r"C:\Program Files\Git\bin\bash.exe"
        p = [x.replace("\\", "/") for x in (out, src)]
        subprocess.run([bash, "tools/cl.sh", bits, *p, *(["/EHsc"] if plus else []), *more], check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
    else:
        subprocess.run(["g++" if plus else "gcc", "-m" + bits, "-O1", "-U_FORTIFY_SOURCE", "-o", out, src, *more], check=True)
    return out


def tell(*a, ok=True):
    p = subprocess.run([PROGRAM, *a], capture_output=True, text=True, encoding="utf-8", timeout=120)
    if ok and p.returncode:
        raise AssertionError(f"pretend {' '.join(a)}: {p.stdout}{p.stderr}")
    return p.stdout + p.stderr


def has(text, *words):
    for w in words:
        assert re.search(w, str(text)), f"{w!r} is missing in\n{text}"


TESTS = []


def test(f):
    TESTS.append(f)
    return f


def right_text():
    """The password of the crackme, read from its source."""
    s = open(os.path.join(ROOT, "tests", "programs", "crackme.c"), encoding="utf-8").read()
    want = [int(x, 16) for x in re.search(r"want\[16\] = \{([^}]*)\}", s).group(1).split(",")]
    return "".join(chr(((w - (i & 3) + (i >> 3)) & 0xFF) ^ 0x48) for i, w in enumerate(want))


@test
def crackme_origin_and_branches():
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    a = s.run()
    has(a, "^ended", "exit code 1", "wrong", "sure: exact")
    end = a["at"]
    has(s.origin("stdin", to="compares"), r"stdin byte", r"cmp")
    r1 = s.look("regs", "stack", at="now-1000")
    s.run(at="start", until="+5000")
    r2 = s.look("regs", "stack", at=r1["at"])
    assert str(r1) == str(r2), (str(r1), str(r2))
    b = s.run(at="start", stdin=(right_text() + "\n").encode())
    has(b, "exit code 0", "correct")
    assert b["at"].split("@")[0] != end.split("@")[0]
    has(s.look("output", at="end"), "correct")
    has(s.look("output", at=end), "wrong")
    has(s.look("branches"), "main", "t1")


@test
def crash_is_traced_to_the_file():
    picture = b"PIC1" + struct.pack("<HH", 32, 2) + bytes(range(0x41, 0x41 + 64))
    s = pretend.open(P["picture"], args=["broken.pic"], files={"broken.pic": picture})
    a = s.run()
    has(a, "^crashed", r"next: pretend origin \S+ \w+ --at main@")
    what, at = re.search(r"next: pretend origin \S+ (\w+) --at (\S+)", str(a)).groups()
    # the overwritten pointer, and the width that decided how much was copied
    has(s.origin(what, at=at), r"made from \S*broken\.pic bytes \d+", r"broken\.pic bytes 4")
    has(s.calls(kind="file"), r"0 file changes", r"read: .*broken\.pic")


@test
def files_that_are_changed_and_files_that_are_read():
    if WIN:
        return "Linux only"
    script = os.path.join(DIR, "notes.sh")
    with open(script, "w") as f:
        f.write("#!/bin/sh\nread x < old.txt\necho $x > new.txt\necho more >> new.txt\n: > old.txt\ncat new.txt\n")
    m = pretend.open(script, files={"old.txt": b"text\n"})
    has(m.run(), "exit code 0", r"text\\nmore")
    a = str(m.calls(kind="file"))
    # the second line goes to the same file, and an opened file is not a changed one
    has(a, "^3 file changes", r"read: .*old\.txt", r"created \S*/new\.txt\n.*wrote \S*/new\.txt\n.*emptied \S*/old\.txt")


@test
def hidden_settings_are_found():
    s = pretend.open(P["settings"])
    has(s.run(), "ended", "relay: relay.example.net")
    place = re.search(r'(0x[0-9a-f]+)  "backup\.example\.org"', str(s.look("strings:backup"))).group(1)
    # one instruction wrote all bytes, so they are one line
    a = str(s.origin(f"x:{place}:8"))
    has(a, "written in 8 parts", r"\+0x0 8 bytes +main@[\d,]+ to main@[\d,]+ .*xor")
    assert "+0x1 " not in a, a
    assert "backup" not in str(s.look(f"x:{place}:18", at="start"))


@test
def run_until_moment():
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    s.run()
    has(s.run(until="+5,000", at="start"), "reached", "main@5,000")
    for behind in "now-600", "main@4,000", "start+5", "main@5,000":
        try:
            s.run(until=behind)
        except pretend.Error as e:
            has(e, "is in the past", "starts at main@5,000")
        else:
            raise AssertionError(behind)
    has(s.run(until="now-1,000", at="main@3,000", stdin=b"x\n"), "t1@4,000")
    has(s.run(until="main@end-5", at="main@3,000"), "reached")


@test
def trace_show_expressions():
    s = raw(bytes.fromhex("b903000000" "488d3507000000" "4883c602" "e2fa" "c3") + b"abcdefgh\0", arch="x64")
    s.run()
    place = hex(s.at("start").value("pc") + 12)
    t = str(s.trace(place, show="x:rsi:ecx, s:rsi:2, s:rsi, regs"))
    has(t, "reached 3 times", r'61 62 63  abc  \|  "ab"  \|  "abcdefgh"  \|  .*rcx=3 .*rsi=', r'63 64  cd  \|  "cd"  .*  \|  rcx=2 rsi=0x\w+ "cdefgh"\n', '65  e  .*rcx=1 rsi=')
    has(s.trace(place, show="ecx", at="first"), "the first time in main\n.*ecx\n +2  3\n")
    has(s.trace(place, show="ecx", at="last"), "the last time in main\n.*ecx\n +6  1\n")
    has(s.trace(place, show="ecx", when="ecx < 3", at="first"), "the first time in main\n.*ecx\n +4  2\n")
    has(s.trace(place, show="ecx", **{"from": "start+3"}), "reached 2 times")
    has(s.trace(place, show="ecx", at="start+5", **{"from": "start+3"}), "reached 1 time ")
    s.run(at="start+1", set="ecx=12")
    has(s.trace(place, show="regs", lines=8), "\\n +25  rcx=1 rsi=", "6 lines left out\\n +23  rax=.* rcx=2 ")
    has(s.trace(place, show="args", at="first"), "\\+0xc\\(", "not at the beginning of the function")


@test
def trace_library_and_expects():
    m = pretend.open(build("answers"))
    m.run()
    calls, uses = str(m.trace("library")), str(m.trace("expects"))
    if WIN:
        has(calls, r'CreateFileW\(filename=L"C:\\\\nothing\\\\here.txt", desiredaccess=GENERIC_READ, .*creationdisposition=OPEN_EXISTING.*\) = -1 ERROR_PATH_NOT_FOUND +main\+')
        has(calls, r'GetComputerNameA\(size=64\) = 1 +gives buffer="DESKTOP-\w+", size=15')
        # the size of a later output buffer says nothing about the text
        has(calls, r'GetVolumeInformationW\(rootpathname=L"C:\\\\"[^<]*\) = 1 +gives volumeserialnumber=')
        has(calls, r"RegOpenKeyExA\(hkey=HKEY_LOCAL_MACHINE, .*KEY_READ\) = ERROR_SUCCESS", "gives type=REG_DWORD, data=10, datasize=4", "Protect=PAGE_EXECUTE_READ, Type=MEM_IMAGE")
        has(uses, r"cmp \w+,-1 +-1 = -1", r"buffer\.Protect +cmp .*0x20 ≠ 0x40", r"data +cmp .*0xa = 0xa", "given to RegQueryValueExA, RegCloseKey", "results that are never checked: .*Sleep")
        assert "GetComputerNameA" not in str(m.trace("library", show="Reg*"))
        has(m.trace("library", show="Reg*"), "RegCloseKey")
    else:
        has(calls, r'open(64)?\(path="/nothing/here.txt", flags=O_CLOEXEC\) = -1 ENOENT +main\+', r'getenv\(name="PLACE"\) = "SANDBOX"', "gives stat={.*st_mode=0o100644, .*st_size=", r"gmtime\(time=2023-11-14 22:13:20\) = {tm_sec=20, .*tm_year=123")
        has(uses, r"test eax,eax +-1 < 0", r"stat\.st_size +cmp .* < 0x186a0", r"result\.tm_year +cmp .*0x7b > 0x63", "results that are never checked: .*usleep")
        m = pretend.open(build("answers", "-static"))
        m.run()
        has(m.trace("library"), "open64?\\(path=", "getenv\\(name=", "gmtime\\(time=")
    m.close()


@test
def long_runs_are_replayed_in_parts():
    """The calls of a long run are the same as those of its short stretches, which are replayed in one piece."""
    m = pretend.open(build("parts", *([] if WIN else ["-pthread"])))
    end = m.run().get("count")
    assert end > 200_000_000, end
    whole = m.trace("library", lines=5000)
    has(whole, "MultiByteToWideChar|mbstowcs", "Sleep|usleep")
    calls = [(c["at"], c["name"], c["thread"], c["ret"], str(c["args"])) for c in whole["calls"]]
    assert len(calls) == whole["total"] > 300, (len(calls), whole["total"])
    # a call that spans several parts gets its result
    has(whole, "WaitForSingleObject.*= WAIT_OBJECT_0|pthread_join.* = 0")
    begin, end = (int(x.replace(",", "")) for x in re.search(r"main@([\d,]+) to .*main@([\d,]+)", str(whole)).groups())
    step, parts = 60_000_000, []
    for at in range(begin, end, step):
        a = m.trace("library", **{"from": f"main@{at}", "until": f"main@{min(at + step, end)}"})
        parts += [(c["at"], c["name"], c["thread"], c["ret"], str(c["args"])) for c in a["calls"]]
    # what was open at the end of a stretch has no result there
    known = {(at, thread): ret for at, _, thread, ret, _ in calls}
    parts = [(at, name, thread, known.get((at, thread)) if ret is None else ret, args) for at, name, thread, ret, args in parts]
    assert set(parts) == set(calls), sorted(set(parts) ^ set(calls))[:8]
    has(m.trace("report"), "of its code ran", "it ended: exit code 0")
    asks = str(m.trace("asks", inside=True))
    assert asks == str(m.trace("asks", inside=True))
    # an address behind the first cut and one in the last part, against a search in short stretches
    def arrival(n):
        return m.trace("steps", at=f"work#{n}", count=1)["rows"][0]["at"]

    found = [arrival(n) for n in (1, 2, 13, 48)]
    assert found == sorted(set(found)) and found[0] < step < found[-1], found
    m.look("regs", at=f"main@{found[2]}")
    has(m.run(until="work", at=f"main@{found[1] - 5}"), f"@{found[1]:,}")
    try:
        m.look("regs", at="work#49")
        raise AssertionError("work was called 48 times")
    except pretend.Error as e:
        has(e, "not reached 49 times")
    clocks = str(m.trace("library", show="*leep", clock=True))
    has(clocks, "the clock of the machine, from \\d{4}-\\d\\d-\\d\\d on", r"\d\d:\d\d:\d\d\.\d{3} +\+\d+ (ms|us)  t?\d* ?u?[Ss]leep")
    m.close()


@test
def origin_after_a_long_run():
    exe = build("stir")
    s = pretend.open(exe, stdin=b"x")
    assert s.run().get("count") > 500_000_000
    a = str(s.origin("x:arg0:4", at="first done", time=3))
    has(a, "mov", "which input went into it is not known", "sure: incomplete, .*what the input did after main@[\\d,]+ is missing, the time limit was reached, --time 12 extends it")
    assert "no input went into it" not in a, a
    has(s.origin("x:arg0:4", at="first done", how="writer"), "sure: exact for this run")
    s.close()
    s = pretend.open(exe, args=["1000"], stdin=b"x")
    s.run()
    has(s.origin("x:arg0:4", at="first done", time=30), "stdin byte 0")
    s.close()


@test
def steps_for_programs():
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    s.run()
    n = 250_000
    rows = list(s.steps(at="start", count=n))
    steps = [x for x in rows if "at" in x]
    assert "start" in rows[0] and rows[0]["regs"]["rsp"] % 8 == 0 and len(steps) <= n, rows[0]
    # longer than one answer of the engine
    assert len(steps) > 100_000, len(steps)
    text = s.trace("steps", at="start", count=300)["rows"]
    for x, y in zip(steps, text):
        assert (x["at"], x["pc"], x["text"], x["thread"]) == (y["at"], y["pc"], y["text"], y["thread"]), (x, y)
    # the registers at a later moment follow from the changes, and memory from the writes
    regs, memory = {}, {}
    for x in rows:
        if x.get("at", 0) >= steps[2000]["at"]:
            break
        regs.update(x.get("regs", {}))
        for at, size, value in x.get("writes", []):
            memory[at] = size, value
    there = s.look("regs", at=f"main@{steps[2000]['at']}")["values"][0]
    assert {k: int(str(there[k]), 0) for k in regs} == regs, (there, regs)
    assert any("flags" in x for x in steps) and any("reads" in x for x in steps)
    for at, (size, value) in list(memory.items())[-20:]:
        if size <= 8:
            seen = s.look(f"x:{at:#x}:{size}", at=f"main@{steps[2000]['at']}")
            has(seen, " ".join(f"{b:02x}" for b in value.to_bytes(size, "little")))
    f = os.path.join(DIR, "steps.jsonl")
    has(tell("trace", s.id, "steps", "--at", "start", "--count", "150000", "--save", f), "saved [\\d,]+ instructions .* one JSON object per line")
    with open(f, encoding="utf-8") as lines:
        saved = [json.loads(x) for x in lines]
    assert [x for x in saved if "at" in x] == steps[:150_000]
    s.close()


@test
def trace_report_and_map():
    m = pretend.open(build("answers"))
    m.run()
    page, ways = str(m.trace("report")), str(m.trace("map"))
    has(page, "of its code ran", "it ended: exit code 0")
    if WIN:
        has(page, r"identity +user and computer: GetComputerNameA +once", r"not found: C:\\nothing\\here\.txt +once", "registry +read: ")
        has(ways, r'GetComputerNameA = 1 .*\n.*strcmp\("DESKTOP-\w+", "SANDBOX"\) = -1 +once, \w+ jumps, .* never ran', r"VirtualQuery.*\n.*0x20 ≠ 0x40 +once, \w+ jumps, .* never ran")
        has(m.trace("map", show="CreateFileW"), "ran on another occasion", r'-1 = -1 .*CreateFileW\(L"C:.*here\.txt"\) = -1 ERROR_PATH_NOT_FOUND')
    else:
        has(page, r"not found: /nothing/here\.txt +once", r"found: /etc/passwd +once")
        # the time zone was read as well, but nothing was made or changed
        assert "set up:" not in page, page
        both = r"main\+0x\w+ decides between .*\(calls puts\S*\), which never ran\. 2 tests: 1 passed, number 2 failed\n +passed .*\n +FAILED .*"
        has(ways, both + r'strcmp\("SANDBOX", "sandbox"\) = -\d+ +getenv\("PLACE"\) = "SANDBOX"', both + r' < 0x186a0 \([\d,]+ against 100,000\) +stat\("/etc/passwd"\) gives st_size=\d+')
        has(ways, r"gmtime = .*\n.*0x7b > 0x63 +once, \w+ jumps, .* never ran")
        has(m.trace("map", show="open"), "ran on another occasion", r'-1 < 0 .*open\("/nothing/here\.txt"\) = -1 ENOENT')
    m.close()


@test
def functions_that_never_ran():
    """The sweep reaches code that no run entered, says what it left out, and changes nothing in the session."""
    exe = build("dormant")
    s = pretend.open(exe)
    has(s.run(), "nothing happens 1")
    state = lambda: [str(s.look(*w)) for w in (["regs", "stack", "branches", "maps"], ["output", "errors"])] + [str(s.calls())]
    # the first question about code recognizes functions, which gives some places a name
    s.look("functions")
    before = state()
    a = s.trace("sweep", lines=400)
    assert state() == before
    found = {f["name"]: f for f in a["functions"]}
    remove = "DeleteFileA" if WIN else "unlink"

    # the call through a calculated address, its decrypted argument, and the frame before it is wiped
    call = [c for c in found["hidden"]["calls"] if c["how"] == "calculated"]
    assert len(call) == 1 and call[0]["name"].endswith(remove) and call[0]["forced"] == 1, call
    assert [x["text"] for x in call[0]["args"]] == ["dormant.key"], call
    text = [t for t in found["hidden"]["texts"] if t["text"] == "dormant.key"]
    assert len(text) == 1 and text[0]["place"] == "on the stack" and not text[0]["plain"], text
    assert not found["hidden"]["cut"] and found["hidden"]["sides"] == 2 * found["hidden"]["conditions"], found["hidden"]
    has(a, rf"hidden .*\n .*{remove}\((filename|path)=\"dormant\.key\"\) +calculated, behind 1 forced condition\n")
    has(a, "sure: only what the code can do, not that it happens", "not seen: the inside of .* made-up result")

    # a loop without an end, and what came before it
    assert found["endless"]["cut"]
    has(a, "endless .* cut off\n.*before the loop", r"not seen: the rest of \d+ functions? that did not end, .* instructions: .*\bendless\b")
    args = [x["text"] for c in found["cases"]["calls"] for x in c["args"]]
    assert sorted(args) == [f"case {n}" for n in (0, 1, 3, 5, 7)], args
    # a pointer that was not set leads nowhere, and no function is made up for it
    has(a, "not seen: the targets of \\d+ calls? through addresses that are not set here")

    has(s.trace("sweep:hidden"), "^1 function ", "dormant.key")
    a = str(s.trace("sweep", show="case 3"))
    assert "case 3" in a and "case 5" not in a and "dormant.key" not in a, a
    other = pretend.open(exe)
    other.run()
    told = lambda s: json.dumps(s.trace("sweep")["functions"])
    assert told(s) == told(other) == told(s)
    has(s.trace("sweep", time=0.01), "sure: incomplete, stopped by the time limit of 0.01 s after \\d+ of \\d+ functions", "next: pretend trace s\\d+ sweep --time 4")
    s.close()

    for bits in ("32",) if WIN else ():
        s = pretend.open(build("dormant", bits=bits))
        s.run()
        try:
            s.trace("sweep")
        except pretend.Error as e:
            has(e, "64-bit x86 programs")
        else:
            raise AssertionError("32-bit code was swept")


@test
def an_ordinary_program_gets_no_wrong_targets():
    """Every calculated target in a program without protection is the start of a function."""
    for name in "answers", "crackme", "dormant":
        s = pretend.open(build(name))
        s.run()
        a = s.trace("sweep", inside=True, lines=2000)
        calls = [c for f in a["functions"] for c in f["calls"] if c["how"] in ("slot", "calculated")]
        assert calls
        for c in calls:
            if "!" in c["name"]:
                assert "+0x" not in c["name"], c
            else:
                has(s.trace(f"sweep:{c['to']:#x}", inside=True), rf"^1 function .*\n +{c['to']:#x} ")
        s.close()


@test
def constructors_are_no_interpreter():
    for bits in ("64", "32"):
        s = pretend.open(build("startup", bits=bits))
        a = s.run()
        has(a, r"printed .3579187373 218227260")
        assert "interpreter" not in str(a), a
        assert s.lift()["interpreters"] == []
        s.close()
        if not WIN:
            continue
        # the starter of a library has no main function, so the start of the library counts as well
        s = pretend.open(build("startup", "/LD", bits=bits, tag="lib"))
        assert "interpreter" not in str(s.run())
        has(s.trace("machine"), "no interpreter found")
        assert s.lift()["interpreters"] == []
        s.close()


@test
def functions_without_names():
    """Recognized by what they do. A changed version of an algorithm must not get its name."""
    for bits in ("64", "32") if WIN else ("64",):
        s = pretend.open(build("known", *([] if WIN else ["-static", "-s", "-O2"]), bits=bits))
        s.run()
        a = str(s.look("functions", lines=400))
        same = "_stricmp" if WIN else "strcasecmp"
        for name in "memcpy", "memset", "strlen", same, "malloc", "free", "printf":
            has(a, rf"0x\w+  {name}(\[\d\])? +behaves like")
        has(a, r"  crc32 +CRC-32, right in", r"  like_crc32 +like a CRC-32, but with the unusual polynomial 0xedb88321")
        has(a, r"  fnv1a +FNV-1a, 32 bits, right in", r"  like_fnv1a +like FNV-1a.* starts with 0x12345678 instead of 0x811c9dc5")
        has(a, r"  sha256 +SHA-256, right in", r"  sha256_block +adds one block of 64 bytes")
        has(a, r"  chacha20 +ChaCha20, 32-byte key, 12-byte nonce, right", r"  chacha20_block +one block of ChaCha20")
        has(a, r"  like_chacha_block +like one block of ChaCha20, but it rotates by 16, 12, 8, 9")
        t = str(s.trace("program", lines=200))
        digest = "99 eb dd ba 0a 4f 23 e0 34 fc 72 be"
        has(t, r'crc32\(data="Forty-eight.*", size=48\) = 0xfc28ef06', rf"sha256\(data=.*, size=48\).*{digest}", "chacha20\\(key=.*counter=1")
        # what a recognized function calls stays hidden
        assert "sha256_block" not in t and "chacha20_block" not in t, t
        has(s.trace("sha256", show="args"), "sha256\\(data=", "reached 1 time")
        has(s.look("code:sha256:4"), "sha256: +recognized, SHA-256")
        if WIN:
            has(a, r"1 function with a body in the code of a protector.* 0x\w+ hash_131", "h = h \\* 131 \\+ byte, start value 0x7")
            has(t, 'hash_131\\(text="Forty-eight')
            has(s.trace("functions"), "48 calls inside of protected code, shown with --inside")
            has(s.lift(), r"hash_131 +is only a jump into section \.apart, to 0x")
        s.close()


@test
def several_code_sections_are_ordinary():
    """A section is not hidden because it is another one than that of the entry point."""
    for bits in ("64", "32") if WIN else ("64",):
        for more in ([], ["/O2"], ["/Od"]) if WIN else (["-O2"], ["-O0"]):
            s = pretend.open(build("sections", *more, bits=bits, tag=more[0][1:] if more else ""))
            s.run()
            has(s.lift(), "no function looks hidden")
            for text in s.look("functions", lines=400), s.trace("functions", lines=400):
                assert "protect" not in str(text), text
            s.close()


@test
def com_method_names():
    """Covers COM methods called through a table, and members that a program looks up by name."""
    if not WIN:
        return "Windows only"
    for bits in "64", "32":
        m = pretend.open(build("objects", bits=bits))
        m.run()
        has(m.trace("library"),
            r'IShellLinkW\.SetArguments\(this=0x\w+ ShellLink, args=L"/p x"\) = S_OK',
            r"IShellLinkW\.QueryInterface\(this=.*riid=IPersistFile\) = S_OK +gives object=0x\w+ ShellLink",
            r'IPersistFile\.Save\(this=0x\w+ ShellLink, filename=L"C:\\\\Users\\\\Public\\\\x.lnk", remember=true\) = S_OK',
            r'Scripting\.Dictionary\.Add\("one", 1\)',
            r"Scripting\.Dictionary\.Count = 1")
        has(m.trace("library", show="Add|Set*"), "Add\\(", "SetArguments\\(")
        if bits == "64":
            has(m.trace("expects"), r"given to IShellLinkW\.SetPath, IShellLinkW\.SetArguments")
        m.close()


SCRIPTS = {
    "a.js": ("""var d = new ActiveXObject("Scripting.Dictionary"); d.Add("k", "v");
var f = new ActiveXObject("Scripting.FileSystemObject").CreateTextFile("out.txt"); f.WriteLine(d("k")); f.Close();
WScript.Echo("done " + WScript.Arguments.length);""", 'printed "done 1',
             [r'Scripting\.Dictionary\.Add\("k", "v"\)', r'CreateTextFile\("out\.txt"\)', r'CreateTextFile\(\)\.WriteLine\("v"\)', r'WScript\.Echo\("done 1"\)']),
    "b.vbs": ("""Set s = CreateObject("WScript.Shell")
s.RegWrite "HKCU\\Software\\pd", "x"
WScript.Echo s.RegRead("HKCU\\Software\\pd") & WScript.Arguments(0)""", 'printed "xarg', [r'WScript\.Shell\.RegWrite\("HKCU\\\\Software\\\\pd", "x"\)', r'RegRead\(.*\) = "x"']),
    "c.bat": ("@echo off\r\nset /a x=2+3\r\necho %x% %1", 'printed "5 arg', []),
    "d.reg": ('Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\pd]\r\n"a"="b"\r\n', "exit code 0", []),
    "e.hta": ('<script language="VBScript">Set s = CreateObject("WScript.Shell")\ns.RegWrite "HKCU\\Software\\pd", "x"\nwindow.close</script>', "exit code 0", [r"RegWrite\(", r"window\.close\(\)"]),
}


@test
def windows_script_files():
    """A script starts in the program Windows uses for it, and the trace shows its own calls."""
    if not WIN:
        return "Windows only"
    for name, (text, end, calls) in SCRIPTS.items():
        with open(os.path.join(DIR, name), "w", newline="") as f:
            f.write(text)
        for bits in ("64", "32") if name == "b.vbs" else ("64",):
            m = pretend.open(os.path.join(DIR, name), args=[] if name[0] in "de" else ["arg"], bits=int(bits))
            has(m.run(), end)
            if calls:
                has(m.trace("library"), *calls)
            m.close()


@test
def try_groups_equal_results():
    """Variants with one result share a line, with their values and whether the output is equal."""
    exe = build("lines")
    opened = lambda *a: re.match(r"s\d+", tell("open", *a)).group()
    t = tell("try", opened(exe, "--stdin", "x"), "--set", "input[0]=0x2a..0x39", "--set", "input[1]=10")
    has(t, r"6 variants: input\[0\]=0x2a '\*'-0x2f '/' +exit code 1, printed \"no digit", "the first is t1@")
    has(t, "6 variants: .*'0'-0x35 '5' .*printed 20[45] bytes, .*output [12] of 2, the difference is not in what is shown")
    has(t, r"4 variants: .*'6'-0x39 '9' ")
    t = tell("try", opened(exe, "--stdin", "x", "--", "each"), "--set", "input[0]=0x30..0x39")
    has(t, "10 variants: .*10 different outputs")
    t = tell("try", opened(exe, "--stdin", "7"), "--order", "1..12")
    has(t, "12 variants: order=1-12 .*all the same to the last byte")


@test
def try_finds_byte():
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    s.run()
    t = right_text()
    v = s.at("start").each("input[0]", range(32, 127)).show("input[0]").run()
    assert len(v) == 95, len(v)
    count = {x.tried: int(str(x).split("@")[1].replace(",", "")) for x in v}
    usual = sorted(count.values())[47]
    odd = [k for k, n in count.items() if abs(n - usual) > 2]
    assert [chr(k) for k in odd] == [t[0]], (odd, t[0])


@test
def function_calls_and_rules():
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    names = str(s.look("names:check"))
    if "check" not in names.replace("no name with", ""):
        return "no symbols in this file"
    s.run(until="check")
    has(s.look("code"), "check")
    assert s.call("mix", 65, 5)["ret"] & 0xFFFFFFFF == (65 ^ 0x48) + 1
    has(s.trace("check", at="now"), "did not return", "only come this far")
    s.run()
    has(s.trace("check", at="start"), "check\\(", "= 0")
    s.teach('from pretend import function\n@function("check")\ndef check(m, text, n):\n    m.say("asked for", text.text(), n)\n    return 1\n')
    b = s.run(at="start")
    has(b, "correct", "exit code 0")
    has(s.calls(kind="yours"), "check")


@test
def rule_errors():
    s = pretend.open(P["crackme"], stdin=b"x\n")
    for src, words in [
        ('from pretend import network\n@network("a:1")\ndef f(m):\n    pass\n', "does not fit @network"),
        ("from pretend import at\n@at(0x10)\ndef f(m, x):\n    pass\n", "does not fit @at"),
        ("from pretend import syscall\n@syscall\ndef f(m):\n    pass\n", "needs a name"),
        ("def f(:\n", "SyntaxError|invalid syntax"),
        ("x = 1\n", "no rule|nothing"),
    ]:
        try:
            a = s.teach(src)
        except pretend.Error as e:
            a = e
        has(a, words)


@test
def incoming_network():
    s = pretend.open(P["listen"])
    a = s.run()
    has(a, "^waiting", "listens on 0.0.0.0:4444", "call:4444")
    try:
        s.run(set=['call:80="x"'])
        raise AssertionError("port 80 accepted a connection")
    except pretend.Error as e:
        has(e, "open ports: 4444")
    has(s.run(set=['call:4444="login nobody\\n"']), "ready", '"no"')
    # from the start, the program first gets as far as opening the port
    has(tell("run", P["listen"], "--set", 'call:4444="login nobody\\n"'), "ready", '"no"')
    has(tell("run", P["listen"], "--set", 'call:80="x"'), "not done: call:80", "open ports: 4444")
    has(s.run(set=['net="add 2 3\\n"']), "who are you")
    has(s.run(set=["net=none"]), "caller 0 has left")
    has(s.look("net"), "closed by the program", "who are you")
    s.teach(
        "from pretend import network\n"
        'talk = {b"ready\\n": b"login wharm\\n", b"welcome\\n": b"add 20 22\\n", b"42\\n": b"bye\\n"}\n'
        '@network("caller:4444")\ndef caller(m, data):\n    return talk.get(data)\n'
    )
    has(s.run(set=['call:4444=""']), '"42"', "caller 1 has left")
    has(s.run(set=['call:4444=""']), "ended", "exit code 0", "caller 2 has left")


@test
def sleeping_program():
    p = build("sleeper")
    s = pretend.open(p)
    for minutes in 60, 120:
        has(s.run(), "^waiting +it only sleeps", rf"every 2 s .*for {minutes} minutes", "lets the time pass")
    has(pretend.open(p, args=["900"]).run(), "ended", "900 looks")
    has(pretend.open(p, args=["9000"]).run("exit" if not WIN else "ExitProcess"), "^reached")


@test
def outgoing_network():
    if WIN:
        return "Linux only"
    s = pretend.open(P["fetch"], net="ask")
    a = s.run()
    has(a, "^unknown|network")
    host = re.search(r'@network\(\\?"([^"\\]+)', str(a))
    assert host, str(a)
    s.teach(f'from pretend import network\n@network("{host.group(1)}")\ndef f(m, data):\n    return (b"HTTP/1.0 200 OK\\r\\n\\r\\nhello", True) if data else None\n')
    has(s.run(), "^ended")
    has(s.calls(kind="net"), "GET ")
    s = pretend.open(P["fetch"], args=["127.0.0.1", "3129"], net="play")
    has(s.run(), "exit code 2", "Connection refused", r'A rule @network\("127.0.0.1:3129"\) can simulate it')
    s.teach('from pretend import network\n@network("localhost:3129")\ndef f(m, data):\n    return (b"HTTP/1.0 200 OK\\r\\n\\r\\nhello", True) if data else None\n')
    has(s.run("start"), "exit code 5", "unknown task")
    has(pretend.open(P["fetch"], args=["127.0.0.1", "3129"], net="ask").run(), "^unknown")


SHOP = r'''
from pretend import network

def page(text, status="200 OK", *head):
    return ("\r\n".join([f"HTTP/1.1 {status}", f"Content-Length: {len(text)}", *head]) + "\r\n\r\n" + text).encode()

@network("shop.example")
def shop(m, data):
    if not data or b"\r\n\r\n" not in data:
        return None
    head, body = data.decode().split("\r\n\r\n", 1)
    first, *rest = head.split("\r\n")
    verb, path, _ = first.split(" ")
    lines = {k.lower(): v for k, v in (l.split(": ", 1) for l in rest)}
    if int(lines.get("content-length", 0)) > len(body):
        return None
    to = lambda url: page("moved", "302 Found", "Location: " + url)
    if path == "/":
        return page("hello " + lines["user-agent"])
    if path in ("/moved", "/after"):
        return to("/target")
    if path == "/target":
        return page(f"the target of a {verb}")
    if path == "/upwards":
        return to("https://shop.example/target")
    if path == "/downwards":
        return to("http://shop.example/target")
    if path == "/chunks":
        return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\none \r\n5;x=y\r\ntwo  \r\n6\r\nthree.\r\n0\r\n\r\n"
    if path == "/cookie":
        return page("cookies set", "200 OK", "Set-Cookie: a=1; Path=/", "Set-Cookie: b=two words; HttpOnly")
    if path == "/cookies":
        return page("cookies sent: " + lines.get("cookie", "none"))
    if path == "/echo":
        return page(verb + " " + body)
    if path == "/secret":
        if lines.get("authorization") == "Basic YWRhOnBhc3M=":
            return page("come in")
        return page("who?", "401 Unauthorized", 'WWW-Authenticate: Basic realm="shop"')
    if path == "/slow":
        return None
    if path == "/cut":
        return b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nonly this", True
    return page("nothing here", "404 Not Found")
'''


@test
def web_requests():
    if not WIN:
        return "Windows only"
    both = [
        'GET /: 200 "hello pd web" from http://shop.example/',
        'GET /: 200 "hello pd web" from https://shop.example/',
        'GET /moved: 200 "the target of a GET" from http://shop.example/target',
        'GET /upwards: 200 "the target of a GET" from https://shop.example/target',
        'POST /after: 200 "the target of a GET" from http://shop.example/target',
        'GET /chunks: 200 "one two  three." from http://shop.example/chunks',
        'GET /chunks: 200 "one two  three." from https://shop.example/chunks',
        'POST /echo: 200 "POST some words" from https://shop.example/echo',
        'GET /secret: 200 "come in" from http://shop.example/secret',
        'GET /no: 404 "nothing here" from http://shop.example/no',
        "GET /slow: error 12002",
    ]
    want = {
        "winhttp": [*both, 'GET /downwards: 302 "moved" from https://shop.example/downwards', 'GET /cookies: 200 "cookies sent: b=two words; a=1"', 'GET /cut: 200 "only this"'],
        "wininet": [*both, 'GET /moved: 302 "moved" from http://shop.example/moved', 'GET /cookies: 200 "cookies sent: a=1; b=two words"', "cookies here: 1 a=1", "open url: 1 1 hello pd web"],
        "async": ["connected\nsent\nsend complete\nredirect to http://shop.example/target\nsent\nheaders, status 200, context 7\n", 'read "the target of a GET"', 'read "one two  three."', "error 12029 in 5"],
    }
    for bits in ("64", "32"):
        exe = build("web", bits=bits)
        for how, lines in want.items():
            s = pretend.open(exe, args=[how, "shop.example"], net="play")
            s.teach(SHOP)
            told = str(s.run()).replace('\\"', '"').replace("\\r\\n", "\n")
            has(told, "^ended", "exit code 0")
            for l in lines:
                assert l in told, f"{bits} {how}: {l!r} is missing in\n{told}"


@test
def downloads_to_files():
    if not WIN:
        return "Windows only"
    page = r'''
from pretend import network

@network("get.example")
def page(m, data):
    if not data or b"\r\n\r\n" not in data:
        return None
    more = b"Cache-Control: no-store\r\n" if b"/fresh" in data else b"Set-Cookie: seen=1; expires=Fri, 01-Jan-2100 00:00:00 GMT\r\nStrict-Transport-Security: max-age=1000\r\n"
    return b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n" + more + b"\r\ntools"
'''
    for bits in ("64", "32"):
        exe = build("load", bits=bits)
        s = pretend.open(exe, args=["http://get.example/a.exe", "https://get.example/b.exe", "http://get.example/fresh", "http://nobody.invalid/x"], net="play")
        s.teach(page)
        told = str(s.run())
        has(told, "^ended", r"a\.exe: 0 \[tools\] cookies \[seen=1\]", r"b\.exe: 0 \[tools\]", r"fresh: 0 \[tools\]", r"nobody\.invalid/x: 800c0005 \[\] cookies \[\]", r"script: 0 200 \[tools\]")
        net = str(s.calls(kind="net"))
        has(net, r"http://get\.example/a\.exe loaded into the cache: 5 bytes, C:.*INetCache.*a\[1\]\.exe", r"https://get\.example/b\.exe loaded into the cache: 5 bytes", "stores the cookie seen=1 for get.example/")
        assert "fresh loaded" not in net, net
    odd = "http://qxkvjzpwtr.example/"
    s = pretend.open(exe, args=[odd], net="play")
    has(s.run(), "looked up qxkvjzpwtr.example: [0-9.]+, looks random")
    has(s.calls(kind="note"), "--set 'name:qxkvjzpwtr.example=none'")
    has(s.run("start", set=["name:qxkvjzpwtr.example=none"]), "800c0005")


@test
def downloaded_proxy_scripts():
    if not WIN:
        return "Windows only"
    page = r'''
from pretend import network

@network("wpad.example")
def script(m, data):
    if not data or b"\r\n\r\n" not in data:
        return None
    if b"/missing" in data:
        return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
    body = b"function FindProxyForURL(url, host) { return dnsDomainIs(host, '.example') ? 'PROXY near.example:3128' : 'DIRECT'; }"
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
'''
    for bits in ("64", "32"):
        exe = build("pac", bits=bits)
        for args, want in ((["http://wpad.example/proxy.pac", "http://www.example/"], r"1 0, kind 3, near\.example:3128"), (["http://wpad.example/missing", "http://www.example/"], r"0 12167, kind 0, none")):
            s = pretend.open(exe, args=args, net="play")
            s.teach(page)
            has(s.run(), "^ended", want)
    has(pretend.open(exe, args=args).run(), "^ended", "0 12167")


@test
def crash_report():
    if WIN:
        return "Linux only"
    s = pretend.open(P["crash"], stdin=b"A" * 16 + b"BBBBBB\n")
    has(s.run(), "^crashed", "0x424242424242")
    has(s.origin("pc"), "strcpy", "stdin bytes")
    s = pretend.open(P["crash"], args=["x"], stdin=b"box\n")
    has(s.run(), "^unknown", "remap_file_pages")
    s.teach('from pretend import syscall\n@syscall("remap_file_pages")\ndef nice(m, text, n):\n    m.say("asked for", text.text(), n)\n    return 42\n')
    has(s.run(), "answer 42", "item box", "yours")


@test
def thrown_exceptions():
    for how in [dict(bits="64"), dict(bits="32")] if WIN else [dict(), dict(more=["-static"])]:
        s = re.match(r"(s\d+)", tell("open", build("throws", *how.pop("more", []), **how))).group(1)
        has(tell("run", s), "exit code 0")
        t = tell("trace", s, "exceptions")
        has(t, "^11 exceptions", r'std::runtime_error: "the first one"', r'shop::Bad: "no such item"', "int: 42", 'char\\*: "a text"', 'std::string: "short"', r"double: 2\.5", "shop::Plain", 'std::out_of_range: "a longer text')
        assert len(re.findall("shop::Bad", t)) == 2, t
        has(tell("trace", s, "exceptions", "--at", "now", ok=False), "exceptions? in main")


@test
def swallowed_net_exceptions():
    if not WIN:
        return "Windows only"
    csc = os.path.join(os.environ["SystemRoot"], "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe")
    if not os.path.exists(csc):
        return "there is no C# compiler"
    exe = os.path.join(DIR, "swallow.exe")
    subprocess.run([csc, "/nologo", "/optimize+", "/out:" + exe, os.path.join(ROOT, "tests", "programs", "swallow.cs")], check=True, stdout=subprocess.DEVNULL)
    s = pretend.open(exe)
    a = s.run()
    has(a, "exit code 0", "total 7", r"exception System.OverflowException: .* at Depot.Store.Narrow.*, caught in Depot.Store.Add", "exception 3 in total, pretend trace s\\d+ exceptions")
    has(s.trace("exceptions"), "^3 exceptions", r"System.FormatException.* at .*, caught in Depot.Program.Main", "caught in Depot.Store.Add.* 2 times the same")
    args = str(s.look("args", at="first Depot.Store.Add"))
    has(args, r"Depot\.Store\.Add\(this=Store\{.*Total=0", r"item=Item\{.*Count=7", r"Price=1\.25", "When=2024-02-03 04:05:06", r"Tags=List\[2\]", 'Name="bolt"', "limit=9")
    has(s.look("object:rdx", at="first Depot.Store.Add"), r'Item\{.*Name="bolt"', "Next=null")


@test
def python_sessions_write_files_and_close():
    with pretend.open(P["crackme"], stdin=b"AAAA\n") as s:
        s.run()
        out = os.path.join(DIR, "printed.bin")
        s.look("output", save=out)
        with open(out, "rb") as f:
            assert f.read() == base64.b64decode(s.look("output", save=True)["raw"]["b64"])
        s.note("spot", at="now")
        assert s.look("moment", at="spot")["at"] == s.look("moment")["at"]
    try:
        s.look("pc")
    except pretend.Error as e:
        has(e, "is closed")
    else:
        raise AssertionError("the connection is still open")


@test
def save_and_open_session():
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    end = s.run()["at"]
    b = s.run(at="start", stdin=(right_text() + "\n").encode())["at"]
    a = s.look("regs", at="now-1")
    before, regs = a["at"], a["values"]
    f = os.path.join(DIR, "work.pretend")
    has(tell("note", s.id, "--save", f), "saved")
    t = re.match(r"(s\d+)", tell("open", f)).group(1)
    assert t != s.id
    s2 = pretend.session(t)
    has(s2.look("output", at=b), "correct")
    has(s2.look("output", at=end), "wrong")
    assert s2.look("regs", at=before)["values"] == regs


@test
def a_saved_session_keeps_to_the_limits_of_the_caller():
    s = pretend.open(P["crackme"], stdin=b"x\n", memory=4096)
    f = os.path.join(DIR, "limits.pretend")
    tell("note", s.id, "--save", f)
    has(tell("open", f, ok=False), "saved with --memory 4096")
    has(tell("open", f, "--memory", "4096", "--careful"), "opened from a saved session")


@test
def long_session_opens_without_replay():
    s = pretend.open(build("long"), stdin=b"first\n")
    end = s.run()["at"]
    other = s.run(at="start", stdin=b"second\n")["at"]
    here = [end, other, "main@60000000", "main@123456789", "main@9000000"]
    look = lambda s: [s.look(*what, at=a)["values"] for a in here for what in (["regs"], ["u32:state"], ["output"], ["stack"], ["x:rsp:256"])]
    seen, wrote = look(s), tell("origin", s.id, "u32:state", "--at", here[4])
    f = os.path.join(DIR, "long.pretend")
    tell("note", s.id, "--save", f)
    began = time.time()
    t = tell("open", f)
    began = time.time() - began
    assert "ran again" not in t, t
    s2 = pretend.session(re.match(r"(s\d+)", t).group(1))
    assert look(s2) == seen
    again = tell("origin", s2.id, "u32:state", "--at", here[4])
    assert again.replace(s2.id, s.id) == wrote, again + wrote
    for x in s, s2:
        t = x.run(at=here[2], set=["u32:state=7"])
        has(t, "exit code 0")
        seen.append(x.look("output", at=t["at"])["values"])
    assert seen[-1] == seen[-2]
    with open(f, "rb") as g:
        b = bytearray(g.read())
    b[-100] ^= 1
    with open(f, "wb") as g:
        g.write(b)
    t = tell("open", f)
    has(t, "It ran again")
    assert look(pretend.session(re.match(r"(s\d+)", t).group(1))) == look(s)
    return f"opened in {began:.2f} s, {len(b) >> 10} KB"


@contextlib.contextmanager
def engine_with(key, home):
    """An engine of its own. Like a container it gets its key as the first line of standard input."""
    env = {**os.environ, "PRETEND_HOME": os.path.join(DIR, home)}

    def run(*a):
        p = subprocess.run([PROGRAM, *a], env=env, capture_output=True, text=True, encoding="utf-8", timeout=120)
        assert not p.returncode, p.stdout + p.stderr
        return p.stdout

    p = subprocess.Popen([PROGRAM, "daemon", "key"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        p.stdin.write(key + "\n")
        p.stdin.close()
        assert p.stdout.readline() == "ready\n"
        yield run
    finally:
        p.kill()
        p.wait(30)


@test
def engines_with_the_same_key_share_snapshots():
    f = os.path.join(DIR, "keyed.pretend")
    program = build("long")
    key = "0123456789abcdef" * 3
    for i, (k, again) in enumerate([(key, None), (key, False), (key[::-1], True)]):
        with engine_with(k, f"keyed{i}") as run:
            if again is None:
                run("open", program, "--stdin", "first")
                run("run", "s1")
                run("note", "s1", "--save", f)
            else:
                t = run("open", f)
                assert ("ran again" in t) == again, t
            run("stop")


@test
def recovered_functions_outlive_their_engine():
    f = os.path.join(DIR, "lifted.pretend")
    program = build("bytecode", *(["/GS-"] if WIN else ["-no-pie"]))
    key = "0123456789abcdef" * 3
    seen = []
    for i, k in enumerate([key, key, key[::-1]]):
        # the engine is killed each time, without a chance to save anything
        with engine_with(k, f"lifted{i}") as run:
            if i == 0:
                run("open", program)
                run("run", "s1")
                text = run("lift", "s1", "hidden", "--check", "20", "--save", f)
                has(text, "saved .* to .*lifted.pretend")
                text = text[:text.index("saved ")]
            else:
                has(run("open", f), "with 2 recovered functions" if i == 1 else "the recovered functions in the file cannot be used: .*different machine")
                text = run("lift", "s1", "hidden", "--check", "20")
            new = os.path.join(DIR, f"lifted{i}", os.path.basename(program))
            run("clean", "s1", "--save", new)
            with open(new, "rb") as x:
                seen.append((text, x.read()))
    assert seen[0] == seen[1] == seen[2], [x[0] for x in seen]


@test
def large_windows_session_opens_without_replay():
    """Covers everything a .NET program creates in the system: objects, services, threads."""
    if not WIN:
        return "Windows only"
    exe = os.path.join(os.environ["PRETEND_SYSROOT"], "Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.exists(exe):
        return "powershell.exe is not in the sysroot"
    s = pretend.session(re.match(r"(s\d+)", tell("open", exe, "--", "-NoProfile", "-Command", "'the ' + 'end'")).group(1))
    end = s.run()["at"]
    before = end.split("@")[0] + "@300000000"
    look = lambda s: [s.look(*what, at=before)["values"] for what in (["regs"], ["stack"], ["x:rsp:256"])]
    seen = look(s)
    f = os.path.join(DIR, "shell.pretend")
    tell("note", s.id, "--save", f)
    t = tell("open", f)
    assert "ran again" not in t, t
    s2 = pretend.session(re.match(r"(s\d+)", t).group(1))
    assert look(s2) == seen
    has(s2.run(at=before), "the end", "exit code 0")


@test
def changed_start_conditions():
    s = pretend.open(P["start"], args=["12", "two words"], env=["KEY=old"], host="LAB-7", date="2031-02-03 04:05")
    a = s.run()
    has(a, r"\[12\]\[two words\]", "KEY=old", "host=LAB-7", "2031-02-03 04:05")
    b = s.run(at="start", set=['args[1]="7319"', 'env:KEY="new"'])
    has(b, r"\[7319\]\[two words\]", "KEY=new", "open", "exit code 3")
    has(s.run(at="main@0", set=["env:KEY=none"]), "KEY=none")
    has(s.run(at="main@0", set=['args="7319"']), r"printed \"\[7319\] KEY=old", "exit code 2")
    has(s.look("output", at="main@end"), r"\[12\]")
    # below the stack pointer, where Linux has the number of arguments
    has(s.look("x:rsp-64:5", at=s.run(at="main@0", set=['x:rsp-64="ab\\0c"'], count="+0")["at"]), "61 ?62 ?00 ?63")
    v = s.at("main@0").each("args[1]", range(7310, 7330)).show("output").run()
    assert [x.tried for x in v if "open" in x.state] == [7319], [x.state for x in v]
    has(s.origin("args", to="compares", at="main@end"), "0x1c97|7319")
    for change in ('args[1]="12"', 'env:KEY="z"', 'env:NEW="z"', 'args[2]="q"'):
        s.run(at="start", set=[change])
        has(s.origin("args", to="compares"), "argument 1 (characters|bytes) 0 to 1")
    if not WIN:
        # the system knows the new arguments as well
        c = pretend.open("/bin/cat", args=["/proc/self/cmdline"])
        has(c.run(at="start", set=['args[2]="-u"']), r"/cat\\x00/proc/self/cmdline\\x00-u\\x00\"")
    try:
        s.run(at="main@end", set=['args[1]="x"'])
        raise AssertionError("the arguments could be changed at the end")
    except pretend.Error as e:
        has(e, "start")


@test
def seed_user_and_host():
    here = lambda **o: re.search(r'printed .*', str(pretend.open(P["start"], args=["1"], **o).run()))[0]
    usual, seven = here(), here(seed=7)
    assert usual == here(seed=1) and seven == here(seed=7) and seven != usual, (usual, seven)
    name = "J\u00f6rg M\u00fcller" if WIN else "joerg"
    s = pretend.open(P["start"], args=["1"], user=name, host="lab-7", seed=7)
    has(s.run(), "HOME=(LAB-7|/home/joerg)", "host=(LAB-7|lab-7)")
    if WIN:
        has(s.look("modules"), rf"Users.+{name}.+Desktop.+start")
    for bad in ("", "a/b", "x" * 40, "Guest" if WIN else "root"):
        try:
            pretend.open(P["start"], user=bad)
            raise AssertionError(f"{bad!r} was accepted as a user name")
        except pretend.Error as e:
            has(e, "not a valid user name")


@test
def files_as_arguments():
    os.makedirs(os.path.join(DIR, "in", "put"), exist_ok=True)
    for n, t in (("in/put/a.txt", "apple"), ("b.txt", "bread"), ("in/b.txt", "beer")):
        with open(os.path.join(DIR, n), "w") as f:
            f.write(t)
    old = os.getcwd()
    os.chdir(os.path.join(DIR, "in"))
    try:
        a = tell("run", P["start"], "--", "put/a.txt", "b.txt", "../b.txt")
        has(a, "put/a.txt: apple", "b.txt: beer", r"added from .*in: put/a.txt, b.txt", r"left out: ../b.txt \(it is in a different place")
        s = pretend.session(a.split()[0])
        has(s.run("start", set=["file:put/a.txt[1]=0x4e", 'file:b.txt[0]="BE"']), "aNple", "BEer")
        has(tell("run", s.id, "--at", "start", "--set", "file:b.txt=@put/a.txt"), "b.txt: apple")
        for bad, why in (("file:b.txt[9]=1", "5 bytes, 9 is past"), ("file:c.txt[0]=1", "no file c.txt")):
            has(tell("run", s.id, "--at", "start", "--set", bad, ok=False), why)
    finally:
        os.chdir(old)


@test
def arguments_from_git_bash():
    bash = r"C:\Program Files\Git\bin\bash.exe"
    if not WIN or not os.path.exists(bash):
        return "Windows with Git only"
    plain = {k: v for k, v in os.environ.items() if k not in ("MSYS_NO_PATHCONV", "MSYS2_ARG_CONV_EXCL")}
    here = lambda **e: subprocess.run([bash, "-c", f"'{PROGRAM}' run '{P['start']}' -- /run /s 12"], capture_output=True, text=True, encoding="utf-8", timeout=120, env=dict(plain, **e))
    a = here()
    has(a.stdout, r"\[/run\]\[/s\]\[12\]", "arguments: \"/run\" \"/s\"")
    has(a.stderr, 'Git Bash made ".*Git/run" of "/run", this was undone', "MSYS_NO_PATHCONV=1")
    assert "Git Bash" not in here(MSYS_NO_PATHCONV="1").stderr


@test
def processor_count():
    has(pretend.open(P["start"]).run(), "cores=12")
    for n in (1, 4, 7):
        has(pretend.open(P["start"], cores=n).run(), f"cores={n}\\b")
    has(tell("open", P["start"], "--cores", "99", ok=False), "1 to 30")


@test
def last_after_failed_open():
    s = pretend.open(P["start"])
    bad = os.path.join(DIR, "bad.exe")
    with open(bad, "wb") as f:
        f.write(b"MZ" if WIN else b"\x7fELF" + b"x" * 70)
    tell("open", bad, ok=False)
    has(tell("look", "last", "pc", ok=False), "bad.exe did not start", s.id)
    has(tell("look", s.id, "pc"), "pc ")
    has(tell("look", "last", "pc"), "pc ")
    has(tell("open", "--close", "last"), f"closed {s.id}")
    s = pretend.open(P["start"])
    with open(os.path.join(DIR, "dis.py"), "w") as f:
        f.write("import dis\nprint(dis.dis)\n")
    has(tell("script", s.id, os.path.join(DIR, "dis.py")), "function dis")


@test
def adding_and_removing_rules():
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    if "check" not in str(s.look("names:check")).replace("no name with", ""):
        return "no symbols in this file"
    f = os.path.join(DIR, "mine.py")

    def write(n):
        with open(f, "w") as o:
            o.write(f'from pretend import function\n@function("check")\ndef check(m, text, n):\n    p = m.alloc(16)\n    p.write(b"room")\n    assert p.read(4) == b"room"\n    (p + 8).ptr = p\n    p.u32 = 7\n    assert p.u32 == 7 and (p + 8).u64 == p and m.ENOENT == -2\n    return {n}\n')

    write(1)
    has(tell("teach", s.id, f), "check")
    has(s.run(at="start"), "correct")
    write(0)
    tell("teach", s.id, f)
    has(tell("teach", s.id), "check", "mine.py")
    has(s.run(at="start"), "wrong")
    o = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    has(tell("teach", o.id), "no rule")
    tell("teach", s.id, "--forget", "check")
    has(tell("teach", s.id), "no rule")
    has(s.run(at="start"), "wrong", "sure: exact")
    write(1)
    tell("teach", s.id, f, "--keep")
    o = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    has(o.run(), "correct", "yours")
    tell("teach", o.id, "--forget", "all")
    o = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    has(o.run(), "wrong")


@test
def rules_see_their_own_changes():
    code = bytes.fromhex("909090f4")
    s = raw(code + b"\0" * (4096 - len(code) - 610) + "way ".encode("utf-16-le") * 76 + b"\0\0", arch="x64")
    at = s.value("rip")
    s.teach(f"""


from pretend import at


@at({at + 1})
def first(m):
    m.rax, m.rbx, m.rcx = 0x1122334455667788, {at}, 0
    m.eax = 1
    assert m.rax == 1 == m.eval("rax") and m.eval("eax+1") == 2
    m.ah = 2
    assert m.eax == 0x201 and m.eval("ax==0x201")
    m.zf, m.cf, m.sf = 1, 1, 0
    assert (m.zf, m.cf, m.sf) == (1, 1, 0) and m.eval("zf and cf and not sf")
    m.cf = 0
    assert m.zf and not m.cf
    m.xmm3 = bytes(range(16))
    assert m.xmm3 == bytes(range(16)) and m.eval("xmm3") == 0x0706050403020100
    m.at(m.rbx + 0x20).u32 = 0xdeadbeef
    assert m.eval("u32:rbx+0x20") == 0xdeadbeef and m.eval("byte [rbx+0x21]") == 0xbe
    p = m.alloc(0x2000)
    (p + 0xffe).u32 = 0x01020304
    assert m.eval("u32:%d" % (p + 0xffe)) == 0x01020304 == (p + 0xffe).u32 and (p + 0x1800).u64 == 0
    m.keep["n"] = m.keep.get("n", 0) + 1
    assert m.keep["n"] == 1


@at({at + 2})
def second(m):
    assert m.rax == 0x201 and m.zf and not m.cf and m.xmm3 == bytes(range(16)), (m.rax, m.zf, m.cf, m.xmm3)
    assert m.at(m.rbx + 0x20).u32 == 0xdeadbeef
    text = "way " * 76
    assert m.at({at + 4096 - 610}).wide() == text and m.at({at + 4096 - 610}).wide(5) == text[:5]
    assert m.at({at + 4096 - 610 + 1}).wide(299) and m.at({at + 4096 - 8}).cstr() == b"a"
    try:
        m.at({at + 4095}).wide()
        raise AssertionError("unmapped memory was read")
    except MemoryError:
        m.pause("all is right")


""")
    has(s.run(), "^paused", "all is right")


@test
def rule_in_hot_loop():
    # mov ecx, 3000; lea rsi, [rip+8]; inc rax; dec ecx; jnz; hlt
    s = raw(bytes.fromhex("b9b80b0000488d3508000000") + bytes.fromhex("48ffc0ffc975f9f4") + b"some text\0", arch="x64")
    s.teach(f"""


from pretend import at


@at({s.value("rip") + 0xc})
def f(m):
    # all of this comes along with the request from the second time on, and must still be the present value
    assert m.rax + m.rcx == 3000 and m.rsi.cstr() == b"some text", (m.rax, m.rcx)
    if m.rcx == 2:
        m.rdx = 77
        assert m.rdx == 77 and m.eval("rdx+rcx") == 79
        m.rsi.write(b"X")
        assert m.rsi.cstr() == b"Xome text"
        m.rsi.write(b"s")


""")
    s.run(until=s.value("rip") + 0x13)
    assert (s.value("rdx"), s.value("rax")) == (77, 3000)


@test
def rule_at_main():
    s = pretend.open(P["crackme"], stdin=b"x\n")
    s.run()
    has(s.teach("from pretend import at\n@at('main')\ndef f(m): m.say('here it is')\n"), "address main +at 0x")
    has(s.run(at="start"), "remark +here it is")


@test
def stack_allocation_is_not_a_decision():
    s = pretend.open(build("room"), stdin=b"ABCDEFGH\n")
    has(s.run(), "ABCDEFGH 20.000", "wrong")
    t = str(s.origin("stdin", to="jumps", lines=100))
    assert "DECIDES WHERE" not in t, t


def for_others(name):
    """Builds a program for several other processors, dynamically and statically linked.

    Yields a session with the input of the program, and the target.
    """
    src = os.path.join(ROOT, "tests", "programs", name + ".c")
    for t in ("aarch64-linux-gnu", "mips-linux-gnu", "mips64el-linux-gnuabi64", "powerpc-linux-gnu", "powerpc64le-linux-gnu", "s390x-linux-gnu"):
        for how in ([], ["-static"]):
            out = os.path.join(DIR, f"{name}-{t}{len(how)}")
            p = subprocess.run(["bash", "tests/linux/cross.sh", t, src, out, *how], cwd=ROOT, capture_output=True, text=True)
            if p.returncode == 3:
                print(f"    {t}: cross libraries not found")
                break
            assert p.returncode == 0, p.stderr
            root = os.path.join(p.stdout.strip(), "usr", t)
            loader = re.search(rb"/lib(64)?/ld[\w.-]*\.so\.\d", open(out, "rb").read())
            names = {n: root + n for n in ("/lib/libc.so.6", "/lib/libm.so.6", "/lib/libgcc_s.so.1", *([loader[0].decode()] if loader else []))}
            files = {n: open(f, "rb").read() for n, f in names.items()}
            yield pretend.open(out, stdin=b"ABCDEFGH\n", **({} if how else {"files": files})), t


@test
def library_call_names_on_other_processors():
    """Library calls have names, whether they go through a table or not.

    The callers are correct even without unwind tables.
    """
    if WIN:
        return "Linux only"
    seen = 0
    for s, _ in for_others("room"):
        seen += 1
        has(s.run(), "ABCDEFGH 20.000", "wrong")
        a = s.origin("stdin", to="compares", lines=100)
        has(a, r"main\+0x\w+ +fgets\(0x", r'main\+0x\w+ +strcspn\("ABCDEFGH', r'main\+0x\w+ +(__)?printf(_chk)?\(')
        assert " a call" not in str(a), a
        row = next(r for r in a["rows"] if r["op"].startswith("strcspn"))
        has(s.look("callers", at=row["first"]), r"main\+0x\w+.*\n.*(__libc_start_call_main|__libc_start_main|_start|libc\.so)")
    return "" if seen else "skipped, there are no cross libraries"


@test
def code_shows_register_targets():
    """Covers strings, functions and data that code reaches through a table or in several steps."""
    if WIN:
        return
    for s, t in for_others("table"):
        has(s.run(), "weighed 3 of them", "that is fine")
        code = str(s.look("code:main", "code:weigh", lines=300))
        for what in ('"a letter"', '"a heavy parcel"', r'"weighed %d of them\\n"', '"that is fine"', r'"too many arguments: %d\\n"', "weigh", "count", "stderr", r"(__)?printf(_chk)?(@plt)?", r"puts(@plt)?"):
            assert re.search(r"; .*" + what, code), (t, what, code)
        has(s.look("strings:heavy"), r'"a heavy parcel"   used at main\+0x')


@test
def cpp_and_go_names():
    """C++ and Go names are shown in readable form and can be entered the same way."""
    s = pretend.open(build("names"))
    has(s.run(), "68 9 2 1.0")
    names = str(s.look("names:Shop"))
    has(names, r"Shop::price\(int\) const", r"Shop::price\(.*std::string.*\) const", r"Shop::operator<<(\n|$)", r"Shop::Shop(\n|$)")
    assert "_ZN" not in names and "?price" not in names, names
    has(s.look("names:twice"), r"twice\(int\)", r"twice\(double\)")
    for n in ("Shop::price(int) const", "Shop::operator<<", "twice(double)"):
        has(s.run(at="start", until=n), "^reached .* " + re.escape(n))
        has(s.look("code:" + n + ":3"), re.escape(n) + ":")
    has(s.look("code:?price@Shop@@QEBAHH@Z:3" if WIN else "code:_ZNK4Shop5priceEi:3"), r"Shop::price\(int\) const:")
    has(s.trace("Shop::operator<<", at="start"), r"Shop::operator<<\(", r"Shop::price\(int\) const\(")
    try:
        s.look("code:Shop::price:3")
        raise AssertionError("an ambiguous name was accepted")
    except pretend.Error as e:
        has(e, r"Shop::price\(int\) const")
    if not shutil.which("go"):
        return "Go is not installed"
    out = os.path.join(DIR, "names-go" + (".exe" if WIN else ""))
    subprocess.run(["go", "build", "-o", out, "names.go"], check=True, cwd=os.path.join(ROOT, "tests", "programs"))
    s = pretend.open(out)
    has(s.run(until="main.(*shop).sell"), r"^reached .* main\.\(\*shop\)\.sell")
    has(s.look("code:main.(*shop).sell:rest"), r"main\.shop\.price", "the function ends here")


@test
def whole_functions():
    """Covers code:F:all, code:ADDR:rest, too many lines, and an address inside an instruction."""
    s = pretend.open(P["crackme"], stdin=b"AAAA\n")
    s.run(until="main")
    rows = s.look("code:main:all", lines=2000)
    has(rows, "main:", "the function ends here")
    at = [int(x, 16) for x in re.findall(r"^ +>?(0x\w+)  ", str(rows), re.M)]
    short = str(s.look("code:main:all", lines=8))
    on = re.search(r"goes on for .* more: code:(0x\w+):rest", short)
    assert on and "left out" not in short, short
    assert int(on[1], 16) in at, short
    rest = str(s.look(f"code:{on[1]}:rest", lines=2000))
    has(rest, "the function ends here")
    assert [int(x, 16) for x in re.findall(r"^ +>?(0x\w+)  ", rest, re.M)] == at[at.index(int(on[1], 16)):], rest
    k = next(i for i in range(4, len(at)) if at[i + 1] - at[i] > 2)
    has(s.look(f"code:{at[k] + 1:#x}:2"), f"{at[k] + 1:#x} is in the middle of the instruction at {at[k]:#x}", f"\\n +{at[k]:#x}  ")
    if WIN:
        d = open(P["crackme"], "rb").read()
        pe = struct.unpack_from("<I", d, 60)[0]
        n, opt = struct.unpack_from("<H", d, pe + 6)[0], struct.unpack_from("<H", d, pe + 20)[0]
        parts = [struct.unpack_from("<IIII", d, pe + 24 + opt + 40 * i + 8) for i in range(n)]
        off = lambda rva: next(p[3] + rva - p[1] for p in parts if p[1] <= rva < p[1] + p[2])
        rva, size = struct.unpack_from("<II", d, pe + 24 + 112 + 24)
        table = [struct.unpack_from("<III", d, off(rva) + 12 * i) for i in range(size // 12)]
        split = [(a, b) for a, b in zip(table, table[1:]) if d[off(b[2])] >> 3 == 4 and d[off(a[2])] >> 3 != 4 and a[1] == b[0]]
        assert split, "no function there has several entries"
        base = next(m["base"] for m in s.look("modules")["values"][0] if m["name"].startswith("crackme"))
        for a, b in split[:5]:
            code = str(s.look(f"code:{base + a[0]:#x}:all", lines=2000))
            last = max(int(x, 16) for x in re.findall(r"^ +>?(0x\w+)  ", code, re.M)) - base
            assert last >= b[0], (hex(a[0]), hex(b[0]), code)
        return
    out = os.path.join(DIR, "bare")
    subprocess.run(["gcc", "-O1", "-s", "-fcf-protection=none", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-o", out, os.path.join(ROOT, "tests", "programs", "table.c")], check=True)
    s = pretend.open(out)
    s.run(until="main")
    main = str(s.look("code:main:all", lines=300))
    weigh = int(re.search(r"call (0x\w+)   ; 0x|call (0x\w+)$", main, re.M)[1] or re.search(r"call (0x\w+)$", main, re.M)[1], 16)
    second = re.findall(r"^ +(0x\w+)  ", str(s.look(f"code:{weigh:#x}:3")), re.M)[1]
    has(s.look(f"code:{second}:all"), f"no table says where this function begins. Calls go to {weigh:#x}", f"\\n +{weigh:#x}  ")
    a = str(s.look(f"code:{second}:rest"))
    assert "no table" not in a and f"{weigh:#x}  " not in a, a


@test
def used_strings_come_first():
    s = pretend.open(P["crackme"], stdin=b"AAAA\n")
    s.run(until="main")
    a = str(s.look("strings", lines=12)).split("\n")
    assert "used at main+0x" in a[2] or "used at main+0x" in a[3], a[:6]
    assert not any("left out" in x for x in a[3:]) and "more: strings:PART" in a[-2] + a[-1], a[-3:]
    plain = str(s.look("strings", lines=12))
    assert str(s.look("strings:*", lines=12)) == plain, plain
    if WIN:
        has(s.look('find:L"crackme"'), r"[1-9]\d* places? for")
    names = str(s.look("names", lines=1000))
    has(names, "and those of .* names:PART looks everywhere, names:MODULE! shows one file")
    assert "!" not in names.split("and those of")[0], names
    rustc = shutil.which("rustc")
    if not rustc:
        return "Rust is not installed"
    out = os.path.join(DIR, "words" + (".exe" if WIN else ""))
    subprocess.run([rustc, "-O", "-o", out, os.path.join(ROOT, "tests", "programs", "words.rs")], check=True)
    s = pretend.open(out)
    has(s.run(), "login first")
    rows = s.look("strings", lines=1000)["values"][0]
    for t in ("no such record", "unknown role", "login first"):
        row = next(r for r in rows if r["text"] == t)
        assert row["used"], row
        has(s.look(f"s:{row['at']:#x}:{len(t)}"), f'"{t}"')
    has(s.trace(hex(row["used"]), show=f"s:{row['at']:#x}:5", at="start"), '"login"')


@test
def never_reached_is_reported_first():
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    s.run()
    a = s.run(at="start", when="1 == 2", show="regs")
    has(a, "^NEVER REACHED", "nothing shown")
    end = s.look("place", at="main@end")["at"]
    has(s.run(at="main@0", until="main@1,000"), "reached   the requested count")
    has(s.look("strings:*!wrong"), "wrong")
    has(s.calls(), "from where the program itself begins")
    has(s.calls(at=end, **{"from": "start"}), "up to")


@test
def concurrent_sessions():
    from concurrent.futures import ThreadPoolExecutor

    def one(i):
        s = pretend.open(P["crackme"], stdin=((right_text() if i % 2 else "B" * 16) + "\n").encode())
        has(s.run(), "correct" if i % 2 else "wrong")
        return s.origin("stdin", to="compares")["rows"] is not None

    with ThreadPoolExecutor(4) as p:
        assert all(p.map(one, range(8)))


@test
def helpful_error_messages():
    s = pretend.open(P["crackme"], stdin=b"x\n")
    for a, words in [
        (["run", s.id, "nosuchfunction"], "nosuchfunction"),
        (["run", s.id, "--untill", "3"], "mean --until"),
        (["look", s.id, "rxx"], "rxx"),
        (["look", "s999", "regs"], "s999"),
        (["run", s.id, "--at", "main@999999999999"], "main"),
        (["origin", s.id, "nothing"], "nothing"),
        (["trace", s.id, "nowhere"], "nowhere"),
        (["opne", "x"], "open"),
        (["open", os.path.join(DIR, "missing")], "missing"),
    ]:
        t = tell(*a, ok=False)
        has(t, words)
        assert len(t) < 1500, f"{a}: {len(t)} characters"
        assert "panicked" not in t, t
    for o, words in [({"untill": 3}, "mean until"), ({"cond": "eax==1"}, "no option cond"), ({"hit": "many"}, "a number")]:
        try:
            raise AssertionError(s.run(**o))
        except pretend.Error as e:
            has(e, words)


RAW = os.path.join(ROOT, "tests", "raw")


def raw(code, **o):
    path = os.path.join(DIR, "code.bin")
    with open(path, "wb") as f:
        f.write(code)
    return pretend.open(path, raw=True, **o)


@test
def kernels_with_exception_handlers():
    """Runs small kernels that handle their own exceptions.

    tests/bare/door.py checks the values they record, this test only checks that they get there.
    """
    code = json.load(open(os.path.join(ROOT, "tests", "bare", "scripts", "code.json")))["handlers"]
    for name, arch in ("arm64", "arm64"), ("arm", "arm"), ("riscv64", "riscv64"), ("riscv32", "riscv32"), ("cortex-m", "cortexm"):
        path = os.path.join(DIR, "kernel." + arch)
        with open(path, "wb") as f:
            f.write(bytes.fromhex(code[name]["code"]).ljust(0x210000, b"\0"))
        s = pretend.open(path, arch=arch, base=0x100000)
        change = [f"vtor={code[name]['at']['table']:#x}"] if arch == "cortexm" else []
        end = s.run(until=hex(code[name]["at"]["wait"]), count=1000, set=change)
        has(end, "reached" if arch == "cortexm" else "0x500000")
        log = s.read(0x200000, 8)
        assert any(log), (name, log)
        n, reg = {"arm64": (0, "x21"), "arm": (0, "r9"), "cortexm": (15, "r5")}.get(arch, (7, "mcause"))
        s.run(at="start", until=hex(code[name]["at"]["wait"]), count=1000, set=[*change, "map:0x500000:0x1000"])
        t = s.run(set=f"interrupt={n}", count=60)
        assert s.value(reg) & 0xff == (7 if reg == "mcause" else 0x77), (name, t)


@test
def serial_port_rule():
    """The same program on every processor, with a rule that simulates its serial port."""
    for name in sorted(n for n in os.listdir(os.path.join(RAW, "bin")) if n.startswith("door.")):
        s = pretend.open(os.path.join(RAW, "bin", name), stdin=b"r41nb0wX\n")
        has(s.run(), "crashed", "0x1000000[05]", "device:0x10000000:0x1000")
        s.teach(open(os.path.join(RAW, "line.py")).read())
        has(s.run(at="start"), "returned 0x1 ", "password\\? wrong")
        has(s.origin("arg0", at="first mix"), "stdin byte 0")
        has(s.trace(), "  put\\(\"password\\? \"", "check\\(\"r41nb0wX\", 0x8", "mix\\(0x72, 0x0", "device write\\(0x10000000")
        has(s.trace("steps", at="check", lines=5), "check")
        v = s.at("start").each("input[7]", range(0x70, 0x7B)).show("output").run()
        assert [chr(x.tried) for x in v if "welcome" in x.state] == ["s"], v
        has(s.run(at="start", stdin=b"r41nb0ws\n"), "returned 0x37 ", "welcome")
        has(s.call("fib", 20), "= 0x1a6d")
        has(s.look("callers", "code", "stack", at="check"), "_start")
        has(s.run(at="start", until="fib", hit=20), "reached")
        has(s.look("callers"), "fib.*times")
        has(s.look("regs", at="now-50"), "0x")
        s.do("open", close=[s.id])


SVD = """<device><name>SMALL</name><size>32</size><peripherals>
<peripheral><name>USART2</name><baseAddress>0x40004400</baseAddress><addressBlock><offset>0</offset><size>0x400</size></addressBlock>
<registers><register><name>SR</name><addressOffset>0</addressOffset>
<fields><field><name>RXNE</name><bitOffset>5</bitOffset><bitWidth>1</bitWidth></field><field><name>TXE</name><bitRange>[7:7]</bitRange></field></fields></register>
<register><name>DR</name><addressOffset>4</addressOffset></register></registers></peripheral></peripherals></device>"""


@test
def firmware_with_named_registers():
    """A Cortex-M that echoes its serial port until `!`, with the names of an SVD file and the models of the module."""
    # movw/movt r1, #0x40004400; loop: ldr r0, [r1]; lsls r2, r0, #26; bpl loop; ldr r0, [r1, #4]; str
    # r0, [r1, #4]; cmp r0, #33; bne loop; bx lr
    program = bytes.fromhex("44f20041 c4f20001 0868 8206 fcd5 4868 4860 2128 f8d1 7047".replace(" ", ""))
    code, svd = os.path.join(DIR, "echo.bin"), os.path.join(DIR, "small.svd")
    with open(code, "wb") as f:
        f.write(program)
    with open(svd, "w") as f:
        f.write(SVD)
    open_ = lambda *more: re.match(r"(s\d+)", tell("open", code, "--arch", "cortex-m4", "--base", "0x8000000", "--stdin", "hey!no", *more)).group(1)
    s = open_("--svd", svd)
    has(tell("run", s), "^crashed", "The address is USART2.SR")
    text = tell("look", s, "code:0x8000000:10")
    has(text, "movt .*; 0x40004400 USART2", r"ldr +r0, \[r1\] +; USART2.SR", r"str +r0, .*; USART2.DR")
    has(tell("look", open_(), "code:0x8000000:10"), r"; \[0x40004404\]")
    rule = os.path.join(DIR, "uart.py")
    with open(rule, "w") as f:
        f.write("from pretend import Uart\nUart(0x40004400, data=4, status=0, received=0x20, free=0x80)\n")
    has(tell("teach", s, rule), "device 0x40004400.*USART2")
    has(tell("run", s, "--at", "start"), "^ended", 'printed +"hey!"')
    has(tell("calls", s), r"device read\(0x40004400, 4 bytes\) = 0xa0 .*USART2.SR \(RXNE=1 TXE=1\)", "device write.*USART2.DR")
    has(tell("run", s, "--at", "main@0", "--set", "map:0x40004c00:0x400"), "0x40004000 to 0x40004fff", "hides the rules .*uart at 0x40004400")
    has(tell("teach", s, rule), "NOT ASKED as long as memory is mapped at 0x40004000")
    has(tell("open", code, "--svd", svd, "--raw", ok=False), "--svd is for firmware")


@test
def floating_point_arguments():
    """Every processor passes them differently. tests/raw/floats.c records what it receives."""
    for name in sorted(n for n in os.listdir(os.path.join(RAW, "bin")) if n.startswith("floats.")):
        s = pretend.open(os.path.join(RAW, "bin", name))
        c = s.call("mix", 7, 1.5, "f32:-2.25", -9, "f64:300", "f32:0.1")
        got = s.look(*(f"{t}:got_{n}" for t, n in zip(("i32", "f64", "f32", "i32", "f64", "f32"), "abcdef")), at=c["at"])["values"]
        assert (got[0], got[1], got[2], got[3] & 0xffffffff, got[4], round(got[5], 6)) == (7, 1.5, -2.25, 0xfffffff7, 300, 0.1), (name, got)
        assert c["float"] == 1.5, (name, c)
        c = s.call("small", "f32:2.5", "f32:3.0", 5, at="now")
        assert s.look("f32:got_c", "f32:got_f", "i32:got_a", at=c["at"])["values"] == [2.5, 3, 5], name
        assert c["float"] == 3, (name, c)
        c = s.call("two", 0.5, -1e100, at="now")
        assert s.look("f64:got_b", "f64:got_e", at=c["at"])["values"] == [0.5, -1e100], name


@test
def consecutive_calls():
    """A call continues from the previous one, and finds a moment itself if nothing has run yet."""
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    put, get = ("SetLastError", "GetLastError") if WIN else ("srand", "rand")
    try:
        s.value(put)
        raise AssertionError("a function was found before anything has run")
    except pretend.Error as e:
        has(e, f"Nothing has run yet.*pretend run {s} first")
    has(tell("call", s.id, "no_such_function", ok=False), "neither a register" + ("" if WIN else ".* It ran up to main@.*pretend run s\\d+ first"))
    a = s.call(put, 77)
    has(a, f"called at main@.*, because {put} is not loaded at main@0", "The next call continues from there, --at now starts over")
    b, c = s.call(get), s.call(get)
    has(b, "kept as t2@.*, continues from t1@")
    has(s.call(get, "0..3"), "4 calls of", "continues from t3@")
    if WIN:
        assert b["ret"] == c["ret"] == 77, (b, c)
    else:
        assert b["ret"] != c["ret"], (b, c)
        assert s.at(a["at"]).call(get)["ret"] == b["ret"]
    assert s.call(get, at="now")["ret"] != b["ret"]
    assert s.look("moment")["at"] == "main@0"
    s.call(put, 77)
    end = s.run()
    has(end, "^ended")
    has(s.call(get), "because the program has ended")
    try:
        s.call("no_such_function", 1)
        raise AssertionError("a missing function was called")
    except pretend.Error as e:
        assert "Nothing has run" not in str(e) and "neither a register" in str(e), e
    f = s.call("ntdll!pow", 2.0, 10.0) if WIN else s.call("ldexp", 1.5, 4)
    assert f["float"] == (1024 if WIN else 24), f
    has(f, r"or (1024|24)\.0 in xmm0")
    s.teach("import math\ndef ldexp(x, n):\n    return math.ldexp(x, n)\ndef pow(x, y):\n    return math.pow(x, y)\n")
    name = "pow" if WIN else "ldexp"
    has(s.call("ntdll!pow" if WIN else "ldexp", 2.5, "3.0" if WIN else "0..20", same_as=name), "agree in all")


@test
def run_takes_place_first():
    """`run` also takes the place first in scripts, and a moment supports the same forms."""
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    m = s.at("start")
    a = s.run("main")
    has(a, "^reached")
    assert m.run("main")["at"] == s.run("main", at=m)["at"] == a["at"]
    end = s.run()
    assert s.run("start")["at"] == end["at"] == s.run(m)["at"]


@test
def floating_point_in_registers_and_memory():
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    s.run("main")
    m = s.at().set(**{"xmm3": 592.463, "f64:rsp-0x100": 32, "f32:rsp-0x80": 0.5, "xmm4": "f32:0.25"})
    has(m.look("xmm"), "xmm3 .*592.463", "xmm4 .*0.25")
    assert m.look("f64:rsp-0x100", "f32:rsp-0x80")["values"] == [32, 0.5]
    has(m.look("f32:rsp-0x80:2"), r"0\.5  ")
    assert m.value("xmm3") == struct.unpack("<Q", struct.pack("<d", 592.463))[0]


MOVES = {
    "x64": ("rep movsb", "cmp cl"), "arm64": ("stp x9, x10", "cmp w9, w10"), "arm": ("stm r0", "cmp r2, r3"), "riscv64": ("sd t0", "bne a4, a5"),
    "s390x": ("mvc 0", "crjlh"), "ppc": ("stmw r28", "cmplw r7, r6"), "mips": (r"sdc1 \$f0", r"bne \$v0, \$at"),
}


@test
def input_tracking_on_every_processor():
    """The same program reads, moves, changes and compares, with and without Linux support."""
    for name, (move, compare) in MOVES.items():
        def start(stdin):
            o = {} if name in ("s390x", "ppc", "mips") else {"os": "linux"}
            s = pretend.open(os.path.join(RAW, "bin", "follow." + name), stdin=stdin, **o)
            if not o:
                s.teach(open(os.path.join(RAW, "calls.py")).read())
            return s
        s = start(b"follow the bytes")
        has(s.run(), "ended", "good")
        has(s.trace(), "move\\(0x[0-9a-f]+, \"follow the bytes\"", "same\\(.*\\) = 0x10", "say\\(0x1")
        has(s.origin("x:arg1:16", at="first change"), move, "influenced by stdin bytes 0 to 15")
        has(s.origin("byte [arg1+1]", at="first change"), move, "from stdin byte 1", "influenced by stdin byte 1")
        t = str(s.origin("stdin", to="compares"))
        has(t, f"{compare}.*first 0x3c.* = 0x3c.*, last 0x38.* = 0x38.* 16 times   stdin bytes 0 to 15")
        assert "DECIDES" not in t, t
        if name in ("x64", "arm64", "arm", "ppc"):
            last = s.origin("stdin", to="compares")["rows"][-1]["last"]
            has(s.origin("flags", at=last + "+1"), compare + ".*the flags calculated from", "influenced by stdin byte 15")
        s = start(b"follow the Bytes")
        has(s.run(), "bad!")
        has(s.origin("stdin", to="compares"), f"{compare}.*, last 0x23.* ≠ 0x43.* 12 times")


@test
def origin_of_control_decisions():
    """The data an unpacker writes comes from one byte, the decision to write it from another."""
    ask = {
        "bits": ("bf6c616d706c61060421", {8: 0, 10: 0}),
        "table": ("00066c616d706c61010406020321", {3: 0, 8: 8}),
        "cases": ("066c616d706c6124064221618007", {8: 7, 12: 11}),
    }
    for bits in ("64", "32") if WIN else ("64",):
        prog = build("unpack", bits=bits)
        for how, (packed, want) in ask.items():
            s = pretend.open(prog, args=[how], stdin=bytes.fromhex(packed))
            has(s.run(), "lampla(la)?mp")
            out = re.search(r"(0x\w+) .*  6c 61 6d 70 6c 61 6c 61", str(s.look('find:"lampla"'))).group(1)
            for i, byte in want.items():
                has(s.origin(f"x:{out}+{i}:1"), f"ran because of stdin byte {byte}: ")


@test
def solve_password():
    """Every byte is checked separately, which does not need a solver."""
    s = pretend.open(P["crackme"], stdin=b"AAAA\n")
    if "check" not in str(s.look("names:check")).replace("no name with", ""):
        return "no symbols in this file"
    s.run()
    a = s.solve("puts", where="u32:arg0==0x72726f63")
    has(a, "FOUND", re.escape(right_text()), "run with it: it is there", "sure: exact")
    has(s.run(), "exit code 0", "correct")
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    s.run()
    a = s.solve("puts", where="u32:arg0==0x72726f63", set="input[3]")
    has(a, "NOTHING FOUND", "as it is now: exit code 1", "not inverted")
    assert a["found"] is False


def no_solver():
    s = pretend.open(P["locks"], args=["crc"], stdin=b"AAAAAAAA")
    s.run()
    a = str(s.solve("opened", set="input", time=5))
    if "none is installed" in a:
        has(a, "pip install z3-solver")
        return "z3 is not installed"


@test
def solve_locks():
    """Common kinds of checks, each with an input as long as the answer."""
    if why := no_solver():
        return why
    for name, line in [("crc", "AAAAAAAA"), ("digits", "0000000000"), ("chain", "AAAAAAAA"), ("text", "AAAAAAAAAAA"), ("memory", "AAAAAAAAAAAA"),
                       ("states", "AAAAAAAAA"), ("nested", "AAAAAA"), ("machine", "AAAAAA"), ("hex", "A" * 16), ("square", "A" * 9)]:
        s = pretend.open(P["locks"], args=[name], stdin=line.encode())
        has(s.run(), "closed")
        has(s.solve("opened", set="input"), "FOUND", "input = ", "sure: exact")
        has(s.run(), "open 1")
        s.do("open", close=[s.id])
    if WIN:
        # the comparison is a function of the system
        s = pretend.open(build("locks", "/MD", tag="-dynamic"), args=["text"], stdin=b"AAAAAAAAAAA")
        s.run()
        has(s.solve("opened", set="input"), "FOUND", 'input = "bw-tpe.upe5"', "sure: exact")
    s = pretend.open(P["locks"], args=["crc", "AAAA"])
    s.run()
    has(s.solve("opened"), "FOUND", 'args\\[1\\] = "crc"   as it was', "args\\[2\\] = ")
    has(s.run(), "open 1")
    s = pretend.open(P["serial"], args=["AAAA"])
    s.run()
    has(s.solve("registered"), "FOUND", "args\\[1\\] = ")
    has(s.run(), "registered: ")


@test
def solve_options():
    if why := no_solver():
        return why
    s = pretend.open(P["locks"], args=["nested"], stdin=b"AAAAAA")
    s.run()
    has(s.solve("opened", set="input[3]"), "NOTHING FOUND", "as it is now: exit code 1", "sure: exact")
    s = pretend.open(P["locks"], args=["rooms"], stdin=b"AAAA")
    s.run()
    path = os.path.join(DIR, "way.smt2")
    has(tell("solve", s.id, "opened", "--set", "input[0]", "--save", path), "saved")
    t = open(path).read()
    assert t.startswith("(set-option") and "(check-sat)" in t and "input_0" in t, t[:500]
    has(s.solve("alarm_on", set="input"), "FOUND", "input = ")
    has(s.run(), "alarm")
    a = s.solve("alarm_on", set=["input[0]={110..112}", "input[1]=0x74"])
    has(a, "FOUND", 'input = "[nop]t')
    w = pretend.open(P["locks"], args=["wide"], stdin=b"AAAA")
    w.run()
    has(w.solve("opened", where="arg0==0x60", set="input"), "FOUND", 'input = "..0', "sure: exact")
    has(w.solve("opened", where="arg0==7", set="input", time=1), "NOTHING FOUND", "sure: open")
    has(s.solve("opened", set="input[0]", avoid="alarm_on"), "NOTHING FOUND", "as it is now: it came to .*alarm_on", "sure: exact")
    for a, why in [((), "solve needs a place"), (("nowhere",), "nowhere"), (("opened", "--set", "foo"), "foo"), (("opened", "--set", "input[99]"), "a longer one")]:
        has(tell("solve", s.id, *a, ok=False), why)


@test
def solve_checksums():
    """Shifts, xor and lookups of letters are equations over bits, which do not need a solver."""
    for name, line in [("crc", "AAAAAAAA")] + ([] if WIN else [("seal", "b" * 20)]):
        s = pretend.open(P["locks"], args=[name], stdin=line.encode())
        s.run()
        has(s.solve("opened", set="input"), "FOUND", 'input = "', " 0 questions to z3")
        has(s.run(), "open 1")


@test
def solve_sequential_checks():
    """Checks in sequence, where a value found for an earlier one may have to change."""
    if why := no_solver():
        return why
    s = pretend.open(P["locks"], args=["rules"], stdin=b"1000 1000")
    s.run()
    has(s.solve("opened", set="input"), "FOUND", "sure: exact")
    has(s.run(), "open 1")


@test
def solve_selected_inputs():
    s = pretend.open(P["locks"], args=["crc", "-", "note.txt"], files={"note.txt": b"A" * 8 + b"\n" * 112})
    s.run()
    has(s.solve("opened", where="arg0==77", time=2), "NOTHING FOUND", "files stayed as they are: .*note.txt. To change one: --set 'file:.*note.txt'")
    a = str(s.solve("opened", set="file:note.txt"))
    has(a, "FOUND", r"note.txt with \d+ new bytes of 120 bytes", r"\[\d\.\..*, was \"AAA")
    has(s.run(), "open 1")
    a = str(s.solve("opened", set="file:note.txt"))
    has(a, "as it was", "it started from t1, the input that solve found before. To start from the original input: --at main@0")
    a = str(s.solve("opened", set="file:note.txt", at="main@0"))
    has(a, "FOUND", "new bytes of 120")
    assert "it started from" not in a, a
    s = pretend.open(P["locks"], args=["digits", "AAAAAAAAAA"])
    s.run()
    has(tell("solve", s.id, "opened", "--set", 'args[2]="{48..57}"', ok=False), "looks like a set", re.escape("--set 'args[2]={48..57}'"))
    has(s.solve("opened", set="args[2]={48..57}"), "FOUND", r'args\[2\] = "\d{10}"')
    s = pretend.open(P["crackme"], stdin=b"A" * 16 + b"\n")
    if "check" in str(s.look("names:check")).replace("no name with", ""):
        here = s.run(until="check")["at"]
        for what in ("x:arg0:16", "x:%s:16" % ("rcx" if WIN else "rdi")):
            has(s.solve("puts", where="u32:arg0==0x72726f63", set=what, at=here), "FOUND", re.escape(f'{what} = "{right_text()}"'))
            has(s.run(), "correct")


@test
def solve_on_every_processor():
    for name in sorted(os.listdir(os.path.join(RAW, "bin"))):
        kind, arch = name.split(".")
        if kind not in ("door", "follow"):
            continue
        o = {"os": "linux"} if kind == "follow" and arch not in ("s390x", "ppc", "mips") else {}
        s = pretend.open(os.path.join(RAW, "bin", name), stdin=b"AAAAAAAA\n" if kind == "door" else b"A" * 16, **o)
        if not o:
            s.teach(open(os.path.join(RAW, "line.py" if kind == "door" else "calls.py")).read())
        s.run()
        if kind == "door":
            has(s.solve("fib"), "FOUND", 'input = "r41nb0ws')
            has(s.look("output"), "welcome")
        else:
            has(s.solve("say", where="arg0==1"), "FOUND", 'input = "follow the bytes')
            has(s.run(), "good|with code 0|exit code 0")
        s.do("open", close=[s.id])


@test
def origin_of_registers():
    """Covers parts of registers, pairs, blocks and conditions that are not met."""
    for arch, code, asks in [
        # mov ebx, 0x11223344; mov ecx, 0x55; mov rax, rbx; mov ah, cl
        (64, "bb44332211b9550000004889d888cc90", {"rax": "mov ah,cl.*byte 1 of rax from cl", "ah": "ah from cl = 0x55", "al": "mov rax,rbx.*al from bl = 0x44"}),
        # mov ebx, 0x11223344; mov eax, 5; xor ecx, ecx; test ecx, ecx; cmovne eax, ebx
        (64, "bb44332211b80500000031c985c90f45c390", {"eax": "mov eax,5.*constant 0x5"}),
        # mov eax, 7; mov edx, 0; mov ebx, 1; div ebx
        (64, "b807000000ba00000000bb01000000f7f390", {"eax": "div ebx", "edx": "div ebx"}),
        # mov x1, #5; mov x2, #7; stp x1, x2, [sp, #-32]!; ldp x3, x4, [sp]; ldr q0, [sp]
        ("arm64", "a10080d2e20080d2e10bbea9e31340a9e003c03d1f2003d5", {
            "x4": "ldp.*x4 from 8 bytes.*\n.*stp.*from x2 = 0x7\n.*constant 0x7", "x:sp:16": "stp.*bytes 0 to 7 of 16 bytes.*from x1", "v0": "ldr q0"}),
        # mov r0, #7; mov r1, #5; cmp r1, #5; movne r0, r1; ldrne r0, [sp]; push {r0, r1}; pop {r2,
        # r3}
        ("arm", "0700a0e30510a0e3050051e30100a01100009d1503002de90c00bde800f020e3", {
            "r0": "constant 0x7", "r3": "pop.*\n.*push.*from r1 = 0x5\n.*constant 0x5"}),
        # lghi %r2, 5; lghi %r3, 7; stmg %r2, %r3, 64(%r15); mvc 80(16,%r15), 64(%r15); lg %r4,
        # 88(%r15); ic %r4, 71(%r15)
        ("s390x", "a7290005a7390007eb23f0400024d20ff050f040e340f05800044340f0470707", {
            "r4": "byte 0 of r4.*\n.*stmg.*from r2 = 0x5", "x:r15+88:8": "mvc.*\n.*stmg.*from r3 = 0x7"}),
        # mov 5, %o0; save %sp, -192, %sp; add %i0, 1, %l0; mov %i0, %l1; restore %l1, 0, %o1
        ("sparc64", "901020059de3bf40a0062001a210001893ec600001000000", {
            "o1": "restore.*from l1 = 0x5\n.*from i0 = 0x5\n.*save.*i0 from o0 = 0x5\n.*constant 0x5", "l1": "restore.*saved register.*\n.*save.*from l1 = 0x0"}),
        # li 30, 5; li 31, 7; stmw 30, -16(1); lmw 28, -16(1); mr 3, 29
        ("ppc", "3bc000053be00007bfc1fff0bb81fff07fa3eb7860000000", {"r3": "from r29.*\n.*lmw.*\n.*stmw.*from r31 = 0x7\n.*constant 0x7"}),
        # li $4, 5; sw $4, -16($29); lw $5, -16($29); movz $6, $4, $5; move $7, $5
        ("mips", "24040005afa4fff08fa5fff00085300a00a0382500000000", {"a2": "from the start", "a3": "from a1.*\n.*lw.*\n.*sw.*from a0 = 0x5\n.*constant 0x5"}),
    ]:
        code = bytes.fromhex(code)
        s = raw(code, os="none", **({"bits": 64} if arch == 64 else {"arch": arch}))
        nop = 1 if arch == 64 else 2 if arch == "s390x" else 4
        s.run(until=hex(0x10000 + len(code) - nop))
        for what, words in asks.items():
            has(s.origin(what), words)
    # mov x1, #3; mov x8, #172; svc #0 (getpid); mov x0, #0; svc #0
    s = raw(bytes.fromhex("610080d2881580d2010000d4000080d2010000d4"), arch="arm64", os="linux")
    s.run()
    has(s.origin("x0", at="main@3"), "getpid")
    has(s.origin("x0", at="main@5"), "main@4.*getpid")
    has(s.origin("x1", at="main@5"), "constant 0x3")


@test
def unknown_reads_are_reported():
    """The answer states that it does not know what CU12 of s390x reads.

    The program reads 16 bytes and converts them with this instruction.
    """
    s = raw(bytes.fromhex("a7190003a72900004130f040a74900100a0043703000b9040083a799001041a03020a7b90020b2a700a80707"), arch="s390x", stdin=b"follow the bytes")
    s.teach(open(os.path.join(RAW, "calls.py")).read())
    s.run()
    has(s.origin("x:r15+96:32", at="main@12"), "cu12", "sure: partial", "stdin bytes 0 to 15", "not seen: what cu12 .* used besides its operands")


@test
def raw_waits_for_interrupts():
    s = raw(bytes.fromhex("31c0c7062000107ca32200fbf443ebfc40cf"), arch="x16")
    has(s.run(), "^waiting", "an interrupt")
    s.run(set=["interrupt=8", "interrupt=8"])
    assert (s.value("ax"), s.value("bx")) == (2, 2)
    s.teach("from pretend import at\n@at(0x7c0c)\ndef more(m):\n    if m.bx < 5: m.interrupt(8)\n")
    has(s.run(set="interrupt=8"), "^waiting", "remark +interrupt 8 was delivered +\\d times")
    assert s.value("bx") == 5, s.value("bx")
    try:
        s.run(set="interrupt=9")
    except pretend.Error as e:
        has(e, "no handler for interrupt 9")
    else:
        raise AssertionError("interrupt 9 was accepted without a handler")


@test
def several_conditions_choose_one_target():
    """No address between the two targets of a jump is taken for a third one."""
    # mov edi, 3; mov esi, 2; call 30h; mov ebx, eax; xor edi, edi; call 30h; add ebx, eax; hlt
    code = bytes.fromhex("bf03000000be02000000e82100000089c331ffe81800000001c3f4").ljust(0x30, b"\xcc")
    # cmp edi, 0; lea rax, [8ch]; lea rcx, [53h]; cmove rcx, rax; cmp esi, 0; cmove rcx, rax; jmp rcx
    code += bytes.fromhex("83ff00488d0552000000488d0d12000000480f44c883fe00480f44c8ffe1").ljust(0x23, b"\xcc")
    # lea eax, [rdi+rsi]; ret; and at 8ch mov eax, 7; ret
    code += bytes.fromhex("8d0437c3").ljust(0x39, b"\xcc") + bytes.fromhex("b807000000c3")
    s = raw(code, arch="x64")
    s.run()
    t = str(s.lift("0x401030"))
    has(t, "same as the original in 2 calls", "return 7;", r"return a1 \+ a2;")
    assert "OPEN" not in t and "switch" not in t and "goto" not in t, t


@test
def functions_of_arm_become_text():
    # mov x0, 0; mov x8, 93; svc 0; nop; and add w0, w0, w1, lsl 2; ret
    s = raw(bytes.fromhex("000080d2a80b80d2010000d41f2003d50008010bc0035fd6"), arch="arm64", os="linux")
    has(s.lift("0x401010"), "not compared", "return ")
    has(s.lift("0x401010", show="ir"), "x0: ")
    try:
        s.clean(functions="0x401010")
    except pretend.Error as e:
        has(e, "64-bit ARM")
    else:
        raise AssertionError("clean wrote code for ARM")


@test
def raw_tricore_calls():
    s = raw(bytes.fromhex("823482456d0003000090" "0b5400200090"), arch="tricore")
    has(s.run(), "^ended", "returned 0x7")
    has(s.call("0x1000a", 30, 12), "0x2a")
    s.teach("""
from pretend import function

@function("0x1000a")
def add(m, a, b):
    return a * b
""")
    has(s.run(at="start"), "^ended", "returned 0xc")


@test
def raw_system_calls():
    s = raw(bytes.fromhex("9308000413051000970500009385850113065000730000009308d00573000000") + b"hello", arch="riscv64")
    has(s.run(), "system call 64", "\"hello\"", "waits")
    has(s.run(set={"answer": 5}), "system call 93", "a0 +0x5")
    s.teach("""
from pretend import syscall

@syscall("93")
def leave(m, code):
    m.exit(code)
""")
    has(s.run(), "^ended", "code 5")
    s.teach("from pretend import at\n\n@at(0x10008)\ndef look(m):\n    m.pause('a1 is', hex(m.a1))\n")
    has(s.run(at="start"), "^paused", "a1 is 0x0", "auipc")
    has(s.run(), "system call 64")


@test
def raw_ports_and_interrupts():
    # in al, 0x60; out 0x3f8, al; int 0x80; syscall; hlt
    s = raw(bytes.fromhex("e46066baf803eecd800f05f4"), os="none")
    has(s.run(), "in 0x60")
    has(s.run(set={"answer": 0x1E}), "out 0x3f8", "value +0x1e")
    has(s.run(set={"answer": 0}), "interrupt 0x80", "rax +0x1e")
    has(s.run(set={"answer": 7}), "system call 7")
    has(s.run(set={"answer": 8}), "^ended")
    s.teach("""
from pretend import port

@port(0x60)
def keys(m, at, size, value):
    m.keep["n"] = m.keep.get("n", 0) + 1
    return m.keep["n"]
""")
    for _ in range(2):
        has(s.run(at="start"), "out 0x3f8", "value +0x1\\b")


@test
def thread_races():
    for bits in ["64", "32"] if WIN else ["64"]:
        exe = build("races", *([] if WIN else ["-pthread"]), bits=bits)
        s = pretend.open(exe)
        has(s.run(), "650 600")
        has(s.trace("races"), "^0 races")
        for word, found in [("pay", "balance 20.*instead of.*refused"), ("use", "crashed.*instead of.*4 letters"), ("give", "ready without value.*instead of")]:
            s = pretend.open(exe, args=[word])
            s.run()
            t = s.trace("races")
            for order in range(1, 9):
                if re.search(found, str(t)):
                    break
                s.run(at="start", set=f"order={order}")
                t = s.trace("races")
            has(t, found)
            at, thread = re.search(r"--at (\S+) --set thread=(\d+)", str(t)).groups()
            has(s.run(at=at, set=f"thread={thread}"), {"pay": "balance 20", "use": "crashed", "give": "ready without value"}[word])
            if word == "pay":
                waits = str(s.look("threads", at=at))
                has(waits, r"thread \d+ .* waits for .*, from .*(races|main)")
                first = re.search(r"thread (\d+) .* waits for .*, from", waits).group(1)
                has(s.look("callers", thread=int(first), at=at), "races|main")
    has(tell("trace", s.id, "races", "--at", "end", ok=False), "races|thread")


@test
def thread_deadlocks():
    for bits in ["64", "32"] if WIN else ["64"]:
        exe = build("hangs", *([] if WIN else ["-pthread"]), bits=bits)
        for kind in ["mutex", "spin"] if not WIN else ["section", "srw", "mutex"] if bits == "64" else ["section"]:
            s = pretend.open(exe, args=["apart", kind])
            has(s.run(), 'printed "2')
            t = s.trace("locks")
            has(t, "^1 pair", "takes the first at .*\n +then the second", "takes the second at .*\n +then the first")
            if WIN:
                at, thread = re.search(r"--at (\S+) --set thread=(\d+)", str(t)).groups()
                has(s.run(at=at, set=f"thread={thread}"), "2 threads wait for each other")
            for how in ["gate", "same"] if kind != "spin" else []:
                s = pretend.open(exe, args=[how, kind])
                has(s.run(), 'printed "2')
                has(s.trace("locks"), "^0 pairs")
            if kind == "spin":
                continue
            s = pretend.open(exe, args=["cross", kind])
            r = s.run()
            has(r, "2 threads wait for each other", r"waits for the end of thread")
            rows = {w["thread"]: w for w in r["waits"] if w["lock"]}
            for w in rows.values():
                has(str(rows[w["holder"]]["holder"]), str(w["thread"]))
                has(s.look("callers", at=w["since"]), "take|hangs")
            has(s.trace("locks"), "this run hangs there")
            if kind != "mutex" or not WIN:
                s = pretend.open(exe, args=["self", kind])
                has(s.run(), "it has that lock itself" if kind != "section" else "2 threads wait for each other")


@test
def older_processor_model():
    # vpaddd ymm0, ymm0, ymm0; hlt
    code = bytes.fromhex("c5fdfec0f4")
    has(raw(code, arch="haswell", os="none").run(), "^ended")
    has(raw(code, arch="nehalem", os="none").run(), "^crashed", "nehalem does not have it", "vpaddd")


@test
def speed_of_the_processor_model():
    # rdtsc; shl rdx, 32; or rax, rdx; hlt
    def first(arch):
        s = raw(bytes.fromhex("0f3148c1e2204809d0f4"), arch=arch, os="none")
        has(s.run(), "^ended")
        return s.value("rax")

    usual = first("x64")
    for arch, mhz in ("nehalem", 3067), ("epyc", 2200):
        assert abs(first(arch) * 3000 - usual * mhz) <= 3000, arch


@test
def processor_model_with_wide_registers():
    # mov eax, 7; vpbroadcastd zmm17, eax; vpaddd zmm17, zmm17, zmm17; vpcmpeqd k1, zmm17, zmm17; hlt
    code = bytes.fromhex("b807000000 62e27d487cc8 62a17540fec9 62b1754076c9 f4")
    has(raw(code, arch="x64", os="none").run(), "^crashed", "--arch alderlake-avx512", "vpbroadcastd")
    s = raw(code, arch="alderlake-avx512", os="none")
    has(s.run(), "^ended")
    assert (s.value("zmm17.u32.15"), s.value("k1")) == (14, 0xFFFF)
    has(s.look("xmm"), r"xmm17 .* \| .* \| ", r"k1 +0xffff")
    m = s.at("start").set(k1=5, zmm18="hex:" + bytes(range(64)).hex())
    assert (m.value("zmm18.u8.63"), m.value("k1")) == (63, 5)


@test
def program_with_wide_registers():
    exe = build("wide", *([] if WIN else ["-lm"]))
    has(pretend.open(exe).run(), "^ended", "exit code 2", "no AVX-512")
    has(pretend.open(exe, args=["use"]).run(), "^crashed", "--arch alderlake-avx512")
    r = pretend.open(exe, arch="alderlake-avx512").run()
    has(r, "^ended", "exit code 0", "gathered: same", "parts a0", "after the handler: same")
    assert "DIFFERENT" not in str(r), r


@test
def firmware_with_vector_table():
    """A small ARM firmware prints a word on its serial port."""
    code = bytes.fromhex("054806490a78002a03d002600131f9e700bf00bf30bffee7")
    words = struct.pack("<II", 0x40013804, 0x08000070)
    table = struct.pack("<II", 0x20002000, 0x08000041).ljust(0x40, b"\0")
    image = (table + code + words).ljust(0x70, b"\0") + b"hello\0"
    s = raw(image, arch="cortexm")
    has(s.run(), "could not write at 0x40013804", "device:0x40013000")
    s.teach("from pretend import device\n@device(0x40013000)\ndef uart(m, at, size, value=None):\n    m.output(bytes([value]))\n")
    has(s.run(at="start"), 'printed "hello"')
    try:
        raw(image, arch="cortexm", args=["0x08000000"])
    except pretend.Error as e:
        has(e, "no arguments", "--base")
    else:
        raise AssertionError("a stray argument was accepted")


@test
def cortex_m_clock_and_interrupts():
    """tests/raw/clock.c records the order of events.

    The processor simulates SysTick, the interrupt controller and the priorities itself, but a rule
    of the user takes precedence.
    """
    path = os.path.join(RAW, "bin", "clock.cortexm")
    line = "from pretend import device\n@device(0x40000000, 4)\ndef line(m, at, size, value=None):\n    m.output(bytes([value]))\n"
    s = pretend.open(path)
    s.teach(line)
    end = s.run()
    has(end, "only for its own clock", 'printed "same 1 slept 5000 a5\\[5\\]bc5de7f 42 36 done')
    n = s.run(at="start", count=77_777)["count"]
    while n < end["count"]:
        n = s.run(count=min(77_777, end["count"] - n))["count"]
    for what in "regs", "u32:ticks", "u32:slow":
        assert str(s.look(what)).split("\n")[1:] == str(s.look(what, at=end["at"])).split("\n")[1:], what
    has(s.trace("tick", at="start", lines=3), "tick\\(")
    has(s.run(at="start", set="interrupt=19", count=1000), "interrupt 19 is pending, but the program has not enabled it")
    s = pretend.open(path)
    s.teach(line + "@device(0xe000e010, 16)\ndef clock(m, at, size, value=None):\n    if value is None: return 0\n")
    has(s.run(), "nothing can go on", "waits for an interrupt", "same 0")
    has(s.run(set="interrupt=15"), "interrupt 15 was delivered", "nothing can go on")


@test
def stop_in_hot_function():
    s = pretend.open(build("busy"))
    s.run(until="add", hit=2_500_000)
    has(s.value("arg0"), "^2500000$")
    there = str(s.at()).split("@")[1]
    has(s.run(), "total ")
    for how in [dict(hit=2_500_000), dict(when="arg0 == 2500000"), dict(when="arg1 == 0", hit=1_250_000)]:
        s.run(at="start", until="add", **how)
        assert str(s.at()).split("@")[1] == there, how
    has(s.run(at="start", until="add", when="arg0 == 0"), "NEVER REACHED")
    # a moment is the end of a run, and only what was looked for up to there is missing
    has(s.run(at="start", until="main@20", when="1 == 2"), "^NEVER REACHED: when 1 == 2 ", "the requested count", r"main@20\n")
    try:
        s.run("main@20", when="1 == 2")
        raise AssertionError("a moment that could be the start or the end was accepted")
    except pretend.Error as e:
        has(e, 'at="main@20" or until="main@20"')
    has(s.trace("add", when="arg0 > 2999997", show="arg0"), "reached 3 times")
    s = pretend.open(build("busy"))
    s.teach('from pretend import at\n@at("add", when="arg0 == 3000")\ndef here(m): m.pause("three thousand")\n')
    has(s.run(until="add", hit=2_500_000), "three thousand")


@test
def raw_boot_sector():
    # mov ah, 0xe; mov al, 'A'; int 0x10; mov ax, 0x1234; cli; hlt
    s = raw(bytes.fromhex("b40eb041cd10b83412faf4"), arch="x16")
    has(s.run(), "interrupt 0x10", "0x7c04", "0xe41")
    has(s.run(set={"answer": 0}), "^ended")
    has(s.look("regs"), "eax 0x1234")


@test
def dotnet_methods_by_name():
    if not WIN:
        return "Windows only"
    import hidden

    if not os.path.exists(hidden.CSC):
        return "no .NET compiler"
    for bits, platform in ((64, "x64"), (32, "x86")):
        out = os.path.join(DIR, f"hidden{bits}.exe")
        hidden.build(out, platform)

        def begin(*a):
            return re.match(r"(s\d+)", tell("open", *a)).group(1)

        s = begin(out, "--", "wrong")
        has(tell("run", s), "closed", "exit code 3", "library +part.dll was loaded from memory")
        for part in ("Lock.", "Part.*", "*.Check", "*"):
            has(tell("look", s, "names:" + part), "Part.Lock.Check", "only in memory")
        t = tell("trace", s, "Shop.Start.Main", "--depth", "1")
        has(t, r"Unlock\(", r"Mix\(", r'buffer="closed')
        assert "NtOpenKey" not in t and "wldp.dll" not in t, t
        has(tell("trace", s, "Lock.Check"), r'Part.Lock.Check\("wrong"\) = false')
        has(tell("trace", s, "Mix"), r'Shop.Start.Mix\("lamp", -3, ' if bits == 64 else "Shop.Start.Mix")
        has(tell("look", s, "il:Lock.Check"), "ldarg.0", "Part.Lock.Turn", "compiled at")
        has(tell("look", s, "il:Unused"), "never compiled on its own", "mul")
        has(tell("look", s, "Shop.Start.Unused", ok=False), "never compiled on its own")
        f = os.path.join(DIR, f"net{bits}.pretend")
        tell("note", s, "--save", f)
        tell("open", "--close", s)
        s = begin(f)
        has(tell("trace", s, "Lock.Check"), r'Part.Lock.Check\("wrong"\) = false')
        s = begin(out, "--", "ouct2")
        has(tell("run", s, "--until", "Part.Lock.Check"), "Part.Lock.Check")
        has(tell("look", s, "args"), '"ouct2"')
        has(tell("run", s), "open", "exit code 0")
        has(tell("run", s, "--at", "start", "--count", "+1000"), "reached")
        has(tell("run", s, "--set", "stdin=x", "--until", "first Lock.Check"), "^reached.*Part.Lock.Check", "new branch t1")
        has(tell("run", s, "--at", "main@1,000", "--set", "stdin=x", "--until", "first Main+0x10", ok=False), "error")
        assert "t2" not in tell("look", s, "branches")


@test
def window_input():
    if not WIN:
        return "Windows only"
    out = os.path.join(DIR, "keycheck.exe").replace("\\", "/")
    src = os.path.join(ROOT, "tests", "windows", "keycheck.c").replace("\\", "/")
    for bits in ("64", "32"):
        subprocess.run([r"C:\Program Files\Git\bin\bash.exe", "tools/cl.sh", bits, out, src, "user32.lib"], check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
        s = re.match(r"(s\d+)", tell("open", out)).group(1)
        t = tell("run", s)
        has(t, "waiting +for a person", 'Who are you\\?".*in front.*dialog function .*keycheck', "200 File/About", r"201 File/Save \(disabled\)", '101 Edit "nobody"', "hides what is typed", r'1: "green" +\(chosen\)')
        first = re.search(r"main@[\d,]+", t).group(0)
        t = tell("try", s, "--at", first, "--set", 'type:102={"a","PD-1234!","x"}', "--set", "click:Check")
        has(t, r'"PD-1234!" +window "Check": "Right."', r'"a" +window "Check": "Wrong key."')
        tell("run", s, "--set", 'type:102="PD-1234!"', "--set", "click:Check")
        has(tell("origin", s, "typed"), r'strcmp\("PD-1234!", "PD-1234!"\) .*typed characters 0 to 7')
        tell("run", s, "--at", first, "--count", "+0")
        t = tell("run", s, "--set", 'type:101="Ada"', "--set", 'choose:105="large"', "--set", "menu:File/About")
        has(t, '"About"', '"A key check."', "belongs to")
        has(tell("run", s, "--set", "click:Check", ok=False), "blocked by the window")
        has(tell("run", s, "--set", "click:Nobody", ok=False), 'There are: .*2 Button "OK"')
        has(tell("run", s, "--set", "key:Enter", "--set", "add:102=7", "--set", "click:103", "--set", "key:Enter"), '"Wrong key."')
        has(tell("calls", s, "--filter", "person"), 'types "7" into 102 Edit', "after the existing text")
        f = os.path.join(DIR, "keycheck.pretend")
        tell("note", s, "--save", f)
        tell("open", "--close", s)
        s = re.match(r"(s\d+)", tell("open", f)).group(1)
        has(tell("run", s, "--set", "click:OK", "--set", "close:"), "exit code 0", "name 'Ada' key '7' marks 1 0 chosen 1 1")


def points(png):
    """The rows of a PNG file with 8-bit colors, three bytes per pixel."""
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    at, data, size = 8, b"", None
    while at < len(png):
        n, kind = struct.unpack(">I4s", png[at : at + 8])
        body = png[at + 8 : at + 8 + n]
        assert zlib.crc32(kind + body) == struct.unpack(">I", png[at + 8 + n : at + 12 + n])[0]
        if kind == b"IHDR":
            size = struct.unpack(">IIBBBBB", body)
        if kind == b"IDAT":
            data += body
        at += 12 + n
    x, y, depth, colours = size[:4]
    assert (depth, colours) == (8, 2)
    raw, rows, last = zlib.decompress(data), [], bytes(x * 3)
    for i in range(y):
        how, line = raw[i * (x * 3 + 1)], bytearray(raw[i * (x * 3 + 1) + 1 : (i + 1) * (x * 3 + 1)])
        assert how in (0, 1, 2)
        for k in range(len(line)):
            line[k] = (line[k] + (0, line[k - 3] if k > 2 else 0, last[k])[how]) & 255
        rows.append(last := bytes(line))
    return rows


@test
def window_pictures():
    if not WIN:
        return "Windows only"
    out = os.path.join(DIR, "seen.exe").replace("\\", "/")
    src = os.path.join(ROOT, "tests", "windows", "keycheck.c").replace("\\", "/")
    subprocess.run([r"C:\Program Files\Git\bin\bash.exe", "tools/cl.sh", "64", out, src, "user32.lib"], check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
    s = re.match(r"(s\d+)", tell("open", out)).group(1)
    has(tell("look", s, "picture", "--at", "start", ok=False), "nothing can be seen")
    first = re.search(r"main@[\d,]+", tell("run", s)).group(0)
    t = tell("look", s, "picture")
    x, y = map(int, re.search(r"(\d+) by (\d+) pixels", t).groups())
    with open(re.search(r"saved .* to (.*\.png)", t).group(1), "rb") as f:
        png = f.read()
    rows = points(png)
    assert (len(rows[0]) // 3, len(rows)) == (x, y)
    assert len({r[i : i + 3] for r in rows for i in range(0, x * 3, 3)}) > 8
    p = pretend.session(s)
    assert p.picture() == png and p.picture("Who are you?") == png
    d = json.loads(tell("look", s, 'picture:"Who are you?"', "--json"))
    assert d["values"][0]["size"] == [x, y] and os.path.exists(d["path"])
    def mark():
        def all_of(v):
            for e in v if isinstance(v, list) else [v]:
                yield e
                yield from all_of(e["children"])
        return next(e for e in all_of(json.loads(tell("look", s, "windows", "--json"))["values"][0]) if e["id"] == 103)
    r, (left, top) = mark()["rect"], d["values"][0]["at"]
    at = f"{r[0] - left + 7},{(r[1] + r[3]) // 2 - top}"
    assert mark()["checked"] == "no"
    tell("run", s, "--set", f"click:{at}")
    assert mark()["checked"] == "yes" and p.picture() != png
    tell("run", s, "--set", f'click:"Who are you?"@{at}')
    assert mark()["checked"] == "no"
    assert p.picture(at=first) == png
    has(tell("look", s, "picture:console", ok=False), "nothing is written on the screen of the console")
    out = os.path.join(DIR, "cells.exe").replace("\\", "/")
    src = os.path.join(ROOT, "tests", "windows", "screen.c").replace("\\", "/")
    subprocess.run([r"C:\Program Files\Git\bin\bash.exe", "tools/cl.sh", "64", out, src, "user32.lib"], check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
    c = re.match(r"(s\d+)", tell("run", out)).group(1)
    has(tell("look", c, "picture:console"), "picture of the console, [1-9]\\d+ by [1-9]\\d+ pixels")
    m = Mcp()
    m.ask("initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name": "t", "version": "1"})
    c = m.ask("tools/call", name="look", arguments={"session": s, "what": ["picture"], "at": first})["result"]["content"]
    assert [i["type"] for i in c] == ["text", "image"] and c[1]["mimeType"] == "image/png" and base64.b64decode(c[1]["data"]) == png
    m.end()


@test
def dotnet_form():
    if not WIN:
        return "Windows only"
    import hidden

    if not os.path.exists(hidden.CSC):
        return "no .NET compiler"
    src = os.path.join(ROOT, "tests", "programs", "shop.cs")
    for platform in ("x64", "x86"):
        out = os.path.join(DIR, f"shop-{platform}.exe")
        subprocess.run([hidden.CSC, "-nologo", f"-platform:{platform}", f"-out:{out}", src], check=True, stdout=subprocess.DEVNULL)
        s = re.match(r"(s\d+)", tell("open", out)).group(1)
        t = tell("run", s)
        has(t, "waiting +for a person", '"Shop".*in front', r'0: "apple" +\(chosen\)', 'drawn: "File"')
        name, count = re.findall(r'(\d+) EDIT ""', t)
        kind = re.search(r'(\d+) COMBOBOX "apple"', t).group(1)
        t = tell("run", s, "--set", f'type:{name}="Ann"', f'type:{count}="3"', f'choose:{kind}="pear"', "click:Gift", "click:Add")
        has(t, r'0: "3 x pear for Ann: 4.25"', 'STATIC "4.25"')
        has(tell("run", s, "--set", "menu:File/About", ok=False), "drawn by the program itself: click:File")
        has(tell("run", s, "--set", "click:File"), 'drawn: "About"', 'drawn: "Exit"', "timers wake it repeatedly")
        has(tell("run", s, "--set", "click:About"), '"About"', 'Static "Shop 1.0"')
        has(tell("run", s, "--set", "click:OK", f'type:{count}="no"', "click:Add"), 'Static "How many\\?"')
        has(tell("look", s, "repeats"), "all is the same")
        has(tell("run", s, "--set", "click:OK", "click:File", "click:Exit"), "exit code 0", "closing UserClosing")


@test
def window_that_never_draws():
    if not WIN:
        return "Windows only"
    for bits in ("64", "32"):
        t = tell("run", build("undrawn", bits=bits))
        has(t, "waiting +for a person", '1 Button "OK"', "repeatedly told to draw its window, but never reports that it has")
        s = re.search(r"pretend run (s\d+) waits longer", t).group(1)
        has(tell("run", s, "--set", "click:OK"), "exit code 5")


@test
def fault_in_nested_call():
    s = pretend.open(P["fault"], files={"note.txt": b"bad"})
    t = s.run()
    has(t, "^crashed", "the note says bad", r"with .*\[0x514\]=nothing there", "called from .*(middle|fault)")
    at = re.search(r"regs --at (main@[\d,]+)", str(t)).group(1)
    has(s.look("code:pc:1", at=at), "nothing there")
    has(s.calls(kind="fault"), "0x514")
    has(s.run(at="start", files={"note.txt": b"good"}), "the note says good", "exit code 0")


@test
def look_with_invalid_item():
    s = pretend.open(P["crackme"], stdin=b"x\n")
    s.run(until="main")
    t = tell("look", s.id, "rsp, nosuchthing, code:main:2, main..main, args")
    has(t, r"nosuchthing +error: ", r"main\.\.main +error|main..main", "rsp ", "main")
    has(tell("look", s.id, "arg(0), arg1"), r"arg\(0\) ", "arg1 ")
    s.run(set=["eax=5"])
    has(s.calls(kind="yours"), "by hand")
    assert len(tell("look", s.id, "code:main..main+0x20").splitlines()) > 3


@test
def network_traffic():
    s = pretend.open(P["listen"])
    s.run()
    has(s.look("net"), "4444")
    has(s.run(set=['call:4444="login nobody\\n"']), '"no"')
    has(s.look("net"), "login nobody", r'no\\n"', "4444")


@test
def slider_and_function_calls():
    if not WIN:
        return "Windows only"
    for bits in ("64", "32"):
        s = re.match(r"(s\d+)", tell("open", build("panel", bits=bits))).group(1)
        t = tell("run", s)
        has(t, "stands at 0, from 0 to 12", "choose:7=12", "click:OK")
        has(tell("run", s, "--set", "choose:7=40", ok=False), "from 0 to 12")
        has(tell("run", s, "--set", "choose:8=4", ok=False), "error")
        has(tell("run", s, "--set", "choose:7=9"), "stands at 9")
        has(tell("call", s, "user32!GetSystemMetrics", "0"), "= 0x780")
        has(tell("call", s, "kernel32!lstrlenA", '"hello there"'), "= 0xb")
        has(tell("look", s, "callers"), "main|panel|kernel32")
        has(tell("run", s, "--set", "click:OK"), "wind 18", "exit code 0")


@test
def task_dialog():
    """A task dialog draws its texts itself, into a picture that it copies to the window."""
    if not WIN:
        return "Windows only"
    f = os.path.join(os.environ["PRETEND_SYSROOT"], "Windows", "System32", "mdsched.exe")
    if not os.path.exists(f):
        return "mdsched.exe is not in the sysroot"
    s = re.match(r"(s\d+)", tell("open", f, "--path", r"C:\Windows\System32\mdsched.exe")).group(1)
    has(tell("run", s), 'drawn: "Check your computer for memory problems"', 'Button "Check for problems the next time')


class Mcp:
    def __init__(self, *a, cwd=DIR, home=None):
        env = {**os.environ, **({"PRETEND_HOME": home} if home else {})}
        err = subprocess.DEVNULL if home else None
        self.p = subprocess.Popen([PROGRAM, "mcp", *a], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, text=True, encoding="utf-8", cwd=cwd, env=env)
        self.n = 0

    def send(self, method, **k):
        self.n += 1
        note = {} if method.startswith("notifications/") else {"id": self.n}
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", **note, "method": method, "params": k}) + "\n")
        self.p.stdin.flush()
        return self.n

    def read(self):
        return json.loads(self.p.stdout.readline())

    def ask(self, method, **k):
        n, a = self.send(method, **k), self.read()
        assert a["id"] == n, a
        return a

    def call(self, name, **a):
        r = self.ask("tools/call", name=name, arguments=a)
        return (r["result"]["content"][0]["text"], r["result"].get("isError", False)) if "result" in r else (json.dumps(r["error"]), True)

    def end(self):
        self.p.stdin.close()
        assert self.p.wait(10) == 0


@test
def mcp_protocol():
    m = Mcp()
    r = m.ask("initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name": "t", "version": "1"})
    assert r["result"]["protocolVersion"] == "2025-06-18" and len(r["result"]["instructions"]) > 100
    tools = m.ask("tools/list")["result"]["tools"]
    assert sorted(t["name"] for t in tools) == ["call", "calls", "clean", "guide", "lift", "look", "name", "note", "open", "origin", "run", "save", "script", "solve", "teach", "trace", "try"]
    assert len(json.dumps(tools)) < 30_000, len(json.dumps(tools))
    t, bad = m.call("open", file=P["crackme"], stdin=right_text() + "\n")
    assert not bad, t
    s = re.match(r"(s\d+)", t).group(1)
    t, bad = m.call("run", session=s)
    has(t, "correct", "exact")
    t, bad = m.call("run", sesion=s)
    assert bad, t
    has(t, "mean session")
    has(m.call("opne")[0], "mean open")
    m.end()


@test
def mcp_access_restrictions():
    """Access is limited to the start folder and to new files.

    Python has to be enabled with an option.
    """
    work = os.path.join(DIR, "work")
    os.makedirs(work, exist_ok=True)
    name = shutil.copy(P["crackme"], work)
    m = Mcp(cwd=work)

    def refused(words, tool, **a):
        t, bad = m.call(tool, **a)
        assert bad, t
        has(t, words)

    t, bad = m.call("open", file=os.path.basename(name), stdin="x\n")
    assert not bad, t
    s = re.match(r"(s\d+)", t).group(1)
    m.call("run", session=s)
    t, bad = m.call("save", session=s, what="output", file="out.txt")
    assert not bad and b"wrong" in open(os.path.join(work, "out.txt"), "rb").read(), t
    refused("exists already.*out-2.txt", "save", session=s, what="output", file="out.txt")
    refused("tool save does", "look", session=s, what=["output"], save="new.txt")
    refused("begin with a dot", "save", session=s, what="output", file=".profile")
    for f in (P["listen"], "../" + os.path.basename(P["listen"]), "../missing"):
        refused("outside of the folders", "open", file=f)
        refused("outside of the folders", "open", file=name, files=["a=" + f])
        refused("outside of the folders", "open", file=name, stdin="@" + f)
        refused("outside of the folders", "save", session=s, what="session", file=f)
    for tool, a in (("script", {"source": "print(1)"}), ("teach", {"source": "x = 1"}), ("teach", {"file": "x.py"})):
        refused("--python", tool, session=s, **a)
    refused("--python", "open", file=name, trust=True)
    refused("takes a path", "teach", session=s, file=False)
    refused("tool save does", "look", session=s, what=["output"], save=False)
    m.end()
    m = Mcp("--allow", DIR, "--python", cwd=work)
    t, bad = m.call("open", file=P["listen"])
    assert not bad, t
    has(m.call("script", session=s, source="print(6 * 7)")[0], "42")
    m.end()


@test
def mcp_does_not_repeat_runs():
    """A run is not sent again if the engine exits in the middle of it."""
    import socket
    import threading

    home = tempfile.mkdtemp(prefix="h-", dir=DIR)
    seen = []
    if WIN:
        door = socket.create_server(("127.0.0.1", 0))
        with open(os.path.join(home, "address"), "w") as f:
            f.write(f"tcp:127.0.0.1:{door.getsockname()[1]}:key")
    else:
        door = socket.socket(socket.AF_UNIX)
        door.bind(os.path.join(home, "socket"))
        door.listen()

    def one(c):
        with c, c.makefile("rw", encoding="utf-8", newline="\n") as f:
            for line in f:
                cmd = json.loads(line).get("cmd")
                seen.append(cmd)
                if cmd == "run":
                    return
                if cmd:
                    f.write(json.dumps({"ok": True, "text": "fine\n", "data": {"sessions": 1}}) + "\n")
                    f.flush()
                if cmd == "calls":
                    return

    def serve():
        while True:
            try:
                c = door.accept()[0]
            except OSError:
                return
            threading.Thread(target=one, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    m = Mcp(home=home)
    assert m.call("look", session="s1") == ("fine\n", False)
    t, bad = m.call("run", session="s1")
    assert bad and seen.count("run") == 1, (t, seen)
    has(t, "did not answer", "not sent again")
    m.call("calls", session="s1")
    time.sleep(0.2)
    assert m.call("trace", session="s1") == ("fine\n", False) and seen.count("trace") == 1, seen
    m.end()
    door.close()


@test
def mcp_parallel_calls_and_cancellation():
    m = Mcp()
    s = re.match(r"(s\d+)", m.call("open", file=P["listen"])[0]).group(1)
    ids = {m.send("tools/call", name="look", arguments={"session": s, "what": ["regs"]}) for _ in range(100)}
    for _ in range(100):
        a = m.read()
        ids.remove(a["id"])
        assert not a["result"]["isError"], a
    with open(os.path.join(DIR, "round.bin"), "wb") as f:
        f.write(bytes.fromhex("48ffc0ebfb"))
    s = re.match(r"(s\d+)", m.call("open", file="round.bin", raw=True, bits=64)[0]).group(1)
    n = m.send("tools/call", name="run", arguments={"session": s, "count": "1000000000000000", "time": 100})
    time.sleep(0.5)
    b = time.time()
    m.send("notifications/cancelled", requestId=n)
    t, bad = m.call("look", session=s, what=["regs"])
    assert not bad and time.time() - b < 5, t
    m.end()


@test
def automatically_included_files():
    """Covers files from the folder of a program: libraries it imports or names in a string."""
    d = os.path.join(DIR, "along")
    os.makedirs(os.path.join(d, "bin"))
    at = lambda *n: os.path.join(d, *n)  # noqa: E731

    def write(n, t):
        with open(at(*n.split("/")), "w") as f:
            f.write(t)

    if WIN:
        bash = r"C:\Program Files\Git\bin\bash.exe"

        def make(out, src, *more, bits="64"):
            write("bin/x.c", src)
            p = [at("bin", x).replace("\\", "/") for x in (out, "x.c")]
            subprocess.run([bash, "tools/cl.sh", bits, *p, *more], check=True, stdout=subprocess.DEVNULL, cwd=ROOT)

        lib = "/LD"
        make("deep.dll", "__declspec(dllexport) int deep(void) { return 40; }", lib)
        dl = at("bin", "deep.lib").replace("\\", "/")
        make("need.dll", "__declspec(dllimport) int deep(void); __declspec(dllexport) int need(void) { return deep() + 2; }", lib, dl)
        make("plug.dll", "__declspec(dllexport) int plug(void) { return 1; }", lib)
        make("other.dll", "__declspec(dllexport) int other(void) { return 1; }", lib, bits="32")
        make("quiet.dll", "__declspec(dllexport) int quiet(void) { return 1; }", lib)
        text = 'const char *t[] = {"plug.dll", "other.dll", "false.dll", "letter.txt", "myquiet.dll", "main.dll"};'
        write("bin/x.cs", "class A { static void Main() {} }")
        import hidden

        subprocess.run([hidden.CSC, "/nologo", "/out:" + at("bin", "main.dll"), at("bin", "x.cs")], check=True)
        make("prog.exe", '#include <stdio.h>\n__declspec(dllimport) int need(void); ' + text + ' int main(int n, char **v) { printf("%d %s", need(), t[n]); return 0; }', at("bin", "need.lib").replace("\\", "/"))
        write("bin/false.dll", "MZ and no library")
        write("bin/prog.exe.config", "<configuration/>")
        want = {"need.dll", "deep.dll", "plug.dll", "prog.exe.config", "main.dll"}
        prog = at("bin", "prog.exe")
    else:
        os.makedirs(at("lib"))

        def make(out, src, *more):
            write("x.c", src)
            subprocess.run(["gcc", "-o", at(*out.split("/")), at("x.c"), *more], check=True)

        make("lib/libdeep.so.1.2", "int deep(void) { return 40; }", "-shared", "-Wl,-soname,libdeep.so.1")
        os.symlink("libdeep.so.1.2", at("lib", "libdeep.so.1"))
        make("lib/libneed.so", "int deep(void); int need(void) { return deep() + 2; }", "-shared", at("lib", "libdeep.so.1.2"), "-Wl,-soname,libneed.so", "-Wl,-rpath,$ORIGIN")
        make("lib/libplug.so", "int plug(void) { return 1; }", "-shared")
        make("lib/libquiet.so", "int quiet(void) { return 1; }", "-shared")
        text = 'const char *t[] = {"libplug.so", "libfalse.so", "letter.txt", "libmylibquiet.so"};'
        make("bin/prog", '#include <stdio.h>\nint need(void); ' + text + ' int main(int n, char **v) { printf("%d %s", need(), t[n]); return 0; }', at("lib", "libneed.so"), "-Wl,-rpath,$ORIGIN/../lib", "-Wl,--allow-shlib-undefined")
        write("lib/libfalse.so", "no library")
        want = {"../lib/libneed.so", "../lib/libdeep.so.1", "../lib/libplug.so"}
        prog = at("bin", "prog")
    write("bin/letter.txt", "private")
    t = tell("run", prog)
    has(t, "added from its folder: ", "42 ", "exit code 0")
    came = set(re.search(r"added from its folder: (.*)", t).group(1).strip().split(", "))
    assert came == want, (came, want)
    has(tell("open", prog, "--", "letter.txt"), "added from its folder: letter.txt")
    if not WIN:
        for f in ("fw/odd", "fw/lib", "fw/sbin"):
            os.makedirs(at(*f.split("/")))
        make("fw/sbin/tool", '#include <stdio.h>\nint main(void) { puts("tool"); return 0; }', "-Wl,--dynamic-linker=/odd/ld.so")
        libs = re.findall(r"(/\S+/(libc\.so\.6|ld-linux\S+))", subprocess.run(["ldd", at("fw", "sbin", "tool")], capture_output=True, text=True).stdout)
        libs = libs or re.findall(r"(/\S+/(libc\.so\.6|ld-linux\S+))", subprocess.run(["ldd", prog], capture_output=True, text=True).stdout)
        for full, name in libs:
            shutil.copy(full, at("fw", "lib", name) if name == "libc.so.6" else at("fw", "odd", "ld.so"))
        shutil.copy(at("fw", "sbin", "tool"), at("tool"))
        for f, seen in (("fw/sbin/tool", "fw"), ("tool", "fw")):
            has(tell("run", at(*f.split("/"))), rf"added from \S+{seen} .*: /odd/ld.so, /lib/libc.so.6", '"tool')


@test
def large_folders_are_loaded_on_demand():
    """The machine receives names and sizes, and a file only when the program opens it."""
    d = os.path.join(DIR, "large", "Program Files", "Acme", "app")
    at = lambda *n: os.path.join(d, *n)  # noqa: E731
    os.makedirs(at("deep"))
    prog = shutil.copy(build("around"), at("prog.exe"))

    def write(n, t, fill=0):
        with open(at(*n.split("/")), "wb") as f:
            f.write(t + bytes(fill) + t[::-1])

    write("small.txt", b"small")
    write("deep/more.txt", b"more.")
    write("big.bin", b"begin", 40 << 20)
    with open(os.path.join(DIR, "large", "secret.txt"), "w") as f:
        f.write("not yours")
    names = ["small.txt", "deep/more.txt", "big.bin", "none.txt"]
    whole = ["--files", d, "--", *names]
    said = ["small.txt has 10 bytes, small to llams", "deep/more.txt has 10 bytes, more. to .erom", "big.bin has 41943050 bytes, begin to nigeb", "none.txt is not there"]
    t = tell("open", prog, *whole)
    has(t, "around it: 3 files of ")
    s = re.match(r"(s\d+)", t).group(1)
    t = tell("run", s)
    out = t.replace("\\r\\n", "\\n")
    assert "\\n".join(said) in out, t

    f = os.path.join(DIR, "large.pretend")
    tell("note", s, "--save", f)
    s = pretend.session(re.match(r"(s\d+)", tell("open", prog, *whole)).group(1))
    write("deep/more.txt", b"changed")
    try:
        s.run()
        raise AssertionError("a changed file was accepted")
    except pretend.Error as e:
        has(e, "the program needs deep.more.txt, which is on the host: it was changed here", r"The session continues at main@0")
    write("deep/more.txt", b"more.")
    has(s.run(), *said)
    s = re.match(r"(s\d+)", tell("open", prog, *whole)).group(1)
    has(tell("try", s, "--set", 'args[1]={"big.bin","small.txt","none.txt","deep/more.txt"}'), *(x.split(",")[0] for x in said))
    s = re.match(r"(s\d+)", tell("open", prog, *whole)).group(1)
    os.makedirs(at("deep", "wall"))
    m = Mcp(cwd=at("deep", "wall"))
    t, bad = m.call("run", session=s)
    assert bad, t
    has(t, "it lies outside of the folder that was offered")
    m.end()
    os.rename(os.path.join(DIR, "large"), os.path.join(DIR, "gone"))
    try:
        s = pretend.session(re.match(r"(s\d+)", tell("open", f)).group(1))
        has(s.look("output"), *said)
        has(s.run(at="start"), *said)
        s = re.match(r"(s\d+)", tell("open", f)).group(1)
    finally:
        os.rename(os.path.join(DIR, "gone"), os.path.join(DIR, "large"))
    if WIN:
        t = tell("open", prog, "--", *names, "../app/small.txt", "C:/Program Files/Acme/app/small.txt", "../../../secret.txt")
        has(t, r"placed at C:.Program Files.Acme.app.prog.exe", "around it: 3 files of ")
        s = re.match(r"(s\d+)", t).group(1)
        has(tell("run", s), *said, r"/app/small.txt has 10 bytes.*Acme/app/small.txt has 10", r"secret.txt is not there")


@test
def third_party_libraries_in_system32():
    """An installed program gets third-party libraries from System32.

    This includes libraries that only one of its own libraries needs.
    """
    if not WIN:
        return "Windows only"
    pc = os.path.join(DIR, "pc")
    app, system = os.path.join(pc, "Program Files", "Acme", "app"), os.path.join(pc, "Windows", "System32")
    os.makedirs(app)
    os.makedirs(system)
    src = os.path.join(pc, "x.c")
    slash = lambda *n: os.path.join(*n).replace("\\", "/")  # noqa: E731

    def make(out, text, *more):
        with open(src, "w") as f:
            f.write(text)
        subprocess.run([r"C:\Program Files\Git\bin\bash.exe", "tools/cl.sh", "64", out, slash(src), *more], check=True, stdout=subprocess.DEVNULL, cwd=ROOT)

    make(slash(system, "acmedeep.dll"), "__declspec(dllexport) int deep(void) { return 40; }", "/LD")
    make(slash(system, "acmepal.dll"), "__declspec(dllexport) int pal(void) { return 1; }", "/LD")
    make(slash(system, "acmenever.dll"), "__declspec(dllexport) int never(void) { return 1; }", "/LD")
    make(slash(app, "own.dll"), "__declspec(dllimport) int deep(void); __declspec(dllexport) int own(void) { return deep() + 1; }", "/LD", slash(system, "acmedeep.lib"))
    text = "#include <stdio.h>\n__declspec(dllimport) int own(void); __declspec(dllimport) int pal(void); int main(void) { printf(\"sum %d\", own() + pal()); return 0; }"
    make(slash(app, "prog.exe"), text, slash(app, "own.lib"), slash(system, "acmepal.lib"))
    shutil.copy(os.path.join(system, "acmepal.dll"), os.path.join(system, "ntdll.dll"))
    t = tell("run", os.path.join(app, "prog.exe"))
    has(t, "sum 42", "exit code 0", "added from .*System32: ")
    came = set(re.search(r"added from .*?System32: (.*)", t).group(1).strip().split(", "))
    assert came == {"C:/Windows/System32/acmedeep.dll", "C:/Windows/System32/acmepal.dll"}, came


@test
def missing_files_and_keys():
    """If a program gives up, the answer lists the files and keys of its own that were missing."""
    prog = build("gives_up", *(["advapi32.lib"] if WIN else ["-static"]))
    t = tell("run", prog)
    has(t, "exit code 3", r"did not find .*tool.lic")
    has(t, r"HKLM.Software.Some Maker.Tool" if WIN else "/etc/tool.conf")
    s = re.search(r"\b(s\d+) main@", t).group(1)
    has(tell("calls", s, "--kind", "missed"), "2 failed searches")


@test
def administrator_rights_on_request():
    """A program that requests administrator rights gets them, as after confirming the prompt."""
    if not WIN:
        return "Windows only"
    note = os.path.join(DIR, "raise.txt")
    with open(note, "w") as f:
        f.write("old")
    for bits in "64", "32":
        prog = build("raise", "shell32.lib", "advapi32.lib", bits=bits)
        t = tell("run", prog, "--files", "C:/Program Files/raise.txt=" + note)
        has(t, r"rights 3.*ended with 7: rights 12, 3 words, two words, show 4 in C:..Windows, WinSta0..Default, may write 1")
        has(t, r"requests administrator rights for .*raise" + bits + r".exe, which are granted", "exit code 0")


@test
def com_servers():
    """A COM class with a server process of its own: who starts it, and which calls it receives."""
    if not WIN:
        return "Windows only"
    prog = build("apart", "ole32.lib", "oleaut32.lib", "uuid.lib", "user32.lib", "advapi32.lib")
    t = tell("run", prog)
    has(t, "object: 0", "sum 0 7", "the server ends: 0", "exit code 0")
    s = re.search(r"\b(s\d+) main@", t).group(1)
    t = tell("calls", s, "--kind", "process")
    has(t, r"starts the server of COM class \{[-0-9A-F]+\} \(pd-test-server\): .*apart64.exe. srv x \{", r"registers the COM class \{")
    has(t, r"asks process \d+: IDispatch.GetIDsOfNames", r"asks process \d+: IDispatch.Invoke")
    has(tell("calls", s, "--filter", "NtAlpcSend* Invoke"), r"send=0x[0-9a-f]+ \(IDispatch.Invoke at process \d+\)")
    t = tell("run", prog, "--", "rights")
    has(t, r"requests the COM class \{3AD05575-.*with administrator rights, which are granted", "object 0")


@test
def calls_that_differ_are_listed():
    """Repeated calls become one entry, but not the names in which they differ."""
    m = pretend.open(build("checks"), args=["asks"])
    m.run()
    page = str(m.trace("report"))
    if not WIN:
        for how in "library", "program":
            has(m.trace(how, lines=12), r'access\(path="/srv/a.conf"', r'the other calls of access: path="/srv/b.conf", "/srv/c.conf", "/srv/d.conf", "/srv/e.conf"')
        has(page, "not found: /srv/a.conf, /srv/b.conf, /srv/c.conf, /srv/d.conf, /srv/e.conf")
        return m.close()
    others = r'the other calls of GetFileAttributesA: filename=".*KeePass.config.xml", ".*Chrome.*", ".*Edge.*", ".*wallet.dat", ".*id_rsa"'
    has(m.trace("program", lines=80), others)
    has(m.trace("library", lines=24), "6 times in total, the last:", others)
    # a part of a function
    first, last = m.at("first lstrcmpiA"), m.at("last lstrcmpiA")
    t = str(m.trace("program", lines=80, until=str(last), **{"from": str(first)}))
    has(t, r"^kernel32\.dll!lstrcmpi\(.* instructions from", "lstrcmpiA")
    assert "GetFileAttributesA" not in t and "Sleep" not in t, t
    # with a filter that leaves few calls, each has its own line
    t = str(m.trace("library", show="GetFileAttributes*"))
    assert t.count("ERROR_PATH_NOT_FOUND") + t.count("ERROR_FILE_NOT_FOUND") == 6 and "in total" not in t, t
    has(page, "files +not found: .*Bitwarden.*KeePass.*Chrome.*Edge.*wallet.dat.*id_rsa", r'compared +with fixed texts: .*"ollydbg.exe", "x64dbg.exe", "wireshark.exe"')
    has(page, r'strcmp\("asks", "gate"\) = -1 +the other way never ran +at \d+ places', r'lstrcmpiA\("explorer.exe", "ollydbg.exe"\) = -1, the first of 12 ')
    has(page, r"objects +named objects: Local\\checks_once", "waiting +sleeps 1.5 s +once", "it ended: exit code 0")
    t = str(m.trace("library", lines=200))
    # a size belongs to the buffer next to it, not to the name in front of that
    has(t, r'GetEnvironmentVariableA\(name="ProgramFiles", size=260\) = 16 +gives buffer="C:.*Program Files"', r'GetDiskFreeSpaceExA\(directoryname="C:\\\\"\) = 1')
    has(t, r'GetVolumeInformationW\(rootpathname=L"C:\\\\", volumenamebuffer=NULL', r'GetFullPathNameA\(filename="short.txt", bufferlength=260\)')


@test
def tests_that_end_in_one_answer():
    """A function with several tests, and a condition with several parts, are one decision each."""
    exe = build("checks")
    m = pretend.open(exe, args=["gate"])
    has(m.run(), "nothing to see")
    t = m.trace("map")
    if WIN:
        has(t, r"answers 0 or 1. [678] tests: [23] passed, number [34] failed, [34] not reached", "called at main.*: 0 leads to .*, 1 to .*which never ran")
        has(t, r"passed .*GetSystemInfo", r"FAILED .*0x7e9.*GetLocalTime", r"not reached .*after .*GetComputerNameA", r"not reached .*ledger.dat")
        has(t.data["together"][0]["tests"][-1]["state"], "not reached")
        # the way behind the failing test leads to the next one
        place, pc = re.search(r'pretend run \S+ --at (\S+) --set "pc=(0x[0-9a-f]+)"   as if that test had passed', str(t)).groups()
        m.run(at=place, set="pc=" + pc)
        has(m.trace("map"), r"[34] passed, number [45] failed, [23] not reached")
    else:
        has(t, "answers 0 or 1. 3 tests: 1 passed, number 2 failed, 1 not reached", r"not reached .*ledger.conf")
    m.close()
    m = pretend.open(exe, args=["chain"])
    m.run()
    has(m.trace("map"), r"decides between .* and .*hidden_part.*which never ran|decides between .* and .*which never ran", r"passed .*\n.*FAILED .*LEDGER_HOME.*\n.*not reached")
    m.close()


@test
def a_machine_as_ordered():
    """Domain, memory, uptime, dates of files and network shares, in all places that report them."""
    if not WIN:
        try:
            pretend.open(build("checks"), domain="corp.example")
        except pretend.Error as e:
            return has(e, "for Windows programs")
        raise AssertionError("a domain on Linux")
    exe = build("checks")
    m = pretend.open(exe, args=["world"])
    has(m.run(), "joined WORKGROUP 2", "role 0 flat WORKGROUP dns none", r"variables DESKTOP-\w+ none", r"dns domain \[\]", "installed 16384 MB", "up 41 min")
    m.close()
    own = os.path.join(DIR, "own.txt")
    with open(own, "w") as f:
        f.write("shared")
    files = [r"\\fs01\docs\in\own.txt=" + own, r"C:\in\new.txt=" + own, rf"C:\in\old.txt={own}@2026-11-30"]
    asked = [r"C:\in\new.txt", r"C:\in\old.txt", r"\\fs01\docs\in\own.txt", r"\\fs01\docs\in\*.txt", r"\\fs01\other\x", r"\\fs02\docs\x"]
    m = pretend.open(exe, args=["world", *asked], domain="corp.example", ram="4G", uptime="25m", date="2026-12-15 10:00", files=files)
    t = m.run()
    has(t, "joined CORP 3", "role 1 flat CORP dns corp.example", "variables CORP CORP.EXAMPLE", r"dns domain \[corp.example\]", r"user CORP.+alex", "account of CORP")
    has(t, "memory 39[67]\\d MB", "installed 4096 MB", "up 25 min", "new.txt 2026-12-15 6 bytes", "old.txt 2026-11-30 6 bytes")
    has(t, r"own.txt 2026-12-15 6 bytes", "it says shared", r"drive type of .+fs01.+docs.+ 4", r"fs01.+other.+x error 67", r"fs02.+docs.+x error 53")
    assert "interpreter" not in str(t), t
    # added later, with the clock of that moment
    has(m.run(at="start", files={r"C:\in\new.txt": (b"four", "2026-10-01"), r"C:\in\old.txt": b"later"}), "new.txt 2026-10-01 4 bytes", "old.txt 2026-12-15 5 bytes")
    for bad, why in ({"ram": "3"}, "Write 4G"), ({"uptime": "soon"}, "Write 25m"), ({"domain": "a b"}, "Write corp.example"), ({"files": rf"\\fs01={own}"}, "not a file on a network share"):
        try:
            pretend.open(exe, **bad)
        except pretend.Error as e:
            has(e, why)
        else:
            raise AssertionError(bad)


@test
def start_up_code_is_left_out():
    """The C runtime of a library that is loaded by hand does not hide what the library does."""
    if not WIN:
        return "Windows only"
    for bits in "64", "32":
        lib = build("mapped", "/LD", bits=bits)
        m = pretend.open(build("checks", bits=bits), args=["map", "mapped.dll"], files={"mapped.dll": open(lib, "rb").read()})
        has(m.run(), "printed 6 bytes|mapped")
        t = str(m.trace("library", lines=400))
        has(t, "GetCommandLineA", "lstrcpynA", "OutputDebugStringA", 'GetFileAttributesA.*mapped.cfg', r"\d+ calls of the start-up code of the C runtime, shown with --show")
        assert not re.search(r"^ *[\d,]+  (GetStringType|QueryPerformanceCounter|FlsAlloc|GetStartupInfo)", t, re.M), t
        has(m.trace("library", show="*", lines=2000), "QueryPerformanceCounter")
        assert "QueryPerformanceCounter" not in str(m.trace("expects", lines=400))
        # what happens inside of LoadLibraryA is not part of the program
        t = str(m.trace("program", lines=400, depth=3))
        has(t, r'LoadLibraryA\(libfilename="version.dll"\)', "calls inside libraries, --inside shows them")
        assert "NtMapViewOfSection" not in t and "NtOpenKey" not in t, t
        has(m.trace("program", lines=4000, depth=3, inside=True), "NtMapViewOfSection")
        m.close()


@test
def crashes_and_order_of_writes():
    m = pretend.open(build("checks"), args=["fall"])
    has(m.run(), "^crashed")
    t = str(m.trace("report"))
    has(t, "it crashed: .*main")
    assert "handled by its own code" not in t, t
    m.close()
    m = pretend.open(build("checks"), args=["back"])
    m.run()
    place = re.search(r'(0x[0-9a-f]+)  "abcdefghijk', str(m.look("strings:abcdefghijk"))).group(1)
    first, last = re.search(r"\+0x0 64 bytes +main@([\d,]+) to main@([\d,]+)", str(m.origin(f"x:{place}:64"))).groups()
    assert int(first.replace(",", "")) < int(last.replace(",", "")), (first, last)


@test
def rules_of_an_interpreter_are_told_apart():
    """One instruction compares different bytes of the input, each with its own limit."""
    m = pretend.open(build("checks"), args=["rules"], stdin=bytes([0, 5, 9, 0, 50, 0, 0, 0]))
    has(m.run(), "broken")
    t = str(m.origin("stdin", to="compares"))
    # the compiler decides which of the two is on the left
    first, second, third = r"\b(5 < 0xa|0xa > 5) ", r"\b(0x32 .*0xc8|0xc8 > 0x32)\b", r"\b(9 > 7|7 < 9) "
    has(t, rf"#1 .*{first}.*byte 1\b.*\n.*#2 .*{second}.*byte 4\b.*\n.*#3 .*{third}.*byte 2\b.*the last decision")
    m.close()


# what `checks` asks after its long calculation
CLOCK = "GetTickCount" if WIN else "clock"


@test
def answers_that_were_cut_off_say_so():
    m = pretend.open(build("checks"), args=["long"])
    has(m.run(), "computer 1")
    for what in "library", "expects", "functions", "program", "map", "report", "asks":
        t = tell("trace", m.id, what, "--time", "0.01", "--lines", "400")
        has(t, r"sure: incomplete, .*(stopped by the time limit|the time limit was reached)")
        assert "sure: exact" not in t and not re.search(rf"\b{CLOCK}\b", t), t
    t = m.trace("library", time=0.01)
    assert t["incomplete"], t.data
    more = re.search(r"next: pretend (trace \S+ library --from \S+)   goes on there", str(t)).group(1)
    has(tell(*more.split()), rf"\b{CLOCK}\(", "sure: exact for this run")
    # lines that are left out
    has(m.trace("library", lines=1), "sure: exact for this run, not all of it is shown")
    has(m.trace("steps", at="first main", count=200_000), "more than 100,000 instructions, --at main@[\\d,]+ goes on")
    m.close()


@test
def no_cut_answer_claims_to_be_exact():
    m = pretend.open(build("checks"), args=["long"])
    m.run()
    asked = [["trace", x] for x in f"all program functions library expects asks report map machine races locks exceptions formula:main {CLOCK}".split()]
    asked += [["origin", "args[1]", "--to", x] for x in ("uses", "compares", "outputs")]
    asked += [["origin", *x.split()] for x in ("x:rsp:8", "x:rsp:8 --how writes", "rax", "rax --how formula")]
    for cmd, *q in asked:
        q = [cmd, m.id, *q, "--lines", "400"]
        cut = tell(*q, "--time", "0.01", ok=False)
        assert "limit of 0 s" not in cut, cut
        if not re.search("^error|incomplete", cut, re.M):
            whole = tell(*q, "--time", "100", ok=False)
            assert cut == whole, f"{q} differs without saying so\n{cut}\n--- without a limit\n{whole}"
    m.close()


@test
def questions_that_select_a_moment():
    m = pretend.open(build("checks"), args=["asks"])
    m.run()
    other = str(m.run(at="start", set=['args[1]=long'])["at"]).split("@")[0]
    has(m.trace("library", at=other), rf"\b{CLOCK}\(")
    has(m.trace(CLOCK, show="ret"), "reached 1 time")
    m.run(at="start", set=['args[1]=gate'])
    here, there = str(m.trace("library")), str(m.trace("library", at=other))
    assert f"{CLOCK}(" in there and f"{CLOCK}(" not in here, here
    assert there.split("\nnext")[0] == str(m.trace("library", until=other)).split("\nnext")[0]
    has(m.trace(CLOCK, show="ret"), "reached 0 times", f"{other} did reach it, first at", f"--at {other}")
    has(tell("trace", m.id, "library", "--at", other, "--until", other, ok=False), "both name the end")
    has(tell("origin", m.id, "file:nothing.dat", "--to", "compares", ok=False), "the program opened no file nothing.dat")
    m.close()


@test
def functions_entered_without_a_call():
    if not WIN:
        return "Windows only"
    m = pretend.open(build("checks"), args=["enter"])
    has(m.run(), "visited")
    t = str(m.trace("functions", lines=400))
    assert len(re.findall("entered by a jump", t)) == 1, t
    m.close()


@test
def the_moment_after_a_call():
    if not WIN:
        return "Windows only"
    m = pretend.open(build("checks"), args=["long"])
    m.run()
    at = re.search(r"([\d,]+)  GetTickCount\(", str(m.trace("library"))).group(1)
    before, after = (str(m.look("regs", at=x + "main@" + at)) for x in ("", "after "))
    assert before != after
    has(m.look("code:pc:1", at=f"after main@{at}"), "test|cmp|mov|xor")
    has(tell("look", m.id, "regs", "--at", "after main@0", ok=False), "nothing to wait for|did not return")
    t = m.trace("GetTickCount", show="-> ret, eax")
    has(t, r"->  ret  \|  eax", r"\d  ->  (\S+)  \|  \1")
    assert t["returned"][0]["values"][0] > 0, t.data
    # one item that is not understood does not cost the others
    has(m.trace("GetTickCount", show="callers, nosuchthing"), "not shown: .*nosuchthing", r"checks64.exe\+0x")
    m.close()


@test
def system_calls_without_a_library():
    """What a program asks with system calls of its own is part of the report, with names for the numbers."""
    word = lambda n: struct.pack("<I", n)  # noqa: E731
    call = lambda n: b"\xb8" + word(n) + b"\x0f\x05"  # noqa: E731
    code = b"\x48\x81\xec\0\4\0\0" + b"\x48\x8d\x3d"
    rest = b"\x31\xf6" + call(21) + b"\x48\x89\xe7" + call(63)
    rest += b"\x31\xff\xbe\7\0\0\0\x31\xd2\x49\x89\xe2" + call(302) + b"\xbf\1\0\0\0" + call(60)
    prog = os.path.join(DIR, "alone")
    with open(prog, "wb") as f:
        f.write(small_elf(code + word(len(rest)) + rest + b"/var/lib/ledger\0", 0x400000))
    m = pretend.open(prog)
    has(m.run(), "exit code 1", "did not find /var/lib/ledger")
    has(m.calls(), "what=RLIMIT_NOFILE", r"old=\{soft 1024, hard \d+\}", "mode=F_OK")
    has(m.trace("report"), "uname", "RLIMIT_NOFILE", "/var/lib/ledger")
    m.close()


@test
def calls_of_a_library():
    if not WIN:
        return "Windows only"
    for bits in "64", "32":
        lib = os.path.join(DIR, f"plug{bits}.dll")
        shutil.copy(build("plug", "/LD", bits=bits), lib)
        m = pretend.open(lib, files={r"C:\data\new table.txt": b"x"})
        has(m.run(), "^ready +the library is loaded", "next: pretend call")
        assert m.call("is_alive")["ret"] == 1
        t = m.call("area", 6, 7, at="now")
        has(t, r"3 parameters.*2 were given")
        assert "parameter" not in str(m.call("area", 6, 7, 1, at="now"))
        for text in r'L"C:\data\new table.txt"', r'L"C:\\data\\new table.txt"':
            assert m.call("open_table", text, at="now")["ret"] not in (0, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF), text
        has(m.call("open_table", r'"C:\data\new table.txt"', at="now"), 'argument 0 was read as wide text.*L"')
        flag = re.search(r"\[(?:rel )?(0x[0-9a-f]+)", str(m.look("code:is_alive:1", at="now"))).group(1)
        assert m.call("is_alive", at="now", set=[f"u32:{flag}=7"])["ret"] == 7
        has(m.run(), "exit code 0")
        # after its end, a call goes back to the moment before the library was told to go
        t = m.call("is_alive", at="now")
        has(t, "because the program has ended")
        assert t["ret"] == 1, t
        m.close()


@test
def missing_keys_are_created():
    if not WIN:
        return "Windows only"
    m = pretend.open(build("checks"), args=["keys"])
    has(m.run(), r"mode \[\]")
    t = str(m.calls(kind="missed"))
    has(t, r"20 failed searches .*, 1 different", r"Ledger.*20 times, last at", r"next: pretend run \S+ --at start --set 'registry:HKLM\\SOFTWARE\\Ledger\\Agent\\Test=1'")
    t = m.run(at="start", set=[r'registry:HKLM\SOFTWARE\Ledger\Agent\Test=1'])
    has(m.calls(kind="missed"), "Agent -> Mode|Mode")
    has(m.run(at="start", set=[r'registry:HKLM\SOFTWARE\Ledger\Agent\Mode="quiet"']), r"mode \[quiet\]")
    has(m.calls(kind="file"), r"set registry value .*Ledger\\Agent\\Mode")
    m.close()


@test
def python_reads_local_files_for_set():
    local = os.path.join(DIR, "rules.bin")
    with open(local, "wb") as f:
        f.write(bytes([0, 5, 200, 0, 0, 0, 0, 0]))
    m = pretend.open(build("checks"), args=["rules"], stdin=bytes(8))
    want = str(m.run(at="start", set=["input=hex:0005c80000000000"])).split("\n")[1:3]
    for given in [f"input=@{local}"], f"input=@{local}", {"input": "@" + local}, {"input": bytes([0, 5, 200, 0, 0, 0, 0, 0])}:
        assert str(m.run(at="start", set=given)).split("\n")[1:3] == want, given
    try:
        m.run(at="start", set=["file:a.txt=@nothing.here"])
    except pretend.Error as e:
        has(e, "cannot read nothing.here")
    else:
        raise AssertionError("a missing file")
    m.close()


def small_elf(code, base, interp=b""):
    """An x86-64 program with one segment, started by the loader `interp` if there is one."""
    n = 2 if interp else 1
    text = interp + b"\0" if interp else b""
    head = 64 + 56 * n
    entry = base + head + len(text)
    size = head + len(text) + len(code)
    out = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 2 if base else 3, 62, 1, entry, 64, 0, 0, 64, 56, n, 0, 0, 0)
    if interp:
        out += struct.pack("<IIQQQQQQ", 3, 4, head, base + head, base + head, len(text), len(text), 1)
    out += struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x1000)
    return out + text + code


@test
def linux_program_with_a_root_folder():
    """A program and a loader that ends with 7, so that no real system files are needed."""
    leave = lambda n: b"\xbf" + struct.pack("<I", n) + b"\xb8\x3c\0\0\0\x0f\x05"  # noqa: E731
    prog, root = os.path.join(DIR, "needy"), os.path.join(DIR, "root")
    os.makedirs(os.path.join(root, "linux", "lib64"))
    os.makedirs(os.path.join(root, "linux", "home"))
    loader = "/lib64/ld-own.so.1"
    with open(prog, "wb") as f:
        f.write(small_elf(leave(3), 0x400000, loader.encode()))
    with open(os.path.join(root, "linux") + loader, "wb") as f:
        f.write(small_elf(leave(7), 0))
    has(tell("open", prog, ok=False), f"needs the loader {loader}", f"cp -L --parents {loader}", "--root root", "PRETEND_SYSROOT")
    if not WIN:
        # the files of a system keep their permissions, and a loader has to be executable
        why = f"{loader} is not executable"
        has(tell("open", prog, "--root", root, ok=False), why)
        try:
            pretend.open(prog, root=root)
            raise AssertionError("the loader is not executable")
        except pretend.Error as e:
            has(e, why)
        os.chmod(os.path.join(root, "linux") + loader, 0o755)
    for folder in root, os.path.join(root, "linux"):
        has(tell("run", prog, "--root", folder), "exit code 7")
        has(pretend.open(prog, root=folder).run(), "exit code 7")
    has(tell("open", prog, "--root", os.path.join(root, "linux", "home"), ok=False), "is not the root folder of a Linux system")
    if WIN:
        has(tell("open", P["crackme"], "--root", root, ok=False), "for Linux programs")


@test
def python_takes_what_the_command_line_takes():
    m = pretend.open(P["fault"], files={"note.txt": b"bad"})
    m.run()
    good, rules = os.path.join(DIR, "good.txt"), os.path.join(DIR, "say.py")
    with open(good, "wb") as f:
        f.write(b"good")
    has(m.run(at="start", files={"other.txt": b"1"}), "this is the new branch t1, from main@0\n")
    has(m.run(at="start", files={"more.txt": b"1"}), r"new branch t2, from t1@\d+. It keeps the changes before: file:other.txt")
    for form in f"note.txt={good}", [f"note.txt={good}"], {"note.txt": good}, {"note.txt": b"good"}, [{"path": "note.txt", "b64": "Z29vZA=="}]:
        has(m.run(at="start", files=form), "the note says good")
    for wrong, why in ("note.txt=nowhere.txt", "there is no file nowhere.txt here"), ({"note.txt": 5}, "content as bytes"), (7, "takes INSIDE=LOCAL"):
        try:
            m.run(at="start", files=wrong)
        except pretend.Error as e:
            has(e, why)
        else:
            raise AssertionError(wrong)
    with open(rules, "w") as f:
        f.write("from pretend import at\n@at('main')\ndef here(m):\n    m.say('from the file')\n")
    has(m.teach(rules), "address main")
    has(m.run(at="start"), "from the file")
    try:
        m.teach("nowhere.py")
    except pretend.Error as e:
        has(e, "cannot read the rules in nowhere.py", "file name or source code")
    else:
        raise AssertionError("rules from nowhere")
    m.close()


@test
def tables_of_pointers_and_nested_reads():
    # lea rsi,[table]; lea rdi,[wide]; ret -- in memory that is code and data at once
    code = bytes.fromhex("488d3509000000" "488d3d1a000000" "c3") + b"\0"
    base = 0x401000
    texts = base + len(code) + 24
    code += struct.pack("<QQQ", texts, texts + 6, 0) + b"first\0second\0"
    wide = base + len(code)
    code = code[:10] + struct.pack("<i", wide - (base + 14)) + code[14:] + "Mozilla".encode("utf-16-le") + b"\0\0"
    s = raw(code, arch="x64")
    has(s.look("code", at="start"), 'lea rsi.*-> "first", "second"', r'lea rdi.*L"Mozilla"')
    has(s.look(f"ptrs:{base + 16:#x}:2"), '"first"', '"second"')
    a = s.look(f"ptrs:{base + 16:#x}")
    assert [x["to"] for x in a["values"][0]] == [texts, texts + 6], a["values"]
    has(s.look(f"s:u64:({base + 16:#x})+6"), '"second"')
    has(s.look(f"u8:(u64:({base + 16:#x})+6)"), "0x73")
    try:
        s.look(f"x:u64:u64:{base + 16:#x}+16:4")
    except pretend.Error as e:
        has(e, r"was read as u64:\(u64:\(0x\w+( \+ 0x10)?\)\)", "A width covers the whole sum")
    else:
        raise AssertionError("read at nothing")
def wrapped(plain=None, name="packed", shared=None):
    """The password check, or another program, behind two layers of a packer, and the same program unpacked."""
    import wrap

    if not plain and not WIN:
        plain = os.path.join(DIR, "plain")
        subprocess.run(["gcc", "-O1", "-static", "-s", "-o", plain, os.path.join(ROOT, "tests", "programs", "crackme.c")], check=True)
    plain = plain or P["crackme"]
    link = ["-O2", "-nostdlib", "-static", "-fPIC", "-fno-stack-protector", "-fcf-protection=none", "-fno-asynchronous-unwind-tables", "-fno-builtin", "-fno-tree-loop-distribute-patterns", "-Wl,-N,-Ttext=0x100000b0,--build-id=none"]
    stub = build("wrap", *(["/GS-"] if WIN else link))
    out = os.path.join(DIR, name + (".exe" if WIN else ""))
    wrap.wrap(plain, stub, out, shared)
    return plain, out


def saved(s, item, name, **more):
    a = s.look(item, save=True, **more)
    path = os.path.join(DIR, name)
    with open(path, "wb") as f:
        f.write(base64.b64decode(a["raw"]["b64"]))
    return a, path


@test
def packed_programs():
    """A packer with two layers: the run says where the original program starts, and the dump runs on its own."""
    plain, packed = wrapped()
    s = pretend.open(packed, stdin=(right_text() + "\n").encode())
    a = s.run()
    has(a, "correct", r'unpacked  the original program in 2 steps. It starts at 0x\w+ .*moment "unpacked" = main@', r"next: pretend look \S+ dump:\w+")
    start, d = s.at("unpacked").value("pc"), open(plain, "rb").read()
    entry = 0x140000000 + struct.unpack_from("<I", d, struct.unpack_from("<I", d, 60)[0] + 40)[0] if WIN else struct.unpack_from("<Q", d, 24)[0]
    assert start == entry, (hex(start), hex(entry))
    page = str(s.trace("report"))
    has(page, 'moment "unpacked"')
    has(s.trace("program"), r"^main\(0x1,")
    # everything about the program itself uses its names, the packer is left out
    if WIN:
        has(s.look("imports:Heap"), "HeapAlloc")
        has(s.look("modules"), r"packed\.exe \.text, .* differ from the file", r"decoded by packed\.exe\+0x\w+ from packed\.exe at offset 0x")
        assert ".pack" not in page, page
        # neither the packer nor the C runtime of the program, which calls through the stubs of the packer
        t = str(s.trace("library", **{"from": "unpacked"}))
        has(t, r'strcspn\(text=".*", letters="\\n"\) = 16', r'puts\(text="correct"\) = ')
        assert "did not return" not in t and "GetCommandLineA" not in t, t
    else:
        has(s.look("modules"), r"mem1  ELF program, only in memory", r"decoded by .* from packed at offset 0x")
    t = pretend.open(packed, stdin=b"x\n")
    a = t.run(until="unpacked")
    has(a, r"^unpacked   0x%x" % entry, "the run already went on to main@")
    assert t.value("pc") == entry
    has(t.run(), "wrong")
    a, path = saved(s, "dump:" + ("packed" if WIN else "mem1"), "unpacked" + (".exe" if WIN else ""))
    has(a, "content from main@")
    d = pretend.open(path, stdin=(right_text() + "\n").encode())
    has(d.run(), "correct", "exit code 0")
    if WIN:
        import wrap

        has(a, "imports rebuilt from the addresses in memory")
        n = int(re.search(r"(\d+) library calls through the packer changed back", str(a)).group(1))
        new, old = open(path, "rb").read(), open(plain, "rb").read()
        calls = [raw for raw, rva, _ in wrap.library_calls(old) if new[rva : rva + 6] == old[raw : raw + 6]]
        assert len(calls) == n > 5, (len(calls), n)
        has(s.look("imports:GetCommandLine"), r"the code that ran also calls \d functions? through the packer", r"0x\w+ kernel32\.dll!GetCommandLine")
    has(pretend.open(plain, stdin=b"x\n").run(until="unpacked"), "^NEVER REACHED: unpacked", "nothing was unpacked up to")


@test
def libraries_mapped_by_hand():
    """A library that the program decrypts, maps and starts itself. Its headers are gone when its code runs."""
    if not WIN:
        return "Windows only"
    for bits in "64", "32":
        loader, library = build("mapper", bits=bits), build("stage", "/LD", bits=bits)
        d, key, hidden = open(library, "rb").read(), 0x1D872B41, bytearray()
        for b in d:
            key = key * 0x19660D + 0x3C6EF35F & 0xFFFFFFFF
            hidden.append(b ^ key >> 24)
        prog = os.path.join(DIR, f"loader{bits}.exe")
        with open(prog, "wb") as f:
            f.write(open(loader, "rb").read() + hidden + struct.pack("<I", len(hidden)))
        offset = os.path.getsize(loader)
        s = pretend.open(prog)
        a = s.run()
        has(a, "the library says 35", rf"unpacked  mem1 at 0x\w+: x\d\d DLL .stage{bits}.exe., export Work, \d+ KB, written by loader{bits}\.exe\+0x\w+, first ran at main@", r"next: pretend look \S+ modules ")
        has(s.look("modules"), rf"copied by loader{bits}\.exe\+0x\w+, decoded by loader{bits}\.exe\+0x\w+ from loader{bits}\.exe at offset {offset:#x} \({len(d):,} bytes\)")
        has(s.call("mem1!Work", 6), "= 0x2a")
        has(s.look("modules:mem1"), r"\.text +code", r"imports: (?i:kernel32)\.dll \d\d")
        has(s.look("names:mem1!Work"), r"0x\w+  mem1!Work")
        has(s.look("strings:mem1!a text of"), "a text of the mapped library", r"used at mem1!Work\+")
        a = s.run(at="start", until="mem1!Work")
        has(a, r"^reached +0x\w+ mem1!Work")
        has(s.look("code:mem1!Work"), "GetComputerNameA")
        has(s.trace("mem1!Work"), "GetComputerNameA", "= 0x23")
        a, path = saved(s, "dump:mem1", f"mem{bits}.dll")
        b = open(path, "rb").read()
        off = struct.unpack_from("<I", d, 60)[0]
        assert b[off : off + 6] == d[off : off + 6], "the headers come from an earlier moment"
        assert b.count(b"SetEnvironmentVariableA\0") >= 1 and b.lower().count(b"kernel32.dll") >= 1


@test
def functions_that_are_decrypted_for_each_call():
    """No moment shows all functions of this program, but together the moments do."""
    import wrap

    prog = build("lazy") if WIN else build("lazy", "-no-pie", "-fcf-protection=none")
    d = bytearray(open(prog, "rb").read())
    if WIN:
        at, size = next((raw, size) for _, n, size, _, _, raw in wrap.sections(d) if n == ".hid")
    else:
        names, count = struct.unpack_from("<Q", d, 40)[0], struct.unpack_from("<H", d, 60)[0]
        text = struct.unpack_from("<Q", d, names + 64 * struct.unpack_from("<H", d, 62)[0] + 24)[0]
        h = next(names + 64 * i for i in range(count) if d[text + struct.unpack_from("<I", d, names + 64 * i)[0] :].startswith(b".hid\0"))
        at, size = struct.unpack_from("<QQ", d, h + 24)
    plain = bytes(d[at : at + size])
    for i in range(size):
        d[at + i] ^= i * 13 + 0xA7 & 255
    path = os.path.join(DIR, "lazy-hidden" + (".exe" if WIN else ""))
    with open(path, "wb") as f:
        f.write(d)
    s = pretend.open(path)
    a = s.run()
    has(a, "42 23152 9 4660", r"unpacked  lazy-hidden(\.exe)? \.hid: \d+ bytes ran that the file does not contain, written by .* first at main@")
    has(s.look("modules"), r"\.hid, \d+ bytes of code differ from the file, first ran at main@\S+\n.*decoded by ")
    assert 'moment "unpacked"' not in str(a), a
    a, out = saved(s, "dump:lazy-hidden", "lazy-whole" + (".exe" if WIN else ""))
    has(a, "of code were added that were only there at other moments")
    b = open(out, "rb").read()
    # the last function only marks the end and is never decrypted
    k = b.find(plain[:16])
    assert k >= 0, "the first function is not in the file"
    same = sum(x == y for x, y in zip(plain, b[k : k + size]))
    assert same >= size - 16, (same, size)
    s = pretend.open(path, args=["once"])
    has(s.run(), "42 23152 9 4660", r"\.hid: \d+ bytes ran")


@test
def code_in_another_process():
    if not WIN:
        return "Windows only"
    s = pretend.open(build("inject"))
    has(s.run(), "the thread says 42", r"unpacked  mem1 at 0x\w+ in process \d+: code without a file format, 4,096 bytes, written by main,")
    has(s.look("modules"), r"mem1  raw code, only in memory.*\n +copied by main$")


@test
def copies_of_itself_from_a_section():
    if not WIN:
        return "Windows only"
    s = pretend.open(build("itself"))
    has(s.run(), "exit code 0")
    has(s.look("output"), "copy 1 says hello", "ended: 1, code 41", "its number is right: 1, suspended 1", "copy 2 says hello", "ended: 1, code 42")
    has(s.calls(kind="process"), r"created process \d+ without a thread from .*itself64\.exe", r"started process \d+: .*itself64\.exe.* 1, from ", r"process \d+ ended with code 42")
    s.close()


@test
def an_empty_folder_for_a_service():
    if WIN:
        return "Linux only"
    exe, d = build("folder"), os.path.join(DIR, "post")
    os.makedirs(os.path.join(d, "spool"), exist_ok=True)
    has(pretend.open(exe).run(), "exit code 1", "No such file or directory")
    s = re.match(r"(s\d+)", t := tell("open", exe, "--files", "/var/lib/post=" + d)).group(1)
    has(t, "added 1 empty folder")
    has(tell("run", s), "exit code 0", "ready")
    # what a structure returned belongs to the question, met conditions included
    has(tell("trace", s, "expects"), "access.*/var/lib/post/spool.* = 0", "statvfs.*/var/lib/post/spool.* = 0.*bavail=")


@test
def files_on_other_drives():
    if not WIN:
        return "Windows only"
    exe, d = build("drives"), os.path.join(DIR, "spool")
    for x in "in", "out":
        os.makedirs(os.path.join(d, x), exist_ok=True)
    with open(os.path.join(d, "in", "a.txt"), "w") as f:
        f.write("hello")
    s = re.match(r"(s\d+)", t := tell("open", exe, "--files", "D:/spool=" + d)).group(1)
    has(t, r"added D:\\spool\\in\\a\.txt", "added 1 empty folder")
    t = tell("run", s, "--lines", "40").replace(r"\r\n", "\n").replace(r"\n", "\n")
    has(t, "drives c, D: has the type 3", r'read .*hello.* from .*Device.*HarddiskVolume4.*spool.*in.*a\.txt', r"D:.*\*: spool\\", r"spool.*\*: in\\+ out\\")
    has(t, "rename 1, to C: 0 error 17, with a copy 1", r"ProgramData.*b\.txt: b\.txt", r"E:.*\*: error 3", "sure: exact")
    # a drive can also come later
    s = pretend.open(exe)
    has(s.run(), "no file, error 3", "drives 4, D: has the type 1")
    has(s.run(at="start", files={r"D:\spool\in\a.txt": b"later"}), "drives c", "read .*later")
    try:
        pretend.open(exe, files={r"A:\a.txt": b"x"})
        raise AssertionError("a file on a floppy disk was accepted")
    except pretend.Error as e:
        has(e, "letters C to Z")


@test
def raw_code_that_decodes_itself():
    code = bytes.fromhex("488d3510000000" "b910000000" "80360f" "48ffc6" "ffc9" "75f6" "90") + bytes(b ^ 0x0F for b in bytes.fromhex("b82a000000" "bb07000000" "01d8" "f4" "909090"))
    s = raw(code, arch="x64", base=0x10000)
    has(s.run(), 'unpacked  the original program. It starts at 0x10016 entry .*moment "unpacked" = main@66')
    has(s.look("modules"), r"14 bytes of code differ from the file, first ran at main@66\n +decoded by code.*\+0xc from code.* at offset 0x17")
    # a branch from before that moment decodes it again, one from after it still knows who did. Setting a register
    # takes one moment
    for at, first in ("main@64", "t1@67"), ("main@67", "main@66"):
        has(s.run(at=at, set="r9=1"), "ended|crashed|stopped")
        has(s.look("modules"), rf"14 bytes of code differ from the file, first ran at {first}\n +decoded by code.*\+0xc from code.* at offset 0x17")
    try:
        s.look("regs", at="main@9,999")
    except pretend.Error as e:
        has(e, "ends? at|end of|before")
    else:
        raise AssertionError("a moment after the end")


def machine(kind, bits="64", seed=1, alone=False):
    """A program that checks a text of 8 characters inside of a virtual machine or in flattened code. `alone` puts the
    machine in a section of its own, or links the program statically on Linux."""
    code, name = machines.source(kind, seed), f"{kind}{seed}" + ("_alone" if alone else "")
    if alone and WIN:
        code = code.replace("typedef uint32_t u32;", '#pragma code_seg(".vm")\ntypedef uint32_t u32;').replace("\nint main(", "\n#pragma code_seg()\nint main(")
    path = os.path.join(DIR, name + ".c")
    with open(path, "w", newline="\n") as f:
        f.write(code)
    out = os.path.join(DIR, f"{name}_{bits}" + (".exe" if WIN else ""))
    if WIN:
        subprocess.run([r"C:\Program Files\Git\bin\bash.exe", "tools/cl.sh", bits, out.replace("\\", "/"), path.replace("\\", "/")], check=True, stdout=subprocess.DEVNULL, cwd=ROOT)
    else:
        subprocess.run(["gcc", "-m" + bits, "-O2", "-w", *(["-static"] if alone else []), "-o", out, path], check=True)
    return out


ALL_MACHINES = [(k, b) for k in machines.KINDS for b in (("64", "32") if WIN else ("64",))]


def the_rule_for_every_character(s, text, seed):
    """The loop of the program with its two tables, which are places in memory or lists. A compiler can calculate the
    first round with its numbers. Then the loop begins at 1, or the first entries are other numbers that mean the same."""
    place = r"(0x[0-9a-f]+|[KL])\[i( - 1)?\]"
    rule = re.search(rf"check (?:{place} [!=]= )?(?:u8\()?rol8\(args\[1\]\[i\] \^ {place}, i\) \+ 7 \* i\)?(?: [!=]= {place})? ", text)
    assert rule, text
    first, last = map(int, re.findall(r"times, i = (\d+) to (\d+):", text[: rule.start()])[-1])
    assert last == 4 and first < 2, text
    if first:
        # without a rotation and a sum, a key and the number behind it may be one number
        own = r"args\[1\]\[0\]"
        has(text, rf"check ({own} [!=]= \S+( \^ \S+)?|\S+ [!=]= {own} \^ \S+)   (0x[0-9a-f]+) and \3   (yes|no)")

    def entry(x):
        at, _, n = x.rstrip("]").partition("[")
        return s.value(f"u8:{int(at, 16) + int(n):#x}") if n else int(at, 16)

    def table(name, less):
        if name.startswith("0x"):
            return [entry(f"{name}[{i - bool(less)}]") for i in range(first, 5)]
        listed = re.compile(rf"^ +{name}(?:\[1\.\.4\])? = (.*)$", re.M).search(text, rule.end())[1]
        return [entry(x) for x in re.split(r",? ", listed.strip())]

    wants, keys = table(*(rule.group(1, 2) if rule[1] else rule.group(5, 6))), table(*rule.group(3, 4))
    assert len(keys) == len(wants) == 5 - first, text
    good = lambda k, w, i: [c for c in range(256) if (machines.rol(c ^ k, i) + 7 * i) & 255 == w]
    key, want = machines.tables(seed)
    for i, (k, w) in enumerate(zip(keys, wants), first):
        assert good(k, w, i) == good(key[i], want[i], i), f"round {i} of {text}"


@test
def what_a_machine_does_with_its_input():
    """The rules of the program appear as formulas, whatever machine carries them out."""
    for seed, (kind, bits) in enumerate(ALL_MACHINES, 1):
        s = pretend.open(machine(kind, bits, seed), args=["3Zeiphen"])
        s.run()
        for to in "uses", "compares":
            a = s.origin("args[1]", to=to)
            text = f"{kind} {bits} {to}\n{a}"
            has(text, r"args\[1\]\[0\] - 0x30 < args\[1\]\[1\] - 0x30 +3 and 0x2a +yes")
            has(text, r"no .*the last decision before it printed .wrong")
            the_rule_for_every_character(s, text, seed)
            has(text, "with other input the formulas gave the right value")
        s.close()
    # what comes from outside later than the start is followed in the same way
    s = pretend.open(machine("registers", "64", 5), stdin="3Zeiphen\n")
    s.run()
    has(s.origin("stdin", to="uses"), r"stdin\[0\] - 0x30 < stdin\[1\] - 0x30", r"rol8\(stdin\[i\] \^")
    s.close()


@test
def programs_inside_of_machines():
    """An interpreter is found by what it does, and its program is listed with the effect on data."""
    for seed, (kind, bits) in enumerate(ALL_MACHINES, 1):
        s = pretend.open(machine(kind, bits, seed), args=["3Zeiphen"])
        s.run()
        a = str(s.trace("machine", lines=200))
        if kind == "flat":
            assert "byte code" not in a or "handler" not in a, a
            continue
        text = f"{kind} {bits}\n{a}"
        has(text, "an interpreter: ", r"byte code 0x[0-9a-f]+ to 0x", r"= args\[1\]\[", r"v\d+ = v\d+ \^ v\d+ .*5 times", r"if v\d+ < v\d+ +3 < 0x2a +yes", r"if v\d+ == v\d+ .*no")
        assert ("they are shown decrypted" in a) == (kind == "registers"), text
        if kind == "registers":
            has(text, r"v0 = args\[1\]\[4\] ", r"if (v0 == v1|v1 == v0) +0x[0-9a-f]{1,2} == 0x[0-9a-f]{1,2} +no")
        has(s.trace("report"), "interpreter: .* runs byte code at 0x")
        s.close()


@test
def a_machine_in_a_packed_program():
    """The packer shares a section with the machine of the program. Its own work is left out, the machine is not."""
    _, packed = wrapped(machine("registers", seed=3, alone=True), "both", ".vm" if WIN else None)
    s = pretend.open(packed, args=["3Zeiphen"])
    a = s.run()
    has(a, "wrong", r"unpacked  the original program in 2 steps.* main at 0x\w+ = main@")
    assert "may start later" not in str(a), a
    a = s.trace("machine")
    has(a, "an interpreter: ", r"byte code 0x[0-9a-f]+ to 0x", r"= args\[1\]\[", r"if v\d+ < v\d+ .*yes")
    count = lambda moment: int(moment.split("@")[1].replace(",", ""))
    begin = count(re.search(r'moment "unpacked" = (main@[\d,]+)', str(s.trace("report"))).group(1))
    assert all(count(r["at"]) >= begin for r in a["rows"]), a["rows"][:3]
    has(s.origin("args[1]", to="uses"), r"args\[1\]\[0\] - 0x30 < args\[1\]\[1\] - 0x30", "with other input the formulas gave the right value")
    # calls between the pieces of the machine are no calls of the program
    has(s.trace("program"), r"^main\(0x2,", r"puts|WriteFile|NtWriteFile|write")
    a = s.trace("functions")
    if WIN:
        has(a, r"[\d,]+ calls inside of protected code, shown with --inside")
        assert len(a["rows"]) < len(s.trace("functions", inside=True)["rows"]), a


@test
def accesses_to_a_table():
    key, _ = machines.tables(3)
    s = pretend.open(machine("threaded", "64", 3), args=["3Zeiphen"])
    s.run()
    at = re.search(r"0x[0-9a-f]+", str(s.look("find:" + bytes(key).hex()))).group()
    a = s.trace(f"x:{at}:8")
    has(a, "5 accesses", rf"reads \+0: {key[0]:#x} +then .*xor", r"reads \+4: ")
    assert [r["value"] for r in a["rows"]] == key[:5], a["rows"]
    # single steps show the same access
    steps = s.trace("steps", at=a["rows"][0]["at"], count=60)
    has(steps, rf"\[{at}\]:{key[0]:#x}", r"\[0x\w+\]=0x", r"flags=[cpazso]+")
    assert steps["rows"][0]["memory"][0]["value"] == key[0], steps["rows"][0]


def plan(version=2, width=1800, left=100, right=1900, count=17, total=None):
    data = bytes(range(3 * count))
    h = 0x2B7E1516
    for c in data:
        h = ((h ^ c) * 0x01000193) & 0xFFFFFFFF
    return b"PLN2" + struct.pack("<6HI", version, width, 1300, left, right, count, h if total is None else total) + data


@test
def a_file_is_repaired_step_by_step():
    """solve changes what the last decision depended on, and lists how far each change led."""
    s = pretend.open(build("fields"), args=["a.pln"], files={"a.pln": plan(total=7)})
    has(s.run(), "exit code 3")
    a = s.solve("ExitProcess" if WIN else "exit", where="arg0==0", set="file:a.pln", time=100)
    has(a, "^FOUND", "one change after another:", r"file:a.pln\[\d+\] = 0x\w+.* led to \d+ new questions?", "led to the goal")
    changed = [int(x) for x in re.findall(r"^ +\[(\d+)", str(a), re.M)]
    assert changed and all(x < 20 for x in changed), a


@test
def many_inputs_at_once():
    """Values at several places for many inputs, and what a mask hides."""
    s = pretend.open(machine("threaded", "64", 3), args=["3Zeiphen"])
    s.run()
    at = [r["pc"] for r in s.origin("args[1]", to="uses")["rows"] if "rol8" in r["text"]][0]
    a = s.try_("start", set='args[1]={"3Zeichen","3Zeiphen","3Aeichen","Z3eichen"}', places=hex(at), show="u32:rsp")
    has(a, "4 variants", r'args\[1\]="3Zeichen" +exit code 0, printed "right', rf"{at:#x}  u32:rsp: (\w+ ){{7}}", r"Z3eichen.*\n +0x\w+  never reached")
    s.close()
    if not WIN:
        return
    s = pretend.open(build("fields"), args=["a.pln"], files={"a.pln": plan()})
    s.run()
    a = s.trace("functions")
    masked = [r["pc"] for r in a["rows"] if "0x5a5a5a5a" in str(s.trace(hex(r["pc"]), show="rdx", at="first"))][0]
    a = s.try_(f"first {masked:#x}", set=["rcx=random:8", "rdx=random:6"], steps=24)
    # the lowest bit of the key appears without the mask, the key itself only in two parts
    has(a, r"48 variants have \d+ instructions in common", "depend on rcx and rdx", "do(es)? not depend on all of them", r" = [01] [01] [01].*   rcx", "only as two parts", r" \^ .* of [\d,]+ = .*   rcx")
    assert all(len(r["values"]) == 48 for r in a["rows"]) and a["apart"], a


@test
def a_function_as_a_formula():
    # gcc only calculates with the comparison instead of a jump if jumps are expensive
    prog = build("fields", *([] if WIN else ["-mbranch-cost=5"]), tag="-formula")
    s = pretend.open(prog, args=["a.pln"], files={"a.pln": plan(version=3, right=1800)})
    s.run()
    f = [r["pc"] for r in s.trace("functions")["rows"]]
    area = [x for x in f if re.search(r"3$", str(s.trace(hex(x), show="rdx" if WIN else "rsi", at="first")).strip().split("\n")[2])]
    a = [str(s.trace(f"formula:{x:#x}")) for x in area]
    a = [x for x in a if "u16:arg0[6]" in x][0]
    has(a, r"a = (?=.*arg1)(?=.*u16:arg0\[6\])(?=.*u16:arg0\[8\]).* \* .* \* ", r"the result = if\(2 < u16:arg0\[4\], a \+ 0x64, a\)|the result = if\(u16:arg0\[4\] < 3, a, a \+ 0x64\)", "arg0 read as u16 at .*4")
    s.close()
    if WIN:
        return
    # with a jump, the formula is that of the way that was taken, and the jump is a decision
    for version, more in (3, r" \+ 0x64"), (2, ""):
        s = pretend.open(build("fields"), args=["a.pln"], files={"a.pln": plan(version=version, right=1800)})
        s.run()
        has(s.trace("formula:area"), rf"check 2 < u16:arg0\[4\] +2 and {version} .*the last decision", rf"the result = arg1 \* \(u16:arg0\[6\] \* u16:arg0\[8\]\){more}   = ")
        s.close()


@test
def parts_of_an_input():
    s = pretend.open(build("fields"), args=["a.pln"], files={"a.pln": plan()})
    s.run()
    has(s.origin("file:a.pln[4]", to="compares"), "bytes? 4")
    has(s.origin("file:a.pln[4..5]", to="uses"), r"a\.pln\[4\]", "decision")
    a = str(s.origin("file:a.pln[6..7]", to="compares"))
    assert "bytes 4" not in a, a
    has(s.origin("file:a.pln[9000]", to="compares"), "did not read these bytes")
    try:
        s.origin("file:other.txt", to="compares")
    except pretend.Error as e:
        has(e, "opened no file other.txt. Files that it read: .*a.pln")
    else:
        raise AssertionError("a file that was never opened")
    s.close()


CLEANING = r"""
from pretend import clean_pass, simplify

simplify("x + 2*x", "3*x")

@clean_pass
def product(f):
    for v in f.values("mul"):
        v.name = "product"

@clean_pass
def wrong(f):
    for v in f.values("mul"):
        v.set("add", *v.args)
"""


@test
def hidden_functions_become_readable_and_work():
    opts = ["/GS-"] if WIN else ["-no-pie"]
    for name, count in ("bytecode", 2), ("flat", 1):
        # a new ELF file can only be written for x86-64
        for bits in ("64", "32") if WIN else ("64",):
            s = pretend.open(build(name, *opts, bits=bits))
            old = re.search("printed .*", str(s.run()))[0]
            a = s.lift()
            has(a, f"{count} functions? looks? hidden", "runs byte code in the interpreter" if name == "bytecode" else "flattened: ")
            hidden = [f["at"] for f in a["functions"]]
            has(s.lift("hidden", check=20), f"{count} same as the original in all compared calls, 0 not checked, 0 open, 0 failed")
            s.name(hidden[0], "first_one", type="unsigned (unsigned a, unsigned b)" if name == "bytecode" else "unsigned (const char *text, unsigned n)")
            has(s.lift("first_one"), "^first_one ", "same as the original in 3 calls of the run")
            has(s.teach(CLEANING), "proven", "pass product", "pass wrong")
            has(s.lift("first_one"), "product", r"NOT USED: pass wrong: it changes what the function does.* instead of ")
            has(s.lift("hidden"), r"NOT USED for \d of \d functions?: pass wrong: it changes what")
            out = os.path.join(DIR, f"clean-{name}{bits}" + (".exe" if WIN else ""))
            has(s.clean(out), f"{count} functions? replaced", "run beside the old one.*: the same .* of output and the same end")
            has(open(os.path.splitext(out)[0] + ".h" if WIN else out + ".h", encoding="utf-8").read(), "first_one")
            has(open(os.path.splitext(out)[0] + ".lst" if WIN else out + ".lst", encoding="utf-8").read(), "first_one", "from 0x")
            if not WIN:
                made = open(out, "rb").read()
                assert all(x in made for x in (b"\0.debug_info\0", b"\0.eh_frame_hdr\0", b"pretend new code")), "debug information, unwind data and the record"
            assert re.search("printed .*", str(pretend.open(out).run()))[0] == old
            s.close()


@test
def lift_uses_the_calls_of_every_branch():
    s = pretend.open(build("bytecode", *(["/GS-"] if WIN else ["-no-pie"])))
    s.run()
    first = f"{s.lift()['functions'][0]['at']:#x}"
    has(s.lift(first), "same as the original in 3 calls of the run")
    s.run(at=f"first {first}", set="rcx=9" if WIN else "rdi=9")
    has(s.lift(first, at="main"), r"same as the original in \d+ calls of the run", "calls in other branches were compared as well: t1")
    has(s.lift(first), "calls in other branches were compared as well: main")
    s.close()


def part(section):
    """The text of a section of the guide."""
    return open(os.path.join(ROOT, "docs", "guide.md"), encoding="utf-8").read().split(f"\n## {section}\n")[1].split("\n## ")[0]


def examples(section):
    """The Python code in a section of the guide."""
    return re.findall(r"```python\n(.*?)```", part(section), re.S)


@test
def the_examples_of_the_readme_work():
    if not WIN:
        return "only on Windows"
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    forks = next(c for c in re.findall(r"```python\n(.*?)```", readme, re.S) if "m.each" in c)
    s = pretend.open(build("door", folder="docs/examples"), stdin=b"A" * 16)
    has(s.run(), 'printed "closed')
    names = {"s": s}
    exec(forks, names)
    has(names["m"].run(), 'printed "open')
    s.close()

    s = pretend.open(build("beacon", "/GS-", folder="docs/examples"), args=["20818"])
    has(s.run(), "zktsqpqcgjno.example")
    at = s.lift()["functions"][0]["at"]
    has(s.lift(at, check=50), r"\* 0x19660d \+ 0x3c6ef35f;", r"% 26 \+ 97;", "same as the original in 1 call of the run")
    out = os.path.join(DIR, "clean-beacon.exe")
    has(s.clean(out), "1 function replaced")
    has(pretend.open(out, args=["20900"]).run(), "hsebfreilnnb.example")
    s.close()

    s = pretend.open(build("gate", folder="docs/examples"), stdin=b"AAAAAAAA")
    s.run()
    place = re.search(r"used at (\S+)", str(s.look("strings:welcome")))[1]
    has(s.solve(place), "FOUND", r'input = "jpms.....!"')
    has(s.run(), "the vault code is /tzalt-7")
    s.close()

    relay = build("relay", "advapi32.lib", folder="docs/examples")
    has(pretend.open(relay).run(), "no configuration")
    s = pretend.open(relay, date="2026-03-13 12:00")
    given = [r'file:C:\ProgramData\relay.cfg="x"', r"registry:HKCU\Software\Relay\Level=7"]
    has(s.run(at="start", set=given), "secret meeting at noon")
    s.close()


@test
def answers_given_by_hand_are_traced_and_solved():
    s = pretend.open(build("orders", *(["ws2_32.lib"] if WIN else []), folder="docs/examples"), net="play")
    has(s.run(), "^waiting", 'sent 5 bytes to orders.example.net:4444: "READY"', r"solve s\d+ PLACE --set net")
    # the program is waiting already when the answer comes
    has(s.run(set=['net="' + "A" * 32 + '"']), 'printed "not our server')
    a = s.origin("net", to="compares")
    has(a, r"0x41414141 . 0x4d444331", r"orders\.example\.net:4444 bytes 0 to 3")
    at = re.search(r"(0x[0-9a-f]+) \S+  cmp .*0x4d444331", str(a))[1]
    where = re.search(r"cmp \w* ?\[([^\]]+)\],0x4d444331", str(a))
    if where:
        has(s.origin(f"u32:{where[1]}", at=f"first {at}"), r"orders\.example\.net:4444")
    places = {t: re.search(r"used at (\S+)", str(s.look(f"strings:{t}")))[1] for t in ("sending the", "writing the", "removing it")}
    for text, place in places.items():
        a = s.solve(place, set="net")
        has(a, "FOUND", r"\n +net (=|with \d+ new bytes)")
        has(s.run(), f'printed "{text}')
    s.close()

    # without any answer before: solve makes the first one
    s = pretend.open(build("orders", *(["ws2_32.lib"] if WIN else []), folder="docs/examples"), net="play")
    s.run()
    has(s.solve(places["writing the"]), "FOUND", "net = ")
    has(s.run(), 'printed "writing the file')
    try:
        s.solve(places["writing the"], set=["net", "input"])
        assert False
    except pretend.Error as e:
        has(e, "net can only change alone")
    s.close()


@test
def options_of_a_new_machine_are_explained():
    s = pretend.open(P["crackme"], stdin=b"AAAAAAAAAAAAAAAA\n")
    s.run()
    asked = [({"date": "2026-03-13 12:00"}, "date only works while a file is opened: pretend run FILE --date")]
    if WIN:
        asked.append(({"set": ["time:5s"]}, 'time: is for drivers.*pretend run FILE --date "2026-03-13 12:00"'))
    for options, says in asked:
        try:
            s.run(at="main@0", **options)
            assert False, options
        except pretend.Error as e:
            has(e, says)
    s.close()


@test
def the_anticheat_of_the_readme_is_recovered():
    if not WIN:
        return "only on Windows"
    for bits in "64", "32":
        s = pretend.open(build("anticheat", "/GS-", bits=bits, folder="docs/examples"), args=["1000", "4200", "30", "28", "27"])
        has(s.run(), "kicked, reason 7")
        # with 32 bits printf is on the list as well, since it walks through its format like through byte code
        has(s.lift(), "looks? hidden", "runs byte code in the interpreter")
        at = s.lift()["functions"][0]["at"]
        has(s.lift(at, check=50), r'next: pretend name s\d+ 0x[0-9a-f]+ NAME --type "u32 \(u32 \*a1\)"')
        s.name(at, "check", type="unsigned (const player *p)", types=open(os.path.join(ROOT, "docs", "examples", "player.h")).read())
        has(s.lift("check", check=50), "same as the original in 1 call of the run and [0-9]+ of 50 random calls",
            r"check\(const player \*p\)", r"p->ms;", r"< p->moved_cm;", r"< p->shots \* 50\b",
            r"> 20 && v\d+ \* 85 < p->headshots \* 100\)")
        has(s.look("code:main:1"), r"\n  main:\n")
        out = os.path.join(DIR, f"clean-anticheat{bits}.exe")
        has(s.clean(out), "1 function replaced", "the same .* of output and the same end")
        for args, says in ("1000 900 5 3 1", "fine"), ("1000 100 3 30 26", "kicked, reason 4"), ("1000 100 21 0 0", "kicked, reason 2"):
            has(pretend.open(out, args=args.split()).run(), says)
        s.close()


@test
def the_rules_and_passes_of_the_guide_work():
    if not WIN:
        return "only on Windows"
    rule, passes, versions = examples("Own rules and passes")
    for bits in "64", "32":
        s = pretend.open(build("keyed", "/GS-", bits=bits, folder="docs/examples"))
        old = re.search("printed .*", str(s.run()))[0]
        interpreter = re.search(r"interpreter +(0x\w+)", str(s.lift()))[1]
        right = "= 0;", r"\* 7\) \^ 0xd", "^price .* same as the original in 3 calls of the run and "
        if bits == "64":
            # the compiler made conditions out of the table, and both ways are possible for the engine
            jump = re.search(r"(0x\w+)  ja ", str(s.look(f"code:{interpreter}:40")))[1]
            has(s.teach(rule.replace("@path ", f"@path({jump}) ")), f"path for {jump}")
        else:
            has(s.lift("price"), "OPEN at 0x")
            has(s.teach(rule), "path for every open jump")
        has(s.lift("price", check=20), *right, "only the rule decrypted says where the jump at 0x")

        has(s.teach(passes), "pass inverse_tables", "pass never_taken")
        a = s.lift("level", check=20)
        has(a, r"return \(a1 & 0xf\) \* 3 \+ 1;", "^level .* same as the original in 3 calls of the run and 20 random calls")
        assert "if (" not in str(a) and "NOT USED" not in str(a), a
        out = os.path.join(DIR, f"clean-keyed{bits}.exe")
        has(s.clean(out, functions="price,level"), "2 functions replaced", "the same .* of output and the same end")
        assert re.search("printed .*", str(pretend.open(out).run()))[0] == old

        s.teach(forget="all")
        s.teach(versions)
        has(s.lift("level", check=20), "case 0:", "case 14:", "same as the original in 3 calls of the run and 20 random calls")
        s.teach(forget="all")
        a = s.lift("price", check=20, constant="table:44,key:4", key="r10" if bits == "64" else "rsi")
        has(a, *right)
        assert "only the rule" not in str(a), a
        s.close()


@test
def the_imports_of_the_guide_are_found():
    if not WIN:
        return "only on Windows"
    title = "Imports behind a hash"
    s = pretend.open(build("imports", folder="docs/examples"))
    has(s.run(), r'printed "process \d+ on ')
    trace, table, tries, _ = re.findall(r"^pretend (?!run)(.*)$", part(title), re.M)
    ask = lambda command: tell(*[s.id if w == "s1" else w for w in shlex.split(command)])
    used = re.findall(r"(0x\w+)  ->  0x", ask(trace))
    has(s.origin("ecx", at="first resolve"), r"ecx from 4 bytes at 0x\w+ table = 0xa4128c05")
    has(ask(table), "05 8c 12 a4")
    found = dict(re.findall(r"ecx=(0x\w+) +(0x\w+) ", ask(tries)))
    assert len(used) == 2 and len(found) == 6, (used, found)
    # the addresses in the guide are those of one Windows version, the names are not
    names = lambda text: sorted(re.findall(r"\.dll!(\w+)", str(text)))
    left = names(s.look(", ".join(f"code:{at}:1" for h, at in found.items() if h not in used)))
    assert left == names(part(title)) and len(left) == 4, left
    script = os.path.join(DIR, "names.py")
    with open(script, "w") as f:
        f.write(examples(title)[0])
    assert names(tell("script", s.id, script)) == sorted(left + ["GetComputerNameA", "GetCurrentProcessId"])
    assert s.call("resolve", 0x0145DC2E)["ret"] == 0 != s.call("resolve", 0x0145DC2E, at="first resolve")["ret"]
    s.close()

    exe = build("imports", bits="32", folder="docs/examples")
    s = pretend.open(exe)
    s.run()
    row = s.try_("first resolve", set="u32:esp+4={0x0145dc2e}", until="[esp]", show="eax")["rows"][0]
    has(s.look("eax", at=row["at"]), "kernel32.dll!CreateFileA")
    s.close()
    s = pretend.open(exe, args=["note.txt"])
    s.run()
    has(s.calls(kind="file"), r"created \S*note\.txt")


@test
def an_unpacked_program_needs_a_run_through_all_hidden_functions():
    if not WIN:
        return "only on Windows"
    _, packed = wrapped(build("bytecode", "/GS-"), "packed-bytecode")
    out = os.path.join(DIR, "clean-unpacked.exe")
    s = pretend.open(packed)
    s.run()
    # the calls of imports are hidden too, in functions that no run of this program needs
    hidden = [int(at, 16) for at in re.findall(r"(0x\w+) \S+   runs byte code", str(s.lift(lines=200)))]
    assert len(hidden) == 2, hidden
    s.close()
    s = pretend.open(packed, args=["mix"])
    old = re.search("printed .*", str(s.run()))[0]
    s.lift(hidden[0], check=20)
    try:
        s.clean(out, functions=[hidden[0]])
    except pretend.Error as e:
        has(e, r"NOT WRITTEN, \d+ functions would still run hidden code", "no call of the run entered them", "--force unchecked")
        assert f"LEFT {hidden[0]:#x}" not in str(e)
    else:
        raise AssertionError("a function that never ran stays in the file")
    has(s.clean(out, functions=[hidden[0]], force="unchecked"), "1 function replaced")
    assert re.search("printed .*", str(pretend.open(out, args=["mix"]).run()))[0] == old
    s.close()


@test
def types_with_a_small_result_are_enough():
    for bits in ("64", "32") if WIN else ("64",):
        s = pretend.open(build("crackme", bits=bits), stdin=b"R6tjbbpUP`?1|gS`\n")
        old = re.search("printed .*", str(s.run()))[0]
        out = os.path.join(DIR, f"clean-small{bits}" + (".exe" if WIN else ""))
        at = re.search(r"sub_\w+(?=\(stack_\w+, (v\d+|strlen))", s.lift("main")["code"]) if WIN else ["check"]
        s.name(at[0], "check", type="bool check(const char *s, int n)")
        has(s.lift("check", check=20), "same as the original in 1 call of the run and", r"bool check\(const char \*s, int n\) \{")
        has(s.clean(out, functions=["check"]), "1 function replaced")
        assert re.search("printed .*", str(pretend.open(out, stdin=b"R6tjbbpUP`?1|gS`\n").run()))[0] == old
        s.name("check", type="void check(const char *s, int n)")
        try:
            s.clean(out, functions=["check"])
            raise AssertionError("a result that a caller uses was lost")
        except pretend.Error as e:
            has(e, "the type says that nothing is given back", r'--type "int check\(const char \*s, int n\)" gives it back')
        s.close()


@test
def comparisons_are_shown_without_the_steps_before_them():
    for bits in "64", "32":
        s = pretend.open(build("mixes", bits=bits))
        has(s.run(), 'printed "7 23 11')
        names = ["is_same", "is_number"] + ["is_wide"] * (bits == "64")
        for name, compared in zip(names, (r"a1 [!=]= a2|a2 [!=]= a1", "[!=]= (20818|0x5152)", "[!=]= 0x515200005152")):
            a = s.lift(name, check=20)
            has(a, "same as the original in 1 call of the run")
            has(a["code"], compared)
            assert not re.search(r"\^|\*|>>|rol", a["code"]), a["code"]
        s.close()


@test
def checks_of_the_own_memory_count_as_passed():
    for bits in ("64", "32") if WIN else ("64",):
        s = pretend.open(build("guarded", *(["/GS-"] if WIN else ["-no-pie"]), bits=bits))
        old = re.search("printed .*", str(s.run()))[0]
        both = [f["at"] for f in s.lift("hidden")["functions"]]
        by_clock, checked = sorted(both, key=lambda f: "rdtsc" not in s.lift(f)["code"])
        a = s.lift(checked, check=20)
        has(a, "same as the original in 3 calls of the run and 20 random calls", "checks its own memory", "the same with 32 other clocks", "nothing uses what is read from the clock")
        assert "rdtsc" not in a["code"] and all(c["value"] == 1 and c["clocks"] == 32 for c in a["assumed"]["checks"]), a
        assert "rdtsc" in s.lift(checked, assume="no")["code"]
        s.lift(checked, assume="yes")
        # here the clock really decides
        b = s.lift(by_clock, check=20)
        has(b, "same as the original")
        # the interpreter may stay with its check, but nothing else counts as constant
        known = {(c["at"], c["value"]) for c in a["assumed"]["checks"]}
        assert "rdtsc" in b["code"] and all((c["at"], c["value"]) in known for c in b["assumed"]["checks"]), b
        out = os.path.join(DIR, f"clean-guarded{bits}" + (".exe" if WIN else ""))
        has(s.clean(out, functions=[checked]), "1 function replaced")
        assert re.search("printed .*", str(pretend.open(out).run()))[0] == old
        s.close()


@test
def random_calls_show_where_a_function_goes_that_no_call_entered():
    for bits in ("64", "32") if WIN else ("64",):
        exe = build("guarded", *(["/GS-"] if WIN else ["-no-pie"]), bits=bits)
        s = pretend.open(exe)
        old = re.search("printed .*", str(s.run()))[0]
        checked = max((f["at"] for f in s.lift("hidden")["functions"]), key=lambda f: "rdtsc" not in s.lift(f)["code"])
        inside = re.search("interpreter .*?(0x[0-9a-f]+)", str(s.lift()))[1]
        s.close()
        # this run does not call it
        s = pretend.open(exe, args=["other"])
        ran = str(s.run())
        assert not re.search(r"printed \d", ran)
        a = s.lift(checked, inside=inside, check=20)
        has(a, "same as the original in", "checks its own memory", "no call of the run entered it, 3 random calls", "seen 3 times in random calls")
        assert a["made_up"] == 3 and a["compared"]["run"] == 0 and "rdtsc" not in a["code"], a
        assert not a["open"] and "for (" not in a["code"], a
        # a 32-bit program ends in the 64-bit part of Windows
        last = int(re.search(r"ended .* main@([\d,]+)", ran)[1].replace(",", "")) - 1
        has(s.lift(checked, inside=inside, check=20, at=f"main@{last}"), "same as the original in")
        out = os.path.join(DIR, f"clean-unshown{bits}" + (".exe" if WIN else ""))
        has(s.clean(out, functions=[checked]), "1 function replaced")
        s.close()
        # the new file is also right in the run that does
        assert re.search("printed .*", str(pretend.open(out).run()))[0] == old


@test
def a_search_finds_calls_for_ways_that_random_ones_miss():
    for bits in ("64", "32") if WIN else ("64",):
        s = pretend.open(build("rare", *(["/GS-"] if WIN else ["-no-pie"]), bits=bits))
        s.run()
        for name in "discount", "price":
            assert "search" not in str(s.lift(name))
            a = s.lift(name, check=20)
            has(a, "same as the original in ", r"calls? that a search found, which reached [1-9]\d* more blocks?")
            assert a["compared"]["found"] > 0 and a["compared"]["not_reached"]["blocks"] == 0, a
        s.close()


@test
def calculated_addresses_move_with_the_program():
    for bits in ("64", "32") if WIN else ("64",):
        s = pretend.open(build("places", *(["/GS-"] if WIN else ["-pie", "-fPIE"]), bits=bits))
        old = re.search("printed .*", str(s.run()))[0]
        at = s.look("pick")["values"][0][0]["at"] if not WIN else s.lift()["functions"][0]["at"]
        # the function with the interpreter is only reached by a jump from its neighbor
        has(s.lift(), "1 function looks hidden", f"{at:#x}.* runs byte code in the interpreter")
        s.name(at, "pick", type="unsigned (unsigned a)")
        has(s.lift("pick", check=20), "same as the original in 3 calls of the run and 20 random calls")
        out = os.path.join(DIR, f"clean-places{bits}" + (".exe" if WIN else ""))
        has(s.clean(out, functions=["pick"]), "1 function replaced", "run beside the old one, at 0x")
        assert re.search("printed .*", str(pretend.open(out).run()))[0] == old
        s.close()
    if WIN:
        s = pretend.open(build("places", "/GS-", bits="32"), preferred=True)
        has(s.run(), re.escape(old))
        assert s.lift()["functions"][0]["at"] >> 16 == 0x40


@test
def vectors_with_places_of_their_own_are_compared():
    out = build("lanes", *(["-mavx2", "-mavx512f"] if not WIN else []))
    s = pretend.open(out, arch="alderlake-avx512")
    at = int(re.search(r"at ([0-9a-f]+)", str(s.run())).group(1), 16)
    l = s.lift(at, check=4)
    has(l, "same as the original in 3 calls of the run")
    has(s.lift(at, show="ir"), "(?s)gather.*scatter")


def between():
    exe = build("between", *(["/GS-"] if WIN else []))
    base = lambda s: next(m["base"] for m in s.look("modules")["values"][0] if m["name"].startswith("between"))
    s = pretend.open(exe, args=["at"])
    at = int(re.search(r"at ([0-9a-f]+)", str(s.run())).group(1), 16) - base(s)
    s.close()
    s = pretend.open(exe)
    s.run()
    return s, base(s) + at


@test
def calls_are_compared_up_to_an_exception():
    for bits in ["64", "32"] if WIN else ["64"]:
        exe = build("refuses", bits=bits)
        base = lambda s: next(m["base"] for m in s.look("modules")["values"][0] if m["name"].startswith("refuses"))
        s = pretend.open(exe, args=["at"])
        half = int(re.search(r"half (?:0x)?([0-9a-f]+)", str(s.run()), re.I).group(1), 16) - base(s)
        s.close()
        s = pretend.open(exe)
        s.run()
        has(s.lift(half + base(s)), "same as the original in 6 calls of the run, 3 up to a call that never came back")
        s.close()
        s = pretend.open(exe, args=["at", "end"])
        has(s.run(), "exit code 3 ")
        # in 32 bit the new code finds the function that ends the program, so the whole end is compared
        left = 4 if bits == "64" else 3
        has(s.lift(half + base(s)), f"same as the original in 7 calls of the run, {left} up to a call that never came back")
        s.close()


@test
def what_the_new_code_changes_is_said():
    s, at = between()
    note = "the function called at 0x[0-9a-f]+ gets addresses of a local and of an argument"
    has(s.lift(at), note)
    s.name(at, "both")
    assert len(re.findall(note, str(s.lift(at)))) == 1
    has(s.clean(os.path.join(DIR, "clean-between64" + (".exe" if WIN else "")), functions=[at]), "1 function replaced", "both: " + note)
    s.close()


@test
def force_names_what_it_overrides():
    s, at = between()
    words = ("handlers: ", "address: ", "unchecked: ", "known-wrong: ")
    has(tell("clean", s.id, "--force", ok=False), "--force needs a value", *words)
    for wrong in (True, "all", "handlers,everything"):
        try:
            s.clean(functions=[at], force=wrong)
        except pretend.Error as e:
            has(e, "--force", *words)
        else:
            raise AssertionError(wrong)
    a = s.clean(functions=[at], force=["handlers", "address"])
    has(a, "1 function replaced")
    assert a.get("raw") is None, "the program was sent without save="
    s.close()


def build_library(name, bits, link="", tag=""):
    out, env = os.path.join(DIR, f"{name}{tag}{bits}.dll"), {**os.environ, "LINK": link}
    subprocess.run([r"C:\Program Files\Git\bin\bash.exe", "tools/cl.sh", bits, out.replace("\\", "/"), f"tests/programs/{name}.c", "/LD", "/GS-"], check=True, stdout=subprocess.DEVNULL, cwd=ROOT, env=env)
    return out


def build_driver(name, out):
    env = {**os.environ, "LINK": "/DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB"}
    subprocess.run([r"C:\Program Files\Git\bin\bash.exe", "tools/cl.sh", "64", out.replace("\\", "/"), f"tests/programs/{name}.c", "/GS-", "/kernel"], check=True, stdout=subprocess.DEVNULL, cwd=ROOT, env=env)
    return out


def code_in(path):
    """The time in the header and the first section."""
    with open(path, "rb") as f:
        d = f.read()
    pe = struct.unpack_from("<I", d, 60)[0]
    size, at = struct.unpack_from("<II", d, pe + 24 + struct.unpack_from("<H", d, pe + 20)[0] + 16)
    return d[pe + 4:pe + 12] + d[at:at + size]


@test
def only_the_opened_file_is_cleaned():
    if not WIN:
        return "only on Windows"
    library, driver = (os.path.join(DIR, n) for n in ("leaves-early.dll", "stays-out.sys"))
    shutil.copy(build_library("leaves", "64"), library)
    build_driver("stays_out", driver)
    for f, function in ((library, "twice"), (driver, None)):
        name, out = os.path.basename(f), os.path.join(DIR, "new-" + os.path.basename(f))
        s = pretend.open(f)
        s.run()
        # the file is not loaded any more at the end
        for work in (
            lambda: s.clean(out, only_names=True),
            lambda: s.clean(out, functions=[name], only_names=True),
            lambda: s.lift(),
            lambda: s.lift(name),
            lambda: s.lift(name + "!hidden"),
            *([lambda: s.lift(function)] if function else []),
        ):
            try:
                raise AssertionError(work())
            except pretend.Error as e:
                has(e, re.escape(name) + r" is not loaded at main@[\d,]+. It was from main@[\d,]+ to (main@[\d,]+), so add --at")
                at = re.search(r" to (main@[\d,]+)", str(e))[1]
        assert not os.path.exists(out)
        for functions in (None, [name]):
            s.clean(out, functions=functions, only_names=True, at=at)
            # a reference to the new PDB comes in addition
            assert code_in(out) == code_in(f)
            os.remove(out)
        try:
            raise AssertionError(s.lift("no-such.dll"))
        except pretend.Error as e:
            has(e, r"no file of the program is called no-such\.dll")
        s.close()


@test
def a_new_library_has_to_find_a_place():
    if not WIN:
        return "only on Windows"
    s = pretend.open(build_library("elsewhere", "64"))
    s.run()
    there = int(re.search(r"(0x\w+) .*KernelBase\.dll", str(s.look("modules")))[1], 16)
    s.close()
    # it cannot move and just fits in front of the next library
    lib = build_library("elsewhere", "64", f"/FIXED /DYNAMICBASE:NO /BASE:{there - 0x20000:#x}", "fixed")
    out = os.path.join(DIR, "no-place.dll")
    for by_hand in (True, False):
        s = pretend.open(lib)
        s.run()
        if by_hand:
            s.call("first", '"marble"', 6)
        else:
            s.run()
        s.lift("first", check=20)
        s.clean(out, force="unchecked")
        os.remove(out)
        if by_hand:
            s.close()
            continue
        # the code of many functions needs a section of its own, and some of them are too much
        for at in re.findall(r"^  (0x\w+)  ", str(s.look("names", lines=100)), re.M)[:30]:
            s.lift(at)
        why = r"could not be loaded \(error ERROR_INVALID_ADDRESS: without relocations it only fits to 0x\w+\.\.0x\w+\. KernelBase\.dll has a part of it\)"
        has(s.clean(out, force="unchecked"), "run beside the old one: the same end", rf"LEFT 0x.* with its new code the new program {why}, the old one ends with")
        os.remove(out)
        s.close()


@test
def libraries_get_their_code_back():
    if not WIN:
        return "only on Windows"
    import elsewhere

    for bits in ("64", "32"):
        lib, out = build_library("elsewhere", bits), os.path.join(DIR, f"clean-elsewhere{bits}.dll")
        elsewhere.change(lib)
        s = pretend.open(lib)
        s.run()
        s.call("first", '"marble"', 6)
        s.call("second", "hex:0800000002000000", 2, 0)
        a = s.lift()
        has(a, "2 functions look hidden", " first ", " second ")
        has(s.lift("hidden", check=20), "2 functions: 2 same as the original", " first .* in 1 call of the run", " second .* in 1 call of the run")
        has(s.clean(out), "2 functions replaced", "loaded beside the old one, at 0x.* the same results of 2 calls made by hand", "removed: .one, .two")
        # the old code of `second` starts in what is left of `first`
        a = str(s.clean(out, functions="first"))
        has(a, "1 function replaced", "the same results of 2 calls made by hand", "section .two stays", "removed: .one\n")
        s.close()

        asks = build("asks", bits=bits)
        s = pretend.open(asks, files={"elsewhere.dll": lib}, stdin="marble\n")
        old = re.search("printed .*", str(s.run()))[0]
        has(s.lift(), "no function looks hidden", "elsewhere.dll has functions without code of their own", r"next: pretend lift s\d+ elsewhere.dll")
        has(s.lift("elsewhere.dll"), "2 functions of elsewhere.dll look hidden")
        has(s.lift("elsewhere.dll!hidden", check=20), "2 functions: 2 same as the original", "in 1 call of the run")
        both = os.path.join(DIR, f"clean-both{bits}")
        a = s.clean(both + "/", functions=["elsewhere.dll", "main"], force="unchecked")
        has(a, "elsewhere.dll: 2 functions replaced", "the same .* of output and the same end")
        new = os.path.join(both, os.path.basename(asks))
        new = new if os.path.exists(new) else asks
        has(pretend.open(new, files={"elsewhere.dll": os.path.join(both, "elsewhere.dll")}, stdin="marble\n").run(), re.escape(old))
        try:
            s.clean(both + "/", functions="elsewhere.dll")
            raise AssertionError("a program was overwritten")
        except pretend.Error as e:
            has(e, "exists already")
        has(s.clean(out, functions="elsewhere.dll"), "2 functions replaced", "run beside the old one, at 0x.*: the same .* of output and the same end", "removed: .one, .two")
        s.close()
        has(pretend.open(asks, files={"elsewhere.dll": out}, stdin="marble\n").run(), re.escape(old))


@test
def libraries_keep_their_exports_when_they_are_cleaned():
    if not WIN:
        return "only on Windows"
    for bits in ("64", "32"):
        lib = build_library("flatlib", bits)
        s = pretend.open(lib)
        s.run()
        old = s.call("checksum", '"flattened"')["ret"]
        has(s.lift("hidden", check=20), "1 function: 1 same as the original")
        out = os.path.join(DIR, f"clean-flatlib{bits}.dll")
        has(s.clean(out), "1 function replaced", "loaded beside the old one", "the same results of 1 call made by hand")
        os.remove(out)
        a = json.loads(tell("clean", s.id, "--save", out, "--json"))
        has(a["beside"], "loaded beside the old one", "the same results of 1 call made by hand")
        assert a["same"] is True and "raw" not in a and a["saved"].startswith("saved ") and len(a["functions"]) == 1, a
        new = pretend.open(out)
        new.run()
        assert new.call("checksum", '"flattened"')["ret"] == old
        new.close()
        s.close()


@test
def names_are_kept_and_wrong_rules_refused():
    s = pretend.open(build("bytecode", *(["/GS-"] if WIN else ["-no-pie"])))
    s.run()
    first, second = [f["at"] for f in s.lift()["functions"]]
    has(s.name(types=b"struct pair { int a, b; };", names=f"{first:#x} mix unsigned (unsigned a, unsigned b)  # by hand\n1x\n"), "1 name given, 1 line left out", "line 2")
    has(s.look(f"code:{second:#x}:3"), "s\\d+")
    has(s.look("code:mix:3"), "mix:")
    if WIN:
        code = s.lift("printf", show="raw", lines=400)["code"]
        assert "which the convention keeps" not in code, code
        inside = int(re.findall(r"call code (0x[0-9a-f]+)", code)[-1], 16)
        s.lift(inside)
    has(s.name(), "1 name given", "unsigned int mix.*# by hand")
    s.lift("mix")
    inner = re.search(r"(v\d+): i32 = mul", str(s.lift("mix", show="ir")))[1]
    s.name(f"mix.{inner}", "product")
    s.name(second, "steps", type="unsigned (unsigned a, unsigned b)")
    # recovered again with what is known about the function that it calls, which takes the address of an argument
    if WIN:
        has(s.lift("printf"), "same as the original in")
    has(s.lift("mix", show="ir"), "product")
    text = s.lift("mix")["code"]
    assert re.search(r"\bproduct = .*\* 7;", text), text
    s.name("mix.product", "kept_word")
    assert s.lift("mix")["code"] == re.sub(r"\bproduct\b", "kept_word", text)
    if WIN:
        place = 0x140000000 + inside - s.look("modules")["values"][0][0]["base"]
        has(s.name(place, "by_its_place_in_the_file"), f"{inside:#x}")
        has(s.look(f"code:sub_{place:x}:3"), "by_its_place_in_the_file")
    for bad, says in ('simplify("x ^ y", "x | y")', "is wrong: with"), ('simplify("x +", "x")', "could not be loaded"):
        try:
            s.teach("from pretend import simplify\n" + bad)
        except pretend.Error as e:
            has(e, says)
        else:
            raise AssertionError(bad)
    kept = os.path.join(DIR, "names.pretend")
    tell("note", s.id, "--save", kept)
    again = pretend.open(kept)
    has(again.name(), "kept_word", "mix", "steps")
    has(s.clean(only_names=True, name="names.py"), "a script for IDA with")


@test
def imports_behind_hidden_code_are_used_directly():
    if not WIN:
        return "only on Windows"
    import detour

    def printed(s):
        return re.search("printed .*", str(s.run()))[0]

    for bits in ("64", "32"):
        prog = build("detour", "/GS-", "/MD", bits=bits)
        s = pretend.open(prog)
        s.run()
        a = s.lift("one_more")
        assert not a["of_this_run"] and "(0x" not in a["code"], a
        # what the program filled in itself and protected afterwards is no constant
        a = s.lift("late")
        assert not a["of_this_run"] and a["code"].count("g_") >= 2, a
        s.close()
        done = detour.change(prog)
        assert done["call"] and done["jump"] and (done["load"] or bits == "32"), done
        out = os.path.join(DIR, f"clean-detour{bits}.exe")
        for which in ["mix"], ["late", "one_more"], "hidden":
            s = pretend.open(prog)
            old = printed(s)
            a = s.clean(out, functions=which)
            has(a, "run beside the old one, at 0x.* also on another machine")
            if "late" not in which:
                has(a, "removed: .far", r"stubs to imports no longer go through hidden code", r"\d+ places in ordinary code that used imports through hidden code")
            for seed in 1, 2, 3:
                new = pretend.open(out, seed=seed)
                assert printed(new) == old
                new.close()
            s.close()


@test
def the_order_of_the_functions_does_not_matter():
    if not WIN:
        return "only on Windows"
    import detour

    def made(*order):
        s = pretend.open(prog)
        s.run()
        for which in order:
            a = s.clean(out, functions=which)
        s.close()
        return [f["at"] for f in a["functions"]], re.findall(r"removed: .*|section .* stays|LEFT .*", str(a))

    for bits in ("64", "32"):
        prog = build("detour", "/GS-", "/MD", bits=bits, tag="-order")
        detour.change(prog)
        out = os.path.join(DIR, f"clean-order{bits}.exe")
        # main relies on what `mix` keeps once it is known, so the new `mix` keeps the same
        one_by_one = made(["mix"], ["late", "one_more"], "hidden")
        new = pretend.open(out, seed=2)
        has(new.run(), 'printed ".* 53')
        new.close()
        at_once = made("hidden")
        assert one_by_one == at_once and "removed: .far" in at_once[1], (one_by_one, at_once)


def main():
    global P
    sys.stdout.reconfigure(errors="replace")
    only = sys.argv[1:]
    P = {n: build(n) for n in ["crackme", "listen", "start", "fault", "locks", "serial", "picture", "settings"] + ([] if WIN else ["crash", "fetch"])}
    good = 0
    todo = [t for t in TESTS if not only or any(o in t.__name__ for o in only)]
    try:
        for t in todo:
            b = time.time()
            try:
                note = t()
                good += 1
                print(f"ok {t.__name__}  {time.time() - b:.1f}s{'  (' + note + ')' if note else ''}", flush=True)
            except Exception:
                print(f"FAILED {t.__name__}\n    " + traceback.format_exc().replace("\n", "\n    "), flush=True)
            tell("open", "--close", "all", ok=False)
    finally:
        subprocess.run([PROGRAM, "stop"], capture_output=True, timeout=30)
        time.sleep(0.3)
        shutil.rmtree(DIR, ignore_errors=True)
    print(f"{good} of {len(todo)} passed")
    return good != len(todo)


if __name__ == "__main__":
    sys.exit(main())
