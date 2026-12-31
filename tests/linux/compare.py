"""Runs system tools of a Linux host natively and in the emulator and compares their output.

    PRETEND_BIN=... PRETEND_PLACE=here python3 tests/linux/compare.py [TEXT] [-v]

TEXT selects the commands that contain it, -v also lists those with equal output. PRETEND_BIN is the
program `pretend`. The commands run on the host, so only programs of the system itself may be added.
"""
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../python"))
import pretend

TEXT = "".join(f"{(i * 7919) % 1000:03d} line {i} {'abc xyz'[i % 7:]} ß\n" for i in range(3000)).encode()
BIN = bytes((i * i >> 3 ^ i) & 255 for i in range(200_000))
JSON = b'{"a": [1, 2.5, {"b": null}], "c": "x\\u00e9"}'
PROG = b"""#include <stdio.h>
int f(int n) { return n < 2 ? n : f(n - 1) + f(n - 2); }
int main(void) { printf("%d\\n", f(20)); return 3; }
"""
FILES = {"t.txt": TEXT, "b.bin": BIN, "j.json": JSON, "p.c": PROG}
PY = r"""
import hashlib,re,json,zlib,math,random,collections
random.seed(5); d=open('b.bin','rb').read()
print(hashlib.sha256(d).hexdigest(), zlib.crc32(d), len(zlib.compress(d)))
print(sorted(collections.Counter(re.findall(r'\w+', open('t.txt').read())).items())[:5])
print(math.sin(1.5), random.random(), json.load(open('j.json')))
"""
THREADS = r"""
import threading,queue
q=queue.Queue()
t=[threading.Thread(target=lambda i=i:q.put(i*i)) for i in range(8)]
[x.start() for x in t];[x.join() for x in t]
print(sorted(q.queue))
"""
SOCKET = r"""
import socket,threading
s=socket.create_server(('127.0.0.1',0))
def f():
  c,_=s.accept();c.sendall(c.recv(99)[::-1]);c.close()
t=threading.Thread(target=f);t.start()
c=socket.create_connection(s.getsockname());c.sendall(b'hello');print(c.recv(99));t.join()
"""
ASYNC = r"""
import asyncio
async def f(i):
  await asyncio.sleep(0.01*i);return i
async def m(): print(await asyncio.gather(*map(f,range(5))))
asyncio.run(m())
"""
SHELL = r"""
for i in 1 2 3; do echo $i | tr 1-3 a-c; done
x=$(cat t.txt | head -100 | sort | md5sum); echo $x
[[ abc =~ b(.) ]] && echo ${BASH_REMATCH[1]}
printf '%05d\n' 42; exit 7
"""
PERL = r"""my %h; $h{$_ % 97} += $_ for 1..20000; print join(',', map {"$_=$h{$_}"} sort {$a<=>$b} keys %h), "\n"; printf "%.12f\n", exp(1.5);"""
NODE = "const c=require('crypto');console.log(c.createHash('sha1').update('x').digest('hex'),[3,1,2].sort(),1n<3n)"
CASES = [
    ["sort", "t.txt"], ["sort", "-rn", "-k3", "t.txt"], ["sha256sum", "b.bin"], ["md5sum", "b.bin", "t.txt"], ["base64", "b.bin"],
    ["awk", "{s+=$1; c[$3%10]++} END {print s; for(i=0;i<10;i++) print i, c[i]}", "t.txt"],
    ["sed", "-n", r"s/line \([0-9]*\)/<\1>/p", "t.txt"], ["grep", "-nE", "^00[0-9].*xyz", "t.txt"], ["wc", "t.txt", "b.bin"],
    ["od", "-A", "x", "-t", "x1z", "b.bin"], ["tr", "a-z", "A-Z"], ["cut", "-c1-5", "t.txt"], ["perl", "-e", PERL],
    ["python3", "-c", PY], ["python3", "-c", THREADS], ["python3", "-c", SOCKET], ["python3", "-c", ASYNC],
    ["python3", "-c", "import subprocess;print(subprocess.run(['sort','-u'],input=b'b\\na\\nb\\n',capture_output=True))"],
    ["bash", "-c", SHELL], ["bash", "-c", "trap 'echo got it' USR1; kill -USR1 $$; (sleep 0.2; echo child) & wait; echo done"],
    ["sh", "-c", "seq 1 2000 | paste -sd+ | bc"], ["gzip", "-9nc", "t.txt"], ["xz", "-c", "t.txt"], ["bzip2", "-c", "b.bin"],
    ["tar", "--mtime=@0", "--owner=0", "--group=0", "--mode=644", "-cf", "-", "t.txt", "j.json"],
    ["sh", "-c", "gzip -nc b.bin | gzip -dc | cmp - b.bin && echo same"], ["openssl", "dgst", "-sha512", "b.bin"],
    ["openssl", "enc", "-aes-256-cbc", "-K", "00" * 32, "-iv", "11" * 16, "-in", "t.txt", "-a"],
    ["find", ".", "-name", "*.txt"], ["stat", "-c", "%s %F", "b.bin"], ["diff", "t.txt", "j.json"], ["xxd", "j.json"], ["bc", "-l"],
    ["dc", "-e", "2 200 ^ p"], ["factor", "1234567890123456789"], ["seq", "-s", ",", "1", "3", "100"],
    ["gcc", "-O2", "-S", "-o", "-", "p.c"], ["sh", "-c", "gcc -O1 -o p p.c && ./p; echo $?"], ["node", "-e", NODE],
    ["busybox", "sh", "-c", "echo hi | busybox sha1sum; busybox expr 6 \\* 7"], ["env", "-i", "A=1", "env"],
    ["date", "-u", "-d", "@86400", "+%F %T"], ["ls", "-1"], ["nl", "j.json"], ["strings", "-n", "8", "/bin/true"],
    ["readelf", "-h", "/bin/true"], ["objdump", "-d", "/bin/true"], ["file", "b.bin", "j.json"], ["git", "--version"],
    ["make", "--version"], ["cmp", "t.txt", "b.bin"], ["ld", "--version"], ["gdb", "--version"], ["split", "--version"],
    ["sqlite3", ":memory:", "create table t(a,b); insert into t values(1,'x'),(2,'y'); select sum(a),group_concat(b) from t;"],
]
INPUT = {"tr": TEXT, "bc": b"scale=30; 4*a(1)\n2^100\n"}


def b64(b):
    return pretend.base64.b64encode(b).decode()


def one(c, args):
    data = INPUT.get(args[0], b"")
    path = next((p for d in ("/usr/bin", "/bin") if os.path.exists(p := f"{d}/{args[0]}")), None)
    if not path:
        return "MISSING", ""
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/home/alex", "USER": "alex"}
    with tempfile.TemporaryDirectory() as d:
        for n, b in FILES.items():
            with open(f"{d}/{n}", "wb") as f:
                f.write(b)
        real = subprocess.run([path] + args[1:], input=data, capture_output=True, cwd=d, env=env)
    t = time.time()
    with open(path, "rb") as f:
        body = f.read()
    a = c.do("open", file={"name": args[0], "b64": b64(body)}, path=path, args=args[1:], stdin=data, cwd="/home/alex",
             files=[{"path": n, "b64": b64(b)} for n, b in FILES.items()], env=[f"{k}={v}" for k, v in env.items()])
    s = pretend.Session(c, a["session"])
    try:
        r = s.run(time=60)
        out = pretend.base64.b64decode(s.look("output").data["raw"]["b64"])
        err = pretend.base64.b64decode(s.look("errors").data["raw"]["b64"])
    finally:
        c.do("open", close=s.id)
    took = f"{r['count']:,} instructions, {time.time() - t:.1f} s"
    if r["state"] != "ended":
        return "STOPPED", f"{took}\n{r}  errors {err[-300:]!r}"
    if out != real.stdout:
        n = next((i for i, (x, y) in enumerate(zip(out, real.stdout)) if x != y), min(len(out), len(real.stdout)))
        n = max(0, n - 40)
        return "DIFFERENT", f"{took}\n  host     {real.stdout[n:n + 100]!r}\n  emulator {out[n:n + 100]!r}\n  errors {err[-300:]!r}"
    if f"exit code {real.returncode & 255} " not in str(r):
        return "DIFFERENT", f"{took}\n  host exit code {real.returncode}, {str(r).splitlines()[0]}, errors {err[-300:]!r}"
    return "same", took


def main():
    want = next((x for x in sys.argv[1:] if x != "-v"), "")
    todo, rows, lock = queue.Queue(), [], threading.Lock()
    for x in CASES:
        if want in " ".join(x):
            todo.put(x)

    def work():
        c = pretend.Connection()
        while True:
            try:
                a = todo.get_nowait()
            except queue.Empty:
                return
            try:
                r = one(c, a)
            except Exception as e:
                r = ("BROKEN", f"{type(e).__name__}: {e}")
                c = pretend.Connection()
            with lock:
                rows.append(r[0])
                if r[0] != "same" or want or "-v" in sys.argv:
                    print(f"{r[0]:<10} {' '.join(a)[:100]!r}   {r[1]}", flush=True)

    t = [threading.Thread(target=work) for _ in range(6)]
    [x.start() for x in t]
    [x.join() for x in t]
    print({k: rows.count(k) for k in sorted(set(rows))})


main()
