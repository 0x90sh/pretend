import asyncio, bz2, concurrent.futures, ctypes, dataclasses, difflib, email.message, fractions, hashlib, heapq, hmac
import http.server, io, itertools, json, logging, lzma, mmap, multiprocessing, os, pickle, select, signal, socket, sqlite3
import statistics, struct, subprocess, sys, tarfile, tempfile, textwrap, threading, unicodedata, urllib.request, uuid
import xml.etree.ElementTree as ET
import zipfile


@dataclasses.dataclass(order=True)
class Job:
    rank: int
    name: str = dataclasses.field(compare=False)


PARENT = int(os.environ.get("WORK_PARENT", "0")) or os.getpid()


def square(n):
    return n * n, os.getpid() != PARENT


def main():
    os.environ["WORK_PARENT"] = str(PARENT)
    size = 60
    cost = [[(x * 7 + y * 13 + x * y) % 10 + 1 for x in range(size)] for y in range(size)]
    best, heap = {(0, 0): 0}, [(0, 0, 0)]
    while heap:
        d, x, y = heapq.heappop(heap)
        if d > best[x, y]:
            continue
        for a, b in ((x + 1, y), (x, y + 1), (x - 1, y), (x, y - 1)):
            if 0 <= a < size and 0 <= b < size and d + cost[b][a] < best.get((a, b), 1 << 30):
                best[a, b] = d + cost[b][a]
                heapq.heappush(heap, (best[a, b], a, b))
    print("way", best[size - 1, size - 1], sum(best.values()))

    data = ("the quick brown fox jumps over the lazy dog " * 400).encode()
    for m in (bz2, lzma):
        z = m.compress(data)
        print(m.__name__, len(z), hashlib.blake2b(z, digest_size=8).hexdigest(), m.decompress(z) == data)
    print(hashlib.scrypt(b"pw", salt=b"salt", n=1024, r=8, p=1, dklen=16).hex(), hmac.new(b"k", data, "sha512").hexdigest()[:20])
    print(hashlib.pbkdf2_hmac("sha256", b"pw", b"salt", 5000).hex()[:32])

    with tempfile.TemporaryDirectory() as d:
        old = os.getcwd()
        os.chdir(d)
        db = sqlite3.connect("a.db")
        db.execute("pragma journal_mode=wal")
        db.execute("create table w(word text, n int)")
        with db:
            db.executemany("insert into w values(?,?)", ((w, i) for i, w in enumerate(data.decode().split())))
        db.execute("create index i on w(word)")
        print(db.execute("select word, count(*), avg(n) from w group by word order by word limit 3").fetchall())
        second = sqlite3.connect("a.db")
        print(second.execute("select max(n) over (partition by word) from w order by n limit 1").fetchone(), sorted(os.listdir()))
        second.close()
        db.close()
        with zipfile.ZipFile("a.zip", "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(zipfile.ZipInfo("in/one.txt", (2026, 1, 2, 3, 4, 6)), data)
        with zipfile.ZipFile("a.zip") as z:
            print(z.testzip(), os.path.getsize("a.zip"))
        with tarfile.open("a.tar.xz", "w:xz") as t:
            t.add("a.zip")
        with tarfile.open("a.tar.xz") as t:
            print(t.getnames())
        with open("m", "wb") as f:
            f.write(bytes(8192))
        with open("m", "r+b") as f, mmap.mmap(f.fileno(), 0) as m:
            m[4090:4100] = b"over pages"
            m.flush()
            with open("m", "rb") as g:
                print(m.find(b"pages"), g.read()[4090:4100])
        os.makedirs("x/y/z")
        with open("x/y/ü.txt", "w", encoding="utf-8") as f:
            f.write("ß\n")
        print([(sorted(a), len(b)) for _, a, b in os.walk("x")])
        os.replace("m", "x/m")
        print(os.stat("x/m").st_size, os.path.exists("m"))
        os.chdir(old)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(201)
            self.end_headers()
            self.wfile.write(body[::-1])

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def ask(i):
        with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{srv.server_port}/", data=f"number {i}".encode())) as r:
            return r.status, r.read().decode()

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        print(list(pool.map(ask, range(6))))
    srv.shutdown()

    async def echo():
        async def serve(r, w):
            while line := await r.readline():
                w.write(line.upper())
                await w.drain()
            w.close()

        s = await asyncio.start_server(serve, "127.0.0.1", 0)

        async def client(n):
            r, w = await asyncio.open_connection(*s.sockets[0].getsockname())
            out = []
            for i in range(3):
                w.write(f"c{n} l{i}\n".encode())
                out.append((await r.readline()).decode().strip())
            w.close()
            return out

        res = await asyncio.gather(*(client(i) for i in range(5)))
        s.close()
        try:
            await asyncio.wait_for(asyncio.sleep(9), 0.05)
        except asyncio.TimeoutError:
            res.append("late")
        return res

    print(asyncio.run(echo()))

    a, b = socket.socketpair()
    a.sendall(b"x" * 1000)
    print(select.select([b], [], [], 1)[0] == [b], len(b.recv(4096)))
    with multiprocessing.get_context("spawn").Pool(2) as pool:
        print(pool.map(square, range(7)))
    child = "import sys\nfor l in sys.stdin: print(l.strip()[::-1], flush=True)"
    p = subprocess.Popen([sys.executable, "-c", child], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    print(p.communicate("abc\ndef\n")[0].split(), p.returncode)

    log = io.StringIO()
    logging.basicConfig(stream=log, format="%(levelname)s %(name)s %(message)s", level=logging.INFO)
    logging.getLogger("a.b").warning("low %s", "disk")
    print(log.getvalue().strip())
    signal.signal(signal.SIGINT, lambda s, f: print("signal", s))
    signal.raise_signal(signal.SIGINT)
    c = ctypes.CDLL("msvcrt" if os.name == "nt" else None)
    kind = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int))
    v = (ctypes.c_int * 9)(5, 2, 8, 1, 9, 3, 7, 4, 6)
    c.qsort(v, ctypes.c_size_t(9), ctypes.c_size_t(4), kind(lambda x, y: x[0] - y[0]))
    print(list(v), c.abs(-5))
    e = email.message.EmailMessage()
    e["Subject"], e["To"] = "Grüezi", "a@example.invalid"
    e.set_content("text\n")
    print(e.as_string().splitlines()[0], uuid.uuid5(uuid.NAMESPACE_DNS, "example.org"))
    t = ET.fromstring("<a><b n='1'/><b n='2'>x</b></a>")
    print([x.attrib for x in t.iter("b")], ET.tostring(t).decode())
    print(unicodedata.normalize("NFD", "é").encode(), unicodedata.name("€"), "İ".lower().encode(), "ß".upper())
    print(statistics.stdev([1, 2, 3.5]), fractions.Fraction(3, 7) + 1, round(2.675, 2), 7 // -2, struct.pack("<hq", -2, 1 << 40).hex())
    print("\n".join(difflib.unified_diff("a b c".split(), "a x c".split(), lineterm="")))
    print(textwrap.fill("words " * 12, 30), json.dumps({"é": [1.5, None, True]}), pickle.loads(pickle.dumps(Job(1, "n"), 5)))
    print(sorted([Job(2, "b"), Job(1, "a")])[0].name, len(list(itertools.permutations(range(7)))))

    def deep(n):
        return deep(n + 1)

    try:
        deep(0)
    except RecursionError as x:
        print(type(x).__name__, x)
    try:
        exec("x = (1,\n2")
    except SyntaxError as x:
        print(x.msg, x.lineno)
    sys.stdout.flush()
    os._exit(7)


if __name__ == "__main__":
    main()
