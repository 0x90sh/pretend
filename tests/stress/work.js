// A long day in Node. It prints the same everywhere, so a run in the machine can be compared.
const cp = require('child_process'), crypto = require('crypto'), events = require('events'), fs = require('fs'), http2 = require('http2');
const net = require('net'), os = require('os'), path = require('path'), rl = require('readline'), stream = require('stream/promises');
const util = require('util'), vm = require('vm'), zlib = require('zlib'), { Transform, Readable } = require('stream');
const { Worker, isMainThread, workerData } = require('worker_threads');
const say = (...a) => console.log(...a);

async function main() {
  const order = [];
  setTimeout(() => order.push('timer'), 0);
  setImmediate(() => order.push('immediate'));
  process.nextTick(() => order.push('tick'));
  Promise.resolve().then(() => order.push('promise'));
  await new Promise(r => setTimeout(r, 30));
  say(order.slice(0, 2), order.length);

  // files and streams
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'w-')), at = n => path.join(d, n);
  const lines = Array.from({ length: 20000 }, (_, i) => `${i},${(i * 7919) % 1009},row ${i}`).join('\n');
  await stream.pipeline(Readable.from([lines]), zlib.createGzip(), fs.createWriteStream(at('a.gz')));
  let n = 0, sum = 0;
  for await (const l of rl.createInterface({ input: fs.createReadStream(at('a.gz')).pipe(zlib.createGunzip()) })) {
    n++;
    sum += +l.split(',')[1];
  }
  say(n, sum);
  const up = new Transform({ transform(c, e, f) { f(null, c.toString().toUpperCase()); } });
  await stream.pipeline(Readable.from(['one ', 'two']), up, fs.createWriteStream(at('b')));
  say(fs.readFileSync(at('b'), 'utf8'));
  fs.mkdirSync(at('x/y'), { recursive: true });
  await fs.promises.copyFile(at('b'), at('x/y/c'));
  fs.renameSync(at('x/y/c'), at('x/ä'));
  say(fs.readdirSync(d, { recursive: true }).map(x => x.replace(/\\/g, '/')).sort(), fs.statSync(at('x/ä')).size);
  try { fs.readFileSync(at('none')); } catch (e) { say(e.code, e.syscall); }
  fs.rmSync(d, { recursive: true });

  // keys and secrets
  const k = crypto.scryptSync('pw', 'salt', 32, { N: 1024 });
  const c = crypto.createCipheriv('aes-256-gcm', k, Buffer.alloc(12)), x = Buffer.concat([c.update('secret'), c.final()]);
  say(k.toString('hex').slice(0, 20), x.toString('hex'), c.getAuthTag().toString('hex'));
  const p = crypto.createDecipheriv('aes-256-gcm', k, Buffer.alloc(12));
  p.setAuthTag(c.getAuthTag());
  say(p.update(x, null, 'utf8') + p.final('utf8'));
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  say(crypto.verify('sha256', Buffer.from('m'), publicKey, crypto.sign('sha256', Buffer.from('m'), privateKey)));

  // connections
  const srv = net.createServer(s => s.on('data', b => s.write(b.toString().split('').reverse().join('')))).listen(0, '127.0.0.1');
  await events.once(srv, 'listening');
  const s = net.connect(srv.address().port, '127.0.0.1');
  s.write('hello');
  say((await events.once(s, 'data'))[0].toString());
  s.destroy();
  srv.close();
  const h = http2.createServer();
  h.on('stream', (st, hd) => { st.respond({ ':status': 200, 'x-path': hd[':path'] }); st.end('h2 body'); });
  h.listen(0, '127.0.0.1');
  await events.once(h, 'listening');
  const cl = http2.connect(`http://127.0.0.1:${h.address().port}`), rq = cl.request({ ':path': '/z' });
  const [hd] = await events.once(rq, 'response');
  let body = '';
  for await (const b of rq) body += b;
  say(hd['x-path'], body);
  cl.close();
  h.close();

  // other processes and threads
  const kid = cp.fork(__filename, ['child']), gone = events.once(kid, 'exit');
  kid.send([1, 2, 39]);
  say((await events.once(kid, 'message'))[0], (await gone)[0]);
  say(cp.execFileSync(process.execPath, ['-p', '6*7+process.argv.length'], { encoding: 'utf8' }).trim(), cp.spawnSync(process.execPath, ['-e', 'process.exit(9)']).status);
  const sh = new SharedArrayBuffer(8), v = new Int32Array(sh);
  await Promise.all([0, 1, 2].map(() => events.once(new Worker(__filename, { workerData: sh }), 'exit')));
  say(v[0], v[1]);

  // things the compiler has to give up and do again
  function add(a, b) { return a + b; }
  let r = 0;
  for (let i = 0; i < 300000; i++) r = add(r, i % 3);
  r = add(r, 'x');
  for (let i = 0; i < 5; i++) r = add(r, i);
  say(r);
  const f = new Float64Array(4096).map((_, i) => Math.sin(i)), g = new Float64Array(4096);
  for (let q = 0; q < 200; q++) for (let i = 0; i < 4096; i++) g[i] = g[i] * 0.5 + f[(i * 17 + q) & 4095];
  say(g.reduce((a, b) => a + b, 0).toFixed(9));
  class Leaf { constructor(k) { this.k = k; this.l = this.r = null; } }
  const root = new Leaf(2 ** 30);
  for (let i = 0, z = 12345; i < 20000; i++) {
    z = (z * 16807) % 2147483647;
    for (let c = root; ;) {
      const s = z < c.k ? 'l' : 'r';
      if (!c[s]) { c[s] = new Leaf(z); break; }
      c = c[s];
    }
  }
  const depth = t => t ? 1 + Math.max(depth(t.l), depth(t.r)) : 0;
  say(depth(root));

  // the language itself
  const day = new Date(Date.UTC(2026, 6, 1, 12));
  say(new Intl.DateTimeFormat('en-GB', { dateStyle: 'full', timeStyle: 'long', timeZone: 'Europe/Zurich' }).format(day), 'ä'.localeCompare('b', 'de'));
  say(util.inspect(new Map([[{ a: 1 }, new Set([1n, Symbol('s')])]]), { depth: 4 }), structuredClone({ d: new Date(0), r: /x/gi }));
  say(vm.runInNewContext('var q = 5; [...Array(q).keys()].map(x => x ** 2).join()', {}), 2n ** 127n % 1000007n, parseFloat('1e-7'), (25).toString(36));
  say('x1y22'.replace(/(?<=[a-z])(?<n>\d+)/g, (...m) => `<${m.at(-1).n}>`), new Proxy({}, { get: (_, k) => k }).any);
  function* gen() { try { yield 1; yield 2; } finally { say('closed'); } }
  for (const q of gen()) { say(q); break; }
  const deep = i => deep(i + 1);
  try { deep(0); } catch (e) { say(e.constructor.name); }
  try { null.x; } catch (e) { say(e.message, e.stack.split('\n').length > 2); }
  process.on('exit', c => say('exit', c));
  process.exitCode = 4;
}

if (!isMainThread) {
  const a = new Int32Array(workerData);
  for (let i = 0; i < 1000; i++) Atomics.add(a, 0, 1);
  Atomics.add(a, 1, 1);
} else if (process.argv[2] === 'child') {
  process.on('message', m => {
    process.send({ sum: m.reduce((x, y) => x + y, 0) });
    process.disconnect();
  });
} else main();
