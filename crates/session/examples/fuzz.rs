//! Fuzzes everything that reads files, tables, commands and saved sessions: `cargo run --release -p
//! pretend-session --example fuzz -- [files|names|commands|lines|saves]... [--rounds N] [--seed N]
//! [--case N] [--jobs N] [--with FOLDER]`. A case depends only on the seed and its number, so
//! `--case` repeats it.

use pretend_os::elf::Elf;
use pretend_os::pe::Pe;
use pretend_session::engine::{serve, Caller, Engine, Roots};
use pretend_session::look::{b64, unb64};
use pretend_session::table::{self, Ty};
use serde_json::{json, Value};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const AREAS: [&str; 5] = ["files", "names", "commands", "lines", "saves"];
const PATIENCE: Duration = Duration::from_secs(3);
const NOTICE: Duration = Duration::from_secs(6);
/// The memory limit for one case. Dumping a program with the largest allowed image of 256 MB takes
/// about 2300 MB for the image, its base64 form and the text of the answer.
const ROOM: u64 = 2500 << 20;
const TOP: u64 = 10 << 30;

struct Counted;
static USED: AtomicU64 = AtomicU64::new(0);
static MOST: AtomicU64 = AtomicU64::new(0);
fn take(n: usize) -> bool {
    let now = USED.fetch_add(n as u64, Relaxed) + n as u64;
    if now > TOP {
        USED.fetch_sub(n as u64, Relaxed);
        return false;
    }
    MOST.fetch_max(now, Relaxed);
    true
}

unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if take(l.size()) {
            System.alloc(l)
        } else {
            std::ptr::null_mut()
        }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        if take(l.size()) {
            System.alloc_zeroed(l)
        } else {
            std::ptr::null_mut()
        }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        USED.fetch_sub(l.size() as u64, Relaxed);
        System.dealloc(p, l)
    }
}

#[global_allocator]
static COUNTED: Counted = Counted;

struct Rng(u64);
impl Rng {
    fn new(seed: u64, area: &str, case: u64) -> Rng {
        let mut h = seed ^ 0x9e37_79b9_7f4a_7c15;
        for b in area.bytes().map(u64::from).chain([case]) {
            h = (h ^ b).wrapping_mul(0x2545_f491_4f6c_dd1d);
            h ^= h >> 29
        }
        Rng(h | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 8) as usize % n.max(1)
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn of<'a, T: ?Sized>(&mut self, v: &[&'a T]) -> &'a T {
        v[self.below(v.len())]
    }

    fn odd(&mut self) -> u64 {
        match self.below(12) {
            0 => 0,
            1 => u64::MAX,
            2 => self.below(16) as u64,
            3 => 1 << self.below(64),
            4 => (1u64 << self.below(64)).wrapping_sub(1),
            5 => (1u64 << self.below(64)).wrapping_neg(),
            6 => self.next(),
            7 => self.next() as u32 as u64,
            8 => i64::MAX as u64 - self.below(3) as u64,
            9 => 0x7fff_ffff + self.below(3) as u64,
            10 => [0xfff, 0x1000, 0x1001, 0x7fff_ffff_f000, 0x8000_0000_0000, 0xffff_0000][self.below(6)],
            _ => self.below(70_000) as u64,
        }
    }
}

fn put(d: &mut [u8], at: usize, v: u64, n: usize) {
    if let Some(b) = d.get_mut(at..at + n) {
        b.copy_from_slice(&v.to_le_bytes()[..n])
    }
}

fn rel(d: &mut Vec<u8>, op: &[u8], to: usize) {
    d.extend(op);
    let v = (to as i64 - d.len() as i64 - 4) as i32;
    d.extend(v.to_le_bytes())
}

fn code(wide: bool, at: usize, text: u64) -> (Vec<u8>, [usize; 3]) {
    let mut d = vec![0u8; at];
    let g = d.len();
    if wide {
        d.extend([0x48, 0x83, 0xec, 0x18, 0xb8, 1, 0, 0, 0, 0x89, 0xc7, 0xbe]);
        d.extend((text as u32).to_le_bytes());
        d.extend([0xba, 3, 0, 0, 0, 0x0f, 0x05, 0x31, 0xc0, 0x48, 0x83, 0xc4, 0x18, 0xc3])
    } else {
        d.extend([0x83, 0xec, 0x18, 0xb8, 4, 0, 0, 0, 0xbb, 1, 0, 0, 0, 0xb9]);
        d.extend((text as u32).to_le_bytes());
        d.extend([0xba, 3, 0, 0, 0, 0xcd, 0x80, 0x31, 0xc0, 0x83, 0xc4, 0x18, 0xc3])
    }
    let f = d.len();
    d.extend(if wide {
        &[0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10][..]
    } else {
        &[0x55, 0x89, 0xe5, 0x83, 0xec, 0x10]
    });
    rel(&mut d, &[0xe8], g);
    d.extend([0xc9, 0xc3]);
    let s = d.len();
    d.extend([0x31, 0xed]);
    rel(&mut d, &[0xe8], f);
    d.extend(if wide {
        &[0x89, 0xc7, 0xb8, 60, 0, 0, 0, 0x0f, 0x05][..]
    } else {
        &[0x89, 0xc3, 0xb8, 1, 0, 0, 0, 0xcd, 0x80]
    });
    (d.split_off(at), [g, f, s])
}

fn frame_ops(r: &mut Rng, wild: bool) -> Vec<u8> {
    let mut v = vec![0x0e, 16, 0x86, 2, 0x43, 0x0d, 6];
    if wild {
        for _ in 0..r.below(40) {
            let op = if r.one_in(4) {
                r.next() as u8
            } else {
                r.of(&[
                    &0u8, &1, &2, &3, &4, &5, &6, &7, &8, &9, &10, &10, &10, &11, &12, &13, &14, &15, &16, &17, &18,
                    &19, &20, &21, &22, &0x2e, &0x2f, &0x41, &0x86,
                ])
                .to_owned()
            };
            v.push(op);
            for _ in 0..r.below(4) {
                match r.below(4) {
                    0 => v.extend([0xff; 9]),
                    1 => v.push(0x7f),
                    _ => v.push(r.next() as u8 & if r.one_in(3) { 0xff } else { 0x1f }),
                }
            }
        }
    }
    v
}

/// A small ELF program with every table that the readers parse. With `wild` the tables make no
/// sense.
fn elf(r: &mut Rng, wide: bool, wild: bool, loader: Option<&str>) -> Vec<u8> {
    let w = if wide { 8 } else { 4 };
    let base = 0x40_0000u64;
    let mut d = vec![0u8; 0x400];
    let text = d.len();
    d.extend(b"ok\n\0");
    let start = d.len().next_multiple_of(16);
    let (c, f) = code(wide, start, base + text as u64);
    d.resize(start, 0);
    d.extend(c);
    let stubs = d.len().next_multiple_of(16);
    d.resize(stubs, 0xcc);
    let table = stubs + 64;
    for i in 0..4 {
        let slot = table + i * w;
        d.extend([0xff, 0x25]);
        let v = if wide { (slot as i64 - d.len() as i64 - 4) as u32 } else { base as u32 + slot as u32 };
        d.extend(v.to_le_bytes());
        d.resize(stubs + (i + 1) * 16, 0xcc)
    }
    for i in 0..4 {
        let to = if wild { stubs + 16 * r.below(4) } else { f[i % 3] };
        d.extend(&(base + to as u64).to_le_bytes()[..w])
    }
    let code_end = d.len();
    let mut names = vec![0u8];
    let mut name = |s: &[u8]| {
        let at = names.len();
        names.extend(s);
        names.push(0);
        at as u64
    };
    let long = vec![b'n'; 5000];
    let list: Vec<(u64, u64, u64, u64)> = [
        (name(b"g"), f[0], 30, 2),
        (name(b"f"), f[1], 20, 2),
        (name(b"_start"), f[2], 16, 2),
        (name(b"msg"), text, 3, 1),
        (name(b"slot"), stubs, 16, 10),
        (name(b"slot2"), stubs + 16, 0, 10),
        (name(if wild { &long } else { b"other" }), f[1], 0, 2),
        (name(b"__libc_start_main"), f[0], 0, 2),
    ]
    .into_iter()
    .map(|(n, at, size, kind)| (n, base + at as u64, size as u64, kind as u64))
    .collect();
    let strings = (d.len(), names.len());
    d.extend(names);
    d.resize(d.len().next_multiple_of(8), 0);
    let syms = d.len();
    let one = if wide { 24 } else { 16 };
    d.resize(syms + one, 0);
    for (n, at, size, kind) in &list {
        let s = d.len();
        d.resize(s + one, 0);
        put(&mut d, s, *n, 4);
        if wide {
            put(&mut d, s + 4, 0x10 | kind, 1);
            put(&mut d, s + 6, 1, 2);
            put(&mut d, s + 8, *at, 8);
            put(&mut d, s + 16, *size, 8)
        } else {
            put(&mut d, s + 4, *at, 4);
            put(&mut d, s + 8, *size, 4);
            put(&mut d, s + 12, 0x10 | kind, 1);
            put(&mut d, s + 14, 1, 2)
        }
    }
    let syms_end = d.len();
    let rel_at = d.len();
    for i in 0..4u64 {
        let kind = if i == 3 {
            if wide {
                37
            } else {
                42
            }
        } else {
            7
        };
        let info = if wide { (i + 1) << 32 | kind } else { (i + 1) << 8 | kind };
        for v in [base + (table + i as usize * w) as u64, info, list[i as usize].1].into_iter().take(if wide {
            3
        } else {
            2
        }) {
            d.extend(&v.to_le_bytes()[..w])
        }
    }
    let rel_len = d.len() - rel_at;
    let eh = d.len();
    let entry = |d: &mut Vec<u8>, body: Vec<u8>| {
        d.extend((body.len() as u32).to_le_bytes());
        d.extend(body)
    };
    let mut cie = vec![
        0,
        0,
        0,
        0,
        1,
        b'z',
        b'R',
        0,
        1,
        if wide { 0x78 } else { 0x7c },
        if wide { 16 } else { 8 },
        1,
        0x1b,
        0x0c,
        if wide { 7 } else { 4 },
        w as u8,
        0x80 | if wide { 16 } else { 8 },
        1,
    ];
    if wild && r.one_in(3) {
        cie[9] = r.next() as u8;
        cie.extend(frame_ops(r, true))
    }
    entry(&mut d, cie);
    for (i, at) in f.iter().enumerate() {
        let here = d.len();
        let mut b = ((here + 4 - eh) as u32).to_le_bytes().to_vec();
        b.extend((*at as i32 - (here + 8) as i32).to_le_bytes());
        b.extend((if wild && r.one_in(3) { u32::MAX } else { [30, 20, 16][i] }).to_le_bytes());
        b.push(0);
        b.extend(frame_ops(r, wild));
        entry(&mut d, b)
    }
    d.extend([0; 4]);
    let eh_end = d.len();
    d.resize(d.len().next_multiple_of(8), 0);
    let dy = d.len();
    let a = |at: usize| base + at as u64;
    for (t, v) in [
        (5, a(strings.0)),
        (6, a(syms)),
        (10, strings.1 as u64),
        (11, one as u64),
        (23, a(rel_at)),
        (2, rel_len as u64),
        (20, if wide { 7 } else { 17 }),
        (7, a(rel_at)),
        (8, rel_len as u64),
        (3, a(table)),
        (1, 1),
        (0, 0),
    ] {
        for x in [t as u64, v] {
            d.extend(&x.to_le_bytes()[..w])
        }
    }
    let dy_end = d.len();
    let inter = d.len();
    d.extend(loader.unwrap_or("").bytes().chain([0]));
    let sect_names = d.len();
    let sections = [
        (".text", 1u64, 6u64, start, code_end, 0u64),
        (".strtab", 3, 0, strings.0, strings.0 + strings.1, 0),
        (".symtab", 2, 0, syms, syms_end, 2),
        (".rela.plt", if wide { 4 } else { 9 }, 2, rel_at, rel_at + rel_len, 3),
        (".eh_frame", 1, 2, eh, eh_end, 0),
        (".dynamic", 6, 3, dy, dy_end, 2),
        (".shstrtab", 3, 0, sect_names, sect_names + 100, 0),
    ];
    let mut at = vec![];
    d.push(0);
    for s in &sections {
        at.push(d.len() - sect_names);
        d.extend(s.0.bytes().chain([0]))
    }
    d.resize(d.len().next_multiple_of(8), 0);
    let sh = d.len();
    let sw = if wide { 64 } else { 40 };
    d.resize(sh + sw * (sections.len() + 1), 0);
    for (i, s) in sections.iter().enumerate() {
        let p = sh + sw * (i + 1);
        put(&mut d, p, at[i] as u64, 4);
        put(&mut d, p + 4, s.1, 4);
        let v = [s.2, if s.2 & 2 != 0 { a(s.3) } else { 0 }, s.3 as u64, (s.4 - s.3) as u64];
        for (k, x) in v.into_iter().enumerate() {
            put(&mut d, p + 8 + k * w, x, w)
        }
        put(&mut d, p + 8 + 4 * w, s.5, 4);
        put(
            &mut d,
            p + if wide { 56 } else { 36 },
            match s.1 {
                2 => one as u64,
                4 | 9 => {
                    if wide {
                        24
                    } else {
                        8
                    }
                }
                _ => 0,
            },
            w,
        )
    }
    let end = d.len();
    d[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if wide { 2 } else { 1 }, 1, 1]);
    let (eh_size, ph_size) = if wide { (64, 56) } else { (52, 32) };
    let mut ph = vec![(1u32, 7u32, 0usize, end, end), (0x6474_e551, 6, 0, 0, 0), (2, 6, dy, dy_end - dy, dy_end - dy)];
    if loader.is_some() {
        ph.push((3, 4, inter, sect_names - inter, sect_names - inter))
    }
    ph.push((1, 6, 0, 0x100, 0x2345));
    for (at, v, n) in [(16, 2, 2), (18, if wide { 62 } else { 3 }, 2), (20, 1, 4), (24, a(f[2]), w)] {
        put(&mut d, at, v, n)
    }
    let o = 24 + w;
    put(&mut d, o, eh_size as u64, w);
    put(&mut d, o + w, sh as u64, w);
    for (i, v) in [eh_size, ph_size, ph.len(), sw, sections.len() + 1, sections.len()].into_iter().enumerate() {
        put(&mut d, o + 2 * w + 4 + 2 * i, v as u64, 2)
    }
    let last = ph.len() - 1;
    for (i, p) in ph.iter().enumerate() {
        let q = eh_size + i * ph_size;
        let addr = a(p.2) + if i == last { 0x10_0000 } else { 0 };
        put(&mut d, q, p.0 as u64, 4);
        put(&mut d, q + if wide { 4 } else { 24 }, p.1 as u64, 4);
        for (k, v) in [p.2 as u64, addr, addr, p.3 as u64, p.4 as u64].into_iter().enumerate() {
            put(&mut d, q + if wide { 8 } else { 4 } + k * w, v, w)
        }
        put(&mut d, q + if wide { 48 } else { 28 }, 0x1000, w)
    }
    d
}

fn pe(r: &mut Rng, wide: bool, dll: bool, wild: bool) -> Vec<u8> {
    const RVA: usize = 0x1000;
    const RAW: usize = 0x400;
    let w = if wide { 8 } else { 4 };
    let base = if wide { 0x1_4000_0000u64 } else { 0x40_0000 };
    let mut s: Vec<u8> = vec![];
    let up = |s: &mut Vec<u8>| s.resize(s.len().next_multiple_of(16), 0);
    let text = |s: &mut Vec<u8>, b: &[u8]| {
        let at = RVA + s.len();
        s.extend(b);
        s.push(0);
        at as u64
    };
    let funcs = ["GetStdHandle", "ExitProcess", "GetLastError"];
    let lib = text(&mut s, b"kernel32.dll");
    let hints: Vec<u64> = funcs.iter().map(|f| text(&mut s, &[&[0, 0], f.as_bytes()].concat())).collect();
    up(&mut s);
    let thunks = s.len();
    for _ in 0..2 {
        for h in hints.iter().chain([&0]) {
            s.extend(&h.to_le_bytes()[..w])
        }
    }
    let slots = thunks + 4 * w;
    let import = s.len();
    for v in [RVA + thunks, 0, 0, lib as usize, RVA + slots, 0, 0, 0, 0, 0] {
        s.extend((v as u32).to_le_bytes())
    }
    let names = [text(&mut s, b"go"), text(&mut s, b"round"), text(&mut s, b"self")];
    let own = text(&mut s, b"self.dll");
    let export = s.len();
    let lead = export + 40 + 12 + 12 + 6;
    let where_to: &[u8] = if wild { b"program.self" } else { b"NTDLL.RtlAllocateHeap" };
    let code_at = (lead + where_to.len() + 1).next_multiple_of(16);
    for v in [0, 0, 0, own as usize, 1, 3, 3, RVA + export + 40, RVA + export + 52, RVA + export + 64] {
        s.extend((v as u32).to_le_bytes())
    }
    for v in [RVA + code_at, RVA + code_at + 32, RVA + lead] {
        s.extend((v as u32).to_le_bytes())
    }
    for n in names {
        s.extend((n as u32).to_le_bytes())
    }
    for i in [0u16, 1, 2] {
        s.extend(i.to_le_bytes())
    }
    s.extend(where_to);
    let export_end = s.len() + 1;
    s.resize(code_at, 0);
    let call = |s: &mut Vec<u8>, slot: usize| {
        s.extend([0xff, 0x15]);
        let v = if wide { (slot as i64 - s.len() as i64 - 4) as u32 } else { base as u32 + (RVA + slot) as u32 };
        s.extend(v.to_le_bytes())
    };
    let go = s.len();
    s.extend(if wide { &[0x48, 0x83, 0xec, 0x28][..] } else { &[0x55, 0x89, 0xe5] });
    call(&mut s, slots + 2 * w);
    s.extend(if wide { &[0x48, 0x83, 0xc4, 0x28, 0xc3][..] } else { &[0xc9, 0xc3] });
    s.resize(code_at + 32, 0xcc);
    let start = s.len();
    if dll {
        s.extend([0xb8, 1, 0, 0, 0]);
        s.extend(if wide { &[0xc3][..] } else { &[0xc2, 12, 0] })
    } else if wide {
        s.extend([0x48, 0x83, 0xec, 0x28]);
        rel(&mut s, &[0xe8], go);
        s.extend([0x31, 0xc9]);
        call(&mut s, slots + w)
    } else {
        rel(&mut s, &[0xe8], go);
        s.extend([0x6a, 0]);
        call(&mut s, slots + w)
    }
    s.resize(start + 48, 0xcc);
    let info = s.len();
    s.extend([if wild { 0x21 } else { 1 }, 4, 1 + r.below(2) as u8 * wild as u8, 0, 4, 0x42, 0, 0]);
    for v in [RVA + go, RVA + go + 32, RVA + info] {
        s.extend((v as u32).to_le_bytes())
    }
    if wild {
        for _ in 0..r.below(30) {
            s.push(r.next() as u8)
        }
        up(&mut s)
    }
    let pdata = s.len();
    for v in [RVA + go, RVA + go + 32, RVA + info, RVA + start, RVA + start + 48, RVA + info] {
        s.extend((v as u32).to_le_bytes())
    }
    let pdata_end = s.len();
    let index = s.len();
    s.extend([0; 8]);
    let tls = s.len();
    let list = tls + 4 * w + 8;
    for v in [index, index, index, list] {
        s.extend(&(base + (RVA + v) as u64).to_le_bytes()[..w])
    }
    s.extend([0; 8]);
    let back = s.len() + 3 * w;
    for v in [base + (RVA + back) as u64, 0, 0] {
        s.extend(&v.to_le_bytes()[..w])
    }
    s.extend([0xc3, 0xc2, 12, 0]);
    up(&mut s);
    let res = s.len();
    for level in 0..3u32 {
        s.extend([0; 12]);
        s.extend([0, 0, 1, 0]);
        s.extend([16u32, 1, 1033][level as usize].to_le_bytes());
        let to: u32 = if wild { 0x8000_0000 } else { [0x8000_0018, 0x8000_0030, 0x48][level as usize] };
        s.extend(to.to_le_bytes())
    }
    for v in [RVA + s.len() + 16, 64, 0, 0] {
        s.extend((v as u32).to_le_bytes())
    }
    s.extend([64, 0, 52, 0, 0, 0]);
    s.extend("VS_VERSION_INFO\0".encode_utf16().flat_map(|c| c.to_le_bytes()));
    s.extend([0xbd, 4, 0xef, 0xfe]);
    s.extend([0; 60]);
    let res_end = s.len();
    up(&mut s);
    let reloc = s.len();
    s.extend((RVA as u32).to_le_bytes());
    s.extend(12u32.to_le_bytes());
    let kind = if wide { 0xa000 } else { 0x3000 };
    for v in [tls, tls + w] {
        s.extend((kind | v as u16 & 0xfff).to_le_bytes())
    }
    let end = s.len();
    s.resize(end.next_multiple_of(0x200), 0);

    let mut d = vec![0u8; RAW];
    d[..2].copy_from_slice(b"MZ");
    put(&mut d, 0x3c, 0x40, 4);
    d[0x40..0x44].copy_from_slice(b"PE\0\0");
    let opt = if wide { 240 } else { 224 };
    for (at, v, n) in [
        (0x44, if wide { 0x8664 } else { 0x14c }, 2),
        (0x46, 1, 2),
        (0x54, opt as u64, 2),
        (0x56, if wide { 0x22 } else { 0x102 } | (dll as u64) << 13, 2),
    ] {
        put(&mut d, at, v, n)
    }
    let o = 0x58;
    let size = (RVA + s.len()).next_multiple_of(0x1000) as u64;
    for (at, v, n) in [
        (0, if wide { 0x20b } else { 0x10b }, 2),
        (4, s.len() as u64, 4),
        (16, (RVA + start) as u64, 4),
        (20, RVA as u64, 4),
        (if wide { 24 } else { 28 }, base, w),
        (32, 0x1000, 4),
        (36, 0x200, 4),
        (40, 6, 2),
        (48, 6, 2),
        (56, size, 4),
        (60, RAW as u64, 4),
        (68, 3, 2),
        (70, 0x140, 2),
    ] {
        put(&mut d, o + at, v, n)
    }
    for i in 0..4 {
        put(&mut d, o + 72 + i * w, if i % 2 == 0 { 0x10_0000 } else { 0x1000 }, w)
    }
    let dirs = o + if wide { 112 } else { 96 };
    put(&mut d, dirs - 4, 16, 4);
    for (i, at, len) in [
        (0, export, export_end - export),
        (1, import, 40),
        (2, res, res_end - res),
        (3, if wide { pdata } else { 0 }, if wide { pdata_end - pdata } else { 0 }),
        (5, reloc, 12),
        (9, tls, 4 * w + 8),
        (12, slots, 4 * w),
    ] {
        put(&mut d, dirs + i * 8, if len == 0 { 0 } else { (RVA + at) as u64 }, 4);
        put(&mut d, dirs + i * 8 + 4, len as u64, 4)
    }
    let t = o + opt;
    d[t..t + 5].copy_from_slice(b".text");
    for (at, v) in [(8, s.len()), (12, RVA), (16, s.len()), (20, RAW), (36, 0xe000_0020)] {
        put(&mut d, t + at, v as u64, 4)
    }
    d.extend(s);
    d
}

fn fields(d: &[u8]) -> Vec<(usize, usize)> {
    let mut v = vec![];
    let mut run = |at: usize, sizes: &[usize]| {
        let mut p = at;
        for n in sizes {
            v.push((p, *n));
            p += n
        }
    };
    if let Ok(e) = Elf::parse(Arc::new(d.to_vec())) {
        let wide = e.bits == 64;
        let w = if wide { 8 } else { 4 };
        run(16, &[2, 2, 4, w, w, w, 4, 2, 2, 2, 2, 2, 2]);
        for i in 0..e.segments.len() {
            run(e.phoff as usize + i * e.phsize as usize, if wide { &[4, 4, 8, 8, 8, 8, 8, 8] } else { &[4; 8] })
        }
        let sh = pretend_session::expr::num(d.get(24 + 2 * w..24 + 3 * w).unwrap_or(&[])) as usize;
        for i in 0..e.sections.len().min(60) {
            run(sh + i * if wide { 64 } else { 40 }, if wide { &[4, 4, 8, 8, 8, 8, 4, 4, 8, 8] } else { &[4; 10] })
        }
        for s in &e.sections {
            let step: &[usize] = match (s.kind, wide) {
                (2 | 11, true) => &[4, 1, 1, 2, 8, 8],
                (2 | 11, false) => &[4, 4, 4, 1, 1, 2],
                (6, _) => &[w, w],
                (4, _) => &[w, w, w],
                (9, _) => &[w, w],
                _ => continue,
            };
            let one: usize = step.iter().sum();
            for i in 0..(s.size as usize / one).min(40) {
                run(s.off as usize + i * one, step)
            }
        }
    } else if let Ok(p) = Pe::read(d) {
        let n = p.nt as usize;
        let w = p.bits as usize / 8;
        run(0x3c, &[4]);
        run(n + 4, &[2, 2, 4, 4, 4, 2, 2]);
        run(n + 24, &[2, 1, 1, 4, 4, 4, 4, 4]);
        run(n + 24 + if w == 8 { 24 } else { 28 }, &[w, 4, 4, 2, 2, 2, 2, 2, 2, 4, 4, 4, 4, 2, 2, w, w, w, w, 4, 4]);
        let dirs = n + 24 + if w == 8 { 112 } else { 96 };
        run(dirs, &[4; 32]);
        for i in 0..p.sections.len() {
            run(dirs + 128 + i * 40, &[8, 4, 4, 4, 4, 4, 4, 2, 2, 4])
        }
        for x in p.dirs.iter().filter(|x| x.rva != 0) {
            if let Some(at) = p.offset(x.rva) {
                run(at, &[4; 40][..(x.size as usize / 4).clamp(1, 40)])
            }
        }
    }
    v.retain(|(at, n)| at + n <= d.len());
    v
}

fn spoil(r: &mut Rng, d: &mut Vec<u8>) {
    let f = fields(d);
    for _ in 0..r.below(5) {
        let (at, n) = if f.is_empty() { (r.below(d.len()), 4) } else { f[r.below(f.len())] };
        let old = pretend_session::expr::num(d.get(at..at + n.min(8)).unwrap_or(&[]));
        let v = match r.below(4) {
            0 => old.wrapping_add(r.odd()),
            1 => old.wrapping_add(r.below(33) as u64).wrapping_sub(16),
            2 if !f.is_empty() => {
                let (a, n) = f[r.below(f.len())];
                pretend_session::expr::num(&d[a..a + n.min(8)])
            }
            _ => r.odd(),
        };
        put(d, at, v, n.min(8))
    }
    if r.one_in(4) {
        for _ in 0..1 + r.below(20) {
            let at = r.below(d.len());
            d[at] = r.next() as u8
        }
    }
    if r.one_in(12) {
        let n = r.below(d.len() + 1);
        d.truncate(n)
    }
}

fn special(r: &mut Rng) -> Vec<u8> {
    let head = |wide: bool, count: u16, size: u16| {
        let mut d = vec![0u8; 64];
        d[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if wide { 2 } else { 1 }, 1, 1]);
        put(&mut d, 16, 2, 2);
        put(&mut d, 18, if wide { 62 } else { 3 }, 2);
        let o = if wide { 32 } else { 28 };
        put(&mut d, o, 64, if wide { 8 } else { 4 });
        put(&mut d, if wide { 54 } else { 42 }, size as u64, 2);
        put(&mut d, if wide { 56 } else { 44 }, count as u64, 2);
        d
    };
    match r.below(12) {
        0 => vec![],
        1 => vec![0; 200 << 20],
        2 => b"#!".to_vec(),
        3 => [b"#!".as_slice(), &vec![b' '; r.below(70_000)], b"/bin/sh\n"].concat(),
        4 => [b"#!/home/alex/program ".as_slice(), &vec![b'a'; r.below(70_000)]].concat(),
        5 | 6 => {
            let n = 1 + r.below(65535) as u16;
            let mut d = head(true, n, if r.one_in(3) { 0 } else { 56 });
            let len = 64 + (56 * n as usize).min(1 << 21) + 0x1000;
            for i in 0..(n as usize).min(1 << 15) {
                let at = d.len();
                d.resize(at + 56, 0);
                put(&mut d, at, 1, 4);
                put(&mut d, at + 4, 7, 4);
                put(&mut d, at + 16, 0x40_0000 + (i as u64 * r.below(3) as u64) * 0x1000, 8);
                put(&mut d, at + 32, len as u64, 8);
                put(&mut d, at + 40, if r.one_in(5) { r.odd() } else { len as u64 }, 8)
            }
            d.resize(len, 0x90);
            d
        }
        7 => {
            let mut d = elf(r, true, false, None);
            let sh = d.len();
            put(&mut d, 40, sh as u64, 8);
            put(&mut d, 60, 0xffff, 2);
            for i in 0..20_000u64 {
                let at = d.len();
                d.resize(at + 64, 0);
                put(&mut d, at + 4, [2, 3, 11, 4][i as usize % 4], 4);
                put(&mut d, at + 8, 2, 8);
                put(&mut d, at + 32, 1 << 40, 8);
                put(&mut d, at + 40, i | 1, 4)
            }
            d
        }
        8 => (0..r.below(5000)).map(|_| r.next() as u8).collect(),
        9 => [b"MZ".as_slice(), &(0..r.below(5000)).map(|_| r.next() as u8).collect::<Vec<_>>()].concat(),
        10 => {
            let mut d = pe(r, true, false, false);
            let size = 0x1000_0000 + r.below(0x6000_0000) as u64 & !0xfff;
            put(&mut d, 0x58 + 56, size, 4);
            let t = 0x58 + 240;
            put(&mut d, t + 8, size - 0x1000, 4);
            d
        }
        _ => head(r.one_in(2), r.next() as u16, r.next() as u16),
    }
}

struct Watch {
    since: Instant,
    who: Arc<Caller>,
    text: String,
    left: bool,
}

struct Bench {
    e: Arc<Engine>,
    with: Vec<Vec<u8>>,
    windows: bool,
    now: Arc<Mutex<Option<Watch>>>,
    loud: bool,
}

fn short(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if t.len() < s.len() {
        format!("{t}... ({} bytes)", s.len())
    } else {
        t
    }
}

impl Bench {
    fn watch<T>(&self, text: String, f: impl FnOnce(&Arc<Caller>) -> T) -> T {
        let who = Arc::new(Caller::default());
        *self.now.lock().unwrap() = Some(Watch { since: Instant::now(), who: who.clone(), text, left: false });
        let r = f(&who);
        *self.now.lock().unwrap() = None;
        r
    }

    fn ask(&self, cmd: &str, a: Value) -> Result<Value, String> {
        let text = format!("{cmd} {}", short(&show(&a), if self.loud { 2000 } else { 300 }));
        if self.loud {
            eprintln!("> {text}")
        }
        let (top, before) = (MOST.load(Relaxed), USED.load(Relaxed));
        if self.loud {
            MOST.store(before, Relaxed)
        }
        let r = self.watch(text.clone(), |who| self.e.handle(cmd, &a, who).map(|r| (r.text(), r.json())));
        let (said, r) = match r {
            Ok((t, v)) => (t, Ok(v)),
            Err(t) => (t.clone(), Err(t)),
        };
        if self.loud {
            eprintln!("{}", short(&said, 3000));
            let most = MOST.fetch_max(top, Relaxed);
            eprintln!("  [{} MB, stands at {} MB]", most.saturating_sub(before) >> 20, USED.load(Relaxed) >> 20)
        }
        if said.contains("panicked") || said.contains("called `") {
            println!("FOUND panic text in an answer | {text}")
        }
        if said.len() > 4 << 20 {
            println!("FOUND answer of {} bytes | {text}", said.len())
        }
        r
    }

    fn open(&self, a: Value) -> Option<String> {
        Some(self.ask("open", a).ok()?["session"].as_str()?.to_string())
    }

    fn close(&self) {
        let _ = self.ask("open", json!({"close": "all"}));
    }
}

fn show(a: &Value) -> String {
    let mut a = a.clone();
    if let Some(m) = a.as_object_mut() {
        for v in m.values_mut() {
            if let Some(b) = v["b64"].as_str() {
                *v = json!(format!("<{} bytes>", b.len() / 4 * 3))
            }
        }
    }
    a.to_string()
}

fn file(d: &[u8]) -> Value {
    json!({"name": "program", "b64": b64(d)})
}

fn program(b: &Bench, r: &mut Rng, wild: bool) -> Vec<u8> {
    let wide = !r.one_in(3);
    match r.below(if b.windows { 8 } else { 5 }) {
        0 if !b.with.is_empty() => b.with[r.below(b.with.len())].clone(),
        1 => elf(r, wide, wild, Some("/lib/other.so")),
        0..=4 => elf(r, wide, wild, None),
        n => pe(r, wide, n == 7, wild),
    }
}

fn files(b: &Bench, r: &mut Rng) {
    let d = if r.one_in(8) {
        special(r)
    } else {
        let mut d = program(b, r, false);
        spoil(r, &mut d);
        d
    };
    if let Ok(p) = Pe::read(&d) {
        b.watch("the reader for Windows files".into(), |_| {
            (p.exports(&d), p.imports(&d), p.tls(&d), p.functions(&d), p.resources(&d));
            (p.version(&d), p.manifest(&d).map(|m| m.len()), p.overlay(&d), p.load_config(&d, 60, 88));
        })
    }
    let mut a = json!({"file": file(&d), "memory": 256});
    let other = [elf(r, true, false, None), elf(r, false, false, None)];
    let mut other = other[r.below(2)].clone();
    if r.one_in(2) {
        spoil(r, &mut other)
    }
    a["files"] = json!([{"path": "/lib/other.so", "b64": b64(&other)}]);
    if d.starts_with(b"MZ") {
        a.as_object_mut().unwrap().remove("files");
    }
    let Some(id) = b.open(a) else { return };
    let _ = b.ask("look", json!({"session": id, "what": ["maps, modules, callers, code, names:s"]}));
    let _ = b.ask("run", json!({"session": id, "count": "300000", "time": 2}));
    let _ = b.ask("look", json!({"session": id, "what": ["regs, callers, stack, modules, maps, files, strings:o"]}));
    let _ = b.ask("look", json!({"session": id, "what": "dump:program"}));
}

fn names(b: &Bench, r: &mut Rng) {
    let mut d = program(b, r, true);
    if r.one_in(2) {
        let f: Vec<_> = fields(&d).into_iter().filter(|f| f.0 > 0x200).collect();
        for _ in 0..r.below(6) {
            if f.is_empty() {
                break;
            }
            let (at, n) = f[r.below(f.len())];
            let v = if r.one_in(2) {
                r.odd()
            } else {
                pretend_session::expr::num(&d[at..at + n.min(8)]).wrapping_add(r.below(64) as u64).wrapping_sub(32)
            };
            put(&mut d, at, v, n.min(8))
        }
    }
    let Some(id) = b.open(json!({"file": file(&d), "memory": 256})) else { return };
    let s = json!(id);
    let name = |r: &mut Rng| {
        r.of::<str>(&[
            "f",
            "g",
            "_start",
            "slot",
            "slot2",
            "other",
            "msg",
            "go",
            "round",
            "self",
            "program!self",
            "entry",
            "main",
            "slot@plt",
            "ExitProcess",
            "program",
        ])
        .to_string()
    };
    for _ in 0..3 {
        let n = name(r);
        let _ = b.ask("run", json!({"session": s, "until": [n], "count": "100000", "time": 2}));
        let _ = b.ask("look", json!({"session": s, "what": ["callers, code, stack"]}));
    }
    for _ in 0..6 {
        let _ = b.ask("run", json!({"session": s, "until": format!("+{}", 1 + r.below(5)), "time": 2}));
        let _ = b.ask("look", json!({"session": s, "what": ["callers"]}));
    }
    let n = name(r);
    let _ = b.ask("look", json!({"session": s, "what": [format!("code:{n}:12, {n}, names:{n}")]}));
    let set = format!("{}={}", r.of::<str>(&["rsp", "rbp", "pc", "rbx", "esp", "eip"]), r.odd());
    let _ = b.ask("run", json!({"session": s, "set": [set], "until": "+1", "at": "start", "time": 2}));
    let _ = b.ask("look", json!({"session": s, "what": ["callers, stack, code"]}));
    let _ = b.ask("trace", json!({"session": s, "what": r.of::<str>(&["functions", "program", "steps", "sweep", "f", "go"]), "inside": r.one_in(2)}));
}

fn odd_text(r: &mut Rng) -> String {
    let base = [
        "",
        " ",
        "0",
        "-1",
        "now",
        "now-1",
        "now+99999999999999999999",
        "start",
        "end",
        "main@0",
        "main@99999999999999999999",
        "t0",
        "t4294967295",
        "t99999999999",
        "@",
        "main@",
        "@5",
        "first 0x400000",
        "last f",
        "f#0",
        "f#2",
        "f#18446744073709551615",
        "0x",
        "0xffffffffffffffff",
        "18446744073709551616",
        "rax",
        "eax==5 and [rdi]!=0",
        "[rsp]",
        "u8:rsp",
        "u64:0xffffffffffffffff",
        "u32:0xfffffffffffffffd",
        "x:rsp:32",
        "x:0xffffffffffffffff:16",
        "x:rsp:99999999999",
        "x:rsp:-1",
        "s:rsp",
        "s:0",
        "s:rsp==\"ok\"",
        "f",
        "program!f",
        "nothing!nothing",
        "f+0xffffffffffffffff",
        "input[0]=0..255",
        "input[18446744073709551615]=1",
        "input[99999999999]=65",
        "input[-1]=1",
        "eax={1,2,3}",
        "eax={}",
        "eax={{{1}}}",
        "rax=0..18446744073709551615",
        "rax=5..1",
        "x:rsp={\"a\",\"b\"}",
        "x:rsp=\"abc",
        "x:rsp=hex:zz",
        "x:rsp=hex:4142",
        "pc=0",
        "rsp=0",
        "zf=1",
        "xmm0=1",
        "zf=5",
        "rax=",
        "=",
        "==",
        "=1",
        "buf:64",
        "buf:0",
        "buf:99999999999999",
        "buf:18446744073709551615",
        "0..100",
        "0..99999999999",
        "hex:",
        "hex:4",
        "\"",
        "\"\"",
        "'",
        "\"a\\",
        "{",
        "}",
        "()",
        ")",
        "1/0",
        "1%0",
        "-9223372036854775808/-1",
        "1<<999",
        "1>>-1",
        "9223372036854775807*2",
        "regs",
        "code",
        "code:f:20",
        "code:f:99999999999",
        "code:0xffffffffffffffff:5",
        "stack",
        "stack:99999999999",
        "maps",
        "modules",
        "threads",
        "callers",
        "files",
        "file:/etc/passwd",
        "file:",
        "output",
        "errors",
        "input",
        "net",
        "branches",
        "strings:",
        "strings:o",
        "find:",
        "find:\"o\"",
        "find:48??",
        "find:??",
        "find:4",
        "names:",
        "names:f",
        "dump:program",
        "dump:",
        "xmm",
        "flags",
        "st0",
        "steps",
        "functions",
        "diff",
        "program",
        "f#2",
        "stdin",
        "input[3]",
        "file:/x",
        "args",
        "random",
        "time",
        "x:rsp:16",
        "compares",
        "outputs",
        "jumps",
        "addresses",
        "writer",
        "writes",
        "+1",
        "+99999999999999999999",
        "+0",
        "ended",
        "crashed",
        "exit 0",
        "printed \"ok\"",
        "exit 99999999999999999999",
        "openat",
        "Nt*",
        "*",
        "file",
        "output",
        "****************************a",
        "syscall",
        "r:x:rsp:4",
        "rw:x:0:18446744073709551615",
        "x:0x404000:4",
        "w:",
        "NAME=0..5",
        "0..5",
        "1..20",
        "20..1",
        "1..99999999999",
        "linux",
        "windows",
        "play",
        "ask",
        "off",
        "all",
        "s1",
        "last",
        "../../../etc/passwd",
        "C:\\x",
        "\\\\?\\x",
        "/",
        "//",
        "ü",
        "\u{0}",
        "a\u{0}b",
        "\u{202e}",
        "\n",
        "a\nb",
    ];
    let one = |r: &mut Rng| base[r.below(base.len())].to_string();
    match r.below(14) {
        0 => {
            let o = r.of::<str>(&[
                "(", "[", "-", "!", "~", "{", "u8:", "s:", "x:", "not ", "((1)+", "[[", "program!", "first ", "+",
                "\"", "#", "@",
            ]);
            let n = [100, 3000, 300_000][r.below(3)];
            o.repeat(1 + r.below(n)) + "rax"
        }
        1 => {
            let n = [20, 3000, 100_000][r.below(3)];
            let n = 1 + r.below(n);
            vec!["1"; n].join(r.of::<str>(&["+", " and ", ",", "-", "==", "..", ":", "{", "+-", " "]))
        }
        2 => {
            let n = 1 + r.below(200);
            format!("{}rax{}", "(".repeat(n), ")".repeat(n))
        }
        3 => {
            let s = one(r);
            s.chars().take(r.below(s.chars().count() + 1)).collect()
        }
        4 => format!("{}{}", one(r), one(r)),
        5 => format!("{} {}", one(r), one(r)),
        6 => format!("{},{}", one(r), one(r)),
        7 => format!("{}={}", one(r), one(r)),
        8 => r.odd().to_string(),
        9 => "a".repeat(r.below(100_000)),
        _ => one(r),
    }
}

fn odd_value(r: &mut Rng, ty: Ty) -> Value {
    if r.one_in(25) {
        let v = [
            json!(null),
            json!(true),
            json!(-1),
            json!(1.5),
            json!([]),
            json!({}),
            json!([[[]]]),
            json!({"b64": "!"}),
            json!({"b64": ""}),
            json!([null, 1, {}]),
            json!(1e300),
            json!({"name": 5, "b64": "QUFB"}),
            json!([{"path": ""}]),
            json!([{"path": "/", "b64": ""}]),
        ];
        return v[r.below(v.len())].clone();
    }
    match ty {
        Ty::Text => json!(odd_text(r)),
        Ty::Num => {
            if r.one_in(3) {
                json!(r.odd())
            } else {
                json!(1 + r.below(100))
            }
        }
        Ty::Flag => json!(!r.one_in(3)),
        Ty::List => (0..r.below(4)).map(|_| json!(odd_text(r))).collect(),
        Ty::Bytes => match r.below(3) {
            0 => json!({"text": odd_text(r)}),
            1 => json!({"b64": b64(&(0..r.below(3000)).map(|_| r.next() as u8).collect::<Vec<_>>())}),
            _ => json!(odd_text(r)),
        },
        Ty::Files => (0..r.below(3)).map(|_| json!({"path": odd_text(r), "b64": "QUFBQQ=="})).collect(),
        Ty::File => {
            json!({"name": "a.py", "text": r.of::<str>(&["x = ", "import pretend", "import os; os._exit(3)", "from pretend import *\n@function('f')\ndef a(c): return 1/0\n", "from pretend import *\n@syscall('*')\ndef a(c): return 2**100\n", "from pretend import *\n@at(-1)\ndef a(c): pass\n", "from pretend import *\n@function('f')\ndef a(c): print('x' * 100000)\n"])})
        }
        Ty::Root => json!(odd_text(r)),
        Ty::Save => json!("out"),
    }
}

fn commands(b: &Bench, r: &mut Rng) {
    let d = program(b, r, false);
    let Some(id) = b.open(json!({"file": file(&d), "memory": 256, "stdin": {"text": "hello\n"}})) else { return };
    if r.one_in(2) {
        let _ = b.ask("run", json!({"session": id, "count": "200000", "time": 2}));
    }
    for _ in 0..12 {
        let c = &table::CMDS[r.below(table::CMDS.len())];
        if (c.name == "teach" || c.name == "script") && !r.one_in(8) {
            continue;
        }
        let mut a = json!({"session": id});
        let mut n = 1 + r.below(3);
        while n > 0 {
            let o = &c.opts[r.below(c.opts.len())];
            a[o.name] = odd_value(r, o.ty);
            n -= 1
        }
        if let Some(w) = c.words.first().filter(|_| !r.one_in(4)) {
            let ty = c.opt(w).map_or(Ty::Text, |o| o.ty);
            a[*w] = odd_value(r, ty)
        }
        match c.name {
            "open" => {
                if r.one_in(2) {
                    a["file"] = file(&program(b, r, false))
                }
                a["memory"] = if r.one_in(4) { json!(r.odd()) } else { json!(256) }
            }
            "run" | "trace" | "origin" | "try" | "call" if r.one_in(2) => a["time"] = json!(1),
            _ => {}
        }
        if r.one_in(20) {
            a["session"] = json!(odd_text(r))
        }
        let _ = b.ask(c.name, a);
    }
    if b.ask("look", json!({"session": id, "what": "regs", "at": "start"}))
        .is_err_and(|e| !e.starts_with("there is no session") && !e.starts_with("no program is open"))
    {
        println!("FOUND a session that no longer answers | look regs at start")
    }
}

struct Pieces(Vec<(u64, Vec<u8>)>, usize, usize);
impl Read for Pieces {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let Some((wait, d)) = self.0.get(self.1) else { return Ok(0) };
        if self.2 == 0 {
            std::thread::sleep(Duration::from_millis(*wait))
        }
        let n = b.len().min(d.len() - self.2);
        b[..n].copy_from_slice(&d[self.2..self.2 + n]);
        self.2 += n;
        if self.2 == d.len() {
            (self.1, self.2) = (self.1 + 1, 0)
        }
        Ok(if n == 0 { self.read(b)? } else { n })
    }
}

#[derive(Clone)]
struct Sink(Arc<Mutex<(Vec<u8>, usize)>>);
impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let mut s = self.0.lock().unwrap();
        if s.0.len() + b.len() > s.1 {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        s.0.extend(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn lines(b: &Bench, r: &mut Rng) {
    let d = elf(r, true, false, None);
    let busy = json!({"cmd": "open", "args": {"file": {"name": "busy", "b64": "6/4="}, "raw": true}}).to_string();
    let client = |r: &mut Rng| -> Vec<(u64, Vec<u8>)> {
        let mut v = vec![];
        for _ in 0..1 + r.below(8) {
            let good = json!({"cmd": r.of::<str>(&["look", "calls", "run", "note", "open", "about", "trace"]), "args": {"session": r.of::<str>(&["s1", "last", "s2"]), "what": "regs", "time": 1}}).to_string();
            let l: Vec<u8> = match r.below(16) {
                0 => vec![],
                1 => b"{".to_vec(),
                2 => b"[".repeat(1 + r.below(200_000)),
                3 => b"{\"a\":".repeat(1 + r.below(200_000)),
                4 => (0..r.below(500)).map(|_| r.next() as u8).filter(|c| *c != b'\n').collect(),
                5 => good.as_bytes()[..r.below(good.len())].to_vec(),
                6 => b"null".to_vec(),
                7 => b"{\"cmd\":5,\"args\":[]}".to_vec(),
                8 => b"{\"cmd\":\"look\",\"args\":{\"session\":[1],\"what\":{\"a\":1},\"lines\":-5}}".to_vec(),
                9 => b"{\"cmd\":\"run\",\"cmd\":\"look\",\"args\":\"x\"}".to_vec(),
                10 => b"{\"cmd\":\"\\ud800\",\"args\":{\"session\":\"\\u0000\"}}".to_vec(),
                11 => b"1e999999".to_vec(),
                12 => busy.clone().into_bytes(),
                13 => json!({"cmd": "open", "args": {"file": file(&d), "memory": 256}}).to_string().into_bytes(),
                14 => b"{\"cmd\":\"open\",\"args\":{\"close\":\"all\"}}".to_vec(),
                _ => good.into_bytes(),
            };
            v.push((r.below(30) as u64, l));
            if !r.one_in(12) {
                v.last_mut().unwrap().1.push(b'\n')
            }
        }
        v
    };
    let n = 1 + r.below(3);
    let clients: Vec<_> = (0..n).map(|_| (client(r), if r.one_in(4) { r.below(2000) } else { usize::MAX })).collect();
    let _ = b.open(json!({"file": file(&d), "memory": 256}));
    if b.loud {
        for (c, stop) in &clients {
            eprintln!("client that leaves after {stop} bytes");
            c.iter().for_each(|l| eprintln!("  {} ms  {}", l.0, short(&String::from_utf8_lossy(&l.1), 200)))
        }
    }
    let (done, wait) = mpsc::channel();
    b.watch("several clients at once".into(), |who| {
        let _ = who;
        for (c, stop) in clients {
            let (e, done) = (b.e.clone(), done.clone());
            std::thread::Builder::new()
                .stack_size(16 << 20)
                .spawn(move || {
                    serve(&e, Pieces(c, 0, 0), Sink(Arc::new(Mutex::new((vec![], stop)))), None, &|| {});
                    let _ = done.send(());
                })
                .unwrap();
        }
        drop(done);
        while wait.recv().is_ok() {}
    });
    if r.one_in(10) {
        struct Endless(u64);
        impl Read for Endless {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                b.fill(b'a');
                self.0 = self.0.saturating_sub(b.len() as u64);
                Ok(if self.0 == 0 { 0 } else { b.len() })
            }
        }
        b.watch("a line of 3 GB".into(), |_| {
            serve(&b.e, Endless(3 << 30), Sink(Arc::new(Mutex::new((vec![], usize::MAX)))), None, &|| {})
        })
    }
    if let Err(e) = b.ask("open", json!({})) {
        println!("FOUND an engine that no longer answers: {e} | open")
    }
}

fn bend(r: &mut Rng, v: &mut Value, deep: u32) {
    let odd = |r: &mut Rng| match r.below(6) {
        0 => json!(null),
        1 => json!("x"),
        2 => json!([]),
        3 => json!(-1),
        _ => json!(r.odd()),
    };
    match v {
        Value::Array(a) if !a.is_empty() && deep < 12 => {
            let i = r.below(a.len());
            match r.below(10) {
                0 => _ = a.remove(i),
                1 => {
                    let x = a[i].clone();
                    a.push(x)
                }
                2 => a.reverse(),
                _ => bend(r, &mut a[i], deep + 1),
            }
        }
        Value::Object(o) if !o.is_empty() && deep < 12 => {
            let k = o.keys().nth(r.below(o.len())).unwrap().clone();
            if k == "opened" && !r.one_in(4) {
                return bend(r, v, deep);
            }
            bend(r, &mut o[&k], deep + 1)
        }
        _ => *v = odd(r),
    }
}

fn bend_line(r: &mut Rng, v: &mut Value) {
    let n = v["branches"].as_array().map_or(0, |b| b.len());
    if n == 0 {
        return;
    }
    let place = json!([r.below(n + 1), r.odd() >> r.of::<str>(&["0", "40", "56"]).parse::<u32>().unwrap()]);
    let b = &mut v["branches"][r.below(n)];
    match r.below(6) {
        0 => b["id"] = json!(r.below(n + 1)),
        1 => b["from"] = place.clone(),
        2 if b["from"].is_array() => b["from"] = json!([b["from"][0], place[1]]),
        3 => b["end"] = place[1].clone(),
        2 | 4 => {
            if let Some(s) = b["steps"].as_array_mut().filter(|s| !s.is_empty()) {
                let i = r.below(s.len());
                let x = s[i][1].clone();
                s[i] = json!([place[1], x])
            }
        }
        _ => {
            if let Some(s) = b["steps"].as_array_mut().filter(|s| !s.is_empty()) {
                let x = s[r.below(s.len())].clone();
                s.extend(vec![x; 1 + r.below(300)])
            }
        }
    }
    if r.one_in(4) {
        v["cur"] = place
    }
}

fn saves(b: &Bench, r: &mut Rng) {
    let wide = !r.one_in(3);
    let d = elf(r, wide, false, None);
    let Some(id) = b.open(json!({"file": file(&d), "memory": 256, "stdin": "abc"})) else { return };
    let s = json!(id);
    for (c, a) in [
        ("run", json!({"until": ["f"]})),
        ("note", json!({"name": "spot", "value": "now"})),
        ("run", json!({"until": "end"})),
        ("run", json!({"at": "spot", "set": ["eax=5", "x:rsp=\"abc\"", "input[0]=65"], "until": "+3"})),
        ("run", json!({"at": "now", "set": ["zf=1"], "until": "end"})),
        ("note", json!({"name": "place", "value": "f"})),
        ("call", json!({"function": "g", "args": ["buf:16", "\"text\""], "limit": 1000})),
    ] {
        let mut a = a;
        a["session"] = s.clone();
        let _ = b.ask(c, a);
    }
    let Some(raw) =
        b.ask("note", json!({"session": s, "save": "x"})).ok().and_then(|v| unb64(v["raw"]["b64"].as_str()?))
    else {
        println!("FOUND a session that cannot be saved | note --save");
        return;
    };
    let text = if r.one_in(3) {
        let mut t = raw.clone();
        for _ in 0..1 + r.below(4) {
            let at = r.below(t.len());
            t[at] = r.next() as u8
        }
        if r.one_in(3) {
            let n = r.below(t.len());
            t.truncate(n)
        }
        t
    } else {
        let mut v: Value = serde_json::from_slice(&raw).unwrap();
        for _ in 0..1 + r.below(4) {
            match r.below(3) {
                0 => bend(r, &mut v, 0),
                _ => bend_line(r, &mut v),
            }
        }
        v.as_object_mut().unwrap().remove("pretend");
        format!("{{\"pretend\":1,{}", &v.to_string()[1..]).into_bytes()
    };
    if b.loud {
        eprintln!("saved: {}", short(&String::from_utf8_lossy(&text[..]), 200_000))
    }
    let Some(id) = b.open(json!({"file": {"name": "x.pretend", "b64": b64(&text)}, "memory": 256})) else { return };
    for (c, a) in [
        ("note", json!({})),
        ("look", json!({"what": "regs, branches, callers"})),
        ("look", json!({"what": "regs", "at": "spot"})),
        ("run", json!({"until": "+5", "time": 2})),
        ("look", json!({"what": "regs", "at": "t2"})),
        ("trace", json!({"what": "functions"})),
        ("note", json!({"save": "x"})),
    ] {
        let mut a = a;
        a["session"] = json!(id);
        let _ = b.ask(c, a);
    }
}

struct Args {
    areas: Vec<String>,
    rounds: u64,
    seed: u64,
    jobs: u64,
    case: Option<u64>,
    with: Option<String>,
}

fn child(area: &str, a: &Args, from: u64, to: u64) {
    let loud = a.case.is_some();
    let now: Arc<Mutex<Option<Watch>>> = Default::default();
    let (n1, n2) = (now.clone(), now.clone());
    std::panic::set_hook(Box::new(move |p| {
        let at = p.location().map_or(String::new(), |l| format!("{}:{}", l.file().replace('\\', "/"), l.line()));
        let what = p
            .payload()
            .downcast_ref::<String>()
            .cloned()
            .or(p.payload().downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        let text = n1.try_lock().ok().and_then(|w| w.as_ref().map(|w| w.text.clone())).unwrap_or_default();
        println!("FOUND panic at {at}: {} | {}", short(&what.replace('\n', " "), 120), text.replace('\n', " "));
        if loud {
            eprintln!("{}", std::backtrace::Backtrace::force_capture())
        }
    }));
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(50));
        let mut w = n2.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(w) = &mut *w {
            if w.since.elapsed() > PATIENCE && !w.left {
                w.left = true;
                w.who.leave()
            }
            if w.since.elapsed() > PATIENCE + NOTICE {
                println!("FOUND hang | {}", w.text.replace('\n', " "));
                let _ = std::io::stdout().flush();
                std::process::exit(3)
            }
        }
    });
    let roots = Roots::find();
    let with = a
        .with
        .iter()
        .flat_map(|d| std::fs::read_dir(d).into_iter().flatten().flatten())
        .filter_map(|f| std::fs::read(f.path()).ok())
        .filter(|d| d.len() < 8 << 20)
        .collect();
    let b = Bench { windows: roots.windows.is_some(), e: Arc::new(Engine::new(roots)), with, now, loud };
    let _ = b.e.addr.set("none".into());
    let run = |case: u64| {
        let mut r = Rng::new(a.seed, area, case);
        match area {
            "files" => files(&b, &mut r),
            "names" => names(&b, &mut r),
            "commands" => commands(&b, &mut r),
            "lines" => lines(&b, &mut r),
            _ => saves(&b, &mut r),
        }
        b.close()
    };
    for case in from..to {
        println!("case {case}");
        let before = USED.load(Relaxed);
        MOST.store(before, Relaxed);
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(case))).is_err() {
            println!("FOUND a panic that left the engine | case {case}")
        }
        let most = MOST.load(Relaxed) - before;
        if most > ROOM {
            println!("FOUND too much memory | {} MB in case {case}", most >> 20)
        }
        // the cache of system files stays, but only once
        let stays = USED.load(Relaxed).saturating_sub(before);
        if case > from + 5 && stays > 64 << 20 {
            println!("FOUND memory that stays | {} MB after case {case}", stays >> 20)
        }
        if loud {
            eprintln!("{} MB at most, {} KB stay", most >> 20, stays >> 10)
        }
    }
    println!("done")
}

#[derive(Default)]
struct Found {
    times: u64,
    case: u64,
    text: String,
}

fn parent(area: &str, a: &Args, from: u64, to: u64) -> BTreeMap<String, Found> {
    let mut found: BTreeMap<String, Found> = BTreeMap::new();
    let mut next = from;
    while next < to {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args([
            "--child",
            area,
            "--from",
            &next.to_string(),
            "--rounds",
            &to.to_string(),
            "--seed",
            &a.seed.to_string(),
        ]);
        if let Some(w) = &a.with {
            c.args(["--with", w]);
        }
        let mut c =
            c.stdout(Stdio::piped()).stderr(Stdio::null()).stdin(Stdio::null()).spawn().expect("cannot start itself");
        let (mut at, mut done, mut said) = (next, false, false);
        for l in std::io::BufReader::new(c.stdout.take().unwrap()).split(b'\n').map_while(Result::ok) {
            let l = String::from_utf8_lossy(&l).into_owned();
            if let Some(n) = l.strip_prefix("case ") {
                (at, said) = (n.parse().unwrap_or(at), false)
            } else if let Some(f) = l.strip_prefix("FOUND ") {
                let (kind, text) = f.split_once(" | ").unwrap_or((f, ""));
                let kind = if kind == "hang" {
                    format!("hang in {}", text.split(' ').next().unwrap_or(""))
                } else {
                    kind.into()
                };
                said |= kind.starts_with("hang");
                let x = found.entry(kind).or_insert(Found { case: at, text: text.into(), times: 0 });
                x.times += 1
            } else if l == "done" {
                done = true
            }
        }
        let end = c.wait().expect("the child is gone");
        if done {
            break;
        }
        if !said {
            let x = found.entry(format!("the process died: {end}")).or_insert(Found { case: at, ..Default::default() });
            x.times += 1
        }
        next = at + 1
    }
    found
}

fn main() {
    let mut a = Args { areas: vec![], rounds: 150, seed: 1, jobs: 1, case: None, with: None };
    let (mut kid, mut from) = (None, 0);
    let mut it = std::env::args().skip(1);
    while let Some(x) = it.next() {
        let mut num = || it.next().and_then(|n| n.parse().ok()).expect("a number belongs behind it");
        match x.as_str() {
            "--rounds" => a.rounds = num(),
            "--seed" => a.seed = num(),
            "--jobs" => a.jobs = num().clamp(1, 8),
            "--case" => a.case = Some(num()),
            "--from" => from = num(),
            "--with" => a.with = it.next(),
            "--child" => kid = it.next(),
            x if AREAS.contains(&x) => a.areas.push(x.into()),
            x => {
                eprintln!(
                    "{x}? The areas are {}, the options --rounds, --seed, --jobs, --case, --with",
                    AREAS.join(", ")
                );
                std::process::exit(2)
            }
        }
    }
    let big = |f: Box<dyn FnOnce() + Send>| {
        std::thread::Builder::new().stack_size(16 << 20).spawn(f).unwrap().join().unwrap()
    };
    if let Some(k) = kid {
        return big(Box::new(move || child(&k, &a, from, a.rounds)));
    }
    if a.areas.is_empty() {
        a.areas = AREAS.iter().map(|s| s.to_string()).collect()
    }
    if let Some(c) = a.case {
        return big(Box::new(move || child(&a.areas[0].clone(), &a, c, c + 1)));
    }
    let mut bad = 0;
    for area in &a.areas {
        let t0 = Instant::now();
        let step = a.rounds.div_ceil(a.jobs).max(1);
        let all: Vec<_> = std::thread::scope(|s| {
            let v: Vec<_> = (0..a.jobs)
                .map(|j| (j * step, ((j + 1) * step).min(a.rounds)))
                .filter(|x| x.0 < x.1)
                .map(|(f, t)| {
                    s.spawn({
                        let a = &a;
                        move || parent(area, a, f, t)
                    })
                })
                .collect();
            v.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let mut found: BTreeMap<String, Found> = BTreeMap::new();
        for (k, f) in all.into_iter().flatten() {
            let x = found.entry(k).or_insert(Found { case: f.case, text: f.text, times: 0 });
            x.times += f.times
        }
        println!(
            "{area}: {} cases with seed {} in {:.0} s, {} kinds of findings",
            a.rounds,
            a.seed,
            t0.elapsed().as_secs_f64(),
            found.len()
        );
        for (k, f) in &found {
            println!("  {:>4} times  {k}\n              first in case {}: {}", f.times, f.case, short(&f.text, 260))
        }
        bad += found.len()
    }
    std::process::exit((bad > 0) as i32)
}
