//! Recovers a function of a protected file and compares it with the machine code of that file:
//! `file PROTECTED ORIGINAL SYMBOL VALID_INPUT [print]`. The symbol may be an address. The files are
//! only emulated. Protection can change what a function does, so differences between the machine code
//! of both files are counted separately.

use iced_x86::{Decoder, DecoderOptions, OpKind};
use pretend_core::code::FxMap;
use pretend_core::mem::{R, X};
use pretend_core::{Cpu, Exit, Mem as Pages, Regs};
use pretend_recover::{recover, world::Plain, Area, Options, Recovered, World};
use pretend_ssa::eval::{self, bytes, from_bytes, Left, Outside, W};
use pretend_ssa::shape::Shape;
use pretend_ssa::{check::check, text::print, Abi, Call, Func, Mem, Native, Place, Spot, To, Ty};
use std::time::Instant;

const INPUT: u64 = 0x6000_0000;
const STACK: u64 = 0x7000_0000;
const BASE: u64 = 0x5500_0000_0000;

struct Part {
    at: u64,
    bytes: Vec<u8>,
    runs: bool,
    writes: bool,
}

struct File {
    bits: u32,
    windows: bool,
    parts: Vec<Part>,
    symbols: Vec<(String, u64)>,
    /// Import slots of functions that do not come back.
    ends: Vec<u64>,
}

const ENDS: [&str; 4] = ["__stack_chk_fail", "abort", "exit", "_exit"];

fn number(b: &[u8], at: usize, size: usize) -> u64 {
    let mut n = [0; 8];
    let from = b.get(at..at + size).unwrap_or(&[]);
    n[..from.len()].copy_from_slice(from);
    u64::from_le_bytes(n)
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())]).into()
}

fn part(b: &[u8], from: u64, len: u64, size: u64, at: u64, runs: bool, writes: bool) -> Part {
    let (from, len) = (from as usize, len.min(size) as usize);
    let mut bytes = b.get(from..from + len).unwrap_or(&[]).to_vec();
    bytes.resize(size as usize, 0);
    Part { at, bytes, runs, writes }
}

fn load(path: &str) -> File {
    let b = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    if b.starts_with(b"\x7fELF") {
        elf(&b)
    } else {
        pe(&b)
    }
}

fn elf(b: &[u8]) -> File {
    let long = b[4] == 2;
    let n = |at: u64, size| number(b, at as usize, size);
    let w = if long { 8 } else { 4 };
    let base = if long { BASE } else { 0x5600_0000 };
    let (heads, sections) = if long { (n(32, 8), n(40, 8)) } else { (n(28, 4), n(32, 4)) };
    let (size, count) = if long { (n(54, 2), n(56, 2)) } else { (n(42, 2), n(44, 2)) };
    let (mut parts, mut dynamic, mut settled) = (vec![], None, None);
    for i in 0..count {
        let h = heads + i * size;
        let f = |k: u64| if long { n(h + 8 * k, 8) } else { n(h + 4 * k, 4) };
        let (from, at, len, all) = if long { (f(1), f(2), f(4), f(5)) } else { (f(1), f(2), f(4), f(5)) };
        let flags = if long { n(h + 4, 4) } else { f(6) };
        match n(h, 4) {
            1 => parts.push(part(b, from, len, all, base + at, flags & 1 != 0, flags & 2 != 0)),
            2 => dynamic = Some((from, len)),
            // the loader takes the right to write away after it has filled this in
            0x6474_e552 => settled = Some((base + at, all)),
            _ => {}
        }
    }
    let mut file = File { bits: 8 * w as u32, windows: false, parts, symbols: vec![], ends: vec![] };
    if let Some((from, len)) = dynamic {
        let get = |tag: u64| {
            let mut all = (0..len / (2 * w)).map(|i| from + 2 * w * i);
            all.find(|a| n(*a, w as usize) == tag).map_or(0, |a| n(a + w, w as usize))
        };
        let (table, all, each) = if long { (get(7), get(8), 24) } else { (get(17), get(18), 8) };
        for i in 0..all / each {
            let at = base + table + i * each;
            let (to, kind) = (file.read(at, w), file.read(at + w, w));
            if kind & if long { u32::MAX as u64 } else { 255 } == 8 {
                let add = if long { file.read(at + 16, 8) } else { file.read(base + to, 4) };
                file.write(base + to, base + add, w)
            }
        }
        if long {
            let (names, list) = (base + get(5), base + get(6));
            let tables = [(get(7), get(8)), (get(23), get(2))];
            for at in tables.iter().flat_map(|t| (0..t.1 / 24).map(|i| base + t.0 + 24 * i)) {
                let symbol = file.read(at + 8, 8) >> 32;
                let name = names + file.read(list + 24 * symbol, 4);
                let name: Vec<u8> = (0..32).map(|i| file.read(name + i, 1) as u8).collect();
                if symbol != 0 && ENDS.contains(&text(&name).as_str()) {
                    let slot = base + file.read(at, 8);
                    file.ends.push(slot)
                }
            }
        }
    }
    if let Some((at, len)) = settled {
        let bytes = (0..len).map(|i| file.read(at + i, 1) as u8).collect();
        file.parts.insert(0, Part { at, bytes, runs: false, writes: false })
    }
    let (size, count) = if long { (n(58, 2), n(60, 2)) } else { (n(46, 2), n(48, 2)) };
    for i in 0..count {
        let h = sections + i * size;
        if n(h + 4, 4) != 2 {
            continue;
        }
        let f = |h: u64, k: u64| if long { n(h + 24 + 8 * (k - 4), 8) } else { n(h + 4 * k - 4, 4) };
        let (from, len) = if long { (f(h, 4), f(h, 5)) } else { (n(h + 16, 4), n(h + 20, 4)) };
        let link = n(h + if long { 40 } else { 24 }, 4);
        let s = sections + link * size;
        let names = if long { f(s, 4) } else { n(s + 16, 4) };
        let each = if long { 24 } else { 16 };
        for k in 0..len / each {
            let at = from + k * each;
            let value = if long { n(at + 8, 8) } else { n(at + 4, 4) };
            file.symbols.push((text(&b[(names + n(at, 4)) as usize..]), base + value))
        }
    }
    file
}

fn pe(b: &[u8]) -> File {
    let n = |at: u64, size| number(b, at as usize, size);
    let h = n(60, 4);
    let long = n(h + 24, 2) == 0x20b;
    let base = if long { n(h + 48, 8) } else { n(h + 52, 4) };
    let first = h + 24 + n(h + 20, 2);
    let parts: Vec<Part> = (0..n(h + 6, 2))
        .map(|i| {
            let s = first + 40 * i;
            let flags = n(s + 36, 4);
            let (runs, writes) = (flags >> 29 & 1 != 0, flags >> 31 != 0);
            part(b, n(s + 20, 4), n(s + 16, 4), n(s + 8, 4), base + n(s + 12, 4), runs, writes)
        })
        .collect();
    let (table, count) = (n(h + 12, 4), n(h + 16, 4));
    let mut symbols = vec![];
    for i in 0..count {
        let at = table + 18 * i;
        let section = n(at + 12, 2);
        if section == 0 || section > parts.len() as u64 {
            continue;
        }
        let name = match n(at, 4) {
            0 => text(&b[(table + 18 * count + n(at + 4, 4)) as usize..]),
            _ => text(&b[at as usize..at as usize + 8]),
        };
        symbols.push((name, parts[section as usize - 1].at + n(at + 8, 4)))
    }
    File { bits: if long { 64 } else { 32 }, windows: true, parts, symbols, ends: vec![] }
}

impl File {
    fn read(&self, at: u64, size: u64) -> u64 {
        let p = self.parts.iter().find(|p| at >= p.at && at + size <= p.at + p.bytes.len() as u64);
        p.map_or(0, |p| number(&p.bytes, (at - p.at) as usize, size as usize))
    }

    fn write(&mut self, at: u64, v: u64, size: u64) {
        if let Some(p) = self.parts.iter_mut().find(|p| at >= p.at && at + size <= p.at + p.bytes.len() as u64) {
            let from = (at - p.at) as usize;
            p.bytes[from..from + size as usize].copy_from_slice(&v.to_le_bytes()[..size as usize])
        }
    }

    fn symbol(&self, name: &str) -> Option<u64> {
        let plain = |s: &str| s == name || s.strip_prefix('_') == Some(name);
        self.symbols.iter().find(|s| plain(&s.0)).map(|s| s.1)
    }

    /// Code that the original does not have is hidden.
    fn world(&self, original: &File) -> Program {
        let mut parts = vec![];
        for p in &self.parts {
            let same = |o: &Part| p.at < o.at + o.bytes.len() as u64 && o.at <= p.at && o.runs == p.runs;
            let known = original.parts.iter().any(same);
            let area = if known { Area::Program } else { Area::Hidden };
            parts.push((p.at, p.bytes.clone(), area, !p.writes))
        }
        Program { plain: Plain { bits: self.bits, windows: self.windows, parts }, ends: self.ends.clone() }
    }
}

struct Program {
    plain: Plain,
    ends: Vec<u64>,
}

impl World for Program {
    fn bits(&self) -> u32 {
        self.plain.bits
    }
    fn windows(&self) -> bool {
        self.plain.windows
    }
    fn area(&self, at: u64) -> Area {
        self.plain.area(at)
    }
    fn code(&self, at: u64, to: &mut [u8]) -> usize {
        self.plain.code(at, to)
    }
    fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
        self.plain.fixed(at, to)
    }
    fn private(&self, at: u64, to: &mut [u8]) -> bool {
        self.plain.private(at, to)
    }
    fn import(&self, at: u64) -> Option<u64> {
        self.plain.import(at)
    }
    fn abi(&self, at: u64) -> Option<Abi> {
        self.plain.abi(at)
    }
    fn returns(&self, at: u64) -> bool {
        let mut code = [0; 12];
        self.plain.code(at, &mut code);
        let from = if code.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) { 4 } else { 0 };
        let slot = at.wrapping_add(from as u64 + 6).wrapping_add(number(&code, from + 2, 4) as i32 as u64);
        code[from..from + 2] != [0xff, 0x25] || !self.ends.contains(&slot)
    }
}

struct Around<'a> {
    w: &'a Plain,
    others: &'a FxMap<u64, Func>,
    mem: FxMap<u64, u8>,
}

fn arguments(abi: &Abi, w: &Plain, given: &[u64]) -> Vec<W> {
    let regs: &[u8] = if w.windows { &[1, 2, 8, 9] } else { &[7, 6, 2, 1] };
    let of = |s: Spot| match s {
        Spot::Reg(r) if w.bits == 64 => regs.iter().position(|x| *x == r),
        Spot::Stack(n) if w.bits == 32 => (n as usize / 4).checked_sub(1),
        _ => None,
    };
    let one = |s| eval::word(of(s).and_then(|i| given.get(i)).copied().unwrap_or(JUNK));
    abi.params.iter().map(|p| one(p.at)).collect()
}

impl Outside for Around<'_> {
    fn stack(&self) -> u64 {
        STACK
    }

    fn load(&mut self, _: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        for (i, b) in to.iter_mut().enumerate() {
            let at = at + i as u64;
            let mut one = [0xcc];
            if let Some(v) = self.mem.get(&at) {
                one[0] = *v
            } else if let Some(p) = self.w.parts.iter().find(|p| at >= p.0 && at - p.0 < p.1.len() as u64) {
                one[0] = p.1[(at - p.0) as usize]
            }
            *b = one[0]
        }
        Ok(())
    }

    fn store(&mut self, _: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        for (i, b) in from.iter().enumerate() {
            self.mem.insert(at + i as u64, *b);
        }
        Ok(())
    }

    fn call(&mut self, _: &Func, c: &Call, args: &[W]) -> Result<Vec<W>, String> {
        let (To::Code(at) | To::Import(at)) = c.to else { return Err("a call to a calculated address".into()) };
        let f = self.others.get(&at).ok_or_else(|| format!("a call to {at:#x}"))?;
        let regs: &[u8] = if self.w.windows { &[1, 2, 8, 9] } else { &[7, 6, 2, 1] };
        let given: Vec<u64> = (0..4)
            .map(|k| {
                let spot = if self.w.bits == 64 { Spot::Reg(regs[k]) } else { Spot::Stack(4 * k as i32 + 4) };
                c.abi.params.iter().position(|p| p.at == spot).map_or(JUNK, |i| args[i][0])
            })
            .collect();
        let mut next = Around { w: self.w, others: self.others, mem: self.mem.clone() };
        match eval::run(f, &arguments(&f.abi, self.w, &given), &mut next, 1_000_000)? {
            Left::Ret(r) => {
                let of = |s: Spot| f.abi.rets.iter().position(|p| p.at == s).map_or([0; 8], |i| r[i]);
                Ok(c.abi.rets.iter().map(|p| of(p.at)).collect())
            }
            other => Err(format!("{other:?}")),
        }
    }

    /// One instruction on registers, carried out by the emulator.
    fn native(&mut self, f: &Func, n: &Native, args: &[W]) -> Result<Vec<W>, String> {
        let i = Decoder::with_ip(f.bits, &n.code, n.at, DecoderOptions::NONE).decode();
        let known = |p: &Place| match *p {
            Place::Operand(k) => i.op_kind(k as u32) == OpKind::Register,
            Place::Fixed(s) => matches!(s, Spot::Reg(_) | Spot::Vec(_)),
            _ => false,
        };
        if n.effects.reads || n.effects.writes || !n.ins.iter().chain(n.outs.iter().map(|o| &o.0)).all(known) {
            return Err(format!("a native instruction from {:#x}: {i}", n.at));
        }
        let mut m = Pages::new();
        m.map_zero(0x1000, 0x1000, R | X | pretend_core::mem::W);
        let mut c = Cpu::new(m);
        c.poke(0x1000, &n.code);
        c.regs = Regs { bits: f.bits, pc: 0x1000, ..Regs::default() };
        let place = |p: &Place| match *p {
            Place::Operand(k) => {
                let r = i.op_register(k as u32);
                if r.is_gpr() {
                    Spot::Reg(r.full_register().number() as u8)
                } else {
                    Spot::Vec(r.number() as u8)
                }
            }
            Place::Fixed(s) => s,
            _ => Spot::Flags,
        };
        for (p, v) in n.ins.iter().zip(args) {
            match place(p) {
                Spot::Reg(r) => c.regs.r[r as usize] = v[0],
                Spot::Vec(r) => c.regs.v[r as usize].0.copy_from_slice(&v[..4]),
                _ => {}
            }
        }
        if c.run(c.icount + 1) != Exit::Limit {
            return Err(format!("a native instruction from {:#x} faults: {i}", n.at));
        }
        let get = |(p, ty): &(Place, Ty)| {
            let v = match place(p) {
                Spot::Reg(r) => eval::word(c.regs.r[r as usize]),
                Spot::Vec(r) => from_bytes(c.regs.v[r as usize].bytes()),
                _ => [0; 8],
            };
            from_bytes(&bytes(&v)[..ty.bytes() as usize])
        };
        Ok(n.outs.iter().map(get).collect())
    }
}

/// What a call leaves behind.
#[derive(PartialEq, Debug)]
struct After {
    /// The registers in which the recovered function returns something, and those that it keeps.
    regs: Vec<(Spot, [u64; 2])>,
    input: Vec<u8>,
}

fn part_of(s: Spot, v: &[u64]) -> (Spot, [u64; 2]) {
    (s, [v[0], if matches!(s, Spot::Vec(_)) { v[1] } else { 0 }])
}

const JUNK: u64 = 0xa5a5_a5a5;

fn kept(f: &Func) -> impl Iterator<Item = Spot> + '_ {
    let bits = if f.bits == 64 { 16 } else { 8 };
    (0..bits).filter(|r| *r != 4).flat_map(|r| [Spot::Reg(r), Spot::Vec(r)]).filter(|s| f.abi.keeps.has(*s))
}

fn run(w: &Plain, f: &Func, others: &FxMap<u64, Func>, input: &[u8]) -> Result<After, String> {
    let mut out = Around { w, others, mem: FxMap::default() };
    input.iter().enumerate().for_each(|(i, b)| {
        out.mem.insert(INPUT + i as u64, *b);
    });
    let args = arguments(&f.abi, w, &[INPUT]);
    match eval::run(f, &args, &mut out, 10_000_000)? {
        Left::Ret(r) if !r.is_empty() => {
            let mut regs: Vec<_> = f.abi.rets.iter().zip(&r).map(|(p, v)| part_of(p.at, v)).collect();
            regs.extend(kept(f).map(|s| part_of(s, &[JUNK, 0])));
            Ok(After { regs, input: (0..input.len() as u64).map(|i| out.mem[&(INPUT + i)]).collect() })
        }
        other => Err(format!("{other:?}")),
    }
}

/// The result of the machine code, carried out by the emulator.
fn truth(w: &Plain, f: &Func, at: u64, input: &[u8], steps: &mut u64) -> Result<After, String> {
    const BACK: u64 = 0x6f00_0000;
    let mut m = Pages::new();
    let all = R | X | pretend_core::mem::W;
    for (from, bytes, ..) in &w.parts {
        let (first, end) = (from & !0xfff, (from + bytes.len() as u64 + 0xfff) & !0xfff);
        (first..end).step_by(0x1000).for_each(|p| m.map_zero(p, 0x1000, all))
    }
    // where fs begins, with what the other side reads from memory that is not there
    m.map_zero(0, 0x1000, all);
    m.map_zero(INPUT, 0x1000, all);
    m.map_zero(STACK - 0x10_0000, 0x10_1000, all);
    let mut c = Cpu::new(m);
    for (from, bytes, ..) in &w.parts {
        c.poke(*from, bytes);
    }
    c.poke(INPUT, input);
    c.poke(0, &[0xcc; 0x1000]);
    c.regs = Regs { bits: w.bits, pc: at, ..Regs::default() };
    c.regs.r[..16].fill(JUNK);
    c.regs.v[..16].iter_mut().for_each(|v| v.0[0] = JUNK);
    c.regs.r[4] = STACK;
    c.regs.r[if w.windows { 1 } else { 7 }] = INPUT;
    c.poke(STACK, &BACK.to_le_bytes()[..w.bits as usize / 8]);
    if w.bits == 32 {
        c.poke(STACK + 4, &(INPUT as u32).to_le_bytes());
    }
    let end = c.run(200_000_000);
    *steps += c.icount;
    if c.regs.pc != BACK {
        return Err(format!("the machine code stops at {:#x}: {end:?}", c.regs.pc));
    }
    let value = |s: Spot| match s {
        Spot::Reg(r) => part_of(s, &[c.regs.r[r as usize]]),
        Spot::Vec(r) => part_of(s, &c.regs.v[r as usize].0[..2]),
        _ => part_of(s, &[0]),
    };
    let mut after = vec![0; input.len()];
    c.peek(INPUT, &mut after);
    Ok(After { regs: f.abi.rets.iter().map(|p| p.at).chain(kept(f)).map(value).collect(), input: after })
}

fn size(f: &Func) -> (usize, usize) {
    let s = Shape::of(f);
    (s.order.len(), s.order.iter().map(|b| f.block(*b).insts.len()).sum())
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [protected, original, name, valid, rest @ ..] = &a[..] else {
        return eprintln!("file PROTECTED ORIGINAL SYMBOL VALID_INPUT [print]");
    };
    let (file, plain) = (load(protected), load(original));
    let number = name.strip_prefix("0x").and_then(|n| u64::from_str_radix(n, 16).ok());
    let Some(at) = plain.symbol(name).or(number) else { return eprintln!("{name} is not in {original}") };
    let (world, p) = (file.world(&plain), plain.world(&plain));
    let o = Options { most_steps: 40_000_000, ..Options::default() };
    let base = recover(&p, at, &o).unwrap_or_else(|e| panic!("original: {e}"));
    let now = Instant::now();
    let got: Recovered = match recover(&world, at, &o) {
        Ok(r) => r,
        Err(e) => return println!("{protected}: FAILED {e} after {:?}", now.elapsed()),
    };
    let time = now.elapsed();
    let ((b0, i0), (b1, i1)) = (size(&base.f), size(&got.f));
    println!(
        "{protected}: {b1} blocks {i1} instructions (original {b0} and {i0}), {} steps {} hidden in {time:.2?}",
        got.steps, got.hidden
    );
    let (w, p) = (world.plain, p.plain);
    let mut others = FxMap::default();
    for s in ["mix"] {
        if let Some(at) = plain.symbol(s) {
            others.insert(at, recover(&p, at, &o).unwrap_or_else(|e| panic!("{s}: {e}")).f);
        }
    }
    let mut wrong = vec![];
    let (mut seed, mut ones, mut changed, mut steps, mut tried) = (1u64, 0, 0, 0, 0);
    // 200 inputs, fewer if the protected code is very slow, but the first ones always
    for i in 0..200usize {
        if i >= 20 && steps > 2_000_000_000 {
            break;
        }
        tried += 1;
        let mut input = valid.as_bytes().to_vec();
        input.resize(64, 0);
        let mut random = || {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            seed >> 33
        };
        match i {
            0 => {}
            1..=150 => input[i % valid.len()] ^= 1 << (random() % 8),
            _ => input.iter_mut().take(valid.len()).for_each(|b| *b = random() as u8),
        }
        let (x, y) = (truth(&w, &got.f, at, &input, &mut steps), run(&w, &got.f, &others, &input));
        let result = |a: &Result<After, String>| a.as_ref().map_or(0, |a| a.regs.first().map_or(0, |r| r.1[0] as u32));
        changed += (result(&x) != result(&truth(&p, &got.f, at, &input, &mut 0))) as u32;
        ones += (result(&x) == 1) as u32;
        if x != y || x.is_err() {
            wrong.push(format!("input {i}: {x:?} became {y:?}"))
        }
    }
    let problems = check(&got.f);
    let good = wrong.is_empty() && got.open.is_empty() && problems.is_empty();
    println!(
        "  {} on {tried} inputs, {} instructions of the protected code each",
        if good { "COMPLETE" } else { "NOT COMPLETE" },
        steps / tried
    );
    if changed > 0 || ones == 0 {
        println!("  the protected code accepts {ones} of {tried} inputs and differs from the original for {changed}")
    }
    if !good {
        println!("  {} of {tried} differ, check {:?}", wrong.len(), &problems[..problems.len().min(3)]);
        wrong.iter().take(3).for_each(|w| println!("  {w}"));
        got.open.iter().take(6).for_each(|o| println!("  open at {:#x}: {}", o.from, o.why));
    }
    println!("  keys {:?}\n  notes {:?}", got.keys, &got.f.notes[..got.f.notes.len().min(8)]);
    if rest.iter().any(|x| x == "print") {
        println!("{}\n----\n{}", print(&base.f), print(&got.f))
    }
    let _ = w.area(at);
}
