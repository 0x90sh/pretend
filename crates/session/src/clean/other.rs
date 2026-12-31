//! Functions of 64-bit ARM as text. Nearly everything else here is about x86, so this module answers what recovery
//! asks from memory, symbols and given types alone. It neither compares functions nor writes code.

use super::abi::{library, never_returns, takes_format};
use super::given::meanings;
use super::lift::{guarded, side_by_side, words};
use super::scene::within;
use super::show;
use crate::expr;
use crate::names;
use crate::say::{count, lines, short, some, Reply};
use crate::session::{Res, Session};
use crate::timeline::Moment;
use pretend_core::arch::Arch;
use pretend_core::cpu::Regs;
use pretend_core::mem::{Mem, R, W, X};
use pretend_image::types::{Type, Types};
use pretend_image::{Data, Function, Names};
use pretend_os::Os;
use pretend_recover::lower::{convention, lower_for, name_of, settle};
use pretend_recover::{Area, Open, Options, World};
use pretend_simplify::{simplify, Settings};
use pretend_ssa::check::check;
use pretend_ssa::shape::Shape;
use pretend_ssa::{Abi, End, Func, Op, Part, Spot, To, Ty};
use pretend_view::Arm;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const NOT_COMPARED: &str = "recovered, not compared with the original, which is only done for x86";
const LONGEST_TEXT: usize = 400;
/// More lines than anybody reads. What is shown of them is decided later.
const MOST_LINES: usize = 20_000;
/// Calls of a function that are collected to see what is done with its results.
const MOST_CALLERS: usize = 32;
const MOST_THREADS: usize = 6;

/// A program for 64-bit ARM at one moment, for a function of one of its files.
struct Program {
    mem: Mem,
    windows: bool,
    /// The file from its first to behind its last byte, or all of memory for code without one.
    module: (u64, u64),
    /// Distance from the addresses in the file to those in memory.
    shift: u64,
    others: Vec<(u64, u64)>,
    /// Names of the functions of libraries, by their address and by that of the stubs in front of them. If the file is
    /// a library, its own ones are among them.
    imports: BTreeMap<u64, String>,
    abis: BTreeMap<u64, Abi>,
    /// Functions that do not come back according to their type.
    ends: BTreeSet<u64>,
    /// Memory that counts as constant because the user says so, from and to.
    constant: Vec<(u64, u64)>,
}

impl Program {
    fn is_inside(&self, at: u64) -> bool {
        at >= self.module.0 && at < self.module.1
    }

    fn is_read_only(&self, at: u64) -> bool {
        self.mem.prot(at).is_some_and(|p| p & (R | W) == R)
    }

    /// The string at an address that the program cannot change. The other value says whether its characters are
    /// wide, which they never are here.
    fn text(&self, at: u64) -> Option<(String, bool)> {
        if !self.is_inside(at) || !self.is_read_only(at) {
            return None;
        }
        let mut b = [0; LONGEST_TEXT];
        let n = self.mem.peek(at, &mut b);
        let end = b[..n].iter().position(|c| *c == 0)?;
        let t = String::from_utf8(b[..end].to_vec()).ok()?;
        let good = t.chars().count() > 1 && t.chars().all(|c| !c.is_control() || "\r\n\t".contains(c));
        good.then_some((t, false))
    }

    /// The instructions of the file that call one of these functions, or jump to it.
    fn callers(&self, wanted: &[u64]) -> BTreeMap<u64, Vec<u64>> {
        let mut all: BTreeMap<u64, Vec<u64>> = wanted.iter().map(|a| (*a, vec![])).collect();
        let mut b = vec![0u8; 1 << 16];
        for g in self.mem.regions().filter(|g| g.prot & X != 0 && self.is_inside(g.start)) {
            for at in (g.start..g.end).step_by(1 << 16) {
                let n = (g.end - at).min(1 << 16) as usize;
                let n = self.mem.peek(at, &mut b[..n]);
                for (i, w) in b[..n].chunks_exact(4).enumerate() {
                    let w = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                    // the bit above these six tells a call from a jump
                    if w >> 26 & 0x1f != 5 {
                        continue;
                    }
                    let from = at + 4 * i as u64;
                    let to = from.wrapping_add_signed(((w << 6) as i32 >> 4) as i64);
                    if let Some(l) = all.get_mut(&to).filter(|l| l.len() < MOST_CALLERS) {
                        l.push(from)
                    }
                }
            }
        }
        all
    }

    /// Leaves out what a call with a constant format passes on by chance.
    fn trim(&self, f: &mut Func) {
        for i in 0..f.calls.len() {
            let c = &f.calls[i];
            let To::Import(to) = c.to else { continue };
            let Some(name) = self.imports.get(&to).filter(|n| c.abi.more && takes_format(n)) else { continue };
            let Some(known) = self.abi(to) else { continue };
            let n = known.params.len();
            let format = n.checked_sub(1).and_then(|k| c.args.get(k)).map(|v| f.op(*v));
            let Some(Op::Image(at) | Op::Con(at)) = format else { continue };
            let Some((ints, reals)) = self.text(at).and_then(|t| asks_for(&t.0, name.contains("scanf"))) else {
                continue;
            };
            // on Windows the arguments behind the declared ones are all in general registers
            let (ints, reals) = if self.windows { (ints + reals, 0) } else { (ints, reals) };
            let own = |is: fn(&Part) -> bool| known.params.iter().filter(|p| is(p)).count();
            let ints = own(|p| matches!(p.at, Spot::Reg(_))) + ints;
            let reals = own(|p| matches!(p.at, Spot::Vec(_))) + reals;
            let keep = |p: &Part| match p.at {
                Spot::Reg(r) => r < 8 && (r as usize) < ints,
                Spot::Vec(v) => v < 8 && (v as usize) < reals,
                _ => false,
            };
            let keep: Vec<bool> = c.abi.params.iter().enumerate().map(|(k, p)| k < n || keep(p)).collect();
            if keep.len() != c.args.len() {
                continue;
            }
            let kept = |is: fn(&Part) -> bool| c.abi.params.iter().zip(&keep).filter(|x| *x.1 && is(x.0)).count();
            let all = kept(|p| matches!(p.at, Spot::Reg(_))) == ints && kept(|p| matches!(p.at, Spot::Vec(_))) == reals;
            let c = &mut f.calls[i];
            let mut each = keep.iter();
            c.args.retain(|_| each.next() == Some(&true));
            let mut each = keep.iter();
            c.abi.params.retain(|_| each.next() == Some(&true));
            // the others are on the stack, or nothing is known about them
            c.abi.more = !all
        }
    }
}

impl World for Program {
    fn bits(&self) -> u32 {
        64
    }

    fn arch(&self) -> Arch {
        Arch::Arm64
    }

    fn windows(&self) -> bool {
        self.windows
    }

    fn area(&self, at: u64) -> Area {
        match self.mem.prot(at) {
            Some(p) if p & X != 0 && within(&self.others, at) => Area::Library,
            Some(p) if p & X != 0 => Area::Program,
            _ => Area::None,
        }
    }

    fn code(&self, at: u64, to: &mut [u8]) -> usize {
        self.mem.peek(at, to)
    }

    fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
        let last = at.saturating_add(to.len().max(1) as u64 - 1);
        if self.mem.peek(at, to) < to.len() {
            return false;
        }
        if self.constant.iter().any(|c| at >= c.0 && last < c.1) {
            return true;
        }
        if !self.is_inside(at) || !self.is_read_only(at) || !self.is_read_only(last) {
            return false;
        }
        // the loader fills in addresses that are others in every run, and only functions have a name instead
        let Ok(v) = <[u8; 8]>::try_from(&*to) else { return true };
        let v = u64::from_le_bytes(v);
        self.is_inside(v) || self.mem.prot(v).is_none() || self.imports.contains_key(&v)
    }

    fn private(&self, _: u64, _: &mut [u8]) -> bool {
        false
    }

    fn import(&self, at: u64) -> Option<u64> {
        self.imports.contains_key(&at).then_some(at)
    }

    fn abi(&self, at: u64) -> Option<Abi> {
        if let Some(a) = self.abis.get(&at) {
            return Some(a.clone());
        }
        library("", self.imports.get(&at)?, 64, self.windows).map(|a| turned(&a))
    }

    fn returns(&self, at: u64) -> bool {
        !self.ends.contains(&at) && !self.imports.get(&at).is_some_and(|n| never_returns(n))
    }

    fn moves(&self, at: u64) -> bool {
        let mut b = [0; 8];
        self.shift != 0 && self.mem.peek(at, &mut b) == 8 && self.is_inside(u64::from_le_bytes(b))
    }
}

/// The convention of this processor for a function whose types are known by the one of x86. That lists the
/// parameters in the order of the declaration.
fn turned(a: &Abi) -> Abi {
    // behind them comes the number of vectors, if there can be more
    let is_count = |p: &&Part| a.more && p.at == Spot::Reg(0);
    let params: Vec<Ty> = a.params.iter().filter(|p| !is_count(p)).map(|p| p.ty).collect();
    convention(&params, a.rets.first().map(|p| p.ty), a.more)
}

/// How many integers and floating-point numbers the text of a format asks for. Those that read their input take
/// addresses only.
fn asks_for(t: &str, reads: bool) -> Option<(usize, usize)> {
    let (mut ints, mut reals, mut rest) = (0, 0, t);
    while let Some(i) = rest.find('%') {
        rest = &rest[i + 1..];
        let end = rest.find(|c: char| !"-+ #0123456789.*hlLqjzt'".contains(c))?;
        let (flags, kind) = (&rest[..end], rest[end..].chars().next()?);
        let stars = flags.matches('*').count();
        match kind {
            '%' => {}
            // it is read and thrown away
            _ if reads && stars > 0 => {}
            'a' | 'e' | 'f' | 'g' | 'A' | 'E' | 'F' | 'G' if !reads => {
                ints += stars;
                reals += 1
            }
            'm' if !reads => {}
            'a' | 'e' | 'f' | 'g' | 'c' | 'd' | 'i' | 'n' | 'o' | 'p' | 's' | 'u' | 'x' | 'X' => ints += 1 + stars,
            _ => return None,
        }
        rest = &rest[end + kind.len_utf8()..]
    }
    Some((ints, reals))
}

struct Lifted {
    at: u64,
    raw: Func,
    f: Func,
    open: Vec<Open>,
    steps: u64,
    /// Operations before and after simplification.
    size: (usize, usize),
    /// Why the simplified version is not used.
    refused: Option<String>,
}

impl Lifted {
    fn state(&self) -> String {
        let Some(o) = self.open.first() else { return NOT_COMPARED.into() };
        let more = if self.open.len() > 1 { format!(" and {} more", self.open.len() - 1) } else { String::new() };
        format!("OPEN at {:#x}{more}: {}", o.from, o.why)
    }

    fn put(&self, r: &mut Reply) {
        r.put("at", self.at).put("state", self.state()).put("steps", self.steps);
        r.put("size", json!([self.size.0, self.size.1])).put("blocks", self.f.blocks.len());
        r.put("open", self.open.iter().map(|o| json!({"at": o.from, "why": o.why})).collect::<Vec<_>>());
    }
}

fn recovered(p: &Program, o: &Options, s: &Settings, at: u64, callers: &[u64]) -> Res<Lifted> {
    let r = lower_for(p, at, o, Some(callers))?;
    let mut raw = r.f;
    // the address of a library function is another one in every run, its name is not
    for i in raw.insts.iter_mut().filter(|i| i.ty == Ty::I64) {
        if let Op::Con(a) = i.op {
            if p.imports.contains_key(&a) {
                i.op = Op::Image(a)
            }
        }
    }
    p.trim(&mut raw);
    if let Some(w) = check(&raw).first() {
        return Err(format!("recovery made a function that is not valid: {w}"));
    }
    let mut f = raw.clone();
    let report = simplify(&mut f, s)?;
    let (mut size, mut refused) = (report.size, None);
    if p.abi(at).is_none() && settle(&mut f) {
        size.1 = simplify(&mut f, s)?.size.1
    }
    if let Some(w) = check(&f).first() {
        refused = Some(format!("NOT USED: the simplified version, it is not valid: {w}"));
        f = raw.clone()
    }
    let is_open = Shape::of(&f).order.iter().any(|b| matches!(f.block(*b).end, End::Lost(..) | End::Open));
    let open = if is_open { r.open } else { vec![] };
    Ok(Lifted { at, raw, f, open, steps: r.steps, size, refused })
}

/// The function value by value, with the registers and instructions of this processor.
fn values(f: &Func, names: &Names, regs: &Regs) -> String {
    let mut out = String::new();
    for l in show::values(f, names).lines() {
        if l.starts_with("abi ") || l.starts_with(' ') {
            out += &with_registers(&with_instruction(l, regs))
        } else {
            out += l
        }
        out.push('\n')
    }
    out
}

/// Every place in a list is in front of a colon.
fn with_registers(l: &str) -> String {
    let is_word = |c: char| c.is_ascii_alphanumeric() || "+-".contains(c);
    let mut out = String::new();
    let mut rest = l;
    while let Some(i) = rest.find(':') {
        let before = rest[..i].char_indices().rev().find(|x| !is_word(x.1));
        let from = before.map_or(0, |(k, c)| k + c.len_utf8());
        out += &rest[..from];
        match rest[from..i].parse::<Spot>() {
            Ok(s) => out += &name_of(s),
            Err(()) => out += &rest[from..i],
        }
        out.push(':');
        rest = &rest[i + 1..]
    }
    out + rest
}

/// `v3 = native 1f2003d5 WORD at 0x401000 ...` with the text of the instruction in the place of the word.
fn with_instruction(l: &str, regs: &Regs) -> String {
    let text = || {
        let (head, rest) = l.split_once(" = native ")?;
        let mut parts = rest.splitn(3, ' ');
        let (hex, _, tail) = (parts.next()?, parts.next()?, parts.next()?);
        let at = tail.split(' ').nth(1).and_then(expr::number).unwrap_or(0);
        let code = u32::from_str_radix(hex, 16).ok()?.to_be_bytes();
        let text = pretend_text::foreign(regs, at, &code)?;
        // a colon in it is not behind a place
        Some(format!("{head} = native {hex} \"{}\" {tail}", text.replace(':', " ")))
    };
    text().unwrap_or_else(|| l.to_string())
}

impl Session {
    /// Whether the program is for 64-bit ARM.
    pub(super) fn is_arm(&self) -> bool {
        let r = &self.m.cpu.regs;
        r.arch == Arch::Arm64 && r.bits == 64
    }

    /// Why `clean` writes nothing for such a program.
    pub(super) fn no_arm_code(&self) -> String {
        format!(
            "clean cannot write code for 64-bit ARM yet. pretend lift {} FUNCTION shows a function as pseudo code",
            self.id
        )
    }

    /// What is known about the file that a function belongs to.
    fn arm_program(&mut self, of: u64) -> Program {
        let windows = matches!(self.m.sys.os, Os::Windows(_));
        let mods = names::modules(&self.m);
        let own = mods.iter().find(|x| x.has(of)).cloned();
        let others = mods.iter().filter(|x| own.as_ref().is_none_or(|o| o.base != x.base));
        let others = names::flat(others.map(|x| (x.base, x.base.saturating_add(x.size))).collect());
        let exports = self.exports();
        let mut imports: BTreeMap<u64, String> =
            exports.iter().filter_map(|(at, l)| Some((*at, l.first()?.1.clone()))).collect();
        if let Some(x) = own.as_ref().filter(|_| !windows) {
            let stubs = self.names.imports_of(&mut self.m, x);
            imports.extend(stubs.into_iter().map(|(n, at)| (at, n.split('@').next().unwrap_or("").to_string())));
        }
        let (abis, ends) = self.given_abis(64, windows);
        let given = &self.clean.given.names;
        // a large structure comes back through an address in x8, which a list of types does not tell
        let is_plain = |at: &u64| {
            let ret = given.functions.get(at).and_then(|f| f.proto.as_ref()).map(|p| given.types.plain(&p.ret));
            ret.is_none_or(|t| !matches!(t, Type::Named(_)) || given.types.size(t).is_some_and(|n| n <= 8))
        };
        let abis = abis.into_iter().filter(|x| is_plain(&x.0)).map(|(at, a)| (at, turned(&a))).collect();
        Program {
            mem: self.m.cpu.mem.clone(),
            windows,
            module: own.as_ref().map_or((0, u64::MAX), |x| (x.base, x.base.saturating_add(x.size))),
            shift: own.as_ref().map_or(0, |x| x.bias),
            others,
            imports,
            abis,
            ends: ends.into_iter().collect(),
            constant: vec![],
        }
    }

    /// The name of a function or variable from the symbols.
    fn arm_name(&mut self, p: &Program, at: u64) -> Option<String> {
        if let Some(n) = p.imports.get(&at) {
            return Some(n.clone());
        }
        let name = self.names.of(&mut self.m, at).filter(|n| !n.contains("+0x"))?;
        let own = name.split_once('!').filter(|_| p.is_inside(at)).map(|x| x.1.to_string());
        own.or(Some(name))
    }

    /// All names that a reader of a function needs, at the addresses in memory.
    fn arm_names(&mut self, p: &Program, f: &Func) -> Names {
        let mut n = self.clean.given.names.clone();
        if n.types.pointer == 0 {
            n.types = Types::new(8, p.windows)
        }
        let mut called = BTreeSet::from([f.at]);
        called.extend(f.calls.iter().filter_map(|c| match c.to {
            To::Code(a) | To::Import(a) => Some(a),
            To::Value => None,
        }));
        let used = f.insts.iter().filter_map(|i| if let Op::Image(a) = i.op { Some(a) } else { None });
        for at in called.iter().copied().chain(used).collect::<BTreeSet<u64>>() {
            let name = self.arm_name(p, at);
            if called.contains(&at) || p.area(at) != Area::None && name.is_some() {
                let new = || Function { origin: "found".into(), ..Function::default() };
                let g = n.functions.entry(at).or_insert_with(new);
                if g.name.is_empty() {
                    let own = || format!("sub_{:x}", if p.is_inside(at) { at.wrapping_sub(p.shift) } else { at });
                    g.name = name.unwrap_or_else(own)
                }
            } else if let Some(name) = name.filter(|_| p.area(at) == Area::None) {
                n.data.entry(at).or_insert_with(|| Data { name, ty: None, note: String::new() });
            }
        }
        if let Some(g) = n.functions.get_mut(&f.at) {
            self.clean.given.fill(f.at, g)
        }
        n
    }

    /// `lift` for such a program.
    pub(super) fn lift_arm(&mut self, a: &Value, at: Moment) -> Res<Reply> {
        if self.m.cpu.regs.big() {
            return Err("functions of ARM can only be recovered if its data are little-endian".into());
        }
        if let Some(k) = ["key", "no_key", "unroll", "inside", "assume"].iter().find(|k| !a[**k].is_null()) {
            return Err(format!("--{} is only for functions of x86", k.replace('_', "-")));
        }
        let kind = a["show"].as_str().unwrap_or("c");
        match kind {
            "c" | "ir" | "raw" | "blocks" => {}
            "asm" => return Err(self.no_arm_code()),
            k => return Err(format!("--show takes c, ir, raw or blocks for 64-bit ARM, not {}", short(k))),
        }
        self.goto_in(self.program(), at)?;
        let mut list: Vec<u64> = vec![];
        for w in words(&a["functions"]) {
            if matches!(w.rsplit('!').next(), Some("hidden" | "lifted")) {
                return Err(format!("{w} is only for x86. Name functions of 64-bit ARM by their name or address"));
            }
            let at = self.addr_here(&w)?;
            if at % 4 != 0 || self.m.cpu.mem.prot(at).is_none_or(|p| p & X == 0) {
                return Err(format!("there is no code at {at:#x}"));
            }
            if !list.contains(&at) {
                list.push(at)
            }
        }
        let Some(first) = list.first().copied() else {
            return Err("hidden functions are only found in x86 code. Name a function of 64-bit ARM to see it".into());
        };
        let mut p = self.arm_program(first);
        if let Some(at) = list.iter().find(|at| !p.is_inside(**at)) {
            return Err(format!("{first:#x} and {at:#x} are in two files. Name functions of one file at a time"));
        }
        for t in words(&a["constant"]) {
            let (at, n) = t.rsplit_once(':').unwrap_or((&t, "8"));
            let n = expr::number(n).filter(|n| *n > 0).ok_or("--constant takes ADDR:SIZE")?;
            let at = self.addr_here(at)?;
            p.constant.push((at, at.saturating_add(n)))
        }
        let (o, s) = (self.arm_options(a)?, self.arm_settings(a)?);
        let work: Vec<(u64, Vec<u64>)> = p.callers(&list).into_iter().collect();
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get() / 2).clamp(1, MOST_THREADS);
        // what the end of the time stops fails by itself, the others are shown
        let time = self.brake.within(self.limits.time);
        let run = |x: &(u64, Vec<u64>)| (!o.brake.on()).then(|| guarded(|| recovered(&p, &o, &s, x.0, &x.1)));
        let done = side_by_side(&work, threads, run);
        drop(time);
        self.brake.check()?;
        let mut done: BTreeMap<u64, Res<Lifted>> =
            work.iter().map(|x| x.0).zip(done).filter_map(|(at, r)| Some((at, r?))).collect();
        if list.len() > 1 {
            return Ok(self.arm_list(&p, &list, done, a));
        }
        let l = done.remove(&first).unwrap_or_else(|| Err(format!("{first:#x} could not be recovered")))?;
        self.arm_one(&p, l, kind, a)
    }

    fn arm_options(&mut self, a: &Value) -> Res<Options> {
        let mut o = Options { brake: self.brake.clone(), ..Options::default() };
        for t in a["target"].as_array().cloned().unwrap_or_else(|| vec![a["target"].clone()]) {
            let Some(t) = t.as_str() else { continue };
            let (from, to) = t.split_once('=').ok_or("--target takes JUMP=ADDR,ADDR")?;
            let from = self.addr_here(from)?;
            let to = to.split(',').map(|x| self.addr_here(x.trim())).collect::<Res<Vec<_>>>()?;
            o.targets.push((from, to))
        }
        Ok(o)
    }

    fn arm_settings(&self, a: &Value) -> Res<Settings> {
        let mut without = words(&a["without"]);
        let known: Vec<&str> = pretend_simplify::PASSES.iter().map(|p| p.name).collect();
        if let Some(x) = without.iter().find(|x| !known.contains(&&x[..])) {
            return Err(format!("there is no pass {}. Passes: {}", short(x), known.join(", ")));
        }
        // it tells arguments from leftovers by the registers of x86
        without.push("calls".into());
        let rules = self.rules.simplify_rules().map_err(|e| format!("a taught rule does not hold: {e}"))?;
        Ok(Settings { brake: self.brake.clone(), rules, without, ..Settings::default() })
    }

    fn arm_one(&mut self, p: &Program, mut l: Lifted, kind: &str, a: &Value) -> Res<Reply> {
        let names = self.arm_names(p, &l.f);
        self.clean.given.label(&mut l.f);
        l.f.name = names.functions.get(&l.at).map_or(String::new(), |f| f.name.clone());
        let regs = self.m.cpu.regs.clone();
        let shown = match kind {
            "c" => {
                let text = |at: u64, code: &[u8]| pretend_text::foreign(&regs, at, code);
                let loaded = (p.module.0..p.module.1, p.module.0.wrapping_sub(p.shift));
                let addresses = a["addresses"] == true;
                let o = pretend_view::Options { addresses, most_lines: MOST_LINES, loaded };
                let strings = |at: u64| p.text(at);
                let arm = Arm { text: &text };
                let t = guarded(|| Ok(pretend_view::listing_of_arm(&l.f, &names, &o, &strings, &arm)))?;
                self.clean.shown.insert(l.at, (Arc::new(l.f.clone()), Some(meanings(&t))));
                t.text
            }
            "raw" => values(&l.raw, &names, &regs),
            "blocks" => show::blocks(&l.f),
            _ => {
                self.clean.shown.insert(l.at, (Arc::new(l.f.clone()), None));
                values(&l.f, &names, &regs)
            }
        };
        let mut r = Reply::new(format!("{}   {:#x}   {}", l.f.name, l.at, l.state()));
        r.line("");
        let all: Vec<String> = shown.lines().map(String::from).collect();
        let max = if a["lines"].is_null() { 120 } else { lines(a) };
        let left = all.len().saturating_sub(max);
        r.lines.extend(all.into_iter().take(max));
        if left > 0 {
            r.line(format!("... {} more. --lines {} shows all", some(left as u64, "line"), left + max));
        }
        r.line("");
        r.line(format!(
            "{} followed. {} in {} remain",
            some(l.steps, "instruction"),
            some(l.size.1 as u64, "operation"),
            some(l.f.blocks.len() as u64, "block"),
        ));
        r.lines.extend(l.refused.clone());
        for o in l.open.iter().skip(1).take(4) {
            r.partly(format!("open at {:#x}: {}", o.from, o.why));
        }
        // the pseudo code begins with them
        for n in l.f.notes.iter().take(if kind == "c" { 0 } else { 4 }) {
            r.partly(n.clone());
        }
        if let Some(o) = l.open.first() {
            r.next(format!("pretend look {} code:{:#x}:20", self.id, o.from));
        } else if !p.abis.contains_key(&l.at) {
            let ty = self.clean.given.type_shown(&shown);
            r.next(format!("pretend name {} {:#x} NAME --type \"{ty}\"", self.id, l.at));
        }
        l.put(&mut r);
        r.put("code", shown);
        Ok(r)
    }

    fn arm_list(&mut self, p: &Program, list: &[u64], done: BTreeMap<u64, Res<Lifted>>, a: &Value) -> Reply {
        let mut rows: Vec<(u8, String, Value)> = vec![];
        for at in list {
            let name = self.arm_name(p, *at).map_or(String::new(), |n| format!(" {n}"));
            match done.get(at) {
                Some(Ok(l)) => {
                    let mut r = Reply::new("");
                    l.put(&mut r);
                    let blocks = some(l.f.blocks.len() as u64, "block");
                    let size = format!("{} -> {} in {blocks}", count(l.steps), some(l.size.1 as u64, "operation"));
                    let state = if l.open.is_empty() { String::new() } else { format!("   {}", l.state()) };
                    rows.push((l.open.is_empty() as u8 + 1, format!("{at:#x}{name}   {size}{state}"), r.data))
                }
                x => {
                    let why = x.and_then(|e| e.as_ref().err()).map_or("there was no time left for it", |e| &e[..]);
                    let text = format!("{at:#x}{name}   FAILED: {why}");
                    rows.push((0, text, json!({"at": at, "failed": why})))
                }
            }
        }
        rows.sort_by_key(|r| r.0);
        let of = |k: u8| rows.iter().filter(|r| r.0 == k).count();
        let mut r = Reply::new(format!(
            "{}: {} {NOT_COMPARED}, {} open, {} failed",
            some(list.len() as u64, "function"),
            of(2),
            of(1),
            of(0)
        ));
        r.put("functions", rows.iter().map(|x| x.2.clone()).collect::<Vec<_>>());
        if let Some(at) = rows.first().and_then(|x| x.2["at"].as_u64()) {
            r.next(format!("pretend lift {} {at:#x}", self.id));
        }
        r.lines.extend(rows.into_iter().map(|x| x.1));
        r.cut(lines(a), "--lines 200 shows more");
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};

    /// A program that ends at once, with functions behind its start at 0x401010.
    fn opened(functions: &[u32]) -> (Engine, Session) {
        // mov x0, 0; mov x8, 93; svc 0; nop
        let start = [0xd280_0000u32, 0xd280_0ba8, 0xd400_0001, 0xd503_201f];
        let code: Vec<u8> = start.iter().chain(functions).flat_map(|w| w.to_le_bytes()).collect();
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "arch": "arm64", "os": "linux", "file": {"name": "tiny"}});
        let s = crate::open::open(&e, "s1", &a, code).unwrap().0;
        (e, s)
    }

    fn lift(s: &mut Session, a: Value) -> Value {
        let at = s.cur;
        s.lift_arm(&a, at).unwrap().json()
    }

    #[test]
    fn a_function_becomes_text() {
        // add w0, w0, w1, lsl 2; ret; and dmb ish; b 0x401010
        let (_e, mut s) = opened(&[0x0b01_0800, 0xd65f_03c0, 0xd503_3bbf, 0x17ff_fffd]);
        assert!(s.is_arm() && s.no_arm_code().contains("pretend lift s1"));
        let r = lift(&mut s, json!({"functions": ["0x401010"]}));
        let code = r["code"].as_str().unwrap();
        assert!(code.contains("return ") && !code.contains("asm(") && !code.contains("/*"), "{code}");
        assert_eq!((r["open"].as_array().unwrap().len(), r["steps"].as_u64()), (0, Some(2)));
        assert!(r["result"].as_str().unwrap().contains("not compared"));
        let r = lift(&mut s, json!({"functions": ["0x401018"]}));
        let code = r["code"].as_str().unwrap();
        assert!(code.contains("asm(\"dmb ish\")"), "{code}");
        let r = lift(&mut s, json!({"functions": ["0x401010"], "show": "ir"}));
        let code = r["code"].as_str().unwrap();
        assert!(code.contains("(x0: i32, x1: i32) -> (x0: ") && !code.contains("rax"), "{code}");
        let r = lift(&mut s, json!({"functions": ["0x401010", "0x401018"]}));
        assert_eq!(r["functions"].as_array().unwrap().len(), 2)
    }

    #[test]
    fn both_commands_know_the_processor() {
        let (_e, mut s) = opened(&[0x0b01_0800, 0xd65f_03c0]);
        let a = json!({"functions": ["0x401010"]});
        let r = s.cmd_lift(&a).unwrap().json();
        assert!(r["code"].as_str().unwrap().contains("return "), "{r}");
        assert!(s.cmd_clean(&a).err().unwrap().contains("cannot write"))
    }

    #[test]
    fn what_is_only_for_x86_is_refused() {
        let (_e, mut s) = opened(&[0xd65f_03c0]);
        let at = s.cur;
        let mut why = |a: Value| s.lift_arm(&a, at).err().unwrap();
        assert!(why(json!({"functions": ["hidden"]})).contains("only for x86"));
        assert!(why(json!({"functions": ["0x401010"], "unroll": 2})).contains("--unroll"));
        assert!(why(json!({"functions": ["0x401010"], "show": "asm"})).contains("cannot write"));
        assert!(why(json!({"functions": ["0x401011"]})).contains("no code"));
        assert!(why(json!({})).contains("Name a function"))
    }

    #[test]
    fn registers_and_instructions_in_the_text_of_values() {
        let regs = Regs { arch: Arch::Arm64, bits: 64, ..Regs::default() };
        let l = "  v3 = native 1f2003d5 pop at 0x401000 (rax: v1, r16: v2, stack+8: v4) -> (xmm3: v128) state";
        let l = with_registers(&with_instruction(l, &regs));
        assert_eq!(l, "  v3 = native 1f2003d5 \"nop\" at 0x401000 (x0: v1, x16: v2, stack+0: v4) -> (v3: v128) state")
    }

    #[test]
    fn formats_ask_for_both_kinds_of_numbers() {
        assert_eq!(asks_for("%d %5.2f %s %*d%%\n", false), Some((4, 1)));
        assert_eq!(asks_for("%lf %*d %d", true), Some((2, 0)));
        assert_eq!((asks_for("%", false), asks_for("%[a-z]", true)), (None, None))
    }

    #[test]
    fn parameters_go_into_the_registers_of_the_processor() {
        let a = turned(&library("", "printf", 64, false).unwrap());
        assert_eq!((a.params.iter().map(|p| p.at).collect::<Vec<_>>(), a.more), (vec![Spot::Reg(0)], true));
        let a = convention(&[Ty::I64; 9], Some(Ty::V128), false);
        assert_eq!((a.params[7].at, a.params[8].at, a.rets[0].at), (Spot::Reg(7), Spot::Stack(8), Spot::Vec(0)));
        assert!(a.keeps.has(Spot::Reg(29)) && a.keeps.has(Spot::Vec(8)) && !a.keeps.has(Spot::Reg(18)))
    }
}
