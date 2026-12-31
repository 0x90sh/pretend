//! Runs code without an operating system, for every architecture: a function, a piece of a file, a
//! boot sector or firmware. System calls, interrupts, ports and device registers wait for an answer
//! from outside.

use crate::elf::Elf;
use crate::event::{Sure, What};
use crate::machine::{fault_text, Arg, Crash, Machine, Os, Reply, Unknown, Wait};
use crate::vfs::{Id, Node};
use crate::world::World;
use pretend_core::arch::arm::system::{self, System, Wrote};
use pretend_core::arch::handler::{self, What as Cause};
use pretend_core::arch::kinds::Kind;
use pretend_core::arch::{arm, gpr, tricore, Arch, Slot};
use pretend_core::cpu::{reg, Access, Cpu, Exit, Fault, Regs};
use pretend_core::mem::{Back, Mem, Why, R, W, X};
use pretend_core::outside::Wish;
use pretend_core::x86sys;
use pretend_keep::Keep;
use std::sync::Arc;

#[derive(Clone, Debug, Keep)]
pub struct Raw {
    pub name: String,
    pub node: Id,
    pub base: u64,
    pub size: u64,
    pub bias: u64,
    pub entry: u64,
    pub kind: &'static str,
}

/// Return address of the first function. Nothing is mapped there, so returning ends the run.
pub const BACK: u64 = 0x7fff_f000;
pub const STACK: u64 = 0x7fff_0000;
const ROOM: u64 = 0x10_0000;
const TAG_STACK: u32 = crate::linux::load::TAG_STACK;
pub const DEVICE: u8 = 8;

/// Registers of a system call, by the conventions of Linux.
pub struct Habit {
    pub nr: usize,
    pub args: Vec<usize>,
}

pub fn habit(r: &Regs) -> Habit {
    let from = |a: u8, n: u8| (a..a + n).map(|i| gpr(i) as usize).collect::<Vec<_>>();
    let (nr, args) = match r.arch {
        Arch::X86 if r.bits == 64 => (0, vec![7, 6, 2, 10, 8, 9]),
        Arch::X86 => (0, vec![3, 1, 2, 6, 7, 5]),
        Arch::Arm64 => (8, from(0, 6)),
        Arch::Arm => (7, from(0, 6)),
        Arch::Riscv => (gpr(17) as usize, from(10, 6)),
        Arch::Mips => (2, from(4, if r.bits == 64 { 6 } else { 4 })),
        Arch::Ppc => (0, from(3, 6)),
        Arch::Sparc => (1, from(8, 6)),
        Arch::S390x => (1, from(2, 6)),
        Arch::M68k => (0, vec![1, 2, 3, 4, 5, 8]),
        Arch::Tricore => (15, from(4, 4)),
    };
    Habit { nr, args }
}

pub fn name_of(r: &Regs, i: usize) -> &'static str {
    let list = r.family().regs.iter().chain(r.family().more);
    let hit =
        |x: &&(&'static str, Slot)| matches!(x.1, Slot::R(k, 0, n) if k as usize == i && n as u32 >= r.bits.min(64));
    list.clone()
        .find(hit)
        .or_else(|| list.clone().find(|x| matches!(x.1, Slot::R(k, 0, _) if k as usize == i)))
        .map_or("?", |x| x.0)
}

pub struct Start<'a> {
    pub kind: Kind,
    pub name: &'a str,
    pub data: Arc<Vec<u8>>,
    pub base: Option<u64>,
    pub entry: Option<u64>,
    pub world: World,
}

pub fn open(s: Start) -> Result<Machine, String> {
    let k = s.kind;
    let mut world = s.world;
    let node = world
        .files
        .put_own(&format!("/{}", s.name), Node::file(s.data.to_vec(), 0o755))
        .map_err(|e| format!("cannot put {}: {e:?}", s.name))?;
    let mut m = Machine::new(Mem::new(), Os::Bare, world);
    let all = R | W | X;
    let small = k.bits == 16;
    let top = if small { 0x7c00 } else { STACK };
    match small {
        true => m.cpu.map(0, 0x11_0000, all, Back::Zero, 0, 0, 0),
        false => m.cpu.map(top - ROOM, ROOM, all, Back::Zero, 0, TAG_STACK, top - ROOM),
    }
    let elf = Elf::is_elf(&s.data);
    let table = if elf || k.mode & arm::kind::M == 0 { None } else { vectors(&s.data) };
    let near = table.map(|t| t.1 as u64 & !0xf_ffff).filter(|b| table.unwrap().1 as u64 - b < s.data.len() as u64);
    let base = s.base.or(near).unwrap_or(if small { 0x7c00 } else { 0x10000 });
    let start = match (s.entry, table) {
        (Some(e), _) => base.wrapping_add(e),
        (None, Some((_, reset))) => reset as u64,
        _ => base,
    };
    let mut raw =
        Raw { name: s.name.into(), node, base, size: s.data.len() as u64, bias: base, entry: start, kind: k.name };
    if elf {
        let e = Elf::parse(s.data.clone())?;
        let (mut from, mut to) = (u64::MAX, 0u64);
        for p in e.loads() {
            let (a, b) = (
                p.addr & !4095,
                p.addr
                    .checked_add(p.mem)
                    .and_then(|e| e.checked_next_multiple_of(4096))
                    .ok_or("a segment of the file ends beyond the address space")?,
            );
            if b - a > 1 << 32 {
                return Err(format!("a segment of the file needs {} MB of memory", (b - a) >> 20));
            }
            lay(&mut m, a, b, all)?;
            let d = s
                .data
                .get(p.off as usize..(p.off.saturating_add(p.file.min(p.mem)) as usize).min(s.data.len()))
                .unwrap_or(&[]);
            m.cpu.poke(p.addr, d);
            let end = p.real.checked_add(p.file).and_then(|e| e.checked_next_multiple_of(4096));
            if let Some(end) = end.filter(|e| {
                p.real != p.addr && p.file > 0 && e - p.real < 1 << 30 && lay(&mut m, p.real & !4095, *e, all).is_ok()
            }) {
                if p.real >= to || end <= from {
                    m.cpu.poke(p.real, d);
                }
            }
            (from, to) = (from.min(a), to.max(b))
        }
        if from > to {
            return Err("the file has no loadable segments".into());
        }
        (raw.base, raw.size, raw.bias) = (from, to - from, 0);
        raw.entry = s.entry.unwrap_or(e.entry)
    } else {
        let end = base
            .checked_add(raw.size.max(1))
            .and_then(|e| e.checked_next_multiple_of(4096))
            .ok_or("the code ends beyond the address space")?;
        if small && end > 0x1_0000 {
            return Err("16-bit code must end below 0x10000. It can load other segments itself".into());
        }
        if !small {
            lay(&mut m, base & !4095, end, all)?
        }
        m.cpu.poke(base, &s.data);
    }
    k.begin(&mut m.cpu);
    m.cpu.flush();
    let word = k.bits as u64 / 8;
    let mut sp = if small { top } else { top - 0x400 };
    let r = &mut m.cpu.regs;
    match r.link() {
        Some(l) => r.r[l as usize] = if k.arch == Arch::Sparc { BACK - 8 } else { BACK },
        None if small => {}
        None => {
            sp -= word;
            let b = r.bytes_of(BACK, word as usize);
            m.cpu.poke(sp, &b[..word as usize]);
        }
    }
    if k.mode & arm::kind::M != 0 {
        let mut b = [0; 8];
        let table = if elf { (m.cpu.peek(raw.base, &mut b) == 8).then(|| vectors(&b)).flatten() } else { table };
        arm::returns(&mut m.cpu.regs, true);
        if let Some((s, _)) = table {
            m.cpu.regs.write_slot(Slot::Special(arm::VTOR), raw.base as u128);
            sp = s as u64;
            lay(&mut m, (sp - 1) & !0xf_ffff, sp.next_multiple_of(4096), all)?
        }
        for p in system::PAGES {
            if m.cpu.mem.is_free(p, 4096) {
                m.cpu.map(p, 4096, R | W, Back::Device(1), 0, 0, p)
            }
        }
        m.sys.system = Some(System::new(&m.cpu))
    }
    let r = &mut m.cpu.regs;
    if k.arch == Arch::Sparc {
        match k.bits {
            64 => sp -= 2047,
            _ => r.family().slot("wim").into_iter().for_each(|s| r.write_slot(s, 2)),
        }
    }
    if k.arch == Arch::Mips && k.bits == 64 {
        r.family().slot("status").into_iter().for_each(|s| r.write_slot(s, r.read_slot(s) | 1 << 26))
    }
    let at = r.sp_reg();
    r.r[at] = sp;
    match k.arch {
        // position-independent code expects its own address in these
        Arch::Mips => r.r[gpr(25) as usize] = raw.entry,
        Arch::Ppc => r.r[12] = raw.entry,
        _ => {}
    }
    match k.arch {
        Arch::X86 => r.pc = raw.entry,
        _ => r.write_slot(Slot::Pc, raw.entry as u128),
    }
    if k.arch == Arch::Tricore {
        areas(&mut m)?;
        tricore::enter(&mut m.cpu, BACK);
    }
    m.sys.os = Os::Raw(Arc::new(raw));
    m.sys.modules = 1;
    Ok(m)
}

fn areas(m: &mut Machine) -> Result<(), String> {
    const AT: u64 = 0x4000_0000;
    const N: u64 = 1024;
    lay(m, AT, AT + N * 64, R | W)?;
    let name = |i: u64| (AT >> 12 | i) as u32;
    for i in 0..N - 1 {
        m.cpu.poke(AT + i * 64, &name(i + 1).to_le_bytes());
    }
    for (n, i) in [("fcx", 0), ("lcx", N - 4)] {
        let s = m.cpu.regs.family().slot(n).unwrap();
        m.cpu.regs.write_slot(s, name(i) as u128)
    }
    Ok(())
}

fn vectors(d: &[u8]) -> Option<(u32, u32)> {
    let word = |i: usize| Some(u32::from_le_bytes(d.get(i..i + 4)?.try_into().ok()?));
    let (sp, reset) = (word(0)?, word(4)?);
    (sp % 4 == 0 && sp >= 0x1000 && reset % 2 == 1).then_some((sp, reset))
}

fn lay(m: &mut Machine, from: u64, to: u64, prot: u8) -> Result<(), String> {
    if to > pretend_core::mem::TOP {
        return Err(format!("{to:#x} is above the highest address"));
    }
    let mut a = from;
    while a < to {
        if m.cpu.mem.region(a).is_some_and(|r| r.tag == TAG_STACK) {
            return Err(format!(
                "{a:#x} overlaps the stack ({:#x} to {STACK:#x}), choose another --base",
                STACK - ROOM
            ));
        }
        if m.cpu.mem.region(a).is_none() {
            m.cpu.map(a, 4096, prot, Back::Zero, 0, 0, from)
        }
        a += 4096
    }
    Ok(())
}

fn wish_text(w: &Wish) -> Option<(&'static str, u64, u8, Option<u64>)> {
    Some(match *w {
        Wish::Read { at, len } => ("read", at, len, None),
        Wish::Write { at, len, value } => ("write", at, len, Some(value)),
        Wish::In { port, len } => ("in", port as u64, len, None),
        Wish::Out { port, len, value } => ("out", port as u64, len, Some(value as u64)),
        Wish::Page { .. } | Wish::Tell { .. } | Wish::Look | Wish::Msr { .. } | Wish::Space { .. } => return None,
    })
}

fn turned(r: &Regs, w: &Wish, v: u64, len: u8) -> u64 {
    let v = if len < 8 { v & ((1 << (8 * len)) - 1) } else { v };
    match w {
        Wish::Read { .. } | Wish::Write { .. } if r.big() => v.swap_bytes() >> (64 - 8 * len.clamp(1, 8) as u32),
        _ => v,
    }
}

fn inside(m: &mut Machine, w: &Wish) -> bool {
    let Machine { cpu, sys, .. } = m;
    let Some(s) = &mut sys.system else { return false };
    let now = cpu.icount + s.skipped;
    let answer = match *w {
        Wish::Read { at, len } if system::PAGES.contains(&(at & !4095)) && !s.played(at, len as u64) => {
            s.read(cpu, at, len, now)
        }
        Wish::Write { at, len, value } if system::PAGES.contains(&(at & !4095)) && !s.played(at, len as u64) => {
            let v = turned(&cpu.regs, w, value, len);
            sys.turn_end = cpu.icount + 1;
            match s.write(cpu, at, len, v, now) {
                Some(Wrote::Reset) => {
                    m.end(0, "the program reset the processor".into(), None);
                    return true;
                }
                Some(Wrote::Protects) => {
                    m.note("the program enables the memory protection unit, which is not emulated, so all memory stays accessible", Sure::Partial);
                    Some(0)
                }
                w => w.map(|_| 0),
            }
        }
        Wish::Read { at, .. } | Wish::Write { at, .. } => {
            if sys.answer.is_some() {
                s.used(at, if let Wish::Write { value, .. } = *w { Some(value) } else { None })
            }
            None
        }
        _ => None,
    };
    let Some(v) = answer else { return false };
    let (Wish::Read { len, .. } | Wish::Write { len, .. }) = *w else { return false };
    m.sys.gave.push(turned(&m.cpu.regs, w, v, len));
    true
}

pub fn wish(m: &mut Machine, w: Wish) -> Option<Unknown> {
    if inside(m, &w) {
        return None;
    }
    let Some((what, at, len, value)) = wish_text(&w) else {
        return Some(Unknown { kind: "device", name: "page".into(), nr: 0, args: vec![], note: String::new() });
    };
    let value = value.map(|v| turned(&m.cpu.regs, &w, v, len));
    let num = |name: &'static str, v: u64| Arg {
        name: name.into(),
        value: v,
        text: if name == "size" { v.to_string() } else { format!("{v:#x}") },
    };
    let mut args = vec![
        num(if matches!(w, Wish::In { .. } | Wish::Out { .. }) { "port" } else { "address" }, at),
        num("size", len as u64),
    ];
    args.extend(value.map(|v| num("value", v)));
    let guess = m.sys.answer.is_none() && m.sys.guess;
    let ans = match m.sys.answer.take() {
        Some(a) => (a.ret, if a.guessed { Sure::Guessed } else { Sure::Yours }),
        None if guess => (0, Sure::Guessed),
        None => {
            return Some(Unknown { kind: "device", name: format!("{what} {at:#x}"), nr: at, args, note: String::new() })
        }
    };
    m.sys.gave.push(turned(&m.cpu.regs, &w, ans.0, len));
    let read = value.is_none();
    let size = if len == 1 { "1 byte".into() } else { format!("{len} bytes") };
    m.event(What::Call {
        name: format!("device {what}").into(),
        raw: [at, len as u64, value.unwrap_or(0), 0, 0, 0],
        args: match value {
            Some(v) => format!("{at:#x}, {size}, {v:#x}"),
            None => format!("{at:#x}, {size}"),
        }
        .into(),
        ret: if read { ans.0 } else { 0 },
        text: if read { format!("{:#x}", ans.0) } else { String::new() }.into(),
        sure: ans.1,
    });
    None
}

fn handled(m: &mut Machine, n: u8) -> bool {
    use x86sys::at::*;
    let r = &m.cpu.regs;
    let (idt, limit, real) = (r.sys[IDT], r.sys[IDT_LIMIT], r.sys[CR0] & 1 == 0);
    let long = r.sys[EFER] & 1 << 10 != 0;
    let size = if real {
        4
    } else if long {
        16
    } else {
        8
    };
    let at = idt.wrapping_add(n as u64 * size);
    let mut b = [0; 16];
    let b = &mut b[..size as usize];
    (n as u64 + 1) * size <= limit + 1
        && m.cpu.peek(at, b) == size as usize
        && if real { b.iter().any(|b| *b != 0) } else { b[5] & 0x80 != 0 }
}

pub fn happened(raw: &Raw, m: &mut Machine, e: Exit) -> Reply {
    let x86 = m.cpu.regs.arch == Arch::X86;
    match e {
        Exit::Syscall | Exit::Sysenter if x86 && enters(m, e == Exit::Sysenter) => Reply::Done,
        Exit::Syscall | Exit::Sysenter | Exit::Int(_) => {
            let from = m.cpu.sys_old[0];
            if takes(m, if matches!(e, Exit::Int(_)) { Cause::Break } else { Cause::Call }, from) {
                return Reply::Done;
            }
            if let Exit::Int(n) = e {
                if x86 && handled(m, n) {
                    if x86sys::interrupt(&mut m.cpu, n, from).is_ok() {
                        m.cpu.flush();
                        return Reply::Done;
                    }
                    return crashed(m, &Fault::Trap(x86sys::SHUTDOWN));
                }
            }
            call(m, e)
        }
        Exit::Halt if may_come(m) => Reply::Wait(for_one(m)),
        Exit::Halt => {
            m.end(0, "the processor waits for an interrupt, but no handler is installed".into(), None);
            Reply::Done
        }
        Exit::Fault(Fault::Page { at, access: Access::Run, .. }) if m.cpu.regs.arch.code_at(at) == BACK => {
            let v = m.cpu.regs.result();
            let v = if m.cpu.regs.bits == 64 { v } else { v as u32 as u64 };
            m.end(v as i64, format!("{} returned {v:#x}", raw.name), None);
            Reply::Done
        }
        Exit::Fault(Fault::Page { at, access: Access::Run, .. }) if arm::is_back(&m.cpu.regs, at) && back(m) => {
            match &m.sys.system {
                Some(s) if s.sleeps_on() && m.cpu.regs.sys[arm::IPSR] == 0 => Reply::Wait(for_one(m)),
                _ => Reply::Done,
            }
        }
        Exit::Fault(f) if x86 => {
            // the program handles processor exceptions itself. Unmapped memory is no fault for a
            // processor and ends the run
            let n = x86sys::vector(&m.cpu, f).map(|v| v.0);
            if own(&f) && n.is_some_and(|n| handled(m, n)) && x86sys::raise(&mut m.cpu, f).is_ok() {
                m.cpu.flush();
                return Reply::Done;
            }
            crashed(m, &f)
        }
        Exit::Step if x86 && handled(m, 1) && x86sys::step(&mut m.cpu).is_ok() => {
            m.cpu.flush();
            Reply::Done
        }
        Exit::Fault(f) => {
            let from = m.cpu.regs.at();
            if own(&f) && takes(m, Cause::Fault(f), from) {
                return Reply::Done;
            }
            match f {
                Fault::Trap(n) if m.cpu.regs.arch == Arch::Sparc && pretend_core::arch::sparc::serve(&mut m.cpu, n) => {
                    Reply::Done
                }
                _ => crashed(m, &f),
            }
        }
        e => {
            let text = if e == Exit::Step {
                "a single step with the trap flag, but no handler is installed".into()
            } else {
                format!("{e:?}")
            };
            m.end(-1, text.clone(), Some(Crash { what: "fault".into(), pc: m.cpu.regs.at(), at: None, text }));
            Reply::Done
        }
    }
}

/// Maximum number of instructions until a program that enables interrupts again receives a pending
/// one.
pub const SOON: u64 = 100;

fn may_come(m: &mut Machine) -> bool {
    let c = &mut m.cpu;
    match c.regs.arch {
        Arch::X86 => c.regs.fx & 0x200 != 0,
        _ => {
            handler::ready(c, Cause::Line(15))
                || m.sys
                    .system
                    .as_ref()
                    .is_some_and(|s| s.listens_to().into_iter().any(|n| arm::address(c, n as u64) != 0))
        }
    }
}

fn for_one(m: &Machine) -> Wait {
    let all: Vec<_> = m.sys.system.iter().flat_map(|s| s.listens_to()).map(|n| n.to_string()).collect();
    let on = if all.is_empty() { String::new() } else { format!(" (enabled: {})", all.join(", ")) };
    Wait { until: None, on: format!("an interrupt{on}").into(), what: Arc::new([]) }
}

fn back(m: &mut Machine) -> bool {
    let n = m.cpu.regs.sys[arm::IPSR] as u32;
    let done = arm::back_m(&mut m.cpu).is_ok();
    if let Some(s) = m.sys.system.as_mut().filter(|_| done) {
        s.ends(n);
        m.sys.turn_end = m.cpu.icount
    }
    done
}

/// Raises an interrupt from outside, taken once the program allows it. `n` is the vector of x86, the
/// exception of a Cortex-M, the cause of RISC-V, the line of MIPS, the level of a 68k or SPARC, the
/// interruption code of an s390x, 0 IRQ, 1 FIQ and 2 SError on other ARM, and 0 external, 1
/// decrementer and 2 critical on PowerPC.
pub fn interrupt(m: &mut Machine, n: u32) -> Result<(), String> {
    if !matches!(m.sys.os, Os::Raw(_)) {
        return Err("only programs opened with --os none accept interrupts".into());
    }
    if m.sys.lines.len() >= 100 {
        return Err("100 interrupts are already pending and the program accepts none of them".into());
    }
    let there = match m.cpu.regs.arch {
        Arch::X86 if n > 255 => return Err(format!("there is no interrupt {n}, the highest number is 255")),
        Arch::X86 => handled(m, n as u8),
        Arch::Tricore => return Err("external interrupts are not supported on TriCore".into()),
        _ => handler::ready(&mut m.cpu, Cause::Line(n)),
    };
    if !there {
        return Err(format!("the program currently has no handler for interrupt {n}"));
    }
    m.sys.lines.push(n);
    // the current instruction runs first, otherwise a rule there would see its own interrupt again
    m.sys.turn_end = m.sys.turn_end.min(m.cpu.icount + 2);
    Ok(())
}

fn settle(m: &mut Machine) {
    let Some(s) = &mut m.sys.system else { return };
    s.runs_to(m.cpu.icount + s.skipped);
    let off: Vec<u32> =
        std::mem::take(&mut m.sys.lines).into_iter().filter(|n| !s.sent.has(*n) && !s.send(*n)).collect();
    for n in off {
        m.note(
            format!(
                "interrupt {n} is pending, but the program has not enabled it (bit {} of {:#x})",
                n % 32,
                0xe000_e100 + (n as u64 - 16) / 32 * 4
            ),
            Sure::Exact,
        )
    }
}

fn urgent(m: &mut Machine) {
    settle(m);
    let Machine { cpu: c, sys, .. } = m;
    let Some(s) = &mut sys.system else { return };
    if !sys.gave.is_empty() || sys.held != (false, 0) {
        return sys.turn_end = c.icount + 1;
    }
    sys.turn_end = s.tick_at().map_or(u64::MAX, |t| t - s.skipped);
    let Some(n) = s.next(&c.regs, true) else { return };
    let (sent, to, pc) = (s.sent.has(n), arm::address(c, n as u64), c.regs.arch.code_at(c.regs.pc));
    s.sent.put(n, false);
    if to == 0 {
        let text = format!("interrupt {n} was delivered, but the program has no handler for it");
        return m.end(-1, text.clone(), Some(Crash { what: "fault".into(), pc, at: None, text }));
    }
    match s.enter(c, n, to, pc) {
        Ok(()) if sent => m.note(format!("interrupt {n} was delivered"), Sure::Exact),
        Ok(()) => {}
        Err(f) => _ = crashed(m, &f),
    }
}

pub fn sleeps(m: &mut Machine) -> Option<Result<(), String>> {
    let long = m.sys.system.as_mut()?.sleeps(&m.cpu.regs, m.cpu.icount)?;
    Some(if long { Err(IDLE.into()) } else { Ok(()) })
}

pub const IDLE: &str = "only its own clock wakes the program, without any new effect";
fn next_line(m: &Machine) -> Option<usize> {
    if !m.sys.gave.is_empty() || m.sys.held != (false, 0) {
        return None;
    }
    let r = &m.cpu.regs;
    m.sys.lines.iter().position(|n| if r.arch == Arch::X86 { r.fx & 0x200 != 0 } else { handler::listens(r, *n) })
}

pub fn wakes(m: &mut Machine) -> bool {
    settle(m);
    match &m.sys.system {
        Some(s) => s.next(&m.cpu.regs, false).is_some(),
        None => next_line(m).is_some(),
    }
}

pub fn lines(m: &mut Machine) {
    if m.sys.system.is_some() {
        return urgent(m);
    }
    let Some(i) = next_line(m) else { return };
    let n = m.sys.lines.remove(i);
    let done = match m.cpu.regs.arch {
        Arch::X86 => x86sys::deliver(&mut m.cpu, n as u8, None, false),
        _ => {
            let pc = m.cpu.regs.pc;
            handler::enter(&mut m.cpu, Cause::Line(n), pc)
        }
    };
    m.cpu.flush();
    match done {
        Ok(()) => m.note(format!("interrupt {n} was delivered"), Sure::Exact),
        Err(f) => _ = crashed(m, &f),
    }
}

fn takes(m: &mut Machine, what: Cause, from: u64) -> bool {
    let Machine { cpu: c, sys, .. } = m;
    let loops = |c: &mut Cpu, to: u64| {
        let mut b = [0; 2];
        c.peek(to & !1, &mut b) == 2 && b == [0xfe, 0xe7]
    };
    if let Some(s) = &mut sys.system {
        let (n, back) = match what {
            Cause::Call => (system::SVCALL, c.regs.arch.code_at(c.regs.pc)),
            Cause::Break => (system::DEBUG, from),
            _ => (system::USAGE, from),
        };
        if n == system::SVCALL && arm::address(c, n as u64) == 0 {
            return false;
        }
        let Some(n) = s.becomes(&c.regs, n) else { return false };
        s.note(arm::why(what));
        let to = arm::address(c, n as u64);
        return to != 0 && !loops(c, to) && s.enter(c, n, to, back).is_ok();
    }
    if c.regs.mode & arm::kind::M != 0 && c.regs.arch == Arch::Arm && arm::way_m(c, what).is_some_and(|a| loops(c, a)) {
        return false;
    }
    handler::ready(c, what) && handler::enter(c, what, from).is_ok()
}

fn own(f: &Fault) -> bool {
    !matches!(f, Fault::Page { why, .. } if !matches!(why, Why::Missing | Why::Refused | Why::NonCanonical))
}

fn crashed(m: &mut Machine, f: &Fault) -> Reply {
    let at = if let Fault::Page { at, .. } = f { Some(*at) } else { None };
    let text = match f {
        Fault::Trap(x86sys::SHUTDOWN) => {
            "the processor shut down: an exception occurred while another one was being delivered".into()
        }
        Fault::Trap(n) if m.cpu.regs.arch == Arch::Tricore => format!("trap of class {}, number {}", n >> 8, n & 0xff),
        _ => fault_text(f),
    };
    m.end(-1, text.clone(), Some(Crash { what: "fault".into(), pc: m.cpu.regs.at(), at, text }));
    Reply::Done
}

fn enters(m: &mut Machine, sysenter: bool) -> bool {
    use x86sys::at::*;
    let r = &m.cpu.regs;
    let set =
        if sysenter { r.sys[SYSENTER_CS] & !3 != 0 } else { r.sys[LSTAR] != 0 && r.bits == 64 && r.sys[EFER] & 1 != 0 };
    if !set {
        return false;
    }
    let ok = if sysenter { x86sys::enter_sysenter(&mut m.cpu) } else { x86sys::enter_syscall(&mut m.cpu) }.is_ok();
    m.cpu.flush();
    ok
}

pub fn asked(m: &mut Machine, e: &Exit) -> Option<Unknown> {
    let from = m.cpu.sys_old[0];
    let mut b = [0u8; 24];
    let n = m.cpu.peek(m.cpu.regs.arch.code_at(from), &mut b);
    let r = &m.cpu.regs;
    let h = habit(r);
    let cut = |v: u64| if r.bits == 64 { v } else { v as u32 as u64 };
    let arg =
        |i: &usize| Arg { name: name_of(r, *i).into(), value: cut(r.r[*i]), text: format!("{:#x}", cut(r.r[*i])) };
    let text = pretend_text::read(r, m.cpu.profile.feat, from, &b[..n]).map_or(String::new(), |i| i.text);
    let (name, nr, mut args) = match e {
        Exit::Syscall | Exit::Sysenter => {
            let nr = cut(r.r[h.nr]);
            (format!("{nr}"), nr, h.args.iter().map(arg).collect::<Vec<_>>())
        }
        Exit::Int(n) => {
            (format!("interrupt {n:#x}"), *n as u64, [vec![h.nr], h.args].concat().iter().map(arg).collect())
        }
        _ => return None,
    };
    for a in &mut args {
        let mut b = [0; 60];
        let n = if a.value < 4096 { 0 } else { m.cpu.peek(a.value, &mut b) };
        let k = b[..n].iter().take_while(|c| (0x20..0x7f).contains(*c)).count();
        if k > 3 {
            a.text += &format!(" {:?}", String::from_utf8_lossy(&b[..k]))
        }
    }
    Some(Unknown { kind: "system call", name, nr, args, note: text })
}

fn call(m: &mut Machine, e: Exit) -> Reply {
    let Some(u) = asked(m, &e) else { return Reply::Done };
    let guess = m.sys.guess;
    let ans = match m.sys.answer.take() {
        Some(a) => a,
        None if guess => Arc::new(crate::Answer { guessed: true, ..Default::default() }),
        None => return Reply::Unknown(Box::new(u)),
    };
    for (at, b) in &ans.writes {
        m.cpu.poke(*at, b);
    }
    let r = &mut m.cpu.regs;
    let to = if r.arch == Arch::X86 { reg::RAX as usize } else { r.family().ret as usize };
    r.r[to] = match r.bits {
        64 => ans.ret,
        32 => ans.ret as u32 as u64,
        _ => r.r[to] & !0xffff | ans.ret & 0xffff,
    };
    let mut raw = [0; 6];
    u.args.iter().zip(&mut raw).for_each(|(a, r)| *r = a.value);
    let args: Vec<String> = u.args.iter().map(|a| format!("{}={}", a.name, a.text)).collect();
    m.event(What::Call {
        name: if matches!(e, Exit::Int(_)) { u.name } else { format!("system call {}", u.name) }.into(),
        raw,
        args: args.join(", ").into(),
        ret: ans.ret,
        text: format!("{:#x}", ans.ret).into(),
        sure: if ans.guessed { Sure::Guessed } else { Sure::Yours },
    });
    Reply::Done
}
