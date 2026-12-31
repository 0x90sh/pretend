//! Exceptions, and the frames that carry a thread's registers to user mode. The kernel only builds
//! the frame and enters `KiUserExceptionDispatcher`; the real ntdll decides who handles the
//! exception.

use super::*;
use crate::machine::Crash;
use pretend_core::cpu::{reg::*, Access, Regs, RF, TF};
use pretend_core::help::{in_use, part, places, set_part, supported, PARTS};
use pretend_core::x86sys::at::DR;

pub const CONTEXT: usize = 0x4d0;
const MACHINE: u64 = 0x590;
const AREA: u64 = 0x5c0;
/// The area without anything but the upper halves of YMM0 to YMM15.
const AREA_LEN: usize = 0x140;

pub const CONTROL: u32 = 0x10_0001;
const INTEGER: u32 = 0x10_0002;
const FLOATS: u32 = 0x10_0008;
const DEBUG: u32 = 0x10_0010;
const XSTATE: u32 = 0x10_0040;
const ALL: u32 = 0x10_005f;

/// Bits of DR6 and DR7 that the processor always reports as set.
const DR6_ONE: u64 = 0xffff_0ff0;
const DR7_ONE: u64 = 0x400;

pub const NONCONTINUABLE: u32 = 1;

#[derive(Clone, Debug)]
pub struct Record {
    pub code: u32,
    pub flags: u32,
    pub addr: u64,
    pub info: Vec<u64>,
}

impl Record {
    pub fn new(code: u32, addr: u64, info: &[u64]) -> Record {
        Record { code, flags: 0, addr, info: info.to_vec() }
    }

    fn access(&self) -> Option<[u64; 2]> {
        (self.code == st::ACCESS_VIOLATION && self.info.len() >= 2).then(|| [self.info[0], self.info[1]])
    }

    pub fn bytes(&self) -> Vec<u8> {
        let b = Bytes::new().u32(self.code).u32(self.flags).u64(0).u64(self.addr).u32(self.info.len() as u32).u32(0);
        self.info.iter().fold(b, |b, i| b.u64(*i)).to(0x98).0
    }

    fn read(m: &mut Machine, at: u64) -> Result<Record, Out> {
        let b = m.cpu.read_vec(at, 0x98)?;
        let u32 = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let u64 = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        let n = u32(24) as usize;
        if n > 15 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        Ok(Record { code: u32(0), flags: u32(4), addr: u64(16), info: (0..n).map(|i| u64(32 + i * 8)).collect() })
    }
}

pub fn legacy(r: &Regs) -> Vec<u8> {
    let x = &r.x87;
    let used = x.used;
    let b = Bytes::new().u16(x.cw).u16(x.sw & !0x3800 | (x.top as u16 & 7) << 11).u8(used).u8(0).u16(x.op);
    let mut b = b.u64(x.ip).u64(x.dp).u32(r.mxcsr).u32(0xffff);
    for i in 0..8 {
        let s = &x.st[(x.top as usize + i) & 7];
        b = b.u64(s.m).u16(s.se).u16(0).u32(0)
    }
    for v in &r.v[..16] {
        b = b.u64(v.0[0]).u64(v.0[1])
    }
    b.to(512).0
}

pub fn set_legacy(r: &mut Regs, b: &[u8]) {
    let u16 = |i: usize| u16::from_le_bytes(b[i..i + 2].try_into().unwrap());
    let u64 = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    r.x87.cw = u16(0);
    r.x87.sw = u16(2) & !0x3800;
    r.x87.top = (u16(2) >> 11 & 7) as u8;
    r.x87.used = b[4];
    r.x87.op = u16(6);
    (r.x87.ip, r.x87.dp) = (u64(8), u64(16));
    r.mxcsr = u64(24) as u32 & 0xffff;
    for i in 0..8 {
        let s = &mut r.x87.st[(r.x87.top as usize + i) & 7];
        (s.m, s.se) = (u64(32 + i * 16), u16(40 + i * 16))
    }
    for i in 0..16 {
        (r.v[i].0[0], r.v[i].0[1]) = (u64(160 + i * 16), u64(168 + i * 16))
    }
}

pub fn debug_of(r: &Regs) -> [u64; 6] {
    let s = |i: usize| r.sys[DR + i];
    if s(7) == 0 {
        [0; 6]
    } else {
        [s(0), s(1), s(2), s(3), s(6), s(7)]
    }
}

/// Accepts only user addresses and no global breakpoints. An empty DR7 clears the other registers
/// too.
pub fn set_debug(r: &mut Regs, dr: [u64; 6]) {
    let on = dr[5] & 0xffff_0355;
    if on == 0 && !r.sys.used() {
        return;
    }
    let own = |v: u64| if on != 0 && v < 0x7fff_ffff_0000 { v } else { 0 };
    let new = [own(dr[0]), own(dr[1]), own(dr[2]), own(dr[3]), 0, 0, if on != 0 { dr[4] & 0xe00f } else { 0 }, on];
    r.sys.all_mut()[DR..DR + 8].copy_from_slice(&new)
}

fn debug_loaded(r: &mut Regs) {
    if r.sys[DR + 7] != 0 {
        r.sys[DR + 6] = DR6_ONE;
        r.sys[DR + 7] |= DR7_ONE
    }
}

pub fn context(r: &Regs, flags: u32) -> Vec<u8> {
    let has = |f: u32| flags & f & 0xffff != 0;
    let mut b = Bytes::new().to(CONTEXT);
    b.put32(0x30, flags);
    let seg = |i: usize| r.seg[i] as u32;
    if has(FLOATS) {
        b.put32(0x34, r.mxcsr);
        b.0[0x100..0x300].copy_from_slice(&legacy(r))
    }
    if has(CONTROL) {
        b.0[0x38..0x3a].copy_from_slice(&(seg(1) as u16).to_le_bytes());
        b.0[0x42..0x44].copy_from_slice(&(seg(2) as u16).to_le_bytes());
        b.put32(0x44, r.eflags() as u32);
        b.put64(0x98, r.r[RSP as usize]);
        b.put64(0xf8, r.pc)
    }
    if has(4) {
        b.put32(0x3a, seg(3) | seg(0) << 16);
        b.put32(0x3e, seg(4) | seg(5) << 16)
    }
    if has(DEBUG) {
        debug_of(r).iter().enumerate().for_each(|(i, v)| b.put64(0x48 + i * 8, *v))
    }
    if has(INTEGER) {
        (0..16).filter(|i| *i != RSP as usize).for_each(|i| b.put64(0x78 + i * 8, r.r[i]))
    }
    b.0
}

pub fn set_context(r: &mut Regs, b: &[u8]) {
    let u32 = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let u64 = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let flags = u32(0x30);
    let has = |f: u32| flags & f & 0xffff != 0;
    if has(FLOATS) {
        set_legacy(r, &b[0x100..0x300]);
        r.mxcsr = u32(0x34) & 0xffff
    }
    if has(CONTROL) {
        r.r[RSP as usize] = u64(0x98);
        r.pc = u64(0xf8);
        // privileged flags are ignored, and interrupts stay enabled
        r.set_eflags(u32(0x44) as u64 & 0x21_0dd5 | 0x202);
        let cs = u32(0x38) as u16 | 3;
        r.seg[1] = if cs == 0x23 { 0x23 } else { 0x33 };
        r.bits = if cs == 0x23 { 32 } else { 64 };
        r.seg[2] = 0x2b;
    }
    if has(DEBUG) {
        set_debug(r, [0, 1, 2, 3, 4, 5].map(|i| u64(0x48 + i * 8)))
    }
    if has(INTEGER) {
        (0..16).filter(|i| *i != RSP as usize).for_each(|i| r.r[i] = u64(0x78 + i * 8))
    }
}

/// The extended state from the XSAVE header on.
#[derive(Clone, Copy)]
pub struct Area {
    pub at: u64,
    pub len: usize,
}

/// The value of the header that names the components of a compacted area, and the size of it.
pub fn compacted(m: &Machine) -> (u64, usize) {
    let set = supported(&m.cpu.profile) & !3 | 4;
    (1 << 63 | set as u64, places(set, true).1 - 512)
}

/// Components with their place from the header on, in the format that `named` asks for.
fn layout(named: u64, len: usize) -> impl Iterator<Item = (u32, usize, usize)> {
    let compact = named >> 63 != 0;
    let (list, _) = places(if compact { named as u32 } else { u32::MAX }, compact);
    list.into_iter().map(|(i, size, at)| (i, size, at - 512)).filter(move |p| p.1 + p.2 <= len)
}

pub fn area(r: &Regs, named: u64, len: usize) -> Vec<u8> {
    let mut b = Bytes::new().u64(0).u64(named).to(len).0;
    let mut used = 0;
    for (i, size, at) in layout(named, len).filter(|p| in_use(r) >> p.0 & 1 != 0) {
        used |= 1u64 << i;
        b[at..at + size].copy_from_slice(&part(r, i))
    }
    b[..8].copy_from_slice(&used.to_le_bytes());
    b
}

/// Loads the components that the area has room for.
pub fn load_area(m: &mut Machine, x: Area, r: &mut Regs) -> Result<(), Out> {
    let b = m.cpu.read_vec(x.at, x.len.min(places(u32::MAX, false).1 - 512))?;
    let u64 = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let have = u64(0) as u32 & supported(&m.cpu.profile);
    for (i, size, at) in layout(u64(8), b.len()) {
        set_part(r, i, if have >> i & 1 != 0 { &b[at..at + size] } else { &[] })
    }
    Ok(())
}

/// Takes over everything that an area holds.
pub fn same_area(r: &mut Regs, from: &Regs) {
    PARTS.iter().for_each(|p| set_part(r, p.0, &part(from, p.0)))
}

pub fn area_at(m: &mut Machine, ex: u64) -> Result<Option<Area>, Out> {
    let off = m.cpu.read_u32(ex + 16)? as i32;
    let len = m.cpu.read_u32(ex + 20)? as usize;
    Ok((len >= AREA_LEN).then(|| Area { at: ex.wrapping_add_signed(off as i64), len }))
}

pub fn wants_area(m: &mut Machine, ex: u64, flags: u32, or: u32) -> Result<Option<Area>, Out> {
    if flags & 0x40 == 0 {
        return Ok(None);
    }
    let at = area_at(m, ex)?;
    if at.is_none() && flags & or == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    Ok(at)
}

pub fn put_area(m: &mut Machine, x: Area, r: &Regs) -> Result<(), Out> {
    let named = m.cpu.read_u64(x.at.wrapping_add(8))?;
    let most = if named >> 63 != 0 { compacted(m).1 } else { places(supported(&m.cpu.profile) | 4, false).1 - 512 };
    m.cpu.write(x.at, &area(r, named, x.len.min(most)))?;
    Ok(())
}

pub fn load_context(m: &mut Machine, at: u64, r: &mut Regs) -> Result<u32, Out> {
    if at & 15 != 0 {
        return Err(Out::St(st::DATATYPE_MISALIGNMENT));
    }
    let b = m.cpu.read_vec(at, CONTEXT)?;
    let flags = u32::from_le_bytes(b[0x30..0x34].try_into().unwrap()) | 0x10_0000;
    if flags & XSTATE == XSTATE {
        if let Some(x) = area_at(m, at + CONTEXT as u64)? {
            load_area(m, x, r)?
        }
    }
    set_context(r, &b);
    Ok(flags)
}

pub const REPORT: u32 = 0x4000_0000;

pub fn save_context(m: &mut Machine, at: u64, r: &Regs, place: u32) -> Result<(), Out> {
    if at & 15 != 0 {
        return Err(Out::St(st::DATATYPE_MISALIGNMENT));
    }
    let mut old = m.cpu.read_vec(at, CONTEXT)?;
    let asked = u32::from_le_bytes(old[0x30..0x34].try_into().unwrap());
    let more = wants_area(m, at + CONTEXT as u64, asked, 0x1f)?;
    let flags =
        0x10_0000 | asked & if more.is_some() { 0x5f } else { 0x1f } | if asked & REPORT != 0 { place } else { 0 };
    let new = context(r, flags);
    old[0x30..0x34].copy_from_slice(&flags.to_le_bytes());
    let has = |f: u32| flags & f & 0xffff != 0;
    let mut take = |from: usize, to: usize| old[from..to].copy_from_slice(&new[from..to]);
    if has(FLOATS) {
        take(0x34, 0x38);
        take(0x100, 0x300)
    }
    if has(CONTROL) {
        take(0x38, 0x3a);
        take(0x42, 0x48);
        take(0x98, 0xa0);
        take(0xf8, 0x100)
    }
    if has(4) {
        take(0x3a, 0x42)
    }
    if has(DEBUG) {
        take(0x48, 0x78)
    }
    if has(INTEGER) {
        take(0x78, 0x98);
        take(0xa0, 0xf8)
    }
    if let Some(x) = more {
        put_area(m, x, r)?
    }
    m.cpu.write(at, &old)?;
    Ok(())
}

pub fn name(code: u32) -> String {
    match code {
        0xe06d_7363 => "C++ exception".into(),
        0xe043_4352 => ".NET exception".into(),
        0x4001_0006 | 0x4001_000a => "debug text".into(),
        0x406d_1388 => "thread name".into(),
        c => match &*show::status(c as u64) {
            t if t.starts_with("0x") => format!("exception {t}"),
            t => t.replace('_', " ").to_lowercase(),
        },
    }
}

impl Windows {
    pub fn trap(&mut self, m: &mut Machine, e: Exit) -> Reply {
        let pc = m.cpu.regs.pc;
        let start = m.cpu.sys_old[0];
        let narrow = m.cpu.regs.bits == 32;
        let none = if narrow { u32::MAX as u64 } else { u64::MAX };
        let deny = |at| (Record::new(st::ACCESS_VIOLATION, at, &[0, none]), at, true);
        // a debugger sees the address after the breakpoint, the program the breakpoint itself
        let behind = matches!(e, Exit::Int(3));
        let (rec, ip, fault) = match e {
            Exit::Int(3) => (Record::new(st::BREAKPOINT, pc - 1, &[0]), pc - 1, false),
            Exit::Int(1) if pc - start == 1 => (Record::new(st::SINGLE_STEP, pc, &[]), pc, false),
            Exit::Int(4) => (Record::new(st::INTEGER_OVERFLOW, pc - 1, &[]), pc, false),
            Exit::Int(0x2c) => (Record::new(st::ASSERTION_FAILURE, start, &[]), start, false),
            Exit::Int(0x2d) => {
                let service = m.cpu.regs.r[0];
                if !narrow && matches!(service, 1 | 3..=5) {
                    m.cpu.regs.pc = pc + 1;
                    return Reply::Done;
                }
                (Record::new(st::BREAKPOINT, pc + 1, &[service]), pc, false)
            }
            Exit::Int(0x29) => {
                let mut r = Record::new(st::STACK_BUFFER_OVERRUN, start, &[m.cpu.regs.r[1] & 0xffff_ffff]);
                r.flags = NONCONTINUABLE;
                m.cpu.regs.pc = start;
                self.die_of(m, &r);
                return Reply::Done;
            }
            Exit::Int(_) => deny(start),
            // single step or debug register: data breakpoints report after the access, code
            // breakpoints before
            Exit::Step | Exit::Fault(Fault::Trap(1)) => {
                let mid = std::mem::take(&mut m.cpu.midway);
                let r = &mut m.cpu.regs;
                r.fx = r.fx & !TF | if mid { RF } else { 0 };
                (Record::new(st::SINGLE_STEP, pc, &[]), pc, false)
            }
            Exit::Sysenter | Exit::Syscall => (Record::new(st::ILLEGAL_INSTRUCTION, start, &[]), start, true),
            Exit::Fault(Fault::Overflow) => (Record::new(st::INTEGER_OVERFLOW, pc, &[]), pc + 1, false),
            Exit::Fault(f) => match self.fault_record(m, f, pc, none) {
                Some(r) => (r, pc, true),
                None => return Reply::Done,
            },
            e => {
                let text = format!("{e:?}");
                return Reply::Unknown(Box::new(Unknown {
                    kind: "trap",
                    name: text,
                    nr: 0,
                    args: vec![],
                    note: String::new(),
                }));
            }
        };
        m.cpu.regs.pc = ip;
        self.raise_seen(m, rec, fault, if behind { pc } else { ip });
        Reply::Done
    }

    fn fault_record(&mut self, m: &mut Machine, f: Fault, pc: u64, none: u64) -> Option<Record> {
        let (code, info) = match f {
            Fault::Page { at, access, why } => {
                let kind = match access {
                    Access::Read => 0,
                    Access::Write => 1,
                    Access::Run => 8,
                };
                match why {
                    Why::Guard => match self.touch_stack(m, at) {
                        Stack::Grown => return None,
                        Stack::Over => (st::STACK_OVERFLOW, vec![1, at]),
                        Stack::Other => {
                            self.drop_guard(m, at);
                            (st::GUARD_PAGE_VIOLATION, vec![kind, at])
                        }
                    },
                    Why::PastEnd => (st::IN_PAGE_ERROR, vec![kind, at, st::END_OF_FILE as u64]),
                    Why::NonCanonical if at >> 47 != 0x1ffff => (st::ACCESS_VIOLATION, vec![0, none]),
                    Why::Limit => {
                        let text = "the program exceeds the memory limit of the emulated machine";
                        m.note(text, Sure::Exact);
                        (st::IN_PAGE_ERROR, vec![kind, at, st::NO_MEMORY as u64])
                    }
                    _ => (st::ACCESS_VIOLATION, vec![kind, at]),
                }
            }
            Fault::Protection | Fault::Invalid if self.privileged(m, pc) => (st::PRIVILEGED_INSTRUCTION, vec![]),
            Fault::Protection => (st::ACCESS_VIOLATION, vec![0, none]),
            Fault::Align => (st::DATATYPE_MISALIGNMENT, vec![]),
            Fault::Divide => (self.divide_code(m, pc), vec![]),
            Fault::Invalid => (st::ILLEGAL_INSTRUCTION, vec![]),
            Fault::Overflow => unreachable!("handled as a trap"),
            Fault::Bound => (st::ARRAY_BOUNDS_EXCEEDED, vec![]),
            Fault::Trap(_) | Fault::Outside(_) => unreachable!("not in a program"),
            Fault::X87 => {
                let x = &m.cpu.regs.x87;
                let open = x.sw & !x.cw & 0x3f;
                let stack = open & 1 != 0 && x.sw & 0x40 != 0;
                (if stack { st::FLOAT_STACK_CHECK } else { float_code(open as u32) }, vec![0])
            }
            Fault::Simd => {
                let v = m.cpu.regs.mxcsr;
                (float_code(v & !(v >> 7) & 0x3f), vec![0, v as u64])
            }
        };
        Some(Record::new(code, pc, &info))
    }

    fn decode(&self, m: &mut Machine, pc: u64) -> iced_x86::Instruction {
        let mut b = [0; 15];
        let n = m.cpu.peek(pc, &mut b);
        iced_x86::Decoder::with_ip(m.cpu.regs.bits, &b[..n], pc, 0).decode()
    }

    /// Whether the kernel treats the instruction at `pc` as privileged. It uses its own list and
    /// accepts one prefix of each kind.
    fn privileged(&self, m: &mut Machine, pc: u64) -> bool {
        use iced_x86::{Decoder, DecoderOptions, Mnemonic as M};
        let mut b = [0; 15];
        let n = m.cpu.peek(pc, &mut b);
        let (mut had, mut at) = (0, 0);
        for x in &b[..n] {
            let kind = match x {
                0xf0 => 16,
                0xf2 | 0xf3 => 1,
                0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 => 2,
                0x66 => 4,
                0x67 => 8,
                _ => break,
            };
            if had & kind != 0 {
                return false;
            }
            had |= kind;
            at += 1
        }
        let i = Decoder::with_ip(m.cpu.regs.bits, &b[..n], pc, DecoderOptions::NO_INVALID_CHECK).decode();
        match i.mnemonic() {
            M::Hlt
            | M::Cli
            | M::Sti
            | M::In
            | M::Out
            | M::Insb
            | M::Insw
            | M::Insd
            | M::Outsb
            | M::Outsw
            | M::Outsd => true,
            M::Clts | M::Invd | M::Wbinvd | M::Wbnoinvd | M::Invlpg | M::Rdpmc | M::Rdmsr | M::Wrmsr => true,
            M::Lgdt | M::Lidt | M::Lldt | M::Ltr | M::Lmsw | M::Sysret | M::Sysretq | M::Sysexit | M::Sysexitq => true,
            M::Mov => [i.op0_register(), i.op1_register()].iter().any(|r| r.is_cr() || r.is_dr() || r.is_tr()),
            _ => b[at..n].starts_with(&[0x0f, 0x01, 0xf8]),
        }
    }

    /// The processor raises one fault for both cases, so the kernel looks at the divisor.
    fn divide_code(&self, m: &mut Machine, pc: u64) -> u32 {
        use iced_x86::{OpKind, Register};
        let i = self.decode(m, pc);
        let regs = m.cpu.regs.clone();
        let of = |r: Register| -> u64 {
            let full = regs.r[r.full_register().number() & 15];
            match r.size() {
                1 if matches!(r, Register::AH | Register::BH | Register::CH | Register::DH) => {
                    regs.r[r.number() - 4] >> 8 & 0xff
                }
                8 => full,
                n => full & ((1 << (n * 8)) - 1),
            }
        };
        let divisor = match i.op0_kind() {
            OpKind::Register => of(i.op0_register()),
            _ => {
                let at = i.virtual_address(0, 0, |r, _, _| {
                    Some(match r {
                        Register::FS => regs.r[FSB as usize],
                        Register::GS => regs.r[GSB as usize],
                        r if r.is_segment_register() => 0,
                        Register::RIP | Register::EIP => 0,
                        r => of(r),
                    })
                });
                let n = i.memory_size().size().clamp(1, 8);
                at.and_then(|a| m.cpu.read_n(a, n).ok()).unwrap_or(0)
            }
        };
        if divisor == 0 {
            st::INTEGER_DIVIDE_BY_ZERO
        } else {
            st::INTEGER_OVERFLOW
        }
    }

    pub fn raise(&mut self, m: &mut Machine, rec: Record, fault: bool) {
        let pc = m.cpu.regs.pc;
        self.raise_seen(m, rec, fault, pc)
    }

    fn raise_seen(&mut self, m: &mut Machine, mut rec: Record, fault: bool, seen: u64) {
        let p = self.proc(m);
        p.last_fault = Some((rec.code, rec.addr, rec.access()));
        m.event(What::Fault {
            name: name(rec.code).into(),
            at: rec.access().map_or(rec.addr, |a| a[1]),
            handled: true,
        });
        if m.cpu.regs.bits == 32 {
            rec.code = match rec.code {
                st::BREAKPOINT => st::WX86_BREAKPOINT,
                st::SINGLE_STEP => st::WX86_SINGLE_STEP,
                c => c,
            }
        }
        if !self.ask_debugger(m, &rec, [true, false], fault, seen) {
            self.dispatch(m, rec, fault)
        }
    }

    pub fn dispatch(&mut self, m: &mut Machine, rec: Record, fault: bool) {
        let pc = m.cpu.regs.pc;
        debug_loaded(&mut m.cpu.regs);
        let mut regs = m.cpu.regs.clone();
        if fault {
            regs.fx |= RF
        }
        if regs.sys[DR + 7] != 0 {
            regs.sys[DR + 6] |= m.cpu.trapped
        }
        let mut old = regs.r[RSP as usize];
        if regs.bits == 32 {
            old = old as u32 as u64
        }
        let (named, size) = compacted(m);
        let xs = old.wrapping_sub(size as u64) & !63;
        let ctx = xs.wrapping_sub(AREA);
        let len = old.wrapping_sub(ctx) as u32;
        let mut b = Bytes(context(&regs, ALL));
        b = b.u32(-(CONTEXT as i32) as u32).u32(len).u32(-(CONTEXT as i32) as u32).u32(CONTEXT as u32);
        b = b.u32(AREA as u32 - CONTEXT as u32).u32(old.wrapping_sub(xs) as u32).u64(0);
        b = b
            .raw(&rec.bytes())
            .to(MACHINE as usize)
            .u64(pc)
            .u64(regs.seg[1] as u64)
            .u64(regs.eflags())
            .u64(old)
            .u64(regs.seg[2] as u64);
        b = b.to(AREA as usize).raw(&area(&regs, named, size));
        debug_assert_eq!(b.0.len(), AREA as usize + size);
        if self.put_on_stack(m, ctx, &b.0).is_err() {
            self.die_of(m, &rec);
            return;
        }
        let to = self.sys.at.exception;
        self.enter_native(m, to, ctx);
    }

    pub fn enter_native(&mut self, m: &mut Machine, pc: u64, sp: u64) {
        let r = &mut m.cpu.regs;
        r.bits = 64;
        r.seg[1] = 0x33;
        r.seg[2] = 0x2b;
        r.r[RSP as usize] = sp;
        r.fx &= !(TF | RF);
        r.pc = pc;
        self.watched(m)
    }

    /// Every return to user mode goes through the instrumentation callback, if one is set, with the
    /// real target in r10. Only `NtContinue` bypasses it.
    pub fn watched(&mut self, m: &mut Machine) {
        let p = self.proc(m);
        let (to, r) = (p.instrument, &mut m.cpu.regs);
        if to != 0 && p.bits == 64 && r.pc != to {
            r.r[10] = r.pc;
            r.pc = to
        }
    }

    pub fn put_on_stack(&mut self, m: &mut Machine, at: u64, b: &[u8]) -> Result<(), Fault> {
        loop {
            match m.cpu.write(at, b) {
                Err(Fault::Page { at, why: Why::Guard, .. }) if self.grow_stack(m, at) => {}
                r => return r,
            }
        }
    }

    pub fn die_of(&mut self, m: &mut Machine, rec: &Record) {
        self.no_handler(m, rec, false)
    }

    fn no_handler(&mut self, m: &mut Machine, rec: &Record, told: bool) {
        let pc = m.cpu.regs.pc;
        if !self.ask_debugger(m, rec, [false, told], false, pc) {
            self.die_now(m, rec, told)
        }
    }

    pub fn die_now(&mut self, m: &mut Machine, rec: &Record, told: bool) {
        self.proc(m).last_fault = Some((rec.code, rec.addr, rec.access()));
        let mut text = name(rec.code);
        if rec.code == st::STACK_BUFFER_OVERRUN {
            text = format!("fast fail {}", rec.info.first().copied().unwrap_or(0))
        }
        if !told {
            m.event(What::Fault { name: text.into(), at: rec.access().map_or(rec.addr, |a| a[1]), handled: false })
        }
        let pid = m.pid();
        self.end_process(m, pid, rec.code)
    }

    pub fn crash_of(&self, pid: u32, code: u32) -> Option<Crash> {
        let (c, pc, at) = self.procs.get(&pid)?.last_fault?;
        if c != code || code >> 30 < 2 {
            return None;
        }
        let did = match at {
            Some([0, a]) => format!("access violation reading {a:#x}"),
            Some([1, a]) => format!("access violation writing {a:#x}"),
            Some([_, a]) => format!("access violation executing {a:#x}"),
            None => format!("{} at {pc:#x}", name(code)),
        };
        Some(Crash { what: name(code), pc, at: at.map(|a| a[1]), text: did })
    }

    pub fn raise_after_call(&mut self, m: &mut Machine, status: u32) -> R {
        let teb = self.task(m).teb;
        m.cpu.write_u32(teb + 0x2c0, status)?;
        m.cpu.regs.r[0] = status as u64;
        m.cpu.regs.pc = self.sys.at.raise;
        Err(Out::Set)
    }

    fn touch_stack(&mut self, m: &mut Machine, at: u64) -> Stack {
        let teb = self.task(m).teb;
        let (Ok(top), Ok(limit), Ok(low)) =
            (m.cpu.read_u64(teb + 8), m.cpu.read_u64(teb + 16), m.cpu.read_u64(teb + 0x1478))
        else {
            return Stack::Other;
        };
        let page = at & !0xfff;
        let wow = self.stack32(m).filter(|s| page >= s.2 && page < s.0);
        let (limit, low, place) = match wow {
            Some((_, limit, low)) => (limit, low, None),
            None if page >= low && page < top => (limit, low, Some(teb + 16)),
            _ => return Stack::Other,
        };
        // `GuaranteedStackBytes` in the TEB, two pages by default
        let left = m.cpu.read_u32(teb + 0x1748).unwrap_or(0) as u64;
        let guards = 0x1000 + left.next_multiple_of(0x1000).max(0x2000);
        let over = page < low + guards + 0x1000;
        let from = if over { low + 0x1000 } else { page };
        mm::commit(m, from, limit.max(page + 0x1000), mm::READWRITE);
        if !over {
            mm::commit(m, page - guards, page, mm::READWRITE | mm::GUARD)
        }
        match place {
            Some(p) => {
                m.cpu.poke(p, &from.to_le_bytes());
            }
            None => self.set_limit32(m, from as u32),
        }
        if over {
            Stack::Over
        } else {
            Stack::Grown
        }
    }

    pub fn grow_stack(&mut self, m: &mut Machine, at: u64) -> bool {
        match self.touch_stack(m, at) {
            Stack::Grown => true,
            Stack::Over => false,
            Stack::Other => {
                self.drop_guard(m, at);
                false
            }
        }
    }

    fn drop_guard(&mut self, m: &mut Machine, at: u64) {
        mm::unguard(m, at & !0xfff)
    }
}

enum Stack {
    Grown,
    Over,
    Other,
}

fn float_code(open: u32) -> u32 {
    match open {
        o if o & 1 != 0 => st::FLOAT_INVALID_OPERATION,
        o if o & 4 != 0 => st::FLOAT_DIVIDE_BY_ZERO,
        o if o & 2 != 0 => st::FLOAT_DENORMAL_OPERAND,
        o if o & 8 != 0 => st::FLOAT_OVERFLOW,
        o if o & 16 != 0 => st::FLOAT_UNDERFLOW,
        _ => st::FLOAT_INEXACT_RESULT,
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("Continue", |w, m, a| {
        let alert = a[1] as u8 != 0;
        go_on(w, m, a[0], alert)
    }),
    ("ContinueEx", continue_ex),
    ("RaiseException", raise_exception),
    ("GetContextThread", get_context),
    ("SetContextThread", set_context_thread),
];

fn go_on(w: &mut Windows, m: &mut Machine, ctx: u64, alert: bool) -> R {
    let mut r = m.cpu.regs.clone();
    load_context(m, ctx, &mut r)?;
    debug_loaded(&mut r);
    m.cpu.regs = r;
    if alert {
        w.deliver_apc(m)
    }
    Err(Out::Set)
}

fn continue_ex(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    // small values are the old `TestAlert` argument, others point to KCONTINUE_ARGUMENT
    let flags = if a[1] < 0x100 { (a[1] != 0) as u32 } else { m.cpu.read_u32(a[1] + 4)? };
    go_on(w, m, a[0], flags & 1 != 0)
}

fn raise_exception(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let rec = Record::read(m, a[0])?;
    let mut r = m.cpu.regs.clone();
    load_context(m, a[1], &mut r)?;
    debug_loaded(&mut r);
    m.cpu.regs = r;
    if a[2] as u8 != 0 {
        w.raise(m, rec, false)
    } else {
        let told = w.proc(m).last_fault == Some((rec.code, rec.addr, rec.access()));
        w.no_handler(m, &rec, told)
    }
    Err(Out::Set)
}

impl Windows {
    pub fn code_place(&self, m: &Machine, tid: u32) -> u32 {
        0xc000_0000
            | match self.tasks.get(&tid) {
                Some(t) if t.fresh => 0x0800_0000,
                Some(t)
                    if tid == m.tid() || t.wait.as_ref().is_some_and(|x| !matches!(x.kind, sync::Kind::Suspended)) =>
                {
                    0x1000_0000
                }
                _ => 0,
            }
    }

    pub fn regs_of(&self, m: &Machine, tid: u32) -> Option<Regs> {
        if tid == m.tid() {
            return Some(m.cpu.regs.clone());
        }
        m.sys.threads.iter().find(|t| t.id == tid && !t.dead).map(|t| (*t.regs).clone())
    }

    pub fn set_regs(&mut self, m: &mut Machine, tid: u32, mut r: Regs) {
        if tid == m.tid() {
            debug_loaded(&mut r);
            m.cpu.regs = r
        } else if let Some(t) = m.sys.threads.iter_mut().find(|t| t.id == tid) {
            t.regs = Arc::new(r)
        }
    }
}

fn get_context(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let tid = w.thread(m, a[0], 8)?;
    let r = w.regs_of(m, tid).ok_or(Out::St(st::UNSUCCESSFUL))?;
    let place = w.code_place(m, tid);
    save_context(m, a[1], &r, place)?;
    Ok(st::SUCCESS)
}

fn set_context_thread(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let tid = w.thread(m, a[0], 0x10)?;
    let mut r = w.regs_of(m, tid).ok_or(Out::St(st::UNSUCCESSFUL))?;
    load_context(m, a[1], &mut r)?;
    if tid == m.tid() {
        r.r[0] = 0;
        w.set_regs(m, tid, r);
        return Err(Out::Set);
    }
    w.set_regs(m, tid, r.clone());
    if tid != m.tid() && w.tasks[&tid].pid != m.pid() {
        m.event(What::Process {
            text: format!(
                "set the registers of thread {tid} in process {}, which continues at {:#x}",
                w.tasks[&tid].pid, r.pc
            )
            .into(),
        })
    }
    Ok(st::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Os;
    use crate::world::World;
    use pretend_core::cpu::{reg, V};
    use pretend_core::mem::{Mem, R, W};

    #[test]
    fn an_area_keeps_the_wide_registers_in_both_formats() {
        const AT: u64 = 0x10000;
        let mut mem = Mem::new();
        mem.map_zero(AT, 0x2000, R | W);
        let mut m = Machine::new(mem, Os::Bare, World::new(false));
        assert_eq!(compacted(&m), (1 << 63 | 4, AREA_LEN));
        m.cpu.profile.avx512 = true;
        let (named, len) = compacted(&m);
        assert_eq!((named, len), (1 << 63 | 0xe4, 64 + 256 + 64 + 512 + 1024));
        let mut r = Regs::default();
        for i in [0, 15, reg::V16 as usize, 39, 40, 55, reg::VECS + reg::V16 as usize, 79] {
            r.set_half(i, V([i as u64 + 1; 4]))
        }
        r.r[reg::K0 as usize + 7] = 0x1234_5678_9abc_def0;
        for (named, len) in [(named, len), (0, 2688 - 512)] {
            m.cpu.write(AT + 8, &named.to_le_bytes()).unwrap();
            let x = || Area { at: AT, len };
            assert!(put_area(&mut m, x(), &r).is_ok());
            let mut back = Regs::default();
            assert!(load_area(&mut m, x(), &mut back).is_ok());
            for i in 0..reg::HALVES {
                let mut v = r.half(i);
                if i < 16 {
                    v.0[..2].fill(0)
                }
                assert_eq!(back.half(i), v, "half {i} of {named:x}")
            }
            assert_eq!(back.r[reg::K0 as usize..][..8], r.r[reg::K0 as usize..][..8]);
        }
    }
}
