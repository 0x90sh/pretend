//! Kernel exceptions and bugchecks. Exceptions go through the kernel's own `RtlDispatchException` to
//! the handlers of the driver, and an unhandled one ends the run with the code a real machine shows.

use super::run::{trap_frame, TRAP};
use super::*;
use crate::windows::except::{self, NONCONTINUABLE};
use pretend_core::cpu::{Access, Fault};
use pretend_core::mem::{R, W};
use pretend_core::Exit;

#[derive(Clone, Debug, Keep)]
pub struct Breakdown {
    pub code: u32,
    pub args: [u64; 4],
    pub name: &'static str,
    pub why: Arc<str>,
    pub at: u64,
}

pub fn code_name(code: u32) -> &'static str {
    let c = format!("{:x} ", code & 0x0fff_ffff);
    include_str!("breakdowns.txt").lines().find_map(|l| l.strip_prefix(&c[..])).unwrap_or("")
}

const ROOM: u64 = 0x700;
const RECORD: u64 = 0x4e0;

fn exception_text(code: u32, info: &[u64]) -> String {
    let i = |n: usize| info.get(n).copied().unwrap_or(0);
    match code {
        st::ACCESS_VIOLATION if i(1) == u64::MAX => "it uses a non-canonical address".into(),
        st::ACCESS_VIOLATION => format!(
            "it {} at {:#x}, where access is not allowed",
            match i(0) {
                0 => "reads",
                1 => "writes",
                _ => "executes code",
            },
            i(1)
        ),
        c => format!("exception {}", except::name(c)),
    }
}

impl Windows {
    pub fn break_down(&mut self, m: &mut Machine, code: u32, args: [u64; 4], why: &str) -> Ans {
        if m.sys.ended.is_some() {
            return Err(Out::Set);
        }
        if self.ke().broke.is_none() {
            let pc = m.cpu.regs.pc;
            let at = match code {
                0x1e | 0x3b | 0x7e | 0x1000_007e if args[1] >> 63 != 0 => args[1],
                _ if self.image_at(pc).is_some_and(|i| i.driver != 0) => pc,
                _ => self.last_driver(m).unwrap_or(pc),
            };
            let why = match &self.ke().last {
                Some((c, place, what)) if at == *place && args[0] as u32 == *c => {
                    format!("{what}, and no handler accepts it")
                }
                _ => why.to_string(),
            };
            self.k().broke =
                Some(Arc::new(Breakdown { code, args, name: code_name(code), why: why.as_str().into(), at }));
            m.cpu.regs.sys[sys::CR8] = 15;
            let list: Vec<u64> =
                self.ke().misc.callbacks.iter().filter(|c| &*c.kind == "bugcheck").map(|c| c.func).collect();
            if !list.is_empty() {
                return self.last_words(m, 0);
            }
        }
        self.broken(m)
    }

    fn last_words(&mut self, m: &mut Machine, n: usize) -> Ans {
        let c = self.ke().misc.callbacks.iter().filter(|c| &*c.kind == "bugcheck").nth(n).cloned();
        match c {
            Some(c) => {
                let what = format!("bug check callback {}", self.place_name(c.func));
                let args = c.args;
                Err(self.cut_in(
                    m,
                    "KiInvokeBugCheckEntryCallbacks",
                    &what,
                    c.func,
                    &args,
                    kernel_step!(next_word),
                    &[n as u64 + 1],
                    15,
                    None,
                ))
            }
            None => self.broken(m),
        }
    }

    fn broken(&mut self, m: &mut Machine) -> Ans {
        let Some(b) = self.ke().broke.clone() else { return Err(Out::Set) };
        let args: Vec<String> = b.args.iter().map(|a| hex(*a)).collect();
        let name = if b.name.is_empty() { String::new() } else { format!(" {}", b.name) };
        let place = self.place_name(b.at);
        let text = format!("bug check {:#x}{name} ({}) at {place}: {}", b.code, args.join(", "), b.why);
        let crash = Crash {
            what: "bug check".into(),
            pc: b.at,
            at: (b.code == 0x50 || b.code == 0xd1 || b.code == 0xa).then_some(b.args[0]),
            text: text.clone(),
        };
        m.end(b.code as i64, text, Some(crash));
        Err(Out::Set)
    }

    fn last_driver(&self, m: &Machine) -> Option<u64> {
        let sp = m.cpu.regs.r[RSP as usize];
        (0..200)
            .map(|i| peek_n(m, sp.wrapping_add(i * 8), 8))
            .find(|v| v >> 47 == 0x1ffff && self.image_at(*v).is_some_and(|i| i.driver != 0))
    }

    pub fn raise_status(&mut self, m: &mut Machine, status: u32) -> Ans {
        let pc = m.cpu.regs.pc;
        // unwinding looks up the call instruction, which ends before the return address
        m.cpu.regs.pc = pc.wrapping_sub(1);
        self.except(m, status, pc, &[], NONCONTINUABLE);
        Err(Out::Set)
    }

    fn kernel_context(m: &Machine) -> Vec<u8> {
        let mut b = except::context(&m.cpu.regs, 0x10_001f);
        let r = &m.cpu.regs;
        b[0x38..0x3a].copy_from_slice(&r.seg[1].to_le_bytes());
        b[0x42..0x44].copy_from_slice(&r.seg[2].to_le_bytes());
        b
    }

    pub fn except(&mut self, m: &mut Machine, code: u32, at: u64, info: &[u64], flags: u32) {
        let name = except::name(code);
        m.event(What::Fault { name: name.into(), at, handled: true });
        self.k().last = Some((code, at, exception_text(code, info).into()));
        // stack layout of a real entry: `CONTEXT`, below it the trap frame, then the frame of
        // `KiExceptionDispatch` with the record
        let sp = m.cpu.regs.r[RSP as usize];
        let area = sp.wrapping_sub(ROOM) & !63;
        let (trap, record) = (area.wrapping_sub(TRAP), area.wrapping_add(RECORD));
        let entry = match code {
            st::BREAKPOINT => "KiBreakpointTrap",
            st::SINGLE_STEP => "KiDebugTrapOrFault",
            st::INTEGER_DIVIDE_BY_ZERO | st::INTEGER_OVERFLOW => "KiDivideErrorFault",
            st::ILLEGAL_INSTRUCTION => "KiInvalidOpcodeFault",
            st::PRIVILEGED_INSTRUCTION => "KiGeneralProtectionFault",
            _ => "KiPageFault",
        };
        let entry = self.ke().sites.get(entry).or_else(|| self.ke().sites.get("KiPageFault")).map_or(0, |s| s.back);
        let regs = m.cpu.regs.clone();
        let ctx = Self::kernel_context(m);
        let mut rec = Bytes::new().u32(code).u32(flags).u64(0).u64(at).u32(info.len() as u32).u32(0);
        for v in info {
            rec = rec.u64(*v)
        }
        let rec = rec.to(0x98).0;
        let Some(f) = self.symbol("RtlDispatchException") else {
            m.cpu.poke(area, &ctx);
            m.cpu.poke(record, &rec);
            let _ = self.unhandled(m, area);
            return;
        };
        if m.cpu.poke(area, &ctx) < ctx.len()
            || m.cpu.poke(record, &rec) < rec.len()
            || m.cpu.poke(trap.wrapping_sub(0x400), &[0; 0x400]) < 0x400
        {
            let _ = self.break_down(m, 0x7f, [8, 0, 0, 0], "the kernel stack is exhausted");
            return;
        }
        trap_frame(m, trap, &regs);
        let irql = Self::irql(m);
        if let Out::Unknown(_) = self.cut_in(
            m,
            "KiExceptionDispatch",
            "RtlDispatchException",
            f,
            &[record, area],
            kernel_step!(dispatched),
            &[area],
            irql,
            Some(trap + 0x40),
        ) {
            let _ = self.break_down(m, 0x7f, [8, 0, 0, 0], "the kernel stack is exhausted");
            return;
        }
        let base = m.cpu.regs.r[RSP as usize] + 8;
        // `KEXCEPTION_FRAME`
        for (o, i) in [(0x100, RBX), (0x108, RDI), (0x110, RSI), (0x118, 12), (0x120, 13), (0x128, 14), (0x130, 15)] {
            m.cpu.poke(base + o, &regs.r[i as usize].to_le_bytes());
        }
        for i in 6..16 {
            m.cpu.poke(base + 0x30 + (i as u64 - 6) * 16, &regs.v[i].bytes()[..16]);
        }
        m.cpu.poke(trap - 8, &entry.to_le_bytes());
        m.cpu.regs.r[RBP as usize] = trap + 0x80;
        if let Some(f) = self.side(m).frames.last_mut() {
            Arc::make_mut(&mut f.regs).r[RSP as usize] = sp
        }
    }

    fn unhandled(&mut self, m: &mut Machine, area: u64) -> Ans {
        let rec = area.wrapping_add(RECORD);
        let get = |o: u64, n: usize| peek_n(m, rec.wrapping_add(o), n);
        let (code, at, n) = (get(0, 4) as u32, get(16, 8), get(24, 4));
        let info = |i: u64| if i < n { get(32 + i * 8, 8) } else { 0 };
        let (a, b) = (info(0), info(1));
        let regs = peek_n(m, area.wrapping_add(0xf8), 8);
        m.cpu.regs.pc = regs;
        let system = m.pid() == SYSTEM;
        let why = format!("{}, and no handler accepts it", exception_text(code, &[a, b]));
        if system {
            return self.break_down(m, 0x7e, [code as u64 | 0xffff_ffff_0000_0000, at, rec, area], &why);
        }
        self.break_down(m, 0x3b, [code as u64, at, area, 0], &why)
    }

    pub fn kernel_trap(&mut self, m: &mut Machine, e: Exit) -> Reply {
        let pc = m.cpu.regs.pc;
        let start = m.cpu.sys_old[0];
        match e {
            Exit::Fault(f) => self.kernel_fault(m, f),
            // `KiDispatchException` moves the address back to the instruction itself
            Exit::Int(3) => {
                m.cpu.regs.pc = pc.wrapping_sub(1);
                self.except(m, st::BREAKPOINT, pc.wrapping_sub(1), &[0], 0)
            }
            Exit::Int(1) => self.except(m, st::SINGLE_STEP, pc, &[], 0),
            Exit::Int(0x29) => {
                let c = m.cpu.regs.r[RCX as usize] as u32;
                m.cpu.regs.pc = start;
                let why = match c {
                    2 => "a stack buffer was overrun",
                    3 => "a linked list is corrupted",
                    _ => "a check in the driver or the kernel failed",
                };
                let sp = m.cpu.regs.r[RSP as usize];
                let _ = self.break_down(m, 0x139, [c as u64, sp, 0, 0], why);
            }
            Exit::Int(0x2c) => {
                m.cpu.regs.pc = start;
                self.except(m, st::ASSERTION_FAILURE, start, &[], 0)
            }
            Exit::Int(0x2d) => {
                let service = m.cpu.regs.r[RAX as usize];
                match service {
                    1 => {
                        let (at, len) = (m.cpu.regs.r[RCX as usize], m.cpu.regs.r[RDX as usize].min(4096));
                        let mut b = vec![0; len as usize];
                        m.cpu.peek(at, &mut b);
                        self.debug_text(m, &String::from_utf8_lossy(&b));
                        m.cpu.regs.pc = pc.wrapping_add(1)
                    }
                    // `BREAKPOINT_LOAD_SYMBOLS`, `BREAKPOINT_UNLOAD_SYMBOLS`,
                    // `BREAKPOINT_COMMAND_STRING`: ignored without a debugger
                    3..=5 => m.cpu.regs.pc = pc.wrapping_add(1),
                    _ => self.except(m, st::BREAKPOINT, pc, &[service], 0),
                }
            }
            Exit::Step => {
                m.cpu.regs.fx &= !0x100;
                self.except(m, st::SINGLE_STEP, pc, &[], 0)
            }
            Exit::Halt => {
                let t = m.now() / TICK * TICK + TICK;
                let left = t.saturating_sub(m.now());
                m.skip(left)
            }
            Exit::Syscall | Exit::Sysenter => {
                return Reply::Unknown(Box::new(Unknown {
                    kind: "trap",
                    name: "a system call from the kernel".into(),
                    nr: 0,
                    args: vec![],
                    note: "kernel code uses the system call entry intended for programs".into(),
                }))
            }
            e => {
                return Reply::Unknown(Box::new(Unknown {
                    kind: "trap",
                    name: format!("{e:?}"),
                    nr: 0,
                    args: vec![],
                    note: String::new(),
                }))
            }
        }
        Reply::Done
    }

    pub fn kernel_fault(&mut self, m: &mut Machine, f: Fault) {
        let pc = m.cpu.regs.pc;
        let irql = Self::irql(m);
        match f {
            Fault::Page { at, access, why } => {
                let kind = match access {
                    Access::Read => 0,
                    Access::Write => 1,
                    Access::Run => 8,
                };
                let canonical = matches!(at >> 47, 0 | 0x1ffff);
                if canonical && at >> 63 != 0 && self.show_image(m, at) {
                    return self.build_doors(m);
                }
                if why == Why::Guard && at >> 63 == 0 {
                    crate::windows::mm::unguard(m, at & !4095);
                    return self.except(m, st::GUARD_PAGE_VIOLATION, pc, &[kind, at], 0);
                }
                if !canonical {
                    return self.except(m, st::ACCESS_VIOLATION, pc, &[0, u64::MAX], 0);
                }
                // with CR0.WP clear the kernel can write to read-only pages
                if access == Access::Write && why == Why::Denied && m.cpu.regs.sys[sys::CR0] & 1 << 16 == 0 {
                    let page = at & !4095;
                    let old = m.cpu.mem.prot(at).unwrap_or(R);
                    self.say_once(
                        m,
                        format!(
                            "the driver writes to protected memory at {} with write protection (CR0.WP) disabled",
                            self.place_name(at)
                        ),
                        Sure::Exact,
                    );
                    m.cpu.protect(page, 4096, old | W);
                    return;
                }
                if access == Access::Run && why != Why::Unmapped && at >> 63 != 0 {
                    let _ = self.break_down(m, 0xfc, [at, 0, 0, 2], "it executes memory that is not executable");
                    return;
                }
                if irql >= DISPATCH {
                    let what = format!(
                        "it {} at {at:#x} at IRQL {irql}, where nothing is mapped",
                        ["reads", "writes"].get(kind as usize).unwrap_or(&"executes code")
                    );
                    let _ = self.break_down(m, 0xd1, [at, irql, kind, pc], &what);
                    return;
                }
                if access == Access::Write && why == Why::Denied && at >> 63 != 0 {
                    let _ = self.break_down(m, 0xbe, [at, 0, 0, 0xa], "it writes to read-only memory");
                    return;
                }
                if at >> 63 != 0 {
                    let what = format!(
                        "it {} at {at:#x}, where nothing is mapped",
                        ["reads", "writes"].get(kind as usize).unwrap_or(&"executes code")
                    );
                    let _ = self.break_down(m, 0x50, [at, kind, pc, 0], &what);
                    return;
                }
                self.except(m, st::ACCESS_VIOLATION, pc, &[kind, at], 0)
            }
            Fault::Protection => self.except(m, st::ACCESS_VIOLATION, pc, &[0, u64::MAX], 0),
            Fault::Divide => self.except(m, st::INTEGER_DIVIDE_BY_ZERO, pc, &[], 0),
            Fault::Invalid => self.except(m, st::ILLEGAL_INSTRUCTION, pc, &[], 0),
            Fault::Overflow => self.except(m, st::INTEGER_OVERFLOW, pc, &[], 0),
            Fault::Bound => self.except(m, st::ARRAY_BOUNDS_EXCEEDED, pc, &[], 0),
            Fault::Align => self.except(m, st::DATATYPE_MISALIGNMENT, pc, &[], 0),
            Fault::Simd | Fault::X87 => self.except(m, st::FLOAT_MULTIPLE_FAULTS, pc, &[], 0),
            Fault::Trap(1) => {
                m.cpu.regs.fx |= 1 << 16;
                self.except(m, st::SINGLE_STEP, pc, &[], 0)
            }
            Fault::Trap(n) => {
                let _ = self.break_down(
                    m,
                    0x7f,
                    [n as u64 & 0xffff, 0, 0, 0],
                    "the processor reports a trap that cannot be handled",
                );
            }
            Fault::Outside(_) => {}
        }
    }

    pub fn refuse(&mut self, m: &mut Machine) {
        m.sys.gave.clear();
        m.sys.held = (false, 0);
        let pc = m.cpu.regs.pc;
        self.except(m, st::PRIVILEGED_INSTRUCTION, pc, &[], 0)
    }

    pub fn debug_text(&mut self, m: &mut Machine, t: &str) {
        let t = t.trim_end_matches(['\n', '\r', '\0']);
        if !t.is_empty() {
            m.event(What::Process { text: format!("prints {}", show::quote(t)).into() })
        }
    }
}

fn next_word(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    w.last_words(m, a[0] as usize)
}

fn dispatched(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let area = a[0];
    if a[1] as u8 == 0 {
        return w.unhandled(m, area);
    }
    w.go_on_with(m, area);
    Err(Out::Set)
}

impl Windows {
    pub fn go_on_with(&mut self, m: &mut Machine, at: u64) {
        let mut b = vec![0; except::CONTEXT];
        m.cpu.peek(at, &mut b);
        let (seg, sys, mode, bits) = (m.cpu.regs.seg, m.cpu.regs.sys.clone(), m.cpu.regs.mode, m.cpu.regs.bits);
        let flags = u32::from_le_bytes(b[0x44..0x48].try_into().unwrap());
        except::set_context(&mut m.cpu.regs, &b);
        let r = &mut m.cpu.regs;
        (r.seg, r.sys, r.mode, r.bits) = (seg, sys, mode, bits);
        r.set_eflags(flags as u64);
    }
}

fn lookup(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let pc = a[0];
    let Some(i) = w.image_at(pc).cloned() else {
        m.cpu.poke(a[1], &[0; 8]);
        return Ok(0);
    };
    m.cpu.poke(a[1], &i.base.to_le_bytes());
    let nt = i.base + peek_n(m, i.base + 0x3c, 4);
    let (rva, size) = (peek_n(m, nt + 24 + 112 + 24, 4), peek_n(m, nt + 24 + 112 + 28, 4));
    let (table, n, want) = (i.base + rva, size / 12, (pc - i.base) as u32);
    let (mut lo, mut hi) = (0, n);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let at = table + mid * 12;
        let (from, to) = (peek_n(m, at, 4) as u32, peek_n(m, at + 4, 4) as u32);
        match () {
            _ if want < from => hi = mid,
            _ if want >= to => lo = mid + 1,
            _ => {
                let info = peek_n(m, at + 8, 4);
                return Ok(if info & 1 != 0 { i.base + (info & !1) } else { at });
            }
        }
    }
    Ok(0)
}

fn on_break(w: &mut Windows, m: &mut Machine, rec: u64, state: u64, func: u64, args: [u64; 4]) -> Ans {
    let state = rec.wrapping_add(state);
    if peek_n(m, state, 1) != 0 || w.ke().misc.callbacks.iter().any(|c| c.handle == rec && &*c.kind == "bugcheck") {
        return Ok(0);
    }
    m.cpu.poke(state, &[1]);
    w.keep_callback(m, "bugcheck", func, rec)?;
    if let Some(c) = w.k().misc.callbacks.last_mut() {
        c.args = args
    }
    Ok(1)
}

pub const ROWS: Rows = &[
    ("RtlLookupFunctionEntry", lookup),
    ("KeBugCheck", |w, m, a| w.break_down(m, a[0] as u32, [0; 4], "the driver requests it")),
    ("KeBugCheckEx", |w, m, a| {
        w.break_down(m, a[0] as u32, [a[1], a[2], a[3], a[4]], "the driver or the kernel requests it")
    }),
    ("KeEnterKernelDebugger", |w, m, _| {
        w.break_down(m, 0xe2, [0; 4], "the driver requests a debugger that is not present")
    }),
    ("KeRegisterBugCheckCallback", |w, m, a| on_break(w, m, a[0], 0x38, a[1], [a[2], a[3] as u32 as u64, 0, 0])),
    ("KeDeregisterBugCheckCallback", |w, m, a| {
        m.cpu.poke(a[0].wrapping_add(0x38), &[0]);
        Ok(w.drop_callback("bugcheck", a[0]) as u64)
    }),
    ("KeRegisterBugCheckReasonCallback", |w, m, a| on_break(w, m, a[0], 0x2c, a[1], [a[2] as u32 as u64, a[0], 0, 0])),
    ("KeDeregisterBugCheckReasonCallback", |w, m, a| {
        m.cpu.poke(a[0].wrapping_add(0x2c), &[0]);
        Ok(w.drop_callback("bugcheck", a[0]) as u64)
    }),
    ("RtlRestoreContext", |w, m, a| {
        w.go_on_with(m, a[0]);
        w.drop_frames(m);
        Err(Out::Set)
    }),
    ("ProbeForRead", |w, m, a| {
        if a[1] != 0 {
            if a[0] & (a[2] as u32 as u64).wrapping_sub(1) != 0 {
                return w.raise_status(m, st::DATATYPE_MISALIGNMENT);
            }
            if a[0].checked_add(a[1]).is_none_or(|e| e > 0x7fff_ffff_0000) {
                return w.raise_status(m, st::ACCESS_VIOLATION);
            }
        }
        Ok(0)
    }),
    ("ProbeForWrite", |w, m, a| {
        if a[1] == 0 {
            return Ok(0);
        }
        if a[0] & (a[2] as u32 as u64).wrapping_sub(1) != 0 {
            return w.raise_status(m, st::DATATYPE_MISALIGNMENT);
        }
        let end = a[0].checked_add(a[1]).filter(|e| *e <= 0x7fff_ffff_0000);
        let Some(end) = end else { return w.raise_status(m, st::ACCESS_VIOLATION) };
        if super::mm::all_mapped(m, a[0] & !4095, end, W) {
            Ok(0)
        } else {
            w.raise_status(m, st::ACCESS_VIOLATION)
        }
    }),
    ("DbgPrint", |w, m, a| print(w, m, a[0], &a[1..], 1)),
    ("DbgPrintEx", |w, m, a| print(w, m, a[2], &a[3..], 3)),
    ("vDbgPrintEx", |w, m, a| {
        let list: Vec<u64> = (0..12).map(|i| peek_n(m, a[3].wrapping_add(i * 8), 8)).collect();
        print(w, m, a[2], &list, 0)
    }),
    ("vDbgPrintExWithPrefix", |w, m, a| {
        let list: Vec<u64> = (0..12).map(|i| peek_n(m, a[4].wrapping_add(i * 8), 8)).collect();
        print(w, m, a[3], &list, 0)
    }),
    ("DbgPrintReturnControlC", |w, m, a| print(w, m, a[0], &a[1..], 1)),
    ("DbgQueryDebugFilterState", |_, _, _| Ok(0)),
    ("DbgSetDebugFilterState", |_, _, _| Err(Out::St(st::ACCESS_DENIED))),
    ("DbgkLkmdRegisterCallback", |_, _, _| Ok(0)),
    ("DbgkLkmdUnregisterCallback", |_, _, _| Ok(0)),
    ("DbgkWerCaptureLiveKernelDump", |_, m, _| {
        m.note("a driver requests a live kernel dump, which is not supported", Sure::Partial);
        Err(Out::St(st::NOT_SUPPORTED))
    }),
];

fn print(w: &mut Windows, m: &mut Machine, format: u64, list: &[u64], _: usize) -> Ans {
    let t = show::printed(m, format, list);
    w.debug_text(m, &t);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::mm::tests::machine;
    use pretend_core::mem::Back;

    const AT: u64 = 0x10_0000;

    #[test]
    fn a_status_is_raised_without_a_return_address() {
        let (mut w, mut m) = machine();
        let stack = w.new_stack(&mut m, STACK).unwrap();
        m.cpu.regs.r[RSP as usize] = stack.1 - 0x100;
        m.cpu.regs.pc = 0;
        assert!(matches!(w.raise_status(&mut m, st::ACCESS_VIOLATION), Err(Out::Set)));
        let b = w.ke().broke.clone().unwrap();
        assert_eq!((b.code, b.args[0] as u32), (0x3b, st::ACCESS_VIOLATION))
    }

    #[test]
    fn a_stack_at_either_end_of_memory_is_exhausted() {
        for sp in [0, 0x100, ROOM - 1, ROOM + TRAP + 0x40, !0] {
            let (mut w, mut m) = machine();
            m.cpu.regs.r[RSP as usize] = sp;
            assert!(matches!(w.raise_status(&mut m, st::ACCESS_VIOLATION), Err(Out::Set)));
            assert!(w.ke().broke.is_some(), "{sp:x}")
        }
    }

    #[test]
    fn a_stack_at_the_first_page_has_no_room_for_a_handler() {
        let (mut w, mut m) = machine();
        m.cpu.map(0, 0x2000, R | W, Back::Zero, 0, 0, 0);
        let exports = Exports { by: [("RtlDispatchException".into(), 0x100)].into(), ..Default::default() };
        let nt = Image {
            name: "ntoskrnl.exe".into(),
            path: "".into(),
            base: w.ke().layout.nt,
            size: 0x1000,
            node: None,
            known: Default::default(),
            entry: 0,
            mapped: true,
            connected: true,
            driver: 0,
            start: 0,
            pdata: (0, 0),
            exports: Arc::new(exports),
        };
        w.k().images = Arc::new(vec![nt]);
        m.cpu.regs.r[RSP as usize] = ROOM + TRAP + 0x40;
        assert!(matches!(w.raise_status(&mut m, st::ACCESS_VIOLATION), Err(Out::Set)));
        assert_eq!(w.ke().broke.as_ref().map(|b| b.code), Some(0x7f))
    }

    #[test]
    fn large_ranges_are_probed_at_once() {
        const LEN: u64 = 1 << 44;
        let (mut w, mut m) = machine();
        m.cpu.map(AT, LEN, R | W, Back::Zero, 0, 0, AT);
        let probe = ROWS.iter().find(|r| r.0 == "ProbeForWrite").unwrap().1;
        assert!(matches!(probe(&mut w, &mut m, &[AT + 1, LEN - 1, 1]), Ok(0)));
        assert!(matches!(probe(&mut w, &mut m, &[AT, LEN + 1, 1]), Err(Out::Set)))
    }
}
