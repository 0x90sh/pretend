//! Calls functions of the program in a copy of the machine, with arguments chosen for the purpose.
//! Nothing of it reaches the session.

use crate::brake::Brake;
use crate::expr::{arg_place, ArgIn};
use pretend_core::arch::Arch;
use pretend_core::cpu::{reg, Exit};
use pretend_core::mem::{Key, Mem, PAGE, R, W, X};
use pretend_core::Regs;
use pretend_os::event::What;
use pretend_os::machine::Stop;
use pretend_os::{Machine, Os, Snap};
use std::collections::HashSet;
use std::sync::Arc;

pub const AREAS: usize = 4;
pub const ROOM: u64 = 0x1_0000;
const STACK: u64 = 0x2_0000;

/// Memory for arguments, both before a call and as a reference function leaves it.
#[derive(Clone, PartialEq, Debug)]
pub struct World {
    pub at: [u64; AREAS],
    pub data: [Vec<u8>; AREAS],
    pub args: Vec<u64>,
    pub big: bool,
    pub word: u8,
}

impl World {
    fn find(&self, p: u64) -> Option<(usize, usize)> {
        let i = self.at.iter().position(|a| p >= *a && p - a < ROOM)?;
        Some((i, (p - self.at[i]) as usize))
    }

    pub fn arg(&self, i: usize) -> u64 {
        self.args.get(i).copied().unwrap_or(0)
    }

    pub fn read(&self, p: u64, n: usize) -> Option<Vec<u8>> {
        let (i, at) = self.find(p)?;
        if at + n > ROOM as usize {
            return None;
        }
        let d = &self.data[i];
        Some((at..at + n).map(|k| d.get(k).copied().unwrap_or(0)).collect())
    }

    pub fn write(&mut self, p: u64, b: &[u8]) -> Option<()> {
        let (i, at) = self.find(p)?;
        let end = at + b.len();
        if end > ROOM as usize {
            return None;
        }
        let d = &mut self.data[i];
        if d.len() < end {
            d.resize(end, 0)
        }
        d[at..end].copy_from_slice(b);
        Some(())
    }

    pub fn number(&self, b: &[u8]) -> u32 {
        let v = b.iter().rev().fold(0u32, |v, x| v << 8 | *x as u32);
        if self.big {
            v.swap_bytes() >> (32 - 8 * b.len())
        } else {
            v
        }
    }

    pub fn bytes(&self, v: u32, size: usize) -> Vec<u8> {
        if self.big {
            v.to_be_bytes()[4 - size..].to_vec()
        } else {
            v.to_le_bytes()[..size].to_vec()
        }
    }

    pub fn same(&self, o: &World) -> bool {
        self.data.iter().zip(&o.data).all(|(a, b)| {
            let n = a.len().min(b.len());
            a[..n] == b[..n] && a[n..].iter().chain(&b[n..]).all(|x| *x == 0)
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum End {
    Back,
    Fault,
    /// Asked the system for something.
    System,
    Long,
}

pub struct Lab {
    m: Machine,
    start: Snap,
    base: Mem,
    regs: Regs,
    pub at: [u64; AREAS],
    back: u64,
    windows: bool,
    free: HashSet<Key>,
    pub spent: u64,
    pub ret: u64,
    pub steps: u64,
    /// Registers that take the first arguments of a 32-bit x86 function, as compilers do for methods
    /// and for functions that are not visible outside.
    pub first: &'static [u8],
}

impl Lab {
    pub fn new(s: &Snap, regs: Regs, compiled: bool, brake: &Brake) -> Option<Lab> {
        if matches!(regs.arch, Arch::Tricore | Arch::Sparc) {
            return None;
        }
        let mut m = crate::acts::machine(s, compiled, brake);
        m.cpu.regs = regs;
        let windows = matches!(m.sys.os, Os::Windows(_));
        let (from, top) =
            if m.cpu.regs.bits == 64 { (0x6000_0000_0000, 0x7000_0000_0000) } else { (0x2000_0000, 0x7000_0000) };
        let each = ROOM + PAGE;
        let place = m.cpu.mem.find_free(from, top, 2 * PAGE + each * AREAS as u64, ROOM)? + PAGE;
        let at = std::array::from_fn(|i| place + PAGE + each * i as u64);
        // a page that calls return to
        m.cpu.mem.map_zero(place - PAGE, PAGE, R | X);
        for a in at {
            m.cpu.mem.map_zero(a, ROOM, R | W | X)
        }
        let sp = (m.cpu.regs.sp() & !(PAGE - 1)).checked_sub(PAGE)?;
        let low = sp.checked_sub(STACK)?;
        for p in (low..sp + PAGE).step_by(PAGE as usize) {
            if m.cpu.mem.prot(p).is_none_or(|b| b & (R | W) != R | W) {
                m.cpu.mem.map_zero(p, PAGE, R | W)
            }
        }
        let k = m.cpu.regs.sp_reg();
        m.cpu.regs.r[k] = sp + 0x800;
        m.cpu.flush();
        // code with large frames compares with the limit of the stack before it touches it
        if windows && m.cpu.regs.arch == Arch::X86 {
            let (base, off, n) = match m.cpu.regs.bits {
                64 => (m.cpu.regs.r[reg::GSB as usize], 0x10, 8),
                _ => (m.cpu.regs.r[reg::FSB as usize], 8, 4),
            };
            m.cpu.poke(base.wrapping_add(off), &low.to_le_bytes()[..n]);
        }
        let keys =
            |m: &Machine, from: u64, to: u64| (from >> 12..to >> 12).map(|v| m.cpu.mem.key(v)).collect::<Vec<_>>();
        let mut free: HashSet<Key> = keys(&m, low, sp + PAGE).into_iter().collect();
        at.iter().for_each(|a| free.extend(keys(&m, *a, a + ROOM)));
        m.cpu.mem.cut();
        m.cpu.flush();
        m.cpu.code.set_breaks(HashSet::from([place - PAGE]));
        // an exception would only be reported at length by the system
        m.want = Some(Arc::new(|e| matches!(e.what, What::Fault { .. })));
        Some(Lab {
            start: m.snap(),
            base: m.cpu.mem.clone(),
            regs: m.cpu.regs.clone(),
            m,
            at,
            back: place - PAGE,
            windows,
            free,
            spent: 0,
            ret: 0,
            steps: 0,
            first: &[],
        })
    }

    pub fn world(&self, data: [&[u8]; AREAS], args: Vec<u64>) -> World {
        World { at: self.at, data: data.map(|d| d.to_vec()), args, big: self.regs.big(), word: self.regs.word() as u8 }
    }

    pub fn is_little(&self) -> bool {
        !self.regs.big()
    }

    /// Goes back to the beginning, with other content in the areas.
    pub fn fresh(&mut self, w: &World) {
        self.m.cpu.go_back(&self.base, true);
        for (a, d) in self.at.iter().zip(&w.data) {
            self.m.cpu.poke(*a, d);
        }
    }

    fn arrange(&mut self, f: u64, args: &[u64]) -> bool {
        let c = &mut self.m.cpu;
        c.regs.clone_from(&self.regs);
        let w = c.regs.word();
        let k = c.regs.sp_reg();
        // the callee finds its stack aligned as after a call
        let sp = if c.regs.link().is_none() { c.regs.sp() - w as u64 } else { c.regs.sp() };
        c.regs.r[k] = sp;
        let (early, args) = args.split_at(self.first.len().min(args.len()));
        self.first.iter().zip(early).for_each(|(r, v)| c.regs.r[*r as usize] = *v);
        for (i, v) in args.iter().enumerate() {
            match arg_place(&c.regs, self.windows, i) {
                ArgIn::Reg(r) => c.regs.r[r as usize] = *v,
                ArgIn::Mem(at) => {
                    let b = c.regs.bytes_of(*v, w);
                    if c.write(at, &b[..w]).is_err() {
                        return false;
                    }
                }
            }
        }
        match c.regs.link() {
            Some(l) => c.regs.r[l as usize] = self.back | if c.regs.arch == Arch::Arm { f & 1 } else { 0 },
            None => {
                let b = c.regs.bytes_of(self.back, w);
                if c.write(sp, &b[..w]).is_err() {
                    return false;
                }
            }
        }
        match c.regs.arch {
            Arch::Mips => c.regs.r[pretend_core::arch::gpr(25) as usize] = f,
            Arch::Ppc => c.regs.r[12] = f,
            Arch::X86 if !self.windows && c.regs.bits == 64 => c.regs.r[0] = 0,
            _ => {}
        }
        c.regs.pc = f;
        true
    }

    /// Calls a function without help of the system. What an earlier call left in memory stays.
    pub fn call(&mut self, f: u64, args: &[u64], limit: u64) -> End {
        if !self.arrange(f, args) {
            return End::Fault;
        }
        let c = &mut self.m.cpu;
        c.mem.cut();
        c.flush_writes();
        let from = c.icount;
        let to = from.saturating_add(limit);
        let e = loop {
            c.pass = true;
            match c.run(to) {
                Exit::Break if c.regs.at() == self.back => break End::Back,
                Exit::Break => {}
                Exit::Limit | Exit::Asked => break End::Long,
                Exit::Syscall | Exit::Sysenter | Exit::Door | Exit::Int(_) => break End::System,
                _ => break End::Fault,
            }
        };
        self.ret = c.regs.result();
        self.steps = c.icount - from;
        self.spent += self.steps + 200;
        c.icount = from;
        e
    }

    /// Goes back to the beginning including the state of the system.
    pub fn whole(&mut self, w: &World) {
        self.m.restore(&self.start);
        self.spent += 2000;
        for (a, d) in self.at.iter().zip(&w.data) {
            self.m.cpu.poke(*a, d);
        }
    }

    /// Calls a function that may use the system, after [`Lab::whole`].
    pub fn ask(&mut self, f: u64, args: &[u64], limit: u64) -> End {
        self.m.cpu.flush();
        if !self.arrange(f, args) {
            return End::Fault;
        }
        self.m.cpu.mem.cut();
        self.m.cpu.flush_writes();
        let from = self.m.cpu.icount;
        let to = from.saturating_add(limit);
        let e = loop {
            self.m.pass = true;
            match self.m.run(to) {
                Stop::Break if self.m.cpu.regs.at() == self.back => break End::Back,
                Stop::Break => {}
                Stop::Limit | Stop::Asked => break End::Long,
                _ => break End::Fault,
            }
        };
        self.ret = self.m.cpu.regs.result();
        self.steps = self.m.cpu.icount - from;
        self.spent += self.steps + 500;
        e
    }

    pub fn poke(&mut self, at: u64, b: &[u8]) -> bool {
        self.m.cpu.poke(at, b) == b.len()
    }

    pub fn is_writable(&self, at: u64, n: u64) -> bool {
        let Some(last) = at.checked_add(n.max(1) - 1) else { return false };
        (at >> 12..=last >> 12).all(|p| self.m.cpu.mem.prot(p << 12).is_some_and(|b| b & W != 0))
    }

    /// How often it has asked the system for something, over all calls since [`Lab::whole`].
    pub fn asked(&self) -> u64 {
        self.m.sys.log.len() - self.start.sys.log.len()
    }

    /// The code the program ended with in the last call.
    pub fn exited(&self) -> Option<i64> {
        self.m.sys.ended.as_ref().filter(|e| e.crash.is_none()).map(|e| e.code)
    }

    /// The last result of 64 bits, which 32-bit code returns in two registers.
    pub fn pair(&self) -> u64 {
        let r = &self.m.cpu.regs;
        let high = if r.arch == Arch::X86 { reg::RDX as usize } else { r.family().ret as usize + 1 };
        r.r[high] << 32 | self.ret & u32::MAX as u64
    }

    /// The last result, as a floating point number.
    pub fn real(&self) -> Option<f64> {
        crate::reals::result(&self.m.cpu, false).map(|r| f64::from_bits(r.1))
    }

    pub fn printed(&self) -> Vec<u8> {
        let o = &self.m.sys.world.out[0];
        let from = self.start.sys.world.out[0].len();
        let mut b = vec![0; o.len().saturating_sub(from).min(4096) as usize];
        o.read(from, &mut b);
        b
    }

    pub fn file(&mut self, path: &str) -> Option<Arc<Vec<u8>>> {
        let files = &self.m.sys.world.files;
        let id = files.find(&files.meant(path)).or_else(|| files.find(path))?;
        self.m.file_whole(id)
    }

    /// Whether the last call left these bytes anywhere outside of the areas and its stack.
    pub fn left_behind(&self, what: &[u8]) -> Option<u64> {
        let mut pages: Vec<u64> = self.m.cpu.mem.dirty().iter().filter(|k| !self.free.contains(*k)).copied().collect();
        pages.sort();
        pages.into_iter().filter(|k| k >> 63 == 0).find_map(|k| {
            let mut b = [0; PAGE as usize];
            let n = self.m.cpu.peek(k << 12, &mut b);
            b[..n].windows(what.len()).position(|w| w == what).map(|i| (k << 12) + i as u64)
        })
    }

    /// Whether the last call changed memory other than the areas and its stack.
    pub fn strayed(&self) -> bool {
        self.m.cpu.mem.dirty().iter().any(|k| !self.free.contains(k))
    }

    /// The areas as they are now.
    pub fn now(&self, w: &World) -> World {
        let mut n = w.clone();
        let dirty: HashSet<Key> = self.m.cpu.mem.dirty().iter().copied().collect();
        for a in &self.at {
            for p in 0..ROOM / PAGE {
                if dirty.contains(&self.m.cpu.mem.key((a + p * PAGE) >> 12)) {
                    let mut b = [0; PAGE as usize];
                    self.m.cpu.peek(a + p * PAGE, &mut b);
                    n.write(a + p * PAGE, &b);
                }
            }
        }
        n
    }

    pub fn peek(&self, at: u64, n: usize) -> Vec<u8> {
        let mut b = vec![0; n];
        let k = self.m.cpu.peek(at, &mut b);
        b.truncate(k);
        b
    }
}
