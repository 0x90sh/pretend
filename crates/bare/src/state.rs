//! Snapshots of the registers or of the whole machine.

use crate::{bad, Bad, Machine};
use pretend_core::arch::mode;
use pretend_core::cpu::{Profile, Regs, V};
use pretend_core::mem::{Mem, PAGE};
use pretend_core::pause::Temps;
use pretend_core::x86sys;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// All registers of a processor, including unnamed ones.
#[derive(Clone)]
pub struct Context {
    pub(crate) regs: Regs,
}

/// A whole machine: registers, memory, time and the translations supplied by page hooks. Unmodified
/// pages are shared, so it is cheap.
#[derive(Clone)]
pub struct Snapshot {
    regs: Regs,
    mem: Mem,
    icount: u64,
    profile: Profile,
    table: Option<Box<pretend_core::code::FxMap<u64, (u64, u8)>>>,
    edges: HashSet<(u64, u64)>,
    id: u64,
}

const MAGIC: &[u8; 8] = b"PRETEND2";
/// The same with the upper halves of the 512-bit registers behind the vector registers.
const WIDE: &[u8; 8] = b"PRETEND3";

impl Machine {
    pub fn context(&self) -> Context {
        let mut regs = self.look().regs.clone();
        if let Some(pc) = self.s.jump {
            regs.pc = pc
        }
        Context { regs }
    }

    /// Restores the registers and leaves the memory as it is.
    pub fn set_context(&mut self, x: &Context) -> Result<(), Bad> {
        if x.regs.arch != self.look().regs.arch {
            return bad("the registers belong to another processor");
        }
        self.put_regs(&x.regs);
        self.cpu().flush();
        self.s.near = 0;
        Ok(())
    }

    fn put_regs(&mut self, r: &Regs) {
        let inside = self.s.depth > 0;
        let c = self.cpu();
        let (pc, temps) = (c.regs.pc, Temps::of(&c.regs));
        c.regs = r.clone();
        if inside {
            c.regs.pc = pc;
            temps.back(&mut c.regs);
            self.s.jump = Some(r.pc)
        }
    }

    pub fn snapshot(&mut self) -> Snapshot {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Relaxed);
        let regs = self.context().regs;
        let edges = self.s.edges.clone();
        let c = self.cpu();
        c.mem.cut();
        c.flush_writes();
        let s = Snapshot {
            regs,
            mem: c.mem.clone(),
            icount: c.icount,
            profile: c.profile.clone(),
            table: c.outside.table.clone(),
            edges,
            id,
        };
        self.s.near = id;
        s
    }

    /// Restores a snapshot. This is fast if nothing was mapped and no code changed since.
    pub fn restore(&mut self, s: &Snapshot) -> Result<(), Bad> {
        if s.regs.arch != self.look().regs.arch {
            return bad("the snapshot belongs to another processor");
        }
        let near = self.s.near == s.id;
        let wide = self.look().mem.wide;
        self.put_regs(&s.regs);
        self.s.edges.clone_from(&s.edges);
        let inside = self.s.depth > 0;
        let c = self.cpu();
        c.outside.table = s.table.clone();
        c.go_back(&s.mem, near);
        c.mem.wide = wide;
        c.profile = s.profile.clone();
        if inside {
            c.epoch += 1
        } else {
            c.icount = s.icount
        }
        self.s.near = s.id;
        self.s.pending.clear();
        self.s.helped = None;
        Ok(())
    }

    /// Serializes registers, memory and time. Hooks, devices and caller memory are not included.
    pub fn save(&self) -> Vec<u8> {
        let wide = self.look().profile.avx512;
        let mut o = if wide { WIDE } else { MAGIC }.to_vec();
        let num = |o: &mut Vec<u8>, v: u64| o.extend(v.to_le_bytes());
        o.push(self.name().len() as u8);
        o.extend(self.name().as_bytes());
        let c = self.look();
        let r = &self.context().regs;
        num(&mut o, c.icount);
        let p = &c.profile;
        [p.tsc0, p.tsc_mul, p.rng, p.tsc_aux as u64, p.avx as u64, p.cores as u64 | (p.model as u64) << 32, p.feat]
            .iter()
            .for_each(|v| num(&mut o, *v));
        [r.pc, r.eflags(), r.fx, r.mxcsr as u64, r.bits as u64, r.mode as u64, r.fpe as u64, r.fcr, r.fsr]
            .iter()
            .for_each(|v| num(&mut o, *v));
        [r.fl_k, r.fl_a, r.fl_b, r.fl_r].iter().for_each(|v| num(&mut o, *v));
        r.r.iter().for_each(|v| num(&mut o, *v));
        r.v.iter().for_each(|v| o.extend(v.bytes()));
        if wide {
            (0..r.v.len()).for_each(|i| o.extend(r.high.get(i).bytes()))
        }
        r.seg.iter().for_each(|v| num(&mut o, *v as u64));
        x87(r).iter().for_each(|v| num(&mut o, *v));
        (0..pretend_core::cpu::Sys::COUNT).for_each(|i| num(&mut o, r.sys[i]));
        num(&mut o, r.maps.all().len() as u64);
        r.maps.all().iter().flatten().for_each(|v| num(&mut o, *v));
        let regions: Vec<_> = self.pieces().into_iter().filter(|p| p.3 == 0).collect();
        num(&mut o, regions.len() as u64);
        for (start, last, prot, _) in regions {
            num(&mut o, start);
            num(&mut o, last - start + 1);
            o.push(prot);
            let mut at = start;
            while let Some((from, to)) = c.mem.next_used(at, last, 1 << 20) {
                let (from, end) =
                    (from.max(start), to.max(from + 1).div_ceil(PAGE).saturating_mul(PAGE).saturating_sub(1).min(last));
                let mut b = vec![0; (end - from + 1) as usize];
                c.mem.peek(from, &mut b);
                for (a, n) in pretend_core::mem::split_pages(from, b.len()) {
                    let p = &b[(a - from) as usize..][..n];
                    if p.iter().any(|b| *b != 0) {
                        num(&mut o, a);
                        o.extend(p)
                    }
                }
                if end == last {
                    break;
                }
                at = end + 1
            }
            num(&mut o, u64::MAX)
        }
        o
    }

    /// Creates a machine from the result of [`Machine::save`].
    pub fn load(b: &[u8]) -> Result<Machine, Bad> {
        let mut i = Input(b);
        let kind = i.take(8)?;
        let wide = kind == WIDE;
        if kind != MAGIC && !wide {
            return bad("not a saved machine, or saved by another version");
        }
        let n = i.take(1)?[0] as usize;
        let name = String::from_utf8_lossy(i.take(n)?).to_string();
        let mut m = Machine::new(&name)?;
        let c = m.cpu();
        c.icount = i.num()?;
        let p = &mut c.profile;
        (p.tsc0, p.tsc_mul, p.rng) = (i.num()?, i.num()?, i.num()?);
        (p.tsc_aux, p.avx) = (i.num()? as u32, i.num()? != 0);
        let n = i.num()?;
        (p.cores, p.model, p.feat, p.avx512) = (n as u32, (n >> 32) as u16, i.num()?, wide);
        let r = &mut c.regs;
        r.pc = i.num()?;
        let _ = i.num()?;
        (r.fx, r.mxcsr, r.bits, r.mode) = (i.num()?, i.num()? as u32, i.num()? as u32, i.num()? as u16);
        if !matches!(r.bits, 16 | 32 | 64) {
            return bad("the saved machine is damaged");
        }
        (r.fpe, r.fcr, r.fsr) = (i.num()? as u32, i.num()?, i.num()?);
        (r.fl_k, r.fl_a, r.fl_b, r.fl_r) = (i.num()?, i.num()?, i.num()?, i.num()?);
        for v in r.r.iter_mut() {
            *v = i.num()?
        }
        for v in r.v.iter_mut() {
            let n = v.bytes().len();
            v.bytes_mut().copy_from_slice(i.take(n)?)
        }
        for k in (0..r.v.len()).filter(|_| wide) {
            let mut v = V::default();
            v.bytes_mut().copy_from_slice(i.take(32)?);
            r.high.set(k, v)
        }
        for v in r.seg.iter_mut() {
            *v = i.num()? as u16
        }
        let mut x = x87(r);
        for v in x.iter_mut() {
            *v = i.num()?
        }
        set_x87(r, &x);
        for k in 0..pretend_core::cpu::Sys::COUNT {
            let v = i.num()?;
            if v != 0 || r.sys[k] != 0 {
                r.sys[k] = v
            }
        }
        for k in 0..i.num()? as usize {
            r.maps.set(k, [i.num()?, i.num()?, i.num()?, i.num()?])
        }
        for _ in 0..i.num()? {
            let (at, len, prot) = (i.num()?, i.num()?, i.take(1)?[0]);
            m.map(at, len, prot)?;
            loop {
                match i.num()? {
                    u64::MAX => break,
                    a => {
                        let left =
                            len.checked_sub(a.wrapping_sub(at)).ok_or(Bad("the saved machine is damaged".into()))?;
                        m.write(a, i.take(left.min(PAGE - a % PAGE) as usize)?)?
                    }
                }
            }
        }
        if m.look().regs.arch == pretend_core::arch::Arch::X86 {
            let mode = m.look().regs.mode & mode::DELAY;
            x86sys::reload(m.cpu());
            m.cpu().regs.mode |= mode
        }
        Ok(m)
    }
}

fn x87(r: &Regs) -> [u64; 24] {
    let x = &r.x87;
    let mut o = [0; 24];
    for i in 0..8 {
        (o[2 * i], o[2 * i + 1]) = (x.st[i].m, x.st[i].se as u64)
    }
    (o[16], o[17], o[18], o[19], o[20], o[21], o[22]) =
        (x.cw as u64, x.sw as u64, x.top as u64, x.used as u64, x.ip, x.dp, x.op as u64);
    o
}

fn set_x87(r: &mut Regs, o: &[u64; 24]) {
    let x = &mut r.x87;
    x.set_control(o[16] as u16);
    x.set_status(o[17] as u16);
    for i in 0..8 {
        (x.st[i].m, x.st[i].se) = (o[2 * i], o[2 * i + 1] as u16)
    }
    (x.top, x.used, x.ip, x.dp, x.op) = (o[18] as _, o[19] as _, o[20], o[21], o[22] as u16);
}

struct Input<'a>(&'a [u8]);
impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Bad> {
        if self.0.len() < n {
            return bad("the saved machine is truncated");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn num(&mut self) -> Result<u64, Bad> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}
