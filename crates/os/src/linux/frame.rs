//! Signal frames of x86: what the kernel pushes for a handler and how `sigreturn` restores it. The
//! layout is that of `sigcontext.h` and `ucontext.h`.

use super::abi::ALL;
use super::signal::{bit, Info, SA_NODEFER, SA_ONSTACK, SA_RESTORER, SA_SIGINFO};
use super::{Abi, Act, Linux, Out, R};
use crate::machine::Machine;
use pretend_core::arch::Arch;
use pretend_core::cpu::{sext, DF, TF};
use pretend_core::help::{in_use, part, places, set_part, supported, PARTS};
use pretend_core::Regs;

const MAGIC1: u32 = 0x4650_5853;
const MAGIC2: u32 = 0x4650_5845;
const OLD: usize = 112;

const EFLAGS: u64 = 0x5_0dd5;

fn n16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn n32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn n64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// `set` names the state components of the processor.
pub fn save_fp(r: &Regs, set: u32) -> Vec<u8> {
    let (parts, size) = places(set, false);
    let mut b = vec![0u8; size];
    let x = &r.x87;
    b[..2].copy_from_slice(&x.cw.to_le_bytes());
    b[2..4].copy_from_slice(&x.status().to_le_bytes());
    b[4] = x.used;
    b[6..8].copy_from_slice(&x.op.to_le_bytes());
    b[8..16].copy_from_slice(&x.ip.to_le_bytes());
    b[16..24].copy_from_slice(&x.dp.to_le_bytes());
    b[24..28].copy_from_slice(&r.mxcsr.to_le_bytes());
    b[28..32].copy_from_slice(&0xffffu32.to_le_bytes());
    for i in 0..8 {
        let s = &x.st[(x.top as usize + i) & 7];
        b[32 + 16 * i..][..8].copy_from_slice(&s.m.to_le_bytes());
        b[40 + 16 * i..][..2].copy_from_slice(&s.se.to_le_bytes());
    }
    for i in 0..16 {
        b[160 + 16 * i..][..16].copy_from_slice(&r.v[i].bytes()[..16]);
    }
    for (i, size, at) in parts {
        b[at..at + size].copy_from_slice(&part(r, i))
    }
    b[512] = ((7 | in_use(r)) & set) as u8;
    b
}

pub fn load_fp(r: &mut Regs, b: &[u8]) -> bool {
    let mxcsr = n32(b, 24);
    if mxcsr & !0xffff != 0 {
        return false;
    }
    let have = if b.len() >= 576 { n64(b, 512) } else { 3 };
    let x = &mut r.x87;
    if have & 1 != 0 {
        x.set_control(n16(b, 0));
        x.set_status(n16(b, 2));
        x.used = b[4];
        x.op = n16(b, 6) & 0x7ff;
        (x.ip, x.dp) = (sext(n64(b, 8), 6) as u64, n64(b, 16));
        for i in 0..8 {
            let s = &mut x.st[(x.top as usize + i) & 7];
            (s.m, s.se) = (n64(b, 32 + 16 * i), n16(b, 40 + 16 * i));
        }
    } else {
        *x = Default::default()
    }
    r.mxcsr = mxcsr;
    for i in 0..16 {
        let v = r.v[i].bytes_mut();
        v[..16].fill(0);
        if have & 2 != 0 {
            v[..16].copy_from_slice(&b[160 + 16 * i..][..16])
        }
    }
    for (i, size, at) in PARTS.into_iter().filter(|p| b.len() >= p.2 + p.1) {
        set_part(r, i, if have >> i & 1 != 0 { &b[at..at + size] } else { &[] })
    }
    true
}

fn old_fp(b: &[u8]) -> [u8; OLD] {
    let mut o = [0u8; OLD];
    let sw = n16(b, 2);
    let mut tags = 0u16;
    for i in 0..8 {
        let st = 32 + 16 * ((i + 8 - (sw as usize >> 11 & 7)) & 7);
        let (m, se) = (n64(b, st), n16(b, st + 8) & 0x7fff);
        let t = match () {
            _ if b[4] >> i & 1 == 0 => 3,
            _ if se == 0 && m == 0 => 1,
            _ if se == 0 || se == 0x7fff || m >> 63 == 0 => 2,
            _ => 0,
        };
        tags |= t << (2 * i)
    }
    for (at, v) in [
        (0, n16(b, 0) as u32 | 0xffff_0000),
        (4, sw as u32 | 0xffff_0000),
        (8, tags as u32 | 0xffff_0000),
        (12, n32(b, 8)),
        (16, 0x23 | (n16(b, 6) as u32) << 16),
        (20, n32(b, 16)),
        (24, 0xffff_002b),
    ] {
        o[at..at + 4].copy_from_slice(&v.to_le_bytes())
    }
    for i in 0..8 {
        o[28 + 10 * i..][..10].copy_from_slice(&b[32 + 16 * i..][..10])
    }
    o[108..110].copy_from_slice(&sw.to_le_bytes());
    o
}

impl Linux {
    pub(super) fn frame_top(&mut self, m: &mut Machine, act: &Act, gap: u64, size_of: u64) -> Result<u64, u64> {
        let sp = m.cpu.regs.sp();
        let (base, flags, size) = self.task(m).alt;
        let on = size > 0 && flags & 1 << 31 == 0 && sp > base && sp - base <= size;
        let mut top = sp.wrapping_sub(gap);
        if act.flags & SA_ONSTACK != 0 {
            if size > 0 && !on {
                return Ok(base.wrapping_add(size));
            }
        } else if act.bits == 32
            && m.cpu.regs.arch == Arch::X86
            && !on
            && act.flags & SA_RESTORER == 0
            && act.restorer != 0
        {
            // legacy way to name an alternate stack
            top = act.restorer
        }
        if on && top < base + size_of {
            return Err(top);
        }
        Ok(top)
    }

    pub(super) fn frame(&mut self, m: &mut Machine, info: &Info, act: &Act) -> Result<(), u64> {
        let abi = Abi::here(m);
        if !abi.is_x86() {
            return self.frame_of(m, info, act, abi);
        }
        let wide = act.bits == 64;
        let mut fp = save_fp(&m.cpu.regs, supported(&m.cpu.profile));
        let mut top = self.frame_top(m, act, if wide { 128 } else { 0 }, fp.len() as u64 + 600)?;
        if !wide {
            top &= 0xffff_ffff
        }
        let size = fp.len() as u32;
        let old = if wide { 0 } else { OLD as u32 };
        for (at, v) in [(464, MAGIC1), (468, size + 4 + old), (472, supported(&m.cpu.profile)), (476, 0), (480, size)] {
            fp[at..at + 4].copy_from_slice(&v.to_le_bytes())
        }
        fp.extend(MAGIC2.to_le_bytes());
        let fp_at = top.wrapping_sub(fp.len() as u64) & !63;
        let mut at = fp_at;
        if !wide {
            at -= OLD as u64;
            let o = old_fp(&fp);
            m.cpu.write(at, &o).map_err(|_| at)?;
        }
        m.cpu.write(fp_at, &fp).map_err(|_| fp_at)?;

        let t = self.task(m);
        let mask = t.old_mask.take().unwrap_or(t.mask);
        let r = if wide { self.frame64(m, info, act, at, mask) } else { self.frame32(m, info, act, at, mask) };
        r?;
        self.entered(m, info, act);
        let r = &mut m.cpu.regs;
        r.pc = act.handler;
        r.set_eflags(r.eflags() & !(DF | TF | 1 << 16));
        r.x87 = Default::default();
        r.mxcsr = 0x1f80;
        r.clear_vectors();
        Ok(())
    }

    pub(super) fn entered(&mut self, m: &Machine, info: &Info, act: &Act) {
        let t = self.task(m);
        let own = if act.flags & SA_NODEFER == 0 { bit(info.sig) } else { 0 };
        t.mask = (t.mask | act.mask | own) & !(1 << 8 | 1 << 18);
        if t.alt.1 & 1 << 31 != 0 {
            // `SS_AUTODISARM`
            t.alt = (0, 0, 0)
        }
    }

    fn frame64(&mut self, m: &mut Machine, info: &Info, act: &Act, fp: u64, mask: u64) -> Result<(), u64> {
        let at = (fp.wrapping_sub(440) & !15).wrapping_sub(8);
        if act.flags & SA_RESTORER == 0 {
            return Err(at);
        }
        let t = self.task(m).clone();
        let r = &m.cpu.regs;
        let g = &r.r;
        let on = t.alt.2 > 0 && g[4] > t.alt.0 && g[4] - t.alt.0 <= t.alt.2;
        let mut w: Vec<u64> =
            vec![act.restorer, 7, 0, t.alt.0, if t.alt.2 == 0 { 2 } else { on as u64 } | (t.alt.1 as u64), t.alt.2];
        w.extend([
            g[8],
            g[9],
            g[10],
            g[11],
            g[12],
            g[13],
            g[14],
            g[15],
            g[7],
            g[6],
            g[5],
            g[3],
            g[2],
            g[0],
            g[1],
            g[4],
            r.pc,
            r.eflags(),
        ]);
        w.push(r.seg[1] as u64 | (r.seg[2] as u64) << 48);
        w.extend([t.trap[1], t.trap[0], mask, t.trap[2], fp]);
        w.extend([0; 8]);
        w.push(mask);
        let mut b: Vec<u8> = w.iter().flat_map(|v| v.to_le_bytes()).collect();
        if act.flags & SA_SIGINFO != 0 {
            b.extend(info.bytes(Abi::here(m)))
        }
        m.cpu.write(at, &b).map_err(|_| at)?;
        let r = &mut m.cpu.regs;
        r.r[4] = at;
        (r.r[7], r.r[6], r.r[2], r.r[0]) = (info.sig as u64, at + 312, at + 8, 0);
        r.bits = 64;
        (r.seg[1], r.seg[2]) = (0x33, 0x2b);
        Ok(())
    }

    fn context32(r: &Regs, trap: [u64; 3], fp: u64, mask: u64) -> Vec<u8> {
        let g = |i: usize| r.r[i] as u32;
        let s = |i: usize| r.seg[i] as u32;
        let w = [
            s(5),
            s(4),
            s(0),
            s(3),
            g(7),
            g(6),
            g(5),
            g(4),
            g(3),
            g(2),
            g(1),
            g(0),
            trap[0] as u32,
            trap[1] as u32,
            r.pc as u32,
            s(1),
            r.eflags() as u32,
            g(4),
            s(2),
            fp as u32,
            mask as u32,
            trap[2] as u32,
        ];
        w.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    fn frame32(&mut self, m: &mut Machine, info: &Info, act: &Act, fp: u64, mask: u64) -> Result<(), u64> {
        let t = self.task(m).clone();
        let g = m.cpu.regs.r;
        let ctx = Self::context32(&m.cpu.regs, t.trap, fp, mask);
        let rt = act.flags & SA_SIGINFO != 0;
        let size = if rt { 268 } else { 8 + 88 + 624 + 4 + 8 };
        let at = ((fp - size + 4) & 0xffff_fff0) - 4;
        // int 0x80 to return, in case the program has no restorer
        let code: [u8; 8] =
            if rt { [0xb8, 173, 0, 0, 0, 0xcd, 0x80, 0] } else { [0x58, 0xb8, 119, 0, 0, 0, 0xcd, 0x80] };
        let back = if act.flags & SA_RESTORER != 0 { act.restorer } else { at + size - 8 };
        let mut b = vec![];
        let mut p = |v: u64| b.extend((v as u32).to_le_bytes());
        p(back);
        p(info.sig as u64);
        let regs = if rt {
            p(at + 16);
            p(at + 144);
            b.extend(info.bytes(&ALL[1]));
            let on = t.alt.2 > 0 && g[4] > t.alt.0 && g[4] - t.alt.0 <= t.alt.2;
            for v in [1, 0, t.alt.0 as u32, if t.alt.2 == 0 { 2 } else { on as u32 }, t.alt.2 as u32] {
                b.extend(v.to_le_bytes())
            }
            b.extend(&ctx);
            b.extend(mask.to_le_bytes());
            (at + 16, at + 144)
        } else {
            b.extend(&ctx);
            b.resize(8 + 88 + 624, 0);
            b.extend(((mask >> 32) as u32).to_le_bytes());
            (0, 0)
        };
        b.extend(code);
        m.cpu.write(at, &b).map_err(|_| at)?;
        let r = &mut m.cpu.regs;
        r.r[4] = at;
        (r.r[0], r.r[2], r.r[1]) = (info.sig as u64, regs.0, regs.1);
        r.bits = 32;
        r.seg[..4].copy_from_slice(&[0x2b, 0x23, 0x2b, 0x2b]);
        Ok(())
    }

    pub(super) fn sigreturn(&mut self, m: &mut Machine, bits: u32, rt: bool) -> R {
        let abi = Abi::here(m);
        let r = match bits {
            _ if !abi.is_x86() => self.back_of(m, abi, rt),
            64 => self.back64(m),
            _ => self.back32(m, rt),
        };
        if r.is_none() {
            let info = Info { sig: 11, code: super::KERNEL, ..Default::default() };
            self.force(m, info, "the signal handler frame is invalid");
        }
        Ok(Out::Set)
    }

    fn back64(&mut self, m: &mut Machine) -> Option<()> {
        let at = m.cpu.regs.r[4].wrapping_sub(8);
        let b = m.cpu.read_vec(at, 312).ok()?;
        let w = |i: usize| n64(&b, i * 8);
        let mut r = m.cpu.regs.clone();
        for (i, k) in [8, 9, 10, 11, 12, 13, 14, 15, 7, 6, 5, 3, 2, 0, 1, 4].iter().enumerate() {
            r.r[*k] = w(6 + i)
        }
        r.pc = w(22);
        r.set_eflags(r.eflags() & !EFLAGS | w(23) & EFLAGS);
        let cs = w(24) as u16 | 3;
        r.bits = match cs {
            0x33 => 64,
            0x23 => 32,
            _ => return None,
        };
        r.seg[1] = cs;
        r.seg[2] = (w(24) >> 48) as u16 | 3;
        self.fp_back(m, &mut r, w(29), 0)?;
        m.cpu.regs = r;
        let t = self.task(m);
        t.mask = w(38) & !(1 << 8 | 1 << 18);
        let flags = w(4) as u32;
        t.alt = if flags & 2 != 0 { (0, 0, 0) } else { (w(3), flags & 1 << 31, w(5)) };
        Some(())
    }

    fn back32(&mut self, m: &mut Machine, rt: bool) -> Option<()> {
        // the return address is popped already, and for the old frame also the signal number
        let at = m.cpu.regs.r[4].wrapping_sub(if rt { 4 } else { 8 }) & 0xffff_ffff;
        let ctx = if rt { at + 144 + 20 } else { at + 8 };
        let b = m.cpu.read_vec(ctx, 88).ok()?;
        let more = m.cpu.read_n(if rt { ctx + 88 } else { at + 8 + 88 + 624 }, if rt { 8 } else { 4 }).ok()?;
        let w = |i: usize| n32(&b, i * 4) as u64;
        let mut r = m.cpu.regs.clone();
        for (i, k) in [7, 6, 5, 4, 3, 2, 1, 0].iter().enumerate() {
            r.r[*k] = w(4 + i)
        }
        r.pc = w(14);
        r.set_eflags(r.eflags() & !EFLAGS | w(16) & EFLAGS);
        for (s, i) in [(5, 0), (4, 1), (0, 2), (3, 3), (2, 18)] {
            r.seg[s] = w(i) as u16 | if w(i) == 0 { 0 } else { 3 }
        }
        r.seg[1] = w(15) as u16 | 3;
        r.bits = match r.seg[1] {
            0x23 => 32,
            0x33 => 64,
            _ => return None,
        };
        self.fp_back(m, &mut r, w(19), OLD as u64)?;
        let alt = if rt { m.cpu.read_vec(at + 144 + 8, 12).ok() } else { None };
        m.cpu.regs = r;
        let t = self.task(m);
        t.mask = if rt { more } else { w(20) | more << 32 } & !(1 << 8 | 1 << 18);
        if let Some(a) = alt {
            let flags = n32(&a, 4);
            t.alt = if flags & 2 != 0 { (0, 0, 0) } else { (n32(&a, 0) as u64, flags & 1 << 31, n32(&a, 8) as u64) }
        }
        Some(())
    }

    fn fp_back(&mut self, m: &mut Machine, r: &mut Regs, at: u64, skip: u64) -> Option<()> {
        if at == 0 {
            r.x87 = Default::default();
            r.mxcsr = 0x1f80;
            r.clear_vectors();
            return Some(());
        }
        let mut b = m.cpu.read_vec(at + skip, 512).ok()?;
        let size = n32(&b, 480) as usize;
        let most = places(supported(&m.cpu.profile), false).1;
        let whole = n32(&b, 464) == MAGIC1 && (576..=most).contains(&size);
        if whole && m.cpu.read_u32(at + skip + size as u64).ok()? == MAGIC2 {
            let rest = m.cpu.read_vec(at + skip + 512, size - 512).ok()?;
            b.extend(rest);
            b.resize(most, 0);
        }
        if skip > 0 {
            let o = m.cpu.read_vec(at, OLD).ok()?;
            b[..4].copy_from_slice(&[o[0], o[1], o[4], o[5]]);
            b[4] = (0..8).fold(0, |a, i| a | ((n16(&o, 8) >> (2 * i) & 3 != 3) as u8) << i);
            b[6..8].copy_from_slice(&o[18..20]);
            for (to, from) in [(8, 12), (16, 20)] {
                b[to..to + 8].fill(0);
                b[to..to + 4].copy_from_slice(&o[from..from + 4])
            }
            for i in 0..8 {
                b[32 + 16 * i..][..10].copy_from_slice(&o[28 + 10 * i..][..10])
            }
        }
        load_fp(r, &b).then_some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_core::cpu::{reg, V};

    #[test]
    fn a_frame_keeps_the_wide_registers() {
        let mut r = Regs::default();
        for i in 0..reg::HALVES {
            if !(reg::V0..reg::V16).contains(&((i % reg::VECS) as u8)) {
                r.set_half(i, V([i as u64 + 1; 4]))
            }
        }
        (0..8).for_each(|k| r.r[(reg::K0 + k) as usize] = !(k as u64));
        for (set, size) in [(7, 832), (0xe7, 2688)] {
            let b = save_fp(&r, set);
            assert_eq!((b.len(), b[512] as u32), (size, set));
            let mut back = r.clone();
            back.clear_vectors();
            assert!(load_fp(&mut back, &b));
            for i in 0..reg::HALVES {
                let there = i < 16 || set == 0xe7;
                assert_eq!(back.half(i), if there { r.half(i) } else { V::default() }, "half {i} of {set:x}")
            }
            assert_eq!(back.r[reg::K0 as usize + 3], if set == 7 { 0 } else { !3 });
        }
        let mut b = save_fp(&r, 0xe7);
        b[512] &= !0x40;
        assert!(load_fp(&mut r, &b));
        assert_eq!((r.half(reg::VECS), r.half(reg::V16 as usize).0[0]), (V::default(), reg::V16 as u64 + 1))
    }
}
