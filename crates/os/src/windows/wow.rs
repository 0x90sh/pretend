//! The 32-bit registers of a WOW64 thread. While it runs 64-bit code, `wow64cpu.dll` keeps them at
//! the top of the 64-bit stack, where TLS slot 1 points: two bytes of flags, the machine, and a
//! `WOW64_CONTEXT` followed by the upper halves of the vector registers.

use super::except::{self, debug_of, legacy, load_area, put_area, set_debug, set_legacy, wants_area, REPORT};
use super::*;
use pretend_core::cpu::Regs;

pub const CONTEXT32: usize = 716;
const EX: u64 = 4 + CONTEXT32 as u64;
/// `WOW64_CPURESERVED_FLAG_RESET_STATE`: the vector and floating point registers of the area are to
/// be loaded as well.
const RESET: u16 = 1;

const CONTROL: u32 = 1;
const INTEGER: u32 = 2;
const SEGMENTS: u32 = 4;
const FLOATS: u32 = 8;
const DEBUG: u32 = 0x10;
const EXTENDED: u32 = 0x20;
const X86: u32 = 0x1_0000;
const DR7: u32 = 0xffff_0155;

const INTS: [(usize, usize); 6] = [(0x9c, 7), (0xa0, 6), (0xa4, 3), (0xa8, 2), (0xac, 1), (0xb0, 0)];

fn get(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// The FSAVE format: 32-bit words, two tag bits per register, and eight registers of 80 bits.
fn fsave(r: &Regs) -> Vec<u8> {
    let x = &r.x87;
    let tag = (0..8).fold(0u32, |t, i| {
        let s = &x.st[i];
        let kind = match (x.used >> i & 1, s.se & 0x7fff, s.m) {
            (0, ..) => 3,
            (_, 0, 0) => 1,
            (_, 0 | 0x7fff, _) => 2,
            (_, _, m) if m >> 63 == 0 => 2,
            _ => 0,
        };
        t | kind << (i * 2)
    });
    let b = Bytes::new().u32(x.cw as u32).u32((x.sw & !0x3800 | (x.top as u16 & 7) << 11) as u32).u32(tag);
    let b = b.u32(x.ip as u32).u32((x.op as u32) << 16).u32(x.dp as u32).u32(0);
    let b = (0..8).fold(b, |b, i| {
        let s = &x.st[(x.top as usize + i) & 7];
        b.u64(s.m).u16(s.se)
    });
    b.to(0x70).0
}

fn set_fsave(r: &mut Regs, b: &[u8]) {
    let x = &mut r.x87;
    (x.cw, x.sw, x.top) = (get(b, 0) as u16, get(b, 4) as u16 & !0x3800, (get(b, 4) >> 11 & 7) as u8);
    let tag = get(b, 8);
    x.used = (0..8).filter(|i| tag >> (i * 2) & 3 != 3).fold(0, |u, i| u | 1 << i);
    (x.ip, x.op, x.dp) = (get(b, 12) as u64, (get(b, 16) >> 16) as u16, get(b, 20) as u64);
    for i in 0..8 {
        let s = &mut x.st[(x.top as usize + i) & 7];
        let at = 28 + i * 10;
        s.m = u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        s.se = u16::from_le_bytes(b[at + 8..at + 10].try_into().unwrap())
    }
}

fn full(r: &Regs) -> Bytes {
    let mut b = Bytes::new().to(CONTEXT32);
    for (at, n) in INTS {
        b.put32(at, r.r[n] as u32)
    }
    for (at, v) in [
        (0x8c, r.seg[5] as u32),
        (0x90, r.seg[4] as u32),
        (0x94, r.seg[0] as u32),
        (0x98, r.seg[3] as u32),
        (0xb4, r.r[5] as u32),
        (0xb8, r.pc as u32),
        (0xbc, r.seg[1] as u32),
        (0xc0, r.eflags() as u32),
        (0xc4, r.r[4] as u32),
        (0xc8, r.seg[2] as u32),
    ] {
        b.put32(at, v)
    }
    floats(&mut b, r);
    b
}

fn floats(b: &mut Bytes, r: &Regs) {
    b.0[0x1c..0x8c].copy_from_slice(&fsave(r));
    let mut x = legacy(r);
    x[288..416].fill(0);
    b.0[0xcc..0x2cc].copy_from_slice(&x)
}

fn parts(to: &mut [u8], from: &[u8], flags: u32) {
    let mut take = |f: u32, a: usize, b: usize| {
        if flags & f != 0 {
            to[a..b].copy_from_slice(&from[a..b])
        }
    };
    take(DEBUG, 4, 0x1c);
    take(FLOATS, 0x1c, 0x8c);
    take(SEGMENTS, 0x8c, 0x9c);
    take(INTEGER, 0x9c, 0xb4);
    take(CONTROL, 0xb4, 0xcc);
    take(EXTENDED, 0xcc, 0x2cc)
}

impl Windows {
    fn area(&mut self, m: &mut Machine, tid: u32, r: &Regs) -> Result<(u64, u16, Bytes, Regs), Out> {
        let t = self.tasks[&tid].clone();
        self.inside(m, t.pid, |_, m| {
            let at = m.cpu.read_u64(t.teb + 0x1488)?;
            let flags = m.cpu.read_u16(at)?;
            let mut b = Bytes(m.cpu.read_vec(at.wrapping_add(4), CONTEXT32)?);
            let mut more = r.clone();
            if flags & RESET == 0 {
                floats(&mut b, r);
                return Ok((at, flags, b, more));
            }
            if let Some(x) = except::area_at(m, at.wrapping_add(EX))? {
                load_area(m, x, &mut more)?
            }
            Ok((at, flags, b, more))
        })
    }

    pub fn context32(&mut self, m: &mut Machine, tid: u32, at: u64) -> R {
        let mut out = m.cpu.read_vec(at, CONTEXT32)?;
        let asked = get(&out, 0);
        let more = wants_area(m, at + CONTEXT32 as u64, asked, 0)?;
        let flags = X86
            | asked & if more.is_some() { 0x7f } else { 0x3f }
            | if asked & REPORT != 0 { self.code_place(m, tid) } else { 0 };
        out[..4].copy_from_slice(&flags.to_le_bytes());
        let r = self.regs_of(m, tid).ok_or(Out::St(st::UNSUCCESSFUL))?;
        let (mut b, high) = if r.bits == 32 {
            (full(&r), r.clone())
        } else {
            let (_, _, b, high) = self.area(m, tid, &r)?;
            (b, high)
        };
        for (i, v) in debug_of(&r).iter().enumerate() {
            b.put32(4 + i * 4, *v as u32 & if i == 5 { DR7 } else { u32::MAX })
        }
        parts(&mut out, &b.0, flags);
        if let Some(x) = more {
            put_area(m, x, &high)?
        }
        m.cpu.write(at, &out)?;
        Ok(st::SUCCESS)
    }

    pub fn set_context32(&mut self, m: &mut Machine, tid: u32, from: u64) -> R {
        let new = &m.cpu.read_vec(from, CONTEXT32)?;
        let flags = get(new, 0) | X86;
        let mut r = self.regs_of(m, tid).ok_or(Out::St(st::THREAD_IS_TERMINATING))?;
        let mut high = None;
        if let Some(x) = wants_area(m, from + CONTEXT32 as u64, flags, 0)? {
            let mut new = r.clone();
            load_area(m, x, &mut new)?;
            high = Some(new)
        }
        if flags & DEBUG != 0 {
            let mut dr = [0, 1, 2, 3, 4, 5].map(|i| get(new, 4 + i * 4) as u64);
            dr[5] &= DR7 as u64;
            if dr[5] == 0 && dr[..4] != [0; 4] {
                dr[5] = 0x100
            }
            set_debug(&mut r, dr);
            self.set_regs(m, tid, r.clone())
        }
        if r.bits == 32 {
            let mut b = full(&r);
            parts(&mut b.0, new, flags);
            load32(&mut r, &b.0, flags);
            if let Some(new) = high {
                except::same_area(&mut r, &new)
            }
            self.set_regs(m, tid, r);
            return Ok(st::SUCCESS);
        }
        let (at, state, mut b, old) = self.area(m, tid, &r)?;
        parts(&mut b.0, new, flags & !DEBUG);
        if flags & (FLOATS | EXTENDED) == FLOATS {
            let mut r = Regs::default();
            set_legacy(&mut r, &b.0[0xcc..0x2cc]);
            set_fsave(&mut r, &b.0[0x1c..0x8c]);
            b.0[0xcc..0x2cc].copy_from_slice(&legacy(&r))
        }
        for (at, v) in [(0x8c, 0x2b), (0x90, 0x53), (0x94, 0x2b), (0x98, 0x2b), (0xbc, 0x23), (0xc8, 0x2b)] {
            b.put32(at, v)
        }
        let efl = get(&b.0, 0xc0) & 0x21_0dd5 | 0x202;
        b.put32(0xc0, efl);
        let all = Bytes::new().u16(state | RESET).u16(0x14c).raw(&b.0).0;
        let pid = self.tasks[&tid].pid;
        self.inside(m, pid, |_, m| {
            if let Some(x) = except::area_at(m, at.wrapping_add(EX))? {
                put_area(m, x, &high.unwrap_or(old))?
            }
            m.cpu.write(at, &all)?;
            Ok(st::SUCCESS)
        })
    }
}

pub fn front(m: &Machine) -> Option<Regs> {
    if m.cpu.regs.bits != 64 {
        return None;
    }
    let word = |at: u64| {
        let mut b = [0; 8];
        (m.cpu.peek(at, &mut b) == 8).then(|| u64::from_le_bytes(b))
    };
    let at = word(m.cpu.regs.r[pretend_core::cpu::reg::GSB as usize].wrapping_add(0x1488)).filter(|a| *a != 0)?;
    let mut b = vec![0; CONTEXT32];
    if m.cpu.peek(at.wrapping_add(4), &mut b) < CONTEXT32 {
        return None;
    }
    let mut r = m.cpu.regs.clone();
    r.r[..16].fill(0);
    r.bits = 32;
    load32(&mut r, &b, CONTROL | INTEGER);
    (r.pc != 0).then_some(r)
}

fn load32(r: &mut Regs, b: &[u8], flags: u32) {
    for (at, n) in INTS {
        r.r[n] = get(b, at) as u64
    }
    (r.r[5], r.pc, r.r[4]) = (get(b, 0xb4) as u64, get(b, 0xb8) as u64, get(b, 0xc4) as u64);
    r.set_eflags(get(b, 0xc0) as u64 & 0x21_0dd5 | 0x202);
    if flags & EXTENDED != 0 {
        let high = r.v[8..16].to_vec();
        set_legacy(r, &b[0xcc..0x2cc]);
        r.v[8..16].clone_from_slice(&high)
    } else if flags & FLOATS != 0 {
        set_fsave(r, &b[0x1c..0x8c])
    }
}
