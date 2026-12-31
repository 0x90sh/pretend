//! Memory accesses with an address space identifier (ASI). In V9 addresses are never translated
//! here, so primary, secondary and physical memory are the same; in V8 the ASI selects whose access
//! rights apply, see [`unit`].

use super::*;
use crate::arch::tables::{with_rights, without};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Space {
    Plain,
    NoFault,
    Twin,
    Block,
    Short(u8),
    Part(u8),
    Privileged,
    None,
}

pub fn space(asi: u8, kernel: bool) -> (Space, bool) {
    if asi < 0x80 && !kernel {
        return (Space::Privileged, false);
    }
    let what = match asi {
        0x04 | 0x0c | 0x10 | 0x11 | 0x18 | 0x19 | 0x14 | 0x15 | 0x1c | 0x1d => Space::Plain,
        0x22..=0x24 | 0x26 | 0x27 | 0x2a..=0x2c | 0x2e | 0x2f | 0x34 | 0x3c => Space::Twin,
        0x80 | 0x81 | 0x88 | 0x89 => Space::Plain,
        0x82 | 0x83 | 0x8a | 0x8b => Space::NoFault,
        0xe2 | 0xe3 | 0xea | 0xeb => Space::Twin,
        0x16 | 0x17 | 0x1e | 0x1f | 0x70 | 0x71 | 0x78 | 0x79 | 0xe0 | 0xe1 | 0xf0 | 0xf1 | 0xf8 | 0xf9 => Space::Block,
        0xc0 | 0xc1 | 0xc8 | 0xc9 => Space::Part(1),
        0xc2 | 0xc3 | 0xca | 0xcb => Space::Part(2),
        0xc4 | 0xc5 | 0xcc | 0xcd => Space::Part(4),
        0xd0 | 0xd1 | 0xd8 | 0xd9 => Space::Short(1),
        0xd2 | 0xd3 | 0xda | 0xdb => Space::Short(2),
        _ => Space::None,
    };
    (what, asi & 8 != 0)
}

fn size(op3: u32) -> (usize, bool) {
    match op3 {
        0x10 | 0x14 | 0x18 | 0x1f | 0x3c => (4, false),
        0x11 | 0x15 | 0x19 | 0x1d => (1, false),
        0x12 | 0x16 | 0x1a => (2, false),
        0x13 | 0x17 | 0x1b | 0x1e | 0x3e => (8, false),
        0x30 | 0x34 => (4, true),
        0x32 | 0x36 => (16, true),
        _ => (8, true),
    }
}

pub unsafe fn other(c: &mut Cpu, o: &Op) -> bool {
    let r = if state::v9(&c.regs) {
        let asi = if o.imm & 256 != 0 { c.regs.sys[state::ASI] as u8 } else { o.imm as u8 };
        let (at, space) = (reg!(c, o.a), space(asi, c.regs.mode & mode::KERNEL != 0));
        alternate(c, o, at, space, asi)
    } else {
        old(c, o)
    };
    state::fail(c, r)
}

unsafe fn old(c: &mut Cpu, o: &Op) -> Result<(), Fault> {
    let (asi, at, t) = (o.imm as u8, reg!(c, o.a), o.imm as u32 >> 24 & 31);
    if matches!(asi, 3 | 4 | 0x18 | 0x19) {
        if o.imm >> 18 & 1 != 0 {
            let v = reg!(c, rd_of(t));
            return unit::put(c, asi, at as u32, v);
        }
        let v = unit::get(c, asi, at as u32)?;
        reg!(c, wr(t)) = v;
        return Ok(());
    }
    let at = at | if asi >= 0x20 { (asi as u64 & 15) << 32 } else { 0 };
    c.outside.space = asi;
    with_rights(c, at);
    let r = alternate(c, o, at, (Space::Plain, false), asi);
    if !matches!(r, Err(Fault::Outside(_))) {
        without(c)
    }
    r
}

unsafe fn alternate(c: &mut Cpu, o: &Op, at: u64, (what, little): (Space, bool), asi: u8) -> Result<(), Fault> {
    let (op3, rd) = (o.imm as u32 >> 16 & 63, o.imm as u32 >> 24 & 31);
    let other = reg!(c, o.b);
    let both = matches!(op3, 0x1d | 0x1f | 0x3c | 0x3e);
    let store = op3 & 4 != 0 && !both;
    let (n, float) = size(op3);
    const WRONG: Fault = Fault::Trap(0x30);
    // the order in which errors are checked (UltraSPARC Architecture 2005, table 12-5)
    let pair = matches!(op3, 0x13 | 0x17);
    if pair && rd & 1 != 0 || what == Space::Block && op3 & 0x3b == 0x33 && rd & 15 > 1 {
        return Err(Fault::Invalid);
    }
    let whole = match what {
        Space::Twin if op3 == 0x13 => 16,
        Space::Block if op3 & 0x3b == 0x33 => 64,
        Space::Short(n) if op3 & 0x3b == 0x33 => n as u64,
        _ => n as u64,
    };
    if at & (whole - 1) != 0 {
        return Err(c.not_aligned(at, whole, if store || both { Access::Write } else { Access::Read }));
    }
    match what {
        Space::Privileged => return Err(Fault::Trap(0x37)),
        Space::None => return Err(WRONG),
        Space::Plain | Space::NoFault => {}
        Space::Twin if op3 == 0x13 => {
            let (a, b) = (get(c, at, 8, little)?, get(c, at + 8, 8, little)?);
            reg!(c, wr(rd)) = a;
            reg!(c, wr(rd | 1)) = b;
            return Ok(());
        }
        Space::Twin if store && !float => {}
        Space::Twin => return Err(WRONG),
        Space::Block => {
            if !matches!(op3, 0x33 | 0x37) || asi & 0xf0 == 0xe0 && !store {
                return Err(WRONG);
            }
            let d = double(rd);
            let mut b = [0; 64];
            if store {
                for i in 0..8 {
                    let v = c.regs.v[vr(d + i) as usize].0[0];
                    b[8 * i as usize..][..8].copy_from_slice(&if little { v.to_le_bytes() } else { v.to_be_bytes() })
                }
                return c.write(at, &b);
            }
            c.read(at, &mut b)?;
            for i in 0..8 {
                let v: [u8; 8] = b[8 * i as usize..][..8].try_into().unwrap();
                c.regs.v[vr(d + i) as usize].0[0] = if little { u64::from_le_bytes(v) } else { u64::from_be_bytes(v) }
            }
            return Ok(());
        }
        Space::Short(n) => {
            let d = vr(double(rd)) as usize;
            return match op3 {
                0x37 => put(c, at, n as usize, little, c.regs.v[d].0[0]),
                0x33 => {
                    c.regs.v[d].0[0] = get(c, at, n as usize, little)?;
                    Ok(())
                }
                _ => Err(WRONG),
            };
        }
        Space::Part(n) => {
            if op3 != 0x37 {
                return Err(WRONG);
            }
            let v = c.regs.v[vr(double(rd)) as usize].0[0];
            let v = if little { v.to_le_bytes() } else { v.to_be_bytes() };
            let count = 8 / n as u64;
            c.probe_write(at, 8)?;
            for i in 0..count {
                let bit = if little { i } else { count - 1 - i };
                if other >> bit & 1 != 0 {
                    c.write(at + i * n as u64, &v[(i * n as u64) as usize..][..n as usize])?
                }
            }
            return Ok(());
        }
    }
    if what == Space::NoFault && (store || both) {
        return Err(WRONG);
    }
    let quiet = what == Space::NoFault;
    let load = |c: &mut Cpu, at: u64, n: usize| match get(c, at, n, little) {
        Err(Fault::Page { .. }) if quiet => Ok(0),
        v => v,
    };
    let d = wr(rd);
    match op3 {
        0x13 | 0x17 => {
            if store {
                let (a, b) = (reg!(c, rd_of(rd)), reg!(c, gpr(rd as u8 | 1)));
                c.probe_write(at, 8)?;
                put(c, at, 4, little, a)?;
                return put(c, at + 4, 4, little, b);
            }
            let (a, b) = (load(c, at, 4)?, load(c, at + 4, 4)?);
            reg!(c, d) = a;
            reg!(c, wr(rd | 1)) = b
        }
        0x1d => {
            let v = get(c, at, 1, little)?;
            put(c, at, 1, little, 0xff)?;
            reg!(c, d) = v
        }
        0x1f => {
            let (v, new) = (get(c, at, 4, little)?, reg!(c, rd_of(rd)));
            put(c, at, 4, little, new)?;
            reg!(c, d) = v
        }
        0x3c | 0x3e => {
            let (v, new) = (get(c, at, n, little)?, reg!(c, rd_of(rd)));
            c.probe_write(at, n)?;
            if v == if n == 4 { other as u32 as u64 } else { other } {
                put(c, at, n, little, new)?
            }
            reg!(c, d) = v
        }
        0x30 => {
            let v = load(c, at, 4)?;
            let (d, s) = (vr(rd as u8 / 2) as usize, 32 * (!rd & 1));
            c.regs.v[d].0[0] = c.regs.v[d].0[0] & !(0xffff_ffff << s) | v << s
        }
        0x34 => {
            let v = c.regs.v[vr(rd as u8 / 2) as usize].0[0] >> (32 * (!rd & 1));
            put(c, at, 4, little, v)?
        }
        0x32 | 0x33 => {
            let k = double(rd);
            let v = load(c, at, 8)?;
            if op3 == 0x32 {
                let low = load(c, at + 8, 8)?;
                c.regs.v[vr(k | 1) as usize].0[0] = low
            }
            c.regs.v[vr(k) as usize].0[0] = v
        }
        0x36 | 0x37 => {
            let k = double(rd);
            c.probe_write(at, n)?;
            put(c, at, 8, little, c.regs.v[vr(k) as usize].0[0])?;
            if op3 == 0x36 {
                put(c, at + 8, 8, little, c.regs.v[vr(k | 1) as usize].0[0])?
            }
        }
        _ if store => {
            let v = reg!(c, rd_of(rd));
            put(c, at, n, little, v)?
        }
        _ => {
            let v = load(c, at, n)?;
            let v = match op3 {
                0x18 => v as i32 as i64 as u64,
                0x19 => v as i8 as i64 as u64,
                0x1a => v as i16 as i64 as u64,
                _ => v,
            };
            reg!(c, d) = if c.regs.bits == 32 { v as u32 as u64 } else { v }
        }
    }
    Ok(())
}
use super::rd as rd_of;

fn get(c: &mut Cpu, at: u64, n: usize, little: bool) -> Result<u64, Fault> {
    let v = c.read_n(at, n)?;
    Ok(if little { v } else { v.swap_bytes() >> (64 - 8 * n) })
}

fn put(c: &mut Cpu, at: u64, n: usize, little: bool, v: u64) -> Result<(), Fault> {
    c.write_n(at, if little { v } else { v.swap_bytes() >> (64 - 8 * n) }, n)
}
