//! Runs one instruction on known values, in a processor of its own for every thread.

use super::native::ty_of;
use super::number;
use iced_x86::{Instruction, Register};
use pretend_core::cpu::{mask, reg, ALL};
use pretend_core::mem::{R, W, X};
use pretend_core::{Cpu, Exit, Mem, Regs};
use pretend_ssa::{Place, Spot, Ty};
use std::cell::RefCell;

const CODE: u64 = 0x1000;

thread_local! {
    static CPU: RefCell<Option<Box<Cpu>>> = const { RefCell::new(None) };
}

/// Where the engine keeps a vector register.
pub fn slot(n: usize) -> usize {
    if n < 16 {
        n
    } else {
        n - 16 + reg::V16 as usize
    }
}

fn set_reg(r: &mut Regs, to: Register, v: &[u8; 64]) {
    let low = u64::from_le_bytes(v[..8].try_into().unwrap());
    if !to.is_gpr() {
        let (n, slot) = (ty_of(to).bytes() as usize, slot(to.number()));
        let mut all = r.zmm(slot);
        for (half, v) in all.iter_mut().zip(v[..n].chunks(32)) {
            half.bytes_mut()[..v.len()].copy_from_slice(v)
        }
        return r.set_zmm(slot, all);
    }
    let high = matches!(to, Register::AH | Register::BH | Register::CH | Register::DH) as u32 * 8;
    let m = mask(to.size() as u8) << high;
    let all = &mut r.r[number(to) as usize];
    *all = *all & !m | low << high & m
}

fn get_reg(r: &Regs, from: Register) -> [u8; 64] {
    if !from.is_gpr() {
        let mut v = [0; 64];
        let n = ty_of(from).bytes() as usize;
        for (v, half) in v[..n].chunks_mut(32).zip(r.zmm(slot(from.number()))) {
            v.copy_from_slice(&half.bytes()[..v.len()])
        }
        return v;
    }
    let high = matches!(from, Register::AH | Register::BH | Register::CH | Register::DH) as u32 * 8;
    low(r.r[number(from) as usize] >> high & mask(from.size() as u8))
}

fn low(v: u64) -> [u8; 64] {
    let mut b = [0; 64];
    b[..8].copy_from_slice(&v.to_le_bytes());
    b
}

/// Puts a value where a native instruction takes it from. Addresses are left out.
pub fn give(r: &mut Regs, i: &Instruction, at: Place, v: &[u8; 64]) {
    match at {
        Place::Operand(n) => set_reg(r, i.op_register(n as u32), v),
        Place::Fixed(Spot::Reg(n)) => r.r[n as usize & 15] = u64::from_le_bytes(v[..8].try_into().unwrap()),
        Place::Fixed(Spot::Vec(n)) => {
            // the type of the value is not known here, and what is above it is zero
            set_reg(r, Register::ZMM0 + n as u32, v)
        }
        Place::Fixed(Spot::Flags) => r.set_arith(u64::from_le_bytes(v[..8].try_into().unwrap()) & ALL),
        Place::Fixed(Spot::St(n)) => {
            let n = r.x87.top.wrapping_add(n) & 7;
            r.x87.used |= 1 << n;
            let to = &mut r.x87.st[n as usize];
            (to.m, to.se) = (u64::from_le_bytes(v[..8].try_into().unwrap()), u16::from_le_bytes([v[8], v[9]]))
        }
        Place::Fixed(Spot::Control) => r.x87.cw = u16::from_le_bytes([v[0], v[1]]),
        Place::Fixed(Spot::Mask(k)) => r.r[(reg::K0 + k) as usize] = u64::from_le_bytes(v[..8].try_into().unwrap()),
        Place::Fixed(Spot::Mxcsr) => r.mxcsr = u32::from_le_bytes(v[..4].try_into().unwrap()),
        _ => {}
    }
}

pub fn take(r: &Regs, i: &Instruction, at: Place, ty: Ty) -> [u8; 64] {
    match at {
        Place::Operand(n) => get_reg(r, i.op_register(n as u32)),
        Place::Fixed(Spot::Reg(n)) => low(r.r[n as usize & 15] & mask(ty.bytes() as u8)),
        Place::Fixed(Spot::Vec(n)) => {
            let first = match ty {
                Ty::V512 => Register::ZMM0,
                Ty::V256 => Register::YMM0,
                _ => Register::XMM0,
            };
            get_reg(r, first + n as u32)
        }
        Place::Fixed(Spot::Flags) => low(r.arith()),
        Place::Fixed(Spot::St(n)) => {
            let from = &r.x87.st[(r.x87.top.wrapping_add(n) & 7) as usize];
            let mut v = low(from.m);
            v[8..10].copy_from_slice(&from.se.to_le_bytes());
            v
        }
        Place::Fixed(Spot::Status) => low(r.x87.status() as u64),
        Place::Fixed(Spot::Control) => low(r.x87.cw as u64),
        Place::Fixed(Spot::Mask(k)) => low(r.r[(reg::K0 + k) as usize]),
        Place::Fixed(Spot::Mxcsr) => low(r.mxcsr as u64),
        _ => [0; 64],
    }
}

/// The results of an instruction that uses no memory. Nothing if it faults.
pub fn alone(
    bits: u32,
    i: &Instruction,
    code: &[u8],
    ins: &[(Place, [u8; 64])],
    outs: &[(Place, Ty)],
) -> Option<Vec<[u8; 64]>> {
    CPU.with_borrow_mut(|c| {
        let c = c.get_or_insert_with(|| {
            let mut m = Mem::new();
            m.map_zero(CODE, 0x1000, R | W | X);
            let mut c = Cpu::new(m);
            c.profile.avx512 = true;
            c
        });
        c.poke(CODE, code);
        c.regs = Regs { bits, pc: CODE, ..Regs::default() };
        ins.iter().for_each(|(at, v)| give(&mut c.regs, i, *at, v));
        if c.run(c.icount + 1) != Exit::Limit || c.regs.pc != CODE + code.len() as u64 {
            return None;
        }
        Some(outs.iter().map(|(at, ty)| take(&c.regs, i, *at, *ty)).collect())
    })
}
