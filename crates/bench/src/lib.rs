//! The benchmark programs from `guest/guest.c`: register arithmetic, SHA-256, a sort and a small
//! bytecode interpreter.

use pretend_core::cpu::Cpu;
use pretend_core::mem::{Mem, R, W, X};

pub const CODE: u64 = 0x1000_0000;
pub const DATA: u64 = 0x2000_0000;
pub const DATA_LEN: u64 = 0x400_0000;
pub const STACK: u64 = 0x3000_0000;
pub const STOP: u64 = 0x7fff_0000;

const IMAGE: &[u8] = include_bytes!("../guest/guest.bin");
const SYMS: &str = include_str!("../guest/guest.sym");

pub const PROGRAMS: [(&str, u64); 4] = [("g_mix", 12_000_000), ("g_sha", 60_000), ("g_sort", 40), ("g_vm", 2_500_000)];

pub fn symbol(name: &str) -> u64 {
    let l = SYMS.lines().find(|l| l.ends_with(name)).expect("symbol");
    u64::from_str_radix(l.split(' ').next().unwrap(), 16).unwrap()
}

pub fn machine(name: &str, n: u64) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x10000, R | X);
    m.map_zero(DATA, DATA_LEN, R | W);
    m.map_zero(STACK, 0x10000, R | W);
    let mut c = Cpu::new(m);
    let sp = STACK + 0xf000 - 8;
    c.poke(CODE, IMAGE);
    c.poke(sp, &STOP.to_le_bytes());
    c.regs.r[4] = sp;
    c.regs.r[7] = n;
    c.regs.r[6] = DATA;
    c.regs.pc = symbol(name);
    c
}
