//! Runs random bytes as code. Nothing may panic, and compiled code has to reach the same state as
//! the interpreter; `HOSTILE` sets the number of rounds, `SEED` the start.

use pretend_core::cpu::{reg, Cpu, Exit, Regs, V};
use pretend_core::jit::Jit;
use pretend_core::mem::{Mem, R, W, X};

const CODE: u64 = 0x40_0000;
const DATA: u64 = 0x50_0000;
const HIGH: u64 = 0xffff_e000;
const SIZE: u64 = 0x2000;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 20) % n
    }

    fn of<T: Copy>(&mut self, list: &[T]) -> T {
        list[self.below(list.len() as u64) as usize]
    }

    fn value(&mut self) -> u64 {
        let v = self.next();
        match self.below(12) {
            0 => v,
            1 => v & 0xff,
            2 => v as i8 as u64,
            3 => 1 << (v & 63),
            4 => self.of(&[0, 1, u64::MAX, 0x7fff_ffff, 0x8000_0000, 1 << 63]),
            5 => CODE + v % SIZE,
            6 => HIGH + v % SIZE,
            _ => DATA + v % SIZE,
        }
    }
}

fn insn(r: &mut Rng, wide: bool, out: &mut Vec<u8>) {
    if r.below(12) == 0 {
        out.extend([r.of(&[0x74, 0x75, 0x72, 0x7f, 0xe2, 0xeb]), r.below(60) as u8]);
        out.last_mut().map(|b| *b = b.wrapping_sub(30));
        return;
    }
    for _ in 0..r.of(&[0, 0, 0, 1, 1, 2, 4]) {
        out.push(r.of(&[0x66, 0x66, 0x67, 0xf2, 0xf3, 0x2e, 0x36, 0x64, 0x65, 0xf0]))
    }
    if r.below(3) == 0 {
        out.push(0x40 | r.below(16) as u8)
    }
    let any = r.next() as u8;
    match r.below(12) {
        0..=6 if wide => {
            let map = r.of(&[1, 1, 2, 2, 3, 5, 6]);
            // mostly without a mask or with one of all lanes
            let mask = r.of(&[0, 0, 1, 7, r.0 as u8 & 0x97]);
            let length = r.of(&[0x40, 0x40, 0x20, 0, 0x50, r.0 as u8 & 0x70]);
            out.extend([0x62, r.next() as u8 & 0xf0 | map, r.next() as u8 | 4, mask | length | 8, any])
        }
        0..=3 => out.push(any),
        4..=6 => out.extend([0x0f, any]),
        7 => out.extend([0x0f, 0x38, any]),
        8 => out.extend([0x0f, 0x3a, any]),
        9 => out.push(r.of(&[
            0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xf6, 0xf7, 0xfe, 0xff, 0xc0, 0xc1, 0xd3, 0x80, 0x83,
        ])),
        10 => out.extend([0xc5, r.next() as u8, any]),
        _ => out.extend([0xc4, r.next() as u8 & 0xe0 | r.of(&[1, 2, 3]), r.next() as u8, any]),
    }
    for i in 0..r.of(&[1, 1, 2, 3, 5, 6]) {
        out.push(if i > 1 && r.below(4) > 0 { 0 } else { r.next() as u8 })
    }
}

fn start(r: &mut Rng, wide: bool) -> Vec<u8> {
    let mut code = vec![];
    while code.len() < SIZE as usize {
        insn(r, wide, &mut code)
    }
    code.truncate(SIZE as usize);
    code
}

fn regs(r: &mut Rng, bits: u32) -> Regs {
    let mut g = Regs { bits, pc: CODE, mxcsr: 0x1f80 | (r.below(4) as u32) << 13, ..Regs::default() };
    for x in &mut g.r[..16] {
        *x = r.value();
        if bits == 32 {
            *x &= 0xffff_ffff
        }
    }
    for v in &mut g.v[..16] {
        v.0 = [0; 4].map(|_| r.value())
    }
    g.set_eflags(r.next() & 0xcd5 | 0x202);
    g
}

fn cpu(code: &[u8], data: &[u8], g: &Regs) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(CODE, SIZE, R | W | X);
    m.map_zero(DATA, SIZE, R | W);
    m.map_zero(HIGH, SIZE, R | W);
    let mut c = Cpu::new(m);
    c.poke(CODE, code);
    c.poke(DATA, data);
    c.regs = g.clone();
    c
}

fn state(c: &Cpu) -> (u64, Regs, Vec<u8>) {
    let mut all = vec![0; 3 * SIZE as usize];
    for (at, b) in [CODE, DATA, HIGH].iter().zip(all.chunks_mut(SIZE as usize)) {
        c.peek(*at, b);
    }
    (c.icount, c.regs.normal(), all)
}

#[test]
fn any_bytes_are_an_ordinary_program() {
    let env = |n: &str, or: u64| std::env::var(n).ok().and_then(|v| v.parse().ok()).unwrap_or(or);
    let (rounds, seed) = (env("HOSTILE", 60), env("SEED", 1));
    let (mut seen, mut done) = ([0u64; 4], 0);
    for round in 0..rounds {
        let mut r = Rng((seed << 32 | round) + 1);
        let bits = r.of(&[64, 64, 32]);
        let wide = round % 2 != 0;
        let code = start(&mut r, wide);
        let data: Vec<u8> = (0..SIZE / 8).flat_map(|_| r.value().to_le_bytes()).collect();
        let mut g = regs(&mut r, bits);
        for i in (0..reg::VECS).filter(|_| wide) {
            let v = [0; 2].map(|_| V([0; 4].map(|_| r.value())));
            g.set_zmm(i, v)
        }
        for k in (1..8).filter(|_| wide) {
            g.r[(reg::K0 + k) as usize] = r.next()
        }
        let mut all = [cpu(&code, &data, &g), cpu(&code, &data, &g)];
        all.iter_mut().for_each(|c| c.profile.avx512 = wide);
        all[1].code.jit = Some(Jit::new().unwrap());
        (all[1].code.hot, all[1].code.sync) = (0, true);
        let mut pc = CODE;
        for turn in 0..400 {
            let to = all[0].icount + 1 + r.below(200);
            let e = all.each_mut().map(|c| c.run(to));
            let [a, b] = [state(&all[0]), state(&all[1])];
            if e[0] != e[1] || a != b {
                let of = |i: usize, s: &(u64, Regs, Vec<u8>)| {
                    format!("{:?} count {} pc {:#x} flags {:#x} {:x?}", e[i], s.0, s.1.pc, s.1.eflags(), &s.1.r[..16])
                };
                let memory = a.2.iter().zip(&b.2).position(|(x, y)| x != y);
                let mut near = [0; 15];
                all[0].peek(pc, &mut near);
                panic!(
                    "round {round} turn {turn} in {bits} bit code from {pc:#x} {near:02x?}\ninterpreter {}\nfast path   {}\nmemory {memory:x?}, vectors {}, x87 {}, mxcsr {:x} {:x}",
                    of(0, &a), of(1, &b), a.1.v == b.1.v && a.1.high == b.1.high, a.1.x87 == b.1.x87, a.1.mxcsr, b.1.mxcsr
                )
            }
            seen[match e[0] {
                Exit::Limit => 0,
                Exit::Fault(_) => 1,
                Exit::Unknown => 2,
                _ => 3,
            }] += 1;
            if e[0] != Exit::Limit || r.below(8) == 0 {
                pc = CODE + r.below(SIZE - 16);
                let (i, v) = (r.below(16) as usize, r.value() & if bits == 32 { 0xffff_ffff } else { u64::MAX });
                for c in &mut all {
                    c.regs.pc = pc;
                    c.regs.r[i] = v;
                    c.regs.bits = bits;
                }
            }
        }
        done += all[0].icount
    }
    println!(
        "{done} instructions, stops: count {}, fault {}, unknown {}, other {}",
        seen[0], seen[1], seen[2], seen[3]
    );
    assert!(seen.iter().all(|n| *n > 0));
}

#[test]
fn any_bits_are_a_number_for_the_x87() {
    let exps = [0u16, 1, 0x3ffe, 0x3fff, 0x4000, 0x403d, 0x403e, 0x403f, 0x4040, 0x7ffe, 0x7fff];
    let bits = [0u64, 1, 1 << 62, 1 << 63, 3 << 62, 1 << 63 | 1, u64::MAX, u64::MAX >> 1, 0x8000_0000_0000_0800];
    let all: Vec<[u8; 10]> = exps
        .iter()
        .flat_map(|e| bits.iter().map(move |m| (*e, *m)))
        .map(|(e, m)| {
            let mut b = [0; 10];
            b[..8].copy_from_slice(&m.to_le_bytes());
            b[8..].copy_from_slice(&e.to_le_bytes());
            b
        })
        .collect();
    let mut r = Rng(7);
    let g = Regs { pc: CODE, ..Regs::default() };
    let mut c = cpu(&[], &[], &g);
    for op in 0xd8..=0xdfu8 {
        for form in 0xc0..=0xffu8 {
            let code = [0xdb, 0xe3, 0xd9, 0x6b, 0x20, 0xdb, 0x2b, 0xdb, 0x6b, 0x10, op, form, 0xdf, 0xe0];
            c.poke(CODE, &code);
            c.flush();
            for a in &all {
                for _ in 0..12 {
                    let (mut a, mut b) = (*a, r.of(&all));
                    a[9] |= r.next() as u8 & 0x80;
                    b[9] |= r.next() as u8 & 0x80;
                    c.poke(DATA, &a);
                    c.poke(DATA + 16, &b);
                    c.poke(DATA + 32, &(r.next() as u16 & 0x0f7f | 0x40).to_le_bytes());
                    c.regs = g.clone();
                    c.regs.r[3] = DATA;
                    let to = c.icount + 6 - r.below(2);
                    c.run(to);
                }
            }
        }
    }
}

#[test]
fn saving_the_state_at_the_last_addresses_is_a_fault() {
    let mut m = Mem::new();
    m.map_zero(CODE, 0x1000, R | X);
    let mut c = Cpu::new(m);
    c.poke(CODE, &[0x0f, 0xae, 0x03]);
    (c.regs.pc, c.regs.r[3]) = (CODE, !15);
    assert!(matches!(c.run(1), Exit::Fault(_)))
}

#[test]
fn a_rep_without_end_can_be_stopped() {
    use std::sync::atomic::Ordering::Relaxed;
    let far = 1u64 << 32;
    for code in [[0xf3, 0xac, 0xeb, 0xfe], [0xf3, 0xae, 0xeb, 0xfe]] {
        for fast in [false, true] {
            let mut m = Mem::new();
            m.map_zero(0x1_0000, 0x1000, R | X);
            m.map_zero(far, 1 << 45, R);
            let mut c = Cpu::new(m);
            if fast {
                c.code.jit = Some(pretend_core::jit::Jit::new().unwrap());
                (c.code.sync, c.code.hot) = (true, 0)
            }
            c.poke(0x1_0000, &code);
            let start = |c: &mut Cpu| {
                c.regs.pc = 0x1_0000;
                (c.regs.r[0], c.regs.r[1], c.regs.r[6], c.regs.r[7]) = (0, 1 << 45, far, far)
            };
            start(&mut c);
            assert_eq!((c.run(5), c.icount, (1 << 45) - c.regs.r[1]), (Exit::Limit, 5, 5 << 18), "{fast}");
            start(&mut c);
            let (ask, t) = (c.ask.clone(), std::time::Instant::now());
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                ask.store(true, Relaxed)
            });
            assert_eq!(c.run(u64::MAX), Exit::Asked, "{fast}");
            assert!(c.regs.pc == 0x1_0000 && t.elapsed().as_secs() < 5, "{:?}", t.elapsed())
        }
    }
}
