//! Runs single cases of any architecture for `tests/other/judge.py`. CASES has one line of
//! parameters, `len` bytes of data, and per case 32 bytes of code, the number of instructions (u64)
//! and 16 bytes for every register.

use pretend_core::arch::{Arch, Slot};
use pretend_core::cpu::{Access, Cpu, Exit, Fault};
use pretend_core::mem::{Mem, R, W, X};
use std::io::Write;

pub fn main(from: &str, to: &str) {
    let all = std::fs::read(from).expect("the file with the cases");
    let end = all.iter().position(|b| *b == b'\n').expect("a first line");
    let head = std::str::from_utf8(&all[..end]).unwrap();
    let get = |k: &str| {
        head.split(' ').find_map(|p| p.strip_prefix(k)?.strip_prefix('=')).unwrap_or_else(|| panic!("{k} is missing"))
    };
    let num = |k: &str| {
        let v = get(k);
        v.strip_prefix("0x").map_or_else(|| v.parse().unwrap(), |h| u64::from_str_radix(h, 16).unwrap())
    };
    let (arch, bits) = Arch::by_name(get("arch")).expect("a family that exists");
    let f = arch.names().unwrap();
    let slots: Vec<Slot> =
        get("regs").split(',').map(|n| f.slot(n).unwrap_or_else(|| panic!("no register {n}"))).collect();
    let (code, data, len) = (num("code"), num("data"), num("len") as usize);
    let (base, cases) = all[end + 1..].split_at(len);
    let mut m = Mem::new();
    m.map_zero(code, 0x4000, R | X);
    m.map_zero(data, len as u64, R | W);
    let mut c = Cpu::new(m);
    c.profile.feat = num("feat");
    if num("jit") != 0 {
        c.code.jit = pretend_core::jit::Jit::new().ok();
        c.code.hot = 0;
        assert!(c.code.jit.is_some(), "no compiler");
    }
    assert_eq!(c.poke(data, base), len);
    let one = 40 + 16 * slots.len();
    let mut out = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(to).unwrap());
    let mut now = base.to_vec();
    let mut start = pretend_core::cpu::Regs { arch, bits, mode: num("mode") as u16, ..Default::default() };
    (f.reset)(&mut start);
    for case in cases.chunks_exact(one) {
        c.poke(code, &case[..32]);
        c.pass = true;
        let set = |c: &mut Cpu| {
            c.regs = start.clone();
            let at = code
                | if matches!(slots[0], Slot::Pc) {
                    u64::from_le_bytes(case[40..48].try_into().unwrap()) & 1
                } else {
                    0
                };
            if arch == Arch::Arm {
                (f.enter)(&mut c.regs, at)
            }
            for (s, v) in slots.iter().zip(case[40..].chunks_exact(16)) {
                c.regs.write_slot(*s, u128::from_le_bytes(v.try_into().unwrap()))
            }
            if arch == Arch::X86 {
                pretend_core::x86sys::settle(&mut c.regs)
            }
            if arch != Arch::Arm {
                (f.enter)(&mut c.regs, at)
            }
        };
        set(&mut c);
        let mut n = u64::from_le_bytes(case[32..40].try_into().unwrap());
        if arch == Arch::Arm && c.regs.pc & 1 == 1 {
            n = thumb_steps(&mut c, n);
            c.poke(data, base);
            set(&mut c)
        }
        let until = c.icount + n;
        let mut e = c.run(until);
        while let Exit::Fault(Fault::Outside(
            w @ (pretend_core::outside::Wish::In { .. } | pretend_core::outside::Wish::Out { .. }),
        )) = e
        {
            e = c.finish(w, |_, _| Some(0));
            if e == Exit::Limit && c.icount < until {
                e = c.run(until)
            }
        }
        let (kind, no, at) = match e {
            Exit::Limit => (0, 0, 0),
            Exit::Syscall => (1, 0, 0),
            Exit::Int(n) => (2, n as u32, 0),
            Exit::Halt => (3, 0, 0),
            Exit::Fault(Fault::Invalid) => (4, 0, 0),
            Exit::Fault(Fault::Protection) => (5, 0, 0),
            Exit::Fault(Fault::Divide) => (6, 0, 0),
            Exit::Fault(Fault::Overflow) => (7, 0, 0),
            Exit::Fault(Fault::Align) => (8, 0, 0),
            Exit::Fault(Fault::Trap(n)) if n as u16 == 13 && arch == Arch::X86 => (5, 0, 0),
            Exit::Fault(Fault::Trap(n)) if arch == Arch::X86 => (9, n & 0xffff, 0),
            Exit::Fault(Fault::Trap(n)) => (9, n, 0),
            Exit::Fault(Fault::Page { at, access, .. }) => {
                (10 + matches!(access, Access::Write) as u32 + 2 * matches!(access, Access::Run) as u32, 0, at)
            }
            Exit::Unknown => (13, 0, 0),
            _ => (14, 0, 0),
        };
        out.write_all(&u32::to_le_bytes(kind)).unwrap();
        out.write_all(&no.to_le_bytes()).unwrap();
        out.write_all(&at.to_le_bytes()).unwrap();
        slots.iter().for_each(|s| out.write_all(&c.regs.read_slot(*s).to_le_bytes()).unwrap());
        if c.paged() {
            c.regs.mode &= !pretend_core::arch::mode::PAGED;
            c.flush()
        }
        c.peek(data, &mut now);
        let diff: Vec<u32> = if now == base {
            vec![]
        } else {
            (0..len).filter(|i| now[*i] != base[*i]).map(|i| i as u32 | (now[i] as u32) << 24).collect()
        };
        out.write_all(&(diff.len() as u32).to_le_bytes()).unwrap();
        diff.iter().take(256).for_each(|d| out.write_all(&d.to_le_bytes()).unwrap());
        if !diff.is_empty() {
            c.poke(data, base);
        }
    }
    out.flush().unwrap()
}

/// Unicorn never stops inside an IT block and does not count the instructions skipped there, so its
/// count is converted.
fn thumb_steps(c: &mut Cpu, want: u64) -> u64 {
    let f = c.regs.arch.family().unwrap();
    let (mut all, mut done) = (0, 0);
    loop {
        let v = (f.flags)(&c.regs);
        let it = v >> 8 & 0xfc | v >> 25 & 3;
        let (n, z, cy, o) = (v >> 31 & 1, v >> 30 & 1 == 1, v >> 29 & 1 == 1, v >> 28 & 1);
        let holds = [z, cy, n == 1, o == 1, cy && !z, n == o, n == o && !z, true][it as usize >> 5]
            != (it >> 4 & 1 == 1 && it >> 5 != 7);
        if it & 15 == 0 && done >= want {
            return all;
        }
        done += (it & 15 == 0 || holds) as u64;
        all += 1;
        let at = c.regs.pc;
        if !matches!(c.run(c.icount + 1), Exit::Limit) || c.regs.pc.wrapping_sub(at) > 4 && done >= want {
            return all;
        }
    }
}

pub fn elf(args: &[String]) {
    let file = std::fs::read(&args[0]).expect("the program");
    let (arch, bits) = Arch::by_name(&args[1]).expect("a family that exists");
    let f = arch.names().unwrap();
    let opt = |k: &str, d: u64| {
        args[2..].iter().find_map(|a| a.strip_prefix(k)?.strip_prefix('=')).map_or(d, |v| {
            v.strip_prefix("0x").map_or_else(|| v.parse().unwrap(), |h| u64::from_str_radix(h, 16).unwrap())
        })
    };
    let (wide, big) = (file[4] == 2, file[5] == 2);
    let n = |at: usize, len: usize| {
        let b = &file[at..at + len];
        if big {
            b.iter().fold(0u64, |v, b| v << 8 | *b as u64)
        } else {
            b.iter().rev().fold(0u64, |v, b| v << 8 | *b as u64)
        }
    };
    let (entry, at, size, count) =
        if wide { (n(24, 8), n(32, 8), n(54, 2), n(56, 2)) } else { (n(24, 4), n(28, 4), n(42, 2), n(44, 2)) };
    let mut m = Mem::new();
    const OUT: u64 = 0x300_0000;
    const STACK: u64 = 0x7f00_0000;
    m.map_zero(OUT, 0x10000, R | W);
    m.map_zero(STACK, 0x10_0000, R | W);
    let mut c = Cpu::new(m);
    for i in 0..count {
        let p = (at + i * size) as usize;
        if n(p, 4) != 1 {
            continue;
        }
        let (off, to, len, mem) = if wide {
            (n(p + 8, 8), n(p + 16, 8), n(p + 32, 8), n(p + 40, 8))
        } else {
            (n(p + 4, 4), n(p + 8, 4), n(p + 16, 4), n(p + 20, 4))
        };
        let from = to & !4095;
        c.map(from, (to + mem + 4095 & !4095) - from, R | W | X, pretend_core::mem::Back::Zero, 0, 0, from);
        c.poke(to, &file[off as usize..(off + len) as usize]);
    }
    c.regs = pretend_core::cpu::Regs { arch, bits, mode: opt("mode", big as u64) as u16, ..Default::default() };
    (f.reset)(&mut c.regs);
    c.regs.r[f.sp as usize] = opt("sp", STACK + 0xf_0000);
    (f.enter)(&mut c.regs, entry);
    for n in args[2..].iter().filter_map(|a| a.strip_suffix("=entry")) {
        c.regs.write_slot(f.slot(n).unwrap_or_else(|| panic!("no register {n}")), entry as u128)
    }
    c.profile.feat = opt("feat", 0);
    if opt("jit", 0) != 0 {
        c.code.jit = pretend_core::jit::Jit::new().ok();
        c.code.hot = 0;
    }
    let trace = opt("trace", 0);
    for _ in 0..trace {
        let e = c.run(c.icount + 1);
        let regs: Vec<String> = f
            .regs
            .iter()
            .map(|(n, s)| (n, c.regs.read_slot(*s)))
            .filter(|x| x.1 != 0)
            .map(|(n, v)| format!("{n}={v:x}"))
            .collect();
        eprintln!("{} {}", c.icount, regs.join(" "));
        if e != Exit::Limit {
            break;
        }
    }
    let t = std::time::Instant::now();
    let e = c.run(c.icount + opt("most", 2_000_000_000));
    let mut text = vec![0; 0x10000];
    c.peek(OUT, &mut text);
    let len = text.iter().position(|b| *b == 0).unwrap_or(0);
    print!("{}", String::from_utf8_lossy(&text[..len]));
    let mut code = [0; 8];
    c.peek(arch.code_at(c.regs.pc), &mut code);
    eprintln!(
        "ended with {e:?} at {:#x} ({:02x?}) after {} instructions, {:.0} million per second",
        c.regs.pc,
        code,
        c.icount,
        c.icount as f64 / t.elapsed().as_secs_f64() / 1e6
    );
}
