//! Signal frames of every processor but x86. The offsets are those of `sigcontext.h` and
//! `ucontext.h`.

use super::abi::slot;
use super::order::Order;
use super::signal::{Info, SA_RESTORER, SA_SIGINFO};
use super::{traps, Abi, Act, Linux};
use crate::machine::Machine;
use pretend_core::arch::{mips, Arch, Slot};
use pretend_core::Regs;

pub type Places = Vec<(usize, usize, Slot)>;

#[derive(Default)]
pub struct Frame {
    pub size: usize,
    pub gap: u64,
    pub info: usize,
    pub context: usize,
    pub stack: usize,
    pub mask: usize,
    pub fault: Option<usize>,
    pub regs: Places,
    pub plain: usize,
    pub fixed: Vec<(usize, usize, u64)>,
    pub loose: Vec<(usize, usize, u64)>,
    pub links: Vec<(usize, usize)>,
    pub args: Vec<Slot>,
    pub callee: Option<Slot>,
    pub used: usize,
    pub chain: bool,
}

fn row(r: &Regs, to: &mut Places, at: usize, w: usize, names: impl IntoIterator<Item = String>) -> usize {
    let mut at = at;
    for n in names {
        to.push((at, w, slot(r, &n)));
        at += w
    }
    at
}

fn many(name: &str, n: std::ops::Range<u32>) -> Vec<String> {
    n.map(|i| format!("{name}{i}")).collect()
}

fn list(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

fn slots(r: &Regs, names: &[&str]) -> Vec<Slot> {
    names.iter().map(|n| slot(r, n)).collect()
}

pub fn of(r: &Regs) -> Option<Frame> {
    Some(match (r.arch, r.bits) {
        (Arch::Arm64, _) => arm64(r),
        (Arch::Riscv, 64) => riscv64(r),
        (Arch::Arm, _) => arm(r),
        (Arch::Mips, 32) => mips32(r),
        (Arch::Mips, _) => mips64(r),
        (Arch::Ppc, 32) => ppc32(r),
        (Arch::Ppc, _) => ppc64(r),
        (Arch::S390x, _) => s390x(r),
        _ => return None,
    })
}

fn arm64(r: &Regs) -> Frame {
    let mut v = vec![];
    let at = row(r, &mut v, 312, 8, many("x", 0..31));
    row(r, &mut v, at, 8, list(&["sp", "pc", "nzcv"]));
    row(r, &mut v, 608, 16, many("v", 0..32));
    row(r, &mut v, 600, 4, list(&["fpsr", "fpcr"]));
    Frame {
        plain: 34,
        size: 4688,
        context: 128,
        stack: 144,
        mask: 168,
        fault: Some(304),
        regs: v,
        fixed: vec![(592, 4, 0x4650_8001), (596, 4, 528)],
        args: slots(r, &["x0", "x1", "x2"]),
        ..Default::default()
    }
}

fn riscv64(r: &Regs) -> Frame {
    let mut v = vec![];
    row(r, &mut v, 304, 8, std::iter::once("pc".to_string()).chain(many("x", 1..32)));
    let at = row(r, &mut v, 560, 8, many("f", 0..32));
    row(r, &mut v, at, 4, list(&["fcsr"]));
    Frame {
        plain: 32,
        size: 1088,
        context: 128,
        stack: 144,
        mask: 168,
        regs: v,
        args: slots(r, &["a0", "a1", "a2"]),
        ..Default::default()
    }
}

fn arm(r: &Regs) -> Frame {
    let mut v = vec![];
    let at = row(r, &mut v, 160, 4, many("r", 0..13));
    row(r, &mut v, at, 4, list(&["sp", "lr", "pc", "cpsr"]));
    let at = row(r, &mut v, 368, 8, many("d", 0..32));
    row(r, &mut v, at, 4, list(&["fpscr"]));
    Frame {
        plain: 17,
        size: 880,
        context: 128,
        stack: 136,
        mask: 232,
        fault: Some(228),
        regs: v,
        fixed: vec![(360, 4, 0x5646_5001), (364, 4, 288)],
        args: slots(r, &["r0", "r1", "r2"]),
        ..Default::default()
    }
}

/// Floating point registers in 32 slots of 8 bytes. When they are 32 bits wide, two share every
/// other slot.
fn mips_fp(r: &Regs, v: &mut Places, at: usize) {
    let wide = r.mode & mips::own::FR != 0;
    for i in 0..32 {
        let s = slot(r, &format!("f{i}"));
        v.push(if wide { (at + 8 * i, 8, s) } else { (at + 16 * (i / 2) + 4 * (i % 2 ^ r.big() as usize), 4, s) })
    }
}

fn mips32(r: &Regs) -> Frame {
    let c = 152;
    let mut v = vec![(c + 32, 8, Slot::Pc)];
    row(r, &mut v, c + 40, 8, many("", 0..32));
    row(r, &mut v, c + 576, 8, list(&["hi", "lo"]));
    mips_fp(r, &mut v, c + 296);
    v.push((c + 556, 4, slot(r, "fcsr")));
    Frame {
        plain: 35,
        size: c + 632,
        gap: 32,
        info: 24,
        context: c,
        stack: c + 8,
        mask: c + 616,
        regs: v,
        loose: vec![(c + 564, 4, 1)],
        args: slots(r, &["a0", "a1", "a2"]),
        callee: Some(slot(r, "t9")),
        ..Default::default()
    }
}

fn mips64(r: &Regs) -> Frame {
    let c = 152;
    let mut v = vec![];
    row(r, &mut v, c + 40, 8, many("", 0..32));
    v.extend([(c + 552, 8, slot(r, "hi")), (c + 584, 8, slot(r, "lo")), (c + 616, 8, Slot::Pc)]);
    mips_fp(r, &mut v, c + 296);
    v.push((c + 624, 4, slot(r, "fcsr")));
    Frame {
        plain: 35,
        size: c + 656,
        gap: 32,
        info: 24,
        context: c,
        stack: c + 16,
        mask: c + 640,
        regs: v,
        loose: vec![(c + 628, 4, 1)],
        args: slots(r, &["a0", "a1", "a2"]),
        callee: Some(slot(r, "t9")),
        ..Default::default()
    }
}

const PPC: [&str; 4] = ["ctr", "lr", "xer", "cr"];
fn ppc32(r: &Regs) -> Frame {
    // 80 bytes for the handler, `siginfo`, then the context with its registers at 192
    let (c, g) = (208, 208 + 192);
    let mut v = vec![];
    row(r, &mut v, g, 4, many("r", 0..32));
    v.push((g + 128, 4, Slot::Pc));
    row(r, &mut v, g + 140, 4, list(&PPC));
    let at = row(r, &mut v, g + 192, 8, many("f", 0..32));
    row(r, &mut v, at, 8, list(&["fpscr"]));
    let at = row(r, &mut v, g + 464, 16, many("v", 0..32));
    row(r, &mut v, at, 16, list(&["vscr"]));
    row(r, &mut v, at + 16, 4, list(&["vrsave"]));
    Frame {
        plain: 37,
        size: c + 1184 + 224,
        info: 80,
        context: c,
        stack: c + 8,
        mask: c + 52,
        fault: Some(g + 164),
        regs: v,
        loose: vec![(g + 132, 4, 0x200_f032)],
        links: vec![(c + 48, g)],
        args: slots(r, &["r3", "r4", "r5"]),
        chain: true,
        ..Default::default()
    }
}

fn ppc64(r: &Regs) -> Frame {
    // 128 bytes for the handler, then the context, its registers and the vector registers
    let (c, g) = (128, 128 + 232);
    let vectors = c + 896;
    let mut v = vec![];
    row(r, &mut v, g, 8, many("r", 0..32));
    v.push((g + 256, 8, Slot::Pc));
    row(r, &mut v, g + 280, 8, list(&PPC));
    let at = row(r, &mut v, g + 384, 8, many("f", 0..32));
    row(r, &mut v, at, 8, list(&["fpscr"]));
    let at = row(r, &mut v, vectors, 16, many("v", 0..32));
    row(r, &mut v, at, 16, list(&["vscr"]));
    row(r, &mut v, at + 16, 4, list(&["vrsave"]));
    for i in 0..32 {
        if let Slot::V(n, from, 8) = slot(r, &format!("f{i}")) {
            v.push((vectors + 544 + 8 * i, 8, Slot::V(n, from - 8, 8)))
        }
    }
    let msr = if r.big() { 0x8000_0000_0280_f032 } else { 0x8000_0000_0280_f033 };
    Frame {
        plain: 37,
        size: c + 4096,
        info: c + 3456,
        context: c,
        stack: c + 16,
        mask: c + 40,
        fault: Some(g + 328),
        regs: v,
        loose: vec![(g + 264, 8, msr)],
        links: vec![(c + 880, vectors), (c + 224, g), (c + 3440, c + 3456), (c + 3448, c)],
        callee: Some(slot(r, "r12")),
        args: slots(r, &["r3", "r4", "r5"]),
        used: 128,
        chain: true,
        ..Default::default()
    }
}

fn s390x(r: &Regs) -> Frame {
    // 160 bytes for the handler, `siginfo` after 8 more, then the context
    let c = 296;
    let mut v = vec![(c + 40, 8, slot(r, "pswm")), (c + 48, 8, Slot::Pc)];
    let at = row(r, &mut v, c + 56, 8, many("r", 0..16));
    row(r, &mut v, at, 4, many("a", 0..16));
    row(r, &mut v, c + 248, 4, list(&["fpc"]));
    row(r, &mut v, c + 256, 8, many("f", 0..16));
    let low: Vec<String> = (0..16).map(|i| format!("f{i}_hi")).collect();
    let at = row(r, &mut v, c + 512, 8, low);
    row(r, &mut v, at, 16, many("v", 16..32));
    Frame {
        plain: 34,
        size: c + 1024,
        info: 168,
        context: c,
        stack: c + 16,
        mask: c + 384,
        regs: v,
        loose: vec![(c, 8, 2)],
        args: slots(r, &["r2", "r3", "r4"]),
        chain: true,
        ..Default::default()
    }
}

impl Linux {
    pub(super) fn frame_of(&mut self, m: &mut Machine, info: &Info, act: &Act, abi: &Abi) -> Result<(), u64> {
        traps::settle(m, info);
        let f = abi.frame(&m.cpu.regs).expect("only x86 has none");
        let o = Order::here(m);
        let top = self.frame_top(m, act, f.gap, f.size as u64)?;
        let short = abi.short_frames() && act.flags & SA_SIGINFO == 0;
        let from = if short { f.context } else { 0 };
        let at = top.wrapping_sub((f.size - from) as u64) & !15;
        let t = self.task(m);
        let mask = t.old_mask.take().unwrap_or(t.mask);
        let t = t.clone();

        let w = abi.bits as usize / 8;
        let sp = m.cpu.regs.sp();
        let on = t.alt.2 > 0 && sp > t.alt.0 && sp - t.alt.0 <= t.alt.2;
        let mut b = vec![0u8; f.size];
        let mut put = |at: usize, n: usize, v: u128| b[at..at + n].copy_from_slice(&o.cut(v, n));
        let [base, flags, size] = abi.alt_at(w);
        put(f.stack + base, w, t.alt.0 as u128);
        put(f.stack + flags, 4, if t.alt.2 == 0 { 2 } else { on as u128 } | t.alt.1 as u128);
        put(f.stack + size, w, t.alt.2 as u128);
        for (at, n, s) in &f.regs {
            put(*at, *n, whole(&m.cpu.regs, *s))
        }
        for (at, n, v) in f.fixed.iter().chain(&f.loose) {
            put(*at, *n, *v as u128)
        }
        for (place, to) in &f.links {
            put(*place, w, (at + *to as u64) as u128)
        }
        if let Some(at) = f.fault {
            put(at, w, t.trap[2] as u128);
            if abi.arch == Arch::Ppc {
                put(at - w, w, t.trap[0] as u128)
            }
        }
        if f.chain {
            put(0, w, sp as u128)
        }
        let set = abi.mask_bytes(mask);
        b[f.mask..f.mask + set.len()].copy_from_slice(&set);
        let i = info.bytes(abi);
        b[f.info..f.info + i.len()].copy_from_slice(&i);
        m.cpu.write(at, &b[from..]).map_err(|_| at)?;

        self.entered(m, info, act);
        let own = self.proc(m).descriptors;
        let r = &mut m.cpu.regs;
        for (s, v) in f.args.iter().zip([abi.sig_out(info.sig) as u64, at + f.info as u64, at + f.context as u64]) {
            r.write_slot(*s, v as u128);
            if short {
                break;
            }
        }
        let back = if abi.restores() && act.flags & SA_RESTORER != 0 { act.restorer } else { abi.back_at(short) };
        let (sp, link) = (r.sp_reg(), r.link().expect("only x86 and 68k have none"));
        (r.r[sp], r.r[link as usize]) = (at, back);
        let mut to = act.handler;
        if own {
            to = abi.descriptor(m, to).ok_or(to)?
        }
        let r = &mut m.cpu.regs;
        if let Some(s) = f.callee {
            r.write_slot(s, to as u128)
        }
        r.write_slot(Slot::Pc, to as u128);
        Ok(())
    }

    pub(super) fn back_of(&mut self, m: &mut Machine, abi: &Abi, rt: bool) -> Option<()> {
        let f = abi.frame(&m.cpu.regs)?;
        let o = Order::here(m);
        let from = if rt || !abi.short_frames() { f.used } else { f.context };
        let mut b = vec![0u8; from];
        let sp = m.cpu.regs.sp();
        b.extend(m.cpu.read_vec(sp, f.size - from).ok()?);
        let get = |at: usize, n: usize| o.num(&b[at..at + n]);
        if f.fixed.iter().any(|(at, n, v)| get(*at, *n) != *v as u128) {
            return None;
        }
        for (at, n, s) in &f.regs {
            let v = get(*at, *n);
            let v = if narrow(&m.cpu.regs, *s) { v as u32 as u128 } else { v };
            m.cpu.regs.write_slot(*s, v)
        }
        let w = abi.bits as usize / 8;
        let [base, flags, size] = abi.alt_at(w);
        let t = self.task(m);
        t.mask = abi.mask_from(&b[f.mask..]) & !(1 << 8 | 1 << 18);
        let state = get(f.stack + flags, 4) as u32;
        t.alt = if state & 2 != 0 {
            (0, 0, 0)
        } else {
            (get(f.stack + base, w) as u64, state & 1 << 31, get(f.stack + size, w) as u64)
        };
        Some(())
    }
}

fn narrow(r: &Regs, s: Slot) -> bool {
    r.bits == 32 && matches!(s, Slot::R(..))
}

fn whole(r: &Regs, s: Slot) -> u128 {
    let v = r.read_slot(s);
    if narrow(r, s) {
        v as u32 as u128
    } else {
        v
    }
}

#[cfg(test)]
mod tests {
    use super::super::abi::ALL;

    #[test]
    fn frames_have_room() {
        for a in ALL.iter().filter(|a| !a.is_x86()) {
            let r = a.start(&a.kind(), 0x1000);
            let f = a.frame(&r).unwrap();
            let w = a.bits as usize / 8;
            let mut all: Vec<_> =
                f.regs.iter().map(|x| (x.0, x.1)).chain(f.fixed.iter().chain(&f.loose).map(|x| (x.0, x.1))).collect();
            all.extend(f.links.iter().map(|x| (x.0, w)));
            all.extend(f.fault.map(|x| (x, w)));
            all.extend([(f.info, 128), (f.mask, a.mask_bytes(0).len()), (f.stack, 3 * w)]);
            all.sort();
            for w in all.windows(2) {
                assert!(w[0].0 + w[0].1 <= w[1].0, "{}: {w:?}", a.machine)
            }
            assert!(all.iter().all(|x| x.0 + x.1 <= f.size), "{}", a.machine)
        }
    }
}
