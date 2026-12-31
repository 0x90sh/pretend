use crate::arch::uses;
use crate::cpu::*;
use crate::ir::*;
use crate::lift::{str as which, ONLY_CHECK};
use crate::mem::Why;

macro_rules! reg {
    ($c:expr, $i:expr) => {
        $c.regs.r[$i as usize]
    };
}

type Res = Result<(), Fault>;

pub unsafe fn help(c: &mut Cpu, o: &Op) -> bool {
    if c.asks.is_some() {
        c.asked_insn(o)
    }
    let r = match o.help() {
        Help::Div => div(c, o),
        Help::Str => string(c, o),
        Help::Cpuid => cpuid(c),
        Help::Pause => {
            c.takes(136, 7);
            Ok(())
        }
        Help::Rdtsc | Help::Rdtscp => {
            let t = c.time_stamp();
            c.takes(if o.help() == Help::Rdtscp { 32 } else { 15 }, 7);
            reg!(c, reg::RAX) = t as u32 as u64;
            reg!(c, reg::RDX) = t >> 32;
            if o.help() == Help::Rdtscp {
                reg!(c, reg::RCX) = c.profile.tsc_aux as u64
            }
            Ok(())
        }
        Help::Rdrand | Help::Rdseed => {
            reg!(c, o.d) = c.random() & mask(o.sz);
            Ok(())
        }
        Help::Rdpid => {
            reg!(c, o.d) = c.profile.tsc_aux as u64;
            Ok(())
        }
        Help::Xgetbv => {
            if reg!(c, reg::RCX) as u32 > 1 {
                Err(Fault::Protection)
            } else {
                let all = components(c);
                reg!(c, reg::RAX) = if reg!(c, reg::RCX) as u32 == 1 { in_use(&c.regs) & all } else { all } as u64;
                reg!(c, reg::RDX) = 0;
                Ok(())
            }
        }
        Help::SetFx => {
            let m = o.imm as u64;
            c.regs.fx = c.regs.fx & !m | reg!(c, o.a) & m;
            Ok(())
        }
        Help::GetFx => {
            reg!(c, o.d) = c.regs.eflags() & !0x3_0000;
            Ok(())
        }
        Help::Popf => {
            popf(c, reg!(c, o.a), o.sz);
            Ok(())
        }
        Help::Cmpxchg2 => cmpxchg2(c, o),
        Help::Raise => raise(c, o),
        Help::Aligned => {
            if reg!(c, o.a) % o.imm as u64 != 0 {
                Err(Fault::Protection)
            } else {
                Ok(())
            }
        }
        Help::GetSeg => {
            reg!(c, o.d) = c.regs.seg[o.c as usize] as u64;
            Ok(())
        }
        Help::SetSeg => set_seg(c, o.c, reg!(c, o.a) as u16),
        Help::Pusha => pusha(c, o),
        Help::Popa => popa(c, o),
        Help::Enter => enter(c, o),
        Help::Fxsave => {
            crate::fpu::sync(c);
            save(c, reg!(c, o.a), 3, false, true, o.sz == 8)
        }
        Help::Fxrstor => load(c, reg!(c, o.a), 3, false, o.sz == 8),
        Help::Xsave => {
            crate::fpu::sync(c);
            let want = reg!(c, reg::RAX) as u32 & components(c);
            if reg!(c, o.a) & 63 != 0 {
                Err(Fault::Protection)
            } else {
                save(c, reg!(c, o.a), want, o.imm == 1, false, o.sz == 8)
            }
        }
        Help::Xrstor => {
            let want = reg!(c, reg::RAX) as u32 & components(c);
            if reg!(c, o.a) & 63 != 0 {
                Err(Fault::Protection)
            } else {
                load(c, reg!(c, o.a), want, true, o.sz == 8)
            }
        }
        Help::Ldmxcsr => {
            let v = reg!(c, o.a) as u32;
            if v & !0xffff != 0 {
                Err(Fault::Protection)
            } else {
                c.regs.mxcsr = v;
                crate::fpu::reload(c);
                Ok(())
            }
        }
        Help::Stmxcsr => {
            crate::fpu::sync(c);
            reg!(c, o.d) = c.regs.mxcsr as u64;
            Ok(())
        }
        Help::FarJump if o.imm == ONLY_CHECK => code_bits(reg!(c, o.b) as u16).map(|_| ()),
        Help::FarJump => far(c, reg!(c, o.b) as u16),
        Help::Iret => iret(c, o),
        Help::SysTable => sys_table(c, o),
        Help::X87 => crate::x87::run(c, o),
        Help::VMem => crate::vec::memory(c, o),
        Help::Vzero => {
            for v in &mut c.regs.v[..16] {
                if o.imm == 1 {
                    v.0 = [0; 4]
                } else {
                    (v.0[2], v.0[3]) = (0, 0)
                }
            }
            if c.regs.high.all().is_some() {
                c.regs.high.all_mut()[..16].fill(V::default())
            }
            Ok(())
        }
        Help::LAST => unreachable!(),
    };
    if let Err(f) = r {
        c.fault = Some(f);
        return true;
    }
    c.code_hit || c.noted || c.again
}

/// Elements that one step of a `rep` instruction handles, so that a single instruction cannot run
/// unbounded.
const ONE_GO: u64 = 1 << 18;

fn raise(c: &mut Cpu, o: &Op) -> Res {
    match o.imm {
        0 => Err(Fault::Protection),
        1 => Err(Fault::Invalid),
        2 if reg!(c, o.a) != 0 => Err(Fault::Overflow),
        2 => Ok(()),
        4 => Err(Fault::Divide),
        5 => {
            let (v, low, high) = (sext(reg!(c, o.b), o.sz), sext(reg!(c, o.a), o.sz), sext(reg!(c, o.d), o.sz));
            if v < low || v > high {
                Err(Fault::Bound)
            } else {
                Ok(())
            }
        }
        n @ 0x1_0000.. => Err(crate::arch::fault_number(n)),
        _ => Err(Fault::Invalid),
    }
}

fn div(c: &mut Cpu, o: &Op) -> Res {
    let v = reg!(c, o.a) & mask(o.sz);
    if v == 0 {
        return Err(Fault::Divide);
    }
    let bits = o.sz as u32 * 8;
    let (rax, rdx) = (reg!(c, reg::RAX), reg!(c, reg::RDX));
    let n: u128 = match o.sz {
        1 => rax as u16 as u128,
        s => (rdx & mask(s)) as u128 >> 0 << bits | (rax & mask(s)) as u128,
    };
    let (q, r) = if o.c == 1 {
        let s = 128 - 2 * bits;
        let n = (n << s) as i128 >> s;
        let v = sext(v, o.sz) as i128;
        let q = n.wrapping_div(v);
        if q < -(1i128 << (bits - 1)) || q > (1i128 << (bits - 1)) - 1 {
            return Err(Fault::Divide);
        }
        (q as u64, n.wrapping_rem(v) as u64)
    } else {
        let v = v as u128;
        let q = n / v;
        if q >> bits != 0 {
            return Err(Fault::Divide);
        }
        (q as u64, (n % v) as u64)
    };
    let m = mask(o.sz);
    match o.sz {
        1 => reg!(c, reg::RAX) = rax & !0xffff | q & 0xff | (r & 0xff) << 8,
        2 => {
            reg!(c, reg::RAX) = rax & !m | q & m;
            reg!(c, reg::RDX) = rdx & !m | r & m;
        }
        _ => {
            reg!(c, reg::RAX) = q & m;
            reg!(c, reg::RDX) = r & m;
        }
    }
    Ok(())
}

fn string(c: &mut Cpu, o: &Op) -> Res {
    let abits = o.imm as u64 & 0xff;
    let rep = o.imm as u64 >> 8 & 0xff;
    let seg = (o.imm as u64 >> 16) as u8;
    let am = mask(abits as u8 / 8);
    let sz = o.sz as u64;
    let step = if c.regs.fx & DF != 0 { sz.wrapping_neg() } else { sz };
    let mut left = if rep != 0 { reg!(c, reg::RCX) & am } else { 1 };
    if left == 0 {
        return Ok(());
    }
    let all = left;
    let before = std::mem::take(&mut c.outside.rounds);
    let base = reg!(c, seg);
    let es = reg!(c, (o.imm as u64 >> 24) as u8);
    let cut = if c.regs.bits == 64 { u64::MAX } else { u32::MAX as u64 };
    let put = |c: &mut Cpu, r: u8, v: u64| {
        reg!(c, r) = match abits {
            16 => reg!(c, r) & !am | v & am,
            _ => v & am,
        }
    };
    let (mut si, mut di) = (reg!(c, reg::RSI) & am, reg!(c, reg::RDI) & am);
    let (uses_si, uses_di) = (o.c != which::STOS && o.c != which::SCAS, o.c != which::LODS);
    let mut flags = None;
    let mut last = None;
    let one_go = if c.regs.fx & TF != 0 { 1 } else { ONE_GO };
    let r: Res = loop {
        if before + (all - left) >= one_go {
            c.again = true;
            break Ok(());
        }
        let (from, to) = (base.wrapping_add(si) & cut, es.wrapping_add(di) & cut);
        let quiet =
            c.seen.is_none() && !c.watches() && !c.outside.telling && c.outside.answers.is_empty() && abits != 16;
        if rep != 0 && step == sz && matches!(o.c, which::MOVS | which::STOS) && quiet {
            let room = |a: u64| (crate::mem::PAGE - a % crate::mem::PAGE) / sz;
            let mut n = left.min(room(to)).min(one_go - (before + (all - left)));
            if o.c == which::MOVS {
                n = n.min(room(from));
                if to > from && to - from < n * sz {
                    n = (to - from) / sz
                }
            }
            if n > 1 {
                let len = (n * sz) as usize;
                let mut buf = [0u8; 4096];
                let ok = if o.c == which::MOVS {
                    c.read(from, &mut buf[..len])
                } else {
                    let v = reg!(c, reg::RAX).to_le_bytes();
                    for (i, b) in buf[..len].iter_mut().enumerate() {
                        *b = v[i % sz as usize]
                    }
                    Ok(())
                };
                if ok.and_then(|_| c.write(to, &buf[..len])).is_ok() {
                    si = si.wrapping_add(len as u64) & am;
                    di = di.wrapping_add(len as u64) & am;
                    left -= n;
                    if left == 0 {
                        break Ok(());
                    }
                    continue;
                }
            }
        }
        let n = sz as usize;
        let e: Res = match o.c {
            which::MOVS => c.read_n(from, n).and_then(|v| c.write_n(to, v, n)),
            which::STOS => {
                let v = reg!(c, reg::RAX);
                c.write_n(to, v, n)
            }
            which::LODS => c.read_n(from, n).map(|v| last = Some(v)),
            // the processor accesses the RDI operand first
            _ => c.read_n(to, n).and_then(|b| {
                let a = if o.c == which::CMPS { c.read_n(from, n)? } else { reg!(c, reg::RAX) & mask(o.sz) };
                flags = Some((a, b));
                Ok(())
            }),
        };
        if let Err(f @ (Fault::Page { why: Why::Limit, .. } | Fault::Outside(_))) = e {
            if left < all {
                if matches!(f, Fault::Outside(_)) {
                    c.pause(before + (all - left))
                }
                c.again = true;
                break Ok(());
            }
            c.outside.rounds = before
        }
        if e.is_err() {
            break e;
        }
        if uses_si {
            si = si.wrapping_add(step) & am
        }
        if uses_di {
            di = di.wrapping_add(step) & am
        }
        left = left.wrapping_sub(1);
        if rep == 0 || left == 0 {
            break Ok(());
        }
        if let (true, Some((a, b))) = (matches!(o.c, which::CMPS | which::SCAS), flags) {
            if (a == b) != (rep == 1) {
                break Ok(());
            }
        }
        if c.points.hits != 0 {
            c.again = true;
            break Ok(());
        }
    };
    if r.is_err() && left == all {
        // nothing is committed, but CMPS and SCAS with 32 bit addresses still clear the upper half
        // of RCX
        if abits == 32
            && c.regs.bits == 64
            && rep != 0
            && matches!(o.c, which::CMPS | which::SCAS)
            && !matches!(r, Err(Fault::Outside(_) | Fault::Page { why: Why::Limit, .. }))
        {
            reg!(c, reg::RCX) = left
        }
        return r;
    }
    if uses_si {
        put(c, reg::RSI, si)
    }
    if uses_di {
        put(c, reg::RDI, di)
    }
    if rep != 0 {
        put(c, reg::RCX, left)
    }
    if let Some(v) = last {
        let old = reg!(c, reg::RAX);
        reg!(c, reg::RAX) = if o.sz >= 4 { v } else { old & !mask(o.sz) | v };
    }
    if let (Some((a, b)), true) = (flags, r.is_ok() && !c.again) {
        c.regs.fl_k = Fk::Sub as u64 | (o.sz as u64) << 8;
        (c.regs.fl_a, c.regs.fl_b) = (a, b);
        c.regs.fl_r = a.wrapping_sub(b) & mask(o.sz);
    }
    r
}

fn popf(c: &mut Cpu, v: u64, sz: u8) {
    // POPF can change the arithmetic flags, TF, DF, NT, AC and ID, but not IF and IOPL
    let may = (ALL | TF | DF | 0x4000 | 0x4_0000 | 0x20_0000) & if sz == 2 { 0xffff } else { u64::MAX };
    let old = c.regs.eflags();
    c.regs.set_eflags(old & !may | v & may);
}

fn cmpxchg2(c: &mut Cpu, o: &Op) -> Res {
    let at = reg!(c, o.a);
    let n = o.sz as usize;
    if n == 16 && at & 15 != 0 {
        return Err(Fault::Protection);
    }
    let mut b = [0u8; 16];
    c.probe_write(at, n)?;
    c.read(at, &mut b[..n])?;
    let h = n / 2;
    let m = mask(h as u8);
    let low = u64::from_le_bytes(b[..8].try_into().unwrap()) & m;
    let high = if n == 16 {
        u64::from_le_bytes(b[8..].try_into().unwrap())
    } else {
        u32::from_le_bytes(b[4..8].try_into().unwrap()) as u64
    };
    let same = low == reg!(c, reg::RAX) & m && high == reg!(c, reg::RDX) & m;
    if same {
        let (x, y) = (reg!(c, reg::RBX), reg!(c, reg::RCX));
        b[..h].copy_from_slice(&x.to_le_bytes()[..h]);
        b[h..n].copy_from_slice(&y.to_le_bytes()[..h]);
    }
    c.write(at, &b[..n])?;
    if !same {
        reg!(c, reg::RAX) = low;
        reg!(c, reg::RDX) = high;
    }
    let f = c.regs.arith();
    c.regs.set_arith(f & !ZF | (same as u64) << 6);
    Ok(())
}

fn set_seg(c: &mut Cpu, s: u8, v: u16) -> Res {
    match s {
        1 => return Err(Fault::Invalid),
        2 if v & 3 != 3 || matches!(v, 3 | 0x23 | 0x33) => return Err(Fault::Protection),
        _ => {}
    }
    let good = v & !3 == 0 || matches!(v | 3, 0x2b | 0x53 | 0x23 | 0x33 | 0x63 | 0x6b | 0x73);
    if !good {
        return Err(Fault::Protection);
    }
    let old = c.regs.seg[s as usize];
    c.regs.seg[s as usize] = v;
    // a null selector clears the base in 64 bit code, reloading the same value does not
    if s >= 4 && old != v && v & !3 == 0 && c.regs.bits == 64 {
        reg!(c, if s == 4 { reg::FSB } else { reg::GSB }) = 0
    }
    Ok(())
}

fn code_bits(s: u16) -> Result<u32, Fault> {
    match s | 3 {
        0x33 => Ok(64),
        0x23 => Ok(32),
        _ => Err(Fault::Protection),
    }
}

fn far(c: &mut Cpu, s: u16) -> Res {
    c.regs.bits = code_bits(s)?;
    c.regs.seg[1] = s | 3;
    if c.regs.bits == 32 {
        for r in &mut c.regs.r[..8] {
            *r &= 0xffff_ffff
        }
    }
    Ok(())
}

fn iret(c: &mut Cpu, o: &Op) -> Res {
    let n = o.sz as usize;
    let (count, m) = if c.regs.bits == 64 { (5, u64::MAX) } else { (3, 0xffff_ffff) };
    let sp = reg!(c, reg::RSP);
    let above = |i: usize| sp.wrapping_add((i * n) as u64) & m;
    let mut v = [0u64; 5];
    for (i, x) in v[..count].iter_mut().enumerate() {
        *x = c.read_n(above(i), n)?
    }
    far(c, v[1] as u16)?;
    popf(c, v[2], o.sz);
    if o.sz != 2 && c.points_on() {
        c.regs.fx |= v[2] & RF
    }
    reg!(c, o.d) = v[0];
    if count == 5 {
        reg!(c, reg::RSP) = v[3];
        c.regs.seg[2] = v[4] as u16;
    } else {
        reg!(c, reg::RSP) = above(3)
    }
    Ok(())
}

/// Tells and checks a push without writing it. Instructions with several pushes do this for all of
/// them first, so that a fault leaves memory unchanged.
fn will_push(c: &mut Cpu, at: u64, v: u64, n: usize) -> Res {
    if c.outside.telling {
        c.tell(at, n, Some(&v.to_le_bytes()[..n]))?
    }
    c.probe_write(at, n)
}

/// Writes what [`will_push`] has told and checked.
fn push_all(c: &mut Cpu, all: impl IntoIterator<Item = (u64, u64)>, n: usize) -> Res {
    let telling = std::mem::take(&mut c.outside.telling);
    let r = all.into_iter().try_for_each(|(at, v)| c.write_n(at, v, n));
    c.outside.telling = telling;
    r
}

fn pusha(c: &mut Cpu, o: &Op) -> Res {
    let n = o.sz as u64;
    let sp = reg!(c, reg::RSP);
    let all: [(u64, u64); 8] = std::array::from_fn(|i| (sp.wrapping_sub((i as u64 + 1) * n) as u32 as u64, reg!(c, i)));
    for (at, v) in all {
        will_push(c, at, v, n as usize)?
    }
    push_all(c, all, n as usize)?;
    reg!(c, reg::RSP) = all[7].0;
    Ok(())
}

fn popa(c: &mut Cpu, o: &Op) -> Res {
    let n = o.sz as u64;
    let sp = reg!(c, reg::RSP);
    let mut b = [0u8; 32];
    c.read(sp, &mut b[..8 * n as usize])?;
    for i in 0..8usize {
        if i != 4 {
            let k = (7 - i) * n as usize;
            let mut v = [0u8; 8];
            v[..n as usize].copy_from_slice(&b[k..k + n as usize]);
            let old = reg!(c, i);
            reg!(c, i) = if n == 2 { old & !0xffff } else { 0 } | u64::from_le_bytes(v)
        }
    }
    reg!(c, reg::RSP) = sp.wrapping_add(8 * n) as u32 as u64;
    Ok(())
}

fn enter(c: &mut Cpu, o: &Op) -> Res {
    let n = o.sz as usize;
    let (size, level) = (o.imm as u64 & 0xffff, o.imm as usize >> 16 & 31);
    let m = if c.regs.bits == 64 { u64::MAX } else { 0xffff_ffff };
    let (sp, bp) = (reg!(c, reg::RSP), reg!(c, reg::RBP));
    let below = |i: usize| sp.wrapping_sub(((i + 1) * n) as u64) & m;
    let frame = below(0);
    let mut v = [0u64; 32];
    v[0] = bp;
    for i in 0..=level {
        if (1..level).contains(&i) {
            let from = bp.wrapping_sub((i * n) as u64) & m;
            let mut b = [0u8; 8];
            c.read(from, &mut b[..n])?;
            // the old frame pointers can be where the instruction itself pushes
            for (k, b) in b[..n].iter_mut().enumerate() {
                let depth = sp.wrapping_sub(from.wrapping_add(k as u64)) & m;
                if (1..=(i * n) as u64).contains(&depth) {
                    let (push, byte) = ((depth as usize - 1) / n, (depth as usize - 1) % n);
                    *b = v[push].to_le_bytes()[n - 1 - byte]
                }
            }
            v[i] = u64::from_le_bytes(b)
        } else if i > 0 {
            v[i] = frame
        }
        will_push(c, below(i), v[i], n)?
    }
    let new = below(level).wrapping_sub(size) & m;
    c.probe_write(new, 1)?;
    push_all(c, (0..=level).map(|i| (below(i), v[i])), n)?;
    reg!(c, reg::RBP) = if n == 2 { bp & !0xffff | frame & 0xffff } else { frame };
    reg!(c, reg::RSP) = new;
    Ok(())
}

/// XSTATE_BV. A processor tracks the registers touched since the last `vzeroupper` or `vzeroall`;
/// checking for content instead differs only for touched registers that hold zeros.
pub fn in_use(r: &Regs) -> u32 {
    let any = |half: usize| r.v[..16].iter().any(|v| v.0[half] | v.0[half + 1] != 0) as u32;
    let some = |v: &[V]| v.iter().any(|v| *v != V::default());
    let high = r.high.all().map_or(&[][..], |v| &v[..]);
    let masks = r.r[reg::K0 as usize..][..8].iter().any(|k| *k != 0) as u32;
    let first = !high.is_empty() && some(&high[..16]);
    let last = r.bits == 64 && (some(&r.v[reg::V16 as usize..]) || some(&high[high.len().min(reg::V16 as usize)..]));
    1 | any(0) << 1 | any(2) << 2 | masks << 5 | (first as u32) << 6 | (last as u32) << 7
}

/// The state components that a program can save: 0 x87, 1 SSE, 2 AVX, 5 mask registers, 6 upper
/// halves of ZMM0 to ZMM15, 7 ZMM16 to ZMM31.
pub fn supported(p: &Profile) -> u32 {
    3 | (p.avx as u32) << 2 | if p.has_avx512() { 0xe0 } else { 0 }
}

/// Those of the [`supported`] components that the system enabled.
pub fn components(c: &Cpu) -> u32 {
    let system = c.regs.mode & crate::arch::mode::KERNEL != 0;
    supported(&c.profile) & if system { c.regs.sys[crate::x86sys::at::XCR0] as u32 } else { u32::MAX }
}

/// Number, size and place in the standard format of the components behind the header.
pub const PARTS: [(u32, usize, usize); 4] = [(2, 256, 576), (5, 64, 1088), (6, 512, 1152), (7, 1024, 1664)];

/// The place of each component in `set`, and the size of the area.
pub fn places(set: u32, compact: bool) -> (Vec<(u32, usize, usize)>, usize) {
    let mut end = 576;
    let mut list = vec![];
    for (i, size, at) in PARTS.into_iter().filter(|p| set >> p.0 & 1 != 0) {
        let at = if compact { end } else { at };
        end = at + size;
        list.push((i, size, at))
    }
    (list, end)
}

/// A component behind the header, as `xsave` writes it in 64-bit mode.
pub fn part(r: &Regs, i: u32) -> Vec<u8> {
    let size = PARTS.iter().find(|p| p.0 == i).map_or(0, |p| p.1);
    let mut b = vec![0; size];
    if size > 0 {
        part_of(&mut r.clone(), i, &mut b, 16, false)
    }
    b
}

/// Where the area at `at` holds the mask registers and what AVX-512 adds to the vector registers, as
/// far as the instruction with this mask in EAX reaches them. The last value says whether the area
/// has content for a register or stands for its initial state.
pub fn wide_places(c: &mut Cpu, at: u64) -> Vec<(uses::Piece, u64, bool)> {
    let set = components(c) & c.regs.r[0] as u32;
    let mut b = [0; 16];
    if set & 0xe0 == 0 || c.peek(at.wrapping_add(512), &mut b) < 16 {
        return vec![];
    }
    let word = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    let (have, format) = (word(0), word(8));
    let compact = format >> 63 != 0;
    let (count, up) = (if c.regs.bits == 64 { 16 } else { 8 }, reg::VECS as u8);
    let mut list = vec![];
    for (i, _, from) in places(if compact { format as u32 } else { set }, compact).0 {
        let mut add = |spot, n: u8, k: usize| {
            let at = at.wrapping_add((from + k) as u64);
            list.push((uses::Piece { spot, from: 0, n }, at, have >> i & 1 != 0))
        };
        match i {
            _ if set >> i & 1 == 0 => {}
            5 => (0..8).for_each(|k| add(uses::Spot::R(reg::K0 + k), 8, 8 * k as usize)),
            6 => (0..count).for_each(|k| add(uses::Spot::V(up + k), 32, 32 * k as usize)),
            7 if count == 16 => {
                for k in 0..16 {
                    add(uses::Spot::V(reg::V16 + k), 32, 64 * k as usize);
                    add(uses::Spot::V(reg::V16 + k + up), 32, 64 * k as usize + 32)
                }
            }
            _ => {}
        }
    }
    list
}

/// Loads a component. Bytes that are missing are zero.
pub fn set_part(r: &mut Regs, i: u32, from: &[u8]) {
    if let Some((_, size, _)) = PARTS.iter().find(|p| p.0 == i) {
        let mut b = from[..from.len().min(*size)].to_vec();
        b.resize(*size, 0);
        part_of(r, i, &mut b, 16, true)
    }
}

fn part_of(r: &mut Regs, i: u32, b: &mut [u8], n: usize, load: bool) {
    let mut one = |v: &mut [u8], at: usize| {
        if load {
            v.copy_from_slice(&b[at..at + v.len()])
        } else {
            b[at..at + v.len()].copy_from_slice(v)
        }
    };
    match i {
        2 => (0..n).for_each(|i| one(&mut r.v[i].bytes_mut()[16..], 16 * i)),
        5 => {
            for i in 0..8 {
                let k = &mut r.r[reg::K0 as usize + i];
                let mut v = k.to_le_bytes();
                one(&mut v, 8 * i);
                *k = u64::from_le_bytes(v)
            }
        }
        _ => {
            let (first, step) = if i == 6 { (0, 32) } else { (reg::V16 as usize, 64) };
            for i in 0..if i == 6 { n } else { 16 } {
                let mut v = r.high.get(first + i);
                one(v.bytes_mut(), step * i + step - 32);
                r.high.set(first + i, v);
                if step == 64 {
                    one(r.v[first + i].bytes_mut(), step * i)
                }
            }
        }
    }
}

/// `want` has a bit for each of the [`components`]. Without `wide` the x87 pointers are 32 bit with
/// a selector, which is 0 on newer processors.
fn save(c: &mut Cpu, at: u64, want: u32, compact: bool, old: bool, wide: bool) -> Res {
    if at & 15 != 0 {
        return Err(Fault::Protection);
    }
    let (parts, size) = places(want, compact);
    let size = if old { 512 } else { size };
    let mut b = vec![0u8; size];
    if old {
        c.probe_write(at.wrapping_add(511), 1)?
    }
    c.probe_write(at, size)?;
    c.read(at, &mut b)?;
    let r = &mut c.regs;
    let used = in_use(r) | ((r.mxcsr != 0x1f80) as u32) << 1;
    let asked = want;
    let want = if compact { want & used } else { want };
    if want & 1 != 0 {
        b[0..2].copy_from_slice(&r.x87.cw.to_le_bytes());
        b[2..4].copy_from_slice(&r.x87.status().to_le_bytes());
        b[4] = r.x87.used;
        b[5] = 0;
        b[6..8].copy_from_slice(&r.x87.op.to_le_bytes());
        let cut = if wide { u64::MAX } else { u32::MAX as u64 };
        b[8..16].copy_from_slice(&(r.x87.ip & cut).to_le_bytes());
        b[16..24].copy_from_slice(&(r.x87.dp & cut).to_le_bytes());
        for i in 0..8 {
            let s = &r.x87.st[(r.x87.top as usize + i) & 7];
            b[32 + 16 * i..40 + 16 * i].copy_from_slice(&s.m.to_le_bytes());
            b[40 + 16 * i..42 + 16 * i].copy_from_slice(&s.se.to_le_bytes());
            b[42 + 16 * i..48 + 16 * i].fill(0);
        }
    }
    let n = if r.bits == 64 { 16 } else { 8 };
    if want & if compact { 2 } else { 6 } != 0 {
        b[24..28].copy_from_slice(&r.mxcsr.to_le_bytes());
        b[28..32].copy_from_slice(&0xffffu32.to_le_bytes());
    }
    if want & 2 != 0 {
        for i in 0..n {
            b[160 + 16 * i..176 + 16 * i].copy_from_slice(&r.v[i].bytes()[..16])
        }
    }
    for (i, size, at) in parts {
        if want >> i & 1 != 0 && (i < 7 || r.bits == 64) {
            part_of(r, i, &mut b[at..at + size], n, false)
        }
    }
    if !old {
        let mut have = u64::from_le_bytes(b[512..520].try_into().unwrap());
        have = have & !(want as u64) | (want & used) as u64;
        if compact {
            have = want as u64;
        }
        b[512..520].copy_from_slice(&have.to_le_bytes());
        let comp =
            if compact { 1u64 << 63 | asked as u64 } else { u64::from_le_bytes(b[520..528].try_into().unwrap()) };
        b[520..528].copy_from_slice(&comp.to_le_bytes());
    }
    c.write(at, &b)
}

fn load(c: &mut Cpu, at: u64, want: u32, x: bool, wide: bool) -> Res {
    if at & 15 != 0 {
        return Err(Fault::Protection);
    }
    if !x {
        c.read_u8(at.wrapping_add(511))?;
    }
    let mut b = vec![0u8; if x { 576 } else { 512 }];
    c.read(at, &mut b)?;
    let have = if x { u64::from_le_bytes(b[512..520].try_into().unwrap()) } else { 3 };
    let form = if x { u64::from_le_bytes(b[520..528].try_into().unwrap()) } else { 0 };
    let compact = form >> 63 != 0;
    if x {
        let rest = if compact { 528..576 } else { 520..536 };
        let all = components(c) as u64;
        let known = if compact { form & all } else { all };
        if have & !known != 0 || compact && form << 1 >> 1 & !all != 0 || b[rest].iter().any(|b| *b != 0) {
            return Err(Fault::Protection);
        }
    }
    let have = have as u32;
    let mut parts = vec![];
    for (i, size, off) in places(if compact { form as u32 } else { components(c) & !3 }, compact).0 {
        let mut b = vec![0; size];
        if (want & have) >> i & 1 != 0 {
            c.read(at.wrapping_add(off as u64), &mut b)?
        }
        parts.push((i, b))
    }
    for i in PARTS.iter().map(|p| p.0).filter(|i| compact && form >> i & 1 == 0) {
        parts.push((i, vec![0; 1024]))
    }
    let mxcsr = u32::from_le_bytes(b[24..28].try_into().unwrap());
    // MXCSR is part of the SSE state in the compacted format, otherwise it is always read
    let read = if compact { want & have & 2 != 0 } else { want & 6 != 0 || !x };
    if read && mxcsr & !0xffff != 0 {
        return Err(Fault::Protection);
    }
    let n = if c.regs.bits == 64 { 16 } else { 8 };
    let r = &mut c.regs;
    if want & 1 != 0 {
        if have & 1 != 0 {
            let w = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
            r.x87.set_control(w(0));
            r.x87.set_status(w(2));
            r.x87.used = b[4];
            r.x87.op = w(6) & 0x7ff;
            let cut = if wide { u64::MAX } else { u32::MAX as u64 };
            // hardware makes the instruction pointer canonical, but not the data pointer
            r.x87.ip = sext(u64::from_le_bytes(b[8..16].try_into().unwrap()) & cut, 6) as u64;
            r.x87.dp = u64::from_le_bytes(b[16..24].try_into().unwrap()) & cut;
            for i in 0..8 {
                let s = &mut r.x87.st[(r.x87.top as usize + i) & 7];
                s.m = u64::from_le_bytes(b[32 + 16 * i..40 + 16 * i].try_into().unwrap());
                s.se = w(40 + 16 * i);
            }
        } else {
            r.x87 = X87::default()
        }
    }
    if read {
        r.mxcsr = mxcsr
    } else if compact && want & 2 != 0 {
        r.mxcsr = 0x1f80
    }
    if want & 2 != 0 {
        for i in 0..n {
            if have & 2 != 0 {
                r.v[i].bytes_mut()[..16].copy_from_slice(&b[160 + 16 * i..176 + 16 * i])
            } else {
                (r.v[i].0[0], r.v[i].0[1]) = (0, 0)
            }
        }
    }
    for (i, mut b) in parts {
        if want >> i & 1 != 0 && (i < 7 || r.bits == 64) {
            part_of(r, i, &mut b, n, true)
        }
    }
    crate::fpu::reload(c);
    Ok(())
}

fn sys_table(c: &mut Cpu, o: &Op) -> Res {
    if c.regs.mode & crate::arch::mode::KERNEL != 0 {
        return crate::x86sys::tables(c, o);
    }
    let to_mem = o.imm & 8 != 0 && o.imm < 16;
    let at = reg!(c, o.a);
    let wide = o.sz as usize;
    match o.imm & !8 {
        w @ (0 | 1) if o.imm < 16 => {
            let base: u64 = if w == 0 { 0xffff_f806_1a2b_0fb0 } else { 0xffff_f806_1a2b_0000 };
            let limit: u16 = if w == 0 { 0x57 } else { 0xfff };
            let mut b = limit.to_le_bytes().to_vec();
            b.extend(&base.to_le_bytes()[..wide]);
            c.write(at, &b)?
        }
        w @ (2..=4) if o.imm < 16 => {
            let v: u64 = match w {
                2 => 0,
                3 => 0x40,
                _ => 0x8005_0033,
            };
            if to_mem {
                c.write_n(at, v, 2)?
            } else {
                reg!(c, o.d) = v
            }
        }
        _ => {
            let s = at as u16 | 3;
            let good = matches!(s, 0x23 | 0x2b | 0x33 | 0x53);
            let code = matches!(s, 0x23 | 0x33);
            let ok = good && !(o.imm == 19 && code);
            reg!(c, o.d) = match (o.imm, s) {
                (16, 0x53) => 0x3c00,
                (16, _) => 0xffff_ffff,
                (17, 0x33) => 0x20_fb00,
                (17, 0x23) => 0xcf_fb00,
                (17, 0x53) => 0x40_f300,
                (17, _) => 0xcf_f300,
                _ => 0,
            };
            reg!(c, reg::T2) = ok as u64;
        }
    }
    Ok(())
}

fn cpuid(c: &mut Cpu) -> Res {
    c.takes(110, 63);
    let v = crate::model::cpuid(c, reg!(c, reg::RAX) as u32, reg!(c, reg::RCX) as u32);
    for (r, v) in [reg::RAX, reg::RBX, reg::RCX, reg::RDX].into_iter().zip(v) {
        reg!(c, r) = v as u64
    }
    Ok(())
}
