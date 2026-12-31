//! Hardware task switching with 16 and 32 bit task state segments: far jumps and calls, task gates,
//! and `iret` back. 64 bit mode has none of this.

use super::*;

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum By {
    Jump,
    Call,
    Interrupt,
    Back,
}

const STOP: u64 = 0x8000;

pub(super) fn find(c: &mut Cpu, sel: u16, by: By, ext: u16) -> Res<Desc> {
    let code = sel & !3 | ext;
    let no = || trap(if by == By::Back { 10 } else { 13 }, code);
    if sel & 4 != 0 || (sel & !7) as u64 + 7 > c.regs.sys[GDT_LIMIT] {
        return no();
    }
    let d = descriptor(c, sel, false)?;
    if d.kind() & !8 != if by == By::Back { 3 } else { 1 } {
        return no();
    }
    if !d.present() {
        return trap(11, code);
    }
    if d.limit < if d.kind() & 8 != 0 { 0x67 } else { 0x2b } {
        return trap(10, code);
    }
    Ok(d)
}

type Old = Vec<(u64, Vec<u8>)>;

/// `next` is where the old task resumes, `code` the error code to push. An error leaves memory
/// unchanged; a fault inside the new task belongs to its first instruction, see [`Cpu::late`].
pub(super) fn switch(c: &mut Cpu, sel: u16, d: Desc, by: By, next: u64, code: Option<u16>, ext: u16) -> Res<u64> {
    let mut old = vec![];
    let r = go(c, sel, &d, by, next, code, ext, &mut old);
    if r.is_err() {
        old.iter().rev().for_each(|(at, b)| _ = c.poke_real(*at, b));
        c.flush()
    }
    r
}

fn put(c: &mut Cpu, old: &mut Old, at: u64, b: &[u8]) -> Res {
    for (a, n) in split_pages(at, b.len()) {
        if let Some(real) = c.look_up(a) {
            let mut v = vec![0; n];
            c.peek_real(real, &mut v);
            old.push((real, v))
        }
    }
    sys_write(c, at, b)
}

#[allow(clippy::too_many_arguments)]
fn go(c: &mut Cpu, sel: u16, d: &Desc, by: By, next: u64, code: Option<u16>, ext: u16, old: &mut Old) -> Res<u64> {
    let wide = d.attr & 8 != 0;
    let mut b = [0; 104];
    sys_read(c, d.base, &mut b[..if wide { 104 } else { 44 }])?;
    let state = |i: usize, n: usize| b[i..i + n].iter().rev().fold(0, |v, x| v << 8 | *x as u64);

    let (from, tr) = (c.regs.sys[TR + 1], c.regs.sys[TR] as u16);
    let (first, n) = if c.regs.sys[TR + 3] & 8 != 0 { (0x20, 4) } else { (0xe, 2) };
    let flags = c.regs.eflags() & if by == By::Back { !NT } else { !0 };
    let mut v = vec![];
    for x in [next, flags].iter().chain(&c.regs.r[..8]) {
        v.extend(&x.to_le_bytes()[..n])
    }
    put(c, old, from + first, &v)?;
    let segs = from + first + v.len() as u64;
    for i in 0..if n == 4 { 6 } else { 4 } {
        put(c, old, segs + (i * n) as u64, &c.regs.seg[i].to_le_bytes())?
    }
    if matches!(by, By::Jump | By::Back) {
        let at = c.regs.sys[GDT] + (tr & !7) as u64 + 5;
        let kind = word(c, at, 1)? as u8;
        put(c, old, at, &[kind & !2])?
    }
    if matches!(by, By::Call | By::Interrupt) {
        put(c, old, d.base, &tr.to_le_bytes())?
    }
    if by != By::Back {
        put(c, old, d.at + 5, &[d.attr as u8 | 2])?
    }

    for (i, v) in [sel as u64, d.base, d.limit, d.attr | 2].into_iter().enumerate() {
        c.regs.sys[TR + i] = v
    }
    let (first, n) = if wide { (0x20, 4) } else { (0xe, 2) };
    let of = |i: usize| state(first + i * n, n);
    let flags = of(1) & 0x3f_7fd5 | if matches!(by, By::Call | By::Interrupt) { NT } else { 0 };
    for i in 0..8 {
        // a 16 bit TSS does not define the upper halves, they are filled with ones
        reg!(c, i) = of(2 + i) | if wide { 0 } else { 0xffff_0000 }
    }
    c.regs.set_eflags(flags);
    c.regs.sys[CR0] |= TS;
    c.regs.sys[DR + 7] &= !0x55;
    c.load_points();
    if wide && c.regs.sys[CR0] & PG != 0 && c.regs.sys[CR3] != state(0x1c, 4) {
        c.regs.sys[CR3] = state(0x1c, 4);
        c.flush()
    }
    let seg = |i: usize| if wide || i < 4 { state(first + (10 + i) * n, 2) as u16 } else { 0 };
    let r = inside(c, std::array::from_fn(seg), state(if wide { 0x60 } else { 0x2a }, 2) as u16, ext);
    let r = r.and_then(|_| to(c, of(0))).and_then(|at| {
        if let Some(e) = code {
            let mut s = Stack::now(c);
            s.push(c, e as u64, n as u64)?;
            s.keep(c)
        }
        Ok(at)
    });
    if wide && b[0x64] & 1 != 0 {
        c.points.hits |= STOP;
        c.noted = true
    }
    match r {
        Err(f) if !matches!(f, Fault::Outside(_)) => {
            c.late = Some(f);
            c.noted = true;
            Ok(of(0).wrapping_add(reg!(c, CSB)) as u32 as u64)
        }
        r => r,
    }
}

fn inside(c: &mut Cpu, segs: [u16; 6], ldt: u16, ext: u16) -> Res {
    c.empty();
    let vm = c.regs.fx & VM != 0;
    for (i, s) in segs.into_iter().enumerate() {
        if vm {
            put_real(c, i, s)
        } else {
            put_seg(c, i, s, 0, 0, 0)
        }
    }
    refresh(c);
    fn wrong<T>(s: u16, ext: u16) -> Res<T> {
        trap(10, s & !3 | ext)
    }
    let get = |c: &mut Cpu, s: u16| match descriptor(c, s, false) {
        Err(Fault::Protection | Fault::Trap(_)) => wrong(s, ext),
        d => d,
    };
    for (i, v) in [ldt as u64, 0, 0, 0].into_iter().enumerate() {
        c.regs.sys[LDT + i] = v
    }
    if ldt & !3 != 0 {
        if ldt & 4 != 0 {
            return wrong(ldt, ext);
        }
        let d = get(c, ldt)?;
        if d.kind() != 2 || !d.present() {
            return wrong(ldt, ext);
        }
        for (i, v) in [d.base, d.limit, d.attr].into_iter().enumerate() {
            c.regs.sys[LDT + 1 + i] = v
        }
    }
    if vm {
        return Ok(());
    }
    let cpl = segs[1] as u8 & 3;
    for i in [1, 2, 0, 3, 4, 5] {
        let s = segs[i];
        let rpl = s as u8 & 3;
        if s & !3 == 0 {
            if i == 1 || i == 2 {
                return wrong(s, ext);
            }
            continue;
        }
        let mut d = get(c, s)?;
        let good = match i {
            1 => d.code() && if d.conforming() { d.dpl() <= rpl } else { d.dpl() == rpl },
            2 => d.attr & 0x1a == 0x12 && d.dpl() == cpl && rpl == cpl,
            _ => d.plain() && d.attr & 0xa != 8 && (d.conforming() || rpl.max(cpl) <= d.dpl()),
        };
        if !good {
            return wrong(s, ext);
        }
        if !d.present() {
            return trap(if i == 2 { 12 } else { 11 }, s & !3 | ext);
        }
        accessed(c, &mut d)?;
        put_seg(c, i, s, d.base, d.limit, d.attr);
        refresh(c)
    }
    Ok(())
}
