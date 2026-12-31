//! The scroll bars of a window. Their state is in memory that user32 reads directly.

use super::msg::ends_with;
use super::place::frame_changed;
use super::win::style::*;
use super::*;

const BITS: [u32; 2] = [HSCROLL, VSCROLL];
/// `ESB_DISABLE_BOTH`.
const NO_ARROWS: u32 = 3;
const RANGE: i32 = 1;
const PAGE: i32 = 2;
const POS: i32 = 4;
const OLD_POS: i32 = 0x1000;
const KEEP_BAR: i32 = 8;
const TRACK: i32 = 0x10;
const NO_BARS: u32 = 1447;

pub const CALLS: &[(&str, Call)] = &[
    ("UserSetScrollInfo", scroll_info),
    ("UserSBGetParms", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let x = &w.win.windows[&h];
        if x.bars == 0 {
            return station::fail(w, m, NO_BARS);
        }
        let [low, high, page, at] = x.scroll[a[1] as usize & 1];
        // SCROLLINFO: cbSize, fMask, nMin, nMax, nPage, nPos, nTrackPos
        let what = m.cpu.read_u32(a[3] + 4)? as i32;
        for (bit, i, v) in [(RANGE, 8, low), (RANGE, 12, high), (PAGE, 16, page), (POS, 20, at), (TRACK, 24, at)] {
            if what & bit != 0 {
                m.cpu.write_u32(a[3] + i, v as u32)?
            }
        }
        Err(Out::Raw(1))
    }),
    ("UserShowScrollBar", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let bits = [HSCROLL, VSCROLL, 0, HSCROLL | VSCROLL][a[1] as usize & 3];
        let x = &w.win.windows[&h];
        let new = if a[2] as u32 != 0 { x.style | bits } else { x.style & !bits };
        if new == x.style {
            return Err(Out::Raw(1));
        }
        w.change(m, h, |x| x.style = new);
        let s = frame_changed(w, h);
        w.run_steps(m, s)
    }),
    ("UserEnableScrollBar", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let mask = match a[1] as u32 {
            0 => NO_ARROWS,
            1 => NO_ARROWS << 2,
            _ => NO_ARROWS | NO_ARROWS << 2,
        };
        let old = w.win.windows[&h].arrows;
        let off = a[2] as u32 & NO_ARROWS;
        let new = if off == 0 { old & !mask } else { old | (off | off << 2) & mask };
        w.change(m, h, |x| x.arrows = new);
        Err(Out::Raw((old != new) as u64))
    }),
];

fn scroll_info(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    let bar = a[1] as usize;
    let b = m.cpu.read_vec(a[2], 28)?;
    let d = |i: usize| i32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let what = d(4);
    if bar > 1 {
        return Ok(0);
    }
    let x = &w.win.windows[&h];
    let (old, mut v, mut arrows) = (x.style, x.scroll[bar], x.arrows);
    let was = v[3];
    if what & RANGE != 0 {
        (v[0], v[1]) = (d(8), d(12))
    }
    if what & PAGE != 0 {
        v[2] = d(16)
    }
    if what & POS != 0 {
        v[3] = d(20)
    }
    let span = v[1].saturating_sub(v[0]).saturating_add(1).max(0);
    v[2] = v[2].clamp(0, span);
    let last = v[1].saturating_sub((v[2] - 1).max(0));
    v[3] = v[3].min(last).max(v[0]);
    let mut new = old;
    if what & (RANGE | PAGE) != 0 {
        let needed = (v[2] < span || v[2] == 0) && v[1] > v[0];
        let off = NO_ARROWS << (2 * bar);
        if needed {
            new |= BITS[bar]
        } else if what & KEEP_BAR == 0 {
            new &= !BITS[bar]
        }
        if what & KEEP_BAR != 0 {
            arrows = if needed { arrows & !off } else { arrows | off }
        }
    }
    w.need_bars(h);
    w.change(m, h, |x| {
        x.scroll[bar] = v;
        (x.style, x.arrows) = (new, arrows)
    });
    let mut s = if new == old { vec![] } else { frame_changed(w, h) };
    if new == old && new & BITS[bar] != 0 && a[3] as u32 != 0 {
        w.draw_frame(m, h)
    }
    let answer = if what & OLD_POS != 0 { was } else { v[3] };
    s.push(ends_with(answer as u32 as u64));
    w.run_steps(m, s)
}
