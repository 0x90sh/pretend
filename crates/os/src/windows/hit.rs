//! Hit testing of windows, title bar flashing, and the position of title bar buttons.

use super::callback::{act, num, Act, Step};
use super::place::{border, unpair, CAPTION_HEIGHT};
use super::win::{rect_bytes, style::*, Rect, Window};
use super::*;

const HIDDEN: u32 = 0x8000;
const NO_USE: u32 = 1;
const FOCUSABLE: u32 = 0x10_0000;
pub const FLASH: u64 = 0xfff8;
const BLINK: u32 = 500;

fn within(r: &Rect, [x, y]: [i32; 2]) -> bool {
    (r[0]..r[2]).contains(&x) && (r[1]..r[3]).contains(&y)
}

fn has_picture(x: &Window) -> bool {
    x.style & SYSMENU != 0 && x.ex & (EX_TOOLWINDOW | EX_DLGMODALFRAME) == 0
}

impl Windows {
    pub fn windows_at(&self, below: u32, at: [i32; 2]) -> Vec<u32> {
        let mut out = vec![];
        self.add_at(below, at, 0, &mut out);
        out
    }

    fn add_at(&self, below: u32, at: [i32; 2], deep: u32, out: &mut Vec<u32>) {
        let Some(p) = self.win.windows.get(&below).filter(|_| deep < 200) else { return };
        for x in p.children.iter().filter_map(|c| self.win.windows.get(c)) {
            // fully transparent layered windows do not receive the mouse
            let clear = x.layer.is_some_and(|l| l.2 & 2 != 0 && l.1 == 0);
            let glass = x.ex & EX_LAYERED != 0 && (x.ex & EX_TRANSPARENT != 0 || clear);
            let inside = [at[0].wrapping_sub(x.rect[0]), at[1].wrapping_sub(x.rect[1])];
            let form = x.form.as_ref().is_none_or(|f| f.iter().any(|r| within(r, inside)));
            if x.style & VISIBLE == 0 || glass || deep == 0 && self.cloaked(x) || !within(&x.rect, at) || !form {
                continue;
            }
            if x.style & DISABLED == 0 && within(&x.client, at) {
                self.add_at(x.hwnd, at, deep + 1, out)
            }
            if x.style & DISABLED == 0 || deep == 0 {
                out.push(x.hwnd)
            }
        }
    }

    pub fn window_at(&self, from: u32, at: [i32; 2]) -> u32 {
        self.windows_at(from, at).first().copied().unwrap_or(from)
    }
}

fn ask_window(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (at, root) = (unpair(a[0]), w.desk_of(m).root);
    let Some(h) = w.windows_at(root, at).get(a[1] as usize).copied() else { return Err(Out::Raw(0)) };
    let x = &w.win.windows[&h];
    if x.tid != m.tid() || x.style & DISABLED != 0 {
        return Err(Out::Raw(h as u64));
    }
    let heard: Act = window_step!(|w, m, a| {
        if w.value(m) as i32 != -1 {
            return Err(Out::Raw(a[2]));
        }
        ask_window(w, m, [a[0], a[1] + 1, 0, 0, 0, 0, 0, 0])
    });
    let words = at[0] as u16 as u64 | (at[1] as u16 as u64) << 16;
    w.next(m, vec![num(h, 0x84, 0, words), act(heard, &[a[0], a[1], h as u64])]);
    Ok(())
}

fn from_point(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.run_steps(m, vec![act(window_step!(ask_window), &[a[0], 0])])
}

fn title_bar(x: &Window) -> (Rect, [u32; 6]) {
    if x.style & CAPTION != CAPTION {
        return ([0; 4], [FOCUSABLE | HIDDEN, 0, 0, 0, 0, 0]);
    }
    let b = border(x.style, x.ex);
    let r = [
        x.rect[0] + b + if has_picture(x) { 22 } else { 0 },
        x.rect[1] + b,
        x.rect[2] - b,
        x.rect[1] + b + CAPTION_HEIGHT,
    ];
    let tool = x.ex & EX_TOOLWINDOW != 0;
    let boxes = x.style & (MINIMIZEBOX | MAXIMIZEBOX);
    let one = |bit: u32| if boxes == 0 || tool { HIDDEN } else { (boxes & bit == 0) as u32 * NO_USE };
    let there = |yes: bool| if yes { 0 } else { HIDDEN };
    let help = x.ex & EX_CONTEXTHELP != 0 && boxes == 0 && !tool;
    (r, [FOCUSABLE, HIDDEN, one(MINIMIZEBOX), one(MAXIMIZEBOX), there(help), there(x.style & SYSMENU != 0)])
}

pub fn title_bar_more(m: &mut Machine, x: &Window, drawn: bool, to: u64) -> Result<bool, Out> {
    if m.cpu.read_u32(to)? != 0x8c {
        return Ok(false);
    }
    let (r, mut states) = title_bar(x);
    let b = border(x.style, x.ex);
    let (right, top) = (x.rect[2] - b, x.rect[1] + b);
    let mut places =
        [0, 0, 3, 2, 2, 1].map(|n| [right - 1 - 22 * n, top - 1, right + 23 - 22 * n, top + CAPTION_HEIGHT]);
    if drawn {
        for (what, r, _) in trim::buttons(x, true) {
            let i = match what {
                trim::part::SMALLER => 2,
                trim::part::LARGER => 3,
                trim::part::HELP => 4,
                _ => 5,
            };
            places[i] = super::win::moved(&r, x.rect[0], x.rect[1])
        }
    } else if x.ex & EX_TOOLWINDOW != 0 && x.style & (MINIMIZEBOX | MAXIMIZEBOX) != 0 && states[5] == 0 {
        (states[2], states[3]) = (0, 0)
    }
    let out = states.iter().fold(Bytes::new().u32(0x8c).raw(&rect_bytes(&r)), |b, s| b.u32(*s));
    let out = (0..6).fold(out, |b, i| {
        b.raw(&rect_bytes(if i < 2 || (states[i] | states[0]) & HIDDEN != 0 { &[0; 4] } else { &places[i] }))
    });
    m.cpu.write(to, &out.0)?;
    Ok(true)
}

fn flash(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let b = m.cpu.read_vec(a[0], 32)?;
    let d = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let (how, times, wait) = (d(16), d(20), d(24));
    let Some(h) = w.window(d(8) as u64).map(|x| x.hwnd).filter(|_| d(0) == 32 && how & !0xf == 0) else {
        return station::fail(w, m, station::INVALID_PARAMETER);
    };
    let x = &w.win.windows[&h];
    let was = x.lit || !x.told_lit && x.style & CAPTION == CAPTION;
    let (tid, more) = (x.tid, times > 1 || how & 4 != 0);
    let flashes = w.win.windows[&h].flash.is_some();
    w.win().timers.retain(|t| !(t.hwnd == h && t.id == FLASH && t.system));
    let left = if how & 4 != 0 && times == 0 { u32::MAX } else { times.saturating_mul(2).saturating_sub(1) };
    w.change(m, h, |x| x.flash = more.then_some((left, how)));
    let mut steps = vec![];
    if how == 0 && flashes {
        let active = w.see_hands(tid).is_some_and(|q| q.active == h) && w.win.front == h;
        steps.push(num(h, 0x86, active as u64, 0))
    }
    if how & 1 != 0 {
        steps.push(num(h, 0x86, !was as u64, 0))
    }
    if more {
        w.system_timer(m, h, FLASH, if wait == 0 { BLINK } else { wait })
    }
    steps.push(msg::ends_with(if was { 0x8000 } else { 0 }));
    w.run_steps(m, steps)
}

pub fn flash_again(w: &mut Windows, m: &mut Machine, h: u32) -> Vec<Step> {
    let Some(x) = w.win.windows.get(&h) else { return vec![] };
    let Some((left, how)) = x.flash else { return vec![] };
    let (lit, front) = (x.lit, w.win.front == h);
    let over = left <= 1 || how & 0xc == 0xc && front;
    if over {
        w.win().timers.retain(|t| !(t.hwnd == h && t.id == FLASH && t.system))
    }
    w.change(m, h, |x| x.flash = (!over).then_some((if left == u32::MAX { left } else { left - 1 }, how)));
    if how & 1 == 0 {
        return vec![];
    }
    vec![num(h, 0x86, if over { front } else { !lit } as u64, 0)]
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserWindowFromPoint", from_point),
    ("UserWindowFromPhysicalPoint", from_point),
    ("UserChildWindowFromPointEx", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let at = unpair(a[1]);
        let c = w.win.windows[&h].client;
        let at = [at[0].wrapping_add(c[0]), at[1].wrapping_add(c[1])];
        let skip = a[2] as u32;
        let fits = |x: &Window| {
            within(&x.rect, at)
                && !(skip & 1 != 0 && x.style & VISIBLE == 0
                    || skip & 2 != 0 && x.style & DISABLED != 0
                    || skip & 4 != 0 && x.ex & EX_TRANSPARENT != 0)
        };
        let found = w.win.windows[&h].children.iter().find(|c| w.win.windows.get(c).is_some_and(fits));
        Err(Out::Raw(found.copied().unwrap_or(if within(&c, at) { h } else { 0 }) as u64))
    }),
    ("UserRealChildWindowFromPoint", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let [x, y] = unpair(a[1]);
        let c = w.win.windows[&h].client;
        let at = [x.wrapping_add(c[0]), y.wrapping_add(c[1])];
        if !within(&c, at) {
            return Err(Out::Raw(0));
        }
        let there = |c: &&u32| w.win.windows.get(c).is_some_and(|x| x.style & VISIBLE != 0 && within(&x.rect, at));
        let below: Vec<u32> = w.win.windows[&h].children.iter().filter(there).copied().collect();
        let frame = |c: &u32| {
            w.win.class_of(*c).is_some_and(|k| k.name.eq_ignore_ascii_case("button"))
                && w.win.windows[c].style & 0xf == 7
        };
        let found = below.iter().find(|c| !frame(c)).or(below.first());
        Err(Out::Raw(found.copied().unwrap_or(h) as u64))
    }),
    ("UserGetTitleBarInfo", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        if m.cpu.read_u32(a[1])? != 0x2c {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let (r, states) = title_bar(&w.win.windows[&h]);
        let b = states.iter().fold(Bytes::new().u32(0x2c).raw(&rect_bytes(&r)), |b, s| b.u32(*s));
        m.cpu.write(a[1], &b.0)?;
        Err(Out::Raw(1))
    }),
    ("UserFlashWindowEx", flash),
];
