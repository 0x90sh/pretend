//! The default window procedure.

use super::callback::{act, num, send, string, Act, Data, Hooked, Step};
use super::hook::wh;
use super::input::point;
use super::msg::ends_with;
use super::place::{border, limited, limits, pair, swp, title_fits, unpair, within, Pos, CAPTION_HEIGHT};
use super::win::{read_rect, rect_bytes, style::*};
use super::*;

#[allow(clippy::too_many_arguments)]
pub fn default(
    w: &mut Windows,
    m: &mut Machine,
    h: u32,
    msg: u32,
    wp: u64,
    lp: u64,
    ansi: bool,
) -> Result<Vec<Step>, Out> {
    let x = w.win.windows[&h].clone();
    let done = |v: u64| Err(Out::Raw(v));
    let parent = if x.style & CHILD != 0 { x.parent } else { 0 };
    match msg {
        0x81 => {
            let name = m.cpu.read_u64(lp + 0x38)?;
            if name != 0 {
                let t = string(m, name, ansi)?;
                if !ansi && t.starts_with('\u{ffff}') || ansi && t.starts_with('ÿ') {
                    return done(1);
                }
                w.set_text(m, h, Some(&t))
            }
            done(1)
        }
        0xc => {
            let t = if lp == 0 { None } else { Some(string(m, lp, ansi)?) };
            w.set_text(m, h, t.as_deref());
            if x.style & CAPTION == CAPTION {
                w.title_changed(m, h)
            }
            w.tell_event(m, event::NAME, h, event::WINDOW, 0);
            done(1)
        }
        // `WM_SETREDRAW`
        0xb => {
            w.change(m, h, |x| x.style = if wp != 0 { x.style | VISIBLE } else { x.style & !VISIBLE });
            done(0)
        }
        6 if wp as u16 != 0 && x.style & MINIMIZE == 0 => {
            let mut s = w.focus_steps(m, h);
            s.push(ends_with(0));
            Ok(s)
        }
        0x10 => {
            let mut s = w.destroy_steps(m, h);
            s.push(ends_with(0));
            Ok(s)
        }
        0xf => Ok([update::begin_steps(h, 0), vec![ends_with(0)]].concat()),
        0x14 => {
            let brush = w.win.class_of(h).is_some_and(|c| c.brush != 0);
            if brush {
                let part = w.dc(wp).map(|d| w.dc_seen(d)).unwrap_or_default();
                let part = part.into_iter().reduce(|a, b| win::around(&a, &b));
                if part.is_some() {
                    w.window_over(h, part);
                    w.draw_back(m, h, wp);
                }
            }
            done(brush as u64)
        }
        0x18 if lp != 0 && (wp != 0) != (x.style & VISIBLE != 0) && x.owner != 0 => {
            let mut s = w.show_steps(h, if wp != 0 { 4 } else { 0 });
            s.push(ends_with(0));
            Ok(s)
        }
        0x1f => {
            if w.queue(m).open_menu.as_ref().is_some_and(|o| o.owner == h) {
                w.break_menu(m)
            } else if w.hands(m).capture == h {
                w.hands(m).capture = 0;
                return Ok(vec![num(h, 0x215, 0, 0), ends_with(0)]);
            }
            done(0)
        }
        // `WM_SETCURSOR`: the parent may choose the cursor
        0x20 => {
            let choose: Act = window_step!(|w, m, a| {
                if w.value(m) as u32 != 0 {
                    return Ok(());
                }
                let c = match a[1] as u16 {
                    1 => w.win.class_of(a[0] as u32).map_or(0, |c| c.cursor),
                    10 | 11 => w.system_cursor(0x7f84),
                    12 | 15 => w.system_cursor(0x7f85),
                    4 | 13 | 17 => w.system_cursor(0x7f82),
                    14 | 16 => w.system_cursor(0x7f83),
                    _ => w.system_cursor(0x7f00),
                };
                if c != 0 {
                    w.hands(m).cursor = c
                }
                Ok(())
            });
            let first = if parent != 0 { num(parent, 0x20, wp, lp) } else { ends_with(0) };
            Ok(vec![first, act(choose, &[h as u64, lp])])
        }
        0x21 if parent != 0 => Ok(vec![num(parent, 0x21, wp, lp)]),
        0x21 => done(1),
        // `WM_WINDOWPOSCHANGING`: the window may limit its size
        0x46 => {
            let b = m.cpu.read_vec(lp, 0x28)?;
            let p = Pos::read(&b).unwrap();
            if p.flags & swp::NOSIZE != 0 || !limited(x.style) {
                return done(0);
            }
            let clamp: Act = window_step!(|w, m, a| {
                let back = w.frame(m).back.clone();
                let mut s = within(&back, unpair(a[1]));
                if let Some(x) = w.win.windows.get(&(a[2] as u32)) {
                    s = title_fits(x, s)
                }
                m.cpu.write_u64(a[0] + 0x18, pair(s[0], s[1]))?;
                w.set_value(m, 0);
                Ok(())
            });
            Ok(vec![
                send(h, 0x24, 0, Data::Block(limits(w, &x).into())),
                act(clamp, &[lp, pair(p.size[0], p.size[1]), h as u64]),
            ])
        }
        // `WM_GETICON`
        0x7f => done(x.icons[(wp as usize).min(2) % 2]),
        0x80 => {
            let i = wp as usize & 1;
            let old = x.icons[i];
            w.change(m, h, |x| x.icons[i] = lp);
            w.title_changed(m, h);
            done(old)
        }
        // `WM_NCPAINT`: 1 for the whole frame, or a region of the screen
        0x85 => {
            let part = if wp > 1 { w.region(m, wp) } else { None };
            w.draw_frame_in(m, h, part);
            done(0)
        }
        callback::NCCALCSIZE => {
            let r = read_rect(m, lp)?;
            m.cpu.write(lp, &rect_bytes(&w.inside_of(h, &r)))?;
            done(0)
        }
        0x33f => {
            let drawn = w.win.visible(h) && w.has_trim(m, &x);
            done(hit::title_bar_more(m, &x, drawn, lp)? as u64)
        }
        0x86 => {
            w.change(m, h, |x| (x.lit, x.told_lit) = (wp != 0, true));
            if lp as u32 != u32::MAX && x.lit != (wp != 0) {
                w.title_changed(m, h)
            }
            done(1)
        }
        0x11 | 0x13 | 0x218 | 0x219 => done(1),
        // `WM_VKEYTOITEM`, `WM_CHARTOITEM`
        0x2e | 0x2f => done(u32::MAX as u64),
        // `DO_DROPFILE`
        0x22a => done(0x454c_4946),
        0x32 if parent != 0 || wp as u32 > 0xfff => done(u32::MAX as u64),
        0x32 => {
            w.change(m, h, |x| x.shortcut = wp as u16);
            done(1)
        }
        0x33 => done(x.shortcut as u64),
        0x53 | 0x7b | 0x20a | 0x20e | 0x319 if parent != 0 => Ok(vec![num(parent, msg, wp, lp)]),
        0x205 => {
            let [a, b] = [lp as i16, (lp >> 16) as i16].map(i32::from);
            Ok(vec![
                num(h, 0x7b, h as u64, point(x.client[0].wrapping_add(a), x.client[1].wrapping_add(b))),
                ends_with(0),
            ])
        }
        0xa4 if matches!(wp, 2 | 3) => {
            w.hands(m).title_click = true;
            done(0)
        }
        0xa5 if std::mem::take(&mut w.hands(m).title_click) => Ok(vec![num(h, 0x7b, h as u64, lp), ends_with(0)]),
        0x7b if lp as u32 != u32::MAX => {
            let at = [lp as i16, (lp >> 16) as i16].map(i32::from);
            let b = border(x.style, x.ex);
            let title = [x.rect[0] + b, x.rect[1] + b, x.rect[2] - b, x.rect[1] + b + CAPTION_HEIGHT];
            let on = x.style & CAPTION == CAPTION
                && (title[0]..title[2]).contains(&at[0])
                && (title[1]..title[3]).contains(&at[1]);
            let mut s = if on { w.title_menu(m, h, at) } else { vec![] };
            s.push(ends_with(0));
            Ok(s)
        }
        // `WM_XBUTTONUP`, `WM_NCXBUTTONUP`: become `WM_APPCOMMAND`
        0x20c | 0xac => Ok(vec![
            num(
                h,
                0x319,
                h as u64,
                (0x8000 | wp >> 16 & 3) << 16 | wp & 0xffff & if msg == 0xac { 0 } else { u64::MAX },
            ),
            ends_with(0),
        ]),
        // `WM_HELP`
        0x4d => {
            let at = w.win.cursor;
            let id = if parent != 0 { x.id as u32 } else { 0 };
            let b =
                Bytes::new().u32(0x28).u32(1).u32(id).u32(0).u64(h as u64).u64(0).u32(at[0] as u32).u32(at[1] as u32);
            Ok(vec![send(h, 0x53, 0, Data::Block(b.0.into())), ends_with(0)])
        }
        0x104 if wp == 0x73 && lp >> 29 & 1 != 0 => {
            w.hands(m).menu_key = false;
            w.post_to(m, x.tid, w.win.top_of(h), 0x112, 0xf060, 0);
            done(0)
        }
        0x100 | 0x104 => {
            let shift = w.hands(m).down.contains(&layout::SHIFT);
            w.hands(m).menu_key = matches!(wp, 0x79 | 0x12) && !shift;
            if wp == 0x79 && shift {
                return Ok(vec![num(h, 0x7b, h as u64, u32::MAX as u64), ends_with(0)]);
            }
            done(0)
        }
        0x101 | 0x105 if matches!(wp, 0x79 | 0x12) && std::mem::take(&mut w.hands(m).menu_key) => {
            Ok(vec![num(w.win.top_of(h), 0x112, 0xf100, 0), ends_with(0)])
        }
        0x101 if wp == 0x5d => Ok(vec![num(h, 0x7b, h as u64, u32::MAX as u64), ends_with(0)]),
        0x106 => {
            w.hands(m).menu_key = false;
            if lp >> 29 & 1 == 0 || matches!(wp, 9 | 0x1b) {
                return done(0);
            }
            Ok(vec![num(h, 0x112, 0xf100, wp & 0xffff), ends_with(0)])
        }
        0xa1 if matches!(wp, 2 | 3 | 5..=7 | 10..=17) => {
            let cmd = match wp {
                2 => 0xf012,
                3 | 5 => 0xf090 + wp,
                6 => 0xf086,
                7 => 0xf077,
                n => 0xf000 + n - 9,
            };
            let mut s = if wp == 2 { w.reach_steps(m, w.win.top_of(h)) } else { vec![] };
            s.extend([num(h, 0x112, cmd, lp), ends_with(0)]);
            Ok(s)
        }
        0xa1 if matches!(wp, 8 | 9 | 20) => {
            let large = x.style & MAXIMIZE != 0;
            let (cmd, there) = match wp {
                8 => (0xf020, x.style & MINIMIZEBOX != 0),
                9 => (if large { 0xf120 } else { 0xf030 }, x.style & MAXIMIZEBOX != 0),
                _ => (0xf060, true),
            };
            if there {
                w.post_to(m, x.tid, h, 0x112, cmd, lp);
            }
            done(0)
        }
        0xa3 if matches!(wp, 2 | 3) => {
            let large = x.style & MAXIMIZE != 0;
            if wp == 3 {
                w.post_to(m, x.tid, h, 0x112, 0xf060, lp);
            } else if x.style & MAXIMIZEBOX != 0 {
                w.post_to(m, x.tid, h, 0x112, if large { 0xf122 } else { 0xf032 }, lp);
            }
            done(0)
        }
        0x112 => {
            let command = act(window_step!(command), &[h as u64, wp, lp]);
            let Some(hook) = w.hook_step(m, wh::CBT, 8, Hooked::Plain { wparam: wp & 0xffff, lparam: lp }) else {
                return Ok(vec![command, ends_with(0)]);
            };
            let allowed: Act = window_step!(|w, m, _| if w.value(m) != 0 { Err(Out::Raw(0)) } else { Ok(()) });
            Ok(vec![hook, act(allowed, &[]), command, ends_with(0)])
        }
        // `WM_CHANGEUISTATE`: which underlines and focus rectangles are hidden
        0x127 => {
            let bits = (wp >> 16) as u8;
            let changes = match wp as u16 {
                1 => bits & !x.cues != 0,
                2 => bits & x.cues != 0,
                _ => false,
            };
            match parent {
                _ if !changes => done(0),
                0 => Ok(vec![num(h, 0x128, wp, 0), ends_with(0)]),
                p => Ok(vec![num(p, msg, wp, lp)]),
            }
        }
        0x128 => {
            let bits = (wp >> 16) as u8;
            w.change(m, h, |x| match wp as u16 {
                1 => x.cues |= bits,
                2 => x.cues &= !bits,
                _ => {}
            });
            let mut s: Vec<Step> = x.children.iter().map(|c| num(*c, msg, wp, lp)).collect();
            s.push(ends_with(0));
            Ok(s)
        }
        0x129 => done(x.cues as u64),
        // `WM_PRINT`
        0x317 => {
            let mut s = vec![];
            if lp & 8 != 0 {
                s.push(num(h, 0x14, wp, 0))
            }
            if lp & 4 != 0 {
                s.push(num(h, 0x318, wp, lp))
            }
            if lp & 0x32 != 0 && (lp & 2 != 0 || !x.children.is_empty()) {
                w.partial(m, "WM_PRINT draws neither the frame nor the child windows")
            }
            s.push(ends_with(1));
            Ok(s)
        }
        _ => done(0),
    }
}

fn command(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (h, wp, lp) = (a[0] as u32, a[1] as u32, a[2]);
    let Some(x) = w.win.windows.get(&h) else { return Ok(()) };
    let at = [lp as i16, (lp >> 16) as i16].map(i32::from);
    let s = match wp & 0xfff0 {
        0xf060 => vec![num(h, 0x10, 0, 0)],
        0xf020 if x.style & MINIMIZE == 0 => w.show_steps(h, 6),
        0xf030 if x.style & MAXIMIZE == 0 => w.show_steps(h, 3),
        0xf120 => w.show_steps(h, 9),
        0xf100 => w.key_menu(m, h, lp as u16 as u32),
        0xf090 => w.mouse_menu(m, h, wp & 0xf == 3, at),
        // `SC_HOTKEY`
        0xf150 => match w.window(lp).filter(|x| x.tid == m.tid()).map(|x| x.hwnd) {
            Some(to) => w.reach_steps(m, to),
            None => vec![],
        },
        _ => vec![],
    };
    w.next(m, s);
    Ok(())
}
