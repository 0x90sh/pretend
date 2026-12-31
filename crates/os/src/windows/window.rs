//! Windows: creation and destruction, placement, visibility, painting and the default window
//! procedure. The order of the messages is that of the real system.

use super::callback::{act, encode, large, num, send, Act, Create, Data, Kind, Step};
use super::hook::{hook_plain, wh};
use super::msg::ends_with;
use super::place::{limited, limits, pair, sizes, swp, unpair, within, Pos};
use super::win::style::*;
use super::win::{class_name, rect_bytes, rect_of, size, Window};
use super::*;

const DEFAULT_PLACE: i32 = i32::MIN;
const MOST_WINDOWS: usize = 10_000;

impl Windows {
    pub fn destroy_steps(&mut self, m: &mut Machine, h: u32) -> Vec<Step> {
        let mut steps: Vec<Step> = self.services_step(m, h).into_iter().collect();
        if let Some(hook) = self.hook_of(m, wh::CBT) {
            steps.push(act(window_step!(hook_plain), &[hook as u64, 4, h as u64, 0]));
            let ask: Act = window_step!(|w, m, a| {
                if w.value(m) != 0 {
                    return Err(Out::Raw(0));
                }
                destroy(w, m, a)
            });
            steps.push(act(ask, &[h as u64]))
        } else {
            steps.push(act(window_step!(destroy), &[h as u64]))
        }
        steps
    }
}

fn create(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [ex, class, version, title, style, x, y, cx, cy, parent, menu, module, param, _, _, _, context, _] = *a;
    let place = [x, y, cx, cy].map(|v| v as u32 as i32);
    // the highest bit marks an ANSI caller
    let ansi = ex as u32 >> 31 != 0;
    let (mut ex, mut style) = (ex as u32 & 0x7fff_ffff, style as u32);
    if ex & !(EX_KNOWN | 0x800) != 0 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let desk = w.desk_of(m);
    let named = large(m, class)?.unwrap_or(Kind::Atom(0));
    let full = large(m, version)?.unwrap_or_else(|| named.clone());
    let (tid, pid) = (m.tid(), m.pid());
    let Some(id) = w.find_class(pid, module, &full) else {
        return station::fail(w, m, 1407);
    };
    let title = callback::title(m, title)?;
    let c = w.win.classes[&id].clone();
    let only_messages = parent as u32 == 0xffff_fffd;
    let parent = if parent == 0 || only_messages { 0 } else { w.hwnd(m, parent)? };
    if style & CHILD != 0 && parent == 0 && !only_messages {
        return station::fail(w, m, 1406);
    }
    if ex & EX_MDICHILD != 0 && w.win.class_of(parent).is_none_or(|c| !c.name.eq_ignore_ascii_case("mdiclient")) {
        return station::fail(w, m, 1400);
    }
    if style & CHILD == 0 && menu != 0 {
        w.menu(m, menu)?;
    }
    if w.win.windows.values().filter(|x| x.tid == tid).count() >= MOST_WINDOWS {
        return station::fail(w, m, 1158);
    }
    let round = |p: &Window| p.ex & (EX_LAYOUTRTL | EX_NOINHERITLAYOUT) == EX_LAYOUTRTL;
    let inside = style & CHILD != 0 && w.win.windows.get(&parent).is_some_and(round);
    if inside || parent == 0 && !only_messages && w.procs[&pid].mirrored {
        ex |= EX_LAYOUTRTL
    }
    let (asked, wished, asked_ex) = (style, place, with_edge(style, ex));
    if style & (CHILD | POPUP) == 0 {
        style |= CAPTION
    }
    if style & CHILD == 0 {
        style |= CLIPSIBLINGS
    }
    ex = with_edge(style, ex) | if style & (CHILD | POPUP) == 0 { EX_WINDOWEDGE } else { 0 };
    let child = style & CHILD != 0;
    if child && ex & EX_LAYERED != 0 && !w.procs[&pid].wishes.eight() {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let place = default_place(w, place, child, style);
    let above = if child && !only_messages {
        parent
    } else if only_messages || w.win.windows.get(&parent).is_some_and(|p| p.parent == desk.messages) {
        desk.messages
    } else {
        desk.root
    };
    let known = w.proc_for(c.proc, ansi).filter(|_| c.fnid != 0);
    let o = if child { w.win.windows.get(&parent).map_or([0; 2], |p| [p.client[0], p.client[1]]) } else { [0; 2] };
    let at = [place[0].wrapping_add(o[0]), place[1].wrapping_add(o[1])];
    let seat = w.seat(m).1;
    let mut x = Window::new(id, tid, pid, w.handle(m, seat)?.obj);
    x.parent = above;
    x.owner = if child || only_messages || parent == desk.root { 0 } else { w.win.top_of(parent) };
    x.style = style & !(VISIBLE | MINIMIZE | MAXIMIZE);
    x.ex = ex;
    x.rect = [at[0], at[1], at[0].wrapping_add(place[2]), at[1].wrapping_add(place[3])];
    x.client = x.rect;
    x.proc = known.unwrap_or(c.proc);
    x.ansi = if known.is_some() { ansi } else { c.ansi };
    x.id = if child { menu } else { 0 };
    x.menu = if child { 0 } else { menu as u32 };
    x.module = module;
    x.context = context;
    x.born = parent;
    x.dots = match w.win.windows.get(&parent) {
        Some(p) if child => p.dots,
        _ => w.dots(m),
    };
    x.extra = c.window_extra;
    x.size_later = style & (CHILD | POPUP) == 0;
    x.state |= if ansi { 0x2000_0000 } else { 0 };
    w.queue(m);
    x.input = w.first_input(m, tid);
    let Some(h) = w.add_window(m, x) else { return station::fail(w, m, 8) };
    // the window enters the z-order only after it has answered WM_NCCREATE
    let (over, owner) = (w.win.windows[&h].parent, x_owner(w, h));
    let after = if owner != 0 && w.of_ime(tid, h) { owner } else { child as u32 };
    w.unlink(m, h);
    let menu_given = if child { menu } else { menu as u32 as u64 };
    let above = if only_messages { desk.messages } else { parent };
    let create = Create {
        param,
        module,
        menu: menu_given,
        parent: above,
        place: wished,
        style: asked,
        name: title,
        class: named,
        ex: asked_ex,
    };
    let whole = style & (CHILD | POPUP) != 0;
    let seen = [place[0], place[1], if whole { place[2] } else { wished[2] }, if whole { place[3] } else { wished[3] }];
    let (wishes, create) = (Arc::new(create.clone()), Arc::new(Create { place: seen, ..create }));
    let me = h as u64;
    let mut steps = vec![];
    if c.window_extra != 0 {
        steps.push(act(window_step!(|w, m, a| w.extra_bytes(m, a[1] as u32)), &[me, c.window_extra as u64]));
        let keep: Act = window_step!(|w, m, a| {
            let at = w.value(m);
            w.change(m, a[0] as u32, |x| x.extra_at = at);
            Ok(())
        });
        steps.push(act(keep, &[me]))
    }
    if let Some(hook) = w.hook_of(m, wh::CBT) {
        let more = [style & !asked, ex & !asked_ex];
        w.change(m, h, |x| {
            (x.parent, x.owner) = (desk.messages, 0);
            (x.rect, x.client) = ([0; 4], [0; 4]);
            (x.style, x.ex) = (x.style & !more[0] | asked & (MINIMIZE | MAXIMIZE), x.ex & !more[1])
        });
        steps.push(Step::Hook(hook, 3, Arc::new(callback::Hooked::Create { hwnd: h, create: wishes, after: 0 })));
        let ask: Act = window_step!(|w, m, a| {
            let h = a[0] as u32;
            if w.value(m) != 0 {
                w.only(m, vec![act(window_step!(free), &[h as u64]), ends_with(0)]);
                return Ok(());
            }
            let style = a[1] as u32;
            let child = style & CHILD != 0;
            w.change(m, h, |x| {
                (x.parent, x.owner) = (a[4] as u32, a[5] as u32);
                (x.style, x.ex) = ((x.style | a[6] as u32) & !(MINIMIZE | MAXIMIZE), x.ex | a[7] as u32)
            });
            let given = [a[2], a[3]].map(unpair);
            let mut p = [given[0][0], given[0][1], given[1][0], given[1][1]];
            let back = w.frame(m).back.clone();
            if back.len() >= 0x30 {
                let n = |i: usize| i32::from_le_bytes(back[i..i + 4].try_into().unwrap());
                let wished = [0x2c, 0x28, 0x24, 0x20].map(n);
                p = default_place(w, wished, child, style);
                for i in 0..2 {
                    if style & (CHILD | POPUP) == 0 && wished[i * 2] == DEFAULT_PLACE {
                        [p[i * 2], p[i * 2 + 1]] = given[i]
                    }
                }
            }
            let (o, [x, y, cx, cy]) = (w.origin(h), p);
            let at = [x.wrapping_add(o[0]), y.wrapping_add(o[1])];
            w.change(m, h, |x| {
                x.rect = [at[0], at[1], at[0].wrapping_add(cx), at[1].wrapping_add(cy)];
                x.client = x.rect
            });
            Ok(())
        });
        steps.push(act(
            ask,
            &[
                me,
                style as u64,
                pair(place[0], place[1]),
                pair(place[2], place[3]),
                over as u64,
                owner as u64,
                more[0] as u64,
                more[1] as u64,
            ],
        ))
    }
    if !child && menu == 0 && (c.menu[0] != 0 || c.menu[1] != 0) {
        steps.push(act(window_step!(|w, m, a| w.load_menu(m, a[1], a[2])), &[me, c.module, c.menu[1]]));
        let keep: Act = window_step!(|w, m, a| {
            let menu = w.value(m) as u32;
            w.change(m, a[0] as u32, |x| x.menu = menu);
            Ok(())
        });
        steps.push(act(keep, &[me]))
    }
    if limited(style) {
        let b = limits(w, &w.win.windows[&h]);
        steps.push(send(h, 0x24, 0, Data::Block(b.into())));
        steps.push(act(window_step!(first_limits), &[me]))
    }
    steps.push(send(h, 0x81, 0, Data::Create(create.clone())));
    steps.push(act(window_step!(made), &[me, 1]));
    let join: Act = window_step!(|w, m, a| {
        if !w.win.windows.contains_key(&(a[1] as u32)) {
            w.only(m, vec![act(window_step!(free), &a), ends_with(0)]);
            return Ok(());
        }
        w.link(m, a[0] as u32, a[1] as u32, a[2] as u32);
        Ok(())
    });
    steps.push(act(join, &[me, over as u64, after as u64]));
    steps.push(act(window_step!(ime::follow), &[me]));
    steps.push(act(window_step!(first_inside), &[me]));
    steps.push(send(h, 1, 0, Data::Create(create)));
    steps.push(act(window_step!(made), &[me, 0]));
    if !(style & (CHILD | POPUP) == 0) {
        let tell: Act = window_step!(|w, m, a| {
            let Some(x) = w.win.windows.get(&(a[0] as u32)) else { return Err(Out::Raw(0)) };
            let s = sizes(w, x);
            w.next(m, s);
            Ok(())
        });
        steps.push(act(tell, &[me]))
    }
    if child && ex & EX_NOPARENTNOTIFY == 0 && !only_messages {
        steps.push(num(parent, 0x210, 1 | (menu as u16 as u64) << 16, me))
    }
    steps.push(act(
        window_step!(|w, m, a| {
            w.tell_event(m, event::CREATED, a[0] as u32, event::WINDOW, 0);
            Ok(())
        }),
        &[me],
    ));
    if style & (MINIMIZE | MAXIMIZE) != 0 {
        steps.push(act(window_step!(place::resize_state), &[me, if style & MINIMIZE != 0 { 7 } else { 3 }, 0]))
    }
    if style & VISIBLE != 0 {
        // with CW_USEDEFAULT as x, y is the show command
        let told = style & (CHILD | POPUP) == 0 && wished[0] == DEFAULT_PLACE && wished[1] != DEFAULT_PLACE;
        let cmd = if told { wished[1] as u16 as u64 } else { 5 };
        let show: Act = window_step!(|w, m, a| {
            let s = w.show_steps(a[0] as u32, a[1] as u32);
            w.next(m, s);
            Ok(())
        });
        steps.push(act(show, &[me, cmd]))
    }
    if !child && x_owner(w, h) == 0 {
        steps.extend(w.shell_step(m, 1, me, 0));
        w.shell_posts(m, 1, me)
    }
    let last: Act = window_step!(|w, m, a| {
        let there = w.win.windows.contains_key(&(a[0] as u32));
        w.set_value(m, if there { a[0] } else { 0 });
        Ok(())
    });
    steps.push(act(last, &[me]));
    w.run_steps(m, steps)
}

fn x_owner(w: &Windows, h: u32) -> u32 {
    w.win.windows.get(&h).map_or(0, |x| x.owner)
}

/// `WS_EX_WINDOWEDGE` follows from the other bits, whatever the program asks for.
pub fn with_edge(style: u32, ex: u32) -> u32 {
    let has = ex & EX_DLGMODALFRAME != 0 || ex & EX_STATICEDGE == 0 && style & (DLGFRAME | THICKFRAME) != 0;
    ex & !EX_WINDOWEDGE | if has { EX_WINDOWEDGE } else { 0 }
}

fn default_place(w: &Windows, mut p: [i32; 4], child: bool, style: u32) -> [i32; 4] {
    if child || style & POPUP != 0 {
        return p.map(|v| if v == DEFAULT_PLACE { 0 } else { v });
    }
    let n = w.win.windows.values().filter(|x| x.tid != 0 && x.style & (CHILD | POPUP) == 0).count() as i32 % 8;
    if p[0] == DEFAULT_PLACE {
        (p[0], p[1]) = (26 + n * 26, 26 + n * 26)
    }
    if p[2] == DEFAULT_PLACE {
        (p[2], p[3]) = (user::WIDTH * 3 / 4, (user::HEIGHT - user::TASKBAR) * 3 / 4)
    }
    p
}

fn first_limits(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let back = w.frame(m).back.clone();
    w.change(m, a[0] as u32, |x| {
        let s = within(&back, size(&x.rect));
        x.rect = [x.rect[0], x.rect[1], x.rect[0].wrapping_add(s[0]), x.rect[1].wrapping_add(s[1])];
        x.client = x.rect
    });
    Ok(())
}

fn made(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let h = a[0] as u32;
    if !w.win.windows.contains_key(&h) {
        return Err(Out::Raw(0));
    }
    let v = w.value(m);
    let no = if a[1] == 1 { v as u32 == 0 } else { v as u32 == u32::MAX };
    if no {
        let mut steps = if a[1] == 1 {
            vec![act(window_step!(free), &[h as u64])]
        } else {
            vec![act(window_step!(destroy), &[h as u64])]
        };
        steps.push(act(window_step!(|_, _, _| Err(Out::Raw(0))), &[]));
        w.next(m, steps)
    }
    Ok(())
}

pub fn first_inside(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let h = a[0] as u32;
    let Some(x) = w.win.windows.get(&h) else { return Err(Out::Raw(0)) };
    let keep: Act = window_step!(|w, m, a| {
        let back = w.frame(m).back.clone();
        if back.len() >= 16 {
            w.change(m, a[0] as u32, |x| x.client = rect_of(&back))
        }
        Ok(())
    });
    w.next(m, vec![send(h, callback::NCCALCSIZE, 0, Data::Block(rect_bytes(&x.rect).into())), act(keep, &a)]);
    Ok(())
}

pub fn destroy(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let h = a[0] as u32;
    let Some(x) = w.win.windows.get(&h).filter(|x| !x.dying).cloned() else { return Ok(()) };
    if w.queue(m).open_menu.as_ref().is_some_and(|o| o.owner == h) {
        let s = w.menu_ends(m).into_iter().chain([act(window_step!(destroy), &a)]).collect();
        w.next(m, s);
        return Ok(());
    }
    let mut steps = vec![];
    if x.style & CHILD != 0 && x.ex & EX_NOPARENTNOTIFY == 0 {
        steps.push(num(x.parent, 0x210, 2 | (x.id as u16 as u64) << 16, h as u64))
    }
    let owned: Vec<u32> = w
        .owned_by(h)
        .into_iter()
        .filter(|o| {
            w.win.windows.get(o).is_some_and(|o| o.tid == x.tid && !o.dying)
                && (h == w.ime_window(x.tid) || !w.of_ime(x.tid, *o))
        })
        .collect();
    for h in [h].into_iter().chain(owned.iter().rev().copied()) {
        w.change(m, h, |x| {
            x.dying = true;
            // read by IsWindowInDestroy
            x.state |= 0x80 << 32
        });
        let style = w.win.windows[&h].style;
        if style & VISIBLE != 0 {
            if style & CHILD != 0 {
                steps.push(num(h, 0x18, 0, 0))
            }
            steps.extend(w.place_steps(Pos::only(h, swp::NOZORDER | swp::NOACTIVATE | swp::HIDE)))
        }
        steps.push(act(window_step!(place::leave), &[h as u64]))
    }
    let last: Act = window_step!(|w, m, a| {
        let h = a[0] as u32;
        w.tell_event(m, event::DESTROYED, h, event::WINDOW, 0);
        let mut s = w.clipboard_loses(m, h);
        s.push(num(h, 2, 0, 0));
        s.push(act(
            window_step!(|w, m, a| {
                let below = w.win.below(a[0] as u32);
                w.next(m, below.into_iter().map(|c| num(c, 2, 0, 0)).collect());
                Ok(())
            }),
            &[a[0]],
        ));
        s.push(act(window_step!(ime::leaves), &[a[0]]));
        s.push(act(window_step!(free), &[a[0]]));
        if x_owner(w, h) == 0 && w.win.windows.get(&h).is_some_and(|x| x.style & CHILD == 0) {
            s.extend(w.shell_step(m, 2, a[0], 0));
            w.shell_posts(m, 2, a[0])
        }
        w.next(m, s);
        Ok(())
    });
    steps.extend(owned.into_iter().chain([h]).map(|h| act(last, &[h as u64])));
    w.next(m, steps);
    Ok(())
}

fn free(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let h = a[0] as u32;
    let Some(x) = w.win.windows.get(&h) else { return Ok(()) };
    let mut steps: Vec<Step> = x.children.iter().map(|c| act(window_step!(free), &[*c as u64])).collect();
    let leave: Act = window_step!(|w, m, a| {
        w.unlink(m, a[0] as u32);
        Ok(())
    });
    steps.push(act(leave, &[h as u64]));
    steps.push(num(h, 0x82, 0, 0));
    let gone: Act = window_step!(|w, m, a| {
        let h = a[0] as u32;
        let Some((at, extra)) = w.win.windows.get(&h).map(|x| (x.at, x.extra_at)) else { return Ok(()) };
        let heap = w.proc(m).desktop.map_or(0, |v| v.heap);
        w.remove_window(m, h);
        if extra != 0 {
            return w.free_extra(m, heap + at as u64, extra);
        }
        Ok(())
    });
    steps.push(act(gone, &a));
    w.next(m, steps);
    Ok(())
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserCreateWindowEx", create),
    ("UserDestroyWindow", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        if w.win.windows[&h].tid != m.tid() {
            return station::fail(w, m, station::DENIED);
        }
        let mut s = w.destroy_steps(m, h);
        s.push(ends_with(1));
        w.run_steps(m, s)
    }),
    ("UserSetWindowLong", |w, m, a| set_long(w, m, a, 4)),
    ("UserSetWindowLongPtr", |w, m, a| set_long(w, m, a, 8)),
    ("UserSetWindowWord", |w, m, a| set_long(w, m, a, 2)),
    ("UserSetWindowFNID", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let id = a[1] as u16;
        w.change(m, h, |x| if id & 0xc000 != 0 { x.fnid |= id } else { x.fnid = id });
        Err(Out::Raw(1))
    }),
    ("UserSetDialogPointer", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let at = w.win.windows[&h].extra_at;
        if at == 0 {
            return Err(Out::Raw(0));
        }
        m.cpu.write_u64(at + 8, a[1])?;
        w.change(m, h, |x| x.dialog = a[1] != 0);
        Err(Out::Raw(1))
    }),
    ("UserSetWindowState", |w, m, a| set_state(w, m, a, true)),
    ("UserClearWindowState", |w, m, a| set_state(w, m, a, false)),
    ("UserDefSetText", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let t = large(m, a[1])?;
        w.set_text(m, h, t.as_ref().map(|t| if let Kind::Name(n) = t { &**n } else { "" }));
        Err(Out::Raw(1))
    }),
    ("UserInternalGetWindowText", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let t = w.win.windows[&h].text.clone().unwrap_or_default();
        let mut b = encode(&t, false);
        b.truncate((a[2] as u32 as usize).saturating_sub(1).saturating_mul(2));
        let n = b.len() as u64 / 2;
        if a[2] as u32 != 0 {
            b.extend([0, 0]);
            m.cpu.write(a[1], &b)?
        }
        Err(Out::Raw(n))
    }),
    ("UserSetParent", set_parent),
    ("UserGetAncestor", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let messages = w.desk_of(m).messages;
        let x = &w.win.windows[&h];
        let mut top = if x.parent == 0 { 0 } else { w.win.top_of(h) };
        Err(Out::Raw(match a[1] as u32 {
            1 => x.parent as u64,
            2 => top as u64,
            3 if w.win.windows.get(&top).is_some_and(|t| t.style & CHILD != 0 && t.parent == messages) => {
                messages as u64
            }
            3 => {
                while let Some(o) = w.win.windows.get(&top).map(|t| t.owner).filter(|o| *o != 0) {
                    top = o
                }
                top as u64
            }
            _ => return station::fail(w, m, station::INVALID_PARAMETER),
        }))
    }),
    ("UserIsTopLevelWindow", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let root = w.desk_of(m).root;
        Err(Out::Raw((w.win.windows[&h].parent == root) as u64))
    }),
    ("UserQueryWindow", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let (pid, tid) = w.win.windows[&h].owner(w.around.number(info::CSRSS));
        let q = w.see_hands(tid);
        Err(Out::Raw(match a[1] as u32 {
            0 => pid as u64,
            1 => pid as u64,
            2 => tid as u64,
            3 => q.map_or(0, |q| q.active as u64),
            4 => q.map_or(0, |q| q.focus as u64),
            5 => 0,
            6 => pid as u64,
            7 => (w.win.windows.get(&w.win.front).map_or(0, |f| f.tid) == tid) as u64,
            8 => w.ime_window(tid) as u64,
            9 => w.first_input(m, tid) as u64,
            n => return unknown(format!("unsupported window query {n}")),
        }))
    }),
    ("UserFindWindowEx", find_window),
    ("UserBuildHwndList", list_windows),
    ("UserDWP_GetEnabledPopupOffset", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let usable = |o: &&u32| w.win.windows.get(o).is_some_and(|x| x.style & (VISIBLE | DISABLED) == VISIBLE);
        Err(Out::Raw(w.owned_by(h).iter().find(usable).map_or(0, |o| w.win.windows[o].at as u64)))
    }),
    ("UserSetProp", |w, m, a| set_prop(w, m, a[0], a[1] as u16, a[2])),
    ("UserSetProp2", |w, m, a| {
        let name = text(m, a[1])?;
        let Some(atom) = w.make_atom(&name) else { return station::fail(w, m, 8) };
        let out = set_prop(w, m, a[0], atom, a[2]);
        w.drop_atom(atom);
        out
    }),
    ("UserGetProp", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        Err(Out::Raw(w.win.windows[&h].props.get(&(a[1] as u16)).copied().unwrap_or(0)))
    }),
    ("UserGetProp2", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let name = text(m, a[1])?;
        let Some(atom) = w.atom_of(&name) else {
            return station::fail(w, m, if name.is_empty() { station::INVALID_NAME } else { station::NOT_FOUND });
        };
        Err(Out::Raw(w.win.windows[&h].props.get(&atom).copied().unwrap_or(0)))
    }),
    ("UserRemoveProp", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let old = w.win().windows.get_mut(&h).and_then(|x| x.props.remove(&(a[1] as u16)));
        if old.is_some() {
            w.drop_atom(a[1] as u16)
        }
        Err(Out::Raw(old.unwrap_or(0)))
    }),
    ("UserZapActiveAndFocus", |w, m, _| {
        let h = w.hands(m);
        (h.active, h.focus) = (0, 0);
        w.show_hands(m);
        Err(Out::Raw(1))
    }),
    ("UserSetLayeredWindowAttributes", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        if w.win.windows[&h].ex & EX_LAYERED == 0 || a[3] as u32 & !3 != 0 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        w.change(m, h, |x| x.layer = Some((a[1] as u32, a[2] as u8, a[3] as u32)));
        Err(Out::Raw(1))
    }),
    ("UserUpdateLayeredWindow", update_layer),
    ("UserAlterWindowStyle", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let mask = a[1] as u32;
        w.change(m, h, |x| x.style = x.style & !mask | a[2] as u32 & mask);
        Err(Out::Raw(0))
    }),
    ("UserGetControlBrush", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let x = &w.win.windows[&h];
        let to = if x.style & CHILD != 0 { x.parent } else { h };
        control_color(w, m, to, h, a[1], a[2] as u32)
    }),
    ("UserGetControlColor", |w, m, a| {
        let (to, h) = (w.hwnd(m, a[0])?, w.hwnd(m, a[1])?);
        control_color(w, m, to, h, a[2], a[3] as u32)
    }),
    ("UserFillWindow", |w, m, a| {
        let (to, h) = (w.hwnd(m, a[0])?, w.hwnd(m, a[1])?);
        w.window_over(h, None);
        let fill: Act = window_step!(|w, m, a| {
            let [cx, cy] = w.win.windows.get(&(a[0] as u32)).map_or([0; 2], |x| size(&x.client));
            let brush = w.value(m) as u32;
            let _ = w.brushed(m, a[1], brush, Some([0, 0, cx, cy]));
            Ok(())
        });
        let mut s = match a[3] {
            n if n <= 6 => color_steps(to, h, a[2], 0x132 + n as u32),
            n => vec![ends_with(n)],
        };
        s.push(act(fill, &[h as u64, a[2]]));
        w.run_steps(m, s)
    }),
    ("UserGetCPD", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let owner = if a[1] & 0x80 != 0 { w.win.windows[&h].class } else { h };
        let wanted = a[1] & 1 != 0;
        Err(Out::Raw(w.proc_as(m, a[2], !wanted, wanted, owner)))
    }),
];

fn control_color(w: &mut Windows, m: &mut Machine, to: u32, h: u32, dc: u64, msg: u32) -> R {
    w.run_steps(m, color_steps(to, h, dc, msg))
}

fn color_steps(to: u32, h: u32, dc: u64, msg: u32) -> Vec<Step> {
    // COLOR_WINDOW for edit controls and lists, COLOR_BTNFACE for the others
    let usual = gdi::color_brush(if matches!(msg, 0x133 | 0x134) { 5 } else { 15 });
    let or_usual: Act = window_step!(|w, m, a| {
        if w.value(m) == 0 {
            w.set_value(m, a[0])
        }
        Ok(())
    });
    vec![num(to, msg, dc, h as u64), act(or_usual, &[usual])]
}

fn set_long(w: &mut Windows, m: &mut Machine, a: &A, len: usize) -> R {
    let h = w.hwnd(m, a[0])?;
    let (i, v, ansi) = (a[1] as i32, a[2], a[3] as u32 != 0);
    let x = w.win.windows[&h].clone();
    if x.pid != m.pid() && !(x.console.is_some() && matches!(i, -16 | -20)) {
        return station::fail(w, m, station::DENIED);
    }
    if i >= 0 {
        if x.extra_at == 0 || i as usize + len > x.extra as usize {
            return station::fail(w, m, 1413);
        }
        let at = x.extra_at + i as u64;
        let mut old = [0; 8];
        old[..len].copy_from_slice(&m.cpu.read_vec(at, len)?);
        m.cpu.write(at, &v.to_le_bytes()[..len])?;
        return Err(Out::Raw(u64::from_le_bytes(old)));
    }
    let old = match i {
        -4 => {
            let (proc, kind) = w.real_proc(v).unwrap_or((v, ansi));
            w.change(m, h, |x| (x.proc, x.ansi) = (proc, kind));
            w.proc_as(m, x.proc, x.ansi, ansi, h)
        }
        -6 => {
            w.change(m, h, |x| x.module = v);
            x.module
        }
        -8 => {
            let owner = if v == 0 { 0 } else { w.hwnd(m, v)? };
            if x.style & CHILD != 0 {
                return reparent(w, m, h, v);
            }
            w.change(m, h, |x| x.owner = owner);
            x.owner as u64
        }
        -12 if x.style & CHILD != 0 => {
            w.change(m, h, |x| x.id = v);
            x.id
        }
        -12 => {
            w.change(m, h, |x| x.menu = v as u32);
            x.menu as u64
        }
        -21 => {
            w.change(m, h, |x| x.user = v);
            x.user
        }
        -2 => {
            w.change(m, h, |x| x.theme = v);
            x.theme
        }
        -16 | -20 => {
            let old = if i == -16 { x.style } else { x.ex };
            let new = v as u32;
            if i == -20 && new & !old & EX_NOREDIRECTION != 0 {
                return station::fail(w, m, station::INVALID_PARAMETER);
            }
            let index = i as i64 as u64;
            let b = |old: u32, new: u32| Data::Block(Bytes::new().u32(old).u32(new).0.into());
            let keep: Act = window_step!(|w, m, a| {
                let (h, i, old) = (a[0] as u32, a[1] as i32, a[2] as u32);
                let back = w.frame(m).back.clone();
                let new = back.get(4..8).map_or(a[3] as u32, |b| u32::from_le_bytes(b.try_into().unwrap()));
                let on_desktop =
                    w.win.windows.get(&h).and_then(|x| w.win.windows.get(&x.parent)).is_some_and(|p| p.parent == 0);
                let layered = on_desktop || w.procs[&m.pid()].wishes.eight();
                w.change(m, h, |x| {
                    if i == -16 {
                        x.style = new | if on_desktop { CLIPSIBLINGS } else { 0 }
                    } else {
                        // only SetWindowPos changes WS_EX_TOPMOST
                        x.ex = new & EX_KNOWN & !EX_TOPMOST & if layered { u32::MAX } else { !EX_LAYERED }
                            | x.ex & EX_TOPMOST;
                        if x.ex & EX_LAYERED == 0 {
                            x.layer = None
                        }
                    }
                    x.ex = with_edge(x.style, x.ex)
                });
                let now = w.win.windows.get(&h).map_or(0, |x| {
                    if i == -16 {
                        x.style
                    } else {
                        x.ex & !EX_WINDOWEDGE | new & EX_WINDOWEDGE
                    }
                });
                let b = Bytes::new().u32(old).u32(now).0;
                w.next(m, vec![send(h, 0x7d, a[1], Data::Block(b.into())), ends_with(old as u64)]);
                Ok(())
            });
            return w.run_steps(
                m,
                vec![send(h, 0x7c, index, b(old, new)), act(keep, &[h as u64, index, old as u64, new as u64])],
            );
        }
        _ => return station::fail(w, m, 1413),
    };
    Err(Out::Raw(old))
}

fn set_state(w: &mut Windows, m: &mut Machine, a: &A, on: bool) -> R {
    let h = w.hwnd(m, a[0])?;
    let (byte, bits) = (a[1] as u32 >> 8 & 0xff, a[1] as u32 & 0xff);
    let put = |v: &mut u32, n: u32| if on { *v |= bits << (n * 8) } else { *v &= !(bits << (n * 8)) };
    w.change(m, h, |x| match byte {
        0..=7 if on => x.state |= (bits as u64) << (byte * 8),
        0..=7 => x.state &= !((bits as u64) << (byte * 8)),
        8..=11 => put(&mut x.ex, byte - 8),
        12..=15 => put(&mut x.style, byte - 12),
        _ => {}
    });
    Err(Out::Raw(1))
}

fn set_prop(w: &mut Windows, m: &mut Machine, h: u64, atom: u16, v: u64) -> R {
    let h = w.hwnd(m, h)?;
    if atom == 0 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let old = w.win().windows.get_mut(&h).and_then(|x| x.props.insert(atom, v));
    if old.is_none() {
        w.hold_atom(atom)
    }
    Err(Out::Raw(1))
}

fn update_layer(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [_, _, to, room, from, _, _, blend, flags, _] = a[..10].try_into().unwrap();
    let h = w.hwnd(m, a[0])?;
    let x = &w.win.windows[&h];
    if x.ex & EX_LAYERED == 0 || x.layer.is_some() || flags as u32 & !0xf != 0 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let [mut at, mut s] = [w.origin(h).map(|v| v.wrapping_neg()), size(&x.rect)];
    at = [x.rect[0].wrapping_add(at[0]), x.rect[1].wrapping_add(at[1])];
    if to != 0 {
        at = unpair(m.cpu.read_u64(to)?)
    }
    if room != 0 {
        s = unpair(m.cpu.read_u64(room)?)
    }
    let nothing = to == 0 && room == 0 && from == 0;
    if nothing || from != 0 && flags & 2 != 0 && blend == 0 || s[0] <= 0 || s[1] <= 0 {
        return station::fail(w, m, station::GENERAL);
    }
    let o = w.origin(h);
    let r = [at[0].wrapping_add(o[0]), at[1].wrapping_add(o[1])];
    let old = w.win.windows[&h].client;
    w.change(m, h, |x| {
        x.rect = [r[0], r[1], r[0].wrapping_add(s[0]), r[1].wrapping_add(s[1])];
        x.client = x.rect
    });
    let client = w.inside_of(h, &w.win.windows[&h].rect);
    w.change(m, h, |x| x.client = client);
    w.shift_below(m, h, client[0].wrapping_sub(old[0]), client[1].wrapping_sub(old[1]));
    if from != 0 {
        let start = if a[5] != 0 { unpair(m.cpu.read_u64(a[5])?) } else { [0, 0] };
        let mix = if flags & 2 != 0 { m.cpu.read_u32(blend)?.to_le_bytes() } else { [0, 0, 255, 0] };
        let glass =
            surface::Glass { key: (flags & 1 != 0).then_some(a[6] as u32), alpha: mix[2], each: mix[3] & 1 != 0 };
        w.glass_from(m, h, from, start, glass)?
    }
    Err(Out::Raw(1))
}

fn set_parent(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    reparent(w, m, h, a[1])
}

fn reparent(w: &mut Windows, m: &mut Machine, h: u32, new: u64) -> R {
    let desk = w.desk_of(m);
    let to = match new as u32 {
        0 => desk.root,
        0xffff_fffd => desk.messages,
        _ => w.hwnd(m, new)?,
    };
    if w.win.under(to, h) {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let x = &w.win.windows[&h];
    let (old, visible, o) = (x.parent, x.style & VISIBLE != 0, w.origin(h));
    let at = [x.rect[0].wrapping_sub(o[0]), x.rect[1].wrapping_sub(o[1])];
    let mut s = if visible { w.show_steps(h, 0) } else { vec![] };
    let go: Act = window_step!(|w, m, a| {
        let h = a[0] as u32;
        w.link(m, h, a[1] as u32, 0);
        let s = w.place_steps(Pos {
            hwnd: h,
            after: 0,
            at: unpair(a[2]),
            size: [0; 2],
            flags: swp::NOSIZE | swp::NOZORDER,
        });
        w.next(m, s);
        Ok(())
    });
    s.push(act(go, &[h as u64, to as u64, pair(at[0], at[1])]));
    if visible {
        s.push(act(
            window_step!(|w, m, a| {
                let s = w.show_steps(a[0] as u32, 1);
                w.next(m, s);
                Ok(())
            }),
            &[h as u64],
        ))
    }
    s.push(ends_with(old as u64));
    w.run_steps(m, s)
}

fn find_window(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [parent, after, class, title, ..] = *a;
    let desk = w.desk_of(m);
    let class = if class == 0 { None } else { Some(class_name(m, class)?) };
    let class = class.filter(|c| !matches!(c, Kind::Atom(0)));
    let bar = match &class {
        Some(Kind::Name(n)) if parent == 0 => w.taskbar(m, n),
        _ => None,
    };
    let title = if title == 0 || m.cpu.read_u64(title + 8)? == 0 { None } else { Some(text(m, title)?) };
    let roots = match parent as u32 {
        0 if after == 0 => vec![desk.root, desk.messages],
        0 => vec![desk.root],
        0xffff_fffd => vec![desk.messages],
        _ => vec![w.hwnd(m, parent)?],
    };
    let mut all: Vec<u32> = roots.iter().flat_map(|r| w.win.windows[r].children.clone()).collect();
    all.extend(bar);
    if after != 0 {
        let after = w.hwnd(m, after)?;
        let at = all.iter().position(|h| *h == after).map_or(all.len(), |i| i + 1);
        all.drain(..at);
    }
    let fits = |h: &u32| {
        let kind = match (&class, w.win.class_of(*h)) {
            (Some(Kind::Atom(n)), Some(c)) => c.atom == *n,
            (Some(Kind::Name(n)), Some(c)) => c.name.eq_ignore_ascii_case(n) || win::atom_name(n) == Some(c.atom),
            (None, _) => true,
            _ => false,
        };
        kind && title.as_ref().is_none_or(|t| w.win.windows[h].text.as_deref().unwrap_or("").eq_ignore_ascii_case(t))
    };
    Err(Out::Raw(all.iter().copied().find(fits).unwrap_or(0) as u64))
}

fn list_windows(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [_, from, inside, _, tid, room, list, needed, ..] = *a;
    let desk = w.desk_of(m);
    let from = w.window(from).map_or(0, |x| x.hwnd);
    let tid = tid as u32;
    if from == 0 && tid != 0 && w.tasks.get(&tid).is_none_or(|t| t.ended) {
        return Ok(st::INVALID_PARAMETER);
    }
    let mut all = match from {
        0 if a[1] != 0 => return station::fail(w, m, 1400),
        0 => w.win.windows[&desk.root].children.clone(),
        h if inside as u32 != 0 => w.win.below(h),
        h => {
            let list = w.win.windows.get(&w.win.windows[&h].parent).map_or(vec![], |p| p.children.clone());
            list.into_iter().skip_while(|c| *c != h).collect()
        }
    };
    if tid != 0 {
        all.retain(|h| w.win.windows[h].tid == tid)
    }
    all.push(1);
    m.cpu.write_u32(needed, all.len() as u32)?;
    if (room as u32 as usize) < all.len() {
        return Ok(st::BUFFER_TOO_SMALL);
    }
    let b: Vec<u8> = all.iter().flat_map(|h| (*h as u64).to_le_bytes()).collect();
    m.cpu.write(list, &b)?;
    Ok(st::SUCCESS)
}

impl Windows {
    pub fn window_text(&self, h: u64) -> String {
        let Some(x) = self.window(h) else { return format!("{:#x}", h as u32) };
        let class = self.win.class_of(x.hwnd).map_or("", |c| &c.name);
        match x.text.as_deref() {
            Some(t) if !t.is_empty() => format!("{:#x} {class} {t:?}", x.hwnd),
            _ => format!("{:#x} {class}", x.hwnd),
        }
    }

    pub fn told_window(&self, m: &mut Machine, h: u32) {
        let Some(x) = self.win.windows.get(&h) else { return };
        let class = self.win.class_of(h).map_or("".into(), |c| c.name.clone());
        let title = x.text.clone().unwrap_or_default();
        m.event(What::Process { text: format!("shows the window {h:#x} \"{title}\" ({class})").into() })
    }
}
