//! Geometry queries for window frames, scroll bars, lists and menus, and drawing calls that have no
//! visible effect here.

use super::callback::{act, num, send, Act, Data};
use super::focus::PLAIN;
use super::msg::ends_with;
use super::place::MENU_HEIGHT;
use super::update::dcx;
use super::win::{rect_bytes, size, style::*};
use super::*;

const BAR: i32 = 17;
const HIDDEN: u32 = 0x8000;
const NO_USE: u32 = 1;

fn yes(_: &mut Windows, _: &mut Machine, _: &A) -> R {
    Err(Out::Raw(1))
}

fn nothing(_: &mut Windows, _: &mut Machine, _: &A) -> R {
    Err(Out::Raw(0))
}

fn no_touch(w: &mut Windows, m: &mut Machine, _: &A) -> R {
    station::fail(w, m, station::INVALID_PARAMETER)
}

fn no_handle(w: &mut Windows, m: &mut Machine, _: &A) -> R {
    station::fail(w, m, station::INVALID_HANDLE)
}

fn no_window(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.hwnd(m, a[0])?;
    Err(Out::Raw(0))
}

fn drawn(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.hwnd(m, a[0])?;
    Err(Out::Raw(1))
}

fn frame(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    w.draw_frame(m, h);
    Err(Out::Raw(1))
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserDrawCaption", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let r = win::read_rect(m, a[2])?;
        w.draw_title(m, h, a[1], r, None, 0, a[3] as u32)
    }),
    ("UserDrawCaptionTemp", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let r = win::read_rect(m, a[2])?;
        let t = if a[5] != 0 { Some(text(m, a[5])?) } else { None };
        w.draw_title(m, h, a[1], r, t, a[4] as u32, a[6] as u32)
    }),
    ("UserDrawAnimatedRects", yes),
    ("UserDrawMenuBarTemp", |w, m, a| {
        w.hwnd(m, a[0])?;
        Err(Out::Raw(MENU_HEIGHT as u64))
    }),
    ("UserPaintDesktop", |w, m, a| w.brushed(m, a[0], gdi::color_brush(1) as u32, None)),
    ("UserPrintWindow", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        w.need_dc(m, a[1])?;
        let (inside, x) = (a[2] & 1 != 0, &w.win.windows[&h]);
        let [cx, cy] = size(if inside { &x.client } else { &x.rect });
        let from = w.new_window_dc(m, h, if inside { 0 } else { dcx::WINDOW }, None);
        let r = blits::copied(w, m, a[1], [0, 0, cx, cy], from, [0, 0]);
        w.release_dc(m, from);
        r
    }),
    ("UserRedrawFrame", frame),
    ("UserRedrawFrameAndHook", frame),
    ("UserRedrawTitle", frame),
    ("UserSoundSentry", yes),
    ("UserResetDblClk", nothing),
    ("UserUpdateClientRect", nothing),
    ("UserTraceLoggingSendMixedModeTelemetry", nothing),
    ("UserGetRequiredCursorSizes", nothing),
    ("UserIsTouchWindow", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let how = w.win.windows[&h].touch;
        if let (Some(f), true) = (how, a[1] != 0) {
            m.cpu.write_u32(a[1], f)?
        }
        Err(Out::Raw(how.is_some() as u64))
    }),
    ("UserCompositionInputSinkLuidFromPoint", |w, m, a| {
        let [kind, point, size, luid, matrix, ..] = *a;
        let read = m.cpu.read(point, &mut [0; 8]).and_then(|_| m.cpu.read(size, &mut [0; 8]));
        if !matches!(kind as u32, 0 | 6) || read.is_err() {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        for (at, n) in [(luid, 8), (matrix, 64)] {
            if at != 0 && m.cpu.write(at, &[0; 64][..n]).is_err() {
                return station::fail(w, m, station::INVALID_PARAMETER);
            }
        }
        Err(Out::Raw(0))
    }),
    ("UserIsChildWindowDpiMessageEnabled", no_window),
    ("UserIsWindowBroadcastingDpiToChildren", no_window),
    ("UserIsWindowGDIScaledDpiMessageEnabled", no_window),
    ("UserIsWindowDisplayChangeSuppressed", no_window),
    ("UserIsResizeLayoutSynchronizationEnabled", no_window),
    ("UserEnableWindowGDIScaledDpiMessage", drawn),
    ("UserEnableResizeLayoutSynchronization", drawn),
    ("UserSuppressWindowDisplayChange", drawn),
    ("UserLogicalToPhysicalDpiPointForWindow", drawn),
    ("UserPhysicalToLogicalDpiPointForWindow", drawn),
    ("UserEnableMouseInPointerForWindow", drawn),
    ("UserModifyWindowTouchCapability", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        if a[1] as u32 > 3 {
            return station::fail(w, m, 1004);
        }
        w.win().windows.get_mut(&h).unwrap().touch = (a[2] as u32 != 0).then_some(a[1] as u32);
        Err(Out::Raw(1))
    }),
    ("UserSetWindowMessageCapability", drawn),
    ("UserSetSystemCursor", yes),
    ("UserEnableMouseInputForCursorSuppression", yes),
    ("UserLW_LoadFonts", nothing),
    ("UserRegisterPointerInputTarget", |w, m, a| {
        w.hwnd(m, a[0])?;
        station::fail(w, m, station::DENIED)
    }),
    ("UserGetGestureConfig", no_touch),
    ("UserEnableMouseInPointerForThread", yes),
    ("UserBroadcastImeShowStatusChange", nothing),
    ("UserGetPointerType", no_touch),
    ("UserGetPointerCursorId", no_touch),
    ("UserGetPointerInfoList", no_touch),
    ("UserGetPointerDevice", no_touch),
    ("UserGetPointerDeviceProperties", no_touch),
    ("UserGetPointerDeviceRects", no_touch),
    ("UserGetPointerDeviceCursors", no_touch),
    ("UserGetTouchInputInfo", no_handle),
    ("UserGetGestureInfo", no_handle),
    ("UserGetGestureExtArgs", no_handle),
    ("UserGetAutoRotationState", |_, m, a| {
        // AR_NOSENSOR
        m.cpu.write_u32(a[0], 0x10)?;
        Err(Out::Raw(1))
    }),
    ("UserGetDisplayAutoRotationPreferences", |_, m, a| {
        m.cpu.write_u32(a[0], 0)?;
        Err(Out::Raw(1))
    }),
    ("UserGetUnpredictedMessagePos", |w, _, _| {
        let at = w.win.cursor;
        Err(Out::Raw((at[0] as u16 as u32 | (at[1] as u16 as u32) << 16) as u64))
    }),
    ("UserCheckWindowThreadDesktop", |w, m, a| {
        w.hwnd(m, a[0])?;
        Err(Out::Raw(1))
    }),
    ("UserArrangeIconicWindows", |w, m, a| {
        w.hwnd(m, a[0])?;
        Err(Out::Raw(0))
    }),
    ("UserGetWindowMinimizeRect", |w, m, a| {
        w.hwnd(m, a[0])?;
        m.cpu.write(a[1], &rect_bytes(&[0; 4]))?;
        Err(Out::Raw(1))
    }),
    ("UserEnsureDpiDepSysMetCacheForPlateau", yes),
    ("UserScaleSystemMetricForDPIWithoutCache", |_, _, a| Err(Out::Raw(user::scaled(a[0] as u32, a[1] as u32) as u64))),
    ("UserGetCurrentDpiInfoForWindow", |w, m, a| {
        w.hwnd(m, a[0])?;
        Err(Out::Raw(1))
    }),
    ("UserGetLayeredWindowAttributes", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let x = &w.win.windows[&h];
        if x.ex & EX_LAYERED == 0 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let Some((color, alpha, flags)) = x.layer else { return Err(Out::Raw(0)) };
        if a[1] != 0 {
            m.cpu.write_u32(a[1], color)?
        }
        if a[2] != 0 {
            m.cpu.write(a[2], &[alpha])?
        }
        if a[3] != 0 {
            m.cpu.write_u32(a[3], flags)?
        }
        Err(Out::Raw(1))
    }),
    ("UserGetScrollBarInfo", scroll_bar),
    ("UserGetComboBoxInfo", combo),
    ("UserGetListBoxInfo", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let x = &w.win.windows[&h];
        if ask::control(x, "") != ask::Control::List {
            return w.run_steps(m, vec![num(h, 0x1b2, 0, 0)]);
        }
        // LBS_MULTICOLUMN
        if x.style & 0x200 == 0 {
            return w.run_steps(m, vec![num(h, 0x18b, 0, 0)]);
        }
        let rows: Act = window_step!(|w, m, a| {
            let rows = a[0] / w.value(m).max(1);
            w.set_value(m, rows.max(1));
            Ok(())
        });
        let tall = size(&x.client)[1].max(0) as u64;
        w.run_steps(m, vec![num(h, 0x1a1, 0, 0), act(rows, &[tall])])
    }),
    ("UserDragDetect", |w, m, a| {
        w.hwnd(m, a[0])?;
        Err(Out::Raw(0))
    }),
    ("UserGetTopLevelWindow", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        Err(Out::Raw(w.win.top_of(h) as u64))
    }),
    ("UserValidateHandleSecure", |w, m, a| {
        let ours = w.window(a[0]).is_none_or(|x| !w.not_ours(m, x));
        Err(Out::Raw((ours && w.handle_kind(a[0]) != 0) as u64))
    }),
    ("UserGetHDevName", |_, m, a| {
        let mut b = to_wide(r"\\.\DISPLAY1");
        b.resize(64, 0);
        m.cpu.write(a[1], &b)?;
        Err(Out::Raw(1))
    }),
    ("UserSetVisible", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let on = a[1] as u32 & 1 != 0;
        w.change(m, h, |x| x.style = if on { x.style | VISIBLE } else { x.style & !VISIBLE });
        Err(Out::Raw(1))
    }),
    ("UserMinMaximize", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let mut s = w.show_steps(h, a[1] as u32);
        s.push(ends_with(1));
        w.run_steps(m, s)
    }),
    ("UserSwitchToThisWindow", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let mut s = w.activate_steps(m, h, PLAIN);
        s.push(ends_with(1));
        w.run_steps(m, s)
    }),
    ("UserShowOwnedPopups", |w, m, a| {
        let (h, show) = (w.hwnd(m, a[0])?, a[1] as u32 != 0);
        let mut s = w.owned_steps(m, h, show);
        s.push(ends_with(1));
        w.run_steps(m, s)
    }),
    ("UserBuildPropList", |w, m, a| {
        let h = w.hwnd(m, a[0]).map_err(|_| Out::St(st::INVALID_HANDLE))?;
        let props = &w.win.windows[&h].props;
        let n = props.len() as u32;
        let b = props.iter().fold(Bytes::new(), |b, (atom, v)| b.u64(*v).u16(*atom).pad(8));
        m.cpu.write_u32(a[3], n)?;
        if (a[1] as u32) < n {
            return Err(Out::St(st::BUFFER_TOO_SMALL));
        }
        m.cpu.write(a[2], &b.0)?;
        Ok(0)
    }),
    ("UserGetWindowProcessHandle", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let pid = w.win.windows[&h].pid;
        let o = w.procs[&pid].obj;
        Err(Out::Raw(w.new_handle(m, o, a[1] as u32, 0)))
    }),
    ("UserSetClassWord", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let (i, id) = (a[1] as i32, w.win.windows[&h].class);
        let c = w.win().classes.get_mut(&id).unwrap();
        let old = match usize::try_from(i).ok().and_then(|i| c.extra.get_mut(i..i + 2)) {
            Some(b) => {
                let old = u16::from_le_bytes([b[0], b[1]]);
                b.copy_from_slice(&(a[2] as u16).to_le_bytes());
                old
            }
            None => return station::fail(w, m, 1413),
        };
        w.show_class(m, id);
        Err(Out::Raw(old as u64))
    }),
    ("UserGetMouseMovePointsEx", |w, m, _| station::fail(w, m, 1171)),
];

fn scroll_bar(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    if m.cpu.read_u32(a[2])? != 0x3c {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let x = &w.win.windows[&h];
    let c = x.client;
    let (upright, r, there) = match a[1] as i32 {
        // OBJID_VSCROLL, OBJID_HSCROLL, or the window itself
        -5 => (true, [c[2], c[1], c[2] + BAR, c[3]], x.style & VSCROLL != 0),
        -6 => (false, [c[0], c[3], c[2], c[3] + BAR], x.style & HSCROLL != 0),
        -4 => (x.style & 1 != 0, x.rect, true),
        _ => return station::fail(w, m, station::INVALID_PARAMETER),
    };
    let numbers = x.scroll[if a[1] as i32 == -4 { 1 } else { upright as usize }];
    let ([first, last], useful) = frames::thumb(numbers, if upright { r[3] - r[1] } else { r[2] - r[0] });
    let state = if there { 0 } else { HIDDEN };
    let useless = if useful { 0 } else { NO_USE };
    let b = Bytes::new().u32(0x3c).raw(&rect_bytes(&r)).u32(BAR as u32).u32(first as u32).u32(last as u32).u32(0);
    m.cpu.write(a[2], &b.u32(state | useless).u32(state).u32(state).u32(state).u32(state).u32(state).0)?;
    Err(Out::Raw(1))
}

fn combo(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    const LEN: u32 = 0x40;
    let h = w.hwnd(m, a[0])?;
    if m.cpu.read_u32(a[1])? != LEN {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let x = w.win.windows[&h].clone();
    if ask::control(&x, "") == ask::Control::Combo {
        let [cx, cy] = size(&x.client);
        let named = |h: &&u32, name: &str| w.win.class_of(**h).is_some_and(|c| c.name.eq_ignore_ascii_case(name));
        let edit = x.children.iter().find(|h| named(h, "edit")).copied().unwrap_or(0);
        let mut all = w.win.windows.values().filter(|l| l.tid == x.tid && l.born == h).map(|l| l.hwnd);
        let list = all.find(|l| named(&l, "combolbox")).unwrap_or(0);
        let simple = x.style & 3 == 1;
        let (button, field) = if simple {
            let bottom = w.win.windows.get(&edit).map_or(cy - 3, |e| e.rect[3] - x.client[1]);
            ([0; 4], [3, 3, cx - 3, bottom])
        } else if x.ex & 0x5000 != 0 {
            ([3, 2, BAR + 3, cy - 2], [BAR + 4, 3, cx - 2, cy - 3])
        } else {
            ([cx - BAR - 2, 2, cx - 2, cy - 2], [3, 3, cx - BAR - 3, cy - 3])
        };
        let b = Bytes::new().u32(LEN).raw(&rect_bytes(&field)).raw(&rect_bytes(&button)).u32(if simple {
            HIDDEN
        } else {
            0
        });
        let b = [h, edit, list].into_iter().fold(b, |b, h| b.u64(h as u64));
        m.cpu.write(a[1], &b.0)?;
        return Err(Out::Raw(1));
    }
    let told: Act = window_step!(|w, m, a| {
        let back = w.frame(m).back.clone();
        if w.value(m) != 0 && back.len() == LEN as usize {
            m.cpu.write(a[0], &back)?
        }
        Ok(())
    });
    let ask = Data::Block(Bytes::new().u32(LEN).to(LEN as usize).0.into());
    w.run_steps(m, vec![send(h, 0x164, 0, ask), act(told, &[a[1]])])
}
