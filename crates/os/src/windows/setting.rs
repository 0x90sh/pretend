//! Desktop queries with a fixed answer: settings, monitor, keyboard, DPI.

use super::callback::{act, Act};
use super::win::Rect;
use super::*;

pub const MONITOR: u32 = 0x1_0001;
/// The DPI-unaware context, which a program without a manifest has.
pub const UNAWARE: u32 = 0x6010;
const DPI: u64 = 96;

fn ok(_: &mut Windows, _: &mut Machine, _: &A) -> R {
    Err(Out::Raw(1))
}

fn no(_: &mut Windows, _: &mut Machine, _: &A) -> R {
    Err(Out::Raw(0))
}

pub const SCREEN: Rect = [0, 0, user::WIDTH, user::HEIGHT];
pub const WORK: Rect = [0, 0, user::WIDTH, user::HEIGHT - user::TASKBAR];

impl Windows {
    pub fn dots(&mut self, m: &mut Machine) -> u32 {
        let of = self.win.dpi.get(&m.pid()).copied().unwrap_or(UNAWARE);
        let teb = self.task(m).teb;
        m.cpu.read_u32(teb + 0x8e8).ok().filter(|v| *v != 0).unwrap_or(of)
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserSystemParametersInfo", params::parameters),
    ("UserSystemParametersInfoForDpi", params::parameters),
    ("UserGetDManipHookInitFunction", |_, m, a| {
        m.cpu.write(a[0], &wide0(r"C:\WINDOWS\System32\directmanipulation.dll"))?;
        m.cpu.write(a[1], &wide0("InitializeDManipHook"))?;
        Ok(1)
    }),
    ("UserDelegateInput", |w, m, a| if w.window(a[3]).is_some() { ok(w, m, a) } else { station::fail(w, m, 1400) }),
    ("UserUndelegateInput", |w, m, a| if w.window(a[0]).is_some() { ok(w, m, a) } else { station::fail(w, m, 1400) }),
    ("UserLoadUserApiHook", |w, m, _| {
        let load: Act = window_step!(|w, m, _| w.load_library(m, themes::DRAWS, "ThemeInitApiHook"));
        let done: Act = window_step!(|w, m, _| {
            let v = w.value(m);
            w.set_value(m, (v != 0) as u64);
            Ok(())
        });
        w.run_steps(m, vec![act(load, &[]), act(done, &[])])
    }),
    ("UserRegisterUserApiHook", no),
    ("UserUnregisterUserApiHook", no),
    ("UserRegisterLPK", ok),
    ("UserModifyUserStartupInfoFlags", ok),
    ("UserUpdatePerUserImmEnabling", ok),
    ("UserSetThreadInputBlocked", ok),
    ("UserCitSetInfo", |_, _, _| Ok(0)),
    ("UserGetProcessUIContextInformation", |_, m, a| {
        m.cpu.write_u64(a[1], 0)?;
        Err(Out::Raw(1))
    }),
    ("UserRemoteConnectState", |_, _, _| Err(Out::Raw(3))),
    ("UserMapDesktopObject", |w, m, a| {
        let h = a[0] as u32;
        let at = match w.handle_kind(a[0]) {
            win::WINDOW => w.win.windows.get(&h).map(|x| x.at),
            win::MENU => w.win.menus.get(&h).map(|x| x.at),
            _ => None,
        };
        let heap = w.proc(m).desktop.map_or(0, |v| v.heap);
        Err(Out::Raw(at.map_or(0, |at| heap + at as u64)))
    }),
    ("UserGetProcessDpiAwarenessContext", |w, m, a| {
        let pid = if a[0] == 0 { m.pid() } else { w.process(m, a[0], 0)? };
        Err(Out::Raw(if pid == m.pid() { w.dots(m) } else { w.win.dpi.get(&pid).copied().unwrap_or(UNAWARE) } as u64))
    }),
    ("UserSetProcessDpiAwarenessContext", |w, m, a| {
        let pid = m.pid();
        if w.win.dpi.contains_key(&pid) {
            return station::fail(w, m, station::DENIED);
        }
        w.win().dpi.insert(pid, a[0] as u32);
        for h in w.win.windows.values().filter(|x| x.pid == pid).map(|x| x.hwnd).collect::<Vec<_>>() {
            w.change(m, h, |x| x.dots = a[0] as u32)
        }
        Err(Out::Raw(1))
    }),
    ("UserGetDpiForCurrentProcess", |_, _, _| Err(Out::Raw(DPI))),
    ("UserGetSystemDpiForProcess", |_, _, _| Err(Out::Raw(DPI))),
    ("UserGetDpiForMonitor", |w, m, a| {
        if a[0] != MONITOR as u64 {
            return station::fail(w, m, 6);
        }
        if a[2] == 0 || a[3] == 0 {
            // ERROR_INVALID_ADDRESS
            return station::fail(w, m, 487);
        }
        m.cpu.probe_write(a[3], 4)?;
        m.cpu.write_u32(a[2], DPI as u32)?;
        m.cpu.write_u32(a[3], DPI as u32)?;
        Err(Out::Raw(1))
    }),
    // one bit per DPI value, in steps of 24 from 96
    ("UserGetActiveProcessesDpis", |_, _, _| Err(Out::Raw(2 << ((DPI - 96) / 24)))),
    ("UserIsNonClientDpiScalingEnabled", no),
    ("UserEnableNonClientDpiScaling", ok),
    ("UserEnableChildWindowDpiMessage", no),
    ("UserInheritWindowMonitor", ok),
    ("UserSetDialogControlDpiChangeBehavior", ok),
    ("UserLogicalToPhysicalPoint", ok),
    ("UserPhysicalToLogicalPoint", ok),
    ("UserLogicalToPerMonitorDPIPhysicalPoint", ok),
    ("UserPerMonitorDPIPhysicalToLogicalPoint", ok),
    ("UserGetOemBitmapSize", controls::size),
    ("UserBitBltSysBmp", controls::draw),
    ("UserSetSysColors", |w, m, _| {
        w.may_with_job(m, forbid::SETTINGS)?;
        w.partial(m, "the system colors stay unchanged");
        Err(Out::Raw(1))
    }),
    ("UserIsMouseInPointerEnabled", no),
    ("UserEnableMouseInPointer", ok),
    ("UserGetPointerDevices", |w, m, a| {
        if a[0] == 0 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        m.cpu.write_u32(a[0], 0)?;
        Err(Out::Raw(1))
    }),
    ("UserMessageBeep", |_, m, a| {
        let what = match a[0] as u32 & 0xf0 {
            0x10 => "an error",
            0x20 => "a question",
            0x30 => "a warning",
            0x40 => "information",
            _ => "a beep",
        };
        m.event(What::Process { text: format!("plays the system sound for {what}").into() });
        Err(Out::Raw(1))
    }),
    ("UserGetGuiResources", |w, m, a| {
        let Ok(pid) = w.process(m, a[0], 0) else { return station::fail(w, m, station::INVALID_PARAMETER) };
        let s = &w.win;
        let user = s.windows.values().filter(|x| x.pid == pid).count()
            + s.menus.values().filter(|x| x.pid == pid).count()
            + s.icons.values().filter(|x| x.pid == pid).count()
            + s.keys.values().filter(|x| x.pid == pid).count()
            + s.hooks.iter().filter(|x| x.pid == pid).count();
        match a[1] as u32 {
            0 | 2 => Err(Out::Raw(w.draw.count_of(pid) as u64)),
            1 | 4 => Err(Out::Raw(user as u64)),
            _ => station::fail(w, m, station::INVALID_PARAMETER),
        }
    }),
    ("UserWaitForInputIdle", |w, m, a| {
        const FAILED: u64 = u32::MAX as u64;
        const NO_WINDOWS: u32 = 1471;
        let pid = a[0] as u32;
        if !w.procs.contains_key(&pid) {
            let _ = station::fail(w, m, station::INVALID_HANDLE);
            return Err(Out::Raw(FAILED));
        }
        let peb = w.procs[&pid].peb;
        let kind = w.inside(m, pid, |_, m| m.cpu.read_u32(peb + 0x128)).unwrap_or(0);
        if kind != 2 {
            let _ = station::fail(w, m, NO_WINDOWS);
            return Err(Out::Raw(FAILED));
        }
        if w.is_idle(pid) {
            return Err(Out::Raw(0));
        }
        let limit = (a[1] as u32 != u32::MAX).then(|| m.now() + a[1] as u32 as u64 * 1_000_000);
        match w.sleep_until(m, sync::Cond::Idle(pid), false, limit, "a program to become idle".into()) {
            Out::St(s) if s == st::TIMEOUT => Err(Out::Raw(s as u64)),
            o => Err(o),
        }
    }),
    ("UserDisableProcessWindowsGhosting", ok),
    ("UserDisableProcessWindowFiltering", ok),
    ("UserSetProcessDefaultLayout", |w, m, a| {
        if a[0] as u32 > 1 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        w.proc(m).mirrored = a[0] as u32 == 1;
        Err(Out::Raw(1))
    }),
    ("UserGetProcessDefaultLayout", |w, m, a| {
        let v = w.proc(m).mirrored as u32;
        m.cpu.write_u32(a[0], v)?;
        Err(Out::Raw(1))
    }),
    ("UserShutdownBlockReasonCreate", |w, m, a| {
        let h = with_reason(w, m, a[0])?;
        let t = short_text(m, a[1])?;
        w.win().windows.get_mut(&h).unwrap().reason = Some(t.into());
        Err(Out::Raw(1))
    }),
    ("UserShutdownReasonDestroy", |w, m, a| {
        let h = with_reason(w, m, a[0])?;
        match w.win().windows.get_mut(&h).unwrap().reason.take() {
            Some(_) => Err(Out::Raw(1)),
            None => station::fail(w, m, station::INVALID_PARAMETER),
        }
    }),
    ("UserShutdownBlockReasonQuery", |w, m, a| {
        let h = with_reason(w, m, a[0])?;
        let Some(t) = w.win.windows[&h].reason.clone() else { return station::fail(w, m, station::INVALID_PARAMETER) };
        let t = to_wide(&t);
        let (room, need) = (m.cpu.read_u32(a[2])? as usize, t.len() / 2 + 1);
        if a[1] != 0 && room > 0 {
            let n = (need - 1).min(room - 1);
            m.cpu.write(a[1], &[&t[..n * 2], &[0, 0]].concat())?
        }
        m.cpu.write_u32(a[2], need as u32)?;
        Err(Out::Raw(1))
    }),
    ("UserLockWorkStation", |_, m, _| {
        m.event(What::Process { text: "locks the desktop".into() });
        Err(Out::Raw(1))
    }),
    ("UserUserHandleGrantAccess", forbid::grant),
    ("UserSetWindowCompositionTransition", |w, m, a| {
        w.hwnd(m, a[0])?;
        w.partial(m, dwm::NO_TRANSITION);
        Err(Out::Raw(1))
    }),
    ("UserConsoleControl", |w, m, a| {
        let [what, at, size, ..] = *a;
        match (what as u32, size as u32) {
            (5, 16) if at != 0 => {
                let h = m.cpu.read_u64(at).ok().filter(|_| at % 4 == 0).ok_or(Out::St(st::UNSUCCESSFUL))?;
                w.process(m, h, 0x200)?;
                Ok(st::SUCCESS)
            }
            (0..=6, 0..=1 | 5) | (5, _) => Err(Out::St(st::INVALID_PARAMETER)),
            (0..=6, n) => unknown(format!("unsupported console command {what} with {n} bytes")),
            _ => Err(Out::St(st::UNSUCCESSFUL)),
        }
    }),
    ("UserPrepareForLogoff", |w, m, _| {
        w.may_with_job(m, forbid::LEAVING)?;
        Err(Out::Raw(1))
    }),
    ("UserSetWindowContextHelpId", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        w.win().windows.get_mut(&h).unwrap().help = a[1] as u32;
        Err(Out::Raw(1))
    }),
    ("UserGetWindowContextHelpId", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        Err(Out::Raw(w.win.windows[&h].help as u64))
    }),
    ("UserSetMenuContextHelpId", |w, m, a| {
        let h = w.menu(m, a[0])?;
        w.win().menus.get_mut(&h).unwrap().help = a[1] as u32;
        w.show_menu(m, h);
        Err(Out::Raw(1))
    }),
    ("UserRegisterTouchHitTestingWindow", ok),
    ("UserRegisterPointerDeviceNotifications", |w, m, a| {
        if w.window(a[0]).is_some() {
            ok(w, m, a)
        } else {
            station::fail(w, m, 1400)
        }
    }),
    ("UserSetGestureConfig", ok),
    ("UserDwmWindowNotificationsEnabled", no),
    // DXGI format 87 (B8G8R8A8), flags, counter, adapter, surface. It is on no adapter, so Direct3D
    // presents with BitBlt
    ("UserHwndQueryRedirectionInfo", |w, m, a| {
        if w.window(a[0]).is_none() {
            return station::fail(w, m, 1400);
        }
        if m.cpu.read_u32(a[3])? < 32 {
            return station::fail(w, m, 122);
        }
        m.cpu.write(a[2], &Bytes::new().u32(87).u32(0).u64(0).u64(0).u64(a[0]).0)?;
        Err(Out::Raw(1))
    }),
    ("UserDoInitMessagePumpHook", ok),
    ("UserDoUninitMessagePumpHook", ok),
    ("UserGetCurrentInputMessageSource", |_, m, a| {
        m.cpu.write(a[0], &[0; 8])?;
        Err(Out::Raw(1))
    }),
    ("UserSetWindowFeedbackSetting", |w, m, a| {
        let (h, kind) = (w.hwnd(m, a[0])?, a[1] as u32);
        if !(1..=11).contains(&kind) || a[2] as u32 != 0 || !matches!((a[3] as u32, a[4]), (0, 0) | (4, 1..)) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let v = if a[4] != 0 { Some(m.cpu.read_u32(a[4])?) } else { None };
        let told = &mut w.win().windows.get_mut(&h).unwrap().feedback;
        told.remove(&kind);
        told.extend(v.map(|v| (kind, v)));
        Err(Out::Raw(1))
    }),
    ("UserGetWindowFeedbackSetting", |w, m, a| {
        let (h, kind) = (w.hwnd(m, a[0])?, a[1] as u32);
        let inherit = a[2] as u32 & 1 != 0;
        let up = std::iter::successors(Some(h), |h| w.win.windows.get(h).map(|x| x.parent)).take(if inherit {
            100
        } else {
            1
        });
        let v = up.filter_map(|h| w.win.windows.get(&h)?.feedback.get(&kind).copied()).next();
        let Some(v) = v else {
            m.cpu.write_u32(a[4], 0)?;
            return Err(Out::Raw(0));
        };
        if m.cpu.read_u32(a[3])? < 4 {
            return station::fail(w, m, 122);
        }
        m.cpu.write_u32(a[4], v)?;
        m.cpu.write_u32(a[3], 4)?;
        Err(Out::Raw(1))
    }),
];

fn short_text(m: &mut Machine, at: u64) -> Result<String, Out> {
    let mut b = vec![];
    while b.len() < 510 {
        let c = m.cpu.read_u16(at + b.len() as u64)?;
        if c == 0 {
            break;
        }
        b.extend(c.to_le_bytes())
    }
    Ok(from_wide(&b))
}

fn with_reason(w: &mut Windows, m: &mut Machine, h: u64) -> Result<u32, Out> {
    let h = w.hwnd(m, h)?;
    let x = &w.win.windows[&h];
    match (x.style & win::style::CHILD != 0, x.pid == m.pid()) {
        (true, _) => Err(w.no(m, station::INVALID_PARAMETER)),
        (_, false) => Err(w.no(m, station::DENIED)),
        _ => Ok(h),
    }
}

pub fn log_font(bold: bool) -> Vec<u8> {
    let b = Bytes::new()
        .u32(-12i32 as u32)
        .to(16)
        .u32(if bold { 700 } else { 400 })
        .u8(0)
        .u8(0)
        .u8(0)
        .u8(1)
        .u8(0)
        .u8(0)
        .u8(0)
        .u8(0);
    b.raw(&to_wide("Segoe UI")).to(0x5c).0
}

pub fn metrics() -> Vec<u8> {
    let f = log_font(false);
    let b = Bytes::new().u32(0x1f8).u32(1).u32(17).u32(17).u32(36).u32(22).raw(&f).u32(22).u32(22).raw(&f);
    b.u32(19).u32(19).raw(&f).raw(&f).raw(&f).u32(4).0
}
