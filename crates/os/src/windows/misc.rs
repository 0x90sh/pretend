//! System calls that fit no other module: languages, time, power, tracing, hard errors, and requests
//! a normal user may not make.

use super::*;
use crate::vfs::Id;

const CRASHES: &str = "e46eead8-0c54-4489-9898-8fa79d059e0e";

pub const CALLS: &[(&str, Call)] = &[
    ("GetNlsSectionPtr", nls_section),
    ("InitializeNlsFiles", |w, m, a| {
        [a[0], a[1], a[2]]
            .iter()
            .zip([8, 4, 8])
            .filter(|x| *x.0 != 0)
            .try_for_each(|(at, n)| m.cpu.probe_write(*at, n))?;
        let (at, len) = map_file(w, m, "System32/locale.nls")?;
        m.cpu.write_u64(a[0], at)?;
        m.cpu.write_u32(a[1], 0x409)?;
        if a[2] != 0 {
            m.cpu.write_u64(a[2], len)?
        }
        Ok(st::SUCCESS)
    }),
    ("QueryDefaultLocale", |_, m, a| put32(m, a[1], 0x409)),
    ("QueryDefaultUILanguage", |w, m, a| put16(m, a[0], w.sys.lang.0)),
    ("QueryInstallUILanguage", |w, m, a| put16(m, a[0], w.sys.lang.0)),
    ("SetDefaultLocale", |w, m, _| {
        w.partial(m, "the system language stays unchanged");
        Ok(st::SUCCESS)
    }),
    ("SetDefaultUILanguage", |w, m, _| {
        w.partial(m, "the system language stays unchanged");
        Ok(st::SUCCESS)
    }),
    ("IsUILanguageComitted", |_, _, _| Ok(st::SUCCESS)),
    ("GetMUIRegistryInfo", |_, _, _| Err(Out::St(st::OBJECT_NAME_NOT_FOUND))),
    ("QueryPerformanceCounter", |w, m, a| {
        let _ = w;
        if a[1] != 0 {
            m.cpu.probe_write(a[1], 8)?;
        }
        m.cpu.write_u64(a[0], counter(m))?;
        if a[1] != 0 {
            m.cpu.write_u64(a[1], 10_000_000)?;
        }
        Ok(st::SUCCESS)
    }),
    ("QuerySystemTime", |_, m, a| {
        let t = filetime(m.unix());
        m.cpu.write_u64(a[0], t)?;
        Ok(st::SUCCESS)
    }),
    ("QueryTimerResolution", |w, m, a| {
        let now = if w.fine_timer { 10_000 } else { 156_250 };
        put32(m, a[0], 156_250)?;
        put32(m, a[1], 5_000)?;
        put32(m, a[2], now)
    }),
    ("SetTimerResolution", |w, m, a| {
        m.cpu.probe_write(a[2], 4)?;
        w.set_fine_timer(m, a[1] as u8 != 0 && a[0] as u32 <= 100_000);
        put32(m, a[2], if w.fine_timer { 10_000 } else { 156_250 })
    }),
    ("QueryAuxiliaryCounterFrequency", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
    ("ConvertBetweenAuxiliaryCounterAndPerformanceCounter", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
    ("TraceControl", trace_control),
    ("TraceEvent", |_, m, a| match a[1] as u32 & 0x7fff_ffff {
        0x700 if m.cpu.read_vec(a[0], 16)? == rpc::uuid(CRASHES) => Ok(st::SUCCESS),
        0x700 => Err(Out::St(st::WMI_ALREADY_DISABLED)),
        _ => Err(Out::St(st::INVALID_HANDLE)),
    }),
    ("ApphelpCacheControl", apphelp),
    ("ManageHotPatch", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
    ("QueryDebugFilterState", |_, _, _| Ok(st::SUCCESS)),
    ("SetDebugFilterState", |_, _, _| Err(Out::St(st::ACCESS_DENIED))),
    ("SystemDebugControl", |_, _, _| Err(Out::St(st::DEBUGGER_INACTIVE))),
    ("QueryLicenseValue", license),
    ("QuerySecurityPolicy", |_, _, _| Err(Out::St(st::NOT_FOUND))),
    ("PowerInformation", power),
    ("SetThreadExecutionState", |w, m, a| {
        let new = a[0] as u32;
        // ES_SYSTEM_REQUIRED, ES_DISPLAY_REQUIRED, ES_AWAYMODE_REQUIRED; the last one needs
        // ES_CONTINUOUS
        if new & !0x8000_0043 != 0 || new & 0x40 != 0 && new >> 31 == 0 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        put32(m, a[1], 0x8000_0000 | w.task(m).awake)?;
        if new >> 31 != 0 {
            w.task(m).awake = new
        }
        Ok(st::SUCCESS)
    }),
    ("GetDevicePowerState", |w, m, a| {
        w.handle(m, a[0])?;
        put32(m, a[1], 1)
    }),
    ("IsSystemResumeAutomatic", |_, _, _| Ok(st::SUCCESS)),
    ("IsOneCoreTransformMode", |_, _, _| Ok(st::SUCCESS)),
    ("RaiseHardError", hard_error),
    ("SetDefaultHardErrorPort", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("AllocateUuids", uuids),
    ("SetUuidSeed", |_, _, _| Err(Out::St(st::ACCESS_DENIED))),
    ("FlushWriteBuffer", |_, _, _| Ok(st::SUCCESS)),
    ("LoadDriver", |w, m, a| driver(w, m, a[0], true)),
    ("UnloadDriver", |w, m, a| driver(w, m, a[0], false)),
    ("ShutdownSystem", |w, m, _| w.refused(m, "shut the system down".into())),
    ("InitiatePowerAction", |w, m, _| w.refused(m, "change the power state".into())),
    ("SetSystemPowerState", |w, m, _| w.refused(m, "change the power state".into())),
    ("SetSystemTime", |w, m, _| w.refused(m, "set the clock".into())),
    ("DisplayString", |w, m, _| w.refused(m, "write to the boot screen".into())),
    ("CreatePagingFile", |w, m, _| w.refused(m, "create a page file".into())),
    ("SetSystemEnvironmentValue", |w, m, _| w.refused(m, "change the firmware settings".into())),
    ("QuerySystemEnvironmentValue", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("QuerySystemEnvironmentValueEx", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("EnumerateSystemEnvironmentValuesEx", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("EnumerateBootEntries", |_, _, _| Err(Out::St(st::ACCESS_DENIED))),
    ("QueryBootEntryOrder", |_, _, _| Err(Out::St(st::ACCESS_DENIED))),
    ("QueryBootOptions", |_, _, _| Err(Out::St(st::ACCESS_DENIED))),
    ("SetLdtEntries", |_, _, _| Err(Out::St(st::NOT_IMPLEMENTED))),
    ("VdmControl", |_, _, _| Err(Out::St(st::NOT_IMPLEMENTED))),
];

pub fn put32(m: &mut Machine, at: u64, v: u32) -> R {
    m.cpu.write_u32(at, v)?;
    Ok(st::SUCCESS)
}

fn put16(m: &mut Machine, at: u64, v: u16) -> R {
    m.cpu.write(at, &v.to_le_bytes())?;
    Ok(st::SUCCESS)
}

/// The value ntdll computes from the time stamp counter and the shared page at 0x7ffea000.
pub fn counter(m: &Machine) -> u64 {
    let p = &m.cpu.profile;
    ((p.cycles(m.cpu.tsc()) as u128 * load::counter_scale(p) as u128) >> 64) as u64
}

fn driver(w: &mut Windows, m: &mut Machine, name: u64, load: bool) -> R {
    const LOAD_DRIVER: u32 = 10;
    let path = text(m, name)?;
    let name = path.rsplit('\\').next().unwrap_or("").to_string();
    let may = w.acting(m).rights.iter().any(|(r, on)| *r == LOAD_DRIVER && on & 2 != 0);
    if !may {
        return w.refused(m, format!("{} the driver {path}", if load { "load" } else { "unload" }));
    }
    if w.again.is_none() {
        m.event(What::Process { text: format!("{} the driver {name}", if load { "loads" } else { "unloads" }).into() });
        if let crate::kernel::load::Wanted::Refused(s) = w.driver_wanted(m, &name, load, None) {
            return Err(Out::St(s));
        }
    } else if let Some(s) = w.driver_end(&name) {
        return match (load, s) {
            (true, st::SUCCESS) => Ok(s),
            (true, s) => Err(Out::St(s)),
            (false, st::SUCCESS) if w.driver_leaves(&name) => Ok(st::SUCCESS),
            (false, st::SUCCESS) => Err(Out::St(st::INVALID_DEVICE_REQUEST)),
            _ => Ok(st::SUCCESS),
        };
    }
    Err(w.sleep_until(m, sync::Cond::Driver(name.as_str().into()), false, None, format!("the driver {name}")))
}

impl Windows {
    fn refused(&mut self, m: &mut Machine, what: String) -> R {
        m.event(What::Process { text: format!("tried to {what}, not allowed").into() });
        Err(Out::St(st::PRIVILEGE_NOT_HELD))
    }

    pub fn set_fine_timer(&mut self, m: &mut Machine, on: bool) {
        if self.fine_timer != on {
            self.fine_timer = on;
            self.ticked = 0;
            self.tick(m);
            m.yield_now()
        }
    }
}

pub fn find_nls(m: &Machine, path: &str) -> Result<Id, Out> {
    m.sys.world.files.find(&format!("/C:/Windows/{path}")).ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))
}

fn map_file(w: &mut Windows, m: &mut Machine, path: &str) -> Result<(u64, u64), Out> {
    let node = find_nls(m, path)?;
    let d = m.file_whole(node).ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
    let name = format!(r"{}\Windows\{}", root::VOLUME, path.replace('/', "\\"));
    let (pid, len) = (m.pid(), d.len() as u64);
    Ok((w.system_file(m, pid, d, node, &name), len.next_multiple_of(pretend_core::mem::PAGE)))
}

fn nls_section(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[3], 8)?;
    if a[4] != 0 {
        m.cpu.probe_write(a[4], 4)?
    }
    let data = a[1] as u32;
    let path = match a[0] as u32 {
        9 => "Globalization/Sorting/SortDefault.nls".into(),
        10 | 14 => "System32/l_intl.nls".into(),
        11 => format!("System32/C_{data:03}.NLS"),
        12 => {
            let name = match data {
                1 => "normnfc.nls",
                2 => "normnfd.nls",
                5 => "normnfkc.nls",
                6 => "normnfkd.nls",
                13 => "normidna.nls",
                _ => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
            };
            format!("System32/{name}")
        }
        _ => return Err(Out::St(st::INVALID_PARAMETER_1)),
    };
    let (at, len) = map_file(w, m, &path)?;
    m.cpu.write_u64(a[3], at)?;
    if a[4] != 0 {
        m.cpu.write_u32(a[4], len as u32)?
    }
    Ok(st::SUCCESS)
}

fn trace_control(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [code, input, in_len, out, out_len, needed, ..] = *a;
    let (in_len, out_len) = (in_len as u32, out_len as u32);
    if needed != 0 {
        m.cpu.probe_write(needed, 4)?;
    }
    // the top bit marks a 32-bit caller
    let given = match code as u32 & 0x7fff_ffff {
        15 => {
            if in_len < 0xa0 || out_len < 0xa0 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            let b = m.cpu.read_vec(input, 0xa0)?;
            m.cpu.probe_write(out, 0xa0)?;
            let id = w.new_obj(Ob::Plain("EtwRegistration"));
            let h = w.new_handle(m, id, 0xfff, 0);
            m.cpu.write(out, &b)?;
            m.cpu.write_u64(out + 0x18, h)?;
            0xa0
        }
        16 | 17 | 18 | 26 | 27 | 30 | 31 | 43 | 47 => 0,
        1..=6 | 10..=14 | 19..=25 => return Err(Out::St(st::ACCESS_DENIED)),
        8 => {
            let b: Vec<u8> = Bytes::new().u64(m.cpu.random()).u64(m.cpu.random()).0;
            if out_len < 16 {
                return Err(Out::St(st::BUFFER_TOO_SMALL));
            }
            m.cpu.write(out, &b)?;
            16
        }
        42 => {
            if out_len < 4 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            m.cpu.write_u32(out, 128)?;
            4
        }
        c => return unknown(format!("unsupported trace request {c} with {in_len} bytes in, {out_len} bytes out")),
    };
    if needed != 0 {
        m.cpu.write_u32(needed, given)?;
    }
    Ok(st::SUCCESS)
}

fn apphelp(_: &mut Windows, _: &mut Machine, a: &A) -> R {
    match a[0] as u32 {
        0 | 7 => Err(Out::St(st::NOT_FOUND)),
        1..=6 | 8..=12 => Ok(st::SUCCESS),
        c => unknown(format!("unsupported compatibility request {c}")),
    }
}

fn license(_: &mut Windows, m: &mut Machine, a: &A) -> R {
    let v: u32 = match text(m, a[0])?.as_str() {
        "Kernel-ProductInfo" => 48,
        "Kernel-MUI-Number-Allowed" => 1000,
        "Kernel-MUI-Language-Allowed" => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
        "Security-SPP-GenuineLocalStatus" => 1,
        "WindowsExperience-WinPE" | "Kernel-NonGenuineNotificationType" => 0,
        "TabletPCPlatformInput-core-EnableTouchUI" | "Microsoft.Windows.Desktop" => 1,
        _ => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
    };
    if a[1] != 0 {
        m.cpu.write_u32(a[1], reg::DWORD)?;
    }
    m.cpu.write_u32(a[4], 4)?;
    if (a[3] as u32) < 4 {
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    put32(m, a[2], v)
}

/// Power settings a program can subscribe to: GUID, the WNF state name that announces changes, and
/// the current value.
const POWER: [(&str, u64, Option<u32>); 15] = [
    ("02731015-4510-4526-99e6-e5a17ebd1aea", 0x41c6_4e6d_a3bd_4945, Some(1)),
    ("6fe69556-704a-47a0-8f24-c28d936fda47", 0x41c6_4e6d_a3bc_a145, Some(1)),
    ("2b84c20e-ad23-4ddf-93db-05ffbd7efca5", 0x41c6_4e6d_a3a8_5145, Some(1)),
    ("5d3e9a59-e9d5-4b00-a6bd-ff34ff516548", 0x41c6_4e6d_a3bc_7145, Some(0)),
    ("e00958c0-c213-4ace-ac77-fecced2eeea5", 0x41c6_4e6d_a3bc_a945, Some(0)),
    ("3c0f4548-c03f-4c4d-b9f2-237ede686376", 0x41c6_4e6d_a3bd_f145, Some(0)),
    ("786e8a1d-b427-4344-9207-09e70bdcbea9", 0x41c6_4e6d_a3bd_4145, Some(0)),
    ("515c31d8-f734-163d-a0fd-11a08c91e8f1", 0x41c6_4e6d_a3d7_b945, Some(0)),
    ("9d7815a6-7ee4-497e-8888-515a05f02364", 0x41c6_4e6d_040e_1145, Some(0)),
    ("245d8541-3943-4422-b025-13a784f679b7", 0x41c6_4e6d_a3bc_c945, None),
    ("31f9f286-5084-42fe-b720-2b0264993763", 0x41c6_4e6d_a3f8_5145, None),
    ("7bc4a2f9-d8fc-4469-b07b-33eb785aaca0", 0x41c6_4e6d_040e_0145, Some(120)),
    ("3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e", 0x41c6_4e6d_040e_0945, Some(0)),
    ("29f6c1db-86da-48c5-9fdb-f2b67b1f44da", 0x41c6_4e6d_040e_1945, Some(0)),
    ("be337238-0d82-4146-a960-4f3749d470c7", 0x41c6_4e6d_040e_2145, Some(2)),
];

const POLICY: &[(usize, u32)] = &[
    (0, 1),
    (4, 6),
    (16, 2),
    (28, 2),
    (40, 1),
    (48, 2),
    (68, 4),
    (72, 4),
    (76, 4),
    (80, 1),
    (92, 1),
    (96, 1),
    (100, 5),
    (104, 3),
    (112, 1),
    (116, 4),
    (124, 10),
    (136, 1),
    (140, 4),
    (164, 4),
    (188, 4),
    (212, 1200),
];

fn power(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [level, input, in_len, out, out_len, ..] = *a;
    let level = level as u32;
    let given = input != 0 && in_len as u32 != 0;
    if matches!(level, 0 | 1) && given {
        return w.refused(m, "change the power-saving rules".into());
    }
    if level == 16 && given {
        return Err(Out::St(st::PRIVILEGE_NOT_HELD));
    }
    if matches!(level, 23 | 65) && given {
        return Err(Out::St(st::PRIVILEGE_NOT_HELD));
    }
    if matches!(level, 0 | 1 | 4 | 5 | 8 | 9 | 12 | 14..=16 | 23 | 46 | 65 | 66 | 75)
        && (given && level != 46 || out == 0 || out_len as u32 == 0)
    {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let b = match level {
        // SYSTEM_POWER_POLICY
        0 | 1 | 8 => {
            let mut b = Bytes::new().to(232);
            for (i, v) in POLICY {
                b.0[*i..i + 4].copy_from_slice(&u32::to_le_bytes(*v))
            }
            b
        }
        4 => {
            let mut b = Bytes::new().to(76);
            for (i, v) in [(0, 1), (1, 1), (3, 1), (5, 1), (6, 1), (8, 1), (9, 1), (18, 1), (24, 1)] {
                b.0[i] = v
            }
            b
        }
        5 => Bytes::new().u8(1).to(32),
        // ADMINISTRATOR_POWER_POLICY
        9 => Bytes::new().u32(2).u32(5).u32(0).u32(u32::MAX).u32(0).u32(u32::MAX),
        46 if in_len < 2 || m.cpu.read_n(input, 2)? != 0 => return Err(Out::St(st::INVALID_PARAMETER)),
        11 | 46 => {
            let base = m.cpu.profile.model().speeds().0;
            (0..m.cpu.profile.cores)
                .fold(Bytes::new(), |b, i| b.u32(i).u32(base).u32(base).u32(base).u32(3).u32(2 + i % 2))
        }
        12 => Bytes::new().u32(90).u32(0).u32(0).u32(0),
        14 | 15 => Bytes::new().u64(0),
        66 => Bytes::new().u8(0),
        16 => Bytes::new().u32(0x8000_0000),
        23 => [(1, 1), (4, 0x13)].iter().fold(Bytes::new().u32(36), |b, (state, why)| {
            let mut states = [0; 8];
            states[*state] = 1;
            b.raw(&states).u32(*why).u32(0)
        }),
        43 | 44 if input == 0 || in_len < [0x28, 0x18][level as usize - 43] => {
            return Err(Out::St(st::BUFFER_TOO_SMALL))
        }
        43 => {
            let id = w.new_obj(Ob::Power([0; 4]));
            Bytes::new().u64(w.new_handle(m, id, 0, 0))
        }
        44 => {
            let b = m.cpu.read_vec(input, 0x18)?;
            let e = w.handle(m, u64::from_le_bytes(b[..8].try_into().unwrap()))?;
            let kind = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
            let Some(Ob::Power(all)) = w.objs.get_mut(e.obj).map(|o| &mut o.kind) else {
                return Err(Out::St(st::OBJECT_TYPE_MISMATCH));
            };
            let Some(n) = all.get_mut(kind) else { return Err(Out::St(st::INVALID_PARAMETER)) };
            if b[12] == 0 && *n == 0 {
                return Err(Out::St(st::NOT_SUPPORTED));
            }
            *n = if b[12] != 0 { n.saturating_add(1) } else { *n - 1 };
            let what = [
                "that the screen stays on",
                "that the system stays awake",
                "that the system keeps running while it appears to sleep",
                "that the program keeps running",
            ][kind];
            let text = if b[12] != 0 { "requests" } else { "no longer requests" };
            m.event(What::Process { text: format!("{text} {what}").into() });
            return Ok(st::SUCCESS);
        }
        67 | 75 | 76 => Bytes::new().u32(1),
        65 => Bytes::new().u8(1),
        58 if input == 0 => {
            w.own_state(0x41c6_4e6d_a3bc_6945);
            Bytes::new().u64(0x41c6_4e6d_a3bc_6945)
        }
        58 | 59 if in_len as u32 >= 16 => {
            let id = rpc::uuid_text(&m.cpu.read_vec(input, 16)?);
            let Some((_, name, now)) = POWER.iter().find(|p| p.0 == id) else {
                return Err(Out::St(if level == 58 { st::NOT_FOUND } else { st::INVALID_PARAMETER }));
            };
            w.own_state(*name);
            let three = now.map(|v| Bytes::new().u32(1).u32(4).u32(v).0.repeat(3));
            if level == 58 {
                if let (Some(b), false) = (three, w.wnf.contains_key(name)) {
                    w.wnf.insert(*name, (1, b.into()));
                }
                Bytes::new().u64(*name)
            } else {
                Bytes::new().u32(36).raw(&three.ok_or(Out::St(st::BUFFER_TOO_SMALL))?)
            }
        }
        94 if given => Bytes::new(),
        94 => return Err(Out::St(st::INVALID_PARAMETER)),
        c if c >= 100 => return Err(Out::St(st::INVALID_PARAMETER)),
        87 if input != 0 => {
            let sort = m.cpu.read_u32(input)?;
            if sort == 63 && Windows::in_kernel(m) {
                m.note("a driver requests the kernel's power-saving functions for input devices, which are reported as not available", Sure::Partial);
                return Err(Out::St(st::NOT_SUPPORTED));
            }
            return unknown(format!("unsupported power information class 87 with internal query {sort}"));
        }
        c => return unknown(format!("unsupported power information class {c}")),
    };
    if (out_len as u32 as usize) < b.0.len() {
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    m.cpu.write(out, &b.0)?;
    Ok(st::SUCCESS)
}

fn hard_error(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [status, count, mask, params, options, response, ..] = *a;
    let status = status as u32 & !0x1000_0000;
    m.cpu.probe_write(response, 4)?;
    if options as u32 == 6 {
        return w.refused(m, format!("stop the system with a blue screen, {}", show::status(status as u64)));
    }
    let mut parts = vec![];
    for i in 0..(count as u32).min(5) as u64 {
        let v = m.cpu.read_u64(params + i * 8)?;
        parts.push(if mask >> i & 1 != 0 { text(m, v)? } else { format!("{v:#x}") })
    }
    let mut what = show::status(status as u64).to_string();
    if parts.iter().any(|p| !p.is_empty()) {
        what = format!("{what}: {}", parts.join(", "))
    }
    m.event(What::Process { text: format!("the system shows an error message, {what}").into() });
    // the simulated answer by box type: OK, OK/Cancel, Abort/Retry/Ignore, Yes/No and so on
    let answer = [6, 6, 2, 8, 8, 7, 0, 6, 3].get(options as u32 as usize).copied().unwrap_or(6);
    put32(m, response, answer)
}

fn uuids(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    [8, 4, 4, 6].iter().zip(a).try_for_each(|(n, at)| m.cpu.probe_write(*at, *n))?;
    let t = filetime(m.unix()) + 5_748_192_000_000_000;
    m.cpu.write_u64(a[0], t)?;
    m.cpu.write_u32(a[1], 0x9c40)?;
    m.cpu.write_u32(a[2], 0x1b21 + (w.luid as u32 & 0xff))?;
    m.cpu.write(a[3], &m.sys.world.me.mac.clone())?;
    Ok(st::SUCCESS)
}
