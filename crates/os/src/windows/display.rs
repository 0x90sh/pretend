//! The display: monitors, modes, and the path from adapter to monitor.

use super::callback::{act, Act};
use super::setting::{MONITOR, SCREEN};
use super::*;

const NAME: &str = "\\\\.\\DISPLAY1";
pub const TARGET: u32 = 0x1100;
pub const HERTZ: u32 = 60;
const SIZES: [[i32; 2]; 18] = [
    [640, 480],
    [720, 480],
    [800, 600],
    [1024, 768],
    [1152, 864],
    [1280, 720],
    [1280, 768],
    [1280, 800],
    [1280, 960],
    [1280, 1024],
    [1360, 768],
    [1366, 768],
    [1440, 900],
    [1600, 900],
    [1600, 1024],
    [1680, 1050],
    [1920, 1080],
    [2560, 1440],
];

fn modes() -> impl Iterator<Item = [i32; 2]> {
    SIZES.into_iter().filter(|s| s[0] <= user::WIDTH && s[1] <= user::HEIGHT)
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserEnumDisplayMonitors", monitors),
    ("UserEnumDisplayDevices", devices),
    ("UserEnumDisplaySettings", settings),
    ("UserChangeDisplaySettings", change),
    ("UserGetDisplayConfigBufferSizes", |_, m, a| {
        if a[1] == 0 || !known(a[0] as u32) {
            return Ok(st::INVALID_PARAMETER);
        }
        m.cpu.write_u32(a[1], 1)?;
        Ok(st::SUCCESS)
    }),
    ("UserQueryDisplayConfig", config),
    ("UserDisplayConfigGetDeviceInfo", device_info),
];

fn monitors(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let clip = if a[1] == 0 { None } else { Some(win::read_rect(m, a[1])?) };
    let mut place = Some(SCREEN);
    if a[0] != 0 {
        let d = w.need_dc(m, a[0])?;
        place = w.dc_seen(&d).into_iter().reduce(|a, b| win::around(&a, &b))
    }
    if let Some(c) = clip {
        place = place.and_then(|p| win::both(&p, &c))
    }
    let Some(r) = place else { return Err(Out::Raw(1)) };
    let tell: Act = window_step!(|w, m, a| {
        w.monitor_proc(m, MONITOR as u64, a[0], [a[1] as i32, a[2] as i32, a[3] as i32, a[4] as i32], a[5], a[6])
    });
    let [x, y, right, bottom] = r.map(|v| v as u32 as u64);
    let answer: Act = window_step!(|w, m, _| {
        let v = w.value(m) as u32 != 0;
        w.set_value(m, v as u64);
        Ok(())
    });
    w.run_steps(m, vec![act(tell, &[a[0], x, y, right, bottom, a[3], a[2]]), act(answer, &[])])
}

fn device(m: &Machine, class: &str) -> Result<(devices::Device, String), Out> {
    let all = devices::list(&m.sys.world.me, &m.cpu.profile);
    let x = all.into_iter().find(|x| x.class == class).ok_or(Out::St(st::UNSUCCESSFUL))?;
    let path = x.interfaces.first().map_or(String::new(), |i| format!(r"\\?\{}", i.path));
    Ok((x, path))
}

fn is_ours(m: &mut Machine, at: u64) -> Result<bool, Out> {
    Ok(at == 0 || text(m, at)?.trim_end_matches('\0').eq_ignore_ascii_case(NAME))
}

fn devices(_: &mut Windows, m: &mut Machine, a: &A) -> R {
    let named = a[0] != 0;
    if a[1] as u32 != 0 || !is_ours(m, a[0])? {
        return Ok(st::UNSUCCESSFUL);
    }

    const CONTROL: &str = r"\Registry\Machine\System\CurrentControlSet\Control";
    const VIDEO: &str = "{6D0E1B5A-27C4-11F0-A1C3-806E6F6E6963}";
    let (x, path) = device(m, if named { "Monitor" } else { "Display" })?;
    let kind = x.id.rsplit_once('\\').map_or("", |p| p.0);
    // `EDD_GET_DEVICE_INTERFACE_NAME`, an adapter has none
    let interface = a[3] & 1 != 0;
    let (name, id, key, state) = if named {
        let id =
            if interface { path } else { format!(r"MONITOR\{}\{}", kind.rsplit('\\').next().unwrap_or(""), x.driver) };
        (format!(r"{NAME}\Monitor0"), id, format!(r"{CONTROL}\Class\{}", x.driver), 3)
    } else {
        (NAME.into(), if interface { String::new() } else { kind.into() }, format!(r"{CONTROL}\Video\{VIDEO}\0000"), 5)
    };
    let mut b = Bytes::new().to(0x348);
    b.put32(0, 0x348);
    b.put32(0x144, state);
    let desc = x.desc.rsplit(';').next().unwrap_or("");
    for (at, t) in [(4, &name[..]), (0x44, desc), (0x148, &id), (0x248, &key)] {
        let t = to_wide(t);
        let n = t.len().min(0xfe);
        b.0[at..at + n].copy_from_slice(&t[..n])
    }
    let len = (m.cpu.read_u32(a[2])? as usize).min(0x348);
    m.cpu.write(a[2] + 4, &b.0[4..len.max(4)])?;
    Ok(st::SUCCESS)
}

fn settings(_: &mut Windows, m: &mut Machine, a: &A) -> R {
    let size = match a[1] as u32 {
        0xffff_fffe | u32::MAX => Some([user::WIDTH, user::HEIGHT]),
        n => modes().nth(n as usize),
    };
    let Some([wide, high]) = size.filter(|_| is_ours(m, a[0]).unwrap_or(false)) else { return Ok(st::UNSUCCESSFUL) };
    let mut b = Bytes::new().raw(&to_wide("cdd")).to(0xdc);
    for (at, v) in [
        (0x40, 0x401_0401),
        (0x44, 0xdc),
        (0x48, 0x5c_00a0),
        (0xa4, 0x60_0000),
        (0xa8, 32),
        (0xac, wide as u32),
        (0xb0, high as u32),
        (0xb8, HERTZ),
    ] {
        b.put32(at, v)
    }
    m.cpu.write(a[2], &b.0)?;
    Ok(st::SUCCESS)
}

fn change(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    const TEST: u64 = 2;
    const BAD_MODE: i32 = -2;
    const BAD_NAME: i32 = -5;
    if !is_ours(m, a[0])? {
        return Err(Out::Raw(BAD_NAME as u32 as u64));
    }
    // `DISP_CHANGE_FAILED`
    if w.forbids(m, forbid::SCREEN) {
        let _ = w.no(m, station::DENIED);
        return Err(Out::Raw(-1i32 as u32 as u64));
    }
    if !w.is_interactive(m) {
        return Err(Out::Raw(-1i32 as u32 as u64));
    }
    if a[1] == 0 {
        return Err(Out::Raw(0));
    }
    let b = m.cpu.read_vec(a[1], 0xdc)?;
    let n = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let field = |bit: u32, at: usize, other: u32| if n(0x48) & bit != 0 { n(at) } else { other };
    let size = [field(0x8_0000, 0xac, user::WIDTH as u32) as i32, field(0x10_0000, 0xb0, user::HEIGHT as u32) as i32];
    let fits = modes().any(|s| s == size)
        && matches!(field(0x4_0000, 0xa8, 32), 0 | 32)
        && matches!(field(0x40_0000, 0xb8, HERTZ), 0 | 1 | HERTZ);
    if !fits {
        return Err(Out::Raw(BAD_MODE as u32 as u64));
    }
    if a[2] & TEST == 0 && size != [user::WIDTH, user::HEIGHT] {
        w.partial(m, "the screen size stays the same when a program requests another one")
    }
    Err(Out::Raw(0))
}

fn known(flags: u32) -> bool {
    matches!(flags & 7, 1 | 2 | 4) && flags & !0x77 == 0
}

fn config(_: &mut Windows, m: &mut Machine, a: &A) -> R {
    const ACTIVE: u64 = 0xe10d_f408_0182_0b8f;
    const HDMI: u32 = 5;
    const RGB: u32 = 21;
    let [flags, count, to, _, topology, ..] = *a;
    if !known(flags as u32) || (flags & 4 != 0) != (topology != 0) || count == 0 || m.cpu.read_u32(count)? == 0 {
        return Ok(st::INVALID_PARAMETER);
    }
    let (wide, high) = (user::WIDTH as u32, user::HEIGHT as u32);
    let mut b = Bytes::new().u64(ACTIVE).u64(0).u64(card::LUID as u64).u32(0).u32(TARGET).raw(&signal());
    b = b.u32(HDMI).u32(HDMI).u32(wide).u32(high).u32(RGB).u32(0).u32(1).u32(1).to(0x7c).u32(wide).u32(high);
    b = b.to(0x94).u32(wide).u32(high).to(0xc4).u32(HERTZ).u32(1).u32(HERTZ).u32(1).u32(1);
    m.cpu.write(to, &b.0)?;
    m.cpu.write_u32(count, 1)?;
    if topology != 0 {
        m.cpu.write_u32(topology, 1)?
    }
    Ok(st::SUCCESS)
}

fn signal() -> Vec<u8> {
    let (wide, high) = (user::WIDTH as u32, user::HEIGHT as u32);
    let (all_x, all_y) = (wide + 280, high + 45);
    let b = Bytes::new().u64(all_x as u64 * all_y as u64 * HERTZ as u64).u32(all_y * HERTZ).u32(1).u32(HERTZ).u32(1);
    b.u32(wide).u32(high).u32(all_x).u32(all_y).u32(255).u32(1).0
}

fn device_info(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (kind, size) = (m.cpu.read_u32(a[0])? as i32, m.cpu.read_u32(a[0] + 4)?);
    let (card, id) = (m.cpu.read_u64(a[0] + 8)?, m.cpu.read_u32(a[0] + 16)?);
    if card != card::LUID as u64 {
        return Ok(st::UNSUCCESSFUL);
    }
    if kind == -21 && size == 0x808 {
        m.cpu.write(a[0] + 20, &card::name().0)?;
        return Ok(st::SUCCESS);
    }
    let name = |t: &str, n: usize| Bytes::new().raw(&to_wide(t)).to(n * 2).0;
    let (len, of, b) = match kind {
        1 => (84, 0, name(NAME, 32)),
        2 => {
            let (x, path) = device(m, "Monitor")?;
            let own = x.name.split_once('(').map_or("", |n| n.1.trim_end_matches(')'));
            let code =
                x.id.split('\\').nth(1).filter(|c| c.len() == 7 && c.is_ascii()).ok_or(Out::St(st::UNSUCCESSFUL))?;
            let maker = code.bytes().take(3).fold(0u16, |n, c| n << 5 | (c & 0x1f) as u16).swap_bytes();
            let product = u16::from_str_radix(&code[3..], 16).unwrap_or(0);
            let b =
                Bytes::new().u32(5).u32(5).u16(maker).u16(product).u32(0).raw(&name(own, 64)).raw(&name(&path, 128));
            (420, TARGET, b.0)
        }
        3 => (80, TARGET, Bytes::new().u32(user::WIDTH as u32).u32(user::HEIGHT as u32).u32(0).raw(&signal()).0),
        4 => (276, id, name(&device(m, "Display")?.1, 128)),
        6 => (24, TARGET, 5u32.to_le_bytes().to_vec()),
        7 => (24, TARGET, vec![0; 4]),
        9 => (32, TARGET, Bytes::new().u32(0).u32(0).u32(8).0),
        11 => (24, TARGET, 1000u32.to_le_bytes().to_vec()),
        5 | 8 | 10 => {
            w.partial(m, "the screen settings stay the same when a program changes them");
            return Ok(st::SUCCESS);
        }
        _ => return Ok(st::NOT_SUPPORTED),
    };
    if size != len || id != of {
        return Ok(st::UNSUCCESSFUL);
    }
    m.cpu.write(a[0] + 20, &b)?;
    Ok(st::SUCCESS)
}
