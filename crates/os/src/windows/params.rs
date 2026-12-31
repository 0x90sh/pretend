//! `SystemParametersInfo`: the desktop settings. Values set by a program are kept while the machine
//! runs.

use super::callback::{act, num, Step};
use super::msg::{self, ends_with};
use super::setting::WORK;
use super::win::rect_bytes;
use super::*;

#[derive(Clone, Copy, PartialEq)]
enum By {
    Number,
    Pointer,
    No,
}
use By::*;

/// The `SPI_GET*` code, the default value, the matching `SPI_SET*` code, and how a new value is
/// passed.
#[rustfmt::skip]
const NUMBERS: &[(u32, u32, u32, By)] = &[
    (1, 1, 2, Number),
    (5, 1, 6, Number),
    (0xa, 31, 0xb, Number),
    (0xe, 600, 0xf, Number),
    (0x10, 1, 0x11, Number),
    (0x12, 1, 0x13, Number),
    (0x16, 1, 0x17, Number),
    (0x19, 1, 0x1a, Number),
    (0x1b, 0, 0x1c, Number),
    (0x23, 1, 0x24, Number),
    (0x26, 1, 0x25, Number),
    (0x38, 0, 0x39, Number),
    (0x44, 0, 0x45, Number),
    (0x46, 0, 0x47, Number),
    (0x4a, 1, 0x4b, Number),
    (0x4f, 0, 0x51, Number),
    (0x50, 0, 0x52, Number),
    (0x53, 0, 0x55, Number),
    (0x54, 0, 0x56, Number),
    (0x5e, 0, 0x5d, Number),
    (0x5f, 0, 0x60, Number),
    (0x62, 4, 0x63, Number),
    (0x64, 4, 0x65, Number),
    (0x66, 400, 0x67, Number),
    (0x68, 3, 0x69, Number),
    (0x6a, 400, 0x6b, Number),
    (0x6c, 3, 0x6d, Number),
    (0x6e, 1, 0x6f, Number),
    (0x70, 10, 0x71, Pointer),
    (0x72, 0, 0x61, Number),
    (0x76, 0, 0x77, Number),
    (0x78, 5000, 0x79, Number),
    (0x7a, 20000, 0x7b, Number),
    (0x7c, 5000, 0x7d, Number),
    (0x7e, 0, 0x7f, Number),
    (0x80, 30, 0x81, Number),
    (0x82, 1, 0x83, Number),
    (0x84, 0, 0x85, Number),
    (0x86, 30, 0x87, Number),
    (0x88, 0, 0x89, Number),
    (0x8a, 30, 0x8b, Number),
    (0x8c, 1, 0x8d, Number),
    (0x8e, 1, 0x8f, Number),
    (0x90, 1, 0x91, Number),
    (0x1000, 0, 0x1001, Pointer),
    (0x1002, 1, 0x1003, Pointer),
    (0x1004, 1, 0x1005, Pointer),
    (0x1006, 1, 0x1007, Pointer),
    (0x1008, 1, 0x1009, Pointer),
    (0x100a, 0, 0x100b, Pointer),
    (0x100c, 0, 0x100d, Pointer),
    (0x100e, 1, 0x100f, Pointer),
    (0x1012, 1, 0x1013, Pointer),
    (0x1014, 1, 0x1015, Pointer),
    (0x1016, 1, 0x1017, Pointer),
    (0x1018, 1, 0x1019, Pointer),
    (0x101a, 0, 0x101b, Pointer),
    (0x101c, 0, 0x101d, Pointer),
    (0x101e, 0, 0x101f, Pointer),
    (0x1020, 0, 0x1021, Pointer),
    (0x1022, 1, 0x1023, Pointer),
    (0x1024, 1, 0x1025, Pointer),
    (0x1026, 1, 0x1027, Pointer),
    (0x103e, 1, 0x103f, Pointer),
    (0x1040, 0, 0x1041, Pointer),
    (0x1042, 1, 0x1043, Pointer),
    (0x1048, 1, 0x1049, Pointer),
    (0x104a, 0, 0x104b, Pointer),
    (0x104c, 0, 0x104d, Pointer),
    (0x104e, 0, 0x104f, Pointer),
    (0x1050, 0, 0x1051, Pointer),
    (0x2000, 200_000, 0x2001, Pointer),
    (0x2002, 0, 0x2003, Pointer),
    (0x2004, 7, 0x2005, Pointer),
    (0x2006, 1, 0x2007, Pointer),
    (0x2008, 1200, 0x2009, Pointer),
    (0x200a, 2, 0x200b, Pointer),
    (0x200c, 1400, 0x200d, Pointer),
    (0x200e, 1, 0x200f, Pointer),
    (0x2010, 1, 0x2011, Pointer),
    (0x2012, 1, 0x2013, Pointer),
    (0x2014, 0, 0x2015, Pointer),
    (0x2016, 5, 0x2017, Pointer),
    (0x2018, 1, 0x2019, Pointer),
    (0x201a, 0x1f, 0x201b, Pointer),
    (0x201c, 2, 0x201d, Pointer),
    (0x201e, 0x23, 0x201f, Pointer),
    (0x2020, 0, 0x2021, Pointer),
    (0x2022, 5000, 0x2023, Pointer),
    (0x2024, 1, 0x2025, Pointer),
    (0x59, 0x409_0409, 0, No),
    (0x5c, 0, 0, No),
];

fn sized(which: u32, wide: bool) -> Option<(Vec<u8>, u32)> {
    let b = Bytes::new();
    Some(match which {
        0x29 => (setting::metrics(), 0x2a),
        0x2b => (b.u32(20).u32(154).u32(0).u32(0).u32(8).0, 0x2c),
        0x2d => (b.u32(0x6c).u32(75).u32(75).u32(1).raw(&setting::log_font(false)).0, 0x2e),
        0x32 => (b.u32(24).u32(0x7e).u32(1000).u32(1000).u32(500).u32(0).0, 0x33),
        0x34 => (b.u32(8).u32(0x3e).0, 0x35),
        0x36 => (b.u32(28).u32(0x3e).u32(80).u32(3000).u32(0).u32(0).u32(0).0, 0x37),
        0x3a => (b.u32(8).u32(0x1fe).0, 0x3b),
        0x3c => (b.u32(12).u32(0x3).u32(300_000).0, 0x3d),
        0x3e => (b.to(if wide { 0x28 } else { 0x1c }).0, 0x3f),
        0x40 => (b.u32(if wide { 0x38 } else { 0x30 }).u32(2).to(if wide { 0x38 } else { 0x30 }).0, 0x41),
        0x42 => (b.u32(if wide { 16 } else { 12 }).u32(0x7e).to(if wide { 16 } else { 12 }).0, 0x43),
        0x48 => (b.u32(8).u32(1).0, 0x49),
        0x74 => (b.u32(12).u32(0).u32(0x409).0, 0x75),
        _ => return None,
    })
}

fn sets(which: u32, wide: bool, at: u64) -> bool {
    match which {
        4 | 0x14 | 0x1d..=0x22 | 0x2f | 0x4c | 0x4d | 0x57 | 0x58 | 0x5a | 0x5b if which != 0x1f => true,
        0xd | 0x18 => at == 0,
        _ => {
            NUMBERS.iter().any(|n| n.2 == which && n.3 != No)
                || (0x29..=0x74).any(|q| sized(q, wide).is_some_and(|s| s.1 == which))
        }
    }
}

pub fn parameters(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (which, number, at) = (a[0] as u32, a[1] as u32, a[2]);
    let wide = w.proc(m).bits != 32;
    if sets(which, wide, at) {
        w.may_with_job(m, forbid::SETTINGS)?;
        w.interactive(m)?
    }
    let give = |w: &mut Windows, m: &mut Machine, b: &[u8]| -> R {
        if at == 0 || m.cpu.write(at, b).is_err() {
            return station::fail(w, m, 998);
        }
        Err(Out::Raw(1))
    };
    let kept = |w: &Windows, which: u32| w.win.params.get(&which).cloned();
    if let Some((which, v, ..)) = NUMBERS.iter().find(|n| n.0 == which) {
        let v = kept(w, *which).unwrap_or(v.to_le_bytes().to_vec());
        return give(w, m, &v);
    }
    if let Some((which, .., by)) = NUMBERS.iter().find(|n| n.2 == which && n.3 != No) {
        let v = if *by == Number { number } else { at as u32 };
        w.win().params.insert(*which, v.to_le_bytes().to_vec());
        return changed(w, m, a);
    }
    if let Some((b, _)) = sized(which, wide) {
        let Ok(size) = m.cpu.read_u32(at) else { return station::fail(w, m, 998) };
        let mut b = kept(w, which).unwrap_or(b);
        b.truncate((size as usize).max(4));
        b[..4].copy_from_slice(&size.to_le_bytes());
        return give(w, m, &b);
    }
    let asks = (0x29..=0x74).find(|q| sized(*q, wide).is_some_and(|s| s.1 == which));
    if let Some(q) = asks {
        let n = sized(q, wide).map_or(0, |s| s.0.len());
        let Ok(b) = m.cpu.read_vec(at, n) else { return station::fail(w, m, 998) };
        w.win().params.insert(q, b);
        return changed(w, m, a);
    }
    match which {
        3 => {
            let b = kept(w, 3).unwrap_or(Bytes::new().u32(6).u32(10).u32(1).0);
            give(w, m, &b)
        }
        4 => {
            let Ok(b) = m.cpu.read_vec(at, 12) else { return station::fail(w, m, 998) };
            w.win().params.insert(3, b);
            changed(w, m, a)
        }
        0xd | 0x18 => {
            if at != 0 {
                let b = kept(w, which).unwrap_or(75u32.to_le_bytes().to_vec());
                return give(w, m, &b);
            }
            if number >= 32 {
                w.win().params.insert(which, number.to_le_bytes().to_vec());
            }
            changed(w, m, a)
        }
        0x1f => {
            let b = kept(w, 0x1f).unwrap_or(setting::log_font(false));
            give(w, m, &b)
        }
        0x22 => {
            let Ok(b) = m.cpu.read_vec(at, 0x5c) else { return station::fail(w, m, 998) };
            w.win().params.insert(0x1f, b);
            changed(w, m, a)
        }
        0x30 => {
            let b = kept(w, 0x30).unwrap_or(rect_bytes(&WORK));
            give(w, m, &b)
        }
        0x2f => {
            let r = if at == 0 { WORK } else { win::read_rect(m, at)? };
            w.win().params.insert(0x30, rect_bytes(&r));
            changed(w, m, a)
        }
        0x73 => {
            let mut b = kept(w, 0x73).unwrap_or(vec![0; 2]);
            b.truncate((number as usize).saturating_mul(2));
            if b.is_empty() {
                Err(Out::Raw(1))
            } else {
                give(w, m, &b)
            }
        }
        0x14 => {
            let t = if at < 0x1_0000 { String::new() } else { callback::string(m, at, false)? };
            m.event(What::Process { text: format!("sets the desktop wallpaper: \"{t}\"").into() });
            w.win().params.insert(0x73, [to_wide(&t), vec![0; 2]].concat());
            changed(w, m, a)
        }
        0x1d | 0x1e | 0x20 | 0x21 | 0x4c | 0x4d => {
            w.partial(m, "the double-click and drag settings of the mouse stay the same when a program changes them");
            changed(w, m, a)
        }
        0x57 | 0x58 | 0x5a | 0x5b => changed(w, m, a),
        _ => station::fail(w, m, station::INVALID_PARAMETER),
    }
}

fn changed(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    const TELL: u64 = 2;
    if a[3] & TELL == 0 {
        return Err(Out::Raw(1));
    }
    let root = w.desk_of(m).root;
    let tid = m.tid();
    let all: Vec<(u32, u32)> = w
        .win
        .windows
        .get(&root)
        .map_or(vec![], |r| r.children.clone())
        .iter()
        .filter_map(|h| Some((*h, w.win.windows.get(h)?.tid)))
        .collect();
    let mut s: Vec<Step> = vec![];
    for (h, t) in all {
        if t == tid {
            s.push(num(h, 0x1a, a[0] as u32 as u64, 0))
        } else {
            let mail = callback::Mail { to: h, msg: 0x1a, wparam: a[0] as u32 as u64, data: callback::Data::Num(0) };
            w.send_away(m, t, mail, msg::How::No);
        }
    }
    s.extend([act(window_step!(msg::take_sent), &[]), ends_with(1)]);
    w.run_steps(m, s)
}
