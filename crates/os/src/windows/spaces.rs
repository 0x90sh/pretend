//! GDI color spaces. They are stored and returned but never applied, as on a display that is not
//! calibrated.

use super::gdi::{attr, long, Thing, COLORS, FIRST_SPACE};
use super::*;

/// Size of `LOGCOLORSPACEW`.
const LEN: usize = 0x24c;

pub fn first() -> Vec<u8> {
    const POINTS: [u32; 9] = [0x6b91, 0x3db8, 0x70e, 0x5793, 0xa9ba, 0x1bf4, 0x38aa, 0x188e, 0x12888];
    let b = Bytes::new().raw(b"COSP").u32(0x400).u32(LEN as u32).raw(b"BGRs").u32(4);
    let b = POINTS.iter().fold(b, |b, v| b.u32(*v)).u32(0x2_3333).u32(0x2_3333).u32(0x2_3333);
    b.raw(&to_wide(r"C:\Windows\system32\spool\drivers\color\sRGB Color Space Profile.icm")).to(LEN).0
}

pub const CALLS: &[(&str, Call)] = &[
    ("GdiCreateColorSpace", |w, m, a| {
        let b = m.cpu.read_vec(a[0], LEN)?;
        w.new_thing(m, COLORS, 0, Thing::Space(b.into()))
    }),
    ("GdiSetColorSpace", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        if a[1] as u32 != FIRST_SPACE && !matches!(w.thing(a[1]).map(|e| &e.thing), Some(Thing::Space(_))) {
            return Err(Out::Raw(0));
        }
        m.cpu.write_u64(d.attr + attr::SPACE, long(a[1] as u32))?;
        Err(Out::Raw(1))
    }),
    ("GdiDeleteColorSpace", |w, m, a| {
        let h = a[0] as u32;
        if h == FIRST_SPACE {
            return Err(Out::Raw(1));
        }
        if !matches!(w.thing(a[0]).map(|e| &e.thing), Some(Thing::Space(_))) || w.chosen(m, h) {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        w.drop_thing(m, h);
        Err(Out::Raw(1))
    }),
];
