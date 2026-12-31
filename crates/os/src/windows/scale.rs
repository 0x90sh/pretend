//! Mapping between logical and device coordinates: the origins and extents gdi32 keeps in its
//! attribute block, and the world transform the kernel keeps.

use super::gdi::{attr, get32, Look};
use super::raster::Rect;
use super::*;
use pretend_keep::Keep;

pub const NONE: [f32; 6] = [1., 0., 0., 1., 0., 0.];
/// Coordinates are clamped to this range, in sixteenths of a pixel.
const FAR: f64 = (1 << 27) as f64;

#[derive(Clone, Copy, Debug, PartialEq, Keep)]
pub struct Map {
    pub m: [f32; 4],
    pub d: [i32; 2],
}

fn near(v: f64) -> i32 {
    (v + 0.5).floor().clamp(-FAR, FAR) as i32
}

impl Map {
    pub fn of(f: &[f32; 6]) -> Map {
        Map { m: [f[0], f[1], f[2], f[3]].map(|v| v * 16.), d: [near(f[4] as f64 * 16.), near(f[5] as f64 * 16.)] }
    }

    pub fn new(a: &Look, world: &[f32; 6]) -> Map {
        let n = |at: u64| a.n(at) as i32 as f32;
        let mut s = [1., 1.];
        if a.n(attr::MAP) != 1 {
            for k in 0..2u64 {
                let (w, v) = (n(attr::WINDOW + 8 + k * 4), n(attr::VIEW + 8 + k * 4));
                s[k as usize] = if w == 0. { 1. } else { v / w }
            }
        }
        let w = world;
        let to = |k: u64| {
            near(((w[4 + k as usize] - n(attr::WINDOW + k * 4)) * s[k as usize] * 16.) as f64) as i64
                + n(attr::VIEW + k * 4) as i64 * 16
        };
        let far = FAR as i64;
        Map {
            m: [w[0] * s[0] * 16., w[1] * s[1] * 16., w[2] * s[0] * 16., w[3] * s[1] * 16.],
            d: [to(0), to(1)].map(|v| v.clamp(-far, far) as i32),
        }
    }

    pub fn fine(&self, p: [i32; 2]) -> [i32; 2] {
        let [x, y] = p.map(|v| v as f64);
        let m = self.m.map(|v| v as f64);
        [0, 1].map(|k| (near(m[k] * x) + near(m[k + 2] * y)).saturating_add(self.d[k]).clamp(-FAR as i32, FAR as i32))
    }

    pub fn point(&self, p: [i32; 2]) -> [i32; 2] {
        self.fine(p).map(|v| (v + 8) >> 4)
    }

    pub fn back(&self, p: [i32; 2]) -> [i32; 2] {
        self.back_from(p.map(|v| v as f64))
    }

    pub fn back_fine(&self, p: [i32; 2]) -> [i32; 2] {
        self.back_from(p.map(|v| v as f64 / 16.))
    }

    fn back_from(&self, [x, y]: [f64; 2]) -> [i32; 2] {
        let [a, b, c, d] = self.m.map(|v| v / 16.);
        let t = a * d - b * c;
        let i = [d / t, -b / t, -c / t, a / t].map(|v| v as f64);
        let to = self.d.map(|v| v as f64 / 16.);
        let near = |v: f64| v.round().clamp(-FAR, FAR) as i32;
        [0, 1].map(|k| {
            near(i[k] * x).saturating_add(near(i[k + 2] * y)).saturating_add(near(-(to[0] * i[k] + to[1] * i[k + 2])))
        })
    }

    pub fn upright(&self) -> bool {
        self.m[1] == 0. && self.m[2] == 0.
    }

    pub fn rect(&self, r: Rect) -> Rect {
        let (a, b) = (self.point([r[0], r[1]]), self.point([r[2], r[3]]));
        [a[0].min(b[0]), a[1].min(b[1]), a[0].max(b[0]), a[1].max(b[1])]
    }

    pub fn corners(&self, r: Rect) -> Vec<[i32; 2]> {
        [[r[0], r[1]], [r[2], r[1]], [r[2], r[3]], [r[0], r[3]]].map(|p| self.fine(p)).to_vec()
    }

    pub fn long(&self, v: f32) -> f32 {
        let [a, b, c, d] = self.m;
        v * (a * d - b * c).abs().sqrt() / 16.
    }
}

fn chain(a: &[f32; 6], b: &[f32; 6]) -> [f32; 6] {
    let at = |x: f32, y: f32, d: f32, k: usize| x * b[k] + y * b[k + 2] + d * b[k + 4];
    [
        at(a[0], a[1], 0., 0),
        at(a[0], a[1], 0., 1),
        at(a[2], a[3], 0., 0),
        at(a[2], a[3], 0., 1),
        at(a[4], a[5], 1., 0),
        at(a[4], a[5], 1., 1),
    ]
}

impl Windows {
    pub fn map(&mut self, m: &mut Machine, h: u64) -> Result<Map, Out> {
        let d = self.need_dc(m, h)?;
        Ok(Map::new(&Look::read(m, &d)?, &d.world))
    }
}

fn transform(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let map = w.map(m, a[0])?;
    let n = a[3] as u32 as usize;
    if n > 1 << 16 {
        return Err(Out::Raw(0));
    }
    let b = m.cpu.read_vec(a[1], n * 8)?;
    let mut out = vec![];
    for c in b.chunks_exact(8) {
        let p = [get32(c, 0) as i32, get32(c, 4) as i32];
        let p = if a[4] as u32 == 0 { map.back(p) } else { map.point(p) };
        out.extend(p.iter().flat_map(|v| v.to_le_bytes()))
    }
    m.cpu.write(a[2], &out)?;
    Err(Out::Raw(1))
}

pub fn form(b: &[u8]) -> [f32; 6] {
    std::array::from_fn(|i| f32::from_bits(get32(b, i * 4)))
}

pub const CALLS: &[(&str, Call)] = &[
    ("GdiTransformPoints", transform),
    // world to page, world to device, page to device, device to world
    ("GdiGetTransform", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let look = Look::read(m, &d)?;
        let form = |t: Map| {
            let [p, q, r, s] = t.m.map(|v| v / 16.);
            [p, q, r, s, t.d[0] as f32 / 16., t.d[1] as f32 / 16.]
        };
        let v = match a[1] as u32 {
            0x203 => d.world,
            0x204 => form(Map::new(&look, &d.world)),
            0x304 => form(Map::new(&look, &NONE)),
            0x402 => {
                let [p, q, r, s, x, y] = form(Map::new(&look, &d.world));
                let t = p * s - q * r;
                [s / t, -q / t, -r / t, p / t, (r * y - s * x) / t, (q * x - p * y) / t]
            }
            _ => return Err(Out::Raw(0)),
        };
        let b: Vec<u8> = v.iter().flat_map(|v| v.to_le_bytes()).collect();
        m.cpu.write(a[2], &b)?;
        Err(Out::Raw(1))
    }),
    ("GdiCombineTransform", |_, m, a| {
        let [p, q] = [a[1], a[2]].map(|at| m.cpu.read_vec(at, 24).map(|b| form(&b)));
        let to = chain(&p?, &q?);
        if !to.iter().all(|v| v.is_finite()) {
            return Err(Out::Raw(0));
        }
        let b = to.iter().fold(Bytes::new(), |b, v| b.u32(v.to_bits()));
        m.cpu.write(a[0], &b.0)?;
        Err(Out::Raw(1))
    }),
    // MWT_IDENTITY, MWT_LEFTMULTIPLY, MWT_RIGHTMULTIPLY, MWT_SET
    ("GdiModifyWorldTransform", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let mode = a[2] as u32;
        if Look::read(m, &d)?.n(attr::MODE) != 2 || !(1..=4).contains(&mode) {
            return Err(Out::Raw(0));
        }
        let new = if mode == 1 { NONE } else { form(&m.cpu.read_vec(a[1], 24)?) };
        let world = match mode {
            2 => chain(&new, &d.world),
            3 => chain(&d.world, &new),
            _ => new,
        };
        let size = world[0] * world[3] - world[1] * world[2];
        if !world.iter().all(|v| v.is_finite()) || size == 0. {
            return Err(Out::Raw(0));
        }
        w.dc_mut(a[0]).unwrap().world = world;
        let flags = m.cpu.read_u32(d.attr + attr::SCALE)? & !2;
        m.cpu.write_u32(d.attr + attr::SCALE, flags | if world == NONE { 2 } else { 0 })?;
        changed(m, d.attr)?;
        Err(Out::Raw(1))
    }),
    ("GdiScaleViewportExtEx", |w, m, a| resize(w, m, a, attr::VIEW + 8)),
    ("GdiScaleWindowExtEx", |w, m, a| resize(w, m, a, attr::WINDOW + 8)),
    ("GdiComputeXformCoefficients", gdi::done),
    ("GdiSetVirtualResolution", gdi::done),
    ("GdiSetSizeDevice", gdi::done),
    ("GdiGetDCPoint", |w, m, a| {
        if a[1] as u32 == 0x60 && w.dc(a[0]).is_none() {
            return Err(Out::Raw(0));
        }
        let d = w.need_dc(m, a[0])?;
        let from = match a[1] as u32 {
            1 => attr::VIEW + 8,
            2 => attr::WINDOW + 8,
            4 => attr::VIEW,
            8 => attr::WINDOW,
            0x60 => {
                let [x, y] = w.dc_origin(&d);
                m.cpu.write_u64(a[2], place::pair(x, y))?;
                return Err(Out::Raw(1));
            }
            _ => return Err(Out::Raw(0)),
        };
        if from == attr::VIEW + 8 && m.cpu.read_u32(d.attr + attr::MAP)? == 7 {
            even(m, d.attr)?
        }
        let p = m.cpu.read_u64(d.attr + from)?;
        m.cpu.write_u64(a[2], p)?;
        Err(Out::Raw(1))
    }),
    ("GdiMirrorWindowOrg", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let wide = w.dc_area(&d)[2];
        mirror(m, d.attr, wide)?;
        Err(Out::Raw(1))
    }),
    ("GdiSetLayout", |w, m, a| {
        let Some(d) = w.dc(a[0]).cloned() else { return Err(Out::Raw(u32::MAX as u64)) };
        let old = m.cpu.read_u32(d.attr + attr::LAYOUT)?;
        m.cpu.write_u32(d.attr + attr::LAYOUT, a[2] as u32)?;
        let wide = if a[1] as i32 >= 0 { a[1] as i32 } else { w.dc_area(&d)[2] };
        if (a[2] as u32 ^ old) & 1 != 0 {
            let rtl = a[2] & 1 != 0;
            if rtl {
                m.cpu.write_u32(d.attr + attr::MAP, 8)?
            }
            let look = Look::read(m, &d)?;
            let cx = look.n(attr::WINDOW + 8) as i32;
            m.cpu.write_u32(
                d.attr + attr::WINDOW + 8,
                if rtl { cx.wrapping_abs().wrapping_neg() } else { cx.wrapping_abs() } as u32,
            )?;
            m.cpu.write_u32(d.attr + attr::VIEW, look.n(attr::VIEW).wrapping_neg())?;
            m.cpu.write_u32(d.attr + attr::WINDOW, look.n(attr::WINDOW - 4))?;
            let align = look.n(attr::OWN_ALIGN);
            m.cpu.write_u32(d.attr + attr::ALIGN, if rtl && align & 6 != 6 { align ^ 2 } else { align })?;
            changed(m, d.attr)?
        }
        mirror(m, d.attr, wide)?;
        Err(Out::Raw(old as u64))
    }),
];

fn changed(m: &mut Machine, at: u64) -> Result<(), Out> {
    let flags = m.cpu.read_u32(at + attr::SCALE)?;
    Ok(m.cpu.write_u32(at + attr::SCALE, flags | 0xe000)?)
}

pub fn map_mode(m: &mut Machine, at: u64, mode: u32) -> Result<(), Out> {
    let [wide, high] = gdi::MILLIMETRES;
    let size = |up: i64| [wide, high].map(|mm| ((mm * up + 127) / 254) as i32);
    let window = match mode {
        1 => [1, 1],
        2 | 7 => size(2540),
        3 => size(25_400),
        4 => size(1000),
        5 => size(10_000),
        6 => size(14_400),
        8 => return Ok(m.cpu.write_u32(at + attr::MAP, 8)?),
        _ => return Err(Out::Raw(0)),
    };
    let view = if mode == 1 { [1, 1] } else { [user::WIDTH, -user::HEIGHT] };
    m.cpu.write_u32(at + attr::MAP, mode)?;
    for (to, v) in [(attr::WINDOW + 8, window), (attr::VIEW + 8, view)] {
        m.cpu.write(at + to, &Bytes::new().u32(v[0] as u32).u32(v[1] as u32).0)?
    }
    if mode == 7 {
        even(m, at)?
    }
    changed(m, at)
}

fn resize(w: &mut Windows, m: &mut Machine, a: &A, at: u64) -> R {
    let d = w.need_dc(m, a[0])?;
    let look = Look::read(m, &d)?;
    let (mode, old) = (look.n(attr::MAP), look.two(at));
    if mode >= 7 {
        let n = |i: usize| a[i] as i32 as i64;
        let part =
            |v: i32, up: i64, down: i64| i32::try_from((v as i64 * up).checked_div(down)?).ok().filter(|v| *v != 0);
        let (Some(x), Some(y)) = (part(old[0], n(1), n(2)), part(old[1], n(3), n(4))) else { return Err(Out::Raw(0)) };
        m.cpu.write(d.attr + at, &Bytes::new().u32(x as u32).u32(y as u32).0)?;
        if mode == 7 {
            even(m, d.attr)?
        }
        changed(m, d.attr)?
    }
    if a[5] != 0 {
        m.cpu.write(a[5], &Bytes::new().u32(old[0] as u32).u32(old[1] as u32).0)?
    }
    Err(Out::Raw(1))
}

fn mirror(m: &mut Machine, attr: u64, wide: i32) -> Result<(), Out> {
    if m.cpu.read_u32(attr + attr::LAYOUT)? & 1 == 0 {
        return Ok(());
    }
    let two = |m: &mut Machine, at: u64| -> Result<i64, Out> { Ok(m.cpu.read_u32(attr + at)? as i32 as i64) };
    let (cx, vx) = (two(m, attr::WINDOW + 8)?, two(m, attr::VIEW + 8)?);
    let org = two(m, attr::WINDOW - 4)?;
    let far = if vx == 0 { 0 } else { (wide as i64 - 1) * cx.abs() / vx.abs() };
    m.cpu.write_u32(attr + attr::WINDOW, (org + far) as i32 as u32)?;
    Ok(())
}

fn even(m: &mut Machine, at: u64) -> Result<(), Out> {
    let b = m.cpu.read_vec(at + attr::WINDOW, 32)?;
    let n = |i: usize| get32(&b, i) as i32 as i64;
    let (wx, wy, vx, vy) = (n(8), n(12), n(0x18), n(0x1c));
    if [wx, wy, vx, vy].contains(&0) {
        return Ok(());
    }
    let (ax, ay) = ((vx * wy).abs(), (vy * wx).abs());
    let part = |v: i64, a: i64, b: i64| ((v.abs() * a + b / 2) / b) * v.signum();
    let (vx, vy) = if ax > ay { (part(vx, ay, ax), vy) } else { (vx, part(vy, ax, ay.max(1))) };
    m.cpu.write(at + attr::VIEW + 8, &Bytes::new().u32(vx as u32).u32(vy as u32).0)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_and_back() {
        let m = Map { m: [32. / 3., 0., 0., 80. / 7.], d: [53, 53] };
        assert_eq!(m.point([7, 7]), [8, 8]);
        assert_eq!((m.back([7, 7]), m.back([8, 9])), ([5, 5], [7, 8]));
        assert_eq!(chain(&[1., 0., 0., 1., 5., 5.], &[2., 0., 0., 2., 10., 20.]), [2., 0., 0., 2., 20., 30.]);
        let turned = Map { m: [0., 16., -16., 0.], d: [176, 0] };
        assert_eq!((turned.point([3, 1]), turned.back([10, 3])), ([10, 3], [3, 1]));
    }
}
