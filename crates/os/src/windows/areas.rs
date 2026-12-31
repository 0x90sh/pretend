//! GDI regions and the clipping of device contexts.

use super::gdi::{get32, Entry, Thing, REGION};
use super::raster::{area, curve, Rect};
use super::scale::Map;
use super::win::{read_rect, rect_bytes};
use super::*;

/// Offset of the region attributes: state, complexity, bounding box. The program modifies simple
/// regions there itself and marks that in the state.
pub const RGN: u64 = 0x20;
const VALID: u32 = 0x10;
const CHANGED: u32 = 0x20;

/// Complexity of a region: 1 empty, 2 a rectangle, 3 anything else.
pub fn complexity(r: &[Rect]) -> u64 {
    r.len().min(2) as u64 + 1
}

pub fn whole(r: &[Rect]) -> Rect {
    r.iter().copied().reduce(|a, b| win::around(&a, &b)).unwrap_or([0; 4])
}

pub fn show_region(m: &mut Machine, at: u64, area: &[Rect]) {
    m.cpu.poke(at, &Bytes::new().u32(VALID).u32(complexity(area) as u32).raw(&rect_bytes(&whole(area))).0);
}

pub fn ordered(v: [i32; 4]) -> Option<Rect> {
    let r = [v[0].min(v[2]), v[1].min(v[3]), v[0].max(v[2]), v[1].max(v[3])];
    (r[0] < r[2] && r[1] < r[3]).then_some(r)
}

fn four(a: &[u64]) -> [i32; 4] {
    [0, 1, 2, 3].map(|i| a[i] as u32 as i32)
}

pub const ALL: Rect = [-1 << 27, -1 << 27, 1 << 27, 1 << 27];

pub fn filled(path: &[curve::Step], winding: bool, within: &Rect) -> Vec<Rect> {
    let p: Vec<_> = curve::figures(path).into_iter().map(|f| f.0).collect();
    area::inside(&p, winding, within).unwrap_or_default()
}

pub fn corner(b: [i32; 4], c: [u64; 2]) -> [f64; 2] {
    [0, 1].map(|i| (c[i] as u32 as i32 as f64 / (b[i + 2] as f64 - b[i] as f64)).abs())
}

fn round(v: [i32; 4], form: impl Fn(&Rect) -> Vec<curve::Step>) -> Vec<Rect> {
    let v = v.map(|v| v.clamp(-1 << 22, 1 << 22));
    let (low, high) = ([0, 1].map(|i| v[i].min(v[i + 2])), [0, 1].map(|i| v[i].max(v[i + 2])));
    if low[0] == high[0] || low[1] == high[1] {
        let [x, y] = [0, 1].map(|i| if low[i] == high[i] { [low[i] - 1, low[i]] } else { [low[i], high[i] - 1] });
        return ordered([x[0], y[0], x[1], y[1]]).into_iter().collect();
    }
    let r = [low[0] * 16 - 4, low[1] * 16 - 4, high[0] * 16 - 28, high[1] * 16 - 28];
    if r[0] >= r[2] || r[1] >= r[3] {
        return vec![];
    }
    filled(&form(&r), false, &ALL)
}

impl Windows {
    pub fn new_region(&mut self, m: &mut Machine, area: Vec<Rect>) -> R {
        let Some(at) = self.attr_place(m, RGN) else { return Err(Out::Raw(0)) };
        show_region(m, at, &area);
        self.new_thing(m, REGION, at, Thing::Region(area, at))
    }

    pub fn system_region(&mut self, m: &mut Machine, area: Vec<Rect>) -> u64 {
        let Err(Out::Raw(h)) = self.new_thing(m, REGION, 0, Thing::Region(area, 0)) else { return 0 };
        if let Some(e) = self.thing_mut(h) {
            e.pid = 0
        }
        m.cpu.object_write(self.desktop.gdi, (h & 0xffff) * 24 + 8, &[0; 4]);
        h
    }

    pub fn region(&mut self, m: &mut Machine, h: u64) -> Option<Vec<Rect>> {
        let (area, at) = match self.thing(h)? {
            Entry { pid, thing: Thing::Region(r, at), .. } if *pid == m.pid() => (r, *at),
            Entry { thing: Thing::Region(r, _), .. } => return Some(r.clone()),
            _ => return None,
        };
        let Some(b) = m.cpu.read_vec(at, 24).ok().filter(|b| get32(b, 0) & CHANGED != 0) else {
            return Some(area.clone());
        };
        let r = [8, 12, 16, 20].map(|i| get32(&b, i) as i32);
        let new: Vec<Rect> = ordered(r).filter(|_| get32(&b, 4) == 2).into_iter().collect();
        self.set_region(m, h, new.clone());
        Some(new)
    }

    pub fn drop_region(&mut self, m: &mut Machine, h: u64) {
        if let Some(Entry { thing: Thing::Region(..), .. }) = self.thing(h) {
            self.drop_thing(m, h as u32)
        }
    }

    pub fn set_region(&mut self, m: &mut Machine, h: u64, new: Vec<Rect>) -> u64 {
        let kind = complexity(&new);
        let pid = m.pid();
        if let Some(Entry { pid: owner, thing: Thing::Region(r, at), .. }) = self.thing_mut(h) {
            if *owner == pid {
                show_region(m, *at, &new)
            }
            *r = new
        }
        kind
    }

    fn points_of(&mut self, m: &mut Machine, dc: u64, r: [i32; 4]) -> Result<Vec<Rect>, Out> {
        let map = self.map(m, dc)?;
        Ok(if map.upright() {
            ordered(map.rect(r)).into_iter().collect()
        } else {
            area::inside(&[map.corners(r)], false, &ALL).unwrap_or_default()
        })
    }
}

fn numbers(map: &Map, r: Rect) -> Rect {
    let c = [[r[0], r[1]], [r[2], r[1]], [r[2], r[3]], [r[0], r[3]]].map(|p| map.back(p));
    let of = |k: usize| (c.iter().map(|p| p[k]).min().unwrap(), c.iter().map(|p| p[k]).max().unwrap());
    let ((l, r), (t, b)) = (of(0), of(1));
    [l, t, r, b]
}

fn together(a: Option<Vec<Rect>>, b: Option<Vec<Rect>>) -> Option<Vec<Rect>> {
    match (a, b) {
        (Some(a), Some(b)) => area::combine(&a, &b, 1),
        (a, b) => a.or(b),
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("GdiCreateRectRgn", |w, m, a| w.new_region(m, ordered(four(a)).into_iter().collect())),
    ("GdiCreateEllipticRgn", |w, m, a| w.new_region(m, round(four(a), curve::ellipse))),
    ("GdiCreateRoundRectRgn", |w, m, a| {
        w.new_region(m, round(four(a), |b| curve::round(b, corner(four(a), [a[4], a[5]]))))
    }),
    ("GdiSetRectRgn", |w, m, a| {
        if w.region(m, a[0]).is_none() {
            return Err(Out::Raw(0));
        }
        w.set_region(m, a[0], ordered(four(&a[1..])).into_iter().collect());
        Err(Out::Raw(1))
    }),
    ("GdiCombineRgn", |w, m, a| {
        let how = a[3] as u32;
        let (Some(_), Some(x)) = (w.region(m, a[0]), w.region(m, a[1])) else {
            return station::fail(w, m, station::INVALID_HANDLE);
        };
        let y = match w.region(m, a[2]) {
            Some(y) => y,
            None if how == 5 => vec![],
            None => return station::fail(w, m, station::INVALID_HANDLE),
        };
        let Some(new) = area::combine(&x, &y, how) else { return station::fail(w, m, station::INVALID_PARAMETER) };
        Err(Out::Raw(w.set_region(m, a[0], new)))
    }),
    ("GdiOffsetRgn", |w, m, a| {
        let Some(x) = w.region(m, a[0]) else { return Err(Out::Raw(0)) };
        let new = x.iter().map(|r| area::moved(r, a[1] as i32, a[2] as i32)).collect();
        Err(Out::Raw(w.set_region(m, a[0], new)))
    }),
    ("GdiGetRgnBox", |w, m, a| {
        let Some(x) = w.region(m, a[0]) else { return Err(Out::Raw(0)) };
        m.cpu.write(a[1], &rect_bytes(&whole(&x)))?;
        Err(Out::Raw(complexity(&x)))
    }),
    ("GdiPtInRegion", |w, m, a| {
        let Some(l) = w.region(m, a[0]) else { return station::fail(w, m, station::INVALID_HANDLE) };
        Err(Out::Raw(area::has(&l, [a[1] as i32, a[2] as i32]) as u64))
    }),
    ("GdiRectInRegion", |w, m, a| {
        let r = ordered(read_rect(m, a[1])?);
        let hit = |l: Vec<Rect>| r.is_some_and(|r| l.iter().any(|x| area::both(x, &r).is_some()));
        Err(Out::Raw(w.region(m, a[0]).is_some_and(hit) as u64))
    }),
    ("GdiEqualRgn", |w, m, a| {
        let (Some(x), Some(y)) = (w.region(m, a[0]), w.region(m, a[1])) else { return Err(Out::Raw(0)) };
        Err(Out::Raw((x == y) as u64))
    }),
    ("GdiGetRegionData", |w, m, a| {
        let Some(x) = w.region(m, a[0]) else { return station::fail(w, m, station::INVALID_HANDLE) };
        let need = 32 + x.len() * 16;
        if a[2] == 0 {
            return Err(Out::Raw(need as u64));
        }
        if (a[1] as u32 as usize) < need {
            return Err(Out::Raw(0));
        }
        let head =
            Bytes::new().u32(32).u32(1).u32(x.len() as u32).u32(x.len() as u32 * 16).raw(&rect_bytes(&whole(&x)));
        let b = x.iter().fold(head, |b, r| b.raw(&rect_bytes(r)));
        m.cpu.write(a[2], &b.0)?;
        Err(Out::Raw(need as u64))
    }),
    ("GdiExtCreateRegion", |w, m, a| {
        let (room, n) = (a[1] as u32 as usize, m.cpu.read_u32(a[2] + 8)? as usize);
        if room < 32 || n > (room - 32) / 16 || m.cpu.read_u32(a[2])? != 32 {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        let form = if a[0] != 0 { scale::form(&m.cpu.read_vec(a[0], 24)?) } else { scale::NONE };
        let r: Vec<Rect> = m.cpu.read_vec(a[2] + 32, n * 16)?.chunks_exact(16).map(win::rect_of).collect();
        let map = Map::of(&form);
        let all = if map.upright() {
            r.iter().map(|r| if form == scale::NONE { *r } else { map.rect(*r) }).collect()
        } else {
            r.iter().flat_map(|r| area::inside(&[map.corners(*r)], false, &ALL).unwrap_or_default()).collect()
        };
        w.new_region(m, area::tidy(all))
    }),
    // 1 is the clip region, 2 the meta region, 3 both, 4 the visible region
    ("GdiGetRandomRgn", |w, m, a| {
        let Some(d) = w.dc(a[0]).cloned() else { return Err(Out::Raw(u32::MAX as u64)) };
        let r = match a[2] as u32 {
            1 => d.clip,
            2 => d.meta,
            3 => together(d.clip, d.meta),
            _ => {
                let at = w.dc_origin(&d);
                Some(w.dc_visible(&d).iter().map(|r| area::moved(r, at[0], at[1])).collect())
            }
        };
        let Some(r) = r else { return Err(Out::Raw(0)) };
        w.set_region(m, a[1], r);
        Err(Out::Raw(1))
    }),
    ("GdiGetAppClipBox", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let (seen, map) = (w.dc_left(&d), w.map(m, a[0])?);
        let r = if seen.is_empty() { [0; 4] } else { numbers(&map, whole(&seen)) };
        m.cpu.write(a[1], &rect_bytes(&r))?;
        Err(Out::Raw(complexity(&seen)))
    }),
    ("GdiConvertMetafileRect", |w, m, a| {
        w.need_dc(m, a[0])?;
        let (r, map) = (read_rect(m, a[1])?, w.map(m, a[0])?);
        if !map.upright() {
            return Err(Out::Raw(2));
        }
        let (p, q) = (map.fine([r[0], r[1]]), map.fine([r[2], r[3]]));
        let from = [0, 1].map(|k| if p[k] <= q[k] { r[k] } else { r[k + 2] });
        let last = [0, 1].map(|k| p[k].max(q[k]).saturating_sub(16));
        let to = map.back_fine(last);
        m.cpu.write(a[1], &rect_bytes(&[from[0], from[1], to[0], to[1]]))?;
        Err(Out::Raw(if (0..2).any(|k| last[k] < p[k].min(q[k])) { 1 } else { 2 }))
    }),
    ("GdiIntersectClipRect", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let new = w.points_of(m, a[0], four(&a[1..]))?;
        let new = match d.clip {
            Some(c) => area::combine(&c, &new, 1).unwrap_or(c),
            None => new,
        };
        w.set_clip(a[0], Some(new)).or_else(blits::fine)?;
        Err(Out::Raw(3))
    }),
    ("GdiExcludeClipRect", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let less = w.points_of(m, a[0], four(&a[1..]))?;
        let kind = w.set_clip(a[0], area::combine(&d.clip.clone().unwrap_or_else(|| w.dc_uncut(&d)), &less, 4));
        Err(Out::Raw(if matches!(kind, Err(Out::Raw(1))) { 1 } else { 3 }))
    }),
    ("GdiOffsetClipRgn", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let map = w.map(m, a[0])?;
        let (from, to) = (map.point([0, 0]), map.point([a[1] as i32, a[2] as i32]));
        let new = d.clip.map(|c| c.iter().map(|r| area::moved(r, to[0] - from[0], to[1] - from[1])).collect());
        let kind = new.as_ref().map_or(2, |c: &Vec<Rect>| complexity(c));
        w.set_clip(a[0], new).or_else(blits::fine)?;
        Err(Out::Raw(kind))
    }),
    ("GdiExtSelectClipRgn", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let how = a[2] as u32;
        let new = match w.region(m, a[1]) {
            None if how == 5 => None,
            None => return Err(Out::Raw(0)),
            Some(r) if how == 5 => Some(r),
            Some(r) if how == 1 && d.clip.is_none() => Some(r),
            Some(r) => match area::combine(&d.clip.clone().unwrap_or_else(|| w.dc_uncut(&d)), &r, how) {
                None => return Err(Out::Raw(0)),
                new => new,
            },
        };
        w.set_clip(a[0], new)
    }),
    ("GdiSetMetaRgn", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let both = together(d.clip, d.meta);
        let kind = both.as_ref().map_or(2, |b| complexity(b));
        let d = w.dc_mut(a[0]).unwrap();
        (d.clip, d.meta) = (None, both);
        Err(Out::Raw(kind))
    }),
    ("GdiRectVisible", |w, m, a| {
        let Ok(d) = w.need_dc(m, a[0]) else { return Err(Out::Raw(u32::MAX as u64)) };
        let r = read_rect(m, a[1])?;
        let r = w.points_of(m, a[0], r)?;
        Err(Out::Raw(w.dc_seen(&d).iter().any(|x| r.iter().any(|r| area::both(x, r).is_some())) as u64))
    }),
    ("GdiPtVisible", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let p = w.map(m, a[0])?.point([a[1] as i32, a[2] as i32]);
        Err(Out::Raw(area::has(&w.dc_seen(&d), p) as u64))
    }),
];

pub fn of_polygons(w: &mut Windows, m: &mut Machine, polygons: &[Vec<[i32; 2]>], winding: bool) -> R {
    let p: Vec<Vec<[i32; 2]>> =
        polygons.iter().map(|p| p.iter().map(|p| p.map(|v| v.clamp(-1 << 23, 1 << 23) * 16)).collect()).collect();
    w.new_region(m, area::inside(&p, winding, &ALL).unwrap_or_default())
}
