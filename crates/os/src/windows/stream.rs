//! `GdiDrawStream`, with which themes draw their bitmaps. A stream is a list of commands: a target,
//! a source bitmap, and rectangles whose corners keep their size while the rest stretches.

use super::blits::{self, Fetch, Mix};
use super::canvas::{Brush, View};
use super::raster::{area, Change, Rect};
use super::*;

pub const CALLS: &[(&str, Call)] = &[("GdiDrawStream", |w, m, a| {
    w.need_dc(m, a[0])?;
    let len = a[1] as u32 as usize;
    if !(8..=MOST).contains(&len) || len % 4 != 0 {
        return Err(Out::Raw(0));
    }
    let b = m.cpu.read_vec(a[2], len)?;
    let v: Vec<u32> = b.chunks_exact(4).map(|c| gdi::get32(c, 0)).collect();
    if v[0] != MARK {
        return Err(Out::Raw(0));
    }
    let (mut at, mut goal, mut picture) = (1, None, None);
    while at < v.len() {
        let of = |n: usize| v.get(at + 1..at + 1 + n).ok_or(Out::Raw(0));
        let four = |s: &[u32]| [0, 1, 2, 3].map(|i| s[i] as i32);
        match v[at] {
            GOAL => {
                let s = of(5)?;
                w.need_dc(m, s[0] as u64)?;
                goal = Some((s[0] as u64, four(&s[1..])));
                at += 6
            }
            PICTURE => {
                picture = Some(w.draw.bitmap(of(1)?[0]).ok_or(Out::Raw(0))?.view());
                at += 2
            }
            GRID => {
                let s = of(14)?;
                let g = Grid { to: four(s), from: four(&s[4..]), way: s[8], edges: four(&s[9..]), hole: s[13] };
                let ((dc, clip), view) = (goal.ok_or(Out::Raw(0))?, picture.clone().ok_or(Out::Raw(0))?);
                w.grid(m, dc, clip, view, &g)?;
                at += 15
            }
            _ => return Err(Out::Raw(0)),
        }
    }
    Err(Out::Raw(1))
})];
const MARK: u32 = 0x4472_7753;
const MOST: usize = 0x10000;
const GOAL: u32 = 0;
const PICTURE: u32 = 1;
const GRID: u32 = 9;

mod way {
    pub const TILED: u32 = 2;
    pub const MIXED: u32 = 4;
    pub const HOLES: u32 = 8;
    pub const PLAIN: u32 = 0x20;
}

struct Grid {
    to: Rect,
    from: Rect,
    way: u32,
    edges: [i32; 4],
    hole: u32,
}

fn parts(to: [i32; 2], from: [i32; 2], low: i32, high: i32) -> Option<([[i32; 4]; 3], bool)> {
    let (n, k, both) = (to[1] - to[0], from[1] - from[0], low.checked_add(high)?);
    if low < 0 || high < 0 || both > k {
        return None;
    }
    let shared = both > 0 && (both > n || both == k);
    let (a, b) = if shared {
        let a = (n as i64 * low as i64 / both as i64) as i32;
        (a, n - a)
    } else {
        (low, high)
    };
    Some((
        [
            [to[0], a, from[0], low],
            [to[0] + a, n - a - b, from[0] + low, k - both],
            [to[1] - b, b, from[1] - high, high],
        ],
        shared,
    ))
}

impl Windows {
    fn grid(&mut self, m: &mut Machine, dc: u64, clip: Rect, view: View, g: &Grid) -> Result<(), Out> {
        let all = view.all();
        if g.from[0] < all[0]
            || g.from[1] < all[1]
            || g.from[2] > all[2]
            || g.from[3] > all[3]
            || g.from[0] >= g.from[2]
            || g.from[1] >= g.from[3]
        {
            return Err(Out::Raw(0));
        }
        if g.to[0] >= g.to[2] || g.to[1] >= g.to[3] {
            return Ok(());
        }
        let mut middle = [0];
        view.row(m, (g.from[0] + g.from[2]) / 2, (g.from[1] + g.from[3]) / 2, &mut middle)?;
        if g.way & way::HOLES == 0 && (g.way & way::MIXED == 0 || middle[0] >> 24 == 255) {
            self.draw_over(m, dc, g.to, None)
        }
        let done = self.drawing(m, dc, |w, m, p| {
            let by = p.g.org[0] + (p.map.m[0] < 0.) as i32;
            let (to, clip) =
                (area::moved(&p.map.rect(g.to), by, p.g.org[1]), area::moved(&p.map.rect(clip), by, p.g.org[1]));
            blits::touch(p, &p.map.corners(g.to));
            let within = area::both(&areas::whole(&p.g.seen), &clip);
            let Some(within) = within else { return Ok(1) };
            let mix = match g.way {
                f if f & way::MIXED != 0 => Mix::Blend(255, true),
                f if f & way::HOLES != 0 => Mix::Without(g.hole),
                _ => Mix::Rop(0xcc),
            };
            let change = Change::new(&view.kind, &p.g.view.kind, blits::two_colors(w, p), 0xff_ffff);
            let mut draw = |h: [i32; 4], v: [i32; 4], tiled: [bool; 2]| -> Result<(), Out> {
                let (to, from) = ([h[0], v[0], h[1], v[1]], [h[2], v[2], h[3], v[3]]);
                if [to[2], to[3], from[2], from[3]].contains(&0) {
                    return Ok(());
                }
                let f = match tiled {
                    [false, false] => Fetch::new(view.clone(), to, from, 3, change.clone(), &within).map(|f| f.part()),
                    _ => Fetch::tiled(view.clone(), to, from, tiled, change.clone(), &within),
                };
                f.map_or(Ok(()), |f| blits::draw(m, &mut p.g, f, &mix, &Brush::None))
            };
            if g.way & way::PLAIN != 0 {
                let n = [0, 1].map(|i| (to[i + 2] - to[i]).min(g.from[i + 2] - g.from[i]));
                draw([to[0], n[0], g.from[0], n[0]], [to[1], n[1], g.from[1], n[1]], [false; 2])?;
                return Ok(1);
            }
            let across = parts([to[0], to[2]], [g.from[0], g.from[2]], g.edges[0], g.edges[1]);
            let down = parts([to[1], to[3]], [g.from[1], g.from[3]], g.edges[2], g.edges[3]);
            let (Some((across, a)), Some((down, b))) = (across, down) else { return Err(Out::Raw(0)) };
            let tiled = [a, b].map(|shared| g.way & way::TILED != 0 && !shared);
            for v in down {
                for h in across {
                    draw(h, v, tiled)?
                }
            }
            Ok(1)
        });
        match done {
            Err(Out::Raw(1)) => Ok(()),
            Err(o) => Err(o),
            Ok(_) => Ok(()),
        }
    }
}
