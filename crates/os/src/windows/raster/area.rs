//! Regions as lists of disjoint rectangles, sorted from top to bottom and left to right in bands of
//! equal height, as Windows stores them.

use super::Rect;

pub const MOST: usize = 1 << 20;

pub fn both(a: &Rect, b: &Rect) -> Option<Rect> {
    let r = [a[0].max(b[0]), a[1].max(b[1]), a[2].min(b[2]), a[3].min(b[3])];
    (r[0] < r[2] && r[1] < r[3]).then_some(r)
}

pub fn moved(r: &Rect, dx: i32, dy: i32) -> Rect {
    [r[0].saturating_add(dx), r[1].saturating_add(dy), r[2].saturating_add(dx), r[3].saturating_add(dy)]
}

pub fn has(a: &[Rect], p: [i32; 2]) -> bool {
    a.iter().any(|r| (r[0]..r[2]).contains(&p[0]) && (r[1]..r[3]).contains(&p[1]))
}

fn put(out: &mut Vec<Rect>, last: &mut usize, row: &[[i32; 2]], top: i32, bottom: i32) {
    if row.is_empty() || top >= bottom {
        return;
    }
    let before = &mut out[*last..];
    if before.len() == row.len() && before.iter().zip(row).all(|(b, r)| b[3] == top && [b[0], b[2]] == *r) {
        return before.iter_mut().for_each(|r| r[3] = bottom);
    }
    *last = out.len();
    out.extend(row.iter().map(|r| [r[0], top, r[1], bottom]))
}

fn joined(row: &mut Vec<[i32; 2]>) {
    row.dedup_by(|b, a| {
        let touch = b[0] <= a[1];
        if touch {
            a[1] = a[1].max(b[1])
        }
        touch
    })
}

/// Combines two regions: `RGN_AND` 1, `RGN_OR` 2, `RGN_XOR` 3, `RGN_DIFF` 4, `RGN_COPY` 5.
pub fn combine(a: &[Rect], b: &[Rect], how: u32) -> Option<Vec<Rect>> {
    match how {
        5 => return Some(a.to_vec()),
        1..=4 => {}
        _ => return None,
    }
    if let ([x], [y]) = (a, b) {
        if how == 1 {
            return Some(both(x, y).into_iter().collect());
        }
    }
    match (a.is_empty(), b.is_empty()) {
        (_, true) => return Some(if how == 1 { vec![] } else { a.to_vec() }),
        (true, _) => return Some(if how == 2 || how == 3 { b.to_vec() } else { vec![] }),
        _ => {}
    }
    let mut edges: Vec<i32> = a.iter().chain(b).flat_map(|r| [r[1], r[3]]).collect();
    edges.sort_unstable();
    edges.dedup();
    let (mut out, mut last) = (vec![], 0);
    let mut at = [0usize; 2];
    let mut ends: Vec<(i32, u8)> = vec![];
    let mut row: Vec<[i32; 2]> = vec![];
    for e in edges.windows(2) {
        ends.clear();
        for (i, l) in [a, b].into_iter().enumerate() {
            while l.get(at[i]).is_some_and(|r| r[3] <= e[0]) {
                at[i] += 1
            }
            for r in l[at[i]..].iter().take_while(|r| r[1] <= e[0]) {
                ends.extend([(r[0], 1 << i), (r[2], 1 << i)])
            }
        }
        ends.sort_unstable();
        row.clear();
        let (mut on, mut from) = (0, 0);
        for (x, i) in &ends {
            let inside = |on: u8| match how {
                1 => on == 3,
                2 => on != 0,
                3 => on == 1 || on == 2,
                _ => on == 1,
            };
            let was = inside(on);
            on ^= i;
            match (was, inside(on)) {
                (false, true) => from = *x,
                (true, false) if from < *x => row.push([from, *x]),
                _ => {}
            }
        }
        joined(&mut row);
        put(&mut out, &mut last, &row, e[0], e[1]);
        if out.len() > MOST {
            return None;
        }
    }
    Some(out)
}

pub fn tidy(l: Vec<Rect>) -> Vec<Rect> {
    let mut l: Vec<Vec<Rect>> = l.into_iter().filter(|r| r[0] < r[2] && r[1] < r[3]).map(|r| vec![r]).collect();
    while l.len() > 1 {
        l = l.chunks(2).map(|p| p.iter().skip(1).fold(p[0].clone(), |a, b| combine(&a, b, 2).unwrap_or(a))).collect()
    }
    l.pop().unwrap_or_default()
}

/// The region covered by polygons with corners in 1/16 pixels. A pixel belongs to it when its center
/// is inside or on a left or upper edge; `winding` selects the nonzero fill rule.
pub fn inside(polygons: &[Vec<[i32; 2]>], winding: bool, within: &Rect) -> Option<Vec<Rect>> {
    struct Edge {
        top: i32,
        bottom: i32,
        from: [i64; 2],
        by: [i64; 2],
        up: i32,
    }
    let ceil = |v: i32| (v as i64 + 15 >> 4) as i32;
    let mut edges: Vec<Edge> = vec![];
    for p in polygons {
        for (i, a) in p.iter().enumerate() {
            let b = p[(i + 1) % p.len()];
            let (u, l, up) = if a[1] <= b[1] { (*a, b, 1) } else { (b, *a, -1) };
            let (top, bottom) = (ceil(u[1]).max(within[1]), ceil(l[1]).min(within[3]));
            if top < bottom {
                edges.push(Edge {
                    top,
                    bottom,
                    from: u.map(|v| v as i64),
                    by: [l[0] as i64 - u[0] as i64, l[1] as i64 - u[1] as i64],
                    up,
                })
            }
        }
    }
    edges.sort_by_key(|e| e.top);
    let (mut out, mut last) = (vec![], 0);
    let mut now: Vec<usize> = vec![];
    let mut next = 0;
    let mut y = edges.first().map_or(0, |e| e.top);
    let mut row: Vec<[i32; 2]> = vec![];
    let mut cross: Vec<(i32, i32)> = vec![];
    loop {
        now.retain(|i| edges[*i].bottom > y);
        while edges.get(next).is_some_and(|e| e.top <= y) {
            now.push(next);
            next += 1
        }
        if now.is_empty() {
            match edges.get(next) {
                Some(e) => {
                    y = e.top;
                    continue;
                }
                None => break,
            }
        }
        cross.clear();
        cross.extend(now.iter().map(|i| {
            let e = &edges[*i];
            let far = (y as i64) * 16 - e.from[1];
            let x = e.from[0] * e.by[1] + far * e.by[0];
            let x = -(-x).div_euclid(e.by[1] * 16);
            (x.clamp(within[0] as i64, within[2] as i64) as i32, e.up)
        }));
        cross.sort_unstable();
        row.clear();
        let mut on = 0;
        for p in cross.windows(2) {
            on += if winding { p[0].1 } else { 1 };
            let filled = if winding { on != 0 } else { on & 1 != 0 };
            if filled && p[0].0 < p[1].0 {
                row.push([p[0].0, p[1].0])
            }
        }
        joined(&mut row);
        put(&mut out, &mut last, &row, y, y + 1);
        if out.len() > MOST {
            return None;
        }
        y += 1
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn together_and_apart() {
        let (a, b) = ([[0, 0, 10, 10]], [[5, 5, 15, 15]]);
        assert_eq!(combine(&a, &b, 1).unwrap(), [[5, 5, 10, 10]]);
        assert_eq!(combine(&a, &b, 2).unwrap(), [[0, 0, 10, 5], [0, 5, 15, 10], [5, 10, 15, 15]]);
        assert_eq!(combine(&a, &b, 3).unwrap(), [[0, 0, 10, 5], [0, 5, 5, 10], [10, 5, 15, 10], [5, 10, 15, 15]]);
        assert_eq!(combine(&a, &b, 4).unwrap(), [[0, 0, 10, 5], [0, 5, 5, 10]]);
        assert_eq!(combine(&a, &b, 9), None);
        assert_eq!(tidy(vec![[0, 5, 10, 10], [0, 0, 10, 5], [3, 3, 3, 9]]), a);
        assert_eq!(tidy(vec![[10, 0, 20, 5], [0, 0, 10, 5], [2, 1, 12, 3]]), [[0, 0, 20, 5]]);
    }

    #[test]
    fn a_star() {
        let star = vec![[10, 0], [16, 20], [0, 7], [20, 7], [4, 20]]
            .into_iter()
            .map(|p: [i32; 2]| p.map(|v| v * 16))
            .collect::<Vec<_>>();
        let all = [0, 0, 100, 100];
        let open = inside(std::slice::from_ref(&star), false, &all).unwrap();
        assert_eq!((open.len(), open[..3].to_vec()), (26, vec![[10, 1, 11, 4], [9, 4, 12, 7], [0, 7, 8, 8]]));
        let full = inside(&[star], true, &all).unwrap();
        assert_eq!((full.len(), full[2]), (17, [0, 7, 20, 8]));
    }
}
