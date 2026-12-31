//! Glyphs without antialiasing. A pixel is set when its center is inside the outline, and thin parts
//! get dropout control as in the TrueType specification, except at the end of a stroke.

use super::letter::{lines, Mask, Outline, LARGEST};

pub fn black_box(o: &Outline) -> Option<[i32; 4]> {
    let all = || o.iter().filter(|c| c.len() > 1).flatten();
    all().next()?;
    let (mut low, mut high) = ([f32::MAX; 2], [f32::MIN; 2]);
    for p in all() {
        for (k, v) in [p.x, p.y].into_iter().enumerate() {
            (low[k], high[k]) = (low[k].min(v), high[k].max(v))
        }
    }
    let [l, b] = low.map(|v| (v + 31. / 64.).floor() as i32);
    let [r, t] = high.map(|v| (v + 0.5).floor() as i32);
    Some([l, b, r.max(l.saturating_add(1)), t.max(b.saturating_add(1))])
}

struct Met {
    first: i32,
    lines: Vec<Vec<(f32, i32)>>,
}

impl Met {
    fn new(o: &Outline, way: usize, first: i32, count: usize) -> Met {
        let mut met = Met { first, lines: vec![vec![]; count] };
        lines(o, &mut |p, q| {
            let (dir, a, b) = if p[way] < q[way] { (1, p, q) } else { (-1, q, p) };
            let slope = (b[1 - way] - a[1 - way]) / (b[way] - a[way]);
            let from = ((a[way] - 0.5).ceil() as i32).max(first);
            let to = ((b[way] - 0.5).ceil() as i32).min(first + count as i32);
            for k in from..to {
                met.lines[(k - first) as usize].push((a[1 - way] + (k as f32 + 0.5 - a[way]) * slope, dir))
            }
        });
        met.lines.iter_mut().for_each(|l| l.sort_by(|a, b| a.0.total_cmp(&b.0)));
        met
    }

    fn at(&self, k: i32) -> &[(f32, i32)] {
        self.lines.get(k.wrapping_sub(self.first) as usize).map_or(&[], |l| l)
    }

    fn parts(&self, k: i32) -> Vec<[f32; 2]> {
        let (mut turns, mut start, mut out) = (0, 0., vec![]);
        for (v, dir) in self.at(k) {
            if turns == 0 {
                start = *v
            }
            turns += dir;
            if turns == 0 {
                out.push([start, *v])
            }
        }
        out
    }

    fn between(&self, k: i32, f: i32) -> usize {
        self.at(k).iter().filter(|(v, _)| (f as f32 + 0.5..=f as f32 + 1.5).contains(v)).count()
    }
}

pub fn hard(o: &Outline) -> Mask {
    let Some([l, b, r, t]) = black_box(o).filter(|b| b.iter().all(|v| v.abs() < 1 << 20)) else {
        return Mask::default();
    };
    let (w, h) = (r - l, t - b);
    if w > LARGEST || h > LARGEST {
        return Mask::default();
    }
    let mut m = Mask { left: l, top: -t, size: [w, h], cover: vec![0; (w * h) as usize] };
    let at = |x: i32, y: i32| ((l..r).contains(&x) && (b..t).contains(&y)).then(|| ((t - 1 - y) * w + x - l) as usize);
    let rows = Met::new(o, 1, b - 1, h as usize + 2);
    let columns = Met::new(o, 0, l - 1, w as usize + 2);
    let mut thin = vec![];
    for (met, across, lines) in [(&rows, true, b..t), (&columns, false, l..r)] {
        for k in lines {
            for [from, to] in met.parts(k) {
                let (first, last) = ((from - 0.5).ceil() as i32, (to - 0.5).floor() as i32);
                if first > last {
                    thin.push((across, k, last))
                } else if across {
                    (first..=last).filter_map(|x| at(x, k)).for_each(|i| m.cover[i] = 255)
                }
            }
        }
    }
    for (across, k, f) in thin {
        let (own, other) = if across { (&rows, &columns) } else { (&columns, &rows) };
        let place = |f: i32| if across { at(f, k) } else { at(k, f) };
        if [f, f + 1].into_iter().filter_map(place).any(|i| m.cover[i] != 0) {
            continue;
        }
        let goes_on =
            |to: i32, side: i32| own.between(to, f) + other.between(f, side) + other.between(f + 1, side) >= 2;
        if goes_on(k + 1, k) && goes_on(k - 1, k - 1) {
            if let Some(i) = place(f).or(place(f + 1)) {
                m.cover[i] = 255
            }
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::super::letter::Point;
    use super::*;

    fn of(p: &[[f32; 2]]) -> Outline {
        vec![p.iter().map(|p| Point { x: p[0], y: p[1], on: true }).collect()]
    }

    #[test]
    fn middles_and_thin_parts() {
        let m = hard(&of(&[[0.5, 0.], [2.4, 0.], [2.4, 2.], [0.5, 2.]]));
        assert_eq!((m.left, m.top, m.size), (0, -2, [2, 2]));
        assert_eq!(m.cover, [255; 4]);
        let m = hard(&of(&[[1.6, 0.6], [1.9, 0.6], [1.9, 4.4], [1.6, 4.4]]));
        assert_eq!((m.size, m.cover), ([1, 3], vec![0, 255, 0]));
        assert!(hard(&vec![]).cover.is_empty());
        assert!(hard(&of(&[[0., 0.], [1e9, 0.], [0., 1e9]])).cover.is_empty());
    }
}
