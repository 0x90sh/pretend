//! Thin lines by the diamond rule: a pixel is drawn when the line leaves the diamond around its
//! center, so a line omits its last point. Ties go to the upper or left pixel.

use super::Rect;

#[derive(Clone, Debug, Default)]
pub struct Dashes {
    pub lens: Vec<u32>,
    pub at: u64,
}

impl Dashes {
    fn all(&self) -> u64 {
        self.lens.iter().map(|l| *l as u64).sum()
    }

    fn now(&self, at: u64, all: u64) -> (bool, u64) {
        let mut at = at % all;
        for (i, l) in self.lens.iter().enumerate() {
            if at < *l as u64 {
                return (i % 2 == 0, *l as u64 - at);
            }
            at -= *l as u64
        }
        (true, 1)
    }
}

#[derive(Default)]
pub struct Drawn {
    pub on: Vec<Rect>,
    pub off: Vec<Rect>,
}

pub fn line(a: [i32; 2], b: [i32; 2], dashes: &mut Option<Dashes>, within: &Rect, out: &mut Drawn) {
    let (d, abs) = ([b[0] as i64 - a[0] as i64, b[1] as i64 - a[1] as i64], |v: i64| v.abs());
    if d == [0, 0] {
        return;
    }
    // m: major axis, o: minor axis
    let m = (abs(d[1]) > abs(d[0])) as usize;
    let o = 1 - m;
    let (a, b) = (a.map(|v| v as i64), b.map(|v| v as i64));
    let ceil = |n: i64, d: i64| -(-n).div_euclid(d);
    let len = abs(d[m]);
    let slope = if d[m] > 0 { d[o] } else { -d[o] };
    let from = |i: i64| (a[o] - 8) * len + (i * 16 - a[m]) * slope;
    let near = |p: [i64; 2], i: i64| {
        let v = [p[m] - i * 16, p[o] - ceil(from(i), len * 16) * 16];
        let [x, y] = [v[m], v[o]];
        match abs(x) + abs(y) {
            8 if d[0] == d[1] => y - x == 8,
            8 if d[0] == -d[1] => x + y == 8,
            8 => x == 8 || y == 8,
            far => far < 8,
        }
    };
    let up = d[m] > 0;
    let step = if up { 1 } else { -1 };
    let past = |p: i64, i: i64| if up { i * 16 >= p } else { i * 16 <= p };
    let mut first = (a[m] + 8).div_euclid(16) - step;
    while !(past(a[m], first) || near(a, first)) {
        first += step
    }
    let mut last = (b[m] + 8).div_euclid(16) + step;
    while last != first - step && (!past(-b[m], -last) && last * 16 != b[m] || near(b, last)) {
        last -= step
    }
    let count = (last - first) * step + 1;
    if count <= 0 {
        return;
    }
    let start = dashes.as_ref().map_or(0, |d| d.at);
    if let Some(d) = dashes {
        d.at = d.at.wrapping_add(count as u64)
    }
    let (lo, hi) = (first.min(last).max(within[m] as i64), first.max(last).min(within[m + 2] as i64 - 1));
    if lo > hi {
        return;
    }
    let all = dashes.as_ref().map_or(0, |d| d.all());
    let mut i = if up { lo } else { hi };
    let mut left = hi - lo + 1;
    while left > 0 {
        let j = ceil(from(i), len * 16);
        let mut n = 1;
        if m == 0 || d[o] == 0 {
            if slope == 0 {
                n = left
            } else {
                while n < left && ceil(from(i + n * step), len * 16) == j {
                    n += 1
                }
            }
        }
        let mut on = true;
        if let (Some(d), 1..) = (dashes.as_ref(), all) {
            let (o, more) = d.now(start.wrapping_add(((i - first) * step) as u64), all);
            on = o;
            n = n.min(more as i64)
        }
        if (within[o] as i64..within[o + 2] as i64).contains(&j) {
            let (p, q) = if up { (i, i + n) } else { (i - n + 1, i + 1) };
            let r = if m == 0 { [p, j, q, j + 1] } else { [j, p, j + 1, q] };
            if on { &mut out.on } else { &mut out.off }.push(r.map(|v| v as i32))
        }
        i += n * step;
        left -= n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn points_of_a_line() {
        let mut out = Drawn::default();
        let all = [0, 0, 100, 100];
        line([12 * 16, 12 * 16], [16 * 16, 10 * 16], &mut None, &all, &mut out);
        assert_eq!(out.on, [[12, 12, 13, 13], [13, 11, 15, 12], [15, 10, 16, 11]]);
        let mut out = Drawn::default();
        line([0, 0], [160, 0], &mut Some(Dashes { lens: vec![3, 2], at: 1 }), &[2, 0, 9, 5], &mut out);
        assert_eq!((out.on, out.off), (vec![[4, 0, 7, 1]], vec![[2, 0, 4, 1], [7, 0, 9, 1]]));
        let mut out = Drawn::default();
        line([-1 << 27, 80], [1 << 27, 80], &mut None, &all, &mut out);
        assert_eq!(out.on, [[0, 5, 100, 6]]);
    }
}
