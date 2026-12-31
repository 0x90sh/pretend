//! Paths in 1/16 pixels: flattening curves into lines, and computing the outline of a wide pen.

/// Point types, as returned by `GetPath`.
pub const MOVE: u8 = 6;
pub const LINE: u8 = 2;
pub const BEZIER: u8 = 4;
pub const CLOSE: u8 = 1;
pub type Step = (u8, [i32; 2]);
pub type Figure = (Vec<[i32; 2]>, bool);

/// Flattens a Bézier curve with a step that halves where it bends and doubles where it is straight.
/// The first point is not included.
fn bezier(p: [[i32; 2]; 4], out: &mut Vec<[i32; 2]>) {
    let far = (0..2)
        .map(|k| p.iter().map(|p| p[k] as i64).max().unwrap() - p.iter().map(|p| p[k] as i64).min().unwrap())
        .max()
        .unwrap();
    let (s, t) = if far < 1 << 14 { (10, 13) } else { (24, 24) };
    let mut e = [0, 1].map(|k| {
        let [a, b, c, d] = p.map(|p| p[k] as i64);
        [a << s, (d - a) << s, (6 * (b - 2 * c + d)) << s, (6 * (a - 2 * b + c)) << s]
    });
    let bend = |e: &[[i64; 4]; 2]| e.iter().map(|e| e[2].abs().max(e[3].abs())).max().unwrap();
    let (mut n, mut k) = (1u32, 0);
    while bend(&e) > 64 << s << (2 * k) && k < 16 {
        k += 1;
        for e in &mut e {
            e[2] = (e[2] + e[3]) >> 1;
            e[1] = (e[1] - (e[2] >> (2 * k))) >> 1
        }
        n *= 2
    }
    for e in &mut e {
        *e = [e[0] << (t - s), e[1] << (t - s), e[2] << (t - s) >> (2 * k), e[3] << (t - s) >> (2 * k)]
    }
    while n > 1 {
        for e in &mut e {
            *e = [e[0] + e[1], e[1] + e[2], 2 * e[2] - e[3], e[2]]
        }
        n -= 1;
        out.push(e.map(|e| ((e[0] + (1 << (t - 1))) >> t) as i32));
        if bend(&e) > 64 << t && n < 1 << 16 {
            n *= 2;
            for e in &mut e {
                e[2] = (e[2] + e[3]) >> 3;
                e[1] = (e[1] - e[2]) >> 1;
                e[3] >>= 2
            }
        } else if n % 2 == 0 && e.iter().all(|e| (2 * e[2] - e[3]).abs().max(e[3].abs()) <= 16 << t) {
            n /= 2;
            for e in &mut e {
                *e = [e[0], 2 * e[1] + e[2], 8 * e[2] - 4 * e[3], 4 * e[3]]
            }
        }
    }
    out.push(p[3])
}

pub fn flat(path: &[Step]) -> Vec<Step> {
    let mut out: Vec<Step> = vec![];
    let mut i = 0;
    while let Some((kind, p)) = path.get(i) {
        match (kind & !CLOSE, path.get(i..i + 3), out.last().map(|l| l.1)) {
            (BEZIER, Some(c), Some(from)) => {
                let mut l = vec![];
                bezier([from, c[0].1, c[1].1, c[2].1], &mut l);
                out.extend(l.into_iter().map(|p| (LINE, p)));
                out.last_mut().unwrap().0 |= c[2].0 & CLOSE;
                i += 3
            }
            (k, ..) => {
                out.push((if k == BEZIER { LINE } else { *kind }, *p));
                i += 1
            }
        }
    }
    out
}

pub fn figures(path: &[Step]) -> Vec<Figure> {
    let mut out: Vec<Figure> = vec![];
    for (kind, p) in flat(path) {
        if kind & !CLOSE == MOVE || out.is_empty() {
            out.push((vec![], false))
        }
        let f = out.last_mut().unwrap();
        f.0.push(p);
        f.1 |= kind & CLOSE != 0
    }
    out.retain(|f| f.0.len() > 1 || f.1);
    out
}

/// Distance of the inner control points of a quarter ellipse from the corner of its bounding box.
const CORNER: f64 = 0.447_715_250_169_207;

fn curves(at: &[[i32; 2]], out: &mut Vec<Step>) {
    out.extend(at.iter().map(|p| (BEZIER, *p)))
}

pub fn ellipse(b: &[i32; 4]) -> Vec<Step> {
    let [l, t, r, d] = *b;
    let (w, h) = (r as i64 - l as i64, d as i64 - t as i64);
    let x = (((w + 1) / 2) as f64 * CORNER).floor() as i32;
    let y = ((h / 2) as f64 * CORNER).ceil() as i32;
    let (mx, top, low) = (l + (w / 2) as i32, t + ((h + 1) / 2) as i32, t + (h / 2) as i32);
    let mut o = vec![(MOVE, [r, top])];
    curves(
        &[
            [r, t + y],
            [r - x, t],
            [mx, t],
            [l + x, t],
            [l, t + y],
            [l, low],
            [l, d - y],
            [l + x, d],
            [mx, d],
            [r - x, d],
            [r, d - y],
            [r, top],
        ],
        &mut o,
    );
    o.last_mut().unwrap().0 |= CLOSE;
    o
}

pub fn round(b: &[i32; 4], part: [f64; 2]) -> Vec<Step> {
    let [l, t, r, d] = *b;
    let half = |size: i64, part: f64| (size as f64 * part.min(1.) / 2. + 0.5).floor() as i32;
    let (w, h) = (half(r as i64 - l as i64, part[0]), half(d as i64 - t as i64, part[1]));
    let (x, y) = ((w as f64 * CORNER).floor() as i32, (h as f64 * CORNER).ceil() as i32);
    let mut o = vec![(MOVE, [r, t + h])];
    curves(&[[r, t + y], [r - x, t], [r - w, t]], &mut o);
    o.push((LINE, [l + w, t]));
    curves(&[[l + x, t], [l, t + y], [l, t + h]], &mut o);
    o.push((LINE, [l, d - h]));
    curves(&[[l, d - y], [l + x, d], [l + w, d]], &mut o);
    o.push((LINE, [r - w, d]));
    curves(&[[r - x, d], [r, d - y], [r, d - h]], &mut o);
    o.last_mut().unwrap().0 |= CLOSE;
    o
}

/// The part of an ellipse between two angles, counterclockwise and in quarter turns.
pub fn arc(b: &[i32; 4], from: f64, to: f64) -> Vec<Step> {
    let (rx, ry) = ((b[2] as f64 - b[0] as f64) / 2., (b[3] as f64 - b[1] as f64) / 2.);
    let (cx, cy) = (b[0] as f64 + rx, b[1] as f64 + ry);
    let at = |x: f64, y: f64| [(cx + x * rx).round() as i32, (cy - y * ry).round() as i32];
    let sc = |q: f64| match q.rem_euclid(4.) {
        w if w == w.floor() => [(0., 1.), (1., 0.), (0., -1.), (-1., 0.)][w as usize & 3],
        _ => (q * std::f64::consts::FRAC_PI_2).sin_cos(),
    };
    let (s, c) = sc(from);
    let mut o = vec![(MOVE, at(c, s))];
    let (mut a, up) = (from, to > from);
    while a != to && o.len() < 64 {
        let next = if up { (a.floor() + 1.).min(to) } else { (a.ceil() - 1.).max(to) };
        if (next - a).abs() == 1. {
            let (w, h) = (b[2] as i64 - b[0] as i64, b[3] as i64 - b[1] as i64);
            let (x, y) = ((((w + 1) / 2) as f64 * CORNER).floor() as i32, (h / 2) as f64 * CORNER);
            let y = if up { y.ceil() } else { y.floor() } as i32;
            let k = a.min(next).rem_euclid(4.) as i32;
            let (right, top) = (k == 0 || k == 3, k < 2);
            let side = [b[if right { 2 } else { 0 }], if top { b[1] + y } else { b[3] - y }];
            let flat = [if right { b[2] - x } else { b[0] + x }, b[if top { 1 } else { 3 }]];
            let (s, c) = sc(next);
            let two = if (k % 2 == 0) == up { [side, flat] } else { [flat, side] };
            curves(&[two[0], two[1], at(c, s)], &mut o);
            a = next;
            continue;
        }
        let ((s0, c0), (s1, c1)) = (sc(a), sc(next));
        let k = 4. / 3. * ((next - a) * std::f64::consts::FRAC_PI_8).tan();
        curves(&[at(c0 - k * s0, s0 + k * c0), at(c1 + k * s1, s1 - k * c1), at(c1, s1)], &mut o);
        a = next
    }
    o
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum End {
    Round,
    Square,
    Flat,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Join {
    Round,
    Bevel,
    Miter,
}

#[derive(Clone, Debug)]
pub struct Pen {
    pub shape: [f64; 4],
    pub end: End,
    pub join: Join,
    pub miter: f64,
    pub dashes: Vec<f64>,
}

type P = [f64; 2];
type Polygons = Vec<Vec<[i32; 2]>>;
fn polygon(points: &[P], out: &mut Polygons) {
    let mut l: Vec<[i32; 2]> = points.iter().map(|p| p.map(|v| (v + 0.5).floor() as i32)).collect();
    let area: i128 = (0..l.len())
        .map(|i| (l[i], l[(i + 1) % l.len()]))
        .map(|(a, b)| a[0] as i128 * b[1] as i128 - a[1] as i128 * b[0] as i128)
        .sum();
    if area < 0 {
        l.reverse()
    }
    if area != 0 {
        out.push(l)
    }
}

/// The small pens of Windows are not circles. These are the corners of one quadrant in half pixels,
/// for widths 1 to 6.
const SMALL: [&[[i32; 2]]; 6] = [
    &[[0, 1], [1, 0]],
    &[[1, 2], [2, 0]],
    &[[1, 3], [3, 1]],
    &[[1, 4], [3, 3], [4, 1]],
    &[[1, 5], [3, 4], [4, 3], [5, 1]],
    &[[1, 6], [3, 5], [5, 3], [6, 1]],
];

fn cross(a: P, b: P) -> f64 {
    a[0] * b[1] - a[1] * b[0]
}

fn dot(a: P, b: P) -> f64 {
    a[0] * b[0] + a[1] * b[1]
}

fn plus(a: P, b: P, k: f64) -> P {
    [a[0] + b[0] * k, a[1] + b[1] * k]
}

impl Pen {
    fn ring(&self) -> Vec<P> {
        let [m0, m1, m2, m3] = self.shape;
        let (a, b) = (m0.hypot(m2), m1.hypot(m3));
        let width = (a / 16. + 0.5).floor();
        if (1. ..=6.).contains(&width) && (a - b).abs() < 1e-3 && (m0 * m1 + m2 * m3).abs() < 1e-3 {
            let mut l: Vec<[i32; 2]> =
                SMALL[width as usize - 1].iter().flat_map(|[x, y]| [[*x, *y], [-x, *y], [*x, -y], [-x, -y]]).collect();
            l.sort();
            l.dedup();
            return l.iter().map(|c| c.map(|v| v as f64 * 8.)).collect();
        }
        let k = 0.5 - CORNER / 2.;
        let at = |p: P| [p[0] * m0 + p[1] * m1, p[0] * m2 + p[1] * m3].map(|v| (v + 0.5).floor() as i32);
        let mut l = vec![];
        bezier([[0., -0.5], [-k, -0.5], [-0.5, -k], [-0.5, 0.]].map(at), &mut l);
        bezier([[-0.5, 0.], [-0.5, k], [-k, 0.5], [0., 0.5]].map(at), &mut l);
        l.iter().flat_map(|c| [*c, c.map(|v| -v)]).map(|c| c.map(|v| v as f64)).collect()
    }

    fn left(&self, ring: &[P], u: P, round: bool) -> P {
        let snap = |v: P| v.map(|v| (v / 8. - 0.5).ceil() * 8.);
        if round {
            let far = |a: &P, b: &P| cross(*a, u).total_cmp(&cross(*b, u)).then(dot(*a, u).total_cmp(&dot(*b, u)));
            return snap(ring.iter().copied().max_by(far).unwrap_or_default());
        }
        let [m0, m1, m2, m3] = self.shape;
        let det = m0 * m3 - m1 * m2;
        let v = [(u[0] * m3 - u[1] * m1) / det, (u[1] * m0 - u[0] * m2) / det];
        let k = v[0].hypot(v[1]) * 2. * det.signum();
        let v = [v[1] / k, -v[0] / k];
        snap([v[0] * m0 + v[1] * m1, v[0] * m2 + v[1] * m3])
    }

    fn along(&self, a: P, b: P) -> Option<P> {
        let [m0, m1, m2, m3] = self.shape;
        let det = m0 * m3 - m1 * m2;
        let d = [b[0] - a[0], b[1] - a[1]];
        let len = ((d[0] * m3 - d[1] * m1) / det).hypot((d[1] * m0 - d[0] * m2) / det) * 2.;
        (len > 1e-9 && len.is_finite()).then(|| d.map(|v| v / len))
    }

    fn wedge(&self, ring: &[P], c: P, from: P, to: P, out: &mut Polygons) {
        let turn = cross(from, to);
        if turn == 0. && dot(from, to) >= 0. {
            return;
        }
        let way = if turn > 0. { 1. } else { -1. };
        let within = |v: &&P| cross(from, **v) * way > 0. && (turn == 0. || cross(**v, to) * way > 0.);
        let mut on: Vec<(f64, P)> =
            ring.iter().filter(within).map(|v| (-dot(from, *v) / v[0].hypot(v[1]), *v)).collect();
        on.sort_by(|a, b| a.0.total_cmp(&b.0));
        let mut l = vec![c, plus(c, from, 1.)];
        l.extend(on.iter().map(|(_, v)| plus(c, v.map(|v| if v == 0. { 0. } else { v - v.signum() }), 1.)));
        l.push(plus(c, to, 1.));
        polygon(&l, out)
    }

    fn stroke(&self, ring: &[P], p: &[P], closed: bool, out: &mut Polygons) {
        let soft = self.join == Join::Round && self.end != End::Flat;
        let minus = |v: P| v.map(|v| -v);
        let mut way: Vec<(P, P, P, P)> = vec![];
        for i in 0..if closed { p.len() } else { p.len() - 1 } {
            let (a, b) = (p[i], p[(i + 1) % p.len()]);
            if let Some(u) = self.along(a, b) {
                way.push((a, b, self.left(ring, u, soft), u))
            }
        }
        if way.is_empty() {
            if self.end == End::Round {
                let n = self.left(ring, [1., 0.], soft);
                self.wedge(ring, p[0], n, minus(n), out);
                self.wedge(ring, p[0], minus(n), n, out)
            }
            return;
        }
        let last = way.len() - 1;
        for (i, (a, b, n, u)) in way.iter().enumerate() {
            let (mut a, mut b, mut m, mut o) = (*a, *b, *n, *n);
            let (first, end) = (!closed && i == 0, !closed && i == last);
            if self.end == End::Square && first {
                (a, m) = (plus(a, *u, -1.), self.left(ring, *u, false))
            }
            if self.end == End::Square && end {
                (b, o) = (plus(b, *u, 1.), self.left(ring, *u, false))
            }
            polygon(&[plus(a, m, 1.), plus(b, o, 1.), plus(b, o, -1.), plus(a, m, -1.)], out);
            if self.end == End::Round && first {
                self.wedge(ring, a, m, minus(m), out)
            }
            if self.end == End::Round && end {
                self.wedge(ring, b, minus(o), o, out)
            }
            if end {
                continue;
            }
            let (c, _, m, v) = way[if i == last { 0 } else { i + 1 }];
            let turn = cross(*u, v);
            let s = if turn > 0. { 1. } else { -1. };
            let (e, f) = (n.map(|v| v * s), m.map(|v| v * s));
            if self.join == Join::Round {
                self.wedge(ring, c, e, f, out);
                continue;
            }
            let (e, f) = (plus(c, e, 1.), plus(c, f, 1.));
            let k = cross([f[0] - e[0], f[1] - e[1]], v) / turn;
            if self.join == Join::Miter && turn != 0. && k > 0. && (k * k + 1.).sqrt() <= self.miter {
                polygon(&[c, e, plus(e, *u, k), f], out)
            } else {
                polygon(&[c, e, f], out)
            }
        }
    }

    pub fn over(&self, figures: &[Figure]) -> Polygons {
        let mut out = vec![];
        let ring = self.ring();
        for (p, closed) in figures {
            let p: Vec<P> = p.iter().map(|p| p.map(|v| v as f64)).collect();
            if p.is_empty() {
                continue;
            }
            if self.dashes.iter().sum::<f64>() < 1e-3 {
                self.stroke(&ring, &p, *closed, &mut out);
                continue;
            }
            let (mut at, mut left) = (0, self.dashes[0].max(1e-3));
            let mut now = vec![p[0]];
            for i in 0..if *closed { p.len() } else { p.len() - 1 } {
                let (mut a, b) = (p[i], p[(i + 1) % p.len()]);
                while let Some(u) = self.along(a, b) {
                    let len = (b[0] - a[0]).hypot(b[1] - a[1]) / (2. * u[0].hypot(u[1]));
                    if len <= left {
                        left -= len;
                        break;
                    }
                    a = [a[0] + u[0] * 2. * left, a[1] + u[1] * 2. * left];
                    if at % 2 == 0 {
                        now.push(a);
                        self.stroke(&ring, &now, false, &mut out)
                    }
                    if out.len() > 1 << 20 {
                        return out;
                    }
                    at += 1;
                    left = self.dashes[at % self.dashes.len()].max(1e-3);
                    now = vec![a]
                }
                now.push(b)
            }
            if at % 2 == 0 && now.len() > 1 {
                self.stroke(&ring, &now, false, &mut out)
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::super::area;
    use super::*;

    #[test]
    fn curves_as_lines() {
        let l: Vec<[i32; 2]> = figures(&ellipse(&[0, 0, 336, 176])).remove(0).0;
        assert_eq!(
            l[..9],
            [[336, 88], [323, 54], [287, 26], [233, 7], [168, 0], [103, 7], [49, 26], [13, 54], [0, 88]]
        );
        let mut o = vec![];
        bezier([[0, 0], [320, 0], [0, 272], [400, 272]], &mut o);
        assert_eq!(
            o,
            [[93, 12], [141, 43], [162, 86], [170, 136], [182, 186], [214, 230], [281, 260], [333, 269], [400, 272]]
        );
    }

    #[test]
    fn pens() {
        let pen = Pen { shape: [48., 0., 0., 48.], end: End::Flat, join: Join::Miter, miter: 10., dashes: vec![] };
        let of = |pen: &Pen, p: &[[i32; 2]]| {
            area::inside(&pen.over(&[(p.iter().map(|p| p.map(|v| v * 16)).collect(), false)]), true, &[0, 0, 50, 50])
                .unwrap()
        };
        assert_eq!(of(&pen, &[[5, 5], [15, 5]]), [[5, 4, 15, 7]]);
        assert_eq!(of(&pen, &[[5, 5], [15, 5], [15, 20]]), [[5, 4, 17, 7], [14, 7, 17, 20]]);
        assert_eq!(of(&Pen { end: End::Square, ..pen.clone() }, &[[5, 5], [15, 5]]), [[4, 4, 17, 7]]);
        assert_eq!(of(&Pen { dashes: vec![1., 1.], ..pen }, &[[5, 5], [15, 5]]), [[5, 4, 8, 7], [11, 4, 14, 7]]);
    }
}
