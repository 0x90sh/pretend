//! Scaling of bitmaps: which source pixels of a row or column contribute to a destination pixel.

#[derive(Clone, Copy, Debug)]
pub struct Way {
    pub from: i32,
    pub n: i32,
    pub to: i32,
    pub m: i32,
    pub turned: bool,
    pub plain: bool,
    pub first: bool,
    pub again: bool,
}

impl Way {
    fn last(&self, i: i64) -> i64 {
        if self.again {
            return i.rem_euclid(self.n as i64);
        }
        if i < 0 || self.n == self.m || self.plain {
            return i.clamp(-1, self.n as i64 - 1);
        }
        ((2 * i + 1) * self.n as i64 - self.first as i64) / (2 * self.m as i64)
    }

    fn of(&self, i: i64) -> i32 {
        (self.from as i64 + if self.turned { self.n as i64 - 1 - i } else { i }) as i32
    }

    pub fn at(&self, x: i32) -> i32 {
        self.of(self.last(x as i64 - self.to as i64))
    }

    pub fn group(&self, x: i32) -> [i32; 2] {
        let i = x as i64 - self.to as i64;
        let last = self.last(i);
        let (a, b) = (self.of((self.last(i - 1) + 1).min(last)), self.of(last));
        [a.min(b), a.max(b)]
    }

    pub fn smaller(&self) -> bool {
        self.m < self.n
    }

    pub fn shares(&self, x: i32) -> Vec<(i32, f32)> {
        let i = x as i64 - self.to as i64;
        let k = self.n as f64 / self.m as f64;
        let (a, b) = (i as f64 * k, (i + 1) as f64 * k);
        let part = |j: i64| ((b.min((j + 1) as f64) - a.max(j as f64)) / k) as f32;
        (a.floor() as i64..(b.ceil() as i64).min(self.n as i64))
            .map(|j| (self.of(j), part(j)))
            .filter(|s| s.1 > 0.)
            .collect()
    }
}

pub fn sharp(left: f32, v: f32, right: f32) -> f32 {
    v + (2. * v - left - right) / 4.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn which_points() {
        let all = |n, m, turned| {
            (0..m)
                .map(|x| Way { from: 0, n, to: 0, m, turned, plain: false, first: false, again: false }.at(x))
                .collect::<Vec<_>>()
        };
        assert_eq!(all(6, 13, false), [0, 0, 1, 1, 2, 2, 3, 3, 3, 4, 4, 5, 5]);
        assert_eq!(all(16, 5, true), [14, 11, 7, 4, 1]);
        assert_eq!(all(4, 3, true), [3, 1, 0]);
        assert_eq!(
            [0, 1, 2].map(|x| Way {
                from: 0,
                n: 4,
                to: 0,
                m: 3,
                turned: false,
                plain: true,
                first: false,
                again: false
            }
            .at(x)),
            [0, 1, 2]
        );
        let groups = |n, m, turned| {
            (0..m)
                .map(|x| Way { from: 0, n, to: 0, m, turned, plain: false, first: false, again: false }.group(x))
                .collect::<Vec<_>>()
        };
        assert_eq!(groups(6, 4, false), [[0, 0], [1, 2], [3, 3], [4, 5]]);
        assert_eq!(groups(6, 4, true), [[5, 5], [3, 4], [2, 2], [0, 1]]);
        assert_eq!(groups(4, 9, false)[4..7], [[2, 2]; 3]);
    }
}
