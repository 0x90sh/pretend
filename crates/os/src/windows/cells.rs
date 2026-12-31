//! The screen buffer of a console: lines of cells with a character and its attributes. Text is
//! written with line breaks, control sequences and scrolling, and programs can read the cells back.

use pretend_keep::Keep;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Character and attributes: four bits text color, four bits background, 0x4000 reversed, 0x8000
/// underlined.
pub type Cell = (u16, u16);

pub const LEFT: u16 = 0x100;
pub const RIGHT: u16 = 0x200;
pub const HALVES: u16 = LEFT | RIGHT;

#[rustfmt::skip]
const WIDE: [(u16, u16); 42] = [
    (0x1100, 0x115f), (0x231a, 0x231b), (0x2329, 0x232a), (0x23e9, 0x23ec), (0x23f0, 0x23f0), (0x23f3, 0x23f3), (0x25fd, 0x25fe), (0x2614, 0x2615),
    (0x2648, 0x2653), (0x267f, 0x267f), (0x2693, 0x2693), (0x26a1, 0x26a1), (0x26aa, 0x26ab), (0x26bd, 0x26be), (0x26c4, 0x26c5), (0x26ce, 0x26ce),
    (0x26d4, 0x26d4), (0x26ea, 0x26ea), (0x26f2, 0x26f3), (0x26f5, 0x26f5), (0x26fa, 0x26fa), (0x26fd, 0x26fd), (0x2705, 0x2705), (0x270a, 0x270b),
    (0x2728, 0x2728), (0x274c, 0x274c), (0x274e, 0x274e), (0x2753, 0x2755), (0x2757, 0x2757), (0x2795, 0x2797), (0x27b0, 0x27b0), (0x27bf, 0x27bf),
    (0x2b1b, 0x2b1c), (0x2b50, 0x2b50), (0x2b55, 0x2b55), (0x2e80, 0x303e), (0x3041, 0x3247), (0x3250, 0xa4c6), (0xa960, 0xa97c), (0xac00, 0xd7a3),
    (0xf900, 0xfaff), (0xfe10, 0xfe6b),
];

pub fn spread(t: &[u16]) -> Vec<Cell> {
    let mut v = Vec::with_capacity(t.len());
    for c in t {
        match c {
            0xd800..=0xdbff => v.push((*c, LEFT)),
            0xdc00..=0xdfff => v.push((*c, RIGHT)),
            0xff01..=0xff60 | 0xffe0..=0xffe6 => v.extend([(*c, LEFT), (*c, RIGHT)]),
            _ if *c >= 0x1100 && WIDE.iter().any(|(a, b)| a <= c && c <= b) => v.extend([(*c, LEFT), (*c, RIGHT)]),
            _ => v.push((*c, 0)),
        }
    }
    v
}

const PROCESSED: u32 = 1;
const WRAP: u32 = 2;
const SEQUENCES: u32 = 4;
const ONLY_DOWN: u32 = 8;
const PLAIN: u16 = 7;
pub const MOST: i64 = 1 << 23;

#[derive(Clone, Keep)]
pub struct Screen {
    pub mode: u32,
    pub size: (i16, i16),
    pub window: (i16, i16),
    pub from: (i16, i16),
    pub at: (i16, i16),
    pub color: u16,
    pub cursor: (u32, u8),
    pub users: u32,
    top: u64,
    lines: Arc<BTreeMap<u64, Vec<Cell>>>,
    /// The last cell of a line was written, so the next character wraps.
    late: bool,
    margins: Option<(i16, i16)>,
    open: Arc<str>,
    bold: bool,
    saved: ((i16, i16), u16),
    before: Option<Arc<(BTreeMap<u64, Vec<Cell>>, u64, (i16, i16))>>,
}

#[derive(Default, Debug)]
pub struct Told {
    pub answer: String,
    pub title: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub x: (i16, i16),
    pub y: (i16, i16),
}

impl Part {
    pub fn cut(self, o: Part) -> Part {
        let both = |a: (i16, i16), b: (i16, i16)| (a.0.max(b.0), a.1.min(b.1));
        Part { x: both(self.x, o.x), y: both(self.y, o.y) }
    }

    pub fn is_empty(self) -> bool {
        self.x.0 > self.x.1 || self.y.0 > self.y.1
    }

    fn has(self, x: i32, y: i32) -> bool {
        x >= self.x.0 as i32 && x <= self.x.1 as i32 && y >= self.y.0 as i32 && y <= self.y.1 as i32
    }
}

pub const COLORS: [u32; 16] = [
    0x0c0c0c, 0xda3700, 0x0ea113, 0xdd963a, 0x1f0fc5, 0x981788, 0x009cc1, 0xcccccc, 0x767676, 0xff783b, 0x0cc616,
    0xd6d661, 0x5648e7, 0x9e00b4, 0xa5f1f9, 0xf2f2f2,
];

/// Control sequences count red as 1 and blue as 4, the attributes the other way round.
fn swapped(c: u16) -> u16 {
    c & 0xa | (c & 1) << 2 | c >> 2 & 1
}

fn nearest(r: i64, g: i64, b: i64) -> u16 {
    let far = |c: u32| {
        [(r, c & 0xff), (g, c >> 8 & 0xff), (b, c >> 16)].iter().map(|(x, y)| (x - *y as i64).pow(2)).sum::<i64>()
    };
    (0..16).min_by_key(|i| far(COLORS[*i as usize])).unwrap()
}

fn of_table(n: i64) -> u16 {
    let step = |v: i64| if v == 0 { 0 } else { 55 + 40 * v };
    match n {
        0..=15 => swapped(n as u16),
        16..=231 => nearest(step((n - 16) / 36), step((n - 16) / 6 % 6), step((n - 16) % 6)),
        _ => nearest(8 + 10 * (n.min(255) - 232), 8 + 10 * (n.min(255) - 232), 8 + 10 * (n.min(255) - 232)),
    }
}

impl Screen {
    pub fn new(size: (i16, i16), window: (i16, i16)) -> Screen {
        Screen {
            mode: PROCESSED | WRAP,
            size,
            window,
            from: (0, 0),
            at: (0, 0),
            color: PLAIN,
            cursor: (25, 1),
            users: 0,
            top: 0,
            lines: Default::default(),
            late: false,
            margins: None,
            open: "".into(),
            bold: false,
            saved: ((0, 0), PLAIN),
            before: None,
        }
    }

    pub fn all(&self) -> Part {
        Part { x: (0, self.size.0 - 1), y: (0, self.size.1 - 1) }
    }

    pub fn cell(&self, x: i16, y: i16) -> Cell {
        self.lines.get(&(self.top + y as u64)).and_then(|l| l.get(x as usize)).copied().unwrap_or((32, PLAIN))
    }

    fn line(&mut self, y: i16) -> &mut Vec<Cell> {
        let w = self.size.0 as usize;
        Arc::make_mut(&mut self.lines).entry(self.top + y as u64).or_insert_with(|| vec![(32, PLAIN); w])
    }

    pub fn set(&mut self, x: i16, y: i16, c: Cell) {
        self.line(y)[x as usize] = c
    }

    fn ink(&self) -> u16 {
        self.color | if self.bold { 8 } else { 0 }
    }

    fn follow(&mut self) {
        let to = |at: i16, from: i16, n: i16| if at < from { at } else { from.max(at - n + 1) };
        self.from = (to(self.at.0, self.from.0, self.window.0), to(self.at.1, self.from.1, self.window.1))
    }

    pub fn go(&mut self, x: i16, y: i16) {
        (self.at, self.late) = ((x, y), false);
        self.follow()
    }

    pub fn resize(&mut self, w: i16, h: i16) -> bool {
        if w < self.window.0.max(1) || h < self.window.1.max(1) || w as i64 * h as i64 > MOST {
            return false;
        }
        let up = (self.at.1 as i32 - h as i32 + 1).max(0) as i16;
        self.top += up as u64;
        self.size = (w, h);
        let kept = self.top..self.top + h as u64;
        let lines = Arc::make_mut(&mut self.lines);
        lines.retain(|n, _| kept.contains(n));
        lines.values_mut().for_each(|l| l.resize(w as usize, (32, PLAIN)));
        (self.at, self.late) = ((self.at.0.min(w - 1), self.at.1 - up), false);
        self.from = (self.from.0.min(w - self.window.0), (self.from.1 - up).max(0).min(h - self.window.1));
        true
    }

    pub fn show(&mut self, p: Part) -> bool {
        let near = |(a, b): (i16, i16), size: i16| {
            let by = if a < 0 { a.saturating_neg() } else { (size - 1).saturating_sub(b).min(0) };
            (a.saturating_add(by), b.saturating_add(by))
        };
        let p = Part { x: near(p.x, self.size.0), y: near(p.y, self.size.1) };
        let ok = !p.is_empty() && p == p.cut(self.all());
        if ok {
            (self.from, self.window) = ((p.x.0, p.y.0), (p.x.1 - p.x.0 + 1, p.y.1 - p.y.0 + 1))
        }
        ok
    }

    pub fn part_shown(&self) -> Part {
        let end = |a: i16, n: i16| a + n - 1;
        Part { x: (self.from.0, end(self.from.0, self.window.0)), y: (self.from.1, end(self.from.1, self.window.1)) }
    }

    pub fn text(&self) -> Vec<String> {
        let p = self.part_shown();
        let line = |y: i16| {
            let whole = |c: &Cell| c.1 & RIGHT == 0 || (0xdc00..0xe000).contains(&c.0);
            let t: Vec<u16> = (p.x.0..=p.x.1).map(|x| self.cell(x, y)).filter(whole).map(|c| c.0.max(32)).collect();
            String::from_utf16_lossy(&t).trim_end().to_string()
        };
        let mut v: Vec<String> = (p.y.0..=p.y.1).map(line).collect();
        while v.last().is_some_and(|l| l.is_empty()) {
            v.pop();
        }
        v
    }

    pub fn after(&self, x: i16, y: i16) -> usize {
        if x < 0 || y < 0 || x >= self.size.0 || y >= self.size.1 {
            return 0;
        }
        (self.size.1 - y) as usize * self.size.0 as usize - x as usize
    }

    pub fn each(&mut self, x: i16, y: i16, n: usize, mut f: impl FnMut(usize, &mut Cell)) -> usize {
        let n = n.min(self.after(x, y));
        let (w, mut done, mut x, mut y) = (self.size.0 as usize, 0, x as usize, y);
        while done < n {
            let k = (w - x).min(n - done);
            let l = self.line(y);
            for (i, c) in l[x..x + k].iter_mut().enumerate() {
                f(done + i, c)
            }
            if l.iter().all(|c| *c == (32, PLAIN)) {
                let gone = self.top + y as u64;
                Arc::make_mut(&mut self.lines).remove(&gone);
            }
            (done, x, y) = (done + k, 0, y.saturating_add(1));
        }
        n
    }

    pub fn mend(&mut self, x: i16, y: i16, n: usize) {
        let lone = |a: Cell, b: Cell| (a.1 & LEFT != 0) != (b.1 & RIGHT != 0);
        let last = y as usize * self.size.0 as usize + x as usize + n - 1;
        let end = ((last % self.size.0 as usize) as i16, (last / self.size.0 as usize) as i16);
        for ((x, y), new_left) in [((x - 1, y), false), (end, true)] {
            if x < 0 || x + 1 >= self.size.0 {
                continue;
            }
            let (a, b) = (self.cell(x, y), self.cell(x + 1, y));
            if lone(a, b) {
                let old = if new_left { (x + 1, b) } else { (x, a) };
                self.set(old.0, y, (32, old.1 .1 & !HALVES))
            }
        }
    }

    pub fn move_part(&mut self, from: Part, clip: Part, to: (i16, i16), fill: Cell) {
        let (dx, dy) = (to.0 as i32 - from.x.0 as i32, to.1 as i32 - from.y.0 as i32);
        let (seen, clip) = (from.cut(self.all()), clip.cut(self.all()));
        if seen.is_empty() || clip.is_empty() {
            return;
        }
        let old: Vec<Vec<Cell>> =
            (seen.y.0..=seen.y.1).map(|y| (seen.x.0..=seen.x.1).map(|x| self.cell(x, y)).collect()).collect();
        let left = seen.cut(clip);
        if !left.is_empty() {
            for y in left.y.0..=left.y.1 {
                self.each(left.x.0, y, (left.x.1 - left.x.0) as usize + 1, |_, c| *c = fill);
            }
        }
        for (i, l) in old.iter().enumerate() {
            let y = seen.y.0 as i32 + i as i32 + dy;
            for (k, c) in l.iter().enumerate() {
                let x = seen.x.0 as i32 + k as i32 + dx;
                if clip.has(x, y) {
                    self.set(x as i16, y as i16, *c)
                }
            }
        }
    }

    fn wipe(&mut self, x: i16, y: i16, n: usize) {
        let ink = self.color;
        self.each(x, y, n, |_, c| *c = (32, ink));
    }

    fn down(&mut self) {
        let (x, y) = self.at;
        if let Some((a, b)) = self.margins {
            let (a, b) = (self.from.1 + a, self.from.1 + b);
            if y == b {
                return self.shift(a, b, 1);
            }
        }
        if y + 1 < self.size.1 {
            self.at = (x, y + 1);
            return self.follow();
        }
        let first = self.top;
        Arc::make_mut(&mut self.lines).remove(&first);
        self.top += 1;
        if self.color != PLAIN {
            self.wipe(0, y, self.size.0 as usize)
        }
    }

    fn shift(&mut self, a: i16, b: i16, n: i16) {
        let part = Part { x: (0, self.size.0 - 1), y: (a, b) };
        let n = n.clamp(a - b - 1, b - a + 1);
        let fill = (32, self.color);
        self.move_part(part, part, (0, a - n), fill)
    }

    fn letters(&mut self, t: &[u16]) {
        let (w, ink) = (self.size.0, self.ink());
        let cells = if w > 1 { spread(t) } else { t.iter().map(|c| (*c, 0)).collect() };
        let mut t = &cells[..];
        while !t.is_empty() {
            if self.late {
                self.late = false;
                self.at.0 = 0;
                self.down()
            }
            let (x, y) = (self.at.0 as usize, self.at.1);
            let mut n = (w as usize - x).min(t.len());
            let split = x + n == w as usize && t[n - 1].1 & LEFT != 0;
            n -= split as usize;
            let line = self.line(y);
            if x > 0 && line[x].1 & RIGHT != 0 {
                line[x - 1] = (32, line[x - 1].1 & !HALVES)
            }
            if let Some(c) = line.get_mut(x + n).filter(|c| split || c.1 & RIGHT != 0) {
                *c = (32, c.1 & !HALVES)
            }
            for (c, new) in line[x..].iter_mut().zip(&t[..n]) {
                *c = (new.0, new.1 | ink)
            }
            let n_cells = n + split as usize;
            t = &t[n..];
            self.at.0 += n_cells as i16;
            if self.at.0 < w {
                break;
            }
            match (self.mode & WRAP != 0, self.mode & SEQUENCES != 0) {
                (true, true) => (self.at.0, self.late) = (w - 1, true),
                (true, false) => {
                    self.at.0 = 0;
                    self.down()
                }
                (false, true) => {
                    self.at.0 = w - 1;
                    t = &t[t.len().saturating_sub(1)..]
                }
                (false, false) => self.at.0 = 0,
            }
            if self.mode & (WRAP | SEQUENCES) == SEQUENCES && t.len() == 1 {
                self.set(w - 1, y, (t[0].0, ink));
                break;
            }
        }
        self.follow()
    }

    pub fn write(&mut self, t: &str) -> Told {
        let mut told = Told::default();
        let mut run: Vec<u16> = vec![];
        for c in t.chars() {
            let part = self.mode & SEQUENCES != 0 && (c == '\x1b' || !self.open.is_empty());
            if !part && (self.mode & PROCESSED == 0 || !matches!(c, '\r' | '\n' | '\x08' | '\t' | '\x07')) {
                run.extend(c.encode_utf16(&mut [0; 2]).iter());
                continue;
            }
            if !run.is_empty() {
                self.letters(&run);
                run.clear()
            }
            if part {
                self.sequence(c, &mut told);
                continue;
            }
            match c {
                '\r' => self.go(0, self.at.1),
                '\n' => {
                    self.late = false;
                    if self.mode & ONLY_DOWN == 0 {
                        self.at.0 = 0
                    }
                    self.down()
                }
                '\x08' => self.go((self.at.0 - 1).max(0), self.at.1),
                '\t' => {
                    let to = (self.at.0 / 8 + 1) * 8;
                    if to < self.size.0 || self.mode & SEQUENCES != 0 {
                        self.go(to.min(self.size.0 - 1), self.at.1)
                    } else {
                        self.at.0 = 0;
                        self.down()
                    }
                }
                _ => {}
            }
        }
        if !run.is_empty() {
            self.letters(&run)
        }
        told
    }

    fn sequence(&mut self, c: char, told: &mut Told) {
        let mut s = self.open.to_string();
        s.push(c);
        let over = match s.as_bytes() {
            [_] => false,
            [_, b'['] => false,
            [_, b'[', ..] => ('@'..='~').contains(&c),
            [_, b']' | b'P' | b'X' | b'^' | b'_', ..] => c == '\x07' || s.len() > 3 && s.ends_with("\x1b\\"),
            [_, b' '..=b'/'] => false,
            _ => true,
        };
        if !over && s.len() < 4096 {
            self.open = s.into();
            return;
        }
        self.open = "".into();
        match &s[1..2] {
            "[" => {
                let body = &s[2..s.len() - 1];
                self.bracket(c, body, told)
            }
            "]" => {
                let t = s[2..].trim_end_matches(['\x07', '\\', '\x1b']);
                if let Some(t) = t.strip_prefix("0;").or(t.strip_prefix("2;")) {
                    told.title = Some(t.into())
                }
            }
            "7" => self.saved = (self.at, self.color),
            "8" => {
                self.color = self.saved.1;
                self.go(self.saved.0 .0, self.saved.0 .1)
            }
            "D" => self.down(),
            "E" => {
                self.at.0 = 0;
                self.down()
            }
            "M" => {
                let (a, b) = self.margins.map_or((self.from.1, self.from.1 + self.window.1 - 1), |(a, b)| {
                    (self.from.1 + a, self.from.1 + b)
                });
                if self.at.1 == a {
                    self.shift(a, b, -1)
                } else {
                    self.go(self.at.0, (self.at.1 - 1).max(0))
                }
            }
            "c" => {
                (self.color, self.bold, self.margins) = (PLAIN, false, None);
                let n = self.window.1 as usize * self.size.0 as usize;
                self.wipe(0, self.from.1, n);
                self.go(0, self.from.1)
            }
            _ => {}
        }
    }

    fn bracket(&mut self, c: char, body: &str, told: &mut Told) {
        let p: Vec<i64> =
            body.trim_start_matches(['?', '>', '=', '!']).split([';', ':']).map(|p| p.parse().unwrap_or(0)).collect();
        let first = p[0].clamp(0, 32_000) as i16;
        let n = first.max(1);
        let second = p.get(1).copied().unwrap_or(0).clamp(1, 32_000) as i16;
        let (w, (x, y)) = (self.size.0, self.at);
        let (low, high) = (self.from.1, self.from.1 + self.window.1 - 1);
        let (a, b) = self.margins.map_or((low, high), |(a, b)| (low + a, low + b));
        let line = |v: i16| (low as i32 + v as i32 - 1).min(high as i32) as i16;
        let right = |v: i32| v.clamp(0, w as i32 - 1) as i16;
        if body.starts_with('?') {
            if matches!(c, 'h' | 'l') {
                p.iter().for_each(|v| self.setting(*v, c == 'h'))
            }
            return;
        }
        let row = |y: i16| Part { x: (x, w - 1), y: (y, y) };
        let fill = (32, self.color);
        match c {
            'A' => self.go(x, (y - n.min(y)).max(low.min(y))),
            'B' | 'e' => self.go(x, (y as i32 + n as i32).min(high.max(y) as i32) as i16),
            'C' | 'a' => self.go(right(x as i32 + n as i32), y),
            'D' => self.go(right(x as i32 - n as i32), y),
            'E' => self.go(0, (y as i32 + n as i32).min(high as i32) as i16),
            'F' => self.go(0, (y - n.min(y)).max(low)),
            'G' | '`' => self.go(right(n as i32 - 1), y),
            'd' => self.go(x, line(n)),
            'H' | 'f' => self.go(right(second as i32 - 1), line(n)),
            'J' => {
                let (w, x) = (w as usize, x as usize);
                match first {
                    0 => self.wipe(x as i16, y, (high - y + 1).max(1) as usize * w - x),
                    1 => self.wipe(0, low, (y - low).max(0) as usize * w + x + 1),
                    2 => self.wipe(0, low, (high - low + 1) as usize * w),
                    _ => {}
                }
            }
            'K' => match first {
                0 => self.wipe(x, y, (w - x) as usize),
                1 => self.wipe(0, y, x as usize + 1),
                _ => self.wipe(0, y, w as usize),
            },
            'X' => self.wipe(x, y, n.min(w - x) as usize),
            '@' => self.move_part(row(y), row(y), (x.saturating_add(n), y), fill),
            'P' => {
                let from = Part { x: (x.saturating_add(n), w - 1), y: (y, y) };
                if from.is_empty() {
                    self.wipe(x, y, (w - x) as usize)
                } else {
                    self.move_part(from, row(y), (x, y), fill);
                    self.wipe(w - n, y, n as usize)
                }
            }
            'L' | 'M' if y >= a && y <= b => {
                self.shift(y, b, if c == 'L' { -n } else { n });
                self.at.0 = 0
            }
            'S' => self.shift(a, b, n),
            'T' => self.shift(a, b, -n),
            'r' => {
                let end = if p.len() > 1 && p[1] > 0 { second } else { self.window.1 }.min(self.window.1);
                self.margins = (n < end && (n > 1 || end < self.window.1)).then_some((n - 1, end - 1));
                self.go(0, low)
            }
            's' => self.saved = (self.at, self.color),
            'u' => self.go(self.saved.0 .0, self.saved.0 .1),
            'n' if first == 6 => told.answer = format!("\x1b[{};{}R", y - low + 1, x + 1),
            'n' if first == 5 => told.answer = "\x1b[0n".into(),
            'c' if first == 0 && !body.starts_with(['>', '=']) => {
                told.answer = "\x1b[?61;4;6;7;14;21;22;23;24;28;32;42;52c".into()
            }
            'c' if body.starts_with('>') => told.answer = "\x1b[>0;10;1c".into(),
            'm' => self.colors(&p),
            _ => {}
        }
    }

    fn setting(&mut self, what: i64, on: bool) {
        match what {
            25 => self.cursor.1 = on as u8,
            47 | 1047 | 1049 => {
                let n = self.window.1 as usize * self.size.0 as usize;
                if on && self.before.is_none() {
                    self.before = Some(Arc::new(((*self.lines).clone(), self.top, self.at)));
                    self.wipe(0, self.from.1, n);
                } else if let Some(b) = self.before.take().filter(|_| !on) {
                    (self.lines, self.top) = (Arc::new(b.0.clone()), b.1);
                    self.margins = None;
                    self.go(b.2 .0.min(self.size.0 - 1), b.2 .1.min(self.size.1 - 1))
                }
            }
            _ => {}
        }
    }

    fn colors(&mut self, p: &[i64]) {
        let mut i = 0;
        while i < p.len() {
            let v = p[i];
            let text = |s: &mut Self, c: u16| s.color = s.color & !0xf | c;
            let behind = |s: &mut Self, c: u16| s.color = s.color & !0xf0 | c << 4;
            match v {
                0 => (self.color, self.bold) = (PLAIN, false),
                1 => self.bold = true,
                22 => self.bold = false,
                4 => self.color |= 0x8000,
                24 => self.color &= !0x8000,
                7 => self.color |= 0x4000,
                27 => self.color &= !0x4000,
                30..=37 => text(self, swapped(v as u16 - 30)),
                39 => text(self, PLAIN),
                40..=47 => behind(self, swapped(v as u16 - 40)),
                49 => behind(self, 0),
                90..=97 => text(self, swapped(v as u16 - 82)),
                100..=107 => behind(self, swapped(v as u16 - 92)),
                38 | 48 => {
                    let get = |k: usize| p.get(i + k).copied().unwrap_or(0).clamp(0, 255);
                    let (c, n) = match get(1) {
                        5 => (of_table(get(2)), 2),
                        2 => (nearest(get(2), get(3), get(4)), 4),
                        _ => break,
                    };
                    if v == 38 {
                        text(self, c)
                    } else {
                        behind(self, c)
                    }
                    i += n
                }
                _ => {}
            }
            i += 1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_sequence_leaves_a_whole_screen() {
        let mut s = Screen::new((9, 4), (9, 3));
        s.mode = 7;
        for c in (b'@'..=b'~').map(char::from) {
            for p in ["", "0", "1", "2", "3;2", "9;9", "32000;32000", "99999999999999999999", "?1049", "?25", "1;2;3"] {
                s.write(&format!("ab\n\x1b[{p}{c}xyz\x1b[{p}{c}\x1bM\x1bD\t\u{1f600}0123456789"));
                assert!(s.at.0 >= 0 && s.at.0 < 9 && s.at.1 >= 0 && s.at.1 < 4, "{p}{c}: {:?}", s.at);
                assert!(s.lines.len() <= 4 && s.lines.values().all(|l| l.len() == 9), "{p}{c}");
            }
        }
        for m in 0..16 {
            s.mode = m;
            s.write("0123456789abcdefghijklmnopqrstuvwxyz\t\t\x08\r\n0123456789");
            assert!(s.at.0 >= 0 && s.at.0 < 9 && s.at.1 < 4, "mode {m}: {:?}", s.at);
        }
    }
}
