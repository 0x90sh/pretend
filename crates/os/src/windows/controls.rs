//! The bitmaps of buttons, check marks and arrows that the system keeps for user32. They match
//! `DrawFrameControl`, with glyphs from the Marlett font.

use super::blits::{self, Fetch, Mix};
use super::canvas::{Brush, Goal, Of, View};
use super::font::Shape;
use super::frames::{color, Art, WHITE};
use super::raster::{area, Change, Kind, Rect, Surface};
use super::*;

const PAPER: usize = 5;
const TEXT: usize = 8;
const FACE: usize = 15;
const SHADOW: usize = 16;
const DARK: usize = 21;
const LIGHT: usize = 22;
const HOT: usize = 26;

#[derive(Clone, Copy, PartialEq)]
enum How {
    Plain,
    Pushed,
    Hot,
    Gray,
}

#[derive(Clone, Copy, PartialEq)]
enum Inside {
    White,
    Face,
    Half,
}

#[derive(Clone, Copy, PartialEq)]
enum Thing {
    Title(char, How),
    Bar(char, How),
    Mark(char),
    Arrow(char, How),
    Grip(char, char),
    Check(Inside, Option<usize>),
    Radio(Inside, Option<usize>),
    Round,
    Empty(usize),
}

const TITLES: [(char, usize); 5] = [('r', 4), ('0', 4), ('2', 3), ('s', 3), ('1', 4)];
const WAYS: [How; 4] = [How::Plain, How::Pushed, How::Hot, How::Gray];
const BOXES: [(Inside, Option<usize>); 5] = [
    (Inside::White, None),
    (Inside::White, Some(TEXT)),
    (Inside::Face, None),
    (Inside::Face, Some(TEXT)),
    (Inside::Face, Some(SHADOW)),
];

fn thing(i: u64) -> Option<([i32; 2], Thing)> {
    let i = i as u32 as usize;
    let title = |i: usize| TITLES.iter().flat_map(|(c, n)| WAYS[..*n].iter().map(|h| Thing::Title(*c, *h))).nth(i);
    let check = |(inside, mark)| Thing::Check(inside, mark);
    let radio = |(inside, mark)| Thing::Radio(inside, mark);
    Some(match i {
        0..=17 => ([20, 18], title(i)?),
        18..=28 => ([17, 15], title(i - 18)?),
        29..=38 => ([22, 22], Thing::Empty(TEXT)),
        39 | 40 => ([88, 22], Thing::Empty(i - 12)),
        41..=44 => ([20, 18], title(i - 41)?),
        45 => ([17, 17], Thing::Grip('o', 'p')),
        46..=61 => ([17, 17], Thing::Bar(['5', '6', '4', '3'][(i - 46) / 4], WAYS[(i - 46) % 4])),
        62..=64 => ([15, 15], Thing::Mark(['8', 'a', 'h'][i - 62])),
        65..=70 => ([17, 17], Thing::Arrow(['5', '6'][(i - 65) / 3], [How::Plain, How::Hot, How::Gray][(i - 65) % 3])),
        71 => ([13, 13], Thing::Round),
        72..=76 => ([13, 13], check(BOXES[i - 72])),
        77..=81 => ([13, 13], radio(BOXES[i - 77])),
        83 => ([13, 13], Thing::Check(Inside::Half, Some(SHADOW))),
        85 | 86 => ([13, 13], check(BOXES[4])),
        87..=90 => ([15, 15], Thing::Mark(['r', '2', '1', '0'][i - 87])),
        91 => ([17, 17], Thing::Grip('x', 'y')),
        92 => ([15, 15], Thing::Mark('w')),
        _ => return None,
    })
}

impl Thing {
    fn draw(self, w: &mut Windows, m: &mut Machine, art: &mut Art, all: Rect) -> Result<(), Out> {
        use Thing::*;
        let edges = match self {
            Title(_, How::Pushed) => vec![[DARK, PAPER], [SHADOW, LIGHT]],
            Title(..) => vec![[PAPER, DARK], [LIGHT, SHADOW]],
            Bar(_, How::Pushed) => vec![[SHADOW, SHADOW], [FACE, FACE]],
            Bar(..) => vec![[LIGHT, DARK], [PAPER, SHADOW]],
            Check(..) => vec![[SHADOW, PAPER], [DARK, LIGHT]],
            _ => vec![],
        };
        let mut r = all;
        for [a, b] in edges {
            art.edge(m, &mut r, color(a), color(b))?
        }
        let back = match self {
            Mark(_) | Round | Check(Inside::White | Inside::Half, _) => WHITE,
            Radio(..) => 0,
            Empty(i) => color(i),
            _ => color(FACE),
        };
        art.fill(m, r, back)?;
        if let Check(Inside::Half, _) = self {
            for (x, y) in (r[1]..r[3]).flat_map(|y| (r[0]..r[2]).map(move |x| (x, y))).filter(|(x, y)| (x + y) % 2 != 0)
            {
                art.fill(m, [x, y, x + 1, y + 1], color(FACE))?
            }
        }
        let signs: Vec<(char, usize, i32)> = match self {
            Title(c, how) | Bar(c, how) | Arrow(c, how) => match how {
                How::Plain => vec![(c, TEXT, 0)],
                How::Pushed => vec![(c, TEXT, 1)],
                How::Hot => vec![(c, HOT, 0)],
                How::Gray => vec![(c, PAPER, 1), (c, SHADOW, 0)],
            },
            Mark(c) => vec![(c, TEXT, 0)],
            Grip(a, b) => vec![(a, PAPER, 0), (b, SHADOW, 0)],
            Check(_, mark) => mark.map(|i| ('b', i, 0)).into_iter().collect(),
            Radio(inside, mark) => {
                let first = if inside == Inside::White { PAPER } else { FACE };
                let ring = [('n', first, 0), ('m', LIGHT, 0), ('l', DARK, 0), ('k', PAPER, 0), ('j', SHADOW, 0)];
                ring.into_iter().chain(mark.map(|i| ('i', i, 0))).collect()
            }
            Round => "nmlkj".chars().map(|c| (c, TEXT, 0)).collect(),
            Empty(_) => vec![],
        };
        let r = match self {
            Title(..) | Bar(..) => r,
            Mark(_) => area::moved(&all, -1, 0),
            _ => all,
        };
        let f = marlett(w, m, (r[2] - r[0]).min(r[3] - r[1]));
        for (c, i, by) in signs {
            let c = c.to_string();
            let x = r[0] + (r[2] - r[0] - f.wide(&c)).div_euclid(2);
            art.letters(m, &f, [x + by, r[1] + by], &c, color(i), None)?
        }
        Ok(())
    }
}

fn marlett(w: &mut Windows, m: &mut Machine, high: i32) -> Shape {
    let mut f = [0; 92];
    f[..4].copy_from_slice(&high.to_le_bytes());
    // `SYMBOL_CHARSET`, `NONANTIALIASED_QUALITY`
    (f[23], f[26]) = (2, 3);
    for (to, c) in f[28..].chunks_exact_mut(2).zip("Marlett".encode_utf16()) {
        to.copy_from_slice(&c.to_le_bytes())
    }
    w.font_for(m, &f, &[16., 0., 0., 16.], false, true)
}

pub fn size(_: &mut Windows, m: &mut Machine, a: &A) -> R {
    let Some(([cx, cy], _)) = thing(a[0]) else { return Err(Out::Raw(0)) };
    m.cpu.write(a[1], &Bytes::new().u32(cx as u32).u32(cy as u32).0)?;
    Err(Out::Raw(1))
}

pub fn draw(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let Some((size, thing)) = thing(a[3]) else { return Err(Out::Raw(0)) };
    if size[0] == 88 {
        w.partial(m, "the button row of a title bar is drawn without its buttons")
    }
    let all = [0, 0, size[0], size[1]];
    let mut art =
        Art { g: Goal::new(View::own(Surface::new(size, 32, 4), Kind::new(32)), Of::Nothing, [0, 0], vec![all]) };
    thing.draw(w, m, &mut art, all)?;
    let view = art.g.view;
    w.drawing(m, a[0], |_, m, p| {
        let to = blits::sized(&p.map, [a[1] as i32, a[2] as i32, size[0], size[1]], p.g.org);
        let change = Change::new(&view.kind, &p.g.view.kind, [0, 0xff_ffff], 0xff_ffff);
        let Some(f) = Fetch::new(view, to, [0, 0, size[0], size[1]], 3, change, &areas::whole(&p.g.seen)) else {
            return Ok(1);
        };
        p.g.touch(&area::moved(
            &[to[0], to[1], to[0].saturating_add(to[2]), to[1].saturating_add(to[3])],
            -p.g.org[0],
            -p.g.org[1],
        ));
        blits::draw(m, &mut p.g, f, &Mix::Rop((a[4] >> 16) as u8), &Brush::None)?;
        Ok(1)
    })
}
