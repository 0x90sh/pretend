//! Device contexts and GDI objects. Handles live in the table that gdi32 shares with the kernel, and
//! DC attributes in program memory, where gdi32 changes them directly.

use super::areas::complexity;
use super::pictures::Bitmap;
use super::raster::{area, curve::Step, swapped, Rect, Surface};
use super::scale::Map;
use super::strokes::{Brush, Pen};
use super::update::dcx;
use super::win::rect_bytes;
use super::*;
use pretend_keep::Keep;

/// 24 bytes for each of 65536 handles, followed by screen capabilities and stock objects.
const TABLE: usize = 0x18_0000;
pub const SHARED: usize = 0x18_1000;
const STOCK: usize = TABLE + 0xb0;

const DC: u8 = 1;
const META_DC: u8 = 0x21;
pub const REGION: u8 = 4;
pub const BITMAP: u8 = 5;
const PALETTE: u8 = 8;
pub const COLORS: u8 = 9;
pub const FIRST_SPACE: u32 = 0x89_001f;
pub const FONT: u8 = 10;
pub const BRUSH: u8 = 0x10;
pub const PEN: u8 = 0x30;
pub const WIDE_PEN: u8 = 0x50;

#[rustfmt::skip]
const STOCKS: [u8; 22] = [
    BRUSH, BRUSH, BRUSH, BRUSH, BRUSH, BRUSH, PEN, PEN, PEN, 0, FONT, FONT, FONT, FONT, FONT, PALETTE, FONT, FONT, BRUSH, PEN, COLORS, BITMAP,
];

const FIRST_STOCK: u32 = 0x10;
fn stock_index(i: usize) -> usize {
    match i {
        15 => 0xb,
        20 => 0x1f,
        21 => 0xf,
        i => FIRST_STOCK as usize + i,
    }
}

pub const SYSTEM_FONT: u32 = 0x8a_001d;
pub const MENU_FONT: u32 = 0x8a_0090;
pub const BOLD_FONT: u32 = 0x8a_0091;
pub const STOCK_BITMAP: u32 = 0x85_000f;
pub const HOLLOW: u32 = 0x90_0015;
pub const DEFAULT_PALETTE: u32 = 0x88_000b;

/// Calls whose error code does not reach a 32-bit program.
#[rustfmt::skip]
pub const QUIET: &[&str] = &[
    "GdiCreateCompatibleBitmap", "GdiGetBitmapBits", "GdiCombineRgn", "GdiGetRegionData", "GdiGetAppClipBox", "GdiEndPath",
    "GdiCloseFigure", "GdiFillPath", "GdiStrokePath", "GdiStrokeAndFillPath", "GdiSelectClipPath", "GdiWidenPath", "GdiFlattenPath",
    "GdiBeginPath", "GdiAbortPath", "GdiPathToRegion", "GdiGetPath", "GdiLineTo", "GdiPolyDraw", "GdiGetMiterLimit", "GdiSetMiterLimit",
    "GdiGetColorAdjustment", "GdiSetBrushOrg", "GdiGetTextCharsetInfo", "GdiGetDCPoint",
];

/// Return value and error code (0 for none) of calls that deviate for a deleted device context. All
/// others return 0 and report an invalid handle.
#[rustfmt::skip]
const NO_DEVICE: &[(i32, u32, &[&str])] = &[
    (0, 0, &[
        "GdiGetKerningPairs", "GdiGetTextFaceW", "GdiGetFontUnicodeRanges", "GdiGetTextExtent", "GdiGetTransform", "GdiGetDCDword",
        "GdiGetAndSetDCDword", "GdiSetMiterLimit", "GdiSetColorAdjustment", "GdiGetBoundsRect", "GdiSetBoundsRect", "GdiGetDCObject",
        "GdiPatBlt", "GdiFillRgn", "GdiFrameRgn", "GdiInvertRgn", "GdiStretchDIBitsInternal", "GdiExtTextOutW", "GdiUpdateColors",
        "GdiSetSystemPaletteUse", "UserSelectPalette", "UserRealizePalette", "GdiGetRealizationInfo", "GdiCreateDIBitmapInternal",
    ]),
    (-1, 0, &["GdiGetGlyphOutline", "GdiGetGlyphIndicesW", "GdiGetNearestColor", "GdiSetPixel"]),
    (-1, 6, &["GdiGetFontData"]),
    (1, 6, &["GdiGetTextCharsetInfo"]),
    (-1, 87, &["GdiGetPath"]),
    (0, 87, &[
        "GdiGetMiterLimit", "GdiCloseFigure", "GdiFillPath", "GdiStrokePath", "GdiStrokeAndFillPath", "GdiWidenPath", "GdiPathToRegion",
        "GdiTransparentBlt", "GdiSetDIBitsToDeviceInternal",
    ]),
];

/// Default GDI handle quota of a process.
const MOST: usize = 10_000;
const FIRST: u32 = 0x100;
const FIRST_COLOR: u32 = 0x60;
pub fn color_brush(i: u32) -> u64 {
    ((BRUSH as u32) << 16 | FIRST_COLOR + i) as u64
}

pub const GREY_BRUSH: u32 = (BRUSH as u32) << 16 | FIRST_COLOR + user::COLORS.len() as u32;
const ATTR_LEN: u64 = 0x180;

pub fn shared() -> Vec<u8> {
    let mut b = Bytes::new().to(SHARED);
    for (at, v) in [
        (0, 0x4000),
        (4, 1),
        (0x18, user::WIDTH as u32),
        (0x1c, user::HEIGHT as u32),
        (0x20, 32),
        (0x24, 1),
        (0x28, u32::MAX),
        (0x30, u32::MAX),
        (0x34, 0x7e99),
        (0x38, 36),
        (0x3c, 36),
        (0x40, 51),
        (0x44, 96),
        (0x48, 96),
        (0x50, 24),
        (0x64, 0x7807),
        (0x68, 60),
        (0x6c, user::WIDTH as u32),
        (0x70, user::HEIGHT as u32),
        (0x74, 1),
        (0x8c, 2),
        // number of language packs: with at least one, gdi32 and user32 shape text through Uniscribe
        (0x94, 1),
    ] {
        b.put32(TABLE + at, v)
    }
    let mut stock = |index: usize, kind: u8| {
        let uniq = kind as u32 | 0x80;
        b.put64(index * 24, 0xff00_0000_0000_0000 | index as u64);
        b.put32(index * 24 + 12, uniq | (kind as u32 & 0x1f) << 16 | 1 << 24);
        (uniq << 16) as u64 | index as u64
    };
    let all: Vec<_> =
        STOCKS.iter().enumerate().filter(|x| *x.1 != 0).map(|(i, k)| (i, stock(stock_index(i), *k))).collect();
    for h in [MENU_FONT, BOLD_FONT] {
        stock(h as usize & 0xffff, FONT);
    }
    for (i, h) in all {
        b.put64(STOCK + i * 8, h)
    }
    for i in 0..=user::COLORS.len() as u32 {
        let index = (FIRST_COLOR + i) as usize;
        b.put64(index * 24, 0xff00_0000_0000_0000 | index as u64);
        b.put32(index * 24 + 12, (BRUSH as u32) << 16 | BRUSH as u32)
    }
    b.0
}

pub const MILLIMETRES: [i64; 2] = [508, 286];
fn caps(i: u32) -> u32 {
    match i {
        0 => 0x4000,
        2 | 14 | 36 | 119 => 1,
        4 => MILLIMETRES[0] as u32,
        6 => MILLIMETRES[1] as u32,
        8 | 118 => user::WIDTH as u32,
        10 | 117 => user::HEIGHT as u32,
        12 => 32,
        16 | 18 | 24 => u32::MAX,
        28 => 0x1ff,
        30 => 0xfe,
        32 => 0xff,
        34 => 0x7807,
        38 => 0x7e99,
        40 | 42 => 36,
        44 => 51,
        88 | 90 => 96,
        106 => 20,
        108 => 24,
        116 => 60,
        121 => 2,
        _ => 0,
    }
}

#[derive(Clone, Debug, Keep)]
pub struct Dc {
    pub hwnd: u32,
    pub memory: bool,
    pub attr: u64,
    pub bitmap: u32,
    pub palette: u32,
    pub shift: [i32; 2],
    pub world: [f32; 6],
    pub clip: Option<Vec<Rect>>,
    pub meta: Option<Vec<Rect>>,
    pub how: u32,
    pub part: Option<Vec<Rect>>,
    pub given: u64,
    pub own: bool,
    /// The path collected since `BeginPath`, in 1/16 pixels.
    pub path: Arc<Vec<Step>>,
    /// 0 without a path, 1 while it is being built, 2 when it is complete.
    pub making: u8,
    pub miter: f32,
    pub clockwise: bool,
    pub placed: Option<Map>,
    pub dash: u64,
    pub adjust: Arc<[u8]>,
    pub format: u32,
    pub kept: bool,
    pub bounding: bool,
    pub scale: [f32; 2],
    pub bounds: Option<Rect>,
    saved: Vec<(Arc<[u8]>, Arc<Dc>)>,
    idle: bool,
}

impl Dc {
    fn has_bounds(&self) -> u64 {
        if self.bounds.is_some_and(|b| b[0] < b[2] && b[1] < b[3]) {
            3
        } else {
            1
        }
    }
}

#[derive(Clone, Debug, Keep)]
pub enum Thing {
    Dc(Dc),
    Bitmap(Bitmap),
    Font(Arc<[u8]>),
    Brush(Arc<Brush>),
    Pen(Arc<Pen>),
    Region(Vec<Rect>, u64),
    Palette(Arc<[u8]>),
    Space(Arc<[u8]>),
    Client,
}

#[derive(Clone, Debug, Keep)]
pub struct Entry {
    pub handle: u32,
    pub pid: u32,
    pub thing: Thing,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    things: BTreeMap<u32, Entry>,
    free: VecDeque<u32>,
    next: u32,
    uniq: u32,
    attrs: BTreeMap<(u32, u64), Vec<u64>>,
    dying: BTreeSet<u32>,
    pub texts: paint::Texts,
    pub screens: BTreeMap<u32, Arc<Surface>>,
    pub glass: BTreeMap<u32, surface::Glass>,
    pub held: u64,
    pub fonts: shelf::Fonts,
    pub folded: bool,
}

const LARGE: usize = 1 << 16;

pub fn long(h: u32) -> u64 {
    h as i32 as i64 as u64
}

const ATTR: &[(usize, u32)] = &[
    (0, 2),
    (0x10, FIRST_SPACE),
    (0x20, 0x4180_0000),
    (0x2c, 0x4180_0000),
    (0x40, 0x4b),
    (0x44, 0x3d80_0000),
    (0x50, 0x3d80_0000),
    (0x64, 0x53),
    (0x68, 1),
    (0x88, 1),
    (0x98, 0x12_001f),
    (0xa0, 0x90_0010),
    (0xa8, 0xb0_0017),
    (0xb0, 0xff_ffff),
    (0xb4, 0xff_ffff),
    (0xc0, 0xff_ffff),
    (0xc4, 0xff_ffff),
    (0xd0, 1),
    (0xd4, 0x101_020d),
    (0xe0, 2),
    (0xe4, 1),
    (0xe8, 1),
    (0x100, u32::MAX),
    (0x104, u32::MAX),
    (0x128, 0x8a_001d),
    (0x13c, 1),
    (0x140, 1),
    (0x14c, 1),
    (0x150, 1),
    (0x154, 0x1802),
];

/// `GdiTebBatch` in the TEB: length and a flag bit, device context, commands, and their count.
const QUEUE: u64 = 0x2f0;
const QUEUE_DC: u64 = 0x2f8;
const QUEUED: u64 = 0x300;
const QUEUE_LEN: u32 = 0x4d8;
const QUEUE_COUNT: u64 = 0x1740;

pub mod attr {
    pub const FINE: u64 = 8;
    pub const SPACE: u64 = 0x10;
    pub const POSITION: u64 = 0xd8;
    pub const MAP: u64 = 0x68;
    pub const LAYOUT: u64 = 0x6c;
    pub const AREA: u64 = 0x74;
    pub const FLAGS: u64 = 0x98;
    pub const BRUSH: u64 = 0xa0;
    pub const PEN: u64 = 0xa8;
    pub const BACK: u64 = 0xb0;
    pub const TEXT: u64 = 0xb8;
    pub const OWN_BRUSH: u64 = 0xc0;
    pub const OWN_PEN: u64 = 0xc8;
    pub const MODE: u64 = 0xd0;
    pub const ROP: u64 = 0xd4;
    pub const BACK_MODE: u64 = 0xe0;
    pub const FILL_MODE: u64 = 0xe4;
    pub const STRETCH: u64 = 0xe8;
    pub const ALIGN: u64 = 0x110;
    pub const OWN_ALIGN: u64 = 0x114;
    pub const EXTRA: u64 = 0x118;
    pub const JUSTIFY: u64 = 0x11c;
    pub const FONT: u64 = 0x128;
    pub const WINDOW: u64 = 0x134;
    pub const VIEW: u64 = 0x144;
    pub const SCALE: u64 = 0x154;
    pub const ORIGIN: u64 = 0x158;
    pub const OLD_FINE: u32 = 0x200;
    pub const NEW_DASHES: u32 = 0x400;
}

pub struct Look(Vec<u8>);
impl Look {
    pub fn read(m: &mut Machine, d: &Dc) -> Result<Look, Out> {
        Ok(Look(m.cpu.read_vec(d.attr, ATTR_LEN as usize)?))
    }

    pub fn n(&self, at: u64) -> u32 {
        get32(&self.0, at as usize)
    }

    pub fn two(&self, at: u64) -> [i32; 2] {
        [self.n(at) as i32, self.n(at + 4) as i32]
    }

    pub fn put(&mut self, at: u64, v: [i32; 2]) {
        let at = at as usize;
        self.0[at..at + 4].copy_from_slice(&v[0].to_le_bytes());
        self.0[at + 4..at + 8].copy_from_slice(&v[1].to_le_bytes())
    }

    pub fn through(&self) -> bool {
        self.n(attr::BACK_MODE) == 1
    }
}

impl State {
    pub fn len(&self) -> usize {
        self.things.len()
    }

    pub fn count_of(&self, pid: u32) -> usize {
        self.things.values().filter(|e| e.pid == pid).count()
    }

    pub fn own(&self, old: &State) -> u64 {
        let of = |s: &Arc<Surface>, o: Option<&Arc<Surface>>| match o {
            Some(o) if Arc::ptr_eq(s, o) => 0,
            Some(o) => s.own(o),
            None => s.takes(),
        };
        let bitmap = |e: Option<&Entry>| match e.map(|e| &e.thing) {
            Some(Thing::Bitmap(b)) => Some(b.points.clone()),
            _ => None,
        };
        let pictures: u64 = self
            .things
            .iter()
            .filter_map(|(i, e)| Some(of(&bitmap(Some(e))?, bitmap(old.things.get(i)).as_ref())))
            .sum();
        pictures + self.screens.iter().map(|(h, s)| of(s, old.screens.get(h))).sum::<u64>()
    }

    fn large(&mut self) -> impl Iterator<Item = &mut Arc<Surface>> {
        let bitmaps = self.things.values_mut().filter_map(|e| {
            if let Thing::Bitmap(b) = &mut e.thing {
                Some(&mut b.points)
            } else {
                None
            }
        });
        bitmaps.chain(self.screens.values_mut()).filter(|s| s.step() * s.size[1] as usize >= LARGE)
    }

    pub fn pack(&mut self) {
        self.large().filter(|s| s.loose()).for_each(|s| Arc::make_mut(s).pack())
    }

    pub fn fold(&mut self) {
        self.large().for_each(|s| *s = Arc::new(s.folded()));
        self.folded = true
    }

    pub fn unfold(&mut self) {
        self.large().filter(|s| s.is_folded()).for_each(|s| Arc::make_mut(s).unfold());
        self.folded = false
    }

    pub fn bitmap(&self, h: u32) -> Option<&Bitmap> {
        match self.things.get(&(h & 0xffff)) {
            Some(Entry { handle, thing: Thing::Bitmap(b), .. }) if *handle == h => Some(b),
            _ => None,
        }
    }

    pub fn bitmap_mut(&mut self, h: u32) -> Option<&mut Bitmap> {
        match self.things.get_mut(&(h & 0xffff)) {
            Some(Entry { handle, thing: Thing::Bitmap(b), .. }) if *handle == h => Some(b),
            _ => None,
        }
    }
}

impl Windows {
    pub fn draw(&mut self) -> &mut State {
        Arc::make_mut(&mut self.draw)
    }

    pub fn thing(&self, h: u64) -> Option<&Entry> {
        self.draw.things.get(&(h as u32 & 0xffff)).filter(|e| e.handle == h as u32)
    }

    pub fn thing_mut(&mut self, h: u64) -> Option<&mut Entry> {
        self.thing(h)?;
        self.draw().things.get_mut(&(h as u32 & 0xffff))
    }

    pub fn new_thing(&mut self, m: &mut Machine, kind: u8, at: u64, thing: Thing) -> R {
        let pid = m.pid();
        if !self.draw.dying.is_empty() {
            self.sweep(m)
        }
        let s = self.draw();
        if s.things.values().filter(|e| e.pid == pid).count() >= MOST {
            return Err(Out::Raw(0));
        }
        let index = if s.free.len() > 64 || s.next == 0xffff - FIRST {
            s.free.pop_front()
        } else {
            s.next += 1;
            Some(FIRST - 1 + s.next)
        };
        let Some(index) = index else { return Err(Out::Raw(0)) };
        s.uniq = s.uniq % 0x7f + 1;
        let (n, uniq) = (s.uniq, s.uniq << 8 | kind as u32);
        let handle = uniq << 16 | index;
        s.things.insert(index, Entry { handle, pid, thing });
        // addresses in the shared table are obfuscated with the process cookie
        let (cookie, bits) = (self.procs[&pid].cookie | 1, self.procs[&pid].bits);
        let c = (cookie as u64) << 32 | cookie as u64;
        let hidden = match (at, bits) {
            (0, _) => 0,
            (_, 32) => (at as u32 ^ cookie).rotate_right(cookie & 0x1f) as u64,
            _ => (at ^ c).rotate_right(c as u32 & 0x3f),
        };
        let b = Bytes::new()
            .u64(0xff00_0000_0000_0000 | (n << 16 | index) as u64)
            .u32(pid)
            .u16(uniq as u16)
            .u8(kind & 0x1f)
            .u8(0)
            .u64(hidden);
        m.cpu.object_write(self.desktop.gdi, index as u64 * 24, &b.0);
        Err(Out::Raw(long(handle)))
    }

    pub fn drop_thing(&mut self, m: &mut Machine, h: u32) {
        let index = h & 0xffff;
        let Some(e) = self.draw().things.remove(&index) else { return };
        self.draw().free.push_back(index);
        if let Thing::Bitmap(b) = &e.thing {
            self.draw().held -= b.weight();
            if self.draw.texts.has(paint::Place::Bitmap(e.handle)) {
                self.draw().texts.forget(paint::Place::Bitmap(e.handle))
            }
        }
        let place = match &e.thing {
            Thing::Dc(d) => Some((d.attr, ATTR_LEN)),
            Thing::Region(_, at) if *at != 0 => Some((*at, areas::RGN)),
            _ => None,
        };
        if let Some((at, len)) = place {
            self.draw().attrs.entry((e.pid, len)).or_default().push(at)
        }
        let next = self.draw.free.iter().rev().nth(1).copied().unwrap_or(0);
        m.cpu.object_write(
            self.desktop.gdi,
            index as u64 * 24,
            &Bytes::new().u32(next).u32(0).u32(0).u32(e.handle >> 16).u64(0).0,
        )
    }

    pub fn chosen(&self, m: &mut Machine, h: u32) -> bool {
        let pid = m.pid();
        let mut dcs = self.draw.things.values().filter(|e| e.pid == pid).filter_map(|e| {
            if let Thing::Dc(d) = &e.thing {
                Some(d)
            } else {
                None
            }
        });
        dcs.any(|d| match h >> 16 & 0x1f {
            5 => d.bitmap == h,
            0x10 => [attr::BRUSH, attr::PEN].iter().any(|at| m.cpu.read_u32(d.attr + at) == Ok(h)),
            0x0a => m.cpu.read_u32(d.attr + attr::FONT) == Ok(h),
            9 => m.cpu.read_u32(d.attr + attr::SPACE) == Ok(h),
            _ => false,
        })
    }

    fn sweep(&mut self, m: &mut Machine) {
        let pid = m.pid();
        for h in self.draw.dying.clone() {
            if self.thing(h as u64).is_none_or(|e| e.pid == pid) && !self.chosen(m, h) {
                self.draw().dying.remove(&h);
                self.drop_thing(m, h)
            }
        }
    }

    pub fn no_more_pictures(&mut self, m: &mut Machine, pid: u32) {
        let mine: Vec<u32> = self.draw.things.values().filter(|e| e.pid == pid).map(|e| e.handle).collect();
        for h in mine {
            self.drop_thing(m, h)
        }
        if self.draw.attrs.keys().any(|k| k.0 == pid) {
            self.draw().attrs.retain(|k, _| k.0 != pid);
        }
    }

    pub fn attr_place(&mut self, m: &mut Machine, size: u64) -> Option<u64> {
        let key = (m.pid(), size);
        if self.draw.attrs.get(&key).is_none_or(|a| a.is_empty()) {
            let (at, len) =
                self.alloc_at(m, key.0, 0, 0x1_0000, mm::COMMIT | mm::RESERVE, mm::READWRITE, u64::MAX).ok()?;
            let all = (0..len / size).rev().map(|i| at + i * size).collect();
            self.draw().attrs.insert(key, all);
        }
        self.draw().attrs.get_mut(&key)?.pop()
    }

    fn new_dc(&mut self, m: &mut Machine, hwnd: u32, memory: bool) -> R {
        self.new_dc_as(m, DC, hwnd, memory)
    }

    fn new_dc_as(&mut self, m: &mut Machine, kind: u8, hwnd: u32, memory: bool) -> R {
        let Some(attr) = self.attr_place(m, ATTR_LEN) else { return Err(Out::Raw(0)) };
        self.fresh_attributes(m, attr);
        let d = Dc {
            hwnd,
            memory,
            attr,
            bitmap: STOCK_BITMAP,
            palette: DEFAULT_PALETTE,
            shift: [0, 0],
            world: scale::NONE,
            clip: None,
            meta: None,
            how: 0,
            part: None,
            given: 0,
            own: false,
            path: Default::default(),
            making: 0,
            miter: 10.,
            clockwise: false,
            placed: None,
            dash: 0,
            adjust: pictures::ADJUST.into(),
            format: 0,
            kept: kind == META_DC,
            bounding: kind == META_DC,
            scale: [0.; 2],
            bounds: Some([0; 4]).filter(|_| kind == DC),
            saved: vec![],
            idle: false,
        };
        let h = self.new_thing(m, kind, attr, Thing::Dc(d));
        if let Err(Out::Raw(h)) = h {
            self.show_area(m, h)
        }
        h
    }

    pub fn show_area(&self, m: &mut Machine, h: u64) {
        if let Some(d) = self.dc(h) {
            m.cpu.poke(d.attr + attr::AREA, &Bytes::new().u32(2).raw(&rect_bytes(&self.dc_area(d))).0);
        }
    }

    fn fresh_attributes(&self, m: &mut Machine, at: u64) {
        let mut b = Bytes::new().to(ATTR_LEN as usize);
        for (i, v) in ATTR {
            b.put32(*i, *v)
        }
        m.cpu.poke(at, &b.0);
    }

    pub fn new_window_dc(&mut self, m: &mut Machine, hwnd: u32, how: u32, part: Option<Vec<Rect>>) -> u64 {
        let pid = m.pid();
        let mut idle = self.draw.things.values().filter(|e| e.pid == pid);
        let old = idle.find_map(|e| match &e.thing {
            Thing::Dc(d) if d.idle => Some((e.handle, d.attr)),
            _ => None,
        });
        let h = match old {
            Some((h, at)) => {
                self.fresh_attributes(m, at);
                long(h)
            }
            None => match self.new_dc(m, hwnd, false) {
                Err(Out::Raw(h)) => h,
                _ => return 0,
            },
        };
        let frame = self.win.windows.get(&hwnd).filter(|_| how & dcx::WINDOW != 0);
        let shift =
            frame.map_or([0, 0], |x| [x.rect[0].wrapping_sub(x.client[0]), x.rect[1].wrapping_sub(x.client[1])]);
        if let Some(d) = self.dc_mut(h) {
            (d.hwnd, d.idle, d.clip, d.meta, d.shift, d.world, d.making) =
                (hwnd, false, None, None, shift, scale::NONE, 0);
            (d.how, d.part, d.own, d.bounding, d.bounds) = (how, part, false, false, Some([0; 4]));
            d.saved.clear()
        }
        self.show_area(m, h);
        h
    }

    pub fn release_dc(&mut self, m: &mut Machine, h: u64) -> bool {
        let given = self.dc_mut(h).map_or(0, |d| std::mem::take(&mut d.given));
        if given != 0 {
            self.drop_region(m, given);
            m.cpu.object_write(
                self.desktop.gdi,
                (given & 0xffff) * 24 + 12,
                &((given >> 16) as u16).wrapping_add(0x100).to_le_bytes(),
            )
        }
        match self.dc_mut(h) {
            Some(d) if d.own => true,
            Some(d) if !d.memory && !d.idle => {
                d.idle = true;
                true
            }
            _ => false,
        }
    }

    pub fn dc(&self, h: u64) -> Option<&Dc> {
        match &self.thing(h)?.thing {
            Thing::Dc(d) => Some(d),
            _ => None,
        }
    }

    pub fn dc_mut(&mut self, h: u64) -> Option<&mut Dc> {
        self.thing(h)?;
        match &mut self.draw().things.get_mut(&(h as u32 & 0xffff))?.thing {
            Thing::Dc(d) => Some(d),
            _ => None,
        }
    }

    pub fn need_dc(&mut self, m: &mut Machine, h: u64) -> Result<Dc, Out> {
        match self.dc(h) {
            Some(d) => Ok(d.clone()),
            None => {
                let name = self.numbers.by.get(&self.current.0).and_then(|n| n.1).map_or("", |r| r.name);
                let odd = NO_DEVICE.iter().find(|x| x.2.contains(&name));
                let (says, error) = odd.map_or((0, station::INVALID_HANDLE), |x| (x.0, x.1));
                if error != 0 {
                    let _ = station::fail(self, m, error);
                }
                Err(Out::Raw(says as u32 as u64))
            }
        }
    }

    pub fn swap(&mut self, m: &mut Machine, dc: u64, place: u64, new: u64) -> R {
        let d = self.need_dc(m, dc)?;
        let old = m.cpu.read_u32(d.attr + place)?;
        m.cpu.write_u32(d.attr + place, new as u32)?;
        Err(Out::Raw(long(old)))
    }

    pub fn log_font(&self, h: u32) -> Option<Arc<[u8]>> {
        if let Some(Entry { thing: Thing::Font(f), .. }) = self.thing(h as u64) {
            return Some(f.clone());
        }
        let i = (h & 0xffff).checked_sub(FIRST_STOCK)?;
        (h >> 16 == 0x8a).then(|| font::stock(i).into())
    }

    pub fn collected(&mut self, m: &mut Machine) {
        let teb = self.task(m).teb;
        if m.cpu.read_u32(teb + QUEUE_COUNT).unwrap_or(0) == 0 {
            return;
        }
        let state = m.cpu.read_u32(teb + QUEUE).unwrap_or(0);
        let dc = m.cpu.read_u64(teb + QUEUE_DC).unwrap_or(0);
        let all = m.cpu.read_vec(teb + QUEUED, (state & 0x3fff_ffff).min(QUEUE_LEN) as usize).unwrap_or_default();
        m.cpu.poke(teb + QUEUE, &[0; 16]);
        m.cpu.poke(teb + QUEUE_COUNT, &[0; 4]);
        let mut left = &all[..];
        while left.len() >= 8 {
            let len = (get32(left, 0) as usize & 0xffff).next_multiple_of(8);
            let Some((now, rest)) = left.split_at_checked(len.max(8)) else { break };
            left = rest;
            match get32(now, 0) >> 16 {
                5 if now.len() >= 24 => {
                    let new = (get32(now, 4) >> 27 == 0).then(|| [8, 12, 16, 20].map(|i| get32(now, i) as i32));
                    let _ = self.set_clip(dc, new.map(|r| vec![r]));
                }
                7 | 8 if now.len() >= 16 => {
                    self.delete(m, get32(now, 8));
                }
                3 if now.len() >= 0x28 => {
                    let n = |i| get32(now, i) as i32;
                    let (r, view) = ([12, 16, 20, 24].map(n), Some([n(0x1c), n(0x20)]));
                    self.draw_over(m, dc, r, view);
                    let _ = self.filled_box(m, dc, r, get32(now, 4), view);
                }
                2 if now.len() >= 0x54 => {
                    self.waited_text(m, dc, now);
                }
                0 | 1 => self.partial(m, "batched rectangles of a thread are not drawn"),
                _ => {}
            }
        }
    }

    pub fn delete(&mut self, m: &mut Machine, h: u32) -> bool {
        if self.thing(h as u64).is_none() || self.draw.dying.contains(&h) {
            return false;
        }
        if self.chosen(m, h) {
            self.draw().dying.insert(h);
        } else {
            self.drop_thing(m, h)
        }
        true
    }

    pub fn color(&self, d: &Dc, c: u32) -> u32 {
        match c >> 24 {
            1 => match self.colors_of(d.palette).get(c as usize & 0xffff) {
                Some(c) => *c,
                None => 0,
            },
            0x10 => match pictures::STATIC.get(c as usize & 0xffff) {
                Some(c) => *c,
                None => swapped(c),
            },
            _ => swapped(c),
        }
    }

    pub fn colors_of(&self, h: u32) -> Vec<u32> {
        match self.thing(h as u64).map(|e| &e.thing) {
            Some(Thing::Palette(p)) => {
                p.chunks_exact(4).map(|c| (c[0] as u32) << 16 | (c[1] as u32) << 8 | c[2] as u32).collect()
            }
            _ => pictures::STATIC.to_vec(),
        }
    }
}

pub fn done(_: &mut Windows, _: &mut Machine, _: &A) -> R {
    Err(Out::Raw(1))
}

fn zero(_: &mut Windows, _: &mut Machine, _: &A) -> R {
    Err(Out::Raw(0))
}

pub fn get32(b: &[u8], i: usize) -> u32 {
    b[i..i + 4].try_into().map_or(0, u32::from_le_bytes)
}

pub fn make(w: &mut Windows, m: &mut Machine, kind: u8, thing: Thing) -> R {
    w.new_thing(m, kind, 0, thing)
}

pub const CALLS: &[(&str, Call)] = &[
    ("GdiInit2", |w, m, _| {
        let c = w.procs[&m.pid()].cookie as u64;
        Err(Out::Raw(c << 32 | c | 1))
    }),
    ("GdiInit", done),
    ("GdiFlush", zero),
    ("GdiCreateCompatibleDC", |w, m, a| {
        if a[0] != 0 && w.dc(a[0]).is_none() {
            return Err(Out::Raw(0));
        }
        w.new_dc(m, 0, true)
    }),
    ("GdiCreateMetafileDC", |w, m, a| {
        if a[0] != 0 {
            w.need_dc(m, a[0])?;
        }
        w.new_dc_as(m, META_DC, 0, false)
    }),
    ("GdiOpenDCW", |w, m, a| {
        if a[4] as u32 == 0 && a[0] != 0 && !text(m, a[0])?.to_ascii_uppercase().contains("DISPLAY") {
            return station::fail(w, m, 1801);
        }
        w.new_dc(m, 0, false)
    }),
    ("GdiMakeInfoDC", done),
    ("GdiDeleteObjectApp", |w, m, a| {
        if w.thing(a[0]).is_none() {
            let system = (a[0] as u32 & 0xffff) < FIRST && a[0] as u32 >> 16 != 0;
            return Err(Out::Raw(system as u64));
        }
        Err(Out::Raw(w.delete(m, a[0] as u32) as u64))
    }),
    ("GdiSaveDC", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let now = m.cpu.read_vec(d.attr, ATTR_LEN as usize)?;
        let d = w.dc_mut(a[0]).unwrap();
        if d.saved.len() >= 1000 {
            return Err(Out::Raw(0));
        }
        let copy = Dc { saved: vec![], ..d.clone() };
        d.saved.push((now.into(), copy.into()));
        Err(Out::Raw(d.saved.len() as u64))
    }),
    ("GdiRestoreDC", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let level = a[1] as u32 as i32;
        let to = if level < 0 { d.saved.len() as i32 + level } else { level - 1 };
        let Some((look, old)) = usize::try_from(to).ok().and_then(|i| d.saved.get(i)).cloned() else {
            return Err(Out::Raw(0));
        };
        m.cpu.write(d.attr, &look)?;
        let mut saved = d.saved;
        saved.truncate(to as usize);
        let Dc { how, part, own, bounding, bounds, .. } = d;
        *w.dc_mut(a[0]).unwrap() = Dc { saved, how, part, own, bounding, bounds, ..Dc::clone(&old) };
        Err(Out::Raw(1))
    }),
    ("GdiGetDeviceCaps", |_, _, a| Err(Out::Raw(caps(a[1] as u32) as u64))),
    ("GdiCreateClientObj", |w, m, a| {
        let kind = (a[0] >> 16) as u8;
        if kind & 0x1f != 6 || kind & 0x60 == 0 {
            return Err(Out::Raw(0));
        }
        make(w, m, kind, Thing::Client)
    }),
    ("GdiDeleteClientObj", |w, m, a| {
        let one = matches!(w.thing(a[0]), Some(Entry { thing: Thing::Client, .. }));
        Err(Out::Raw((one && w.delete(m, a[0] as u32)) as u64))
    }),
    ("GdiGetDeviceCapsAll", |w, m, a| {
        w.need_dc(m, a[0])?;
        const ORDER: [u32; 20] = [0, 2, 4, 6, 200, 201, 8, 10, 12, 14, 16, 18, 24, 38, 40, 42, 44, 88, 90, 104];
        let b = ORDER.iter().fold(Bytes::new(), |b, i| {
            b.u32(match i {
                200 | 201 => MILLIMETRES[*i as usize - 200] as u32 * 1000,
                i => caps(*i),
            })
        });
        let b = [108, 110, 111, 112, 113, 34, 116, 118, 117, 119].iter().fold(b, |b, i| b.u32(caps(*i)));
        m.cpu.write(a[1], &b.to(35 * 4).u32(caps(121)).0)?;
        Err(Out::Raw(1))
    }),
    ("GdiCancelDC", |w, m, a| w.need_dc(m, a[0]).and(Ok(1))),
    ("GdiEnableEudc", |_, _, _| Ok(1)),
    ("GdiSetUMPDSandboxState", |_, _, _| Ok(1)),
    ("GdiGetMonitorID", |w, m, a| {
        w.need_dc(m, a[0])?;
        let name = [to_wide("{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000"), vec![0; 2]].concat();
        if (a[1] as u32 as usize) < name.len() {
            return Err(Out::Raw(0));
        }
        m.cpu.write(a[2], &name)?;
        Err(Out::Raw(1))
    }),
    ("GdiGetDCDword", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let look = Look::read(m, &d)?;
        let v = match a[1] as u32 {
            0 | 1 => 1,
            5 => 1 + d.saved.len() as u32,
            2 => look.n(attr::JUSTIFY),
            3 => look.n(attr::JUSTIFY + 4),
            4 => 1 + d.clockwise as u32,
            6 => 0,
            7 => d.memory as u32,
            8 => look.n(attr::MAP),
            _ => return Err(Out::Raw(0)),
        };
        m.cpu.write_u32(a[2], v)?;
        Err(Out::Raw(1))
    }),
    ("GdiGetAndSetDCDword", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let new = a[2] as u32;
        let old = match a[1] as u32 {
            1 | 4 => 1,
            2 | 7 => u32::MAX,
            6 => 0,
            8 => {
                let old = m.cpu.read_u32(d.attr + attr::MAP)?;
                scale::map_mode(m, d.attr, new)?;
                old
            }
            9 => {
                if !(1..=2).contains(&new) {
                    return station::fail(w, m, station::INVALID_PARAMETER);
                }
                w.dc_mut(a[0]).unwrap().clockwise = new == 2;
                1 + d.clockwise as u32
            }
            _ => return Err(Out::Raw(0)),
        };
        if a[3] != 0 {
            m.cpu.write_u32(a[3], old)?
        }
        Err(Out::Raw(1))
    }),
    ("GdiGetDCObject", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let from = match a[1] as u32 >> 16 {
            5 => return Err(Out::Raw(long(d.bitmap))),
            8 => return Err(Out::Raw(long(d.palette))),
            0xa => attr::FONT,
            0x10 => attr::BRUSH,
            0x30 | 0x50 => attr::PEN,
            _ => return Err(Out::Raw(0)),
        };
        Err(Out::Raw(long(m.cpu.read_u32(d.attr + from)?)))
    }),
    ("GdiGetDCforBitmap", |w, _, a| Err(Out::Raw(w.dc_of(a[0] as u32).map_or(0, long)))),
    ("GdiSelectBitmap", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let known = a[1] as u32 == STOCK_BITMAP || matches!(w.thing(a[1]), Some(Entry { thing: Thing::Bitmap(_), .. }));
        let other = a[1] as u32 != STOCK_BITMAP && w.dc_of(a[1] as u32).is_some_and(|h| h != a[0] as u32);
        if !d.memory || !known || other {
            return Err(Out::Raw(0));
        }
        w.dc_mut(a[0]).unwrap().bitmap = a[1] as u32;
        w.show_area(m, a[0]);
        Err(Out::Raw(long(d.bitmap)))
    }),
    ("GdiSelectBrush", |w, m, a| w.swap(m, a[0], attr::BRUSH, a[1])),
    ("GdiSelectPen", |w, m, a| w.swap(m, a[0], attr::PEN, a[1])),
    ("GdiSelectFont", |w, m, a| w.swap(m, a[0], attr::FONT, a[1])),
    ("GdiSetIcmMode", done),
    ("GdiSetFontXform", |w, m, a| {
        w.need_dc(m, a[0])?;
        w.dc_mut(a[0]).unwrap().scale = [a[1], a[2]].map(|v| f32::from_bits(v as u32));
        Err(Out::Raw(1))
    }),
    ("GdiSetTextJustification", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        m.cpu.write(d.attr + attr::JUSTIFY, &Bytes::new().u32(a[1] as u32).u32(a[2] as u32).0)?;
        Err(Out::Raw(1))
    }),
    ("GdiSetBrushOrg", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let old = m.cpu.read_u64(d.attr + attr::ORIGIN)?;
        m.cpu.write(d.attr + attr::ORIGIN, &Bytes::new().u32(a[1] as u32).u32(a[2] as u32).0)?;
        if a[3] != 0 {
            m.cpu.write_u64(a[3], old)?
        }
        Err(Out::Raw(1))
    }),
    ("GdiSetBoundsRect", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let how = a[2] as u32;
        let more = if how & 2 != 0 && a[1] != 0 { Some(w.map(m, a[0])?.rect(win::read_rect(m, a[1])?)) } else { None };
        let old = d.has_bounds() | if d.bounding { 4 } else { 8 };
        let d = w.dc_mut(a[0]).unwrap();
        if how & 1 != 0 {
            d.bounds = None
        }
        if let Some(r) = more {
            d.bounds = Some(d.bounds.map_or(r, |b| win::around(&b, &r)))
        }
        if how & 0xc != 0 {
            d.bounding = how & 8 == 0
        }
        Err(Out::Raw(old))
    }),
    ("GdiGetBoundsRect", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let map = w.map(m, a[0])?;
        let r = match d.bounds {
            Some(b) if d.kept => b,
            Some(b) => {
                let ([l, t], [r, b]) = (map.back([b[0], b[1]]), map.back([b[2], b[3]]));
                [l, t, r, b]
            }
            None => [0; 4],
        };
        m.cpu.write(a[1], &rect_bytes(&r))?;
        if a[2] & 1 != 0 {
            w.dc_mut(a[0]).unwrap().bounds = None
        }
        Err(Out::Raw(d.has_bounds()))
    }),
    ("GdiGetNearestColor", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        let (kind, c) = (w.kind_of_dc(&d), w.color(&d, a[1] as u32));
        Err(Out::Raw(swapped(kind.color(kind.point(c))) as u64))
    }),
    ("GdiExtGetObjectW", get_object),
    ("GdiCreatePaletteInternal", |w, m, a| {
        let n = a[1] as u32 as usize;
        if n > 1024 || n == 0 {
            return Err(Out::Raw(0));
        }
        let b = m.cpu.read_vec(a[0] + 4, n * 4)?;
        make(w, m, PALETTE, Thing::Palette(b.into()))
    }),
    ("GdiCreateHalftonePalette", |w, m, _| {
        // the first and the last ten entries are the system colors
        let one = |(i, c): (usize, &u32)| {
            [(c >> 16) as u8, (c >> 8) as u8, *c as u8, if (10..246).contains(&i) { 4 } else { 0 }]
        };
        let b: Vec<u8> = pictures::HALFTONE.iter().enumerate().flat_map(one).collect();
        make(w, m, PALETTE, Thing::Palette(b.into()))
    }),
    ("GdiDoPalette", palette),
    ("GdiResizePalette", |w, _, a| {
        let n = a[1] as u32 as usize;
        match w.thing_mut(a[0]).map(|e| &mut e.thing) {
            Some(Thing::Palette(p)) if (1..=1024).contains(&n) => {
                let mut b = p.to_vec();
                b.resize(n * 4, 0);
                *p = b.into();
                Err(Out::Raw(1))
            }
            _ => Err(Out::Raw(0)),
        }
    }),
    ("GdiGetNearestPaletteIndex", |w, _, a| {
        if !matches!(w.thing(a[0]), Some(Entry { thing: Thing::Palette(_), .. })) && a[0] as u32 != DEFAULT_PALETTE {
            return Err(Out::Raw(u32::MAX as u64));
        }
        Err(Out::Raw(raster::nearest(&w.colors_of(a[0] as u32), swapped(a[1] as u32)) as u64))
    }),
    ("GdiGetSystemPaletteUse", zero),
    ("GdiSetSystemPaletteUse", |w, m, a| w.need_dc(m, a[0]).and(Err(Out::Raw(1)))),
    ("UserSelectPalette", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        if a[1] as u32 != DEFAULT_PALETTE && !matches!(w.thing(a[1]), Some(Entry { thing: Thing::Palette(_), .. })) {
            return Err(Out::Raw(0));
        }
        w.dc_mut(a[0]).unwrap().palette = a[1] as u32;
        Err(Out::Raw(long(d.palette)))
    }),
    ("UserRealizePalette", |w, m, a| {
        w.need_dc(m, a[0])?;
        Err(Out::Raw(0))
    }),
    ("GdiUnrealizeObject", |_, _, a| Err(Out::Raw((a[0] != 0) as u64))),
    ("GdiUpdateColors", |w, m, a| {
        w.need_dc(m, a[0])?;
        Err(Out::Raw(1))
    }),
    ("GdiGetEntry", |w, m, a| {
        let i = a[0] as u32 & 0xffff;
        if !w.draw.things.contains_key(&i) {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let mut b = [0; 24];
        m.cpu.mem.object_read(w.desktop.gdi, i as u64 * 24, &mut b);
        m.cpu.write(a[1], &b)?;
        Ok(0)
    }),
    ("GdiGetMiterLimit", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        m.cpu.write_u32(a[1], d.miter.to_bits())?;
        Err(Out::Raw(1))
    }),
    ("GdiSetMiterLimit", |w, m, a| {
        let (d, new) = (w.need_dc(m, a[0])?, f32::from_bits(a[1] as u32));
        if !(new >= 1.) || !new.is_finite() {
            return station::fail(w, m, station::INVALID_PARAMETER);
        }
        if a[2] != 0 {
            m.cpu.write_u32(a[2], d.miter.to_bits())?
        }
        w.dc_mut(a[0]).unwrap().miter = new;
        Err(Out::Raw(1))
    }),
    ("GdiGetColorAdjustment", |w, m, a| {
        let d = w.need_dc(m, a[0])?;
        m.cpu.write(a[1], &d.adjust)?;
        Err(Out::Raw(1))
    }),
    ("GdiSetColorAdjustment", |w, m, a| {
        w.need_dc(m, a[0])?;
        let b = m.cpu.read_vec(a[1], 24)?;
        w.dc_mut(a[0]).unwrap().adjust = b.into();
        Err(Out::Raw(1))
    }),
    ("GdiBeginGdiRendering", done),
    ("GdiEndGdiRendering", done),
    ("GdiExtEscape", zero),
    ("GdiDrawEscape", zero),
    ("GdiStartDoc", nobody_prints),
    ("GdiStartPage", nobody_prints),
    ("GdiEndPage", nobody_prints),
    ("GdiEndDoc", nobody_prints),
    ("GdiAbortDoc", nobody_prints),
    ("GdiUpdateTransform", |w, m, a| {
        w.need_dc(m, a[0])?;
        Err(Out::Raw(1))
    }),
    ("GdiGetDCDpiScaleValue", |_, _, _| Err(Out::Raw(1))),
    ("GdiGetBitmapDpiScaleValue", |_, _, _| Err(Out::Raw(1))),
    ("GdiGetCurrentDpiInfo", zero),
];

fn nobody_prints(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.need_dc(m, a[0])?;
    Err(Out::Raw(0))
}

impl Windows {
    pub fn dc_of(&self, bitmap: u32) -> Option<u32> {
        let has = |e: &&Entry| matches!(&e.thing, Thing::Dc(d) if d.memory && d.bitmap == bitmap);
        self.draw.things.values().find(has).map(|e| e.handle)
    }

    pub fn dc_origin(&self, d: &Dc) -> [i32; 2] {
        let c = self.win.windows.get(&d.hwnd).filter(|_| !d.memory).map_or([0; 4], |x| x.client);
        [c[0].wrapping_add(d.shift[0]), c[1].wrapping_add(d.shift[1])]
    }

    pub fn dc_visible(&self, d: &Dc) -> Vec<Rect> {
        let (_, org, all) = self.place_of(d);
        all.iter().map(|r| area::moved(r, org[0].wrapping_neg(), org[1].wrapping_neg())).collect()
    }

    pub fn dc_seen(&self, d: &Dc) -> Vec<Rect> {
        let cuts = [&d.clip, &d.meta].into_iter().flatten();
        cuts.fold(self.dc_visible(d), |all, c| area::combine(&all, c, 1).unwrap_or_default())
    }

    pub fn cut_from_dc(&mut self, m: &mut Machine, h: u64, less: &[Rect]) -> R {
        let d = self.need_dc(m, h)?;
        let o = self.dc_origin(&d);
        let less: Vec<Rect> = less.iter().map(|r| area::moved(r, o[0].wrapping_neg(), o[1].wrapping_neg())).collect();
        let old = d.clip.clone().unwrap_or_else(|| self.dc_visible(&d));
        let _ = self.set_clip(h, Some(update::join(&old, &less, 4)));
        let left = self.dc(h).map_or(vec![], |d| self.dc_seen(d));
        Err(Out::Raw(if left.is_empty() { 1 } else { 3 }))
    }

    pub fn set_clip(&mut self, h: u64, new: Option<Vec<Rect>>) -> R {
        let Some(d) = self.dc_mut(h) else { return Err(Out::Raw(0)) };
        d.clip = new;
        let d = d.clone();
        Err(Out::Raw(complexity(&self.dc_left(&d))))
    }

    pub fn dc_uncut(&self, d: &Dc) -> Vec<Rect> {
        let Some(top) = self.win.windows.get(&self.win.top_of(d.hwnd)).filter(|x| !d.memory && x.parent != 0) else {
            return vec![self.dc_area(d)];
        };
        let o = self.dc_origin(d);
        vec![area::moved(&top.rect, o[0].wrapping_neg(), o[1].wrapping_neg())]
    }

    pub fn dc_left(&self, d: &Dc) -> Vec<Rect> {
        let seen = self.dc_seen(d);
        if d.kept {
            area::combine(&seen, &[self.dc_area(d)], 1).unwrap_or_default()
        } else {
            seen
        }
    }

    pub fn dc_area(&self, d: &Dc) -> Rect {
        let r = match self.win.windows.get(&d.hwnd) {
            _ if d.memory => match self.thing(d.bitmap as u64).map(|e| &e.thing) {
                Some(Thing::Bitmap(b)) => [0, 0, b.size[0], b.size[1]],
                _ => [0, 0, 1, 1],
            },
            Some(x) if d.how & dcx::WINDOW != 0 => x.rect,
            Some(x) => x.client,
            None => [0, 0, user::WIDTH, user::HEIGHT],
        };
        let [cx, cy] = win::size(&r);
        [0, 0, cx.max(0), cy.max(0)]
    }
}

/// Operations: 0 and 1 set entries, 2 reads them, 3 reads the system palette, 4 and 5 access the
/// color table of a bitmap.
fn palette(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (start, n) = (a[1] as u32 as usize, a[2] as u32 as usize);
    let what = a[4] as u32;
    if what >= 4 {
        return pictures::color_table(w, m, a[0], start, n, a[3], what == 5);
    }
    if what == 3 {
        return Err(Out::Raw(0));
    }
    let stock = a[0] as u32 == DEFAULT_PALETTE;
    let p: Vec<u8> = match w.thing(a[0]).map(|e| &e.thing) {
        Some(Thing::Palette(p)) => p.to_vec(),
        _ if stock => pictures::STATIC.iter().flat_map(|c| [(c >> 16) as u8, (c >> 8) as u8, *c as u8, 0]).collect(),
        _ => return station::fail(w, m, station::INVALID_HANDLE),
    };
    let all = p.len() / 4;
    if a[3] == 0 {
        return Err(Out::Raw(if what == 2 { all as u64 } else { 0 }));
    }
    let n = n.min(all.saturating_sub(start));
    let part = start.min(all) * 4..(start.min(all) + n) * 4;
    if what == 2 {
        m.cpu.write(a[3], &p[part])?
    } else if !stock {
        let new = m.cpu.read_vec(a[3], n * 4)?;
        if let Some(Entry { thing: Thing::Palette(old), .. }) = w.thing_mut(a[0]) {
            let mut b = p;
            b[part].copy_from_slice(&new);
            *old = b.into()
        }
    }
    Err(Out::Raw(n as u64))
}

fn get_object(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let room = if a[2] == 0 { usize::MAX } else { a[1] as u32 as usize };
    let h = a[0] as u32;
    let kind = (h >> 16) as u8 & 0x1f;
    let brush = |style: u32, color: u32, hatch: u64| Bytes::new().u32(style).u32(color).u64(hatch).0;
    let index = (h & 0xffff).wrapping_sub(FIRST_STOCK);
    let (b, parts) = match w.thing(a[0]).map(|e| e.thing.clone()) {
        Some(Thing::Bitmap(b)) => (b.told(if a[2] == 0 { 0 } else { room }), false),
        Some(Thing::Brush(b)) => (brush(b.style, b.color, b.hatch), true),
        Some(Thing::Pen(p)) => (p.told(), false),
        Some(Thing::Palette(p)) => ((p.len() as u16 / 4).to_le_bytes().to_vec(), true),
        Some(Thing::Font(f)) => (f.to_vec(), true),
        Some(Thing::Space(s)) => (s.to_vec(), false),
        None => match h >> 16 {
            0x8a => (font::stock(index), true),
            0x85 => (Bitmap::stock().told(0), false),
            0x89 => (spaces::first(), false),
            0x88 => (20u16.to_le_bytes().to_vec(), true),
            0x90 => (
                brush((index == 5) as u32, strokes::STOCK_COLORS.get(index as usize).copied().unwrap_or(0xff_ffff), 0),
                true,
            ),
            0xb0 => (strokes::stock_pen(index, 0).told(), false),
            0x10 => match user::COLORS.get((h & 0xffff).wrapping_sub(FIRST_COLOR) as usize) {
                Some(c) => (brush(0, *c, 0), true),
                None => return Err(Out::Raw(0)),
            },
            _ if kind == DC || kind == REGION => return station::fail(w, m, station::INVALID_HANDLE),
            _ => return Err(Out::Raw(0)),
        },
        Some(_) => return station::fail(w, m, station::INVALID_HANDLE),
    };
    if !parts && room < b.len() {
        return Err(Out::Raw(0));
    }
    if a[2] != 0 {
        m.cpu.write(a[2], &b[..b.len().min(room)])?
    }
    Err(Out::Raw(if kind == FONT { b.len().min(room) } else { b.len() } as u64))
}
