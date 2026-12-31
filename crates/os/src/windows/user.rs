//! The memory that the window system shares with every program.

use super::*;
use pretend_keep::Keep;

const SHARED: usize = 0x1_0000;
pub const INFO: usize = 0x1040;
const DISPLAY: usize = 0x6950;
const MESSAGE_BITS: usize = 0x8000;
const MESSAGE_LEN: usize = 0x88;
const SCREEN: usize = 0x7060;
const WORKERS: usize = 18;
/// Offset of the handle table, which has 32 bytes per entry.
pub const HANDLES: u64 = 0x2_b000;
pub const HANDLE_LEN: u32 = 0x20;

pub const WIDTH: i32 = 1920;
pub const HEIGHT: i32 = 1080;
pub const TASKBAR: i32 = 48;

pub const COLORS: [u32; 31] = [
    0xc8c8c8, 0, 0xd1b499, 0xdbcdbf, 0xf0f0f0, 0xffffff, 0x646464, 0, 0, 0, 0xb4b4b4, 0xfcf7f4, 0xababab, 0xd77800,
    0xffffff, 0xf0f0f0, 0xa0a0a0, 0x6d6d6d, 0, 0, 0xffffff, 0x696969, 0xe3e3e3, 0, 0xe1ffff, 0, 0xcc6600, 0xead1b9,
    0xf2e4d7, 0xff9933, 0xf0f0f0,
];

const METRICS: [(usize, u32); 24] = [
    (5, 1),
    (6, 1),
    (7, 3),
    (8, 3),
    (19, 1),
    (36, 4),
    (37, 4),
    (43, 5),
    (45, 2),
    (46, 2),
    (47, 160),
    (48, 28),
    (56, 8),
    (57, 160),
    (58, 28),
    (63, 3),
    (68, 4),
    (69, 4),
    (75, 1),
    (80, 1),
    (81, 1),
    (83, 1),
    (84, 1),
    (85, 4),
];

/// System metrics that depend on the DPI, here for 96.
const SCALED: [u32; 30] = [
    17, 17, 23, 17, 17, 32, 32, 32, 32, 20, 17, 17, 22, 22, 4, 4, 136, 39, 114, 75, 16, 16, 23, 22, 22, 19, 19, 15, 15,
    4,
];

#[rustfmt::skip]
const LARGER: [[u32; 30]; 16] = [
    [21, 21, 29, 21, 21, 40, 40, 32, 32, 25, 21, 21, 28, 28, 4, 4, 166, 47, 143, 94, 20, 20, 29, 28, 28, 24, 24, 19, 19, 5],
    [26, 26, 34, 26, 26, 48, 48, 48, 48, 30, 26, 26, 33, 33, 5, 5, 198, 56, 171, 113, 24, 24, 34, 33, 33, 29, 29, 25, 25, 6],
    [30, 30, 40, 30, 30, 56, 56, 48, 48, 34, 30, 30, 39, 39, 5, 5, 232, 64, 200, 131, 28, 28, 40, 39, 39, 33, 33, 29, 29, 7],
    [34, 34, 45, 34, 34, 64, 64, 64, 64, 39, 34, 34, 44, 44, 5, 5, 258, 71, 228, 150, 32, 32, 45, 44, 44, 38, 38, 31, 31, 8],
    [38, 38, 51, 38, 38, 72, 72, 64, 64, 44, 38, 38, 50, 50, 5, 5, 292, 79, 257, 169, 36, 36, 51, 50, 50, 43, 43, 37, 37, 9],
    [43, 43, 56, 43, 43, 80, 80, 64, 64, 49, 43, 43, 55, 55, 6, 6, 324, 88, 285, 188, 40, 40, 56, 55, 55, 48, 48, 41, 41, 10],
    [47, 47, 62, 47, 47, 88, 88, 64, 64, 53, 47, 47, 61, 61, 6, 6, 354, 96, 314, 206, 44, 44, 62, 61, 61, 52, 52, 45, 45, 11],
    [51, 51, 67, 51, 51, 96, 96, 96, 96, 58, 51, 51, 66, 66, 6, 6, 384, 103, 342, 225, 48, 48, 67, 66, 66, 57, 57, 47, 47, 12],
    [55, 55, 73, 55, 55, 104, 104, 96, 96, 63, 55, 55, 72, 72, 6, 6, 418, 111, 371, 244, 52, 52, 73, 72, 72, 62, 62, 51, 51, 13],
    [60, 60, 78, 60, 60, 112, 112, 96, 96, 68, 60, 60, 77, 77, 7, 7, 446, 120, 399, 263, 56, 56, 78, 77, 77, 67, 67, 57, 57, 14],
    [64, 64, 84, 64, 64, 120, 120, 96, 96, 72, 64, 64, 83, 83, 7, 7, 480, 128, 428, 281, 60, 60, 84, 83, 83, 71, 71, 61, 61, 15],
    [68, 68, 89, 68, 68, 128, 128, 128, 128, 77, 68, 68, 88, 88, 7, 7, 510, 135, 456, 300, 64, 64, 89, 88, 88, 76, 76, 65, 65, 16],
    [72, 72, 95, 72, 72, 136, 136, 128, 128, 82, 72, 72, 94, 94, 7, 7, 540, 143, 485, 319, 68, 68, 95, 94, 94, 81, 81, 67, 67, 17],
    [77, 77, 100, 77, 77, 144, 144, 128, 128, 87, 77, 77, 99, 99, 8, 8, 572, 152, 513, 338, 72, 72, 100, 99, 99, 86, 86, 71, 71, 18],
    [81, 81, 106, 81, 81, 152, 152, 128, 128, 91, 81, 81, 105, 105, 8, 8, 606, 160, 542, 356, 76, 76, 106, 105, 105, 90, 90, 75, 75, 19],
    [85, 85, 111, 85, 85, 160, 160, 128, 128, 96, 85, 85, 110, 110, 8, 8, 632, 167, 570, 375, 80, 80, 111, 110, 110, 95, 95, 81, 81, 20],
];

/// The highest message each window procedure of user32 handles, and all of them. The last two rows
/// are those of `DefWindowProc`, for the kernel and for user32 itself.
#[rustfmt::skip]
const MESSAGES: [(usize, u32, &str); 14] = [
    (0, 0x318, "1 7-8 a f 14 e0-e4 e6 e9-eb 100-101 200-201 203 2a3 318"),
    (2, 0x318, "3 5-6 f 14 1c 46-47 70 81 83-85 100 102 104 106 113 1e0-1e7 1eb-1f4 2a3 317-318"),
    (3, 0x14, "f 14"),
    (7, 0x318, "7-8 a c f 14 30-31 50 70 81-82 84 87 f0-f7 100-102 105 128 200-203 215 318"),
    (8, 0x318, "1 5 7-8 a-f 14 19 2b-2d 30-31 39 53 70 7c-7d 81-82 87 100 102 104 111 128 132-138 140-161 164 167 200-203 20a 20e 215 2a3 300-303 317-318"),
    (9, 0x318, "1 5 7-8 a-b f 14 30-31 47 70 7c-7d 81-82 87 100 102 113-115 180-1af 1b2 200-203 207 20a 20e 215 22a-22b 22d-22f 233 318"),
    (10, 0x402, "6-7 10 14 18-19 28 2e-2f 31 37 39 50 55 70 82 a1 104 110 112 132-138 201 211 400-402"),
    (11, 0x318, "1 5 7-8 a-f 14 30-31 51 70 7b-7d 81-82 87 b0-bd c1-c2 c4-c9 cb-d9 100-102 104 106 10d-10f 114-115 118 200-205 207 20a 20e 215 281-282 284-286 288 300-304 318"),
    (12, 0x318, "1 5 7-8 a-b f 14 30-31 47 70 7c-7d 81-82 87 100 102 113-115 180-1af 1b2 200-203 207 20a 20e 215 22a-22b 22d-22f 233 318"),
    (14, 0x318, "1-2 a c-d f 14 30-31 50 70 81-82 84 87 a1 a3 113 128 170-173 201 203 318"),
    (15, 0x288, "1-2 f 14 4a 70 82 10d-10f 281-283 285 287-288"),
    (16, 0x82, "1-2 70 82"),
    (31, 0x33f, "b-c f-10 14 1f-20 26-27 2b 32-33 35 3b 4d 50-51 7b 7f-81 83 85-86 88 a0-a5 ae-af 101 105-106 112 128 22b 313 317 31b 33f"),
    (32, 0x349, "6 d-e 11 13 18-19 21 2e-2f 37 46-47 53 55 5a 84 8b-8c ac 100 104 109 10d-10f 119-11a 127 129 132-138 205 20a 20c 20e 218-219 22a 23b-23c 240-243 245-247 249-24f 251-253 272 281-287 290-291 2cd 2e6 319 349"),
];

const BUTTONS: [&str; 11] =
    ["OK", "Cancel", "&Abort", "&Retry", "&Ignore", "&Yes", "&No", "&Close", "Help", "&Try Again", "&Continue"];

#[derive(Clone, Default, Keep)]
pub struct Desktop {
    pub shared: u32,
    pub handles: u32,
    pub gdi: u32,
    pub heap: u32,
    pub procs: Arc<[u64]>,
}

#[derive(Clone, Copy, Keep)]
pub struct Views {
    pub shared: u64,
    pub handles: u64,
    pub gdi: u64,
    pub heap: u64,
}

fn code_pages(m: &mut Machine) -> ([u8; 256], [u8; 256]) {
    let mut table = |name: &str| misc::find_nls(m, name).ok().and_then(|id| m.file_whole(id)).unwrap_or_default();
    let (oem, ansi) = (table("System32/C_437.NLS"), table("System32/C_1252.NLS"));
    let word = |t: &[u8], at: usize| t.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let turn = |from: &[u8], to: &[u8], c: u8| {
        let drawn = c < 0x20 && word(from, 540) == Some(256);
        let u = word(from, if drawn { 542 } else { 28 } + c as usize * 2).unwrap_or(c as u16);
        let table = 28 + word(to, 26).unwrap_or(0) as usize * 2;
        match to.get(table + u as usize) {
            Some(b) if *b != b'?' || c == b'?' => *b,
            _ if c < 0x80 => c,
            _ => b'_',
        }
    };
    let mut both = ([0; 256], [0; 256]);
    for i in 0..=255u8 {
        both.0[i as usize] = turn(&oem, &ansi, i);
        both.1[i as usize] = turn(&ansi, &oem, i)
    }
    both
}

pub const WIDE: usize = 24;
/// The window procedures in ntdll: 24 for ANSI, 24 for wide characters and 18 for both. They are in
/// one table, which is located through the two that are exported.
fn procedures(w: &Windows, m: &mut Machine) -> Option<Vec<u64>> {
    let (pid, base) = (m.pid(), w.sys.at.base);
    let names = w.exports(m, pid, base);
    let of = |n: &str| names.iter().find(|x| x.1 == n).map(|x| base + x.0 as u64);
    let (def, dialog) = (of("NtdllDefWindowProc_A")?, of("NtdllDialogWndProc_A")?);
    let size = w.modules(pid).iter().find(|x| x.base == base)?.size;
    let b = m.cpu.read_vec(base, size as usize).ok()?;
    let at = |i: usize| b.get(i..i + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
    let fits = |i: &usize| [8, 32, 40].iter().all(|k| at(i + k) == def) && at(i + 80) == dialog;
    let start = (0..b.len()).step_by(8).find(fits)?;
    Some((0..48 + WORKERS).map(|i| at(start + i * 8)).collect())
}

/// `SERVERINFO`, `DISPLAYINFO` and one `MONITOR`, in the layout of build 26100.
fn shared_section(m: &mut Machine, procs: &[u64]) -> Vec<u8> {
    let mut b = Bytes::new().to(SHARED);
    let i = INFO;
    let themes = m.sys.world.files.themes.as_ref().is_some_and(|t| t.there());
    b.put32(i, 0xd04 | (themes as u32) << 4);
    b.put32(i + 0x120, 2);
    b.put32(i + 0x128, 1);
    for (k, v) in [0x50u32, 0x18, 0x4_0000, 0x8_0020, 0x8_0008, 0x8_001e, 8, 0x8_0008, 8].into_iter().enumerate() {
        b.put32(i + 0x148 + k * 4, v)
    }
    for (k, p) in procs.iter().enumerate().take(59) {
        b.put64(i + 0x188 + k * 8, *p)
    }
    for (k, p) in procs.iter().enumerate().skip(48) {
        b.put64(i + 0x1d50 + (k - 48) * 8, *p)
    }
    for at in [i + 0x1de8, i + 0x1e38] {
        for font in [8, 0x28, 0x38, 0x40, 0x48] {
            b.put32(at + font, if font == 0x38 { gdi::BOLD_FONT } else { gdi::MENU_FONT })
        }
        for (k, v) in [(0x10, 7), (0x14, 15), (0x20, 13), (0x24, 17), (0x30, 7), (0x34, 15)] {
            b.put32(at + k, v)
        }
    }
    b.put32(i + 0x360, HANDLES as u32);
    let atoms = (0xc018..=0xc028u16).chain([0x8001, 0x8002, 0x8000, 0x8003, 0x8004, 0x8006, 0xc03d, 0xc03c]);
    for (k, n) in atoms.enumerate() {
        let at = i + 0x364 + k * 2;
        b.0[at..at + 2].copy_from_slice(&n.to_le_bytes())
    }
    for (k, t) in BUTTONS.iter().enumerate() {
        let at = i + 0x3a4 + k * 0x28;
        let t = to_wide(t);
        b.0[at..at + t.len()].copy_from_slice(&t);
        b.put32(at + 0x20, k as u32 + 1);
        b.put32(at + 0x24, 800 + k as u32)
    }
    let (to_ansi, to_oem) = code_pages(m);
    b.0[i + 0x564..i + 0x664].copy_from_slice(&to_ansi);
    b.0[i + 0x664..i + 0x764].copy_from_slice(&to_oem);
    for (k, v) in METRICS {
        b.put32(i + 0x768 + k * 4, v)
    }
    for k in 0..30 * 18 {
        let row = k / SCALED.len();
        let all = if row < 2 { Some(&SCALED) } else { LARGER.get(row - 2) };
        b.put32(i + 0x8ec + k * 4, all.map_or(u32::MAX, |r| r[k % SCALED.len()]))
    }
    for (k, c) in COLORS.iter().enumerate() {
        b.put32(i + 0x115c + k * 4, *c);
        b.put32(i + 0x11d8 + k * 4, *c);
        b.put64(i + 0x1258 + k * 8, gdi::color_brush(k as u32))
    }
    b.put64(i + 0x1350, gdi::GREY_BRUSH as u64);
    for (k, v) in [400u32, 2000, 500, 3, 3, 3, 3].into_iter().enumerate() {
        b.put32(i + 0x1370 + k * 4, v)
    }
    let font = setting::log_font(false);
    b.0[i + 0x138c..i + 0x138c + font.len()].copy_from_slice(&font);
    let measures = shelf::system_font().metrics();
    for at in [i + 0x13e8, i + 0x1450] {
        for (k, v) in
            [(4, 1), (8, gdi::MENU_FONT), (0x10, 7), (0x14, 15), (0x18, gdi::SYSTEM_FONT), (0x20, 8), (0x24, 16)]
        {
            b.put32(at + k, v)
        }
        b.0[at + 0x28..at + 0x64].copy_from_slice(&measures[..0x3c])
    }
    b.put64(i + 0x1b38, 0x1_002b);
    b.put64(i + 0x1b40, 0x1_0037);
    b.put32(i + 0x1b48, 1);
    b.put32(i + 0x1b50, 1);
    b.put32(i + 0x1b54, 0x60_0020);
    b.put32(i + 0x1b58, 0x2001_0000);
    b.put32(i + 0x1b5c, 0x8000_000c);
    b.put32(i + 0x1b60, 1);
    b.put32(i + 0x1b64, 0x1_0409);
    let d = DISPLAY;
    b.put32(d, 1);
    b.put64(d + 8, SCREEN as u64);
    b.put64(d + 0x10, SCREEN as u64);
    b.put32(d + 0x20, WIDTH as u32);
    b.put32(d + 0x24, HEIGHT as u32);
    let s = SCREEN;
    b.put64(s, 0x1_0001);
    b.put64(s + 8, s as u64);
    b.put32(s + 0x18, 1);
    for (at, bottom) in [(0x1c, HEIGHT), (0x2c, HEIGHT - TASKBAR), (0x44, HEIGHT)] {
        b.put32(s + at + 8, WIDTH as u32);
        b.put32(s + at + 12, bottom as u32)
    }
    b.put32(s + 0x3c, 0x60_0060);
    b.put32(s + 0x40, 0x60);
    for (i, (_, _, list)) in MESSAGES.iter().enumerate() {
        let hex = |t| usize::from_str_radix(t, 16).unwrap();
        for part in list.split(' ') {
            let (from, to) = part.split_once('-').unwrap_or((part, part));
            for n in hex(from)..=hex(to) {
                b.0[MESSAGE_BITS + i * MESSAGE_LEN + n / 8] |= 1 << (n % 8)
            }
        }
    }
    b.0
}

impl Windows {
    pub fn desktop_memory(&mut self, m: &mut Machine) {
        if self.desktop.shared != 0 {
            return;
        }
        self.desktop.procs = procedures(self, m).unwrap_or_default().into();
        let data = Arc::new(shared_section(m, &self.desktop.procs));
        self.desktop.shared = m.cpu.mem.new_object(SHARED as u64, Some(data.into()));
        self.desktop.heap = m.cpu.mem.new_object(win::HEAP, None);
        self.desktop.handles = m.cpu.mem.new_object(HANDLES, None);
        self.desktop.gdi = m.cpu.mem.new_object(gdi::SHARED as u64, Some(gdi::shared().into()));
        self.fixed_user_handle(m, setting::MONITOR & 0xffff, 12, SCREEN as u32);
    }

    fn views(&mut self, m: &mut Machine) -> Result<Views, Out> {
        let pid = m.pid();
        if let Some(v) = self.procs[&pid].desktop {
            return Ok(v);
        }
        self.desktop_memory(m);
        let Desktop { shared, handles, gdi, heap, .. } = self.desktop;
        let mut view = |object, size| {
            let s = Arc::new(mm::Sect {
                size,
                prot: mm::READONLY,
                flags: 0x800_0000,
                object,
                node: None,
                path: None,
                image: None,
            });
            self.map_data(m, pid, &s, 0, 0, size, mm::READONLY, 0, u64::MAX).map(|v| v.0)
        };
        let v = Views {
            handles: view(handles, HANDLES)?,
            shared: view(shared, SHARED as u64)?,
            gdi: view(gdi, gdi::SHARED as u64)?,
            heap: view(heap, win::HEAP)?,
        };
        let p = self.procs.get_mut(&pid).unwrap();
        p.desktop = Some(v);
        m.cpu.poke(p.peb + 0xf8, &v.gdi.to_le_bytes());
        Ok(v)
    }

    pub fn enter_desktop(&mut self, m: &mut Machine) -> bool {
        let t = self.task(m);
        if t.gui {
            return false;
        }
        t.gui = true;
        self.named_seat(m);
        self.seat(m);
        if self.views(m).is_ok() {
            self.client_info(m);
            let pid = m.pid();
            self.mark_limits(m, pid);
            let con = self.proc(m).console;
            console::window(self, m, con);
        }
        true
    }

    pub fn client_info(&mut self, m: &mut Machine) {
        let (teb, tid) = (self.task(m).teb, m.tid());
        let Some(v) = self.proc(m).desktop else { return };
        let desk = self.desk_of(m);
        let queue = self.queue_info(m);
        let put = |m: &mut Machine, at: u64, v: u64| {
            m.cpu.poke(teb + at, &v.to_le_bytes());
        };
        put(m, 0x78, tid as u64);
        put(m, 0x810, 0x600);
        put(m, 0x820, v.heap + desk.info as u64);
        put(m, 0x828, v.heap);
        put(m, 0x860, v.heap + queue as u64);
        put(m, 0x890, 0x409_0409);
        put(m, 0x898, 1252)
    }

    pub fn connect_user(&mut self, m: &mut Machine, size: usize) -> Result<Vec<u8>, Out> {
        if size != 0x248 {
            return unknown(format!("connecting to the window system with {size:#x} bytes is not supported"));
        }
        let v = self.views(m)?;
        let mut b = Bytes::new().to(size);
        let mut put = |at: usize, x: u64| b.put64(8 + at, x);
        put(0, v.shared + INFO as u64);
        put(8, v.handles);
        put(0x10, HANDLE_LEN as u64);
        put(0x18, v.shared + DISPLAY as u64);
        put(0x20, v.shared);
        for (i, (kind, highest, _)) in MESSAGES.iter().enumerate() {
            put(0x28 + kind * 16, *highest as u64);
            put(0x30 + kind * 16, v.shared + (MESSAGE_BITS + i * MESSAGE_LEN) as u64)
        }
        Ok(b.0)
    }
}

pub fn scaled(i: u32, dpi: u32) -> u32 {
    SCALED.get(i as usize).map_or(0, |v| ((*v as u64 * dpi as u64 + 48) / 96) as u32)
}
