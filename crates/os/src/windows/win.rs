//! The state of the window system: handles, classes and windows. The structures here are
//! authoritative; [`Windows::show_window_data`] writes each change to the memory that user32 reads,
//! in the layout of build 26100.

use super::callback::Kind;
use super::*;
use pretend_keep::Keep;

pub type Rect = [i32; 4];

pub const WINDOW: u8 = 1;
pub const MENU: u8 = 2;
pub const CURSOR: u8 = 3;
pub const POSITIONS: u8 = 4;
pub const HOOK: u8 = 5;
pub const MEMORY: u8 = 6;
pub const PROC: u8 = 7;
pub const KEYS: u8 = 8;
pub const EVENTS: u8 = 0xf;

pub mod style {
    pub const POPUP: u32 = 0x8000_0000;
    pub const CHILD: u32 = 0x4000_0000;
    pub const MINIMIZE: u32 = 0x2000_0000;
    pub const VISIBLE: u32 = 0x1000_0000;
    pub const DISABLED: u32 = 0x800_0000;
    pub const CLIPSIBLINGS: u32 = 0x400_0000;
    pub const CLIPCHILDREN: u32 = 0x200_0000;
    pub const MAXIMIZE: u32 = 0x100_0000;
    pub const CAPTION: u32 = 0xc0_0000;
    pub const BORDER: u32 = 0x80_0000;
    pub const DLGFRAME: u32 = 0x40_0000;
    pub const VSCROLL: u32 = 0x20_0000;
    pub const HSCROLL: u32 = 0x10_0000;
    pub const SYSMENU: u32 = 0x8_0000;
    pub const THICKFRAME: u32 = 0x4_0000;
    pub const EX_DLGMODALFRAME: u32 = 1;
    pub const EX_NOPARENTNOTIFY: u32 = 4;
    pub const EX_TOPMOST: u32 = 8;
    pub const EX_TRANSPARENT: u32 = 0x20;
    pub const EX_WINDOWEDGE: u32 = 0x100;
    pub const EX_CLIENTEDGE: u32 = 0x200;
    pub const EX_LEFTSCROLLBAR: u32 = 0x4000;
    pub const EX_LAYOUTRTL: u32 = 0x40_0000;
    pub const EX_NOINHERITLAYOUT: u32 = 0x10_0000;
    pub const EX_STATICEDGE: u32 = 0x2_0000;
    pub const EX_CONTEXTHELP: u32 = 0x400;
    pub const MINIMIZEBOX: u32 = 0x2_0000;
    pub const MAXIMIZEBOX: u32 = 0x1_0000;
    pub const EX_LAYERED: u32 = 0x8_0000;
    pub const EX_MDICHILD: u32 = 0x40;
    pub const EX_TOOLWINDOW: u32 = 0x80;
    pub const EX_NOREDIRECTION: u32 = 0x20_0000;
    pub const EX_KNOWN: u32 = 0xa7f_77ff;
    pub const EX_NOACTIVATE: u32 = 0x800_0000;
}

pub const HEAP: u64 = 0x140_0000;
const DESK_INFO: u32 = 0xa0;
/// Blocks that can grow are rounded up to a power of two, so that freed ones fit again.
#[derive(Clone, Default, Keep)]
struct Heap {
    next: u32,
    free: BTreeMap<u32, Vec<u32>>,
}

impl Heap {
    fn take(&mut self, len: u32) -> Option<u32> {
        let size = len.max(16).next_power_of_two();
        if let Some(at) = self.free.get_mut(&size).and_then(|v| v.pop()) {
            return Some(at);
        }
        let at = self.next.max(0x1040);
        if at as u64 + size as u64 > HEAP {
            return None;
        }
        self.next = at + size;
        Some(at)
    }

    fn give(&mut self, at: u32, len: u32) {
        if at != 0 {
            self.free.entry(len.max(16).next_power_of_two()).or_default().push(at)
        }
    }
}

#[derive(Clone, Copy, Default, Keep)]
struct Slot {
    kind: u8,
    uniq: u16,
}

#[derive(Clone, Copy, Keep)]
pub struct Desk {
    pub id: u32,
    pub info: u32,
    pub root: u32,
    pub messages: u32,
    pub shell: [u32; 3],
}

#[derive(Clone, Keep)]
pub struct Class {
    pub atom: u16,
    pub name: Arc<str>,
    pub full: Arc<str>,
    pub pid: u32,
    pub global: bool,
    pub style: u32,
    pub fnid: u16,
    pub proc: u64,
    pub ansi: bool,
    pub extra: Vec<u8>,
    pub window_extra: u32,
    pub module: u64,
    pub icon: u64,
    pub small_icon: u64,
    pub cursor: u64,
    pub brush: u64,
    /// `CLSMENUNAME`: two pointers and a counted string in guest memory.
    pub menu: [u64; 3],
    pub at: u32,
    pub used: u32,
    pub flags: u16,
    pub dc: u64,
}

impl Class {
    pub fn len(&self) -> u32 {
        (0x58 + self.extra.len() + self.name.chars().count() + 1) as u32
    }
}

#[derive(Clone, Keep)]
pub struct Window {
    pub hwnd: u32,
    pub at: u32,
    pub tid: u32,
    pub pid: u32,
    pub console: Option<(u32, u32)>,
    pub desk: u32,
    pub class: u32,
    pub parent: u32,
    pub owner: u32,
    /// In z-order, topmost first.
    pub children: Vec<u32>,
    pub style: u32,
    pub ex: u32,
    pub rect: Rect,
    pub client: Rect,
    pub normal: Option<Rect>,
    pub large: Rect,
    pub proc: u64,
    pub ansi: bool,
    pub text: Option<Arc<str>>,
    text_at: (u32, u32),
    pub id: u64,
    pub menu: u32,
    pub system_menu: u32,
    pub module: u64,
    pub born: u32,
    pub dots: u32,
    pub context: u64,
    pub user: u64,
    pub theme: u64,
    pub fnid: u16,
    pub extra: u32,
    pub extra_at: u64,
    pub props: BTreeMap<u16, u64>,
    pub dialog: bool,
    pub input: u32,
    pub input_level: u32,
    pub state: u64,
    pub last_active: u32,
    /// The update region in screen coordinates, which can include the frame.
    pub update: Vec<Rect>,
    pub erase: bool,
    pub bare: bool,
    pub frame: bool,
    pub internal: bool,
    pub form: Option<Vec<Rect>>,
    pub form_at: u64,
    pub lit: bool,
    pub told_lit: bool,
    pub flash: Option<(u32, u32)>,
    pub dc: u64,
    pub asked: bool,
    pub icons: [u64; 2],
    pub size_later: bool,
    pub dying: bool,
    pub large_again: bool,
    pub hidden_with_owner: bool,
    /// Color key, alpha, and the `LWA_*` flags that say which of them apply.
    pub layer: Option<(u32, u8, u32)>,
    pub told: BTreeMap<u32, u32>,
    pub feedback: BTreeMap<u32, u32>,
    pub help: u32,
    pub reason: Option<Arc<str>>,
    pub touch: Option<u32>,
    pub shortcut: u16,
    pub cues: u8,
    /// The horizontal and the vertical scroll bar: minimum, maximum, page, position.
    pub scroll: [[i32; 4]; 2],
    pub arrows: u32,
    pub bars: u32,
}

const BARS_LEN: u32 = 0x24;
impl Window {
    pub fn drawn(&mut self) {
        self.update.clear();
        (self.erase, self.frame, self.internal) = (false, false, false)
    }

    fn bits(&self) -> u64 {
        let has = |yes: bool, bit: u64| if yes { bit } else { 0 };
        has(self.menu != 0 && self.style & style::CHILD == 0, 1)
            | has(self.style & style::VSCROLL != 0, 2)
            | has(self.style & style::HSCROLL != 0, 4)
            | has(self.style & style::CAPTION == style::CAPTION, 8)
            | has(self.lit, 0x40)
            | has(self.erase, 0x200)
            | has(self.bare, 0x400)
            | has(self.frame, 0x800)
            | has(self.internal, 0x1000)
            | has(self.dialog, 0x1_0000)
            | 0x2_0000
            | has(self.proc == 0, 0x4_0000)
            | has(self.ansi, 0x8_0000)
            | has(self.asked, 0x40_0000)
            | 0x8000_0700 << 32
            | self.state
    }

    fn update_mark(&self) -> u64 {
        !self.update.is_empty() as u64
    }
}

#[derive(Clone, Default, Keep)]
pub struct State {
    pub windows: BTreeMap<u32, Window>,
    pub classes: BTreeMap<u32, Class>,
    pub queues: BTreeMap<u32, msg::Queue>,
    pub desks: BTreeMap<u32, Desk>,
    pub menus: BTreeMap<u32, menu::Menu>,
    pub keys: BTreeMap<u32, menu::Keys>,
    pub icons: BTreeMap<u32, icon::Icon>,
    pub hands: BTreeMap<u32, focus::Hands>,
    pub joined: Vec<Vec<u32>>,
    pub hooks: Vec<hook::Hook>,
    pub listeners: Vec<u32>,
    pub dde: Vec<dde::Party>,
    pub contexts: BTreeMap<u32, ime::Context>,
    pub watches: Vec<event::Watch>,
    pub thumbs: Vec<dwm::Thumb>,
    pub tray: Vec<taskbar::Icon>,
    pub bars: Vec<u32>,
    pub timers: Vec<msg::Timer>,
    pub positions: BTreeMap<u32, Vec<place::Pos>>,
    pub locked: u32,
    procs: BTreeMap<u32, Proc>,
    slots: Vec<Slot>,
    free: VecDeque<u32>,
    heap: Heap,
    next_class: u32,
    pub typed: u64,
    pub front: u32,
    pub params: BTreeMap<u32, Vec<u8>>,
    pub clipboards: BTreeMap<u32, clipboard::Clipboard>,
    pub memory: BTreeMap<u32, Arc<[u8]>>,
    pub cursor: [i32; 2],
    pub clip: Option<Rect>,
    pub down: BTreeSet<u8>,
    pub on: BTreeSet<u8>,
    pub hit: BTreeSet<u8>,
    pub coming: VecDeque<input::Coming>,
    pub held_up: Option<(u64, u64)>,
    pub hot: Vec<input::HotKey>,
    pub raw: raw::State,
    pub layouts: Vec<Arc<layout::Layout>>,
    pub dpi: BTreeMap<u32, u32>,
    pub asking: bool,
    pub quiet: super::screen::Quiet,
    pub asked: BTreeMap<u64, (u64, Arc<[u8]>)>,
}

#[derive(Clone, Copy, Keep)]
struct Proc {
    proc: u64,
    ansi: bool,
    owner: u32,
    at: u32,
}

const PROC_LEN: u32 = 0x20;
const CONSOLE_TID: u32 = 7208;
pub const CONSOLE: &str = "ConsoleWindowClass";

const MOST_HANDLES: u32 = (user::HANDLES / user::HANDLE_LEN as u64) as u32;

pub fn size(r: &Rect) -> [i32; 2] {
    [r[2].wrapping_sub(r[0]), r[3].wrapping_sub(r[1])]
}

pub fn moved(r: &Rect, dx: i32, dy: i32) -> Rect {
    [r[0].wrapping_add(dx), r[1].wrapping_add(dy), r[2].wrapping_add(dx), r[3].wrapping_add(dy)]
}

pub fn both(a: &Rect, b: &Rect) -> Option<Rect> {
    let r = [a[0].max(b[0]), a[1].max(b[1]), a[2].min(b[2]), a[3].min(b[3])];
    (r[0] < r[2] && r[1] < r[3]).then_some(r)
}

pub fn around(a: &Rect, b: &Rect) -> Rect {
    [a[0].min(b[0]), a[1].min(b[1]), a[2].max(b[2]), a[3].max(b[3])]
}

pub fn rect_bytes(r: &Rect) -> Vec<u8> {
    r.iter().flat_map(|x| x.to_le_bytes()).collect()
}

pub fn read_rect(m: &mut Machine, at: u64) -> Result<Rect, Out> {
    let b = m.cpu.read_vec(at, 16)?;
    Ok(rect_of(&b))
}

pub fn rect_of(b: &[u8]) -> Rect {
    std::array::from_fn(|i| b.get(i * 4..i * 4 + 4).map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap())))
}

impl State {
    pub fn under(&self, mut h: u32, root: u32) -> bool {
        for _ in 0..200 {
            if h == root {
                return true;
            }
            match self.windows.get(&h) {
                Some(w) if w.parent != 0 => h = w.parent,
                _ => return false,
            }
        }
        false
    }

    pub fn top_of(&self, mut h: u32) -> u32 {
        for _ in 0..200 {
            match self.windows.get(&h) {
                Some(w)
                    if w.style & style::CHILD != 0 && self.windows.get(&w.parent).is_some_and(|p| p.parent != 0) =>
                {
                    h = w.parent
                }
                _ => return h,
            }
        }
        h
    }

    pub fn visible(&self, mut h: u32) -> bool {
        for _ in 0..200 {
            match self.windows.get(&h) {
                Some(w) if w.style & style::VISIBLE == 0 => return false,
                Some(w) if w.parent != 0 => h = w.parent,
                Some(_) => return true,
                None => return false,
            }
        }
        false
    }

    pub fn below(&self, h: u32) -> Vec<u32> {
        let mut out = vec![];
        let mut open = vec![h];
        while let Some(h) = open.pop() {
            let Some(w) = self.windows.get(&h) else { continue };
            out.push(h);
            open.extend(w.children.iter().rev())
        }
        out.split_off(1.min(out.len()))
    }

    pub fn class_of(&self, h: u32) -> Option<&Class> {
        self.classes.get(&self.windows.get(&h)?.class)
    }
}

impl Windows {
    pub fn win(&mut self) -> &mut State {
        Arc::make_mut(&mut self.win)
    }

    pub fn window(&self, h: u64) -> Option<&Window> {
        // the upper half is ignored, and a handle without its counter also works
        let h = h as u32;
        match self.win.windows.get(&h) {
            Some(w) => Some(w),
            None if h >> 16 == 0 || h >> 16 == 0xffff => {
                let i = (h & 0xffff) as usize;
                let s = self.win.slots.get(i).filter(|s| s.kind == WINDOW)?;
                self.win.windows.get(&((s.uniq as u32) << 16 | i as u32))
            }
            None => None,
        }
    }

    pub fn hwnd(&mut self, m: &mut Machine, h: u64) -> Result<u32, Out> {
        match self.window(h) {
            Some(w) if !self.not_ours(m, w) => Ok(w.hwnd),
            _ => Err(self.no(m, 1400)),
        }
    }

    pub fn no(&mut self, m: &mut Machine, error: u32) -> Out {
        match station::fail(self, m, error) {
            Err(o) => o,
            Ok(_) => Out::Raw(0),
        }
    }

    pub fn heap_write(&mut self, m: &mut Machine, at: u32, b: &[u8]) {
        let id = self.desktop.heap;
        m.cpu.object_write(id, at as u64, b)
    }

    pub fn heap_take(&mut self, len: u32) -> Option<u32> {
        self.win().heap.take(len)
    }

    pub fn heap_give(&mut self, at: u32, len: u32) {
        self.win().heap.give(at, len)
    }

    pub fn new_user_handle(&mut self, m: &mut Machine, kind: u8, at: u32, owner: u32, desk: u32) -> Option<u32> {
        let s = self.win();
        // freed slots are reused late, so that stale handles stay invalid
        let i = if s.free.len() > 64 {
            s.free.pop_front()?
        } else if (s.slots.len() as u32) < MOST_HANDLES {
            s.slots.push(Slot::default());
            s.slots.len() as u32 - 1
        } else {
            s.free.pop_front()?
        };
        let slot = &mut s.slots[i as usize];
        slot.kind = kind;
        slot.uniq = (slot.uniq + 1) & 0x7fff;
        slot.uniq = slot.uniq.max(1);
        let uniq = slot.uniq;
        self.show_handle(m, i, at, owner, desk);
        Some((uniq as u32) << 16 | i)
    }

    pub fn fixed_user_handle(&mut self, m: &mut Machine, i: u32, kind: u8, at: u32) -> u32 {
        let slots = &mut self.win().slots;
        slots.resize(slots.len().max(i as usize + 1), Slot::default());
        slots[i as usize] = Slot { kind, uniq: 1 };
        self.show_handle(m, i, at, 0, 0);
        1 << 16 | i
    }

    fn show_handle(&mut self, m: &mut Machine, i: u32, at: u32, owner: u32, desk: u32) {
        let count = self.win.slots.len() as u32;
        let Slot { kind, uniq } = self.win.slots[i as usize];
        let b = Bytes::new().u64(at as u64).u64(owner as u64).u64(desk as u64).u8(kind).u8(0).u16(uniq).u32(0);
        let (handles, shared) = (self.desktop.handles, self.desktop.shared);
        m.cpu.object_write(handles, i as u64 * user::HANDLE_LEN as u64, &b.0);
        m.cpu.object_write(shared, user::INFO as u64 + 8, &count.to_le_bytes())
    }

    pub fn drop_user_handle(&mut self, m: &mut Machine, h: u32) {
        let i = h & 0xffff;
        let s = self.win();
        if let Some(x) = s.slots.get_mut(i as usize).filter(|x| x.kind != 0) {
            x.kind = 0;
            s.free.push_back(i);
            let handles = self.desktop.handles;
            m.cpu.object_write(handles, i as u64 * user::HANDLE_LEN as u64 + 0x18, &[0])
        }
    }

    pub fn handle_kind(&self, h: u64) -> u8 {
        self.win.slots.get(h as usize & 0xffff).filter(|s| s.uniq as u64 == h >> 16 & 0x7fff).map_or(0, |s| s.kind)
    }

    pub fn desk_of(&mut self, m: &mut Machine) -> Desk {
        let (_, h) = self.seat(m);
        let id = self.handle(m, h).map_or(self.gui.input, |h| h.obj);
        self.desk(m, id)
    }

    pub fn desk(&mut self, m: &mut Machine, id: u32) -> Desk {
        if let Some(d) = self.win.desks.get(&id) {
            return *d;
        }
        if self.win.classes.is_empty() {
            self.system_classes(m);
            self.system_cursors(m)
        }
        let info = self.heap_take(DESK_INFO).unwrap_or(0x1040);
        let desk = Desk { id: 0x3_69b0 + id, info, root: 0, messages: 0, shell: [0; 3] };
        self.win().desks.insert(id, desk);
        let whole = [0, 0, user::WIDTH, user::HEIGHT];
        let mut make = |name: &str, rect: Rect, (bits, fnid): (u32, u16)| {
            let class = self.win.classes.iter().find(|c| &*c.1.name == name).map_or(0, |c| *c.0);
            let mut w = Window::new(class, 0, 0, id);
            w.style = style::POPUP | bits | 0x600_0000;
            w.fnid = fnid;
            (w.rect, w.client) = (rect, rect);
            self.add_window(m, w).unwrap_or(0)
        };
        let (root, messages) =
            (make("#32769", whole, (style::VISIBLE, 0x29d)), make("Message", [0, 0, 100, 100], (0, 0x29f)));
        let desk = Desk { root, messages, ..desk };
        self.win().desks.insert(id, desk);
        let at = |w: &Windows, h: u32| w.win.windows.get(&h).map_or(0, |w| w.at as u64);
        let mut b = Bytes::new().u64(desk.id as u64).u64(at(self, root)).to(DESK_INFO as usize);
        b.put32(0x38, root);
        b.put32(0x40, 1);
        self.heap_write(m, info, &b.0);
        desk
    }

    pub fn add_window(&mut self, m: &mut Machine, mut w: Window) -> Option<u32> {
        let at = self.heap_take(0x160)?;
        let desk = self.win.desks.get(&w.desk).map_or(0, |d| d.id);
        let tid = if w.console.is_some() { CONSOLE_TID } else { w.owner(self.around.number(info::CSRSS)).1 };
        let Some(h) = self.new_user_handle(m, WINDOW, at, tid, desk) else {
            self.heap_give(at, 0x160);
            return None;
        };
        (w.hwnd, w.at) = (h, at);
        if w.last_active == 0 && w.style & style::CHILD == 0 {
            w.last_active = h
        }
        let (parent, class) = (w.parent, w.class);
        let after = (w.style & style::CHILD != 0) as u32;
        if let Some(c) = self.win().classes.get_mut(&class) {
            c.used += 1
        }
        self.win().windows.insert(h, w);
        self.bars_by_style(h);
        if parent != 0 {
            self.link(m, h, parent, after)
        }
        self.show_window_data(m, h);
        Some(h)
    }

    pub fn link(&mut self, m: &mut Machine, h: u32, parent: u32, after: u32) {
        self.unlink(m, h);
        let s = self.win();
        let topmost = |s: &State, h: u32| s.windows.get(&h).is_some_and(|w| w.ex & style::EX_TOPMOST != 0);
        let mine = topmost(s, h);
        let list = s.windows.get(&parent).map_or(vec![], |p| p.children.clone());
        let first_normal = list.iter().position(|c| !topmost(s, *c)).unwrap_or(list.len());
        let i = match after {
            0 if mine => 0,
            0 => first_normal,
            1 => list.len(),
            a => list.iter().position(|c| *c == a).map_or(0, |i| i + 1),
        };
        let i = if mine { i.min(first_normal) } else { i.max(first_normal) };
        if let Some(p) = s.windows.get_mut(&parent) {
            p.children.insert(i, h)
        }
        if let Some(w) = s.windows.get_mut(&h) {
            w.parent = parent
        }
        self.show_links(m, parent)
    }

    pub fn unlink(&mut self, m: &mut Machine, h: u32) {
        let Some(parent) = self.win.windows.get(&h).map(|w| w.parent) else { return };
        if let Some(p) = self.win().windows.get_mut(&parent) {
            p.children.retain(|c| *c != h)
        }
        if let Some(at) = self.win.windows.get(&h).map(|w| w.at) {
            self.heap_write(m, at + 0x48, &[0; 16])
        }
        self.show_links(m, parent)
    }

    fn show_links(&mut self, m: &mut Machine, parent: u32) {
        let win = self.win.clone();
        let at = |h: u32| win.windows.get(&h).map_or(0, |w| w.at as u64);
        let Some(p) = win.windows.get(&parent) else { return };
        self.heap_write(m, p.at + 0x38, &p.children.first().map_or(0, |c| at(*c)).to_le_bytes());
        for (i, c) in p.children.iter().enumerate() {
            let next = p.children.get(i + 1).map_or(0, |c| at(*c));
            let last = if i == 0 { 0 } else { at(p.children[i - 1]) };
            let b = Bytes::new().u64(next).u64(last).0;
            self.heap_write(m, at(*c) as u32 + 0x48, &b)
        }
    }

    pub fn show_window_data(&mut self, m: &mut Machine, h: u32) {
        let win = self.win.clone();
        let Some(w) = win.windows.get(&h) else { return };
        let (pid, tid) = w.owner(self.around.number(info::CSRSS));
        let at = |h: u32| win.windows.get(&h).map_or(0, |w| w.at as u64);
        let mut b = Bytes::new().u64(h as u64).u64(w.at as u64);
        let seen = if w.style & style::VISIBLE != 0 { 0x800 } else { 0 };
        // UISF_HIDEFOCUS, UISF_HIDEACCEL, UISF_ACTIVE
        let cues = (w.cues as u32 & 1) << 31 | (w.cues as u32 & 2) << 29 | (w.cues as u32 & 4) << 24;
        b = b.u64(w.bits()).u32(w.ex | seen | cues).u32(w.style).u64(w.module).u16(0).u16(w.fnid).u32(0);
        b = b.u64(at(w.parent)).u64(w.children.first().map_or(0, |c| at(*c))).u64(at(w.owner)).to(0x58);
        b = b.raw(&rect_bytes(&w.rect)).raw(&rect_bytes(&w.client)).u64(w.proc);
        b = b.u64(win.classes.get(&w.class).map_or(0, |c| c.at as u64)).u64(w.update_mark()).u64(w.bars as u64);
        b = b.u64(win.menus.get(&w.menu).map_or(0, |x| x.at as u64)).u64(0).u64(w.form_at).u64(at(w.last_active));
        let len = w.text.as_ref().map_or(0, |t| t.encode_utf16().count() as u32 * 2);
        b = b.u32(len).u32(w.text_at.1).u64(w.text_at.0 as u64).u64(w.extra as u64).u64(w.input as u64);
        let plain = if w.ex & style::EX_LAYERED == 0 { 2 } else { 0 } | self.cloak_bits(w);
        b = b
            .u64(w.user)
            .u64(w.context)
            .u32(plain)
            .u32(1)
            .u64(w.theme)
            .u32(0)
            .to(0x100)
            .u32(0x1_007d)
            .to(0x11c)
            .u32(0x60)
            .u32(w.dots)
            .to(0x128);
        b = b
            .u64(w.extra_at)
            .to(0x140)
            .u64(if w.style & style::CHILD != 0 { w.id } else { 0 })
            .u32(tid)
            .u32(pid)
            .to(0x160);
        self.heap_write(m, w.at, &b.0[..0x48]);
        self.heap_write(m, w.at + 0x58, &b.0[0x58..]);
        if w.bars != 0 {
            let b = w.scroll.iter().flatten().fold(Bytes::new().u32(w.arrows), |b, v| b.u32(*v as u32));
            self.heap_write(m, w.bars, &b.0)
        }
    }

    pub fn mark(&mut self, m: &mut Machine, h: u32, f: impl FnOnce(&mut Window)) {
        let Some(w) = self.win().windows.get_mut(&h) else { return };
        f(w);
        let (at, bits, update) = (w.at, w.bits(), w.update_mark());
        self.heap_write(m, at + 0x10, &bits.to_le_bytes());
        self.heap_write(m, at + 0x88, &update.to_le_bytes())
    }

    pub fn need_bars(&mut self, h: u32) {
        if self.win.windows.get(&h).is_some_and(|x| x.bars == 0) {
            let at = self.heap_take(BARS_LEN).unwrap_or(0);
            if let Some(x) = self.win().windows.get_mut(&h) {
                x.bars = at
            }
        }
    }

    fn bars_by_style(&mut self, h: u32) {
        if self.win.windows.get(&h).is_some_and(|x| x.style & (style::HSCROLL | style::VSCROLL) != 0) {
            self.need_bars(h)
        }
    }

    pub fn change(&mut self, m: &mut Machine, h: u32, f: impl FnOnce(&mut Window)) {
        if let Some(w) = self.win().windows.get_mut(&h) {
            f(w)
        }
        self.bars_by_style(h);
        self.show_form(m, h);
        self.show_window_data(m, h)
    }

    fn show_form(&mut self, m: &mut Machine, h: u32) {
        let Some(w) = self.win.windows.get(&h).filter(|w| w.form_at != 0) else { return };
        let here = w.form.iter().flatten().map(|r| moved(r, w.rect[0], w.rect[1])).collect();
        self.set_region(m, w.form_at, here);
    }

    pub fn set_text(&mut self, m: &mut Machine, h: u32, text: Option<&str>) {
        let Some(w) = self.win.windows.get(&h) else { return };
        let b = text.map(|t| [to_wide(t), vec![0; 2]].concat()).unwrap_or_default();
        let mut place = w.text_at;
        if b.len() as u32 > place.1 {
            let new = self.heap_take(b.len() as u32).unwrap_or(0);
            if place.0 != 0 {
                self.heap_give(place.0, place.1)
            }
            place = if new == 0 { (0, 0) } else { (new, b.len() as u32) }
        }
        if place.0 != 0 && !b.is_empty() {
            self.heap_write(m, place.0, &b)
        }
        self.change(m, h, |w| {
            w.text = text.map(|t| t.into());
            w.text_at = place
        })
    }

    pub fn set_front(&mut self, m: &mut Machine, h: u32) {
        self.win().front = h;
        let shared = self.desktop.shared;
        m.cpu.object_write(shared, user::INFO as u64 + 0x1de0, &(h as u64).to_le_bytes());
    }

    pub fn remove_window(&mut self, m: &mut Machine, h: u32) {
        self.unlink(m, h);
        let Some(w) = self.win().windows.remove(&h) else { return };
        self.heap_give(w.text_at.0, w.text_at.1);
        self.heap_give(w.bars, BARS_LEN);
        self.heap_give(w.at, 0x160);
        self.drop_user_handle(m, h);
        if let Some(d) = self.dc_mut(w.dc) {
            (d.own, d.hwnd) = (false, 0)
        }
        self.release_dc(m, w.dc);
        if self.win.locked == h {
            self.win().locked = 0
        }
        self.window_over(h, None);
        self.clipboard_forgets(h);
        self.shell_forgets(m, h);
        self.forget_screen(h);
        self.no_more_targets(h);
        self.drop_procs(m, h);
        self.drop_region(m, w.form_at);
        w.props.keys().for_each(|a| self.drop_atom(*a));
        for menu in [w.menu, w.system_menu] {
            self.drop_menu(m, menu)
        }
        if self.win.front == h {
            self.set_front(m, 0)
        }
        let s = self.win();
        if let Some(c) = s.classes.get_mut(&w.class) {
            c.used = c.used.saturating_sub(1)
        }
        s.timers.retain(|t| t.hwnd != h);
        s.hot.retain(|k| k.hwnd != h);
        for q in s.queues.values_mut() {
            q.forget(h)
        }
        for x in s.hands.values_mut() {
            x.forget(h)
        }
        let owned: Vec<u32> =
            s.windows.values().filter(|x| x.owner == h || x.last_active == h).map(|x| x.hwnd).collect();
        for o in owned {
            self.change(m, o, |x| {
                if x.owner == h {
                    x.owner = 0
                }
                if x.last_active == h {
                    x.last_active = x.hwnd
                }
            })
        }
    }

    fn system_classes(&mut self, m: &mut Machine) {
        let console = self.gui.names.add(CONSOLE);
        let all = [
            (0x8001, "#32769", 8, 0x29d, 0, 0x1_0003, 2),
            (0x8000, "#32768", 0x2_0808, 0x29c, 24, 0, 5),
            (0x8004, "#32772", 0, 0, 0, 0x1_0003, 0),
            (0xc03c, "Message", 0, 0x29f, 4, 0x1_0003, 0),
            (self.gui.names.add("DDEMLEvent"), "DDEMLEvent", 0, 0, 0, 0, 0),
            (console, CONSOLE, 0x2b, 0x29d, 0, 0x1_0003, 2),
        ];
        for (atom, name, style, fnid, window_extra, cursor, brush) in all {
            let c = Class {
                atom,
                name: name.into(),
                full: name.into(),
                pid: 0,
                global: true,
                style,
                fnid,
                proc: 0,
                ansi: false,
                extra: vec![],
                window_extra,
                module: 0,
                icon: 0,
                small_icon: 0,
                cursor,
                brush,
                menu: [0; 3],
                at: 0,
                used: 0,
                flags: 0x40,
                dc: 0,
            };
            self.add_class(m, c);
        }
    }

    pub fn add_class(&mut self, m: &mut Machine, mut c: Class) -> Option<u32> {
        c.at = self.heap_take(c.len())?;
        let s = self.win();
        s.next_class += 1;
        let id = s.next_class;
        s.classes.insert(id, c);
        self.show_class(m, id);
        Some(id)
    }

    pub fn show_class(&mut self, m: &mut Machine, id: u32) {
        let Some(c) = self.win.classes.get(&id) else { return };
        let b = Bytes::new().u16(c.atom).u16(c.atom).u16(c.fnid).u16(c.flags).u32(c.style).u32(c.extra.len() as u32);
        let b = b.u64(c.menu[0]).u64(c.menu[1]);
        let name = c.at as u64 + 0x58 + c.extra.len() as u64;
        let b = b
            .u64(self.proc_of(c))
            .u64(c.menu[1])
            .u64(name)
            .to(0x40)
            .u64(c.module)
            .u64(c.brush)
            .u32(c.window_extra)
            .u32(0)
            .raw(&c.extra);
        let b = b.raw(&callback::encode(&c.name, true));
        let at = c.at;
        self.heap_write(m, at, &b.0)
    }

    pub fn proc_of(&self, c: &Class) -> u64 {
        let i = match &*c.name {
            _ if c.pid != 0 || c.proc != 0 => return c.proc,
            "#32768" => 2,
            "#32769" => 3,
            "#32772" | "Message" => 1,
            _ => return 0,
        };
        self.desktop.procs.get(user::WIDE + i).copied().unwrap_or(0)
    }

    pub fn find_class(&self, pid: u32, module: u64, kind: &Kind) -> Option<u32> {
        let fits = |c: &Class| match kind {
            Kind::Atom(a) => c.atom == *a,
            Kind::Name(n) => c.full.eq_ignore_ascii_case(n) || atom_name(n) == Some(c.atom),
        };
        let all = || self.win.classes.iter().filter(|(_, c)| fits(c));
        let low = |m: u64| m & !0xffff;
        all()
            .find(|(_, c)| c.pid == pid && !c.global && (module == 0 || low(c.module) == low(module)))
            .or_else(|| all().find(|(_, c)| c.pid == pid && c.global))
            .or_else(|| all().find(|(_, c)| c.pid == 0))
            .map(|x| *x.0)
    }
}

pub fn atom_name(n: &str) -> Option<u16> {
    n.strip_prefix('#')?.parse().ok()
}

pub fn class_name(m: &mut Machine, at: u64) -> Result<Kind, Out> {
    let p = m.cpu.read_u64(at + 8)?;
    if p < 0x1_0000 {
        return Ok(Kind::Atom(p as u16));
    }
    Ok(Kind::Name(text(m, at)?.into()))
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserRegisterClassExWOW", register),
    ("UserUnregisterClass", unregister),
    ("UserGetClassInfoEx", class_info),
    ("UserSetClassLong", |w, m, a| set_class_long(w, m, a, 4)),
    ("UserSetClassLongPtr", |w, m, a| set_class_long(w, m, a, 8)),
    ("UserGetClassName", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let real = w.win.windows.get(&h).and_then(|x| control_name(x.fnid)).filter(|_| a[1] as u32 != 0);
        let name = match real {
            Some(n) => n.into(),
            None => w.win.class_of(h).map_or("".into(), |c| c.name.clone()),
        };
        if m.cpu.read_u16(a[2] + 2)? < 4 {
            return station::fail(w, m, station::TOO_SMALL);
        }
        put_text(m, a[2], &name)
    }),
    ("UserGetAtomName", |w, m, a| {
        let name = match a[0] as u16 {
            0 => return station::fail(w, m, station::INVALID_PARAMETER),
            n @ 1..0xc000 => format!("#{n}").into(),
            n => match w.gui.names.get(n) {
                Some(t) => t,
                None => return station::fail(w, m, station::INVALID_HANDLE),
            },
        };
        put_text(m, a[1], &name)
    }),
    ("UserGetClassIcoCur", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        let c = w.win.class_of(h);
        Err(Out::Raw(c.map_or(0, |c| match a[1] as i32 {
            -14 => c.icon,
            -34 => c.small_icon,
            -12 => c.cursor,
            _ => 0,
        })))
    }),
];

pub fn put_text(m: &mut Machine, at: u64, t: &str) -> R {
    let room = m.cpu.read_u16(at + 2)? as usize;
    let p = m.cpu.read_u64(at + 8)?;
    let mut b = to_wide(t);
    b.truncate(room.saturating_sub(2));
    let n = b.len();
    m.cpu.write(at, &(n as u16).to_le_bytes())?;
    b.extend([0, 0]);
    m.cpu.write(p, &b)?;
    Err(Out::Raw(n as u64 / 2))
}

/// The system control behind a window, whatever the name of its class. The procedure of the control
/// sets `fnid` when it runs for the window.
fn control_name(fnid: u16) -> Option<&'static str> {
    Some(match fnid & 0x3fff {
        0x29a => "ScrollBar",
        0x29c => "#32768",
        0x29d => "#32769",
        0x2a1 => "Button",
        0x2a2 => "ComboBox",
        0x2a4 => "#32770",
        0x2a5 => "Edit",
        0x2a3 | 0x2a6 => "ListBox",
        0x2a7 => "MDIClient",
        0x2a8 => "Static",
        0x2a9 => "IME",
        _ => return None,
    })
}

fn register(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [wc, name, version, menu, fnid, flags, ..] = *a;
    let b = m.cpu.read_vec(wc, 80)?;
    let u32 = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let u64 = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    if u32(0) != 80 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let plain = class_name(m, name)?;
    let full = class_name(m, version)?;
    let error = match &plain {
        Kind::Name(n) if n.is_empty() => station::INVALID_NAME,
        Kind::Name(n) if n.encode_utf16().count() < 256 => 0,
        Kind::Atom(1..) => 0,
        _ => station::INVALID_PARAMETER,
    };
    if error != 0 {
        return station::fail(w, m, error);
    }
    let text = |k: &Kind| match k {
        Kind::Atom(a) => w.gui.names.get(*a).unwrap_or_else(|| format!("#{a}").into()),
        Kind::Name(n) => n.clone(),
    };
    let (plain, full) = (text(&plain), text(&full));
    let (extra, window_extra) = (u32(16), u32(20));
    if extra > 0x1_0000 || window_extra > 0x1_0000 {
        return station::fail(w, m, station::INVALID_PARAMETER);
    }
    let style = u32(4);
    let fnid = fnid as u16;
    let pid = m.pid();
    let global = style & 0x4000 != 0 || fnid != 0;
    let module = u64(24);
    let there = w.win.classes.values().any(|c| {
        c.pid == pid && c.global == global && c.full.eq_ignore_ascii_case(&full) && (global || c.module == module)
    });
    if there {
        return station::fail(w, m, 1410);
    }
    let menu =
        if menu == 0 { [0; 3] } else { [m.cpu.read_u64(menu)?, m.cpu.read_u64(menu + 8)?, m.cpu.read_u64(menu + 16)?] };
    w.desk_of(m);
    let atom = atom_name(&plain).unwrap_or_else(|| w.gui.names.add(&plain));
    let c = Class {
        atom,
        name: plain,
        full,
        pid,
        global,
        style,
        fnid,
        proc: u64(8),
        ansi: flags & 2 != 0,
        extra: vec![0; extra as usize],
        window_extra,
        module,
        icon: u64(32),
        small_icon: u64(72),
        cursor: u64(40),
        brush: u64(48),
        menu,
        at: 0,
        used: 0,
        flags: flags as u16,
        dc: 0,
    };
    if w.add_class(m, c).is_none() {
        return station::fail(w, m, 8);
    }
    Err(Out::Raw(atom as u64))
}

fn unregister(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let name = class_name(m, a[0])?;
    let pid = m.pid();
    let Some(id) = w.find_class(pid, a[1], &name).filter(|id| w.win.classes[id].pid == pid) else {
        return station::fail(w, m, 1411);
    };
    if w.win.classes[&id].used != 0 {
        return station::fail(w, m, 1412);
    }
    let menu = w.win.classes[&id].menu;
    if a[2] != 0 {
        m.cpu.write(a[2], &Bytes::new().u64(menu[0]).u64(menu[1]).u64(menu[2]).0)?
    }
    let c = w.win().classes.remove(&id).unwrap();
    w.heap_give(c.at, c.len());
    w.drop_procs(m, id);
    Err(Out::Raw(1))
}

fn class_info(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [module, name, out, menu, ansi, ..] = *a;
    let name = class_name(m, name)?;
    let pid = m.pid();
    let Some(id) = w.find_class(pid, module, &name) else { return station::fail(w, m, 1411) };
    let c = w.win.classes[&id].clone();
    let proc = w.proc_as(m, w.proc_of(&c), c.ansi, ansi as u32 != 0, id);
    // system controls do not report CS_GLOBALCLASS
    let style = if c.fnid != 0 { c.style & !0x4000 } else { c.style };
    let b = Bytes::new().u32(style).u64(proc).u32(c.extra.len() as u32).u32(c.window_extra).u64(module);
    let b = b.u64(c.icon).u64(c.cursor).u64(c.brush).u64(0).u64(0).u64(c.small_icon);
    m.cpu.write(out + 4, &b.0)?;
    if menu != 0 {
        m.cpu.write_u64(menu, if ansi as u32 != 0 { c.menu[0] } else { c.menu[1] })?
    }
    Err(Out::Raw(c.atom as u64))
}

fn set_class_long(w: &mut Windows, m: &mut Machine, a: &A, size: usize) -> R {
    let h = w.hwnd(m, a[0])?;
    let (i, v) = (a[1] as i32, a[2]);
    let Some(id) = w.win.windows.get(&h).map(|x| x.class) else { return Err(Out::Raw(0)) };
    if w.win.windows[&h].pid != m.pid() {
        return station::fail(w, m, station::DENIED);
    }
    let Some(c) = w.win().classes.get_mut(&id) else { return Err(Out::Raw(0)) };
    let old = match i {
        -26 => std::mem::replace(&mut c.style, v as u32) as u64,
        -24 => {
            let (old, was, ansi) = (c.proc, c.ansi, a[3] as u32 != 0);
            let (proc, ansi) = w.real_proc(v).unwrap_or((v, ansi));
            let c = w.win().classes.get_mut(&id).unwrap();
            (c.proc, c.ansi) = (proc, ansi);
            c.flags = c.flags & !2 | (ansi as u16) << 1;
            w.show_class(m, id);
            return Err(Out::Raw(w.proc_as(m, old, was, a[3] as u32 != 0, id)));
        }
        -18 => std::mem::replace(&mut c.window_extra, (v as u32).min(0x1_0000)) as u64,
        -16 => std::mem::replace(&mut c.module, v),
        -14 => std::mem::replace(&mut c.icon, v),
        -34 => std::mem::replace(&mut c.small_icon, v),
        -12 => std::mem::replace(&mut c.cursor, v),
        -10 => std::mem::replace(&mut c.brush, v),
        -8 => {
            let new = [m.cpu.read_u64(v)?, m.cpu.read_u64(v + 8)?, m.cpu.read_u64(v + 16)?];
            let old = std::mem::replace(&mut c.menu, new);
            m.cpu.write(v, &Bytes::new().u64(old[0]).u64(old[1]).u64(old[2]).0)?;
            old[1]
        }
        i if i >= 0 && i as usize + size <= c.extra.len() => {
            let at = i as usize;
            let mut b = [0; 8];
            b[..size].copy_from_slice(&c.extra[at..at + size]);
            c.extra[at..at + size].copy_from_slice(&v.to_le_bytes()[..size]);
            u64::from_le_bytes(b)
        }
        _ => return station::fail(w, m, 1413),
    };
    w.show_class(m, id);
    Err(Out::Raw(old))
}

impl Windows {
    pub fn other_proc(&self, p: u64) -> u64 {
        let all = &self.desktop.procs;
        match all.iter().take(48).position(|x| *x == p) {
            Some(i) => all[(i + 24) % 48],
            None => p,
        }
    }

    /// A window procedure as an ANSI or a wide caller sees it. Controls have both forms; any other
    /// is represented by a handle that only `CallWindowProc` understands.
    pub fn proc_as(&mut self, m: &mut Machine, proc: u64, ansi: bool, wanted: bool, owner: u32) -> u64 {
        if ansi == wanted || proc == 0 {
            return proc;
        }
        let other = self.other_proc(proc);
        if other != proc {
            return other;
        }
        let same = |p: &Proc| (p.proc, p.ansi, p.owner) == (proc, ansi, owner);
        if let Some((h, _)) = self.win.procs.iter().find(|p| same(p.1)) {
            return 0xffff_0000 | (*h & 0xffff) as u64;
        }
        let desk = self.desk_of(m).id;
        let Some(at) = self.heap_take(PROC_LEN) else { return proc };
        let Some(h) = self.new_user_handle(m, PROC, at, m.pid(), desk) else { return proc };
        self.heap_write(m, at, &Bytes::new().u64(h as u64).u64(0).u64(proc).u32(ansi as u32).u32(0).0);
        self.win().procs.insert(h, Proc { proc, ansi, owner, at });
        0xffff_0000 | (h & 0xffff) as u64
    }

    pub fn real_proc(&self, v: u64) -> Option<(u64, bool)> {
        let v = v as u32;
        if v >> 16 != 0xffff {
            return None;
        }
        self.win.procs.iter().find(|p| p.0 & 0xffff == v & 0xffff).map(|p| (p.1.proc, p.1.ansi))
    }

    pub fn drop_procs(&mut self, m: &mut Machine, owner: u32) {
        let gone: Vec<(u32, u32)> =
            self.win.procs.iter().filter(|p| p.1.owner == owner).map(|p| (*p.0, p.1.at)).collect();
        for (h, at) in gone {
            self.win().procs.remove(&h);
            self.heap_give(at, PROC_LEN);
            self.drop_user_handle(m, h)
        }
    }

    pub fn proc_for(&self, p: u64, ansi: bool) -> Option<u64> {
        let all = &self.desktop.procs;
        let i = all.iter().take(48).position(|x| *x == p)? % 24;
        all.get(if ansi { i } else { i + 24 }).copied()
    }
}

impl Window {
    pub fn owner(&self, csrss: u32) -> (u32, u32) {
        let own = if self.pid == 0 { (csrss, csrss + 8) } else { (self.pid, self.tid) };
        self.console.unwrap_or(own)
    }

    pub fn new(class: u32, tid: u32, pid: u32, desk: u32) -> Window {
        Window {
            hwnd: 0,
            at: 0,
            tid,
            pid,
            console: None,
            desk,
            class,
            parent: 0,
            owner: 0,
            children: vec![],
            style: 0,
            ex: 0,
            rect: [0; 4],
            client: [0; 4],
            normal: None,
            large: [0; 4],
            proc: 0,
            ansi: false,
            text: None,
            text_at: (0, 0),
            id: 0,
            menu: 0,
            system_menu: 0,
            module: 0,
            born: 0,
            dots: setting::UNAWARE,
            context: 0,
            user: 0,
            theme: 0,
            fnid: 0,
            extra: 0,
            extra_at: 0,
            props: BTreeMap::new(),
            dialog: false,
            input: 0,
            input_level: 0,
            state: 0,
            last_active: 0,
            update: vec![],
            erase: false,
            bare: false,
            frame: false,
            internal: false,
            form: None,
            form_at: 0,
            lit: false,
            told_lit: false,
            flash: None,
            dc: 0,
            asked: false,
            icons: [0; 2],
            size_later: false,
            dying: false,
            large_again: false,
            hidden_with_owner: false,
            layer: None,
            told: BTreeMap::new(),
            feedback: BTreeMap::new(),
            help: 0,
            reason: None,
            touch: None,
            shortcut: 0,
            cues: 0,
            scroll: [[0, 100, 0, 0]; 2],
            arrows: 0,
            bars: 0,
        }
    }
}
