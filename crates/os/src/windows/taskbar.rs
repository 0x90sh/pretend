//! The taskbar and its notification area. Its owner, explorer.exe, does not run here, so the system
//! answers its messages; programs find the window by name but not by enumeration.

use super::callback::{Data, Mail};
use super::win::{style, Class, Window};
use super::*;

const NAME: &str = "Shell_TrayWnd";
const COPYDATA: u32 = 0x4a;
const BOTTOM: u32 = 3;
const WIDE: i32 = 24;

#[derive(Clone, Keep)]
pub struct Icon {
    window: u32,
    id: u32,
    guid: [u8; 16],
    tip: Arc<str>,
}

impl Windows {
    pub fn taskbar(&mut self, m: &mut Machine, name: &str) -> Option<u32> {
        if !name.eq_ignore_ascii_case(NAME)
            || self.desk_of(m).id != self.win.desks.get(&self.gui.input).map_or(0, |d| d.id)
        {
            return None;
        }
        let explorer = self.around.number(info::EXPLORER);
        if let Some(x) = self.win.windows.values().find(|x| x.pid == explorer) {
            return Some(x.hwnd);
        }
        let c = Class {
            atom: 0xc0a4,
            name: NAME.into(),
            full: NAME.into(),
            pid: explorer,
            global: false,
            style: 8,
            fnid: 0,
            proc: 0,
            ansi: false,
            extra: vec![],
            window_extra: 8,
            module: 0,
            icon: 0,
            small_icon: 0,
            cursor: 0x1_0003,
            brush: 2,
            menu: [0; 3],
            at: 0,
            dc: 0,
            used: 0,
            flags: 0,
        };
        let class = self.add_class(m, c)?;
        let mut x = Window::new(class, explorer + 8, explorer, self.gui.input);
        x.style = style::POPUP | style::VISIBLE | 0x600_0000;
        x.ex = style::EX_TOPMOST | 0x80;
        x.rect = [0, setting::WORK[3], user::WIDTH, user::HEIGHT];
        x.client = x.rect;
        self.add_window(m, x)
    }

    pub fn taskbar_hears(&mut self, m: &mut Machine, mail: &Mail) -> u64 {
        match &mail.data {
            Data::Copy(kind, b) if mail.msg == COPYDATA => match kind {
                1 => self.tray_icon(m, b) as u64,
                3 => self.icon_place(b),
                0 => self.bar(m, b) as u64,
                _ => 0,
            },
            _ => 0,
        }
    }

    fn tray_icon(&mut self, m: &mut Machine, b: &[u8]) -> bool {
        let u32_at = |i: usize| b.get(i..i + 4).map_or(0, |x| u32::from_le_bytes(x.try_into().unwrap()));
        let text = |i: usize, n: usize| {
            let t: Vec<u16> = b
                .get(i..i + n * 2)
                .unwrap_or(&[])
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|c| *c != 0)
                .collect();
            String::from_utf16_lossy(&t)
        };
        // signature, command, then NOTIFYICONDATAW with 32-bit handles
        if b.len() < 0x3b8 || u32_at(0) != 0x3475_3423 {
            return false;
        }
        let (what, window, id, has) = (u32_at(4), u32_at(0xc), u32_at(0x10), u32_at(0x14));
        const TIP: u32 = 4;
        const NOTE: u32 = 0x10;
        const GUID: u32 = 0x20;
        let guid: [u8; 16] =
            if has & GUID != 0 { b[0x3b0 - 0..0x3c0.min(b.len())].try_into().unwrap_or([0; 16]) } else { [0; 16] };
        let icons = &self.win.tray;
        let at =
            icons.iter().position(|i| if has & GUID != 0 { i.guid == guid } else { (i.window, i.id) == (window, id) });
        let (tip, title, note) = (text(0x20, 128), text(0x32c, 64), text(0x128, 256));
        let done = match (what, at) {
            (0, None) if self.win.windows.contains_key(&window) && icons.len() < 256 => {
                let tip = if has & TIP != 0 { tip.as_str() } else { "" };
                m.event(What::Process { text: format!("adds a notification area icon: {tip:?}").into() });
                self.win().tray.push(Icon { window, id, guid, tip: tip.into() });
                true
            }
            (1, Some(i)) => {
                if has & TIP != 0 && *self.win.tray[i].tip != *tip {
                    m.event(What::Process { text: format!("the notification area icon shows {tip:?}").into() });
                    self.win().tray[i].tip = tip.into()
                }
                true
            }
            (2, Some(i)) => {
                self.win().tray.remove(i);
                true
            }
            (3 | 4, Some(_)) => true,
            _ => false,
        };
        if done && what < 2 && has & NOTE != 0 && !note.is_empty() {
            m.event(What::Process { text: format!("shows a notification: {title:?}, {note:?}").into() })
        }
        done
    }

    fn icon_place(&self, b: &[u8]) -> u64 {
        let u32_at = |i: usize| b.get(i..i + 4).map_or(0, |x| u32::from_le_bytes(x.try_into().unwrap()));
        let guid = b.get(0x18..0x28).unwrap_or(&[]);
        let fits = |i: &Icon| {
            if guid.iter().any(|b| *b != 0) {
                i.guid == *guid
            } else {
                (i.window, i.id) == (u32_at(0x10), u32_at(0x14))
            }
        };
        let Some(n) = self.win.tray.iter().position(fits) else { return 0 };
        match u32_at(4) {
            1 => (user::WIDTH - 180 - WIDE * (n as i32 + 1)) as u64 | (setting::WORK[3] as u64) << 16,
            _ => WIDE as u64 | (user::TASKBAR as u64) << 16,
        }
    }

    fn bar(&mut self, m: &mut Machine, b: &[u8]) -> bool {
        let u32_at = |i: usize| b.get(i..i + 4).map_or(0, |x| u32::from_le_bytes(x.try_into().unwrap()));
        let (window, edge, what) = (u32_at(4), u32_at(0xc), u32_at(0x28));
        let known = self.win.bars.contains(&window);
        let [left, top, right, bottom] = [0x10, 0x14, 0x18, 0x1c].map(|i| u32_at(i) as i32);
        const TASKBAR: [i32; 4] = [0, setting::WORK[3], user::WIDTH, user::HEIGHT];
        match what {
            0 if known || !self.win.windows.contains_key(&window) => false,
            0 => {
                self.win().bars.push(window);
                true
            }
            1 => {
                self.win().bars.retain(|x| *x != window);
                true
            }
            2 | 3 if known => {
                let up = if edge == BOTTOM { (bottom - TASKBAR[1]).max(0) } else { 0 };
                self.bar_back(m, b, edge, [left, top - up, right, bottom.min(TASKBAR[1])]);
                if what == 3 {
                    self.partial(
                        m,
                        "a program's bar at the edge of the screen does not reserve space from other windows",
                    )
                }
                true
            }
            5 => {
                self.bar_back(m, b, BOTTOM, TASKBAR);
                true
            }
            6 | 9 => true,
            10 | 11 => {
                self.partial(m, "the taskbar does not hide automatically");
                false
            }
            _ => false,
        }
    }

    fn bar_back(&mut self, m: &mut Machine, b: &[u8], edge: u32, place: [i32; 4]) {
        let all: Vec<u32> = self.proc(m).handles.values().map(|h| h.obj).collect();
        for id in all {
            let Some(Ob::Section(s)) = self.objs.get(id).map(|o| &o.kind) else { continue };
            let (object, plain) = (s.object, s.node.is_none() && s.image.is_none() && s.size <= 0x1000);
            let mut there = [0; 0x28];
            if plain {
                m.cpu.mem.object_read(object, 0x10, &mut there)
            }
            if plain && b.starts_with(&there) {
                let back = place.iter().fold(Bytes::new().u32(edge), |o, v| o.u32(*v as u32));
                m.cpu.object_write(object, 0x1c, &back.0);
                return;
            }
        }
    }
}
