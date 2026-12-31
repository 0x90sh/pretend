//! DDE. user32 implements the conversations with messages, the system keeps the list of participants
//! and forwards events to monitors.

use super::callback::{send, Capture, Data, Mail};
use super::msg::{ends_with, How};
use super::*;
use pretend_keep::Keep;

#[derive(Clone, Keep)]
pub struct Party {
    pub handle: u32,
    pub tid: u32,
    window: u32,
    own: u64,
    wants: u32,
}

const WATCHED: u32 = 0xff00_0000;
const EVENT: u32 = 0x41;
const PARTY: u8 = 9;

impl Windows {
    fn dde_watched(&self) -> u32 {
        self.win.dde.iter().fold(0, |b, p| b | p.wants) & WATCHED
    }

    pub fn dde_event(&mut self, m: &mut Machine, own: u64, packet: &[u8]) -> Result<(), Out> {
        let mut c = Capture::new();
        c.b = c.b.u64(own).u64(0);
        let b = c.close(vec![(0x30, packet.to_vec())]);
        self.enter_user(m, EVENT, &b)
    }

    fn dde_changed(&mut self, m: &mut Machine, before: u32) {
        let now = self.dde_watched();
        if before == now {
            return;
        }
        let packet: Arc<[u8]> = Bytes::new().u32(0).u16(1).u16(4).u32(now).0.into();
        let me = m.tid();
        let others: Vec<Party> = self.win.dde.iter().filter(|p| p.tid != me).cloned().collect();
        for p in others {
            self.send_away(
                m,
                p.tid,
                Mail { to: p.window, msg: 0, wparam: p.own, data: Data::Block(packet.clone()) },
                How::No,
            );
        }
    }

    pub fn no_more_dde(&mut self, m: &mut Machine, tid: u32) {
        while let Some(i) = self.win.dde.iter().position(|p| p.tid == tid) {
            self.dde_ends(m, i)
        }
    }

    fn dde_ends(&mut self, m: &mut Machine, i: usize) {
        let before = self.dde_watched();
        let p = self.win().dde.remove(i);
        self.drop_user_handle(m, p.handle);
        self.remove_window(m, p.window);
        self.dde_changed(m, before)
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserDdeInitialize", |w, m, a| {
        let (tid, pid) = (m.tid(), m.pid());
        w.queue(m);
        let before = w.dde_watched();
        let desk = w.desk_of(m);
        let id = w.win.windows.get(&desk.root).map_or(0, |x| x.desk);
        let class = w.win.classes.iter().find(|c| &*c.1.name == "DDEMLEvent").map_or(0, |c| *c.0);
        let mut x = win::Window::new(class, tid, pid, id);
        x.parent = desk.messages;
        // `DMLERR_SYS_ERROR`
        const FAILED: u64 = 0x400f;
        let Some(window) = w.add_window(m, x) else { return Err(Out::Raw(FAILED)) };
        let Some(handle) = w.new_user_handle(m, PARTY, 0, tid, desk.id) else {
            w.remove_window(m, window);
            return Err(Out::Raw(FAILED));
        };
        w.win().dde.push(Party { handle, tid, window, own: a[4], wants: a[3] as u32 });
        m.cpu.write_u64(a[0], handle as u64)?;
        m.cpu.write_u64(a[1], window as u64)?;
        m.cpu.write_u32(a[2], w.dde_watched())?;
        w.dde_changed(m, before);
        Err(Out::Raw(0))
    }),
    ("UserUpdateInstance", |w, m, a| {
        let before = w.dde_watched();
        let tid = m.tid();
        let Some(p) = w.win().dde.iter_mut().find(|p| p.handle == a[0] as u32 && p.tid == tid) else {
            return Err(Out::Raw(0x400f));
        };
        p.wants = a[2] as u32;
        m.cpu.write_u32(a[1], w.dde_watched())?;
        w.dde_changed(m, before);
        Err(Out::Raw(0))
    }),
    ("UserCsDdeUninitialize", |w, m, a| {
        let tid = m.tid();
        let i = w.win.dde.iter().position(|p| p.handle == a[0] as u32 && p.tid == tid);
        if let Some(i) = i {
            w.dde_ends(m, i)
        }
        Err(Out::Raw(i.is_some() as u64))
    }),
    ("UserEvent", |w, m, a| {
        let kind = m.cpu.read_u32(a[0])?;
        let len = 8 + m.cpu.read_u16(a[0] + 6)? as usize;
        let packet: Arc<[u8]> = m.cpu.read_vec(a[0], len)?.into();
        let mut steps = vec![];
        for p in w.win.dde.clone().into_iter().filter(|p| p.wants & kind & WATCHED != 0) {
            let mail = Mail { to: p.window, msg: 0, wparam: p.own, data: Data::Block(packet.clone()) };
            if p.tid == m.tid() {
                steps.push(send(p.window, 0, p.own, mail.data))
            } else {
                w.send_away(m, p.tid, mail, How::No);
            }
        }
        steps.push(ends_with(0));
        w.run_steps(m, steps)
    }),
    ("UserImpersonateDdeClientWindow", |w, m, a| {
        w.hwnd(m, a[0])?;
        w.hwnd(m, a[1])?;
        Err(Out::Raw(1))
    }),
];
