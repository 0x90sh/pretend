//! Pseudo terminals. The master plays screen and keyboard, the slave looks like a terminal to
//! programs; in between are line editing, echo and keyboard signals.

use super::err::*;
use super::facts::Fact;
use super::io::{Got, O_NONBLOCK};
use super::order::{Order, Words};
use super::poll::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI, POLLRDNORM, POLLWRNORM};
use super::signal::{bit, Info, SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU, SIGWINCH};
use super::{io, on, Abi, Call, Linux, Open, Out, Src, KERNEL};
use crate::machine::{Machine, Place};
use crate::vfs::{Id, Kind, Node};
use crate::world::Pipe;
use pretend_core::arch::Arch;
use pretend_keep::Keep;
use std::collections::VecDeque;
use std::sync::Arc;

pub const PTMX: u64 = 0x502;
const ROOM: usize = 22_048;
const LINE: usize = 4095;
const MOST: u32 = 1024;
pub const FULL: u32 = 1 << 20;
const TENTH: u64 = 100_000_000;

const I: usize = 0;
const O: usize = 1;
const C: usize = 2;
const L: usize = 3;

const ISTRIP: u32 = 0o40;
const INLCR: u32 = 0o100;
const IGNCR: u32 = 0o200;
const ICRNL: u32 = 0o400;
const IUCLC: u32 = 0o1000;
const IXON: u32 = 0o2000;
const IXANY: u32 = 0o4000;
const IUTF8: u32 = 0o40000;

const OPOST: u32 = 1;
const OLCUC: u32 = 2;
const ONLCR: u32 = 4;
const OCRNL: u32 = 0o10;
const ONOCR: u32 = 0o20;
const ONLRET: u32 = 0o40;
const TABS: u32 = 0o14000;

const ISIG: u32 = 1;
const ICANON: u32 = 2;
const ECHO: u32 = 0o10;
const ECHOE: u32 = 0o20;
const ECHOK: u32 = 0o40;
const ECHONL: u32 = 0o100;
const NOFLSH: u32 = 0o200;
const TOSTOP: u32 = 0o400;
const ECHOCTL: u32 = 0o1000;
const ECHOKE: u32 = 0o4000;
const IEXTEN: u32 = 0o100000;

const SPEED: u32 = 0o10017;

const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VTIME: usize = 5;
const VMIN: usize = 6;
const VSTART: usize = 8;
const VSTOP: usize = 9;
const VSUSP: usize = 10;
const VEOL: usize = 11;
const VREPRINT: usize = 12;
const VWERASE: usize = 14;
const VLNEXT: usize = 15;
const VEOL2: usize = 16;

mod news {
    pub const FLUSHED_IN: u8 = 1;
    pub const FLUSHED_OUT: u8 = 2;
    pub const STOP: u8 = 4;
    pub const START: u8 = 8;
    pub const NO_KEYS: u8 = 16;
    pub const KEYS: u8 = 32;
}

#[derive(Clone, Keep)]
pub struct Pty {
    node: Id,
    keys: u32,
    screen: u32,
    mode: [u32; 4],
    kind: u8,
    cc: [u8; 19],
    size: [u8; 8],
    line: Vec<u8>,
    ends: VecDeque<(u64, bool)>,
    quoted: bool,
    column: usize,
    held: bool,
    locked: bool,
    alone: bool,
    slaves: u32,
    dead: bool,
    pub session: u32,
    pub group: u32,
    packets: Option<u8>,
    last: u64,
    turns: [u64; 2],
}

pub type Runs = Vec<(usize, usize, Place)>;

impl Pty {
    pub fn of(d: u64) -> Option<u32> {
        (d >> 8 & 0xfff == 136 && d >> 32 == 0).then_some((d & 0xff | d >> 12 & 0xfff00) as u32)
    }

    fn has(&self, word: usize, flag: u32) -> bool {
        self.mode[word] & flag != 0
    }

    fn is(&self, key: u8, what: usize) -> bool {
        key != 0 && self.cc[what] == key
    }

    fn draw(&mut self, b: u8, v: &mut Vec<u8>) {
        if !self.has(O, OPOST) {
            v.push(b);
            return;
        }
        let b = match b {
            b'\n' => {
                if self.has(O, ONLCR) {
                    v.push(b'\r')
                }
                if self.has(O, ONLCR | ONLRET) {
                    self.column = 0
                }
                b
            }
            b'\r' if self.has(O, ONOCR) && self.column == 0 => return,
            b'\r' => {
                self.column = 0;
                if self.has(O, OCRNL) {
                    b'\n'
                } else {
                    b
                }
            }
            b'\t' => {
                let n = 8 - self.column % 8;
                self.column += n;
                if self.mode[O] & TABS == TABS {
                    v.extend(std::iter::repeat_n(b' ', n));
                    return;
                }
                b
            }
            8 => {
                self.column = self.column.saturating_sub(1);
                b
            }
            _ => {
                let b = if self.has(O, OLCUC) { b.to_ascii_uppercase() } else { b };
                if !b.is_ascii_control() && !(self.has(I, IUTF8) && b & 0xc0 == 0x80) {
                    self.column += 1
                }
                b
            }
        };
        v.push(b)
    }

    fn hidden(&self, b: u8) -> bool {
        self.has(L, ECHOCTL) && b.is_ascii_control() && b != b'\t'
    }

    fn echo(&mut self, b: u8, v: &mut Vec<u8>) {
        if self.hidden(b) {
            v.extend([b'^', b ^ 0x40]);
            self.column += 2
        } else {
            self.draw(b, v)
        }
    }

    fn erase(&mut self, show: bool, v: &mut Vec<u8>) {
        let Some(mut b) = self.line.pop() else { return };
        while self.has(I, IUTF8) && b & 0xc0 == 0x80 {
            match self.line.pop() {
                Some(c) => b = c,
                None => break,
            }
        }
        if !show {
            return;
        }
        let wide = |p: &Pty, b: u8| match b {
            _ if p.hidden(b) => 2,
            _ if b.is_ascii_control() || p.has(I, IUTF8) && b & 0xc0 == 0x80 => 0,
            _ => 1,
        };
        if b == b'\t' {
            let start = self.line.iter().rposition(|b| *b == b'\t').map_or(0, |i| i + 1);
            let before: usize = self.line[start..].iter().map(|b| wide(self, *b)).sum();
            let n = 8 - before % 8;
            v.extend(std::iter::repeat_n(8, n));
            self.column = self.column.saturating_sub(n);
            return;
        }
        for _ in 0..wide(self, b) {
            v.extend(b"\x08 \x08");
            self.column = self.column.saturating_sub(1)
        }
    }

    fn enter(&mut self, keys: &mut Pipe, by_end: bool) {
        keys.push(&std::mem::take(&mut self.line));
        self.ends.push_back((keys.total, by_end));
    }

    fn key(&mut self, mut b: u8, keys: &mut Pipe, v: &mut Vec<u8>) -> Option<u32> {
        if self.has(I, ISTRIP) {
            b &= 0x7f
        }
        if self.has(I, IUCLC) && self.has(L, IEXTEN) {
            b = b.to_ascii_lowercase()
        }
        let echo = self.has(L, ECHO);
        if !std::mem::take(&mut self.quoted) {
            if self.has(I, IXON) {
                if self.is(b, VSTART) || self.is(b, VSTOP) {
                    self.hold(self.is(b, VSTOP) && !self.is(b, VSTART));
                    return None;
                }
                if self.held && self.has(I, IXANY) {
                    self.hold(false)
                }
            }
            if self.has(L, ISIG) {
                let sig = [(VINTR, SIGINT), (VQUIT, SIGQUIT), (VSUSP, SIGTSTP)].into_iter().find(|s| self.is(b, s.0));
                if let Some((_, sig)) = sig {
                    if !self.has(L, NOFLSH) {
                        self.forget_keys(keys);
                        v.clear();
                    }
                    if self.has(I, IXON) {
                        self.hold(false)
                    }
                    if echo {
                        self.echo(b, v)
                    }
                    return Some(sig);
                }
            }
            match b {
                b'\r' if self.has(I, IGNCR) => return None,
                b'\r' if self.has(I, ICRNL) => b = b'\n',
                b'\n' if self.has(I, INLCR) => b = b'\r',
                _ => {}
            }
            if self.has(L, ICANON) && self.edit(b, keys, v) {
                return None;
            }
        }
        if echo {
            if b == b'\n' {
                self.draw(b, v)
            } else {
                self.echo(b, v)
            }
        }
        if !self.has(L, ICANON) {
            keys.push(&[b])
        } else if self.line.len() < LINE {
            self.line.push(b)
        }
        None
    }

    fn edit(&mut self, b: u8, keys: &mut Pipe, v: &mut Vec<u8>) -> bool {
        let (echo, more) = (self.has(L, ECHO), self.has(L, IEXTEN));
        if self.is(b, VERASE) || self.is(b, VWERASE) && more {
            let show = echo && self.has(L, ECHOE);
            if echo && !show && !self.line.is_empty() {
                self.echo(b, v)
            }
            if self.is(b, VERASE) {
                self.erase(show, v)
            } else {
                let word = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
                while !self.line.is_empty() && !word(self.line.last()) {
                    self.erase(show, v)
                }
                while word(self.line.last()) {
                    self.erase(show, v)
                }
            }
        } else if self.is(b, VKILL) {
            let show = echo && self.has(L, ECHOE) && self.has(L, ECHOK) && self.has(L, ECHOKE);
            while !self.line.is_empty() {
                self.erase(show, v)
            }
            if echo && !show {
                self.echo(b, v);
                if self.has(L, ECHOK) {
                    self.draw(b'\n', v)
                }
            }
        } else if self.is(b, VLNEXT) && more {
            self.quoted = true;
            if echo && self.has(L, ECHOCTL) {
                v.extend(b"^\x08")
            }
        } else if self.is(b, VREPRINT) && more && echo {
            self.echo(b, v);
            self.draw(b'\n', v);
            for b in self.line.clone() {
                self.echo(b, v)
            }
        } else if self.is(b, VEOF) {
            self.enter(keys, true)
        } else if b == b'\n' || self.is(b, VEOL) || self.is(b, VEOL2) && more {
            if b == b'\n' && (echo || self.has(L, ECHONL)) {
                self.draw(b, v)
            } else if b != b'\n' && echo {
                self.echo(b, v)
            }
            self.line.push(b);
            self.enter(keys, false)
        } else {
            return false;
        }
        true
    }

    fn hold(&mut self, held: bool) {
        if self.held != held {
            self.tell(if held { news::STOP } else { news::START });
            self.turns[1] += 1;
            self.held = held
        }
    }

    fn tell(&mut self, what: u8) {
        let against = match what {
            news::STOP => news::START,
            news::START => news::STOP,
            news::KEYS => news::NO_KEYS,
            news::NO_KEYS => news::KEYS,
            _ => 0,
        };
        if let Some(p) = &mut self.packets {
            *p = *p & !against | what
        }
    }

    fn forget_keys(&mut self, keys: &mut Pipe) {
        keys.pull(keys.len());
        self.line.clear();
        self.ends.clear();
        self.tell(news::FLUSHED_IN)
    }

    fn set_mode(&mut self, mode: [u32; 4], keys: &mut Pipe) {
        let old = std::mem::replace(&mut self.mode, mode);
        self.mode[C] = mode[C] & !0o460 | 0o260;
        if (old[L] ^ mode[L]) & ICANON != 0 {
            keys.push(&std::mem::take(&mut self.line));
            self.ends.clear();
            if !keys.is_empty() {
                self.ends.push_back((keys.total, false))
            }
        }
        let xon = |m: &[u32; 4], cc: &[u8; 19]| m[I] & IXON != 0 && cc[VSTART] == 0x11 && cc[VSTOP] == 0x13;
        if xon(&old, &self.cc) != xon(&mode, &self.cc) {
            self.tell(if xon(&mode, &self.cc) { news::KEYS } else { news::NO_KEYS })
        }
        if old[I] & IXON != 0 && mode[I] & IXON == 0 {
            self.hold(false)
        }
        self.turns[0] += 1
    }

    fn wanted(&self) -> usize {
        self.cc[VMIN].max(1) as usize
    }
}

impl Linux {
    fn pty(&self, n: u32) -> &Pty {
        &self.ptys[&n]
    }

    fn pty_mut(&mut self, n: u32) -> &mut Pty {
        Arc::make_mut(&mut self.ptys).get_mut(&n).unwrap()
    }

    fn with<T>(&mut self, m: &mut Machine, n: u32, keys: bool, f: impl FnOnce(&mut Pty, &mut Pipe) -> T) -> T {
        let p = self.pty_mut(n);
        let q = m.sys.world.pipes.get_mut(if keys { p.keys } else { p.screen }).unwrap();
        f(p, q)
    }

    pub(super) fn tty_of(&self, pid: u32) -> Option<u32> {
        let p = self.procs.get(&pid).filter(|p| !p.left_tty)?;
        self.ptys.iter().find(|(_, t)| t.session == p.sid).map(|(n, _)| *n)
    }

    pub(super) fn tty_numbers(&self, pid: u32) -> (u64, i64) {
        self.tty_of(pid).map_or((0, -1), |n| (number(n), self.pty(n).group as i64))
    }

    pub(super) fn open_ptmx(&mut self, m: &mut Machine, node: Id) -> Result<Src, Out> {
        let n = (0..MOST).find(|n| !self.ptys.contains_key(n)).ok_or(Out::Err(ENOSPC))?;
        let uid = self.who(m).uid;
        let files = &mut m.sys.world.files;
        let dir = files.find("/dev/pts").ok_or(Out::Err(ENOENT))?;
        let slave = files.add(
            dir,
            n.to_string().as_bytes(),
            Node { uid, gid: 5, ..Node::new(Kind::Special(number(n)), 0o620) },
        )?;
        let mut stream = || m.sys.world.pipes.add(Pipe { cap: ROOM, readers: 1, writers: 1, ..Default::default() });
        let mut cc = [0; 19];
        cc[..17].copy_from_slice(&[3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22, 0]);
        let t = Pty {
            node: slave,
            keys: stream(),
            screen: stream(),
            mode: [
                ICRNL | IXON,
                OPOST | ONLCR,
                0o277,
                ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
            ],
            kind: 0,
            cc,
            size: [0; 8],
            line: vec![],
            ends: VecDeque::new(),
            quoted: false,
            column: 0,
            held: false,
            locked: true,
            alone: false,
            slaves: 0,
            dead: false,
            session: 0,
            group: 0,
            packets: None,
            last: 0,
            turns: [0; 2],
        };
        Arc::make_mut(&mut self.ptys).insert(n, t);
        Ok(Src::Tty { pty: n, node, master: true })
    }

    pub(super) fn open_own_tty(&mut self, m: &mut Machine, node: Id) -> Result<Src, Out> {
        let n = self.tty_of(m.pid()).ok_or(Out::Err(ENXIO))?;
        self.open_slave(m, n, node, false)
    }

    pub(super) fn open_slave(&mut self, m: &mut Machine, n: u32, node: Id, take: bool) -> Result<Src, Out> {
        let root = self.who(m).uid == 0;
        let t = self.ptys.get(&n).ok_or(Out::Err(EIO))?;
        if t.locked || t.dead {
            return Err(Out::Err(EIO));
        }
        if t.alone && !root {
            return Err(Out::Err(EBUSY));
        }
        let t = self.pty_mut(n);
        t.slaves += 1;
        t.turns[1] += 1;
        if let Some(f) = m.sys.world.files.get_mut(node) {
            f.opens += 1
        }
        if take && self.may_lead(m, n) {
            self.lead(m, n)
        }
        m.yield_now();
        Ok(Src::Tty { pty: n, node, master: false })
    }

    fn may_lead(&mut self, m: &Machine, n: u32) -> bool {
        let p = self.proc(m);
        p.sid == p.pid && self.tty_of(m.pid()).is_none() && self.pty(n).session == 0
    }

    fn lead(&mut self, m: &mut Machine, n: u32) {
        let p = self.proc(m);
        (p.left_tty, p.old_group) = (false, 0);
        let (sid, group) = (p.sid, p.pgid);
        let t = self.pty_mut(n);
        (t.session, t.group) = (sid, group)
    }

    pub(super) fn close_tty(&mut self, m: &mut Machine, n: u32, node: Id, master: bool) {
        let t = self.pty_mut(n);
        t.turns[0] += 1;
        t.turns[1] += 1;
        if master {
            t.dead = true;
            let (own, leader, group) = (t.node, std::mem::take(&mut t.session), std::mem::take(&mut t.group));
            let f = &mut m.sys.world.files;
            if let Some((dir, name)) = f.get(own).map(|f| (f.parent, f.name.clone())) {
                let _ = f.unlink(dir, &name, false);
            }
            if leader != 0 {
                if let Some(p) = self.procs.get_mut(&leader) {
                    p.old_group = group
                }
                self.tty_lost(m, leader, true, false)
            }
        } else {
            t.slaves -= 1;
            if let Some(f) = m.sys.world.files.get_mut(node) {
                f.opens -= 1
            }
            self.forget(m, node)
        }
        let t = self.pty(n);
        if t.dead && t.slaves == 0 {
            m.sys.world.pipes.remove(t.keys);
            m.sys.world.pipes.remove(t.screen);
            Arc::make_mut(&mut self.ptys).remove(&n);
        }
        m.yield_now()
    }

    pub(super) fn leave_tty(&mut self, m: &mut Machine, pid: u32, ends: bool) {
        let p = &self.procs[&pid];
        let (leads, old) = (p.sid == pid, p.old_group);
        if !leads {
            return;
        }
        if let Some(n) = self.tty_of(pid) {
            let t = self.pty_mut(n);
            t.session = 0;
            let group = std::mem::take(&mut t.group);
            self.tty_lost(m, group, !ends, true)
        } else if old != 0 {
            self.tty_lost(m, old, true, true)
        }
    }

    pub(super) fn tty_lost(&mut self, m: &mut Machine, to: u32, go_on: bool, group: bool) {
        for sig in [SIGHUP, SIGCONT].into_iter().take(1 + go_on as usize) {
            if group {
                self.to_group(m, to, sig)
            } else {
                self.send(m, to, None, Info { sig, code: KERNEL, ..Default::default() })
            }
        }
    }

    fn to_group(&mut self, m: &mut Machine, group: u32, sig: u32) {
        if group == 0 {
            return;
        }
        let to: Vec<u32> = self.procs.values().filter(|p| p.pgid == group).map(|p| p.pid).collect();
        for p in to {
            self.send(m, p, None, Info { sig, code: KERNEL, ..Default::default() })
        }
    }

    fn in_front(&mut self, m: &mut Machine, c: &Call, n: u32, sig: u32) -> Result<(), Out> {
        let t = self.pty(n);
        let p = &self.procs[&m.pid()];
        if t.session == 0 || t.session != p.sid || p.left_tty || t.group == 0 || t.group == p.pgid {
            return Ok(());
        }
        let deaf = p.acts[sig as usize].handler == 1 || self.tasks[&m.tid()].mask & bit(sig) != 0;
        if deaf {
            return if sig == SIGTTIN { Err(Out::Err(EIO)) } else { Ok(()) };
        }
        if self.is_orphan(m.pid()) {
            return Err(Out::Err(EIO));
        }
        let group = p.pgid;
        self.to_group(m, group, sig);
        Err(c.wait(None, "access to the terminal", &[on::CHANGE, self.changes.wrapping_sub(1)])?)
    }

    pub(super) fn tty_fetch(&mut self, m: &mut Machine, c: &Call, id: u32, o: &Open, n: usize) -> Result<Got, Out> {
        let Src::Tty { pty, master, .. } = o.src else { return Err(Out::Err(EBADF)) };
        let block = o.flags & O_NONBLOCK == 0;
        let after = io::After::Tty(pty, master);
        let nothing = Got { data: vec![], place: Place::Time, after: io::After::Nothing };
        if master {
            let t = self.pty(pty);
            let q = m.sys.world.pipes.get(t.screen).unwrap();
            let packets = t.packets;
            if let Some(b) = packets.filter(|b| *b != 0 && n > 0) {
                self.pty_mut(pty).packets = Some(0);
                return Ok(Got { data: vec![b], ..nothing });
            }
            if q.is_empty() && n > 0 {
                return Err(match () {
                    _ if t.slaves == 0 && t.turns[1] > 0 => Out::Err(EIO),
                    _ if !block => Out::Err(EAGAIN),
                    _ => self.wait_file(m, c, id, POLLIN, None, 0, format!("output on the terminal /dev/pts/{pty}"))?,
                });
            }
            if packets.is_some() && n > 0 {
                let mut data = vec![0];
                data.extend(q.peek((n - 1).min(LINE)));
                return Ok(Got { data, place: Place::Time, after });
            }
            return Ok(Got { data: q.peek(n.min(LINE)), place: Place::Stream(t.screen, q.pos()), after });
        }
        if self.pty(pty).dead {
            return if c.old.is_some() { Err(Out::Err(EIO)) } else { Ok(nothing) };
        }
        self.in_front(m, c, pty, SIGTTIN)?;
        if n == 0 {
            return Ok(nothing);
        }
        let t = self.pty(pty);
        let q = m.sys.world.pipes.get(t.keys).unwrap();
        let give = |k: usize| Ok(Got { data: q.peek(k), place: Place::Stream(t.keys, q.pos()), after });
        let what = |s: &str| format!("{s} from the terminal /dev/pts/{pty}");
        if t.has(L, ICANON) {
            return match t.ends.front() {
                Some((end, _)) => give(n.min((end - q.pos()) as usize)),
                None if !block => Err(Out::Err(EAGAIN)),
                None => Err(self.wait_file(m, c, id, FULL, None, 0, what("a line"))?),
            };
        }
        let (have, min, time) = (q.len(), (t.cc[VMIN] as usize).min(n), t.cc[VTIME] as u64 * TENTH);
        let now = m.now();
        let until = match (min, have) {
            (0, 0) if time == 0 => return give(0),
            (0, 0) => c.limit(Some(now + time)),
            (0, _) => return give(n),
            _ if have >= min => return give(n),
            (_, 0) => None,
            _ if time == 0 => None,
            _ => Some(t.last + time),
        };
        if until.is_some_and(|u| now >= u) || !block && have > 0 {
            return give(n);
        }
        if !block {
            return Err(Out::Err(EAGAIN));
        }
        let look = if min < t.wanted() && min > 1 && until.is_none() { Some(now + 1_000_000) } else { until };
        let events = if min < 2 || have == 0 && time > 0 { POLLRDNORM } else { FULL };
        Err(self.wait_file(m, c, id, events, look, 0, what("keys"))?)
    }

    pub(super) fn tty_used(&mut self, m: &mut Machine, n: u32, master: bool, k: usize) {
        if master {
            let k = k.saturating_sub(self.pty(n).packets.is_some() as usize);
            self.with(m, n, false, |_, q| q.pull(k));
        } else {
            self.with(m, n, true, |t, q| {
                q.pull(k);
                if t.has(L, ICANON) && t.ends.front().is_some_and(|e| e.0 <= q.pos()) {
                    t.ends.pop_front();
                }
            })
        }
        m.yield_now()
    }

    pub(super) fn tty_give(
        &mut self,
        m: &mut Machine,
        c: &Call,
        id: u32,
        o: &Open,
        data: &[u8],
    ) -> Result<(usize, Runs), Out> {
        let Src::Tty { pty, master, .. } = o.src else { return Err(Out::Err(EBADF)) };
        let t = self.pty(pty);
        if t.dead {
            return Err(Out::Err(EIO));
        }
        if !master && t.has(L, TOSTOP) {
            self.in_front(m, c, pty, SIGTTOU)?
        }
        let (k, runs) = if master { self.type_in(m, pty, data) } else { self.print(m, pty, data) };
        if k == 0 && !data.is_empty() {
            return Err(if o.flags & O_NONBLOCK != 0 {
                Out::Err(EAGAIN)
            } else {
                self.wait_file(m, c, id, POLLOUT, None, 0, format!("room in the terminal /dev/pts/{pty}"))?
            });
        }
        m.yield_now();
        Ok((k, runs))
    }

    fn print(&mut self, m: &mut Machine, n: u32, data: &[u8]) -> (usize, Runs) {
        self.with(m, n, false, |t, q| {
            let (mut v, mut runs, room) = (vec![], Runs::new(), q.room());
            let mut taken = 0;
            for b in data {
                if t.held || v.len() + if *b == b'\t' { 8 } else { 2 } > room {
                    break;
                }
                let from = v.len();
                t.draw(*b, &mut v);
                if v.len() > from {
                    run(&mut runs, taken, t.screen, q.total + v.len() as u64 - 1)
                }
                taken += 1
            }
            q.full |= taken < data.len();
            q.push(&v);
            t.turns[1] += 1;
            (taken, runs)
        })
    }

    fn type_in(&mut self, m: &mut Machine, n: u32, data: &[u8]) -> (usize, Runs) {
        let now = m.now();
        let (mut v, mut runs, mut signals, mut taken) = (vec![], Runs::new(), vec![], 0);
        let mut flushed = false;
        self.with(m, n, true, |t, q| {
            t.last = now;
            t.turns[0] += 1;
            for b in data {
                if q.room() == 0 {
                    q.full = true;
                    break;
                }
                let at = q.total + t.line.len() as u64;
                if let Some(s) = t.key(*b, q, &mut v) {
                    flushed |= !t.has(L, NOFLSH);
                    signals.push(s)
                }
                if q.total + t.line.len() as u64 > at {
                    run(&mut runs, taken, t.keys, at)
                }
                taken += 1
            }
        });
        self.with(m, n, false, |t, q| {
            if flushed {
                q.cut(LINE);
                t.tell(news::FLUSHED_OUT)
            }
            v.truncate(q.room() + LINE);
            q.push(&v);
            t.turns[1] += 1
        });
        let group = self.pty(n).group;
        for s in signals {
            self.to_group(m, group, s)
        }
        (taken, runs)
    }

    pub(super) fn tty_events(&self, m: &Machine, n: u32, master: bool) -> u32 {
        const IN: u32 = POLLIN | POLLRDNORM;
        const OUT: u32 = POLLOUT | POLLWRNORM;
        let t = self.pty(n);
        let (Some(keys), Some(screen)) = (m.sys.world.pipes.get(t.keys), m.sys.world.pipes.get(t.screen)) else {
            return POLLHUP;
        };
        let when = |b: bool, v: u32| if b { v } else { 0 };
        if master {
            let news = t.packets.is_some_and(|p| p != 0);
            return when(!screen.is_empty() || news, IN)
                | when(news, POLLPRI)
                | when(keys.room() > 0, OUT)
                | when(t.slaves == 0 && t.turns[1] > 0, POLLHUP);
        }
        if t.dead {
            return IN | OUT | POLLERR | POLLHUP | FULL;
        }
        let out = when(!t.held && screen.room() > 8, OUT);
        if t.has(L, ICANON) {
            return when(!t.ends.is_empty(), IN | FULL) | out;
        }
        let have = keys.len();
        let first = if t.cc[VTIME] == 0 { t.wanted() } else { 1 };
        when(have >= first, POLLIN) | when(have > 0, POLLRDNORM) | when(have >= t.wanted(), FULL) | out
    }

    pub(super) fn tty_pulse(&self, m: &Machine, n: u32, master: bool) -> [u64; 2] {
        let t = self.pty(n);
        let freed = m.sys.world.pipes.get(if master { t.keys } else { t.screen }).map_or(1, |p| p.freed);
        [t.turns[master as usize], freed]
    }

    pub(super) fn tty_ioctl(&mut self, m: &mut Machine, c: &Call, o: &Open) -> Result<Option<Out>, Out> {
        let Src::Tty { pty: n, master, .. } = o.src else { return Ok(None) };
        let (cmd, arg) = (c.a[1] as u32, c.a[2]);
        if matches!(cmd, 0x5421 | 0x5450 | 0x5451) {
            return Ok(None);
        }
        if self.pty(n).dead && !master {
            return Err(Out::Err(if cmd == 0x5410 { ENOTTY } else { EIO }));
        }
        if !master && matches!(cmd, 0x5402..=0x5404 | 0x5406..=0x540b | 0x5410 | 0x5425 | 0x402c_542b..=0x402c_542d) {
            self.in_front(m, c, n, SIGTTOU)?
        }
        let mine = master || self.tty_of(m.pid()) == Some(n);
        let (o, abi) = (Order::here(m), c.abi(m));
        let t = self.pty(n);
        match cmd {
            0x5401 | 0x802c_542a => m.cpu.write(arg, &t.record(abi, cmd != 0x5401))?,
            0x5402..=0x5404 | 0x402c_542b..=0x402c_542d => {
                let p = places(abi, false);
                let b = m.cpu.read_vec(arg, p.all)?;
                let new = flags(abi, std::array::from_fn(|i| o.u32(&b[i * 4..])), false);
                let cc = keys_in(abi, &t.cc, &b[p.cc..][..p.many]);
                self.with(m, n, true, |t, q| {
                    if matches!(cmd, 0x5404 | 0x402c_542d) {
                        t.forget_keys(q)
                    }
                    t.kind = b[p.kind];
                    t.cc = cc;
                    t.set_mode(new, q)
                });
                m.yield_now()
            }
            // `TCGETA`
            0x5405 => {
                let mut b: Vec<u8> = flags(abi, t.mode, true).iter().flat_map(|w| o.of(*w as u16)).collect();
                b.push(t.kind);
                b.extend(t.keys_out(abi, short_keys(abi)));
                b.resize(b.len().next_multiple_of(2), 0);
                m.cpu.write(arg, &b)?
            }
            0x5406..=0x5408 => {
                let b = m.cpu.read_vec(arg, 9 + short_keys(abi))?;
                let old = flags(abi, t.mode, true);
                let new = flags(abi, std::array::from_fn(|i| old[i] & 0xffff_0000 | o.u16(&b[i * 2..]) as u32), false);
                let cc = keys_in(abi, &t.cc, &b[9..]);
                self.with(m, n, true, |t, q| {
                    if cmd == 0x5408 {
                        t.forget_keys(q)
                    }
                    t.cc = cc;
                    t.set_mode(new, q)
                });
                m.yield_now()
            }
            // `TCSBRK`, `TCSBRKP`, `TIOCSBRK`, `TIOCCBRK`
            0x5409 | 0x5425 | 0x5427 | 0x5428 => {}
            0x540a => match arg as u32 {
                0 | 1 => {
                    self.pty_mut(n).hold(arg as u32 == 0);
                    m.yield_now()
                }
                2 | 3 => {
                    let b = t.cc[if arg as u32 == 2 { VSTOP } else { VSTART }];
                    if b != 0 {
                        let to = if master { t.keys } else { t.screen };
                        m.sys.world.pipes.get_mut(to).unwrap().push(&[b]);
                        self.pty_mut(n).turns[!master as usize] += 1;
                        m.yield_now()
                    }
                }
                _ => return Err(Out::Err(EINVAL)),
            },
            0x540b => {
                let which = arg as u32;
                if which > 2 {
                    return Err(Out::Err(EINVAL));
                }
                let (keys, screen) = if master { (which != 0, which != 1) } else { (which != 1, which != 0) };
                if keys {
                    self.with(m, n, true, |t, q| t.forget_keys(q))
                }
                if screen {
                    self.with(m, n, false, |t, q| {
                        q.pull(q.len());
                        t.tell(news::FLUSHED_OUT)
                    })
                }
                m.yield_now()
            }
            0x540c | 0x540d => self.pty_mut(n).alone = cmd == 0x540c,
            0x540e => {
                let p = &self.procs[&m.pid()];
                if p.sid != p.pid || t.session != p.sid && !self.may_lead(m, n) {
                    return Err(Out::Err(EPERM));
                }
                if self.pty(n).session == 0 {
                    self.lead(m, n)
                }
            }
            0x540f | 0x5429 if !mine || t.session == 0 && cmd == 0x5429 => return Err(Out::Err(ENOTTY)),
            0x540f => m.cpu.set_u32(arg, t.group)?,
            0x5429 => m.cpu.set_u32(arg, t.session)?,
            0x5410 => {
                let sid = self.procs[&m.pid()].sid;
                if self.tty_of(m.pid()) != Some(n) || t.session != sid {
                    return Err(Out::Err(ENOTTY));
                }
                let g = m.cpu.get_u32(arg)?;
                if (g as i32) < 0 {
                    return Err(Out::Err(EINVAL));
                }
                match self.procs.values().find(|p| p.pgid == g) {
                    Some(p) if p.sid == sid => self.pty_mut(n).group = g,
                    None if self.pfs.ghost(g).is_none() => return Err(Out::Err(ESRCH)),
                    _ => return Err(Out::Err(EPERM)),
                }
            }
            0x5411 => m.cpu.set_u32(arg, 0)?,
            0x5412 => return Err(Out::Err(EIO)),
            0x5413 => m.cpu.write(arg, &t.size)?,
            0x5414 => {
                let b = m.cpu.read_vec(arg, 8)?;
                let group = t.group;
                if b != t.size {
                    self.pty_mut(n).size.copy_from_slice(&b);
                    self.to_group(m, group, SIGWINCH)
                }
            }
            0x541b => {
                let q = m.sys.world.pipes.get(if master { t.screen } else { t.keys }).unwrap();
                let k = q.len() as u32;
                m.cpu.set_u32(arg, k)?
            }
            0x5419 | 0x5424 => m.cpu.set_u32(arg, 0)?,
            0x5423 => {
                if m.cpu.get_u32(arg)? != 0 {
                    return Err(Out::Err(EINVAL));
                }
            }
            0x541d | 0x5437 => return Err(Out::Err(EPERM)),
            0x5422 => {
                if self.tty_of(m.pid()) != Some(n) {
                    return Err(Out::Err(ENOTTY));
                }
                let pid = m.pid();
                self.leave_tty(m, pid, false);
                self.proc(m).left_tty = true
            }
            0x8004_5432 => {
                m.cpu.set_u32(arg, if master { 128 << 8 | n & 0xff | (n & !0xff) << 12 } else { number(n) as u32 })?
            }
            // `TIOCPKT`
            0x5420 if master => {
                let on = m.cpu.get_u32(arg)? != 0;
                let t = self.pty_mut(n);
                t.packets = on.then_some(t.packets.unwrap_or(0))
            }
            0x8004_5438 if master => m.cpu.set_u32(arg, t.packets.is_some() as u32)?,
            0x8004_5430 if master => m.cpu.set_u32(arg, n)?,
            0x4004_5431 if master => {
                let on = m.cpu.get_u32(arg)? != 0;
                self.pty_mut(n).locked = on
            }
            0x8004_5439 if master => m.cpu.set_u32(arg, t.locked as u32)?,
            0x4004_5436 if master => {
                let sig = abi.sig_in(arg as u32);
                if !matches!(sig, SIGINT | SIGQUIT | SIGTSTP) {
                    return Err(Out::Err(EINVAL));
                }
                let group = t.group;
                self.to_group(m, group, sig)
            }
            0x5441 if master => {
                let flags = abi.open_in(arg) as u32;
                let node = t.node;
                let src = self.open_slave(m, n, node, flags & 0x100 == 0)?;
                return Ok(Some(Out::Ret(self.fd_for(
                    m,
                    src,
                    flags & (3 | O_NONBLOCK),
                    flags & io::O_CLOEXEC != 0,
                    &format!("/dev/pts/{n}"),
                )? as u64)));
            }
            _ => return Err(Out::Err(ENOTTY)),
        }
        Ok(Some(Out::Ret(0)))
    }
}

impl Pty {
    fn record(&self, abi: &Abi, long: bool) -> Vec<u8> {
        let (o, p) = (abi.order(), places(abi, long));
        let mut b: Vec<u8> = flags(abi, self.mode, true).iter().flat_map(|w| o.of(*w)).collect();
        b.resize(p.all, 0);
        b[p.kind] = self.kind;
        b[p.cc..][..p.many].copy_from_slice(&self.keys_out(abi, p.many));
        if p.speeds != 0 {
            let speed = match self.mode[C] & SPEED {
                13 => 9600u32,
                14 => 19200,
                15 => 38400,
                0o10001 => 57600,
                0o10002 => 115_200,
                0 => 0,
                n => [50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800]
                    .get(n as usize - 1)
                    .copied()
                    .unwrap_or(38400),
            };
            b[p.speeds..][..8].copy_from_slice(&o.of(speed).repeat(2))
        }
        b
    }

    fn keys_out(&self, abi: &Abi, n: usize) -> Vec<u8> {
        (0..n as u32).map(|i| self.cc.get(abi.facts().from(Fact::Cc, i) as usize).copied().unwrap_or(0)).collect()
    }
}

fn keys_in(abi: &Abi, old: &[u8; 19], new: &[u8]) -> [u8; 19] {
    std::array::from_fn(|i| new.get(abi.facts().to(Fact::Cc, i as u32) as usize).copied().unwrap_or(old[i]))
}

fn short_keys(abi: &Abi) -> usize {
    if abi.arch == Arch::Ppc {
        10
    } else {
        8
    }
}

struct Places {
    kind: usize,
    cc: usize,
    many: usize,
    speeds: usize,
    all: usize,
}

fn places(abi: &Abi, long: bool) -> Places {
    let (kind, cc, many, speeds, all) = match (abi.arch, long) {
        (Arch::Ppc, _) => (35, 16, 19, 36, 44),
        (Arch::Mips, false) => (16, 17, 23, 0, 40),
        (Arch::Mips, true) => (16, 17, 23, 40, 48),
        (_, false) => (16, 17, 19, 0, 36),
        (_, true) => (16, 17, 19, 36, 44),
    };
    Places { kind, cc, many, speeds, all }
}

fn flags(abi: &Abi, v: [u32; 4], out: bool) -> [u32; 4] {
    let f = abi.facts();
    let kinds = [Fact::Iflag, Fact::Oflag, Fact::Cflag, Fact::Lflag];
    if !kinds.iter().any(|k| f.differs(*k)) {
        return v;
    }
    let speed = if out || abi.arch != Arch::Ppc { SPEED } else { 0xff };
    std::array::from_fn(|i| {
        let (n, bits) = if i == C { (v[i] & speed, v[i] & !speed) } else { (0, v[i]) };
        if out {
            f.to(Fact::Speed, n) | f.flags_to(kinds[i], bits)
        } else {
            f.from(Fact::Speed, n) | f.flags_from(kinds[i], bits)
        }
    })
}

fn number(n: u32) -> u64 {
    (136 << 8 | n & 0xff | (n & !0xff) << 12) as u64
}

fn run(v: &mut Runs, i: usize, stream: u32, at: u64) {
    if let Some((from, n, Place::Stream(_, start))) = v.last_mut() {
        if *from + *n == i && *start + *n as u64 == at {
            *n += 1;
            return;
        }
    }
    v.push((i, 1, Place::Stream(stream, at)))
}
