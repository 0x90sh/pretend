//! Legacy LPC ports, which 32-bit programs still use for printing. A door is the port of the server,
//! a line is one end of a connection, and all messages for the server wait in the door.

use super::*;
use port::{Peer, Port};
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("CreatePort", |w, m, a| {
        let (info, message) = (a[2] as u32, a[3] as u32);
        if message > 0xffff || info > message {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let of = [a[0], 0x1f_0001, a[1]];
        w.create(m, &std::array::from_fn(|i| *of.get(i).unwrap_or(&0)), |_| {
            end(End::Door(Door { info, message, ..Default::default() }))
        })
    }),
    ("ListenPort", |w, m, a| {
        let door = w.door_of(m, a[0])?;
        w.door(door)?.notes.retain(|n| n.kind() == KNOCK);
        fetch(w, m, door, 0, a[1], None)
    }),
    ("AcceptConnectPort", accept),
    ("CompleteConnectPort", |w, m, a| {
        let (id, p) = w.port(m, a[0])?;
        if let Peer::Lpc(End::Line(l)) = &p.peer {
            if let Some(k) = w.door(l.door)?.knocks.iter_mut().find(|k| k.step == Step::Taken(id)) {
                k.step = Step::Open(id)
            }
        }
        Ok(st::SUCCESS)
    }),
    ("ReplyPort", |w, m, a| {
        let door = w.door_of(m, a[0])?;
        reply(w, m, door, a[1])
    }),
    ("ReplyWaitReceivePort", |w, m, a| serve(w, m, [a[0], a[1], a[2], a[3], 0])),
    ("ReplyWaitReceivePortEx", |w, m, a| serve(w, m, [a[0], a[1], a[2], a[3], a[4]])),
    ("QueryInformationPort", |w, m, a| {
        w.port(m, a[0])?;
        if a[1] as u32 != 0 {
            return Err(Out::St(st::INVALID_INFO_CLASS));
        }
        give(m, a[2], a[3], a[4], &[])
    }),
    ("RequestPort", |w, m, a| {
        let (id, p) = w.port(m, a[0])?;
        let Peer::Lpc(End::Line(_)) = p.peer else {
            return unknown(format!("a message without a reply to {} is not supported", p.peer.name()));
        };
        w.tell_server(m, id, a[1], DATAGRAM).map(|_| st::SUCCESS)
    }),
];

const ASKS: u16 = 1;
const REPLY: u16 = 2;
const DATAGRAM: u16 = 3;
const CLOSED: u16 = 5;
const KNOCK: u16 = 10;
/// `PORT_MESSAGE`: lengths, type, client ID, message ID, view size.
const HEAD: usize = 0x28;
const MANY: usize = 1 << 12;

#[derive(Clone, Keep)]
pub enum End {
    Door(Door),
    Line(Line),
}

#[derive(Clone, Keep)]
pub struct Line {
    door: u32,
    other: u32,
    server: bool,
    context: u64,
}

#[derive(Clone, Default, Keep)]
pub struct Door {
    info: u32,
    message: u32,
    notes: VecDeque<Note>,
    knocks: Vec<Knock>,
    asked: Vec<Asked>,
}

#[derive(Clone, Keep)]
struct Note {
    words: Vec<u8>,
    context: u64,
}

impl Note {
    fn kind(&self) -> u16 {
        u16::from_le_bytes([self.words[4], self.words[5]])
    }
}

#[derive(Clone, Keep)]
struct Knock {
    message: u32,
    tid: u32,
    pid: u32,
    line: u32,
    info: Vec<u8>,
    shared: Option<(Arc<mm::Sect>, u64, u64)>,
    seen: [u64; 2],
    server: [u64; 2],
    step: Step,
}

#[derive(Clone, PartialEq, Keep)]
enum Step {
    Waits,
    Taken(u32),
    Open(u32),
    Refused,
}

#[derive(Clone, Keep)]
struct Asked {
    message: u32,
    tid: u32,
    line: u32,
    answer: Option<Vec<u8>>,
}

fn end(e: End) -> Ob {
    Ob::Port(Arc::new(Port::new(Peer::Lpc(e), 0)))
}

fn headed(m: &Machine, words: &[u8], kind: u16, message: u32, view: u64) -> Vec<u8> {
    let n = words.len() as u16;
    let head = Bytes::new().u16(n).u16(n + HEAD as u16).u16(kind).u16(0).u64(m.pid() as u64).u64(m.tid() as u64);
    head.u32(message).to(HEAD - 8).u64(view).raw(words).0
}

fn said(m: &mut Machine, at: u64, most: u32) -> Result<Vec<u8>, Out> {
    let (n, all) = (m.cpu.read_u16(at)? as u32, m.cpu.read_u16(at + 2)? as u32);
    if all < n + HEAD as u32 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if all > most {
        return Err(Out::St(st::PORT_MESSAGE_TOO_LONG));
    }
    Ok(m.cpu.read_vec(at + HEAD as u64, n as usize)?)
}

const GONE: Out = Out::St(st::PORT_DISCONNECTED);

impl Windows {
    fn door(&mut self, id: u32) -> Result<&mut Door, Out> {
        match self.objs.get_mut(id).map(|o| &mut o.kind) {
            Some(Ob::Port(p)) => match &mut Arc::make_mut(p).peer {
                Peer::Lpc(End::Door(d)) => Ok(d),
                _ => Err(Out::St(st::INVALID_PARAMETER)),
            },
            _ => Err(GONE),
        }
    }

    fn line(&self, id: u32) -> Option<&Line> {
        match self.ob(id) {
            Some(Ob::Port(p)) => match &p.peer {
                Peer::Lpc(End::Line(l)) => Some(l),
                _ => None,
            },
            _ => None,
        }
    }

    fn door_of(&self, m: &Machine, h: u64) -> Result<u32, Out> {
        let (id, p) = self.port(m, h)?;
        match &p.peer {
            Peer::Lpc(End::Door(_)) => Ok(id),
            Peer::Lpc(End::Line(l)) => Ok(l.door),
            _ => unknown(format!("waiting for messages from {} is not supported", p.peer.name())),
        }
    }

    pub fn lpc_ready(&self, door: u32, tid: u32) -> bool {
        let Some(Ob::Port(p)) = self.ob(door) else { return true };
        let Peer::Lpc(End::Door(d)) = &p.peer else { return true };
        match tid {
            0 => !d.notes.is_empty(),
            _ => {
                d.knocks.iter().any(|k| k.tid == tid && matches!(k.step, Step::Open(_) | Step::Refused))
                    || d.asked.iter().any(|x| x.tid == tid && x.answer.is_some())
            }
        }
    }

    fn tell_server(&mut self, m: &mut Machine, line: u32, at: u64, kind: u16) -> Result<(u32, u32), Out> {
        let Line { door, other, .. } = *self.line(line).ok_or(GONE)?;
        let context = self.line(other).ok_or(GONE)?.context;
        let most = self.door(door)?.message;
        let words = said(m, at, most)?;
        let id = self.new_id();
        self.note(door, Note { words: headed(m, &words, kind, id, 0), context })?;
        Ok((door, id))
    }

    fn note(&mut self, door: u32, n: Note) -> Result<(), Out> {
        let d = self.door(door)?;
        if d.notes.len() >= MANY {
            return Err(Out::St(st::NO_MEMORY));
        }
        d.notes.push_back(n);
        Ok(())
    }

    pub fn lpc_gone(&mut self, m: &mut Machine, id: u32, e: &End) {
        let End::Line(l) = e else { return };
        let context = self.line(l.other).map(|o| o.context);
        let (number, now) = (self.new_id(), filetime(m.unix()));
        let Ok(d) = self.door(l.door) else { return };
        if l.server {
            for x in d.asked.iter_mut().filter(|x| x.line == l.other && x.answer.is_none()) {
                x.answer = Some(vec![])
            }
            return;
        }
        d.knocks.retain(|k| k.line != id);
        d.asked.retain(|x| x.line != id);
        if let Some(context) = context {
            let mut words = headed(m, &now.to_le_bytes(), CLOSED, number, 0);
            words[8..24].fill(0);
            d.notes.push_back(Note { words, context })
        }
    }
}

pub fn connect(w: &mut Windows, m: &mut Machine, a: &A, door: u32, more: [u64; 5]) -> R {
    let [client, server, max, info, info_len] = more;
    let has_info = info != 0 && info_len != 0;
    let tid = m.tid();
    if w.again.is_none() {
        m.cpu.probe_write(a[0], 8)?;
        let n = if has_info { m.cpu.read_u32(info_len)? } else { 0 };
        if n > w.door(door)?.info {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let words = if n > 0 { m.cpu.read_vec(info, n as usize)? } else { vec![] };
        let shared = if client != 0 { Some(share(w, m, client)?) } else { None };
        let size = shared.as_ref().map_or(0, |s| s.2);
        let message = w.new_id();
        w.note(door, Note { words: headed(m, &words, KNOCK, message, size), context: 0 })?;
        let line = w.new_obj(end(End::Line(Line { door, other: 0, server: false, context: 0 })));
        w.hold(line);
        let knock = Knock {
            message,
            tid,
            pid: m.pid(),
            line,
            info: words,
            shared,
            seen: [0; 2],
            server: [0; 2],
            step: Step::Waits,
        };
        w.door(door)?.knocks.push(knock)
    }
    let d = w.door(door)?;
    let i = d.knocks.iter().position(|k| k.tid == tid).ok_or(GONE)?;
    if matches!(d.knocks[i].step, Step::Waits | Step::Taken(_)) {
        return Err(w.sleep_until(
            m,
            sync::Cond::Line(door, tid),
            false,
            None,
            "another program to accept the connection".into(),
        ));
    }
    let k = d.knocks.remove(i);
    let most = d.message;
    let other = if let Step::Open(o) = k.step { o } else { 0 };
    if w.line(other).is_none() {
        w.unref(m, k.line);
        return Err(Out::St(st::PORT_CONNECTION_REFUSED));
    }
    Arc::make_mut(kind_mut!(w, k.line, Ob::Port(p) => p)?).peer =
        Peer::Lpc(End::Line(Line { door, other, server: false, context: 0 }));
    let h = w.new_handle(m, k.line, 0x1f_0001, 0);
    w.unref(m, k.line);
    m.cpu.write_u64(a[0], h)?;
    if client != 0 {
        m.cpu.write(client + 0x18, &Bytes::new().u64(k.shared.map_or(0, |s| s.2)).u64(k.seen[0]).u64(k.seen[1]).0)?
    }
    if server != 0 {
        m.cpu.write(server + 8, &Bytes::new().u64(k.server[0]).u64(k.server[1]).0)?
    }
    if max != 0 {
        m.cpu.write_u32(max, most)?
    }
    if has_info {
        let room = m.cpu.read_u32(info_len)? as usize;
        m.cpu.write(info, &k.info[..k.info.len().min(room)])?;
        m.cpu.write_u32(info_len, k.info.len() as u32)?
    }
    Ok(st::SUCCESS)
}

fn share(w: &mut Windows, m: &mut Machine, view: u64) -> Result<(Arc<mm::Sect>, u64, u64), Out> {
    m.cpu.probe_write(view, 48)?;
    let h = m.cpu.read_u64(view + 8)?;
    let (off, size) = (m.cpu.read_u32(view + 0x10)? as u64, m.cpu.read_u64(view + 0x18)?);
    let id = w.handle(m, h)?.obj;
    let s = kind_of!(w, id, Ob::Section(s) => s.clone())?;
    if size == 0 || size > s.size.saturating_sub(off) {
        return Err(Out::St(st::INVALID_VIEW_SIZE));
    }
    Ok((s, off, size))
}

fn accept(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [handle, context, message, yes, mine, theirs, ..] = *a;
    m.cpu.probe_write(handle, 8)?;
    let (n, number) = (m.cpu.read_u16(message)? as u32, m.cpu.read_u32(message + 24)?);
    let found = w.objs.iter().find_map(|(id, o)| {
        let Ob::Port(p) = &o.kind else { return None };
        let Peer::Lpc(End::Door(d)) = &p.peer else { return None };
        d.knocks.iter().find(|k| k.message == number && k.step == Step::Waits).map(|k| (id, d.info, k.clone()))
    });
    let Some((door, most, mut k)) = found else { return Err(Out::St(st::INVALID_MESSAGE)) };
    if yes as u8 == 0 {
        k.step = Step::Refused
    } else {
        k.info = if n > 0 { m.cpu.read_vec(message + HEAD as u64, n.min(most) as usize)? } else { vec![] };
        let own = m.pid();
        let both = |w: &mut Windows, m: &mut Machine, (s, off, size): &(Arc<mm::Sect>, u64, u64)| {
            let mut see = |pid| w.map_data(m, pid, s, 0, *off, *size, mm::READWRITE, 0, u64::MAX).map(|(at, _)| at);
            Ok::<_, Out>([see(k.pid)?, see(own)?])
        };
        if let Some(s) = &k.shared {
            k.seen = both(w, m, s)?
        }
        if mine != 0 {
            let s = share(w, m, mine)?;
            let [there, here] = both(w, m, &s)?;
            m.cpu.write(mine + 0x18, &Bytes::new().u64(s.2).u64(here).u64(there).0)?;
            k.server = [s.2, there]
        }
        if theirs != 0 {
            m.cpu.write(theirs + 8, &Bytes::new().u64(k.shared.as_ref().map_or(0, |s| s.2)).u64(k.seen[1]).0)?
        }
        let mut l = Line { door, other: k.line, server: true, context };
        let line = w.new_obj(end(End::Line(l.clone())));
        let h = w.new_handle(m, line, 0x1f_0001, 0);
        m.cpu.write_u64(handle, h)?;
        if context == 0 {
            l.context = h;
            Arc::make_mut(kind_mut!(w, line, Ob::Port(p) => p)?).peer = Peer::Lpc(End::Line(l))
        }
        k.step = Step::Taken(line)
    }
    if let Some(x) = w.door(door)?.knocks.iter_mut().find(|x| x.message == number) {
        *x = k
    }
    Ok(st::SUCCESS)
}

fn reply(w: &mut Windows, m: &mut Machine, door: u32, at: u64) -> R {
    let most = w.door(door)?.message;
    let words = said(m, at, most)?;
    let (tid, number) = (m.cpu.read_u64(at + 16)? as u32, m.cpu.read_u32(at + 24)?);
    let asked = &mut w.door(door)?.asked;
    let x = asked
        .iter_mut()
        .find(|x| x.message == number && x.tid == tid && x.answer.is_none())
        .ok_or(Out::St(st::INVALID_MESSAGE))?;
    x.answer = Some(headed(m, &words, REPLY, number, 0));
    Ok(st::SUCCESS)
}

fn serve(w: &mut Windows, m: &mut Machine, a: [u64; 5]) -> R {
    let door = w.door_of(m, a[0])?;
    if a[2] != 0 && w.again.is_none() {
        reply(w, m, door, a[2])?;
    }
    let until = timeout(m, a[4])?;
    fetch(w, m, door, a[1], a[3], until)
}

fn fetch(w: &mut Windows, m: &mut Machine, door: u32, context: u64, to: u64, until: Option<u64>) -> R {
    let Some(n) = w.door(door)?.notes.front().cloned() else {
        return Err(w.sleep_until(m, sync::Cond::Line(door, 0), false, until, "messages from other programs".into()));
    };
    m.cpu.write(to, &n.words)?;
    if context != 0 {
        m.cpu.write_u64(context, n.context)?
    }
    w.door(door)?.notes.pop_front();
    Ok(st::SUCCESS)
}

pub fn ask(w: &mut Windows, m: &mut Machine, line: u32, question: u64, answer: u64) -> R {
    let tid = m.tid();
    if w.again.is_none() {
        m.cpu.probe_write(answer, HEAD)?;
        let (door, message) = w.tell_server(m, line, question, ASKS)?;
        w.door(door)?.asked.push(Asked { message, tid, line, answer: None })
    }
    let door = w.line(line).ok_or(GONE)?.door;
    let asked = &mut w.door(door)?.asked;
    let i = asked.iter().position(|x| x.tid == tid && x.line == line).ok_or(GONE)?;
    if asked[i].answer.is_none() {
        return Err(w.sleep_until(m, sync::Cond::Line(door, tid), false, None, "a reply from another program".into()));
    }
    let words = asked.remove(i).answer.filter(|x| !x.is_empty()).ok_or(GONE)?;
    m.cpu.write(answer, &words)?;
    Ok(st::SUCCESS)
}
