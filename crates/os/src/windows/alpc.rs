//! ALPC ports between programs. The messages of all clients arrive at the named port of the server,
//! answers go to the end of each connection. Code shared with the ports of system services is in
//! [`port`].

use super::port::{drop_letter, head_of, is_short, number_of, said, Came, Letter, Parts, Peer, Port, Want};
use super::port::{HANDLE, INDIRECT, LONG, NARROW, SECURED, SECURITY, SYNC, UNMAP, VIEW};
use super::token::Token;
use super::*;
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("AlpcOpenSenderProcess", |w, m, a| sender(w, m, a, true)),
    ("AlpcOpenSenderThread", |w, m, a| sender(w, m, a, false)),
];

const QUESTION: u16 = 1;
const ANSWER: u16 = 2;
const WORD: u16 = 3;
const CLOSED: u16 = 5;
const KNOCK: u16 = 10;
const LET_IN: u16 = 11;
const NEVER: u16 = 12;
const WAITS: u16 = 0x2000;
/// `LPC_NO_IMPERSONATE`.
const NOT_ME: u16 = 0x4000;
const RELEASE: u32 = 0x1_0000;
const ONCE: u32 = 0x2_0000;
const SAME: u32 = 0x1_0000;
const MAY_ASK: u32 = 0x2_0000;
const HANDLES: u64 = 256;
const MOST: usize = 1 << 14;

#[derive(Clone, Keep)]
pub struct End {
    door: u32,
    other: u32,
    server: bool,
    context: u64,
    step: Step,
    pub pid: u32,
    pub who: Arc<Token>,
    bound: BTreeMap<u32, [u8; 16]>,
    called: BTreeSet<(u32, u32)>,
}

impl End {
    fn new(door: u32, server: bool, step: Step, pid: u32, who: Arc<Token>) -> End {
        End { door, other: 0, server, context: 0, step, pid, who, bound: BTreeMap::new(), called: BTreeSet::new() }
    }
}

#[derive(Clone, Copy, PartialEq, Debug, Keep)]
enum Step {
    Knocks,
    Open,
    Refused,
    Closed,
}

#[derive(Clone, Keep)]
pub struct Talk {
    from: u32,
    to: u32,
    waits: u32,
    asker: (u32, u32),
    context: u64,
    who: Arc<Token>,
    level: u32,
    knock: bool,
    state: State,
}

#[derive(Clone, Keep)]
enum State {
    Open,
    Answered(Letter),
    Refused,
    Lost,
    TakenBack,
}

impl End {
    pub fn called(&self) -> Option<u64> {
        self.server.then_some(self.context)
    }
}

impl Port {
    fn end(&self) -> Option<&End> {
        if let Peer::Line(e) = &self.peer {
            Some(e)
        } else {
            None
        }
    }

    pub fn refused(&self) -> bool {
        self.end().is_some_and(|e| e.step == Step::Refused)
    }
}

impl Windows {
    fn port_mut(&mut self, id: u32) -> Option<&mut Port> {
        match self.objs.get_mut(id).map(|o| &mut o.kind) {
            Some(Ob::Port(p)) => Some(Arc::make_mut(p)),
            _ => None,
        }
    }

    fn end_mut(&mut self, id: u32) -> Option<&mut End> {
        match self.port_mut(id).map(|p| &mut p.peer) {
            Some(Peer::Line(e)) => Some(e),
            _ => None,
        }
    }

    fn end_of(&self, id: u32) -> Option<&End> {
        match self.ob(id) {
            Some(Ob::Port(p)) => p.end(),
            _ => None,
        }
    }

    fn talks(&mut self) -> &mut BTreeMap<u32, Talk> {
        Arc::make_mut(&mut self.talks)
    }

    fn user_of(&self, pid: u32) -> Option<token::Sid> {
        match self.ob(self.procs.get(&pid)?.token) {
            Some(Ob::Token(t)) => Some(t.user.clone()),
            _ => None,
        }
    }

    pub fn talk_over(&self, number: u32) -> bool {
        self.talks.get(&number).is_none_or(|t| !matches!(t.state, State::Open))
    }

    pub fn sender_of(&self, number: u32) -> Result<Arc<Token>, Out> {
        match self.talks.get(&number) {
            Some(t) => Ok(t.who.clone()),
            None => self.back.who_asks(number).ok_or(Out::St(st::INVALID_MESSAGE)),
        }
    }

    pub fn count(&mut self, id: u32) -> u32 {
        self.port_mut(id).map_or(0, |p| {
            p.count += 1;
            p.count
        })
    }

    pub fn stops_asking(&mut self, m: &mut Machine, tid: u32) {
        let Some((n, t)) = self.talks.iter().find(|(_, t)| t.waits == tid).map(|(n, t)| (*n, t.clone())) else {
            return;
        };
        if t.knock {
            self.talks().remove(&n);
            return self.unref(m, t.from);
        }
        let t = self.talks().get_mut(&n).unwrap();
        (t.waits, t.state) = (0, State::TakenBack)
    }

    pub fn take_back(&mut self, port: u32, number: u32) -> Option<bool> {
        let t = self.talks.get(&number).filter(|t| t.from == port && !t.knock && matches!(t.state, State::Open))?;
        let at = self.end_of(t.to).filter(|e| e.server).map_or(t.to, |e| e.door);
        let unseen = self.port_mut(at).is_some_and(|p| p.forget(number));
        if unseen {
            self.talks().remove(&number);
        } else {
            self.talks().get_mut(&number)?.state = State::TakenBack
        }
        Some(unseen)
    }

    pub fn line_gone(&mut self, m: &mut Machine, id: u32, e: &End) {
        let all: Vec<(u32, Talk)> =
            self.talks.iter().filter(|(_, t)| t.from == id || t.to == id).map(|(n, t)| (*n, t.clone())).collect();
        let mut late = vec![];
        for (n, t) in all {
            if t.to == id && t.waits != 0 && matches!(t.state, State::Open) {
                self.talks().get_mut(&n).unwrap().state = State::Lost;
                continue;
            }
            if matches!(t.state, State::Answered(_)) && t.from != id {
                continue;
            }
            self.talks().remove(&n);
            if t.to == id && matches!(t.state, State::Open) {
                let nr = self.count(t.from);
                late.push((t.from, Letter { context: t.context, nr, ..Letter::new(headed(NEVER, t.asker, n, &[])) }))
            }
        }
        if let Some(o) = self.end_mut(e.other) {
            (o.step, o.other) = (Step::Closed, 0);
            let (to, line) = if o.server { (o.door, Some(o.context)) } else { (e.other, None) };
            let (nr, id, now) = (self.count(e.other), self.new_id(), filetime(m.unix()));
            let who = line.is_some().then(|| e.who.clone());
            drop_letter(
                self,
                m,
                to,
                Letter { line, nr, who, ..Letter::new(headed(CLOSED, (0, 0), id, &now.to_le_bytes())) },
            )
        }
        for (to, l) in late {
            drop_letter(self, m, to, l)
        }
    }

    pub fn door_gone(&mut self, m: &mut Machine, id: u32) {
        let lines: Vec<u32> = self
            .objs
            .iter()
            .filter(|(_, o)| matches!(&o.kind, Ob::Port(p) if p.end().is_some_and(|e| e.door == id)))
            .map(|x| x.0)
            .collect();
        for l in lines {
            let e = self.end_mut(l).unwrap();
            if e.step == Step::Open {
                e.step = Step::Closed
            }
        }
        let knocks: Vec<u32> = self
            .talks
            .iter()
            .filter(|(_, t)| t.knock && t.to == id && matches!(t.state, State::Open))
            .map(|x| *x.0)
            .collect();
        for n in knocks {
            self.sent_away(m, n)
        }
    }

    fn sent_away(&mut self, m: &mut Machine, number: u32) {
        let Some(t) = self.talks().get_mut(&number) else { return };
        let from = t.from;
        if t.waits != 0 {
            t.state = State::Refused;
        } else {
            self.talks().remove(&number);
        }
        if let Some(e) = self.end_mut(from) {
            e.step = Step::Refused
        }
        port::ring(self, m, from)
    }
}

fn headed(kind: u16, who: (u32, u32), number: u32, words: &[u8]) -> Vec<u8> {
    let n = words.len() as u16;
    let b = Bytes::new().u16(n).u16(n + 0x28).u16(kind).u16(0).u64(who.0 as u64).u64(who.1 as u64);
    b.u32(number).u32(0).u64((number ^ 0x209a_7c4c) as u64).raw(words).0
}

fn level(m: &mut Machine, attributes: u64) -> Result<u32, Out> {
    Ok(if attributes != 0 { m.cpu.read_u32(attributes + 8)?.min(3) } else { 2 })
}

fn flags_of(m: &mut Machine, attributes: u64) -> Result<u32, Out> {
    Ok(if attributes != 0 { m.cpu.read_u32(attributes)? } else { 0 })
}

pub fn connect(w: &mut Windows, m: &mut Machine, a: &A, door: u32, name: &str) -> R {
    let [handle, _, _, attributes, how, sid, message, ..] = *a;
    let (tid, sync) = (m.tid(), how as u32 & SYNC != 0);
    let Peer::Program(pid) = kind_of!(w, door, Ob::Port(p) => p.peer.clone())? else {
        return unknown(format!("connecting to {name} is not supported"));
    };
    w.grant(m, door, 1)?;
    if sid != 0 && Some(token::Sid::load(m, sid)?) != w.user_of(pid) {
        return Err(Out::St(st::SERVER_SID_MISMATCH));
    }
    if w.talks.len() >= MOST {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let words = if message != 0 { said(w, m, message, is_short(how))? } else { vec![] };
    let (flags, level) = (flags_of(m, attributes)?, level(m, attributes)?);
    let who = w.acting(m);
    let end = End::new(door, false, Step::Knocks, m.pid(), who.clone());
    let id = w.new_obj(Ob::Port(Arc::new(Port { count: 0, level, ..Port::new(Peer::Line(end), flags) })));
    let (number, asker) = (w.new_id(), (m.pid(), tid));
    let waits = if sync { tid } else { 0 };
    w.talks().insert(
        number,
        Talk { from: id, to: door, waits, asker, context: 0, who: who.clone(), level, knock: true, state: State::Open },
    );
    w.count(door);
    if pid != m.pid() {
        m.event(What::Process { text: format!("connects to {name} of process {pid}").into() })
    }
    drop_letter(w, m, door, Letter { who: Some(who), ..Letter::new(headed(KNOCK | WAITS, asker, number, &words)) });
    if sync {
        w.hold(id);
        return connected(w, m, a, name);
    }
    let h = w.new_handle(m, id, 0x1f_0001, 0);
    m.cpu.write_u64(handle, h)?;
    Ok(st::SUCCESS)
}

pub fn connected(w: &mut Windows, m: &mut Machine, a: &A, name: &str) -> R {
    let [handle, _, _, _, how, _, message, size, ..] = *a;
    let (from, state) = waited(w, m, a[10], || format!("the program behind {name} to accept the connection"))?;
    let State::Answered(l) = state else {
        w.unref(m, from);
        return Err(Out::St(st::PORT_CONNECTION_REFUSED));
    };
    if message != 0 {
        let answer = if is_short(how) { port::shorter(&l.message) } else { l.message };
        let room = if size != 0 { m.cpu.read_u64(size)? } else { u64::MAX };
        if size != 0 {
            m.cpu.write_u64(size, answer.len() as u64)?
        }
        if answer.len() as u64 > room {
            w.unref(m, from);
            return Err(Out::St(st::BUFFER_TOO_SMALL));
        }
        m.cpu.write(message, &answer)?
    }
    let h = w.new_handle(m, from, 0x1f_0001, 0);
    w.unref(m, from);
    m.cpu.write_u64(handle, h)?;
    Ok(st::SUCCESS)
}

fn waited(w: &mut Windows, m: &mut Machine, limit: u64, on: impl FnOnce() -> String) -> Result<(u32, State), Out> {
    let tid = m.tid();
    let Some((n, t)) = w.talks.iter().find(|(_, t)| t.waits == tid) else { return Err(Out::St(st::MESSAGE_LOST)) };
    let (n, from) = (*n, t.from);
    if let State::Open = t.state {
        let until = timeout(m, limit)?;
        let o = w.sleep_until(m, sync::Cond::Talk(n), false, until, on());
        if let Out::St(_) = o {
            w.stops_asking(m, tid)
        }
        return Err(o);
    }
    Ok((from, w.talks().remove(&n).unwrap().state))
}

pub fn accept(w: &mut Windows, m: &mut Machine, a: &A, number: u32) -> Option<R> {
    let t = w.talks.get(&number).filter(|t| t.knock)?.clone();
    Some(let_in(w, m, a, number, t))
}

fn let_in(w: &mut Windows, m: &mut Machine, a: &A, number: u32, t: Talk) -> R {
    let [handle, door, how, _, attributes, context, message, _, yes, ..] = *a;
    if w.handle(m, door)?.obj != t.to {
        return Err(Out::St(st::INVALID_MESSAGE));
    }
    if yes as u8 == 0 {
        w.sent_away(m, number);
        return Ok(st::SUCCESS);
    }
    let wide = if how as u32 & NARROW != 0 { 4 } else { 8 };
    m.cpu.probe_write(handle, wide)?;
    let words = said(w, m, message, is_short(how))?;
    let flags = flags_of(m, attributes)?;
    let who = w.own_token(m);
    let end = End { other: t.from, context, ..End::new(t.to, true, Step::Open, m.pid(), who) };
    let id = w.new_obj(Ob::Port(Arc::new(Port { count: 0, ..Port::new(Peer::Line(end), flags) })));
    let h = w.new_handle(m, id, 0x1f_0001, 0);
    m.cpu.write(handle, &h.to_le_bytes()[..wide])?;
    if let Some(e) = w.end_mut(t.from) {
        (e.other, e.step) = (id, Step::Open)
    }
    let nr = w.count(t.from);
    let l = Letter { nr, ..Letter::new(headed(LET_IN, (m.pid(), m.tid()), number, &words)) };
    if t.waits != 0 {
        w.talks().get_mut(&number).unwrap().state = State::Answered(l)
    } else {
        w.talks().remove(&number);
        drop_letter(w, m, t.from, l)
    }
    Ok(st::SUCCESS)
}

pub fn send(w: &mut Windows, m: &mut Machine, a: &A, id: u32, p: &Port) -> R {
    let [port, flags, out, out_parts, back, size, back_parts, limit, ..] = *a;
    let flags = flags as u32;
    let (sync, short) = (flags & SYNC != 0, is_short(flags as u64));
    let [out_parts, back_parts] = [out_parts, back_parts].map(|at| Parts { at, narrow: flags & NARROW != 0 });
    if sync && back == 0 {
        return Err(Out::St(st::LPC_RECEIVE_BUFFER_EXPECTED));
    }
    if sync && out == 0 {
        return Err(Out::St(st::INVALID_PARAMETER_2));
    }
    if w.again.is_none() {
        if back != 0 {
            m.cpu.probe_write(back, head_of(short) as usize)?
        }
        if out != 0 {
            say(w, m, id, p, out, out_parts, flags)?
        }
    }
    if back == 0 {
        return Ok(st::SUCCESS);
    }
    let want = Want { port, back, size, parts: back_parts, short, sync };
    if sync {
        let other = p.end().and_then(|e| w.end_of(e.other)).map_or(0, |e| e.pid);
        return match waited(w, m, limit, || format!("a reply from process {other}"))?.1 {
            State::Answered(l) => want.fits(m, &l).and_then(|_| port::deliver(w, m, id, &want, l)),
            _ => Err(Out::St(st::MESSAGE_LOST)),
        };
    }
    port::next_letter(w, m, id, &want, limit)
}

fn say(w: &mut Windows, m: &mut Machine, id: u32, p: &Port, out: u64, parts: Parts, flags: u32) -> Result<(), Out> {
    let (sync, short) = (flags & SYNC != 0, is_short(flags as u64));
    let number = m.cpu.read_u32(out + if short { 0x10 } else { 0x18 })?;
    let mark = m.cpu.read_u16(out + 4)? & NOT_ME;
    if number != 0 && !sync {
        let own = w.port_mut(id).ok_or(Out::St(st::INVALID_HANDLE))?;
        let came = own.came.remove(&number).is_some() | own.views.remove(&number).is_some();
        if came && !w.talks.contains_key(&number) && matches!(p.peer, Peer::Line(_)) {
            return Ok(());
        }
    }
    let words = said(w, m, out, short)?;
    let view = view_of(m, parts)?;
    let long = view.map_or(Ok(vec![]), |v| m.cpu.read_vec(v.1, v.2.min(LONG) as usize))?;
    let things = handles_of(w, m, parts)?;
    let valid = if parts.at != 0 { m.cpu.read_u32(parts.at + 4)? } else { 0 };
    let security = match parts.find(m, SECURITY)?.filter(|_| valid & SECURITY != 0) {
        Some(s) => Some(parts.number(m, s, 2)?),
        None => None,
    };
    let much = !long.is_empty() || !things.is_empty();
    let l = Letter { long, things, security, secured: view.is_some_and(|v| v.0 & SECURED != 0), ..Letter::new(vec![]) };
    let who = (m.pid(), m.tid());
    if number != 0 {
        let kind = ANSWER | mark | if much { WAITS } else { 0 };
        reply(w, m, id, number, Letter { message: headed(kind, who, number, &words), ..l })?;
    } else {
        ask(w, m, id, p, (l, words, mark), flags, parts)?
    }
    if let Some((_, at, _)) = view.filter(|v| v.0 & ONCE != 0) {
        let pid = m.pid();
        w.free_view(m, pid, at)?;
    }
    Ok(())
}

fn view_of(m: &mut Machine, parts: Parts) -> Result<Option<(u32, u64, u64)>, Out> {
    let Some(v) = parts.find(m, VIEW)? else { return Ok(None) };
    if m.cpu.read_u32(parts.at + 4)? & VIEW == 0 {
        return Ok(None);
    }
    let flags = m.cpu.read_u32(v)?;
    Ok((flags & UNMAP == 0).then_some((flags, parts.number(m, v, 2)?, parts.number(m, v, 3)?)))
}

fn handles_of(w: &Windows, m: &mut Machine, parts: Parts) -> Result<Vec<Came>, Out> {
    let Some(h) = parts.find(m, HANDLE)? else { return Ok(vec![]) };
    if m.cpu.read_u32(parts.at + 4)? & HANDLE == 0 {
        return Ok(vec![]);
    }
    let one = |w: &Windows, m: &Machine, flags: u32, handle: u64, access: u32| {
        let h = w.handle(m, handle)?;
        let kind = port::handle_kind(w.ob(h.obj).map_or("", |o| o.type_name()));
        let access = if flags & SAME != 0 { h.access } else { w.grant(m, h.obj, access)? };
        Ok::<_, Out>(Came { handle: h.obj as u64, kind, access, alone: true })
    };
    let (flags, first) = (m.cpu.read_u32(h)?, parts.number(m, h, 1)?);
    let rest = h + if parts.narrow { 8 } else { 16 };
    let (n, access) = (m.cpu.read_u32(rest)? as u64, m.cpu.read_u32(rest + 4)?);
    if flags & INDIRECT == 0 {
        return Ok(vec![one(w, m, flags, first, access)?]);
    }
    if n > HANDLES {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let mut all = vec![];
    for i in 0..n {
        let [flags, handle, access] = [0, 4, 12].map(|at| m.cpu.read_u32(first + i * 16 + at));
        all.push(Came { alone: false, ..one(w, m, flags?, handle? as u64, access?)? })
    }
    Ok(all)
}

fn ask(
    w: &mut Windows,
    m: &mut Machine,
    id: u32,
    p: &Port,
    what: (Letter, Vec<u8>, u16),
    flags: u32,
    parts: Parts,
) -> Result<(), Out> {
    let (l, words, mark) = what;
    let asks = flags & (RELEASE | SYNC) != RELEASE;
    let (number, who) = (w.new_id(), (m.pid(), m.tid()));
    let kind = mark | if asks { QUESTION | WAITS } else { WORD };
    let call = called(&words);
    let l = Letter { message: headed(kind, who, number, &words), ..l };
    let Some(e) = p.end() else {
        if asks {
            return unknown("a request from a program to itself is not supported");
        }
        drop_letter(w, m, id, l);
        return Ok(());
    };
    let to = e.other;
    let (gate, line) = match e.step {
        Step::Knocks => return Err(Out::St(st::LPC_REQUESTS_NOT_ALLOWED)),
        Step::Refused => return Err(Out::St(st::PORT_CONNECTION_REFUSED)),
        Step::Closed => return Err(Out::St(st::PORT_DISCONNECTED)),
        Step::Open if !e.server => (e.door, w.end_of(to).map(|o| o.context)),
        Step::Open if w.port_mut(to).is_none_or(|p| p.flags & MAY_ASK == 0) => {
            return Err(Out::St(st::LPC_REQUESTS_NOT_ALLOWED))
        }
        Step::Open => (to, None),
    };
    if w.talks.len() >= MOST || w.port_mut(gate).is_some_and(|p| p.full(l.long.len())) {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let token = w.acting(m);
    let place = parts.find(m, port::CONTEXT)?;
    let context = place.map_or(Ok(0), |c| parts.number(m, c, 1))?;
    if asks {
        let level = p.level;
        let waits = if flags & SYNC != 0 { m.tid() } else { 0 };
        w.talks().insert(
            number,
            Talk {
                from: id,
                to,
                waits,
                asker: who,
                context,
                who: token.clone(),
                level,
                knock: false,
                state: State::Open,
            },
        );
    }
    if let Some(c) = place {
        let mine = parts.number(m, c, 0)?;
        parts.give(m, c, &[mine, context], &[0, number, number ^ 0x209a_7c4c])?
    }
    let nr = w.count(to);
    drop_letter(w, m, gate, Letter { line, nr, who: line.map(|_| token), ..l });
    let other = w.end_of(to).map_or(0, |e| e.pid);
    let Some(e) = w.end_mut(id) else { return Ok(()) };
    match call {
        Some(Said::Interface(n, i)) if e.bound.len() < 1000 => _ = e.bound.insert(n, i),
        Some(Said::Function(n, op)) if other != m.pid() && e.called.len() < 1000 && e.called.insert((n, op)) => {
            let what = function(e, n, op);
            m.event(What::Process { text: format!("asks process {other}: {what}").into() })
        }
        _ => {}
    }
    Ok(())
}

enum Said {
    Interface(u32, [u8; 16]),
    Function(u32, u32),
}

fn called(b: &[u8]) -> Option<Said> {
    let u32 = |at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().unwrap()));
    match u32(0)? {
        rpc::BIND => Some(Said::Interface(u32(0x24)? & 0xffff, b.get(0xc..0x1c)?.try_into().unwrap())),
        rpc::REQUEST if b.len() >= 0x40 => Some(Said::Function(u32(0x10)? & 0xffff, u32(0x14)?)),
        _ => None,
    }
}

fn function(e: &End, interface: u32, op: u32) -> String {
    match e.bound.get(&interface) {
        Some(i) => format!("function {op} of {{{}}}", rpc::uuid_text(i)),
        None => format!("function {op} of an interface"),
    }
}

impl Windows {
    pub fn about_to_say(&self, m: &mut Machine, port: u64, at: u64, flags: u64) -> Option<String> {
        let Peer::Line(e) = &self.port(m, port).ok()?.1.peer else { return None };
        let mut b = [0; 0x68];
        let n = m.cpu.peek(at + head_of(is_short(flags)), &mut b);
        let other = self.end_of(e.other).map_or(0, |o| o.pid);
        let what = match called(&b[..n])? {
            Said::Interface(_, i) => format!("requests {{{}}}", rpc::uuid_text(&i)),
            Said::Function(i, op) => function(e, i, op),
        };
        Some(format!("{what} at process {other}"))
    }
}

fn reply(w: &mut Windows, m: &mut Machine, id: u32, number: u32, l: Letter) -> Result<(), Out> {
    let wrong = Out::St(st::INVALID_MESSAGE);
    let mine = |t: &&Talk| !t.knock && (t.to == id || w.end_of(t.to).is_some_and(|e| e.server && e.door == id));
    let Some(t) = w.talks.get(&number).filter(mine).cloned() else {
        return if w.call_answered(m, number, &l.message[0x28..], &l.long) { Ok(()) } else { Err(wrong) };
    };
    let nr = if let State::Open = t.state { w.count(t.from) } else { 0 };
    let l = Letter { context: t.context, nr, ..l };
    match t.state {
        State::Open if t.waits != 0 => {
            port::hold_things(w, &l);
            w.talks().get_mut(&number).unwrap().state = State::Answered(l)
        }
        State::Open => {
            w.talks().remove(&number);
            drop_letter(w, m, t.from, l)
        }
        State::TakenBack => {
            w.talks().remove(&number);
            return Err(Out::St(st::REQUEST_CANCELED));
        }
        _ => return Err(wrong),
    }
    Ok(())
}

fn sender(w: &mut Windows, m: &mut Machine, a: &A, process: bool) -> R {
    let [handle, port, message, _, access, attributes, ..] = *a;
    m.cpu.probe_write(handle, 8)?;
    w.port(m, port)?;
    let number = number_of(m, message)?;
    let Some((pid, tid)) = w.talks.get(&number).map(|t| t.asker) else {
        let service = w.back.who_asks(number).is_some();
        return Err(Out::St(if service { st::ACCESS_DENIED } else { st::INVALID_MESSAGE }));
    };
    let id = if process { w.procs.get(&pid).map(|p| p.obj) } else { w.tasks.get(&tid).map(|t| t.obj) };
    let id = id.ok_or(Out::St(st::INVALID_CID))?;
    let access = w.grant(m, id, access as u32)?;
    let flags = attr(m, attributes)?.flags;
    let h = w.new_handle(m, id, access, flags);
    m.cpu.write_u64(handle, h)?;
    Ok(st::SUCCESS)
}

pub fn act_as_sender(w: &mut Windows, m: &mut Machine, message: u64) -> R {
    let number = number_of(m, message)?;
    let who = w.sender_of(number)?;
    let level = w.talks.get(&number).map_or(2, |t| t.level);
    w.act_as(m, Some(Token { primary: false, level, ..(*who).clone() }));
    Ok(st::SUCCESS)
}

pub fn hang_up(w: &mut Windows, id: u32) {
    let Some(e) = w.end_mut(id) else { return };
    e.step = Step::Closed;
    let other = e.other;
    if let Some(e) = w.end_mut(other) {
        e.step = Step::Closed
    }
}

pub fn owner(w: &Windows, e: &End) -> Option<token::Sid> {
    w.end_of(e.other).map(|o| o.who.user.clone())
}
