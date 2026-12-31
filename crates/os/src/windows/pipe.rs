//! Named and anonymous pipes, and mailslots. Each direction is a [`crate::world::Pipe`] of bytes;
//! message pipes keep the message lengths next to it.

use super::control::Control;
use super::file::{Body, Dev, File, Want};
use super::request::{Io, Op, Req, Step};
use super::token::Token;
use super::*;
use crate::machine::Place;
use crate::world::Pipe;
use pretend_keep::Keep;
use sync::Cond;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub struct End {
    pub pipe: u32,
    pub server: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum State {
    Fresh,
    Listening,
    Connected,
    Closing,
    Disconnected,
}

#[derive(Clone, Keep)]
pub struct Instance {
    pub name: Arc<str>,
    pub flow: [u32; 2],
    pub parts: [Arc<VecDeque<u32>>; 2],
    /// Pending writes, oldest first. Their bytes are already in the pipe.
    late: [Arc<VecDeque<Late>>; 2],
    pub messages: bool,
    pub by_message: [bool; 2],
    pub no_wait: [bool; 2],
    pub state: State,
    pub max: u32,
    pub way: u32,
    pub quota: [u32; 2],
    pub client: u32,
    pub owner: u32,
    actor: Actor,
    pub sd: Option<Arc<Vec<u8>>>,
    pub service: Option<Box<wire::Wire>>,
}

#[derive(Clone, Default, Keep)]
struct Actor {
    client: Option<Arc<Token>>,
    now: Option<Arc<Token>>,
}

#[derive(Clone, Copy, Keep)]
struct Late {
    key: u64,
    end: u64,
    len: u64,
}

#[derive(Clone, Default, Keep)]
pub struct Slot {
    pub name: Arc<str>,
    pub mail: Arc<VecDeque<Vec<u8>>>,
    pub max: u32,
    pub made: u64,
    pub wait: Option<u64>,
}

const NT: &str = r"\Device\NamedPipe\";
/// Smaller keys are thread IDs.
const FIRST_KEY: u64 = 1 << 40;

impl Windows {
    pub fn pipe_key(&mut self, m: &Machine, waits: bool) -> u64 {
        if waits {
            return m.tid() as u64;
        }
        self.order += 1;
        FIRST_KEY + self.order
    }

    pub fn pipe_names(&self) -> Vec<String> {
        let own = [
            "InitShutdown",
            "lsass",
            "lsarpc",
            "samr",
            "svcctl",
            "ntsvcs",
            "scerpc",
            "epmapper",
            "LSM_API_service",
            "eventlog",
            "atsvc",
            "spoolss",
            "wkssvc",
            "srvsvc",
        ];
        let mut v: Vec<String> = own.iter().map(|s| s.to_string()).collect();
        for (_, p) in self.pipes.iter().filter(|(_, p)| !p.name.is_empty()) {
            if !v.contains(&p.name.to_string()) {
                v.push(p.name.to_string())
            }
        }
        v
    }

    pub fn pipe_open(&self, p: u32) -> Option<bool> {
        match self.pipes.get(p)?.state {
            State::Connected => Some(true),
            State::Fresh | State::Listening => Some(false),
            State::Closing | State::Disconnected => None,
        }
    }

    pub fn free_instance(&self, name: &str) -> Result<u32, Out> {
        let low = name.to_lowercase();
        let mut any = false;
        for (id, p) in
            self.pipes.iter().filter(|(_, p)| !p.name.is_empty() && p.service.is_none() && p.name.to_lowercase() == low)
        {
            any = true;
            if matches!(p.state, State::Fresh | State::Listening) {
                return Ok(id);
            }
        }
        Err(Out::St(if any { st::PIPE_NOT_AVAILABLE } else { st::OBJECT_NAME_NOT_FOUND }))
    }
}

pub fn create(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [out, access, at, iosb, share, how, options, kind, read_mode, completion, max, in_size, out_size, _, ..] = *a;
    m.cpu.probe_write(out, 8)?;
    m.cpu.probe_write(iosb, 16)?;
    let at = attr(m, at)?;
    let name = pipe_name(w, m, &at)?;
    if read_mode as u32 & 1 > kind as u32 & 1 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let low = name.to_lowercase();
    if at.root == 0 && wire::known(&name) {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let given = secure::given(m, &at)?;
    let same: Vec<u32> =
        w.pipes.iter().filter(|(_, p)| !name.is_empty() && p.name.to_lowercase() == low).map(|x| x.0).collect();
    if same.is_empty() && how as u32 == 1 {
        return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
    }
    if let Some(p) = same.first().and_then(|p| w.pipes.get(*p)) {
        if same.len() as u32 >= p.max {
            return Err(Out::St(st::INSTANCE_NOT_AVAILABLE));
        }
        if how as u32 == 2 || p.way != way_of(share as u32) {
            return Err(Out::St(st::ACCESS_DENIED));
        }
    }
    let sd = match same.first().and_then(|p| w.pipes.get(*p)).and_then(|p| p.sd.clone()) {
        Some(b) => {
            // another instance needs the right for it, and the first descriptor applies to all
            // instances
            let sd = secure::Sd::read(&b).unwrap_or_default();
            w.judge(m, &sd, 4, &kinds::map("File"), 0)?;
            b
        }
        None => {
            let usual = if name.is_empty() { None } else { Some(secure::of_pipe(&w.acting(m).owner)) };
            Arc::new(secure::fresh(&w.acting(m), given.as_ref().or(usual.as_ref()), None, "File", false)?.bytes(0x1f))
        }
    };
    let all: usize = m.sys.world.pipes.iter().map(|p| p.1.cap).sum();
    let most = if all < 64 << 20 { 1 << 24 } else { 8192 };
    let flow = [m.sys.world.add_pipe(Pipe::new()), m.sys.world.add_pipe(Pipe::new())];
    for (f, size) in flow.iter().zip([in_size as u32, out_size as u32]) {
        let p = m.sys.world.pipes.get_mut(*f).unwrap();
        (p.readers, p.writers) = (1, 1);
        p.cap = (size as usize).clamp(4096, most)
    }
    let messages = kind as u32 & 1 != 0;
    let pipe = w.pipes.add(Instance {
        name: name.as_str().into(),
        flow,
        parts: Default::default(),
        late: Default::default(),
        messages,
        by_message: [messages && read_mode as u32 == 1, false],
        no_wait: [completion as u32 == 1, false],
        state: State::Fresh,
        max: max as u32,
        way: way_of(share as u32),
        quota: [in_size as u32, out_size as u32],
        client: 0,
        owner: m.pid(),
        actor: Actor::default(),
        sd: Some(sd),
        service: None,
    });
    let nt = format!("{NT}{name}");
    let shown = if name.is_empty() { "an unnamed pipe".to_string() } else { format!(r"\\.\pipe\{name}") };
    let access = kinds::rights("File", access as u32);
    let f = File { access, options: options as u32, ..File::new(&shown, &nt, Body::Pipe(End { pipe, server: true })) };
    if !name.is_empty() {
        m.event(What::File { what: "created pipe".into(), path: shown.into() })
    }
    let id = w.new_obj(Ob::File(Box::new(f)));
    let h = w.new_handle(m, id, access, at.flags);
    m.cpu.write_u64(out, h)?;
    m.cpu.write(iosb, &Bytes::new().u64(0).u64(if same.is_empty() { 2 } else { 1 }).0)?;
    Ok(st::SUCCESS)
}

fn way_of(share: u32) -> u32 {
    match share & 3 {
        1 => 1,
        2 => 0,
        _ => 2,
    }
}

fn pipe_name(w: &Windows, m: &Machine, at: &Attr) -> Result<String, Out> {
    let name = at.name.clone().unwrap_or_default();
    if at.root != 0 {
        let o = w.handle(m, at.root as u64)?.obj;
        return kind_of!(w, o, Ob::File(f) => match f.body {
            Body::Dev(Dev::Pipes) | Body::Pipe(_) => Ok(name),
            _ => Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
        })?;
    }
    match w.named(m, at)? {
        obj::Walk::Device(d, rest) if matches!(w.ob(d), Some(Ob::Device(Dev::Pipes))) && rest.len() > 1 => {
            Ok(rest[1..].into())
        }
        _ => Err(Out::St(st::OBJECT_NAME_INVALID)),
    }
}

pub fn open(w: &mut Windows, m: &mut Machine, name: &str, want: &Want) -> Result<(File, u32), Out> {
    let pipe = match w.free_instance(name) {
        Ok(p) => p,
        Err(Out::St(st::OBJECT_NAME_NOT_FOUND)) if wire::known(name) => to_service(w, m, name),
        Err(Out::St(st::OBJECT_NAME_NOT_FOUND)) if w.pipe_names().iter().any(|n| n.eq_ignore_ascii_case(name)) => {
            return unknown(format!("the service behind pipe {name} is not emulated"));
        }
        Err(Out::St(st::OBJECT_NAME_NOT_FOUND)) => {
            w.lacks(m, "pipe", name);
            return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
        }
        Err(o) => return Err(o),
    };
    connect(w, m, pipe, want)
}

fn to_service(w: &mut Windows, m: &mut Machine, name: &str) -> u32 {
    let flow = [m.sys.world.add_pipe(Pipe::new()), m.sys.world.add_pipe(Pipe::new())];
    for f in flow {
        let p = m.sys.world.pipes.get_mut(f).unwrap();
        (p.readers, p.writers) = (1, 1);
    }
    w.pipes.add(Instance {
        name: name.into(),
        flow,
        parts: Default::default(),
        late: Default::default(),
        messages: true,
        by_message: [true, false],
        no_wait: [false, false],
        state: State::Fresh,
        max: u32::MAX,
        way: 2,
        quota: [2048, 2048],
        client: 0,
        owner: w.around.number(1028),
        actor: Actor::default(),
        sd: None,
        service: wire::Wire::new(name).map(Box::new),
    })
}

/// Opens the other end of an anonymous pipe, which uses an empty name relative to the first end.
pub fn open_end(w: &mut Windows, m: &mut Machine, e: End, name: &str, want: &Want) -> Result<(File, u32), Out> {
    if !name.is_empty() || !e.server {
        return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
    }
    connect(w, m, e.pipe, want)
}

fn connect(w: &mut Windows, m: &mut Machine, pipe: u32, want: &Want) -> Result<(File, u32), Out> {
    let list = w.pipes.get(pipe).and_then(|p| p.sd.as_ref()).and_then(|b| secure::Sd::read(b));
    let access = match list {
        Some(sd) => w.judge(m, &sd, want.access, &kinds::map("File"), 0)?,
        None => kinds::rights("File", want.access),
    };
    let (level, moves, only_active) = want.qos.unwrap_or((2, true, false));
    let mut t = (*w.acting(m)).clone();
    t.level = if t.primary { level } else { level.min(t.level) };
    t.primary = false;
    if only_active {
        t.rights.retain(|r| r.1 & 2 != 0)
    }
    let t = Some(Arc::new(t));
    let p = w.pipes.get_mut(pipe).ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
    if !matches!(p.state, State::Fresh | State::Listening) {
        return Err(Out::St(st::PIPE_NOT_AVAILABLE));
    }
    if p.way == 0 && access & 1 != 0 || p.way == 1 && access & 2 != 0 {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    p.state = State::Connected;
    p.client = m.pid();
    p.actor = Actor { now: t.clone().filter(|_| !moves), client: t };
    let shown = if p.name.is_empty() { "an unnamed pipe".to_string() } else { format!(r"\\.\pipe\{}", p.name) };
    let nt = format!("{NT}{}", p.name);
    w.poll_io(m);
    m.yield_now();
    Ok((
        File {
            access,
            options: want.options,
            share: want.share,
            ..File::new(&shown, &nt, Body::Pipe(End { pipe, server: false }))
        },
        1,
    ))
}

fn ways(p: &Instance, e: End) -> (usize, usize) {
    let _ = p;
    if e.server {
        (0, 1)
    } else {
        (1, 0)
    }
}

pub fn target(w: &Windows, e: End) -> Option<u32> {
    w.pipes.get(e.pipe).map(|p| p.flow[ways(p, e).1])
}

pub fn read(w: &mut Windows, m: &mut Machine, e: End, buf: u64, len: u64) -> Result<Step, Out> {
    let Some(p) = w.pipes.get_mut(e.pipe) else { return Ok(Step::Done(st::PIPE_BROKEN, 0)) };
    match p.state {
        State::Fresh | State::Listening => return Ok(Step::Done(st::PIPE_LISTENING, 0)),
        State::Disconnected => return Ok(Step::Done(st::PIPE_DISCONNECTED, 0)),
        _ => {}
    }
    let (from, _) = ways(p, e);
    let q = p.flow[from];
    let side = !e.server as usize;
    let pipe = m.sys.world.pipes.get(q).unwrap();
    if pipe.is_empty() && p.parts[from].is_empty() {
        if p.state == State::Closing {
            return Ok(Step::Done(st::PIPE_BROKEN, 0));
        }
        if p.no_wait[side] {
            return Ok(Step::Done(st::PIPE_EMPTY, 0));
        }
        return Ok(Step::Not(Cond::PipeData(e.pipe, q, len), "data in a pipe".into()));
    }
    let mut n = len.min(pipe.len() as u64) as usize;
    let mut status = st::SUCCESS;
    if p.messages && p.by_message[side] {
        let first = p.parts[from].front().copied().unwrap_or(0) as usize;
        if first > n {
            status = st::BUFFER_OVERFLOW
        }
        n = n.min(first)
    }
    let (b, at) = (pipe.peek(n), pipe.pos());
    m.cpu.write(buf, &b)?;
    if e.server && p.actor.now.is_none() {
        p.actor.now = p.actor.client.clone()
    }
    m.flow(buf, n as u64, true, Place::Stream(q, at));
    m.sys.world.pipes.get_mut(q).unwrap().pull(n);
    if p.messages {
        take_parts(Arc::make_mut(&mut p.parts[from]), n)
    }
    m.yield_now();
    Ok(Step::Done(status, n as u64))
}

fn take_parts(parts: &mut VecDeque<u32>, mut n: usize) {
    while let Some(f) = parts.front_mut() {
        if (*f as usize) > n {
            *f -= n as u32;
            return;
        }
        n -= *f as usize;
        parts.pop_front();
        if n == 0 {
            return;
        }
    }
}

impl Windows {
    fn wanted(&self, pipe: u32, q: u32) -> u64 {
        let end = |f: u32| match self.ob(f) {
            Some(Ob::File(f)) if let Body::Pipe(e) = &f.body => Some(*e),
            _ => None,
        };
        let reads = |io: &&Io| match end(io.req.file) {
            Some(e) => e.pipe == pipe && self.pipes.get(pipe).is_some_and(|p| p.flow[ways(p, e).0] == q),
            _ => false,
        };
        let later =
            self.io
                .iter()
                .filter(reads)
                .filter_map(|io| if let Op::Read { len, .. } = io.op { Some(len) } else { None });
        let threads = self.tasks.values().filter_map(|t| match t.wait.as_deref() {
            Some(sync::Waiting { done: None, kind: sync::Kind::Again(Cond::PipeData(p, f, len)), .. })
                if (*p, *f) == (pipe, q) =>
            {
                Some(*len)
            }
            _ => None,
        });
        later.chain(threads).fold(0, u64::saturating_add)
    }

    pub fn written(&self, m: &Machine, pipe: u32, q: u32, key: u64) -> bool {
        let (Some(p), Some(f)) = (self.pipes.get(pipe), m.sys.world.pipes.get(q)) else { return true };
        match p.late[(p.flow[1] == q) as usize].iter().find(|l| l.key == key) {
            Some(l) => l.end.saturating_sub(f.pos()) <= (f.cap as u64).saturating_add(self.wanted(pipe, q)),
            None => true,
        }
    }

    pub fn unwrite(&mut self, m: &mut Machine, pipe: u32, key: u64) {
        let Some(p) = self.pipes.get_mut(pipe) else { return };
        for i in 0..2 {
            let Some(n) = p.late[i].iter().position(|l| l.key == key) else { continue };
            let late = Arc::make_mut(&mut p.late[i]);
            let l = late.remove(n).unwrap();
            let Some(f) = m.sys.world.pipes.get_mut(p.flow[i]) else { continue };
            let pos = f.pos();
            let from = (l.end - l.len).max(pos);
            let gone = l.end.saturating_sub(from);
            if gone == 0 {
                continue;
            }
            f.take_out((from - pos) as usize, gone as usize);
            late.iter_mut().skip(n).for_each(|x| x.end -= gone);
            if p.messages {
                let (parts, mut at) = (Arc::make_mut(&mut p.parts[i]), pos);
                let mine = parts.iter().position(|n| {
                    at += *n as u64;
                    at > from
                });
                mine.map(|k| parts.remove(k));
            }
        }
    }
}

pub fn write(w: &mut Windows, m: &mut Machine, e: End, data: &Arc<Vec<u8>>, key: u64) -> Result<Step, Out> {
    let Some(p) = w.pipes.get(e.pipe) else { return Ok(Step::Done(st::PIPE_BROKEN, 0)) };
    let (_, to) = ways(p, e);
    let (q, state) = (p.flow[to], p.state);
    if p.late[to].iter().any(|l| l.key == key) {
        if key < FIRST_KEY && w.again.is_none() {
            w.unwrite(m, e.pipe, key)
        } else if state == State::Connected && !w.written(m, e.pipe, q, key) {
            return Ok(Step::Not(Cond::Written(e.pipe, q, key), "room in a pipe".into()));
        } else {
            let p = w.pipes.get_mut(e.pipe).unwrap();
            let late = Arc::make_mut(&mut p.late[to]);
            let len = late.iter().find(|l| l.key == key).unwrap().len;
            late.retain(|l| l.key != key);
            return Ok(match state {
                State::Connected => Step::Done(st::SUCCESS, len),
                State::Closing => Step::Done(st::PIPE_BROKEN, 0),
                _ => Step::Done(st::PIPE_DISCONNECTED, 0),
            });
        }
    }
    let wanted = w.wanted(e.pipe, q);
    let p = w.pipes.get_mut(e.pipe).unwrap();
    match p.state {
        State::Fresh | State::Listening => return Ok(Step::Done(st::PIPE_LISTENING, 0)),
        State::Disconnected => return Ok(Step::Done(st::PIPE_DISCONNECTED, 0)),
        State::Closing => return Ok(Step::Done(st::PIPE_CLOSING, 0)),
        State::Connected => {}
    }
    if let Some(mut s) = p.service.clone() {
        let from = ways(p, e).0;
        let back = p.flow[from];
        let said = s.take(w, m, data)?;
        let p = w.pipes.get_mut(e.pipe).unwrap();
        p.service = Some(s);
        match said {
            Some(list) => {
                let parts = Arc::make_mut(&mut p.parts[from]);
                for b in list {
                    m.sys.world.pipes.get_mut(back).unwrap().push(&b);
                    parts.push_back(b.len() as u32)
                }
            }
            None => p.state = State::Closing,
        }
        m.yield_now();
        w.poll_io(m);
        return Ok(Step::Done(st::SUCCESS, data.len() as u64));
    }
    let len = data.len() as u64;
    if len == 0 && !p.messages {
        return Ok(Step::Done(st::SUCCESS, 0));
    }
    let pipe = m.sys.world.pipes.get_mut(q).unwrap();
    let fits = pipe.len() as u64 + len <= (pipe.cap as u64).saturating_add(wanted);
    if !fits && p.no_wait[!e.server as usize] {
        let n = if p.messages { 0 } else { wanted.min(len) };
        pipe.push(&data[..n as usize]);
        m.yield_now();
        return Ok(Step::Done(st::SUCCESS, n));
    }
    if p.messages && p.parts[to].len() >= 1 << 16 {
        return Ok(Step::Done(st::INSUFFICIENT_RESOURCES, 0));
    }
    w.keep(m, data.len())?;
    let p = w.pipes.get_mut(e.pipe).unwrap();
    let pipe = m.sys.world.pipes.get_mut(q).unwrap();
    if data.len() < 1 << 16 {
        pipe.push(data)
    } else {
        pipe.push_all(data.clone())
    }
    let end = pipe.total;
    if p.messages {
        Arc::make_mut(&mut p.parts[to]).push_back(len as u32)
    }
    m.yield_now();
    if fits || len == 0 {
        return Ok(Step::Done(st::SUCCESS, len));
    }
    Arc::make_mut(&mut p.late[to]).push_back(Late { key, end, len });
    Ok(Step::Not(Cond::Written(e.pipe, q, key), "room in a pipe".into()))
}

pub fn listen(w: &mut Windows, _: &mut Machine, e: End) -> Result<Step, Out> {
    let Some(p) = w.pipes.get_mut(e.pipe) else { return Ok(Step::Done(st::PIPE_BROKEN, 0)) };
    match p.state {
        State::Connected if p.no_wait[0] => return Ok(Step::Done(st::PIPE_CONNECTED, 0)),
        State::Connected => return Ok(Step::Done(st::SUCCESS, 0)),
        State::Closing => return Ok(Step::Done(st::PIPE_CLOSING, 0)),
        State::Disconnected | State::Fresh | State::Listening => p.state = State::Listening,
    }
    if p.no_wait[0] {
        return Ok(Step::Done(st::PIPE_LISTENING, 0));
    }
    Ok(Step::Not(Cond::Client(e.pipe), "a client to connect to a pipe".into()))
}

pub fn close(w: &mut Windows, m: &mut Machine, e: End) {
    let Some(p) = w.pipes.get_mut(e.pipe) else { return };
    match p.state {
        State::Connected if p.service.is_none() => p.state = State::Closing,
        _ => {
            let f = p.flow;
            w.pipes.remove(e.pipe);
            f.iter().for_each(|q| {
                m.sys.world.pipes.remove(*q);
            })
        }
    }
    m.yield_now();
    w.poll_io(m)
}

pub fn set_mode(w: &mut Windows, b: &Body, read_mode: u32, completion: u32) -> Result<(), Out> {
    match b {
        Body::Pipe(e) => {
            let p = w.pipes.get_mut(e.pipe).ok_or(Out::St(st::PIPE_BROKEN))?;
            if read_mode == 1 && !p.messages || read_mode > 1 || completion > 1 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            let i = !e.server as usize;
            (p.by_message[i], p.no_wait[i]) = (read_mode == 1, completion == 1);
            Ok(())
        }
        Body::Std(_) if read_mode == 0 => Ok(()),
        _ => Err(Out::St(st::INVALID_PARAMETER)),
    }
}

/// `FilePipeInformation` 23, `FilePipeLocalInformation` 24, `FilePipeRemoteInformation` 25.
pub fn information(w: &Windows, m: &Machine, b: &Body, class: u32) -> Result<Bytes, Out> {
    let e = match b {
        Body::Pipe(e) => *e,
        Body::Std(k) => {
            let i = &m.sys.world.input;
            let left = if *k == 0 { i.data.len() as u32 - i.pos.min(i.data.len() as u64) as u32 } else { 0 };
            return Ok(match class {
                23 => Bytes::new().u32(0).u32(0),
                24 => Bytes::new()
                    .u32(0)
                    .u32(if *k == 0 { 0 } else { 1 })
                    .u32(1)
                    .u32(1)
                    .u32(4096)
                    .u32(left)
                    .u32(4096)
                    .u32(4096)
                    .u32(3)
                    .u32(0),
                _ => return Err(Out::St(st::INVALID_PARAMETER)),
            });
        }
        _ => return Err(Out::St(st::INVALID_PARAMETER)),
    };
    let p = w.pipes.get(e.pipe).ok_or(Out::St(st::PIPE_BROKEN))?;
    let i = !e.server as usize;
    Ok(match class {
        23 => Bytes::new().u32(p.by_message[i] as u32).u32(p.no_wait[i] as u32),
        24 => {
            let (from, to) = ways(p, e);
            let have = m.sys.world.pipes.get(p.flow[from]).map_or(0, |q| q.len()) as u32;
            let room = m
                .sys
                .world
                .pipes
                .get(p.flow[to])
                .map_or(0, |f| (f.room() as u64).saturating_sub(w.wanted(e.pipe, p.flow[to])))
                as u32;
            // a pipe without a quota accepts a write only while a read is pending
            let room = room.min(p.quota[e.server as usize]);
            let state = match p.state {
                State::Disconnected => 1,
                State::Fresh | State::Listening => 2,
                State::Connected => 3,
                State::Closing => 4,
            };
            let same = w.pipes.iter().filter(|x| x.1.name == p.name).count() as u32;
            let b = Bytes::new().u32(p.messages as u32).u32(p.way).u32(p.max).u32(same);
            b.u32(p.quota[0]).u32(have).u32(p.quota[1]).u32(room).u32(state).u32(e.server as u32)
        }
        _ => return Err(Out::St(st::INVALID_PARAMETER)),
    })
}

pub fn control(w: &mut Windows, m: &mut Machine, r: Req, b: &Body, c: &Control) -> R {
    let own = match b {
        Body::Pipe(e) => Some(*e),
        _ => None,
    };
    let gone = Out::St(st::PIPE_BROKEN);
    let (s, info) = match (c.code, own) {
        // FSCTL_PIPE_LISTEN
        (0x11_0008, Some(e)) if e.server => {
            if w.pipes.get(e.pipe).is_some_and(|p| p.state == State::Connected) && w.again.is_none() {
                return Err(Out::St(st::PIPE_CONNECTED));
            }
            return w.request(m, r, Op::Listen);
        }
        // FSCTL_PIPE_DISCONNECT
        (0x11_0004, Some(e)) if e.server => {
            let p = w.pipes.get_mut(e.pipe).ok_or(gone)?;
            if p.state == State::Disconnected {
                return Err(Out::St(st::PIPE_DISCONNECTED));
            }
            p.state = State::Disconnected;
            p.parts = Default::default();
            for q in p.flow {
                if let Some(q) = m.sys.world.pipes.get_mut(q) {
                    let n = q.len();
                    q.pull(n);
                }
            }
            m.yield_now();
            w.poll_io(m);
            (st::SUCCESS, 0)
        }
        // FSCTL_PIPE_IMPERSONATE
        (0x11_001c, Some(e)) if e.server => {
            let p = w.pipes.get(e.pipe).ok_or(gone)?;
            let there = matches!(p.state, State::Connected | State::Closing);
            let t = p.actor.now.clone().filter(|_| there).ok_or(Out::St(st::CANNOT_IMPERSONATE))?;
            w.act_as(m, Some((*t).clone()));
            (st::SUCCESS, 0)
        }
        (0x11_0004, Some(e)) if w.pipes.get(e.pipe).is_some_and(|p| p.state == State::Disconnected) => {
            return Err(Out::St(st::PIPE_DISCONNECTED))
        }
        (0x11_0004 | 0x11_0008 | 0x11_001c, Some(_)) => return Err(Out::St(st::ILLEGAL_FUNCTION)),
        // FSCTL_PIPE_TRANSCEIVE
        (0x11_c017, Some(e)) => {
            if w.again.is_none() {
                let p = w.pipes.get(e.pipe).ok_or(gone)?;
                let (from, _) = ways(p, e);
                let there = m.sys.world.pipes.get(p.flow[from]).is_some_and(|q| !q.is_empty());
                if !p.by_message[!e.server as usize] {
                    return Err(Out::St(st::INVALID_PIPE_STATE));
                }
                if there {
                    return Err(Out::St(st::PIPE_BUSY));
                }
                let b = c.read(m)?;
                let key = w.pipe_key(m, false);
                match write(w, m, e, &Arc::new(b), key)? {
                    Step::Done(st::SUCCESS, _) => {}
                    Step::Done(s, _) => return Err(Out::St(s)),
                    Step::Not(..) => {
                        let p = w.pipes.get_mut(e.pipe).unwrap();
                        p.late.iter_mut().for_each(|l| Arc::make_mut(l).retain(|l| l.key != key))
                    }
                }
                w.poll_io(m)
            }
            return w.request(m, r, Op::Read { buf: c.out, len: c.out_len as u64, until: None });
        }
        // FSCTL_PIPE_PEEK
        (0x11_400c, _) => {
            if c.out_len < 16 {
                return Err(Out::St(st::INFO_LENGTH_MISMATCH));
            }
            let (state, have, first, data) = match own {
                Some(e) => {
                    let p = w.pipes.get(e.pipe).ok_or(gone)?;
                    let (from, _) = ways(p, e);
                    let q = m.sys.world.pipes.get(p.flow[from]).ok_or(Out::St(st::PIPE_BROKEN))?;
                    if q.is_empty() && p.state == State::Closing {
                        return Err(Out::St(st::PIPE_BROKEN));
                    }
                    let state = if p.state == State::Closing { 4 } else { 3 };
                    let first = if p.messages { p.parts[from].front().copied().unwrap_or(0) } else { 0 };
                    let n = (c.out_len as usize - 16).min(if first > 0 { first as usize } else { usize::MAX });
                    (state, q.len() as u32, first, q.peek(n))
                }
                None => {
                    let i = &m.sys.world.input;
                    let left = &i.data[(i.pos as usize).min(i.data.len())..];
                    if left.is_empty() {
                        m.sys.world.input.starved = true;
                        return Err(gone);
                    }
                    (3, left.len() as u32, 0, left[..left.len().min(c.out_len as usize - 16)].to_vec())
                }
            };
            let b = Bytes::new().u32(state).u32(have).u32((first > 0) as u32).u32(first).raw(&data);
            m.cpu.write(c.out, &b.0)?;
            let more = first as usize > data.len() || first == 0 && have as usize > data.len() && c.out_len > 16;
            (if more { st::BUFFER_OVERFLOW } else { st::SUCCESS }, b.0.len() as u64)
        }
        // FSCTL_PIPE_WAIT: timeout, name length, whether a timeout is given, name
        (0x11_0018, None) => {
            let b = c.read(m)?;
            if b.len() < 14 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            let n = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
            let name = from_wide(b.get(14..14 + n.min(1 << 16)).ok_or(Out::St(st::INVALID_PARAMETER))?);
            match w.free_instance(&name) {
                Ok(_) => (st::SUCCESS, 0),
                Err(Out::St(st::OBJECT_NAME_NOT_FOUND)) if wire::known(&name) => (st::SUCCESS, 0),
                Err(Out::St(st::PIPE_NOT_AVAILABLE)) => {
                    let limit = if b[12] != 0 { i64::from_le_bytes(b[..8].try_into().unwrap()) } else { -500_000 };
                    let until = due(m, limit);
                    match w.sleep_until(
                        m,
                        Cond::Instance(name.to_lowercase().into()),
                        false,
                        until,
                        format!("the pipe {name}"),
                    ) {
                        Out::St(st::TIMEOUT) => return Err(Out::St(st::IO_TIMEOUT)),
                        o => return Err(o),
                    }
                }
                Err(o) => return Err(o),
            }
        }
        (0x11_0028 | 0x11_0030, Some(e)) => {
            let name = String::from_utf8_lossy(&c.read(m)?).trim_end_matches('\0').to_string();
            let p = w.pipes.get(e.pipe).ok_or(gone)?;
            let here = c.code == 0x11_0030 && p.state == State::Connected;
            match name.as_str() {
                "ClientProcessId" if here => c.give(m, &p.client.to_le_bytes())?,
                "ServerProcessId" if c.code == 0x11_0028 => c.give(m, &p.owner.to_le_bytes())?,
                "ClientSessionId" if here => c.give(m, &1u32.to_le_bytes())?,
                "ServerSessionId" if c.code == 0x11_0028 => c.give(m, &1u32.to_le_bytes())?,
                _ => (st::NOT_FOUND, 0),
            }
        }
        (0x11_0000..=0x11_ffff, _) => return c.unknown(m, "a pipe"),
        _ => (st::INVALID_DEVICE_REQUEST, 0),
    };
    let (pid, tid) = (m.pid(), m.tid());
    w.end_io(m, &r, pid, tid, s, info, false);
    Ok(s)
}

pub fn patience(t: i64) -> Option<u64> {
    (t != -1 && t != i64::MIN).then(|| t.unsigned_abs().saturating_mul(100))
}

pub fn slot_information(w: &Windows, b: &Body) -> Result<Bytes, Out> {
    let Body::Mailslot { slot, server: true } = b else { return Err(Out::St(st::INVALID_PARAMETER)) };
    let s = w.slots.get(*slot).ok_or(Out::St(st::FILE_INVALID))?;
    let next = s.mail.front().map_or(u32::MAX, |b| b.len() as u32);
    let wait = s.wait.map_or(-1, |t| -((t / 100) as i64));
    Ok(Bytes::new().u32(s.max).u32(0).u32(next).u32(s.mail.len() as u32).u64(wait as u64))
}

pub fn create_mailslot(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [out, access, at, iosb, options, _, max, wait, ..] = *a;
    m.cpu.probe_write(out, 8)?;
    m.cpu.probe_write(iosb, 16)?;
    let at = attr(m, at)?;
    let name = match w.named(m, &at)? {
        obj::Walk::Device(_, rest) if rest.len() > 1 => rest[1..].to_string(),
        _ => return Err(Out::St(st::OBJECT_NAME_INVALID)),
    };
    if w.slots.iter().any(|(_, s)| s.name.eq_ignore_ascii_case(&name)) {
        return Err(Out::St(st::OBJECT_NAME_COLLISION));
    }
    let wait = patience(if wait == 0 { -1 } else { m.cpu.read_u64(wait)? as i64 });
    let slot = w.slots.add(Slot {
        name: name.as_str().into(),
        mail: Default::default(),
        max: max as u32,
        made: m.unix(),
        wait,
    });
    let access = kinds::rights("File", access as u32);
    let body = Body::Mailslot { slot, server: true };
    let shown = format!(r"\\.\mailslot\{name}");
    m.event(What::File { what: "created mailslot".into(), path: shown.as_str().into() });
    let f = File { access, options: options as u32, ..File::new(&shown, &format!(r"\Device\Mailslot\{name}"), body) };
    let id = w.new_obj(Ob::File(Box::new(f)));
    let h = w.new_handle(m, id, access, at.flags);
    m.cpu.write_u64(out, h)?;
    m.cpu.write(iosb, &Bytes::new().u64(0).u64(2).0)?;
    Ok(st::SUCCESS)
}

pub fn open_mailslot(w: &mut Windows, _: &mut Machine, name: &str, want: &Want) -> Result<(File, u32), Out> {
    let slot = w.slots.iter().find(|(_, s)| s.name.eq_ignore_ascii_case(name)).map(|x| x.0);
    let slot = slot.ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
    let body = Body::Mailslot { slot, server: false };
    let f = File::new(&format!(r"\\.\mailslot\{name}"), &format!(r"\Device\Mailslot\{name}"), body);
    Ok((File { access: want.access, options: want.options, ..f }, 1))
}

pub fn write_mailslot(w: &mut Windows, m: &mut Machine, slot: u32, b: Vec<u8>) {
    if m.sys.world.files.may_write(b.len() as u64 + 64).is_err() {
        return;
    }
    if let Some(s) = w.slots.get_mut(slot) {
        Arc::make_mut(&mut s.mail).push_back(b);
        m.yield_now()
    }
}

pub fn read_mailslot(
    w: &mut Windows,
    m: &mut Machine,
    slot: u32,
    buf: u64,
    len: u64,
    until: Option<u64>,
) -> Result<Step, Out> {
    let Some(s) = w.slots.get_mut(slot) else { return Ok(Step::Done(st::FILE_INVALID, 0)) };
    let Some(b) = s.mail.front() else {
        return Ok(if until.is_some_and(|u| u <= m.now()) {
            Step::Done(st::IO_TIMEOUT, 0)
        } else {
            Step::Not(Cond::Mail(slot), "data in a mailslot".into())
        });
    };
    if b.len() as u64 > len {
        return Ok(Step::Done(st::BUFFER_TOO_SMALL, 0));
    }
    m.cpu.write(buf, b)?;
    let n = b.len() as u64;
    Arc::make_mut(&mut s.mail).pop_front();
    Ok(Step::Done(st::SUCCESS, n))
}

pub fn close_mailslot(w: &mut Windows, slot: u32) {
    w.slots.remove(slot);
}
