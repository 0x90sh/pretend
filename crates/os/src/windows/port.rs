//! ALPC ports: messages to system processes, csrss first of all, and between programs.

use super::*;
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("ConnectPort", |w, m, a| connect(w, m, a, [a[3], a[4], a[5], a[6], a[7]])),
    ("SecureConnectPort", |w, m, a| connect(w, m, a, [a[3], a[5], a[6], a[7], a[8]])),
    ("RequestWaitReplyPort", request),
    ("AlpcConnectPort", |w, m, a| {
        let name = text(m, a[1])?;
        alpc_connect(w, m, a, &name)
    }),
    ("AlpcConnectPortEx", |w, m, a| {
        let name = attr(m, a[1])?.name.unwrap_or_default();
        alpc_connect(w, m, a, &name)
    }),
    ("AlpcCreatePort", |w, m, a| {
        let flags = if a[2] != 0 { m.cpu.read_u32(a[2])? } else { 0 };
        let of = [a[0], 0x1f_0001, a[1]];
        let door = Port { count: 0, ..Port::new(Peer::Program(m.pid()), flags) };
        w.create(m, &std::array::from_fn(|i| *of.get(i).unwrap_or(&0)), |_| Ob::Port(Arc::new(door)))
    }),
    ("AlpcAcceptConnectPort", |w, m, a| {
        w.port(m, a[1])?;
        let message = m.cpu.read_u32(a[6] + if is_short(a[2]) { 0x10 } else { 0x18 })?;
        if let Some(r) = alpc::accept(w, m, a, message) {
            return r;
        }
        let takes = a[8] as u8 != 0;
        let wide = if a[2] as u32 & NARROW != 0 { 4 } else { 8 };
        if takes {
            m.cpu.probe_write(a[0], wide)?;
        }
        if w.back.who_asks(message).is_none() {
            return Err(Out::St(st::INVALID_MESSAGE));
        }
        let mut line = None;
        if takes {
            let flags = if a[4] != 0 { m.cpu.read_u32(a[4])? } else { 0 };
            let id = w.new_obj(Ob::Port(Arc::new(Port {
                count: 0,
                context: a[5],
                ..Port::new(Peer::Program(m.pid()), flags)
            })));
            let h = w.new_handle(m, id, 0x1f_0001, 0);
            m.cpu.write(a[0], &h.to_le_bytes()[..wide])?;
            line = Some((a[5], id))
        }
        if !w.call_connected(m, message, line) {
            return Err(Out::St(st::INVALID_MESSAGE));
        }
        Ok(st::SUCCESS)
    }),
    ("AlpcImpersonateClientOfPort", |w, m, a| {
        w.port(m, a[0])?;
        alpc::act_as_sender(w, m, a[1])
    }),
    ("AlpcSendWaitReceivePort", send),
    ("AlpcCancelMessage", |w, m, a| {
        let (id, _) = w.port(m, a[0])?;
        let message = Parts { at: 0, narrow: a[1] & 4 != 0 }.name(m, a[2])?;
        match w.take_back(id, message) {
            Some(true) => Ok(st::SUCCESS),
            Some(false) => Ok(st::MESSAGE_RETRIEVED),
            None if w.rpc.give_up(id, message) => Ok(st::SUCCESS),
            None => Err(Out::St(st::INVALID_MESSAGE)),
        }
    }),
    ("AlpcQueryInformation", query),
    ("AlpcQueryInformationMessage", query_message),
    ("AlpcSetInformation", set),
    ("AlpcCreateSecurityContext", |w, m, a| {
        let (id, p) = w.port(m, a[0])?;
        m.cpu.write_u64(a[2] + 16, p.made as u64 + 1)?;
        Arc::make_mut(kind_mut!(w, id, Ob::Port(p) => p)?).made += 1;
        Ok(st::SUCCESS)
    }),
    ("AlpcCreateResourceReserve", |w, m, a| {
        let (id, p) = w.port(m, a[0])?;
        m.cpu.write_u32(a[3], p.made + 1)?;
        Arc::make_mut(kind_mut!(w, id, Ob::Port(p) => p)?).made += 1;
        Ok(st::SUCCESS)
    }),
    ("AlpcCreatePortSection", |w, m, a| {
        let (id, p) = w.port(m, a[0])?;
        if a[2] != 0 {
            return unknown("a port section backed by a section of the program is not supported");
        }
        if a[3] == 0 || a[3] > LONG {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        m.cpu.write_u64(a[4], p.made as u64 + 1)?;
        m.cpu.write_u64(a[5], a[3].next_multiple_of(0x1_0000))?;
        Arc::make_mut(kind_mut!(w, id, Ob::Port(p) => p)?).made += 1;
        Ok(st::SUCCESS)
    }),
    ("AlpcCreateSectionView", |w, m, a| {
        w.port(m, a[0])?;
        m.cpu.probe_write(a[2], 0x20)?;
        let size = m.cpu.read_u64(a[2] + 0x18)?;
        if size == 0 || size > LONG {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let (at, len) = long_view(w, m, size, None)?;
        m.cpu.write(a[2] + 0x10, &Bytes::new().u64(at).u64(len).0)?;
        Ok(st::SUCCESS)
    }),
    ("AlpcDeleteSectionView", |w, m, a| {
        w.port(m, a[0])?;
        let pid = m.pid();
        w.free_view(m, pid, a[2]).map(|_| st::SUCCESS)
    }),
    ("AlpcDeletePortSection", |w, m, a| w.port(m, a[0]).map(|_| st::SUCCESS)),
    ("AlpcDeleteResourceReserve", |w, m, a| w.port(m, a[0]).map(|_| st::SUCCESS)),
    ("AlpcDeleteSecurityContext", |w, m, a| w.port(m, a[0]).map(|_| st::SUCCESS)),
    ("AlpcDisconnectPort", |w, m, a| {
        let (id, _) = w.port(m, a[0])?;
        alpc::hang_up(w, id);
        Ok(st::SUCCESS)
    }),
];

#[derive(Clone, Keep)]
pub enum Peer {
    Csrss,
    Rpc(rpc::Line),
    Power,
    Registrar,
    Dwm,
    Themes,
    Sound(u64),
    Program(u32),
    Line(alpc::End),
    Lpc(lpc::End),
}

#[derive(Clone, Keep)]
pub struct Port {
    pub peer: Peer,
    pub count: u32,
    pub made: u32,
    pub flags: u32,
    pub level: u32,
    pub context: u64,
    pub inbox: VecDeque<Letter>,
    /// How often the port can still satisfy a wait. Each message adds one and each wait takes one,
    /// whether or not the message was read.
    pub signs: u32,
    pub bell: Option<(u32, u64)>,
    pub came: BTreeMap<u32, Vec<Came>>,
    pub views: BTreeMap<u32, u64>,
}

#[derive(Clone, Copy, Keep)]
pub struct Came {
    pub handle: u64,
    pub kind: u32,
    pub access: u32,
    pub alone: bool,
}

impl Port {
    pub fn new(peer: Peer, flags: u32) -> Port {
        Port {
            peer,
            count: 1,
            made: 0,
            flags,
            level: 2,
            context: 0,
            inbox: VecDeque::new(),
            signs: 0,
            bell: None,
            came: Default::default(),
            views: Default::default(),
        }
    }

    pub fn mail(&self, tid: u32) -> bool {
        self.inbox.iter().any(|l| l.to == tid)
    }

    pub fn waitable(&self) -> bool {
        self.flags & WAITABLE != 0
    }

    pub fn forget(&mut self, number: u32) -> bool {
        let n = self.inbox.len();
        self.inbox.retain(|l| l.message[0x18..0x1c] != number.to_le_bytes());
        self.inbox.len() < n
    }

    pub fn full(&self, n: usize) -> bool {
        self.inbox.len() >= 1 << 14 || self.inbox.iter().map(|l| l.long.len()).sum::<usize>() + n > 4 * LONG as usize
    }
}

const WAITABLE: u32 = 0x4_0000;
#[derive(Clone, Default, Keep)]
pub struct Letter {
    pub message: Vec<u8>,
    pub long: Vec<u8>,
    pub secured: bool,
    pub things: Vec<Came>,
    pub context: u64,
    pub to: u32,
    pub line: Option<u64>,
    pub nr: u32,
    pub who: Option<Arc<token::Token>>,
    pub security: Option<u64>,
}

impl Letter {
    pub fn new(message: Vec<u8>) -> Letter {
        Letter { message, ..Default::default() }
    }
}

pub const SECURITY: u32 = 1 << 31;
pub const VIEW: u32 = 1 << 30;
pub const CONTEXT: u32 = 1 << 29;
pub const HANDLE: u32 = 1 << 28;
const TOKEN: u32 = 1 << 27;
/// The message attributes use the 32-bit layout.
pub const NARROW: u32 = 1 << 31;
/// The message header still uses the 64-bit layout, as the RPC library sends it.
pub const WIDE_HEAD: u32 = 1 << 30;
pub const SECURED: u32 = 0x4_0000;
/// Message attributes from the highest bit down: flag, size in the 64-bit layout, size in the 32-bit
/// layout.
const PARTS: [(u32, u64, u64); 7] = [
    (SECURITY, 0x18, 0xc),
    (VIEW, 0x20, 0x10),
    (CONTEXT, 0x20, 0x14),
    (HANDLE, 0x18, 0x10),
    (TOKEN, 0x18, 0x18),
    (1 << 26, 8, 4),
    (1 << 25, 8, 8),
];

#[derive(Clone, Copy)]
pub struct Parts {
    pub at: u64,
    pub narrow: bool,
}

impl Parts {
    pub fn find(self, m: &mut Machine, which: u32) -> Result<Option<u64>, Out> {
        if self.at == 0 {
            return Ok(None);
        }
        let room = m.cpu.read_u32(self.at)?;
        let size = |p: &(u32, u64, u64)| if self.narrow { p.2 } else { p.1 };
        let before: u64 = PARTS.iter().take_while(|p| p.0 != which).filter(|p| room & p.0 != 0).map(size).sum();
        Ok((room & which != 0).then_some(self.at + 8 + before))
    }

    pub fn number(self, m: &mut Machine, part: u64, i: u64) -> Result<u64, Out> {
        Ok(if self.narrow { m.cpu.read_u32(part + i * 4)? as u64 } else { m.cpu.read_u64(part + i * 8)? })
    }

    fn name(self, m: &mut Machine, context: u64) -> Result<u32, Out> {
        Ok(m.cpu.read_u32(context + if self.narrow { 12 } else { 20 })?)
    }

    pub fn give(self, m: &mut Machine, part: u64, wide: &[u64], more: &[u32]) -> Result<(), Out> {
        let b = wide.iter().fold(Bytes::new(), |b, v| if self.narrow { b.u32(*v as u32) } else { b.u64(*v) });
        Ok(m.cpu.write(part, &more.iter().fold(b, |b, v| b.u32(*v)).0)?)
    }
}

/// Address of the shared section inside csrss. Pointers in the section are relative to that address
/// space.
const REMOTE: u64 = 0x7ff4_5cc8_0000;
const MESSAGES: u64 = REMOTE + 0x100_0000;
const SHARED: usize = 0x5000;
const STATIC: usize = 0x750;
const BASE_DATA: usize = 0x790;

fn shared_section(m: &Machine, h: &reg::Hive, session: &str) -> Vec<u8> {
    let mut b = Bytes::new().to(SHARED);
    // one pointer per server library, basesrv is the second
    b.put64(STATIC + 8, REMOTE + BASE_DATA as u64);
    let mut end = 0x11a0;
    let named = format!(r"{session}\BaseNamedObjects");
    let texts = [r"C:\WINDOWS", r"C:\WINDOWS\system32", &named];
    for (i, t) in texts.iter().enumerate() {
        let (t, at) = (to_wide(t), BASE_DATA + i * 16);
        b.put32(at, t.len() as u32 | (t.len() as u32 + 2) << 16);
        b.put64(at + 8, REMOTE + end as u64);
        b.0[end..end + t.len()].copy_from_slice(&t);
        end = (end + t.len() + 2).next_multiple_of(16)
    }
    let now = m.unix();
    b.put64(BASE_DATA + 0x140, filetime(now - m.now()));
    b.put64(BASE_DATA + 0x148, filetime(now));
    b.put32(BASE_DATA + 0x158, 1);
    let files = ini::table(h, REMOTE + end as u64);
    b.put64(BASE_DATA + 0x170, REMOTE + end as u64);
    b.0.resize(SHARED.max(end + files.len() + 0x400), 0);
    b.0[end..end + files.len()].copy_from_slice(&files);
    for (i, v) in [u32::MAX, 1, 4].into_iter().enumerate() {
        b.put32(BASE_DATA + 0x9c8 + i * 4, v)
    }
    let mut end = (end + files.len()).next_multiple_of(16);
    for (i, t) in [r"\Sessions\1\AppContainerNamedObjects", &named].iter().enumerate() {
        let (t, at) = (to_wide(t), BASE_DATA + 0x9d8 + i * 0x18);
        b.put32(at, t.len() as u32 | (t.len() as u32 + 2) << 16);
        b.put64(at + 8, REMOTE + end as u64);
        b.0[end..end + t.len()].copy_from_slice(&t);
        end = (end + t.len() + 2).next_multiple_of(16)
    }
    b.put64(BASE_DATA + 0x9e8, REMOTE + BASE_DATA as u64);
    b.0.resize(SHARED.max(b.0.len().next_multiple_of(0x1000)), 0);
    b.0
}

impl Windows {
    pub fn csrss(&mut self, m: &mut Machine) {
        for session in ["", r"\Sessions\1"] {
            let data = shared_section(m, &self.reg, session);
            let size = data.len() as u64;
            let object = m.cpu.mem.new_object(size, Some(data.into()));
            let s =
                mm::Sect { size, prot: mm::READWRITE, flags: 0x800_0000, object, node: None, path: None, image: None };
            self.put_obj(&format!(r"{session}\Windows\SharedSection"), Ob::Section(Arc::new(s)));
            self.put_obj(&format!(r"{session}\Windows\ApiPort"), Ob::Port(Arc::new(Port::new(Peer::Csrss, 0))));
        }
    }
}

fn connect(w: &mut Windows, m: &mut Machine, a: &A, more: [u64; 5]) -> R {
    let [client, server, max, info, info_len] = more;
    m.cpu.probe_write(a[0], 8)?;
    let name = text(m, a[1])?;
    let (id, port) = match w.walk(0, &name, true)? {
        obj::Walk::Is(id) => (id, kind_of!(w, id, Ob::Port(p) => p.clone())?),
        _ => {
            w.lacks(m, "port", name.strip_prefix(r"\RPC Control\").unwrap_or(&name));
            return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
        }
    };
    if let Peer::Lpc(lpc::End::Door(_)) = port.peer {
        return lpc::connect(w, m, a, id, more);
    }
    if client != 0 {
        m.cpu.probe_write(client, 48)?;
        let h = m.cpu.read_u64(client + 8)?;
        let id = w.handle(m, h)?.obj;
        let s = kind_of!(w, id, Ob::Section(s) => s.clone())?;
        let size = m.cpu.read_u64(client + 0x18)?;
        let pid = m.pid();
        let (at, len) = w.map_data(m, pid, &s, 0, 0, size, mm::READWRITE, 0, u64::MAX)?;
        m.cpu.write(client + 0x18, &Bytes::new().u64(len).u64(at).u64(MESSAGES).0)?;
        w.procs.get_mut(&pid).unwrap().messages = at
    }
    if server != 0 {
        m.cpu.write(server + 8, &[0; 16])?;
    }
    if max != 0 {
        m.cpu.write_u32(max, 0x3b8)?;
    }
    match &port.peer {
        Peer::Csrss if info != 0 && info_len != 0 && m.cpu.read_u32(info_len)? >= 0x28 => {
            m.cpu.write(
                info,
                &Bytes::new().u64(REMOTE).u64(REMOTE + STATIC as u64).u64(w.around.number(info::CSRSS) as u64).0,
            )?;
            m.cpu.write_u32(info + 0x24, st::SUCCESS)?;
        }
        _ => {}
    }
    let id = w.new_obj(Ob::Port(port));
    let h = w.new_handle(m, id, 0x1f_0001, 0);
    m.cpu.write_u64(a[0], h)?;
    Ok(st::SUCCESS)
}

pub const LONG: u64 = 1 << 24;
fn long_view(w: &mut Windows, m: &mut Machine, size: u64, data: Option<Vec<u8>>) -> Result<(u64, u64), Out> {
    let size = size.next_multiple_of(0x1000);
    let object = m.cpu.mem.new_object(size, data.map(|d| d.into()));
    let s = Arc::new(mm::Sect {
        size,
        prot: mm::READWRITE,
        flags: 0x800_0000,
        object,
        node: None,
        path: None,
        image: None,
    });
    let pid = m.pid();
    w.map_data(m, pid, &s, 0, 0, size, mm::READWRITE, 0, u64::MAX)
}

const MESSAGE: u32 = 0x1000;

fn alpc_connect(w: &mut Windows, m: &mut Machine, a: &A, name: &str) -> R {
    m.cpu.probe_write(a[0], 8)?;
    if w.again.is_some() {
        return alpc::connected(w, m, a, name);
    }
    if a[6] != 0 && a[4] as u32 & SYNC != 0 {
        match name {
            r"\PdcPort" => return echoes(w, m, a, Peer::Power),
            r"\BaseNamedObjects\CoreMessagingRegistrar" => return echoes(w, m, a, Peer::Registrar),
            _ => {}
        }
    }
    if name == r"\Sessions\1\Windows\DwmApiPort" && a[6] == 0 {
        let id = w.new_obj(Ob::Port(Arc::new(Port::new(Peer::Dwm, 0))));
        let h = w.new_handle(m, id, 0x1f_0001, 0);
        m.cpu.write_u64(a[0], h)?;
        return Ok(st::SUCCESS);
    }
    if name == themes::PORT && a[6] == 0 {
        if m.sys.world.files.themes.as_ref().is_none_or(|t| !t.there()) {
            w.partial(m, format!("controls use the classic look: {} is missing from the Windows files", themes::FILE));
            return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
        }
        let id = w.new_obj(Ob::Port(Arc::new(Port::new(Peer::Themes, 0))));
        let h = w.new_handle(m, id, 0x1f_0001, 0);
        m.cpu.write_u64(a[0], h)?;
        return Ok(st::SUCCESS);
    }
    let sound = name.strip_prefix(audio::EVENTS).and_then(|n| n.parse().ok()).filter(|n| w.sound.has_port(*n));
    let peer = sound.map(Peer::Sound).or_else(|| rpc::find_port(name).map(Peer::Rpc));
    let Some(peer) = peer else {
        if let Ok(obj::Walk::Is(door)) = w.walk(0, name, true) {
            return alpc::connect(w, m, a, door, name);
        }
        w.lacks(m, "port", name.strip_prefix(r"\RPC Control\").unwrap_or(name));
        return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
    };
    if a[6] != 0 {
        return unknown(format!("connecting to {name} with a message is not supported"));
    }
    let flags = if a[3] != 0 { m.cpu.read_u32(a[3])? } else { 0 };
    let mut port = Port::new(peer, flags);
    // an asynchronous connect receives the acceptance as a message: LPC_CONNECTION_REPLY
    if a[4] as u32 & SYNC == 0 {
        let head = Bytes::new()
            .u16(0)
            .u16(0x28)
            .u16(11)
            .u16(0)
            .u64(m.pid() as u64)
            .u64(m.tid() as u64)
            .u32(w.new_id())
            .to(0x28);
        port.inbox.push_back(Letter::new(head.0))
    }
    let id = w.new_obj(Ob::Port(Arc::new(port)));
    let h = w.new_handle(m, id, 0x1f_0001, 0);
    m.cpu.write_u64(a[0], h)?;
    Ok(st::SUCCESS)
}

fn echoes(w: &mut Windows, m: &mut Machine, a: &A, peer: Peer) -> R {
    let words = letter(w, m, a[6], false)?;
    if a[7] != 0 {
        m.cpu.probe_write(a[7], 8)?
    }
    m.cpu.probe_write(a[6], words.0.len())?;
    let flags = if a[3] != 0 { m.cpu.read_u32(a[3])? } else { 0 };
    let id = w.new_obj(Ob::Port(Arc::new(Port::new(peer, flags))));
    let h = w.new_handle(m, id, 0x1f_0001, 0);
    m.cpu.write_u64(a[0], h)?;
    let mut words = words.0;
    words[4..6].copy_from_slice(&11u16.to_le_bytes());
    m.cpu.write(a[6], &words)?;
    if a[7] != 0 {
        m.cpu.write_u64(a[7], words.len() as u64)?
    }
    Ok(st::SUCCESS)
}

pub const SYNC: u32 = 0x2_0000;
pub const UNMAP: u32 = 0x1_0000;
pub fn send(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [port, flags, out, out_parts, back, size, back_parts, limit, ..] = *a;
    let (id, p) = w.port(m, port)?;
    let flags = flags as u32;
    let [out_parts, back_parts] = [out_parts, back_parts].map(|at| Parts { at, narrow: flags & NARROW != 0 });
    if flags & SYNC == 0 {
        if let Some(v) = out_parts.find(m, VIEW)? {
            if m.cpu.read_u32(out_parts.at + 4)? & VIEW != 0 && m.cpu.read_u32(v)? & UNMAP != 0 {
                let pid = m.pid();
                let number = m.cpu.read_u32(out + if is_short(flags as u64) { 0x10 } else { 0x18 })?;
                let known = Arc::make_mut(kind_mut!(w, id, Ob::Port(p) => p)?).views.remove(&number);
                let at = match out_parts.number(m, v, 2)? {
                    0 => known.ok_or(Out::St(st::INVALID_PARAMETER))?,
                    at => at,
                };
                w.free_view(m, pid, at)?;
                if !matches!(p.peer, Peer::Program(_)) && !w.talks.contains_key(&number) {
                    return Ok(st::SUCCESS);
                }
            }
        }
    }
    if let Peer::Program(_) | Peer::Line(_) = p.peer {
        return alpc::send(w, m, a, id, &p);
    }
    let sync = flags & SYNC != 0;
    let me = if sync { m.tid() } else { 0 };
    let short = is_short(flags as u64);
    if out != 0 && !sync && !p.came.is_empty() {
        let number = m.cpu.read_u32(out + if short { 0x10 } else { 0x18 })?;
        if Arc::make_mut(kind_mut!(w, id, Ob::Port(p) => p)?).came.remove(&number).is_some() {
            return Ok(st::SUCCESS);
        }
    }
    if sync && (out == 0 || back == 0) {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if back != 0 {
        m.cpu.probe_write(back, 0x28)?;
    }
    let mut letter = None;
    let dwm = matches!(p.peer, Peer::Dwm) && sync;
    if dwm {
        w.dwm_wait(m, out + head_of(short))?
    }
    if out != 0 && (dwm || w.again.is_none()) {
        let place = out_parts.find(m, CONTEXT)?;
        let context = place.map_or(Ok(0), |c| out_parts.number(m, c, 1))?;
        let long = match out_parts.find(m, VIEW)? {
            Some(v) if m.cpu.read_u32(out_parts.at + 4)? & VIEW != 0 => {
                let [at, len] = [out_parts.number(m, v, 2)?, out_parts.number(m, v, 3)?];
                m.cpu.read_vec(at, len.min(LONG) as usize)?
            }
            _ => vec![],
        };
        if let (Peer::Sound(n), Some(h)) = (&p.peer, out_parts.find(m, HANDLE)?) {
            let h = out_parts.number(m, h, 1)?;
            audio::event(w, m, *n, h)?
        }
        let (message, said) = answer(w, m, id, out, &long, context, short, me)?;
        letter = said.map(|r| {
            let came = |(ob, access): &(u32, u32)| Came {
                handle: *ob as u64,
                kind: w.ob(*ob).map_or(0, |o| handle_kind(o.type_name())),
                access: *access,
                alone: false,
            };
            Letter {
                things: r.things.iter().map(came).collect(),
                long: r.long,
                secured: true,
                context,
                to: me,
                ..Letter::new(r.words)
            }
        });
        if !sync {
            if let Some(c) = place {
                let mine = out_parts.number(m, c, 0)?;
                let count = kind_of!(w, id, Ob::Port(p) => p.count)?;
                out_parts.give(m, c, &[mine, context], &[count, message, 0])?
            }
            letter.take().into_iter().for_each(|l| drop_letter(w, m, id, l))
        }
    }
    if back == 0 {
        return Ok(st::SUCCESS);
    }
    let want = Want { port, back, size, parts: back_parts, short, sync };
    match letter {
        Some(l) => {
            hold_things(w, &l);
            deliver(w, m, id, &want, l)
        }
        None => next_letter(w, m, id, &want, limit),
    }
}

pub struct Want {
    pub port: u64,
    pub back: u64,
    pub size: u64,
    pub parts: Parts,
    pub short: bool,
    pub sync: bool,
}

impl Want {
    pub fn fits(&self, m: &mut Machine, l: &Letter) -> Result<(), Out> {
        let need = l.message.len() as u64 - if self.short { 0x10 } else { 0 };
        if self.size == 0 || m.cpu.read_u64(self.size)? >= need {
            return Ok(());
        }
        m.cpu.write_u64(self.size, need)?;
        Err(Out::St(st::BUFFER_TOO_SMALL))
    }
}

pub fn next_letter(w: &mut Windows, m: &mut Machine, id: u32, want: &Want, limit: u64) -> R {
    let p = kind_mut!(w, id, Ob::Port(p) => Arc::make_mut(p))?;
    if let Some(l) = p.inbox.front().filter(|_| matches!(p.peer, Peer::Program(_) | Peer::Line(_))) {
        want.fits(m, l)?
    }
    let between = matches!(p.peer, Peer::Program(_) | Peer::Line(_));
    let me = if want.sync && !between { m.tid() } else { 0 };
    if let Some(l) = p.inbox.iter().position(|l| l.to == me).and_then(|i| p.inbox.remove(i)) {
        return deliver(w, m, id, want, l);
    }
    if p.refused() {
        return Err(Out::St(st::PORT_CONNECTION_REFUSED));
    }
    if between && p.bell.is_some() || p.waitable() && !want.sync {
        return Err(Out::St(st::UNSUCCESSFUL));
    }
    let on = format!("{} from {}", if between { "a message" } else { "a reply" }, p.peer.name());
    let until = timeout(m, limit)?;
    Err(w.sleep_until(m, sync::Cond::Letter(id, me), false, until, on))
}

pub fn deliver(w: &mut Windows, m: &mut Machine, id: u32, want: &Want, l: Letter) -> R {
    let Want { port, back, size, parts: back_parts, short, sync } = *want;
    let p = kind_of!(w, id, Ob::Port(p) => p.clone())?;
    let program = matches!(p.peer, Peer::Program(_));
    let between = program || matches!(p.peer, Peer::Line(_));
    let Letter { message: answer, long, secured, things, context: sent, line, nr, who, security, to: _ } = l;
    let numbers = [0x18, 0x20].map(|i| u32::from_le_bytes(answer[i..i + 4].try_into().unwrap()));
    let answer = if short { shorter(&answer) } else { answer };
    m.cpu.probe_write(back, answer.len())?;
    if size != 0 {
        m.cpu.probe_write(size, 8)?;
    }
    let context = back_parts.find(m, CONTEXT)?;
    let view = back_parts.find(m, VIEW)?;
    let mut valid = 0;
    if let Some(c) = context {
        let [number, call] = numbers;
        if line.is_some() || !program {
            let [number, call] = if between && short { [0, 0] } else { [number, call] };
            back_parts.give(
                m,
                c,
                &[line.unwrap_or(port), sent],
                &[if nr != 0 { nr } else { p.count }, number, call],
            )?;
            valid |= CONTEXT
        }
    }
    if let (Some(s), Some(v)) = (back_parts.find(m, SECURITY)?, security) {
        back_parts.give(m, s, &[0, 0, v], &[])?;
        valid |= SECURITY
    }
    if let (Some(t), Some(who)) = (back_parts.find(m, TOKEN)?, who) {
        [who.id, who.logon, who.modified]
            .iter()
            .enumerate()
            .try_for_each(|(i, v)| m.cpu.write_u64(t + 8 * i as u64, *v))?;
        valid |= TOKEN
    }
    if !long.is_empty() {
        let Some(v) = view else {
            return unknown(format!("a long reply from {} without room for the view is not supported", p.peer.name()));
        };
        let (at, room) = long_view(w, m, long.len() as u64, Some(long))?;
        back_parts.give(m, v, &[if secured { SECURED as u64 } else { 0 }, 0, at, room], &[])?;
        Arc::make_mut(kind_mut!(w, id, Ob::Port(p) => p)?).views.insert(numbers[0], at);
        valid |= VIEW
    }
    if !things.is_empty() {
        let Some(h) = back_parts.find(m, HANDLE)? else {
            return unknown(format!("handles from {} without room for them are not supported", p.peer.name()));
        };
        let mut came = vec![];
        for t in things {
            let ob = t.handle as u32;
            came.push(Came { handle: w.new_handle(m, ob, t.access, 0), ..t });
            w.unref(m, ob)
        }
        if let [Came { handle, kind, access, alone: true }] = came[..] {
            back_parts.give(m, h, &[0, handle], &[kind, access])?
        } else {
            back_parts.give(m, h, &[INDIRECT as u64, 0], &[came.len() as u32, 0])?;
            Arc::make_mut(kind_mut!(w, id, Ob::Port(p) => p)?).came.insert(numbers[0], came);
        }
        valid |= HANDLE
    }
    m.cpu.write(back, &answer)?;
    if back_parts.at != 0 {
        m.cpu.write_u32(back_parts.at + 4, valid)?
    }
    if size != 0 && (sync || !between) {
        m.cpu.write_u64(size, answer.len() as u64)?
    }
    Ok(st::SUCCESS)
}

pub fn hold_things(w: &mut Windows, l: &Letter) {
    l.things.iter().for_each(|t| w.hold(t.handle as u32))
}

/// `ALPC_HANDLEFLG_INDIRECT`: only the number of handles is given.
pub const INDIRECT: u32 = 0x4_0000;
pub fn handle_kind(name: &str) -> u32 {
    match name {
        "File" => 1,
        "Thread" => 4,
        "Semaphore" => 8,
        "Event" => 0x10,
        "Process" => 0x20,
        "Mutant" => 0x40,
        "Section" => 0x80,
        "Key" => 0x100,
        "Token" => 0x200,
        "Job" => 0x800,
        _ => 0,
    }
}

fn query_message(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [port, message, class, buf, size, needed, ..] = *a;
    let (_, p) = w.port(m, port)?;
    let number = number_of(m, message)?;
    match class as u32 {
        c @ (0 | 1) if matches!(p.peer, Peer::Program(_) | Peer::Line(_)) => {
            let who = w.sender_of(number)?;
            give(m, buf, size, needed, &if c == 0 { who.user.bytes() } else { who.modified.to_le_bytes().to_vec() })
        }
        3 if size >= 20 => {
            let i = m.cpu.read_u32(buf)?;
            let h = p.came.get(&number).and_then(|c| c.get(i as usize)).ok_or(Out::St(st::INVALID_PARAMETER))?;
            give(m, buf, size, needed, &Bytes::new().u32(i).u32(0).u32(h.handle as u32).u32(h.kind).u32(h.access).0)
        }
        c => unknown(format!("unsupported message information class {c} with {size} bytes")),
    }
}

fn query(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [port, class, buf, size, needed, ..] = *a;
    let (_, p) = w.port(m, port)?;
    if class as u32 == 3 {
        let who = token::Sid::load(m, buf)?;
        return Ok(if who == p.peer.owner(w, m) { st::SUCCESS } else { st::SERVER_SID_MISMATCH });
    }
    if class as u32 != 0 {
        return unknown(format!("unsupported port information class {}", class as u32));
    }
    let own = match &p.peer {
        Peer::Program(_) => p.context,
        Peer::Line(e) => e.called().unwrap_or(port),
        _ => port,
    };
    give(m, buf, size, needed, &Bytes::new().u32(p.flags).u32(p.count).u64(own).0)
}

fn set(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [port, class, buf, size, ..] = *a;
    let (id, p) = w.port(m, port)?;
    match (class as u32, size as u32) {
        (2, 16) if p.bell.is_none() => {
            let (key, iocp) = (m.cpu.read_u64(buf)?, m.cpu.read_u64(buf + 8)?);
            let iocp = w.need(m, iocp, "IoCompletion", 2)?;
            kind_of!(w, iocp, Ob::Iocp(_) => ())?;
            w.hold(iocp);
            Arc::make_mut(kind_mut!(w, id, Ob::Port(p) => p)?).bell = Some((iocp, key));
            for _ in &p.inbox {
                w.complete(m, iocp, iocp::Done { key, ..Default::default() })
            }
            Ok(st::SUCCESS)
        }
        (2, _) => Err(Out::St(st::INVALID_PARAMETER)),
        (c, n) => unknown(format!("setting port information class {c} with {n} bytes is not supported")),
    }
}

fn request(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (id, p) = w.port(m, a[0])?;
    if let Peer::Lpc(_) = p.peer {
        return lpc::ask(w, m, id, a[1], a[2]);
    }
    let (_, Some(r)) = answer(w, m, id, a[1], &[], 0, false, 0)? else {
        return unknown("a call without an immediate reply is not supported");
    };
    m.cpu.write(a[2], &r.words)?;
    Ok(st::SUCCESS)
}

impl Peer {
    fn owner(&self, w: &Windows, m: &Machine) -> token::Sid {
        let system = |n| token::sid(5, &[n]);
        match self {
            Peer::Csrss | Peer::Power | Peer::Themes => system(18),
            Peer::Registrar => system(19),
            Peer::Dwm => token::sid(5, &[90, 0, 1]),
            Peer::Sound(_) => system(19),
            Peer::Rpc(l) => match rpc::account(l.name()) {
                0 => w.acting(m).user.clone(),
                n => system(n),
            },
            Peer::Line(e) => alpc::owner(w, e).unwrap_or_else(|| w.acting(m).user.clone()),
            Peer::Program(_) | Peer::Lpc(_) => w.acting(m).user.clone(),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Peer::Csrss => "csrss",
            Peer::Rpc(l) => l.name(),
            Peer::Power => "the power service",
            Peer::Registrar => "the CoreMessaging registrar",
            Peer::Dwm => "the desktop manager",
            Peer::Themes => "the theme service",
            Peer::Sound(_) => "the sound engine",
            Peer::Program(_) | Peer::Line(_) | Peer::Lpc(_) => "another program",
        }
    }
}

impl Windows {
    pub fn port(&self, m: &Machine, h: u64) -> Result<(u32, Arc<Port>), Out> {
        let id = self.handle(m, h)?.obj;
        Ok((id, kind_of!(self, id, Ob::Port(p) => p.clone())?))
    }
}

pub fn said(w: &Windows, m: &mut Machine, at: u64, short: bool) -> Result<Vec<u8>, Out> {
    let n = length(w, m, at, short)?;
    Ok(m.cpu.read_vec(at + head_of(short), n as usize)?)
}

fn length(w: &Windows, m: &mut Machine, at: u64, short: bool) -> Result<u32, Out> {
    let (data, total) = (m.cpu.read_u16(at)? as u32, m.cpu.read_u16(at + 2)? as u32);
    // some 32-bit programs count their own shorter header although the long one is present
    let own = w.procs[&m.pid()].bits == 32 && total == data + 0x18;
    let head = head_of(short) as u32;
    if total != data + head && !own || data + 0x28 > MESSAGE {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    Ok(data)
}

/// A message from the program together with its sender. The header is a `PORT_MESSAGE` of 0x28
/// bytes, starting with the lengths.
fn letter(w: &mut Windows, m: &mut Machine, at: u64, short: bool) -> Result<Bytes, Out> {
    let data = length(w, m, at, short)?;
    let mut b = Bytes(m.cpu.read_vec(at, data as usize + head_of(short) as usize)?);
    if short {
        b.0.splice(8..0x18, [0; 0x20]);
        b.0[2..4].copy_from_slice(&(data as u16 + 0x28).to_le_bytes())
    }
    let id = w.new_id();
    b.0[4..6].copy_from_slice(&2u16.to_le_bytes());
    b.put64(8, m.pid() as u64);
    b.put64(16, m.tid() as u64);
    b.put32(24, id);
    Ok(b)
}

pub fn is_short(flags: u64) -> bool {
    flags as u32 & (NARROW | WIDE_HEAD) == NARROW
}

const SHORT: u16 = 0x1000;
pub fn shorter(b: &[u8]) -> Vec<u8> {
    let kind = u16::from_le_bytes([b[4], b[5]]) | SHORT;
    let total = b.len() as u16 - 0x10;
    [&b[..2], &total.to_le_bytes(), &kind.to_le_bytes(), &b[6..12], &b[16..20], &b[24..28], &b[32..36], &b[0x28..]]
        .concat()
}

pub fn number_of(m: &mut Machine, at: u64) -> Result<u32, Out> {
    let short = m.cpu.read_u16(at + 4)? & SHORT != 0;
    Ok(m.cpu.read_u32(at + if short { 0x10 } else { 0x18 })?)
}

pub fn head_of(short: bool) -> u64 {
    if short {
        0x18
    } else {
        0x28
    }
}

#[allow(clippy::too_many_arguments)]
fn answer(
    w: &mut Windows,
    m: &mut Machine,
    port: u32,
    at: u64,
    long: &[u8],
    context: u64,
    short: bool,
    thread: u32,
) -> Result<(u32, rpc::Said), Out> {
    let mut b = letter(w, m, at, short)?;
    let message = u32::from_le_bytes(b.0[24..28].try_into().unwrap());
    let said = match kind_of!(w, port, Ob::Port(p) => p.peer.clone())? {
        Peer::Csrss => {
            csrss(w, m, &mut b)?;
            Some(rpc::Reply { words: b.0, ..Default::default() })
        }
        Peer::Sound(_) => Some(rpc::Reply { words: b.0, ..Default::default() }),
        Peer::Power => return unknown(format!("unsupported message of {} bytes to the power service", b.0.len())),
        Peer::Registrar => {
            let words = coremsg::registrar(w, m, &b.0[0x28..])?;
            Some(rpc::Reply { words: whole(&b.0[..0x28], &words, 2), ..Default::default() })
        }
        Peer::Program(_) | Peer::Line(_) | Peer::Lpc(_) => return Err(Out::St(st::INVALID_PARAMETER)),
        Peer::Dwm => {
            let words = w.dwm(m, &b.0[0x28..])?;
            Some(rpc::Reply { words: whole(&b.0[..0x28], &words, 2), ..Default::default() })
        }
        Peer::Themes => {
            Some(rpc::Reply { words: whole(&b.0[..0x28], &themes::answer(&b.0[0x28..])?, 2), ..Default::default() })
        }
        Peer::Rpc(mut line) => {
            let said = rpc::answer(
                w,
                m,
                rpc::Origin { port, context, call: 0, message, thread },
                &mut line,
                &b.0[0x28..],
                long,
            )?;
            Arc::make_mut(kind_mut!(w, port, Ob::Port(p) => p)?).peer = Peer::Rpc(line);
            said.map(|r| rpc::Reply {
                words: whole(&b.0[..0x28], &r.words, if r.long.is_empty() { 2 } else { 0x2002 }),
                ..r
            })
        }
    };
    Arc::make_mut(kind_mut!(w, port, Ob::Port(p) => p)?).count += 1;
    Ok((message, said))
}

fn whole(head: &[u8], words: &[u8], kind: u16) -> Vec<u8> {
    let n = words.len() as u16;
    Bytes::new().u16(n).u16(n + 0x28).u16(kind).raw(&head[6..]).raw(words).0
}

impl Windows {
    pub fn post(&mut self, m: &mut Machine, to: rpc::Origin, words: Vec<u8>, long: Vec<u8>) {
        let csrss = self.around.number(info::CSRSS) as u64;
        let head = Bytes::new().u64(0).u64(csrss).u64(csrss + 8).u32(self.new_id()).to(0x28);
        let message = whole(&head.0, &words, if long.is_empty() { 2 } else { 0x2002 });
        drop_letter(
            self,
            m,
            to.port,
            Letter { long, secured: true, context: to.context, to: to.thread, ..Letter::new(message) },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn message_to(
        &mut self,
        m: &mut Machine,
        port: u32,
        kind: u16,
        words: &[u8],
        long: Vec<u8>,
        from: (u32, u32),
        who: Arc<token::Token>,
        line: Option<(u64, u32)>,
    ) -> u32 {
        let (id, n) = (self.new_id(), words.len() as u16);
        let b = Bytes::new().u16(n).u16(n + 0x28).u16(kind).u16(0).u64(from.0 as u64).u64(from.1 as u64).u32(id).u32(0);
        let nr = line.map_or(0, |l| self.count(l.1));
        drop_letter(
            self,
            m,
            port,
            Letter {
                long,
                secured: true,
                line: line.map(|l| l.0),
                nr,
                who: Some(who),
                ..Letter::new(b.u32(id ^ 0x209a_7c4c).u32(0).raw(words).0)
            },
        );
        id
    }
}

pub fn drop_letter(w: &mut Windows, m: &mut Machine, port: u32, l: Letter) {
    hold_things(w, &l);
    let Ok(p) = kind_mut!(w, port, Ob::Port(p) => Arc::make_mut(p)) else { return };
    let all = l.to == 0;
    p.inbox.push_back(l);
    if all {
        ring(w, m, port)
    }
}

pub fn ring(w: &mut Windows, m: &mut Machine, port: u32) {
    if let Ok(Some((iocp, key))) = kind_of!(w, port, Ob::Port(p) => p.bell) {
        w.complete(m, iocp, iocp::Done { key, ..Default::default() })
    }
    if let Ok(p) = kind_mut!(w, port, Ob::Port(p) => p) {
        if p.waitable() {
            let p = Arc::make_mut(p);
            p.signs = p.signs.saturating_add(1);
            w.signal(m, port)
        }
    }
}

pub fn port_gone(w: &mut Windows, m: &mut Machine, id: u32, p: &Port) {
    if let Some((iocp, _)) = p.bell {
        w.unref(m, iocp)
    }
    for t in p.inbox.iter().flat_map(|l| &l.things) {
        w.unref(m, t.handle as u32)
    }
    match &p.peer {
        Peer::Lpc(e) => w.lpc_gone(m, id, e),
        Peer::Line(e) => w.line_gone(m, id, e),
        Peer::Program(_) => w.door_gone(m, id),
        _ => {}
    }
}

/// A request to csrss. After the header come a pointer to captured strings, the API number and the
/// status, and at 0x40 the data.
fn csrss(w: &mut Windows, m: &mut Machine, b: &mut Bytes) -> Result<(), Out> {
    if b.0.len() < 0x40 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let u32_at = |i: usize| b.0.get(i..i + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    let u64_at = |i: usize| u32_at(i) as u64 | (u32_at(i + 4) as u64) << 32;
    let nr = u32_at(0x30);
    let status = match nr {
        0 => {
            let (server, at, len) = (u32_at(0x40), w.near(m, u64_at(0x48)), u32_at(0x50));
            match server {
                3 => {
                    let answer = w.connect_user(m, len as usize)?;
                    m.cpu.write(at, &answer)?;
                    st::SUCCESS
                }
                _ => return unknown(format!("unsupported connection to csrss server {server} with {len} bytes")),
            }
        }
        0x1_001d => {
            if b.0.len() >= 0x138 {
                let o = w.handle(m, u64_at(0x40))?.obj;
                let pid = kind_of!(w, o, Ob::Process(p) => *p)?;
                let wishes = w.procs.get(&pid).map_or(Default::default(), |p| p.wishes);
                wishes.put(b, 0x114);
                if wishes.broken {
                    b.put32(0x34, st::SXS_CANT_GEN_ACTCTX);
                    return Ok(());
                }
            }
            st::SUCCESS
        }
        0x1_001e => w.new_context(m, b)?,
        0x1_0013 => st::OBJECT_NAME_NOT_FOUND,
        0x1_0010 => st::SUCCESS,
        0x1_0012 => st::SUCCESS,
        0x3_0405 => st::SUCCESS,
        0x3_0400 => {
            let e = forbid::leave(w, m, u32_at(0x44));
            b.put32(0x40, e);
            b.put32(0x48, (e == 0) as u32);
            st::SUCCESS
        }
        0x1_000c if u32_at(0x44) & !1 != 0 => st::SYSTEM_SHUTDOWN,
        0x1_000c => {
            w.proc(m).goes_down = (u32_at(0x40), u32_at(0x44));
            st::SUCCESS
        }
        0x1_000d => {
            let (level, flags) = w.proc(m).goes_down;
            b.put32(0x40, level);
            b.put32(0x44, flags);
            st::SUCCESS
        }
        _ => {
            return unknown(format!(
                "unsupported csrss call {}:{} with {} bytes",
                nr >> 16,
                nr & 0xffff,
                b.0.len() - 0x40
            ))
        }
    };
    b.put32(0x34, status);
    Ok(())
}

impl Windows {
    pub fn near(&self, m: &Machine, at: u64) -> u64 {
        at.wrapping_sub(MESSAGES).wrapping_add(self.procs[&m.pid()].messages)
    }
}
