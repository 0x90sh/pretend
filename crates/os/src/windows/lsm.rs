//! The local session manager, see [MS-TSTS]. Session 0 belongs to the services and session 1 to the
//! interactive user; there are no remote sessions.

use super::rpc::{Held, In, Ndr, No, Service};
use super::*;

const PORT: &str = "LSMApi";
pub const SESSIONS: Service =
    Service { id: "484809d6-4239-471b-b5bc-61df8c23ac48", name: "sessions", port: PORT, call: session };
pub const LISTS: Service =
    Service { id: "88143fd0-c28d-4b2b-8fef-8d882f6a9390", name: "session list", port: PORT, call: lists };
pub const NOTES: Service =
    Service { id: "11899a43-2b68-4a76-92e3-a3d6ad8c26ce", name: "session notifications", port: PORT, call: notes };
pub const CHANGES: Service =
    Service { id: "c2d15ccf-a416-46dc-ba58-4624ac7a9123", name: "session changes", port: PORT, call: changes };
pub const PUBLIC: Service = Service {
    id: "e3907f22-c899-44e7-9d11-9d8b3d924832",
    name: "public session information",
    port: PORT,
    call: public,
};

pub const ONE: Service =
    Service { id: "53825514-1183-4934-a0f4-cfdc51c3389b", name: "single session", port: PORT, call: one };

pub const TOKENS: Service =
    Service { id: "11f25515-c879-400a-989e-b074d5f092fe", name: "session tokens", port: PORT, call: tokens };

const ACTIVE: u32 = 0;
const DISCONNECTED: u32 = 4;
const NOT_FOUND: u32 = 0x8007_0002;
const BAD: u32 = 0x8007_0057;
const NOT_ALLOWED: u32 = 0x8007_0005;

struct Session {
    id: u32,
    name: &'static str,
    state: u32,
    user: String,
    domain: String,
    since: u64,
}

fn all(m: &Machine) -> [Session; 2] {
    let boot = filetime(m.unix()) - m.now() / 100;
    [
        Session { id: 0, name: "Services", state: DISCONNECTED, user: String::new(), domain: String::new(), since: 0 },
        Session {
            id: 1,
            name: "Console",
            state: ACTIVE,
            user: m.sys.world.me.user.clone(),
            domain: m.sys.world.me.realm(&m.sys.world.host),
            since: boot + 90_000_000,
        },
    ]
}

fn find(m: &Machine, id: u32) -> Option<Session> {
    all(m).into_iter().find(|s| s.id == if id == u32::MAX { 1 } else { id })
}

fn field(o: Ndr, s: &str, n: usize) -> Ndr {
    let mut w = to_wide(s);
    w.resize(n * 2, 0);
    o.align(2).raw(&w)
}

fn whole(m: &Machine, id: u32) -> Ndr {
    let o = Ndr::new().u32(1).u32(1);
    let Some(s) = find(m, id) else { return o.raw(&[0; 192]).u32(NOT_FOUND) };
    // 1 means unlocked, and the state of the services session is unknown
    let o = o.u32(s.state).u32(if s.id == 0 { u32::MAX } else { 1 });
    let o = field(field(field(o, s.name, 33), &s.domain, 18), &s.user, 21);
    o.u64(s.since).u64(0).u64(s.since).u64(0).u32(0).ptr(false).u32(0)
}

fn session(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        0 => Ok(match a.u32().map(|id| find(m, id))? {
            Some(s) => o.raw(&w.rpc.add(Held::Session(s.id))).u32(0),
            None => o.raw(&[0; 20]).u32(NOT_FOUND),
        }),
        1 => {
            let h = a.handle()?;
            Ok(o.raw(&[0; 20]).u32(if w.rpc.remove(&h).is_some() { 0 } else { BAD }))
        }
        3 => {
            let h = a.handle()?;
            let there = matches!(w.rpc.get(&h), Some(Held::Session(_)));
            if there {
                m.event(What::Process { text: "requests to disconnect the session".into() });
                w.partial(m, "a disconnected session continues as before")
            }
            Ok(o.u32(if there { 0 } else { BAD }))
        }
        5..=8 | 10 => {
            let s = match w.rpc.get(&a.handle()?) {
                Some(Held::Session(id)) => find(m, *id),
                _ => None,
            };
            let Some(s) = s else {
                let empty = [8, 4, 4, 0, 0, 24][op as usize - 5];
                return Ok(o.raw(&vec![0; empty]).u32(BAD));
            };
            Ok(match op {
                5 => o.ptr(true).text(&s.user).ptr(true).text(&s.domain),
                6 => o.ptr(true).text(s.name),
                7 => o.u32(s.state),
                8 => return Ok(o.u32(1)),
                _ => o.u64(s.since).u64(0).u64(s.since),
            }
            .u32(0))
        }
        9 => {
            let h = a.handle()?;
            let (title, text) = (a.text()?, a.text()?);
            let (_, stays, goes_on) = (a.u32()?, a.u32()?, a.u32()? != 0);
            let Some(Held::Session(id)) = w.rpc.get(&h).cloned() else { return Ok(o.u32s(&[0, BAD])) };
            m.event(What::Process { text: format!("shows a message to session {id}: {title:?}, {text:?}").into() });
            if !goes_on {
                w.partial(m, "a WTSSendMessage message has no user to answer it, so it stays until its timeout or OK is pressed immediately")
            }
            // IDASYNC, IDTIMEOUT, IDOK
            Ok(o.u32(if goes_on {
                32_001
            } else if stays != 0 {
                32_000
            } else {
                1
            })
            .u32(0))
        }
        12 => {
            let Some(s) = a.u32().map(|id| find(m, id))? else { return Ok(o.raw(&[0; 48]).u32(NOT_FOUND)) };
            let o = o.ptr(true).ptr(true).ptr(true).u32(s.state).u32(0).u64(s.since).u64(0).u64(s.since);
            Ok(o.text(&s.user).text(&s.domain).text(s.name).u32(0))
        }
        15 => Ok(o.u32s(&[1, 0, 0])),
        16 => Ok(match a.u32().map(|id| find(m, id))? {
            Some(s) => o.u32(kind(s.id)).u32(0),
            None => o.u32(0).u32(NOT_FOUND),
        }),
        17 => {
            let (id, level) = (a.u32()?, a.u32()?);
            if level != 1 {
                return Err(No::Unknown(format!("unsupported level {level}")));
            }
            Ok(whole(m, id))
        }
        18 => Ok(Ndr::new().u8(0).u32(if find(m, a.u32()?).is_some() { 0 } else { NOT_FOUND })),
        _ => Err(No::Unknown("".into())),
    }
}

fn head(o: Ndr, n: usize) -> Ndr {
    o.ptr(true).u32(n as u32)
}

fn short(o: Ndr, s: &Session) -> Ndr {
    field(o.u32(s.id).u32(s.state), s.name, 33).align(4)
}

fn lists(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let (o, all) = (Ndr::new(), all(m));
    let count = all.len() as u32;
    match op {
        0 => Ok(o.raw(&w.rpc.add(Held::Sessions)).u32(0)),
        1 => {
            let h = a.handle()?;
            Ok(o.raw(&[0; 20]).u32(if w.rpc.remove(&h).is_some() { 0 } else { BAD }))
        }
        5 | 9 => {
            let (h, level) = (a.handle()?, a.u32()?);
            if !matches!(w.rpc.get(&h), Some(Held::Sessions)) {
                return Ok(o.u32s(&[0, 0, BAD]));
            }
            if !(1..=2).contains(&level) {
                return Err(No::Unknown(format!("unsupported level {level}")));
            }
            let o = all.iter().fold(head(o, all.len()), |o, s| {
                let o = short(o.u32(level).u32(level), s);
                if level == 1 {
                    o
                } else {
                    o.u32(0).u8(0).align(4).raw(&[0; 16])
                }
            });
            Ok(o.u32(count).u32(0))
        }
        8 => {
            let (_, most) = (a.u16()?, a.u32()?);
            let n = count.min(most);
            let o = o.ptr(true).u32(n);
            Ok(all.iter().take(n as usize).fold(o, |o, s| o.u32(s.id)).u32(n).u32(0))
        }
        10 => {
            let level = a.u32()?;
            if !(1..=2).contains(&level) {
                return Ok(o.u32s(&[1, 0, 0, BAD]));
            }
            let o = all.iter().fold(head(o.u32(level), all.len()), |o, s| {
                let o = short(o.u32(level).u32(level), s);
                if level == 1 {
                    return o;
                }
                ["", &s.user, &s.domain, ""].iter().fold(o.u32(s.id), |o, t| field(o, t, 33)).align(4)
            });
            Ok(o.u32(count).u32(0))
        }
        11 => {
            if a.u32()? != 1 {
                return Ok(o.u32s(&[0, 0, BAD]));
            }
            let texts = |s: &Session| {
                [
                    (34, s.name.to_string()),
                    (257, String::new()),
                    (257, s.user.to_string()),
                    (257, s.domain.clone()),
                    (257, String::new()),
                ]
            };
            let o = all
                .iter()
                .fold(head(o, all.len()), |o, s| (0..5).fold(o.u32s(&[1, 1, s.id, s.state, s.id]), |o, _| o.ptr(true)));
            let o = all.iter().flat_map(texts).fold(o, |o, (room, t)| {
                let b = to_wide(&(t + "\0"));
                o.u32s(&[room, 0, b.len() as u32 / 2]).raw(&b)
            });
            Ok(o.u32(count).u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}

fn notes(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        1 => match a.u32()? {
            id if find(m, id).is_none() => Ok(o.raw(&[0; 20]).u32(NOT_FOUND)),
            _ => Ok(o.raw(&w.rpc.add(Held::Sessions)).u32(0)),
        },
        2 => {
            let h = a.handle()?;
            match w.rpc.get(&h) {
                Some(Held::Sessions) => Err(No::Later(h)),
                _ => Ok(o.u32s(&[0, 0, BAD])),
            }
        }
        3 => {
            let h = a.handle()?;
            Ok(o.raw(&[0; 20]).u32(if w.rpc.remove(&h).is_some() { 0 } else { BAD }))
        }
        _ => Err(No::Unknown("".into())),
    }
}

fn changes(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    match op {
        0 => {
            a.u32()?;
            Ok(Ndr::new().raw(&w.rpc.add(Held::Sessions)).u32(0))
        }
        1 | 2 => notes(w, m, op + 1, a),
        _ => Err(No::Unknown("".into())),
    }
}

fn public(_: &mut Windows, _: &mut Machine, _: u32, _: &mut In) -> Result<Ndr, No> {
    Err(No::Unknown("".into()))
}

fn one(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    match op {
        0 => Ok(Ndr::new().u8(0).u32(0)),
        1 => Ok(Ndr::new().ptr(true).text("Console").u32(0)),
        2 => Ok(whole(m, a.u32()?)),
        3 => Ok(match find(m, a.u32()?) {
            Some(s) => Ndr::new().u32(kind(s.id)).u32(0),
            None => Ndr::new().u32(0).u32(NOT_FOUND),
        }),
        4 => Ok(Ndr::new().u32(kind(w.session(m.pid()))).u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}

fn kind(session: u32) -> u32 {
    if session == 0 {
        1
    } else {
        3
    }
}

fn tokens(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    match (op, w.acting(m).user == token::sid(5, &[18])) {
        (0, false) => {
            a.u32()?;
            Ok(Ndr::new().u32s(&[0, 0]).u32(NOT_ALLOWED))
        }
        _ => Err(No::Unknown("".into())),
    }
}
