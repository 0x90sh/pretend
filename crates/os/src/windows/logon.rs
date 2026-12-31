//! The part of the security authority that programs reach through SSPI: user names, logon sessions
//! and security packages.

use super::rpc::{Held, In, Ndr, No, Service};
use super::sam::DISABLED;
use super::token::Token;
use super::*;

pub const LOGON: Service =
    Service { id: "4f32adc8-6052-4a04-8701-293ccf2096f0", name: "logon service", port: "lsasspirpc", call };

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        0 => Ok(o.u32s(&[0, 0xd]).raw(&w.rpc.add(Held::Logon)).u32(st::SUCCESS)),
        1 => lsa::close(w, a),
        3 => {
            a.handle()?;
            let (n, _) = (a.u32()? as usize, a.u32()?);
            let mut b = Bytes(a.raw(n)?);
            if n < 0x58 && !(n >= 0x50 && matches!(b.0[0x28], 20 | 21)) {
                return Err(No::Garbled);
            }
            let at = |b: &Bytes, i: usize| u32::from_le_bytes(b.0[i..i + 4].try_into().unwrap());
            let mut more = vec![];
            let status = match at(&b, 0x28) {
                20 => {
                    let list: Vec<u8> = sessions(w, m).iter().flat_map(|s| s.id.to_le_bytes()).collect();
                    let to = lend(w, m, &list)?;
                    b.put64(0x40, to);
                    b.put32(0x48, list.len() as u32 / 8);
                    st::SUCCESS
                }
                21 => {
                    let id = u64::from_le_bytes(b.0[0x40..0x48].try_into().unwrap());
                    let who = w.acting(m).user.clone();
                    match sessions(w, m).into_iter().find(|s| s.id == id) {
                        None => st::NO_SUCH_LOGON_SESSION,
                        Some(s) if s.sid != who && !w.elevated(m) => st::ACCESS_DENIED,
                        Some(s) => {
                            let to = lend(w, m, &[])?;
                            let data = s.data(to, w.procs[&m.pid()].bits == 32, &m.sys.world.host);
                            m.cpu.write(to, &data).map_err(|_| No::Garbled)?;
                            b.put64(0x48, to);
                            st::SUCCESS
                        }
                    }
                }
                0 => {
                    let name = b.0.get(0x38..0x38 + at(&b, 0x34) as usize).ok_or(No::Garbled)?;
                    let name = String::from_utf8_lossy(name).to_string();
                    let nr = PACKAGES.iter().find(|p| p.name.eq_ignore_ascii_case(&name));
                    b.put32(0x30, nr.map_or(u32::MAX, |p| p.nr));
                    if nr.is_some() {
                        st::SUCCESS
                    } else {
                        st::NO_SUCH_PACKAGE
                    }
                }
                1 => {
                    let (nr, from) = (at(&b, 0x30), u64::from_le_bytes(b.0[0x38..0x40].try_into().unwrap()));
                    let name = PACKAGES.iter().find(|p| p.nr == nr).map_or("?", |p| p.name);
                    let kind = m.cpu.read_u32(from).map_err(|_| No::Garbled)?;
                    let answer = match (name, kind) {
                        ("Kerberos", 32) if w.procs[&m.pid()].bits == 32 => Err(st::NOT_SUPPORTED),
                        ("Kerberos", 32) => Ok(Bytes::new().u32(kind).u32(1).u64(0)),
                        ("Kerberos", 1 | 14 | 20 | 25) => Ok(Bytes::new().u32(kind).u32(0)),
                        ("MICROSOFT_AUTHENTICATION_PACKAGE_V1_0", 12) => Ok(Bytes::new()),
                        _ => {
                            return Err(No::Unknown(format!("message 1, unsupported request {kind} to package {name}")))
                        }
                    };
                    match answer {
                        Err(s) => b.put32(0x44, s),
                        Ok(x) if x.0.is_empty() => b.put32(0x44, st::SUCCESS),
                        Ok(x) => {
                            let (to, _) = w
                                .alloc_at(m, m.pid(), 0, 0x1000, mm::RESERVE | mm::COMMIT, mm::READWRITE, u64::MAX)
                                .map_err(No::Out)?;
                            m.cpu.write(to, &x.0).map_err(|_| No::Garbled)?;
                            b.put32(0x44, st::SUCCESS);
                            b.put64(0x48, to);
                            b.put32(0x50, x.0.len() as u32)
                        }
                    }
                    st::SUCCESS
                }
                3 => st::SUCCESS,
                4 => {
                    let mut b2 = Bytes(b.0.get(..0x48).ok_or(No::Garbled)?.to_vec());
                    let p = PACKAGES.get(at(&b, 0x40) as usize).filter(|p| !p.dll.is_empty() || p.nr == 0);
                    let Some(p) = p else {
                        b.put32(0x2c, 0x8009_0301);
                        return Ok(o.u32(n as u32).ptr(true).sized(&b.0).u32(st::SUCCESS).raw(&[0; 0x38]));
                    };
                    let dll =
                        if p.dll.is_empty() { String::new() } else { format!("C:\\WINDOWS\\system32\\{}", p.dll) };
                    let texts = [p.name, p.comment, &dll].map(|t| to_wide(&format!("{t}\0")));
                    let (to, _) = w
                        .alloc_at(m, m.pid(), 0, 0x1000, mm::RESERVE | mm::COMMIT, mm::READWRITE, u64::MAX)
                        .map_err(No::Out)?;
                    m.cpu.write(to, &texts.concat()).map_err(|_| No::Garbled)?;
                    let mut from = to;
                    for t in &texts {
                        let len = t.len() as u16;
                        b2 = b2.u16(len - 2).u16(if len > 2 { len } else { 0 }).u32(0).u64(from);
                        from += len as u64
                    }
                    b2 = b2
                        .u32(p.unified as u32)
                        .u32(p.can)
                        .u32((p.nr == 0) as u32)
                        .u32(p.rpc)
                        .u32(1)
                        .u32(p.token)
                        .u32(p.with.len() as u32);
                    b2 = p.with.iter().fold(b2, |b, v| b.u32(*v));
                    b = Bytes(b2.to(n).0[..n].to_vec());
                    st::SUCCESS
                }
                10 | 17 => {
                    let q = |i: usize| b.0.get(i..i + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
                    let (cred, id, what, to, list) =
                        (at(&b, 0x28) == 10, q(0x48) as u32, q(0x50) as u32, q(0x58), q(0x60));
                    if !cred && w.tls.contexts.contains_key(&id) {
                        let status;
                        (status, more) = schannel::ask(w, m, id, what, to, list)?;
                        status
                    } else {
                        ntlm::ask(w, m, cred, id, what, to, list)?
                    }
                }
                f => return Err(No::Unknown(format!("unsupported message {f}"))),
            };
            b.put32(0x2c, status);
            let o = o.u32(n as u32).ptr(true).sized(&b.0);
            if more.is_empty() {
                return Ok(o.u32(0).raw(&[0; 0x38]));
            }
            Ok(o.u32s(&[6, 0, 0, more.len() as u32, 1]).ptr(true).u32(0).sized(&more).align(4).u32s(&[0; 4]))
        }
        4 => schannel::acquire(w, m, a),
        5 => schannel::free(w, a),
        6 => schannel::step(w, m, a),
        7 => schannel::delete(w, a),
        11 => schannel::control(w, a),
        12 => log_on(w, m, a),
        15 => {
            a.handle()?;
            let (_, _, form, how) = (a.u64()?, a.u64()?, a.u16()?, a.u16()?);
            m.event(What::Process { text: format!("queries the user name in format {form}").into() });
            let who = lsa::by_sid(w, &m.sys.world, &w.acting(m).user);
            Ok(match who {
                Some(a) if form == 2 => {
                    let n = match how & 1 {
                        1 => a.name,
                        _ if a.sid == token::sid(5, &[18]) => {
                            format!(r"{}\{}$", m.sys.world.me.group(), m.sys.world.host)
                        }
                        _ => format!("{}\\{}", a.domain, a.name),
                    };
                    o.unicode(&n).name(&n).u32(0).u32(st::SUCCESS)
                }
                _ => o.u16(0).u16(0).ptr(false).u32(0).u32(st::NONE_MAPPED),
            })
        }
        _ => Err(No::Unknown("".into())),
    }
}

fn lend(w: &mut Windows, m: &mut Machine, b: &[u8]) -> Result<u64, No> {
    let (to, _) =
        w.alloc_at(m, m.pid(), 0, 0x1000, mm::RESERVE | mm::COMMIT, mm::READWRITE, u64::MAX).map_err(No::Out)?;
    m.cpu.write(to, &b[..b.len().min(0x1000)]).map_err(|_| No::Garbled)?;
    Ok(to)
}

struct Session {
    id: u64,
    name: String,
    domain: String,
    package: &'static str,
    /// Logon type: 0 system, 2 interactive, 3 network, 5 service.
    kind: u32,
    seat: u32,
    sid: token::Sid,
    since: u64,
    password: u64,
}

fn sessions(w: &Windows, m: &Machine) -> Vec<Session> {
    let boot = filetime(m.unix()) - m.now() / 100;
    let pc = &m.sys.world;
    let new = |id: u64, (name, domain): (&str, &str), package, kind, seat, sid: token::Sid, at: u64| Session {
        id,
        name: name.into(),
        domain: domain.into(),
        package,
        kind,
        seat,
        sid,
        since: boot + at,
        password: 0,
    };
    let mut own: BTreeMap<u64, Session> = BTreeMap::new();
    let tokens = w.objs.iter().filter_map(|(_, o)| if let Ob::Token(t) = &o.kind { Some(t) } else { None });
    for t in tokens.filter(|t| t.logon > 0x3e7) {
        let Some(who) = lsa::by_sid(w, pc, &t.user) else { continue };
        let kind = if t.primary || t.level != 2 { 2 } else { 3 };
        let halves = if t.user == token::user_sid(&pc.me) { vec![t.logon, t.logon ^ 0x3c] } else { vec![t.logon] };
        for id in halves {
            let s = Session {
                password: boot - (90 * 864_000_000_000),
                ..new(id, (&who.name, &who.domain), "NTLM", kind, 1, t.user.clone(), 90_000_000)
            };
            own.insert(id, s);
        }
    }
    let mut all: Vec<Session> = own.into_values().rev().collect();
    let service = |n: &[u32]| token::sid(5, n);
    let (host, group) = (format!("{}$", pc.host), pc.me.group());
    all.push(new(0x3e5, ("LOCAL SERVICE", "NT AUTHORITY"), "Negotiate", 5, 0, service(&[19]), 60_000_000));
    all.push(new(0x1_1f3c, ("DWM-1", "Window Manager"), "Negotiate", 2, 1, service(&[90, 0, 1]), 58_000_000));
    all.push(new(0x3e4, (&host, &group), "Negotiate", 5, 0, service(&[20]), 55_000_000));
    all.push(new(0xa31c, ("UMFD-1", "Font Driver Host"), "Negotiate", 2, 1, service(&[96, 0, 1]), 52_000_000));
    all.push(new(0xa2ef, ("UMFD-0", "Font Driver Host"), "Negotiate", 2, 0, service(&[96, 0, 0]), 52_000_000));
    all.push(new(0x3e7, (&host, &group), "NTLM", 0, 0, service(&[18]), 45_000_000));
    all
}

impl Session {
    fn data(&self, to: u64, narrow: bool, host: &str) -> Vec<u8> {
        const NEVER: u64 = i64::MAX as u64;
        let word = if narrow { 4 } else { 8 };
        let ptr = |b: Bytes, v: u64| if narrow { b.u32(v as u32) } else { b.u64(v) };
        let len = if narrow { 0xb8 } else { 0x110 };
        let server = if self.password != 0 { host } else { "" };
        let mut rest = self.sid.bytes();
        let mut text = |t: &str, zero: bool| {
            let at = to + (len + rest.len()) as u64;
            let n = to_wide(t).len() as u16;
            rest.extend(to_wide(t));
            if zero {
                rest.extend([0, 0])
            }
            (n, if zero { n + 2 } else { 0 }, at)
        };
        let some = |t: &str| !t.is_empty();
        let [name, domain, package, server] =
            [&self.name, &self.domain, self.package, server].map(|t| text(t, some(t)));
        let [dns, upn] = [text("", false), text("", false)];
        let script = text("", true);
        let none = text("", false);
        let uni = |b: Bytes, (n, room, at): (u16, u16, u64)| ptr(b.pad(word).u16(n).u16(room).pad(word), at);
        let b = Bytes::new().u32(len as u32).u64(self.id);
        let b = [name, domain, package].into_iter().fold(b, uni).u32(self.kind).u32(self.seat);
        let b = ptr(b, to + len as u64).pad(8).u64(self.since);
        let flags = if self.password != 0 { 0x8120 } else { 0 };
        let b = [server, dns, upn].into_iter().fold(b, uni).u32(flags).pad(8).u64(0).u64(0).u32(0).pad(8);
        let b = [script, none, none, none].into_iter().fold(b, uni).pad(8);
        let end = if self.password != 0 { [NEVER, NEVER, self.password, self.password, NEVER] } else { [0; 5] };
        end.iter().fold(b, |b, v| b.u64(*v)).to(len).raw(&rest).0
    }
}

/// Logs on with a name and a password. This only works for accounts the program has created, since
/// the password of the default user is unknown.
fn log_on(w: &mut Windows, m: &mut Machine, a: &mut In) -> Result<Ndr, No> {
    a.handle()?;
    let (_, _) = (a.u64()?, a.u64()?);
    a.u32()?;
    if a.ptr()? {
        a.ansi()?;
    }
    let (how, _) = (a.u16()?, a.u32()?);
    a.u32()?;
    let at = a.u64()?;
    let b = if a.ptr()? {
        let n = a.u32()? as usize;
        a.raw(n)?
    } else {
        vec![]
    };
    let kind = b.get(..4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    if !matches!(kind, 2 | 7) {
        return Err(No::Unknown(format!("unsupported form of logon {kind}")));
    }
    let narrow = w.procs[&m.pid()].bits == 32;
    let text = |nr: usize| -> Option<String> {
        let i = if narrow { 4 + nr * 8 } else { 8 + nr * 16 };
        let len = u16::from_le_bytes(b.get(i..i + 2)?.try_into().unwrap()) as usize;
        let from = match narrow {
            true => u32::from_le_bytes(b.get(i + 4..i + 8)?.try_into().unwrap()) as u64,
            false => u64::from_le_bytes(b.get(i + 8..i + 16)?.try_into().unwrap()),
        };
        // either a pointer into the buffer or an offset from its start
        let from = from.checked_sub(at).unwrap_or(from) as usize;
        Some(from_wide(b.get(from..from.checked_add(len)?)?))
    };
    let (Some(domain), Some(user), Some(word)) = (text(0), text(1), text(2)) else { return Err(No::Garbled) };
    let person = w.sam.people.iter().find(|p| p.name.eq_ignore_ascii_case(&user)).cloned();
    let (status, why, said) = match &person {
        None => (st::LOGON_FAILURE, st::NO_SUCH_USER, "unknown user"),
        Some(p) if p.password.as_ref() != Some(&word) => (st::LOGON_FAILURE, st::WRONG_PASSWORD, "wrong password"),
        Some(p) if p.flags & DISABLED != 0 => {
            (st::ACCOUNT_RESTRICTION, st::ACCOUNT_DISABLED, "the account is disabled")
        }
        Some(_) if how == 5 => (st::LOGON_TYPE_NOT_GRANTED, 0, "the account is not allowed to run services"),
        Some(_) => (st::SUCCESS, 0, "correct"),
    };
    let who = if domain.is_empty() || domain == "." { user } else { format!("{domain}\\{user}") };
    m.event(What::Process { text: format!("logs on as {who} with the password {word:?}: {said}").into() });
    let o = Ndr::new().u32(why).align(8).u64(0).u32(0);
    let Some(p) = person.filter(|_| status == st::SUCCESS) else {
        return Ok(o.u32s(&[0, 0]).align(8).u64(0).raw(&[0; 0x30]).u32(status));
    };
    w.luid += 1;
    let logon = w.luid;
    let mut token = Token::user(&m.sys.world.me, logon);
    let own = std::mem::replace(&mut token.user, token::in_own(&m.sys.world.me, p.rid));
    let admin = w.sam.groups.iter().any(|g| !g.own && g.rid == 544 && g.members.contains(&token.user));
    if !admin {
        let admins = [token::sid(5, &[114]), token::sid(5, &[32, 544])];
        token.groups.retain(|g| !admins.contains(&g.0))
    }
    if token.owner == own {
        token.owner = token.user.clone()
    }
    token.primary = how != 3;
    token.level = if how == 3 { 2 } else { 0 };
    let token = w.add_token(token);
    let h = w.new_handle(m, token, if how == 3 { 0xe } else { 0xf_01ff }, 0);
    Ok(o.u32s(&[logon as u32, (logon >> 32) as u32]).align(8).u64(h).raw(&[0; 0x30]).u32(status))
}

pub fn package(name: &str) -> &'static Package {
    PACKAGES.iter().find(|p| p.name == name).expect("one of the list")
}

pub struct Package {
    pub name: &'static str,
    nr: u32,
    pub comment: &'static str,
    dll: &'static str,
    pub can: u32,
    pub rpc: u32,
    pub token: u32,
    with: &'static [u32],
    unified: bool,
}

#[allow(clippy::too_many_arguments)]
const fn row(
    name: &'static str,
    nr: u32,
    comment: &'static str,
    dll: &'static str,
    can: u32,
    rpc: u32,
    token: u32,
    with: &'static [u32],
) -> Package {
    Package { name, nr, comment, dll, can, rpc, token, with, unified: nr == 9 || nr == 12 }
}

const TLS: &[u32] = &[6, 0x59, 0x54, 0x52, 0x5b, 0x5e, 0x66, 0x22, 0x67, 0x68, 0x71, 0x6b, 0x75, 0x76];
const SCHANNEL: &str = "Schannel Security Package";
const PACKAGES: &[Package] = &[
    row("Negotiate", 0, "Microsoft Package Negotiator", "", 0x0088_3bb3, 9, 0x1_00ff, &[0xa, 0, 0x1e]),
    row("NegoExtender", 1, "NegoExtender Security Package", "negoexts.DLL", 0x0091_3913, 0x1e, 0x2ee0, &[]),
    row("Kerberos", 2, "Microsoft Kerberos V1.0", "kerberos.DLL", 0x038f_3bbf, 0x10, 0xffff, &[0xd, 0x1e]),
    row("NTLM", 3, "NTLM Security Package", "msv1_0.DLL", 0x0388_2b37, 0xa, 0xb48, &[0x10, 0x1e]),
    row("TSSSP", 4, "TS Service Security Package", "tspkg.DLL", 0x0081_0230, 0x16, 0x32c8, &[]),
    row("pku2u", 5, "PKU2U Security Package", "pku2u.DLL", 0x00a1_1113, 0x1f, 0x2ee0, &[]),
    row("CloudAP", 6, "Cloud AP Security Package", "cloudAP.DLL", 0x0060_2000, 0x24, 0, &[]),
    row("WDigest", 7, "Digest Authentication for Windows", "wdigest.DLL", 0x0080_0304, 0x15, 0x1000, &[]),
    row("Schannel", 8, SCHANNEL, "schannel.DLL", 0x0041_07b3, 0xe, 0x6000, TLS),
    row("Microsoft Unified Security Protocol Provider", 9, SCHANNEL, "schannel.DLL", 0x0041_07b3, 0xe, 0x6000, TLS),
    row("SFAP", 10, "Web Defense SFAP", "sfapm.DLL", 0x0001_0200, 0xffff, 0, &[]),
    row("MICROSOFT_AUTHENTICATION_PACKAGE_V1_0", 11, "", "", 0, 0, 0, &[]),
    row("Default TLS SSP", 12, SCHANNEL, "schannel.DLL", 0x0041_07b3, 0xe, 0x6000, TLS),
];
