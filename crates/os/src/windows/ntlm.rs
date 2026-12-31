//! NTLM and Negotiate for SSPI, see [MS-NLMP] and [MS-SPNG]. The handshake runs here in the security
//! authority; the real `msv1_0.dll` then receives the session key and signs and encrypts inside the
//! program.

use super::rpc::{Ndr, No};
use super::schannel::{sec, Buffer, End, TOKEN};
use super::*;
use crate::tls::hash::Hash;
use pretend_keep::Keep;

pub const NEGOTIATE: u64 = 0;
const KERBEROS: u64 = 2;
pub const NTLM: u64 = 3;

#[derive(Clone, Keep)]
struct Who {
    user: String,
    domain: String,
    hash: [u8; 16],
}

#[derive(Clone, Keep)]
pub struct Cred {
    pid: u32,
    package: u64,
    who: Option<Who>,
}

#[derive(Clone, Keep)]
pub struct Context {
    pid: u32,
    server: bool,
    wrapped: bool,
    negotiate: bool,
    wishes: u32,
    flags: u32,
    first: Vec<u8>,
    second: Vec<u8>,
    key: [u8; 16],
    token: Option<Arc<token::Token>>,
    name: String,
    ways: Vec<u8>,
    last: bool,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    pub creds: BTreeMap<u32, Cred>,
    pub contexts: BTreeMap<u32, Context>,
}

impl State {
    pub fn end(&mut self, pid: u32) {
        self.creds.retain(|_, c| c.pid != pid);
        self.contexts.retain(|_, c| c.pid != pid)
    }
}

mod has {
    pub const UNICODE: u32 = 1;
    pub const OEM: u32 = 2;
    pub const TARGET: u32 = 4;
    pub const SIGN: u32 = 0x10;
    pub const SEAL: u32 = 0x20;
    pub const LM_KEY: u32 = 0x80;
    pub const NTLM: u32 = 0x200;
    pub const NOBODY: u32 = 0x800;
    pub const NAMES: u32 = 0x3000;
    pub const LOCAL: u32 = 0x4000;
    pub const ALWAYS_SIGN: u32 = 0x8000;
    pub const IS_SERVER: u32 = 0x2_0000;
    pub const EXTENDED: u32 = 0x8_0000;
    pub const IDENTIFY: u32 = 0x10_0000;
    pub const TARGET_INFO: u32 = 0x80_0000;
    pub const VERSION: u32 = 0x200_0000;
    pub const BITS_128: u32 = 0x2000_0000;
    pub const EXCHANGE: u32 = 0x4000_0000;
    pub const BITS_56: u32 = 0x8000_0000;
}

/// Context requirements a program can ask for, with the same values on both sides. Only for
/// `INTEGRITY`, `IDENTIFY` and `NOBODY` does a server use different ones.
const REPLAY: u32 = 4;
const SEQUENCE: u32 = 8;
const SECRET: u32 = 0x10;
const DATAGRAM: u32 = 0x400;
const CONNECTION: u32 = 0x800;
const INTEGRITY: u32 = 0x1_0000;
const IDENTIFY: u32 = 0x2_0000;
const NOBODY: u32 = 0x4_0000;

const MARK: &[u8] = b"NTLMSSP\0";
const MOST: usize = 10_000;

fn md4(data: &[u8]) -> [u8; 16] {
    let mut b = data.to_vec();
    b.push(0x80);
    b.resize((b.len() + 8).next_multiple_of(64) - 8, 0);
    b.extend((data.len() as u64 * 8).to_le_bytes());
    let mut s = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for block in b.chunks(64) {
        let x: Vec<u32> = block.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        let [mut a, mut b, mut c, mut d] = s;
        for i in 0..48 {
            let (f, k, turn) = match i / 16 {
                0 => (b & c | !b & d, i, [3, 7, 11, 19]),
                1 => ((b & c | b & d | c & d).wrapping_add(0x5a82_7999), i % 4 * 4 + i / 4 % 4, [3, 5, 9, 13]),
                _ => (
                    (b ^ c ^ d).wrapping_add(0x6ed9_eba1),
                    [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][i % 16],
                    [3, 9, 11, 15],
                ),
            };
            let n = a.wrapping_add(f).wrapping_add(x[k]).rotate_left(turn[i % 4]);
            (a, b, c, d) = (d, n, b, c)
        }
        for (s, v) in s.iter_mut().zip([a, b, c, d]) {
            *s = s.wrapping_add(v)
        }
    }
    std::array::from_fn(|i| s[i / 4].to_le_bytes()[i % 4])
}

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize)
    }
    let (mut i, mut j) = (0u8, 0u8);
    let mut next = || {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        s[s[i as usize].wrapping_add(s[j as usize]) as usize]
    };
    data.iter().map(|b| b ^ next()).collect()
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    Hash::Md5.mac(key, parts).try_into().unwrap()
}

/// Signs the SPNEGO mechanism list, the first signed message in each direction.
fn sign(key: &[u8; 16], server: bool, what: &[u8]) -> Vec<u8> {
    let way = if server { "server-to-client" } else { "client-to-server" };
    let of = |kind: &str| {
        Hash::Md5.of(&[&key[..], format!("session key to {way} {kind} key magic constant\0").as_bytes()].concat())
    };
    let sum = mac(&of("signing"), &[&[0; 4], what]);
    Bytes::new().u32(1).raw(&rc4(&of("sealing"), &sum[..8])).u32(0).0
}

fn element(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (n, at) = match *b.get(1)? {
        n if n < 0x80 => (n as usize, 2),
        0x81 => (*b.get(2)? as usize, 3),
        0x82 => (u16::from_be_bytes(b.get(2..4)?.try_into().unwrap()) as usize, 4),
        _ => return None,
    };
    Some((b[0], b.get(at..at + n)?, &b[at + n..]))
}

fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let head = match n {
        0..0x80 => vec![tag, n as u8],
        0x80..0x100 => vec![tag, 0x81, n as u8],
        _ => vec![tag, 0x82, (n >> 8) as u8, n as u8],
    };
    [&head, body].concat()
}

const SPNEGO: &[u8] = &[6, 6, 0x2b, 6, 1, 5, 5, 2];
const WAY_NTLM: &[u8] = &[6, 0xa, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 0xa];
/// Mechanism OIDs: Kerberos in the misspelled form of early Windows versions, Kerberos, NEGOEX.
const WAYS: &[u8] = b"\x06\x09\x2a\x86\x48\x82\xf7\x12\x01\x02\x02\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x1e";

#[derive(Default)]
struct Outer {
    ways: Vec<u8>,
    inner: Vec<u8>,
}

fn unwrap(b: &[u8]) -> Option<Outer> {
    let (tag, body, _) = element(b)?;
    let list = match tag {
        0x60 => element(body.strip_prefix(SPNEGO)?)?.1,
        0xa1 => body,
        _ => return None,
    };
    let (_, mut rest, _) = element(list)?;
    let mut o = Outer::default();
    while let Some((part, body, next)) = element(rest) {
        match (tag, part) {
            (0x60, 0xa0) => o.ways = body.to_vec(),
            (_, 0xa2) => o.inner = element(body)?.1.to_vec(),
            _ => {}
        }
        rest = next
    }
    Some(o)
}

fn answer(state: u8, way: bool, inner: &[u8], sign: Option<Vec<u8>>) -> Vec<u8> {
    let mut b = vec![0xa0, 3, 0xa, 1, state];
    if way {
        b.extend(wrap(0xa1, WAY_NTLM))
    }
    if !inner.is_empty() {
        b.extend(wrap(0xa2, &wrap(4, inner)))
    }
    if let Some(s) = sign {
        b.extend(wrap(0xa3, &wrap(4, &s)))
    }
    wrap(0xa1, &wrap(0x30, &b))
}

fn field(b: &[u8], at: usize) -> Option<&[u8]> {
    let n = u16::from_le_bytes(b.get(at..at + 2)?.try_into().unwrap()) as usize;
    let from = u32::from_le_bytes(b.get(at + 4..at + 8)?.try_into().unwrap()) as usize;
    b.get(from..from.checked_add(n)?)
}

fn number(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
}

fn pairs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut v = vec![];
    while let Some(head) = b.first_chunk::<4>() {
        let (kind, n) = (u16::from_le_bytes([head[0], head[1]]), u16::from_le_bytes([head[2], head[3]]) as usize);
        let Some(body) = b.get(4..4 + n).filter(|_| kind != 0) else { break };
        v.push((kind, body));
        b = &b[4 + n..]
    }
    v
}

fn message(
    kind: u32,
    fields: &[&[u8]],
    fixed: impl Fn(&dyn Fn(usize) -> [u8; 8]) -> Vec<u8>,
    order: &[usize],
) -> Vec<u8> {
    let size = fixed(&|_| [0; 8]).len() + 12;
    let place = |i: usize| {
        let before: usize = order.iter().take_while(|k| **k != i).map(|k| fields[*k].len()).sum();
        let n = (fields[i].len() as u16).to_le_bytes();
        let at = ((size + before) as u32).to_le_bytes();
        [n[0], n[1], n[0], n[1], at[0], at[1], at[2], at[3]]
    };
    let body: Vec<u8> = order.iter().flat_map(|i| fields[*i].to_vec()).collect();
    [MARK, &kind.to_le_bytes(), &fixed(&place), &body].concat()
}

fn version(w: &Windows) -> [u8; 8] {
    let [a, b] = w.sys.build.0.to_le_bytes();
    [10, 0, a, b, 0, 0, 0, 15]
}

pub fn package(name: &str) -> Option<u64> {
    [("Negotiate", NEGOTIATE), ("NTLM", NTLM), ("Kerberos", KERBEROS)]
        .iter()
        .find(|p| p.0.eq_ignore_ascii_case(name))
        .map(|p| p.1)
}

fn identity(m: &mut Machine, at: u64, narrow: bool) -> Result<Option<Who>, Fault> {
    let mut at = at;
    let first = m.cpu.read_u32(at)?;
    if first == 0x201 {
        let p = |i: u64| at + i;
        let text = |m: &mut Machine, i: u64| -> Result<Vec<u8>, Fault> {
            let (from, n) = (m.cpu.read_u32(p(i))?, m.cpu.read_u16(p(i + 4))?);
            m.cpu.read_vec(at + from as u64, n as usize)
        };
        let (user, domain) = (text(m, 12)?, text(m, 20)?);
        let secret = text(m, 28)?;
        let from = number(&secret, 20) as usize;
        let word = secret.get(from..from + number(&secret, 24) as usize).unwrap_or(&[]).to_vec();
        return Ok(who(from_wide(&user), from_wide(&domain), &word));
    }
    let wide = if narrow { 4 } else { 8 };
    if first == 0x200 {
        at += 8
    }
    let mut next = |m: &mut Machine| -> Result<(u64, u32), Fault> {
        let p = m.cpu.read_n(at, wide)?;
        let n = m.cpu.read_u32(at + wide as u64)?;
        at += 2 * wide as u64;
        Ok((p, n))
    };
    let all = [next(m)?, next(m)?, next(m)?];
    let letters = m.cpu.read_u32(at + 4 - wide as u64)?;
    let [user, domain, word] =
        all.map(
            |(p, n)| if p == 0 { Ok(vec![]) } else { m.cpu.read_vec(p, (n.min(1024) << (letters >> 1 & 1)) as usize) },
        );
    let wide = |b: Vec<u8>| if letters & 2 == 0 { to_wide(&String::from_utf8_lossy(&b)) } else { b };
    Ok(who(from_wide(&wide(user?)), from_wide(&wide(domain?)), &wide(word?)))
}

fn who(user: String, domain: String, word: &[u8]) -> Option<Who> {
    (!user.is_empty() || !word.is_empty()).then(|| Who { user, domain, hash: md4(word) })
}

pub fn acquire(w: &mut Windows, m: &mut Machine, package: u64, side: u32, at: u64) -> Result<Ndr, No> {
    let narrow = w.proc(m).bits == 32;
    let at = if narrow { at as u32 as u64 } else { at };
    let who =
        if at == 0 { None } else { identity(m, at, narrow).map_err(|_| No::Out(Out::St(st::ACCESS_VIOLATION)))? };
    if side & 3 == 0 {
        return Ok(schannel::handed(package, 0, sec::UNSUPPORTED));
    }
    let id = w.tls.next();
    let state = Arc::make_mut(&mut w.ntlm);
    if state.creds.len() >= MOST {
        return Err(No::Out(Out::St(st::INSUFFICIENT_RESOURCES)));
    }
    if let Some(w) = &who {
        m.event(What::Net {
            text: format!(r"requests credentials to log on to other computers as {}\{}", w.domain, w.user).into(),
        })
    }
    state.creds.insert(id, Cred { pid: m.pid(), package, who });
    Ok(schannel::handed(package, id, 0))
}

fn far(target: &str) -> bool {
    let host = target.split('/').nth(1).unwrap_or(target).split([':', '@']).next().unwrap();
    host.contains('.') && host.parse::<std::net::Ipv4Addr>().is_err()
}

fn own_service(target: &str, host: &str) -> bool {
    target.is_empty()
        || target
            .split_once('/')
            .is_some_and(|(_, h)| h.eq_ignore_ascii_case("localhost") || h.eq_ignore_ascii_case(host))
}

pub struct Step {
    pub end: End,
    pub context: u32,
    pub package: u64,
    pub attributes: u32,
}

fn stop(status: u32) -> Result<Step, No> {
    Ok(Step { end: End { status, ..End::default() }, context: 0, package: NTLM, attributes: 0 })
}

fn fits(token: &[u8], room: Option<u32>, allocate: bool) -> Result<(), u32> {
    match room {
        Some(n) if (n as usize) < token.len() && !allocate => Err(sec::NO_ROOM),
        _ => Ok(()),
    }
}

fn seed(m: &mut Machine) -> [u8; 32] {
    let mut b = [0; 32];
    b.chunks_mut(8).for_each(|c| c.copy_from_slice(&m.cpu.random().to_le_bytes()));
    b
}

#[allow(clippy::too_many_arguments)]
pub fn step(
    w: &mut Windows,
    m: &mut Machine,
    server: bool,
    cred: u32,
    id: u32,
    target: &str,
    wishes: u32,
    input: &[Buffer],
    room: Option<u32>,
) -> Result<Step, No> {
    let Some(c) =
        w.ntlm.contexts.get(&id).map(|c| c.negotiate).or(w.ntlm.creds.get(&cred).map(|c| c.package == NEGOTIATE))
    else {
        return stop(sec::INVALID_HANDLE);
    };
    if w.ntlm.creds.get(&cred).is_some_and(|c| c.package == KERBEROS) {
        w.partial(m, "Kerberos: the emulated machine is not in a domain, so no tickets are issued");
        return stop(sec::NO_CREDENTIALS);
    }
    if wishes & DATAGRAM != 0 {
        return Err(No::Unknown("connectionless NTLM (datagrams) is not supported".into()));
    }
    let said = input.iter().find(|b| b.kind == TOKEN).map_or(&[][..], |b| &b.data);
    let allocate = wishes & 0x100 != 0;
    match (server, id) {
        (false, 0) => hello(w, m, c, cred, target, wishes, room, allocate),
        (true, 0) => challenge(w, m, c, wishes, said, room, allocate),
        (false, _) => respond(w, m, cred, id, target, said, room, allocate),
        (true, _) => finish(w, m, id, said, room, allocate),
    }
}

fn add(w: &mut Windows, c: Context) -> Result<u32, No> {
    if w.ntlm.contexts.len() >= MOST {
        return Err(No::Out(Out::St(st::INSUFFICIENT_RESOURCES)));
    }
    let id = w.tls.next();
    Arc::make_mut(&mut w.ntlm).contexts.insert(id, c);
    Ok(id)
}

#[allow(clippy::too_many_arguments)]
fn hello(
    w: &mut Windows,
    m: &mut Machine,
    negotiate: bool,
    cred: u32,
    target: &str,
    wishes: u32,
    room: Option<u32>,
    allocate: bool,
) -> Result<Step, No> {
    let own = w.ntlm.creds.get(&cred).is_some_and(|c| c.who.is_none());
    let nobody = wishes & NOBODY != 0;
    let host = m.sys.world.host.clone();
    let names = own && !nobody && !far(target);
    let mut f = has::UNICODE
        | has::OEM
        | has::TARGET
        | has::NTLM
        | has::ALWAYS_SIGN
        | has::EXTENDED
        | has::VERSION
        | has::BITS_128
        | has::BITS_56;
    if !nobody {
        f |= has::SIGN | has::LM_KEY | has::EXCHANGE
    }
    if wishes & SECRET != 0 {
        f |= has::SEAL
    }
    if wishes & IDENTIFY != 0 {
        f |= has::IDENTIFY
    }
    let (domain, pc) = if names { (b"WORKGROUP".to_vec(), host.to_uppercase().into_bytes()) } else { (vec![], vec![]) };
    if names {
        f |= has::NAMES
    }
    let v = version(w);
    let empty = |b: [u8; 8]| if names { b } else { [0; 8] };
    let first =
        message(1, &[&domain, &pc], |at| [&f.to_le_bytes()[..], &empty(at(0)), &empty(at(1)), &v].concat(), &[1, 0]);
    let wrapped = negotiate && own && own_service(target, &host);
    let ways = wrap(0x30, &[WAY_NTLM, WAYS].concat());
    let token = if wrapped {
        let list = wrap(0x30, &[wrap(0xa0, &ways), wrap(0xa2, &wrap(4, &first))].concat());
        wrap(0x60, &[SPNEGO, &wrap(0xa0, &list)].concat())
    } else {
        first.clone()
    };
    if let Err(e) = fits(&token, room, allocate) {
        return stop(e);
    }
    let mut attributes = wishes & (REPLAY | SEQUENCE | SECRET | CONNECTION | INTEGRITY | IDENTIFY | NOBODY);
    if wishes & SECRET != 0 {
        attributes |= INTEGRITY
    }
    if negotiate {
        attributes = 0x1000
    }
    let id = add(
        w,
        Context {
            pid: m.pid(),
            server: false,
            wrapped,
            negotiate,
            wishes,
            flags: f,
            first,
            second: vec![],
            key: [0; 16],
            token: None,
            name: String::new(),
            ways,
            last: false,
        },
    )?;
    Ok(Step {
        end: End { status: sec::CONTINUE, token, ..End::default() },
        context: id,
        package: if negotiate { NEGOTIATE } else { NTLM },
        attributes,
    })
}

fn challenge(
    w: &mut Windows,
    m: &mut Machine,
    negotiate: bool,
    wishes: u32,
    said: &[u8],
    room: Option<u32>,
    allocate: bool,
) -> Result<Step, No> {
    let outer = if negotiate && !said.starts_with(MARK) { unwrap(said) } else { None };
    let (wrapped, ways) = (outer.is_some(), outer.as_ref().map_or(vec![], |o| o.ways.clone()));
    let first = outer.map_or(said.to_vec(), |o| o.inner);
    if wrapped && first.is_empty() {
        return Err(No::Unknown("SPNEGO without an initial NTLM message is not supported".into()));
    }
    if !first.starts_with(MARK) || number(&first, 8) != 1 {
        return stop(sec::INVALID_TOKEN);
    }
    let host = m.sys.world.host.to_uppercase();
    let asked = number(&first, 12);
    let mut f = asked & !(has::OEM | has::LM_KEY | has::NAMES | 0x40);
    if f & has::UNICODE == 0 {
        return Err(No::Unknown("NTLM with single-byte characters is not supported".into()));
    }
    f |= has::IS_SERVER | has::TARGET_INFO;
    let local = asked & has::NAMES == has::NAMES && field(&first, 24) == Some(host.as_bytes());
    if local {
        f |= has::LOCAL
    }
    let id = w.tls.next();
    let name = to_wide(&host);
    let dns = to_wide(&m.sys.world.host);
    let now = (m.unix() / 100 + 116_444_736_000_000_000).to_le_bytes();
    let mut info = vec![];
    for (kind, v) in [(2u16, &name[..]), (1, &name), (4, &dns), (3, &dns), (7, &now), (0, &[])] {
        info.extend(kind.to_le_bytes());
        info.extend((v.len() as u16).to_le_bytes());
        info.extend(v)
    }
    let nonce = &seed(m)[..8];
    let back = if local { id as u64 } else { 0 }.to_le_bytes();
    let v = version(w);
    let second =
        message(2, &[&name, &info], |at| [&at(0)[..], &f.to_le_bytes(), nonce, &back, &at(1), &v].concat(), &[0, 1]);
    let token = if wrapped { answer(1, true, &second, None) } else { second.clone() };
    if let Err(e) = fits(&token, room, allocate) {
        return stop(e);
    }
    let attributes = REPLAY | SEQUENCE | wishes & CONNECTION | if f & has::SEAL != 0 { SECRET } else { 0 };
    let c = Context {
        pid: m.pid(),
        server: true,
        wrapped,
        negotiate,
        wishes,
        flags: f,
        first,
        second,
        key: [0; 16],
        token: None,
        name: String::new(),
        ways,
        last: false,
    };
    if w.ntlm.contexts.len() >= MOST {
        return Err(No::Out(Out::St(st::INSUFFICIENT_RESOURCES)));
    }
    Arc::make_mut(&mut w.ntlm).contexts.insert(id, c);
    Ok(Step {
        end: End { status: sec::CONTINUE, token, ..End::default() },
        context: id,
        package: if negotiate { NEGOTIATE } else { NTLM },
        attributes,
    })
}

#[allow(clippy::too_many_arguments)]
fn respond(
    w: &mut Windows,
    m: &mut Machine,
    cred: u32,
    id: u32,
    target: &str,
    said: &[u8],
    room: Option<u32>,
    allocate: bool,
) -> Result<Step, No> {
    let c = w.ntlm.contexts[&id].clone();
    if c.server {
        return stop(sec::INVALID_HANDLE);
    }
    if c.last {
        let mut s = done(w, m, id, &c, vec![]);
        s.attributes = c.attributes();
        return Ok(s);
    }
    let second = if c.wrapped { unwrap(said).map_or(vec![], |o| o.inner) } else { said.to_vec() };
    if !second.starts_with(MARK) || number(&second, 8) != 2 || second.len() < 48 {
        return stop(sec::INVALID_TOKEN);
    }
    let f = number(&second, 20) & !(has::IS_SERVER | has::NAMES);
    let seed = seed(m);
    let mine: [u8; 16] = seed[..16].try_into().unwrap();
    let back = number(&second, 32);
    let who = w.ntlm.creds.get(&cred).and_then(|c| c.who.clone());
    let me = w.acting(m);
    let local = f & has::LOCAL != 0
        && who.is_none()
        && w.ntlm.contexts.get(&back).is_some_and(|s| s.server && s.token.is_none());
    let host = m.sys.world.host.to_uppercase();
    let user = who.clone().unwrap_or_else(|| {
        let a = lsa::by_sid(w, &m.sys.world, &me.user);
        // the password of the user is unknown, so its hash is derived from the seed of the machine
        let hash = Hash::Md5
            .of(&[&b"password of the user"[..], &m.sys.world.me.chance.to_le_bytes()].concat())
            .try_into()
            .unwrap();
        a.map_or(Who { user: String::new(), domain: String::new(), hash }, |a| Who {
            user: a.name,
            domain: a.domain,
            hash,
        })
    });
    let nobody = c.wishes & NOBODY != 0;
    let third = |key: &[u8], names: [&[u8]; 3], lm: &[u8], nt: &[u8], sum: [u8; 16]| {
        let v = version(w);
        let f = if nobody { f | has::NOBODY } else { f };
        let parts: [&[u8]; 6] = [lm, nt, names[0], names[1], names[2], key];
        message(
            3,
            &parts,
            |at| [&at(0)[..], &at(1), &at(2), &at(3), &at(4), &at(5), &f.to_le_bytes(), &v, &sum].concat(),
            &[2, 3, 4, 0, 1, 5],
        )
    };
    let (inner, key) = if local {
        (third(&[], [&[]; 3], &[], &[], [0; 16]), mine)
    } else if nobody {
        (third(&[], [&[]; 3], &[0], &[], [0; 16]), [0; 16])
    } else {
        let words = to_wide(&format!("{}{}", user.user.to_uppercase(), user.domain));
        let v2 = mac(&user.hash, &[&words]);
        let nonce = &second[24..32];
        let info = if f & has::TARGET_INFO != 0 { pairs(field(&second, 40).unwrap_or(&[])) } else { vec![] };
        let time = info.iter().find(|p| p.0 == 7).map(|p| p.1.to_vec());
        let chance = &seed[16..24];
        let mut list = vec![];
        let mut put = |kind: u16, v: &[u8]| {
            list.extend(kind.to_le_bytes());
            list.extend((v.len() as u16).to_le_bytes());
            list.extend(v)
        };
        info.iter().for_each(|(k, v)| put(*k, v));
        if time.is_some() {
            put(6, &2u32.to_le_bytes());
            let level = me.integrity.to_le_bytes();
            put(
                8,
                &[
                    &[0x50, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0][..],
                    &level,
                    &Hash::Sha256.of(&m.sys.world.me.boot.to_le_bytes()),
                    &Hash::Sha256.of(&m.sys.world.me.machine.to_le_bytes()),
                ]
                .concat(),
            );
            put(10, &[0; 16]);
            put(9, &to_wide(target))
        }
        put(0, &[]);
        let now = time.clone().unwrap_or((m.unix() / 100 + 116_444_736_000_000_000).to_le_bytes().to_vec());
        let blob = [&[1, 1, 0, 0, 0, 0, 0, 0][..], &now, chance, &[0; 4], &list, &[0; 4]].concat();
        let proof = mac(&v2, &[nonce, &blob]);
        let nt = [&proof[..], &blob].concat();
        let lm = if time.is_some() { vec![0; 24] } else { [&mac(&v2, &[nonce, chance])[..], chance].concat() };
        let base = mac(&v2, &[&proof]);
        let (key, sent) = if f & has::EXCHANGE != 0 { (mine, rc4(&base, &mine)) } else { (base, vec![]) };
        let names = [&user.domain, &user.user, &host].map(|t| to_wide(t));
        let names = [&names[0][..], &names[1], &names[2]];
        let plain = third(&sent, names, &lm, &nt, [0; 16]);
        let sum = if time.is_some() { mac(&key, &[&c.first, &second, &plain]) } else { [0; 16] };
        m.event(What::Net {
            text: format!(
                r"logs on as {}\{} with NTLM{}",
                user.domain,
                user.user,
                if target.is_empty() { String::new() } else { format!(" to {target}") }
            )
            .into(),
        });
        (third(&sent, names, &lm, &nt, sum), key)
    };
    let token = if c.wrapped { answer(1, false, &inner, Some(sign(&key, false, &c.ways))) } else { inner };
    if let Err(e) = fits(&token, room, allocate) {
        return stop(e);
    }
    let state = Arc::make_mut(&mut w.ntlm);
    if local {
        let s = state.contexts.get_mut(&back).unwrap();
        (s.token, s.key) = (Some(me), key)
    }
    let c = state.contexts.get_mut(&id).unwrap();
    (c.flags, c.key, c.second) = (f, key, second);
    c.name = if nobody { String::new() } else { format!(r"{}\{}", user.domain, user.user) };
    let c = c.clone();
    let mut s = if c.wrapped {
        state.contexts.get_mut(&id).unwrap().last = true;
        Step {
            end: End { status: sec::CONTINUE, token, ..End::default() },
            context: id,
            package: NEGOTIATE,
            attributes: 0,
        }
    } else {
        done(w, m, id, &c, token)
    };
    s.attributes = c.attributes();
    Ok(s)
}

fn finish(
    w: &mut Windows,
    m: &mut Machine,
    id: u32,
    said: &[u8],
    room: Option<u32>,
    allocate: bool,
) -> Result<Step, No> {
    let c = w.ntlm.contexts[&id].clone();
    if !c.server {
        return stop(sec::INVALID_HANDLE);
    }
    let third = if c.wrapped { unwrap(said).map_or(vec![], |o| o.inner) } else { said.to_vec() };
    if !third.starts_with(MARK) || number(&third, 8) != 3 || third.len() < 64 {
        return stop(sec::INVALID_TOKEN);
    }
    if c.token.is_none() {
        let text = |at: usize| field(&third, at).map_or(String::new(), from_wide);
        m.event(What::Net {
            text: format!(r"{}\{} tries to log on with NTLM, but the password is unknown", text(28), text(36)).into(),
        });
        return stop(sec::LOGON_DENIED);
    }
    let token = if c.wrapped { answer(0, false, &[], Some(sign(&c.key, true, &c.ways))) } else { vec![] };
    if let Err(e) = fits(&token, room, allocate) {
        return stop(e);
    }
    let who = c.token.as_ref().unwrap();
    let name = lsa::by_sid(w, &m.sys.world, &who.user).map_or(String::new(), |a| format!(r"{}\{}", a.domain, a.name));
    Arc::make_mut(&mut w.ntlm).contexts.get_mut(&id).unwrap().name = name;
    let c = w.ntlm.contexts[&id].clone();
    let mut s = done(w, m, id, &c, token);
    s.attributes = c.attributes();
    Ok(s)
}

impl Context {
    fn attributes(&self) -> u32 {
        let mut a = REPLAY | SEQUENCE;
        if self.flags & has::SEAL != 0 {
            a |= SECRET
        }
        a |= if self.server { 0x2_0000 } else { INTEGRITY };
        if self.negotiate && !self.server {
            a |= 2
        }
        a
    }

    fn packed(&self, token: u64) -> Vec<u8> {
        let count = self.wrapped as u32;
        let name = to_wide(&format!("{}\0", self.name));
        let never = schannel::NEVER;
        let mut b = Bytes::new().u32(0).u32(self.flags).u32(token as u32).u32(count).u32(count).raw(&self.key).u32(0);
        b = b.u64(if self.server { never } else { 0 }).u64(never).u32(0).u32(0xa8).u32(name.len() as u32).to(0xa8);
        b.raw(&name).0
    }
}

fn done(w: &mut Windows, m: &mut Machine, id: u32, c: &Context, token: Vec<u8>) -> Step {
    let mut h = 0;
    if let Some(t) = c.token.as_ref().filter(|_| c.server) {
        let mut t = (**t).clone();
        (t.primary, t.level) = (false, if c.flags & has::IDENTIFY != 0 { 1 } else { 2 });
        let o = w.add_token(t);
        h = w.new_handle(m, o, 0xf_01ff, 0)
    }
    Step { end: End { token, packed: Some(c.packed(h)), ..End::default() }, context: id, package: NTLM, attributes: 0 }
}

#[allow(clippy::too_many_arguments)]
pub fn ask(w: &mut Windows, m: &mut Machine, cred: bool, id: u32, what: u32, to: u64, list: u64) -> Result<u32, No> {
    const SIZES: u32 = 0;
    const NAMES: u32 = 1;
    const NEGOTIATION: u32 = 12;
    let narrow = w.proc(m).bits == 32;
    let [to, list] = [to, list].map(|p| if narrow { p as u32 as u64 } else { p });
    let wide = if narrow { 4 } else { 8 };
    let bad = |_| No::Out(Out::St(st::ACCESS_VIOLATION));
    if cred && what == NAMES {
        let known = w.ntlm.creds.get(&id).cloned();
        if known.is_none() && !w.tls.creds.contains_key(&id) {
            return Ok(sec::INVALID_HANDLE);
        }
        let negotiate = known.as_ref().is_some_and(|c| c.package == NEGOTIATE);
        let name = match known.and_then(|c| c.who) {
            Some(w) if w.domain.is_empty() => w.user,
            Some(w) if negotiate => format!("{}@{}", w.user, w.domain),
            Some(w) => format!(r"{}\{}", w.domain, w.user),
            None => lsa::by_sid(w, &m.sys.world, &w.acting(m).user)
                .map_or(String::new(), |a| format!(r"{}\{}", a.domain, a.name)),
        };
        let at = give(w, m, list, &to_wide(&format!("{name}\0")))?.to_le_bytes();
        m.cpu.write(to, &at[..wide]).map_err(bad)?;
        return Ok(0);
    }
    if cred {
        return Err(No::Unknown(format!("unsupported credential attribute {what}")));
    }
    if !w.ntlm.contexts.contains_key(&id) {
        return Ok(sec::INVALID_HANDLE);
    }
    match what {
        SIZES => {
            m.cpu.write(to, &Bytes::new().u32(0x1_00ff).u32(64).u32(8).u32(64).0).map_err(bad)?;
            Ok(0)
        }
        NEGOTIATION => {
            let p = logon::package("NTLM");
            let [name, about] = [p.name, p.comment].map(|t| to_wide(&format!("{t}\0")));
            let head = 12 + 2 * wide + if narrow { 0 } else { 4 };
            let place = give(w, m, list, &[vec![0; head], name.clone(), about].concat())?;
            let b = Bytes::new().u32(p.can).u16(1).u16(p.rpc as u16).u32(p.token).to(head - 2 * wide);
            let [first, second] = [head, head + name.len()].map(|n| (place + n as u64).to_le_bytes());
            m.cpu.write(place, &b.raw(&first[..wide]).raw(&second[..wide]).0).map_err(bad)?;
            m.cpu.write(to, &Bytes::new().raw(&place.to_le_bytes()[..wide]).u32(1).0).map_err(bad)?;
            Ok(0)
        }
        _ => Ok(sec::UNSUPPORTED),
    }
}

pub fn give(w: &mut Windows, m: &mut Machine, list: u64, b: &[u8]) -> Result<u64, No> {
    let (at, _) =
        w.alloc_at(m, m.pid(), 0, 0x1000, mm::RESERVE | mm::COMMIT, mm::READWRITE, u64::MAX).map_err(No::Out)?;
    let ok = m.cpu.write(at, b).is_ok() && m.cpu.write(list, &at.to_le_bytes()).is_ok();
    if ok {
        Ok(at)
    } else {
        Err(No::Out(Out::St(st::ACCESS_VIOLATION)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test vectors from [MS-NLMP] 4.2 and RFC 1320.
    #[test]
    fn sums() {
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(
            hex(&md4(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890")),
            "e33b4ddc9c38f2199c3e7b164fcc0536"
        );
        assert_eq!(hex(&md4(&to_wide("Password"))), "a4f49c406510bdcab6824ee7c30fd852");
        assert_eq!(
            hex(&mac(&md4(&to_wide("Password")), &[&to_wide("USERDomain")])),
            "0c868a403bfd7a93a3001ef22ef02e3f"
        );
        assert_eq!(hex(&rc4(b"Key", b"Plaintext")), "bbf316e8d940af0ad3");
    }

    #[test]
    fn outer() {
        let ways = wrap(0x30, WAY_NTLM);
        let list = wrap(0x30, &[wrap(0xa0, &ways), wrap(0xa2, &wrap(4, b"abc"))].concat());
        let o = unwrap(&wrap(0x60, &[SPNEGO, &wrap(0xa0, &list)].concat())).unwrap();
        assert_eq!((o.ways, o.inner), (ways, b"abc".to_vec()));
        assert_eq!(unwrap(&answer(1, true, &[7; 300], None)).unwrap().inner, [7; 300]);
        assert!(unwrap(&[0x60, 0x82, 0xff, 0xff, 1]).is_none());
    }
}
