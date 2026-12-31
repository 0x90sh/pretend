//! Schannel for SSPI clients. The handshake runs here, in the role of LSA; the real schannel.dll in
//! the guest then gets the keys and encrypts the data itself.

use super::rpc::{In, Ndr, No};
use super::*;
use crate::tls::cert::{self, Doubt};
use crate::tls::client::{Client, Stop};
use pretend_keep::Keep;

#[derive(Keep)]
pub struct Cred {
    pid: u32,
    flags: u32,
}

#[derive(Clone, Keep)]
pub struct Context {
    pid: u32,
    tls: Client,
    closing: bool,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    count: u32,
    pub creds: BTreeMap<u32, Arc<Cred>>,
    pub contexts: BTreeMap<u32, Arc<Context>>,
}

impl State {
    pub fn next(&mut self) -> u32 {
        self.count += 1;
        0x4_8000 + self.count * 8
    }

    pub fn end(&mut self, pid: u32) {
        self.creds.retain(|_, c| c.pid != pid);
        self.contexts.retain(|_, c| c.pid != pid)
    }
}

const PACKAGE: u64 = 9;
const MOST: usize = 10_000;
pub const NEVER: u64 = 0x7fff_ff36_d596_9fff;

pub mod sec {
    pub const CONTINUE: u32 = 0x0009_0312;
    pub const FEW_MEMORY: u32 = 0x8009_0300;
    pub const INVALID_HANDLE: u32 = 0x8009_0301;
    pub const UNSUPPORTED: u32 = 0x8009_0302;
    pub const INTERNAL: u32 = 0x8009_0304;
    pub const INVALID_TOKEN: u32 = 0x8009_0308;
    pub const LOGON_DENIED: u32 = 0x8009_030c;
    pub const UNKNOWN_CREDENTIALS: u32 = 0x8009_030d;
    pub const NO_CREDENTIALS: u32 = 0x8009_030e;
    pub const INCOMPLETE: u32 = 0x8009_0318;
    pub const NO_ROOM: u32 = 0x8009_0321;
    pub const WRONG_PRINCIPAL: u32 = 0x8009_0322;
    pub const UNTRUSTED_ROOT: u32 = 0x8009_0325;
    pub const ILLEGAL_MESSAGE: u32 = 0x8009_0326;
    pub const CERT_UNKNOWN: u32 = 0x8009_0327;
    pub const CERT_EXPIRED: u32 = 0x8009_0328;
    pub const NO_REVOCATION_CHECK: u32 = 0x8009_2012;
}

const DATA: u32 = 1;
pub const TOKEN: u32 = 2;
const MISSING: u32 = 4;
const EXTRA: u32 = 5;
const PROTOCOLS: u32 = 18;

pub struct Buffer {
    pub kind: u32,
    pub data: Vec<u8>,
}

fn caller(a: &mut In) -> Result<(), No> {
    a.handle()?;
    (a.u64()?, a.u64()?);
    Ok(())
}

fn name(a: &mut In) -> Result<Option<String>, No> {
    if !a.ptr()? {
        return Ok(None);
    }
    a.u32()?;
    Ok(Some(if a.ptr()? { a.text()? } else { String::new() }))
}

fn handle(a: &mut In) -> Result<u32, No> {
    a.u64()?;
    Ok(a.u64()? as u32)
}

fn buffers(a: &mut In) -> Result<Vec<Buffer>, No> {
    let (_, n, there) = (a.u32()?, a.u32()?, a.ptr()?);
    if !there {
        return Ok(vec![]);
    }
    if a.u32()? != n || n > 64 {
        return Err(No::Garbled);
    }
    let mut v = vec![];
    for _ in 0..n {
        v.push((a.u32()?, a.u32()?, a.ptr()?))
    }
    v.into_iter()
        .map(|(n, kind, there)| {
            Ok(Buffer { kind: kind & 0x0fff_ffff, data: if there { sized(a, n)? } else { vec![] } })
        })
        .collect()
}

fn wanted(a: &mut In) -> Result<Vec<[u32; 2]>, No> {
    let (_, n, there) = (a.u32()?, a.u32()?, a.ptr()?);
    if !there {
        return Ok(vec![]);
    }
    if a.u32()? != n || n > 64 {
        return Err(No::Garbled);
    }
    (0..n).map(|_| Ok([a.u32()?, a.u32()? & 0x0fff_ffff])).collect()
}

fn sized(a: &mut In, n: u32) -> Result<Vec<u8>, No> {
    if a.u32()? != n {
        return Err(No::Garbled);
    }
    a.raw(n as usize)
}

pub fn acquire(w: &mut Windows, m: &mut Machine, a: &mut In) -> Result<Ndr, No> {
    caller(a)?;
    name(a)?;
    a.u32()?;
    let package = if a.ptr()? { a.text()? } else { String::new() };
    let (side, _, _, at) = (a.u32()?, a.u32()?, a.u64()?, a.u64()?);
    if let Some(nr) = ntlm::package(&package) {
        return ntlm::acquire(w, m, nr, side, at);
    }
    if !["Schannel", "Microsoft Unified Security Protocol Provider", "Default TLS SSP"]
        .iter()
        .any(|n| n.eq_ignore_ascii_case(&package))
    {
        return Err(No::Unknown(format!("credentials for {package} are not supported")));
    }
    if side != 2 {
        return Err(No::Unknown("credentials for the server side of TLS are not supported".into()));
    }
    let narrow = w.proc(m).bits == 32;
    let at = if narrow { at as u32 as u64 } else { at };
    let place = |wide: u64, thin: u64| at + if narrow { thin } else { wide };
    let u32_at = |m: &mut Machine, at: u64| m.cpu.read_u32(at).map_err(|_| No::Out(Out::St(st::ACCESS_VIOLATION)));
    let (flags, off) = match if at == 0 { 4 } else { u32_at(m, at)? } {
        _ if at == 0 => (0, 0),
        4 => {
            let on = u32_at(m, place(0x38, 0x20))?;
            (u32_at(m, place(0x48, 0x30))?, if on == 0 { 0x2000 } else { !on })
        }
        5 => {
            let n = u32_at(m, place(0x38, 0x24))?;
            let list = m.cpu.read_n(place(0x40, 0x28), if narrow { 4 } else { 8 }).unwrap_or(0);
            let off = if n == 0 { 0 } else { u32_at(m, list + if narrow { 8 } else { 16 })? };
            (u32_at(m, place(0x34, 0x20))?, off)
        }
        _ => return Ok(handed(PACKAGE, 0, sec::UNKNOWN_CREDENTIALS)),
    };
    if off & 0x800 != 0 {
        return Err(No::Unknown(format!("TLS without version 1.2 is not supported (disabled: {off:#x})")));
    }
    if off & 0x2000 == 0 {
        w.partial(m, "connections that leave the choice of version to the system use TLS 1.2, not 1.3")
    }
    let id = w.tls.next();
    if w.tls.creds.len() >= MOST {
        return Err(No::Out(Out::St(st::INSUFFICIENT_RESOURCES)));
    }
    w.tls.creds.insert(id, Arc::new(Cred { pid: m.pid(), flags }));
    Ok(handed(PACKAGE, id, 0))
}

pub fn handed(package: u64, id: u32, status: u32) -> Ndr {
    Ndr::new().u64(package).u64(id as u64).u64(NEVER).raw(&[0; 0x1c]).u32(status).raw(&[0; 0x3c])
}

pub fn free(w: &mut Windows, a: &mut In) -> Result<Ndr, No> {
    caller(a)?;
    let id = handle(a)?;
    if w.tls.creds.remove(&id).is_none() && w.ntlm.creds.contains_key(&id) {
        Arc::make_mut(&mut w.ntlm).creds.remove(&id);
    }
    Ok(Ndr::new().raw(&[0; 0x24]))
}

pub fn delete(w: &mut Windows, a: &mut In) -> Result<Ndr, No> {
    caller(a)?;
    let id = handle(a)?;
    if w.tls.contexts.remove(&id).is_none() && w.ntlm.contexts.contains_key(&id) {
        Arc::make_mut(&mut w.ntlm).contexts.remove(&id);
    }
    Ok(Ndr::new().raw(&[0; 0x24]))
}

pub fn control(w: &mut Windows, a: &mut In) -> Result<Ndr, No> {
    caller(a)?;
    let id = handle(a)?;
    let b = buffers(a)?;
    let word = b.first().map_or(&[][..], |b| &b.data);
    if word != [1, 0, 0, 0] {
        return Err(No::Unknown(format!("unsupported control request for a TLS connection: {}", rpc::dump(word))));
    }
    let known = w.tls.contexts.get_mut(&id).map(|c| Arc::make_mut(c).closing = true);
    Ok(Ndr::new().u32(0).u32(if known.is_some() { 0 } else { sec::INVALID_HANDLE }))
}

#[derive(Default)]
pub struct End {
    pub status: u32,
    pub token: Vec<u8>,
    pub left: Option<(usize, u32)>,
    pub packed: Option<Vec<u8>>,
    pub again: bool,
}

pub fn step(w: &mut Windows, m: &mut Machine, a: &mut In) -> Result<Ndr, No> {
    caller(a)?;
    a.u32()?;
    let target = name(a)?;
    let (cred, mut id) = (handle(a)?, handle(a)?);
    let (wishes, _, _, _) = (a.u32()?, a.u32()?, a.u32()?, a.u32()?);
    let (input, output) = (buffers(a)?, wanted(a)?);
    let (_, _, _, n, _, there, _) = (a.u32()?, a.u32()?, a.u32()?, a.u32()?, a.u32()?, a.ptr()?, a.raw(1)?);
    let theirs = if there { sized(a, n)? } else { vec![] };
    if w.ntlm.creds.contains_key(&cred) || w.ntlm.contexts.contains_key(&id) {
        let room = output.iter().find(|k| k[1] == TOKEN).map(|k| k[0]);
        let s = ntlm::step(w, m, target.is_none(), cred, id, &target.unwrap_or_default(), wishes, &input, room)?;
        let (id, to) = if s.end.status >> 31 != 0 { (id, 0) } else { (s.context, NEVER) };
        return Ok(reply(s.package, &s.end, id, s.attributes, &input, &output, to));
    }
    let target = target.unwrap_or_default();
    let Some(c) = w.tls.creds.get(&cred).cloned() else {
        return Ok(reply(
            PACKAGE,
            &End { status: sec::INVALID_HANDLE, ..End::default() },
            id,
            wishes,
            &input,
            &output,
            0,
        ));
    };
    if id == 0 {
        if w.tls.contexts.len() >= MOST {
            return Ok(reply(
                PACKAGE,
                &End { status: sec::FEW_MEMORY, ..End::default() },
                id,
                wishes,
                &input,
                &output,
                0,
            ));
        }
        let seed = std::array::from_fn(|_| m.cpu.random() as u8);
        let manual = c.flags & 8 != 0 || wishes & 0x8_0000 != 0;
        let alpn = input.iter().find(|b| b.kind == PROTOCOLS).map_or(vec![], |b| protocols(&b.data));
        let mut tls = Client::new(
            seed,
            m.unix() / 1_000_000_000,
            &target,
            alpn,
            c.flags & 0x700 != 0,
            (!manual).then_some(c.flags & 4 == 0),
        );
        tls.owner = m.sys.world.me.chance;
        id = w.tls.next();
        w.tls.contexts.insert(id, Arc::new(Context { pid: m.pid(), tls, closing: false }));
    }
    let Some(c) = w.tls.contexts.get_mut(&id) else {
        return Ok(reply(
            PACKAGE,
            &End { status: sec::INVALID_HANDLE, ..End::default() },
            id,
            wishes,
            &input,
            &output,
            0,
        ));
    };
    let c = Arc::make_mut(c);
    let token = input.iter().find(|b| b.kind == TOKEN).map(|b| &b.data[..]);
    let e = if c.tls.open() {
        after(c, id, &theirs)?
    } else if let Some(t) = token.filter(|t| !t.is_empty()) {
        match c.tls.take(t) {
            Ok((token, used)) => End {
                status: if c.tls.open() { 0 } else { sec::CONTINUE },
                token,
                left: (used < t.len()).then_some((t.len() - used, EXTRA)),
                packed: c.tls.open().then(|| packed(&c.tls, id, 4, [1, 1])),
                again: false,
            },
            Err(Stop::Short(n)) => End { status: sec::INCOMPLETE, left: Some((n, MISSING)), ..End::default() },
            Err(Stop::Unknown(what)) => return Err(No::Unknown(what)),
            Err(e) => {
                let (status, why) = refusal(&e);
                let name = c.tls.name.clone();
                m.event(What::Net {
                    text: format!("the system closes the encrypted connection to {name}: {why}").into(),
                });
                End { status, ..End::default() }
            }
        }
    } else {
        End { status: sec::CONTINUE, token: c.tls.hello(), ..End::default() }
    };
    let to =
        w.tls.contexts[&id].tls.chain.first().and_then(|c| cert::read(c)).map_or(0, |c| filetime(c.to * 1_000_000_000));
    Ok(reply(PACKAGE, &e, id, wishes | 0xc, &input, &output, if e.status >> 31 == 0 { to } else { 0 }))
}

fn after(c: &mut Context, id: u32, theirs: &[u8]) -> Result<End, No> {
    if !c.closing {
        return Err(No::Unknown("restarting a TLS connection is not supported".into()));
    }
    let Some(count) = theirs.first_chunk::<16>() else {
        return Ok(End { again: true, ..End::default() });
    };
    let [read, written] = [0, 8].map(|i| u64::from_le_bytes(count[i..i + 8].try_into().unwrap()));
    Ok(End {
        token: c.tls.bye(written),
        packed: Some(packed(&c.tls, id, 0x4f, [read, written.wrapping_add(1)])),
        ..End::default()
    })
}

fn refusal(e: &Stop) -> (u32, String) {
    match e {
        Stop::Refused(d) => {
            let (status, why) = match d {
                Doubt::Stranger => (sec::UNTRUSTED_ROOT, "the certificate is not signed by a trusted authority"),
                Doubt::Time => (sec::CERT_EXPIRED, "the certificate has expired or is not valid yet"),
                Doubt::Name => (sec::WRONG_PRINCIPAL, "the certificate was issued for another name"),
                Doubt::Silent => (sec::NO_REVOCATION_CHECK, "the revocation status of the certificate is unknown"),
            };
            (status, why.into())
        }
        Stop::Alert(n) => {
            let status = match n {
                20 | 21 | 51 => sec::INVALID_TOKEN,
                41..=43 | 46 => sec::CERT_UNKNOWN,
                44 | 45 => sec::CERT_EXPIRED,
                48 => sec::UNTRUSTED_ROOT,
                49 => sec::LOGON_DENIED,
                70 | 71 => sec::UNSUPPORTED,
                80 => sec::INTERNAL,
                _ => sec::ILLEGAL_MESSAGE,
            };
            (status, format!("alert {n} from the peer"))
        }
        Stop::Wrong(why) => (sec::ILLEGAL_MESSAGE, why.clone()),
        Stop::Short(_) | Stop::Unknown(_) => unreachable!("handled before"),
    }
}

fn protocols(b: &[u8]) -> Vec<Vec<u8>> {
    // list length, list kind (2 is ALPN), two-byte length of the names, names
    if b.get(4..8) != Some(&[2, 0, 0, 0]) {
        return vec![];
    }
    let mut rest = b.get(10..).unwrap_or(&[]);
    let mut v = vec![];
    while let Some((n, r)) = rest.split_first().filter(|(n, r)| **n > 0 && r.len() >= **n as usize) {
        v.push(r[..*n as usize].to_vec());
        rest = &r[*n as usize..]
    }
    v
}

fn reply(package: u64, e: &End, id: u32, wishes: u32, input: &[Buffer], output: &[[u32; 2]], to: u64) -> Ndr {
    let flags = if e.status >> 31 != 0 {
        0x10
    } else if e.packed.is_some() {
        0x2000
    } else {
        0
    };
    let at = output
        .iter()
        .position(|k| k[1] == TOKEN)
        .or(output.iter().position(|k| k[1] == 0))
        .filter(|_| !e.token.is_empty());
    let mut o = Ndr::new().u32s(&[flags, 0, output.len() as u32]).ptr(true).u32(output.len() as u32);
    for (i, [_, kind]) in output.iter().enumerate() {
        let there = at == Some(i);
        o = o.u32(if there { e.token.len() as u32 } else { 0 }).u32(if there { TOKEN } else { *kind }).ptr(there)
    }
    if at.is_some() {
        o = o.sized(&e.token)
    }
    let free = input.iter().position(|b| b.kind == 0).filter(|_| e.left.is_some());
    o = o.ptr(free.is_some());
    if let (Some(i), Some((n, kind))) = (free, e.left) {
        o = o.u32s(&[0, input.len() as u32]).ptr(true).u32(input.len() as u32);
        for k in 0..input.len() {
            o = o.u32s(&if k == i { [n as u32, kind] } else { [0, 0] })
        }
    }
    let p = e.packed.as_deref();
    o = o.u32s(&[p.map_or(0, |p| p.len() as u32), 0]).ptr(p.is_some());
    if let Some(p) = p {
        o = o.sized(p)
    }
    o = o.u64(package).u64(id as u64).u32s(&[wishes, 0]).u64(to).u32(e.status);
    let back = if e.again { [7, id, 0xb, 0, DATA, 0, 1] } else { [0; 7] };
    o.u32s(&back).raw(&[0; 0x94])
}

/// The connection in the serialized form LSA hands to schannel.dll. `count` holds the sequence
/// numbers of the next records to read and write.
fn packed(c: &Client, id: u32, state: u32, count: [u64; 2]) -> Vec<u8> {
    let mut v = Bytes::new();
    let mut part = |kind: u32, body: &[u8]| {
        let n = body.len().next_multiple_of(8);
        let real = if kind == 1 { 0 } else { body.len() as u32 };
        let b = std::mem::take(&mut v).u32(kind).u32(n as u32).u32(real).u32(0).raw(body);
        let end = b.0.len() + n - body.len();
        v = b.to(end)
    };
    let mut b = Bytes::new().u32(state).u32(1).u32(if c.chosen.is_some() { 0x0c40_c000 } else { 0x0840_c000 }).u32(0);
    b = b.u32(0x800).u32(c.suite() as u32).u32(c.group as u32).u32(0xff).u32(8).u32(8).u32(0).u32(1);
    b = b
        .u64(count[1])
        .u64(count[0])
        .to(0x50)
        .u32(id)
        .to(0x90)
        .u32(0x8009_030e)
        .u32(0)
        .u32(5)
        .to(0xb0)
        .u32(u32::MAX)
        .to(0xc8);
    part(1, &b.0);
    part(9, &to_wide("Microsoft SSL Protocol Provider\0"));
    let [read, write] = c.keys();
    part(2, &key(c.suite(), 1, read));
    part(3, &key(c.suite(), 0, write));
    part(0x15, &store(&c.chain));
    part(0xb, &c.unique);
    if let Some(p) = &c.chosen {
        part(0xc, &Bytes::new().u32(1).u32(2).u8(p.len() as u8).raw(p).to(0x108).0)
    }
    let n = v.0.len();
    v.to(n + 0x10).0
}

fn key(suite: u16, read: u32, (key, iv): (&[u8], &[u8])) -> Vec<u8> {
    let rounds = key.len() as u32 / 4 + 6;
    let head =
        Bytes::new().u32(0x280).raw(b"3lss").u32(0x303).u32(suite as u32).u32(read).u32(0x230).u32(4).raw(iv).to(0x50);
    let aes =
        head.u32(0x230).raw(b"KSSM").u32(0x0001_0002).u32(5).u32(0x10).u32(key.len() as u32 * 8).u32(key.len() as u32);
    aes.raw(key).to(0x90).raw(&schedule(key)).to(0x260).u32(rounds * 16).u32(rounds * 32).to(0x280).0
}

fn store(chain: &[Vec<u8>]) -> Vec<u8> {
    let b = Bytes::new().u32(0).raw(b"CERT");
    let all = (1..chain.len()).chain((!chain.is_empty()).then_some(0));
    all.fold(b, |b, i| b.raw(&stored(chain, i))).u32(0).u32(0).u32(0).0
}

fn stored(chain: &[Vec<u8>], i: usize) -> Vec<u8> {
    let prop = |b: Bytes, id: u32, data: &[u8]| b.u32(id).u32(1).u32(data.len() as u32).raw(data);
    let mut b = prop(Bytes::new(), 0xe697, &(i as u32).to_le_bytes());
    if chain.len() > 1 {
        b = prop(b, 3, &cert::print(&chain[i]))
    }
    prop(b, 0x20, &chain[i]).0
}

pub fn ask(w: &mut Windows, m: &mut Machine, id: u32, what: u32, to: u64, list: u64) -> Result<(u32, Vec<u8>), No> {
    const AUTHORITY: u32 = 6;
    const LOCAL_CERTIFICATE: u32 = 0x54;
    const ISSUERS: u32 = 0x59;
    const EAP_KEYS: u32 = 0x5b;
    const APP_DATA: u32 = 0x5e;
    const SIGNATURES: u32 = 0x66;
    const CHAIN: u32 = 0x67;
    const KEYING_MATERIAL: u32 = 0x6b;
    const CHECKED: u32 = 0x71;
    let Some(c) = w.tls.contexts.get(&id).cloned() else { return Ok((sec::INVALID_HANDLE, vec![])) };
    let wide = if w.proc(m).bits == 32 { 4 } else { 8 };
    let (to, list) = if wide == 4 { (to as u32 as u64, list as u32 as u64) } else { (to, list) };
    let chain = &c.tls.chain;
    let mut out = vec![];
    match what {
        CHAIN => {
            let (all, own) = (store(chain), if chain.is_empty() { vec![] } else { stored(chain, 0) });
            return Ok((0, Bytes::new().u32(all.len() as u32).raw(&all).u32(own.len() as u32).raw(&own).0));
        }
        AUTHORITY => {
            let name = chain.first().and_then(|c| cert::read(c)).map_or(String::new(), |c| c.signer());
            let at = ntlm::give(w, m, list, &to_wide(&format!("{name}\0")))?;
            out.extend(&at.to_le_bytes()[..wide])
        }
        ISSUERS | APP_DATA | SIGNATURES => out.resize(2 * wide, 0),
        LOCAL_CERTIFICATE => return Ok((sec::NO_CREDENTIALS, vec![])),
        KEYING_MATERIAL | CHECKED => return Ok((sec::INVALID_HANDLE, vec![])),
        EAP_KEYS => return Err(No::Unknown("the EAP keys of a TLS connection are not supported".into())),
        _ => return Ok((sec::UNSUPPORTED, vec![])),
    }
    Ok(if m.cpu.write(to, &out).is_ok() { (0, vec![]) } else { (sec::INVALID_TOKEN, vec![]) })
}

/// The AES encryption key schedule followed by the decryption schedule. The latter starts with the
/// last encryption round key, which is stored once.
fn schedule(key: &[u8]) -> Vec<u8> {
    let s = sbox();
    let (n, rounds) = (key.len() / 4, key.len() / 4 + 6);
    let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| c.try_into().unwrap()).collect();
    let mut round = 1u8;
    for i in n..4 * (rounds + 1) {
        let mut t = w[i - 1];
        if i % n == 0 {
            t.rotate_left(1);
            t = t.map(|b| s[b as usize]);
            t[0] ^= round;
            round = double(round)
        } else if n > 6 && i % n == 4 {
            t = t.map(|b| s[b as usize])
        }
        w.push(std::array::from_fn(|k| t[k] ^ w[i - n][k]))
    }
    let mut v = w.concat();
    for r in (0..rounds).rev() {
        for c in &w[4 * r..4 * r + 4] {
            v.extend(if r == 0 { *c } else { unmix(*c) })
        }
    }
    v
}

fn double(b: u8) -> u8 {
    b << 1 ^ if b & 0x80 != 0 { 0x1b } else { 0 }
}

/// One column of InvMixColumns (FIPS 197, section 5.3.3).
fn unmix(c: [u8; 4]) -> [u8; 4] {
    let times = |b: u8, n: u8| (0..4).filter(|i| n >> i & 1 != 0).fold(0, |a, i| a ^ (0..i).fold(b, |b, _| double(b)));
    std::array::from_fn(|i| [14, 11, 13, 9].iter().enumerate().fold(0, |a, (k, n)| a ^ times(c[(i + k) % 4], *n)))
}

/// The S-box of FIPS 197, section 5.1.1: the inverse in GF(2^8) followed by an affine transform.
fn sbox() -> [u8; 256] {
    let mut s = [0x63; 256];
    let (mut p, mut q) = (1u8, 1u8);
    loop {
        p ^= double(p);
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        q ^= if q & 0x80 != 0 { 9 } else { 0 };
        s[p as usize] = (1..5).fold(q, |x, n| x ^ q.rotate_left(n)) ^ 0x63;
        if p == 1 {
            return s;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_of_all_rounds() {
        let key: Vec<u8> = (0..16).collect();
        let s = sbox();
        assert_eq!((s[0], s[1], s[0x53], s[0xff]), (0x63, 0x7c, 0xed, 0x16));
        let v = schedule(&key);
        assert_eq!(v.len(), 16 * 21);
        assert_eq!(
            v[160..176],
            [0x13, 0x11, 0x1d, 0x7f, 0xe3, 0x94, 0x4a, 0x17, 0xf3, 0x07, 0xa7, 0x8b, 0x4d, 0x2b, 0x30, 0xc5]
        );
        assert_eq!(
            v[176..192],
            [0x13, 0xaa, 0x29, 0xbe, 0x9c, 0x8f, 0xaf, 0xf6, 0xf7, 0x70, 0xf5, 0x80, 0x00, 0xf7, 0xbf, 0x03]
        );
        assert_eq!(v[320..], key[..]);
        assert_eq!(schedule(&[0; 32]).len(), 16 * 29);
    }
}
