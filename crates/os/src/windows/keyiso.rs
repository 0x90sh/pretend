//! The CNG key isolation service. It holds the keys of the software key storage provider, so that
//! programs only see handles.

use super::keys::{Blob, Key, Pad};
use super::rpc::{Held, In, Ndr, No, Service};
use super::*;
use crate::event::What;
use crate::tls::hash::Hash;
use hmac::{Hmac, KeyInit, Mac};
use pretend_keep::Keep;
use sha2::Digest;

pub const KEYS: Service = Service {
    id: "b25a52bf-e5dd-4f4a-aea6-8ca7272a0e86",
    name: "key isolation",
    port: "LRPC-7be94c02d6a1f3580e",
    call,
};

pub const NOT_VALID: u32 = 0x8009_0026;
pub const PARAMETER: u32 = 0x8009_0027;
pub const NOT_SUPPORTED: u32 = 0x8009_0029;
pub const NOT_FOUND: u32 = 0x8009_0011;
pub const TOO_SMALL: u32 = 0x8009_0028;
pub const PERMISSION: u32 = 0x8009_0010;
pub const NO_KEY: u32 = 0x8009_000d;
pub const BAD_STATE: u32 = 0x8009_000b;
pub const BAD_DATA: u32 = 0x8009_0005;
pub const BAD_ALGORITHM: u32 = 0x8009_0008;
const BAD_FLAGS: u32 = 0x8009_0009;
const BAD_CALL: u32 = 0x8007_06f7;
pub const BAD_KEY: u32 = 0x8009_0003;
pub const BAD_TYPE: u32 = 0x8009_000a;
const NO_KEYSET: u32 = 0x8009_0016;
const EXISTS: u32 = 0x8009_000f;
const NO_MEMORY: u32 = 0x8009_000e;
const MOST_OPEN: usize = 10_000;
const MOST_KEPT: usize = 1 << 14;

const NAME: &str = "Microsoft Software Key Storage Provider";
const MACHINE: u32 = 0x20;
const OVERWRITE: u32 = 0x80;
const MOST_BITS: u32 = 4096;

const ALGORITHMS: &[(&str, u32, u32, u32)] = &[
    ("AES", 1, 1, 1),
    ("RC2", 1, 1, 1),
    ("3DES", 1, 1, 1),
    ("DES", 1, 1, 1),
    ("DESX", 1, 1, 1),
    ("3DES_112", 1, 1, 1),
    ("RSA", 3, 0x14, 4 | 0x10),
    ("DH", 4, 8, 8),
    ("ECDH", 4, 0x18, 8),
    ("ECDH_P256", 4, 0x18, 8),
    ("ECDH_P384", 4, 0x18, 8),
    ("ECDH_P521", 4, 0x18, 8),
    ("DSA", 5, 0x10, 0x10),
    ("ECDSA", 5, 0x10, 0x10),
    ("ECDSA_P256", 5, 0x10, 0x10),
    ("ECDSA_P384", 5, 0x10, 0x10),
    ("ECDSA_P521", 5, 0x10, 0x10),
    ("ML-DSA", 5, 0x10, 0x10),
    ("Composite-ML-DSA", 5, 0x10, 0x10),
];

#[derive(Clone, Keep)]
enum Thing {
    Provider,
    Key(Key),
    Secret(Vec<u8>),
}

#[derive(Clone, Default, Keep)]
pub struct Store {
    count: u64,
    open: BTreeMap<u64, (u32, Thing)>,
    kept: BTreeMap<(bool, String), Key>,
}

impl Store {
    fn add(&mut self, pid: u32, t: Thing) -> u64 {
        self.count += 1;
        let id = 0x1f0_0000_0000 + self.count * 0x90;
        self.open.insert(id, (pid, t));
        id
    }

    pub fn ends(&mut self, pid: u32) {
        self.open.retain(|_, x| x.0 != pid)
    }

    fn key(&self, id: u64) -> Option<&Key> {
        match self.open.get(&id) {
            Some((_, Thing::Key(k))) => Some(k),
            _ => None,
        }
    }

    fn ready(&self, id: u64) -> Result<&Key, u32> {
        self.key(id).filter(|k| k.ready).ok_or(NOT_VALID)
    }

    fn made(&self, id: u64) -> Result<&Key, u32> {
        self.key(id).ok_or(NOT_VALID).and_then(|k| if k.ready { Ok(k) } else { Err(BAD_STATE) })
    }
}

fn bytes(a: &mut In) -> Result<Vec<u8>, No> {
    let n = a.u32()? as usize;
    a.raw(n)
}

fn maybe(a: &mut In) -> Result<Option<Vec<u8>>, No> {
    Ok(if a.ptr()? { Some(bytes(a)?) } else { None })
}

fn padding(a: &mut In) -> Result<Pad, No> {
    if !a.ptr()? {
        return Ok(Pad::None);
    }
    let kind = a.u32()?;
    a.u32()?;
    if kind == 1 || !a.ptr()? {
        return Ok(Pad::None);
    }
    let named = a.ptr()?;
    let name = |a: &mut In| if named { a.text().map(|t| t.to_uppercase()) } else { Ok(String::new()) };
    Ok(match kind {
        2 => Pad::Pkcs1(name(a)?),
        3 => {
            let label = a.ptr()?;
            a.u32()?;
            let name = name(a)?;
            Pad::Oaep(name, if label { bytes(a)? } else { vec![] })
        }
        4 => {
            let salt = a.u32()?;
            Pad::Pss(name(a)?, salt)
        }
        k => return Err(No::Unknown(format!("unsupported padding type {k}"))),
    })
}

fn list(a: &mut In) -> Result<Vec<(u32, Vec<u8>)>, No> {
    if !a.ptr()? {
        return Ok(vec![]);
    }
    a.u32()?;
    let n = a.u32()?;
    if !a.ptr()? {
        return Ok(vec![]);
    }
    if a.u32()? != n || n > 64 {
        return Err(No::Garbled);
    }
    let heads = (0..n).map(|_| Ok((a.u32()?, a.u32()?, a.ptr()?))).collect::<Result<Vec<_>, No>>()?;
    heads.into_iter().map(|(_, kind, there)| Ok((kind, if there { bytes(a)? } else { vec![] }))).collect()
}

struct Room {
    there: Option<Vec<u8>>,
    size: usize,
}

impl Room {
    fn read(a: &mut In) -> Result<Room, No> {
        let there = maybe(a)?;
        Ok(Room { there, size: a.u32()? as usize })
    }

    fn give(self, r: Result<Vec<u8>, u32>) -> Ndr {
        let good = r.is_ok();
        let (b, n, s) = match (r, &self.there) {
            (Ok(b), Some(_)) if b.len() <= self.size => {
                let n = b.len();
                (b, n, 0)
            }
            (Ok(b), None) => (vec![], b.len(), 0),
            (Ok(b), _) => (vec![], b.len(), TOO_SMALL),
            (Err(e), _) => (vec![], 0, e),
        };
        let o = Ndr::new().ptr(self.there.is_some());
        let o = match self.there {
            Some(t) if !good => o.sized(&t),
            Some(t) => o.sized(&Bytes(b).to(t.len()).0[..t.len()]),
            None => o,
        };
        o.u32(n as u32).u32(s)
    }
}

fn derive(secret: &[u8], how: &str, with: &[(u32, Vec<u8>)], flags: u32) -> Result<Vec<u8>, u32> {
    let all = |kind: u32| with.iter().filter(|x| x.0 == kind).flat_map(|x| x.1.clone()).collect::<Vec<u8>>();
    let text =
        |kind: u32| with.iter().find(|x| x.0 == kind).map(|x| from_wide(&x.1).trim_end_matches('\0').to_uppercase());
    let hash = text(0).unwrap_or("SHA1".into());
    let input = [all(1), secret.to_vec(), all(2)].concat();
    match how {
        "HASH" => keys::by_hash!(&*hash, D => D::digest(&input).to_vec()).ok_or(NOT_SUPPORTED),
        "HMAC" => {
            let key = if flags & 1 != 0 { secret.to_vec() } else { all(3) };
            if key.is_empty() {
                return Err(PARAMETER);
            }
            fn go<D: hmac::EagerHash>(key: &[u8], d: &[u8]) -> Vec<u8>
            where
                Hmac<D>: KeyInit + Mac,
            {
                <Hmac<D> as KeyInit>::new_from_slice(key).unwrap().chain_update(d).finalize().into_bytes().to_vec()
            }
            keys::by_hash!(&*hash, D => go::<D>(&key, &input)).ok_or(NOT_SUPPORTED)
        }
        "TLS_PRF" => {
            let (label, seed) = (all(4), all(5));
            if label.is_empty() || seed.len() != 64 {
                return Err(PARAMETER);
            }
            let new = with.iter().any(|x| x.0 == 6 && x.1.starts_with(&[3, 3]));
            let h = match (new, &*hash) {
                (false, _) => Hash::Both,
                (_, "SHA384") => Hash::Sha384,
                _ => Hash::Sha256,
            };
            Ok(h.prf(secret, &String::from_utf8_lossy(&label), &seed, 48))
        }
        "TRUNCATE" => Ok(secret.iter().rev().copied().collect()),
        _ => Err(NOT_SUPPORTED),
    }
}

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    let pid = m.pid();
    match op {
        0 => return Ok(o.raw(&w.rpc.add(Held::Logon)).u32(0)),
        1 => return lsa::close(w, a),
        _ => {}
    }
    a.handle()?;
    if matches!(op, 9 | 10) && w.keys.open.len() >= MOST_OPEN {
        return Ok(o.u64(0).u32(NO_MEMORY));
    }
    if op == 2 {
        let name = a.text()?;
        let known = name.eq_ignore_ascii_case(NAME);
        let id = if known { Arc::make_mut(&mut w.keys).add(pid, Thing::Provider) } else { 0 };
        return Ok(o.u64(id).u32(if known { 0 } else { NO_KEY }));
    }
    let provider = a.u64()?;
    if !matches!(w.keys.open.get(&provider), Some((_, Thing::Provider))) {
        return Err(No::Unknown(format!("call {op} without a provider")));
    }
    match op {
        3 => {
            let name = a.text()?;
            Ok(o.u32(if ALGORITHMS.iter().any(|x| x.0 == name) { 0 } else { NOT_SUPPORTED }))
        }
        4 => {
            let kinds = a.u32()?;
            let found: Vec<_> = ALGORITHMS.iter().filter(|x| kinds == 0 || x.3 & kinds != 0).collect();
            let n = found.len() as u32;
            let mut o = o.u32(n).ptr(n != 0);
            if n != 0 {
                o = o.u32(n);
                for x in &found {
                    o = o.ptr(true).u32s(&[x.1, x.2, 0])
                }
                for x in &found {
                    o = o.text(x.0)
                }
            }
            Ok(o.u32(if n == 0 { NOT_SUPPORTED } else { 0 }))
        }
        5 => {
            if a.ptr()? {
                a.text()?;
            }
            let at = a.u64()?;
            let machine = a.u32()? & MACHINE != 0;
            let next = w.keys.kept.iter().filter(|(k, _)| k.0 == machine).nth(at as usize);
            // NTE_NO_MORE_ITEMS
            let Some(((_, name), k)) = next else { return Ok(o.ptr(false).u64(at).u32(0x8009_002a)) };
            Ok(o.ptr(true).ptr(true).ptr(true).u32s(&[0, 0]).text(name).text(&k.alg).u64(at + 1).u32(0))
        }
        6 | 7 => {
            Arc::make_mut(&mut w.keys).open.remove(&provider);
            Ok(o.u32(0))
        }
        8 | 26 => {
            let id = a.u64()?;
            let gone = Arc::make_mut(&mut w.keys).open.remove(&id);
            Ok(o.u32(if gone.is_some() { 0 } else { NOT_VALID }))
        }
        9 => {
            let name = a.text()?;
            a.u32()?;
            let machine = a.u32()? & MACHINE != 0;
            m.event(What::Process {
                text: format!("opens the key {name:?} of the {}", if machine { "PC" } else { "user" }).into(),
            });
            let Some(k) = w.keys.kept.get(&(machine, name)).cloned() else { return Ok(o.u64(0).u32(NO_KEYSET)) };
            Ok(o.u64(Arc::make_mut(&mut w.keys).add(pid, Thing::Key(k))).u32(0))
        }
        10 => {
            let alg = a.text()?;
            let name = if a.ptr()? { Some(a.text()?) } else { None };
            a.u32()?;
            let flags = a.u32()?;
            if !ALGORITHMS.iter().any(|x| x.0 == alg) {
                return Ok(o.u64(0).u32(NOT_SUPPORTED));
            }
            let Some(mut k) = Key::new(&alg) else {
                return Err(No::Unknown(format!("creating a key for {alg} is not supported")));
            };
            k.machine = flags & MACHINE != 0;
            if name.as_ref().is_some_and(|n| w.keys.kept.contains_key(&(k.machine, n.clone())))
                && flags & OVERWRITE == 0
            {
                return Ok(o.u64(0).u32(EXISTS));
            }
            k.name = name.unwrap_or_default();
            Ok(o.u64(Arc::make_mut(&mut w.keys).add(pid, Thing::Key(k))).u32(0))
        }
        11 => {
            let name = a.text()?;
            let room = Room::read(a)?;
            Ok(room.give(match &*name {
                "Name" => Ok(to_wide(&format!("{NAME}\0"))),
                "Impl Type" => Ok(Bytes::new().u32(0x22).0),
                "Version" => Ok(Bytes::new().u32(0x1_0000).0),
                "Max Name Length" => Ok(Bytes::new().u32(260).0),
                "Security Descr Support" => Ok(Bytes::new().u32(1).0),
                "Use Context" => Err(NOT_FOUND),
                _ => Err(NOT_SUPPORTED),
            }))
        }
        12 => Ok(o.u32(if a.text()? == "Use Context" { 0 } else { NOT_SUPPORTED })),
        13 => {
            let id = a.u64()?;
            let name = a.text()?;
            let room = Room::read(a)?;
            let r = w.keys.key(id).ok_or(NOT_VALID).and_then(|k| k.property(&name));
            Ok(room.give(r))
        }
        14 => {
            let id = a.u64()?;
            let name = a.text()?;
            let v = maybe(a)?;
            let (len, flags) = (a.u32()?, a.u32()?);
            if flags & !0x8000_004f != 0 {
                return Ok(o.u32(BAD_FLAGS));
            }
            let v = match v {
                None if len != 0 => return Ok(o.u32(BAD_CALL)),
                v => v.unwrap_or_default(),
            };
            if v.len() > MOST_KEPT {
                return Ok(o.u32(PARAMETER));
            }
            let store = Arc::make_mut(&mut w.keys);
            let Some((_, Thing::Key(k))) = store.open.get_mut(&id) else { return Ok(o.u32(NOT_VALID)) };
            let r = k.change(&name, &v);
            Ok(o.u32(r.err().unwrap_or(0)))
        }
        15 => {
            let id = a.u64()?;
            let Some(mut k) = w.keys.key(id).filter(|k| !k.ready).cloned() else { return Ok(o.u32(NOT_VALID)) };
            if k.bits > MOST_BITS {
                return Err(No::Unknown(format!(
                    "creating a key for {} with {} bits is not supported because it takes too long",
                    k.alg, k.bits
                )));
            }
            let mut seed = [0; 32];
            seed.chunks_mut(8).for_each(|c| c.copy_from_slice(&m.cpu.random().to_le_bytes()));
            k.make(seed);
            if !k.name.is_empty() {
                k.keep("Modified", &filetime(m.unix()).to_le_bytes())
            }
            let named = if k.name.is_empty() { String::new() } else { format!(", named {:?}", k.name) };
            m.event(What::Process { text: format!("created a {} key with {} bits{named}", k.alg, k.bits).into() });
            let store = Arc::make_mut(&mut w.keys);
            if !k.name.is_empty() {
                store.kept.insert((k.machine, k.name.clone()), k.clone());
            }
            store.open.get_mut(&id).unwrap().1 = Thing::Key(k);
            Ok(o.u32(0))
        }
        16 | 17 => {
            let id = a.u64()?;
            let data = bytes(a)?;
            a.u32()?;
            let pad = padding(a)?;
            let room = Room::read(a)?;
            let mut seed = [0; 32];
            seed.chunks_mut(8).for_each(|c| c.copy_from_slice(&m.cpu.random().to_le_bytes()));
            let r = match op {
                16 => w.keys.made(id).and_then(|k| k.encrypt(&data, &pad, seed)),
                _ if w.keys.key(id).is_some_and(|k| !k.rsa()) => Err(BAD_ALGORITHM),
                _ => w.keys.ready(id).and_then(|k| k.decrypt(&data, &pad)),
            };
            Ok(room.give(r))
        }
        18 => {
            a.u64()?;
            let kind = a.text()?;
            let with = list(a)?;
            let data = bytes(a)?;
            Ok(match Key::from_blob(&kind, &data) {
                Blob::Is(mut k) => {
                    // NCRYPTBUFFER_PKCS_KEY_NAME
                    if let Some(name) = with.iter().find(|x| x.0 == 45) {
                        k.name = from_wide(&name.1).trim_end_matches('\0').into();
                    }
                    m.event(What::Process { text: format!("imports a {} key with {} bits", k.alg, k.bits).into() });
                    let store = Arc::make_mut(&mut w.keys);
                    if !k.name.is_empty() {
                        store.kept.insert((false, k.name.clone()), (*k).clone());
                    }
                    o.u64(store.add(pid, Thing::Key(*k))).u32(0)
                }
                Blob::Bad(e) => o.u64(0).u32(e),
                Blob::Unknown => return Err(No::Unknown(format!("unsupported key format {kind}"))),
            })
        }
        19 => {
            let id = a.u64()?;
            let with = a.u64()?;
            let kind = a.text()?;
            let params = list(a)?;
            let mut room = Room::read(a)?;
            if with != 0 || !params.is_empty() {
                return Err(No::Unknown(format!(
                    "a key in format {kind} protected by a password or another key is not supported"
                )));
            }
            let r = w.keys.made(id).and_then(|k| k.blob(&kind));
            if r.is_ok() && kind.contains("PRIVATE") {
                m.event(What::Process { text: format!("exports a private key as {kind}").into() })
            }
            let there = room.there.take();
            let size = there.as_ref().map_or(0, |t| t.len());
            let fits = there.is_some() && r.as_ref().is_ok_and(|b| b.len() <= room.size);
            let (n, s, mut b) = match r {
                Ok(b) => {
                    (b.len() as u32, if there.is_none() || fits { 0 } else { TOO_SMALL }, if fits { b } else { vec![] })
                }
                Err(e) => (0, e, vec![]),
            };
            b.resize(size, 0);
            if fits {
                let whole = size & !7;
                cng::hide(&mut b[..whole], 1, false)
            }
            let o = o.ptr(there.is_some());
            Ok(if there.is_some() { o.sized(&b) } else { o }.u32(n).u32(s))
        }
        20 => {
            let id = a.u64()?;
            let pad = padding(a)?;
            let hash = maybe(a)?.unwrap_or_default();
            a.u32()?;
            let room = Room::read(a)?;
            let mut seed = [0; 32];
            seed.chunks_mut(8).for_each(|c| c.copy_from_slice(&m.cpu.random().to_le_bytes()));
            let (key, only_size) = (w.keys.key(id), room.there.is_none());
            let r = match w.keys.ready(id) {
                _ if only_size && !matches!(pad, Pad::None) && key.is_some_and(|k| !k.rsa()) => Err(PARAMETER),
                Err(_) if key.is_some_and(|k| k.alg.starts_with("ECDSA")) => Err(PARAMETER),
                Err(_) if only_size && key.is_some() => Err(BAD_STATE),
                Ok(k) if room.there.is_none() => Ok(vec![0; k.signature()]),
                Ok(k) => k.sign(&hash, &pad, seed),
                Err(e) => Err(e),
            };
            Ok(room.give(r))
        }
        21 => {
            let id = a.u64()?;
            let pad = padding(a)?;
            let hash = maybe(a)?.unwrap_or_default();
            a.u32()?;
            let sign = bytes(a)?;
            let r = w.keys.ready(id).and_then(|k| k.check(&hash, &sign, &pad));
            Ok(o.u32(r.err().unwrap_or(0)))
        }
        22 => {
            let id = a.u64()?;
            let store = Arc::make_mut(&mut w.keys);
            let Some((_, Thing::Key(k))) = store.open.remove(&id) else { return Ok(o.u32(NOT_VALID)) };
            store.kept.remove(&(k.machine, k.name));
            Ok(o.u32(0))
        }
        24 => {
            let (mine, theirs) = (a.u64()?, a.u64()?);
            let r = match w.keys.key(mine) {
                Some(k) if !k.alg.starts_with("ECDH") => Err(BAD_ALGORITHM),
                _ => w.keys.ready(mine).and_then(|k| k.agree(w.keys.ready(theirs)?)),
            };
            Ok(match r {
                Ok(s) => o.u64(Arc::make_mut(&mut w.keys).add(pid, Thing::Secret(s))).u32(0),
                Err(e) => o.u64(0).u32(e),
            })
        }
        25 => {
            let id = a.u64()?;
            let how = a.text()?;
            let with = list(a)?;
            let room = Room::read(a)?;
            let flags = a.u32()?;
            let r = match w.keys.open.get(&id) {
                Some((_, Thing::Secret(s))) => derive(s, &how, &with, flags),
                _ => Err(NOT_VALID),
            };
            Ok(match r {
                Ok(mut b) if room.there.is_some() => {
                    b.truncate(room.size);
                    room.give(Ok(b))
                }
                r => room.give(r),
            })
        }
        _ => Err(No::Unknown(String::new())),
    }
}
