//! Credentials that programs save for the user (`CredWrite`). There are none at first, saved ones
//! stay in the machine, and every access is logged.

use super::rpc::{In, Ndr, No};
use super::*;
use pretend_keep::Keep;

const GENERIC: u32 = 1;
const DOMAIN_PASSWORD: u32 = 2;
const KINDS: [&str; 6] = [
    "generic",
    "domain password",
    "domain certificate",
    "visible domain password",
    "generic certificate",
    "extended domain",
];

/// `CRED_PRESERVE_CREDENTIAL_BLOB`.
const KEEP_SECRET: u32 = 1;
/// `CRED_ENUMERATE_ALL_CREDENTIALS`.
const ALL: u32 = 1;
const MOST_SECRET: usize = 2560;
const MOST_TARGET: usize = 32_767;
const MOST_FAR: usize = 337;
const MOST_USER: usize = 513;
const MOST_TEXT: usize = 256;
const MOST_VALUE: usize = 256;
const MOST: usize = 4096;
const MOST_BYTES: usize = 4 << 20;
const BAD_FLAGS: u32 = 0xc007_03ec;
const BAD_USER: u32 = 0xc007_089a;

#[derive(Clone, Default, Keep)]
struct Mark {
    word: String,
    flags: u32,
    value: Vec<u8>,
}

#[derive(Clone, Default, Keep)]
pub struct Credential {
    owner: String,
    flags: u32,
    kind: u32,
    target: String,
    comment: Option<String>,
    written: u64,
    secret: Vec<u8>,
    persist: u32,
    marks: Vec<Mark>,
    alias: Option<String>,
    user: Option<String>,
}

impl Credential {
    fn is(&self, owner: &str, kind: u32, target: &str) -> bool {
        self.owner == owner && self.kind == kind && self.target.eq_ignore_ascii_case(target)
    }

    fn size(&self) -> usize {
        let texts =
            [&self.comment, &self.alias, &self.user].iter().map(|t| t.as_ref().map_or(0, |t| t.len())).sum::<usize>();
        let marks = self.marks.iter().map(|k| 64 + k.word.len() + k.value.len()).sum::<usize>();
        256 + self.target.len() + self.secret.len() + texts + marks
    }

    fn long_name(&self) -> String {
        match self.kind {
            GENERIC => format!("LegacyGeneric:target={}", self.target),
            5 => format!("GenericCertificate:target={}", self.target),
            _ => format!("Domain:target={}", self.target),
        }
    }
}

fn maybe(a: &mut In, there: bool) -> Result<Option<String>, No> {
    if there {
        a.text().map(Some)
    } else {
        Ok(None)
    }
}

fn bytes(a: &mut In, there: bool) -> Result<Vec<u8>, No> {
    if !there {
        return Ok(vec![]);
    }
    let n = a.u32()? as usize;
    a.raw(n)
}

fn read(a: &mut In) -> Result<Credential, No> {
    let (flags, kind) = (a.u32()?, a.u32()?);
    let (target, comment) = (a.ptr()?, a.ptr()?);
    a.u32s(2)?;
    let (_, secret, persist, count) = (a.u32()?, a.ptr()?, a.u32()?, a.u32()?);
    let (marks, alias, user) = (a.ptr()?, a.ptr()?, a.ptr()?);
    let len = a.u32()? as usize;
    let target = maybe(a, target)?.unwrap_or_default();
    let comment = maybe(a, comment)?;
    let mut secret = bytes(a, secret)?;
    cng::hide(&mut secret, 1, true);
    secret.truncate(len);
    let mut all = vec![];
    if marks {
        if a.u32()? != count || count > 64 {
            return Err(No::Garbled);
        }
        let heads = (0..count).map(|_| Ok((a.ptr()?, a.u32()?, a.u32()?, a.ptr()?))).collect::<Result<Vec<_>, No>>()?;
        for (word, flags, _, value) in heads {
            all.push(Mark { word: maybe(a, word)?.unwrap_or_default(), flags, value: bytes(a, value)? })
        }
    }
    let (alias, user) = (maybe(a, alias)?, maybe(a, user)?);
    Ok(Credential {
        owner: String::new(),
        flags,
        kind,
        target,
        comment,
        written: 0,
        secret,
        persist,
        marks: all,
        alias,
        user,
    })
}

fn write(o: Ndr, c: &Credential, name: &str) -> Ndr {
    // the secret of a domain password is only given to authentication packages
    let secret = if c.kind == DOMAIN_PASSWORD { &[][..] } else { &c.secret };
    let mut hidden = secret.to_vec();
    hidden.resize(secret.len().next_multiple_of(8), 0);
    cng::hide(&mut hidden, 1, false);
    let o = o
        .u32s(&[c.flags, c.kind])
        .ptr(true)
        .ptr(c.comment.is_some())
        .u32s(&[c.written as u32, (c.written >> 32) as u32]);
    let o = o
        .u32(hidden.len() as u32)
        .ptr(!hidden.is_empty())
        .u32s(&[c.persist, c.marks.len() as u32])
        .ptr(!c.marks.is_empty());
    let o = o.ptr(c.alias.is_some()).ptr(c.user.is_some()).u32(secret.len() as u32);
    let text = |o: Ndr, most: u32, t: Option<&str>| match t {
        Some(t) => {
            let w = wide0(t);
            o.u32s(&[most, 0, w.len() as u32 / 2]).raw(&w)
        }
        None => o,
    };
    let mut o = text(text(o, 32_767, Some(name)), 256, c.comment.as_deref());
    if !hidden.is_empty() {
        o = o.sized(&hidden)
    }
    if !c.marks.is_empty() {
        o = o.u32(c.marks.len() as u32);
        for k in &c.marks {
            o = o.ptr(true).u32s(&[k.flags, k.value.len() as u32]).ptr(!k.value.is_empty())
        }
        for k in &c.marks {
            o = o.text(&k.word);
            if !k.value.is_empty() {
                o = o.sized(&k.value)
            }
        }
    }
    text(text(o, 256, c.alias.as_deref()), 513, c.user.as_deref()).align(4)
}

fn longer(t: Option<&String>, most: usize) -> bool {
    t.is_some_and(|t| t.encode_utf16().count() >= most)
}

fn wrong(c: &Credential) -> Option<u32> {
    let user = c.user.as_deref().unwrap_or("");
    match () {
        _ if !(1..=KINDS.len() as u32).contains(&c.kind) || !(1..=3).contains(&c.persist) => {
            Some(st::INVALID_PARAMETER)
        }
        _ if c.target.is_empty() || c.secret.len() > MOST_SECRET => Some(st::INVALID_PARAMETER),
        _ if longer(Some(&c.target), if matches!(c.kind, GENERIC | 5) { MOST_TARGET } else { MOST_FAR }) => {
            Some(st::INVALID_PARAMETER)
        }
        _ if longer(c.user.as_ref(), MOST_USER)
            || longer(c.comment.as_ref(), MOST_TEXT)
            || longer(c.alias.as_ref(), MOST_TEXT) =>
        {
            Some(st::INVALID_PARAMETER)
        }
        _ if c.marks.iter().any(|k| longer(Some(&k.word), MOST_TEXT) || k.value.len() > MOST_VALUE) => {
            Some(st::INVALID_PARAMETER)
        }
        // `CRED_FLAGS_PROMPT_NOW`, `CRED_FLAGS_USERNAME_TARGET`
        _ if c.flags & !6 != 0 => Some(BAD_FLAGS),
        _ if c.kind == DOMAIN_PASSWORD && !user.contains(['\\', '@']) => Some(BAD_USER),
        _ => None,
    }
}

pub fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    if a.ptr()? {
        a.text()?;
    }
    let owner = w.acting(m).user.text();
    let find = |w: &Windows, kind: u32, target: &str| w.creds.iter().position(|c| c.is(&owner, kind, target));
    let say = |m: &mut Machine, text: String| {
        m.event(What::Process { text: text.chars().take(400).collect::<String>().into() })
    };
    let kind_of = |kind: u32| KINDS.get(kind.wrapping_sub(1) as usize).copied();
    match op {
        60 => {
            let mut c = read(a)?;
            let flags = a.u32()?;
            let bad = if flags & !KEEP_SECRET != 0 { Some(BAD_FLAGS) } else { wrong(&c) };
            if let Some(s) = bad {
                return Ok(o.u32(s));
            }
            let old = find(w, c.kind, &c.target);
            match (flags & KEEP_SECRET != 0, old) {
                (true, None) => return Ok(o.u32(st::NOT_FOUND)),
                (true, Some(i)) if c.secret.is_empty() => c.secret = w.creds[i].secret.clone(),
                (true, _) => return Ok(o.u32(st::INVALID_PARAMETER)),
                _ => {}
            }
            let all: usize = w.creds.iter().map(|c| c.size()).sum();
            if all + c.size() > MOST_BYTES {
                return Ok(o.u32(st::INSUFFICIENT_RESOURCES));
            }
            let user = c.user.as_deref().unwrap_or("nobody");
            say(
                m,
                format!(
                    "saves {} credentials for {:?}: {user:?} with {}",
                    kind_of(c.kind).unwrap(),
                    c.target,
                    show_secret(&c.secret)
                ),
            );
            (c.owner, c.written) = (owner.clone(), filetime(m.unix()));
            let all = Arc::make_mut(&mut w.creds);
            match old {
                Some(i) => all[i] = c,
                None if all.len() >= MOST => return Ok(o.u32(st::INSUFFICIENT_RESOURCES)),
                None => all.push(c),
            }
            Ok(o.u32(st::SUCCESS))
        }
        61 => {
            let (target, kind) = (a.text()?, a.u32()?);
            let Some(word) = kind_of(kind).filter(|_| !target.is_empty()) else {
                return Ok(o.ptr(false).u32(st::INVALID_PARAMETER));
            };
            let found = find(w, kind, &target).map(|i| w.creds[i].clone());
            say(
                m,
                format!(
                    "reads the {word} credentials for {target:?}, {}",
                    if found.is_some() { "found" } else { "not found" }
                ),
            );
            Ok(match found {
                Some(c) => write(o.ptr(true), &c, &c.target).u32(st::SUCCESS),
                None => o.ptr(false).u32(st::NOT_FOUND),
            })
        }
        62 => {
            let there = a.ptr()?;
            let filter = maybe(a, there)?;
            let flags = a.u32()?;
            if flags & !ALL != 0 || flags & ALL != 0 && filter.is_some() {
                return Ok(o.u32(0).ptr(false).u32(BAD_FLAGS));
            }
            let fits = |t: &str| match filter.as_deref() {
                None => true,
                Some(f) => match f.strip_suffix('*') {
                    Some(start) => t.to_lowercase().starts_with(&start.to_lowercase()),
                    None => t.eq_ignore_ascii_case(f),
                },
            };
            let found: Vec<Credential> =
                w.creds.iter().filter(|c| c.owner == owner && fits(&c.target)).cloned().collect();
            let what = filter.map_or("all saved credentials".into(), |f| format!("the saved credentials for {f:?}"));
            say(m, format!("lists {what}, {} found", found.len()));
            let n = found.len() as u32;
            if n == 0 {
                return Ok(o.u32(0).ptr(false).u32(st::NOT_FOUND));
            }
            let o = found.iter().fold(o.u32(n).ptr(true).u32(n), |o, _| o.ptr(true));
            let o = found
                .iter()
                .fold(o, |o, c| write(o, c, &if flags & ALL != 0 { c.long_name() } else { c.target.clone() }));
            Ok(o.u32(st::SUCCESS))
        }
        64 if w.creds.iter().all(|c| c.owner != owner || matches!(c.kind, GENERIC | 5)) => {
            Ok(o.u32(0).ptr(false).u32(st::NOT_FOUND))
        }
        65 => {
            let (target, kind) = (a.text()?, a.u32()?);
            let Some(word) = kind_of(kind).filter(|_| !target.is_empty()) else {
                return Ok(o.u32(st::INVALID_PARAMETER));
            };
            let Some(i) = find(w, kind, &target) else { return Ok(o.u32(st::NOT_FOUND)) };
            say(m, format!("deletes the {word} credentials for {target:?}"));
            Arc::make_mut(&mut w.creds).remove(i);
            Ok(o.u32(st::SUCCESS))
        }
        66 => Ok(o.ptr(false).u32(st::NOT_FOUND)),
        69 => {
            let n = a.u32()?;
            if n > 1000 {
                return Err(No::Garbled);
            }
            let o = o.u32(n);
            Ok((0..n).fold(o, |o, i| o.u32(if (1..=KINDS.len() as u32).contains(&i) { 3 } else { 0 })).u32(st::SUCCESS))
        }
        _ => Err(No::Unknown("".into())),
    }
}

fn show_secret(b: &[u8]) -> String {
    let wide = from_wide(b);
    let plain = |t: &str| !t.is_empty() && t.chars().all(|c| !c.is_control() && c != '\u{fffd}');
    match std::str::from_utf8(b) {
        _ if b.is_empty() => "no password".into(),
        Ok(t) if plain(t) => format!("the password {t:?}"),
        _ if b.len() % 2 == 0 && plain(&wide) => format!("the password {wide:?}"),
        _ => format!("a secret of {} bytes", b.len()),
    }
}
