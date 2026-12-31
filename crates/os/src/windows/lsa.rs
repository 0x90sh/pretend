//! Translation between account names and SIDs, as done by the local security authority.

use super::rpc::{Held, In, Ndr, No, Service};
use super::token::{own_domain, sid, Sid};
use super::*;
use crate::owner::RID;
use crate::world::World;

/// `SID_NAME_USE` values.
const PERSON: u16 = 1;
const GROUP: u16 = 2;
const DOMAIN: u16 = 3;
const ALIAS: u16 = 4;
const KNOWN: u16 = 5;
const LABEL: u16 = 10;
const NOBODY: u16 = 8;

type Domain = (&'static str, (u64, &'static [u32]), u16, &'static [(u32, &'static str)]);
const DOMAINS: &[Domain] = &[
    ("", (0, &[]), KNOWN, &[(0, "NULL SID")]),
    ("", (1, &[]), KNOWN, &[(0, "Everyone")]),
    ("", (2, &[]), KNOWN, &[(0, "LOCAL"), (1, "CONSOLE LOGON")]),
    (
        "",
        (3, &[]),
        KNOWN,
        &[
            (0, "CREATOR OWNER"),
            (1, "CREATOR GROUP"),
            (2, "CREATOR OWNER SERVER"),
            (3, "CREATOR GROUP SERVER"),
            (4, "OWNER RIGHTS"),
        ],
    ),
    (
        "NT AUTHORITY",
        (5, &[]),
        KNOWN,
        &[
            (1, "DIALUP"),
            (2, "NETWORK"),
            (3, "BATCH"),
            (4, "INTERACTIVE"),
            (6, "SERVICE"),
            (7, "ANONYMOUS LOGON"),
            (8, "PROXY"),
            (9, "ENTERPRISE DOMAIN CONTROLLERS"),
            (10, "SELF"),
            (11, "Authenticated Users"),
            (12, "RESTRICTED"),
            (13, "TERMINAL SERVER USER"),
            (14, "REMOTE INTERACTIVE LOGON"),
            (15, "This Organization"),
            (17, "IUSR"),
            (18, "SYSTEM"),
            (19, "LOCAL SERVICE"),
            (20, "NETWORK SERVICE"),
            (33, "WRITE RESTRICTED"),
            (113, "Local account"),
            (114, "Local account and member of Administrators group"),
        ],
    ),
    (
        "NT AUTHORITY",
        (5, &[64]),
        KNOWN,
        &[(10, "NTLM Authentication"), (14, "SChannel Authentication"), (21, "Digest Authentication")],
    ),
    ("NT SERVICE", (5, &[80]), KNOWN, &[(0, "ALL SERVICES")]),
    (
        "NT SERVICE",
        (5, &[80, 956_008_885, 3_418_522_649, 1_831_038_044, 1_853_292_631]),
        KNOWN,
        &[(2_271_478_464, "TrustedInstaller")],
    ),
    (
        "BUILTIN",
        (5, &[32]),
        ALIAS,
        &[
            (544, "Administrators"),
            (545, "Users"),
            (546, "Guests"),
            (547, "Power Users"),
            (551, "Backup Operators"),
            (552, "Replicator"),
            (555, "Remote Desktop Users"),
            (556, "Network Configuration Operators"),
            (558, "Performance Monitor Users"),
            (559, "Performance Log Users"),
            (562, "Distributed COM Users"),
            (568, "IIS_IUSRS"),
            (569, "Cryptographic Operators"),
            (573, "Event Log Readers"),
            (578, "Hyper-V Administrators"),
            (579, "Access Control Assistance Operators"),
            (580, "Remote Management Users"),
            (581, "System Managed Accounts Group"),
            (583, "Device Owners"),
        ],
    ),
    (
        "APPLICATION PACKAGE AUTHORITY",
        (15, &[2]),
        KNOWN,
        &[(1, "ALL APPLICATION PACKAGES"), (2, "ALL RESTRICTED APPLICATION PACKAGES")],
    ),
    (
        "Mandatory Label",
        (16, &[]),
        LABEL,
        &[
            (0, "Untrusted Mandatory Level"),
            (4096, "Low Mandatory Level"),
            (8192, "Medium Mandatory Level"),
            (8448, "Medium Plus Mandatory Level"),
            (12288, "High Mandatory Level"),
            (16384, "System Mandatory Level"),
        ],
    ),
];

pub const PEOPLE: &[(u32, &str)] =
    &[(500, "Administrator"), (501, "Guest"), (503, "DefaultAccount"), (504, "WDAGUtilityAccount"), (513, "None")];

pub struct Account {
    pub name: String,
    pub domain: String,
    pub domain_sid: Sid,
    pub sid: Sid,
    pub kind: u16,
}

pub fn ready_groups() -> &'static [(u32, &'static str)] {
    DOMAINS.iter().find(|d| d.0 == "BUILTIN").unwrap().3
}

pub fn system_accounts() -> impl Iterator<Item = Account> {
    DOMAINS
        .iter()
        .filter(|d| d.2 == KNOWN && d.1 .0 <= 5 && d.1 .1.is_empty())
        .flat_map(|d| domain(d.0, sid(d.1 .0, d.1 .1), d.2, d.3.iter().copied()))
}

fn domain<'a>(
    name: &'a str,
    own: Sid,
    kind: u16,
    people: impl Iterator<Item = (u32, &'a str)> + 'a,
) -> impl Iterator<Item = Account> + 'a {
    let head = (!own.1.is_empty() && own.1.len() != 6 && !name.is_empty()).then(|| (own.clone(), name, DOMAIN));
    let to = own.clone();
    let all = people
        .map(move |(rid, n)| (Sid(to.0, [&to.1[..], &[rid]].concat()), n, if n == "None" { GROUP } else { kind }));
    head.into_iter().chain(all).map(move |(sid, n, kind)| Account {
        name: n.into(),
        domain: name.into(),
        domain_sid: own.clone(),
        sid,
        kind,
    })
}

fn everybody<'a>(w: &'a Windows, pc: &'a World) -> impl Iterator<Item = Account> + 'a {
    let own = own_domain(&pc.me);
    let made = w.sam.made().map(move |(rid, name, group)| {
        let sid = Sid(own.0, [&own.1[..], &[rid]].concat());
        Account {
            name: name.into(),
            domain: pc.host.to_string(),
            domain_sid: own.clone(),
            sid,
            kind: if group { ALIAS } else { PERSON },
        }
    });
    let ready = DOMAINS.iter().flat_map(|d| domain(d.0, sid(d.1 .0, d.1 .1), d.2, d.3.iter().copied()));
    let people = [(RID, &*pc.me.user)].into_iter().chain(PEOPLE.iter().copied());
    ready.chain(domain(&pc.host, own_domain(&pc.me), PERSON, people)).chain(made).map(move |mut a| {
        // the user logged on with an account of the domain
        if a.kind == PERSON && a.sid == super::token::user_sid(&pc.me) {
            a.domain = pc.me.realm(&pc.host)
        }
        a
    })
}

pub fn by_sid(w: &Windows, pc: &World, s: &Sid) -> Option<Account> {
    everybody(w, pc).find(|a| a.sid == *s)
}

pub fn by_name(w: &Windows, pc: &World, n: &str) -> Option<Account> {
    let host = &*pc.host;
    let (domain, name) = n.split_once('\\').map_or((None, n), |(d, n)| (Some(if d == "." { host } else { d }), n));
    if domain.is_some_and(|d| name.is_empty() || (d.eq_ignore_ascii_case(host) && name.eq_ignore_ascii_case(host))) {
        return by_name(w, pc, domain.unwrap());
    }
    let same =
        |a: &Account| a.name.eq_ignore_ascii_case(name) && domain.is_none_or(|d| d.eq_ignore_ascii_case(&a.domain));
    let own = || {
        let s = own_domain(&pc.me);
        (domain.is_none() && name.eq_ignore_ascii_case(host)).then(|| Account {
            name: host.into(),
            domain: host.into(),
            domain_sid: s.clone(),
            sid: s,
            kind: DOMAIN,
        })
    };
    everybody(w, pc).find(same).or_else(own)
}

pub const LOOKUP: Service =
    Service { id: "fb8a0729-2d04-4658-be93-27b4ad553fac", name: "LSA lookup", port: "lsapolicylookup", call: lookup };

const SOME_NOT_MAPPED: u32 = 0x107;
const NONE_MAPPED: u32 = 0xc000_0073;
const MOST: u32 = 0x5000;

fn lookup(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    match op {
        0 => Ok(Ndr::new().raw(&w.rpc.add(Held::Policy(policy::READ))).u32(st::SUCCESS)),
        1 => close(w, a),
        2 => names(w, m, a, true),
        3 => sids(w, m, a, To::Sid),
        5 => {
            a.handle()?;
            policy::about(&m.sys.world, a.u16()?)
        }
        6 => {
            if a.ptr()? {
                a.text()?;
            }
            if !a.ptr()? {
                return Ok(Ndr::new().u32(0).u32(st::INVALID_PARAMETER));
            }
            let (s, own) = (a.sid()?, own_domain(&m.sys.world.me));
            let kind = match (s.0, s.1.first()) {
                (5, Some(32)) => 1,
                (5, Some(21)) if s.1.starts_with(&own.1) => 1,
                (5, Some(21)) => 3,
                (12, _) => 5,
                _ => 0,
            };
            Ok(Ndr::new().u32(kind).u32(st::SUCCESS))
        }
        _ => Err(No::Unknown("".into())),
    }
}

pub fn close(w: &mut Windows, a: &mut In) -> Result<Ndr, No> {
    let h = a.handle()?;
    let s = if w.rpc.remove(&h).is_some() { st::SUCCESS } else { st::INVALID_HANDLE };
    Ok(Ndr::new().raw(&[0; 20]).u32(s))
}

pub fn names(w: &mut Windows, m: &mut Machine, a: &mut In, long: bool) -> Result<Ndr, No> {
    a.handle()?;
    let n = a.u32()?;
    if n > MOST || !a.ptr()? {
        return Err(No::Garbled);
    }
    a.u32()?;
    let there: Vec<bool> = (0..n).map(|_| a.ptr()).collect::<Result<_, _>>()?;
    let sids: Vec<Sid> = there.iter().filter(|x| **x).map(|_| a.sid()).collect::<Result<_, _>>()?;
    let found: Vec<(Option<Account>, String)> = sids.iter().map(|s| (by_sid(w, &m.sys.world, s), s.text())).collect();
    for (x, s) in &found {
        let is = x.as_ref().map_or("unknown".into(), |x| format!("{}\\{}", x.domain, x.name));
        m.event(What::Process { text: format!("looks up the account of {s}: {is}").into() });
    }
    let (o, at) = domains(&found, false);
    let mut o = o.u32(found.len() as u32).ptr(!found.is_empty());
    if !found.is_empty() {
        o = o.u32(found.len() as u32);
        for ((x, s), at) in found.iter().zip(&at) {
            let (name, kind) = x.as_ref().map_or((s.as_str(), NOBODY), |x| (x.name.as_str(), x.kind));
            o = o.u16(kind).align(4).unicode(name).u32(*at);
            if long {
                o = o.u32(0)
            }
        }
        for (x, s) in &found {
            o = o.name(x.as_ref().map_or(s, |x| &x.name))
        }
    }
    Ok(ending(o, &found))
}

#[derive(Clone, Copy, PartialEq)]
pub enum To {
    Sid,
    Number,
    Short,
}

impl Account {
    fn short(&self) -> (u16, u32) {
        match (self.kind, self.sid.1.first(), self.sid.1.last()) {
            (DOMAIN, ..) => (DOMAIN, u32::MAX),
            (_, Some(80), _) | (.., None) => (NOBODY, 0),
            (k, _, Some(n)) => (k, *n),
        }
    }
}

pub fn sids(w: &mut Windows, m: &mut Machine, a: &mut In, to: To) -> Result<Ndr, No> {
    a.handle()?;
    let n = a.u32()?;
    if n > MOST || a.u32()? != n {
        return Err(No::Garbled);
    }
    let mut there = vec![];
    for _ in 0..n {
        a.u32()?;
        there.push(a.ptr()?)
    }
    let mut found = vec![];
    for t in there {
        let name = if t { a.text()? } else { String::new() };
        let x = by_name(w, &m.sys.world, &name);
        let is = x.as_ref().map_or("unknown".into(), |x| x.sid.text());
        m.event(What::Process { text: format!("looks up the SID of the account {name}: {is}").into() });
        found.push((x, name))
    }
    let (o, at) = domains(&found, true);
    let mut o = o.u32(found.len() as u32).ptr(!found.is_empty());
    if !found.is_empty() {
        o = o.u32(found.len() as u32);
        for ((x, _), at) in found.iter().zip(&at) {
            let (kind, number) = x.as_ref().map_or((NOBODY, 0), |x| x.short());
            o = match to {
                To::Sid => o.u16(x.as_ref().map_or(NOBODY, |x| x.kind)).align(4).ptr(x.is_some()).u32(*at).u32(0),
                To::Number => o.u16(kind).align(4).u32s(&[number, *at, 0]),
                To::Short => o.u16(kind).align(4).u32s(&[number, *at]),
            }
        }
        for x in found.iter().filter_map(|x| x.0.as_ref()).filter(|_| to == To::Sid) {
            o = o.sid(&x.sid)
        }
    }
    Ok(ending(o, &found))
}

fn domains(found: &[(Option<Account>, String)], apart: bool) -> (Ndr, Vec<u32>) {
    let mut list: Vec<&Account> = vec![];
    let late = |x: &Account| apart && matches!((x.domain_sid.0, x.domain_sid.1.first()), (5, Some(21 | 32)));
    let all = || found.iter().filter_map(|x| x.0.as_ref());
    for x in all().filter(|x| !late(x)).chain(all().filter(|x| late(x))) {
        if !list.iter().any(|y| y.domain == x.domain && y.domain_sid == x.domain_sid) {
            list.push(x)
        }
    }
    let place =
        |x: &Account| list.iter().position(|y| y.domain == x.domain && y.domain_sid == x.domain_sid).unwrap() as u32;
    let at = found.iter().map(|x| x.0.as_ref().map_or(u32::MAX, place)).collect();
    let n = list.len() as u32;
    let mut o = Ndr::new().ptr(true).u32(n).ptr(n != 0).u32(32);
    if n != 0 {
        o = o.u32(n);
        for d in &list {
            o = o.unicode(&d.domain).ptr(true)
        }
        for d in &list {
            o = o.name(&d.domain).sid(&d.domain_sid)
        }
    }
    (o, at)
}

fn ending(o: Ndr, found: &[(Option<Account>, String)]) -> Ndr {
    let known = found.iter().filter(|x| x.0.is_some()).count();
    let s = match known {
        n if n == found.len() => st::SUCCESS,
        0 => NONE_MAPPED,
        _ => SOME_NOT_MAPPED,
    };
    o.u32(known as u32).u32(s)
}
