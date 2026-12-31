//! The account database, see [MS-SAMR]: users, groups and their members, as used by `net user` and
//! `NetUserEnum`.

use super::root::INSTALLED;
use super::rpc::{Held, In, Ndr, No, Service};
use super::token::{in_own, own_domain, sid, user_sid, Sid};
use super::*;
use crate::owner::{Owner, RID};
use md5::Digest;
use pretend_keep::Keep;

pub const ACCOUNTS: Service =
    Service { id: "12345778-1234-abcd-ef00-0123456789ac", name: "account database", port: "samss lpc", call };

pub const DISABLED: u32 = 1;
pub const NO_PASSWORD_NEEDED: u32 = 4;
const NORMAL: u32 = 0x10;
pub const FOR_EVER: u32 = 0x200;
pub const LOCKED: u32 = 0x400;
const EXPIRED: u32 = 0x2_0000;

#[derive(Clone, Keep)]
pub struct Person {
    pub rid: u32,
    pub name: String,
    pub full: String,
    texts: [String; 8],
    pub flags: u32,
    group: u32,
    country: u16,
    page: u16,
    expires: u64,
    set: u64,
    pub password: Option<String>,
    pub logons: u16,
    last: u64,
}

const COMMENT: usize = 4;
impl Person {
    pub fn comment(&self) -> &str {
        &self.texts[COMMENT]
    }
}

#[derive(Clone, Keep)]
pub struct Group {
    pub own: bool,
    pub rid: u32,
    pub name: String,
    pub comment: String,
    pub members: Vec<Sid>,
}

#[derive(Clone, Default, Keep)]
pub struct Book {
    pub people: Vec<Person>,
    pub groups: Vec<Group>,
    pub rights: BTreeMap<String, Vec<String>>,
    next: u32,
}

impl Book {
    pub fn new(me: &Owner) -> Book {
        let person = |rid: u32, name: &str| {
            let (flags, comment) = match rid {
                500 => (NORMAL | FOR_EVER | DISABLED, "Built-in account for administering the computer/domain"),
                501 => (
                    NORMAL | FOR_EVER | DISABLED | NO_PASSWORD_NEEDED,
                    "Built-in account for guest access to the computer/domain",
                ),
                503 => (NORMAL | FOR_EVER | DISABLED | NO_PASSWORD_NEEDED, "A user account managed by the system."),
                504 => {
                    (NORMAL | DISABLED, "A user account managed by the system for Windows Defender Application Guard.")
                }
                _ => (NORMAL | FOR_EVER, ""),
            };
            let mut texts: [String; 8] = Default::default();
            texts[COMMENT] = comment.into();
            let user = rid == RID;
            let (set, last) = (
                if user || rid == 504 { filetime(INSTALLED) } else { 0 },
                if user { filetime(INSTALLED + 63 * root::DAY) } else { 0 },
            );
            Person {
                rid,
                name: name.into(),
                full: String::new(),
                texts,
                flags,
                group: 513,
                country: 0,
                page: 0,
                expires: i64::MAX as u64,
                set,
                password: None,
                logons: if user { 214 } else { 0 },
                last,
            }
        };
        let people =
            [(RID, &*me.user)].iter().chain(lsa::PEOPLE).filter(|p| p.0 != 513).map(|p| person(p.0, p.1)).collect();
        let group = |rid: u32, name: &str| {
            let (comment, members) = match rid {
                544 => (
                    "Administrators have complete and unrestricted access to the computer/domain",
                    vec![in_own(me, 500), user_sid(me)],
                ),
                545 => ("Users can run most applications", vec![sid(5, &[4]), sid(5, &[11]), user_sid(me)]),
                546 => ("Guests have the same access as members of the Users group", vec![in_own(me, 501)]),
                547 => ("Power Users have limited administrative powers, for older programs", vec![]),
                551 => ("Backup Operators can read and restore all files", vec![]),
                555 => ("Members may log on from another computer", vec![]),
                568 => ("Group for Internet Information Services", vec![sid(5, &[17])]),
                581 => ("Members of this group are managed by the system.", vec![in_own(me, 503)]),
                _ => ("Ready made group for one task of the system", vec![]),
            };
            Group { own: false, rid, name: name.into(), comment: comment.into(), members }
        };
        Book {
            people,
            groups: lsa::ready_groups().iter().map(|g| group(g.0, g.1)).collect(),
            rights: BTreeMap::new(),
            next: RID + 1,
        }
    }
}

impl Book {
    fn group(&self, own: bool, rid: u32) -> Option<&Group> {
        self.groups.iter().find(|g| (g.own, g.rid) == (own, rid))
    }

    fn person(&self, rid: u32) -> Option<&Person> {
        self.people.iter().find(|p| p.rid == rid)
    }

    pub fn made(&self) -> impl Iterator<Item = (u32, &str, bool)> {
        let people = self.people.iter().map(|p| (p.rid, &*p.name, false));
        people.chain(self.groups.iter().filter(|g| g.own).map(|g| (g.rid, &*g.name, true))).filter(|p| p.0 > RID)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Keep)]
pub enum Thing {
    Server,
    Domain { own: bool },
    Person(u32),
    Everyone,
    Group { own: bool, rid: u32 },
}

impl Thing {
    fn rights(self) -> (u32, u32) {
        match self {
            Thing::Server => (0x2_0031, 0xf_003f),
            Thing::Domain { .. } => (0x2_0385, 0xf_07ff),
            Thing::Person(501) => (0x2_031b, 0xf_07ff),
            Thing::Person(r) if r == RID => (0x2_035f, 0xf_07ff),
            Thing::Person(_) => (0x2_035b, 0xf_07ff),
            Thing::Everyone => (0x2_0011, 0xf_001f),
            Thing::Group { .. } => (0x2_000c, 0xf_001f),
        }
    }
}

fn list<T>(o: Ndr, all: &[T], one: impl Fn(Ndr, &T) -> Ndr) -> Ndr {
    let o = o.u32(all.len() as u32).ptr(true).u32(all.len() as u32);
    all.iter().fold(o, one)
}

fn old_time(o: Ndr, t: u64) -> Ndr {
    o.u32(t as u32).u32((t >> 32) as u32)
}

fn texts(o: Ndr, t: &[&str]) -> Ndr {
    let o = t.iter().fold(o, |o, t| o.unicode(t));
    t.iter().fold(o, |o, t| o.name(t))
}

fn numbered(go_on: u32, all: &[(u32, String)]) -> Ndr {
    let o = list(Ndr::new().u32(go_on).ptr(true), all, |o, x| o.u32(x.0).unicode(&x.1));
    all.iter().fold(o, |o, x| o.name(&x.1)).u32(all.len() as u32).u32(st::SUCCESS)
}

fn head(a: &mut In) -> Result<(usize, bool), No> {
    let n = a.u16()? as usize;
    a.u16()?;
    Ok((n, a.ptr()?))
}

fn letters(a: &mut In, h: (usize, bool)) -> Result<String, No> {
    Ok(if h.1 { a.text()? } else { String::new() })
}

fn one_text(a: &mut In) -> Result<String, No> {
    let h = head(a)?;
    letters(a, h)
}

/// Decrypts a password block. The front is filled with random bytes, and the key is always the same
/// for programs on the local machine.
fn password(block: &[u8]) -> Option<String> {
    let salt = block.get(516..532)?;
    let key = md5::Md5::new().chain_update(salt).chain_update(b"SystemLibraryDTC").finalize();
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % 16] as usize) & 255;
        s.swap(i, j)
    }
    let (mut i, mut j) = (0usize, 0usize);
    let plain: Vec<u8> = block[..516]
        .iter()
        .map(|b| {
            i = (i + 1) & 255;
            j = (j + s[i] as usize) & 255;
            s.swap(i, j);
            b ^ s[(s[i] as usize + s[j] as usize) & 255]
        })
        .collect();
    let n = u32::from_le_bytes(plain[512..].try_into().unwrap()) as usize;
    let text = plain.get(512usize.checked_sub(n)?..512).filter(|_| n % 2 == 0)?;
    let t = from_wide(text);
    (!t.chars().any(|c| c.is_control() || c == '\u{fffd}')).then_some(t)
}

const MORE_RIGHTS: Result<Ndr, No> = Err(No::Out(Out::St(st::ACCESS_DENIED)));

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    match go(w, m, op, a) {
        // on failure the status is the last word of an otherwise empty response
        Err(No::Out(Out::St(s))) => {
            let words = match op {
                0 | 7 | 14 | 19 | 27 | 34 | 57 | 62 => 5 + (op == 14) as usize,
                50 | 64 => 5 + if op == 50 { 2 } else { 4 },
                12 => 6,
                1 | 30 | 35 => 5,
                5 | 8 | 20 | 25 | 28 | 36 | 39 | 46 | 47 | 65 | 3 => 1,
                6 | 11 | 13 | 15 => 3,
                16 | 33 => 2,
                17 | 18 => 4,
                40 | 48 | 51 => 5,
                _ => 0,
            };
            let mut v = vec![0; words];
            if op == 64 {
                v[..2].fill(1)
            }
            if matches!(op, 40 | 48 | 51) {
                v[2] = 1
            }
            Ok(Ndr::new().u32s(&v).u32(s))
        }
        x => x,
    }
}

fn go(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    let no = |s: u32| Err(No::Out(Out::St(s)));
    let boss = w.elevated(m);
    let host = m.sys.world.host.to_string();
    let open = |w: &mut Windows, o: Ndr, what: Thing, access: u32| -> Result<Ndr, No> {
        let (all, chief) = what.rights();
        let may = if boss { chief } else { all };
        let mut want = access & !0xf200_0000;
        for (bit, part) in
            [(0x8000_0000u32, all), (0x2000_0000, all), (0x4000_0000, chief), (0x1000_0000, chief), (0x200_0000, may)]
        {
            if access & bit != 0 {
                want |= part
            }
        }
        if want & !may & !0x10_0000 != 0 {
            return Err(No::Out(Out::St(st::ACCESS_DENIED)));
        }
        Ok(o.raw(&w.rpc.add(Held::Account(what, want))))
    };
    match op {
        0 | 57 | 62 => {
            if a.ptr()? {
                if op == 0 {
                    a.u16()?;
                } else {
                    a.text()?;
                }
            }
            if op == 62 {
                a.u32()?;
            }
            let access = a.u32()?;
            return Ok(open(w, o, Thing::Server, access)?.u32(st::SUCCESS));
        }
        64 => {
            if a.ptr()? {
                a.text()?;
            }
            let access = a.u32()?;
            return Ok(open(w, o.u32s(&[1, 1, 3, 0]), Thing::Server, access)?.u32(st::SUCCESS));
        }
        56 => {
            return Ok(o.u16(0).u32(0).u32(st::SUCCESS));
        }
        _ => {}
    }
    let h = a.handle()?;
    let Some(Held::Account(what, access)) = w.rpc.get(&h).cloned() else { return no(st::INVALID_HANDLE) };
    if op == 1 {
        w.rpc.remove(&h);
        return Ok(o.raw(&[0; 20]).u32(st::SUCCESS));
    }
    let tell = |m: &mut Machine, t: String| m.event(What::Process { text: t.into() });
    let need = |bits: u32| if access & bits == bits { Ok(()) } else { Err(No::Out(Out::St(st::ACCESS_DENIED))) };
    let (book, me) = (w.sam.clone(), m.sys.world.me.clone());
    let wide = |own: bool| if own { host.clone() } else { "Builtin".to_string() };
    match (op, what) {
        // SamrQuerySecurityObject
        (3, _) => {
            let (all, chief) = what.rights();
            let mut list = vec![
                (sid(1, &[0]), all & if matches!(what, Thing::Person(_)) { !4 } else { !0 }),
                (sid(5, &[32, 544]), chief),
            ];
            if let Thing::Person(r) = what {
                if r != 501 {
                    list.push((in_own(&me, r), 0x2_0044))
                }
            }
            let aces: Vec<u8> = list
                .iter()
                .flat_map(|(s, r)| Bytes::new().u8(0).u8(0).u16(8 + s.bytes().len() as u16).u32(*r).raw(&s.bytes()).0)
                .collect();
            let who = sid(5, &[32, 544]).bytes();
            let dacl = 20 + 2 * who.len() as u32;
            let b = Bytes::new()
                .u8(1)
                .u8(0)
                .u16(0x8004)
                .u32(20)
                .u32(20 + who.len() as u32)
                .u32(0)
                .u32(dacl)
                .raw(&who)
                .raw(&who);
            let b = b.u8(2).u8(0).u16(8 + aces.len() as u16).u16(list.len() as u16).u16(0).raw(&aces).0;
            Ok(o.ptr(true).u32(b.len() as u32).ptr(true).sized(&b).align(4).u32(st::SUCCESS))
        }
        (5, Thing::Server) => {
            let n = one_text(a)?;
            let s = if n.eq_ignore_ascii_case(&host) {
                own_domain(&me)
            } else if n.eq_ignore_ascii_case("Builtin") {
                sid(5, &[32])
            } else {
                return no(st::NO_SUCH_DOMAIN);
            };
            Ok(o.ptr(true).sid(&s).u32(st::SUCCESS))
        }
        (6, Thing::Server) => Ok(numbered(0, &[(0, wide(true)), (1, wide(false))])),
        (7, Thing::Server) => {
            let access = a.u32()?;
            let s = a.sid()?;
            let own = s == own_domain(&me);
            if !own && s != sid(5, &[32]) {
                return no(st::NO_SUCH_DOMAIN);
            }
            Ok(open(w, o, Thing::Domain { own }, access)?.u32(st::SUCCESS))
        }
        (8 | 46, Thing::Domain { own }) => {
            let class = a.u16()?;
            let count = |g: bool| book.groups.iter().filter(|x| x.own == g).count() as u32;
            let ages = |o: Ndr| old_time(old_time(o, (-(42i64) * 864_000_000_000) as u64), 0);
            let locks = |o: Ndr| old_time(old_time(o, (-6_000_000_000i64) as u64), (-6_000_000_000i64) as u64).u16(10);
            let never = i64::MIN as u64;
            let o = o.ptr(true).u16(class).align(4);
            let general = |o: Ndr| {
                let o = old_time(o, never).unicode("").unicode(&wide(own)).unicode("");
                let o = old_time(o, 0x2a5).u32s(&[1, 3]).u8(1).align(4);
                o.u32s(&[if own { book.people.len() as u32 } else { 0 }, own as u32, count(own)])
            };
            let rest = |o: Ndr| ["", &*wide(own), ""].iter().fold(o, |o, t| o.name(t));
            let o = match class {
                1 => ages(o.u16(0).u16(0).u32(0)),
                2 => rest(general(o)),
                3 => old_time(o, never),
                4 | 6 => texts(o, &[""]),
                5 => texts(o, &[&wide(own)]),
                7 => o.u16(3).align(4),
                8 => old_time(old_time(o, 0x2a5), filetime(INSTALLED)),
                9 => o.u32(1),
                11 => rest(locks(general(o)).align(4)),
                12 => locks(o).align(4),
                13 => old_time(old_time(old_time(o, 0x2a5), filetime(INSTALLED)), 0),
                c => return Err(No::Unknown(format!("unsupported domain information class {c}"))),
            };
            Ok(o.align(4).u32(st::SUCCESS))
        }
        (11 | 13 | 15, Thing::Domain { own }) => {
            need(0x100)?;
            let from = a.u32()? as usize;
            let want = if op == 13 { a.u32()? } else { 0 };
            let mut all: Vec<(u32, String)> = match op {
                11 if own => vec![(513, "None".into())],
                13 if own => book
                    .people
                    .iter()
                    .filter(|p| want == 0 || p.flags & want != 0)
                    .map(|p| (p.rid, p.name.clone()))
                    .collect(),
                15 => book.groups.iter().filter(|g| g.own == own).map(|g| (g.rid, g.name.clone())).collect(),
                _ => vec![],
            };
            all.sort_by_key(|x| x.1.to_lowercase());
            tell(m, format!("lists the {}", if op == 13 { "users" } else { "groups" }));
            Ok(numbered(all.len() as u32, all.get(from..).unwrap_or(&[])))
        }
        (16, Thing::Domain { own }) => {
            let n = a.u32()? as usize;
            a.u32()?;
            a.u32()?;
            let there = (0..n.min(1000)).map(|_| a.ptr()).collect::<Result<Vec<_>, _>>()?;
            let who = there.iter().filter(|t| **t).map(|_| a.sid()).collect::<Result<Vec<_>, _>>()?;
            let hits: Vec<u32> = book
                .groups
                .iter()
                .filter(|g| g.own == own && g.members.iter().any(|x| who.contains(x)))
                .map(|g| g.rid)
                .collect();
            Ok(list(o, &hits, |o, r| o.u32(*r)).u32(st::SUCCESS))
        }
        (17, Thing::Domain { own }) => {
            let n = [a.u32()?, a.u32()?, a.u32()?, a.u32()?][3].min(1000);
            let heads = (0..n).map(|_| head(a)).collect::<Result<Vec<_>, _>>()?;
            let mut ids = vec![];
            for h in heads {
                let t = letters(a, h)?;
                let same = |n: &str| n.eq_ignore_ascii_case(&t);
                let hit = book.people.iter().find(|p| own && same(&p.name)).map(|p| (p.rid, 1));
                let hit = hit.or_else(|| (own && same("None")).then_some((513, 2)));
                ids.push(
                    hit.or_else(|| book.groups.iter().find(|g| g.own == own && same(&g.name)).map(|g| (g.rid, 4)))
                        .unwrap_or((0, 8)),
                )
            }
            let o = list(o, &ids, |o, x| o.u32(x.0));
            Ok(list(o, &ids, |o, x| o.u32(x.1)).u32(mapped(ids.iter().filter(|x| x.1 != 8).count(), ids.len())))
        }
        (18, Thing::Domain { own }) => {
            let n = [a.u32()?, a.u32()?, a.u32()?, a.u32()?][3].min(1000);
            let mut found = vec![];
            for _ in 0..n {
                let r = a.u32()?;
                let hit = book
                    .person(r)
                    .filter(|_| own)
                    .map(|p| (p.name.clone(), 1))
                    .or_else(|| (own && r == 513).then(|| ("None".into(), 2)));
                found.push(hit.or_else(|| book.group(own, r).map(|g| (g.name.clone(), 4))).unwrap_or_default())
            }
            let o = o.u32(n).ptr(true).u32(n);
            let o = found.iter().fold(o, |o, x| if x.1 == 0 { o.u32s(&[0, 0]) } else { o.unicode(&x.0) });
            let o = found.iter().filter(|x| x.1 != 0).fold(o, |o, x| o.name(&x.0)).align(4);
            Ok(list(o, &found, |o, x| o.u32(if x.1 == 0 { 8 } else { x.1 }))
                .u32(mapped(found.iter().filter(|x| x.1 != 0).count(), found.len())))
        }
        (19 | 27 | 34, Thing::Domain { own }) => {
            let (access, rid) = (a.u32()?, a.u32()?);
            let what = match op {
                19 if own && rid == 513 => Thing::Everyone,
                19 => return no(st::NO_SUCH_GROUP),
                27 if book.group(own, rid).is_some() => Thing::Group { own, rid },
                27 => return no(st::NO_SUCH_ALIAS),
                _ if own && book.person(rid).is_some() => Thing::Person(rid),
                _ => return no(st::NO_SUCH_USER),
            };
            Ok(open(w, o, what, access)?.u32(st::SUCCESS))
        }
        (20, Thing::Everyone) => {
            let class = a.u16()?;
            let o = o.ptr(true).u16(class).align(4);
            let (name, note) = ("None", "Ordinary users");
            let o = match class {
                1 | 5 => o.unicode(name).u32s(&[7, book.people.len() as u32]).unicode(note).name(name).name(note),
                2 => texts(o, &[name]),
                3 => o.u32(7),
                4 => texts(o, &[note]),
                c => return Err(No::Unknown(format!("unsupported group information class {c}"))),
            };
            Ok(o.align(4).u32(st::SUCCESS))
        }
        (25, Thing::Everyone) => {
            let all: Vec<u32> = book.people.iter().map(|p| p.rid).collect();
            let n = all.len() as u32;
            let o = o.ptr(true).u32(n).ptr(true).ptr(true).u32(n).u32s(&all).u32(n).u32s(&vec![7; all.len()]);
            Ok(o.u32(st::SUCCESS))
        }
        (28, Thing::Group { own, rid }) => {
            need(8)?;
            let class = a.u16()?;
            let Some(g) = book.group(own, rid) else { return no(st::NO_SUCH_ALIAS) };
            let o = o.ptr(true).u16(class).align(4);
            let o = match class {
                1 => o.unicode(&g.name).u32(g.members.len() as u32).unicode(&g.comment).name(&g.name).name(&g.comment),
                2 => texts(o, &[&g.name]),
                3 => texts(o, &[&g.comment]),
                c => return Err(No::Unknown(format!("unsupported group information class {c}"))),
            };
            Ok(o.align(4).u32(st::SUCCESS))
        }
        (33, Thing::Group { own, rid }) => {
            need(4)?;
            let Some(g) = book.group(own, rid) else { return no(st::NO_SUCH_ALIAS) };
            tell(m, format!("lists the members of the group {}", g.name));
            let o = list(o, &g.members, |o, _| o.ptr(true));
            Ok(g.members.iter().fold(o, |o, s| o.sid(s)).u32(st::SUCCESS))
        }
        (36 | 47, Thing::Person(rid)) => {
            let class = a.u16()?;
            let Some(p) = book.person(rid) else { return no(st::NO_SUCH_USER) };
            let o = about(o.ptr(true).u16(class).align(4), p, class)?;
            Ok(o.align(4).u32(st::SUCCESS))
        }
        (39, Thing::Person(rid)) => {
            let Some(p) = book.person(rid) else { return no(st::NO_SUCH_USER) };
            Ok(o.ptr(true).u32(1).ptr(true).u32(1).u32s(&[p.group, 7]).u32(st::SUCCESS))
        }
        // SamrGetUserDomainPasswordInformation
        (44, Thing::Person(_)) => Ok(o.u16(0).u32(0).u32(st::SUCCESS)),
        (40 | 48 | 51, Thing::Domain { own }) => {
            let class = a.u16()?;
            let (from, most) = (a.u32()? as usize, a.u32()? as usize);
            let mut p: Vec<&Person> = book.people.iter().filter(|_| own).collect();
            p.sort_by_key(|p| p.name.to_lowercase());
            let len = |o: Ndr, all: usize, now: usize| {
                o.u32s(&[all as u32 * 100, now as u32 * 100])
                    .u16(class)
                    .align(4)
                    .u32(now as u32)
                    .ptr(true)
                    .u32(now as u32)
            };
            let o = match class {
                1 => {
                    tell(m, "lists the users".into());
                    let now: Vec<_> = p.iter().skip(from).take(most).collect();
                    let mut o = len(o, p.len(), now.len());
                    for (i, p) in now.iter().enumerate() {
                        o = o
                            .u32s(&[(from + i) as u32 + 1, p.rid, p.flags])
                            .unicode(&p.name)
                            .unicode(&p.texts[COMMENT])
                            .unicode(&p.full)
                    }
                    now.iter().fold(o, |o, p| o.name(&p.name).name(&p.texts[COMMENT]).name(&p.full))
                }
                2 => len(o, 0, 0),
                3 => {
                    let there = own && from == 0;
                    let o = len(o, own as usize, there as usize);
                    if there {
                        o.u32s(&[1, 513, 7])
                            .unicode("None")
                            .unicode("Ordinary users")
                            .name("None")
                            .name("Ordinary users")
                    } else {
                        o
                    }
                }
                c => return Err(No::Unknown(format!("unsupported account list {c}"))),
            };
            Ok(o.align(4).u32(st::SUCCESS))
        }
        (65, _) => {
            let rid = a.u32()?;
            let s = if matches!(what, Thing::Domain { own: false } | Thing::Group { own: false, .. }) {
                sid(5, &[32, rid])
            } else {
                in_own(&me, rid)
            };
            Ok(o.ptr(true).sid(&s).u32(st::SUCCESS))
        }

        (12 | 14 | 50, Thing::Domain { own }) => {
            let name = one_text(a)?;
            if op == 50 {
                a.u32()?;
            }
            let want = a.u32()?;
            need(if op == 14 { 0x40 } else { 0x10 })?;
            let same = |n: &str| n.eq_ignore_ascii_case(&name);
            if !own || name.is_empty() || name.len() > 256 || book.people.len() > 5000 || book.groups.len() > 5000 {
                return no(st::INVALID_PARAMETER);
            }
            if same("None") || same(&host) || book.people.iter().any(|p| same(&p.name)) {
                return no(st::USER_EXISTS);
            }
            if book.groups.iter().any(|g| same(&g.name)) {
                return no(st::ALIAS_EXISTS);
            }
            let b = Arc::make_mut(&mut w.sam);
            let rid = b.next;
            b.next += 1;
            tell(m, format!("created the {} {name:?}", if op == 14 { "group" } else { "user" }));
            let what = if op == 14 {
                b.groups.push(Group { own: true, rid, name, comment: String::new(), members: vec![] });
                Thing::Group { own: true, rid }
            } else {
                let p = Person {
                    rid,
                    name,
                    full: String::new(),
                    texts: Default::default(),
                    flags: NORMAL | DISABLED | NO_PASSWORD_NEEDED,
                    group: 513,
                    country: 0,
                    page: 0,
                    expires: i64::MAX as u64,
                    set: 0,
                    password: Some(String::new()),
                    logons: 0,
                    last: 0,
                };
                b.people.push(p);
                Thing::Person(rid)
            };
            let o = open(w, o, what, want)?;
            Ok(if op == 50 { o.u32s(&[what.rights().1, rid]) } else { o.u32(rid) }.u32(st::SUCCESS))
        }
        (30 | 35, Thing::Person(_) | Thing::Group { .. }) => {
            need(0x1_0000)?;
            let b = Arc::make_mut(&mut w.sam);
            let (kind, name) = match what {
                Thing::Person(rid) if rid < 1000 => return no(st::SPECIAL_ACCOUNT),
                Thing::Group { own: false, .. } => return no(st::SPECIAL_ACCOUNT),
                Thing::Person(rid) => {
                    let Some(i) = b.people.iter().position(|p| p.rid == rid) else { return no(st::NO_SUCH_USER) };
                    b.groups.iter_mut().for_each(|g| g.members.retain(|s| *s != in_own(&me, rid)));
                    ("user", b.people.remove(i).name)
                }
                Thing::Group { rid, .. } => {
                    let Some(i) = b.groups.iter().position(|g| g.own && g.rid == rid) else {
                        return no(st::NO_SUCH_ALIAS);
                    };
                    ("group", b.groups.remove(i).name)
                }
                _ => unreachable!(),
            };
            tell(m, format!("deleted the {kind} {name:?}"));
            w.rpc.remove(&h);
            Ok(o.raw(&[0; 20]).u32(st::SUCCESS))
        }
        (31 | 32, Thing::Group { own, rid }) => {
            let s = a.sid()?;
            need(if op == 31 { 1 } else { 2 })?;
            let who = lsa::by_sid(w, &m.sys.world, &s).map_or(s.text(), |x| {
                if x.domain.is_empty() {
                    x.name
                } else {
                    format!("{}\\{}", x.domain, x.name)
                }
            });
            let b = Arc::make_mut(&mut w.sam);
            let Some(g) = b.groups.iter_mut().find(|g| (g.own, g.rid) == (own, rid)) else {
                return no(st::NO_SUCH_ALIAS);
            };
            let there = g.members.iter().position(|x| *x == s);
            match (op, there) {
                (31, Some(_)) => return no(st::MEMBER_IN_ALIAS),
                (31, None) => g.members.push(s),
                (_, None) => return no(st::MEMBER_NOT_IN_ALIAS),
                (_, Some(i)) => {
                    g.members.remove(i);
                }
            }
            tell(
                m,
                format!("{who} is {} a member of the group {}", if op == 31 { "now" } else { "no longer" }, g.name),
            );
            Ok(o.u32(st::SUCCESS))
        }
        (22 | 24, Thing::Everyone) => Ok(o.u32(st::SUCCESS)),
        (29, Thing::Group { own, rid }) => {
            let class = a.u16()?;
            let tag = a.u16()?;
            need(0x10)?;
            let _ = tag;
            let t = one_text(a)?;
            let b = Arc::make_mut(&mut w.sam);
            let Some(g) = b.groups.iter_mut().find(|g| (g.own, g.rid) == (own, rid)) else {
                return no(st::NO_SUCH_ALIAS);
            };
            match class {
                2 => g.name = t,
                3 => g.comment = t,
                c => return Err(No::Unknown(format!("unsupported group change {c}"))),
            }
            Ok(o.u32(st::SUCCESS))
        }
        (37 | 58, Thing::Person(rid)) => {
            let class = a.u16()?;
            a.u16()?;
            if access & 0xa4 == 0 {
                return MORE_RIGHTS;
            }
            let now = filetime(m.unix());
            let b = Arc::make_mut(&mut w.sam);
            let Some(p) = b.people.iter_mut().find(|p| p.rid == rid) else { return no(st::NO_SUCH_USER) };
            for t in change(p, class, a, now)? {
                tell(m, format!("user {:?}: {t}", p.name))
            }
            Ok(o.u32(st::SUCCESS))
        }
        _ => Err(No::Unknown(format!("called on {what:?}:"))),
    }
}

fn mapped(found: usize, all: usize) -> u32 {
    match found {
        n if n == all => st::SUCCESS,
        0 => 0xc000_0073,
        _ => 0x107,
    }
}

fn about(o: Ndr, p: &Person, class: u16) -> Result<Ndr, No> {
    let expired = p.set == 0 && p.flags & (FOR_EVER | DISABLED) == 0;
    let flags = p.flags | if expired { EXPIRED } else { 0 };
    let [home, drive, script, profile, comment, stations, own, parms] = p.texts.each_ref().map(|t| t.as_str());
    let hours = |o: Ndr| o.u16(168).ptr(true);
    let all_hours = |o: Ndr| o.u32s(&[1260, 0, 21]).raw(&[0xff; 21]).align(4);
    let must = if p.flags & FOR_EVER != 0 {
        i64::MAX as u64
    } else if p.set == 0 {
        0
    } else {
        p.set + 42 * 864_000_000_000
    };
    Ok(match class {
        1 => {
            let o = o.unicode(&p.name).unicode(&p.full).u32(p.group).unicode(comment).unicode(own);
            [&*p.name, &p.full, comment, own].iter().fold(o, |o, t| o.name(t))
        }
        2 => o.unicode(own).unicode("").u16(p.country).u16(p.page).name(own).name(""),
        3 | 5 => {
            let o = o.unicode(&p.name).unicode(&p.full).u32s(&[p.rid, p.group]);
            let o = if class == 3 {
                let o = [home, drive, script, profile, stations].iter().fold(o, |o, t| o.unicode(t));
                let o = [p.last, 0, p.set, p.set, must].iter().fold(o, |o, t| old_time(o, *t));
                hours(o.align(4)).u16(0).u16(p.logons).u32(flags)
            } else {
                let o = [home, drive, script, profile, comment, stations].iter().fold(o, |o, t| o.unicode(t));
                let o = hours(old_time(old_time(o, p.last), 0)).u16(0).u16(p.logons);
                old_time(old_time(o.align(4), p.set), p.expires).u32(flags)
            };
            let o = [&*p.name, &p.full, home, drive, script, profile].iter().fold(o, |o, t| o.name(t));
            let o = if class == 5 { o.name(comment) } else { o };
            all_hours(o.name(stations))
        }
        4 => all_hours(hours(o)),
        6 => texts(o, &[&p.name, &p.full]),
        7 => texts(o, &[&p.name]),
        8 => texts(o, &[&p.full]),
        9 => o.u32(p.group),
        10 => texts(o, &[home, drive]),
        11 => texts(o, &[script]),
        12 => texts(o, &[profile]),
        13 => texts(o, &[comment]),
        14 => texts(o, &[stations]),
        16 => o.u32(flags),
        17 => old_time(o, p.expires),
        20 => texts(o, &[parms]),
        21 => {
            let o = [p.last, 0, p.set, p.expires, p.set, must].iter().fold(o, |o, t| old_time(o, *t));
            let t = [&*p.name, &p.full, home, drive, script, profile, comment, stations, own, parms];
            let o = t.iter().fold(o, |o, t| o.unicode(t));
            let o = o.u32s(&[0, 0, 0, 0, 0, 0, 0, 0]);
            let o =
                hours(o.u32s(&[p.rid, p.group, flags, 0x0bff_ffff])).u16(0).u16(p.logons).u16(p.country).u16(p.page);
            let o = o.u8(0).u8((p.set != 0) as u8).u8(expired as u8).u8(0);
            all_hours(t.iter().fold(o, |o, t| o.name(t)))
        }
        28.. => return Err(No::Out(Out::St(st::INVALID_INFO_CLASS))),
        c => return Err(No::Unknown(format!("unsupported user information class {c}"))),
    })
}

fn change(p: &mut Person, class: u16, a: &mut In, now: u64) -> Result<Vec<String>, No> {
    let mut said = vec![];
    match class {
        6 => {
            let h = [head(a)?, head(a)?];
            p.name = letters(a, h[0])?;
            p.full = letters(a, h[1])?
        }
        7 => p.name = one_text(a)?,
        8 => p.full = one_text(a)?,
        9 => p.group = a.u32()?,
        10 => {
            let h = [head(a)?, head(a)?];
            p.texts[0] = letters(a, h[0])?;
            p.texts[1] = letters(a, h[1])?
        }
        11..=14 | 20 => {
            let i = [2, 3, 4, 5][if class == 20 { 0 } else { class as usize - 11 }];
            p.texts[if class == 20 { 7 } else { i }] = one_text(a)?
        }
        16 => flags(p, a.u32()?, &mut said),
        17 => p.expires = a.u32()? as u64 | (a.u32()? as u64) << 32,
        21 | 23 | 25 => {
            let mut times = [0u64; 6];
            for t in &mut times {
                *t = a.u32()? as u64 | (a.u32()? as u64) << 32
            }
            let heads = (0..10).map(|_| head(a)).collect::<Result<Vec<_>, _>>()?;
            let (lm, nt, private) = (head(a)?, head(a)?, head(a)?);
            let (_, sd) = (a.u32()?, a.ptr()?);
            let (_, group, control, which) = (a.u32()?, a.u32()?, a.u32()?, a.u32()?);
            a.u16()?;
            let hours = a.ptr()?;
            let numbers = [a.u16()?, a.u16()?, a.u16()?, a.u16()?];
            let bits = a.raw(4)?;
            let block = if class == 21 { vec![] } else { a.raw(if class == 25 { 532 } else { 516 })? };
            for (i, h) in heads.into_iter().enumerate() {
                let t = letters(a, h)?;
                let bit = [1, 2, 0x40, 0x80, 0x100, 0x200, 0x10, 0x400, 0x20, 0x20_0000][i];
                if which & bit != 0 {
                    match i {
                        0 => p.name = t,
                        1 => p.full = t,
                        i => p.texts[i - 2] = t,
                    }
                }
            }
            let _ = (lm, nt, private, sd, hours);
            if which & 8 != 0 {
                p.group = group
            }
            if which & 0x40_0000 != 0 {
                p.country = numbers[2]
            }
            if which & 0x80_0000 != 0 {
                p.page = numbers[3]
            }
            if which & 0x8_0000 != 0 {
                p.expires = times[3]
            }
            if which & 0x10_0000 != 0 {
                flags(p, control, &mut said)
            }
            if which & 0x300_0000 != 0 {
                p.set = if bits[2] != 0 && which & 0x800_0000 != 0 { 0 } else { now };
                said.push(new_password(p, &block))
            }
        }
        24 | 26 => {
            let block = a.raw(if class == 26 { 532 } else { 516 })?;
            p.set = if a.raw(1)?[0] != 0 { 0 } else { now };
            said.push(new_password(p, &block))
        }
        c => return Err(No::Unknown(format!("unsupported user change {c}"))),
    }
    Ok(said)
}

fn new_password(p: &mut Person, block: &[u8]) -> String {
    p.password = password(block);
    p.password.as_ref().map_or("has a new password".into(), |t| format!("has the new password {t:?}"))
}

fn flags(p: &mut Person, new: u32, said: &mut Vec<String>) {
    let new = new & !(EXPIRED | LOCKED);
    if (new ^ p.flags) & DISABLED != 0 {
        said.push(if new & DISABLED != 0 { "is disabled" } else { "is enabled" }.into())
    }
    p.flags = new
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn book() {
        let me = Owner::new(true, 7, None);
        let b = Book::new(&me);
        assert_eq!(b.person(RID).unwrap().name, me.user);
        assert!(b.group(false, 544).unwrap().members.contains(&user_sid(&me)));
        assert_eq!(b.made().count(), 0);
    }
}
