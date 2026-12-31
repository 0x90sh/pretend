//! Access tokens: accounts, groups, privileges and integrity levels, and the calls that query and
//! change them.

use super::secure::Ace;
use super::*;
use crate::owner::{Owner, RID};
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("OpenProcessToken", |w, m, a| open_process(w, m, a[0], a[1], 0, a[2])),
    ("OpenProcessTokenEx", |w, m, a| open_process(w, m, a[0], a[1], a[2], a[3])),
    ("OpenThreadToken", |w, m, a| open_thread(w, m, a[0], a[1], a[2], 0, a[3])),
    ("OpenThreadTokenEx", |w, m, a| open_thread(w, m, a[0], a[1], a[2], a[3], a[4])),
    ("DuplicateToken", duplicate),
    ("FilterToken", filter),
    ("QueryInformationToken", query),
    ("SetInformationToken", set),
    ("AdjustPrivilegesToken", adjust),
    ("AdjustGroupsToken", adjust_groups),
    ("PrivilegeCheck", check_privileges),
    ("CompareTokens", compare),
    ("AccessCheck", |w, m, a| access_check(w, m, 0, [a[0], a[1], a[2], a[3], a[6], a[7]])),
    ("AccessCheckByType", |w, m, a| access_check(w, m, a[1], [a[0], a[2], a[3], a[6], a[9], a[10]])),
    ("QuerySecurityAttributesToken", query_attributes),
    ("ImpersonateAnonymousToken", |w, m, a| w.thread(m, a[0], 0x100).and(Err(Out::St(st::ACCESS_DENIED)))),
    ("AllocateLocallyUniqueId", |w, m, a| {
        w.luid += 1;
        m.cpu.write_u64(a[0], w.luid)?;
        Ok(st::SUCCESS)
    }),
    ("PrivilegeObjectAuditAlarm", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("PrivilegedServiceAuditAlarm", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
    ("CloseObjectAuditAlarm", |_, _, _| Err(Out::St(st::PRIVILEGE_NOT_HELD))),
];

#[derive(Clone, PartialEq, Eq, Debug, Keep)]
pub struct Sid(pub u64, pub Vec<u32>);
impl Sid {
    pub fn bytes(&self) -> Vec<u8> {
        let b = Bytes::new().u8(1).u8(self.1.len() as u8).raw(&self.0.to_be_bytes()[2..]);
        self.1.iter().fold(b, |b, v| b.u32(*v)).0
    }

    pub fn read(b: &[u8]) -> Option<Sid> {
        let n = *b.get(1)? as usize;
        if b[0] != 1 || n > 15 || b.len() < 8 + n * 4 {
            return None;
        }
        let mut auth = [0; 8];
        auth[2..].copy_from_slice(&b[2..8]);
        let sub = b[8..8 + n * 4].chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()));
        Some(Sid(u64::from_be_bytes(auth), sub.collect()))
    }

    pub fn load(m: &mut Machine, at: u64) -> Result<Sid, Out> {
        let n = m.cpu.read_u8(at + 1)? as usize;
        let b = m.cpu.read_vec(at, 8 + n.min(15) * 4)?;
        Sid::read(&b).ok_or(Out::St(st::INVALID_SID))
    }

    pub fn text(&self) -> String {
        self.1.iter().fold(format!("S-1-{}", self.0), |t, v| format!("{t}-{v}"))
    }
}

pub fn sid(auth: u64, sub: &[u32]) -> Sid {
    Sid(auth, sub.to_vec())
}

pub fn own_domain(me: &Owner) -> Sid {
    sid(5, &[&[21], &me.sid[..]].concat())
}

pub fn in_own(me: &Owner, rid: u32) -> Sid {
    sid(5, &[&[21], &me.sid[..], &[rid]].concat())
}

pub fn user_sid(me: &Owner) -> Sid {
    in_own(me, RID)
}

pub fn logon_sid() -> Sid {
    sid(5, &[5, 0, 0x3_e6f0])
}

#[derive(Clone, Keep)]
pub struct Token {
    pub id: u64,
    pub logon: u64,
    pub primary: bool,
    /// The impersonation level, from 0 anonymous to 3 delegation.
    pub level: u32,
    pub user: Sid,
    /// With their `SE_GROUP_*` attributes.
    pub groups: Vec<(Sid, u32)>,
    pub rights: Vec<(u32, u32)>,
    pub owner: Sid,
    pub group: Sid,
    /// 8192 is medium, 12288 high.
    pub integrity: u32,
    pub session: u32,
    pub inert: bool,
    pub restricted: Vec<Sid>,
    pub virtualize: bool,
    pub dacl: Vec<u8>,
    pub modified: u64,
}

pub const SECURITY: u32 = 8;
pub const TAKE_OWNERSHIP: u32 = 9;
pub const BACKUP: u32 = 17;
pub const RESTORE: u32 = 18;
pub const DEBUG: u32 = 20;
pub const CREATE_GLOBAL: u32 = 30;
pub const RELABEL: u32 = 32;

const ON: u32 = 7;
const DENY_ONLY: u32 = 0x10;

impl Token {
    pub fn user(owner: &Owner, logon: u64) -> Token {
        let me = user_sid(owner);
        let none = in_own(owner, 513);
        let groups = vec![
            (none.clone(), ON),
            (sid(1, &[0]), ON),
            (sid(5, &[114]), DENY_ONLY),
            (sid(5, &[32, 544]), DENY_ONLY),
            (sid(5, &[32, 545]), ON),
            (sid(5, &[4]), ON),
            (sid(2, &[1]), ON),
            (sid(5, &[11]), ON),
            (sid(5, &[15]), ON),
            (sid(5, &[113]), ON),
            (logon_sid(), 0xc000_0007),
            (sid(2, &[0]), ON),
            (sid(5, &[64, 10]), ON),
            (sid(16, &[8192]), 0x60),
        ];
        let mut t = Token {
            id: logon + 0x91c,
            logon,
            primary: true,
            level: 0,
            owner: me.clone(),
            user: me,
            groups,
            rights: vec![(19, 0), (23, 3), (25, 0), (33, 0), (34, 0)],
            group: none,
            integrity: 8192,
            session: 1,
            inert: false,
            restricted: vec![],
            virtualize: false,
            dacl: vec![],
            modified: logon + 0x3a1,
        };
        t.dacl = usual_list(&t.user);
        t
    }

    pub fn raised(mut self) -> Token {
        self.integrity = 12288;
        self.groups.iter_mut().filter(|g| g.1 == DENY_ONLY).for_each(|g| g.1 = if g.0 .1[0] == 32 { 0xf } else { ON });
        self.groups.last_mut().unwrap().0 = sid(16, &[12288]);
        self.rights = ADMIN.iter().map(|(l, on)| (*l, if *on { 3 } else { 0 })).collect();
        self.owner = sid(5, &[32, 544]);
        self.dacl = usual_list(&self.owner);
        self
    }

    pub fn system() -> Token {
        let groups =
            vec![(sid(5, &[32, 544]), 0xe), (sid(1, &[0]), ON), (sid(5, &[11]), ON), (sid(16, &[16384]), 0x60)];
        let me = sid(5, &[18]);
        Token {
            id: 0,
            logon: 0x3e7,
            primary: false,
            level: 2,
            owner: me.clone(),
            group: me.clone(),
            groups,
            rights: vec![],
            integrity: 16384,
            session: 0,
            inert: false,
            restricted: vec![],
            virtualize: false,
            dacl: usual_list(&me),
            user: me,
            modified: 0x3e7,
        }
    }

    pub fn may(&self, privilege: u32) -> bool {
        self.rights.iter().any(|r| r.0 == privilege && r.1 & 2 != 0)
    }

    pub fn has(&self, s: &Sid, deny: bool) -> bool {
        self.user == *s || self.groups.iter().any(|(g, a)| g == s && (a & 4 != 0 || deny && a & DENY_ONLY != 0))
    }
}

fn usual_list(who: &Sid) -> Vec<u8> {
    const ALL: u32 = 0x1000_0000;
    secure::acl(&[
        Ace::new(0, 0, ALL, who),
        Ace::new(0, 0, ALL, &sid(5, &[18])),
        Ace::new(0, 0, 0xa000_0000, &logon_sid()),
    ])
}

fn open_process(w: &mut Windows, m: &mut Machine, h: u64, access: u64, flags: u64, out: u64) -> R {
    m.cpu.probe_write(out, 8)?;
    let o = w.need(m, h, "Process", 0x1000)?;
    let pid = kind_of!(w, o, Ob::Process(p) => *p)?;
    let t = w.procs.get(&pid).map(|p| p.token).ok_or(Out::St(st::ACCESS_DENIED))?;
    let access = w.grant(m, t, access as u32)?;
    let h = w.new_handle(m, t, access, flags as u32);
    m.cpu.write_u64(out, h)?;
    Ok(st::SUCCESS)
}

fn open_thread(w: &mut Windows, m: &mut Machine, h: u64, access: u64, as_self: u64, flags: u64, out: u64) -> R {
    m.cpu.probe_write(out, 8)?;
    let t = w.thread(m, h, 0x800)?;
    let (t, _) = w.tasks[&t].token.ok_or(Out::St(st::NO_TOKEN))?;
    if kind_of!(w, t, Ob::Token(t) => t.level == 0)? {
        return Err(Out::St(st::CANT_OPEN_ANONYMOUS));
    }
    let access = match w.sd_of(m, t) {
        Some(sd) if as_self as u8 != 0 => {
            let own = w.procs.get(&m.pid()).map_or(0, |p| p.token);
            let own = kind_of!(w, own, Ob::Token(t) => t.clone())?;
            sd.judge(&own, access as u32, &kinds::map("Token"), 0).map_err(Out::St)?
        }
        _ => w.grant(m, t, access as u32)?,
    };
    let h = w.new_handle(m, t, access, flags as u32);
    m.cpu.write_u64(out, h)?;
    Ok(st::SUCCESS)
}

impl Windows {
    pub fn acting(&self, m: &Machine) -> Arc<Token> {
        let t = match self.tasks.get(&m.tid()).and_then(|t| t.token).and_then(|t| self.ob(t.0)) {
            Some(Ob::Token(t)) => t.clone(),
            _ => self.own_token(m),
        };
        if self.ke.is_some() && Windows::in_kernel(m) {
            return Arc::new(Token { rights: (2..=36).map(|r| (r, 3)).collect(), ..(*t).clone() });
        }
        t
    }

    pub fn own_token(&self, m: &Machine) -> Arc<Token> {
        match self.procs.get(&m.pid()).and_then(|p| self.ob(p.token)) {
            Some(Ob::Token(t)) => t.clone(),
            _ => Arc::new(Token::user(&m.sys.world.me, 0)),
        }
    }

    pub fn session(&self, pid: u32) -> u32 {
        match self.procs.get(&pid).and_then(|p| self.ob(p.token)) {
            Some(Ob::Token(t)) => t.session,
            _ => 1,
        }
    }

    pub fn token_of(&self, m: &Machine, h: u64, access: u32) -> Result<(u32, Arc<Token>), Out> {
        let o = self.need(m, h, "Token", access)?;
        Ok((o, kind_of!(self, o, Ob::Token(t) => t.clone())?))
    }

    pub fn add_token(&mut self, mut t: Token) -> u32 {
        self.luid += 1;
        t.id = self.luid;
        self.new_obj(Ob::Token(Arc::new(t)))
    }
}

impl Windows {
    pub fn act_as(&mut self, m: &mut Machine, t: Option<Token>) {
        let new = t.map(|t| {
            let o = self.add_token(t);
            self.hold(o);
            (o, 0x000f_01ff)
        });
        let Some(x) = self.tasks.get_mut(&m.tid()) else { return };
        if let Some((o, _)) = std::mem::replace(&mut x.token, new) {
            self.unref(m, o)
        }
    }
}

fn duplicate(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[5], 8)?;
    let (o, t) = w.token_of(m, a[0], 2)?;
    let at = attr(m, a[2])?;
    let mut t = (*t).clone();
    let was = t.primary;
    t.primary = a[4] as u32 == 1;
    t.level = match at.qos {
        0 if was => 0,
        0 => t.level,
        q => m.cpu.read_u32(q + 4)?.min(3),
    };
    let access = if a[1] as u32 == 0 { w.handle(m, a[0])?.access } else { a[1] as u32 };
    debug_assert!(w.ob(o).is_some());
    let new = w.add_token(t);
    let h = w.new_handle(m, new, access, at.flags);
    m.cpu.write_u64(a[5], h)?;
    Ok(st::SUCCESS)
}

fn filter(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, flags, disable, delete, restrict, out, ..] = *a;
    m.cpu.probe_write(out, 8)?;
    let (_, t) = w.token_of(m, h, 2)?;
    let mut t = (*t).clone();
    let list = |m: &mut Machine, at: u64| -> Result<Vec<Sid>, Out> {
        if at == 0 {
            return Ok(vec![]);
        }
        let n = m.cpu.read_u32(at)?.min(1024) as u64;
        (0..n).map(|i| m.cpu.read_u64(at + 8 + i * 16).map_err(Out::from).and_then(|p| Sid::load(m, p))).collect()
    };
    for s in list(m, disable)? {
        t.groups.iter_mut().filter(|g| g.0 == s).for_each(|g| g.1 = g.1 & !ON | DENY_ONLY)
    }
    t.restricted.extend(list(m, restrict)?);
    if flags & 1 != 0 {
        t.rights.retain(|r| r.0 == 23)
    } else if delete != 0 {
        for i in 0..m.cpu.read_u32(delete)?.min(64) as u64 {
            let luid = m.cpu.read_u32(delete + 4 + i * 12)?;
            t.rights.retain(|r| r.0 != luid)
        }
    }
    t.inert |= flags & 2 != 0;
    let access = w.handle(m, h)?.access;
    let new = w.add_token(t);
    let h = w.new_handle(m, new, access, 0);
    m.cpu.write_u64(out, h)?;
    Ok(st::SUCCESS)
}

fn compare(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (x, y) = (w.token_of(m, a[0], 8)?.1, w.token_of(m, a[1], 8)?.1);
    let same =
        x.user == y.user && x.groups == y.groups && x.rights.len() == y.rights.len() && x.restricted == y.restricted;
    m.cpu.write(a[2], &[same as u8])?;
    Ok(st::SUCCESS)
}

fn groups(list: &[(Sid, u32)], at: u64) -> Vec<u8> {
    let start = 8 + list.len() * 16;
    let (mut head, mut tail) = (Bytes::new().u32(list.len() as u32).u32(0), vec![]);
    for (s, a) in list {
        head = head.u64(at + (start + tail.len()) as u64).u32(*a).u32(0);
        tail.extend(s.bytes())
    }
    head.raw(&tail).0
}

fn privileges(t: &Token) -> Vec<u8> {
    let b = Bytes::new().u32(t.rights.len() as u32);
    t.rights.iter().fold(b, |b, (l, a)| b.u32(*l).u32(0).u32(*a)).0
}

/// `TOKEN_ACCESS_INFORMATION`, with which a program runs access checks itself. Each list starts with
/// a hash table over the last subauthority of the SIDs.
fn for_checks(t: &Token, buf: u64) -> Vec<u8> {
    const HEAD: usize = 0x58;
    let list = |l: &[(Sid, u32)], at: usize| {
        let mut table = [0u64; 32];
        for (i, (s, _)) in l.iter().enumerate().take(64) {
            let last = s.1.last().copied().unwrap_or(0) as usize;
            table[last & 15] |= 1 << i;
            table[16 + (last >> 4 & 15)] |= 1 << i
        }
        let from = buf + at as u64 + 0x110;
        let b = Bytes::new().u32(l.len() as u32).u32(0).u64(if l.is_empty() { 0 } else { from });
        let b = table.iter().fold(b, |b, v| b.u64(*v));
        b.raw(&groups(l, from - 8)[8..]).pad(8).0
    };
    let limits: Vec<_> = t.restricted.iter().map(|s| (s.clone(), 7)).collect();
    let mut rest = vec![];
    let at = [&[&[(t.user.clone(), 0)][..], &t.groups].concat()[..], &limits, &[]].map(|l| {
        let at = HEAD + rest.len();
        rest.extend(list(l, at));
        buf + at as u64
    });
    let rights = buf + (HEAD + rest.len()) as u64;
    // TOKEN_NOT_LOW, TOKEN_IS_FILTERED, TOKEN_VIRTUALIZE_ALLOWED, and TOKEN_VIRTUALIZE_ENABLED in
    // bit 10
    let flags = 0x2a00 | (t.virtualize as u32) << 10;
    let b = Bytes::new().u64(at[0]).u64(at[1]).u64(rights).u64(t.logon).u32(if t.primary { 1 } else { 2 }).u32(t.level);
    let b = b.u32(3).u32(flags).u64(0).u64(0).u64(at[2]).u64(0).u64(0);
    b.raw(&rest).raw(&privileges(t)).0
}

fn query(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, needed, ..] = *a;
    let class = class as u32;
    match class {
        0 | 14 | 35 | 36 | 38 | 45 | 46 | 49..=52 | 57 | 59.. => return Err(Out::St(st::INVALID_INFO_CLASS)),
        16 => return Err(Out::St(st::PRIVILEGE_NOT_HELD)),
        _ => {}
    }
    let (_, t) = w.token_of(m, h, if class == 7 { 0x10 } else { 8 })?;
    let one = |s: &Sid| Bytes::new().u64(buf + 8).raw(&s.bytes()).0;
    let with = |s: &Sid, a: u32| Bytes::new().u64(buf + 16).u32(a).u32(0).raw(&s.bytes()).0;
    let n32 = |v: u32| v.to_le_bytes().to_vec();
    let elevated = t.integrity >= 12288;
    let b = match class {
        1 => with(&t.user, 0),
        2 => groups(&t.groups, buf),
        3 => privileges(&t),
        4 => one(&t.owner),
        5 => one(&t.group),
        6 => Bytes::new().u64(if t.dacl.is_empty() { 0 } else { buf + 8 }).raw(&t.dacl).0,
        7 => Bytes::new().raw(b"User32 \0").u64(t.logon - 0x2c1).0,
        8 => n32(if t.primary { 1 } else { 2 }),
        9 => {
            if t.primary {
                return Err(Out::St(st::INVALID_INFO_CLASS));
            }
            n32(t.level)
        }
        10 => {
            let b = Bytes::new()
                .u64(t.id)
                .u64(t.logon)
                .u64(i64::MAX as u64)
                .u32(if t.primary { 1 } else { 2 })
                .u32(t.level);
            b.u32(4096).u32(3800).u32(t.groups.len() as u32).u32(t.rights.len() as u32).u64(t.modified).0
        }
        13 => {
            let size = |l: &[(Sid, u32)]| l.iter().map(|g| 16 + g.0.bytes().len()).sum::<usize>();
            let all = [&[(t.user.clone(), 0)][..], &t.groups].concat();
            let limits: Vec<_> = t.restricted.iter().map(|s| (s.clone(), 7)).collect();
            let (a, b, c) = (0x48, 0x48 + size(&all), 0x48 + size(&all) + size(&limits));
            let at = |l: &[(Sid, u32)], n: usize| if l.is_empty() { 0 } else { buf + n as u64 };
            let o = Bytes::new().u32(all.len() as u32).u32(size(&all) as u32).u64(at(&all, a));
            let o = o.u32(limits.len() as u32).u32(size(&limits) as u32).u64(at(&limits, b));
            let o = o.u32(t.rights.len() as u32).u32(t.rights.len() as u32 * 12).u64(buf + c as u64).u64(t.logon);
            let list = |l: &[(Sid, u32)], n: usize| groups(l, buf + n as u64 - 8).split_off(8);
            o.raw(&list(&all, a)).raw(&list(&limits, b)).raw(&privileges(&t)[4..]).0
        }
        11 => groups(&t.restricted.iter().map(|s| (s.clone(), 7)).collect::<Vec<_>>(), buf),
        12 => n32(t.session),
        15 => n32(t.inert as u32),
        17 => 0x3e7u64.to_le_bytes().to_vec(),
        18 => n32(if elevated { 2 } else { 3 }),
        19 => {
            let other = Token::user(&m.sys.world.me, t.logon ^ 0x3c);
            let mut other = if elevated { other } else { other.raised() };
            (other.primary, other.level) = (false, 1);
            if size as u32 != 8 {
                n32(0).repeat(2)
            } else {
                let o = w.add_token(other);
                w.new_handle(m, o, 8, 0).to_le_bytes().to_vec()
            }
        }
        20 => n32(elevated as u32),
        21 => vec![(!t.restricted.is_empty() || t.groups.iter().any(|g| g.1 & DENY_ONLY != 0)) as u8],
        23 => n32(1),
        24 => n32(t.virtualize as u32),
        25 => with(&sid(16, &[t.integrity]), 0x60),
        26 => n32(0),
        27 => n32(3),
        28 => groups(&[(logon_sid(), 0xc000_0007)], buf),
        29 | 32 | 40 | 42 | 47 | 48 | 53 => n32(0),
        30 => groups(&[], buf),
        31 | 41 => vec![0; 8],
        33 | 34 => Bytes::new().u16(1).to(16).0,
        37 => vec![0; 24],
        39 => attributes(buf, &t),
        43 => Bytes::new().u16(1).to(16).0,
        44 => vec![0; 16],
        22 => {
            let mut b = for_checks(&t, buf);
            if Windows::in_kernel(m) {
                b.resize(b.len().next_multiple_of(8), 0);
                let l = buf + b.len() as u64;
                b[0x50..0x58].copy_from_slice(&l.to_le_bytes());
                b.extend(Bytes::new().u64(0).u64(l + 8).u64(l + 8).u64(0).u64(l + 0x20).u64(l + 0x20).0)
            } else {
                w.partial(m, "the token information for access checks in user mode contains no attributes")
            }
            b
        }
        58 => return Err(Out::St(st::NOT_FOUND)),
        _ => return Err(Out::St(st::INVALID_PARAMETER)),
    };
    if matches!(class, 19 | 20) && size as u32 as usize != b.len() {
        if needed != 0 {
            m.cpu.write_u32(needed, b.len() as u32)?
        }
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    if needed != 0 {
        m.cpu.write_u32(needed, b.len() as u32)?;
    }
    if (size as u32 as usize) < b.len() {
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    m.cpu.write(buf, &b)?;
    Ok(st::SUCCESS)
}

const ADMIN: &[(u32, bool)] = &[
    (5, false),
    (8, false),
    (9, false),
    (10, false),
    (11, false),
    (12, false),
    (13, false),
    (14, false),
    (15, false),
    (17, false),
    (18, false),
    (19, false),
    (20, false),
    (22, false),
    (23, true),
    (24, false),
    (25, false),
    (28, false),
    (29, true),
    (30, true),
    (33, false),
    (34, false),
    (35, false),
    (36, false),
];

/// `TOKEN_SECURITY_ATTRIBUTES_INFORMATION` with the one attribute every process has, its unique id.
fn attributes(at: u64, t: &Token) -> Vec<u8> {
    let name = to_wide("TSA://ProcUnique");
    let b = Bytes::new().u16(1).u16(0).u32(1).u64(at + 0x10);
    let b = b.u16(32).u16(32).u32(0).u64(at + 0x38).u32(2).u32(0x41).u32(2).u32(0).u64(at + 0x58);
    b.raw(&name).u64(t.logon >> 12).u64(t.id).0
}

fn query_attributes(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, names, n, buf, size, needed, ..] = *a;
    let (_, t) = w.token_of(m, h, 8)?;
    let mut all = n as u32 == 0;
    for i in 0..(n as u32).min(256) as u64 {
        all |= text(m, names + i * 16)?.eq_ignore_ascii_case("TSA://ProcUnique")
    }
    let b = if all { attributes(buf, &t) } else { Bytes::new().u16(1).to(16).0 };
    if needed != 0 {
        m.cpu.write_u32(needed, b.len() as u32)?;
    }
    if (size as u32 as usize) < b.len() {
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    m.cpu.write(buf, &b)?;
    Ok(st::SUCCESS)
}

fn set(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, ..] = *a;
    let class = class as u32;
    let fixed = match class {
        12 | 14 | 23 | 24 | 26 | 27 | 29 | 42 | 52 => 4,
        4 | 5 | 6 | 17 | 19 => 8,
        25 | 39 => 16,
        16 | 45 => 0,
        _ => return Err(Out::St(st::INVALID_INFO_CLASS)),
    };
    let (o, t) = w.token_of(m, h, 0x80)?;
    if fixed == 0 {
        return Err(Out::St(st::PRIVILEGE_NOT_HELD));
    }
    let mut t = (*t).clone();
    let size = size as u32;
    if size < fixed || size > fixed && fixed == 4 {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    match class {
        4 | 5 => {
            let p = m.cpu.read_u64(buf)?;
            let s = Sid::load(m, p)?;
            if !t.has(&s, false) {
                return Err(Out::St(st::INVALID_OWNER));
            }
            *(if class == 4 { &mut t.owner } else { &mut t.group }) = s
        }
        6 => {
            let p = m.cpu.read_u64(buf)?;
            t.dacl = if p == 0 { vec![] } else { secure::acl(&secure::load_list(m, p)?) }
        }
        12 | 14 | 17 | 19 | 23 | 27 | 42 => return Err(Out::St(st::PRIVILEGE_NOT_HELD)),
        24 => t.virtualize = m.cpu.read_u32(buf)? != 0,
        25 => {
            let p = m.cpu.read_u64(buf)?;
            let s = Sid::load(m, p)?;
            let level = s.1.last().copied().unwrap_or(0);
            if s.0 != 16 {
                return Err(Out::St(st::INVALID_SID));
            }
            if level > t.integrity {
                return Err(Out::St(st::PRIVILEGE_NOT_HELD));
            }
            t.integrity = level;
            if let Some(g) = t.groups.iter_mut().find(|g| g.0 .0 == 16) {
                g.0 = s
            }
        }
        c => return unknown(format!("setting token information class {c} with {size} bytes is not supported")),
    }
    *kind_mut!(w, o, Ob::Token(t) => t)? = Arc::new(t);
    Ok(st::SUCCESS)
}

fn adjust(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, disable, new, size, old, needed, ..] = *a;
    let (o, t) = w.token_of(m, h, 0x20)?;
    let mut t = (*t).clone();
    let before = t.rights.clone();
    let mut all = true;
    if disable as u8 != 0 {
        t.rights.iter_mut().for_each(|r| r.1 &= !2)
    } else {
        for i in 0..m.cpu.read_u32(new)?.min(256) as u64 {
            let luid = m.cpu.read_u64(new + 4 + i * 12)?;
            let v = m.cpu.read_u32(new + 12 + i * 12)?;
            match t.rights.iter().position(|r| r.0 as u64 == luid) {
                Some(k) if v & 4 != 0 => {
                    t.rights.remove(k);
                }
                Some(k) => t.rights[k].1 = t.rights[k].1 & !2 | v & 2,
                None => all = false,
            }
        }
    }
    let changed: Vec<_> = before.iter().filter(|b| !t.rights.contains(b)).copied().collect();
    if old != 0 {
        let b = Bytes(privileges(&Token { rights: changed, ..t.clone() }));
        let b = if b.0.len() < 16 { b.to(16) } else { b }.0;
        m.cpu.write_u32(needed, b.len() as u32)?;
        if (size as u32 as usize) < b.len() {
            return Err(Out::St(st::BUFFER_TOO_SMALL));
        }
        m.cpu.write(old, &b)?;
    }
    *kind_mut!(w, o, Ob::Token(t) => t)? = Arc::new(t);
    Ok(if all { st::SUCCESS } else { st::NOT_ALL_ASSIGNED })
}

fn adjust_groups(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, reset, new, size, old, needed, ..] = *a;
    let (o, t) = w.token_of(m, h, 0x40)?;
    let mut t = (*t).clone();
    let before = t.groups.clone();
    let mut all = true;
    if reset as u8 != 0 {
        t.groups.iter_mut().for_each(|g| g.1 = g.1 & !4 | (g.1 & 2) << 1)
    } else {
        for i in 0..m.cpu.read_u32(new)?.min(1024) as u64 {
            let s = m.cpu.read_u64(new + 8 + i * 16)?;
            let (s, on) = (Sid::load(m, s)?, m.cpu.read_u32(new + 16 + i * 16)? & 4);
            match t.groups.iter_mut().find(|g| g.0 == s) {
                Some(g) if on == 0 && g.1 & 1 != 0 => return Err(Out::St(st::CANT_DISABLE_MANDATORY)),
                Some(g) if on != 0 && g.1 & DENY_ONLY != 0 => return Err(Out::St(st::CANT_ENABLE_DENY_ONLY)),
                Some(g) => g.1 = g.1 & !4 | on,
                None => all = false,
            }
        }
    }
    if old != 0 {
        let changed: Vec<_> = before.iter().filter(|b| !t.groups.contains(b)).cloned().collect();
        let b = groups(&changed, old);
        if needed != 0 {
            m.cpu.write_u32(needed, b.len() as u32)?;
        }
        if (size as u32 as usize) < b.len() {
            return Err(Out::St(st::BUFFER_TOO_SMALL));
        }
        m.cpu.write(old, &b)?;
    }
    *kind_mut!(w, o, Ob::Token(t) => t)? = Arc::new(t);
    Ok(if all { st::SUCCESS } else { st::NOT_ALL_ASSIGNED })
}

fn check_privileges(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (_, t) = w.token_of(m, a[0], 8)?;
    let (n, control) = (m.cpu.read_u32(a[1])?.min(64) as u64, m.cpu.read_u32(a[1] + 4)?);
    let mut have = 0;
    for i in 0..n {
        let at = a[1] + 8 + i * 12;
        let luid = m.cpu.read_u64(at)?;
        if t.rights.iter().any(|r| r.0 as u64 == luid && r.1 & 2 != 0) {
            have += 1;
            let v = m.cpu.read_u32(at + 8)? | 0x8000_0000;
            m.cpu.write_u32(at + 8, v)?
        }
    }
    let ok = if control & 1 != 0 { have == n } else { have > 0 };
    m.cpu.write(a[2], &[ok as u8])?;
    Ok(st::SUCCESS)
}

fn access_check(w: &mut Windows, m: &mut Machine, own: u64, a: [u64; 6]) -> R {
    let [sd, h, want, map, granted, status] = a;
    let (_, t) = w.token_of(m, h, 8)?;
    if t.primary {
        return Err(Out::St(st::NO_IMPERSONATION_TOKEN));
    }
    if t.level < 1 {
        return Err(Out::St(st::BAD_IMPERSONATION_LEVEL));
    }
    let mut sd = secure::Sd::load(m, sd)?;
    if own != 0 {
        let own = Sid::load(m, own)?;
        sd.dacl.iter_mut().flatten().filter(|a| a.who() == Some(sid(5, &[10]))).for_each(|a| a.set_who(&own))
    }
    let map = m.cpu.read_vec(map, 16)?;
    let map = std::array::from_fn(|i| u32::from_le_bytes(map[i * 4..i * 4 + 4].try_into().unwrap()));
    if want as u32 >> 28 != 0 {
        return Err(Out::St(st::GENERIC_NOT_MAPPED));
    }
    if sd.owner.is_none() || sd.group.is_none() {
        return Err(Out::St(st::INVALID_SECURITY_DESCR));
    }
    let r = sd.judge(&t, want as u32, &map, 0);
    if r == Err(st::PRIVILEGE_NOT_HELD) {
        return Err(Out::St(st::PRIVILEGE_NOT_HELD));
    }
    let got = r.unwrap_or(0);
    m.cpu.write_u32(granted, got)?;
    m.cpu.write_u32(status, if r.is_ok() { st::SUCCESS } else { st::ACCESS_DENIED })?;
    Ok(st::SUCCESS)
}
