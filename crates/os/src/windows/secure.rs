//! Access control: security descriptors, how new objects get theirs, and access checks. The
//! descriptors of a fresh Windows are in `rights.txt`.

use super::sddl::from_text;
use super::token::{in_own, sid, user_sid, Sid, Token};
use super::*;
use crate::owner::Owner;
use crate::vfs::Id;

pub const HAS_DACL: u16 = 4;
pub const HAS_SACL: u16 = 0x10;
pub const AUTO_DACL: u16 = 0x400;
const AUTO_SACL: u16 = 0x800;
pub const GUARD_DACL: u16 = 0x1000;
pub const RELATIVE: u16 = 0x8000;

pub const OBJECTS: u8 = 1;
pub const FOLDERS: u8 = 2;
pub const ONE_LEVEL: u8 = 4;
pub const ONLY_BELOW: u8 = 8;
pub const INHERITED: u8 = 0x10;
pub const LABEL: u8 = 0x11;

pub const MOST: u32 = 0x0200_0000;
const AUDIT: u32 = 0x0100_0000;
const MEDIUM: u32 = 8192;

#[derive(Clone, PartialEq, Debug)]
pub struct Ace {
    /// 0 allows, 1 denies, 0x11 is the mandatory label.
    pub kind: u8,
    pub flags: u8,
    pub mask: u32,
    rest: Vec<u8>,
}

impl Ace {
    pub fn new(kind: u8, flags: u8, mask: u32, who: &Sid) -> Ace {
        Ace { kind, flags, mask, rest: who.bytes() }
    }

    pub fn who(&self) -> Option<Sid> {
        let at = match self.kind {
            5..=8 | 0xb | 0xc | 0xf => 4 + (self.rest.first()? & 3).count_ones() as usize * 16,
            _ => 0,
        };
        Sid::read(self.rest.get(at..)?)
    }

    pub fn set_who(&mut self, s: &Sid) {
        if self.kind < 3 {
            self.rest = s.bytes()
        }
    }

    fn is_generic(&self) -> bool {
        self.mask >> 28 != 0
    }
}

fn read_list(b: &[u8]) -> Option<Vec<Ace>> {
    let (len, n) =
        (u16::from_le_bytes([*b.get(2)?, *b.get(3)?]) as usize, u16::from_le_bytes([*b.get(4)?, *b.get(5)?]));
    if !(2..=4).contains(&b[0]) || len < 8 || len > b.len() {
        return None;
    }
    let (mut list, mut at) = (vec![], 8);
    for _ in 0..n {
        let e = b[..len].get(at..at + 8)?;
        let size = u16::from_le_bytes([e[2], e[3]]) as usize;
        let rest = b[..len].get(at + 8..at + size)?.to_vec();
        list.push(Ace { kind: e[0], flags: e[1], mask: u32::from_le_bytes(e[4..8].try_into().unwrap()), rest });
        at += size
    }
    Some(list)
}

fn list_bytes(list: &[Ace]) -> Vec<u8> {
    let own = |a: &Ace| Bytes::new().u8(a.kind).u8(a.flags).u16(8 + a.rest.len() as u16).u32(a.mask).raw(&a.rest).0;
    let all: Vec<u8> = list.iter().flat_map(own).collect();
    let revision = if list.iter().any(|a| (5..=8).contains(&a.kind)) { 4 } else { 2 };
    Bytes::new().u8(revision).u8(0).u16(8 + all.len() as u16).u16(list.len() as u16).u16(0).raw(&all).0
}

pub fn load_list(m: &mut Machine, at: u64) -> Result<Vec<Ace>, Out> {
    let len = m.cpu.read_u16(at + 2)? as usize;
    let b = m.cpu.read_vec(at, len.max(8))?;
    read_list(&b).ok_or(Out::St(st::INVALID_ACL))
}

pub fn acl(list: &[Ace]) -> Vec<u8> {
    list_bytes(list)
}

#[derive(Clone, Default, PartialEq, Debug)]
pub struct Sd {
    pub control: u16,
    pub owner: Option<Sid>,
    pub group: Option<Sid>,
    /// `None` with `HAS_DACL` set in `control` is a null DACL, which grants everyone full access.
    pub dacl: Option<Vec<Ace>>,
    pub sacl: Option<Vec<Ace>>,
}

/// What generic read, write, execute and all map to.
pub type Map = [u32; 4];
pub fn widen(map: &Map, v: u32) -> u32 {
    (0..4).filter(|i| v >> (31 - i) & 1 == 1).fold(v & 0x0fff_ffff, |v, i| v | map[i])
}

impl Sd {
    pub fn plain(owner: &Sid, list: Vec<Ace>) -> Sd {
        Sd {
            control: RELATIVE | HAS_DACL,
            owner: Some(owner.clone()),
            group: Some(owner.clone()),
            dacl: Some(list),
            sacl: None,
        }
    }

    pub fn read(b: &[u8]) -> Option<Sd> {
        let word = |i: usize| b.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
        let control = u16::from_le_bytes([*b.get(2)?, *b.get(3)?]);
        let who = |at: usize| if at == 0 { Some(None) } else { b.get(at..).and_then(Sid::read).map(Some) };
        let list = |at: usize| if at == 0 { Some(None) } else { b.get(at..).and_then(read_list).map(Some) };
        let sacl = if control & HAS_SACL != 0 { list(word(12)?)? } else { None };
        let dacl = if control & HAS_DACL != 0 { list(word(16)?)? } else { None };
        Some(Sd { control, owner: who(word(4)?)?, group: who(word(8)?)?, dacl, sacl })
    }

    pub fn bytes(&self, info: u32) -> Vec<u8> {
        let label = |l: &Vec<Ace>| {
            l.iter()
                .filter(|a| if a.kind == LABEL { info & 0x10 != 0 } else { info & 8 != 0 })
                .cloned()
                .collect::<Vec<_>>()
        };
        let sacl = self.sacl.as_ref().map(label).filter(|l| !l.is_empty() || info & 8 != 0);
        let mut control = RELATIVE | self.control & 0x4043;
        if info & 4 != 0 {
            control |= self.control & (HAS_DACL | 8 | 0x100 | AUTO_DACL | GUARD_DACL)
        }
        if info & 0x18 != 0 {
            control |= self.control & (HAS_SACL | 0x20 | 0x200 | AUTO_SACL | 0x2000)
        }
        let who = |bit: u32, s: &Option<Sid>| s.as_ref().filter(|_| info & bit != 0).map(|s| s.bytes());
        let dacl = self.dacl.as_ref().filter(|_| info & 4 != 0).map(|l| list_bytes(l));
        let mut b = Bytes::new().u8(1).u8(0).u16(control).to(20);
        let parts =
            [(4, who(1, &self.owner)), (8, who(2, &self.group)), (16, dacl), (12, sacl.map(|l| list_bytes(&l)))];
        for (place, p) in parts {
            let Some(p) = p else { continue };
            let at = b.0.len() as u32;
            b.put32(place, at);
            b = b.raw(&p).pad(4)
        }
        b.0
    }

    pub fn load(m: &mut Machine, at: u64) -> Result<Sd, Out> {
        if m.cpu.read_u8(at)? != 1 {
            return Err(Out::St(st::UNKNOWN_REVISION));
        }
        let control = m.cpu.read_u16(at + 2)?;
        let mut parts = [0u64; 4];
        for (i, p) in parts.iter_mut().enumerate() {
            *p = if control & RELATIVE != 0 {
                match m.cpu.read_u32(at + 4 + i as u64 * 4)? {
                    0 => 0,
                    o => at + o as u64,
                }
            } else {
                m.cpu.read_u64(at + 8 + i as u64 * 8)?
            }
        }
        let who = |m: &mut Machine, p: u64| if p == 0 { Ok(None) } else { Sid::load(m, p).map(Some) };
        let list = |m: &mut Machine, p: u64, bit: u16| {
            if p == 0 || control & bit == 0 {
                Ok(None)
            } else {
                load_list(m, p).map(Some)
            }
        };
        let (owner, group) = (who(m, parts[0])?, who(m, parts[1])?);
        let (sacl, dacl) = (list(m, parts[2], HAS_SACL)?, list(m, parts[3], HAS_DACL)?);
        Ok(Sd { control, owner, group, dacl, sacl })
    }

    fn label(&self) -> (u32, u32) {
        let own = self.sacl.iter().flatten().find(|a| a.kind == LABEL && a.flags & ONLY_BELOW == 0);
        own.and_then(|a| Some((*a.who()?.1.first()?, a.mask))).unwrap_or((MEDIUM, 1))
    }

    fn listed(&self, t: &Token, map: &Map, limits: bool) -> u32 {
        let has = |s: &Sid, deny: bool| if limits { t.restricted.contains(s) } else { t.has(s, deny) };
        let mine = self.owner.as_ref().is_some_and(|o| has(o, false));
        let Some(list) = &self.dacl else { return u32::MAX };
        let owners = sid(3, &[4]);
        let (mut ok, mut no) = (0, 0);
        let mut narrowed = false;
        for a in list.iter().filter(|a| a.flags & ONLY_BELOW == 0) {
            let Some(who) = a.who() else { continue };
            let own = who == owners;
            narrowed |= own;
            let mask = widen(map, a.mask);
            match a.kind {
                0 | 5 if own && mine || has(&who, false) => ok |= mask & !no,
                1 | 6 if own && mine || has(&who, true) => no |= mask & !ok,
                _ => {}
            }
        }
        // the owner implicitly holds READ_CONTROL and WRITE_DAC unless the DACL has an entry for
        // owner rights
        if mine && !narrowed {
            ok |= 0x6_0000
        }
        ok
    }

    pub fn judge(&self, t: &Token, want: u32, map: &Map, more: u32) -> Result<u32, u32> {
        let most = want & MOST != 0;
        let want = widen(map, want & !MOST);
        let mut by_privilege = more;
        if want & AUDIT & !more != 0 {
            if !t.may(token::SECURITY) {
                return Err(st::PRIVILEGE_NOT_HELD);
            }
            by_privilege |= AUDIT
        }
        if want & 0x8_0000 != 0 && t.may(token::TAKE_OWNERSHIP) {
            by_privilege |= 0x8_0000
        }
        let (level, policy) = self.label();
        let mut open = u32::MAX;
        if t.integrity < level {
            open = (0..3).filter(|i| policy >> [1, 0, 2][*i] & 1 == 0).fold(0, |v, i| v | map[i])
        }
        let mut ok = self.listed(t, map, false);
        if !t.restricted.is_empty() {
            ok &= self.listed(t, map, true)
        }
        ok = ok & open | by_privilege;
        let there = if self.dacl.is_some() { u32::MAX } else { map[3] | want };
        let got = if most { ok & there } else { want };
        if want & !ok != 0 || got == 0 {
            return Err(st::ACCESS_DENIED);
        }
        Ok(got)
    }

    fn for_pc(mut self, me: &Owner) -> Sd {
        let real = |s: &Sid| if s.0 == MARK { Some(in_own(me, s.1[0])) } else { None };
        for s in [&mut self.owner, &mut self.group].into_iter().flatten() {
            if let Some(r) = real(s) {
                *s = r
            }
        }
        for a in self.dacl.iter_mut().flatten() {
            if let Some(r) = a.who().and_then(|s| real(&s)) {
                a.set_who(&r)
            }
        }
        self
    }

    fn below(&self, folder: bool, owner: &Sid, group: &Sid, map: &Map) -> Sd {
        let hand = |list: &Vec<Ace>, auto: bool| {
            let mut out = vec![];
            for a in list {
                let mut to = Ace { flags: a.flags & !ONLY_BELOW, ..a.clone() };
                if auto {
                    to.flags |= INHERITED
                }
                let real = match a.who() {
                    Some(s) if s == sid(3, &[0]) => Some(owner.clone()),
                    Some(s) if s == sid(3, &[1]) => Some(group.clone()),
                    _ => None,
                };
                let mut own = to.clone();
                own.mask = widen(map, a.mask);
                own.flags &= !(OBJECTS | FOLDERS | ONE_LEVEL);
                if let Some(s) = &real {
                    own.set_who(s)
                }
                if !folder {
                    if a.flags & OBJECTS != 0 {
                        out.push(own)
                    }
                    continue;
                }
                match (a.flags & FOLDERS != 0, a.flags & ONE_LEVEL != 0) {
                    (true, true) => out.push(own),
                    (true, false) if a.is_generic() || real.is_some() => {
                        to.flags |= ONLY_BELOW;
                        out.extend([own, to])
                    }
                    (true, false) => out.push(to),
                    (false, false) if a.flags & OBJECTS != 0 => {
                        to.flags |= ONLY_BELOW;
                        out.push(to)
                    }
                    _ => {}
                }
            }
            out
        };
        let mut sd = Sd {
            control: RELATIVE | HAS_DACL,
            owner: Some(owner.clone()),
            group: Some(group.clone()),
            ..Default::default()
        };
        let auto = self.control & AUTO_DACL != 0;
        sd.dacl = Some(self.dacl.as_ref().map_or(vec![], |l| hand(l, auto)));
        sd.control |= if auto { AUTO_DACL } else { 0 };
        let auto = self.control & AUTO_SACL != 0;
        if let Some(l) = self.sacl.as_ref().map(|l| hand(l, auto)).filter(|l| !l.is_empty()) {
            sd.control |= HAS_SACL | if auto { AUTO_SACL } else { 0 };
            sd.sacl = Some(l)
        }
        sd
    }
}

pub fn settle(list: &[Ace], map: &Map) -> Vec<Ace> {
    let real = |a: &Ace| if a.flags & ONLY_BELOW != 0 || a.kind >= LABEL { a.mask } else { widen(map, a.mask) };
    list.iter().map(|a| Ace { mask: real(a), ..a.clone() }).collect()
}

fn may_own(t: &Token, s: &Sid) -> bool {
    t.user == *s || t.groups.iter().any(|(g, a)| g == s && a & 0xc == 0xc) || t.may(token::RESTORE)
}

fn label_ace(level: u32, policy: u32) -> Ace {
    Ace::new(LABEL, 0, policy, &sid(16, &[level]))
}

fn labelled(kind: &str) -> Option<u32> {
    match kind {
        "Process" | "Thread" => Some(3),
        "Token" | "Job" => Some(1),
        _ => None,
    }
}

/// The descriptor of a new object, in order of precedence: given by the creator, inherited, default
/// of the creator's token.
pub fn fresh(t: &Token, given: Option<&Sd>, above: Option<&Sd>, kind: &str, folder: bool) -> Result<Sd, Out> {
    let map = kinds::map(kind);
    let owner = match given.and_then(|g| g.owner.as_ref()) {
        Some(o) if !may_own(t, o) => return Err(Out::St(st::INVALID_OWNER)),
        Some(o) => o.clone(),
        None => t.owner.clone(),
    };
    let group = given.and_then(|g| g.group.clone()).unwrap_or(t.group.clone());
    let mut sd = match above {
        Some(a) => a.below(folder, &owner, &group, &map),
        None => Sd { control: RELATIVE | HAS_DACL, owner: Some(owner), group: Some(group), ..Default::default() },
    };
    match given.filter(|g| g.control & HAS_DACL != 0) {
        Some(g) => {
            sd.dacl = g.dacl.as_ref().map(|l| settle(l, &map));
            sd.control = sd.control & !AUTO_DACL | g.control & GUARD_DACL
        }
        None if sd.dacl.as_ref().is_none_or(|l| l.is_empty()) => {
            sd.dacl = read_list(&t.dacl).map(|l| settle(&l, &map));
            sd.control &= !AUTO_DACL
        }
        None => {}
    }
    if let Some(l) = given.and_then(|g| g.sacl.as_ref()) {
        may_label(t, l, st::PRIVILEGE_NOT_HELD)?;
        sd.sacl = Some(l.clone());
        sd.control |= HAS_SACL | AUTO_SACL
    } else if let Some(policy) = labelled(kind).or((t.integrity < MEDIUM).then_some(1)) {
        sd.sacl = Some(vec![label_ace(t.integrity, policy)]);
        sd.control |= HAS_SACL | AUTO_SACL
    }
    if kind == "Key" {
        sd.control |= AUTO_SACL
    }
    Ok(sd)
}

fn may_label(t: &Token, list: &[Ace], refusal: u32) -> Result<(), Out> {
    if list.iter().any(|a| a.kind != LABEL) && !t.may(token::SECURITY) {
        return Err(Out::St(st::PRIVILEGE_NOT_HELD));
    }
    let level = list.iter().filter(|a| a.kind == LABEL).filter_map(|a| a.who()?.1.first().copied()).max().unwrap_or(0);
    if level > t.integrity && !t.may(token::RELABEL) {
        return Err(Out::St(refusal));
    }
    Ok(())
}

pub fn changed(old: &Sd, new: &Sd, info: u32, t: &Token, map: &Map) -> Result<Sd, Out> {
    let mut sd = old.clone();
    if info & 1 != 0 {
        match &new.owner {
            Some(o) if may_own(t, o) => sd.owner = Some(o.clone()),
            _ => return Err(Out::St(st::INVALID_OWNER)),
        }
    }
    if info & 2 != 0 {
        sd.group = Some(new.group.clone().ok_or(Out::St(st::INVALID_PRIMARY_GROUP))?)
    }
    if info & 4 != 0 {
        sd.dacl = new.dacl.as_ref().map(|l| settle(l, map));
        // SE_DACL_AUTO_INHERITED counts only together with SE_DACL_AUTO_INHERIT_REQ
        let auto = if new.control & 0x500 == 0x500 { AUTO_DACL } else { 0 };
        sd.control = sd.control & !(AUTO_DACL | GUARD_DACL) | HAS_DACL | new.control & GUARD_DACL | auto
    }
    if info & 0x18 != 0 {
        let list = new.sacl.clone().unwrap_or_default();
        may_label(t, &list, st::INVALID_LABEL)?;
        let keep = |a: &&Ace| if a.kind == LABEL { info & 0x10 == 0 } else { info & 8 == 0 };
        let mut all: Vec<Ace> = old.sacl.iter().flatten().filter(keep).cloned().collect();
        all.extend(list.into_iter().filter(|a| if a.kind == LABEL { info & 0x10 != 0 } else { info & 8 != 0 }));
        let auto = if new.control & 0xa00 == 0xa00 { AUTO_SACL } else { 0 };
        sd.control = sd.control & !AUTO_SACL | HAS_SACL | auto;
        sd.sacl = Some(all)
    }
    Ok(sd)
}

pub const MARK: u64 = 99;
pub fn installer() -> Sid {
    sid(5, &[80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464])
}

fn table() -> &'static HashMap<String, Sd> {
    static ALL: OnceLock<HashMap<String, Sd>> = OnceLock::new();
    ALL.get_or_init(|| {
        let lines = include_str!("rights.txt").lines().filter(|l| !l.is_empty() && !l.starts_with('#'));
        let mut last = Sd::default();
        lines
            .map(|l| {
                let mut f = l.split(" | ").map(str::trim);
                let path = format!("{}:{}", f.next().unwrap(), f.next().expect("a path").to_lowercase());
                match f.next().expect("a descriptor") {
                    "same" => {}
                    t => last = from_text(t).unwrap_or_else(|| panic!("rights.txt: {l}")),
                }
                (path, last.clone())
            })
            .collect()
    })
}

pub fn of_text(me: &Owner, text: &str) -> Sd {
    from_text(text).unwrap_or_default().for_pc(me)
}

pub fn service_sid(name: &str) -> Sid {
    use sha1::Digest;
    let h = sha1::Sha1::digest(to_wide(&name.to_uppercase()));
    let parts = h.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()));
    sid(5, &[80].into_iter().chain(parts).collect::<Vec<u32>>())
}

fn known(me: &Owner, kind: &str, path: &str) -> Option<Sd> {
    table().get(&format!("{kind}:{path}")).map(|s| s.clone().for_pc(me))
}

impl Windows {
    pub fn file_sd(&self, m: &Machine, node: Id) -> Sd {
        let (files, me) = (&m.sys.world.files, &m.sys.world.me);
        let root = files.find("/C:");
        let whole = files.path_of(node).to_lowercase().replace('/', "\\");
        let mut path = whole.trim_start_matches('\\');
        let home = format!("c:\\users\\{}", me.user.to_lowercase());
        let (mut up, mut at) = (vec![], node);
        let mut sd = loop {
            let n = files.get(at);
            if let Some(b) = n.and_then(|n| n.sd.as_ref()) {
                break Sd::read(b).unwrap_or_default();
            }
            let Some(n) = n.filter(|_| Some(at) != root && !path.is_empty()) else {
                break known(me, "file", "c:").unwrap();
            };
            let above = path.rsplit_once('\\').map_or("", |p| p.0);
            let own = match path.strip_prefix(&home).filter(|r| r.is_empty() || r.starts_with('\\')) {
                Some(rest) => known(me, "file", &format!("c:\\users\\@u{rest}")),
                None if n.uid == crate::vfs::USER && above == "c:\\users" => known(me, "file", "c:\\users\\@u"),
                None => known(me, "file", path),
            };
            if let Some(sd) = own {
                break sd;
            }
            up.push(n);
            (at, path) = (n.parent, above)
        };
        let map = kinds::map("File");
        for n in up.iter().rev() {
            let put = n.uid == crate::vfs::ADMINS;
            if !n.is_dir() && !put && sd.owner == Some(installer()) && Some(n.parent) != root {
                sd = known(me, "file", "*").unwrap();
                continue;
            }
            let mine = n.uid == crate::vfs::USER;
            let or = |s: &Option<Sid>| s.clone().unwrap_or(sid(5, &[18]));
            let (owner, group) = if mine {
                (user_sid(me), in_own(me, 513))
            } else if put {
                (sid(5, &[32, 544]), in_own(me, 513))
            } else {
                (or(&sd.owner), or(&sd.group))
            };
            sd = sd.below(n.is_dir(), &owner, &group, &map)
        }
        sd
    }

    pub fn key_sd(&self, m: &Machine, key: u32) -> Sd {
        let me = &m.sys.world.me;
        let whole = reg::short(&self.reg.path(key)).to_lowercase();
        let classes = format!("hku\\{}_classes", user_sid(me).text().to_lowercase());
        let whole = whole.strip_prefix(&classes).map_or(whole.clone(), |rest| format!("hkcu\\software\\classes{rest}"));
        let (mut path, mut up, mut at) = (whole.as_str(), 0, key);
        let mut sd = loop {
            let k = self.reg.keys.get(at);
            if let Some(b) = k.and_then(|k| k.sd.as_ref()) {
                break Sd::read(b).unwrap_or_default();
            }
            if let Some(sd) = known(me, "key", path) {
                break sd;
            }
            let (Some(k), Some((above, _))) = (k, path.rsplit_once('\\')) else {
                break known(me, "key", "hklm").unwrap();
            };
            (at, path) = (k.parent, above);
            up += 1
        };
        for _ in 0..up.min(3) {
            let or = |s: &Option<Sid>| s.clone().unwrap_or(sid(5, &[18]));
            sd = sd.below(true, &or(&sd.owner), &or(&sd.group), &kinds::map("Key"));
            sd.control |= AUTO_SACL
        }
        sd
    }

    pub fn sd_of(&self, m: &Machine, id: u32) -> Option<Sd> {
        let o = self.objs.get(id)?;
        match &o.kind {
            Ob::Key(k) => return Some(self.key_sd(m, *k)),
            Ob::File(f) if f.node().is_some() => return Some(self.file_sd(m, f.node()?)),
            Ob::File(f) if f.pipe().is_some() => return Sd::read(self.pipes.get(f.pipe()?)?.sd.as_ref()?),
            Ob::File(_) | Ob::Made(_) | Ob::Device(_) if self.device_sd(m, id).is_some() => {
                return self.device_sd(m, id)
            }
            _ => {}
        }
        if let Some(b) = &o.sd {
            return Sd::read(b);
        }
        let kind = o.kind.type_name();
        if !o.name.is_empty() {
            if let Some(sd) = known(&m.sys.world.me, "object", &self.full_path(id).to_lowercase()) {
                return Some(sd);
            }
        }
        let named = self.ke.is_some() && (!o.name.is_empty() || matches!(o.kind, Ob::Made(_)));
        if !kinds::secured(kind) && !matches!(o.kind, Ob::File(_)) && !named {
            return None;
        }
        let pid = match &o.kind {
            Ob::Process(p) => *p,
            Ob::Thread(t) => self.tasks.get(t)?.pid,
            _ => m.pid(),
        };
        let t = self.procs.get(&pid).and_then(|p| match self.ob(p.token) {
            Some(Ob::Token(t)) => Some(t.clone()),
            _ => None,
        });
        fresh(&t.unwrap_or_else(|| self.acting(m)), None, None, kind, false).ok()
    }

    pub fn grant(&self, m: &Machine, id: u32, want: u32) -> Result<u32, Out> {
        let map = kinds::map(self.ob(id).map_or("", |o| o.type_name()));
        match self.sd_of(m, id) {
            Some(sd) => self.judge(m, &sd, want, &map, 0),
            None if want & MOST != 0 => Ok(map[3]),
            None => Ok(widen(&map, want)),
        }
    }

    pub fn judge(&self, m: &Machine, sd: &Sd, want: u32, map: &Map, more: u32) -> Result<u32, Out> {
        let t = self.acting(m);
        if !t.primary && t.level < 2 {
            return Err(Out::St(st::BAD_IMPERSONATION_LEVEL));
        }
        sd.judge(&t, want, map, more).map_err(Out::St)
    }

    /// The rights to an existing file or folder. With `copies` it is opened for backup or restore,
    /// and two privileges override the DACL.
    pub fn file_access(&self, m: &Machine, node: Id, want: u32, copies: bool) -> Result<u32, Out> {
        let map = kinds::map("File");
        let t = self.acting(m);
        let mut more = 0;
        if copies && t.may(token::BACKUP) {
            more |= AUDIT | 0x12_00a9
        }
        if copies && t.may(token::RESTORE) {
            more |= AUDIT | 0x1f_0116
        }
        let sd = self.file_sd(m, node);
        let first = self.judge(m, &sd, want, &map, more);
        if want & MOST == 0 && !matches!(first, Err(Out::St(st::ACCESS_DENIED))) {
            return first;
        }
        // FILE_LIST_DIRECTORY on the parent grants FILE_READ_ATTRIBUTES, FILE_DELETE_CHILD grants
        // DELETE
        let above = m.sys.world.files.get(node).map_or(node, |n| n.parent);
        for (right, gives) in [(1, 0x80), (0x40, 0x1_0000)] {
            if self.judge(m, &self.file_sd(m, above), right, &map, 0).is_ok() {
                more |= gives
            }
        }
        self.judge(m, &sd, want, &map, more)
    }

    pub fn file_place(
        &self,
        m: &Machine,
        dir: Id,
        given: Option<&Sd>,
        folder: bool,
        copies: bool,
    ) -> Result<Option<Arc<Vec<u8>>>, Out> {
        self.file_access(m, dir, if folder { 4 } else { 2 }, copies)?;
        let sd = fresh(&self.acting(m), given, Some(&self.file_sd(m, dir)), "File", folder)?;
        Ok(Some(Arc::new(sd.bytes(0x1f))))
    }
}

pub fn of_pipe(owner: &Sid) -> Sd {
    let ace = |mask, s: &Sid| Ace::new(0, 0, mask, s);
    let all = [sid(5, &[18]), sid(5, &[32, 544]), owner.clone()].map(|s| ace(0x1f_01ff, &s));
    Sd {
        control: RELATIVE | HAS_DACL,
        dacl: Some([&all[..], &[ace(0x12_0089, &sid(1, &[0])), ace(0x12_0089, &sid(5, &[7]))]].concat()),
        ..Default::default()
    }
}

pub fn given(m: &mut Machine, at: &Attr) -> Result<Option<Sd>, Out> {
    if at.sd == 0 {
        return Ok(None);
    }
    Sd::load(m, at.sd).map(Some)
}

pub fn query(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let info = a[1] as u32;
    let need = if info & 0x37 != 0 { 0x2_0000 } else { 0 } | if info & 0x48 != 0 { AUDIT } else { 0 };
    let id = w.need_any(m, a[0], need)?;
    let sd = w.sd_of(m, id).unwrap_or(Sd { control: RELATIVE, ..Default::default() }).bytes(info);
    if a[4] != 0 {
        m.cpu.write_u32(a[4], sd.len() as u32)?;
    }
    if (a[3] as u32 as usize) < sd.len() {
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    m.cpu.write(a[2], &sd)?;
    Ok(st::SUCCESS)
}

pub fn set(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let info = a[1] as u32;
    let mut need = if info & 0x13 != 0 { 0x8_0000 } else { 0 };
    need |= if info & 0x24 != 0 { 0x4_0000 } else { 0 } | if info & 0x48 != 0 { AUDIT } else { 0 };
    let id = w.need_any(m, a[0], need)?;
    let new = Sd::load(m, a[2])?;
    if let Some(r) = w.set_device_sd(m, id, a) {
        return r;
    }
    let old = w.sd_of(m, id).ok_or(Out::St(st::NO_SECURITY_ON_OBJECT))?;
    let kind = w.ob(id).map_or("", |o| o.type_name());
    let sd = changed(&old, &new, info, &w.acting(m), &kinds::map(kind))?.bytes(0x1f);
    m.sys.world.files.may_write(sd.len() as u64)?;
    let sd = Some(Arc::new(sd));
    if let Some(Ob::Key(k)) = w.ob(id) {
        let k = *k;
        w.claim_key(m, k, txn::VALUES)?
    }
    let Some(o) = w.objs.get_mut(id) else { return Ok(st::SUCCESS) };
    match &o.kind {
        Ob::Key(k) => {
            if let Some(k) = w.reg.keys.get_mut(*k) {
                k.sd = sd
            }
        }
        Ob::File(f) if f.pipe().is_some() => {
            if let Some(p) = w.pipes.get_mut(f.pipe().unwrap()) {
                p.sd = sd
            }
        }
        Ob::File(f) if f.node().is_some() => {
            if let Some(n) = m.sys.world.files.get_mut(f.node().unwrap()) {
                n.sd = sd
            }
        }
        _ => o.sd = sd,
    }
    Ok(st::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_lines_of_the_table_can_be_read() {
        assert!(table().len() > 50);
        for needed in ["file:c:", "file:*", "key:hklm", "file:c:\\users\\@u", "object:\\"] {
            assert!(table().contains_key(needed), "{needed}")
        }
    }

    #[test]
    fn a_descriptor_survives_the_way_to_bytes() {
        for sd in table().values() {
            let back = Sd::read(&sd.clone().for_pc(&Owner::usual(true)).bytes(0x1f)).unwrap();
            assert_eq!(back.bytes(0x1f), sd.clone().for_pc(&Owner::usual(true)).bytes(0x1f));
            assert_eq!(back.dacl.map(|l| l.len()), sd.dacl.as_ref().map(|l| l.len()))
        }
    }

    #[test]
    fn a_service_has_an_account() {
        assert_eq!(service_sid("EventLog").text(), "S-1-5-80-880578595-1860270145-482643319-2788375705-1540778122")
    }

    #[test]
    fn nobody_gets_more_than_the_list_says() {
        let me = Owner::usual(true);
        let t = Token::user(&me, 0);
        let map = kinds::map("File");
        let judge = |s: &str, want| from_text(s).unwrap().for_pc(&me).judge(&t, want, &map, 0);
        assert_eq!(judge("O:SYG:SYD:(D;;FW;;;WD)(A;;FA;;;WD)", 1 << 30), Err(st::ACCESS_DENIED));
        assert_eq!(judge("O:SYG:SYD:(D;;FW;;;WD)(A;;FA;;;WD)", 1), Ok(1));
        assert_eq!(judge("O:SYG:SYD:(A;;FA;;;WD)(D;;FW;;;WD)", 2), Ok(2));
        assert_eq!(judge("O:SYG:SYD:(A;;FA;;;BA)", 1), Err(st::ACCESS_DENIED));
        assert_eq!(judge("O:SYG:SYD:(D;;FA;;;BA)(A;;FA;;;WD)", 1), Err(st::ACCESS_DENIED));
        assert_eq!(judge("O:@UG:@ND:", MOST), Ok(0x6_0000));
        assert_eq!(judge("O:SYG:SYD:(A;;FA;;;WD)S:(ML;;NW;;;HI)", 2), Err(st::ACCESS_DENIED));
        assert_eq!(judge("O:SYG:SYD:(A;;FA;;;WD)S:(ML;;NW;;;HI)", 1), Ok(1));
        assert_eq!(judge("O:SYG:SYD:(A;;FA;;;WD)", 0), Err(st::ACCESS_DENIED));
    }
}
