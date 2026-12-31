//! Transactions over files and registry keys. Each works on a copy-on-write view that
//! [`Windows::viewed`] puts in place around its calls; changes are merged in both directions, and
//! the claims in `files.rs` and `keys.rs` rule out conflicts.

mod files;
mod keys;
mod managers;
mod steps;

use super::*;
use crate::vfs::{Became, Id, Vfs};
use file::Body;
pub use files::CHANGED;
pub use keys::{BELOW, VALUES, WHOLE};
pub use managers::{Managers, Note, CALLS as MANAGERS, EN, RM, TM};
use pretend_keep::Keep;
use steps::Phase;
pub use steps::{note, Goal, Word};

pub const CALLS: &[(&str, Call)] = &[
    ("CreateTransaction", create),
    ("OpenTransaction", open),
    ("CommitTransaction", |w, m, a| finish(w, m, a[0], HEAVY, true, a[1] as u8 != 0)),
    ("RollbackTransaction", |w, m, a| finish(w, m, a[0], HEAVY, false, a[1] as u8 != 0)),
    ("QueryInformationTransaction", query),
    ("SetInformationTransaction", set),
    ("CreateRegistryTransaction", create_light),
    ("OpenRegistryTransaction", |w, m, a| w.open(m, a, LIGHT)),
    ("CommitRegistryTransaction", |w, m, a| end_light(w, m, a, true)),
    ("RollbackRegistryTransaction", |w, m, a| end_light(w, m, a, false)),
];

pub const HEAVY: &str = "TmTx";
pub const LIGHT: &str = "RegistryTransaction";

const OPEN: u32 = 1;
const COMMITTED: u32 = 2;
const ABORTED: u32 = 3;
const LOST: u32 = 4;
const FILES: u32 = u32::MAX;

const QUERY: u32 = 1;
const SET: u32 = 2;
const ENLIST: u32 = 4;
const COMMIT: u32 = 8;
const ROLL_BACK: u32 = 0x10;
const FOR_FILES: u32 = 0x12_0037;

/// Offset of the current file transaction in the 64-bit TEB. 32-bit programs write it there as well.
const IN_TEB: u64 = 0x17b8;

const CLOSED: u32 = 0x200;
/// `COMPONENT_KTM`.
pub const KTM: u32 = 1;

/// The view a transaction works on: as of the last merge, and as it is now.
#[derive(Clone, Keep)]
struct Sides {
    files: [Vfs; 2],
    keys: [Table<reg::Key>; 2],
}

#[derive(Clone, Default, Keep)]
struct Txn {
    number: u32,
    id: [u8; 16],
    outcome: u32,
    level: u32,
    flags: u32,
    timeout: u64,
    text: Arc<str>,
    sides: Option<Box<Sides>>,
    names: BTreeSet<(Id, Box<[u8]>)>,
    nodes: BTreeSet<Id>,
    keys: BTreeMap<u32, u32>,
    made: BTreeSet<(u32, Box<str>)>,
    sects: Vec<Arc<mm::Sect>>,
    phase: Phase,
    goal: Goal,
    ens: Vec<u32>,
    above: u32,
    root: u32,
    cut: bool,
    short: bool,
    torn: bool,
}

impl Txn {
    fn weight(&self) -> u64 {
        let own = |s: &Sides| s.files[1].own(&s.files[0]) + 400 * s.keys[1].own(&s.keys[0]);
        let marks =
            self.names.len() + self.nodes.len() + self.keys.len() + self.made.len() + self.sects.len() + self.ens.len();
        500 + 60 * marks as u64 + self.sides.as_ref().map_or(0, |s| own(s))
    }
}

#[derive(Clone, Default, Keep)]
pub struct Book {
    all: BTreeMap<u32, Arc<Txn>>,
    /// Files, keys and sections opened in a transaction, 0 once it has ended.
    of: BTreeMap<u32, u32>,
    /// The transaction whose view is in place, 0 for none.
    now: u32,
    count: u32,
    managers: Arc<Managers>,
}

impl Book {
    fn mine(&mut self) -> Option<&mut Txn> {
        self.all.get_mut(&self.now).map(Arc::make_mut)
    }

    fn others(&self) -> impl Iterator<Item = (u32, &Txn)> {
        self.all.iter().filter(|(t, x)| **t != self.now && x.outcome == OPEN).map(|(t, x)| (*t, &**x))
    }

    pub fn runs(&self, id: u32) -> bool {
        self.all.get(&id).is_some_and(|x| x.outcome == OPEN)
    }

    pub fn inside(&self) -> bool {
        self.now != 0
    }

    pub fn over(&self, obj: u32) -> bool {
        self.of.get(&obj) == Some(&0)
    }

    pub fn of(&self, obj: u32) -> u32 {
        self.of.get(&obj).copied().unwrap_or(0)
    }

    pub fn hears(&self, obj: u32) -> bool {
        self.now == 0 || self.of(obj) == self.now
    }

    pub fn own(&self, old: &Book) -> u64 {
        let new =
            |(k, x): (&u32, &Arc<Txn>)| if old.all.get(k).is_some_and(|o| Arc::ptr_eq(o, x)) { 0 } else { x.weight() };
        let managers = if Arc::ptr_eq(&self.managers, &old.managers) { 0 } else { self.managers.weight() };
        self.all.iter().map(new).sum::<u64>() + 16 * self.of.len() as u64 + managers
    }

    pub fn opened(&mut self, id: u32, kind: &Ob) {
        if self.now == 0 || !matches!(kind, Ob::File(_) | Ob::Key(_) | Ob::Section(_)) {
            return;
        }
        self.of.insert(id, self.now);
        if let (Ob::Section(s), Some(x)) = (kind, self.mine()) {
            x.sects.push(s.clone())
        }
    }

    pub fn leaves(&mut self, obj: u32) -> u32 {
        self.of.remove(&obj).unwrap_or(0)
    }
}

impl Windows {
    pub fn viewed(&mut self, m: &mut Machine, row: &Row, a: &A, call: impl FnOnce(&mut Self, &mut Machine) -> R) -> R {
        if !self.txn.of.is_empty()
            && row.args.first().is_some_and(|x| x.1 == "h")
            && row.name != "Close"
            && !row.name.contains("Object")
        {
            let t = self.handle(m, a[0]).ok().map_or(0, |h| self.txn.of(h.obj));
            if self.txn.runs(t) && !self.txn.is_usable(t) {
                return Err(Out::St(st::TRANSACTION_NOT_ACTIVE));
            }
        }
        let t = match self.meant(m, row, a) {
            Ok(0) => return call(self, m),
            Ok(t) => t,
            Err(Out::St(st::TRANSACTION_NOT_ACTIVE)) if row.name.starts_with("Query") => {
                return call(self, m).map_err(|o| match o {
                    Out::St(st::OBJECT_NAME_NOT_FOUND | st::OBJECT_PATH_NOT_FOUND) => {
                        Out::St(st::TRANSACTION_NOT_ACTIVE)
                    }
                    o => o,
                })
            }
            Err(o) => return Err(o),
        };
        let was = self.view(m, t);
        let r = call(self, m);
        self.view(m, was);
        r
    }

    /// The transaction a call works in: that of the thread for opening files, the named one for
    /// keys, otherwise that of the handle.
    fn meant(&self, m: &mut Machine, row: &Row, a: &A) -> Result<u32, Out> {
        let behind =
            |m: &Machine, h: u64| self.handle(m, h).ok().and_then(|h| self.txn.of.get(&h.obj)).copied().unwrap_or(0);
        let root = |m: &mut Machine, at: u64| m.cpu.read_u64(at.wrapping_add(8)).unwrap_or(0);
        let by = match row.name {
            "CreateFile"
            | "OpenFile"
            | "DeleteFile"
            | "QueryAttributesFile"
            | "QueryFullAttributesFile"
            | "QueryInformationByName" => {
                let teb = self.tasks.get(&m.tid()).map_or(0, |t| t.teb);
                let h = m.cpu.read_u64(teb + IN_TEB).unwrap_or(0);
                if h == 0 || h == u64::MAX {
                    return Ok(0);
                }
                let e =
                    self.handle(m, h).ok().filter(|e| e.access & FOR_FILES == FOR_FILES && self.kind_is(e.obj, HEAVY));
                let e = e.ok_or(Out::St(st::CURRENT_TRANSACTION_NOT_VALID))?;
                return if self.txn.is_usable(e.obj) { Ok(e.obj) } else { Err(Out::St(st::TRANSACTION_NOT_ACTIVE)) };
            }
            "OpenKeyTransacted" => a[3],
            "OpenKeyTransactedEx" => a[4],
            "CreateKeyTransacted" => a[6],
            _ if self.txn.of.is_empty() => return Ok(0),
            "OpenKey" | "OpenKeyEx" | "CreateKey" => {
                let h = root(m, a[2]);
                return Ok(behind(m, h));
            }
            "CreateSection" | "CreateSectionEx" => return Ok(behind(m, a[6])),
            "CopyFileChunk" => return Ok(behind(m, a[0]).max(behind(m, a[1]))),
            _ if row.args.first().is_some_and(|x| x.1 == "h") => return Ok(behind(m, a[0])),
            _ => return Ok(0),
        };
        let e = self.handle(m, by)?;
        if !self.kind_is(e.obj, HEAVY) && !self.kind_is(e.obj, LIGHT) {
            return Err(Out::St(st::OBJECT_TYPE_MISMATCH));
        }
        if e.access & ENLIST == 0 {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        if !self.txn.is_usable(e.obj) {
            return Err(Out::St(st::TRANSACTION_NOT_ACTIVE));
        }
        let above = root(m, a[2]);
        match behind(m, above) {
            t if t != 0 && t != e.obj => Err(Out::St(st::INVALID_TRANSACTION)),
            _ => Ok(e.obj),
        }
    }

    fn kind_is(&self, id: u32, kind: &str) -> bool {
        self.ob(id).is_some_and(|o| o.type_name() == kind)
    }

    pub fn view(&mut self, m: &mut Machine, to: u32) -> u32 {
        let to = if self.txn.runs(to) { to } else { 0 };
        let was = std::mem::replace(&mut self.txn.now, to);
        if was == to {
            return was;
        }
        let (files, keys) = (&mut m.sys.world.files, &mut self.reg.keys);
        if let Some(s) = self.txn.all.get_mut(&was).and_then(|x| Arc::make_mut(x).sides.as_mut()) {
            s.files[1].go_on(files);
            s.keys[1].go_on(keys);
            std::mem::swap(files, &mut s.files[1]);
            std::mem::swap(keys, &mut s.keys[1])
        }
        m.sys.within = 0;
        if let Some(x) = self.txn.all.get_mut(&to).map(Arc::make_mut) {
            let both = || Box::new(Sides { files: [files.clone(), files.clone()], keys: [keys.clone(), keys.clone()] });
            let s = x.sides.get_or_insert_with(both);
            if !files.same(&s.files[0]) {
                let mut now = files.clone();
                now.take_in(&s.files[0], &s.files[1], &x.nodes);
                s.files = [files.clone(), now]
            }
            if !keys.same(&s.keys[0]) {
                let mut now = keys.clone();
                keys::take_in(&mut now, &s.keys[0], &s.keys[1]);
                s.keys = [keys.clone(), now]
            }
            s.files[1].go_on(files);
            s.keys[1].go_on(keys);
            std::mem::swap(files, &mut s.files[1]);
            std::mem::swap(keys, &mut s.keys[1]);
            m.sys.within = x.number
        }
        was
    }

    fn settle_txn(&mut self, m: &mut Machine, t: u32, commit: bool, why: &str) {
        let was = self.view(m, t);
        let mine: Vec<u32> = self.txn.of.iter().filter(|x| *x.1 == t).map(|x| *x.0).collect();
        let mut sects = vec![];
        for id in mine {
            self.txn.of.insert(id, 0);
            match self.objs.get_mut(id).map(|o| &mut o.kind) {
                Some(Ob::File(f)) => {
                    let old = (**f).clone();
                    (f.stood, f.body, f.locks, f.delete) = (f.stands_on(), Body::Over, Default::default(), false);
                    self.drop_node(m, &old);
                    Arc::make_mut(&mut self.watchers).retain(|k| *k != id)
                }
                Some(Ob::Key(k)) => {
                    let k = *k;
                    self.reg.closed(k)
                }
                Some(Ob::Section(s)) => {
                    sects.push(s.clone());
                    self.txn.of.remove(&id);
                }
                _ => {}
            }
        }
        sects.extend(self.txn.mine().map(|x| std::mem::take(&mut x.sects)).unwrap_or_default());
        let shown = self.part_shown(m, &sects, commit);
        self.view(m, if was == t { 0 } else { was });
        self.timers.remove(&t);
        let Some(x) = self.txn.all.get_mut(&t).map(Arc::make_mut) else { return };
        x.outcome = if commit { COMMITTED } else { ABORTED };
        let (number, own, changed, made) =
            (x.number, std::mem::take(&mut x.nodes), std::mem::take(&mut x.keys), std::mem::take(&mut x.made));
        x.names.clear();
        let sides = x.sides.take();
        let (mut files, mut keys, mut before) = (vec![], 0, vec![]);
        if let Some(s) = sides {
            let ([old, new], [old_keys, new_keys]) = (s.files, s.keys);
            files = new.news(&old, &own);
            keys = keys::count(&old_keys, &new_keys, &changed, &made);
            if commit {
                let changed = files.iter().filter(|n| matches!(n.what, Became::Changed { .. }));
                before = changed.filter_map(|n| Some((n.id, old.get(n.id)?.clone()))).collect();
                m.sys.world.files.take_in(&old, &new, &own);
                keys::take_in(&mut self.reg.keys, &old_keys, &new_keys)
            }
        }
        self.keep_shown(m, shown, sects);
        let others: Vec<u32> = self.txn.others().map(|x| x.0).collect();
        for (id, n) in &before {
            others.iter().for_each(|t| self.keep_old(m, *t, *id, n))
        }
        let number_of = |n: usize, what: &str| match n {
            0 => None,
            1 => Some(format!("1 {what}")),
            n => Some(format!("{n} {what}s")),
        };
        let touched: BTreeSet<Id> = files.iter().map(|n| n.id).collect();
        let list: Vec<String> =
            [number_of(keys, "key"), number_of(touched.len(), "file")].into_iter().flatten().collect();
        let list = if list.is_empty() { "nothing was changed".into() } else { list.join(", ") };
        let how = if commit { "commits" } else { "is rolled back" };
        tell(m, number, format!("{how}: {list}{}{why}", if why.is_empty() { "" } else { ", " }));
        self.signal(m, t);
        if commit {
            self.keys_changed(m, &changed);
            self.files_changed(m, files)
        }
    }

    pub fn txn_closed(&mut self, m: &mut Machine, id: u32) {
        if self.undecided(id) {
            self.end_txn(m, id, false, "its last handle was closed")
        }
    }

    pub fn txn_gone(&mut self, id: u32) {
        self.txn.all.remove(&id);
    }

    pub fn close_part(&mut self, pid: u32, parts: u32) {
        self.procs.get_mut(&pid).unwrap().kept.insert(CLOSED, parts.to_le_bytes().to_vec());
    }
}

fn tell(m: &mut Machine, number: u32, text: String) {
    m.event(What::File { what: format!("transaction {number}").into(), path: text.into() })
}

const MOST_TEXT: usize = 64;

fn create(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [place, _, _, id, manager, options, level, flags, timeout, about, ..] = *a;
    m.cpu.probe_write(place, 8)?;
    let about = if about == 0 { String::new() } else { text(m, about)? };
    if options as u32 & !1 != 0 || about.encode_utf16().count() > MOST_TEXT {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if manager != 0 {
        w.need(m, manager, TM, 0)?;
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let timeout = if timeout == 0 { 0 } else { m.cpu.read_u64(timeout)? };
    let n = w.txn.count;
    let id = if id == 0 { new_id(w, m, n) } else { m.cpu.read_vec(id, 16)?.try_into().unwrap() };
    if w.txn.all.values().any(|x| x.id == id && x.outcome == OPEN) {
        return Err(Out::St(st::OBJECT_NAME_COLLISION));
    }
    let x = Txn {
        id,
        level: level as u32,
        flags: flags as u32,
        timeout,
        text: about.as_str().into(),
        ..Default::default()
    };
    begin(w, m, a, HEAVY, x)
}

fn create_light(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    if a[3] as u32 != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    begin(w, m, a, LIGHT, Txn::default())
}

fn begin(w: &mut Windows, m: &mut Machine, a: &A, kind: &'static str, mut x: Txn) -> R {
    let r = w.create(m, a, |_| Ob::Plain(kind))?;
    if r != st::SUCCESS {
        return Ok(r);
    }
    let h = m.cpu.read_u64(a[0])?;
    let t = w.handle(m, h)?.obj;
    w.txn.count += 1;
    (x.number, x.outcome) = (w.txn.count, OPEN);
    let light = if kind == LIGHT { ", only for the registry" } else { "" };
    tell(m, x.number, if x.text.is_empty() { format!("begins{light}") } else { format!("begins: {}", x.text) });
    let timeout = x.timeout;
    w.txn.all.insert(t, Arc::new(x));
    set_timeout(w, m, t, timeout);
    Ok(r)
}

fn set_timeout(w: &mut Windows, m: &mut Machine, t: u32, timeout: u64) {
    match timeout {
        0 => w.timers.remove(&t),
        v => due(m, v as i64).and_then(|at| w.timers.insert(t, at)),
    };
    m.yield_now()
}

fn new_id(w: &Windows, m: &Machine, n: u32) -> [u8; 16] {
    let t = filetime(m.unix()) + 5_748_192_000_000_000 + n as u64;
    let b = Bytes::new().u32(t as u32).u16((t >> 32) as u16).u16((t >> 48) as u16 & 0xfff | 0x1000);
    b.u16(0x1b21 + (w.luid as u16 & 0xff)).raw(&m.sys.world.me.mac).0.try_into().unwrap()
}

fn open(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[0], 8)?;
    if a[3] == 0 {
        let at = attr(m, a[2])?;
        return if at.name.is_none() { Err(Out::St(st::INVALID_PARAMETER)) } else { w.open(m, a, HEAVY) };
    }
    let id = m.cpu.read_vec(a[3], 16)?;
    if a[4] != 0 {
        w.need(m, a[4], TM, 0)?;
    }
    let flags = attr(m, a[2])?.flags;
    let t = w.txn.all.iter().find(|(t, x)| x.id[..] == id && x.outcome == OPEN && w.kind_is(**t, HEAVY));
    let t = *t.ok_or(Out::St(st::TRANSACTION_NOT_FOUND))?.0;
    let access = w.grant(m, t, a[1] as u32)?;
    let h = w.new_handle(m, t, access, flags);
    m.cpu.write_u64(a[0], h)?;
    Ok(st::SUCCESS)
}

fn finish(w: &mut Windows, m: &mut Machine, h: u64, kind: &str, commit: bool, wait: bool) -> R {
    if let Some(t) = w.waited_for(m).filter(|_| commit && wait) {
        let r = w.goes_on(m, st::PENDING, t);
        w.unref(m, t);
        return r;
    }
    let t = w.need(m, h, kind, if commit { COMMIT } else { ROLL_BACK })?;
    let s = w.finish_txn(m, t, commit, wait)?;
    w.goes_on(m, s, if commit && wait { t } else { 0 })
}

impl Windows {
    pub fn finish_txn(&mut self, m: &mut Machine, t: u32, commit: bool, wait: bool) -> R {
        let light = self.kind_is(t, LIGHT);
        match self.txn.all.get(&t).map_or(ABORTED, |x| x.outcome) {
            OPEN if commit => self.commit_txn(m, t),
            OPEN => self.undo_txn(m, t).map(|s| if wait { st::SUCCESS } else { s }),
            COMMITTED => {
                Err(Out::St(if light { st::TRANSACTION_NOT_ACTIVE } else { st::TRANSACTION_ALREADY_COMMITTED }))
            }
            LOST => Err(Out::St(st::TRANSACTION_REQUEST_NOT_VALID)),
            _ if !commit && !light => Ok(st::SUCCESS),
            _ => Err(Out::St(st::TRANSACTION_ALREADY_ABORTED)),
        }
    }
}

fn end_light(w: &mut Windows, m: &mut Machine, a: &A, commit: bool) -> R {
    if a[1] as u32 != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    finish(w, m, a[0], LIGHT, commit, true)
}

fn query(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, needed, ..] = *a;
    let size = size as u32 as usize;
    let t = w.need(m, h, HEAVY, QUERY)?;
    if needed != 0 && !matches!(class as u32, 4 | 6..) {
        m.cpu.write_u32(needed, 0)?
    }
    let x = w.txn.all.get(&t).ok_or(Out::St(st::TRANSACTION_NOT_FOUND))?;
    let b = match class as u32 {
        0 | 3 if size != if class as u32 == 0 { 24 } else { 32 } => return Err(Out::St(st::INFO_LENGTH_MISMATCH)),
        0 => Bytes::new().raw(&x.id).u32(1).u32(x.outcome).0,
        1 | 2 if size < if class as u32 == 1 { 32 } else { 36 } => return Err(Out::St(st::BUFFER_TOO_SMALL)),
        1 => {
            let text = to_wide(&x.text);
            Bytes::new()
                .u32(x.level)
                .u32(x.flags)
                .u64(x.timeout)
                .u32(x.outcome)
                .u32(text.len() as u32)
                .raw(&text)
                .to(32)
                .0
        }
        2 => {
            let list: Vec<u8> = x.ens.iter().filter(|e| **e != x.above).flat_map(|e| w.pair(*e)).collect();
            Bytes::new().u32(list.len() as u32 / 32).raw(&list).to(36).0
        }
        3 if x.above == 0 => return Err(Out::St(st::TRANSACTION_NO_SUPERIOR)),
        3 => w.pair(x.above),
        5 => vec![],
        _ => return Err(Out::St(st::INVALID_INFO_CLASS)),
    };
    m.cpu.write(buf, &b[..b.len().min(size)])?;
    if needed != 0 {
        m.cpu.write_u32(needed, b.len() as u32)?
    }
    Ok(if size < b.len() { st::BUFFER_OVERFLOW } else { st::SUCCESS })
}

fn set(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, ..] = *a;
    let t = w.need(m, h, HEAVY, SET)?;
    match class as u32 {
        1 => {}
        5 => return Ok(st::SUCCESS),
        4 => {
            let to = m.cpu.read_u64(buf)?;
            return w
                .need(m, to, TM, 0x20)
                .and_then(|_| unknown("binding a transaction to a manager explicitly is not supported"));
        }
        _ => return Err(Out::St(st::INVALID_INFO_CLASS)),
    }
    let size = size as u32 as usize;
    if size < 32 {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let b = m.cpu.read_vec(buf, size.min(24 + 2 * MOST_TEXT))?;
    let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let text = b.get(24..24 + (u32_at(20) as usize).min(1 << 16)).ok_or(Out::St(st::INVALID_PARAMETER))?;
    if !w.txn.runs(t) {
        return Err(Out::St(st::TRANSACTION_NOT_ACTIVE));
    }
    let x = Arc::make_mut(w.txn.all.get_mut(&t).unwrap());
    (x.level, x.flags) = (u32_at(0), u32_at(4));
    x.text = from_wide(text).as_str().into();
    let timeout = u32_at(8) as u64 | (u32_at(12) as u64) << 32;
    if timeout != 0 {
        x.timeout = timeout;
        set_timeout(w, m, t, timeout)
    }
    Ok(st::SUCCESS)
}
