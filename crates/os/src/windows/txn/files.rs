//! Files in transactions: who may access what while a transaction runs, and what happens when it
//! ends.

use super::*;
use crate::vfs::{Data, Kind, Node};
use watch::*;

const CHANGES: u32 = 0xd_0116;
const RUNS: u32 = 0x20;

/// Offset of `TxFsContext` in the TEB, the version of a file that a thread asks for.
const VERSION: u64 = 0x2e8;
/// `TXFS_MINIVERSION_DEFAULT_VIEW`: the file as changed by the transaction, or the committed one if
/// it is unchanged.
const NEWEST: u16 = 0xfffe;
/// `TXFS_MINIVERSION_DIRTY_VIEW`: only the file as changed by the transaction.
pub const CHANGED: u16 = 0xffff;

impl Txn {
    fn has_name(&self, files: &Vfs, dir: Id, key: &[u8]) -> bool {
        let (mut dir, mut key): (Id, Box<[u8]>) = (dir, key.into());
        loop {
            if self.names.contains(&(dir, key)) {
                return true;
            }
            let Some(n) = files.get(dir).filter(|n| dir != crate::vfs::ROOT && n.parent != dir) else { return false };
            (dir, key) = (n.parent, files.key(&n.name))
        }
    }
}

fn key_of(files: &Vfs, dir: Id, name: &[u8]) -> Box<[u8]> {
    files.key(files.entry(dir, name).map_or(name, |e| &e.name))
}

impl Windows {
    pub fn claim_name(&mut self, m: &Machine, dir: Id, name: &[u8]) -> Result<(), Out> {
        if self.txn.all.is_empty() {
            return Ok(());
        }
        let files = &m.sys.world.files;
        let key = key_of(files, dir, name);
        if self.txn.others().any(|(_, x)| x.has_name(files, dir, &key)) {
            return Err(Out::St(st::TRANSACTIONAL_CONFLICT));
        }
        if let Some(x) = self.txn.mine() {
            x.names.insert((dir, key));
        }
        Ok(())
    }

    pub fn may_touch(&self, m: &Machine, id: Id, dir: Id, name: &[u8], access: u32, share: u32) -> Result<(), Out> {
        if self.txn.all.is_empty() && self.txn.of.is_empty() {
            return Ok(());
        }
        let files = &m.sys.world.files;
        let folder = files.get(id).is_some_and(links::folder);
        let changes = access & CHANGES != 0;
        let key = key_of(files, dir, name);
        for (_, x) in self.txn.others() {
            if changes && x.has_name(files, dir, &key) {
                return Err(Out::St(st::TRANSACTIONAL_CONFLICT));
            }
            if x.nodes.contains(&id) && (changes || !self.txn.inside() && share & 2 == 0) {
                return Err(Out::St(st::SHARING_VIOLATION));
            }
        }
        let open = |inside: bool, to_change: bool| {
            let hit = |o: &Obj| {
                o.handles > 0
                    && matches!(&o.kind, Ob::File(f) if f.stands_on() == Some(id) && (f.access & CHANGES != 0) == to_change)
            };
            self.objs.iter().any(|(k, o)| self.txn.of.contains_key(&k) == inside && hit(o))
        };
        if !self.txn.inside() {
            return if changes && !folder && open(true, false) { Err(Out::St(st::SHARING_VIOLATION)) } else { Ok(()) };
        }
        if folder && !changes {
            return Ok(());
        }
        let own = |s: &Arc<mm::Sect>| self.txn.all[&self.txn.now].sects.iter().any(|x| Arc::ptr_eq(x, s));
        let shown = |s: &Arc<mm::Sect>| {
            s.node == Some(id) && matches!(s.prot & 0xff, mm::READWRITE | mm::EXECUTE_READWRITE) && !own(s)
        };
        let views = self.procs.values().flat_map(|p| p.views.values()).map(|v| &v.sect);
        let sects = self.objs.iter().filter_map(|(_, o)| if let Ob::Section(s) = &o.kind { Some(s) } else { None });
        if open(false, true) || views.chain(sects).any(shown) {
            return Err(Out::St(st::TRANSACTIONAL_CONFLICT));
        }
        Ok(())
    }

    pub fn may_run(&self, id: Option<Id>, access: u32) -> Result<(), Out> {
        let bad = match (id, self.txn.all.get(&self.txn.now)) {
            (_, Some(_)) if access & CHANGES != 0 => true,
            (Some(id), Some(x)) => x.nodes.contains(&id),
            (Some(id), None) => self.txn.others().any(|(_, x)| x.nodes.contains(&id)),
            (None, own) => own.is_some(),
        };
        if access & RUNS != 0 && bad {
            Err(Out::St(st::CANNOT_EXECUTE_FILE_IN_TRANSACTION))
        } else {
            Ok(())
        }
    }

    pub fn touches(&mut self, m: &mut Machine, id: Id, access: u32) -> Result<(), Out> {
        let now = self.txn.now;
        if access & CHANGES == 0 || !self.txn.mine().is_some_and(|x| x.nodes.insert(id)) {
            return Ok(());
        }
        if let Some(n) = m.sys.world.files.get(id).cloned() {
            self.keep_old(m, now, id, &n)
        }
        let object = |files: &Vfs| {
            files.get(id).and_then(|n| n.data()).and_then(|d| {
                if let Data::Object { id, .. } = d {
                    Some(*id)
                } else {
                    None
                }
            })
        };
        let there = self.txn.all[&now].sides.as_ref().and_then(|s| object(&s.files[0]));
        if there.is_some() && there == object(&m.sys.world.files) {
            let bytes = m.file_whole(id).ok_or(Out::St(st::DISK_FULL))?;
            m.sys.world.files.get_mut(id).unwrap().kind = Kind::File(Data::Whole(bytes))
        }
        Ok(())
    }

    pub(super) fn keep_old(&mut self, m: &mut Machine, t: u32, id: Id, old: &Node) {
        let reads =
            |o: &u32| matches!(self.ob(*o), Some(Ob::File(f)) if f.node() == Some(id) && f.access & CHANGES == 0);
        let readers: Vec<u32> = self.txn.of.iter().filter(|x| *x.1 == t).map(|x| *x.0).filter(reads).collect();
        if readers.is_empty() || old.is_dir() {
            return;
        }
        let was = self.view(m, t);
        let files = &mut m.sys.world.files;
        let new = files.fork(old);
        files.get_mut(new).unwrap().opens = readers.len() as u32;
        if let Some(n) = files.get_mut(id) {
            n.opens = n.opens.saturating_sub(readers.len() as u32)
        }
        files.forget(id);
        for o in readers {
            let f = self.file_mut(o);
            (f.stood, f.body) = (Some(id), Body::Disk(new))
        }
        self.view(m, was);
    }

    pub fn version(&self, m: &mut Machine) -> Option<u16> {
        let teb = self.tasks.get(&m.tid()).filter(|_| self.txn.inside())?.teb;
        m.cpu.read_u16(teb + VERSION).ok().filter(|v| *v != NEWEST)
    }

    pub fn older(&self, m: &mut Machine, id: Id, version: u16, access: u32) -> Result<Id, Out> {
        let x = &self.txn.all[&self.txn.now];
        let own = x.nodes.contains(&id);
        match version {
            CHANGED if own || access & CHANGES != 0 => Ok(id),
            CHANGED => Err(Out::St(st::MINIVERSION_INACCESSIBLE)),
            _ if access & CHANGES != 0 => Err(Out::St(st::CANT_OPEN_MINIVERSION_TO_WRITE)),
            0 if !own => Ok(id),
            0 => {
                let old =
                    x.sides.as_ref().and_then(|s| s.files[0].get(id)).ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
                Ok(m.sys.world.files.fork(old))
            }
            _ => Err(Out::St(st::MINIVERSION_NOT_FOUND)),
        }
    }

    pub fn claimed_inside(&self, m: &Machine, folder: Id, deep: bool) -> bool {
        let files = &m.sys.world.files;
        let under = |d: Id| {
            std::iter::successors(files.get(d), |n| files.get(n.parent))
                .take_while(|n| n.parent != crate::vfs::ROOT)
                .any(|n| n.parent == folder)
        };
        self.txn.others().any(|(_, x)| x.names.iter().any(|(d, _)| *d == folder || deep && under(*d)))
    }

    pub(super) fn part_shown(&mut self, m: &mut Machine, sects: &[Arc<mm::Sect>], stays: bool) -> BTreeMap<Id, Node> {
        let mut out = BTreeMap::new();
        for id in sects.iter().filter_map(|s| s.node) {
            let own = self.txn.mine().is_some_and(|x| x.nodes.contains(&id));
            let Some(n) = m.sys.world.files.get(id).filter(|_| own && !out.contains_key(&id)).cloned() else {
                continue;
            };
            if stays && matches!(n.data(), Some(Data::Object { .. })) {
                match m.file_whole(id) {
                    Some(b) => m.sys.world.files.get_mut(id).unwrap().kind = Kind::File(Data::Whole(b)),
                    None => self.partial(m, "a file from a transaction stays connected to its memory mapping"),
                }
            }
            out.insert(id, n);
        }
        out
    }

    pub(super) fn keep_shown(&mut self, m: &mut Machine, shown: BTreeMap<Id, Node>, sects: Vec<Arc<mm::Sect>>) {
        let files = &mut m.sys.world.files;
        let mut moved = BTreeMap::new();
        for (id, n) in &shown {
            let new = files.fork(n);
            files.get_mut(new).unwrap().opens = 1;
            moved.insert(*id, new);
        }
        for old in sects {
            let Some(id) = old.node.and_then(|id| moved.get(&id)) else { continue };
            let own = Arc::new(mm::Sect { node: Some(*id), path: old.path.clone(), image: old.image.clone(), ..*old });
            let same = |s: &Arc<mm::Sect>| Arc::ptr_eq(s, &old);
            let objs: Vec<u32> =
                self.objs.iter().filter(|(_, o)| matches!(&o.kind, Ob::Section(s) if same(s))).map(|x| x.0).collect();
            for k in objs {
                self.objs.get_mut(k).unwrap().kind = Ob::Section(own.clone())
            }
            for p in self.procs.values_mut().filter(|p| p.views.values().any(|v| same(&v.sect))) {
                Arc::make_mut(&mut p.views).values_mut().filter(|v| same(&v.sect)).for_each(|v| v.sect = own.clone())
            }
        }
    }

    pub(super) fn files_changed(&mut self, m: &mut Machine, news: Vec<crate::vfs::News>) {
        for n in &news {
            let name = if n.folder { DIR_NAME } else { FILE_NAME };
            let (what, about) = match n.what {
                Became::Made => (ADDED, name),
                Became::Gone => (REMOVED, name),
                Became::Changed { attributes, size, written } => {
                    let bits = [(attributes, ATTRIBUTES), (size, SIZE), (written, LAST_WRITE | LAST_ACCESS)];
                    (MODIFIED, bits.iter().filter(|b| b.0).map(|b| b.1).sum())
                }
            };
            self.notice(m, n.dir, &n.name, n.id, what, about);
            if n.folder && n.what == Became::Gone && m.sys.world.files.get(n.id).is_none_or(|n| n.links == 0) {
                self.watched_gone(m, n.id)
            }
        }
        if !news.is_empty() {
            self.notice_all(m)
        }
    }
}
