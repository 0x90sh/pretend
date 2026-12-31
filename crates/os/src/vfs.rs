//! The file tree of the machine, kept in memory and cloned by copying a few pointers. Files of the
//! host only appear where the user has put them and are never written.

use crate::short;
use pretend_core::file::{File, Parts, Piece};
use pretend_keep::Keep;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

mod merge;
pub use merge::{Became, News};

pub type Id = u64;
pub const ROOT: Id = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum No {
    Entry,
    NotDir,
    IsDir,
    Exists,
    Loop,
    NotEmpty,
    Access,
    Full,
    Invalid,
    TooLong,
}

pub struct HostFile {
    pub path: PathBuf,
    pub len: u64,
    pub at: Option<(u64, u64)>,
    pub offer: Option<Arc<str>>,
    data: OnceLock<Arc<Vec<u8>>>,
}

pub static CALLER: OnceLock<fn(&str, &std::path::Path, u64) -> Result<Vec<u8>, String>> = OnceLock::new();
/// Panic payload for an offered file that cannot be read. The interrupted step does not count and
/// can be repeated.
pub struct Lost(pub String);

impl HostFile {
    pub fn new(path: PathBuf, len: u64) -> HostFile {
        HostFile { path, len, at: None, offer: None, data: OnceLock::new() }
    }

    pub fn packed(path: PathBuf, len: u64, at: u64, size: u64) -> HostFile {
        HostFile { at: Some((at, size)), ..HostFile::new(path, len) }
    }

    pub fn lent(offer: Arc<str>, path: PathBuf, len: u64, have: Option<Vec<u8>>) -> HostFile {
        let data = have.map_or_else(OnceLock::new, |b| Arc::new(b).into());
        HostFile { offer: Some(offer), data, ..HostFile::new(path, len) }
    }

    pub fn borrowed(&self) -> Option<&Arc<Vec<u8>>> {
        self.offer.as_ref().and_then(|_| self.data.get())
    }

    pub fn load(&self) -> Vec<u8> {
        if let Some(o) = &self.offer {
            let got = CALLER
                .get()
                .map_or(Err("there is no client to request it from".into()), |f| f(o, &self.path, self.len));
            return got.unwrap_or_else(|why| {
                let t = format!("the program needs {}, which is on the host: {why}", self.path.display());
                std::panic::resume_unwind(Box::new(Lost(t)))
            });
        }
        let b = match self.at {
            Some((at, size)) => crate::windows::pack::piece(&self.path, at, size, self.len),
            None => std::fs::read(&self.path),
        };
        let mut v = b.unwrap_or_default();
        v.resize(self.len as usize, 0);
        v
    }

    pub fn data(&self) -> &Arc<Vec<u8>> {
        self.data.get_or_init(|| Arc::new(self.load()))
    }
}

impl pretend_keep::State for HostFile {
    fn put(&self, o: &mut pretend_keep::Out) {
        self.path.put(o);
        self.len.put(o);
        self.at.put(o);
        self.offer.as_ref().map(|o| o.to_string()).put(o);
        let again = HostFile { at: self.at, offer: self.offer.clone(), ..HostFile::new(self.path.clone(), self.len) };
        o.file(self.data.get(), move || again.data().clone())
    }

    fn get(i: &mut pretend_keep::In) -> Result<Self, pretend_keep::Bad> {
        let (path, len, at) =
            (pretend_keep::State::get(i)?, pretend_keep::State::get(i)?, pretend_keep::State::get(i)?);
        let offer: Option<String> = pretend_keep::State::get(i)?;
        Ok(HostFile { at, offer: offer.map(|o| o.into()), ..HostFile::new(path, len) })
    }
}

const PART: usize = pretend_core::file::PART as usize;

#[derive(Clone, Keep)]
pub enum Data {
    Host(Arc<HostFile>),
    Whole(Arc<Vec<u8>>),
    /// Written files, in pieces of 16 KB so that a snapshot copies only what changes; holes read as
    /// zeros. `turn` is odd while memory shows the current pieces, which the next write then copies
    /// first.
    Parts {
        len: u64,
        parts: Parts,
        turn: u32,
    },
    Object {
        id: u32,
        len: u64,
    },
}

impl Default for Data {
    fn default() -> Self {
        Data::Parts { len: 0, parts: Default::default(), turn: 0 }
    }
}

impl Data {
    pub fn len(&self) -> u64 {
        match self {
            Data::Host(h) => h.len,
            Data::Whole(v) => v.len() as u64,
            Data::Parts { len, .. } | Data::Object { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn read(&self, off: u64, buf: &mut [u8]) -> usize {
        let n = (buf.len() as u64).min(self.len().saturating_sub(off)) as usize;
        if n == 0 {
            return 0;
        }
        match self {
            Data::Host(h) => buf[..n].copy_from_slice(&h.data()[off as usize..][..n]),
            Data::Whole(v) => buf[..n].copy_from_slice(&v[off as usize..][..n]),
            Data::Parts { parts, .. } => {
                let mut done = 0;
                while done < n {
                    let at = off as usize + done;
                    let k = (PART - at % PART).min(n - done);
                    let p = parts.get(&((at / PART) as u64)).and_then(|p| p.bytes.get(at % PART..)).unwrap_or(&[]);
                    let have = p.len().min(k);
                    buf[done..done + have].copy_from_slice(&p[..have]);
                    buf[done + have..done + k].fill(0);
                    done += k;
                }
            }
            Data::Object { .. } => return 0,
        }
        n
    }

    pub fn next(&self, off: u64, data: bool) -> u64 {
        const PAGE: usize = 4096;
        let Data::Parts { len, parts, .. } = self else { return if data { off } else { self.len() } };
        let full = |at: u64| {
            let page = at as usize % PART / PAGE * PAGE;
            parts.get(&(at / PART as u64)).is_some_and(|p| p.bytes.iter().skip(page).take(PAGE).any(|b| *b != 0))
        };
        let mut at = off;
        while at < *len {
            if full(at) == data {
                return at;
            }
            at = match parts.range(at / PART as u64..).next() {
                Some((k, _)) if *k > at / PART as u64 && data => k * PART as u64,
                None if data => *len,
                _ => (at / PAGE as u64 + 1) * PAGE as u64,
            }
        }
        *len
    }

    pub fn blocks(&self, unit: u64) -> Vec<(u64, u64)> {
        let Data::Parts { parts, .. } = self else {
            return if self.is_empty() { vec![] } else { vec![(0, self.len().next_multiple_of(unit))] };
        };
        let mut list: Vec<(u64, u64)> = vec![];
        for k in parts.keys() {
            let at = k * PART as u64 / unit * unit;
            match list.last_mut() {
                Some(l) if l.1 > at => {}
                Some(l) if l.1 == at => l.1 += unit,
                _ => list.push((at, at + unit)),
            }
        }
        list
    }

    fn holes(&self, unit: u64) -> Vec<u64> {
        let Data::Parts { len, parts, .. } = self else { return vec![] };
        if *len / unit >= 1 << 16 {
            return vec![];
        }
        let empty = |k: &u64| parts.range(*k..*k + unit / PART as u64).next().is_none();
        (0..*len).step_by(unit as usize).map(|at| at / PART as u64).filter(empty).collect()
    }

    /// Bytes that [`Data::fill`] makes the host hold, for a file whose length cost the program nothing.
    pub fn fill_needs(&self, unit: u64) -> u64 {
        const ENTRY: u64 = 96;
        match self.holes(unit).len() as u64 {
            0 => 0,
            n => ENTRY * n + self.list_needs(),
        }
    }

    pub fn fill(&mut self, unit: u64) {
        let holes = self.holes(unit);
        if !holes.is_empty() {
            let (_, parts, turn) = self.parts();
            parts.extend(holes.into_iter().map(|k| (k, Piece { turn, ..Piece::default() })))
        }
    }

    pub fn free(&mut self, from: u64, to: u64) {
        let (_, parts, _) = self.parts();
        parts.retain(|k, _| !(from..to).contains(&(k * PART as u64)))
    }

    /// Allocates the full length, which a program can choose freely with a sparse file. What a program may
    /// have written goes through [`crate::machine::Machine::file_whole`], which has a limit.
    pub fn whole(&self) -> Arc<Vec<u8>> {
        match self {
            Data::Host(h) => h.data().clone(),
            Data::Whole(v) => v.clone(),
            _ => {
                let mut v = vec![0; self.len() as usize];
                self.read(0, &mut v);
                Arc::new(v)
            }
        }
    }

    pub fn show(&mut self) -> Option<File> {
        Some(match self {
            Data::Host(h) => h.data().clone().into(),
            Data::Whole(v) => v.clone().into(),
            Data::Parts { len, parts, turn } => {
                *turn |= 1;
                File::parts(*len, parts.clone())
            }
            Data::Object { .. } => return None,
        })
    }

    fn parts(&mut self) -> (&mut u64, &mut BTreeMap<u64, Piece>, u32) {
        if !matches!(self, Data::Parts { .. }) {
            let v = self.whole();
            let parts = v.chunks(PART).enumerate().map(|(i, c)| (i as u64, c.to_vec().into()));
            *self = Data::Parts { len: v.len() as u64, parts: Arc::new(parts.collect()), turn: 0 };
        }
        match self {
            Data::Parts { len, parts, turn } => {
                *turn += *turn & 1;
                (len, Arc::make_mut(parts), *turn)
            }
            _ => unreachable!(),
        }
    }

    pub fn write(&mut self, off: u64, buf: &[u8]) {
        let (len, parts, turn) = self.parts();
        let end = off + buf.len() as u64;
        *len = end.max(*len);
        let mut done = 0;
        while done < buf.len() {
            let at = off as usize + done;
            let k = (PART - at % PART).min(buf.len() - done);
            let p = parts.entry((at / PART) as u64).or_default();
            p.turn = turn;
            let p = Arc::make_mut(&mut p.bytes);
            if p.len() < at % PART + k {
                p.resize(at % PART + k, 0)
            }
            p[at % PART..][..k].copy_from_slice(&buf[done..done + k]);
            done += k;
        }
    }

    pub fn needs(&self, off: u64, n: u64) -> u64 {
        let Data::Parts { parts, turn, .. } = self else { return n };
        if n == 0 {
            return 0;
        }
        let (size, end) = (PART as u64, off.saturating_add(n));
        let now = turn + (turn & 1);
        let new = |k: u64| {
            let need = (end - k * size).min(size);
            match parts.get(&k) {
                Some(p) if p.turn == now => need.saturating_sub(p.bytes.len() as u64),
                Some(p) => need.max(p.bytes.len() as u64),
                None => need,
            }
        };
        n.max((off / size..=(end - 1) / size).map(new).sum()) + self.list_needs()
    }

    pub fn resize_needs(&self, new: u64) -> u64 {
        let cut = matches!(self, Data::Parts { len, turn, .. } if new < *len && turn & 1 != 0);
        self.list_needs() + if cut { PART as u64 } else { 0 }
    }

    fn list_needs(&self) -> u64 {
        match self {
            Data::Parts { parts, turn, .. } if turn & 1 != 0 => 32 * parts.len() as u64,
            _ => 0,
        }
    }

    pub fn resize(&mut self, new: u64) {
        let (len, parts, turn) = self.parts();
        if new < *len {
            parts.split_off(&new.div_ceil(PART as u64));
            if let Some(p) = parts.get_mut(&(new / PART as u64)) {
                Arc::make_mut(&mut p.bytes).truncate(new as usize % PART);
                p.turn = turn
            }
        }
        *len = new;
    }
}

#[derive(Clone, Keep)]
pub struct Entry {
    pub name: Box<[u8]>,
    pub short: Box<[u8]>,
    pub id: Id,
}

#[derive(Clone, Keep)]
pub enum Kind {
    File(Data),
    Dir(BTreeMap<Box<[u8]>, Entry>),
    Link(Box<[u8]>),
    Special(u64),
}

#[derive(Clone, Keep)]
pub struct Node {
    pub kind: Kind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    pub opens: u32,
    /// Nanoseconds since 1970: read, written, changed, created.
    pub times: [u64; 4],
    pub parent: Id,
    pub name: Box<[u8]>,
    pub sd: Option<Arc<Vec<u8>>>,
    pub also: Vec<(Id, Box<[u8]>)>,
}

impl Node {
    pub fn new(kind: Kind, mode: u32) -> Node {
        Node {
            kind,
            mode,
            uid: 0,
            gid: 0,
            links: 0,
            opens: 0,
            times: [0; 4],
            parent: 0,
            name: Default::default(),
            also: vec![],
            sd: None,
        }
    }

    pub fn dir(mode: u32) -> Node {
        Node::new(Kind::Dir(BTreeMap::new()), mode)
    }

    pub fn file(data: Vec<u8>, mode: u32) -> Node {
        Node::new(Kind::File(Data::Whole(Arc::new(data))), mode)
    }

    pub fn is_dir(&self) -> bool {
        matches!(self.kind, Kind::Dir(_))
    }

    pub fn data(&self) -> Option<&Data> {
        match &self.kind {
            Kind::File(d) => Some(d),
            _ => None,
        }
    }

    pub fn len(&self) -> u64 {
        match &self.kind {
            Kind::File(d) => d.len(),
            Kind::Link(l) => l.len() as u64,
            Kind::Dir(_) => 4096,
            _ => 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

type Slots = [Option<Arc<Node>>; 64];

/// Nodes by number, in groups of 64 so that a change after a snapshot copies little.
#[derive(Clone, Default, Keep)]
struct Nodes(Arc<Vec<Arc<[Option<Arc<Slots>>; 64]>>>);

impl Nodes {
    fn get(&self, id: Id) -> Option<&Node> {
        let id = id as usize;
        self.0.get(id / 4096)?[id / 64 % 64].as_ref()?[id % 64].as_deref()
    }

    fn slot(&mut self, id: Id) -> &mut Option<Arc<Node>> {
        let (id, top) = (id as usize, Arc::make_mut(&mut self.0));
        while top.len() <= id / 4096 {
            top.push(Arc::new([const { None }; 64]))
        }
        let slots =
            Arc::make_mut(&mut top[id / 4096])[id / 64 % 64].get_or_insert_with(|| Arc::new([const { None }; 64]));
        &mut Arc::make_mut(slots)[id % 64]
    }
}

#[derive(Clone, Keep)]
pub struct Vfs {
    nodes: Nodes,
    next: Id,
    pub fold: bool,
    pub shorten: bool,
    shorts: Arc<BTreeMap<(Id, Box<[u8]>), Box<[u8]>>>,
    pub beside: Arc<str>,
    pub changed: Arc<BTreeMap<String, &'static str>>,
    pub newest: u64,
    pub written: u64,
    pub max_written: u64,
    pub full: bool,
    told: bool,
    pub themes: Option<Arc<crate::windows::themes::Source>>,
}

const MOST_LINKS: u32 = 40;
const MOST_CHANGED: usize = 10_000;
const MOST_PATH: usize = 4096;
/// Where the shares of other computers are: server, share, files.
pub const SHARES: &str = "/UNC/";
pub const USER: u32 = 1000;
pub const ADMINS: u32 = 1001;
pub const NAME: u64 = 512;

pub struct Found {
    pub dir: Id,
    pub name: Vec<u8>,
    pub id: Option<Id>,
}

impl Vfs {
    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.nodes.0.iter().flat_map(|a| a.iter().flatten()).flat_map(|s| s.iter().flatten()).map(|n| &**n)
    }

    pub fn new(fold: bool) -> Vfs {
        let mut v = Vfs {
            nodes: Default::default(),
            next: ROOT,
            fold,
            shorten: false,
            shorts: Default::default(),
            changed: Default::default(),
            written: 0,
            max_written: 512 << 20,
            full: false,
            told: false,
            newest: 0,
            beside: "/".into(),
            themes: None,
        };
        let mut root = Node::dir(0o755);
        root.links = 2;
        root.parent = ROOT;
        v.insert(root);
        v
    }

    fn insert(&mut self, n: Node) -> Id {
        let id = self.next;
        self.next += 1;
        *self.nodes.slot(id) = Some(Arc::new(n));
        id
    }

    pub fn loose(&mut self, n: Node) -> Id {
        self.insert(Node { links: 0, opens: 0, ..n })
    }

    pub fn get(&self, id: Id) -> Option<&Node> {
        self.nodes.get(id)
    }

    pub fn get_mut(&mut self, id: Id) -> Option<&mut Node> {
        self.nodes.get(id)?;
        self.nodes.slot(id).as_mut().map(Arc::make_mut)
    }

    pub fn key(&self, name: &[u8]) -> Box<[u8]> {
        if self.fold {
            match std::str::from_utf8(name) {
                Ok(s) => s.to_lowercase().into_bytes().into(),
                Err(_) => name.to_ascii_lowercase().into(),
            }
        } else {
            name.into()
        }
    }

    fn known(&self, dir: Id, name: &[u8]) -> Box<[u8]> {
        let key = self.key(name);
        if self.shorts.is_empty() {
            return key;
        }
        self.shorts.get(&(dir, key.clone())).cloned().unwrap_or(key)
    }

    pub fn entry(&self, dir: Id, name: &[u8]) -> Option<&Entry> {
        match &self.get(dir)?.kind {
            Kind::Dir(d) => d.get(&self.known(dir, name)),
            _ => None,
        }
    }

    pub fn give_short(&mut self, dir: Id, name: &[u8]) {
        let text = String::from_utf8_lossy(name);
        if short::is_short(&text) {
            return;
        }
        if let Some(s) = short::shorten(&text, |s| self.child(dir, s.as_bytes()).is_some()) {
            let _ = self.set_short(dir, name, &s);
        }
    }

    pub fn set_short(&mut self, dir: Id, name: &[u8], new: &str) -> Result<(), No> {
        if !short::is_short(new) {
            return Err(No::Invalid);
        }
        let (key, small) = (self.known(dir, name), new.to_ascii_lowercase().into_bytes().into_boxed_slice());
        if key == small {
            return Ok(());
        }
        if self.child(dir, new.as_bytes()).is_some() && self.known(dir, new.as_bytes()) != key {
            return Err(No::Exists);
        }
        let Some(Node { kind: Kind::Dir(d), .. }) = self.get_mut(dir) else { return Err(No::NotDir) };
        let e = d.get_mut(&key).ok_or(No::Entry)?;
        let old = std::mem::replace(&mut e.short, new.to_ascii_uppercase().into_bytes().into());
        let shorts = Arc::make_mut(&mut self.shorts);
        shorts.remove(&(dir, old.to_ascii_lowercase().into()));
        shorts.insert((dir, small), key);
        Ok(())
    }

    pub fn child(&self, dir: Id, name: &[u8]) -> Option<Id> {
        match &self.get(dir)?.kind {
            Kind::Dir(d) if self.fold => d.get(&self.known(dir, name)).map(|e| e.id),
            Kind::Dir(d) => d.get(name).map(|e| e.id),
            _ => None,
        }
    }

    pub fn list(&self, dir: Id) -> Vec<Entry> {
        match self.get(dir).map(|n| &n.kind) {
            Some(Kind::Dir(d)) => d.values().cloned().collect(),
            _ => vec![],
        }
    }

    pub fn add(&mut self, dir: Id, name: &[u8], mut n: Node) -> Result<Id, No> {
        if name.is_empty() || name.contains(&b'/') || name == b"." || name == b".." {
            return Err(No::Invalid);
        }
        if name.len() > 255 {
            return Err(No::TooLong);
        }
        match self.get(dir) {
            Some(d) if d.is_dir() && d.links > 0 => {}
            Some(d) if !d.is_dir() => return Err(No::NotDir),
            _ => return Err(No::Entry),
        }
        if self.child(dir, name).is_some() {
            return Err(No::Exists);
        }
        let is_dir = n.is_dir();
        n.links = 1 + is_dir as u32;
        n.parent = dir;
        n.name = name.into();
        let id = self.insert(n);
        self.enter(dir, name, id);
        if self.shorten {
            self.give_short(dir, name)
        }
        if is_dir {
            self.get_mut(dir).unwrap().links += 1
        }
        Ok(id)
    }

    fn enter(&mut self, dir: Id, name: &[u8], id: Id) {
        let key = self.key(name);
        if let Some(Node { kind: Kind::Dir(d), .. }) = self.get_mut(dir) {
            d.insert(key, Entry { name: name.into(), short: Default::default(), id });
        }
    }

    fn leave(&mut self, dir: Id, name: &[u8]) {
        let key = self.known(dir, name);
        let Some(Node { kind: Kind::Dir(d), .. }) = self.get_mut(dir) else { return };
        if let Some(e) = d.remove(&key).filter(|e| !e.short.is_empty()) {
            Arc::make_mut(&mut self.shorts).remove(&(dir, e.short.to_ascii_lowercase().into()));
        }
    }

    pub fn link(&mut self, id: Id, dir: Id, name: &[u8]) -> Result<(), No> {
        if self.child(dir, name).is_some() {
            return Err(No::Exists);
        }
        let n = self.get_mut(id).ok_or(No::Entry)?;
        if n.is_dir() {
            return Err(No::Access);
        }
        n.links += 1;
        n.also.push((dir, name.into()));
        self.enter(dir, name, id);
        Ok(())
    }

    pub fn unlink(&mut self, dir: Id, name: &[u8], want_dir: bool) -> Result<(), No> {
        let Entry { id, name, .. } = self.entry(dir, name).cloned().ok_or(No::Entry)?;
        match &self.get(id).ok_or(No::Entry)?.kind {
            Kind::Dir(d) if want_dir && !d.is_empty() => return Err(No::NotEmpty),
            Kind::Dir(_) if !want_dir => return Err(No::IsDir),
            Kind::Dir(_) => {}
            _ if want_dir => return Err(No::NotDir),
            _ => {}
        }
        self.leave(dir, &name);
        if want_dir {
            self.get_mut(dir).unwrap().links -= 1;
            self.get_mut(id).unwrap().links = 0;
        } else {
            let n = self.get_mut(id).unwrap();
            n.links -= 1;
            match n.also.iter().position(|x| x.0 == dir && x.1 == name) {
                Some(i) => drop(n.also.remove(i)),
                None if !n.also.is_empty() => (n.parent, n.name) = n.also.remove(0),
                None => {}
            }
        }
        self.forget(id);
        Ok(())
    }

    pub fn instead(&mut self, old: Id, new: Id) {
        let Some(o) = self.get_mut(old) else { return };
        let (links, also) = (std::mem::take(&mut o.links), std::mem::take(&mut o.also));
        let first = (o.parent, o.name.clone());
        for (dir, name) in also.iter().chain([&first]) {
            let key = self.known(*dir, name);
            if let Some(Node { kind: Kind::Dir(d), .. }) = self.get_mut(*dir) {
                if let Some(e) = d.get_mut(&key) {
                    e.id = new
                }
            }
        }
        if let Some(n) = self.get_mut(new) {
            (n.links, n.also, n.parent, n.name) = (links, also, first.0, first.1)
        }
    }

    pub fn name(&mut self, id: Id, dir: Id, name: &[u8]) {
        if let Some(n) = self.get_mut(id) {
            (n.links, n.parent, n.name) = (1, dir, name.into());
            self.enter(dir, name, id)
        }
    }

    pub fn forget(&mut self, id: Id) {
        if id != ROOT && self.get(id).is_some_and(|n| n.links == 0 && n.opens == 0) {
            *self.nodes.slot(id) = None
        }
    }

    pub fn rename(&mut self, from: Id, name: &[u8], to: Id, new: &[u8]) -> Result<(), No> {
        let Entry { id, name, .. } = self.entry(from, name).cloned().ok_or(No::Entry)?;
        let is_dir = self.get(id).ok_or(No::Entry)?.is_dir();
        let mut up = to;
        while up != ROOT {
            if up == id {
                return Err(No::Invalid);
            }
            up = self.get(up).ok_or(No::Entry)?.parent;
        }
        match self.child(to, new) {
            Some(old) if old == id && *name == *new => return Ok(()),
            Some(old) if old != id => {
                let old_dir = self.get(old).is_some_and(|n| n.is_dir());
                match (is_dir, old_dir) {
                    (true, false) => return Err(No::NotDir),
                    (false, true) => return Err(No::IsDir),
                    _ => self.unlink(to, new, old_dir)?,
                }
            }
            _ => {}
        }
        self.leave(from, &name);
        self.enter(to, new, id);
        if self.shorten {
            self.give_short(to, new)
        }
        if is_dir && from != to {
            self.get_mut(from).unwrap().links -= 1;
            self.get_mut(to).unwrap().links += 1;
        }
        let n = self.get_mut(id).unwrap();
        match n.also.iter_mut().find(|x| x.0 == from && x.1 == name) {
            Some(x) => *x = (to, new.into()),
            None => (n.parent, n.name) = (to, new.into()),
        }
        Ok(())
    }

    pub fn walk(&self, base: Id, path: &[u8], last: bool) -> Result<Found, No> {
        self.walk_in(base, path, last, &mut MOST_LINKS.clone())
    }

    fn walk_in(&self, base: Id, path: &[u8], last: bool, links: &mut u32) -> Result<Found, No> {
        if path.is_empty() {
            return Err(No::Entry);
        }
        if path.len() > 4095 {
            return Err(No::TooLong);
        }
        let mut dir = if path[0] == b'/' { ROOT } else { base };
        let parts: Vec<&[u8]> = path.split(|c| *c == b'/').filter(|p| !p.is_empty()).collect();
        let slash = path.ends_with(b"/");
        let mut at = Found { dir, name: b".".to_vec(), id: Some(dir) };
        for (i, p) in parts.iter().enumerate() {
            let end = i + 1 == parts.len();
            match self.get(dir) {
                Some(n) if n.is_dir() => {}
                Some(_) => return Err(No::NotDir),
                None => return Err(No::Entry),
            }
            let id = match *p {
                b"." => Some(dir),
                b".." => self.get(dir).map(|n| n.parent),
                p => self.child(dir, p),
            };
            at = Found { dir, name: p.to_vec(), id };
            let Some(id) = id else {
                return if end { Ok(at) } else { Err(No::Entry) };
            };
            if let Some(Node { kind: Kind::Link(to), .. }) = self.get(id) {
                if !end || last || slash {
                    *links = links.checked_sub(1).ok_or(No::Loop)?;
                    let f = self.walk_in(dir, to, true, links)?;
                    if end {
                        return Ok(f);
                    }
                    dir = f.id.ok_or(No::Entry)?;
                    continue;
                }
            }
            dir = id;
        }
        if slash && at.id.and_then(|i| self.get(i)).is_some_and(|n| !n.is_dir()) {
            return Err(No::NotDir);
        }
        Ok(at)
    }

    pub fn meant(&self, p: &str) -> String {
        if !self.fold {
            return if p.starts_with('/') {
                p.into()
            } else {
                format!("{}/{}", self.beside.trim_end_matches('/'), p.trim_start_matches("./"))
            };
        }
        let p = p.replace('\\', "/");
        let p = p.trim_start_matches("./");
        // \\?\C:\x, \\?\UNC\server\share and \\server\share
        let bare = ["//?/", "//./"].iter().find_map(|b| p.strip_prefix(b));
        if let Some(b) = bare.filter(|b| b.get(1..2) == Some(":")) {
            return format!("/{b}");
        }
        let unc = |b: &str| b.get(..4).filter(|u| u.eq_ignore_ascii_case("UNC/")).map(|_| b[4..].to_string());
        if let Some(s) = bare.and_then(unc).or_else(|| p.strip_prefix("//").map(String::from)) {
            return format!("{SHARES}{s}");
        }
        match p.strip_prefix('/') {
            Some(x) if x.get(1..2) == Some(":") || p.starts_with(SHARES) => p.into(),
            Some(x) => format!("/C:/{x}"),
            None if p.get(1..2) == Some(":") => format!("/{p}"),
            None => format!("{}/{p}", self.beside.trim_end_matches('/')),
        }
    }

    pub fn find(&self, path: &str) -> Option<Id> {
        self.walk(ROOT, path.as_bytes(), true).ok()?.id
    }

    pub fn put_own(&mut self, path: &str, n: Node) -> Result<Id, No> {
        self.place(path, n, true)
    }

    pub fn put(&mut self, path: &str, n: Node) -> Result<Id, No> {
        self.place(path, n, false)
    }

    fn place(&mut self, path: &str, mut n: Node, own: bool) -> Result<Id, No> {
        let owner = |v: &Vfs, dir: Id, n: &mut Node| {
            if let Some(d) = v.get(dir).filter(|d| own && (d.uid != 0 || d.mode & 0o002 != 0)) {
                (n.uid, n.gid) = if d.uid != 0 { (d.uid, d.gid) } else { (USER, USER) }
            } else if own && v.fold {
                (n.uid, n.gid) = (ADMINS, ADMINS)
            }
        };
        let mut dir = ROOT;
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
        let Some((name, up)) = parts.split_last().filter(|p| *p.0 != "..") else { return Err(No::Invalid) };
        for p in up {
            if *p == ".." {
                dir = self.get(dir).map_or(ROOT, |n| n.parent);
                continue;
            }
            dir = match self.child(dir, p.as_bytes()) {
                Some(id) => match self.get(id).map(|n| &n.kind) {
                    Some(Kind::Link(to)) => self.walk(dir, &to.clone(), true)?.id.ok_or(No::Entry)?,
                    _ => id,
                },
                None => {
                    let mut n = Node::dir(0o755);
                    owner(self, dir, &mut n);
                    if own && !self.fold && n.uid == 0 {
                        // it exists only for the added file, and the program should be able to use it
                        (n.uid, n.gid) = (USER, USER)
                    }
                    self.add(dir, p.as_bytes(), n)?
                }
            };
        }
        owner(self, dir, &mut n);
        if let Some(old) = self.child(dir, name.as_bytes()) {
            if self.get(old).is_some_and(|o| o.is_dir()) {
                return if n.is_dir() { Ok(old) } else { Err(No::IsDir) };
            }
            self.unlink(dir, name.as_bytes(), false)?;
        }
        self.add(dir, name.as_bytes(), n)
    }

    pub fn path_of(&self, id: Id) -> String {
        let (mut parts, mut len) = (vec![], 0);
        let mut at = id;
        while at != ROOT {
            let Some(n) = self.get(at) else { break };
            if len > MOST_PATH {
                parts.push("...".into());
                break;
            }
            len += n.name.len() + 1;
            parts.push(String::from_utf8_lossy(&n.name).into_owned());
            at = n.parent;
        }
        parts.reverse();
        format!("/{}", parts.join("/"))
    }

    pub fn path_as(&self, id: Id, asked: &str) -> String {
        let mut parts: Vec<String> = self.path_of(id).split('/').map(String::from).collect();
        let mut at = id;
        for (have, asked) in parts.iter_mut().rev().zip(asked.rsplit(['/', '\\'])) {
            let Some(n) = self.get(at) else { break };
            match self.entry(n.parent, asked.as_bytes()) {
                Some(e) if e.id != at => break,
                Some(e) if e.short.eq_ignore_ascii_case(asked.as_bytes()) => {
                    *have = String::from_utf8_lossy(&e.short).into_owned()
                }
                Some(_) => {}
                None => break,
            }
            at = n.parent
        }
        parts.join("/")
    }

    pub fn note(&mut self, path: String, what: &'static str) {
        let known = self.changed.contains_key(&path);
        if what == "wrote" && known || !known && self.changed.len() >= MOST_CHANGED {
            return;
        }
        let what =
            if what == "deleted" && self.changed.get(&path) == Some(&"created") { "created and deleted" } else { what };
        Arc::make_mut(&mut self.changed).insert(path, what);
    }

    pub fn moved(&mut self, from: String, to: String) {
        match self.changed.get(&from) {
            Some(&"created") => {
                Arc::make_mut(&mut self.changed).remove(&from);
                self.note(to, "created")
            }
            _ => {
                self.note(from, "moved away");
                self.note(to, "moved here")
            }
        }
    }

    pub fn may_name(&mut self) -> Result<(), No> {
        self.may_write(NAME)
    }

    pub fn may_write(&mut self, n: u64) -> Result<(), No> {
        if self.written.saturating_add(n) > self.max_written {
            self.full = !std::mem::replace(&mut self.told, true);
            return Err(No::Full);
        }
        self.written += n;
        Ok(())
    }

    pub fn limit_written(&mut self, bytes: u64) {
        (self.max_written, self.full, self.told) = (bytes, false, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_links_and_moves() {
        let mut v = Vfs::new(false);
        v.put("/usr/lib/a.so", Node::file(b"abc".to_vec(), 0o644)).unwrap();
        v.put("/lib", Node::new(Kind::Link(b"usr/lib".as_slice().into()), 0o777)).unwrap();
        let a = v.find("/lib/a.so").unwrap();
        assert_eq!(v.path_of(a), "/usr/lib/a.so");
        assert_eq!(v.find("/lib/../lib/./a.so"), Some(a));
        v.put("/l0", Node::new(Kind::Link(b"usr".as_slice().into()), 0o777)).unwrap();
        for i in 1..60 {
            let to = format!("l{}/../l{}", i - 1, i - 1);
            v.put(&format!("/l{i}"), Node::new(Kind::Link(to.into_bytes().into()), 0o777)).unwrap();
        }
        assert!(v.find("/l4").is_some());
        assert!(matches!(v.walk(ROOT, b"/l59", true), Err(No::Loop)));
        assert!(matches!(v.walk(ROOT, b"/lib/a.so/x", true), Err(No::NotDir)));
        assert!(matches!(v.walk(ROOT, b"/lib/none/x", true), Err(No::Entry)));
        let lib = v.find("/usr/lib").unwrap();
        let old = v.clone();
        v.rename(lib, b"a.so", ROOT, b"b.so").unwrap();
        assert_eq!(v.find("/b.so"), Some(a));
        assert_eq!(v.find("/lib/a.so"), None);
        assert_eq!(old.find("/lib/a.so"), Some(a));
        let usr = v.find("/usr").unwrap();
        assert_eq!(v.rename(ROOT, b"usr", lib, b"x"), Err(No::Invalid));
        assert_eq!(v.unlink(ROOT, b"usr", true), Err(No::NotEmpty));
        v.unlink(usr, b"lib", true).unwrap();
        v.unlink(ROOT, b"usr", true).unwrap();
        assert!(v.get(usr).is_none());
        v.put("/l1", Node::new(Kind::Link(b"/l2".as_slice().into()), 0o777)).unwrap();
        v.put("/l2", Node::new(Kind::Link(b"/l1".as_slice().into()), 0o777)).unwrap();
        assert!(matches!(v.walk(ROOT, b"/l1", true), Err(No::Loop)));
    }

    #[test]
    fn folded_names_keep_their_form() {
        let mut v = Vfs::new(true);
        let id = v.put("/C:/Windows/System32/ntdll.dll", Node::file(vec![1], 0)).unwrap();
        assert_eq!(v.find("/c:/WINDOWS/system32/NTDLL.DLL"), Some(id));
        assert_eq!(v.path_of(id), "/C:/Windows/System32/ntdll.dll");
    }

    #[test]
    fn paths_of_windows() {
        let mut v = Vfs::new(true);
        v.beside = "/C:/work".into();
        for (p, full) in [
            (r"C:\a\b", "/C:/a/b"),
            (r"a\b", "/C:/work/a/b"),
            (r"\a", "/C:/a"),
            (r"\\?\C:\a", "/C:/a"),
            (r"\\fs01\docs\a.txt", "/UNC/fs01/docs/a.txt"),
            (r"\\?\UNC\fs01\docs", "/UNC/fs01/docs"),
            ("/UNC/fs01/docs", "/UNC/fs01/docs"),
        ] {
            assert_eq!(v.meant(p), full)
        }
    }

    #[test]
    fn data_with_holes() {
        let mut d = Data::Whole(Arc::new(b"hello".to_vec()));
        d.write(40_000, b"end");
        let old = d.clone();
        d.write(2, b"LLO");
        let mut b = [9u8; 8];
        assert_eq!(d.read(0, &mut b), 8);
        assert_eq!(&b, b"heLLO\0\0\0");
        assert_eq!(old.read(0, &mut b), 8);
        assert_eq!(&b, b"hello\0\0\0");
        assert_eq!(d.read(39_999, &mut b), 4);
        assert_eq!(&b[..4], b"\0end");
        d.resize(3);
        d.resize(6);
        assert_eq!(**d.whole(), *b"heL\0\0\0");
    }

    #[test]
    fn entries_of_a_sparse_file_have_a_price() {
        const UNIT: u64 = 1 << 16;
        let mut d = Data::default();
        d.write(UNIT, b"x");
        d.resize(1000 * UNIT);
        assert_eq!(d.fill_needs(UNIT), 999 * 96);
        d.fill(UNIT);
        assert_eq!((d.fill_needs(UNIT), d.blocks(UNIT)), (0, vec![(0, 1000 * UNIT)]));
        d.resize(1 << 40);
        assert_eq!(d.fill_needs(UNIT), 0);
        assert_eq!(Data::Whole(Arc::new(vec![1; 100])).fill_needs(UNIT), 0)
    }
}
