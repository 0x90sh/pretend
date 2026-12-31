//! Path resolution as in the kernel: permissions, symbolic links, and /proc directories that are
//! created on the way.

use super::err::*;
use super::files::special;
use super::io::O_PATH;
use super::procfs::Magic;
use super::{Linux, Out, Src};
use crate::machine::Machine;
use crate::vfs::{Id, Kind, Node, ROOT};
use std::sync::Arc;

pub mod resolve {
    pub const NO_XDEV: u64 = 1;
    pub const NO_MAGICLINKS: u64 = 2;
    pub const NO_SYMLINKS: u64 = 4;
    pub const BENEATH: u64 = 8;
    pub const IN_ROOT: u64 = 16;
    pub const CACHED: u64 = 32;
}

pub struct At {
    pub dir: Id,
    pub name: Vec<u8>,
    pub id: Option<Id>,
    pub open: Option<u32>,
    pub slash: bool,
}

impl At {
    pub fn there(&self) -> Result<Id, Out> {
        self.id.ok_or(Out::Err(ENOENT))
    }
}

#[derive(Clone)]
pub struct Who {
    pub uid: u32,
    pub gid: u32,
    pub groups: Arc<Vec<u32>>,
    pub caps: u64,
}

pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;

impl Who {
    pub fn cap(&self, c: u32) -> bool {
        self.caps >> c & 1 != 0
    }

    pub fn owns(&self, n: &Node) -> bool {
        self.uid == n.uid || self.cap(CAP_FOWNER)
    }

    pub fn in_group(&self, g: u32) -> bool {
        self.gid == g || self.groups.contains(&g)
    }

    pub fn may(&self, n: &Node, want: u32) -> bool {
        let bits = match () {
            _ if n.uid == self.uid => n.mode >> 6,
            _ if self.in_group(n.gid) => n.mode >> 3,
            _ => n.mode,
        };
        if bits & want == want {
            return true;
        }
        if self.cap(CAP_DAC_OVERRIDE) {
            return want & 1 == 0 || n.is_dir() || n.mode & 0o111 != 0;
        }
        self.cap(CAP_DAC_READ_SEARCH) && (want == 4 || n.is_dir() && want & 2 == 0)
    }
}

fn parts(path: &[u8]) -> impl DoubleEndedIterator<Item = Vec<u8>> + '_ {
    path.split(|c| *c == b'/').filter(|p| !p.is_empty()).map(|p| p.to_vec())
}

impl Linux {
    pub(super) fn who(&mut self, m: &Machine) -> Who {
        let p = self.proc(m);
        Who { uid: p.uid[3], gid: p.gid[3], groups: p.groups.clone(), caps: p.caps[0] }
    }

    pub(super) fn base(&mut self, m: &Machine, dir: u64) -> Result<Id, Out> {
        if dir as i32 == -100 {
            return Ok(self.proc(m).cwd);
        }
        match self.open_of(m, dir)?.1.src {
            Src::Node(id) if m.sys.world.files.get(id).is_some_and(|n| n.is_dir()) => Ok(id),
            _ => Err(Out::Err(ENOTDIR)),
        }
    }

    pub(super) fn walk(&mut self, m: &mut Machine, base: Id, path: &[u8], last: bool) -> Result<At, Out> {
        self.walk_within(m, base, path, last, 0)
    }

    pub(super) fn walk_within(
        &mut self,
        m: &mut Machine,
        base: Id,
        path: &[u8],
        last: bool,
        limits: u64,
    ) -> Result<At, Out> {
        let has = |bit: u64| limits & bit != 0;
        let (kept, top) = (has(resolve::BENEATH | resolve::IN_ROOT), if has(resolve::IN_ROOT) { base } else { ROOT });
        if path.is_empty() {
            return Err(Out::Err(ENOENT));
        }
        if path.len() > 4095 {
            return Err(Out::Err(ENAMETOOLONG));
        }
        let who = self.who(m);
        let mut todo: Vec<Vec<u8>> = parts(path).rev().collect();
        let mut slash = path.ends_with(b"/");
        if path[0] == b'/' && has(resolve::BENEATH) {
            return Err(Out::Err(EXDEV));
        }
        let mut dir = if path[0] == b'/' { top } else { base };
        let mut at = At { dir, name: b".".to_vec(), id: Some(dir), open: None, slash };
        let mut links = 0;
        while let Some(p) = todo.pop() {
            let end = todo.is_empty();
            let d = m.sys.world.files.get(dir).ok_or(Out::Err(ENOENT))?;
            if !d.is_dir() {
                return Err(Out::Err(ENOTDIR));
            }
            if !who.may(d, 1) {
                return Err(Out::Err(EACCES));
            }
            if p.len() > 255 {
                return Err(Out::Err(ENAMETOOLONG));
            }
            let up = d.parent;
            self.refresh(m, dir, Some(&p));
            let id = match &p[..] {
                b"." => Some(dir),
                b".." if dir == base && has(resolve::BENEATH) => {
                    return Err(Out::Err(if has(resolve::CACHED) { EAGAIN } else { EXDEV }));
                }
                b".." if dir == base && has(resolve::IN_ROOT) => Some(dir),
                b".." => Some(up),
                p => m.sys.world.files.child(dir, p),
            };
            at = At { dir, name: p, id, open: None, slash: slash && end };
            let Some(id) = id else {
                return if end { Ok(at) } else { Err(Out::Err(ENOENT)) };
            };
            if has(resolve::NO_XDEV) && self.disk(m, dir) != self.disk(m, id) {
                return Err(Out::Err(EXDEV));
            }
            if let Some(Node { kind: Kind::Link(to), .. }) = m.sys.world.files.get(id) {
                if !end || last || slash {
                    links += 1;
                    if links > 40 || has(resolve::NO_SYMLINKS) {
                        return Err(Out::Err(ELOOP));
                    }
                    let to = to.clone();
                    if let Some(g) = self.magic(id) {
                        if has(resolve::NO_MAGICLINKS) {
                            return Err(Out::Err(ELOOP));
                        }
                        if kept {
                            return Err(Out::Err(EXDEV));
                        }
                        match self.follow(m, g)? {
                            Ok(id) => {
                                (at.id, dir) = (Some(id), id);
                                continue;
                            }
                            Err(open) if end && !slash => {
                                (at.id, at.open) = (None, Some(open));
                                return Ok(at);
                            }
                            Err(_) => return Err(Out::Err(ENOTDIR)),
                        }
                    }
                    if to.is_empty() {
                        return Err(Out::Err(ENOENT));
                    }
                    if to[0] == b'/' {
                        if has(resolve::BENEATH) || has(resolve::NO_XDEV) && path[0] != b'/' {
                            return Err(Out::Err(EXDEV));
                        }
                        dir = top
                    }
                    slash |= end && to.ends_with(b"/");
                    todo.extend(parts(&to).rev());
                    at.id = Some(dir);
                    continue;
                }
            }
            dir = id;
        }
        if slash && at.id.and_then(|i| m.sys.world.files.get(i)).is_some_and(|n| !n.is_dir()) {
            return Err(Out::Err(ENOTDIR));
        }
        Ok(at)
    }

    fn follow(&mut self, m: &mut Machine, g: Magic) -> Result<Result<Id, u32>, Out> {
        let gone = Out::Err(ENOENT);
        Ok(match g {
            Magic::Fd(pid, fd) => {
                let f = self.procs.get(&pid).and_then(|p| p.fds.get(&fd)).ok_or(gone)?;
                match self.opens.get(f.open).map(|o| &o.src) {
                    Some(Src::Node(id)) => Ok(*id),
                    _ => Err(f.open),
                }
            }
            Magic::Exe(pid) => Ok(self
                .procs
                .get(&pid)
                .map(|p| p.exe_id)
                .filter(|id| m.sys.world.files.get(*id).is_some())
                .ok_or(gone)?),
            Magic::Cwd(pid) => Ok(self.procs.get(&pid).ok_or(gone)?.cwd),
            Magic::Root => Ok(ROOT),
            Magic::Other(i) => Ok(self.space_file(m, i)),
        })
    }

    pub(super) fn walk_at(&mut self, m: &mut Machine, dir: u64, path: u64, last: bool) -> Result<At, Out> {
        let p = Self::path(m, path)?;
        if p.is_empty() {
            return Err(Out::Err(ENOENT));
        }
        let base = if p[0] == b'/' { ROOT } else { self.base(m, dir)? };
        self.walk(m, base, &p, last)
    }

    pub(super) fn target(&mut self, m: &mut Machine, dir: u64, path: u64, flags: u64) -> Result<Src, Out> {
        if flags & 0x1000 != 0 && (path == 0 || m.cpu.read_u8(path)? == 0) {
            if dir as i32 == -100 {
                return Ok(Src::Node(self.proc(m).cwd));
            }
            return Ok(self.open_of(m, dir)?.1.src);
        }
        let a = self.walk_at(m, dir, path, flags & 0x100 == 0)?;
        match a.open {
            Some(o) => Ok(self.opens.get(o).ok_or(Out::Err(ENOENT))?.src.clone()),
            None => Ok(Src::Node(a.there()?)),
        }
    }

    pub(super) fn node_of(&mut self, m: &Machine, fd: u64) -> Result<Id, Out> {
        let (_, o) = self.open_of(m, fd)?;
        match o.src {
            _ if o.flags & O_PATH != 0 => Err(Out::Err(EBADF)),
            Src::Node(id) | Src::Tty { node: id, .. } => Ok(id),
            _ => Err(Out::Err(EPERM)),
        }
    }

    pub(super) fn open_name(&self, m: &Machine, open: u32) -> String {
        let Some(o) = self.opens.get(open) else { return String::new() };
        match o.src {
            Src::Node(id) if self.space_nr(id).is_some() => super::procfs::space_text(self.space_nr(id).unwrap_or(0)),
            Src::Node(id) => match m.sys.world.files.get(id) {
                Some(n) if n.links == 0 => format!("{} (deleted)", o.path),
                Some(_) if self.queues.contains_key(&id) => o.path.to_string(),
                Some(_) => m.sys.world.files.path_of(id),
                None => o.path.to_string(),
            },
            _ => o.path.to_string(),
        }
    }

    pub(super) fn disk(&self, m: &Machine, id: Id) -> Disk {
        let f = &m.sys.world.files;
        let mut at = id;
        for _ in 0..64 {
            let Some(n) = f.get(at) else { break };
            if at == ROOT {
                return Disk::Root;
            }
            if n.parent == 0 {
                return Disk::Shm;
            }
            if n.is_dir() {
                match &n.name[..] {
                    b"proc" if n.parent == ROOT => return Disk::Proc,
                    b"sys" if n.parent == ROOT => return Disk::Sys,
                    b"run" if n.parent == ROOT => return Disk::Run,
                    b"dev" if n.parent == ROOT => return Disk::Dev,
                    b"shm" | b"pts" | b"mqueue"
                        if f.get(n.parent).is_some_and(|p| *p.name == *b"dev" && p.parent == ROOT) =>
                    {
                        return match n.name[0] {
                            b's' => Disk::Shm,
                            b'p' => Disk::Pts,
                            _ => Disk::Queues,
                        }
                    }
                    _ => {}
                }
            }
            at = n.parent
        }
        Disk::Root
    }

    pub(super) fn is_mount(&self, m: &Machine, id: Id) -> bool {
        id == ROOT
            || m.sys.world.files.get(id).is_some_and(|n| n.is_dir() && self.disk(m, id) != self.disk(m, n.parent))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Disk {
    Root,
    Proc,
    Sys,
    Dev,
    Run,
    Shm,
    Pts,
    Queues,
}

impl Disk {
    pub fn dev(self) -> u64 {
        match self {
            Disk::Root => 0x803,
            Disk::Proc => 0x17,
            Disk::Sys => 0x16,
            Disk::Dev => 5,
            Disk::Run => 0x18,
            Disk::Shm => 0x1a,
            Disk::Pts => 0x19,
            Disk::Queues => 0x14,
        }
    }

    pub fn magic(self) -> u64 {
        match self {
            Disk::Root => 0xef53,
            Disk::Proc => 0x9fa0,
            Disk::Sys => 0x6265_6572,
            Disk::Pts => 0x1cd1,
            Disk::Queues => 0x1980_0202,
            _ => 0x0102_1994,
        }
    }
}

pub fn is_made(n: &Node) -> bool {
    matches!(n.kind, Kind::Special(d) if d & special::MADE != 0)
}
