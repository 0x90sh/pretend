//! Calls on the file tree: open, stat, directories, links, permissions, attributes, inotify.

use super::abi::Of;
use super::err::*;
use super::io::*;
use super::order::{Order, Words};
use super::path::{is_made, resolve, At, Disk, CAP_CHOWN};
use super::{no, ok, on, ret, unknown, Call, Linux, Out, Src, R};
use crate::event::What;
use crate::machine::Machine;
use crate::vfs::{Id, Kind, Node, ROOT};
use crate::world::{Pipe, SEC};
use pretend_core::arch::Arch;
use pretend_keep::Keep;
use std::sync::Arc;

pub mod special {
    pub const NULL: u64 = 0x103;
    pub const ZERO: u64 = 0x105;
    pub const FULL: u64 = 0x107;
    pub const RANDOM: u64 = 0x108;
    pub const URANDOM: u64 = 0x109;
    pub const TTY: u64 = 0x500;
    pub const MADE: u64 = 1 << 63;
    pub const FIFO: u64 = 1 << 62;
    pub const SOCKET: u64 = 1 << 61;
}

pub const IN_ACCESS: u32 = 1;
pub const IN_MODIFY: u32 = 2;
pub const IN_ATTRIB: u32 = 4;
pub const IN_CLOSE_WRITE: u32 = 8;
pub const IN_CLOSE_NOWRITE: u32 = 0x10;
pub const IN_OPEN: u32 = 0x20;
const IN_MOVED_FROM: u32 = 0x40;
const IN_MOVED_TO: u32 = 0x80;
pub const IN_CREATE: u32 = 0x100;
const IN_DELETE: u32 = 0x200;
const IN_DELETE_SELF: u32 = 0x400;
const IN_MOVE_SELF: u32 = 0x800;
const IN_IGNORED: u32 = 0x8000;
const IN_ISDIR: u32 = 0x4000_0000;

#[derive(Clone, Default, Keep)]
pub struct Notify {
    pub watches: Vec<(u32, Id, u32)>,
    pub next: u32,
    pub events: Vec<Arc<[u8]>>,
}

pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub links: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub times: [u64; 4],
}

impl Linux {
    pub(super) fn open(&mut self, m: &mut Machine, c: &Call, dir: u64, path: u64, flags: u32, mode: u32) -> R {
        self.open_within(m, c, dir, path, flags, mode, 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn open_within(&mut self, m: &mut Machine, c: &Call, dir: u64, path: u64, flags: u32, mode: u32, limits: u64) -> R {
        let p = Self::path(m, path)?;
        if p.is_empty() {
            return no(ENOENT);
        }
        let base = if p[0] == b'/' && limits & resolve::IN_ROOT == 0 { ROOT } else { self.base(m, dir)? };
        self.open_path(m, c, base, &p, flags, mode, limits)
    }

    pub(super) fn openat2(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        let [dir, path, how, size, ..] = c.a;
        if size < 24 {
            return no(EINVAL);
        }
        if size > 4096 {
            return no(E2BIG);
        }
        let b = m.cpu.read_vec(how, size as usize)?;
        let n = |i: usize| o.u64(&b[i * 8..][..8]);
        if b[24..].iter().any(|b| *b != 0) {
            return no(E2BIG);
        }
        let (flags, mode, limits) = (n(0), n(1), n(2));
        let flags = flags >> 32 << 32 | c.abi(m).open_in(flags as u32 as u64);
        if flags >> 32 != 0
            || flags & !0x7f_ffc3 != 0
            || mode & !0o7777 != 0
            || limits & !0x3f != 0
            || mode != 0 && flags & 0x410040 == 0
        {
            return no(EINVAL);
        }
        if limits & resolve::BENEATH != 0 && limits & resolve::IN_ROOT != 0 {
            return no(EINVAL);
        }
        if limits & resolve::CACHED != 0 && flags & 0x400240 != 0 {
            return no(EAGAIN);
        }
        self.open_within(m, c, dir, path, flags as u32, mode as u32, limits)
    }

    #[allow(clippy::too_many_arguments)]
    fn open_path(
        &mut self,
        m: &mut Machine,
        c: &Call,
        base: Id,
        p: &[u8],
        mut flags: u32,
        mode: u32,
        limits: u64,
    ) -> R {
        if flags & O_PATH != 0 {
            flags &= O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        }
        let tmp = flags & 0x410000 == 0x410000;
        let make = flags & O_CREAT != 0 && !tmp;
        let excl = make && flags & O_EXCL != 0;
        if tmp && flags & 3 == 0 || make && flags & O_DIRECTORY != 0 {
            return no(EINVAL);
        }
        let at = self.walk_within(m, base, p, flags & O_NOFOLLOW == 0 && !excl, limits)?;
        if let Some(open) = at.open {
            return self.open_again(m, open, flags);
        }
        if excl && at.id.is_some() {
            return no(EEXIST);
        }
        if make && at.slash {
            return no(EISDIR);
        }
        let write = flags & 3 != 0;
        let who = self.who(m);
        let (id, made) = match at.id {
            Some(id) if tmp => {
                let d = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
                if !d.is_dir() {
                    return no(ENOTDIR);
                }
                if !who.may(d, 3) {
                    return no(EACCES);
                }
                let mut n = self.new_node(m, Kind::File(Default::default()), mode);
                (n.parent, n.name) = (id, b"#tmp".as_slice().into());
                (m.sys.world.files.loose(n), true)
            }
            Some(id) => (id, false),
            None if !make => return no(ENOENT),
            None => (self.make(m, &at, Kind::File(Default::default()), mode)?, true),
        };
        let n = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
        if flags & O_PATH == 0 && !made {
            match &n.kind {
                Kind::Dir(_) if write || make => return no(EISDIR),
                Kind::Dir(_) => {}
                Kind::Link(_) => return no(ELOOP),
                _ if flags & O_DIRECTORY != 0 => return no(ENOTDIR),
                _ if write && self.space_nr(id).is_some() => return no(EPERM),
                _ => {}
            }
            let want = [4, 2, 6, 6][flags as usize & 3] | if flags & O_TRUNC != 0 { 2 } else { 0 };
            if !who.may(n, want) {
                return no(EACCES);
            }
            if flags & 0x40000 != 0 && !who.owns(n) {
                return no(EPERM);
            }
            if write && self.procs.values().any(|p| p.exe_id == id && p.gone.is_none()) {
                return no(ETXTBSY);
            }
        } else if flags & O_DIRECTORY != 0 && !tmp && !n.is_dir() {
            return no(ENOTDIR);
        }
        let name = m.sys.world.files.path_of(id);
        let keep = flags & !(O_CREAT | O_EXCL | O_TRUNC | O_CLOEXEC | 0x100 | if tmp { 0x410000 } else { 0 });
        let mut src = Src::Node(id);
        let mut writers = 0;
        if let (Kind::Special(d), 0) = (&n.kind, flags & O_PATH) {
            match *d {
                special::TTY => src = self.open_own_tty(m, id)?,
                super::pty::PTMX => src = self.open_ptmx(m, id)?,
                d if super::pty::Pty::of(d).is_some() => {
                    src = self.open_slave(m, super::pty::Pty::of(d).unwrap_or(0), id, flags & 0x100 == 0)?
                }
                d if d & special::SOCKET != 0 => return no(ENXIO),
                d if d & (special::MADE | special::FIFO) == special::FIFO => {
                    match self.open_fifo(m, c, id, d as u32, flags)? {
                        Ok((s, n)) => (src, writers) = (s, n),
                        Err(w) => return Ok(w),
                    }
                }
                d if d & special::MADE != 0 => {
                    if let Some(s) = self.made_open(m, d, write)? {
                        src = s
                    }
                }
                _ => {}
            }
        }
        if flags & O_TRUNC != 0 && !made && matches!(m.sys.world.files.get(id).unwrap().kind, Kind::File(_)) {
            if self.seals.get(&id).is_some_and(|s| s & 2 != 0) {
                return no(EPERM);
            }
            let had = m.sys.world.files.get(id).is_some_and(|n| n.len() > 0);
            m.file_resize(id, 0)?;
            m.sys.world.files.note(name.clone(), "wrote");
            if had {
                m.event(What::File { what: "emptied".into(), path: name.clone().into() })
            }
        }
        let fd = self.fd_for(m, src, keep, flags & O_CLOEXEC != 0, &name)?;
        if writers > 0 {
            let open = self.fd(m, fd as u64)?.open;
            self.opens.get_mut(open).unwrap().pos = writers
        }
        if flags & O_PATH == 0 {
            self.tell(m, id, IN_OPEN)
        }
        ret(fd as u64)
    }

    fn open_again(&mut self, m: &mut Machine, open: u32, flags: u32) -> R {
        let o = self.opens.get(open).ok_or(Out::Err(ENOENT))?.clone();
        let how = flags & 3;
        let src = match o.src {
            _ if flags & O_PATH != 0 => o.src,
            Src::PipeR(p) | Src::PipeW(p) | Src::PipeRW(p) => {
                let q = m.sys.world.pipes.get_mut(p).ok_or(Out::Err(ENXIO))?;
                q.readers += (how != O_WRONLY) as u32;
                q.writers += (how != 0) as u32;
                q.came[0] += (how != O_WRONLY) as u64;
                q.came[1] += (how != 0) as u64;
                [Src::PipeR(p), Src::PipeW(p), Src::PipeRW(p), Src::PipeRW(p)][how as usize].clone()
            }
            Src::Tty { node, master: true, .. } => self.open_ptmx(m, node)?,
            Src::Tty { pty, node, .. } => self.open_slave(m, pty, node, flags & 0x100 == 0)?,
            Src::Stdin if how == 0 => Src::Stdin,
            Src::Out(k) if how != 0 => Src::Out(k),
            Src::Stdin | Src::Out(_) => {
                return unknown("reopening a standard stream in the opposite direction is not supported")
            }
            _ => return no(ENXIO),
        };
        ret(self.fd_for(m, src, flags & (3 | O_NONBLOCK | O_APPEND | O_PATH), flags & O_CLOEXEC != 0, &o.path)? as u64)
    }

    /// Opens a named pipe, where each side waits for the other. Also returns how many writers there
    /// were before, because end of file only shows once one has left since.
    fn open_fifo(
        &mut self,
        m: &mut Machine,
        c: &Call,
        id: Id,
        pipe: u32,
        flags: u32,
    ) -> Result<Result<(Src, u64), Out>, Out> {
        let how = flags & 3;
        if c.waited().first() == Some(&on::PARTNER) {
            let p = c.waited()[1] as u32;
            return Ok(Ok(if how == 0 { (Src::PipeR(p), c.waited()[3]) } else { (Src::PipeW(p), 0) }));
        }
        let p = match m.sys.world.pipes.get(pipe) {
            Some(_) => pipe,
            None if how == O_WRONLY && flags & O_NONBLOCK != 0 => return Err(Out::Err(ENXIO)),
            None => {
                let p = m.sys.world.add_pipe(Pipe::new());
                m.sys.world.files.get_mut(id).unwrap().kind = Kind::Special(special::FIFO | p as u64);
                p
            }
        };
        let q = m.sys.world.pipes.get_mut(p).unwrap();
        if how == O_WRONLY && flags & O_NONBLOCK != 0 && q.readers == 0 {
            return Err(Out::Err(ENXIO));
        }
        q.readers += (how != O_WRONLY) as u32;
        q.writers += (how != 0) as u32;
        q.came[0] += (how != O_WRONLY) as u64;
        q.came[1] += (how != 0) as u64;
        let alone = how == 0 && q.writers == 0 || how == O_WRONLY && q.readers == 0;
        let seen = if alone { q.came[(how == 0) as usize] } else { 0 };
        m.yield_now();
        if alone && flags & O_NONBLOCK == 0 {
            let (who, text) = if how == 0 { (2, "a writer") } else { (1, "a reader") };
            return Ok(Err(c.wait(
                None,
                format!("{text} for the named pipe {}", m.sys.world.files.path_of(id)),
                &[on::PARTNER, p as u64, who, seen],
            )?));
        }
        Ok(Ok((
            [Src::PipeR(p), Src::PipeW(p), Src::PipeRW(p), Src::PipeRW(p)][how as usize].clone(),
            if how == 0 { seen } else { 0 },
        )))
    }

    fn new_node(&mut self, m: &Machine, kind: Kind, mode: u32) -> Node {
        let p = self.proc(m);
        let mut n = Node::new(kind, mode & 0o7777 & !p.umask);
        (n.uid, n.gid) = (p.uid[3], p.gid[3]);
        n.times = [m.unix(); 4];
        n
    }

    pub(super) fn make(&mut self, m: &mut Machine, at: &At, kind: Kind, mode: u32) -> Result<Id, Out> {
        let who = self.who(m);
        let d = m.sys.world.files.get(at.dir).ok_or(Out::Err(ENOENT))?;
        if d.links == 0 || matches!(self.disk(m, at.dir), Disk::Proc) {
            return Err(Out::Err(ENOENT));
        }
        if !who.may(d, 3) || self.disk(m, at.dir) == Disk::Sys {
            return Err(Out::Err(EACCES));
        }
        let sticky_group = (d.mode & 0o2000 != 0).then_some(d.gid);
        let mut n = self.new_node(m, kind, mode);
        let is_dir = n.is_dir();
        if let Some(g) = sticky_group {
            n.gid = g;
            n.mode |= if is_dir { 0o2000 } else { 0 }
        }
        m.may_name()?;
        let id = m.sys.world.files.add(at.dir, &at.name, n)?;
        self.touch(m, at.dir);
        self.happened_to(m, id, "created");
        self.tell_name(m, at.dir, &at.name, IN_CREATE | if is_dir { IN_ISDIR } else { 0 }, 0);
        Ok(id)
    }

    fn touch(&mut self, m: &mut Machine, id: Id) {
        let now = m.unix();
        if let Some(n) = m.sys.world.files.get_mut(id) {
            (n.times[1], n.times[2]) = (now, now)
        }
    }

    fn happened_to(&mut self, m: &mut Machine, id: Id, what: &'static str) {
        let p = m.sys.world.files.path_of(id);
        m.sys.world.files.note(p.clone(), what);
        m.event(What::File { what: what.into(), path: p.into() })
    }

    pub(super) fn info(&mut self, m: &mut Machine, src: &Src) -> Stat {
        let start = m.sys.world.clock.start;
        let mut i = Stat {
            dev: 13,
            ino: 0,
            links: 1,
            mode: 0o10600,
            uid: 1000,
            gid: 1000,
            rdev: 0,
            size: 0,
            times: [start; 4],
        };
        match src {
            Src::Tty { node, .. } => return self.info(m, &Src::Node(*node)),
            Src::Node(id) if self.space_nr(*id).is_some() => {
                let nr = self.space_nr(*id).unwrap_or(0);
                (i.dev, i.ino, i.mode, i.uid, i.gid) = (4, super::procfs::space_ino(nr), 0o100444, 0, 0)
            }
            Src::Node(id) => {
                let disk = self.disk(m, *id);
                let Some(n) = m.sys.world.files.get(*id) else { return i };
                (i.dev, i.ino, i.links, i.uid, i.gid, i.size) =
                    (disk.dev(), *id + 131_072, n.links, n.uid, n.gid, n.len());
                let kind = match n.kind {
                    Kind::File(_) => 0o100000,
                    Kind::Dir(_) => 0o40000,
                    Kind::Link(_) => 0o120000,
                    Kind::Special(d) if d & special::MADE != 0 => 0o100000,
                    Kind::Special(d) if d & special::FIFO != 0 => 0o10000,
                    Kind::Special(d) if d & special::SOCKET != 0 => 0o140000,
                    Kind::Special(d) => {
                        i.rdev = d;
                        0o20000
                    }
                };
                match disk {
                    Disk::Proc => {
                        i.size = if matches!(n.kind, Kind::Link(_)) && self.magic(*id).is_some() { 64 } else { 0 }
                    }
                    Disk::Sys if !n.is_dir() => i.size = 4096,
                    Disk::Sys => i.size = 0,
                    Disk::Queues if !n.is_dir() => i.size = 80,
                    _ => {}
                }
                i.mode = kind | n.mode;
                i.times = n.times.map(|t| if t == 0 { start - m.sys.world.clock.up } else { t });
            }
            Src::Stdin => i.ino = 37_990,
            Src::Out(k) => i.ino = 37_990 + *k as u64,
            Src::PipeR(p) | Src::PipeW(p) | Src::PipeRW(p) => i.ino = pipe_ino(*p),
            Src::Sock(s) => (i.dev, i.ino, i.mode) = (8, sock_ino(*s), 0o140777),
            _ => (i.dev, i.ino, i.mode, i.uid, i.gid) = (14, 1057, 0o600, 0, 0),
        }
        i
    }

    pub(super) fn stat(&mut self, m: &mut Machine, c: &Call, dir: u64, path: u64, out: u64, flags: u64) -> R {
        if flags & !0x1900 != 0 {
            return no(EINVAL);
        }
        let s = self.target(m, dir, path, flags)?;
        self.stat_out(m, c, &s, out)
    }

    pub(super) fn fstat(&mut self, m: &mut Machine, c: &Call, fd: u64, out: u64) -> R {
        let (_, o) = self.open_of(m, fd)?;
        self.stat_out(m, c, &o.src, out)
    }

    fn stat_out(&mut self, m: &mut Machine, c: &Call, src: &Src, out: u64) -> R {
        let o = Order::here(m);
        let s = self.info(m, src);
        let mut b: Vec<u8> = Vec::with_capacity(144);
        let blocks = s.size.div_ceil(4096) * 8;
        let old = c.name.starts_with("old");
        if old {
            if s.size > i32::MAX as u64 {
                return no(EOVERFLOW);
            }
        }
        if old && !c.name.starts_with("oldnew") {
            let short = |v: u32| o.of(v.min(0xffff) as u16);
            b.extend(short(s.dev as u32));
            b.extend(o.of(s.ino as u16));
            for v in [s.mode, s.links, s.uid, s.gid, s.rdev as u32, 0] {
                b.extend(short(v))
            }
            b.extend(o.of(s.size as u32));
            s.times[..3].iter().for_each(|t| b.extend(o.of((t / SEC) as u32)));
        } else {
            let abi = c.abi(m);
            let (fields, size) = if old { abi.old_stat } else { abi.stat };
            b.resize(size, 0);
            for (of, at, n) in fields {
                let mut put = |i: usize, v: u64| {
                    b[at + i * n..][..*n].copy_from_slice(&o.cut(if *n == 2 { v.min(0xffff) } else { v }, *n))
                };
                match of {
                    Of::Dev => put(0, s.dev),
                    Of::Ino => put(0, s.ino),
                    Of::Mode => put(0, s.mode as u64),
                    Of::Links => put(0, s.links as u64),
                    Of::Uid => put(0, s.uid as u64),
                    Of::Gid => put(0, s.gid as u64),
                    Of::Rdev => put(0, s.rdev),
                    Of::Size => put(0, s.size),
                    Of::Block => put(0, 4096),
                    Of::Blocks => put(0, blocks),
                    Of::Times => s.times[..3].iter().enumerate().for_each(|(i, t)| {
                        put(2 * i, t / SEC);
                        put(2 * i + 1, t % SEC)
                    }),
                }
            }
        }
        m.cpu.write(out, &b)?;
        ok()
    }

    pub(super) fn statx(&mut self, m: &mut Machine, c: &Call) -> R {
        let o = Order::here(m);
        let [dir, path, flags, mask, out, _] = c.a;
        if flags & !0x7900 != 0 || mask & 1 << 31 != 0 || flags & 0x6000 == 0x6000 {
            return no(EINVAL);
        }
        let src = self.target(m, dir, path, flags)?;
        let s = self.info(m, &src);
        let disk = matches!(src, Src::Node(_)) && s.dev == Disk::Root.dev();
        let mut b = Vec::with_capacity(256);
        let u32s = |v: &[u32], b: &mut Vec<u8>| v.iter().for_each(|v| b.extend(o.of(v)));
        // `STATX_BASIC_STATS`, `STATX_MNT_ID`, `STATX_BTIME`
        u32s(&[0x7ff | 0x1000 | if disk { 0x800 } else { 0 }, 4096], &mut b);
        b.extend(o.of(0u64));
        u32s(&[s.links, s.uid, s.gid], &mut b);
        b.extend(o.of(s.mode as u16));
        b.extend([0; 2]);
        for v in [s.ino, s.size, s.size.div_ceil(4096) * 8, if disk { 0x20_3874 } else { 0x20_2000 }] {
            b.extend(o.of(v))
        }
        for t in [s.times[0], if disk { s.times[3] } else { 0 }, s.times[2], s.times[1]] {
            b.extend(o.of(t / SEC));
            u32s(&[(t % SEC) as u32, 0], &mut b);
        }
        let minor = |d: u64| [(d >> 8 & 0xfff) as u32, (d & 0xff | d >> 12 & 0xfff00) as u32];
        u32s(&minor(s.rdev), &mut b);
        u32s(&minor(s.dev), &mut b);
        b.extend(o.of(29u64));
        b.resize(256, 0);
        m.cpu.write(out, &b)?;
        ok()
    }

    pub(super) fn statfs(&mut self, m: &mut Machine, c: &Call, buf: u64, word: u64) -> R {
        let id = self.walk_at(m, super::calls::CWD, c.a[0], true)?;
        let id = id.there()?;
        self.statfs_out(m, c, id, buf, word)
    }

    pub(super) fn fstatfs(&mut self, m: &mut Machine, c: &Call, buf: u64, word: u64) -> R {
        let id = match self.open_of(m, c.a[0])?.1.src {
            Src::Node(id) => id,
            _ => ROOT,
        };
        self.statfs_out(m, c, id, buf, word)
    }

    fn statfs_out(&mut self, m: &mut Machine, c: &Call, id: Id, buf: u64, word: u64) -> R {
        let o = Order::here(m);
        let d = self.disk(m, id);
        let (blocks, free, files, ffree, flags) = match d {
            Disk::Root => (123_329_016u64, 81_204_513u64, 31_383_552u64, 30_120_311u64, 0x1020u64),
            Disk::Proc | Disk::Sys | Disk::Pts | Disk::Queues => {
                (0, 0, 0, 0, if d == Disk::Pts { 0x102a } else { 0x102e })
            }
            _ => (2_010_452, 2_010_390, 2_010_452, 2_010_300, 0x1026),
        };
        let avail = if d == Disk::Root { free - 6_283_264 } else { free };
        let id = [0x4d1c_22a1u32, 0x9be0_51c7];
        let mut b: Vec<u8> = vec![];
        let mut w = |v: u64, n: usize| b.extend(o.cut(v, n));
        let arch = c.abi(m).arch;
        let (mips, s390) = (arch == Arch::Mips, arch == Arch::S390x);
        let s = if word == 8 && !s390 { 8 } else { 4 };
        w(d.magic(), s);
        w(4096, s);
        if mips {
            w(4096, s);
            w(0, if word == 0 { 4 } else { 0 })
        }
        for v in if mips { [blocks, free, files, ffree, avail] } else { [blocks, free, avail, files, ffree] } {
            w(v, if word == 0 || s390 { 8 } else { s })
        }
        w(id[0] as u64, 4);
        w(id[1] as u64, 4);
        w(255, s);
        if !mips {
            w(4096, s)
        }
        w(flags, s);
        let spare = if mips || s390 { 5 } else { 4 };
        b.resize(b.len() + spare * s, 0);
        if word == 0 {
            let whole = b.len().next_multiple_of(8);
            if c.a[1] != whole as u64 && (mips || c.a[1] != b.len() as u64) {
                return no(EINVAL);
            }
            b.resize(c.a[1] as usize, 0)
        }
        m.cpu.write(buf, &b)?;
        ok()
    }

    pub(super) fn access(&mut self, m: &mut Machine, dir: u64, path: u64, mode: u64, flags: u64) -> R {
        if mode & !7 != 0 || flags & !0x1300 != 0 {
            return no(EINVAL);
        }
        let mut who = self.who(m);
        if flags & 0x200 == 0 {
            let p = self.proc(m);
            (who.uid, who.gid) = (p.uid[0], p.gid[0]);
            who.caps = if p.uid[0] == 0 { p.caps[1] } else { 0 };
        }
        match self.target(m, dir, path, flags)? {
            Src::Node(id) => {
                let n = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
                if mode == 0 || who.may(n, mode as u32) {
                    return ok();
                }
                let fixed = mode & 2 != 0 && n.is_dir() && who.uid == n.uid && matches!(self.disk(m, id), Disk::Proc);
                no(if fixed { EPERM } else { EACCES })
            }
            _ => ok(),
        }
    }

    pub(super) fn readlink(&mut self, m: &mut Machine, dir: u64, path: u64, buf: u64, n: u64) -> R {
        if n as i32 <= 0 {
            return no(EINVAL);
        }
        let empty = m.cpu.read_u8(path)? == 0;
        let id = if empty {
            match self.open_of(m, dir)?.1.src {
                Src::Node(id) => id,
                _ => return no(ENOENT),
            }
        } else {
            self.walk_at(m, dir, path, false)?.there()?
        };
        let to = match self.magic(id) {
            Some(g) => self.magic_text(m, g).ok_or(Out::Err(ENOENT))?,
            None => match m.sys.world.files.get(id).map(|n| &n.kind) {
                Some(Kind::Link(to)) => to.to_vec(),
                _ => return no(if empty { ENOENT } else { EINVAL }),
            },
        };
        let k = to.len().min(n as u32 as usize);
        m.cpu.write(buf, &to[..k])?;
        ret(k as u64)
    }

    pub(super) fn getcwd(&mut self, m: &mut Machine, buf: u64, n: u64) -> R {
        let cwd = self.proc(m).cwd;
        if m.sys.world.files.get(cwd).is_none_or(|d| d.links == 0) {
            return no(ENOENT);
        }
        let mut p = m.sys.world.files.path_of(cwd).into_bytes();
        p.push(0);
        if p.len() as u64 > n {
            return no(ERANGE);
        }
        m.cpu.write(buf, &p)?;
        ret(p.len() as u64)
    }

    pub(super) fn chdir(&mut self, m: &mut Machine, path: u64) -> R {
        let id = self.walk_at(m, super::calls::CWD, path, true)?.there()?;
        self.go_to(m, id)
    }

    pub(super) fn fchdir(&mut self, m: &mut Machine, fd: u64) -> R {
        let id = self.fd(m, fd).and_then(|_| self.base(m, fd))?;
        self.go_to(m, id)
    }

    fn go_to(&mut self, m: &mut Machine, id: Id) -> R {
        let who = self.who(m);
        let n = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
        if !n.is_dir() {
            return no(ENOTDIR);
        }
        if !who.may(n, 1) {
            return no(EACCES);
        }
        self.set_cwd(m, id);
        ok()
    }

    fn set_cwd(&mut self, m: &mut Machine, id: Id) {
        let old = std::mem::replace(&mut self.proc(m).cwd, id);
        m.sys.world.files.get_mut(id).unwrap().opens += 1;
        self.leave_dir(m, old)
    }

    pub(super) fn leave_dir(&mut self, m: &mut Machine, id: Id) {
        if let Some(n) = m.sys.world.files.get_mut(id) {
            n.opens = n.opens.saturating_sub(1)
        }
        self.forget(m, id)
    }

    fn dir_list(&mut self, m: &mut Machine, open: u32, id: Id, fresh: bool) -> Arc<Vec<u8>> {
        let o = Order::here(m);
        if let Some(t) = self.opens.get(open).and_then(|o| o.text.clone()).filter(|_| !fresh) {
            return t;
        }
        self.refresh(m, id, None);
        let f = &m.sys.world.files;
        let parent = f.get(id).map_or(ROOT, |n| n.parent);
        let mut v = vec![];
        let own = [(b".".as_slice().into(), id), (b"..".as_slice().into(), parent)];
        for (name, id) in own.into_iter().chain(f.list(id).into_iter().map(|e| (e.name, e.id))) {
            let kind = match f.get(id).map(|n| &n.kind) {
                Some(Kind::Dir(_)) => 4,
                Some(Kind::Link(_)) => 10,
                Some(Kind::Special(d)) if d & special::MADE != 0 => 8,
                Some(Kind::Special(d)) if d & special::FIFO != 0 => 1,
                Some(Kind::Special(d)) if d & special::SOCKET != 0 => 12,
                Some(Kind::Special(_)) => 2,
                _ => 8u8,
            };
            v.extend(o.of(id));
            v.extend([kind, name.len() as u8]);
            v.extend(&name[..]);
        }
        let v = Arc::new(v);
        self.opens.get_mut(open).unwrap().text = Some(v.clone());
        v
    }

    pub(super) fn getdents(&mut self, m: &mut Machine, c: &Call) -> R {
        let order = Order::here(m);
        let [fd, buf, n, ..] = c.a;
        let new = c.name == "getdents64";
        let w = if new { 8 } else { c.word() as usize };
        let (open, o) = self.open_of(m, fd)?;
        if o.flags & O_PATH != 0 {
            return no(EBADF);
        }
        let Src::Node(id) = o.src else { return no(ENOTDIR) };
        match m.sys.world.files.get(id) {
            Some(n) if !n.is_dir() => return no(ENOTDIR),
            Some(n) if n.links == 0 && id != ROOT => return no(ENOENT),
            _ => {}
        }
        let list = self.dir_list(m, open, id, o.pos == 0);
        let mut pos = o.pos as usize;
        let mut out: Vec<u8> = vec![];
        while let Some(h) = list.get(pos..pos + 10) {
            let (node, kind, len) = (order.u64(h), h[8], h[9] as usize);
            let Some(name) = list.get(pos + 10..pos + 10 + len) else { break };
            let next = pos + 10 + len;
            if m.sys.world.files.get(node).is_none() && node != 0 {
                pos = next;
                continue;
            }
            let size = (2 * w + 2 + name.len() + 2).div_ceil(w) * w;
            if out.len() + size > n as u32 as usize {
                if out.is_empty() {
                    return no(EINVAL);
                }
                break;
            }
            let start = out.len();
            out.extend(order.cut(node + 131_072, w));
            out.extend(order.cut(next as u64, w));
            out.extend(order.of(size as u16));
            if new {
                out.push(kind)
            }
            out.extend(name);
            out.resize(start + size, 0);
            if !new {
                // the old `linux_dirent` keeps the type in its last byte
                *out.last_mut().unwrap() = kind
            }
            pos = next;
        }
        m.cpu.write(buf, &out)?;
        self.opens.get_mut(open).unwrap().pos = pos as u64;
        ret(out.len() as u64)
    }

    pub(super) fn readdir(&mut self, m: &mut Machine, c: &Call) -> R {
        let order = Order::here(m);
        let (open, o) = self.open_of(m, c.a[0])?;
        let Src::Node(id) = o.src else { return no(ENOTDIR) };
        if !m.sys.world.files.get(id).is_some_and(|n| n.is_dir()) {
            return no(ENOTDIR);
        }
        let list = self.dir_list(m, open, id, o.pos == 0);
        let Some(h) = list.get(o.pos as usize..o.pos as usize + 10) else { return ok() };
        let name = &list[o.pos as usize + 10..][..h[9] as usize];
        let next = o.pos + 10 + name.len() as u64;
        let mut b = order.of(order.u64(h) as u32 + 131_072).to_vec();
        b.extend(order.of(next as u32));
        b.extend(order.of(name.len() as u16));
        b.extend(name);
        b.push(0);
        m.cpu.write(c.a[1], &b)?;
        self.opens.get_mut(open).unwrap().pos = next;
        ret(1)
    }

    pub(super) fn mkdir(&mut self, m: &mut Machine, dir: u64, path: u64, mode: u32) -> R {
        let at = self.walk_at(m, dir, path, false)?;
        if at.id.is_some() || at.open.is_some() {
            return no(EEXIST);
        }
        self.make(m, &at, Node::dir(0).kind, mode & 0o1777)?;
        ok()
    }

    pub(super) fn mknod(&mut self, m: &mut Machine, dir: u64, path: u64, mode: u32, _dev: u64) -> R {
        let kind = match mode & 0o170000 {
            0 | 0o100000 => Kind::File(Default::default()),
            0o10000 => Kind::Special(special::FIFO),
            0o140000 => Kind::Special(special::SOCKET),
            0o20000 | 0o60000 => return no(EPERM),
            0o40000 => return no(EPERM),
            _ => return no(EINVAL),
        };
        let at = self.walk_at(m, dir, path, false)?;
        if at.id.is_some() {
            return no(EEXIST);
        }
        if at.slash {
            return no(ENOENT);
        }
        self.make(m, &at, kind, mode)?;
        ok()
    }

    pub(super) fn symlink(&mut self, m: &mut Machine, to: u64, dir: u64, path: u64) -> R {
        let to = Self::path(m, to)?;
        if to.is_empty() {
            return no(ENOENT);
        }
        let at = self.walk_at(m, dir, path, false)?;
        if at.id.is_some() {
            return no(EEXIST);
        }
        if at.slash {
            return no(ENOENT);
        }
        let id = self.make(m, &at, Kind::Link(to.into()), 0o777)?;
        m.sys.world.files.get_mut(id).unwrap().mode = 0o777;
        ok()
    }

    fn may_take(&mut self, m: &Machine, dir: Id, id: Id) -> Result<(), Out> {
        let who = self.who(m);
        let f = &m.sys.world.files;
        let d = f.get(dir).ok_or(Out::Err(ENOENT))?;
        let made = self.disk(m, dir);
        if matches!(made, Disk::Proc) && who.owns(d) {
            return Err(Out::Err(EPERM));
        }
        if !who.may(d, 3) || matches!(made, Disk::Sys | Disk::Proc) {
            return Err(Out::Err(EACCES));
        }
        if d.mode & 0o1000 != 0 && !who.owns(d) && !f.get(id).is_some_and(|n| who.owns(n)) {
            return Err(Out::Err(EPERM));
        }
        if self.is_mount(m, id) {
            return Err(Out::Err(EBUSY));
        }
        Ok(())
    }

    pub(super) fn unlink(&mut self, m: &mut Machine, dir: u64, path: u64, flags: u64) -> R {
        if flags & !0x200 != 0 {
            return no(EINVAL);
        }
        let at = self.walk_at(m, dir, path, false)?;
        let want_dir = flags != 0;
        if want_dir {
            match &at.name[..] {
                b"." if at.id != Some(ROOT) => return no(EINVAL),
                b".." => return no(ENOTEMPTY),
                b"." => return no(EBUSY),
                _ => {}
            }
        } else if matches!(&at.name[..], b"." | b"..") {
            return no(EISDIR);
        }
        self.remove(m, &at, want_dir)
    }

    pub(super) fn remove(&mut self, m: &mut Machine, at: &At, want_dir: bool) -> R {
        let id = at.there()?;
        self.may_take(m, at.dir, id)?;
        let p = m.sys.world.files.path_of(at.dir);
        let is_dir = m.sys.world.files.get(id).is_some_and(|n| n.is_dir());
        let watched = self.watched;
        if watched {
            m.sys.world.files.get_mut(id).ok_or(Out::Err(ENOENT))?.opens += 1
        }
        let r = m.sys.world.files.unlink(at.dir, &at.name, want_dir);
        if watched {
            m.sys.world.files.get_mut(id).unwrap().opens -= 1
        }
        r?;
        self.touch(m, at.dir);
        let name = format!("{}/{}", p.trim_end_matches('/'), String::from_utf8_lossy(&at.name));
        m.sys.world.files.note(name.clone(), "deleted");
        m.event(What::File { what: "deleted".into(), path: name.into() });
        let now = m.unix();
        let left = m.sys.world.files.get_mut(id).map(|n| {
            n.times[2] = now;
            n.links
        });
        if watched {
            if left == Some(0) {
                self.tell_self(m, id, IN_DELETE_SELF);
            } else {
                self.tell_self(m, id, IN_ATTRIB)
            }
            self.tell_name(m, at.dir, &at.name, IN_DELETE | if is_dir { IN_ISDIR } else { 0 }, 0);
        }
        self.forget(m, id);
        ok()
    }

    pub(super) fn rename(&mut self, m: &mut Machine, dir: u64, from: u64, dir2: u64, to: u64, flags: u64) -> R {
        if flags & !7 != 0 || flags & 2 != 0 && flags & 5 != 0 {
            return no(EINVAL);
        }
        if flags & 4 != 0 {
            return no(EPERM);
        }
        let a = self.walk_at(m, dir, from, false)?;
        let b = self.walk_at(m, dir2, to, false)?;
        if [&a.name, &b.name].iter().any(|n| matches!(&n[..], b"." | b"..")) {
            return no(EBUSY);
        }
        let id = a.there()?;
        if self.disk(m, a.dir) != self.disk(m, b.dir) {
            return no(EXDEV);
        }
        self.may_take(m, a.dir, id)?;
        let is_dir = m.sys.world.files.get(id).is_some_and(|n| n.is_dir());
        if (a.slash || b.slash) && !is_dir {
            return no(ENOTDIR);
        }
        match b.id {
            Some(_) if flags & 1 != 0 => return no(EEXIST),
            Some(old) => self.may_take(m, b.dir, old)?,
            None if flags & 2 != 0 => return no(ENOENT),
            None => {
                let who = self.who(m);
                if !m.sys.world.files.get(b.dir).is_some_and(|d| who.may(d, 3)) {
                    return no(EACCES);
                }
            }
        }
        if b.id == Some(id) {
            return ok();
        }
        let f = &mut m.sys.world.files;
        let (p, q) = (f.path_of(a.dir), f.path_of(b.dir));
        let old = |d: &str, n: &[u8]| format!("{}/{}", d.trim_end_matches('/'), String::from_utf8_lossy(n));
        let (p, q) = (old(&p, &a.name), old(&q, &b.name));
        if flags & 2 != 0 {
            let spare = b"\x01exchange".as_slice();
            f.rename(a.dir, &a.name, a.dir, spare)?;
            let r = f.rename(b.dir, &b.name, a.dir, &a.name).and_then(|_| f.rename(a.dir, spare, b.dir, &b.name));
            if let Err(e) = r {
                f.rename(a.dir, spare, a.dir, &a.name)?;
                return Err(e.into());
            }
        } else {
            f.rename(a.dir, &a.name, b.dir, &b.name)?;
        }
        if self.pfs_moved(m, id) {
            m.event(What::Note { text: "a system directory was moved".into(), sure: crate::event::Sure::Partial })
        }
        let now = m.unix();
        m.sys.world.files.get_mut(id).unwrap().times[2] = now;
        self.touch(m, a.dir);
        self.touch(m, b.dir);
        m.sys.world.files.moved(p.clone(), q.clone());
        m.event(What::File { what: "moved".into(), path: format!("{p} to {q}").into() });
        if self.watched {
            let more = if is_dir { IN_ISDIR } else { 0 };
            let cookie = self.turn_number() as u32;
            self.tell_name(m, a.dir, &a.name, IN_MOVED_FROM | more, cookie);
            self.tell_name(m, b.dir, &b.name, IN_MOVED_TO | more, cookie);
            self.tell_self(m, id, IN_MOVE_SELF);
        }
        if let Some(old) = b.id {
            self.forget(m, old)
        }
        ok()
    }

    pub(super) fn link(&mut self, m: &mut Machine, dir: u64, from: u64, dir2: u64, to: u64, flags: u64) -> R {
        if flags & !0x1400 != 0 {
            return no(EINVAL);
        }
        let id = if flags & 0x1000 != 0 && m.cpu.read_u8(from)? == 0 {
            // requires `CAP_DAC_READ_SEARCH`
            if self.who(m).caps >> 2 & 1 == 0 {
                return no(ENOENT);
            } else {
                self.node_of(m, dir)?
            }
        } else {
            self.walk_at(m, dir, from, flags & 0x400 != 0)?.there()?
        };
        let at = self.walk_at(m, dir2, to, false)?;
        if at.id.is_some() {
            return no(EEXIST);
        }
        if at.slash {
            return no(ENOENT);
        }
        if self.disk(m, id) != self.disk(m, at.dir) {
            return no(EXDEV);
        }
        let who = self.who(m);
        let f = &mut m.sys.world.files;
        let n = f.get(id).ok_or(Out::Err(ENOENT))?;
        if n.is_dir() {
            return no(EPERM);
        }
        // `fs.protected_hardlinks`
        if !who.owns(n) && (!matches!(n.kind, Kind::File(_)) || n.mode & 0o6000 != 0 || !who.may(n, 6)) {
            return no(EPERM);
        }
        if !f.get(at.dir).is_some_and(|d| who.may(d, 3)) {
            return no(EACCES);
        }
        let loose = n.links == 0;
        f.link(id, at.dir, &at.name)?;
        if loose {
            let n = f.get_mut(id).unwrap();
            (n.parent, n.name) = (at.dir, at.name[..].into())
        }
        let now = m.unix();
        m.sys.world.files.get_mut(id).unwrap().times[2] = now;
        self.touch(m, at.dir);
        let p = format!(
            "{}/{}",
            m.sys.world.files.path_of(at.dir).trim_end_matches('/'),
            String::from_utf8_lossy(&at.name)
        );
        m.sys.world.files.note(p.clone(), "created");
        m.event(What::File { what: "created".into(), path: p.into() });
        self.tell_self(m, id, IN_ATTRIB);
        self.tell_name(m, at.dir, &at.name, IN_CREATE, 0);
        ok()
    }

    pub(super) fn chmod(&mut self, m: &mut Machine, dir: u64, path: u64, mode: u32, flags: u64) -> R {
        if flags & !0x1100 != 0 {
            return no(EINVAL);
        }
        match self.target(m, dir, path, flags)? {
            Src::Node(id) if m.sys.world.files.get(id).is_some_and(|n| matches!(n.kind, Kind::Link(_))) => {
                no(EOPNOTSUPP)
            }
            Src::Node(id) => self.chmod_node(m, id, mode),
            _ => ok(),
        }
    }

    pub(super) fn chmod_node(&mut self, m: &mut Machine, id: Id, mode: u32) -> R {
        let who = self.who(m);
        let n = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
        if !who.owns(n) || is_made(n) {
            return no(EPERM);
        }
        let mut mode = mode & 0o7777;
        if !who.in_group(n.gid) && who.uid != 0 {
            mode &= !0o2000
        }
        let now = m.unix();
        let n = m.sys.world.files.get_mut(id).unwrap();
        n.mode = mode;
        n.times[2] = now;
        self.tell(m, id, IN_ATTRIB);
        ok()
    }

    pub(super) fn chown(&mut self, m: &mut Machine, dir: u64, path: u64, uid: u32, gid: u32, flags: u64) -> R {
        if flags & !0x1100 != 0 {
            return no(EINVAL);
        }
        match self.target(m, dir, path, flags)? {
            Src::Node(id) => self.chown_node(m, id, uid, gid),
            _ => ok(),
        }
    }

    pub(super) fn chown_node(&mut self, m: &mut Machine, id: Id, uid: u32, gid: u32) -> R {
        let who = self.who(m);
        let n = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
        let cap = who.cap(CAP_CHOWN);
        let own = n.uid == who.uid;
        let may =
            [uid == u32::MAX || own && uid == n.uid, gid == u32::MAX || own && (gid == n.gid || who.in_group(gid))];
        let uid = if uid == u32::MAX { n.uid } else { uid };
        let gid = if gid == u32::MAX { n.gid } else { gid };
        if !cap && may != [true; 2] {
            return no(EPERM);
        }
        let now = m.unix();
        let n = m.sys.world.files.get_mut(id).unwrap();
        (n.uid, n.gid) = (uid, gid);
        if matches!(n.kind, Kind::File(_)) {
            n.mode &= !0o4000 & if n.mode & 0o10 != 0 { !0o2000 } else { !0 }
        }
        n.times[2] = now;
        self.tell(m, id, IN_ATTRIB);
        ok()
    }

    pub(super) fn utimens(&mut self, m: &mut Machine, c: &Call) -> R {
        let [dir, path, times, flags, ..] = c.a;
        if flags & !0x1100 != 0 {
            return no(EINVAL);
        }
        let w = if c.name.ends_with("64") { 8 } else { c.word() };
        let mut t = [Some(m.unix()); 2];
        let mut now = [true; 2];
        if times != 0 {
            for i in 0..2 {
                let at = times + i as u64 * 2 * w;
                let (s, n) = (m.cpu.get_n(at, w as usize)?, m.cpu.get_n(at + w, w as usize)?);
                let s = if w == 4 { s as i32 as i64 } else { s as i64 };
                match n {
                    0x3fff_ffff => {}
                    0x3fff_fffe => (t[i], now[i]) = (None, false),
                    n if n < SEC => {
                        (t[i], now[i]) = (Some((s.max(0) as u64).saturating_mul(SEC).saturating_add(n)), false)
                    }
                    _ => return no(EINVAL),
                }
            }
        }
        let src = if path == 0 { self.open_of(m, dir)?.1.src } else { self.target(m, dir, path, flags)? };
        self.set_times(m, src, t, now)
    }

    pub(super) fn utimes(&mut self, m: &mut Machine, c: &Call) -> R {
        let (dir, path, times) =
            if c.name == "futimesat" { (c.a[0], c.a[1], c.a[2]) } else { (super::calls::CWD, c.a[0], c.a[1]) };
        let w = c.word();
        let mut t = [Some(m.unix()); 2];
        let mut now = [true; 2];
        if times != 0 {
            now = [false; 2];
            let part = |m: &mut Machine, i: u64| m.cpu.get_n(times + i * w, w as usize);
            for (i, t) in t.iter_mut().enumerate() {
                *t = Some(if c.name == "utime" {
                    part(m, i as u64)?.saturating_mul(SEC)
                } else {
                    let (s, u) = (part(m, 2 * i as u64)?, part(m, 2 * i as u64 + 1)?);
                    if u >= 1_000_000 {
                        return no(EINVAL);
                    }
                    s.saturating_mul(SEC).saturating_add(u * 1000)
                })
            }
        }
        let src = if path == 0 && c.name == "futimesat" {
            self.open_of(m, dir)?.1.src
        } else {
            self.target(m, dir, path, 0)?
        };
        self.set_times(m, src, t, now)
    }

    fn set_times(&mut self, m: &mut Machine, src: Src, t: [Option<u64>; 2], now: [bool; 2]) -> R {
        let Src::Node(id) = src else { return ok() };
        if t == [None; 2] {
            return ok();
        }
        let who = self.who(m);
        let n = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
        if !who.owns(n) {
            if now != [true; 2] {
                return no(EPERM);
            }
            if !who.may(n, 2) {
                return no(EACCES);
            }
        }
        let clock = m.unix();
        let n = m.sys.world.files.get_mut(id).unwrap();
        for i in 0..2 {
            if let Some(t) = t[i] {
                n.times[i] = t
            }
        }
        n.times[2] = clock;
        self.tell(m, id, IN_ATTRIB);
        ok()
    }

    pub(super) fn truncate(&mut self, m: &mut Machine, path: u64, len: u64) -> R {
        if (len as i64) < 0 {
            return no(EINVAL);
        }
        let id = self.walk_at(m, super::calls::CWD, path, true)?.there()?;
        let who = self.who(m);
        let n = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
        match n.kind {
            Kind::Dir(_) => return no(EISDIR),
            Kind::File(_) => {}
            _ => return no(EINVAL),
        }
        if !who.may(n, 2) {
            return no(EACCES);
        }
        self.resize(m, id, len)
    }

    pub(super) fn ftruncate(&mut self, m: &mut Machine, fd: u64, len: u64) -> R {
        let (_, o) = self.open_of(m, fd)?;
        let Src::Node(id) = o.src else { return no(EINVAL) };
        if (len as i64) < 0
            || o.flags & 3 == 0
            || !matches!(m.sys.world.files.get(id).map(|n| &n.kind), Some(Kind::File(_)))
        {
            return no(EINVAL);
        }
        self.resize(m, id, len)
    }

    fn resize(&mut self, m: &mut Machine, id: Id, len: u64) -> R {
        if self.queues.contains_key(&id) {
            return ok();
        }
        let old = m.sys.world.files.get(id).map_or(0, |n| n.len());
        let seal = self.seals.get(&id).copied().unwrap_or(0);
        if seal & 2 != 0 && len < old || seal & 4 != 0 && len > old {
            return no(EPERM);
        }
        if len > MAX_FILE.max(1 << 44) || len > self.proc(m).limits[1].0 {
            return no(EFBIG);
        }
        if len != old {
            m.file_resize(id, len)?
        }
        let p = m.sys.world.files.path_of(id);
        m.sys.world.files.note(p.clone(), "wrote");
        if len != old {
            let what = if len == 0 { "emptied" } else { "resized" };
            m.event(What::File { what: what.into(), path: p.into() })
        }
        self.tell(m, id, IN_MODIFY);
        ok()
    }

    /// Records a change that no `write` makes. A file that is changed in pieces has one event.
    pub(super) fn note_change(&mut self, m: &mut Machine, id: Id, what: &'static str) {
        let p = m.sys.world.files.path_of(id);
        m.sys.world.files.note(p.clone(), "wrote");
        if self.noted_write != Some(id) {
            self.noted_write = Some(id);
            m.event(What::File { what: what.into(), path: p.into() })
        }
    }

    pub(super) fn fallocate(&mut self, m: &mut Machine, c: &Call) -> R {
        let [fd, mode, ..] = c.a;
        let (off, len) = if c.bits == 64 { (c.a[2], c.a[3]) } else { (c.pair(2), c.pair(4)) };
        let (_, o) = self.open_of(m, fd)?;
        if off as i64 as i128 + len as i64 as i128 > MAX_FILE as i128 && off as i64 >= 0 && len as i64 > 0 {
            return no(EFBIG);
        }
        if (off as i64) < 0 || (len as i64) <= 0 {
            return no(EINVAL);
        }
        if mode & !0x7f != 0 {
            return no(EOPNOTSUPP);
        }
        if o.flags & 3 == 0 {
            return no(EBADF);
        }
        let Src::Node(id) = o.src else {
            return no(if matches!(o.src, Src::PipeW(_) | Src::Out(_) | Src::PipeRW(_)) { ESPIPE } else { ENODEV });
        };
        let Some(Kind::File(_)) = m.sys.world.files.get(id).map(|n| &n.kind) else { return no(ENODEV) };
        let old = m.sys.world.files.get(id).unwrap().len();
        let seal = self.seals.get(&id).copied().unwrap_or(0);
        match mode {
            0 | 1 => {
                if mode == 0 && off + len > old {
                    if seal & 4 != 0 {
                        return no(EPERM);
                    }
                    m.file_resize(id, off + len)?
                }
            }
            3 | 0x10 | 0x11 => {
                if seal & 0x18 != 0 {
                    return no(EPERM);
                }
                let end = (off + len).min(old);
                let mut at = off;
                while at < end {
                    let k = (end - at).min(1 << 20);
                    m.file_write(id, at, &vec![0; k as usize])?;
                    at += k
                }
                if off < end {
                    self.note_change(m, id, "wrote")
                }
                if mode == 0x10 && off + len > old {
                    m.file_resize(id, off + len)?
                }
            }
            2 => return no(EOPNOTSUPP),
            8 | 0x20 => {
                if (off | len) & 4095 != 0 || mode == 8 && off + len >= old || mode == 0x20 && off >= old {
                    return no(EINVAL);
                }
                let v = m.file_whole(id).ok_or(Out::Err(ENOSPC))?;
                if mode == 8 {
                    m.file_write(id, off, &v[(off + len) as usize..])?;
                    m.file_resize(id, old - len)?
                } else {
                    m.file_resize(id, off)?;
                    m.file_write(id, off + len, &v[off as usize..])?
                }
            }
            _ => return no(EOPNOTSUPP),
        }
        if m.sys.world.files.get(id).is_some_and(|n| n.len() != old) {
            let p = m.sys.world.files.path_of(id);
            m.sys.world.files.note(p.clone(), "wrote");
            m.event(What::File { what: "resized".into(), path: p.into() })
        }
        ok()
    }

    pub(super) fn memfd(&mut self, m: &mut Machine, name: u64, flags: u64) -> R {
        if flags & !0x1f != 0 && flags & 4 == 0 || flags & 0x18 == 0x18 {
            return no(EINVAL);
        }
        let name = m.cpu.read_cstr(name, 250)?;
        if name.len() > 249 {
            return no(EINVAL);
        }
        if flags & 4 != 0 {
            return no(ENOENT);
        }
        let text = format!("memfd:{}", String::from_utf8_lossy(&name));
        let mut n = self.new_node(m, Kind::File(Default::default()), 0);
        n.mode = if flags & 8 != 0 { 0o666 } else { 0o777 };
        n.name = text.as_bytes().into();
        let id = m.sys.world.files.loose(n);
        let seal = if flags & 2 != 0 {
            0
        } else if flags & 8 != 0 {
            0x20
        } else {
            1
        };
        Arc::make_mut(&mut self.seals).insert(id, seal);
        ret(self.fd_for(m, Src::Node(id), O_RDWR, flags & 1 != 0, &format!("/{text}"))? as u64)
    }

    fn attr_file(&mut self, m: &mut Machine, c: &Call) -> Result<Id, Out> {
        let src = if c.name.starts_with('f') {
            self.open_of(m, c.a[0])?.1.src
        } else {
            self.target(m, super::calls::CWD, c.a[0], if c.name.starts_with('l') { 0x100 } else { 0 })?
        };
        match src {
            Src::Node(id) if !matches!(self.disk(m, id), Disk::Proc) => Ok(id),
            _ => Err(Out::Err(EOPNOTSUPP)),
        }
    }

    fn attr_name(m: &mut Machine, at: u64) -> Result<Vec<u8>, Out> {
        let n = m.cpu.read_cstr(at, 256)?;
        match n.len() {
            0 | 256.. => Err(Out::Err(ERANGE)),
            _ if ![&b"user."[..], b"security.", b"trusted.", b"system."].iter().any(|p| n.starts_with(p)) => {
                Err(Out::Err(EOPNOTSUPP))
            }
            _ => Ok(n),
        }
    }

    pub(super) fn setxattr(&mut self, m: &mut Machine, c: &Call) -> R {
        let [_, name, value, n, flags, _] = c.a;
        let name = Self::attr_name(m, name)?;
        if flags & !3 != 0 {
            return no(EINVAL);
        }
        if n > 65536 {
            return no(E2BIG);
        }
        let v = m.cpu.read_vec(value, n as usize)?;
        let id = self.attr_file(m, c)?;
        self.attr_change(m, id, &name)?;
        let key = (id, name);
        let there = self.attrs.contains_key(&key);
        if flags & 1 != 0 && there {
            return no(EEXIST);
        }
        if flags & 2 != 0 && !there {
            return no(ENODATA);
        }
        m.may_write(n + 64)?;
        Arc::make_mut(&mut self.attrs).insert(key, v);
        self.tell(m, id, IN_ATTRIB);
        ok()
    }

    fn attr_change(&mut self, m: &Machine, id: Id, name: &[u8]) -> Result<(), Out> {
        let who = self.who(m);
        let n = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
        if !name.starts_with(b"user.") && who.uid != 0 {
            return Err(Out::Err(if name.starts_with(b"system.") { EOPNOTSUPP } else { EPERM }));
        }
        if !matches!(n.kind, Kind::File(_) | Kind::Dir(_)) {
            return Err(Out::Err(EPERM));
        }
        if !who.may(n, 2) {
            return Err(Out::Err(EACCES));
        }
        Ok(())
    }

    pub(super) fn getxattr(&mut self, m: &mut Machine, c: &Call) -> R {
        let [_, name, value, n, ..] = c.a;
        let name = Self::attr_name(m, name)?;
        let id = self.attr_file(m, c)?;
        let v = self.attrs.get(&(id, name)).ok_or(Out::Err(ENODATA))?;
        if n == 0 {
            return ret(v.len() as u64);
        }
        if (n as usize) < v.len() {
            return no(ERANGE);
        }
        m.cpu.write(value, v)?;
        ret(v.len() as u64)
    }

    pub(super) fn listxattr(&mut self, m: &mut Machine, c: &Call) -> R {
        let id = self.attr_file(m, c)?;
        let v: Vec<u8> = self
            .attrs
            .range((id, vec![])..(id + 1, vec![]))
            .flat_map(|((_, n), _)| n.iter().copied().chain([0]))
            .collect();
        if c.a[2] == 0 || v.is_empty() {
            return ret(v.len() as u64);
        }
        if (c.a[2] as usize) < v.len() {
            return no(ERANGE);
        }
        m.cpu.write(c.a[1], &v)?;
        ret(v.len() as u64)
    }

    pub(super) fn removexattr(&mut self, m: &mut Machine, c: &Call) -> R {
        let name = Self::attr_name(m, c.a[1])?;
        let id = self.attr_file(m, c)?;
        self.attr_change(m, id, &name)?;
        let key = (id, name);
        if !self.attrs.contains_key(&key) {
            return no(ENODATA);
        }
        Arc::make_mut(&mut self.attrs).remove(&key);
        ok()
    }

    pub(super) fn inotify_init(&mut self, m: &mut Machine, flags: u32) -> R {
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return no(EINVAL);
        }
        let src = Src::Notify(Arc::new(Notify { next: 1, ..Default::default() }));
        ret(self.fd_for(m, src, flags & O_NONBLOCK, flags & O_CLOEXEC != 0, "anon_inode:inotify")? as u64)
    }

    pub(super) fn inotify_add(&mut self, m: &mut Machine, c: &Call) -> R {
        let (fd, path, mask) = (c.a[0], c.a[1], c.a[2] as u32);
        if mask & 0xfff == 0 || mask & 0x3000_0000 == 0x3000_0000 {
            return no(EINVAL);
        }
        let open = self.fd(m, fd)?.open;
        if !matches!(self.opens.get(open).map(|o| &o.src), Some(Src::Notify(_))) {
            return no(EINVAL);
        }
        let id = self.walk_at(m, super::calls::CWD, path, mask & 0x200_0000 == 0)?.there()?;
        let who = self.who(m);
        let n = m.sys.world.files.get(id).ok_or(Out::Err(ENOENT))?;
        if mask & 0x100_0000 != 0 && !n.is_dir() {
            return no(ENOTDIR);
        }
        if !who.may(n, 4) {
            return no(EACCES);
        }
        self.watched = true;
        let Src::Notify(q) = &mut self.opens.get_mut(open).unwrap().src else { return no(EINVAL) };
        let q = Arc::make_mut(q);
        if let Some(w) = q.watches.iter_mut().find(|w| w.1 == id) {
            if mask & 0x1000_0000 != 0 {
                return no(EEXIST);
            }
            w.2 = if mask & 0x2000_0000 != 0 { w.2 | mask } else { mask };
            return ret(w.0 as u64);
        }
        if q.watches.len() >= 65536 {
            return no(ENOSPC);
        }
        let wd = q.next;
        q.next += 1;
        q.watches.push((wd, id, mask));
        ret(wd as u64)
    }

    pub(super) fn inotify_remove(&mut self, m: &mut Machine, c: &Call) -> R {
        let (id, o) = self.open_of(m, c.a[0])?;
        let Src::Notify(q) = o.src else { return no(EINVAL) };
        let wd = c.a[1] as u32;
        if !q.watches.iter().any(|w| w.0 == wd) {
            return no(EINVAL);
        }
        self.put_note(m, id, wd, IN_IGNORED, 0, b"");
        if let Src::Notify(q) = &mut self.opens.get_mut(id).unwrap().src {
            Arc::make_mut(q).watches.retain(|w| w.0 != wd)
        }
        ok()
    }

    fn put_note(&mut self, m: &mut Machine, open: u32, wd: u32, mask: u32, cookie: u32, name: &[u8]) {
        let order = Order::here(m);
        let o = self.opens.get_mut(open).unwrap();
        let Src::Notify(q) = &mut o.src else { return };
        let len = if name.is_empty() { 0 } else { (name.len() + 1).div_ceil(16) * 16 };
        let mut b = Vec::with_capacity(16 + len);
        let full = q.events.len() >= 16384;
        for v in if full { [u32::MAX, 0x4000, 0, 0] } else { [wd, mask, cookie, len as u32] } {
            b.extend(order.of(v))
        }
        if !full {
            b.extend(name);
            b.resize(16 + len, 0);
        }
        if q.events.last().is_some_and(|l| **l == *b) {
            return;
        }
        Arc::make_mut(q).events.push(b.into());
        o.acts += 1;
        m.yield_now()
    }

    fn tell_watchers(&mut self, m: &mut Machine, id: Id, mask: u32, cookie: u32, name: &[u8]) {
        let mut hits = vec![];
        for (open, o) in self.opens.iter() {
            if let Src::Notify(q) = &o.src {
                hits.extend(q.watches.iter().filter(|w| w.1 == id && w.2 & mask & 0xfff != 0).map(|w| (open, w.0, w.2)))
            }
        }
        for (open, wd, want) in hits {
            self.put_note(m, open, wd, mask, cookie, name);
            let last = mask & IN_DELETE_SELF != 0 || want & 1 << 31 != 0;
            if last {
                self.put_note(m, open, wd, IN_IGNORED, 0, b"");
                if let Src::Notify(q) = &mut self.opens.get_mut(open).unwrap().src {
                    Arc::make_mut(q).watches.retain(|w| w.0 != wd)
                }
            }
        }
    }

    fn tell_self(&mut self, m: &mut Machine, id: Id, mask: u32) {
        if self.watched {
            let dir =
                m.sys.world.files.get(id).is_some_and(|n| n.is_dir()) && mask & (IN_DELETE_SELF | IN_MOVE_SELF) == 0;
            self.tell_watchers(m, id, mask | if dir { IN_ISDIR } else { 0 }, 0, b"")
        }
    }

    fn tell_name(&mut self, m: &mut Machine, dir: Id, name: &[u8], mask: u32, cookie: u32) {
        if self.watched {
            self.tell_watchers(m, dir, mask, cookie, name)
        }
    }

    pub(super) fn tell(&mut self, m: &mut Machine, id: Id, mask: u32) {
        if !self.watched {
            return;
        }
        let Some(n) = m.sys.world.files.get(id) else { return };
        let (dir, name, links) = (n.parent, n.name.clone(), n.links);
        let more = if n.is_dir() { IN_ISDIR } else { 0 };
        if dir != 0 && links > 0 {
            self.tell_watchers(m, dir, mask | more, 0, &name)
        }
        self.tell_watchers(m, id, mask | more, 0, b"")
    }
}

#[cfg(test)]
mod tests {
    use super::super::memory::tests::{call, machine, told};
    use super::*;
    use crate::vfs::Data;

    #[test]
    fn a_file_that_changes_without_a_write_has_an_event() {
        type Change = fn(&mut Linux, &mut Machine, u64) -> R;
        const PAGE: u64 = 4096;
        let cases: [(Change, &[&str]); 7] = [
            (|l, m, fd| l.fallocate(m, &call([fd, 3, 0, PAGE, 0, 0])), &["wrote"]),
            (|l, m, fd| l.fallocate(m, &call([fd, 8, 0, PAGE, 0, 0])), &["resized"]),
            (|l, m, fd| l.fallocate(m, &call([fd, 0, 2 * PAGE, 1, 0, 0])), &["resized"]),
            // there is room for these bytes already
            (|l, m, fd| l.fallocate(m, &call([fd, 0, 0, PAGE, 0, 0])), &[]),
            (|l, m, fd| l.mmap(m, [0, PAGE, 3, 1, fd, 0], 0, 64), &["mapped to write"]),
            (|l, m, fd| l.mmap(m, [0, PAGE, 1, 1, fd, 0], 0, 64), &[]),
            (
                |l, m, fd| {
                    let at = told(l.mmap(m, [0, PAGE, 1, 1, fd, 0], 0, 64)).unwrap();
                    l.mprotect(m, at, PAGE, 3)
                },
                &["mapped to write"],
            ),
        ];
        for (i, (change, events)) in cases.into_iter().enumerate() {
            let (mut l, mut m) = machine();
            let mut data = Data::default();
            data.resize(2 * PAGE);
            let id = m.sys.world.files.put("/data", Node::new(Kind::File(data), 0o666)).ok().unwrap();
            let fd = l.fd_for(&mut m, Src::Node(id), O_RDWR, false, "/data").ok().unwrap();
            assert!(told(change(&mut l, &mut m, fd as u64)).is_ok(), "{i}");
            let of_file = |e: &crate::event::Event| match &e.what {
                What::File { what, path } if &**path == "/data" => Some(what.to_string()),
                _ => None,
            };
            assert_eq!(m.sys.log.iter().filter_map(of_file).collect::<Vec<_>>(), events, "{i}");
            assert_eq!(m.sys.world.files.changed.contains_key("/data"), !events.is_empty(), "{i}")
        }
    }
}
