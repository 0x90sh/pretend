//! File names: resolving paths, checking share modes, and deleting files by name.

use super::file::File;
use super::*;
use crate::vfs::{Found, Id, No, Vfs};
use crate::world::World;

pub fn good_name(p: &str) -> bool {
    !p.chars().any(|c| (c as u32) < 32 || matches!(c, '*' | '?' | '<' | '>' | '|' | '"' | '/'))
}

pub fn guarded(pc: &World, path: &str, new: Option<bool>) -> bool {
    let (files, p) = (&pc.files, path.to_lowercase());
    let Some(p) = p.strip_prefix("c:\\") else { return false };
    let inside = |d: &str| p.strip_prefix(d).is_some_and(|r| r.is_empty() || r.starts_with('\\'));
    if inside(r"windows\temp")
        || inside(r"windows\tasks")
        || inside(r"windows\system32\spool\drivers\color")
        || inside(r"users\public")
    {
        return false;
    }
    if inside(&format!("users\\{}", pc.me.user.to_lowercase())) {
        return false;
    }
    if let (Some(folder), false) = (new, p.contains('\\')) {
        return !folder;
    }
    if inside("users")
        && files
            .find(&format!("/C:/{}", p.split('\\').take(2).collect::<Vec<_>>().join("/")))
            .and_then(|i| files.get(i))
            .is_some_and(|n| n.uid == crate::vfs::USER)
    {
        return false;
    }
    ["windows", "program files", "program files (x86)", "users", "perflogs", "recovery"].iter().any(|d| inside(d))
}

pub fn reach(files: &Vfs, start: Id, path: &str, last: bool) -> Result<Found, Out> {
    let nowhere = Err(Out::St(st::OBJECT_PATH_NOT_FOUND));
    let is_dir = |id: Option<Id>| id.and_then(|i| files.get(i)).is_some_and(|n| n.is_dir());
    if path.is_empty() {
        return Ok(Found { dir: start, name: vec![], id: Some(start) });
    }
    if !is_dir(Some(start)) {
        return nowhere;
    }
    if !good_name(path) || path.contains("\\\\") {
        return Err(Out::St(st::OBJECT_NAME_INVALID));
    }
    let path = path.replace('\\', "/");
    // programs resolve `.` and `..` before the call, the file system does not know them
    let mut at = 0;
    for part in path.split('/') {
        if part == "." || part == ".." {
            let up = path[..at].trim_end_matches('/');
            let there = up.is_empty() || files.walk(start, up.as_bytes(), true).is_ok_and(|f| is_dir(f.id));
            return if there && (part == ".." || at + 1 == path.len()) {
                Err(Out::St(st::OBJECT_NAME_INVALID))
            } else {
                nowhere
            };
        }
        at += part.len() + 1
    }
    files.walk(start, path.as_bytes(), last).map_err(|n| match n {
        No::Entry | No::NotDir => Out::St(st::OBJECT_PATH_NOT_FOUND),
        n => n.into(),
    })
}

fn path_of(files: &Vfs, id: Id) -> String {
    match files.get(id) {
        Some(n) if n.links > 0 || id == crate::vfs::ROOT => files.path_of(id),
        _ => format!("/C:/$Extend/$Deleted/{:016X}{:08X}", about::file_id(id), id.wrapping_mul(0x9e37_79b9) as u32),
    }
}

impl Windows {
    pub fn by_number(&self, m: &Machine, b: &[u8]) -> Result<Found, Out> {
        let (low, high) = b.split_at(b.len().min(8));
        let low = low.try_into().map_or(0, u64::from_le_bytes);
        let files = &m.sys.world.files;
        let whole = high.is_empty() || high == [0; 8];
        let named = || {
            let same =
                |x: &[u64; 8]| b.len() == 16 && x[..2].iter().flat_map(|v| v.to_le_bytes()).eq(b.iter().copied());
            self.file_ids.iter().find(|x| same(x.1)).map(|x| *x.0)
        };
        let id = about::node_of(low).filter(|id| whole && files.get(*id).is_some()).or_else(named);
        match id.and_then(|id| Some((id, files.get(id)?))) {
            Some((id, n)) => Ok(Found { dir: n.parent, name: n.name.to_vec(), id: Some(id) }),
            None => Err(Out::St(if whole { st::INVALID_PARAMETER } else { st::OBJECT_NAME_NOT_FOUND })),
        }
    }

    pub fn names_of(&self, files: &Vfs, found: &Found, path: &str) -> (String, String) {
        let text = |s: &[u8]| String::from_utf8_lossy(s).into_owned();
        let entry = files.entry(found.dir, &found.name).filter(|e| found.id.is_none_or(|id| id == e.id));
        let (full, long) = match (entry, found.id) {
            (Some(e), _) => {
                let folder = path.rsplit_once('\\').map_or("", |p| p.0);
                let by_short = e.short.eq_ignore_ascii_case(&found.name);
                let last = text(if by_short { &e.short } else { &e.name });
                (
                    format!("{}/{last}", files.path_as(found.dir, folder)),
                    format!("{}/{}", files.path_of(found.dir), text(&e.name)),
                )
            }
            (None, Some(id)) => (path_of(files, id), path_of(files, id)),
            (None, None) => {
                let (folder, last) = path.rsplit_once('\\').unwrap_or(("", path));
                (format!("{}/{last}", files.path_as(found.dir, folder)), format!("{}/{last}", files.path_of(found.dir)))
            }
        };
        (self.device_path(&full), self.dos_path(&self.device_path(&long)))
    }

    pub fn name_of(&self, m: &Machine, f: &File) -> Option<(Id, Box<[u8]>)> {
        let (files, id) = (&m.sys.world.files, f.node()?);
        let path = format!("/{}", f.path.replace('\\', "/"));
        let found = files.walk(crate::vfs::ROOT, path.as_bytes(), false).ok().filter(|x| x.id == Some(id));
        match found.and_then(|x| Some((x.dir, files.entry(x.dir, &x.name)?.name.clone()))) {
            Some(x) => Some(x),
            None => files.get(id).map(|n| (n.parent, n.name.clone())),
        }
    }

    pub fn open_as(&self, id: Id, path: &str) -> Vec<u32> {
        let same = |o: &obj::Obj| matches!(&o.kind, Ob::File(x) if x.node() == Some(id) && *x.path == *path);
        self.objs.iter().filter(|(_, o)| same(o)).map(|x| x.0).collect()
    }

    pub fn path_now(&self, m: &Machine, node: Option<Id>, path: &str) -> String {
        let files = &m.sys.world.files;
        let Some(id) = node.filter(|n| files.get(*n).is_some()) else { return path.into() };
        let same = files.find(&format!("/{}", self.dos_path(path).replace('\\', "/"))) == Some(id);
        match streams::stream_owner(m, id) {
            None if same => path.into(),
            None => self.device_path(&path_of(files, id)),
            _ => self.device_path_of(m, id),
        }
    }

    pub fn may_share(&self, id: Id, path: &str, access: u32, share: u32, is_dir: bool) -> Result<(), Out> {
        const READ: u32 = 0x21;
        const WRITE: u32 = 0x6;
        const DELETE: u32 = 0x1_0000;
        let parts = |a: u32| {
            [(READ, 1), (WRITE, 2), (DELETE, 4)].iter().fold(0, |s, (bits, sh)| if a & bits != 0 { s | sh } else { s })
        };
        let want = parts(access);
        for (_, o) in self.objs.iter() {
            let Ob::File(f) = &o.kind else { continue };
            if f.stands_on() != Some(id) || o.handles == 0 {
                continue;
            }
            if f.delete && *f.path == *path {
                return Err(Out::St(st::DELETE_PENDING));
            }
            let have = parts(f.access);
            if want == 0 || have == 0 || is_dir && (want | have) & 6 == 0 {
                continue;
            }
            if want & !f.share != 0 || have & !share != 0 {
                return Err(Out::St(st::SHARING_VIOLATION));
            }
        }
        Ok(())
    }

    pub fn mapped(&self, node: Id, run: bool) -> bool {
        let shows = |s: &mm::Sect| s.node == Some(node) && (!run || s.image.is_some());
        self.objs.iter().any(|(_, o)| matches!(&o.kind, Ob::Section(s) if shows(s)))
            || self.procs.values().any(|p| p.views.values().any(|v| shows(&v.sect)))
    }

    pub fn open_inside(&self, m: &Machine, folder: Id) -> bool {
        let files = &m.sys.world.files;
        let under = |n: Id| {
            std::iter::successors(files.get(n), |n| files.get(n.parent))
                .take_while(|n| n.parent != crate::vfs::ROOT)
                .any(|n| n.parent == folder)
        };
        self.objs.iter().any(|(_, o)| o.handles > 0 && matches!(&o.kind, Ob::File(f) if f.node().is_some_and(under)))
    }

    pub fn may_delete(&self, m: &Machine, f: &File, posix: bool, read_only_too: bool) -> Result<(), Out> {
        let files = &m.sys.world.files;
        let id = f.node().ok_or(Out::St(st::INVALID_PARAMETER))?;
        let x = files.get(id).ok_or(Out::St(st::FILE_INVALID))?;
        if x.is_dir() {
            let other = || if self.claimed_inside(m, id, false) { Err(Out::St(st::CANNOT_DELETE)) } else { Ok(()) };
            return if files.list(id).is_empty() { other() } else { Err(Out::St(st::DIRECTORY_NOT_EMPTY)) };
        }
        if streams::stream_owner(m, id).is_some() {
            return Ok(());
        }
        let streams = files.find(&format!("/streams/{id}")).map_or(vec![], |s| files.list(s));
        let shown = self.mapped(id, posix) || !posix && streams.iter().any(|e| self.mapped(e.id, false));
        if shown || x.mode & 1 != 0 && !read_only_too {
            return Err(Out::St(st::CANNOT_DELETE));
        }
        Ok(())
    }

    pub fn remove_file(&mut self, m: &mut Machine, f: &File) -> bool {
        let (Some(n), Some((dir, name))) = (f.node(), self.name_of(m, f)) else { return false };
        if self.claim_name(m, dir, &name).is_err() {
            return false;
        }
        let files = &mut m.sys.world.files;
        let folder = files.get(n).is_some_and(|n| n.is_dir());
        let path = format!("{}/{}", files.path_of(dir), String::from_utf8_lossy(&name));
        let of = streams::stream_owner(m, n);
        let files = &mut m.sys.world.files;
        if files.unlink(dir, &name, folder).is_err() {
            return false;
        }
        files.note(path.clone(), "deleted");
        for k in self.open_as(n, &f.path) {
            let f = self.file_mut(k);
            (f.delete, f.gone) = (false, true)
        }
        if let Some(s) = files.find(&format!("/streams/{n}")).filter(|_| files.get(n).is_none_or(|n| n.links == 0)) {
            for e in files.list(s) {
                let _ = files.unlink(s, &e.name, false);
            }
        }
        let shown = path[1..].replace('/', "\\");
        m.event(What::File { what: "deleted".into(), path: shown.into() });
        let mut name = String::from_utf8_lossy(&name).into_owned();
        match of.and_then(|f| m.sys.world.files.get(f)) {
            Some(f) => {
                name = format!("{}:{name}", String::from_utf8_lossy(&f.name));
                self.notice(
                    m,
                    f.parent,
                    &name,
                    n,
                    watch::STREAM,
                    watch::STREAM_NAME | watch::STREAM_SIZE | watch::STREAM_WRITE,
                );
                self.notice_all(m)
            }
            None => {
                self.notice(m, dir, &name, n, watch::REMOVED, if folder { watch::DIR_NAME } else { watch::FILE_NAME });
                self.changed(m, dir)
            }
        }
        if folder {
            self.watched_gone(m, n)
        }
        true
    }
}
