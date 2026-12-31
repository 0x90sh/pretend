//! Directory change notifications. The first request on a handle fixes the filter, the depth and the
//! buffer size; [`Windows::notice`] queues each change for the watches it concerns.

use super::about::{attributes, file_id, sizes, times};
use super::request::{Op, Step};
use super::*;
use crate::vfs::{Id, ROOT};
use pretend_keep::Keep;
use sync::Cond;

pub const CALLS: &[(&str, Call)] = &[
    ("NotifyChangeDirectoryFile", |w, m, a| notify(w, m, a, 1)),
    ("NotifyChangeDirectoryFileEx", |w, m, a| notify(w, m, a, a[9] as u32)),
];

// FILE_ACTION_*
pub const ADDED: u32 = 1;
pub const REMOVED: u32 = 2;
pub const MODIFIED: u32 = 3;
pub const OLD_NAME: u32 = 4;
pub const NEW_NAME: u32 = 5;
pub const NEW_STREAM: u32 = 6;
pub const STREAM: u32 = 8;

// FILE_NOTIFY_CHANGE_*
pub const FILE_NAME: u32 = 1;
pub const DIR_NAME: u32 = 2;
pub const ATTRIBUTES: u32 = 4;
pub const SIZE: u32 = 8;
pub const LAST_WRITE: u32 = 0x10;
pub const LAST_ACCESS: u32 = 0x20;
pub const CREATION: u32 = 0x40;
pub const STREAM_NAME: u32 = 0x200;
pub const STREAM_SIZE: u32 = 0x400;
pub const STREAM_WRITE: u32 = 0x800;
const ALL: u32 = 0xfff;

const MOST: usize = 1 << 20;

#[derive(Clone, Keep)]
pub struct Watch {
    filter: u32,
    tree: bool,
    class: u32,
    room: usize,
    news: Vec<u8>,
    last: usize,
    over: bool,
    pub gone: bool,
}

impl Watch {
    fn add(&mut self, record: &[u8]) {
        if self.over || self.news.get(self.last + 4..) == Some(record) {
            return;
        }
        let at = self.news.len().next_multiple_of(if self.class == 1 { 4 } else { 8 });
        if at + 4 + record.len() > self.room {
            (self.over, self.news, self.last) = (true, vec![], 0);
            return;
        }
        if at > 0 {
            let far = (at - self.last) as u32;
            self.news[self.last..self.last + 4].copy_from_slice(&far.to_le_bytes())
        }
        self.news.resize(at + 4, 0);
        self.news.extend(record);
        self.last = at
    }
}

impl Windows {
    pub fn notice(&mut self, m: &mut Machine, dir: Id, name: &str, id: Id, what: u32, about: u32) {
        if self.watchers.is_empty() {
            return;
        }
        let files = &m.sys.world.files;
        let (mut above, mut path, mut at) = (vec![(dir, name.to_string())], name.to_string(), dir);
        while let Some(n) = files.get(at).filter(|n| at != ROOT && n.parent != ROOT) {
            path = format!("{}\\{path}", String::from_utf8_lossy(&n.name));
            at = n.parent;
            above.push((at, path.clone()))
        }
        let node = files.get(id).cloned();
        for k in self.watchers.to_vec() {
            if !self.txn.hears(k) {
                continue;
            }
            let Some(Ob::File(f)) = self.objs.get_mut(k).map(|o| &mut o.kind) else { continue };
            let (Some(own), Some(x)) = (f.node(), &mut f.watch) else { continue };
            let Some((_, path)) = above.iter().take(if x.tree { usize::MAX } else { 1 }).find(|(d, _)| *d == own)
            else {
                continue;
            };
            if x.filter & about == 0 {
                continue;
            }
            let t = to_wide(path);
            let record = if x.class == 1 {
                Bytes::new().u32(what).u32(t.len() as u32).raw(&t)
            } else {
                let [made, read, written, changed] = node.as_ref().map_or([0; 4], times);
                let (len, all) = node.as_ref().map_or((0, 0), sizes);
                let b = Bytes::new().u32(what).u64(made).u64(written).u64(changed).u64(read).u64(all).u64(len);
                let b = b.u32(node.as_ref().map_or(0, attributes)).u32(0).u64(file_id(id)).u64(file_id(dir));
                if x.class == 2 { b.u32(t.len() as u32) } else { b.u16(t.len() as u16).u16(0) }.raw(&t)
            };
            Arc::make_mut(x).add(&record.0)
        }
    }

    pub fn notice_of(&mut self, m: &mut Machine, id: Id, what: u32, about: u32) {
        if self.watchers.is_empty() {
            return;
        }
        let id = streams::stream_owner(m, id).unwrap_or(id);
        let Some(n) = m.sys.world.files.get(id).filter(|n| n.links > 0) else { return };
        let (dir, name) = (n.parent, String::from_utf8_lossy(&n.name).into_owned());
        self.notice(m, dir, &name, id, what, about)
    }

    pub fn notice_stream(&mut self, m: &mut Machine, id: Id, what: u32, about: u32) {
        if self.watchers.is_empty() {
            return;
        }
        let files = &m.sys.world.files;
        if let (Some(s), Some(f)) = (files.get(id), streams::stream_owner(m, id).and_then(|f| files.get(f))) {
            let (dir, name) =
                (f.parent, format!("{}:{}", String::from_utf8_lossy(&f.name), String::from_utf8_lossy(&s.name)));
            self.notice(m, dir, &name, id, what, about)
        }
    }

    /// Delivers queued changes to those who wait for them. Separate from [`Windows::notice`], so
    /// that related changes arrive together.
    pub fn notice_all(&mut self, m: &mut Machine) {
        if !self.watchers.is_empty() {
            self.poll_io(m);
            m.yield_now()
        }
    }

    pub fn watched_gone(&mut self, m: &mut Machine, node: Id) {
        for k in self.watchers.to_vec() {
            if !self.txn.hears(k) {
                continue;
            }
            let Some(Ob::File(f)) = self.objs.get_mut(k).map(|o| &mut o.kind) else { continue };
            if f.node() == Some(node) {
                Arc::make_mut(f.watch.as_mut().unwrap()).gone = true
            }
        }
        self.notice_all(m)
    }

    pub fn has_news(&self, file: u32) -> bool {
        !matches!(self.ob(file), Some(Ob::File(f)) if f.watch.as_ref().is_some_and(|x| x.news.is_empty() && !x.over && !x.gone))
    }

    pub fn take_news(&mut self, m: &mut Machine, file: u32, buf: u64, len: u64) -> Result<Step, Out> {
        if !self.has_news(file) {
            return Ok(Step::Not(Cond::News(file), "a change in a folder".into()));
        }
        let x = match &mut self.file_mut(file).watch {
            Some(x) if !x.gone => Arc::make_mut(x),
            _ => return Ok(Step::Done(st::DELETE_PENDING, 0)),
        };
        let (news, over) = (std::mem::take(&mut x.news), std::mem::take(&mut x.over));
        x.last = 0;
        if over || news.len() as u64 > len {
            return Ok(Step::Done(st::NOTIFY_ENUM_DIR, 0));
        }
        m.cpu.write(buf, &news)?;
        Ok(Step::Done(st::SUCCESS, news.len() as u64))
    }
}

fn notify(w: &mut Windows, m: &mut Machine, a: &A, class: u32) -> R {
    let [h, event, apc, context, iosb, buf, len, filter, tree, ..] = *a;
    let (len, filter) = (len as u32 as u64, filter as u32);
    let (id, f) = w.file(m, h, 1)?;
    let node = f.node().ok_or(Out::St(st::INVALID_DEVICE_REQUEST))?;
    if filter == 0 || filter & !ALL != 0 || !(1..=3).contains(&class) {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let new = f.watch.is_none();
    let folder = m.sys.world.files.get(node).filter(|n| n.is_dir()).ok_or(Out::St(st::INVALID_PARAMETER))?;
    if folder.links == 0 {
        return Err(Out::St(st::DELETE_PENDING));
    }
    m.cpu.probe_write(buf, len as usize)?;
    let r = w.begin(m, id, event, apc, context, iosb)?;
    if new {
        let room = (len as usize).min(MOST);
        w.file_mut(id).watch = Some(Arc::new(Watch {
            filter,
            tree: tree as u8 != 0,
            class,
            room,
            news: vec![],
            last: 0,
            over: false,
            gone: false,
        }));
        Arc::make_mut(&mut w.watchers).push(id)
    }
    w.request(m, r, Op::News { buf, len })
}
