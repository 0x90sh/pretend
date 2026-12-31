//! Merges two states of the same files. A transaction works on its own state, see `windows/txn`, and
//! its changes are applied to what the files have become in the meantime.

use super::*;
use std::collections::BTreeSet;
use std::mem::discriminant;

fn same<T>(a: Option<&Arc<T>>, b: Option<&Arc<T>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (a, b) => a.is_none() && b.is_none(),
    }
}

impl Nodes {
    fn differ(&self, old: &Nodes) -> Vec<Id> {
        let mut out = vec![];
        if Arc::ptr_eq(&self.0, &old.0) {
            return out;
        }
        for i in 0..self.0.len().max(old.0.len()) {
            let (a, b) = (self.0.get(i), old.0.get(i));
            if same(a, b) {
                continue;
            }
            for j in 0..64 {
                let (a, b) = (a.and_then(|x| x[j].as_ref()), b.and_then(|x| x[j].as_ref()));
                if same(a, b) {
                    continue;
                }
                let other = |k: &usize| !same(a.and_then(|x| x[*k].as_ref()), b.and_then(|x| x[*k].as_ref()));
                out.extend((0..64).filter(other).map(|k| (i * 4096 + j * 64 + k) as Id))
            }
        }
        out
    }
}

type Names = BTreeMap<Box<[u8]>, Entry>;

fn names(n: Option<&Node>) -> Option<&Names> {
    match n.map(|n| &n.kind) {
        Some(Kind::Dir(d)) => Some(d),
        _ => None,
    }
}

fn without<'a>(a: Option<&'a Node>, b: Option<&'a Node>) -> Vec<(&'a Box<[u8]>, &'a Entry)> {
    let other = |(k, e): &(&Box<[u8]>, &Entry)| {
        names(b).and_then(|d| d.get(*k)).is_none_or(|x| x.id != e.id || x.name != e.name || x.short != e.short)
    };
    names(a).into_iter().flatten().filter(other).collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Became {
    Made,
    Gone,
    Changed { attributes: bool, size: bool, written: bool },
}

pub struct News {
    pub dir: Id,
    pub name: String,
    pub id: Id,
    pub folder: bool,
    pub what: Became,
}

impl Vfs {
    pub fn same(&self, old: &Vfs) -> bool {
        Arc::ptr_eq(&self.nodes.0, &old.nodes.0)
    }

    pub fn own(&self, old: &Vfs) -> u64 {
        let mut n = self.written.saturating_sub(old.written);
        if !Arc::ptr_eq(&self.changed, &old.changed) {
            n += self.changed.keys().map(|k| k.len() as u64 + 80).sum::<u64>()
        }
        let weight = |x: &Node| 200 + names(Some(x)).map_or(0, |d| 100 * d.len() as u64);
        n + self.nodes.differ(&old.nodes).into_iter().filter_map(|id| self.get(id)).map(weight).sum::<u64>()
    }

    pub fn go_on(&mut self, from: &Vfs) {
        self.next = self.next.max(from.next);
        (self.written, self.max_written, self.full, self.told) = (from.written, from.max_written, from.full, from.told)
    }

    /// Applies the changes made to `new` since it was copied from `old`, and keeps what others did
    /// in the meantime. File contents are only taken for the files in `own`.
    pub fn take_in(&mut self, old: &Vfs, new: &Vfs, own: &BTreeSet<Id>) {
        for id in new.nodes.differ(&old.nodes) {
            let (was, is) = (old.get(id), new.get(id));
            self.take_node(id, was, is, own.contains(&id));
            let (gone, made) = (without(was, is), without(is, was));
            if gone.is_empty() && made.is_empty() {
                continue;
            }
            for (_, e) in gone.iter().filter(|(_, e)| !e.short.is_empty()) {
                Arc::make_mut(&mut self.shorts).remove(&(id, e.short.to_ascii_lowercase().into()));
            }
            for (k, e) in made.iter().filter(|(_, e)| !e.short.is_empty()) {
                Arc::make_mut(&mut self.shorts).insert((id, e.short.to_ascii_lowercase().into()), (*k).clone());
            }
            let Some(Node { kind: Kind::Dir(d), .. }) = self.get_mut(id) else { continue };
            for (k, e) in gone {
                if d.get(k).is_some_and(|x| x.id == e.id) {
                    d.remove(k);
                }
            }
            d.extend(made.into_iter().map(|(k, e)| (k.clone(), e.clone())))
        }
        self.go_on(new);
        if !Arc::ptr_eq(&new.changed, &old.changed) {
            let more = new.changed.iter().filter(|(k, v)| old.changed.get(*k) != Some(*v));
            Arc::make_mut(&mut self.changed).extend(more.map(|(k, v)| (k.clone(), *v)))
        }
    }

    fn take_node(&mut self, id: Id, was: Option<&Node>, is: Option<&Node>, own: bool) {
        let n = match (was, is, self.get(id)) {
            (None, Some(is), _) => is.clone(),
            (Some(was), Some(is), None) => Node { links: 0, opens: is.opens.saturating_sub(was.opens), ..is.clone() },
            (Some(was), None, Some(now)) => Node {
                links: now.links.saturating_sub(was.links),
                opens: now.opens.saturating_sub(was.opens),
                ..now.clone()
            },
            (Some(was), Some(is), Some(now)) => {
                let mut n = now.clone();
                if !is.is_dir() && own || discriminant(&is.kind) != discriminant(&was.kind) {
                    n.kind = is.kind.clone()
                }
                n.links = (n.links + is.links).saturating_sub(was.links);
                n.opens = (n.opens + is.opens).saturating_sub(was.opens);
                for i in (0..4).filter(|i| is.times[*i] != was.times[*i]) {
                    n.times[i] = is.times[i]
                }
                if is.mode != was.mode {
                    n.mode = is.mode
                }
                if (is.uid, is.gid) != (was.uid, was.gid) {
                    (n.uid, n.gid) = (is.uid, is.gid)
                }
                if is.sd != was.sd {
                    n.sd = is.sd.clone()
                }
                if (is.parent, &is.name) != (was.parent, &was.name) {
                    (n.parent, n.name) = (is.parent, is.name.clone())
                }
                if is.also != was.also {
                    n.also = is.also.clone()
                }
                n
            }
            (_, None, _) => return,
        };
        *self.nodes.slot(id) = Some(Arc::new(n));
        self.forget(id)
    }

    pub fn news(&self, old: &Vfs, own: &BTreeSet<Id>) -> Vec<News> {
        let mut all = vec![];
        let mut add = |files: &Vfs, dir: Id, name: &[u8], id: Id, what: Became| {
            let path = files.path_of(dir);
            if path.starts_with("/C:") {
                let folder = files.get(id).is_some_and(|n| n.is_dir() || n.mode & 0x10 != 0);
                let news = News { dir, name: String::from_utf8_lossy(name).into_owned(), id, folder, what };
                all.push(((usize::MAX - path.matches('/').count(), path, files.key(name)), news))
            }
        };
        for id in self.nodes.differ(&old.nodes) {
            let (was, is) = (old.get(id), self.get(id));
            without(was, is).iter().for_each(|(_, e)| add(old, id, &e.name, e.id, Became::Gone));
            without(is, was).iter().for_each(|(_, e)| add(self, id, &e.name, e.id, Became::Made));
            let (Some(was), Some(is)) = (was, is) else { continue };
            let stays = is.links > 0 && !is.is_dir() && (was.parent, &was.name) == (is.parent, &is.name);
            let (attributes, size, written) = (
                was.mode != is.mode,
                was.len() != is.len(),
                was.times[1] != is.times[1] || was.times[3] != is.times[3],
            );
            if own.contains(&id) && stays && (attributes || size || written) {
                add(self, is.parent, &is.name, id, Became::Changed { attributes, size, written })
            }
        }
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all.into_iter().map(|x| x.1).collect()
    }

    pub fn fork(&mut self, n: &Node) -> Id {
        self.insert(Node { links: 0, opens: 0, ..n.clone() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(v: &Vfs, path: &str) -> Option<Vec<u8>> {
        v.find(path).map(|id| v.get(id).unwrap().data().unwrap().whole().to_vec())
    }

    fn write(v: &mut Vfs, path: &str, b: &[u8]) -> Id {
        let id = v.find(path).unwrap();
        let n = v.get_mut(id).unwrap();
        n.times[1] += 1;
        if let Kind::File(d) = &mut n.kind {
            d.write(0, b)
        }
        id
    }

    #[test]
    fn both_sides_stay() {
        let mut now = Vfs::new(true);
        now.shorten = true;
        for f in ["a", "b", "c", "sub/d", "a name that is long.txt"] {
            now.put(&format!("/C:/{f}"), Node::file(b"1".to_vec(), 0)).unwrap();
        }
        let old = now.clone();
        let mut new = now.clone();
        let c = now.find("/C:").unwrap();
        let sub = now.find("/C:/sub").unwrap();
        let a = write(&mut new, "/C:/a", b"A!");
        new.rename(c, b"b", sub, b"another name that is long.txt").unwrap();
        new.unlink(c, b"c", false).unwrap();
        new.put("/C:/fresh/e", Node::file(b"e".to_vec(), 0)).unwrap();
        write(&mut now, "/C:/sub/d", b"D!");
        now.go_on(&new);
        now.unlink(c, b"a name that is long.txt", false).unwrap();
        now.put("/C:/sub/f", Node::file(b"f".to_vec(), 0)).unwrap();
        now.take_in(&old, &new, &[a].into());
        assert_eq!(bytes(&now, "/C:/a").unwrap(), b"A!");
        assert_eq!(bytes(&now, "/C:/sub/d").unwrap(), b"D!");
        assert_eq!(bytes(&now, "/C:/sub/f").unwrap(), b"f");
        assert_eq!(bytes(&now, "/C:/fresh/e").unwrap(), b"e");
        assert_eq!(bytes(&now, "/C:/sub/anothe~1.txt").unwrap(), b"1");
        for gone in ["/C:/b", "/C:/c", "/C:/a name that is long.txt", "/C:/aname~1.txt"] {
            assert_eq!(now.find(gone), None, "{gone}")
        }
        let folders = |v: &Vfs| v.list(c).iter().filter(|e| v.get(e.id).unwrap().is_dir()).count() as u32;
        assert_eq!((now.get(c).unwrap().links, folders(&now)), (2 + 2, 2));
        let news: Vec<_> = new.news(&old, &[a].into()).into_iter().map(|n| (n.what, n.name)).collect();
        use Became::*;
        let changed = Changed { attributes: false, size: true, written: true };
        let want = [
            (Made, "e"),
            (Made, "another name that is long.txt"),
            (changed, "a"),
            (Gone, "b"),
            (Gone, "c"),
            (Made, "fresh"),
        ];
        assert_eq!(news, want.map(|(w, n)| (w, n.to_string())))
    }

    #[test]
    fn who_has_it_open_keeps_it() {
        let mut now = Vfs::new(true);
        let id = now.put("/C:/a", Node::file(b"a".to_vec(), 0)).unwrap();
        let c = now.find("/C:").unwrap();
        let old = now.clone();
        let mut new = now.clone();
        new.unlink(c, b"a", false).unwrap();
        now.get_mut(id).unwrap().opens += 1;
        now.take_in(&old, &new, &Default::default());
        assert_eq!((now.find("/C:/a"), now.get(id).map(|n| (n.links, n.opens))), (None, Some((0, 1))));
        let (mut now, mut new) = (old.clone(), old.clone());
        new.get_mut(id).unwrap().opens += 1;
        now.unlink(c, b"a", false).unwrap();
        now.take_in(&old, &new, &Default::default());
        assert_eq!((now.find("/C:/a"), now.get(id).map(|n| (n.links, n.opens))), (None, Some((0, 1))))
    }
}
