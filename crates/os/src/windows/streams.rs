//! Alternate data streams such as `notes.txt:more`. Each one is a separate file outside the disk,
//! below `/streams/` by file number and name.

use super::file::{File, Want, CREATE, OPEN, OPEN_IF, OVERWRITE};
use super::*;
use crate::vfs::{Data, Id, Kind, Node};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Part<'a> {
    Whole,
    Bytes,
    Stream(&'a str),
    Folder,
    Hidden,
}

const HIDDEN: &[&str] = &[
    "$ATTRIBUTE_LIST",
    "$BITMAP",
    "$EA",
    "$EA_INFORMATION",
    "$FILE_NAME",
    "$INDEX_ROOT",
    "$LOGGED_UTILITY_STREAM",
    "$OBJECT_ID",
    "$REPARSE_POINT",
    "$SECURITY_DESCRIPTOR",
    "$STANDARD_INFORMATION",
    "$VOLUME_INFORMATION",
    "$VOLUME_NAME",
];

pub fn split_stream(p: &str) -> Result<(&str, Part<'_>), Out> {
    let bad = Err(Out::St(st::OBJECT_NAME_INVALID));
    let Some((path, rest)) = p.split_once(':') else { return Ok((p, Part::Whole)) };
    let (name, kind) = rest.split_once(':').unwrap_or((rest, "$DATA"));
    if rest.is_empty() || rest.contains('\\') || kind.is_empty() {
        return bad;
    }
    let part = match (name, kind.to_ascii_uppercase().as_str()) {
        ("", "$DATA") => Part::Bytes,
        (n, "$DATA") => Part::Stream(n),
        ("", "$INDEX_ALLOCATION") => Part::Folder,
        (n, "$INDEX_ALLOCATION") if n.eq_ignore_ascii_case("$I30") => Part::Folder,
        (_, "$INDEX_ALLOCATION") => return Err(Out::St(st::INVALID_PARAMETER)),
        (_, k) if HIDDEN.contains(&k) => Part::Hidden,
        _ => return bad,
    };
    Ok((path, part))
}

pub fn stream_owner(m: &Machine, id: Id) -> Option<Id> {
    let files = &m.sys.world.files;
    let dir = files.get(files.get(id)?.parent)?;
    if files.find("/streams") != Some(dir.parent) {
        return None;
    }
    std::str::from_utf8(&dir.name).ok()?.parse().ok()
}

pub fn streams_of(m: &Machine, id: Id, n: &Node) -> Bytes {
    let files = &m.sys.world.files;
    let mut list = vec![];
    if !n.is_dir() {
        list.push(("::$DATA".to_string(), about::sizes(n)))
    }
    for e in files.find(&format!("/streams/{id}")).map_or(vec![], |s| files.list(s)) {
        if let Some(x) = files.get(e.id) {
            list.push((format!(":{}:$DATA", String::from_utf8_lossy(&e.name)), about::sizes(x)))
        }
    }
    let mut b = Bytes::new();
    let count = list.len();
    for (i, (name, (len, all))) in list.into_iter().enumerate() {
        let t = to_wide(&name);
        let n = (24 + t.len()).next_multiple_of(8);
        let next = if i + 1 == count { 0 } else { n as u32 };
        let one = Bytes::new().u32(next).u32(t.len() as u32).u64(len).u64(all).raw(&t);
        b = b.raw(&if next == 0 { one } else { one.to(n) }.0)
    }
    b
}

/// Renames the stream `node`, which may also be the default stream `::$DATA`. Programs do that to
/// move their running image out of the way before they delete it.
pub fn rename(w: &mut Windows, m: &mut Machine, node: Id, name: &str, flags: u32, link: bool) -> Result<(), Out> {
    let owner = stream_owner(m, node);
    let file = owner.unwrap_or(node);
    let files = &m.sys.world.files;
    if files.get(file).is_none_or(|f| f.is_dir() && owner.is_none()) {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let new = match name[1..].split_once(':') {
        Some((_, kind)) if !kind.eq_ignore_ascii_case("$DATA") => return Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
        Some((n, _)) => n,
        None => &name[1..],
    };
    if link || !names::good_name(new) || new.contains('\\') || name == ":" {
        return Err(Out::St(st::OBJECT_NAME_INVALID));
    }
    let home = format!("/streams/{file}");
    let there = if new.is_empty() { Some(file) } else { files.find(&format!("{home}/{new}")) };
    if there == Some(node) {
        return Ok(());
    }
    if there.is_some() && flags & 1 == 0 {
        return Err(Out::St(st::OBJECT_NAME_COLLISION));
    }
    if there.and_then(|t| files.get(t)).is_some_and(|t| !t.is_empty()) {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    m.may_name()?;
    let files = &mut m.sys.world.files;
    let dir = files.put(&home, Node::dir(0))?;
    let old = files.get(node).unwrap().name.clone();
    if owner.is_some() && !new.is_empty() {
        files.rename(dir, &old, dir, new.as_bytes())?
    } else {
        let main = if owner.is_some() {
            files.unlink(dir, &old, false)?;
            node
        } else {
            if there.is_some() {
                files.unlink(dir, new.as_bytes(), false)?
            }
            let f = files.get(file).unwrap().clone();
            files.loose(Node { kind: Kind::File(Data::default()), ..f })
        };
        files.instead(file, main);
        let up = files.get(dir).unwrap().parent;
        files.rename(up, file.to_string().as_bytes(), up, main.to_string().as_bytes())?;
        if owner.is_none() {
            files.name(file, dir, new.as_bytes())
        }
        files.forget(file);
        let ids = Arc::make_mut(&mut w.file_ids);
        if let Some(id) = ids.remove(&file) {
            ids.insert(main, id);
        }
    }
    let end = if new.is_empty() { String::new() } else { format!(":{new}") };
    let other = |p: &str| format!("{}{end}", if owner.is_some() { p.rsplit_once(':').map_or(p, |p| p.0) } else { p });
    let all: Vec<u32> =
        w.objs.iter().filter(|(_, o)| matches!(&o.kind, Ob::File(f) if f.node() == Some(node))).map(|x| x.0).collect();
    for k in all {
        let f = w.file_mut(k);
        (f.nt, f.path) = (other(&f.nt).into(), other(&f.path).into())
    }
    w.notice_stream(m, node, watch::NEW_STREAM, watch::STREAM_NAME);
    w.notice_all(m);
    Ok(())
}

impl Windows {
    pub fn open_stream(
        &mut self,
        m: &mut Machine,
        id: Id,
        of: (String, String),
        stream: &str,
        want: &Want,
    ) -> Result<(File, u32), Out> {
        let (nt, shown) = (format!("{}:{stream}", of.0), format!("{}:{stream}", of.1));
        let access = self.file_access(m, id, want.access, want.options & 0x4000 != 0)?;
        let place = format!("/streams/{id}/{stream}");
        let have = m.sys.world.files.find(&place);
        let touched = access | if have.is_none() || !matches!(want.how, OPEN | OPEN_IF) { 2 } else { 0 };
        let (up, name) =
            m.sys.world.files.get(id).map(|n| (n.parent, n.name.clone())).ok_or(Out::St(st::FILE_INVALID))?;
        let (node, did) = match have {
            Some(_) if want.how == CREATE => return Err(Out::St(st::OBJECT_NAME_COLLISION)),
            None if matches!(want.how, OPEN | OVERWRITE) => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
            Some(n) => {
                self.may_touch(m, id, up, &name, touched, want.share)?;
                self.may_share(n, &shown, access, want.share, false)?;
                self.touches(m, id, touched)?;
                self.touches(m, n, touched)?;
                if matches!(want.how, OPEN | OPEN_IF) {
                    (n, OPEN)
                } else {
                    self.set_file_size(m, n, 0)?;
                    (n, 3)
                }
            }
            None => {
                self.file_access(m, id, 2, false)?;
                self.may_touch(m, id, up, &name, touched, want.share)?;
                self.touches(m, id, touched)?;
                m.may_name()?;
                let mut n = Node::new(Kind::File(Data::default()), root::ARCHIVE);
                n.times = [m.file_time(); 4];
                let n = m.sys.world.files.put(&place, n)?;
                self.touches(m, n, touched)?;
                self.notice_stream(m, n, watch::NEW_STREAM, watch::STREAM_NAME);
                self.notice_all(m);
                m.event(What::File { what: "created stream".into(), path: shown.as_str().into() });
                (n, CREATE)
            }
        };
        let mut f = File::disk(m, node, &shown, &nt, access, want.options);
        f.share = want.share;
        Ok((f, did))
    }
}
