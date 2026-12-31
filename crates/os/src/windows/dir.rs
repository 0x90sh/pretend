//! Directory listings, and names with wildcards as Windows compares them.

use super::about::{attributes, file_id, sizes};
use super::file::{Body, Dev};
use super::*;
use crate::vfs::{Id, Node};
use pretend_keep::Keep;

#[derive(Keep)]
pub struct Listing {
    pub names: Vec<(String, String, Id)>,
}

/// Matches a name against a pattern. Besides `*` and `?` there are `<`, `>` and `"`, which Win32
/// substitutes for the DOS forms of `*.`, `?` and `.`.
pub fn fits(pattern: &str, name: &str) -> bool {
    let up = |s: &str| -> Vec<char> { s.chars().flat_map(|c| c.to_uppercase()).collect() };
    let (p, n) = (up(pattern), up(name));
    let slide = |mut at: Vec<bool>, left: &[char]| {
        for i in 0..p.len() {
            let free = match p[i] {
                '*' | '<' => true,
                '>' => left.first().is_none_or(|c| *c == '.'),
                '"' => left.is_empty(),
                _ => false,
            };
            if at[i] && free {
                at[i + 1] = true
            }
        }
        at
    };
    let mut at = vec![false; p.len() + 1];
    at[0] = true;
    at = slide(at, &n);
    for (k, c) in n.iter().enumerate() {
        let last_dot = *c == '.' && !n[k + 1..].contains(&'.');
        let mut next = vec![false; p.len() + 1];
        for i in (0..p.len()).filter(|i| at[*i]) {
            match p[i] {
                '*' => next[i] = true,
                '<' if last_dot => next[i + 1] = true,
                '<' => next[i] = true,
                '?' => next[i + 1] = true,
                '>' => next[i + 1] |= *c != '.' || k + 1 == n.len(),
                '"' => next[i + 1] |= *c == '.',
                x => next[i + 1] |= x == *c,
            }
        }
        at = slide(next, &n[k + 1..]);
    }
    at[p.len()]
}

fn entry(class: u32, name: &str, short: &str, id: Id, n: &Node) -> Option<Bytes> {
    let t = to_wide(name);
    let (len, all) = sizes(n);
    let time = |i: usize| filetime(if n.times[i] == 0 { root::INSTALLED } else { n.times[i] });
    let head = || {
        let b = [3, 0, 1, 2].iter().fold(Bytes::new().u64(0), |b, i| b.u64(time(*i)));
        b.u64(len).u64(all).u32(attributes(n)).u32(t.len() as u32)
    };
    let short = |b: Bytes| {
        let t = to_wide(short);
        let end = b.0.len() + 26;
        b.u8(t.len() as u8).u8(0).raw(&t).to(end)
    };
    let number = file_id(id);
    let b = match class {
        1 => head(),
        2 => head().u32(links::tag(n)),
        3 => short(head().u32(links::tag(n))),
        12 => Bytes::new().u64(0).u32(t.len() as u32),
        37 => short(head().u32(links::tag(n))).u16(0).u64(number),
        38 => head().u32(links::tag(n)).u32(0).u64(number),
        60 => head().u32(links::tag(n)).u32(0).u64(number).u64(0),
        63 => short(head().u32(links::tag(n)).u32(0).u64(number).u64(0)),
        78 => head().u32(links::tag(n)).u32(0).u64(number),
        79 => short(head().u32(links::tag(n)).u32(0).u64(number)),
        80 => head().u32(links::tag(n)).u32(0).u64(number).u64(number).u64(0),
        81 => short(head().u32(links::tag(n)).u32(0).u64(number).u64(number).u64(0)),
        _ => return None,
    };
    Some(b.raw(&t))
}

/// Lists a directory. `flags`: 1 restarts the scan, 2 returns a single entry.
pub fn query(w: &mut Windows, m: &mut Machine, a: &A, flags: u32) -> R {
    let [h, event, apc, context, iosb, buf, size, class, _, pattern, ..] = *a;
    let (class, size) = (class as u32, size as u32 as usize);
    let (id, f) = w.file(m, h, 1)?;
    let f = f.clone();
    // 50 is `FileIdGlobalTxDirectoryInformation`
    if !matches!(class, 1..=3 | 12 | 37 | 38 | 50 | 60 | 63 | 78..=81) {
        return Err(Out::St(st::INVALID_INFO_CLASS));
    }
    let r = w.begin(m, id, event, apc, context, iosb)?;
    let first = f.listing.is_none();
    if first || flags & 1 != 0 && pattern != 0 {
        let p = if pattern == 0 { String::new() } else { text(m, pattern)? };
        if p.contains(['\\', '/', ':', '|']) || p.chars().any(|c| c < ' ') {
            return Err(Out::St(st::OBJECT_NAME_INVALID));
        }
        let p = if p.is_empty() { "*".to_string() } else { p };
        let list = match f.body {
            Body::Disk(n) => names_of(m, n, w.own_folder(m, n))?,
            Body::Dev(Dev::Pipes) => w.pipe_names().into_iter().map(|n| (n, String::new(), 0)).collect(),
            _ => return Err(Out::St(st::INVALID_PARAMETER)),
        };
        let wanted = |(n, short, _): &(String, String, Id)| {
            fits(&p, if n == ".." { "." } else { n }) || !short.is_empty() && fits(&p, short)
        };
        let names = list.into_iter().filter(wanted).collect();
        let f = w.file_mut(id);
        (f.listing, f.pos) = (Some(Arc::new(Listing { names })), 0);
    }
    let f = w.file_mut(id);
    if flags & 1 != 0 {
        f.pos = 0
    }
    let (list, mut at) = (f.listing.clone().unwrap(), f.pos as usize);
    let mut out = Bytes::new();
    let (mut last, mut cut) = (0, false);
    let plain = Node::file(vec![], 0x80);
    while at < list.names.len() {
        let (name, short, node) = &list.names[at];
        let n = if *node == 0 { Some(&plain) } else { m.sys.world.files.get(*node) };
        let Some(n) = n else {
            at += 1;
            continue;
        };
        let Some(e) = entry(class, name, short, *node, n) else {
            return unknown(format!("unsupported directory information class {class}"));
        };
        let start = out.0.len().next_multiple_of(8);
        if start + e.0.len() > size {
            if out.0.is_empty() {
                out = e;
                out.0.truncate(size);
                cut = true;
                at += 1
            }
            break;
        }
        if start > 0 {
            out.put32(last, (start - last) as u32)
        }
        out = out.to(start).raw(&e.0);
        last = start;
        at += 1;
        if flags & 2 != 0 {
            break;
        }
    }
    if out.0.is_empty() {
        return Err(Out::St(if first { st::NO_SUCH_FILE } else { st::NO_MORE_FILES }));
    }
    m.cpu.write(buf, &out.0)?;
    w.file_mut(id).pos = at as u64;
    let s = if cut { st::BUFFER_OVERFLOW } else { st::SUCCESS };
    let (pid, tid) = (m.pid(), m.tid());
    w.end_io(m, &r, pid, tid, s, out.0.len() as u64, false);
    Ok(s)
}

fn names_of(m: &Machine, dir: Id, own: Option<Id>) -> Result<Vec<(String, String, Id)>, Out> {
    let files = &m.sys.world.files;
    let n = files.get(dir).filter(|n| n.is_dir()).ok_or(Out::St(st::INVALID_PARAMETER))?;
    let name = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let mut list: Vec<(String, String, Id)> =
        files.list(dir).iter().map(|e| (name(&e.name), name(&e.short), e.id)).collect();
    for e in own.map_or(vec![], |own| files.list(own)) {
        let new = name(&e.name);
        list.retain(|x| !x.0.eq_ignore_ascii_case(&new));
        list.push((new, name(&e.short), e.id))
    }
    // NTFS sorts names by their upper case form
    list.sort_by_cached_key(|x| x.0.to_uppercase().encode_utf16().collect::<Vec<_>>());
    if n.parent != crate::vfs::ROOT {
        list.insert(0, ("..".into(), String::new(), n.parent));
        list.insert(0, (".".into(), String::new(), dir))
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::fits;

    #[test]
    fn wildcards() {
        for (p, n, yes) in [
            ("*", "a.b.c", true),
            ("*.txt", "Notes.TXT", true),
            ("*.txt", "notes.txt.bak", false),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("<.TXT", "a.b.txt", true),
            ("<\"*", "readme", true),
            ("<\"*", "readme.md", true),
            ("ab>>>", "ab", true),
            ("ab>>>", "abcd", true),
            ("ab>>>", "abcdef", false),
            ("", "", true),
            ("<", "abc", true),
            ("<", "a.txt", false),
            ("<", "a.", true),
            ("<.b<", "a.b.txt", false),
            (">>>", "a.", true),
            (">>>", "..", false),
            ("><", "a.b", false),
            ("<>", "a.b", true),
        ] {
            assert_eq!(fits(p, n), yes, "{p} {n}")
        }
    }
}
