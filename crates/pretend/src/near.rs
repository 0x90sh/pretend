//! The files beside a program that belong to it, as named by its own tables: imports, manifests,
//! .NET references, needed Linux libraries. A name that only occurs as text counts if it is a
//! library for the same processor.

use crate::lend::Offer;
use crate::wall::{holds_home, lexical, plain, reaches, Door};
use pretend_os::elf::Elf;
use pretend_os::pe::{self, Pe};
use pretend_os::windows::manifest::Manifest;
use pretend_os::windows::pick::foreign_there;
use pretend_session::meta::Meta;
use pretend_session::open::LOCAL;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MOST: usize = 20_000;

const MOST_READ: u64 = 512 << 20;
const MOST_FOLDERS: usize = 100;
const OWN: &str = "its folder";
const OUTSIDE: &str = "outside of the folders this server can access";
const ELSEWHERE: &str = "it is in a different place, --files INSIDE=LOCAL adds it";

type Folder = HashMap<String, String>;

fn key(n: &str, fold: bool) -> String {
    if fold {
        n.to_lowercase()
    } else {
        n.into()
    }
}

pub struct Near<'a> {
    door: Door<'a>,
    fold: bool,
    base: PathBuf,
    folders: HashMap<String, (PathBuf, Folder)>,
    have: BTreeSet<String>,
    room: u64,
    pub taken: Vec<(String, Vec<u8>, String)>,
    pub left: Vec<(String, &'static str)>,
    pub product: Option<(Offer, String)>,
}

impl<'a> Near<'a> {
    pub fn find(
        program: &Path,
        data: &[u8],
        have: impl IntoIterator<Item = String>,
        words: &[&str],
        room: u64,
        door: Door<'a>,
    ) -> Near<'a> {
        let fold = data.starts_with(b"MZ");
        let own = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let real = std::fs::canonicalize(program).ok();
        let base = real.as_deref().and_then(|p| p.parent()).unwrap_or(Path::new("")).to_path_buf();
        let have = have.into_iter().chain([own.clone()]).map(|n| key(&n, fold)).collect();
        let mut s =
            Near { door, fold, base, folders: HashMap::new(), have, room, taken: vec![], left: vec![], product: None };
        if real.is_none() || of_the_system(&s.base) {
            return s;
        }
        for w in words {
            s.told(w)
        }
        s.product = installed(&s.base).filter(|_| fold).filter(|(root, _)| door.holds(root)).and_then(|(root, at)| {
            let way = s.base.strip_prefix(&root).ok()?.join(&own);
            let place = format!("{at}/{}", way.display()).replace('/', "\\");
            Some((Offer::new(&root, at, Some(&s.base), real.as_deref(), door).ok()?, place))
        });
        if s.product.is_some() {
            s.beside_windows(data);
            return s;
        }
        if fold {
            s.windows(&own, data);
        } else if Elf::is_elf(data) {
            s.linux(program, data);
        }
        s
    }

    fn told(&mut self, w: &str) {
        let slashes = if self.fold { w.replace('\\', "/") } else { w.into() };
        let path = flat(&slashes);
        let Some(here) = self.door.here() else { return };
        let place = here.join(&slashes);
        if !reaches(&place, &here, std::slice::from_ref(&self.base)) {
            return;
        }
        let real = self.door.find(&place);
        if slashes.starts_with(['/', '\\']) || slashes.contains(':') || climbs(&path) {
            if real.is_ok_and(|p| p.is_file() && !of_the_system(&p)) && !of_the_system(Path::new(w)) {
                self.left.push((w.into(), ELSEWHERE))
            }
            return;
        }
        match real {
            Ok(p) if p.is_file() => {
                let from = if here == self.base { OWN.into() } else { plain(&here) };
                self.bring(path, &p, from, |_| true);
            }
            Err(None) => self.leave(path, OUTSIDE),
            _ => {
                self.take(&path, |_| true);
            }
        }
    }

    fn leave(&mut self, path: String, why: &'static str) {
        if self.have.insert(key(&path, self.fold)) {
            self.left.push((path, why))
        }
    }

    fn bring(&mut self, path: String, real: &Path, from: String, fits: impl Fn(&[u8]) -> bool) -> bool {
        if self.have.contains(&key(&path, self.fold)) {
            return false;
        }
        if real.metadata().map_or(u64::MAX, |m| m.len()) > self.room {
            self.leave(path, "too large");
            return false;
        }
        let Some(d) = std::fs::read(real).ok().filter(|d| fits(d)) else { return false };
        self.room = self.room.saturating_sub(d.len() as u64);
        self.have.insert(key(&path, self.fold));
        self.taken.push((path, d, from));
        true
    }

    /// The real path of a folder that the program names, if it belongs to what the program came with.
    fn place(&self, dir: &str) -> Result<PathBuf, Option<&'static str>> {
        if off(dir) {
            return Err(None);
        }
        let place = lexical(&self.base.join(dir));
        if !self.door.holds(&place) {
            return Err(Some(OUTSIDE));
        }
        let real = self.door.find(&place).map_err(|e| e.is_none().then_some(OUTSIDE))?;
        if !real.is_dir() {
            return Err(None);
        }
        if !together(&self.base, &place) || !together(&self.base, &real) {
            return Err(Some(ELSEWHERE).filter(|_| !of_the_system(&real)));
        }
        Ok(real)
    }

    fn folder(&mut self, dir: &str) -> &(PathBuf, Folder) {
        if !self.folders.contains_key(dir) {
            let found = match self.place(dir) {
                Ok(real) => {
                    let list = std::fs::read_dir(&real).into_iter().flatten().flatten().take(MOST);
                    let names = list
                        .filter(|e| e.file_type().is_ok_and(|t| !t.is_dir()))
                        .map(|e| e.file_name().to_string_lossy().into_owned());
                    (real, names.map(|n| (key(&n, self.fold), n)).collect())
                }
                Err(why) => {
                    if let Some(why) = why {
                        self.leave(format!("{dir}/"), why)
                    }
                    Default::default()
                }
            };
            self.folders.insert(dir.into(), found);
        }
        &self.folders[dir]
    }

    fn take(&mut self, path: &str, fits: impl Fn(&[u8]) -> bool) -> Option<&[u8]> {
        let path = flat(path);
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
        if self.have.contains(&key(&path, self.fold)) {
            return None;
        }
        let name = key(name, self.fold);
        let (place, names) = self.folder(dir);
        let (place, name) = (place.clone(), names.get(&name)?.clone());
        // a link may lead to a sibling, as with Linux libraries, but nowhere else
        let real = self.door.find(&place.join(&name)).ok()?;
        if !real.is_file() || !real.starts_with(&place) {
            return None;
        }
        let path = if dir.is_empty() { name } else { format!("{dir}/{name}") };
        self.bring(path, &real, OWN.into(), fits).then(|| &self.taken.last().unwrap().1[..])
    }

    fn windows(&mut self, own: &str, data: &[u8]) {
        let Ok(first) = Pe::read(data) else { return };
        let bits = first.runs_as();
        let fits = |d: &[u8]| Pe::read(d).is_ok_and(|p| p.bits == bits || p.il_only());
        let library =
            |d: &[u8]| Pe::read(d).is_ok_and(|p| p.il_only() || p.bits == bits && (p.is_dll() || p.is_dotnet()));
        let told = self.taken.len();
        let stem = own.rsplit_once('.').map_or(own, |x| x.0);
        for n in [format!("{own}.config"), format!("{stem}.runtimeconfig.json"), format!("{stem}.deps.json")] {
            self.take(&n, |_| true);
        }
        let side = self.take(&format!("{own}.manifest"), |_| true).map(|d| d.to_vec());
        side.iter().for_each(|m| self.manifest(m, "", &fits));
        let mut d = data.to_vec();
        for next in 0.. {
            let p = Pe::read(&d);
            if let Ok(p) = &p {
                p.manifest(&d).map(|m| m.to_vec()).iter().for_each(|m| self.manifest(m, "", &fits));
                for n in wanted(p, &d) {
                    self.take(&n, fits);
                }
            }
            if p.is_ok() || next > told {
                for n in spoken(&d, &["dll", "ocx", "pyd", "node", "drv", "ax", "cpl"], &self.folder("").1) {
                    self.take(&n, library);
                }
            }
            let Some(t) = self.taken.get(next) else { return };
            d = t.1.clone()
        }
    }

    fn beside_windows(&mut self, data: &[u8]) {
        let Some(windows) = self
            .base
            .ancestors()
            .map(|d| d.join("Windows"))
            .find(|w| self.door.holds(w) && w.join("System32/ntdll.dll").is_file())
        else {
            return;
        };
        let Some((o, _)) = &self.product else { return };
        let Ok(first) = Pe::read(data) else { return };
        let dir = if first.runs_as() == 64 { "System32" } else { "SysWOW64" };
        let fits = |d: &[u8]| Pe::read(d).is_ok_and(|p| p.bits == first.bits);
        let mut own: HashMap<String, PathBuf> = HashMap::new();
        for f in &o.files {
            own.entry(f.0.rsplit('/').next().unwrap_or(&f.0).to_lowercase()).or_insert_with(|| o.root.join(&f.0));
        }
        let (mut seen, mut todo, mut left) = (BTreeSet::new(), vec![data.to_vec()], MOST_READ);
        while let Some(d) = todo.pop() {
            let Ok(p) = Pe::read(&d) else { continue };
            for name in wanted(&p, &d) {
                let n = name.to_lowercase();
                if n.starts_with("api-ms-") || n.starts_with("ext-ms-") || !seen.insert(n.clone()) {
                    continue;
                }
                let there = windows.join(dir).join(&name);
                let file = match own.get(&n) {
                    Some(f) => f,
                    None if there.metadata().is_ok_and(|m| m.is_file() && m.len() <= MOST_READ)
                        && foreign_there(&there) =>
                    {
                        let Ok(real) = self.door.find(&there) else { continue };
                        if self.bring(format!("C:/Windows/{dir}/{name}"), &real, plain(&windows.join(dir)), fits) {
                            todo.push(self.taken.last().unwrap().1.clone())
                        }
                        continue;
                    }
                    None => continue,
                };
                let len = file.metadata().map_or(u64::MAX, |m| m.len());
                if len <= left {
                    left -= len;
                    todo.extend(std::fs::read(file))
                }
            }
        }
    }

    fn manifest(&mut self, d: &[u8], dir: &str, fits: &impl Fn(&[u8]) -> bool) {
        let Some(m) = Manifest::read(d) else { return };
        for f in m.files.iter().filter(|f| plain_name(f)) {
            self.take(&format!("{dir}{f}"), fits);
        }
        for (id, _) in m.needs.iter().filter(|n| plain_name(&n.0.name)) {
            for dir in [String::new(), format!("{}/", id.name)] {
                self.take(&format!("{dir}{}.dll", id.name), fits);
                let more = self
                    .take(&format!("{dir}{}.manifest", id.name), |d| Manifest::read(d).is_some())
                    .map(|d| d.to_vec());
                more.iter().for_each(|m| self.manifest(m, &dir, fits))
            }
        }
    }

    fn rooted(&mut self, program: &Path, data: &[u8], fits: &impl Fn(&[u8]) -> bool) {
        let Some(loader) = Elf::parse(Arc::new(data.to_vec())).ok().and_then(|e| e.interp()) else { return };
        let door = self.door;
        let below = |d: &Path, path: &str| {
            let short = flat(path);
            let first = short.split('/').next().unwrap_or("");
            // most folders do not even have the first name, and the real path is much slower to find
            if off(path) || first == ".." || !door.holds(d) || d.join(first).symlink_metadata().is_err() {
                return None;
            }
            door.find(&d.join(path.trim_start_matches('/'))).ok()
        };
        let mut beside: Vec<PathBuf> = std::fs::read_dir(&self.base)
            .into_iter()
            .flatten()
            .flatten()
            .take(MOST)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .collect();
        beside.sort();
        let around = self
            .base
            .ancestors()
            .filter(|d| d.parent().is_some() && (*d == self.base || !holds_home(d)))
            .map(|d| d.to_path_buf());
        let Some(root) = around.chain(beside).find(|d| below(d, &loader).is_some_and(|r| r.is_file())) else { return };
        let seen =
            root.strip_prefix(&self.base).map_or(plain(&root), |n| program.with_file_name(n).display().to_string());
        let from = format!("{seen} (--files /={seen} adds all of it)");
        let mut dirs: Vec<String> = vec![loader.rsplit_once('/').map_or("", |x| x.0).into()];
        for d in ["/lib", "/usr/lib", "/lib64", "/usr/lib64", "/lib32", "/usr/lib32", "/usr/local/lib"] {
            dirs.push(d.into());
            let list = door.find(&root.join(&d[1..])).into_iter().flat_map(std::fs::read_dir).flatten().flatten();
            let more = list.map(|e| e.file_name().to_string_lossy().into_owned());
            dirs.extend(more.filter(|n| n.contains("-linux")).map(|n| format!("{d}/{n}")))
        }
        // each folder is listed once, because a program can need thousands of names that are in none of them
        let mut places: HashMap<String, (PathBuf, HashSet<String>)> = HashMap::new();
        let mut get = |s: &mut Self, path: &str| {
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
            let (place, names) = places.entry(dir.into()).or_insert_with(|| {
                let place = below(&root, dir).unwrap_or_default();
                let list = std::fs::read_dir(&place).into_iter().flatten().flatten().take(MOST);
                let names = list.map(|e| e.file_name().to_string_lossy().into_owned()).collect();
                (place, names)
            });
            if !names.contains(name) {
                return false;
            }
            let real = door.find(&place.join(name)).ok().filter(|r| r.is_file() && r.starts_with(&root));
            real.is_some_and(|r| s.bring(path.into(), &r, from.clone(), fits))
        };
        get(self, &loader);
        let (mut next, mut d) = (self.taken.len(), data.to_vec());
        loop {
            if let Ok(e) = Elf::parse(Arc::new(d)) {
                let own: Vec<String> =
                    e.folders().into_iter().filter(|f| f.starts_with('/')).take(MOST_FOLDERS).collect();
                for n in needed(&e).iter().filter(|n| plain_name(n)) {
                    own.iter().chain(&dirs).any(|d| get(self, &format!("{d}/{n}")));
                }
            }
            let Some(t) = self.taken.get(next) else { return };
            next += 1;
            d = t.1.clone()
        }
    }

    fn linux(&mut self, program: &Path, data: &[u8]) {
        let fits = |d: &[u8]| {
            Elf::is_elf(d)
                && d.len() > 64
                && d[4..6] == data[4..6]
                && (d[16] == 3 || d[17] == 3)
                && d[18..20] == data[18..20]
        };
        self.rooted(program, data, &fits);
        let mut dirs: Vec<String> = vec![];
        let (mut next, mut d, mut own) = (self.taken.len(), data.to_vec(), String::new());
        loop {
            if let Ok(e) = Elf::parse(Arc::new(d)) {
                for f in e.folders() {
                    let Some(rest) = ["$ORIGIN", "${ORIGIN}"].iter().find_map(|o| f.strip_prefix(o)) else { continue };
                    let dir = flat(&format!("{own}{rest}/"));
                    if dirs.len() < MOST_FOLDERS && !dirs.contains(&dir) {
                        dirs.push(dir)
                    }
                }
                for n in needed(&e) {
                    if n.contains('/') {
                        if !n.starts_with('/') {
                            self.take(&n, fits);
                        }
                        continue;
                    }
                    for dir in &dirs {
                        self.take(&format!("{dir}{n}"), fits);
                    }
                }
                for dir in &dirs {
                    for n in spoken(&e.data, &["so"], &self.folder(dir.trim_end_matches('/')).1) {
                        self.take(&format!("{dir}{n}"), fits);
                    }
                }
            }
            let Some(t) = self.taken.get(next) else { return };
            next += 1;
            d = t.1.clone();
            own = t.0.rsplit_once('/').map_or(String::new(), |x| format!("{}/", x.0));
        }
    }
}

fn of_the_system(p: &Path) -> bool {
    let p = p.to_string_lossy().replace('\\', "/").to_lowercase();
    ["/usr/", "/lib", "/bin", "/sbin", "/etc/", "/proc/", "/sys/", "/dev/"].iter().any(|s| p.starts_with(s))
        || ["/system32", "/syswow64", "/winsxs/", "/microsoft.net/", ":/windows/"].iter().any(|s| p.contains(s))
}

pub fn for_all(p: &Path) -> bool {
    installed(p).is_some_and(|x| x.1.starts_with("C:/Program Files"))
}

fn installed(base: &Path) -> Option<(PathBuf, String)> {
    let t = plain(base).replace('\\', "/");
    let parts: Vec<&str> = t.split('/').collect();
    let is = |i: usize, n: &str| parts.get(i).is_some_and(|p| p.eq_ignore_ascii_case(n));
    let (n, at) = (0..parts.len()).find_map(|i| {
        if let Some(all) = ["Program Files", "Program Files (x86)"].into_iter().find(|n| is(i, n)) {
            return Some((i + 2, format!("C:/{all}/{}", parts.get(i + 1)?)));
        }
        // installed for one user; elsewhere in AppData personal files are around a program
        (is(i, "AppData") && is(i + 1, "Local") && is(i + 2, "Programs")).then_some(())?;
        Some((i + 4, format!("{LOCAL}/Programs/{}", parts.get(i + 3)?)))
    })?;
    Some((base.ancestors().nth(parts.len().checked_sub(n)?)?.to_path_buf(), at))
}

fn flat(p: &str) -> String {
    let mut v: Vec<&str> = vec![];
    for x in p.split('/').filter(|x| !matches!(*x, "" | ".")) {
        if x == ".." && v.last().is_some_and(|l| *l != "..") {
            v.pop();
        } else {
            v.push(x)
        }
    }
    let end = if p.ends_with('/') && !v.is_empty() { "/" } else { "" };
    v.join("/") + end
}

fn climbs(p: &str) -> bool {
    flat(p).split('/').next() == Some("..")
}

/// Whether a path of a Linux program would lead to a different drive or computer on Windows.
fn off(p: &str) -> bool {
    p.contains(['\\', ':'])
}

/// Whether a place belongs to the program in `base`: both are below a folder that does not hold unrelated things.
fn together(base: &Path, p: &Path) -> bool {
    p.starts_with(base) || base.ancestors().find(|a| p.starts_with(a)).is_some_and(|a| !holds_home(a))
}

/// The libraries that a file needs, each once. A small file can name the same one thousands of times.
fn needed(e: &Elf) -> Vec<String> {
    let mut seen = HashSet::new();
    e.needed().into_iter().filter(|n| seen.insert(n.clone())).collect()
}

fn plain_name(n: &str) -> bool {
    !n.is_empty() && !n.starts_with('.') && !n.contains(['/', '\\', ':', '\0'])
}

fn wanted(p: &Pe, d: &[u8]) -> BTreeSet<String> {
    // Windows appends .dll to a name without an extension
    let whole = |n: &str| if n.contains('.') { n.to_string() } else { format!("{n}.dll") };
    let mut v: Vec<String> = p.imports(d).iter().map(|i| whole(&i.dll)).collect();
    v.extend(p.exports(d).iter().filter_map(|e| Some(format!("{}.dll", e.forward.as_ref()?.rsplit_once('.')?.0))));
    if let Some(m) = p
        .offset(p.dirs[pe::DOTNET].rva)
        .filter(|_| p.is_dotnet())
        .and_then(|cli| Meta::read(d, cli, |rva| p.offset(rva)))
    {
        let (assemblies, files) = m.libraries();
        v.extend(assemblies.iter().flat_map(|n| [format!("{n}.dll"), format!("{n}.exe")]));
        v.extend(files.iter().flat_map(|n| [whole(n), format!("{n}.dll")]))
    }
    v.into_iter().filter(|n| plain_name(n)).collect()
}

/// The files of `there` whose names occur in the data as ANSI or UTF-16 text. A name starts at a
/// word boundary, so `a.dll` does not match in `data.dll`.
fn spoken(d: &[u8], endings: &[&str], there: &Folder) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if there.is_empty() {
        return out;
    }
    let mut left = 100_000;
    for (i, _) in d.iter().enumerate().filter(|x| *x.1 == b'.') {
        for step in [1, 2] {
            let at = |n: isize| {
                let k = i.checked_add_signed(n * step)?;
                let c = d.get(k).filter(|_| step == 1 || d.get(k + 1) == Some(&0))?;
                Some(*c).filter(|c| (0x20..0x7f).contains(c) && !b"\\/:*?\"<>|".contains(c))
            };
            let is = |e: &&&str| {
                e.bytes().enumerate().all(|(k, c)| at(k as isize + 1).is_some_and(|x| x.eq_ignore_ascii_case(&c)))
            };
            let Some(e) = endings.iter().find(is) else { continue };
            let digit = |n: isize| at(n).is_some_and(|c| c.is_ascii_digit());
            let mut end = e.len() as isize + 1;
            while *e == "so" && (digit(end) || at(end) == Some(b'.') && digit(end + 1)) {
                end += 1
            }
            if at(end).is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_') {
                continue;
            }
            left -= 1;
            if left == 0 {
                return out;
            }
            let mut from = 0;
            while from > -128 && at(from - 1).is_some() {
                from -= 1;
                if at(from - 1).is_none_or(|c| !c.is_ascii_alphanumeric() && !b"_-.".contains(&c)) {
                    let name: String = (from..end).filter_map(at).map(|c| c as char).collect();
                    out.extend(there.get(&key(&name, *e != "so")).cloned())
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wall::Wall;

    fn names(n: &[&str]) -> Folder {
        n.iter().map(|n| (n.to_lowercase(), n.to_string())).collect()
    }

    fn wide(t: &str) -> Vec<u8> {
        t.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
    }

    #[test]
    fn names_in_text() {
        let there = names(&["Plug.dll", "a.dll", "My Lib.dll", "note.txt", "readme.dll.txt", "vlc.exe"]);
        let find = |d: &[u8]| spoken(d, &["dll"], &there).into_iter().collect::<Vec<_>>();
        assert_eq!(find(b"x\0plug.DLL\0"), ["Plug.dll"]);
        assert_eq!(find(&wide("C:\\x\\PLUG.dll")), ["Plug.dll"]);
        assert_eq!(find(b"load My Lib.dll now"), ["My Lib.dll"]);
        assert_eq!(find(b"%s\\a.dll"), ["a.dll"]);
        assert!(find(b"data.dll\0plug.dllx\0note.txt\0vlc.exe\0readme.dll.txt").is_empty());
        let there: Folder = ["libA.so.1", "liba.so"].map(|n| (n.into(), n.into())).into();
        let find = |d: &[u8]| spoken(d, &["so"], &there).into_iter().collect::<Vec<_>>();
        assert_eq!(find(b"\0libA.so.1\0"), ["libA.so.1"]);
        assert_eq!(find(b"\0libA.so\0liba.so.1"), Vec::<String>::new());
        assert_eq!(find(b"/opt/liba.so"), ["liba.so"]);
        assert!(spoken(&b".dll".repeat(1 << 20), &["dll"], &names(&["a.dll"])).is_empty());
    }

    /// An x86-64 library with a loader and a dynamic table, whose tags are 1 for a needed file and 29 for a folder.
    fn elf(loader: &str, named: &[(u64, &str)]) -> Vec<u8> {
        let mut text = vec![0];
        let mut put = |t: &str| {
            let at = text.len() as u64;
            text.extend(t.bytes().chain([0]));
            at
        };
        let start = put(loader);
        let mut table: Vec<u64> = named.iter().flat_map(|(kind, t)| [*kind, put(t)]).collect();
        let (at, len) = (64 + 3 * 56, (table.len() as u64 + 4) * 8);
        let names = at + len;
        table.extend([5, names, 0, 0]);
        let segment = |kind: u64, at: u64, len: u64| [kind, at, at, at, len, len, 1];
        let whole = segment(1, 0, names + text.len() as u64);
        let heads = [whole, segment(2, at, len), segment(3, names + start, loader.len() as u64 + 1)].concat();
        let mut d = b"\x7fELF\x02\x01\x01".to_vec();
        d.resize(64, 0);
        (d[16], d[18], d[32], d[54], d[56]) = (3, 62, 64, 56, 3);
        d.extend(heads.iter().chain(&table).flat_map(|w| w.to_le_bytes()));
        d.extend(text);
        d
    }

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Dir {
            let d = std::env::temp_dir().join(format!("pretend-near-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Dir(d.canonicalize().unwrap())
        }

        fn put(&self, name: &str, d: &[u8]) -> PathBuf {
            let p = self.0.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, d).unwrap();
            p
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    type Found = (Vec<String>, Vec<(String, &'static str)>);
    fn find(program: &Path, words: &[&str], door: Door) -> Found {
        let n = Near::find(program, &std::fs::read(program).unwrap(), None, words, 1 << 20, door);
        (n.taken.into_iter().map(|t| t.0).collect(), n.left)
    }

    #[test]
    fn libraries_of_one_tree() {
        let d = Dir::new("tree");
        let library = elf("", &[(29, "$ORIGIN"), (1, "libdeep.so")]);
        d.put("app/lib/libown.so", &library);
        d.put("app/lib/libdeep.so", &elf("", &[]));
        d.put("app/bin/plugins/own.so", &elf("", &[]));
        d.put("app/bin/ld.so", &elf("", &[]));
        let table = [(29, "$ORIGIN/../lib"), (1, "libown.so"), (1, "plugins/own.so")];
        let program = d.put("app/bin/prog", &elf("./ld.so", &table));
        let all = ["./ld.so", "../lib/libown.so", "plugins/own.so", "../lib/libdeep.so"].map(String::from).to_vec();
        assert_eq!(find(&program, &[], Door::Shell), (all.clone(), vec![]));
        let whole = Wall::new(Some(d.0.join("app")), &[]).unwrap();
        assert_eq!(find(&program, &[], Door::Agent(&whole)).0, all);

        let program = d.put("fw/usr/bin/tool", &elf("/lib/ld.so", &[(29, "/own"), (1, "libc.so"), (1, "libx.so")]));
        for n in ["fw/lib/ld.so", "fw/lib/libc.so", "fw/own/libx.so"] {
            d.put(n, &elf("", &[]));
        }
        assert_eq!(find(&program, &[], Door::Shell).0, ["/lib/ld.so", "/lib/libc.so", "/own/libx.so"]);
        let twice = Elf::parse(Arc::new(elf("", &[(1, "b.so"), (1, "a.so"), (1, "b.so")]))).ok().unwrap();
        assert_eq!(needed(&twice), ["b.so", "a.so"]);
    }

    #[test]
    fn a_server_does_not_tell_what_exists_outside() {
        let d = Dir::new("server");
        let table = [(29, "$ORIGIN/../lib"), (1, "libown.so"), (1, "../key"), (1, "sub/../../key")];
        let program = d.put("app/bin/prog", &elf("/lib/ld.so", &table));
        let w = Wall::new(Some(d.0.join("app/bin")), &[]).unwrap();
        let key = d.0.join("app/key").display().to_string();
        let words = ["../key", &key, "sub/../../key"];
        let nothing_there = find(&program, &words, Door::Agent(&w));
        for n in ["app/key", "app/lib/ld.so", "app/lib/libown.so"] {
            d.put(n, &elf("", &[]));
        }
        assert_eq!(find(&program, &words, Door::Agent(&w)), nothing_there);
        assert_eq!(nothing_there, (vec![], vec![("../lib/".into(), OUTSIDE), ("../".into(), OUTSIDE)]));
        let (_, left) = find(&program, &[&key], Door::Shell);
        assert_eq!(left, [(key, ELSEWHERE)])
    }

    #[test]
    fn a_program_does_not_reach_the_whole_disk() {
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap();
        let home = std::fs::canonicalize(home).unwrap();
        let tool = home.join("samples/tool");
        for (p, belongs) in [("samples/tool/a", true), ("samples/lib", true), ("lib", false), ("", false)] {
            assert_eq!(together(&tool, &home.join(p)), belongs, "{p}")
        }
        assert!(together(&home, &home.join("lib")) && !together(&tool, home.parent().unwrap()));

        let mut n = Near::find(Path::new("no such file"), b"\x7fELF", None, &[], 0, Door::Shell);
        n.base = tool;
        assert!(n.folder("../..").1.is_empty());
        for far in [r"\\127.0.0.1\C$", "C:/Windows", r"sub\..\.."] {
            assert_eq!(n.place(far), Err(None), "{far}")
        }
        assert_eq!(n.left, [("../../".to_string(), ELSEWHERE)])
    }

    #[test]
    fn paths() {
        assert_eq!(flat("a/../b"), "b");
        assert_eq!(flat("lib/../../lib/x.so"), "../lib/x.so");
        assert_eq!((flat("./"), flat("/../lib/"), flat("x//y/")), ("".into(), "../lib/".into(), "x/y/".into()));
        assert!(!plain_name("..\\x.dll") && !plain_name("a/b") && !plain_name("C:x") && plain_name("Foo.Bar"));
    }
}
