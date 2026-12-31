//! Folders offered to a machine. It learns names and sizes and requests a file when the program
//! opens it, possibly long after the command has ended, so the names in an offer are recorded in the
//! home of pretend. Nothing else is ever handed out.

use crate::near::for_all;
use crate::random;
use crate::wall::{lexical, plain, real, why, Door, Wall};
use pretend_os::linux::root::{PRIVATE, SYSTEM};
use pretend_session::engine::home;
use pretend_session::look::b64;
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MOST: usize = 50_000;
const OLD: Duration = Duration::from_secs(60 * 24 * 3600);

pub struct Offer {
    pub root: PathBuf,
    pub at: String,
    /// Name, size, date and permissions.
    pub files: Vec<(String, u64, u64, u32)>,
    links: Vec<PathBuf>,
    pub more: bool,
}

impl Offer {
    pub fn new(
        root: &Path,
        at: String,
        first: Option<&Path>,
        without: Option<&Path>,
        door: Door,
    ) -> Result<Offer, String> {
        let root = std::fs::canonicalize(root).map_err(|e| format!("cannot read {}: {}", root.display(), why(&e)))?;
        let todo = first.map(|f| f.to_path_buf()).into_iter().chain([root.clone()]).collect();
        Offer::walk(root, at, todo, without, door, &|_| true)
    }

    /// The system files below the root folder of a Linux installation, libraries first.
    pub fn system(root: &Path, door: Door) -> Result<Offer, String> {
        let root = std::fs::canonicalize(root).map_err(|e| format!("cannot read {}: {}", root.display(), why(&e)))?;
        let mut dirs: Vec<&str> = SYSTEM.iter().map(|d| d.trim_start_matches('/')).collect();
        dirs.sort_by_key(|d| !d.contains("lib"));
        let todo: VecDeque<PathBuf> = dirs.into_iter().map(|d| root.join(d)).filter(|d| d.is_dir()).collect();
        let tops: Vec<PathBuf> = todo.iter().filter_map(|d| std::fs::canonicalize(d).ok()).collect();
        let private: Vec<PathBuf> = PRIVATE.iter().chain(&["/home", "/root"]).map(|p| root.join(&p[1..])).collect();
        // a link in a system folder can lead to anything below the root, even to the root itself
        let fits = |p: &Path| {
            let own = tops.iter().any(|t| p.starts_with(t)) || !tops.iter().any(|t| t.starts_with(p));
            own && !private.iter().any(|x| p.starts_with(x))
        };
        Offer::walk(root, "/".into(), todo, None, door, &fits)
    }

    fn walk(
        root: PathBuf,
        at: String,
        mut todo: VecDeque<PathBuf>,
        without: Option<&Path>,
        door: Door,
        fits: &dyn Fn(&Path) -> bool,
    ) -> Result<Offer, String> {
        let shared = for_all(&root);
        let mut o = Offer { root, at, files: vec![], links: vec![], more: false };
        let mut seen = HashSet::new();
        while let Some(dir) = todo.pop_front() {
            // each folder only once, so that links cannot form a cycle
            let whole = std::fs::canonicalize(&dir).ok().filter(|d| d.starts_with(&o.root) && fits(d));
            let Some(whole) = whole else { continue };
            let Ok(way) = dir.strip_prefix(&o.root).map(|w| w.to_string_lossy().replace('\\', "/")) else { continue };
            if !seen.insert(whole.clone()) {
                continue;
            }
            let mut list: Vec<_> = std::fs::read_dir(&dir).into_iter().flatten().flatten().collect();
            list.sort_by_key(|e| e.file_name());
            for e in list {
                let p = e.path();
                let Ok(mut m) = e.metadata() else { continue };
                if m.is_symlink() {
                    let Some((target, to)) = real(&p, &[]).ok().and_then(|r| Some((r.metadata().ok()?, r))) else {
                        continue;
                    };
                    if !to.starts_with(&o.root) {
                        if !shared || !target.is_file() || !for_all(&to) || !door.holds(&to) {
                            continue;
                        }
                        o.links.push(to)
                    } else if !fits(&to) || std::fs::read_link(&p).is_ok_and(|l| !fits(&lexical(&whole.join(l)))) {
                        continue;
                    }
                    m = target
                }
                if m.is_dir() {
                    todo.push_back(p)
                } else if m.is_file() && without.is_none_or(|w| w != p) {
                    if o.files.len() == MOST {
                        o.more = true;
                        return Ok(o);
                    }
                    let name = e.file_name().to_string_lossy().into_owned();
                    let time =
                        m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |t| t.as_secs());
                    let name = if way.is_empty() { name } else { format!("{way}/{name}") };
                    o.files.push((name, m.len(), time, mode(&m)))
                }
            }
        }
        Ok(o)
    }

    pub fn size(&self) -> u64 {
        self.files.iter().map(|f| f.1).sum()
    }

    pub fn give(&self) -> Result<Value, String> {
        let name = self.record(&offers())?;
        Ok(json!({"offer": name, "at": self.at, "from": plain(&self.root), "files": self.files, "more": self.more}))
    }

    /// Writes down what may be requested: the folder, files outside of it that links in it lead to, and all names.
    fn record(&self, offers: &Path) -> Result<String, String> {
        std::fs::create_dir_all(offers).map_err(|e| format!("cannot create {}: {}", offers.display(), why(&e)))?;
        let places: Vec<_> = [&self.root].into_iter().chain(&self.links).map(|p| p.to_string_lossy()).collect();
        let names: Vec<_> = self.files.iter().map(|f| &f.0[..]).collect();
        let note = places.join("\0") + "\0\0" + &names.join("\0");
        let mut same = None;
        for e in std::fs::read_dir(offers).into_iter().flatten().flatten() {
            let (p, Ok(m)) = (e.path(), e.metadata()) else { continue };
            let age = m.modified().ok().and_then(|t| t.elapsed().ok());
            if age.is_some_and(|a| a > OLD) {
                let _ = std::fs::remove_file(p);
            } else if m.len() == note.len() as u64 && std::fs::read(&p).is_ok_and(|b| b == note.as_bytes()) {
                same = e.file_name().into_string().ok().filter(|_| renew(&p)).or(same)
            }
        }
        if let Some(name) = same {
            return Ok(name);
        }
        let name = random::token()?;
        std::fs::write(offers.join(&name), note)
            .map_err(|e| format!("cannot write to {}: {}", offers.display(), why(&e)))?;
        Ok(name)
    }
}

fn mode(m: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o7777
    }

    #[cfg(not(unix))]
    {
        let _ = m;
        0o755
    }
}

/// An offer ends after some time without use.
fn renew(note: &Path) -> bool {
    std::fs::File::options().append(true).open(note).and_then(|f| f.set_modified(SystemTime::now())).is_ok()
}

fn offers() -> PathBuf {
    home().join("offers")
}

pub fn answer(l: &str, wall: Option<&Wall>) -> String {
    let v: Value = serde_json::from_str(l).unwrap_or_default();
    let id = v["want"]["id"].as_u64().unwrap_or(0);
    let begin = pretend_session::bring::ANSWER;
    match part(&offers(), &v["want"], wall) {
        Ok(b) => format!("{begin}{id},\"b64\":\"{}\"}}\n", b64(&b)),
        Err(e) => format!("{begin}{id},\"error\":{}}}\n", json!(e)),
    }
}

fn part(offers: &Path, w: &Value, wall: Option<&Wall>) -> Result<Vec<u8>, String> {
    const NEVER: &str = "it was never offered";
    const CHANGED: &str = "it was changed here in the meantime, open the program again";
    let name =
        w["offer"].as_str().filter(|o| o.len() == 32 && o.bytes().all(|c| c.is_ascii_hexdigit())).ok_or(NEVER)?;
    let note = offers.join(name);
    let text = std::fs::read_to_string(&note).ok();
    // older versions recorded only the folder, which is not enough to tell what was offered
    let (places, names) =
        text.as_deref().and_then(|t| t.split_once("\0\0")).ok_or("it is no longer offered, open the program again")?;
    let (root, links) = places.split_once('\0').unwrap_or((places, ""));
    renew(&note);
    let way = w["path"].as_str().filter(|p| !p.is_empty() && names.split('\0').any(|n| n == *p)).ok_or(NEVER)?;
    let no = |e: std::io::Error| why(&e);
    let real = std::fs::canonicalize(Path::new(root).join(way)).map_err(no)?;
    let linked = || links.split('\0').any(|l| Path::new(l) == real);
    if !real.starts_with(root) && !linked() || wall.is_some_and(|w| !Door::Agent(w).holds(&real)) {
        return Err("it lies outside of the folder that was offered".into());
    }
    let good = |m: std::fs::Metadata| m.is_file() && w["all"] == m.len();
    // checked before it is opened as well, because opening a named pipe waits for a writer
    if !good(real.metadata().map_err(no)?) {
        return Err(CHANGED.into());
    }
    let mut f = std::fs::File::open(&real).map_err(no)?;
    if !good(f.metadata().map_err(no)?) {
        return Err(CHANGED.into());
    }
    f.seek(SeekFrom::Start(w["from"].as_u64().unwrap_or(0))).map_err(no)?;
    let mut b = vec![];
    f.take(w["len"].as_u64().unwrap_or(0).min(64 << 20)).read_to_end(&mut b).map_err(no)?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_was_offered() {
        let base = std::env::temp_dir().join(format!("pretend-lend-{}", std::process::id()));
        std::fs::create_dir_all(base.join("own/deep")).unwrap();
        std::fs::create_dir_all(base.join("offers")).unwrap();
        for (n, t) in [("own/deep/a.txt", "abcdef"), ("own/b.txt", "b"), ("own/me.exe", "x"), ("secret", "s")] {
            std::fs::write(base.join(n), t).unwrap()
        }
        let own = std::fs::canonicalize(base.join("own")).unwrap();
        let names = |o: &Offer| o.files.iter().map(|f| f.0.clone()).collect::<Vec<_>>();
        assert_eq!(
            names(&Offer::new(&own, "C:/x".into(), None, Some(&own.join("me.exe")), Door::Shell).unwrap()),
            ["b.txt", "deep/a.txt"]
        );
        assert_eq!(
            names(&Offer::new(&own, "C:/x".into(), Some(&own.join("deep")), None, Door::Shell).unwrap()),
            ["deep/a.txt", "b.txt", "me.exe"]
        );

        for (n, t) in [("root/lib64/ld.so", "ld"), ("root/usr/lib/a.so", "a"), ("root/home/me/own.txt", "own")] {
            std::fs::create_dir_all(base.join(n).parent().unwrap()).unwrap();
            std::fs::write(base.join(n), t).unwrap()
        }
        let system = Offer::system(&base.join("root"), Door::Shell).unwrap();
        assert_eq!(names(&system), ["lib64/ld.so", "usr/lib/a.so"]);

        let offer = Offer::new(&own, "C:/x".into(), None, Some(&own.join("me.exe")), Door::Shell).unwrap();
        let name = &offer.record(&base.join("offers")).unwrap()[..];
        std::fs::write(base.join("own/later"), "l").unwrap();
        let ask = |offer: &str, path: &str, from: u64, all: u64, wall| {
            part(&base.join("offers"), &json!({"offer": offer, "path": path, "from": from, "len": 3, "all": all}), wall)
        };
        assert_eq!(ask(name, "deep/a.txt", 2, 6, None).unwrap(), b"cde");
        let itself = own.to_string_lossy();
        #[rustfmt::skip]
        let bad = [
            "../secret", "deep/../../secret", "", "/etc/passwd", "C:/Windows/win.ini", "b.txt:x", "none", "deep", "me.exe", "later", "./b.txt",
            "b.txt\0deep/a.txt", &itself,
        ];
        for bad in bad {
            assert_eq!(ask(name, bad, 0, 1, None).unwrap_err(), "it was never offered", "{bad}")
        }
        let whole = &system.record(&base.join("offers")).unwrap()[..];
        assert_eq!(ask(whole, "usr/lib/a.so", 0, 1, None).unwrap(), b"a");
        assert_eq!(ask(whole, "home/me/own.txt", 0, 3, None).unwrap_err(), "it was never offered");
        let old = "0123456789abcdef0123456789abcdef";
        std::fs::write(base.join("offers").join(old), own.to_string_lossy().as_bytes()).unwrap();
        assert!(ask(old, "b.txt", 0, 1, None).unwrap_err().contains("open the program again"));
        assert!(ask(name, "deep/a.txt", 0, 5, None).unwrap_err().contains("open the program again"));
        for bad in ["../own", "", "0123456789abcdef0123456789abcdee"] {
            assert!(ask(bad, "b.txt", 0, 1, None).is_err(), "{bad}")
        }
        let (nothing, all) = (Wall::new(None, &[]).unwrap(), Wall::new(Some(own.clone()), &[]).unwrap());
        assert!(ask(name, "b.txt", 0, 1, Some(&nothing)).is_err());
        assert!(ask(name, "b.txt", 0, 1, Some(&all)).is_ok());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_same_offer_is_recorded_once() {
        let base = std::env::temp_dir().join(format!("pretend-offers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("own")).unwrap();
        std::fs::write(base.join("own/a.txt"), "a").unwrap();
        let record = || {
            let o = Offer::new(&base.join("own"), "C:/x".into(), None, None, Door::Shell).unwrap();
            o.record(&base.join("offers")).unwrap()
        };
        let first = record();
        assert!(first.len() == 32 && first == record());
        std::fs::write(base.join("own/b.txt"), "b").unwrap();
        let second = record();
        assert_ne!(first, second);
        let f = std::fs::File::options().append(true).open(base.join("offers").join(&first)).unwrap();
        f.set_modified(SystemTime::now() - 2 * OLD).unwrap();
        drop(f);
        assert_eq!(record(), second);
        assert!(!base.join("offers").join(first).exists());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn system_folders_without_what_is_private() {
        let base = std::env::temp_dir().join(format!("pretend-system-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for n in ["usr/lib/ssl", "usr/share/zoneinfo/Etc", "etc/ssl/private", "etc/java", "home/me", "opt"] {
            std::fs::create_dir_all(base.join(n)).unwrap()
        }
        for n in ["usr/lib/a.so", "usr/share/zoneinfo/Etc/UTC", "etc/ssl/openssl.cnf", "etc/ssl/private/key"] {
            std::fs::write(base.join(n), "x").unwrap()
        }
        for n in ["etc/java/conf", "etc/machine-id", "home/me/own.txt", "opt/b.so"] {
            std::fs::write(base.join(n), "x").unwrap()
        }
        for (to, at) in [
            ("usr/lib", "lib"),
            ("../../../etc/ssl/openssl.cnf", "usr/lib/ssl/openssl.cnf"),
            ("../../../etc/ssl/private", "usr/lib/ssl/private"),
            ("../../etc/ssl", "usr/lib/tls"),
            ("../../etc/java", "usr/lib/java"),
            ("../../etc/machine-id", "usr/lib/machine-id"),
            ("../usr/share/zoneinfo/Etc/UTC", "etc/localtime"),
            ("../../../etc/localtime", "usr/share/zoneinfo/localtime"),
            ("../../home/me", "usr/lib/me"),
            ("../../opt/b.so", "usr/lib/b.so"),
            ("../..", "usr/lib/root"),
        ] {
            std::os::unix::fs::symlink(to, base.join(at)).unwrap()
        }
        let o = Offer::system(&base, Door::Shell).unwrap();
        let mut names: Vec<_> = o.files.iter().map(|f| &f.0[..]).collect();
        names.sort();
        let want = [
            "lib/a.so",
            "lib/b.so",
            "lib/java/conf",
            "lib/ssl/openssl.cnf",
            "lib/tls/openssl.cnf",
            "usr/share/zoneinfo/Etc/UTC",
        ];
        assert_eq!(names, want);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_named_pipe_is_not_opened() {
        let base = std::env::temp_dir().join(format!("pretend-pipe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("own")).unwrap();
        std::fs::write(base.join("own/a"), "").unwrap();
        let o = Offer::new(&base.join("own"), "/x".into(), None, None, Door::Shell).unwrap();
        let name = o.record(&base).unwrap();
        std::fs::remove_file(base.join("own/a")).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(base.join("own/a")).status().unwrap().success());
        let e = part(&base, &json!({"offer": name, "path": "a", "from": 0, "len": 0, "all": 0}), None).unwrap_err();
        assert!(e.contains("changed"), "{e}");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn links_to_other_products() {
        let base = std::env::temp_dir().join(format!("pretend-links-{}", std::process::id()));
        for (n, t) in
            [("Program Files/A/a.exe", "a"), ("Program Files/B/both.dll", "both"), ("Users/me/own.txt", "own")]
        {
            std::fs::create_dir_all(base.join(n).parent().unwrap()).unwrap();
            std::fs::write(base.join(n), t).unwrap()
        }
        let base = std::fs::canonicalize(&base).unwrap();
        let (a, b) = (base.join("Program Files/A"), base.join("Program Files/B"));
        for (from, to) in
            [(b.join("both.dll"), "both.dll"), (base.join("Users/me/own.txt"), "own.txt"), (b.clone(), "all")]
        {
            std::os::unix::fs::symlink(from, a.join(to)).unwrap()
        }
        let o = Offer::new(&a, "C:/Program Files/A".into(), None, None, Door::Shell).unwrap();
        let names: Vec<_> = o.files.iter().map(|f| &f.0[..]).collect();
        assert_eq!((names, &o.links), (vec!["a.exe", "both.dll"], &vec![b.join("both.dll")]));
        let wall = Wall::new(Some(a.clone()), &[]).unwrap();
        assert_eq!(Offer::new(&a, "C:/Program Files/A".into(), None, None, Door::Agent(&wall)).unwrap().files.len(), 1);
        let name = o.record(&base).unwrap();
        let ask = |path: &str, all: u64| {
            part(&base, &json!({"offer": name, "path": path, "from": 0, "len": 9, "all": all}), None)
        };
        assert_eq!((ask("both.dll", 4).unwrap(), ask("a.exe", 1).unwrap()), (b"both".to_vec(), b"a".to_vec()));
        assert!(ask("own.txt", 3).is_err() && ask("all/both.dll", 4).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
