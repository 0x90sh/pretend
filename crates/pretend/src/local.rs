//! Everything that touches files of the caller: options become JSON, and files are sent by content.

use crate::lend::Offer;
use crate::near::Near;
use crate::wall::{reaches, why, Door};
use pretend_session::acts::unquote;
use pretend_session::engine::MOST_FILE;
use pretend_session::look::{b64, unb64};
use pretend_session::say::short;
use pretend_session::table::{Cmd, Opt, Ty};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// The most one command can carry, with some room for its other options.
const MAX: u64 = MOST_FILE as u64 - (1 << 20);
const MOST: usize = 20_000;
/// A folder larger than this is not copied; the machine requests its files on demand.
const LARGE: u64 = 32 << 20;

fn name_of(p: &str) -> String {
    Path::new(p).file_name().map_or("file".into(), |n| n.to_string_lossy().into_owned())
}

fn whole(p: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(p).ok()
}

struct Bag<'a> {
    door: Door<'a>,
    room: u64,
    list: Vec<Value>,
}

impl Bag<'_> {
    fn load(&mut self, p: &Path, name: &str) -> Result<Vec<u8>, String> {
        let no = |e: std::io::Error| format!("cannot read {name}: {}", why(&e));
        if p.is_dir() {
            return Err(format!("{name} is a folder, not a file"));
        }
        // opening a named pipe waits for a writer. Only a shell passes one on purpose: `<(command)`
        if !self.door.shell() && std::fs::metadata(p).is_ok_and(|m| !m.is_file()) {
            return Err(format!("{name} is not a regular file"));
        }
        let mut d = vec![];
        // bounded, because a path like /dev/zero never ends
        std::fs::File::open(p).map_err(no)?.take(self.room + 1).read_to_end(&mut d).map_err(no)?;
        if d.len() as u64 > self.room {
            return Err(match self.room {
                MAX => format!("{name} is too large, the limit for one command is {} MB", MAX >> 20),
                _ => format!("{name} exceeds the limit of {} MB for all files of one command. A folder may be larger, it is not copied: --files 'C:\\Place=FOLDER'", MAX >> 20),
            });
        }
        self.room -= d.len() as u64;
        Ok(d)
    }

    fn file(&mut self, p: &str) -> Result<Vec<u8>, String> {
        if p != "-" || !self.door.shell() {
            let real = self.door.read(p)?;
            return self.load(&real, p);
        }
        let mut b = vec![];
        std::io::stdin().read_to_end(&mut b).map_err(|e| format!("cannot read standard input: {}", why(&e)))?;
        Ok(b)
    }

    fn bytes(&mut self, s: &str) -> Result<Value, String> {
        if let Some(p) = s.strip_prefix('@') {
            return Ok(json!({"b64": b64(&self.file(p)?)}));
        }
        if let Some(h) = s.strip_prefix("hex:") {
            let b = pretend_session::rules::unhex(h).ok_or(format!("{h:?} is not hex"))?;
            return Ok(json!({"b64": b64(&b)}));
        }
        if self.door.shell() {
            return Ok(json!({"b64": b64(&unquote(s)?)}));
        }
        Ok(json!({"text": s}))
    }

    fn set(&mut self, s: &str) -> Result<String, String> {
        match s.split_once("=@").filter(|(to, _)| to.starts_with("file:") || matches!(to.trim(), "input" | "stdin")) {
            Some((to, p)) => {
                Ok(format!("{to}=hex:{}", self.file(p.trim())?.iter().map(|b| format!("{b:02x}")).collect::<String>()))
            }
            None => Ok(s.into()),
        }
    }

    fn files(&mut self, s: &str, program: Option<&Path>) -> Result<(), String> {
        let from = self.list.len();
        // C:\a.txt=a.txt@2026-11-30, unless a file has that name
        let dated = s.rsplit_once('@').filter(|(_, d)| {
            d.len() >= 8 && d.starts_with(|c: char| c.is_ascii_digit()) && d.matches('-').count() == 2
        });
        let named = |s: &str| self.door.read(s.split_once('=').map_or(s, |x| x.1)).is_ok_and(|p| p.exists());
        let Some((rest, date)) = dated.filter(|d| !named(s) && named(d.0)) else { return self.add(s, program) };
        self.add(rest, program)?;
        for f in &mut self.list[from..] {
            if !f["offer"].is_null() {
                return Err(format!("{rest} is too large for a date, its files keep their own"));
            }
            f["date"] = date.into()
        }
        Ok(())
    }

    fn add(&mut self, s: &str, program: Option<&Path>) -> Result<(), String> {
        // INSIDE may name a server that only exists for the program. To look for a file there would contact it
        let far = |x: (&str, &str)| self.door.shell() && !reaches(Path::new(x.0), Path::new(""), &[]);
        let (inside, name, local) = match (s.split_once('='), self.door.read(s)) {
            (x, Ok(p)) if !x.is_some_and(far) && p.exists() => (name_of(s), s, p),
            (Some((i, l)), _) => (i.to_string(), l, self.door.read(l)?),
            (None, p) => (name_of(s), s, p?),
        };
        let real = whole(&local).unwrap_or_default();
        let own = program.and_then(whole).filter(|p| inside == name_of(s) && p.parent() == Some(&real));
        if program.is_some() && local.is_dir() {
            let at = if own.is_some() { String::new() } else { inside.clone() };
            let o = Offer::new(&local, at, None, own.as_deref(), self.door)?;
            if o.size() > LARGE || o.files.len() > MOST {
                self.list.push(o.give()?);
                return Ok(());
            }
        }
        let mut todo = vec![(if own.is_some() { String::new() } else { inside }, local.clone(), vec![])];
        while let Some((i, l, mut above)) = todo.pop() {
            if own.is_some() && whole(&l) == own {
                continue;
            }
            if !l.is_dir() {
                let name = if l == local { name.to_string() } else { l.display().to_string() };
                let d = self.load(&l, &name).map_err(|e| {
                    if s.contains(',') {
                        format!("{e}. To add several files: --files A=x --files B=y")
                    } else {
                        e
                    }
                })?;
                self.list.push(json!({"path": i, "b64": b64(&d)}));
                if self.list.len() > MOST {
                    return Err(format!("{name} exceeds the limit of 20,000 files for one command"));
                }
                continue;
            }
            let here = whole(&l).unwrap_or_default();
            if above.contains(&here) {
                continue;
            }
            above.push(here.clone());
            let mut list: Vec<_> = std::fs::read_dir(&l)
                .map_err(|e| format!("cannot read {}: {}", l.display(), why(&e)))?
                .flatten()
                .collect();
            list.sort_by_key(|e| e.file_name());
            if list.is_empty() && !i.is_empty() {
                self.list.push(json!({"path": i, "folder": true}))
            }
            for e in list {
                let n = e.file_name().to_string_lossy().into_owned();
                let to = if i.is_empty() { n } else { format!("{i}/{n}") };
                let Ok(t) = e.file_type() else { continue };
                if t.is_file()
                    || t.is_dir()
                    || t.is_symlink()
                        && self
                            .door
                            .find(&here.join(e.file_name()))
                            .is_ok_and(|p| p.starts_with(&real) && (p.is_file() || p.is_dir()))
                {
                    todo.push((to, e.path(), above.clone()))
                } else if t.is_symlink() {
                    self.list.push(json!({"path": to, "out": "a link that points outside of the folder"}))
                }
            }
        }
        Ok(())
    }
}

fn texts(v: &Value) -> Vec<String> {
    match v {
        Value::Array(l) => l.iter().flat_map(texts).collect(),
        Value::String(s) => vec![s.clone()],
        Value::Null => vec![],
        Value::Object(m) => m.iter().map(|(k, v)| format!("{k}={}", texts(v).join(","))).collect(),
        v => vec![v.to_string()],
    }
}

/// An option of a call. A check that reads the JSON on its own can take a value for missing that the command
/// then uses, so checks and commands both use this.
pub struct Given<'a> {
    opt: &'static Opt,
    name: &'a str,
    value: &'a Value,
}

impl Given<'_> {
    /// Whether this is the option `name`. A flag has to be on.
    pub fn is(&self, name: &str) -> bool {
        self.opt.name == name && (self.opt.ty != Ty::Flag || switch(self.value) == Some(true))
    }
}

pub fn options<'a>(c: &Cmd, given: &'a Map<String, Value>) -> Result<Vec<Given<'a>>, String> {
    let mut all = vec![];
    for (name, value) in given.iter().filter(|x| !x.1.is_null() && x.0 != "session") {
        let opt = c.opt(name).ok_or_else(|| c.unknown(name))?;
        let (good, takes) = match opt.ty {
            Ty::Flag => (switch(value).is_some(), "true or false"),
            Ty::File | Ty::Root | Ty::Save => (fits(opt.ty, value) && !texts(value).is_empty(), "a path"),
            Ty::Files => (fits(opt.ty, value), "a path"),
            Ty::Num => (fits(opt.ty, value), "a number"),
            Ty::Text | Ty::List | Ty::Bytes => (fits(opt.ty, value), "text"),
        };
        if !good {
            let shown = match value.as_array().map(|l| &l[..]) {
                Some([one]) => one,
                _ => value,
            };
            return Err(format!("{name} takes {takes}, not {}", short(&shown.to_string())));
        }
        all.push(Given { opt, name, value })
    }
    Ok(all)
}

/// Numbers are fine as text, because programs also give moments and addresses that way. `true` and `false`
/// are not: written out, they would be the names of files.
fn fits(ty: Ty, v: &Value) -> bool {
    let path = matches!(ty, Ty::File | Ty::Files | Ty::Root | Ty::Save);
    match v {
        Value::Null => true,
        Value::Bool(_) => false,
        Value::Number(_) => !path,
        Value::String(t) => !path || !t.is_empty(),
        Value::Array(l) => ty == Ty::List || l.iter().all(|v| fits(ty, v)),
        Value::Object(m) if ty == Ty::Files => m.values().all(|v| v.as_str().is_some_and(|t| !t.is_empty())),
        Value::Object(_) => !path,
    }
}

fn switch(v: &Value) -> Option<bool> {
    match &texts(v).last()?.to_lowercase()[..] {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub fn pack(c: &Cmd, given: &Map<String, Value>, door: Door) -> Result<(Value, Option<String>), String> {
    let mut a = Map::new();
    let mut save = None;
    let mut bag = Bag { door, room: MAX, list: vec![] };
    let known = options(c, given)?;
    if let Some(s) = given.get("session").filter(|s| !s.is_null()) {
        a.insert("session".into(), s.clone());
    }
    let mut program: Option<(PathBuf, Vec<u8>)> = None;
    for Given { opt: o, value: v, .. } in known.iter().filter(|x| x.opt.ty == Ty::File) {
        let p = texts(v).into_iter().next_back().unwrap_or_default();
        let d = bag.file(&p)?;
        let name = match c.name {
            _ if p != "-" => name_of(&p),
            "open" => if d.starts_with(b"MZ") { "stdin.exe" } else { "stdin" }.into(),
            _ => "stdin.py".into(),
        };
        a.insert(o.name.into(), json!({"name": name, "b64": b64(&d)}));
        if c.name == "open" && o.name == "file" && p != "-" {
            program = Some((door.read(&p)?, d))
        }
    }
    for Given { opt: o, name: k, value: v } in known {
        let one = || texts(v).into_iter().next_back().unwrap_or_default();
        let x = match o.ty {
            Ty::Text => json!(texts(v).join(" ")),
            Ty::Num => {
                let t = one().replace([',', '_'], "");
                match (pretend_session::expr::number(&t), t.parse::<f64>()) {
                    (Some(n), _) => json!(n),
                    (_, Ok(x)) if o.name == "time" && x >= 0.0 => json!(x),
                    _ => return Err(format!("{k} takes a number, not {t:?}")),
                }
            }
            Ty::Flag => json!(switch(v) == Some(true)),
            Ty::List if o.name == "set" => json!(texts(v).iter().map(|s| bag.set(s)).collect::<Result<Vec<_>, _>>()?),
            Ty::List => json!(texts(v)),
            Ty::Bytes => bag.bytes(&texts(v).join(" "))?,
            Ty::Files => {
                for s in texts(v) {
                    bag.files(&s, program.as_ref().map(|p| p.0.as_path()))?
                }
                continue;
            }
            Ty::File => continue,
            Ty::Root => {
                let p = one();
                let root = door.read(&p)?;
                // `linux` inside of the checked folder is preferred, and it may be a link
                if let Err(None) = door.find(&root.join("linux")) {
                    return Err(format!("{p}: linux in it leads outside of the folders this server can access"));
                }
                let root = pretend_session::engine::linux_root(&root)
                    .ok_or(format!("{p} is not the root folder of a Linux system, it has no lib, lib64 or usr/lib"))?;
                bag.list.push(Offer::system(&root, door)?.give()?);
                json!(true)
            }
            Ty::Save => {
                let p = one();
                // the new program is told its name, which its symbols are found by
                let name = p.rsplit(['/', '\\']).next().unwrap_or("").to_string();
                let folder = name.is_empty() || door.shell() && Path::new(&p).is_dir();
                save = Some(p);
                match c.name {
                    "clean" if folder => json!("/"),
                    "clean" => json!(name),
                    _ => json!(true),
                }
            }
        };
        a.insert(o.name.into(), x);
    }
    if let Some((p, d)) = program {
        let beside = bag
            .list
            .iter()
            .filter(|o| o["at"] == "")
            .flat_map(|o| o["files"].as_array().into_iter().flatten())
            .map(|f| &f[0]);
        let have: Vec<String> =
            bag.list.iter().map(|f| &f["path"]).chain(beside).filter_map(|p| p.as_str()).map(String::from).collect();
        let words: Vec<&str> =
            a.get("args").and_then(|w| w.as_array()).into_iter().flatten().filter_map(|w| w.as_str()).collect();
        let near = Near::find(&p, &d, have, &words, bag.room, door);
        if let Some((o, place)) =
            near.product.filter(|_| !a.contains_key("path") && bag.list.iter().all(|o| o["at"] != ""))
        {
            a.insert("path".into(), place.into());
            bag.list.push(o.give()?)
        }
        bag.list.extend(near.taken.iter().map(|(n, d, from)| json!({"path": n, "b64": b64(d), "found": from})));
        bag.list.extend(near.left.iter().map(|(n, why)| json!({"path": n, "out": why})))
    }
    if !bag.list.is_empty() {
        a.insert("files".into(), bag.list.into());
    }
    Ok((Value::Object(a), save))
}

pub fn store_picture(data: &mut Value) -> Result<String, String> {
    let name = data["raw"]["name"].as_str().unwrap_or("").to_string();
    if data["raw"]["kind"] != PNG
        || name.is_empty()
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-.".contains(c))
    {
        return Ok(String::new());
    }
    let folder = std::env::temp_dir().join("pretend");
    std::fs::create_dir_all(&folder)
        .map_err(|e| format!("cannot create {}: {}", folder.display(), crate::wall::why(&e)))?;
    let path = folder.join(name).display().to_string();
    let t = store(&path, data, Door::Shell)?;
    if let Some(d) = data.as_object_mut() {
        d.remove("raw");
        d.insert("path".into(), path.into());
    }
    Ok(t)
}

/// Stores an answer that comes in parts. Each part names the moment where the next one starts, and
/// `more` asks for it with the number of steps that are left.
pub fn store_parts(
    path: &str,
    args: &Value,
    first: &mut Value,
    mut more: impl FnMut(&Value) -> Result<Value, String>,
) -> Result<String, String> {
    let count = |d: &Value| d["steps"].as_u64().unwrap_or(0);
    let bytes = |d: &Value| d["raw"]["b64"].as_str().and_then(unb64).ok_or("this answer has no bytes to save");
    let failed = |e: std::io::Error| format!("cannot write {path}: {}", crate::wall::why(&e));
    let wish = args["count"].as_u64().unwrap_or(0);
    let mut f = std::fs::File::create(path).map_err(failed)?;
    let b = bytes(&*first)?;
    f.write_all(&b).map_err(failed)?;
    let (mut done, mut size, mut next) = (count(&*first), b.len() as u64, first["then"].clone());
    while done < wish && next.is_string() {
        let mut a = args.clone();
        (a["at"], a["count"]) = (next.clone(), (wish - done).into());
        let d = more(&a).map_err(|e| format!("{path} has {done} instructions, up to {next}. {e}"))?;
        let b = bytes(&d)?;
        f.write_all(&b).map_err(failed)?;
        if count(&d) == 0 {
            break;
        }
        (done, size, next) = (done + count(&d), size + b.len() as u64, d["then"].clone())
    }
    (first["steps"], first["then"]) = (done.into(), next.clone());
    if let Some(d) = first.as_object_mut() {
        d.remove("raw");
    }
    let end = next.as_str().map_or("up to the end of the run".into(), |n| format!("the next one is at {n}"));
    Ok(format!(
        "saved {} ({}) to {path}, one JSON object per line. {end}\n",
        pretend_session::say::some(done, "instruction"),
        pretend_session::say::size(size)
    ))
}

/// A file that gets longer while a command works. What is in it can be opened at any time.
pub struct Growing<'a> {
    path: &'a str,
    size: u64,
    failed: Option<String>,
}

impl Growing<'_> {
    pub fn new(path: &str) -> Growing<'_> {
        Growing { path, size: 0, failed: None }
    }

    pub fn add(&mut self, b: &[u8]) {
        if self.failed.is_some() {
            return;
        }
        let more = || std::fs::OpenOptions::new().append(true).open(self.path)?.write_all(b);
        let done = match self.size {
            n if n + b.len() as u64 > MAX => Err(format!("open takes files of up to {} MB", MAX >> 20)),
            0 => Door::Shell.write(self.path, b),
            _ => more().map_err(|e| format!("cannot write {}: {}", self.path, why(&e))),
        };
        match done {
            Ok(()) => self.size += b.len() as u64,
            Err(e) => self.failed = Some(e),
        }
    }

    pub fn told(&self) -> String {
        let (size, path) = (pretend_session::say::size(self.size), self.path);
        match &self.failed {
            None => format!("saved {size} to {path}\n"),
            Some(e) if self.size == 0 => format!("NOT SAVED: {e}\n"),
            Some(e) => format!("NOT SAVED: the last functions. {path} has {size}, and {e}\n"),
        }
    }

    /// What is left of a command that failed.
    pub fn rest(&self) -> String {
        match self.size {
            0 => String::new(),
            _ => format!("\n{} has the functions that were ready up to then", self.path),
        }
    }
}

pub const PNG: &str = "image/png";
pub fn store(path: &str, data: &Value, door: Door) -> Result<String, String> {
    let raw = &data["raw"];
    let b = raw["b64"]
        .as_str()
        .and_then(unb64)
        .ok_or("this answer has no bytes to save. Use x:ADDR:N, file:, output, picture or dump:")?;
    let list = |k: &str| raw[k].as_array().into_iter().flatten();
    let name = |x: &Value| match x["name"].as_str() {
        Some(n) if !matches!(n, "" | "." | "..") && !n.contains(['/', '\\', ':']) => Ok(n.to_string()),
        n => Err(format!("{:?} is not a name for a file", n.unwrap_or(""))),
    };
    let folder = raw["folder"] == true;
    let path = if folder { Path::new(path).join(name(raw)?).display().to_string() } else { path.to_string() };
    let near = |n: &str| Path::new(&path).with_file_name(n).display().to_string();
    // in the folder of the old program, names that were not typed are those of its own files: all of them if only a
    // folder was named, otherwise those from the first library on
    let mut own = if folder { vec![path.clone()] } else { vec![] };
    for x in list("beside").skip_while(|x| !folder && !list("more").any(|m| m["name"] == x["name"])) {
        own.push(near(&name(x)?))
    }
    if let Some(p) = own.iter().find(|p| door.read(p).is_ok_and(|p| p.exists())) {
        let other = if door.shell() { "--save FOLDER/ with a new folder" } else { "file=FOLDER/ with an empty folder" };
        return Err(format!(
            "{p} exists already and may be an original, so nothing was written. {other} takes all files"
        ));
    }
    if let Some(p) = Path::new(&path).parent().filter(|_| folder && door.shell()) {
        std::fs::create_dir_all(p).map_err(|e| format!("cannot create {}: {}", p.display(), why(&e)))?
    }
    door.write(&path, &b)?;
    let mut names = vec![];
    for x in list("beside") {
        let Some(b) = x["b64"].as_str().and_then(unb64) else { continue };
        let n = name(x)?;
        door.write(&near(&n), &b)?;
        names.push(n)
    }
    let more = if names.is_empty() { String::new() } else { format!(", with {} beside it", names.join(", ")) };
    Ok(format!("saved {} to {path}{more}\n", pretend_session::say::size(b.len() as u64)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wall::Wall;
    use pretend_session::table::find;

    fn packed(cmd: &str, given: Value, door: Door) -> Result<Value, String> {
        pack(find(cmd).unwrap(), given.as_object().unwrap(), door).map(|x| x.0)
    }

    #[test]
    fn a_file_that_grows_has_all_parts() {
        let p = std::env::temp_dir().join(format!("pretend-grows-{}", std::process::id()));
        let path = p.display().to_string();
        std::fs::write(&p, b"something longer from before").unwrap();
        let mut g = Growing::new(&path);
        assert!(g.rest().is_empty());
        g.add(b"ab");
        g.add(b"c");
        assert_eq!(std::fs::read(&p).unwrap(), b"abc");
        assert!(g.told().starts_with("saved 3 bytes to ") && g.rest().contains(&path), "{}", g.told());
        std::fs::remove_file(&p).unwrap();
        g.add(b"d");
        g.add(b"e");
        assert!(g.told().contains("NOT SAVED: the last functions") && !p.exists(), "{}", g.told())
    }

    #[test]
    fn a_wrong_kind_of_value_is_no_name() {
        for (cmd, given, says) in [
            ("teach", json!({"file": false}), "file takes a path, not false"),
            ("teach", json!({"file": [false]}), "file takes a path, not false"),
            ("teach", json!({"file": []}), "file takes a path, not []"),
            ("teach", json!({"file": 5}), "file takes a path, not 5"),
            ("teach", json!({"file": {"a": "b"}}), "file takes a path"),
            ("teach", json!({"source": false}), "source takes text, not false"),
            ("look", json!({"save": false}), "save takes a path, not false"),
            ("open", json!({"root": true}), "root takes a path, not true"),
            ("open", json!({"files": ["a", false]}), "files takes a path"),
            ("open", json!({"files": {"C:\\a": null}}), "files takes a path"),
            ("open", json!({"files": [""]}), "files takes a path"),
            ("open", json!({"stdin": false}), "stdin takes text, not false"),
            ("open", json!({"args": false}), "args takes text, not false"),
            ("open", json!({"trust": "maybe"}), "trust takes true or false, not \"maybe\""),
            ("open", json!({"trust": []}), "trust takes true or false, not []"),
            ("run", json!({"hit": true}), "hit takes a number, not true"),
        ] {
            let e = packed(cmd, given.clone(), Door::Shell).unwrap_err();
            assert!(e.contains(says), "{given}: {e}")
        }
    }

    #[test]
    fn a_folder_takes_all_files_and_never_replaces_one() {
        let folder = std::env::temp_dir().join(format!("pretend-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let to = format!("{}/", folder.display());
        let told = |to: &str| packed("clean", json!({"save": to}), Door::Shell).unwrap()["save"].clone();
        assert_eq!((told(&to), told("out/new.exe")), (json!("/"), json!("new.exe")));
        let file = |n: &str, t: &str| json!({"name": n, "b64": b64(t.as_bytes())});
        let mut raw = file("app.exe", "new");
        raw["folder"] = true.into();
        raw["beside"] = json!([file("app.h", "h"), file("lib.dll", "library"), file("lib.h", "h")]);
        raw["more"] = json!([{"name": "lib.dll", "of": 1}]);
        let mut data = json!({"raw": raw});
        store(&to, &data, Door::Shell).unwrap();
        assert_eq!(std::fs::read(folder.join("lib.dll")).unwrap(), b"library");
        assert_eq!(std::fs::read(folder.join("app.exe")).unwrap(), b"new");
        assert!(store(&to, &data, Door::Shell).unwrap_err().contains("nothing was written"));
        assert_eq!(told(&folder.display().to_string()), json!("/"));

        let w = Wall::new(Some(folder.clone()), &[]).unwrap();
        assert!(store("sub/", &data, Door::Agent(&w)).unwrap_err().contains("there is no folder"));
        std::fs::create_dir(folder.join("sub")).unwrap();
        store("sub/", &data, Door::Agent(&w)).unwrap();
        assert_eq!(std::fs::read(folder.join("sub").join("lib.dll")).unwrap(), b"library");
        assert!(store("sub/", &data, Door::Agent(&w)).unwrap_err().contains("nothing was written"));

        // only the name of the first file was typed
        data["raw"]["folder"] = false.into();
        let other = folder.join("other.exe").display().to_string();
        for old in ["lib.dll", "lib.h"] {
            let e = store(&other, &data, Door::Shell).unwrap_err();
            assert!(e.contains(&format!("{old} exists already")) && !folder.join("other.exe").exists(), "{e}");
            std::fs::remove_file(folder.join(old)).unwrap()
        }
        store(&other, &data, Door::Shell).unwrap();
        for k in ["beside", "more"] {
            let i = (k == "beside") as usize;
            data["raw"][k][i]["name"] = "../lib.dll".into()
        }
        assert!(store(&other, &data, Door::Shell).unwrap_err().contains("is not a name for a file"));
        std::fs::remove_dir_all(&folder).unwrap()
    }

    #[test]
    fn values_of_programs_and_shells() {
        let is = |cmd: &str, given: Value, want: Value| {
            assert_eq!(packed(cmd, given, Door::Shell).unwrap(), want);
        };
        is(
            "run",
            json!({"until": [4198400], "hit": "2", "at": 5000}),
            json!({"until": ["4198400"], "hit": 2, "at": "5000"}),
        );
        is("run", json!({"guess": ["true"], "set": {"eax": 5}}), json!({"guess": true, "set": ["eax=5"]}));
        is(
            "open",
            json!({"args": ["-n", 5, true], "env": {"A": true}}),
            json!({"args": ["-n", "5", "true"], "env": ["A=true"]}),
        );
        is(
            "open",
            json!({"trust": "False", "raw": 1, "admin": "no", "files": []}),
            json!({"trust": false, "raw": true, "admin": false}),
        );
        is("teach", json!({"session": "s1", "file": null, "forget": "all"}), json!({"session": "s1", "forget": "all"}))
    }

    #[test]
    fn a_system_inside_of_a_folder_can_be_a_link() {
        let d = std::env::temp_dir().join(format!("pretend-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("work/box")).unwrap();
        std::fs::create_dir_all(d.join("other/lib")).unwrap();
        let (to, at) = (d.join("other"), d.join("work").join("box").join("linux"));
        #[cfg(unix)]
        std::os::unix::fs::symlink(to, at).unwrap();
        #[cfg(windows)]
        std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).args([at, to]).output().unwrap();
        let w = Wall::new(Some(d.join("work")), &[]).unwrap();
        let e = packed("open", json!({"root": "box"}), Door::Agent(&w)).unwrap_err();
        let _ = std::fs::remove_dir_all(&d);
        assert!(e.contains("outside of the folders"), "{e}")
    }

    #[cfg(unix)]
    #[test]
    fn a_server_reads_only_regular_files() {
        let w = Wall::new(None, &["/dev".into()]).unwrap();
        assert!(packed("name", json!({"from": "null"}), Door::Agent(&w)).unwrap_err().contains("not a regular file"));
        packed("name", json!({"from": "/dev/null"}), Door::Shell).unwrap();
    }
}
