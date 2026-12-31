//! The cache service of WinINet. What `URLDownloadToFile`, `InternetOpenUrl` and the like load is
//! in files below `INetCache`; this service keeps their index and the persistent cookies, and
//! `wininet.dll` does the rest.

mod cookies;
mod lists;

use super::rpc::{In, Ndr, No, Service};
use super::*;
use crate::event::What;
pub use cookies::Cookie;

pub const CACHE: Service = Service {
    id: "cad784cb-4c1b-4d96-b8f7-4716b568b13c",
    name: "WinINet cache",
    port: "webcache_{031b98cf-4a69-4c31-ab42-fd9b3c199407}_*",
    call,
};

#[derive(Clone, Keep)]
struct Place {
    name: String,
    folder: String,
}

#[derive(Clone, Keep)]
struct Own {
    texts: [String; 4],
    room: u64,
    options: u32,
}

#[derive(Clone, Default, Keep)]
struct Entry {
    id: u64,
    kind: u32,
    uses: u32,
    hits: u32,
    size: u64,
    /// Last read, added, created, expires, modified on the server, revalidate after.
    times: [u64; 6],
    exempt: u32,
    texts: [Option<String>; 4],
    data: [Vec<u8>; 3],
    gone: bool,
    groups: Vec<u64>,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    count: u64,
    taken: u64,
    places: Vec<Place>,
    owns: Vec<Own>,
    entries: BTreeMap<(u32, String), Entry>,
    groups: BTreeMap<u64, lists::Group>,
    stores: Vec<((u32, String), BTreeMap<String, lists::Kept>)>,
    folders: u32,
    cookies: Vec<Cookie>,
    page: Option<u32>,
}

#[derive(Clone, Debug, Keep)]
pub enum Open {
    Place(u32),
    Table,
    Cookies,
    Store(u32),
    List(Vec<u64>),
}

mod no {
    pub const FILE: u32 = 0x8007_0002;
    pub const USED: u32 = 0x8007_0020;
    pub const OTHER: u32 = 0x8007_0057;
    pub const MORE: u32 = 0x8007_0103;
}

const MOST_OWNS: usize = 1000;
const MOST: usize = 0x1_0000;
const MOST_BYTES: u64 = 256 << 20;
/// `STICKY_CACHE_ENTRY`: stays when room is made.
const STICKY: u32 = 4;
const FOLDERS: u32 = 4;

fn wide(a: &mut In) -> Result<Option<String>, No> {
    Ok(if a.ptr()? { Some(a.text()?) } else { None })
}

fn bytes(a: &mut In) -> Result<Vec<u8>, No> {
    let b = if a.ptr()? {
        let n = a.u32()? as usize;
        a.raw(n)?
    } else {
        vec![]
    };
    if a.u32()? as usize != b.len() {
        Err(No::Garbled)
    } else {
        Ok(b)
    }
}

fn time(a: &mut In) -> Result<u64, No> {
    Ok(a.u32()? as u64 | (a.u32()? as u64) << 32)
}

fn put_time(o: Ndr, t: u64) -> Ndr {
    o.u32(t as u32).u32((t >> 32) as u32)
}

fn told(o: Ndr, e: Option<&Entry>) -> Ndr {
    let Some(e) = e else { return o.align(8).raw(&[0; 124]) };
    let o = e.times.iter().fold(o.u64(e.id).u64(e.size), |o, t| put_time(o, *t));
    let o = e.data.iter().fold(o, |o, d| o.u32(d.len() as u32));
    let o = o.u32s(&[e.kind | (e.gone as u32) << 22, e.uses, e.hits, 0, e.exempt]);
    let o = e.texts.iter().fold(o, |o, t| o.ptr(t.is_some()));
    let o = e.data.iter().fold(o, |o, d| o.ptr(!d.is_empty()));
    let o = e.texts.iter().flatten().fold(o, |o, t| o.text(t));
    e.data.iter().filter(|d| !d.is_empty()).fold(o, |o, d| o.align(4).sized(d))
}

impl State {
    fn used(&self, place: u32, group: u64) -> u64 {
        self.entries
            .iter()
            .filter(|(k, e)| k.0 == place && (group == 0 || e.groups.contains(&group)))
            .fold(0, |n, (_, e)| n.saturating_add(e.size))
    }

    fn inside(&self, place: u32, file: &str) -> bool {
        self.places.get(place as usize).is_some_and(|p| under(file, &p.folder))
            && !file.split(['\\', '/']).any(|x| x == "..")
    }
}

impl Windows {
    fn web(&mut self) -> &mut State {
        Arc::make_mut(&mut self.web)
    }

    fn cache_folder(&mut self, m: &mut Machine, place: u32) -> String {
        let s = self.web();
        let n = s.folders % FOLDERS;
        s.folders += 1;
        let mut dice = crate::owner::Dice(m.sys.world.me.card as u64 ^ (place as u64) << 32 ^ n as u64 ^ 0x7765_6263);
        let name: String = dice.uuid().to_be_bytes()[..8]
            .iter()
            .map(|b| b"0123456789ABCDEFGHIJKLMNOPQRSTUV"[*b as usize % 32] as char)
            .collect();
        let Some(p) = s.places.get(place as usize) else { return name };
        let path = load::vfs_path(&format!("{}{name}", p.folder));
        let now = m.unix();
        root::put_folder(&mut m.sys.world.files, &path, now);
        name
    }

    fn cache_drop(&mut self, m: &mut Machine, key: &(u32, String)) {
        let Some(e) = self.web().entries.remove(key) else { return };
        if let Some(file) = &e.texts[2] {
            remove(m, file)
        }
    }
}

fn under(file: &str, folder: &str) -> bool {
    file.get(..folder.len()).is_some_and(|f| f.eq_ignore_ascii_case(folder))
}

fn remove(m: &mut Machine, file: &str) {
    let path = load::vfs_path(file);
    let files = &mut m.sys.world.files;
    let Some((up, name)) = path.rsplit_once('/') else { return };
    if let Some(dir) = files.find(up) {
        let _ = files.unlink(dir, name.as_bytes(), false);
    }
}

fn open(w: &Windows, a: &mut In) -> Result<Open, No> {
    let h = a.handle()?;
    match w.rpc.get(&h) {
        Some(rpc::Held::Web(o)) => Ok(o.clone()),
        _ => Err(No::Garbled),
    }
}

fn place(w: &Windows, a: &mut In) -> Result<u32, No> {
    match open(w, a)? {
        Open::Place(n) => Ok(n),
        _ => Err(No::Garbled),
    }
}

fn key(w: &Windows, a: &mut In) -> Result<(u32, String), No> {
    Ok((place(w, a)?, a.text()?))
}

fn page(w: &mut Windows, m: &mut Machine, size: u64, start: Vec<u8>) -> u32 {
    let memory = m.cpu.mem.new_object(size, Some(start.into()));
    let sect =
        mm::Sect { size, prot: mm::READWRITE, flags: 0x800_0000, object: memory, node: None, path: None, image: None };
    let section = w.new_obj(Ob::Section(Arc::new(sect)));
    w.hold(section);
    section
}

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let fine = |code: u32| Ok(Ndr::new().u32(code));
    let now = filetime(m.file_time());
    if let 2 | 5 | 9 | 12 | 34 | 60 | 62 | 65 | 74 | 76 | 80 = op {
        w.web().taken += a.left() as u64;
        if w.web.taken > MOST_BYTES {
            return Err(No::Unknown("more than 256 MB in its lists are not supported,".into()));
        }
    }
    match op {
        1 => fine(0),
        2 => {
            a.u32()?;
            wide(a)?;
            let (name, folder) = (a.text()?, a.text()?);
            let s = w.web();
            let n = s
                .places
                .iter()
                .position(|p| p.name.eq_ignore_ascii_case(&name) && p.folder.eq_ignore_ascii_case(&folder))
                .unwrap_or_else(|| {
                    s.places.push(Place { name, folder });
                    s.places.len() - 1
                });
            Ok(Ndr::new().raw(&w.rpc.add(rpc::Held::Web(Open::Place(n as u32)))).u32(0))
        }
        3 | 14 | 24 | 61 | 66 | 71 | 77 => {
            let h = a.handle()?;
            w.rpc.remove(&h).ok_or(No::Garbled)?;
            let o = Ndr::new().raw(&[0; 20]);
            Ok(if op == 24 { o.u32(0) } else { o })
        }
        5 => {
            let place = place(w, a)?;
            let (kind, _how) = (a.u32()?, a.u32()?);
            let url = a.text()?;
            let texts = [Some(url.clone()), wide(a)?, wide(a)?, wide(a)?];
            let [ends, changed, again] = [time(a)?, time(a)?, time(a)?];
            let data = [bytes(a)?, bytes(a)?, vec![]];
            let key = (place, url);
            let old = w.web.entries.get(&key).cloned();
            if old.is_none() && w.web.entries.len() >= MOST {
                return Err(No::Unknown("more than 65536 entries are not supported".into()));
            }
            let files = &m.sys.world.files;
            let size = match texts[2].as_deref().map(|p| files.find(&load::vfs_path(p)).and_then(|n| files.get(n))) {
                None => 0,
                Some(Some(n)) => n.len(),
                Some(None) => return Ok(Ndr::new().ptr(false).u32(no::FILE)),
            };
            if texts[2].as_deref().is_some_and(|f| !w.web.inside(place, f)) {
                return Ok(Ndr::new().ptr(false).u32(no::OTHER));
            }
            let file = texts[2].as_deref().unwrap_or("no file");
            m.event(What::Net { text: format!("{} loaded into the cache: {size} bytes, {file}", key.1).into() });
            let s = w.web();
            s.count += 1;
            let hits = old.as_ref().map_or(0, |e| e.hits).saturating_add(1);
            let e = Entry {
                id: s.count,
                kind,
                hits,
                size,
                times: [now, now, now, ends, changed, again],
                texts,
                data,
                ..Default::default()
            };
            if old.is_some_and(|o| o.texts[2] != e.texts[2]) {
                w.cache_drop(m, &key)
            }
            w.web().entries.insert(key, e);
            let next = w.cache_folder(m, place);
            Ok(Ndr::new().ptr(true).text(&next).u32(0))
        }
        6 => {
            let key = key(w, a)?;
            let how = a.u32()?;
            let s = w.web();
            let Some(e) = s.entries.get_mut(&key) else { return Ok(told(Ndr::new(), None).u32(no::FILE)) };
            if how & 1 != 0 {
                e.hits = e.hits.saturating_add(1);
                e.times[0] = now
            }
            e.uses += how >> 1 & 1;
            Ok(told(Ndr::new(), Some(e)).u32(0))
        }
        7 => {
            let place = place(w, a)?;
            let n = a.u32()?.min(1024);
            let there = (0..n).map(|_| a.ptr()).collect::<Result<Vec<_>, _>>()?;
            let urls = there
                .iter()
                .map(|t| if *t { Ok(a.text()?) } else { Ok(String::new()) })
                .collect::<Result<Vec<_>, No>>()?;
            let o =
                urls.into_iter().fold(Ndr::new().u32(n), |o, u| o.u32(w.web.entries.contains_key(&(place, u)) as u32));
            Ok(o.u32(0))
        }
        8 => {
            let key = key(w, a)?;
            let Some(e) = w.web.entries.get(&key) else {
                return Ok(Ndr::new().raw(&[0; 28]).ptr(false).u32(0).u32(no::FILE));
            };
            let o = [e.times[3], e.times[0], e.times[4]].iter().fold(Ndr::new().u32(e.kind), |o, t| put_time(o, *t));
            let o = o.ptr(!e.data[1].is_empty());
            let o = if e.data[1].is_empty() { o } else { o.sized(&e.data[1]).align(4) };
            Ok(o.u32(e.data[1].len() as u32).u32(0))
        }
        9 => {
            let key = key(w, a)?;
            let (kind, ends, changed) = (a.u32()?, time(a)?, time(a)?);
            let data = [vec![], bytes(a)?, vec![]];
            if !w.web.entries.contains_key(&key) && w.web.entries.len() >= MOST {
                return Err(No::Unknown("more than 65536 entries are not supported".into()));
            }
            w.cache_drop(m, &key);
            let s = w.web();
            s.count += 1;
            let texts = [Some(key.1.clone()), None, None, None];
            s.entries.insert(
                key,
                Entry {
                    id: s.count,
                    kind,
                    hits: 1,
                    times: [now, now, now, ends, changed, 0],
                    texts,
                    data,
                    ..Default::default()
                },
            );
            fine(0)
        }
        10 => {
            let key = key(w, a)?;
            let Some(e) = w.web().entries.get_mut(&key) else { return fine(no::FILE) };
            if e.uses > 0 {
                e.gone = true;
                return fine(no::USED);
            }
            w.cache_drop(m, &key);
            fine(0)
        }
        11 => {
            let key = key(w, a)?;
            let Some(e) = w.web().entries.get_mut(&key) else { return fine(no::FILE) };
            e.uses = e.uses.saturating_sub(1);
            if e.uses == 0 && e.gone {
                w.cache_drop(m, &key)
            }
            fine(0)
        }
        12 => {
            let key = key(w, a)?;
            let (kind, hits) = (a.u32()?, a.u32()?);
            let [read, made, ends, changed] = [time(a)?, time(a)?, time(a)?, time(a)?];
            let exempt = a.u32()?;
            a.u32s(3)?;
            let there = [a.ptr()?, a.ptr()?, a.ptr()?];
            let mut data = there.map(|_| vec![]);
            for (d, _) in data.iter_mut().zip(there).filter(|(_, t)| *t) {
                let n = a.u32()? as usize;
                *d = a.raw(n)?
            }
            let what = a.u32()?;
            let Some(e) = w.web().entries.get_mut(&key) else { return fine(no::FILE) };
            let has = |bit: u32| what & bit != 0;
            if has(1) {
                e.kind = kind
            }
            if has(2) {
                e.hits = hits
            }
            for (bit, i, t) in [(4, 0, read), (8, 1, made), (0x10, 3, ends), (0x20, 4, changed)] {
                if has(bit) {
                    e.times[i] = t
                }
            }
            if has(0x40) {
                e.exempt = exempt;
                e.kind |= if exempt > 0 { STICKY } else { 0 }
            }
            if has(0x80) {
                e.data[2] = std::mem::take(&mut data[2])
            }
            fine(0)
        }
        // a filter with ten hash bits per address; all are set, so the program always asks
        23 => {
            a.u32()?;
            wide(a)?;
            let section = page(w, m, 0x1_0000, vec![0xff; 0x1_0000]);
            let h = w.rpc.add(rpc::Held::Web(Open::Table));
            let mut o = Ndr::new().u32s(&[1, 0, 0x1_0000, 10]).raw(&h).u32(0);
            o.things.push((section, 4));
            Ok(o)
        }
        25 => {
            let place = place(w, a)?;
            let name = w.cache_folder(m, place);
            Ok(Ndr::new().ptr(true).text(&name).u32(0))
        }
        34 => {
            let texts = [a.text()?, a.text()?, a.text()?, a.text()?];
            let own = Own { room: a.u64()?, options: a.u32()?, texts };
            let same = |o: &Own| {
                o.texts[0].eq_ignore_ascii_case(&own.texts[0]) && o.texts[3].eq_ignore_ascii_case(&own.texts[3])
            };
            let s = w.web();
            match s.owns.iter().position(same) {
                Some(i) => s.owns[i] = own,
                None if s.owns.len() >= MOST_OWNS => {
                    return Err(No::Unknown("more than 1000 locations are not supported,".into()))
                }
                None => s.owns.push(own),
            }
            Ok(Ndr::new().u32(0).u32(0))
        }
        35 => {
            let (name, base) = (a.text()?, a.text()?);
            let s = w.web();
            let of = |o: &Own| o.texts[0].eq_ignore_ascii_case(&name) && o.texts[3].eq_ignore_ascii_case(&base);
            let Some(i) = s.owns.iter().position(of) else { return fine(no::FILE) };
            let folder = s.owns.remove(i).texts[2].clone();
            let places: Vec<u32> = (0..)
                .zip(&s.places)
                .filter(|(_, p)| p.name.eq_ignore_ascii_case(&name) && under(&p.folder, &folder))
                .map(|(n, _)| n)
                .collect();
            let keys: Vec<_> = s.entries.keys().filter(|k| places.contains(&k.0)).cloned().collect();
            for key in keys {
                w.cache_drop(m, &key)
            }
            fine(0)
        }
        36 => {
            let base = a.text()?;
            let list: Vec<&Own> = w.web.owns.iter().filter(|o| o.texts[3].eq_ignore_ascii_case(&base)).collect();
            let n = list.len() as u32;
            if n == 0 {
                return Ok(Ndr::new().ptr(false).u32(0).u32(0));
            }
            let o = list.iter().fold(Ndr::new().ptr(true).u32(n), |o, l| {
                o.align(8).ptr(true).ptr(true).ptr(true).align(8).u64(l.room).u32(l.options).u32(0)
            });
            let o = list.iter().flat_map(|l| &l.texts[..3]).fold(o, |o, t| o.text(t));
            Ok(o.align(4).u32(n).u32(0))
        }
        40 => {
            let section = page(w, m, 0x1000, vec![]);
            let mut o = Ndr::new().u32s(&[1, 0]).u32(0);
            o.things.push((section, 2));
            Ok(o)
        }
        13 | 15..=22 | 27..=33 => lists::call(w, m, op, a),
        26 => {
            let place = place(w, a)?;
            let path = a.text()?;
            let used =
                w.web.entries.values().any(|e| e.texts[2].as_deref().is_some_and(|t| t.eq_ignore_ascii_case(&path)));
            if w.web.inside(place, &path) && !used {
                remove(m, &path)
            }
            fine(0)
        }
        60..=69 | 76..=82 => lists::store(w, m, op, a),
        70..=75 => cookies::call(w, m, op, a),
        _ => Err(No::Unknown("".into())),
    }
}
