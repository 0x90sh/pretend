//! Activation contexts. csrss resolves the assemblies a manifest asks for into one block of tables,
//! which ntdll searches when a library is loaded or a window class is used.

use super::manifest::{self, dotted, Class, Identity, Manifest};
use super::objects::{self, Objects};
use super::*;
use crate::pe::Pe;
use crate::vfs::Id;
use pretend_keep::Keep;

const STORE: &str = r"C:\WINDOWS\WinSxS";
const MOST: usize = 128;
const ROOT: u32 = 1;
const PRIVATE: u32 = 0x10;
const CONTROLS: &str = "ToolbarWindow32 ComboBoxEx32 msctls_trackbar32 msctls_updown32 msctls_progress32 msctls_hotkey32 \
    msctls_statusbar32 SysHeader32 SysListView32 SysTreeView32 SysTabControl32 SysIPAddress32 SysPager NativeFontCtl Button \
    Static Listbox ScrollBar SysLink tooltips_class32 ButtonListBox SysAnimate32 SysMonthCal32 SysDateTimePick32 \
    ReBarWindow32 Edit Combobox ComboLBox DropDown";

struct Assembly {
    id: Option<Identity>,
    flags: u32,
    path: String,
    time: u64,
    dir: String,
    files: Vec<String>,
    from: Vec<(String, String)>,
    classes: Vec<Class>,
    objects: Objects,
}

pub struct Wish<'a> {
    pub bits: u32,
    pub path: &'a str,
    pub resource: u32,
    pub time: u64,
    pub folder: &'a str,
}

#[derive(Debug)]
pub enum Refused {
    Broken,
    Missing(String),
}

fn hash(s: &str) -> u32 {
    s.encode_utf16().fold(0, |h: u32, c| {
        let c = char::from_u32(c as u32).and_then(|c| c.to_uppercase().next()).map_or(c as u32, |c| c as u32);
        h.wrapping_mul(65599).wrapping_add(c)
    })
}

fn made_up(m: &mut Machine) -> [u8; 16] {
    let mut b = [0; 16];
    b.chunks_exact_mut(8).for_each(|c| c.copy_from_slice(&m.cpu.random().to_le_bytes()));
    b[7] = b[7] & 0xf | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    b
}

struct Row<'a> {
    key: String,
    of: usize,
    data: Box<dyn Fn(u32) -> Vec<u8> + 'a>,
}

fn table(user: &[u8], rows: &[Row]) -> (Vec<u8>, Vec<(u32, u32)>) {
    let n = rows.len();
    let list = (0x2c + user.len()).next_multiple_of(4);
    let mut b = Bytes::new().to(0x2c).raw(user).to(list + n * 24);
    let mut heads = vec![];
    for r in rows {
        let (key, len) = (b.0.len() as u32, to_wide(&r.key).len() as u32);
        if len > 0 {
            b = b.raw(&wide0(&r.key)).pad(4)
        }
        let at = b.0.len() as u32;
        let data = (r.data)(at);
        heads.push([hash(&r.key), if len > 0 { key } else { 0 }, len, at, data.len() as u32, r.of as u32]);
        b = b.raw(&data).pad(4)
    }
    let places = heads.iter().map(|h| (h[3], h[4])).collect();
    // short tables are sorted, long ones have a hash table
    let hashed = n >= 3;
    if !hashed {
        heads.sort_by_key(|h| h[0])
    }
    for (i, h) in heads.iter().enumerate() {
        for (k, v) in h.iter().enumerate() {
            b.put32(list + i * 24 + k * 4, *v)
        }
    }
    let search = if hashed { b.0.len() } else { 0 };
    if hashed {
        let count = (3.max(n / 3)..).find(|n| (2..*n).all(|d| n % d != 0)).unwrap();
        b = b.u32(count as u32).u32(search as u32 + 8);
        let mut chains = Bytes::new();
        for k in 0..count {
            let own: Vec<usize> = (0..n).filter(|i| heads[*i][0] as usize % count == k).collect();
            let at = search + 8 + count * 8 + chains.0.len();
            b = b.u32(own.len() as u32).u32(if own.is_empty() { 0 } else { at as u32 });
            chains = own.iter().fold(chains, |c, i| c.u32((list + i * 24) as u32))
        }
        b = b.raw(&chains.0)
    }
    let mut head = Bytes::new().u32(0x6448_7353);
    for v in
        [0x2c, 1, 1, if hashed { 1 } else { 3 }, n, list, 1, search, if user.is_empty() { 0 } else { 0x2c }, user.len()]
    {
        head = head.u32(v as u32)
    }
    b.0[..0x2c].copy_from_slice(&head.0);
    (b.0, places)
}

fn information(a: &Assembly, level: (u32, bool), at: u32) -> Vec<u8> {
    let id = a.id.as_ref().map_or(vec![], |i| to_wide(&i.text()));
    let lang = a.id.as_ref().map_or("", |i| i.part(manifest::LANGUAGE));
    let mut rest = Bytes::new();
    let mut spot = [[0u32; 2]; 4];
    for (i, (t, zero)) in [(id, 0), (wide0(&a.path), 2), (wide0(&a.dir), 2), (wide0(lang), 2)].into_iter().enumerate() {
        if t.len() > zero {
            spot[i] = [(t.len() - zero) as u32, at + 0x6c + rest.0.len() as u32];
            rest = rest.raw(&t)
        }
    }
    let [id, path, dir, lang] = spot;
    let mut b = Bytes::new();
    for v in
        [0x6c, a.flags, id[0], id[1], 2, path[0], path[1], a.time as u32, (a.time >> 32) as u32, 1, 0, 0, 0, 0, 0, 0, 1]
    {
        b = b.u32(v)
    }
    for v in [0, 0, 0, dir[0], dir[1], 0, lang[0], lang[1], level.0, level.1 as u32] {
        b = b.u32(v)
    }
    b.raw(&rest.0).0
}

fn elsewhere(from: &str, at: u32) -> Vec<u8> {
    let flags = 4 * from.contains('%') as u32 + !from.ends_with(['\\', '/']) as u32;
    let text = to_wide(from);
    let n = text.len() as u32;
    Bytes::new().u32(0x14).u32(flags).u32(n).u32(1).u32(at + 0x14).u32(n).u32(at + 0x1c).raw(&text).0
}

fn build(
    m: &Manifest,
    list: &[Assembly],
    folder: &str,
    resource: u32,
    chance: &mut dyn FnMut() -> [u8; 16],
) -> Vec<u8> {
    let name = |a: &Assembly| a.id.as_ref().map_or(String::new(), |i| i.name.clone());
    let (mut about, mut files, mut classes, mut settings) = (vec![], vec![], vec![], vec![]);
    for (i, a) in list.iter().enumerate() {
        let of = i + 1;
        let key = if a.flags & (ROOT | PRIVATE) == ROOT | PRIVATE { String::new() } else { name(a) };
        let level = if i == 0 { (m.level, m.ui) } else { (0, false) };
        about.push(Row { key, of, data: Box::new(move |at| information(a, level, at)) });
        for f in &a.files {
            let how = if f.contains('\\') { 0xa } else { 2 };
            let from = a.from.iter().find(|x| x.0 == *f).map(|x| x.1.as_str());
            files.push(Row {
                key: f.clone(),
                of,
                data: Box::new(move |at| {
                    from.map_or_else(|| Bytes::new().u32(0x14).u32(how).to(0x14).0, |t| elsewhere(t, at))
                }),
            })
        }
        for c in &a.classes {
            let version = dotted(a.id.as_ref().map_or([0; 4], |i| i.version));
            let full = wide0(&if c.versioned { format!("{version}!{}", c.name) } else { c.name.clone() });
            let library = wide0(&c.library);
            let data = move |at: u32| {
                let b =
                    Bytes::new().u32(0x18).u32(0).u32(full.len() as u32 - 2).u32(0x18).u32(library.len() as u32 - 2);
                b.u32(at + 0x18 + full.len() as u32).raw(&full).raw(&library).0
            };
            classes.push(Row { key: c.name.clone(), of, data: Box::new(data) })
        }
    }
    for s in &m.settings {
        let [space, name, value] = s.each_ref().map(|t| wide0(t));
        let data = move |_| {
            let len = |t: &[u8]| t.len() as u32 - 2;
            let second = 0x20 + space.len() as u32;
            let b = Bytes::new().u32(0x20).u32(0).u32(len(&space)).u32(0x20).u32(len(&name)).u32(second);
            b.u32(len(&value)).u32(second + name.len() as u32).raw(&space).raw(&name).raw(&value).0
        };
        settings.push(Row { key: s[1].clone(), of: 1, data: Box::new(data) })
    }
    let folder = wide0(folder);
    let user = Bytes::new().u32(0x38 + folder.len() as u32).to(0x28).u32(2).u32(folder.len() as u32 - 2).u32(0x38);
    let (about, places) = table(&user.u32(resource).raw(&folder).0, &about);
    let mut sections = vec![(1, 1, about)];
    let some = |rows: Vec<Row>| (!rows.is_empty()).then(|| table(&[], &rows).0);
    sections.extend(some(files).map(|t| (2, 1, t)));
    sections.extend(some(classes).map(|t| (3, 1, t)));
    let (tables, numbers, names) = objects::tables(&list.iter().map(|a| &a.objects).collect::<Vec<_>>(), chance);
    let named =
        |(key, of, at): objects::Named| Row { key, of, data: Box::new(move |_| Bytes::new().u32(12).u32(0).u32(at).0) };
    let names: Vec<Row> = names.into_iter().map(named).collect();
    sections.extend(tables.into_iter().map(|(id, t)| (id, 2, t)));
    sections.insert(sections.len() - 1, (7, 1, table(&numbers, &names).0));
    sections.extend(some(settings).map(|t| (10, 1, t)));
    let systems = Bytes::new().u32(m.systems.len() as u32).u32(0);
    let systems = m.systems.iter().fold(systems, |b, (id, kind, v)| b.raw(id).u32(*kind).u32(0).u64(*v));
    sections.push((11, 1, systems.0));

    let index = 0x34 + (list.len() + 1) * 24;
    let first = index + 16 + sections.len() * 16;
    let mut at = first;
    let mut toc = Bytes::new().u32(16).u32(sections.len() as u32).u32(index as u32 + 16).u32(2);
    for (id, kind, d) in &sections {
        toc = toc.u32(*id).u32(at as u32).u32(d.len() as u32).u32(*kind);
        at += d.len().next_multiple_of(4)
    }
    let mut b = Bytes::new();
    for v in [0x7874_6341, 0x20, 1, at, index, 0, 0x20, 0, 0x14, 1, list.len() + 1, 0x34, first] {
        b = b.u32(v as u32)
    }
    b = b.u32(1).to(0x4c);
    for (i, (a, (place, len))) in list.iter().zip(places).enumerate() {
        let (name, place) = (name(a), first as u32 + place);
        let letters = to_wide(&name).len() as u32;
        b = match i {
            0 => b.u32(2).u32(0).u32(0).u32(0),
            _ => b.u32(0).u32(hash(&name)).u32(place - (letters + 2).next_multiple_of(4)).u32(letters),
        };
        b = b.u32(place).u32(len)
    }
    b = b.raw(&toc.0);
    sections.iter().fold(b, |b, s| b.raw(&s.2).pad(4)).0
}

/// Whether a directory of the side-by-side store holds this assembly, and its version and language.
/// A name looks like
/// `amd64_microsoft.windows.gdiplus_6595b64144ccf1df_1.1.26100.1_none_2c01616ea231cd7f`.
fn in_store(folder: &str, id: &Identity, arch: &str) -> Option<([u16; 4], String)> {
    let mut p: Vec<&str> = folder.split('_').collect();
    let (_, lang, version, token) = (p.pop()?, p.pop()?, p.pop()?, p.pop()?);
    let version = manifest::version(version)?;
    let name = id.name.to_lowercase();
    let same = |have: &str| match have.split_once("..") {
        Some((a, b)) => name.len() > have.len() && name.starts_with(a) && name.ends_with(b),
        None => have == name,
    };
    let or_none = |i: usize| Some(id.part(i)).filter(|p| !p.is_empty() && *p != "neutral").unwrap_or("none");
    let wanted = or_none(manifest::LANGUAGE);
    let fits = p.first()?.eq_ignore_ascii_case(arch)
        && same(&p[1..].join("_").to_lowercase())
        && token.eq_ignore_ascii_case(or_none(manifest::TOKEN))
        && (wanted == "*" || lang.eq_ignore_ascii_case(wanted))
        && version[..2] == id.version[..2]
        && version >= id.version;
    fits.then(|| (version, lang.to_string()))
}

impl Windows {
    fn assemble(&mut self, m: &mut Machine, text: &[u8], wish: &Wish) -> Result<(Manifest, Vec<u8>), Refused> {
        let mut main = Manifest::read(text).ok_or(Refused::Broken)?;
        let root = Assembly {
            id: main.id.clone(),
            flags: ROOT | PRIVATE,
            path: wish.path.into(),
            time: wish.time,
            dir: String::new(),
            files: std::mem::take(&mut main.files),
            from: std::mem::take(&mut main.from),
            classes: std::mem::take(&mut main.classes),
            objects: std::mem::take(&mut main.objects),
        };
        let mut list = vec![root];
        let mut open: std::collections::VecDeque<_> = std::mem::take(&mut main.needs).into();
        while let Some((id, optional)) = open.pop_front() {
            if list.iter().skip(1).any(|a| a.id.as_ref().is_some_and(|i| i.name.eq_ignore_ascii_case(&id.name))) {
                continue;
            }
            if list.len() > MOST {
                return Err(Refused::Broken);
            }
            let Some((found, more)) =
                self.from_store(m, &id, wish.bits).or_else(|| from_folder(m, &id, wish.folder, wish.bits))
            else {
                if optional {
                    continue;
                }
                return Err(Refused::Missing(id.text()));
            };
            list.push(found);
            open.extend(more)
        }
        let block = build(&main, &list, wish.folder, wish.resource, &mut || made_up(m));
        Ok((main, block))
    }

    #[allow(clippy::type_complexity)]
    fn from_store(&self, m: &Machine, id: &Identity, bits: u32) -> Option<(Assembly, Vec<(Identity, bool)>)> {
        let own = if bits == 32 { "x86" } else { "amd64" };
        let arch = Some(id.part(manifest::PROCESSOR)).filter(|p| *p != "*").unwrap_or(own);
        if !id.part(manifest::TYPE).eq_ignore_ascii_case("win32") || arch.is_empty() {
            return None;
        }
        let files = &m.sys.world.files;
        let fits = files.list(files.find("/C:/Windows/WinSxS")?).into_iter().filter_map(|e| {
            let name = String::from_utf8_lossy(&e.name).into_owned();
            let (version, lang) = in_store(&name, id, arch)?;
            Some((version, lang, name, e.id))
        });
        let (version, lang, dir, node) = fits.max()?;
        let inside = files.list(node).into_iter().filter(|e| files.get(e.id).is_some_and(|n| !n.is_dir()));
        let names: Vec<String> = inside.map(|e| String::from_utf8_lossy(&e.name).into_owned()).collect();
        const CONTROLS_6: &str = "Microsoft.Windows.Common-Controls";
        let controls = id.name.eq_ignore_ascii_case(CONTROLS_6);
        let new = version[0] == 6;
        let class = |n: &str| Class { name: n.into(), library: "comctl32.dll".into(), versioned: new };
        let known = |n: &&str| new || !matches!(*n, "SysLink" | "DropDown");
        let mut found = id.clone();
        if controls {
            found.name = CONTROLS_6.into()
        }
        found.version = version;
        found.parts[manifest::TYPE] = Some("win32".into());
        found.parts[manifest::TOKEN] = id.parts[manifest::TOKEN].as_ref().map(|t| t.to_lowercase());
        found.parts[manifest::PROCESSOR] = Some(arch.to_lowercase());
        found.parts[manifest::LANGUAGE] = (lang != "none").then_some(lang);
        let mut texts = found.clone();
        texts.name += ".Resources";
        texts.version = [version[0], version[1], 0, 0];
        texts.parts[manifest::LANGUAGE] = Some("en-US".into());
        let a = Assembly {
            id: Some(found),
            flags: 0,
            path: format!(r"{STORE}\manifests\{dir}.manifest"),
            time: filetime(files.get(node)?.times[1]),
            dir,
            files: names,
            from: vec![],
            classes: if controls { CONTROLS.split_whitespace().filter(known).map(class).collect() } else { vec![] },
            objects: Objects::default(),
        };
        Some((a, if id.name.ends_with(".Resources") { vec![] } else { vec![(texts, true)] }))
    }

    pub fn first_context(&mut self, m: &mut Machine, pid: u32, node: Id, pe: &Pe) -> R {
        let path = self.dos_path(&self.procs[&pid].path);
        let d = m.file_whole(node).unwrap_or_default();
        let text = match pe.manifest(&d) {
            Some(t) => Some(t.to_vec()),
            None => {
                let beside = m.sys.world.files.find(&place(&format!("{path}.manifest")));
                beside.and_then(|n| m.file_whole(n)).map(|d| d.to_vec())
            }
        };
        let bits = self.procs[&pid].bits;
        let folder = &path[..path.rfind('\\').map_or(0, |i| i + 1)];
        let wish = Wish { bits, path: &path, resource: 1, time: 0, folder };
        let mut manifest = Manifest::default();
        let (mut at, mut broken) = (0, false);
        match text.map(|t| self.assemble(m, &t, &wish)) {
            None => {}
            Some(Ok((found, block))) => {
                let len = block.len() as u64;
                at = mm::system_data(self, m, pid, block.into(), len);
                manifest = found
            }
            Some(Err(why)) => {
                broken = matches!(why, Refused::Broken);
                self.no_context(m, &path, why)
            }
        }
        let common = self.common_context(m, bits);
        let len = common.len() as u64;
        let common = mm::system_data(self, m, pid, common.into(), len);
        let known = self.compatibility(m, pid, &path, &manifest)?;
        let p = self.procs.get_mut(&pid).unwrap();
        p.wishes = Wishes::of(&manifest, broken);
        let utf8 = manifest.setting("activeCodePage").is_some_and(|v| v.eq_ignore_ascii_case("utf-8"));
        let pages = 65001u32 << 16 | 65001;
        m.cpu.write_u64(p.peb + 0x2d8, known)?;
        m.cpu.write_u64(p.peb + 0x2f8, at)?;
        m.cpu.write_u64(p.peb + 0x308, common)?;
        if utf8 {
            m.cpu.write_u32(p.peb + 0x34c, pages)?
        }
        if p.peb32 != 0 {
            m.cpu.write_u32(p.peb32 + 0x1e8, known as u32)?;
            m.cpu.write_u32(p.peb32 + 0x1f8, at as u32)?;
            m.cpu.write_u32(p.peb32 + 0x200, common as u32)?;
            if utf8 {
                m.cpu.write_u32(p.peb32 + 0x228, pages)?
            }
        }
        Ok(st::SUCCESS)
    }

    fn common_context(&self, m: &Machine, bits: u32) -> Vec<u8> {
        let arch = if bits == 32 { "x86" } else { "amd64" };
        let id = |name: &str, version| {
            let parts = [None, Some(arch), Some("6595b64144ccf1df"), Some("win32")].map(|p| p.map(String::from));
            Identity { name: format!("Microsoft.Windows.{name}"), version, parts }
        };
        let own = id("SystemCompatible", [6, 0, self.sys.build.0, 1]);
        let dir = format!(
            "{arch}_microsoft.windows.systemcompatible_6595b64144ccf1df_{}_none_03c982bdcc6b4e7d",
            dotted(own.version)
        );
        let root = Assembly {
            id: Some(own),
            flags: ROOT,
            path: "System Default Context".into(),
            time: 0,
            dir,
            files: vec![],
            from: vec![],
            classes: vec![],
            objects: Objects::default(),
        };
        let mut list = vec![root];
        let folders: &[&str] = if bits == 32 {
            &["", r"C:\WINDOWS\system32\", r"C:\WINDOWS\SysWOW64\"]
        } else {
            &["", r"C:\WINDOWS\system32\"]
        };
        for (name, version) in [("GdiPlus", [1, 1, 0, 0]), ("Common-Controls", [5, 82, 0, 0])] {
            if let Some((mut a, _)) = self.from_store(m, &id(name, version), bits) {
                a.files = a.files.iter().flat_map(|f| folders.iter().map(move |d| format!("{d}{f}"))).collect();
                list.push(a)
            }
        }
        build(&Manifest::default(), &list, &format!(r"{STORE}\"), 0, &mut || [0; 16])
    }

    /// Compatibility settings of a new process. A program whose manifest does not name newer systems
    /// gets the answers of older ones, for example for the version. Programs of Windows itself are
    /// exempt.
    fn compatibility(&mut self, m: &mut Machine, pid: u32, path: &str, manifest: &Manifest) -> Result<u64, Out> {
        let p = &self.procs[&pid];
        let version = |v: u32| (v as u64 & 0xffff) << 48 | (v as u64 >> 16) << 32;
        let named = manifest.systems.iter().filter_map(|s| Some((version(system(&s.0)?), s.0))).max();
        let tested = manifest.systems.iter().map(|s| s.2).max().filter(|v| *v != 0);
        let own = path.get(..11).is_some_and(|p| p.eq_ignore_ascii_case(r"C:\Windows\"));
        let (newest, id) = named.unwrap_or(if own { (version(10), TEN) } else { (version(6), VISTA) });
        let source = if tested.is_some() { 2 } else { 1 + named.is_some() as u32 * 2 };
        let machine = if p.bits == 32 { 0x14c } else { 0x8664 };
        let mut b = Bytes::new().to(0x2000);
        for (at, v) in
            [(0x208, 0x11c0), (0x20c, 0xac0d_edab), (0x214, machine), (0x2c4, 1), (0x2d8, 0x40), (0x7e0, 1), (0x7e8, 1)]
        {
            b.put32(at, v)
        }
        b.put64(0x7f8, tested.unwrap_or(newest));
        b.put32(0x800, 3);
        b.0[0x810..0x820].copy_from_slice(&id);
        b.0[0x820..0x830].copy_from_slice(&id);
        b.put32(0x830, source);
        b.put32(0xb38, p.parent);
        let (at, _) = self.alloc_at(m, pid, 0, 0x2000, mm::COMMIT | mm::RESERVE, mm::READWRITE, 0x7fff_0000)?;
        m.cpu.write(at, &b.0)?;
        Ok(at)
    }

    fn no_context(&mut self, m: &mut Machine, path: &str, why: Refused) {
        match why {
            Refused::Broken => {
                m.note(format!("the manifest of {path} is invalid, Windows would reject it"), Sure::Guessed)
            }
            Refused::Missing(id) => m.note(
                format!("{path} requires an assembly that this Windows version does not have: {id}"),
                Sure::Partial,
            ),
        }
    }

    pub fn new_context(&mut self, m: &mut Machine, b: &mut Bytes) -> Result<u32, Out> {
        if b.0.len() < 0x40 + 0x1f8 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        let old = b.0.clone();
        let u64_at = |i: usize| u64::from_le_bytes(old[i..i + 8].try_into().unwrap());
        let text = |m: &mut Machine, i: usize| -> Result<String, Out> {
            let len = u16::from_le_bytes([old[i], old[i + 1]]) as usize;
            Ok(if len == 0 { String::new() } else { from_wide(&m.cpu.read_vec(self.near(m, u64_at(i + 8)), len)?) })
        };
        let (path, folder) = (text(m, 0x60)?, text(m, 0xc8)?);
        let (how, file, source, at, size) =
            (old[0x5a], u64_at(0x70), u64_at(0x78), u64_at(0x80), u64_at(0x88) as usize);
        if size > manifest::LONGEST {
            return Ok(st::SXS_CANT_GEN_ACTCTX);
        }
        let words = match how {
            1 if source == u64::MAX => m.cpu.read_vec(at, size)?,
            3 => {
                let s = self.handle(m, source)?.obj;
                let s = kind_of!(self, s, Ob::Section(s) => s.clone())?;
                // the file of a program can hold something else since the section was made
                let d = match &s.image {
                    Some(i) => Some(i.from.clone()),
                    None => s.node.and_then(|n| m.file_whole(n)),
                };
                let d = d.ok_or(Out::St(st::INVALID_PARAMETER))?;
                d.iter().skip(at as usize).take(size).copied().collect()
            }
            _ => return unknown(format!("unsupported activation context from source {how} with handle {source:x}")),
        };
        let time = match self.handle(m, file) {
            Ok(h) => match self.ob(h.obj) {
                Some(Ob::File(f)) => {
                    f.node().and_then(|n| m.sys.world.files.get(n)).map_or(0, |n| filetime(n.times[1]))
                }
                _ => 0,
            },
            Err(_) => 0,
        };
        let pid = m.pid();
        let wish =
            Wish { bits: self.procs[&pid].bits, path: &path, resource: u64_at(0xf0) as u32, time, folder: &folder };
        let (manifest, block) = match self.assemble(m, &words, &wish) {
            Ok(r) => r,
            Err(why) => {
                self.no_context(m, &path, why);
                return Ok(st::SXS_CANT_GEN_ACTCTX);
            }
        };
        let out = u64_at(0xf8);
        m.cpu.probe_write(out, 8)?;
        let len = block.len() as u64;
        let at = mm::system_data(self, m, pid, block.into(), len);
        m.cpu.write_u64(out, at)?;
        b.put64(0xe8, time);
        Wishes::of(&manifest, false).put(b, 0x10c);
        Ok(st::SUCCESS)
    }
}

#[derive(Clone, Copy, Default, Keep)]
pub struct Wishes {
    level: u32,
    ui: bool,
    system: u32,
    tested: u64,
    pub broken: bool,
}

impl Wishes {
    fn of(m: &Manifest, broken: bool) -> Wishes {
        Wishes {
            broken,
            level: m.level,
            ui: m.ui,
            system: m.systems.iter().filter_map(|s| system(&s.0)).max_by_key(|v| (v & 0xffff, v >> 16)).unwrap_or(0),
            tested: m.systems.iter().map(|s| s.2).max().unwrap_or(0),
        }
    }

    pub fn eight(&self) -> bool {
        (self.system & 0xffff, self.system >> 16) >= (6, 2)
    }

    pub fn put(&self, b: &mut Bytes, at: usize) {
        b.put32(at, self.level);
        b.put32(at + 4, self.ui as u32);
        b.put32(at + 8, self.system);
        b.put64(at + 0x1c, self.tested)
    }
}

const VISTA: [u8; 16] = [0x57, 0x14, 1, 0xe2, 0x46, 0x15, 0xc5, 0x43, 0xa5, 0xfe, 0, 0x8d, 0xee, 0xe3, 0xd3, 0xf0];

const TEN: [u8; 16] = [0x12, 0x7a, 0x0f, 0x8e, 0xb3, 0xbf, 0xe8, 0x4f, 0xb9, 0xa5, 0x48, 0xfd, 0x50, 0xa1, 0x5a, 0x9a];

fn system(id: &[u8; 16]) -> Option<u32> {
    Some(match u32::from_le_bytes(id[..4].try_into().unwrap()) {
        0xe201_1457 => 6,
        0x3513_8b9a => 0x1_0006,
        0x4a2f_28e3 => 0x2_0006,
        0x1f67_6c76 => 0x3_0006,
        0x8e0f_7a12 => 10,
        _ => return None,
    })
}

fn place(path: &str) -> String {
    format!("/{}", path.strip_prefix(r"\\?\").unwrap_or(path).replace('\\', "/"))
}

#[allow(clippy::type_complexity)]
fn from_folder(m: &mut Machine, id: &Identity, folder: &str, bits: u32) -> Option<(Assembly, Vec<(Identity, bool)>)> {
    let mut id = id.clone();
    if id.part(manifest::PROCESSOR) == "*" {
        id.parts[manifest::PROCESSOR] = Some(if bits == 32 { "x86" } else { "amd64" }.into())
    }
    let languages = match id.part(manifest::LANGUAGE) {
        "*" => vec!["en-US", "en", ""],
        l => vec![l],
    };
    languages.iter().find_map(|l| {
        let mut id = id.clone();
        id.parts[manifest::LANGUAGE] = Some(l.to_string()).filter(|l| !l.is_empty());
        from_one(m, &id, &if l.is_empty() { folder.to_string() } else { format!(r"{folder}{l}\") })
    })
}

#[allow(clippy::type_complexity)]
fn from_one(m: &mut Machine, id: &Identity, folder: &str) -> Option<(Assembly, Vec<(Identity, bool)>)> {
    let name = &id.name;
    if [name.as_str(), id.part(manifest::LANGUAGE)].iter().any(|n| n.contains(['\\', '/'])) {
        return None;
    }
    for base in [format!("{folder}{name}"), format!(r"{folder}{name}\{name}")] {
        for end in ["DLL", "MANIFEST"] {
            let path = format!("{base}.{end}");
            let Some(node) = m.sys.world.files.find(&place(&path)) else { continue };
            let d = m.file_whole(node)?;
            let text = match end {
                "DLL" => {
                    let Ok(pe) = Pe::read(&d) else { continue };
                    let Some(t) = pe.resource(&d, 24, None) else { continue };
                    t.to_vec()
                }
                _ => d.to_vec(),
            };
            let own = Manifest::read(&text)?;
            let theirs = own.id?;
            let same = |a: &Option<String>, b: &Option<String>| {
                a.as_deref().map(str::to_lowercase) == b.as_deref().map(str::to_lowercase)
            };
            if !theirs.name.eq_ignore_ascii_case(name)
                || theirs.version != id.version
                || !theirs.parts.iter().zip(&id.parts).all(|(a, b)| same(a, b))
            {
                return None;
            }
            let part = |i: usize| Some(theirs.part(i)).filter(|p| !p.is_empty()).unwrap_or("none").to_lowercase();
            let head = format!("{}_{}_{}", part(manifest::PROCESSOR), name.to_lowercase(), part(manifest::TOKEN));
            let dir = format!("{head}_{}_{}_", dotted(theirs.version), part(manifest::LANGUAGE));
            let mark = dir.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, c| (h ^ c as u64).wrapping_mul(0x100_0000_01b3));
            let a = Assembly {
                id: Some(theirs),
                flags: PRIVATE,
                path,
                time: filetime(m.sys.world.files.get(node)?.times[1]),
                dir: format!("{dir}{mark:016x}"),
                files: own.files,
                from: own.from,
                classes: own.classes,
                objects: own.objects,
            };
            return Some((a, own.needs));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes() {
        assert_eq!(hash("comctl32.dll"), 0xf1c4_bc4f);
        assert_eq!(hash("ToolbarWindow32"), 0xc220_2d0a);
    }

    #[test]
    fn store() {
        let parts = [Some("*"), Some("amd64"), Some("6595b64144ccf1df"), Some("win32")].map(|p| p.map(String::from));
        let mut id =
            Identity { name: "Microsoft.Windows.Common-Controls.Resources".into(), version: [6, 0, 0, 0], parts };
        let dir = "amd64_microsoft.windows.c..-controls.resources_6595b64144ccf1df_6.0.26100.1_en-us_ab21a1df20fda906";
        assert_eq!(in_store(dir, &id, "amd64"), Some(([6, 0, 26100, 1], "en-us".into())));
        assert_eq!(in_store(dir, &id, "x86"), None);
        id.version = [6, 0, 26100, 2];
        assert_eq!(in_store(dir, &id, "amd64"), None);
        id.version = [5, 82, 0, 0];
        assert_eq!(in_store(dir, &id, "amd64"), None);
        assert_eq!(in_store("Manifests", &id, "amd64"), None);
    }
}
