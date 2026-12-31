//! The theme service. The uxtheme.dll of the guest parses `aero.msstyles` once in a small machine of
//! its own, and the resulting sections are kept beside the file list or in the pack.

use super::load::{self, Start, Streams};
use super::mm::Sect;
use super::obj::Ob;
use super::*;
use crate::owner::Owner;
use crate::vfs::{HostFile, Node, Vfs};
use crate::world::World;
use pretend_core::mem::PAGE;
use std::path::PathBuf;
use std::sync::OnceLock;

const MARK: &[u8] = b"PRETEND THEME 1 ";
pub const NAME: &str = "windows.theme";
pub const FILE: &str = r"C:\Windows\Resources\Themes\aero\aero.msstyles";
const LIBRARY: &str = r"C:\Windows\System32\uxtheme.dll";
const MOST: u64 = 3_000_000_000;
const PROGRAM: &str = r"C:\Windows\System32\themes.exe";
const BASE: u64 = 0x40_0000;

#[derive(Debug, Default)]
pub struct Theme {
    pub common: Arc<Vec<u8>>,
    pub own: Arc<Vec<u8>>,
}

pub struct Source {
    files: Vfs,
    stamp: String,
    from: Option<Arc<HostFile>>,
    keep: Option<PathBuf>,
    made: OnceLock<Result<Arc<Theme>, String>>,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Source")
    }
}

impl pretend_keep::State for Source {
    fn put(&self, _: &mut pretend_keep::Out) {}
    fn get(_: &mut pretend_keep::In) -> Result<Self, pretend_keep::Bad> {
        Ok(Source { files: Vfs::new(true), stamp: String::new(), from: None, keep: None, made: OnceLock::new() })
    }
}

impl Source {
    pub fn new(files: &Vfs, from: Option<Arc<HostFile>>, keep: Option<PathBuf>) -> Source {
        let size = |p: &str| files.find(&load::vfs_path(p)).and_then(|n| files.get(n)).map_or(0, |n| n.len());
        let stamp = [
            FILE,
            LIBRARY,
            r"C:\Windows\System32\win32u.dll",
            r"C:\Windows\System32\gdi32full.dll",
            r"C:\Windows\System32\ntdll.dll",
        ];
        let stamp = stamp.map(|p| size(p).to_string()).join(" ");
        Source { files: files.clone(), stamp, from, keep, made: OnceLock::new() }
    }

    pub fn there(&self) -> bool {
        [FILE, LIBRARY].iter().all(|p| self.files.find(&load::vfs_path(p)).is_some())
    }

    pub fn theme(&self) -> &Result<Arc<Theme>, String> {
        self.made.get_or_init(|| {
            let old = self.from.iter().map(|f| f.load()).chain(self.keep.iter().filter_map(|k| std::fs::read(k).ok()));
            if let Some(t) = old.filter_map(|b| self.read(&b)).next() {
                return Ok(Arc::new(t));
            }
            let t = make(&self.files)?;
            if let Some(k) = &self.keep {
                let part = k.with_extension(format!("{}", std::process::id()));
                let _ = std::fs::write(&part, self.write(&t)).and_then(|_| std::fs::rename(&part, k));
            }
            Ok(Arc::new(t))
        })
    }

    pub fn kept(&self) -> Option<&PathBuf> {
        self.theme().as_ref().ok()?;
        self.keep.as_ref().filter(|k| k.is_file())
    }

    pub fn write(&self, t: &Theme) -> Vec<u8> {
        let mut b = [MARK, self.stamp.as_bytes(), b"\n"].concat();
        for x in [&t.common, &t.own] {
            b.extend((x.len() as u64).to_le_bytes());
            b.extend(&x[..])
        }
        b
    }

    fn read(&self, b: &[u8]) -> Option<Theme> {
        let mut b = b.strip_prefix(MARK)?.strip_prefix(self.stamp.as_bytes())?.strip_prefix(b"\n")?;
        let mut next = || {
            let (n, rest) = b.split_at_checked(8)?;
            let (x, rest) = rest.split_at_checked(u64::from_le_bytes(n.try_into().unwrap()) as usize)?;
            b = rest;
            Some(Arc::new(x.to_vec()))
        };
        Some(Theme { common: next()?, own: next()? })
    }
}

/// The port of the service. Programs ask it for the theme state, and read the section themselves
/// only if it does not exist.
pub const PORT: &str = r"\ThemeApiPort";
const CHANGED: u32 = 2;
pub fn answer(b: &[u8]) -> Result<Vec<u8>, Out> {
    match b.get(..4).map(|n| u32::from_le_bytes(n.try_into().unwrap())) {
        Some(2) => Ok(Bytes::new().u64(0).u32(CHANGED).to(0x48).0),
        n => unknown(format!("unsupported message {:#x} to the theme service", n.unwrap_or(0))),
    }
}

pub const ROOT: &str = r"\Windows\ThemeSection";
pub const DRAWS: &str = r"C:\WINDOWS\system32\uxtheme.dll";
pub fn names(m: &Machine) -> [String; 3] {
    let n = m.sys.world.me.chance as u32;
    [format!(r"\Sessions\1{ROOT}"), format!(r"\Windows\Theme{n}"), format!(r"\Sessions\1\Windows\Theme{n}")]
}

impl Windows {
    pub fn theme_section(&mut self, m: &mut Machine, i: usize) -> Result<Arc<Sect>, Out> {
        let source = m.sys.world.files.themes.clone().ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
        let b = match (i, source.theme()) {
            (1, Ok(t)) => t.common.clone(),
            (2, Ok(t)) => t.own.clone(),
            (_, Ok(_)) => {
                let [_, common, own] = names(m);
                let text = |t: &str| [&to_wide(t)[..], &vec![0; 0x208 - t.len() * 2]].concat();
                Arc::new([text(&common), text(&own), CHANGED.to_le_bytes().to_vec()].concat())
            }
            (_, Err(e)) => {
                self.partial(m, format!("controls use the classic look: {e}"));
                return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
            }
        };
        let size = (b.len() as u64).next_multiple_of(PAGE);
        let object = m.cpu.mem.new_object(size, None);
        m.cpu.object_write(object, 0, &b);
        Ok(Arc::new(Sect {
            size,
            prot: mm::READWRITE,
            flags: mm::SEC_COMMIT,
            object,
            node: None,
            path: None,
            image: None,
        }))
    }
}

fn make(files: &Vfs) -> Result<Theme, String> {
    let mut w = World::of(Owner::new(true, 1, None), true);
    w.files = files.clone();
    w.files.themes = None;
    root::basics(&mut w.files);
    root::person(&mut w);
    let (code, places) = program();
    w.files.put(&load::vfs_path(PROGRAM), Node::file(code, root::ARCHIVE)).map_err(|e| format!("{e:?}"))?;
    let env = root::default_env(&w);
    let start = Start {
        path: PROGRAM.into(),
        command: PROGRAM.into(),
        env,
        cwd: r"C:\".into(),
        streams: Streams::Pipes,
        admin: Some(true),
        service: None,
    };
    let mut m = load::open(w, &start)?;
    m.cpu.code.jit = pretend_core::jit::Jit::new().ok();
    let end = m.run(MOST);
    let done = m.cpu.read_u32(places.result).unwrap_or(NOT_YET);
    if done != 0 {
        return Err(match done {
            NOT_YET => format!("reading the theme did not finish: {end:?}"),
            e => format!("uxtheme.dll cannot read the theme: {e:#x}"),
        });
    }
    let mut get = |at: u64| -> Option<Arc<Vec<u8>>> {
        let h = m.cpu.read_u64(at).ok()?;
        let crate::machine::Os::Windows(w) = &m.sys.os else { return None };
        let id = w.need(&m, h, "Section", 0).ok()?;
        let Some(Ob::Section(s)) = w.ob(id) else { return None };
        let mut b = vec![0; s.size as usize];
        m.cpu.mem.object_read(s.object, 0, &mut b);
        if at == places.common {
            let used = b.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
            b.truncate(used.next_multiple_of(PAGE as usize))
        }
        Some(b.into())
    };
    match (get(places.common), get(places.own)) {
        (Some(common), Some(own)) => Ok(Theme { common, own }),
        _ => Err("uxtheme.dll returned no sections".into()),
    }
}

const NOT_YET: u32 = 0xffff_fffe;

struct Places {
    result: u64,
    common: u64,
    own: u64,
}

/// Calls ordinal 92 of uxtheme.dll, as the theme service does, and then sleeps forever: `load(0, 0,
/// file, color, size, &common, name, 260, &own, name, 260, 0, &bits, language, 0)`.
fn program() -> (Vec<u8>, Places) {
    const NAMES: usize = 260;
    let rva = |at: usize| 0x1000 + at as u32;
    let (tables, mut d) = (64, vec![0u8; 64 + 64]);
    let text = |d: &mut Vec<u8>, b: &[u8]| {
        let at = d.len();
        d.extend(b);
        d.resize(d.len().next_multiple_of(8), 0);
        at
    };
    let sleep = text(&mut d, b"\0\0Sleep\0");
    let libs = [("kernel32.dll\0", rva(sleep) as u64), ("uxtheme.dll\0", 1 << 63 | 92)];
    for (i, (lib, wish)) in libs.iter().enumerate() {
        let name = text(&mut d, lib.as_bytes());
        let t = tables + i * 32;
        d[t..t + 8].copy_from_slice(&wish.to_le_bytes());
        d[t + 16..t + 24].copy_from_slice(&wish.to_le_bytes());
        for (at, x) in [(0, rva(t)), (12, rva(name)), (16, rva(t + 16))] {
            d[i * 20 + at..i * 20 + at + 4].copy_from_slice(&x.to_le_bytes())
        }
    }
    let [file, colour, size] = [FILE, "NormalColor", "NormalSize"].map(|t| text(&mut d, &to_wide(&format!("{t}\0"))));
    let names = [text(&mut d, &[0; NAMES * 2]), text(&mut d, &[0; NAMES * 2])];
    let out = text(&mut d, &[0; 32]);
    d[out..out + 4].copy_from_slice(&NOT_YET.to_le_bytes());
    let entry = d.len();
    let addr = |d: &mut Vec<u8>, op: &[u8], to: usize| {
        d.extend(op);
        let v = rva(to).wrapping_sub(rva(d.len() + 4));
        d.extend(v.to_le_bytes())
    };
    // sub rsp, 0xa8, then the stack arguments through rax
    d.extend([0x48, 0x81, 0xec, 0xa8, 0, 0, 0]);
    let place = Ok::<usize, u32>;
    let stack = [
        place(size),
        place(out + 8),
        place(names[0]),
        Err(NAMES as u32),
        place(out + 16),
        place(names[1]),
        Err(NAMES as u32),
        Err(0),
        place(out + 24),
        Err(0x409),
        Err(0),
    ];
    for (i, x) in stack.into_iter().enumerate() {
        match x {
            Ok(p) => addr(&mut d, &[0x48, 0x8d, 0x05], p),
            Err(n) => {
                d.push(0xb8);
                d.extend(n.to_le_bytes())
            }
        }
        d.extend([0x48, 0x89, 0x84, 0x24]);
        d.extend((0x20 + i as u32 * 8).to_le_bytes())
    }
    addr(&mut d, &[0x4c, 0x8d, 0x05], file);
    addr(&mut d, &[0x4c, 0x8d, 0x0d], colour);
    d.extend([0x31, 0xc9, 0x31, 0xd2]);
    addr(&mut d, &[0xff, 0x15], tables + 32 + 16);
    addr(&mut d, &[0x89, 0x05], out);
    d.extend([0x83, 0xc9, 0xff]);
    addr(&mut d, &[0xff, 0x15], tables + 16);
    let mut v = small::wrap(&d, 64, BASE + 0x1000, entry as u64);
    small::imports(&mut v, 64, 0x1000, 40);
    let at = BASE + rva(out) as u64;
    (v, Places { result: at, common: at + 8, own: at + 16 })
}
