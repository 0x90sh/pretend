//! File and registry virtualization for 32-bit programs whose manifest requests no execution level.
//! Writes to system locations go to a copy in the user's `VirtualStore`, which the program then sees
//! in the original place.

use super::names::guarded;
use super::reg::Key;
use super::*;
use crate::vfs::Id;
use std::borrow::Cow;

const NEVER: &[&str] = &[
    "acm", "ax", "bat", "chm", "cmd", "com", "cpl", "crt", "csh", "dll", "drv", "exe", "hlp", "hta", "ime", "inf",
    "ins", "isp", "js", "jse", "ksh", "lnk", "msc", "msi", "msp", "mst", "mui", "nls", "ocx", "pal", "pcd", "pif",
    "reg", "scf", "scr", "sct", "shb", "shs", "sys", "tlb", "tsp", "url", "vb", "vbe", "vbs", "wsc", "wsf", "wsh",
];

impl Windows {
    pub fn redirects(&self, m: &Machine) -> bool {
        let token = self.procs.get(&m.pid()).map_or(0, |p| p.token);
        matches!(self.ob(token), Some(Ob::Token(t)) if t.virtualize)
    }

    pub fn own_copy(&self, m: &Machine, path: &str) -> Option<String> {
        let ending = path.rsplit('\\').next()?.rsplit_once('.').map_or("", |p| p.1).to_lowercase();
        let system = |p: &str| {
            ["users", "perflogs", "recovery"]
                .iter()
                .all(|d| !p.to_lowercase().split('\\').nth(1).is_some_and(|x| x == *d))
        };
        if !self.redirects(m)
            || !guarded(&m.sys.world, path, Some(false))
            || !system(path)
            || NEVER.contains(&ending.as_str())
        {
            return None;
        }
        Some(format!("{}{}", self.store(m), path.get(2..)?.replace('\\', "/")))
    }

    fn store(&self, m: &Machine) -> String {
        format!("/C:/Users/{}/AppData/Local/VirtualStore", m.sys.world.me.user)
    }

    pub fn begin_copy(&mut self, m: &mut Machine, to: &str, from: Option<Id>) -> Result<(), Out> {
        let now = m.file_time();
        let (up, _) = to.rsplit_once('/').unwrap();
        if m.sys.world.files.find(up).is_none() {
            m.may_name()?;
            m.sys.world.files.put_own(up, root::folder(now))?;
        }
        if let Some(mut n) = from.and_then(|id| m.sys.world.files.get(id)).cloned() {
            (n.links, n.opens, n.also) = (0, 0, vec![]);
            m.may_name()?;
            m.sys.world.files.may_write(n.len())?;
            m.sys.world.files.put_own(to, n)?;
        }
        Ok(())
    }

    pub fn own_folder(&self, m: &Machine, dir: Id) -> Option<Id> {
        if !self.redirects(m) {
            return None;
        }
        let files = &m.sys.world.files;
        let path = files.path_of(dir);
        files.find(&format!("{}{}", self.store(m), path.strip_prefix("/C:")?)).filter(|id| *id != dir)
    }
}

const SOFTWARE: &str = r"\registry\machine\software";
const KEPT: [&str; 2] = [r"microsoft\windows", r"microsoft\windows nt"];
/// Key flags, as shown by `reg flags`: `DONT_VIRTUALIZE`, `DONT_SILENT_FAIL`, `RECURSE_FLAG`.
const NO_COPIES: u32 = 2;
const ALL_OR_NOTHING: u32 = 4;
pub const BELOW_TOO: u32 = 8;
const MOST: u32 = 0x200_0000;

fn has_copies(path: &str) -> Option<bool> {
    let path = path.to_lowercase();
    let below = |p: &str, up: &str| {
        let rest = p.strip_prefix(up)?;
        if rest.is_empty() {
            Some(String::new())
        } else {
            rest.strip_prefix('\\').map(String::from)
        }
    };
    let rest = below(&path, SOFTWARE)?;
    let rest = below(&rest, "wow6432node").unwrap_or(rest);
    below(&rest, "classes").is_none().then(|| KEPT.iter().all(|k| below(&rest, k).is_none()))
}

impl Windows {
    fn copy_path(&self, m: &Machine, path: &str) -> String {
        let user = token::user_sid(&m.sys.world.me).text();
        format!(r"\Registry\User\{user}_Classes\VirtualStore\MACHINE{}", &path[r"\Registry\Machine".len()..])
    }

    pub fn key_flags(&self, k: u32) -> u32 {
        let known = if has_copies(&self.reg.path(k)) == Some(false) { NO_COPIES | BELOW_TOO } else { 0 };
        self.reg.keys.get(k).map_or(0, |k| k.flags) | known
    }

    pub fn about_copies(&self, m: &Machine, k: u32) -> u32 {
        let path = self.reg.path(k);
        if has_copies(&path).is_none() {
            return 0;
        }
        let one = self.reg.find(&self.copy_path(m, &path)).is_some();
        1 | (self.key_flags(k) & NO_COPIES == 0) as u32 * 2 | one as u32 * 0x10
    }

    fn copies_key(&self, m: &Machine, k: u32) -> bool {
        let for_other = self.tasks.get(&m.tid()).is_some_and(|t| t.token.is_some());
        if !self.redirects(m)
            || for_other
            || has_copies(&self.reg.path(k)) != Some(true)
            || self.key_flags(k) & NO_COPIES != 0
        {
            return false;
        }
        // only keys that an administrator could write are virtualized
        let admin = token::Token { user: token::sid(5, &[32, 544]), ..token::Token::system() };
        self.key_sd(m, k).judge(&admin, 6, &kinds::map("Key"), 0).is_ok()
    }

    pub fn rights_or_copy(&self, m: &Machine, k: u32, want: u32, options: u32) -> Result<(u32, u32), Out> {
        match self.key_access(m, k, want, options) {
            Err(Out::St(st::ACCESS_DENIED)) if self.copies_key(m, k) && self.key_flags(k) & ALL_OR_NOTHING == 0 => {
                Ok((self.key_access(m, k, MOST, options)?, want))
            }
            r => r.map(|r| (r, 0)),
        }
    }

    pub fn own_key(&self, m: &Machine, path: &str) -> Option<u32> {
        has_copies(path).filter(|can| *can && self.redirects(m))?;
        self.reg.find(&self.copy_path(m, path))
    }

    pub fn make_copy(&mut self, m: &mut Machine, k: u32) -> Result<u32, Out> {
        let path = self.copy_path(m, &self.reg.path(k));
        if let Some(k) = self.reg.find(&path) {
            return Ok(k);
        }
        m.may_name()?;
        Ok(self.reg.make(&path))
    }

    pub fn place_for_copy(&mut self, m: &mut Machine, path: &str) -> Result<Option<String>, Out> {
        if has_copies(path) != Some(true) || !self.redirects(m) || self.reg.find(path).is_some() {
            return Ok(None);
        }
        let Some((up, _)) = path.rsplit_once('\\') else { return Ok(None) };
        if self.own_key(m, path).is_none() {
            match self.reg.find(up) {
                Some(k) if self.key_access(m, k, 4, 0).is_ok() || !self.copies_key(m, k) => return Ok(None),
                Some(k) => _ = self.make_copy(m, k)?,
                None if self.own_key(m, up).is_none() => return Ok(None),
                None => {}
            }
        }
        Ok(Some(self.copy_path(m, path)))
    }

    pub fn seen_key(&self, m: &Machine, k: u32) -> Cow<'_, Key> {
        let x = self.reg.keys.get(k).unwrap();
        let own = if self.redirects(m) { self.own_key(m, &self.reg.path(k)) } else { None };
        let Some(own) = own.and_then(|k| self.reg.keys.get(k)) else { return Cow::Borrowed(x) };
        let mut all = x.clone();
        let subs = Arc::make_mut(&mut all.subs);
        own.subs.iter().for_each(|(name, k)| _ = subs.entry(name.clone()).or_insert(*k));
        let values = Arc::make_mut(&mut all.values);
        for v in own.values.iter() {
            match values.iter_mut().find(|x| reg::same(&x.name, &v.name)) {
                Some(x) => *x = v.clone(),
                None => values.push(v.clone()),
            }
        }
        Cow::Owned(all)
    }
}
