//! What an MCP client can reach on this computer: files in the folders named when the server was
//! started. The output of a hostile program can mislead a client, so the check does not rely on its
//! judgment; the command line has no such limit.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Write};
use std::path::{Component, Path, PathBuf, Prefix};

#[derive(Clone, Copy)]
pub enum Door<'a> {
    Shell,
    Agent(&'a Wall),
}

impl Door<'_> {
    pub fn shell(&self) -> bool {
        matches!(self, Door::Shell)
    }

    pub fn read(&self, p: &str) -> Result<PathBuf, String> {
        match self {
            Door::Shell => Ok(p.into()),
            Door::Agent(w) => w.read(p),
        }
    }

    pub fn holds(&self, real: &Path) -> bool {
        match self {
            Door::Shell => true,
            Door::Agent(w) => w.inside(real).is_some(),
        }
    }

    /// The real path of something that a program or an archive names. An error without a reason means that the
    /// place is not accessible, whether or not something exists there.
    pub fn find(&self, p: &Path) -> Result<PathBuf, Option<Error>> {
        match self {
            Door::Shell => real(p, &[]).map_err(Some),
            Door::Agent(w) => w.find(p),
        }
    }

    pub fn here(&self) -> Option<PathBuf> {
        match self {
            Door::Shell => std::env::current_dir().and_then(|d| d.canonicalize()).ok(),
            Door::Agent(w) => w.folders.first().cloned(),
        }
    }

    pub fn write(&self, p: &str, d: &[u8]) -> Result<(), String> {
        match self {
            Door::Shell => std::fs::write(p, d).map_err(|e| format!("cannot write {p}: {}", why(&e))),
            Door::Agent(w) => w.create(p)?.write_all(d).map_err(|e| format!("cannot write {p}: {}", why(&e))),
        }
    }
}

pub fn why(e: &std::io::Error) -> String {
    match e.kind() {
        ErrorKind::NotFound => "no such file".into(),
        ErrorKind::PermissionDenied => "permission denied".into(),
        ErrorKind::IsADirectory => "it is a folder".into(),
        k => k.to_string(),
    }
}

pub struct Wall {
    folders: Vec<PathBuf>,
}

impl Wall {
    pub fn new(start: Option<PathBuf>, more: &[String]) -> Result<Wall, String> {
        let mut folders: Vec<PathBuf> =
            start.and_then(|p| p.canonicalize().ok()).filter(|p| !holds_everything(p)).into_iter().collect();
        for m in more {
            let p = Path::new(m).canonicalize().map_err(|e| {
                format!(
                    "--allow {m}: {}",
                    if e.kind() == ErrorKind::NotFound { "no such folder".into() } else { why(&e) }
                )
            })?;
            if !p.is_dir() {
                return Err(format!("--allow {m}: not a folder"));
            }
            if !folders.contains(&p) {
                folders.push(p)
            }
        }
        Ok(Wall { folders })
    }

    pub fn names(&self) -> String {
        self.folders.iter().map(|p| plain(p)).collect::<Vec<_>>().join(", ")
    }

    fn outside(&self, p: &str) -> String {
        if self.folders.is_empty() {
            return format!("{p}: this server cannot access any folder. Start it with pretend mcp --allow FOLDER");
        }
        format!("{p} is outside of the folders this server can access ({}). Use a file inside them, or start the server with pretend mcp --allow FOLDER", self.names())
    }

    /// The absolute path, checked by its text alone. Nothing is touched yet, because merely opening
    /// a path like `\\server\a` authenticates this computer to that server.
    fn whole(&self, p: &str) -> Result<PathBuf, String> {
        let base = self.folders.first().ok_or_else(|| self.outside(p))?;
        let all = base.join(p);
        if !cfg!(windows) {
            return Ok(all);
        }
        let far = p.starts_with(['\\', '/']) && p[1..].starts_with(['\\', '/', '?']);
        if far {
            let flat = |p: &str| p.replace('/', r"\").to_lowercase() + r"\";
            let up = p.split(['/', '\\']).any(|x| x == "..");
            let named =
                self.folders.iter().map(|f| plain(f)).any(|f| f.starts_with(r"\\") && flat(p).starts_with(&flat(&f)));
            if !named || up {
                return Err(self.outside(p));
            }
        }
        let mut b = p.bytes();
        let drive = b.next().is_some_and(|c| c.is_ascii_alphabetic()) && b.next() == Some(b':');
        if drive && !matches!(b.next(), Some(b'\\' | b'/')) {
            return Err(format!(
                "{p} is relative to the current folder of that drive. Write a \\ after the drive letter"
            ));
        }
        let parts = p[if drive { 2 } else { 0 }..].split(['/', '\\']).filter(|x| !matches!(*x, "" | "." | ".."));
        let server_and_share = if far { 2 } else { 0 };
        for part in parts.skip(server_and_share) {
            if part.contains(':') {
                return Err(format!("{p} is an alternate data stream, which is not supported here"));
            }
            let stem = part.split('.').next().unwrap().trim_end().to_uppercase();
            let port = |n: &str| {
                stem.strip_prefix(n)
                    .is_some_and(|x| x.chars().count() == 1 && x.chars().all(|c| "0123456789¹²³".contains(c)))
            };
            if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$")
                || port("COM")
                || port("LPT")
            {
                return Err(format!("{p} is a Windows device, not a file"));
            }
        }
        Ok(all)
    }

    fn inside<'a>(&self, real: &'a Path) -> Option<&'a Path> {
        self.folders.iter().find_map(|f| real.strip_prefix(f).ok())
    }

    fn find(&self, all: &Path) -> Result<PathBuf, Option<Error>> {
        match real(all, &self.folders) {
            Ok(p) if self.inside(&p).is_some() => Ok(p),
            Ok(_) => Err(None),
            Err(e) => Err(Some(e).filter(|_| self.ends_inside(all))),
        }
    }

    /// Whether a path that cannot be resolved fails inside of the folders. Only then may an error say why, because
    /// the reason tells what exists. A link that leads nowhere counts as the place that it names.
    fn ends_inside(&self, all: &Path) -> bool {
        let mut all = all.to_path_buf();
        for _ in 0..LINKS {
            let deepest =
                all.ancestors().skip(1).find_map(|a| Some((real(a, &self.folders).ok()?, all.strip_prefix(a).ok()?)));
            let Some((there, rest)) = deepest.filter(|d| self.inside(&d.0).is_some()) else { return false };
            let mut rest = rest.components();
            // a name with slashes in it can be the path of another computer
            let next = rest.next().map(|x| there.join(x)).filter(|x| reaches(x, &there, &self.folders));
            let Some(next) = next else { return false };
            let Ok(to) = std::fs::read_link(next) else { return true };
            all = there.join(to).join(rest.as_path());
            if !reaches(&all, &there, &self.folders) {
                return false;
            }
        }
        false
    }

    pub fn read(&self, p: &str) -> Result<PathBuf, String> {
        self.find(&self.whole(p)?).map_err(|e| match e {
            Some(e) => format!("cannot read {p}: {}", why(&e)),
            None => self.outside(p) + &other_way(p),
        })
    }

    fn create(&self, p: &str) -> Result<File, String> {
        let all = self.whole(p)?;
        let name = all
            .file_name()
            .filter(|_| !p.ends_with(['/', '\\']))
            .ok_or_else(|| format!("{p} contains no name for the file"))?
            .to_owned();
        let folder = all.parent().unwrap_or(&all);
        let folder = self.find(folder).map_err(|e| match e {
            Some(_) => format!("cannot write {p}: there is no folder {}", plain(folder)),
            None => self.outside(p),
        })?;
        let way = self.inside(&folder).ok_or_else(|| self.outside(p))?;
        if way.iter().chain([name.as_os_str()]).any(|x| x.to_string_lossy().starts_with('.')) {
            return Err(format!("cannot write {p}: names that begin with a dot are reserved for settings of other programs. Use a different name"));
        }
        if starts_things(&folder, &name) {
            return Err(format!(
                "cannot write {p}: files in this place can start by themselves. Use a different place"
            ));
        }
        // Windows strips these, so the file would get a different name than the one that was checked
        if cfg!(windows) && name.to_string_lossy().ends_with(['.', ' ']) {
            return Err(format!("cannot write {p}: a file name cannot end with a dot or a space"));
        }
        let real = folder.join(&name);
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        // FILE_FLAG_OPEN_REPARSE_POINT, so that a dangling link is not followed
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::custom_flags(&mut o, 0x0020_0000);
        o.open(&real).map_err(|e| match real.symlink_metadata() {
            Ok(_) => format!(
                "{p} exists already, and existing files are not overwritten. Unused name: {}",
                free(&folder, &name)
            ),
            Err(_) => format!("cannot write {p}: {}", why(&e)),
        })
    }
}

const LINKS: u32 = 40;

/// Like `canonicalize`, except that on Windows a link to a device or another computer is an error, unless the path or
/// one of `known` is on that computer as well. Opening such a link authenticates this computer to the other one.
pub fn real(p: &Path, known: &[PathBuf]) -> std::io::Result<PathBuf> {
    if !cfg!(windows) {
        return p.canonicalize();
    }
    let mut at = std::path::absolute(p)?;
    for _ in 0..LINKS {
        if !reaches(&at, p, known) {
            break;
        }
        // The outermost link is replaced first. The folders around it are real ones then, so `..` in its target is
        // clear, and in the end nothing is opened through a link.
        let folders: Vec<&Path> = at.ancestors().collect();
        let link = folders.iter().rev().find_map(|a| Some((*a, std::fs::read_link(a).ok()?)));
        let Some((link, to)) = link else { return at.canonicalize() };
        let next = link.parent().unwrap_or(link).join(to).join(at.strip_prefix(link).unwrap_or(Path::new("")));
        // as Windows has it: a server does not choose files of this computer
        if server(link).is_some() && server(&next).is_none() {
            break;
        }
        at = next.components().collect();
    }
    Err(ErrorKind::PermissionDenied.into())
}

/// Whether opening `to` contacts no computer other than those of `from` and `known`, and no device.
pub fn reaches(to: &Path, from: &Path, known: &[PathBuf]) -> bool {
    let s = server(to);
    s.is_none() || s == server(from) || known.iter().any(|k| s == server(k))
}

fn server(p: &Path) -> Option<String> {
    let Some(Component::Prefix(x)) = p.components().next() else { return None };
    let name = match x.kind() {
        Prefix::Disk(_) | Prefix::VerbatimDisk(_) => return None,
        Prefix::UNC(s, _) | Prefix::VerbatimUNC(s, _) | Prefix::Verbatim(s) | Prefix::DeviceNS(s) => s,
    };
    // a disk that is mounted in a folder has no letter
    Some(name.to_string_lossy().to_lowercase()).filter(|n| !n.starts_with("volume{"))
}

fn folder_of(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).filter(|v| !v.is_empty()).and_then(|v| Path::new(&v).canonicalize().ok())
}

/// Whether unrelated things are below this folder: it is a drive, the home folder, or a folder around that.
pub fn holds_home(p: &Path) -> bool {
    let home = folder_of(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    p.parent().is_none() || home.is_some_and(|h| h.starts_with(p))
}

fn holds_everything(p: &Path) -> bool {
    let linux = ["/usr", "/etc", "/bin", "/sbin", "/lib", "/var", "/boot", "/dev", "/proc", "/sys"];
    let system: Vec<PathBuf> =
        if cfg!(windows) { folder_of("SystemRoot").into_iter().collect() } else { linux.map(PathBuf::from).into() };
    holds_home(p) || system.iter().any(|s| p.starts_with(s))
}

fn starts_things(folder: &Path, name: &OsStr) -> bool {
    let parts: Vec<String> = folder.iter().chain([name]).map(|x| x.to_string_lossy().to_lowercase()).collect();
    let folders = [
        "start menu",
        "autostart",
        "launchagents",
        "launchdaemons",
        "init.d",
        "profile.d",
        "systemd",
        "windowspowershell",
    ];
    let starts = |x: &str| {
        folders.contains(&x) || matches!(x, "autorun.inf" | "desktop.ini" | "profile.ps1") || x.starts_with("cron.")
    };
    // PowerShell 7 uses a folder whose name is too common to be reserved as a whole
    let powershell = |x: &[String]| x[0] == "powershell" && matches!(&x[1][..], "modules" | "powershell.config.json");
    parts.iter().any(|x| starts(x) || x.ends_with("_profile.ps1")) || parts.windows(2).any(powershell)
}

fn free(folder: &Path, name: &OsStr) -> String {
    let n = name.to_string_lossy();
    let (stem, end) = n.rsplit_once('.').map_or((&*n, String::new()), |(a, b)| (a, format!(".{b}")));
    (2..).map(|i| format!("{stem}-{i}{end}")).find(|n| folder.join(n).symlink_metadata().is_err()).unwrap()
}

pub fn lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    match out.to_str() {
        Some(t) if cfg!(windows) && t.as_bytes().get(1) == Some(&b':') => {
            format!(r"\\?\{}{}", t[..1].to_uppercase(), &t[1..]).into()
        }
        _ => out,
    }
}

pub fn plain(p: &Path) -> String {
    let t = p.display().to_string();
    match (t.strip_prefix(r"\\?\UNC\"), t.strip_prefix(r"\\?\")) {
        (Some(x), _) => format!(r"\\{x}"),
        (_, Some(x)) => x.into(),
        _ => t,
    }
}

fn other_way(p: &str) -> String {
    let drive = |c: &str| c.len() == 1 && c.as_bytes()[0].is_ascii_alphabetic();
    if cfg!(windows) {
        let rest =
            p.strip_prefix("/mnt/").or(p.strip_prefix('/')).and_then(|r| r.split_once('/')).filter(|r| drive(r.0));
        return rest.map_or(String::new(), |(d, r)| {
            format!(". Did you mean {}:\\{}?", d.to_uppercase(), r.replace('/', "\\"))
        });
    }
    let rest = p.split_once(':').filter(|r| drive(r.0) && r.1.starts_with(['\\', '/']));
    rest.map_or(String::new(), |(d, r)| format!(". Did you mean /mnt/{}{}?", d.to_lowercase(), r.replace('\\', "/")))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> (Dir, Wall) {
            let d = std::env::temp_dir().join(format!("pretend-wall-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            for x in ["work/sub", "work/.git", "work/Start Menu", "work/PowerShell/Modules", "other", "work2"] {
                std::fs::create_dir_all(d.join(x)).unwrap()
            }
            for x in ["work/a.bin", "work/sub/b.bin", "other/key", "work2/key"] {
                std::fs::write(d.join(x), x).unwrap()
            }
            let w = Wall::new(Some(d.join("work")), &[]).unwrap();
            (Dir(d), w)
        }

        fn at(&self, x: &str) -> String {
            self.0.join(x).display().to_string()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reads_only_inside() {
        let (d, w) = Dir::new("read");
        for good in [
            "a.bin".to_string(),
            "sub/../a.bin".into(),
            "./sub/b.bin".into(),
            d.at("work/a.bin"),
            d.at("other/../work/a.bin"),
        ] {
            assert!(w.read(&good).is_ok(), "{good}: {:?}", w.read(&good))
        }
        for bad in [
            "../other/key".to_string(),
            "sub/../../other/key".into(),
            d.at("other/key"),
            d.at("work2/key"),
            d.at("other/missing"),
            "/etc/passwd".into(),
            "../missing".into(),
        ] {
            let e = w.read(&bad).unwrap_err();
            assert!(e.contains("outside") && e.contains("--allow"), "{bad}: {e}")
        }
        assert!(w.read("missing").unwrap_err().contains("no such file"));
    }

    #[test]
    fn writes_only_new_files_in_plain_places() {
        let (d, w) = Dir::new("write");
        let door = Door::Agent(&w);
        door.write("sub/new.bin", b"x").unwrap();
        assert_eq!(std::fs::read(d.at("work/sub/new.bin")).unwrap(), b"x");
        let e = door.write("a.bin", b"x").unwrap_err();
        assert!(e.contains("exists already") && e.contains("a-2.bin"), "{e}");
        assert_eq!(std::fs::read(d.at("work/a.bin")).unwrap(), b"work/a.bin");
        for (bad, says) in [
            ("../other/new", "outside"),
            (".bashrc", "dot"),
            (".git/hooks", "dot"),
            ("sub/../.git/x", "dot"),
            ("Start Menu/x.bin", "by themselves"),
            ("Autorun.inf", "by themselves"),
            ("Profile.ps1", "by themselves"),
            ("sub/Microsoft.PowerShell_profile.ps1", "by themselves"),
            ("PowerShell/powershell.config.json", "by themselves"),
            ("PowerShell/Modules/x.psm1", "by themselves"),
            ("nowhere/x", "no folder"),
            ("sub/", "no name"),
            ("..", ""),
        ] {
            let e = door.write(bad, b"x").unwrap_err();
            assert!(e.contains(says), "{bad}: {e}")
        }
        door.write("PowerShell/sample.ps1", b"x").unwrap();
        Door::Shell.write(&d.at("other/key"), b"y").unwrap();
    }

    #[test]
    fn links_are_followed_before_the_question() {
        let (d, w) = Dir::new("link");
        let made = |to: String, at: String| {
            #[cfg(unix)]
            return std::os::unix::fs::symlink(to, at).is_ok();
            #[cfg(windows)]
            return std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J", &at.replace('/', "\\"), &to.replace('/', "\\")])
                .output()
                .is_ok_and(|o| o.status.success());
        };
        assert!(made(d.at("other"), d.at("work/out")) && made(d.at("work/sub"), d.at("work/in")));
        assert!(made(d.at("work/in"), d.at("work/again")));
        assert!(w.read("out/key").unwrap_err().contains("outside"));
        assert!(Door::Agent(&w).write("out/new", b"x").unwrap_err().contains("outside"));
        assert_eq!(w.read("in/b.bin").unwrap(), w.read("sub/b.bin").unwrap());
        assert_eq!(w.read("again/b.bin").unwrap(), w.read("sub/b.bin").unwrap());
        assert!(w.read("in/none").unwrap_err().contains("no such file"));
        // the same words for a file that exists outside and for one that does not
        for (there, not) in [("out/key", "out/none"), ("out/../other/key", "out/../other/none")] {
            assert_eq!(w.read(there).unwrap_err().replace(there, ""), w.read(not).unwrap_err().replace(not, ""));
        }
        assert!(Door::Agent(&w).write("out/none/new", b"x").unwrap_err().contains("outside"));
        #[cfg(unix)]
        {
            assert!(made(d.at("other/later"), d.at("work/dangling")));
            assert!(Door::Agent(&w).write("dangling", b"x").unwrap_err().contains("exists already"));
            assert!(!Path::new(&d.at("other/later")).exists());
            assert!(w.read("dangling").unwrap_err().contains("outside"));
            assert!(made("dangling".into(), d.at("work/chain")) && made("round".into(), d.at("work/round")));
            assert!(w.read("chain").unwrap_err().contains("outside") && w.read("round").is_err());
            assert!(made("sub/later".into(), d.at("work/soon")));
            assert!(w.read("soon").unwrap_err().contains("no such file"))
        }
    }

    #[test]
    #[cfg(windows)]
    fn a_folder_on_a_server_has_the_same_rules() {
        let w = Wall { folders: vec![r"\\?\UNC\nas\samples".into()] };
        for good in [r"\\nas\samples\a.bin", "//NAS/Samples/sub/b.bin", r"\\nas\samples", "a.bin"] {
            assert!(w.whole(good).is_ok(), "{good}: {:?}", w.whole(good))
        }
        for (bad, says) in [
            (r"\\nas\samples\a.bin:hidden", "alternate data stream"),
            (r"\\nas\samples\a.bin::$DATA", "alternate data stream"),
            (r"\\nas\samples\sub\NUL.txt", "Windows device"),
            ("//nas/samples/com1", "Windows device"),
            ("a.bin:hidden", "alternate data stream"),
            (r"\\nas\samples\..\private\x", "outside"),
            (r"\\nas\samples2\x", "outside"),
            (r"\\nas2\samples\x", "outside"),
        ] {
            let e = w.whole(bad).unwrap_err();
            assert!(e.contains(says), "{bad}: {e}")
        }
    }

    #[test]
    #[cfg(windows)]
    fn other_computers_are_known_by_their_text() {
        let from = Path::new(r"\\?\C:\samples");
        for far in [
            r"\\nas\share\x",
            "//nas/share/x",
            r"\/nas\share",
            r"\\?\UNC\nas\share",
            r"\\?\GLOBALROOT\Device\Mup\nas\x",
            r"\\.\pipe\x",
            "//./pipe/x",
            "//?/UNC/nas/share",
        ] {
            assert!(!reaches(&from.join(far), from, &[]), "{far}")
        }
        for near in
            [r"D:\x", "c:/x", "x", r"..\x", "/x", r"\\?\D:\x", r"\\?\Volume{12345678-0000-0000-0000-100000000000}\x"]
        {
            assert!(reaches(&from.join(near), from, &[]), "{near}")
        }
        let nas = [PathBuf::from(r"\\?\UNC\NAS\samples")];
        assert!(reaches(Path::new(r"\\nas\other\x"), from, &nas) && !reaches(Path::new(r"\\nas2\x\y"), from, &nas));
        assert!(reaches(Path::new(r"\\nas\other\x"), &nas[0], &[]))
    }

    /// A device that does not exist stands for another computer, which a test must not contact.
    #[test]
    #[cfg(windows)]
    fn links_to_a_device_are_not_followed() {
        let (d, w) = Dir::new("device");
        std::fs::create_dir(d.at("work/sub/deep")).unwrap();
        let made =
            [(r"sub\deep", "work/in"), (r"..\out", "work/sub/deep/up"), (r"\\.\pretend-nothing\x", "work/sub/out")]
                .map(|(to, at)| std::os::windows::fs::symlink_dir(to, d.at(at)).is_ok());
        // only an administrator can create them, unless the computer is in developer mode
        if made != [true; 3] {
            return;
        }
        for bad in ["work/sub/out", "work/sub/out/x", "work/sub/deep/up/x", "work/in/up/x"] {
            assert_eq!(real(Path::new(&d.at(bad)), &[]).unwrap_err().kind(), ErrorKind::PermissionDenied, "{bad}");
            assert!(w.read(&d.at(bad)).unwrap_err().contains("outside"), "{bad}")
        }
    }

    #[test]
    #[cfg(windows)]
    fn a_name_with_slashes_is_not_opened_as_a_path() {
        let (_d, w) = Dir::new("slashes");
        let all = PathBuf::from(format!(r"{}\//./pretend-nothing/x\y", w.folders[0].display()));
        assert!(!w.ends_inside(&all) && w.ends_inside(&w.folders[0].join("missing/y")));
    }

    #[test]
    fn a_drive_and_a_home_hold_everything() {
        let home = folder_of(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap();
        assert!(home.ancestors().all(holds_home));
        assert!(!holds_home(&home.join("samples")) && !holds_home(&home.join("samples/sub")));
    }

    #[test]
    #[cfg(windows)]
    fn tricks_of_windows() {
        let (d, w) = Dir::new("tricks");
        #[rustfmt::skip]
        let bad = [
            r"\\127.0.0.1\C$\x", "//127.0.0.1/C$/x", r"\/127.0.0.1\x", r"\\.\PhysicalDrive0", r"\\.\pipe\x", r"\\?\C:\x", r"\??\C:\x", "CON", "nul", "sub/Aux.txt",
            "com1", "LPT9.log", "COM¹", "CONIN$", "a.bin:hidden", "a.bin::$DATA", "sub:x", "C:a.bin", "D:", "a.bin ", "a.bin.",
        ];
        for bad in bad {
            assert!(Door::Agent(&w).write(bad, b"x").is_err(), "{bad}");
            assert!(bad.ends_with([' ', '.']) || w.read(bad).is_err(), "{bad}")
        }
        w.read(&d.at("WORK/SUB/B.BIN").to_uppercase()).unwrap();
        assert!(w.read(&d.at(r"other\KEY")).is_err());
        assert!(Door::Agent(&w).write(&d.at("work/A.BIN"), b"x").unwrap_err().contains("exists already"));
        assert!(w.read("/d/tmp/nothing").unwrap_err().contains(r"D:\tmp\nothing"));
        assert!(w.whole("comma.txt").is_ok() && w.whole("console.log").is_ok() && w.whole("com10").is_ok());
    }

    #[test]
    fn a_whole_home_is_no_working_folder() {
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).unwrap();
        let w = Wall::new(Some(home.clone()), &[]).unwrap();
        assert!(w.read("x").unwrap_err().contains("--allow"));
        assert!(Wall::new(Some(if cfg!(windows) { r"C:\Windows\System32" } else { "/usr/bin" }.into()), &[])
            .unwrap()
            .folders
            .is_empty());
        assert_eq!(Wall::new(None, &[home.display().to_string()]).unwrap().folders.len(), 1);
        assert!(Wall::new(None, &["/no/such/folder".into()]).is_err());
    }
}
