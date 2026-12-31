//! Programs started by the system instead of another program: services, scheduled tasks and WMI
//! requests.

use super::load::{env_block, Origin, Params};
use super::services::win32;
use super::token::{sid, Token};
use super::*;
use pretend_core::mem::Mem;

#[derive(Default)]
pub struct Launch {
    pub command: String,
    pub program: Option<String>,
    pub folder: String,
    pub parent: u32,
    pub token: Option<Token>,
    pub show: u32,
    pub startup: u32,
    pub suspended: bool,
    pub env: Option<Vec<u8>>,
    pub priority: Option<u32>,
}

pub fn program_of(m: &Machine, line: &str) -> Option<String> {
    let line = line.trim_start();
    let there = |p: &str| {
        let p = p.trim();
        let p = p.strip_prefix(r"\SystemRoot\").map_or(p.to_string(), |r| format!(r"C:\Windows\{r}"));
        let p = p.strip_prefix(r"\??\").unwrap_or(&p);
        let folders: &[&str] = if p.as_bytes().get(1) == Some(&b':') {
            &[""]
        } else {
            &[r"C:\Windows\System32\", r"C:\Windows\System\", r"C:\Windows\"]
        };
        let last = p.rsplit('\\').next().unwrap_or("");
        let names = if last.contains('.') { vec![p.to_string()] } else { vec![format!("{p}.exe"), p.to_string()] };
        folders.iter().flat_map(|f| names.iter().map(move |n| format!("{f}{n}"))).find(|p| {
            let node = m.sys.world.files.find(&load::vfs_path(p));
            node.and_then(|n| m.sys.world.files.get(n)).is_some_and(|n| n.data().is_some())
        })
    };
    if let Some(rest) = line.strip_prefix('"') {
        return there(rest.split('"').next().unwrap());
    }
    // without quotes, every space may end the program path
    let ends = line.match_indices(' ').map(|x| x.0).chain([line.len()]);
    ends.take(64).find_map(|e| there(&line[..e]))
}

pub const BAD: u32 = 193;

const ON: u32 = 7;
const SYSTEM: &[(u32, bool)] = &[
    (3, false),
    (4, true),
    (5, false),
    (7, true),
    (8, false),
    (9, false),
    (10, false),
    (11, true),
    (12, false),
    (13, true),
    (14, true),
    (15, true),
    (16, true),
    (17, false),
    (18, false),
    (19, false),
    (20, true),
    (21, true),
    (22, false),
    (23, true),
    (25, false),
    (28, false),
    (29, true),
    (30, true),
    (31, false),
    (33, true),
    (34, true),
    (35, true),
    (36, true),
];

const LOCAL: &[(u32, bool)] = &[
    (3, false),
    (5, false),
    (12, false),
    (19, false),
    (21, false),
    (23, true),
    (25, false),
    (29, true),
    (30, true),
    (33, false),
    (34, false),
];

const NETWORK: &[(u32, bool)] = &[
    (3, false),
    (5, false),
    (19, false),
    (21, false),
    (23, true),
    (25, false),
    (29, true),
    (30, true),
    (33, false),
    (34, false),
];

impl Token {
    pub fn of_service(m: &Machine, account: &str, service: &str) -> Option<Token> {
        let me = &m.sys.world.me;
        let name = account.rsplit('\\').next().unwrap_or("").to_lowercase().replace(' ', "");
        Some(match name.as_str() {
            "" | "localsystem" | "system" => Token::of_system(18, service),
            "localservice" => Token::of_system(19, service),
            "networkservice" => Token::of_system(20, service),
            _ if account.to_lowercase().starts_with(r"nt service\") => Token::of_system(20, service),
            n if n == me.user.to_lowercase() => {
                let mut t = Token::user(me, 0x3_e7a1).raised();
                t.session = 0;
                t.groups.insert(1, (sid(5, &[6]), ON));
                t
            }
            _ => return None,
        })
    }

    /// LocalSystem 18, LocalService 19 or NetworkService 20.
    pub fn of_system(rid: u32, service: &str) -> Token {
        let who = sid(5, &[rid]);
        let admins = sid(5, &[32, 544]);
        let everybody = [sid(1, &[0]), sid(5, &[11]), sid(5, &[6]), sid(2, &[1]), sid(5, &[15]), sid(2, &[0])];
        let mut groups: Vec<_> = everybody.into_iter().map(|s| (s, ON)).collect();
        groups.push(if rid == 18 { (admins.clone(), 0xe) } else { (sid(5, &[32, 545]), ON) });
        if !service.is_empty() {
            groups.push((secure::service_sid(service), 0xf))
        }
        groups.push((sid(16, &[16384]), 0x60));
        let (logon, rights) = match rid {
            18 => (0x3e7, SYSTEM),
            19 => (0x3e5, LOCAL),
            _ => (0x3e4, NETWORK),
        };

        const ALL: u32 = 0x1000_0000;
        let second = if rid == 18 { (0xa002_0000, &admins) } else { (ALL, &sid(5, &[18])) };
        let dacl = secure::acl(&[secure::Ace::new(0, 0, ALL, &who), secure::Ace::new(0, 0, second.0, second.1)]);
        Token {
            id: 0,
            logon,
            primary: true,
            level: 0,
            owner: if rid == 18 { admins.clone() } else { who.clone() },
            group: who.clone(),
            user: who,
            groups,
            rights: rights.iter().map(|(r, on)| (*r, if *on { 3 } else { 0 })).collect(),
            integrity: 16384,
            session: 0,
            inert: false,
            restricted: vec![],
            virtualize: false,
            dacl,
            modified: logon,
        }
    }
}

pub fn env_of(m: &Machine, t: &Token) -> Vec<(String, String)> {
    let mut env = root::default_env(&m.sys.world);
    let own = |rid: u32| t.user == sid(5, &[rid]);
    let home = match () {
        _ if own(18) => r"C:\WINDOWS\system32\config\systemprofile",
        _ if own(19) => r"C:\WINDOWS\ServiceProfiles\LocalService",
        _ if own(20) => r"C:\WINDOWS\ServiceProfiles\NetworkService",
        _ => return env,
    };
    env.retain(|(k, _)| {
        !matches!(
            k.as_str(),
            "HOMEDRIVE"
                | "HOMEPATH"
                | "LOGONSERVER"
                | "OneDrive"
                | "SESSIONNAME"
                | "USERDNSDOMAIN"
                | "USERDOMAIN_ROAMINGPROFILE"
        )
    });
    for (k, v) in env.iter_mut() {
        *v = match k.as_str() {
            "USERPROFILE" => home.into(),
            "APPDATA" => format!(r"{home}\AppData\Roaming"),
            "LOCALAPPDATA" => format!(r"{home}\AppData\Local"),
            "TEMP" | "TMP" if own(18) => r"C:\WINDOWS\TEMP".into(),
            "TEMP" | "TMP" => format!(r"{home}\AppData\Local\Temp"),
            "USERNAME" if own(19) => "LOCAL SERVICE".into(),
            "USERNAME" => format!("{}$", m.sys.world.host),
            "USERDOMAIN" if own(19) => "NT AUTHORITY".into(),
            "USERDOMAIN" => m.sys.world.me.group(),
            _ => continue,
        }
    }
    env
}

impl Windows {
    pub fn launch(&mut self, m: &mut Machine, l: Launch) -> Result<Result<(u32, u32), u32>, Out> {
        let Some(path) = program_of(m, &l.program.map_or(l.command.clone(), |p| format!("\"{p}\""))) else {
            return Ok(Err(win32::NOT_FOUND));
        };
        let Some(node) = m.sys.world.files.find(&load::vfs_path(&path)) else { return Ok(Err(win32::NOT_FOUND)) };
        let nt = self.device_path_of(m, node);
        let image = match self.image_section(m, node, &nt) {
            Ok(i) if i.image.as_ref().is_some_and(|i| i.pe.starts()) => i,
            Ok(_) | Err(Out::St(_)) => return Ok(Err(BAD)),
            Err(o) => return Err(o),
        };
        let token = l.token.unwrap_or_else(|| Token::user(&m.sys.world.me, 0x3_e7a1));
        let desktop = if token.session == 0 { "" } else { r"WinSta0\Default" };
        let env = l.env.unwrap_or_else(|| env_block(&env_of(m, &token)));
        let token = self.add_token(token);
        let pid = self.new_id();
        let mut mem = Mem::new();
        mem.max_pages = m.cpu.mem.max_pages;
        m.add_memory(pid, mem);
        let origin = Origin {
            parent: l.parent,
            token,
            handles: BTreeMap::new(),
            path: nt.as_str().into(),
            command: l.command.as_str().into(),
            job: 0,
            hard_errors: 0,
            priority: l.priority.unwrap_or(2),
        };
        let p = Params {
            flags: 0x4001,
            // -3 is CONSOLE_CREATE_NO_WINDOW
            console: if l.show == 0 { -3i64 as u64 } else { 0 },
            cwd: if l.folder.ends_with('\\') { l.folder } else { format!("{}\\", l.folder) },
            image: path.clone(),
            command: l.command.clone(),
            title: path,
            desktop: desktop.into(),
            group: pid,
            show: l.show,
            start: l.startup,
            ..Default::default()
        };
        let r = self.new_process(m, pid, &image, origin, &mut |at| (p.block(at), env.clone()));
        self.release(m, token);
        let spec = thread::Spec { suspended: l.suspended, ..thread::Spec::first(&image) };
        match r.and_then(|_| self.new_thread(m, pid, &spec)) {
            Ok(tid) => {
                m.event(What::Process { text: format!("the system started process {pid}: {}", l.command).into() });
                Ok(Ok((pid, tid)))
            }
            Err(o) => {
                self.undo_process(m, pid, &o);
                match o {
                    Out::St(_) => Ok(Err(BAD)),
                    o => Err(o),
                }
            }
        }
    }
}
