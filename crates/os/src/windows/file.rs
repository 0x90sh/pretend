//! File objects of every kind, with [`Body`] for what is behind one. Disk files are handled here,
//! the other kinds in `pipe.rs`, `console.rs` and `afd/`.

use super::names::reach;
use super::request::{Io, Op, Req, Sort};
use super::root::VOLUME;
use super::streams::{split_stream, Part};
use super::*;
use crate::machine::Place;
use crate::vfs::{Data, Id, Kind as NodeKind, Node, Vfs, SHARES};
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("CreateFile", |w, m, a| {
        let size = if a[4] == 0 { 0 } else { m.cpu.read_u64(a[4])? };
        let more = Want {
            attributes: a[5] as u32,
            share: a[6] as u32,
            how: a[7] as u32,
            options: a[8] as u32,
            ea: (a[9], a[10] as u32),
            size,
            ..Default::default()
        };
        create(w, m, a, more)
    }),
    ("OpenFile", |w, m, a| {
        create(w, m, a, Want { share: a[4] as u32, how: OPEN, options: a[5] as u32, ..Default::default() })
    }),
    ("DeleteFile", delete),
    ("ReadFile", read),
    ("WriteFile", write),
    ("CopyFileChunk", copy_chunk),
    ("QueryDirectoryFile", |w, m, a| {
        let flags = (a[10] as u8 != 0) as u32 | ((a[8] as u8 != 0) as u32) << 1;
        dir::query(w, m, a, flags)
    }),
    ("QueryDirectoryFileEx", |w, m, a| dir::query(w, m, a, a[8] as u32)),
    ("FlushBuffersFile", |w, m, a| flush(w, m, a[0], a[1])),
    ("FlushBuffersFileEx", |w, m, a| flush(w, m, a[0], a[4])),
    ("QueryEaFile", |w, m, a| w.file(m, a[0], 8).and(Err(Out::St(st::NO_EAS_ON_FILE)))),
    ("SetEaFile", |w, m, a| w.file(m, a[0], 0x10).and(Err(Out::St(st::EAS_NOT_SUPPORTED)))),
    ("QueryQuotaInformationFile", |w, m, a| w.file(m, a[0], 0).and(Err(Out::St(st::ACCESS_DENIED)))),
    ("CreateNamedPipeFile", pipe::create),
    ("CreateMailslotFile", pipe::create_mailslot),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Dev {
    Volume,
    /// A drive other than C:, by its letter.
    Drive(u8),
    Null,
    Console,
    Pipes,
    Mailslots,
    Network,
    Afd,
    Cng,
    Ksec,
    Mounts,
    Nsi,
    Config,
    Media,
    Beep,
    Disk,
    NetBt,
    Dfs,
    Around,
    Redirector,
    Filters,
    FilterPorts,
    Blocks,
    Pnp(u16),
    Own(u32),
}

pub const DEVICES: &[(&str, Dev)] = &[
    (VOLUME, Dev::Volume),
    (r"\Device\Null", Dev::Null),
    (r"\Device\ConDrv", Dev::Console),
    (r"\Device\NamedPipe", Dev::Pipes),
    (r"\Device\Mailslot", Dev::Mailslots),
    (r"\Device\Mup", Dev::Network),
    (r"\Device\Afd", Dev::Afd),
    (r"\Device\CNG", Dev::Cng),
    (r"\Device\KsecDD", Dev::Ksec),
    (r"\Device\MountPointManager", Dev::Mounts),
    (r"\Device\Nsi", Dev::Nsi),
    (r"\Device\DeviceApi", Dev::Config),
    (media::DEVICE, Dev::Media),
    (r"\Device\Beep", Dev::Beep),
    (r"\Device\Harddisk0\DR0", Dev::Disk),
    (r"\Device\DfsClient", Dev::Dfs),
    (r"\Device\LanmanDatagramReceiver", Dev::Around),
    (r"\Device\LanmanRedirector", Dev::Redirector),
    (r"\Device\WMIDataDevice", Dev::Blocks),
    (filters::DEVICE, Dev::Filters),
    (filters::DOOR, Dev::FilterPorts),
];

#[derive(Clone, Keep)]
pub enum Body {
    Disk(Id),
    Dev(Dev),
    Media(u32),
    Filter(filters::Of),
    Std(u8),
    Pipe(pipe::End),
    Mailslot {
        slot: u32,
        server: bool,
    },
    Con(console::End),
    Sock(Arc<afd::Sock>),
    /// Opened on a driver loaded in the machine, with the address of its `FILE_OBJECT`.
    Own(u64),
    Over,
}

#[derive(Clone, Keep)]
pub struct File {
    pub path: Arc<str>,
    pub nt: Arc<str>,
    pub body: Body,
    pub stood: Option<Id>,
    pub access: u32,
    pub share: u32,
    pub options: u32,
    pub pos: u64,
    pub signaled: bool,
    pub port: Option<(u32, u64)>,
    /// `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` and related flags.
    pub modes: u32,
    pub delete: bool,
    pub gone: bool,
    pub listing: Option<Arc<dir::Listing>>,
    pub locks: Arc<Vec<locks::Lock>>,
    pub watch: Option<Arc<watch::Watch>>,
    pub dirty: u32,
    /// Timestamps that writes through this handle leave alone, one bit for each of `Node::times`.
    pub still: u8,
}

impl File {
    pub fn new(path: &str, nt: &str, body: Body) -> File {
        File {
            path: path.into(),
            nt: nt.into(),
            body,
            stood: None,
            access: 0x1f_01ff,
            share: 7,
            options: SYNC,
            pos: 0,
            signaled: false,
            port: None,
            modes: 0,
            delete: false,
            gone: false,
            listing: None,
            locks: Default::default(),
            watch: None,
            dirty: 0,
            still: 0,
        }
    }

    pub fn disk(m: &mut Machine, node: Id, path: &str, nt: &str, access: u32, options: u32) -> File {
        if let Some(n) = m.sys.world.files.get_mut(node) {
            n.opens += 1
        }
        File { access, share: 5, options, ..File::new(path, nt, Body::Disk(node)) }
    }

    pub fn device_path(&self) -> String {
        self.nt.to_string()
    }

    pub fn keys(&self) -> bool {
        matches!(self.body, Body::Con(console::End { what: console::Obj::Input, .. }))
    }

    pub fn node(&self) -> Option<Id> {
        match self.body {
            Body::Disk(n) => Some(n),
            _ => None,
        }
    }

    pub fn stands_on(&self) -> Option<Id> {
        self.stood.or(self.node())
    }

    pub fn pipe(&self) -> Option<u32> {
        match self.body {
            Body::Pipe(e) => Some(e.pipe),
            _ => None,
        }
    }

    pub fn waits(&self) -> bool {
        self.options & SYNC != 0
    }

    fn in_sectors(&self, buf: u64, from: u64, len: u64) -> Result<(), Out> {
        let odd = !from.is_multiple_of(scatter::SECTOR) || !len.is_multiple_of(scatter::SECTOR) || buf & 3 != 0;
        if self.options & UNBUFFERED != 0 && odd {
            Err(Out::St(st::INVALID_PARAMETER))
        } else {
            Ok(())
        }
    }
}

/// The folder of a share that was filled with files, by a path like `\\server\share\file`.
pub fn share_of(files: &Vfs, path: &str) -> Result<Id, u32> {
    let mut parts = path.trim_start_matches('\\').split('\\');
    let (server, share) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let there = |p: &str| if server.is_empty() { None } else { files.find(&format!("{SHARES}{p}")) };
    there(server).ok_or(st::BAD_NETWORK_PATH)?;
    there(&format!("{server}/{share}")).filter(|_| !share.is_empty()).ok_or(st::BAD_NETWORK_NAME)
}

pub const PIECE: u64 = 1 << 20;
const SYNC: u32 = 0x30;
/// `FILE_NO_INTERMEDIATE_BUFFERING`: offset and length must be sector aligned.
pub const UNBUFFERED: u32 = 8;
const DIRECTORY: u32 = 1;
const NO_DIRECTORY: u32 = 0x40;
const BY_NUMBER: u32 = 0x2000;
const DELETE_ON_CLOSE: u32 = 0x1000;
pub const LINK_ITSELF: u32 = 0x20_0000;

pub const SUPERSEDE: u32 = 0;
pub const OPEN: u32 = 1;
pub const CREATE: u32 = 2;
pub const OPEN_IF: u32 = 3;
pub const OVERWRITE: u32 = 4;
pub const OVERWRITE_IF: u32 = 5;

#[derive(Default, Clone)]
pub struct Want {
    pub access: u32,
    pub share: u32,
    pub how: u32,
    pub options: u32,
    pub attributes: u32,
    pub ea: (u64, u32),
    pub size: u64,
    pub number: Option<Vec<u8>>,
    pub sd: Option<secure::Sd>,
    pub version: Option<u16>,
    /// Impersonation level, dynamic tracking, and effective only, as in
    /// `SECURITY_QUALITY_OF_SERVICE`.
    pub qos: Option<(u32, bool, bool)>,
}

impl Windows {
    pub fn file(&self, m: &Machine, h: u64, access: u32) -> Result<(u32, &File), Out> {
        let (o, f) = self.file_itself(m, h, access)?;
        match self.behind(f) {
            Some(i) => kind_of!(self, i, Ob::File(f) => (i, &**f)),
            None => Ok((o, f)),
        }
    }

    pub fn file_itself(&self, m: &Machine, h: u64, access: u32) -> Result<(u32, &File), Out> {
        let o = self.need(m, h, "File", access)?;
        let f = kind_of!(self, o, Ob::File(f) => &**f)?;
        if matches!(f.body, Body::Over) {
            Err(Out::St(st::TRANSACTION_NOT_ACTIVE))
        } else {
            Ok((o, f))
        }
    }

    pub fn file_mut(&mut self, id: u32) -> &mut File {
        match self.objs.get_mut(id).map(|o| &mut o.kind) {
            Some(Ob::File(f)) => f,
            _ => unreachable!("a file object"),
        }
    }

    pub fn open_path(&mut self, m: &mut Machine, at: &Attr, want: &Want) -> Result<(File, u32), Out> {
        let name = at.name.as_deref().unwrap_or("");
        if at.root != 0 {
            let root = self.handle(m, at.root as u64)?.obj;
            if let Some(Ob::File(f)) = self.ob(root) {
                let f = f.clone();
                if name.starts_with('\\') && matches!(f.body, Body::Disk(_)) {
                    return Err(Out::St(st::INVALID_PARAMETER));
                }
                return match &f.body {
                    Body::Disk(n) => self.open_disk(m, Some(*n), name, want),
                    Body::Dev(Dev::Volume | Dev::Drive(_)) if want.number.is_none() => Err(Out::St(st::NOT_SUPPORTED)),
                    Body::Dev(d) => self.open_device(m, *d, &format!("\\{name}"), want),
                    Body::Con(e) => console::open(self, m, name, want, Some(e.con)),
                    Body::Pipe(e) => pipe::open_end(self, m, *e, name, want),
                    Body::Over => Err(Out::St(st::TRANSACTION_NOT_ACTIVE)),
                    _ => Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
                };
            }
        }
        let place = self.named(m, at);
        if matches!(place, Ok(obj::Walk::Free(..)) | Err(Out::St(st::OBJECT_PATH_NOT_FOUND))) {
            self.lacks_path(m, name)
        }
        match place? {
            obj::Walk::Device(d, rest) => {
                let dev = kind_of!(self, d, Ob::Device(d) => *d)?;
                self.open_device(m, dev, &rest, want)
            }
            obj::Walk::Is(_) => Err(Out::St(st::OBJECT_TYPE_MISMATCH)),
            obj::Walk::Free(..) => Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
        }
    }

    fn open_device(&mut self, m: &mut Machine, d: Dev, rest: &str, want: &Want) -> Result<(File, u32), Out> {
        let plain = |d: Dev| {
            let nt = match d {
                Dev::Pnp(i) => devices::list(&m.sys.world.me, &m.cpu.profile)[i as usize].object.clone(),
                Dev::Drive(l) => root::drive(l),
                Dev::NetBt => ports::netbios(&m.sys.world.me),
                Dev::Own(_) => return Err(Out::St(st::NO_SUCH_DEVICE)),
                _ => DEVICES.iter().find(|x| x.1 == d).unwrap().0.into(),
            };
            let f = File {
                access: want.access,
                share: want.share,
                options: want.options,
                ..File::new(&nt[8..], &nt, Body::Dev(d))
            };
            Ok((f, OPEN))
        };
        match d {
            Dev::Pnp(i)
                if let Some(x) = DEVICES
                    .iter()
                    .find(|x| x.0 == devices::list(&m.sys.world.me, &m.cpu.profile)[i as usize].object) =>
            {
                self.open_device(m, x.1, rest, want)
            }
            Dev::Volume if !rest.is_empty() => self.open_disk(m, None, &rest[1..], want),
            Dev::Drive(l) if !rest.is_empty() => {
                let top = m.sys.world.files.find(&format!("/{}:", l as char)).ok_or(Out::St(st::NO_SUCH_DEVICE))?;
                self.open_disk(m, Some(top), &rest[1..], want)
            }
            Dev::Volume | Dev::Drive(_) => {
                if want.access & 3 != 0 && !self.elevated(m) {
                    return Err(Out::St(st::ACCESS_DENIED));
                }
                plain(d)
            }
            Dev::Disk if want.access & 3 != 0 && !self.elevated(m) => Err(Out::St(st::ACCESS_DENIED)),
            Dev::Console => console::open(self, m, rest.trim_start_matches('\\'), want, None),
            Dev::Pipes if rest.len() > 1 && want.options & DIRECTORY != 0 => Err(Out::St(st::OBJECT_NAME_INVALID)),
            Dev::Pipes if rest.len() > 1 => pipe::open(self, m, &rest[1..], want),
            Dev::Pipes => plain(d),
            Dev::Mailslots => pipe::open_mailslot(self, m, rest.trim_start_matches('\\'), want),
            Dev::Afd => afd::open(m, rest, want),
            Dev::Media => media::open(self, m, rest, want),
            Dev::Filters => filters::open(self, m, rest, want),
            Dev::FilterPorts => filters::connect(self, m, want),
            Dev::Network | Dev::Redirector if d == Dev::Network || rest.len() > 1 => {
                // a component starting with ';' holds the drive letter and the logon session
                let path: String =
                    rest.split('\\').filter(|p| !p.is_empty() && !p.starts_with(';')).flat_map(|p| ["\\", p]).collect();
                match share_of(&m.sys.world.files, &path) {
                    Ok(id) => {
                        let inside = path.splitn(4, '\\').nth(3).unwrap_or("").to_string();
                        self.open_disk(m, Some(id), &inside, want)
                    }
                    Err(e) => {
                        m.event(What::Net { text: format!("tried to open the network path \\{path}").into() });
                        Err(Out::St(e))
                    }
                }
            }
            _ => plain(d),
        }
    }

    fn open_disk(&mut self, m: &mut Machine, base: Option<Id>, name: &str, want: &Want) -> Result<(File, u32), Out> {
        let bare = name.strip_suffix('\\');
        let (path, part) = if want.number.is_some() { ("", Part::Whole) } else { split_stream(bare.unwrap_or(name))? };
        let as_folder = bare.is_some() || part == Part::Folder;
        if path.len() > 1 && path.ends_with('\\') {
            return Err(Out::St(st::OBJECT_NAME_INVALID));
        }
        let path = path.trim_end_matches('\\');
        if want.how > OVERWRITE_IF {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        if path.split('\\').any(|p| p.eq_ignore_ascii_case("Tasks")) {
            let was = self.view(m, 0);
            self.tasks_ready(m);
            self.view(m, was);
        }
        let files = &m.sys.world.files;
        let start = match base {
            Some(b) if files.get(b).is_none_or(|n| n.links == 0) && !path.is_empty() => {
                return Err(Out::St(st::DELETE_PENDING))
            }
            Some(b) => b,
            None => files.find("/C:").ok_or(Out::St(st::NO_SUCH_DEVICE))?,
        };
        let found = match &want.number {
            Some(n) => self.by_number(m, n)?,
            None => match reach(files, start, path, want.options & LINK_ITSELF == 0) {
                Err(Out::St(st::OBJECT_PATH_NOT_FOUND)) if self.redirects(m) => {
                    let shown = format!("{}\\{path}", self.dos_path(&self.device_path(&files.path_of(start))));
                    let to = self
                        .own_copy(m, &shown)
                        .filter(|to| to.rsplit_once('/').is_some_and(|p| files.find(p.0).is_some()));
                    let to = to.ok_or(Out::St(st::OBJECT_PATH_NOT_FOUND))?;
                    return self.open_disk(
                        m,
                        None,
                        &format!("{}{}", to[4..].replace('/', "\\"), &name[path.len()..]),
                        want,
                    );
                }
                f => f?,
            },
        };
        let (dir_only, no_dir) = (want.options & DIRECTORY != 0, want.options & NO_DIRECTORY != 0);
        let opens = matches!(want.how, OPEN | OVERWRITE);
        let node = found.id.and_then(|i| files.get(i).map(|n| (i, links::folder(n))));
        let (full, shown) = self.names_of(files, &found, path);
        if let Some(to) = self.own_copy(m, &shown).filter(|_| want.number.is_none()) {
            let writes = !opens || want.how == OVERWRITE || kinds::rights("File", want.access) & 6 != 0;
            let copied = files.find(&to).is_some();
            let from = node.filter(|n| !n.1 && !copied).map(|n| n.0);
            if !matches!(node, Some((_, true)))
                && (copied || writes && (from.is_some() && want.how != CREATE || node.is_none() && !opens))
            {
                self.begin_copy(m, &to, from)?;
                return self.open_disk(
                    m,
                    None,
                    &format!("{}{}", to[4..].replace('/', "\\"), &name[path.len()..]),
                    want,
                );
            }
        }
        let files = &m.sys.world.files;
        if (dir_only || as_folder) && matches!(part, Part::Stream(_) | Part::Hidden) {
            return Err(Out::St(st::NOT_A_DIRECTORY));
        }
        if part == Part::Hidden {
            return Err(Out::St(if opens { st::OBJECT_NAME_NOT_FOUND } else { st::ACCESS_DENIED }));
        }
        if let Part::Stream(s) = part {
            let (id, names) = match node {
                Some((id, _)) => (id, (full, shown)),
                None if !opens => {
                    let of = Want { access: 0x80, how: CREATE, options: NO_DIRECTORY, share: 7, ..want.clone() };
                    let (f, _) = self.open_disk(m, base, path, &of)?;
                    self.drop_node(m, &f);
                    (f.node().unwrap(), (f.nt.to_string(), f.path.to_string()))
                }
                None => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
            };
            return self.open_stream(m, id, names, s, want);
        }
        // FILE_OPEN_FOR_BACKUP_INTENT
        let copies = want.options & 0x4000 != 0;
        let Some((id, is_dir)) = node else {
            if opens {
                return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
            }
            let folder = dir_only || part == Part::Folder;
            if as_folder && !folder {
                return Err(Out::St(st::NOT_A_DIRECTORY));
            }
            if part == Part::Folder && no_dir {
                return Err(Out::St(st::FILE_IS_A_DIRECTORY));
            }
            let sd = self.file_place(m, found.dir, want.sd.as_ref(), folder, copies)?;
            let now = m.file_time();
            let mode = want.attributes & 0x3127 | m.sys.world.files.get(found.dir).map_or(0, |d| d.mode & 0x2800);
            let mut n = if folder {
                Node::dir(mode | root::DIRECTORY)
            } else {
                Node::new(NodeKind::File(Data::default()), mode | root::ARCHIVE)
            };
            (n.times, n.sd) = ([now; 4], sd);
            if want.version.is_some_and(|v| v != txn::CHANGED) {
                return Err(Out::St(st::CANT_OPEN_MINIVERSION_TO_WRITE));
            }
            if !folder {
                self.may_run(None, kinds::rights("File", want.access))?
            }
            self.claim_name(m, found.dir, &found.name)?;
            m.may_name()?;
            let files = &mut m.sys.world.files;
            let id = files.add(found.dir, &found.name, n)?;
            let p = files.path_of(id);
            files.note(p, "created");
            m.event(What::File {
                what: if folder { "created folder" } else { "created" }.into(),
                path: shown.as_str().into(),
            });
            self.touches(m, id, 2)?;
            // the creator gets the access it asks for, whatever the ACL says
            let mut f = File::disk(m, id, &shown, &full, kinds::rights("File", want.access), want.options);
            (f.share, f.delete) = (want.share, false);
            if want.options & DELETE_ON_CLOSE != 0 {
                f.options |= DELETE_ON_CLOSE
            }
            let name = String::from_utf8_lossy(&found.name).into_owned();
            self.notice(m, found.dir, &name, id, watch::ADDED, if folder { watch::DIR_NAME } else { watch::FILE_NAME });
            self.changed(m, found.dir);
            return Ok((f, CREATE));
        };
        if no_dir && (is_dir || part == Part::Folder) || part == Part::Bytes && is_dir {
            return Err(Out::St(if dir_only { st::NOT_A_DIRECTORY } else { st::FILE_IS_A_DIRECTORY }));
        }
        if want.how == CREATE && (is_dir || dir_only || !as_folder || part == Part::Folder) {
            let top = files.get(id).is_some_and(|n| n.parent == crate::vfs::ROOT);
            return Err(Out::St(if top && !self.redirects(m) { st::ACCESS_DENIED } else { st::OBJECT_NAME_COLLISION }));
        }
        if !is_dir && (as_folder || dir_only) {
            return Err(Out::St(st::NOT_A_DIRECTORY));
        }
        let fresh = matches!(want.how, SUPERSEDE | OVERWRITE | OVERWRITE_IF);
        if is_dir && fresh {
            return Err(Out::St(if dir_only { st::INVALID_PARAMETER } else { st::OBJECT_NAME_COLLISION }));
        }
        let mut access = self.file_access(m, id, want.access, copies)?;
        if fresh {
            self.file_access(m, id, if want.how == SUPERSEDE { 0x1_0116 } else { 0x116 }, copies)?;
        }
        let most = want.access & secure::MOST != 0;
        let mode = m.sys.world.files.get(id).map_or(0, |n| n.mode);
        let read_only = mode & 1 != 0 && !is_dir;
        // overwriting a hidden or system file requires the same attributes in the request
        if fresh && mode & 6 & !want.attributes != 0 {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        // the read-only attribute takes precedence over the ACL
        if read_only && (fresh || access & 6 != 0 && !most) {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        if access & 6 != 0 && !most && self.mapped(id, true) {
            return Err(Out::St(st::SHARING_VIOLATION));
        }
        if fresh && self.mapped(id, false) {
            return Err(Out::St(st::USER_MAPPED_FILE));
        }
        if (read_only || self.mapped(id, true)) && want.options & DELETE_ON_CLOSE != 0 {
            return Err(Out::St(st::CANNOT_DELETE));
        }
        if most && read_only {
            access &= !6
        }
        let touched = access | if fresh { 0x116 } else { 0 };
        self.may_touch(m, id, found.dir, &found.name, touched, want.share)?;
        self.may_share(id, &shown, access, want.share, is_dir)?;
        if !is_dir && !most {
            self.may_run(Some(id), touched)?
        }
        let shows = match want.version.filter(|_| !is_dir) {
            Some(v) => self.older(m, id, v, touched)?,
            None => id,
        };
        self.touches(m, id, touched)?;
        if fresh {
            let now = m.file_time();
            let files = &mut m.sys.world.files;
            let n = files.get_mut(id).unwrap();
            n.mode = want.attributes & 0x3127 | root::ARCHIVE | n.mode & alter::KEPT;
            n.times = [now, now, now, n.times[3]];
            let p = files.path_of(id);
            files.note(p, "wrote");
            self.set_file_size(m, id, 0)?;
            self.notice_of(
                m,
                id,
                watch::MODIFIED,
                watch::ATTRIBUTES | watch::SIZE | watch::LAST_WRITE | watch::LAST_ACCESS,
            );
            self.notice_all(m)
        }
        let mut f = File::disk(m, shows, &shown, &full, access, want.options);
        (f.share, f.stood) = (want.share, Some(id).filter(|i| *i != shows));
        Ok((
            f,
            if want.how == SUPERSEDE {
                0
            } else if fresh {
                3
            } else {
                OPEN
            },
        ))
    }

    pub fn elevated(&self, m: &Machine) -> bool {
        let t = self.procs.get(&m.pid()).map_or(0, |p| p.token);
        matches!(self.ob(t), Some(Ob::Token(t)) if t.integrity >= 12288)
    }

    pub fn file_node(&mut self, m: &mut Machine, at: &Attr) -> Result<Id, Out> {
        let want = Want { access: 0x20, share: 5, how: OPEN, options: NO_DIRECTORY, ..Default::default() };
        let (f, _) = self.open_path(m, at, &want)?;
        let node = f.node();
        self.drop_node(m, &f);
        node.ok_or(Out::St(st::INVALID_FILE_FOR_SECTION))
    }

    pub fn streams(&mut self, m: &mut Machine, kind: load::Streams, to: &mut BTreeMap<u32, Handle>) -> Std {
        let mut add = |w: &mut Windows, f: File, access: u32| {
            let obj = w.new_obj(Ob::File(Box::new(f)));
            let n = to.len() as u32 * 4 + 4;
            to.insert(n, Handle { obj, access, inherit: true, protect: false });
            n as u64
        };
        let c = console::reference();
        let console = add(self, c, 0x12_0089);
        let handles = std::array::from_fn(|i| match kind {
            load::Streams::Console => {
                let f = console::stream(i as u8);
                add(self, f, 0x12_019f)
            }
            load::Streams::Pipes => {
                let f = File::new(
                    ["the input", "the output", "the error output"][i],
                    r"\Device\NamedPipe",
                    Body::Std(i as u8),
                );
                add(self, f, if i == 0 { 0x12_0189 } else { 0x12_0196 })
            }
        });
        let _ = m;
        Std { console, handles }
    }

    pub fn drop_node(&mut self, m: &mut Machine, f: &File) {
        if let Body::Disk(n) = f.body {
            let files = &mut m.sys.world.files;
            if let Some(x) = files.get_mut(n) {
                x.opens = x.opens.saturating_sub(1)
            }
            files.forget(n)
        }
    }

    pub fn file_closed(&mut self, m: &mut Machine, id: u32) {
        let f = self.file_mut(id).clone();
        self.file_mut(id).locks = Default::default();
        self.wrote(m, id);
        let (kept, rest): (Vec<Io>, Vec<Io>) = std::mem::take(&mut self.io)
            .into_iter()
            .partition(|io| io.req.file == id && matches!(io.op, Op::Write { .. }));
        self.io = rest;
        for io in kept {
            self.unref(m, io.req.file);
            self.unref(m, io.req.event)
        }
        self.cut_io(m, |io| io.req.file == id && matches!(io.op, Op::News { .. }), st::NOTIFY_CLEANUP);
        self.cancel_io(m, |io| io.req.file == id);
        match f.body {
            Body::Own(fo) => self.close_own(m, id, fo),
            Body::Con(console::End { what: console::Obj::Connect, con }) => {
                if let Some(p) = self.procs.get_mut(&m.pid()).filter(|p| p.console == con) {
                    p.console = 0
                }
                console::left(self, m, con)
            }
            Body::Con(console::End { what: console::Obj::More(n), con }) => console::close_screen(self, con, n),
            Body::Disk(n) if f.delete || f.options & DELETE_ON_CLOSE != 0 => {
                let all = self.open_as(n, &f.path);
                if all.iter().any(|k| *k != id && self.objs.get(*k).is_some_and(|o| o.handles > 0)) {
                    all.into_iter().for_each(|k| self.file_mut(k).delete = true);
                } else {
                    self.remove_file(m, &f);
                }
            }
            Body::Pipe(e) => pipe::close(self, m, e),
            Body::Mailslot { slot, server: true } => pipe::close_mailslot(self, slot),
            Body::Sock(s) => afd::close(self, m, id, &s),
            _ => {}
        }
        if !f.locks.is_empty() {
            self.poll_io(m);
            m.yield_now()
        }
    }

    pub fn file_gone(&mut self, m: &mut Machine, id: u32, f: File) {
        self.drop_node(m, &f);
        if let Body::Media(tid) = f.body {
            self.media_ends(tid)
        }
        if f.watch.is_some() {
            Arc::make_mut(&mut self.watchers).retain(|k| *k != id)
        }
        if let Some((p, _)) = f.port {
            self.unref(m, p)
        }
    }

    pub fn changed(&mut self, m: &mut Machine, dir: Id) {
        let now = m.file_time();
        if let Some(n) = m.sys.world.files.get_mut(dir) {
            (n.times[1], n.times[2]) = (now, now)
        }
        self.notice_all(m)
    }

    pub fn wrote(&mut self, m: &mut Machine, file: u32) {
        let f = self.file_mut(file);
        let (dirty, node) = (std::mem::take(&mut f.dirty), f.node());
        if let (Some(n), true) = (node, dirty != 0) {
            self.notice_stream(m, n, watch::STREAM, watch::STREAM_SIZE | watch::STREAM_WRITE);
            self.notice_of(m, n, watch::MODIFIED, dirty);
            self.notice_all(m)
        }
    }

    pub fn touched(&mut self, m: &mut Machine, file: u32, before: Option<[u64; 4]>, longer: bool) {
        let f = self.file_mut(file);
        f.dirty |= watch::LAST_WRITE | watch::LAST_ACCESS | if longer { watch::SIZE } else { 0 };
        let (still, node) = (f.still, f.node());
        if let (Some(n), Some(old)) = (node.and_then(|n| m.sys.world.files.get_mut(n)), before) {
            // a write updates the access time, plain reads have not done so since Vista
            n.times[0] = n.times[1];
            for i in (0..4).filter(|i| still >> i & 1 != 0) {
                n.times[i] = old[i]
            }
        }
    }

    pub fn set_file_size(&mut self, m: &mut Machine, node: Id, len: u64) -> Result<(), Out> {
        let old = m.sys.world.files.get(node).map_or(0, |n| n.len());
        if len > 1 << 40 {
            return Err(Out::St(st::DISK_FULL));
        }
        m.may_write(len.saturating_sub(old).min(1 << 20))?;
        Ok(m.file_resize(node, len)?)
    }
}

pub struct Std {
    pub console: u64,
    pub handles: [u64; 3],
}

fn qos_of(m: &mut Machine, at: &Attr) -> Result<Option<(u32, bool, bool)>, Out> {
    if at.qos == 0 {
        return Ok(None);
    }
    let (level, more) = (m.cpu.read_u32(at.qos + 4)?, m.cpu.read_vec(at.qos + 8, 2)?);
    Ok(Some((level.min(3), more[0] != 0, more[1] != 0)))
}

fn create(w: &mut Windows, m: &mut Machine, a: &A, more: Want) -> R {
    m.cpu.probe_write(a[0], 8)?;
    m.cpu.probe_write(a[3], 16)?;
    let at = attr(m, a[2])?;
    let mut want =
        Want { access: a[1] as u32, sd: secure::given(m, &at)?, qos: qos_of(m, &at)?, version: w.version(m), ..more };
    if want.options & BY_NUMBER != 0 {
        let name = m.cpu.read_u64(a[2] + 16)?;
        let (len, from) = (m.cpu.read_u16(name)?, m.cpu.read_u64(name + 8)?);
        if len != 8 && len != 16 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        want.number = Some(m.cpu.read_vec(from, len as usize)?)
    }
    if want.options & SYNC != 0 && want.access & 0xf210_0000 == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if want.options & (DIRECTORY | NO_DIRECTORY) == DIRECTORY | NO_DIRECTORY || want.share & !7 != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if want.options & DELETE_ON_CLOSE != 0 && want.access & 0x1201_0000 == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if want.access == 0 && !Windows::in_kernel(m) {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    if let Some(r) = w.open_own(m, a, &at, &want) {
        return r;
    }
    let (mut f, did) = w.open_path(m, &at, &want)?;
    if f.node().is_none() {
        f.access = kinds::rights("File", want.access)
    }
    let (access, status) = (f.access, st::SUCCESS);
    let is_sock = matches!(f.body, Body::Sock(_));
    let id = w.new_obj(Ob::File(Box::new(f)));
    if is_sock {
        Arc::make_mut(&mut w.sockets).insert(id);
    }
    let h = w.new_handle(m, id, access, at.flags);
    m.cpu.write_u64(a[0], h)?;
    m.cpu.write(a[3], &Bytes::new().u64(status as u64).u64(did as u64).0)?;
    Ok(status)
}

fn delete(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let at = attr(m, a[0])?;
    let want = Want { access: 0x1_0000, share: 7, how: OPEN, options: LINK_ITSELF, ..Default::default() };
    let (f, _) = w.open_path(m, &at, &want)?;
    let may = w.may_delete(m, &f, false, false);
    let gone = may.is_ok() && w.remove_file(m, &f);
    w.drop_node(m, &f);
    may?;
    match f.node() {
        Some(_) if gone => Ok(st::SUCCESS),
        Some(_) => Err(Out::St(st::DIRECTORY_NOT_EMPTY)),
        None => Err(Out::St(st::INVALID_DEVICE_REQUEST)),
    }
}

pub fn place(m: &mut Machine, f: &File, at: u64, len: u64) -> Result<u64, Out> {
    let v = if at == 0 { u64::MAX - 1 } else { m.cpu.read_u64(at)? };
    match v as i64 {
        -2 if f.waits() => Ok(f.pos),
        -1 => Ok(len),
        v if v < 0 => Err(Out::St(st::INVALID_PARAMETER)),
        v => Ok(v as u64),
    }
}

fn read(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, event, apc, context, iosb, buf, len, off, ..] = *a;
    let len = len as u32 as u64;
    let (id, f) = w.file_itself(m, h, 1)?;
    let f = f.clone();
    let r = Req { sort: Sort::Read, ..w.begin(m, id, event, apc, context, iosb)? };
    m.cpu.probe_write(buf, len as usize)?;
    if let Some(fo) = w.own_file(&f) {
        let from = if off == 0 { u64::MAX - 1 } else { m.cpu.read_u64(off)? };
        return w.read_own(m, id, fo, r, buf, len, from);
    }
    let (s, n) = match &f.body {
        Body::Disk(node) => {
            let Some(size) = m.sys.world.files.get(*node).and_then(|n| n.data()).map(|d| d.len()) else {
                return Err(Out::St(st::INVALID_DEVICE_REQUEST));
            };
            let from = place(m, &f, off, size)?;
            f.in_sectors(buf, from, len)?;
            if len == 0 {
                (st::SUCCESS, 0)
            } else if from >= size {
                (st::END_OF_FILE, 0)
            } else if w.locked(id, *node, from, len, false) {
                (st::FILE_LOCK_CONFLICT, 0)
            } else {
                let (want, mut n) = (len.min(size - from), 0);
                let mut b = vec![0; want.min(PIECE) as usize];
                while n < want {
                    let k = m.file_read(*node, from + n, &mut b[..(want - n).min(PIECE) as usize]);
                    m.cpu.write(buf + n, &b[..k])?;
                    n += k as u64;
                    if k == 0 {
                        break;
                    }
                }
                m.flow(buf, n, true, Place::File(*node, from));
                w.file_mut(id).pos = from + n;
                (st::SUCCESS, n)
            }
        }
        Body::Dev(Dev::Null) => (st::END_OF_FILE, 0),
        Body::Std(0) => {
            let n = read_input(m, buf, len)?;
            if n == 0 && len > 0 {
                (st::PIPE_BROKEN, 0)
            } else {
                (st::SUCCESS, n)
            }
        }
        Body::Con(c) => console::read(w, m, c, buf, len)?,
        Body::Pipe(_) => {
            let r = w.request(m, r, Op::Read { buf, len, until: None });
            w.poll_io(m);
            return r;
        }
        Body::Mailslot { slot, server: true } => {
            let until = w.slots.get(*slot).and_then(|s| s.wait).map(|t| m.now().saturating_add(t));
            return w.request(m, r, Op::Read { buf, len, until });
        }
        Body::Sock(_) => {
            drop(f);
            return afd::read(w, m, r, buf, len);
        }
        Body::Dev(Dev::Volume | Dev::Drive(_) | Dev::Disk) => return unknown("reading the raw disk is not supported"),
        _ => (st::INVALID_DEVICE_REQUEST, 0),
    };
    Ok(w.end_disk(m, &f, r, s, n))
}

fn copy_chunk(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [from, to, event, iosb, len, from_at, to_at, _, _, flags, ..] = *a;
    let (_, source) = w.file(m, from, 1)?;
    let source = source.node();
    let (id, target) = w.file(m, to, 2)?;
    let (target, path) = (target.node(), target.path.clone());
    let (Some(source), Some(target)) = (source, target) else { return Err(Out::St(st::INVALID_DEVICE_REQUEST)) };
    if flags as u32 != 0 {
        return unknown(format!("copying part of a file with flags {:#x} is not supported", flags as u32));
    }
    let r = w.begin(m, id, event, 0, 0, iosb)?;
    let (at, there) = (m.cpu.read_u64(from_at)?, m.cpu.read_u64(to_at)?);
    let size = m.sys.world.files.get(source).and_then(|n| n.data()).map_or(0, |d| d.len());
    let (s, n) = if at >= size {
        (st::END_OF_FILE, 0)
    } else {
        let (want, mut n) = ((len as u32 as u64).min(size - at), 0);
        let mut b = vec![0; want.min(PIECE) as usize];
        let (before, long) = m.sys.world.files.get(target).map_or((None, 0), |n| (Some(n.times), n.len()));
        while n < want {
            let k = m.file_read(source, at + n, &mut b[..(want - n).min(PIECE) as usize]);
            m.file_write(target, there.checked_add(n).ok_or(Out::St(st::INVALID_PARAMETER))?, &b[..k])?;
            n += k as u64;
            if k == 0 {
                break;
            }
        }
        w.touched(m, id, before, there + n > long);
        if there == 0 {
            m.event(What::File { what: "copied to".into(), path: (*path).into() })
        }
        (st::SUCCESS, n)
    };
    let (pid, tid) = (m.pid(), m.tid());
    w.end_io(m, &r, pid, tid, s, n, false);
    Ok(s)
}

pub fn read_input(m: &mut Machine, buf: u64, len: u64) -> Result<u64, Out> {
    let i = &m.sys.world.input;
    let from = i.pos.min(i.data.len() as u64);
    let n = len.min(i.data.len() as u64 - from);
    let b = i.data[from as usize..(from + n) as usize].to_vec();
    m.cpu.write(buf, &b)?;
    m.flow(buf, n, true, Place::Input(from));
    let i = &mut m.sys.world.input;
    i.pos = from + n;
    i.starved |= n == 0 && len > 0;
    Ok(n)
}

pub fn write_out(m: &mut Machine, to: u8, b: &[u8]) -> Result<Place, Out> {
    m.may_write(b.len() as u64)?;
    let out = &mut m.sys.world.out[to as usize - 1];
    let from = out.len();
    out.write(from, b);
    m.event(What::Output { to, from, len: b.len() as u64 });
    Ok(Place::Out(to, from))
}

fn pieces(
    m: &mut Machine,
    buf: u64,
    len: u64,
    mut each: impl FnMut(&mut Machine, u64, &[u8]) -> Result<(), Out>,
) -> Result<(), Out> {
    for at in (0..len).step_by(PIECE as usize) {
        let b = m.cpu.read_vec(buf.wrapping_add(at), PIECE.min(len - at) as usize)?;
        each(m, at, &b)?
    }
    Ok(())
}

const USER_END: u64 = 0x7fff_ffff_0000;

fn has_bytes(m: &mut Machine, buf: u64, len: u64) -> Result<bool, Out> {
    for (at, _) in pretend_core::mem::split_pages(buf, len as usize) {
        match m.cpu.read(at, &mut [0]) {
            Err(Fault::Page { why: Why::Unmapped | Why::Denied | Why::Missing | Why::PastEnd, .. }) => {
                return Ok(false)
            }
            r => r?,
        }
    }
    Ok(true)
}

fn write(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, event, apc, context, iosb, buf, len, off, ..] = *a;
    let len = len as u32 as u64;
    if len > 0 && !Windows::in_kernel(m) && buf.checked_add(len).is_none_or(|e| e > USER_END) {
        return Err(Out::St(st::ACCESS_VIOLATION));
    }
    let e = w.handle(m, h)?;
    if e.access & 6 == 0 {
        w.file(m, h, 0)?;
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let (id, f) = w.file_itself(m, h, 0)?;
    let f = f.clone();
    let r = Req { sort: Sort::Write, ..w.begin(m, id, event, apc, context, iosb)? };
    if let Some(fo) = w.own_file(&f) {
        let from = if off == 0 { u64::MAX - 1 } else { m.cpu.read_u64(off)? };
        return w.write_own(m, id, fo, r, buf, len, from);
    }
    let b = if matches!(f.body, Body::Disk(_) | Body::Dev(_) | Body::Std(_)) {
        vec![]
    } else {
        m.cpu.read_vec(buf, len as usize)?
    };
    let s = match &f.body {
        Body::Disk(node) => {
            let Some(size) = m.sys.world.files.get(*node).and_then(|n| n.data()).map(|d| d.len()) else {
                return Err(Out::St(st::INVALID_DEVICE_REQUEST));
            };
            let from = if e.access & 2 == 0 { size } else { place(m, &f, off, size)? };
            f.in_sectors(buf, from, len)?;
            if from.checked_add(len).is_none_or(|e| e > 1 << 40) {
                return Err(Out::St(st::DISK_FULL));
            }
            if w.locked(id, *node, from, len, true) {
                return Err(Out::St(st::FILE_LOCK_CONFLICT));
            }
            if !has_bytes(m, buf, len)? {
                return Ok(w.end_disk(m, &f, r, st::INVALID_USER_BUFFER, 0));
            }
            if len > 0 {
                let before = m.sys.world.files.get(*node).map(|n| n.times);
                pieces(m, buf, len, |m, at, b| Ok(m.file_write(*node, from + at, b)?))?;
                w.touched(m, id, before, from + len > size);
                if from == 0 || w.noted_write != Some(*node) {
                    w.noted_write = Some(*node);
                    m.event(What::File { what: "wrote".into(), path: (*f.path).into() })
                }
            }
            m.flow(buf, len, false, Place::File(*node, from));
            w.file_mut(id).pos = from + len;
            st::SUCCESS
        }
        Body::Dev(Dev::Null) => st::SUCCESS,
        Body::Std(k @ 1..) => {
            pieces(m, buf, len, |m, at, b| {
                let p = write_out(m, *k, b)?;
                m.flow(buf + at, b.len() as u64, false, p);
                Ok(())
            })?;
            st::SUCCESS
        }
        Body::Con(c) => {
            let p = console::write(w, m, c, &b)?;
            m.flow(buf, len, false, p);
            st::SUCCESS
        }
        Body::Pipe(end) => {
            let key = w.pipe_key(m, f.waits());
            let to = pipe::target(w, *end);
            let went = |m: &Machine| to.and_then(|q| m.sys.world.pipes.get(q)).map_or(0, |q| q.total);
            let from = went(m);
            let r = w.request(m, r, Op::Write { data: Arc::new(b), key });
            let n = went(m).saturating_sub(from);
            if n > 0 {
                m.flow(buf, n, false, Place::Stream(to.unwrap(), from))
            }
            w.poll_io(m);
            return r;
        }
        Body::Mailslot { slot, server: false } => {
            if w.slots.get(*slot).is_some_and(|s| s.max != 0 && len > s.max as u64) {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            pipe::write_mailslot(w, m, *slot, b);
            w.poll_io(m);
            st::SUCCESS
        }
        Body::Sock(_) => {
            drop(f);
            return afd::write(w, m, r, b);
        }
        Body::Dev(Dev::Volume | Dev::Drive(_) | Dev::Disk) => {
            return unknown("writing to the raw disk is not supported")
        }
        _ => st::INVALID_DEVICE_REQUEST,
    };
    Ok(w.end_disk(m, &f, r, s, len))
}

fn flush(w: &mut Windows, m: &mut Machine, h: u64, iosb: u64) -> R {
    m.cpu.probe_write(iosb, 16)?;
    let id = w.need(m, h, "File", 0)?;
    if w.txn.over(id) {
        m.cpu.write(iosb, &[0; 16])?;
        return Ok(st::SUCCESS);
    }
    let (id, f) = w.file_itself(m, h, 0)?;
    if let Some(fo) = w.own_file(f) {
        let r = w.begin(m, id, 0, 0, 0, iosb)?;
        return w.flush_own(m, id, fo, r);
    }
    if matches!(f.body, Body::Disk(_)) && w.handle(m, h)?.access & 6 == 0 {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    if let Body::Con(e) = f.body {
        console::flush(w, m, &e, w.handle(m, h)?.access)?
    }
    w.wrote(m, id);
    m.cpu.write(iosb, &[0; 16])?;
    Ok(st::SUCCESS)
}
