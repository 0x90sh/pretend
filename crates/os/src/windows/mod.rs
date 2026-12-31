//! The Windows side: real system libraries on top of emulated system calls. Call numbers come from
//! the user's own `ntdll.dll` and `win32u.dll`, and every call has a row in `table.txt` and a
//! handler in one of these modules.

macro_rules! kind_of {
    ($w:expr, $id:expr, $pat:pat => $val:expr) => {
        match $w.objs.get($id).map(|o| &o.kind) {
            Some($pat) => Ok($val),
            _ => Err($crate::windows::Out::St($crate::windows::st::OBJECT_TYPE_MISMATCH)),
        }
    };
}

macro_rules! kind_mut {
    ($w:expr, $id:expr, $pat:pat => $val:expr) => {
        match $w.objs.get_mut($id).map(|o| &mut o.kind) {
            Some($pat) => Ok($val),
            _ => Err($crate::windows::Out::St($crate::windows::st::OBJECT_TYPE_MISMATCH)),
        }
    };
}

pub mod about;
mod activate;
pub mod afd;
mod alpc;
pub mod alter;
mod appx;
pub mod areas;
pub mod ask;
pub mod audio;
mod backcall;
pub mod blits;
pub mod callback;
pub mod canvas;
mod card;
pub mod catalog;
pub mod cells;
pub mod classes;
pub mod clipboard;
pub mod cng;
mod codepages;
pub mod com;
mod compat;
pub mod console;
pub mod context;
pub mod control;
pub mod controls;
mod coremsg;
mod creds;
pub mod dcom;
pub mod dcomp;
pub mod dde;
pub mod debug;
pub mod default;
pub mod desk;
pub mod devices;
pub mod dhcp;
pub mod dir;
pub mod disk;
pub mod display;
pub mod dns;
pub mod dpapi;
pub mod dwm;
mod elevate;
pub mod emblems;
pub mod epm;
pub mod event;
pub mod eventlog;
pub mod except;
pub mod file;
pub mod filters;
mod firewall;
pub mod firmware;
pub mod focus;
pub mod font;
mod forbid;
pub mod frames;
pub mod fsctl;
pub mod gdi;
pub mod guard;
pub mod hid;
pub mod hit;
pub mod hold;
pub mod hook;
pub mod icon;
pub mod ime;
pub mod info;
mod ini;
pub mod input;
pub mod iocp;
pub mod job;
pub mod keyiso;
pub mod keys;
pub mod kinds;
pub mod lacks;
pub mod launch;
pub mod layout;
pub mod letters;
pub mod links;
pub mod load;
pub mod locks;
pub mod logon;
pub mod look;
mod lpc;
pub mod lsa;
pub mod lsm;
pub mod manifest;
pub mod media;
pub mod menu;
pub mod menu_look;
pub mod menu_loop;
pub mod menu_place;
pub mod misc;
pub mod mm;
pub mod msg;
pub mod mui;
pub mod names;
pub mod netapi;
pub mod networks;
pub mod nsi;
pub mod ntlm;
pub mod obj;
pub mod objects;
mod pac;
pub mod pack;
pub mod pages;
pub mod paint;
pub mod params;
pub mod pick;
pub mod pictures;
pub mod pipe;
pub mod place;
mod plain;
pub mod pnp;
pub mod policy;
pub mod port;
pub mod ports;
mod power;
pub mod present;
pub mod proc;
pub mod procinfo;
pub mod proxy;
mod ras;
pub mod raster;
pub mod raw;
pub mod redirect;
pub mod reg;
pub mod request;
pub mod root;
pub mod rpc;
pub mod sam;
pub mod scale;
mod scatter;
pub mod schannel;
pub mod schedule;
pub mod scm;
pub mod screen;
pub mod scroll;
pub mod sddl;
pub mod section;
pub mod secure;
pub mod services;
pub mod setting;
pub mod shelf;
pub mod shot;
pub mod show;
pub mod sizes;
pub mod small;
mod spaces;
pub mod spool;
pub mod st;
mod states;
pub mod station;
pub mod stream;
pub mod streams;
pub mod strokes;
pub mod surface;
pub mod sync;
mod taskbar;
pub mod themes;
pub mod thread;
mod times;
pub mod token;
pub mod trim;
pub mod txn;
pub mod typed;
pub mod typeset;
pub mod update;
mod usb;
pub mod user;
mod vault;
mod visuals;
pub mod volume;
pub mod watch;
pub mod webcache;
pub mod win;
pub mod window;
pub mod wire;
mod wlan;
pub mod wmi;
pub mod wow;

use crate::event::{Sure, What};
use crate::machine::{Answer, Crash, Machine, Reply, Unknown, Wait};
use crate::world::Table;
use obj::{Handle, Ob, Obj, Traced};
use pretend_core::cpu::Fault;
use pretend_core::mem::Why;
use pretend_core::Exit;
use pretend_keep::Keep;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, OnceLock};

pub const WIN32K: u32 = 0x1000;
pub const MAX_ARGS: usize = 18;
pub type A = [u64; MAX_ARGS];

pub enum Out {
    St(u32),
    Raw(u64),
    Wait(Wait),
    Open,
    Set,
    Real,
    Unknown(String),
    Fault(Fault),
}

/// The status of a call. `Err` ends the call early, which can also be a success.
pub type R = Result<u32, Out>;

impl From<Fault> for Out {
    fn from(f: Fault) -> Out {
        Out::Fault(f)
    }
}

impl From<u32> for Out {
    fn from(s: u32) -> Out {
        Out::St(s)
    }
}

impl From<crate::vfs::No> for Out {
    fn from(n: crate::vfs::No) -> Out {
        use crate::vfs::No;
        Out::St(match n {
            No::Entry => st::OBJECT_NAME_NOT_FOUND,
            No::NotDir => st::OBJECT_PATH_NOT_FOUND,
            No::IsDir => st::FILE_IS_A_DIRECTORY,
            No::Exists => st::OBJECT_NAME_COLLISION,
            No::Loop => st::REPARSE_POINT_NOT_RESOLVED,
            No::NotEmpty => st::DIRECTORY_NOT_EMPTY,
            No::Access => st::ACCESS_DENIED,
            No::Full => st::DISK_FULL,
            No::Invalid => st::OBJECT_NAME_INVALID,
            No::TooLong => st::OBJECT_NAME_INVALID,
        })
    }
}

pub fn unknown<T>(note: impl Into<String>) -> Result<T, Out> {
    Err(Out::Unknown(note.into()))
}

pub type Call = fn(&mut Windows, &mut Machine, &A) -> R;

pub struct Row {
    pub name: &'static str,
    pub args: Vec<(&'static str, &'static str)>,
    pub call: Option<Call>,
}

fn rows() -> &'static HashMap<&'static str, Row> {
    static ROWS: OnceLock<HashMap<&'static str, Row>> = OnceLock::new();
    ROWS.get_or_init(|| {
        let lists: &[&[(&str, Call)]] = &[
            obj::CALLS,
            sync::CALLS,
            iocp::CALLS,
            mm::CALLS,
            pages::CALLS,
            section::CALLS,
            thread::CALLS,
            hold::CALLS,
            debug::CALLS,
            info::CALLS,
            procinfo::CALLS,
            file::CALLS,
            scatter::CALLS,
            request::CALLS,
            about::CALLS,
            alter::CALLS,
            control::CALLS,
            locks::CALLS,
            watch::CALLS,
            reg::CALLS,
            txn::CALLS,
            txn::MANAGERS,
            token::CALLS,
            except::CALLS,
            proc::CALLS,
            job::CALLS,
            misc::CALLS,
            states::CALLS,
            port::CALLS,
            alpc::CALLS,
            lpc::CALLS,
            gdi::CALLS,
            areas::CALLS,
            scale::CALLS,
            pictures::CALLS,
            blits::CALLS,
            stream::CALLS,
            strokes::CALLS,
            letters::CALLS,
            shelf::CALLS,
            spaces::CALLS,
            station::CALLS,
            coremsg::CALLS,
            win::CALLS,
            window::CALLS,
            place::CALLS,
            update::CALLS,
            scroll::CALLS,
            focus::CALLS,
            hit::CALLS,
            hook::CALLS,
            desk::CALLS,
            dde::CALLS,
            ime::CALLS,
            dwm::CALLS,
            dcomp::CALLS,
            event::CALLS,
            look::CALLS,
            msg::CALLS,
            menu::CALLS,
            menu_look::CALLS,
            menu_place::CALLS,
            display::CALLS,
            clipboard::CALLS,
            icon::CALLS,
            setting::CALLS,
            layout::CALLS,
            input::CALLS,
            raw::CALLS,
        ];
        let calls: HashMap<&str, Call> = lists.iter().flat_map(|l| l.iter().copied()).collect();
        let mut out = HashMap::new();
        for l in include_str!("table.txt").lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
            let mut p = l.split(' ');
            let name = p.next().unwrap();
            let args = p.map(|a| a.split_once(':').unwrap()).collect();
            out.insert(name, Row { name, args, call: calls.get(name).copied() });
        }
        for n in calls.keys() {
            assert!(out.contains_key(n), "{n} is missing in table.txt");
        }
        out
    })
}

#[derive(Default)]
pub struct Numbers {
    by: HashMap<u32, (Box<str>, Option<&'static Row>)>,
    pub count: [usize; 2],
}

impl pretend_keep::State for Numbers {
    fn put(&self, o: &mut pretend_keep::Out) {
        let names: BTreeMap<u32, &'static str> = self.by.iter().filter_map(|(n, r)| Some((*n, r.1?.name))).collect();
        names.put(o);
        self.by.iter().map(|(n, r)| (*n, r.0.clone())).collect::<BTreeMap<_, _>>().put(o);
        self.count.put(o)
    }

    fn get(i: &mut pretend_keep::In) -> Result<Self, pretend_keep::Bad> {
        let names: BTreeMap<u32, &'static str> = pretend_keep::State::get(i)?;
        let all: BTreeMap<u32, Box<str>> = pretend_keep::State::get(i)?;
        let by = all.into_iter().map(|(n, t)| (n, (t, names.get(&n).and_then(|x| rows().get(x))))).collect();
        Ok(Numbers { by, count: pretend_keep::State::get(i)? })
    }
}

impl Numbers {
    pub fn new(list: Vec<(String, u32)>) -> Numbers {
        let mut n = Numbers::default();
        for (name, nr) in list {
            let row = name.strip_prefix("Nt").and_then(|x| rows().get(x));
            n.count[(nr >> 12 & 1) as usize] += 1;
            n.by.insert(nr, (name.into(), row));
        }
        n
    }

    pub fn by(&self, name: &str) -> Option<(u32, Option<&'static Row>)> {
        self.by.iter().find(|x| &*x.1 .0 == name).map(|(n, x)| (*n, x.1))
    }

    pub fn row(&self, nr: u32) -> Option<&'static Row> {
        self.by.get(&nr)?.1
    }

    pub fn name(&self, nr: u32) -> Option<&str> {
        self.by.get(&nr).map(|x| &*x.0)
    }

    pub fn missing(&self) -> Vec<String> {
        let mut v: Vec<String> =
            self.by.values().filter(|x| x.1.is_none_or(|r| r.call.is_none())).map(|x| x.0.to_string()).collect();
        v.sort();
        v
    }
}

#[derive(Clone, Keep)]
pub struct View {
    pub size: u64,
    pub sect: Arc<mm::Sect>,
    pub path: Option<Arc<str>>,
}

#[derive(Clone, Keep)]
pub struct Proc {
    pub pid: u32,
    pub parent: u32,
    pub obj: u32,
    pub bits: u32,
    pub name: Arc<str>,
    pub path: Arc<str>,
    pub command: Arc<str>,
    pub handles: Arc<BTreeMap<u32, Handle>>,
    pub free: Arc<Vec<u32>>,
    pub views: Arc<BTreeMap<u64, View>>,
    pub peb: u64,
    pub peb32: u64,
    pub wishes: context::Wishes,
    pub news: Option<u32>,
    pub goes_down: (u32, u32),
    pub frozen: u32,
    pub trace: Option<VecDeque<Traced>>,
    pub io: [u64; 6],
    pub image: Option<Arc<mm::Sect>>,
    pub base: u64,
    pub token: u32,
    pub low: u64,
    pub top: u64,
    pub far: u64,
    pub tebs: u64,
    pub stacks: u64,
    /// Code and address of the last exception, for the crash report. An access violation adds the
    /// operation (0 read, 1 write, 8 execute) and the target address.
    pub last_fault: Option<(u32, u64, Option<[u64; 2]>)>,
    pub no_runtime: Option<Arc<str>>,
    pub exit: Option<u32>,
    pub started: u64,
    pub used: u64,
    pub ended: u64,
    pub cookie: u32,
    pub debug: u32,
    pub announced: bool,
    pub job: u32,
    pub too_big: bool,
    pub console: u32,
    pub hard_errors: u32,
    pub priority: u32,
    pub instrument: u64,
    pub kept: BTreeMap<u32, Vec<u8>>,
    pub mirrored: bool,
    pub locked: Arc<BTreeSet<u64>>,
    pub working: (u64, u64),
    pub hard: u32,
    pub messages: u64,
    pub desktop: Option<user::Views>,
    pub seat: (u64, u64),
    pub idle: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub struct Apc {
    pub routine: u64,
    pub args: [u64; 3],
    pub special: bool,
}

#[derive(Clone, Keep)]
pub struct Task {
    pub tid: u32,
    pub pid: u32,
    pub obj: u32,
    pub teb: u64,
    pub start: u64,
    pub suspended: u32,
    /// With whether the call asks for the registers that it interrupts.
    pub apcs: VecDeque<(Apc, bool)>,
    pub alerted: bool,
    pub alerted_by_id: bool,
    pub wait: Option<Arc<sync::Waiting>>,
    pub hidden: bool,
    pub affinity: u64,
    pub ideal: u32,
    pub cpu: u32,
    pub kept: BTreeMap<u32, Vec<u8>>,
    pub ended: bool,
    pub priority: i32,
    pub awake: u32,
    pub token: Option<(u32, u32)>,
    pub exit: u32,
    pub started: u64,
    pub used: u64,
    pub name: Arc<str>,
    pub hard_errors: u32,
    pub fresh: bool,
    pub announced: bool,
    pub asked: Option<Arc<debug::Asked>>,
    pub gui: bool,
    pub desktop: u64,
    pub frames: Vec<callback::Frame>,
    pub told: Vec<event::Told>,
}

#[derive(Clone, Copy, Keep)]
pub struct Again {
    pub late: bool,
    pub until: Option<u64>,
}

#[derive(Clone, Keep)]
pub struct Windows {
    pub numbers: Arc<Numbers>,
    pub sys: Arc<load::System>,
    pub procs: BTreeMap<u32, Proc>,
    pub tasks: BTreeMap<u32, Task>,
    pub objs: Table<Obj>,
    pub root: u32,
    pub borders: u32,
    pub reg: reg::Hive,
    pub txn: txn::Book,
    pub rpc: rpc::Handles,
    pub sound: audio::Sound,
    pub media: media::Media,
    pub keys: Arc<keyiso::Store>,
    pub log: Arc<eventlog::Book>,
    pub services: Arc<services::State>,
    pub sam: Arc<sam::Book>,
    pub com: Arc<com::State>,
    pub dcom: Arc<dcom::State>,
    pub back: Arc<backcall::State>,
    pub talks: Arc<BTreeMap<u32, alpc::Talk>>,
    pub networks: Arc<networks::Book>,
    pub web: Arc<webcache::State>,
    pub wmi: Arc<wmi::State>,
    pub schedule: Arc<schedule::Book>,
    pub tls: schannel::State,
    pub ntlm: Arc<ntlm::State>,
    pub images: Arc<BTreeMap<u64, mm::Placed>>,
    pub commons: Arc<BTreeMap<(u64, u32), u32>>,
    /// The next image is placed below these addresses: 32-bit programs and libraries, then 64-bit
    /// ones.
    pub next_image: [u64; 4],
    pub next_id: u32,
    pub around: info::Around,
    pub order: u64,
    pub again: Option<Again>,
    pub atoms: Arc<BTreeMap<u16, (Arc<str>, u32)>>,
    firewall: Arc<Vec<firewall::Rule>>,
    registrar: coremsg::Registrar,
    pub shared_page: u32,
    pub hyper_page: u32,
    pub timers: BTreeMap<u32, u64>,
    pub armed: BTreeSet<u32>,
    pub factories: BTreeSet<u32>,
    pub io: Vec<request::Io>,
    pub watchers: Arc<Vec<u32>>,
    pub given: Arc<BTreeMap<u32, Vec<[u64; 2]>>>,
    pub file_ids: Arc<BTreeMap<crate::vfs::Id, [u64; 8]>>,
    pub sockets: Arc<BTreeSet<u32>>,
    pub socks_changed: u64,
    pub heard: u64,
    pub sock_due: u64,
    pub cons: BTreeMap<u32, console::Console>,
    pub pipes: Table<pipe::Instance>,
    pub slots: Table<pipe::Slot>,
    pub noted_write: Option<crate::vfs::Id>,
    pub turn: (u32, u64),
    pub ticked: u64,
    pub timed: BTreeSet<u32>,
    pub fine_timer: bool,
    pub luid: u64,
    pub wnf: BTreeMap<u64, (u32, Arc<[u8]>)>,
    pub wnf_waits: Vec<states::Wish>,
    pub wnf_names: BTreeMap<u64, states::Name>,
    pub creds: Arc<Vec<creds::Credential>>,
    pub scripts: Vec<proxy::Fetch>,
    pub first: u32,
    pub result: Option<Arc<(u32, Option<Crash>, String)>>,
    pub ended: Option<Arc<Ended>>,
    pub noted: BTreeSet<Arc<str>>,
    pub desktop: user::Desktop,
    pub gui: station::State,
    pub win: Arc<win::State>,
    pub draw: Arc<gdi::State>,
    pub cards: Arc<card::State>,
    pub dcomp: Arc<dcomp::State>,
    pub current: (u32, A),
    pub ke: Option<Arc<crate::kernel::Kernel>>,
    pub no_kernel: Option<Arc<str>>,
}

const MOST_OBJECTS: usize = 500_000;
const MOST_TASKS: usize = 2048;

impl Windows {
    pub fn own(&self, old: &Windows) -> u64 {
        let apcs: usize = self.tasks.values().map(|t| t.apcs.len()).sum();
        let mut n = 8000 * self.procs.len() + 1000 * self.tasks.len() + 40 * self.timers.len() + 50 * apcs;
        for (pid, p) in &self.procs {
            if !old.procs.get(pid).is_some_and(|o| Arc::ptr_eq(&o.handles, &p.handles)) {
                n += 30 * p.handles.len()
            }
        }
        if !Arc::ptr_eq(&self.win, &old.win) {
            n += 700 * self.win.windows.len() + 400 * self.win.classes.len() + 300 * self.win.menus.len()
        }
        if !Arc::ptr_eq(&self.draw, &old.draw) {
            n += 200 * self.draw.len()
        }
        n as u64
            + self.txn.own(&old.txn)
            + self.draw.own(&old.draw)
            + 300 * self.objs.own(&old.objs)
            + 300 * self.pipes.own(&old.pipes)
            + 400 * self.reg.keys.own(&old.reg.keys)
    }

    pub fn keeps(&self) -> u64 {
        let images: u64 = self.images.values().map(|p| p.takes).sum();
        let packets: usize = self.socks().map(|(_, s)| s.keeps()).sum();
        let writes: usize = self.io.iter().map(|io| io.op.keeps()).sum();
        let drivers = self.ke.as_ref().map_or(0, |k| k.misc.images_take.values().sum());
        images
            + drivers
            + self.draw.held
            + (packets + writes + self.win.memory.values().map(|b| b.len()).sum::<usize>()) as u64
    }

    fn keep(&self, m: &mut Machine, n: usize) -> Result<(), Out> {
        if m.keep(n as u64, || self.keeps()) {
            Ok(())
        } else {
            Err(Out::St(st::INSUFFICIENT_RESOURCES))
        }
    }

    fn crowded(&self, m: &Machine, name: &str) -> bool {
        let new = |list: &[&str]| list.iter().any(|n| name.starts_with(n));
        let handles = || self.procs.get(&m.pid()).map_or(0, |p| p.handles.len());
        (self.objs.len() >= MOST_OBJECTS || handles() >= MOST_OBJECTS) && new(&["NtCreate", "NtOpen", "NtDuplicate"])
            || self.tasks.len() >= MOST_TASKS
                && new(&["NtCreateThread", "NtCreateUserProcess", "NtCreateProcess"])
                && self.tasks.values().filter(|t| !t.ended).count() >= MOST_TASKS
    }
}

impl Proc {
    pub fn empty(pid: u32, parent: u32, obj: u32, token: u32, now: u64) -> Proc {
        Proc {
            pid,
            parent,
            obj,
            bits: 64,
            name: "".into(),
            path: "".into(),
            command: "".into(),
            handles: Default::default(),
            free: Default::default(),
            views: Default::default(),
            peb: 0,
            peb32: 0,
            wishes: Default::default(),
            news: None,
            goes_down: (0, 0),
            frozen: 0,
            trace: None,
            io: [0; 6],
            image: None,
            base: 0,
            token,
            low: 0x1_0000,
            stacks: 0x1_0000,
            top: 0x7fff_ffff_0000,
            far: 0x7fff_ffff_0000,
            tebs: 0,
            exit: None,
            started: now,
            used: 0,
            ended: 0,
            cookie: 0,
            debug: 0,
            announced: false,
            job: 0,
            too_big: false,
            console: 0,
            hard_errors: 0,
            priority: 2,
            last_fault: None,
            no_runtime: None,
            instrument: 0,
            kept: Default::default(),
            locked: Default::default(),
            working: (50 * 4096, 345 * 4096),
            hard: 10,
            messages: 0,
            mirrored: false,
            desktop: None,
            seat: (0, 0),
            idle: false,
        }
    }
}

impl Default for Windows {
    fn default() -> Self {
        Windows {
            services: Default::default(),
            keys: Default::default(),
            log: Default::default(),
            numbers: Default::default(),
            sys: Default::default(),
            procs: BTreeMap::new(),
            tasks: BTreeMap::new(),
            objs: Table::default(),
            root: 0,
            borders: 0,
            reg: Default::default(),
            txn: Default::default(),
            rpc: Default::default(),
            sound: Default::default(),
            media: Default::default(),
            sam: Default::default(),
            com: Default::default(),
            dcom: Default::default(),
            back: Default::default(),
            talks: Default::default(),
            networks: Default::default(),
            web: Default::default(),
            wmi: Default::default(),
            schedule: Default::default(),
            tls: Default::default(),
            ntlm: Default::default(),
            images: Default::default(),
            commons: Default::default(),
            next_image: [0x7f0_0000, 0x7800_0000, 0x7ff7_f000_0000, 0x7ffb_f000_0000],
            next_id: 0x1a34,
            around: Default::default(),
            order: 0,
            again: None,
            atoms: Default::default(),
            firewall: Default::default(),
            registrar: Default::default(),
            shared_page: 0,
            hyper_page: 0,
            timers: BTreeMap::new(),
            desktop: Default::default(),
            gui: Default::default(),
            win: Default::default(),
            draw: Default::default(),
            cards: Default::default(),
            dcomp: Default::default(),
            current: (0, [0; MAX_ARGS]),
            armed: BTreeSet::new(),
            factories: BTreeSet::new(),
            io: vec![],
            watchers: Default::default(),
            given: Default::default(),
            file_ids: Default::default(),
            sockets: Default::default(),
            socks_changed: 0,
            heard: 0,
            sock_due: u64::MAX,
            cons: Default::default(),
            pipes: Table::default(),
            slots: Table::default(),
            noted_write: None,
            turn: (0, 0),
            ticked: 0,
            timed: BTreeSet::new(),
            fine_timer: false,
            luid: 0x4_3a10,
            wnf: BTreeMap::new(),
            creds: Default::default(),
            wnf_waits: vec![],
            scripts: vec![],
            wnf_names: BTreeMap::new(),
            first: 0,
            result: None,
            ended: None,
            noted: BTreeSet::new(),
            ke: None,
            no_kernel: None,
        }
    }
}

/// Interval of the clock interrupt in nanoseconds, 64 per second.
pub const TICK: u64 = 15_625_000;

impl Windows {
    pub fn proc(&mut self, m: &Machine) -> &mut Proc {
        self.procs.get_mut(&m.pid()).expect("a running process")
    }

    pub fn task(&mut self, m: &Machine) -> &mut Task {
        self.tasks.get_mut(&m.tid()).expect("a running thread")
    }

    pub fn new_id(&mut self) -> u32 {
        self.next_id += 4 * (1 + self.next_id / 4 % 7);
        self.next_id
    }

    pub fn partial(&mut self, m: &mut Machine, what: impl AsRef<str>) {
        if self.noted.insert(what.as_ref().into()) {
            m.note(what.as_ref(), Sure::Partial)
        }
    }

    pub fn happened(&mut self, m: &mut Machine, e: Exit) -> Reply {
        let r = match e {
            Exit::Door => return self.at_door(m),
            e if Windows::in_kernel(m) => return self.kernel_trap(m, e),
            Exit::Syscall if m.cpu.regs.bits == 64 => self.syscall(m),
            Exit::Int(0x2e) if m.cpu.regs.bits == 64 => self.syscall(m),
            e => self.trap(m, e),
        };
        self.halt(m, r)
    }

    pub fn asked(&self, m: &mut Machine, e: &Exit) -> Option<Unknown> {
        if *e == Exit::Door {
            return self.asked_at_door(m);
        }
        if m.cpu.regs.bits != 64 || !matches!(e, Exit::Syscall | Exit::Int(0x2e)) {
            return None;
        }
        let (nr, a) = self.call_args(m);
        let (name, row) = self.numbers.by.get(&nr)?;
        let args = show::args(self, m, *row, &a);
        Some(Unknown {
            kind: "system call",
            name: name.to_string(),
            nr: nr as u64,
            args,
            note: "answered by a rule".into(),
        })
    }

    fn call_args(&self, m: &mut Machine) -> (u32, A) {
        let r = &m.cpu.regs.r;
        // the kernel ignores the upper bits of the call number
        let (nr, sp) = (r[0] as u32 & 0x1fff, r[4]);
        let mut a: A = [0; MAX_ARGS];
        a[..4].copy_from_slice(&[r[10], r[2], r[8], r[9]]);
        let n = self.numbers.by.get(&nr).and_then(|x| x.1).map_or(12, |r| r.args.len());
        for (i, x) in a.iter_mut().enumerate().take(n).skip(4) {
            *x = m.cpu.read_u64(sp.wrapping_add(8 + i as u64 * 8)).unwrap_or(0)
        }
        (nr, a)
    }

    fn syscall(&mut self, m: &mut Machine) -> Reply {
        let (nr, a) = self.call_args(m);
        if let Some(ans) = m.sys.answer.take() {
            return self.answered(m, nr, a, &ans);
        }
        self.do_call(m, nr, a, None)
    }

    pub fn do_call(&mut self, m: &mut Machine, nr: u32, a: A, again: Option<Again>) -> Reply {
        if self.ke.as_ref().is_some_and(|k| !k.misc.tables.is_empty()) {
            self.read_handles(m, m.pid())
        }
        let numbers = self.numbers.clone();
        let Some((name, row)) = numbers.by.get(&nr) else {
            if let Some(r) = self.client_calls(m, nr) {
                return r;
            }
            return self.finish(
                m,
                &format!("number {nr:#x}"),
                None,
                &a,
                vec![],
                Err(Out::St(st::INVALID_SYSTEM_SERVICE)),
                nr,
            );
        };
        let args = show::args(self, m, *row, &a);
        let waited = again.is_some() && self.is_waiting(m);
        self.again = again;
        self.current = (nr, a);
        let off = nr >= WIN32K && self.guard(m.pid(), guard::CALLS_OFF) & 1 != 0;
        let first = nr >= WIN32K && !off && self.enter_desktop(m);
        if nr >= WIN32K && !first && !off {
            self.collected(m)
        }
        let before = if self.ke.is_some() && again.is_none() { self.kernel_before(m, nr, name, &a) } else { None };
        let mut out = match row.and_then(|r| r.call) {
            _ if before.is_some() => before.unwrap(),
            Some(_) if waited => self.go_on(m),
            Some(_) if off => Err(Out::Raw(0)),
            Some(_) if first => {
                self.run_steps(m, vec![callback::act(window_step!(Windows::set_up), &[]), callback::Step::Again])
            }
            Some(_) if self.crowded(m, name) => Err(Out::St(st::INSUFFICIENT_RESOURCES)),
            Some(f) => self.viewed(m, row.unwrap(), &a, |w, m| f(w, m, &a)),
            None if name.starts_with("NtGdiDdDDI")
                || name.starts_with("NtDxgk")
                || name.contains("CompositionSurface") =>
            {
                card::call(self, m, &name[2..], &a)
            }
            None => unknown("this system call is not implemented"),
        };
        // a system call that touches the stack grows it, just like the program does
        while let Err(Out::Fault(Fault::Page { at, why: Why::Guard, .. })) = out {
            if !self.grow_stack(m, at) {
                out = Err(Out::St(st::GUARD_PAGE_VIOLATION));
                break;
            }
            let row = row.unwrap();
            out = self.viewed(m, row, &a, |w, m| row.call.unwrap()(w, m, &a));
        }
        self.again = None;
        if row.is_some_and(|r| r.name == "CallbackReturn") && !self.task(m).frames.is_empty() {
            return self.callback_return(m, &a);
        }
        self.finish(m, name, *row, &a, args, out, nr)
    }

    pub fn close_call(&mut self, m: &mut Machine, nr: u32, a: A, out: R) -> Reply {
        let numbers = self.numbers.clone();
        let Some((name, row)) = numbers.by.get(&nr) else { return Reply::Done };
        let args = show::args(self, m, *row, &a);
        self.finish(m, name, *row, &a, args, out, nr)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        &mut self,
        m: &mut Machine,
        name: &str,
        row: Option<&'static Row>,
        a: &A,
        mut args: Vec<crate::machine::Arg>,
        out: R,
        nr: u32,
    ) -> Reply {
        let out = if nr >= WIN32K { self.after_events(m, out) } else { out };
        let mut sure = Sure::Exact;
        let raw = a[..6].try_into().unwrap();
        let name: crate::event::Text = match row {
            Some(r) => show::full_name(r.name),
            None => name.to_string().into(),
        };
        let ret = match out {
            Ok(s) | Err(Out::St(s)) => s as u64,
            Err(Out::Raw(v)) => v,
            Err(Out::Fault(_)) => self.nowhere(m, &name),
            Err(Out::Wait(mut w)) => {
                w.what = std::iter::once(nr as u64).chain(a.iter().copied()).collect();
                return Reply::Wait(w);
            }
            Err(Out::Open | Out::Real) => return Reply::Done,
            Err(Out::Set) => {
                m.event(What::Call { name, raw, args: show::line(&args).into(), ret: 0, text: "".into(), sure });
                return Reply::Done;
            }
            Err(Out::Unknown(note)) => {
                if !m.sys.guess {
                    return Reply::Unknown(Box::new(Unknown {
                        kind: "system call",
                        name: name.into_owned(),
                        nr: nr as u64,
                        args,
                        note,
                    }));
                }
                sure = Sure::Guessed;
                m.note(format!("{name}: {note}"), Sure::Guessed);
                st::NOT_IMPLEMENTED as u64
            }
        };
        m.cpu.regs.r[0] = ret;
        show::after(m, row, a, ret, &mut args);
        let text = if nr >= WIN32K && ret < 0x1_0000 { format!("{ret:#x}").into() } else { show::status(ret) };
        m.event(What::Call { name, raw, args: show::line(&args).into(), ret, text, sure });
        let wrong = if matches!(a[0] as u32 as i32, -2 | -1) { a[1] } else { a[0] } as u32;
        if ret == st::INVALID_HANDLE as u64 && nr < WIN32K && wrong as i32 > 0 && row.is_none_or(|r| r.name != "Close")
        {
            let strict = self.guard(m.pid(), guard::HANDLES) != 0;
            let p = self.proc(m);
            p.traced(wrong, 3);
            if p.trace.is_some() || strict {
                let _ = self.raise_after_call(m, st::INVALID_HANDLE);
            }
        }
        let tid = m.tid();
        if let Some(t) = &mut self.proc(m).trace {
            t.iter_mut().take_while(|t| t.tid == 0).for_each(|t| t.tid = tid)
        }
        self.after_call(m, ret as u32);
        if !(ret == 0 && a[1] == 40 && row.is_some_and(|r| r.name == "SetInformationProcess")) {
            self.watched(m)
        }
        Reply::Done
    }

    /// Return value for an invalid pointer. Drawing calls fail silently, window calls set
    /// ERROR_NOACCESS, and all others return a status.
    fn nowhere(&mut self, m: &mut Machine, name: &str) -> u64 {
        const NO: u64 = u32::MAX as u64;
        if name.starts_with("NtUser") {
            let _ = station::fail(self, m, station::NOACCESS);
        }
        match name {
            "NtGdiGetFontData" | "NtGdiGetGlyphIndicesW" | "NtGdiGetGlyphOutline" | "NtUserGetMouseMovePointsEx" => NO,
            "NtUserGetRawInputData"
            | "NtUserGetRawInputDeviceInfo"
            | "NtUserGetRawInputDeviceList"
            | "NtUserGetRegisteredRawInputDevices" => NO,
            "NtUserDisplayConfigGetDeviceInfo" => st::UNSUCCESSFUL as u64,
            "NtUserGetDisplayConfigBufferSizes" => st::INVALID_PARAMETER as u64,
            _ if ["NtGdiDdDDI", "NtDxgk"].iter().any(|p| name.starts_with(p)) => st::INVALID_PARAMETER as u64,
            _ if name.starts_with("NtGdi") || name.starts_with("NtUser") => 0,
            _ => st::ACCESS_VIOLATION as u64,
        }
    }

    pub fn over(&mut self, m: &mut Machine, nr: u32, a: A, status: u32) -> Reply {
        if self.is_waiting(m) {
            self.task(m).frames.pop();
        }
        self.close_call(m, nr, a, Ok(status))
    }

    fn answered(&mut self, m: &mut Machine, nr: u32, a: A, ans: &Answer) -> Reply {
        let numbers = self.numbers.clone();
        let (name, row) = numbers.by.get(&nr).map_or(("number", None), |x| (&*x.0, x.1));
        let mut args = show::args(self, m, row, &a);
        for (at, b) in &ans.writes {
            m.cpu.poke(*at, b);
        }
        show::after(m, row, &a, ans.ret, &mut args);
        m.cpu.regs.r[0] = ans.ret;
        if let Some(e) = ans.last_error {
            let teb = self.task(m).teb;
            m.cpu.poke(teb + 0x68, &e.to_le_bytes());
        }
        m.event(What::Call {
            name: name.to_string().into(),
            raw: a[..6].try_into().unwrap(),
            args: show::line(&args).into(),
            ret: ans.ret,
            text: show::status(ans.ret),
            sure: if ans.guessed { Sure::Guessed } else { Sure::Yours },
        });
        Reply::Done
    }

    pub fn before_run(&mut self, m: &mut Machine) {
        if self.sys.test_mode.is_none() {
            self.read_boot_options()
        }
        let (tid, now) = (m.tid(), m.busy());
        if self.turn.0 != tid {
            self.count_turn(m);
            self.turn = (tid, now);
            self.on_processor(m, tid)
        }
        self.tick(m);
        self.hear(m);
        if self.debugged(m) {
            return;
        }
        self.first_run(m);
        self.special_apcs(m);
        if self.ke.is_some() {
            self.kernel_turn(m)
        }
    }

    pub fn count_turn(&mut self, m: &Machine) {
        let used = self.thread_time(m, self.turn.0);
        if let Some(t) = self.tasks.get_mut(&self.turn.0) {
            t.used = used
        }
        self.turn.1 = m.busy()
    }

    pub fn thread_time(&self, m: &Machine, tid: u32) -> u64 {
        let runs = if self.turn.0 == tid { m.busy().saturating_sub(self.turn.1) } else { 0 };
        self.tasks.get(&tid).map_or(0, |t| t.used) + runs
    }

    pub fn process_time(&self, m: &Machine, pid: u32) -> u64 {
        let sum: u64 = self.tasks.values().filter(|t| t.pid == pid).map(|t| self.thread_time(m, t.tid)).sum();
        sum + self.procs.get(&pid).map_or(0, |p| p.used)
    }

    fn tick_len(&self) -> u64 {
        if self.fine_timer {
            1_000_000
        } else {
            TICK
        }
    }

    pub fn tick(&mut self, m: &mut Machine) {
        let len = self.tick_len();
        let n = m.now() / len;
        if n == self.ticked {
            return;
        }
        self.ticked = n;
        let up = n * len;
        let unix = m.unix() - (m.now() - up);
        m.sys.world.clock.shown = unix;
        load::clock_page(m, self.shared_page, up, unix)
    }

    /// The next clock interrupt ends the turn of the running thread, so a loop that polls the time
    /// in the shared page sees it advance.
    pub fn next_timer(&self, m: &Machine) -> Option<u64> {
        let runs = m.sys.threads.iter().any(|t| !t.dead && t.wait.is_none());
        let tick = (runs && self.shared_page != 0).then(|| (self.ticked + 1) * self.tick_len());
        let news = (self.heard != m.sys.world.net.said).then(|| m.now());
        self.timer_due()
            .into_iter()
            .chain(tick)
            .chain(news)
            .chain(self.rpc.next_news())
            .chain(self.scripts.iter().map(|f| f.due).min())
            .chain(self.com.next_loss())
            .chain(self.sound.due())
            .chain(self.next_look())
            .chain(self.next_task())
            .chain(self.next_commit(m))
            .chain((self.sock_due != u64::MAX).then_some(self.sock_due))
            .chain(self.kernel_timer())
            .min()
    }

    pub fn timers(&mut self, m: &mut Machine) {
        self.tick(m);
        self.check_times(m);
        self.fire_timers(m);
        self.scripts_come(m);
        self.settle(m);
        self.fire_kernel_timers(m);
        self.look_for_losses(m);
        self.sound_goes_on(m);
        self.commits_end(m);
        self.hear(m)
    }

    pub fn inside<T>(&mut self, m: &mut Machine, pid: u32, f: impl FnOnce(&mut Self, &mut Machine) -> T) -> T {
        m.in_space(pid, |m| f(self, m))
    }

    /// Loaded images of a process: path, base and size. Not taken from the loader lists, which the
    /// program can change.
    pub fn modules(&self, pid: u32) -> Vec<Module> {
        let Some(p) = self.procs.get(&pid) else { return vec![] };
        let system =
            self.procs.get(&crate::kernel::SYSTEM).filter(|_| self.ke.is_some() && pid != crate::kernel::SYSTEM);
        let images =
            p.views.iter().chain(system.iter().flat_map(|p| p.views.iter())).filter(|(_, v)| v.sect.image.is_some());
        images
            .filter_map(|(b, v)| Some(Module { path: v.path.clone()?, base: *b, size: v.size, node: v.sect.file()? }))
            .collect()
    }

    pub fn exports(&self, m: &mut Machine, pid: u32, base: u64) -> Vec<(u32, String)> {
        let Some(v) = self.procs.get(&pid).and_then(|p| p.views.get(&base)) else { return vec![] };
        let (Some(i), Some(node)) = (&v.sect.image, v.sect.file()) else { return vec![] };
        let Some(d) = m.file_whole(node) else { return vec![] };
        let pe = i.pe.clone();
        let named = pe.exports(&d).into_iter().filter(|e| e.forward.is_none());
        named.map(|e| (e.rva, e.name.unwrap_or(format!("#{}", e.ordinal)))).collect()
    }
}

#[derive(Clone, Debug, Keep)]
pub struct Ended {
    pub pid: u32,
    pub name: String,
    pub command: String,
    pub base: u64,
    pub modules: Vec<Module>,
}

#[derive(Clone, Debug, Keep)]
pub struct Module {
    pub path: Arc<str>,
    pub base: u64,
    pub size: u64,
    pub node: crate::vfs::Id,
}

#[derive(Default, Clone, Debug)]
pub struct Attr {
    pub root: u32,
    pub name: Option<String>,
    pub flags: u32,
    pub sd: u64,
    pub qos: u64,
}

pub const OBJ_INHERIT: u32 = 2;
pub const OBJ_OPENIF: u32 = 0x80;
pub const OBJ_CASE_INSENSITIVE: u32 = 0x40;

pub fn text(m: &mut Machine, at: u64) -> Result<String, Out> {
    let len = m.cpu.read_u16(at)? as usize;
    let p = m.cpu.read_u64(at + 8)?;
    if len & 1 != 0 {
        return Err(Out::St(st::OBJECT_NAME_INVALID));
    }
    wide(m, p, len)
}

pub fn wide(m: &mut Machine, at: u64, len: usize) -> Result<String, Out> {
    let b = m.cpu.read_vec(at, len & !1)?;
    Ok(from_wide(&b))
}

pub fn from_wide(b: &[u8]) -> String {
    let w: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&w)
}

pub fn to_wide(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

pub fn wide0(s: &str) -> Vec<u8> {
    let mut b = to_wide(s);
    b.extend([0, 0]);
    b
}

pub fn attr(m: &mut Machine, at: u64) -> Result<Attr, Out> {
    if at == 0 {
        return Ok(Attr::default());
    }
    if m.cpu.read_u32(at)? != 48 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let name = m.cpu.read_u64(at + 16)?;
    Ok(Attr {
        root: m.cpu.read_u64(at + 8)? as u32,
        name: if name == 0 { None } else { Some(text(m, name)?) },
        flags: m.cpu.read_u32(at + 24)?,
        sd: m.cpu.read_u64(at + 32)?,
        qos: m.cpu.read_u64(at + 40)?,
    })
}

/// A timeout in nanoseconds of the machine's own clock, `None` for infinite.
pub fn timeout(m: &mut Machine, at: u64) -> Result<Option<u64>, Out> {
    if at == 0 {
        return Ok(None);
    }
    let t = m.cpu.read_u64(at)? as i64;
    Ok(due(m, t))
}

pub fn due(m: &Machine, t: i64) -> Option<u64> {
    if t == i64::MIN {
        return None;
    }
    if t <= 0 {
        return Some(m.now().saturating_add(t.unsigned_abs().saturating_mul(100)));
    }
    let left = (t as u64).saturating_sub(filetime(m.unix()));
    Some(m.now().saturating_add(left.saturating_mul(100)))
}

/// Converts nanoseconds since 1970 to 100 ns units since 1601.
pub fn filetime(unix: u64) -> u64 {
    unix / 100 + 116_444_736_000_000_000
}

pub fn give(m: &mut Machine, buf: u64, size: u64, needed: u64, data: &[u8]) -> R {
    let short = (size as u32 as usize) < data.len();
    if !short {
        m.cpu.write(buf, data)?
    }
    // written after the value, because debugger checks pass the same address for both
    if needed != 0 {
        m.cpu.write_u32(needed, data.len() as u32)?;
    }
    if short {
        Err(Out::St(st::INFO_LENGTH_MISMATCH))
    } else {
        Ok(st::SUCCESS)
    }
}

/// The checks a query call makes before anything else: the buffer is 4-byte aligned and the length
/// is writable. A bad address prevents any write.
pub fn query_start(m: &mut Machine, class_of_bytes: bool, buf: u64, needed: u64) -> Result<(), Out> {
    if buf & 3 != 0 && !class_of_bytes {
        return Err(Out::St(st::DATATYPE_MISALIGNMENT));
    }
    if needed != 0 {
        let was = m.cpu.read_u32(needed)?;
        m.cpu.write_u32(needed, was)?
    }
    Ok(())
}

#[derive(Default, Clone)]
pub struct Bytes(pub Vec<u8>);
impl Bytes {
    pub fn new() -> Bytes {
        Bytes(vec![])
    }

    pub fn u8(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }

    pub fn u16(mut self, v: u16) -> Self {
        self.0.extend(v.to_le_bytes());
        self
    }

    pub fn u32(mut self, v: u32) -> Self {
        self.0.extend(v.to_le_bytes());
        self
    }

    pub fn u64(mut self, v: u64) -> Self {
        self.0.extend(v.to_le_bytes());
        self
    }

    pub fn raw(mut self, v: &[u8]) -> Self {
        self.0.extend(v);
        self
    }

    pub fn to(mut self, len: usize) -> Self {
        self.0.resize(len.max(self.0.len()), 0);
        self
    }

    pub fn pad(self, n: usize) -> Self {
        let len = self.0.len().next_multiple_of(n);
        self.to(len)
    }

    pub fn put32(&mut self, at: usize, v: u32) {
        self.0[at..at + 4].copy_from_slice(&v.to_le_bytes())
    }

    pub fn put64(&mut self, at: usize, v: u64) {
        self.0[at..at + 8].copy_from_slice(&v.to_le_bytes())
    }
}

impl Windows {
    pub fn ob(&self, id: u32) -> Option<&Ob> {
        self.objs.get(id).map(|o| &o.kind)
    }
}
