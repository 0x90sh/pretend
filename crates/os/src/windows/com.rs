//! The COM service, which starts servers and knows which thread exports which objects. Every program
//! that uses COM connects to it, even if all its servers are in-process.

use super::rpc::{Held, In, Ndr, No, Service};
use super::secure::{Ace, Sd};
use super::token::sid;
use super::*;
use crate::world::World;
use pretend_keep::Keep;

const PORT: &str = "epmapper";
pub const OBJECTS: Service =
    Service { id: "e60c73e6-88f9-11cf-9af1-0020af6e72f4", name: "COM object list", port: PORT, call: objects };
pub const RUNNING: Service =
    Service { id: "b9e79e60-3d52-11ce-aaa1-00006901293f", name: "running object table", port: PORT, call: running };
pub const CLASSES: Service =
    Service { id: "412f241e-c12a-11ce-abff-0020af6e7a17", name: "COM class list", port: PORT, call: classes };

pub const OWN_PID: u32 = 1156;
const PACKAGES: &[(&str, u16)] = &[
    ("Negotiate", 9),
    ("NegoExtender", 0x1e),
    ("Kerberos", 0x10),
    ("NTLM", 0xa),
    ("TSSSP", 0x16),
    ("pku2u", 0x1f),
    ("Schannel", 0xe),
];

/// `OR_INVALID_OXID`.
const NO_SUCH_EXPORTER: u32 = 1910;
const NOT_AVAILABLE: u32 = 0x8004_01e3;
const REGISTERED_BEFORE: u32 = 0x4_01e7;
const S_FALSE: u32 = 1;
const MOST: usize = 4096;
/// Time from the end of a client until its server learns that the objects are no longer used.
const FORGET: u64 = 360_000_000_000;

#[derive(Clone, Keep)]
struct Running {
    pid: u32,
    id: u64,
    desktop: String,
    name: Arc<[u8]>,
    object: Arc<[u8]>,
    moniker: Arc<[u8]>,
    time: [u32; 2],
}

const ABOUT: usize = 0x5c;
const WAYS: usize = 0x38;
#[derive(Clone, Keep)]
struct Exporter {
    pid: u32,
    port: Arc<str>,
    keeper: [u8; 16],
    about: Vec<u8>,
    first: u64,
    its: [u8; 16],
    objects: Vec<u64>,
    ways: Vec<u8>,
    names: Vec<u8>,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    count: u64,
    exporters: BTreeMap<u64, Exporter>,
    running: BTreeMap<u32, Running>,
    at_windows: BTreeMap<u32, (u32, u32, [u8; 40], Arc<[u8]>)>,
    pub offered: BTreeMap<u32, activate::Offered>,
    pub wishes: Vec<activate::Wish>,
    pub hosts: BTreeMap<u32, activate::Offered>,
    uses: BTreeSet<(u32, u64, u64)>,
    lost: Vec<(u64, u64)>,
}

impl State {
    pub fn number(&mut self) -> u64 {
        self.count += 1;
        let x = (self.count ^ 0x7c1d_93a5).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        (x ^ x >> 29).wrapping_mul(0xbf58_476d_1ce4_e5b9) | 1
    }

    pub fn listens(&self, exporter: u64) -> Option<(u32, Arc<str>)> {
        self.with_ways(self.exporters.get(&exporter)?).map(|e| (e.pid, e.port.clone()))
    }

    fn with_ways<'a>(&'a self, e: &'a Exporter) -> Option<&'a Exporter> {
        let same = self.exporters.values().filter(|x| x.pid == e.pid);
        std::iter::once(e).chain(same).find(|e| !e.port.is_empty())
    }

    pub fn gets(&mut self, pid: u32, object: &[u8]) {
        let u64 = |at: usize| object.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()));
        let (Some(exporter), Some(number)) = (u64(0x20), u64(0x28)) else { return };
        if self.exporters.get(&exporter).is_some_and(|e| e.pid != pid) && self.uses.len() < 16 * MOST {
            self.uses.insert((pid, exporter, number));
        }
    }

    pub fn next_loss(&self) -> Option<u64> {
        self.lost.iter().map(|l| l.0).min()
    }

    pub fn any_exporter(&self, pid: u32) -> Option<u64> {
        self.exporters.iter().find(|(_, e)| e.pid == pid).map(|e| *e.0)
    }

    pub fn knows(&self, exporter: u64) -> bool {
        self.exporters.contains_key(&exporter)
    }

    pub fn described(&self, id: u64, computer: u64) -> Option<Ndr> {
        let e = self.exporters.get(&id)?;
        let o = e.write(Ndr::new().ptr(true).ptr(false).u64(id).u32s(&[0, 0])).u64(computer).u32(0);
        let o = self.with_ways(e)?.write_ways(o);
        Some((0..3).fold(o, |o, _| o.raw(b"WdtP").u32(0)).u32s(&[0; 8]))
    }

    fn resolved(&self, id: u64, computer: u64) -> Ndr {
        let there = self.exporters.get(&id).and_then(|e| Some((e, self.with_ways(e)?)));
        let o = match there {
            Some((e, ways)) => ways.write_ways(e.write(Ndr::new())),
            None => Ndr::new().raw(&[0; ABOUT]).raw(b"UserUserUser").align(8).raw(&[0; 24]),
        };
        let o = (0..3).fold(o, |o, _| o.raw(b"WdtP").u32(0)).u64(computer);
        o.u64(0).ptr(false).u32(if there.is_some() { 0 } else { NO_SUCH_EXPORTER })
    }

    pub fn keeper(&self, exporter: u64) -> Option<[u8; 16]> {
        self.exporters.get(&exporter).map(|e| e.keeper)
    }

    fn no_more(&mut self, pid: u32) {
        self.exporters.retain(|_, e| e.pid != pid);
        self.hosts.remove(&pid);
        self.at_windows.retain(|_, x| x.1 != pid);
        self.running.retain(|_, r| r.pid != pid);
        let exporters = &self.exporters;
        self.lost.retain(|l| exporters.contains_key(&l.1))
    }
}

impl Exporter {
    fn write(&self, o: Ndr) -> Ndr {
        let o = o.raw(&self.about[..WAYS]).ptr(true).raw(&self.about[WAYS + 4..]);
        o.raw(b"UserUserUser").u64(self.first).raw(&self.its)
    }

    fn write_ways(&self, o: Ndr) -> Ndr {
        let n = (self.ways.len() + self.names.len()) / 2;
        o.u32(n as u32).u16(n as u16).u16(self.ways.len() as u16 / 2).raw(&self.ways).raw(&self.names).align(8)
    }
}

impl Windows {
    pub fn com(&mut self) -> &mut State {
        Arc::make_mut(&mut self.com)
    }

    pub fn running_objects(&mut self, m: &mut Machine) {
        let size = 0x1000;
        let object = m.cpu.mem.new_object(size, Some(vec![1; 251].into()));
        let s = mm::Sect { size, prot: mm::READWRITE, flags: 0x800_0000, object, node: None, path: None, image: None };
        self.put_obj(r"\BaseNamedObjects\RotHintTable", Ob::Section(Arc::new(s)));
    }

    pub fn com_ends(&mut self, m: &mut Machine, pid: u32) {
        self.no_more_states(pid);
        self.rpc.forget(|h| match h {
            Held::Interfaces(p, _) | Held::Object { pid: p } => *p == pid,
            Held::NewServices(x) => x.pid == pid,
            _ => false,
        });
        if self.rpc.forget(|h| matches!(h, Held::Com { pid: p } if *p == pid)) {
            let used: BTreeSet<u64> = self.com.uses.iter().filter(|u| u.0 == pid).map(|u| u.1).collect();
            if !used.is_empty() {
                let due = m.now() + FORGET;
                let s = self.com();
                s.uses.retain(|u| u.0 != pid);
                s.lost.extend(used.into_iter().map(|x| (due, x)))
            }
            let gone: Vec<u64> = self.com.exporters.iter().filter(|(_, e)| e.pid == pid).map(|e| *e.0).collect();
            self.com().no_more(pid);
            for id in gone {
                self.exporter_gone(m, id)
            }
        }
        self.server_ends(m, pid)
    }

    pub fn look_for_losses(&mut self, m: &mut Machine) {
        let now = m.now();
        while let Some(i) = self.com.lost.iter().position(|l| l.0 <= now) {
            let id = self.com().lost.remove(i).1;
            let Some(e) = self.com.exporters.get(&id) else { continue };
            let used = |x: &u64| self.com.uses.iter().any(|u| u.1 == id && u.2 == *x);
            let (pid, left): (u32, Vec<u64>) = (e.pid, e.objects.iter().copied().filter(|x| !used(x)).collect());
            if !left.is_empty() {
                m.event(What::Process {
                    text: format!("a client of process {pid} has ended, its COM objects are no longer in use").into(),
                });
                self.run_down(m, id, &left)
            }
        }
    }
}

fn bindings(o: Ndr, pc: &World) -> Ndr {
    let address = |s: &str| [&7u16.to_le_bytes()[..], &to_wide(s), &[0, 0]].concat();
    let mut b = [address(&pc.host), address(&pc.me.ip.to_string()), vec![0, 0]].concat();
    let second = b.len() as u16 / 2;
    for (_, id) in PACKAGES {
        b.extend([id.to_le_bytes(), [0xff, 0xff], [0, 0]].concat())
    }
    b.extend([0, 0]);
    let n = b.len() as u16 / 2;
    o.align(4).u32(n as u32).u16(n).u16(second).raw(&b)
}

fn permissions() -> [Vec<u8>; 5] {
    let of = |list: &[(u32, token::Sid)]| {
        let admins = sid(5, &[32, 544]);
        Sd::plain(&admins, list.iter().map(|(m, s)| Ace::new(0, 0, *m, s)).collect()).bytes(7)
    };
    let (admins, system, all) = (sid(5, &[32, 544]), sid(5, &[18]), sid(1, &[0]));
    let com_users = [sid(5, &[32, 562]), sid(5, &[32, 559])];
    let packages = [
        sid(15, &[2, 1]),
        // the `lpacCom` capability
        sid(
            15,
            &[3, 1024, 2405443489, 874036122, 4286035555, 1823921565, 1746547431, 2453885448, 3625952902, 991631256],
        ),
    ];
    let limits = |full: u32, some: u32, first: [(u32, token::Sid); 2]| {
        let users = com_users.iter().map(|s| (full, s.clone()));
        let packages = packages.iter().map(|s| (some, s.clone()));
        of(&first.into_iter().chain(users).chain(packages).collect::<Vec<_>>())
    };
    let access = limits(7, 3, [(7, all.clone()), (3, sid(5, &[7]))]);
    [
        of(&[(0x1f, admins.clone()), (0xb, sid(5, &[4])), (0xb, system.clone())]),
        of(&[(7, sid(5, &[10])), (3, system), (7, admins.clone())]),
        limits(0x1f, 0xb, [(0x1f, admins), (0xb, all)]),
        access.clone(),
        access,
    ]
}

pub fn this_computer(m: &Machine) -> u64 {
    m.sys.world.me.boot as u64
}

fn write_permissions(o: Ndr) -> Ndr {
    let all = permissions();
    let sizes: Vec<u32> = all.iter().map(|d| d.len() as u32).collect();
    let b = all.concat();
    o.u32s(&sizes).u32(b.len() as u32).ptr(true).sized(&b)
}

fn numbers(o: Ndr, v: &[u64]) -> Ndr {
    v.iter().fold(o.u32(v.len() as u32), |o, v| o.u64(*v))
}

pub fn owner(w: &Windows, a: &mut In) -> Result<u32, No> {
    match w.rpc.get(&a.handle()?) {
        Some(Held::Com { pid }) => Ok(*pid),
        _ => Err(No::Garbled),
    }
}

fn objects(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    if op == 0 {
        for _ in 0..2 {
            if a.ptr()? {
                a.text()?;
            }
        }
        if a.ptr()? {
            return Err(No::Unknown("a description for debuggers is not supported".into()));
        }
        let _flags = a.u32()?;
        let _machine = a.u16()?;
        let count = a.u32()?.min(MOST as u32);
        let pid = m.pid();
        let ids: Vec<u64> = (0..count).map(|_| w.com().number()).collect();
        let h = w.rpc.add(Held::Com { pid });
        let o = bindings(o.raw(&h).u32(360).ptr(true), &m.sys.world).u64(this_computer(m));
        let o = numbers(o, &ids).u32(count).u32(0x51);
        let o = o.u32s(&[0, 0]).ptr(false).u32s(&[2, 2]);
        let n = PACKAGES.len() as u32;
        let o = PACKAGES.iter().fold(o.u32(n).ptr(true).u32(n), |o, p| o.u16(p.1));
        let o = PACKAGES.iter().fold(o.u32(n).ptr(true).u32(n), |o, p| o.ptr(true).u16(p.1).align(4));
        let o = PACKAGES.iter().fold(o, |o, p| o.align(4).text(p.0));
        let next = w.com().number();
        let o = o.u32(0).ptr(false).u32(next as u32 & 0xf_ffff).u32(w.around.number(OWN_PID)).u64(next & 0xf_ffff);
        let o = o.raw(&rpc::uuid("be20905b-64f3-421d-ae27-77a87167b057"));
        return Ok(write_permissions(o).u32(0));
    }
    if op == 2 {
        return Ok(write_permissions(o).u32(0));
    }
    let h = a.handle()?;
    let Some(Held::Com { pid }) = w.rpc.get(&h).cloned() else { return Err(No::Garbled) };
    match op {
        1 => Ok(o.u32(0)),
        3 => {
            let n = a.u32()?.min(MOST as u32);
            let ids: Vec<u64> = (0..n).map(|_| w.com().number()).collect();
            Ok(numbers(o, &ids).u32(n).u32(0))
        }
        4 => {
            let n = a.u32()?.min(MOST as u32);
            if n > 0 && a.u32()? == n {
                for _ in 0..n {
                    let (_, number, exporter) = (a.u64()?, a.u64()?, a.u64()?);
                    if w.com.exporters.get(&exporter).is_some_and(|e| e.pid != pid) && w.com.uses.len() < 16 * MOST {
                        w.com().uses.insert((pid, exporter, number));
                    }
                }
            }
            let o = o.u32(n);
            Ok((0..n).fold(o, |o, _| o.u32(0)).u32(0))
        }
        5 => {
            let id = a.u64()?;
            if id == dcom::EXPORTER {
                return Err(No::Unknown("locating a system service is not supported".into()));
            }
            Ok(w.com.resolved(id, this_computer(m)))
        }
        6 => {
            let n = a.u32()?.min(MOST as u32);
            let mut e = exporter(a, pid)?;
            let id = w.com().number();
            if w.com.exporters.len() >= MOST {
                return Ok(o.u64(0).u64(0).u32(n).u32s(&[0, 0]).u32(0).u64(0).ptr(false).u32(NO_SUCH_EXPORTER));
            }
            if e.first == 0 {
                e.first = id
            }
            let first = e.first;
            let ids: Vec<u64> = (0..n).map(|_| w.com().number()).collect();
            e.objects = ids.clone();
            w.com().exporters.insert(id, e);
            let o = o.u64(id).u64(first).u32(n).u32s(&[0, n]);
            let o = ids.iter().fold(o.align(8), |o, v| o.u64(*v));
            Ok(o.u32(n).u64(0).ptr(false).u32(0))
        }
        7 => {
            let id = a.u64()?;
            let gone = a.u32()?;
            let list = a.u32()?;
            for _ in 0..gone.min(list) {
                a.u64()?;
            }
            let n = a.u32()?.min(MOST as u32);
            let known = w.com.exporters.contains_key(&id);
            let ids: Vec<u64> = (0..n).map(|_| if known { w.com().number() } else { 0 }).collect();
            if let Some(e) = w.com().exporters.get_mut(&id) {
                e.objects.extend(&ids)
            }
            Ok(numbers(o, &ids).u32(if known { n } else { 0 }).u32(if known { 0 } else { NO_SUCH_EXPORTER }))
        }
        8 => {
            let id = a.u64()?;
            let was = w.com().exporters.remove(&id);
            w.exporter_gone(m, id);
            Ok(o.u32(if was.is_some() { 0 } else { NO_SUCH_EXPORTER }))
        }
        9 => Ok(o.u32(0)),
        10 => {
            w.rpc.remove(&h);
            w.com().no_more(pid);
            Ok(o.raw(&[0; 20]).u32(0))
        }
        11 => Ok(bindings(o.ptr(true), &m.sys.world).u64(0).u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}

fn exporter(a: &mut In, pid: u32) -> Result<Exporter, No> {
    let about = a.raw(ABOUT)?;
    if about[0x20..0x24] != [0; 4] {
        return Err(No::Unknown("a thread in a container is not supported".into()));
    }
    let keeper: [u8; 16] = about[0x24..0x34].try_into().unwrap();
    a.u32s(3)?;
    let first = a.u64()?;
    let its = id16(a)?;
    let mut empty = true;
    for _ in 0..3 {
        a.u32()?;
        empty &= a.u32()? == 0
    }
    let mut list = |second: bool| -> Result<Vec<u8>, No> {
        a.align(4);
        let n = a.u32()?.min(0x1000) as usize;
        let (_, half) = (a.u16()?, a.u16()? as usize);
        let b = a.raw(n * 2)?;
        let half = half.min(n) * 2;
        Ok(if second { b[half..].to_vec() } else { b[..half].to_vec() })
    };
    let (ways, names) = if empty { (list(false)?, list(true)?) } else { (vec![], vec![]) };
    let port = from_wide(&ways)
        .split_once("ncalrpc:[")
        .and_then(|(_, t)| t.split_once(']'))
        .map_or("".into(), |(t, _)| t.into());
    Ok(Exporter {
        pid,
        port,
        keeper,
        about,
        first: if its == keeper { 0 } else { first },
        its,
        objects: vec![],
        ways,
        names,
    })
}

pub fn id16(a: &mut In) -> Result<[u8; 16], No> {
    Ok(a.raw(16)?.try_into().unwrap())
}

fn key(a: &mut In) -> Result<Arc<[u8]>, No> {
    a.u32()?;
    let n = a.u32()? as usize;
    Ok(a.raw(n)?.into())
}

fn small(a: &mut In) -> Result<Arc<[u8]>, No> {
    a.u32()?;
    let (first, n) = (a.u32()?, a.u32()? as usize);
    if first != 0 || n > 1024 {
        return Err(No::Garbled);
    }
    Ok(a.raw(n)?.into())
}

fn write_small(o: Ndr, b: &[u8]) -> Ndr {
    o.align(4).u32(b.len() as u32).u32s(&[0, b.len() as u32]).raw(b)
}

fn desktop(a: &mut In) -> Result<String, No> {
    Ok(if a.ptr()? { a.text()?.to_lowercase() } else { String::new() })
}

fn cookie(a: &mut In) -> Result<u32, No> {
    a.u64()?;
    let n = a.u32()?;
    a.u32()?;
    Ok(n)
}

fn running(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    let pid = owner(w, a)?;
    let find = |w: &Windows, desktop: &str, name: &[u8]| {
        w.com.running.iter().find(|(_, r)| r.desktop == desktop && *r.name == *name).map(|(k, r)| (*k, r.clone()))
    };
    match op {
        0 => {
            let desktop = desktop(a)?;
            let name = key(a)?;
            let object = small(a)?;
            let moniker = small(a)?;
            let time = [a.u32()?, a.u32()?];
            let twice = find(w, &desktop, &name).is_some();
            if w.com.running.len() >= MOST {
                return Err(No::Unknown("more than 4096 running objects are not supported".into()));
            }
            let s = w.com();
            let id = s.number();
            let place = s.running.last_key_value().map_or(1, |(k, _)| k + 1);
            s.running.insert(place, Running { pid, id, desktop, name, object, moniker, time });
            m.event(What::Process { text: "registers an object in the running object table".into() });
            Ok(o.u64(id).u32s(&[place, 0]).u32(0).u32(if twice { REGISTERED_BEFORE } else { 0 }))
        }
        1 => {
            let place = cookie(a)?;
            let mine = w.com.running.get(&place).is_some_and(|r| r.pid == pid);
            let Some(r) = mine.then(|| w.com().running.remove(&place)).flatten() else {
                return Ok(o.ptr(false).ptr(false).u32(0).u32(0).u32(0x8007_0057));
            };
            let o = write_small(o.ptr(true), &r.object);
            Ok(write_small(o.ptr(true), &r.moniker).u32(0).u32(0).u32(0))
        }
        2 => {
            let (desktop, name) = (desktop(a)?, key(a)?);
            Ok(o.u32(0).u32(if find(w, &desktop, &name).is_some() { 0 } else { S_FALSE }))
        }
        3 => {
            let desktop = desktop(a)?;
            a.u32()?;
            let name = key(a)?;
            match find(w, &desktop, &name) {
                Some((place, r)) => {
                    let (id, whose) = if r.pid == pid { (0, 0) } else { (r.id, r.pid) };
                    let o = write_small(o.u64(id).u32s(&[place, 0]).ptr(true), &r.object);
                    if whose != 0 {
                        w.com().gets(pid, &r.object);
                        m.event(What::Process { text: format!("retrieves a running object of process {whose}").into() })
                    }
                    Ok(o.u32s(&[0, whose]).u32(0).u32(0))
                }
                None => Ok(o.u64(0).u32s(&[0, 0]).ptr(false).u32s(&[0, 0]).u32(0).u32(NOT_AVAILABLE)),
            }
        }
        4 => {
            let place = cookie(a)?;
            let time = [a.u32()?, a.u32()?];
            if let Some(r) = w.com().running.get_mut(&place) {
                r.time = time
            }
            Ok(o.u32(0).u32(0))
        }
        5 => {
            let (desktop, name) = (desktop(a)?, key(a)?);
            Ok(match find(w, &desktop, &name) {
                Some((_, r)) => o.u32s(&r.time).u32(0).u32(0),
                None => o.u32s(&[0, 0]).u32(0).u32(NOT_AVAILABLE),
            })
        }
        6 => {
            let desktop = desktop(a)?;
            let all: Vec<Arc<[u8]>> =
                w.com.running.values().filter(|r| r.desktop == desktop).map(|r| r.moniker.clone()).collect();
            let n = all.len() as u32;
            let o = o.ptr(true).u32s(&[n, n]);
            let o = all.iter().fold(o, |o, _| o.ptr(true).u32(0));
            Ok(all.iter().fold(o, |o, b| write_small(o, b)).u32(0).u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}

fn classes(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    let pid = owner(w, a)?;
    match op {
        0 => {
            a.u32()?;
            if a.ptr()? {
                return Err(No::Unknown("classes for a container are not supported".into()));
            }
            let n = a.u32()?;
            if a.u32()? != n || n > MOST as u32 || w.com.offered.len() >= MOST {
                return Err(No::Garbled);
            }
            let mut all = vec![];
            for _ in 0..n {
                a.skip_to(8)?;
                let (class, exporter, place, flags) = (id16(a)?, a.u64()?, id16(a)?, a.u32()?);
                all.push(activate::Offered { class, all: false, pid, exporter, place, once: flags & 1 == 0 })
            }
            let mut ids = vec![];
            for x in all {
                m.event(What::Process {
                    text: format!("registers the COM class {}", activate::class_text(&x.class)).into(),
                });
                ids.push(w.offers_class(m, x))
            }
            Ok(o.ptr(true).u32(n).u32(n).u32s(&ids).u32(0).u32(0))
        }
        1 => {
            let n = a.u32()?;
            if a.u32()? != n || n > MOST as u32 {
                return Err(No::Garbled);
            }
            for _ in 0..n {
                let (class, number) = (id16(a)?, a.u32()?);
                if w.com.offered.get(&number).is_some_and(|x| x.pid == pid && x.class == class) {
                    w.com().offered.remove(&number);
                }
            }
            Ok(o.u32(0))
        }
        4 => Ok(o.u32(w.com().number() as u32 & 0xf_ffff).u32(0)),
        6 => {
            let window = a.u32()?;
            a.skip_to(8)?;
            let object = a.raw(40)?.try_into().unwrap();
            let way = a.rest(4).to_vec();
            let pid = m.pid();
            let c = w.com();
            if way.len() > 2048 || c.at_windows.len() >= MOST {
                return Err(No::Garbled);
            }
            let n = c.number() as u32 & 0x7fff_ffff;
            c.at_windows.insert(n, (window, pid, object, way.into()));
            Ok(o.u32(n).u32(0).u32(0))
        }
        7 => {
            let (window, n, over) = (a.u32()?, a.u32()?, a.u32()?);
            let Some(x) = w.com.at_windows.get(&n).filter(|x| x.0 == window).cloned() else {
                return Err(No::Unknown("no object was registered for this window".into()));
            };
            if over != 0 {
                w.com().at_windows.remove(&n);
            }
            Ok(o.raw(&x.2).raw(&x.3).u32(0).u32(0))
        }
        13 => {
            a.u32()?;
            Ok(o.u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}
