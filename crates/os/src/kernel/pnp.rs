//! Plug and play: known devices, their registry keys and interfaces, and devices added at run time.
//! An added device is enumerated below the root and has no interrupts, ports or memory.

use super::load::{Driver, Phase};
use super::ob::Thing;
use super::*;
use crate::windows::obj::Ob;
use crate::windows::reg;
use crate::windows::wide0;

type Key = ([u8; 16], u32);
type Props = BTreeMap<Key, (u32, Arc<[u8]>)>;

#[derive(Clone, Keep)]
pub struct Node {
    pub pdo: u64,
    pub path: Arc<str>,
    pub driver: Arc<str>,
    pub started: bool,
    props: Props,
}

#[derive(Clone, Keep)]
pub struct Interface {
    pub link: Arc<str>,
    class: [u8; 16],
    pdo: u64,
    pub on: bool,
    props: Props,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    pub nodes: Vec<Node>,
    pub interfaces: Vec<Interface>,
    manager: u64,
}

const CLASS: &str = "{4d36e97d-e325-11ce-bfc1-08002be10318}";
const ENUM: &str = r"\Registry\Machine\System\CurrentControlSet\Enum";
const CLASSES: &str = r"\Registry\Machine\System\CurrentControlSet\Control\Class";
const SERVICES: &str = r"\Registry\Machine\System\CurrentControlSet\Services";
const NAME_EXISTS: u64 = 0x4000_0000;
const NO_REQUEST: u32 = st::INVALID_DEVICE_REQUEST;

mod minor {
    pub const START: u8 = 0;
    pub const QUERY_REMOVE: u8 = 1;
    pub const REMOVE: u8 = 2;
    pub const RELATIONS: u8 = 7;
    pub const CAPABILITIES: u8 = 9;
    pub const REQUIREMENTS: u8 = 0xd;
    pub const ID: u8 = 0x13;
    pub const STATE: u8 = 0x14;
    pub const BUS: u8 = 0x15;
    pub const GONE: u8 = 0x17;
}

const STEPS: &[u8] = &[minor::REQUIREMENTS, minor::START, minor::CAPABILITIES, minor::STATE, minor::RELATIONS];

fn guid_text(g: &[u8; 16]) -> String {
    let n = u128::from_le_bytes(*g);
    let (a, b, c) = (n as u32, (n >> 32) as u16, (n >> 48) as u16);
    let t: String = g[10..].iter().map(|b| format!("{b:02x}")).collect();
    format!("{{{a:08x}-{b:04x}-{c:04x}-{:02x}{:02x}-{t}}}", g[8], g[9])
}

fn guid_at(m: &Machine, at: u64) -> [u8; 16] {
    let mut g = [0; 16];
    m.cpu.peek(at, &mut g);
    g
}

fn bytes_at(m: &Machine, at: u64, n: u64) -> Vec<u8> {
    let mut b = vec![0; n.min(1 << 20) as usize];
    m.cpu.peek(at, &mut b);
    b
}

impl Windows {
    fn node_of(&self, pdo: u64) -> Option<&Node> {
        self.ke().pnp.nodes.iter().find(|n| n.pdo == pdo)
    }

    fn need_node(&self, pdo: u64) -> Result<Node, Out> {
        self.node_of(pdo).cloned().ok_or(Out::St(NO_REQUEST))
    }

    fn interface(&mut self, link: &str) -> Result<&mut Interface, Out> {
        self.k()
            .pnp
            .interfaces
            .iter_mut()
            .find(|i| i.link.eq_ignore_ascii_case(link))
            .ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))
    }

    pub fn manager(&mut self, m: &mut Machine) -> Option<u64> {
        let at = self.ke().pnp.manager;
        if at != 0 {
            return Some(at);
        }
        let n = self.ke().drivers.len();
        let base = self.ke().layout.nt;
        let at = self.new_object(m, "Driver", 0x1b0, Some((0, "PnpManager")), Thing::Driver(n as u32))?;
        let d = Driver {
            name: "PnpManager".into(),
            path: "".into(),
            object: at,
            base,
            phase: Phase::Runs,
            library: true,
            missing: Default::default(),
            leaving: false,
        };
        Arc::make_mut(&mut self.k().drivers).push(d);
        m.cpu.poke(
            at,
            &Bytes::new().u16(4).u16(0x150).u32(0).u64(0).u32(4).u32(0).u64(0).u32(0).u32(0).u64(0).u64(at + 0x150).0,
        );
        self.put_text(m, at + 0x38, r"\Driver\PnpManager");
        for i in 0..28 {
            let f = match i {
                22 => "IopPowerDispatch",
                23 => "IopSystemControlDispatch",
                27 => "IopPnPDispatch",
                _ => "IopInvalidDeviceRequest",
            };
            let f = self.symbol(f).unwrap_or(0);
            m.cpu.poke(at + 0x70 + i * 8, &f.to_le_bytes());
        }
        m.cpu.poke(at + 0x150, &at.to_le_bytes());
        self.k().pnp.manager = at;
        Some(at)
    }

    fn new_node(&mut self, m: &mut Machine, service: &str) -> Result<u64, Out> {
        const FULL: Out = Out::St(st::INSUFFICIENT_RESOURCES);
        let manager = self.manager(m).ok_or(FULL)?;
        let to = self.pool(m, 16, tag(b"Pnp "), false, true).ok_or(FULL)?;
        io::create_device(self, m, &[manager, 0, 0, 4, 0x80, 0, to])?;
        let pdo = peek_n(m, to, 8);
        self.free_pool(m, to);
        let flags = peek_n(m, pdo + 0x30, 4) as u32 & !0x80 | 0x1000;
        m.cpu.poke(pdo + 0x30, &flags.to_le_bytes());
        let id = format!(r"ROOT\{}", service.to_uppercase());
        let n = self.ke().pnp.nodes.iter().filter(|x| x.path.starts_with(&format!(r"{id}\"))).count();
        let path = format!(r"{id}\{n:04}");
        let class = format!(r"{CLASS}\{:04}", 40 + self.ke().pnp.nodes.len());
        let key = self.reg.make(&format!(r"{ENUM}\{path}"));
        let multi = |s: &str| [wide0(s), vec![0, 0]].concat();
        for (name, kind, b) in [
            ("DeviceDesc", reg::SZ, wide0(service)),
            ("HardwareID", reg::MULTI, multi(&id)),
            ("Service", reg::SZ, wide0(service)),
            ("ClassGUID", reg::SZ, wide0(CLASS)),
            ("Driver", reg::SZ, wide0(&class)),
            ("Mfg", reg::SZ, wide0("(Standard system devices)")),
            ("ConfigFlags", reg::DWORD, vec![0; 4]),
            ("Capabilities", reg::DWORD, vec![0; 4]),
        ] {
            self.reg.set(key, name, kind, b)
        }
        self.reg.make(&format!(r"{ENUM}\{path}\Device Parameters"));
        let c = self.reg.make(&format!(r"{CLASSES}\{class}"));
        self.reg.set(c, "DriverDesc", reg::SZ, wide0(service));
        if !service.is_empty() {
            let e = self.reg.make(&format!(r"{SERVICES}\{service}\Enum"));
            self.reg.set(e, &n.to_string(), reg::SZ, wide0(&path));
            for v in ["Count", "NextInstance"] {
                self.reg.set(e, v, reg::DWORD, (n as u32 + 1).to_le_bytes().to_vec())
            }
        }
        self.k().pnp.nodes.push(Node {
            pdo,
            path: path.as_str().into(),
            driver: service.into(),
            started: false,
            props: Default::default(),
        });
        Ok(pdo)
    }

    pub fn plug(&mut self, m: &mut Machine, name: &str) {
        self.add_job(m, kernel_step!(plug), name, &[])
    }

    pub fn plugged(&self, driver: &str) -> Option<u64> {
        self.ke().pnp.nodes.iter().rev().find(|n| n.started && n.driver.eq_ignore_ascii_case(driver)).map(|n| n.pdo)
    }

    pub fn unplug(&mut self, m: &mut Machine, pdo: u64, then: Act, data: &[u64]) -> Ans {
        let then = self.keep_act(then);
        let mut d = vec![pdo, minor::QUERY_REMOVE as u64, then];
        d.extend(data);
        self.ask_device(m, pdo, 27, minor::QUERY_REMOVE, [0; 4], kernel_step!(leaves), &d)
    }

    fn hand_out(&mut self, m: &mut Machine, k: u32, access: u32, to: u64) -> Ans {
        let id = self.new_obj(Ob::Key(k));
        let h = self.give_handle(m, id, access, true);
        m.cpu.poke(to, &h.to_le_bytes());
        Ok(0)
    }

    fn value_text(&self, key: &str, name: &str) -> Vec<u8> {
        self.reg.find(key).and_then(|k| self.reg.value(k, name)).map_or(vec![], |v| v.data.to_vec())
    }
}

fn plug(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let name = w.kept_text(a[0]).to_string();
    let Some(d) =
        w.ke().drivers.iter().rfind(|d| d.name.eq_ignore_ascii_case(&name) && d.phase == Phase::Runs).cloned()
    else {
        m.note(format!("there is no loaded driver {name} to add a device to"), Sure::Exact);
        return w.job_done(m);
    };
    let add = peek_n(m, peek_n(m, d.object + 0x30, 8) + 8, 8);
    if add == 0 {
        m.note(format!("{} has no AddDevice routine, so it is not a Plug and Play driver", d.name), Sure::Exact);
        return w.job_done(m);
    }
    let pdo = w.new_node(m, &d.name)?;
    let what = format!("AddDevice of {}", d.name);
    Err(w.call(m, "PpvUtilCallAddDevice", &what, add, &[d.object, pdo], kernel_step!(added), &[pdo]))
}

fn added(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let status = a[1] as u32;
    if status >> 31 != 0 {
        let path = w.node_of(a[0]).map_or("".into(), |n| n.path.clone());
        m.note(
            format!("the driver rejects device {path}: {}", crate::windows::show::status(status as u64)),
            Sure::Exact,
        );
        return w.job_done(m);
    }
    next_step(w, m, &[a[0], 0])
}

fn next_step(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (pdo, i) = (a[0], a[1]);
    let Some(kind) = STEPS.get(i as usize) else {
        let n = w.need_node(pdo)?;
        m.event(What::Process { text: format!("device {} of {} is running", n.path, n.driver).into() });
        return w.job_done(m);
    };
    let args = match *kind {
        minor::CAPABILITIES => {
            // `DEVICE_CAPABILITIES` without hardware: size, version, and D3 for the sleep states
            let p = w.pool(m, 0x40, tag(b"Pnp "), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
            m.cpu.poke(
                p,
                &Bytes::new()
                    .u16(0x40)
                    .u16(1)
                    .u32(0)
                    .u32(u32::MAX)
                    .u32(u32::MAX)
                    .u32(1)
                    .u32(1)
                    .u32(4)
                    .u32(4)
                    .u32(4)
                    .u32(4)
                    .u32(4)
                    .to(0x40)
                    .0,
            );
            [p, 0, 0, 0]
        }
        _ => [0; 4],
    };
    w.ask_device(m, pdo, 27, *kind, args, kernel_step!(asked), &[pdo, i])
}

fn asked(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (at, pdo, i) = (a[0], a[1], a[2] as usize);
    let (status, _) = io::result_of(w, m, at, *a.last().unwrap() as u32, kernel_step!(asked), &a[..3])?;
    io::forget(w, m, at);
    if STEPS[i] == minor::START {
        if status >> 31 != 0 {
            let path = w.need_node(pdo)?.path;
            m.note(
                format!("device {path} does not start: {}", crate::windows::show::status(status as u64)),
                Sure::Exact,
            );
            return w.job_done(m);
        }
        if let Some(n) = w.k().pnp.nodes.iter_mut().find(|n| n.pdo == pdo) {
            n.started = true
        }
    }
    next_step(w, m, &[pdo, i as u64 + 1])
}

fn leaves(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (at, pdo, kind) = (a[0], a[1], a[2] as u8);
    let n = a.len() - 1;
    let (status, _) = io::result_of(w, m, at, a[n] as u32, kernel_step!(leaves), &a[..n])?;
    io::forget(w, m, at);
    if kind == minor::QUERY_REMOVE {
        if status >> 31 != 0 {
            m.note("the driver refuses to release the device, but it is removed anyway", Sure::Exact)
        }
        let mut d = a[1..n].to_vec();
        d[1] = minor::REMOVE as u64;
        return w.ask_device(m, pdo, 27, minor::REMOVE, [0; 4], kernel_step!(leaves), &d);
    }
    let k = w.k();
    k.pnp.nodes.retain(|n| n.pdo != pdo);
    let links: Vec<_> = k.pnp.interfaces.iter().filter(|i| i.pdo == pdo && i.on).map(|i| i.link.clone()).collect();
    k.pnp.interfaces.retain(|i| i.pdo != pdo);
    for l in links {
        w.drop_name(m, &l[..l.find('}').map_or(l.len(), |e| e + 1)]);
    }
    let _ = io::delete_device(w, m, &[pdo]);
    w.kept_act(a[3])?(w, m, &a[4..n])
}

fn pnp_request(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (pdo, at) = (a[0], a[1]);
    let place = peek_n(m, at + io::irp::STACK, 8);
    let (kind, arg) = (peek_n(m, place + 1, 1) as u8, peek_n(m, place + 8, 8));
    let node = w.node_of(pdo).cloned();
    let mut status = peek_n(m, at + io::irp::STATUS, 4) as u32;
    let mut info = None;
    let mut give = |w: &mut Windows, m: &mut Machine, b: &[u8]| {
        let p = w.pool(m, b.len() as u64, tag(b"Pnp "), true, true).unwrap_or(0);
        m.cpu.poke(p, b);
        info = Some(p);
        if p == 0 {
            st::INSUFFICIENT_RESOURCES
        } else {
            0
        }
    };
    match kind {
        minor::START..=6 | minor::GONE | minor::CAPABILITIES => status = 0,
        minor::RELATIONS if arg as u32 == 4 => {
            w.add_ref(m, pdo, 1);
            status = give(w, m, &Bytes::new().u32(1).u32(0).u64(pdo).0)
        }
        minor::ID => {
            if let Some(n) = &node {
                let (id, instance) = n.path.rsplit_once('\\').unwrap_or((&n.path, ""));
                match arg as u32 {
                    0 => status = give(w, m, &wide0(id)),
                    1 => status = give(w, m, &[wide0(id), vec![0, 0]].concat()),
                    3 => status = give(w, m, &wide0(instance)),
                    _ => {}
                }
            }
        }
        // `GUID_BUS_TYPE_INTERNAL`, no legacy bus type, bus number 0
        minor::BUS => {
            status = give(
                w,
                m,
                &Bytes::new()
                    .u32(0x1530_ea73)
                    .u16(0x086b)
                    .u16(0x11d1)
                    .raw(&[0xa0, 0x9f, 0, 0xc0, 0x4f, 0xc3, 0x40, 0xb1])
                    .u32(0)
                    .u32(0)
                    .0,
            )
        }
        _ => {}
    }
    finish(w, m, at, status, info)
}

fn power_request(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let kind = peek_n(m, peek_n(m, a[1] + io::irp::STACK, 8) + 1, 1);
    let status = if matches!(kind, 2 | 3) { 0 } else { peek_n(m, a[1] + io::irp::STATUS, 4) as u32 };
    finish(w, m, a[1], status, None)
}

fn finish(w: &mut Windows, m: &mut Machine, at: u64, status: u32, info: Option<u64>) -> Ans {
    let info = info.unwrap_or_else(|| peek_n(m, at + io::irp::INFO, 8));
    io::end_irp(w, m, at, status, info)
}

fn power_irp(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (pdo, kind, state) = (a[0], a[1] as u8, a[2] as u32);
    if !matches!(w.kobj(pdo), Some(Thing::Device(_))) {
        return unknown("a power request to an object that is not a device");
    }
    let (top, irp) = w.irp_for(m, pdo, 22, kind, [0, 1, state as u64, 0]).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    if a[5] != 0 {
        m.cpu.poke(a[5], &irp.to_le_bytes());
    }
    let done = w.symbol("PopRequestCompletion").unwrap_or(0);
    let note = w.pool(m, 40, tag(b"Powr"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    m.cpu.poke(note, &Bytes::new().u64(a[3]).u64(a[4]).u64(pdo).u64(kind as u64).u64(state as u64).0);
    w.on_complete(m, irp, done, note);
    Err(w.send_irp(m, top, irp, false, kernel_step!(|_, _, _| Ok(st::PENDING as u64)), &[]))
}

fn power_over(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (irp, note) = (a[1], a[2]);
    let q = |i: u64| peek_n(m, note + i * 8, 8);
    let (f, context, pdo, kind, state) = (q(0), q(1), q(2), q(3), q(4));
    w.free_pool(m, note);
    let done: Act = kernel_step!(|w, m, a| {
        w.free_pool(m, a[0]);
        Ok(0xc000_0016)
    });
    if f == 0 {
        return done(w, m, &[irp]);
    }
    let what = format!("power completion {}", w.place_name(f));
    Err(w.call(m, "PopRequestCompletion", &what, f, &[pdo, kind, state, context, irp + io::irp::STATUS], done, &[irp]))
}

fn register_interface(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let n = w.need_node(a[0])?;
    let class = guid_at(m, a[1]);
    let more = if a[2] == 0 { String::new() } else { text(m, a[2])? };
    if more.contains(['\\', '/']) {
        return Err(Out::St(NO_REQUEST));
    }
    if more.len() > 1024 || w.ke().pnp.interfaces.len() >= 10_000 {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let g = guid_text(&class);
    let mut link = format!(r"\??\{}#{g}", n.path.replace('\\', "#"));
    if !more.is_empty() {
        link += &format!(r"\{more}")
    }
    w.put_text(m, a[3], &link);
    if w.interface(&link).is_ok() {
        return Ok(NAME_EXISTS);
    }
    let k = w.reg.make(&format!(
        r"\Registry\Machine\System\CurrentControlSet\Control\DeviceClasses\{g}\{}",
        link.replace(r"\??\", "##?#").split('\\').next().unwrap_or("")
    ));
    w.reg.set(k, "DeviceInstance", reg::SZ, wide0(&n.path));
    w.k().pnp.interfaces.push(Interface {
        link: link.as_str().into(),
        class,
        pdo: n.pdo,
        on: false,
        props: Default::default(),
    });
    Ok(0)
}

fn interface_state(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let link = text(m, a[0])?;
    let on = a[1] as u8 != 0;
    let i = w.interface(&link)?;
    if i.on == on {
        return if on { Ok(NAME_EXISTS) } else { Err(Out::St(st::OBJECT_NAME_NOT_FOUND)) };
    }
    let (pdo, class) = (i.pdo, i.class);
    let end = link.find('}').map_or(link.len(), |e| e + 1);
    let name = &link[..end];
    let others = w
        .ke()
        .pnp
        .interfaces
        .iter()
        .any(|i| i.on && i.pdo == pdo && i.class == class && !i.link.eq_ignore_ascii_case(&link));
    if on && !others {
        let to = w.device_path_at(pdo);
        w.make_link(m, name, &to)?
    } else if !on && !others {
        w.drop_name(m, name);
    }
    w.interface(&link)?.on = on;
    m.event(What::Process { text: format!("interface {link} is {}", if on { "enabled" } else { "disabled" }).into() });
    let l: Vec<u64> = w
        .ke()
        .misc
        .callbacks
        .iter()
        .filter(|c| &*c.kind == "plug and play" && c.args[0] == 2 && c.args[1..3] == words(&class))
        .flat_map(|c| [c.func, c.context])
        .collect();
    if l.is_empty() {
        return Ok(0);
    }
    let mut d = vec![w.class_note(m, &class, &link, on)?];
    d.extend(l);
    tell_class(w, m, &d)
}

impl Windows {
    /// Builds a `DEVICE_INTERFACE_CHANGE_NOTIFICATION`.
    fn class_note(&mut self, m: &mut Machine, class: &[u8; 16], link: &str, on: bool) -> Ans {
        let name = to_wide(link);
        let note = self
            .pool(m, 0x42 + name.len() as u64, tag(b"Pnp "), true, true)
            .ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        // `GUID_DEVICE_INTERFACE_ARRIVAL` or `GUID_DEVICE_INTERFACE_REMOVAL`
        let event = Bytes::new()
            .u32(if on { 0xcb3a_4004 } else { 0xcb3a_4005 })
            .u16(0x46f0)
            .u16(0x11d0)
            .raw(&[0xb0, 0x8f, 0, 0x60, 0x97, 0x13, 0x05, 0x3f])
            .0;
        m.cpu.poke(note, &Bytes::new().u16(1).u16(0x30).raw(&event).raw(class).to(0x28).u64(note + 0x30).0);
        self.text_at(m, note + 0x30, note + 0x40, &name);
        Ok(note)
    }

    pub fn wants_class(&mut self, m: &mut Machine, class: u64, there: bool) {
        let class = guid_at(m, class);
        let w = words(&class);
        let Some(c) = self.k().misc.callbacks.last_mut() else { return };
        c.args = [2, w[0], w[1], 0];
        let (f, context) = (c.func, c.context);
        if there {
            let l: Vec<_> =
                self.ke().pnp.interfaces.iter().filter(|i| i.on && i.class == class).map(|i| i.link.clone()).collect();
            for l in l {
                self.add_job(m, kernel_step!(tell_one), &l, &[f, context, w[0], w[1]])
            }
        }
    }
}

fn tell_one(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let link = w.kept_text(a[0]);
    let class = (a[3] as u128 | (a[4] as u128) << 64).to_le_bytes();
    let note = w.class_note(m, &class, &link, true)?;
    let what = format!("plug and play callback {}", w.place_name(a[1]));
    let done: Act = kernel_step!(|w, m, a| {
        w.free_pool(m, a[0]);
        w.job_done(m)
    });
    Err(w.call(m, "PnpNotifyDriverCallback", &what, a[1], &[note, a[2]], done, &[note]))
}

fn words(g: &[u8; 16]) -> [u64; 2] {
    let n = u128::from_le_bytes(*g);
    [n as u64, (n >> 64) as u64]
}

fn tell_class(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let n = 1 + (a.len() - 1) / 2 * 2;
    if n < 3 {
        w.free_pool(m, a[0]);
        return Ok(0);
    }
    let what = format!("plug and play callback {}", w.place_name(a[1]));
    let rest = [&a[..1], &a[3..n]].concat();
    Err(w.call(m, "PnpNotifyDriverCallback", &what, a[1], &[a[0], a[2]], kernel_step!(tell_class), &rest))
}

fn interfaces(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let class = guid_at(m, a[0]);
    let l: Vec<u8> = w
        .ke()
        .pnp
        .interfaces
        .iter()
        .filter(|i| i.class == class && (a[1] == 0 || i.pdo == a[1]) && (i.on || a[2] & 1 != 0))
        .flat_map(|i| wide0(&i.link))
        .collect();
    let l = [l, vec![0, 0]].concat();
    let p = w.pool(m, l.len() as u64, tag(b"Pnp "), true, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    m.cpu.poke(p, &l);
    m.cpu.poke(a[3], &p.to_le_bytes());
    Ok(0)
}

fn device_key(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let n = w.need_node(a[0])?;
    let k = match a[1] as u32 & 3 {
        1 => format!(r"{ENUM}\{}\Device Parameters", n.path),
        2 => {
            let c = w.value_text(&format!(r"{ENUM}\{}", n.path), "Driver");
            format!(r"{CLASSES}\{}", from_wide(&c).trim_end_matches('\0'))
        }
        _ => return Err(Out::St(st::INVALID_PARAMETER)),
    };
    let k = w.reg.make(&k);
    w.hand_out(m, k, a[2] as u32, a[3])
}

fn deliver(m: &mut Machine, b: &[u8], room: u64, to: u64, need: u64) -> Ans {
    if need != 0 {
        m.cpu.poke(need, &(b.len() as u32).to_le_bytes());
    }
    if (room as u32 as usize) < b.len() {
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    m.cpu.poke(to, b);
    Ok(0)
}

fn property(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let n = w.need_node(a[0])?;
    let key = format!(r"{ENUM}\{}", n.path);
    let b = match a[1] as u32 & 0xfff {
        0 | 9 => w.value_text(&key, "DeviceDesc"),
        1 => w.value_text(&key, "HardwareID"),
        5 => wide0("System"),
        6 => w.value_text(&key, "ClassGUID"),
        7 => w.value_text(&key, "Driver"),
        8 => w.value_text(&key, "Mfg"),
        0xb => wide0(&w.device_path_at(n.pdo)),
        0xc => {
            Bytes::new().u32(0x1530_ea73).u16(0x086b).u16(0x11d1).raw(&[0xa0, 0x9f, 0, 0xc0, 0x4f, 0xc3, 0x40, 0xb1]).0
        }
        0xf => wide0("ROOT"),
        0x12 => vec![0; 4],
        0x13 => 1u32.to_le_bytes().to_vec(),
        _ => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
    };
    deliver(m, &b, a[2], a[3], a[4])
}

fn key_at(m: &Machine, at: u64) -> Key {
    (guid_at(m, at), peek_n(m, at + 16, 4) as u32)
}

fn read_property(m: &mut Machine, p: &Props, a: &[u64]) -> Ans {
    let Some((kind, b)) = p.get(&key_at(m, a[0])).cloned() else { return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)) };
    if a[6] != 0 {
        m.cpu.poke(a[6], &kind.to_le_bytes());
    }
    deliver(m, &b, a[3], a[4], a[5])
}

fn write_property(m: &Machine, p: &mut Props, a: &[u64]) -> Ans {
    const MOST: usize = 1 << 22;
    let k = key_at(m, a[0]);
    if a[3] as u32 == 0 || a[5] == 0 {
        p.remove(&k);
        return Ok(0);
    }
    let b = bytes_at(m, a[5], a[4] as u32 as u64);
    if p.len() >= 4096 || p.iter().filter(|x| *x.0 != k).map(|x| x.1 .1.len()).sum::<usize>() + b.len() > MOST {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    p.insert(k, (a[3] as u32, b.into()));
    Ok(0)
}

pub const ROWS: Rows = &[
    ("IopPnPDispatch", pnp_request),
    ("IopPowerDispatch", power_request),
    ("IopSystemControlDispatch", |w, m, a| {
        let s = peek_n(m, a[1] + io::irp::STATUS, 4) as u32;
        finish(w, m, a[1], s, None)
    }),
    ("PoRequestPowerIrp", power_irp),
    ("PopRequestCompletion", power_over),
    ("IoRegisterDeviceInterface", register_interface),
    ("IoSetDeviceInterfaceState", interface_state),
    ("IoGetDeviceInterfaces", interfaces),
    ("IoOpenDeviceRegistryKey", device_key),
    ("IoOpenDeviceInterfaceRegistryKey", |w, m, a| {
        let link = text(m, a[0])?;
        let class = guid_text(&w.interface(&link)?.class);
        let k = w.reg.make(&format!(
            r"\Registry\Machine\System\CurrentControlSet\Control\DeviceClasses\{class}\{}\#\Device Parameters",
            link.replace(r"\??\", "##?#").split('\\').next().unwrap_or("")
        ));
        w.hand_out(m, k, a[1] as u32, a[2])
    }),
    ("IoGetDeviceProperty", property),
    ("IoGetDevicePropertyData", |w, m, a| {
        let p = w.need_node(a[0])?.props;
        read_property(m, &p, &a[1..])
    }),
    ("IoSetDevicePropertyData", |w, m, a| {
        w.need_node(a[0])?;
        m.sys.world.files.may_write((a[5] as u32).min(1 << 20) as u64 + 64)?;
        match w.k().pnp.nodes.iter_mut().find(|n| n.pdo == a[0]) {
            Some(n) => write_property(m, &mut n.props, &a[1..]),
            None => Ok(0),
        }
    }),
    ("IoGetDeviceInterfacePropertyData", |w, m, a| {
        let link = text(m, a[0])?;
        let p = w.interface(&link)?.props.clone();
        read_property(m, &p, &a[1..])
    }),
    ("IoSetDeviceInterfacePropertyData", |w, m, a| {
        let link = text(m, a[0])?;
        m.sys.world.files.may_write((a[5] as u32).min(1 << 20) as u64 + 64)?;
        write_property(m, &mut w.interface(&link)?.props, &a[1..])
    }),
    ("IoReportRootDevice", |w, m, a| {
        let Some(Thing::Driver(d)) = w.kobj(a[0]).cloned() else {
            return unknown("a device for an object that is not a driver");
        };
        let name = w.ke().drivers[d as usize].name.clone();
        w.plug(m, &name);
        Ok(0)
    }),
    ("IoReportDetectedDevice", |w, m, a| {
        let Some(Thing::Driver(d)) = w.kobj(a[0]).cloned() else {
            return unknown("a device for an object that is not a driver");
        };
        let name = w.ke().drivers[d as usize].name.clone();
        let pdo = w.new_node(m, &name)?;
        if let Some(n) = w.k().pnp.nodes.last_mut() {
            n.started = true
        }
        m.cpu.poke(a[7], &pdo.to_le_bytes());
        Ok(0)
    }),
    ("PipOpenServiceEnumKeys", |w, m, a| {
        let name = text(m, a[0])?;
        let Some(k) = w.reg.find(&format!(r"{SERVICES}\{name}")) else {
            return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
        };
        if a[3] != 0 {
            let e = format!(r"{SERVICES}\{name}\Enum");
            let e = if a[4] as u8 != 0 { Some(w.reg.make(&e)) } else { w.reg.find(&e) };
            let e = e.ok_or(Out::St(st::OBJECT_NAME_NOT_FOUND))?;
            w.hand_out(m, e, a[1] as u32, a[3])?;
        }
        if a[2] != 0 {
            w.hand_out(m, k, a[1] as u32, a[2])
        } else {
            Ok(0)
        }
    }),
    ("IoGetDmaAdapter", |_, _, _| unknown("this device has no hardware behind it that could perform DMA")),
    ("IoConnectInterrupt", |_, _, _| unknown("this device has no hardware behind it that could raise interrupts")),
    ("IoConnectInterruptEx", |_, _, _| unknown("this device has no hardware behind it that could raise interrupts")),
];
