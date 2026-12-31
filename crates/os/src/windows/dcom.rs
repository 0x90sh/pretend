//! Objects in system services: how a program gets the first one, queries other interfaces and
//! releases it ([MS-DCOM]). The objects themselves are in [`wmi`] and [`networks`].

use super::rpc::{In, Ndr, No, Service};
use super::*;

pub const PORT: &str = "OLE5C1F93B07E2A4D68B94F0A6D13E7";
pub const REFERENCES: Service =
    Service { id: "00000134-0000-0000-c000-000000000046", name: "COM object references", port: PORT, call: references };

pub fn own_pid(w: &Windows) -> u32 {
    services::shared_pid(&w.around, "Winmgmt", r"C:\Windows\system32\svchost.exe -k netsvcs -p")
}

const REFS: u32 = 5;
const NO_INTERFACE: u32 = 0x8000_4002;
const MOST: usize = 0x1_0000;
type Id = [u8; 16];

#[derive(Clone, Keep)]
pub enum Thing {
    Wmi(Arc<wmi::Thing>),
    Net(networks::Thing),
}

impl From<wmi::Thing> for Thing {
    fn from(t: wmi::Thing) -> Thing {
        Thing::Wmi(Arc::new(t))
    }
}

impl From<networks::Thing> for Thing {
    fn from(t: networks::Thing) -> Thing {
        Thing::Net(t)
    }
}

impl Thing {
    fn first(class: &str) -> Option<Thing> {
        wmi::Thing::first(class).map(Thing::from).or_else(|| networks::Thing::first(class).map(Thing::from))
    }

    fn has(&self, interface: &str) -> bool {
        interface == "00000000-0000-0000-c000-000000000046"
            || match self {
                Thing::Wmi(t) => t.has(interface),
                Thing::Net(t) => t.has(interface),
            }
    }
}

#[derive(Clone, Keep)]
struct Offer {
    pid: u32,
    object: u64,
    refs: u32,
    what: Thing,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    count: u64,
    offers: BTreeMap<Id, Offer>,
}

impl State {
    pub fn thing(&self, place: &Id) -> Option<&Thing> {
        self.offers.get(place).map(|o| &o.what)
    }

    pub fn any(&self, which: impl Fn(&Thing) -> bool) -> bool {
        self.offers.values().any(|o| which(&o.what))
    }
}

fn id(s: &str) -> Id {
    rpc::uuid(s)
}

pub const EXPORTER: u64 = 0x5b1e_03c7_a94d_2f86;

impl Windows {
    fn dcom(&mut self) -> &mut State {
        Arc::make_mut(&mut self.dcom)
    }

    pub fn offer(&mut self, m: &Machine, what: impl Into<Thing>, interface: &str) -> Result<Vec<u8>, No> {
        let s = self.dcom();
        s.count += 1;
        let object = scattered(s.count);
        self.more(m.pid(), object, what.into(), &id(interface))
    }

    pub fn offer_again(&mut self, a: &In, interface: &str) -> Result<Vec<u8>, No> {
        let of = self.dcom.offers.get(&a.object).cloned().ok_or(No::Garbled)?;
        self.more(of.pid, of.object, of.what, &id(interface))
    }

    fn more(&mut self, pid: u32, object: u64, what: Thing, interface: &Id) -> Result<Vec<u8>, No> {
        let own = own_pid(self);
        let s = self.dcom();
        if s.offers.len() >= MOST {
            return Err(No::Unknown("more than 65536 objects of other processes are not supported".into()));
        }
        s.count += 1;
        let place = Bytes::new().u32((s.count as u32) << 10 | 0x02).u32(own).u64(scattered(s.count) ^ EXPORTER);
        let place: Id = place.0.try_into().unwrap();
        s.offers.insert(place, Offer { pid, object, refs: REFS, what });
        let b = Bytes::new().raw(b"MEOW").u32(1).raw(interface);
        Ok(b.raw(&reference(object, &place)).u32(0).0)
    }

    pub fn offered(&self, a: &mut In) -> Result<Thing, No> {
        a.raw(0x80)?;
        self.dcom.offers.get(&a.object).map(|o| o.what.clone()).ok_or(No::Garbled)
    }

    pub fn now_is(&mut self, place: &Id, what: impl Into<Thing>) {
        let what = what.into();
        let Some(object) = self.dcom.offers.get(place).map(|o| o.object) else { return };
        self.dcom().offers.values_mut().filter(|o| o.object == object).for_each(|o| o.what = what.clone())
    }

    pub fn dcom_ends(&mut self, pid: u32) {
        if self.dcom.offers.values().any(|o| o.pid == pid) {
            self.dcom().offers.retain(|_, o| o.pid != pid)
        }
    }
}

fn scattered(n: u64) -> u64 {
    let x = (n ^ 0x51c6_4e3b).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (x ^ x >> 31).wrapping_mul(0xbf58_476d_1ce4_e5b9) | 1
}

fn reference(object: u64, place: &Id) -> Vec<u8> {
    Bytes::new().u32(0).u32(REFS).u64(EXPORTER).u64(object).raw(place).0
}

pub fn reply() -> Ndr {
    Ndr::new().u32(1).raw(&[0; 0x1c])
}

pub fn object(o: Ndr, b: &[u8]) -> Ndr {
    let n = b.len() as u32;
    o.ptr(true).u32s(&[n, n]).raw(b).align(4)
}

fn references(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    a.raw(0x80)?;
    let id = |a: &mut In| -> Result<Id, No> { Ok(a.raw(16)?.try_into().unwrap()) };
    match op {
        3 => {
            let place = id(a)?;
            let _refs = a.u32()?;
            let n = a.u16()? as u32;
            a.skip_to(4)?;
            if a.u32()? != n || n > 256 {
                return Err(No::Garbled);
            }
            let Some(of) = w.dcom.offers.get(&place).cloned() else { return Err(No::Garbled) };
            let mut o = reply().ptr(true).u32(n);
            let mut found = 0;
            for _ in 0..n {
                let wanted = id(a)?;
                o = o.align(8);
                if of.what.has(&rpc::uuid_text(&wanted)) {
                    let b = w.more(of.pid, of.object, of.what.clone(), &wanted)?;
                    o = o.u32(0).u32(0).raw(&b[0x18..0x40]);
                    found += 1
                } else {
                    networks::refused(w, m, &wanted);
                    o = o.u32(NO_INTERFACE).u32(0).raw(&[0; 40])
                }
            }
            Ok(o.u32(if found == n {
                0
            } else if found > 0 {
                1
            } else {
                NO_INTERFACE
            }))
        }
        4 | 5 => {
            let n = a.u16()? as u32;
            a.skip_to(4)?;
            if a.u32()? != n {
                return Err(No::Garbled);
            }
            for _ in 0..n {
                let place = id(a)?;
                let refs = a.u32()?.wrapping_add(a.u32()?);
                let s = w.dcom();
                let Some(o) = s.offers.get_mut(&place) else { continue };
                o.refs = if op == 4 { o.refs.saturating_add(refs) } else { o.refs.saturating_sub(refs) };
                if o.refs == 0 {
                    let gone = s.offers.remove(&place).unwrap();
                    let last = !s.offers.values().any(|o| o.object == gone.object);
                    if let (Thing::Wmi(t), true) = (&gone.what, last) {
                        if let wmi::Thing::Stub(x) = &**t {
                            w.release_object(m, x)
                        }
                    }
                }
            }
            if op == 4 {
                return Ok((0..n).fold(reply().u32(n), |o, _| o.u32(0)).u32(0));
            }
            Ok(reply().u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}

pub fn start(w: &mut Windows, m: &mut Machine, class: &Id, wanted: &[Id]) -> Result<Option<Ndr>, No> {
    let Some(what) = Thing::first(&rpc::uuid_text(class)) else { return Ok(None) };
    let has = |i: &Id| what.has(&rpc::uuid_text(i));
    let mut found = vec![];
    if wanted.iter().any(has) {
        let s = w.dcom();
        s.count += 1;
        let object = scattered(s.count);
        for i in wanted {
            found.push(if has(i) { Some(w.more(m.pid(), object, what.clone(), i)?) } else { None })
        }
    } else {
        return Ok(Some(reply().ptr(false).u32(NO_INTERFACE)));
    }
    let n = wanted.len() as u32;
    let o = Ndr::new().u32(n).ptr(true).ptr(true).ptr(true).u32(n);
    let o = wanted.iter().fold(o, |o, i| o.raw(i)).u32(n);
    let o = found.iter().fold(o, |o, f| o.u32(if f.is_some() { 0 } else { NO_INTERFACE })).u32(n);
    let o = found.iter().fold(o, |o, f| o.ptr(f.is_some()));
    let o = found.iter().flatten().fold(o, |o, b| o.u32(b.len() as u32).u32(b.len() as u32).raw(b).align(4));
    Ok(Some(result(sealed(o), exporter(own_pid(w), com::this_computer(m)), 0)))
}

pub fn result(out: Vec<u8>, info: Ndr, error: u32) -> Ndr {
    let info = sealed(info);
    let ids = [id("00000339-0000-0000-c000-000000000046"), id("000001b6-0000-0000-c000-000000000046")];
    let list = Ndr::new().u32s(&[0, 0, 0, 0, 2]).raw(&[0; 16]).ptr(true).ptr(true).ptr(false);
    let list = list.u32(2).raw(&ids.concat()).u32(2).u32s(&[out.len() as u32, info.len() as u32]);
    let mut list = sealed(list);
    let (head, whole) = (list.len() as u32, (list.len() + out.len() + info.len()) as u32);
    list[0x10..0x14].copy_from_slice(&whole.to_le_bytes());
    list[0x14..0x18].copy_from_slice(&head.to_le_bytes());
    let parts = Bytes::new().u32(whole).u32(0).raw(&list).raw(&out).raw(&info).0;
    let b = Bytes::new().raw(b"MEOW").u32(4).raw(&id("000001a3-0000-0000-c000-000000000046"));
    let b = b.raw(&ids[0]).u32(0).u32(parts.len() as u32 + 8).raw(&parts).0;
    object(reply(), &b).u32(error)
}

fn sealed(o: Ndr) -> Vec<u8> {
    let b = o.align(8).b;
    Bytes::new().u32(0x0008_1001).u32(0xcccc_cccc).u32(b.len() as u32).u32(0).raw(&b).0
}

fn exporter(own: u32, computer: u64) -> Ndr {
    let keeper: Id = Bytes::new().u32(0x1800).u32(own).u64(scattered(0) ^ EXPORTER).0.try_into().unwrap();
    let o = Ndr::new().ptr(true).ptr(false).u64(EXPORTER).u32s(&[0, 0, 0]);
    let o = o.u32s(&[own, 4]).u16(5).u16(7).u32(3).raw(&[0; 16]).raw(&keeper);
    let o = o.u32(0x0100_0000).ptr(true).raw(&id("6b2d9f04-71c3-4e58-9ab0-2c8f15d7e3a6")).u32s(&[0, 0, 0, 0]);
    let o = o.raw(b"UserUserUser").u64(EXPORTER).raw(&keeper).u64(computer).u32(0);
    let first = [&to_wide(&format!("ncalrpc:[{PORT}]"))[..], &[0; 4]].concat();
    let second = [&[0xa, 0, 0xff, 0xff][..], &to_wide("NT AUTHORITY\\SYSTEM"), &[0; 4]].concat();
    let n = (first.len() + second.len()) as u32 / 2;
    let o = o.u32(n).u16(n as u16).u16(first.len() as u16 / 2).raw(&first).raw(&second).align(4);
    (0..3).fold(o, |o, _| o.raw(b"WdtP").u32(0)).u32s(&[0; 8])
}
