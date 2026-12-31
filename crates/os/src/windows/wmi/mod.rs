//! Windows Management Instrumentation, [MS-WMI], as `fastprox.dll` in the program talks to it. Class
//! definitions are in [`cim`], the wire format of objects in [`object`], queries in [`wql`].

pub mod cim;
mod events;
pub mod facts;
mod later;
pub mod methods;
pub mod object;
mod store;
mod wql;

use super::dcom::{self, reply};
use super::rpc::{In, Ndr, No, Service};
use super::*;
use cim::Class;
use object::Object;

const PORT: &str = dcom::PORT;
const fn service(
    id: &'static str,
    name: &'static str,
    call: fn(&mut Windows, &mut Machine, u32, &mut In) -> Result<Ndr, No>,
) -> Service {
    Service { id, name, port: PORT, call }
}

const LOGIN: &str = "f309ad18-d86a-11d0-a075-00c04fb68820";
const CALLER: &str = "d4781cd6-e5d3-44df-ad94-930efe48a887";
const CALLER_TOO: &str = "9f6c78ef-fce5-42fa-abea-3e7df91921dc";
const SPACE: &str = "9556dc99-828c-11cf-a37e-00aa003240c7";
const LIST: &str = "027947e1-d731-11ce-a357-000000000001";
const FETCH: &str = "1c1c45ee-4395-11d2-b60b-00104b703efd";
const PACKED: &str = "423ec01e-2e35-11d2-b604-00104b703efd";
const RESULT: &str = "44aca675-e8fc-11d0-a07c-00c04fb68820";
const SINK: &str = "7c857801-7381-11cf-884d-00aa004b2e24";
const APARTMENT: &str = "1cfaba8c-1523-11d1-ad79-00c04fd8fdff";
const APARTMENT_TOO: &str = "31739d04-3471-4cf4-9a7c-57a44ae71956";
pub const ALL: [Service; 10] = [
    service(LOGIN, "WMI logon", login),
    service(CALLER, "WMI caller", caller),
    service(CALLER_TOO, "WMI caller", caller),
    service(SPACE, "WMI namespace", space),
    service(LIST, "WMI object list", list),
    service(FETCH, "WMI object list", list_packed),
    service(PACKED, "packed WMI object list", next_packed),
    service(RESULT, "WMI call result", result),
    service(APARTMENT, "WMI callback process", later::apartment),
    service(APARTMENT_TOO, "WMI callback process", later::apartment),
];

/// `CLSID_WbemLevel1Login`, the object that every connection starts with.
const START: &str = "8bc3f05e-d86b-11d0-a075-00c04fb68820";
const BETWEEN: &str = "49bd2028-1523-11d1-ad79-00c04fd8fdff";

pub mod no {
    pub const FAILED: u32 = 0x8004_1001;
    pub const NOT_FOUND: u32 = 0x8004_1002;
    pub const ACCESS: u32 = 0x8004_1003;
    pub const KIND: u32 = 0x8004_1005;
    pub const PARAMETER: u32 = 0x8004_1008;
    pub const SUPPORT: u32 = 0x8004_100c;
    pub const NAMESPACE: u32 = 0x8004_100e;
    pub const CLASS: u32 = 0x8004_1010;
    pub const QUERY: u32 = 0x8004_1017;
    pub const LANGUAGE: u32 = 0x8004_1018;
    pub const CAPABLE: u32 = 0x8004_1024;
    pub const METHOD: u32 = 0x8004_102e;
    pub const PARAMETERS: u32 = 0x8004_102f;
    pub const PATH: u32 = 0x8004_103a;
}

/// `WBEM_S_FALSE` and `WBEM_S_TIMEDOUT`.
const END: u32 = 1;
const TOO_LATE: u32 = 0x4_0004;
/// `WBEM_FLAG_RETURN_IMMEDIATELY`.
const AT_ONCE: u32 = 0x10;

#[derive(Clone, Default, Keep)]
pub struct State {
    objects: Vec<(Arc<str>, Object)>,
    watches: BTreeMap<u32, Watched>,
    count: u32,
    bound: Vec<(Arc<str>, Arc<str>, events::Watch)>,
}

#[derive(Clone, Keep)]
struct Watched {
    watch: events::Watch,
    ready: Vec<Found>,
    sink: Option<super::backcall::Target>,
    space: Arc<str>,
}

#[derive(Clone, Debug, Keep)]
pub struct Next {
    list: [u8; 16],
    count: usize,
    packed: bool,
    until: u64,
}

#[derive(Clone, Keep)]
pub enum Thing {
    Login,
    Space(Arc<str>),
    List(List),
    Result(u32, Option<Found>),
    Apartment,
    Stub(super::backcall::Target),
}

#[derive(Clone, Debug, PartialEq, Keep)]
pub enum Found {
    Class(Arc<Class>),
    Object(Arc<Object>, bool),
}

#[derive(Clone, Keep)]
pub struct List {
    space: Arc<str>,
    items: Arc<Vec<Found>>,
    at: usize,
    end: u32,
    /// Classes that were already sent with an object; the next object of such a class goes without
    /// it.
    sent: Vec<u32>,
    watch: Option<u32>,
}

impl List {
    fn new(space: &str, items: Vec<Found>, end: u32, watch: Option<u32>) -> List {
        List { space: space.into(), items: Arc::new(items), at: 0, end, sent: vec![], watch }
    }
}

pub enum Why {
    Code(u32),
    No(No),
}

impl From<No> for Why {
    fn from(n: No) -> Why {
        Why::No(n)
    }
}

impl From<Out> for Why {
    fn from(o: Out) -> Why {
        Why::No(No::Out(o))
    }
}

fn heard<T>(r: Result<T, Why>) -> Result<Result<T, u32>, No> {
    match r {
        Ok(x) => Ok(Ok(x)),
        Err(Why::Code(c)) => Ok(Err(c)),
        Err(Why::No(n)) => Err(n),
    }
}

impl Thing {
    pub fn first(class: &str) -> Option<Thing> {
        match class {
            START => Some(Thing::Login),
            BETWEEN => Some(Thing::Apartment),
            _ => None,
        }
    }

    pub fn has(&self, interface: &str) -> bool {
        match self {
            Thing::Login => [LOGIN, CALLER, CALLER_TOO].contains(&interface),
            Thing::Space(_) => interface == SPACE,
            Thing::List(_) => [LIST, FETCH, PACKED].contains(&interface),
            Thing::Result(..) => interface == RESULT,
            Thing::Apartment => [APARTMENT, APARTMENT_TOO].contains(&interface),
            Thing::Stub(_) => interface == SINK,
        }
    }
}

fn mine(w: &mut Windows, a: &mut In) -> Result<Arc<Thing>, No> {
    match w.offered(a)? {
        dcom::Thing::Wmi(t) => Ok(t),
        _ => Err(No::Garbled),
    }
}

fn bstr(a: &mut In) -> Result<Option<String>, No> {
    if !a.ptr()? {
        return Ok(None);
    }
    let (n, len, _) = (a.u32()?, a.u32()?, a.u32()?);
    let b = a.raw(n.checked_mul(2).ok_or(No::Garbled)? as usize)?;
    Ok((len != u32::MAX).then(|| from_wide(&b)))
}

fn sent(a: &mut In) -> Result<Option<Vec<u8>>, No> {
    if !a.ptr()? {
        return Ok(None);
    }
    let (n, _) = (a.u32()?, a.u32()?);
    a.raw(n as usize).map(Some)
}

fn sent_object(a: &mut In) -> Result<Option<Object>, No> {
    let Some(b) = sent(a)? else { return Ok(None) };
    if b.get(..8) != Some(b"MEOW\x04\0\0\0") || b.get(0x30..0x34) != Some(&[0x78, 0x56, 0x34, 0x12]) {
        return Err(No::Garbled);
    }
    object::object(&b[0x38..], 0).map(Some).ok_or(No::Garbled)
}

fn wanted(a: &mut In) -> Result<bool, No> {
    let there = a.ptr()?;
    if there {
        sent(a)?;
    }
    Ok(there)
}

fn home<'a>(m: &'a Machine, space: &'a str) -> object::Home<'a> {
    Some((&m.sys.world.host, space))
}

fn carried(o: Ndr, home: object::Home, f: &Found) -> Ndr {
    let b = match f {
        Found::Class(c) => object::class(c, home),
        Found::Object(x, own) => object::instance(x, home.filter(|_| *own)),
    };
    let head = Bytes::new().raw(b"MEOW").u32(4).raw(&rpc::uuid("dc12a681-737f-11cf-884d-00aa004b2e24"));
    let head = head.raw(&rpc::uuid("4590f812-1d3a-11d0-891f-00aa004b2e24")).u32(0).u32(b.len() as u32 + 8);
    dcom::object(o, &head.u32(0x1234_5678).u32(b.len() as u32).raw(&b).0)
}

fn come_back(
    w: &mut Windows,
    m: &Machine,
    space: &str,
    flags: u32,
    wants: [bool; 2],
    found: Result<Option<Found>, u32>,
) -> Result<Ndr, No> {
    let [object, call] = wants;
    let (code, found) = match found {
        Ok(f) => (0, f),
        Err(c) => (c, None),
    };
    if flags & AT_ONCE == 0 || !call {
        return Ok(now(m, space, wants, found.as_ref(), code));
    }
    let r = w.offer(m, Thing::Result(code, found), RESULT)?;
    let o = if object { reply().ptr(true).ptr(false) } else { reply().ptr(false) };
    Ok(dcom::object(o.ptr(true), &r).u32(0))
}

fn now(m: &Machine, space: &str, [object, call]: [bool; 2], found: Option<&Found>, code: u32) -> Ndr {
    let mut o = reply().ptr(object);
    if object {
        o = match found {
            Some(f) => carried(o, home(m, space), f),
            None => o.ptr(false),
        }
    }
    let o = o.ptr(call);
    if call { o.ptr(false) } else { o }.u32(code)
}

fn caller(w: &mut Windows, _: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    mine(w, a)?;
    match op {
        3 => Ok(reply().u32s(&[0, 0])),
        _ => Err(No::Unknown("".into())),
    }
}

fn login(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    mine(w, a)?;
    match op {
        3 => Ok(reply().u32(1).raw(&[0; 0x20]).u32(0)),
        6 => {
            let name = if a.ptr()? { a.text()? } else { String::new() };
            m.event(What::Process { text: format!("opens the WMI namespace {name}").into() });
            let Some(s) = cim::space(&name) else {
                w.lacks(m, "namespace of WMI", &name);
                return Ok(reply().ptr(false).u32(no::NAMESPACE));
            };
            let b = w.offer(m, Thing::Space(s.into()), SPACE)?;
            Ok(dcom::object(reply(), &b).u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}

fn space(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let Thing::Space(here) = &*mine(w, a)? else { return Err(No::Garbled) };
    let here = &**here;
    match op {
        3 => {
            let name = bstr(a)?.unwrap_or_default();
            let _flags = a.u32()?;
            sent(a)?;
            let wants = [wanted(a)?, wanted(a)?];
            let Some(s) = cim::space(&format!(r"{here}\{name}")) else {
                w.lacks(m, "namespace of WMI", &format!(r"{here}\{name}"));
                return Ok(reply().ptr(wants[0]).ptr(false).ptr(false).u32(no::NAMESPACE));
            };
            let b = w.offer(m, Thing::Space(s.into()), SPACE)?;
            let o = if wants[0] { dcom::object(reply().ptr(true), &b) } else { reply().ptr(false) };
            Ok(o.ptr(false).u32(0))
        }
        6 => {
            let path = bstr(a)?.unwrap_or_default();
            let flags = a.u32()?;
            sent(a)?;
            let wants = [wanted(a)?, wanted(a)?];
            m.event(What::Process { text: format!("queries WMI for {path}").into() });
            let found = heard(wql::at(w, m, here, &path))?;
            come_back(w, m, here, flags, wants, found.map(Some))
        }
        12 => {
            let of = bstr(a)?.unwrap_or_default();
            let flags = a.u32()?;
            sent(a)?;
            m.event(What::Process { text: format!("queries WMI for the classes of {here}").into() });
            let depth = if flags & 1 != 0 { 1 } else { 0 };
            let items = heard(wql::classes(here, &of, depth))?;
            lists(w, m, here, flags, items)
        }
        18 => {
            let of = bstr(a)?.unwrap_or_default();
            let flags = a.u32()?;
            sent(a)?;
            m.event(What::Process { text: format!("queries WMI for all of {of}").into() });
            let items = heard(wql::all(w, m, here, &of, flags & 1 == 0))?;
            lists(w, m, here, flags, items)
        }
        20 => {
            let (language, query) = (bstr(a)?.unwrap_or_default(), bstr(a)?.unwrap_or_default());
            let flags = a.u32()?;
            sent(a)?;
            m.event(What::Process { text: format!("queries WMI: {query}").into() });
            let items = if language.eq_ignore_ascii_case("WQL") {
                heard(wql::ask(w, m, here, &query))?
            } else {
                Err(no::LANGUAGE)
            };
            lists(w, m, here, flags, items)
        }
        14 => {
            let given = sent_object(a)?.ok_or(No::Garbled)?;
            let flags = a.u32()?;
            sent(a)?;
            let call = wanted(a)?;
            let r = heard(store::put(w, m, here, &given, flags))?;
            written(w, m, call, r.map(Some))
        }
        16 => {
            let path = bstr(a)?.unwrap_or_default();
            a.u32()?;
            sent(a)?;
            let call = wanted(a)?;
            let r = heard(store::delete(w, m, here, &path))?;
            written(w, m, call, r.map(|_| None))
        }
        22 => {
            let (_language, query) = (bstr(a)?, bstr(a)?.unwrap_or_default());
            a.u32()?;
            sent(a)?;
            m.event(What::Process { text: format!("subscribes to WMI events: {query}").into() });
            let watch = match heard(events::begin(w, m, here, &query))? {
                Ok(x) => x,
                Err(c) => return Ok(reply().ptr(false).u32(c)),
            };
            let s = Arc::make_mut(&mut w.wmi);
            s.count += 1;
            s.watches.insert(s.count, Watched { watch, ready: vec![], sink: None, space: here.into() });
            let l = List::new(here, vec![], TOO_LATE, Some(s.count));
            let b = w.offer(m, Thing::List(l), LIST)?;
            Ok(dcom::object(reply(), &b).u32(0))
        }
        24 => {
            let (path, method) = (bstr(a)?.unwrap_or_default(), bstr(a)?.unwrap_or_default());
            let flags = a.u32()?;
            sent(a)?;
            let given = sent_object(a)?;
            let wants = [wanted(a)?, wanted(a)?];
            let waits = (flags & AT_ONCE == 0).then(|| methods::Wait { space: here.into(), wants });
            match heard(methods::run(w, m, here, &path, &method, given, waits))? {
                Ok(methods::Done::Later(by)) => Err(No::Later(by)),
                Ok(methods::Done::Now(o)) => {
                    come_back(w, m, here, flags, wants, Ok(o.map(|o| Found::Object(Arc::new(o), true))))
                }
                Err(c) => come_back(w, m, here, flags, wants, Err(c)),
            }
        }
        _ => later::begin(w, m, here, op, a),
    }
}

fn written(w: &mut Windows, m: &Machine, call: bool, r: Result<Option<Object>, u32>) -> Result<Ndr, No> {
    let (code, found) = match r {
        Ok(o) => (0, o.map(|o| Found::Object(Arc::new(o), true))),
        Err(c) => (c, None),
    };
    if !call {
        return Ok(reply().ptr(false).u32(code));
    }
    let b = w.offer(m, Thing::Result(code, found), RESULT)?;
    Ok(dcom::object(reply().ptr(true), &b).u32(0))
}

fn lists(w: &mut Windows, m: &mut Machine, space: &str, flags: u32, items: Result<Vec<Found>, u32>) -> Result<Ndr, No> {
    let (items, end) = match items {
        Ok(items) => (items, END),
        Err(c) if flags & AT_ONCE == 0 => return Ok(reply().ptr(false).u32(c)),
        Err(c) => (vec![], c),
    };
    let b = w.offer(m, Thing::List(List::new(space, items, end, None)), LIST)?;
    Ok(dcom::object(reply(), &b).u32(0))
}

fn list(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let Thing::List(l) = &*mine(w, a)? else { return Err(No::Garbled) };
    let mut l = l.clone();
    match op {
        3 => {
            l.at = 0;
            w.now_is(&a.object, Thing::List(l));
            Ok(reply().u32(0))
        }
        4 => {
            let (wait, n) = (a.u32()?, a.u32()?);
            next(w, m, a.object, n, wait, false)
        }
        6 => {
            let b = w.offer(m, Thing::List(l), LIST)?;
            Ok(dcom::object(reply(), &b).u32(0))
        }
        7 => {
            let (_wait, n) = (a.u32()?, a.u32()? as usize);
            let left = l.items.len() - l.at;
            l.at += n.min(left);
            let code = if n <= left { 0 } else { l.end };
            w.now_is(&a.object, Thing::List(l));
            Ok(reply().u32(code))
        }
        _ => Err(No::Unknown("".into())),
    }
}

fn list_packed(w: &mut Windows, _: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    mine(w, a)?;
    match op {
        3 => {
            let b = w.offer_again(a, PACKED)?;
            Ok(dcom::object(reply(), &b).u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}

const ROOM: usize = 0x10_0000;
fn piece(head: u32, body: &[u8]) -> Vec<u8> {
    Bytes::new().u32(head).u32(body.len() as u32).raw(body).0
}

fn next_packed(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    mine(w, a)?;
    if op != 3 {
        return Err(No::Unknown("".into()));
    }
    a.raw(16)?;
    let (wait, n) = (a.u32()?, a.u32()?);
    next(w, m, a.object, n, wait, true)
}

fn next(w: &mut Windows, m: &mut Machine, place: [u8; 16], n: u32, wait: u32, packed: bool) -> Result<Ndr, No> {
    w.look_for_events(m);
    let until = if wait == u32::MAX { u64::MAX } else { m.now() + wait as u64 * 1_000_000 };
    let x = Next { list: place, count: n as usize, packed, until };
    if let Some(words) = come(w, m, &x)? {
        return Ok(words);
    }
    let id = w.rpc.add(rpc::Held::Events(x));
    if until != u64::MAX {
        w.rpc.later(id, until, vec![])
    }
    Err(No::Later(id))
}

pub fn come(w: &mut Windows, m: &Machine, x: &Next) -> Result<Option<Ndr>, No> {
    let Some(dcom::Thing::Wmi(l)) = w.dcom.thing(&x.list) else { return Err(No::Garbled) };
    let Thing::List(l) = &**l else { return Err(No::Garbled) };
    let mut l = l.clone();
    if let Some(Watched { ready, .. }) = l.watch.and_then(|n| Arc::make_mut(&mut w.wmi).watches.get_mut(&n)) {
        Arc::make_mut(&mut l.items).append(ready);
        if l.items.len() - l.at < x.count && m.now() < x.until {
            w.now_is(&x.list, Thing::List(l));
            return Ok(None);
        }
    }
    let words = if x.packed { packed_words(m, &mut l, &x.list, x.count) } else { words(m, &mut l, x.count) };
    w.now_is(&x.list, Thing::List(l));
    Ok(Some(words))
}

fn words(m: &Machine, l: &mut List, n: usize) -> Ndr {
    let some: Vec<Found> = l.items.iter().skip(l.at).take(n).cloned().collect();
    l.at += some.len();
    let (count, code) = (some.len() as u32, if some.len() == n { 0 } else { l.end });
    let mut o = reply().u32s(&[(n as u32).min(0x1_0000), 0, count]);
    o = some.iter().fold(o, |o, _| o.ptr(true));
    for f in &some {
        let b = carried(Ndr::new(), home(m, &l.space), f).b;
        o = o.raw(&b[4..]).align(4)
    }
    o.u32(count).u32(code)
}

fn packed_words(m: &Machine, l: &mut List, place: &[u8; 16], n: usize) -> Ndr {
    let (mut b, mut count) = (vec![], 0);
    while count < n && b.len() < ROOM {
        let Some(f) = l.items.get(l.at) else { break };
        let (kind, part) = match f {
            Found::Class(c) => (1, piece(8, &object::class(c, home(m, &l.space)))),
            Found::Object(o, own) => {
                let at = if *own { home(m, &l.space) } else { None };
                let same =
                    |i: &&u32| matches!(&l.items[**i as usize], Found::Object(x, _) if Arc::ptr_eq(&x.class, &o.class));
                let known = l.sent.iter().find(same).copied();
                if known.is_none() {
                    l.sent.push(l.at as u32)
                }
                let class = known.unwrap_or(l.at as u32) as u64;
                let body = if known.is_some() { object::values(o, at) } else { object::instance(o, at) };
                let head =
                    Bytes::new().u32(0x18).u32(body.len() as u32).u64(place[8] as u64 | class << 8).raw(&place[8..]);
                (if known.is_some() { 3 } else { 2 }, head.raw(&body).0)
            }
        };
        b.extend(Bytes::new().u32(9).u32(part.len() as u32).u8(kind).raw(&part).0);
        l.at += 1;
        count += 1;
    }
    let code = if count == n { 0 } else { l.end };
    if count == 0 {
        return reply().u32s(&[0, 0]).ptr(false).u32(code);
    }
    let code = if l.at == l.items.len() { code } else { 0 };
    let b = Bytes::new().u32(0xc).u32(b.len() as u32).u32(count as u32).raw(&b).0;
    let b = piece(8, &b);
    let b = Bytes::new().u32(0).raw(b"WBEMDATA").u32(0x1a).u32(b.len() as u32).u32(0).u8(1).u8(1).raw(&b).0;
    reply().u32s(&[count as u32, b.len() as u32]).ptr(true).sized(&b).u32(code)
}

impl Windows {
    pub fn next_look(&self) -> Option<u64> {
        let bound = self.wmi.bound.iter().map(|x| x.2.due());
        self.wmi.watches.values().map(|x| x.watch.due()).chain(bound).min().filter(|t| *t != u64::MAX)
    }

    pub fn look_for_events(&mut self, m: &mut Machine) {
        let now = m.now();
        if self.next_look().is_none_or(|t| t > now) {
            return;
        }
        self.act_on_events(m);
        let due: Vec<u32> = self.wmi.watches.iter().filter(|(_, x)| x.watch.due() <= now).map(|x| *x.0).collect();
        for n in due {
            let Some(mut x) = Arc::make_mut(&mut self.wmi).watches.remove(&n) else { continue };
            if x.sink.is_none()
                && !self
                    .dcom
                    .any(|t| matches!(t, dcom::Thing::Wmi(t) if matches!(&**t, Thing::List(l) if l.watch == Some(n))))
            {
                continue;
            }
            match (x.watch.look(self, m), x.sink.clone()) {
                (Ok(new), Some(to)) => self.indicate(m, &to, &x.space, &new),
                (Ok(new), None) => x.ready.extend(new),
                (Err(_), _) => m.note("WMI could not poll for events once", Sure::Partial),
            }
            Arc::make_mut(&mut self.wmi).watches.insert(n, x);
        }
    }
}

fn result(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let Thing::Result(code, found) = &*mine(w, a)? else { return Err(No::Garbled) };
    match op {
        3 => Ok(match found {
            Some(f) => carried(reply(), home(m, ""), f).u32(*code),
            None => reply().ptr(false).u32(if *code == 0 { no::NOT_FOUND } else { *code }),
        }),
        4 => Ok(match found {
            Some(Found::Object(o, _)) => {
                let t = o.path();
                let n = to_wide(&t).len() as u32 / 2;
                reply().raw(b"User").u32s(&[n, n * 2, n]).raw(&to_wide(&t)).u32(0)
            }
            _ => reply().raw(b"User").u32s(&[0, u32::MAX, 0]).u32(no::NOT_FOUND),
        }),
        6 => Ok(reply().u32(*code).u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}
