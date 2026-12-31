//! Windows Filtering Platform. Filters are kept by the functions of `fwpkclnt.sys` instead of a
//! service, and a callout that blocks fails the network call of the program.

use super::*;
use crate::windows::file::Body;
use std::net::SocketAddrV4;

type Guid = [u8; 16];

#[derive(Clone, Keep)]
struct Callout {
    id: u32,
    classify: u64,
    notify: u64,
    first: bool,
    layer: Option<u32>,
    by: u64,
}

#[derive(Clone, Keep)]
struct Condition {
    field: Arc<str>,
    how: u32,
    value: u64,
    more: u64,
    text: Option<Arc<str>>,
}

#[derive(Clone, Keep)]
struct Filter {
    id: u64,
    key: Guid,
    layer: u32,
    sub: Guid,
    weight: u64,
    action: u32,
    callout: Guid,
    at: u64,
    conditions: Arc<[Condition]>,
    takes: usize,
    by: u64,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    next: u64,
    callouts: BTreeMap<Guid, Callout>,
    filters: Vec<Filter>,
    subs: BTreeMap<Guid, (u16, u64)>,
    engines: BTreeMap<u64, (u64, bool)>,
    before: Option<(u64, Arc<State>)>,
    later: Vec<u64>,
    contexts: BTreeMap<(u64, u32, u32), u64>,
}

struct Tables {
    layers: BTreeMap<Guid, (u32, &'static str)>,
    conditions: BTreeMap<Guid, &'static str>,
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = Tables { layers: BTreeMap::new(), conditions: BTreeMap::new() };
        for l in include_str!("layers.txt").lines() {
            let w: Vec<&str> = l.split(' ').collect();
            match w[..] {
                ["L", g, id, name] => drop(t.layers.insert(guid(g), (id.parse().unwrap_or(0), name))),
                ["C", g, name] => drop(t.conditions.insert(guid(g), name)),
                _ => {}
            }
        }
        t
    })
}

fn guid(t: &str) -> Guid {
    let n = u128::from_str_radix(&t.replace('-', ""), 16).unwrap_or(0).to_be_bytes();
    // the first three fields of a GUID are little endian
    std::array::from_fn(|i| n[[3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15][i]])
}

fn guid_at(m: &Machine, at: u64) -> Guid {
    let mut g = [0; 16];
    m.cpu.peek(at, &mut g);
    g
}

fn blob_text(m: &Machine, at: u64) -> Arc<str> {
    let mut b = vec![0; peek_n(m, at, 4).min(2048) as usize];
    m.cpu.peek(peek_n(m, at + 8, 8), &mut b);
    from_wide(&b).split('\0').next().unwrap_or("").to_lowercase().into()
}

const MASK: u32 = 0x100;
const FULL: Out = Out::St(st::INSUFFICIENT_RESOURCES);
const MOST: usize = 10_000;
const MOST_BYTES: usize = 1 << 24;
const NOT_FOUND: Out = Out::St(0xc022_0008);
const NO_TRANSACTION: Out = Out::St(0xc022_000d);
const THERE_ALREADY: Out = Out::St(0xc022_0009);
const BLOCK: u32 = 0x1001;
const PERMIT: u32 = 0x1002;
const CONTINUE: u32 = 0x2006;
const TO_CALLOUT: u32 = 0x4000;
/// Layer numbers from fwpsk.h.
const CONNECT: u32 = 48;
const LISTEN: u32 = 40;
const STREAM: u32 = 20;
const DATAGRAM: u32 = 24;

fn register(w: &mut Windows, m: &mut Machine, a: &[u64], first: bool) -> Ans {
    let key = guid_at(m, a[1]);
    let q = |o: u64| peek_n(m, a[1] + o, 8);
    let (classify, notify) = (q(0x18), q(0x20));
    if classify == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let id = match w.ke().wfp.callouts.get(&key) {
        Some(c) if c.classify != 0 => return Err(THERE_ALREADY),
        Some(c) => c.id,
        None => w.number() as u32,
    };
    if w.ke().wfp.callouts.len() >= MOST {
        return Err(FULL);
    }
    let (layer, by) = w.ke().wfp.callouts.get(&key).map_or((None, 0), |c| (c.layer, c.by));
    w.k().wfp.callouts.insert(key, Callout { id, classify, notify, first, layer, by });
    if a[2] != 0 {
        m.cpu.poke(a[2], &id.to_le_bytes());
    }
    Ok(0)
}

fn add_callout(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let key = guid_at(m, a[1]);
    let Some(layer) = tables().layers.get(&guid_at(m, a[1] + 0x40)).map(|l| l.0) else { return Err(NOT_FOUND) };
    let id = match w.ke().wfp.callouts.get(&key) {
        Some(c) if c.layer.is_some() => return Err(THERE_ALREADY),
        Some(c) => c.id,
        None => w.number() as u32,
    };
    if w.ke().wfp.callouts.len() >= MOST {
        return Err(FULL);
    }
    let by = w.engine(a[0]);
    let c = w.k().wfp.callouts.entry(key).or_insert(Callout {
        id,
        classify: 0,
        notify: 0,
        first: false,
        layer: None,
        by: 0,
    });
    (c.layer, c.by) = (Some(layer), by);
    if a[3] != 0 {
        m.cpu.poke(a[3], &id.to_le_bytes());
    }
    Ok(0)
}

fn add_filter(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let f = a[1];
    let Some((layer, _)) = tables().layers.get(&guid_at(m, f + 0x40)).copied() else { return Err(NOT_FOUND) };
    let q = |o: u64, n: usize| peek_n(m, f + o, n);
    let (count, list) = (q(0x70, 4).min(1000), q(0x78, 8));
    let mut conditions = vec![];
    for i in 0..count {
        let c = list + i * 0x28;
        let g = guid_at(m, c);
        let Some(name) = tables().conditions.get(&g) else { return Err(NOT_FOUND) };
        let (how, kind, v) = (peek_n(m, c + 0x10, 4) as u32, peek_n(m, c + 0x18, 4), peek_n(m, c + 0x20, 8));
        let number = |at: u64| {
            if matches!(peek_n(m, at, 4), 4 | 8) {
                peek_n(m, peek_n(m, at + 8, 8), 8)
            } else {
                peek_n(m, at + 8, 8)
            }
        };
        let (value, more, text) = match kind {
            0..=8 => (number(c + 0x18), 0, None),
            12 => (0, 0, Some(blob_text(m, v))),
            0x100 => (peek_n(m, v, 4), peek_n(m, v + 4, 4), None),
            0x102 => (number(v), number(v + 16), None),
            k => return unknown(format!("unsupported value type {k:#x} for {name} in a network filter")),
        };
        conditions.push(Condition {
            field: (*name).into(),
            how: if kind == 0x100 { MASK } else { how },
            value,
            more,
            text,
        })
    }
    let takes =
        conditions.iter().map(|c| size_of::<Condition>() + c.text.as_ref().map_or(0, |t| t.len())).sum::<usize>();
    let l = &w.ke().wfp.filters;
    if l.len() >= MOST || l.iter().map(|f| f.takes).sum::<usize>() + takes > MOST_BYTES {
        return Err(FULL);
    }
    let (action, callout) = (q(0x80, 4) as u32, guid_at(m, f + 0x84));
    if action & TO_CALLOUT != 0 && !w.ke().wfp.callouts.contains_key(&callout) {
        return Err(NOT_FOUND);
    }
    let weight = match q(0x60, 4) {
        1 => (q(0x68, 1) & 15) << 60,
        4 => peek_n(m, q(0x68, 8), 8),
        _ => 1 << 59,
    };
    let sub = guid_at(m, f + 0x50);
    let mut key = guid_at(m, f);
    let id = 0x1_0000 + w.number();
    if key == [0; 16] {
        key[..8].copy_from_slice(&m.cpu.random().to_le_bytes());
        key[8..].copy_from_slice(&m.cpu.random().to_le_bytes())
    }
    let number = w.ke().wfp.callouts.get(&callout).map_or(0, |c| c.id);
    let own = w.pool(m, 0x60, tag(b"WfpF"), false, true).ok_or(FULL)?;
    let group = w.ke().wfp.subs.get(&sub).map_or(0, |s| s.0);
    let b = Bytes::new()
        .u64(id)
        .u32(4)
        .u32(0)
        .u64(own + 0x50)
        .u16(group)
        .u16(0)
        .u32(0)
        .u64(0)
        .u32(action)
        .u32(number)
        .u64(peek_n(m, f + 0x98, 8))
        .u64(0)
        .to(0x50)
        .u64(weight)
        .0;
    m.cpu.poke(own, &b);
    let by = w.engine(a[0]);
    w.k().wfp.filters.push(Filter {
        id,
        key,
        layer,
        sub,
        weight,
        action,
        callout,
        at: own,
        conditions: conditions.into(),
        takes,
        by,
    });
    if a[3] != 0 {
        m.cpu.poke(a[3], &id.to_le_bytes());
    }
    match w.notify_callout(m, 0, &callout, key, own, kernel_step!(told), &[0]) {
        Some(o) => Err(o),
        None => Ok(0),
    }
}

fn told(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    if a[0] != 0 {
        w.free_pool(m, a[0]);
    }
    w.free_pool(m, a[1]);
    Ok(0)
}

fn drop_filter(w: &mut Windows, m: &mut Machine, is: impl Fn(&Filter) -> bool) -> Ans {
    let Some(i) = w.ke().wfp.filters.iter().position(is) else { return Err(NOT_FOUND) };
    match take_filter(w, m, i, kernel_step!(told), &[]) {
        Some(o) => Err(o),
        None => Ok(0),
    }
}

fn take_filter(w: &mut Windows, m: &mut Machine, i: usize, then: Act, data: &[u64]) -> Option<Out> {
    let s = &mut w.k().wfp;
    let f = s.filters.remove(i);
    let mut piece = f.at;
    if s.before.as_ref().is_some_and(|b| b.1.filters.iter().any(|x| x.at == f.at)) {
        s.later.push(f.at);
        piece = 0
    }
    let out = w.notify_callout(m, 1, &f.callout, f.key, f.at, then, &[data, &[piece]].concat());
    if out.is_none() {
        w.free_pool(m, piece);
    }
    out
}

fn close_engine(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let h = a[0];
    if a.len() > 2 {
        told(w, m, &a[1..3])?;
    }
    let Some((me, dynamic)) = w.ke().wfp.engines.get(&h).copied() else { return Err(Out::St(st::INVALID_HANDLE)) };
    if w.ke().wfp.before.as_ref().is_some_and(|b| b.0 == me) {
        abort(w, m)
    }
    if dynamic {
        while let Some(i) = w.ke().wfp.filters.iter().rposition(|f| f.by == me) {
            if let Some(o) = take_filter(w, m, i, kernel_step!(close_engine), &[h]) {
                return Err(o);
            }
        }
        w.k().wfp.forget(&[me].into());
    }
    w.k().wfp.engines.remove(&h);
    w.free_pool(m, h);
    Ok(0)
}

fn abort(w: &mut Windows, m: &mut Machine) {
    let s = &mut w.k().wfp;
    let Some((_, old)) = s.before.take() else { return };
    let now = std::mem::replace(s, (*old).clone());
    // IDs are never reused, and engines, flow contexts and registered callouts are not part of a
    // transaction
    (s.next, s.contexts, s.engines) = (now.next, now.contexts, now.engines);
    (s.before, s.later) = (None, vec![]);
    for c in s.callouts.values_mut() {
        (c.classify, c.notify) = (0, 0)
    }
    for (key, c) in now.callouts.into_iter().filter(|c| c.1.classify != 0) {
        let old = s.callouts.get(&key).map_or((None, 0), |c| (c.layer, c.by));
        s.callouts.insert(key, Callout { layer: old.0, by: old.1, ..c });
    }
    let closed = old.engines.values().filter(|e| e.1 && !s.engines.values().any(|x| x.0 == e.0)).map(|e| e.0).collect();
    s.forget(&closed);
    let here: BTreeSet<u64> = s.filters.iter().map(|f| f.at).collect();
    let gone: BTreeSet<u64> =
        now.filters.iter().chain(&old.filters).map(|f| f.at).filter(|at| !here.contains(at)).collect();
    for at in gone {
        w.free_pool(m, at);
    }
}

fn in_transaction(w: &mut Windows, h: u64) -> Result<(), Out> {
    let me = w.engine(h);
    if w.ke().wfp.before.as_ref().is_some_and(|b| b.0 == me) {
        Ok(())
    } else {
        Err(NO_TRANSACTION)
    }
}

impl State {
    fn forget(&mut self, by: &BTreeSet<u64>) {
        self.filters.retain(|f| !by.contains(&f.by));
        self.subs.retain(|_, x| !by.contains(&x.1));
        for c in self.callouts.values_mut().filter(|c| by.contains(&c.by)) {
            c.layer = None
        }
        self.callouts.retain(|_, c| c.classify != 0 || c.layer.is_some());
    }
}

impl Windows {
    fn number(&mut self) -> u64 {
        let s = &mut self.k().wfp;
        s.next = s.next.max(300) + 1;
        s.next
    }

    fn engine(&self, h: u64) -> u64 {
        self.ke().wfp.engines.get(&h).map_or(0, |e| e.0)
    }

    #[allow(clippy::too_many_arguments)]
    fn notify_callout(
        &mut self,
        m: &mut Machine,
        kind: u64,
        callout: &Guid,
        key: Guid,
        filter: u64,
        then: Act,
        data: &[u64],
    ) -> Option<Out> {
        let f = self.ke().wfp.callouts.get(callout).map_or(0, |c| c.notify);
        let k = if f == 0 { 0 } else { self.pool(m, 16, tag(b"WfpK"), false, true).unwrap_or(0) };
        let data = [data, &[k]].concat();
        if k == 0 {
            return None;
        }
        m.cpu.poke(k, &key);
        let what = format!("callout notification {}", self.place_name(f));
        Some(self.call(m, "IofCallDriver", &what, f, &[kind, k, filter], then, &data))
    }

    pub fn filters_network(&self) -> bool {
        self.ke.as_ref().is_some_and(|k| !k.wfp.filters.is_empty())
    }

    pub fn before_socket(&mut self, m: &mut Machine, nr: u32, a: &A) -> Result<Option<Out>, Out> {
        if !self.filters_network() {
            return Ok(None);
        }
        let Ok((id, f)) = self.file(m, a[0], 0) else { return Ok(None) };
        let Body::Sock(s) = &f.body else { return Ok(None) };
        let (kind, local, peer) = s.for_filters();
        let (code, input) = (a[5] as u32, a[6]);
        let word = |m: &Machine, at: u64| if m.cpu.regs.bits == 32 { peek_n(m, at, 4) } else { peek_n(m, at, 8) };
        let wide = if m.cpu.regs.bits == 32 { 4 } else { 8 };
        // `AFD_CONNECT` has three words before the address, a datagram has it behind its buffer
        // lists
        let address = |m: &Machine, at: u64| {
            let mut b = [0; 8];
            (at != 0 && m.cpu.peek(at, &mut b) == 8 && b[..2] == [2, 0])
                .then(|| SocketAddrV4::new([b[4], b[5], b[6], b[7]].into(), u16::from_be_bytes([b[2], b[3]])))
        };
        let (layer, to) = match code {
            0x1_2007 => (CONNECT, address(m, input + 3 * wide)),
            0x1_20c7 => (CONNECT, address(m, input + 10)),
            0x1_200b => (LISTEN, None),
            0x1_2023 => (DATAGRAM, address(m, word(m, input + if wide == 8 { 0x60 } else { 0x34 }))),
            0x1_201f | 0x1_2017 => (if kind == 2 { DATAGRAM } else { STREAM }, None),
            _ => return Ok(None),
        };
        let to = to.or(peer);
        if to.is_none() && layer != LISTEN {
            return Ok(None);
        }
        if !self.ke().wfp.filters.iter().any(|f| f.layer == layer) {
            return Ok(None);
        }
        let flow = id as u64;
        let q = Packet {
            layer,
            flow,
            protocol: if kind == 2 { 17 } else { 6 },
            local,
            remote: to.unwrap_or(SocketAddrV4::new([0, 0, 0, 0].into(), 0)),
            out: code != 0x1_2017,
        };
        let room = self.pool(m, 0x1000, tag(b"WfpC"), false, true).ok_or(FULL)?;
        self.values(m, room, &q);
        let ids = self.filters_for(m, room, &q);
        let mut d = vec![room, nr as u64, flow, layer as u64, 0, ids.len() as u64];
        d.extend(ids);
        d.extend(a);
        match ask(self, m, &d) {
            Err(o) => Ok(Some(o)),
            Ok(v) => Ok(Some(Out::Raw(v))),
        }
    }

    fn filters_for(&self, m: &Machine, room: u64, q: &Packet) -> Vec<u64> {
        let s = &self.ke().wfp;
        let path = blob_text(m, room + PATH);
        let fits = |c: &Condition| {
            let have = match &*c.field {
                "IP_REMOTE_ADDRESS" => u32::from(*q.remote.ip()) as u64,
                "IP_LOCAL_ADDRESS" => u32::from(*q.local.ip()) as u64,
                "IP_REMOTE_PORT" => q.remote.port() as u64,
                "IP_LOCAL_PORT" => q.local.port() as u64,
                "IP_PROTOCOL" => q.protocol as u64,
                "DIRECTION" => !q.out as u64,
                "ALE_APP_ID" => return c.text.as_ref().is_some_and(|t| **t == *path) != (c.how == 10),
                _ => return false,
            };
            match c.how {
                0 => have == c.value,
                1 => have > c.value,
                2 => have < c.value,
                3 => have >= c.value,
                4 => have <= c.value,
                5 => (c.value..=c.more).contains(&have),
                MASK => have & c.more == c.value & c.more,
                6 => have & c.value == c.value,
                7 => have & c.value != 0,
                8 => have & c.value == 0,
                10 => have != c.value,
                _ => false,
            }
        };
        let mut l: Vec<&Filter> = s
            .filters
            .iter()
            .filter(|f| {
                f.layer == q.layer
                    && f.conditions.iter().all(|c| f.conditions.iter().any(|d| d.field == c.field && fits(d)))
            })
            .collect();
        l.sort_by_key(|f| std::cmp::Reverse((s.subs.get(&f.sub).map_or(0, |s| s.0), f.sub, f.weight)));
        l.into_iter().take(64).map(|f| f.id).collect()
    }

    fn values(&mut self, m: &mut Machine, room: u64, q: &Packet) {
        let pid = m.pid();
        let path = self.procs.get(&pid).map_or(String::new(), |p| p.path.to_lowercase());
        let path = [to_wide(&path), vec![0, 0]].concat();
        let path = &path[..path.len().min(0x400)];
        let blob = room + PATH;
        m.cpu.poke(blob, &Bytes::new().u32(path.len() as u32).u32(0).u64(blob + 16).raw(path).0);
        let (local, remote) = (u32::from(*q.local.ip()) as u64, u32::from(*q.remote.ip()) as u64);
        let (lp, rp) = (q.local.port() as u64, q.remote.port() as u64);
        // `FWP_DATA_TYPE`: 1, 2 and 3 are numbers of 8, 16 and 32 bits, 12 is a byte blob, 0 is
        // empty
        let v: Vec<(u32, u64)> = match q.layer {
            CONNECT => {
                let mut v = vec![
                    (12, blob),
                    (0, 0),
                    (3, local),
                    (1, 0),
                    (2, lp),
                    (1, q.protocol as u64),
                    (3, remote),
                    (2, rp),
                    (0, 0),
                    (0, 0),
                    (1, 0),
                    (0, 0),
                    (3, 0),
                    (3, 6),
                    (3, 0),
                    (3, 11),
                    (3, 0),
                ];
                v.resize(41, (0, 0));
                v
            }
            LISTEN => vec![
                (12, blob),
                (0, 0),
                (3, local),
                (1, 0),
                (2, lp),
                (0, 0),
                (3, 0),
                (0, 0),
                (0, 0),
                (0, 0),
                (0, 0),
                (0, 0),
                (0, 0),
            ],
            STREAM => vec![(3, local), (1, 0), (3, remote), (2, lp), (2, rp), (3, !q.out as u64), (3, 0), (3, 1)],
            _ => vec![
                (1, q.protocol as u64),
                (3, local),
                (3, remote),
                (2, lp),
                (2, rp),
                (1, 0),
                (0, 0),
                (3, 11),
                (3, 0),
                (3, !q.out as u64),
                (3, 0),
                (3, 6),
                (3, 0),
                (3, 1),
            ],
        };
        let list = v.iter().fold(Bytes::new(), |b, (k, v)| b.u32(*k).u32(0).u64(*v)).0;
        m.cpu.poke(room, &Bytes::new().u16(q.layer as u16).u16(0).u32(v.len() as u32).u64(room + VALUES).0);
        m.cpu.poke(room + VALUES, &list);
        let meta = room + META;
        m.cpu.poke(meta, &0x2au32.to_le_bytes());
        m.cpu.poke(meta + 0x20, &q.flow.to_le_bytes());
        m.cpu.poke(meta + 0x30, &blob.to_le_bytes());
        m.cpu.poke(meta + 0x40, &(pid as u64).to_le_bytes());
        m.cpu.poke(meta + 0x8c, &(!q.out as u32).to_le_bytes());
    }
}

struct Packet {
    layer: u32,
    flow: u64,
    protocol: u8,
    local: SocketAddrV4,
    remote: SocketAddrV4,
    out: bool,
}

const VALUES: u64 = 0x20;
const META: u64 = 0x300;
const ANSWER: u64 = 0x440;
const PATH: u64 = 0x480;
const HEAD: usize = 6;

fn ask(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (room, nr, flow, layer, next, n) = (a[0], a[1] as u32, a[2], a[3] as u32, a[4] as usize, a[5] as usize);
    let args = &a[HEAD + n..HEAD + n + MAX_ARGS];
    // a sublayer that permitted is done, but a later sublayer can still block
    let mut done = None;
    if next > 0 {
        let said = peek_n(m, room + ANSWER, 4) as u32;
        if said == PERMIT {
            done = w.ke().wfp.filters.iter().find(|f| f.id == a[HEAD + next - 1]).map(|f| f.sub)
        }
        if said == BLOCK {
            let who = a[HEAD + next - 1];
            return refuse(w, m, room, nr, args, format!("filter {who:#x} of a driver blocks a {}", name_of(layer)));
        }
    }
    for i in next..n {
        let Some(f) = w.ke().wfp.filters.iter().find(|f| f.id == a[HEAD + i]).cloned() else { continue };
        if done == Some(f.sub) {
            continue;
        }
        if f.action & TO_CALLOUT == 0 {
            match f.action {
                BLOCK => {
                    return refuse(
                        w,
                        m,
                        room,
                        nr,
                        args,
                        format!("filter {:#x} of a driver blocks a {}", f.id, name_of(layer)),
                    )
                }
                PERMIT => done = Some(f.sub),
                _ => {}
            }
            continue;
        }
        let Some(c) = w.ke().wfp.callouts.get(&f.callout).filter(|c| c.classify != 0).cloned() else { continue };
        m.cpu.poke(room + ANSWER, &Bytes::new().u32(CONTINUE).u32(0).u64(0).u64(f.id).u32(1).u32(0).u32(0).u32(0).0);
        let context = w.ke().wfp.contexts.get(&(flow, layer, c.id)).copied().unwrap_or(0);
        let what = format!("network callout {} for a {}", w.place_name(c.classify), name_of(layer));
        let mut d = a[..HEAD + n + MAX_ARGS].to_vec();
        d[4] = i as u64 + 1;
        let answer = room + ANSWER;
        if layer != CONNECT && layer != LISTEN {
            w.say_once(
                m,
                "a network callout only receives the addresses of the data, not the data itself".into(),
                Sure::Partial,
            )
        }
        let list: Vec<u64> = if c.first {
            vec![room, room + META, 0, f.at, context, answer]
        } else {
            vec![room, room + META, 0, 0, f.at, context, answer]
        };
        return Err(w.call(m, "IofCallDriver", &what, c.classify, &list, kernel_step!(ask), &d));
    }
    w.free_pool(m, room);
    w.call_now(m, nr, args)
}

fn name_of(layer: u32) -> &'static str {
    match layer {
        CONNECT => "connection",
        LISTEN => "listening port",
        STREAM => "stream segment",
        _ => "datagram",
    }
}

fn refuse(w: &mut Windows, m: &mut Machine, room: u64, nr: u32, args: &[u64], why: String) -> Ans {
    w.free_pool(m, room);
    m.note(why, Sure::Exact);
    if Windows::in_kernel(m) {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let mut all: A = [0; MAX_ARGS];
    all.copy_from_slice(args);
    w.close_call(m, nr, all, Ok(st::ACCESS_DENIED));
    Err(Out::Set)
}

fn handle_for(w: &mut Windows, m: &mut Machine, to: u64) -> Ans {
    let h = w.pool(m, 0x20, tag(b"WfpE"), false, true).ok_or(FULL)?;
    m.cpu.poke(to, &h.to_le_bytes());
    Ok(0)
}

fn fine(_: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(0)
}

pub const ROWS: Rows = &[
    ("fwpkclnt!FwpmEngineOpen0", |w, m, a| {
        handle_for(w, m, a[4])?;
        let (h, me) = (peek_n(m, a[4], 8), w.number());
        // `FWPM_SESSION_FLAG_DYNAMIC`
        let dynamic = a[3] != 0 && peek_n(m, a[3].wrapping_add(0x20), 4) & 1 != 0;
        w.k().wfp.engines.insert(h, (me, dynamic));
        Ok(0)
    }),
    ("fwpkclnt!FwpmEngineClose0", |w, m, a| close_engine(w, m, &a[..1])),
    ("fwpkclnt!FwpmTransactionBegin0", |w, _, a| {
        if w.ke().wfp.before.is_some() {
            return Err(Out::St(0xc022_000e));
        }
        let me = w.engine(a[0]);
        let s = Arc::new(w.ke().wfp.clone());
        w.k().wfp.before = Some((me, s));
        Ok(0)
    }),
    ("fwpkclnt!FwpmTransactionCommit0", |w, m, a| {
        in_transaction(w, a[0])?;
        w.k().wfp.before = None;
        for at in std::mem::take(&mut w.k().wfp.later) {
            w.free_pool(m, at);
        }
        Ok(0)
    }),
    ("fwpkclnt!FwpmTransactionAbort0", |w, m, a| {
        in_transaction(w, a[0])?;
        abort(w, m);
        Ok(0)
    }),
    ("fwpkclnt!FwpmProviderAdd0", fine),
    ("fwpkclnt!FwpmProviderDeleteByKey0", fine),
    ("fwpkclnt!FwpmSubLayerAdd0", |w, m, a| {
        let (key, weight) = (guid_at(m, a[1]), peek_n(m, a[1] + 0x40, 2) as u16);
        let by = w.engine(a[0]);
        let l = &mut w.k().wfp.subs;
        if l.contains_key(&key) {
            return Err(THERE_ALREADY);
        }
        if l.len() >= MOST {
            return Err(FULL);
        }
        l.insert(key, (weight, by));
        Ok(0)
    }),
    ("fwpkclnt!FwpmSubLayerDeleteByKey0", |w, m, a| {
        let key = guid_at(m, a[1]);
        w.k().wfp.subs.remove(&key).map(|_| 0).ok_or(NOT_FOUND)
    }),
    ("fwpkclnt!FwpsCalloutRegister0", |w, m, a| register(w, m, a, true)),
    ("fwpkclnt!FwpsCalloutRegister1", |w, m, a| register(w, m, a, false)),
    ("fwpkclnt!FwpsCalloutRegister2", |w, m, a| register(w, m, a, false)),
    ("fwpkclnt!FwpsCalloutRegister3", |w, m, a| register(w, m, a, false)),
    ("fwpkclnt!FwpsCalloutUnregisterById0", |w, _, a| {
        let id = a[0] as u32;
        let key = w.ke().wfp.callouts.iter().find(|c| c.1.id == id).map(|c| *c.0).ok_or(NOT_FOUND)?;
        w.k().wfp.callouts.remove(&key);
        Ok(0)
    }),
    ("fwpkclnt!FwpsCalloutUnregisterByKey0", |w, m, a| {
        let key = guid_at(m, a[0]);
        w.k().wfp.callouts.remove(&key).map(|_| 0).ok_or(NOT_FOUND)
    }),
    ("fwpkclnt!FwpmCalloutAdd0", add_callout),
    ("fwpkclnt!FwpmCalloutDeleteByKey0", |w, m, a| {
        let key = guid_at(m, a[1]);
        w.k().wfp.callouts.get_mut(&key).and_then(|c| c.layer.take()).map(|_| 0).ok_or(NOT_FOUND)
    }),
    ("fwpkclnt!FwpmCalloutDeleteById0", |w, _, a| {
        let id = a[1] as u32;
        w.k().wfp.callouts.values_mut().find(|c| c.id == id).and_then(|c| c.layer.take()).map(|_| 0).ok_or(NOT_FOUND)
    }),
    ("fwpkclnt!FwpmFilterAdd0", add_filter),
    ("fwpkclnt!FwpmFilterDeleteById0", |w, m, a| {
        let id = a[1];
        drop_filter(w, m, |f| f.id == id)
    }),
    ("fwpkclnt!FwpmFilterDeleteByKey0", |w, m, a| {
        let key = guid_at(m, a[1]);
        drop_filter(w, m, |f| f.key == key)
    }),
    // `FWPM_SERVICE_RUNNING`
    ("fwpkclnt!FwpmBfeStateGet0", |_, _, _| Ok(3)),
    ("fwpkclnt!FwpmBfeStateSubscribeChanges0", |w, m, a| handle_for(w, m, a[3])),
    ("fwpkclnt!FwpmBfeStateUnsubscribeChanges0", |w, m, a| {
        w.free_pool(m, a[0]);
        Ok(0)
    }),
    ("fwpkclnt!FwpsFlowAssociateContext0", |w, _, a| {
        let (l, k) = (&mut w.k().wfp.contexts, (a[0], a[1] as u16 as u32, a[2] as u32));
        if l.contains_key(&k) {
            return Err(Out::St(st::OBJECT_NAME_COLLISION));
        }
        if l.len() >= 10 * MOST {
            return Err(FULL);
        }
        l.insert(k, a[3]);
        Ok(0)
    }),
    ("fwpkclnt!FwpsFlowRemoveContext0", |w, _, a| {
        w.k().wfp.contexts.remove(&(a[0], a[1] as u16 as u32, a[2] as u32)).map(|_| 0).ok_or(Out::St(st::UNSUCCESSFUL))
    }),
    ("fwpkclnt!FwpsInjectionHandleCreate0", |w, m, a| handle_for(w, m, a[2])),
    ("fwpkclnt!FwpsInjectionHandleDestroy0", |w, m, a| {
        w.free_pool(m, a[0]);
        Ok(0)
    }),
    ("fwpkclnt!FwpsQueryPacketInjectionState0", fine),
];
