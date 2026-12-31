//! The kernel side of Direct3D for the "Microsoft Basic Render Driver", the only adapter of this
//! machine. `d3d10warp.dll` renders on threads of the program, the kernel only provides memory,
//! counters and events.

use super::present::{Picture, Show};
use super::*;
use pretend_keep::Keep;

const PAGE: u64 = 0x1000;
pub const LUID: u32 = 0xd3f1;
const SAID_ALREADY: u32 = 0xc000_0510;
const MOST: u64 = 1 << 31;

#[derive(Clone, Debug, Keep)]
enum Thing {
    Adapter,
    Device,
    Context { at: u64, len: u64 },
    Queue { fence: u32 },
    Memory { at: u64, len: u64, picture: Picture },
    Resource,
    Counter { at: u64, value: u64, others: bool },
}

#[derive(Clone, Debug, Keep)]
enum Step {
    Set(u32),
    Until(u32),
    Reach(u32, u64),
    Above(u32, u64),
    Show(Arc<Show>),
    Surface(u32, Picture),
}

#[derive(Clone, Debug, Keep)]
pub struct Goal {
    list: Arc<[(u32, u64)]>,
    any: bool,
}

#[derive(Clone, Default, Keep)]
struct Desk {
    things: BTreeMap<u32, Thing>,
    made: u32,
    page: u64,
    counters: u64,
    kept: BTreeMap<u32, Vec<u8>>,
    waits: Vec<(Goal, u32)>,
    lines: BTreeMap<u32, VecDeque<Step>>,
    gates: Vec<(u32, u32)>,
    removal: bool,
}

#[derive(Clone, Default, Keep)]
pub struct State(BTreeMap<u32, Desk>, Vec<(u32, u32)>);
impl State {
    pub fn watched(&self, event: u32) -> bool {
        self.1.iter().any(|x| x.0 == event)
    }

    pub fn reached(&self, pid: u32, g: &Goal) -> bool {
        let there = |&(h, v): &(u32, u64)| !matches!(self.get(pid, h), Ok(Thing::Counter { value, others: false, .. }) if *value < v);
        if g.any {
            g.list.iter().any(there)
        } else {
            g.list.iter().all(there)
        }
    }

    fn desk(&mut self, pid: u32) -> &mut Desk {
        self.0.entry(pid).or_default()
    }

    fn new(&mut self, pid: u32, t: Thing) -> u32 {
        let d = self.desk(pid);
        let h = 0x4000_0000 + d.made * 0x40;
        d.made += 1;
        d.things.insert(h, t);
        h
    }

    fn get(&self, pid: u32, h: u32) -> Result<&Thing, Out> {
        self.0.get(&pid).and_then(|d| d.things.get(&h)).ok_or(Out::St(st::INVALID_PARAMETER))
    }
}

impl Windows {
    fn new_card_thing(&mut self, pid: u32, t: Thing) -> u32 {
        Arc::make_mut(&mut self.cards).new(pid, t)
    }
}

pub fn name() -> Bytes {
    let one = Bytes::new()
        .u32(3)
        .u32(0x1414)
        .u32(0x8c)
        .u32(0)
        .u32(0)
        .u32(0)
        .u32(3200)
        .raw(&to_wide(NAME))
        .to(284)
        .raw(&to_wide(PATH))
        .to(812);
    let two = one.0.clone();
    one.raw(&two)
}

const PATH: &str = r"\\?\ROOT#BasicRender#0000#{1024e4c9-47c9-48d3-b4a8-f9df78523b53}";
const NAME: &str = "Microsoft Basic Render Driver";

fn text(t: &str, n: usize) -> Bytes {
    Bytes::new().raw(&super::to_wide(t)).to(n * 2)
}

fn u32s(m: &mut Machine, at: u64, n: u32) -> Result<Vec<u32>, Out> {
    if n > 4096 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    (0..n as u64).map(|i| Ok(m.cpu.read_u32(at + i * 4)?)).collect()
}

fn adapters(w: &mut Windows, m: &mut Machine, count: u64, list: u64) -> R {
    if list == 0 {
        m.cpu.write_u32(count, 34)?;
        return Ok(0);
    }
    if m.cpu.read_u32(count)? < 1 {
        return Ok(st::BUFFER_TOO_SMALL);
    }
    let pid = m.pid();
    let h = w.new_card_thing(pid, Thing::Adapter);
    m.cpu.write(list, &Bytes::new().u32(h).u32(LUID).u32(0).u32(0).u32(0).0)?;
    m.cpu.write_u32(count, 1)?;
    Ok(0)
}

fn about(w: &mut Windows, m: &mut Machine, kind: u32, input: &[u8]) -> Result<Vec<u8>, Out> {
    let word = |i: usize| input.get(i * 4..i * 4 + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    let half = info::pages(m) * 4096 / 2;
    let one = |v: u32| Bytes::new().u32(v);
    let b = match kind {
        0 => Bytes::new().u32(2).u32(0x3200).u32(1),
        1 if word(0) < 4 => Bytes::new().u32(word(0)).raw(&text("d3d10warp.dll", 260).0),
        3 => Bytes::new().u64(0).u64(0).u64(half),
        11 | 27 => one(0),
        68 => return Ok(vec![0]),
        13 | 56 => one(3200),
        15 | 57 => one(0x105),
        17 | 58 => Bytes::new().u32(500).u32(500).u32(0x34),
        18 | 49 => {
            let v = w.sys.build;
            Bytes::new().u32((v.0 as u32) << 16 | v.1 as u32).u32(10 << 16)
        }
        19 | 20 | 23 | 28 | 35 | 37 | 38 | 39 | 40 | 43..=46 | 70 | 72 | 75 | 77 | 80 => one(0),
        22 | 59 => one(0x20),
        24 => one(5),
        25 if word(0) & 0xffff < 25 => {
            Bytes::new().u32(word(0)).u32(1).raw(&text(&format!("3DNode{:02X}", word(0)), 32).0).to(78)
        }
        30 => one(1),
        31 if word(0) == 0 => Bytes::new().u32(0).u32(0x1414).u32(0x8c).u32(0).u32(0).u32(0).u32(3),
        48 => return Err(Out::St(st::OBJECT_NAME_NOT_FOUND)),
        60 => text("{0D3F1A6C-62A6-11F0-8147-2C5E6B90D314}", 40),
        1 | 25 | 31 | 34 | 42 | 61..=63 => return Err(Out::St(st::INVALID_PARAMETER)),
        65 | 66 => text(NAME, 4096),
        69 => text("BasicRender", 260),
        76 => one(2),
        _ => {
            w.partial(m, "an unsupported query about the graphics device is reported to Direct3D as invalid");
            return Err(Out::St(st::INVALID_PARAMETER));
        }
    };
    Ok(b.0)
}

fn counter(w: &mut Windows, m: &mut Machine, v: u64, others: bool) -> Result<(u32, u64), Out> {
    let pid = m.pid();
    let d = Arc::make_mut(&mut w.cards).desk(pid);
    let (mut page, mut n) = (d.page, d.counters);
    if page == 0 || n == PAGE / 64 {
        page = w.alloc_at(m, pid, 0, PAGE, mm::COMMIT | mm::RESERVE, mm::READWRITE, u64::MAX)?.0;
        n = 0;
    }
    let d = Arc::make_mut(&mut w.cards).desk(pid);
    (d.page, d.counters) = (page, n + 1);
    let at = page + n * 64;
    m.cpu.write_u64(at, v)?;
    Ok((w.new_card_thing(pid, Thing::Counter { at, value: v, others }), at))
}

fn goals(w: &Windows, m: &mut Machine, n: u32, handles: u64, values: u64) -> Result<Vec<(u32, u64)>, Out> {
    let pid = m.pid();
    let mut v = vec![];
    for (i, h) in u32s(m, handles, n)?.into_iter().enumerate() {
        let Thing::Counter { .. } = w.cards.get(pid, h)? else { return Err(Out::St(st::INVALID_PARAMETER)) };
        v.push((h, m.cpu.read_u64(values + i as u64 * 8)?))
    }
    Ok(v)
}

fn reach(w: &mut Windows, m: &mut Machine, h: u32, v: u64) {
    let pid = m.pid();
    let Some(Thing::Counter { at, value, .. }) = Arc::make_mut(&mut w.cards).desk(pid).things.get_mut(&h) else {
        return;
    };
    *value = v;
    let _ = m.cpu.write_u64(*at, v);
    let waits = std::mem::take(&mut Arc::make_mut(&mut w.cards).desk(pid).waits);
    let (over, left): (Vec<_>, Vec<_>) = waits.into_iter().partition(|(g, _)| w.cards.reached(pid, g));
    Arc::make_mut(&mut w.cards).desk(pid).waits = left;
    for (_, e) in over {
        w.set_event(m, e);
        w.unref(m, e)
    }
}

fn event(w: &mut Windows, m: &mut Machine, h: u64) -> Result<u32, Out> {
    let e = w.handle(m, h)?.obj;
    w.hold(e);
    Ok(e)
}

fn line_up(w: &mut Windows, m: &mut Machine, context: u32, steps: Vec<Step>) -> Result<(), Out> {
    let pid = m.pid();
    w.cards.get(pid, context)?;
    let c = Arc::make_mut(&mut w.cards);
    c.1.extend(steps.iter().filter_map(|s| if let Step::Until(e) = s { Some((*e, pid)) } else { None }));
    c.desk(pid).lines.entry(context).or_default().extend(steps);
    go_on(w, m);
    Ok(())
}

pub fn go_on(w: &mut Windows, m: &mut Machine) {
    let pid = m.pid();
    loop {
        let can = |s: &Step| match s {
            Step::Until(e) => w.event_set(*e),
            Step::Above(h, v) => w.cards.reached(pid, &Goal { list: [(*h, *v)].into(), any: false }),
            _ => true,
        };
        let next =
            w.cards.0.get(&pid).and_then(|d| d.lines.iter().find(|l| l.1.front().is_some_and(can))).map(|l| *l.0);
        let Some(context) = next else { return };
        let c = Arc::make_mut(&mut w.cards);
        let Some(step) = c.desk(pid).lines.get_mut(&context).and_then(|l| l.pop_front()) else { return };
        match step {
            Step::Set(e) => {
                w.set_event(m, e);
                w.unref(m, e)
            }
            Step::Until(e) => {
                forget(c, e, pid);
                w.unref(m, e)
            }
            Step::Reach(h, v) => reach(w, m, h, v),
            Step::Show(s) => w.present(m, &s),
            Step::Surface(s, p) => w.surface_shows(m, s, p),
            Step::Above(h, v) => {
                if let Ok(Thing::Counter { value, others: true, .. }) = w.cards.get(pid, h) {
                    let v = v.max(*value);
                    reach(w, m, h, v)
                }
            }
        }
    }
}

fn forget(c: &mut State, event: u32, pid: u32) {
    if let Some(i) = c.1.iter().position(|x| *x == (event, pid)) {
        c.1.remove(i);
    }
}

fn let_go(w: &mut Windows, m: &mut Machine, pid: u32, steps: impl IntoIterator<Item = Step>) {
    for s in steps {
        if let Step::Set(e) | Step::Until(e) = s {
            if let Step::Until(_) = s {
                forget(Arc::make_mut(&mut w.cards), e, pid)
            }
            w.unref(m, e)
        }
    }
}

pub fn end(w: &mut Windows, m: &mut Machine, pid: u32) {
    if !w.cards.0.contains_key(&pid) {
        return;
    }
    let Some(d) = Arc::make_mut(&mut w.cards).0.remove(&pid) else { return };
    let_go(w, m, pid, d.lines.into_values().flatten());
    for e in d.waits.into_iter().map(|x| x.1).chain(d.gates.into_iter().map(|g| g.1)) {
        w.unref(m, e)
    }
}

fn drop_thing(w: &mut Windows, m: &mut Machine, h: u32) -> Result<(), Out> {
    let pid = m.pid();
    let t = Arc::make_mut(&mut w.cards).desk(pid).things.remove(&h).ok_or(Out::St(st::INVALID_PARAMETER))?;
    match t {
        Thing::Memory { at, len, .. } | Thing::Context { at, len } if len != 0 => m.cpu.unmap(at, len),
        Thing::Queue { fence } => {
            Arc::make_mut(&mut w.cards).desk(pid).things.remove(&fence);
        }
        _ => {}
    }
    if let Some(l) = Arc::make_mut(&mut w.cards).desk(pid).lines.remove(&h) {
        let_go(w, m, pid, l)
    }
    Ok(())
}

/// Handles a call, `name` comes without `Nt`. All structures are those of `d3dkmthk.h`, for 32 bit
/// programs too.
pub fn call(w: &mut Windows, m: &mut Machine, name: &str, a: &A) -> R {
    let (pid, s) = (m.pid(), a[0]);
    let bad = || Err(Out::St(st::INVALID_PARAMETER));
    match name {
        "GdiDdDDIEnumAdapters" => adapters(w, m, s, s + 4),
        "GdiDdDDIEnumAdapters2" => {
            let list = m.cpu.read_u64(s + 8)?;
            adapters(w, m, s, list)
        }
        "DxgkEnumAdapters3" => {
            let list = m.cpu.read_u64(s + 16)?;
            adapters(w, m, s + 8, list)
        }
        "GdiDdDDIOpenAdapterFromLuid" => {
            if m.cpu.read_u64(s)? != LUID as u64 {
                return bad();
            }
            let h = w.new_card_thing(pid, Thing::Adapter);
            m.cpu.write_u32(s + 8, h)?;
            Ok(0)
        }
        "GdiDdDDIOpenAdapterFromHdc"
        | "GdiDdDDIOpenAdapterFromDeviceName"
        | "GdiDdDDIOpenAdapterFromGdiDisplayName" => bad(),
        "GdiDdDDICloseAdapter"
        | "GdiDdDDIDestroyDevice"
        | "GdiDdDDIDestroyContext"
        | "GdiDdDDIDestroyPagingQueue"
        | "GdiDdDDIDestroySynchronizationObject" => {
            let h = m.cpu.read_u32(s)?;
            drop_thing(w, m, h)?;
            Ok(0)
        }
        "GdiDdDDIQueryAdapterInfo" => {
            let (h, kind, at, size) =
                (m.cpu.read_u32(s)?, m.cpu.read_u32(s + 4)?, m.cpu.read_u64(s + 8)?, m.cpu.read_u32(s + 16)?);
            w.cards.get(pid, h)?;
            let input = m.cpu.read_vec(at, size.min(64) as usize)?;
            let mut b = about(w, m, kind, &input)?;
            if b.len() > size as usize && kind != 66 && kind != 65 {
                return bad();
            }
            b.truncate(size as usize);
            m.cpu.write(at, &b)?;
            Ok(0)
        }
        "DxgkIsFeatureEnabled" => {
            let known = m.cpu.read_u32(s + 4)? == 0x1000_0000;
            m.cpu.write_u32(s + 8, if known { 0x13_0001 } else { 1 })?;
            Ok(0)
        }
        "GdiDdDDIQueryStatistics" => {
            let kind = m.cpu.read_u32(s)?;
            if m.cpu.read_u64(s + 4)? != LUID as u64 {
                return bad();
            }
            match kind {
                0 | 11 => m.cpu.write(s + 24, &Bytes::new().u32(2).u32(25).u32(1).0)?,
                3 | 12 => {
                    m.cpu.write(s + 24, &Bytes::new().u64(info::pages(m) * 4096 * 3 / 4).u64(0x2000).u64(0x2000).0)?
                }
                _ => w.partial(m, "the usage of the graphics device is not measured"),
            }
            Ok(0)
        }
        "DxgkGetProperties" | "DxgkSetProperties" => {
            let (kind, size, at) = (m.cpu.read_u32(s)?, m.cpu.read_u32(s + 4)?.min(4096), m.cpu.read_u64(s + 16)?);
            let desk = Arc::make_mut(&mut w.cards).desk(pid);
            if name == "DxgkSetProperties" {
                let v = m.cpu.read_vec(at, size as usize)?;
                desk.kept.insert(kind, v);
            } else if let Some(v) = desk.kept.get(&kind).filter(|v| v.len() == size as usize) {
                m.cpu.write(at, v)?
            }
            Ok(0)
        }
        "GdiDdDDICacheHybridQueryValue" | "GdiDdDDIGetCachedHybridQueryValue" => {
            const KEY: u32 = 1 << 31;
            let desk = Arc::make_mut(&mut w.cards).desk(pid);
            if name == "GdiDdDDICacheHybridQueryValue" {
                desk.kept.insert(KEY, m.cpu.read_vec(s, 4)?);
            } else if let Some(v) = desk.kept.get(&KEY) {
                m.cpu.write(s, v)?
            }
            Ok(0)
        }
        "GdiDdDDICreateDevice" => {
            let h = m.cpu.read_u32(s)?;
            w.cards.get(pid, h)?;
            let d = w.new_card_thing(pid, Thing::Device);
            m.cpu.write_u32(s + 12, d)?;
            Ok(0)
        }
        "GdiDdDDIGetDeviceState" => {
            let kind = m.cpu.read_u32(s + 4)?;
            if kind == 1 {
                m.cpu.write_u32(s + 8, 1)?
            }
            Ok(0)
        }
        "GdiDdDDIEscape" => {
            let (at, size) = (m.cpu.read_u64(s + 16)?, m.cpu.read_u32(s + 24)?);
            let what = if size >= 4 { m.cpu.read_u32(at)? } else { u32::MAX };
            match (what, size) {
                (0, 56) => m.cpu.write_u32(at + 28, 1)?,
                (7, 48) => {
                    let len = m.cpu.read_u64(at + 24)?;
                    m.cpu.write_u64(at + 40, len)?
                }
                (1, 16) => m.cpu.write(at + 8, &Bytes::new().u32(7).u32(1).0)?,
                (3, 8) => {}
                _ => return super::unknown(format!("the graphics library sends its kernel part message {what} with {size} bytes, which is not supported")),
            }
            Ok(0)
        }
        "GdiDdDDICreatePagingQueue" => {
            let (fence, at) = counter(w, m, 0, false)?;
            let q = w.new_card_thing(pid, Thing::Queue { fence });
            m.cpu.write(s + 8, &Bytes::new().u32(q).u32(fence).u64(at).0)?;
            Ok(0)
        }
        "GdiDdDDICreateContextVirtual" => {
            let (at, size) = (m.cpu.read_u64(s + 16)?, m.cpu.read_u32(s + 24)?);
            if size != 16 {
                return super::unknown(format!("unsupported context data of {size} bytes from the graphics library"));
            }
            let (ring, len) = (m.cpu.read_u64(at)?, m.cpu.read_u64(at + 8)?);
            let page = w.alloc_at(m, pid, 0, PAGE, mm::COMMIT | mm::RESERVE, mm::READWRITE, u64::MAX)?.0;
            m.cpu.write_u64(ring, page)?;
            m.cpu.write_u32(len, PAGE as u32)?;
            let c = w.new_card_thing(pid, Thing::Context { at: page, len: PAGE });
            m.cpu.write_u32(s + 32, c)?;
            Ok(0)
        }
        "GdiDdDDICreateAllocation" => {
            let (n, list) = (m.cpu.read_u32(s + 44)?, m.cpu.read_u64(s + 48)?);
            let flags = m.cpu.read_u32(s + 56)?;
            if n > 1024 {
                return bad();
            }
            for e in (0..n as u64).map(|i| list + i * 96) {
                let (own, about, len) = (m.cpu.read_u64(e + 8)?, m.cpu.read_u64(e + 16)?, m.cpu.read_u32(e + 24)?);
                if len != 96 {
                    return super::unknown(format!("graphics memory described by {len} bytes is not supported"));
                }
                let mut said = [0; 7];
                for (i, v) in said.iter_mut().enumerate() {
                    *v = m.cpu.read_u32(about + i as u64 * 4)?
                }
                let size = said[6] as u64;
                if size > MOST {
                    return Ok(st::NO_MEMORY);
                }
                let len = size.max(1).next_multiple_of(PAGE);
                let (at, len) = match own {
                    0 => (w.alloc_at(m, pid, 0, len, mm::COMMIT | mm::RESERVE, mm::READWRITE, u64::MAX)?.0, len),
                    _ => (own, 0),
                };
                let picture = Picture { at, len: size, size: [said[1], said[2]], format: said[4], step: said[5] };
                let h = w.new_card_thing(pid, Thing::Memory { at, len, picture });
                m.cpu.write_u32(e, h)?;
            }
            if flags & 1 != 0 {
                let r = w.new_card_thing(pid, Thing::Resource);
                m.cpu.write_u32(s + 4, r)?;
            }
            Ok(0)
        }
        "GdiDdDDILock" | "GdiDdDDILock2" => {
            let h = m.cpu.read_u32(s + 4)?;
            let Thing::Memory { at, .. } = *w.cards.get(pid, h)? else { return bad() };
            m.cpu.write_u64(if name == "GdiDdDDILock" { s + 24 } else { s + 16 }, at)?;
            Ok(0)
        }
        "GdiDdDDIUnlock" | "GdiDdDDIUnlock2" | "GdiDdDDIConfigureSharedResource" => Ok(0),
        "GdiDdDDIDestroyAllocation" | "GdiDdDDIDestroyAllocation2" => {
            let (whole, list, n) = (m.cpu.read_u32(s + 4)?, m.cpu.read_u64(s + 8)?, m.cpu.read_u32(s + 16)?);
            for h in u32s(m, list, n)? {
                drop_thing(w, m, h)?
            }
            if whole != 0 {
                drop_thing(w, m, whole)?
            }
            Ok(0)
        }
        "GdiDdDDICreateSynchronizationObject" => {
            let (kind, flags, start) = (m.cpu.read_u32(s + 8)?, m.cpu.read_u32(s + 12)?, m.cpu.read_u64(s + 16)?);
            if kind != 5 {
                return super::unknown(format!(
                    "synchronization objects of type {kind} are not supported for the graphics device"
                ));
            }
            let (h, at) = counter(w, m, start, flags & 1 != 0)?;
            m.cpu.write_u64(s + 24, at)?;
            m.cpu.write_u32(s + 88, h)?;
            Ok(0)
        }
        "GdiDdDDISubmitCommand" => {
            let context = m.cpu.read_u32(s + 28)?;
            let (at, size) = (m.cpu.read_u64(s + 288)?, m.cpu.read_u32(s + 296)?);
            let own = m.cpu.read_vec(at, size.min(4096) as usize)?;
            let mut steps = vec![];
            if let Some(i) = own.windows(8).position(|b| b == b"SYNC\x18\0\0\0") {
                let word = |k: usize| own.get(k..k + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
                let (start, done) = (word(i + 8), word(i + 16));
                if start != 0 {
                    steps.push(Step::Set(event(w, m, start)?))
                }
                if done != 0 {
                    steps.push(Step::Until(event(w, m, done)?))
                }
            }
            line_up(w, m, context, steps)?;
            Ok(0)
        }
        "GdiDdDDISignalSynchronizationObjectFromGpu2" => {
            let (n, handles, flags) = (m.cpu.read_u32(s)?, m.cpu.read_u64(s + 8)?, m.cpu.read_u32(s + 16)?);
            let (contexts, list, last) = (m.cpu.read_u32(s + 20)?, m.cpu.read_u64(s + 24)?, m.cpu.read_u64(s + 32)?);
            let [context] = u32s(m, list, contexts)?[..] else {
                return super::unknown(format!("a signal from {contexts} graphics contexts at once is not supported"));
            };
            let steps = if flags & 2 != 0 {
                vec![Step::Set(event(w, m, last)?)]
            } else {
                goals(w, m, n, handles, last)?.into_iter().map(|(h, v)| Step::Reach(h, v)).collect()
            };
            line_up(w, m, context, steps)?;
            Ok(0)
        }
        "GdiDdDDISignalSynchronizationObjectFromGpu" | "GdiDdDDIWaitForSynchronizationObjectFromGpu" => {
            let (context, n, handles, values) =
                (m.cpu.read_u32(s)?, m.cpu.read_u32(s + 4)?, m.cpu.read_u64(s + 8)?, m.cpu.read_u64(s + 16)?);
            let to = if name.contains("Wait") { Step::Above } else { Step::Reach };
            let steps = goals(w, m, n, handles, values)?.into_iter().map(|(h, v)| to(h, v)).collect();
            line_up(w, m, context, steps)?;
            Ok(0)
        }
        "GdiDdDDISignalSynchronizationObjectFromCpu" => {
            let (n, handles, values) = (m.cpu.read_u32(s + 4)?, m.cpu.read_u64(s + 8)?, m.cpu.read_u64(s + 16)?);
            for (h, v) in goals(w, m, n, handles, values)? {
                reach(w, m, h, v)
            }
            go_on(w, m);
            Ok(0)
        }
        "GdiDdDDIWaitForSynchronizationObjectFromCpu" => {
            let (n, handles, values) = (m.cpu.read_u32(s + 4)?, m.cpu.read_u64(s + 8)?, m.cpu.read_u64(s + 16)?);
            let (bell, flags) = (m.cpu.read_u64(s + 24)?, m.cpu.read_u32(s + 32)?);
            let g = Goal { list: goals(w, m, n, handles, values)?.into(), any: flags & 1 != 0 };
            let there = w.cards.reached(pid, &g);
            if bell == 0 {
                let until = sync::Kind::Again(sync::Cond::Card(pid, g));
                return if there {
                    Ok(0)
                } else {
                    Err(w.sleep(m, until, false, None, "the graphics device to finish".into()))
                };
            }
            let e = event(w, m, bell)?;
            if there {
                w.set_event(m, e);
                w.unref(m, e)
            } else {
                Arc::make_mut(&mut w.cards).desk(pid).waits.push((g, e))
            }
            Ok(0)
        }
        "GdiDdDDIShareObjects" => {
            let mut kind = "DxgkSharedResource";
            for h in u32s(m, a[1], a[0] as u32)? {
                if let Thing::Counter { .. } = w.cards.get(pid, h)? {
                    kind = "DxgkSharedSyncObject"
                }
            }
            let mut b = *a;
            (b[0], b[1], b[2]) = (a[4], a[3], a[2]);
            w.create(m, &b, |_| Ob::Plain(kind))
        }
        "CreateCompositionSurfaceHandle" if a[2] == 0 => bad(),
        "CreateCompositionSurfaceHandle" => {
            let mut b = *a;
            (b[0], b[1], b[2]) = (a[2], a[1], a[0]);
            w.create(m, &b, |_| Ob::Surface(None))
        }
        "BindCompositionSurface" => {
            let surface = w.need(m, a[0], "DxgkCompositionObject", 0)?;
            let is = |o: &u32| matches!(w.ob(*o), Some(Ob::Semaphore { max: 16, .. }));
            let gate = w.procs[&pid].handles.iter().rev().map(|h| h.1.obj).find(is);
            if let Some(g) = gate.filter(|g| !w.cards.0.get(&pid).is_some_and(|d| d.gates.iter().any(|x| x.1 == *g))) {
                w.hold(g);
                Arc::make_mut(&mut w.cards).desk(pid).gates.push((surface, g))
            }
            m.cpu.write_u32(a[4] + 8, 1)?;
            m.cpu.write_u32(a[5], 1)?;
            Ok(0)
        }
        "UnBindCompositionSurface" => {
            let surface = w.need(m, a[0], "DxgkCompositionObject", 0)?;
            let gates = &mut Arc::make_mut(&mut w.cards).desk(pid).gates;
            if let Some(i) = gates.iter().position(|g| g.0 == surface) {
                let g = gates.remove(i).1;
                w.unref(m, g)
            }
            Ok(0)
        }
        "NotifyPresentToCompositionSurface" => {
            let surface = w.need(m, a[0], "DxgkCompositionObject", 0)?;
            let gates = w.cards.0.get(&pid).map_or(&[][..], |d| &d.gates[..]);
            for (_, gate) in gates.iter().filter(|g| g.0 == surface).copied().collect::<Vec<_>>() {
                w.give_back(m, gate)
            }
            Ok(0)
        }
        "GdiDdDDICheckOcclusion" => Ok(0),
        "GdiDdDDIPresent" => {
            let (context, window, source) = (m.cpu.read_u32(s)?, m.cpu.read_u64(s + 8)?, m.cpu.read_u32(s + 20)?);
            let flags = m.cpu.read_u32(s + 88)?;
            let part = |m: &mut Machine, flag: u32, at: u64| {
                if flags & flag != 0 {
                    win::read_rect(m, at).map(Some)
                } else {
                    Ok(None)
                }
            };
            let (to, from) = (part(m, 0x40, s + 32)?, part(m, 0x80, s + 48)?);
            let Thing::Memory { picture, .. } = *w.cards.get(pid, source)? else { return bad() };
            // `D3DKMT_PRESENTHISTORYTOKEN`: 2 is a composition surface, its handle follows the
            // number of the picture
            if window == 0 && m.cpu.read_u32(s + 0x168)? == 2 {
                let surface = m.cpu.read_u64(s + 0x180)?;
                let surface = w.need(m, surface, "DxgkCompositionObject", 0)?;
                line_up(w, m, context, vec![Step::Surface(surface, picture)])?;
                return Ok(0);
            }
            if w.window(window).is_none() {
                w.partial(m, "a Direct3D image without a window does not appear on the screen");
                return Ok(0);
            }
            line_up(w, m, context, vec![Step::Show(Show { window: window as u32, picture, from, to }.into())])?;
            Ok(0)
        }
        "GdiDdDDIGetProcessSchedulingPriorityClass" => {
            m.cpu.write_u32(a[1], 2)?;
            Ok(0)
        }
        "GdiDdDDISetProcessDeviceRemovalSupport" => {
            m.cpu.read_vec(s, 16).map_err(|_| Out::St(st::INVALID_PARAMETER))?;
            let said = std::mem::replace(&mut Arc::make_mut(&mut w.cards).desk(pid).removal, true);
            Ok(if said { SAID_ALREADY } else { 0 })
        }
        "GdiDdDDISetProcessSchedulingPriorityClass"
        | "GdiDdDDISetContextSchedulingPriority"
        | "GdiDdDDISetAllocationPriority" => Ok(0),
        _ => {
            w.partial(
                m,
                &format!("the unsupported graphics device request {name} is reported to the program as invalid"),
            );
            bad()
        }
    }
}
