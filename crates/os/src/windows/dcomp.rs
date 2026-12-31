//! The kernel side of DirectComposition. A program writes commands into the memory of a channel,
//! runs them ([`visuals`]) and commits the result, which completes when the next frame is shown.

use super::display::{HERTZ, TARGET};
use super::mm::Sect;
use super::present::{Picture, Show};
use super::visuals::{Shared, Things, MOST};
use super::*;
use pretend_core::mem::PAGE;
use pretend_keep::Keep;

pub const TICKS: u64 = 10_000_000;
pub const PICTURE: u64 = TICKS / HERTZ as u64;
const MOST_MEMORY: u64 = 1 << 31;
const MOST_CHANNELS: usize = 4096;
const KNOWN: usize = 500;
const MOST_WAITS: u64 = 32;

#[derive(Clone, Debug, Default, Keep)]
struct Channel {
    pid: u32,
    at: u64,
    size: u64,
    things: Things,
    count: u32,
    last: u32,
    done: VecDeque<(u32, u64)>,
    lost: u32,
    bell: Option<(u32, Option<u64>)>,
    connected: bool,
    shares: bool,
}

impl Channel {
    fn until(&self, pictures: u64) -> u32 {
        self.done.iter().rev().find(|d| d.1 <= pictures).map_or(self.lost, |d| d.0)
    }

    fn next(&self) -> u64 {
        self.done.back().map_or(0, |d| d.1)
    }

    fn commit(&mut self, id: u32, picture: u64) {
        self.last = id;
        match self.done.back_mut().filter(|d| d.1 == picture) {
            Some(d) => d.0 = id,
            None => self.done.push_back((id, picture)),
        }
        if self.done.len() > KNOWN {
            self.lost = self.done.pop_front().unwrap().0
        }
    }
}

#[derive(Clone, Default, Keep)]
pub struct State {
    channels: BTreeMap<u32, Arc<Channel>>,
    made: u32,
    shares: u64,
    targets: BTreeSet<(u32, u32)>,
    boost: BTreeMap<u32, u32>,
}

impl State {
    pub fn opened(&self) -> impl Iterator<Item = u32> + '_ {
        self.channels.values().flat_map(|c| c.things.opened())
    }
}

fn pictures(m: &Machine) -> u64 {
    misc::counter(m) / PICTURE
}

fn when(m: &Machine, pictures: u64) -> u64 {
    let left = (pictures * PICTURE).checked_sub(misc::counter(m)).map_or(0, |t| t + 1);
    m.now() + left * (1_000_000_000 / TICKS)
}

const DENIED: Out = Out::St(st::ACCESS_DENIED);
const INVALID: Out = Out::St(st::INVALID_PARAMETER);

impl Windows {
    fn channel(&self, m: &Machine, n: u64) -> Result<&Channel, Out> {
        self.dcomp.channels.get(&(n as u32)).filter(|c| c.pid == m.pid()).map(|c| &**c).ok_or(DENIED)
    }

    fn channel_mut(&mut self, m: &Machine, n: u64) -> Result<&mut Channel, Out> {
        self.channel(m, n)?;
        Ok(Arc::make_mut(Arc::make_mut(&mut self.dcomp).channels.get_mut(&(n as u32)).unwrap()))
    }

    fn change_things<T>(
        &mut self,
        m: &mut Machine,
        n: u64,
        f: impl FnOnce(&mut Self, &mut Machine, &mut Things) -> T,
    ) -> Result<T, Out> {
        let mut t = std::mem::take(&mut self.channel_mut(m, n)?.things);
        t.room = MOST.saturating_sub(self.dcomp.channels.values().map(|c| c.things.holds()).sum());
        let r = f(self, m, &mut t);
        let left = std::mem::take(&mut t.left);
        self.channel_mut(m, n)?.things = t;
        left.into_iter().for_each(|o| self.unref(m, o));
        Ok(r)
    }

    fn channel_goes(&mut self, m: &mut Machine, n: u32) {
        let Some(mut c) = Arc::make_mut(&mut self.dcomp).channels.remove(&n) else { return };
        let c = Arc::make_mut(&mut c);
        c.things.release_all();
        let left: Vec<u32> = c.things.left.drain(..).chain(c.bell.map(|b| b.0)).collect();
        left.into_iter().for_each(|o| self.unref(m, o))
    }

    pub fn no_more_channels(&mut self, m: &mut Machine, pid: u32) {
        let own: Vec<u32> = self.dcomp.channels.iter().filter(|c| c.1.pid == pid).map(|c| *c.0).collect();
        own.into_iter().for_each(|n| self.channel_goes(m, n));
        if self.dcomp.boost.contains_key(&pid) {
            Arc::make_mut(&mut self.dcomp).boost.remove(&pid);
        }
    }

    pub fn no_more_targets(&mut self, h: u32) {
        if self.dcomp.targets.iter().any(|t| t.0 == h) {
            Arc::make_mut(&mut self.dcomp).targets.retain(|t| t.0 != h)
        }
    }

    pub fn surface_shows(&mut self, m: &mut Machine, surface: u32, p: Picture) {
        let pid = m.pid();
        let Ok(last) = kind_mut!(self, surface, Ob::Surface(s) => s) else { return };
        *last = Some((pid, p));
        let seen: Vec<_> =
            self.dcomp.channels.values().flat_map(|c| c.things.seen()).filter(|s| s.1 == surface).collect();
        self.draw_surfaces(m, seen)
    }

    fn draw_surfaces(&mut self, m: &mut Machine, seen: Vec<(u32, u32, [i32; 2])>) {
        for (place, surface, [x, y]) in seen {
            let (Some(Ob::Composition(Shared::Target(window, _))), Some(Ob::Surface(Some((pid, picture))))) =
                (self.ob(place), self.ob(surface))
            else {
                continue;
            };
            if *pid == m.pid() {
                let [cx, cy] = picture.size.map(|v| v.min(1 << 16) as i32);
                let to = Some([x, y, x.saturating_add(cx), y.saturating_add(cy)]);
                let s = Show { window: *window, picture: *picture, from: None, to };
                self.present(m, &s)
            }
        }
    }

    pub fn next_commit(&self, m: &Machine) -> Option<u64> {
        let next = self.dcomp.channels.values().filter_map(|c| c.bell?.1).min()?;
        Some(when(m, next))
    }

    pub fn commits_end(&mut self, m: &mut Machine) {
        let now = pictures(m);
        let due = |c: &Channel| c.bell.is_some_and(|b| b.1.is_some_and(|p| p <= now));
        let due: Vec<u32> = self.dcomp.channels.iter().filter(|c| due(c.1)).map(|c| *c.0).collect();
        for n in due {
            let c = Arc::make_mut(Arc::make_mut(&mut self.dcomp).channels.get_mut(&n).unwrap());
            let Some((event, wait)) = &mut c.bell else { continue };
            *wait = None;
            let event = *event;
            self.set_event(m, event)
        }
    }

    fn give_shared(&mut self, m: &mut Machine, s: Shared, to: u64) -> R {
        let o = self.new_obj(Ob::Composition(s));
        let h = self.new_handle(m, o, 1, 0);
        m.cpu.write_u64(to, h)?;
        Err(Out::Raw(1))
    }
}

pub const CALLS: &[(&str, Call)] = &[
    ("DCompositionCreateChannel", create_channel),
    ("DCompositionDestroyChannel", |w, m, a| {
        w.channel(m, a[0])?;
        w.channel_goes(m, a[0] as u32);
        Ok(st::SUCCESS)
    }),
    ("DCompositionTelemetrySetApplicationId", |w, m, a| {
        w.channel(m, a[0])?;
        let len = a[1] as u32;
        if len == 0 || len & 1 != 0 || len >= 0x200 || a[2] == 0 {
            return Err(INVALID);
        }
        m.cpu.read_vec(a[2], len as usize)?;
        Ok(st::SUCCESS)
    }),
    ("DCompositionSetChannelConnectionId", |w, m, a| {
        let was = std::mem::replace(&mut w.channel_mut(m, a[0])?.connected, true);
        if was {
            Err(DENIED)
        } else {
            Ok(st::SUCCESS)
        }
    }),
    ("DCompositionSetChannelCommitCompletionEvent", |w, m, a| {
        let c = w.channel(m, a[0])?;
        if a[1] == 0 {
            return Err(INVALID);
        }
        if c.bell.is_some() || c.count > 1 {
            return Err(DENIED);
        }
        let event = w.need(m, a[1], "Event", 2)?;
        w.hold(event);
        w.channel_mut(m, a[0])?.bell = Some((event, None));
        Ok(st::SUCCESS)
    }),
    ("DCompositionSynchronize", |w, m, a| {
        if w.channel(m, a[0])?.shares {
            return Err(DENIED);
        }
        if a[1] == 0 {
            return Err(INVALID);
        }
        m.cpu.write_u64(a[1], 0x1_4000 + w.dcomp.shares)?;
        Arc::make_mut(&mut w.dcomp).shares += 1;
        w.channel_mut(m, a[0])?.shares = true;
        Ok(st::SUCCESS)
    }),
    ("DCompositionProcessChannelBatchBuffer", |w, m, a| {
        let c = w.channel(m, a[0])?;
        let (at, size, len) = (c.at, c.size, a[1] as u32 as u64);
        m.cpu.probe_write(a[2], 4)?;
        m.cpu.probe_write(a[3], 1)?;
        let (n, r, gone) = w.change_things(m, a[0], |w, m, t| {
            let (n, r) = if len > size { (0, Err(INVALID)) } else { w.run_batch(m, t, at, at + len) };
            (n, r, !t.gone.is_empty())
        })?;
        m.cpu.write_u32(a[2], n)?;
        m.cpu.write(a[3], &[gone as u8])?;
        r.map(|_| st::SUCCESS)
    }),
    ("DCompositionGetDeletedResources", |w, m, a| {
        let (c, n) = (w.channel(m, a[0])?, a[1] as u32 as usize);
        if !(1..=8).contains(&n) {
            return Err(INVALID);
        }
        let tags: Vec<u64> = c.things.gone.iter().take(n).copied().collect();
        m.cpu.probe_write(a[2], n * 8)?;
        m.cpu.write_u32(a[3], tags.len() as u32)?;
        m.cpu.write(a[2], &tags.iter().fold(Bytes::new(), |b, t| b.u64(*t)).to(n * 8).0)?;
        if !tags.is_empty() {
            w.channel_mut(m, a[0])?.things.gone.drain(..tags.len());
        }
        Ok(st::SUCCESS)
    }),
    ("DCompositionReleaseAllResources", |w, m, a| {
        let gone = w.change_things(m, a[0], |_, _, t| {
            t.release_all();
            !t.gone.is_empty()
        })?;
        m.cpu.write(a[1], &[gone as u8])?;
        Ok(st::SUCCESS)
    }),
    ("DCompositionCreateAndBindSharedSection", |w, m, a| {
        w.channel(m, a[0])?;
        let size = a[2] as u32 as u64;
        if size == 0 {
            return Err(Out::St(st::INVALID_PARAMETER_4));
        }
        m.cpu.probe_write(a[3], 8)?;
        w.change_things(m, a[0], |_, _, t| t.bind(a[1] as u32))??;
        let o = w.new_obj(Ob::Section(memory(m, size.next_multiple_of(PAGE))));
        let h = w.new_handle(m, o, 6, 0);
        m.cpu.write_u64(a[3], h)?;
        Ok(st::SUCCESS)
    }),
    ("DCompositionCommitChannel", commit),
    ("DCompositionGetBatchId", |w, m, a| {
        let (c, now) = (w.channel(m, a[0])?, pictures(m));
        if a[2] == 0 {
            return Err(INVALID);
        }
        let id = match a[1] as u32 {
            0 => c.last,
            1 => c.until(now),
            2 => c.until(now.saturating_sub(1)),
            _ => 0,
        };
        m.cpu.write_u32(a[2], id)?;
        Ok(st::SUCCESS)
    }),
    ("DCompositionGetFrameIdFromBatchId", |w, m, a| {
        let (c, now, id) = (w.channel(m, a[0])?, pictures(m), a[1] as u32);
        if a[2] == 0 {
            return Err(INVALID);
        }
        let own = c.done.iter().find(|d| d.0 >= id).or(c.done.back());
        let known = own.filter(|_| id > c.lost && id <= c.count).map(|d| d.1).filter(|p| *p <= now);
        m.cpu.write_u64(a[2], known.unwrap_or(0))?;
        known.map(|_| st::SUCCESS).ok_or(Out::St(st::NOT_FOUND))
    }),
    ("DCompositionWaitForChannel", |w, m, a| {
        let (next, now) = (w.channel(m, a[0])?.next(), pictures(m));
        if next <= now {
            return Ok(st::SUCCESS);
        }
        let until = when(m, next);
        match w.sleep_until(m, sync::Cond::Never, false, Some(until), "a DirectComposition commit to finish".into()) {
            Out::St(st::TIMEOUT) => Ok(st::SUCCESS),
            o => Err(o),
        }
    }),
    ("DCompositionGetFrameId", |_, m, a| {
        let now = pictures(m);
        if a[0] as u32 > 2 || a[1] == 0 {
            return Err(INVALID);
        }
        m.cpu.write_u64(a[1], if a[0] as u32 == 2 { now.saturating_sub(1) } else { now })?;
        Ok(st::SUCCESS)
    }),
    // `DCOMPOSITION_FRAME_STATISTICS`: last frame, frame rate, current time, counter frequency, next
    // frame
    ("DCompositionGetFrameStatistics", |_, m, a| {
        if a[0] == 0 {
            return Err(INVALID);
        }
        let now = misc::counter(m);
        let last = now / PICTURE * PICTURE;
        let b = Bytes::new().u64(last).u32(HERTZ).u32(1).u64(now).u64(TICKS).u64(last + PICTURE);
        m.cpu.write(a[0], &b.0)?;
        if a[1] != 0 {
            m.cpu.write(a[1], &Bytes::new().u32(0xc100).u32(0xc100).u32(0).u32(1).0)?
        }
        Ok(st::SUCCESS)
    }),
    // `COMPOSITION_FRAME_STATS`: start, planned end and duration of a frame, then its targets
    ("DCompositionGetStatistics", |_, m, a| {
        if a[0] == 0 || a[1] == 0 {
            return Err(INVALID);
        }
        let start = known_picture(m, a[0])? * PICTURE;
        m.cpu.write(a[1], &Bytes::new().u64(start).u64(start + PICTURE).u64(PICTURE).0)?;
        if a[2] as u32 != 0 && a[3] != 0 {
            m.cpu.write(a[3], &screen().0)?
        }
        if a[4] != 0 {
            m.cpu.write_u32(a[4], 1)?
        }
        Ok(st::SUCCESS)
    }),
    ("DCompositionGetTargetStatistics", |_, m, a| {
        let n = known_picture(m, a[0])?;
        if m.cpu.read_vec(a[1], 28)? != screen().0 {
            return Err(Out::St(st::NOT_FOUND));
        }
        let b = Bytes::new().to(16).u64(PICTURE).u32(n as u32).u32(n as u32).u32(n as u32).u32(0).u64(n * PICTURE);
        m.cpu.write(a[2], &b.to(72).0)?;
        Ok(st::SUCCESS)
    }),
    ("DCompositionWaitForCompositorClock", wait_for_clock),
    ("DCompositionBoostCompositorClock", |w, m, a| {
        let pid = m.pid();
        let n = w.dcomp.boost.get(&pid).copied().unwrap_or(0);
        let n =
            if a[0] as u32 != 0 { n.saturating_add(1) } else { n.checked_sub(1).ok_or(Out::St(st::UNSUCCESSFUL))? };
        Arc::make_mut(&mut w.dcomp).boost.insert(pid, n);
        Ok(st::SUCCESS)
    }),
    ("DCompositionEnableMMCSS", |_, _, _| Ok(st::SUCCESS)),
    ("TokenManagerCreateCompositionTokenHandle", |w, m, a| {
        if a[3] == 0 || a[4] == 0 {
            return Err(INVALID);
        }
        let surface = m.cpu.read_u64(a[0])?;
        w.need(m, surface, "DxgkCompositionObject", 0)?;
        m.cpu.probe_write(a[5], 8)?;
        let o = w.new_obj(Ob::Surface(None));
        let h = w.new_handle(m, o, 3, 0);
        m.cpu.write_u64(a[5], h)?;
        Ok(st::SUCCESS)
    }),
    ("UserCreateDCompositionHwndTarget", |w, m, a| {
        let Some((h, parent)) = w.window(a[0]).map(|x| (x.hwnd, x.parent)) else {
            return refuse(w, m, st::INVALID_PARAMETER, 1400);
        };
        let place = (h, a[1] as u32);
        if a[2] == 0 || parent == 0 {
            return refuse(w, m, st::INVALID_PARAMETER, 0);
        }
        if w.dcomp.targets.contains(&place) {
            return refuse(w, m, TAKEN, 0);
        }
        m.cpu.probe_write(a[2], 8)?;
        Arc::make_mut(&mut w.dcomp).targets.insert(place);
        w.give_shared(m, Shared::Target(place.0, place.1), a[2])
    }),
    ("UserDestroyDCompositionHwndTarget", |w, m, a| {
        let Some(h) = w.window(a[0]).map(|x| x.hwnd) else { return refuse(w, m, st::UNSUCCESSFUL, 31) };
        if a[1] as u32 > 2 {
            return refuse(w, m, st::INVALID_PARAMETER, 87);
        }
        if !Arc::make_mut(&mut w.dcomp).targets.remove(&(h, a[1] as u32)) {
            return refuse(w, m, st::NOT_FOUND, 1168);
        }
        Err(Out::Raw(1))
    }),
    ("UserGetDCompositionHwndBitmap", |w, m, a| {
        let h = w.hwnd(m, a[0])?;
        if a[1] == 0 {
            return Err(Out::Raw(0));
        }
        m.cpu.probe_write(a[1], 8)?;
        w.give_shared(m, Shared::Window(h), a[1])
    }),
];

const TAKEN: u32 = 0x803e_0006;

/// `dcomp.dll` checks the last status of the thread and not the error, which some refusals do not
/// have.
fn refuse(w: &mut Windows, m: &mut Machine, status: u32, error: u32) -> R {
    let teb = w.task(m).teb;
    m.cpu.poke(teb + 0x1250, &status.to_le_bytes());
    if w.proc(m).bits == 32 {
        m.cpu.poke(teb + 0x2bf4, &status.to_le_bytes());
    }
    if error == 0 {
        Err(Out::Raw(0))
    } else {
        station::fail(w, m, error)
    }
}

fn memory(m: &mut Machine, size: u64) -> Arc<Sect> {
    let object = m.cpu.mem.new_object(size, None);
    Arc::new(Sect { size, prot: mm::READWRITE, flags: mm::SEC_COMMIT, object, node: None, path: None, image: None })
}

fn create_channel(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [number, size_at, memory_at, ..] = *a;
    if number == 0 || size_at == 0 || memory_at == 0 {
        return Err(INVALID);
    }
    let (pid, size) = (m.pid(), m.cpu.read_u64(size_at)?);
    for (at, len) in [(number, 4), (size_at, 8), (memory_at, 8)] {
        m.cpu.probe_write(at, len)?
    }
    if size > MOST_MEMORY || w.dcomp.channels.values().filter(|c| c.pid == pid).count() >= MOST_CHANNELS {
        return Err(Out::St(st::NO_MEMORY));
    }
    let size = size.next_multiple_of(PAGE);
    let mut at = 0;
    if size > 0 {
        mm::room(m)?;
        let s = memory(m, size);
        at = w.map_data(m, pid, &s, 0, 0, 0, mm::READWRITE, 0, u64::MAX)?.0
    }
    let mut c = Channel { pid, at, size, count: 1, ..Default::default() };
    c.commit(1, pictures(m) + 1);
    let s = Arc::make_mut(&mut w.dcomp);
    s.made += 1;
    let n = s.made;
    s.channels.insert(n, c.into());
    m.cpu.write_u32(number, n)?;
    m.cpu.write_u64(size_at, size)?;
    m.cpu.write_u64(memory_at, at)?;
    Ok(st::SUCCESS)
}

fn commit(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.commits_end(m);
    let now = pictures(m);
    let c = w.channel_mut(m, a[0])?;
    if a[2] == 0 {
        return Err(INVALID);
    }
    m.cpu.write(a[2], &[!c.things.gone.is_empty() as u8])?;
    if a[1] != 0 {
        m.cpu.probe_write(a[1], 4)?
    }
    c.count += 1;
    let changed = c.things.news();
    if changed || c.last == 1 || a[3] != 0 {
        c.things.committed();
        c.commit(c.count, now + 1)
    }
    let (last, next) = (c.last, c.next());
    if let Some(bell) = &mut c.bell {
        bell.1 = Some(next)
    }
    if a[1] != 0 {
        m.cpu.write_u32(a[1], last)?
    }
    if changed {
        let seen = w.channel(m, a[0])?.things.seen();
        w.draw_surfaces(m, seen)
    }
    w.commits_end(m);
    m.yield_now();
    Ok(st::SUCCESS)
}

fn known_picture(m: &mut Machine, at: u64) -> Result<u64, Out> {
    let (n, now) = (m.cpu.read_u64(at)?, pictures(m));
    if n == 0 || n > now || n + (KNOWN as u64) < now {
        Err(Out::St(st::NOT_FOUND))
    } else {
        Ok(n)
    }
}

fn screen() -> Bytes {
    let card = card::LUID as u64;
    Bytes::new().u64(card).u64(card).u32(0).u32(TARGET).u32(1)
}

fn wait_for_clock(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (n, limit) = (a[0] as u32 as u64, a[2] as u32);
    if n > MOST_WAITS {
        return Err(INVALID);
    }
    let mut ids = vec![];
    for i in 0..n {
        let h = m.cpu.read_u64(a[1] + i * 8)?;
        if h as u32 as i32 <= 0 {
            return Err(Out::St(st::INVALID_HANDLE));
        }
        ids.push(w.need_any(m, h, 0x10_0000)?)
    }
    if let Some(i) = w.try_objects(&ids, false, m.tid()) {
        return Ok(i);
    }
    let clock = when(m, pictures(m) + 1);
    let time = if limit == u32::MAX { u64::MAX } else { m.now() + limit as u64 * 1_000_000 };
    let over = w.again.filter(|x| x.late).and_then(|x| x.until);
    let begun = |t: u64| (misc::counter(m) - (m.now() - t) / 100) % PICTURE;
    if let Some(t) = over {
        return Ok(if begun(t) <= 1 { n as u32 } else { st::TIMEOUT });
    }
    Err(w.sleep_until(
        m,
        sync::Cond::Set(ids.into(), m.tid()),
        false,
        Some(clock.min(time)),
        "the next screen refresh".into(),
    ))
}
