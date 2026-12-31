//! I/O completion ports, and the worker factories behind the thread pool.

use super::*;
use pretend_keep::Keep;
use sync::{Cond, Kind, Waiting};

pub const POOL: &str = "thread pool work";
const MOST_DONE: usize = 1 << 18;

pub const CALLS: &[(&str, Call)] = &[
    ("CreateIoCompletion", create_port),
    ("OpenIoCompletion", |w, m, a| w.open(m, a, "IoCompletion")),
    ("SetIoCompletion", set_completion),
    ("SetIoCompletionEx", |w, m, a| {
        set_completion(w, m, &[a[0], a[2], a[3], a[4], a[5], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    }),
    ("RemoveIoCompletion", remove_completion),
    ("RemoveIoCompletionEx", remove_completions),
    ("QueryIoCompletion", query_completion),
    ("CreateWaitCompletionPacket", create_packet),
    ("AssociateWaitCompletionPacket", associate_packet),
    ("CancelWaitCompletionPacket", cancel_packet),
    ("CreateWorkerFactory", create_factory),
    ("SetInformationWorkerFactory", set_factory),
    ("QueryInformationWorkerFactory", |_, _, a| {
        unknown(format!("unsupported worker factory information class {}", a[1] as u32))
    }),
    ("ShutdownWorkerFactory", shutdown_factory),
    ("ReleaseWorkerFactoryWorker", release_worker),
    ("WorkerFactoryWorkerReady", |w, m, a| {
        let id = w.handle(m, a[0])?.obj;
        let f = Arc::make_mut(kind_mut!(w, id, Ob::Factory(f) => f)?);
        f.starting = f.starting.saturating_sub(1);
        Ok(st::SUCCESS)
    }),
    ("WaitForWorkViaWorkerFactory", wait_for_work),
];

#[derive(Clone, Copy, Default, Debug, Keep)]
pub struct Done {
    pub key: u64,
    pub context: u64,
    pub status: u32,
    pub info: u64,
    pub packet: u32,
}

#[derive(Clone, Default, Keep)]
pub struct Iocp {
    pub queue: VecDeque<Done>,
}

#[derive(Clone, Keep)]
pub struct Armed {
    pub port: u32,
    pub target: u32,
    pub done: Done,
    pub order: u64,
}

#[derive(Clone, Keep)]
pub struct Factory {
    pub port: u32,
    pub pid: u32,
    pub start: u64,
    pub context: u64,
    pub stack: (u64, u64),
    pub max: u32,
    pub min: u32,
    pub threads: u32,
    pub wanted: u32,
    pub idle: Option<u64>,
    pub over: bool,
    pub coming: u32,
    pub starting: u32,
    pub loader: bool,
}

impl Windows {
    pub fn complete(&mut self, m: &mut Machine, port: u32, d: Done) {
        if let Ok(p) = kind_mut!(self, port, Ob::Iocp(p) => p) {
            if p.queue.len() >= MOST_DONE {
                return self.partial(m, "a completion port holds more than 262,144 messages, further ones are lost");
            }
            Arc::make_mut(p).queue.push_back(d);
            m.yield_now();
            self.wake_queue(m, port)
        }
        let users: Vec<u32> = self
            .factories
            .iter()
            .copied()
            .filter(|f| matches!(self.ob(*f), Some(Ob::Factory(f)) if f.port == port))
            .collect();
        for f in users {
            self.more_workers(m, f)
        }
    }

    pub fn packet_done(&mut self, m: &mut Machine, id: u32) {
        self.armed.remove(&id);
        let Ok(p) = kind_mut!(self, id, Ob::Packet(p) => p.take()) else { return };
        if let Some(p) = p {
            self.complete(m, p.port, p.done);
            self.unref(m, p.target);
            self.unref(m, p.port);
        }
    }

    fn more_workers(&mut self, m: &mut Machine, id: u32) {
        let Ok(f) = kind_of!(self, id, Ob::Factory(f) => f.clone()) else { return };
        let queued = kind_of!(self, f.port, Ob::Iocp(p) => p.queue.len()).unwrap_or(0);
        let work = queued + f.wanted as usize;
        let free = self.tasks.values().filter(|t| {
            t.wait
                .as_ref()
                .is_some_and(|w| w.done.is_none() && matches!(w.kind, Kind::Again(Cond::Factory(x)) if x == id))
        });
        let free = free.count() + f.coming as usize;
        if f.over
            || work <= free && f.threads >= f.min
            || f.threads >= f.max
            || self.procs.get(&f.pid).is_none_or(|p| p.exit.is_some())
        {
            return;
        }
        if self
            .new_thread(
                m,
                f.pid,
                &thread::Spec {
                    start: f.start,
                    arg: f.context,
                    reserve: f.stack.0,
                    commit: f.stack.1,
                    flags: (f.loader as u16) << 13,
                    ..Default::default()
                },
            )
            .is_ok()
        {
            if let Ok(f) = kind_mut!(self, id, Ob::Factory(f) => f) {
                let f = Arc::make_mut(f);
                f.threads += 1;
                f.coming += 1;
                f.starting += 1;
            }
        }
    }

    pub fn port_closed(&mut self, m: &mut Machine, port: u32) {
        let waits = |t: &Task| matches!(t.wait.as_deref(), Some(Waiting { kind: Kind::Again(Cond::Port(p)), done: None, .. }) if *p == port);
        for tid in self.tasks.values().filter(|t| waits(t)).map(|t| t.tid).collect::<Vec<_>>() {
            self.wake(m, tid, st::ABANDONED)
        }
    }
}

fn create_port(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.create(m, a, |_| Ob::Iocp(Default::default()))
}

fn set_completion(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.need(m, a[0], "IoCompletion", 2)?;
    kind_of!(w, id, Ob::Iocp(_) => ())?;
    w.complete(m, id, Done { key: a[1], context: a[2], status: a[3] as u32, info: a[4], packet: 0 });
    Ok(st::SUCCESS)
}

fn packed(d: &Done) -> Vec<u8> {
    Bytes::new().u64(d.key).u64(d.context).u64(d.status as u64).u64(d.info).0
}

fn remove_completion(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let until = timeout(m, a[4])?;
    let id = w.need(m, a[0], "IoCompletion", 2)?;
    for (at, n) in [(a[1], 8), (a[2], 8), (a[3], 16)] {
        m.cpu.probe_write(at, n)?;
    }
    if let Some(d) = kind_mut!(w, id, Ob::Iocp(p) => Arc::make_mut(p).queue.pop_front())? {
        m.cpu.write_u64(a[1], d.key)?;
        m.cpu.write_u64(a[2], d.context)?;
        m.cpu.write(a[3], &packed(&d)[16..])?;
        return Ok(st::SUCCESS);
    }
    Err(w.sleep_until(m, Cond::Port(id), false, until, "a completion port".into()))
}

fn remove_completions(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, list, count, removed, limit, alertable, ..] = *a;
    let until = timeout(m, limit)?;
    let id = w.need(m, h, "IoCompletion", 2)?;
    let n = (count as u32 as usize).min(1 << 16);
    if n == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    m.cpu.probe_write(list, 32)?;
    m.cpu.probe_write(removed, 4)?;
    let have = kind_of!(w, id, Ob::Iocp(p) => p.queue.len())?.min(n);
    if have == 0 {
        return Err(w.sleep_until(m, Cond::Port(id), alertable as u8 != 0, until, "a completion port".into()));
    }
    m.cpu.probe_write(list, have * 32)?;
    let q: Vec<Done> = kind_mut!(w, id, Ob::Iocp(p) => Arc::make_mut(p).queue.drain(..have).collect())?;
    let b: Vec<u8> = q.iter().flat_map(packed).collect();
    m.cpu.write(list, &b)?;
    m.cpu.write_u32(removed, have as u32)?;
    Ok(st::SUCCESS)
}

fn query_completion(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    sync::simple(a, 1, 4)?;
    let id = w.need(m, a[0], "IoCompletion", 1)?;
    let n = kind_of!(w, id, Ob::Iocp(p) => p.queue.len())?;
    give(m, a[2], a[3], a[4], &(n as u32).to_le_bytes())
}

fn create_packet(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    w.create(m, a, |_| Ob::Packet(None))
}

fn associate_packet(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [packet, port, target, key, context, status, info, already, ..] = *a;
    let p = w.need(m, packet, "WaitCompletionPacket", 1)?;
    let port = w.handle(m, port)?.obj;
    let target = w.need_any(m, target, 0x100000)?;
    kind_of!(w, port, Ob::Iocp(_) => ())?;
    if kind_of!(w, p, Ob::Packet(x) => x.is_some())? {
        return Err(Out::St(st::INVALID_PARAMETER_1));
    }
    if already != 0 {
        m.cpu.probe_write(already, 1)?;
    }
    w.order += 1;
    let done = Done { key, context, status: status as u32, info, packet: p };
    let order = w.order;
    *kind_mut!(w, p, Ob::Packet(x) => x)? = Some(Arc::new(Armed { port, target, done, order }));
    w.hold(port);
    w.hold(target);
    w.armed.insert(p);
    let set = w.is_set(target, 0);
    if set {
        w.take(target, 0);
        w.packet_done(m, p)
    }
    if already != 0 {
        m.cpu.write(already, &[set as u8])?;
    }
    Ok(st::SUCCESS)
}

fn cancel_packet(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.need(m, a[0], "WaitCompletionPacket", 1)?;
    if let Some(x) = kind_mut!(w, id, Ob::Packet(p) => p.take())? {
        w.armed.remove(&id);
        w.unref(m, x.port);
        w.unref(m, x.target);
        return Ok(st::SUCCESS);
    }
    let queued = w.objs.iter().find(|(_, o)| matches!(&o.kind, Ob::Iocp(p) if p.queue.iter().any(|d| d.packet == id)));
    let Some(port) = queued.map(|x| x.0) else { return Ok(st::CANCELLED) };
    if a[1] as u8 == 0 {
        return Ok(st::PENDING);
    }
    kind_mut!(w, port, Ob::Iocp(p) => Arc::make_mut(p).queue.retain(|d| d.packet != id))?;
    Ok(st::SUCCESS)
}

fn create_factory(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [_, _, _, port, process, start, context, max, reserve, commit, ..] = *a;
    let port = w.handle(m, port)?.obj;
    kind_of!(w, port, Ob::Iocp(_) => ())?;
    let p = w.handle(m, process)?.obj;
    let pid = kind_of!(w, p, Ob::Process(p) => *p)?;
    let max = if max as u32 == 0 { 500 } else { max as u32 };
    let r = w.create(m, a, |_| {
        let stack = (reserve, commit);
        Ob::Factory(Arc::new(Factory {
            port,
            pid,
            start,
            context,
            stack,
            max,
            min: 0,
            threads: 0,
            wanted: 0,
            idle: None,
            over: false,
            coming: 0,
            starting: 0,
            loader: false,
        }))
    })?;
    w.hold(port);
    let h = m.cpu.read_u64(a[0])?;
    let id = w.handle(m, h)?.obj;
    w.factories.insert(id);
    Ok(r)
}

fn set_factory(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.handle(m, a[0])?.obj;
    let n = if a[3] as u32 >= 8 { 8 } else { 4 };
    let v = if a[1] as u32 == 3 || a[1] as u32 >= 6 { m.cpu.read_u32(a[2])? as u64 } else { m.cpu.read_n(a[2], n)? };
    let f = Arc::make_mut(kind_mut!(w, id, Ob::Factory(f) => f)?);
    match a[1] as u32 {
        2 => f.idle = Some((v as i64).unsigned_abs().saturating_mul(100)),
        4 => f.min = v as u32,
        5 => f.max = v as u32,
        13 if v <= 1 => f.loader = v == 1,
        9 if v == 1 && f.threads >= f.max => return Err(Out::St(st::TOO_MANY_THREADS)),
        // scheduling hints, which affect when threads are created but not what they do
        0 | 1 | 3 | 6 | 8..=12 | 14 | 15 => {}
        c => return unknown(format!("unsupported worker factory setting {c} = {v:#x}")),
    }
    let few = f.min.min(f.max).saturating_sub(f.threads);
    for _ in 0..few.clamp(1, 512) {
        w.more_workers(m, id)
    }
    Ok(st::SUCCESS)
}

fn release_worker(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.handle(m, a[0])?.obj;
    Arc::make_mut(kind_mut!(w, id, Ob::Factory(f) => f)?).wanted += 1;
    w.more_workers(m, id);
    m.yield_now();
    Ok(st::SUCCESS)
}

fn shutdown_factory(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.handle(m, a[0])?.obj;
    // ready workers have counted themselves, starting ones will only decrement the count, so they
    // are added here
    let starting = kind_of!(w, id, Ob::Factory(f) => if f.over { 0 } else { f.starting })?;
    if a[1] != 0 {
        m.cpu.probe_write(a[1], 4)?;
        let n = m.cpu.read_u32(a[1])?;
        m.cpu.write_u32(a[1], n.wrapping_add(starting))?
    }
    Arc::make_mut(kind_mut!(w, id, Ob::Factory(f) => f)?).over = true;
    m.yield_now();
    Ok(st::SUCCESS)
}

fn wait_for_work(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, list, count, returned, more, ..] = *a;
    let id = w.handle(m, h)?.obj;
    let n = (count as u32 as usize).clamp(1, 1 << 12);
    m.cpu.probe_write(list, 32)?;
    m.cpu.probe_write(returned, 4)?;
    let first = w.again.is_none();
    if first && more != 0 && m.cpu.read_u32(more + 20)? & 1 != 0 {
        let mut a: A = Default::default();
        a[..3].copy_from_slice(&[m.cpu.read_u64(more + 8)?, m.cpu.read_u32(more + 16)? as u64, m.cpu.read_u64(more)?]);
        port::send(w, m, &a)?;
    }
    let f = Arc::make_mut(kind_mut!(w, id, Ob::Factory(f) => f)?);
    if first {
        f.coming = f.coming.saturating_sub(1)
    }
    if f.over {
        f.threads = f.threads.saturating_sub(1);
        return Ok(st::ABANDONED);
    }
    let (port, idle, min) = (f.port, f.idle, f.min);
    let have = kind_of!(w, port, Ob::Iocp(p) => p.queue.len())?.min(n);
    if have > 0 {
        m.cpu.probe_write(list, have * 32)?;
        let q: Vec<Done> = kind_mut!(w, port, Ob::Iocp(p) => Arc::make_mut(p).queue.drain(..have).collect())?;
        let b: Vec<u8> = q.iter().flat_map(packed).collect();
        m.cpu.write(list, &b)?;
        m.cpu.write_u32(returned, have as u32)?;
        return Ok(st::SUCCESS);
    }
    let f = Arc::make_mut(kind_mut!(w, id, Ob::Factory(f) => f)?);
    if f.wanted > 0 {
        // an empty packet makes the worker look into the pool's own queue
        f.wanted -= 1;
        m.cpu.write(list, &[0; 32])?;
        m.cpu.write_u32(returned, 1)?;
        return Ok(st::SUCCESS);
    }
    let until = idle.filter(|_| f.threads > min).map(|i| m.now().saturating_add(i));
    let out = w.sleep_until(m, Cond::Factory(id), true, until, POOL.into());
    if let Out::St(st::TIMEOUT) = out {
        let f = Arc::make_mut(kind_mut!(w, id, Ob::Factory(f) => f)?);
        f.threads = f.threads.saturating_sub(1)
    }
    Err(out)
}
