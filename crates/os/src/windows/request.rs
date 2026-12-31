//! I/O requests to files, pipes and sockets: how they complete, wait and are canceled.

use super::file::*;
use super::*;
use pretend_keep::Keep;
use sync::Cond;

pub const CALLS: &[(&str, Call)] = &[
    ("CancelIoFile", |w, m, a| cancel(w, m, a[0], 0, a[1], true)),
    ("CancelIoFileEx", |w, m, a| cancel(w, m, a[0], a[1], a[2], false)),
    ("CancelSynchronousIoFile", cancel_sync),
];

#[derive(Clone, Copy, Debug, Keep)]
pub struct Req {
    pub file: u32,
    pub event: u32,
    pub apc: u64,
    pub context: u64,
    pub iosb: u64,
    pub to: u64,
    pub sort: Sort,
}

#[derive(Clone, Copy, Debug, Keep)]
pub enum Sort {
    Read,
    Write,
    Other,
}

#[derive(Clone, Keep)]
pub struct Io {
    pub req: Req,
    pub pid: u32,
    pub tid: u32,
    pub op: Op,
}

#[derive(Clone, Keep)]
pub enum Op {
    Read { buf: u64, len: u64, until: Option<u64> },
    Write { data: Arc<Vec<u8>>, key: u64 },
    Listen,
    Lock(locks::Lock),
    News { buf: u64, len: u64 },
    Never,
    Sock(afd::Op),
}

impl Op {
    /// What a waiting request holds, its own entry included.
    pub fn keeps(&self) -> usize {
        100 + match self {
            Op::Sock(o) => o.keeps(),
            _ => 0,
        }
    }
}

pub enum Step {
    Done(u32, u64),
    Not(Cond, String),
}

impl Windows {
    pub fn begin(
        &mut self,
        m: &mut Machine,
        file: u32,
        event: u64,
        apc: u64,
        context: u64,
        iosb: u64,
    ) -> Result<Req, Out> {
        m.cpu.probe_write(iosb, 16)?;
        let event = if event == 0 { 0 } else { self.need(m, event & !1, "Event", 2)? };
        if event != 0 {
            *kind_mut!(self, event, Ob::Event { set, .. } => set)? = false
        }
        let f = self.file_mut(file);
        f.signaled &= f.keys();
        let to = self.own_iosb(m, iosb)?;
        Ok(Req { file, event, apc, context, iosb, to, sort: Sort::Other })
    }

    /// The status block for later completion. The 64-bit layer of a 32-bit program passes its own
    /// block, which starts with a pointer to that of the program.
    pub fn own_iosb(&self, m: &mut Machine, iosb: u64) -> Result<u64, Out> {
        Ok(if self.procs[&m.pid()].bits == 32 { m.cpu.read_u64(iosb)? } else { iosb })
    }

    pub fn put_iosb(&mut self, m: &mut Machine, pid: u32, r: &Req, status: u32, info: u64, late: bool) {
        let narrow = late && self.procs.get(&pid).is_some_and(|p| p.bits == 32);
        self.inside(m, pid, |_, m| {
            if narrow {
                m.cpu.poke(r.to, &Bytes::new().u32(status).u32(info as u32).0);
            } else {
                m.cpu.poke(r.iosb, &status.to_le_bytes());
                m.cpu.poke(r.iosb + 8, &info.to_le_bytes());
            }
        })
    }

    pub fn end_io(&mut self, m: &mut Machine, r: &Req, pid: u32, tid: u32, status: u32, info: u64, late: bool) {
        // an immediate error is only reported as the result of the call
        if !late && status >> 30 == 3 && !matches!(status, st::END_OF_FILE | st::INVALID_USER_BUFFER) {
            return;
        }
        self.put_iosb(m, pid, r, status, info, late);
        if let Some(p) = self.procs.get_mut(&pid).filter(|_| status >> 30 != 3 || status == st::END_OF_FILE) {
            p.io[r.sort as usize] += 1;
            p.io[r.sort as usize + 3] += info
        }
        let Some(Ob::File(f)) = self.objs.get_mut(r.file).map(|o| &mut o.kind) else { return };
        let (port, modes) = (f.port, f.modes);
        let keys = f.keys();
        if !keys {
            f.signaled = modes & 2 == 0
        }
        if r.event != 0 {
            self.set_event(m, r.event)
        }
        if !keys {
            self.signal(m, r.file)
        }
        match port {
            Some((p, key)) if r.apc == 0 && r.context != 0 && (late || modes & 1 == 0) => {
                self.complete(m, p, iocp::Done { key, context: r.context, status, info, packet: 0 })
            }
            _ if r.apc > 1 => {
                self.queue_apc(m, tid, Apc { routine: r.apc, args: [r.context, r.to, 0], special: false })
            }
            _ => {}
        }
    }

    pub fn end_disk(&mut self, m: &mut Machine, f: &File, r: Req, status: u32, info: u64) -> u32 {
        let late = matches!(f.body, Body::Disk(_)) && !f.waits();
        let (pid, tid) = (m.pid(), m.tid());
        self.end_io(m, &r, pid, tid, status, info, late);
        if late {
            st::PENDING
        } else {
            status
        }
    }

    pub fn request(&mut self, m: &mut Machine, r: Req, op: Op) -> R {
        let (pid, tid) = (m.pid(), m.tid());
        let waits = self.objs.get(r.file).is_some_and(|o| matches!(&o.kind, Ob::File(f) if f.waits()));
        match self.step(m, &r, &op)? {
            Step::Done(s, info)
                if !waits && matches!(op, Op::Sock(afd::Op::Accept(..) | afd::Op::Connect(_, _, true))) =>
            {
                self.end_io(m, &r, pid, tid, s, info, true);
                Ok(st::PENDING)
            }
            Step::Done(s, info) => {
                self.end_io(m, &r, pid, tid, s, info, false);
                Ok(s)
            }
            Step::Not(c, on) if waits => {
                let alertable = matches!(self.ob(r.file), Some(Ob::File(f)) if f.options & 0x10 != 0);
                let until = if let Op::Read { until, .. } = op { until } else { None };
                Err(match self.sleep_until(m, c, alertable, until, on) {
                    Out::St(st::TIMEOUT) => Out::St(st::IO_TIMEOUT),
                    o => o,
                })
            }
            Step::Not(..) => {
                let op = if let Op::Write { key, .. } = op { Op::Write { data: Arc::default(), key } } else { op };
                self.keep(m, op.keeps())?;
                self.hold(r.file);
                self.hold(r.event);
                m.cpu.write_u32(r.iosb, st::PENDING)?;
                self.io.push(Io { req: r, pid, tid, op });
                self.sock_due = self.next_sock(m.now()).unwrap_or(u64::MAX);
                Ok(st::PENDING)
            }
        }
    }

    fn step(&mut self, m: &mut Machine, r: &Req, op: &Op) -> Result<Step, Out> {
        let Some(Ob::File(f)) = self.ob(r.file) else { return Ok(Step::Done(st::FILE_CLOSED, 0)) };
        match (op, &f.body) {
            (Op::Never, _) => Ok(Step::Not(Cond::Never, "an operation that never completes".into())),
            (Op::Lock(l), _) => self.take_lock(r.file, *l),
            (Op::News { buf, len }, _) => self.take_news(m, r.file, *buf, *len),
            (Op::Sock(o), _) => afd::step(self, m, r, o),
            (Op::Read { buf, len, .. }, Body::Pipe(e)) => pipe::read(self, m, *e, *buf, *len),
            (Op::Write { data, key }, Body::Pipe(e)) => pipe::write(self, m, *e, data, *key),
            (Op::Listen, Body::Pipe(e)) => pipe::listen(self, m, *e),
            (Op::Read { buf, len, until }, Body::Mailslot { slot, .. }) => {
                pipe::read_mailslot(self, m, *slot, *buf, *len, *until)
            }
            _ => Ok(Step::Done(st::INVALID_DEVICE_REQUEST, 0)),
        }
    }

    pub fn poll_io(&mut self, m: &mut Machine) {
        let mut again = !self.io.is_empty();
        while again {
            again = false;
            for i in 0..self.io.len() {
                let io = self.io[i].clone();
                let r = self.inside(m, io.pid, |w, m| w.step(m, &io.req, &io.op));
                let (s, info) = match r {
                    Ok(Step::Not(..)) => continue,
                    Ok(Step::Done(s, i)) => (s, i),
                    Err(Out::St(s)) => (s, 0),
                    Err(_) => (st::ACCESS_VIOLATION, 0),
                };
                self.io.remove(i);
                self.finish_io(m, &io, s, info);
                again = !self.io.is_empty();
                break;
            }
        }
    }

    fn finish_io(&mut self, m: &mut Machine, io: &Io, s: u32, info: u64) {
        if self.procs.get(&io.pid).is_some_and(|p| p.exit.is_none()) {
            self.end_io(m, &io.req, io.pid, io.tid, s, info, true)
        }
        self.unref(m, io.req.file);
        self.unref(m, io.req.event)
    }

    pub fn cancel_io(&mut self, m: &mut Machine, which: impl Fn(&Io) -> bool) -> usize {
        self.cut_io(m, which, st::CANCELLED)
    }

    pub fn cut_io(&mut self, m: &mut Machine, which: impl Fn(&Io) -> bool, status: u32) -> usize {
        let (gone, stay): (Vec<Io>, Vec<Io>) = std::mem::take(&mut self.io).into_iter().partition(which);
        self.io = stay;
        let mut room = false;
        for io in &gone {
            if let (Op::Write { key, .. }, Some(Ob::File(f))) = (&io.op, self.ob(io.req.file)) {
                if let Body::Pipe(e) = f.body {
                    self.unwrite(m, e.pipe, *key);
                    room = true
                }
            }
            self.finish_io(m, io, status, 0)
        }
        if room {
            self.poll_io(m)
        }
        gone.len()
    }
}

fn cancel(w: &mut Windows, m: &mut Machine, h: u64, which: u64, iosb: u64, own: bool) -> R {
    m.cpu.probe_write(iosb, 16)?;
    let (id, _) = w.file(m, h, 0)?;
    let tid = m.tid();
    let n = w.cancel_io(m, |io| {
        io.req.file == id && (which == 0 || io.req.iosb == which || io.req.to == which) && (!own || io.tid == tid)
    });
    let s = if n == 0 && !own { st::NOT_FOUND } else { st::SUCCESS };
    m.cpu.write(iosb, &Bytes::new().u64(s as u64).u64(0).0)?;
    Ok(s)
}

fn cancel_sync(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    m.cpu.probe_write(a[2], 16)?;
    let tid = w.thread(m, a[0], 1)?;
    let s = if w.cancel_wait(m, tid) { st::SUCCESS } else { st::NOT_FOUND };
    m.cpu.write(a[2], &Bytes::new().u64(s as u64).u64(0).0)?;
    Ok(s)
}
