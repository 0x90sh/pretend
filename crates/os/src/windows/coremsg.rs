//! Kernel support for CoreMessaging: a completion port attached to the message queue of a thread,
//! and the registrar where programs find each other. Packets are linked into a list in the thread
//! block and announced once with message 0x60.

use super::callback::{act, num, Step};
use super::iocp::Done;
use super::station::{fail, INVALID_PARAMETER};
use super::*;
use pretend_keep::Keep;

pub const CALLS: &[(&str, Call)] = &[
    ("UserInitThreadCoreMessagingIocp2", init),
    ("UserDrainThreadCoreMessagingCompletions2", drain),
    ("UserScheduleDispatchNotification", schedule),
];

pub const WORK: u32 = 0x60;
pub const HANDLED: u64 = 0x8000_0000;
const LISTS: u64 = 0x9e8;
const NOT_REGISTERED: u32 = 5;

#[derive(Clone, Keep)]
pub struct QueuePort {
    pub port: u32,
    handle: u64,
    windows: [u32; 2],
}

fn init(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    let tid = m.tid();
    if w.win.windows[&h].tid != tid {
        return unknown("a port for the queue of another thread is not supported");
    }
    m.cpu.probe_write(a[1], 4)?;
    let there = |w: &Windows, h: u32| h != 0 && w.win.windows.contains_key(&h);
    let mut p = match w.queue(m).port.clone() {
        Some(p) => p,
        None => {
            let port = w.new_obj(Ob::Iocp(Default::default()));
            w.hold(port);
            QueuePort { port, handle: w.new_handle(m, port, 0x1f_0003, 0), windows: [0; 2] }
        }
    };
    let free = p.windows.iter().position(|x| !there(w, *x));
    let Some(i) = free.filter(|_| !p.windows.contains(&h)) else { return fail(w, m, INVALID_PARAMETER) };
    p.windows[i] = h;
    let handle = p.handle;
    w.queue(m).port = Some(p);
    m.cpu.write_u32(a[1], i as u32)?;
    Err(Out::Raw(handle))
}

fn fetch(w: &mut Windows, m: &mut Machine) -> Option<(QueuePort, Vec<Step>, bool)> {
    let p = w.queue(m).port.clone()?;
    let main = p.windows[0];
    if !w.win.windows.contains_key(&main) {
        return None;
    }
    let all: Vec<Done> = match kind_mut!(w, p.port, Ob::Iocp(x) => x) {
        Ok(x) if !x.queue.is_empty() => std::mem::take(&mut Arc::make_mut(x).queue).into(),
        _ => return None,
    };
    let lists = m.cpu.read_u64(w.task(m).teb + LISTS).unwrap_or(0);
    let (mut steps, mut news) = (vec![], false);
    for d in all {
        let error = if d.context != 0 {
            Some((8, d.context))
        } else if lists == 0 {
            Some((3, 0))
        } else {
            news = true;
            let head = lists + 8;
            let hang = |m: &mut Machine| -> Result<(), Out> {
                let next = m.cpu.read_u64(head)?;
                m.cpu.probe_write(d.key, 8)?;
                m.cpu.write_u64(d.key, next)?;
                Ok(m.cpu.write_u64(head, d.key)?)
            };
            hang(m).is_err().then_some((4, 0))
        };
        if let Some((what, more)) = error {
            let to = if what == 8 { &p.windows[..] } else { &p.windows[..1] };
            steps.extend(to.iter().filter(|h| w.win.windows.contains_key(h)).map(|h| num(*h, WORK, what, more)))
        }
    }
    Some((p, steps, news))
}

fn drain(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    if w.queue(m).port.as_ref().is_none_or(|p| !p.windows.contains(&h)) {
        return fail(w, m, NOT_REGISTERED);
    }
    let Some((p, mut steps, news)) = fetch(w, m) else { return Err(Out::Raw(1)) };
    if news && p.windows[0] != h {
        w.post_to(m, m.tid(), p.windows[0], WORK, 1, 0);
    }
    if steps.is_empty() {
        return Err(Out::Raw(1));
    }
    steps.push(act(
        window_step!(|w, m, _| {
            w.set_value(m, 1);
            Ok(())
        }),
        &[],
    ));
    w.run_steps(m, steps)
}

fn schedule(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let h = w.hwnd(m, a[0])?;
    let (tid, pid) = (w.win.windows[&h].tid, w.win.windows[&h].pid);
    if pid != m.pid() {
        return unknown("a notification for the queue of another program is not supported");
    }
    w.tell_window(m, tid, h, WORK);
    Err(Out::Raw(2))
}

impl Windows {
    pub fn queue_packets(&mut self, m: &mut Machine) -> Option<Vec<Step>> {
        let (p, steps, news) = fetch(self, m)?;
        if news {
            self.post_to(m, m.tid(), p.windows[0], WORK, 1, 0);
        }
        (!steps.is_empty()).then_some(steps)
    }

    pub fn wake_queue(&mut self, m: &mut Machine, port: u32) {
        let of = self.win.queues.iter().find(|q| q.1.port.as_ref().is_some_and(|p| p.port == port)).map(|q| *q.0);
        if let Some(tid) = of {
            self.bump(m, tid, 0)
        }
    }
}

const NOBODY: u32 = 9;

#[derive(Clone, Default, Keep)]
pub struct Registrar {
    links: u32,
    of: BTreeMap<u32, u32>,
}

/// Answers a message to the registrar. Both directions have ten words in front (the sixth is the
/// message number, the ninth the length), then the number of words that follow, the call number, and
/// the parts with their lengths.
pub fn registrar(w: &mut Windows, m: &mut Machine, b: &[u8]) -> Result<Vec<u8>, Out> {
    let at = |i: usize| b.get(i..i + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    let (number, call) = (at(0x14), at(0x2c) >> 16);
    let len = at(0x30) as usize;
    let first = b.get(0x34..0x34 + len.min(0x1000)).unwrap_or_default();
    let name = from_wide(first);
    let name = name.trim_end_matches('\0');
    let part = |o: Bytes, words: &[u32]| words.iter().fold(o.u32(words.len() as u32 * 4), |o, x| o.u32(*x));
    let (answer, parts) = match call {
        1 => {
            w.registrar.links += 1;
            let n = w.registrar.links;
            let own = w.registrar.of.entry(m.pid()).or_insert(0);
            *own += 1;
            let own = *own * 2 - 1;
            (4, part(part(part(part(Bytes::new(), &[0]), &[n, 0]), &[0; 4]), &[own]))
        }
        // look up, locate or connect to a name. No name is ever registered here, and unlike the "not
        // yet" of a real registrar a refusal lets the program continue instead of waiting forever
        0xc | 0x17 | 0x18 => {
            m.event(What::Process { text: format!("looks up {name} through CoreMessaging").into() });
            if call != 0xc {
                w.partial(m, "programs cannot find each other through CoreMessaging, nothing is registered there")
            }
            match call {
                0xc => (0xf, part(part(Bytes::new(), &[NOBODY]).u32(1).u32(0), &[0; 10])),
                0x17 => (0x1d, part(part(part(part(Bytes::new(), &[NOBODY]), &[0]), &[0; 2]), &[0; 4]).u32(0)),
                _ => (0x1e, part(Bytes::new(), &[NOBODY])),
            }
        }
        0xe => (0, part(Bytes::new(), &[0])),
        _ => {
            let hex: Vec<String> = b.iter().skip(0x28).take(96).map(|x| format!("{x:02x}")).collect();
            return unknown(format!("unsupported call {call:#x} to the CoreMessaging registrar: {}", hex.join(" ")));
        }
    };
    let size = parts.0.len() as u32 + 8;
    let head = Bytes::new().u64(0).u64(0).u32(0).u32(number).u32(0x1_0000).u32(0).u32(size).u32(0);
    Ok(head.u32(size / 4).u32(answer << 16).raw(&parts.0).0)
}
