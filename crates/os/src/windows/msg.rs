//! Message queues of threads, sending between threads, and timers.

use super::callback::{act, num, Act, Data, Mail, Sender, Step};
use super::hook::{hook_message, wh};
use super::input::Input;
use super::raster::Rect;
use super::sync::Cond;
use super::*;
use pretend_keep::Keep;

/// `QS_*` bits, as returned by `GetQueueStatus`.
pub const KEY: u32 = 1;
pub const MOVED: u32 = 2;
pub const MOUSE: u32 = 4;
pub const POSTED: u32 = 8;
pub const TIMER: u32 = 0x10;
pub const PAINT: u32 = 0x20;
pub const SENT: u32 = 0x40;
const HOT_KEY: u32 = 0x80;
const ALL_POSTED: u32 = 0x100;
const RAW: u32 = 0x400;
fn posted_bits(msg: u32) -> u32 {
    match msg {
        0xff => RAW,
        0x312 => HOT_KEY,
        _ => POSTED | ALL_POSTED,
    }
}

const MOST_POSTED: usize = 10_000;
const INFO_LEN: u32 = 0x30;

#[derive(Clone, Debug, Default, Keep)]
pub struct Msg {
    pub hwnd: u32,
    pub msg: u32,
    pub wparam: u64,
    pub lparam: u64,
    pub time: u32,
    pub at: [i32; 2],
    pub typed: u64,
    pub extra: u64,
}

impl Msg {
    pub fn bytes(&self) -> Vec<u8> {
        let b = Bytes::new().u64(self.hwnd as u64).u64(self.msg as u64).u64(self.wparam).u64(self.lparam);
        b.u32(self.time).u32(self.at[0] as u32).u32(self.at[1] as u32).u32(0).0
    }

    pub fn read(m: &mut Machine, at: u64) -> Result<Msg, Out> {
        let b = m.cpu.read_vec(at, 0x2c)?;
        let n = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        let d = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        Ok(Msg {
            hwnd: d(0),
            msg: d(8),
            wparam: n(16),
            lparam: n(24),
            time: d(32),
            at: [d(36) as i32, d(40) as i32],
            typed: 0,
            extra: 0,
        })
    }
}

#[derive(Clone, Debug, Keep)]
pub enum How {
    Waits,
    No,
    Calls(u64, u64),
    Result(u64),
    Asked,
    Input,
    Front,
    Behind,
    Show(u32),
    Event(u32),
}

#[derive(Clone, Debug, Keep)]
pub struct Sent {
    number: u64,
    pub from: u32,
    mail: Mail,
    pub how: How,
    pub replied: bool,
}

#[derive(Clone, Default, Keep)]
pub struct Queue {
    pub tid: u32,
    pub pid: u32,
    info: u32,
    pub posted: VecDeque<Msg>,
    sent: VecDeque<Sent>,
    pub input: VecDeque<Input>,
    pub handled: Vec<Sent>,
    answers: BTreeMap<u64, (u64, Arc<[u8]>)>,
    pub quit: Option<u32>,
    changed: u32,
    pub count: u64,
    pub last: (u32, [i32; 2], u64),
    pub typed: Option<(u8, char)>,
    pub hooks: Vec<u32>,
    pub eaten: bool,
    pub open_menu: Option<menu_loop::Open>,
    pub ime: u32,
    pub context: u32,
    pub no_input: bool,
    pub services: bool,
    pub menu_value: u64,
    asked: (u32, Vec<Rect>, u32),
    pub port: Option<coremsg::QueuePort>,
}

impl Queue {
    pub fn draws_never(&self) -> bool {
        self.asked.2 >= 20
    }

    pub fn has_drawn(&mut self, h: u32) {
        if self.asked.0 == h {
            self.asked = Default::default()
        }
    }

    pub fn forget(&mut self, h: u32) {
        if self.ime == h {
            self.ime = 0
        }
        self.posted.retain(|p| p.hwnd != h);
        self.input.retain(|i| i.window() != h)
    }
}

const BREATH: u64 = 15_000_000;

#[derive(Clone, Debug, Keep)]
pub struct Timer {
    pub hwnd: u32,
    pub tid: u32,
    pub id: u64,
    pub proc: u64,
    pub period: u64,
    pub due: u64,
    pub ready: bool,
    pub system: bool,
}

#[derive(Clone, Copy)]
struct Filter {
    hwnd: u32,
    min: u32,
    max: u32,
    bits: u32,
}

const THREAD_ONLY: u32 = u32::MAX;

pub enum Found {
    Msg(Msg),
    First(Vec<Step>),
    Nothing,
}

impl Windows {
    pub fn queue(&mut self, m: &Machine) -> &mut Queue {
        self.queue_of(m.tid())
    }

    pub fn queue_of(&mut self, tid: u32) -> &mut Queue {
        let pid = self.tasks.get(&tid).map_or(0, |t| t.pid);
        let q = self.win().queues.entry(tid).or_default();
        (q.tid, q.pid) = (tid, pid);
        q
    }

    pub fn ticks(&self, m: &Machine) -> u32 {
        (m.now() / 1_000_000) as u32
    }

    pub fn bump(&mut self, m: &mut Machine, tid: u32, bits: u32) {
        if let Some(q) = self.win().queues.get_mut(&tid) {
            q.changed |= bits;
            q.count += 1
        }
        self.show_queue(m, tid)
    }

    pub fn wake_bits(&self, tid: u32) -> u32 {
        let Some(q) = self.win.queues.get(&tid) else { return 0 };
        let mut b = q.input.iter().fold(0, |b, i| b | i.bits());
        b |= q.posted.iter().fold(0, |b, p| b | posted_bits(p.msg));
        if q.quit.is_some() {
            b |= POSTED | ALL_POSTED
        }
        if !q.sent.is_empty() {
            b |= SENT
        }
        if self.win.timers.iter().any(|t| t.tid == tid && t.ready) {
            b |= TIMER
        }
        if self.next_paint(tid, 0).is_some() {
            b |= PAINT
        }
        b
    }

    pub fn show_queue(&mut self, m: &mut Machine, tid: u32) {
        let Some(at) = self.win.queues.get(&tid).map(|q| q.info).filter(|at| *at != 0) else { return };
        let wake = self.wake_bits(tid);
        let hooked = self.win.hooks.iter().any(|h| h.tid == tid || h.tid == 0);
        let (focus, active) = self.see_hands(tid).map_or((0, 0), |h| (h.focus, h.active));
        let q = &self.win.queues[&tid];
        // bit 0 makes user32 enter the kernel for every PeekMessage
        let flags = 1 | if q.handled.is_empty() { 0 } else { 2 } | if hooked { 4 } else { 0 };
        let b = Bytes::new().u32(flags).u32(q.changed).u32(wake).to(0x20).u64(focus as u64).u64(active as u64);
        self.heap_write(m, at, &b.0)
    }

    pub fn queue_info(&mut self, m: &mut Machine) -> u32 {
        if self.queue(m).info == 0 {
            let at = self.heap_take(INFO_LEN).unwrap_or(0);
            self.queue(m).info = at;
            self.show_queue(m, m.tid())
        }
        self.queue(m).info
    }

    pub fn send_mail(&mut self, m: &mut Machine, mail: &Mail) -> Result<(), Out> {
        self.set_value(m, 0);
        self.frame(m).back = Arc::new([]);
        let Some(win) = self.win.windows.get(&mail.to) else { return Ok(()) };
        let tid = win.tid;
        if win.console.is_some() {
            let v = console::hear(self, m, mail);
            self.set_value(m, v);
            return Ok(());
        }
        if tid == m.tid() {
            return self.call_window(m, mail);
        }
        if tid == 0 || self.tasks.get(&tid).is_none_or(|t| t.ended) {
            return Ok(());
        }
        let number = self.send_away(m, tid, mail.clone(), How::Waits);
        let until = self.frame(m).until.unwrap_or(u64::MAX);
        self.next(m, vec![act(window_step!(answer), &[number, until, tid as u64, mail.msg as u64, mail.to as u64])]);
        Ok(())
    }

    pub fn send_away(&mut self, m: &mut Machine, tid: u32, mail: Mail, how: How) -> u64 {
        self.order += 1;
        let number = self.order;
        self.queue(m);
        self.queue_of(tid).sent.push_back(Sent { number, from: m.tid(), mail, how, replied: false });
        self.bump(m, tid, SENT);
        m.yield_now();
        number
    }

    fn give_answer(&mut self, m: &mut Machine, s: Sent, value: u64, back: Arc<[u8]>) {
        match s.how {
            How::Waits => {
                if let Some(q) = self.win().queues.get_mut(&s.from) {
                    q.answers.insert(s.number, (value, back));
                }
                self.bump(m, s.from, 0)
            }
            How::Asked => {
                self.win().asked.insert(s.number, (value, back));
            }
            How::Input => self.hook_has_seen(m, s.number, value),
            How::Calls(proc, data) if self.tasks.get(&s.from).is_some_and(|t| !t.ended) => {
                let mail = Mail { to: s.mail.to, msg: s.mail.msg, wparam: data, data: Data::Num(value) };
                self.send_away(m, s.from, mail, How::Result(proc));
            }
            _ => {}
        }
    }

    pub fn tell_window(&mut self, m: &mut Machine, tid: u32, to: u32, msg: u32) {
        self.order += 1;
        let mail = Mail { to, msg, wparam: 0, data: Data::Num(0) };
        let number = self.order;
        self.queue_of(tid).sent.push_back(Sent { number, from: 0, mail, how: How::No, replied: false });
        self.bump(m, tid, SENT);
        m.yield_now()
    }

    pub fn ask_window(&mut self, m: &mut Machine, tid: u32, mail: Mail) -> u64 {
        self.order += 1;
        let number = self.order;
        self.queue_of(tid).sent.push_back(Sent { number, from: 0, mail, how: How::Asked, replied: false });
        self.bump(m, tid, SENT);
        number
    }

    fn sleep_for_input(&mut self, m: &mut Machine, limit: Option<u64>) -> Out {
        let (tid, count) = (m.tid(), self.queue(m).count);
        if !self.proc(m).idle {
            self.proc(m).idle = true
        }
        self.sleep_until(m, Cond::Queue(tid, count), false, limit, "a message".into())
    }

    pub fn has_sent(&mut self, m: &Machine) -> bool {
        !self.queue(m).sent.is_empty()
    }

    pub fn post_to(&mut self, m: &mut Machine, tid: u32, hwnd: u32, msg: u32, wparam: u64, lparam: u64) -> bool {
        if self.tasks.get(&tid).is_none_or(|t| t.ended) {
            return false;
        }
        let (time, at) = (self.ticks(m), self.win.cursor);
        let q = self.queue_of(tid);
        if q.posted.len() >= MOST_POSTED {
            return false;
        }
        q.posted.push_back(Msg { hwnd, msg, wparam, lparam, time, at, typed: 0, extra: 0 });
        self.bump(m, tid, posted_bits(msg));
        true
    }

    pub fn look_at_all(&mut self, m: &mut Machine) -> Found {
        self.look(m, Filter { hwnd: 0, min: 0, max: 0, bits: 0x3fff }, true)
    }

    fn look(&mut self, m: &mut Machine, f: Filter, remove: bool) -> Found {
        let tid = m.tid();
        let win = self.win.clone();
        let Some(q) = win.queues.get(&tid) else { return Found::Nothing };
        let window = |h: u32| {
            f.hwnd == 0 || f.hwnd == THREAD_ONLY && h == 0 || h != 0 && f.hwnd != THREAD_ONLY && win.under(h, f.hwnd)
        };
        let number = |n: u32| f.min == 0 && f.max == 0 || (f.min..=f.max).contains(&n);
        let now = Msg { time: self.ticks(m), at: win.cursor, ..Msg::default() };
        if let Some(i) =
            q.posted.iter().position(|p| f.bits & posted_bits(p.msg) != 0 && window(p.hwnd) && number(p.msg))
        {
            if remove {
                self.queue(m).posted.remove(i);
            }
            return Found::Msg(q.posted[i].clone());
        }
        // a filter does not hold back WM_QUIT
        if let Some(code) = q.quit.filter(|_| f.bits & POSTED != 0) {
            if remove {
                self.queue(m).quit = None
            }
            return Found::Msg(Msg { msg: 0x12, wparam: code as u64, ..now });
        }
        // HC_ACTION, HC_NOREMOVE
        let code = if remove { 0 } else { 3 };
        for (i, x) in q.input.iter().enumerate().filter(|x| x.1.bits() & f.bits != 0) {
            match x {
                Input::Ready(p, seen, typed) => {
                    if window(p.hwnd) && number(p.msg) {
                        let is_key = matches!(p.msg, 0x100 | 0x101 | 0x104 | 0x105) && *seen != code as u8 + 1;
                        if let Some(s) = is_key.then(|| self.message_hook(m, p, code)).flatten() {
                            return Found::First(s);
                        }
                        let q = self.queue(m);
                        if matches!(p.msg, 0x100 | 0x104) {
                            q.typed = typed.map(|c| (p.wparam as u8, c))
                        }
                        if remove {
                            q.input.remove(i);
                        }
                        return Found::Msg(p.clone());
                    }
                }
                Input::Key { .. } if !(0x100..=0x109).any(number) => {}
                x => {
                    self.queue(m).input.remove(i);
                    return Found::First(self.input_steps(m, x, code));
                }
            }
        }
        if f.bits & PAINT != 0 && number(0xf) && f.hwnd != THREAD_ONLY {
            if let Some(h) = self.next_paint(tid, f.hwnd) {
                return Found::Msg(Msg { hwnd: h, msg: 0xf, ..now });
            }
        }
        if f.bits & TIMER != 0 {
            let kind = |t: &Timer| if t.system { 0x118 } else { 0x113 };
            let fits = |t: &Timer| t.tid == tid && t.ready && window(t.hwnd) && number(kind(t));
            if let Some(i) = win.timers.iter().position(fits) {
                let t = &win.timers[i];
                if remove {
                    let mut t = self.win().timers.remove(i);
                    t.ready = false;
                    self.win().timers.push(t)
                }
                return Found::Msg(Msg { hwnd: t.hwnd, msg: kind(t), wparam: t.id, lparam: t.proc, ..now });
            }
        }
        Found::Nothing
    }

    fn next_paint(&self, tid: u32, below: u32) -> Option<u32> {
        let s = &self.win;
        let mine = |w: &win::Window| w.tid == tid && (w.internal || !w.update.is_empty());
        if !s.windows.values().any(mine) {
            return None;
        }
        let todo = |h: &u32| s.windows.get(h).is_some_and(mine) && self.wants_paint(*h) && s.visible(*h);
        if below != 0 {
            return std::iter::once(below).chain(s.below(below)).find(todo);
        }
        s.desks.values().flat_map(|d| s.below(d.root)).find(todo)
    }

    fn count_told(&mut self, tid: u32, p: &Msg) {
        let area = self.win.windows.get(&p.hwnd).filter(|_| p.msg == 0xf).map(|x| x.update.clone());
        let q = self.queue_of(tid);
        q.asked = match area {
            Some(a) if q.asked.0 == p.hwnd && q.asked.1 == a => (p.hwnd, a, q.asked.2.saturating_add(1)),
            Some(a) => (p.hwnd, a, 0),
            None => (0, vec![], 0),
        }
    }

    /// Whether a window was asked to paint again without ever validating its update region. Windows
    /// keeps a processor busy with this, here some time passes between the messages.
    fn in_vain(&self, tid: u32, p: &Msg) -> bool {
        p.msg == 0xf && self.win.queues.get(&tid).is_some_and(|q| q.draws_never() && q.asked.0 == p.hwnd)
    }

    fn get(&mut self, m: &mut Machine, a: &A, remove: bool, bits: u32, wait: bool) -> R {
        let tid = m.tid();
        let hwnd = match a[1] as u32 {
            0 => 0,
            u32::MAX | 0xffff => THREAD_ONLY,
            _ => match self.hwnd(m, a[1]) {
                Err(Out::Raw(_)) if wait => return Err(Out::Raw(u32::MAX as u64)),
                h => h?,
            },
        };
        if let Some(mut steps) = self.queue_packets(m) {
            steps.push(Step::Again);
            return self.run_steps(m, steps);
        }
        if !self.queue(m).sent.is_empty() {
            return self.run_steps(m, vec![act(window_step!(take_sent), &[]), Step::Again]);
        }
        let bits = if bits == 0 { 0x3fff } else { bits };
        let mut msg = match self.look(m, Filter { hwnd, min: a[2] as u32, max: a[3] as u32, bits }, remove) {
            Found::Msg(p) if self.has_rested(m, &p) => return self.run_steps(m, vec![Step::Again]),
            Found::Msg(p) if self.in_vain(tid, &p) && !self.again.is_some_and(|a| a.late) => {
                let long = self.queue(m).asked.2.saturating_sub(20) / 4;
                let until = m.now() + (BREATH << long.min(6));
                return Err(self.sleep_for_input(m, Some(until)));
            }
            Found::Msg(p) => p,
            Found::First(mut steps) => {
                steps.push(Step::Again);
                return self.run_steps(m, steps);
            }
            Found::Nothing if wait => return Err(self.sleep_for_input(m, None)),
            Found::Nothing => {
                self.queue(m).changed &= !bits;
                self.show_queue(m, tid);
                return Err(Out::Raw(0));
            }
        };
        let q = self.queue(m);
        q.changed &= !bits;
        q.last = (msg.time, msg.at, msg.extra);
        if remove {
            self.count_told(tid, &msg)
        }
        self.show_queue(m, tid);
        let work = (remove && msg.msg == coremsg::WORK && msg.hwnd != 0)
            .then(|| num(msg.hwnd, msg.msg, msg.wparam, msg.lparam));
        if work.is_some() {
            msg.wparam |= coremsg::HANDLED
        }
        m.cpu.write(a[0], &msg.bytes())?;
        if msg.typed != 0 {
            m.flow(a[0] + 16, 2, true, crate::machine::Place::Typed(2 * (msg.typed - 1)))
        }
        let value = if wait { (msg.msg != 0x12) as u64 } else { 1 };
        let Some(hook) = self.hook_of(m, wh::MESSAGE) else {
            let Some(work) = work else { return Err(Out::Raw(value)) };
            let done: Act = window_step!(|w, m, a| {
                w.set_value(m, a[0]);
                Ok(())
            });
            return self.run_steps(m, vec![work, act(done, &[value])]);
        };
        let changed: Act = window_step!(|w, m, a| {
            let back = w.frame(m).back.clone();
            if back.len() >= 0x2c {
                m.cpu.write(a[0], &back[..0x2c])?
            }
            w.set_value(m, a[1]);
            Ok(())
        });
        let told =
            [act(window_step!(hook_message), &[hook as u64, 0, remove as u64, a[0]]), act(changed, &[a[0], value])];
        self.run_steps(m, work.into_iter().chain(told).collect())
    }

    pub fn window_timer_due(&self) -> Option<u64> {
        let held = self.win.held_up.map(|h| h.1);
        self.win.timers.iter().filter(|t| !t.ready).map(|t| t.due).chain(held).min()
    }

    pub fn fire_window_timers(&mut self, m: &mut Machine) {
        let now = m.now();
        if self.window_timer_due().is_none_or(|d| d > now) {
            return;
        }
        if let Some((number, _)) = self.win.held_up.filter(|h| h.1 <= now) {
            self.hook_has_seen(m, number, 0)
        }
        let mut woken = BTreeSet::new();
        for t in self.win().timers.iter_mut().filter(|t| !t.ready && t.due <= now) {
            t.ready = true;
            t.due = now + t.period;
            woken.insert(t.tid);
        }
        for t in woken {
            self.bump(m, t, TIMER)
        }
    }

    pub fn no_more_windows(&mut self, m: &mut Machine, tid: u32) {
        if !self.win.queues.contains_key(&tid) && !self.win.windows.values().any(|w| w.tid == tid) {
            return;
        }
        let mine: Vec<u32> = self.win.windows.values().filter(|w| w.tid == tid).map(|w| w.hwnd).collect();
        for h in mine {
            for c in self.win.windows.get(&h).map_or(vec![], |w| w.children.clone()) {
                self.unlink(m, c)
            }
            self.remove_window(m, h)
        }
        let Some(q) = self.win().queues.remove(&tid) else { return };
        for s in q.sent.into_iter().chain(q.handled).filter(|s| !s.replied) {
            self.give_answer(m, s, 0, Arc::new([]))
        }
        self.heap_give(q.info, INFO_LEN);
        if let Some(p) = q.port {
            self.unref(m, p.port)
        }
        let s = self.win();
        s.timers.retain(|t| t.tid != tid);
        s.hands.remove(&tid);
        s.hot.retain(|k| k.tid != tid);
        s.joined.iter_mut().for_each(|j| j.retain(|t| *t != tid));
        s.joined.retain(|j| j.len() > 1);
        self.no_more_dde(m, tid);
        self.no_more_contexts(m, tid);
        self.no_more_hooks(m, tid);
        self.clipboard_left(tid);
        self.no_more_watches(m, tid)
    }

    pub fn no_more_classes(&mut self, m: &mut Machine, pid: u32) {
        self.no_more_raw(pid);
        let old = self.win.clone();
        for (id, c) in old.classes.iter().filter(|c| c.1.pid == pid) {
            self.win().classes.remove(id);
            self.heap_give(c.at, c.len());
            self.drop_procs(m, *id)
        }
        let menus = old.menus.iter().filter(|x| x.1.pid == pid).map(|x| *x.0);
        let keys = old.keys.iter().filter(|x| x.1.pid == pid).map(|x| *x.0);
        let icons = old.icons.iter().filter(|x| x.1.pid == pid).map(|x| *x.0);
        for h in menus.chain(keys).chain(icons) {
            self.drop_icon(h);
            let s = self.win();
            s.keys.remove(&h);
            if let Some(x) = s.menus.remove(&h) {
                self.heap_give(x.at, menu::MENU_LEN)
            }
            self.drop_user_handle(m, h)
        }
    }
}

pub fn answer(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let [number, until, to, what, h, ..] = a;
    if let Some((v, back)) = w.queue(m).answers.remove(&number) {
        w.set_value(m, v);
        w.frame(m).back = back;
        return Ok(());
    }
    if !w.queue(m).sent.is_empty() {
        w.next(m, vec![act(window_step!(take_sent), &[]), act(window_step!(answer), &a)]);
        return Ok(());
    }
    let gone = !w.win.queues.contains_key(&(to as u32));
    if gone || until <= m.now() {
        w.set_value(m, 0);
        w.frame(m).late = !gone;
        return Ok(());
    }
    let count = w.queue(m).count;
    let why = if h == 0 {
        format!("a hook in thread {to}")
    } else {
        format!("a reply from thread {to} to {} for window {h:#x}", name(what as u32))
    };
    let until = (until != u64::MAX).then_some(until);
    Err(w.sleep(m, sync::Kind::Again(Cond::Queue(m.tid(), count)), false, until, why))
}

pub fn take_sent(w: &mut Windows, m: &mut Machine, _: [u64; 8]) -> Result<(), Out> {
    let Some(s) = w.queue(m).sent.pop_front() else { return Ok(()) };
    let kept = w.value(m);
    let mail = s.mail.clone();
    let after = vec![act(window_step!(result), &[kept]), act(window_step!(take_sent), &[])];
    match s.how {
        How::Result(proc) => {
            w.next(m, after);
            return w.call_with(m, &mail, proc);
        }
        How::Front | How::Behind => {
            w.next(m, after);
            return focus::told(w, m, [mail.to as u64, matches!(s.how, How::Front) as u64, 0, 0, 0, 0, 0, 0]);
        }
        How::Show(how) => {
            let to = mail.to;
            let mut all = if w.win.windows.contains_key(&to) { w.show_steps(to, how) } else { vec![] };
            all.extend(after);
            w.next(m, all);
            return Ok(());
        }
        How::Event(h) => {
            w.next(m, after);
            return w.run_event(m, h, &mail);
        }
        _ => {}
    }
    w.queue(m).handled.push(s);
    w.show_queue(m, m.tid());
    let run =
        if let Data::Hook(h, code, what) = mail.data { Step::Hook(h, code, what) } else { Step::Send(Box::new(mail)) };
    w.next(m, vec![run, act(window_step!(sent_done), &[kept]), act(window_step!(take_sent), &[])]);
    Ok(())
}

fn sent_done(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let (v, back) = (w.value(m), w.frame(m).back.clone());
    if let Some(s) = w.queue(m).handled.pop().filter(|s| !s.replied) {
        w.give_answer(m, s, v, back)
    }
    w.show_queue(m, m.tid());
    w.set_value(m, a[0]);
    Ok(())
}

pub fn result(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    w.set_value(m, a[0]);
    Ok(())
}

pub fn ends_with(v: u64) -> Step {
    act(window_step!(result), &[v])
}

pub const CALLS: &[(&str, Call)] = &[
    ("UserGetMessage", |w, m, a| w.get(m, a, true, 0, true)),
    ("UserPeekMessage", |w, m, a| w.get(m, a, a[4] & 1 != 0, a[4] as u32 >> 16, false)),
    ("UserRealInternalGetMessage", |w, m, a| {
        let wait = a[5] as u32 != 0;
        w.get(m, a, wait || a[4] & 1 != 0, a[4] as u32 >> 16, wait)
    }),
    ("UserWaitMessage", |w, m, _| wait_message(w, m, 0x1cff, None)),
    ("UserRealWaitMessageEx", |w, m, a| {
        let limit = (a[1] as u32 != u32::MAX).then(|| m.now() + a[1] as u32 as u64 * 1_000_000);
        wait_message(w, m, a[0] as u32, limit)
    }),
    ("UserMsgWaitForMultipleObjectsEx", wait_many),
    ("UserGetQueueStatus", |w, m, a| {
        if let Some(mut steps) = w.queue_packets(m) {
            steps.push(Step::Again);
            return w.run_steps(m, steps);
        }
        let mask = a[0] as u32;
        let there = w.wake_bits(m.tid()) & mask;
        let new = w.queue(m).changed & mask;
        w.queue(m).changed &= !mask;
        w.show_queue(m, m.tid());
        Err(Out::Raw((there << 16 | new) as u64))
    }),
    ("UserGetQueueStatusReadonly", |w, m, a| {
        let mask = a[0] as u32;
        Err(Out::Raw(((w.wake_bits(m.tid()) & mask) << 16 | w.queue(m).changed & mask) as u64))
    }),
    ("UserPostMessage", post_message),
    ("UserPostThreadMessage", |w, m, a| {
        let tid = a[0] as u32;
        if let Some(e) = cannot_post(a[1] as u32) {
            return station::fail(w, m, e);
        }
        if !w.tasks.get(&tid).is_some_and(|t| t.gui) || !w.post_to(m, tid, 0, a[1] as u32, a[2], a[3]) {
            return station::fail(w, m, 1444);
        }
        Err(Out::Raw(1))
    }),
    ("UserPostQuitMessage", |w, m, a| {
        w.queue(m).quit = Some(a[0] as u32);
        w.bump(m, m.tid(), POSTED | ALL_POSTED);
        Err(Out::Raw(1))
    }),
    ("UserMessageCall", message_call),
    ("UserDispatchMessage", dispatch),
    ("UserReplyMessage", |w, m, a| {
        let Some(s) = w.queue(m).handled.last_mut().filter(|s| !s.replied) else { return Err(Out::Raw(0)) };
        s.replied = true;
        let s = s.clone();
        w.give_answer(m, s, a[0], Arc::new([]));
        Err(Out::Raw(1))
    }),
    ("UserSetTimer", |w, m, a| set_timer(w, m, a, false)),
    ("UserSetSystemTimer", |w, m, a| set_timer(w, m, a, true)),
    ("UserKillTimer", |w, m, a| kill_timer(w, m, a, false)),
    ("UserKillSystemTimer", |w, m, a| kill_timer(w, m, a, true)),
    ("UserValidateTimerCallback", |w, m, a| {
        Err(Out::Raw(w.win.timers.iter().any(|t| t.proc == a[0] && t.tid == m.tid()) as u64))
    }),
    ("UserGetMessagePos", |w, m, _| {
        let at = w.queue(m).last.1;
        Err(Out::Raw((at[0] as u16 as u32 | (at[1] as u16 as u32) << 16) as u64))
    }),
    ("UserSetMessageExtraInfo", |w, m, a| Err(Out::Raw(std::mem::replace(&mut w.queue(m).last.2, a[0])))),
    ("UserChangeWindowMessageFilter", |_, _, _| Err(Out::Raw(1))),
    ("UserChangeWindowMessageFilterEx", |w, m, a| {
        w.hwnd(m, a[0])?;
        if a[3] != 0 {
            m.cpu.write_u32(a[3] + 4, 0)?
        }
        Err(Out::Raw(1))
    }),
    ("UserSetMsgBox", |_, _, _| Err(Out::Raw(1))),
];

fn wait_message(w: &mut Windows, m: &mut Machine, mask: u32, limit: Option<u64>) -> R {
    if let Some(mut steps) = w.queue_packets(m) {
        steps.push(Step::Again);
        return w.run_steps(m, steps);
    }
    if !w.queue(m).sent.is_empty() {
        return w.run_steps(m, vec![act(window_step!(take_sent), &[]), Step::Again]);
    }
    if w.queue(m).changed & mask != 0 {
        return Err(Out::Raw(1));
    }
    match w.sleep_for_input(m, limit) {
        Out::St(_) => station::fail(w, m, 1460),
        o => Err(o),
    }
}

fn wait_many(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    const FAILED: u64 = u32::MAX as u64;
    let [count, handles, ms, mask, flags, ..] = *a;
    let (count, mask, flags) = (count as u32 as usize, mask as u32, flags as u32);
    if count > 63 || flags & !7 != 0 {
        let _ = station::fail(w, m, station::INVALID_PARAMETER);
        return Err(Out::Raw(FAILED));
    }
    let tid = m.tid();
    let all = flags & 1 != 0;
    if let Some(mut steps) = w.queue_packets(m) {
        steps.push(Step::Again);
        return w.run_steps(m, steps);
    }
    if !w.queue(m).sent.is_empty() && mask & SENT == 0 {
        return w.run_steps(m, vec![act(window_step!(take_sent), &[]), Step::Again]);
    }
    // only new input counts, unless MWMO_INPUTAVAILABLE is set
    let there = w.queue(m).changed | if flags & 4 != 0 { w.wake_bits(tid) } else { 0 };
    let input = there & mask != 0;
    if input && (!all || count == 0) {
        return Err(Out::Raw(count as u64));
    }
    let mut ids = vec![];
    for i in 0..count as u64 {
        let h = m.cpu.read_u64(handles + i * 8)?;
        let Ok(h) = w.handle(m, h) else {
            let _ = station::fail(w, m, station::INVALID_HANDLE);
            return Err(Out::Raw(FAILED));
        };
        ids.push(h.obj)
    }
    if !ids.is_empty() && (!all || input) {
        if let Some(i) = w.try_objects(&ids, all, tid) {
            return Err(Out::Raw(i as u64));
        }
    }
    let limit = (ms as u32 != u32::MAX).then(|| m.now() + ms as u32 as u64 * 1_000_000);
    let n = w.queue(m).count;
    match w.sleep_until(
        m,
        Cond::Either(ids.into(), all, tid, n),
        flags & 2 != 0,
        limit,
        "a message or an object".into(),
    ) {
        Out::St(s) => Err(Out::Raw(s as u64)),
        o => Err(o),
    }
}

fn needs_sender(msg: u32, same_thread: bool) -> bool {
    match msg {
        1
        | 0xc..=0xe
        | 0x14
        | 0x1a
        | 0x1b
        | 0x27
        | 0x31
        | 0x59
        | 0x85
        | 0x87
        | 0x90
        | 0xb0
        | 0xb2
        | 0xc2
        | 0xcb
        | 0xe3 => true,
        0x108 | 0x10a | 0x110 | 0x132..=0x138 | 0x140 | 0x143 | 0x149 | 0x14a | 0x14c | 0x14d | 0x152 | 0x158 => true,
        0x180 | 0x181 | 0x18a | 0x18c | 0x18f | 0x191 | 0x192 | 0x196 | 0x1a2 | 0x1aa..=0x1ad | 0x1b2 | 0x1eb => true,
        0x210 | 0x229 | 0x281 | 0x283 | 0x288 | 0x2e1..=0x2e3 | 0x2e5 | 0x2fa => true,
        0x24 | 0x2b..=0x2d | 0x38 | 0x39 | 0x3c | 0x46 | 0x47 | 0x49 | 0x4a | 0x53 | 0x5a | 0x70 | 0x7c | 0x7d => {
            !same_thread
        }
        0x81 | 0x83 | 0x8b | 0x8c | 0x91..=0x95 | 0xb3 | 0xb4 | 0xc4 | 0xe9..=0xeb | 0x11a | 0x11c | 0x124 | 0x148 => {
            !same_thread
        }
        0x164 | 0x189 | 0x198 | 0x213 | 0x214 | 0x216 | 0x220 | 0x22a | 0x22b | 0x22d..=0x22f | 0x24d => !same_thread,
        0x2e0 | 0x2e4 | 0x2e6 | 0x309 | 0x30b | 0x30c | 0x314 | 0x32c | 0x33f | 0x341 | 0x344 => !same_thread,
        _ => false,
    }
}

fn cannot_post(msg: u32) -> Option<u32> {
    match msg {
        0x240..=0x24c | 0x24e..=0x257 => Some(1002),
        _ => needs_sender(msg, false).then_some(1159),
    }
}

fn post_message(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let (msg, wp, lp) = (a[1] as u32, a[2], a[3]);
    if let Some(e) = cannot_post(msg) {
        return station::fail(w, m, e);
    }
    if a[0] as u32 == 0 {
        return Err(Out::Raw(w.post_to(m, m.tid(), 0, msg, wp, lp) as u64));
    }
    if matches!(a[0] as u32, 0xffff | u32::MAX) {
        let root = w.desk_of(m).root;
        let all: Vec<(u32, u32)> = w.win.windows[&root].children.iter().map(|h| (*h, w.win.windows[h].tid)).collect();
        for (h, tid) in all {
            w.post_to(m, tid, h, msg, wp, lp);
        }
        return Err(Out::Raw(1));
    }
    let h = w.hwnd(m, a[0])?;
    let tid = w.win.windows[&h].tid;
    if w.win.windows[&h].console.is_some() {
        console::hear(w, m, &Mail { to: h, msg, wparam: wp, data: Data::Num(lp) });
        return Err(Out::Raw(1));
    }
    if !w.post_to(m, tid, h, msg, wp, lp) {
        return station::fail(w, m, 1816);
    }
    Err(Out::Raw(1))
}

mod kind {
    pub const MENU: u32 = 0x29c;
    pub const DESKTOP: u32 = 0x29d;
    pub const DEFAULT: u32 = 0x29e;
    pub const HOOK: u32 = 0x2ab;
    pub const HOOK_AFTER: u32 = 0x2ac;
    pub const SEND: u32 = 0x2b1;
    pub const SEND_EX: u32 = 0x2b2;
    pub const TIMEOUT: u32 = 0x2b3;
    pub const CALL: u32 = 0x2b4;
    pub const BROADCAST: u32 = 0x2b5;
    pub const NOTIFY: u32 = 0x2b7;
    pub const CALLBACK: u32 = 0x2b8;
}

fn broadcast(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    const QUERY: u32 = 1;
    const NOT_ME: u32 = 2;
    const POST: u32 = 0x10;
    const NOTIFY: u32 = 0x100;
    let (msg, wp, how, me) = (a[1] as u32, a[2], m.cpu.read_u32(a[4] + 4)?, m.tid());
    let root = w.desk_of(m).root;
    let all = w.win.windows[&root].children.clone();
    let all: Vec<(u32, u32)> =
        all.iter().map(|h| (*h, w.win.windows[h].tid)).filter(|x| how & NOT_ME == 0 || x.1 != me).collect();
    if how & POST != 0 {
        for (h, tid) in all {
            w.post_to(m, tid, h, msg, wp, a[3]);
        }
        return Err(Out::Raw(1));
    }
    let data = Data::take(m, msg, wp, a[3], a[6] as u32 != 0)?;
    let mut steps = vec![];
    for (to, tid) in all {
        let mail = Mail { to, msg, wparam: wp, data: data.clone() };
        if how & NOTIFY != 0 && tid != me {
            w.send_away(m, tid, mail, How::No);
            continue;
        }
        steps.push(Step::Send(Box::new(mail)));
        let asked: Act = window_step!(|w, m, a| {
            if w.value(m) as u32 != 0 {
                return Ok(());
            }
            m.cpu.write_u64(a[0] + 0x10, a[1])?;
            Err(Out::Raw(0))
        });
        if how & QUERY != 0 {
            steps.push(act(asked, &[a[4], to as u64]))
        }
    }
    steps.push(ends_with(1));
    w.run_steps(m, steps)
}

const EXTRA: u32 = 0x5a;
fn extra_bytes(w: &mut Windows, m: &mut Machine, h: u32, i: u64, mark: u64) -> R {
    let x = &w.win.windows[&h];
    let (pid, at, room) = (x.pid, x.extra_at, x.extra as u64);
    if pid == m.pid() {
        m.cpu.write_u32(mark, 1)?;
        return Err(Out::Raw(0));
    }
    if at == 0 || i >= room {
        return station::fail(w, m, 1413);
    }
    let len = (room - i).min(8) as usize;
    let mut b = [0; 8];
    w.inside(m, pid, |_, m| m.cpu.peek(at + i, &mut b[..len]));
    Err(Out::Raw(u64::from_le_bytes(b)))
}

fn message_call(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, msg, wp, lp, extra, what, ansi, ..] = *a;
    let (msg, what, ansi) = (msg as u32, what as u32, ansi as u32 != 0);
    if matches!(h as u32, 0xffff | u32::MAX)
        && matches!(what, kind::SEND | kind::SEND_EX | kind::TIMEOUT | kind::NOTIFY)
    {
        let root = w.desk_of(m).root;
        let data = Data::take(m, msg, wp, lp, ansi)?;
        let all = w.win.windows[&root].children.clone();
        let mut steps: Vec<Step> =
            all.into_iter().map(|to| Step::Send(Box::new(Mail { to, msg, wparam: wp, data: data.clone() }))).collect();
        steps.push(ends_with(1));
        return w.run_steps(m, steps);
    }
    let to = w.hwnd(m, h)?;
    if msg == EXTRA && what == kind::SEND && extra != 0 {
        return extra_bytes(w, m, to, wp, extra);
    }
    let deliver = act(window_step!(deliver), &[to as u64, msg as u64, wp, lp, ansi as u64]);
    match what {
        kind::DEFAULT => {
            let steps = default::default(w, m, to, msg, wp, lp, ansi)?;
            return w.run_steps(m, steps);
        }
        kind::MENU => {
            let steps = w.menu_message(m, to, msg, wp);
            return w.run_steps(m, steps);
        }
        kind::DESKTOP => return Err(Out::Raw(0)),
        kind::BROADCAST => return broadcast(w, m, a),
        _ => {}
    }
    let mail = Mail { to, msg, wparam: wp, data: Data::take(m, msg, wp, lp, ansi)? };
    let tid = w.win.windows[&to].tid;
    if w.win.windows[&to].pid == w.around.number(info::EXPLORER) {
        let v = w.taskbar_hears(m, &mail);
        if what == kind::TIMEOUT && extra != 0 {
            m.cpu.write(extra + 8, &Bytes::new().u64(1).u64(v).0)?
        }
        return Err(Out::Raw(if matches!(what, kind::SEND | kind::SEND_EX) { v } else { 1 }));
    }
    match what {
        kind::CALL => {
            let call: Act = window_step!(|w, m, a| {
                let data = Data::take(m, a[1] as u32, a[2], a[3], a[4] != 0)?;
                w.call_as(m, &Mail { to: a[0] as u32, msg: a[1] as u32, wparam: a[2], data }, a[5], a[6] != 0)
            });
            let (proc, kind) = w.real_proc(extra).unwrap_or((extra, !ansi));
            let row = [to as u64, msg as u64, wp, lp, ansi as u64];
            let answer = act(window_step!(answered), &[&row[..], &[kind as u64]].concat());
            w.run_steps(m, vec![act(call, &[&row[..], &[proc, kind as u64]].concat()), answer])
        }
        kind::HOOK | kind::HOOK_AFTER => {
            let teb = w.task(m).teb;
            let answer = if what == kind::HOOK { None } else { Some(m.cpu.read_u64(teb + 0x868)?) };
            hook::next_call(w, m, mail, answer, deliver)
        }
        kind::SEND | kind::SEND_EX => w.run_steps(m, vec![Step::Send(Box::new(mail)), deliver]),
        kind::TIMEOUT => {
            let ms = if extra != 0 { m.cpu.read_u32(extra + 4)? } else { 0 };
            let until = m.now() + ms as u64 * 1_000_000;
            let done: Act = window_step!(|w, m, a| {
                if w.frame(m).late {
                    return Err(w.no(m, 1460));
                }
                let v = w.value(m);
                if a[0] != 0 {
                    m.cpu.write(a[0] + 8, &Bytes::new().u64(1).u64(v).0)?
                }
                w.set_value(m, 1);
                Ok(())
            });
            w.run_steps_until(m, Some(until), vec![Step::Send(Box::new(mail)), deliver, act(done, &[extra])])
        }
        kind::NOTIFY | kind::CALLBACK => {
            if needs_sender(msg, tid == m.tid()) {
                return station::fail(w, m, 1159);
            }
            let proc = if what == kind::NOTIFY { 0 } else { m.cpu.read_u64(extra)? };
            let how = if proc == 0 { How::No } else { How::Calls(proc, m.cpu.read_u64(extra + 8)?) };
            if tid != m.tid() {
                if tid != 0 {
                    w.send_away(m, tid, mail, how);
                }
                return Err(Out::Raw(1));
            }
            let mut steps = vec![Step::Send(Box::new(mail))];
            if let How::Calls(proc, data) = how {
                let tell: Act = window_step!(|w, m, a| {
                    let data = Data::Num(w.value(m));
                    w.call_with(m, &Mail { to: a[0] as u32, msg: a[1] as u32, wparam: a[2], data }, a[3])
                });
                steps.push(act(tell, &[to as u64, msg as u64, data, proc]))
            }
            steps.push(ends_with(1));
            w.run_steps(m, steps)
        }
        n => unknown(format!("unsupported message {msg:#x} for window procedure type {n:#x}")),
    }
}

fn deliver(w: &mut Windows, m: &mut Machine, mut a: [u64; 8]) -> Result<(), Out> {
    a[5] = w.win.windows.get(&(a[0] as u32)).is_some_and(|x| x.ansi) as u64;
    answered(w, m, a)
}

fn answered(w: &mut Windows, m: &mut Machine, a: [u64; 8]) -> Result<(), Out> {
    let msg = a[1] as u32;
    if w.frame(m).late {
        return Ok(());
    }
    let (mut v, back) = (w.value(m), w.frame(m).back.clone());
    let data = Data::take(m, msg, a[2], a[3], a[4] != 0)?;
    data.put(m, &Sender { msg, wparam: a[2], lparam: a[3], from_ansi: a[5] != 0, to_ansi: a[4] != 0 }, &mut v, &back)?;
    w.set_value(m, v);
    Ok(())
}

fn dispatch(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let p = Msg::read(m, a[0])?;
    if p.hwnd == 0 {
        return Err(Out::Raw(0));
    }
    w.hwnd(m, p.hwnd as u64)?;
    let steps = w.dispatch_steps(m, &p);
    w.run_steps(m, steps)
}

impl Windows {
    pub fn dispatch_steps(&mut self, m: &mut Machine, p: &Msg) -> Vec<Step> {
        match p.msg {
            0x118 if p.wparam == hit::FLASH => hit::flash_again(self, m, p.hwnd),
            0xf => update::paint_steps(p.hwnd),
            0x113 if p.lparam != 0 => {
                let run: Act = window_step!(|w, m, a| {
                    let data = Data::Num(w.ticks(m) as u64);
                    w.call_with(m, &Mail { to: a[0] as u32, msg: 0x113, wparam: a[1], data }, a[2])
                });
                vec![act(run, &[p.hwnd as u64, p.wparam, p.lparam])]
            }
            _ => vec![num(p.hwnd, p.msg, p.wparam, p.lparam)],
        }
    }
}

pub fn name(n: u32) -> String {
    static NAMES: OnceLock<HashMap<u32, &'static str>> = OnceLock::new();
    let line = |l: &'static str| Some((u32::from_str_radix(l.split(' ').next()?, 16).ok()?, l.split(' ').nth(1)?));
    match NAMES.get_or_init(|| include_str!("messages.txt").lines().filter_map(line).collect()).get(&n) {
        Some(t) => t.to_string(),
        None if n >= 0x400 && n < 0x8000 => format!("WM_USER+{:#x}", n - 0x400),
        None => format!("{n:#x}"),
    }
}

fn set_timer(w: &mut Windows, m: &mut Machine, a: &A, system: bool) -> R {
    let hwnd = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
    let tid = if hwnd == 0 { m.tid() } else { w.win.windows[&hwnd].tid };
    w.queue(m);
    let proc = if system { 0 } else { a[3] };
    let mut id = a[1];
    let same = |t: &Timer, id: u64| t.hwnd == hwnd && t.tid == tid && t.id == id && t.system == system;
    if hwnd == 0 && !w.win.timers.iter().any(|t| same(t, id)) {
        id = (1..0x7f00).rev().find(|i| !w.win.timers.iter().any(|t| same(t, *i))).unwrap_or(1)
    }
    let period = (a[2] as u32).clamp(10, 0x7fff_ffff) as u64 * 1_000_000;
    let due = m.now() + period;
    let s = w.win();
    if s.timers.iter().filter(|t| t.tid == tid).count() >= MOST_POSTED {
        return station::fail(w, m, 1158);
    }
    s.timers.retain(|t| !same(t, id));
    s.timers.push(Timer { hwnd, tid, id, proc, period, due, ready: false, system });
    Err(Out::Raw(if hwnd != 0 && id == 0 { 1 } else { id }))
}

impl Windows {
    pub fn system_timer(&mut self, m: &mut Machine, h: u32, id: u64, wait: u32) {
        let Some(tid) = self.win.windows.get(&h).map(|x| x.tid) else { return };
        let period = wait.max(10) as u64 * 1_000_000;
        self.win().timers.push(Timer {
            hwnd: h,
            tid,
            id,
            proc: 0x118,
            period,
            due: m.now() + period,
            ready: false,
            system: true,
        })
    }
}

fn kill_timer(w: &mut Windows, m: &mut Machine, a: &A, system: bool) -> R {
    let hwnd = if a[0] == 0 { 0 } else { w.hwnd(m, a[0])? };
    let tid = m.tid();
    let before = w.win.timers.len();
    w.win().timers.retain(|t| !(t.hwnd == hwnd && (hwnd != 0 || t.tid == tid) && t.id == a[1] && t.system == system));
    Err(Out::Raw((w.win.timers.len() != before) as u64))
}
