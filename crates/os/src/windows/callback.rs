//! Window procedures and hooks that run in the middle of a system call. Such a call is a list of
//! steps: a message continues in `KiUserCallbackDispatcher`, and `NtCallbackReturn` leads to the
//! next step.

use super::*;
use pretend_core::cpu::{reg::RSP, Regs};
use pretend_keep::Keep;

pub type Act = fn(&mut Windows, &mut Machine, [u64; 8]) -> Result<(), Out>;
/// Only a function that `window_step!` has put into the list of steps can be loaded again.
#[derive(Clone, Copy)]
pub struct Work(Act);
impl pretend_keep::State for Work {
    fn put(&self, o: &mut pretend_keep::Out) {
        crate::step::put(o, |k| matches!(k, crate::step::Known::Window(f) if std::ptr::fn_addr_eq(**f, self.0)))
    }

    fn get(i: &mut pretend_keep::In) -> Result<Self, pretend_keep::Bad> {
        match crate::step::get(i)? {
            crate::step::Known::Window(f) => Ok(Work(*f)),
            crate::step::Known::Kernel(_) => Err(pretend_keep::Bad),
        }
    }
}

#[derive(Clone, Keep)]
pub enum Step {
    Do(Work, [u64; 8]),
    Send(Box<Mail>),
    Hook(u32, u32, Arc<Hooked>),
    Call(Box<Mail>),
    Called(Box<Mail>),
    Place(Arc<[place::Move]>),
    Again,
}

pub fn act(f: Act, a: &[u64]) -> Step {
    let mut all = [0; 8];
    all[..a.len()].copy_from_slice(a);
    Step::Do(Work(f), all)
}

pub fn send(to: u32, msg: u32, wparam: u64, data: Data) -> Step {
    Step::Send(Box::new(Mail { to, msg, wparam, data }))
}

pub fn num(to: u32, msg: u32, wparam: u64, lparam: u64) -> Step {
    send(to, msg, wparam, Data::Num(lparam))
}

pub fn keeping(mut steps: Vec<Step>) -> Vec<Step> {
    let save: Act = window_step!(|w, m, _| {
        let f = w.frame(m);
        let k = (f.value, f.back.clone());
        f.kept.push(k);
        Ok(())
    });
    let restore: Act = window_step!(|w, m, _| {
        let f = w.frame(m);
        if let Some(k) = f.kept.pop() {
            (f.value, f.back) = k
        }
        Ok(())
    });
    steps.insert(0, act(save, &[]));
    steps.push(act(restore, &[]));
    steps
}

#[derive(Clone, Debug, Keep)]
pub struct Mail {
    pub to: u32,
    pub msg: u32,
    pub wparam: u64,
    pub data: Data,
}

#[derive(Clone, Debug, Keep)]
pub enum Data {
    Num(u64),
    Text(Arc<str>),
    Room(u32),
    Line(u32),
    Create(Arc<Create>),
    Block(Arc<[u8]>),
    Copy(u64, Arc<[u8]>),
    Pair,
    Hook(u32, u32, Arc<Hooked>),
}

#[derive(Clone, Debug, Keep)]
pub struct Create {
    pub param: u64,
    pub module: u64,
    pub menu: u64,
    pub parent: u32,
    pub place: [i32; 4],
    pub style: u32,
    pub name: Option<Kind>,
    pub class: Kind,
    pub ex: u32,
}

#[derive(Clone, Debug, Keep)]
pub enum Kind {
    Atom(u16),
    Name(Arc<str>),
}

#[derive(Clone, Keep)]
pub struct Frame {
    pub nr: u32,
    pub args: A,
    regs: Arc<Regs>,
    steps: Vec<Step>,
    waiting: bool,
    called: Option<[u8; 24]>,
    pub value: u64,
    pub back: Arc<[u8]>,
    pub until: Option<u64>,
    pub late: bool,
    pub places: Vec<Vec<place::Move>>,
    kept: Vec<(u64, Arc<[u8]>)>,
}

/// Deeper nesting does not fit on a real kernel stack.
const DEEPEST: usize = 200;
const CALLED: u64 = 0x840;
const ANSWER: u64 = 0x868;
const BEFORE: usize = 17;
const AFTER: usize = 18;
const DISPATCH: usize = 21;
pub const EVENT: u32 = 0x58;
const MOST_BACK: usize = 1 << 20;

mod api {
    pub const COPYDATA: u32 = 0;
    pub const DWORD: u32 = 2;
    pub const NCDESTROY: u32 = 3;
    pub const TEXTLENGTH: u32 = 6;
    pub const LINE: u32 = 7;
    pub const CREATE: u32 = 0xa;
    pub const HELP: u32 = 0xd;
    pub const NCCALCSIZE: u32 = 0x15;
    pub const TEXT: u32 = 0x1b;
    pub const PAIR: u32 = 0x1f;
    pub const OUTRECT: u32 = 0x22;
    pub const ROOM: u32 = 0x23;
    pub const HOOK: u32 = 0x28;
    pub const HOOK_ACTIVATE: u32 = 0x29;
    pub const HOOK_CREATE: u32 = 0x2a;
    pub const HOOK_MOUSE: u32 = 0x2c;
    pub const HOOK_LOW_KEY: u32 = 0x2d;
    pub const HOOK_LOW_MOUSE: u32 = 0x2e;
    pub const HOOK_MSG: u32 = 0x2f;
    pub const HOOK_RECT: u32 = 0x30;
    pub const LIBRARY: u32 = 0x4b;
    pub const SETUP: u32 = 0x54;
}

const BLOCKS: &[(u32, u32, usize)] = &[
    (0x24, 0x12, 0x28),
    (0x2b, 0xc, 0x40),
    (0x2c, 0x10, 0x20),
    (0x2d, 0xb, 0x20),
    (0x39, 9, 0x38),
    (0x46, 0x16, 0x28),
    (0x47, 0x11, 0x28),
    (0x53, 0xd, 0x28),
    (0x7c, 0x27, 8),
    (0x7d, 0x7e, 8),
    (0xb3, 0x14, 0x10),
    (0xb4, 0x14, 0x10),
    (0xe9, 0x13, 0x1c),
    (0xea, 0x13, 0x1c),
    (0x214, 0x14, 0x10),
    (0x213, 0x1e, 0x18),
    (0x164, 0x68, 0x40),
    (0x216, 0x14, 0x10),
    (0x91, 0x1e, 0x18),
    (0x92, 0x6b, 0x90),
    (0x93, 0x1e, 0x18),
    (0x94, 0x6d, 0x70),
    (0x95, 0x1e, 0x18),
];

pub const NCCALCSIZE: u32 = 0x83;

/// Header size of callbacks that contain pointers, which are stored as offsets and converted by
/// user32.
const CAPTURE: usize = 0x28;

impl Frame {
    pub fn sending(&self) -> bool {
        self.waiting
            && self
                .steps
                .last()
                .is_some_and(|s| matches!(s, Step::Do(f, _) if std::ptr::fn_addr_eq(f.0, msg::answer as Act)))
    }
}

impl Data {
    /// Reads what lParam means for a message from the memory of the sender. As on Windows only
    /// system messages are known, for all others it is a number.
    pub fn take(m: &mut Machine, msg: u32, wparam: u64, lparam: u64, ansi: bool) -> Result<Data, Out> {
        if lparam == 0 {
            return Ok(Data::Num(0));
        }
        if let Some((.., size)) = BLOCKS.iter().find(|b| b.0 == msg) {
            return Ok(Data::Block(m.cpu.read_vec(lparam, *size)?.into()));
        }
        Ok(match msg {
            0xc | 0x1a | 0x1b | 0xc2 | 0x143 | 0x14a | 0x14c | 0x14d | 0x158 | 0x180 | 0x181 | 0x18c | 0x18d
            | 0x18f | 0x196 | 0x1a2 => Data::Text(string(m, lparam, ansi)?.into()),
            // `WM_GETTEXT` and `WM_ASKCBFORMATNAME` pass the size of the buffer
            0xd | 0x30c => Data::Room((wparam as u32).min(0x8000)),
            // `LB_GETTEXT` and `CB_GETLBTEXT` do not, the program has to ask for the length first
            0x148 | 0x189 => Data::Room(0x2000),
            0xc4 => Data::Line(m.cpu.read_u16(lparam)? as u32),
            NCCALCSIZE if wparam == 0 => Data::Block(m.cpu.read_vec(lparam, 0x10)?.into()),
            NCCALCSIZE => {
                let mut b = m.cpu.read_vec(lparam, 0x38)?;
                let pos = m.cpu.read_u64(lparam + 0x30)?;
                b.extend(m.cpu.read_vec(pos, 0x28)?);
                Data::Block(b.into())
            }
            0xb0 | 0x140 => Data::Pair,
            0xb2 | 0x152 | 0x198 => Data::Block(vec![0; 0x10].into()),
            0x4a => {
                let len = m.cpu.read_u32(lparam + 8)?;
                let from = m.cpu.read_u64(lparam + 16)?;
                Data::Copy(
                    m.cpu.read_u64(lparam)?,
                    m.cpu.read_vec(from, if from == 0 { 0 } else { (len as usize).min(MOST_BACK) })?.into(),
                )
            }
            _ => Data::Num(lparam),
        })
    }

    pub fn put(&self, m: &mut Machine, to: &Sender, answer: &mut u64, back: &[u8]) -> Result<(), Out> {
        let Sender { msg, wparam, lparam, from_ansi, to_ansi } = *to;
        match self {
            Data::Block(_) if msg == NCCALCSIZE && back.len() >= 0x30 => {
                m.cpu.write(lparam, &back[..if wparam == 0 { 0x10 } else { 0x30 }])?
            }
            Data::Pair if back.len() >= 8 => {
                for (at, b) in [wparam, lparam].iter().zip(back.chunks(4)) {
                    if *at != 0 {
                        m.cpu.write(*at, b)?
                    }
                }
            }
            Data::Block(_) if !back.is_empty() => m.cpu.write(lparam, back)?,
            Data::Room(room) => {
                let t = window_text(back, *answer as usize, from_ansi);
                let mut b = encode(&t, to_ansi);
                let unit = if to_ansi { 1 } else { 2 };
                if msg == 0xd {
                    b.truncate((*room as usize).saturating_sub(1) * unit)
                }
                if *room != 0 && *answer as i32 >= 0 {
                    *answer = (b.len() / unit) as u64;
                    b.resize(b.len() + unit, 0);
                    m.cpu.write(lparam, &b)?
                }
            }
            Data::Line(_) => {
                let t = window_text(back, *answer as usize, from_ansi);
                let b = encode(&t, to_ansi);
                *answer = b.len() as u64 / if to_ansi { 1 } else { 2 };
                m.cpu.write(lparam, &b)?
            }
            _ => {}
        }
        Ok(())
    }
}

pub struct Sender {
    pub msg: u32,
    pub wparam: u64,
    pub lparam: u64,
    pub from_ansi: bool,
    pub to_ansi: bool,
}

pub fn window_text(b: &[u8], len: usize, ansi: bool) -> String {
    if ansi {
        let b = &b[..len.min(b.len())];
        ansi_text(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())])
    } else {
        let t = from_wide(&b[..len.saturating_mul(2).min(b.len())]);
        t.split('\0').next().unwrap_or("").to_string()
    }
}

const CP1252: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}', '\u{90}', '‘', '’',
    '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
];

pub fn ansi_text(b: &[u8]) -> String {
    b.iter().map(|c| if matches!(c, 0x80..=0x9f) { CP1252[*c as usize - 0x80] } else { *c as char }).collect()
}

pub fn to_ansi(t: &str) -> Vec<u8> {
    let of = |c: char| match CP1252.iter().position(|x| *x == c) {
        Some(i) => 0x80 + i as u8,
        None if (c as u32) < 0x100 => c as u8,
        None => b'?',
    };
    t.chars().map(of).collect()
}

pub fn encode(t: &str, ansi: bool) -> Vec<u8> {
    if ansi {
        to_ansi(t)
    } else {
        to_wide(t)
    }
}

pub fn large(m: &mut Machine, at: u64) -> Result<Option<Kind>, Out> {
    if at == 0 {
        return Ok(None);
    }
    if at < 0x1_0000 {
        return Ok(Some(Kind::Atom(at as u16)));
    }
    let (len, most, p) = (m.cpu.read_u32(at)?, m.cpu.read_u32(at + 4)?, m.cpu.read_u64(at + 8)?);
    if p == 0 {
        return Ok(None);
    }
    if p < 0x1_0000 {
        return Ok(Some(Kind::Atom(p as u16)));
    }
    let b = m.cpu.read_vec(p, (len as usize).min(MOST_BACK))?;
    let t = if most >> 31 != 0 { ansi_text(&b) } else { from_wide(&b) };
    Ok(Some(Kind::Name(t.into())))
}

pub fn title(m: &mut Machine, at: u64) -> Result<Option<Kind>, Out> {
    let found = large(m, at)?.filter(|k| matches!(k, Kind::Name(_)));
    if found.is_none() {
        return Ok(None);
    }
    let (len, most, p) = (m.cpu.read_u32(at)?, m.cpu.read_u32(at + 4)?, m.cpu.read_u64(at + 8)?);
    let (mark, room): (&[u8], _) = if most >> 31 != 0 { (&[0xff], 3) } else { (&[0xff, 0xff], 4) };
    if len >= room && m.cpu.read_vec(p, mark.len())? == mark {
        return Ok(Some(Kind::Atom(m.cpu.read_u16(p + mark.len() as u64)?)));
    }
    Ok(found)
}

pub fn string(m: &mut Machine, at: u64, ansi: bool) -> Result<String, Out> {
    let mut b = vec![];
    let unit = if ansi { 1 } else { 2 };
    loop {
        let c = m.cpu.read_vec(at + b.len() as u64, unit)?;
        if c.iter().all(|x| *x == 0) || b.len() >= MOST_BACK {
            return Ok(if ansi { ansi_text(&b) } else { from_wide(&b) });
        }
        b.extend(c)
    }
}

pub struct Capture {
    pub b: Bytes,
}

impl Capture {
    pub fn new() -> Capture {
        Capture { b: Bytes::new().to(CAPTURE) }
    }

    pub fn close(mut self, parts: Vec<(usize, Vec<u8>)>) -> Vec<u8> {
        self.b = self.b.pad(8);
        let table = self.b.0.len();
        let parts: Vec<_> = parts.into_iter().filter(|p| !p.1.is_empty()).collect();
        let count = parts.len() as u32;
        for p in &parts {
            self.b = self.b.u32(p.0 as u32)
        }
        self.b = self.b.pad(8);
        for (at, bytes) in parts {
            let here = self.b.0.len() as u64;
            self.b.put64(at, here);
            self.b = self.b.raw(&bytes).pad(8)
        }
        let len = self.b.0.len();
        self.b.put32(0, len as u32);
        self.b.put32(4, (len - table) as u32);
        self.b.put32(8, count);
        self.b.put32(0x18, table as u32);
        self.b.0
    }
}

fn closed(t: &str, ansi: bool) -> Vec<u8> {
    let mut b = encode(t, ansi);
    b.extend([0, 0]);
    b
}

#[derive(Clone, Debug, Keep)]
pub enum Hooked {
    Plain { wparam: u64, lparam: u64 },
    Mouse { wparam: u64, data: Vec<u8> },
    Low { wparam: u64, data: Vec<u8> },
    Rect { wparam: u64, rect: win::Rect },
    Mail { mail: Mail, answer: Option<u64> },
    Activate { hwnd: u32, mouse: bool, old: u32 },
    Create { hwnd: u32, create: Arc<Create>, after: u32 },
    Message { remove: bool, msg: Vec<u8> },
}

impl Windows {
    pub fn run_steps(&mut self, m: &mut Machine, steps: Vec<Step>) -> R {
        self.run_steps_until(m, None, steps)
    }

    pub fn run_steps_until(&mut self, m: &mut Machine, until: Option<u64>, mut steps: Vec<Step>) -> R {
        let (nr, args) = self.current;
        let regs = Arc::new(m.cpu.regs.clone());
        steps.reverse();
        let f = Frame {
            nr,
            args,
            regs,
            steps,
            waiting: false,
            called: None,
            value: 0,
            back: Arc::new([]),
            until,
            late: false,
            places: vec![],
            kept: vec![],
        };
        self.task(m).frames.push(f);
        self.go_on(m)
    }

    pub fn only(&mut self, m: &Machine, steps: Vec<Step>) {
        if let Some(f) = self.task(m).frames.last_mut() {
            f.steps = steps.into_iter().rev().collect()
        }
    }

    pub fn next(&mut self, m: &Machine, steps: Vec<Step>) {
        if let Some(f) = self.task(m).frames.last_mut() {
            f.steps.extend(steps.into_iter().rev())
        }
    }

    pub fn frame(&mut self, m: &Machine) -> &mut Frame {
        self.task(m).frames.last_mut().expect("a step runs in a frame")
    }

    pub fn value(&mut self, m: &Machine) -> u64 {
        self.frame(m).value
    }

    pub fn set_value(&mut self, m: &Machine, v: u64) {
        self.frame(m).value = v
    }

    pub fn is_waiting(&self, m: &Machine) -> bool {
        self.tasks.get(&m.tid()).and_then(|t| t.frames.last()).is_some_and(|f| f.waiting)
    }

    pub fn go_on(&mut self, m: &mut Machine) -> R {
        loop {
            if !self.task(m).told.is_empty() && !self.task(m).frames.is_empty() {
                let steps = self.told_steps(m);
                self.next(m, steps)
            }
            let Some(f) = self.task(m).frames.last_mut() else { return Ok(0) };
            f.waiting = false;
            let Some(step) = f.steps.pop() else {
                let v = f.value;
                self.task(m).frames.pop();
                return Err(Out::Raw(v));
            };
            let out = match &step {
                Step::Do(f, a) => f.0(self, m, *a),
                Step::Send(mail) => self.send_mail(m, mail),
                Step::Hook(h, code, what) => self.run_hook(m, *h, *code, what),
                Step::Call(mail) => self.call_proc(m, mail),
                Step::Called(mail) => {
                    let f = self.frame(m);
                    let value = f.value;
                    let what = Hooked::Mail { mail: (**mail).clone(), answer: Some(value) };
                    if let Some(hook) = self.hook_step(m, hook::wh::RETURN, 0, what) {
                        self.next(m, keeping(vec![hook]))
                    }
                    Ok(())
                }
                Step::Place(all) => place::start(self, m, all),
                Step::Again => {
                    let f = self.task(m).frames.pop().unwrap();
                    let numbers = self.numbers.clone();
                    let call = numbers.by.get(&f.nr).and_then(|x| x.1).and_then(|r| r.call);
                    return call.map_or(Ok(0), |c| c(self, m, &f.args));
                }
            };
            self.again = None;
            match out {
                Ok(()) => {}
                Err(Out::Wait(w)) => {
                    let f = self.frame(m);
                    f.steps.push(step);
                    f.waiting = true;
                    return Err(Out::Wait(w));
                }
                Err(Out::Open) => return Err(Out::Open),
                Err(Out::Fault(Fault::Page { at, why: Why::Guard, .. })) if self.grow_stack(m, at) => {
                    self.frame(m).steps.push(step)
                }
                Err(e) => {
                    self.task(m).frames.pop();
                    return match e {
                        Out::Fault(_) => station::fail(self, m, 998),
                        e => Err(e),
                    };
                }
            }
        }
    }

    pub fn callback_return(&mut self, m: &mut Machine, a: &A) -> Reply {
        let mut out = [0; 24];
        let whole = a[1] as u32 >= 24 && m.cpu.peek(a[0], &mut out) == 24;
        let at = |i: usize| u64::from_le_bytes(out[i..i + 8].try_into().unwrap());
        let len = if whole { (at(8) as u32 as usize).min(MOST_BACK) } else { 0 };
        let back = if len != 0 && at(16) != 0 { m.cpu.read_vec(at(16), len).unwrap_or_default() } else { vec![] };
        let f = self.frame(m);
        if let Some(b) = f.called.take() {
            let place = self.task(m).teb + CALLED;
            m.cpu.poke(place, &b);
        }
        let f = self.frame(m);
        f.value = at(0);
        f.back = back.into();
        m.cpu.regs = (*f.regs).clone();
        let (nr, args) = (f.nr, f.args);
        self.current = (nr, args);
        let r = self.go_on(m);
        self.close_call(m, nr, args, r)
    }

    pub fn enter_user(&mut self, m: &mut Machine, api: u32, data: &[u8]) -> Result<(), Out> {
        let (peb, to) = (self.proc(m).peb, self.sys.at.callback);
        let deep = self.task(m).frames.len();
        self.set_value(m, 0);
        self.frame(m).back = Arc::new([]);
        if deep > DEEPEST || m.cpu.read_u64(peb + 0x58).unwrap_or(0) == 0 {
            return Ok(());
        }
        let regs = self.frame(m).regs.clone();
        let sp = regs.r[RSP as usize];
        let at = sp.wrapping_sub(0x58 + data.len() as u64) & !15;
        let b = Bytes::new().to(0x20).u64(at + 0x58).u32(data.len() as u32).u32(api);
        let b = b.u64(regs.pc).u64(0x33).u64(regs.eflags()).u64(sp).u64(0x2b).raw(data);
        if self.put_on_stack(m, at, &b.0).is_err() {
            return Ok(());
        }
        self.enter_native(m, to, at);
        Err(Out::Open)
    }

    pub fn set_up(w: &mut Windows, m: &mut Machine, _: [u64; 8]) -> Result<(), Out> {
        w.enter_user(m, api::SETUP, &[])
    }

    pub fn load_menu(&mut self, m: &mut Machine, module: u64, name: u64) -> Result<(), Out> {
        let b = Bytes::new().to(0x28).u64(module).u64(0).u64(name);
        let mut b = b.to(0x40);
        b.put32(0, 0x40);
        self.enter_user(m, 0x4c, &b.0)
    }

    pub fn extra_bytes(&mut self, m: &mut Machine, len: u32) -> Result<(), Out> {
        self.enter_user(m, 0x7b, &len.to_le_bytes())
    }

    pub fn free_extra(&mut self, m: &mut Machine, window: u64, at: u64) -> Result<(), Out> {
        self.enter_user(m, 0x7c, &Bytes::new().u64(window).u64(at).0)
    }

    pub fn monitor_proc(
        &mut self,
        m: &mut Machine,
        monitor: u64,
        dc: u64,
        rect: [i32; 4],
        param: u64,
        proc: u64,
    ) -> Result<(), Out> {
        let b = rect.iter().fold(Bytes::new().u64(monitor).u64(dc), |b, x| b.u32(*x as u32)).u64(param).u64(proc);
        self.enter_user(m, 0x57, &b.0)
    }

    pub fn load_library(&mut self, m: &mut Machine, path: &str, start: &str) -> Result<(), Out> {
        let mut c = Capture::new();
        let mut parts = vec![];
        for (at, t) in [(0x30, path), (0x40, start)] {
            let b = closed(t, false);
            let len = if t.is_empty() { 0 } else { b.len() as u16 };
            c.b = c.b.u16(len.saturating_sub(2)).u16(len).u32(0).u64(0);
            if len > 0 {
                parts.push((at, b))
            }
        }
        let b = c.close(parts);
        self.enter_user(m, api::LIBRARY, &b)
    }

    pub fn call_window(&mut self, m: &mut Machine, mail: &Mail) -> Result<(), Out> {
        let before = self.hook_step(m, hook::wh::CALL, 0, Hooked::Mail { mail: mail.clone(), answer: None });
        let after = self.hook_of(m, hook::wh::RETURN).map(|_| Step::Called(Box::new(mail.clone())));
        if before.is_none() && after.is_none() {
            return self.call_proc(m, mail);
        }
        let call = [Step::Call(Box::new(mail.clone()))];
        self.next(m, before.into_iter().chain(call).chain(after).collect());
        Ok(())
    }

    fn call_proc(&mut self, m: &mut Machine, mail: &Mail) -> Result<(), Out> {
        let Some(win) = self.win.windows.get(&mail.to) else {
            self.set_value(m, 0);
            return Ok(());
        };
        let proc = win.proc;
        if proc == 0 {
            if let (0, Data::Block(b)) = (mail.msg, &mail.data) {
                return self.dde_event(m, mail.wparam, b);
            }
            self.set_value(m, (mail.msg == 0x81) as u64);
            return Ok(());
        }
        self.call_with(m, mail, proc)
    }

    pub fn call_with(&mut self, m: &mut Machine, mail: &Mail, proc: u64) -> Result<(), Out> {
        let ansi = self.win.windows.get(&mail.to).is_some_and(|x| x.ansi);
        self.call_as(m, mail, proc, ansi)
    }

    pub fn call_as(&mut self, m: &mut Machine, mail: &Mail, proc: u64, ansi: bool) -> Result<(), Out> {
        self.call_through(m, mail, proc, user::WIDE + DISPATCH, ansi)
    }

    fn call_through(&mut self, m: &mut Machine, mail: &Mail, proc: u64, to: usize, ansi: bool) -> Result<(), Out> {
        let Some((at, context)) =
            self.win.windows.get(&mail.to).map(|x| (x.at, x.context)).or((mail.to == 0).then_some((0, 0)))
        else {
            return Ok(());
        };
        let Some(v) = self.proc(m).desktop else { return Ok(()) };
        let pwnd = if at == 0 { 0 } else { v.heap + at as u64 };
        let to = self.desktop.procs.get(to).copied().unwrap_or(0);
        let (api, b) = pack(mail, pwnd, proc, to, ansi);
        let place = self.task(m).teb + CALLED;
        let mut before = [0; 24];
        m.cpu.peek(place, &mut before);
        m.cpu.poke(place, &Bytes::new().u64(mail.to as u64).u64(pwnd).u64(context).0);
        let out = self.enter_user(m, api, &b);
        match out {
            Err(Out::Open) => self.frame(m).called = Some(before),
            _ => _ = m.cpu.poke(place, &before),
        }
        out
    }

    pub fn plain_hook(&mut self, m: &mut Machine, code: u32, a: [u64; 2], proc: u64, to: u64) -> Result<(), Out> {
        self.enter_user(m, api::HOOK, &Bytes::new().u64(code as u64).u64(a[0]).u64(proc).u64(to).u64(0).u64(a[1]).0)
    }

    pub fn call_hook(
        &mut self,
        m: &mut Machine,
        kind: i32,
        code: u32,
        proc: u64,
        ansi: bool,
        what: &Hooked,
    ) -> Result<(), Out> {
        let to = self.desktop.procs.get(if ansi { 19 } else { 43 }).copied().unwrap_or(0);
        let code = code | (kind as u16 as u32) << 16;
        let (api, b) = match what {
            Hooked::Plain { wparam, lparam } => return self.plain_hook(m, code, [*wparam, *lparam], proc, to),
            Hooked::Mouse { wparam, data } => (
                api::HOOK_MOUSE,
                Bytes::new().u64(code as u64).u64(*wparam).u64(proc).u64(to).u64(0).raw(data).to(0x50).0,
            ),
            Hooked::Low { wparam, data } => {
                let api = if data.len() == 0x18 { api::HOOK_LOW_KEY } else { api::HOOK_LOW_MOUSE };
                (api, Bytes::new().u64(code as u64).u64(*wparam).u64(proc).u64(to).raw(data).0)
            }
            Hooked::Rect { wparam, rect } => (
                api::HOOK_RECT,
                Bytes::new().u64(code as u64).u64(*wparam).raw(&win::rect_bytes(rect)).u64(proc).u64(to).0,
            ),
            Hooked::Mail { mail, answer } => {
                if let Some(v) = answer {
                    let teb = self.task(m).teb;
                    m.cpu.poke(teb + ANSWER, &v.to_le_bytes());
                }
                let to = if answer.is_some() { AFTER } else { BEFORE } + if ansi { 0 } else { 24 };
                return self.call_through(m, mail, proc, to, ansi);
            }
            Hooked::Activate { hwnd, mouse, old } => (
                api::HOOK_ACTIVATE,
                Bytes::new().u64(code as u64).u64(*hwnd as u64).u64(*mouse as u64).u64(*old as u64).u64(proc).u64(to).0,
            ),
            Hooked::Message { remove, msg } => (
                api::HOOK_MSG,
                Bytes::new().u64(code as u64).u64(*remove as u64).u64(proc).u64(to).raw(msg).to(0x50).u64(0).0,
            ),
            Hooked::Create { hwnd, create, after } => {
                let mut c = Capture::new();
                c.b = c.b.u64(0).u64(code as u64).u64(*hwnd as u64);
                c.b = create_struct(c.b, create).u64(*after as u64).u64(proc).u64(ansi as u64);
                (api::HOOK_CREATE, c.close(create_texts(create, 0x40, ansi)))
            }
        };
        self.enter_user(m, api, &b)
    }
}

fn create_struct(b: Bytes, c: &Create) -> Bytes {
    let [x, y, cx, cy] = c.place;
    let b = b.u64(c.param).u64(c.module).u64(c.menu).u64(c.parent as u64);
    let b = b.u32(cy as u32).u32(cx as u32).u32(y as u32).u32(x as u32).u32(c.style).u32(0).u64(0);
    b.u64(if let Kind::Atom(a) = c.class { a as u64 } else { 0 }).u64(c.ex as u64)
}

fn create_texts(c: &Create, at: usize, ansi: bool) -> Vec<(usize, Vec<u8>)> {
    let name = c.name.as_ref().map(|n| match n {
        Kind::Name(n) => (at + 0x38, closed(n, ansi)),
        Kind::Atom(id) => {
            (at + 0x38, [if ansi { &[0xff][..] } else { &[0xff, 0xff] }, &id.to_le_bytes(), &[0, 0]].concat())
        }
    });
    let class = if let Kind::Name(n) = &c.class { Some((at + 0x40, closed(n, ansi))) } else { None };
    name.into_iter().chain(class).collect()
}

fn pack(mail: &Mail, pwnd: u64, proc: u64, to: u64, ansi: bool) -> (u32, Vec<u8>) {
    let Mail { msg, wparam, data, .. } = mail;
    let plain = || Bytes::new().u64(pwnd).u64(*msg as u64).u64(*wparam);
    let captured = |wparam: u64| {
        let mut c = Capture::new();
        c.b = c.b.u64(pwnd).u64(*msg as u64).u64(wparam);
        c
    };
    match data {
        Data::Hook(..) => (api::DWORD, plain().u64(0).u64(proc).u64(to).0),
        Data::Num(l) => match *msg {
            0xe => (api::TEXTLENGTH, plain().u64(proc).u64(to).0),
            0x82 => (api::NCDESTROY, plain().u64(*l).u64(proc).u64(to).0),
            _ => (api::DWORD, plain().u64(*l).u64(proc).u64(to).0),
        },
        Data::Text(t) => {
            let mut c = captured(*wparam);
            c.b = c.b.u64(proc).u64(to).u64(0);
            (api::TEXT, c.close(vec![(0x50, closed(t, ansi))]))
        }
        Data::Room(n) => {
            let len = *n as usize * if ansi { 1 } else { 2 };
            let mut c = captured(*wparam);
            c.b = c.b.u64(proc).u64(to).u64(0).u64(len as u64);
            (api::ROOM, c.close(vec![(0x50, vec![0; len.max(8)])]))
        }
        Data::Line(n) => {
            let len = *n as usize * if ansi { 1 } else { 2 };
            let mut c = captured(*wparam);
            c.b = c.b.u64(proc).u64(to).u64(*n as u64).u64(0).u64(len as u64);
            (api::LINE, c.close(vec![(0x58, vec![0; len.max(8)])]))
        }
        Data::Create(x) => {
            let mut c = captured(*wparam);
            c.b = create_struct(c.b.u64(1), x).u64(proc).u64(to);
            (api::CREATE, c.close(create_texts(x, 0x48, ansi)))
        }
        Data::Copy(kind, bytes) => {
            let mut c = captured(*wparam);
            c.b = c.b.u64(1).u64(*kind).u64(bytes.len() as u64).u64(0).u64(proc).u64(to);
            (api::COPYDATA, c.close(vec![(0x58, bytes.to_vec())]))
        }
        Data::Block(b) if *msg == NCCALCSIZE => (api::NCCALCSIZE, plain().u64(proc).u64(to).raw(b).to(0x88).0),
        Data::Block(b) if *msg == 0x53 => {
            let mut c = captured(*wparam);
            c.b = c.b.u64(0).u64(proc).u64(to);
            (api::HELP, c.close(vec![(0x40, b.to_vec())]))
        }
        Data::Block(b) => {
            let api = BLOCKS.iter().find(|x| x.0 == *msg).map_or(api::OUTRECT, |x| x.1);
            let head = if api == api::OUTRECT { plain() } else { plain().raw(b).pad(8) };
            (api, head.u64(proc).u64(to).0)
        }
        Data::Pair => (api::PAIR, Bytes::new().u64(pwnd).u64(*msg as u64).u64(proc).u64(to).0),
    }
}
