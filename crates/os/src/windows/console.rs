//! The console: what conhost and the ConDrv device do for programs with a text window. What the
//! window shows is kept in `cells`. Message numbers and layouts are from the MIT licensed Windows
//! Terminal repository.

use super::callback::{Data, Mail};
use super::cells::{spread, Cell, Part, Screen, Told, COLORS, HALVES, RIGHT};
use super::control::Control;
use super::file::{write_out, Body, File, Want};
use super::typed::{key, keys_changed};
use super::*;
use crate::machine::Place;
use pretend_keep::Keep;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Obj {
    Server,
    Reference,
    Connect,
    Input,
    Output(u8),
    More(u32),
}

/// A handle to a console object. Console 1 is connected to the input and output of the program, the
/// others belong to child processes with a console of their own.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub struct End {
    pub what: Obj,
    pub con: u32,
}

#[derive(Clone, Keep)]
pub struct Console {
    pub host: u32,
    pub said: u64,
    pub in_mode: u32,
    pub in_cp: u32,
    pub out_cp: u32,
    pub screens: BTreeMap<u32, Screen>,
    pub seen: u32,
    pub typed: Arc<Vec<typed::Record>>,
    pub title: Arc<str>,
    pub first_title: Arc<str>,
    pub alias: Arc<Vec<[String; 3]>>,
    pub rest: Arc<Vec<u16>>,
    pub place: u64,
    pub cut: Arc<Vec<u8>>,
    begun: Arc<Vec<u8>>,
    made_for: Option<(u32, u32)>,
    pub window: Shown,
    pub hwnd: u32,
    fits: [(i16, i16); 2],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Shown {
    Window,
    Hidden,
    Nothing,
}

impl Default for Console {
    fn default() -> Self {
        Console {
            host: 7204,
            said: 0,
            in_mode: 0x1f7,
            in_cp: 437,
            out_cp: 437,
            screens: [(0, Screen::new((120, 30), (120, 30)))].into(),
            seen: 0,
            typed: Default::default(),
            title: "".into(),
            first_title: "".into(),
            alias: Default::default(),
            rest: Default::default(),
            place: 0,
            cut: Default::default(),
            begun: Default::default(),
            made_for: None,
            window: Shown::Window,
            hwnd: 0,
            fits: [(0, 0); 2],
        }
    }
}

impl Console {
    pub fn screen(&mut self, n: u32) -> &mut Screen {
        let n = if self.screens.contains_key(&n) { n } else { 0 };
        self.screens.entry(n).or_insert_with(|| Screen::new((120, 30), (120, 30)))
    }
}

impl Console {
    fn begin(&mut self, who: (u32, u32), b: &[u8]) {
        let v = |i: usize| b.get(i..i + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
        if b.len() < 0x24 || self.made_for.is_some() {
            return;
        }
        self.made_for = Some(who);
        let (flags, title) = (v(8), v(0x22) as usize);
        self.title = from_wide(&b[0x24..b.len().min(0x24 + title)]).into();
        self.first_title = self.title.clone();
        self.window = match (b[0x21], flags & 1 != 0 && v(0xe) == 0) {
            (0, _) => Shown::Nothing,
            (_, true) => Shown::Hidden,
            _ => Shown::Window,
        };
        let s = self.screen(0);
        if flags & 0x10 != 0 {
            s.color = v(0xc) & 0xff
        }
        if flags & 8 != 0 {
            let (w, h) = s.window;
            s.resize((v(0x10) as i16).max(w), (v(0x12) as i16).max(h));
        }
    }
}

const LOOK: (u32, u32, [i32; 4]) = (0x4cf_0000, 0xc_0110, [130, 130, 0, 0]);
fn fit(w: &mut Windows, m: &mut Machine, con: u32) {
    use win::style::{HSCROLL, VSCROLL};
    let Some(c) = w.cons.get_mut(&con).filter(|c| c.hwnd != 0) else { return };
    let Some(s) = c.screens.get(&c.seen) else { return };
    let (h, seen, all) = (c.hwnd, s.window, s.size);
    if c.fits == [seen, all] {
        return;
    }
    c.fits = [seen, all];
    let (across, down) = (all.0 > seen.0, all.1 > seen.1);
    let (cx, cy) = (seen.0 as i32 * 8, seen.1 as i32 * 16);
    w.change(m, h, |x| {
        x.style = x.style & !(HSCROLL | VSCROLL) | across as u32 * HSCROLL | down as u32 * VSCROLL;
        let [l, t, ..] = x.rect;
        x.rect = [l, t, l + cx + 16 + down as i32 * 17, t + cy + 39 + across as i32 * 17];
        x.client = [l + 8, t + 31, l + 8 + cx, t + 31 + cy]
    });
    frame(w, m, h)
}

pub fn window(w: &mut Windows, m: &mut Machine, con: u32) -> u32 {
    let Some(c) = w.cons.get(&con).filter(|c| c.window != Shown::Nothing) else { return 0 };
    if w.win.windows.contains_key(&c.hwnd) {
        return c.hwnd;
    }
    let (title, seen, who) = (c.title.clone(), c.window == Shown::Window, c.made_for);
    w.desktop_memory(m);
    let desk = w.desk_of(m);
    let Some(id) = w.win.desks.iter().find(|d| d.1.id == desk.id).map(|d| *d.0) else { return 0 };
    let class = w.win.classes.iter().find(|c| &*c.1.name == win::CONSOLE).map_or(0, |c| *c.0);
    let mut x = win::Window::new(class, 0, 0, id);
    (x.style, x.ex, x.rect) = LOOK;
    x.style |= if seen { win::style::VISIBLE } else { 0 };
    (x.parent, x.console) = (desk.root, who);
    let h = w.add_window(m, x).unwrap_or(0);
    let c = w.cons.entry(con).or_default();
    (c.hwnd, c.fits) = (h, [(0, 0); 2]);
    fit(w, m, con);
    w.set_text(m, h, Some(&title));
    frame(w, m, h);
    h
}

fn frame(w: &mut Windows, m: &mut Machine, h: u32) {
    if w.win.windows.get(&h).is_some_and(|x| x.style & win::style::VISIBLE != 0) {
        w.draw_frame(m, h)
    }
}

pub fn hear(w: &mut Windows, m: &mut Machine, mail: &Mail) -> u64 {
    let text = w.win.windows[&mail.to].text.clone().unwrap_or_default();
    match (mail.msg, &mail.data) {
        (0xc, Data::Text(t)) => {
            w.set_text(m, mail.to, Some(t));
            1
        }
        (0xd, Data::Room(n)) => {
            let b = to_wide(&text);
            let b = &b[..b.len().min(n.saturating_sub(1) as usize * 2)];
            w.frame(m).back = b.into();
            b.len() as u64 / 2
        }
        (0xe, _) => text.encode_utf16().count() as u64,
        (0x10, _) => {
            w.partial(m, "closing a console window does not end its programs");
            0
        }
        _ => 0,
    }
}

pub fn left(w: &mut Windows, m: &mut Machine, con: u32) {
    if w.procs.values().any(|p| p.exit.is_none() && p.console == con) {
        return;
    }
    let h = w.cons.get_mut(&con).map_or(0, |c| std::mem::take(&mut c.hwnd));
    if w.win.windows.contains_key(&h) {
        w.remove_window(m, h)
    }
}

const NT: &str = r"\Device\ConDrv";

pub fn reference() -> File {
    File::new("the console", NT, Body::Con(End { what: Obj::Reference, con: 1 }))
}

pub fn stream(i: u8) -> File {
    let o = if i == 0 { Obj::Input } else { Obj::Output(i) };
    File::new(
        ["the console input", "the console output", "the console error output"][i as usize],
        NT,
        Body::Con(End { what: o, con: 1 }),
    )
}

pub fn open(w: &mut Windows, m: &mut Machine, name: &str, want: &Want, from: Option<u32>) -> Result<(File, u32), Out> {
    let mut con = from.unwrap_or(w.proc(m).console);
    let (mut o, text) = match name.trim_start_matches('\\').to_lowercase().as_str() {
        "server" => (Obj::Server, "a console"),
        "reference" => (Obj::Reference, "the console"),
        "connect" => (Obj::Connect, "the console"),
        "input" | "currentin" => (Obj::Input, "the console input"),
        "output" | "currentout" => (Obj::Output(1), "the console output"),
        "console" => match want.access >> 30 {
            1 => (Obj::Output(1), "the console output"),
            2 => (Obj::Input, "the console input"),
            _ => return Err(Out::St(st::INVALID_PARAMETER)),
        },
        "screenbuffer" => {
            if want.ea.0 != 0 && m.cpu.read_u32(want.ea.0 + 9)? != 1 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            (Obj::More(0), "a console screen buffer")
        }
        n => return unknown(format!("unsupported console object {n:?}")),
    };
    let mut look = vec![];
    if o == Obj::Connect && want.ea.0 != 0 {
        let b = m.cpu.read_vec(want.ea.0, want.ea.1.min(4096) as usize)?;
        let mut at = 0;
        while let Some([a, c, d, e, _, n, v, u]) = b.get(at..at + 8) {
            let from = at + 9 + *n as usize;
            let name = b.get(at + 8..from - 1).unwrap_or(&[]);
            if name == b"server" {
                look = b.get(from..from + u16::from_le_bytes([*v, *u]) as usize).unwrap_or(&[]).to_vec()
            }
            if name == b"attach" {
                let id = b
                    .get(from..from + u16::from_le_bytes([*v, *u]) as usize)
                    .unwrap_or(&[])
                    .iter()
                    .rev()
                    .fold(0, |x, y| x << 8 | *y as u64);
                let id = if id as u32 == u32::MAX { w.proc(m).parent } else { id as u32 };
                con = match w.procs.get(&id).filter(|p| p.exit.is_none()) {
                    None => return Err(Out::St(st::INVALID_PARAMETER)),
                    Some(p) => p.console,
                };
            }
            match u32::from_le_bytes([*a, *c, *d, *e]) as usize {
                0 => break,
                n => at += n,
            }
        }
    }
    match o {
        Obj::Server => {
            let used = w.procs.values().any(|p| p.exit.is_none() && p.console == 1);
            con = if used { w.cons.keys().last().map_or(1, |n| *n).max(1) + 1 } else { 1 };
            let host = w.new_id();
            let size = (120, if con == 1 { 30 } else { 9001 });
            w.cons.insert(
                con,
                Console { host, screens: [(0, Screen::new(size, (120, 30)))].into(), ..Default::default() },
            );
        }
        _ if con == 0 => return Err(Out::St(st::INVALID_HANDLE)),
        Obj::Connect => {
            w.proc(m).console = con;
            let who = (m.pid(), m.tid());
            w.cons.entry(con).or_default().begin(who, &look)
        }
        Obj::More(0) => {
            let c = w.cons.entry(con).or_default();
            let n = (1..).find(|n| !c.screens.contains_key(n)).unwrap();
            if n > 1000 {
                return Err(Out::St(st::NO_MEMORY));
            }
            let size = c.screen(c.seen).window;
            let mut new = Screen::new(size, size);
            new.users = 1;
            c.screens.insert(n, new);
            o = Obj::More(n)
        }
        Obj::Output(1) => {
            let c = w.cons.entry(con).or_default();
            if c.seen > 0 {
                o = Obj::More(c.seen);
                c.screen(c.seen).users += 1
            }
        }
        _ => {}
    }
    let f = File {
        access: want.access,
        options: want.options,
        share: want.share,
        ..File::new(text, NT, Body::Con(End { what: o, con }))
    };
    Ok((f, 1))
}

pub fn read(w: &mut Windows, m: &mut Machine, c: &End, buf: u64, len: u64) -> Result<(u32, u64), Out> {
    if c.what != Obj::Input {
        return Err(Out::St(st::INVALID_HANDLE));
    }
    if len == 0 {
        return Ok((st::SUCCESS, 0));
    }
    typed::fill(w, m, c.con, &[], 0)?;
    let c = w.cons.entry(c.con).or_default();
    if c.at_end() {
        return Ok((st::SUCCESS, 0));
    }
    let place = c.place;
    let b = c.take_bytes(m, len as usize);
    m.cpu.write(buf, &b)?;
    m.flow(buf, b.len() as u64, true, Place::Input(place));
    Ok((st::SUCCESS, b.len() as u64))
}

pub fn close_screen(w: &mut Windows, con: u32, n: u32) {
    let Some(c) = w.cons.get_mut(&con) else { return };
    if let Some(s) = c.screens.get_mut(&n) {
        s.users = s.users.saturating_sub(1);
        if s.users == 0 {
            c.screens.remove(&n);
            c.seen = if c.seen == n { 0 } else { c.seen }
        }
    }
}

pub fn flush(w: &mut Windows, m: &mut Machine, c: &End, access: u32) -> Result<(), Out> {
    match c.what {
        _ if access & 2 == 0 => return Err(Out::St(st::ACCESS_DENIED)),
        Obj::Input => {}
        _ => return Err(Out::St(st::INVALID_HANDLE)),
    }
    w.cons.entry(c.con).or_default().typed = Default::default();
    if c.con == 1 {
        let i = &mut m.sys.world.input;
        i.pos = i.pos.max(i.data.len() as u64)
    }
    keys_changed(w, m, c.con);
    Ok(())
}

pub fn write(w: &mut Windows, m: &mut Machine, c: &End, b: &[u8]) -> Result<Place, Out> {
    if !matches!(c.what, Obj::Output(_) | Obj::More(_)) {
        return Err(Out::St(st::INVALID_HANDLE));
    }
    show(w, m, c, b, None)
}

fn show(w: &mut Windows, m: &mut Machine, e: &End, b: &[u8], t: Option<&str>) -> Result<Place, Out> {
    let con = e.con;
    let (to, n) = match e.what {
        Obj::Output(k) => (k, 0),
        Obj::More(n) => (1, n),
        _ => (1, 0),
    };
    let c = w.cons.entry(con).or_default();
    let t = match t {
        Some(t) => t.to_string(),
        None => {
            let (cp, all) = (c.out_cp, [&c.begun[..], b].concat());
            let (t, used) = codepages::text(m, cp, &all);
            c.begun = Arc::new(all[used..].to_vec());
            t
        }
    };
    let Told { answer, title } = c.screen(n).write(&t);
    if let Some(t) = title {
        c.title = t.as_str().into();
        let h = c.hwnd;
        w.set_text(m, h, Some(&t))
    }
    let c = w.cons.entry(con).or_default();
    if !answer.is_empty() {
        let typed = Arc::make_mut(&mut c.typed);
        typed.extend(answer.encode_utf16().map(|k| key(k, true)));
        keys_changed(w, m, con)
    }
    if con == 1 {
        return write_out(m, to, b);
    }
    let c = w.cons.entry(con).or_default();
    let at = c.said;
    c.said += b.len() as u64;
    let t = t.trim();
    if !t.is_empty() {
        let cut: String = t.chars().take(300).collect();
        let more = if cut.len() < t.len() { " ..." } else { "" };
        m.event(What::Process {
            text: format!("writes to a console of its own, which is not visible: {cut:?}{more}").into(),
        })
    }
    Ok(Place::Stream(1 << 30 | con, at))
}

fn needs(nr: u32) -> Option<(Option<bool>, u32)> {
    Some(match (nr >> 24, nr & 0xff_ffff) {
        (1, 1) => (None, 1),
        (1, 2) => (None, 2),
        (1, 3..=5) => (Some(true), 1),
        (2, 3 | 16) => (Some(true), 2),
        (2, 7 | 15 | 19) | (3, 2..=4) => (Some(false), 1),
        (1, 6) | (2, 0 | 2 | 5 | 6 | 8..=14 | 17 | 18) | (3, 5 | 13 | 44) => (Some(false), 2),
        _ => return None,
    })
}

pub fn control(w: &mut Windows, m: &mut Machine, e: &End, access: u32, c: &Control) -> Result<(u32, u64), Out> {
    match c.code >> 2 & 0xfff {
        5 => {}
        8 => return c.give(m, &(w.cons.entry(e.con).or_default().host as u64).to_le_bytes()),
        13 if e.what == Obj::Server => return Ok((st::SUCCESS, 0)),
        _ => return c.unknown(m, "the console"),
    }
    let head = c.read(m)?;
    let u32_at = |b: &[u8], i: usize| b.get(i..i + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    let u64_at = |b: &[u8], i: usize| b.get(i..i + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
    let (client, ins, outs) = (u64_at(&head, 0), u32_at(&head, 8) as usize, u32_at(&head, 12) as usize);
    if ins > 32 || outs > 32 || head.len() < 16 + (ins + outs) * 16 || ins == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    let list: Vec<(u64, u64)> =
        (0..ins + outs).map(|i| (u32_at(&head, 16 + i * 16) as u64, u64_at(&head, 24 + i * 16))).collect();
    let (ins, outs) = list.split_at(ins);
    let msg = m.cpu.read_vec(ins[0].1, ins[0].0.min(4096) as usize)?;
    let mut data = vec![];
    for (n, at) in &ins[1..] {
        data.extend(m.cpu.read_vec(*at, (*n).min(1 << 22) as usize)?)
    }
    let target = match client {
        0 => Some((e.what, access)),
        h => match w.file(m, h, 0)?.1 {
            File { body: Body::Con(o), access, .. } => Some((o.what, *access)),
            _ => return Err(Out::St(st::INVALID_HANDLE)),
        },
    };
    let target = target.filter(|o| matches!(o.0, Obj::Input | Obj::Output(_) | Obj::More(_)));
    let nr = u32_at(&msg, 0);
    if let Some((input, need)) = needs(nr) {
        let (what, have) = target.ok_or(Out::St(st::INVALID_HANDLE))?;
        if have & need == 0 {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        if input.is_some_and(|i| i != (what == Obj::Input)) {
            return Err(Out::St(st::INVALID_HANDLE));
        }
    }
    let target = target.map(|t| t.0);
    let screen = if let Some(Obj::More(n)) = target { n } else { 0 };
    let room = outs.get(1).copied().unwrap_or((0, 0));
    let mut msg =
        Msg { nr, body: msg.get(8..).unwrap_or(&[]).to_vec(), data, room, target, info: 0, con: e.con, screen };
    let s = msg.run(w, m)?;
    fit(w, m, e.con);
    if let Some((n, at)) = outs.first() {
        m.cpu.write(*at, &msg.body[..msg.body.len().min(*n as usize)])?
    }
    Ok((s, msg.info))
}

fn put(c: &mut Cell, new: Cell, kind: u32) {
    *c = if kind == 3 { (c.0, c.1 & HALVES | new.1 & !HALVES) } else { (new.0, c.1 & !HALVES | new.1) }
}

fn lone(c: u16) -> u16 {
    if (0xd800..0xe000).contains(&c) {
        0xfffd
    } else {
        c
    }
}

fn half(m: &mut Machine, cp: u32, c: Cell) -> u16 {
    let b = codepages::units(m, cp, &[lone(c.0)]);
    b.get((c.1 & RIGHT != 0) as usize).or(b.first()).copied().unwrap_or(63) as u16
}

fn joined(m: &mut Machine, cp: u32, cells: &[Cell]) -> Vec<Cell> {
    let mut v: Vec<Cell> = vec![];
    while let Some(c) = cells.get(v.len()) {
        let first = c.0 as u8;
        let next = cells.get(v.len() + 1).filter(|_| first > 127 && codepages::text(m, cp, &[first]).1 == 0);
        match next {
            Some(d) => {
                let all = codepages::text(m, cp, &[first, d.0 as u8]).0.encode_utf16().next().unwrap_or(63);
                v.extend([(all, c.1), (all, d.1)])
            }
            None => v.push((one(m, cp, first as u16), c.1)),
        }
    }
    v
}

fn one(m: &mut Machine, cp: u32, b: u16) -> u16 {
    codepages::text(m, cp, &[b as u8]).0.encode_utf16().next().unwrap_or(63)
}

fn part(b: &[u8]) -> Part {
    let v = |i: usize| b.get(i * 2..i * 2 + 2).map_or(0, |b| i16::from_le_bytes([b[0], b[1]]));
    Part { x: (v(0), v(2)), y: (v(1), v(3)) }
}

fn part_bytes(p: Part, asked: Part) -> Vec<u8> {
    let (x, y) = (asked.x.0, asked.y.0);
    let p = if p.is_empty() { Part { x: (x, x.wrapping_sub(1)), y: (y, y.wrapping_sub(1)) } } else { p };
    [p.x.0, p.y.0, p.x.1, p.y.1].iter().flat_map(|v| v.to_le_bytes()).collect()
}

struct Msg {
    nr: u32,
    body: Vec<u8>,
    data: Vec<u8>,
    room: (u64, u64),
    target: Option<Obj>,
    info: u64,
    con: u32,
    screen: u32,
}

impl Msg {
    fn get(&self, at: usize) -> u32 {
        self.body.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn yes(&self, at: usize) -> bool {
        self.body.get(at).is_some_and(|b| *b != 0)
    }

    fn put(&mut self, at: usize, v: &[u8]) {
        if let Some(b) = self.body.get_mut(at..at + v.len()) {
            b.copy_from_slice(v)
        }
    }

    fn put32(&mut self, at: usize, v: u32) {
        self.put(at, &v.to_le_bytes())
    }

    fn send(&mut self, m: &mut Machine, b: &[u8]) -> Result<u64, Out> {
        let n = (b.len() as u64).min(self.room.0);
        m.cpu.write(self.room.1, &b[..n as usize])?;
        self.info = n;
        Ok(n)
    }

    fn text(&self, m: &mut Machine, wide: bool, cp: u32) -> String {
        if wide {
            from_wide(&self.data)
        } else {
            codepages::text(m, cp, &self.data).0
        }
    }

    fn run(&mut self, w: &mut Windows, m: &mut Machine) -> Result<u32, Out> {
        let input = self.target == Some(Obj::Input);
        let con = w.cons.entry(self.con).or_default();
        let (cp, in_cp) = (con.out_cp, con.in_cp);
        let point = |v: u32| (v as i16, (v >> 16) as i16);
        let coord = |b: Bytes, (x, y): (i16, i16)| b.u16(x as u16).u16(y as u16);
        let i = &m.sys.world.input;
        let left = if self.con == 1 { i.data.len() as u64 - i.pos.min(i.data.len() as u64) } else { 0 };
        match (self.nr >> 24, self.nr & 0xff_ffff) {
            (1, 0) => {
                let v = if self.yes(4) { con.out_cp } else { con.in_cp };
                self.put32(0, v)
            }
            (2, 4) => {
                let v = self.get(0);
                if !codepages::valid(m, v) {
                    return Ok(st::INVALID_PARAMETER);
                }
                if !codepages::known(m, v) && w.noted.insert(format!("code page {v}").into()) {
                    m.note(format!("text in code page {v} is treated as UTF-8 in the console"), Sure::Partial)
                }
                let con = w.cons.entry(self.con).or_default();
                if self.yes(4) {
                    (con.out_cp, con.begun) = (v, Default::default())
                } else {
                    (con.in_cp, con.cut) = (v, Default::default())
                }
            }
            (1, 1) => {
                let v = if input { con.in_mode } else { con.screen(self.screen).mode };
                self.put32(0, v)
            }
            (1, 2) => {
                let v = self.get(0);
                if input {
                    // the flags for QuickEdit, insert mode and window position imply
                    // `ENABLE_EXTENDED_FLAGS`
                    con.in_mode = if v & 0x160 != 0 { v | 0x80 } else { v };
                    if v & !0x3ff != 0 || v & 6 == 4 {
                        return Ok(st::INVALID_PARAMETER);
                    }
                } else {
                    if v & !0x1f != 0 {
                        return Ok(st::INVALID_PARAMETER);
                    }
                    con.screen(self.screen).mode = v
                }
            }
            (1, 3) => self.put32(0, typed::count(w, m, self.con)),
            (1, 4) => return self.events(w, m),
            (1, 5) => return self.read_line(w, m),
            (1, 6) => {
                let wide = self.yes(4);
                let t = wide.then(|| from_wide(&self.data));
                let e = End { what: self.target.unwrap_or(Obj::Output(1)), con: self.con };
                show(w, m, &e, t.as_ref().map_or(&self.data, |t| t.as_bytes()), t.as_deref())?;
                self.put32(0, self.data.len() as u32)
            }
            (1, 7) => {}
            (1, 8) => return Ok(st::NOT_SUPPORTED),
            // 1 fills with narrow characters, 2 with wide ones, 3 with attributes
            (2, 0) => {
                let ((x, y), kind, v) = (point(self.get(0)), self.get(4), self.get(8) as u16);
                let v = if kind == 1 && v > 127 { one(m, cp, v) } else { v };
                let of = if kind == 3 { vec![(0, v)] } else { spread(&[v]) };
                let s = con.screen(self.screen);
                let n = s.each(x, y, (self.get(12) as usize).saturating_mul(of.len()), |i, c| {
                    put(c, of[i % of.len()], kind)
                });
                if n > 0 && kind != 3 {
                    s.mend(x, y, n)
                }
                self.put32(12, (n / of.len()) as u32)
            }
            (2, 1) => return press(w, m, self.con, self.get(0), self.get(4)),
            (2, 2) => con.seen = self.screen,
            (2, 3) => {
                con.typed = Default::default();
                m.sys.world.input.pos += left;
                keys_changed(w, m, self.con)
            }
            (2, 5) => {
                let c = con.screen(self.screen).cursor;
                self.put32(0, c.0);
                self.put(4, &[c.1])
            }
            (2, 6) => {
                let v = self.get(0);
                if !(1..=100).contains(&v) {
                    return Ok(st::INVALID_PARAMETER);
                }
                con.screen(self.screen).cursor = (v, self.yes(4) as u8)
            }
            (2, 7) => {
                let s = con.screen(self.screen);
                let b = coord(coord(coord(Bytes::new(), s.size), s.at), s.from).u16(s.color);
                let b = coord(coord(b, s.window), (s.size.0.min(240), s.size.1.min(63))).u16(0xf5).u8(0).to(28);
                let b = COLORS.iter().fold(b, |b, c| b.u32(*c));
                self.put(0, &b.0)
            }
            (2, 8 | 9) => {
                let (x, y) = point(self.get(0));
                let whole = self.nr & 0xff_ffff == 8;
                let window = point(self.get(14));
                let s = con.screen(self.screen);
                if whole && window.0 > 0 && window.1 > 0 {
                    s.window = (window.0.min(x), window.1.min(y))
                }
                if !s.resize(x, y) {
                    return Ok(st::INVALID_PARAMETER);
                }
                if whole {
                    s.color = self.get(12) as u16
                }
            }
            (2, 10) => {
                let at = point(self.get(0));
                let s = con.screen(self.screen);
                if s.after(at.0, at.1) == 0 {
                    return Ok(st::INVALID_PARAMETER);
                }
                s.go(at.0, at.1)
            }
            (2, 11) => self.put32(0, 240 | 63 << 16),
            (2, 12) => {
                let (from, to) = (part(&self.body), point(self.get(18)));
                let mut fill = (self.get(22) as u16, (self.get(22) >> 16) as u16);
                if !self.yes(17) && fill.0 > 127 {
                    fill.0 = one(m, cp, fill.0)
                }
                let s = con.screen(self.screen);
                let clip = if self.yes(16) { part(&self.body[8..]) } else { s.all() };
                s.move_part(from, clip, to, fill)
            }
            (2, 13) => {
                let v = self.body.get(..2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
                if v & 0x2000 != 0 {
                    return Ok(st::INVALID_PARAMETER);
                }
                con.screen(self.screen).color = v & !HALVES
            }
            (2, 14) => {
                let p = part(self.body.get(2..).unwrap_or(&[]));
                let s = con.screen(self.screen);
                let (o, add) =
                    (s.part_shown(), |a: (i16, i16), b: (i16, i16)| (a.0.saturating_add(b.0), a.1.saturating_add(b.1)));
                if !s.show(if self.yes(0) { p } else { Part { x: add(o.x, p.x), y: add(o.y, p.y) } }) {
                    return Ok(st::INVALID_PARAMETER);
                }
            }
            (2, 15) => {
                let ((mut x, mut y), kind) = (point(self.get(0)), self.get(4));
                let s = con.screen(self.screen);
                let n = (self.room.0 as usize / if kind == 1 { 1 } else { 2 }).min(s.after(x, y));
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    let c = s.cell(x, y);
                    match kind {
                        3 => v.push(c.1),
                        _ if c.1 & RIGHT != 0 => {}
                        _ => v.push(lone(c.0)),
                    }
                    (x, y) = if x + 1 < s.size.0 { (x + 1, y) } else { (0, y.saturating_add(1)) }
                }
                let b = if kind == 1 {
                    codepages::units(m, cp, &v)
                } else {
                    v.iter().flat_map(|c| c.to_le_bytes()).collect()
                };
                let n = self.send(m, &b)?;
                self.put32(8, if kind == 1 { n } else { n / 2 } as u32)
            }
            (2, 16) => {
                let mut new: Vec<typed::Record> = self.data.chunks_exact(20).map(|c| c.try_into().unwrap()).collect();
                if !self.yes(4) {
                    new.iter_mut().for_each(|r| typed::widened(m, in_cp, r))
                }
                self.put32(0, new.len() as u32);
                let typed = Arc::make_mut(&mut con.typed);
                if new.len() + typed.len() > 1 << 16 {
                    return Ok(st::NO_MEMORY);
                }
                if self.yes(5) {
                    typed.append(&mut new)
                } else {
                    new.append(typed);
                    *typed = new
                }
                keys_changed(w, m, self.con)
            }
            (2, 17) => {
                let (p, wide) = (part(&self.body), self.yes(8));
                let cells: Vec<Cell> = self
                    .data
                    .chunks_exact(4)
                    .map(|c| (u16::from_le_bytes([c[0], c[1]]), u16::from_le_bytes([c[2], c[3]])))
                    .collect();
                let cells = if wide { cells } else { joined(m, cp, &cells) };
                let s = con.screen(self.screen);
                let q = p.cut(s.all());
                if !q.is_empty() {
                    let across = (p.x.1 as i32 - p.x.0 as i32 + 1) as usize;
                    for y in q.y.0..=q.y.1 {
                        for x in q.x.0..=q.x.1 {
                            let at = (y as i32 - p.y.0 as i32) as usize * across + (x as i32 - p.x.0 as i32) as usize;
                            let Some(c) = cells.get(at) else { break };
                            s.set(x, y, *c)
                        }
                        s.mend(q.x.0, y, (q.x.1 - q.x.0) as usize + 1);
                    }
                    self.drawn(w, m)
                }
                self.put(0, &part_bytes(q, p))
            }
            (2, 19) => {
                let (p, wide) = (part(&self.body), self.yes(8));
                let s = con.screen(self.screen);
                let q = p.cut(s.all());
                let w = (p.x.1 as i32 - p.x.0 as i32 + 1).max(0) as usize;
                let h = (p.y.1 as i32 - p.y.0 as i32 + 1).max(0) as usize;
                let n = w * h;
                if n * 4 > self.room.0 as usize {
                    return Ok(st::INVALID_PARAMETER);
                }
                if !q.is_empty() {
                    let mut b = m.cpu.read_vec(self.room.1, n * 4)?;
                    for y in q.y.0..=q.y.1 {
                        for x in q.x.0..=q.x.1 {
                            let at = ((y as i32 - p.y.0 as i32) as usize * w + (x as i32 - p.x.0 as i32) as usize) * 4;
                            let (c, a) = s.cell(x, y);
                            let c = if wide { lone(c) } else { half(m, cp, (c, a)) };
                            b[at..at + 2].copy_from_slice(&c.to_le_bytes());
                            b[at + 2..at + 4].copy_from_slice(&a.to_le_bytes())
                        }
                    }
                    self.send(m, &b)?;
                }
                self.put(0, &part_bytes(q, p))
            }
            (2, 18) => {
                let ((x, y), kind) = (point(self.get(0)), self.get(4));
                let v: Vec<u16> = match kind {
                    1 => codepages::text(m, cp, &self.data).0.encode_utf16().collect(),
                    _ => self.data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect(),
                };
                let of: Vec<Cell> = if kind == 3 { v.iter().map(|v| (0, *v)).collect() } else { spread(&v) };
                let mut done = 0;
                let s = con.screen(self.screen);
                let n = s.each(x, y, of.len(), |i, c| {
                    put(c, of[i], kind);
                    done += (kind == 3 || of[i].1 & RIGHT == 0) as u32
                });
                if n > 0 && kind != 3 {
                    s.mend(x, y, n)
                }
                self.put32(8, done);
                self.drawn(w, m)
            }
            (2, 20) => {
                let t = if self.yes(5) { con.first_title.clone() } else { con.title.clone() };
                let room = self.room.0 as usize;
                let (n, b) = if self.yes(4) {
                    let b = to_wide(&t);
                    let some = b.len().min((room & !1).saturating_sub(2));
                    let end = if self.yes(5) && some == b.len() { 0 } else { 2 };
                    (b.len() / 2, [&b[..some], &[0; 2][..end]].concat())
                } else {
                    let b = codepages::units(m, in_cp, &t.encode_utf16().collect::<Vec<_>>());
                    if b.len() > room {
                        (0, vec![0])
                    } else {
                        (b.len(), [b, vec![0]].concat())
                    }
                };
                self.send(m, &b)?;
                self.put32(0, n as u32)
            }
            (2, 21) => {
                let t = self.text(m, self.yes(0), in_cp);
                let t = t.trim_end_matches('\0');
                con.title = t.into();
                let h = con.hwnd;
                w.set_text(m, h, Some(t))
            }
            (3, 1) => self.put32(0, 3),
            (3, 3) => {
                if self.get(0) != 0 {
                    return Ok(st::INVALID_PARAMETER);
                }
                self.put(4, &Bytes::new().u16(8).u16(16).0)
            }
            (3, 13) => {
                let size = con.screen(self.screen).size;
                self.put(4, &coord(Bytes::new(), size).0)
            }
            (3, 4) => self.put(4, &Bytes::new().u32(0).u16(8).u16(16).u32(54).u32(400).raw(&to_wide("Consolas")).0),
            (3, 6 | 9 | 10 | 11 | 12 | 24 | 25 | 28 | 29 | 43 | 44) => {}
            (3, 17 | 26 | 27 | 40) => self.put32(0, 0),
            (3, 18..=23) => return self.aliases(m, con),
            (3, 30) => self.put(0, &to_wide("00000409")),
            (3, 31) => {
                let h = window(w, m, self.con);
                self.put(0, &(h as u64).to_le_bytes())
            }
            (3, 41) => {
                let pids = w.procs.values().rev().filter(|p| p.exit.is_none() && p.console == self.con).map(|p| p.pid);
                let pids: Vec<u8> = pids.flat_map(u32::to_le_bytes).collect();
                self.put32(0, pids.len() as u32 / 4);
                if pids.len() as u64 <= self.room.0 {
                    self.send(m, &pids)?;
                }
            }
            (3, 42) => self.put(0, &Bytes::new().u32(50).u32(4).u32(0).0),
            _ => return unknown(format!("unsupported console message {:#x} with {} bytes", self.nr, self.body.len())),
        }
        Ok(st::SUCCESS)
    }

    /// Console aliases: 18 sets one, 19 gets one, 20 and 22 get all of a program, 21 and 23 the list
    /// of programs.
    fn aliases(&mut self, m: &mut Machine, con: &mut Console) -> Result<u32, Out> {
        let (what, cp) = (self.nr & 0xff, con.in_cp);
        let wide = self.yes(match what {
            18 | 19 => 6,
            22 => 0,
            _ => 4,
        });
        let from = |m: &mut Machine, b: &[u8]| if wide { from_wide(b) } else { codepages::text(m, cp, b).0 };
        let to = |m: &mut Machine, t: &str| {
            if wide {
                to_wide(t)
            } else {
                t.chars().flat_map(|c| codepages::bytes(m, cp, c)).collect()
            }
        };
        let (name, exe) = ((self.get(0) & 0xffff) as usize, (self.get(4) & 0xffff) as usize);
        let exe = if what < 20 { exe.min(self.data.len()) } else { self.data.len() };
        let own = from(m, &self.data[..exe]).to_lowercase();
        if what < 20 {
            let end = (exe + name).min(self.data.len());
            let key = from(m, &self.data[exe..end]).to_lowercase();
            let text = from(m, &self.data[end..]);
            let at = con.alias.iter().position(|a| a[0] == own && a[1] == key);
            if what == 18 {
                if key.is_empty() {
                    return Ok(st::INVALID_PARAMETER);
                }
                let list = Arc::make_mut(&mut con.alias);
                match (at, text.is_empty()) {
                    (Some(i), true) => drop(list.remove(i)),
                    (Some(i), false) => list[i][2] = text,
                    (None, true) => {}
                    (None, false) => list.push([own, key, text]),
                }
                return Ok(st::SUCCESS);
            }
            let Some(i) = at else {
                self.put(2, &[0; 2]);
                return Ok(st::UNSUCCESSFUL);
            };
            let b = to(m, &format!("{}\0", con.alias[i][2]));
            if b.len() as u64 > self.room.0 {
                self.put(2, &(self.room.0 as u16).to_le_bytes());
                return Ok(st::BUFFER_TOO_SMALL);
            }
            self.put(2, &(b.len() as u16).to_le_bytes());
            self.send(m, &b)?;
            return Ok(st::SUCCESS);
        }
        let mut t = String::new();
        let mut seen: Vec<&str> = vec![];
        for a in con.alias.iter() {
            if what % 2 == 1 && !seen.contains(&&*a[0]) {
                seen.push(&a[0]);
                t += &format!("{}\0", a[0])
            }
            if what % 2 == 0 && a[0] == own {
                t += &format!("{}={}\0", a[1], a[2])
            }
        }
        let b = to(m, &t);
        let size = if what == 22 { 4 } else { 0 };
        if what > 21 && b.len() as u64 > self.room.0 {
            self.put32(size, 0);
            // `ERROR_BUFFER_OVERFLOW`
            return Ok(0xc007_006f);
        }
        self.put32(size, b.len() as u32);
        if what > 21 {
            self.send(m, &b)?;
        }
        Ok(st::SUCCESS)
    }

    fn read_line(&mut self, w: &mut Windows, m: &mut Machine) -> Result<u32, Out> {
        let (wide, ends) = (self.yes(0), self.yes(1));
        let name = (self.get(0) >> 16) as usize * 2;
        let given = self.data.get(name..).and_then(|b| b.get(..self.get(4) as usize)).unwrap_or(&[]);
        let given = if wide {
            from_wide(given)
        } else {
            codepages::text(m, w.cons.entry(self.con).or_default().in_cp, given).0
        };
        typed::fill(w, m, self.con, &given.encode_utf16().collect::<Vec<_>>(), self.get(8))?;
        let room = self.room.0.min(1 << 20) as usize;
        let c = w.cons.entry(self.con).or_default();
        let place = c.place;
        let b = match wide {
            _ if ends && c.at_end() => vec![],
            true => c.take_wide(room / 2).iter().flat_map(|c| c.to_le_bytes()).collect(),
            false => c.take_bytes(m, room),
        };
        let n = self.send(m, &b)?;
        m.flow(self.room.1, n, true, Place::Input(place));
        self.put32(12, 0);
        self.put32(16, n as u32);
        Ok(st::SUCCESS)
    }

    fn events(&mut self, w: &mut Windows, m: &mut Machine) -> Result<u32, Out> {
        // 1: leave the events in the buffer, 2: do not wait
        let flags = self.get(4) as u16;
        let all = typed::events(w, m, self.con, (self.room.0 / 20) as usize, self.yes(6), flags & 1 != 0);
        if all.is_empty() && flags & 2 == 0 {
            m.sys.world.input.starved |= self.con == 1;
            return Err(w.sleep_until(m, sync::Cond::Key(self.con), false, None, "a key".into()));
        }
        self.send(m, &all.concat())?;
        self.put32(0, all.len() as u32);
        Ok(st::SUCCESS)
    }
}

impl Msg {
    fn drawn(&self, w: &mut Windows, m: &mut Machine) {
        if self.con == 1 && w.noted.insert("console".into()) {
            m.note("the program draws into its console window, which is not part of the output. pretend look SESSION windows shows it", Sure::Exact)
        }
    }
}

fn press(w: &mut Windows, m: &mut Machine, con: u32, what: u32, group: u32) -> Result<u32, Out> {
    if what > 1 {
        return Ok(st::INVALID_PARAMETER);
    }
    let all: Vec<u32> = w.procs.values().filter(|p| p.exit.is_none() && p.console == con).map(|p| p.pid).collect();
    let mut some = false;
    for pid in all {
        if group != 0 && w.group_of(m, pid) != group {
            continue;
        }
        some = true;
        // the system starts a thread in the process, which calls the handlers of the program
        let Some(b) = w.modules(pid).into_iter().find(|x| x.path.to_lowercase().ends_with("\\kernelbase.dll")) else {
            continue;
        };
        let Some((rva, _)) = w.exports(m, pid, b.base).into_iter().find(|e| e.1 == "CtrlRoutine") else { continue };
        let s = thread::Spec { start: b.base + rva as u64, arg: what as u64, ..Default::default() };
        w.new_thread(m, pid, &s)?;
        m.event(What::Process {
            text: format!("{} is sent to process {pid}", ["Ctrl+C", "Ctrl+Break"][what as usize]).into(),
        })
    }
    Ok(if some { st::SUCCESS } else { st::INVALID_PARAMETER })
}
