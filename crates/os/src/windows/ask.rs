//! Reads what only a window itself knows, such as the text of a field. The messages for that go to a
//! copy of the machine, which is then thrown away, so that looking changes nothing.

use super::callback::{window_text, Data, Mail};
use super::screen::{Check, Entry};
use super::win::{style::CHILD, Window};
use super::*;
use crate::machine::{Os, Stop};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Control {
    Button,
    Edit,
    List,
    Combo,
    ListView,
    Tree,
    Tabs,
    Status,
    Tools,
    Slider,
    Progress,
    Other,
}

pub fn control(x: &Window, class: &str) -> Control {
    let c = class.to_ascii_lowercase();
    match x.fnid & 0x3fff {
        0x2a1 => return Control::Button,
        0x2a2 => return Control::Combo,
        0x2a3 | 0x2a6 => return Control::List,
        0x2a5 => return Control::Edit,
        _ if x.style & CHILD == 0 => return Control::Other,
        _ => {}
    }

    const NAMES: &[(&str, Control)] = &[
        ("button", Control::Button),
        ("combobox", Control::Combo),
        ("listbox", Control::List),
        ("edit", Control::Edit),
        ("listview", Control::ListView),
        ("treeview", Control::Tree),
        ("tabcontrol", Control::Tabs),
        ("statusbar", Control::Status),
        ("toolbarwindow", Control::Tools),
        ("trackbar", Control::Slider),
        ("progress", Control::Progress),
    ];
    NAMES.iter().find(|n| c.contains(n.0)).map_or(Control::Other, |n| n.1)
}

#[derive(Clone, Default)]
pub struct Inner {
    pub text: Option<String>,
    pub checked: Option<Check>,
    pub entries: Vec<String>,
    pub chosen: Vec<u32>,
    pub range: Option<[i32; 3]>,
    pub tools: Vec<Entry>,
}

pub type Inners = BTreeMap<u32, Inner>;

const MOST_ASKED: usize = 4000;
const MOST_ENTRIES: u64 = 500;
const PATIENCE: u64 = 40_000_000;
const SLOT: u64 = 0x800;
const TEXT: u64 = 0x80;

#[derive(Clone)]
enum With {
    Number(u64),
    Room(u32),
    Memory(Vec<u8>, Option<usize>),
}

struct Question {
    to: u32,
    msg: u32,
    wparam: u64,
    with: With,
}

fn plain(to: u32, msg: u32, wparam: u64) -> Question {
    Question { to, msg, wparam, with: With::Number(0) }
}

#[derive(Clone, Default)]
struct Answer {
    value: u64,
    text: String,
    memory: Vec<u8>,
}

impl Answer {
    fn count(&self) -> u64 {
        (self.value as u32 as i32).clamp(0, MOST_ENTRIES as i32) as u64
    }

    fn number(&self, at: usize) -> u32 {
        self.memory.get(at..at + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
    }
}

struct Copy {
    m: Machine,
    left: u64,
}

impl Copy {
    fn windows(&self) -> &Windows {
        let Os::Windows(w) = &self.m.sys.os else { unreachable!() };
        w
    }

    fn wide(&self, h: u32) -> bool {
        let w = self.windows();
        w.win.windows.get(&h).and_then(|x| w.procs.get(&x.pid)).is_none_or(|p| p.bits == 64)
    }

    fn ask(&mut self, all: &[Question]) -> Vec<Option<Answer>> {
        let sent = self.m.with_os(|os, m| {
            let Os::Windows(w) = os else { return vec![] };
            Arc::make_mut(w).ask(m, &all[..all.len().min(MOST_ASKED)])
        });
        const SLICE: u64 = 20_000;
        while self.left >= SLICE && sent.iter().flatten().any(|s| !self.windows().win.asked.contains_key(&s.0)) {
            self.left -= SLICE;
            if !matches!(self.m.run(self.m.cpu.icount + SLICE), Stop::Limit) {
                break;
            }
        }
        let answers = sent.into_iter().zip(all).map(|(s, q)| self.answer(s?, q)).collect::<Vec<_>>();
        answers.into_iter().chain(std::iter::repeat(None)).take(all.len()).collect()
    }

    fn answer(&mut self, (number, at): (u64, u64), q: &Question) -> Option<Answer> {
        let w = self.windows();
        let (value, back) = w.win.asked.get(&number)?.clone();
        let (ansi, pid) = w.win.windows.get(&q.to).map(|x| (x.ansi, x.pid))?;
        if at == 0 {
            return Some(Answer { value, text: window_text(&back, value as usize, ansi), memory: vec![] });
        }
        let b = self.m.in_space(pid, |m| m.cpu.read_vec(at, SLOT as usize)).ok()?;
        let t = window_text(&b[TEXT as usize..], SLOT as usize, false);
        Some(Answer { value, text: t, memory: b[..TEXT as usize].to_vec() })
    }

    fn one(&mut self, q: Question) -> Option<Answer> {
        self.ask(&[q]).pop()?
    }
}

impl Windows {
    fn ask(&mut self, m: &mut Machine, all: &[Question]) -> Vec<Option<(u64, u64)>> {
        self.win().asking = true;
        let mut one = |q: &Question| {
            let (tid, pid) = self.win.windows.get(&q.to).map(|x| (x.tid, x.pid))?;
            let (data, at) = match &q.with {
                With::Number(n) => (Data::Num(*n), 0),
                With::Room(n) => (Data::Room(*n), 0),
                With::Memory(b, text) => {
                    let at = self.room_in(m, pid, b, *text)?;
                    (Data::Num(at), at)
                }
            };
            Some((self.ask_window(m, tid, Mail { to: q.to, msg: q.msg, wparam: q.wparam, data }), at))
        };
        all.iter().map(&mut one).collect()
    }

    fn room_in(&mut self, m: &mut Machine, pid: u32, b: &[u8], text: Option<usize>) -> Option<u64> {
        let wide = self.procs.get(&pid)?.bits == 64;
        self.inside(m, pid, |w, m| {
            let (at, _) = w.alloc_at(m, pid, 0, SLOT, mm::RESERVE | mm::COMMIT, mm::READWRITE, u64::MAX).ok()?;
            m.cpu.write(at, b).ok()?;
            if let Some(p) = text {
                let to = (at + TEXT).to_le_bytes();
                m.cpu.write(at + p as u64, &to[..if wide { 8 } else { 4 }]).ok()?
            }
            Some(at)
        })
    }
}

const GETTEXT: u32 = 0xd;
const GETTEXTLENGTH: u32 = 0xe;
const BM_GETCHECK: u32 = 0xf0;
const CB_GETCOUNT: u32 = 0x146;
const CB_GETCURSEL: u32 = 0x147;
const CB_GETLBTEXT: u32 = 0x148;
const LB_GETSEL: u32 = 0x187;
const LB_GETCURSEL: u32 = 0x188;
const LB_GETTEXT: u32 = 0x189;
const LB_GETCOUNT: u32 = 0x18b;
const NONE: u32 = u32::MAX;
const ROOM: u32 = 0x3c0;

pub fn ask_all(m: &mut Machine) -> Inners {
    let snap = m.snap();
    let mut c = Copy { m: Machine::from_snap(&snap), left: PATIENCE };
    let w = c.windows();
    let all: Vec<(u32, Control, u32)> =
        w.win.windows.values().filter(|x| x.tid != 0).map(|x| (x.hwnd, w.control(x.hwnd), x.style)).collect();
    let mut first = vec![];
    for (h, kind, style) in &all {
        first.push(plain(*h, GETTEXTLENGTH, 0));
        let more: &[u32] = match kind {
            Control::Button if matches!(style & 0xf, 2..=6 | 9) => &[BM_GETCHECK],
            Control::List => &[LB_GETCOUNT, LB_GETCURSEL],
            Control::Combo => &[CB_GETCOUNT, CB_GETCURSEL],
            _ => &[],
        };
        first.extend(more.iter().map(|msg| plain(*h, *msg, 0)))
    }
    let styles: BTreeMap<u32, u32> = all.iter().map(|x| (x.0, x.2)).collect();
    let mut inner = Inners::new();
    let mut second = vec![];
    for (q, a) in first.iter().zip(c.ask(&first)) {
        let Some(a) = a else { continue };
        let (h, style) = (q.to, styles[&q.to]);
        let i = inner.entry(h).or_default();
        match q.msg {
            GETTEXTLENGTH => {
                let n = a.value.min(0x7ffe) + 1;
                second.push(Question { to: h, msg: GETTEXT, wparam: n, with: With::Room(n as u32) })
            }
            BM_GETCHECK => i.checked = [Check::No, Check::Yes, Check::Between].get(a.value as usize).copied(),
            LB_GETCURSEL | CB_GETCURSEL => i.chosen.extend(Some(a.value as u32).filter(|v| *v != NONE)),
            LB_GETCOUNT | CB_GETCOUNT => {
                let list = q.msg == LB_GETCOUNT;
                if style & 0x30 == 0 || style & if list { 0x40 } else { 0x200 } != 0 {
                    let msg = if list { LB_GETTEXT } else { CB_GETLBTEXT };
                    second.extend((0..a.count()).map(|k| Question { to: h, msg, wparam: k, with: With::Room(0x2000) }))
                }
                if list && style & 0x808 != 0 {
                    second.extend((0..a.count()).map(|k| plain(h, LB_GETSEL, k)))
                }
            }
            _ => {}
        }
    }
    let answers = c.ask(&second);
    for q in second.iter().filter(|q| q.msg == LB_GETSEL) {
        inner.entry(q.to).or_default().chosen.clear()
    }
    for (q, a) in second.iter().zip(answers) {
        let i = inner.entry(q.to).or_default();
        match q.msg {
            GETTEXT => i.text = a.map(|a| a.text),
            LB_GETSEL => i.chosen.extend(a.filter(|a| a.value as u32 as i32 > 0).map(|_| q.wparam as u32)),
            _ => i.entries.push(a.map_or(String::new(), |a| a.text)),
        }
    }
    for (h, kind, _) in all {
        let new = match kind {
            Control::ListView => c.list_view(h),
            Control::Tree => c.tree(h),
            Control::Tabs => c.tabs(h),
            Control::Status => c.status(h),
            Control::Tools => c.tools(h),
            Control::Slider => c.range(h, [(0x400, 0), (0x401, 0), (0x402, 0)]),
            Control::Progress => c.range(h, [(0x408, 0), (0x407, 1), (0x407, 0)]),
            _ => continue,
        };
        let i = inner.entry(h).or_default();
        if let Some(n) = new {
            (i.entries, i.chosen, i.tools, i.range) = (n.entries, n.chosen, n.tools, n.range)
        }
    }
    inner
}

impl Copy {
    fn list_view(&mut self, h: u32) -> Option<Inner> {
        let n = self.one(plain(h, 0x1004, 0))?.count();
        let header = self.one(plain(h, 0x101f, 0))?.value as u32;
        let details = self.windows().win.windows.get(&h)?.style & 3 == 1;
        let columns = if details && header != 0 { self.one(plain(header, 0x1200, 0))?.count().clamp(1, 30) } else { 1 };
        let wide = self.wide(h);
        let item = |column: u32| {
            let b = Bytes::new().u32(1).u32(0).u32(column).u32(0).u32(0);
            if wide { b.pad(8).u64(0).u32(ROOM).to(0x58) } else { b.u32(0).u32(ROOM).to(0x3c) }.0
        };
        let text = Some(if wide { 24 } else { 20 });
        let of = |i: u64, k: u64| Question { to: h, msg: 0x1073, wparam: i, with: With::Memory(item(k as u32), text) };
        let cells: Vec<Question> =
            (0..n).flat_map(|i| (0..columns).map(move |k| (i, k))).map(|(i, k)| of(i, k)).collect();
        let texts: Vec<String> = self.ask(&cells).into_iter().map(|a| a.map_or(String::new(), |a| a.text)).collect();
        let entries = texts.chunks(columns as usize).map(|l| l.join("\t").trim_end().to_string()).collect();
        // `LVM_GETITEMSTATE` with `LVIS_SELECTED`
        let states: Vec<Question> =
            (0..n).map(|i| Question { to: h, msg: 0x102c, wparam: i, with: With::Number(2) }).collect();
        let states = self.ask(&states);
        let chosen = (0..n as u32).filter(|i| states[*i as usize].as_ref().is_some_and(|a| a.value & 2 != 0)).collect();
        Some(Inner { entries, chosen, ..Inner::default() })
    }

    fn tabs(&mut self, h: u32) -> Option<Inner> {
        let n = self.one(plain(h, 0x1304, 0))?.count();
        let chosen = self.one(plain(h, 0x130b, 0))?.value as u32;
        let wide = self.wide(h);
        let b = Bytes::new().u32(1).u32(0).u32(0);
        let b = if wide { b.pad(8).u64(0).u32(ROOM).to(0x28) } else { b.u32(0).u32(ROOM).to(0x1c) }.0;
        let text = Some(if wide { 16 } else { 12 });
        let all: Vec<Question> =
            (0..n).map(|i| Question { to: h, msg: 0x133c, wparam: i, with: With::Memory(b.clone(), text) }).collect();
        let entries = self.ask(&all).into_iter().map(|a| a.map_or(String::new(), |a| a.text)).collect();
        Some(Inner { entries, chosen: Some(chosen).filter(|c| *c != NONE).into_iter().collect(), ..Inner::default() })
    }

    fn range(&mut self, h: u32, how: [(u32, u64); 3]) -> Option<Inner> {
        let all = self.ask(&how.map(|(msg, w)| plain(h, msg, w)));
        let mut n = all.into_iter().map(|a| Some(a?.value as u32 as i32));
        let mut one = || n.next().flatten();
        Some(Inner { range: Some([one()?, one()?, one()?]), ..Inner::default() })
    }

    fn status(&mut self, h: u32) -> Option<Inner> {
        let n = self.one(plain(h, 0x406, 0))?.count();
        let part = |i| Question { to: h, msg: 0x40d, wparam: i, with: With::Memory(vec![0; TEXT as usize], None) };
        let all: Vec<Question> = (0..n).map(part).collect();
        let texts = self
            .ask(&all)
            .into_iter()
            .map(|a| a.map_or(String::new(), |a| from_wide(&a.memory).split('\0').next().unwrap_or("").to_string()));
        Some(Inner { entries: texts.collect(), ..Inner::default() })
    }

    fn tools(&mut self, h: u32) -> Option<Inner> {
        let n = self.one(plain(h, 0x418, 0))?.count();
        let all: Vec<Question> = (0..n)
            .map(|i| Question { to: h, msg: 0x417, wparam: i, with: With::Memory(vec![0; 0x20], None) })
            .collect();
        let buttons: Vec<Answer> = self.ask(&all).into_iter().flatten().collect();
        let texts: Vec<Question> = buttons
            .iter()
            .map(|b| Question {
                to: h,
                msg: 0x44b,
                wparam: b.number(4) as u64,
                with: With::Memory(vec![0; TEXT as usize], None),
            })
            .collect();
        let texts = self.ask(&texts);
        let one = |(b, t): (&Answer, Option<Answer>)| {
            let (state, style) = (b.memory.get(8).copied().unwrap_or(0), b.memory.get(9).copied().unwrap_or(0));
            if style & 1 != 0 || state & 8 != 0 {
                return None;
            }
            let t = t
                .filter(|t| t.value as u32 != NONE)
                .map_or(String::new(), |t| from_wide(&t.memory).split('\0').next().unwrap_or("").to_string());
            Some(Entry { id: b.number(4), text: t, enabled: state & 4 != 0, checked: state & 1 != 0, entries: vec![] })
        };
        Some(Inner { tools: buttons.iter().zip(texts).filter_map(one).collect(), ..Inner::default() })
    }

    fn tree(&mut self, h: u32) -> Option<Inner> {
        let wide = self.wide(h);
        let mut i = Inner::default();
        // `TVM_GETNEXTITEM`: selected, first, next sibling, first child
        let next = |c: &mut Copy, what: u64, item: u64| {
            let q = Question { to: h, msg: 0x110a, wparam: what, with: With::Number(item) };
            c.one(q).map(|a| a.value).filter(|v| *v != 0)
        };
        let marked = next(self, 9, 0);
        let mut open: Vec<(u64, usize)> = next(self, 0, 0).map(|r| (r, 0)).into_iter().collect();
        while let Some((item, deep)) = open.pop() {
            if i.entries.len() >= 200 {
                break;
            }
            let b = Bytes::new().u32(0x11);
            let b = if wide {
                b.pad(8).u64(item).u32(0).u32(0).u64(0).u32(ROOM).to(0x38)
            } else {
                b.u32(item as u32).u32(0).u32(0).u32(0).u32(ROOM).to(0x28)
            }
            .0;
            let q = Question { to: h, msg: 0x113e, wparam: 0, with: With::Memory(b, Some(if wide { 24 } else { 16 })) };
            let t = self.one(q)?.text;
            if marked == Some(item) {
                i.chosen.push(i.entries.len() as u32)
            }
            i.entries.push(format!("{:1$}{t}", "", deep * 2));
            if let Some(n) = next(self, 1, item) {
                open.push((n, deep))
            }
            if let Some(n) = next(self, 4, item).filter(|_| deep < 50) {
                open.push((n, deep + 1))
            }
        }
        Some(i)
    }
}
