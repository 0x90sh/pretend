//! .NET programs, whose code is created while they run. The entry of the JIT compiler is watched
//! from outside (`getJit` returns an object whose first function is `compileMethod`), so every
//! method is known with its IL and its address, even one that a protector decrypts at the last
//! moment.

use crate::expr::peek_n;
use crate::look::{b64, unb64};
use crate::meta::Meta;
use crate::names::{Found, Names, Net};
use crate::say::{some, Reply};
use crate::session::{Res, Session};
use crate::timeline::Moment;
use pretend_core::mem::{R, X};
use pretend_core::Cpu;
use pretend_os::pe::Pe;
use pretend_os::Machine;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Clone)]
pub enum Event {
    There {
        get: u64,
    },
    Asked {
        ret: u64,
        sp: u64,
    },
    Compiler {
        at: u64,
    },
    Begun {
        ret: u64,
        sp: u64,
        method: u64,
        il: u64,
        len: u64,
        code: u64,
        size: u64,
    },
    Made(Made),
    File(Arc<Hidden>),
    /// An exception was thrown.
    Raised {
        code: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Made {
    pub code: u64,
    pub size: u64,
    pub method: u64,
    pub il: u64,
    pub len: u64,
    pub when: u64,
}

pub type List = Arc<Vec<(u64, Event)>>;

const COMPILERS: [&str; 2] = ["clrjit.dll", "mscorjit.dll"];
const MOST_METHODS: usize = 1 << 20;
pub const INLINED: &str = "It did not run, or it was inlined into a method that calls it";

#[derive(Default)]
pub struct Watch {
    get: u64,
    raise: u64,
    compiler: u64,
    asked: Vec<(u64, u64)>,
    begun: Vec<(u64, u64, Made, u64, u64)>,
    back: Vec<u64>,
    last: Option<u64>,
    files: Vec<(u64, u64)>,
}

/// The code of the exception at the first instruction of RtlRaiseException.
pub fn raised(c: &mut Cpu) -> Option<u32> {
    let record = if c.regs.bits == 64 { c.regs.r[1] } else { peek_n(c, c.regs.sp() + 4, 4)? };
    Some(peek_n(c, record, 4)? as u32)
}

impl Watch {
    pub fn new(list: &List) -> Watch {
        let mut w = Watch::default();
        list.iter().for_each(|(at, e)| w.note(*at, e));
        w
    }

    fn note(&mut self, at: u64, e: &Event) {
        self.last = Some(at);
        let back = &mut self.back;
        let mut comes = |ret: u64| {
            if !back.contains(&ret) {
                back.push(ret)
            }
        };
        match *e {
            Event::There { get } => self.get = get,
            Event::Asked { ret, sp } => {
                comes(ret);
                self.asked.push((ret, sp))
            }
            Event::Compiler { at } => {
                self.compiler = at;
                self.asked.clear()
            }
            Event::Begun { ret, sp, method, il, len, code, size } => {
                comes(ret);
                if self.begun.len() > 200 {
                    self.begun.remove(0);
                }
                self.begun.push((ret, sp, Made { code: 0, size: 0, method, il, len, when: at }, code, size))
            }
            Event::Made(m) => self.begun.retain(|b| b.2.when != m.when),
            Event::File(ref f) => self.files.push((f.base, f.base + f.size)),
            Event::Raised { .. } => {}
        }
    }

    pub fn idle(&self) -> bool {
        self.get == 0
    }

    pub fn breaks(&self) -> impl Iterator<Item = u64> + '_ {
        [if self.compiler == 0 { self.get } else { 0 }, self.compiler, self.raise]
            .into_iter()
            .filter(|a| *a != 0)
            .chain(self.back.iter().copied())
    }

    pub fn loaded(&mut self, m: &mut Machine, list: &mut List) {
        if !matches!(m.sys.os, pretend_os::Os::Windows(_)) {
            return;
        }
        if self.get != 0 {
            if self.raise == 0 {
                self.raise = Names::default().find(m, "ntdll.dll!RtlRaiseException").unwrap_or(0)
            }
            return;
        }
        for x in crate::names::modules(m).iter().filter(|x| COMPILERS.iter().any(|c| x.name.eq_ignore_ascii_case(c))) {
            if let Some(get) = Names::default().find(m, &format!("{}!getJit", x.name)) {
                let e = Event::There { get };
                self.note(m.cpu.icount, &e);
                self.last = None;
                Arc::make_mut(list).push((m.cpu.icount, e));
                return;
            }
        }
    }

    pub fn step(&mut self, m: &mut Machine, list: &mut List) -> bool {
        let now = m.cpu.icount;
        if self.last == Some(now) || list.len() > 3 * MOST_METHODS {
            return false;
        }
        let Some(e) = self.look(&mut m.cpu) else { return false };
        self.note(now, &e);
        if let Event::Begun { il, .. } = e {
            if let Some(f) = self.file(m, il) {
                self.note(now, &f);
                Arc::make_mut(list).push((now, f))
            }
        }
        Arc::make_mut(list).push((now, e));
        true
    }

    fn file(&mut self, m: &mut Machine, at: u64) -> Option<Event> {
        if self.files.iter().any(|f| at >= f.0 && at < f.1) {
            return None;
        }
        if let Some(x) = crate::names::modules(m).iter().find(|x| at >= x.base && at - x.base < x.size) {
            self.files.push((x.base, x.base + x.size));
            return None;
        }
        hidden(m, at).map(|h| Event::File(Arc::new(h)))
    }

    fn look(&self, c: &mut Cpu) -> Option<Event> {
        let (pc, sp) = (c.regs.pc, c.regs.r[4]);
        let w = c.regs.bits as usize / 8;
        if pc == self.raise {
            return raised(c).map(|code| Event::Raised { code });
        }
        if pc == self.get && self.compiler == 0 {
            return Some(Event::Asked { ret: peek_n(c, sp, w)?, sp });
        }
        if pc == self.compiler {
            // compileMethod: this, callbacks, method, flags, where the code goes, where its size
            // goes
            let (info, at) = if w == 8 { (c.regs.r[8], sp + 0x28) } else { (peek_n(c, sp + 12, 4)?, sp + 20) };
            return Some(Event::Begun {
                ret: peek_n(c, sp, w)?,
                sp,
                method: peek_n(c, info, w)?,
                il: peek_n(c, info.wrapping_add(2 * w as u64), w)?,
                len: peek_n(c, info.wrapping_add(3 * w as u64), 4)?,
                code: peek_n(c, at, w)?,
                size: peek_n(c, at + w as u64, w)?,
            });
        }
        let near = |from: u64| sp > from && sp - from <= 0x40;
        if self.compiler == 0 && self.asked.iter().any(|a| a.0 == pc && near(a.1)) {
            let object = c.regs.r[0];
            let table = peek_n(c, object, w)?;
            let at = peek_n(c, table, w)?;
            return c.mem.region(at).is_some_and(|g| g.prot & X != 0).then_some(Event::Compiler { at });
        }
        let b = self.begun.iter().rev().find(|b| b.0 == pc && near(b.1))?;
        let made = Made { code: peek_n(c, b.3, w)?, size: peek_n(c, b.4, 4)?, ..b.2 };
        Some(Event::Made(if c.regs.r[0] as u32 == 0 && made.code != 0 {
            made
        } else {
            Made { code: 0, size: 0, ..made }
        }))
    }
}

pub struct Hidden {
    pub base: u64,
    pub meta: Arc<Meta>,
    /// It has the layout of the file, not that of a loaded image.
    pub flat: bool,
    pub pe: Pe,
    pub size: u64,
    head: Vec<u8>,
    main: u32,
}

pub fn hidden(m: &mut Machine, at: u64) -> Option<Hidden> {
    let mut base = at & !0xffff;
    for _ in 0..1024 {
        let mut b = [0u8; 2];
        if m.cpu.peek(base, &mut b) == 2 && b == *b"MZ" {
            break;
        }
        base = base.checked_sub(0x1_0000).filter(|b| *b > 0)?;
    }
    let mut head = vec![0; 0x1000];
    let n = m.cpu.peek(base, &mut head);
    head.truncate(n);
    let (pe, long) = Pe::head(&head).ok()?;
    if pe.span() > 256 << 20 || !pe.is_dotnet() {
        return None;
    }
    m.cpu.mem.region(base).filter(|g| g.prot & R != 0)?;
    let cli = pe.dirs[pretend_os::pe::DOTNET].rva;
    for flat in [false, true] {
        let size = if flat { long } else { pe.span() as u64 };
        let place = |rva: u32| if flat { pe.offset(rva).map(|o| base + o as u64) } else { Some(base + rva as u64) };
        let mut c = [0u8; 72];
        let Some(p) = place(cli).filter(|_| at - base < size) else { continue };
        if m.cpu.peek(p, &mut c) < 72 || c[..4] != [72, 0, 0, 0] {
            continue;
        }
        let word = |i: usize| u32::from_le_bytes(c[i..i + 4].try_into().unwrap());
        let Some(root) = place(word(8)) else { continue };
        let mut d = vec![0; word(12).min(64 << 20) as usize];
        let n = m.cpu.peek(root, &mut d);
        d.truncate(n);
        if let Some(meta) = Meta::parse(d, word(20)) {
            return Some(Hidden { base, meta: Arc::new(meta), size, flat, pe, head, main: word(20) });
        }
    }
    None
}

/// The method behind the stub at an address. The runtime makes a stub for every method before it is
/// compiled.
pub fn stub_of(c: &mut Cpu, at: u64) -> Option<u64> {
    let w = c.regs.bits as usize / 8;
    let mut b = [0u8; 8];
    if at % 8 != 0 || c.peek(at, &mut b) < 8 || !matches!(b[0], 0xe8 | 0xe9) || !matches!(b[5], 0x5e | 0x5f) {
        return None;
    }
    // stubs are in a row, and the method descriptors begin behind the last one
    let base = peek_n(c, at + 8 * (b[7] as u64 + 1), w)?;
    Some(base + b[6] as u64 * w as u64)
}

pub fn numbers(list: &List) -> Vec<Vec<u64>> {
    list.iter()
        .map(|(at, e)| match *e {
            Event::There { get } => vec![*at, 0, get],
            Event::Asked { ret, sp } => vec![*at, 1, ret, sp],
            Event::Compiler { at: a } => vec![*at, 2, a],
            Event::Begun { ret, sp, method, il, len, code, size } => vec![*at, 3, ret, sp, method, il, len, code, size],
            Event::Made(m) => vec![*at, 4, m.code, m.size, m.method, m.il, m.len, m.when],
            Event::File(ref f) => vec![*at, 5, f.base, f.size, f.flat as u64, f.main as u64],
            Event::Raised { code } => vec![*at, 6, code as u64],
        })
        .collect()
}

pub fn files(list: &List) -> Vec<[String; 2]> {
    list.iter()
        .filter_map(|(_, e)| if let Event::File(f) = e { Some([b64(&f.head), b64(f.meta.raw())]) } else { None })
        .collect()
}

pub fn from_numbers(v: &Value, files: &Value) -> List {
    let mut files = files.as_array().into_iter().flatten();
    let one = |x: &Value| {
        let n: Vec<u64> = x.as_array()?.iter().map(|n| n.as_u64()).collect::<Option<_>>()?;
        let e = match *n.get(1..)? {
            [0, get] => Event::There { get },
            [1, ret, sp] => Event::Asked { ret, sp },
            [2, at] => Event::Compiler { at },
            [3, ret, sp, method, il, len, code, size] => Event::Begun { ret, sp, method, il, len, code, size },
            [4, code, size, method, il, len, when] => Event::Made(Made { code, size, method, il, len, when }),
            [6, code] => Event::Raised { code: code as u32 },
            [5, base, size, flat, main] => {
                let f = files.next()?;
                let head = unb64(f[0].as_str()?)?;
                Event::File(Arc::new(Hidden {
                    base,
                    size,
                    flat: flat != 0,
                    main: main as u32,
                    pe: Pe::head(&head).ok()?.0,
                    meta: Arc::new(Meta::parse(unb64(f[1].as_str()?)?, main as u32)?),
                    head,
                }))
            }
            _ => return None,
        };
        Some((n[0], e))
    };
    Arc::new(v.as_array().into_iter().flatten().filter_map(one).collect())
}

impl Session {
    pub fn il(&mut self, name: &str, r: &mut Reply) -> Res<Value> {
        let back = self.here_now();
        let mut found: Vec<(String, Option<Made>, Option<Arc<Net>>, Option<Found>)> = vec![];
        let at = match crate::expr::number(name) {
            Some(a) => Some(a),
            None if name == "main" => self.names.main(&mut self.m).map(|a| a.0),
            None => None,
        };
        if let Some(a) = at {
            let (n, made, net) =
                self.names.method_at(&mut self.m, a).ok_or(format!("{a:#x} is not in a compiled .NET method"))?;
            let whole = self.names.methods(&mut self.m, &n).into_iter().find(|f| f.made == Some(made));
            found.push((n, Some(made), net, whole))
        } else {
            for f in self.names.methods(&mut self.m, name) {
                found.push((f.name.clone(), f.made, Some(f.net.clone()), Some(f)))
            }
        }
        if found.is_empty() {
            let like = self.names.like(&mut self.m, name.rsplit('.').next().unwrap_or(name), 6);
            let like = if like.is_empty() { String::new() } else { format!(". Similar: {}", like.join(", ")) };
            return Err(format!("there is no .NET method {name:?}{like}. names:PART searches for methods"));
        }
        let all = found.len();
        let mut out = vec![];
        let many = if name.ends_with(['*', '!']) { 1000 } else { 8 };
        for (n, made, net, f) in found.into_iter().take(many) {
            let file = f.as_ref().and_then(|f| {
                let y = &f.net.meta.methods[f.method];
                let d = Names::bytes_of(&mut self.m, f.file.as_ref()?)?;
                let pe = Pe::read(&d).ok()?;
                let (at, len, guards) = f.net.meta.body(&d, pe.offset(y.rva).filter(|_| y.rva != 0)?)?;
                Some((d.get(at..at.checked_add(len)?)?.to_vec(), guards))
            });
            let seen = match &made {
                Some(x) if x.len <= 1 << 24 => {
                    self.goto(Moment { branch: back.branch, at: x.when })?;
                    Some(self.bytes(x.il, x.len)?)
                }
                _ => None,
            };
            let sig = f.as_ref().map_or(String::new(), |f| f.net.meta.signature_of(&f.net.meta.methods[f.method]));
            let len = seen.as_ref().or(file.as_ref().map(|f| &f.0)).map_or(0, |b| b.len());
            let state = match &made {
                Some(x) => format!(
                    "compiled at {} to {:#x}, {} there",
                    self.name(Moment { branch: back.branch, at: x.when }),
                    x.code,
                    some(x.size, "byte")
                ),
                None => match f.as_ref().and_then(|f| f.ready) {
                    Some(at) => format!("precompiled in the file, at {at:#x}"),
                    None => format!("never compiled on its own: {INLINED}"),
                },
            };
            r.line(format!("{n}{sig}   {}, {state}", some(len as u64, "byte")));
            let (Some(b), Some(net)) = (seen.as_ref().or(file.as_ref().map(|f| &f.0)), net) else {
                r.line("  it has no instructions of its own: it is abstract or in another library");
                continue;
            };
            match (&seen, &file) {
                (Some(s), Some((f, _))) if s != f => r.line("  NOTE: the file contains different instructions. These are the ones the runtime compiled"),
                (Some(_), None) if f.is_some() => r.line("  the library exists only in memory, these are the instructions the runtime compiled"),
                (Some(_), None) => r.line("  NOTE: created at run time. These are the instructions the runtime compiled, the names in them may be wrong"),
                _ => r,
            };
            let base = f.as_ref().map(|f| f.base);
            let code = net.meta.code(b, &mut |rva, n| {
                let Some(at) = base.map(|b| b + net.place(rva)) else {
                    return format!("{} of data", some(n as u64, "byte"));
                };
                let mut d = vec![0; n.min(256)];
                let k = self.m.cpu.peek(at, &mut d);
                format!(
                    "{} at {at:#x}: {}{}",
                    some(n as u64, "byte"),
                    crate::say::plain(&d[..k]),
                    if n > k { "..." } else { "" }
                )
            });
            for (at, t) in &code {
                r.line(format!("  IL_{at:04x}  {t}"));
            }
            for g in file.iter().flat_map(|f| &f.1) {
                r.line(format!("  {g}"));
            }
            out.push(json!({"name": n, "code": made.map(|x| x.code), "il": code}))
        }
        if all > many {
            r.line(format!("{} more with this name, names:{name} lists them", all - many));
        }
        self.goto(back)?;
        Ok(out.into())
    }
}
