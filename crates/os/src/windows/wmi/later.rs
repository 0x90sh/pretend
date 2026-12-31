//! Queries that deliver their results to an `IWbemObjectSink` of the program, followed by the final
//! status. unsecapp.exe can sit in between, which here leads to the same object.

use super::object::Object;
use super::*;
use crate::windows::backcall::Target;

const INDICATE: u32 = 3;
const STATUS: u32 = 4;
const MANY: usize = 32;
const CANCELLED: u32 = 0x8004_1032;

fn sink(w: &Windows, a: &mut In) -> Result<Option<Target>, No> {
    let Some(b) = sent(a)? else { return Ok(None) };
    let x = Target::read(&b).ok_or(No::Unknown("an object with custom marshaling is not supported".into()))?;
    if x.exporter != dcom::EXPORTER {
        return Ok(Some(x));
    }
    match w.dcom.thing(&x.place) {
        Some(dcom::Thing::Wmi(t)) => match &**t {
            Thing::Stub(x) => Ok(Some(x.borrowed())),
            _ => Err(No::Garbled),
        },
        _ => Err(No::Garbled),
    }
}

pub fn apartment(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    mine(w, a)?;
    if op != 3 {
        return Err(No::Unknown(String::new()));
    }
    let Some(x) = sink(w, a)? else { return Ok(reply().ptr(false).u32(no::PARAMETER)) };
    let b = w.offer(m, Thing::Stub(x), "00000000-0000-0000-c000-000000000046")?;
    Ok(dcom::object(reply(), &b).u32(0))
}

type About<'a> = (&'a str, &'a str);

impl Windows {
    pub(super) fn indicate(&mut self, m: &mut Machine, to: &Target, space: &str, all: &[Found]) {
        for part in all.chunks(MANY) {
            let host = m.sys.world.host.clone();
            self.call_object(m, to, SINK, INDICATE, |o| {
                let n = part.len() as u32;
                let o = part.iter().fold(o.u32s(&[n, n]), |o, _| o.ptr(true));
                part.iter().fold(o, |o, f| o.raw(&carried(Ndr::new(), Some((&host, space)), f).b[4..]).align(4))
            })
        }
    }

    fn tell_end(
        &mut self,
        m: &mut Machine,
        to: &Target,
        space: &str,
        code: u32,
        text: Option<String>,
        about: Option<About>,
    ) {
        let error = about.filter(|_| code != 0).zip(cim::find(space, "__ExtendedStatus")).map(|((what, of), c)| {
            let o = Object::new(&c).with(vec![
                ("Operation", what.into()),
                ("ParameterInfo", of.into()),
                ("ProviderName", "WinMgmt".into()),
            ]);
            Found::Object(Arc::new(o), false)
        });
        self.call_object(m, to, SINK, STATUS, |o| {
            let o = o.u32s(&[0, code]).raw(b"User");
            let o = match text {
                Some(t) => {
                    let b = to_wide(&t);
                    let n = b.len() as u32 / 2;
                    o.u32s(&[n, n * 2, n]).raw(&b).align(4)
                }
                None => o.u32s(&[0, u32::MAX, 0]),
            };
            match &error {
                Some(f) => carried(o, None, f),
                None => o.ptr(false),
            }
        });
        self.release_object(m, to)
    }

    fn cancel(&mut self, m: &mut Machine, to: &Target) {
        let of = |x: &Watched| x.sink.as_ref().is_some_and(|s| s.same(to));
        let gone: Vec<u32> = self.wmi.watches.iter().filter(|(_, x)| of(x)).map(|x| *x.0).collect();
        self.release_object(m, to);
        for n in gone {
            if let Some(Watched { sink: Some(sink), .. }) = Arc::make_mut(&mut self.wmi).watches.remove(&n) {
                self.tell_end(m, &sink, "", CANCELLED, None, None)
            }
        }
    }
}

pub fn begin(w: &mut Windows, m: &mut Machine, here: &str, op: u32, a: &mut In) -> Result<Ndr, No> {
    let mut texts = vec![];
    let mut missing = false;
    for _ in 0..match op {
        7 | 13 | 17 | 19 => 1,
        21 | 23 | 25 => 2,
        _ => 0,
    } {
        let t = bstr(a)?;
        missing |= t.is_none() && matches!(op, 21 | 23);
        texts.push(t.unwrap_or_default())
    }
    if op == 4 {
        let Some(to) = sink(w, a)? else { return Ok(reply().u32(no::PARAMETER)) };
        w.cancel(m, &to);
        return Ok(reply().u32(0));
    }
    let given = if op == 15 { sent_object(a)? } else { None };
    let flags = a.u32()?;
    sent(a)?;
    let given = if op == 25 { sent_object(a)? } else { given };
    let Some(to) = sink(w, a)? else { return Ok(reply().u32(no::PARAMETER)) };
    if missing {
        w.release_object(m, &to);
        return Ok(reply().u32(no::PARAMETER));
    }
    let what = texts.last().cloned().unwrap_or_default();
    let what = what.as_str();
    m.event(What::Process {
        text: format!("queries WMI, the answer goes to an object of the program: {}", texts.join(" ")).into(),
    });
    let mut path = None;
    let (name, found) = match op {
        7 => ("GetObject", heard(wql::at(w, m, here, what))?.map(|f| vec![f])),
        13 => ("", heard(wql::classes(here, what, (flags & 1 != 0) as u32))?),
        15 => {
            let r = heard(store::put(w, m, here, &given.ok_or(No::Garbled)?, flags))?;
            path = r.as_ref().ok().map(|o| o.path());
            ("PutInstance", r.map(|_| vec![]))
        }
        17 => ("DeleteInstance", heard(store::delete(w, m, here, what))?.map(|_| vec![])),
        19 => ("CreateInstanceEnum", heard(wql::all(w, m, here, what, flags & 1 == 0))?),
        21 | 23 if !texts[0].eq_ignore_ascii_case("WQL") => ("ExecQuery", Err(no::LANGUAGE)),
        21 => ("ExecQuery", heard(wql::ask(w, m, here, what))?),
        23 => {
            let watch = match heard(events::begin(w, m, here, what))? {
                Ok(x) => x,
                Err(c) => {
                    w.release_object(m, &to);
                    return Ok(reply().u32(c));
                }
            };
            let s = Arc::make_mut(&mut w.wmi);
            s.count += 1;
            s.watches.insert(s.count, Watched { watch, ready: vec![], sink: Some(to), space: here.into() });
            return Ok(reply().u32(0));
        }
        25 => {
            let done = heard(methods::run(w, m, here, &texts[0], what, given, None))?;
            let out = |d| match d {
                methods::Done::Now(o) => o.map(|o| Found::Object(Arc::new(o), true)).into_iter().collect(),
                methods::Done::Later(_) => vec![],
            };
            ("ExecMethod", done.map(out))
        }
        _ => return Err(No::Unknown(String::new())),
    };
    let code = match found {
        Ok(all) => {
            w.indicate(m, &to, here, &all);
            0
        }
        Err(c) => c,
    };
    w.tell_end(m, &to, here, code, path, (!name.is_empty()).then_some((name, what)));
    Ok(reply().u32(0))
}
