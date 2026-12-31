//! Event queries such as `SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE TargetInstance ISA
//! "Win32_Process"`. WMI polls the objects and reports what has changed.

use super::object::{Object, Value};
use super::wql::{self, Select, Test};
use super::*;
use crate::windows::token;

#[derive(Clone, Keep)]
pub struct Watch {
    space: Arc<str>,
    query: Arc<str>,
    every: u64,
    due: u64,
    seen: Arc<Vec<Object>>,
    vain: u32,
    programs: bool,
    kept: Vec<Found>,
}

/// After this many polls without a change the watch sleeps. Otherwise a program that waits for
/// something impossible would never end.
const ENOUGH: u32 = 10_000;
const MS: u64 = 1_000_000;

const NEEDS_WITHIN: u32 = 0x8004_2002;
const NO_WORDS: u32 = 0x8004_1058;
const NO_EVENT: u32 = 0x8004_1059;

enum Source {
    Objects(Vec<String>),
    Programs,
    Registry(String, String),
    Nothing,
}

pub fn begin(w: &mut Windows, m: &mut Machine, here: &str, query: &str) -> Result<Watch, Why> {
    let s = wql::select(query).map_err(|_| Why::Code(NO_WORDS))?;
    let c = wql::class(here, &s.class, no::CLASS)?;
    if !c.is("__Event") {
        return Err(Why::Code(NO_EVENT));
    }
    if let Some(t) = &s.test {
        t.check(&c).map_err(Why::Code)?
    }
    let source = source(&s, &c)?;
    let every = match &source {
        Source::Objects(of) => {
            let every = s.within.ok_or(Why::Code(NEEDS_WITHIN))?;
            if of.is_empty() {
                boss(w, m)?;
                return Err(Why::No(No::Unknown("events for the objects of all WMI classes are not supported".into())));
            }
            for n in of {
                wql::class(here, n, no::CLASS)?;
            }
            every.max(1)
        }
        Source::Programs => {
            boss(w, m)?;
            u64::MAX / MS
        }
        Source::Registry(..) => 500,
        Source::Nothing => {
            w.partial(m, format!("events of class {} never occur", c.name));
            u64::MAX / MS
        }
    };
    let seen = snapshot(w, m, here, &source)?;
    let every = every * MS;
    Ok(Watch {
        space: here.into(),
        query: query.into(),
        every,
        due: m.now().saturating_add(every),
        seen: Arc::new(seen),
        vain: 0,
        programs: matches!(source, Source::Programs),
        kept: vec![],
    })
}

fn boss(w: &Windows, m: &Machine) -> Result<(), Why> {
    w.acting(m).has(&token::sid(5, &[32, 544]), false).then_some(()).ok_or(Why::Code(no::ACCESS))
}

fn source(s: &Select, c: &Class) -> Result<Source, Why> {
    let must = |n: &str| s.test.as_ref().and_then(|t| t.must(n)).and_then(|v| v.text()).map(|t| t.to_string());
    Ok(match () {
        _ if c.is("__InstanceOperationEvent") && !c.is("__MethodInvocationEvent") => {
            let mut of = vec![];
            if let Some(t) = &s.test {
                kinds(t, &mut of)
            }
            Source::Objects(of)
        }
        _ if c.is("Win32_ProcessTrace") => Source::Programs,
        _ if c.is("RegistryEvent") => {
            let path = must("KeyPath").or(must("RootPath"));
            let (Some(hive), Some(path)) = (must("Hive"), path) else { return Err(Why::Code(no::QUERY)) };
            let root = match &*hive.to_uppercase() {
                "HKEY_LOCAL_MACHINE" => r"\Registry\Machine",
                "HKEY_USERS" => r"\Registry\User",
                _ => return Err(Why::Code(no::QUERY)),
            };
            Source::Registry(format!(r"{root}\{path}"), must("ValueName").unwrap_or_default())
        }
        _ => Source::Nothing,
    })
}

fn kinds(t: &Test, out: &mut Vec<String>) {
    match t {
        Test::All(l) | Test::Any(l) => l.iter().for_each(|t| kinds(t, out)),
        Test::Is(p, "isa", Value::Text(c)) if p.len() == 1 && p[0].eq_ignore_ascii_case("TargetInstance") => {
            out.push(c.to_string())
        }
        Test::Is(p, "=", Value::Text(c)) if p.len() == 2 && p[1].eq_ignore_ascii_case("__CLASS") => {
            out.push(c.to_string())
        }
        _ => {}
    }
}

fn snapshot(w: &mut Windows, m: &mut Machine, here: &str, source: &Source) -> Result<Vec<Object>, Why> {
    let mut all = |n: &str, deep: bool| -> Result<Vec<Object>, Why> {
        let own = |f: Found| if let Found::Object(o, _) = f { Some(Arc::unwrap_or_clone(o)) } else { None };
        Ok(wql::all(w, m, here, n, deep)?.into_iter().filter_map(own).collect())
    };
    match source {
        Source::Objects(of) => {
            let mut list = vec![];
            for n in of {
                list.extend(all(n, true)?)
            }
            Ok(list)
        }
        Source::Registry(path, value) => {
            let c = wql::class(here, "RegistryValueChangeEvent", no::CLASS)?;
            let now = match w.reg.find(path) {
                Some(k) if value.is_empty() => newest(w, k).to_string(),
                Some(k) => format!("{:x?}", w.reg.value(k, value).map(|v| (v.kind, v.data.clone()))),
                None => String::new(),
            };
            Ok(vec![Object::new(&c).with(vec![("KeyPath", now.into())])])
        }
        Source::Programs | Source::Nothing => Ok(vec![]),
    }
}

fn newest(w: &Windows, key: u32) -> u64 {
    let (mut left, mut last) = (vec![key], 0);
    while let Some(k) = left.pop().and_then(|k| w.reg.keys.get(k)) {
        last = last.max(k.written);
        left.extend(k.subs.values())
    }
    last
}

impl Watch {
    pub fn due(&self) -> u64 {
        self.due
    }

    pub fn look(&mut self, w: &mut Windows, m: &mut Machine) -> Result<Vec<Found>, Why> {
        if m.now() < self.due {
            return Ok(vec![]);
        }
        self.vain += 1;
        self.due = m.now().saturating_add(self.every);
        if self.programs {
            self.vain = 0;
            return Ok(std::mem::take(&mut self.kept));
        }
        let s = wql::select(&self.query).map_err(Why::Code)?;
        let c = wql::class(&self.space, &s.class, no::CLASS)?;
        let from = source(&s, &c)?;
        let new = snapshot(w, m, &self.space, &from)?;
        let old = std::mem::replace(&mut self.seen, Arc::new(new));
        let mut all = match from {
            Source::Registry(..) if old == self.seen => vec![],
            Source::Registry(..) => vec![key_event(&s, &c)],
            _ => self.changes(&c, &old)?,
        };
        let when = filetime(m.unix());
        all.iter_mut().for_each(|e| e.set("TIME_CREATED", when));
        all.retain(|e| s.test.as_ref().is_none_or(|t| t.holds(e)));
        if !all.is_empty() {
            self.vain = 0
        }
        if self.vain >= ENOUGH {
            self.due = u64::MAX;
            m.note(
                format!("WMI polled {ENOUGH} times for \"{}\" without a result and stops polling", self.query),
                Sure::Partial,
            )
        }
        Ok(shown(&s, all))
    }

    fn told(&mut self, now: u64, when: u64, name: &str, row: &[(&'static str, Value)]) {
        let Ok(s) = wql::select(&self.query) else { return };
        let (Some(asked), Some(kind)) = (cim::find(&self.space, &s.class), cim::find(&self.space, name)) else {
            return;
        };
        let mut e = Object::new(&kind);
        row.iter().for_each(|(n, v)| e.set(n, v.clone()));
        e.set("TIME_CREATED", when);
        if kind.is(&asked.name) && s.test.as_ref().is_none_or(|t| t.holds(&e)) {
            self.due = now;
            self.kept.extend(shown(&s, vec![e]))
        }
    }

    fn changes(&self, c: &Class, old: &[Object]) -> Result<Vec<Object>, Why> {
        let (old, new) = (by_path(old), by_path(&self.seen));
        let kind = |name: &str| wql::class(&self.space, name, no::CLASS);
        let (made, gone, other) =
            (kind("__InstanceCreationEvent")?, kind("__InstanceDeletionEvent")?, kind("__InstanceModificationEvent")?);
        let mut all = vec![];
        let mut tell = |kind: &Arc<Class>, now: &Object, before: Option<&Object>| {
            if kind.is(&c.name) {
                let mut e = Object::new(kind);
                e.set("TargetInstance", Value::Object(Arc::new(now.clone())));
                let before = before.filter(|b| !b.class.is("Win32_CurrentTime"));
                e.set("PreviousInstance", before.map_or(Value::Null, |b| Value::Object(Arc::new(b.clone()))));
                all.push(e)
            }
        };
        for (k, o) in &new {
            match old.get(k) {
                None => tell(&made, o, None),
                Some(b) if b.values != o.values => tell(&other, o, Some(*b)),
                _ => {}
            }
        }
        old.iter().filter(|(k, _)| !new.contains_key(*k)).for_each(|(_, o)| tell(&gone, o, None));
        Ok(all)
    }
}

fn shown(s: &Select, all: Vec<Object>) -> Vec<Found> {
    let columns: Vec<String> = s.columns.iter().map(|n| n.split('.').next().unwrap_or(n).to_string()).collect();
    wql::shown(&columns, all)
}

fn by_path(l: &[Object]) -> BTreeMap<String, &Object> {
    l.iter().map(|o| (o.path(), o)).collect()
}

fn key_event(s: &Select, c: &Arc<Class>) -> Object {
    let mut e = Object::new(c);
    for n in ["Hive", "KeyPath", "RootPath", "ValueName"] {
        if let Some(v) = s.test.as_ref().and_then(|t| t.must(n)) {
            e.set(n, v.clone())
        }
    }
    e
}

impl Windows {
    pub fn tell_of_program(&mut self, m: &Machine, pid: u32, code: Option<u32>) {
        if !self.wmi.watches.values().any(|x| x.watch.programs) && !self.wmi.bound.iter().any(|x| x.2.programs) {
            return;
        }
        let Some(p) = self.procs.get(&pid) else { return };
        let row = [
            ("ProcessID", pid.into()),
            ("ParentProcessID", p.parent.into()),
            ("ProcessName", (&*p.name).into()),
            ("SessionID", self.session(pid).into()),
            ("ExitStatus", code.unwrap_or(0).into()),
        ];
        let name = if code.is_some() { "Win32_ProcessStopTrace" } else { "Win32_ProcessStartTrace" };
        let s = Arc::make_mut(&mut self.wmi);
        for watch in s
            .watches
            .values_mut()
            .map(|x| &mut x.watch)
            .chain(s.bound.iter_mut().map(|x| &mut x.2))
            .filter(|x| x.programs)
        {
            watch.told(m.now(), filetime(m.unix()), name, &row)
        }
    }
}
