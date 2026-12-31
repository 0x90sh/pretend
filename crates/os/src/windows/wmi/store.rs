//! Objects that programs write into WMI: event filters, consumers and the bindings between them,
//! which malware often uses for persistence.

use super::object::{Object, Value};
use super::wql::{self, Place};
use super::*;
use crate::windows::launch::Launch;
use crate::windows::token::{self, Token};

/// `WBEM_FLAG_UPDATE_ONLY` and `WBEM_FLAG_CREATE_ONLY`.
const CHANGED_ONLY: u32 = 1;
const MADE_ONLY: u32 = 2;
const EXISTS: u32 = 0x8004_1019;
const NEEDS_KEY: u32 = 0x8004_1028;

pub fn put(w: &mut Windows, m: &mut Machine, here: &str, given: &Object, flags: u32) -> Result<Object, Why> {
    let class = wql::class(here, &given.class.name, no::CLASS)?;
    let mut new = Object::new(&class);
    for (p, v) in given.class.properties.iter().zip(&given.values) {
        new.set(&p.name, v.clone())
    }
    if class.keys().any(|i| new.values[i] == Value::Null) {
        return Err(Why::Code(NEEDS_KEY));
    }
    if class.dynamic {
        return Err(Why::No(No::Unknown(format!("writing objects of class {} to WMI is not supported", class.name))));
    }
    let path = new.path();
    let old = w.wmi.objects.iter().position(|(s, o)| **s == *here && o.path().eq_ignore_ascii_case(&path));
    match (old, flags & 3) {
        (Some(_), MADE_ONLY) => return Err(Why::Code(EXISTS)),
        (None, CHANGED_ONLY) => return Err(Why::Code(no::NOT_FOUND)),
        _ => {}
    }
    if !boss(w, m) {
        m.event(What::Process { text: format!("tried to write {path} to WMI, access denied").into() });
        return Err(Why::Code(no::ACCESS));
    }
    if w.wmi.objects.len() > 10_000 {
        return Err(Why::Code(no::FAILED));
    }
    new.set("CreatorSID", w.acting(m).user.bytes());
    let what = ["Query", "CommandLineTemplate", "ScriptText", "ScriptFilename"]
        .iter()
        .find_map(|n| Some(format!(", {n} {}", new.get(n).text()?)));
    m.event(What::Process { text: format!("wrote {path} to WMI{}", what.unwrap_or_default()).into() });
    let s = Arc::make_mut(&mut w.wmi);
    match old {
        Some(i) => s.objects[i].1 = new.clone(),
        None => s.objects.push((here.into(), new.clone())),
    }
    bind(w, m, here)?;
    Ok(new)
}

pub fn delete(w: &mut Windows, m: &mut Machine, here: &str, path: &str) -> Result<(), Why> {
    let (_, p) = Place::read(path).ok_or(Why::Code(no::PATH))?;
    let class = wql::class(here, &p.class, no::CLASS)?;
    if &*class.name == "Win32_Process" {
        methods::run(w, m, here, path, "Terminate", None, None)?;
        return Ok(());
    }
    if class.dynamic {
        return Err(Why::Code(no::CAPABLE));
    }
    if !boss(w, m) {
        m.event(What::Process { text: format!("tried to delete {path} from WMI, access denied").into() });
        return Err(Why::Code(no::ACCESS));
    }
    let mut at = None;
    for (i, (s, o)) in w.wmi.objects.iter().enumerate() {
        if **s == *here && o.class.name == class.name && p.is(o).map_err(Why::Code)? {
            at = Some(i)
        }
    }
    let i = at.ok_or(Why::Code(no::NOT_FOUND))?;
    m.event(What::Process { text: format!("deleted {path} from WMI").into() });
    Arc::make_mut(&mut w.wmi).objects.remove(i);
    bind(w, m, here)
}

fn boss(w: &Windows, m: &Machine) -> bool {
    w.acting(m).has(&token::sid(5, &[32, 544]), false)
}

fn bind(w: &mut Windows, m: &mut Machine, here: &str) -> Result<(), Why> {
    let s = w.wmi.clone();
    let own = || s.objects.iter().filter(|(at, _)| **at == *here).map(|x| &x.1);
    let named = |path: &str| {
        let p = Place::read(path)?.1;
        own().find(|o| p.class.eq_ignore_ascii_case(&o.class.name) && p.is(o) == Ok(true))
    };
    Arc::make_mut(&mut w.wmi).bound.retain(|(at, ..)| **at != *here);
    for b in own().filter(|o| &*o.class.name == "__FilterToConsumerBinding") {
        let part = |n: &str| b.get(n).text().and_then(named);
        let (Some(filter), Some(consumer)) = (part("Filter"), part("Consumer")) else { continue };
        let of = filter.get("EventNamespace").text().and_then(cim::space).unwrap_or(here);
        let Some(query) = filter.get("Query").text() else { continue };
        match events::begin(w, m, of, query) {
            Ok(watch) => Arc::make_mut(&mut w.wmi).bound.push((here.into(), consumer.path().as_str().into(), watch)),
            Err(Why::Code(_)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

impl Windows {
    pub fn act_on_events(&mut self, m: &mut Machine) {
        let now = m.now();
        for i in 0..self.wmi.bound.len() {
            if self.wmi.bound.get(i).is_none_or(|x| x.2.due() > now) {
                continue;
            }
            let (here, consumer, mut watch) = self.wmi.bound[i].clone();
            let found = watch.look(self, m).unwrap_or_default();
            if let Some(x) = Arc::make_mut(&mut self.wmi).bound.get_mut(i) {
                x.2 = watch
            }
            let who = self.wmi.objects.iter().find(|(s, o)| *s == here && o.path() == *consumer).map(|x| x.1.clone());
            for f in found {
                if let (Some(c), Found::Object(e, _)) = (&who, f) {
                    self.consume(m, c, &e)
                }
            }
        }
    }

    fn consume(&mut self, m: &mut Machine, consumer: &Object, event: &Object) {
        let name = consumer.path();
        let line = consumer.get("CommandLineTemplate").text().map(|t| filled(t, event));
        let (true, Some(line)) = (&*consumer.class.name == "CommandLineEventConsumer", line) else {
            m.event(What::Process { text: format!("a WMI event reached {name}").into() });
            self.partial(m, format!("{} does not respond to events", consumer.class.name));
            return;
        };
        m.event(What::Process { text: format!("a WMI event makes {name} start {line}").into() });
        let folder = consumer.get("WorkingDirectory").text().unwrap_or(r"C:\WINDOWS\system32").to_string();
        let show = consumer.get("ShowWindowCommand").int().unwrap_or(0) as u32;
        let l = Launch {
            command: line,
            folder,
            parent: self.around.number(info::WMI),
            token: Some(Token::of_system(18, "")),
            show,
            ..Default::default()
        };
        if !matches!(self.launch(m, l), Ok(Ok(_))) {
            m.event(What::Process { text: format!("the program of {name} did not start").into() })
        }
    }
}

fn filled(t: &str, event: &Object) -> String {
    let (mut out, mut rest) = (String::new(), t);
    while let Some((before, more)) = rest.split_once('%') {
        out += before;
        let Some((name, after)) = more.split_once('%') else {
            out.push('%');
            rest = more;
            continue;
        };
        let mut v = Value::Object(Arc::new(event.clone()));
        for part in name.split('.') {
            v = if let Value::Object(o) = &v { o.get(part).clone() } else { Value::Null }
        }
        match &v {
            Value::Text(t) => out += t,
            Value::Int(n) => out += &n.to_string(),
            Value::Bool(b) => out += if *b { "TRUE" } else { "FALSE" },
            _ => out += &format!("%{name}%"),
        }
        rest = after
    }
    out + rest
}
