//! WMI classes and objects in the wire format of [MS-WMIO].

use super::cim::{Class, Kind, Method, BOOL, OBJECT, PATH, TEXT, TIME};
use super::*;

#[derive(Clone, Debug, PartialEq, Keep)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Real(u64),
    Text(Arc<str>),
    Object(Arc<Object>),
    List(Vec<Value>),
}

#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Object {
    pub class: Arc<Class>,
    pub values: Vec<Value>,
}

impl From<&str> for Value {
    fn from(s: &str) -> Value {
        Value::Text(s.into())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Value {
        Value::Text(s.into())
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Value {
        Value::Bool(b)
    }
}

macro_rules! numbers {
    ($($t:ty)*) => {$(impl From<$t> for Value {
        fn from(n: $t) -> Value {
            Value::Int(n as i64)
        }
    })*};
}
numbers!(u8 u16 u32 u64 usize i32 i64);
impl<T: Into<Value>> From<Vec<T>> for Value {
    fn from(v: Vec<T>) -> Value {
        Value::List(v.into_iter().map(|x| x.into()).collect())
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Value {
        v.map_or(Value::Null, |x| x.into())
    }
}

impl Value {
    pub fn text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    pub fn int(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            Value::Bool(b) => Some(*b as i64),
            _ => None,
        }
    }

    pub fn fit(self, kind: &Kind) -> Option<Value> {
        if kind.list {
            let one = Kind { list: false, ..kind.clone() };
            return match self {
                Value::Null => Some(Value::Null),
                Value::List(l) => l.into_iter().map(|v| v.fit(&one)).collect::<Option<_>>().map(Value::List),
                v => Some(Value::List(vec![v.fit(&one)?])),
            };
        }
        Some(match (kind.base, self) {
            (_, Value::Null) => Value::Null,
            (TEXT | TIME | PATH, v @ Value::Text(_)) => v,
            (TEXT, Value::Int(n)) => n.to_string().into(),
            (OBJECT, v @ Value::Object(_)) => v,
            (BOOL, Value::Int(n)) => Value::Bool(n != 0),
            (BOOL, v @ Value::Bool(_)) => v,
            (BOOL, Value::Text(t)) => match &*t.to_ascii_lowercase() {
                "true" | "1" => Value::Bool(true),
                "false" | "0" => Value::Bool(false),
                _ => return None,
            },
            (4 | 5, Value::Text(t)) => Value::Real(t.trim().parse::<f64>().ok()?.to_bits()),
            (4 | 5, Value::Int(n)) => Value::Real((n as f64).to_bits()),
            (4 | 5, v @ Value::Real(_)) => v,
            (TEXT | TIME | PATH | OBJECT, _) => return None,
            (_, Value::Bool(b)) => Value::Int(b as i64),
            (_, v @ Value::Int(_)) => v,
            (_, Value::Text(t)) => {
                let t = t.trim();
                Value::Int(match t.strip_prefix("0x") {
                    Some(h) => u64::from_str_radix(h, 16).ok()? as i64,
                    None => t.parse::<i64>().ok().or_else(|| t.parse::<u64>().ok().map(|n| n as i64))?,
                })
            }
            _ => return None,
        })
    }
}

impl Object {
    pub fn new(class: &Arc<Class>) -> Object {
        Object { class: class.clone(), values: class.properties.iter().map(|p| p.start.clone()).collect() }
    }

    pub fn get(&self, name: &str) -> &Value {
        self.class.place(name).map_or(&Value::Null, |i| &self.values[i])
    }

    pub fn set(&mut self, name: &str, v: impl Into<Value>) {
        if let Some(i) = self.class.place(name) {
            self.values[i] = v.into().fit(&self.class.properties[i].kind).unwrap_or(Value::Null)
        }
    }

    pub fn with(mut self, list: Vec<(&str, Value)>) -> Object {
        for (n, v) in list {
            debug_assert!(self.class.place(n).is_some(), "{} has no {n}", self.class.name);
            self.set(n, v)
        }
        self
    }

    pub fn path(&self) -> String {
        let name = &self.class.name;
        if self.class.single {
            return format!("{name}=@");
        }
        let of = |i: usize| match &self.values[i] {
            Value::Text(t) => format!("\"{}\"", t.replace('\\', r"\\").replace('"', "\\\"")),
            Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
            Value::Int(n) => n.to_string(),
            _ => "NULL".into(),
        };
        let mut keys: Vec<usize> = self.class.keys().collect();
        keys.sort_by_key(|i| self.class.properties[*i].name.to_ascii_lowercase());
        let keys: Vec<String> =
            keys.into_iter().map(|i| format!("{}={}", self.class.properties[i].name, of(i))).collect();
        format!("{name}.{}", keys.join(","))
    }

    pub fn only(&self, which: &[usize], class: &Arc<Class>) -> Object {
        Object { class: class.clone(), values: which.iter().map(|i| self.values[*i].clone()).collect() }
    }
}

/// Strings and arrays are in a heap at the end; everything else refers to them by offset.
#[derive(Default)]
struct Heap(Vec<u8>);
const NOTHING: u32 = u32::MAX;
impl Heap {
    fn add(&mut self, b: &[u8]) -> u32 {
        self.0.extend(b);
        (self.0.len() - b.len()) as u32
    }

    fn text(&mut self, t: &str) -> u32 {
        self.add(&packed(t))
    }

    fn value(&mut self, kind: &Kind, v: &Value) -> Vec<u8> {
        match v {
            Value::List(l) => {
                let one = Kind { list: false, ..kind.clone() };
                let items: Vec<u8> = l.iter().flat_map(|v| self.value(&one, v)).collect();
                let at = self.add(&(l.len() as u32).to_le_bytes());
                self.add(&items);
                at.to_le_bytes().to_vec()
            }
            Value::Null => vec![0xff; kind.size()],
            Value::Text(t) => self.text(t).to_le_bytes().to_vec(),
            Value::Bool(b) => (if *b { u16::MAX } else { 0 }).to_le_bytes().to_vec(),
            Value::Int(n) => n.to_le_bytes()[..kind.size()].to_vec(),
            Value::Real(n) if kind.base == 4 => (f64::from_bits(*n) as f32).to_le_bytes().to_vec(),
            Value::Real(n) => n.to_le_bytes().to_vec(),
            Value::Object(o) => {
                let b = instance(o, None);
                let at = self.add(&(b.len() as u32).to_le_bytes());
                self.add(&b);
                at.to_le_bytes().to_vec()
            }
        }
    }

    fn end(self, b: Vec<u8>) -> Vec<u8> {
        [b, (self.0.len() as u32 | 0x8000_0000).to_le_bytes().to_vec(), self.0].concat()
    }
}

/// An encoded string: 0 and one byte per character, or 1 and two bytes per character.
fn packed(t: &str) -> Vec<u8> {
    if t.chars().all(|c| (c as u32) < 256) {
        [vec![0], t.chars().map(|c| c as u8).collect(), vec![0]].concat()
    } else {
        [vec![1], to_wide(t), vec![0, 0]].concat()
    }
}

fn remarks(h: &mut Heap, list: &[(&str, u8, Value)]) -> Vec<u8> {
    const SHORT: &[(&str, u32)] =
        &[("key", 1), ("read", 3), ("write", 4), ("volatile", 5), ("provider", 6), ("dynamic", 7), ("CIMTYPE", 10)];
    let mut b = vec![0; 4];
    for (name, where_, v) in list {
        let name = SHORT.iter().find(|s| s.0 == *name).map_or_else(|| h.text(name), |s| s.1 | 0x8000_0000);
        let kind = Kind::new(match v {
            Value::Bool(_) => BOOL,
            Value::Int(_) => 3,
            _ => TEXT,
        });
        b.extend(name.to_le_bytes());
        b.push(*where_);
        b.extend(kind.number().to_le_bytes());
        b.extend(h.value(&kind, v))
    }
    let n = b.len() as u32;
    b[..4].copy_from_slice(&n.to_le_bytes());
    b
}

fn counted(mut b: Vec<u8>) -> Vec<u8> {
    let n = b.len() as u32;
    b[..4].copy_from_slice(&n.to_le_bytes());
    b
}

/// Two bits for each property: 1 means null, 2 the default of the class.
fn bits(list: impl Iterator<Item = u8>) -> Vec<u8> {
    let mut b = vec![];
    for (i, v) in list.enumerate() {
        if i % 4 == 0 {
            b.push(0)
        }
        *b.last_mut().unwrap() |= v << (i % 4 * 2)
    }
    b
}

fn class_part(c: &Class, sides: Option<&Method>) -> Vec<u8> {
    let mut h = Heap::default();
    let name = if c.name.is_empty() { NOTHING } else { h.text(&c.name) };
    let line: Vec<u8> =
        c.line.iter().rev().flat_map(|n| [packed(n), (n.len() as u32 + 2).to_le_bytes().to_vec()].concat()).collect();
    let mut about: Vec<(&str, u8, Value)> = vec![];
    let made = !c.provider.is_empty();
    if c.dynamic {
        about.push(("dynamic", 1, true.into()))
    }
    if made {
        about.extend([("provider", 1, (&*c.provider).into()), ("Locale", 1, 1033.into())])
    }
    for (is, name) in [(c.single, "Singleton"), (c.link, "Association"), (c.is_abstract, "abstract")] {
        if is {
            about.push((name, if name == "abstract" { 0 } else { 1 }, true.into()))
        }
    }
    let about = remarks(&mut h, &about);
    let mut at = 0u32;
    let mut places = vec![];
    for (i, p) in c.properties.iter().enumerate() {
        let from_parent = p.from < c.line.len() as u32;
        let more = if from_parent { 0x20 } else { 0 };
        let mut list = vec![("CIMTYPE", 3 | more, p.kind.name().into())];
        if made {
            list.push(("read", 2 | more, true.into()))
        }
        if p.key {
            list.push(("key", 0x13 | more, true.into()))
        }
        let place = sides.and_then(|m| m.list.iter().position(|x| x.name == p.name));
        if let Some((m, place)) = sides.zip(place) {
            for (is, name) in [(m.list[place].goes_in, "In"), (m.list[place].comes_out, "Out")] {
                if is {
                    list.push((name, 0, true.into()))
                }
            }
            list.push(("ID", 0x11, place.into()))
        } else if sides.is_some() {
            list.push(("out", 0, true.into()))
        }
        let name = h.text(&p.name);
        let about = remarks(&mut h, &list);
        let kind = p.kind.number() | (from_parent as u32) << 14;
        let info = Bytes::new().u32(kind).u16(i as u16).u32(at).u32(p.from).raw(&about);
        places.push((p.name.to_ascii_lowercase(), name, h.add(&info.0)));
        at += p.kind.size() as u32
    }
    places.sort();
    let mut table = (places.len() as u32).to_le_bytes().to_vec();
    table.extend(places.iter().flat_map(|p| [p.1.to_le_bytes(), p.2.to_le_bytes()].concat()));
    let own = |i: usize| c.properties[i].from == c.line.len() as u32;
    let mut values =
        bits((0..c.properties.len()).map(|i| (c.properties[i].start == Value::Null) as u8 | (!own(i)) as u8 * 2));
    values.extend(c.properties.iter().flat_map(|p| h.value(&p.kind, &p.start)));
    let b = Bytes::new()
        .u32(0)
        .u8(0)
        .u32(name)
        .u32(values.len() as u32)
        .u32(line.len() as u32 + 4)
        .raw(&line)
        .raw(&about)
        .raw(&table)
        .raw(&values);
    counted(h.end(b.0))
}

fn method_part(c: &Class) -> Vec<u8> {
    let mut h = Heap::default();
    let mut b = Bytes::new().u32(0).u16(c.methods.len() as u16).u16(0);
    for x in &c.methods {
        let name = h.text(&x.name);
        let mut side = |out: bool| match x.side(out) {
            None => h.add(&[0; 4]),
            Some(c) => {
                let c = [&[1u8][..], &whole_class(&c, Some(x))].concat();
                let at = h.add(&(c.len() as u32).to_le_bytes());
                h.add(&c);
                at
            }
        };
        let (goes_in, comes_out) = (side(false), side(true));
        let mut about = vec![];
        if x.built() {
            about.push(("Implemented", 0, true.into()))
        }
        if x.of_class {
            about.push(("Static", 0, true.into()))
        }
        let about = remarks(&mut h, &about);
        let about = h.add(&about);
        let from_parent = x.from < c.line.len() as u32;
        b = b.u32(name).u32(if from_parent { 0x20 } else { 0 }).u32(x.from).u32(about).u32(goes_in).u32(comes_out)
    }
    counted(h.end(b.0))
}

fn whole_class(c: &Class, sides: Option<&Method>) -> Vec<u8> {
    let depth = c.line.len() as u32;
    let parent = match c.line.split_last() {
        None => Class::default(),
        Some((name, line)) => Class {
            name: name.clone(),
            line: line.to_vec(),
            properties: c.properties.iter().filter(|p| p.from < depth).cloned().collect(),
            methods: c.methods.iter().filter(|m| m.from < depth).cloned().collect(),
            ..Default::default()
        },
    };
    [class_part(&parent, None), method_part(&parent), class_part(c, sides), method_part(c)].concat()
}

fn instance_part(o: &Object) -> Vec<u8> {
    let mut h = Heap::default();
    let name = h.text(&o.class.name);
    let nothing = if o.class.dynamic { 1 } else { 3 };
    let mut values = bits(o.values.iter().map(|v| if *v == Value::Null { nothing } else { 0 }));
    values.extend(o.class.properties.iter().zip(&o.values).flat_map(|(p, v)| h.value(&p.kind, v)));
    counted(h.end(Bytes::new().u32(0).u8(0).u32(name).raw(&values).u32(4).u8(1).0))
}

pub type Home<'a> = Option<(&'a str, &'a str)>;
fn home(h: Home) -> Vec<u8> {
    h.map_or(vec![], |(pc, space)| [packed(pc), packed(space)].concat())
}

/// The flags in front: 1 a class, 2 an object, 4 with server and namespace, 16 with some properties
/// only.
pub fn class(c: &Class, at: Home) -> Vec<u8> {
    [vec![1 | (at.is_some() as u8) << 2], home(at), whole_class(c, None)].concat()
}

pub fn instance(o: &Object, at: Home) -> Vec<u8> {
    [vec![2 | (at.is_some() as u8) << 2], home(at), class_part(&o.class, None), instance_part(o)].concat()
}

pub fn values(o: &Object, at: Home) -> Vec<u8> {
    [vec![2 | (at.is_some() as u8) << 2], home(at), instance_part(o)].concat()
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
    deep: u32,
}

const DEEPEST: u32 = 8;
impl<'a> Reader<'a> {
    fn raw(&mut self, n: usize) -> Option<&'a [u8]> {
        let r = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(r)
    }

    fn u8(&mut self) -> Option<u8> {
        self.raw(1).map(|b| b[0])
    }

    fn u32(&mut self) -> Option<u32> {
        self.raw(4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn text(&mut self) -> Option<String> {
        match self.u8()? {
            0 => {
                let n = self.b.get(self.at..)?.iter().position(|c| *c == 0)?;
                let t = self.raw(n)?.iter().map(|c| *c as char).collect();
                self.at += 1;
                Some(t)
            }
            _ => {
                let n = self.b.get(self.at..)?.chunks_exact(2).position(|c| c == [0, 0])?;
                let t = from_wide(self.raw(n * 2)?);
                self.at += 2;
                Some(t)
            }
        }
    }

    fn heap(&mut self) -> Option<Reader<'a>> {
        let n = self.u32()? & 0x7fff_ffff;
        Some(Reader { b: self.raw(n as usize)?, at: 0, deep: self.deep })
    }

    fn there(&self, at: u32) -> Reader<'a> {
        Reader { b: self.b, at: at as usize, deep: self.deep }
    }

    fn value(&self, kind: &Kind, b: &[u8]) -> Option<Value> {
        let at = || b.get(..4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        if kind.list {
            let mut r = self.there(at()?);
            let (n, one) = (r.u32()? as usize, Kind { list: false, ..kind.clone() });
            let items = r.raw(n.checked_mul(one.size())?)?;
            return items.chunks_exact(one.size()).map(|b| self.value(&one, b)).collect::<Option<_>>().map(Value::List);
        }
        let mut long = [0; 8];
        long[..b.len()].copy_from_slice(b);
        let n = i64::from_le_bytes(long);
        Some(match kind.base {
            TEXT | TIME | PATH => Value::Text(self.there(at()?).text()?.into()),
            OBJECT => {
                let mut r = self.there(at()?);
                let n = r.u32()? as usize;
                Value::Object(Arc::new(object(r.raw(n)?, self.deep + 1)?))
            }
            BOOL => Value::Bool(n != 0),
            4 => Value::Real((f32::from_bits(n as u32) as f64).to_bits()),
            5 => Value::Real(n as u64),
            16 => Value::Int(n as i8 as i64),
            2 => Value::Int(n as i16 as i64),
            3 => Value::Int(n as i32 as i64),
            _ => Value::Int(n),
        })
    }

    fn class(&mut self) -> Option<Class> {
        let start = self.at;
        let n = self.u32()? as usize;
        self.u8()?;
        let (name, room) = (self.u32()?, self.u32()? as usize);
        let end = self.at + self.u32()? as usize;
        let mut line = vec![];
        while self.at < end {
            line.push(self.text()?.into());
            self.u32()?;
        }
        line.reverse();
        let about = self.at;
        self.at = about + self.u32()? as usize;
        let count = self.u32()? as usize;
        let table = self.raw(count.checked_mul(8)?)?;
        let _starts = self.raw(room)?;
        let h = self.heap()?;
        let mut c = Class {
            name: if name == NOTHING { "".into() } else { h.there(name).text()?.into() },
            line,
            ..Default::default()
        };
        let mut list = vec![];
        for p in table.chunks_exact(8) {
            let at = |i: usize| u32::from_le_bytes(p[i..i + 4].try_into().unwrap());
            let mut r = h.there(at(4));
            let kind = Kind::of(r.u32()?)?;
            let place = u16::from_le_bytes(r.raw(2)?.try_into().unwrap());
            let (_, from) = (r.u32()?, r.u32()?);
            let about = h.remarks(&mut r)?;
            let has = |n: &str| about.iter().find(|a| a.0.eq_ignore_ascii_case(n)).map(|a| &a.1);
            let class = has("CIMTYPE").and_then(|t| t.text()?.split_once(':')).map_or("", |t| t.1).into();
            let name = if at(0) & 0x8000_0000 != 0 { return None } else { h.there(at(0)).text()?.into() };
            let key = has("key").is_some();
            list.push((place, cim::Property { name, kind: Kind { class, ..kind }, key, start: Value::Null, from }))
        }
        list.sort_by_key(|p| p.0);
        c.properties = list.into_iter().map(|p| p.1).collect();
        let mut r = Reader { b: self.b, at: about, deep: self.deep };
        for (n, _) in h.remarks(&mut r)? {
            match &*n.to_ascii_lowercase() {
                "abstract" => c.is_abstract = true,
                "singleton" => c.single = true,
                "association" => c.link = true,
                _ => {}
            }
        }
        self.at = start + n;
        (self.at <= self.b.len()).then_some(c)
    }

    fn remarks(&self, r: &mut Reader) -> Option<Vec<(String, Value)>> {
        const SHORT: &[&str] =
            &["", "key", "", "read", "write", "volatile", "provider", "dynamic", "cimwin32", "DWORD", "CIMTYPE"];
        let end = r.at.checked_add(r.u32()? as usize)?;
        let mut list = vec![];
        while r.at < end {
            let name = r.u32()?;
            let name = if name & 0x8000_0000 != 0 {
                SHORT.get(name as usize & 0xffff)?.to_string()
            } else {
                self.there(name).text()?
            };
            r.u8()?;
            let kind = Kind::of(r.u32()?)?;
            let b = r.raw(kind.size())?;
            list.push((name, self.value(&kind, b)?))
        }
        Some(list)
    }

    fn instance(&mut self) -> Option<Object> {
        let c = self.class()?;
        let start = self.at;
        let n = self.u32()? as usize;
        self.raw(5)?;
        let bits = self.raw(c.properties.len().div_ceil(4))?;
        let all: usize = c.properties.iter().map(|p| p.kind.size()).sum();
        let mut data = self.raw(all)?;
        self.at += Reader { b: self.b, at: self.at, deep: 0 }.u32()? as usize;
        if self.u8()? != 1 {
            return None;
        }
        let h = self.heap()?;
        let mut values = vec![];
        for (i, p) in c.properties.iter().enumerate() {
            let (b, rest) = data.split_at(p.kind.size());
            data = rest;
            let nothing = bits[i / 4] >> (i % 4 * 2) & 1 != 0;
            values.push(if nothing { Value::Null } else { h.value(&p.kind, b)? })
        }
        self.at = start + n;
        Some(Object { class: Arc::new(c), values })
    }
}

pub fn object(b: &[u8], deep: u32) -> Option<Object> {
    let mut r = Reader { b, at: 0, deep };
    let flags = r.u8()?;
    if flags & 2 == 0 || deep > DEEPEST {
        return None;
    }
    if flags & 4 != 0 {
        r.text()?;
        r.text()?;
    }
    r.instance()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn there_and_back() {
        let c = cim::find(r"root\cimv2", "Win32_NetworkAdapterConfiguration").unwrap();
        let mut o = Object::new(&c);
        o.set("Index", 7);
        o.set("IPAddress", vec!["10.0.0.1", "fe80::1"]);
        o.set("Description", "Karte für Ω");
        o.set("IPEnabled", true);
        let back = object(&instance(&o, Some(("PC", r"root\cimv2"))), 0).unwrap();
        assert_eq!((&back.values, back.path()), (&o.values, "Win32_NetworkAdapterConfiguration.Index=7".into()));
        let start = Object::new(&cim::find(r"root\cimv2", "Win32_ProcessStartup").unwrap())
            .with(vec![("ShowWindow", 0.into())]);
        let m = cim::find(r"root\cimv2", "Win32_Process").unwrap();
        let mut o = Object::new(&Arc::new(m.method("Create").unwrap().side(false).unwrap()));
        o.set("CommandLine", "cmd");
        o.set("ProcessStartupInformation", Value::Object(Arc::new(start)));
        let back = object(&instance(&o, None), 0).unwrap();
        let Value::Object(s) = back.get("processstartupinformation") else { panic!() };
        assert_eq!((s.get("ShowWindow"), back.get("CommandLine").text()), (&Value::Int(0), Some("cmd")));
        let b = instance(&o, None);
        for i in 0..b.len() {
            let mut x = b.clone();
            x[i] ^= 0xff;
            object(&x, 0);
            object(&b[..i], 0);
        }
    }
}
