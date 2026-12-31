//! WMI class definitions: those of `classes.txt` and those that programs add.

use super::object::Value;
use super::*;
use std::collections::HashMap;
use std::sync::OnceLock;

/// The type of a property. The numbers are those of CIM: 8 a string, 101 a datetime, 102 a
/// reference, 13 an object, the others numeric.
#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Kind {
    pub base: u16,
    pub list: bool,
    pub class: Arc<str>,
}

pub const TEXT: u16 = 8;
pub const BOOL: u16 = 11;
pub const OBJECT: u16 = 13;
pub const TIME: u16 = 101;
pub const PATH: u16 = 102;
const KINDS: &[(&str, u16, &str)] = &[
    ("s", TEXT, "string"),
    ("b", BOOL, "boolean"),
    ("t", TIME, "datetime"),
    ("c", 103, "char16"),
    ("i8", 16, "sint8"),
    ("u8", 17, "uint8"),
    ("i16", 2, "sint16"),
    ("u16", 18, "uint16"),
    ("i32", 3, "sint32"),
    ("u32", 19, "uint32"),
    ("i64", 20, "sint64"),
    ("u64", 21, "uint64"),
    ("f32", 4, "real32"),
    ("f64", 5, "real64"),
    ("o", OBJECT, "object"),
    ("r", PATH, "ref"),
];

impl Kind {
    pub fn new(base: u16) -> Kind {
        Kind { base, list: false, class: "".into() }
    }

    fn read(s: &str) -> Kind {
        let (s, list) = s.strip_suffix("[]").map_or((s, false), |s| (s, true));
        let (s, class) = s.split_once(':').unwrap_or((s, ""));
        let base = KINDS.iter().find(|k| k.0 == s).expect("a kind in classes.txt").1;
        Kind { base, list, class: class.into() }
    }

    pub fn number(&self) -> u32 {
        self.base as u32 | (self.list as u32) << 13
    }

    pub fn of(number: u32) -> Option<Kind> {
        let base = number as u16 & 0xfff;
        KINDS.iter().any(|k| k.1 == base).then(|| Kind { list: number & 0x2000 != 0, ..Kind::new(base) })
    }

    pub fn name(&self) -> String {
        let n = KINDS.iter().find(|k| k.1 == self.base).map_or("", |k| k.2);
        if self.class.is_empty() {
            n.into()
        } else {
            format!("{n}:{}", self.class)
        }
    }

    pub fn size(&self) -> usize {
        match self.base {
            _ if self.list => 4,
            b => Kind::one(b),
        }
    }

    pub fn one(base: u16) -> usize {
        match base {
            16 | 17 => 1,
            2 | 18 | BOOL | 103 => 2,
            5 | 20 | 21 => 8,
            _ => 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Property {
    pub name: Arc<str>,
    pub kind: Kind,
    pub key: bool,
    pub start: Value,
    pub from: u32,
}

#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Parameter {
    pub name: Arc<str>,
    pub kind: Kind,
    pub goes_in: bool,
    pub comes_out: bool,
}

#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Method {
    pub name: Arc<str>,
    pub of_class: bool,
    pub list: Vec<Parameter>,
    pub result: Option<Kind>,
    pub from: u32,
}

#[derive(Clone, Debug, PartialEq, Keep, Default)]
pub struct Class {
    pub name: Arc<str>,
    pub line: Vec<Arc<str>>,
    pub provider: Arc<str>,
    pub is_abstract: bool,
    pub single: bool,
    pub dynamic: bool,
    pub link: bool,
    pub properties: Vec<Property>,
    pub methods: Vec<Method>,
}

impl Class {
    pub fn place(&self, name: &str) -> Option<usize> {
        self.properties.iter().position(|p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name) || self.line.iter().any(|n| n.eq_ignore_ascii_case(name))
    }

    pub fn method(&self, name: &str) -> Option<&Method> {
        self.methods.iter().find(|x| x.name.eq_ignore_ascii_case(name))
    }

    pub fn keys(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.properties.len()).filter(|i| self.properties[*i].key)
    }

    pub fn only(&self, which: &[usize]) -> Class {
        Class {
            properties: which.iter().map(|i| self.properties[*i].clone()).collect(),
            methods: vec![],
            ..self.clone()
        }
    }
}

impl Method {
    pub fn built(&self) -> bool {
        !matches!(&*self.name, "SetPowerState" | "Reset" | "SetSpeed" | "IsCompatible" | "Invoke")
    }

    pub fn side(&self, out: bool) -> Option<Class> {
        let of = |name: &Arc<str>, kind: &Kind| Property {
            name: name.clone(),
            kind: kind.clone(),
            key: false,
            start: Value::Null,
            from: 0,
        };
        let mut properties: Vec<_> = self
            .list
            .iter()
            .filter(|p| if out { p.comes_out } else { p.goes_in })
            .map(|p| of(&p.name, &p.kind))
            .collect();
        if let Some(k) = self.result.as_ref().filter(|_| out) {
            properties.push(of(&"ReturnValue".into(), k))
        }
        (!properties.is_empty()).then(|| Class {
            name: "__PARAMETERS".into(),
            is_abstract: true,
            properties,
            ..Default::default()
        })
    }
}

#[derive(Default)]
struct Space {
    name: &'static str,
    classes: HashMap<String, Arc<Class>>,
    order: Vec<Arc<Class>>,
    /// Classes that a real system has but that are not described here.
    known: Vec<&'static str>,
}

impl Space {
    fn get(&self, name: &str) -> Option<Arc<Class>> {
        self.classes.get(&name.to_ascii_lowercase()).cloned()
    }
}

fn spaces() -> &'static [Space] {
    static ALL: OnceLock<Vec<Space>> = OnceLock::new();
    ALL.get_or_init(|| {
        let mut all: Vec<Space> = vec![];
        for l in include_str!("classes.txt").lines().filter(|l| !l.starts_with('#')) {
            if let Some(name) = l.strip_prefix('@') {
                all.push(Space { name, ..Default::default() });
            } else if let Some(names) = l.strip_prefix('?') {
                all.last_mut().expect("a namespace in classes.txt").known = names.split(' ').collect();
            } else if let Some(names) = l.strip_prefix('=') {
                let of = |n| all.iter().rev().find_map(|s| s.get(n)).expect("a class in classes.txt");
                let same: Vec<_> = names.split(' ').map(of).collect();
                let s = all.last_mut().expect("a namespace in classes.txt");
                s.classes.extend(same.iter().map(|c| (c.name.to_ascii_lowercase(), c.clone())));
                s.order.extend(same)
            } else {
                let c = Arc::new(class(l, |n| all.last()?.get(n).or_else(|| all[0].get(n))));
                let s = all.last_mut().expect("a namespace in classes.txt");
                s.classes.insert(c.name.to_ascii_lowercase(), c.clone());
                s.order.push(c)
            }
        }
        all
    })
}

fn class(l: &str, find: impl Fn(&str) -> Option<Arc<Class>>) -> Class {
    let mut parts = l.split('|');
    let mut next = || parts.next().unwrap_or("");
    let (name, parent, provider, flags, properties, methods) = (next(), next(), next(), next(), next(), next());
    let mut c = match parent {
        "" => Class::default(),
        p => child(&find(p).expect("a parent in classes.txt")),
    };
    let me = c.line.len() as u32;
    c.name = name.into();
    c.provider = provider.into();
    let has = |f: char| flags.contains(f);
    (c.is_abstract, c.single, c.dynamic, c.link) = (has('a'), has('s'), has('d'), has('l'));
    for p in properties.split(' ').filter(|p| !p.is_empty()) {
        let (key, p) = p.strip_prefix('*').map_or((false, p), |p| (true, p));
        let (name, kind) = p.split_once(':').expect("name:kind in classes.txt");
        let (kind, start) = kind.split_once('=').unwrap_or((kind, ""));
        let kind = Kind::read(kind);
        let start =
            if start.is_empty() { Value::Null } else { Value::Text(start.into()).fit(&kind).unwrap_or(Value::Null) };
        match c.place(name) {
            Some(i) => c.properties[i] = Property { kind, key, start, ..c.properties[i].clone() },
            None => c.properties.push(Property { name: name.into(), kind, key, start, from: me }),
        }
    }
    for x in methods.split(' ').filter(|x| !x.is_empty()) {
        let m = method(x, me);
        c.methods.retain(|o| !o.name.eq_ignore_ascii_case(&m.name));
        c.methods.push(m)
    }
    c
}

pub fn child(p: &Class) -> Class {
    let line = p.line.iter().cloned().chain([p.name.clone()]).collect();
    Class { line, properties: p.properties.clone(), methods: p.methods.clone(), ..Default::default() }
}

fn method(x: &str, from: u32) -> Method {
    let (of_class, x) = x.strip_prefix('+').map_or((false, x), |x| (true, x));
    let (name, rest) = x.split_once('(').expect("name( in classes.txt");
    let (list, result) = rest.split_once(')').expect(") in classes.txt");
    let result = match result {
        "" => Some(Kind::new(19)),
        "-" => None,
        k => Some(Kind::read(k)),
    };
    let list = list.split(',').filter(|p| !p.is_empty()).map(|p| {
        let (goes_in, comes_out, p) = match (p.strip_prefix("<>"), p.strip_prefix('>')) {
            (Some(p), _) => (true, true, p),
            (_, Some(p)) => (false, true, p),
            _ => (true, false, p),
        };
        let (name, kind) = p.split_once(':').expect("name:kind in classes.txt");
        Parameter { name: name.into(), kind: Kind::read(kind), goes_in, comes_out }
    });
    Method { name: name.into(), of_class, list: list.collect(), result, from }
}

pub fn space(name: &str) -> Option<&'static str> {
    let name = name.replace('/', r"\");
    let name = match name.strip_prefix(r"\\") {
        Some(rest) => rest.split_once('\\')?.1,
        None => name.trim_start_matches('\\'),
    };
    let name = if name.is_empty() { r"root\cimv2" } else { name };
    names().find(|s| s.eq_ignore_ascii_case(name))
}

pub fn names() -> impl Iterator<Item = &'static str> {
    const MORE: &[&str] = &[
        "root",
        r"root\Microsoft",
        r"root\Microsoft\Windows",
        r"root\CIMV2\Security",
        r"root\SecurityCenter",
        r"root\Cli",
        r"root\directory",
        r"root\directory\LDAP",
        r"root\Interop",
        r"root\Hardware",
        r"root\msdtc",
        r"root\PEH",
        r"root\Policy",
        r"root\RSOP",
        r"root\Appv",
    ];
    MORE.iter().copied().chain(spaces()[1..].iter().map(|s| s.name))
}

pub fn find(space: &str, name: &str) -> Option<Arc<Class>> {
    let all = spaces();
    all[1..].iter().find(|s| s.name == space).and_then(|s| s.get(name)).or_else(|| all[0].get(name))
}

pub fn known(space: &str, name: &str) -> bool {
    let list = spaces().iter().find(|s| s.name == space);
    list.is_some_and(|s| s.known.iter().any(|n| n.eq_ignore_ascii_case(name)))
        || space == r"root\cimv2" && name.to_ascii_lowercase().starts_with("win32_perf")
}

pub fn all(space: &str) -> Vec<Arc<Class>> {
    let all = spaces();
    let own = all[1..].iter().find(|s| s.name == space);
    all[0].order.iter().chain(own.into_iter().flat_map(|s| &s.order)).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classes() {
        let c = find(r"root\cimv2", "win32_process").unwrap();
        assert_eq!(
            c.line.iter().map(|n| &**n).collect::<Vec<_>>(),
            ["CIM_ManagedSystemElement", "CIM_LogicalElement", "CIM_Process"]
        );
        assert!(c.dynamic && c.is("cim_process") && !c.is("CIM_Thread"));
        assert_eq!(c.keys().map(|i| &*c.properties[i].name).collect::<Vec<_>>(), ["Handle"]);
        let m = c.method("create").unwrap();
        assert!(m.of_class);
        assert_eq!(m.side(false).unwrap().properties.len(), 3);
        assert_eq!(
            m.side(true).unwrap().properties.iter().map(|p| &*p.name).collect::<Vec<_>>(),
            ["ProcessId", "ReturnValue"]
        );
        assert_eq!(space("//./ROOT/CimV2"), Some(r"root\cimv2"));
        assert!(find(r"root\SecurityCenter2", "__Event").is_some() && find("root", "Win32_Process").is_none());
        for s in names() {
            for c in all(s) {
                assert!(c.properties.iter().all(|p| p.from as usize <= c.line.len()), "{}", c.name)
            }
        }
    }
}
