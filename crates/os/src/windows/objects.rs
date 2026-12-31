//! COM classes, interfaces and type libraries declared in manifests, and the activation context
//! tables in which ole32 looks them up.

use super::manifest::Tag;
use super::*;

type Id = [u8; 16];

#[derive(Clone, Debug)]
pub struct Object {
    id: Id,
    /// Threading model: 1 Apartment, 2 Free, 3 Single, 4 Both, 5 Neutral.
    model: u32,
    names: Vec<String>,
    named: bool,
    library: Id,
    status: [Option<u32>; 5],
    file: String,
    net: Option<(String, String)>,
    stub: bool,
}

#[derive(Clone, Debug)]
pub struct Interface {
    id: Id,
    stub: Id,
    methods: Option<u32>,
    base: Option<Id>,
    library: Id,
    name: String,
}

#[derive(Clone, Debug)]
pub struct Types {
    id: Id,
    file: String,
    resource: u16,
    flags: u16,
    help: String,
    version: [u16; 2],
}

#[derive(Clone, Debug)]
pub struct Value {
    id: Id,
    name: String,
    version: String,
}

#[derive(Clone, Default, Debug)]
pub struct Objects {
    classes: Vec<Object>,
    interfaces: Vec<Interface>,
    types: Vec<Types>,
    values: Vec<Value>,
}

const MODELS: [&str; 5] = ["Apartment", "Free", "", "Both", "Neutral"];
const BOTH: u32 = 4;
const STATUS: [(&str, u32); 5] = [
    ("miscStatus", 0x100),
    ("miscStatusContent", 0x400),
    ("miscStatusThumbnail", 0x800),
    ("miscStatusIcon", 0x200),
    ("miscStatusDocPrint", 0x1000),
];

const MISC: [&str; 22] = [
    "recomposeonresize",
    "onlyiconic",
    "insertnotreplace",
    "static",
    "cantlinkinside",
    "canlinkbyole1",
    "islinkobject",
    "insideout",
    "activatewhenvisible",
    "renderingisdeviceindependent",
    "invisibleatruntime",
    "alwaysrun",
    "actslikebutton",
    "actslikelabel",
    "nouiactivate",
    "alignable",
    "simpleframe",
    "setclientsitefirst",
    "imemode",
    "ignoreactivatewhenvisible",
    "wantstomenumerge",
    "supportsmultilevelundo",
];

const LIBRARY: [&str; 4] = ["restricted", "control", "hidden", "hasdiskimage"];

pub fn guid(s: &str) -> Option<Id> {
    let n: Vec<&str> = s.strip_prefix('{')?.strip_suffix('}')?.split('-').collect();
    if n.iter().map(|p| p.len()).ne([8, 4, 4, 4, 12]) {
        return None;
    }
    let n: Vec<u64> = n.iter().map(|p| u64::from_str_radix(p, 16).ok()).collect::<Option<_>>()?;
    let b = Bytes::new().u32(n[0] as u32).u16(n[1] as u16).u16(n[2] as u16).raw(&(n[3] as u16).to_be_bytes());
    b.raw(&n[4].to_be_bytes()[2..]).0.try_into().ok()
}

fn bits(s: &str, names: &[&str]) -> Option<u32> {
    s.split(',').map(|w| names.iter().position(|n| n.eq_ignore_ascii_case(w.trim())).map(|i| 1 << i)).sum()
}

fn maybe(t: &Tag, name: &str) -> Option<Option<Id>> {
    t.get(name).map_or(Some(None), |s| guid(s).map(Some))
}

impl Objects {
    pub fn is_empty(&self) -> bool {
        self.classes.is_empty() && self.interfaces.is_empty() && self.types.is_empty() && self.values.is_empty()
    }

    pub fn add(&mut self, t: &Tag, file: &str) -> Option<()> {
        let text = |n: &str| t.get(n).unwrap_or("").to_string();
        let tlb = maybe(t, "tlbid")?.unwrap_or([0; 16]);
        let model = |none| match t.get("threadingModel") {
            None => Some(none),
            Some(m) => MODELS.iter().position(|x| !m.is_empty() && x.eq_ignore_ascii_case(m)).map(|i| i as u32 + 1),
        };
        let net = t.name == "clrClass";
        match t.name.as_str() {
            "comClass" | "clrClass" => {
                let more = if net { &["name", "runtimeVersion"][..] } else { &[] };
                t.only(
                    &["clsid", "threadingModel", "progid", "tlbid", "description"],
                    &[&STATUS.map(|s| s.0), more].concat(),
                )?;
                if t.kids.iter().any(|k| k.name != "progid") {
                    return None;
                }
                let mut status = [None; 5];
                for (s, (name, _)) in status.iter_mut().zip(STATUS) {
                    *s = t.get(name).map_or(Some(None), |v| bits(v, &MISC).map(Some))?
                }
                let names =
                    t.get("progid").into_iter().chain(t.kids.iter().map(|k| k.text.trim())).map(String::from).collect();
                let (named, net) = (
                    t.get("progid").is_some(),
                    if net { Some((t.get("name")?.to_string(), text("runtimeVersion"))) } else { None },
                );
                let model = model(if net.is_some() { BOTH } else { 3 })?;
                let file = if net.is_some() { "MSCOREE.DLL" } else { file }.to_string();
                self.class(Object {
                    id: guid(t.get("clsid")?)?,
                    model,
                    names,
                    named,
                    library: tlb,
                    status,
                    file,
                    net,
                    stub: false,
                })?
            }
            "typelib" => {
                t.only(&["tlbid", "version", "helpdir", "resourceid", "flags"], &[])?;
                let (major, minor) = t.get("version")?.split_once('.')?;
                self.types.push(Types {
                    id: guid(t.get("tlbid")?)?,
                    file: file.into(),
                    resource: t.get("resourceid").map_or(Some(1), |r| r.parse().ok())?,
                    flags: t.get("flags").map_or(Some(0), |f| bits(f, &LIBRARY))? as u16,
                    help: t.get("helpdir")?.into(),
                    version: [major.parse().ok()?, minor.parse().ok()?],
                })
            }
            "comInterfaceProxyStub" | "comInterfaceExternalProxyStub" => {
                let inside = t.name == "comInterfaceProxyStub";
                t.only(
                    &["iid", "name", "tlbid", "baseInterface", "numMethods", "proxyStubClsid32"],
                    if inside { &["threadingModel"] } else { &[] },
                )?;
                let id = guid(t.get("iid")?)?;
                let stub = maybe(t, "proxyStubClsid32")?;
                if inside {
                    let (names, status, file) = (vec![], [None; 5], file.to_string());
                    self.class(Object {
                        id: stub.unwrap_or(id),
                        model: BOTH,
                        names,
                        named: false,
                        library: tlb,
                        status,
                        file,
                        net: None,
                        stub: true,
                    })?
                } else {
                    t.get("name")?;
                }
                self.interfaces.push(Interface {
                    id,
                    stub: stub.filter(|_| !inside).unwrap_or(id),
                    methods: t.get("numMethods").map_or(Some(None), |n| n.parse().ok().map(Some))?,
                    base: maybe(t, "baseInterface")?,
                    library: tlb,
                    name: text("name"),
                })
            }
            "clrSurrogate" => {
                t.only(&["clsid", "name", "runtimeVersion"], &[])?;
                self.values.push(Value {
                    id: guid(t.get("clsid")?)?,
                    name: t.get("name")?.into(),
                    version: text("runtimeVersion"),
                })
            }
            _ => return None,
        }
        Some(())
    }

    fn class(&mut self, c: Object) -> Option<()> {
        if self.classes.iter().any(|x| x.id == c.id) {
            return None;
        }
        self.classes.push(c);
        Some(())
    }
}

fn text(b: &mut Vec<u8>, s: &str) -> [u32; 2] {
    if s.is_empty() {
        return [0, 0];
    }
    let at = b.len() as u32;
    b.extend(wide0(s));
    [at, wide0(s).len() as u32 - 2]
}

struct Row {
    id: Id,
    of: u32,
    data: Vec<u8>,
}

fn table(user: &[u8], rows: Vec<Row>) -> Vec<u8> {
    let list = (0x28 + user.len()).next_multiple_of(4);
    let mut at = list + rows.len() * 28;
    let mut heads: Vec<(Id, [u32; 3])> = vec![];
    let mut body = Bytes::new();
    for r in rows {
        heads.push((r.id, [at as u32, r.data.len() as u32, r.of]));
        body = body.raw(&r.data).pad(4);
        at += r.data.len().next_multiple_of(4)
    }
    heads.sort();
    let mut b =
        Bytes::new().u32(0x6448_7347).u32(0x28).u32(1).u32(1).u32(!heads.is_empty() as u32).u32(heads.len() as u32);
    b = if heads.is_empty() { b } else { b.u32(list as u32) }.to(0x20);
    if !user.is_empty() {
        b = b.u32(0x28).u32(user.len() as u32)
    }
    b = b.to(0x28).raw(user).pad(4);
    b = heads.iter().fold(b, |b, (id, n)| n.iter().fold(b.raw(id), |b, v| b.u32(*v)));
    b.raw(&body.0).0
}

pub type Named = (String, usize, u32);
pub fn tables(all: &[&Objects], chance: &mut dyn FnMut() -> Id) -> (Vec<(u32, Vec<u8>)>, Vec<u8>, Vec<Named>) {
    // like Windows, generate a second GUID per class and add file names from the last class to the
    // first
    let classes: Vec<(u32, &Object, Id)> = all
        .iter()
        .zip(1..)
        .flat_map(|(o, of)| o.classes.iter().map(move |c| (of, c)))
        .map(|(of, c)| (of, c, chance()))
        .collect();
    let mut files = vec![];
    let mut places = vec![(0, 0); classes.len()];
    let mut net = None;
    let place = |files: &mut Vec<u8>, name: &str| {
        let at = 0x28 + files.len() as u32;
        files.extend(wide0(name));
        at
    };
    for (i, (_, c, _)) in classes.iter().enumerate().rev() {
        places[i] = match (&c.net, net) {
            (None, _) => (place(&mut files, &c.file), 0),
            (Some(_), Some(n)) => n,
            (Some(_), None) => {
                let n = (place(&mut files, &c.file), place(&mut files, "mscoree.dll"));
                net = Some(n);
                n
            }
        }
    }
    let mut rows = vec![];
    for ((of, c, made), (at, runtime)) in classes.iter().zip(&places) {
        let mut rest = vec![0; 0x78];
        let mut shim = [0; 2];
        if let Some((name, version)) = &c.net {
            let mut b = vec![0; 0x2c];
            let [n, v] = [text(&mut b, name), text(&mut b, version)];
            let library = wide0("mscoree.dll").len() as u32 - 2;
            let head =
                [0x2c, 0, 2, library, *runtime, n[1], n[0], v[1], v[0]].iter().fold(Bytes::new(), |b, v| b.u32(*v));
            b[..head.0.len()].copy_from_slice(&head.0);
            shim = [b.len() as u32, 0x78];
            rest.extend(b)
        }
        let main = text(&mut rest, c.names.first().filter(|_| c.named).map_or("", |n| n));
        let flags = c.status.iter().zip(STATUS).filter(|(s, _)| s.is_some()).fold(0, |f, (_, (_, bit))| f | bit);
        let mut b = Bytes::new().u32(0x78).u32(flags).u32(c.model).raw(&c.id).raw(made).raw(&c.id).raw(&c.library);
        for v in [wide0(&c.file).len() as u32 - 2, *at, main[1], main[0], shim[0], shim[1]] {
            b = b.u32(v)
        }
        b = c.status.iter().fold(b, |b, s| b.u32(s.unwrap_or(0)));
        rest[..0x78].copy_from_slice(&b.to(0x78).0);
        rows.push(Row { id: c.id, of: *of, data: rest.clone() });
        rows.push(Row { id: *made, of: *of, data: rest })
    }
    let mut out = vec![(4, table(&files, rows))];

    let mut rows = vec![];
    for (o, of) in all.iter().zip(1..) {
        for i in &o.interfaces {
            let mut rest = vec![0; 0x44];
            let name = text(&mut rest, &i.name);
            let flags = i.methods.is_some() as u32 | (i.base.is_some() as u32) << 1;
            let b = Bytes::new()
                .u32(0x44)
                .u32(flags)
                .raw(&i.stub)
                .u32(i.methods.unwrap_or(0))
                .raw(&i.library)
                .raw(&i.base.unwrap_or([0; 16]));
            rest[..0x44].copy_from_slice(&b.u32(name[1]).u32(name[0]).0);
            rows.push(Row { id: i.id, of, data: rest })
        }
    }
    out.push((5, table(&[], rows)));

    let mut files = vec![];
    let mut rows = vec![];
    for (o, of) in all.iter().zip(1..) {
        for t in &o.types {
            let at = place(&mut files, &t.file);
            let mut rest = vec![0; 0x20];
            let help = text(&mut rest, &t.help);
            let b = Bytes::new().u32(0x20).u32(0).u32(wide0(&t.file).len() as u32).u32(at).u16(t.resource).u16(t.flags);
            rest[..0x20].copy_from_slice(&b.u32(help[1]).u32(help[0]).u16(t.version[0]).u16(t.version[1]).0);
            rows.push(Row { id: t.id, of, data: rest })
        }
    }
    out.push((6, table(&files, rows)));

    let mut rows = vec![];
    for (o, of) in all.iter().zip(1..) {
        for v in &o.values {
            let mut rest = vec![0; 0x28];
            let (version, name) = (text(&mut rest, &v.version), text(&mut rest, &v.name));
            let b = Bytes::new().u32(0x28).u32(0).raw(&v.id).u32(version[0]).u32(version[1]).u32(name[0]).u32(name[1]);
            rest[..0x28].copy_from_slice(&b.0);
            rows.push(Row { id: v.id, of, data: rest })
        }
    }
    out.push((9, table(&[], rows)));

    let (mut numbers, mut names) = (vec![], vec![]);
    if classes.iter().any(|c| !c.1.names.is_empty()) {
        for (of, c, made) in classes.iter().rev().filter(|c| !c.1.stub) {
            let at = 0x2c + numbers.len() as u32;
            numbers.extend(made);
            names.push((c, at, *of))
        }
    }
    let rows =
        names.iter().rev().flat_map(|(c, at, of)| c.names.iter().map(|n| (n.clone(), *of as usize, *at))).collect();
    (out, numbers, rows)
}
