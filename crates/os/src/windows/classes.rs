//! COM classes in the registry: servers, proxies for interfaces, and type libraries. The data is in
//! `classes.txt`.

use super::reg::{self, Hive, DWORD, EXPAND, SZ};
use super::{root, to_wide};
use std::collections::HashMap;
use std::sync::OnceLock;

const LINES: &str = include_str!("classes.txt");
const RUNTIME: &str = include_str!("runtime.txt");
const TYPES: &str = include_str!("types.txt");
const FACES: &str = include_str!("interfaces.txt");
const ROOT: &str = r"\Registry\Machine\SOFTWARE\Classes";

fn put(h: &mut Hive, k: u32, name: &str, text: &str) {
    let kind = if text.contains('%') { EXPAND } else { SZ };
    h.set(k, name, kind, [&to_wide(text)[..], &[0, 0]].concat())
}

fn sub(h: &mut Hive, k: u32, name: &str, text: &str) -> u32 {
    let k = h.sub(k, name).unwrap_or_else(|| h.add(k, name, root::INSTALLED));
    if !text.is_empty() {
        put(h, k, "", text)
    }
    k
}

fn wow(file: &str) -> String {
    file.replace(r"system32\", r"syswow64\").replace(r"program files\", r"program files (x86)\")
}

fn full(file: &str) -> String {
    match file.strip_prefix("program files") {
        Some(f) => format!(r"C:\Program Files{f}"),
        None => format!(r"C:\Windows\{}", file.replace(r"system32\", r"System32\")),
    }
}

pub fn runtime(h: &mut Hive, there: impl Fn(&str) -> bool) {
    for (base, dir) in [(r"Microsoft", "System32"), (r"WOW6432Node\Microsoft", "SysWOW64")] {
        let base = h.make(&format!(r"\Registry\Machine\SOFTWARE\{base}\WindowsRuntime"));
        let (classes, ids) = (sub(h, base, "ActivatableClassId", ""), sub(h, base, "CLSID", ""));
        let (mut on, mut file, mut kind) = (false, String::new(), [0u32; 2]);
        for l in RUNTIME.lines().filter(|l| !l.starts_with('#')) {
            if let Some(g) = l.strip_prefix('[') {
                let mut g = g.trim_end_matches(']').split('|');
                file = format!(r"C:\Windows\{dir}\{}", g.next().unwrap());
                kind = [0; 2].map(|_: u32| g.next().and_then(|v| v.parse().ok()).unwrap_or(0));
                on = there(&file);
                continue;
            }
            if !on {
                continue;
            }
            let (name, id) = l.split_once('|').unwrap_or((l, ""));
            let k = sub(h, classes, name, "");
            put(h, k, "DllPath", &file);
            for (n, v) in [("ActivationType", 0), ("Threading", kind[0]), ("TrustLevel", kind[1])] {
                h.set(k, n, DWORD, v.to_le_bytes().to_vec())
            }
            if !id.is_empty() {
                put(h, k, "CLSID", id);
                let k = sub(h, ids, id, "");
                put(h, k, "ActivatableClassId", name)
            }
        }
    }
}

fn types(h: &mut Hive, base: u32) {
    let mut k = base;
    for l in TYPES.lines().filter(|l| !l.starts_with('#')) {
        if let Some(p) = l.strip_prefix('[') {
            k = p.trim_end_matches(']').split('\\').fold(base, |k, p| sub(h, k, p, ""))
        } else if let Some((name, v)) = l.split_once('=') {
            let (kind, data) = reg::parse(v);
            h.set(k, if name == "@" { "" } else { name }, kind, data)
        }
    }
}

pub fn fill(h: &mut Hive, there: impl Fn(&str) -> bool) {
    let there = |file: &str| there(&full(file));
    let base = h.make(ROOT);
    let narrow = h.make(&format!(r"{ROOT}\WOW6432Node"));
    types(h, base);
    let of = |h: &mut Hive, name: &str| [base, narrow].map(|k| sub(h, k, name, ""));
    let (classes, interfaces, apps, types) = (of(h, "CLSID"), of(h, "Interface"), of(h, "AppID"), of(h, "TypeLib"));
    let mut head: Vec<&str> = vec![];
    let mut on = [false; 2];
    for l in LINES.lines().filter(|l| !l.starts_with('#')) {
        if let Some(g) = l.strip_prefix('[') {
            let g = g.trim_end_matches(']');
            let (kind, rest) = g.split_once(' ').unwrap_or((g, ""));
            head = std::iter::once(kind).chain(rest.split('|')).collect();
            let only = head.get(3).copied().unwrap_or("");
            let only = if kind == "clr" { head.get(4).copied().unwrap_or("") } else { only };
            on = match kind {
                "library" => [only != "32" && there(head[1]), only != "64" && there(&wow(head[1]))],
                "net" | "clr" => [only != "32", only != "64"],
                "proxy" => classes.map(|k| h.sub(k, &format!("{{{}}}", head[1])).is_some()),
                "app" => {
                    for a in apps {
                        let a = sub(h, a, &format!("{{{}}}", head[1]), "");
                        let (name, v) = head.get(2).map_or(("DllSurrogate", ""), |s| ("LocalService", *s));
                        put(h, a, name, v)
                    }
                    [true; 2]
                }
                "absent" => return,
                _ => [true; 2],
            };
            continue;
        }
        let part: Vec<&str> = l.split('|').collect();
        let get = |i: usize| part.get(i).copied().unwrap_or("");
        let id = format!("{{{}}}", part[0]);
        if head[0] == "names" {
            let id = format!("{{{}}}", get(1));
            if let Some(k) = classes.iter().find_map(|k| h.sub(*k, &id)) {
                let what = h.value(k, "").map_or(vec![], |v| v.data.to_vec());
                let p = sub(h, base, part[0], "");
                h.set(p, "", SZ, what);
                sub(h, p, "CLSID", &id);
            }
            continue;
        }
        if head[0] == "types" {
            for t in types {
                let k = sub(h, t, &id, "");
                let v = sub(h, k, get(1), get(4));
                sub(h, v, "FLAGS", get(3));
                let n = sub(h, v, get(2), "");
                for (file, name) in [(get(5), "win32"), (get(6), "win64")] {
                    let real = file.trim_end_matches(|c: char| c.is_ascii_digit()).trim_end_matches('\\');
                    if !file.is_empty() && (there(real) || there(&wow(real))) {
                        sub(h, n, name, &full(file));
                    }
                }
            }
            continue;
        }
        for i in (0..2).filter(|i| on[*i]) {
            if head[0] == "proxy" {
                face(h, interfaces[i], head[1], l);
                continue;
            }
            let k = sub(h, classes[i], &id, get(1));
            match head[0] {
                "library" => {
                    let file =
                        if i == 1 && head[1].starts_with("program") { full(&wow(head[1])) } else { full(head[1]) };
                    let s = sub(h, k, "InprocServer32", &file);
                    if head.get(2).is_some_and(|t| !t.is_empty()) {
                        put(h, s, "ThreadingModel", head[2])
                    }
                    for (name, key) in [(get(2), "ProgID"), (get(3), "VersionIndependentProgID")] {
                        if !name.is_empty() {
                            sub(h, k, key, name);
                        }
                    }
                }
                "net" => {
                    h.set(k, "", SZ, [&to_wide(get(1))[..], &[0, 0]].concat());
                    let s = sub(h, k, "InprocServer32", r"C:\Windows\System32\mscoree.dll");
                    for (name, v) in [
                        ("Assembly", head[1]),
                        ("Class", get(1)),
                        ("ThreadingModel", "Both"),
                        ("RuntimeVersion", head[2]),
                    ] {
                        if !v.is_empty() {
                            put(h, s, name, v)
                        }
                    }
                    if !get(2).is_empty() {
                        sub(h, k, "ProgId", get(2));
                    }
                }
                "clr" => {
                    let s = sub(h, k, "InprocServer32", r"C:\Windows\System32\mscoree.dll");
                    put(h, s, "ThreadingModel", head[2]);
                    for v in head[3].split(',').filter(|v| !v.is_empty()) {
                        let v = sub(h, s, v, "");
                        put(h, v, "ImplementedInThisVersion", "")
                    }
                    for (key, text) in [("Server", head[1]), ("ProgID", get(2)), ("VersionIndependentProgID", get(3))] {
                        if !text.is_empty() {
                            sub(h, k, key, text);
                        }
                    }
                }
                "server" => {
                    sub(h, k, "LocalServer32", &full(head[1]));
                }
                _ => put(h, k, "AppID", &format!("{{{}}}", head[1])),
            }
        }
    }
}

fn face(h: &mut Hive, interfaces: u32, carrier: &str, line: &str) {
    let mut part = line.split('|');
    let mut next = || part.next().unwrap_or("");
    let k = sub(h, interfaces, &format!("{{{}}}", next()), next());
    sub(h, k, "ProxyStubClsid32", &format!("{{{carrier}}}"));
    let (methods, types) = (next(), next());
    if !methods.is_empty() {
        sub(h, k, "NumMethods", methods);
    }
    if let Some((lib, version)) = types.split_once(' ') {
        let t = sub(h, k, "TypeLib", &format!("{{{lib}}}"));
        put(h, t, "Version", version)
    }
}

/// Adds the interface with this ID, `{...}`, or all of them. There are too many to have them in the
/// registry from the start.
pub fn faces(h: &mut Hive, id: Option<&str>) {
    let views =
        ["", r"\WOW6432Node"].map(|v| (h.make(&format!(r"{ROOT}{v}\CLSID")), h.make(&format!(r"{ROOT}{v}\Interface"))));
    let mut add = |carrier: &str, line: &str| {
        for (classes, interfaces) in views {
            let new = h.sub(interfaces, &format!("{{{}}}", &line[..36])).is_none();
            if new && h.sub(classes, &format!("{{{carrier}}}")).is_some() {
                face(h, interfaces, carrier, line)
            }
        }
    };
    if let Some(id) = id {
        let id = id.trim_matches(['{', '}']).to_ascii_uppercase();
        let Some(at) = (id.len() == 36).then(|| FACES.find(&format!("\n{id}"))).flatten() else { return };
        let carrier = &FACES[FACES[..at].rfind("\n[").unwrap() + 2..];
        return add(&carrier[..36], FACES[at + 1..].lines().next().unwrap());
    }
    let mut carrier = "";
    for l in FACES.lines().filter(|l| !l.starts_with('#')) {
        match l.strip_prefix('[') {
            Some(c) => carrier = &c[..36],
            None => add(carrier, l),
        }
    }
}

pub fn missing(id: &str) -> bool {
    let inner = id.strip_prefix('{').and_then(|i| i.strip_suffix('}'));
    let Some(id) = inner.filter(|i| i.len() == 36 && i.is_ascii()).map(str::to_ascii_uppercase) else { return false };
    let (known, absent) = LINES.split_once("[absent]").unwrap();
    absent.contains(&id[..8]) || known.split("[proxy").next().unwrap().contains(&format!("\n{id}"))
}

pub fn name(id: &str) -> Option<&'static str> {
    static NAMES: OnceLock<HashMap<&str, &str>> = OnceLock::new();
    let all = NAMES.get_or_init(|| {
        let mut all = HashMap::new();
        let known = LINES.split("[names]").next().unwrap();
        for l in FACES.lines().chain(known.lines()).filter(|l| !l.starts_with(['#', '['])) {
            let part: Vec<&str> = l.split('|').collect();
            if let Some(n) =
                [3, 2, 1].iter().filter_map(|i| part.get(*i)).find(|n| !n.is_empty() && n.matches('-').count() < 4)
            {
                all.insert(part[0], *n);
            }
        }
        all
    });
    all.get(id).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_of_files() {
        let mut h = Hive::empty();
        fill(&mut h, |_| true);
        let at = |p: &str| h.text(&format!(r"{ROOT}\{p}"), "");
        for l in TYPES.lines().filter(|l| l.starts_with("[.") && !l.contains('\\')) {
            let ext = l.trim_matches(['[', ']']);
            if let Some(class) = at(ext).filter(|c| !c.is_empty()) {
                assert!(h.find(&format!(r"{ROOT}\{class}")).is_some(), "{ext} {class}")
            }
        }
        assert_eq!(at(r"exefile\shell\open\command").unwrap(), "\"%1\" %*");
        assert_eq!(at(r"txtfile\shell\open\command").unwrap(), r"%SystemRoot%\system32\NOTEPAD.EXE %1");
    }

    /// Programs add their own handlers to the kinds of files that Windows has, so a table that is read from
    /// a computer in use also gets those.
    #[test]
    fn handlers_are_those_of_windows() {
        // Windows Photo Viewer and Windows Media Player are outside of the Windows folder. Windows itself
        // names the last two, for icons and for ms-windows-search, without having them
        const MORE: [&str; 6] = [
            "{FFE2A43C-56B9-4BF5-9A79-CC6D4285608A}",
            "{45597C98-80F6-4549-84FF-752CF55E2D29}",
            "{ED1D0FDF-4414-470A-A56D-CFB68623FC58}",
            "{031EE060-67BC-460D-8847-E4A7C5E45A27}",
            "{43372ADA-945B-4713-82DB-D217B338AE6F}",
            "{BA6F127A-44AB-4674-B8F3-7131FA4DC645}",
        ];
        let (mut at, mut seen, mut foreign) = (String::new(), 0, vec![]);
        for l in TYPES.lines() {
            if let Some(p) = l.strip_prefix('[') {
                at = p.trim_end_matches(']').to_ascii_lowercase();
                continue;
            }
            let Some((name, id)) = l.split_once('=').filter(|v| v.1.starts_with('{')) else { continue };
            let handler = match name.to_ascii_lowercase().as_str() {
                "@" => at.contains(r"\shellex\"),
                n => ["clsid", "delegateexecute", "handler"].contains(&n),
            };
            if handler {
                seen += 1;
                if !missing(id) && !MORE.contains(&&*id.to_ascii_uppercase()) {
                    foreign.push(format!("{at} {id}"))
                }
            }
        }
        assert!(seen > 500 && foreign.is_empty(), "{seen} handlers, of other products: {foreign:#?}");
    }

    #[test]
    fn classes() {
        const SHELL: &str = "{72C24DD5-D70A-438B-8A42-98424B88AFB8}";
        let mut h = Hive::empty();
        fill(&mut h, |f| f.starts_with(r"C:\Windows\") && f != r"C:\Windows\syswow64\wshom.ocx");
        let at = |h: &Hive, p: &str, name: &str| h.text(&format!(r"{ROOT}\{p}"), name);
        assert_eq!(at(&h, r"WScript.Shell\CLSID", "").unwrap(), SHELL);
        assert_eq!(at(&h, &format!(r"CLSID\{SHELL}\InprocServer32"), "").unwrap(), r"C:\Windows\System32\wshom.ocx");
        assert_eq!(at(&h, &format!(r"CLSID\{SHELL}\InprocServer32"), "ThreadingModel").unwrap(), "Apartment");
        assert!(at(&h, &format!(r"WOW6432Node\CLSID\{SHELL}"), "").is_none());
        assert!(missing(&SHELL.to_lowercase()));
        let list = r"CLSID\{6896B49D-7AFB-34DC-934E-5ADD38EEEE39}\InprocServer32";
        assert_eq!(at(&h, list, "Class").unwrap(), "System.Collections.ArrayList");
        assert!(
            at(&h, list, "").unwrap().ends_with("mscoree.dll")
                && at(&h, list, "Assembly").unwrap().starts_with("mscorlib, ")
        );
        let link = r"Interface\{000214F9-0000-0000-C000-000000000046}\ProxyStubClsid32";
        assert!(at(&h, link, "").is_none());
        faces(&mut h, Some("{000214f9-0000-0000-c000-000000000046}"));
        assert_eq!(at(&h, link, "").unwrap(), "{95E15D0A-66E6-93D9-C53C-76E6219D3341}");
        faces(&mut h, None);
        assert!(at(&h, r"Interface\{000214EE-0000-0000-C000-000000000046}\ProxyStubClsid32", "").is_some());
        assert!(!missing("{12345678-0000-0000-0000-000000000000}") && !missing("x") && !missing("{}"));
    }
}
