//! Application manifests: the side-by-side assemblies, window classes and settings that an image
//! asks for.

use super::objects::{guid, Objects};
use super::*;

const ASM: &str = "urn:schemas-microsoft-com:asm.v";
const COMPATIBILITY: &str = "urn:schemas-microsoft-com:compatibility.v1";
const OTHERS: &str =
    "description noInherit noInheritable compatibility configuration deployment entryPoint feature keyInfo licensing \
    localization memberships migration registryKeys signature";
pub const LONGEST: usize = 1 << 20;

#[derive(Default, Debug)]
pub struct Tag {
    pub space: String,
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub kids: Vec<Tag>,
    pub text: String,
    pub declares: bool,
}

impl Tag {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|a| a.0 == name).map(|a| a.1.as_str())
    }

    pub fn kid(&self, name: &str) -> Option<&Tag> {
        self.kids.iter().find(|k| k.name == name)
    }

    pub fn say(&self, name: &str) -> Option<&str> {
        self.kid(name).map(|k| k.text.trim())
    }

    pub fn part(&mut self, name: &str) -> &mut Tag {
        let i = self.kids.iter().position(|k| k.name == name).unwrap_or_else(|| {
            self.kids.push(Tag { space: self.space.clone(), name: name.into(), ..Default::default() });
            self.kids.len() - 1
        });
        &mut self.kids[i]
    }

    pub fn set(&mut self, name: &str, text: &str) {
        self.part(name).text = text.into()
    }

    pub fn only(&self, names: &[&str], more: &[&str]) -> Option<()> {
        self.attrs.iter().all(|a| names.contains(&a.0.as_str()) || more.contains(&a.0.as_str())).then_some(())
    }

    fn is(&self, space: &str, name: &str) -> bool {
        self.space == space && self.name == name
    }

    fn holds(&self, names: &[&str]) -> Option<()> {
        self.kids.iter().all(|k| k.space != ASM || names.contains(&k.name.as_str())).then_some(())
    }

    fn all<'a>(&'a self, space: &'a str, name: &'a str) -> impl Iterator<Item = &'a Tag> {
        self.kids.iter().filter(move |k| k.is(space, name))
    }
}

fn decode(d: &[u8]) -> Option<String> {
    match d {
        _ if d.len() > LONGEST => None,
        [0xff, 0xfe, r @ ..] => Some(from_wide(r)),
        [b'<', 0, ..] => Some(from_wide(d)),
        [0xef, 0xbb, 0xbf, r @ ..] => String::from_utf8(r.to_vec()).ok(),
        _ => Some(String::from_utf8(d.to_vec()).unwrap_or_else(|_| d.iter().map(|c| *c as char).collect())),
    }
}

fn plain(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out += &rest[..i];
        let (name, after) = rest[i + 1..].split_once(';')?;
        out.push(match name {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let n = name.strip_prefix('#')?;
                char::from_u32(n.strip_prefix('x').map_or_else(|| n.parse(), |x| u32::from_str_radix(x, 16)).ok()?)?
            }
        });
        rest = after
    }
    Some(out + rest)
}

type Open = (Tag, String, Vec<(String, String)>);

pub fn xml(text: &str) -> Option<Tag> {
    let mut rest = text;
    let mut open: Vec<Open> = vec![];
    let mut root = None;
    while let Some(i) = rest.find('<') {
        match open.last_mut() {
            Some(o) => o.0.text += &plain(&rest[..i])?,
            None if rest[..i].trim().is_empty() => {}
            None => return None,
        }
        rest = &rest[i..];
        if let Some(r) = rest.strip_prefix("<!--") {
            rest = r.split_once("-->")?.1;
            continue;
        }
        if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let (t, r) = r.split_once("]]>")?;
            open.last_mut()?.0.text += t;
            rest = r;
            continue;
        }
        if rest.starts_with("<?") {
            rest = rest.split_once("?>")?.1;
            continue;
        }
        if rest.starts_with("<!") {
            return None;
        }
        let mut quote = None;
        let end = rest.find(|c| {
            match quote {
                None if c == '"' || c == '\'' => quote = Some(c),
                Some(q) if q == c => quote = None,
                _ => {}
            }
            quote.is_none() && c == '>'
        })?;
        let inner = &rest[1..end];
        rest = &rest[end + 1..];
        let done = if let Some(name) = inner.strip_prefix('/') {
            let (t, full, _) = open.pop()?;
            if full != name.trim_end() {
                return None;
            }
            t
        } else {
            let (inner, alone) = inner.strip_suffix('/').map_or((inner, false), |i| (i, true));
            let o = begin(inner, &open)?;
            if !alone {
                open.push(o);
                continue;
            }
            o.0
        };
        match open.last_mut() {
            Some(o) => o.0.kids.push(done),
            None if root.is_none() => root = Some(done),
            None => return None,
        }
    }
    root.filter(|_| open.is_empty())
}

fn begin(inner: &str, open: &[Open]) -> Option<Open> {
    let cut = inner.find(char::is_whitespace).unwrap_or(inner.len());
    let (full, mut left) = (inner[..cut].to_string(), inner[cut..].trim());
    if full.is_empty() || open.len() >= 64 {
        return None;
    }
    let (mut attrs, mut spaces) = (vec![], vec![]);
    while !left.is_empty() {
        let (name, r) = left.split_once('=')?;
        let r = r.trim_start();
        let q = r.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let (v, r) = r[1..].split_once(q)?;
        let (name, v) = (name.trim(), plain(v)?);
        match name.split_once(':') {
            _ if name == "xmlns" => spaces.push((String::new(), v)),
            Some(("xmlns", p)) => spaces.push((p.to_string(), v)),
            Some((_, n)) => attrs.push((n.to_string(), v)),
            None => attrs.push((name.to_string(), v)),
        }
        left = r.trim_start()
    }
    let (prefix, name) = full.split_once(':').unwrap_or(("", &full));
    let known = spaces.iter().chain(open.iter().rev().flat_map(|o| &o.2)).find(|s| s.0 == prefix);
    let space = known.map_or(prefix, |s| &s.1);
    let space = space.strip_suffix(['1', '2', '3']).filter(|s| *s == ASM).unwrap_or(space).to_string();
    let t = Tag { space, name: name.to_string(), attrs, declares: !spaces.is_empty(), ..Default::default() };
    Some((t, full, spaces))
}

#[derive(Default, Clone, Debug, PartialEq)]
pub struct Identity {
    pub name: String,
    pub version: [u16; 4],
    pub parts: [Option<String>; 4],
}

const PARTS: [&str; 4] = ["language", "processorArchitecture", "publicKeyToken", "type"];
pub const LANGUAGE: usize = 0;
pub const PROCESSOR: usize = 1;
pub const TOKEN: usize = 2;
pub const TYPE: usize = 3;

/// Parses four numbers. A missing number is 0, but the dots are required: `6.0..`.
pub fn version(s: &str) -> Option<[u16; 4]> {
    let part = |p: &str| if p.bytes().all(|c| c.is_ascii_digit()) { format!("0{p}").parse().ok() } else { None };
    let v: Vec<u16> = s.split('.').map(part).collect::<Option<_>>()?;
    v.try_into().ok()
}

pub fn dotted(v: [u16; 4]) -> String {
    v.map(|p| p.to_string()).join(".")
}

impl Identity {
    fn read(t: &Tag) -> Option<Identity> {
        if t.attrs.iter().any(|a| a.0 != "name" && a.0 != "version" && !PARTS.contains(&a.0.as_str())) {
            return None;
        }
        let parts = PARTS.map(|p| t.get(p).map(String::from));
        Some(Identity { name: t.get("name")?.to_string(), version: version(t.get("version")?)?, parts })
    }

    pub fn text(&self) -> String {
        let safe = |s: &str| {
            s.chars().fold(String::new(), |out, c| match c {
                '"' | '&' | '\'' | '*' | '<' | '>' | ',' | '=' => out + &format!("&#x{:x};", c as u32),
                _ => out + c.encode_utf8(&mut [0; 4]),
            })
        };
        let parts = PARTS.iter().zip(&self.parts).filter_map(|(n, p)| Some(format!(",{n}=\"{}\"", safe(p.as_ref()?))));
        format!("{}{},version=\"{}\"", safe(&self.name), parts.collect::<String>(), dotted(self.version))
    }

    pub fn part(&self, i: usize) -> &str {
        self.parts[i].as_deref().unwrap_or("")
    }
}

#[derive(Clone, Debug)]
pub struct Class {
    pub name: String,
    pub library: String,
    pub versioned: bool,
}

pub type Setting = [String; 3];

#[derive(Default, Debug)]
pub struct Manifest {
    pub id: Option<Identity>,
    pub files: Vec<String>,
    pub from: Vec<(String, String)>,
    pub classes: Vec<Class>,
    pub needs: Vec<(Identity, bool)>,
    pub systems: Vec<([u8; 16], u32, u64)>,
    pub settings: Vec<Setting>,
    /// 1 `asInvoker`, 2 `highestAvailable`, 3 `requireAdministrator`.
    pub level: u32,
    pub ui: bool,
    pub objects: Objects,
}

impl Manifest {
    pub fn read(d: &[u8]) -> Option<Manifest> {
        let root = xml(&decode(d)?)?;
        if !root.is(ASM, "assembly") || root.get("manifestVersion") != Some("1.0") {
            return None;
        }
        let mut m = Manifest::default();
        for t in &root.kids {
            match (t.space.as_str(), t.name.as_str()) {
                (ASM, "assemblyIdentity") if t.declares => return None,
                (ASM, "assemblyIdentity") => m.id = Some(Identity::read(t)?),
                (ASM, "description") if !t.kids.is_empty() => return None,
                (ASM, "file") => m.file(t)?,
                (ASM, "dependency") => {
                    t.holds(&["dependentAssembly", "dependentOS"])?;
                    let optional = t.get("optional") == Some("yes");
                    for id in t.all(ASM, "dependentAssembly").flat_map(|d| d.all(ASM, "assemblyIdentity")) {
                        m.needs.push((Identity::read(id)?, optional))
                    }
                }
                (ASM, "trustInfo") => {
                    t.holds(&["security"])?;
                    m.trust(t)?
                }
                (COMPATIBILITY, "compatibility") => m.compatibility(t)?,
                (ASM, "application") => {
                    t.holds(&["windowsSettings"])?;
                    for s in t.all(ASM, "windowsSettings").flat_map(|s| &s.kids) {
                        if s.space == ASM {
                            return None;
                        }
                        m.settings.push([&s.space, &s.name, s.text.trim()].map(String::from))
                    }
                }
                (ASM, "comInterfaceExternalProxyStub" | "clrClass" | "clrSurrogate") => m.objects.add(t, "")?,
                (ASM, n) if !OTHERS.split_whitespace().any(|o| o == n) => return None,
                _ => {}
            }
        }
        if m.id.is_none() && m.classes.iter().any(|c| c.versioned) {
            return None;
        }
        Some(m)
    }

    fn file(&mut self, t: &Tag) -> Option<()> {
        let name = t.get("name")?;
        if self.files.iter().any(|f| f.eq_ignore_ascii_case(name)) {
            return None;
        }
        for k in &t.kids {
            match (k.space.as_str(), k.name.as_str()) {
                (ASM, "windowClass") => self.classes.push(Class {
                    name: k.text.trim().to_string(),
                    library: name.to_string(),
                    versioned: k.get("versioned") != Some("no"),
                }),
                (ASM, "comClass" | "typelib" | "comInterfaceProxyStub") => self.objects.add(k, name)?,
                (ASM, "hash" | "signatureInfo" | "systemProtection") => {}
                (ASM, _) => return None,
                _ => {}
            }
        }
        self.files.push(name.to_string());
        self.from.extend(t.get("loadFrom").map(|f| (name.to_string(), f.to_string())));
        Some(())
    }

    fn trust(&mut self, t: &Tag) -> Option<()> {
        for k in &t.kids {
            if k.name == "requestedExecutionLevel" {
                let level = k.get("level")?;
                self.level = 1 + ["asInvoker", "highestAvailable", "requireAdministrator"]
                    .iter()
                    .position(|l| l.eq_ignore_ascii_case(level))? as u32;
                self.ui = match k.get("uiAccess") {
                    Some(v) if v.eq_ignore_ascii_case("true") => true,
                    Some(v) if !v.eq_ignore_ascii_case("false") => return None,
                    _ => false,
                }
            }
            self.trust(k)?
        }
        Some(())
    }

    fn compatibility(&mut self, t: &Tag) -> Option<()> {
        for k in t.all(COMPATIBILITY, "application").flat_map(|a| &a.kids) {
            match k.name.as_str() {
                "supportedOS" => self.systems.push((guid(k.get("Id")?)?, 1, 0)),
                "maxversiontested" => {
                    let parts = k.get("Id")?.split('.').chain(["0"; 4]).take(4);
                    let v = parts.map(|p| p.parse::<u16>().ok()).collect::<Option<Vec<_>>>()?;
                    self.systems.push(([0; 16], 3, v.iter().fold(0, |n, p| n << 16 | *p as u64)))
                }
                _ => {}
            }
        }
        Some(())
    }

    pub fn setting(&self, name: &str) -> Option<&str> {
        self.settings.iter().find(|s| s[1] == name).map(|s| s[2].as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(inner: &str) -> Option<Manifest> {
        Manifest::read(
            format!(
                r#"<?xml version="1.0"?><!-- c --><assembly xmlns="{ASM}1" manifestVersion="1.0">{inner}</assembly>"#
            )
            .as_bytes(),
        )
    }

    #[test]
    fn what_windows_takes() {
        assert!(read("").is_some());
        assert!(read("<x:foo xmlns:x='urn:other'><bar/></x:foo>").is_some());
        assert!(read("<noInherit/>").is_some());
        assert!(read("<assemblyIdentity name='x' version='1.0.0.0'/>").is_some());
        assert_eq!(read("<trustInfo><security><requestedExecutionLevel level='highestAvailable' uiAccess='false'/></security></trustInfo>").unwrap().level, 2);
        for more in [
            "localization",
            "feature",
            "registryKeys",
            "migration",
            "v:localization xmlns:v='urn:schemas-microsoft-com:asm.v3'",
        ] {
            assert!(read(&format!("<{more}/>")).is_some(), "{more}")
        }
        assert!(read("<localization><resources culture='en-US'><stringTable/></resources></localization>").is_some());
        assert_eq!(
            ["1..2.3", "...", "01.2.3.65535", "1.0.0."].map(version),
            [Some([1, 0, 2, 3]), Some([0; 4]), Some([1, 2, 3, 65535]), Some([1, 0, 0, 0])]
        );
    }

    #[test]
    fn what_windows_refuses() {
        for bad in [
            "<foo>",
            "<foo/>",
            "<file nme='x'/>",
            "<assemblyIdentity name='x' version='1.0'/>",
            "<assemblyIdentity version='1.0.0.0'/>",
            "<assemblyIdentity name='x' version='1.0.0.0' foo='1'/>",
            "<description>a<foo/></description>",
            "<file name='a.dll'/><file name='A.dll'/>",
            "<file name='a.dll'><foo/></file>",
            "<trustInfo><security><requestedExecutionLevel level='bogus'/></security></trustInfo>",
            "<trustInfo><requestedExecutionLevel level='asInvoker'/></trustInfo>",
            "<dependency><file/></dependency>",
            "<application><security/></application>",
            "<assemblyIdentity name='x' version='1.0.0.65536'/>",
            "<assemblyIdentity name='x' version='+1.0.0.0'/>",
        ] {
            assert!(read(bad).is_none(), "{bad}")
        }
        for bad in [
            "",
            "hello",
            "<foo/>",
            "<assembly manifestVersion='1.0'/>",
            "<a b='<'>&bad;</a>",
            "<",
            "<>",
            "</>",
            "<a =''/>",
        ] {
            assert!(Manifest::read(bad.as_bytes()).is_none(), "{bad}")
        }
    }

    #[test]
    fn details() {
        let m = read(&format!(
            "<compatibility xmlns='{COMPATIBILITY}'><application><supportedOS Id='{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}'/>\
             <maxversiontested Id='10.0.18362'/></application></compatibility>\
             <v:application xmlns:v='{ASM}3'><v:windowsSettings><a xmlns='urn:s'> UTF&#45;8 </a></v:windowsSettings></v:application>"
        ));
        let m = m.unwrap();
        assert_eq!(m.systems[0].0[..4], [0x12, 0x7a, 0x0f, 0x8e]);
        assert_eq!(m.systems[1].2, 0x000a_0000_47ba_0000);
        assert_eq!((m.setting("a"), m.settings[0][0].as_str()), (Some("UTF-8"), "urn:s"));
        let id = Identity {
            name: "x".into(),
            version: [1, 2, 3, 4],
            parts: [None, Some("*".into()), None, Some("win32".into())],
        };
        assert_eq!(id.text(), r#"x,processorArchitecture="&#x2a;",type="win32",version="1.2.3.4""#);
    }
}
