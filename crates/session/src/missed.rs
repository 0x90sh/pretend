//! Keys, values and files a program looked for and did not find, without those that every program
//! asks for.

use crate::session::Session;
use pretend_os::event::{Event, What};
use std::collections::HashSet;

fn arg<'a>(args: &'a str, name: &str) -> Option<&'a str> {
    let at = args.match_indices(name).find(|(i, _)| *i == 0 || args[..*i].ends_with(", "))?.0;
    Some(&args[at + name.len()..])
}

fn quoted(s: &str) -> Option<(String, &str)> {
    let s = s.strip_prefix('"')?;
    let mut end = None;
    let mut skip = false;
    for (i, c) in s.char_indices() {
        match c {
            _ if skip => skip = false,
            '\\' => skip = true,
            '"' => {
                end = Some(i);
                break;
            }
            _ => {}
        }
    }
    let end = end?;
    Some((s[..end].replace("\\\\", "\\"), &s[end + 1..]))
}

fn behind<'a>(s: &'a str, kind: &str) -> Option<&'a str> {
    let s = s.split_once(kind)?.1;
    Some(s.split(", ").next().unwrap_or(s))
}

pub fn thing(e: &Event) -> Option<String> {
    let What::Call { name, args, text, .. } = &e.what else { return None };
    let unix = text.contains("ENOENT");
    if !unix && !(text.contains("NAME_NOT_FOUND") || text.contains("PATH_NOT_FOUND")) {
        return None;
    }
    if unix {
        let (path, _) = ["path=", "name=", "file="].iter().find_map(|n| quoted(arg(args, n)?))?;
        let system = ["/etc/ld.so", "/usr/lib/locale", "/usr/share/locale", "/proc/", "/sys/", "/dev/"];
        return (!path.is_empty() && !system.iter().any(|s| path.starts_with(s))).then_some(path);
    }
    if name.contains("Key") {
        let path = match name.contains("Value") {
            true => format!("{} -> {}", behind(arg(args, "key=")?, " Key ")?, quoted(arg(args, "name=")?)?.0),
            false => {
                let (path, rest) = quoted(arg(args, "attributes=")?)?;
                match behind(rest, " Key ").filter(|_| rest.starts_with(" in ")) {
                    Some(up) => format!("{up}\\{path}"),
                    None => path,
                }
            }
        };
        let mut parts = path.split('\\').skip_while(|p| !p.eq_ignore_ascii_case("software")).skip(1).peekable();
        parts.next_if(|p| p.eq_ignore_ascii_case("wow6432node"));
        let whose = parts.next()?.split(" -> ").next()?;
        let system = ["microsoft", "classes", "policies", "wine"];
        return (!system.contains(&whose.to_ascii_lowercase().as_str())).then(|| short(&path));
    }
    if name.contains("File") {
        let (path, rest) = quoted(arg(args, "attributes=")?)?;
        let path = path.trim_start_matches(r"\??\").to_string();
        let path = match behind(rest, " File ").filter(|_| rest.starts_with(" in ")) {
            Some(up) => format!("{up}\\{path}"),
            None => path,
        };
        let low = path.to_ascii_lowercase();
        let system = low.contains(r":\windows\")
            || low.starts_with('\\')
            || [".manifest", ".config", ".local", ".mui"].iter().any(|e| low.ends_with(e));
        return (!system && low.contains(":\\")).then_some(path);
    }
    None
}

fn short(path: &str) -> String {
    let low = path.to_ascii_lowercase();
    if let Some(r) = low.strip_prefix(r"\registry\machine\") {
        return format!(r"HKLM\{}", &path[path.len() - r.len()..]);
    }
    match low.strip_prefix(r"\registry\user\").and_then(|r| r.split_once('\\')) {
        Some((_, r)) => format!(r"HKCU\{}", &path[path.len() - r.len()..]),
        None => path.to_string(),
    }
}

fn file_name(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_ascii_lowercase()
}

/// Files that a library search found in the end. That they are missing in the first folders says nothing.
pub struct Loaded(HashSet<String>);

impl Loaded {
    pub fn of<'a>(log: impl Iterator<Item = &'a Event>) -> Loaded {
        let name = |e: &Event| if let What::Module { name, .. } = &e.what { Some(file_name(name)) } else { None };
        Loaded(log.filter_map(name).collect())
    }

    pub fn missed(&self, e: &Event) -> Option<String> {
        thing(e).filter(|t| !self.0.contains(&file_name(t)))
    }
}

impl Session {
    pub fn missed(&self) -> Vec<String> {
        let log = &self.m.sys.log;
        let loaded = Loaded::of(log.iter());
        let mut v: Vec<String> = vec![];
        for t in log.iter().filter_map(|e| loaded.missed(e)) {
            v.retain(|o| !o.eq_ignore_ascii_case(&t));
            v.push(t)
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_os::event::Sure;

    fn missed(name: &'static str, args: &str, text: &str) -> Option<String> {
        let what = What::Call {
            name: name.into(),
            raw: [0; 6],
            args: args.into(),
            ret: 0,
            text: text.into(),
            sure: Sure::Exact,
        };
        thing(&Event { at: 0, time: 0, pid: 0, thread: 0, pc: 0, what })
    }

    #[test]
    fn only_things_of_the_program() {
        let gone = "OBJECT_NAME_NOT_FOUND";
        let key = |a: &str| missed("NtOpenKeyEx", a, gone);
        assert_eq!(key(r#"handle=0x9, access=0x20019, attributes="Software\\Some\\Tool" in 0xec Key \REGISTRY\Machine, options=0x0"#).unwrap(), r"HKLM\Software\Some\Tool");
        assert_eq!(
            key(r#"attributes="Software\\WOW6432Node\\Some" in 0xec Key \REGISTRY\User\S-1-5-21-1, options=0x0"#)
                .unwrap(),
            r"HKCU\Software\WOW6432Node\Some"
        );
        assert_eq!(key(r#"attributes="Software\\Microsoft\\Rpc" in 0xec Key \REGISTRY\Machine"#), None);
        assert_eq!(key(r#"attributes="Control Panel\\Desktop" in 0xbc Key \REGISTRY\User\S-1-5-21-1"#), None);
        let value = r#"key=0x30c Key \REGISTRY\User\S-1-5-21-1\Software\Some, name="Port", class=2"#;
        assert_eq!(missed("NtQueryValueKey", value, gone).unwrap(), r"HKCU\Software\Some -> Port");
        assert_eq!(
            missed("NtQueryAttributesFile", r#"attributes="\\??\\C:\\Tool\\key.lic", info=0x1"#, gone).unwrap(),
            r"C:\Tool\key.lic"
        );
        assert_eq!(missed("NtOpenFile", r#"handle=0x1, attributes="\\??\\C:\\Windows\\x.dll""#, gone), None);
        assert_eq!(
            missed("openat", r#"dir=AT_FDCWD, path="/etc/tool.conf", flags=O_RDONLY"#, "-2 ENOENT").unwrap(),
            "/etc/tool.conf"
        );
        assert_eq!(missed("openat", r#"dir=AT_FDCWD, path="/etc/tool.conf""#, "3"), None);
    }
}
