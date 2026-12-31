//! The event publishers and channels that ship with Windows.

use super::super::sddl;
use super::super::secure::Sd;
use std::collections::HashMap;
use std::sync::OnceLock;

const TEXT: &str = include_str!("table.txt");

pub struct Publisher {
    pub name: &'static str,
    pub guid: &'static str,
    pub resource: &'static str,
    pub message: &'static str,
    pub parameter: &'static str,
    pub channels: Vec<(String, u32)>,
}

impl Publisher {
    pub fn path(&self, file: &str) -> String {
        file.replacen('~', r"%SystemRoot%\System32\", 1).replacen('^', r"%SystemRoot%\", 1)
    }
}

pub struct Channel {
    pub name: String,
    pub owner: Option<usize>,
    /// 0 admin, 1 operational, 2 analytic, 3 debug.
    pub kind: u32,
    pub on: bool,
    pub isolation: u32,
    pub access: &'static str,
    pub more: &'static str,
}

impl Channel {
    pub fn setting(&self, letter: char) -> Option<u64> {
        self.more.split(' ').find_map(|m| m.strip_prefix(letter)?.parse().ok())
    }

    pub fn sd(&self) -> Sd {
        sddl::from_text(self.access).unwrap_or_default()
    }
}

pub struct Table {
    pub publishers: Vec<Publisher>,
    pub channels: Vec<Channel>,
    by_channel: HashMap<String, usize>,
    by_publisher: HashMap<String, usize>,
}

const USUAL: &str = "O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x3;;;BO)(A;;0x5;;;SO)(A;;0x1;;;IU)(A;;0x3;;;SU)(A;;0x1;;;S-1-5-3)(A;;0x2;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)";
const OPEN: &str = "O:BAG:SYD:(A;;0x2;;;S-1-15-2-1)(A;;0x2;;;S-1-15-3-1024-3153509613-960666767-3724611135-2725662640-12138253-543910227-1950414635-4190290187)(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x7;;;SO)(A;;0x3;;;IU)(A;;0x3;;;SU)(A;;0x3;;;S-1-5-3)(A;;0x3;;;S-1-5-33)(A;;0x1;;;S-1-5-32-573)";
const SECRET: &str = "O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)";
const OLD: [(&str, u32, u32, &str, &str); 9] = [
    ("Application", 0, 0, OPEN, "m20971520"),
    ("HardwareEvents", 0, 0, OPEN, "m20971520"),
    ("Internet Explorer", 0, 0, OPEN, "m1052672"),
    ("Key Management Service", 0, 0, OPEN, "m20971520"),
    ("Security", 0, 2, SECRET, "m20971520"),
    ("Setup", 1, 0, OPEN, "m1052672"),
    ("System", 0, 1, USUAL, "m20971520"),
    ("Windows PowerShell", 0, 0, OPEN, "m15728640"),
    ("ForwardedEvents", 1, 2, OPEN, "m20971520"),
];

fn read() -> Table {
    let mut access = vec![];
    let mut publishers: Vec<Publisher> = vec![];
    let old = OLD.iter().map(|x| Channel {
        name: x.0.into(),
        owner: None,
        kind: x.1,
        on: x.0 != "ForwardedEvents",
        isolation: x.2,
        access: x.3,
        more: x.4,
    });
    let mut channels: Vec<Channel> = old.collect();
    for l in TEXT.lines().filter(|l| !l.starts_with('#')) {
        let mut parts = l.split('|');
        let mut next = || parts.next().unwrap_or("");
        let name = next();
        if name == "sd" {
            next();
            access.push(next());
            continue;
        }
        if let Some(short) = name.strip_prefix(' ') {
            let owner = publishers.len() - 1;
            let p = &mut publishers[owner];
            let name = if short.starts_with('/') { format!("{}{short}", p.name) } else { short.to_string() };
            if let Ok(n) = next().parse() {
                p.channels.push((name.clone(), n))
            }
            if let &[kind, on, isolation] = next().as_bytes() {
                let digit = |b: u8| (b - b'0') as u32;
                let access = access[next().parse::<usize>().unwrap()];
                channels.push(Channel {
                    name,
                    owner: Some(owner),
                    kind: digit(kind),
                    on: on == b'1',
                    isolation: digit(isolation),
                    access,
                    more: next(),
                })
            }
            continue;
        }
        let (guid, resource, message, parameter) = (next(), next(), next(), next());
        let message = if message.is_empty() { resource } else { message };
        publishers.push(Publisher { name, guid, resource, message, parameter, channels: vec![] })
    }
    let by_channel = channels.iter().enumerate().map(|(i, c)| (c.name.to_lowercase(), i)).collect();
    let by_publisher = publishers.iter().enumerate().map(|(i, p)| (p.name.to_lowercase(), i)).collect();
    Table { publishers, channels, by_channel, by_publisher }
}

pub fn table() -> &'static Table {
    static ALL: OnceLock<Table> = OnceLock::new();
    ALL.get_or_init(read)
}

impl Table {
    pub fn channel(&self, name: &str) -> Option<&Channel> {
        self.by_channel.get(&name.to_lowercase()).map(|i| &self.channels[*i])
    }

    pub fn publisher(&self, name: &str) -> Option<&Publisher> {
        self.by_publisher.get(&name.to_lowercase()).map(|i| &self.publishers[*i])
    }

    pub fn by_guid(&self, guid: &str) -> Option<&Publisher> {
        let guid = guid.trim_matches(['{', '}']);
        self.publishers.iter().find(|p| p.guid.eq_ignore_ascii_case(guid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complete() {
        let t = table();
        assert!(t.publishers.len() > 900 && t.channels.len() > 1200);
        let p = t.publishers.iter().find(|p| p.name == "Microsoft-Windows-Kernel-General").unwrap();
        assert_eq!(
            (p.channels.clone(), p.guid),
            (vec![("System".to_string(), 8)], "a68ca8b7-004f-d7b6-a698-07e2de0f1f5d")
        );
        assert!(p.path(p.message).to_lowercase().ends_with(r"\system32\microsoft-windows-system-events.dll"));
        let lost: Vec<_> =
            t.publishers.iter().flat_map(|p| &p.channels).map(|c| &c.0).filter(|c| t.channel(c).is_none()).collect();
        assert!(lost.len() == 5 && lost.iter().all(|c| c.contains("Hyper-V") || c.contains("CommsApis")), "{lost:?}");
        assert!(t.channels.iter().all(|c| sddl::from_text(c.access).is_some()))
    }
}
