//! The `IniFileMapping` table, which redirects sections of win.ini and similar files to the
//! registry. csrss shares it with every process as linked lists of files, sections and value names.

use super::reg::Hive;
use super::*;

const MAP: &str = r"\Registry\Machine\SOFTWARE\Microsoft\Windows NT\CurrentVersion\IniFileMapping";
const WITH_SECTION: u32 = 0x2000_0000;

struct Lists {
    b: Vec<u8>,
    at: u64,
    keys: BTreeMap<String, usize>,
}

impl Lists {
    fn entry(&mut self, name: &str, more: &[u64]) -> usize {
        self.b.resize(self.b.len().next_multiple_of(8), 0);
        let (here, text) = (self.b.len(), wide0(name));
        let n = if name.is_empty() { 0 } else { text.len() as u32 };
        let place = if n == 0 { 0 } else { self.at + here as u64 + 24 + more.len() as u64 * 8 };
        let b = Bytes::new().u64(0).u32(n.saturating_sub(2) | n << 16).u32(0).u64(place);
        let b = more.iter().fold(b, |b, v| b.u64(*v));
        self.b.extend(b.0);
        self.b.extend(text);
        here
    }

    fn list(&mut self, all: &[usize]) -> u64 {
        for p in all.windows(2) {
            let next = self.at + p[1] as u64;
            self.b[p[0]..p[0] + 8].copy_from_slice(&next.to_le_bytes());
        }
        all.first().map_or(0, |a| self.at + *a as u64)
    }

    fn leads(&mut self, name: &str, to: &str, mut flags: u32) -> usize {
        let mut path = to;
        for (sign, bit) in [("!", 1), ("#", 2), ("@", 4), ("USR:", 1 << 31), ("SYS:", 1 << 30)] {
            if let Some(p) = path.strip_prefix(sign) {
                (path, flags) = (p, flags | bit)
            }
        }
        let key = match self.keys.get(path) {
            Some(k) => *k,
            None => self.entry(path, &[]),
        };
        self.keys.insert(path.into(), key);
        let key = self.list(&[key]);
        self.entry(name, &[flags as u64, key])
    }
}

pub fn table(h: &Hive, at: u64) -> Vec<u8> {
    let mut l = Lists { b: vec![0; 0x20], at, keys: BTreeMap::new() };
    let Some(top) = h.find(MAP) else { return l.b };
    let values = |k: u32| -> Vec<(String, String)> {
        let all = h.keys.get(k).map_or(&[][..], |k| &k.values);
        all.iter().map(|v| (v.name.to_string(), from_wide(&v.data).trim_end_matches('\0').to_string())).collect()
    };
    let below = |k: u32| -> Vec<(String, u32)> {
        let all = h.keys.get(k).into_iter().flat_map(|k| k.subs.values());
        all.filter_map(|s| Some((h.keys.get(*s)?.name.to_string(), *s))).collect()
    };
    let mut files = vec![];
    let mut win = 0;
    for (file, k) in below(top) {
        let (mut sections, mut rest) = (vec![], 0);
        for (name, to) in values(k) {
            let key = l.leads("", &to, if name.is_empty() { WITH_SECTION } else { 0 });
            let key = l.list(&[key]);
            let s = l.entry(&name, &[0, key]);
            if name.is_empty() {
                rest = l.list(&[s])
            } else {
                sections.push(s)
            }
        }
        for (section, k) in below(k) {
            let (mut names, mut rest) = (vec![], 0);
            for (name, to) in values(k) {
                let n = l.leads(&name, &to, 0);
                if name.is_empty() {
                    rest = l.list(&[n])
                } else {
                    names.push(n)
                }
            }
            let names = l.list(&names);
            sections.push(l.entry(&section, &[names, rest]))
        }
        let sections = l.list(&sections);
        let f = l.entry(&file, &[sections, rest]);
        if file.eq_ignore_ascii_case("win.ini") {
            win = at + f as u64
        }
        files.push(f)
    }
    let files = l.list(&files);
    l.b[..8].copy_from_slice(&files.to_le_bytes());
    l.b[16..24].copy_from_slice(&win.to_le_bytes());
    l.b
}
