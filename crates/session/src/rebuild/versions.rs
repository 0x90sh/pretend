//! Versions of the functions that a program for Linux imports. A name without a version means the oldest function that
//! has it, and a program that was built later may use another one.

use super::word;
use pretend_os::elf::Elf;
use std::collections::HashMap;
use std::sync::Arc;

const MOST: u64 = 1 << 20;
const MOST_LIBRARIES: u64 = 1024;
const MOST_VERSIONS: u64 = 4096;

/// Tags of the dynamic table.
const HASHES: u64 = 4;
const STRINGS: u64 = 5;
const SYMBOLS: u64 = 6;
const NAME: u64 = 14;
const GNU_HASHES: u64 = 0x6fff_fef5;
const VERSIONS: u64 = 0x6fff_fff0;
const DEFINED: u64 = 0x6fff_fffc;
const DEFINED_COUNT: u64 = 0x6fff_fffd;
/// What can follow the symbols in a file: strings, relocations and tables of versions.
const BEHIND: [u64; 8] = [STRINGS, 7, 17, 23, GNU_HASHES, VERSIONS, DEFINED, 0x6fff_fffe];

/// Reads a number of some bytes at an address.
pub type Read<'a> = &'a dyn Fn(u64, usize) -> Option<u64>;

/// The number of symbols that the loader can use. No table says it, but the tables for searching a name end with the
/// last symbol. `table` has the address for a tag, and `w` is the size of an address.
pub fn symbol_count(read: Read, table: &dyn Fn(u64) -> Option<u64>, w: u64) -> u64 {
    if let Some(n) = table(HASHES).and_then(|at| read(at.checked_add(4)?, 4)) {
        return n.min(MOST);
    }
    if let Some(n) = table(GNU_HASHES).and_then(|at| hashed(read, at, w)) {
        return n;
    }
    let Some(first) = table(SYMBOLS) else { return 0 };
    let next = BEHIND.iter().filter_map(|t| table(*t)).filter(|a| *a > first).min();
    next.map_or(0, |n| (n - first) / symbol_size(w)).min(MOST)
}

pub fn symbol_size(w: u64) -> u64 {
    if w == 8 {
        24
    } else {
        16
    }
}

/// A table of a file without exports names no symbol at all, although there are some.
fn hashed(read: Read, at: u64, w: u64) -> Option<u64> {
    let word = |i: u64| read(at.checked_add(4 * i)?, 4);
    let (buckets, first, bloom) = (word(0)?, word(1)?, word(2)?);
    let heads = 4 + bloom * w / 4;
    let last = (0..buckets.min(MOST)).map_while(|i| word(heads + i)).max()?;
    if last < first.max(1) || last >= MOST {
        return None;
    }
    let chain = heads + buckets;
    // the last symbol of a chain has the lowest bit set
    (last..last + MOST).map_while(|i| Some((i, word(chain + i - first)?))).find(|x| x.1 & 1 == 1).map(|x| x.0 + 1)
}

/// The hash that the loader compares before the name of a version.
fn hash(name: &str) -> u32 {
    name.bytes().fold(0u32, |h, b| {
        let h = (h << 4).wrapping_add(b as u32);
        let top = h & 0xf000_0000;
        (h ^ top >> 24) & !top
    })
}

#[derive(Clone)]
pub struct Library {
    pub name: String,
    /// What the loader added to the addresses in the file.
    pub bias: u64,
    pub file: Arc<Vec<u8>>,
}

struct Function {
    at: u64,
    version: Option<String>,
    hidden: bool,
}

/// The functions of a library, and the name that programs use for the library.
#[derive(Default)]
pub struct Functions {
    pub library: Option<String>,
    by_name: HashMap<String, Vec<Function>>,
}

impl Functions {
    pub fn of(l: &Library) -> Option<Functions> {
        let e = Elf::parse(l.file.clone()).ok().filter(|e| !e.big)?;
        let (w, rows) = (e.bits as u64 / 8, e.dynamic());
        let table = |t: u64| rows.iter().find(|r| r.0 == t).map(|r| r.1);
        let place = |at: u64| usize::try_from(e.file_off(at)?).ok();
        let read = |at: u64, n: usize| word(&e.data, place(at)?, n);
        let strings = table(STRINGS)?;
        let text = |off: u64| {
            let b = e.data.get(place(strings.checked_add(off)?)?..)?;
            let n = b.iter().take(4096).position(|c| *c == 0)?;
            Some(String::from_utf8_lossy(&b[..n]).into_owned())
        };
        let mut names: HashMap<u64, String> = HashMap::new();
        let mut at = table(DEFINED).unwrap_or(0);
        for _ in 0..table(DEFINED_COUNT).unwrap_or(0).min(MOST_VERSIONS) {
            let Some((index, name, next)) = (|| {
                let name = read(at.checked_add(read(at.checked_add(12)?, 4)?)?, 4)?;
                Some((read(at.wrapping_add(4), 2)?, text(name)?, read(at.wrapping_add(16), 4)?))
            })() else {
                break;
            };
            names.insert(index & 0x7fff, name);
            if next == 0 {
                break;
            }
            at = at.wrapping_add(next)
        }
        let (first, size) = (table(SYMBOLS)?, symbol_size(w));
        let (value, home) = if w == 8 { (8, 6) } else { (4, 14) };
        let mut by_name: HashMap<String, Vec<Function>> = HashMap::new();
        for i in 1..symbol_count(&read, &table, w) {
            let field = |off: u64, n: usize| read(first.wrapping_add(i * size + off), n);
            let (Some(name), Some(to), Some(home)) = (field(0, 4), field(value, w as usize), field(home, 2)) else {
                break;
            };
            let Some(name) = text(name).filter(|n| home != 0 && !n.is_empty()) else { continue };
            let index = table(VERSIONS).and_then(|v| read(v.checked_add(2 * i)?, 2)).unwrap_or(1);
            // 1 is the library itself, which stands for no version
            let version = names.get(&(index & 0x7fff)).filter(|_| index & 0x7fff > 1).cloned();
            let at = to.wrapping_add(l.bias);
            by_name.entry(name).or_default().push(Function { at, version, hidden: index & 0x8000 != 0 })
        }
        Some(Functions { library: table(NAME).and_then(text).filter(|n| !n.is_empty()), by_name })
    }

    /// The version of the function at an address. One that the library chose when it was loaded has another address
    /// than its symbol, and then the version counts that new programs get.
    pub fn version(&self, name: &str, at: u64) -> Option<&str> {
        let all = self.by_name.get(name)?;
        let one = all.iter().find(|f| f.at == at).or_else(|| all.iter().find(|f| !f.hidden))?;
        one.version.as_deref()
    }
}

struct Need {
    file: (u64, String),
    /// Hash, flags, index and name of each version.
    versions: Vec<([u64; 4], String)>,
}

/// The versions that a file asks its libraries for.
pub struct Needs {
    list: Vec<Need>,
    next: u64,
}

impl Needs {
    /// `next` is an index that no symbol of the file uses.
    pub fn read(read: Read, text: &dyn Fn(u64) -> String, at: Option<u64>, count: u64, next: u64) -> Needs {
        let (mut n, mut left) = (Needs { list: vec![], next }, MOST_VERSIONS);
        let mut at = at.filter(|_| count > 0);
        while let Some(from) = at.filter(|_| (n.list.len() as u64) < count.min(MOST_LIBRARIES)) {
            let field = |at: u64, off: u64, n: usize| read(at.checked_add(off)?, n);
            let (Some(many), Some(file), Some(first), Some(next)) =
                (field(from, 2, 2), field(from, 4, 4), field(from, 8, 4), field(from, 12, 4))
            else {
                break;
            };
            let (mut versions, mut one) = (vec![], from.checked_add(first));
            while let Some(v) = one.filter(|_| left > 0 && (versions.len() as u64) < many) {
                left -= 1;
                let row = [(0, 4), (4, 2), (6, 2), (8, 4), (12, 4)].map(|(off, n)| field(v, off, n));
                let [Some(hash), Some(flags), Some(index), Some(name), Some(next)] = row else { break };
                versions.push(([hash, flags, index, name], text(name)));
                n.next = n.next.max((index & 0x7fff) + 1);
                one = v.checked_add(next).filter(|_| next != 0)
            }
            n.list.push(Need { file: (file, text(file)), versions });
            at = from.checked_add(next).filter(|_| next != 0)
        }
        n
    }

    /// The index for symbols with a version, which is added if the file did not ask for it yet.
    pub fn index(&mut self, names: &mut Vec<u8>, library: &str, version: &str) -> Option<u16> {
        let mut add = |t: &str| {
            let at = names.len() as u64;
            names.extend(t.bytes().chain([0]));
            at
        };
        let i = self.list.iter().position(|n| n.file.1 == library).unwrap_or_else(|| {
            self.list.push(Need { file: (add(library), library.into()), versions: vec![] });
            self.list.len() - 1
        });
        let need = &mut self.list[i];
        if let Some(v) = need.versions.iter().find(|v| v.1 == version) {
            return Some(v.0[2] as u16);
        }
        let index = u16::try_from(self.next).ok().filter(|i| *i < 0x7fff)?;
        self.next += 1;
        need.versions.push(([hash(version) as u64, 0, index as u64, add(version)], version.into()));
        Some(index)
    }

    pub fn count(&self) -> u64 {
        self.list.iter().filter(|n| !n.versions.is_empty()).count() as u64
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = vec![];
        let mut put = |v: u64, n: usize| out.extend(&v.to_le_bytes()[..n]);
        let list: Vec<&Need> = self.list.iter().filter(|n| !n.versions.is_empty()).collect();
        for (i, need) in list.iter().enumerate() {
            let many = need.versions.len();
            let next = if i + 1 < list.len() { 16 + 16 * many as u64 } else { 0 };
            [(1, 2), (many as u64, 2), (need.file.0, 4), (16, 4), (next, 4)].iter().for_each(|x| put(x.0, x.1));
            for (k, ([hash, flags, index, name], _)) in need.versions.iter().enumerate() {
                let next = if k + 1 < many { 16 } else { 0 };
                [(*hash, 4), (*flags, 2), (*index, 2), (*name, 4), (next, 4)].iter().for_each(|x| put(x.0, x.1))
            }
        }
        out
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::{put, Out};
    use super::*;

    /// A library with two versions of a function, at 10h and 20h.
    pub fn library(name: &str, bias: u64) -> Library {
        let mut head = Out { b: b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec(), wide: true, big: false };
        [(3, 2), (62, 2), (1, 4), (0, 8), (64, 8), (0, 8), (0, 4)].iter().for_each(|x| head.n(x.0, x.1));
        [64, 56, 2, 64, 0, 0].iter().for_each(|v| head.n(*v, 2));
        head.segment(1, 5, 0, 0, (0x1000, 0x1000));
        head.segment(2, 6, 0x400, 0x400, (0x100, 0x100));
        let mut b = head.b;
        b.resize(0x1000, 0);
        let mut words = |at: usize, v: &[(u64, usize)]| {
            let bytes: Vec<u8> = v.iter().flat_map(|x| x.0.to_le_bytes()[..x.1].to_vec()).collect();
            put(&mut b, at, &bytes)
        };
        let tags = [(5, 0x600), (6, 0x500), (14, 5), (VERSIONS, 0x560), (DEFINED, 0x700), (DEFINED_COUNT, 3)];
        words(0x400, &tags.iter().flat_map(|t| [(t.0, 8), (t.1, 8)]).collect::<Vec<_>>());
        for (i, (home, at)) in [(1, 0x10), (1, 0x20), (0, 0)].into_iter().enumerate() {
            words(0x518 + 24 * i, &[(1, 4), (0x12, 2), (home, 2), (at, 8), (0, 8)])
        }
        words(0x560, &[(0, 2), (0x8002, 2), (3, 2), (0, 2)]);
        for (i, name) in [5, 15, 21].into_iter().enumerate() {
            let next = if i < 2 { 28 } else { 0 };
            let head = [(1, 2), (0, 2), (i as u64 + 1, 2), (1, 2), (0, 4), (20, 4), (next, 4)];
            words(0x700 + 28 * i, &[&head[..], &[(name, 4), (0, 4)]].concat())
        }
        put(&mut b, 0x600, b"\0sin\0libm.so.6\0OLD_1\0NEW_2\0");
        Library { name: name.into(), bias, file: Arc::new(b) }
    }

    #[test]
    fn functions_have_the_version_of_their_address() {
        let f = Functions::of(&library("libm-2.so", 0x10_0000)).unwrap();
        assert_eq!(f.library.as_deref(), Some("libm.so.6"));
        assert_eq!(f.version("sin", 0x10_0010), Some("OLD_1"));
        assert_eq!(f.version("sin", 0x10_0020), Some("NEW_2"));
        assert_eq!(f.version("sin", 0x10_0333), Some("NEW_2"), "new programs get this one");
        assert_eq!(f.version("cos", 0x10_0010), None);
    }

    #[test]
    fn the_number_of_symbols_comes_from_the_table_of_hashes() {
        // two lists of symbols, which begin with 1 and 3
        let words = [2u32, 1, 1, 0, 0, 0, 1, 3, 0x10, 0x11, 0x20, 0x20, 0x21];
        let b = words.map(|w| w.to_le_bytes()).concat();
        let count = |n: usize, tags: &[(u64, u64)]| {
            let read = |at: u64, len: usize| word(&b[..n], at as usize, len);
            symbol_count(&read, &|t: u64| tags.iter().find(|x| x.0 == t).map(|x| x.1), 8)
        };
        let tags = [(GNU_HASHES, 0), (SYMBOLS, 0x100), (STRINGS, 0x40), (VERSIONS, 0x130)];
        assert_eq!(count(b.len(), &tags), 6);
        assert_eq!(count(b.len() - 4, &tags), 2, "the list has no end, so the next table counts");
        assert_eq!(count(b.len(), &tags[1..3]), 0);
        assert_eq!(count(b.len(), &[(HASHES, 0)]), 1);
    }

    #[test]
    fn versions_are_added_to_those_of_the_file() {
        let mut names = b"\0".to_vec();
        let mut n = Needs::read(&|_, _| None, &|_| String::new(), None, 0, 2);
        assert_eq!((n.count(), n.bytes().len()), (0, 0));
        assert_eq!(n.index(&mut names, "a.so", "V1"), Some(2));
        assert_eq!(n.index(&mut names, "a.so", "V2"), Some(3));
        assert_eq!(n.index(&mut names, "b.so", "V1"), Some(4));
        assert_eq!(n.index(&mut names, "a.so", "V1"), Some(2));
        let b = n.bytes();
        assert_eq!((n.count(), b.len()), (2, 2 * 16 + 3 * 16));
        let text = |at: u64| {
            let s = names[at as usize..].split(|c| *c == 0).next().unwrap();
            String::from_utf8_lossy(s).into_owned()
        };
        let mut again = Needs::read(&|at, n| word(&b, at as usize, n), &text, Some(0), 2, 2);
        assert_eq!(again.bytes(), b);
        let mut more = names.clone();
        assert_eq!(again.index(&mut more, "b.so", "V1"), Some(4));
        assert_eq!(again.index(&mut more, "b.so", "V2"), Some(5));
        assert_eq!(hash("GLIBC_2.2.5"), 0x0969_1a75);
    }
}
