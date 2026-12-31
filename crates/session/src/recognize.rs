//! Gives names to functions that have none by calling them: a function that does in every test call
//! what `strcmp` or SHA-256 would do is one. Constants only select candidates.

use crate::bodies::{self, Code};
use crate::brake::Brake;
use crate::known::Function;
use crate::lab::{End, Lab, World, AREAS};
use crate::reference::{Back, Known, Shape};
use crate::services::Layout;
use crate::sums::{self, Cipher, Digest, Sum};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sure {
    /// Right for several inputs.
    Behaves,
    /// A changed version of the known one. What is different was found out, and the changed version
    /// is right for several inputs.
    Like,
    /// Only a hint, such as the constants of an algorithm. It is no name, folds nothing and decides
    /// nothing.
    Hint,
}

#[derive(Clone)]
pub struct Found {
    pub at: u64,
    pub end: u64,
    /// The name with a number if several functions have it.
    pub name: String,
    pub bare: String,
    pub what: String,
    pub calls: u32,
    pub sure: Sure,
    pub library: bool,
    pub function: Option<Arc<Function>>,
    pub head: Vec<u8>,
}

impl Found {
    pub fn is_name(&self) -> bool {
        self.sure != Sure::Hint
    }
}

/// Instructions for a call with short arguments, and for one that computes a digest.
const SHORT: u64 = 6_000;
const LONG: u64 = 400_000;
/// Different sets of four rotations that are tried for a changed block function.
const MOST_TURNS: usize = 16;
/// Code in the virtual machine of a protector takes this many times as long.
const SLOWER: u64 = 100;
const MOST_HIDDEN: u64 = 8_000_000;
/// Instructions for all calls of one function.
const MOST: u64 = 6_000_000;

struct Answer {
    name: String,
    what: String,
    calls: u32,
    sure: Sure,
    library: bool,
    args: Option<(&'static str, &'static str)>,
}

fn library(name: &str) -> Answer {
    Answer { name: name.into(), what: String::new(), calls: 0, sure: Sure::Behaves, library: true, args: None }
}

/// Parameters by letter: D data, L its size, O output, M room of the output, K key, k size of the
/// key, N nonce, C counter, S state, 0 and 1 numbers.
fn role(c: char, digest: usize) -> Option<(&'static str, &'static str)> {
    Some(match c {
        'D' => ("data", "&u8"),
        'X' => ("data", "*u8"),
        'T' => ("text", "&str8"),
        'L' => ("size", "usize"),
        'O' => (
            "result",
            match digest {
                16 => "*[16]u8",
                20 => "*[20]u8",
                28 => "*[28]u8",
                32 => "*[32]u8",
                48 => "*[48]u8",
                64 => "*[64]u8",
                1 => "*str8",
                _ => "*u8",
            },
        ),
        'M' => ("room", "usize"),
        'K' => (
            "key",
            match digest {
                16 => "&[16]u8",
                24 => "&[24]u8",
                32 => "&[32]u8",
                _ => "&u8",
            },
        ),
        'k' => ("keysize", "usize"),
        'N' => ("nonce", "&[12]u8"),
        'C' => ("counter", "u32"),
        'S' => ("state", "handle"),
        's' => ("string", "handle"),
        'c' => ("letter", "i8"),
        '0' | '1' => ("start", "u32"),
        _ => return None,
    })
}

fn function(name: &str, spec: &str, size: usize, back: &'static str) -> Arc<Function> {
    let args = spec.chars().filter_map(|c| role(c, size)).collect();
    Arc::new(Function { name: name.into(), library: "c", back, args, more: false })
}

pub struct Finder<'a> {
    pub lab: Lab,
    pub code: &'a Code,
    pub found: BTreeMap<u64, Found>,
    hints: BTreeMap<u64, Found>,
    worlds: HashMap<Shape, Vec<World>>,
    ciphers: Option<(World, Vec<Cipher>)>,
    windows: bool,
    word: u8,
    /// Functions that take a state and set, change or finish it, for each digest.
    parts: BTreeMap<u64, (Digest, &'static str, usize)>,
    /// Functions that make round keys of AES, with arguments, bits of the key and name.
    keys: Vec<(u64, Vec<u64>, usize, String)>,
    hidden: bool,
    /// What was spent before the current function.
    before: u64,
    /// Changes the random content of the test calls, for a second look with other values.
    other: u64,
}

fn mixed(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            (x >> 56) as u8
        })
        .collect()
}

/// Two texts and how several formats pack them.
const ONE: &[u8] = b"to be or not to be, that is the question: to be or not to be, that is it";
const TWO: &[u8] = b"a rose is a rose is a rose, and a rose by any other name is still a rose is a rose";
type Packed = (&'static str, &'static [u8]);
const PACKED: [(u16, &str, &str, Packed, Packed); 5] = [
    (
        bodies::TABLE,
        "lz4_decompress",
        "a block of LZ4",
        ("d1746f206265206f72206e6f74200d00f2082c207468617420697320746865207175657374696f6e3a1d000f2a0001506973206974", ONE),
        ("ac6120726f7365206973200a00542c20616e641600f101627920616e79206f74686572206e616d2800587374696c6c38005020726f7365", TWO),
    ),
    (
        bodies::DEFLATE,
        "inflate",
        "raw deflate",
        ("2bc957484a55c82f52c8cb2f5128017174144a32124b14328b8174aa4261696a7149667e9e15441287cacc1200", ONE),
        ("4b5428ca2f4e55c82c56484463e92824e6a5c044932a81bc4a85fc928cd42285bcc45cb0bae292cc9c1c0c7d00", TWO),
    ),
    (
        bodies::DEFLATE,
        "zlib_decompress",
        "a zlib stream",
        ("78da2bc957484a55c82f52c8cb2f5128017174144a32124b14328b8174aa4261696a7149667e9e15441287cacc12008144188f", ONE),
        ("78da4b5428ca2f4e55c82c56484463e92824e6a5c044932a81bc4a85fc928cd42285bcc45cb0bae292cc9c1c0c7d0080191c1a", TWO),
    ),
    (
        bodies::APLIB,
        "aplib_decompress",
        "aPLib",
        ("74006f206265206f72200a6e6f74200d982c0e6861c618697311c03471756573740a696f6e3a1d482a7630697400", ONE),
        ("610020726f736520697357200a8c2c106e5664161b62791d00086f74686572206e2a616d28057374696c6c7d388000", TWO),
    ),
    (
        bodies::LZNT1,
        "lznt1_decompress",
        "LZNT1, the format of RtlDecompressBuffer",
        ("2fb000746f206265206f7220206e6f742002c02c2080746861742069730038006520717565737469186f6e3a037014a46974", ONE),
        ("2fb0006120726f736520690473200d902c20616e640905a86279003479206f7480686572206e616d029c207374696c6c0e6e", TWO),
    ),
];

const TEXT: &[u8] =
    b"Some text to work on, long enough for two blocks of a digest: 0123456789 abcdefghijklmnopqrstuvwxyz ABCDEFGH.";

impl<'a> Finder<'a> {
    pub fn new(lab: Lab, code: &'a Code, windows: bool, word: u8) -> Finder<'a> {
        Finder {
            lab,
            code,
            found: BTreeMap::new(),
            hints: BTreeMap::new(),
            worlds: HashMap::new(),
            ciphers: None,
            windows,
            word,
            parts: BTreeMap::new(),
            keys: vec![],
            hidden: false,
            before: 0,
            other: 0,
        }
    }

    /// Tests one function. Nothing is said about functions that match nothing.
    pub fn test(&mut self, f: u64) {
        self.hidden = self.code.signs(f, 0) & bodies::HIDDEN != 0;
        self.before = self.lab.spent;
        self.passes(f);
        let loops = self.code.loops(f, 3);
        let a = self.guard(f).or_else(|| self.library(f, loops)).or_else(|| {
            if loops {
                self.special(f)
            } else {
                self.state(f)
            }
        });
        if let Some(a) = a {
            self.keep(f, a)
        }
    }

    fn keep(&mut self, f: u64, a: Answer) {
        let function = match (a.library, a.args) {
            (true, None) if a.name == "operator_new" => Some(function(&a.name, "L", 0, "handle")),
            (true, None) => crate::known::function(&format!("libc!{}", a.name)),
            (_, Some((spec, back))) => {
                let size = Digest::ALL.iter().find(|d| d.name().0 == a.name).map_or(0, |d| d.of(b"").len());
                let size = if a.name.contains("cha") || a.name.contains("salsa") { 32 } else { size };
                let text = a.name.contains("encode") as usize;
                Some(function(&a.name, spec, size.max(text), back))
            }
            _ => None,
        };
        // arguments are only shown for the usual calling conventions
        let function = function.filter(|_| self.code.bodies.get(&f).is_none_or(|b| b.first.is_empty()));
        let one = Found {
            at: f,
            end: self.code.end_of(f),
            name: a.name.clone(),
            bare: a.name,
            what: a.what,
            calls: a.calls,
            sure: a.sure,
            library: a.library,
            function,
            head: self.code.bytes(f, 16).to_vec(),
        };
        // a hint must not keep later tests from finding the real name
        match one.is_name() {
            true => self.found.insert(f, one),
            false => self.hints.insert(f, one),
        };
    }

    pub fn add(&mut self, t: &crate::services::Told) {
        let args = Some((t.args, "void")).filter(|a| !a.0.is_empty());
        let a = Answer { what: t.what.into(), calls: t.calls, args, ..library(&t.name) };
        self.keep(t.at, a)
    }

    /// Chooses the calling convention of a function.
    fn passes(&mut self, f: u64) {
        self.lab.first = self.code.bodies.get(&f).map_or(&[], |b| b.first)
    }

    /// A call that finds what the one before it left in memory.
    fn next(&mut self, f: u64, args: &[u64]) -> bool {
        self.passes(f);
        self.lab.call(f, args, LONG) == End::Back
    }

    fn call(&mut self, f: u64, w: &World, limit: u64) -> bool {
        let (limit, most) = match self.hidden {
            true => ((limit * SLOWER).min(MOST_HIDDEN), 10 * MOST),
            false => (limit, MOST),
        };
        if self.lab.spent - self.before > most {
            return false;
        }
        self.lab.fresh(w);
        self.lab.call(f, &w.args, limit) == End::Back
    }

    fn blank(&self) -> World {
        self.lab.world([&[]; AREAS], vec![])
    }

    /// Checks that compilers for Windows insert into functions.
    fn guard(&mut self, f: u64) -> Option<Answer> {
        let b = self.code.bodies.get(&f).filter(|b| self.windows && b.long <= 40)?;
        let told = |name: &str, what: &str| Some(Answer { what: what.into(), calls: 2, ..library(name) });
        if b.limit && b.loops && self.word == 8 {
            // the size of the frame is in RAX and stays there
            self.lab.first = &[0];
            let good = [0x3000, 0x1_2340].into_iter().all(|n| {
                let w = self.lab.world([&[]; AREAS], vec![n]);
                self.call(f, &w, SHORT) && self.lab.ret == n && !self.lab.strayed()
            });
            self.passes(f);
            return good.then(|| told("__chkstk", "touches the stack for a large frame"))?;
        }
        let place = b.data.first().copied().filter(|_| b.long <= 16)?;
        let cookie = crate::expr::num(&self.lab.peek(place, self.word as usize));
        if cookie < 0x1_0000 {
            return None;
        }
        let passes = |s: &mut Self, v: u64| {
            let w = s.lab.world([&[]; AREAS], vec![v]);
            s.call(f, &w, SHORT) && !s.lab.strayed()
        };
        let good =
            passes(self, cookie) && !passes(self, cookie ^ 1) && !passes(self, 0) && !passes(self, cookie ^ 0x4000);
        good.then(|| told("__security_check_cookie", "checks the stack cookie"))?
    }

    fn library(&mut self, f: u64, loops: bool) -> Option<Answer> {
        let wide = if self.windows { 2 } else { 4 };
        for shape in Shape::ALL {
            let fits = match shape {
                Shape::Class => true,
                Shape::Checked(_) if !self.windows => false,
                Shape::Digits => loops && self.windows,
                s => loops && matches!(s.unit(), 1) || loops && s.unit() == wide,
            };
            if !fits {
                continue;
            }
            if !self.worlds.contains_key(&shape) {
                self.worlds.insert(shape, shape.worlds(&self.blank()));
            }
            let first = self.worlds[&shape][0].clone();
            if !self.call(f, &first, SHORT) || self.lab.strayed() {
                continue;
            }
            let (now, ret, unit) = (self.lab.now(&first), self.lab.ret, shape.unit());
            let same = |k: &Known, w: &World, now: &World, ret: u64, word: u8| {
                k.result(w, unit).map(|(after, r)| (after.same(now) && k.returns(r, ret, word), r == ret))
            };
            let mut left: Vec<(&'static Known, u32, bool)> = shape
                .functions()
                .filter_map(|k| same(k, &first, &now, ret, self.word).filter(|s| s.0).map(|s| (k, 1, s.1)))
                .collect();
            if left.is_empty() {
                continue;
            }
            let more = self.worlds[&shape].len();
            for i in 1..more {
                let w = self.worlds[&shape][i].clone();
                let back = self.call(f, &w, 60_000);
                let strays = self.lab.strayed() && !matches!(shape, Shape::Number(_));
                let (now, ret) = (self.lab.now(&w), self.lab.ret);
                left.retain_mut(|(k, n, exact)| match same(k, &w, &now, ret, self.word) {
                    None => true,
                    Some((good, returned)) => {
                        *n += 1;
                        *exact &= returned;
                        good && back && !strays
                    }
                });
                if left.is_empty() {
                    break;
                }
            }
            let rank = |x: &(&Known, u32, bool)| (x.0.back == Back::Any, x.0.back == Back::Truth, !x.2);
            left.sort_by_key(rank);
            let only = left.into_iter().find(|x| self.ignores(f, x.0, &first, unit));
            if let Some((k, n, exact)) = only {
                let mut a = library(&self.usual(k.name));
                a.calls = n;
                if k.back == Back::Any && !exact {
                    a.what = "its result is not used like that of the original".into()
                }
                if k.name == "memcpy" && self.overlaps(f) {
                    a.what = "also right for overlapping memory, like memmove".into()
                }
                return Some(a);
            }
        }
        None
    }

    /// Whether the arguments that this function does not have make no difference. `strnlen` called with
    /// a large second one is no `strlen`.
    fn ignores(&mut self, f: u64, k: &Known, first: &World, unit: usize) -> bool {
        let takes = k.takes();
        takes >= 4
            || [0, 1, 3].into_iter().all(|other| {
                let mut w = first.clone();
                w.args.iter_mut().skip(takes).for_each(|a| *a = other);
                let Some((after, want)) = k.result(&w, unit) else { return false };
                self.call(f, &w, SHORT) && self.lab.now(&w).same(&after) && k.returns(want, self.lab.ret, self.word)
            })
    }

    /// The name on this system.
    fn usual(&self, name: &str) -> String {
        let long = self.word == 8 && !self.windows;
        match (name, self.windows) {
            ("stricmp" | "strnicmp" | "memicmp" | "wcsicmp" | "wcsnicmp" | "wtoi" | "itoa", true) => format!("_{name}"),
            ("stricmp", _) => "strcasecmp".into(),
            ("strnicmp", _) => "strncasecmp".into(),
            ("wcsicmp", _) => "wcscasecmp".into(),
            ("wcsnicmp", _) => "wcsncasecmp".into(),
            ("strtoll", false) if long => "strtol".into(),
            ("atoll", false) if long => "atol".into(),
            ("strtoull", false) if long => "strtoul".into(),
            ("wcstoll", false) if long => "wcstol".into(),
            ("wcstoull", false) if long => "wcstoul".into(),
            (n, _) => n.into(),
        }
    }

    fn overlaps(&mut self, f: u64) -> bool {
        let at = self.lab.at[0];
        [(5u64, 0u64, 90usize), (0, 7, 90), (16, 0, 500)].into_iter().all(|(to, from, n)| {
            let data = mixed(600, 3);
            let w = self.lab.world([&data, &[], &[], &[]], vec![at + to, at + from, n as u64, 0]);
            let mut want = w.clone();
            want.write(at + to, &data[from as usize..][..n]);
            self.call(f, &w, 60_000) && self.lab.now(&w).same(&want)
        })
    }

    /// A function without a loop can still set up the state of a digest.
    fn state(&mut self, f: u64) -> Option<Answer> {
        const ANY: u16 = bodies::SHA2 | bodies::SHA2_WIDE | bodies::MD5 | bodies::SHA1 | bodies::CHACHA;
        (self.code.signs(f, 1) & ANY != 0).then(|| self.again(|s| s.begins(f))).flatten()
    }

    fn special(&mut self, f: u64) -> Option<Answer> {
        if !self.lab.is_little() {
            return self.checksum(f);
        }
        let signs = if self.hidden { u16::MAX } else { self.code.signs(f, 2) };
        let limit = if signs & !bodies::TABLE != 0 { LONG } else { 20_000 };
        if let Some(a) = self.checksum(f) {
            return Some(a);
        }
        if let Some(a) = if self.hidden { None } else { self.hashes_object(f) } {
            return Some(a);
        }
        let tests: [fn(&mut Self, u64, u16, u64) -> Option<Answer>; 6] = [
            |s, f, _, _| s.makes_table(f),
            |s, f, signs, _| s.begins(f).filter(|_| signs & !bodies::TABLE != 0),
            |s, f, _, limit| s.encoded(f, limit),
            Self::block,
            Self::stream,
            Self::unpacks,
        ];
        tests.into_iter().find_map(|t| self.again(|s| t(s, f, signs, limit)))
    }

    /// Only what is found again with other content counts. Hints stay hints.
    fn again(&mut self, test: impl Fn(&mut Self) -> Option<Answer>) -> Option<Answer> {
        let first = test(self)?;
        if first.sure == Sure::Hint {
            return Some(first);
        }
        self.other = 1000;
        self.ciphers = None;
        let second = test(self);
        self.other = 0;
        self.ciphers = None;
        let same = second.is_some_and(|x| x.name == first.name);
        same.then(|| Answer { calls: first.calls.max(2), ..first })
    }

    fn unpacks(&mut self, f: u64, signs: u16, limit: u64) -> Option<Answer> {
        if self.code.bodies.get(&f).is_none_or(|b| b.long < 20 && b.signs & bodies::HIDDEN == 0) {
            return None;
        }
        let limit = limit.max(30_000);
        let [_, _, out, room] = self.lab.at;
        for (sign, name, what, data, more) in PACKED {
            if signs & sign == 0 {
                continue;
            }
            let (data, text) = if self.other == 0 { data } else { more };
            let data = crate::rules::unhex(data)?;
            for spec in ["DLOM", "DOLM", "ODLM", "OPDL", "DO", "OD", "OMDL"] {
                let mut args = self.args(&spec.replace('P', "N"), data.len(), 0);
                args.iter_mut().zip(spec.chars()).filter(|x| x.1 == 'M').for_each(|x| *x.0 = 1024);
                let w = self.lab.world([&data, &[], &[], &1024u64.to_le_bytes()], args);
                debug_assert!(room != out);
                if self.call(f, &w, limit) && self.lab.now(&w).data[2].starts_with(text) {
                    let args = Some((spec, "usize"));
                    return Some(Answer {
                        name: name.into(),
                        what: format!("unpacks {what}"),
                        calls: 1,
                        sure: Sure::Behaves,
                        library: false,
                        args,
                    });
                }
            }
        }
        None
    }

    fn checksum(&mut self, f: u64) -> Option<Answer> {
        let [data, _, out, _] = self.lab.at;
        let two: &[bool] = if self.word == 4 { &[true, false] } else { &[false] };
        let ways = [("DL0", [0usize, 1]), ("0DL", [1, 2])];
        for ((spec, takes), two) in ways.into_iter().flat_map(|w| two.iter().map(move |t| (w, *t))) {
            let call = |s: &mut Self, m: &[u8], start: u64, n: usize| -> Option<u64> {
                let mut args = vec![start, start, start, out];
                (args[takes[0]], args[takes[1]]) = (data, n as u64);
                let w = s.lab.world([m, &[], &[], &[]], args);
                let good = s.call(f, &w, 20_000);
                good.then(|| if two { s.lab.pair() } else { s.lab.ret })
            };
            let slow = self.hidden;
            let Some(sum) = Sum::solve(&mut |m| call(self, m, 0, m.len()), slow) else {
                let same = |s: &mut Self, m: &[u8], h: fn(&[u8]) -> u32, start: u64| {
                    call(s, m, start, m.len()).map(|v| v as u32) == Some(h(m))
                };
                for (name, what, h) in sums::MIXERS {
                    let start = (name == "adler32") as u64;
                    let all = [&TEXT[..9], &TEXT[..3], &TEXT[..32], TEXT];
                    if all.into_iter().take(if slow { 2 } else { 4 }).all(|m| same(self, m, h, start)) {
                        let args = Some((spec, "u32"));
                        return Some(Answer {
                            name: name.into(),
                            what: what.into(),
                            calls: 4,
                            sure: Sure::Behaves,
                            library: false,
                            args,
                        });
                    }
                }
                continue;
            };
            // the second register only counts if it is part of the result
            if two && sum.bits != 64 {
                continue;
            }
            let (name, mut what, usual) = sum.told();
            let seeded = call(self, b"abc", 1, 3)? != call(self, b"abc", 0, 3)?;
            if seeded {
                what = match what.rsplit_once(", start") {
                    Some((w, _)) => format!("{w}, goes on from a value it is given"),
                    None => format!("{what}, goes on from a value it is given"),
                }
            }
            let long = call(self, b"abcdef", 0, 3)? == call(self, b"abcxyz", 0, 3)?;
            let spec = match (long, seeded, spec) {
                (false, ..) => "T",
                (_, false, "DL0") => "DL",
                _ => spec,
            };
            let back = if sum.bits == 64 { "u64" } else { "u32" };
            return Some(Answer {
                name,
                what,
                calls: 18,
                sure: if usual { Sure::Behaves } else { Sure::Like },
                library: false,
                args: Some((spec, back)),
            });
        }
        None
    }

    /// Functions without arguments that prepare a table.
    fn makes_table(&mut self, f: u64) -> Option<Answer> {
        let blank = self.blank();
        if !self.call(f, &blank, 60_000) || !self.lab.strayed() {
            return None;
        }
        sums::tables().into_iter().find_map(|(name, what, table)| {
            let at = self.lab.left_behind(&table)?;
            // the program may have made it before, then it only counts if the call makes it again
            self.lab.fresh(&blank);
            let made = self.lab.poke(at, &vec![0; table.len()]) && self.next(f, &[]);
            let args = Some(("", "void"));
            (made && self.lab.peek(at, table.len()) == table).then(|| Answer {
                name: name.into(),
                what: what.into(),
                calls: 2,
                sure: Sure::Behaves,
                library: false,
                args,
            })
        })
    }

    /// A text hash that takes a `std::string`.
    fn hashes_object(&mut self, f: u64) -> Option<Answer> {
        let [at, place, ..] = self.lab.at;
        let word = self.word as usize;
        let layout = if self.windows { Layout::Microsoft } else { Layout::Gnu };
        let sum = Sum::solve(
            &mut |m| {
                let object = match m.len() < 16 {
                    true => layout.short(word, at, m.len() as u64, m, 1),
                    false => layout.long(word, place, m.len() as u64, m.len() as u64 + 8),
                };
                let w = self.lab.world([&object, m, &[], &[]], vec![at, 0, 0, 0]);
                self.call(f, &w, 20_000).then_some(self.lab.ret)
            },
            false,
        )?;
        let (name, what, usual) = sum.told();
        Some(Answer {
            name,
            what: format!("{what}, of a std::string"),
            calls: 18,
            sure: if usual { Sure::Behaves } else { Sure::Like },
            library: false,
            args: Some(("s", if sum.bits == 64 { "u64" } else { "u32" })),
        })
    }

    fn args(&self, spec: &str, n: usize, key: usize) -> Vec<u64> {
        let [d, k, o, s] = self.lab.at;
        spec.chars()
            .map(|c| match c {
                'D' | 'X' | 'T' => d,
                'L' => n as u64,
                'O' => o,
                'M' => 4096,
                'K' | 'S' => k,
                'k' => key as u64,
                'N' => s,
                '1' => 1,
                _ => 0,
            })
            .collect()
    }

    /// Digests, HMAC and encodings: from data and its size to an output.
    fn encoded(&mut self, f: u64, limit: u64) -> Option<Answer> {
        let key = mixed(20, 9);
        let hashes = self.code.signs(f, 3) & (bodies::SHA2 | bodies::SHA2_WIDE | bodies::MD5 | bodies::SHA1) != 0;
        let mut specs = vec!["DLOM", "ODL"];
        if hashes || self.hidden {
            specs.extend(["DOL", "LDO", "TO", "OT", "KkDLO", "DLKkO", "KDkLO", "DLKkO"])
        }
        for spec in specs {
            let made = |s: &Self, n: usize| {
                let mut d = TEXT.to_vec();
                d.resize(d.len() + 40, 0);
                let d = if spec.contains('T') { d } else { TEXT.repeat(2) };
                s.lab.world([&d, &key, &[], &[]], s.args(spec, n, key.len()))
            };
            let mut before: Option<Answer> = None;
            for n in if self.hidden { [50, 41, 13] } else { [50, 109, 57] } {
                let w = made(self, n);
                if !self.call(f, &w, limit) {
                    break;
                }
                let mut out = self.lab.now(&w).data[2].clone();
                let end = out.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
                out.truncate(end);
                if end < 8 {
                    break;
                }
                let n = if spec.contains('T') { TEXT.len() } else { n };
                let Some(a) = encoding(&w.data[0][..n], &key, &out, spec) else {
                    before = None;
                    break;
                };
                if before.as_ref().is_some_and(|b| b.name != a.name) {
                    before = None;
                    break;
                }
                before = Some(a);
                if spec.contains('T') {
                    break;
                }
            }
            if before.is_none() && matches!(spec, "DLOM" | "ODL" | "TO") {
                let mut text = sums::base64(TEXT, crate::look::B64, true);
                let n = text.len();
                text.push(0);
                let w = self.lab.world([&text, &key, &[], &[]], self.args(spec, n, 0));
                if self.call(f, &w, limit) && self.lab.now(&w).data[2].starts_with(TEXT) {
                    let spec = spec.trim_end_matches('M');
                    let (name, what) = ("base64_decode".into(), "Base64 to bytes".into());
                    return Some(Answer {
                        name,
                        what,
                        calls: 1,
                        sure: Sure::Behaves,
                        library: false,
                        args: Some((spec, "usize")),
                    });
                }
            }
            if let Some(a) = before {
                let mut spec = spec;
                if let Some(less) = spec.strip_suffix('M') {
                    // the room of the output is only an argument if none of it makes a difference
                    let mut w = made(self, 50);
                    w.args[3] = 0;
                    let same = self.call(f, &w, limit) && self.lab.now(&w).data[2].iter().any(|b| *b != 0);
                    spec = if same { less } else { spec }
                }
                let back = if a.name.contains("code") { "usize" } else { "void" };
                return Some(Answer { calls: 3, args: Some((spec, back)), ..a });
            }
        }
        None
    }

    fn begins(&mut self, f: u64) -> Option<Answer> {
        let [s, k, ..] = self.lab.at;
        let (old, key) = (mixed(512, 1 + self.other), mixed(64, 2 + self.other));
        for args in [vec![s, 0, 0], vec![s, k, k + 32, 0], vec![s, k, 32, 0]] {
            let w = self.lab.world([&old, &key, &[], &[]], args);
            if !self.call(f, &w, 20_000) {
                continue;
            }
            let now = self.lab.now(&w).data[0].clone();
            let has = |b: &[u8]| now.windows(b.len()).position(|x| x == b);
            let mut all = Digest::ALL;
            all.sort_by_key(|d| std::cmp::Reverse(d.state()));
            if let Some(d) = all.into_iter().find(|d| has(&d.first()).is_some()) {
                self.parts.insert(f, (d, "init", 0));
                let (name, what) = d.name();
                return Some(Answer {
                    name: format!("{name}_init"),
                    what: format!("sets the start values of {what}"),
                    calls: 1,
                    sure: Sure::Behaves,
                    library: false,
                    args: Some(("S", "void")),
                });
            }
            let start = [&b"expand 32-byte k"[..], &key[..16]].concat();
            if has(&start).is_some() {
                return Some(Answer {
                    name: "chacha_init".into(),
                    what: "sets up the state of ChaCha from a 32-byte key".into(),
                    calls: 1,
                    sure: Sure::Behaves,
                    library: false,
                    args: Some(("SK", "void")),
                });
            }
        }
        None
    }

    /// Functions that change a state by a block. State and block are random, so their places are
    /// found by what changed.
    fn block(&mut self, f: u64, signs: u16, limit: u64) -> Option<Answer> {
        let known: Vec<Digest> = Digest::ALL
            .into_iter()
            .filter(|d| {
                signs
                    & match d {
                        Digest::Md5 => bodies::MD5,
                        Digest::Sha1 => bodies::SHA1,
                        Digest::Sha256 => bodies::SHA2,
                        Digest::Sha512 => bodies::SHA2_WIDE,
                        _ => 0,
                    }
                    != 0
            })
            .collect();
        let cipher = signs & bodies::CHACHA != 0 || self.code.bodies.get(&f).is_some_and(|b| b.turns.len() >= 4);
        if known.is_empty() && !cipher {
            return None;
        }
        let [a, b, c, _] = self.lab.at;
        let old = [mixed(384, 5 + self.other), mixed(384, 6 + self.other), vec![]];
        let mut like = None;
        for args in [vec![a, b, 1, c], vec![a, b, 64, c], vec![a, b, 128, c]] {
            let w = self.lab.world([&old[0], &old[1], &old[2], &[]], args);
            if !self.call(f, &w, limit) {
                continue;
            }
            let now = self.lab.now(&w);
            for i in 0..2 {
                let changed = |k: usize| now.data[i].get(k) != old[i].get(k);
                let (Some(first), Some(last)) = ((0..384).find(|k| changed(*k)), (0..384).rfind(|k| changed(*k)))
                else {
                    continue;
                };
                let from = first & !3;
                for d in &known {
                    let n = d.state();
                    let Some(state) = old[i].get(from..from + n) else { continue };
                    let places = (0..2).flat_map(|j| (0..=384 - d.block()).step_by(4).map(move |k| (j, k)));
                    for (j, k) in places {
                        let mut s = state.to_vec();
                        d.compress(&mut s, &old[j][k..k + d.block()]);
                        if now.data[i][from..from + n] == s {
                            self.parts.insert(f, (*d, "block", from));
                            let (name, what) = d.name();
                            let spec = if j == i {
                                "S"
                            } else if i == 0 {
                                "SD"
                            } else {
                                "DS"
                            };
                            return Some(Answer {
                                name: format!("{name}_block"),
                                what: format!("adds one block of {} bytes to the state of {what}", d.block()),
                                calls: 1,
                                sure: Sure::Behaves,
                                library: false,
                                args: Some((spec, "void")),
                            });
                        }
                    }
                    let whole = last + 1 - from <= n && last + 1 - from > n - 4;
                    if whole
                        && like.is_none()
                        && self.code.signs(f, 0) & signs != 0
                        && self.only_block(f, &w, i, (from, n), limit)
                    {
                        let (name, what) = d.name();
                        like = Some(Answer {
                            name: format!("like {name}?"),
                            what: format!(
                                "like a block of {what}, with its constants, but the result is a different one"
                            ),
                            calls: 1,
                            sure: Sure::Hint,
                            library: false,
                            args: None,
                        })
                    }
                }
                if !cipher || last + 1 - from < 60 {
                    continue;
                }
                if let Some(a) = self.keystream(f, &old, &now.data[i], i, from) {
                    return Some(a);
                }
            }
        }
        like
    }

    /// Whether the new state depends on nothing but the old one and a block outside of it. A function
    /// that finishes a digest also uses the counter and the buffer beside the state.
    fn only_block(&mut self, f: u64, w: &World, i: usize, (from, n): (usize, usize), limit: u64) -> bool {
        let state = self.lab.now(w).data[i][from..from + n].to_vec();
        let mut run = |change: &dyn Fn(usize, usize) -> bool| {
            let mut w = w.clone();
            for (j, d) in w.data.iter_mut().enumerate().take(2) {
                d.iter_mut().enumerate().filter(|b| change(j, b.0)).for_each(|b| *b.1 ^= 0x5a)
            }
            self.call(f, &w, limit).then(|| self.lab.now(&w).data[i][from..from + n].to_vec())
        };
        let beside = run(&|j, k| j == i && !(from..from + n).contains(&k));
        let block = run(&|j, _| j != i);
        beside.is_some_and(|s| s == state) && block.is_some_and(|s| s != state)
    }

    fn keystream(&self, f: u64, old: &[Vec<u8>], now: &[u8], i: usize, from: usize) -> Option<Answer> {
        let own = orders(self.code.bodies.get(&f).map_or(&[][..], |b| &b.turns));
        let want = now.get(from..from + 64)?;
        for j in 0..2 {
            for k in (0..=384 - 64).step_by(4) {
                let s = sums::state(&old[j][k..])?;
                let spec = if i == j {
                    "S"
                } else if i == 0 {
                    "OS"
                } else {
                    "SO"
                };
                let args = Some((spec, "void"));
                for add in [true, false] {
                    for (n, t) in own.iter().enumerate() {
                        for r in [20, 12, 8, 24, 16, 10, 6, 4] {
                            if sums::plain(&sums::chacha(&s, r, *t, add)) != want {
                                continue;
                            }
                            let mut what = format!("one block of ChaCha{r}");
                            if !add {
                                what += " without adding the start state"
                            }
                            let sure = if n == 0 && matches!(r, 20 | 12 | 8) { Sure::Behaves } else { Sure::Like };
                            if n > 0 {
                                what = format!(
                                    "like {what}, but it rotates by {}, {}, {}, {} instead of 16, 12, 8, 7",
                                    t[0], t[1], t[2], t[3]
                                )
                            } else if sure == Sure::Like {
                                what = format!("like ChaCha20, but with {r} rounds")
                            }
                            let name = if sure == Sure::Like {
                                "like_chacha_block".into()
                            } else {
                                format!("chacha{r}_block")
                            };
                            return Some(Answer { name, what, calls: 1, sure, library: false, args });
                        }
                    }
                }
                for r in [20, 12, 8] {
                    if sums::plain(&sums::salsa(&s, r)) == want {
                        return Some(Answer {
                            name: format!("salsa{r}_block"),
                            what: format!("one block of Salsa20/{r}"),
                            calls: 1,
                            sure: Sure::Behaves,
                            library: false,
                            args,
                        });
                    }
                }
            }
        }
        None
    }

    /// Ciphers that take key, data and nonce at once, and the set-up of RC4 and AES.
    fn stream(&mut self, f: u64, signs: u16, limit: u64) -> Option<Answer> {
        const BLOCKS: u16 = bodies::CHACHA | bodies::AES | bodies::TEA;
        let [_, key, out, nonce] = self.lab.at;
        let (d, k, n) = (mixed(160, 21 + self.other), mixed(64, 22 + self.other), mixed(32, 23 + self.other));
        if signs & bodies::TABLE != 0 {
            for (spec, args) in [("SKk", vec![out, key, 16, 0]), ("KkS", vec![key, 16, out, 0])] {
                let w = self.lab.world([&d, &k, &[], &n], args);
                if !self.call(f, &w, limit.max(40_000)) {
                    continue;
                }
                let got = &self.lab.now(&w).data[2];
                let want = sums::rc4_table(&k[..16]);
                let wide: Vec<u8> = want.iter().flat_map(|b| (*b as u32).to_le_bytes()).collect();
                let has = |b: &[u8]| {
                    got.len() >= b.len() && (0..=16.min(got.len() - b.len())).any(|i| got[i..].starts_with(b))
                };
                if has(&want) || has(&wide) {
                    return Some(Answer {
                        name: "rc4_init".into(),
                        what: "mixes the table of RC4 with a key".into(),
                        calls: 1,
                        sure: Sure::Behaves,
                        library: false,
                        args: Some((spec, "void")),
                    });
                }
            }
        }
        if signs & bodies::AES != 0 {
            if let Some(a) = self.expands(f, limit) {
                return Some(a);
            }
        }
        if signs & (BLOCKS | bodies::TABLE) == 0 {
            return None;
        }
        let mut specs = vec!["KkXL", "XLKk", "KkDLO", "DLKkO", "KkDOL", "KDOL"];
        if signs & BLOCKS != 0 {
            specs.extend([
                "XK", "KX", "DKO", "KDO", "XLKN", "KNXL", "KNCXL", "KCNXL", "XLKNC", "XLKCN", "KNDOL", "KNCDOL",
                "KCNDOL", "ODLKN", "ODLNK", "ODLKNC", "ODLKCN", "ODLNCK", "DOLKN", "DOLKNC", "DLOKN", "DLOKNC",
                "OKNDL", "OKNCDL", "KXLN", "KNXL",
            ])
        }
        if self.ciphers.is_none() {
            let w = self.lab.world([&d, &k, &[], &n], vec![]);
            self.ciphers = Some((w, sums::ciphers(&k, 16, &n, &d, &[0, 1])))
        }
        for spec in specs {
            let mut w = self.ciphers.as_ref()?.0.clone();
            w.args = self.args(&spec.replace('N', "n"), 96, 16);
            w.args.iter_mut().zip(spec.chars()).filter(|x| x.1 == 'N').for_each(|x| *x.0 = nonce);
            if !self.call(f, &w, limit.max(30_000)) {
                continue;
            }
            let now = self.lab.now(&w);
            let to = if spec.contains('X') { &now.data[0] } else { &now.data[2] };
            if to.len() < 8 || to.starts_with(&d[..8]) {
                continue;
            }
            let fits = |c: &&Cipher| {
                let n = c.out.len().min(if c.name.contains("tea") { 8 } else { 64 });
                to.len() >= n && to[..n] == c.out[..n]
            };
            if let Some(c) = self.ciphers.as_ref()?.1.iter().find(fits) {
                let counter = if spec.contains('C') { c.what.replace(", counter 0", "") } else { c.what.clone() };
                return Some(Answer {
                    name: c.name.clone(),
                    what: counter,
                    calls: 1,
                    sure: Sure::Behaves,
                    library: false,
                    args: Some((spec, "void")),
                });
            }
        }
        None
    }

    /// The round keys of AES from a key.
    fn expands(&mut self, f: u64, limit: u64) -> Option<Answer> {
        let [_, key, out, _] = self.lab.at;
        let k = mixed(64, 22 + self.other);
        let mut sizes: Vec<usize> = vec![];
        let mut kept = None;
        for (spec, args) in [
            ("SK", vec![out, key, 4]),
            ("SK", vec![out, key, 8]),
            ("SK", vec![out, key, 16]),
            ("SK", vec![out, key, 32]),
            ("KkS", vec![key, 128, out]),
            ("KkS", vec![key, 256, out]),
            ("KS", vec![key, out, 16]),
            ("KS", vec![key, out, 32]),
        ] {
            if kept.as_ref().is_some_and(|x: &(&str, Vec<u64>, usize)| x.0 != spec) {
                break;
            }
            let w = self.lab.world([&[], &k, &[], &[]], args.clone());
            if !self.call(f, &w, limit) {
                continue;
            }
            let got = &self.lab.now(&w).data[2];
            let made = [256, 192, 128].into_iter().find(|bits| {
                let want = sums::aes_keys(&k[..bits / 8]);
                let turned: Vec<u8> = want.chunks(4).flat_map(|c| [c[3], c[2], c[1], c[0]]).collect();
                [&want, &turned].iter().any(|w| got.windows(w.len()).take(64).any(|g| g == &w[..]))
            });
            if let Some(bits) = made {
                kept.get_or_insert((spec, args, bits));
                sizes.push(bits)
            }
        }
        let (spec, args, bits) = kept?;
        sizes.dedup();
        let (name, what) = match sizes.len() {
            1 => (format!("aes{bits}"), format!("makes the round keys of AES-{bits}")),
            _ => ("aes".into(), "makes the round keys of AES, the size of the key is an argument".into()),
        };
        if self.other == 0 {
            self.keys.push((f, args, bits, name.clone()))
        }
        Some(Answer {
            name: format!("{name}_expand_key"),
            what,
            calls: 1,
            sure: Sure::Behaves,
            library: false,
            args: Some((spec, "void")),
        })
    }

    /// Functions of AES that work with round keys which another function has made.
    pub fn with_keys(&mut self) {
        for (expand, args, bits, name) in std::mem::take(&mut self.keys) {
            let near = |a: &&u64| self.code.signs(**a, 2) & bodies::AES != 0 && !self.found.contains_key(*a);
            let near: Vec<u64> = self.code.bodies.keys().filter(near).take(24).copied().collect();
            for f in near {
                for spec in ["SDO", "DOS", "XS", "SX", "SXL", "XLS", "SNXL", "SXLN", "XLSN", "DOLSN", "SDOL"] {
                    let Some((mode, what)) = self.mode(f, spec, expand, &args, bits) else { continue };
                    self.other = 1000;
                    let again = self.mode(f, spec, expand, &args, bits);
                    self.other = 0;
                    if again.is_some_and(|a| a.0 == mode) {
                        let a = Answer {
                            name: format!("{name}_{mode}"),
                            what: format!("AES, {what}"),
                            calls: 2,
                            sure: Sure::Behaves,
                            library: false,
                            args: Some((spec, "void")),
                        };
                        self.keep(f, a);
                        break;
                    }
                }
            }
        }
    }

    fn mode(
        &mut self,
        f: u64,
        spec: &str,
        expand: u64,
        args: &[u64],
        bits: usize,
    ) -> Option<(&'static str, &'static str)> {
        let [data, key, state, out] = self.lab.at;
        let (d, k, iv) = (mixed(48, 21 + self.other), mixed(64, 22 + self.other), mixed(16, 23 + self.other));
        let w = self.lab.world([&d, &k, &[], &[]], vec![]);
        self.lab.fresh(&w);
        if !self.next(expand, args) || !self.lab.poke(key, &iv) {
            return None;
        }
        let place = |c: char| match c {
            'S' => state,
            'O' => out,
            'N' => key,
            'L' => 32,
            _ => data,
        };
        let args: Vec<u64> = spec.chars().map(place).collect();
        if !self.next(f, &args) {
            return None;
        }
        let got = self.lab.peek(if spec.contains('O') { out } else { data }, 32);
        aes_mode(&sums::aes_keys(&k[..bits / 8]), &d, &iv, &got)
    }

    /// `update` and `final` work on a state that `init` has prepared, so they are tried together.
    /// Where the compiler has dissolved `init`, a state is made up: the start values at the place
    /// where the block function has them, everything else zero.
    pub fn trios(&mut self) {
        const DIGESTS: u16 = bodies::SHA2 | bodies::SHA2_WIDE | bodies::MD5 | bodies::SHA1;
        let of = |kind: &str| -> Vec<(u64, Digest, usize)> {
            self.parts.iter().filter(|p| p.1 .1 == kind).map(|p| (*p.0, p.1 .0, p.1 .2)).collect()
        };
        let (inits, blocks) = (of("init"), of("block"));
        let mut starts: Vec<(Option<u64>, Digest, usize)> = inits.iter().map(|i| (Some(i.0), i.1, 0)).collect();
        for (_, d, at) in &blocks {
            if !inits.iter().any(|i| i.1 == *d) {
                starts.push((None, *d, *at))
            }
        }
        let signed = |f: &u64| {
            blocks.iter().any(|b| b.0 == *f) || self.code.bodies.get(f).is_some_and(|b| b.uses & DIGESTS != 0)
        };
        let near = |f: &&u64| {
            let calls = |f: &u64| self.code.bodies.get(f).map_or(&[][..], |b| &b.calls).to_vec();
            let below = || calls(f).iter().any(|c| signed(c) || calls(c).iter().any(signed));
            !self.found.contains_key(*f) && (signed(f) || below())
        };
        let near: Vec<u64> = self.code.bodies.keys().filter(near).take(24).copied().collect();
        let [state, data, out, _] = self.lab.at;
        for (init, d, at) in starts {
            let mut old = if init.is_some() { mixed(512, 1) } else { vec![0; 512] };
            if init.is_none() {
                old[at..at + d.state()].copy_from_slice(&d.first())
            }
            let blank = self.lab.world([&old, TEXT, &[], &[]], vec![]);
            let right = |s: &mut Self, update: u64, last: u64, args: &[u64], n: usize| {
                s.lab.fresh(&blank);
                let want = d.of(&TEXT[..n]);
                init.is_none_or(|i| s.next(i, &[state, 0]))
                    && s.next(update, &[state, data, n as u64])
                    && s.next(last, args)
                    && s.lab.peek(out, want.len()) == want
            };
            'all: for update in &near {
                self.lab.fresh(&blank);
                if init.is_some_and(|i| !self.next(i, &[state, 0]))
                    || !self.next(*update, &[state, data, TEXT.len() as u64])
                {
                    continue;
                }
                for last in near.iter().filter(|l| *l != update) {
                    for (args, spec) in [([state, out], "SO"), ([out, state], "OS")] {
                        if [TEXT.len(), 9].into_iter().all(|n| right(self, *update, *last, &args, n)) {
                            let (name, what) = d.name();
                            let part = |end: &str, what: String, spec| Answer {
                                name: format!("{name}_{end}"),
                                what,
                                calls: 2,
                                sure: Sure::Behaves,
                                library: false,
                                args: Some((spec, "void")),
                            };
                            self.keep(*update, part("update", format!("adds data to {what}"), "SDL"));
                            self.keep(*last, part("final", format!("gives the result of {what}"), spec));
                            break 'all;
                        }
                    }
                }
            }
        }
    }

    /// Functions with the constants of an algorithm that passed no test.
    pub fn suspects(&mut self) {
        let open = |b: &(&u64, &bodies::Body)| !self.found.contains_key(b.0) && !self.hints.contains_key(b.0);
        let list: Vec<(u64, u16)> = self.code.bodies.iter().filter(open).map(|b| (*b.0, b.1.uses)).collect();
        for (f, signs) in list {
            let what = [
                (bodies::SHA2_WIDE, "sha512", "SHA-512"),
                (bodies::SHA2, "sha256", "SHA-256"),
                (bodies::SHA1 | bodies::MD5, "", ""),
                (bodies::SHA1, "sha1", "SHA-1"),
                (bodies::MD5, "md5", "MD5"),
                (bodies::CHACHA, "chacha", "ChaCha or Salsa20"),
                (bodies::AES, "aes", "AES"),
                (bodies::BASE64, "base64", "Base64"),
            ];
            let hit = what.into_iter().find(|w| signs & w.0 == w.0);
            let (name, title) = match hit {
                Some((_, "", _)) => ("sha1", "SHA-1 or MD5"),
                Some((_, n, t)) => (n, t),
                None => continue,
            };
            self.keep(
                f,
                Answer {
                    name: format!("like {name}?"),
                    what: format!("contains constants of {title}. It did not behave like it in the test calls, which may be due to its parameters"),
                    calls: 0,
                    sure: Sure::Hint,
                    library: false,
                    args: None,
                },
            )
        }
        for (f, hint) in std::mem::take(&mut self.hints) {
            self.found.entry(f).or_insert(hint);
        }
    }
}

/// What was done to two blocks. The start value may also be the zeros of a fresh state.
fn aes_mode(keys: &[u8], d: &[u8], iv: &[u8], got: &[u8]) -> Option<(&'static str, &'static str)> {
    let xor = |a: &[u8], b: &[u8]| -> Vec<u8> { a.iter().zip(b).map(|(a, b)| a ^ b).collect() };
    let run = |b: &[u8], encrypt: bool| sums::aes(keys, b, encrypt).to_vec();
    let (one, two) = (&d[..16], &d[16..32]);
    let (first, second) = got.split_at_checked(16)?;
    let untouched = second == two || second.iter().all(|b| *b == 0);
    if untouched && first == run(one, true) {
        return Some(("encrypt_block", "encrypts one block with round keys"));
    }
    if untouched && first == run(one, false) {
        return Some(("decrypt_block", "decrypts one block with round keys"));
    }
    if [first, second].concat() == [run(one, true), run(two, true)].concat() {
        return Some(("ecb_encrypt", "encryption without chaining (ECB)"));
    }
    if [first, second].concat() == [run(one, false), run(two, false)].concat() {
        return Some(("ecb_decrypt", "decryption without chaining (ECB)"));
    }
    for iv in [iv, &[0; 16]] {
        let sealed = run(&xor(one, iv), true);
        if first == sealed && second == run(&xor(two, &sealed), true) {
            return Some(("cbc_encrypt", "encryption in CBC mode"));
        }
        if first == xor(&run(one, false), iv) && second == xor(&run(two, false), one) {
            return Some(("cbc_decrypt", "decryption in CBC mode"));
        }
        let next = (u128::from_be_bytes(iv.try_into().ok()?).wrapping_add(1)).to_be_bytes();
        if first == xor(&run(iv, true), one) && second == xor(&run(&next, true), two) {
            return Some(("ctr", "counter mode"));
        }
    }
    None
}

fn encoding(d: &[u8], key: &[u8], out: &[u8], spec: &str) -> Option<Answer> {
    let answer = |name: String, what: String, sure: Sure| {
        Some(Answer { name, what, calls: 1, sure, library: false, args: None })
    };
    let hex = |b: &[u8], up: bool| -> Vec<u8> {
        b.iter().flat_map(|b| if up { format!("{b:02X}") } else { format!("{b:02x}") }.into_bytes()).collect()
    };
    if spec.contains('K') {
        for h in Digest::ALL {
            if out.starts_with(&h.keyed(key, d)) {
                let (name, what) = h.name();
                return answer(format!("hmac_{name}"), format!("HMAC with {what}"), Sure::Behaves);
            }
        }
        return None;
    }
    for h in Digest::ALL {
        let (name, what) = h.name();
        let r = h.of(d);
        if out.starts_with(&r) || out.len() < r.len() && r.starts_with(out) && r[out.len()..].iter().all(|b| *b == 0) {
            return answer(name.into(), what.into(), Sure::Behaves);
        }
        if out.starts_with(&hex(&r, false)) || out.starts_with(&hex(&r, true)) {
            return answer(format!("{name}_hex"), format!("{what} as hexadecimal text"), Sure::Behaves);
        }
    }
    if out.starts_with(&hex(d, false)) || out.starts_with(&hex(d, true)) {
        return answer("hex_encode".into(), "bytes to hexadecimal text".into(), Sure::Behaves);
    }
    let url: Vec<u8> = crate::look::B64
        .iter()
        .map(|c| {
            if *c == b'+' {
                b'-'
            } else if *c == b'/' {
                b'_'
            } else {
                *c
            }
        })
        .collect();
    for (table, what) in [(&crate::look::B64[..], "Base64"), (&url[..], "Base64 for URLs")] {
        for fill in [true, false] {
            let text = sums::base64(d, table, fill);
            if out == text {
                let end = if fill { "" } else { " without padding" };
                return answer("base64_encode".into(), format!("bytes to {what}{end}"), Sure::Behaves);
            }
        }
    }
    let usual = sums::base64(d, crate::look::B64, false);
    let text = &out[..usual.len().min(out.len())];
    if text.len() == usual.len()
        && d.len() > 40
        && out.len() <= usual.len() + 2
        && text.iter().all(|c| c.is_ascii_graphic())
    {
        let mut table = [0u8; 64];
        for (c, u) in text.iter().zip(&usual) {
            let i = crate::look::B64.iter().position(|b| b == u)?;
            if table[i] != 0 && table[i] != *c {
                return None;
            }
            table[i] = *c
        }
        let mut used: Vec<u8> = table.iter().copied().filter(|c| *c != 0).collect();
        used.sort();
        let n = used.len();
        used.dedup();
        if n == used.len() && n > 20 {
            return answer(
                "like_base64_encode".into(),
                "like Base64, but with an alphabet of its own".into(),
                Sure::Like,
            );
        }
    }
    None
}

/// Sorts the functions so that those most used come first, and drops what has a name already.
pub fn order(code: &Code, named: impl Fn(u64) -> bool) -> Vec<u64> {
    let mut used: BTreeMap<u64, u32> = code.bodies.keys().map(|a| (*a, 0)).collect();
    for b in code.bodies.values() {
        for c in &b.calls {
            used.entry(*c).and_modify(|n| *n += 1);
        }
    }
    let mut v: Vec<(u32, u64)> = used.into_iter().filter(|x| !named(x.0)).map(|x| (x.1, x.0)).collect();
    v.sort_by_key(|x| (std::cmp::Reverse(x.0), x.1));
    v.into_iter().map(|x| x.1).collect()
}

/// Functions without a name in the order in which calls lead to them from `main`, the closest first.
pub fn reached(code: &Code, main: u64, most: usize, named: impl Fn(u64) -> bool) -> Vec<u64> {
    let mut v = vec![main];
    let mut i = 0;
    while i < v.len() && v.len() < most {
        for c in code.bodies.get(&v[i]).map_or(&[][..], |b| &b.calls) {
            if !named(*c) && !v.contains(c) && code.bodies.contains_key(c) {
                v.push(*c)
            }
        }
        i += 1
    }
    v.remove(0);
    v
}

/// The usual rotations of a quarter round, and those that a function with these rotations may use.
/// Compilers mix the instructions of several quarter rounds. Each of them keeps its order, so that
/// different counts appear in it for the first time, and rounds side by side repeat every count.
fn orders(turns: &[u32]) -> Vec<[u32; 4]> {
    let mut first: Vec<u32> = vec![];
    for t in turns {
        if !first.contains(t) {
            first.push(*t)
        }
    }
    let mut once = turns.to_vec();
    once.dedup();
    let mut all = vec![sums::TURNS];
    for t in first.windows(4).take(1).chain(once.windows(4)).chain(turns.windows(4)) {
        let t = t.try_into().unwrap();
        if !all.contains(&t) && all.len() < MOST_TURNS {
            all.push(t)
        }
    }
    all
}

pub fn numbered(found: &mut BTreeMap<u64, Found>, taken: impl Fn(&str) -> bool) {
    let mut seen: HashMap<String, u32> = HashMap::new();
    for f in found.values_mut().filter(|f| f.is_name()) {
        let n = seen.entry(f.bare.clone()).or_insert(taken(&f.bare) as u32);
        *n += 1;
        f.name = if *n == 1 { f.bare.clone() } else { format!("{}[{n}]", f.bare) }
    }
}

pub fn spent(lab: &Lab, brake: &Brake, most: u64) -> bool {
    lab.spent > most || brake.on()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_core::mem::{Mem, R, W, X};
    use pretend_os::world::World as Outside;
    use pretend_os::{Machine, Os};

    /// Seven small functions, compiled for x86-64 Linux.
    const CODE: &str = "31c0803c0700740548ffc0ebf5c3\
        4889f831c94839d1740d408a3c0e40883c0848ffc1ebeec3\
        31c0803c0700740b48ffc0483dc800000075efc3\
        31c983c8ff4839ce74270fb6140f41b80800000031d089c2d1e883e201f7da81e22083b8ed31d041ffc875ea48ffc1ebd4f7d0c3\
        31c983c8ff4839ce74270fb6140f41b80800000031d089c2d1e883e201f7da81e22183b8ed31d041ffc875ea48ffc1ebd4f7d0c3\
        31c08a14078a0c0684d2740748ffc038ca74ef31c038ca0f94c0c3\
        8d57bf89f883fa19770383c020c3";

    #[test]
    fn rotations_of_mixed_quarter_rounds() {
        // four quarter rounds in the order of a compiler, by themselves and behind other code
        let mixed = [16, 16, 16, 12, 12, 8, 8, 9, 9, 12, 8, 16, 9, 12, 16, 8, 9];
        assert_eq!(orders(&mixed)[..2], [sums::TURNS, [16, 12, 8, 9]]);
        assert!(orders(&[&[5, 5][..], &mixed].concat()).contains(&[16, 12, 8, 9]));
        assert!(orders(&[16, 12, 12, 7, 16, 12, 12, 7]).contains(&[16, 12, 12, 7]));
        assert_eq!(orders(&[]), [sums::TURNS])
    }

    #[test]
    fn only_right_functions_get_a_name() {
        let code = crate::rules::unhex(CODE).unwrap();
        let starts = [0u64, 0xe, 0x26, 0x3a, 0x6e, 0xa2, 0xbd];
        let mut mem = Mem::new();
        mem.map_zero(0x40_0000, 0x1000, R | X);
        mem.map_zero(0x70_0000, 0x4000, R | W);
        let mut m = Machine::new(mem, Os::Bare, Outside::new(false));
        m.cpu.poke(0x40_0000, &code);
        m.cpu.regs.bits = 64;
        m.cpu.regs.r[4] = 0x70_3000;
        let more: Vec<u64> = starts.iter().map(|s| 0x40_0000 + s).collect();
        let read = Code::read(&mut m.cpu, 64, &[(0x40_0000, 0x40_1000)], BTreeMap::new(), &more);
        assert_eq!(read.bodies.keys().copied().collect::<Vec<_>>(), more);
        let regs = m.cpu.regs.clone();
        let lab = Lab::new(&m.snap(), regs, false, &Brake::default()).unwrap();
        let mut f = Finder::new(lab, &read, false, 8);
        more.iter().for_each(|a| f.test(*a));
        let names: Vec<(u64, &str)> = f.found.values().map(|x| (x.at - 0x40_0000, &x.name[..])).collect();
        // the third stops after 200 characters, the sixth tells only whether two texts are the same
        assert_eq!(names, [(0, "strlen"), (0xe, "memcpy"), (0x3a, "crc32"), (0x6e, "like_crc32"), (0xbd, "tolower")]);
        assert!(f.found[&0x40_006e].what.contains("0xedb88321"));
        // nothing of it reached the machine
        assert_eq!(m.cpu.mem.prot(0x6000_0000_0000), None)
    }
}
