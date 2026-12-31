//! Recognizes functions that need the system: memory of the heap, formatted text, files, sorting,
//! and the methods of `std::string`. They run in a machine of their own that begins at `main`.

use crate::bodies::Code;
use crate::lab::{End, Lab, World, AREAS};
use pretend_core::arch::Arch;
use pretend_core::cpu::reg;
use std::collections::HashMap;

const LIMIT: u64 = 300_000;
const FORMAT: &[u8] = b"%d-%s|%x\0";
/// Every test is done with two sets of values: number, text, hexadecimal number and how they look.
const VALUES: [(i32, &[u8], u32, &[u8]); 2] =
    [(-42, b"ab\0", 255, b"-42-ab|ff"), (1907, b"xyz\0", 0xbeef, b"1907-xyz|beef")];
const LINES: [&[u8]; 2] = [b"some words for a file\n", b"another line, with other words\n"];
const FILE: &str = "pretend-check.txt";

pub struct Told {
    pub at: u64,
    pub name: String,
    pub what: &'static str,
    pub calls: u32,
    pub args: &'static str,
}

type Named = (&'static str, &'static str);

#[derive(Clone, Copy)]
enum Put {
    Text(u64),
    Blocks(u64),
}

fn crlf(text: &[u8]) -> Vec<u8> {
    text.iter().flat_map(|c| [&b"\r"[..usize::from(*c == b'\n')], &[*c]].concat()).collect()
}

/// How `std::string` lies in memory.
#[derive(Clone, Copy, PartialEq)]
pub enum Layout {
    /// 16 bytes for a short text or a pointer, size, capacity.
    Microsoft,
    /// Pointer, size, 16 bytes for a short text or the capacity.
    Gnu,
}

pub struct Services<'a> {
    pub lab: Lab,
    pub code: &'a Code,
    pub told: Vec<Told>,
    windows: bool,
    word: usize,
    arch: Arch,
    malloc: Option<u64>,
    free: Option<u64>,
    rand: Option<u64>,
    open: Option<u64>,
    close: Option<u64>,
    /// Writes a text to a file.
    put: Option<Put>,
    /// Which of the two sets of values is in use.
    round: usize,
    /// Calls of a function that did not end in time.
    long: HashMap<u64, u32>,
}

impl Layout {
    /// A string whose text is inside of the object, which is at `at`.
    pub fn short(self, word: usize, at: u64, size: u64, text: &[u8], unit: usize) -> Vec<u8> {
        let number = |v: u64| v.to_le_bytes()[..word].to_vec();
        let mut text = text.to_vec();
        text.resize(16, 0);
        match self {
            Layout::Microsoft => [text, number(size), number((16 / unit - 1) as u64)].concat(),
            Layout::Gnu => [number(at + 2 * word as u64), number(size), text].concat(),
        }
    }

    /// A string whose text is elsewhere.
    pub fn long(self, word: usize, place: u64, size: u64, room: u64) -> Vec<u8> {
        let number = |v: u64| v.to_le_bytes()[..word].to_vec();
        let pad = vec![0; 16 - word];
        match self {
            Layout::Microsoft => [number(place), pad, number(size), number(room)].concat(),
            Layout::Gnu => [number(place), number(size), number(room), pad].concat(),
        }
    }
}

impl<'a> Services<'a> {
    pub fn new(lab: Lab, code: &'a Code, windows: bool, word: usize, arch: Arch) -> Services<'a> {
        Services {
            lab,
            code,
            told: vec![],
            windows,
            word,
            arch,
            malloc: None,
            free: None,
            rand: None,
            open: None,
            close: None,
            put: None,
            round: 0,
            long: HashMap::new(),
        }
    }

    fn tell(&mut self, at: u64, name: &str, what: &'static str, calls: u32) {
        self.told.push(Told { at, name: name.into(), what, calls, args: "" })
    }

    fn has(&self, at: u64) -> bool {
        self.told.iter().any(|t| t.at == at)
    }

    fn begin(&mut self, data: [&[u8]; AREAS]) -> World {
        let w = self.lab.world(data, vec![]);
        self.lab.whole(&w);
        w
    }

    fn plain(&mut self, f: u64, args: &[u64]) -> Option<u64> {
        let first = std::mem::take(&mut self.lab.first);
        let r = self.get(f, args);
        self.lab.first = first;
        r
    }

    fn get(&mut self, f: u64, args: &[u64]) -> Option<u64> {
        if self.long.get(&f).is_some_and(|n| *n >= 2) {
            return None;
        }
        let cut = if self.word == 4 { u32::MAX as u64 } else { u64::MAX };
        let end = self.lab.ask(f, args, LIMIT);
        if end == End::Long {
            *self.long.entry(f).or_default() += 1
        }
        (end == End::Back).then_some(self.lab.ret & cut)
    }

    fn number(&self, v: u64) -> Vec<u8> {
        v.to_le_bytes()[..self.word].to_vec()
    }

    fn fetch(&self, at: u64) -> u64 {
        crate::expr::num(&self.lab.peek(at, self.word))
    }

    fn block(&self, p: u64, n: u64) -> bool {
        p >= 0x1_0000 && p % 8 == 0 && !self.lab.at.contains(&p) && !self.code.holds(p) && self.lab.is_writable(p, n)
    }

    fn apart(v: &[(u64, u64)]) -> bool {
        v.iter().enumerate().all(|(i, a)| v[..i].iter().all(|b| a.0 + a.1 <= b.0 || b.0 + b.1 <= a.0))
    }

    /// Everything that can be told about the given functions. The most used ones come first.
    pub fn run(&mut self, list: &[u64], spent: &mut dyn FnMut(&Lab) -> bool) {
        self.each(list, spent, |s, f| s.allocates(f));
        if self.malloc.is_some() {
            self.each(list, spent, |s, f| s.twice(f, Self::frees_block));
            self.confirm();
            self.each(list, spent, |s, f| s.twice(f, Self::heap))
        }
        self.each(list, spent, |s, f| s.twice(f, Self::formats));
        self.each(list, spent, |s, f| s.twice(f, Self::sorts));
        self.each(list, spent, |s, f| s.strings(f));
        self.each(list, spent, |s, f| s.twice(f, Self::opens));
        if self.open.is_some() {
            self.each(list, spent, |s, f| s.twice(f, Self::puts));
            self.each(list, spent, |s, f| s.twice(f, Self::closes));
            self.each(list, spent, |s, f| s.twice(f, Self::gets))
        }
        self.each(list, spent, |s, f| s.twice(f, Self::others));
        self.each(list, spent, |s, f| s.twice(f, Self::seeds))
    }

    fn each(&mut self, list: &[u64], spent: &mut dyn FnMut(&Lab) -> bool, test: impl Fn(&mut Self, u64)) {
        for f in list {
            if spent(&self.lab) {
                return;
            }
            if !self.has(*f) {
                test(self, *f)
            }
        }
    }

    /// A name only counts if other values lead to the same one.
    fn twice(&mut self, f: u64, test: fn(&mut Self, u64) -> Option<Named>) {
        self.round = 0;
        let Some(first) = test(self, f) else { return };
        self.round = 1;
        if test(self, f) == Some(first) {
            match first.0 {
                "free" => _ = self.free.get_or_insert(f),
                "rand" => _ = self.rand.get_or_insert(f),
                "fopen" => _ = self.open.get_or_insert(f),
                "fclose" => _ = self.close.get_or_insert(f),
                "fputs" => _ = self.put.get_or_insert(Put::Text(f)),
                "fwrite" => _ = self.put.get_or_insert(Put::Blocks(f)),
                _ => {}
            }
            self.tell(f, first.0, first.1, 2)
        }
    }

    fn allocates(&mut self, f: u64) {
        self.begin([&[]; AREAS]);
        let mut v = vec![];
        for n in [100u64, 100, 5000, 5000, 24] {
            match self.get(f, &[n, 0, 0, 0]) {
                Some(p) if self.block(p, n) => v.push((p, n)),
                _ => return,
            }
        }
        let header = |s: &Self, (p, n): (u64, u64)| (0..4).any(|i| crate::expr::num(&s.lab.peek(p + 8 * i, 8)) == n);
        if !Self::apart(&v) || header(self, v[0]) && header(self, v[2]) {
            return;
        }
        let huge = if self.word == 8 { 1 << 62 } else { 0xc000_0000 };
        match self.get(f, &[huge, 0, 0, 0]) {
            Some(0) => {
                self.malloc.get_or_insert(f);
                self.tell(f, "malloc", "", 6)
            }
            Some(_) => {}
            None => self.tell(f, "operator_new", "allocates like malloc, but does not return without memory", 6),
        }
    }

    /// `free`. A function that frees an object together with what it points to is something else.
    fn frees_block(&mut self, f: u64) -> Option<Named> {
        let malloc = self.malloc?;
        // a heap hands out common small sizes in a random order
        let size = [100, 680][self.round];
        self.begin([&[]; AREAS]);
        let (p, other) = (self.get(malloc, &[size])?, self.get(malloc, &[size])?);
        // whoever looks at the content finds a small number, a text and pointers to follow
        let mut fill = self.number(other).repeat(48 / self.word);
        let start = [self.number(3), b"NAME=value\0\0\0\0\0\0".to_vec()];
        fill[..start[self.round].len()].copy_from_slice(&start[self.round]);
        self.lab.poke(p, &fill);
        self.lab.poke(other, &[0; 48]);
        // realloc with the size 0 and destructors with a flag of 0 would do something else
        let asked = self.lab.asked();
        let r = self.get(f, &[p, size, size, size])?;
        let moved = r != p && self.lab.peek(r, fill.len()) == fill;
        let quiet = self.lab.asked() == asked && !moved;
        let again: Vec<u64> = (0..12).filter_map(|_| self.get(malloc, &[size])).collect();
        (quiet && again.contains(&p) && !again.contains(&other)).then_some(("free", ""))
    }

    /// `realloc`, `calloc` and copies of a text.
    fn heap(&mut self, f: u64) -> Option<Named> {
        let malloc = self.malloc?;
        let (size, large) = [(24u64, 6000u64), (40, 3500)][self.round];
        self.begin([&[]; AREAS]);
        let p = self.get(malloc, &[size])?;
        let text = b"content that has to stay as it was, all of it"[..size as usize].to_vec();
        self.lab.poke(p, &text);
        if let Some(q) = self.get(f, &[p, large, 0, 0]).filter(|q| self.block(*q, large)) {
            let kept = self.lab.peek(q, text.len()) == text;
            let next = self.get(malloc, &[size]);
            if kept
                && next.is_some_and(|n| Self::apart(&[(q, large), (n, size)]))
                && self.get(f, &[0, 100, 0, 0]).is_some_and(|p| self.block(p, 100))
            {
                return Some(("realloc", ""));
            }
        }
        let mut text = [&b"a text to copy, "[..], b"others: "][self.round].repeat(17);
        text.push(0);
        let unit = if self.windows { 2 } else { 4 };
        let wide = Self::wide(&text, unit);
        let place = self.lab.at[0];
        for (text, name) in [(wide, ["wcsdup", "_wcsdup"]), (text, ["strdup", "_strdup"])] {
            self.begin([&text, b"", b"", b""]);
            let Some(p) = self.get(f, &[place, 0, 0, 0]) else { continue };
            let Some(q) = self.get(f, &[place, 0, 0, 0]) else { continue };
            let copied = |s: &Self, p: u64| s.block(p, text.len() as u64) && s.lab.peek(p, text.len()) == text;
            if p != q && copied(self, p) && copied(self, q) {
                return Some((name[self.windows as usize], ""));
            }
        }
        let (count, each) = [(10u64, 3000u64), (300, 24)][self.round];
        let all = count * each;
        self.begin([&[]; AREAS]);
        if let (Some(free), Some(p)) = (self.free, self.get(malloc, &[all])) {
            self.lab.poke(p, &vec![0xaa; all as usize]);
            self.get(free, &[p])?;
        }
        let mut v = vec![];
        for _ in 0..2 {
            let p = self.get(f, &[count, each, 0, 0]).filter(|p| self.block(*p, all))?;
            if self.lab.peek(p, all as usize).iter().any(|b| *b != 0) {
                return None;
            }
            v.push((p, all))
        }
        Self::apart(&v).then_some(("calloc", ""))
    }

    /// What an allocator returns can be given to `free`. Others return a place inside of a block.
    fn confirm(&mut self) {
        let (Some(malloc), Some(free)) = (self.malloc, self.free) else { return };
        let list = self.told.iter().filter(|t| matches!(&t.name[..], "malloc" | "operator_new"));
        for f in list.map(|t| t.at).collect::<Vec<_>>() {
            self.begin([&[]; AREAS]);
            let taken = self.get(f, &[100, 0, 0, 0]).filter(|p| self.get(free, &[*p]).is_some());
            let again = taken.is_some_and(|p| (0..12).any(|_| self.get(malloc, &[100]) == Some(p)));
            if !again {
                self.told.retain(|t| t.at != f)
            }
        }
    }

    /// `sprintf` and its relatives, and those that write to the output.
    fn formats(&mut self, f: u64) -> Option<Named> {
        let (n, word, hex, shown) = VALUES[self.round];
        let (n, hex, size) = (n as u32 as u64, hex as u64, shown.len());
        let [buf, form, text, list] = self.lab.at;
        let mut all = match (self.windows, self.word) {
            (false, 8) => {
                [&48u32.to_le_bytes()[..], &176u32.to_le_bytes(), &(list + 64).to_le_bytes(), &[0; 48]].concat()
            }
            _ => vec![],
        };
        all.extend([n, text, hex].map(|v| self.number(v)).concat());
        let want = [shown, b"\0"].concat();
        let ok = |s: &Self, ret: Option<u64>| {
            ret.is_some_and(|r| r as u32 as usize == size) && s.lab.peek(buf, size + 1) == want
        };
        let try_with = |s: &mut Self, args: &[u64]| {
            s.begin([b"", FORMAT, word, &all]);
            s.get(f, args)
        };
        let plain: [(&'static str, &[u64]); 2] =
            [("sprintf", &[buf, form, n, text, hex]), ("vsprintf", &[buf, form, list, 0])];
        for (name, args) in plain {
            let r = try_with(self, args);
            if ok(self, r) {
                return Some((name, ""));
            }
        }
        let sized: [(&'static str, &'static str, [u64; 6]); 2] = [
            ("snprintf", "sprintf_s", [buf, 100, form, n, text, hex]),
            ("vsnprintf", "vsprintf_s", [buf, 100, form, list, 0, 0]),
        ];
        for (name, checked, mut args) in sized {
            let r = try_with(self, &args);
            if !ok(self, r) {
                continue;
            }
            // with too little room one shortens the text and the other reports an error
            args[1] = 4;
            let r = try_with(self, &args);
            let cut = self.lab.peek(buf, 3) == shown[..3];
            return match r {
                Some(r) if cut && (r as u32 as usize == size || r as i32 == -1) => Some((name, "")),
                _ if self.windows => Some((checked, "")),
                _ => None,
            };
        }
        let printing: [(&'static str, &[u64]); 2] =
            [("printf", &[form, n, text, hex]), ("__printf_chk", &[1, form, n, text, hex])];
        for (name, args) in printing {
            let r = try_with(self, args);
            if r.is_some_and(|r| r as u32 as usize == size) && self.shows(shown) {
                return Some((name, ""));
            }
        }
        if !self.windows {
            let checked: [(&'static str, &[u64]); 2] = [
                ("__sprintf_chk", &[buf, 1, 100, form, n, text, hex]),
                ("__snprintf_chk", &[buf, 100, 1, 100, form, n, text, hex]),
            ];
            for (name, args) in checked {
                let r = try_with(self, args);
                if ok(self, r) {
                    return Some((name, ""));
                }
            }
        }
        let line = LINES[self.round];
        let text = [&line[..line.len() - 1], b"\0"].concat();
        self.begin([&text, b"", b"", b""]);
        self.get(f, &[buf, 0, 0, 0])?;
        self.shows(line).then_some(("puts", ""))
    }

    fn shows(&self, text: &[u8]) -> bool {
        let crlf = crlf(text);
        let printed = self.lab.printed();
        // the output holds nothing else, or the text waits in the buffer of a stream
        [text, &crlf].iter().any(|t| printed == **t || printed.is_empty() && self.lab.left_behind(t).is_some())
    }

    fn sorts(&mut self, f: u64) -> Option<Named> {
        // returns the difference of the two numbers its arguments point to
        let compare: &[u8] = match (self.arch, self.word, self.windows) {
            (Arch::X86, 8, true) => &[0x8b, 0x01, 0x2b, 0x02, 0xc3],
            (Arch::X86, 8, false) => &[0x8b, 0x07, 0x2b, 0x06, 0xc3],
            (Arch::X86, ..) => &[0x8b, 0x44, 0x24, 4, 0x8b, 0x4c, 0x24, 8, 0x8b, 0, 0x2b, 1, 0xc3],
            (Arch::Arm64, ..) => &[0, 0, 0x40, 0xb9, 0x21, 0, 0x40, 0xb9, 0, 0, 1, 0x4b, 0xc0, 3, 0x5f, 0xd6],
            _ => return None,
        };
        let numbers: &[i32] =
            [&[17i32, 3, 250, -4, 99, 3, 0, 42, 8, 77, 1000, 6][..], &[5, 4, 3, 2, 1, 0, -1, 900, 12]][self.round];
        let bytes = |v: &[i32]| -> Vec<u8> { v.iter().flat_map(|x| x.to_le_bytes()).collect() };
        let mut sorted = numbers.to_vec();
        sorted.sort();
        let count = sorted.len() as u64;
        let [data, code, key, _] = self.lab.at;
        self.begin([&bytes(numbers), compare, b"", b""]);
        if self.get(f, &[data, count, 4, code]).is_some() && self.lab.peek(data, 4 * sorted.len()) == bytes(&sorted) {
            return Some(("qsort", ""));
        }
        for i in [0, 3, sorted.len() - 1, sorted.len()] {
            let wanted = sorted.get(i).copied().unwrap_or(55);
            self.begin([&bytes(&sorted), compare, &wanted.to_le_bytes(), b""]);
            let r = self.get(f, &[key, data, count, 4, code])?;
            let there = r.checked_sub(data).filter(|o| *o < 4 * count).map(|o| sorted[o as usize / 4]);
            let right = if i < sorted.len() { there == Some(wanted) } else { r == 0 };
            if !right {
                return None;
            }
        }
        Some(("bsearch", ""))
    }

    fn file_name(&self) -> Vec<u8> {
        [FILE.as_bytes(), b"\0"].concat()
    }

    /// Opens the test file, with the line of this round at the third place.
    fn opened(&mut self, mode: &[u8]) -> Option<u64> {
        let line = [LINES[self.round], b"\0"].concat();
        let name = self.file_name();
        self.begin([&name, mode, &line, b""]);
        let [name, mode, ..] = self.lab.at;
        self.get(self.open?, &[name, mode])
    }

    fn opens(&mut self, f: u64) -> Option<Named> {
        let [name, mode, ..] = self.lab.at;
        let path = self.file_name();
        self.begin([&path, [&b"w\0"[..], b"wb\0"][self.round], b"", b""]);
        let p = self.get(f, &[name, mode, 0, 0])?;
        if p <= 0xffff || self.lab.at.contains(&p) || self.lab.file(FILE).is_none() {
            return None;
        }
        self.lab.poke(mode, b"r\0");
        self.lab.poke(name, b"no-such-file\0");
        (self.get(f, &[name, mode, 0, 0]) == Some(0)).then_some(("fopen", ""))
    }

    /// Whether a text is in the buffer of an open file, or in the file already.
    fn waits(&mut self, file: u64, text: &[u8]) -> bool {
        let n = text.len();
        let place = self.lab.peek(file, 512);
        let buffered = place
            .chunks_exact(self.word)
            .map(crate::expr::num)
            .any(|p| p > 0xffff && [p, p.wrapping_sub(n as u64)].into_iter().any(|p| self.lab.peek(p, n) == text));
        buffered || self.holds(text) || self.holds(&crlf(text))
    }

    fn puts(&mut self, f: u64) -> Option<Named> {
        let [_, _, text, form] = self.lab.at;
        let line = LINES[self.round];
        let (n, _, hex, _) = VALUES[self.round];
        let (n, hex) = (n as u32 as u64, hex as u64);
        let shown = format!("{}-{}|{hex:x}", n as i32, String::from_utf8_lossy(line)).into_bytes();
        let tests: [(&'static str, [u64; 6], usize, &[u8]); 4] = [
            ("fputs", [text, 0, 0, 0, 0, 0], 1, line),
            ("fwrite", [text, 2, 10, 0, 0, 0], 3, &line[..20]),
            ("fprintf", [0, form, n, text, hex, 0], 0, &shown),
            ("__fprintf_chk", [0, 1, form, n, text, hex], 0, &shown),
        ];
        for (name, mut args, slot, want) in tests {
            args[slot] = self.opened(b"w\0")?;
            self.lab.poke(form, FORMAT);
            let r = self.get(f, &args);
            let fits = r.is_some_and(|r| r as i32 >= 0 && (name != "fwrite" || r == 10));
            if fits && self.lab.printed().is_empty() && self.waits(args[slot], want) {
                return Some((name, ""));
            }
        }
        None
    }

    /// Writes the line of this round to an open file and says what was written.
    fn write(&mut self, file: u64) -> Option<Vec<u8>> {
        let text = self.lab.at[2];
        let line = LINES[self.round];
        match self.put? {
            Put::Text(f) => self.get(f, &[text, file]).map(|_| line[..20].to_vec()),
            Put::Blocks(f) => self.get(f, &[text, 2, 10, file]).map(|_| line[..20].to_vec()),
        }
    }

    fn holds(&mut self, what: &[u8]) -> bool {
        self.lab.file(FILE).is_some_and(|d| d.starts_with(what))
    }

    fn closes(&mut self, f: u64) -> Option<Named> {
        let file = self.opened(b"w\0")?;
        let want = self.write(file)?;
        if self.lab.file(FILE).is_some_and(|d| !d.is_empty()) || self.get(f, &[file, 0, 0, 0]) != Some(0) {
            return None;
        }
        if !self.holds(&want) {
            return None;
        }
        // fflush leaves the file open
        let before = self.lab.file(FILE)?.len();
        let more = self.write(file).is_some() && self.get(f, &[file, 0, 0, 0]) == Some(0);
        let twice = more && self.lab.file(FILE).is_some_and(|d| d.len() >= 2 * before);
        if twice {
            return Some(("fflush", ""));
        }
        // the inner part of fclose does not give the block of the file back
        let file = self.opened(b"w\0")?;
        self.write(file)?;
        self.get(f, &[file, 0, 0, 0])?;
        let [name, mode, ..] = self.lab.at;
        (0..8).any(|_| self.get(self.open.unwrap_or(0), &[name, mode]) == Some(file)).then_some(("fclose", ""))
    }

    fn gets(&mut self, f: u64) -> Option<Named> {
        let buf = self.lab.at[3];
        let close = self.close?;
        for name in ["fread", "fgets"] {
            let file = self.opened(b"w\0")?;
            let want = self.write(file)?;
            self.get(close, &[file])?;
            self.lab.poke(self.lab.at[1], b"r\0");
            let file = self.get(self.open?, &[self.lab.at[0], self.lab.at[1]])?;
            let r = match name {
                "fread" => self.get(f, &[buf, 1, 12, file]) == Some(12) && self.lab.peek(buf, 12) == want[..12],
                _ => {
                    self.get(f, &[buf, 12, file, 0]) == Some(buf)
                        && self.lab.peek(buf, 12) == [&want[..11], b"\0"].concat()
                }
            };
            if r {
                return Some((name, ""));
            }
        }
        None
    }

    /// Random numbers, floating point numbers, `sscanf`, `swprintf` and `exit`.
    fn others(&mut self, f: u64) -> Option<Named> {
        self.begin([&[]; AREAS]);
        let first = [[41, 18467, 6334], [1_804_289_383, 846_930_886, 1_681_692_777]];
        let mut v: Vec<u32> = vec![];
        while v.len() < 3 && first.iter().any(|x| x.starts_with(&v)) {
            match self.get(f, &[self.round as u64; 4]) {
                Some(r) => v.push(r as u32),
                None => break,
            }
        }
        if first.iter().any(|x| x[..] == v) {
            return Some(("rand", ""));
        }
        let [text, form, a, b] = self.lab.at;
        if self.word == 8 {
            let numbers: [(&[u8], f64); 2] = [(b"-3.25e1x\0", -32.5), (b"0.0625 \0", 0.0625)];
            let (number, value) = numbers[self.round];
            self.begin([number, b"", b"", b""]);
            if self.get(f, &[text, a, 0, 0]).is_some() && self.lab.real() == Some(value) {
                let to_end = self.fetch(a) == text + number.len() as u64 - 2;
                return Some((if to_end { "strtod" } else { "atof" }, ""));
            }
        }
        let lines: [(&[u8], &[u8], u64, u32); 2] =
            [(b"77 name 1f\0", b"name\0", 77, 31), (b"8 other ff\0", b"other\0", 8, 255)];
        let (line, word, n, x) = lines[self.round];
        self.begin([line, b"%d %s %x\0", b"", b""]);
        if self.get(f, &[text, form, a, b, a + 8]).is_some_and(|r| r as u32 == 3)
            && self.lab.peek(a, 12) == [&n.to_le_bytes()[..], &x.to_le_bytes()].concat()
            && self.lab.peek(b, word.len()) == word
        {
            return Some(("sscanf", ""));
        }
        let unit = if self.windows { 2 } else { 4 };
        let (n, word, hex, shown) = VALUES[self.round];
        let (form, name) = (Self::wide(b"%d-%ls|%x\0", unit), Self::wide(word, unit));
        let [out, format, text, _] = self.lab.at;
        self.begin([b"", &form, &name, b""]);
        let args = [out, 100, format, n as u32 as u64, text, hex as u64];
        let want = Self::wide(&[shown, b"\0"].concat(), unit);
        if self.get(f, &args).is_some_and(|r| r as u32 as usize == shown.len())
            && self.lab.peek(out, want.len()) == want
        {
            return Some(("swprintf", ""));
        }
        self.begin([&[]; AREAS]);
        let code = [77, 3][self.round];
        let ends = self.lab.ask(f, &[code, 0, 0, 0], 4 * LIMIT) == End::Fault;
        let right = ends && self.lab.exited() == Some(code as i64) && self.lab.printed().is_empty();
        right.then_some(("exit", "ends the program with the code it is given"))
    }

    /// The start value of `rand`, known by what `rand` gives after it.
    fn seeds(&mut self, f: u64) -> Option<Named> {
        let rand = self.rand.filter(|_| self.windows)?;
        let seed = [1234u32, 99][self.round];
        self.begin([&[]; AREAS]);
        self.get(f, &[seed as u64, 0, 0, 0])?;
        let next = seed.wrapping_mul(214_013).wrapping_add(2_531_011) >> 16 & 0x7fff;
        (self.get(rand, &[0; 4]) == Some(next as u64)).then_some(("srand", ""))
    }

    /// Text with characters of the given size.
    fn wide(text: &[u8], unit: usize) -> Vec<u8> {
        text.iter().flat_map(|c| (*c as u32).to_le_bytes()[..unit].to_vec()).collect()
    }

    fn string(&self, l: Layout, at: u64, text: &[u8], unit: usize) -> Vec<u8> {
        l.short(self.word, at, text.len() as u64, &Self::wide(text, unit), unit)
    }

    fn read_string(&self, l: Layout, at: u64, unit: usize) -> Option<Vec<u8>> {
        let w = self.word as u64;
        let (size, place) = match l {
            Layout::Microsoft => {
                let (size, room) = (self.fetch(at + 16), self.fetch(at + 16 + w));
                (size, if room > (16 / unit - 1) as u64 { self.fetch(at) } else { at })
            }
            Layout::Gnu => (self.fetch(at + w), self.fetch(at)),
        };
        let b = self.lab.peek(place, (size.min(200) as usize + 1) * unit);
        let text: Vec<u8> = b.chunks(unit).map(|c| c[0]).collect();
        (Self::wide(&text, unit) == b && text.len() as u64 == size + 1 && text.last() == Some(&0))
            .then(|| text[..size as usize].to_vec())
    }

    fn strings(&mut self, f: u64) {
        self.lab.first = if self.windows && self.word == 4 { &[reg::RCX] } else { &[] };
        let layouts: &[Layout] = if self.windows { &[Layout::Microsoft, Layout::Gnu] } else { &[Layout::Gnu] };
        for unit in [1, if self.windows { 2 } else { 4 }] {
            for l in layouts.iter().copied() {
                if !self.has(f) {
                    self.methods(f, l, unit)
                }
            }
        }
        self.lab.first = &[]
    }

    fn methods(&mut self, f: u64, l: Layout, unit: usize) {
        let [this, text, other, _] = self.lab.at;
        let class = if unit == 1 { "std::string" } else { "std::wstring" };
        let short = &class[5..];
        let all = b"and a text that needs memory of its own";
        let long = Self::wide(&[&all[..], b"\0"].concat(), unit);
        let object = self.string(l, this, b"abc", unit);
        let second = self.string(l, other, b" xYz\t", unit);
        let odd = vec![0x5a; 32];
        let mut gives = |start: &[u8], args: &[u64]| -> Option<Vec<u8>> {
            self.begin([start, &long, &second, b""]);
            self.get(f, args)?;
            let kept = self.lab.peek(text, long.len()) == long && self.lab.peek(other, second.len()) == second;
            self.read_string(l, this, unit).filter(|_| kept)
        };
        let both = [&b"abc"[..], all].concat();
        let whole = gives(&object, &[this, text, all.len() as u64]);
        let part = whole.as_ref().filter(|t| **t == both || *t == all).and_then(|_| gives(&object, &[this, text, 5]));
        let mut makes = |args: &[u64], want: &[u8]| gives(&odd, args).as_deref() == Some(want);
        let (method, what, args) = match part.as_deref() {
            Some(b"abcand a") => ("append", "adds text of a given length to a string", "SDL"),
            Some(b"and a") if makes(&[this, text, 5], b"and a") => {
                (short, "makes a string from text of a given length", "SDL")
            }
            Some(b"and a") => ("assign", "sets a string to text of a given length", "SDL"),
            Some(t) if t == all && makes(&[this, text, 5], all) => (short, "makes a string from terminated text", "ST"),
            Some(t) if t == all => ("assign", "sets a string to terminated text", "ST"),
            Some(t) if t == both => ("append", "adds terminated text to a string", "ST"),
            Some(_) => return,
            None => match gives(&object, &[this, other]).as_deref() {
                Some(b" xYz\t") => match gives(&odd, &[this, other]).as_deref() {
                    Some(b" xYz\t") => (short, "makes a string from another one", "SS"),
                    _ => ("assign", "sets a string to another one", "SS"),
                },
                _ if gives(&object, &[this, b'Q' as u64]).as_deref() == Some(b"abcQ")
                    && gives(&object, &[this, b'z' as u64]).as_deref() == Some(b"abcz") =>
                {
                    ("push_back", "adds a character to a string", "Sc")
                }
                _ => return self.frees(f, l, unit, class),
            },
        };
        if args == "SS" && !self.copies(f, l, unit) {
            return;
        }
        let args = if unit > 1 { "S" } else { args };
        self.told.push(Told { at: f, name: format!("{class}::{method}"), what, calls: 2, args })
    }

    /// Whether a long text gets memory of its own, instead of the pointer being taken over.
    fn copies(&mut self, f: u64, l: Layout, unit: usize) -> bool {
        let [this, text, other, _] = self.lab.at;
        let words = b"a text that is longer than the object itself";
        let source = self.long_string(l, text, words.len() as u64, 60);
        self.begin([b"", &Self::wide(&[&words[..], b"\0"].concat(), unit), &source, b""]);
        let empty = self.string(l, this, b"", unit);
        self.lab.poke(this, &empty);
        self.get(f, &[this, other]).is_some()
            && self.read_string(l, this, unit).as_deref() == Some(&words[..])
            && self.fetch(this) != text
    }

    fn long_string(&self, l: Layout, at: u64, size: u64, room: u64) -> Vec<u8> {
        l.long(self.word, at, size, room)
    }

    fn frees(&mut self, f: u64, l: Layout, unit: usize, class: &str) {
        let (Some(malloc), Some(_)) = (self.malloc, self.free) else { return };
        let this = self.lab.at[0];
        // a second string behind the first one is not its business, and a short text is no pointer
        for short in [false, true] {
            self.begin([&[]; AREAS]);
            let Some(p) = self.plain(malloc, &[100]) else { return };
            let Some(q) = self.plain(malloc, &[100]) else { return };
            self.lab.poke(p, &Self::wide(b"some text", unit));
            let room = (100 / unit - 1) as u64;
            let object = match (short, l) {
                (false, _) => self.long_string(l, p, 9, room),
                (true, Layout::Microsoft) => self.long_string(l, p, 5, (16 / unit - 1) as u64),
                (true, Layout::Gnu) => self.string(l, this, b"abc", unit),
            };
            self.lab.poke(this, &[object.clone(), self.long_string(l, q, 9, room)].concat());
            if self.get(f, &[this, 0, 0, 0]).is_none() {
                return;
            }
            let after = self.lab.peek(this, object.len());
            let again: Vec<u64> = (0..12).filter_map(|_| self.plain(malloc, &[100])).collect();
            let quiet = after == object || self.read_string(l, this, unit).as_deref() == Some(b"");
            if again.contains(&p) == short || again.contains(&q) || !quiet {
                return;
            }
        }
        let name = format!("{class}::~{}", &class[5..]);
        self.told.push(Told { at: f, name, what: "frees the memory of a string", calls: 2, args: "S" })
    }
}
