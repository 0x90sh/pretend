//! Metadata of .NET files (ECMA-335, partition II) and the disassembly of their methods (partition
//! III). Files are often tampered with, so every value read may be wrong; a wrong one only costs a
//! name.

use crate::say::text;

const MOST_ROWS: usize = 1 << 22;
const MOST_NAMES: usize = 128 << 20;
const MOST_TYPES: u32 = 300;

pub struct Meta {
    data: Vec<u8>,
    strings: (usize, usize),
    user: (usize, usize),
    blobs: (usize, usize),
    tables: [Table; 0x2d],
    pub main: u32,
    pub methods: Vec<Method>,
}

#[derive(Clone, Copy, Default)]
struct Table {
    at: usize,
    rows: usize,
    size: usize,
    cols: [u8; 9],
}

#[derive(Clone, Debug)]
pub struct Method {
    pub rva: u32,
    pub name: String,
    sig: usize,
    pub of_object: bool,
    pub of_value: bool,
}

const TYPE_REF: usize = 1;
const TYPE_DEF: usize = 2;
const FIELD: usize = 4;
const METHOD: usize = 6;
const PARAM: usize = 8;
const MEMBER_REF: usize = 10;
const ALONE_SIG: usize = 17;
const CLASS_LAYOUT: usize = 15;
const FIELD_RVA: usize = 29;
const MODULE_REF: usize = 26;
const TYPE_SPEC: usize = 27;
const IMPL_MAP: usize = 28;
const ASSEMBLY_REF: usize = 35;
const FILE: usize = 38;
const NESTED: usize = 41;
const METHOD_SPEC: usize = 43;

/// The columns of every table: a digit is an integer of that many bytes, `S` a string, `G` a GUID,
/// `B` a blob, `#xx` a row of table xx (hex) and a lowercase letter a coded index, see `CODED`.
const COLUMNS: [&str; 0x2d] = [
    "2 S G G G",
    "r S S",
    "4 S S t #04 #06",
    "#04",
    "2 S B",
    "#06",
    "4 2 2 S B #08",
    "#08",
    "2 2 S",
    "#02 t",
    "p S B",
    "2 c B",
    "a y B",
    "m B",
    "2 d B",
    "2 4 #02",
    "4 #04",
    "B",
    "#02 #14",
    "#14",
    "2 S t",
    "#02 #17",
    "#17",
    "2 S B",
    "2 #06 s",
    "#02 o o",
    "S",
    "B",
    "2 f S #1a",
    "4 #04",
    "4 4",
    "4",
    "4 2 2 2 2 4 B S S",
    "4",
    "4 4 4",
    "2 2 2 2 4 B S S B",
    "4 #23",
    "4 4 4 #23",
    "4 S B",
    "4 4 S S i",
    "4 4 S i",
    "#02 #02",
    "2 2 g S",
    "o B",
    "#2a t",
];

const NONE: u8 = 0xff;
const CODED: [(u8, u32, &[u8]); 13] = [
    (b't', 2, &[2, 1, 27]),
    (b'c', 2, &[4, 8, 23]),
    (b'a', 5, &[6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43]),
    (b'm', 1, &[4, 8]),
    (b'd', 2, &[2, 6, 32]),
    (b'p', 3, &[2, 1, 26, 6, 27]),
    (b's', 1, &[20, 23]),
    (b'o', 1, &[6, 10]),
    (b'f', 1, &[4, 6]),
    (b'i', 2, &[38, 35, 39]),
    (b'y', 3, &[NONE, NONE, 6, 10, NONE]),
    (b'r', 2, &[0, 26, 35, 1]),
    (b'g', 1, &[2, 6]),
];

fn coded(k: u8) -> (u32, &'static [u8]) {
    CODED.iter().find(|c| c.0 == k).map_or((0, &[]), |c| (c.1, c.2))
}

fn num(d: &[u8], at: usize, n: usize) -> usize {
    at.checked_add(n).and_then(|e| d.get(at..e)).map_or(0, |b| b.iter().rev().fold(0, |a, x| a << 8 | *x as usize))
}

impl Meta {
    pub fn read(data: &[u8], cli: usize, place: impl Fn(u32) -> Option<usize>) -> Option<Meta> {
        let root = place(num(data, cli + 8, 4) as u32)?;
        let size = num(data, cli + 12, 4);
        let token = num(data, cli + 20, 4);
        // with COMIMAGE_FLAGS_NATIVE_ENTRYPOINT the field is an address, not a token
        let main =
            if num(data, cli + 16, 4) & 0x10 == 0 && token >> 24 == METHOD { token as u32 & 0xff_ffff } else { 0 };
        let end = root.saturating_add(size.max(0x100)).min(data.len());
        Meta::parse(data.get(root..end)?.to_vec(), main)
    }

    pub fn parse(data: Vec<u8>, main: u32) -> Option<Meta> {
        if data.get(..4)? != b"BSJB" {
            return None;
        }
        let version = num(&data, 12, 4).min(256);
        let mut at = 16 + version + 4;
        let n = num(&data, 16 + version + 2, 2).min(64);
        let (mut strings, mut user, mut blobs, mut rows) = ((0, 0), (0, 0), (0, 0), None);
        for _ in 0..n {
            let (off, len) = (num(&data, at, 4), num(&data, at + 4, 4));
            let name = data.get(at + 8..)?;
            let k = name.iter().take(32).position(|c| *c == 0)?;
            match &name[..k] {
                b"#Strings" => strings = (off, len),
                b"#US" => user = (off, len),
                b"#Blob" => blobs = (off, len),
                b"#~" | b"#-" => rows = Some(off),
                _ => {}
            }
            at += 8 + (k + 4 & !3);
        }
        let t = rows?;
        let heaps = num(&data, t + 6, 1);
        let valid = num(&data, t + 8, 8) as u64;
        let mut at = t + 24;
        let mut tables = [Table::default(); 0x2d];
        for i in (0..64).filter(|i| valid >> i & 1 == 1) {
            let n = num(&data, at, 4);
            at += 4;
            tables.get_mut(i as usize)?.rows = if n < MOST_ROWS { n } else { return None };
        }
        // the extra-data flag, which obfuscators set: four more bytes follow
        if heaps & 0x40 != 0 {
            at += 4
        }
        let count = tables.map(|t| t.rows);
        let wide = |b: usize| if heaps >> b & 1 == 1 { 4 } else { 2 };
        for (i, t) in tables.iter_mut().enumerate() {
            for (c, k) in t.cols.iter_mut().zip(COLUMNS[i].split(' ')) {
                *c = match k.as_bytes()[0] {
                    b'0'..=b'9' => k.as_bytes()[0] - b'0',
                    b'S' => wide(0),
                    b'G' => wide(1),
                    b'B' => wide(2),
                    b'#' => {
                        let n = usize::from_str_radix(&k[1..], 16).unwrap();
                        if count[n] > 0xffff {
                            4
                        } else {
                            2
                        }
                    }
                    k => {
                        let (bits, of) = coded(k);
                        let most = of.iter().map(|x| count.get(*x as usize).copied().unwrap_or(0)).max().unwrap_or(0);
                        if most >= 1 << (16 - bits) {
                            4
                        } else {
                            2
                        }
                    }
                }
            }
            t.size = t.cols.iter().map(|c| *c as usize).sum();
            t.at = at;
            at = at.saturating_add(t.size * t.rows);
            t.rows = t.rows.min(data.len().saturating_sub(t.at) / t.size);
        }
        let mut m = Meta { data, strings, user, blobs, tables, main, methods: vec![] };
        m.list();
        Some(m)
    }

    pub fn file(&self) -> String {
        self.string(self.cell(0, 1, 1))
    }

    pub fn raw(&self) -> &[u8] {
        &self.data
    }

    pub fn bytes(&self) -> usize {
        self.data.len() + self.methods.iter().map(|m| m.name.len() + 80).sum::<usize>()
    }

    fn cell(&self, table: usize, row: usize, col: usize) -> usize {
        let t = &self.tables[table];
        if row == 0 || row > t.rows {
            return 0;
        }
        let at = t.at + (row - 1) * t.size + t.cols[..col].iter().map(|c| *c as usize).sum::<usize>();
        num(&self.data, at, t.cols[col] as usize)
    }

    fn string(&self, at: usize) -> String {
        if at >= self.strings.1 {
            return String::new();
        }
        let from = self.strings.0.saturating_add(at);
        let b = self.data.get(from..self.data.len().min(from.saturating_add(400))).unwrap_or(&[]);
        let k = b.iter().position(|c| *c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..k])
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || "_.<>`$@|=-,[]{}+".contains(c) && c.is_ascii() {
                    c.to_string()
                } else {
                    format!("\\u{:04x}", c as u32)
                }
            })
            .collect()
    }

    fn piece(&self, heap: (usize, usize), at: usize) -> &[u8] {
        if at >= heap.1 {
            return &[];
        }
        let mut p = heap.0.saturating_add(at);
        let n = packed(&self.data, &mut p);
        self.data.get(p..p.saturating_add(n)).unwrap_or(&[])
    }

    fn list(&mut self) {
        let n = self.tables[METHOD].rows;
        let mut v: Vec<Method> = Vec::with_capacity(n.min(1 << 16));
        let types = self.tables[TYPE_DEF].rows;
        let mut outer = std::collections::HashMap::new();
        for i in 1..=self.tables[NESTED].rows {
            outer.insert(self.cell(NESTED, i, 0), self.cell(NESTED, i, 1));
        }
        let name = |mut t: usize| {
            let mut s = self.type_def(t);
            for _ in 0..16 {
                match outer.get(&t) {
                    Some(o) => {
                        s = format!("{}.{s}", self.type_def(*o));
                        t = *o
                    }
                    None => break,
                }
            }
            s
        };
        let mut t = 0;
        let (mut of, mut value) = (String::new(), false);
        let mut room = MOST_NAMES;
        for i in 1..=n {
            while t < types && self.cell(TYPE_DEF, t + 1, 5) <= i {
                t += 1;
                if t == types || self.cell(TYPE_DEF, t + 1, 5) > i {
                    of = name(t);
                    let up = self.cell(TYPE_DEF, t, 3);
                    value = match up & 3 {
                        0 if up >> 2 != 0 => name(up >> 2) == "System.ValueType",
                        1 => self.string(self.cell(TYPE_REF, up >> 2, 1)) == "ValueType",
                        _ => false,
                    }
                }
            }
            let own = self.string(self.cell(METHOD, i, 3));
            room = room.saturating_sub(of.len() + own.len() + 60);
            let full = match () {
                _ if room == 0 => format!("method {i}"),
                _ if of.is_empty() || of == "<Module>" => own,
                _ => format!("{of}.{own}"),
            };
            v.push(Method {
                rva: self.cell(METHOD, i, 0) as u32,
                name: full,
                sig: self.cell(METHOD, i, 4),
                of_object: self.cell(METHOD, i, 2) & 0x10 == 0,
                of_value: value,
            });
        }
        self.methods = v
    }

    fn type_def(&self, row: usize) -> String {
        join(self.string(self.cell(TYPE_DEF, row, 2)), self.string(self.cell(TYPE_DEF, row, 1)))
    }

    fn type_ref(&self, row: usize, deep: u32) -> String {
        let s = join(self.string(self.cell(TYPE_REF, row, 2)), self.string(self.cell(TYPE_REF, row, 1)));
        let scope = self.cell(TYPE_REF, row, 0);
        if scope & 3 == 3 && deep < 8 {
            return format!("{}.{s}", self.type_ref(scope >> 2, deep + 1));
        }
        s
    }

    /// `left` bounds how many types may still be named, since they can nest in a cycle.
    fn type_of(&self, table: usize, row: usize, left: &mut u32) -> String {
        match table {
            TYPE_DEF => self.type_def(row),
            TYPE_REF => self.type_ref(row, 0),
            TYPE_SPEC => {
                let b = self.piece(self.blobs, self.cell(TYPE_SPEC, row, 0));
                self.kind(b, &mut 0, left)
            }
            _ => "?".into(),
        }
    }

    pub fn type_name(&self, row: usize) -> Option<String> {
        (1..=self.tables[TYPE_DEF].rows).contains(&row).then(|| self.type_def(row))
    }

    /// The numbers of the entries that a type or method has in another table: from its own number in a
    /// column to that of the next row.
    fn entries(&self, table: usize, row: usize, col: usize, of: usize) -> std::ops::Range<usize> {
        let end = if row < self.tables[table].rows { self.cell(table, row + 1, col) } else { self.tables[of].rows + 1 };
        self.cell(table, row, col).max(1)..end.min(self.tables[of].rows + 1)
    }

    pub fn fields_of(&self, row: usize) -> std::ops::Range<usize> {
        self.entries(TYPE_DEF, row, 4, FIELD)
    }

    /// Name and type of a field, and whether it is static.
    pub fn field(&self, row: usize) -> Option<(String, String, bool)> {
        (1..=self.tables[FIELD].rows).contains(&row).then_some(())?;
        let b = self.piece(self.blobs, self.cell(FIELD, row, 2));
        let kind = self.kind(b, &mut 1, &mut { MOST_TYPES });
        Some((self.string(self.cell(FIELD, row, 1)), kind, self.cell(FIELD, row, 0) & 0x10 != 0))
    }

    /// The names of the parameters of a method, given by its index.
    pub fn parameters(&self, method: usize) -> Vec<String> {
        let mut v = vec![];
        for p in self.entries(METHOD, method + 1, 5, PARAM).take(64) {
            let n = self.cell(PARAM, p, 1);
            if (1..=64).contains(&n) {
                v.resize(v.len().max(n), String::new());
                v[n - 1] = self.string(self.cell(PARAM, p, 2))
            }
        }
        v
    }

    pub fn exception(&self, row: usize) -> Option<String> {
        let (name, mut row) = (self.type_name(row)?, row);
        for _ in 0..12 {
            let up = self.cell(TYPE_DEF, row, 3);
            let base = self.type_of(*coded(b't').1.get(up & 3)? as usize, up >> 2, &mut 1);
            if base.ends_with("Exception") {
                return Some(name);
            }
            if up & 3 != 0 {
                return None;
            }
            row = up >> 2
        }
        None
    }

    pub fn kinds(&self, m: &Method) -> Option<(Vec<String>, String, bool)> {
        let b = self.piece(self.blobs, m.sig);
        let (mut p, left) = (0, &mut { MOST_TYPES });
        let how = next(b, &mut p);
        if how & 0xf == 6 {
            return None;
        }
        let general = how & 0x10 != 0;
        if general {
            packed(b, &mut p);
        }
        let n = packed(b, &mut p).min(64);
        let mut one = |p: &mut usize| {
            let value = b.get(*p) == Some(&17);
            let k = self.kind(b, p, left);
            if value {
                format!("struct {k}")
            } else {
                k
            }
        };
        let back = one(&mut p);
        Some(((0..n).map(|_| one(&mut p)).collect(), back, general))
    }

    pub fn uses(&self, name: &str) -> bool {
        let (space, own) = name.rsplit_once('.').unwrap_or(("", name));
        (1..=self.tables[TYPE_REF].rows)
            .any(|i| self.string(self.cell(TYPE_REF, i, 1)) == own && self.string(self.cell(TYPE_REF, i, 2)) == space)
    }

    pub fn instance(&self, b: &[u8]) -> Option<(usize, String, usize)> {
        let (mut p, left) = (0, &mut { MOST_TYPES });
        let how = packed(b, &mut p);
        if how & (0x80 | 0x10 | 8) != 0 {
            return None;
        }
        let of = if how & 0x40 != 0 { self.kind(b, &mut p, left) } else { String::new() };
        let i = packed(b, &mut p);
        let mut v = vec![];
        if how & 4 != 0 {
            for _ in 0..packed(b, &mut p).min(32) {
                v.push(self.kind(b, &mut p, left))
            }
        }
        if how & 0x20 != 0 {
            self.kind(b, &mut p, left);
        }
        let of = of.split_once('<').map_or(String::new(), |o| format!("<{}", o.1));
        let own = if v.is_empty() { String::new() } else { format!("<{}>", v.join(", ")) };
        (i > 0 && i <= self.methods.len() && *left > 0).then_some((i - 1, if own.is_empty() { of } else { own }, p))
    }

    fn signature(&self, at: usize) -> String {
        let b = self.piece(self.blobs, at);
        let mut p = 0;
        let left = &mut { MOST_TYPES };
        let how = next(b, &mut p);
        if how & 0xf == 6 {
            return format!(" : {}", self.kind(b, &mut p, left));
        }
        if how & 0x10 != 0 {
            packed(b, &mut p);
        }
        let n = packed(b, &mut p).min(64);
        let back = self.kind(b, &mut p, left);
        let mut v = vec![];
        for _ in 0..n {
            if p >= b.len() {
                break;
            }
            v.push(self.kind(b, &mut p, left))
        }
        format!("({}){}", v.join(", "), if back == "void" { String::new() } else { format!(" : {back}") })
    }

    pub fn signature_of(&self, m: &Method) -> String {
        self.signature(m.sig)
    }

    fn kind(&self, b: &[u8], p: &mut usize, left: &mut u32) -> String {
        if *left == 0 || *p >= b.len() {
            return "?".into();
        }
        *left -= 1;
        let k = next(b, p);
        let named = |p: &mut usize, left: &mut u32| {
            let t = packed(b, p);
            let of = [TYPE_DEF, TYPE_REF, TYPE_SPEC, 0][t & 3];
            self.type_of(of, t >> 2, left)
        };
        match k {
            1 => "void".into(),
            2 => "bool".into(),
            3 => "char".into(),
            4 => "int8".into(),
            5 => "uint8".into(),
            6 => "int16".into(),
            7 => "uint16".into(),
            8 => "int32".into(),
            9 => "uint32".into(),
            10 => "int64".into(),
            11 => "uint64".into(),
            12 => "float32".into(),
            13 => "float64".into(),
            14 => "string".into(),
            15 => self.kind(b, p, left) + "*",
            16 => self.kind(b, p, left) + "&",
            17 | 18 => named(p, left),
            19 => format!("!{}", packed(b, p)),
            20 => {
                let t = self.kind(b, p, left);
                let rank = packed(b, p);
                for _ in 0..2 {
                    for _ in 0..packed(b, p).min(64) {
                        packed(b, p);
                    }
                }
                format!("{t}[{}]", ",".repeat(rank.clamp(1, 32) - 1))
            }
            21 => {
                next(b, p);
                let t = named(p, left);
                let n = packed(b, p).min(32);
                let v: Vec<String> = (0..n).map(|_| self.kind(b, p, left)).collect();
                format!("{}<{}>", t.split('`').next().unwrap_or(""), v.join(", "))
            }
            22 => "typedref".into(),
            24 => "native int".into(),
            25 => "native uint".into(),
            27 => "function".into(),
            // ELEMENT_TYPE_*_ZAPSIG, only found in ready-to-run images
            0x3e => "class".into(),
            0x3d => self.kind(b, p, left),
            0x3f => {
                packed(b, p);
                self.kind(b, p, left);
                "type".into()
            }
            28 => "object".into(),
            29 => self.kind(b, p, left) + "[]",
            30 => format!("!!{}", packed(b, p)),
            31 | 32 => {
                packed(b, p);
                self.kind(b, p, left)
            }
            0x41 | 0x45 => self.kind(b, p, left),
            _ => "?".into(),
        }
    }

    fn token(&self, t: u32, long: bool) -> String {
        let (table, row) = (t as usize >> 24, t as usize & 0xff_ffff);
        let more = |at: usize| if long { self.signature(at) } else { String::new() };
        match table {
            0x70 => {
                let b = self.piece(self.user, row);
                let s: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                let s = String::from_utf16_lossy(&s);
                if s.is_ascii() {
                    text(s.as_bytes(), 200)
                } else {
                    format!("{:?}", s.chars().take(200).collect::<String>())
                }
            }
            METHOD => match self.methods.get(row.wrapping_sub(1)) {
                Some(m) => m.name.clone() + &more(m.sig) + &self.native(row),
                None => format!("method {t:#x}"),
            },
            FIELD => {
                let types = self.tables[TYPE_DEF].rows;
                let (mut a, mut b) = (1, types + 1);
                while a < b {
                    let k = (a + b) / 2;
                    if self.cell(TYPE_DEF, k, 4) <= row {
                        a = k + 1
                    } else {
                        b = k
                    }
                }
                format!("{}.{}", self.type_def(a - 1), self.string(self.cell(FIELD, row, 1)))
            }
            MEMBER_REF => {
                let p = self.cell(MEMBER_REF, row, 0);
                let of = [TYPE_DEF, TYPE_REF, MODULE_REF, METHOD, TYPE_SPEC][(p & 7).min(4)];
                let owner = match of {
                    METHOD => self.methods.get((p >> 3).wrapping_sub(1)).map_or(String::new(), |m| m.name.clone()),
                    MODULE_REF => self.string(self.cell(MODULE_REF, p >> 3, 0)),
                    _ => self.type_of(of, p >> 3, &mut { MOST_TYPES }),
                };
                format!("{owner}.{}{}", self.string(self.cell(MEMBER_REF, row, 1)), more(self.cell(MEMBER_REF, row, 2)))
            }
            METHOD_SPEC => {
                let m = self.cell(METHOD_SPEC, row, 0);
                let of = if m & 1 == 0 { METHOD } else { MEMBER_REF };
                self.token((of << 24 | m >> 1) as u32, long)
            }
            TYPE_DEF | TYPE_REF | TYPE_SPEC => self.type_of(table, row, &mut { MOST_TYPES }),
            ALONE_SIG => format!("function{}", self.signature(self.cell(ALONE_SIG, row, 0))),
            _ => format!("{t:#x}"),
        }
    }

    fn data(&self, field: usize) -> Option<(u32, usize)> {
        let row = (1..=self.tables[FIELD_RVA].rows).find(|i| self.cell(FIELD_RVA, *i, 1) == field)?;
        let sig = self.piece(self.blobs, self.cell(FIELD, field, 2));
        let size = match sig.get(1)? {
            0x2 | 0x4 | 0x5 => 1,
            0x3 | 0x6 | 0x7 => 2,
            0x8 | 0x9 | 0xc => 4,
            0xa | 0xb | 0xd => 8,
            0x11 => {
                let of = packed(sig, &mut 2) >> 2;
                let l = (1..=self.tables[CLASS_LAYOUT].rows).find(|i| self.cell(CLASS_LAYOUT, *i, 2) == of)?;
                self.cell(CLASS_LAYOUT, l, 1)
            }
            _ => return None,
        };
        Some((self.cell(FIELD_RVA, row, 0) as u32, size))
    }

    fn native(&self, method: usize) -> String {
        let row = (1..=self.tables[IMPL_MAP].rows).find(|i| self.cell(IMPL_MAP, *i, 1) == (method << 1 | 1));
        row.map_or(String::new(), |i| {
            format!(
                "   = {}!{}",
                self.string(self.cell(MODULE_REF, self.cell(IMPL_MAP, i, 3), 0)),
                self.string(self.cell(IMPL_MAP, i, 2))
            )
        })
    }

    pub fn needs(&self) -> Vec<String> {
        (1..=self.tables[ASSEMBLY_REF].rows.min(200))
            .map(|i| {
                format!(
                    "{} {}.{}.{}.{}",
                    self.string(self.cell(ASSEMBLY_REF, i, 6)),
                    self.cell(ASSEMBLY_REF, i, 0),
                    self.cell(ASSEMBLY_REF, i, 1),
                    self.cell(ASSEMBLY_REF, i, 2),
                    self.cell(ASSEMBLY_REF, i, 3)
                )
            })
            .collect()
    }

    pub fn libraries(&self) -> (Vec<String>, Vec<String>) {
        let name = |at: usize| {
            let b = self.data.get(self.strings.0.saturating_add(at)..).filter(|_| at < self.strings.1).unwrap_or(&[]);
            String::from_utf8_lossy(b.iter().take(400).position(|c| *c == 0).map_or(&[], |n| &b[..n])).into_owned()
        };
        let all = |table: usize, col: usize| {
            (1..=self.tables[table].rows.min(5000))
                .map(|i| name(self.cell(table, i, col)))
                .filter(|n| !n.is_empty())
                .collect::<Vec<_>>()
        };
        (all(ASSEMBLY_REF, 6), [all(MODULE_REF, 0), all(FILE, 1)].concat())
    }

    pub fn code(&self, b: &[u8], data: &mut dyn FnMut(u32, usize) -> String) -> Vec<(u32, String)> {
        let mut v = vec![];
        let mut p = 0;
        while p < b.len() {
            let at = p;
            let mut op = next(b, &mut p) as usize;
            let row = if op == 0xfe {
                op = next(b, &mut p) as usize;
                TWO.get(op)
            } else {
                ONE.get(op)
            };
            let Some(name) = row.filter(|n| !n.is_empty()) else {
                v.push((at as u32, format!("not an instruction, byte {:#04x}", b[at])));
                continue;
            };
            let (name, how) = name.split_once(' ').unwrap_or((name, ""));
            let mut take = |n: usize| {
                let x = num(b, p, n) as u64;
                p += n;
                x
            };
            let t = match how {
                "" => name.to_string(),
                "u1" => format!("{name} {}", take(1)),
                "u2" => format!("{name} {}", take(2)),
                "i1" => format!("{name} {}", take(1) as i8),
                "i4" => {
                    let x = take(4) as i32;
                    if (-255..256).contains(&x) {
                        format!("{name} {x}")
                    } else {
                        format!("{name} {x}   ; {x:#x}")
                    }
                }
                "i8" => format!("{name} {:#x}", take(8)),
                "r4" => format!("{name} {}", f32::from_bits(take(4) as u32)),
                "r8" => format!("{name} {}", f64::from_bits(take(8))),
                "b1" => {
                    let x = take(1) as i8 as i64;
                    format!("{name} IL_{:04x}", p as i64 + x)
                }
                "b4" => {
                    let x = take(4) as i32 as i64;
                    format!("{name} IL_{:04x}", p as i64 + x)
                }
                "t" => {
                    let t = take(4) as u32;
                    let more = if t >> 24 == FIELD as u32 { self.data(t as usize & 0xff_ffff) } else { None };
                    let more = more.map_or(String::new(), |(at, n)| format!("   ; {}", data(at, n)));
                    format!(
                        "{name} {}{more}",
                        self.token(t, matches!(name, "call" | "callvirt" | "newobj" | "calli" | "ldftn"))
                    )
                }
                _ => {
                    let n = take(4) as usize;
                    let end = p.saturating_add(n.saturating_mul(4));
                    let to: Vec<String> = (0..n.min(200))
                        .map(|i| format!("IL_{:04x}", end as i64 + num(b, p + 4 * i, 4) as i32 as i64))
                        .collect();
                    p = end;
                    format!("{name} {}{}", to.join(" "), if n > 200 { " ..." } else { "" })
                }
            };
            v.push((at as u32, t))
        }
        v
    }

    pub fn body(&self, d: &[u8], at: usize) -> Option<(usize, usize, Vec<String>)> {
        let first = num(d, at, 1);
        if first & 3 == 2 {
            return Some((at + 1, first >> 2, vec![]));
        }
        if first & 3 != 3 {
            return None;
        }
        let n = num(d, at + 4, 4);
        let code = at + 12;
        let mut guards = vec![];
        if first & 8 != 0 {
            let mut p = code.saturating_add(n).checked_next_multiple_of(4)?;
            for _ in 0..8 {
                let kind = num(d, p, 1);
                let fat = kind & 0x40 != 0;
                let len = if fat { num(d, p + 1, 3) } else { num(d, p + 1, 1) };
                if kind & 0x3f == 1 {
                    let one = if fat { 24 } else { 12 };
                    for i in 0..(len / one).min(500) {
                        let q = p + 4 + i * one;
                        let w = |k: usize| {
                            if fat {
                                num(d, q + 4 * k, 4)
                            } else {
                                num(d, q + [0, 2, 4, 5, 7, 8][k], [2, 2, 1, 2, 1, 4][k])
                            }
                        };
                        let what = match w(0) & 7 {
                            0 => format!("catch {}", self.token(w(5) as u32, false)),
                            1 => format!("when IL_{:04x}, catch", w(5)),
                            2 => "finally".into(),
                            _ => "fault".into(),
                        };
                        guards.push(format!(
                            "try IL_{:04x} to IL_{:04x}, {what} IL_{:04x} to IL_{:04x}",
                            w(1),
                            w(1) + w(2),
                            w(3),
                            w(3) + w(4)
                        ))
                    }
                }
                if kind & 0x80 == 0 || len == 0 {
                    break;
                }
                p = p.saturating_add(len)
            }
        }
        Some((code, n, guards))
    }
}

fn join(space: String, name: String) -> String {
    if space.is_empty() {
        name
    } else {
        format!("{space}.{name}")
    }
}

fn next(b: &[u8], p: &mut usize) -> u8 {
    *p += 1;
    b.get(*p - 1).copied().unwrap_or(0)
}

fn packed(b: &[u8], p: &mut usize) -> usize {
    let x = next(b, p) as usize;
    if x & 0x80 == 0 {
        return x;
    }
    if x & 0x40 == 0 {
        return (x & 0x3f) << 8 | next(b, p) as usize;
    }
    let mut v = x & 0x1f;
    for _ in 0..3 {
        v = v << 8 | next(b, p) as usize
    }
    v
}

/// One-byte opcodes. The operand follows the name: a digit for its size, `b` for a branch target,
/// `t` for a token.
#[rustfmt::skip]
const ONE: [&str; 0xe1] = [
    "nop", "break", "ldarg.0", "ldarg.1", "ldarg.2", "ldarg.3", "ldloc.0", "ldloc.1", "ldloc.2", "ldloc.3",
    "stloc.0", "stloc.1", "stloc.2", "stloc.3", "ldarg.s u1", "ldarga.s u1", "starg.s u1", "ldloc.s u1", "ldloca.s u1", "stloc.s u1",
    "ldnull", "ldc.i4.m1", "ldc.i4.0", "ldc.i4.1", "ldc.i4.2", "ldc.i4.3", "ldc.i4.4", "ldc.i4.5", "ldc.i4.6", "ldc.i4.7",
    "ldc.i4.8", "ldc.i4.s i1", "ldc.i4 i4", "ldc.i8 i8", "ldc.r4 r4", "ldc.r8 r8", "", "dup", "pop", "jmp t",
    "call t", "calli t", "ret", "br.s b1", "brfalse.s b1", "brtrue.s b1", "beq.s b1", "bge.s b1", "bgt.s b1", "ble.s b1",
    "blt.s b1", "bne.un.s b1", "bge.un.s b1", "bgt.un.s b1", "ble.un.s b1", "blt.un.s b1", "br b4", "brfalse b4", "brtrue b4", "beq b4",
    "bge b4", "bgt b4", "ble b4", "blt b4", "bne.un b4", "bge.un b4", "bgt.un b4", "ble.un b4", "blt.un b4", "switch s",
    "ldind.i1", "ldind.u1", "ldind.i2", "ldind.u2", "ldind.i4", "ldind.u4", "ldind.i8", "ldind.i", "ldind.r4", "ldind.r8",
    "ldind.ref", "stind.ref", "stind.i1", "stind.i2", "stind.i4", "stind.i8", "stind.r4", "stind.r8", "add", "sub",
    "mul", "div", "div.un", "rem", "rem.un", "and", "or", "xor", "shl", "shr",
    "shr.un", "neg", "not", "conv.i1", "conv.i2", "conv.i4", "conv.i8", "conv.r4", "conv.r8", "conv.u4",
    "conv.u8", "callvirt t", "cpobj t", "ldobj t", "ldstr t", "newobj t", "castclass t", "isinst t", "conv.r.un", "",
    "", "unbox t", "throw", "ldfld t", "ldflda t", "stfld t", "ldsfld t", "ldsflda t", "stsfld t", "stobj t",
    "conv.ovf.i1.un", "conv.ovf.i2.un", "conv.ovf.i4.un", "conv.ovf.i8.un", "conv.ovf.u1.un", "conv.ovf.u2.un", "conv.ovf.u4.un", "conv.ovf.u8.un", "conv.ovf.i.un", "conv.ovf.u.un",
    "box t", "newarr t", "ldlen", "ldelema t", "ldelem.i1", "ldelem.u1", "ldelem.i2", "ldelem.u2", "ldelem.i4", "ldelem.u4",
    "ldelem.i8", "ldelem.i", "ldelem.r4", "ldelem.r8", "ldelem.ref", "stelem.i", "stelem.i1", "stelem.i2", "stelem.i4", "stelem.i8",
    "stelem.r4", "stelem.r8", "stelem.ref", "ldelem t", "stelem t", "unbox.any t", "", "", "", "",
    "", "", "", "", "", "", "", "", "", "conv.ovf.i1",
    "conv.ovf.u1", "conv.ovf.i2", "conv.ovf.u2", "conv.ovf.i4", "conv.ovf.u4", "conv.ovf.i8", "conv.ovf.u8", "", "", "",
    "", "", "", "", "refanyval t", "ckfinite", "", "", "mkrefany t", "",
    "", "", "", "", "", "", "", "", "ldtoken t", "conv.u2",
    "conv.u1", "conv.i", "conv.ovf.i", "conv.ovf.u", "add.ovf", "add.ovf.un", "mul.ovf", "mul.ovf.un", "sub.ovf", "sub.ovf.un",
    "endfinally", "leave b4", "leave.s b1", "stind.i", "conv.u",
];

#[rustfmt::skip]
const TWO: [&str; 0x1f] = [
    "arglist", "ceq", "cgt", "cgt.un", "clt", "clt.un", "ldftn t", "ldvirtftn t", "", "ldarg u2",
    "ldarga u2", "starg u2", "ldloc u2", "ldloca u2", "stloc u2", "localloc", "", "endfilter", "unaligned. u1", "volatile.",
    "tail.", "initobj t", "constrained. t", "cpblk", "initblk", "no. u1", "rethrow", "", "sizeof t", "refanytype",
    "readonly.",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instructions_are_at_their_numbers() {
        for (n, s) in [
            (0x14, "ldnull"),
            (0x20, "ldc.i4 i4"),
            (0x2a, "ret"),
            (0x38, "br b4"),
            (0x45, "switch s"),
            (0x46, "ldind.i1"),
            (0x58, "add"),
            (0x61, "xor"),
            (0x6f, "callvirt t"),
            (0x72, "ldstr t"),
            (0x7e, "ldsfld t"),
            (0x8c, "box t"),
            (0x91, "ldelem.u1"),
            (0x9c, "stelem.i1"),
            (0xa5, "unbox.any t"),
            (0xb3, "conv.ovf.i1"),
            (0xc2, "refanyval t"),
            (0xd0, "ldtoken t"),
            (0xdc, "endfinally"),
            (0xe0, "conv.u"),
        ] {
            assert_eq!(ONE[n], s, "{n:#x}")
        }
        for (n, s) in [
            (1, "ceq"),
            (6, "ldftn t"),
            (0x0f, "localloc"),
            (0x11, "endfilter"),
            (0x15, "initobj t"),
            (0x1a, "rethrow"),
            (0x1e, "readonly."),
        ] {
            assert_eq!(TWO[n], s, "{n:#x}")
        }
    }

    #[test]
    fn rubbish_is_read_too() {
        let mut x = 0x1234_5678_9abc_def0u64;
        let mut roll = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..300 {
            let mut d = b"BSJB\x01\0\x01\0\0\0\0\0\x04\0\0\0v4\0\0\0\0\x04\0".to_vec();
            for (n, name) in
                [(0x60u32, &b"#~\0\0"[..]), (0x300, b"#Strings\0\0\0\0"), (0x500, b"#US\0"), (0x600, b"#Blob\0\0\0")]
            {
                d.extend(n.to_le_bytes());
                d.extend(0x200u32.to_le_bytes());
                d.extend(name)
            }
            d.resize(0x60 + 6, 0);
            d.extend([(roll() as u8) & 7, 0]);
            let has = roll() & roll() & 0x1fff_ffff_ffff | 0x46;
            d.extend(has.to_le_bytes());
            d.extend([0; 8]);
            for _ in 0..has.count_ones() {
                d.extend((roll() as u32 % if round % 3 == 0 { 100_000 } else { 9 }).to_le_bytes())
            }
            d.extend((0..0x700).map(|_| roll() as u8 & if round % 2 == 0 { 0xff } else { 7 }));
            let Some(m) = Meta::parse(d, 1) else { continue };
            let code: Vec<u8> = (0..400).map(|_| roll() as u8).collect();
            assert!(!m.code(&code, &mut |_, _| String::new()).is_empty());
            for i in 0..m.methods.len().min(20) {
                m.signature_of(&m.methods[i]);
            }
            for t in 0..0x2d {
                m.token(t << 24 | roll() as u32 & 7, true);
            }
            m.body(&code, roll() as usize % 300);
            m.needs();
            m.libraries();
        }
    }
}
