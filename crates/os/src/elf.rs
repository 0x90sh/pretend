//! ELF reader. Nothing in a file is trusted, so every access is bounds-checked.

use pretend_core::arch::kinds::{self, Kind};
use pretend_core::arch::Arch;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Segment {
    pub kind: u32,
    pub flags: u32,
    pub off: u64,
    pub addr: u64,
    pub real: u64,
    pub file: u64,
    pub mem: u64,
    pub align: u64,
}

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub addr: u64,
    pub off: u64,
    pub size: u64,
    pub link: u32,
    pub entry: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Symbol {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub func: bool,
    /// An IFUNC: the function selects the real one when the program starts.
    pub chooses: bool,
    pub short: bool,
    pub here: bool,
}

#[derive(Clone)]
pub struct Elf {
    pub data: Arc<Vec<u8>>,
    pub bits: u32,
    pub big: bool,
    pub machine: u16,
    pub flags: u32,
    /// 2 for a fixed address, 3 for position-independent.
    pub kind: u16,
    pub entry: u64,
    pub phoff: u64,
    pub phsize: u64,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
}

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_GNU_STACK: u32 = 0x6474_e551;

pub fn number(d: &[u8], big: bool, at: u64, n: usize) -> Option<u64> {
    let at = usize::try_from(at).ok()?;
    let b = d.get(at..at.checked_add(n)?)?;
    let mut v = [0u8; 8];
    if big {
        v[8 - n..].copy_from_slice(b);
        return Some(u64::from_be_bytes(v));
    }
    v[..n].copy_from_slice(b);
    Some(u64::from_le_bytes(v))
}

fn text(d: &[u8], at: u64, most: usize) -> String {
    let Some(b) = usize::try_from(at).ok().and_then(|a| d.get(a..)) else { return String::new() };
    let n = b.iter().take(most).position(|c| *c == 0).unwrap_or(0);
    String::from_utf8_lossy(&b[..n]).into_owned()
}

/// Budget for the tables of one file. They can overlap, so a small file could otherwise hold
/// billions of names.
struct Room {
    rows: u64,
    bytes: u64,
}

impl Elf {
    pub fn is_elf(d: &[u8]) -> bool {
        d.starts_with(b"\x7fELF")
    }

    pub fn parse(data: Arc<Vec<u8>>) -> Result<Elf, String> {
        let d = &data[..];
        if !Self::is_elf(d) {
            return Err("not an ELF file".into());
        }
        let bits = match d.get(4) {
            Some(1) => 32,
            Some(2) => 64,
            _ => return Err("ELF file with an unknown class".into()),
        };
        let big = match d.get(5) {
            Some(1) => false,
            Some(2) => true,
            _ => return Err("ELF file with an unknown byte order".into()),
        };
        let num = |d: &[u8], at: u64, n: usize| number(d, big, at, n);
        let w = bits as usize / 8;
        let wide = bits == 64;
        let cut = || "ELF file is truncated in its header".to_string();
        let h = |at64: u64, at32: u64, n: usize| num(d, if wide { at64 } else { at32 }, n).ok_or_else(cut);
        let machine = h(18, 18, 2)? as u16;
        let mut e = Elf {
            bits,
            big,
            machine,
            flags: h(48, 36, 4)? as u32,
            kind: h(16, 16, 2)? as u16,
            entry: h(24, 24, w)?,
            phoff: h(32, 28, w)?,
            phsize: h(54, 42, 2)?,
            segments: vec![],
            sections: vec![],
            data: data.clone(),
        };
        let count = h(56, 44, 2)?;
        if count > 0 && (e.phsize != if wide { 56 } else { 32 } || count * e.phsize > 65536) {
            return Err("the program header table of the ELF file has an invalid size".into());
        }
        for i in 0..count {
            let p = e.phoff.wrapping_add(i * e.phsize);
            let f = |at64: u64, at32: u64, n: usize| num(d, p.wrapping_add(if wide { at64 } else { at32 }), n);
            let seg = (|| {
                Some(Segment {
                    kind: f(0, 0, 4)? as u32,
                    flags: f(4, 24, 4)? as u32,
                    off: f(8, 4, w)?,
                    addr: f(16, 8, w)?,
                    real: f(24, 12, w)?,
                    file: f(32, 16, w)?,
                    mem: f(40, 20, w)?,
                    align: f(48, 28, w)?,
                })
            })();
            e.segments.push(seg.ok_or("ELF file is truncated in its program header table")?);
        }
        let (shoff, shsize, shnum, names) = (h(40, 32, w)?, h(58, 46, 2)?, h(60, 48, 2)?, h(62, 50, 2)?);
        for i in 0..if shoff == 0 { 0 } else { shnum } {
            let p = shoff.wrapping_add(i * shsize);
            let f = |at64: u64, at32: u64, n: usize| num(d, p.wrapping_add(if wide { at64 } else { at32 }), n);
            let Some(s) = (|| {
                Some(Section {
                    name: f(0, 0, 4)?.to_string(),
                    kind: f(4, 4, 4)? as u32,
                    flags: f(8, 8, w)?,
                    addr: f(16, 12, w)?,
                    off: f(24, 16, w)?,
                    size: f(32, 20, w)?,
                    link: f(40, 24, 4)? as u32,
                    entry: f(56, 36, w)?,
                })
            })() else {
                break;
            };
            e.sections.push(s);
        }
        if let Some(off) = e.sections.get(names as usize).map(|s| s.off) {
            for s in &mut e.sections {
                let at: u64 = s.name.parse().unwrap_or(0);
                s.name = text(d, off.wrapping_add(at), 256);
            }
        }
        Ok(e)
    }

    pub fn processor(&self) -> Result<&'static str, String> {
        let two = |wide: &'static str, narrow: &'static str| if self.bits == 64 { wide } else { narrow };
        Ok(match (self.machine, self.big) {
            (62 | 3, false) => two("x64", "x86"),
            (183, false) => "arm64",
            (183, true) => "arm64be",
            (40, false) => "arm",
            (40, true) => "armbe",
            (243, false) => two("riscv64", "riscv32"),
            (8, true) => two("mips64", "mips"),
            (8, false) => two("mips64el", "mipsel"),
            (20, true) => "ppc",
            (20, false) => "ppcel",
            (21, true) => "ppc64",
            (21, false) => "ppc64el",
            (2 | 18, true) => "sparc",
            (43, true) => "sparc64",
            (22, true) => "s390x",
            (4, true) => "m68k",
            (44, false) => "tricore",
            (n, _) => {
                return Err(match n {
                    15 => "PA-RISC".into(),
                    42 => "SuperH".into(),
                    50 => "Itanium".into(),
                    83 => "AVR".into(),
                    94 => "Xtensa".into(),
                    189 => "MicroBlaze".into(),
                    247 => "BPF".into(),
                    258 => "LoongArch".into(),
                    n => format!("an unknown processor (machine type {n})"),
                })
            }
        })
    }

    pub fn made_for(&self) -> Result<Kind, String> {
        use pretend_core::arch::mips::{feat, own};
        let name = match self.processor()? {
            // without the BE8 flag, code is big-endian as well
            "armbe" if self.flags & 0x80_0000 == 0 => "armbe32",
            "arm" if self.profile() == Some(b'M') => "cortexm",
            n => n,
        };
        let mut k = kinds::find(name).ok_or_else(|| name.to_string())?;
        if k.arch == Arch::Mips {
            let on = |yes: bool, f: u64| if yes { f } else { 0 };
            let r6 = matches!(self.flags >> 28, 9 | 10);
            k.feat |= on(r6, feat::R6) | on(self.flags & 0x400_0000 != 0, feat::MIPS16);
            // PT_MIPS_ABIFLAGS: 64 bit floating point registers
            let note = self.segments.iter().find(|s| s.kind == 0x7000_0003);
            if r6 || note.is_some_and(|s| matches!(number(&self.data, self.big, s.off.wrapping_add(7), 1), Some(6 | 7)))
            {
                k.mode |= own::FR
            }
            k.feat |= match self.flags >> 16 & 255 {
                0x91 => feat::VR54,
                0xa0 => feat::LOONGSON_E,
                0xa1 => feat::LOONGSON_F,
                _ => 0,
            }
        }
        Ok(k)
    }

    fn profile(&self) -> Option<u8> {
        let s = self.sections.iter().find(|s| s.kind == 0x7000_0003)?;
        let d = self.data.get(s.off as usize..s.off.checked_add(s.size)? as usize)?;
        let mut d = d.strip_prefix(b"A")?.get(4..)?.strip_prefix(b"aeabi\0\x01")?.get(4..)?;
        let mut num = || -> Option<u64> {
            let (mut v, mut n) = (0, 0);
            loop {
                let (b, rest) = d.split_first()?;
                d = rest;
                v |= (*b as u64 & 127) << n;
                n += 7;
                if b & 128 == 0 || n > 56 {
                    return Some(v);
                }
            }
        };
        loop {
            match num()? {
                7 => return Some(num()? as u8),
                t if t == 4 || t == 5 || t > 32 && t % 2 == 1 => while num()? != 0 {},
                32 => {
                    num()?;
                    while num()? != 0 {}
                }
                _ => {
                    num()?;
                }
            }
        }
    }

    pub fn for_linux(&self) -> bool {
        const PT_NOTE: u32 = 4;
        const PT_TLS: u32 = 7;
        let part = |s: &Segment| {
            self.data
                .get(s.off as usize..s.off.saturating_add(s.file).min(self.data.len() as u64) as usize)
                .unwrap_or(&[])
        };
        let has = |b: &[u8], w: &[u8]| b.windows(w.len()).any(|x| x == w);
        self.kind == 3
            || self.data.get(7) == Some(&3)
            || self.segments.iter().any(|s| match s.kind {
                PT_INTERP | PT_TLS => true,
                PT_NOTE => has(part(s), b"\x01\0\0\0GNU\0") || has(part(s), b"Go\0\0") || has(part(s), b"Android\0"),
                PT_LOAD => [b"/dev/null".as_slice(), b"/proc/", b"/bin/sh", b"/etc/"].iter().any(|w| has(part(s), w)),
                _ => false,
            })
    }

    pub fn interp(&self) -> Option<String> {
        let s = self.segments.iter().find(|s| s.kind == PT_INTERP)?;
        Some(text(&self.data, s.off, 4096)).filter(|t| !t.is_empty())
    }

    pub fn loads(&self) -> impl Iterator<Item = &Segment> {
        self.segments.iter().filter(|s| s.kind == PT_LOAD && s.mem > 0)
    }

    pub fn span(&self) -> Option<(u64, u64)> {
        let lo = self.loads().map(|s| s.addr & !4095).min()?;
        let ends = self.loads().map(|s| s.addr.checked_add(s.mem.max(s.file))?.checked_add(4095));
        let hi = ends.collect::<Option<Vec<_>>>()?.into_iter().max()? & !4095;
        (hi > lo).then_some((lo, hi))
    }

    pub fn file_off(&self, addr: u64) -> Option<u64> {
        let s = self.loads().find(|s| addr >= s.addr && addr - s.addr < s.file)?;
        (addr - s.addr).checked_add(s.off)
    }

    fn read_symbols(&self, off: u64, size: u64, names: u64, room: &mut Room, out: &mut Vec<Symbol>) {
        let d = &self.data[..];
        let (n, wide) = if self.bits == 64 { (24, true) } else { (16, false) };
        let there = size.min((d.len() as u64).saturating_sub(off)).div_ceil(n);
        for i in 0..there {
            if room.rows == 0 || room.bytes == 0 {
                return;
            }
            room.rows -= 1;
            let p = off + i * n;
            let f = |a: u64, b: u64, k| number(d, self.big, p + if wide { a } else { b }, k).unwrap_or(0);
            let info = f(4, 12, 1);
            let name = f(0, 0, 4);
            let kind = info & 15;
            if name == 0 || kind > 2 && kind != 10 {
                continue;
            }
            let name = text(d, names.saturating_add(name), 4096);
            if name.is_empty() {
                continue;
            }
            room.bytes = room.bytes.saturating_sub(name.len() as u64 + 64);
            let w = if wide { 8 } else { 4 };
            let (addr, func) = (f(8, 4, w), kind == 2 || kind == 10);
            let short = func
                && matches!(self.machine, 8 | 40)
                && (addr & 1 == 1 || self.machine == 8 && f(5, 13, 1) & 0x80 != 0);
            let mut size = f(16, 8, w);
            let mut addr = addr - (short && addr & 1 == 1) as u64;
            let later = f(5, 13, 1) >> 5 & 7;
            if func && self.machine == 21 && self.flags & 3 == 2 && (2..7).contains(&later) {
                let n = 1 << later;
                out.push(Symbol {
                    name: format!("{name}.far"),
                    addr,
                    size: n,
                    func,
                    chooses: false,
                    short,
                    here: f(6, 14, 2) != 0,
                });
                (addr, size) = (addr.wrapping_add(n), size.saturating_sub(n));
            }
            out.push(Symbol { name, addr, size, func, chooses: kind == 10, short, here: f(6, 14, 2) != 0 });
        }
    }

    pub fn symbols(&self) -> Vec<Symbol> {
        let mut v = vec![];
        let len = self.data.len() as u64;
        let mut room = Room { rows: (len / 16).min(8_000_000), bytes: (len * 8).min(256 << 20) };
        for s in self.sections.iter().filter(|s| s.kind == 2 || s.kind == 11) {
            if let Some(names) = self.sections.get(s.link as usize) {
                self.read_symbols(s.off, s.size, names.off, &mut room, &mut v)
            }
        }
        if v.is_empty() {
            self.dynamic_symbols(&mut room, &mut v)
        }
        v.sort_by(|a, b| (a.addr, &a.name).cmp(&(b.addr, &b.name)));
        v.dedup();
        v
    }

    pub fn dynamic(&self) -> Vec<(u64, u64)> {
        let Some(s) = self.segments.iter().find(|s| s.kind == PT_DYNAMIC) else { return vec![] };
        let w = self.bits as u64 / 8;
        (0..(s.file / (2 * w)).min(4096))
            .map_while(|i| {
                let p = s.off.checked_add(i * 2 * w)?;
                Some((
                    number(&self.data, self.big, p, w as usize)?,
                    number(&self.data, self.big, p.checked_add(w)?, w as usize)?,
                ))
            })
            .take_while(|(t, _)| *t != 0)
            .collect()
    }

    fn dynamic_symbols(&self, room: &mut Room, out: &mut Vec<Symbol>) {
        let dy = self.dynamic();
        let get = |t: u64| dy.iter().find(|(k, _)| *k == t).and_then(|(_, v)| self.file_off(*v));
        if let (Some(sym), Some(str)) = (get(6), get(5)) {
            // the number of symbols is not recorded, but the strings usually follow the table
            self.read_symbols(sym, str.saturating_sub(sym), str, room, out)
        }
    }

    pub fn needed(&self) -> Vec<String> {
        self.named(&[1])
    }

    pub fn folders(&self) -> Vec<String> {
        self.named(&[15, 29]).iter().flat_map(|t| t.split(':')).take(4096).map(String::from).collect()
    }

    fn named(&self, kinds: &[u64]) -> Vec<String> {
        let dy = self.dynamic();
        let Some(names) = dy.iter().find(|(t, _)| *t == 5).and_then(|(_, v)| self.file_off(*v)) else { return vec![] };
        dy.iter()
            .filter(|(t, _)| kinds.contains(t))
            .map(|(_, v)| text(&self.data, names.wrapping_add(*v), 4096))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_files_are_survived() {
        let mut good = vec![0u8; 4096];
        good[..6].copy_from_slice(b"\x7fELF\x02\x01");
        good[16] = 3;
        good[18] = 62;
        good[32] = 64;
        good[54] = 56;
        good[56] = 4;
        good[40] = 0x40;
        good[41] = 2;
        good[58] = 64;
        good[60] = 9;
        for i in 0..4 {
            good[64 + 56 * i] = i as u8;
        }
        let mut x = 88172645463325252u64;
        for _ in 0..20_000 {
            let mut d = good.clone();
            for _ in 0..12 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let at = x as usize % 900;
                d[at] = (x >> 32) as u8;
                d[0..6].copy_from_slice(b"\x7fELF\x02\x01");
                d[4] = 1 + (x >> 40 & 1) as u8;
                d[5] = 1 + (x >> 41 & 7 == 0) as u8;
            }
            d.truncate(x as usize % 4096);
            if let Ok(e) = Elf::parse(Arc::new(d)) {
                (e.symbols(), e.needed(), e.folders(), e.interp(), e.span());
            }
        }
    }
}
