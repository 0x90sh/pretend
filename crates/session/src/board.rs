//! Names for device registers: those that every Cortex-M has, from the architecture manuals, and
//! those of an SVD file, the format in which vendors describe their microcontrollers.

use crate::session::Res;
use std::collections::{BTreeMap, HashMap};

const MOST_REGISTERS: usize = 200_000;
const MOST_NODES: usize = 4_000_000;
const MOST_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq)]
struct Field {
    name: String,
    low: u32,
    width: u32,
}

#[derive(Clone, Debug)]
struct Register {
    name: String,
    size: u64,
    fields: Vec<Field>,
}

#[derive(Default)]
pub struct Board {
    registers: BTreeMap<u64, Register>,
    /// Start, end and name of each device.
    parts: Vec<(u64, u64, String)>,
}

/// Offsets from 0xe0000000 (ARMv7-M and ARMv8-M Architecture Reference Manuals, chapter B3).
const CORTEX_M: &str = "SysTick e010 CTRL 0 LOAD 4 VAL 8 CALIB c
NVIC e100 ISER# 0:8 ICER# 80:8 ISPR# 100:8 ICPR# 180:8 IABR# 200:8 IPR# 300:60
SCB ed00 CPUID 0 ICSR 4 VTOR 8 AIRCR c SCR 10 CCR 14 SHPR1 18 SHPR2 1c SHPR3 20 SHCSR 24 CFSR 28 HFSR 2c DFSR 30 MMFAR 34 BFAR 38 AFSR 3c CPACR 88
MPU ed90 TYPE 0 CTRL 4 RNR 8 RBAR c RASR 10
FPU ef34 FPCCR 0 FPCAR 4 FPDSCR 8
DWT 1000 CTRL 0 CYCCNT 4
ITM 0 STIM# 0:20 TER e00 TPR e40 TCR e80
CoreDebug edf0 DHCSR 0 DCRSR 4 DCRDR 8 DEMCR c
STIR ef00 STIR 0";

fn number(t: &str) -> Option<u64> {
    let t = t.trim();
    match t.strip_prefix('#') {
        Some(b) => u64::from_str_radix(&b.replace(['x', 'X'], "0"), 2).ok(),
        None => crate::expr::number(&t.to_lowercase()),
    }
}

impl Board {
    pub fn cortex_m() -> Board {
        let hex = |t: &str| u64::from_str_radix(t, 16).unwrap_or(0);
        let mut b = Board::default();
        for l in CORTEX_M.lines() {
            let w: Vec<&str> = l.split(' ').collect();
            let base = 0xe000_0000 + hex(w[1]);
            let mut end = base;
            for p in w[2..].chunks_exact(2) {
                let (at, many) = p[1].split_once(':').map_or((p[1], 1), |(a, n)| (a, hex(n)));
                for i in 0..many {
                    let name = p[0].replace('#', &i.to_string());
                    let name = if name == w[0] { name } else { format!("{}.{name}", w[0]) };
                    let at = base + hex(at) + 4 * i;
                    b.registers.insert(at, Register { name, size: 4, fields: vec![] });
                    end = end.max(at + 4)
                }
            }
            b.parts.push((base, end, w[0].into()))
        }
        b
    }

    /// Adds the devices of an SVD file. Returns their number and that of their registers.
    pub fn add_svd(&mut self, text: &str) -> Res<(usize, usize)> {
        let top = read(text).ok_or("this is not an SVD file: its XML cannot be read")?;
        let device = top.find("device").ok_or("this is not an SVD file: it has no <device>")?;
        let list = device.find("peripherals").ok_or("this SVD file describes no peripherals")?;
        let size = device.number("size").unwrap_or(32);
        let all: Vec<&Node> = list.kids.iter().filter(|k| k.name == "peripheral").collect();
        let named: HashMap<&str, &Node> = all.iter().filter_map(|p| Some((p.text("name")?, *p))).collect();
        let before = (self.parts.len(), self.registers.len());
        for p in &all {
            let from = p.from.as_deref().and_then(|n| named.get(n)).copied();
            let (Some(name), Some(base)) = (p.text("name"), p.number("baseAddress")) else { continue };
            let either = |n: &str| p.find(n).or_else(|| from?.find(n));
            let size = p.number("size").or_else(|| from?.number("size")).unwrap_or(size);
            let mut end = base;
            for (name, base) in several(p, name, base) {
                if let Some(r) = either("registers") {
                    self.registers(r, &name, "", base, size, &mut end, 0)
                }
                let blocks = if p.find("addressBlock").is_some() { Some(*p) } else { from };
                for b in blocks.iter().flat_map(|p| p.kids.iter()).filter(|k| k.name == "addressBlock") {
                    let (at, n) = (b.number("offset").unwrap_or(0), b.number("size").unwrap_or(0));
                    end = end.max(base.saturating_add(at).saturating_add(n))
                }
                self.parts.push((base, end, name));
                end = 0
            }
        }
        self.parts.sort();
        match (self.parts.len() - before.0, self.registers.len() - before.1) {
            (_, 0) => Err("this SVD file describes no registers".into()),
            n => Ok(n),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn registers(&mut self, list: &Node, part: &str, before: &str, base: u64, size: u64, end: &mut u64, deep: usize) {
        for r in list.kids.iter().filter(|k| k.name == "register" || k.name == "cluster") {
            let from = r.from.as_deref().and_then(|n| list.named(n.rsplit('.').next().unwrap_or(n)));
            let Some(name) = r.text("name").filter(|_| self.registers.len() < MOST_REGISTERS) else { continue };
            let at = base.wrapping_add(r.number("addressOffset").unwrap_or(0));
            let size = r.number("size").or_else(|| from?.number("size")).unwrap_or(size);
            for (name, at) in several(r, name, at) {
                let name = format!("{before}{name}");
                if r.name == "cluster" {
                    if deep < 8 {
                        self.registers(from.unwrap_or(r), part, &format!("{name}."), at, size, end, deep + 1)
                    }
                    continue;
                }
                let fields = r.find("fields").or_else(|| from?.find("fields"));
                let fields = fields.iter().flat_map(|f| &f.kids).filter_map(field).collect();
                let bytes = (size / 8).clamp(1, 8);
                *end = (*end).max(at.saturating_add(bytes));
                // several registers can share an address, the first one is the usual view
                self.registers.entry(at).or_insert(Register { name: format!("{part}.{name}"), size: bytes, fields });
            }
        }
    }

    pub fn name(&self, at: u64) -> Option<String> {
        let near = self.registers.range(..=at).next_back().filter(|(a, r)| at - **a < r.size);
        if let Some((a, r)) = near {
            return Some(if *a == at { r.name.clone() } else { format!("{}+{}", r.name, at - a) });
        }
        let i = self.parts.partition_point(|p| p.0 <= at);
        let p = self.parts[..i].iter().rev().take(8).find(|p| at < p.1)?;
        Some(if at == p.0 { p.2.clone() } else { format!("{}+{:#x}", p.2, at - p.0) })
    }

    pub fn find(&self, name: &str) -> Option<u64> {
        let same = |n: &str| n.eq_ignore_ascii_case(name);
        let part = || self.parts.iter().find(|p| same(&p.2)).map(|p| p.0);
        self.registers.iter().find(|r| same(&r.1.name)).map(|r| *r.0).or_else(part)
    }

    /// The fields of a register that are not zero in a value.
    pub fn fields(&self, at: u64, value: u64) -> String {
        let Some(r) = self.registers.get(&at) else { return String::new() };
        let part = |f: &Field| value >> f.low & (u64::MAX >> (64 - f.width.clamp(1, 64)));
        let set = r.fields.iter().filter(|f| part(f) != 0).map(|f| format!("{}={}", f.name, part(f)));
        set.collect::<Vec<_>>().join(" ")
    }
}

/// The elements of an array, `CH%s` with the names of `dimIndex` in place of `%s`.
fn several(n: &Node, name: &str, at: u64) -> Vec<(String, u64)> {
    let Some(many) = n.number("dim").filter(|_| name.contains("%s")) else { return vec![(name.into(), at)] };
    let step = n.number("dimIncrement").unwrap_or(0);
    let index: Vec<String> = match n.text("dimIndex").map(|t| (t, t.split_once('-'))) {
        Some((_, Some((a, b)))) => match (number(a), number(b)) {
            (Some(a), Some(b)) => (a..=b).take(1024).map(|i| i.to_string()).collect(),
            _ => vec![],
        },
        Some((t, None)) => t.split(',').map(|x| x.trim().to_string()).collect(),
        None => vec![],
    };
    let one = |i: u64| {
        let word = index.get(i as usize).cloned().unwrap_or(i.to_string());
        (name.replace("%s", &word), at.wrapping_add(step.wrapping_mul(i)))
    };
    (0..many.min(1024)).map(one).collect()
}

fn field(f: &Node) -> Option<Field> {
    let n = |k: &str| f.number(k).and_then(|n| u32::try_from(n).ok()).filter(|n| *n < 64);
    let (low, high) = match f.text("bitRange") {
        Some(r) => {
            let (h, l) = r.trim_matches(['[', ']']).split_once(':')?;
            (l.trim().parse().ok()?, h.trim().parse().ok()?)
        }
        None => match (n("lsb"), n("msb"), n("bitOffset")) {
            (Some(l), Some(h), _) => (l, h),
            (.., Some(o)) => (o, o + n("bitWidth").unwrap_or(1).max(1) - 1),
            _ => return None,
        },
    };
    (low <= high && high < 64).then_some(Field { name: f.text("name")?.into(), low, width: high - low + 1 })
}

#[derive(Default)]
struct Node {
    name: String,
    from: Option<String>,
    text: String,
    kids: Vec<Node>,
}

impl Node {
    fn find(&self, name: &str) -> Option<&Node> {
        self.kids.iter().find(|k| k.name == name)
    }

    fn named(&self, name: &str) -> Option<&Node> {
        self.kids.iter().find(|k| k.text("name") == Some(name))
    }

    fn text(&self, name: &str) -> Option<&str> {
        self.find(name).map(|k| k.text.trim()).filter(|t| !t.is_empty())
    }

    fn number(&self, name: &str) -> Option<u64> {
        number(self.text(name)?)
    }
}

/// Reads the elements of an XML document with their text and the attribute `derivedFrom`.
fn read(text: &str) -> Option<Node> {
    let mut open = vec![Node::default()];
    let (mut rest, mut all) = (text, 0);
    while let Some(i) = rest.find('<') {
        open.last_mut()?.text += &rest[..i];
        rest = &rest[i..];
        let skip = [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>"), ("<!", ">")];
        if let Some((from, to)) = skip.iter().find(|s| rest.starts_with(s.0)) {
            let end = rest.find(to)?;
            if *from == "<![CDATA[" {
                open.last_mut()?.text += &rest[from.len()..end]
            }
            rest = &rest[end + to.len()..];
            continue;
        }
        let end = rest.find('>')?;
        let tag = &rest[1..end];
        rest = &rest[end + 1..];
        if tag.starts_with('/') {
            let done = open.pop()?;
            open.last_mut()?.kids.push(done);
            continue;
        }
        all += 1;
        if all > MOST_NODES || open.len() > MOST_DEPTH {
            return None;
        }
        let bare = tag.trim_end_matches('/');
        let (name, more) = bare.split_once(char::is_whitespace).unwrap_or((bare, ""));
        let from = more.split_once("derivedFrom").and_then(|(_, t)| {
            let t = t.trim_start_matches([' ', '=']);
            t.get(1..)?.split(['"', '\'']).next().map(String::from)
        });
        let n = Node { name: name.rsplit(':').next().unwrap_or(name).into(), from, ..Node::default() };
        if tag.ends_with('/') {
            open.last_mut()?.kids.push(n)
        } else {
            open.push(n)
        }
    }
    (open.len() == 1).then(|| open.pop()).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: &str = r#"<?xml version="1.0"?><!-- a <board> --><device xs:x="1"><name>ONE</name><size>32</size><peripherals>
        <peripheral><name>UART1</name><baseAddress>0x40010000</baseAddress>
          <addressBlock><offset>0</offset><size>0x400</size></addressBlock>
          <registers>
            <register><name>SR</name><addressOffset>0</addressOffset><fields>
              <field><name>TXE</name><bitOffset>7</bitOffset></field><field><name>MODE</name><bitRange>[3:2]</bitRange></field>
              <field><name>LOW</name><lsb>0</lsb><msb>1</msb></field></fields></register>
            <register><dim>2</dim><dimIncrement>4</dimIncrement><dimIndex>A,B</dimIndex><name>BUF%s</name><addressOffset>0x10</addressOffset></register>
            <cluster><dim>2</dim><dimIncrement>0x20</dimIncrement><name>CH[%s]</name><addressOffset>0x100</addressOffset>
              <register><name>CR</name><addressOffset>4</addressOffset><size>16</size></register></cluster>
          </registers></peripheral>
        <peripheral derivedFrom="UART1"><name>UART2</name><baseAddress>#0100_0000_0000_0010_0000_0000_0000_0000</baseAddress></peripheral>
        <peripheral derivedFrom="UART1"><name>UART3</name><baseAddress>0x40030000</baseAddress></peripheral>
        </peripherals></device>"#;

    #[test]
    fn registers_of_a_vendor() {
        let mut b = Board::default();
        assert_eq!(b.add_svd(&SMALL.replace('_', "")), Ok((3, 15)));
        let n = |at| b.name(at).unwrap_or_default();
        assert_eq!([n(0x4001_0000), n(0x4001_0002), n(0x4001_0014)], ["UART1.SR", "UART1.SR+2", "UART1.BUFB"]);
        assert_eq!([n(0x4001_0124), n(0x4002_0000), n(0x4003_0104)], ["UART1.CH[1].CR", "UART2.SR", "UART3.CH[0].CR"]);
        assert_eq!([n(0x4001_0300), n(0x4001_0400), n(0x1000)], ["UART1+0x300", "", ""]);
        assert_eq!(b.fields(0x4001_0000, 0b1000_1001), "TXE=1 MODE=2 LOW=1");
        assert_eq!((b.find("uart2.sr"), b.find("UART3")), (Some(0x4002_0000), Some(0x4003_0000)));
        for bad in ["", "<a>", "</a>", "<device/>", "<device><peripherals/></device>", "<!--", "<a b='"] {
            assert!(Board::default().add_svd(bad).is_err(), "{bad}")
        }
    }

    #[test]
    fn registers_of_every_cortex_m() {
        let b = Board::cortex_m();
        assert_eq!(b.name(0xe000_e010).unwrap(), "SysTick.CTRL");
        assert_eq!(b.name(0xe000_e104).unwrap(), "NVIC.ISER1");
        assert_eq!(b.name(0xe000_ed08).unwrap(), "SCB.VTOR");
        assert_eq!(b.find("SCB.AIRCR"), Some(0xe000_ed0c))
    }
}
