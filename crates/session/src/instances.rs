//! .NET objects as text. The runtime describes the fields of each class in memory (the method table,
//! the class behind it and its field descriptors), and the metadata has their names.

use crate::expr::peek_n;
use crate::names::{Names, Net};
use crate::origin::managed_string;
use pretend_os::Machine;
use std::sync::Arc;

const MOST_FIELDS: usize = 200;
const MOST_SHOWN: usize = 12;
const MOST_PARENTS: usize = 8;
/// 0001-01-01 to 1601-01-01 in steps of 100 ns.
const TICKS: u64 = 504_911_232_000_000_000;

/// Offset, element type and number in the metadata.
type Slot = (u64, u8, usize);

struct Class {
    net: Arc<Net>,
    row: usize,
    slots: Vec<Slot>,
}

fn word(m: &mut Machine, at: u64) -> Option<u64> {
    let w = m.cpu.regs.bits as usize / 8;
    peek_n(&mut m.cpu, at, w)
}

/// Newer runtimes store some pointers as the distance from where they are.
fn leads(m: &mut Machine, at: u64, to: u64) -> bool {
    word(m, at).is_some_and(|v| v == to || at.wrapping_add(v) == to)
}

fn slots(m: &mut Machine, table: u64) -> Option<Vec<Slot>> {
    let w = m.cpu.regs.bits as u64 / 8;
    let mut table = table;
    let mut class = None;
    for _ in 0..2 {
        // an instance of a generic class names the table that all instances share, with marks in the lowest bits:
        // 2 in the .NET Framework and 1 in newer runtimes, 3 if it is the address of a cell with the table
        let all: Vec<u64> = (4..9).filter_map(|i| word(m, table + i * w)).collect();
        class = all.iter().find_map(|c| (0..6).find(|i| leads(m, c + i * w, table)).map(|i| c + (i + 1) * w));
        if class.is_some() {
            break;
        }
        let size = peek_n(&mut m.cpu, table + 4, 4)?;
        let shared = all.into_iter().filter(|v| v & 3 != 0).find_map(|v| {
            let at = if v & 3 == 3 { word(m, v & !3)? & !3 } else { v & !3 };
            (at != table && peek_n(&mut m.cpu, at + 4, 4)? == size).then_some(at)
        });
        let Some(at) = shared else { break };
        table = at
    }
    let at = class?;
    let first = word(m, at)?;
    let Some(list) = [first, at.wrapping_add(first)].into_iter().find(|l| leads(m, *l, table)) else {
        return Some(vec![]);
    };
    let mut v = vec![];
    while v.len() < MOST_FIELDS {
        let d = list + v.len() as u64 * (w + 8);
        if !leads(m, d, table) {
            break;
        }
        let (what, place) = (peek_n(&mut m.cpu, d + w, 4)?, peek_n(&mut m.cpu, d + w + 4, 4)?);
        v.push((place & 0x7ff_ffff, (place >> 27) as u8, what as usize & 0x1_ffff))
    }
    Some(v)
}

fn short(kind: &str) -> &str {
    let bare = kind.split(['<', '`']).next().unwrap_or(kind);
    bare.rsplit('.').next().unwrap_or(bare)
}

impl Names {
    fn class_of(&mut self, m: &mut Machine, table: u64) -> Option<Class> {
        let size = peek_n(&mut m.cpu, table + 4, 4)?;
        let row = peek_n(&mut m.cpu, table + 10, 2)? as usize;
        if row == 0 || !(8..1 << 20).contains(&size) {
            return None;
        }
        let slots = slots(m, table)?;
        let mut nets = self.nets_of(m, table);
        // several files can have a type of this number, but not with the same fields
        nets.retain(|n| {
            let own = n.meta.fields_of(row);
            n.meta.type_name(row).is_some() && slots.iter().all(|s| own.contains(&s.2))
        });
        let net = if nets.len() == 1 || !slots.is_empty() { nets.into_iter().next()? } else { return None };
        Some(Class { net, row, slots })
    }

    /// `Meter{Id="M-0417", Digits=6}` for the object at an address.
    pub fn instance(&mut self, m: &mut Machine, at: u64, deep: u32) -> Option<String> {
        let w = m.cpu.regs.bits as u64 / 8;
        if at < 0x1_0000 || at % w != 0 {
            return None;
        }
        if let Some(t) = managed_string(&mut m.cpu, at) {
            return Some(t);
        }
        // the lowest bits are marks of the garbage collector
        let table = word(m, at)? & !7;
        m.cpu.mem.region(table)?;
        let class = self.class_of(m, table)?;
        let name = class.net.meta.type_name(class.row)?;
        let mut parts: Vec<(usize, String)> = vec![];
        let (mut next, mut of) = (Some(class), table);
        for up in 0..MOST_PARENTS {
            let Some(c) = next.take() else { break };
            for (off, code, field) in &c.slots {
                let Some((field_name, kind, fixed)) = c.net.meta.field(*field) else { continue };
                if fixed {
                    continue;
                }
                let place = at + w + off;
                let count = matches!(&*field_name, "_size" | "count" | "_count" | "m_length");
                if count && name.starts_with("System.Collections.") {
                    return Some(format!("{}[{}]", short(&name), peek_n(&mut m.cpu, place, 4)?));
                }
                let bare =
                    field_name.strip_prefix('<').and_then(|n| n.split_once('>')).map_or(&field_name[..], |n| n.0);
                let value = self.field_text(m, place, *code, &kind, deep);
                parts.push((up << 20 | field, format!("{bare}={value}")))
            }
            of = word(m, of + 2 * w).filter(|p| *p > 0xffff && p % 2 == 0).unwrap_or(0);
            if of != 0 {
                next = self.class_of(m, of)
            }
        }
        parts.sort();
        let more = if parts.len() > MOST_SHOWN { ", ..." } else { "" };
        let list: Vec<String> = parts.into_iter().take(MOST_SHOWN).map(|p| p.1).collect();
        Some(format!("{}{{{}{more}}}", short(&name), list.join(", ")))
    }

    fn field_text(&mut self, m: &mut Machine, at: u64, code: u8, kind: &str, deep: u32) -> String {
        let n = |m: &mut Machine, size: usize| peek_n(&mut m.cpu, at, size).unwrap_or(0);
        match code {
            2 => (n(m, 1) != 0).to_string(),
            3 => format!("{:?}", char::from_u32(n(m, 2) as u32).unwrap_or('?')),
            4 => (n(m, 1) as i8).to_string(),
            5 => n(m, 1).to_string(),
            6 => (n(m, 2) as i16).to_string(),
            7 => n(m, 2).to_string(),
            8 => (n(m, 4) as i32).to_string(),
            9 => n(m, 4).to_string(),
            10 => (n(m, 8) as i64).to_string(),
            11 => n(m, 8).to_string(),
            12 => f32::from_bits(n(m, 4) as u32).to_string(),
            13 => f64::from_bits(n(m, 8)).to_string(),
            17 => value_text(m, at, kind),
            14 | 18 | 20 | 21 | 28 | 29 => match word(m, at) {
                None | Some(0) => "null".into(),
                Some(p) => managed_string(&mut m.cpu, p)
                    .or_else(|| (deep > 0).then(|| self.instance(m, p, deep - 1)).flatten())
                    .unwrap_or_else(|| format!("{} at {p:#x}", short(kind))),
            },
            _ => format!("{:#x}", word(m, at).unwrap_or(0)),
        }
    }
}

/// A structure that is stored in place, if it is one of the common ones.
pub fn value_text(m: &mut Machine, at: u64, kind: &str) -> String {
    let mut n = |off: u64, size: usize| peek_n(&mut m.cpu, at + off, size).unwrap_or(0);
    match kind {
        "System.DateTime" => match (n(0, 8) & 0x3fff_ffff_ffff_ffff).checked_sub(TICKS) {
            Some(t) if t < 1 << 61 => pretend_os::windows::show::date(t),
            _ => "0001-01-01".into(),
        },
        "System.TimeSpan" => {
            let t = n(0, 8) as i64;
            let s = t.unsigned_abs() / 10_000_000;
            format!("{}{}:{:02}:{:02}", if t < 0 { "-" } else { "" }, s / 3600, s / 60 % 60, s % 60)
        }
        "System.Decimal" => {
            decimal(n(0, 4) as u32, (n(4, 4) as u128) << 64 | (n(12, 4) as u128) << 32 | n(8, 4) as u128)
        }
        k => format!("{} at {at:#x}", short(k)),
    }
}

fn decimal(flags: u32, v: u128) -> String {
    let scale = (flags >> 16 & 0xff) as usize;
    let mut t = format!("{v:0>width$}", width = scale + 1);
    if scale > 0 {
        t.insert(t.len() - scale, '.')
    }
    if flags >> 31 != 0 {
        t.insert(0, '-')
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_names() {
        assert_eq!(decimal(0x0001_0000, 486_153), "48615.3");
        assert_eq!(decimal(0x8003_0000, 5), "-0.005");
        assert_eq!((decimal(0, 12), decimal(0xff_0000, 1).len()), ("12".into(), 257));
        assert_eq!(short("System.Collections.Generic.List`1"), "List");
        assert_eq!(short("LoadReport.Meter"), "Meter")
    }
}
