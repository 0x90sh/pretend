//! The time zones in the registry, built from `times.txt`.

use super::reg::{Hive, BINARY, DWORD, SZ};
use super::wide0;
use super::{root, Bytes};
use crate::pe::Pe;

const LINES: &str = include_str!("times.txt");
pub const ROOT: &str = r"\Registry\Machine\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones";

fn text(pe: &Pe, d: &[u8], n: u32) -> Option<String> {
    let mut b = pe.resource(d, 6, Some(n / 16 + 1))?;
    for _ in 0..n % 16 {
        b = b.get(2 + 2 * u16::from_le_bytes([*b.first()?, *b.get(1)?]) as usize..)?
    }
    let len = 2 * u16::from_le_bytes([*b.first()?, *b.get(1)?]) as usize;
    Some(super::from_wide(b.get(2..2 + len)?))
}

fn day(s: &str) -> Vec<u8> {
    let mut v = [0u16; 7];
    s.split('.').zip(&mut v).for_each(|(x, v)| *v = x.parse().unwrap_or(0));
    [0, v[0], v[2], v[1], v[3], v[4], v[5], v[6]].iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// `REG_TZI_FORMAT`.
fn rule(s: &str) -> Vec<u8> {
    let part: Vec<&str> = s.split(' ').collect();
    let b = part[..3].iter().fold(Bytes::new(), |b, n| b.u32(n.parse::<i32>().unwrap_or(0) as u32));
    b.raw(&day(part[3])).raw(&day(part[4])).0
}

pub fn fill(h: &mut Hive, names: Option<&[u8]>) {
    let pe = names.and_then(|d| Pe::read(d).ok());
    let base = h.make(ROOT);
    for l in LINES.lines().filter(|l| !l.starts_with('#')) {
        let mut part = l.split('|');
        let (name, numbers, now) = (part.next().unwrap(), part.next().unwrap(), part.next().unwrap());
        let k = h.add(base, name, root::INSTALLED);
        let mut n = numbers.split(' ');
        let [display, summer] = [n.next(), n.next()].map(|n| n.unwrap().parse::<u32>().unwrap());
        if n.next().is_some() {
            h.set(k, "IsObsolete", DWORD, vec![1, 0, 0, 0])
        }
        for (what, n) in [("Display", display), ("Dlt", summer), ("Std", summer + 1)] {
            let t = pe.as_ref().and_then(|p| text(p, names?, n)).unwrap_or(name.to_string());
            h.set(k, what, SZ, wide0(&t));
            h.set(k, &format!("MUI_{what}"), SZ, wide0(&format!("@tzres.dll,-{n}")))
        }
        h.set(k, "TZI", BINARY, rule(now));
        let Some(first) = part.next().map(|y| y.parse::<u32>().unwrap()) else { continue };
        let k = h.add(k, "Dynamic DST", root::INSTALLED);
        let (mut year, mut last) = (first, vec![]);
        for r in part {
            if r != "=" {
                last = rule(r)
            }
            h.set(k, &year.to_string(), BINARY, last.clone());
            year += 1
        }
        h.set(k, "FirstEntry", DWORD, first.to_le_bytes().to_vec());
        h.set(k, "LastEntry", DWORD, (year - 1).to_le_bytes().to_vec())
    }
}
