//! Text conversion with the NLS files of Windows. Such a file has a header, a table for the first
//! byte, tables for the second byte, and the reverse mapping.

use super::*;

struct Page {
    data: Arc<Vec<u8>>,
    first: usize,
    back: usize,
    second: Option<usize>,
}

impl Page {
    /// `None` when Windows implements this code page in code instead of a table.
    fn load(m: &mut Machine, cp: u32) -> Option<Page> {
        let data = m.file_whole(misc::find_nls(m, &format!("System32/C_{cp:03}.NLS")).ok()?)?;
        let mut p = Page { data, first: 0, back: 0, second: None };
        let head = p.word(0);
        p.first = head + 1;
        p.back = head + 1 + p.word(head);
        let pictures = p.first + 256;
        p.second = (p.word(2) == 2).then(|| pictures + p.word(pictures) + 2);
        Some(p)
    }

    fn word(&self, i: usize) -> usize {
        self.data.get(i * 2..i * 2 + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as usize)
    }

    fn after(&self, b: u8) -> Option<usize> {
        let s = self.second?;
        Some(self.word(s + b as usize)).filter(|t| *t != 0).map(|t| s + t)
    }

    fn bytes(&self, c: u16) -> Vec<u8> {
        if self.second.is_none() {
            return vec![self.data.get(self.back * 2 + c as usize).copied().unwrap_or(b'?')];
        }
        match self.word(self.back + c as usize) as u16 {
            v if v > 255 => v.to_be_bytes().to_vec(),
            v => vec![v as u8],
        }
    }
}

pub fn known(m: &Machine, cp: u32) -> bool {
    cp == 65001 || cp != 0 && misc::find_nls(m, &format!("System32/C_{cp:03}.NLS")).is_ok()
}

pub fn valid(m: &Machine, cp: u32) -> bool {
    known(m, cp)
        || matches!(cp, 38598 | 50220 | 50221 | 50222 | 50225 | 50227 | 50229 | 51949 | 52936 | 54936 | 55000..=55004 | 57002..=57011 | 65000)
}

pub fn text(m: &mut Machine, cp: u32, b: &[u8]) -> (String, usize) {
    if let Some(p) = Page::load(m, cp).filter(|_| cp != 65001 && !b.is_ascii()) {
        let (mut t, mut at) = (vec![], 0);
        while at < b.len() {
            match (p.after(b[at]), b.get(at + 1)) {
                (None, _) => {
                    t.push(p.word(p.first + b[at] as usize) as u16);
                    at += 1
                }
                (Some(_), None) => break,
                (Some(s), Some(c)) => {
                    t.push(p.word(s + *c as usize) as u16);
                    at += 2
                }
            }
        }
        return (String::from_utf16_lossy(&t), at);
    }
    let over = (0..=b.len().min(3)).find(|n| match std::str::from_utf8(&b[b.len() - n..]) {
        Err(e) => e.valid_up_to() == 0 && e.error_len().is_none(),
        Ok(_) => false,
    });
    let used = b.len() - over.unwrap_or(0);
    (String::from_utf8_lossy(&b[..used]).into_owned(), used)
}

pub fn bytes(m: &mut Machine, cp: u32, c: char) -> Vec<u8> {
    match Page::load(m, cp).filter(|_| cp != 65001 && !c.is_ascii()) {
        Some(p) => c.encode_utf16(&mut [0; 2]).iter().flat_map(|c| p.bytes(*c)).collect(),
        None => c.to_string().into_bytes(),
    }
}

pub fn units(m: &mut Machine, cp: u32, t: &[u16]) -> Vec<u8> {
    let table = if cp == 65001 || t.iter().all(|c| *c < 128) { None } else { Page::load(m, cp) };
    match table {
        Some(p) => t.iter().flat_map(|c| p.bytes(*c)).collect(),
        None => String::from_utf16_lossy(t).into_bytes(),
    }
}
