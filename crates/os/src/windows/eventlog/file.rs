//! `.evtx` log files: a 4 KB header followed by 64 KB chunks. Each chunk holds its records in binary
//! XML and tables of the names and templates they use.

use super::binxml::{kind, write, Names, Node, Reader};
use super::*;
use crate::pe::{u16_at, u32_at, u64_at};

const HEAD: usize = 0x1000;
const PIECE: usize = 0x1_0000;
const LISTS: usize = 0x200;
const MOST: usize = 100_000;

fn sum(parts: &[&[u8]]) -> u32 {
    let mut c = u32::MAX;
    for b in parts.iter().flat_map(|p| p.iter()) {
        c ^= *b as u32;
        for _ in 0..8 {
            c = c >> 1 ^ if c & 1 != 0 { 0xedb8_8320 } else { 0 }
        }
    }
    !c
}

fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v)
}

fn add(piece: &mut Vec<u8>, names: &mut Names, n: &Node, number: u64) -> bool {
    let from = piece.len();
    let old = (piece[..LISTS].to_vec(), names.clone());
    let time = n.node("System").and_then(|s| s.node("TimeCreated")?.attr("SystemTime")?.number()).unwrap_or(0);
    piece.extend(b"**\0\0\0\0\0\0");
    piece.extend(number.to_le_bytes());
    piece.extend(time.to_le_bytes());
    write(piece, n, Some(names));
    let size = (piece.len() - from + 4).next_multiple_of(8);
    if from + size > PIECE {
        piece.truncate(from);
        piece[..LISTS].copy_from_slice(&old.0);
        *names = old.1;
        return false;
    }
    piece.resize(from + size - 4, 0);
    piece.extend((size as u32).to_le_bytes());
    put(piece, from + 4, &(size as u32).to_le_bytes());
    put(piece, 44, &(from as u32).to_le_bytes());
    true
}

fn close(mut p: Vec<u8>, first: u64, last: u64) -> Vec<u8> {
    let end = p.len();
    put(&mut p, 0, b"ElfChnk\0");
    for (at, v) in [(8, first), (16, last), (24, first), (32, last)] {
        put(&mut p, at, &v.to_le_bytes())
    }
    put(&mut p, 40, &128u32.to_le_bytes());
    put(&mut p, 48, &(end as u32).to_le_bytes());
    let events = sum(&[&p[LISTS..]]);
    put(&mut p, 52, &events.to_le_bytes());
    let head = sum(&[&p[..120], &p[128..LISTS]]);
    put(&mut p, 124, &head.to_le_bytes());
    p.resize(PIECE, 0);
    p
}

pub fn made(events: &[Node]) -> (Vec<u8>, usize) {
    let new = || (vec![0; LISTS], Names::default());
    let mut pieces = vec![];
    let (mut piece, mut names) = new();
    let (mut first, mut next, mut lost) = (1, 1, 0);
    for e in events {
        if !add(&mut piece, &mut names, e, next) {
            if next > first {
                pieces.push(close(piece, first, next - 1));
                (piece, names) = new();
                first = next
            }
            if !add(&mut piece, &mut names, e, next) {
                lost += 1;
                continue;
            }
        }
        next += 1
    }
    pieces.push(close(piece, first, next - 1));
    let mut head = vec![0; HEAD];
    put(&mut head, 0, b"ElfFile\0");
    put(&mut head, 16, &(pieces.len() as u64 - 1).to_le_bytes());
    put(&mut head, 24, &next.to_le_bytes());
    put(&mut head, 32, &128u32.to_le_bytes());
    for (at, v) in [(36, 2), (38, 3), (40, HEAD as u16), (42, pieces.len() as u16)] {
        put(&mut head, at, &v.to_le_bytes())
    }
    let s = sum(&[&head[..120]]);
    put(&mut head, 124, &s.to_le_bytes());
    pieces.iter().for_each(|p| head.extend(p));
    (head, lost)
}

pub fn read(d: &[u8]) -> Option<(Vec<Node>, usize)> {
    if d.get(..8)? != b"ElfFile\0" {
        return None;
    }
    let from = u16_at(d, 40)? as usize;
    let (mut out, mut bad) = (vec![], 0);
    for p in d.get(from.max(128)..)?.chunks_exact(PIECE) {
        if &p[..8] != b"ElfChnk\0" {
            continue;
        }
        let end = (u32_at(p, 48)? as usize).min(PIECE);
        let mut at = LISTS;
        while at + 28 <= end && p[at..at + 4] == *b"**\0\0" && out.len() < MOST {
            let size = u32_at(p, at + 4)? as usize;
            if size < 28 || at + size > end {
                break;
            }
            let event = Reader::new(&p[..at + size - 4], at + 24, true).event();
            let event = event.map(|e| numbered(e, u64_at(p, at + 8).unwrap()));
            match event {
                Some(e) => out.push(e),
                None => bad += 1,
            }
            at += size
        }
    }
    Some((out, bad))
}

fn numbered(mut e: Node, n: u64) -> Node {
    if e.system("EventRecordID").is_none() {
        if let Some(s) = e.kids.iter_mut().find_map(|k| {
            if let binxml::Kid::Node(n) = k {
                (n.name == "System").then_some(n)
            } else {
                None
            }
        }) {
            s.add(Node::new("EventRecordID").say(binxml::Val::new(kind::U64, &n.to_le_bytes())))
        }
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use binxml::Val;
    #[test]
    fn there_and_back() {
        assert_eq!(sum(&[b"123456", b"789"]), 0xcbf4_3926);
        let event = |i: u64| {
            let mut s = Node::new("System");
            s.add(Node::new("Provider").with("Name", Val::text("x")));
            s.add(Node::new("TimeCreated").with("SystemTime", Val::new(kind::TIME, &(i * 77).to_le_bytes())));
            s.add(Node::new("EventRecordID").say(Val::new(kind::U64, &i.to_le_bytes())));
            let mut d = Node::new("EventData");
            d.add(Node::new("Data").say(Val::text(&"long ".repeat(i as usize % 200))));
            let mut e = Node::new("Event");
            e.add(s);
            e.add(d);
            e
        };
        let all: Vec<Node> = (1..500).map(event).collect();
        let (d, lost) = made(&all);
        assert!(lost == 0 && d.len() > HEAD + 2 * PIECE && (d.len() - HEAD) % PIECE == 0);
        assert!(read(&d) == Some((all, 0)));
        assert_eq!(made(&[]).0.len(), 0x1_1000);
        for i in (0..0x1800).step_by(7) {
            let mut d = d[..HEAD + PIECE].to_vec();
            d[i] ^= 0xff;
            read(&d);
        }
    }
}
