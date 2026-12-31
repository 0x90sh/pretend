//! File contents shown by memory: one piece, or many with holes. A program can create a 100 GB file
//! that holds one byte, so nothing here allocates the full length.

use crate::mem::{Tree, PAGE};
use pretend_keep::Keep;
use std::collections::BTreeMap;
use std::sync::Arc;

pub const PART: u64 = 16 << 10;
/// Pieces by number. Missing ones read as zero, as does the space behind a short piece.
pub type Parts = Arc<BTreeMap<u64, Piece>>;
#[derive(Clone, Default, Keep)]
pub struct Piece {
    pub bytes: Arc<Vec<u8>>,
    pub turn: u32,
}

impl From<Vec<u8>> for Piece {
    fn from(v: Vec<u8>) -> Piece {
        Piece { bytes: Arc::new(v), turn: 0 }
    }
}

#[derive(Clone, Keep)]
enum Bytes {
    Whole(Arc<Vec<u8>>),
    Parts(Parts),
    Pages(Tree, Option<Arc<File>>),
}

#[derive(Clone, Keep)]
pub struct File {
    len: u64,
    bytes: Bytes,
}

impl From<Arc<Vec<u8>>> for File {
    fn from(v: Arc<Vec<u8>>) -> File {
        File { len: v.len() as u64, bytes: Bytes::Whole(v) }
    }
}

impl From<Vec<u8>> for File {
    fn from(v: Vec<u8>) -> File {
        Arc::new(v).into()
    }
}

impl File {
    pub fn parts(len: u64, parts: Parts) -> File {
        File { len, bytes: Bytes::Parts(parts) }
    }

    pub(crate) fn pages(len: u64, tree: Tree, back: Option<File>) -> File {
        File { len, bytes: Bytes::Pages(tree, back.map(Arc::new)) }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is(&self, other: &File) -> bool {
        self.len == other.len
            && match (&self.bytes, &other.bytes) {
                (Bytes::Whole(a), Bytes::Whole(b)) => Arc::ptr_eq(a, b),
                (Bytes::Parts(a), Bytes::Parts(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }

    pub fn cut(&mut self, len: u64) {
        self.len = self.len.min(len)
    }

    pub fn whole(&self) -> Option<&Arc<Vec<u8>>> {
        match &self.bytes {
            Bytes::Whole(v) if v.len() as u64 == self.len => Some(v),
            _ => None,
        }
    }

    pub fn page(&self, off: u64) -> &[u8] {
        let n = self.len.saturating_sub(off).min(PAGE - off % PAGE);
        let (b, at) = match &self.bytes {
            Bytes::Whole(b) => (&b[..], off),
            Bytes::Parts(p) => match p.get(&(off / PART)) {
                Some(p) => (&p.bytes[..], off % PART),
                None => return &[],
            },
            Bytes::Pages(t, back) => match (t.page(off / PAGE), back) {
                (Some(p), _) => (&p.0[..], off % PAGE),
                (None, Some(f)) => (f.page(off), 0),
                (None, None) => return &[],
            },
        };
        let end = (at + n).min(b.len() as u64);
        b.get(at as usize..end as usize).unwrap_or(&[])
    }

    pub fn read(&self, off: u64, buf: &mut [u8]) {
        for (at, n) in crate::mem::split_pages(off, buf.len()) {
            let to = &mut buf[(at - off) as usize..][..n];
            let have = self.page(at);
            let k = have.len().min(n);
            to[..k].copy_from_slice(&have[..k]);
            to[k..].fill(0)
        }
    }

    pub fn next(&self, off: u64, most: u64) -> Option<(u64, u64)> {
        let (a, b) = match &self.bytes {
            Bytes::Whole(_) => (off, self.len),
            Bytes::Parts(p) => {
                let first = *p.range(off / PART..).next()?.0;
                let mut k = first + 1;
                while k * PART < off.saturating_add(most) && p.contains_key(&k) {
                    k += 1
                }
                (off.max(first * PART), self.len.min(k * PART))
            }
            Bytes::Pages(t, back) => {
                let own = t
                    .next(off / PAGE, self.len.div_ceil(PAGE))
                    .map(|p| (off.max(p * PAGE), self.len.min((p + 1) * PAGE)));
                let file = back.as_ref().and_then(|f| f.next(off, most)).map(|(a, b)| (a, b.min(self.len)));
                match (own, file) {
                    (Some(a), Some(b)) => {
                        if a.0 < b.0 {
                            a
                        } else {
                            b
                        }
                    }
                    (a, b) => a.or(b)?,
                }
            }
        };
        (a < b).then_some((a, b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holes() {
        let parts = [(1, vec![1; PART as usize]), (2, vec![2; 5000]), (1 << 30, vec![3; 100])];
        let mut f = File::parts((PART << 30) + 50, Arc::new(parts.into_iter().map(|(k, v)| (k, v.into())).collect()));
        assert_eq!((f.page(0), f.page(PART).len(), f.page(2 * PART + PAGE)), (&[][..], 4096, &[2; 5000 - 4096][..]));
        assert_eq!(f.page(PART << 30), [3; 50]);
        assert_eq!(f.next(0, 1), Some((PART, 2 * PART)));
        assert_eq!(f.next(PART + PAGE, PART), Some((PART + PAGE, 3 * PART)));
        assert_eq!(f.next(3 * PART, 1), Some((PART << 30, (PART << 30) + 50)));
        let mut b = [9; 3];
        f.read(2 * PART - 1, &mut b);
        assert_eq!(b, [1, 2, 2]);
        f.cut(2 * PART + 1);
        assert_eq!(
            (f.page(2 * PART), f.next(3 * PART, 1), f.next(2 * PART, 1)),
            (&[2][..], None, Some((2 * PART, 2 * PART + 1)))
        );
        assert!(f.whole().is_none() && File::from(vec![1]).whole().is_some());
    }
}
