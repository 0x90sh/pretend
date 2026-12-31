//! Pages split into pieces of memory and devices. Every access to such a page is answered from
//! outside like a device access, so ordinary pages cost nothing.

use crate::mem::{Back, Mem, Why, PAGE, W};
use pretend_keep::Keep;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub struct Cut {
    pub from: u16,
    pub to: u16,
    pub prot: u8,
    pub device: u32,
}

fn split(l: &mut Vec<Cut>, at: u16) {
    if let Some(i) = l.iter().position(|c| c.from < at && at < c.to) {
        let mut b = l[i];
        (l[i].to, b.from) = (at, at);
        l.insert(i + 1, b)
    }
}

impl Mem {
    pub fn cuts_of(&self, at: u64) -> Option<&[Cut]> {
        if self.cuts.is_empty() {
            None
        } else {
            self.cuts.get(&(at / PAGE)).map(|l| &l[..])
        }
    }

    pub fn cut_at(&self, at: u64) -> Option<Cut> {
        let o = (at % PAGE) as u16;
        self.cuts_of(at)?.iter().find(|c| c.from <= o && o < c.to).copied()
    }

    pub fn cut_pages(&self, at: u64, last: u64) -> Vec<u64> {
        self.cuts.range(at / PAGE..=last / PAGE).map(|(v, _)| v * PAGE).collect()
    }

    pub(crate) fn span(&self, at: u64, len: usize, need: u8) -> usize {
        let Some(l) = self.cuts_of(at) else { return len };
        let (from, to) = (at % PAGE, at % PAGE + len as u64);
        let good = l.iter().filter(|c| c.device == 0 && c.prot & need == need);
        let end = good.fold(from, |e, c| if c.from as u64 <= e && e < c.to as u64 { c.to as u64 } else { e });
        (end.min(to) - from) as usize
    }

    pub(crate) fn no_write(&self, at: u64, len: usize) -> Option<(u64, Why)> {
        self.cuts_of(at)?;
        let mut n = 0;
        while n < len as u64 {
            match self.cut_at(at + n) {
                None => return Some((n, Why::Unmapped)),
                Some(c) if c.prot & W == 0 => return Some((n, Why::Denied)),
                Some(c) => n += c.to as u64 - (at + n) % PAGE,
            }
        }
        None
    }

    pub fn device(&self, at: u64) -> Option<u32> {
        self.region(at).and_then(|r| if let Back::Device(n) = r.back { Some(n) } else { None })
    }

    pub(crate) fn recut(&mut self, at: u64, len: u64, change: impl Fn(Option<Cut>) -> Option<Cut>) -> Result<(), Why> {
        let (page, from, to) = (at & !(PAGE - 1), (at % PAGE) as u16, (at % PAGE + len) as u16);
        let mut l = match (self.cuts_of(at), self.region(at).cloned()) {
            (Some(l), _) => l.to_vec(),
            (None, None) => {
                self.map(page, PAGE, 7, Back::Zero, 0, 0, page);
                vec![]
            }
            (None, Some(r)) => {
                let device = match r.back {
                    Back::Zero => 0,
                    Back::Device(n) => n,
                    _ => return Err(Why::Denied),
                };
                if device == 0 {
                    self.protect(page, PAGE, 7);
                } else {
                    self.map(page, PAGE, 7, Back::Zero, 0, 0, page)
                }
                vec![Cut { from: 0, to: PAGE as u16, prot: r.prot, device }]
            }
        };
        split(&mut l, from);
        split(&mut l, to);
        let (inside, mut new): (Vec<Cut>, Vec<Cut>) = l.iter().partition(|c| c.from >= from && c.to <= to);
        if inside.is_empty() {
            new.extend(change(None).map(|c| Cut { from, to, ..c }))
        }
        new.extend(inside.into_iter().filter_map(|c| change(Some(c))));
        new.sort_by_key(|c| c.from);
        new.dedup_by(|b, a| {
            let one = a.to == b.from && (a.prot, a.device) == (b.prot, b.device);
            if one {
                a.to = b.to
            }
            one
        });
        if self.touched(page) {
            let gone = (from..to).filter(|o| !new.iter().any(|c| c.device == 0 && c.from <= *o && *o < c.to));
            if let Ok(p) = self.page_w(page / PAGE, true) {
                gone.for_each(|o| unsafe { *p.add(o as usize) = 0 })
            }
        }
        let all = Arc::make_mut(&mut self.cuts);
        match new[..] {
            [] => self.unmap(page, PAGE),
            [Cut { from: 0, to, prot, device: 0 }] if to as u64 == PAGE => {
                all.remove(&(page / PAGE));
                self.protect(page, PAGE, prot);
            }
            _ => _ = all.insert(page / PAGE, new),
        }
        self.moved = true;
        Ok(())
    }
}
