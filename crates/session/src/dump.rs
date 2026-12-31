//! `dump:` and `modules` for code that exists only in memory: an unpacked program or image as a file, together with the
//! functions that were only decrypted while they ran.

use crate::names::{self, Module};
use crate::rebuild::{self, Exports, Shape};
use crate::say::{size, some, Reply};
use crate::session::{Res, Session};
use crate::through::Detour;
use crate::timeline::Moment;
use crate::unpack::{sections, share, Area, Found, Kind, Part, Start};
use pretend_core::fresh::{Fresh, Piece};
use pretend_os::pe::Pe;
use pretend_os::Os;
use serde_json::{json, Value};
use std::sync::Arc;

pub struct Dump {
    pub base: u64,
    pub bytes: Vec<u8>,
    pub what: String,
    pub notes: Vec<String>,
}

impl Session {
    pub fn dump_made(&mut self, name: &str, at: Option<Moment>) -> Res<Option<Dump>> {
        let back = self.here_now();
        let f = self.made_code(back.branch)?;
        let same = |n: &str| n.eq_ignore_ascii_case(name) || n.split('.').next().unwrap().eq_ignore_ascii_case(name);
        let of_process = name.parse::<u32>().ok().and_then(|pid| f.starts().find(|s| s.pid == pid));
        let mut start = of_process.or(f.start.as_ref().filter(|s| same(&s.name)));
        let mut part = start.and_then(|s| f.parts.iter().find(|p| p.holds(s)));
        if part.is_none() {
            part = f.parts.iter().find(|p| same(&p.name));
            // the program of another process also has the name of its file or image
            start = start.or_else(|| f.children.iter().find(|s| part.is_some_and(|p| p.holds(s))))
        }
        let (part, start) = (part.cloned(), start.cloned());
        if part.is_none() && start.is_none() {
            return Ok(None);
        }
        let pid = start.as_ref().map_or(self.first_process(), |s| s.pid);
        let name = match &part {
            Some(p) if start.as_ref().is_some_and(|s| s.name == name && s.pid != self.first_process()) => {
                p.name.clone()
            }
            _ => name.to_string(),
        };
        let r = self.as_process(pid, |s| s.dump_part(&name, &f, part, start, at, back.branch));
        self.goto(back)?;
        r.map(Some)
    }

    fn dump_part(
        &mut self,
        name: &str,
        f: &Found,
        part: Option<Part>,
        start: Option<Start>,
        at: Option<Moment>,
        branch: u32,
    ) -> Res<Dump> {
        let when = match (at, &start, &part) {
            (Some(m), ..) => m,
            (_, Some(s), _) => s.at,
            (_, _, Some(p)) if p.kind != Kind::Changed => p.first,
            (_, _, Some(p)) if p.main => {
                self.goto_in(p.pid, p.first)?;
                let x = names::loaded(&self.m).into_iter().next();
                let entry = x.and_then(|x| self.names.start_of(&mut self.m, &x));
                let first = entry.map(|e| self.arrival(branch, e, 1)).transpose()?.flatten();
                first.unwrap_or(p.first)
            }
            (_, _, Some(p)) => p.first,
            _ => self.line.branch(branch).tip(),
        };
        let pid = part.as_ref().map_or(self.program(), |p| p.pid);
        self.goto_in(pid, when)?;
        let when = self.here_now();
        let inside = part.as_ref().is_none_or(|p| p.kind == Kind::Changed);
        let file = names::loaded(&self.m).into_iter().find(|x| {
            inside
                && (x.name.eq_ignore_ascii_case(name) || x.name.split('.').next().unwrap().eq_ignore_ascii_case(name))
        });
        let (base, end) = match (&file, &part) {
            (Some(x), _) => (x.base, x.base + x.size),
            (_, Some(p)) => (p.base, p.end()),
            _ => return Err(format!("{name} is not in memory at {}", self.name(when))),
        };
        let area = Area { pid, base, end, inside: None, own: false };
        let mut shape = self.shape(&area);
        let fresh = self.line.branch(branch).fresh.clone();
        let from = start.as_ref().map_or(0, |s| s.at.at);
        // another process can have code of its own at the same address
        let space = self.m.thread().space;
        let here = |p: &&Piece| (p.space == 0 || p.space == space) && p.at >= base && p.at + p.len as u64 <= end;
        let pieces: Vec<&Piece> = fresh.list.iter().filter(|p| p.when >= from).filter(here).collect();
        shape.ran = names::flat(pieces.iter().map(|p| (p.at, p.at + p.len as u64)).collect());
        shape.narrow = pieces.first().is_some_and(|p| p.narrow);
        let told = part.as_ref().filter(|_| !inside).map(|p| p.told.clone());
        let other = file.as_ref().filter(|_| pid != self.first_process()).and_then(|x| self.other_entry(&area, x));
        shape.entry = match (&start, &told, other, &file) {
            (Some(s), ..) => Some(s.pc),
            (_, Some(t), ..) => Some(t.entry),
            (_, _, Some(e), _) => Some(e),
            (.., Some(x)) => self.names.start_of(&mut self.m, x),
            _ => None,
        };
        let mut notes = vec![format!("content from {}", self.name(when))];
        if other.is_some() {
            notes.push(format!("another program was written over {name}, its own headers say where it starts"))
        }
        let (more, versions) = self.add_seen(branch, &mut shape, &pieces, &fresh)?;
        if more > 0 {
            notes.push(format!(
                "{} of code were added that were only there at other moments, for example functions that are encrypted again after use",
                size(more)
            ))
        }
        if versions > 0 {
            let n = some(versions, "block");
            notes.push(format!("{n} of code ran in several versions, the file has the first one"))
        }
        let what = part.as_ref().filter(|p| !p.told.title.is_empty() && !inside).map(|p| p.told.title.clone());
        if part.as_ref().is_some_and(|p| p.kind == Kind::Raw) {
            let arch = if shape.narrow { "x86" } else { "x64" };
            notes.push(format!("raw code: pretend open FILE --arch {arch} --base {base:#x} loads it"));
            return Ok(Dump { base, bytes: shape.bytes, what: "code without a file format".into(), notes });
        }
        self.goto(when)?;
        if self.head_here(&area).is_none() {
            shape.head = told.as_ref().and_then(|t| t.head.clone())
        }
        if other.is_none() {
            shape.names = self.file_names(base)
        }
        let own = f.images.iter().filter(|i| i.base == base && share(i.pid, pid, base));
        shape.packer = own.flat_map(|i| i.packer.iter().copied()).collect();
        if let Some(s) = start.as_ref().filter(|_| shape.packer.is_empty()) {
            shape.packer.extend(s.packer.iter())
        }
        let all = self.exports();
        let windows = matches!(self.m.sys.os, Os::Windows(_));
        // calls that go on through other code, with the function that they reach
        let mut left: Vec<(u64, u64)> = vec![];
        if start.is_some() || part.as_ref().is_some_and(|p| p.kind == Kind::Image) {
            let calls = rebuild::calls(&shape, pieces.iter().map(|p| (p.at, fresh.code(p))));
            if start.is_some() {
                for (site, d) in self.detours(branch)? {
                    let (Some(back), Some(to)) = (d.back, d.to.filter(|to| all.contains_key(to))) else { continue };
                    let place = |taken| rebuild::import_place(&shape, &calls, site, back, taken);
                    match d.taken.and_then(place) {
                        Some(from) => shape.calls.push((from, to)),
                        None => left.push((site, to)),
                    }
                }
            }
            self.goto(when)?;
            let r = self.reached(&shape, &calls, &all)?;
            left.retain(|l| !is_among(&r.calls, l.0) && !is_among(&r.left, l.0));
            left.extend(r.left);
            shape.calls.extend(r.calls);
            if !windows {
                left.append(&mut shape.calls)
            }
            if !left.is_empty() {
                left.sort_unstable();
                let why = if windows {
                    "a call of the import has no room there or would not do the same"
                } else {
                    "which is only replaced in files for Windows"
                };
                notes.push(format!(
                    "{} still lead to a library through other code, {why}: {}",
                    some(left.len() as u64, "call"),
                    listed(&left, &all)
                ))
            }
            if !r.slots.is_empty() {
                let n = some(r.slots.len() as u64, "pointer");
                notes.push(format!("{n} to code that only leads on to a library changed back to imports"))
            }
            shape.later = r.slots
        }
        let stored = self.later_pointers(pid, self.line.branch(branch).tip(), &shape, &all)?;
        let (slots, own) = rebuild::divide(&shape, &all, stored);
        shape.later.extend(slots);
        if !own.is_empty() {
            notes.push(format!(
                "{} that the program itself fills later stay empty: {}",
                some(own.len() as u64, "pointer"),
                listed(&own, &all)
            ))
        }
        self.goto(when)?;
        let built = if windows {
            let mut b = rebuild::pe(&shape, &all);
            if let Some(d) = self.file_at(base).filter(|_| other.is_none()) {
                rebuild::keep_symbols(&mut b.bytes, &d)
            }
            b
        } else {
            let first = names::loaded(&self.m).into_iter().next();
            let like = first.and_then(|x| self.m.file_whole(x.file)).unwrap_or_default();
            shape.libraries = self.library_files();
            rebuild::elf(&shape, &like, &all).ok_or("this program has a format that cannot be written")?
        };
        notes.extend(built.notes);
        if !shape.packer.is_empty() {
            let named = [&shape.calls[..], &left[..]].concat();
            notes.extend(self.stays_packed(branch, &all, &named)?)
        }
        Ok(Dump { base, bytes: built.bytes, what: what.unwrap_or(name.into()), notes })
    }

    /// The entry point of a program that was written over the one of the file in a process.
    pub(crate) fn other_entry(&mut self, a: &Area, x: &Module) -> Option<u64> {
        let head = self.head_here(a)?;
        let file = self.m.file_whole(x.file)?;
        let ((new, _), (old, _)) = (Pe::head(&head).ok()?, Pe::head(&file).ok()?);
        let same = (new.entry, new.time, new.size) == (old.entry, old.time, old.size);
        (!same && new.entry != 0).then(|| a.base + new.entry as u64)
    }

    /// Adds code that is different in the image from what ran. Returns the bytes, and the blocks with several versions.
    fn add_seen(&mut self, branch: u32, s: &mut Shape, pieces: &[&Piece], fresh: &Fresh) -> Res<(u64, u64)> {
        const MOST_VISITS: usize = 4_000;
        const GAP: usize = 16;
        let mut have = vec![0u64; s.bytes.len().div_ceil(64)];
        let base = s.base;
        let range = |p: &Piece| (p.at - base) as usize..(p.at - base) as usize + p.len as usize;
        let mark = |have: &mut Vec<u64>, r: std::ops::Range<usize>| r.for_each(|i| have[i / 64] |= 1 << (i % 64));
        let has = |have: &Vec<u64>, i: usize| have[i / 64] >> (i % 64) & 1 != 0;
        let (same, left): (Vec<&Piece>, Vec<&Piece>) = pieces
            .iter()
            .copied()
            .filter(|p| range(p).end <= s.bytes.len())
            .partition(|p| s.bytes[range(p)] == *fresh.code(p));
        same.iter().for_each(|p| mark(&mut have, range(p)));
        let (mut more, mut other, mut visits) = (0, 0, 0);
        for p in left {
            let r = range(p);
            if s.bytes[r.clone()] == *fresh.code(p) {
                mark(&mut have, r);
                continue;
            }
            if r.clone().any(|i| has(&have, i)) || visits >= MOST_VISITS {
                other += 1;
                continue;
            }
            visits += 1;
            self.goto(Moment { branch, at: p.when })?;
            let from = r.start.saturating_sub(0x1_0000);
            let mut now = vec![0; (r.end + 0x1_0000).min(s.bytes.len()) - from];
            self.m.cpu.peek(s.base + from as u64, &mut now);
            now[r.start - from..r.end - from].copy_from_slice(fresh.code(p));
            // a function is decrypted as a whole, so the bytes around differ as well
            let differs = |i: usize| now[i - from] != s.bytes[i] && !has(&have, i);
            let (mut a, mut b) = (r.start, r.end);
            while let Some(i) = (a.saturating_sub(GAP).max(from)..a).find(|i| differs(*i)) {
                a = i
            }
            while let Some(i) = (b..(b + GAP).min(from + now.len())).rev().find(|i| differs(*i)) {
                b = i + 1
            }
            more += (a..b).filter(|i| differs(*i)).count() as u64;
            for i in a..b {
                if !has(&have, i) {
                    s.bytes[i] = now[i - from]
                }
            }
            mark(&mut have, r)
        }
        Ok((more, other))
    }

    fn later_pointers(&mut self, pid: u32, end: Moment, s: &Shape, all: &Exports) -> Res<Vec<(u64, u64)>> {
        self.goto_in(pid, end)?;
        let w = if s.narrow { 4 } else { 8 };
        let mut v = vec![];
        let mut b = vec![0u8; 4096];
        for (i, page) in s.bytes.chunks(4096).enumerate() {
            let at = s.base + 4096 * i as u64;
            if self.m.cpu.peek(at, &mut b) < b.len() || b == page {
                continue;
            }
            for k in (0..page.len()).step_by(w).filter(|k| b[*k..*k + w] != page[*k..*k + w]) {
                let x = crate::expr::num(&b[k..k + w]);
                if x > 0xffff && all.contains_key(&x) {
                    v.push((at + k as u64, x))
                }
            }
        }
        Ok(v)
    }

    /// Names the places whose code is not in the file, except for calls that are `named` already.
    fn stays_packed(&mut self, branch: u32, all: &Exports, named: &[(u64, u64)]) -> Res<Option<String>> {
        // code that a packer put into memory of its own is not there either, although it comes back
        let is_gone = |d: &Detour| d.back.is_none() || d.to.is_some_and(|to| !all.contains_key(&to));
        let places = self.detours(branch)?.into_iter().filter(|(at, d)| is_gone(d) && !is_among(named, *at));
        let v: Vec<u64> = places.map(|p| p.0).collect();
        let first: Vec<String> = v.iter().take(4).map(|a| format!("{a:#x}")).collect();
        Ok((!v.is_empty()).then(|| {
            format!(
                "{} in the code that ran go on in the code of a protector, which the file cannot contain: {}{}",
                some(v.len() as u64, "place"),
                first.join(", "),
                if v.len() > 4 { " and others" } else { "" }
            )
        }))
    }

    pub fn made_modules(&mut self, part: Option<&str>, r: &mut Reply) -> Res<Vec<Value>> {
        let f = self.made_code(self.here_now().branch)?;
        self.show_origins(&f, r)?;
        let wanted = |n: &str| part.is_none_or(|p| n.to_lowercase().contains(&p.to_lowercase()));
        let mut out = vec![];
        for p in f.parts.iter().filter(|p| wanted(&p.name)) {
            let by = self.by_text(p);
            let what = match p.kind {
                Kind::Changed => {
                    format!("{} {}, {} of code differ from the file", p.name, p.section, size(p.ran_bytes()))
                }
                _ => format!(
                    "{}  {}, only in memory",
                    p.name,
                    if p.told.title.is_empty() { "raw code" } else { &p.told.title }
                ),
            };
            r.line(format!("{:#014x} {:>10}  {what}, first ran at {}", p.base, size(p.size), self.name(p.first)));
            if part.is_some() {
                self.details(p, &by, r)
            } else if !by.is_empty() {
                r.line(format!("{:27}{by}", ""));
            }
            out.push(json!({"name": p.name, "path": Value::Null, "base": p.base, "size": p.size, "memory": true}))
        }
        for (i, s) in f.starts().enumerate().filter(|_| part.is_none()) {
            let home = if s.pid == self.first_process() { String::new() } else { format!(" in process {}", s.pid) };
            r.line(format!(
                "the original program{home} starts at {:#x} {}, moment \"unpacked{}\" = {}",
                s.pc,
                f.parts.iter().find(|p| p.holds(s)).map_or(&s.name, |p| &p.name),
                if i > 0 { format!(" in {}", s.pid) } else { String::new() },
                self.name(s.at)
            ));
        }
        if f.full {
            r.line("the program made too much code to note all of it, the last parts are missing");
        }
        Ok(out)
    }

    fn details(&mut self, p: &Part, by: &str, r: &mut Reply) {
        r.line(format!("    {}", if by.is_empty() { "unknown origin" } else { by }));
        r.line(format!("    starts at {:#x}, {} of its code ran", p.start, size(p.ran_bytes())));
        if let Some(b) = p.told.built.clone() {
            let x = Module {
                name: p.name.clone(),
                path: p.name.clone(),
                base: p.base,
                size: p.size,
                bias: p.told.bias,
                file: p.told.file,
            };
            for (name, from, to, runs) in sections(&Arc::new(b.bytes.clone()), &x) {
                r.line(format!("    {from:#014x} {:>10}  {name}{}", size(to - from), if runs { "  code" } else { "" }));
            }
            let libs = b.libraries();
            if !libs.is_empty() {
                let l: Vec<String> = libs.iter().take(12).map(|l| format!("{} {}", l.0, l.1)).collect();
                r.line(format!("    imports: {}", l.join(", ")));
            }
            b.notes.iter().for_each(|n| _ = r.line(format!("    {n}")));
        }
        r.next(format!("pretend look {} dump:{} --save FILE", self.id, p.name));
        if p.kind != Kind::Changed {
            r.next(format!("pretend look {} code:{}:all", self.id, p.name));
            r.next(format!("pretend trace {} library --from {}", self.id, self.name(p.first).replace(',', "")));
        }
    }
}

/// Whether a list as in [`Shape::calls`] has the call at an address, or its place one byte in front of that.
fn is_among(calls: &[(u64, u64)], at: u64) -> bool {
    calls.iter().any(|c| c.0 == at || c.0 + 1 == at)
}

/// Some addresses with the function that belongs to each.
fn listed(list: &[(u64, u64)], all: &Exports) -> String {
    let name = |(at, to): &(u64, u64)| Some(format!("{at:#x} {}", all.get(to)?.first()?.1));
    let names: Vec<String> = list.iter().take(4).filter_map(name).collect();
    format!("{}{}", names.join(", "), if list.len() > 4 { " and others" } else { "" })
}
