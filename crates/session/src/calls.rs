//! `calls`: the recorded events line by line, with filters.

use crate::objects::with_names;
use crate::say::{count, some, Reply};
use crate::session::{Res, Session};
use crate::timeline::Moment;
use pretend_os::event::{Event, Sure, What};
use pretend_os::net::glob;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};

pub fn kind(w: &What) -> &'static str {
    match w {
        What::Call { .. } => "call",
        What::Output { .. } => "output",
        What::Module { .. } => "module",
        What::File { .. } => "file",
        What::Net { .. } => "net",
        What::Fault { .. } => "fault",
        What::ThreadStart { .. } | What::ThreadEnd { .. } => "thread",
        What::Process { .. } => "process",
        What::OwnCode { .. } => "code",
        What::Note { .. } => "note",
        What::End { .. } => "end",
    }
}

fn label(s: Sure) -> &'static str {
    match s {
        Sure::Exact => "",
        Sure::Partial => "   (partial)",
        Sure::Yours => "   (yours)",
        Sure::Guessed => "   (GUESSED)",
    }
}

pub fn line(e: &Event, name: &mut dyn FnMut(u64) -> String) -> String {
    match &e.what {
        What::Call { name, args, text, sure, .. } if text.is_empty() => {
            format!("{name}({}){}", with_names(args), label(*sure))
        }
        What::Call { name, args, text, sure, .. } => format!("{name}({}) = {text}{}", with_names(args), label(*sure)),
        What::Output { to, len, .. } => {
            format!("printed {}{}", some(*len, "byte"), if *to == 2 { " to the error output" } else { "" })
        }
        What::Module { name, base, size } => format!("loaded {name} at {base:#x} ({size:#x} bytes)"),
        What::File { what, path } => format!("{what} {path}"),
        What::Net { text } => text.to_string(),
        What::Fault { name: n, at, handled } => {
            format!("{n} at {}, address {at:#x}{}", name(e.pc), if *handled { ", the program handles it" } else { "" })
        }
        What::ThreadStart { id, entry } => format!("thread {id} starts at {}", name(*entry)),
        What::ThreadEnd { id, code } => format!("thread {id} ends with {code}"),
        What::Process { text } => with_names(text).to_string(),
        What::OwnCode { page } => format!("runs code it wrote itself, page {page:#x}"),
        What::Note { text, sure } => format!("remark: {text}{}", label(*sure)),
        What::End { text } => format!("the end: {text}"),
    }
}

/// The time of day and the distance to the line before.
pub fn clock(time: u64, last: Option<u64>) -> String {
    let day = pretend_os::windows::show::date(time / 100 + 116_444_736_000_000_000);
    let ms = time / 1_000_000 % 1000;
    let passed = match last.map(|l| time.saturating_sub(l)) {
        None => String::new(),
        Some(n @ ..1_000_000) => format!("+{} us", n / 1000),
        Some(n @ ..1_000_000_000) => format!("+{} ms", n / 1_000_000),
        Some(n) => format!("+{}.{} s", count(n / 1_000_000_000), n / 100_000_000 % 10),
    };
    format!("{}.{ms:03} {passed:>12}", day.split(' ').nth(1).unwrap_or(""))
}

pub fn day(time: u64) -> String {
    pretend_os::windows::show::date(time / 100 + 116_444_736_000_000_000)[..10].into()
}

/// Filter words, all of which have to match. `Nt*` is compared with the name of a call, any other
/// word with the whole line, and `-word` excludes.
fn fits(words: &[&str], e: &Event, l: &str) -> bool {
    let low = l.to_lowercase();
    words.iter().all(|w| {
        let (not, w) = w.strip_prefix('-').map_or((false, *w), |w| (true, w));
        let hit = |w: &str| match &e.what {
            What::Call { name, .. } if w.contains('*') && glob(w, name) => true,
            _ => {
                let mut at = 0;
                w.to_lowercase().split('*').all(|p| low[at..].find(p).map(|i| at += i + p.len()).is_some())
            }
        };
        w.split('|').filter(|w| !w.is_empty()).any(hit) != not
    })
}

/// Files that calls have read from, in the order of their first use. Linux names only the descriptor
/// in a read, so there the successful opens count.
pub fn files_read<'a>(log: impl Iterator<Item = &'a Event>) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for e in log {
        let What::Call { name, args, ret, .. } = &e.what else { continue };
        let path = match &**name {
            "NtReadFile" => args.split_once(" File ").and_then(|(_, p)| p.split(", event=").next()),
            "open" | "openat" | "openat2" if (*ret as i64) >= 0 => args.split('"').nth(1),
            _ => None,
        };
        if let Some(p) = path.filter(|p| !p.is_empty() && !out.iter().any(|o| o == p)) {
            out.push(p.into())
        }
    }
    out
}

impl Session {
    pub fn calls(&mut self, a: &Value) -> Res<Reply> {
        let at = match a["at"].as_str() {
            Some(m) => self.moment(m)?,
            None => {
                let b = self.cur.branch;
                self.line.branch(b).tip()
            }
        };
        self.goto(at)?;
        let given = |k: &str| a[k].as_str().is_some_and(|x| !x.trim().is_empty());
        let mut skipped = String::new();
        let from = match a["from"].as_str() {
            Some(m) => self.since(m, at.branch)?.at,
            None if !given("filter") && !given("kind") && a["last"].is_null() => {
                let m = self.begins(at.branch)?;
                if m.at > 0 && m.at < at.at {
                    skipped = self.name(m);
                    m.at
                } else {
                    0
                }
            }
            None => 0,
        };
        self.goto(at)?;
        let only = a["last"].as_u64().map(|n| n.clamp(1, 10_000) as usize);
        let max = crate::say::lines(a).max(only.unwrap_or(0));
        let filter = a["filter"].as_str().unwrap_or("").to_string();
        let words: Vec<&str> = filter.split_whitespace().collect();
        let want = match a["kind"].as_str().unwrap_or("") {
            "syscall" | "calls" => "call",
            "network" => "net",
            k => k,
        }
        .to_string();
        let sure = match want.as_str() {
            "guessed" => Some(Sure::Guessed),
            "yours" => Some(Sure::Yours),
            "partial" => Some(Sure::Partial),
            _ => None,
        };
        let all_kinds =
            ["call", "output", "module", "file", "net", "fault", "thread", "process", "code", "note", "end", "missed"];
        let kinds: Vec<&str> = want.split(',').map(str::trim).filter(|k| !k.is_empty()).collect();
        if let Some(x) = kinds.iter().find(|k| **k != "all" && sure.is_none() && !all_kinds.contains(k)) {
            return Err(format!("unknown kind {x:?}. Kinds: {}, guessed, yours, partial, all", all_kinds.join(", ")));
        }
        let log = self.m.sys.log.clone();
        let loaded = crate::missed::Loaded::of(log.iter());
        let keep = max.max(8);
        let (mut hits, mut tail): (Vec<(Event, String)>, VecDeque<(Event, String)>) = Default::default();
        let (mut n, mut lines) = (0u64, 0u64);
        // a program that repeats itself asks the same again and again
        let fold = !kinds.is_empty() && only.is_none() && kinds.iter().all(|k| matches!(*k, "missed" | "net"));
        let mut again: HashMap<(u32, String), (u64, u64)> = HashMap::new();
        let mut keys: HashMap<u64, (u32, String)> = HashMap::new();
        for e in log.iter().filter(|e| e.at >= from) {
            let k = kind(&e.what);
            let ok = match (&sure, want.as_str()) {
                (Some(s), _) => e.what.sure() == *s && (k == "call" || k == "note"),
                (_, "all") => true,
                (_, "") => !matches!(k, "output" | "file"),
                _ => kinds.contains(&k) || kinds.contains(&"missed") && loaded.missed(e).is_some(),
            };
            if !ok {
                continue;
            }
            let mut l = line(e, &mut |a| self.show_addr(a));
            if !fits(&words, e, &l) {
                continue;
            }
            if let What::Call { name, raw, ret, .. } = &e.what {
                if name.starts_with("device ") {
                    let value = if name.ends_with("write") { raw[2] } else { *ret };
                    let name = self.register(raw[0], Some(value));
                    l += &if name.is_empty() { name } else { format!("   {name}") }
                }
            }
            n += 1;
            if fold {
                let key = (e.thread, loaded.missed(e).unwrap_or_else(|| l.clone()));
                if let Some(x) = again.get_mut(&key) {
                    *x = (x.0 + 1, e.at);
                    continue;
                }
                again.insert(key.clone(), (1, e.at));
                keys.insert(lines, key);
            }
            lines += 1;
            if l.len() > 400 {
                l.truncate((0..400).rev().find(|i| l.is_char_boundary(*i)).unwrap_or(0));
                l += "..."
            }
            if only.is_none() && hits.len() < keep {
                hits.push((e.clone(), l));
                continue;
            }
            if tail.len() >= only.unwrap_or(keep) {
                tail.pop_front();
            }
            tail.push_back((e.clone(), l))
        }
        hits.extend(tail);
        self.brake.check()?;
        let one = log.iter().next().map_or(0, |e| e.thread);
        let many = log.iter().any(|e| e.thread != one);
        let what = match &kinds[..] {
            ["net"] => "network event",
            ["code"] => "code event",
            ["end"] => "end",
            ["guessed" | "yours" | "partial"] => "answer",
            ["missed"] => "failed search",
            ["file"] => "file change",
            [k] if *k != "all" => k,
            _ => "event",
        };
        let shown = if only.is_some() && (hits.len() as u64) < n {
            format!(", the last {}", hits.len())
        } else {
            String::new()
        };
        let shown = if lines < n { format!(", {} different", count(lines)) } else { shown };
        let mut r = Reply::new(format!("{} up to {}{shown}", some(n, what), self.full(at)));
        if !skipped.is_empty() {
            let early =
                log.iter().take_while(|e| e.at < from).filter(|e| !matches!(kind(&e.what), "output" | "file")).count();
            r.line(format!(
                "from where the program itself begins ({skipped}). {} before that, --from start shows them",
                some(early as u64, "event")
            ));
        }
        if n == 0 && kinds == ["note"] {
            r.line(format!("no remarks. Crashes and breakpoints are listed as faults: pretend calls {} --kind fault. Questions without a system call (cpuid, clock, debugger flags): pretend trace {} asks", self.id, self.id));
        }
        if kinds.contains(&"file") {
            let read = files_read(log.iter().filter(|e| e.at >= from));
            if !read.is_empty() {
                let more = read.len().saturating_sub(8);
                let more = if more > 0 { format!(" and {more} more") } else { String::new() };
                r.line(format!("read: {}{more}", read[..read.len().min(8)].join(", ")));
                r.put("read", read);
            }
            let gone = |e: &&Event| matches!(&e.what, What::Call { name, text, .. } if (text.contains("NOT_FOUND") || text.contains("ENOENT")) && ["File", "open", "stat", "access"].iter().any(|w| name.contains(w)));
            let gone: Vec<&What> = log.iter().filter(gone).map(|e| &e.what).collect();
            if let Some(What::Call { text, .. }) = gone.last() {
                let words = if text.contains("ENOENT") { "ENOENT" } else { "NOT_FOUND File" };
                r.line(format!(
                    "{} for missing files: pretend calls {} \"{words}\"",
                    some(gone.len() as u64, "more call"),
                    self.id
                ));
            }
        }
        let timed = a["clock"] == true;
        if let Some((e, _)) = hits.first().filter(|_| timed) {
            r.line(format!("the clock of the machine, from {} on, and the time since the line before", day(e.time)));
        }
        let mut rows = vec![];
        let mut last = 0;
        for (i, (e, l)) in hits.iter().enumerate() {
            if i > 0 && only.is_none() && hits.len() as u64 != lines && i == keep {
                r.line(format!("... {} left out", count(lines - hits.len() as u64)));
            }
            let number = if i < keep { i as u64 } else { lines - (hits.len() - i) as u64 };
            let times = keys.get(&number).and_then(|k| again.get(k)).filter(|x| x.0 > 1);
            let times = times.map_or(String::new(), |x| format!("   {} times, last at {}", count(x.0), count(x.1)));
            let t = if many { format!("[{}] ", e.thread) } else { String::new() };
            let same = i > 0 && e.at == last;
            last = e.at;
            let when = match timed {
                true => format!("{}  ", clock(e.time, i.checked_sub(1).map(|i| hits[i].0.time))),
                false => String::new(),
            };
            r.line(format!("{:>14}  {when}{t}{l}{times}", if same { String::new() } else { count(e.at) }));
            let mut row =
                json!({"at": e.at, "time": e.time, "kind": kind(&e.what), "thread": e.thread, "pc": e.pc, "text": l});
            if let What::Call { name, raw, ret, sure, .. } = &e.what {
                (row["name"], row["args"], row["ret"]) = (json!(name), json!(raw), json!(ret));
                row["sure"] = format!("{sure:?}").to_lowercase().into();
            }
            rows.push(row);
        }
        r.put("total", n).put("rows", rows);
        let key = again.keys().map(|k| &k.1).filter(|k| k.starts_with("HK")).min();
        if let Some(k) = key.filter(|_| kinds.contains(&"missed")) {
            let place = if k.contains(" -> ") { k.replace(" -> ", "\\") } else { format!("{k}\\Test") };
            r.next(format!(
                "pretend run {} --at start --set 'registry:{place}=1'   sets it, a missing key is created. Then calls --kind missed shows what else is read there",
                self.id
            ));
        }
        if n == 0 && !words.is_empty() {
            r.line("nothing matches. Nt* matches a name, open any text in the line, a|b either one, -a excludes, a b requires both");
        }
        r.cut(
            max,
            &format!("pretend calls {} --lines {}  or a filter: pretend calls {} open", self.id, n.min(1000), self.id),
        );
        let (gone, first) = log.gone();
        if gone > 0 {
            r.partly(format!("{} from number {} on are missing, a long run keeps only the first and last ones. --at with an earlier moment shows more", some(gone, "call"), count(first)));
        }
        self.sureness(&mut r);
        Ok(r)
    }

    pub fn logged(&mut self, at: Moment) -> Res<u64> {
        self.goto(at)?;
        Ok(self.m.sys.log.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_of_day() {
        let t = 1_798_365_600_250_000_000;
        assert_eq!((day(t), clock(t, None).trim()), ("2026-12-27".into(), "10:00:00.250"));
        assert_eq!(clock(t, Some(t - 180_300_000_000)), "10:00:00.250     +180.3 s");
        assert_eq!(clock(t, Some(t - 5_000_000)), "10:00:00.250        +5 ms");
        assert_eq!(clock(t, Some(t - 7000)), "10:00:00.250        +7 us");
    }
}
