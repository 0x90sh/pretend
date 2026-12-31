//! Windows of the program: what a user would see and what a user would do.

use crate::say::{some, Reply};
use crate::session::Session;
use pretend_os::windows::screen::{self, Act, Check, Entry, Pane};
use pretend_os::windows::shot::{self, What};
use pretend_os::{Machine, Os};
use serde_json::{json, Value};

type Res<T> = Result<T, String>;

const ACTS: [&str; 7] = ["type", "add", "click", "choose", "menu", "key", "close"];

pub fn act_words(s: &str) -> Option<(&'static str, &str)> {
    let (kind, rest) = s.split_once(':')?;
    let kind = ACTS.iter().find(|a| **a == kind.trim())?;
    Some((kind, rest.trim()))
}

pub fn alone(s: &str) -> bool {
    act_words(s).is_some_and(|a| matches!(a.0, "click" | "menu" | "key" | "close"))
}

fn plain_text(t: &str) -> String {
    t.split('\t').next().unwrap_or(t).replace('&', "").trim_end_matches("...").trim().to_lowercase()
}

fn every<'a>(all: &'a [Pane], f: &mut dyn FnMut(&'a Pane)) {
    for p in all {
        f(p);
        every(&p.children, f)
    }
}

fn by_handle(all: &[Pane], h: u32) -> Option<&Pane> {
    let mut hit = None;
    every(all, &mut |p| {
        if p.hwnd == h {
            hit = Some(p)
        }
    });
    hit
}

fn name(p: &Pane) -> String {
    // IDC_STATIC controls have all bits of the id set
    let id = if p.id > 0 && p.id != 65535 { format!("{}", p.id) } else { format!("{:#x}", p.hwnd) };
    format!("{id} {} {}", class_name(&p.class), quote(&p.text, 60))
}

/// .NET wraps the class name of the control: `WindowsForms10.EDIT.app.0.34f5582`.
fn class_name(c: &str) -> &str {
    c.strip_prefix("WindowsForms10.").and_then(|r| r.split_once(".app.")).map_or(c, |x| {
        if x.0.starts_with("Window.") {
            "Form"
        } else {
            x.0
        }
    })
}

fn window(all: &[Pane], what: &str) -> Res<u32> {
    let what = what.trim_matches(['"', '\'']);
    let near = || {
        let (part, mut v) = (plain_text(what), vec![]);
        every(all, &mut |p| {
            if p.visible && !part.is_empty() && plain_text(&p.text).contains(&part) {
                v.push(p.hwnd)
            }
        });
        (v.len() == 1 && screen::find_drawn(all, what).is_none()).then(|| v[0])
    };
    screen::find(all, what).or_else(near).ok_or_else(|| {
        let mut v = vec![];
        every(all, &mut |p| {
            if p.visible && v.len() < 20 {
                v.push(name(p))
            }
        });
        if v.is_empty() {
            return format!("there is no window {what:?}, no window is visible now");
        }
        let mut drawn = vec![];
        every(all, &mut |p| drawn.extend(p.drawn.iter().filter(|_| p.visible).map(|d| quote(&d.text, 60))));
        if !drawn.is_empty() {
            drawn.truncate(20);
            v.push(format!("and drawn by the program {}", drawn.join(" ")))
        }
        format!("there is no window {what:?}. There are: {}", v.join(", "))
    })
}

fn button(all: &[Pane], what: &str) -> Option<u32> {
    let text = plain_text(what);
    let same = |p: &Pane| {
        p.visible
            && p.enabled
            && p.class.eq_ignore_ascii_case("button")
            && !text.is_empty()
            && plain_text(&p.text) == text
    };
    let mut found = vec![];
    for top in all {
        every(std::slice::from_ref(top), &mut |p| {
            if same(p) {
                found.push((!top.front, p.hwnd))
            }
        })
    }
    found.iter().min_by_key(|f| f.0).map(|f| f.1)
}

fn entry(all: &[Entry], what: &str) -> Option<u32> {
    if let Some(n) = crate::expr::number(what) {
        return Some(n as u32);
    }
    let (first, rest) = what.split_once('/').map_or((what, None), |x| (x.0, Some(x.1)));
    for e in all {
        if plain_text(&e.text) == plain_text(first) {
            return match rest {
                Some(r) => entry(&e.entries, r),
                None => Some(e.id),
            };
        }
    }
    if rest.is_none() {
        all.iter().find_map(|e| entry(&e.entries, what))
    } else {
        None
    }
}

fn entries(all: &[Entry], before: &str, out: &mut Vec<String>) {
    for e in all.iter().filter(|e| !e.text.is_empty()) {
        let t = format!("{before}{}", e.text.split('\t').next().unwrap_or("").replace('&', ""));
        if e.entries.is_empty() {
            let how = if e.enabled { "" } else { " (disabled)" };
            out.push(format!("{} {t}{}{how}", e.id, if e.checked { " (checked)" } else { "" }))
        } else {
            entries(&e.entries, &format!("{t}/"), out)
        }
    }
}

pub fn act(m: &mut Machine, kind: &str, what: &str, value: Option<&[u8]>, number: Option<u64>) -> Res<Act> {
    let all = screen::list(m);
    if all.is_empty() {
        return Err(format!("{kind}: the program has no window at this moment"));
    }
    let text = value.map(|b| String::from_utf8_lossy(b).into_owned());
    let front = all.iter().find(|p| p.front).map_or(0, |p| p.hwnd);
    let bare = what.trim_matches(['"', '\'']).to_string();
    Ok(match kind {
        "type" | "choose" if window(&all, what).ok().and_then(|w| by_handle(&all, w)?.range).is_some() => {
            let p = by_handle(&all, window(&all, what)?).unwrap();
            let r = p.range.unwrap();
            let n = number.map(|n| n as i64).or(text.as_deref().and_then(|t| t.trim().parse().ok()));
            let n = n
                .filter(|n| *n >= r[1] as i64 && *n <= r[2] as i64)
                .ok_or(format!("{what} takes a number from {} to {}, now it is {}", r[1], r[2], r[0]))?;
            if p.class.to_lowercase().contains("progress") {
                return Err(format!("{what} only shows progress, a user cannot move it"));
            }
            Act::Choose { window: p.hwnd, entry: n as i32 as u32 }
        }
        "type" | "add" => {
            let text = text.or(number.map(|n| n.to_string())).unwrap_or_default();
            Act::Type { window: window(&all, what)?, text, add: kind == "add" }
        }
        "click" => {
            let place = |w| -> Option<(&str, [i32; 2])> {
                let (w, p): (&str, &str) = str::rsplit_once(w, '@').unwrap_or(("", w));
                let (x, y) = p.split_once(',')?;
                Some((w, [x.trim().parse().ok()?, y.trim().parse().ok()?]))
            };
            let unseen = "nothing visible can be clicked";
            match place(&bare) {
                Some(("", at)) => {
                    let from = shot::corner(m, What::Windows).ok_or(unseen)?;
                    Act::Click { window: 0, at: Some([from[0].saturating_add(at[0]), from[1].saturating_add(at[1])]) }
                }
                Some((w, at)) => {
                    let (window, at) = shot::under(m, window(&all, w)?, at).ok_or(unseen)?;
                    Act::Click { window, at: Some(at) }
                }
                None => {
                    match (button(&all, &bare).map_or_else(|| window(&all, what), Ok), screen::find_drawn(&all, &bare))
                    {
                        (Ok(window), _) => Act::Click { window, at: None },
                        (_, Some((window, at))) => Act::Click { window, at: Some(at) },
                        (Err(e), _) => return Err(e),
                    }
                }
            }
        }
        "choose" => {
            let w = window(&all, what)?;
            let list = by_handle(&all, w).map(|p| p.entries.clone()).unwrap_or_default();
            let has = some(list.len() as u64, "entry");
            let i = match (number, text) {
                (Some(n), _) => n as usize,
                (_, Some(t)) => list
                    .iter()
                    .position(|e| plain_text(e) == plain_text(&t))
                    .ok_or(format!("the list {what} has no entry {t:?}, it has {has}"))?,
                _ => return Err("choose takes a number or text: choose:103=2, choose:103=\"English\"".into()),
            };
            if i >= list.len() {
                return Err(format!("the list {what} has {has}, the first is 0"));
            }
            Act::Choose { window: w, entry: i as u32 }
        }
        "menu" => {
            let (w, e) = match text.or(number.map(|n| n.to_string())) {
                Some(e) => (window(&all, what)?, e),
                None => (0, bare),
            };
            let menu = by_handle(&all, if w == 0 { front } else { w }).map(|p| p.menu.clone()).unwrap_or_default();
            let id = entry(&menu, &e).ok_or_else(|| {
                let mut v = vec![];
                entries(&menu, "", &mut v);
                let first = e.split('/').next().unwrap_or("");
                if screen::find_drawn(&all, first).is_some() {
                    return format!("the menu with {first:?} is drawn by the program itself: click:{first}, then pretend look windows, then click what appears");
                }
                format!("the menu has no {e:?}{}", if v.is_empty() { String::new() } else { format!(". It has: {}", v.join(", ")) })
            })?;
            Act::Menu { window: w, id }
        }
        "key" => match text {
            Some(k) => Act::Key { window: window(&all, what)?, key: k },
            None => Act::Key { window: 0, key: bare },
        },
        _ => Act::Close { window: if bare.is_empty() { 0 } else { window(&all, what)? } },
    })
}

pub fn act_text(m: &mut Machine, a: &Act) -> String {
    let all = screen::list(m);
    let w = |h: &u32| match by_handle(&all, *h) {
        Some(p) => name(p),
        None if *h == 0 => "the window in front".into(),
        None => format!("{h:#x}"),
    };
    match a {
        Act::Type { window, text, add } => format!(
            "types {} into {}{}",
            quote(text, 200),
            w(window),
            if *add { ", after the existing text" } else { "" }
        ),
        Act::Click { window: 0, at: Some(a) } => format!("clicks at {},{} of the screen", a[0], a[1]),
        Act::Click { window, at } => {
            format!("clicks {}{}", w(window), at.map_or(String::new(), |a| format!(" at {},{}", a[0], a[1])))
        }
        Act::Choose { window, entry } if by_handle(&all, *window).is_some_and(|p| p.range.is_some()) => {
            format!("moves {} to {}", w(window), *entry as i32)
        }
        Act::Choose { window, entry } => format!("chooses entry {entry} of {}", w(window)),
        Act::Menu { window, id } => format!("chooses {id} in the menu of {}", w(window)),
        Act::Key { window, key } => format!("presses {key} in {}", w(window)),
        Act::Close { window } => format!("closes {}", w(window)),
    }
}

pub fn asks(m: &mut Machine, stuck: &str) -> String {
    if !stuck.starts_with("waits for the user") {
        return "waits forever".into();
    }
    let all = screen::list(m);
    let Some(p) = all.iter().find(|p| p.visible && p.front).or(all.iter().find(|p| p.visible)) else {
        return "waits for the user".into();
    };
    let mut said = vec![];
    every(&p.children, &mut |c| {
        if c.visible && c.class.eq_ignore_ascii_case("static") && !c.text.trim().is_empty() {
            said.push(quote(&c.text, 100))
        }
    });
    let title = quote(&p.text, 60);
    if p.class == "#32770" && said.len() <= 2 && !said.is_empty() {
        format!("window {title}: {}", said.join(" "))
    } else {
        format!("window {title}")
    }
}

pub fn draws_itself(m: &mut Machine) -> Option<u32> {
    let all = screen::list(m);
    let p = all.iter().find(|p| p.visible && p.front)?;
    (p.menu.is_empty() && !p.children.iter().any(|c| c.visible)).then_some(p.hwnd)
}

pub fn hint(m: &mut Machine) -> String {
    let all = screen::list(m);
    let Some(p) =
        all.iter().find(|p| p.visible && p.enabled && p.front).or(all.iter().find(|p| p.visible && p.enabled))
    else {
        return "--set key:Enter".into();
    };

    fn flat<'a>(p: &'a Pane, v: &mut Vec<&'a Pane>) {
        for c in p.children.iter().filter(|c| c.visible && c.enabled) {
            v.push(c);
            flat(c, v)
        }
    }
    let mut v = vec![];
    flat(p, &mut v);
    fn depth(p: &Pane, h: u32) -> Option<usize> {
        p.children.iter().find_map(|c| if c.hwnd == h { Some(0) } else { depth(c, h).map(|d| d + 1) })
    }
    let is = |c: &Pane, what: &str| c.class.to_ascii_lowercase().contains(what);
    let twice = |id: i64| v.iter().filter(|c| c.id == id).count() > 1;
    let num = |c: &Pane| if c.id > 0 && c.id < 0x10000 && !twice(c.id) { c.id.to_string() } else { c.hwnd.to_string() };
    let word = |t: &str| {
        let t = t.replace('&', "");
        let plain = !t.is_empty() && t.len() <= 24 && t.chars().all(|c| c.is_alphanumeric());
        let one = v.iter().filter(|c| c.text.replace('&', "") == t).count() == 1;
        (plain && one).then_some(t)
    };
    let mut say = vec![];
    if let Some(c) = v.iter().find(|c| is(c, "edit") && c.entries.is_empty()) {
        say.push(format!("'type:{}=\"text\"'", num(c)))
    }
    if let Some(c) = v.iter().find(|c| c.range.is_some() && !is(c, "progress")) {
        say.push(format!("choose:{}={}", num(c), c.range.unwrap()[2]))
    } else if let Some(c) = v.iter().find(|c| c.entries.len() > 1 && !is(c, "status")) {
        say.push(format!("choose:{}=1", num(c)))
    }
    if let Some(c) = v.iter().find(|c| c.default && is(c, "button")).or(v
        .iter()
        .rev()
        .filter(|c| is(c, "button") && c.checked.is_none())
        .max_by_key(|c| depth(p, c.hwnd)))
    {
        say.push(format!("click:{}", word(&c.text).unwrap_or_else(|| num(c))))
    }
    if let Some(e) = p.menu.iter().find(|e| e.enabled && !e.text.is_empty()) {
        let name = |e: &screen::Entry| e.text.split('\t').next().unwrap_or("").replace('&', "");
        let mut t = name(e);
        if let Some(x) = e.entries.iter().find(|x| x.enabled && !x.text.is_empty()) {
            t += &format!("/{}", name(x))
        }
        say.push(if t.contains(' ') { format!("'menu:{t}'") } else { format!("menu:{t}") })
    }
    if say.is_empty() {
        return "--set key:Enter, or key:Tab, close:".into();
    }
    say.iter().map(|s| format!("--set {s}")).collect::<Vec<_>>().join(" ") + ", or key:Enter, close:"
}

impl Session {
    pub fn windows(&mut self, r: &mut Reply, max: usize, brief: bool) -> Value {
        let all = screen::list(&mut self.m);
        let shown = if brief { vec![] } else { self.consoles(r, max) };
        if all.is_empty() {
            if shown.is_empty() {
                r.line("no windows");
            }
            return shown.into();
        }
        let hidden = all.iter().filter(|p| !p.visible).count();
        let mut v = vec![];
        for p in &all {
            let mut lines = vec![];
            v.push(self.pane(p, 0, p.visible, &mut lines, max));
            if brief && !p.enabled {
                lines.truncate(1)
            }
            r.lines.extend(lines)
        }
        if hidden > 0 {
            r.line(format!("and {} not visible, --json lists them", some(hidden as u64, "window")));
        }
        v.extend(shown);
        v.into()
    }

    pub fn picture(&mut self, r: &mut Reply, of: Option<&str>) -> Res<Value> {
        let Os::Windows(w) = &self.m.sys.os else {
            return Err("pictures are only available for Windows programs".into());
        };
        let written = w.cons.values().any(|c| c.screens.values().any(|s| !s.text().is_empty()));
        if !r.data["raw"].is_null() {
            return Err("one picture at a time".into());
        }
        let all = screen::list(&mut self.m);
        let what = match of.map(|t| t.trim_matches(['"', '\''])) {
            Some("console") if written => What::Console(1),
            Some("console") => {
                return Err(
                    "nothing is written on the screen of the console. Standard output is in pretend look output".into(),
                )
            }
            Some(w) => What::Window(window(&all, w)?),
            None if shot::corner(&self.m, What::Windows).is_some() => What::Windows,
            None if written => What::Console(1),
            None => return Err("nothing can be seen at this moment: no window and no text in the console".into()),
        };
        let s = shot::take(&mut self.m, what).ok_or("that window is not visible at this moment")?;
        let (what, end) = match what {
            What::Windows => ("the windows".to_string(), String::new()),
            What::Window(h) => (by_handle(&all, h).map_or(String::new(), name), format!("-{h:x}")),
            What::Console(_) => ("the console".into(), "-console".into()),
        };
        r.line(format!("picture of {what}, {} by {} pixels", s.size[0], s.size[1]));
        let moment = self.name(self.cur).replace('@', "-").replace(',', "");
        r.put("raw", json!({"b64": crate::look::b64(&s.png), "kind": "image/png", "name": format!("{}-{moment}{end}.png", self.id)}));
        Ok(json!({"size": s.size.to_vec(), "at": s.at.to_vec()}))
    }

    fn consoles(&self, r: &mut Reply, max: usize) -> Vec<Value> {
        let Os::Windows(w) = &self.m.sys.os else { return vec![] };
        let mut v = vec![];
        for (n, c) in &w.cons {
            let Some(s) = c.screens.get(&c.seen).or(c.screens.get(&0)) else { continue };
            let text = s.text();
            if text.is_empty() {
                continue;
            }
            let title = if c.title.is_empty() { String::new() } else { format!(" {}", quote(&c.title, 60)) };
            let whose = if *n == 1 { "" } else { ", not visible" };
            let from = s.part_shown();
            let at = (s.at.0 - from.x.0, s.at.1 - from.y.0);
            r.line(format!(
                "console{title}{whose}, {} by {}, cursor in column {} of line {}",
                s.window.0,
                s.window.1,
                at.0 + 1,
                at.1 + 1
            ));
            let skip = text.len().saturating_sub(max.max(8) - 2);
            if skip > 0 {
                r.line(format!("  ... {skip} lines above"));
            }
            for l in &text[skip..] {
                r.line(format!("  | {l}"));
            }
            v.push(json!({"console": n, "title": &*c.title, "cursor": [at.0, at.1], "size": [s.window.0, s.window.1], "lines": text}))
        }
        v
    }

    fn pane(&mut self, p: &Pane, deep: usize, show: bool, out: &mut Vec<String>, max: usize) -> Value {
        let empty = p.class.eq_ignore_ascii_case("static") && p.text.is_empty();
        if show && !(empty && p.children.is_empty()) {
            self.pane_lines(p, deep, out, max.min(40))
        }
        let children: Vec<Value> =
            p.children.iter().map(|c| self.pane(c, deep + 1, show && c.visible, out, max)).collect();
        json!({
            "hwnd": p.hwnd, "class": p.class, "id": p.id, "text": p.text, "visible": p.visible, "enabled": p.enabled, "front": p.front,
            "focused": p.focused, "default": p.default, "password": p.password,
            "checked": p.checked.map(|c| match c { Check::Yes => "yes", Check::No => "no", Check::Between => "between" }),
            "entries": p.entries, "chosen": p.chosen, "range": p.range.map(|r| r.to_vec()), "rect": p.rect.to_vec(), "pid": p.pid, "tid": p.tid, "proc": p.proc, "dialog": p.dialog,
            "drawn": p.drawn.iter().map(|d| json!({"text": &*d.text, "rect": d.rect.to_vec()})).collect::<Vec<_>>(),
            "owner": p.owner, "menu": p.menu.iter().map(entry_json).collect::<Vec<_>>(), "children": children,
        })
    }

    fn not_of_system(&self, at: u64) -> bool {
        let m = crate::names::Names::module_of(&self.m, at);
        m.is_none_or(|m| !m.path.to_lowercase().replace('\\', "/").trim_start_matches('/').starts_with("c:/windows/"))
    }

    fn pane_lines(&mut self, p: &Pane, deep: usize, out: &mut Vec<String>, max: usize) {
        let belongs = format!("belongs to {:#x}", p.owner);
        let place = p.range.map_or(String::new(), |r| screen::range_text(&r));
        let notes: Vec<&str> = [
            (p.front, "in front"),
            (!p.enabled, "disabled"),
            (p.default, "default"),
            (p.password, "hides what is typed"),
            (p.checked == Some(Check::Yes), "checked"),
            (p.checked == Some(Check::No), "not checked"),
            (p.checked == Some(Check::Between), "half checked"),
            (p.focused, "has the keyboard focus"),
            (p.range.is_some(), &place),
            (p.owner != 0, &belongs),
        ]
        .into_iter()
        .filter_map(|(yes, t)| yes.then_some(t))
        .collect();
        let mut line = format!(
            "{:1$}{2}",
            "",
            deep * 2,
            name(&Pane { text: String::new(), ..p.clone() }).trim_end_matches("\"\"")
        );
        line += &quote(&p.text, 300);
        if !notes.is_empty() {
            line += &format!("  ({})", notes.join(", "))
        }
        for (t, at) in [("dialog function", p.dialog), ("window function", p.proc)] {
            if at != 0 && self.not_of_system(at) {
                line += &format!("  {t} {}", self.show_addr(at))
            }
        }
        out.push(line);
        let pad = deep * 2 + 2;
        for (i, e) in p.entries.iter().enumerate().take(max) {
            out.push(format!(
                "{:pad$}{i}: {}{}",
                "",
                quote(e, 120),
                if p.chosen.contains(&(i as u32)) { "  (chosen)" } else { "" }
            ))
        }
        if p.entries.len() > max {
            out.push(format!("{:pad$}... {} in total", "", some(p.entries.len() as u64, "entry")))
        }
        let mut rows: Vec<(i32, Vec<String>)> = vec![];
        for d in p.drawn.iter().take(400) {
            let at = d.rect[1];
            match rows.last_mut().filter(|r| (r.0 - at).abs() <= 3) {
                Some(r) => r.1.push(quote(&d.text, 200)),
                None => rows.push((at, vec![quote(&d.text, 200)])),
            }
        }
        for (_, r) in rows.iter().take(max) {
            out.push(format!("{:pad$}drawn: {}", "", r.join("  ")))
        }
        if rows.len() > max {
            out.push(format!(
                "{:pad$}... {} with drawn text in total, --json lists them",
                "",
                some(rows.len() as u64, "line")
            ))
        }
        let mut menu = vec![];
        entries(&p.menu, "", &mut menu);
        if !menu.is_empty() {
            out.push(format!("{:pad$}menu: {}", "", menu.join(", ")))
        }
    }
}

pub fn quote(t: &str, max: usize) -> String {
    let t = t.replace("\r\n", "\n");
    if t.chars().count() > max {
        format!("{:?}...", t.chars().take(max).collect::<String>())
    } else {
        format!("{t:?}")
    }
}

fn entry_json(e: &Entry) -> Value {
    json!({"id": e.id, "text": e.text, "enabled": e.enabled, "checked": e.checked, "entries": e.entries.iter().map(entry_json).collect::<Vec<_>>()})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_button_and_not_the_title() {
        let pane = |hwnd: u32, class: &str, text: &str, children: Vec<Pane>| Pane {
            hwnd,
            class: class.into(),
            text: text.into(),
            visible: true,
            enabled: true,
            children,
            ..Pane::default()
        };
        let mut all = vec![
            pane(1, "#32770", "Open", vec![pane(2, "Button", "&Open", vec![]), pane(3, "Button", "Cancel", vec![])]),
            pane(4, "#32770", "Save", vec![pane(5, "Button", "&Open", vec![])]),
        ];
        assert_eq!((button(&all, "Open"), button(&all, "Save"), button(&all, "")), (Some(2), None, None));
        all[1].front = true;
        assert_eq!((button(&all, "open"), button(&all, "Cancel")), (Some(5), Some(3)));
    }
}
