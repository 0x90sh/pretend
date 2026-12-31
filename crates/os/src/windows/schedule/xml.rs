//! Task definitions in the XML format of [MS-TSCH]: validation, the normalized form the service
//! stores, and the compact notation of the built-in task table.

use super::times::{moment, span};
use crate::windows::manifest::{xml, Tag};

pub const SPACE: &str = "http://schemas.microsoft.com/windows/2004/02/mit/task";

pub mod no {
    pub const UNEXPECTED: u32 = 0x8004_1316;
    pub const SPACE: u32 = 0x8004_1317;
    pub const VALUE: u32 = 0x8004_1318;
    pub const MISSING: u32 = 0x8004_1319;
    pub const MALFORMED: u32 = 0x8004_131a;
    pub const TOO_MANY: u32 = 0x8004_131d;
}

/// The children each element may have, in the order they are written.
const INSIDE: &[(&str, &str)] = &[
    ("Task", "RegistrationInfo Principals Settings Data Triggers Actions"),
    ("RegistrationInfo", "Version Date SecurityDescriptor Source Author Description URI Documentation"),
    ("Principals", "Principal"),
    ("Principal", "UserId GroupId LogonType DisplayName RunLevel ProcessTokenSidType RequiredPrivileges"),
    ("RequiredPrivileges", "Privilege"),
    (
        "Settings",
        "AllowHardTerminate AllowStartOnDemand DisallowStartIfOnBatteries StopIfGoingOnBatteries Enabled ExecutionTimeLimit Hidden \
         MultipleInstancesPolicy Priority RestartOnFailure StartWhenAvailable DeleteExpiredTaskAfter WakeToRun RunOnlyIfNetworkAvailable \
         NetworkSettings NetworkProfileName RunOnlyIfIdle IdleSettings DisallowStartOnRemoteAppSession UseUnifiedSchedulingEngine Volatile \
         MaintenanceSettings",
    ),
    ("RestartOnFailure", "Count Interval"),
    ("NetworkSettings", "Name Id"),
    ("IdleSettings", "Duration WaitTimeout StopOnIdleEnd RestartOnIdle"),
    ("MaintenanceSettings", "Period Deadline Exclusive"),
    (
        "Triggers",
        "BootTrigger RegistrationTrigger IdleTrigger TimeTrigger EventTrigger LogonTrigger SessionStateChangeTrigger CalendarTrigger \
         WnfStateChangeTrigger",
    ),
    ("ValueQueries", "Value"),
    ("Repetition", "Interval Duration StopAtDurationEnd"),
    ("ScheduleByDay", "DaysInterval"),
    ("ScheduleByWeek", "WeeksInterval DaysOfWeek"),
    ("ScheduleByMonth", "DaysOfMonth Months"),
    ("ScheduleByMonthDayOfWeek", "Weeks DaysOfWeek Months"),
    ("DaysOfWeek", "Sunday Monday Tuesday Wednesday Thursday Friday Saturday"),
    ("DaysOfMonth", "Day"),
    ("Weeks", "Week"),
    ("Months", "January February March April May June July August September October November December"),
    ("Actions", "Exec ComHandler SendEmail ShowMessage"),
    ("Exec", "Command Arguments WorkingDirectory"),
    ("ComHandler", "ClassId Data"),
    ("ShowMessage", "Title Body"),
    ("SendEmail", "Server Subject To Cc Bcc ReplyTo From HeaderFields Body Attachments"),
];

const TRIGGER: &str = "StartBoundary EndBoundary Enabled ExecutionTimeLimit Delay Repetition RandomDelay StateChange UserId Subscription \
                       ValueQueries PeriodOfOccurrence NumberOfOccurrences MatchingElement ScheduleByDay ScheduleByWeek ScheduleByMonth \
                       ScheduleByMonthDayOfWeek StateName Data";
fn inside(name: &str) -> impl Iterator<Item = &'static str> {
    let list =
        if name.ends_with("Trigger") { TRIGGER } else { INSIDE.iter().find(|x| x.0 == name).map_or("", |x| x.1) };
    list.split_whitespace()
}

fn a_list(name: &str) -> bool {
    matches!(name, "Triggers" | "Actions")
}

/// Settings that are always written, with their defaults.
const ALWAYS: &[(&str, &str, &str)] = &[
    ("Settings", "DisallowStartIfOnBatteries", "true"),
    ("Settings", "StopIfGoingOnBatteries", "true"),
    ("Settings", "MultipleInstancesPolicy", "IgnoreNew"),
    ("Settings", "IdleSettings", ""),
    ("IdleSettings", "StopOnIdleEnd", "true"),
    ("IdleSettings", "RestartOnIdle", "false"),
];

const USUAL: &[(&str, &str)] = &[
    ("AllowHardTerminate", "true"),
    ("AllowStartOnDemand", "true"),
    ("Enabled", "true"),
    ("Hidden", "false"),
    ("Priority", "7"),
    ("StartWhenAvailable", "false"),
    ("WakeToRun", "false"),
    ("RunOnlyIfNetworkAvailable", "false"),
    ("RunOnlyIfIdle", "false"),
    ("DisallowStartOnRemoteAppSession", "false"),
    ("UseUnifiedSchedulingEngine", "false"),
    ("Volatile", "false"),
    ("RunLevel", "LeastPrivilege"),
    ("StopAtDurationEnd", "false"),
    ("Exclusive", "false"),
];

pub const LIMIT: i64 = 72 * 3600;

fn fits(name: &str, v: &str) -> bool {
    let number = |from: u32, to: u32| v.parse::<u32>().is_ok_and(|n| (from..=to).contains(&n));
    match name {
        "ExecutionTimeLimit"
        | "Duration"
        | "WaitTimeout"
        | "Interval"
        | "Delay"
        | "RandomDelay"
        | "DeleteExpiredTaskAfter"
        | "Period"
        | "Deadline"
        | "PeriodOfOccurrence" => span(v).is_some(),
        "StartBoundary" | "EndBoundary" | "Date" => moment(v, 0).is_some(),
        "Priority" => number(0, 10),
        "Count" => number(1, 255),
        "DaysInterval" => number(1, 365),
        "WeeksInterval" => number(1, 52),
        "Day" => v == "Last" || number(1, 31),
        "Week" => v == "Last" || number(1, 4),
        "MultipleInstancesPolicy" => ["IgnoreNew", "Queue", "Parallel", "StopExisting"].contains(&v),
        "LogonType" => ["S4U", "Password", "InteractiveToken", "InteractiveTokenOrPassword"].contains(&v),
        "RunLevel" => ["LeastPrivilege", "HighestAvailable"].contains(&v),
        "StateChange" => {
            ["ConsoleConnect", "ConsoleDisconnect", "RemoteConnect", "RemoteDisconnect", "SessionLock", "SessionUnlock"]
                .contains(&v)
        }
        "Enabled" => ["true", "false", "1", "0"].contains(&v),
        _ if USUAL.iter().any(|u| u.0 == name && (u.1 == "true" || u.1 == "false")) => {
            ["true", "false", "1", "0"].contains(&v)
        }
        _ if ALWAYS.iter().any(|a| a.1 == name && (a.2 == "true" || a.2 == "false")) => {
            ["true", "false", "1", "0"].contains(&v)
        }
        _ => true,
    }
}

#[derive(Debug, PartialEq)]
pub struct Bad {
    pub code: u32,
    pub line: u32,
    pub column: u32,
    pub node: String,
    pub value: String,
}

impl Bad {
    fn new(code: u32, node: &str, value: &str) -> Bad {
        Bad { code, line: 0, column: 0, node: node.into(), value: value.into() }
    }

    fn found_in(mut self, text: &str) -> Bad {
        let at = text.find(&format!("<{}", self.node)).unwrap_or(0) + 1;
        let before = &text[..at.min(text.len())];
        self.line = before.matches('\n').count() as u32 + 1;
        self.column = before.chars().rev().take_while(|c| *c != '\n').count() as u32 + 1;
        self
    }
}

pub fn read(text: &str) -> Result<Tag, Bad> {
    let t = xml(text.trim_start_matches('\u{feff}')).ok_or(Bad {
        line: 1,
        column: 1,
        ..Bad::new(no::MALFORMED, "", "")
    })?;
    check(&t).map_err(|b| b.found_in(text))?;
    Ok(t)
}

fn check(t: &Tag) -> Result<(), Bad> {
    if t.space != SPACE {
        return Err(Bad::new(no::SPACE, &t.name, &t.space));
    }
    if t.name != "Task" {
        return Err(Bad::new(no::UNEXPECTED, &t.name, ""));
    }
    let version = t.get("version").unwrap_or("1.0");
    if !["1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6"].contains(&version) {
        return Err(Bad::new(no::VALUE, "Task", version));
    }
    element(t)?;
    let actions = t.kid("Actions").ok_or(Bad::new(no::MISSING, "Actions", ""))?;
    match actions.kids.len() {
        0 => Err(Bad::new(no::MISSING, "Actions", "")),
        1..=32 => Ok(()),
        _ => Err(Bad::new(no::TOO_MANY, "Actions", "")),
    }?;
    if t.kid("Triggers").is_some_and(|t| t.kids.len() > 48) {
        return Err(Bad::new(no::TOO_MANY, "Triggers", ""));
    }
    Ok(())
}

fn element(t: &Tag) -> Result<(), Bad> {
    if t.name == "Data" {
        return Ok(());
    }
    for k in &t.kids {
        if k.space != SPACE {
            return Err(Bad::new(no::SPACE, &k.name, &k.space));
        }
        if !inside(&t.name).any(|n| n == k.name) {
            return Err(Bad::new(no::UNEXPECTED, &k.name, k.text.trim()));
        }
        if !fits(&k.name, k.text.trim()) {
            return Err(Bad::new(no::VALUE, &k.name, k.text.trim()));
        }
        element(k)?
    }
    let needs: &[&str] = match t.name.as_str() {
        "Exec" => &["Command"],
        "ComHandler" => &["ClassId"],
        "TimeTrigger" | "CalendarTrigger" => &["StartBoundary"],
        "Repetition" => &["Interval"],
        "EventTrigger" => &["Subscription"],
        "SessionStateChangeTrigger" => &["StateChange"],
        _ => &[],
    };
    if let Some(n) = needs.iter().find(|n| t.kid(n).is_none()) {
        return Err(Bad::new(no::MISSING, n, ""));
    }
    if t.name == "CalendarTrigger" && !t.kids.iter().any(|k| k.name.starts_with("ScheduleBy")) {
        return Err(Bad::new(no::MISSING, "CalendarTrigger", ""));
    }
    Ok(())
}

fn safe(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

pub fn leaf(name: &str, text: &str) -> Tag {
    Tag { space: SPACE.into(), name: name.into(), text: text.into(), ..Default::default() }
}

pub fn write(t: &Tag) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n");
    put(&mut out, t, 0);
    out
}

fn put(out: &mut String, t: &Tag, depth: usize) {
    let pad = "  ".repeat(depth);
    *out += &pad;
    *out += &format!("<{}", t.name);
    for a in ["version", "id", "Context", "name"] {
        if let Some(v) = t.get(a) {
            *out += &format!(" {a}=\"{}\"", safe(v).replace('"', "&quot;"))
        }
    }
    if depth == 0 {
        *out += &format!(" xmlns=\"{SPACE}\"")
    }
    let added: Vec<Tag> =
        ALWAYS.iter().filter(|a| a.0 == t.name && t.kid(a.1).is_none()).map(|a| leaf(a.1, a.2)).collect();
    let long = |k: &Tag| t.name == "Settings" && k.name == "ExecutionTimeLimit" && span(k.text.trim()) == Some(LIMIT);
    let unusual = |k: &&Tag| !long(k) && !USUAL.iter().any(|u| u.0 == k.name && u.1 == k.text.trim());
    let mut kids: Vec<&Tag> = t.kids.iter().filter(unusual).chain(&added).collect();
    if !a_list(&t.name) {
        kids.sort_by_key(|k| inside(&t.name).position(|n| n == k.name))
    }
    if !kids.is_empty() {
        *out += ">\r\n";
        for k in kids {
            put(out, k, depth + 1);
            *out += "\r\n"
        }
        *out += &format!("{pad}</{}>", t.name)
    } else if t.text.trim().is_empty() {
        *out += " />"
    } else {
        let text = t.text.trim();
        let text = match text {
            "1" | "0" if !fits(&t.name, "2") && fits(&t.name, "true") => ["false", "true"][(text == "1") as usize],
            _ => text,
        };
        *out += &format!(">{}</{}>", safe(text), t.name)
    }
}

/// Parses the compact notation: `Name#id=value`, `Name(inner)`, long values between backticks.
fn short(s: &mut &str) -> Vec<Tag> {
    let mut out = vec![];
    loop {
        *s = s.trim_start();
        let end = s.find(['=', '(', ')', ' ']).unwrap_or(s.len());
        if end == 0 {
            return out;
        }
        let (name, id) = s[..end].split_once('#').map_or((&s[..end], None), |(n, id)| (n, Some(id)));
        let mut t = leaf(name, "");
        t.attrs.extend(id.map(|id| ("id".into(), id.into())));
        *s = &s[end..];
        if let Some(r) = s.strip_prefix('(') {
            *s = r;
            t.kids = short(s);
            *s = s.strip_prefix(')').unwrap_or(s)
        } else if let Some(r) = s.strip_prefix("=`") {
            let (v, r) = r.split_once('`').unwrap_or((r, ""));
            t.text = v.into();
            *s = r
        } else if let Some(r) = s.strip_prefix('=') {
            let end = r.find([' ', ')']).unwrap_or(r.len());
            t.text = r[..end].into();
            *s = &r[end..]
        }
        out.push(t)
    }
}

pub struct Row {
    pub path: String,
    pub who: &'static str,
    pub sd: &'static str,
    rest: [&'static str; 5],
}

pub fn rows(text: &'static str) -> impl Iterator<Item = Row> {
    text.lines().filter(|l| !l.starts_with(['#']) && !l.starts_with("sd|") && !l.starts_with("folders|")).map(|l| {
        let mut f = l.split('|');
        let mut next = || f.next().unwrap_or("");
        let (name, version, who, sd) = (next(), next(), next(), next());
        Row { path: format!(r"\Microsoft\Windows\{name}"), who, sd, rest: [version, next(), next(), next(), next()] }
    })
}

impl Row {
    pub fn task(&self, sd: &str, installed: &str) -> Tag {
        let [version, about, settings, triggers, actions] = self.rest;
        let full = |s: &str| {
            s.replace('~', r"%systemroot%\system32\")
                .replace('^', r"%windir%\system32\")
                .replace("{installed}", installed)
        };
        let mut root = leaf("Task", "");
        root.attrs.push(("version".into(), format!("1.{version}")));
        let group = |name: &str, kids: Vec<Tag>| Tag { kids, ..leaf(name, "") };

        let mut info = vec![];
        for (n, v) in ["Source", "Author", "Description", "Date", "Version"].iter().zip(about.split(';')) {
            if !v.is_empty() {
                info.push(leaf(n, &full(v)))
            }
        }
        if !sd.is_empty() {
            info.push(leaf("SecurityDescriptor", sd))
        }
        info.push(leaf("URI", &self.path));

        let (who, id) = self.who.split_once(':').unwrap_or((self.who, ""));
        let (kind, sid) = match &who[..1] {
            "S" => ("UserId", "S-1-5-18"),
            "L" => ("UserId", "S-1-5-19"),
            "N" => ("UserId", "S-1-5-20"),
            "U" => ("GroupId", "S-1-5-32-545"),
            "A" => ("GroupId", "S-1-5-32-544"),
            "I" => ("GroupId", "S-1-5-4"),
            "E" => ("GroupId", "S-1-5-11"),
            _ => ("GroupId", "S-1-1-0"),
        };
        let mut principal = group("Principal", vec![leaf(kind, sid)]);
        if who.ends_with('+') {
            principal.kids.push(leaf("RunLevel", "HighestAvailable"))
        }
        principal.attrs.push(("id".into(), id.into()));

        let (bits, mut more) = settings.split_once(' ').unwrap_or((settings, ""));
        let mut set = short(&mut more);
        let on = |c: char| if bits.contains(c) { "true" } else { "false" };
        set.push(leaf("DisallowStartIfOnBatteries", on('b')));
        set.push(leaf("StopIfGoingOnBatteries", on('s')));
        set.push(leaf("UseUnifiedSchedulingEngine", on('u')));
        let many = [('q', "Queue"), ('p', "Parallel"), ('x', "StopExisting")]
            .iter()
            .find(|x| bits.contains(x.0))
            .map_or("IgnoreNew", |x| x.1);
        set.push(leaf("MultipleInstancesPolicy", many));
        let idle = leaf("StopOnIdleEnd", on('e'));
        match set.iter_mut().find(|t| t.name == "IdleSettings") {
            Some(t) => t.kids.push(idle),
            None => set.push(group("IdleSettings", vec![idle])),
        }

        let mut when = &*full(triggers);
        let mut acts = group("Actions", vec![]);
        acts.attrs.push(("Context".into(), id.into()));
        for a in actions.split("&&") {
            acts.kids.push(match a.strip_prefix('>') {
                Some(p) => {
                    let (command, arguments) = p.split_once(" <").map_or((p, None), |(c, a)| (c, Some(a)));
                    group(
                        "Exec",
                        [leaf("Command", &full(command))]
                            .into_iter()
                            .chain(arguments.map(|a| leaf("Arguments", &full(a))))
                            .collect(),
                    )
                }
                None => {
                    let (id, data) = a.split_once(' ').map_or((a, None), |(i, d)| (i, Some(d)));
                    group(
                        "ComHandler",
                        [leaf("ClassId", id)].into_iter().chain(data.map(|d| leaf("Data", d))).collect(),
                    )
                }
            })
        }
        root.kids = vec![
            group("RegistrationInfo", info),
            group("Principals", vec![principal]),
            group("Settings", set),
            group("Triggers", short(&mut when)),
            acts,
        ];
        root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(settings: &str, rest: &str) -> String {
        format!("<?xml version=\"1.0\"?>\n<Task version=\"1.2\" xmlns=\"{SPACE}\">\n  <Settings>{settings}</Settings>\n  {rest}\n</Task>")
    }

    const RUN: &str = "<Actions><Exec><Command>cmd &amp; more</Command></Exec></Actions>";

    #[test]
    fn what_the_service_keeps() {
        let t = read(&task("<Priority>7</Priority><Hidden>1</Hidden><Enabled>true</Enabled>", RUN)).unwrap();
        let text = write(&t);
        assert!(text.starts_with("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http"));
        assert!(text.contains("  <Settings>\r\n    <DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>\r\n"));
        assert!(text.contains("    <Hidden>true</Hidden>\r\n    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n    <IdleSettings>\r\n"));
        assert!(text.ends_with("      <Command>cmd &amp; more</Command>\r\n    </Exec>\r\n  </Actions>\r\n</Task>"));
        assert!(!text.contains("Priority") && !text.contains("Enabled"));
        assert_eq!(write(&read(&text).unwrap()), text)
    }

    #[test]
    fn what_is_wrong() {
        let code = |t: &str| read(t).err().map(|b| (b.code, b.node));
        assert_eq!(code("<Task"), Some((no::MALFORMED, "".into())));
        assert_eq!(code("<Task/>"), Some((no::SPACE, "Task".into())));
        assert_eq!(code(&task("<Colour/>", RUN)), Some((no::UNEXPECTED, "Colour".into())));
        assert_eq!(code(&task("", "")), Some((no::MISSING, "Actions".into())));
        assert_eq!(code(&task("", "<Actions><Exec/></Actions>")), Some((no::MISSING, "Command".into())));
        let b = read(&task("\n      <Priority>11</Priority>", RUN)).err().unwrap();
        assert_eq!((b.code, b.line, b.column, &*b.value), (no::VALUE, 4, 8, "11"));
    }

    #[test]
    fn the_table() {
        let mut n = 0;
        for r in rows(super::super::TABLE) {
            let text = write(&r.task("", "2025-11-14T16:10:11"));
            if let Err(b) = read(&text) {
                panic!("{}: {b:?}\n{text}", r.path)
            }
            n += 1
        }
        assert!(n > 170)
    }
}
