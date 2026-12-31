//! Kernel state for display: IRQL, drivers, devices, callbacks and timers.

use super::load::Phase;
use super::*;

pub type Row = (String, Vec<(&'static str, String)>);
pub const TOPICS: &[&str] = &["irql", "drivers", "devices", "callbacks", "timers"];

const MAJORS: [&str; 28] = [
    "create",
    "named pipe",
    "close",
    "read",
    "write",
    "query information",
    "set information",
    "query ea",
    "set ea",
    "flush",
    "query volume",
    "set volume",
    "directory",
    "file system control",
    "device control",
    "internal control",
    "shutdown",
    "lock",
    "cleanup",
    "mailslot",
    "query security",
    "set security",
    "power",
    "system control",
    "device change",
    "query quota",
    "set quota",
    "pnp",
];

fn priority(n: u64) -> &'static str {
    match n {
        0 => "PASSIVE_LEVEL",
        1 => "APC_LEVEL",
        2 => "DISPATCH_LEVEL",
        15 => "HIGH_LEVEL",
        _ => "device IRQL",
    }
}

pub fn look(m: &Machine, topic: &str) -> Option<Result<Vec<Row>, String>> {
    if !TOPICS.contains(&topic) {
        return None;
    }
    let crate::machine::Os::Windows(w) = &m.sys.os else { return Some(Err("drivers require Windows".into())) };
    if w.ke.is_none() {
        return Some(Err("no driver has been loaded in the emulated machine yet".into()));
    }
    Some(Ok(match topic {
        "irql" => w.look_irql(m),
        "drivers" => w.look_drivers(),
        "devices" => w.look_devices(m),
        "callbacks" => w.look_callbacks(),
        _ => w.look_timers(m),
    }))
}

impl Windows {
    fn look_irql(&self, m: &Machine) -> Vec<Row> {
        let now = Self::irql(m);
        let k = self.ke();
        let mut v = vec![(
            format!("irql {now} {}, thread {} of process {}", priority(now), m.tid(), m.pid()),
            vec![("irql", now.to_string()), ("thread", m.tid().to_string())],
        )];
        for t in m.sys.threads.iter().filter(|t| !t.dead && t.id != m.tid()) {
            let q = t.regs.sys[sys::CR8];
            if q > 0 && !k.sides.get(&t.id).is_some_and(|s| s.idle) {
                v.push((
                    format!("irql {q} {} in thread {}, which is not running at the moment", priority(q), t.id),
                    vec![("irql", q.to_string()), ("thread", t.id.to_string())],
                ))
            }
        }
        for (i, c) in k.cores.iter().enumerate().filter(|c| !c.1.dpcs.is_empty()) {
            v.push((
                format!("processor {i} has {} DPCs waiting", c.dpcs.len()),
                vec![("processor", i.to_string()), ("dpcs", c.dpcs.len().to_string())],
            ))
        }
        v
    }

    fn look_drivers(&self) -> Vec<Row> {
        let one = |d: &load::Driver| {
            let how = match d.phase {
                Phase::Starts => "is starting".to_string(),
                Phase::Runs => "runs".into(),
                Phase::Failed(s) => format!("did not start, {}", crate::windows::show::status(s as u64)),
                Phase::Gone => "is unloaded".into(),
            };
            let what = if d.library { "library" } else { "driver" };
            let less: Vec<&str> = d.missing.iter().take(6).map(|s| &s[..]).collect();
            let less = if less.is_empty() {
                String::new()
            } else {
                format!(". It imports missing functions: {}", less.join(", "))
            };
            let parts = vec![
                ("name", d.name.to_string()),
                ("state", how.clone()),
                ("base", hex(d.base)),
                ("object", hex(d.object)),
                ("path", d.path.to_string()),
            ];
            (format!("{what} {} {how}, at {:#x}, object {:#x}, {}{less}", d.name, d.base, d.object, d.path), parts)
        };
        self.ke().drivers.iter().map(one).collect()
    }

    fn look_devices(&self, m: &Machine) -> Vec<Row> {
        let mut v = vec![];
        for d in self.ke().io.devices.values().filter(|d| !d.gone) {
            let object = peek_n(m, d.at + 8, 8);
            let who = self.ke().drivers.iter().find(|x| x.object == object);
            let of = |i: usize| peek_n(m, object + 0x70 + i as u64 * 8, 8);
            let own =
                |i: &usize| who.is_some_and(|x| x.base != 0 && self.image_at(of(*i)).is_some_and(|p| p.base == x.base));
            let does: Vec<String> =
                (0..MAJORS.len()).filter(own).map(|i| format!("{} {}", MAJORS[i], self.place_name(of(i)))).collect();
            let name = if d.name.is_empty() { "an unnamed device" } else { &d.name };
            let driver = who.map_or("the system", |x| &x.name);
            let parts = vec![
                ("name", d.name.to_string()),
                ("at", hex(d.at)),
                ("driver", driver.to_string()),
                ("functions", does.join(", ")),
            ];
            v.push((format!("{name} at {:#x} of {driver}: {}", d.at, does.join(", ")), parts))
        }
        v
    }

    fn look_callbacks(&self) -> Vec<Row> {
        let k = self.ke();
        let mut v = vec![];
        let mut add = |kind: &str, f: u64, more: String| {
            let place = self.place_name(f);
            let line = format!("{kind:<10} {place}{}{more}", if more.is_empty() { "" } else { ", " });
            v.push((line, vec![("kind", kind.to_string()), ("function", place), ("address", hex(f)), ("more", more)]))
        };
        for (kind, l) in [("process", &k.ps.processes), ("thread", &k.ps.threads), ("image", &k.ps.images)] {
            l.iter().for_each(|x| add(kind, x.0, String::new()))
        }
        for x in &k.misc.watchers {
            for (kind, op, before, after) in &x.kinds {
                let op = ["", "new", "copied", "new and copied"][*op as usize & 3];
                for (f, when) in [(*before, "before"), (*after, "after")] {
                    if f != 0 {
                        add(
                            "handle",
                            f,
                            format!("{when} {op} handles to a {}, altitude {}", kind.to_lowercase(), x.altitude),
                        )
                    }
                }
            }
        }
        k.hooks.iter().for_each(|h| add("registry", h.func, String::new()));
        k.misc.callbacks.iter().for_each(|c| add(&c.kind, c.func, String::new()));
        v
    }

    fn look_timers(&self, m: &Machine) -> Vec<Row> {
        let mut v = vec![];
        for (at, (when, every, dpc)) in &self.ke().ke.timers {
            let ms = when.saturating_sub(m.now()) as f64 / 1e6;
            let f = if *dpc == 0 {
                "without a routine".to_string()
            } else {
                format!("then {}", self.place_name(peek_n(m, dpc + 0x18, 8)))
            };
            let again = if *every == 0 { String::new() } else { format!(", repeated every {} ms", every / 1_000_000) };
            v.push((
                format!("timer {} ends in {ms:.3} ms{again}, {f}", self.place_name(*at)),
                vec![("at", hex(*at)), ("ms", format!("{ms:.3}")), ("function", f)],
            ))
        }
        v
    }
}

pub fn is_idle(on: &str) -> bool {
    on == super::boot::NOTHING || matches!(on, "queued system work" | "queued processor work")
}
