//! The computer as WMI objects. The facts come from the same sources as for the other calls: the
//! registry, the firmware tables, the devices, the accounts, the services.

mod files;
mod hardware;
mod links;
mod net;
mod plug;
mod programs;
mod storage;
mod system;

use super::object::{Object, Value};
use super::wql::{Place, Test};
use super::*;
use crate::windows::token;
pub use system::os_name;

macro_rules! row {
    ($($name:tt: $v:expr),* $(,)?) => { vec![$(($name, Value::from($v))),*] };
}
use row;
type Row = Vec<(&'static str, Value)>;

struct Maker<'a> {
    w: &'a mut Windows,
    m: &'a mut Machine,
    class: &'a Arc<Class>,
    test: Option<&'a Test>,
    out: Vec<Object>,
}

impl Maker<'_> {
    /// Adds an object. The name `*` sets caption, description and name, and properties that all
    /// objects of the class share are filled in.
    fn add(&mut self, row: Row) {
        let mut o = Object::new(self.class);
        let os = os_name(self.w);
        for (i, p) in self.class.properties.iter().enumerate() {
            let v: &str = match &*p.name {
                "CreationClassName" => &self.class.name,
                "SystemCreationClassName" | "CSCreationClassName" => "Win32_ComputerSystem",
                "SystemName" | "CSName" => &self.m.sys.world.host,
                "OSCreationClassName" => "Win32_OperatingSystem",
                "OSName" => &os,
                _ => continue,
            };
            o.values[i] = v.into()
        }
        for (n, v) in row {
            if n == "*" {
                for n in ["Caption", "Description", "Name"] {
                    o.set(n, v.clone())
                }
            } else {
                debug_assert!(self.class.place(n).is_some(), "{} has no {n}", self.class.name);
                o.set(n, v)
            }
        }
        self.out.push(o)
    }

    fn text(&self, key: &str, name: &str) -> String {
        self.w.reg.text(&format!(r"\Registry\Machine\{key}"), name).unwrap_or_default()
    }

    fn number(&self, key: &str, name: &str) -> Option<u32> {
        let k = self.w.reg.find(&format!(r"\Registry\Machine\{key}"))?;
        Some(u32::from_le_bytes(self.w.reg.value(k, name)?.data.get(..4)?.try_into().ok()?))
    }

    fn mine(&self, key: &str, name: &str) -> Option<String> {
        self.w.reg.text(&format!(r"\Registry\User\{}\{key}", token::user_sid(&self.m.sys.world.me).text()), name)
    }

    fn below(&self, key: &str) -> Vec<String> {
        let k = self.w.reg.find(&format!(r"\Registry\Machine\{key}")).and_then(|k| self.w.reg.keys.get(k));
        k.map_or(vec![], |k| k.subs.values().filter_map(|n| Some(self.w.reg.keys.get(*n)?.name.to_string())).collect())
    }

    fn texts(&self, key: &str, name: &str) -> Vec<String> {
        let k = self.w.reg.find(&format!(r"\Registry\Machine\{key}"));
        let v = k.and_then(|k| self.w.reg.value(k, name)).map_or(String::new(), |v| from_wide(&v.data));
        v.split('\0').filter(|t| !t.is_empty()).map(|t| t.to_string()).collect()
    }

    fn time(&self, unix: u64) -> String {
        time(unix, minutes_ahead(self.w))
    }
}

pub fn minutes_ahead(w: &Windows) -> i64 {
    let k = w.reg.find(r"\Registry\Machine\SYSTEM\CurrentControlSet\Control\TimeZoneInformation");
    let v = k.and_then(|k| w.reg.value(k, "ActiveTimeBias")).and_then(|v| v.data.get(..4)?.try_into().ok());
    -v.map_or(0, |b| i32::from_le_bytes(b) as i64)
}

fn calendar(unix: u64, ahead: i64) -> [u64; 6] {
    let t = (unix / 1_000_000_000).saturating_add_signed(ahead * 60);
    let (days, rest) = (t / 86_400, t % 86_400);
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    [yoe + era * 400 + (month <= 2) as u64, month, doy - (153 * mp + 2) / 5 + 1, rest / 3600, rest / 60 % 60, rest % 60]
}

fn time(unix: u64, ahead: i64) -> String {
    let [y, mo, d, h, mi, s] = calendar(unix, ahead);
    format!(
        "{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}.{:06}{}{:03}",
        unix / 1000 % 1_000_000,
        if ahead < 0 { '-' } else { '+' },
        ahead.abs()
    )
}

/// Classes whose objects Windows hides: always, or from callers without administrator rights.
const CLOSED: &[(&str, bool, u32)] = &[
    ("MSAcpi_ThermalZoneTemperature", true, no::ACCESS),
    ("Win32_ServerConnection", true, no::ACCESS),
    ("Win32_ServerSession", true, no::ACCESS),
    ("Win32_ConnectionShare", true, no::ACCESS),
    ("Win32_SessionConnection", true, no::ACCESS),
    ("Win32_InstalledStoreProgram", true, no::ACCESS),
    ("Win32_InstalledWin32Program", true, no::ACCESS),
    ("Win32_InstalledProgramFramework", true, no::ACCESS),
    ("WmiMonitorBrightness", false, no::SUPPORT),
    ("MSStorageDriver_FailurePredictStatus", false, no::SUPPORT),
    ("Win32_LogicalFileSecuritySetting", false, no::CAPABLE),
    ("Win32_LogicalFileOwner", false, no::CAPABLE),
];

pub fn all(
    w: &mut Windows,
    m: &mut Machine,
    here: &str,
    c: &Arc<Class>,
    test: Option<&Test>,
) -> Result<Option<Vec<Object>>, Why> {
    let written = w.wmi.objects.iter().filter(|(s, o)| **s == *here && o.class.name == c.name).map(|x| x.1.clone());
    let mut out: Vec<Object> = written.collect();
    if let Some((_, _, code)) = CLOSED
        .iter()
        .find(|(n, boss, _)| *n == &*c.name && !(*boss && w.acting(m).has(&token::sid(5, &[32, 544]), false)))
    {
        return Err(Why::Code(*code));
    }
    let mut k = Maker { w, m, class: c, test, out: vec![] };
    let built = own(&mut k, here)?
        || net::ping(&mut k)?
        || hardware::all(&mut k)
        || plug::all(&mut k)
        || storage::all(&mut k)
        || net::all(&mut k)
        || system::all(&mut k)
        || programs::all(&mut k)
        || files::all(&mut k)?
        || links::all(&mut k, here)?;
    out.append(&mut k.out);
    let made = built || !c.dynamic || !out.is_empty();
    Ok(made.then_some(out))
}

pub fn one(w: &mut Windows, m: &mut Machine, here: &str, c: &Arc<Class>, p: &Place) -> Result<Option<Object>, Why> {
    if let Some(o) = files::one(w, m, c, p) {
        return Ok(o);
    }
    let list = all(w, m, here, c, None)?.ok_or_else(|| not_built(&c.name))?;
    for o in list {
        if p.is(&o).map_err(Why::Code)? {
            return Ok(Some(o));
        }
    }
    Ok(None)
}

pub fn not_built(class: &str) -> Why {
    Why::No(No::Unknown(format!("WMI class {class} has no data for the emulated machine")))
}

pub fn links(
    w: &mut Windows,
    m: &mut Machine,
    here: &str,
    c: &Arc<Class>,
    from: &Object,
) -> Result<Option<Vec<Object>>, Why> {
    if let Some(list) = files::links(m, c, from) {
        return Ok(Some(list));
    }
    all(w, m, here, c, None)
}

fn own(k: &mut Maker, here: &str) -> Result<bool, Why> {
    match &*k.class.name {
        "__NAMESPACE" => {
            let below =
                cim::names().filter_map(|n| n.strip_prefix(here)?.strip_prefix('\\')).filter(|n| !n.contains('\\'));
            for n in below.collect::<std::collections::BTreeSet<_>>() {
                k.add(row! { "Name": n })
            }
        }
        "__Win32Provider" => {
            let names: std::collections::BTreeSet<Arc<str>> = cim::all(here)
                .iter()
                .filter(|c| c.dynamic && !c.provider.is_empty())
                .map(|c| c.provider.clone())
                .collect();
            for n in names {
                k.add(row! { "Name": &*n })
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn moments() {
        assert_eq!(time(1_763_136_611_500_000_000, 0), "20251114161011.500000+000");
        assert_eq!(time(1_709_164_800_000_000_000, 60), "20240229010000.000000+060");
        assert_eq!(time(1_709_164_800_000_000_000, -300), "20240228190000.000000-300");
    }
}
