//! Power plans and their settings, as served to `powrprof.dll`. The defaults in `power.txt` are
//! written to the registry on first use, where changes by programs go too.

use super::reg::{Hive, DWORD, SZ};
use super::rpc::{In, Ndr, No, Service};
use super::*;

pub const PLANS: Service =
    Service { id: "6c9b7b96-45a8-4cca-9eb3-e21ccf8b5a89", name: "power plans", port: "umpo", call };

const LINES: &str = include_str!("power.txt");
const ROOT: &str = r"\Registry\Machine\SYSTEM\ControlSet001\Control\Power";
const OWN: &str = r"\Registry\Machine\SYSTEM\ControlSet001\Control\Power\User\PowerSchemes";
const NOT_FOUND: u32 = 2;
const INVALID_PARAMETER: u32 = 87;
const MORE_DATA: u32 = 234;
const NO_MORE_ITEMS: u32 = 259;
/// `NO_SUBGROUP_GUID`.
const NO_GROUP: &str = "fea3413e-7e05-4911-9a71-700331f1c294";

fn spelled(t: &str) -> String {
    t.strip_prefix('*').map_or(t.into(), |n| format!(r"@%SystemRoot%\system32\powrprof.dll,{n}"))
}

pub fn fill(h: &mut Hive) {
    let (user, all) = (h.make(OWN), h.make(&format!(r"{ROOT}\PowerSettings")));
    let (mut plans, mut group) = (vec![], all);
    let word = |h: &mut Hive, k: u32, name: &str, t: &str| {
        if !t.is_empty() {
            h.set(k, name, SZ, wide0(&spelled(t)))
        }
    };
    let number = |h: &mut Hive, k: u32, name: &str, t: Option<&str>| {
        if let Some(n) = t.and_then(|t| t.parse::<u32>().ok()) {
            h.set(k, name, DWORD, n.to_le_bytes().to_vec())
        }
    };
    for l in LINES.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split('|').collect();
        match f[0] {
            "plan" => {
                let k = h.add(user, f[1], root::INSTALLED);
                word(h, k, "FriendlyName", f[2]);
                word(h, k, "Description", f[3]);
                if plans.is_empty() {
                    h.set(user, "ActivePowerScheme", SZ, wide0(f[1]))
                }
                plans.push(f[1])
            }
            "group" => {
                group = h.add(all, f[1], root::INSTALLED);
                number(h, group, "Attributes", Some(f[2]));
                word(h, group, "FriendlyName", f[3]);
                word(h, group, "Description", f[4])
            }
            id => {
                let k = h.add(group, id, root::INSTALLED);
                number(h, k, "Attributes", Some(f[1]));
                let limits: Vec<&str> = f[2].split_whitespace().collect();
                for (i, n) in ["ValueMin", "ValueMax", "ValueIncrement"].iter().enumerate() {
                    number(h, k, n, limits.get(i).copied())
                }
                for (n, t) in [("ValueUnits", f[3]), ("FriendlyName", f[5]), ("Description", f[6])] {
                    word(h, k, n, t)
                }
                let now: Vec<&str> = f[4].split_whitespace().collect();
                if now.len() == plans.len() * 2 {
                    let d = h.add(k, "DefaultPowerSchemeValues", root::INSTALLED);
                    for (i, p) in plans.iter().enumerate() {
                        let k = h.add(d, p, root::INSTALLED);
                        number(h, k, "ACSettingIndex", Some(now[i * 2]));
                        number(h, k, "DCSettingIndex", Some(now[i * 2 + 1]))
                    }
                }
            }
        }
    }
}

fn guid(a: &mut In) -> Result<Option<String>, No> {
    Ok(if a.ptr()? { Some(rpc::uuid_text(&a.raw(16)?)) } else { None })
}

fn bytes_of(id: &str) -> Option<[u8; 16]> {
    let fits = id.len() == 36
        && id
            .chars()
            .enumerate()
            .all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { c == '-' } else { c.is_ascii_hexdigit() });
    fits.then(|| rpc::uuid(id))
}

fn buffer(a: &mut In) -> Result<Option<Vec<u8>>, No> {
    if !a.ptr()? {
        return Ok(None);
    }
    let n = a.u32()? as usize;
    Ok(Some(a.raw(n)?))
}

fn place(group: &Option<String>, setting: &Option<String>) -> String {
    let group = group.as_ref().filter(|g| *g != NO_GROUP);
    [group, setting.as_ref()].into_iter().flatten().fold(format!(r"{ROOT}\PowerSettings"), |p, x| format!("{p}\\{x}"))
}

fn asked(what: u32) -> Option<&'static str> {
    Some(match what {
        0 | 7 => "ACSettingIndex",
        1 | 8 => "DCSettingIndex",
        2 => "FriendlyName",
        3 => "Description",
        9 => "ValueMin",
        10 => "ValueMax",
        11 => "ValueIncrement",
        12 => "ValueUnits",
        13 => "IconResource",
        15 => "Attributes",
        _ => return None,
    })
}

fn give(b: Option<Vec<u8>>, room: u32, v: Result<Vec<u8>, u32>, end: impl FnOnce(Ndr) -> Ndr) -> Ndr {
    let (v, mut e) = match v {
        Ok(v) => (v, 0),
        Err(e) => (vec![], e),
    };
    let mut o = Ndr::new().ptr(b.is_some());
    match b {
        Some(mut b) => {
            if v.len() <= room as usize && v.len() <= b.len() {
                b[..v.len()].copy_from_slice(&v)
            } else {
                e = MORE_DATA
            }
            o = o.u32(b.len() as u32).raw(&b)
        }
        None if e == 0 && room == 0 => {}
        None if e == 0 => e = INVALID_PARAMETER,
        None => {}
    }
    end(o.u32(v.len() as u32)).u32(e)
}

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    w.fill_late(m, ROOT);
    let o = Ndr::new();
    let value = |w: &Windows, k: &str, n: &str| {
        w.reg.find(k).and_then(|k| w.reg.value(k, n)).map(|v| (v.kind, v.data.to_vec()))
    };
    let active = |w: &Windows| w.reg.text(OWN, "ActivePowerScheme").unwrap_or_default();
    match op {
        1 => {
            let (plan, group, other, setting) = (guid(a)?, guid(a)?, guid(a)?, guid(a)?);
            let _ = a.raw(1)?;
            let what = a.u32()?;
            let kind = if a.ptr()? { Some(a.u32()?) } else { None };
            let _which = a.u32()?;
            let b = buffer(a)?;
            let room = a.u32()?;
            let v = match asked(what) {
                _ if matches!(what, 4..=6) => {
                    w.partial(m, "the possible values of a power setting are not listed");
                    None
                }
                Some(name) if other.is_none() => {
                    let at = place(&group, &setting);
                    let at = if matches!(what, 7 | 8) {
                        format!(r"{at}\DefaultPowerSchemeValues\{}", plan.unwrap_or_default())
                    } else {
                        at
                    };
                    value(w, &at, name)
                }
                _ => return Err(No::Unknown(format!("unsupported query {what} about a setting"))),
            };
            let got = v.as_ref().map(|v| v.1.clone()).ok_or(NOT_FOUND);
            let kind = kind.map(|k| v.map_or(k, |v| v.0));
            let first = kind.map_or(Ndr::new().ptr(false), |k| Ndr::new().ptr(true).u32(k));
            let rest = give(b, room, got, |o| o.ptr(false));
            Ok(first.align(4).raw(&rest.b))
        }
        3 => {
            let (plan, group, setting) = (guid(a)?, guid(a)?, guid(a)?);
            let (_, what) = (a.u32()?, a.u32()?);
            let b = buffer(a)?;
            let room = a.u32()?;
            let Some(name) = asked(what) else {
                return Err(No::Unknown(format!("unsupported query {what} about a plan")));
            };
            let plan = plan.unwrap_or_else(|| active(w));
            let v = match (&group, &setting) {
                _ if what > 1 => value(
                    w,
                    &if setting.is_some() || group.is_some() {
                        place(&group, &setting)
                    } else {
                        format!("{OWN}\\{plan}")
                    },
                    name,
                ),
                (_, Some(s)) => {
                    let own = format!("{OWN}\\{plan}\\{}\\{s}", group.clone().unwrap_or(NO_GROUP.into()));
                    value(w, &own, name).or_else(|| {
                        value(w, &format!(r"{}\DefaultPowerSchemeValues\{plan}", place(&group, &setting)), name)
                    })
                }
                _ => None,
            };
            Ok(give(b, room, v.map(|v| v.1).ok_or(NOT_FOUND), |o| o.ptr(false)))
        }
        4 | 5 => {
            let (plan, group, setting) = (guid(a)?, guid(a)?, guid(a)?);
            let kind = a.ptr()?;
            if kind {
                a.u32()?;
            }
            let b = buffer(a)?;
            let room = a.u32()?;
            let plan = plan.unwrap_or_else(|| active(w));
            let name = asked(op - 4).unwrap();
            let own = format!(
                "{OWN}\\{plan}\\{}\\{}",
                group.clone().unwrap_or(NO_GROUP.into()),
                setting.clone().unwrap_or_default()
            );
            let v = value(w, &own, name)
                .or_else(|| value(w, &format!(r"{}\DefaultPowerSchemeValues\{plan}", place(&group, &setting)), name));
            let first = if kind { Ndr::new().ptr(true).u32(DWORD) } else { Ndr::new().ptr(false) };
            let rest = give(b, room, v.map(|v| v.1).ok_or(NOT_FOUND), |o| o);
            Ok(first.raw(&rest.b))
        }
        7 => {
            let (plan, group, setting) = (guid(a)?, guid(a)?, guid(a)?);
            let (_, what) = (a.u32()?, a.u32()?);
            let n = a.u32()? as usize;
            let data = a.raw(n)?;
            let Some(name) = asked(what).filter(|_| what < 4) else {
                return Err(No::Unknown(format!("unsupported setting {what} of a plan")));
            };
            let (Some(plan), Some(_)) = (plan, w.reg.find(&place(&group, &setting))) else {
                return Ok(o.u32(NOT_FOUND));
            };
            if w.reg.find(&format!("{OWN}\\{plan}")).is_none() {
                return Ok(o.u32(NOT_FOUND));
            }
            let path = [group.or(setting.as_ref().map(|_| NO_GROUP.into())), setting]
                .into_iter()
                .flatten()
                .fold(format!("{OWN}\\{plan}"), |p, x| format!("{p}\\{x}"));
            let k = w.reg.make(&path);
            w.write_value(m, k, name, if what < 2 { DWORD } else { SZ }, data);
            Ok(o.u32(0))
        }
        9 => Ok(o.u32(0)),
        10 => {
            let plan = guid(a)?;
            let there = plan.filter(|p| w.reg.find(&format!("{OWN}\\{p}")).is_some());
            let Some(p) = there else { return Ok(o.u32(NOT_FOUND)) };
            let k = w.reg.make(OWN);
            w.write_value(m, k, "ActivePowerScheme", SZ, wide0(&p));
            m.event(What::Process { text: format!("switches to the power plan {p}").into() });
            Ok(o.u32(0))
        }
        11 => Ok(o.raw(&rpc::uuid(&active(w))).u32(0)),
        13 | 14 => Ok(o.raw(&[0; 16]).u32(0)),
        15 => {
            a.raw(1)?;
            Ok(o.raw(&[0; 16]).u32(0))
        }
        26 => {
            let (_, group) = (guid(a)?, guid(a)?);
            let (what, index) = (a.u32()?, a.u32()?);
            let b = buffer(a)?;
            let room = a.u32()?;
            let path = match what {
                16 => OWN.to_string(),
                17 => format!(r"{ROOT}\PowerSettings"),
                18 => place(&group, &None),
                _ => return Ok(give(b, room, Err(INVALID_PARAMETER), |o| o)),
            };
            let below = w
                .reg
                .find(&path)
                .and_then(|k| w.reg.keys.get(k))
                .map_or(vec![], |k| k.subs.values().copied().collect());
            let list: Vec<[u8; 16]> = below.iter().filter_map(|k| bytes_of(&w.reg.keys.get(*k)?.name)).collect();
            let v = list.get(index as usize).map(|g| g.to_vec()).ok_or(NO_MORE_ITEMS);
            Ok(give(b, room, v, |o| o))
        }
        32 => Ok(o.u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}
