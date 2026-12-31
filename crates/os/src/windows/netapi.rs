//! The workstation and server services, [MS-WKST] and [MS-SRVS], and the domain role query,
//! [MS-DSSP]. The machine is a member of a workgroup or of a domain whose controller is out of
//! reach, offers only the default shares, and has no connections.

use super::rpc::{In, Ndr, No, Service};
use super::*;
use crate::owner::{guid, CONTROLLER};

const NT: u32 = 500;
const DENIED: u32 = 5;
const NO_SERVER: u32 = 53;
const NOT_SUPPORTED: u32 = 50;
const BAD: u32 = 87;
const LEVEL: u32 = 124;
const NO_SHARE: u32 = 2310;
const NO_USER: u32 = 2221;
const NOT_CONNECTED: u32 = 2250;
const VERSION: [u32; 2] = [10, 0];

fn maybe(a: &mut In) -> Result<Option<String>, No> {
    Ok(if a.ptr()? { Some(a.text()?) } else { None })
}

fn none(level: u32, levels: &[u32], e: u32) -> Result<Ndr, No> {
    let o = Ndr::new().u32(level);
    Ok(if levels.contains(&level) { o.ptr(false).u32(e) } else { o.u32(LEVEL) })
}

struct Asked {
    level: u32,
    wishes: u32,
    known: bool,
    goes_on: bool,
}

impl Asked {
    fn read(a: &mut In, levels: &[u32]) -> Result<Asked, No> {
        let (all, level) = (a.u32()?, a.u32()?);
        let known = levels.contains(&level);
        if known && a.ptr()? {
            a.u32s(2)?;
        }
        a.u32()?;
        Ok(Asked { level, wishes: all & !0xffff, known, goes_on: a.ptr()? })
    }

    fn give(&self, n: u32) -> Ndr {
        let o = Ndr::new().u32s(&[self.level | self.wishes, self.level]).ptr(true).u32(n).ptr(n > 0);
        if n > 0 {
            o.u32(n)
        } else {
            o
        }
    }

    fn end(&self, o: Ndr, n: u32, e: u32) -> Ndr {
        let o = o.u32(n).ptr(self.goes_on);
        if self.goes_on {
            o.u32(0).u32(e)
        } else {
            o.u32(e)
        }
    }

    fn empty(&self, e: u32) -> Ndr {
        match self.known {
            true => self.end(self.give(0), 0, e),
            false => self.end(Ndr::new().u32s(&[self.level | self.wishes, self.level]), 0, LEVEL),
        }
    }
}

pub const WORKSTATION: Service =
    Service { id: "6bffd098-a112-3610-9833-46c3f87e345a", name: "workstation service", port: "", call: workstation };
const SETTINGS: [u32; 35] = [
    0, 0xfa, 0x10, 0x258, 0x32, 0x3c, 0x200, 0x11, 0x1800, 0xa, 0x1f4, 0xa, 0x1f4, 0xa, 0x3ff, 0, 3, 0x14, 5, 0xe10, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 0,
];

fn workstation(_: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    maybe(a)?;
    let (o, host, me) = (Ndr::new(), m.sys.world.host.clone(), m.sys.world.me.clone());
    let (group, realm) = (me.group(), me.realm(&host));
    let server = me.flat().map_or(host.to_string(), |_| CONTROLLER.into());
    match op {
        0 => {
            let level = a.u32()?;
            let o = o.u32(level).ptr(true);
            let names = |o: Ndr| o.u32(NT).ptr(true).ptr(true).u32s(&VERSION);
            Ok(match level {
                100 => names(o).text(&host).text(&group),
                101 => names(o).ptr(true).text(&host).text(&group).text(""),
                102 => names(o).ptr(true).u32(1).text(&host).text(&group).text(""),
                502 => o.u32s(&SETTINGS),
                _ => return none(level, &[1010, 1013, 1018, 1046], LEVEL),
            }
            .u32(0))
        }
        2 => {
            let list = Asked::read(a, &[0, 1])?;
            if !list.known {
                return Ok(list.empty(0));
            }
            let o = list.give(1).ptr(true);
            let o = match list.level {
                0 => o.text(&me.user),
                _ => o.ptr(true).ptr(true).ptr(true).text(&me.user).text(&realm).text("").text(&server),
            };
            Ok(list.end(o, 1, 0))
        }
        3 => {
            let level = a.u32()?;
            let o = o.u32(level).ptr(true);
            Ok(match level {
                0 => o.ptr(true).text(&me.user),
                1 => o.ptr(true).ptr(true).ptr(true).ptr(true).text(&me.user).text(&realm).text("").text(&server),
                1101 => o.ptr(true).text(""),
                _ => return none(level, &[], LEVEL),
            }
            .u32(0))
        }
        5 => {
            let list = Asked::read(a, &[0])?;
            if !list.known {
                return Ok(list.empty(0));
            }
            let mac: String = me.mac.iter().map(|b| format!("{b:02X}")).collect();
            let o = list.give(1).u32s(&[0xffff, 0]).ptr(true).ptr(true).u32(0x400);
            Ok(list.end(o.text(&ports::netbios(&me)).text(&mac), 1, 0))
        }
        8 => {
            let level = a.u32()?;
            if !(0..=5).contains(&level) || a.u32()? != level || !a.ptr()? {
                return Ok(o.ptr(false).u32(LEVEL));
            }
            let there: Vec<bool> = (0..if level == 0 { 2 } else { 3 }).map(|_| a.ptr()).collect::<Result<_, _>>()?;
            let user = level > 1 && {
                a.u32s(4)?;
                a.ptr()?
            };
            match level {
                2 => drop(a.u32()?),
                3 => drop(a.u32s(2)?),
                4 => drop(a.u32s(4)?),
                5 => drop(a.u32s(8)?),
                1 => drop(a.u32s(4)?),
                _ => (),
            }
            let texts: Vec<Option<String>> =
                there.iter().map(|t| if *t { a.text().map(Some) } else { Ok(None) }).collect::<Result<_, _>>()?;
            let user = if user { format!(" as {}", a.text()?) } else { String::new() };
            let share = texts[1].clone().unwrap_or_default();
            if texts[0].as_ref().is_none_or(|local| local.is_empty())
                && file::share_of(&m.sys.world.files, &share).is_ok()
            {
                return Ok(o.ptr(false).u32(0));
            }
            m.event(What::Net { text: format!("tried to connect to the share {share}{user}").into() });
            Ok(o.ptr(false).u32(if share.starts_with(r"\\") { NO_SERVER } else { BAD }))
        }
        9 => Ok(o.u32(0).ptr(false).u32(NOT_CONNECTED)),
        10 => Ok(o.u32(NOT_CONNECTED)),
        11 => Ok(Asked::read(a, &[0, 1, 2, 3])?.empty(0)),
        13 => {
            let start = filetime(m.unix().saturating_sub(m.now()));
            Ok(o.ptr(true).u64(start).raw(&[0; 12 * 8 + 28 * 4]).u32(0))
        }
        // `NetSetupWorkgroupName` or `NetSetupDomainName`
        20 => Ok(o.ptr(true).text(&group).u32(2 + me.flat().is_some() as u32).u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}

pub const SERVER: Service =
    Service { id: "4b324fc8-1670-01d3-1278-5a47bf6ee188", name: "server service", port: "", call: server };

pub struct Share {
    pub name: &'static str,
    pub kind: u32,
    pub remark: &'static str,
    pub path: &'static str,
}

pub const SHARES: [Share; 3] = [
    Share { name: "ADMIN$", kind: 0x8000_0000, remark: "Remote Admin", path: r"C:\WINDOWS" },
    Share { name: "C$", kind: 0x8000_0000, remark: "Default share", path: r"C:\" },
    Share { name: "IPC$", kind: 0x8000_0003, remark: "Remote IPC", path: "" },
];

impl Share {
    fn fields(&self, o: Ndr, level: u32) -> Ndr {
        match level {
            0 => o.ptr(true),
            1 => o.ptr(true).u32(self.kind).ptr(true),
            501 => o.ptr(true).u32(self.kind).ptr(true).u32(0),
            _ => {
                let o = o.ptr(true).u32(self.kind).ptr(true).u32s(&[0, u32::MAX, 0]).ptr(true).ptr(false);
                match level {
                    502 => o.u32(0).ptr(false),
                    503 => o.ptr(true).u32(0).ptr(false),
                    _ => o,
                }
            }
        }
    }

    fn texts(&self, o: Ndr, level: u32) -> Ndr {
        match level {
            0 => o.text(self.name),
            1 | 501 => o.text(self.name).text(self.remark),
            503 => o.text(self.name).text(self.remark).text(self.path).text("*"),
            _ => o.text(self.name).text(self.remark).text(self.path),
        }
    }
}

const FULL: &[u32] = &[0, 1, 2, 501, 502, 503];
const LEVELS: &[u32] = &[0, 1, 2, 501, 502, 503, 1004, 1005, 1006, 1501];

fn server(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    maybe(a)?;
    let (o, host, boss) = (Ndr::new(), m.sys.world.host.clone(), w.elevated(m));
    match op {
        21 => {
            let level = a.u32()?;
            let o = o.u32(level).ptr(true);
            // SV_TYPE_WORKSTATION, SV_TYPE_SERVER, SV_TYPE_NT
            let about = |o: Ndr| o.u32(NT).ptr(true).u32s(&VERSION).u32(0x1003).ptr(true);
            Ok(match level {
                100 => o.u32(NT).ptr(true).text(&host),
                101 => about(o).text(&host).text(""),
                102 if boss => about(o).u32s(&[20, 15, 0, 240, 3000, 0]).ptr(true).text(&host).text("").text(r"c:\"),
                102 | 103 | 502 | 503 if !boss => return none(level, &[102, 103, 502, 503], DENIED),
                _ => return none(level, &[103, 502, 503, 599], LEVEL),
            }
            .u32(0))
        }
        15 | 36 => {
            let list = Asked::read(a, FULL)?;
            if !list.known {
                return Ok(list.empty(0));
            }
            let (n, level) = (SHARES.len() as u32, list.level);
            let o = SHARES.iter().fold(list.give(n), |o, s| s.fields(o, level));
            let o = SHARES.iter().fold(o, |o, s| s.texts(o, level));
            Ok(list.end(o, n, 0))
        }
        16 => {
            let (name, level) = (a.text()?, a.u32()?);
            let Some(s) = SHARES.iter().find(|s| s.name.eq_ignore_ascii_case(&name)) else {
                return none(level, LEVELS, NO_SHARE);
            };
            match level {
                1005 => Ok(o.u32(level).ptr(true).u32(0).u32(0)),
                l if FULL.contains(&l) => Ok(s.texts(s.fields(o.u32(level).ptr(true), level), level).u32(0)),
                _ => none(level, LEVELS, LEVEL),
            }
        }
        14 | 17 if !boss => Ok(o.ptr(false).u32(DENIED)),
        18 | 19 if !boss => Ok(o.u32(DENIED)),
        8 | 9 => {
            maybe(a)?;
            if op == 9 {
                maybe(a)?;
            }
            Ok(Asked::read(a, if op == 8 { &[0, 1] } else { &[2, 3] })?.empty(if boss { 0 } else { DENIED }))
        }
        12 => {
            maybe(a)?;
            let who = maybe(a)?.filter(|u| !u.is_empty() && !u.eq_ignore_ascii_case(&m.sys.world.me.user));
            let list = Asked::read(a, &[0, 1, 2, 10, 502])?;
            let e = match list.level {
                0 | 10 if who.is_some() => NO_USER,
                0 | 10 => 0,
                1 | 2 | 502 if boss => 0,
                _ => DENIED,
            };
            Ok(list.empty(e))
        }
        24 => {
            let start = m.unix().saturating_sub(m.now()) / 1_000_000_000;
            Ok(o.ptr(true).u32(start as u32).u32s(&[0; 16]).u32(0))
        }
        28 => Ok(o.ptr(true).u32s(&clock(m.unix(), m.now())).u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}

fn clock(unix: u64, up: u64) -> [u32; 12] {
    let s = unix / 1_000_000_000;
    let (day, second) = (s / 86400, s % 86400);
    let (y, month, d) = date(day);
    let hundredths = unix % 1_000_000_000 / 10_000_000;
    [s, up / 1_000_000, second / 3600, second / 60 % 60, second % 60, hundredths, 0, 310, d, month, y, (day + 4) % 7]
        .map(|x| x as u32)
}

fn date(day: u64) -> (u64, u64, u64) {
    let leap = |y: u64| (y % 4 == 0 && y % 100 != 0 || y % 400 == 0) as u64;
    let (mut y, mut left) = (1970, day);
    while left >= 365 + leap(y) {
        left -= 365 + leap(y);
        y += 1
    }
    let months = [31, 28 + leap(y), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut month = 0;
    while left >= months[month] {
        left -= months[month];
        month += 1
    }
    (y, month as u64 + 1, left + 1)
}

pub const ROLE: Service =
    Service { id: "3919286a-b10c-11d0-9ba8-00c04fd92ef5", name: "domain role", port: "", call: role };
fn role(_: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let (o, me) = (Ndr::new(), m.sys.world.me.clone());
    if op != 0 {
        return Ok(o.u32(NOT_SUPPORTED));
    }
    Ok(match a.u16()? {
        1 => {
            // a member workstation whose domain has a GUID, or a workstation on its own
            let (joined, id) = (me.flat().is_some(), me.domain_ids().1);
            let o = o.ptr(true).u32(1).u32s(&if joined { [1, 0x0100_0000] } else { [0, 0] });
            let o = o.ptr(true).ptr(joined).ptr(joined);
            let o = o.raw(&if joined { guid(id) } else { [0; 16] }).text(&me.group());
            if joined { o.text(&me.domain).text(&me.domain) } else { o }.u32(0)
        }
        2 => o.ptr(true).u32(2).u32s(&[0, 0]).u32(0),
        3 => o.ptr(true).u32(3).u32(0).u32(0),
        _ => o.ptr(false).u32(BAD),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days() {
        assert_eq!(date(0), (1970, 1, 1));
        assert_eq!(date(19_782), (2024, 2, 29));
        assert_eq!(date(19_783), (2024, 3, 1));
        assert_eq!(date(20_453), (2025, 12, 31));
        assert_eq!(
            clock(20_450 * 86_400_000_000_000 + 3_661_250_000_000, 0)[2..12],
            [1, 1, 1, 25, 0, 310, 28, 12, 2025, 0]
        );
    }
}
