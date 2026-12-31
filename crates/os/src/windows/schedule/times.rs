//! When tasks start: XML timestamps and durations, and the schedules of triggers. Times are seconds
//! since 1970 in local time.

use crate::windows::manifest::Tag;

pub const DAY: i64 = 86_400;

pub fn day_of(y: i64, month: i64, day: i64) -> i64 {
    // the year starts in March, which puts the leap day last
    let y = y - (month <= 2) as i64;
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

pub fn date_of(day: i64) -> [i64; 3] {
    let z = day + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    [yoe + era * 400 + (month <= 2) as i64, month, doy - (153 * mp + 2) / 5 + 1]
}

fn days_in(y: i64, month: i64) -> i64 {
    let next = if month == 12 { day_of(y + 1, 1, 1) } else { day_of(y, month + 1, 1) };
    next - day_of(y, month, 1)
}

pub fn system_time(t: i64) -> [u16; 8] {
    let (day, s) = (t.div_euclid(DAY), t.rem_euclid(DAY));
    let [y, month, d] = date_of(day);
    [y, month, (day + 4).rem_euclid(7), d, s / 3600, s / 60 % 60, s % 60, 0].map(|v| v as u16)
}

pub fn from_system_time(t: &[u16; 8]) -> i64 {
    let [y, month, _, d, h, min, s, _] = t.map(|v| v as i64);
    day_of(y, month.clamp(1, 12), d) * DAY + h * 3600 + min * 60 + s
}

pub fn moment(s: &str, ahead: i64) -> Option<i64> {
    let b = s.as_bytes();
    let sign = |i: usize, c: u8| b.get(i) == Some(&c);
    if !(sign(4, b'-') && sign(7, b'-') && sign(10, b'T') && sign(13, b':') && sign(16, b':')) {
        return None;
    }
    let n =
        |from: usize, to: usize| s.get(from..to).filter(|t| t.bytes().all(|c| c.is_ascii_digit()))?.parse::<i64>().ok();
    let (y, month, d, h, min, sec) = (n(0, 4)?, n(5, 7)?, n(8, 10)?, n(11, 13)?, n(14, 16)?, n(17, 19)?);
    if !(1..=12).contains(&month) || d < 1 || d > days_in(y, month) || h > 23 || min > 59 || sec > 59 {
        return None;
    }
    let t = day_of(y, month, d) * DAY + h * 3600 + min * 60 + sec;
    let mut rest = s.get(19..)?;
    if let Some(r) = rest.strip_prefix('.') {
        let end = r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len());
        if end == 0 {
            return None;
        }
        rest = &r[end..]
    }
    match rest.as_bytes() {
        [] => Some(t),
        b"Z" => Some(t + ahead * 60),
        [c @ (b'+' | b'-'), _, _, b':', _, _] => {
            let off = rest.get(1..3)?.parse::<i64>().ok()? * 60 + rest.get(4..6)?.parse::<i64>().ok()?;
            Some(t + (ahead - if *c == b'+' { off } else { -off }) * 60)
        }
        _ => None,
    }
}

pub fn written(t: i64) -> String {
    let [y, month, _, d, h, min, s, _] = system_time(t);
    format!("{y:04}-{month:02}-{d:02}T{h:02}:{min:02}:{s:02}")
}

/// `P1DT2H30M` in seconds; a month counts as 30 days.
pub fn span(s: &str) -> Option<i64> {
    let (mut rest, mut all, mut in_day) = (s.strip_prefix('P')?, 0i64, false);
    if rest.is_empty() || rest.ends_with('T') {
        return None;
    }
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('T').filter(|_| !in_day) {
            (rest, in_day) = (r, true);
            continue;
        }
        let end = rest.find(|c: char| !c.is_ascii_digit())?;
        let n: i64 = rest[..end].parse().ok()?;
        let unit = match (in_day, rest.as_bytes()[end]) {
            (false, b'Y') => 365 * DAY,
            (false, b'M') => 30 * DAY,
            (false, b'D') => DAY,
            (true, b'H') => 3600,
            (true, b'M') => 60,
            (true, b'S') => 1,
            _ => return None,
        };
        all = all.checked_add(n.checked_mul(unit)?)?;
        rest = &rest[end + 1..]
    }
    Some(all)
}

const DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

enum Days {
    Once,
    Every(i64),
    Weekly(i64, u32),
    /// Months and days of the month as bits; day bit 0 is the last day.
    Monthly(u32, u32),
    /// Months, weeks of the month and weekdays as bits; week bit 0 is the last week.
    MonthlyBy(u32, u32, u32),
}

impl Days {
    fn is(&self, day: i64, first: i64) -> bool {
        let week_day = (day + 4).rem_euclid(7);
        match self {
            Days::Once => day == first,
            Days::Every(n) => (day - first) % n == 0,
            Days::Weekly(n, days) => {
                let week = |d: i64| (d + 4).div_euclid(7);
                days >> week_day & 1 != 0 && (week(day) - week(first)) % n == 0
            }
            Days::Monthly(months, days) => {
                let [y, month, d] = date_of(day);
                months >> (month - 1) & 1 != 0 && (days >> d & 1 != 0 || days & 1 != 0 && d == days_in(y, month))
            }
            Days::MonthlyBy(months, weeks, days) => {
                let [y, month, d] = date_of(day);
                let last = weeks & 1 != 0 && d + 7 > days_in(y, month);
                months >> (month - 1) & 1 != 0 && days >> week_day & 1 != 0 && (weeks >> ((d + 6) / 7) & 1 != 0 || last)
            }
        }
    }
}

pub struct Plan {
    start: i64,
    end: i64,
    days: Days,
    again: Option<(i64, i64)>,
}

fn bits(t: Option<&Tag>, names: &[&str]) -> u32 {
    t.map_or(0, |t| names.iter().enumerate().filter(|(_, n)| t.kid(n).is_some()).fold(0, |v, (i, _)| v | 1 << i))
}

impl Plan {
    pub fn of(t: &Tag, ahead: i64) -> Option<Plan> {
        if t.say("Enabled") == Some("false") {
            return None;
        }
        let days = match t.name.as_str() {
            "TimeTrigger" => Days::Once,
            "CalendarTrigger" => {
                let number = |t: &Tag, n: &str| t.say(n).and_then(|v| v.parse().ok()).unwrap_or(1).max(1);
                let list = |t: Option<&Tag>| {
                    let one = |k: &Tag| {
                        if k.text.trim() == "Last" {
                            Some(0)
                        } else {
                            k.text.trim().parse::<u32>().ok().filter(|n| *n < 32)
                        }
                    };
                    t.map_or(0, |t| t.kids.iter().filter_map(one).fold(0u32, |v, n| v | 1 << n))
                };
                let months = |t: &Tag| t.kid("Months").map_or(0xfff, |m| bits(Some(m), &MONTHS));
                if let Some(d) = t.kid("ScheduleByDay") {
                    Days::Every(number(d, "DaysInterval"))
                } else if let Some(d) = t.kid("ScheduleByWeek") {
                    Days::Weekly(number(d, "WeeksInterval"), bits(d.kid("DaysOfWeek"), &DAYS))
                } else if let Some(d) = t.kid("ScheduleByMonth") {
                    Days::Monthly(months(d), list(d.kid("DaysOfMonth")))
                } else {
                    let d = t.kid("ScheduleByMonthDayOfWeek")?;
                    Days::MonthlyBy(months(d), list(d.kid("Weeks")), bits(d.kid("DaysOfWeek"), &DAYS))
                }
            }
            _ => return None,
        };
        let again = t.kid("Repetition").and_then(|r| {
            let every = r.say("Interval").and_then(span).filter(|n| *n > 0)?;
            Some((every, r.say("Duration").and_then(span).unwrap_or(i64::MAX)))
        });
        let end = t.say("EndBoundary").and_then(|e| moment(e, ahead)).unwrap_or(i64::MAX);
        Some(Plan { start: moment(t.say("StartBoundary")?, ahead)?, end, days, again })
    }

    pub fn next(&self, after: i64) -> Option<i64> {
        let first = self.start.div_euclid(DAY);
        let back = self.again.map_or(0, |a| a.1.min(40 * DAY));
        let once = matches!(self.days, Days::Once);
        let from = if once { first } else { first.max((after - back).div_euclid(DAY) - 1) };
        let mut found = None::<i64>;
        for day in from..=if once { from } else { from + 366 * 5 } {
            if !self.days.is(day, first) {
                continue;
            }
            let at = self.start + (day - first) * DAY;
            if at > after {
                found = Some(found.map_or(at, |f| f.min(at)));
                break;
            }
            if let Some((every, long)) = self.again {
                let t = at.saturating_add(((after - at) / every + 1).saturating_mul(every));
                if t - at < long {
                    found = Some(found.map_or(t, |f| f.min(t)))
                }
            }
        }
        found.filter(|t| *t <= self.end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::manifest::xml;

    fn next(inner: &str, after: &str) -> String {
        let t = xml(inner).unwrap();
        Plan::of(&t, 60).and_then(|p| p.next(moment(after, 60).unwrap())).map_or("none".into(), written)
    }

    #[test]
    fn moments_and_spans() {
        assert_eq!(written(moment("2024-02-29T23:59:59", 0).unwrap()), "2024-02-29T23:59:59");
        assert_eq!(written(moment("2024-02-29T23:59:59.123Z", 60).unwrap()), "2024-03-01T00:59:59");
        assert_eq!(written(moment("2024-01-01T00:00:00+02:00", 60).unwrap()), "2023-12-31T23:00:00");
        for bad in ["2023-02-29T00:00:00", "2023-02-28 00:00:00", "2023-02-28T24:00:00", "", "2023-02-28T00:00:00x"] {
            assert!(moment(bad, 0).is_none(), "{bad}")
        }
        assert_eq!(span("P1DT2H3M4S"), Some(DAY + 7384));
        assert_eq!(span("P1M"), Some(30 * DAY));
        for bad in ["", "P", "PT", "1D", "P1H", "PT1D", "P99999999999999999999D"] {
            assert!(span(bad).is_none(), "{bad}")
        }
    }

    #[test]
    fn next_starts() {
        let once = "<TimeTrigger><StartBoundary>2026-12-24T18:00:00</StartBoundary></TimeTrigger>";
        assert_eq!(next(once, "2026-12-01T00:00:00"), "2026-12-24T18:00:00");
        assert_eq!(next(once, "2026-12-24T18:00:00"), "none");
        let six = "<TimeTrigger><StartBoundary>2004-01-02T00:00:00</StartBoundary><Repetition><Interval>PT6H</Interval></Repetition></TimeTrigger>";
        assert_eq!(next(six, "2026-12-26T07:56:55"), "2026-12-26T12:00:00");
        let calendar = |start: &str, inner: &str| {
            format!("<CalendarTrigger><StartBoundary>{start}</StartBoundary>{inner}</CalendarTrigger>")
        };
        let day = calendar(
            "2026-01-01T10:00:00",
            "<Repetition><Interval>PT1H</Interval><Duration>PT3H</Duration></Repetition><ScheduleByDay><DaysInterval>2</DaysInterval></ScheduleByDay>",
        );
        assert_eq!(next(&day, "2026-01-03T11:30:00"), "2026-01-03T12:00:00");
        assert_eq!(next(&day, "2026-01-03T12:30:00"), "2026-01-05T10:00:00");
        let week = calendar(
            "2026-12-01T09:00:00",
            "<ScheduleByWeek><DaysOfWeek><Monday/><Friday/></DaysOfWeek></ScheduleByWeek>",
        );
        assert_eq!(next(&week, "2026-12-26T00:00:00"), "2026-12-28T09:00:00");
        let month = calendar(
            "2026-01-01T09:00:00",
            "<ScheduleByMonth><DaysOfMonth><Day>Last</Day></DaysOfMonth><Months><February/></Months></ScheduleByMonth>",
        );
        assert_eq!(next(&month, "2026-12-26T00:00:00"), "2027-02-28T09:00:00");
        let by = calendar("2026-01-01T09:00:00", "<ScheduleByMonthDayOfWeek><Weeks><Week>2</Week></Weeks><DaysOfWeek><Tuesday/></DaysOfWeek></ScheduleByMonthDayOfWeek>");
        assert_eq!(next(&by, "2026-12-26T00:00:00"), "2027-01-12T09:00:00");
        let over = "<TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><EndBoundary>2026-02-01T00:00:00</EndBoundary><Repetition><Interval>PT1H</Interval></Repetition></TimeTrigger>";
        assert_eq!(next(over, "2026-03-01T00:00:00"), "none");
    }
}
