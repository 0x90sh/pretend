//! The Windows Firewall service, see [MS-FASP]. It is enabled but blocks nothing, because network
//! access is decided outside the guest.

use super::reg::SZ;
use super::rpc::{Held, In, Ndr, No, Service};
use super::*;
use pretend_keep::Keep;

pub const RULES: Service =
    Service { id: "2fb92682-6599-42dc-ae13-bd2ca89bd11c", name: "firewall", port: "LRPC-93b6f0c7d42e1a5b88", call };

const PLACE: &str =
    r"\Registry\Machine\SYSTEM\ControlSet001\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
const NOT_FOUND: u32 = 2;
const ACCESS_DENIED: u32 = 5;
const INVALID_HANDLE: u32 = 6;
const INVALID_PARAMETER: u32 = 87;
const INSUFFICIENT_BUFFER: u32 = 122;
const EXISTS: u32 = 183;
const WRITE: u16 = 2;
const VERSION: u32 = 0x221;
const PRIVATE: u32 = 2;

#[derive(Clone, Keep)]
pub struct Rule {
    id: Arc<str>,
    words: Arc<Vec<u8>>,
    behind: Arc<Vec<u8>>,
}

struct Told {
    rule: Rule,
    line: String,
    text: String,
}

fn list(a: &mut In) -> Result<bool, No> {
    a.u32()?;
    a.ptr()
}

fn elements(a: &mut In, there: bool, size: usize) -> Result<Vec<u8>, No> {
    if !there {
        return Ok(vec![]);
    }
    let n = a.u32()? as usize;
    if n > 10_000 {
        return Err(No::Garbled);
    }
    a.raw(n * size)
}

fn read(a: &mut In) -> Result<Told, No> {
    let from = a.place();
    if a.ptr()? {
        return Err(No::Unknown("several rules at once are not supported".into()));
    }
    a.u16()?;
    a.align(4);
    let named = [a.ptr()?, a.ptr()?, a.ptr()?];
    let profiles = a.u32()?;
    let (way, protocol) = (a.u16()?, a.u16()?);
    let mut ports = [(0, false); 2];
    let mut kinds = false;
    let kind = a.u16()?;
    if matches!(kind, 1 | 6 | 17 | 58) {
        a.align(4)
    }
    match kind {
        6 | 17 => {
            for p in &mut ports {
                let words = a.u16()?;
                *p = (words, list(a)?)
            }
        }
        1 | 58 => kinds = list(a)?,
        _ => {}
    }
    let mut places = [[false; 4]; 2];
    for p in &mut places {
        a.u32s(2)?;
        for x in p {
            *x = list(a)?
        }
    }
    let cards = list(a)?;
    a.u32()?;
    let (program, service) = (a.ptr()?, a.ptr()?);
    let (action, flags) = (a.u16()?, a.u16()?);
    a.u32s(3 + 2 + 1)?;
    a.u16()?;
    a.u32s(1 + 1 + 1 + 3 + 1 + 2 + 1)?;
    a.u16()?;
    a.u32s(2 + 1 + 1 + 4 + 2 + 1)?;
    let words = a.taken(from);

    let start = a.place();
    let text = |a: &mut In, there: bool| if there { a.text() } else { Ok(String::new()) };
    let [id, name, about] = [text(a, named[0])?, text(a, named[1])?, text(a, named[2])?];
    let mut open = vec![];
    for (words, there) in ports {
        let b = elements(a, there, 4)?;
        let two = |c: &[u8]| [u16::from_le_bytes([c[0], c[1]]), u16::from_le_bytes([c[2], c[3]])];
        let mut all: Vec<String> =
            b.chunks_exact(4).map(two).map(|[x, y]| if x == y { x.to_string() } else { format!("{x}-{y}") }).collect();
        for (bit, n) in [
            (1, "RPC"),
            (2, "RPC-EPMap"),
            (4, "Teredo"),
            (8, "IPHTTPSIn"),
            (0x10, "IPHTTPSOut"),
            (0x20, "Ply2Disc"),
            (0x40, "mDNS"),
        ] {
            if words & bit != 0 {
                all.push(n.into())
            }
        }
        open.push(all)
    }
    elements(a, kinds, 4)?;
    for p in places {
        for (there, size) in p.into_iter().zip([8, 8, 20, 32]) {
            elements(a, there, size)?;
        }
    }
    elements(a, cards, 16)?;
    let (program, service) = (text(a, program)?, text(a, service)?);
    a.rest(0);
    let behind = a.taken(start);

    let does = ["?", "ByPass", "Block", "Allow"].get(action as usize).copied().unwrap_or("?");
    let mut line = format!(
        "v2.33|Action={does}|Active={}|Dir={}|",
        if flags & 1 != 0 { "TRUE" } else { "FALSE" },
        if way == 2 { "Out" } else { "In" }
    );
    if protocol < 256 {
        line += &format!("Protocol={protocol}|")
    }
    for (bit, n) in [(1, "Domain"), (2, "Private"), (4, "Public")] {
        if profiles & 7 != 7 && profiles & bit != 0 {
            line += &format!("Profile={n}|")
        }
    }
    for (all, n) in open.iter().zip(["LPort", "RPort"]) {
        all.iter().for_each(|p| line += &format!("{n}={p}|"))
    }
    for (n, t) in [("App", &program), ("Svc", &service), ("Name", &name), ("Desc", &about)] {
        if !t.is_empty() {
            line += &format!("{n}={t}|")
        }
    }
    let on = match open[0].join(", ") {
        p if p.is_empty() => String::new(),
        p => format!(", port {p}"),
    };
    let for_whom = if program.is_empty() { "every program" } else { &program };
    let text = format!(
        "\"{name}\": {} {} for {for_whom}{on}",
        if does == "Block" { "blocks" } else { "allows" },
        if way == 2 { "outgoing connections" } else { "incoming connections" }
    );
    Ok(Told { rule: Rule { id: id.into(), words: Arc::new(words), behind: Arc::new(behind) }, line, text })
}

fn chain(all: &[&Rule]) -> Ndr {
    let mut b = vec![];
    for (i, r) in all.iter().enumerate().rev() {
        let next = if i + 1 < all.len() { 0x3_0000 + i as u32 * 4 } else { 0 };
        b = [&next.to_le_bytes()[..], &r.words[4..], &b[..], &r.behind[..]].concat();
        b.resize(b.len().next_multiple_of(4), 0)
    }
    Ndr::new().u32(all.len() as u32).ptr(!all.is_empty()).raw(&b)
}

fn setting(what: u16) -> Option<Vec<u8>> {
    let n = |v: u32| Some(v.to_le_bytes().to_vec());
    match what {
        1 | 17 => n(1),
        2 | 3 | 4 | 5 | 6 | 7 | 10 | 16 | 18 => n(0),
        8 => n(4096),
        9 => Some(wide0(r"%systemroot%\system32\LogFiles\Firewall\pfirewall.log")),
        11..=14 => n(1),
        _ => None,
    }
}

fn common(what: u16) -> Option<Vec<u8>> {
    let v = match what {
        1 | 10 | 11 => VERSION,
        2 => PRIVATE,
        3 | 4 => 0,
        5 => 300,
        6 => 1,
        7 | 8 | 9 | 14 | 17 => 0,
        _ => return None,
    };
    Some(v.to_le_bytes().to_vec())
}

fn give(a: &mut In, v: Option<Vec<u8>>, no: u32, from: &[u32]) -> Result<Ndr, No> {
    let there = a.ptr()?;
    if there {
        let (_, _, n) = (a.u32()?, a.u32()?, a.u32()? as usize);
        a.raw(n)?;
    }
    let room = a.u32()?;
    let _sent = a.u32()?;
    let o = Ndr::new().ptr(there);
    let some = |o: Ndr, b: &[u8]| if there { o.u32(room).u32(0).u32(b.len() as u32).raw(b) } else { o };
    let Some(v) = v else { return Ok(some(o, &[]).u32(0).u32(0).u32s(from).u32(no)) };
    let n = v.len() as u32;
    Ok(if there && n <= room {
        some(o, &v).u32(n).u32(n).u32s(from).u32(0)
    } else {
        some(o, &[]).u32(0).u32(n).u32s(from).u32(INSUFFICIENT_BUFFER)
    })
}

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        0 => {
            let (_, store, access) = (a.u16()?, a.u16()?, a.u16()?);
            let no = |e: u32| Ok(Ndr::new().raw(&[0; 20]).u32(e));
            match store {
                1..=6 if access == WRITE && !w.elevated(m) => no(ACCESS_DENIED),
                1..=6 => Ok(o.raw(&w.rpc.add(Held::Firewall(access == WRITE))).u32(0)),
                _ => no(INVALID_PARAMETER),
            }
        }
        1 => {
            let h = a.handle()?;
            let there = w.rpc.remove(&h).is_some();
            Ok(o.raw(&[0; 20]).u32(if there { 0 } else { INVALID_HANDLE }))
        }
        3 | 48 => {
            let (_, _, what, _) = (a.u16()?, a.u16()?, a.u16()?, a.u32()?);
            give(a, common(what), NOT_FOUND, if op == 48 { &[1] } else { &[] })
        }
        11 | 49 => {
            a.handle()?;
            let (what, _, _) = (a.u16()?, a.u32()?, a.u32()?);
            give(a, setting(what), NOT_FOUND, if op == 49 { &[1] } else { &[] })
        }
        98 | 99 => {
            let h = a.handle()?;
            let Some(Held::Firewall(true)) = w.rpc.get(&h) else { return Ok(o.u32(0).u32(ACCESS_DENIED)) };
            let Told { rule, line, text } = read(a)?;
            let there = w.firewall.iter().position(|r| r.id == rule.id);
            match (op, there) {
                (98, Some(_)) => return Ok(o.u32(0).u32(EXISTS)),
                (99, None) => return Ok(o.u32(0).u32(NOT_FOUND)),
                _ => {}
            }
            let k = w.reg.make(PLACE);
            w.write_value(m, k, &rule.id.clone(), SZ, wide0(&line));
            m.event(What::Net { text: format!("firewall rule {text}").into() });
            let all = Arc::make_mut(&mut w.firewall);
            match there {
                Some(i) => all[i] = rule,
                None => all.push(rule),
            }
            // FW_RULE_STATUS_OK
            Ok(o.u32(0x1_0000).u32(0))
        }
        8 => {
            let h = a.handle()?;
            let Some(Held::Firewall(true)) = w.rpc.get(&h) else { return Ok(o.u32(ACCESS_DENIED)) };
            let id = a.text()?;
            let Some(i) = w.firewall.iter().position(|r| *r.id == *id) else { return Ok(o.u32(NOT_FOUND)) };
            Arc::make_mut(&mut w.firewall).remove(i);
            let k = w.reg.make(PLACE);
            w.drop_value(m, k, &id);
            m.event(What::Net { text: format!("removes the firewall rule {id}").into() });
            Ok(o.u32(0))
        }
        100 => {
            a.handle()?;
            w.partial(
                m,
                "the firewall lists only rules created by emulated programs, not the default rules of Windows",
            );
            Ok(chain(&w.firewall.iter().collect::<Vec<_>>()).align(4).u32(0))
        }
        101 => {
            a.handle()?;
            let lists = question(a)?;
            let mut good = vec![];
            for r in w.firewall.iter() {
                for row in &lists {
                    let mut all = true;
                    for (what, v) in row {
                        all = all && fits(r, *what, v)?
                    }
                    if all {
                        good.push(r);
                        break;
                    }
                }
            }
            Ok(chain(&good).align(4).u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}

enum Value {
    Number(u32),
    Text(String),
}

fn question(a: &mut In) -> Result<Vec<Vec<(u32, Value)>>, No> {
    a.u16()?;
    let (n, there, _) = (a.u32()?, a.ptr()?, a.u32()?);
    if !there || n == 0 || n > 1000 || a.u32()? != n {
        return Err(No::Garbled);
    }
    let mut lists = vec![];
    for _ in 0..n {
        lists.push((a.u32()?, a.ptr()?))
    }
    let mut all = vec![];
    for (n, there) in lists {
        if !there || n > 1000 || a.u32()? != n {
            return Err(No::Garbled);
        }
        a.align(8);
        let mut row = vec![];
        for _ in 0..n {
            // field, operator, value type: 1 to 3 are numbers, 5 is a string
            let (what, _how, sort, _) = (a.u32()?, a.u32()?, a.u16()?, a.u16()?);
            let v = a.u32()?;
            row.push(match sort {
                1 => (what, Value::Number(v & 0xff)),
                2 => (what, Value::Number(v & 0xffff)),
                3 => (what, Value::Number(v)),
                5 if v != 0 => (what, Value::Text(String::new())),
                _ => {
                    return Err(No::Unknown(format!(
                        "a rule query with condition {what} and a value of type {sort} is not supported"
                    )))
                }
            })
        }
        for (_, v) in &mut row {
            if let Value::Text(t) = v {
                *t = a.text()?
            }
        }
        all.push(row)
    }
    Ok(all)
}

fn fits(r: &Rule, what: u32, v: &Value) -> Result<bool, No> {
    let word = |i: usize| u16::from_le_bytes([r.words[i], r.words[i + 1]]) as u32;
    Ok(match (what, v) {
        (0, Value::Number(n)) => (word(20) | word(22) << 16) & n != 0,
        (1, Value::Number(n)) => n & 0x1_0000 != 0,
        (2, Value::Text(t)) => r.id.eq_ignore_ascii_case(t),
        (5, Value::Number(n)) => word(26) == *n,
        (10, Value::Number(n)) => word(24) == *n,
        _ => return Err(No::Unknown(format!("a rule query with condition {what} is not supported"))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_lie_inside_of_each_other() {
        let rule = |n: u8| Rule {
            id: "x".into(),
            words: Arc::new(vec![0, 0, 0, 0, n, n, n, n]),
            behind: Arc::new(vec![n + 1; 4]),
        };
        let (a, b) = (rule(1), rule(3));
        let o = chain(&[&a, &b]).b;
        assert_eq!(o[8..12], 0x3_0000u32.to_le_bytes());
        assert_eq!(o[12..], [1, 1, 1, 1, 0, 0, 0, 0, 3, 3, 3, 3, 4, 4, 4, 4, 2, 2, 2, 2]);
    }
}
