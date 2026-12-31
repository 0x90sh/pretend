//! Persistent cookies. Session cookies stay in the program.

use super::*;

#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Cookie {
    /// The reversed host name, `com.example.www`, and the path.
    place: [Option<String>; 2],
    flags: [u32; 2],
    times: [u64; 2],
    text: [Vec<u8>; 2],
}

const MOST: usize = 0x4000;

struct Part {
    there: [bool; 2],
    cookie: Cookie,
    sizes: [u32; 2],
}

fn part(a: &mut In) -> Result<Part, No> {
    let there = [a.ptr()?, a.ptr()?];
    let flags = [a.u32()?, a.u32()?];
    let times = [time(a)?, time(a)?];
    let sizes = [a.u32()?, a.u32()?];
    a.u32s(2)?;
    Ok(Part { there, cookie: Cookie { place: [None, None], flags, times, text: [vec![], vec![]] }, sizes })
}

fn rest(a: &mut In, mut p: Part) -> Result<Cookie, No> {
    for i in 0..2 {
        if p.there[i] {
            p.cookie.place[i] = Some(a.text()?)
        }
    }
    for i in 0..2 {
        if a.u32()? != p.sizes[i] {
            return Err(No::Garbled);
        }
        p.cookie.text[i] = a.raw(p.sizes[i] as usize)?
    }
    Ok(p.cookie)
}

fn list(cookies: &[&Cookie]) -> Ndr {
    let n = cookies.len() as u32;
    let o = Ndr::new().u32(n).ptr(n > 0);
    if n == 0 {
        return o.u32(0);
    }
    let o = cookies.iter().fold(o.u32(n), |o, c| {
        let o = c.place.iter().fold(o, |o, p| o.ptr(p.is_some())).u32s(&c.flags);
        let o = c.times.iter().fold(o, |o, t| put_time(o, *t));
        o.u32s(&[c.text[0].len() as u32, c.text[1].len() as u32]).ptr(true).ptr(true)
    });
    let o = cookies.iter().fold(o, |o, c| {
        let o = c.place.iter().flatten().fold(o, |o, p| o.text(p));
        c.text.iter().fold(o, |o, t| o.sized(t))
    });
    o.u32(0)
}

fn shown(c: &Cookie) -> String {
    let word = |b: &[u8]| String::from_utf8_lossy(b).trim_end_matches('\0').to_string();
    let host: Vec<&str> = c.place[0].as_deref().unwrap_or("").rsplit('.').collect();
    format!("{}={} for {}{}", word(&c.text[0]), word(&c.text[1]), host.join("."), c.place[1].as_deref().unwrap_or("/"))
}

pub fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    if op == 70 {
        a.u32()?;
        wide(a)?;
        a.text()?;
        let page = match w.web.page {
            Some(p) => p,
            None => page(w, m, 0x1000, vec![]),
        };
        w.web().page = Some(page);
        let h = w.rpc.add(rpc::Held::Web(Open::Cookies));
        let mut o = Ndr::new().u32s(&[1, 0]).raw(&h).u32(0);
        o.things.push((page, 0xf0007));
        return Ok(o);
    }
    let Open::Cookies = open(w, a)? else { return Err(No::Garbled) };
    match op {
        72 => {
            let of = a.text()?;
            let inside = |c: &&Cookie| {
                c.place[0]
                    .as_deref()
                    .is_some_and(|h| h.strip_prefix(&*of).is_some_and(|r| r.is_empty() || r.starts_with('.')))
            };
            let found: Vec<&Cookie> = w.web.cookies.iter().filter(inside).collect();
            Ok(list(&found))
        }
        75 => {
            w.web().cookies.clear();
            Ok(Ndr::new().u32(0))
        }
        73 => Ok(list(&w.web.cookies.iter().collect::<Vec<_>>())),
        74 => {
            a.u64()?;
            let n = a.u32()?;
            if a.u32()? != n || n > 1000 {
                return Err(No::Garbled);
            }
            let parts = (0..n).map(|_| Ok((a.u32()?, part(a)?))).collect::<Result<Vec<_>, No>>()?;
            for (what, p) in parts {
                let c = rest(a, p)?;
                let said = shown(&c);
                let s = w.web();
                s.cookies.retain(|o| (&o.place, &o.text[0]) != (&c.place, &c.text[0]));
                match what {
                    0 if s.cookies.len() >= MOST => {
                        return Err(No::Unknown("more than 16384 cookies are not supported".into()))
                    }
                    0 => {
                        s.cookies.push(c);
                        m.event(What::Net { text: format!("stores the cookie {said}").into() })
                    }
                    1 => {}
                    _ => return Err(No::Unknown(format!("unsupported cookie change {what},"))),
                }
            }
            Ok(Ndr::new().u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}
