//! The WinHTTP proxy service. No script is announced on the network, but a program can name one,
//! which is then downloaded and run, see [`pac`].

use super::rpc::{Held, In, Ndr, No, Service};
use super::*;
use crate::net;
use pretend_keep::Keep;
use std::net::{IpAddr, SocketAddr};

pub const PROXY: Service = Service {
    id: "3473dd4d-2e88-4006-9cba-22570909dd10",
    name: "web proxy discovery",
    port: "LRPC-93c0d5e1a26f4b7d08",
    call,
};

const BAD_SCRIPT: u32 = 12177;
const NO_SCRIPT: u32 = 12167;
const NOTHING_FOUND: u32 = 12180;
const CONFIG_URL: u32 = 2;

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    match op {
        0 => {
            let there = [a.ptr()?, a.ptr()?, a.ptr()?];
            a.u32()?;
            let [url, host, _] = there.map(|p| if p { a.text() } else { Ok(String::new()) });
            let (url, host) = (url?, host?);
            let (flags, _, script) = (a.u32()?, a.u32()?, a.ptr()?);
            a.u32s(3)?;
            let script = if script { a.text()? } else { String::new() };
            if flags & CONFIG_URL == 0 {
                return Ok(answer(Err(NOTHING_FOUND)));
            }
            if [&url, &host, &script].iter().any(|t| t.len() > MOST_NAME) {
                return Ok(answer(Err(station::INVALID_PARAMETER)));
            }
            if w.scripts.len() >= MOST_FETCHES {
                return Ok(answer(Err(NO_SCRIPT)));
            }
            let id = w.rpc.add(Held::Object { pid: m.pid() });
            let f = Fetch { id, conn: 0, due: 0, next: 0, read: 0, script, url, host };
            match f.begin(w, m) {
                Ok(conn) => {
                    w.rpc.later(id, m.now() + PATIENCE, answer(Err(NO_SCRIPT)).b);
                    w.scripts.push(Fetch { conn, due: m.now() + LOOK, ..f });
                    Err(No::Later(id))
                }
                Err(e) => {
                    w.rpc.remove(&id);
                    Ok(answer(Err(e)))
                }
            }
        }
        2 => {
            let name = if a.ptr()? { Some(a.text()?) } else { None };
            let (usual, look) = (a.u32()? != 0, a.u32()? != 0);
            let own = name.as_deref().filter(|n| !n.is_empty()).unwrap_or(USUAL);
            let own = Settings::load(w, m, own);
            let other = own.is_none();
            let mut s = match own {
                Some(s) => s,
                None if usual => Settings::load(w, m, USUAL).unwrap_or_default(),
                None => Settings::default(),
            };
            if other && look {
                s.flags |= 8
            }
            let mut n = Ndr::new().u32s(&[s.version, other as u32, 112, s.flags, s.version]).ptr(name.is_some());
            for t in &s.texts {
                n = n.ptr(!t.is_empty())
            }
            n = n.u32s(&[0, s.look]).u32s(&[0; 8]);
            for t in name.iter().chain(s.texts.iter().filter(|t| !t.is_empty())) {
                n = n.text(t)
            }
            Ok(n.u32(0))
        }
        1 => {
            a.u32()?;
            Ok(Ndr::new().u32(0))
        }
        3 => {
            a.u32s(2)?;
            let mut s = Settings { flags: a.u32()?, version: a.u32()?, ..Settings::default() };
            let named = a.ptr()?;
            let there = [a.ptr()?, a.ptr()?, a.ptr()?];
            a.u32s(1)?;
            s.look = a.u32()?;
            a.u32s(8)?;
            let name = if named { a.text()? } else { String::new() };
            for (t, there) in s.texts.iter_mut().zip(there) {
                if there {
                    *t = a.text()?
                }
            }
            let name = if name.is_empty() { USUAL } else { &name };
            s.version = Settings::load(w, m, name).map_or(0, |s| s.version) + 1;
            s.save(w, m, name);
            Ok(Ndr::new().u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}

const PATIENCE: u64 = 30_000_000_000;
const LOOK: u64 = 1_000_000;
const LONGEST: usize = 1 << 20;
const HEAD: usize = 1 << 16;
const MOST_READ: usize = 64 << 20;
const MOST_NAME: usize = 1 << 16;
const MOST_FETCHES: usize = 64;

#[derive(Clone, Keep)]
pub struct Fetch {
    id: [u8; 20],
    conn: u32,
    pub due: u64,
    next: usize,
    read: usize,
    script: String,
    url: String,
    host: String,
}

impl Fetch {
    fn begin(&self, w: &mut Windows, m: &mut Machine) -> Result<u32, u32> {
        let Some(rest) = self.script.strip_prefix("http://") else {
            w.partial(m, format!("the proxy script {} is not downloaded, only http is supported", self.script));
            return Err(NO_SCRIPT);
        };
        let at = rest.find('/').unwrap_or(rest.len());
        let (place, path) = (&rest[..at], if at < rest.len() { &rest[at..] } else { "/" });
        let (name, port) = place.rsplit_once(':').map_or((place, Some(80)), |(n, p)| (n, p.parse().ok()));
        let net::Looked::Is(ip) = m.sys.world.net.lookup(name) else { return Err(NO_SCRIPT) };
        let to = SocketAddr::new(IpAddr::V4(ip), port.ok_or(NO_SCRIPT)?);
        let ask = format!("GET {path} HTTP/1.1\r\nAccept: */*\r\nUser-Agent: WinHttp-Autoproxy-Service/5.1\r\nHost: {place}\r\nConnection: Close\r\n\r\n");
        m.event(What::Net { text: format!("the system requests the proxy script {}", self.script).into() });
        let (conn, from) = net::visit(m, to).ok_or(NO_SCRIPT)?;
        if from.is_some_and(|from| w.called(m, conn, from, to).is_err()) {
            net::gone(m, conn);
            return Err(NO_SCRIPT);
        }
        net::web_ask(m, conn, ask.as_bytes());
        Ok(conn)
    }

    fn look(&mut self, w: &mut Windows, m: &mut Machine) -> Result<bool, u32> {
        let (len, over) = net::web_length(m, self.conn).ok_or(NO_SCRIPT)?;
        if len > LONGEST + HEAD || self.read > MOST_READ {
            return Err(NO_SCRIPT);
        }
        if len < self.next && !over {
            return Ok(false);
        }
        self.read += len;
        match net::web_answer(m, self.conn, LONGEST).map_err(|_| NO_SCRIPT)? {
            net::Page::Wait(n) => {
                self.next = n;
                Ok(false)
            }
            net::Page::Whole(status, body) => self.end(w, m, status, &body).map(|_| true),
        }
    }

    fn end(&self, w: &mut Windows, m: &mut Machine, status: u16, script: &[u8]) -> Result<(), u32> {
        if status != 200 || script.len() > LONGEST {
            return Err(NO_SCRIPT);
        }
        if script.is_empty() {
            return Err(station::INVALID_PARAMETER);
        }
        let ip = m.sys.world.me.ip;
        let weekday = (m.unix() / 86_400_000_000_000 + 4) as usize % 7;
        let net = &mut m.sys.world.net;
        let mut lookup = |n: &str| if let net::Looked::Is(ip) = net.lookup(n) { Some(ip) } else { None };
        let said = pac::run(
            &String::from_utf8_lossy(script),
            &self.url,
            &self.host,
            pac::Pc { lookup: &mut lookup, ip, weekday },
        );
        let said = said.map_err(|e| {
            match e {
                pac::Bad::Wrong(e) => {
                    m.event(What::Net { text: format!("the proxy script {} is invalid: {e}", self.script).into() })
                }
                pac::Bad::Missing(e) => w.partial(m, format!("the proxy script {} cannot run here: {e}", self.script)),
            }
            BAD_SCRIPT
        })?;
        let short: String = said.as_deref().unwrap_or("nothing").chars().take(300).collect();
        m.event(What::Net { text: format!("the proxy script returns for {}: {short}", self.url).into() });
        let all = if let Some(s) = &said { ways(s).ok_or(BAD_SCRIPT)? } else { vec![] };
        w.rpc.later(self.id, m.now(), answer(Ok(&all)).b);
        Ok(())
    }
}

impl Windows {
    pub fn scripts_come(&mut self, m: &mut Machine) {
        let now = m.now();
        for mut f in std::mem::take(&mut self.scripts) {
            if f.due > now {
                self.scripts.push(f);
                continue;
            }
            let done = if self.rpc.get(&f.id).is_none() { Ok(true) } else { f.look(self, m) };
            match done {
                Ok(false) => {
                    f.due = now + LOOK;
                    self.scripts.push(f);
                    continue;
                }
                Ok(true) => {}
                Err(e) => self.rpc.later(f.id, now, answer(Err(e)).b),
            }
            net::gone(m, f.conn)
        }
    }
}

type Way<'a> = (u32, u16, &'a str);
/// Parses the result of a script: `PROXY host:port; DIRECT`. Unknown or lowercase keywords are
/// skipped, entries after `DIRECT` are ignored, and a malformed address in brackets yields `None`.
fn ways(said: &str) -> Option<Vec<Way<'_>>> {
    if said.is_empty() {
        return Some(vec![(0, 0, "")]);
    }
    let mut all = vec![];
    for way in said.split([';', ',']) {
        let (word, place) = way.trim().split_once(char::is_whitespace).unwrap_or((way.trim(), ""));
        let (kind, usual) = match word {
            "PROXY" => (3, 80),
            "HTTPS" => (4, 80),
            "SOCKS" => (8, 1080),
            "DIRECT" => {
                all.push((0, 0, ""));
                break;
            }
            _ => continue,
        };
        let place = place.trim();
        if place.is_empty() {
            continue;
        }
        let end = if let Some(p) = place.strip_prefix('[') {
            let (ip, rest) = p.split_once(']')?;
            let plain = ip.split('%').next().unwrap();
            if plain.parse::<std::net::Ipv6Addr>().is_err() || !rest.is_empty() && !rest.starts_with(':') {
                return None;
            }
            ip.len() + 2
        } else {
            place.find(':').unwrap_or(place.len())
        };
        let port = number(place[end..].trim_start_matches(':')) as u16;
        all.push(if end == 0 { (0, 0, "") } else { (kind, if port == 0 { usual } else { port }, &place[..end]) })
    }
    Some(all)
}

fn number(s: &str) -> i32 {
    let s = s.trim_start();
    let (minus, s) = s.strip_prefix('-').map_or((false, s.strip_prefix('+').unwrap_or(s)), |s| (true, s));
    let digits = s.bytes().take_while(|b| b.is_ascii_digit());
    let n = digits.fold(0i64, |n, d| (n * 10 + (d - b'0') as i64).min(i32::MAX as i64 + 1));
    (if minus { -n } else { n }).clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

fn answer(ways: Result<&[Way], u32>) -> Ndr {
    let ways = match ways {
        Ok(w) => w,
        Err(e) => return Ndr::new().u32s(&[0; 11]).u32(0x8007_0000 | e),
    };
    let n = ways.len() as u32;
    let mut o = Ndr::new().u32(0).u32(n).ptr(n > 0).u32s(&[0; 6]);
    if n > 0 {
        o = o.u32(n)
    }
    for (kind, port, _) in ways {
        o = o.u32s(&[(*kind != 0) as u32, (*kind == 0) as u32, *kind]).ptr(*kind != 0).u16(*port).align(4)
    }
    for (_, _, host) in ways.iter().filter(|w| w.0 != 0) {
        o = o.text(host).align(4)
    }
    o.u32s(&[0, 0]).u32(0)
}

const USUAL: &str = "DefaultConnectionSettings";
struct Settings {
    version: u32,
    /// 1 direct, 2 proxy, 4 script, 8 automatic detection.
    flags: u32,
    texts: [String; 3],
    look: u32,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings { version: 1, flags: 1, texts: Default::default(), look: 0 }
    }
}

impl Settings {
    fn key(m: &Machine) -> String {
        format!(
            r"\Registry\User\{}\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections",
            token::user_sid(&m.sys.world.me).text()
        )
    }

    fn load(w: &Windows, m: &Machine, name: &str) -> Option<Settings> {
        let b = &w.reg.value(w.reg.find(&Settings::key(m))?, name)?.data;
        let word = |at: usize| b.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        let mut s = Settings { version: word(4)?, flags: word(8)?, ..Settings::default() };
        let mut at = 12;
        for t in &mut s.texts {
            let n = word(at)? as usize;
            *t = String::from_utf8_lossy(b.get(at + 4..(at + 4).checked_add(n)?)?).into();
            at += 4 + n
        }
        s.look = word(at).unwrap_or(0);
        Some(s)
    }

    fn save(&self, w: &mut Windows, m: &Machine, name: &str) {
        let mut b = Bytes::new().u32(0x46).u32(self.version).u32(self.flags);
        for t in &self.texts {
            b = b.u32(t.len() as u32).raw(t.as_bytes())
        }
        let b = b.u32(self.look).raw(&[0; 28]);
        let k = w.reg.make(&Settings::key(m));
        w.reg.set(k, name, reg::BINARY, b.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_of_scripts() {
        let none = (0, 0, "");
        let is = |s: &str, want: &[Way]| assert_eq!(ways(s).as_deref(), Some(want), "{s}");
        is("", &[none]);
        is("DIRECT; PROXY a:1", &[none]);
        is("PROXY a:1; DIRECT; PROXY b:1", &[(3, 1, "a"), none]);
        is("PROXY a:1; PROXY :5; PROXY b:1", &[(3, 1, "a"), none, (3, 1, "b")]);
        is("PROXY a,PROXY b", &[(3, 80, "a"), (3, 80, "b")]);
        is("HTTPS a:0; SOCKS b:0", &[(4, 80, "a"), (8, 1080, "b")]);
        for s in
            ["PROXY", "PROXY ", "proxy a:1", "HTTP a:1", "SOCKS5 a:1", ";", " ", "PROXY,a:1", "DIRECT:5", "PROXYa:1"]
        {
            is(s, &[])
        }
        for (s, port) in [
            ("a:99999", 34463),
            ("a:x", 80),
            ("a:", 80),
            ("a:0", 80),
            ("a:-1", 65535),
            ("a:+1", 1),
            ("a: 7", 7),
            ("a:4294967297", 65535),
            ("a:1x", 1),
            ("a:1:2", 1),
            ("a:1 b", 1),
        ] {
            is(&format!("PROXY {s}"), &[(3, port, "a")])
        }
        is("PROXY a b:1", &[(3, 1, "a b")]);
        is("PROXY http://a:1", &[(3, 80, "http")]);
        is("PROXY [::1]:3; PROXY [::ffff:1.2.3.4]", &[(3, 3, "[::1]"), (3, 80, "[::ffff:1.2.3.4]")]);
        for s in ["PROXY [1]:1", "PROXY [::1", "PROXY [::1]x:5", "PROXY [1.2.3.4]:5", "PROXY a:1; PROXY [1]:1"] {
            assert_eq!(ways(s), None, "{s}")
        }
    }
}
