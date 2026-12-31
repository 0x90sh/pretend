//! Parser for the `ClientHello`.

use super::record::{HANDSHAKE, MOST};
use pretend_keep::Keep;

pub const LONGEST: usize = 1 << 16;

pub const X25519: u16 = 0x1d;
pub const P256: u16 = 0x17;

pub struct Take<'a>(pub &'a [u8]);
impl<'a> Take<'a> {
    pub fn some(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }

    pub fn u8(&mut self) -> Option<u8> {
        Some(self.some(1)?[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.some(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn short(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.some(n as usize)
    }

    pub fn long(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.some(n as usize)
    }

    pub fn longer(&mut self) -> Option<&'a [u8]> {
        let n = self.some(3)?;
        self.some(u32::from_be_bytes([0, n[0], n[1], n[2]]) as usize)
    }
}

fn numbers(b: &[u8]) -> Vec<u16> {
    b.chunks_exact(2).map(|b| u16::from_be_bytes([b[0], b[1]])).collect()
}

#[derive(Clone, Default, Debug, Keep)]
pub struct Hello {
    pub version: u16,
    pub versions: Vec<u16>,
    pub random: [u8; 32],
    pub session: Vec<u8>,
    pub suites: Vec<u16>,
    pub extended: bool,
    pub groups: Option<Vec<u16>>,
    pub schemes: Option<Vec<u16>>,
    pub shares: Vec<(u16, Vec<u8>)>,
    pub name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub renegotiation: bool,
    pub long_master: bool,
    pub points: bool,
    pub status: bool,
    /// `max_fragment_length`: 1 to 4 for records of 512 to 4096 bytes.
    pub small: Option<u8>,
}

impl Hello {
    pub fn read(b: &[u8]) -> Option<Hello> {
        let mut t = Take(b);
        let mut h = Hello { version: t.u16()?, ..Default::default() };
        h.random = t.some(32)?.try_into().unwrap();
        h.session = t.short()?.to_vec();
        let suites = t.long()?;
        let packing = t.short()?;
        if h.version >> 8 != 3
            || h.session.len() > 32
            || suites.len() % 2 != 0
            || suites.is_empty()
            || !packing.contains(&0)
        {
            return None;
        }
        h.suites = numbers(suites);
        if !t.0.is_empty() {
            h.extended = true;
            let mut e = Take(t.long()?);
            while !e.0.is_empty() {
                let kind = e.u16()?;
                h.extension(kind, Take(e.long()?))?
            }
        }
        // `TLS_EMPTY_RENEGOTIATION_INFO_SCSV`, for clients that send no extensions
        h.renegotiation |= h.suites.contains(&0xff);
        t.0.is_empty().then_some(h)
    }

    fn extension(&mut self, kind: u16, mut t: Take) -> Option<()> {
        match kind {
            0 => {
                let mut l = Take(t.long()?);
                while !l.0.is_empty() {
                    let kind = l.u8()?;
                    let n = l.long()?;
                    if kind == 0 && !n.is_empty() && n.len() < 254 && n.iter().all(|c| c.is_ascii_graphic()) {
                        self.name = Some(String::from_utf8_lossy(n).into_owned())
                    }
                }
            }
            1 => self.small = t.u8().filter(|n| (1..=4).contains(n)),
            5 => self.status = t.u8() == Some(1),
            10 => self.groups = Some(numbers(t.long()?)),
            11 => self.points = true,
            13 => self.schemes = Some(numbers(t.long()?)),
            16 => {
                let mut l = Take(t.long()?);
                while !l.0.is_empty() {
                    self.alpn.push(l.short()?.to_vec())
                }
            }
            23 => self.long_master = true,
            43 => self.versions = numbers(t.short()?),
            51 => {
                let mut l = Take(t.long()?);
                while !l.0.is_empty() {
                    let group = l.u16()?;
                    self.shares.push((group, l.long()?.to_vec()))
                }
            }
            0xff01 => self.renegotiation = true,
            _ => {}
        }
        Some(())
    }

    /// The bytes of the lists. Thousands of entries can be a single byte each.
    pub fn keeps(&self) -> usize {
        let names = self.alpn.iter().chain(self.shares.iter().map(|s| &s.1));
        let numbers = [&self.groups, &self.schemes].into_iter().flatten().chain([&self.suites, &self.versions]);
        names.map(|n| n.len() + 48).sum::<usize>() + numbers.map(|n| 2 * n.len()).sum::<usize>()
    }

    pub fn read_old(b: &[u8]) -> Option<Hello> {
        let mut t = Take(b);
        let n = t.u16()?;
        if n & 0x8000 == 0 || t.u8()? != 1 {
            return None;
        }
        let version = t.u16()?;
        let (suites, session, random) = (t.u16()? as usize, t.u16()? as usize, t.u16()? as usize);
        let fits = 9 + suites + session + random == (n & 0x7fff) as usize && suites % 3 == 0 && suites > 0;
        if version >> 8 != 3 || !fits || !matches!(session, 0 | 16) || !(16..=32).contains(&random) {
            return None;
        }
        let suites: Vec<u16> =
            t.some(suites)?.chunks(3).filter(|s| s[0] == 0).map(|s| u16::from_be_bytes([s[1], s[2]])).collect();
        t.some(session)?;
        let mut h = Hello { version, renegotiation: suites.contains(&0xff), suites, ..Default::default() };
        h.random[32 - random..].copy_from_slice(t.some(random)?);
        Some(h)
    }

    pub fn speaks(&self, version: u16) -> bool {
        if self.versions.is_empty() {
            self.version >= version && version < super::TLS13
        } else {
            self.versions.contains(&version)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Begin {
    Yes,
    No,
    Wait,
}

pub fn begins(b: &[u8]) -> Begin {
    let whole = |yes: bool| if yes { Begin::Yes } else { Begin::No };
    if b.first().is_some_and(|x| x & 0x80 != 0) {
        if [(2, 1), (3, 3)].iter().any(|(i, x)| b.get(*i).is_some_and(|b| b != x)) {
            return Begin::No;
        }
        let n = if b.len() < 2 { usize::MAX } else { 2 + ((b[0] as usize & 0x7f) << 8 | b[1] as usize) };
        return if b.len() < 11 || b.len() < n { Begin::Wait } else { whole(Hello::read_old(&b[..n]).is_some()) };
    }
    let mut message = vec![];
    let mut t = Take(b);
    loop {
        if t.0.iter().zip([HANDSHAKE..=HANDSHAKE, 3..=3, 0..=4]).any(|(b, r)| !r.contains(b)) {
            return Begin::No;
        }
        let Some(n) = t.some(5).map(|h| u16::from_be_bytes([h[3], h[4]]) as usize) else { return Begin::Wait };
        if n == 0 || n > MOST {
            return Begin::No;
        }
        let part = t.some(n);
        message.extend(part.unwrap_or(t.0));
        if message.first().is_some_and(|k| *k != 1) {
            return Begin::No;
        }
        if message.len() >= 4 {
            let n = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
            if n > LONGEST {
                return Begin::No;
            }
            if let Some(m) = message.get(4..4 + n) {
                return whole(Hello::read(m).is_some());
            }
        }
        if part.is_none() {
            return Begin::Wait;
        }
    }
}
