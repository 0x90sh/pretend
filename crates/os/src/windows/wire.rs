//! System services reached over named pipes: the connection-oriented protocol of [C706] chapter 12
//! and [MS-RPCE], in front of the same functions as in [`rpc`].

use super::rpc::{dump, uuid, uuid_text, In, No, Service, SERVICES};
use super::*;
use pretend_keep::Keep;

const PIPES: &[(&str, &[&Service])] = &[
    ("wkssvc", &[&netapi::WORKSTATION]),
    ("srvsvc", &[&netapi::SERVER]),
    ("lsarpc", LSASS),
    ("lsass", LSASS),
    ("samr", LSASS),
    ("svcctl", &[&scm::SERVICE]),
    ("ntsvcs", &[&scm::SERVICE]),
    ("eventlog", &[&eventlog::LOG]),
];

const LSASS: &[&Service] = &[&policy::POLICY, &sam::ACCOUNTS, &netapi::ROLE];

pub fn known(pipe: &str) -> bool {
    PIPES.iter().any(|p| p.0.eq_ignore_ascii_case(pipe))
}

#[derive(Clone, Keep)]
pub struct Wire {
    pipe: &'static str,
    came: Vec<u8>,
    bound: BTreeMap<u16, Result<usize, Arc<str>>>,
    args: Vec<u8>,
    most: usize,
}

const REQUEST: u8 = 0;
const RESPONSE: u8 = 2;
const BIND: u8 = 11;
const BOUND: u8 = 12;
const CHANGE: u8 = 14;
const CHANGED: u8 = 15;
/// `PFC_FIRST_FRAG` and `PFC_LAST_FRAG`.
const WHOLE: u8 = 3;
const HAS_OBJECT: u8 = 0x80;
const LONGEST: u16 = 4280;
const MOST: usize = 16 << 20;
const NDR: &str = "8a885d04-1ceb-11c9-9fe8-08002b104860";
/// Not an interface but the bind time feature negotiation of [MS-RPCE].
const HABITS: [u8; 8] = [0x2c, 0x1c, 0xb7, 0x6c, 0x12, 0x98, 0x40, 0x45];

fn message(kind: u8, parts: u8, call: u32, body: &[u8]) -> Vec<u8> {
    let b = Bytes::new().u8(5).u8(0).u8(kind).u8(parts).u32(0x10).u16(16 + body.len() as u16).u16(0).u32(call);
    b.raw(body).0
}

impl Wire {
    pub fn new(pipe: &str) -> Option<Wire> {
        let pipe = PIPES.iter().find(|p| p.0.eq_ignore_ascii_case(pipe))?.0;
        Some(Wire { pipe, came: vec![], bound: BTreeMap::new(), args: vec![], most: LONGEST as usize })
    }

    pub fn take(&mut self, w: &mut Windows, m: &mut Machine, data: &[u8]) -> Result<Option<Vec<Vec<u8>>>, Out> {
        self.came.extend(data);
        let mut out = vec![];
        while self.came.len() >= 16 {
            let half = |i: usize| u16::from_le_bytes([self.came[i], self.came[i + 1]]);
            let (len, secret) = (half(8) as usize, half(10));
            if self.came[0] != 5 || self.came[4] != 0x10 || len < 24 {
                return Ok(None);
            }
            if self.came.len() < len {
                break;
            }
            if secret != 0 {
                return unknown(format!("signed connections to the service pipe {} are not supported", self.pipe));
            }
            let rest = self.came.split_off(len);
            let b = std::mem::replace(&mut self.came, rest);
            let (kind, parts, call) = (b[2], b[3], u32::from_le_bytes(b[12..16].try_into().unwrap()));
            match kind {
                BIND | CHANGE => match self.bind(kind, call, &b[16..]) {
                    Some(r) => out.push(r),
                    None => return Ok(None),
                },
                REQUEST => {
                    let number = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
                    let (context, op) = (number(20), number(22));
                    let from = if parts & HAS_OBJECT != 0 { 40 } else { 24 };
                    if parts & 1 != 0 {
                        self.args.clear()
                    }
                    let Some(more) = b.get(from..) else { return Ok(None) };
                    if self.args.len() + more.len() > MOST {
                        return Ok(None);
                    }
                    self.args.extend(more);
                    if parts & 2 != 0 {
                        let args = std::mem::take(&mut self.args);
                        let words = self.request(w, m, context, op as u32, &args)?;
                        self.parts(call, context, &words, &mut out)
                    }
                }
                18 | 19 => {}
                k => {
                    return unknown(format!(
                        "unsupported message of type {k} to the service pipe {}: {}",
                        self.pipe,
                        dump(&b)
                    ))
                }
            }
        }
        Ok(Some(out))
    }

    fn bind(&mut self, kind: u8, call: u32, b: &[u8]) -> Option<Vec<u8>> {
        let half = |i: usize| Some(u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]));
        self.most = (half(2)? as usize).clamp(1024, LONGEST as usize);
        let (mut at, mut results) = (12, Bytes::new());
        let n = *b.get(8)?;
        for _ in 0..n {
            let (nr, count) = (half(at)?, *b.get(at + 2)? as usize);
            let id = b.get(at + 4..at + 20)?;
            let version = half(at + 20)?;
            let forms = b.get(at + 24..at + 24 + count * 20)?;
            at += 24 + forms.len();
            results = match forms.chunks(20).find(|f| f[..16] == uuid(NDR)) {
                Some(f) => {
                    let here = PIPES.iter().find(|p| p.0 == self.pipe)?.1;
                    let place = here
                        .iter()
                        .find(|s| uuid(s.id) == *id)
                        .and_then(|s| SERVICES.iter().position(|x| x.id == s.id));
                    let name = || format!("interface {} {version}.0 at the pipe {}", uuid_text(id), self.pipe).into();
                    self.bound.insert(nr, place.ok_or_else(name));
                    results.u16(0).u16(0).raw(f)
                }
                None if forms.chunks(20).any(|f| f[..8] == HABITS) => results.u16(3).u16(0).raw(&[0; 20]),
                None => results.u16(2).u16(2).raw(&[0; 20]),
            }
        }
        let name = if kind == BIND { format!("\\PIPE\\{}\0", self.pipe) } else { String::new() };
        let head = Bytes::new().u16(LONGEST).u16(LONGEST).u32(0x5fa2).u16(name.len() as u16).raw(name.as_bytes());
        let fill = head.0.len().next_multiple_of(4);
        let body = head.to(fill).u32(n as u32).raw(&results.0);
        Some(message(if kind == BIND { BOUND } else { CHANGED }, WHOLE, call, &body.0))
    }

    fn request(&self, w: &mut Windows, m: &mut Machine, context: u16, op: u32, args: &[u8]) -> Result<Vec<u8>, Out> {
        let s = match self.bound.get(&context) {
            Some(Ok(i)) => &SERVICES[*i],
            Some(Err(name)) => return unknown(format!("function {op} of {name}: {}", dump(args))),
            None => return unknown(format!("a request to pipe {} without a binding", self.pipe)),
        };
        let words = match (s.call)(w, m, op, &mut In::new(args)) {
            Ok(o) => o.b,
            Err(No::Later(_)) => {
                return unknown(format!(
                    "function {op} of {} replies later, which is not supported over a pipe",
                    s.name
                ))
            }
            Err(No::Out(o)) => return Err(o),
            Err(No::Garbled) => {
                return unknown(format!("unreadable arguments for function {op} of {}: {}", s.name, dump(args)))
            }
            Err(No::Unknown(note)) => return unknown(format!("function {op} of {}: {note} {}", s.name, dump(args))),
        };
        w.settle(m);
        Ok(words)
    }

    fn parts(&self, call: u32, context: u16, words: &[u8], out: &mut Vec<Vec<u8>>) {
        let room = (self.most - 24) & !7;
        let n = words.len().div_ceil(room).max(1);
        for i in 0..n {
            let part = &words[i * room..words.len().min((i + 1) * room)];
            let parts = (i == 0) as u8 | ((i == n - 1) as u8) << 1;
            let body = Bytes::new().u32((words.len() - i * room) as u32).u16(context).u16(0).raw(part);
            out.push(message(RESPONSE, parts, call, &body.0))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interface_with_two_forms_and_the_habits() {
        let mut x = Wire::new("WKSSVC").unwrap();
        let id = uuid(netapi::WORKSTATION.id);
        let one = |nr: u16, form: &[u8]| Bytes::new().u16(nr).u16(1).raw(&id).u32(1).raw(form).0;
        let ndr = Bytes::new().raw(&uuid(NDR)).u32(2).0;
        let habits = Bytes::new().raw(&HABITS).u64(3).u32(1).0;
        let b = Bytes::new()
            .u16(5840)
            .u16(5840)
            .u32(0)
            .u32(3)
            .raw(&one(0, &ndr))
            .raw(&one(1, &[7; 20]))
            .raw(&one(2, &habits))
            .0;
        let r = x.bind(BIND, 9, &b).unwrap();
        assert_eq!((r[2], r[8] as usize, r[12]), (BOUND, r.len(), 9));
        let results = &r[r.len() - 72..];
        assert_eq!((results[0], results[24], results[48]), (0, 2, 3));
        assert!(matches!(x.bound[&0], Ok(i) if SERVICES[i].id == netapi::WORKSTATION.id));
        (0..b.len()).for_each(|n| assert!(x.bind(BIND, 9, &b[..n]).is_none()));
    }

    #[test]
    fn a_long_answer_in_parts() {
        let x = Wire::new("srvsvc").unwrap();
        let mut out = vec![];
        x.parts(3, 0, &[1; 10_000], &mut out);
        assert_eq!(out.iter().map(|b| b[3]).collect::<Vec<_>>(), [1, 0, 2]);
        assert_eq!(out.iter().map(|b| b.len() - 24).sum::<usize>(), 10_000);
    }
}
