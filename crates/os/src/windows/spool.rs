//! The print spooler, [MS-RPRN]. No printer is installed: the server itself can be opened, and all
//! lists are empty.

use super::rpc::{Held, In, Ndr, No, Service};
use super::*;

pub const PRINTERS: Service = Service {
    id: "12345678-1234-abcd-ef00-0123456789ab",
    name: "printers",
    port: "LRPC-6b1f0c93d7e25a48c2",
    call: printers,
};

const BAD_LEVEL: u32 = 124;
const NO_PRINTER: u32 = 1801;
const BAD_HANDLE: u32 = 6;
const INVALID: u32 = 87;
const MORE_DATA: u32 = 234;
/// `ERROR_SPL_NO_STARTDOC`, `ERROR_INVALID_ENVIRONMENT` and `ERROR_UNKNOWN_PRINTPROCESSOR`.
const NO_DOCUMENT: u32 = 3003;
const NO_ENVIRONMENT: u32 = 1805;
const NO_PROCESSOR: u32 = 1798;
const NO_ROOM: u32 = 122;
const DWORD: u32 = 4;

fn name(a: &mut In) -> Result<Option<String>, No> {
    Ok(if a.ptr()? { Some(a.text()?) } else { None })
}

fn bytes(a: &mut In) -> Result<bool, No> {
    let there = a.ptr()?;
    if there {
        let n = a.u32()? as usize;
        a.raw(n)?;
    }
    Ok(there)
}

fn none(a: &mut In, known: bool) -> Result<Ndr, No> {
    Ok(room(a, &[])?.0.u32s(&[0, 0, if known { 0 } else { BAD_LEVEL }]))
}

fn room(a: &mut In, b: &[u8]) -> Result<(Ndr, bool), No> {
    let there = bytes(a)?;
    let n = a.u32()?.min(1 << 20) as usize;
    let fits = there && n >= b.len();
    let mut out = if fits { b.to_vec() } else { vec![] };
    out.resize(n, 0);
    let o = Ndr::new().ptr(there);
    Ok((if there { o.sized(&out).align(4) } else { o }, fits || b.is_empty()))
}

fn give(a: &mut In, b: Result<Vec<u8>, u32>) -> Result<Ndr, No> {
    let (o, fits) = room(a, b.as_deref().unwrap_or(&[]))?;
    Ok(match b {
        Ok(b) => o.u32s(&[b.len() as u32, if fits { 0 } else { NO_ROOM }]),
        Err(e) => o.u32s(&[0, e]),
    })
}

fn empty(a: &mut In) -> Result<Ndr, No> {
    Ok(Ndr::new().sized(&vec![0; a.u32()?.min(1 << 20) as usize]).align(4))
}

fn folder(system: Option<String>, below: &str) -> Result<Vec<u8>, u32> {
    let system = system.unwrap_or_default();
    let all = [("Windows x64", "x64"), ("Windows NT x86", "W32X86"), ("Windows ARM64", "ARM64")];
    let name = if system.is_empty() {
        Some("x64")
    } else {
        all.iter().find(|x| x.0.eq_ignore_ascii_case(&system)).map(|x| x.1)
    };
    name.map(|n| wide0(&format!(r"C:\Windows\system32\spool\{below}\{n}"))).ok_or(NO_ENVIRONMENT)
}

fn value(w: &Windows, m: &Machine, name: &str) -> Option<(u32, Vec<u8>)> {
    let version = |len: usize| {
        let b = Bytes::new().u32(len as u32).u32(10).u32(0).u32(w.sys.build.0 as u32).u32(2);
        (3, b.to(len).0)
    };
    let text = |t: &str| (1, wide0(t));
    let number = |n: u32| (DWORD, n.to_le_bytes().to_vec());
    Some(match name.to_lowercase().as_str() {
        "architecture" => text("Windows x64"),
        "defaultspooldirectory" => text(r"C:\WINDOWS\system32\spool\PRINTERS"),
        "dnsmachinename" => text(&m.sys.world.host),
        "beepenabled"
        | "dspresent"
        | "dspresentforuser"
        | "minorversion"
        | "portthreadpriority"
        | "portthreadprioritydefault" => number(0),
        "schedulerthreadpriority"
        | "schedulerthreadprioritydefault"
        | "printdriverisolationoverridecompat"
        | "w3svcinstalled" => number(0),
        "eventlog" | "majorversion" => number(3),
        "printdriverisolationexecutionpolicy" | "restartjobonpoolenabled" => number(1),
        "restartjobonpoolerror" => number(600),
        "osversion" => version(0x114),
        "osversionex" => version(0x11c),
        "remotefax" => (3, vec![0; 4]),
        _ => return None,
    })
}

fn printers(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        0 => {
            a.u32()?;
            name(a)?;
            let known = matches!(a.u32()?, 1 | 2 | 4 | 5);
            none(a, known)
        }
        26 => {
            let known = matches!(w.rpc.get(&a.handle()?), Some(Held::Printers));
            let (what, room) = (a.text()?, a.u32()?.min(1 << 20) as usize);
            let (kind, v) = match known.then(|| value(w, m, &what)).flatten() {
                Some(v) => v,
                None => {
                    let error = if what.eq_ignore_ascii_case("PrintDriverIsolationGroups") { 2 } else { INVALID };
                    return Ok(o
                        .u32(0)
                        .sized(&vec![0; room])
                        .align(4)
                        .u32s(&[0, if known { error } else { BAD_HANDLE }]));
                }
            };
            let (n, short) = (v.len() as u32, v.len() > room);
            let mut b = if short { vec![] } else { v };
            b.resize(room, 0);
            Ok(o.u32(if short && kind == DWORD { 0 } else { kind })
                .sized(&b)
                .align(4)
                .u32s(&[n, if short { MORE_DATA } else { 0 }]))
        }
        1 | 69 | 90 => {
            let me = name(a)?;
            name(a)?;
            a.u32()?;
            bytes(a)?;
            a.u32()?;
            let (h, r) = if me.is_none() { (w.rpc.add(Held::Printers), 0) } else { ([0; 20], NO_PRINTER) };
            if op < 90 {
                return Ok(o.raw(&h).u32(r));
            }
            let (kind, _, there) = (a.u32()?, a.u32()?, a.ptr()?);
            let step = if kind == 1 { 4 } else { 8 };
            a.skip_to(step)?;
            Ok(o.raw(&h).u32s(&[kind, kind]).ptr(there).align(step).raw(a.rest(0)).u32(r))
        }
        10 | 15 | 35 | 36 => {
            name(a)?;
            if op < 20 {
                name(a)?;
            }
            let known = matches!(a.u32()?, 1..=8);
            none(a, known)
        }
        12 | 16 => {
            name(a)?;
            let system = name(a)?;
            let known = a.u32()? == 1;
            give(a, if known { folder(system, if op == 12 { "drivers" } else { "prtprocs" }) } else { Err(BAD_LEVEL) })
        }
        51 => {
            name(a)?;
            let which = name(a)?.unwrap_or_default();
            let (level, there) = (a.u32()?, bytes(a)?);
            let n = a.u32()?.min(1 << 20) as usize;
            let error = match () {
                _ if level != 1 => BAD_LEVEL,
                _ if !which.eq_ignore_ascii_case("winprint") => NO_PROCESSOR,
                _ => return Err(No::Unknown("the data types of winprint are not supported".into())),
            };
            let o = o.ptr(there);
            Ok(if there { o.sized(&vec![0; n]).align(4) } else { o }.u32s(&[0, 0, error]))
        }
        29 => {
            let h = a.handle()?;
            Ok(o.raw(&[0; 20]).u32(if w.rpc.remove(&h).is_some() { 0 } else { BAD_HANDLE }))
        }
        2..=4 | 8 | 11 | 17..=25 | 32 | 34 | 52 | 53 | 56 | 64 | 72 | 78..=80 => server(w, op, a),
        _ => Err(No::Unknown("".into())),
    }
}

fn server(w: &mut Windows, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    let open = matches!(w.rpc.get(&a.handle()?), Some(Held::Printers));
    let or = |e: u32| if open { e } else { BAD_HANDLE };
    match op {
        2 => Ok(o.u32(or(INVALID))),
        3 => {
            let (_, level) = (a.u32()?, a.u32()?);
            give(a, Err(or(if matches!(level, 1..=4) { INVALID } else { BAD_LEVEL })))
        }
        4 => {
            a.u32s(2)?;
            let known = matches!(a.u32()?, 1..=4);
            let o = room(a, &[])?.0;
            Ok(o.u32s(&[0, 0, or(if known { BAD_HANDLE } else { BAD_LEVEL })]))
        }
        8 => {
            let level = a.u32()?;
            let error = match level {
                3 => return Err(No::Unknown("the access rights of the print server are not supported".into())),
                8 => 2,
                9 => BAD_HANDLE,
                _ => BAD_LEVEL,
            };
            give(a, Err(or(error)))
        }
        11 => {
            name(a)?;
            a.u32()?;
            give(a, Err(BAD_HANDLE))
        }
        53 => {
            name(a)?;
            a.u32()?;
            let o = room(a, &[])?.0;
            Ok(o.u32s(&[0, 0, 0, BAD_HANDLE]))
        }
        17 => Ok(o.u32(0).u32(BAD_HANDLE)),
        18 | 20 | 21 | 23 | 25 | 52 | 56 | 64 => Ok(o.u32(BAD_HANDLE)),
        19 => Ok(o.u32(0).u32(or(NO_DOCUMENT))),
        22 => Ok(empty(a)?.u32s(&[0, BAD_HANDLE])),
        24 => {
            a.u32()?;
            give(a, Err(BAD_HANDLE))
        }
        32 => {
            a.text()?;
            a.u32()?;
            give(a, Err(BAD_HANDLE))
        }
        72 => {
            a.u32()?;
            let names = empty(a)?;
            let o = names.u32s(&[0, 0]);
            let n = a.u32()?.min(1 << 20) as usize;
            Ok(o.sized(&vec![0; n]).align(4).u32s(&[0, BAD_HANDLE]))
        }
        78 => {
            a.text()?;
            a.text()?;
            Ok(o.u32(0).raw(&empty(a)?.b).u32s(&[0, or(INVALID)]))
        }
        79 => {
            a.text()?;
            Ok(empty(a)?.u32s(&[0, 0, BAD_HANDLE]))
        }
        80 => {
            a.text()?;
            let n = a.u32()?.min(1 << 20);
            Ok(o.u32(n / 2).raw(&vec![0; n as usize & !1]).align(4).u32s(&[0, BAD_HANDLE]))
        }
        _ => Err(No::Unknown("".into())),
    }
}
