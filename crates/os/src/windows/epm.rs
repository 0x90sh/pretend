//! The endpoint mapper, which lists services with dynamic endpoints, and the firewall engine, which
//! is one of them.

use super::rpc::{uuid, uuid_text, Held, In, Ndr, No, Service, SERVICES};
use super::*;

pub const LIST: Service =
    Service { id: "e1af8308-5d1f-11c9-91a4-08002b14a0fa", name: "RPC endpoint mapper", port: "epmapper", call };
pub const FILTER: Service = Service {
    id: "dd490425-5325-4565-b774-7e27d6c09c24",
    name: "base filtering engine",
    port: "LRPC-41c9d37be05a62f8b1",
    call: filter,
};

pub const OWN: Service = Service {
    id: "0b0a6584-9e0f-11cf-a3cf-00805f68cb1b",
    name: "local endpoint registration",
    port: "epmapper",
    call: own,
};

pub const MANAGE: Service =
    Service { id: "afa8bd80-7d8a-11c9-bef4-08002b102989", name: "RPC management", port: "", call: manage };

const NOT_REGISTERED: u32 = 0x16c9_a0d6;

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    if !matches!(op, 3 | 7 | 8) {
        return Err(No::Unknown("".into()));
    }
    if op != 3 || a.ptr()? {
        a.raw(16)?;
    }
    if op == 3 && !a.ptr()? {
        return Err(No::Garbled);
    }
    let n = a.u32()? as usize;
    a.u32()?;
    let tower = a.raw(n)?;
    let id = tower.get(5..21).ok_or(No::Garbled)?;
    let own = w.rpc.all().find_map(|h| match h {
        Held::Interfaces(_, all) => all.iter().find(|t| t.get(5..21) == Some(id)).cloned(),
        _ => None,
    });
    if let Some(t) = own {
        return Ok(Ndr::new()
            .raw(&[0; 20])
            .u32s(&[1, 4, 0, 1])
            .ptr(true)
            .u32(t.len() as u32)
            .sized(&t)
            .align(4)
            .u32(0));
    }
    let Some(s) = SERVICES.iter().find(|s| uuid(s.id) == *id && s.port.starts_with("LRPC-")) else {
        w.lacks(m, "interface", &uuid_text(id));
        return Ok(Ndr::new().raw(&[0; 20]).u32s(&[0, 4, 0, 0]).u32(NOT_REGISTERED));
    };
    let mut at = 2;
    for _ in 0..6 {
        let len = tower.get(at..at + 2).ok_or(No::Garbled)?;
        at += 2 + u16::from_le_bytes([len[0], len[1]]) as usize;
    }
    let port = format!("{}\0", s.port);
    let found =
        Bytes::new().raw(tower.get(..at).ok_or(No::Garbled)?).u16(1).u8(16).u16(port.len() as u16).raw(port.as_bytes());
    let len = found.0.len() as u32;
    Ok(Ndr::new().raw(&[0; 20]).u32s(&[1, 4, 0, 1]).ptr(true).u32(len).sized(&found.0).u32(0))
}

fn manage(_: &mut Windows, _: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    match op {
        4 => {
            let (_proof, room) = (a.u32()?, a.u32()?);
            let name = b"NT AUTHORITY\\SYSTEM\0";
            Ok(Ndr::new().u32(room).u32(0).u32(name.len() as u32).raw(name).align(4).u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}

fn own(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    if !matches!(op, 2 | 3) {
        return Err(No::Unknown("".into()));
    }
    let h = a.handle()?;
    let n = a.u32()?;
    if a.u32()? != n || n > 500 {
        return Err(No::Garbled);
    }
    let mut there = vec![];
    for _ in 0..n {
        a.raw(16)?;
        there.push(a.ptr()?);
        a.u32()?;
        let letters = a.u32()? as usize;
        a.raw(letters)?;
    }
    let mut towers = vec![];
    for _ in there.iter().filter(|t| **t) {
        let len = a.u32()? as usize;
        if a.u32()? as usize != len {
            return Err(No::Garbled);
        }
        towers.push(a.raw(len)?.to_vec())
    }
    let mut all = match w.rpc.remove(&h) {
        Some(Held::Interfaces(_, all)) => all.to_vec(),
        _ => vec![],
    };
    all.retain(|t| !towers.contains(t));
    if op == 2 {
        for t in &towers {
            m.event(What::Process {
                text: format!("registers the interface {}", uuid_text(t.get(5..21).ok_or(No::Garbled)?)).into(),
            })
        }
        all.extend(towers)
    }
    let h = if all.is_empty() { [0; 20] } else { w.rpc.add(Held::Interfaces(m.pid(), Arc::new(all))) };
    Ok(Ndr::new().raw(&h).u32(0))
}

fn filter(w: &mut Windows, _: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        2 => Ok(o
            .raw(&w.rpc.add(Held::Filter))
            .ptr(true)
            .text(r"Global\BFE_Notify_Event_{3e0f7a52-81c4-4d6b-a2f9-5bd1c7e09634}")
            .u32(0)),
        3 => {
            let h = a.handle()?;
            w.rpc.remove(&h);
            Ok(o.raw(&[0; 20]).u32(0))
        }
        4 => Ok(o.ptr(true).u32s(&[3, 3, 0, 0])),
        _ => Err(No::Unknown("".into())),
    }
}
