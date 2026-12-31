//! The wireless service. The machine has no adapter, so programs get a connection and an empty list.

use super::rpc::{Held, In, Ndr, No, Service};
use super::*;

pub const CARDS: Service = Service {
    id: "266f33b4-c7c1-4bd1-8f52-ddb8f2214ea9",
    name: "wireless networks",
    port: "LRPC-7d15e0a96b38cf42e1",
    call,
};

const INVALID_HANDLE: u32 = 6;
const NOT_SUPPORTED: u32 = 50;
const NOT_FOUND: u32 = 1168;

fn call(w: &mut Windows, _: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let o = Ndr::new();
    match op {
        0 => {
            let _computer = a.u16()?;
            let version = a.u32()?;
            Ok(match version {
                1 | 2 => o.u32(version).raw(&w.rpc.add(Held::Wireless)).u32(0),
                _ => o.u32(0).raw(&[0; 20]).u32(NOT_SUPPORTED),
            })
        }
        1 => {
            let h = a.handle()?;
            let there = w.rpc.remove(&h).is_some();
            Ok(o.raw(&[0; 20]).u32(if there { 0 } else { INVALID_HANDLE }))
        }
        2 => {
            a.handle()?;
            Ok(o.ptr(true).u32s(&[0, 0, 0]).u32(0))
        }
        22 => {
            a.handle()?;
            Ok(o.u32(0).u32(0))
        }
        23 => Err(No::Later(a.handle()?)),
        11 | 30 => Ok(o.u32(0).u32(NOT_FOUND)),
        9 => Ok(o.u32(NOT_FOUND)),
        7 => Ok(o.u32(0).u32(0).u32(0).u32(NOT_FOUND)),
        _ => Err(No::Unknown("".into())),
    }
}
