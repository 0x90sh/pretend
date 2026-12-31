//! The Remote Access service, as called by `rasman.dll`. The machine has no dial-up or VPN
//! connections, but many programs ask before they use the network.

use super::rpc::{In, Ndr, No, Service};
use super::*;

pub const LINES: Service =
    Service { id: "20610036-fa22-11cf-9823-00a0c911e5df", name: "dial-up connections", port: "RasmanLrpc", call };

fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    match op {
        // most requests are one block: opcode at 4, result at 0x18, then the data
        12 | 13 => {
            if !a.ptr()? {
                return Err(No::Garbled);
            }
            let n = a.u32()? as usize;
            let mut b = a.raw(n)?;
            let what = b.get(4..8).map(|b| u32::from_le_bytes(b.try_into().unwrap())).ok_or(No::Garbled)?;
            match what {
                0x37 if n >= 0x24 => b[0x18..0x24].fill(0),
                0x15 if n >= 0x1c => {
                    w.partial(m, "dial-up devices (WAN Miniport) are not listed");
                    b[0x18..0x1c].fill(0)
                }
                0x16 if n >= 0x1c => b[0x18..0x1c].copy_from_slice(&6u32.to_le_bytes()),
                0x32 | 0x46 if n >= 0x1c => b[0x18..0x1c].fill(0),
                0x63 if n >= 0x1c => b[0x18..0x1c].copy_from_slice(&668u32.to_le_bytes()),
                _ => return Err(No::Unknown(format!("unsupported query {what} with {n} bytes"))),
            }
            Ok(Ndr::new().ptr(true).u32(n as u32).raw(&b).u32(0))
        }
        _ => Err(No::Unknown("".into())),
    }
}
