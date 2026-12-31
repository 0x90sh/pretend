//! The deployment service for AppX packages. Only classic programs are installed, so every list of
//! packages is empty.

use super::rpc::{In, Ndr, No, Service};
use super::*;

pub const PACKAGES: Service = Service {
    id: "ae2dc901-312d-41df-8b79-e835e63db874",
    name: "store packages",
    port: "LRPC-58c2f7e01b9da6437c",
    call,
};

fn call(_: &mut Windows, _: &mut Machine, op: u32, _: &mut In) -> Result<Ndr, No> {
    match op {
        4 | 5 | 16 => Ok(Ndr::new().ptr(false).u32(0)),
        58 => Ok(Ndr::new().u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}
