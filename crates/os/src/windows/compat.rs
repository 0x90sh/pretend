//! The program compatibility assistant. No program is too old for this machine, so it accepts all
//! reports and does nothing.

use super::rpc::{In, Ndr, No, Service};
use super::*;

pub const WATCH: Service = Service {
    id: "0767a036-0d22-48aa-ba69-b619480f38cb",
    name: "program compatibility",
    port: "LRPC-6b0e2f51d8c94a77e3",
    call,
};

fn call(_: &mut Windows, _: &mut Machine, op: u32, _: &mut In) -> Result<Ndr, No> {
    match op {
        0..=4 => Ok(Ndr::new().u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}
