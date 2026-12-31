//! Runs guest code with the guest's MXCSR in the host's SSE unit, so rounding, NaNs and sticky bits
//! are those of a real processor. On other hosts `vec::plain` emulates the settings.

use crate::arch::Arch;
use crate::cpu::Cpu;

pub const MASKS: u32 = 0x1f80;
pub const STICKY: u32 = 0x3f;
/// The bits that exist. LDMXCSR faults with any other, and a state from a file can have them.
pub const REAL: u32 = 0xffff;

pub use crate::vec::unit::{load, read};

pub fn raise(bits: u32) {
    if bits != 0 {
        load(read() | bits)
    }
}

/// The host's MXCSR, restored on drop and thus also after a panic.
pub struct Host(u32);
impl Drop for Host {
    fn drop(&mut self) {
        load(self.0)
    }
}

fn settings(guest: u32) -> u32 {
    guest & REAL | MASKS
}

pub fn enter(guest: u32) -> Host {
    assert!(crate::vec::unit::good_enough(), "the host processor is too old, SSE4.2 is required");
    let host = Host(read());
    load(settings(guest));
    host
}

/// Only x86 has these flags. Other guests must not notice that the host calculated for them.
pub fn sync(c: &mut Cpu) {
    if c.regs.arch == Arch::X86 {
        c.regs.mxcsr = c.regs.mxcsr & !STICKY | read() & STICKY
    }
}

pub fn reload(c: &Cpu) {
    load(settings(c.regs.mxcsr))
}

fn settle(c: &Cpu) {
    if read() != settings(c.regs.mxcsr) {
        reload(c)
    }
}

/// Leaves the flags alone, because they do not influence a calculation and LDMXCSR is slow.
fn usual(c: &Cpu) {
    if settings(c.regs.mxcsr) & !STICKY != MASKS {
        load(MASKS)
    }
}

/// Runs something else than guest code in the middle of a run, for example an observer. It finds the
/// flags of the guest in its registers, and calculates with the settings that Rust relies on.
pub fn with_host<T>(c: &mut Cpu, f: impl FnOnce(&mut Cpu) -> T) -> T {
    sync(c);
    usual(c);
    let r = f(c);
    c.regs.mxcsr &= REAL;
    settle(c);
    r
}

/// Runs an operation of the guest inside of [`with_host`].
pub fn with_guest<T>(c: &mut Cpu, f: impl FnOnce(&mut Cpu) -> T) -> T {
    settle(c);
    let r = f(c);
    sync(c);
    usual(c);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::V;
    use crate::ir::{Op, K};
    use crate::vec::{all, handler, VOp};
    use crate::Mem;

    /// Under an observer only operations with `fp` get the settings of the guest.
    #[test]
    fn other_operations_do_not_depend_on_the_settings() {
        let x = [1.0f32, 1e-20, 1e-30, 1e-40, -1.5, 3e38, f32::NAN, 7.25].map(|v| v.to_bits() as u64);
        let mut c = Cpu::new(Mem::new());
        let start = c.regs.clone();
        let mut run = |v: VOp, mx: u32| {
            c.regs = start.clone();
            for i in 0..3 {
                c.regs.v[i] = V(std::array::from_fn(|k| x[(2 * k + i) % 8] | x[(2 * k + i + 1) % 8] << 32));
                c.regs.r[i] = x[i]
            }
            let mut o = Op::new(K::V, 32, 3, 0, 1);
            (o.c, o.v) = (2, v as u16);
            let host = enter(mx);
            unsafe { handler(v)(&mut c, &o) };
            let flags = read() & STICKY;
            drop(host);
            (c.regs.clone(), flags)
        };
        for v in all().filter(|v| !v.info().fp) {
            assert!(run(v, MASKS) == run(v, 0xdfc0), "{} needs `fp`", v.info().name)
        }
    }
}
