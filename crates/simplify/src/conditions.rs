//! Turns bits that were computed from flags or masks back into comparisons.

use crate::trees::improve;
use crate::Settings;
use pretend_ssa::{Func, Ty};

pub fn run(f: &mut Func, _: &Settings) -> usize {
    improve(f, |ty| ty == Ty::I1)
}
