//! Brings expressions that mix arithmetic with bitwise operations back to their plain form.

use crate::trees::improve;
use crate::Settings;
use pretend_ssa::{Func, Ty};

pub fn run(f: &mut Func, _: &Settings) -> usize {
    improve(f, |ty| ty != Ty::I1)
}
