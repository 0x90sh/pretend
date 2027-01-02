//! Recovers functions from machine code, whatever hides them. The code is followed on every path with
//! the memory of a chosen moment, so what only depends on constants disappears: interpreters with
//! their byte code, flattened control flow, decryption and calculated jumps.

pub mod explore;
pub mod lower;
pub mod moves;
pub mod sem;
mod under;
pub mod world;

pub use explore::recover;
pub use moves::recover_moving;
pub use under::raises_under_own;
pub use world::{effective, installs_handler, Answer, Area, Ask, Jump, Known, Ruled, Said, Source, Steady, World};

use pretend_form::brake::Brake;
use pretend_keep::Keep;
use pretend_ssa::{Func, Spot};
use std::collections::BTreeSet;

/// A place that holds a value while code is followed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Keep)]
pub enum Loc {
    Spot(Spot),
    /// Bytes of the stack from this distance to the stack pointer at the entry.
    Stack(i64, u8),
    /// Bytes at an address that only the hidden code uses.
    Private(u64, u8),
}

impl std::fmt::Display for Loc {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Loc::Spot(s) => write!(f, "{s}"),
            Loc::Stack(a, n) if *a < 0 => write!(f, "stack-{:#x}:{n}", a.unsigned_abs()),
            Loc::Stack(a, n) => write!(f, "stack+{a:#x}:{n}"),
            Loc::Private(a, n) => write!(f, "{a:#x}:{n}"),
        }
    }
}

/// The end of an error that a larger limit in [`Options`] can avoid.
pub const LIMITED: &str = ". The limit is in the options";

#[derive(Clone)]
pub struct Options {
    pub brake: Brake,
    /// Places whose value tells copies of the same code apart, in addition to those that are found.
    pub keys: Vec<Loc>,
    /// Places that never do, even if they decide where the code goes.
    pub no_keys: Vec<Loc>,
    /// How often a loop with constant bounds may be repeated instead of being kept as a loop.
    pub unroll: u32,
    /// Calls to these functions are followed as if they were part of the code.
    pub inside: Vec<(u64, u64)>,
    /// Code that is not followed, the function ends there with [`pretend_ssa::End::Lost`].
    pub stop: Vec<u64>,
    /// Targets for jumps that could not be resolved, by the address of the jump.
    pub targets: Vec<(u64, Vec<u64>)>,
    pub most_steps: u64,
    pub most_blocks: usize,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            brake: Brake::default(),
            keys: vec![],
            no_keys: vec![],
            unroll: 1,
            inside: vec![],
            stop: vec![],
            targets: vec![],
            most_steps: 200_000_000,
            most_blocks: 200_000,
        }
    }
}

/// A jump whose target depends on something that is not known.
#[derive(Clone, PartialEq, Eq, Debug, Keep)]
pub struct Open {
    pub from: u64,
    pub why: String,
}

#[derive(Clone, Debug, Keep)]
pub struct Recovered {
    pub f: Func,
    pub open: Vec<Open>,
    /// Instructions that were followed, and how many of them were hidden code.
    pub steps: u64,
    pub hidden: u64,
    /// Their addresses, sorted, without the instructions whose exception the function carries out itself.
    pub code: Vec<u64>,
    /// The places that told copies of the same code apart, such as the position in byte code.
    pub keys: Vec<Loc>,
    pub checks: Vec<Check>,
    /// What rules of the user said.
    pub ruled: Vec<Ruled>,
    /// Called functions that do nothing, so that their calls were left out.
    pub idle: BTreeSet<u64>,
}

/// A value that the clock goes into and that counts as constant, because it always was the same in
/// the runs. Protected code calculates such values from its own memory to find changes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Keep)]
pub struct Check {
    pub at: u64,
    pub value: u64,
    pub times: u64,
    pub clocks: u32,
    /// Whether memory goes into it.
    pub memory: bool,
}
