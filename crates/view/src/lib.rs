//! Functions as readable pseudo code, with names and types and without anything that only matters to
//! the processor.

mod arm;
mod clean;
mod ex;
mod flow;
mod gen;
mod graph;
mod kind;
mod lanes;
mod native;
mod place;
mod plan;
mod print;
mod single;
mod tree;
mod vars;

pub use arm::Arm;
use graph::Graph;
use pretend_image::types::Type;
use pretend_image::Names;
use pretend_ssa::{Func, Val};
pub use single::single;
use std::ops::Range;

#[derive(Clone, Debug)]
pub struct Options {
    /// Original addresses at the start of the lines.
    pub addresses: bool,
    pub most_lines: usize,
    /// Where the program is in memory, and the address of its start in the file. Names made of an address
    /// have the one in the file.
    pub loaded: (Range<u64>, u64),
}

impl Default for Options {
    fn default() -> Options {
        Options { addresses: false, most_lines: 400, loaded: (0..0, 0) }
    }
}

pub fn view(f: &Func, names: &Names, o: &Options) -> String {
    listing(f, names, o, &|_| None).text
}

/// The text of a function, and what the names of its variables mean.
pub struct Listing {
    pub text: String,
    pub names: Vec<Variable>,
    /// What the function returns, the first of several results.
    pub ret: Type,
    /// Address, name and type of the variables outside of the function.
    pub globals: Vec<(u64, String, Type)>,
}

/// A variable of the text, or a place on the stack.
pub struct Variable {
    pub name: String,
    /// The values that it holds. For a place on the stack those with its address.
    pub values: Vec<Val>,
    pub ty: Type,
}

/// Names and strings of the program: `texts` gives the string at an address, and whether its
/// characters are wide.
pub fn listing(f: &Func, names: &Names, o: &Options, texts: gen::Texts) -> Listing {
    made(f, names, o, texts, None)
}

/// The same for a function of 64-bit ARM, whose registers have the numbers of that processor and whose stack
/// pointer is at [`pretend_ssa::Op::Stack`] 8 at the entry.
pub fn listing_of_arm(f: &Func, names: &Names, o: &Options, texts: gen::Texts, arm: &Arm) -> Listing {
    made(f, names, o, texts, Some(arm))
}

fn made(f: &Func, names: &Names, o: &Options, texts: gen::Texts, arm: Option<&Arm>) -> Listing {
    let own = f.insts.len() as u32;
    let numbers = single(f, names);
    let f = numbers.as_ref().unwrap_or(f);
    let next: Vec<Vec<u32>> = f.blocks.iter().map(|b| b.end.edges().iter().map(|e| e.to.0).collect()).collect();
    let g = Graph::of(&next);
    let p = plan::Plan::of(f, &g);
    let mut m = gen::Gen::new(f, &g, p, names, texts);
    m.loaded = o.loaded.clone();
    m.arm = arm;
    m.k.arm = arm.is_some();
    let h = m.describe();
    let mut bodies = m.bodies(&h);
    tree::join_tests(&mut m.x, &mut bodies, &g);
    let g = Graph::of(&tree::next_of(&bodies));
    tree::split_returns(&m.x, &mut bodies, &g);
    let g = Graph::of(&tree::next_of(&bodies));
    let mut t = tree::build(&m.x, bodies, &g);
    let types: Vec<kind::T> = m.vars.iter().map(|v| v.t).collect();
    clean::clean(&mut t, &mut m.x, &types);
    let mut l = print::print(&m, &t, &h, o);
    l.names.iter_mut().for_each(|n| n.values.retain(|v| v.0 < own));
    l
}
