//! Names and types of a program, as a reader sees them in a disassembler: C declarations, symbol
//! files, and new code in the files of existing programs.

mod code;
pub mod decl;
mod elf;
mod lines;
mod msf;
pub mod pdb;
mod pe;
mod piece;
pub mod script;
pub mod types;

use std::collections::BTreeMap;
use types::{Proto, Type, Types};

/// Where a variable is, seen from inside of its function.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum At {
    Reg(u8),
    Vec(u8),
    /// Distance from the stack pointer after the prologue, which `Function.pointer` may hold.
    Frame(i32),
}

#[derive(Clone, PartialEq, Debug)]
pub struct Local {
    pub name: String,
    pub ty: Type,
    /// Number of the parameter, if it is one.
    pub param: Option<u32>,
    /// From, to, place, with distances from the start of the function.
    pub places: Vec<(u32, u32, At)>,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Function {
    pub name: String,
    pub proto: Option<Proto>,
    /// 0 if it is not known.
    pub size: u32,
    pub locals: Vec<Local>,
    pub frame: u32,
    /// Register that keeps the stack pointer from after the prologue, if the stack pointer changes.
    pub pointer: Option<u8>,
    /// Places in new code and the original addresses of the instructions from there on, sorted.
    pub lines: Vec<(u32, u64)>,
    pub note: String,
    /// How the name was found: given, exported, recognized. Shown, never used to decide.
    pub origin: String,
}

impl Function {
    /// Removes what is only true for new code, for a function that keeps its old code.
    pub fn forget_new_code(&mut self) {
        if self.lines.is_empty() && self.locals.is_empty() {
            return;
        }
        self.lines.clear();
        self.locals.clear();
        (self.size, self.frame, self.pointer) = (0, 0, None)
    }
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Data {
    pub name: String,
    pub ty: Option<Type>,
    pub note: String,
}

/// Everything that is known by name. Addresses are those of the image at its preferred base.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Names {
    pub functions: BTreeMap<u64, Function>,
    pub data: BTreeMap<u64, Data>,
    /// Notes on single instructions.
    pub notes: BTreeMap<u64, String>,
    pub types: Types,
}

/// A field in new code that depends on where the code ends up.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fix {
    pub at: u32,
    pub kind: FixKind,
    pub to: FixTo,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FixKind {
    Relative { more: u8 },
    Absolute32,
    Absolute64,
    Image32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FixTo {
    /// An address in the original program, or one that keeps its distance to it. If that function is
    /// replaced too, its new place.
    At(u64),
    /// A place in the same piece of code.
    Here(u32),
}

/// A function that takes the place of an existing one.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct New {
    pub at: u64,
    /// Bytes that may be overwritten at `at`, 0 for just a jump to the new place.
    pub room: u32,
    /// Bytes of the old code if it is longer than `room`. What stays of it only counts if something leads there.
    pub old: u32,
    pub bytes: Vec<u8>,
    /// Where the instructions end and constants begin.
    pub data: u32,
    pub fixes: Vec<Fix>,
    /// How the unwinder finds the caller, in the form that `pretend_emit::Emitted::unwind` has for the platform.
    pub unwind: Vec<u8>,
    /// Where the program goes on behind this code, if it is only a part of a function.
    pub back: Option<u64>,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Patch {
    pub new: Vec<New>,
    /// Bytes that change in place, such as calls that went through a packer.
    pub bytes: Vec<(u64, Vec<u8>)>,
    /// Imports to add: the address that stands for the slot in fixes, library, function. For Linux the
    /// function can have a version, as in `sin@GLIBC_2.27`.
    pub imports: Vec<(u64, String, String)>,
    /// Ranges without a purpose any more. Sections that lie in them completely disappear.
    pub remove: Vec<(u64, u64)>,
    /// Functions that keep their old code. They count as used if the file does not tell all of its
    /// addresses from numbers.
    pub stay: Vec<u64>,
    /// The relocations do not hold all addresses, as in a program that was packed.
    pub loose: bool,
    /// A Windows program is never loaded at another address than the one in its header.
    pub still: bool,
    pub entry: Option<u64>,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Made {
    pub file: Vec<u8>,
    /// Name and content of further files: symbols, scripts with everything for disassemblers.
    pub beside: Vec<(String, Vec<u8>)>,
    /// Old and new address of every function that moved.
    pub moved: Vec<(u64, u64)>,
    /// A part of [`Patch::remove`] is still used and stays in the file.
    pub stays: bool,
    /// Functions of [`Patch::stay`] that nothing leads to any more, now that a part is gone.
    pub unused: Vec<u64>,
    /// Functions of [`Patch::new`] that keep their old code, with the reason.
    pub refused: Vec<(u64, String)>,
    pub notes: Vec<String>,
}

/// A Windows program that prefers another address, with all its addresses made for it.
pub fn rebased(file: &[u8], base: u64) -> Result<Vec<u8>, String> {
    pe::rebased(file, base)
}

/// A function that got new code from an earlier [`make`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Earlier {
    /// Where the jump to the new code is, or the same as `new` if there is none.
    pub at: u64,
    pub new: u64,
    /// Bytes of its instructions.
    pub size: u32,
}

/// The functions of a program that have new code already, as the program itself records them. In a
/// [`Patch`] both addresses mean the same function, and its next code takes the place of the last one.
pub fn earlier(file: &[u8]) -> Vec<Earlier> {
    match file {
        [b'M', b'Z', ..] => pe::earlier(file),
        [0x7f, b'E', b'L', b'F', ..] => piece::again::in_linux(file),
        _ => vec![],
    }
}

/// `name` is the name of the file to write, the symbol file is named after it.
pub fn make(file: &[u8], name: &str, p: &Patch, names: &Names) -> Result<Made, String> {
    match file {
        [b'M', b'Z', ..] => pe::make(file, name, p, names),
        [0x7f, b'E', b'L', b'F', ..] => elf::make(file, name, p, names),
        _ => Err("this is neither a Windows nor a Linux program".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_function_with_its_old_code_keeps_only_what_it_is() {
        let named = Function { name: "check".into(), size: 9, note: "given".into(), ..Function::default() };
        let mut old = named.clone();
        old.forget_new_code();
        assert_eq!(old, named);
        let mut f = Function { lines: vec![(0, 0x1000)], size: 5, frame: 8, pointer: Some(5), ..named.clone() };
        f.forget_new_code();
        assert_eq!(f, Function { size: 0, ..named })
    }
}
