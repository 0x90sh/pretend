//! What recovery has to know about the program around a function.

use crate::Loc;
use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use pretend_core::arch::Arch;
use pretend_keep::Keep;
use pretend_ssa::abi::Conv;
use pretend_ssa::{Abi, RegSet, Space, Ty};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Area {
    /// Not mapped, or no code.
    None,
    /// Code of the program. A call to it stays a call.
    Program,
    /// Code of a protector or packer. It is followed wherever it goes and never called.
    Hidden,
    /// Another module.
    Library,
}

/// A question about the runs: which value a place has whenever code at an address is reached.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Ask {
    /// The first instruction of the code.
    pub at: u64,
    pub place: Source,
    /// Registers that are constant there, which tell copies of the same code apart.
    pub known: Vec<(u8, Known)>,
    /// Constants in memory that only the function sees, at places that tell these copies apart.
    pub words: Vec<(Loc, Known)>,
    /// Instructions that bring something from outside into the value: the clock, random numbers.
    pub outside: Vec<u64>,
    /// Instructions that load what it is calculated from.
    pub loads: Vec<u64>,
    /// The answer only counts if the runs come there with every clock. If they do not, the clock decides
    /// about the way, and one that nobody tried may bring another value.
    pub always: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Source {
    Place(Loc),
    /// What the next instruction at this address loads.
    Load(u64),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Known {
    Is(u64),
    /// Distance from the stack pointer at the entry.
    Stack(i64),
}

/// What registers and the memory of its own hold for a function where a piece of code starts. Nothing
/// stands for a value that is not known.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Setup {
    pub at: u64,
    pub regs: Vec<(u8, Option<Known>)>,
    pub words: Vec<(Loc, Option<Known>)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Steady {
    /// The runs do not show it, or it is calculated from memory that is not constant.
    Unknown,
    Differs,
    Same {
        value: u64,
        /// How often the runs came there. 0 if only code did that was started with a [`Setup`].
        times: u64,
        /// With how many other clocks and random numbers it was the same.
        clocks: u32,
    },
}

/// A jump for which nothing tells where it goes, as a rule of the user gets to see it. If there is a rule
/// for this very jump, it may also be one with a condition that is not known.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct Jump {
    pub at: u64,
    /// It is a call.
    pub call: bool,
    /// Why the target is not known. It is empty as long as calls of functions were not considered, and
    /// only rules for this very jump are asked then.
    pub why: String,
    /// Where it went in the runs so far.
    pub went: Vec<u64>,
    /// Everything that is known, each value after those that it is made of. The first one stands for
    /// what is left out because it would be too much.
    pub values: Vec<Term>,
    pub target: u32,
    /// The registers by their number.
    pub regs: Vec<u32>,
    /// Memory that belongs to the function.
    pub words: Vec<(Loc, u32)>,
}

/// A value in a [`Jump`].
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct Term {
    /// The operation, or `start`, `join`, `load`, `out` and `after` for what no operation explains. A load
    /// through a segment is `load.fs` or `load.gs`.
    pub word: String,
    pub ty: Option<Ty>,
    pub args: Vec<u32>,
    pub number: Option<u64>,
    /// The place whose value it is.
    pub place: Option<Loc>,
    /// The code that it comes from.
    pub at: u64,
}

impl std::fmt::Display for Term {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match (&self.word[..], self.place) {
            ("start", Some(p)) => write!(f, "{p} at the start"),
            (_, Some(p)) => write!(f, "{p} at {:#x}", self.at),
            (w, _) if w.starts_with("load") => write!(f, "a value from memory"),
            ("out", _) => write!(f, "a result of the instruction at {:#x}", self.at),
            (word, _) => write!(f, "a result of {word}"),
        }
    }
}

/// The answer of a rule to a [`Jump`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Answer {
    /// The name of the rule.
    pub rule: String,
    pub said: Said,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Said {
    /// It goes to one of these addresses and nowhere else.
    To(Vec<u64>),
    /// These values, by their number, are always one of those.
    Are(Vec<(u32, Vec<u64>)>),
    /// Places whose value tells copies of the same code apart.
    Keys(Vec<Loc>),
}

/// What a rule said about a jump that is in the function.
#[derive(Clone, PartialEq, Eq, Debug, Keep)]
pub struct Ruled {
    pub at: u64,
    pub rule: String,
    /// The value that was not known. Empty for the target itself.
    pub of: String,
    pub values: Vec<u64>,
}

/// What the system puts somewhere before it asks a function of the program what to do about an exception.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Held {
    Is(u64),
    /// An address of code, which moves with the program.
    Code(u64),
    /// A register as it was at the exception.
    Reg(u8),
    /// The flags as they were at the exception, with these other bits of the processor.
    Flags(u32),
    /// Distance from the stack pointer at the exception.
    Stack(i64),
    /// A place in the memory that the system takes for this, by the distance that a [`Word`] has.
    Near(i64),
}

/// A part of the memory that the system fills for the functions that it asks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Word {
    /// Distance from the end of that memory, which is below the stack of the function.
    pub at: i64,
    pub size: u8,
    pub held: Held,
    /// The program goes on with what is there afterwards.
    pub back: bool,
}

/// A function of the program that the system asks what to do about an exception.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Handler {
    pub at: u64,
    /// Where its return address is, as the distance of a [`Word`].
    pub sp: i64,
    pub regs: Vec<(u8, Held)>,
    /// The words behind its return address.
    pub stack: Vec<Held>,
    /// Bytes that it removes from the stack beside its return address.
    pub pops: u32,
    /// The answer after which the program goes on, and the one after which the next function is asked. Without them
    /// the program goes on in any case.
    pub answers: Option<(u32, u32)>,
}

/// The code of the function itself where the system goes on without the registers of the exception.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Landing {
    pub at: u64,
    /// Distance from the stack pointer at the exception.
    pub sp: i64,
    /// Registers with a known value. The others hold nothing.
    pub regs: Vec<(u8, Held)>,
}

/// What the runs showed about the exception of an instruction.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Raised {
    /// Where the code goes on if nobody changes that.
    pub next: u64,
    pub words: Vec<Word>,
    /// All of the memory that the program goes on with or that a function may ask for, from and to. What `words`
    /// leaves out is not known.
    pub whole: Vec<(i64, i64)>,
    /// The functions that were asked, in their order.
    pub handlers: Vec<Handler>,
    /// Set if no function had to give the registers back.
    pub lands: Option<Landing>,
}

/// Whether an instruction installs a handler for exceptions, which code with 32 bits does by itself.
pub fn installs_handler(i: &Instruction) -> bool {
    i.op0_kind() == OpKind::Memory
        && i.memory_segment() == Register::FS
        && i.memory_base() == Register::None
        && i.memory_index() == Register::None
        && i.memory_displacement64() == 0
        && matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Pop | Mnemonic::Xchg)
}

/// Decodes an instruction to see what it reads and changes. One that puts a register back into itself
/// changes nothing, such as `lea esi, [esi]` in a gap, and `or eax, eax` is only a test.
pub fn effective(bits: u32, code: &[u8], at: u64) -> Instruction {
    let i = Decoder::with_ip(bits, code, at, DecoderOptions::NONE).decode();
    let to = i.op0_register();
    // half a register with 64 bits clears the other half
    let whole = to.size() as u32 * 8 == bits || to.size() < 4;
    let twice = i.op_count() == 2 && i.op1_kind() == OpKind::Register && i.op1_register() == to;
    let nothing = i.op0_kind() == OpKind::Register
        && match i.mnemonic() {
            Mnemonic::Lea => {
                let zero = i.memory_displacement64() == 0 && i.memory_index() == Register::None;
                whole && zero && i.memory_base() == to
            }
            Mnemonic::Mov | Mnemonic::Xchg => whole && twice,
            Mnemonic::Movaps | Mnemonic::Movups | Mnemonic::Movapd => twice,
            Mnemonic::Movupd | Mnemonic::Movdqa | Mnemonic::Movdqu => twice,
            _ => false,
        };
    let mut out = i;
    if nothing {
        out = Instruction::default();
        out.set_code(Code::Nopd);
        out.set_code_size(i.code_size());
        out.set_len(i.len());
        out.set_ip(at)
    } else if matches!(i.mnemonic(), Mnemonic::Or | Mnemonic::And) && whole && twice {
        out.set_code(match to.size() {
            1 => Code::Test_rm8_r8,
            2 => Code::Test_rm16_r16,
            4 => Code::Test_rm32_r32,
            _ => Code::Test_rm64_r64,
        })
    }
    out
}

pub trait World: Sync {
    fn bits(&self) -> u32;
    /// The processor that the code is for.
    fn arch(&self) -> Arch {
        Arch::X86
    }
    fn windows(&self) -> bool;
    /// The convention of the code. Some languages keep to one of their own on every system.
    fn conv(&self) -> Conv {
        match (self.bits(), self.windows()) {
            (64, true) => Conv::Win64,
            (64, false) => Conv::SysV64,
            _ => Conv::Cdecl,
        }
    }
    fn area(&self, at: u64) -> Area;
    /// Copies code and returns the number of bytes that are there.
    fn code(&self, at: u64, to: &mut [u8]) -> usize;
    /// Copies bytes that keep their value for good: read-only data, byte code, decrypted tables.
    fn fixed(&self, at: u64, to: &mut [u8]) -> bool;
    /// Copies the first value of bytes that only hidden code uses, such as the registers of an
    /// interpreter in a global variable. A store to them is not visible to anybody else.
    fn private(&self, at: u64, to: &mut [u8]) -> bool;
    /// The import slot for a function of a library: `at` is the function itself or a stub that only
    /// leads there.
    fn import(&self, at: u64) -> Option<u64>;
    /// The convention of a function of the program, or of an import by its slot.
    fn abi(&self, at: u64) -> Option<Abi>;
    /// The same for whatever a calculated call leads to, if something is known that the platform does not say.
    fn calculated(&self, _from: u64) -> Option<Abi> {
        None
    }
    /// Whether that convention says all there is about a function, so that a short look at its code adds nothing.
    fn is_whole(&self, _at: u64) -> bool {
        false
    }
    /// Whether a function of the program, or an import by its slot, comes back.
    fn returns(&self, _at: u64) -> bool {
        true
    }
    /// Whether a function has a handler of its own that may go on in it after an exception, so that code
    /// follows a call that does not come back.
    fn catches(&self, _at: u64) -> bool {
        false
    }
    /// Registers that a function leaves as they were on one way back and changes on another, as far as
    /// that is certain.
    fn leaves(&self, _at: u64) -> RegSet {
        RegSet::default()
    }
    /// Whether the convention of a function only lists what is certain, so that it may take more.
    fn is_open(&self, _at: u64) -> bool {
        false
    }
    /// Whether the code at a call target came back behind the call in the runs so far. Nothing if
    /// they did not show it.
    fn came_back(&self, _at: u64) -> Option<bool> {
        None
    }
    /// Whether the word at this address is an address that moves with the program.
    fn moves(&self, _at: u64) -> bool {
        false
    }
    /// Whether a constant that was calculated is an address inside of the program.
    fn is_address(&self, v: u64) -> bool {
        self.area(v) != Area::None
    }
    /// Where a segment begins, if its memory may count as constant like that of the program.
    fn base(&self, _of: Space) -> Option<u64> {
        None
    }
    /// What the processor says about itself, as eax, ebx, ecx and edx, if that may count as
    /// constant. Nothing for `sub` means that it is not known.
    fn cpuid(&self, _leaf: u32, _sub: Option<u32>) -> Option<[u32; 4]> {
        None
    }
    /// How many arguments the system call with this number takes, if that is known.
    fn arguments_of(&self, _number: u32) -> Option<usize> {
        None
    }
    /// Where a jump or call went in the runs so far. Only a hint.
    fn went(&self, _from: u64) -> Vec<u64> {
        vec![]
    }
    /// Which values places had in the runs so far, although the clock or random numbers go into
    /// them. There is one answer for each question.
    fn steady(&self, all: &[Ask]) -> Vec<Steady> {
        vec![Steady::Unknown; all.len()]
    }
    /// Whether rules of the user may know where a jump goes, and whether one of them is only for this one.
    fn has_rule(&self, _at: u64) -> Option<bool> {
        None
    }
    /// Asks these rules. An error is a sentence that says what went wrong with one.
    fn goes(&self, _jump: &Jump) -> Result<Option<Answer>, String> {
        Ok(None)
    }
    /// The same as [`World::steady`] for code that no run came to. It is started by itself, with other clocks and with
    /// other values in place of those that are not known.
    fn steady_from(&self, _from: &Setup, all: &[Ask]) -> Vec<Steady> {
        vec![Steady::Unknown; all.len()]
    }
    /// What the runs showed about the exception that an instruction raises itself or, with `step`, that follows it
    /// because of the trap flag.
    fn raised(&self, _at: u64, _step: bool) -> Option<Raised> {
        None
    }
    /// Whether there is memory at an address. An access certainly raises an exception where there is none.
    fn is_there(&self, _at: u64) -> bool {
        true
    }
    /// Whether code of the function had other bytes when the runs came there than it has at this moment. An address
    /// is given if only the function itself was seen to write there.
    fn is_rewritten(&self, _at: Option<u64>) -> bool {
        false
    }
    /// The number of the content that code had in the runs when control came there from an instruction, given with its
    /// own content, or at the start of the function. 0 is the content of this moment. Nothing if it was not always
    /// the same.
    fn content(&self, _from: Option<(u64, u8)>, _to: u64) -> Option<u8> {
        Some(0)
    }
    /// The same as [`World::code`] for one of these contents.
    fn code_in(&self, _content: u8, at: u64, to: &mut [u8]) -> usize {
        self.code(at, to)
    }
}

/// A piece of memory with code and constants, for tests and raw code.
pub struct Plain {
    pub bits: u32,
    pub windows: bool,
    /// Start, bytes, what it is, and whether the content keeps its value.
    pub parts: Vec<(u64, Vec<u8>, Area, bool)>,
}

impl Plain {
    fn copy(&self, at: u64, to: &mut [u8], fits: impl Fn(&(u64, Vec<u8>, Area, bool)) -> bool) -> usize {
        for p in &self.parts {
            if let Some(from) = at.checked_sub(p.0).filter(|n| *n < p.1.len() as u64) {
                if fits(p) {
                    let from = &p.1[from as usize..];
                    let n = from.len().min(to.len());
                    to[..n].copy_from_slice(&from[..n]);
                    return n;
                }
            }
        }
        0
    }
}

impl World for Plain {
    fn bits(&self) -> u32 {
        self.bits
    }
    fn windows(&self) -> bool {
        self.windows
    }
    fn area(&self, at: u64) -> Area {
        self.parts.iter().find(|p| at >= p.0 && at - p.0 < p.1.len() as u64).map_or(Area::None, |p| p.2)
    }
    fn code(&self, at: u64, to: &mut [u8]) -> usize {
        self.copy(at, to, |p| p.2 != Area::None)
    }
    fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
        self.copy(at, to, |p| p.3) == to.len()
    }
    fn private(&self, _: u64, _: &mut [u8]) -> bool {
        false
    }
    fn import(&self, _: u64) -> Option<u64> {
        None
    }
    fn abi(&self, _: u64) -> Option<Abi> {
        None
    }
}
