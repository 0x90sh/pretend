//! The intermediate representation behind the interpreter, compiled code and data flow tracking. A
//! lifter emits everything that can fault before the first lasting change of a register or flag, and
//! only the last faulting operation may be a store.

use crate::cpu::reg;
use crate::vec::VOp;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[repr(u8)]
pub enum K {
    Movi,
    Mov,
    Sext8,
    Sext16,
    Sext32,
    Merge8,
    Merge8h,
    Merge16,
    Merge32,
    High8,
    /// d = a + (b << c) + imm, truncated to `sz`; with `im` also to 32 bits.
    Lea,
    /// d = memory at a + (b << c) + imm; with `im` the address is truncated to 32 bits.
    Load,
    Store,
    /// Faults when `b` bytes at a + imm are not writable; with `im` only if register c is not 0.
    Probe,
    Add,
    Sub,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    Rcl,
    Rcr,
    Adc,
    Sbb,
    Mul,
    MulhU,
    MulhS,
    Neg,
    Not,
    Bswap,
    Inc,
    Dec,
    Setcc,
    Cmov,
    Selz,
    Fl,
    SetFl,
    GetFl,
    Pure,
    Help,
    /// d = `c` bytes at a + b + imm, zero-extended. `im` requires alignment, `fl` bit 0 clears bits
    /// 128 to 255.
    VLoad,
    VStore,
    V,
    /// d = a compared with b by x86 condition number: 2 below, 4 equal, 6 below or equal, 12 less,
    /// 14 less or equal, odd ones inverted.
    Is,
    Carry,
    Over,
    /// Quotient and remainder without faults: a / 0 gives 0 and a, the smallest number by -1 gives
    /// itself and 0.
    DivU,
    DivS,
    RemU,
    RemS,
    /// Load or store at a + imm if register c is not 0, otherwise d and memory are unchanged. The
    /// address is never truncated.
    LoadIf,
    StoreIf,
    /// Architecture function `v` that uses only the operands named in `fl` ([`arg`]), floating point
    /// state and `sys`. With `im` it may fault.
    Fn,
    /// Architecture function `v` with full access to the state. With `im` it can change the decode
    /// mode and ends the block.
    Big,
}

pub mod arg {
    pub const NO: u8 = 0;
    pub const R: u8 = 1;
    pub const V: u8 = 2;
    pub const VV: u8 = 3;
    pub const fn of(d: u8, a: u8, b: u8, c: u8) -> u8 {
        d | a << 2 | b << 4 | c << 6
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum Pure {
    Bsf,
    Bsr,
    Tzcnt,
    Lzcnt,
    Popcnt,
    Pdep,
    Pext,
    Andn,
    Blsi,
    Blsmsk,
    Blsr,
    Bextr,
    Bzhi,
    Crc32,
    Shld,
    Shrd,
    Adcx,
    Adox,
    Aaa,
    Aas,
    Aam,
    Aad,
    Daa,
    Das,
    LAST,
}

impl Pure {
    pub fn reads_flags(self) -> bool {
        matches!(self, Pure::Adcx | Pure::Adox | Pure::Aaa | Pure::Aas | Pure::Daa | Pure::Das)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum Help {
    Div,
    /// String instruction: imm = address bits | rep << 8 | segment base register << 16, c = which.
    Str,
    Cpuid,
    Pause,
    Rdtsc,
    Rdtscp,
    Rdrand,
    Rdseed,
    Rdpid,
    Xgetbv,
    SetFx,
    GetFx,
    Popf,
    Cmpxchg2,
    /// Raises imm: 0 protection, 1 invalid, 2 overflow, 3 bound, 4 divide, 5 alignment, from
    /// 0x1_0000 on a trap number.
    Raise,
    Aligned,
    GetSeg,
    SetSeg,
    Pusha,
    Popa,
    Enter,
    Fxsave,
    Fxrstor,
    Xsave,
    Xrstor,
    Ldmxcsr,
    Stmxcsr,
    FarJump,
    Iret,
    SysTable,
    X87,
    VMem,
    Vzero,
    LAST,
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
pub struct Op {
    pub k: K,
    pub sz: u8,
    pub fl: u8,
    pub im: bool,
    pub d: u8,
    pub a: u8,
    pub b: u8,
    pub c: u8,
    pub v: u16,
    pub imm: i64,
}

pub mod fl {
    pub const C: u8 = 1;
    pub const P: u8 = 2;
    pub const A: u8 = 4;
    pub const Z: u8 = 8;
    pub const S: u8 = 16;
    pub const O: u8 = 32;
    pub const ALL: u8 = 63;

    pub const fn small(v: u64) -> u8 {
        (v & 1 | v >> 1 & 2 | v >> 2 & 4 | v >> 3 & 8 | v >> 3 & 16 | v >> 6 & 32) as u8
    }
}

impl Op {
    /// Intel leaves OF unchanged in a rotate by a constant other than 1, but not in one by CL or on
    /// memory.
    pub fn keeps_of(&self) -> bool {
        matches!(self.k, K::Rol | K::Ror)
            && self.im
            && self.c == 0
            && self.imm & if self.sz == 8 { 63 } else { 31 } != 1
    }

    pub const fn new(k: K, sz: u8, d: u8, a: u8, b: u8) -> Op {
        Op { k, sz, fl: 0, im: false, d, a, b, c: 0, v: 0, imm: 0 }
    }

    pub fn in_parts(&mut self, n: u8) {
        self.v = self.v & 1 | (n as u16) << 1
    }

    pub fn part(&self, len: u32) -> u32 {
        if self.v > 1 {
            self.v as u32 >> 1
        } else {
            len
        }
    }

    pub fn vop(&self) -> VOp {
        debug_assert!(self.k == K::V);
        unsafe { std::mem::transmute(self.v) }
    }

    pub fn pure(&self) -> Pure {
        debug_assert!(self.k == K::Pure);
        unsafe { std::mem::transmute(self.v) }
    }

    pub fn help(&self) -> Help {
        debug_assert!(self.k == K::Help);
        unsafe { std::mem::transmute(self.v) }
    }

    pub fn can_fault(&self) -> bool {
        matches!(
            self.k,
            K::Load | K::Store | K::LoadIf | K::StoreIf | K::Probe | K::Help | K::VLoad | K::VStore | K::Big
        ) || self.k == K::V && self.vop().info().fp
            || self.k == K::Fn && self.im
    }

    pub fn is_int(&self) -> bool {
        !matches!(self.k, K::Help | K::VLoad | K::VStore | K::V | K::Fn | K::Big)
    }

    pub fn args(&self) -> [u8; 4] {
        [0, 2, 4, 6].map(|s| self.fl >> s & 3)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Term {
    Jump(u64),
    Cond(u8, u64, u64),
    IfReg(u8, u64, u64),
    Reg(u8),
    Out(Out, u64),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Out {
    Syscall,
    SyscallIf(u8),
    Sysenter,
    Int(u8),
    Halt,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Flow {
    #[default]
    Jump,
    Call,
    Ret,
    On,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Mark {
    pub op: u16,
    pub len: u8,
    pub off: u16,
    pub slot: bool,
    pub mode: u16,
}

#[derive(Clone, Debug)]
pub struct Code {
    pub pc: u64,
    pub kind: u64,
    pub ops: Vec<Op>,
    pub marks: Vec<Mark>,
    pub term: Term,
    pub flow: Flow,
    pub len: u32,
    pub extra: u8,
}

impl Code {
    pub fn at(&self, i: usize) -> (u64, usize) {
        let n = self.marks.partition_point(|m| m.op as usize <= i).max(1) - 1;
        (self.pc + self.marks[n].off as u64, n)
    }
}

pub fn reg_name(r: u8) -> String {
    const N: [&str; 16] =
        ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    match r {
        0..=15 => N[r as usize].into(),
        reg::ZERO => "0".into(),
        reg::FSB => "fs_base".into(),
        reg::GSB => "gs_base".into(),
        reg::T0..=reg::TA => format!("t{}", r - 16),
        _ => format!("x{r}"),
    }
}
