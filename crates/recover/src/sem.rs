//! What an instruction does, as operations on values.

mod evex;
mod flags;
mod lanes;
mod native;
mod parts;
mod run;
mod strings;
mod system;
pub(crate) mod table;
#[cfg(test)]
mod tests;
mod vector;
mod x87;

pub use lanes::round_of;
pub use system::{is_about_flags, reads_flags, settle_flags};

use flags::{not, A, C, D, O, P, S, Z};
use iced_x86::{Code, ConditionCode, Decoder, DecoderOptions, Instruction, Mnemonic as M, OpKind, Register};
use parts::{add, bit, merge, offset, part, sub};
use pretend_ssa::{Build, Func, Mem, Native, Op, Space, Ty, Val};

/// Memory that a native instruction uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Touch {
    pub mem: Mem,
    pub at: Val,
    /// 0 if the size is not known.
    pub len: u32,
    pub write: bool,
}

/// The state of the processor and its memory while code is followed.
pub trait Place {
    fn reg(&mut self, b: &mut Build, r: u8) -> Val;
    /// The value has the width of the processor mode.
    fn set_reg(&mut self, b: &mut Build, r: u8, v: Val);
    fn vec(&mut self, b: &mut Build, r: u8) -> Val;
    /// The whole register with the type [`Place::full`].
    fn set_vec(&mut self, b: &mut Build, r: u8, v: Val);
    /// One flag by its bit in EFLAGS, as [`Ty::I1`]: 0, 2, 4, 6, 7, 11, and 10 for the direction.
    fn flag(&mut self, b: &mut Build, bit: u8) -> Val;
    fn set_flag(&mut self, b: &mut Build, bit: u8, v: Val);
    fn load(&mut self, b: &mut Build, m: Mem, ty: Ty, at: Val) -> Val;
    fn store(&mut self, b: &mut Build, m: Mem, at: Val, v: Val);

    /// Adds a native instruction and returns it. `memory` lists what it uses. If the list is empty
    /// although its effects name memory, that may be anywhere.
    fn native(&mut self, b: &mut Build, n: Native, memory: &[Touch]) -> Val {
        let _ = memory;
        b.f.natives.push(n);
        b.effect(Op::Native(b.f.natives.len() as u32 - 1))
    }

    /// Whether nothing else runs that could use the memory at this address, so that a `lock` there
    /// has no meaning.
    fn alone(&self, b: &Build, at: Val) -> bool {
        matches!(b.f.op(at), Op::Stack(_))
    }

    /// Whether the constant at this place in the code is an address that moves with the program.
    fn moves(&self, _at: u64) -> bool {
        false
    }

    /// Whether the code at this address runs in the kernel and its changes of the interrupt flag are
    /// followed. Everywhere else `popf` cannot change that flag, and `pushf` shows it as set.
    fn is_kernel(&self, _at: u64) -> bool {
        false
    }

    /// The width of a whole vector register. [`Ty::V512`] also says that there are 32 of them and that
    /// mask registers are followed.
    fn full(&self) -> Ty {
        Ty::V256
    }

    /// An instruction needs the registers of AVX-512, although [`Place::full`] is less.
    fn wider(&mut self) {}

    /// The number of the x87 register on top. Without it these instructions are kept.
    fn top(&self) -> Option<u8> {
        None
    }

    fn set_top(&mut self, _top: Option<u8>) {}

    /// An x87 register by its own number, which does not depend on the top.
    fn st(&mut self, b: &mut Build, _r: u8) -> Val {
        b.undef(Ty::F80)
    }

    fn set_st(&mut self, _b: &mut Build, _r: u8, _v: Val) {}

    /// The x87 registers that certainly hold a number, and those that certainly hold none, one bit for
    /// each by its own number.
    fn in_use(&self) -> (u8, u8) {
        (0, 0)
    }

    fn set_in_use(&mut self, _full: u8, _empty: u8) {}

    /// C0 to C3 of the x87 status word, as [`Ty::I1`].
    fn status(&mut self, b: &mut Build, _n: u8) -> Val {
        b.undef(Ty::I1)
    }

    fn set_status(&mut self, _b: &mut Build, _n: u8, _v: Val) {}

    /// The control word of x87 as [`Ty::I16`], if it is followed.
    fn control(&mut self, _b: &mut Build) -> Option<Val> {
        None
    }

    fn set_control(&mut self, _b: &mut Build, _v: Val) {}

    /// MXCSR as [`Ty::I32`], if it is followed.
    fn mxcsr(&mut self, _b: &mut Build) -> Option<Val> {
        None
    }

    fn set_mxcsr(&mut self, _b: &mut Build, _v: Val) {}

    /// A mask register as [`Ty::I64`], if they are followed.
    fn mask(&mut self, _b: &mut Build, _k: u8) -> Option<Val> {
        None
    }

    fn set_mask(&mut self, _b: &mut Build, _k: u8, _v: Val) {}

    /// Lanes of memory that the mask selects, the others from `old`.
    fn load_mask(&mut self, b: &mut Build, m: Mem, lane: Ty, at: Val, mask: Val, old: Val) -> Val {
        b.add(Op::LoadMask(m, lane), b.f.ty(old), &[at, mask, old])
    }

    fn store_mask(&mut self, b: &mut Build, m: Mem, lane: Ty, at: Val, mask: Val, v: Val) {
        b.add(Op::StoreMask(m, lane), b.f.ty(v), &[at, mask, v]);
    }
}

/// How an instruction ends.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Next {
    On,
    Jump(Val),
    /// Condition, target if it holds. Otherwise the next instruction follows.
    If(Val, u64),
    /// Target, after the return address was pushed.
    Call(Val),
    /// Target, after it was taken from the stack.
    Ret(Val),
    /// A system call, or an instruction that stops or traps, by its name.
    Trap(&'static str),
    /// Nothing says what it does.
    Unknown,
}

/// Everything about the instruction that is carried out.
struct Cx<'a, 'b, 'c> {
    b: &'a mut Build<'b>,
    p: &'a mut (dyn Place + 'c),
    i: Instruction,
    dec: &'a Decoder<'a>,
    bits: u32,
    word: Ty,
    at: u64,
    next: u64,
    /// The instruction and what follows it.
    code: &'a [u8],
    /// Flags that may be read later, 0 if this was not looked up yet.
    live: u32,
    /// Flags keep their value if this is 1.
    kept: Option<Val>,
    /// The lanes of the memory operand that a write mask leaves out.
    by: Option<Ty>,
}

#[derive(Clone, Copy)]
enum To {
    Reg(Register),
    Mem(Mem, Val),
}

/// Divisions that certainly fault, as the names of a [`Next::Trap`].
const BY_ZERO: &str = "division by zero";
const TOO_LARGE: &str = "division overflow";

fn number(r: Register) -> u8 {
    (r.full_register() as u32).wrapping_sub(Register::RAX as u32) as u8 & 15
}

fn int(bytes: usize) -> Ty {
    match bytes {
        1 => Ty::I8,
        2 => Ty::I16,
        4 => Ty::I32,
        _ => Ty::I64,
    }
}

/// Decodes the instruction at the start of `code` and carries it out. Returns its length. The
/// instructions behind it in `code` are only used to leave out flags that are never read, which are
/// undefined then.
pub fn step(b: &mut Build, p: &mut dyn Place, at: u64, code: &[u8]) -> (usize, Next) {
    let bits = b.f.bits;
    let mut dec = Decoder::with_ip(bits, code, at, DecoderOptions::NONE);
    let i = dec.decode();
    let len = i.len();
    if i.is_invalid() {
        return (len.max(1), Next::Unknown);
    }
    let next = if bits == 64 { i.next_ip() } else { i.next_ip() as u32 as u64 };
    b.from = at;
    b.f.level = b.f.level.max(vector::level_of(&i));
    let word = b.f.word();
    let mut x = Cx { b, p, i, dec: &dec, bits, word, at, next, code, live: 0, kept: None, by: None };
    let n = if x.is_followed() { x.one() } else { Next::Unknown };
    (len, n)
}

impl Cx<'_, '_, '_> {
    fn read(&mut self, r: Register) -> Val {
        let v = self.p.reg(self.b, number(r));
        let high = matches!(r, Register::AH | Register::BH | Register::CH | Register::DH);
        part(self.b, v, if high { 8 } else { 0 }, int(r.size()))
    }

    fn write(&mut self, r: Register, v: Val) {
        let n = number(r);
        let v = if r.size() >= 4 {
            self.b.zext(v, self.word)
        } else {
            let old = self.p.reg(self.b, n);
            let high = matches!(r, Register::AH | Register::BH | Register::CH | Register::DH);
            merge(self.b, old, v, if high { 8 } else { 0 })
        };
        self.p.set_reg(self.b, n, v)
    }

    /// The name of a register by number and width.
    fn named(n: u8, ty: Ty) -> Register {
        let first = match ty {
            Ty::I8 => return [Register::AL, Register::CL, Register::DL, Register::BL][n as usize & 3],
            Ty::I16 => Register::AX,
            Ty::I32 => Register::EAX,
            _ => Register::RAX,
        };
        first + n as u32
    }

    fn size(&self, n: u32) -> Ty {
        int(match self.i.op_kind(n) {
            OpKind::Register => self.i.op_register(n).size(),
            _ => self.i.memory_size().size(),
        })
    }

    /// A constant of the instruction. In 32-bit code it may be an address of the program.
    fn field(&mut self, v: u64, ty: Ty, immediate: bool) -> Val {
        if ty == self.word && v >= 0x1_0000 {
            let o = self.dec.get_constant_offsets(&self.i);
            let (n, at) = if immediate {
                (o.immediate_size(), o.immediate_offset())
            } else {
                (o.displacement_size(), o.displacement_offset())
            };
            if n >= 4 && self.p.moves(self.at + at as u64) {
                return self.b.image(v & ty.mask());
            }
        }
        self.b.con(ty, v)
    }

    fn get(&mut self, n: u32, ty: Ty) -> Val {
        match self.i.op_kind(n) {
            OpKind::Register => self.read(self.i.op_register(n)),
            OpKind::Memory => {
                let (m, at) = self.ea();
                self.p.load(self.b, m, ty, at)
            }
            _ => self.field(self.i.immediate(n) & ty.mask(), ty, true),
        }
    }

    fn space(&self) -> Mem {
        self.space_of(self.i.memory_segment())
    }

    fn space_of(&self, r: Register) -> Mem {
        let space = match r {
            Register::FS => Space::Fs,
            Register::GS => Space::Gs,
            _ => Space::Flat,
        };
        Mem { space, hard: false }
    }

    /// Where the memory operand is.
    fn ea(&mut self) -> (Mem, Val) {
        (self.space(), self.address(None))
    }

    /// The address of the memory operand without the segment, and with something added. A vector of
    /// distances is not a part of it.
    fn address(&mut self, more: Option<Val>) -> Val {
        let i = self.i;
        let v = if i.is_ip_rel_memory_operand() {
            self.b.image(i.ip_rel_memory_address())
        } else {
            let base = i.memory_base();
            let index = if i.is_vsib() { Register::None } else { i.memory_index() };
            let ty = match base.size().max(index.size()) {
                0 if self.bits == 64 && i.memory_displ_size() == 4 => Ty::I32,
                0 => self.word,
                n => int(n),
            };
            let disp = self.field(i.memory_displacement64() & ty.mask(), ty, false);
            let mut v = disp;
            if index != Register::None {
                let x = self.read(index);
                let x = self.b.with(Op::Shl, x, i.memory_index_scale().trailing_zeros() as u64);
                if base == Register::None {
                    v = add(self.b, x, v)
                } else {
                    let y = self.read(base);
                    let fixed = matches!(self.b.f.op(y), Op::Con(_) | Op::Stack(_) | Op::Image(_));
                    v = if fixed || self.b.f.con(x).is_some() {
                        let y = add(self.b, y, v);
                        add(self.b, y, x)
                    } else {
                        let y = add(self.b, y, x);
                        add(self.b, y, v)
                    }
                }
            } else if base != Register::None {
                let y = self.read(base);
                v = add(self.b, y, v)
            }
            v
        };
        let v = match more {
            Some(m) => {
                let m = part(self.b, m, 0, self.b.f.ty(v));
                add(self.b, v, m)
            }
            None => v,
        };
        self.b.zext(v, self.word)
    }

    /// The first operand and where its new value goes.
    fn dest(&mut self, ty: Ty) -> (To, Val) {
        if self.i.op0_kind() == OpKind::Memory {
            let (m, at) = self.ea();
            (To::Mem(m, at), self.p.load(self.b, m, ty, at))
        } else {
            let r = self.i.op0_register();
            (To::Reg(r), self.read(r))
        }
    }

    fn put(&mut self, to: To, v: Val) {
        match to {
            To::Reg(r) => self.write(r, v),
            To::Mem(m, at) => self.p.store(self.b, m, at, v),
        }
    }

    /// Writes the first operand.
    fn set(&mut self, v: Val) {
        let to = if self.i.op0_kind() == OpKind::Memory {
            let (m, at) = self.ea();
            To::Mem(m, at)
        } else {
            To::Reg(self.i.op0_register())
        };
        self.put(to, v)
    }

    fn sp(&mut self) -> Val {
        self.p.reg(self.b, 4)
    }

    fn move_sp(&mut self, n: i64) {
        let sp = self.sp();
        let sp = offset(self.b, sp, n as u64);
        self.p.set_reg(self.b, 4, sp)
    }

    fn push(&mut self, v: Val) {
        self.move_sp(-(self.b.f.ty(v).bytes() as i64));
        let sp = self.sp();
        self.p.store(self.b, Mem::FLAT, sp, v)
    }

    fn pop(&mut self, ty: Ty) -> Val {
        let sp = self.sp();
        let v = self.p.load(self.b, Mem::FLAT, ty, sp);
        self.move_sp(ty.bytes() as i64);
        v
    }

    /// Whether the instruction has to stay a single access for the sake of others.
    fn locked(&mut self) -> bool {
        let i = &self.i;
        if i.op0_kind() != OpKind::Memory || !(i.has_lock_prefix() || i.mnemonic() == M::Xchg) {
            return false;
        }
        let (m, at) = self.ea();
        m.space != Space::Flat || !self.p.alone(self.b, at)
    }

    fn one(&mut self) -> Next {
        let i = self.i;
        let m = i.mnemonic();
        match m {
            M::Mov => return self.mov(),
            M::Movzx | M::Movsx | M::Movsxd => {
                let from = self.size(1);
                let v = self.get(1, from);
                let ty = self.size(0);
                let v = if m == M::Movzx { self.b.zext(v, ty) } else { self.b.sext(v, ty) };
                self.write(i.op0_register(), v)
            }
            M::Lea => {
                let v = self.address(None);
                let v = part(self.b, v, 0, self.size(0));
                self.write(i.op0_register(), v)
            }
            M::Add | M::Sub | M::And | M::Or | M::Xor | M::Adc | M::Sbb | M::Cmp | M::Test => return self.alu(m),
            M::Inc | M::Dec | M::Neg | M::Not => return self.unary(m),
            M::Shl | M::Sal | M::Shr | M::Sar => self.shift(m),
            M::Rol | M::Ror => self.rotate(m == M::Rol),
            M::Rcl | M::Rcr => self.rotate_carry(m == M::Rcl),
            M::Shld | M::Shrd => return self.double_shift(m == M::Shld),
            M::Push => {
                let ty = int(-i.stack_pointer_increment() as usize);
                let seg = i.op0_kind() == OpKind::Register && i.op0_register().is_segment_register();
                if seg && ty == Ty::I32 {
                    // only the selector is written
                    let v = self.segment(i.op0_register());
                    let v = part(self.b, v, 0, Ty::I16);
                    self.move_sp(-4);
                    let sp = self.sp();
                    self.p.store(self.b, Mem::FLAT, sp, v);
                    return Next::On;
                }
                let v = if seg {
                    let v = self.segment(i.op0_register());
                    self.b.fit(v, ty)
                } else {
                    self.get(0, ty)
                };
                self.push(v)
            }
            M::Pop => {
                let v = self.pop(int(i.stack_pointer_increment() as usize));
                if i.op0_kind() == OpKind::Register && i.op0_register().is_segment_register() {
                    return self.set_segment(i.op0_register(), v);
                }
                self.set(v)
            }
            // cut the address to 16 bits, where no program lies
            M::Call | M::Jmp | M::Ret
                if matches!(
                    i.code(),
                    Code::Call_rel16 | Code::Call_rm16 | Code::Jmp_rm16 | Code::Retnw | Code::Retnw_imm16
                ) =>
            {
                return Next::Unknown
            }
            M::Call | M::Jmp => return self.go(m == M::Call),
            M::Ret => {
                let to = self.pop(self.word);
                if i.op_count() == 1 {
                    self.move_sp(i.immediate16() as i64)
                }
                return Next::Ret(to);
            }
            M::Imul | M::Mul => self.mul(m == M::Imul),
            M::Div | M::Idiv => return self.div(m == M::Idiv),
            M::Aam if i.immediate8() == 0 => return Next::Trap(BY_ZERO),
            M::Xchg => {
                if self.locked() {
                    return self.native();
                }
                let ty = self.size(0);
                let (to, x) = self.dest(ty);
                let y = self.get(1, ty);
                self.put(to, y);
                self.write(i.op1_register(), x)
            }
            M::Xadd => {
                if self.locked() {
                    return self.native();
                }
                let ty = self.size(0);
                let (to, x) = self.dest(ty);
                let y = self.get(1, ty);
                let r = add(self.b, x, y);
                self.by_add(x, y, r);
                self.write(i.op1_register(), x);
                self.put(to, r)
            }
            M::Cmpxchg => return self.compare_exchange(),
            M::Bswap => {
                let v = self.get(0, self.size(0));
                // undefined for 16 bits, processors write 0
                let v = if i.op0_register().size() == 2 { self.b.con(Ty::I16, 0) } else { self.b.un(Op::Bswap, v) };
                self.write(i.op0_register(), v)
            }
            M::Movbe => {
                let v = self.get(1, self.size(0));
                let v = self.b.un(Op::Bswap, v);
                self.set(v)
            }
            M::Movnti | M::Movdiri => {
                let v = self.get(1, self.size(0));
                self.set(v)
            }
            M::Cbw | M::Cwde | M::Cdqe => {
                let (from, to) = match m {
                    M::Cbw => (Register::AL, Register::AX),
                    M::Cwde => (Register::AX, Register::EAX),
                    _ => (Register::EAX, Register::RAX),
                };
                let v = self.read(from);
                let v = self.b.sext(v, int(to.size()));
                self.write(to, v)
            }
            M::Cwd | M::Cdq | M::Cqo => {
                let (from, to) = match m {
                    M::Cwd => (Register::AX, Register::DX),
                    M::Cdq => (Register::EAX, Register::EDX),
                    _ => (Register::RAX, Register::RDX),
                };
                let v = self.read(from);
                let v = self.b.with(Op::Sar, v, from.size() as u64 * 8 - 1);
                self.write(to, v)
            }
            M::Bt | M::Bts | M::Btr | M::Btc => return self.bits(m),
            M::Bsf | M::Bsr | M::Tzcnt | M::Lzcnt | M::Popcnt => self.count(m),
            M::Andn | M::Blsi | M::Blsmsk | M::Blsr | M::Bextr | M::Bzhi => self.bmi(m),
            M::Rorx | M::Sarx | M::Shlx | M::Shrx => {
                let ty = self.size(0);
                let v = self.get(1, ty);
                let n = self.get(2, ty);
                let v = if m == M::Rorx {
                    self.b.bin(Op::Ror, v, n)
                } else {
                    let n = self.b.with(Op::And, n, ty.bits() as u64 - 1);
                    self.b.bin(
                        if m == M::Sarx {
                            Op::Sar
                        } else if m == M::Shlx {
                            Op::Shl
                        } else {
                            Op::Shr
                        },
                        v,
                        n,
                    )
                };
                self.write(i.op0_register(), v)
            }
            M::Mulx => {
                let ty = self.size(0);
                let x = self.get(2, ty);
                let y = self.read(Self::named(2, ty));
                let (low, high) = (self.b.bin(Op::Mul, x, y), self.b.bin(Op::HighU, x, y));
                self.write(i.op1_register(), low);
                self.write(i.op0_register(), high)
            }
            M::Adcx | M::Adox => {
                let ty = self.size(0);
                let f = if m == M::Adcx { C } else { O };
                let (x, y) = (self.get(0, ty), self.get(1, ty));
                let c = self.p.flag(self.b, f);
                let r = self.sum(x, y, c);
                self.flag(f, |s| s.carry(x, c, r));
                self.write(i.op0_register(), r)
            }
            M::Pushfq | M::Pushfd | M::Pushf => self.push_flags(),
            M::Popfq | M::Popfd | M::Popf => return self.pop_flags(),
            M::Lahf => {
                let v = self.pack(Ty::I8, &[C, P, A, Z, S], 2);
                self.write(Register::AH, v)
            }
            M::Sahf => {
                let v = self.read(Register::AH);
                self.unpack(v, &[C, P, A, Z, S])
            }
            M::Clc | M::Stc => self.flag_is(C, m == M::Stc),
            M::Cld | M::Std => self.flag_is(D, m == M::Std),
            M::Cmc => {
                let c = self.p.flag(self.b, C);
                let c = not(self.b, c);
                self.flag(C, |_| c)
            }
            M::Salc => {
                let c = self.p.flag(self.b, C);
                let v = self.b.sext(c, Ty::I8);
                self.write(Register::AL, v)
            }
            M::Pusha | M::Pushad => {
                let ty = if m == M::Pusha { Ty::I16 } else { Ty::I32 };
                let all: [Val; 8] = std::array::from_fn(|n| self.read(Self::named(n as u8, ty)));
                all.into_iter().for_each(|v| self.push(v))
            }
            M::Popa | M::Popad => {
                let ty = if m == M::Popa { Ty::I16 } else { Ty::I32 };
                let all: [Option<Val>; 8] = std::array::from_fn(|n| {
                    if n == 3 {
                        self.move_sp(ty.bytes() as i64);
                        return None;
                    }
                    Some(self.pop(ty))
                });
                for (n, v) in all.into_iter().enumerate() {
                    if let Some(v) = v {
                        self.write(Self::named(7 - n as u8, ty), v)
                    }
                }
            }
            M::Enter => self.enter(),
            M::Leave => {
                let ty = if i.code() == Code::Leavew { Ty::I16 } else { self.word };
                let bp = self.p.reg(self.b, 5);
                self.p.set_reg(self.b, 4, bp);
                let v = self.pop(ty);
                self.write(Self::named(5, ty), v)
            }
            M::Jcxz | M::Jecxz | M::Jrcxz => {
                let v = self.read(match m {
                    M::Jcxz => Register::CX,
                    M::Jecxz => Register::ECX,
                    _ => Register::RCX,
                });
                return Next::If(self.is_zero(v), i.near_branch_target());
            }
            M::Loop | M::Loope | M::Loopne => {
                // the counter has the width of an address
                let own = self.raw().iter().take_while(|b| !matches!(b, 0xe0..=0xe2)).any(|b| *b == 0x67);
                let r = match (self.bits, own) {
                    (64, false) => Register::RCX,
                    (64, true) | (_, false) => Register::ECX,
                    _ => Register::CX,
                };
                let v = self.read(r);
                let v = offset(self.b, v, u64::MAX);
                let mut go = self.is_zero(v);
                go = not(self.b, go);
                if m != M::Loop {
                    let z = self.cond(if m == M::Loope { 4 } else { 5 });
                    go = self.b.bin(Op::And, go, z)
                }
                self.write(r, v);
                return Next::If(go, i.near_branch_target());
            }
            M::Xlatb => {
                let ty = int(i.memory_base().size());
                let (x, y) = (self.read(Self::named(3, ty)), self.read(Register::AL));
                let y = self.b.zext(y, ty);
                let at = add(self.b, x, y);
                let at = self.b.zext(at, self.word);
                let v = self.p.load(self.b, self.space(), Ty::I8, at);
                self.write(Register::AL, v)
            }
            M::Nop
            | M::Endbr64
            | M::Endbr32
            | M::Rdsspd
            | M::Rdsspq
            | M::Prefetchnta
            | M::Prefetcht0
            | M::Prefetcht1
            | M::Prefetcht2
            | M::Prefetchw
            | M::Prefetchwt1
            | M::Prefetch
            | M::Prefetchit0
            | M::Prefetchit1
            | M::Cldemote
            | M::Reservednop => {}
            M::Lds | M::Les | M::Lss | M::Lfs | M::Lgs => {
                let r = i.op0_register();
                let (space, at) = self.ea();
                let v = self.p.load(self.b, space, int(r.size()), at);
                let at = offset(self.b, at, r.size() as u64);
                let s = self.p.load(self.b, space, Ty::I16, at);
                let to = match m {
                    M::Les => Register::ES,
                    M::Lss => Register::SS,
                    M::Lds => Register::DS,
                    M::Lfs => Register::FS,
                    _ => Register::GS,
                };
                self.write(r, v);
                return self.set_segment(to, s);
            }
            M::Ldmxcsr | M::Vldmxcsr => {
                if self.p.mxcsr(self.b).is_none() {
                    return self.native();
                }
                let v = self.low(0, Ty::I32);
                self.set_mode(v)
            }
            M::Stmxcsr | M::Vstmxcsr => {
                let Some(v) = self.p.mxcsr(self.b) else { return self.native() };
                self.unseen();
                self.set(v)
            }
            M::Syscall => return Next::Trap("syscall"),
            M::Sysenter => return Next::Trap("sysenter"),
            M::Int3 => return Next::Trap("int3"),
            M::Int1 => return Next::Trap("int1"),
            M::Int => {
                return Next::Trap(match i.immediate8() {
                    3 => "int 3",
                    0x29 => "int 0x29",
                    0x2c => "int 0x2c",
                    0x2d => "int 0x2d",
                    0x2e => "int 0x2e",
                    0x80 => "int 0x80",
                    _ => "int",
                })
            }
            M::Hlt => return Next::Trap("hlt"),
            M::Ud0 | M::Ud1 | M::Ud2 => return Next::Trap("ud"),
            M::Retf => return Next::Trap("retf"),
            M::Iret | M::Iretd | M::Iretq => return Next::Trap("iret"),
            M::Sysret | M::Sysretq | M::Sysexit | M::Sysexitq => return Next::Trap("sysret"),
            _ if i.is_jcc_short_or_near() => {
                let c = self.cond(number_of(i.condition_code()));
                return Next::If(c, i.near_branch_target());
            }
            _ if i.condition_code() != ConditionCode::None && i.op_count() == 1 => {
                let c = self.cond(number_of(i.condition_code()));
                let v = self.b.zext(c, Ty::I8);
                self.set(v)
            }
            _ if i.condition_code() != ConditionCode::None && i.op_count() == 2 && i.op0_register().is_gpr() => {
                let ty = self.size(0);
                let (x, y) = (self.get(1, ty), self.get(0, ty));
                let c = self.cond(number_of(i.condition_code()));
                let v = self.b.select(c, x, y);
                self.write(i.op0_register(), v)
            }
            _ if i.is_string_instruction() => return self.string(m),
            _ => return self.masks(m).or_else(|| self.x87(m)).unwrap_or_else(|| self.vector(m)),
        }
        Next::On
    }

    fn set_mode(&mut self, v: Val) {
        if self.p.mxcsr(self.b) != Some(v) {
            // equal operations before and after this one are not the same
            self.b.f.modes = true;
            self.p.set_mxcsr(self.b, v)
        }
    }

    /// The same for the control word of x87.
    fn set_word(&mut self, v: Val) {
        if self.p.control(self.b) != Some(v) {
            self.b.f.modes = true;
            self.p.set_control(self.b, v)
        }
    }

    /// Something reads exception flags, which no operation sets.
    fn unseen(&mut self) {
        let note = format!("the floating-point exception flags read at {:#x} are not followed", self.at);
        if !self.b.f.notes.contains(&note) {
            self.b.f.notes.push(note)
        }
    }

    fn raw(&self) -> &[u8] {
        &self.code[..self.i.len()]
    }

    fn mov(&mut self) -> Next {
        let i = self.i;
        let special = |n: u32| i.op_kind(n) == OpKind::Register && !i.op_register(n).is_gpr();
        if special(0) {
            let r = i.op0_register();
            if r.is_segment_register() {
                let v = self.get(1, Ty::I16);
                return self.set_segment(r, v);
            }
            return self.native();
        }
        if special(1) {
            let r = i.op1_register();
            if !r.is_segment_register() {
                return self.native();
            }
            let v = self.segment(r);
            let v = self.b.fit(v, self.size(0));
            self.set(v);
            return Next::On;
        }
        let v = self.get(1, self.size(0));
        self.set(v);
        Next::On
    }

    fn sum(&mut self, x: Val, y: Val, c: Val) -> Val {
        let r = add(self.b, x, y);
        let c = self.b.zext(c, self.b.f.ty(x));
        add(self.b, r, c)
    }

    fn carry(&mut self, x: Val, c: Val, r: Val) -> Val {
        let (less, same) = (self.b.bin(Op::Ult, r, x), self.b.bin(Op::Eq, r, x));
        let same = self.b.bin(Op::And, same, c);
        self.b.bin(Op::Or, less, same)
    }

    fn alu(&mut self, m: M) -> Next {
        let i = self.i;
        let ty = self.size(0);
        if self.locked() {
            return self.native();
        }
        let same = i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && i.op0_register() == i.op1_register();
        if same && matches!(m, M::Xor | M::Sub) {
            // does not depend on the register
            let zero = self.b.con(ty, 0);
            self.by_logic(zero);
            self.write(i.op0_register(), zero);
            return Next::On;
        }
        let y = self.get(1, ty);
        let (to, x) = self.dest(ty);
        let r = match m {
            M::Add => {
                let r = add(self.b, x, y);
                self.by_add(x, y, r);
                r
            }
            M::Sub | M::Cmp => {
                let r = sub(self.b, x, y);
                self.by_sub(x, y, r);
                r
            }
            M::Adc => {
                let c = self.p.flag(self.b, C);
                let r = self.sum(x, y, c);
                self.by_adc(x, y, c, r);
                r
            }
            M::Sbb => {
                let c = self.p.flag(self.b, C);
                let r = sub(self.b, x, y);
                let more = self.b.zext(c, ty);
                let r = sub(self.b, r, more);
                self.by_sbb(x, y, c, r);
                r
            }
            _ => {
                let op = match m {
                    M::Or => Op::Or,
                    M::Xor => Op::Xor,
                    _ => Op::And,
                };
                let r = self.b.bin(op, x, y);
                self.by_logic(r);
                r
            }
        };
        if !matches!(m, M::Cmp | M::Test) {
            self.put(to, r)
        }
        Next::On
    }

    fn unary(&mut self, m: M) -> Next {
        if self.locked() {
            return self.native();
        }
        let ty = self.size(0);
        let (to, x) = self.dest(ty);
        let r = match m {
            M::Not => self.b.un(Op::Not, x),
            M::Neg => {
                let zero = self.b.con(ty, 0);
                let r = self.b.un(Op::Neg, x);
                self.by_sub(zero, x, r);
                r
            }
            _ => {
                let r = offset(self.b, x, if m == M::Inc { 1 } else { u64::MAX });
                self.by_step(r, m == M::Dec);
                r
            }
        };
        self.put(to, r);
        Next::On
    }

    /// The number of bits to shift by, and whether it can be 0.
    fn count_of(&mut self, n: u32, ty: Ty) -> (Val, bool) {
        let v = self.get(n, Ty::I8);
        let v = self.b.with(Op::And, v, if ty == Ty::I64 { 63 } else { 31 });
        let v = self.b.fit(v, ty);
        let can = match self.b.f.con(v) {
            Some(k) => k == 0,
            None => pretend_ssa::fold::bits(self.b.f, v).one == 0,
        };
        (v, can)
    }

    /// Flags stay as they are if the count is 0. Returns false if it always is.
    fn unless_zero(&mut self, n: Val, can: bool) -> bool {
        if can {
            let z = self.is_zero(n);
            if self.b.f.con(z) == Some(1) {
                return false;
            }
            self.kept = Some(z)
        }
        true
    }

    fn shift(&mut self, m: M) {
        let ty = self.size(0);
        let bits = ty.bits() as u64;
        let (to, x) = self.dest(ty);
        let (n, can) = self.count_of(1, ty);
        let op = match m {
            M::Shr => Op::Shr,
            M::Sar => Op::Sar,
            _ => Op::Shl,
        };
        let r = self.b.bin(op, x, n);
        if self.unless_zero(n, can) {
            self.flag(C, |s| {
                let (op, by) = match op {
                    Op::Shl => {
                        let w = s.b.con(ty, bits);
                        (Op::Shr, sub(s.b, w, n))
                    }
                    _ => (op, offset(s.b, n, u64::MAX)),
                };
                s.shifted_bit(op, x, by)
            });
            self.by_result(r);
            self.flag(O, |s| match op {
                Op::Shl => s.top_two(x),
                Op::Shr => s.negative(x),
                _ => s.b.con(Ty::I1, 0),
            });
            self.flag_is(A, false)
        }
        self.put(to, r)
    }

    /// The lowest bit after a shift to the right.
    fn shifted_bit(&mut self, op: Op, x: Val, by: Val) -> Val {
        if let (Some(k), Op::Shr) = (self.b.f.con(by), op) {
            return part(self.b, x, k.min(64) as u32, Ty::I1);
        }
        let v = self.b.bin(op, x, by);
        self.b.trunc(v, Ty::I1)
    }

    /// Whether the two highest bits differ.
    fn top_two(&mut self, x: Val) -> Val {
        let n = self.b.f.ty(x).bits();
        let (p, q) = (bit(self.b, x, n - 1), bit(self.b, x, n - 2));
        self.b.bin(Op::Xor, p, q)
    }

    fn rotate(&mut self, left: bool) {
        let ty = self.size(0);
        let (to, x) = self.dest(ty);
        let (n, can) = self.count_of(1, ty);
        let by = match self.b.f.con(n) {
            Some(_) => n,
            // a rotation does not need the mask, because every width divides it
            None => {
                let v = self.get(1, Ty::I8);
                self.b.fit(v, ty)
            }
        };
        let r = self.b.bin(if left { Op::Rol } else { Op::Ror }, x, by);
        if self.unless_zero(n, can) {
            let top = ty.bits() - 1;
            self.flag(C, |s| bit(s.b, r, if left { 0 } else { top }));
            // a register that is rotated by a constant other than 1 leaves the overflow alone
            let same = matches!(to, To::Reg(_)) && self.i.op1_kind() != OpKind::Register;
            if !same || self.b.f.con(n) == Some(1) {
                self.flag(O, |s| {
                    if left {
                        return s.top_two(x);
                    }
                    let (p, q) = (bit(s.b, x, top), bit(s.b, x, 0));
                    s.b.bin(Op::Xor, p, q)
                })
            }
        }
        self.put(to, r)
    }

    fn rotate_carry(&mut self, left: bool) {
        let ty = self.size(0);
        let bits = ty.bits() as u64;
        let (to, x) = self.dest(ty);
        let (mut n, mut can) = self.count_of(1, ty);
        if bits < 32 {
            let k = self.b.con(ty, bits + 1);
            n = self.b.bin(Op::RemU, n, k);
            can = self.b.f.con(n).is_none_or(|n| n == 0)
        }
        let c = self.p.flag(self.b, C);
        let carry = self.b.zext(c, ty);
        let mut less = |from: u64| {
            let k = self.b.con(ty, from);
            sub(self.b, k, n)
        };
        let (other, last) = (less(bits + 1), less(bits));
        let before = offset(self.b, n, u64::MAX);
        let (one, two, by, out) =
            if left { (Op::Shl, Op::Shr, before, last) } else { (Op::Shr, Op::Shl, last, before) };
        let r = self.b.bin(one, x, n);
        let more = self.b.bin(two, x, other);
        let r = self.b.bin(Op::Or, r, more);
        let carry = self.b.bin(Op::Shl, carry, by);
        let r = self.b.bin(Op::Or, r, carry);
        if self.unless_zero(n, can) {
            self.flag(O, |s| {
                if left {
                    return s.top_two(x);
                }
                let top = s.negative(x);
                s.b.bin(Op::Xor, top, c)
            });
            self.flag(C, |s| s.shifted_bit(Op::Shr, x, out))
        }
        self.put(to, r)
    }

    fn double_shift(&mut self, left: bool) -> Next {
        let ty = self.size(0);
        let bits = ty.bits() as u64;
        let (n, can) = self.count_of(2, ty);
        let fixed = self.b.f.con(n);
        if ty == Ty::I16 && fixed.is_none_or(|n| n > 16) {
            return self.native();
        }
        let (to, x) = self.dest(ty);
        let y = self.get(1, ty);
        let w = self.b.con(ty, bits);
        let rest = sub(self.b, w, n);
        let (one, two) = if left { (Op::Shl, Op::Shr) } else { (Op::Shr, Op::Shl) };
        let v = self.b.bin(one, x, n);
        let more = self.b.bin(two, y, rest);
        let mut r = self.b.bin(Op::Or, v, more);
        if fixed.is_none() && can {
            // the other half would not be shifted out by the width
            let z = self.is_zero(n);
            r = self.b.select(z, x, r)
        } else if fixed == Some(0) {
            r = x
        }
        if self.unless_zero(n, can) {
            let by = if left { rest } else { offset(self.b, n, u64::MAX) };
            self.flag(C, |s| s.shifted_bit(Op::Shr, x, by));
            self.by_result(r);
            self.flag(O, |s| {
                if left {
                    return s.top_two(x);
                }
                let (p, q) = (s.negative(x), bit(s.b, y, 0));
                s.b.bin(Op::Xor, p, q)
            });
            self.flag_is(A, false)
        }
        self.put(to, r);
        Next::On
    }

    fn mul(&mut self, signed: bool) {
        let i = self.i;
        let ty = self.size(0);
        let high = if signed { Op::HighS } else { Op::HighU };
        let (x, y) = match i.op_count() {
            1 => {
                let y = self.get(0, ty);
                (self.read(Self::named(0, ty)), y)
            }
            n => (self.get(n - 2, ty), self.get(n - 1, ty)),
        };
        let r = self.b.bin(Op::Mul, x, y);
        let over = |s: &mut Self| {
            let h = s.b.bin(high, x, y);
            if signed {
                let sign = s.b.with(Op::Sar, r, ty.bits() as u64 - 1);
                s.b.bin(Op::Ne, h, sign)
            } else {
                s.b.with(Op::Ne, h, 0)
            }
        };
        self.by_sign(r);
        self.flag(C, over);
        self.flag(O, over);
        self.flag_is(Z, false);
        self.flag_is(A, false);
        if i.op_count() > 1 {
            return self.write(i.op0_register(), r);
        }
        if ty == Ty::I8 {
            let wide = |s: &mut Self, v| if signed { s.b.sext(v, Ty::I16) } else { s.b.zext(v, Ty::I16) };
            let (x, y) = (wide(self, x), wide(self, y));
            let r = self.b.bin(Op::Mul, x, y);
            return self.write(Register::AX, r);
        }
        let h = self.b.bin(high, x, y);
        self.write(Self::named(0, ty), r);
        self.write(Self::named(2, ty), h)
    }

    /// Whether both are calculated the same way.
    fn alike(&self, x: Val, y: Val, deep: u32) -> bool {
        let (p, q) = (self.b.f.inst(x), self.b.f.inst(y));
        x == y
            || deep > 0
                && p.op == q.op
                && p.ty == q.ty
                && p.op.is_pure()
                && (0..p.op.count()).all(|n| self.alike(p.a[n], q.a[n], deep - 1))
    }

    fn extends(&self, high: Val, low: Val, signed: bool) -> bool {
        extends(self.b.f, high, low, signed, &|a, b| self.alike(a, b, 4))
    }

    fn div(&mut self, signed: bool) -> Next {
        let ty = self.size(0);
        let y = self.get(0, ty);
        if self.b.f.con(y) == Some(0) {
            return Next::Trap(BY_ZERO);
        }
        let (low, high, fits) = if ty == Ty::I8 {
            let all = self.read(Register::AX);
            let low = part(self.b, all, 0, Ty::I8);
            let again = if signed { self.b.sext(low, Ty::I16) } else { self.b.zext(low, Ty::I16) };
            let high = pretend_ssa::fold::bits(self.b.f, all).zero >> 8 & 0xff == 0xff;
            (low, self.b.f.con(all).map(|v| v >> 8), !signed && high || self.alike(all, again, 4))
        } else {
            let low = self.read(Self::named(0, ty));
            let high = self.read(Self::named(2, ty));
            (low, self.b.f.con(high), self.extends(high, low, signed))
        };
        if !fits {
            let large = high.zip(self.b.f.con(y)).is_some_and(|(high, y)| !signed && high >= y);
            return if large { Next::Trap(TOO_LARGE) } else { self.native() };
        }
        let (d, r) = if signed { (Op::DivS, Op::RemS) } else { (Op::DivU, Op::RemU) };
        if let (Some(low), Some(y)) = (self.b.f.con(low), self.b.f.con(y)) {
            if pretend_ssa::fold::number(d, ty, ty, low, y, 0).is_none() {
                return Next::Trap(TOO_LARGE);
            }
        }
        let (d, r) = (self.b.bin(d, low, y), self.b.bin(r, low, y));
        self.write(Self::named(0, ty), d);
        self.write(if ty == Ty::I8 { Register::AH } else { Self::named(2, ty) }, r);
        Next::On
    }

    fn compare_exchange(&mut self) -> Next {
        if self.locked() {
            return self.native();
        }
        let ty = self.size(0);
        let (to, x) = self.dest(ty);
        let new = self.get(1, ty);
        let acc = Self::named(0, ty);
        let old = self.read(acc);
        let r = sub(self.b, old, x);
        self.by_sub(old, x, r);
        let same = self.b.bin(Op::Eq, old, x);
        // a 32-bit register that is not written keeps its upper half
        let choose = |s: &mut Self, r: Register, v: Val, yes: bool| {
            let before = s.p.reg(s.b, number(r));
            s.write(r, v);
            let after = s.p.reg(s.b, number(r));
            let v = if yes { s.b.select(same, after, before) } else { s.b.select(same, before, after) };
            s.p.set_reg(s.b, number(r), v)
        };
        choose(self, acc, x, false);
        match to {
            To::Reg(r) => choose(self, r, new, true),
            To::Mem(m, at) => {
                let v = self.b.select(same, new, x);
                self.p.store(self.b, m, at, v)
            }
        }
        Next::On
    }

    fn bits(&mut self, m: M) -> Next {
        let i = self.i;
        if m != M::Bt && self.locked() {
            return self.native();
        }
        let ty = self.size(0);
        let bits = ty.bits() as u64;
        let index = self.get(1, ty);
        let n = self.b.with(Op::And, index, bits - 1);
        let (to, x) = if i.op0_kind() == OpKind::Memory {
            let more = (i.op1_kind() == OpKind::Register).then(|| {
                let v = self.b.sext(index, self.word);
                let v = self.b.with(Op::Sar, v, bits.trailing_zeros() as u64);
                self.b.with(Op::Shl, v, (bits / 8).trailing_zeros() as u64)
            });
            let (space, at) = (self.space(), self.address(more));
            (To::Mem(space, at), self.p.load(self.b, space, ty, at))
        } else {
            (To::Reg(i.op0_register()), self.read(i.op0_register()))
        };
        self.flag(C, |s| s.shifted_bit(Op::Shr, x, n));
        if m == M::Bt {
            return Next::On;
        }
        let one = self.b.con(ty, 1);
        let mask = self.b.bin(Op::Shl, one, n);
        let r = match m {
            M::Bts => self.b.bin(Op::Or, x, mask),
            M::Btc => self.b.bin(Op::Xor, x, mask),
            _ => {
                let mask = self.b.un(Op::Not, mask);
                self.b.bin(Op::And, x, mask)
            }
        };
        self.put(to, r);
        Next::On
    }

    fn count(&mut self, m: M) {
        let r = self.i.op0_register();
        let ty = self.size(0);
        let x = self.get(1, ty);
        let none = self.is_zero(x);
        if matches!(m, M::Bsf | M::Bsr) {
            let v = if m == M::Bsf {
                self.b.un(Op::Ctz, x)
            } else {
                let v = self.b.un(Op::Clz, x);
                let k = self.b.con(ty, ty.bits() as u64 - 1);
                sub(self.b, k, v)
            };
            let zero = self.b.con(ty, 0);
            let shown = self.b.select(none, zero, v);
            self.flag(P, |s| s.parity(shown));
            self.flag(Z, |_| none);
            [C, A, S, O].into_iter().for_each(|f| self.flag_is(f, false));
            if self.b.f.con(none) == Some(0) {
                return self.write(r, v);
            }
            let before = self.p.reg(self.b, number(r));
            self.write(r, v);
            let after = self.p.reg(self.b, number(r));
            let v = self.b.select(none, before, after);
            return self.p.set_reg(self.b, number(r), v);
        }
        let v = self.b.un(
            match m {
                M::Tzcnt => Op::Ctz,
                M::Lzcnt => Op::Clz,
                _ => Op::Popcnt,
            },
            x,
        );
        self.flag(C, |s| if m == M::Popcnt { s.b.con(Ty::I1, 0) } else { none });
        self.flag(Z, |s| if m == M::Popcnt { none } else { s.is_zero(v) });
        [P, A, S, O].into_iter().for_each(|f| self.flag_is(f, false));
        self.write(r, v)
    }

    fn bmi(&mut self, m: M) {
        let ty = self.size(0);
        let x = self.get(1, ty);
        let mut carry = self.b.con(Ty::I1, 0);
        // the lowest bits of a number, all if there are not that many
        let low = |s: &mut Self, n: Val| {
            let one = s.b.con(ty, 1);
            let v = s.b.bin(Op::Shl, one, n);
            offset(s.b, v, u64::MAX)
        };
        let r = match m {
            M::Andn => {
                let y = self.get(2, ty);
                let x = self.b.un(Op::Not, x);
                self.b.bin(Op::And, x, y)
            }
            M::Bextr => {
                let y = self.get(2, ty);
                let from = self.b.with(Op::And, y, 0xff);
                let len = self.b.with(Op::Shr, y, 8);
                let len = self.b.with(Op::And, len, 0xff);
                let (v, mask) = (self.b.bin(Op::Shr, x, from), low(self, len));
                self.b.bin(Op::And, v, mask)
            }
            M::Bzhi => {
                let y = self.get(2, ty);
                let n = self.b.with(Op::And, y, 0xff);
                let w = self.b.con(ty, ty.bits() as u64);
                carry = self.b.bin(Op::Ule, w, n);
                let mask = low(self, n);
                self.b.bin(Op::And, x, mask)
            }
            M::Blsi => {
                carry = self.b.with(Op::Ne, x, 0);
                let y = self.b.un(Op::Neg, x);
                self.b.bin(Op::And, x, y)
            }
            _ => {
                carry = self.is_zero(x);
                let y = offset(self.b, x, u64::MAX);
                self.b.bin(if m == M::Blsr { Op::And } else { Op::Xor }, x, y)
            }
        };
        self.by_logic(r);
        self.flag(C, |_| carry);
        self.flag_is(P, false);
        if m == M::Bextr {
            self.flag_is(S, false)
        }
        self.write(self.i.op0_register(), r)
    }

    fn enter(&mut self) {
        let i = self.i;
        let ty = if i.code() == iced_x86::Code::Enterw_imm16_imm8 { Ty::I16 } else { self.word };
        let (size, level) = (i.immediate16() as i64, i.immediate8_2nd() as i64 & 31);
        let bp = self.p.reg(self.b, 5);
        let v = self.read(Self::named(5, ty));
        self.push(v);
        let frame = self.sp();
        let shown = part(self.b, frame, 0, ty);
        for n in 1..level {
            let at = offset(self.b, bp, (-n * ty.bytes() as i64) as u64);
            let v = self.p.load(self.b, Mem::FLAT, ty, at);
            self.push(v)
        }
        if level > 0 {
            self.push(shown)
        }
        self.move_sp(-size);
        self.write(Self::named(5, ty), shown)
    }

    fn go(&mut self, call: bool) -> Next {
        let i = self.i;
        if i.is_call_far() || i.is_call_far_indirect() {
            return Next::Trap("far call");
        }
        if i.is_jmp_far() || i.is_jmp_far_indirect() {
            return Next::Trap("far jump");
        }
        let near = !matches!(i.op0_kind(), OpKind::Register | OpKind::Memory);
        let to = if near {
            self.b.image(i.near_branch_target())
        } else {
            let v = self.get(0, self.size(0));
            self.b.fit(v, self.word)
        };
        if !call {
            return Next::Jump(to);
        }
        let back = self.b.image(self.next);
        self.push(back);
        Next::Call(to)
    }
}

/// The number of a condition in the opcodes of `jcc`.
fn number_of(c: ConditionCode) -> u8 {
    use ConditionCode::*;
    match c {
        None | o => 0,
        no => 1,
        b => 2,
        ae => 3,
        e => 4,
        ne => 5,
        be => 6,
        a => 7,
        s => 8,
        ns => 9,
        p => 10,
        np => 11,
        l => 12,
        ge => 13,
        le => 14,
        g => 15,
    }
}

/// Whether the upper half of a dividend only extends the lower one.
pub(crate) fn extends(f: &Func, high: Val, low: Val, signed: bool, alike: &dyn Fn(Val, Val) -> bool) -> bool {
    let ty = f.ty(low);
    let top = ty.bits() - 1;
    if !signed {
        return f.con(high) == Some(0);
    }
    let known = pretend_ssa::fold::bits(f, low);
    match f.con(high) {
        Some(0) => return known.zero >> top & 1 == 1,
        Some(h) => return h == ty.mask() && known.one >> top & 1 == 1,
        None => {}
    }
    let i = f.inst(high);
    i.op == Op::Sar && f.con(i.a[1]) == Some(top as u64) && alike(i.a[0], low)
}
