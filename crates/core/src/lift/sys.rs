//! x86 without a guest system: 16 bit code, segment bases and privileged instructions. Everything
//! else goes to the normal lifter.

use super::{cc, gpr, seg_index, width, Addr, Done, Lifter};
use crate::arch::{mode, X86SYS};
use crate::cpu::reg::*;
use crate::ir::*;
use crate::x86sys::{is_prefix, need, Sy, CODE16, CSB, DSB, ESB, LIMITED, NOAVX, NOFPU, SEGS, SP16, SSB};
use iced_x86::{CpuidFeature, EncodingKind, Instruction, Mnemonic as M, OpKind, Register};

const TS: u8 = 29;
const TJ: u8 = 28;
const TK: u8 = 27;

/// Whether an instruction needs the AVX state. The ones for general registers do not.
fn is_avx(i: &Instruction) -> bool {
    matches!(i.code().encoding(), EncodingKind::VEX | EncodingKind::EVEX)
        && !i.cpuid_features().iter().any(|f| matches!(f, CpuidFeature::BMI1 | CpuidFeature::BMI2))
}

fn needs(i: &Instruction) -> Option<u8> {
    Some(match i.mnemonic() {
        M::Rdtsc | M::Rdtscp => need::CLOCK,
        M::Rdfsbase | M::Rdgsbase | M::Wrfsbase | M::Wrgsbase => need::BASES,
        M::Xgetbv
        | M::Xsetbv
        | M::Xsave
        | M::Xsave64
        | M::Xsavec
        | M::Xsavec64
        | M::Xsaveopt
        | M::Xsaveopt64
        | M::Xsaves
        | M::Xsaves64
        | M::Xrstor
        | M::Xrstor64
        | M::Xrstors
        | M::Xrstors64 => need::XSAVE,
        _ => return None,
    })
}

impl Lifter {
    pub fn arpl(&mut self, i: &Instruction) {
        let v = self.get(i, 1, 2, T1);
        if i.op0_kind() == OpKind::Memory {
            let a = self.addr_reg(i);
            self.sy(Sy::ArplMem, 2, ZERO, a, v, 0).c = T4;
        } else {
            let a = self.get(i, 0, 2, T0);
            self.sy(Sy::Arpl, 2, T3, a, v, 0).c = T4;
            self.set(i.op0_register(), T3);
        }
        self.setfl(crate::cpu::ZF, T4);
    }

    pub(super) fn seg(&self, r: Register) -> u8 {
        match r {
            Register::FS => FSB,
            Register::GS => GSB,
            _ if self.mode & SEGS == 0 => ZERO,
            Register::ES => ESB,
            Register::CS => CSB,
            Register::SS => SSB,
            Register::DS => DSB,
            _ => ZERO,
        }
    }

    fn stack_width(&self) -> u8 {
        if self.bits == 64 {
            8
        } else if self.mode & SP16 != 0 {
            2
        } else {
            4
        }
    }

    fn stack(&mut self, off: i64) -> Addr {
        let w = self.stack_width();
        if self.bits == 64 || w == 4 && self.mode & SEGS == 0 {
            return Addr { a: RSP, b: ZERO, c: 0, cut: self.bits != 64, imm: off };
        }
        let o = self.op(K::Lea, w, TS, RSP, ZERO);
        (o.imm, o.im) = (off, true);
        let ss = self.seg(Register::SS);
        Addr { a: ss, b: TS, c: 0, cut: true, imm: 0 }
    }

    fn move_stack(&mut self, off: i64) {
        let w = self.stack_width();
        if w == 2 {
            self.op(K::Lea, 2, TS, RSP, ZERO).imm = off;
            self.op(K::Merge16, 8, RSP, TS, ZERO);
        } else {
            self.op(K::Lea, w, RSP, RSP, ZERO).imm = off;
        }
    }

    fn stack_push(&mut self, v: u8, sz: u8) {
        let a = self.stack(-(sz as i64));
        self.store(a, sz, v);
        self.move_stack(-(sz as i64))
    }

    fn linear(&mut self, d: u8, ip: u8) {
        if self.bits == 64 {
            self.op(K::Mov, 8, d, ip, ZERO);
        } else {
            let cs = self.seg(Register::CS);
            self.op(K::Lea, 4, d, ip, cs);
        }
    }

    fn offset(&mut self, d: u8, at: u64, sz: u8) {
        self.movi(d, at);
        if self.mode & SEGS != 0 {
            self.op(K::Sub, sz, d, d, CSB);
        } else if sz < 8 {
            self.op(K::Mov, sz, d, d, ZERO);
        }
    }

    fn target(&mut self, i: &Instruction, next: u64) -> Result<u64, u8> {
        let to = i.near_branch_target();
        if i.op_kind(i.op_count() - 1) != OpKind::NearBranch16 {
            return Ok(to);
        }
        if self.mode & SEGS == 0 {
            return Ok(to & 0xffff);
        }
        let far = (to as u16).wrapping_sub(next as u16) as i16 as i64;
        self.movi(TJ, next.wrapping_add(far as u64));
        self.op(K::Sub, 2, TJ, TJ, CSB);
        self.linear(TJ, TJ);
        Err(TJ)
    }

    fn branch(&mut self, i: &Instruction, next: u64, yes: u8) -> Done {
        match self.target(i, next) {
            Ok(to) => Done::End(Term::IfReg(yes, to, next), Flow::Jump),
            Err(t) => {
                self.movi(TK, next);
                self.pick(8, TJ, yes, t, TK);
                Done::End(Term::Reg(TJ), Flow::Jump)
            }
        }
    }

    pub(super) fn sy(&mut self, what: Sy, sz: u8, d: u8, a: u8, b: u8, more: i64) -> &mut Op {
        let o = self.call_big(X86SYS, d, a, b, what as i64 | more << 8);
        (o.sz, o.im) = (sz, true);
        o
    }

    pub(super) fn sys(&mut self, i: &Instruction, next: u64) -> Option<Done> {
        use Done::*;
        let m = i.mnemonic();
        let narrow = self.bits != 64;
        let flat = !narrow || self.mode & (SEGS | SP16 | CODE16) == 0;
        if self.bits == 16 && i.code().encoding() == EncodingKind::VEX {
            self.sy(Sy::Vex, 8, ZERO, ZERO, ZERO, 0);
        }
        if self.mode & NOAVX != 0 && is_avx(i) {
            self.raise(1);
            return Some(Break);
        }
        if let Some(n) = needs(i).filter(|_| self.mode & LIMITED != 0) {
            self.sy(Sy::Allowed, 8, ZERO, ZERO, ZERO, 0).c = n
        }
        if self.mode & NOFPU != 0 && m == M::Wait {
            self.sy(Sy::Wait, 8, ZERO, ZERO, ZERO, 0);
            return None;
        }
        if self.mode & NOFPU != 0 {
            let of = |n: &str| {
                ["FPU", "MMX", "SSE", "SSSE3", "AVX", "AES", "SHA", "PCLMUL", "F16C", "FMA", "GFNI", "VAES", "D3NOW"]
                    .iter()
                    .any(|x| n.starts_with(x))
            };
            let x87 = i.cpuid_features().iter().any(|f| format!("{f:?}").starts_with("FPU"));
            let plain = matches!(
                m,
                M::Prefetchnta
                    | M::Prefetcht0
                    | M::Prefetcht1
                    | M::Prefetcht2
                    | M::Sfence
                    | M::Lfence
                    | M::Mfence
                    | M::Clflush
                    | M::Pause
                    | M::Movnti
            );
            if !plain && i.cpuid_features().iter().any(|f| of(&format!("{f:?}"))) {
                self.sy(Sy::Off, 8, ZERO, ZERO, ZERO, 0).c = if x87 {
                    0
                } else if i.code().encoding() == EncodingKind::Legacy {
                    1
                } else {
                    2
                };
                return Some(Break);
            }
        }
        Some(match m {
            M::Mov => {
                let (d, s) = (i.op0_kind(), i.op1_kind());
                if d == OpKind::Register && i.op0_register().is_segment_register() {
                    let r = i.op0_register();
                    if r == Register::CS {
                        self.raise(1);
                        return Some(Break);
                    }
                    let v = self.get(i, 1, 2, T0);
                    self.sy(Sy::SetSeg, 2, ZERO, v, ZERO, 0).c = seg_index(r);
                    return Some(Break);
                }
                let sz = if narrow { 4 } else { 8 };
                let special = |r: Register| r.is_cr() || r.is_dr();
                if d == OpKind::Register && special(i.op0_register()) {
                    let r = i.op0_register();
                    let what = if r.is_cr() { Sy::SetCr } else { Sy::SetDr };
                    self.sy(what, sz, ZERO, gpr(i.op1_register()), ZERO, 0).c = r.number() as u8;
                    return Some(Break);
                }
                if s == OpKind::Register && special(i.op1_register()) {
                    let r = i.op1_register();
                    let what = if r.is_cr() { Sy::GetCr } else { Sy::GetDr };
                    self.sy(what, sz, T0, ZERO, ZERO, 0).c = r.number() as u8;
                    self.op(K::Mov, sz, gpr(i.op0_register()), T0, ZERO);
                    return Some(Break);
                }
                return None;
            }
            M::Push if !flat => {
                let sz = (-i.stack_pointer_increment()) as u8;
                let r = i.op0_register();
                let v = match i.op0_kind() {
                    OpKind::Register if r.is_segment_register() => self.get(i, 0, 2, T0),
                    OpKind::Register | OpKind::Memory => self.get(i, 0, sz, T0),
                    _ => {
                        self.movi(T0, i.immediate(0) & crate::cpu::mask(sz));
                        T0
                    }
                };
                if i.op0_kind() == OpKind::Register && r.is_segment_register() && sz == 4 {
                    let a = self.stack(-4);
                    self.store(a, 2, v);
                    self.move_stack(-4)
                } else {
                    self.stack_push(v, sz)
                }
                Next
            }
            M::Pop if !flat || i.op0_kind() == OpKind::Register && i.op0_register().is_segment_register() => {
                let sz = i.stack_pointer_increment() as u8;
                let a = self.stack(0);
                self.load(a, sz, T0);
                if i.op0_kind() == OpKind::Memory {
                    let mut j = *i;
                    if matches!(i.memory_base(), Register::RSP | Register::ESP) {
                        let d = i.memory_displacement64().wrapping_add(sz as u64);
                        j.set_memory_displacement64(if narrow { d as u32 as u64 } else { d });
                    }
                    let a = self.addr(&j);
                    self.store(a, sz, T0);
                    self.move_stack(sz as i64);
                } else if i.op0_register().is_segment_register() {
                    let s = seg_index(i.op0_register());
                    let w = self.stack_width();
                    self.op(K::Lea, w, T1, RSP, ZERO).imm = sz as i64;
                    self.sy(Sy::SetSeg, 2, ZERO, T0, ZERO, 0).c = s;
                    if w == 2 {
                        self.op(K::Merge16, 8, RSP, T1, ZERO);
                    } else {
                        self.op(K::Mov, w, RSP, T1, ZERO);
                    }
                    return Some(Break);
                } else {
                    self.move_stack(sz as i64);
                    self.set(i.op0_register(), T0)
                }
                Next
            }
            M::Pushfq | M::Pushfd | M::Pushf => {
                let sz = (-i.stack_pointer_increment()) as u8;
                self.sy(Sy::Pushf, sz, T0, ZERO, ZERO, 0);
                self.stack_push(T0, sz);
                Break
            }
            M::Popfq | M::Popfd | M::Popf => {
                self.sy(Sy::Popf, i.stack_pointer_increment() as u8, ZERO, ZERO, ZERO, 0);
                Break
            }
            M::Pusha | M::Pushad if !flat => {
                self.sy(Sy::Pusha, if m == M::Pusha { 2 } else { 4 }, ZERO, ZERO, ZERO, 0);
                Break
            }
            M::Popa | M::Popad if !flat => {
                self.sy(Sy::Popa, if m == M::Popa { 2 } else { 4 }, ZERO, ZERO, ZERO, 0);
                Break
            }
            M::Enter if !flat => {
                let (size, level) = (i.immediate16() as i64, i.immediate8_2nd() as i64 & 31);
                let sz = if format!("{:?}", i.code()).starts_with("Enterw") { 2 } else { 4 };
                self.sy(Sy::Enter, sz, ZERO, ZERO, ZERO, size | level << 16);
                Break
            }
            M::Leave if !flat => {
                let sz = if format!("{:?}", i.code()).starts_with("Leavew") { 2 } else { 4 };
                let w = self.stack_width();
                self.op(K::Mov, w, TS, RBP, ZERO);
                let ss = self.seg(Register::SS);
                self.load(Addr { a: ss, b: TS, c: 0, cut: true, imm: 0 }, sz, T0);
                self.op(K::Lea, w, T1, RBP, ZERO).imm = sz as i64;
                self.op(if w == 2 { K::Merge16 } else { K::Mov }, if w == 2 { 8 } else { w }, RSP, T1, ZERO);
                self.op(if sz == 2 { K::Merge16 } else { K::Mov }, if sz == 2 { 8 } else { sz }, RBP, T0, ZERO);
                Next
            }

            M::Call | M::Jmp
                if i.is_call_far() || i.is_call_far_indirect() || i.is_jmp_far() || i.is_jmp_far_indirect() =>
            {
                let call = m == M::Call;
                let sz = if i.op0_kind() == OpKind::Memory {
                    let sz = i.memory_size().size() as u8 - 2;
                    let a = self.addr_reg(i);
                    self.load(Addr { a, b: ZERO, c: 0, cut: false, imm: 0 }, sz, T0);
                    self.load(Addr { a, b: ZERO, c: 0, cut: false, imm: sz as i64 }, 2, T1);
                    sz
                } else {
                    let wide = i.op0_kind() == OpKind::FarBranch32;
                    self.movi(T0, if wide { i.far_branch32() } else { i.far_branch16() as u32 } as u64);
                    self.movi(T1, i.far_branch_selector() as u64);
                    if wide {
                        4
                    } else {
                        2
                    }
                };
                self.offset(T2, next, if narrow { 4 } else { 8 });
                self.sy(if call { Sy::Call } else { Sy::Jump }, sz, T2, T0, T1, 0);
                End(Term::Reg(T2), if call { Flow::Call } else { Flow::Jump })
            }
            M::Retf => {
                let name = format!("{:?}", i.code());
                let sz = if name.starts_with("Retfq") {
                    8
                } else if name.starts_with("Retfd") {
                    4
                } else {
                    2
                };
                let more = if i.op_count() == 1 { i.immediate16() as i64 } else { 0 };
                self.sy(Sy::Retf, sz, T1, ZERO, ZERO, more);
                End(Term::Reg(T1), Flow::Ret)
            }
            M::Iretq | M::Iretd | M::Iret => {
                let sz = match m {
                    M::Iretq => 8,
                    M::Iretd => 4,
                    _ => 2,
                };
                self.offset(T0, next, if narrow { 4 } else { 8 });
                self.sy(Sy::Iret, sz, T1, T0, ZERO, 0);
                End(Term::Reg(T1), Flow::Ret)
            }
            M::Call if narrow => {
                let sz = (-i.stack_pointer_increment()) as u8;
                let near = matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32);
                let to = if near {
                    self.target(i, next)
                } else {
                    let r = self.get(i, 0, sz, T1);
                    self.op(K::Mov, sz, T1, r, ZERO);
                    self.linear(TJ, T1);
                    Err(TJ)
                };
                self.offset(T0, next, sz);
                self.stack_push(T0, sz);
                End(to.map_or_else(Term::Reg, Term::Jump), Flow::Call)
            }
            M::Jmp if narrow => {
                let to = if i.is_jmp_near_indirect() {
                    let sz = width(i, 0);
                    let r = self.get(i, 0, sz, T0);
                    self.op(K::Mov, sz, T1, r, ZERO);
                    self.linear(TJ, T1);
                    Err(TJ)
                } else {
                    self.target(i, next)
                };
                End(to.map_or_else(Term::Reg, Term::Jump), Flow::Jump)
            }
            M::Ret if narrow => {
                let more = if i.op_count() == 1 { i.immediate16() as i64 } else { 0 };
                let sz = (i.stack_pointer_increment() as i64 - more) as u8;
                let a = self.stack(0);
                self.load(a, sz, T1);
                self.move_stack(sz as i64 + more);
                self.linear(TJ, T1);
                End(Term::Reg(TJ), Flow::Ret)
            }
            M::Jcxz | M::Jecxz if narrow => {
                self.op(K::Mov, if m == M::Jcxz { 2 } else { 4 }, T0, RCX, ZERO);
                self.is_imm(4, 8, T0, T0, 0);
                self.branch(i, next, T0)
            }
            M::Loop | M::Loope | M::Loopne if narrow => {
                let sz = if format!("{:?}", i.code()).ends_with("_ECX") { 4 } else { 2 };
                self.op(K::Lea, sz, T0, RCX, ZERO).imm = -1;
                if m != M::Loop {
                    self.op(K::Setcc, 8, T1, ZERO, ZERO).c = if m == M::Loope { 4 } else { 5 };
                    self.op(K::Selz, 8, T1, ZERO, T0).c = T1;
                } else {
                    self.op(K::Mov, 8, T1, T0, ZERO);
                }
                self.set(if sz == 2 { Register::CX } else { Register::ECX }, T0);
                self.branch(i, next, T1)
            }
            _ if narrow && i.is_jcc_short_or_near() => match self.target(i, next) {
                Ok(to) => End(Term::Cond(cc(i.condition_code()), to, next), Flow::Jump),
                Err(t) => {
                    self.movi(TK, next);
                    self.op(K::Cmov, 8, TJ, t, TK).c = cc(i.condition_code());
                    End(Term::Reg(TJ), Flow::Jump)
                }
            },

            M::Hlt => {
                self.sy(Sy::Kernel, 8, ZERO, ZERO, ZERO, 0);
                End(Term::Out(Out::Halt, next), Flow::Jump)
            }
            M::Cli | M::Sti => {
                self.sy(Sy::Intr, 8, ZERO, ZERO, ZERO, 0).c = (m == M::Sti) as u8;
                Break
            }
            M::In => {
                let r = i.op0_register();
                let p = self.port(i, 1);
                self.sy(Sy::In, r.size() as u8, T0, p, ZERO, 0);
                self.set(r, T0);
                Break
            }
            M::Out => {
                let r = i.op1_register();
                let p = self.port(i, 0);
                self.sy(Sy::Out, r.size() as u8, ZERO, p, RAX, 0);
                Break
            }
            M::Insb | M::Insw | M::Insd | M::Outsb | M::Outsw | M::Outsd => {
                let sz = match m {
                    M::Insb | M::Outsb => 1,
                    M::Insw | M::Outsw => 2,
                    _ => 4,
                };
                let into = matches!(m, M::Insb | M::Insw | M::Insd);
                let abits = match i.op_kind(if into { 0 } else { 1 }) {
                    OpKind::MemorySegSI | OpKind::MemoryESDI => 16,
                    OpKind::MemorySegESI | OpKind::MemoryESEDI => 32,
                    _ => 64,
                };
                let seg = self.seg(if into { Register::ES } else { i.memory_segment() });
                let rep = i.has_rep_prefix() || i.has_repne_prefix();
                self.sy(if into { Sy::Ins } else { Sy::Outs }, sz, ZERO, ZERO, seg, abits | (rep as i64) << 8);
                Break
            }
            M::Lgdt | M::Lidt => {
                let a = self.addr_reg(i);
                let sz = if !narrow {
                    8
                } else if format!("{:?}", i.code()).contains("1632") && self.small(i) {
                    2
                } else {
                    4
                };
                self.sy(if m == M::Lgdt { Sy::Lgdt } else { Sy::Lidt }, sz, ZERO, a, ZERO, 0);
                Break
            }
            M::Lldt | M::Ltr | M::Lmsw => {
                if m != M::Lmsw {
                    self.sy(Sy::Protected, 8, ZERO, ZERO, ZERO, 0);
                }
                self.sy(Sy::Kernel, 8, ZERO, ZERO, ZERO, 0);
                let v = self.get(i, 0, 2, T0);
                self.sy(
                    match m {
                        M::Lldt => Sy::Lldt,
                        M::Ltr => Sy::Ltr,
                        _ => Sy::Lmsw,
                    },
                    2,
                    ZERO,
                    v,
                    ZERO,
                    0,
                );
                Break
            }
            M::Clts => self.simple(Sy::Clts),
            M::Invlpg | M::Invpcid => self.simple(Sy::Invlpg),
            M::Rdmsr => self.simple(Sy::Rdmsr),
            M::Wrmsr => self.simple(Sy::Wrmsr),
            M::Xsetbv => self.simple(Sy::Xsetbv),
            M::Xsaves | M::Xsaves64 | M::Xrstors | M::Xrstors64 => {
                self.sy(Sy::Kernel, 8, ZERO, ZERO, ZERO, 0);
                self.save_state(i);
                Next
            }
            M::Swapgs => self.simple(Sy::Swapgs),
            M::Invd | M::Wbinvd | M::Wbnoinvd | M::Monitor | M::Mwait => self.simple(Sy::Kernel),
            M::Rdpmc => {
                self.sy(Sy::Rdpmc, 8, ZERO, ZERO, ZERO, 0);
                self.movi(RAX, 0);
                self.movi(RDX, 0);
                Break
            }
            M::Clac | M::Stac => {
                self.sy(Sy::Ac, 8, ZERO, ZERO, ZERO, 0).c = (m == M::Stac) as u8;
                Break
            }
            M::Sysret | M::Sysretq | M::Sysexit | M::Sysexitq => {
                let what = if matches!(m, M::Sysret | M::Sysretq) { Sy::Sysret } else { Sy::Sysexit };
                self.sy(what, if matches!(m, M::Sysretq | M::Sysexitq) { 8 } else { 4 }, T1, ZERO, ZERO, 0);
                End(Term::Reg(T1), Flow::Ret)
            }
            M::Sldt | M::Str | M::Lsl | M::Lar | M::Verr | M::Verw => {
                self.sy(Sy::Protected, 8, ZERO, ZERO, ZERO, 0);
                return None;
            }
            M::Arpl => {
                self.sy(Sy::Protected, 8, ZERO, ZERO, ZERO, 0);
                self.arpl(i);
                Break
            }
            M::Lds | M::Les | M::Lss | M::Lfs | M::Lgs => {
                let r = i.op0_register();
                let sz = r.size() as u8;
                let a = self.addr_reg(i);
                self.load(Addr { a, b: ZERO, c: 0, cut: false, imm: 0 }, sz, T0);
                self.load(Addr { a, b: ZERO, c: 0, cut: false, imm: sz as i64 }, 2, T1);
                let s = match m {
                    M::Les => 0,
                    M::Lss => 2,
                    M::Lds => 3,
                    M::Lfs => 4,
                    _ => 5,
                };
                self.sy(Sy::SetSeg, 2, ZERO, T1, ZERO, 0).c = s;
                self.set(r, T0);
                Break
            }
            _ => return None,
        })
    }

    fn simple(&mut self, what: Sy) -> Done {
        self.sy(what, 8, ZERO, ZERO, ZERO, 0);
        Done::Break
    }

    fn port(&mut self, i: &Instruction, n: u32) -> u8 {
        if i.op_kind(n) == OpKind::Register {
            return RDX;
        }
        self.movi(T1, i.immediate(n) & 0xff);
        T1
    }

    fn small(&self, i: &Instruction) -> bool {
        let mut prefixes = self.raw[..i.len()].iter().take_while(|b| is_prefix(**b));
        (self.mode & CODE16 != 0) != prefixes.any(|b| *b == 0x66)
    }
}

const _: () = assert!(CODE16 & mode::KERNEL == 0);
