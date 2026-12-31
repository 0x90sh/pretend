//! Random start states and operands, biased towards limits and special values, which plain random
//! numbers rarely hit.

use iced_x86::*;

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }

    pub fn gpr(&mut self) -> u64 {
        const S: [u64; 12] = [
            0,
            1,
            2,
            u64::MAX,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0x7fff_ffff_ffff_ffff,
            0x8000_0000_0000_0000,
            0x7f,
            0x80,
            0xff,
        ];
        match self.below(4) {
            0 => S[self.below(12) as usize],
            1 => self.below(256),
            _ => self.next(),
        }
    }

    fn float(&mut self, bits: u32, frac: u32) -> u64 {
        let top = (1u64 << (bits - 1 - frac)) - 1;
        let (a, b) = (self.next(), self.next());
        let e = match self.below(12) {
            0 => 0,
            1 => top,
            2 => a >> 8 & top,
            3 => a >> 8 & 63,
            4 => top - 1 - (a >> 8 & 3),
            5 | 6 => top / 2 + (a >> 8) % 65,
            _ => top / 2 - 20 + (a >> 8) % 40,
        };
        let f = match a >> 40 & 3 {
            0 => 0,
            1 => 1 << (b % frac as u64),
            2 => u64::MAX << (b % frac as u64),
            _ => b >> 8,
        };
        (a & 1) << (bits - 1) | e << frac | f & ((1 << frac) - 1)
    }

    pub fn f64(&mut self) -> u64 {
        self.float(64, 52)
    }

    pub fn f32(&mut self) -> u32 {
        self.float(32, 23) as u32
    }

    pub fn vec(&mut self, taste: Taste) -> [u8; 16] {
        use Taste::*;
        let taste = match self.below(8) {
            0..=5 if taste != Any => taste,
            0..=2 => Bits,
            3 | 4 => F64,
            5 | 6 => F32,
            _ => Text,
        };
        let mut b = [0u8; 16];
        match taste {
            F64 => b.chunks_exact_mut(8).for_each(|x| x.copy_from_slice(&self.f64().to_le_bytes())),
            F32 => b.chunks_exact_mut(4).for_each(|x| x.copy_from_slice(&self.f32().to_le_bytes())),
            Text => {
                let end = 2 + self.below(30);
                let wide = self.below(2) == 0;
                for i in 0..16 {
                    let v = if self.below(end) == 0 { 0 } else { 0x7e + self.below(4) as u8 };
                    b[i] = if wide && i & 1 == 1 { (v == 0x81) as u8 } else { v }
                }
            }
            _ => b.chunks_exact_mut(8).for_each(|x| x.copy_from_slice(&self.next().to_le_bytes())),
        }
        b
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Taste {
    Any,
    Bits,
    F32,
    F64,
    Text,
}

pub fn taste(code: Code, turn: u32) -> Taste {
    let n = format!("{:?}", code.mnemonic()).to_lowercase();
    let n = n.trim_start_matches('v');
    if n.starts_with("pcmpistr") || n.starts_with("pcmpestr") {
        return Taste::Text;
    }
    if n.starts_with('p') || n.starts_with("sha") {
        return if turn % 2 == 0 { Taste::Bits } else { Taste::Any };
    }
    match n.strip_prefix("cvtt").or(n.strip_prefix("cvt")).unwrap_or(n) {
        c if c.starts_with("ps") || c.starts_with("ss") => Taste::F32,
        c if c.starts_with("pd") || c.starts_with("sd") => Taste::F64,
        c if c.ends_with("ps") || c.ends_with("ss") => Taste::F32,
        c if c.ends_with("pd") || c.ends_with("sd") => Taste::F64,
        _ => Taste::Any,
    }
}

pub fn to_x87(d: f64, noise: u64) -> [u8; 10] {
    let b = d.to_bits();
    let s = (b >> 63) as u16;
    let e = (b >> 52 & 0x7ff) as i32;
    let m = b & ((1 << 52) - 1);
    let (ex, mut mant) = if e == 0 && m == 0 {
        (0, 0)
    } else if e == 0x7ff {
        (0x7fff, 1 << 63 | m << 11)
    } else if e == 0 {
        let z = m.leading_zeros();
        (1 - 1023 + 16383 + 11 - z as i32, m << z)
    } else {
        (e - 1023 + 16383, 1 << 63 | m << 11)
    };
    if e != 0 && e != 0x7ff && noise & 3 == 0 {
        mant |= noise >> 53
    }
    let mut o = [0u8; 10];
    o[..8].copy_from_slice(&mant.to_le_bytes());
    o[8..].copy_from_slice(&((ex as u16) | s << 15).to_le_bytes());
    o
}

pub fn pick(rng: &mut Rng, kind: OpCodeOperandKind, prefer_mem: bool, bits: u32) -> Option<(OpKind, Register)> {
    use OpCodeOperandKind as K;
    let regs = if bits == 64 { 16 } else { 8 };
    let n = loop {
        let n = rng.below(regs) as u32;
        if n != 4 {
            break n;
        }
    };
    let v = rng.below(regs) as u32;
    let m = (OpKind::Memory, Register::None);
    let imm = |k| (k, Register::None);
    let r = |x| (OpKind::Register, x);
    let r8 = if bits == 64 {
        [
            Register::AL,
            Register::CL,
            Register::DL,
            Register::BL,
            Register::SIL,
            Register::DIL,
            Register::R8L,
            Register::AH,
            Register::R15L,
        ]
    } else {
        [
            Register::AL,
            Register::CL,
            Register::DL,
            Register::BL,
            Register::AH,
            Register::CH,
            Register::DH,
            Register::BH,
            Register::AL,
        ]
    }[rng.below(9) as usize];
    let or_mem = |x| if prefer_mem { m } else { r(x) };
    Some(match kind {
        K::mem
        | K::mem_offs
        | K::mem_mib
        | K::mem_vsib32x
        | K::mem_vsib32y
        | K::mem_vsib64x
        | K::mem_vsib64y
        | K::seg_rBX_al => m,
        K::r8_or_mem => or_mem(r8),
        K::r16_or_mem => or_mem(Register::AX + n),
        K::r32_or_mem => or_mem(Register::EAX + n),
        K::r64_or_mem => or_mem(Register::RAX + n),
        K::xmm_or_mem => or_mem(Register::XMM0 + v),
        K::ymm_or_mem => or_mem(Register::YMM0 + v),
        K::mm_or_mem => or_mem(Register::MM0 + v % 8),
        K::r8_reg | K::r8_opcode => r(r8),
        K::r16_reg | K::r16_rm | K::r16_opcode | K::r16_reg_mem => r(Register::AX + n),
        K::r32_reg | K::r32_rm | K::r32_opcode | K::r32_vvvv | K::r32_reg_mem => r(Register::EAX + n),
        K::r64_reg | K::r64_rm | K::r64_opcode | K::r64_vvvv | K::r64_reg_mem => r(Register::RAX + n),
        K::xmm_reg | K::xmm_rm | K::xmm_vvvv | K::xmm_is4 | K::xmm_is5 => r(Register::XMM0 + v),
        K::ymm_reg | K::ymm_rm | K::ymm_vvvv | K::ymm_is4 | K::ymm_is5 => r(Register::YMM0 + v),
        K::mm_reg | K::mm_rm => r(Register::MM0 + v % 8),
        K::st0 => r(Register::ST0),
        K::sti_opcode => r(Register::ST0 + v % 5),
        K::imm8 | K::imm8_const_1 => imm(OpKind::Immediate8),
        K::imm8sex16 => imm(OpKind::Immediate8to16),
        K::imm8sex32 => imm(OpKind::Immediate8to32),
        K::imm8sex64 => imm(OpKind::Immediate8to64),
        K::imm16 => imm(OpKind::Immediate16),
        K::imm32 => imm(OpKind::Immediate32),
        K::imm32sex64 => imm(OpKind::Immediate32to64),
        K::imm64 => imm(OpKind::Immediate64),
        K::al => r(Register::AL),
        K::cl => r(Register::CL),
        K::ax => r(Register::AX),
        K::dx => r(Register::DX),
        K::eax => r(Register::EAX),
        K::rax => r(Register::RAX),
        K::seg_rSI if bits == 64 => imm(OpKind::MemorySegRSI),
        K::es_rDI if bits == 64 => imm(OpKind::MemoryESRDI),
        K::seg_rDI if bits == 64 => imm(OpKind::MemorySegRDI),
        K::seg_rSI => imm(OpKind::MemorySegESI),
        K::es_rDI => imm(OpKind::MemoryESEDI),
        K::seg_rDI => imm(OpKind::MemorySegEDI),
        K::br32_1 | K::br32_4 => imm(OpKind::NearBranch32),
        K::br64_1 | K::br64_4 => imm(OpKind::NearBranch64),
        _ => return None,
    })
}

/// Excludes instructions that need privileges, depend on time or on the machine, or would disturb
/// the test itself.
pub fn skip(code: Code, bits: u32) -> bool {
    use Mnemonic::*;
    let o = code.op_code();
    if !o.is_instruction() || o.must_be_cpl0() || o.is_privileged() || o.may_require_cpl0() {
        return true;
    }
    if bits == 64 && !o.mode64() || bits == 32 && !o.mode32() {
        return true;
    }
    if !matches!(o.encoding(), EncodingKind::Legacy | EncodingKind::VEX) {
        return true;
    }
    let ok_flow = matches!(
        code.flow_control(),
        FlowControl::Next | FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
    ) && !matches!(code.mnemonic(), Jmpe | Xbegin);
    if !ok_flow {
        return true;
    }
    if format!("{code:?}").contains("rel16") || format!("{code:?}").contains("ptr16") {
        return true;
    }
    matches!(
        code.mnemonic(),
        Hlt | In
            | Out
            | Insb
            | Insd
            | Insw
            | Outsb
            | Outsd
            | Outsw
            | Rdtsc
            | Rdtscp
            | Rdrand
            | Rdseed
            | Rdpid
            | Rdpmc
            | Cpuid
            | Xgetbv
            | Wrfsbase
            | Wrgsbase
            | Rdfsbase
            | Rdgsbase
            | Xtest
            | Monitor
            | Mwait
            | Monitorx
            | Mwaitx
            | Umonitor
            | Umwait
            | Tpause
            | Enclu
            | Encls
            | Enclv
            | Ptwrite
            | Wrpkru
            | Rdpkru
            | Serialize
            | Wrssd
            | Wrssq
            | Incsspd
            | Incsspq
            | Rdsspd
            | Rdsspq
            | Saveprevssp
            | Rstorssp
            | Setssbsy
            | Clrssbsy
            | Xsaves
            | Xsaves64
            | Xrstors
            | Xrstors64
            | Lss
            | Lfs
            | Lgs
            | Lds
            | Les
            | Sgdt
            | Sidt
            | Sldt
            | Str
            | Smsw
            | Enqcmd
            | Enqcmds
            | Clui
            | Stui
            | Testui
            | Senduipi
            | Pconfig
            | Clzero
            | Rdpru
            | Mcommit
            | Ud0
            | Ud1
            | Ud2
            | Popfq
            | Popfd
            | Popf
            | Xrstor
            | Xrstor64
            | Xsaveopt
            | Xsaveopt64
            | Arpl
            | Vmcall
            | Vmfunc
            | Getsec
            | Xabort
            | Xend
            | Movdir64b
            | Leave
            | Enter
            | Lar
            | Lsl
            | Verr
            | Verw
            | Cldemote
    )
}

pub fn vector(group: &str) -> bool {
    ["MMX", "SSE", "AES", "AVX", "FMA", "F16C"].iter().any(|g| group.starts_with(g))
}

pub fn group(code: Code) -> &'static str {
    use CpuidFeature as F;
    use Mnemonic::*;
    let f = code.cpuid_features()[0];
    let m = code.mnemonic();
    let name = format!("{m:?}");
    if name.starts_with('F') && !matches!(m, Femms) {
        return if matches!(m, Fsin | Fcos | Fsincos | Fptan | Fpatan | Fyl2x | Fyl2xp1 | F2xm1) {
            "x87 transcendental"
        } else {
            "x87"
        };
    }
    match f {
        F::MMX | F::D3NOW | F::D3NOWEXT => "MMX",
        F::SSE | F::SSE2 | F::SSE3 | F::SSSE3 | F::SSE4_1 | F::SSE4_2 => match m {
            Rcpps | Rcpss | Rsqrtps | Rsqrtss => "SSE approximations",
            _ => match f {
                F::SSE => "SSE",
                F::SSE2 => "SSE2",
                _ => "SSE3 to SSE4.2",
            },
        },
        F::AES | F::PCLMULQDQ | F::SHA => "AES, CLMUL, SHA",
        F::BMI1 | F::BMI2 | F::ADX | F::LZCNT | F::POPCNT | F::MOVBE => "BMI, ADX, LZCNT, MOVBE",
        F::AVX => "AVX",
        F::AVX2 => "AVX2",
        F::FMA => "FMA",
        F::F16C | F::AVX_VNNI | F::VAES | F::VPCLMULQDQ | F::GFNI => "F16C, VNNI, VAES, GFNI",
        _ if code.op_code().encoding() == EncodingKind::VEX => "newer VEX",
        _ => match m {
            Shl | Shr | Sar | Sal | Rol | Ror | Rcl | Rcr | Shld | Shrd => "shifts and rotates",
            Mul | Imul | Div | Idiv => "mul and div",
            Bsf | Bsr | Bt | Bts | Btr | Btc | Bswap => "bit tests and scans",
            Movsb | Movsw | Movsd | Movsq | Stosb | Stosw | Stosd | Stosq | Lodsb | Lodsw | Lodsd | Lodsq | Scasb
            | Scasw | Scasd | Scasq | Cmpsb | Cmpsw | Cmpsd | Cmpsq => "string, also with rep",
            _ => "integer, moves, compares",
        },
    }
}
