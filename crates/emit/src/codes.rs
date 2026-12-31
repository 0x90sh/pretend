//! Encodings of the instructions in use, by operand size.

use iced_x86::{Code, Code::*, Register, Register::*};

/// For operands of 8, 16, 32 and 64 bits.
pub type Row = [Code; 4];

/// The forms that most arithmetic instructions have.
pub struct Alu {
    pub reg: Row,
    pub mem: Row,
    pub imm: Row,
    pub imm8: Row,
}

pub struct Shift {
    pub one: Row,
    pub imm: Row,
    pub cl: Row,
}

pub const ADD: Alu = Alu {
    reg: [Add_r8_rm8, Add_r16_rm16, Add_r32_rm32, Add_r64_rm64],
    mem: [Add_rm8_r8, Add_rm16_r16, Add_rm32_r32, Add_rm64_r64],
    imm: [Add_rm8_imm8, Add_rm16_imm16, Add_rm32_imm32, Add_rm64_imm32],
    imm8: [Add_rm8_imm8, Add_rm16_imm8, Add_rm32_imm8, Add_rm64_imm8],
};

pub const OR: Alu = Alu {
    reg: [Or_r8_rm8, Or_r16_rm16, Or_r32_rm32, Or_r64_rm64],
    mem: [Or_rm8_r8, Or_rm16_r16, Or_rm32_r32, Or_rm64_r64],
    imm: [Or_rm8_imm8, Or_rm16_imm16, Or_rm32_imm32, Or_rm64_imm32],
    imm8: [Or_rm8_imm8, Or_rm16_imm8, Or_rm32_imm8, Or_rm64_imm8],
};

pub const ADC: Alu = Alu {
    reg: [Adc_r8_rm8, Adc_r16_rm16, Adc_r32_rm32, Adc_r64_rm64],
    mem: [Adc_rm8_r8, Adc_rm16_r16, Adc_rm32_r32, Adc_rm64_r64],
    imm: [Adc_rm8_imm8, Adc_rm16_imm16, Adc_rm32_imm32, Adc_rm64_imm32],
    imm8: [Adc_rm8_imm8, Adc_rm16_imm8, Adc_rm32_imm8, Adc_rm64_imm8],
};

pub const SBB: Alu = Alu {
    reg: [Sbb_r8_rm8, Sbb_r16_rm16, Sbb_r32_rm32, Sbb_r64_rm64],
    mem: [Sbb_rm8_r8, Sbb_rm16_r16, Sbb_rm32_r32, Sbb_rm64_r64],
    imm: [Sbb_rm8_imm8, Sbb_rm16_imm16, Sbb_rm32_imm32, Sbb_rm64_imm32],
    imm8: [Sbb_rm8_imm8, Sbb_rm16_imm8, Sbb_rm32_imm8, Sbb_rm64_imm8],
};

pub const AND: Alu = Alu {
    reg: [And_r8_rm8, And_r16_rm16, And_r32_rm32, And_r64_rm64],
    mem: [And_rm8_r8, And_rm16_r16, And_rm32_r32, And_rm64_r64],
    imm: [And_rm8_imm8, And_rm16_imm16, And_rm32_imm32, And_rm64_imm32],
    imm8: [And_rm8_imm8, And_rm16_imm8, And_rm32_imm8, And_rm64_imm8],
};

pub const SUB: Alu = Alu {
    reg: [Sub_r8_rm8, Sub_r16_rm16, Sub_r32_rm32, Sub_r64_rm64],
    mem: [Sub_rm8_r8, Sub_rm16_r16, Sub_rm32_r32, Sub_rm64_r64],
    imm: [Sub_rm8_imm8, Sub_rm16_imm16, Sub_rm32_imm32, Sub_rm64_imm32],
    imm8: [Sub_rm8_imm8, Sub_rm16_imm8, Sub_rm32_imm8, Sub_rm64_imm8],
};

pub const XOR: Alu = Alu {
    reg: [Xor_r8_rm8, Xor_r16_rm16, Xor_r32_rm32, Xor_r64_rm64],
    mem: [Xor_rm8_r8, Xor_rm16_r16, Xor_rm32_r32, Xor_rm64_r64],
    imm: [Xor_rm8_imm8, Xor_rm16_imm16, Xor_rm32_imm32, Xor_rm64_imm32],
    imm8: [Xor_rm8_imm8, Xor_rm16_imm8, Xor_rm32_imm8, Xor_rm64_imm8],
};

pub const CMP: Alu = Alu {
    reg: [Cmp_r8_rm8, Cmp_r16_rm16, Cmp_r32_rm32, Cmp_r64_rm64],
    mem: [Cmp_rm8_r8, Cmp_rm16_r16, Cmp_rm32_r32, Cmp_rm64_r64],
    imm: [Cmp_rm8_imm8, Cmp_rm16_imm16, Cmp_rm32_imm32, Cmp_rm64_imm32],
    imm8: [Cmp_rm8_imm8, Cmp_rm16_imm8, Cmp_rm32_imm8, Cmp_rm64_imm8],
};

pub const ROL: Shift = Shift {
    one: [Rol_rm8_1, Rol_rm16_1, Rol_rm32_1, Rol_rm64_1],
    imm: [Rol_rm8_imm8, Rol_rm16_imm8, Rol_rm32_imm8, Rol_rm64_imm8],
    cl: [Rol_rm8_CL, Rol_rm16_CL, Rol_rm32_CL, Rol_rm64_CL],
};

pub const ROR: Shift = Shift {
    one: [Ror_rm8_1, Ror_rm16_1, Ror_rm32_1, Ror_rm64_1],
    imm: [Ror_rm8_imm8, Ror_rm16_imm8, Ror_rm32_imm8, Ror_rm64_imm8],
    cl: [Ror_rm8_CL, Ror_rm16_CL, Ror_rm32_CL, Ror_rm64_CL],
};

pub const SHL: Shift = Shift {
    one: [Shl_rm8_1, Shl_rm16_1, Shl_rm32_1, Shl_rm64_1],
    imm: [Shl_rm8_imm8, Shl_rm16_imm8, Shl_rm32_imm8, Shl_rm64_imm8],
    cl: [Shl_rm8_CL, Shl_rm16_CL, Shl_rm32_CL, Shl_rm64_CL],
};

pub const SHR: Shift = Shift {
    one: [Shr_rm8_1, Shr_rm16_1, Shr_rm32_1, Shr_rm64_1],
    imm: [Shr_rm8_imm8, Shr_rm16_imm8, Shr_rm32_imm8, Shr_rm64_imm8],
    cl: [Shr_rm8_CL, Shr_rm16_CL, Shr_rm32_CL, Shr_rm64_CL],
};

pub const SAR: Shift = Shift {
    one: [Sar_rm8_1, Sar_rm16_1, Sar_rm32_1, Sar_rm64_1],
    imm: [Sar_rm8_imm8, Sar_rm16_imm8, Sar_rm32_imm8, Sar_rm64_imm8],
    cl: [Sar_rm8_CL, Sar_rm16_CL, Sar_rm32_CL, Sar_rm64_CL],
};

pub const MOV_REG: Row = [Mov_r8_rm8, Mov_r16_rm16, Mov_r32_rm32, Mov_r64_rm64];
pub const MOV_MEM: Row = [Mov_rm8_r8, Mov_rm16_r16, Mov_rm32_r32, Mov_rm64_r64];
pub const MOV_IMM: Row = [Mov_rm8_imm8, Mov_rm16_imm16, Mov_rm32_imm32, Mov_rm64_imm32];
pub const TEST: Row = [Test_rm8_r8, Test_rm16_r16, Test_rm32_r32, Test_rm64_r64];
pub const TEST_IMM: Row = [Test_rm8_imm8, Test_rm16_imm16, Test_rm32_imm32, Test_rm64_imm32];
pub const NEG: Row = [Neg_rm8, Neg_rm16, Neg_rm32, Neg_rm64];
pub const NOT: Row = [Not_rm8, Not_rm16, Not_rm32, Not_rm64];
pub const IMUL: Row = [INVALID, Imul_r16_rm16, Imul_r32_rm32, Imul_r64_rm64];
pub const IMUL_IMM: Row = [INVALID, Imul_r16_rm16_imm16, Imul_r32_rm32_imm32, Imul_r64_rm64_imm32];
pub const IMUL_IMM8: Row = [INVALID, Imul_r16_rm16_imm8, Imul_r32_rm32_imm8, Imul_r64_rm64_imm8];
pub const MUL_WIDE: Row = [Mul_rm8, Mul_rm16, Mul_rm32, Mul_rm64];
pub const IMUL_WIDE: Row = [Imul_rm8, Imul_rm16, Imul_rm32, Imul_rm64];
pub const DIV: Row = [Div_rm8, Div_rm16, Div_rm32, Div_rm64];
pub const IDIV: Row = [Idiv_rm8, Idiv_rm16, Idiv_rm32, Idiv_rm64];
pub const BSR: Row = [INVALID, Bsr_r16_rm16, Bsr_r32_rm32, Bsr_r64_rm64];
pub const BSF: Row = [INVALID, Bsf_r16_rm16, Bsf_r32_rm32, Bsf_r64_rm64];
pub const POPCNT: Row = [INVALID, Popcnt_r16_rm16, Popcnt_r32_rm32, Popcnt_r64_rm64];
pub const LEA: Row = [INVALID, Lea_r16_m, Lea_r32_m, Lea_r64_m];
pub const BT_IMM: Row = [INVALID, Bt_rm16_imm8, Bt_rm32_imm8, Bt_rm64_imm8];

pub const JCC32: [Code; 16] = [
    Jo_rel32_32,
    Jno_rel32_32,
    Jb_rel32_32,
    Jae_rel32_32,
    Je_rel32_32,
    Jne_rel32_32,
    Jbe_rel32_32,
    Ja_rel32_32,
    Js_rel32_32,
    Jns_rel32_32,
    Jp_rel32_32,
    Jnp_rel32_32,
    Jl_rel32_32,
    Jge_rel32_32,
    Jle_rel32_32,
    Jg_rel32_32,
];
pub const JCC64: [Code; 16] = [
    Jo_rel32_64,
    Jno_rel32_64,
    Jb_rel32_64,
    Jae_rel32_64,
    Je_rel32_64,
    Jne_rel32_64,
    Jbe_rel32_64,
    Ja_rel32_64,
    Js_rel32_64,
    Jns_rel32_64,
    Jp_rel32_64,
    Jnp_rel32_64,
    Jl_rel32_64,
    Jge_rel32_64,
    Jle_rel32_64,
    Jg_rel32_64,
];
pub const SETCC: [Code; 16] = [
    Seto_rm8, Setno_rm8, Setb_rm8, Setae_rm8, Sete_rm8, Setne_rm8, Setbe_rm8, Seta_rm8, Sets_rm8, Setns_rm8, Setp_rm8,
    Setnp_rm8, Setl_rm8, Setge_rm8, Setle_rm8, Setg_rm8,
];
pub const CMOV32: [Code; 16] = [
    Cmovo_r32_rm32,
    Cmovno_r32_rm32,
    Cmovb_r32_rm32,
    Cmovae_r32_rm32,
    Cmove_r32_rm32,
    Cmovne_r32_rm32,
    Cmovbe_r32_rm32,
    Cmova_r32_rm32,
    Cmovs_r32_rm32,
    Cmovns_r32_rm32,
    Cmovp_r32_rm32,
    Cmovnp_r32_rm32,
    Cmovl_r32_rm32,
    Cmovge_r32_rm32,
    Cmovle_r32_rm32,
    Cmovg_r32_rm32,
];
pub const CMOV64: [Code; 16] = [
    Cmovo_r64_rm64,
    Cmovno_r64_rm64,
    Cmovb_r64_rm64,
    Cmovae_r64_rm64,
    Cmove_r64_rm64,
    Cmovne_r64_rm64,
    Cmovbe_r64_rm64,
    Cmova_r64_rm64,
    Cmovs_r64_rm64,
    Cmovns_r64_rm64,
    Cmovp_r64_rm64,
    Cmovnp_r64_rm64,
    Cmovl_r64_rm64,
    Cmovge_r64_rm64,
    Cmovle_r64_rm64,
    Cmovg_r64_rm64,
];

/// Conditions by their number in the instruction set. The opposite differs in the lowest bit.
pub mod cc {
    pub const B: u8 = 2;
    pub const AE: u8 = 3;
    pub const E: u8 = 4;
    pub const NE: u8 = 5;
    pub const BE: u8 = 6;
    pub const A: u8 = 7;
    pub const S: u8 = 8;
    pub const NS: u8 = 9;
    pub const L: u8 = 12;
    pub const GE: u8 = 13;
    pub const LE: u8 = 14;
    pub const G: u8 = 15;
    pub const P: u8 = 10;
    pub const NP: u8 = 11;
    /// Two floating-point numbers are equal, which needs two flags. No instruction knows these.
    pub const SAME: u8 = 16;
    pub const DIFFER: u8 = 17;

    /// The condition after the operands of a comparison changed places.
    pub const fn swapped(c: u8) -> u8 {
        match c {
            B => A,
            A => B,
            AE => BE,
            BE => AE,
            L => G,
            G => L,
            GE => LE,
            LE => GE,
            c => c,
        }
    }

    /// Whether it holds for these flags, given at their places in EFLAGS.
    pub const fn holds(c: u8, flags: u32) -> bool {
        let (cf, pf, zf) = (flags & 1 != 0, flags & 4 != 0, flags & 0x40 != 0);
        let (sf, of) = (flags & 0x80 != 0, flags & 0x800 != 0);
        let yes = match c >> 1 {
            0 => of,
            1 => cf,
            2 => zf,
            3 => cf || zf,
            4 => sf,
            5 => pf,
            6 => sf != of,
            _ => zf || sf != of,
        };
        yes != (c & 1 != 0)
    }
}

const R8: [Register; 16] = [AL, CL, DL, BL, SPL, BPL, SIL, DIL, R8L, R9L, R10L, R11L, R12L, R13L, R14L, R15L];
const R16: [Register; 16] = [AX, CX, DX, BX, SP, BP, SI, DI, R8W, R9W, R10W, R11W, R12W, R13W, R14W, R15W];
const R32: [Register; 16] = [EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI, R8D, R9D, R10D, R11D, R12D, R13D, R14D, R15D];
const R64: [Register; 16] = [RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, Register::R8, R9, R10, R11, R12, R13, R14, R15];

/// A general register by number and size in bytes.
pub fn gpr(n: usize, bytes: u8) -> Register {
    match bytes {
        1 => R8[n & 15],
        2 => R16[n & 15],
        4 => R32[n & 15],
        _ => R64[n & 15],
    }
}

/// A vector register by number and size in bytes. A single number has the smallest one.
pub fn vector(n: usize, bytes: u8) -> Register {
    let first = match bytes {
        64 => ZMM0,
        32 => YMM0,
        _ => XMM0,
    };
    first + (n & 31) as u32
}

/// Moves a value of this many bytes between a vector register and memory.
pub fn move_vector(bytes: u8, stores: bool) -> Code {
    match (bytes, stores) {
        (4, false) => Movss_xmm_xmmm32,
        (4, true) => Movss_xmmm32_xmm,
        (8, false) => Movsd_xmm_xmmm64,
        (8, true) => Movsd_xmmm64_xmm,
        (32, false) => VEX_Vmovups_ymm_ymmm256,
        (32, true) => VEX_Vmovups_ymmm256_ymm,
        (64, false) => EVEX_Vmovups_zmm_k1z_zmmm512,
        (64, true) => EVEX_Vmovups_zmmm512_k1z_zmm,
        (_, false) => Movups_xmm_xmmm128,
        (_, true) => Movups_xmmm128_xmm,
    }
}
