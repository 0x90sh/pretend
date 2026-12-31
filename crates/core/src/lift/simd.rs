//! MMX, SSE to AVX2, FMA, AES and SHA. SSE and VEX forms share a line in the tables; VEX forms have
//! a separate destination, clear the bits above the result and do not require alignment.

mod evex;

use super::*;
use crate::vec::{Kind, VOp, Work, WIDE};
use iced_x86::{CpuidFeature as F, EncodingKind};

#[derive(Clone, Copy, PartialEq)]
enum Shape {
    Two,
    One,
    Flags,
    Sum,
}

macro_rules! rules {
    ($($shape:ident { $($($m:ident)+ => $v:ident,)* })*) => {
        fn rule(m: M) -> Option<(Shape, VOp)> {
            Some(match m {
                $($($(M::$m)|+ => (Shape::$shape, VOp::$v),)*)*
                _ => return None,
            })
        }
    };
}
rules! {
    Two {
        Pand Vpand Andps Vandps Andpd Vandpd => And,
        Pandn Vpandn Andnps Vandnps Andnpd Vandnpd => Andn,
        Por Vpor Orps Vorps Orpd Vorpd => Or,
        Pxor Vpxor Xorps Vxorps Xorpd Vxorpd => Xor,
        Paddb Vpaddb => Addb,
        Paddw Vpaddw => Addw,
        Paddd Vpaddd => Addd,
        Paddq Vpaddq => Addq,
        Psubb Vpsubb => Subb,
        Psubw Vpsubw => Subw,
        Psubd Vpsubd => Subd,
        Psubq Vpsubq => Subq,
        Paddsb Vpaddsb => Addsb,
        Paddsw Vpaddsw => Addsw,
        Paddusb Vpaddusb => Addusb,
        Paddusw Vpaddusw => Addusw,
        Psubsb Vpsubsb => Subsb,
        Psubsw Vpsubsw => Subsw,
        Psubusb Vpsubusb => Subusb,
        Psubusw Vpsubusw => Subusw,
        Pmullw Vpmullw => Mullw,
        Pmulhw Vpmulhw => Mulhw,
        Pmulhuw Vpmulhuw => Mulhuw,
        Pmulhrsw Vpmulhrsw => Mulhrsw,
        Pmulld Vpmulld => Mulld,
        Pmuludq Vpmuludq => Muludq,
        Pmuldq Vpmuldq => Muldq,
        Pmaddwd Vpmaddwd => Maddwd,
        Pmaddubsw Vpmaddubsw => Maddubsw,
        Pavgb Vpavgb => Avgb,
        Pavgw Vpavgw => Avgw,
        Psadbw Vpsadbw => Sadbw,
        Mpsadbw Vmpsadbw => Mpsadbw,
        Pminub Vpminub => Minu8,
        Pminuw Vpminuw => Minu16,
        Pminud Vpminud => Minu32,
        Pminsb Vpminsb => Mini8,
        Pminsw Vpminsw => Mini16,
        Pminsd Vpminsd => Mini32,
        Pmaxub Vpmaxub => Maxu8,
        Pmaxuw Vpmaxuw => Maxu16,
        Pmaxud Vpmaxud => Maxu32,
        Pmaxsb Vpmaxsb => Maxi8,
        Pmaxsw Vpmaxsw => Maxi16,
        Pmaxsd Vpmaxsd => Maxi32,
        Psignb Vpsignb => Signb,
        Psignw Vpsignw => Signw,
        Psignd Vpsignd => Signd,
        Pcmpeqb Vpcmpeqb => Eqb,
        Pcmpeqw Vpcmpeqw => Eqw,
        Pcmpeqd Vpcmpeqd => Eqd,
        Pcmpeqq Vpcmpeqq => Eqq,
        Pcmpgtb Vpcmpgtb => Gtb,
        Pcmpgtw Vpcmpgtw => Gtw,
        Pcmpgtd Vpcmpgtd => Gtd,
        Pcmpgtq Vpcmpgtq => Gtq,
        Phaddw Vphaddw => Haddw,
        Phaddd Vphaddd => Haddd,
        Phaddsw Vphaddsw => Haddsw,
        Phsubw Vphsubw => Hsubw,
        Phsubd Vphsubd => Hsubd,
        Phsubsw Vphsubsw => Hsubsw,
        Psllw Vpsllw => Sllw,
        Pslld Vpslld => Slld,
        Psllq Vpsllq => Sllq,
        Psrlw Vpsrlw => Srlw,
        Psrld Vpsrld => Srld,
        Psrlq Vpsrlq => Srlq,
        Psraw Vpsraw => Sraw,
        Psrad Vpsrad => Srad,
        Vpsllvd => Sllvd,
        Vpsllvq => Sllvq,
        Vpsrlvd => Srlvd,
        Vpsrlvq => Srlvq,
        Vpsravd => Sravd,
        Pslldq Vpslldq => Slldq,
        Psrldq Vpsrldq => Srldq,
        Packsswb Vpacksswb => Packsswb,
        Packssdw Vpackssdw => Packssdw,
        Packuswb Vpackuswb => Packuswb,
        Packusdw Vpackusdw => Packusdw,
        Punpcklbw Vpunpcklbw => Unpcklbw,
        Punpcklwd Vpunpcklwd => Unpcklwd,
        Punpckldq Vpunpckldq Unpcklps Vunpcklps => Unpckldq,
        Punpcklqdq Vpunpcklqdq Unpcklpd Vunpcklpd Movlhps Vmovlhps => Unpcklqdq,
        Punpckhbw Vpunpckhbw => Unpckhbw,
        Punpckhwd Vpunpckhwd => Unpckhwd,
        Punpckhdq Vpunpckhdq Unpckhps Vunpckhps => Unpckhdq,
        Punpckhqdq Vpunpckhqdq Unpckhpd Vunpckhpd => Unpckhqdq,
        Movhlps Vmovhlps => Movhlps,
        Pshufb Vpshufb => Shufb,
        Shufps Vshufps => Shufps,
        Shufpd Vshufpd => Shufpd,
        Palignr Vpalignr => Alignr,
        Insertps Vinsertps => Insertps,
        Pblendw Vpblendw => Blend2,
        Blendps Vblendps Vpblendd => Blend4,
        Blendpd Vblendpd => Blend8,
        Pblendvb Vpblendvb => Blendvb,
        Blendvps Vblendvps => Blendvps,
        Blendvpd Vblendvpd => Blendvpd,
        Vpermilps => Permilps,
        Vpermilpd => Permilpd,
        Vpermd Vpermps => Permd,
        Vperm2f128 Vperm2i128 => Perm128,
        Pinsrb Vpinsrb => Pinsrb,
        Pinsrw Vpinsrw => Pinsrw,
        Pinsrd Vpinsrd => Pinsrd,
        Pinsrq Vpinsrq => Pinsrq,
        Addps Vaddps => Addps,
        Addpd Vaddpd => Addpd,
        Addss Vaddss => Addss,
        Addsd Vaddsd => Addsd,
        Subps Vsubps => Subps,
        Subpd Vsubpd => Subpd,
        Subss Vsubss => Subss,
        Subsd Vsubsd => Subsd,
        Mulps Vmulps => Mulps,
        Mulpd Vmulpd => Mulpd,
        Mulss Vmulss => Mulss,
        Mulsd Vmulsd => Mulsd,
        Divps Vdivps => Divps,
        Divpd Vdivpd => Divpd,
        Divss Vdivss => Divss,
        Divsd Vdivsd => Divsd,
        Minps Vminps => Minps,
        Minpd Vminpd => Minpd,
        Minss Vminss => Minss,
        Minsd Vminsd => Minsd,
        Maxps Vmaxps => Maxps,
        Maxpd Vmaxpd => Maxpd,
        Maxss Vmaxss => Maxss,
        Maxsd Vmaxsd => Maxsd,
        Addsubps Vaddsubps => Addsubps,
        Addsubpd Vaddsubpd => Addsubpd,
        Haddps Vhaddps => Haddps,
        Haddpd Vhaddpd => Haddpd,
        Hsubps Vhsubps => Hsubps,
        Hsubpd Vhsubpd => Hsubpd,
        Dpps Vdpps => Dpps,
        Dppd Vdppd => Dppd,
        Sqrtss Vsqrtss => Sqrtss,
        Sqrtsd Vsqrtsd => Sqrtsd,
        Rcpss Vrcpss => Rcpss,
        Rsqrtss Vrsqrtss => Rsqrtss,
        Cmpps Vcmpps => Cmpps,
        Cmppd Vcmppd => Cmppd,
        Cmpss Vcmpss => Cmpss,
        Cmpsd Vcmpsd => Cmpsd,
        Roundss Vroundss => Roundss,
        Roundsd Vroundsd => Roundsd,
        Cvtss2sd Vcvtss2sd => Cvtss2sd,
        Cvtsd2ss Vcvtsd2ss => Cvtsd2ss,
        Cvtsi2ss Vcvtsi2ss => Cvtsi2ss,
        Cvtsi2sd Vcvtsi2sd => Cvtsi2sd,
        Aesenc Vaesenc => Aesenc,
        Aesenclast Vaesenclast => Aesenclast,
        Aesdec Vaesdec => Aesdec,
        Aesdeclast Vaesdeclast => Aesdeclast,
        Pclmulqdq Vpclmulqdq => Clmul,
        Sha1rnds4 => Sha1rnds4,
        Sha1nexte => Sha1nexte,
        Sha1msg1 => Sha1msg1,
        Sha1msg2 => Sha1msg2,
        Sha256rnds2 => Sha256rnds2,
        Sha256msg1 => Sha256msg1,
        Sha256msg2 => Sha256msg2,
        Gf2p8mulb Vgf2p8mulb => Gfmulb,
        Gf2p8affineqb Vgf2p8affineqb => Gfaffine,
        Gf2p8affineinvqb Vgf2p8affineinvqb => Gfaffineinv,
    }
    One {
        Pabsb Vpabsb => Absb,
        Pabsw Vpabsw => Absw,
        Pabsd Vpabsd => Absd,
        Phminposuw Vphminposuw => Minposuw,
        Pmovsxbw Vpmovsxbw => Movsxbw,
        Pmovsxbd Vpmovsxbd => Movsxbd,
        Pmovsxbq Vpmovsxbq => Movsxbq,
        Pmovsxwd Vpmovsxwd => Movsxwd,
        Pmovsxwq Vpmovsxwq => Movsxwq,
        Pmovsxdq Vpmovsxdq => Movsxdq,
        Pmovzxbw Vpmovzxbw => Movzxbw,
        Pmovzxbd Vpmovzxbd => Movzxbd,
        Pmovzxbq Vpmovzxbq => Movzxbq,
        Pmovzxwd Vpmovzxwd => Movzxwd,
        Pmovzxwq Vpmovzxwq => Movzxwq,
        Pmovzxdq Vpmovzxdq => Movzxdq,
        Pshufd Vpshufd => Shufd,
        Pshuflw Vpshuflw Pshufw => Shuflw,
        Pshufhw Vpshufhw => Shufhw,
        Movddup Vmovddup => Unpcklqdq,
        Vpbroadcastb => Dupb,
        Vpbroadcastw => Dupw,
        Vpbroadcastd Vbroadcastss => Dupd,
        Vpbroadcastq Vbroadcastsd => Dupq,
        Vbroadcastf128 Vbroadcasti128 => Dup128,
        Vpermq Vpermpd => Permq,
        Sqrtps Vsqrtps => Sqrtps,
        Sqrtpd Vsqrtpd => Sqrtpd,
        Rcpps Vrcpps => Rcpps,
        Rsqrtps Vrsqrtps => Rsqrtps,
        Roundps Vroundps => Roundps,
        Roundpd Vroundpd => Roundpd,
        Cvtdq2ps Vcvtdq2ps => Cvtdq2ps,
        Cvtps2dq Vcvtps2dq => Cvtps2dq,
        Cvttps2dq Vcvttps2dq => Cvttps2dq,
        Cvtdq2pd Vcvtdq2pd => Cvtdq2pd,
        Cvtps2pd Vcvtps2pd => Cvtps2pd,
        Cvtpd2ps Vcvtpd2ps => Cvtpd2ps,
        Cvtpd2dq Vcvtpd2dq => Cvtpd2dq,
        Cvttpd2dq Vcvttpd2dq => Cvttpd2dq,
        Vcvtph2ps => Cvtph2ps,
        Aesimc Vaesimc => Aesimc,
        Aeskeygenassist Vaeskeygenassist => Aeskeygen,
        Pmovmskb Vpmovmskb => Movmskb,
        Movmskps Vmovmskps => Movmskps,
        Movmskpd Vmovmskpd => Movmskpd,
        Cvtss2si Vcvtss2si => Cvtss2si,
        Cvtsd2si Vcvtsd2si => Cvtsd2si,
        Cvttss2si Vcvttss2si => Cvttss2si,
        Cvttsd2si Vcvttsd2si => Cvttsd2si,
    }
    Flags {
        Ptest Vptest => Test,
        Vtestps => Testps,
        Vtestpd => Testpd,
        Comiss Vcomiss => Comiss,
        Comisd Vcomisd => Comisd,
        Ucomiss Vucomiss => Ucomiss,
        Ucomisd Vucomisd => Ucomisd,
        Pcmpistri Vpcmpistri => Pcmpistri,
        Pcmpistrm Vpcmpistrm => Pcmpistrm,
        Pcmpestri Vpcmpestri Pcmpestri64 Vpcmpestri64 => Pcmpestri,
        Pcmpestrm Vpcmpestrm Pcmpestrm64 Vpcmpestrm64 => Pcmpestrm,
    }
    Sum {
        Vpdpbusd => Dpbusd,
        Vpdpbusds => Dpbusds,
        Vpdpwssd => Dpwssd,
        Vpdpwssds => Dpwssds,
    }
}

macro_rules! fma_rules {
    ($($a:ident $b:ident $c:ident => $v:ident,)*) => {
        fn fma(m: M) -> Option<(VOp, i64)> {
            Some(match m {
                $(M::$a => (VOp::$v, 0), M::$b => (VOp::$v, 1), M::$c => (VOp::$v, 2),)*
                _ => return None,
            })
        }
    };
}
fma_rules! {
    Vfmadd132ps Vfmadd213ps Vfmadd231ps => Maddps,
    Vfmadd132pd Vfmadd213pd Vfmadd231pd => Maddpd,
    Vfmadd132ss Vfmadd213ss Vfmadd231ss => Maddss,
    Vfmadd132sd Vfmadd213sd Vfmadd231sd => Maddsd,
    Vfmsub132ps Vfmsub213ps Vfmsub231ps => Msubps,
    Vfmsub132pd Vfmsub213pd Vfmsub231pd => Msubpd,
    Vfmsub132ss Vfmsub213ss Vfmsub231ss => Msubss,
    Vfmsub132sd Vfmsub213sd Vfmsub231sd => Msubsd,
    Vfnmadd132ps Vfnmadd213ps Vfnmadd231ps => Nmaddps,
    Vfnmadd132pd Vfnmadd213pd Vfnmadd231pd => Nmaddpd,
    Vfnmadd132ss Vfnmadd213ss Vfnmadd231ss => Nmaddss,
    Vfnmadd132sd Vfnmadd213sd Vfnmadd231sd => Nmaddsd,
    Vfnmsub132ps Vfnmsub213ps Vfnmsub231ps => Nmsubps,
    Vfnmsub132pd Vfnmsub213pd Vfnmsub231pd => Nmsubpd,
    Vfnmsub132ss Vfnmsub213ss Vfnmsub231ss => Nmsubss,
    Vfnmsub132sd Vfnmsub213sd Vfnmsub231sd => Nmsubsd,
    Vfmaddsub132ps Vfmaddsub213ps Vfmaddsub231ps => Maddsubps,
    Vfmaddsub132pd Vfmaddsub213pd Vfmaddsub231pd => Maddsubpd,
    Vfmsubadd132ps Vfmsubadd213ps Vfmsubadd231ps => Msubaddps,
    Vfmsubadd132pd Vfmsubadd213pd Vfmsubadd231pd => Msubaddpd,
}

/// Instructions unknown to the emulated processor: other vendors, newer extensions, and all of AVX
/// if it is switched off.
pub fn missing(l: &Lifter, i: &Instruction) -> bool {
    let f = i.code().cpuid_features();
    if !crate::model::knows(l.feat, f) {
        return true;
    }
    if f.iter().any(|f| matches!(f, F::SSE4A | F::D3NOW | F::D3NOWEXT)) {
        return l.feat == 0 && l.mode & crate::arch::mode::KERNEL == 0
            || matches!(i.mnemonic(), M::Pfrcpv | M::Pfrsqrtv);
    }
    match i.code().encoding() {
        EncodingKind::Legacy => {}
        EncodingKind::VEX if l.avx || f.iter().any(|f| matches!(f, F::BMI1 | F::BMI2)) => {}
        EncodingKind::EVEX if l.avx512 => {}
        _ => return true,
    }
    f.iter().any(|f| {
        if l.avx512 && matches!(f, F::AVX512F | F::AVX512BW | F::AVX512DQ | F::AVX_IFMA) {
            return false;
        }
        matches!(
            f,
            F::CYRIX_D3NOW
                | F::XOP
                | F::FMA4
                | F::TBM
                | F::LWP
                | F::AVX512F
                | F::AVX512BW
                | F::AVX512DQ
                | F::AVX512ER
                | F::AVX512PF
                | F::AVX512_4FMAPS
                | F::AVX512_4VNNIW
                | F::KNC
                | F::AMX_TILE
                | F::AMX_INT8
                | F::AMX_BF16
                | F::AMX_FP16
                | F::AMX_COMPLEX
                | F::AVX_IFMA
                | F::AVX_NE_CONVERT
                | F::AVX_VNNI_INT8
                | F::AVX_VNNI_INT16
                | F::SHA512
                | F::SM3
                | F::SM4
                | F::KL
                | F::AESKLE
                | F::WIDE_KL
                | F::CMPCCXADD
                | F::RAO_INT
                | F::MSRLIST
                | F::TSXLDTRK
                | F::MPX
                | F::UINTR
                | F::PADLOCK_ACE
                | F::PADLOCK_PHE
                | F::PADLOCK_PMM
                | F::PADLOCK_RNG
                | F::PADLOCK_GMI
                | F::PADLOCK_UNDOC
                | F::CYRIX_SMM
                | F::CYRIX_SMINT
                | F::CYRIX_SMINT_0F7E
                | F::CYRIX_SHR
                | F::CYRIX_DDI
                | F::CYRIX_DMI
                | F::CENTAUR_AIS
                | F::INVLPGB
                | F::SEV_ES
                | F::SEV_SNP
                | F::RMPQUERY
                | F::MCOMMIT
                | F::RDPRU
                | F::SKINIT
                | F::SMX
                | F::WRMSRNS
                | F::TDX
                | F::TSE
                | F::FRED
                | F::LKGS
                | F::CL1INVMB
                | F::UDBG
                | F::HRESET
                | F::PCONFIG
        )
    })
}

fn vex(i: &Instruction) -> bool {
    i.code().encoding() != EncodingKind::Legacy
}

/// The slot of a vector register; XMM16 and the ones after it are behind the temporaries.
fn num(r: Register) -> u8 {
    let n = r.number() as u8;
    if n < 16 {
        n
    } else {
        n - 16 + V16
    }
}

fn size(i: &Instruction) -> u8 {
    if vex(i) && i.code().op_code().l() == 1 {
        32
    } else {
        16
    }
}

fn is_imm(i: &Instruction, n: u32) -> bool {
    n < i.op_count() && matches!(i.op_kind(n), OpKind::Immediate8)
}

fn is_mm(i: &Instruction, n: u32) -> bool {
    n < i.op_count() && i.op_kind(n) == OpKind::Register && i.op_register(n).is_mm()
}

fn aligned(i: &Instruction, sz: u8) -> bool {
    use M::*;
    let m = i.mnemonic();
    if vex(i) {
        return matches!(
            m,
            Vmovaps | Vmovapd | Vmovdqa | Vmovdqa32 | Vmovdqa64 | Vmovntps | Vmovntpd | Vmovntdq | Vmovntdqa
        );
    }
    let free = matches!(
        m,
        Movups | Movupd | Movdqu | Lddqu | Pcmpistri | Pcmpistrm | Pcmpestri | Pcmpestrm | Pcmpestri64 | Pcmpestrm64
    );
    sz == 16 && !free
}

const V1: u8 = V0 + 1;
const V2: u8 = V0 + 2;

impl Lifter {
    fn vop(&mut self, v: VOp, sz: u8, vex: bool, d: u8, [a, b, c]: [u8; 3], imm: i64) {
        let o = self.op(K::V, sz, d, a, b);
        (o.v, o.c, o.fl, o.imm) = (v as u16, c, vex as u8, imm);
    }

    fn tmp(&mut self, v: VOp, d: u8, a: u8, b: u8, imm: i64) {
        self.vop(v, 16, true, d, [a, b, a], imm)
    }

    fn vaddr(&mut self, i: &Instruction) -> (u8, u8, i64) {
        let a = self.addr(i);
        if a.c == 0 && !a.cut {
            return (a.a, a.b, a.imm);
        }
        let o = self.op(K::Lea, 8, TA, a.a, a.b);
        (o.c, o.im, o.imm) = (a.c, a.cut, a.imm);
        (TA, ZERO, 0)
    }

    fn vload(&mut self, i: &Instruction, sz: u8, d: u8, vex: bool) {
        let (a, b, imm) = self.vaddr(i);
        let o = self.op(K::VLoad, 16.max(sz), d, a, b);
        (o.c, o.imm, o.fl, o.im) = (sz, imm, vex as u8, aligned(i, sz));
    }

    fn vstore(&mut self, i: &Instruction, sz: u8, v: u8) {
        let (a, b, imm) = self.vaddr(i);
        let o = self.op(K::VStore, 16.max(sz), v, a, b);
        (o.c, o.imm, o.im) = (sz, imm, aligned(i, sz));
    }

    fn vget(&mut self, i: &Instruction, n: u32, t: u8) -> u8 {
        if i.op_kind(n) == OpKind::Memory {
            self.vload(i, i.memory_size().size() as u8, t, true);
            return t;
        }
        let r = i.op_register(n);
        if r.is_mm() {
            self.tmp(VOp::Mmget, t, num(r), 0, 0);
            return t;
        }
        num(r)
    }

    fn vmove(&mut self, i: &Instruction, sz: u8) {
        let x = vex(i);
        if i.op0_kind() == OpKind::Memory {
            let v = self.vget(i, 1, V0);
            return self.vstore(i, sz, v);
        }
        let d = num(i.op0_register());
        if i.op1_kind() == OpKind::Memory {
            return self.vload(i, sz, d, x);
        }
        let a = self.vget(i, 1, V0);
        match sz {
            16 | 32 => self.vop(VOp::Mov, sz, x, d, [a; 3], 0),
            _ => {
                let b = self.vget(i, i.op_count() - 1, V0);
                let a = if i.op_count() == 3 { a } else { d };
                self.vop(if sz == 4 { VOp::Movss } else { VOp::Movsd }, 16, x, d, [a, b, a], 0)
            }
        }
    }

    fn vmove_low(&mut self, i: &Instruction, sz: u8) {
        let x = vex(i);
        let (from, to) = if sz == 4 { (VOp::Fromd, VOp::Pextrd) } else { (VOp::Fromq, VOp::Pextrq) };
        if i.op0_kind() == OpKind::Memory {
            let v = self.vget(i, 1, V0);
            return self.vstore(i, sz, v);
        }
        let r = i.op0_register();
        if r.is_gpr() {
            let v = self.vget(i, 1, V0);
            return self.vop(to, 16, true, gpr(r), [v; 3], 0);
        }
        let d = if r.is_mm() { V1 } else { num(r) };
        let clear = x || r.is_mm();
        match i.op1_kind() {
            OpKind::Memory => self.vload(i, sz, d, clear),
            _ if i.op1_register().is_gpr() => {
                let g = gpr(i.op1_register());
                self.vop(from, 16, clear, d, [V0, g, V0], 0)
            }
            _ => {
                let v = self.vget(i, 1, V0);
                self.vop(VOp::Movq, 16, clear, d, [v; 3], 0)
            }
        }
        if r.is_mm() {
            self.mm_put(i, V1)
        }
    }

    fn vmove_half(&mut self, i: &Instruction, high: bool) {
        if i.op0_kind() == OpKind::Memory {
            let mut v = num(i.op1_register());
            if high {
                self.tmp(VOp::Srldq, V0, v, v, 8);
                v = V0
            }
            return self.vstore(i, 8, v);
        }
        let a = num(i.op_register(i.op_count() - 2));
        self.vload(i, 8, V0, true);
        let v = if high { VOp::Unpcklqdq } else { VOp::Movsd };
        self.vop(v, 16, vex(i), num(i.op0_register()), [a, V0, a], 0)
    }

    fn vextract(&mut self, i: &Instruction, v: VOp, sz: u8) {
        let a = self.vget(i, 1, V0);
        let imm = i.immediate8() as i64 & if is_mm(i, 1) { 3 } else { 15 };
        let to_mem = i.op0_kind() == OpKind::Memory;
        let d = if to_mem { T0 } else { gpr(i.op0_register()) };
        self.vop(v, 16, true, d, [a; 3], imm);
        if to_mem {
            let at = self.addr(i);
            self.store(at, sz, T0)
        }
    }

    fn vresult(&mut self, i: &Instruction, v: VOp, imm: i64, sz: u8) {
        let a = num(i.op1_register());
        if i.op0_kind() == OpKind::Memory {
            self.vop(v, size(i), true, V0, [a; 3], imm);
            self.vstore(i, sz, V0)
        } else {
            self.vop(v, size(i), true, num(i.op0_register()), [a; 3], imm)
        }
    }

    fn work(&mut self, i: &Instruction, w: Work, sz: u8, d: u8, at: u8, [b, c]: [u8; 2]) {
        let o = self.help(Help::VMem, sz, d, at, b, w.pack());
        (o.c, o.fl) = (c, vex(i) as u8);
    }

    fn masked(&mut self, i: &Instruction, elem: u8) {
        let store = i.op0_kind() == OpKind::Memory;
        let at = self.addr_reg(i);
        let m = num(i.op1_register());
        let r = if store { i.op2_register() } else { i.op0_register() }.number() as u8;
        let kind = if store { Kind::Store } else { Kind::Load };
        let w = Work { kind, elem, index: 0, scale: 0, cut: false, seg: ZERO };
        self.work(i, w, size(i), r, at, [m, m])
    }

    fn masked_bytes(&mut self, i: &Instruction) {
        let v = self.vget(i, 1, V0);
        let m = self.vget(i, 2, V1);
        let sz = match i.op0_kind() {
            OpKind::MemorySegDI => 2,
            OpKind::MemorySegEDI => 4,
            _ => 8,
        };
        self.op(K::Mov, sz, T0, RDI, ZERO);
        let seg = self.seg(i.memory_segment());
        let cut = self.bits != 64;
        self.op(K::Lea, 8, T0, T0, seg).im = cut;
        let w = Work { kind: Kind::Store, elem: 1, index: 0, scale: 0, cut: false, seg: ZERO };
        self.work(i, w, if is_mm(i, 1) { 8 } else { 16 }, v, T0, [m, m])
    }

    fn gather(&mut self, i: &Instruction, elem: u8, index: u8) -> bool {
        let r = |r: Register| num(r);
        let (d, x, m) = (r(i.op0_register()), r(i.memory_index()), r(i.op2_register()));
        if d == x || d == m || x == m {
            return false;
        }
        let seg = self.seg(i.memory_segment());
        let base = i.memory_base();
        let cut = self.bits != 64 || base.size() == 4 || base == Register::None && i.memory_displ_size() == 4;
        let b = if base == Register::None { ZERO } else { gpr(base) };
        self.op(K::Lea, 8, T0, b, ZERO).imm = i.memory_displacement64() as i64;
        let scale = i.memory_index_scale().trailing_zeros() as u8;
        let w = Work { kind: Kind::Gather, elem, index, scale, cut, seg };
        self.work(i, w, size(i), d, T0, [m, x]);
        true
    }

    fn mm_put(&mut self, i: &Instruction, v: u8) {
        self.tmp(VOp::Mmput, num(i.op0_register()), v, v, 0)
    }

    fn mmx(&mut self, i: &Instruction) -> bool {
        use VOp::*;
        self.tmp(Mmcheck, V0, V0, V0, 0);
        let m = i.mnemonic();
        // a faulting load leaves the x87 state unchanged
        let load = (1..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory);
        let store = i.op0_kind() == OpKind::Memory;
        if !load && !matches!(m, M::Emms | M::Femms) {
            self.tmp(if store { Mmtop } else { Mmstate }, 0, V0, V0, 0)
        }
        match m {
            M::Emms | M::Femms => {
                self.tmp(Emms, 0, V0, V0, 0);
                return true;
            }
            M::Movd => self.vmove_low(i, 4),
            M::Movq | M::Movntq => self.vmove_low(i, 8),
            M::Movq2dq => {
                let v = self.vget(i, 1, V0);
                self.vop(Movq, 16, false, num(i.op0_register()), [v; 3], 0)
            }
            M::Movdq2q => {
                let v = num(i.op1_register());
                self.mm_put(i, v)
            }
            M::Maskmovq => self.masked_bytes(i),
            M::Pextrw => self.vextract(i, Pextrw, 2),
            M::Cvtps2pi | M::Cvttps2pi => {
                let v = self.vget(i, 1, V0);
                self.tmp(Mmstate, 0, V0, V0, 0);
                self.tmp(Movq, V0, v, v, 0);
                self.tmp(if m == M::Cvtps2pi { Cvtps2dq } else { Cvttps2dq }, V1, V0, V0, 0);
                self.mm_put(i, V1)
            }
            M::Cvtpd2pi | M::Cvttpd2pi => {
                let v = self.vget(i, 1, V0);
                self.tmp(Mmstate, 0, V0, V0, 0);
                self.tmp(if m == M::Cvtpd2pi { Cvtpd2dq } else { Cvttpd2dq }, V1, v, v, 0);
                self.mm_put(i, V1)
            }
            M::Cvtpi2ps | M::Cvtpi2pd => self.from_mm(i),
            M::Pinsrw => {
                self.vget(i, 0, V0);
                let g = self.get(i, 1, 2, T0);
                self.tmp(Pinsrw, V1, V0, g, i.immediate8() as i64 & 3);
                self.mm_put(i, V1)
            }
            _ if i.code().encoding() == EncodingKind::D3NOW => {
                self.vget(i, 0, V0);
                self.vget(i, 1, V1);
                self.tmp(Now, V2, V0, V1, i.code().op_code().op_code() as i64);
                self.mm_put(i, V2)
            }
            _ => {
                let Some((shape, v)) = rule(m) else { return false };
                let imm = if is_imm(i, i.op_count() - 1) { i.immediate(i.op_count() - 1) as u8 as i64 } else { 0 };
                if shape == Shape::One {
                    let a = self.vget(i, 1, V0);
                    if v == Movmskb {
                        self.tmp(v, gpr(i.op0_register()), a, a, 0)
                    } else {
                        self.tmp(v, V2, a, a, imm);
                        self.mm_put(i, V2)
                    }
                    return true;
                }
                self.vget(i, 0, V0);
                if is_imm(i, 1) {
                    self.tmp(by_imm(v), V2, V0, V0, imm)
                } else {
                    self.vget(i, 1, V1);
                    let (pair, high) = match v {
                        Unpckhbw => (None, Some(Unpcklbw)),
                        Unpckhwd => (None, Some(Unpcklwd)),
                        Unpckhdq => (None, Some(Unpckldq)),
                        Packsswb | Packssdw | Packuswb | Haddw | Haddd | Haddsw | Hsubw | Hsubd | Hsubsw => {
                            (Some([V0, V1]), None)
                        }
                        Alignr => (Some([V1, V0]), None),
                        Shufb => (Some([V0, V0]), None),
                        _ => (None, None),
                    };
                    if let Some(low) = high {
                        self.tmp(low, V2, V0, V1, 0);
                        self.tmp(Srldq, V2, V2, V2, 8);
                    } else if let Some([a, b]) = pair {
                        self.tmp(Unpcklqdq, V0, a, b, 0);
                        match v {
                            Alignr => self.tmp(Srldq, V2, V0, V0, imm),
                            Shufb => self.tmp(Shufb, V2, V0, V1, 0),
                            _ => self.tmp(v, V2, V0, V0, 0),
                        }
                    } else {
                        self.tmp(v, V2, V0, V1, imm)
                    }
                }
                self.mm_put(i, V2);
            }
        }
        if store {
            self.tmp(Mmstate, 0, V0, V0, 0)
        }
        true
    }

    fn from_mm(&mut self, i: &Instruction) {
        let v = self.vget(i, 1, V0);
        let d = num(i.op0_register());
        if i.mnemonic() == M::Cvtpi2pd {
            self.vop(VOp::Cvtdq2pd, 16, false, d, [v; 3], 0)
        } else {
            self.tmp(VOp::Cvtdq2ps, V1, v, v, 0);
            self.vop(VOp::Movsd, 16, false, d, [d, V1, d], 0)
        }
    }

    fn by_rule(&mut self, i: &Instruction, shape: Shape, v: VOp) {
        let (x, sz, n) = (vex(i), size(i), i.op_count());
        let first = if x && shape != Shape::One && shape != Shape::Flags { 1 } else { 0 };
        let imm = if is_imm(i, n - 1) { i.immediate(n - 1) as u8 as i64 } else { 0 };
        match shape {
            Shape::Two => {
                let d = num(i.op0_register());
                let a = num(i.op_register(first));
                if is_imm(i, first + 1) {
                    return self.vop(by_imm(v), sz, x, d, [a; 3], imm);
                }
                if v.info().gpr_b {
                    let w = width(i, first + 1);
                    let from = if i.op_kind(first + 1) == OpKind::Memory { w } else { w.min(8) };
                    let b = self.get(i, first + 1, from, T0);
                    return self.vop(if w == 8 { wide(v) } else { v }, sz, x, d, [a, b, a], imm);
                }
                let imm = match v {
                    VOp::Cmpps | VOp::Cmppd | VOp::Cmpss | VOp::Cmpsd if !x => imm & 7,
                    // INSERTPS from memory ignores the source element
                    VOp::Insertps if i.op_kind(first + 1) == OpKind::Memory => imm & 0x3f,
                    _ => imm,
                };
                let b = self.vget(i, first + 1, V0);
                let c = match v {
                    VOp::Blendvb | VOp::Blendvps | VOp::Blendvpd if x => num(i.op3_register()),
                    VOp::Blendvb | VOp::Blendvps | VOp::Blendvpd | VOp::Sha256rnds2 => 0,
                    _ => a,
                };
                self.vop(v, sz, x, d, [a, b, c], imm)
            }
            Shape::One => {
                let a = self.vget(i, 1, V0);
                let r = i.op0_register();
                if v.info().to_gpr {
                    let v = if v.info().fp && r.size() == 8 { wide(v) } else { v };
                    return self.vop(v, sz, true, gpr(r), [a; 3], 0);
                }
                self.vop(v, sz, x, num(r), [a; 3], imm)
            }
            Shape::Flags => {
                let a = num(i.op0_register());
                let b = self.vget(i, 1, V0);
                let wide = matches!(i.mnemonic(), M::Pcmpestri64 | M::Pcmpestrm64 | M::Vpcmpestri64 | M::Vpcmpestrm64);
                let (d, imm) = match v {
                    VOp::Pcmpistri | VOp::Pcmpestri => (RCX, imm | if wide { WIDE } else { 0 }),
                    VOp::Pcmpistrm | VOp::Pcmpestrm => (0, imm | if wide { WIDE } else { 0 }),
                    _ => (a, 0),
                };
                self.vop(v, sz, x, d, [a, b, a], imm)
            }
            Shape::Sum => {
                let d = num(i.op0_register());
                let b = self.vget(i, 2, V0);
                self.vop(v, sz, x, d, [num(i.op1_register()), b, d], 0)
            }
        }
    }
}

fn by_imm(v: VOp) -> VOp {
    match v {
        VOp::Sllw => VOp::Sllwi,
        VOp::Slld => VOp::Slldi,
        VOp::Sllq => VOp::Sllqi,
        VOp::Srlw => VOp::Srlwi,
        VOp::Srld => VOp::Srldi,
        VOp::Srlq => VOp::Srlqi,
        VOp::Sraw => VOp::Srawi,
        VOp::Srad => VOp::Sradi,
        v => v,
    }
}

fn wide(v: VOp) -> VOp {
    match v {
        VOp::Cvtsi2ss => VOp::Cvtsi2ssq,
        VOp::Cvtsi2sd => VOp::Cvtsi2sdq,
        VOp::Cvtss2si => VOp::Cvtss2siq,
        VOp::Cvtsd2si => VOp::Cvtsd2siq,
        VOp::Cvttss2si => VOp::Cvttss2siq,
        VOp::Cvttsd2si => VOp::Cvttsd2siq,
        v => v,
    }
}

pub fn lift(l: &mut Lifter, i: &Instruction) -> Option<Done> {
    let kind = i.code().encoding();
    if !l.avx512 || kind == EncodingKind::Legacy {
        return older(l, i);
    }
    let from = l.ops.len();
    let done = evex::lift(l, i);
    if done.is_some() || kind == EncodingKind::EVEX {
        return done;
    }
    let done = older(l, i);
    l.clear_written(from);
    done
}

fn older(l: &mut Lifter, i: &Instruction) -> Option<Done> {
    let m = i.mnemonic();
    if matches!(m, M::Emms | M::Femms) || (0..i.op_count()).any(|n| is_mm(i, n)) {
        return l.mmx(i).then_some(Done::Next);
    }
    let sz = size(i);
    match m {
        M::Movaps
        | M::Movapd
        | M::Movdqa
        | M::Movups
        | M::Movupd
        | M::Movdqu
        | M::Lddqu
        | M::Movntdqa
        | M::Movntps
        | M::Movntpd
        | M::Movntdq
        | M::Vmovaps
        | M::Vmovapd
        | M::Vmovdqa
        | M::Vmovups
        | M::Vmovupd
        | M::Vmovdqu
        | M::Vlddqu
        | M::Vmovntdqa
        | M::Vmovntps
        | M::Vmovntpd
        | M::Vmovntdq => l.vmove(i, sz),
        M::Movss | M::Vmovss | M::Movntss => l.vmove(i, 4),
        M::Movsd | M::Vmovsd | M::Movntsd => l.vmove(i, 8),
        M::Extrq | M::Insertq => {
            let d = num(i.op0_register());
            let b = if i.op_kind(1) == OpKind::Register { num(i.op_register(1)) } else { d };
            let imm = if i.op_count() > 2 {
                1 << 16 | i.immediate8() as i64 & 63 | (i.immediate8_2nd() as i64 & 63) << 8
            } else {
                0
            };
            l.vop(if m == M::Extrq { VOp::Extrq } else { VOp::Insertq }, 16, false, d, [d, b, d], imm)
        }
        M::Movd | M::Vmovd => l.vmove_low(i, 4),
        M::Movq | M::Vmovq => l.vmove_low(i, 8),
        M::Movlps | M::Movlpd | M::Vmovlps | M::Vmovlpd => l.vmove_half(i, false),
        M::Movhps | M::Movhpd | M::Vmovhps | M::Vmovhpd => l.vmove_half(i, true),
        M::Pextrb | M::Vpextrb => l.vextract(i, VOp::Pextrb, 1),
        M::Pextrw | M::Vpextrw => l.vextract(i, VOp::Pextrw, 2),
        M::Pextrd | M::Vpextrd | M::Extractps | M::Vextractps => l.vextract(i, VOp::Pextrd, 4),
        M::Pextrq | M::Vpextrq => l.vextract(i, VOp::Pextrq, 8),
        M::Movshdup | M::Vmovshdup | M::Movsldup | M::Vmovsldup => {
            let a = l.vget(i, 1, V0);
            let imm = if matches!(m, M::Movshdup | M::Vmovshdup) { 0xf5 } else { 0xa0 };
            l.vop(VOp::Shufd, sz, vex(i), num(i.op0_register()), [a; 3], imm)
        }
        M::Vextractf128 | M::Vextracti128 => l.vresult(i, VOp::Perm128, i.immediate8() as i64 & 1 | 0x80, 16),
        M::Vcvtps2ph => l.vresult(i, VOp::Cvtps2ph, i.immediate8() as i64, sz / 2),
        M::Vinsertf128 | M::Vinserti128 => {
            let (d, a) = (num(i.op0_register()), num(i.op1_register()));
            let b = l.vget(i, 2, V0);
            l.vop(VOp::Perm128, sz, true, d, [a, b, a], if i.immediate8() & 1 == 0 { 0x12 } else { 0x20 })
        }
        M::Vpermilps | M::Vpermilpd if is_imm(i, 2) => {
            let a = l.vget(i, 1, V0);
            let v = if m == M::Vpermilps { VOp::Shufd } else { VOp::Shufpd };
            l.vop(v, sz, true, num(i.op0_register()), [a; 3], i.immediate8() as i64)
        }
        M::Vmaskmovps | M::Vpmaskmovd => l.masked(i, 4),
        M::Vmaskmovpd | M::Vpmaskmovq => l.masked(i, 8),
        M::Maskmovdqu | M::Vmaskmovdqu => l.masked_bytes(i),
        M::Cvtpi2ps | M::Cvtpi2pd => l.from_mm(i),
        M::Vgatherdps
        | M::Vgatherdpd
        | M::Vgatherqps
        | M::Vgatherqpd
        | M::Vpgatherdd
        | M::Vpgatherdq
        | M::Vpgatherqd
        | M::Vpgatherqq => {
            let elem = if matches!(m, M::Vgatherdps | M::Vgatherqps | M::Vpgatherdd | M::Vpgatherqd) { 4 } else { 8 };
            let index = if matches!(m, M::Vgatherdps | M::Vgatherdpd | M::Vpgatherdd | M::Vpgatherdq) { 4 } else { 8 };
            if !l.gather(i, elem, index) {
                l.raise(1);
                return Some(Done::Break);
            }
        }
        _ => {
            if let Some((v, form)) = fma(m) {
                let (d, b) = (num(i.op0_register()), num(i.op1_register()));
                let c = l.vget(i, 2, V0);
                l.vop(v, sz, true, d, [d, b, c], form);
                return Some(Done::Next);
            }
            let (shape, v) = rule(m)?;
            l.by_rule(i, shape, v)
        }
    }
    Some(Done::Next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::{R, W, X};
    use crate::{Cpu, Exit, Fault, Mem};
    use iced_x86::{Code, CpuidFeature};

    #[test]
    fn without_avx_nothing_of_it_is_known() {
        let l = Lifter {
            ops: vec![],
            bits: 64,
            raw: [0; super::RAW],
            avx: false,
            avx512: false,
            mode: 0,
            feat: 0,
            slot: false,
        };
        for code in Code::values().filter(|c| c.encoding() != EncodingKind::Legacy) {
            let mut i = Instruction::default();
            i.set_code(code);
            let bmi = code.cpuid_features().iter().any(|f| matches!(f, CpuidFeature::BMI1 | CpuidFeature::BMI2));
            assert_eq!(missing(&l, &i), !bmi, "{code:?}")
        }
        let run = |avx: bool, code: &[u8]| {
            let mut m = Mem::new();
            m.map_zero(0x1000, 0x1000, R | W | X);
            let mut c = Cpu::new(m);
            c.profile.avx = avx;
            c.poke(0x1000, code);
            c.regs.pc = 0x1000;
            c.run(1)
        };
        let (vpxor, andn, evex) =
            ([0xc5, 0xf9, 0xef, 0xc0], [0xc4, 0xe2, 0x78, 0xf2, 0xc0], [0x62, 0xf1, 0x7d, 0x48, 0xef, 0xc0]);
        assert_eq!(run(true, &vpxor), Exit::Limit);
        assert_eq!(run(false, &vpxor), Exit::Fault(Fault::Invalid));
        assert_eq!(run(false, &andn), Exit::Limit);
        assert_eq!(run(true, &evex), Exit::Fault(Fault::Invalid));
    }
}
