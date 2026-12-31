//! AVX-512: instructions with an EVEX prefix and those on mask registers. What has a VEX form takes
//! its operation from the table of those; the table here holds the others.

use super::*;
use crate::arch::{WIDE, WIDE_MEM};
use crate::cpu::ALL;
use crate::vec::wide::{Form, Order, Own, Reach, Way, What};
use iced_x86::RoundingControl;

macro_rules! own_rules {
    ($($name:ident $n:literal $s:literal: $($m:ident)+;)*) => {
        /// The operation, and the bytes of a lane of the result and of the last source. 0 stands for
        /// the element of the memory operand.
        fn own(m: M) -> Option<(Own, u8, u8)> {
            Some(match m {
                $($(M::$m)|+ => (Own::$name, $n, $s),)*
                _ => return None,
            })
        }
    };
}
own_rules! {
    Mins 0 0: Vpminsq;
    Maxs 0 0: Vpmaxsq;
    Minu 0 0: Vpminuq;
    Maxu 0 0: Vpmaxuq;
    Abs 0 0: Vpabsq;
    Mul 0 0: Vpmullq;
    Shl 0 0: Vpsllvw;
    Shr 0 0: Vpsrlvw;
    Sar 0 0: Vpsravw Vpsravq;
    Rol 0 0: Vprolvd Vprolvq;
    Ror 0 0: Vprorvd Vprorvq;
    Roli 0 0: Vprold Vprolq;
    Rori 0 0: Vprord Vprorq;
    Shld 0 0: Vpshldw Vpshldd Vpshldq;
    Shrd 0 0: Vpshrdw Vpshrdd Vpshrdq;
    Shldv 0 0: Vpshldvw Vpshldvd Vpshldvq;
    Shrdv 0 0: Vpshrdvw Vpshrdvd Vpshrdvq;
    Lzcnt 0 0: Vplzcntd Vplzcntq;
    Popcnt 0 0: Vpopcntb Vpopcntw Vpopcntd Vpopcntq;
    Ternlog 0 0: Vpternlogd Vpternlogq;
    Testm 0 0: Vptestmb Vptestmw Vptestmd Vptestmq;
    Testnm 0 0: Vptestnmb Vptestnmw Vptestnmd Vptestnmq;
    Cmps 0 0: Vpcmpb Vpcmpw Vpcmpd Vpcmpq;
    Cmpu 0 0: Vpcmpub Vpcmpuw Vpcmpud Vpcmpuq;
    Madd52lo 8 8: Vpmadd52luq;
    Madd52hi 8 8: Vpmadd52huq;
    Conflict 0 0: Vpconflictd Vpconflictq;
    Perm 0 0: Vpermb Vpermw Vpermd Vpermps Vpermq Vpermpd;
    Permi 0 0: Vpermi2b Vpermi2w Vpermi2d Vpermi2q Vpermi2ps Vpermi2pd;
    Permt 0 0: Vpermt2b Vpermt2w Vpermt2d Vpermt2q Vpermt2ps Vpermt2pd;
    Align 0 0: Valignd Valignq;
    Quarters 4 4: Vshuff32x4 Vshufi32x4;
    Quarters 8 8: Vshuff64x2 Vshufi64x2;
    Insert16 4 4: Vinsertf32x4 Vinserti32x4;
    Insert16 8 8: Vinsertf64x2 Vinserti64x2;
    Insert32 4 4: Vinsertf32x8 Vinserti32x8;
    Insert32 8 8: Vinsertf64x4 Vinserti64x4;
    Extract16 4 4: Vextractf32x4 Vextracti32x4;
    Extract16 8 8: Vextractf64x2 Vextracti64x2;
    Extract32 4 4: Vextractf32x8 Vextracti32x8;
    Extract32 8 8: Vextractf64x4 Vextracti64x4;
    Compress 1 1: Vpcompressb;
    Compress 2 2: Vpcompressw;
    Compress 4 4: Vpcompressd Vcompressps;
    Compress 8 8: Vpcompressq Vcompresspd;
    Expand 1 1: Vpexpandb;
    Expand 2 2: Vpexpandw;
    Expand 4 4: Vpexpandd Vexpandps;
    Expand 8 8: Vpexpandq Vexpandpd;
    Spread 1 1: Vpmovm2b;
    Spread 2 2: Vpmovm2w;
    Spread 4 4: Vpmovm2d;
    Spread 8 8: Vpmovm2q;
    Multishift 1 1: Vpmultishiftqb;
    Pickbits 1 1: Vpshufbitqmb;
    Sums 2 2: Vdbpsadbw;
    Common 4 4: Vp2intersectd;
    Common 8 8: Vp2intersectq;
    Same 1 2: Vpmovwb;
    Same 1 4: Vpmovdb;
    Same 1 8: Vpmovqb;
    Same 2 4: Vpmovdw;
    Same 2 8: Vpmovqw;
    Same 4 8: Vpmovqd;
    Sats 1 2: Vpmovswb;
    Sats 1 4: Vpmovsdb;
    Sats 1 8: Vpmovsqb;
    Sats 2 4: Vpmovsdw;
    Sats 2 8: Vpmovsqw;
    Sats 4 8: Vpmovsqd;
    Satu 1 2: Vpmovuswb;
    Satu 1 4: Vpmovusdb;
    Satu 1 8: Vpmovusqb;
    Satu 2 4: Vpmovusdw;
    Satu 2 8: Vpmovusqw;
    Satu 4 8: Vpmovusqd;
    Brain 2 4: Vcvtneps2bf16;
    Brain2 2 2: Vcvtne2ps2bf16;
    Brainsum 4 4: Vdpbf16ps;
    Fadd 2 2: Vaddph Vaddsh;
    Fsub 2 2: Vsubph Vsubsh;
    Fmul 2 2: Vmulph Vmulsh;
    Fdiv 2 2: Vdivph Vdivsh;
    Fmin 2 2: Vminph Vminsh;
    Fmax 2 2: Vmaxph Vmaxsh;
    Fsqrt 2 2: Vsqrtph Vsqrtsh;
    Fcmp 2 2: Vcmpph Vcmpsh;
    Convert 2 4: Vcvtps2phx Vcvtss2sh;
    Convert 2 8: Vcvtpd2ph Vcvtsd2sh;
    Convert 4 2: Vcvtph2psx Vcvtsh2ss;
    Convert 8 2: Vcvtph2pd Vcvtsh2sd;
    Toint 2 2: Vcvtph2w;
    Toint 4 2: Vcvtph2dq;
    Toint 8 2: Vcvtph2qq;
    Toint 8 4: Vcvtps2qq;
    Toint 8 8: Vcvtpd2qq;
    Touint 2 2: Vcvtph2uw;
    Touint 4 2: Vcvtph2udq;
    Touint 8 2: Vcvtph2uqq;
    Touint 4 4: Vcvtps2udq;
    Touint 4 8: Vcvtpd2udq;
    Touint 8 4: Vcvtps2uqq;
    Touint 8 8: Vcvtpd2uqq;
    Cutint 2 2: Vcvttph2w;
    Cutint 4 2: Vcvttph2dq;
    Cutint 8 2: Vcvttph2qq;
    Cutint 8 4: Vcvttps2qq;
    Cutint 8 8: Vcvttpd2qq;
    Cutuint 2 2: Vcvttph2uw;
    Cutuint 4 2: Vcvttph2udq;
    Cutuint 8 2: Vcvttph2uqq;
    Cutuint 4 4: Vcvttps2udq;
    Cutuint 4 8: Vcvttpd2udq;
    Cutuint 8 4: Vcvttps2uqq;
    Cutuint 8 8: Vcvttpd2uqq;
    Fromint 2 2: Vcvtw2ph;
    Fromint 2 4: Vcvtdq2ph;
    Fromint 2 8: Vcvtqq2ph;
    Fromint 4 8: Vcvtqq2ps;
    Fromint 8 8: Vcvtqq2pd;
    Fromuint 2 2: Vcvtuw2ph;
    Fromuint 2 4: Vcvtudq2ph;
    Fromuint 2 8: Vcvtuqq2ph;
    Fromuint 4 4: Vcvtudq2ps;
    Fromuint 4 8: Vcvtuqq2ps;
    Fromuint 8 4: Vcvtudq2pd;
    Fromuint 8 8: Vcvtuqq2pd;
    Exponent 0 0: Vgetexpps Vgetexppd Vgetexpph Vgetexpss Vgetexpsd Vgetexpsh;
    Mantissa 0 0: Vgetmantps Vgetmantpd Vgetmantph Vgetmantss Vgetmantsd Vgetmantsh;
    Scale 0 0: Vscalefps Vscalefpd Vscalefph Vscalefss Vscalefsd Vscalefsh;
    Range 0 0: Vrangeps Vrangepd Vrangess Vrangesd;
    Reduce 0 0: Vreduceps Vreducepd Vreduceph Vreducess Vreducesd Vreducesh;
    Places 0 0: Vrndscaleps Vrndscalepd Vrndscaleph Vrndscaless Vrndscalesd Vrndscalesh;
    Fix 4 4: Vfixupimmps Vfixupimmss;
    Fix 8 8: Vfixupimmpd Vfixupimmsd;
    Class 0 0: Vfpclassps Vfpclasspd Vfpclassph Vfpclassss Vfpclasssd Vfpclasssh;
    Reciprocal 0 0: Vrcp14ps Vrcp14pd Vrcp14ss Vrcp14sd Vrcpph Vrcpsh;
    Rootrec 0 0: Vrsqrt14ps Vrsqrt14pd Vrsqrt14ss Vrsqrt14sd Vrsqrtph Vrsqrtsh;
    Cmul 4 4: Vfmulcph Vfmulcsh;
    Cmulc 4 4: Vfcmulcph Vfcmulcsh;
    Cmadd 4 4: Vfmaddcph Vfmaddcsh;
    Cmaddc 4 4: Vfcmaddcph Vfcmaddcsh;
}

/// Multiply-add in half precision: kind of `vec::fma` and form.
fn half_fma(m: M) -> Option<u8> {
    macro_rules! list {
        ($($kind:literal: $a:ident $b:ident $c:ident;)*) => {
            match m {
                $(M::$a => $kind << 2, M::$b => $kind << 2 | 1, M::$c => $kind << 2 | 2,)*
                _ => return None,
            }
        };
    }
    Some(list! {
        0: Vfmadd132ph Vfmadd213ph Vfmadd231ph;
        0: Vfmadd132sh Vfmadd213sh Vfmadd231sh;
        1: Vfmsub132ph Vfmsub213ph Vfmsub231ph;
        1: Vfmsub132sh Vfmsub213sh Vfmsub231sh;
        2: Vfnmadd132ph Vfnmadd213ph Vfnmadd231ph;
        2: Vfnmadd132sh Vfnmadd213sh Vfnmadd231sh;
        3: Vfnmsub132ph Vfnmsub213ph Vfnmsub231ph;
        3: Vfnmsub132sh Vfnmsub213sh Vfnmsub231sh;
        4: Vfmaddsub132ph Vfmaddsub213ph Vfmaddsub231ph;
        5: Vfmsubadd132ph Vfmsubadd213ph Vfmsubadd231ph;
    })
}

/// Conversions to a general register: operation and bytes of the source.
fn to_number(m: M) -> Option<(Own, u8)> {
    use M::*;
    Some(match m {
        Vcvtsh2si => (Own::Toint, 2),
        Vcvtss2si => (Own::Toint, 4),
        Vcvtsd2si => (Own::Toint, 8),
        Vcvtsh2usi => (Own::Touint, 2),
        Vcvtss2usi => (Own::Touint, 4),
        Vcvtsd2usi => (Own::Touint, 8),
        Vcvttsh2si => (Own::Cutint, 2),
        Vcvttss2si => (Own::Cutint, 4),
        Vcvttsd2si => (Own::Cutint, 8),
        Vcvttsh2usi => (Own::Cutuint, 2),
        Vcvttss2usi => (Own::Cutuint, 4),
        Vcvttsd2usi => (Own::Cutuint, 8),
        _ => return None,
    })
}

/// Lanes of the result and of the last source of an operation that also has a VEX form, if they
/// differ from the element of the memory operand.
fn widths(v: VOp) -> Option<(u8, u8)> {
    use VOp::*;
    Some(match v {
        Packsswb | Packuswb | Gfaffine | Gfaffineinv => (1, 1),
        Packssdw | Packusdw | Maddubsw | Sllw | Srlw | Sraw => (2, 2),
        Maddwd | Dpbusd | Dpbusds | Dpwssd | Dpwssds | Slld | Srld | Srad => (4, 4),
        Muludq | Muldq | Sllq | Srlq | Sadbw | Aesenc | Aesenclast | Aesdec | Aesdeclast | Clmul => (8, 8),
        Slldq | Srldq => (8, 8),
        Movsxbw | Movzxbw => (2, 1),
        Movsxbd | Movzxbd => (4, 1),
        Movsxbq | Movzxbq => (8, 1),
        Movsxwd | Movzxwd => (4, 2),
        Movsxwq | Movzxwq => (8, 2),
        Movsxdq | Movzxdq => (8, 4),
        Cvtps2pd | Cvtdq2pd | Cvtss2sd => (8, 4),
        Cvtpd2ps | Cvtpd2dq | Cvttpd2dq | Cvtsd2ss => (4, 8),
        Cvtph2ps => (4, 2),
        Cvtps2ph => (2, 4),
        _ => return None,
    })
}

/// Whether memory is read completely although a mask leaves lanes out.
fn reads_all(m: M) -> bool {
    use M::*;
    matches!(
        m,
        Valignd
            | Valignq
            | Vpacksswb
            | Vpackssdw
            | Vpackuswb
            | Vpackusdw
            | Vpunpcklbw
            | Vpunpcklwd
            | Vpunpckldq
            | Vpunpcklqdq
            | Vpunpckhbw
            | Vpunpckhwd
            | Vpunpckhdq
            | Vpunpckhqdq
            | Vunpcklps
            | Vunpcklpd
            | Vunpckhps
            | Vunpckhpd
            | Vpermb
            | Vpermw
            | Vpermd
            | Vpermq
            | Vpermps
            | Vpermpd
            | Vpermilps
            | Vpermilpd
            | Vpermi2b
            | Vpermi2w
            | Vpermi2d
            | Vpermi2q
            | Vpermi2ps
            | Vpermi2pd
            | Vpermt2b
            | Vpermt2w
            | Vpermt2d
            | Vpermt2q
            | Vpermt2ps
            | Vpermt2pd
            | Vpconflictd
            | Vpconflictq
            | Vpmultishiftqb
            | Vpshufb
            | Vpshufd
            | Vpshufhw
            | Vpshuflw
            | Vshufps
            | Vshufpd
            | Vshuff32x4
            | Vshuff64x2
            | Vshufi32x4
            | Vshufi64x2
            | Vdbpsadbw
            | Vpalignr
            | Vpmaddubsw
            | Vpmaddwd
            | Vpsadbw
            | Vpslldq
            | Vpsrldq
            | Vmovddup
            | Vmovshdup
            | Vmovsldup
            | Vinsertf32x4
            | Vinsertf32x8
            | Vinsertf64x2
            | Vinsertf64x4
            | Vinserti32x4
            | Vinserti32x8
            | Vinserti64x2
            | Vinserti64x4
            | Vp2intersectd
            | Vp2intersectq
            | Vcvtne2ps2bf16
            | Vgf2p8affineqb
            | Vgf2p8affineinvqb
            | Vpclmulqdq
            | Vaesenc
            | Vaesenclast
            | Vaesdec
            | Vaesdeclast
    )
}

fn length(i: &Instruction) -> u8 {
    match i.code().op_code().l() {
        0 => 16,
        1 => 32,
        _ => 64,
    }
}

fn mask_number(r: Register) -> u8 {
    K0 + r.number() as u8
}

/// The slot of the mask register, `None` if all lanes are active.
fn mask_of(i: &Instruction) -> Option<u8> {
    let r = i.op_mask();
    (r != Register::None).then(|| mask_number(r))
}

impl Lifter {
    fn wide(&mut self, f: Form, size: u8, [d, a, b, c]: [u8; 4], how: [u8; 4]) {
        let o = self.op(K::Fn, size, d, a, b);
        (o.v, o.c, o.imm, o.im) = (WIDE, c, f.pack(), f.can_fault());
        o.fl = arg::of(how[0], how[1], how[2], how[3])
    }

    /// Zeroes the upper half of a register whose lower half was just written.
    pub fn clear(&mut self, d: u8) {
        let f = Form::new(What::Own(Own::Clear), 8, 8);
        self.wide(f, 64, [d, ZERO, ZERO, ZERO], [arg::VV, arg::NO, arg::NO, arg::NO])
    }

    /// VEX forms also zero what 512-bit registers have above them.
    pub fn clear_written(&mut self, from: usize) {
        let mut list = vec![];
        for o in &self.ops[from..] {
            let to = match o.k {
                K::VLoad if o.fl & 1 != 0 || o.c == 32 => [o.d; 2],
                K::V if (o.fl & 1 != 0 || o.sz == 32) && o.vop().writes_vector() => [o.d; 2],
                K::Help if o.help() == Help::VMem => match Work::unpack(o.imm).kind {
                    Kind::Load => [o.d; 2],
                    Kind::Gather => [o.d, o.b],
                    Kind::Store => continue,
                },
                _ => continue,
            };
            list.extend(to.into_iter().filter(|d| !(V0..V16).contains(d)))
        }
        list.sort_unstable();
        list.dedup();
        list.into_iter().for_each(|d| self.clear(d))
    }

    fn reach(&mut self, w: Reach, bytes: u8, [d, a, b, c]: [u8; 4]) {
        let o = self.op(K::Big, bytes, d, a, b);
        (o.v, o.c, o.imm) = (WIDE_MEM, c, w.pack())
    }

    fn reach_plain(&mut self, i: &Instruction, kind: Way, n: u8, lanes: usize, bytes: u8, d: u8, k: u8) {
        let at = self.addr_reg(i);
        let w = Reach { kind, n, lanes: lanes as u8, index: 0, scale: 0, cut: false, seg: ZERO };
        self.reach(w, bytes, [d, at, ZERO, k])
    }

    fn load_all(&mut self, i: &Instruction, d: u8) {
        let (a, b, imm) = self.vaddr(i);
        for (at, t) in [(0, V1), (32, V2)] {
            let o = self.op(K::VLoad, 32, t, a, b);
            (o.c, o.imm, o.fl) = (32, imm.wrapping_add(at), 1)
        }
        let f = Form::new(What::Own(Own::Join), 8, 8);
        self.wide(f, 64, [d, V1, V2, ZERO], [arg::V, arg::V, arg::V, arg::NO])
    }

    fn store_all(&mut self, i: &Instruction, v: u8) {
        let at = self.addr_reg(i);
        self.op(K::Probe, 8, ZERO, at, 64);
        let f = Form::new(What::Own(Own::Upper), 8, 8);
        self.wide(f, 64, [V1, ZERO, v, ZERO], [arg::V, arg::NO, arg::V, arg::NO]);
        for (from, v) in [(0, v), (32, V1)] {
            let o = self.op(K::VStore, 32, v, at, ZERO);
            (o.c, o.imm) = (32, from)
        }
    }

    fn check_alignment(&mut self, i: &Instruction, bytes: u8) {
        let at = self.addr_reg(i);
        self.help(Help::Aligned, 8, ZERO, at, ZERO, bytes as i64);
    }

    /// Whole registers of lanes of `n` bytes.
    fn move_lanes(&mut self, i: &Instruction, n: u8, aligned: bool) {
        let size = length(i);
        let lanes = (size / n) as usize;
        let k = mask_of(i);
        let store = i.op0_kind() == OpKind::Memory;
        if (store || i.op1_kind() == OpKind::Memory) && aligned && (k.is_some() || size == 64) {
            self.check_alignment(i, size)
        }
        if store {
            let v = num(i.op1_register());
            return match k {
                Some(k) => self.reach_plain(i, Way::Store, n, lanes, size, v, k),
                None if size == 64 => self.store_all(i, v),
                None => self.vstore(i, size, v),
            };
        }
        let d = num(i.op0_register());
        if i.op1_kind() == OpKind::Memory && k.is_none() {
            if size == 64 {
                return self.load_all(i, d);
            }
            self.vload(i, size, d, true);
            return self.clear(d);
        }
        let f = Form { order: Order::One, ..Form::new(What::V(VOp::Mov), n, n) };
        self.general(i, f, false)
    }

    /// VMOVSS, VMOVSD and VMOVSH.
    fn move_low(&mut self, i: &Instruction, n: u8) {
        let k = mask_of(i);
        if i.op0_kind() == OpKind::Memory {
            let v = num(i.op1_register());
            return match k {
                Some(k) => self.reach_plain(i, Way::Store, n, 1, n, v, k),
                None => self.vstore(i, n, v),
            };
        }
        let d = num(i.op0_register());
        if i.op1_kind() == OpKind::Memory && k.is_none() {
            self.vload(i, n, d, true);
            return self.clear(d);
        }
        self.general(i, Form::new(What::Own(Own::Same), n, n), true)
    }

    fn broadcast(&mut self, i: &Instruction, n: u8) {
        let general = i.op1_kind() == OpKind::Register && i.op1_register().is_gpr();
        let bytes = if general { n } else { i.memory_size().size() as u8 };
        let f = Form { order: Order::One, cast: bytes, ..Form::new(What::V(VOp::Mov), n, n) };
        self.general(i, f, false)
    }

    /// Brings the last source to a vector or general register, as (register, kind of argument).
    fn last_source(&mut self, i: &Instruction, at: u32, f: &mut Form, size: u8, lanes: usize) -> (u8, u8) {
        if i.op_kind(at) == OpKind::Register {
            let r = i.op_register(at);
            return if r.is_k() {
                (mask_number(r), arg::R)
            } else if r.is_gpr() {
                (gpr(r), arg::R)
            } else {
                (num(r), arg::V)
            };
        }
        if f.what == What::Own(Own::Fromint) || f.what == What::Own(Own::Fromuint) {
            if f.one {
                self.get(i, at, f.s, T0);
                return (T0, arg::R);
            }
        }
        let bytes = i.memory_size().size() as u8;
        if i.is_broadcast() {
            f.cast = bytes
        }
        match mask_of(i).filter(|_| !reads_all(i.mnemonic()) && f.order != Order::Count) {
            Some(k) if f.what == What::Own(Own::Expand) => self.reach_plain(i, Way::Expand, f.n, lanes, size, V1, k),
            Some(k) => {
                // a repeated group of elements is read element by element
                let n = if i.is_broadcast() || f.one { bytes } else { f.s };
                self.reach_plain(i, Way::Load, n, lanes, bytes, V1, k)
            }
            None if bytes == 64 => self.load_all(i, V1),
            None => self.vload(i, bytes, V1, true),
        }
        (V1, arg::V)
    }

    /// Part number `at` of a register, as moves of whole halves and quarters.
    fn extract(&mut self, i: &Instruction, mut v: u8, size: u8, part: u8, at: u8) {
        let at = at & (size / part - 1);
        if at * part >= 32 {
            let f = Form::new(What::Own(Own::Upper), 8, 8);
            self.wide(f, 64, [V1, ZERO, v, ZERO], [arg::V, arg::NO, arg::V, arg::NO]);
            v = V1
        }
        let memory = i.op0_kind() == OpKind::Memory;
        let d = if memory { V0 } else { num(i.op0_register()) };
        if at * part % 32 == 0 {
            self.vop(VOp::Mov, part, true, d, [v; 3], 0)
        } else {
            self.vop(VOp::Perm128, 32, true, d, [v; 3], 0x81)
        }
        if memory {
            self.vstore(i, part, V0)
        } else {
            self.clear(d)
        }
    }

    /// Everything with a destination, up to two sources, of which the last can be in memory, and an
    /// immediate.
    fn general(&mut self, i: &Instruction, mut f: Form, single: bool) {
        let mut count = i.op_count();
        if is_imm(i, count - 1) {
            count -= 1
        }
        f.one = single;
        f.zero = i.zeroing_masking();
        f.rc = match i.rounding_control() {
            RoundingControl::None => None,
            RoundingControl::RoundToNearest => Some(0),
            RoundingControl::RoundDown => Some(1),
            RoundingControl::RoundUp => Some(2),
            RoundingControl::RoundTowardZero => Some(3),
        };
        f.quiet = i.suppress_all_exceptions() || f.rc.is_some();
        let size = if single { 16 } else { length(i) };
        if matches!(f.what, What::Own(Own::Extract16 | Own::Extract32)) {
            // as many lanes as the result has
            let part = if matches!(f.what, What::Own(Own::Extract16)) { 16 } else { 32 };
            f.s = size / (part / f.n)
        }
        let lanes = if single { 1 } else { (size / f.n.max(f.s)) as usize };
        let k = mask_of(i);
        let (b, how_b) = self.last_source(i, count - 1, &mut f, size, lanes);
        let (a, how_a) = if count == 3 { (num(i.op1_register()), arg::V) } else { (ZERO, arg::NO) };
        let (c, how_c) = k.map_or((ZERO, arg::NO), |k| (k, arg::R));
        if let (What::Own(Own::Extract16 | Own::Extract32), None) = (f.what, k) {
            return self.extract(i, b, size, f.n * lanes as u8, f.imm);
        }
        if i.op0_kind() == OpKind::Memory {
            f.zero = true;
            self.wide(f, size, [V0, a, b, c], [arg::V, how_a, how_b, how_c]);
            let bytes = i.memory_size().size() as u8;
            return match k {
                Some(k) => self.reach_plain(i, Way::Store, f.n, lanes, bytes, V0, k),
                None => self.vstore(i, bytes, V0),
            };
        }
        let r = i.op0_register();
        if r.is_k() {
            return self.wide(f, size, [mask_number(r), a, b, c], [arg::R, how_a, how_b, how_c]);
        }
        let d = num(r);
        if let (What::V(v), None, false, arg::V, true) = (f.what, k, f.quiet, how_b, size <= 32) {
            let b = if f.cast == 0 {
                b
            } else {
                let dup = match f.cast {
                    1 => VOp::Dupb,
                    2 => VOp::Dupw,
                    4 => VOp::Dupd,
                    8 => VOp::Dupq,
                    16 => VOp::Dup128,
                    _ => VOp::Mov,
                };
                self.vop(dup, size, true, V0, [b; 3], 0);
                V0
            };
            let from = match f.order {
                Order::Two => [a, b, if f.reads_old() { d } else { a }],
                Order::One => [b; 3],
                Order::Fma => [d, a, b],
                Order::Count => [a, b, a],
            };
            self.vop(v, size, true, d, from, f.imm as i64);
            return self.clear(d);
        }
        let old = f.reads_old() || k.is_some() && !f.zero && !f.blend;
        self.wide(f, size, [d, a, b, c], [if old { arg::VV } else { arg::V }, how_a, how_b, how_c])
    }

    fn indexed(&mut self, i: &Instruction, n: u8, index: u8) -> bool {
        let scatter = i.op0_kind() == OpKind::Memory;
        let v = num(if scatter { i.op1_register() } else { i.op0_register() });
        let x = num(i.memory_index());
        let Some(k) = mask_of(i).filter(|_| scatter || v != x) else { return false };
        let seg = self.seg(i.memory_segment());
        let base = i.memory_base();
        let cut = self.bits != 64 || base.size() == 4 || base == Register::None && i.memory_displ_size() == 4;
        let b = if base == Register::None { ZERO } else { gpr(base) };
        self.op(K::Lea, 8, T0, b, ZERO).imm = i.memory_displacement64() as i64;
        let scale = i.memory_index_scale().trailing_zeros() as u8;
        let kind = if scatter { Way::Scatter } else { Way::Gather };
        let size = length(i);
        let w = Reach { kind, n, lanes: size / n.max(index), index, scale, cut, seg };
        self.reach(w, size, [v, T0, x, k]);
        true
    }

    fn compare_low(&mut self, i: &Instruction, n: u8, loud: bool) {
        let own = if loud { Own::Loudly } else { Own::Quietly };
        let mut f =
            Form { one: true, number: true, quiet: i.suppress_all_exceptions(), ..Form::new(What::Own(own), 8, n) };
        let (b, how) = self.last_source(i, 1, &mut f, 16, 1);
        self.wide(f, 16, [T0, num(i.op0_register()), b, ZERO], [arg::R, arg::V, how, arg::NO]);
        self.setfl(ALL, T0)
    }

    fn on_masks(&mut self, i: &Instruction) -> bool {
        use M::*;
        let r = |n: u32| mask_number(i.op_register(n));
        let sz = match i.mnemonic() {
            Kmovb | Kaddb | Kandb | Kandnb | Korb | Kxorb | Kxnorb | Knotb | Kortestb | Ktestb | Kshiftlb
            | Kshiftrb => 1,
            Kmovw | Kaddw | Kandw | Kandnw | Korw | Kxorw | Kxnorw | Knotw | Kortestw | Ktestw | Kshiftlw
            | Kshiftrw | Kunpckbw => 2,
            Kmovd | Kaddd | Kandd | Kandnd | Kord | Kxord | Kxnord | Knotd | Kortestd | Ktestd | Kshiftld
            | Kshiftrd | Kunpckwd => 4,
            Kmovq | Kaddq | Kandq | Kandnq | Korq | Kxorq | Kxnorq | Knotq | Kortestq | Ktestq | Kshiftlq
            | Kshiftrq | Kunpckdq => 8,
            _ => return false,
        };
        let all = crate::cpu::mask(sz) as i64;
        match i.mnemonic() {
            Kmovb | Kmovw | Kmovd | Kmovq => {
                let reg = |r: Register| if r.is_k() { mask_number(r) } else { gpr(r) };
                if i.op0_kind() == OpKind::Memory {
                    let a = self.addr(i);
                    self.store(a, sz, r(1))
                } else if i.op1_kind() == OpKind::Memory {
                    let a = self.addr(i);
                    self.load(a, sz, reg(i.op0_register()))
                } else {
                    self.op(K::Mov, sz, reg(i.op0_register()), reg(i.op1_register()), ZERO);
                }
            }
            Kaddb | Kaddw | Kaddd | Kaddq => {
                self.op(K::Add, sz, r(0), r(1), r(2));
            }
            Kandb | Kandw | Kandd | Kandq => {
                self.op(K::And, sz, r(0), r(1), r(2));
            }
            Korb | Korw | Kord | Korq => {
                self.op(K::Or, sz, r(0), r(1), r(2));
            }
            Kxorb | Kxorw | Kxord | Kxorq => {
                self.op(K::Xor, sz, r(0), r(1), r(2));
            }
            Kandnb | Kandnw | Kandnd | Kandnq => {
                self.op(K::Not, sz, T0, r(1), ZERO);
                self.op(K::And, sz, r(0), T0, r(2));
            }
            Kxnorb | Kxnorw | Kxnord | Kxnorq => {
                self.op(K::Xor, sz, T0, r(1), r(2));
                self.op(K::Not, sz, r(0), T0, ZERO);
            }
            Knotb | Knotw | Knotd | Knotq => {
                self.op(K::Not, sz, r(0), r(1), ZERO);
            }
            Kunpckbw | Kunpckwd | Kunpckdq => {
                self.op(K::Mov, sz / 2, T0, r(2), ZERO);
                self.opi(K::Shl, 8, T1, r(1), sz as i64 * 4);
                self.op(K::Or, sz, r(0), T0, T1);
            }
            Kshiftlb | Kshiftlw | Kshiftld | Kshiftlq | Kshiftrb | Kshiftrw | Kshiftrd | Kshiftrq => {
                let left = matches!(i.mnemonic(), Kshiftlb | Kshiftlw | Kshiftld | Kshiftlq);
                let by = i.immediate8() as i64;
                if by >= sz as i64 * 8 {
                    self.movi(r(0), 0)
                } else {
                    self.opi(if left { K::Shl } else { K::Shr }, sz, r(0), r(1), by);
                }
            }
            _ => {
                let test = matches!(i.mnemonic(), Ktestb | Ktestw | Ktestd | Ktestq);
                if test {
                    self.op(K::And, sz, T0, r(0), r(1));
                    self.op(K::Not, sz, T1, r(0), ZERO);
                    self.op(K::And, sz, T1, T1, r(1));
                } else {
                    self.op(K::Or, sz, T0, r(0), r(1));
                    self.opi(K::Xor, 8, T1, T0, all);
                }
                // ZF for the first, CF for the second
                for t in [T0, T1] {
                    self.opi(K::Is, 8, t, t, 0).c = 4
                }
                self.opi(K::Shl, 8, T0, T0, 6);
                self.op(K::Or, 8, T0, T0, T1);
                self.setfl(ALL, T0)
            }
        }
        true
    }
}

/// The element of a move of whole registers, and whether memory must be aligned.
fn whole_move(m: M) -> Option<(u8, bool)> {
    use M::*;
    Some(match m {
        Vmovdqu8 => (1, false),
        Vmovdqu16 => (2, false),
        Vmovups | Vmovdqu32 => (4, false),
        Vmovupd | Vmovdqu64 => (8, false),
        Vmovaps | Vmovdqa32 | Vmovntps => (4, true),
        Vmovapd | Vmovdqa64 | Vmovntpd | Vmovntdq | Vmovntdqa => (8, true),
        _ => return None,
    })
}

fn gathers(m: M) -> Option<(u8, u8)> {
    use M::*;
    Some(match m {
        Vpgatherdd | Vgatherdps | Vpscatterdd | Vscatterdps => (4, 4),
        Vpgatherdq | Vgatherdpd | Vpscatterdq | Vscatterdpd => (8, 4),
        Vpgatherqd | Vgatherqps | Vpscatterqd | Vscatterqps => (4, 8),
        Vpgatherqq | Vgatherqpd | Vpscatterqq | Vscatterqpd => (8, 8),
        _ => return None,
    })
}

/// Forms without a mask, which only add registers and longer displacements to those of VEX.
fn like_vex(i: &Instruction) -> bool {
    use M::*;
    match i.mnemonic() {
        Vmovd | Vmovq | Vmovlps | Vmovlpd | Vmovhps | Vmovhpd | Vmovhlps | Vmovlhps | Vpinsrb | Vpinsrw | Vpinsrd
        | Vpinsrq | Vpextrb | Vpextrw | Vpextrd | Vpextrq | Vextractps | Vinsertps => true,
        Vcvtsi2ss | Vcvtsi2sd | Vcvtss2si | Vcvtsd2si | Vcvttss2si | Vcvttsd2si | Vcomiss | Vcomisd | Vucomiss
        | Vucomisd => !i.suppress_all_exceptions() && i.rounding_control() == RoundingControl::None,
        _ => false,
    }
}

fn form_of(i: &Instruction) -> Option<Form> {
    let m = i.mnemonic();
    let imm = if is_imm(i, i.op_count() - 1) { i.immediate8() } else { 0 };
    let info = i.code().op_code().memory_size();
    let element = info.element_size().clamp(1, 8) as u8;
    let v = |v: VOp, order| {
        let (n, s) = widths(v).unwrap_or((element, element));
        Form { order, imm, ..Form::new(What::V(v), n, s) }
    };
    if let Some((op, form)) = fma(m) {
        return Some(Form { imm: form as u8, ..v(op, Order::Fma) });
    }
    if let Some(kind) = half_fma(m) {
        return Some(Form { imm: kind, order: Order::Fma, ..Form::new(What::Own(Own::Fused), 2, 2) });
    }
    let by_imm8 = i.op_count() == 3 && is_imm(i, 2);
    match m {
        M::Vpsraq if by_imm8 => return Some(Form { imm, ..Form::new(What::Own(Own::Sari), 8, 8) }),
        M::Vpsraq => return Some(Form { cast: 8, order: Order::Count, ..Form::new(What::Own(Own::Sar), 8, 8) }),
        M::Vpermilps if by_imm8 => return Some(v(VOp::Shufd, Order::One)),
        M::Vpermilpd if by_imm8 => return Some(v(VOp::Shufpd, Order::One)),
        M::Vpermq | M::Vpermpd if by_imm8 => return Some(v(VOp::Permq, Order::One)),
        M::Vmovshdup => return Some(Form { imm: 0xf5, ..v(VOp::Shufd, Order::One) }),
        M::Vmovsldup => return Some(Form { imm: 0xa0, ..v(VOp::Shufd, Order::One) }),
        M::Vcvtps2ph => return Some(v(VOp::Cvtps2ph, Order::One)),
        M::Vpblendmb | M::Vpblendmw | M::Vpblendmd | M::Vpblendmq | M::Vblendmps | M::Vblendmpd => {
            return Some(Form { blend: true, ..v(VOp::Mov, Order::One) })
        }
        M::Vpandd | M::Vpandq => return Some(v(VOp::And, Order::Two)),
        M::Vpandnd | M::Vpandnq => return Some(v(VOp::Andn, Order::Two)),
        M::Vpord | M::Vporq => return Some(v(VOp::Or, Order::Two)),
        M::Vpxord | M::Vpxorq => return Some(v(VOp::Xor, Order::Two)),
        _ => {}
    }
    if let Some((op, n, s)) = own(m) {
        let or = |v: u8| if v == 0 { element } else { v };
        return Some(Form { imm, ..Form::new(What::Own(op), or(n), or(s)) });
    }
    let (shape, op) = rule(m)?;
    Some(match shape {
        Shape::Two if by_imm8 => v(by_imm(op), Order::One),
        Shape::Two if matches!(op, VOp::Sllw | VOp::Slld | VOp::Sllq | VOp::Srlw | VOp::Srld | VOp::Srlq) => {
            v(op, Order::Count)
        }
        Shape::Two if matches!(op, VOp::Sraw | VOp::Srad) => v(op, Order::Count),
        Shape::Two | Shape::Sum => v(op, Order::Two),
        Shape::One => v(op, Order::One),
        Shape::Flags => return None,
    })
}

pub fn lift(l: &mut Lifter, i: &Instruction) -> Option<Done> {
    use M::*;
    let m = i.mnemonic();
    let from = l.ops.len();
    if vex(i) && l.on_masks(i) {
        return Some(Done::Next);
    }
    if i.code().encoding() != EncodingKind::EVEX {
        if let (Vpmadd52luq | Vpmadd52huq, Some(f)) = (m, form_of(i)) {
            l.general(i, f, false);
            return Some(Done::Next);
        }
        return None;
    }
    if like_vex(i) {
        let done = older(l, i);
        l.clear_written(from);
        return done;
    }
    if let Some((n, aligned)) = whole_move(m) {
        l.move_lanes(i, n, aligned);
        return Some(Done::Next);
    }
    if let Some((n, index)) = gathers(m) {
        if !l.indexed(i, n, index) {
            l.raise(1);
            return Some(Done::Break);
        }
        return Some(Done::Next);
    }
    if let Some((op, s)) = to_number(m) {
        let n = i.op0_register().size() as u8;
        let rc = i.rounding_control();
        let mut f =
            Form { one: true, number: true, quiet: i.suppress_all_exceptions(), ..Form::new(What::Own(op), n, s) };
        if rc != RoundingControl::None {
            (f.rc, f.quiet) = (Some([0, 1, 2, 3][rc as usize - 1]), true)
        }
        let (b, how) = l.last_source(i, 1, &mut f, 16, 1);
        l.wide(f, 16, [gpr(i.op0_register()), ZERO, b, ZERO], [arg::R, arg::NO, how, arg::NO]);
        return Some(Done::Next);
    }
    match m {
        Vmovss => l.move_low(i, 4),
        Vmovsd => l.move_low(i, 8),
        Vmovsh => l.move_low(i, 2),
        Vmovw => {
            if i.op0_kind() == OpKind::Register && i.op0_register().is_xmm() {
                let v = l.get(i, 1, 2, T0);
                l.opi(K::And, 8, T0, v, 0xffff);
                let d = num(i.op0_register());
                l.vop(VOp::Fromq, 16, true, d, [V0, T0, V0], 0);
                l.clear(d)
            } else {
                l.vextract(i, VOp::Pextrw, 2)
            }
        }
        Vpbroadcastb => l.broadcast(i, 1),
        Vpbroadcastw => l.broadcast(i, 2),
        Vpbroadcastd | Vbroadcastss | Vbroadcastf32x2 | Vbroadcasti32x2 | Vbroadcastf32x4 | Vbroadcasti32x4
        | Vbroadcastf32x8 | Vbroadcasti32x8 => l.broadcast(i, 4),
        Vpbroadcastq | Vbroadcastsd | Vbroadcastf64x2 | Vbroadcasti64x2 | Vbroadcastf64x4 | Vbroadcasti64x4 => {
            l.broadcast(i, 8)
        }
        Vpbroadcastmb2q | Vpbroadcastmw2d => {
            let n = if m == Vpbroadcastmb2q { 8 } else { 4 };
            l.opi(K::And, 8, T0, mask_number(i.op1_register()), if n == 8 { 0xff } else { 0xffff });
            let f = Form { order: Order::One, cast: n, ..Form::new(What::V(VOp::Mov), n, n) };
            let how = [arg::V, arg::NO, arg::R, arg::NO];
            l.wide(f, length(i), [num(i.op0_register()), ZERO, T0, ZERO], how)
        }
        Vpmovb2m | Vpmovw2m | Vpmovd2m | Vpmovq2m => {
            let n = match m {
                Vpmovb2m => 1,
                Vpmovw2m => 2,
                Vpmovd2m => 4,
                _ => 8,
            };
            l.general(i, Form { order: Order::One, ..Form::new(What::V(VOp::Mov), n, n) }, false)
        }
        Vpcompressb | Vpcompressw | Vpcompressd | Vpcompressq | Vcompressps | Vcompresspd
            if i.op0_kind() == OpKind::Memory =>
        {
            let (n, size) = (own(m)?.1, length(i));
            let k = mask_of(i).unwrap_or(ZERO);
            l.reach_plain(i, Way::Compress, n, (size / n) as usize, size, num(i.op1_register()), k)
        }
        Vp2intersectd | Vp2intersectq => {
            let mut f = form_of(i)?;
            let size = length(i);
            let lanes = (size / f.n) as usize;
            let (b, how) = l.last_source(i, 2, &mut f, size, lanes);
            let d = mask_number(i.op0_register()) & !1;
            for (d, what) in [(d, Own::Common), (d + 1, Own::Common2)] {
                let f = Form { what: What::Own(what), ..f };
                l.wide(f, size, [d, num(i.op1_register()), b, ZERO], [arg::R, arg::V, how, arg::NO])
            }
        }
        Vcomiss => l.compare_low(i, 4, true),
        Vcomisd => l.compare_low(i, 8, true),
        Vcomish => l.compare_low(i, 2, true),
        Vucomiss => l.compare_low(i, 4, false),
        Vucomisd => l.compare_low(i, 8, false),
        Vucomish => l.compare_low(i, 2, false),
        Vcvtsi2ss | Vcvtsi2sd | Vcvtsi2sh | Vcvtusi2ss | Vcvtusi2sd | Vcvtusi2sh => {
            let n = match m {
                Vcvtsi2ss | Vcvtusi2ss => 4,
                Vcvtsi2sd | Vcvtusi2sd => 8,
                _ => 2,
            };
            let op = if matches!(m, Vcvtsi2ss | Vcvtsi2sd | Vcvtsi2sh) { Own::Fromint } else { Own::Fromuint };
            l.general(i, Form::new(What::Own(op), n, width(i, 2)), true)
        }
        Vfmulcph | Vfmulcsh | Vfcmulcph | Vfcmulcsh | Vfmaddcph | Vfmaddcsh | Vfcmaddcph | Vfcmaddcsh
            if (1..3).any(|n| i.op_kind(n) == OpKind::Register && i.op_register(n) == i.op0_register()) =>
        {
            l.raise(1);
            return Some(Done::Break);
        }
        _ => {
            let f = form_of(i)?;
            l.general(i, f, i.code().op_code().is_lig())
        }
    }
    Some(Done::Next)
}
