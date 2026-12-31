//! Models of x86 processors: their `cpuid` answers and instructions, after the manuals of Intel and
//! AMD. The default is an i5-12500 with every supported instruction; on other models, the
//! instructions they lack are invalid.

use crate::cpu::{Cpu, Profile};
use crate::help::{components, places, supported, PARTS};
use iced_x86::CpuidFeature;

macro_rules! abilities {
    ($($name:ident $text:literal $leaf:literal $reg:ident $bit:literal: $($insn:ident)*;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        pub enum Has { $($name,)* }
        /// Name as in `/proc/cpuinfo`, and the `cpuid` leaf, register and bit.
        const SAYS: &[(Has, &str, u32, usize, u32)] = &[$((Has::$name, $text, $leaf, $reg, $bit),)*];
        fn needs(f: CpuidFeature) -> Option<Has> {
            match f {
                $($(CpuidFeature::$insn => Some(Has::$name),)*)*
                _ => None,
            }
        }
    };
}

const A: usize = 0;
const B: usize = 1;
const C: usize = 2;
const D: usize = 3;
abilities! {
    Fpu "fpu" 1 D 0: FPU FPU287 FPU287XL_ONLY FPU387 FPU387SL_ONLY;
    Vme "vme" 1 D 1:;
    De "de" 1 D 2:;
    Pse "pse" 1 D 3:;
    Tsc "tsc" 1 D 4: TSC;
    Msr "msr" 1 D 5: MSR;
    Pae "pae" 1 D 6:;
    Mce "mce" 1 D 7:;
    Cx8 "cx8" 1 D 8: CX8;
    Apic "apic" 1 D 9:;
    Sep "sep" 1 D 11: SEP;
    Pge "pge" 1 D 13:;
    Cmov "cmov" 1 D 15: CMOV;
    Pat "pat" 1 D 16:;
    Pse36 "pse36" 1 D 17:;
    Clfsh "clflush" 1 D 19: CLFSH;
    Mmx "mmx" 1 D 23: MMX;
    Fxsr "fxsr" 1 D 24: FXSR;
    Sse "sse" 1 D 25: SSE;
    Sse2 "sse2" 1 D 26: SSE2;
    Sse3 "pni" 1 C 0: SSE3;
    Pclmul "pclmulqdq" 1 C 1: PCLMULQDQ;
    Ssse3 "ssse3" 1 C 9: SSSE3;
    Fma "fma" 1 C 12: FMA;
    Cx16 "cx16" 1 C 13: CMPXCHG16B;
    Sse41 "sse4_1" 1 C 19: SSE4_1;
    Sse42 "sse4_2" 1 C 20: SSE4_2;
    Movbe "movbe" 1 C 22: MOVBE;
    Popcnt "popcnt" 1 C 23: POPCNT;
    Aes "aes" 1 C 25: AES;
    Xsave "xsave" 1 C 26: XSAVE;
    Avx "avx" 1 C 28: AVX;
    F16c "f16c" 1 C 29: F16C;
    Rdrand "rdrand" 1 C 30: RDRAND;
    Fsgsbase "fsgsbase" 7 B 0: FSGSBASE;
    Bmi1 "bmi1" 7 B 3: BMI1;
    Avx2 "avx2" 7 B 5: AVX2;
    Smep "smep" 7 B 7:;
    Bmi2 "bmi2" 7 B 8: BMI2;
    Erms "erms" 7 B 9:;
    Invpcid "invpcid" 7 B 10: INVPCID;
    Rdseed "rdseed" 7 B 18: RDSEED;
    Adx "adx" 7 B 19: ADX;
    Smap "smap" 7 B 20: SMAP;
    Clflushopt "clflushopt" 7 B 23: CLFLUSHOPT;
    Clwb "clwb" 7 B 24: CLWB;
    Sha "sha_ni" 7 B 29: SHA;
    Gfni "gfni" 7 C 8: GFNI;
    Vaes "vaes" 7 C 9: VAES;
    Vpclmul "vpclmulqdq" 7 C 10: VPCLMULQDQ;
    Rdpid "rdpid" 7 C 22: RDPID;
    Movdiri "movdiri" 7 C 27: MOVDIRI;
    Xsavec "xsavec" 0xd A 1: XSAVEC;
    Lahf "lahf_lm" 0x8000_0001 C 0:;
    Lzcnt "abm" 0x8000_0001 C 5: LZCNT;
    Sse4a "sse4a" 0x8000_0001 C 6: SSE4A;
    Prefetchw "3dnowprefetch" 0x8000_0001 C 8:;
    Syscall "syscall" 0x8000_0001 D 11: SYSCALL;
    Nx "nx" 0x8000_0001 D 20:;
    Rdtscp "rdtscp" 0x8000_0001 D 27: RDTSCP;
    Lm "lm" 0x8000_0001 D 29: X64;
    D3nowext "3dnowext" 0x8000_0001 D 30: D3NOWEXT;
    D3now "3dnow" 0x8000_0001 D 31: D3NOW;
}

const fn all(list: &[Has]) -> u64 {
    let (mut v, mut i) = (0, 0);
    while i < list.len() {
        v |= 1 << list[i] as u32;
        i += 1
    }
    v
}
use Has::*;
const P5: u64 = all(&[Fpu, Vme, De, Pse, Tsc, Msr, Mce, Cx8]);
const P6: u64 = P5 | all(&[Pae, Apic, Sep, Pge, Cmov, Pat, Pse36, Mmx, Fxsr]);
const P3: u64 = P6 | all(&[Sse]);
const P4: u64 = P3 | all(&[Sse2, Clfsh]);
const CORE: u64 = P4 | all(&[Sse3, Nx]);
const WIDE: u64 = CORE | all(&[Lm, Syscall, Cx16]);
const CORE2: u64 = WIDE | all(&[Ssse3, Lahf]);
const PENRYN: u64 = CORE2 | all(&[Sse41]);
const NEHALEM: u64 = PENRYN | all(&[Sse42, Popcnt, Rdtscp]);
const WESTMERE: u64 = NEHALEM | all(&[Aes, Pclmul]);
const SANDY: u64 = WESTMERE | all(&[Avx, Xsave]);
const IVY: u64 = SANDY | all(&[F16c, Rdrand, Fsgsbase, Smep, Erms]);
const HASWELL: u64 = IVY | all(&[Avx2, Fma, Bmi1, Bmi2, Lzcnt, Movbe, Invpcid]);
const BROADWELL: u64 = HASWELL | all(&[Rdseed, Adx, Smap, Prefetchw]);
const SKYLAKE: u64 = BROADWELL | all(&[Clflushopt, Xsavec]);
const ICELAKE: u64 = SKYLAKE | all(&[Sha, Gfni, Vaes, Vpclmul, Rdpid]);
const DENVERTON: u64 =
    WESTMERE | all(&[Xsave, Xsavec, Rdrand, Fsgsbase, Smep, Erms, Movbe, Rdseed, Smap, Prefetchw, Clflushopt, Sha]);
const ATHLON: u64 = P3 | all(&[D3now, D3nowext, Syscall]);
const K8: u64 = P4 | all(&[D3now, D3nowext, Syscall, Lm, Nx]);
const K8E: u64 = K8 | all(&[Sse3, Cx16, Lahf, Rdtscp]);
const K10: u64 = K8E | all(&[Popcnt, Lzcnt, Sse4a, Prefetchw]);
const BULLDOZER: u64 = (SANDY | all(&[Lzcnt, Sse4a, Prefetchw])) & !all(&[Smep]);
const PILEDRIVER: u64 = BULLDOZER | all(&[Fma, F16c, Bmi1]);
const ZEN: u64 = (SKYLAKE | all(&[Sha, Sse4a])) & !all(&[Invpcid, Erms]);
const ZEN2: u64 = ZEN | all(&[Clwb, Rdpid]);

const INTEL: &[u8; 12] = b"GenuineIntel";
const AMD: &[u8; 12] = b"AuthenticAMD";
const HYGON: &[u8; 12] = b"HygonGenuine";

pub struct Model {
    pub name: &'static str,
    vendor: &'static [u8; 12],
    sign: u32,
    leaf: u32,
    more: u32,
    has: u64,
    cores: (u32, u32),
    pub brand: &'static str,
    /// Base and highest speed in MHz. The time stamp counter runs at the base speed.
    mhz: (u32, u32),
    pub avx512: bool,
}

#[allow(clippy::too_many_arguments)]
const fn m(
    name: &'static str,
    vendor: &'static [u8; 12],
    sign: u32,
    leaf: u32,
    more: u32,
    has: u64,
    cores: (u32, u32),
    brand: &'static str,
) -> Model {
    Model { name, vendor, sign, leaf, more, has, cores, brand, mhz: (3000, 3000), avx512: false }
}

const fn with_avx512(m: Model) -> Model {
    Model { avx512: true, ..m }
}

impl Model {
    const fn at(self, base: u32, turbo: u32) -> Model {
        Model { mhz: (base, turbo), ..self }
    }
}

const X4: u32 = 0x8000_0004;
const X8: u32 = 0x8000_0008;
const X1A: u32 = 0x8000_001a;
const X1E: u32 = 0x8000_001e;

/// Number 0 is the default. Models without a speed run at 3 GHz, also the virtual ones, which show the speed of their
/// host. Server models have 4 cores, like a rented virtual machine.
pub static MODELS: &[Model] = &[
    m("alderlake", INTEL, 0x90675, 0x20, X8, 0, (6, 2), "12th Gen Intel(R) Core(TM) i5-12500").at(3000, 4600),
    m("486", INTEL, 0x480, 1, 0, all(&[Fpu, Vme]), (1, 1), "").at(100, 100),
    m("pentium", INTEL, 0x543, 1, 0, P5 | all(&[Mmx]), (1, 1), "").at(200, 200),
    m("pentium2", INTEL, 0x652, 2, 0, P6, (1, 1), "").at(400, 400),
    m("pentium3", INTEL, 0x673, 3, 0, P3, (1, 1), "").at(500, 500),
    m("athlon", AMD, 0x662, 1, X8, ATHLON, (1, 1), "AMD Athlon(tm) XP 1800+").at(1533, 1533),
    m("coreduo", INTEL, 0x6e8, 0xa, X8, CORE, (2, 1), "Genuine Intel(R) CPU           T2600  @ 2.16GHz").at(2167, 2167),
    m(
        "n270",
        INTEL,
        0x106c2,
        0xa,
        X8,
        CORE | all(&[Ssse3, Movbe, Lahf]),
        (1, 2),
        "Intel(R) Atom(TM) CPU N270   @ 1.60GHz",
    )
    .at(1600, 1600),
    m("qemu32", INTEL, 0x663, 4, X4, CORE & !all(&[Clfsh, Nx]), (4, 1), "QEMU Virtual CPU version 2.5+"),
    m("kvm32", INTEL, 0xf61, 5, X8, CORE & !all(&[Nx]), (4, 1), "Common 32-bit KVM processor"),
    m("qemu64", AMD, 0x663, 0xd, 0x8000_000a, WIDE | all(&[Lahf]), (4, 1), "QEMU Virtual CPU version 2.5+"),
    m("kvm64", INTEL, 0xf61, 0xd, X8, WIDE, (4, 1), "Common KVM processor"),
    m("core2duo", INTEL, 0x6fb, 0xa, X8, CORE2, (2, 1), "Intel(R) Core(TM)2 Duo CPU     E6850  @ 3.00GHz"),
    m("conroe", INTEL, 0x6f6, 0xa, X8, CORE2, (2, 1), "Intel(R) Xeon(R) CPU            5160  @ 3.00GHz"),
    m("penryn", INTEL, 0x1067a, 0xd, X8, PENRYN, (2, 1), "Intel(R) Core(TM)2 Duo CPU     E8400  @ 3.00GHz"),
    m("nehalem", INTEL, 0x106a5, 0xb, X8, NEHALEM, (4, 2), "Intel(R) Core(TM) i7 CPU         950  @ 3.07GHz")
        .at(3067, 3333),
    m("westmere", INTEL, 0x206c2, 0xb, X8, WESTMERE, (4, 1), "Intel(R) Xeon(R) CPU           X5675  @ 3.07GHz")
        .at(3067, 3467),
    m("sandybridge", INTEL, 0x206a7, 0xd, X8, SANDY, (4, 1), "Intel(R) Core(TM) i5-2320 CPU @ 3.00GHz").at(3000, 3300),
    m("ivybridge", INTEL, 0x306a9, 0xd, X8, IVY, (4, 1), "Intel(R) Core(TM) i5-3330 CPU @ 3.00GHz").at(3000, 3200),
    m("haswell", INTEL, 0x306c3, 0xd, X8, HASWELL, (4, 1), "Intel(R) Core(TM) i5-4430 CPU @ 3.00GHz").at(3000, 3200),
    m("broadwell", INTEL, 0x306d4, 0x14, X8, BROADWELL, (2, 2), "Intel(R) Core(TM) i7-5557U CPU @ 3.10GHz")
        .at(3100, 3400),
    m("skylake-client", INTEL, 0x506e3, 0x16, X8, SKYLAKE, (4, 1), "Intel(R) Xeon(R) CPU E3-1220 v5 @ 3.00GHz")
        .at(3000, 3500),
    m(
        "skylake-server",
        INTEL,
        0x50654,
        0x16,
        X8,
        SKYLAKE | all(&[Clwb]),
        (4, 1),
        "Intel(R) Xeon(R) Platinum 8124M CPU @ 3.00GHz",
    )
    .at(3000, 3500),
    m(
        "cascadelake-server",
        INTEL,
        0x50657,
        0x16,
        X8,
        SKYLAKE | all(&[Clwb]),
        (4, 1),
        "Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz",
    )
    .at(3000, 4000),
    m(
        "cooperlake",
        INTEL,
        0x5065b,
        0x16,
        X8,
        SKYLAKE | all(&[Clwb]),
        (4, 1),
        "Intel(R) Xeon(R) Platinum 8380H CPU @ 2.90GHz",
    )
    .at(2900, 4300),
    m("icelake-client", INTEL, 0x706e5, 0x1b, X8, ICELAKE, (4, 2), "Intel(R) Core(TM) i7-1068NG7 CPU @ 2.30GHz")
        .at(2300, 4100),
    m(
        "icelake-server",
        INTEL,
        0x606a6,
        0x1b,
        X8,
        ICELAKE | all(&[Clwb]),
        (4, 1),
        "Intel(R) Xeon(R) Gold 6354 CPU @ 3.00GHz",
    )
    .at(3000, 3600),
    m("denverton", INTEL, 0x506f1, 0x15, X8, DENVERTON, (8, 1), "Intel(R) Atom(TM) CPU C3758 @ 2.20GHz").at(2200, 2200),
    m(
        "snowridge",
        INTEL,
        0x80665,
        0x1b,
        X8,
        DENVERTON | all(&[Clwb, Gfni, Rdpid, Movdiri]),
        (4, 1),
        "Intel(R) Atom(TM) P5942B @ 2.20GHz",
    )
    .at(2200, 2200),
    m(
        "knightsmill",
        INTEL,
        0x80650,
        0xd,
        X8,
        BROADWELL & !all(&[Smap, Invpcid]),
        (4, 1),
        "Intel(R) Xeon Phi(TM) CPU 7295 @ 1.50GHz",
    )
    .at(1500, 1600),
    m("opteron-g1", AMD, 0xf5a, 1, X8, K8, (1, 1), "AMD Opteron(tm) Processor 248").at(2200, 2200),
    m("opteron-g2", AMD, 0x40f13, 1, X8, K8E, (2, 1), "Dual-Core AMD Opteron(tm) Processor 2218").at(2600, 2600),
    m("phenom", AMD, 0x100f23, 5, X1A, K10, (4, 1), "AMD Phenom(tm) 9550 Quad-Core Processor").at(2200, 2200),
    m("opteron-g3", AMD, 0x100f23, 5, X1A, K10, (4, 1), "Quad-Core AMD Opteron(tm) Processor 2356").at(2300, 2300),
    m("opteron-g4", AMD, 0x600f12, 0xd, X1E, BULLDOZER, (4, 1), "AMD Opteron(TM) Processor 6272").at(2100, 3000),
    m("opteron-g5", AMD, 0x600f20, 0xd, X1E, PILEDRIVER, (4, 1), "AMD Opteron(tm) Processor 6376").at(2300, 3200),
    m("epyc", AMD, 0x800f12, 0xd, X1E, ZEN, (4, 1), "AMD EPYC 7601 32-Core Processor").at(2200, 3200),
    m("dhyana", HYGON, 0x900f01, 0xd, X1E, ZEN & !all(&[Sha]), (4, 1), "Hygon C86 7185 32-core Processor")
        .at(2000, 2000),
    m("epyc-rome", AMD, 0x830f10, 0x10, X1E, ZEN2, (4, 1), "AMD EPYC 7742 64-Core Processor").at(2250, 3400),
    with_avx512(m(AVX512, INTEL, 0x90675, 0x20, X8, 0, (6, 2), "12th Gen Intel(R) Core(TM) i5-12500").at(3000, 4600)),
];

/// The default processor with all AVX-512 extensions, which its first firmware still left on.
pub const AVX512: &str = "alderlake-avx512";

/// Name in `/proc/cpuinfo` and place in `cpuid` of the extensions that `Profile::avx512` adds: leaf
/// 7, subleaf, register, bit.
pub const WIDER: [(&str, u32, usize, u32); 15] = [
    ("avx512f", 0, B, 16),
    ("avx512dq", 0, B, 17),
    ("avx512ifma", 0, B, 21),
    ("avx512cd", 0, B, 28),
    ("avx512bw", 0, B, 30),
    ("avx512vl", 0, B, 31),
    ("avx512vbmi", 0, C, 1),
    ("avx512_vbmi2", 0, C, 6),
    ("avx512_vnni", 0, C, 11),
    ("avx512_bitalg", 0, C, 12),
    ("avx512_vpopcntdq", 0, C, 14),
    ("avx512_vp2intersect", 0, D, 8),
    ("avx512_fp16", 0, D, 23),
    ("avx512_bf16", 1, A, 5),
    ("avx_ifma", 1, A, 23),
];

/// Whether an instruction runs only on a processor with AVX-512.
pub fn wants_avx512(i: &iced_x86::Instruction) -> bool {
    use iced_x86::EncodingKind as E;
    use CpuidFeature::{AVX512BW, AVX512DQ, AVX512F, AVX_IFMA};
    let of = |f: &CpuidFeature| matches!(f, AVX512F | AVX512BW | AVX512DQ | AVX_IFMA);
    match i.code().encoding() {
        E::EVEX => true,
        E::VEX => i.code().cpuid_features().iter().any(of),
        _ => false,
    }
}

fn wider(c: &Cpu, sub: u32, reg: usize) -> u32 {
    let has = WIDER.iter().filter(|w| c.profile.has_avx512() && (w.1, w.2) == (sub, reg));
    has.fold(0, |v, w| v | 1 << w.3)
}

pub fn knows(feat: u64, needs_: &[CpuidFeature]) -> bool {
    feat == 0 || needs_.iter().all(|f| needs(*f).is_none_or(|h| can(feat, h)))
}

pub fn can(feat: u64, h: Has) -> bool {
    feat == 0 || feat >> h as u32 & 1 != 0
}

pub fn decoder(feat: u64) -> u32 {
    use iced_x86::DecoderOptions as O;
    let mut o = O::NONE;
    if !can(feat, Has::Lzcnt) {
        o |= O::NO_MPFX_0FBD
    }
    if !can(feat, Has::Bmi1) {
        o |= O::NO_MPFX_0FBC
    }
    o
}

fn place(name: &str) -> Option<usize> {
    let plain = |s: &str| s.to_lowercase().replace(['-', '_', ' '], "");
    MODELS.iter().position(|m| plain(m.name) == plain(name))
}

pub fn find(name: &str) -> Option<&'static Model> {
    place(name).map(|i| &MODELS[i])
}

/// Units of [`Cpu::tsc`] in one microsecond, for every model.
const CLOCK: u32 = 3000;

impl Cpu {
    /// The time stamp counter that programs read. [`Cpu::tsc`] is the clock of the machine behind it, which programs
    /// cannot set.
    pub fn time_stamp(&self) -> u64 {
        self.profile.cycles(self.tsc()).wrapping_add(self.regs.sys[crate::x86sys::at::TSC_ADJUST])
    }

    /// Like [`Cpu::spend`], in cycles of this model.
    pub(crate) fn takes(&mut self, cycles: u64, more: u64) {
        let (clock, mhz) = (CLOCK as u64, self.profile.model().mhz.0 as u64);
        self.spend(cycles * clock / mhz, more * clock / mhz)
    }
}

impl Profile {
    /// The cycles of the time stamp counter in a time of [`Cpu::tsc`].
    pub fn cycles(&self, time: u64) -> u64 {
        match self.model().mhz.0 {
            CLOCK => time,
            mhz => (time as u128 * mhz as u128 / CLOCK as u128) as u64,
        }
    }

    pub fn has_avx512(&self) -> bool {
        self.avx && self.avx512
    }

    pub fn set_model(&mut self, name: &str) -> bool {
        let Some(i) = place(name) else { return false };
        self.model = i as u16;
        self.feat = MODELS[i].has;
        self.avx = can(self.feat, Has::Avx);
        self.avx512 = MODELS[i].avx512;
        self.cores = MODELS[i].count();
        true
    }

    pub fn threads(&self) -> u32 {
        self.model().threads(self.cores)
    }

    pub fn number(&self, i: u32) -> u32 {
        let threads = self.threads();
        if self.model().has == 0 {
            i / threads * 8 + i % threads
        } else {
            i
        }
    }

    pub fn model(&self) -> &'static Model {
        MODELS.get(self.model as usize).unwrap_or(&MODELS[0])
    }
}

pub struct Cache {
    pub level: u32,
    pub kind: u32,
    pub ways: u32,
    pub sets: u32,
}

impl Cache {
    pub fn size(&self) -> u32 {
        self.ways * self.sets / 16
    }
}

impl Model {
    pub fn has(&self) -> u64 {
        self.has
    }

    pub fn can(&self, h: Has) -> bool {
        can(self.has, h)
    }

    pub fn vendor(&self) -> &'static str {
        std::str::from_utf8(self.vendor).unwrap()
    }

    pub fn numbers(&self) -> (u32, u32, u32) {
        let (s, f) = (self.sign, self.sign >> 8 & 15);
        (
            f + if f == 15 { s >> 20 & 255 } else { 0 },
            (s >> 4 & 15) | if f == 6 || f == 15 { s >> 12 & 0xf0 } else { 0 },
            s & 15,
        )
    }

    pub const fn count(&self) -> u32 {
        self.cores.0 * self.cores.1
    }

    pub fn threads(&self, count: u32) -> u32 {
        if count % self.cores.1 == 0 {
            self.cores.1
        } else {
            1
        }
    }

    /// Base and highest speed in MHz. The base is that of the time stamp counter.
    pub fn speeds(&self) -> (u32, u32) {
        self.mhz
    }

    /// Leaf 15h: the speed of the time stamp counter as a fraction of a crystal clock, which some models do not name.
    /// Programs then calculate it from leaf 16h or know it from the manual.
    fn crystal(&self) -> [u32; 4] {
        let (khz, named) = match self.name {
            _ if self.has == 0 => (38_400, true),
            "icelake-client" => (38_400, true),
            "icelake-server" | "snowridge" => (25_000, true),
            "skylake-client" => (24_000, false),
            _ => (25_000, false),
        };
        let own = self.mhz.0 * 1000;
        let (mut a, mut b) = (khz, own);
        while b != 0 {
            (a, b) = (b, a % b)
        }
        let whole = 1 + (khz == a) as u32;
        [khz / a * whole, own / a * whole, if named { khz * 1000 } else { 0 }, 0]
    }

    pub fn caches(&self) -> &'static [Cache] {
        const fn c(level: u32, kind: u32, ways: u32, sets: u32) -> Cache {
            Cache { level, kind, ways, sets }
        }

        const NEW: &[Cache] = &[c(1, 1, 12, 64), c(1, 2, 8, 64), c(2, 3, 10, 2048), c(3, 3, 12, 24576)];
        const OLD: &[Cache] = &[c(1, 1, 8, 64), c(1, 2, 8, 64), c(2, 3, 8, 512), c(3, 3, 16, 8192)];
        const I5: &[Cache] = &[c(1, 1, 8, 64), c(1, 2, 8, 64), c(2, 3, 8, 512), c(3, 3, 12, 8192)];
        match self.has {
            0 => NEW,
            _ if self.brand.contains(" i5-") => I5,
            _ => &OLD[..if self.can(Has::Sse42) { 4 } else { 3 }],
        }
    }

    pub fn flags(&self) -> Option<String> {
        (self.has != 0).then(|| SAYS.iter().filter(|s| can(self.has, s.0)).map(|s| s.1).collect::<Vec<_>>().join(" "))
    }
}

pub fn highest(c: &Cpu) -> u32 {
    c.profile.model().leaf
}

fn hosted(c: &Cpu) -> bool {
    use crate::x86sys::at::{CR0, HOSTED};
    c.regs.sys[CR0] == 0 || c.regs.sys[HOSTED] != 0
}

/// CPUID shows whether the system has enabled XSAVE. Programs ask before they use XGETBV.
fn has_osxsave(c: &Cpu) -> bool {
    use crate::x86sys::at::{CR0, CR4};
    c.regs.sys[CR0] == 0 || c.regs.sys[CR4] & crate::x86sys::OSXSAVE != 0
}

fn here(c: &Cpu) -> u32 {
    if hosted(c) {
        c.profile.number(c.profile.tsc_aux & 0xff)
    } else {
        0
    }
}

fn with(v: [u32; 4], own: u32) -> [u32; 4] {
    [v[0], v[1], v[2], own]
}

fn build(m: &Model, count: u32, leaf: u32, sub: u32) -> [u32; 4] {
    let new = m.has == 0;
    let threads = m.threads(count);
    let thread = threads.trailing_zeros();
    let all = if new { 7 } else { thread + (count / threads).max(1).next_power_of_two().trailing_zeros() };
    match (leaf, sub) {
        (4, _) => m.caches().get(sub as usize).map_or([0; 4], |c| {
            let share = match c.level {
                3 => all,
                2 if new => 3,
                _ => thread,
            };
            let cores = if new { 6 } else { all - thread };
            [
                c.kind | c.level << 5 | 1 << 8 | ((1 << share) - 1) << 14 | ((1 << cores) - 1) << 26,
                (c.ways - 1) << 22 | 63,
                c.sets - 1,
                if new && c.level == 3 { 4 } else { 0 },
            ]
        }),
        (_, 0) => [thread, threads, 1 << 8, 0],
        (_, 1) => [all, count, 2 << 8 | 1, 0],
        _ => [0, 0, sub & 0xff, 0],
    }
}

fn newest(c: &Cpu, leaf: u32, sub: u32) -> [u32; 4] {
    let own = here(c);
    let (m, count, avx) = (c.profile.model(), c.profile.cores, c.profile.avx);
    let user = hosted(c);
    let more = |v: u32| if user { v } else { 0 };
    let bits = |v: &[u32]| v.iter().fold(0u32, |a, b| a | 1 << b);
    let (base, turbo) = m.speeds();
    let all = supported(&c.profile);
    let size = |set: u32| PARTS.iter().rfind(|p| set >> p.0 & 1 != 0).map_or(576, |p| (p.1 + p.2) as u32);
    match leaf {
        1 => {
            let mut f = bits(&[0, 1, 9, 13, 17, 19, 20, 22, 23, 25, 26, 27, 30]);
            if avx {
                f |= bits(&[12, 28, 29])
            }
            if !has_osxsave(c) {
                f &= !(1 << 27)
            }
            let d = bits(&[0, 2, 4, 5, 6, 8, 11, 13, 15, 16, 17, 19, 23, 24, 25, 26, 28]);
            [m.sign, own << 24 | 128 << 16 | 8 << 8, f | more(0x0120_c9bc), d | more(0xa860_528a)]
        }
        2 => [0x00ff_ff01, 0xf0, 0, 0],
        4 => build(m, count, leaf, sub),
        0xb | 0x1f => with(build(m, count, leaf, sub), own),
        5 if user => [64, 64, 3, 0x2020],
        6 => [4 | more(0x17_8ff3), more(2), more(9), 0],
        7 if sub == 0 => {
            // fsgsbase, bmi1, bmi2, erms, rdseed, adx, clflushopt, clwb, sha; x87 data pointer only
            // with an exception (6), no x87 selectors (13)
            let mut f = bits(&[0, 3, 6, 8, 9, 13, 18, 19, 23, 24, 29]);
            let mut g = bits(&[8, 22, 27]); // gfni, rdpid, movdiri
            if avx {
                f |= bits(&[5]);
                g |= bits(&[9, 10])
            }
            // fsrm, serialize
            let d = bits(&[4, 14]) | more(0xfc18_0400);
            [
                if user { 2 } else { 1 },
                f | more(0x0210_8482) | wider(c, 0, B),
                g | more(0x8080_208c) | wider(c, 0, C),
                d | wider(c, 0, D),
            ]
        }
        7 if sub == 1 => [(avx as u32) << 4 | more(0x40_0800) | wider(c, 1, A), 0, 0, 0],
        7 if sub == 2 => [0, 0, 0, more(0x11)],
        0xa if user => [0x0730_0605, 0, 7, 0x8603],
        0xd => match sub {
            0 => [all, size(components(c)), size(all), 0],
            // xsaveopt, xsavec, xgetbv with ecx = 1
            1 => [7 | more(8), places(components(c), true).1 as u32, more(0x1800), 0],
            2 | 5..=7 if all >> sub & 1 != 0 => {
                let p = PARTS.iter().find(|p| p.0 == sub).unwrap();
                [p.1 as u32, p.2 as u32, 0, 0]
            }
            11 => [more(16), 0, more(1), 0],
            12 => [more(24), 0, more(1), 0],
            _ => [0; 4],
        },
        0x14 if user => match sub {
            0 => [1, 0x5f, 7, 0],
            1 => [0x0249_0002, 0x003f_003f, 0, 0],
            _ => [0; 4],
        },
        0x15 => m.crystal(),
        0x16 => [base, turbo, 100, 0],
        0x1c if user => [0x4000_000b, 7, 7, 0],
        0x20 if sub == 0 => [0, more(1), 0, 0],
        0x8000_0000 => [m.more, 0, 0, 0],
        0x8000_0001 => [0, 0, bits(&[0, 5, 8]), bits(&[11, 20, 26, 27, 29])],
        0x8000_0006 => [0, 0, 0x0500_7040, 0],
        0x8000_0007 => [0, 0, 0, 1 << 8],
        0x8000_0008 => [0x302e, 0, 0, 0],
        _ => [0; 4],
    }
}

pub fn cpuid(c: &Cpu, leaf: u32, sub: u32) -> [u32; 4] {
    let (m, cores) = (c.profile.model(), c.profile.cores);
    let intel = m.vendor == INTEL;
    let more = leaf >= 0x8000_0000 && leaf >> 16 == 0x8000 && m.more != 0;
    // above the highest leaf Intel answers with the highest one, AMD with zeros
    let leaf = match leaf {
        l if l <= m.leaf || more && l <= m.more => l,
        _ if intel => m.leaf,
        _ => return [0; 4],
    };
    if m.has == 0 && leaf != 0 && !(0x8000_0002..=0x8000_0004).contains(&leaf) {
        return newest(c, leaf, sub);
    }
    let text = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    let mut v = [0u32; 4];
    let first = matches!(leaf, 1 | 0x8000_0001) || leaf == 7 && sub == 0 || leaf == 0xd && sub == 1;
    if first {
        for s in SAYS.iter().filter(|s| s.2 == leaf && can(m.has, s.0)) {
            v[s.3] |= 1 << s.4
        }
    }
    match leaf {
        0 => v = [m.leaf, text(&m.vendor[..4]), text(&m.vendor[8..]), text(&m.vendor[4..8])],
        1 => {
            v[0] = m.sign;
            v[1] = here(c) << 24 | if can(m.has, Has::Clfsh) { cores << 16 | 8 << 8 } else { 0 };
            if cores > 1 && can(m.has, Has::Sse2) {
                v[3] |= 1 << 28
            }
            if can(m.has, Has::Xsave) && has_osxsave(c) {
                v[2] |= 1 << 27
            }
        }
        2 if intel => v[0] = 0x00ff_ff01,
        4 if intel => v = build(m, cores, 4, sub),
        0xb if intel || m.leaf > 0xd => v = with(build(m, cores, 0xb, sub), here(c)),
        0xd if can(m.has, Has::Xsave) => {
            let (mask, size) = if can(m.has, Has::Avx) { (7, 832) } else { (3, 576) };
            match sub {
                0 => v = [mask, size, size, 0],
                1 => {
                    v[0] = if can(m.has, Has::Xsavec) { 7 } else { 1 };
                    v[1] = if can(m.has, Has::Xsavec) { size } else { 0 }
                }
                2 if mask == 7 => v = [256, 576, 0, 0],
                _ => {}
            }
        }
        0x15 if intel => v = m.crystal(),
        0x16 if intel => v = [m.speeds().0, m.speeds().1, 100, 0],
        0x8000_0000 => {
            v[0] = m.more;
            if !intel {
                (v[1], v[2], v[3]) = (text(&m.vendor[..4]), text(&m.vendor[8..]), text(&m.vendor[4..8]))
            }
        }
        0x8000_0001 if !intel => {
            let one = SAYS.iter().filter(|s| s.2 == 1 && s.3 == D && can(m.has, s.0)).fold(0, |a, s| a | 1u32 << s.4);
            v[0] = m.sign;
            v[3] |= one & 0x0183_f3ff;
            if can(m.has, Has::Sse) {
                v[3] |= 1 << 22
            }
        }
        0x8000_0002..=0x8000_0004 => {
            let mut b = [0u8; 48];
            b[..m.brand.len()].copy_from_slice(m.brand.as_bytes());
            let at = (leaf - 0x8000_0002) as usize * 16;
            (0..4).for_each(|i| v[i] = text(&b[at + 4 * i..at + 4 * i + 4]))
        }
        0x8000_0006 => v[2] = 0x0100_6040,
        0x8000_0007 if can(m.has, Has::Sse42) || can(m.has, Has::Sse4a) => v[3] = 1 << 8,
        0x8000_0008 => {
            v[0] = if can(m.has, Has::Lm) { 0x3027 } else { 0x2020 };
            if !intel {
                v[2] = cores - 1
            }
        }
        X1E => (v[0], v[1]) = (here(c), here(c)),
        _ => {}
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::{Mem, R, W, X};
    use crate::{Exit, Fault};

    fn machine(name: &str, code: &[u8]) -> Box<Cpu> {
        let mut m = Mem::new();
        m.map_zero(0x1000, 0x2000, R | W | X);
        let mut c = Cpu::new(m);
        assert!(c.profile.set_model(name), "{name}");
        c.poke(0x1000, code);
        c.regs.pc = 0x1000;
        c.regs.r[6] = 0x2000;
        c
    }

    #[test]
    fn models_say_what_they_do() {
        assert!(SAYS.len() < 64);
        let probes: [(Has, &[u8]); 12] = [
            (Has::Sse3, &[0xf2, 0x0f, 0x7c, 0xc1]),
            (Has::Ssse3, &[0x66, 0x0f, 0x38, 0, 0xc1]),
            (Has::Sse41, &[0x66, 0x0f, 0x38, 0x10, 0xc1]),
            (Has::Sse42, &[0x66, 0x0f, 0x38, 0x37, 0xc1]),
            (Has::Popcnt, &[0xf3, 0x0f, 0xb8, 0xc3]),
            (Has::Aes, &[0x66, 0x0f, 0x38, 0xdc, 0xc1]),
            (Has::Avx, &[0xc5, 0xf8, 0x58, 0xc1]),
            (Has::Avx2, &[0xc5, 0xfd, 0xfc, 0xc1]),
            (Has::Fma, &[0xc4, 0xe2, 0x71, 0x98, 0xc2]),
            (Has::Bmi2, &[0xc4, 0xe2, 0x71, 0xf7, 0xc3]),
            (Has::Sha, &[0x0f, 0x38, 0xc8, 0xc1]),
            (Has::D3now, &[0x0f, 0x0f, 0xc1, 0x9e]),
        ];
        for m in MODELS[1..].iter().filter(|m| m.has != 0) {
            for (h, code) in probes {
                let mut c = machine(m.name, code);
                let says = {
                    let s = SAYS.iter().find(|s| s.0 == h).unwrap();
                    s.2 & 0x7fff_ffff <= m.leaf & 0x7fff_ffff && cpuid(&c, s.2, 0)[s.3] >> s.4 & 1 != 0
                };
                let want = if can(m.has, h) { Exit::Limit } else { Exit::Fault(Fault::Invalid) };
                assert_eq!((c.run(1), says), (want, can(m.has, h)), "{} {h:?}", m.name)
            }
        }
    }

    #[test]
    fn counting_zeros_on_an_old_processor() {
        for (name, want) in [("nehalem", 4), ("haswell", 27)] {
            let mut c = machine(name, &[0xf3, 0x0f, 0xbd, 0xc3]);
            c.regs.r[3] = 0x10;
            assert_eq!(c.run(1), Exit::Limit);
            assert_eq!(c.regs.r[0], want, "{name}")
        }
    }

    /// Programs compare the speed in the brand with the time stamp counter.
    #[test]
    fn everything_names_the_speed_of_the_time_stamp_counter() {
        for m in MODELS {
            let c = machine(m.name, &[]);
            let (base, turbo) = m.speeds();
            let second = CLOCK as u64 * 1_000_000;
            assert_eq!(c.profile.cycles(second), base as u64 * 1_000_000, "{}", m.name);
            assert!(turbo >= base, "{}", m.name);
            if let Some(ghz) = m.brand.split_once("@ ").and_then(|b| b.1.strip_suffix("GHz")) {
                let named = ghz.parse::<f64>().unwrap() * 1000.0;
                assert!((named - base as f64).abs() < 10.0, "{}", m.name)
            }
            if m.vendor == INTEL && m.leaf >= 0x15 {
                let [down, up, named, _] = cpuid(&c, 0x15, 0);
                let khz =
                    if named != 0 { named / 1000 } else { [25_000, 24_000][(m.name == "skylake-client") as usize] };
                assert_eq!(khz as u64 * up as u64 / down as u64, base as u64 * 1000, "{}", m.name)
            }
            if m.vendor == INTEL && m.leaf >= 0x16 {
                assert_eq!(cpuid(&c, 0x16, 0)[..2], [base, turbo], "{}", m.name)
            }
        }
        assert_eq!(cpuid(&machine("alderlake", &[]), 0x15, 0), [8, 625, 38_400_000, 0]);
        assert_eq!(cpuid(&machine("skylake-client", &[]), 0x15, 0), [2, 250, 0, 0])
    }

    /// Two reads one after the other, with 1000 instructions between them, and `cpuid`.
    #[test]
    fn programs_read_cycles_of_their_model() {
        // rdtsc; mov r8, rax; mov ecx, 500; dec ecx; jnz; rdtsc
        let loops: &[u8] = &[0x0f, 0x31, 0x49, 0x89, 0xc0, 0xb9, 0xf4, 1, 0, 0, 0xff, 0xc9, 0x75, 0xfc, 0x0f, 0x31];
        // rdtsc; mov r8, rax; xor eax, eax; cpuid; rdtsc
        let asks: &[u8] = &[0x0f, 0x31, 0x49, 0x89, 0xc0, 0x31, 0xc0, 0x0f, 0xa2, 0x0f, 0x31];
        let time = |name: &str, code: &[u8], steps: u64| {
            let mut c = machine(name, code);
            c.profile.tsc0 = 3_000_000;
            assert_eq!(c.run(1), Exit::Limit);
            let first = c.regs.r[0];
            assert_eq!(first, c.profile.model().speeds().0 as u64 * 1000);
            assert_eq!(c.run(steps), Exit::Limit);
            (c.regs.r[0] - c.regs.r[8], c.profile.model().speeds().0 as u64)
        };
        for name in ["alderlake", "nehalem", "epyc", "opteron-g4", "denverton"] {
            let (passed, mhz) = time(name, loops, 1004);
            let own = 1003 * mhz / 1000;
            assert!((own + 13..=own + 23).contains(&passed), "{name}: {passed} after {own}");
            let (passed, _) = time(name, asks, 5);
            assert!((110 + 14..=110 + 63 + 23 + 16).contains(&passed), "{name}: {passed} for cpuid")
        }
    }

    #[test]
    fn the_system_decides_about_xsave() {
        use crate::x86sys::{at::CR4, OSXSAVE};
        for name in ["alderlake", "haswell"] {
            let mut c = machine(name, &[]);
            let shown = |c: &Cpu| cpuid(c, 1, 0)[2] >> 27 & 1 != 0;
            assert!(shown(&c), "{name}");
            crate::arch::kinds::find("x64").unwrap().begin(&mut c);
            assert!(shown(&c), "{name}");
            c.regs.sys[CR4] &= !OSXSAVE;
            assert!(!shown(&c), "{name}")
        }
    }

    #[test]
    fn names_and_numbers() {
        let mut p = Profile::default();
        assert!(p.set_model("Skylake_Client") && p.avx && !p.set_model("z80"));
        assert_eq!((p.model().vendor(), p.model().numbers()), ("GenuineIntel", (6, 94, 3)));
        assert!(p.set_model("epyc"));
        assert_eq!((p.model().vendor(), p.model().numbers()), ("AuthenticAMD", (23, 1, 2)));
        assert!(p.model().flags().unwrap().contains(" sse4a "));
        assert!(p.set_model("alderlake") && p.feat == 0 && p.model().flags().is_none());
        assert!(MODELS.iter().all(|m| m.brand.len() < 48))
    }
}
