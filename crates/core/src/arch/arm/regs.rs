use super::sys::{cp15, sp, ELR_HYP, FPEXC, FPINST};
use super::{Slot, FPF, GE, TLS};

macro_rules! names {
    ($($n:expr => $s:expr,)*) => { &[$(($n, $s)),*] };
}

const fn x(i: u8) -> Slot {
    Slot::R(i, 0, 32)
}

const fn s(i: u8) -> Slot {
    Slot::V(i / 4, i % 4 * 4, 4)
}

const fn d(i: u8) -> Slot {
    Slot::V(i / 2, i % 2 * 8, 8)
}

const fn q(i: u8) -> Slot {
    Slot::V(i, 0, 16)
}

const fn p(i: u16) -> Slot {
    Slot::Special(i)
}

const fn m(i: u16) -> Slot {
    Slot::Special(sp::M + i)
}

const fn bank(i: u16, what: u16) -> Slot {
    Slot::Special(sp::BANK + 4 * i + what)
}

pub static REGS: &[(&str, Slot)] = names! {
    "r0" => x(0), "r1" => x(1), "r2" => x(2), "r3" => x(3), "r4" => x(4), "r5" => x(5), "r6" => x(6), "r7" => x(7),
    "r8" => x(8), "r9" => x(9), "r10" => x(10), "r11" => x(11), "r12" => x(12), "sp" => x(13), "lr" => x(14), "pc" => Slot::Pc,
    "cpsr" => Slot::Flags,
    "d0" => d(0), "d1" => d(1), "d2" => d(2), "d3" => d(3), "d4" => d(4), "d5" => d(5), "d6" => d(6), "d7" => d(7),
    "d8" => d(8), "d9" => d(9), "d10" => d(10), "d11" => d(11), "d12" => d(12), "d13" => d(13), "d14" => d(14), "d15" => d(15),
    "d16" => d(16), "d17" => d(17), "d18" => d(18), "d19" => d(19), "d20" => d(20), "d21" => d(21), "d22" => d(22), "d23" => d(23),
    "d24" => d(24), "d25" => d(25), "d26" => d(26), "d27" => d(27), "d28" => d(28), "d29" => d(29), "d30" => d(30), "d31" => d(31),
    "fpscr" => p(sp::FPSCR),
};

pub static MORE: &[(&str, Slot)] = names! {
    "r13" => x(13), "r14" => x(14), "r15" => Slot::Pc, "sb" => x(9), "sl" => x(10), "fp" => x(11), "ip" => x(12),
    "s0" => s(0), "s1" => s(1), "s2" => s(2), "s3" => s(3), "s4" => s(4), "s5" => s(5), "s6" => s(6), "s7" => s(7),
    "s8" => s(8), "s9" => s(9), "s10" => s(10), "s11" => s(11), "s12" => s(12), "s13" => s(13), "s14" => s(14), "s15" => s(15),
    "s16" => s(16), "s17" => s(17), "s18" => s(18), "s19" => s(19), "s20" => s(20), "s21" => s(21), "s22" => s(22), "s23" => s(23),
    "s24" => s(24), "s25" => s(25), "s26" => s(26), "s27" => s(27), "s28" => s(28), "s29" => s(29), "s30" => s(30), "s31" => s(31),
    "q0" => q(0), "q1" => q(1), "q2" => q(2), "q3" => q(3), "q4" => q(4), "q5" => q(5), "q6" => q(6), "q7" => q(7),
    "q8" => q(8), "q9" => q(9), "q10" => q(10), "q11" => q(11), "q12" => q(12), "q13" => q(13), "q14" => q(14), "q15" => q(15),
    "n" => Slot::Flag(31), "z" => Slot::Flag(30), "c" => Slot::Flag(29), "v" => Slot::Flag(28), "q" => Slot::Flag(27),
    "ge" => Slot::R(GE, 0, 4), "t" => Slot::Flag(5), "itstate" => p(sp::ITSTATE), "mode" => p(sp::MODE),
    "apsr" => p(sp::APSR), "apsr_nzcvqg" => p(sp::APSR), "apsr_nzcv" => p(sp::APSR_NZCV), "apsr_nzcvq" => p(sp::APSR_NZCVQ), "apsr_g" => p(sp::APSR_G),
    "spsr" => p(sp::SPSR), "fpscr_nzcv" => p(sp::FPSCR_NZCV), "fpsid" => p(sp::FPSID), "mvfr0" => p(sp::MVFR0), "mvfr1" => p(sp::MVFR0 + 1), "mvfr2" => p(sp::MVFR0 + 2),
    "fpexc" => Slot::Sys(FPEXC as u8, 32), "fpinst" => Slot::Sys(FPINST as u8, 32), "fpinst2" => Slot::Sys(FPINST as u8 + 1, 32),
    "xpsr" => Slot::Flags, "iapsr" => m(1), "eapsr" => m(2), "ipsr" => m(5), "epsr" => m(6), "iepsr" => m(7),
    "vtor" => Slot::Special(sp::VTOR), "msp" => m(8), "psp" => m(9), "msplim" => m(10), "psplim" => m(11), "primask" => m(16), "basepri" => m(17), "basepri_max" => m(18),
    "faultmask" => m(19), "control" => m(20), "msp_ns" => m(0x88), "psp_ns" => m(0x89), "msplim_ns" => m(0x8a), "psplim_ns" => m(0x8b),
    "primask_ns" => m(0x90), "basepri_ns" => m(0x91), "faultmask_ns" => m(0x93), "control_ns" => m(0x94), "sp_ns" => m(0x98),
    "iapsr_g" => m(1), "iapsr_nzcvq" => m(1), "iapsr_nzcvqg" => m(1), "eapsr_g" => m(2), "eapsr_nzcvq" => m(2), "eapsr_nzcvqg" => m(2),
    "xpsr_g" => Slot::Flags, "xpsr_nzcvq" => Slot::Flags, "xpsr_nzcvqg" => Slot::Flags,
    "tpidruro" => x(TLS), "tls" => x(TLS), "c13_c0_3" => x(TLS), "tpidrurw" => cp15(13, 0, 0, 2), "c13_c0_2" => cp15(13, 0, 0, 2), "tpidrprw" => cp15(13, 0, 0, 4),
    "sctlr" => cp15(1, 0, 0, 0), "actlr" => cp15(1, 0, 0, 1), "cpacr" => cp15(1, 0, 0, 2), "c1_c0_2" => cp15(1, 0, 0, 2), "scr" => cp15(1, 0, 1, 0), "nsacr" => cp15(1, 0, 1, 2),
    "ttbr0" => cp15(2, 0, 0, 0), "ttbr1" => cp15(2, 0, 0, 1), "ttbcr" => cp15(2, 0, 0, 2), "dacr" => cp15(3, 0, 0, 0), "dfsr" => cp15(5, 0, 0, 0), "ifsr" => cp15(5, 0, 0, 1),
    "dfar" => cp15(6, 0, 0, 0), "ifar" => cp15(6, 0, 0, 2), "par" => cp15(7, 0, 4, 0), "prrr" => cp15(10, 0, 2, 0), "nmrr" => cp15(10, 0, 2, 1), "vbar" => cp15(12, 0, 0, 0),
    "contextidr" => cp15(13, 0, 0, 1), "midr" => cp15(0, 0, 0, 0), "ctr" => cp15(0, 0, 0, 1), "mpidr" => cp15(0, 0, 0, 5), "csselr" => cp15(0, 2, 0, 0),
    "sp_usr" => bank(0, 0), "lr_usr" => bank(0, 1), "sp_svc" => bank(1, 0), "lr_svc" => bank(1, 1), "spsr_svc" => bank(1, 2), "sp_abt" => bank(2, 0), "lr_abt" => bank(2, 1), "spsr_abt" => bank(2, 2),
    "sp_und" => bank(3, 0), "lr_und" => bank(3, 1), "spsr_und" => bank(3, 2), "sp_irq" => bank(4, 0), "lr_irq" => bank(4, 1), "spsr_irq" => bank(4, 2),
    "sp_fiq" => bank(5, 0), "lr_fiq" => bank(5, 1), "spsr_fiq" => bank(5, 2), "sp_mon" => bank(6, 0), "lr_mon" => bank(6, 1), "spsr_mon" => bank(6, 2),
    "sp_hyp" => bank(7, 0), "spsr_hyp" => bank(7, 2), "elr_hyp" => Slot::Sys(ELR_HYP as u8, 32), "fpflags" => Slot::R(FPF, 0, 4),
};
