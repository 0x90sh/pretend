//! Instructions that stay as they are: by the name of their intrinsic, or as assembly with the
//! values they take.

use crate::ex::{Show, E, X};
use crate::gen::{Gen, Want};
use crate::kind::{plain, INT, T};
use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, Mnemonic as M, NasmFormatter, OpKind};
use pretend_ssa::{Mem, Native, Place, Spot, Ty};

const RAX: Spot = Spot::Reg(0);
const RCX: Spot = Spot::Reg(1);
const RSI: Spot = Spot::Reg(6);
const RDI: Spot = Spot::Reg(7);

/// Intrinsics that take the operands in their order and then the constant.
fn by_operands(m: M) -> Option<&'static str> {
    Some(match m {
        M::Aesenc | M::Vaesenc => "_mm_aesenc_si128",
        M::Aesenclast | M::Vaesenclast => "_mm_aesenclast_si128",
        M::Aesdec | M::Vaesdec => "_mm_aesdec_si128",
        M::Aesdeclast | M::Vaesdeclast => "_mm_aesdeclast_si128",
        M::Aesimc | M::Vaesimc => "_mm_aesimc_si128",
        M::Aeskeygenassist | M::Vaeskeygenassist => "_mm_aeskeygenassist_si128",
        M::Pclmulqdq | M::Vpclmulqdq => "_mm_clmulepi64_si128",
        M::Sha1msg1 => "_mm_sha1msg1_epu32",
        M::Sha1msg2 => "_mm_sha1msg2_epu32",
        M::Sha1nexte => "_mm_sha1nexte_epu32",
        M::Sha1rnds4 => "_mm_sha1rnds4_epu32",
        M::Sha256msg1 => "_mm_sha256msg1_epu32",
        M::Sha256msg2 => "_mm_sha256msg2_epu32",
        M::Sha256rnds2 => "_mm_sha256rnds2_epu32",
        M::Pcmpestri | M::Vpcmpestri => "_mm_cmpestri",
        M::Pcmpistri | M::Vpcmpistri => "_mm_cmpistri",
        M::Pcmpestrm | M::Vpcmpestrm => "_mm_cmpestrm",
        M::Pcmpistrm | M::Vpcmpistrm => "_mm_cmpistrm",
        M::Mpsadbw | M::Vmpsadbw => "_mm_mpsadbw_epu8",
        M::Dpps | M::Vdpps => "_mm_dp_ps",
        M::Phminposuw | M::Vphminposuw => "_mm_minpos_epu16",
        M::Pause => "_mm_pause",
        M::Mfence => "_mm_mfence",
        M::Lfence => "_mm_lfence",
        M::Sfence => "_mm_sfence",
        M::Cpuid => "__cpuid",
        M::Rdtsc => "__rdtsc",
        M::Rdtscp => "__rdtscp",
        M::Rdpmc => "__readpmc",
        M::Xgetbv => "_xgetbv",
        M::Rdrand => "_rdrand",
        M::Rdseed => "_rdseed",
        M::Int3 => "__debugbreak",
        M::Ud2 => "__ud2",
        M::Hlt => "__halt",
        M::Pushfq | M::Pushfd => "__readeflags",
        M::Popfq | M::Popfd => "__writeeflags",
        M::Cli => "_disable",
        M::Sti => "_enable",
        M::Syscall => "__syscall",
        M::Sysenter => "__sysenter",
        M::Ldmxcsr | M::Vldmxcsr => "_mm_setcsr",
        M::Stmxcsr | M::Vstmxcsr => "_mm_getcsr",
        M::Fldcw => "__fldcw",
        M::Prefetchnta | M::Prefetcht0 | M::Prefetcht1 | M::Prefetcht2 => "_mm_prefetch",
        M::Clflush => "_mm_clflush",
        _ => return None,
    })
}

fn string_name(i: &Instruction) -> Option<(&'static str, bool)> {
    if !i.has_rep_prefix() {
        return None;
    }
    Some(match i.mnemonic() {
        M::Movsb => ("__movsb", true),
        M::Movsw => ("__movsw", true),
        M::Movsd => ("__movsd", true),
        M::Movsq => ("__movsq", true),
        M::Stosb => ("__stosb", false),
        M::Stosw => ("__stosw", false),
        M::Stosd => ("__stosd", false),
        M::Stosq => ("__stosq", false),
        _ => return None,
    })
}

fn size_name(name: &str, i: &Instruction) -> String {
    match i.memory_size().size() {
        1 => format!("{name}8"),
        2 => format!("{name}16"),
        8 => format!("{name}64"),
        _ => name.into(),
    }
}

impl Gen<'_> {
    pub fn native(&mut self, n: u32) -> E {
        let f = self.f;
        let n = &f.natives[n as usize];
        let t = match &n.outs[..] {
            [] => T::Void,
            // the flags and masks are numbers too
            [x, ..] => plain(x.1, false),
        };
        let e = match self.arm {
            Some(arm) => self.arm_native(n, t, arm),
            None => {
                let i = Decoder::with_ip(f.bits, &n.code, n.at, DecoderOptions::NONE).decode();
                self.known_native(n, &i, t).unwrap_or_else(|| self.assembly(n, &i, t))
            }
        };
        if n.effects.writes || n.effects.state || n.effects.stops {
            self.x.acts.insert(e);
        }
        if n.effects.reads {
            self.x.reads.insert(e);
        }
        if n.effects.stops {
            self.x.stops.insert(e);
        }
        e
    }

    fn known_native(&mut self, n: &Native, i: &Instruction, t: T) -> Option<E> {
        let of = |s: Spot| n.ins.iter().position(|p| *p == Place::Fixed(s)).map(|k| n.args[k]);
        if let Some((name, copy)) = string_name(i) {
            let from = if copy { of(RSI)? } else { of(RAX)? };
            let all = [of(RDI)?, from, of(RCX)?];
            let args = all.iter().map(|v| self.value(*v, Want::Any).e).collect();
            return (n.ins.len() == 3).then(|| self.x.call(name, args, t));
        }
        let place = |k: u32| n.ins.iter().position(|p| matches!(p, Place::Address(x) if *x as u32 == k));
        let operand = |k: u32| n.ins.iter().position(|p| matches!(p, Place::Operand(x) if *x as u32 == k));
        let locked = i.has_lock_prefix() || i.mnemonic() == M::Xchg;
        let name = match i.mnemonic() {
            M::Xadd => "_InterlockedExchangeAdd",
            M::Xchg => "_InterlockedExchange",
            M::Cmpxchg => "_InterlockedCompareExchange",
            _ => "",
        };
        if let (true, false, Some(p), Some(v)) = (locked, name.is_empty(), place(0), operand(1)) {
            let mut args = vec![self.value(n.args[p], Want::Any).e, self.value(n.args[v], Want::Any).e];
            args.extend(of(RAX).map(|v| self.value(v, Want::Any).e));
            let flat = i.segment_prefix() == iced_x86::Register::None;
            return (flat && args.len() == n.args.len()).then(|| self.x.call(&size_name(name, i), args, t));
        }
        let name = by_operands(i.mnemonic())?;
        // the same instruction for longer vectors has another name
        if n.outs.iter().any(|o| matches!(o.1, Ty::V256 | Ty::V512)) {
            return None;
        }
        let mut order: Vec<usize> = (0..n.ins.len()).collect();
        order.sort_by_key(|k| match n.ins[*k] {
            Place::Operand(x) | Place::Address(x) => x as u32,
            Place::Fixed(_) => 0x100,
        });
        let mut args: Vec<E> = order.iter().map(|k| self.input(n, i, *k)).collect();
        for k in 0..i.op_count() {
            if matches!(i.op_kind(k), OpKind::Immediate8 | OpKind::Immediate32) {
                args.push(self.x.num(i.immediate(k) as i128, Show::Auto))
            }
        }
        Some(self.x.call(name, args, t))
    }

    /// The value of an operand, read from memory if it is there.
    fn input(&mut self, n: &Native, i: &Instruction, k: usize) -> E {
        let v = n.args[k];
        let vector = n.outs.first().is_some_and(|o| o.1 == Ty::V128);
        match n.ins[k] {
            Place::Address(_) if vector && i.memory_size().size() == 16 => self.lvalue(v, Mem::FLAT, Ty::V128, false),
            _ => self.value(v, Want::Any).e,
        }
    }

    fn assembly(&mut self, n: &Native, i: &Instruction, t: T) -> E {
        let mut form = NasmFormatter::new();
        form.options_mut().set_space_after_operand_separator(true);
        form.options_mut().set_hex_prefix("0x");
        form.options_mut().set_hex_suffix("");
        let mut text = String::new();
        if i.is_invalid() {
            let bytes: Vec<String> = n.code.iter().map(|b| format!("{b:02x}")).collect();
            text = format!("bytes {}", bytes.join(" "))
        } else {
            form.format(i, &mut text)
        }
        let word = self.x.word(&format!("\"{text}\""), INT);
        let mut args = vec![word];
        for (p, v) in n.ins.iter().zip(&n.args) {
            let name = match p {
                Place::Operand(k) if (*k as u32) < i.op_count() && i.op_kind(*k as u32) == OpKind::Register => {
                    form.format_register(i.op_register(*k as u32)).to_string()
                }
                Place::Operand(k) => format!("op{k}"),
                Place::Address(_) => "mem".into(),
                Place::Fixed(s) => s.to_string(),
            };
            let e = self.value(*v, Want::Any).e;
            args.push(self.x.add(X::Named(name.as_str().into(), e), INT))
        }
        self.x.call("asm", args, t)
    }
}
