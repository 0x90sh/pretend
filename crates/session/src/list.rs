//! Disassembly: instructions with the names and strings their addresses stand for, and the bounds of
//! functions.

use crate::expr;
use crate::flow::{self, Fixed, Seen};
use crate::names::Names;
use crate::origin::any_text;
use crate::say::{plain, some, Reply};
use crate::session::Session;
use crate::through::Detour;
use iced_x86::{Decoder, FlowControl, Instruction, Mnemonic, OpKind, Register};
use pretend_core::arch::Arch;
use pretend_core::ir::K;
use pretend_core::lift::On;
use pretend_core::mem::{W, X};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq)]
pub enum Part {
    Count(usize),
    Until(u64),
    Rest,
    All,
}

const MOST_SPAN: u64 = 1 << 20;
const MOST_INSNS: usize = 50_000;
/// Protected functions leave for the packer within their first instructions.
const HEAD: usize = 8;
const MOST_BEFORE: u64 = 1 << 16;
const MOST_CALLS: u64 = 8 << 20;
const MOST_CALLS_OTHERS: u64 = 1 << 19;
const MOST_CASES: usize = 4096;
const MOST_ZEROS: u64 = 64 << 20;

pub struct Numbers {
    now: u64,
    from: u64,
    to: u64,
    seen: Arc<HashMap<u64, Seen>>,
}

struct One {
    x86: Instruction,
    other: Option<pretend_text::Insn>,
    valid: bool,
    to: Option<u64>,
    call: bool,
    over: bool,
    delayed: bool,
    empty: bool,
}

impl Session {
    /// Why the emulated processor does not run an instruction that others have.
    pub fn not_there(&mut self, pc: u64) -> Option<String> {
        use iced_x86::{Decoder, Mnemonic as M};
        use pretend_core::model::{wants_avx512, AVX512};
        let (model, mut b) = (self.m.cpu.profile.model(), [0; 15]);
        let n = self.m.cpu.peek(pc, &mut b);
        let r = &self.m.cpu.regs;
        let i = Decoder::with_ip(r.bits, &b[..n], pc, 0).decode();
        if r.arch != pretend_core::arch::Arch::X86 || matches!(i.mnemonic(), M::INVALID | M::Ud0 | M::Ud1 | M::Ud2) {
            return None;
        }
        if wants_avx512(&i) && !self.m.cpu.profile.has_avx512() {
            return Some(format!("it belongs to AVX-512, which the processor has with --arch {AVX512}"));
        }
        (model.has() != 0)
            .then(|| format!("{} does not have it. Without --arch a recent processor is used", model.name))
    }

    pub fn insn_text(&mut self, at: u64) -> String {
        match self.insns(at, 1).into_iter().next() {
            Some((_, _, t)) => t,
            None => "not readable".into(),
        }
    }

    /// The text of an instruction that ran at another moment than this one.
    pub fn lasting_text(&mut self, at: u64) -> String {
        self.lasting = true;
        let t = self.insn_text(at);
        self.lasting = false;
        t
    }

    fn is_unsteady(&self, at: u64) -> bool {
        self.lasting && self.m.cpu.mem.region(at).is_some_and(|g| g.prot & W != 0)
    }

    pub fn insns(&mut self, at: u64, n: usize) -> Vec<(u64, Vec<u8>, String)> {
        let bits = self.names.bits_at(&mut self.m, at);
        let mut out = vec![];
        let way = self.way_of_code(at);
        let mut at = self.m.cpu.regs.arch.code_at(at);
        let numbers = self.numbers(at, None);
        for _ in 0..n {
            let Some((i, b, t)) = self.insn(at | way, bits) else { break };
            let next = at.wrapping_add(b.len() as u64);
            let note = self.note(&i, bits, numbers.get(&at));
            out.push((at, b, if note.is_empty() { t } else { format!("{t}   ; {note}") }));
            at = next
        }
        out
    }

    fn numbers(&mut self, at: u64, known: Option<(u64, u64)>) -> Arc<HashMap<u64, Seen>> {
        let r = &self.m.cpu.regs;
        if r.arch == Arch::X86 && (r.bits != 32 || !matches!(self.m.sys.os, pretend_os::Os::Linux(_))) {
            return Default::default();
        }
        let tag = self.way_of_code(at);
        let at = self.m.cpu.regs.arch.code_at(at);
        let now = self.m.cpu.icount;
        if let Some(l) = self
            .numbers
            .as_ref()
            .filter(|l| known.map_or((l.from..l.to).contains(&at), |k| k == (l.from, l.to) && l.now == now))
        {
            return l.seen.clone();
        }
        let (from, to) = known.unwrap_or_else(|| {
            let (a, b, _) = self.extent(at);
            (a, b)
        });
        let seen = if to - from > MOST_SPAN {
            Default::default()
        } else {
            let x = self.fixed(at);
            Arc::new(flow::walk(&mut self.m.cpu, from, to, tag, &x))
        };
        self.numbers = Some(Numbers { now, from, to, seen: seen.clone() });
        seen
    }

    pub fn fixed(&mut self, at: u64) -> Fixed {
        let Some(x) = Names::module_of(&self.m, at) else { return Fixed::default() };
        let tables = self.names.tables_of(&mut self.m, &x);
        let base = match (self.m.cpu.regs.arch, self.m.cpu.regs.bits) {
            (Arch::Riscv, _) => 3,
            (Arch::Ppc, 64) => 2,
            _ => return Fixed { tables, base: None },
        };
        if let Some(b) = self.bases.get(&x.base) {
            return Fixed { tables, base: b.map(|v| (base, v)) };
        }
        let mut found = None;
        if let Some(e) = self.names.start_of(&mut self.m, &x) {
            let (a, b) = self.jumps_end(e);
            let tag = self.way_of_code(e);
            let seen = flow::walk(&mut self.m.cpu, a, b, tag, &Fixed::default());
            let made = seen.iter().filter_map(|(at, s)| Some((*at, s.made?))).filter(|m| m.1 .0 == base);
            found = made.max().map(|m| m.1 .1)
        }
        self.bases.insert(x.base, found);
        Fixed { tables, base: found.map(|v| (base, v)) }
    }

    fn note(&mut self, i: &One, bits: u32, seen: Option<&Seen>) -> String {
        if !i.valid {
            return String::new();
        }
        let load = match &i.other {
            Some(o) => o.told.as_ref().is_some_and(|t| t.ops.iter().any(|o| o.k == K::Load && o.sz as u32 * 8 == bits)),
            None => {
                let n = self.note_on(&i.x86, bits);
                if !n.is_empty() || seen.is_none() {
                    return n;
                }
                i.x86.mnemonic() == Mnemonic::Mov && i.x86.op1_kind() == OpKind::Memory
            }
        };
        if let Some(t) = i.to {
            return self.real_name(t).unwrap_or_default();
        }
        let Some(seen) = seen else { return String::new() };
        if let Some(t) = seen.to {
            return self.real_name(t).unwrap_or(format!("{t:#x}"));
        }
        if i.over || i.call {
            return String::new();
        }
        let bare = matches!(self.m.sys.os, pretend_os::Os::Raw(_));
        let free = |s: &Session, a: u64| bare && a >= 0x1000 && s.m.cpu.mem.region(a).is_none();
        if let Some(a) = seen.place.filter(|_| bare) {
            if let Some(n) = self.board.name(a) {
                return n;
            }
            if free(self, a) {
                return format!("[{a:#x}]");
            }
        }
        if let Some((_, v)) = seen.made.filter(|_| bare) {
            if let Some(n) = self.board.name(v) {
                return format!("{v:#x} {n}");
            }
            let told = i.other.as_ref().and_then(|o| o.told.as_ref());
            let whole = |o: &pretend_core::ir::Op| o.im && o.imm > 0xffff && matches!(o.k, K::Or | K::Movi | K::Add);
            if v > 0xffff && free(self, v) && told.is_some_and(|t| t.ops.iter().any(whole)) {
                return format!("{v:#x}");
            }
        }
        if let Some(a) = seen.place.filter(|a| self.m.cpu.mem.region(*a).is_some()) {
            let v = expr::peek_n(&mut self.m.cpu, a, bits as usize / 8).unwrap_or(0);
            let to = if load && v >= 0x1000 {
                self.quoted_at(v).or_else(|| self.real_name(v).filter(|n| !n.contains("+0x")))
            } else {
                None
            };
            let there = load && Names::module_of(&self.m, v).is_some();
            let beside = self.m.cpu.mem.region(a).is_some_and(|g| g.prot & X != 0);
            return match (self.real_name(a).filter(|_| !beside), to) {
                (Some(n), Some(t)) => format!("{n} -> {t}"),
                (None, Some(t)) => format!("-> {t}"),
                (Some(n), None) => n,
                (None, None) if there && seen.made.is_some() => String::new(),
                (None, None) if load => format!("[{a:#x}] = {v:#x}"),
                _ => format!("[{a:#x}]"),
            };
        }
        if let Some((r, v)) = seen.made.filter(|v| v.1 >= 0x1000 && self.m.cpu.mem.region(v.1).is_some()) {
            let last = match i.other.as_ref().and_then(|o| o.told.as_ref()) {
                Some(t) => t
                    .ops
                    .iter()
                    .any(|o| o.d == r && matches!(o.k, K::Add | K::Lea | K::Or) && !(o.im && o.imm & 0xffff == 0)),
                None => i.x86.mnemonic() == Mnemonic::Lea,
            };
            let name = self.quoted_at(v).or_else(|| self.real_name(v).filter(|n| !n.contains("+0x")));
            return name
                .or_else(|| (last && Names::module_of(&self.m, v).is_some()).then(|| format!("{v:#x}")))
                .unwrap_or_default();
        }
        String::new()
    }

    /// The bits an address needs so that the code there is decoded in the mode of the program. Thumb
    /// and microMIPS set the lowest bit.
    pub fn way_of_code(&mut self, at: u64) -> u64 {
        match self.m.cpu.regs.arch {
            Arch::Arm | Arch::Mips if at & 1 == 0 => {
                self.names.short(&mut self.m, at).map_or(self.m.cpu.regs.pc & 1, |s| s as u64)
            }
            Arch::Arm | Arch::Mips => 1,
            _ => 0,
        }
    }

    /// The function that a stub at an address only jumps to.
    pub fn behind_jumps(&mut self, at: u64) -> u64 {
        let mut a = at;
        for _ in 0..4 {
            let (bits, tag) = (self.names.bits_at(&mut self.m, a), self.way_of_code(a));
            let mut p = a;
            let mut i = self.insn(p | tag, bits);
            if let Some((_, b, _)) = i.as_ref().filter(|i| i.0.empty) {
                p += b.len() as u64;
                i = self.insn(p | tag, bits)
            }
            match i.and_then(|(i, ..)| i.to.filter(|_| i.valid && i.over && !i.call && !i.delayed)) {
                Some(t) => a = self.m.cpu.regs.arch.code_at(t),
                None => break,
            }
        }
        a
    }

    pub fn leads(&mut self, from: u64, place: u64) -> bool {
        let (bits, tag, arch) = (self.names.bits_at(&mut self.m, from), self.way_of_code(from), self.m.cpu.regs.arch);
        let (mut p, place) = (arch.code_at(from), arch.code_at(place));
        for _ in 0..40 {
            if p == place {
                return true;
            }
            let Some((i, b, _)) = self.insn(p | tag, bits).filter(|x| x.0.valid) else { return false };
            let to = i.to.map(|t| arch.code_at(t));
            if i.call && to == Some(place) {
                return true;
            }
            p = match to {
                Some(t) if i.over => t,
                Some(_) if !i.call => return false,
                None if i.over => return false,
                _ => p + b.len() as u64,
            }
        }
        false
    }

    fn insn(&mut self, at: u64, bits: u32) -> Option<(One, Vec<u8>, String)> {
        if self.m.cpu.regs.arch == Arch::X86 {
            let (i, b, t) = self.insn_x86(at, bits)?;
            let valid = !i.is_invalid();
            let over = matches!(
                i.flow_control(),
                FlowControl::Return
                    | FlowControl::UnconditionalBranch
                    | FlowControl::IndirectBranch
                    | FlowControl::Exception
                    | FlowControl::Interrupt
            );
            let empty = i.mnemonic() == Mnemonic::Int3 || i.mnemonic() == Mnemonic::Nop && !t.contains("endbr");
            let to = Some(i.near_branch_target()).filter(|t| *t != 0 && valid);
            return Some((
                One {
                    x86: i,
                    other: None,
                    valid,
                    to,
                    call: i.flow_control() == FlowControl::Call,
                    over,
                    delayed: false,
                    empty,
                },
                b,
                t,
            ));
        }
        let c = &mut self.m.cpu;
        let mut b = [0u8; 24];
        let real = c.regs.arch.code_at(at);
        let k = c.peek(real, &mut b);
        if k == 0 {
            return None;
        }
        let x86 = Instruction::default();
        let Some(i) = pretend_text::read(&c.regs, c.profile.feat, at, &b[..k]) else {
            let n = pretend_text::step(&c.regs).min(k);
            let hex: String = b[..n].iter().map(|x| format!("{x:02x}")).collect();
            let more = pretend_text::foreign(&c.regs, at, &b[..k])
                .map_or(String::new(), |t| format!(", on a different one it is {t}"));
            let one = One {
                x86,
                other: None,
                valid: false,
                to: None,
                call: false,
                over: false,
                delayed: false,
                empty: false,
            };
            return Some((one, b[..n].to_vec(), format!("db {hex}  (not an instruction of this processor{more})")));
        };
        let empty = i.text == "nop" || i.text == "c.nop";
        let one = One {
            x86,
            valid: true,
            to: i.to,
            call: i.on == On::Call,
            over: matches!(i.on, On::Ret | On::Jump),
            delayed: i.delayed,
            empty,
            other: Some(i.clone()),
        };
        Some((one, b[..i.len].to_vec(), i.text))
    }

    fn insn_x86(&mut self, at: u64, bits: u32) -> Option<(Instruction, Vec<u8>, String)> {
        let mut b = [0u8; 15];
        let k = self.m.cpu.peek(at, &mut b);
        if k == 0 {
            return None;
        }
        let i = Decoder::with_ip(bits, &b[..k], at, 0).decode();
        if i.is_invalid() {
            return Some((i, b[..1].to_vec(), format!("db 0x{:02x}  (not an instruction)", b[0])));
        }
        Some((i, b[..i.len()].to_vec(), pretend_text::x86_text(&i)))
    }

    fn real_name(&mut self, at: u64) -> Option<String> {
        let n = self.names.of(&mut self.m, at)?;
        let bare =
            Names::module_of(&self.m, at).is_some_and(|x| n == x.name || n == format!("{}+{:#x}", x.name, at - x.base));
        (!bare).then_some(n)
    }

    fn quoted_at(&mut self, at: u64) -> Option<String> {
        self.any_text_at(at).filter(|t| t.1).map(|t| t.0)
    }

    /// Text in memory, and whether it is surely one. What looks like a short text inside code hardly ever is.
    fn any_text_at(&mut self, at: u64) -> Option<(String, bool)> {
        let prot = self.m.cpu.mem.region(at).filter(|_| !self.is_unsteady(at))?.prot;
        let (t, sure) = any_text(&mut self.m.cpu, at)?;
        let sure = sure && (prot & X == 0 || t.len() >= 8);
        t.contains('"').then_some((t, sure))
    }

    /// The first texts of a table of pointers to texts.
    fn table_at(&mut self, at: u64, word: usize) -> Option<String> {
        if self.is_unsteady(at) {
            return None;
        }
        let (mut texts, mut sure) = (vec![], false);
        for i in 0..4 {
            let to = expr::peek_n(&mut self.m.cpu, at + i * word as u64, word).filter(|t| *t >= 0x1000);
            match to.and_then(|t| self.any_text_at(t)) {
                Some((t, s)) => {
                    texts.push(t);
                    sure |= s
                }
                None => break,
            }
        }
        let more = if texts.len() > 3 { ", ..." } else { "" };
        texts.truncate(3);
        (sure && texts.len() > 1).then(|| format!("-> {}{more}", texts.join(", ")))
    }

    fn note_on(&mut self, i: &Instruction, bits: u32) -> String {
        let w = bits as usize / 8;
        let t = i.near_branch_target();
        if t != 0 {
            return self.real_name(t).unwrap_or_default();
        }
        let indirect = matches!(i.flow_control(), FlowControl::IndirectCall | FlowControl::IndirectBranch);
        for k in 0..i.op_count() {
            match i.op_kind(k) {
                OpKind::Memory => {
                    let fixed = i.is_ip_rel_memory_operand()
                        || i.memory_base() == Register::None && i.memory_index() == Register::None;
                    if !fixed || matches!(i.memory_segment(), Register::FS | Register::GS) {
                        continue;
                    }
                    let a = if i.is_ip_rel_memory_operand() {
                        i.ip_rel_memory_address()
                    } else {
                        i.memory_displacement64()
                    };
                    let name = self.real_name(a);
                    if i.mnemonic() == Mnemonic::Lea {
                        if let Some(t) = self.quoted_at(a) {
                            return t;
                        }
                        return match self.table_at(a, w) {
                            Some(t) => name.map_or(String::new(), |n| format!("{n} ")) + &t,
                            None => name.unwrap_or_default(),
                        };
                    }
                    if name.as_ref().is_some_and(|n| n.contains('@')) {
                        return name.unwrap();
                    }
                    if (indirect || i.memory_size().size() == w && !i.is_stack_instruction()) && !self.is_unsteady(a) {
                        let v = expr::peek_n(&mut self.m.cpu, a, w).unwrap_or(0);
                        let to = if v < 0x1000 {
                            None
                        } else if indirect {
                            self.real_name(v).or_else(|| self.m.cpu.mem.region(v).map(|_| format!("{v:#x}")))
                        } else {
                            self.quoted_at(v).or_else(|| self.real_name(v).filter(|n| !n.contains("+0x")))
                        };
                        if let Some(to) = to {
                            return name.map_or(String::new(), |n| format!("{n} ")) + "-> " + &to;
                        }
                    }
                    if let Some(n) = name {
                        return n;
                    }
                }
                OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate32to64
                | OpKind::Immediate8to32
                | OpKind::Immediate8 => {
                    let v = if bits == 32 { i.immediate(k) as u32 as u64 } else { i.immediate(k) };
                    let c = |x: u8| (32..127).contains(&x);
                    if i.op_kind(k) == OpKind::Immediate8 || i.op_kind(k) == OpKind::Immediate8to32 {
                        if i.mnemonic() == Mnemonic::Cmp
                            && v < 127
                            && (v as u8).is_ascii_graphic()
                            && !i.op0_register().is_gpr64()
                        {
                            return format!("{:?}", v as u8 as char);
                        }
                        continue;
                    }
                    if v >= 0x1_0000
                        && self.m.cpu.mem.region(v).is_some()
                        && !matches!(i.mnemonic(), Mnemonic::And | Mnemonic::Imul | Mnemonic::Test)
                    {
                        if let Some(t) = self.quoted_at(v).or_else(|| self.real_name(v)) {
                            return t;
                        }
                    }
                    let b = v.to_le_bytes();
                    let b = &b[..if i.op_kind(k) == OpKind::Immediate64 { 8 } else { 4 }];
                    if b.iter().all(|x| c(*x))
                        && b.iter().filter(|x| x.is_ascii_alphanumeric()).count() * 4 >= b.len() * 3
                    {
                        return format!("the characters {:?}", String::from_utf8_lossy(b));
                    }
                }
                _ => {}
            }
        }
        String::new()
    }

    /// The bounds of the function around an address, and whether they come from tables. Without
    /// tables it ends where no jump leads on.
    pub fn extent(&mut self, at: u64) -> (u64, u64, bool) {
        if let Some((a, b)) = self.names.sized(&mut self.m, at) {
            return (a, b, true);
        }
        if let Some((a, b)) = self.names.walker(&mut self.m).extent(at) {
            return (a, b, true);
        }
        let (a, b) = self.jumps_end(at);
        (a, b, false)
    }

    /// The bounds of the function around an address, found by the calls to it if there are no tables.
    pub fn function_around(&mut self, at: u64) -> (u64, u64) {
        let (from, to, sure) = self.extent(at);
        if sure {
            return (from, to);
        }
        self.around(at).unwrap_or((from, to))
    }

    pub fn around(&mut self, at: u64) -> Option<(u64, u64)> {
        let (start, end) = self.m.cpu.mem.region(at).filter(|g| g.prot & X != 0).map(|g| (g.start, g.end))?;
        let (arch, bits, tag) = (self.m.cpu.regs.arch, self.names.bits_at(&mut self.m, at), self.way_of_code(at));
        let far = if arch == Arch::X86 { MOST_CALLS } else { MOST_CALLS_OTHERS };
        let (mut p, end) = (start.max(at.saturating_sub(far)).next_multiple_of(4), end.min(at.saturating_add(far)));
        let near = |t: u64| t <= at && at - t < MOST_BEFORE;
        let mut starts = std::collections::BTreeSet::new();
        let mut b = vec![0u8; 1 << 16];
        let step = if arch == Arch::X86 { 1 } else { pretend_text::step(&self.m.cpu.regs) };
        while p < end {
            let n = self.m.cpu.peek(p, &mut b);
            for i in (0..n.saturating_sub(4)).step_by(step) {
                let from = p + i as u64;
                let to = if arch != Arch::X86 {
                    let told = pretend_core::lift::tell(
                        &self.m.cpu.regs,
                        self.m.cpu.profile.feat,
                        from | tag,
                        &b[i..n.min(i + 24)],
                    );
                    told.filter(|t| t.on == On::Call).and_then(|t| t.to).map(|t| arch.code_at(t))
                } else if b[i] == 0xe8 {
                    let to =
                        (from + 5).wrapping_add_signed(i32::from_le_bytes(b[i + 1..i + 5].try_into().unwrap()) as i64);
                    Some(if bits == 32 { to as u32 as u64 } else { to })
                } else {
                    None
                };
                if let Some(to) = to.filter(|t| near(*t)) {
                    starts.insert(to);
                }
            }
            if n < b.len() {
                break;
            }
            p += n as u64 - 4
        }
        starts.into_iter().rev().take(8).map(|s| self.jumps_end(s)).find(|x| x.1 > at)
    }

    /// A function of the tables that begins behind it ends it, and a jump to such a beginning leaves it.
    fn jumps_end(&mut self, at: u64) -> (u64, u64) {
        let bits = self.names.bits_at(&mut self.m, at);
        let tables = self.names.walker(&mut self.m);
        let other = |t: u64| tables.extent(t).is_some_and(|f| f.0 == t);
        let (mut p, mut far) = (at, at);
        if self.m.cpu.regs.arch != Arch::X86 {
            let tag = self.way_of_code(at);
            let arch = self.m.cpu.regs.arch;
            let from = arch.code_at(at);
            let (mut p, mut far) = (from, from);
            for _ in 0..MOST_INSNS {
                let Some((i, b, _)) = self.insn(p | tag, bits).filter(|x| x.0.valid) else { break };
                if p - from > MOST_SPAN || p > from && other(p) {
                    break;
                }
                let next = p + b.len() as u64;
                let to = i.to.map(|t| arch.code_at(t)).filter(|t| *t > p && !i.call && !other(*t));
                if let Some(t) = to.filter(|t| t - p < if i.over { 0x1000 } else { 0x1_0000 }) {
                    far = far.max(t)
                }
                p = next;
                if let Some((end, to)) = flow::cases(&mut self.m.cpu, p - b.len() as u64, MOST_CASES) {
                    far = to.into_iter().fold(far, u64::max);
                    p = end;
                    continue;
                }
                if i.over && i.delayed {
                    p += self.insn(p | tag, bits).map_or(0, |x| x.1.len() as u64)
                }
                if i.over && p > far {
                    break;
                }
            }
            return (from, p);
        }
        for _ in 0..MOST_INSNS {
            let mut b = [0u8; 15];
            let k = self.m.cpu.peek(p, &mut b);
            let i = Decoder::with_ip(bits, &b[..k], p, 0).decode();
            if k == 0 || i.is_invalid() || p - at > MOST_SPAN || p > at && other(p) {
                break;
            }
            let next = p + i.len() as u64;
            let t = i.near_branch_target();
            let near = t > p && t - p < 0x1_0000 && !other(t);
            let over = match i.flow_control() {
                FlowControl::ConditionalBranch if near => {
                    far = far.max(t);
                    false
                }
                // a jump far ahead is more likely a tail call
                FlowControl::UnconditionalBranch => {
                    if near && t - p < 0x1000 {
                        far = far.max(t)
                    }
                    true
                }
                FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Interrupt | FlowControl::Exception => {
                    true
                }
                _ => false,
            };
            p = next;
            if over && p > far {
                break;
            }
        }
        (at, p)
    }

    fn zeros(&mut self, at: u64) -> u64 {
        let mut p = at;
        let mut b = [0u8; 4096];
        while p - at < MOST_ZEROS {
            let n = 4096 - (p % 4096) as usize;
            let k = self.m.cpu.peek(p, &mut b[..n]);
            match b[..k].iter().position(|x| *x != 0) {
                Some(i) => return p + i as u64,
                None if k < n => return p + k as u64,
                None => p += n as u64,
            }
        }
        p
    }

    pub fn code(&mut self, at: Option<u64>, part: Part, max: usize, r: &mut Reply) -> Value {
        let most = r.lines.len() + max.max(3) - 1;
        let arch = self.m.cpu.regs.arch;
        let pc = arch.code_at(self.m.cpu.regs.pc);
        let mut from = at.unwrap_or(self.m.cpu.regs.pc);
        let tag = self.way_of_code(from);
        from = arch.code_at(from);
        let bits = self.names.bits_at(&mut self.m, from);
        let mut known = self.extent(from);
        let mut begins = known.2;
        if !known.2 {
            if let Some((a, b)) = self.around(from) {
                (known.0, known.1, begins) = (a, b, true)
            }
            if part == Part::All && known.0 != from {
                r.line(format!(
                    "NOTE: no table says where this function begins. Calls go to {:#x}, shown from there",
                    known.0
                ));
            } else if part == Part::All && !begins {
                r.line(format!("NOTE: the start of the function around {from:#x} is unknown, shown from there"));
            }
        }
        if (at.is_none() || part == Part::All) && begins && from - known.0 < 0x1_0000 {
            if part == Part::All {
                from = known.0
            } else {
                let mut last = std::collections::VecDeque::from([known.0]);
                let mut p = known.0;
                while p < from {
                    let Some((_, b, _)) = self.insn(p | tag, bits) else { break };
                    p += b.len() as u64;
                    last.push_back(p);
                    if last.len() > 5 {
                        last.pop_front();
                    }
                }
                if p == from {
                    from = last[0]
                }
            }
        } else if at.is_some() && begins && known.0 < from && from != pc && known.1 - known.0 < 0x1_0000 {
            // a wrong start still decodes, so an address inside an instruction is only meant if a
            // jump leads there
            let (mut p, mut start, mut meant) = (known.0, None, false);
            while p < known.1 && (p < from || start.is_some()) {
                let Some((i, b, _)) = self.insn(p | tag, bits).filter(|x| x.0.valid) else { break };
                let next = p + b.len() as u64;
                if p < from && next > from {
                    start = Some(p)
                }
                meant |= i.to.is_some_and(|t| arch.code_at(t) == from);
                p = next
            }
            if let Some(p) = start.filter(|_| !meant) {
                r.line(format!("NOTE: {from:#x} is in the middle of the instruction at {p:#x}, shown from there"));
                from = p
            }
        }
        let (n, end) = match part {
            Part::Count(n) if at.is_none() && known.2 && known.1 > pc => (n, known.1),
            Part::Count(n) => (n, u64::MAX),
            Part::Until(e) => (MOST_INSNS, e),
            Part::Rest | Part::All => (MOST_INSNS, known.1.max(from + 1)),
        };
        let mut v = vec![];
        let mut func = String::new();
        let mut p = from;
        let mut left = n;
        let in_packer = self.packer_section(from).is_some();
        let hidden = if known.0 == from && !in_packer { self.hides(from, known.1.max(from + 64), bits) } else { None };
        // a call of a library through a packer comes back, and the bytes behind it are often none of the code
        let detour = hidden.as_ref().and_then(|h| h.site).and_then(|a| self.detour_at(a));
        let hidden = hidden.filter(|_| detour.is_none_or(|d| d.back.is_none()));
        if let Some(h) = &hidden {
            left = left.min(h.first);
            let section = h.to.and_then(|t| self.packer_section(t));
            let section = section.map_or(String::new(), |s| format!(" in section {s} of the protector"));
            let to = h.to.map_or(String::new(), |t| format!(" It leads to {}{section}.", self.show_addr(t)));
            r.line(format!(
                "PROTECTED: these bytes are not the code of the function, {} of the next {} instructions make no sense.{to}",
                h.odd, h.all
            ));
            r.line(self.protected_hint(from));
        }
        let mut over = false;
        // a jump whose delay slot still runs
        let mut wait = false;
        let mut numbers = Default::default();
        let mut counted = (0, 0);
        let runs = |s: &Session, at: u64| s.m.cpu.mem.region(at).is_some_and(|g| g.prot & X != 0);
        let code = runs(self, from);
        let mut aims = std::collections::BTreeSet::new();
        // the last comparison, which limits the table of a jump behind it
        let mut limit: Option<(u32, usize)> = None;
        while left > 0 && p < end && r.lines.len() < most {
            self.m.cpu.ask.load(std::sync::atomic::Ordering::Relaxed).then(|| left = 1);
            if code && p & 0xfff < 16 && !runs(self, p) {
                r.line(format!(" {p:#x}  the code ends here, what follows is data: x:{p:#x}:64"));
                break;
            }
            if p >= known.1 && !matches!(part, Part::Rest | Part::All) {
                known = self.extent(p)
            }
            let Some((mut i, mut b, mut text)) = self.insn(p | tag, bits) else { break };
            // nothing is decoded across a known start, because data may be before it
            let start = (1..b.len() as u64).find(|k| {
                aims.contains(&(p + k)) || over && self.names.of(&mut self.m, p + k).is_some_and(|n| !n.contains("+0x"))
            });
            if let Some(k) = start.filter(|_| p != pc) {
                b.truncate(k as usize);
                let all: Vec<String> = b.iter().map(|x| format!("0x{x:02x}")).collect();
                text = format!("db {}  (not an instruction, the next one begins after it)", all.join(","));
                i = One {
                    x86: Instruction::default(),
                    other: None,
                    valid: false,
                    to: None,
                    call: false,
                    over: false,
                    delayed: false,
                    empty: false,
                }
            }
            let within = if (known.0..known.1).contains(&p) { (known.0, known.1) } else { (p, p + 1) };
            if counted != within {
                (numbers, counted) = (self.numbers(p, Some(within)), within)
            }
            i.to = i.to.map(|t| arch.code_at(t));
            if let Some(t) = i.to {
                aims.insert(t);
            }
            let next = p + b.len() as u64;
            if b.len() >= 2 && b[..2] == [0, 0] {
                let z = self.zeros(p);
                if z - p >= 16 {
                    let z = z & !1;
                    r.line(format!(" {p:#x}  {} of zeros", some(z - p, "byte")));
                    (p, over) = (z, true);
                    left -= 1;
                    continue;
                }
            }
            if i.empty && over && p != pc {
                p = next;
                continue;
            }
            over = i.over && !i.delayed || wait;
            wait = i.over && i.delayed;
            let name = self.names.of(&mut self.m, p).unwrap_or_default();
            let f = name.split("+0x").next().unwrap_or("").to_string();
            if f != func && !f.is_empty() && !f.ends_with("@plt") {
                let told = self.names.recognized(&self.m, p).filter(|x| x.name == f).map(|x| x.why());
                r.line(told.map_or(format!("{f}:"), |t| format!("{f}:   recognized, {t}")));
                func = f
            }
            let mut note = self.note(&i, bits, numbers.get(&p));
            let t = i.to.unwrap_or(0);
            let mut text = text;
            if t != 0
                && !i.call
                && (t >= known.0.min(from) && t < known.1 || note.split("+0x").next() == Some(&func[..]))
            {
                text += if t <= p { " ^" } else { " v" };
                note.clear()
            }
            let mark = if p == pc { ">" } else { " " };
            let vals = if p == pc && self.m.sys.ended.is_none() {
                format!("      {}", self.inputs_text(self.m.cpu.regs.at()))
            } else {
                String::new()
            };
            let note = if note.is_empty() { String::new() } else { format!("   ; {note}") };
            r.line(format!("{mark}{p:#x}  {text}{note}{vals}"));
            v.push(json!({"at": p, "bytes": plain(&b), "text": format!("{text}{note}")}));
            limit = match text.strip_prefix("cmp ").and_then(|t| expr::number(t.split_once(", #")?.1)) {
                Some(n) => Some((0, (n as usize).saturating_add(1))),
                None => limit.map(|l| (l.0 + 1, l.1)).filter(|l| l.0 < 4),
            };
            let cases =
                if tag != 0 { flow::cases(&mut self.m.cpu, p, limit.map_or(MOST_CASES, |l| l.1)) } else { None };
            let site = p;
            p = next;
            left -= 1;
            if let Some((end, to)) = cases {
                aims.extend(&to);
                let mut by: Vec<(u64, Vec<String>)> = vec![];
                for (i, t) in to.iter().enumerate() {
                    match by.iter_mut().find(|b| b.0 == *t) {
                        Some(b) => b.1.push(i.to_string()),
                        None => by.push((*t, vec![i.to_string()])),
                    }
                }
                r.line(format!(" {p:#x}  a table with the targets of the jump:"));
                by.iter().for_each(|(t, l)| _ = r.line(format!("     case {}: {t:#x}", l.join(", "))));
                v.push(json!({"at": p, "cases": to}));
                p = end
            }
            let leaves = i.to.filter(|_| !in_packer && hidden.is_none());
            if let Some(s) = leaves.and_then(|t| self.packer_section(t)) {
                match self.detour_at(site) {
                    Some(Detour { back: Some(back), to, .. }) => {
                        if let Some(n) = to.and_then(|t| self.names.of(&mut self.m, t)) {
                            *r.lines.last_mut().unwrap() += &format!("   ; {n} through the packer")
                        }
                        p = back
                    }
                    None if v.len() > HEAD => {}
                    _ => {
                        r.line(format!(
                            "PROTECTED: the function goes on in section {s} of the protector, what follows here is no code of it."
                        ));
                        r.line(self.protected_hint(known.0));
                        return v.into();
                    }
                }
            }
        }
        if v.is_empty() {
            r.line(format!("nothing is mapped at {from:#x}"));
        } else if hidden.is_some() {
            r.line(format!("nothing useful follows, code:{p:#x}:20 shows it"));
        } else if matches!(part, Part::Rest | Part::All) && p < end {
            r.line(format!("goes on for {} more: code:{p:#x}:rest", some(end - p, "byte")));
        } else if matches!(part, Part::Rest | Part::All) {
            let more: Vec<String> =
                self.names.walker(&mut self.m).others(known.0).iter().map(|a| format!("code:{a:#x}:rest")).collect();
            let more = if more.is_empty() {
                String::new()
            } else {
                format!(". Parts of it in other places: {}", more.join(", "))
            };
            r.line(format!("the function ends here{}{more}", if known.2 { "" } else { ", judging by its jumps" }));
        } else if p < end && (r.lines.len() >= most && left > 0 || n >= MOST_INSNS) {
            r.line(match part {
                Part::Until(e) => format!("goes on: code:{p:#x}..{e:#x}"),
                _ => format!("goes on: code:{p:#x}:{left}"),
            });
        }
        v.into()
    }
}
