//! Follows the values that registers and the stack hold at one moment through the code that runs from
//! there on, byte by byte, and tells which of them it uses. A value that is only put away and brought
//! back is not used, and one that is passed on counts where something uses it.

use super::results::{keeps_the_rest, sets_a_constant};
use super::stage::vector;
use iced_x86::{
    Decoder, DecoderOptions, EncodingKind, Instruction, InstructionInfoFactory, MemorySize, Mnemonic, OpAccess,
    OpCodeOperandKind, OpKind, Register, UsedMemory,
};
use pretend_core::cpu::{mask, reg};
use pretend_core::Cpu;
use pretend_ssa::Spot;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// The part of a register or of a word on the stack that some code uses.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Use {
    /// One bit for each byte, from the lowest.
    pub bytes: u16,
    /// The first instruction that uses it.
    pub from: u64,
}

impl Use {
    /// Bytes from the lowest to the last that is used.
    pub fn size(&self) -> u32 {
        u16::BITS - self.bytes.leading_zeros()
    }

    /// The name of the part, such as `dl`.
    pub fn name(&self, at: Spot) -> String {
        match (at, self.bytes) {
            (Spot::Reg(n @ 0..4), 1) => ["al", "cl", "dl", "bl"][n as usize].into(),
            (Spot::Reg(_) | Spot::Stack(_), 1) => format!("the lowest byte of {at}"),
            _ => at.to_string(),
        }
    }
}

/// A byte that still has the value it had at the start, and where it was then.
type Byte = Option<(Spot, u8)>;

/// A byte that was read from the stack although nothing had set it since its frame began. The number behind
/// it is its value.
const LEFTOVER: Spot = Spot::Stack(i32::MIN);

/// The bytes of the stack below a function that something set while they belonged to a frame.
struct Alive {
    top: u64,
    set: BTreeMap<u64, [u64; 64]>,
}

impl Alive {
    fn has(&self, at: u64) -> bool {
        at >= self.top || self.set.get(&(at >> 12)).is_some_and(|p| p[at as usize >> 6 & 63] >> (at & 63) & 1 != 0)
    }

    fn put(&mut self, at: u64, n: u64, set: bool) {
        for a in (at..at.saturating_add(n).min(self.top)).take(MOST_ALIVE) {
            let p = self.set.entry(a >> 12).or_insert([0; 64]);
            let bit = 1 << (a & 63);
            let w = &mut p[a as usize >> 6 & 63];
            *w = if set { *w | bit } else { *w & !bit }
        }
    }
}

pub struct Uses {
    alive: Option<Alive>,
    /// The stack pointer before the last instruction.
    last: u64,
    /// An instruction was not followed, so what is known is not complete.
    pub lost: bool,
    bits: u32,
    regs: BTreeMap<Spot, [Byte; 16]>,
    mem: BTreeMap<u64, (Spot, u8)>,
    /// Registers and words in memory with an address on the stack that comes from the stack pointer.
    frames: BTreeSet<u8>,
    kept: BTreeSet<u64>,
    /// Memory where a value is only put away. Everywhere else, storing a value uses it.
    own: (u64, u64),
    /// Bytes below the stack pointer that a function may use.
    pub zone: u64,
    left: usize,
    pub found: BTreeMap<Spot, Use>,
    /// Registers and words that were there when the system was called, which may have used them.
    pub maybe: BTreeSet<Spot>,
    /// What each of them held at the start. A byte that changed on a way that is not followed is another one.
    start: BTreeMap<Spot, Vec<u8>>,
    system: bool,
    /// Nothing of what was followed is left.
    pub done: bool,
    info: InstructionInfoFactory,
}

/// Bytes that one string instruction carries along.
const MOST_COPIED: usize = 1 << 16;
/// Bytes of the stack that one instruction can set or leave.
const MOST_ALIVE: usize = 1 << 20;
/// Words on the stack that a call into the system may read: two return addresses and the arguments.
const ASKED: u64 = 19;

fn held(c: &Cpu, s: Spot) -> Vec<u8> {
    match s {
        Spot::Reg(n) => c.regs.r[n as usize & 15].to_le_bytes().to_vec(),
        Spot::Vec(n) => vector(&c.regs, n)[..2].iter().flat_map(|w| w.to_le_bytes()).collect(),
        _ => vec![],
    }
}

/// Which bytes of which register, and whether it is a general one.
fn place(r: Register) -> Option<(Spot, usize, usize)> {
    let n = r.full_register().number() as u8;
    match r {
        Register::AH | Register::CH | Register::DH | Register::BH => Some((Spot::Reg(n), 1, 1)),
        _ if r.is_gpr() => Some((Spot::Reg(n), 0, r.size())),
        _ if r.is_vector_register() && n < 16 => Some((Spot::Vec(n), 0, r.size().min(16))),
        _ => None,
    }
}

fn reads(a: OpAccess) -> bool {
    matches!(a, OpAccess::Read | OpAccess::ReadWrite | OpAccess::CondRead | OpAccess::ReadCondWrite)
}

fn writes(a: OpAccess) -> bool {
    matches!(a, OpAccess::Write | OpAccess::ReadWrite)
}

/// Whether an instruction only brings a value to another place, all of it or its lowest bytes.
fn copies(i: &Instruction) -> bool {
    use Mnemonic::*;
    let vector = |k: u32| i.op_register(k).is_vector_register();
    i.op_count() == 2
        && match i.mnemonic() {
            Mov | Movzx | Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu | Movd | Movq | Movss | Lddqu
            | Movnti | Movntps | Movntdq | Vmovaps | Vmovapd | Vmovups | Vmovupd | Vmovdqa | Vmovdqu | Vmovd
            | Vmovq | Vmovss | Vmovsd => true,
            // the other instruction with this name copies strings
            Movsd => vector(0) || vector(1),
            _ => false,
        }
        && place_of(i, 0)
        && place_of(i, 1)
}

/// Whether an operand is memory, a number or a register that is followed.
fn place_of(i: &Instruction, k: u32) -> bool {
    i.op_kind(k) != OpKind::Register || place(i.op_register(k)).is_some()
}

impl Uses {
    /// Follows these registers from here on for at most so many instructions. `own` is the memory of the stack.
    pub fn new(c: &Cpu, spots: impl Iterator<Item = Spot>, own: (u64, u64), left: usize) -> Uses {
        let whole = |s: Spot| std::array::from_fn(|i| Some((s, i as u8)));
        let regs: BTreeMap<_, _> = spots.map(|s| (s, whole(s))).collect();
        Uses {
            alive: None,
            last: c.regs.sp(),
            lost: false,
            bits: c.regs.bits,
            start: regs.keys().map(|s| (*s, held(c, *s))).collect(),
            regs,
            maybe: BTreeSet::new(),
            system: false,
            mem: BTreeMap::new(),
            frames: BTreeSet::new(),
            kept: BTreeSet::new(),
            own,
            zone: 0,
            left,
            found: BTreeMap::new(),
            done: false,
            info: InstructionInfoFactory::new(),
        }
    }

    /// Follows a call from its first instruction on, with the words on the stack in this range.
    pub fn call(c: &Cpu, spots: impl Iterator<Item = Spot>, words: Range<u64>, left: usize) -> Uses {
        let (sp, word) = (c.regs.sp(), c.regs.bits as u64 / 8);
        // what is stored in the frame of the caller is for the caller
        let mut u = Uses::new(c, spots, (sp.saturating_sub(1 << 20), sp + words.start), left);
        for n in words {
            if n % word == 0 {
                let mut b = vec![0; word as usize];
                c.peek(sp.wrapping_add(n), &mut b);
                u.start.insert(Spot::Stack(n as i32), b);
            }
            u.mem.insert(sp.wrapping_add(n), (Spot::Stack((n / word * word) as i32), (n % word) as u8));
        }
        u
    }

    /// Follows what a function reads from the stack below it that nothing set.
    pub fn leftovers(c: &Cpu, left: usize) -> Uses {
        let sp = c.regs.sp();
        let mut u = Uses::new(c, std::iter::empty(), (sp.saturating_sub(1 << 20), sp), left);
        u.alive = Some(Alive { top: sp, set: BTreeMap::new() });
        u
    }

    /// Bytes outside of the stack that only hold a leftover now, and the same for a result.
    pub fn left_in(&self, c: &Cpu) -> BTreeSet<u64> {
        let now = |a: u64| {
            let mut b = [0];
            (c.peek(a, &mut b) == 1).then_some(b[0])
        };
        let there = self.mem.iter().filter(|x| x.1 .0 == LEFTOVER && !(self.own.0..self.own.1).contains(x.0));
        there.filter(|x| now(*x.0) == Some(x.1 .1)).map(|x| *x.0).collect()
    }

    pub fn left_of(&self, c: &Cpu, r: Spot) -> u16 {
        let now = held(c, r);
        let l = self.regs.get(&r).into_iter().flatten().zip(&now).enumerate();
        l.filter(|(_, (b, now))| **b == Some((LEFTOVER, **now))).fold(0, |n, x| n | 1 << x.0)
    }

    /// The function goes back now: what it moved to a register for results counts as used.
    pub fn back(&mut self, c: &Cpu, at: u64) {
        for (r, s) in [(Register::RAX, Spot::Reg(0)), (Register::XMM0, Spot::Vec(0))] {
            let l: Vec<Byte> = self.get(c, r).into_iter().map(|b| b.filter(|x| x.0 != s)).collect();
            self.mark(&l, at)
        }
        self.done = true
    }

    fn mark(&mut self, l: &[Byte], from: u64) {
        for (s, n) in l.iter().flatten().filter(|b| b.0 != LEFTOVER) {
            self.found.entry(*s).or_insert(Use { bytes: 0, from }).bytes |= 1 << n
        }
    }

    fn is(&self, b: (Spot, u8), now: Option<&u8>) -> bool {
        if b.0 == LEFTOVER {
            return now == Some(&b.1);
        }
        now.is_some() && self.start.get(&b.0).and_then(|l| l.get(b.1 as usize)) == now
    }

    fn get(&self, c: &Cpu, r: Register) -> Vec<Byte> {
        let Some((s, from, n)) = place(r) else { return vec![] };
        let Some(l) = self.regs.get(&s).filter(|l| l.iter().any(Option::is_some)) else { return vec![None; n] };
        let now = held(c, s);
        (from..from + n).map(|i| l[i].filter(|b| self.is(*b, now.get(i)))).collect()
    }

    /// Gives a register new bytes. Those that are not given become zero, unless they `stay`.
    fn put(&mut self, r: Register, l: &[Byte], stay: bool) {
        let Some((s, from, n)) = place(r) else { return };
        let around = stay || matches!(s, Spot::Reg(_)) && n < 4;
        let b = self.regs.entry(s).or_insert([None; 16]);
        for (i, b) in b.iter_mut().enumerate() {
            let inside = (from..from + n).contains(&i);
            match l.get(i.wrapping_sub(from)) {
                Some(new) if inside => *b = *new,
                _ if if inside { stay } else { around } => {}
                _ => *b = None,
            }
        }
        if let Spot::Reg(n) = s {
            self.frames.remove(&n);
        }
    }

    /// What is in memory. Words on the stack only count if the address comes from the stack pointer: through
    /// a pointer they are variables of the caller.
    fn load(&self, c: &Cpu, at: u64, n: usize, frame: bool) -> Vec<Byte> {
        let mut now = vec![0; n];
        c.peek(at, &mut now);
        let seen = |i: usize| {
            let a = at.wrapping_add(i as u64);
            if self.alive.as_ref().is_some_and(|l| a >= self.own.0 && !l.has(a)) {
                return Some((LEFTOVER, now[i]));
            }
            let b = self.mem.get(&a).copied()?;
            if b.0 == LEFTOVER {
                return self.is(b, now.get(i)).then_some(b);
            }
            ((frame || !matches!(b.0, Spot::Stack(_))) && self.is(b, now.get(i))).then_some(b)
        };
        (0..n).map(seen).collect()
    }

    /// The system gets registers and words on the stack, and nothing tells which of them it needs.
    fn ask(&mut self, c: &Cpu) {
        let sp = c.regs.sp();
        let words = self.mem.range(sp..sp.saturating_add(ASKED * self.bits as u64 / 8)).map(|x| x.1);
        let l: Vec<Spot> = self.regs.values().flatten().flatten().chain(words).map(|b| b.0).collect();
        self.maybe.extend(l);
        if self.alive.is_some() {
            self.regs.remove(&Spot::Reg(0));
        }
    }

    /// Bytes that something else wrote, such as the system.
    pub fn over(&mut self, at: u64, n: u64) {
        let Some(l) = &mut self.alive else { return };
        let end = at.saturating_add(n);
        if end > self.own.0 {
            let from = at.max(self.own.0);
            l.put(from, end - from, true)
        }
        while let Some(a) = self.mem.range(at..end).next().map(|x| *x.0) {
            self.mem.remove(&a);
        }
    }

    /// An instruction of another thread, or one of the system: only what it writes matters.
    pub fn others(&mut self, c: &Cpu, at: u64) {
        if self.alive.is_some() {
            let mut b = [0; 15];
            let n = c.peek(at, &mut b);
            let i = Decoder::with_ip(c.regs.bits, &b[..n], at, DecoderOptions::NONE).decode();
            self.puts(c, &i)
        }
    }

    fn puts(&mut self, c: &Cpu, i: &Instruction) {
        let l: Vec<UsedMemory> =
            self.info.info(i).used_memory().iter().filter(|m| writes(m.access())).copied().collect();
        let n = if i.has_rep_prefix() { c.regs.r[1] & mask(c.regs.bits as u8 / 8) } else { 1 };
        self.lost |= i.is_invalid() || !l.is_empty() && (i.is_vsib() || i.is_string_instruction() && !goes_up(c));
        for m in l {
            // the size of what `xsave` writes is not part of the instruction
            let size = match m.memory_size().size() as u64 {
                0 => 4096,
                n => n,
            };
            self.over(address(c, &m), size.saturating_mul(n))
        }
    }

    fn store(&mut self, at: u64, l: &[Byte], from: u64, frame: bool) {
        // through the stack pointer, a function also changes its own arguments
        if !frame && (at < self.own.0 || at >= self.own.1) {
            self.mark(l, from)
        }
        if let Some(u) = self.alive.as_mut().filter(|_| at >= self.own.0) {
            u.put(at, l.len() as u64, true)
        }
        for (i, b) in l.iter().enumerate() {
            let a = at.wrapping_add(i as u64);
            match b {
                Some(b) => drop(self.mem.insert(a, *b)),
                None => drop(self.mem.remove(&a)),
            }
        }
        self.kept.remove(&at);
    }

    /// Takes the next instruction before it runs. Returns whether the one after it matters as well.
    pub fn step(&mut self, c: &Cpu, at: u64) -> bool {
        // a part of Windows runs in the other mode
        let was = std::mem::replace(&mut self.system, c.regs.bits != self.bits);
        if self.system {
            if !was {
                self.ask(c)
            }
            self.others(c, at);
            self.left = self.left.saturating_sub(1);
            return self.left > 0;
        }
        let mut b = [0; 15];
        let n = c.peek(at, &mut b);
        let i = Decoder::with_ip(self.bits, &b[..n], at, DecoderOptions::NONE).decode();
        if i.is_invalid() || self.left == 0 {
            self.lost = true;
            return false;
        }
        self.left -= 1;
        let sp = c.regs.sp();
        if let Some(l) = &mut self.alive {
            // a frame that is left takes with it what was set there
            l.put(self.last.saturating_sub(self.zone), sp.saturating_sub(self.last), false)
        }
        self.last = sp;
        self.forget(sp.saturating_sub(self.zone));
        self.see(c, &i);
        if i.mnemonic() == Mnemonic::Ret {
            self.forget(sp);
            if let Some(l) = &mut self.alive {
                l.put(sp.saturating_sub(self.zone), self.zone, false)
            }
        }
        if self.alive.is_none() && self.left.is_multiple_of(32) {
            self.done = self.open().is_empty()
        }
        !self.done
    }

    /// What is still somewhere and was not used so far.
    pub fn open(&self) -> BTreeSet<Spot> {
        let there = self.regs.values().flatten().flatten().chain(self.mem.values());
        there.filter(|b| self.found.get(&b.0).is_none_or(|u| u.bytes >> b.1 & 1 == 0)).map(|b| b.0).collect()
    }

    /// What is on the stack below this address is gone.
    fn forget(&mut self, end: u64) {
        while let Some(a) = self.mem.range(self.own.0..end.max(self.own.0)).next().map(|x| *x.0) {
            self.mem.remove(&a);
        }
    }

    fn see(&mut self, c: &Cpu, i: &Instruction) {
        use Mnemonic::*;
        let ip = i.ip();
        if matches!(i.mnemonic(), Vzeroupper | Nop | Fxsave | Fxsave64 | Xsave | Xsave64 | Xsavec | Xsavec64) {
            if self.alive.is_some() {
                self.puts(c, i)
            }
            return;
        }
        if matches!(i.mnemonic(), Syscall | Sysenter | Int) {
            self.ask(c)
        }
        let used = self.info.info(i);
        let (regs, mems) = (used.used_registers().to_vec(), used.used_memory().to_vec());
        let word = self.bits as usize / 8;
        let value = |r: Register| value(c, r);
        let address = |m: &UsedMemory| address(c, m);
        let is_frame = |u: &Uses, r: Register| {
            let n = r.full_register().number() as u8;
            r.is_gpr() && r.size() == word && (n == 4 || u.frames.contains(&n))
        };
        let framed = |u: &Uses, m: &UsedMemory| is_frame(u, m.base()) || is_frame(u, m.index());
        if i.mnemonic() == Leave {
            let a = value(Register::RBP) & mask(word as u8);
            let l = self.load(c, a, word, true);
            let to = if word == 4 { Register::EBP } else { Register::RBP };
            self.put(to, &l, false);
            if self.kept.contains(&a) {
                self.frames.insert(5);
            }
            return;
        }
        if clears(i) {
            for r in [i.memory_base(), i.memory_index()] {
                if place(r).is_some_and(|p| p.0 != Spot::Reg(4)) {
                    self.mark(&self.get(c, r), ip)
                }
            }
            for m in mems.iter().filter(|m| writes(m.access())) {
                self.store(address(m), &vec![None; m.memory_size().size()], ip, framed(self, m))
            }
            return;
        }
        let clear = matches!(i.mnemonic(), Pxor | Xorps | Xorpd | Vzeroall) && same_register(i);
        if sets_a_constant(i) || clear || sets_every_bit(i) {
            regs.iter().filter(|u| writes(u.access())).for_each(|u| self.put(u.register(), &[], false));
            return;
        }
        // compilers fill gaps with it
        if i.mnemonic() == Lea && i.op0_register() == i.memory_base() && word == i.op0_register().size() {
            let alone = i.memory_index() == Register::None && i.memory_displacement64() & mask(word as u8) == 0;
            if alone {
                return;
            }
        }
        if i.mnemonic() == Xchg && place_of(i, 0) && place_of(i, 1) {
            for r in [i.memory_base(), i.memory_index()] {
                if place(r).is_some_and(|p| p.0 != Spot::Reg(4)) {
                    self.mark(&self.get(c, r), ip)
                }
            }
            let r = i.op1_register();
            let (own, own_frame) = (self.get(c, r), is_frame(self, r));
            let (other, frame) = match mems.first() {
                Some(m) => {
                    let (a, n, framed) = (address(m), m.memory_size().size(), framed(self, m));
                    let old = (self.load(c, a, n, framed), n == word && self.kept.contains(&a));
                    self.store(a, &own, ip, framed);
                    if own_frame {
                        self.kept.insert(a);
                    }
                    old
                }
                None => {
                    let to = i.op0_register();
                    let old = (self.get(c, to), is_frame(self, to));
                    self.put(to, &own, false);
                    if own_frame {
                        self.frames.insert(to.full_register().number() as u8);
                    }
                    old
                }
            };
            self.put(r, &other, false);
            if frame {
                self.frames.insert(r.full_register().number() as u8);
            }
            return;
        }
        let copy = copies(i);
        let moves = copy || matches!(i.mnemonic(), Push | Pop);
        if moves {
            // only the addresses are used, not what is moved
            let parts = [i.memory_base(), i.memory_index()];
            for r in parts.into_iter().filter(|r| place(*r).is_some_and(|p| p.0 != Spot::Reg(4))) {
                let l = self.get(c, r);
                self.mark(&l, ip)
            }
            let from = if copy { 1 } else { 0 };
            let pop = i.mnemonic() == Pop;
            let source = mems.iter().find(|m| reads(m.access()));
            let (mut l, frame) = match source {
                Some(m) => {
                    let (a, n) = (address(m), m.memory_size().size());
                    (self.load(c, a, n, framed(self, m)), n == word && self.kept.contains(&a))
                }
                None if i.op_kind(from) == OpKind::Register => {
                    (self.get(c, i.op_register(from)), is_frame(self, i.op_register(from)))
                }
                None => (vec![None; word], false),
            };
            match mems.iter().find(|m| writes(m.access())) {
                Some(m) => {
                    let (a, own) = (address(m), framed(self, m));
                    l.resize(m.memory_size().size(), None);
                    self.store(a, &l, ip, own);
                    if frame {
                        self.kept.insert(a);
                    }
                }
                None => {
                    let to = i.op_register(0);
                    // a scalar that comes from another register leaves the rest there
                    let scalar = matches!(i.mnemonic(), Movss | Movsd) && source.is_none();
                    l.truncate(match i.mnemonic() {
                        Movss | Movd | Vmovd => 4,
                        Movsd | Movq | Vmovq => 8,
                        _ => 16,
                    });
                    if !pop || place(to).is_some() {
                        self.put(to, &l, scalar)
                    }
                    if frame && to.size() == word {
                        self.frames.insert(to.full_register().number() as u8);
                    }
                }
            }
            return;
        }
        let stays = matches!(i.mnemonic(), Lea | Add | Sub | And)
            && match i.mnemonic() {
                Lea => is_frame(self, i.memory_base()),
                _ => i.op0_kind() == OpKind::Register && is_frame(self, i.op0_register()),
            };
        let new = Some(i.op0_register().full_register()).filter(|_| replaces(c, i));
        for u in &regs {
            let r = u.register();
            let stack = place(r).is_some_and(|p| p.0 == Spot::Reg(4));
            let target = new == Some(r.full_register());
            let whole = target || u.access() == OpAccess::ReadWrite && keeps_the_rest(i, r);
            if reads(u.access()) && !stack && !whole {
                let l = self.get(c, r);
                self.mark(&l[..l.len().min(width(i, r))], ip)
            }
        }
        let copies = matches!(i.mnemonic(), Movsb | Movsw | Movsd | Movsq) && i.is_string_instruction();
        let fills = matches!(i.mnemonic(), Stosb | Stosw | Stosd | Stosq);
        if self.alive.is_some() && (copies || fills) && goes_up(c) {
            let n = if i.has_rep_prefix() { value(Register::RCX) & mask(word as u8) } else { 1 };
            let n = (n as usize).saturating_mul(i.memory_size().size());
            let l = match copies && n <= MOST_COPIED {
                true => self.load(c, value(Register::RSI) & mask(word as u8), n, false),
                false => vec![None; n.min(MOST_ALIVE)],
            };
            self.store(value(Register::RDI) & mask(word as u8), &l, ip, false)
        } else if self.alive.is_some()
            && (i.is_string_instruction()
                || i.is_vsib()
                || mems.iter().any(|m| writes(m.access()) && !(1..=64).contains(&m.memory_size().size())))
        {
            self.puts(c, i)
        }
        let known = !i.is_string_instruction() && !i.is_vsib();
        for m in mems.iter().filter(|m| known && reads(m.access())) {
            let l = self.load(c, address(m), m.memory_size().size().min(64), framed(self, m));
            self.mark(&l, ip)
        }
        // a write under a mask counts as one that may not happen
        for u in regs.iter().filter(|u| writes(u.access()) || new == Some(u.register().full_register())) {
            let rest = keeps_the_rest(i, u.register());
            self.put(u.register(), if rest { &[None; 8] } else { &[] }, rest)
        }
        for m in mems.iter().filter(|m| known && writes(m.access())) {
            self.store(address(m), &vec![None; m.memory_size().size().min(64)], ip, true)
        }
        if stays && i.op0_register().size() == word {
            self.frames.insert(i.op0_register().full_register().number() as u8);
        }
    }
}

fn value(c: &Cpu, r: Register) -> u64 {
    match r {
        Register::FS => c.regs.r[reg::FSB as usize],
        Register::GS => c.regs.r[reg::GSB as usize],
        _ if r.is_gpr() => {
            let v = c.regs.r[r.full_register().number() & 15];
            if r.size() == 4 {
                v as u32 as u64
            } else {
                v
            }
        }
        _ => 0,
    }
}

fn address(c: &Cpu, m: &UsedMemory) -> u64 {
    m.virtual_address(0, |r, _, _| Some(value(c, r))).unwrap_or(0) & mask(c.regs.bits as u8 / 8)
}

/// How many bytes of a register an instruction reads at most. Scalar ones leave the upper part of a vector.
fn width(i: &Instruction, r: Register) -> usize {
    use OpCodeOperandKind::{xmm_or_mem, ymm_or_mem, zmm_or_mem};
    const ALL: usize = 64;
    let op = i.code().op_code();
    let size = op.memory_size();
    if !r.is_vector_register() || size.size() == 0 || matches!(i.mnemonic(), Mnemonic::Insertps | Mnemonic::Vinsertps) {
        return ALL;
    }
    let own = |k: u32| i.op_kind(k) == OpKind::Register && i.op_register(k) == r;
    let either = |k: u32| matches!(op.op_kind(k), xmm_or_mem | ymm_or_mem | zmm_or_mem);
    let scalar = op.encoding() == EncodingKind::Legacy && matches!(size, MemorySize::Float32 | MemorySize::Float64);
    match (0..op.op_count()).filter(|k| own(*k)).all(|k| either(k) || k == 0 && scalar) {
        true => size.size(),
        false => ALL,
    }
}

/// Whether string instructions go to higher addresses.
fn goes_up(c: &Cpu) -> bool {
    c.regs.eflags() >> 10 & 1 == 0
}

/// Whether the mask of an instruction has every lane, so that nothing of the old value stays.
pub(super) fn replaces(c: &Cpu, i: &Instruction) -> bool {
    use Mnemonic::*;
    let to = i.op0_register();
    if !to.is_vector_register() || !i.has_op_mask() && !i.is_vsib() {
        return false;
    }
    // a register that is an operand too is still read
    if to == i.op1_register() || to == i.op2_register() {
        return false;
    }
    let from = i.code().op_code().memory_size();
    let size = match i.mnemonic() {
        // the lanes are smaller than the elements that are read
        Vpackssdw | Vpackusdw | Vpacksswb | Vpackuswb | Vcvtne2ps2bf16 | Vpmultishiftqb | Vgf2p8affineqb
        | Vgf2p8affineinvqb => 1,
        _ => from.element_size().max(1),
    };
    // a conversion may read more than it writes
    let lanes = (to.size().max(from.size()) / size).clamp(1, 64);
    if i.has_op_mask() {
        // the sum of a product needs the old value whatever the mask is
        let mut plain = *i;
        plain.set_op_mask(Register::None);
        return !c.regs.r[reg::K0 as usize + (i.op_mask().number() & 7)] << (64 - lanes) == 0
            && InstructionInfoFactory::new().info(&plain).op0_access() == OpAccess::Write;
    }
    // the older instructions with a mask take it from the highest bits of a vector
    let mask = i.op2_register();
    let b: Vec<u8> = vector(&c.regs, mask.number() as u8 & 31).iter().flat_map(|w| w.to_le_bytes()).collect();
    mask.is_vector_register() && (1..=lanes).all(|n| b[n * size - 1] >> 7 == 1)
}

/// `and [m], 0` and `or [m], -1` do not need what is in memory.
fn clears(i: &Instruction) -> bool {
    let width = i.memory_size().size() as u32 * 8;
    let number = |n: u64| i.try_immediate(1).is_ok_and(|v| (v ^ n) << (64 - width.clamp(1, 64)) == 0);
    i.op0_kind() == OpKind::Memory
        && match i.mnemonic() {
            Mnemonic::And => number(0),
            Mnemonic::Or => number(u64::MAX),
            _ => false,
        }
}

/// Compilers get a vector full of ones from a comparison with itself.
fn sets_every_bit(i: &Instruction) -> bool {
    use Mnemonic::*;
    match i.mnemonic() {
        Pcmpeqb | Pcmpeqw | Pcmpeqd | Pcmpeqq => same_register(i),
        Vpcmpeqb | Vpcmpeqw | Vpcmpeqd | Vpcmpeqq => {
            i.op_kind(2) == OpKind::Register && i.op1_register() == i.op2_register()
        }
        Vpternlogd | Vpternlogq => i.immediate8() == 0xff && !i.has_op_mask(),
        _ => false,
    }
}

fn same_register(i: &Instruction) -> bool {
    i.op_count() < 2 || i.op_kind(1) == OpKind::Register && i.op0_register() == i.op1_register()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};
    use serde_json::json;

    /// Whether these instructions use what is in `xmm2` before them, with this mask in k1. None of them runs.
    fn uses(mask: u64, code: &[&[u8]]) -> bool {
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"raw": true, "bits": 64, "file": {"name": "tiny"}});
        let mut s = crate::open::open(&e, "s1", &a, code.concat()).unwrap().0;
        s.m.cpu.regs.r[reg::K0 as usize + 1] = mask;
        let mut u = Uses::new(&s.m.cpu, [Spot::Vec(2)].into_iter(), (0, 0), 100);
        let mut at = s.m.cpu.regs.pc;
        for i in code {
            u.step(&s.m.cpu, at);
            at += i.len() as u64
        }
        u.found.contains_key(&Spot::Vec(2))
    }

    #[test]
    fn a_write_to_every_lane_leaves_nothing_of_the_old_value() {
        // vmovdqa32 zmm3, zmm2
        let reads: &[u8] = &[0x62, 0xf1, 0x7d, 0x48, 0x6f, 0xda];
        assert!(uses(0, &[reads]));
        // vpgatherdd zmm2{k1}, [rsi+zmm1*4+4], and vmovdqu32 zmm2{k1}, [rsi], and vpaddd zmm2{k1}, zmm3, zmm4
        let all: [&[u8]; 3] = [
            &[0x62, 0xf2, 0x7d, 0x49, 0x90, 0x54, 0x8e, 1],
            &[0x62, 0xf1, 0x7e, 0x49, 0x6f, 0x16],
            &[0x62, 0xf1, 0x65, 0x49, 0xfe, 0xd4],
        ];
        for writes in all {
            assert!(!uses(0xffff, &[writes, reads]), "{writes:x?}");
            assert!(uses(0x7fff, &[writes, reads]), "{writes:x?}")
        }
        // vfmadd231ps zmm2{k1}, zmm3, [rsi] adds to the old value
        assert!(uses(0xffff, &[&[0x62, 0xf2, 0x65, 0x49, 0xb8, 0x16]]));
        // vcvtpd2ps xmm2{k1}, ymmword [rsi] has four lanes, and vpackssdw zmm2{k1}, zmm3, [rsi] has 32
        let four: &[u8] = &[0x62, 0xf1, 0xfd, 0x29, 0x5a, 0x16];
        assert_eq!([0xf, 3].map(|mask| uses(mask, &[four])), [false, true]);
        assert!(uses(0xffff, &[&[0x62, 0xf1, 0x65, 0x49, 0x6b, 0x16]]))
    }
}
