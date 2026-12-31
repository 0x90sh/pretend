use crate::arch::{mode, Arch};
use crate::code::CodeCache;
use crate::cuts::Cut;
use crate::mem::{self, Mem, Why, PAGE};
use crate::outside::{Outside, Wish};
use pretend_keep::Keep;

pub mod reg {
    pub const RAX: u8 = 0;
    pub const RCX: u8 = 1;
    pub const RDX: u8 = 2;
    pub const RBX: u8 = 3;
    pub const RSP: u8 = 4;
    pub const RBP: u8 = 5;
    pub const RSI: u8 = 6;
    pub const RDI: u8 = 7;
    /// First of 16 temporaries, which never outlive one instruction.
    pub const T0: u8 = 16;
    pub const T1: u8 = 17;
    pub const T2: u8 = 18;
    pub const T3: u8 = 19;
    pub const T4: u8 = 20;
    pub const TA: u8 = 31;
    pub const ZERO: u8 = 32;
    pub const FSB: u8 = 33;
    pub const GSB: u8 = 34;
    pub const NEXT: u8 = 35;
    pub const G16: u8 = 36;
    /// First of the 8 mask registers of AVX-512.
    pub const K0: u8 = 40;
    pub const FN: u8 = 52;
    pub const FZ: u8 = 53;
    pub const FC: u8 = 54;
    pub const FV: u8 = 55;
    pub const X0: u8 = 56;
    pub const COUNT: usize = 62;
    pub const V0: u8 = 16;
    /// XMM16 and the registers after it.
    pub const V16: u8 = 24;
    pub const VECS: usize = 40;
    /// The registers and behind them their upper halves, as [`super::Regs::half`] numbers them.
    pub const HALVES: usize = 2 * VECS;
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Keep)]
#[repr(C, align(32))]
pub struct V(pub [u64; 4]);

impl V {
    pub fn bytes(&self) -> &[u8; 32] {
        unsafe { &*(self as *const V as *const [u8; 32]) }
    }

    pub fn bytes_mut(&mut self) -> &mut [u8; 32] {
        unsafe { &mut *(self as *mut V as *mut [u8; 32]) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Keep)]
#[repr(C)]
pub struct F80 {
    pub m: u64,
    pub se: u16,
    pub pad: [u16; 3],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
#[repr(C)]
pub struct X87 {
    /// By physical number: ST(i) is `st[(top + i) & 7]`.
    pub st: [F80; 8],
    pub cw: u16,
    pub sw: u16,
    pub top: u8,
    pub used: u8,
    pub op: u16,
    pub ip: u64,
    pub dp: u64,
}

impl Default for X87 {
    fn default() -> Self {
        X87 { st: [F80::default(); 8], cw: 0x37f, sw: 0, top: 0, used: 0, op: 0, ip: 0, dp: 0 }
    }
}

pub const CF: u64 = 1;
pub const PF: u64 = 4;
pub const AF: u64 = 0x10;
pub const ZF: u64 = 0x40;
pub const SF: u64 = 0x80;
pub const TF: u64 = 0x100;
pub const RF: u64 = 0x1_0000;
pub const DF: u64 = 0x400;
pub const OF: u64 = 0x800;
pub const ALL: u64 = CF | PF | AF | ZF | SF | OF;

/// The last operation that set the flags. They are computed from its operands only when read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Fk {
    Bits,
    Add,
    Adc,
    Sub,
    Sbb,
    Logic,
    /// `a` holds the previous carry, which is preserved.
    Inc,
    Dec,
    Shl,
    Shr,
    Sar,
    Mul,
}

#[derive(Clone, PartialEq, Debug, Keep)]
#[repr(C)]
pub struct Regs {
    pub r: [u64; reg::COUNT],
    /// Kind of the last flag operation | width in bytes << 8.
    pub fl_k: u64,
    pub fl_a: u64,
    pub fl_b: u64,
    pub fl_r: u64,
    pub pc: u64,
    pub fx: u64,
    pub v: [V; reg::VECS],
    pub mxcsr: u32,
    pub bits: u32,
    /// ES, CS, SS, DS, FS, GS.
    pub seg: [u16; 6],
    pub x87: X87,
    pub arch: Arch,
    pub mode: u16,
    pub fpe: u32,
    pub fcr: u64,
    pub fsr: u64,
    pub sys: Sys,
    pub maps: Maps,
    pub high: High,
}

/// Upper halves of the 512-bit registers. They exist only once AVX-512 is used, because registers
/// are copied often.
#[derive(Clone, Default, Keep)]
#[repr(transparent)]
pub struct High(Option<Box<[V; reg::VECS]>>);

impl High {
    #[inline]
    pub fn all_mut(&mut self) -> &mut [V; reg::VECS] {
        self.0.get_or_insert_with(|| Box::new([V::default(); reg::VECS]))
    }

    #[inline]
    pub fn all(&self) -> Option<&[V; reg::VECS]> {
        self.0.as_deref()
    }

    #[inline]
    pub fn get(&self, n: usize) -> V {
        self.all().map_or(V::default(), |v| v[n])
    }

    /// Does not create the upper halves for a zero.
    #[inline]
    pub fn set(&mut self, n: usize, v: V) {
        if self.0.is_some() || v != V::default() {
            self.all_mut()[n] = v
        }
    }
}

impl PartialEq for High {
    fn eq(&self, o: &High) -> bool {
        match (self.all(), o.all()) {
            (Some(a), Some(b)) => a == b,
            (Some(a), None) | (None, Some(a)) => a.iter().all(|v| *v == V::default()),
            (None, None) => true,
        }
    }
}

impl std::fmt::Debug for High {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let all = self.all().into_iter().flat_map(|s| s.iter().enumerate().filter(|x| *x.1 != V::default()));
        f.debug_map().entries(all).finish()
    }
}

#[derive(Clone, PartialEq, Default, Keep)]
pub struct Sys(Option<std::sync::Arc<[u64; Sys::COUNT]>>);
impl Sys {
    pub const COUNT: usize = 256;
    pub fn all_mut(&mut self) -> &mut [u64; Sys::COUNT] {
        std::sync::Arc::make_mut(self.0.get_or_insert_with(|| std::sync::Arc::new([0; Sys::COUNT])))
    }

    #[inline(always)]
    pub fn used(&self) -> bool {
        self.0.is_some()
    }
}

impl std::ops::Index<usize> for Sys {
    type Output = u64;
    fn index(&self, i: usize) -> &u64 {
        match &self.0 {
            Some(s) => &s[i],
            None => &0,
        }
    }
}

impl std::ops::IndexMut<usize> for Sys {
    fn index_mut(&mut self, i: usize) -> &mut u64 {
        &mut self.all_mut()[i]
    }
}

impl std::fmt::Debug for Sys {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let all = self.0.iter().flat_map(|s| s.iter().enumerate().filter(|x| *x.1 != 0));
        f.debug_map().entries(all).finish()
    }
}

#[derive(Clone, PartialEq, Default, Debug, Keep)]
pub struct Maps(Option<std::sync::Arc<Vec<[u64; 4]>>>);
impl Maps {
    pub fn all(&self) -> &[[u64; 4]] {
        self.0.as_ref().map_or(&[], |v| v)
    }

    pub fn get(&self, i: usize) -> [u64; 4] {
        self.all().get(i).copied().unwrap_or_default()
    }

    pub fn set(&mut self, i: usize, e: [u64; 4]) {
        let v = std::sync::Arc::make_mut(self.0.get_or_insert_default());
        if v.len() <= i {
            v.resize(i + 1, [0; 4])
        }
        v[i] = e
    }
}

impl Default for Regs {
    fn default() -> Self {
        Regs {
            r: [0; reg::COUNT],
            fl_k: 0,
            fl_a: 0,
            fl_b: 0,
            fl_r: 0,
            pc: 0,
            fx: 0x202,
            v: [V::default(); reg::VECS],
            mxcsr: 0x1f80,
            bits: 64,
            seg: [0; 6],
            x87: X87::default(),
            arch: Arch::X86,
            mode: 0,
            fpe: 0,
            fcr: 0,
            fsr: 0,
            sys: Sys::default(),
            maps: Maps::default(),
            high: High::default(),
        }
    }
}

pub const fn mask(sz: u8) -> u64 {
    if sz >= 8 {
        u64::MAX
    } else {
        (1 << (sz * 8)) - 1
    }
}

#[inline(always)]
pub const fn sext(v: u64, sz: u8) -> i64 {
    let s = 64 - sz as u32 * 8;
    (v << s) as i64 >> s
}

/// CF, PF, AF, ZF, SF and OF of a flag operation. Undefined flags follow 12th generation Intel
/// processors.
pub fn flags_of(k: u64, a: u64, b: u64, r: u64) -> u64 {
    let sz = (k >> 8) as u8;
    // SAFETY: the kinds are numbered without a gap up to `Mul`. A saved machine can hold any number.
    let k: Fk = unsafe { std::mem::transmute((k as u8).min(Fk::Mul as u8)) };
    if k == Fk::Bits {
        return r;
    }
    let bits = sz as u32 * 8;
    let top = |v: u64| v >> (bits - 1) & 1;
    let pf = ((r as u8).count_ones() as u64 & 1 ^ 1) << 2;
    let base = pf | ((r & mask(sz) == 0) as u64) << 6 | top(r) << 7;
    let (cf, of, af) = match k {
        Fk::Add => ((r < a) as u64, top((a ^ r) & (b ^ r)), a ^ b ^ r),
        Fk::Adc => (top(a & b | (a | b) & !r), top((a ^ r) & (b ^ r)), a ^ b ^ r),
        Fk::Sub => ((a < b) as u64, top((a ^ b) & (a ^ r)), a ^ b ^ r),
        Fk::Sbb => (top(!a & b | (!a | b) & r), top((a ^ b) & (a ^ r)), a ^ b ^ r),
        Fk::Inc => (a, (r == 1 << (bits - 1)) as u64, ((r & 15 == 0) as u64) << 4),
        Fk::Dec => (a, (r == mask(sz) >> 1) as u64, ((r & 15 == 15) as u64) << 4),
        Fk::Shl => {
            let cf = if b > bits as u64 { 0 } else { a >> (bits as u64 - b) & 1 };
            (cf, top(a ^ a << 1), 0)
        }
        Fk::Shr => (if b > 64 { 0 } else { a >> (b - 1) & 1 }, top(a), 0),
        Fk::Sar => ((sext(a, sz) >> (b - 1).min(63)) as u64 & 1, 0, 0),
        Fk::Mul => return pf | top(r) << 7 | a | a << 11,
        Fk::Logic | Fk::Bits => (0, 0, 0),
    };
    base | cf | of << 11 | af & 0x10
}

#[inline]
pub fn cond(k: u64, a: u64, b: u64, r: u64, cc: u8) -> bool {
    const SUB: u8 = Fk::Sub as u8;
    const LOGIC: u8 = Fk::Logic as u8;
    let sz = (k >> 8) as u8;
    let no = cc & 1 == 1;
    match (k as u8, cc >> 1) {
        (SUB, 1) => (a < b) != no,
        (SUB, 3) => (a <= b) != no,
        (SUB, 6) => (sext(a, sz) < sext(b, sz)) != no,
        (SUB, 7) => (sext(a, sz) <= sext(b, sz)) != no,
        (1..=10, 2) => (r == 0) != no,
        (1..=11, 4) => (sext(r, sz) < 0) != no,
        (LOGIC, 6) => (sext(r, sz) < 0) != no,
        (LOGIC, 7) => (sext(r, sz) <= 0) != no,
        _ => cond_bits(flags_of(k, a, b, r), cc),
    }
}

#[inline]
pub fn cond_bits(f: u64, cc: u8) -> bool {
    let (c, z, s, o, p) = (f & CF != 0, f & ZF != 0, f & SF != 0, f & OF != 0, f & PF != 0);
    let v = match cc >> 1 {
        0 => o,
        1 => c,
        2 => z,
        3 => c || z,
        4 => s,
        5 => p,
        6 => s != o,
        _ => z || s != o,
    };
    v != (cc & 1 == 1)
}

impl Regs {
    /// The whole 512-bit register in a slot of `v`.
    pub fn zmm(&self, slot: usize) -> [V; 2] {
        [self.v[slot], self.high.get(slot)]
    }

    /// A slot of `v`, or from `VECS` on the upper half of a 512-bit register.
    #[inline]
    pub fn half(&self, i: usize) -> V {
        if i < reg::VECS {
            self.v[i]
        } else {
            self.high.get(i - reg::VECS)
        }
    }

    pub fn set_half(&mut self, i: usize, v: V) {
        if i < reg::VECS {
            self.v[i] = v
        } else {
            self.high.set(i - reg::VECS, v)
        }
    }

    /// The numbers of the halves whose content is different.
    pub fn halves_changed(&self, old: &Regs) -> Vec<u8> {
        let low = (0..reg::VECS).filter(|i| self.v[*i] != old.v[*i]);
        let high = (reg::VECS..reg::HALVES).filter(|_| self.high.all().is_some() || old.high.all().is_some());
        low.chain(high.filter(|i| self.half(*i) != old.half(*i))).map(|i| i as u8).collect()
    }

    pub fn set_zmm(&mut self, slot: usize, v: [V; 2]) {
        self.v[slot] = v[0];
        self.high.set(slot, v[1])
    }

    /// Clears the vector and mask registers of x86.
    pub fn clear_vectors(&mut self) {
        self.v[..16].fill(V::default());
        self.v[reg::V16 as usize..].fill(V::default());
        self.r[reg::K0 as usize..][..8].fill(0);
        self.high = High::default()
    }

    #[inline(always)]
    pub fn kind(&self) -> u64 {
        (self.arch as u64) << 48 | ((self.mode & mode::CODE) as u64) << 52 | ((self.bits != 64) as u64) << 63
    }

    pub fn eflags(&self) -> u64 {
        self.fx & !ALL | flags_of(self.fl_k, self.fl_a, self.fl_b, self.fl_r) | 2
    }

    pub fn set_eflags(&mut self, v: u64) {
        self.fx = v & !ALL | 2;
        self.set_arith(v)
    }

    pub fn arith(&self) -> u64 {
        flags_of(self.fl_k, self.fl_a, self.fl_b, self.fl_r)
    }

    pub fn set_arith(&mut self, v: u64) {
        self.fl_k = Fk::Bits as u64 | 8 << 8;
        self.fl_r = v & ALL;
        (self.fl_a, self.fl_b) = (0, 0);
    }

    pub fn cond(&self, cc: u8) -> bool {
        cond(self.fl_k, self.fl_a, self.fl_b, self.fl_r, cc)
    }

    pub fn normal(&self) -> Regs {
        let mut n = self.clone();
        n.set_arith(self.arith());
        for t in 16..32 {
            n.r[t] = 0
        }
        n.r[reg::ZERO as usize] = 0;
        for t in 16..24 {
            n.v[t] = V::default();
            n.high.set(t, V::default())
        }
        n
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Read,
    Write,
    Run,
}

/// Why an instruction could not finish. The state is that of before the instruction, except for the
/// partial progress of `rep` string instructions, gathers and scatters.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Page {
        at: u64,
        access: Access,
        why: Why,
    },
    Protection,
    Divide,
    Invalid,
    X87,
    Simd,
    Overflow,
    Bound,
    Align,
    /// Trap number of the architecture. For x86 without a guest system: an unnamed exception, with
    /// its error code in the upper half.
    Trap(u32),
    Outside(Wish),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exit {
    Limit,
    Break,
    Watch {
        at: u64,
        write: bool,
    },
    /// `syscall`; `pc` is behind it, RCX and R11 are set.
    Syscall,
    Sysenter,
    Int(u8),
    Halt,
    Door,
    Step,
    Fault(Fault),
    Unknown,
    Asked,
}

pub const TLB: usize = 4096;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Tlb {
    pub r: u64,
    pub w: u64,
    /// Host address = guest address + `add`.
    pub add: u64,
    pub slow: u64,
}

pub(crate) const NO: Tlb = Tlb { r: u64::MAX, w: u64::MAX, add: 0, slow: 0 };
pub(crate) const SLOW_R: u64 = 1;
pub(crate) const SLOW_W: u64 = 2;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Seen {
    pub at: u64,
    pub len: u8,
    pub write: bool,
    pub old: V,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Watch {
    pub from: u64,
    pub to: u64,
    pub read: bool,
    pub write: bool,
}

/// Answers of `cpuid`, `rdtsc` and `rdrand`. They are part of the state, so that runs are
/// deterministic.
#[derive(Clone, PartialEq, Debug, Keep)]
pub struct Profile {
    /// Clock = `tsc0` + instructions * `tsc_mul`; [`Cpu::spend`] adds to `tsc0`. Programs read [`Cpu::time_stamp`].
    pub tsc0: u64,
    pub tsc_mul: u64,
    pub rng: u64,
    pub tsc_aux: u32,
    pub avx: bool,
    pub cores: u32,
    pub feat: u64,
    pub model: u16,
    /// All AVX-512 extensions that [`crate::model`] reports; needs `avx`.
    pub avx512: bool,
}

impl Default for Profile {
    fn default() -> Self {
        Profile {
            tsc0: 0x0123_4567_89ab,
            tsc_mul: 3,
            rng: 0x9e37_79b9_7f4a_7c15,
            tsc_aux: 0,
            avx: true,
            cores: crate::model::MODELS[0].count(),
            feat: 0,
            model: 0,
            avx512: false,
        }
    }
}

#[repr(C)]
pub struct Cpu {
    pub regs: Regs,
    pub icount: u64,
    pub limit: u64,
    /// TSC value at which a run ends, `u64::MAX` for never.
    pub wake: u64,
    pub listen: bool,
    pub epoch: u64,
    pub tlb: [Tlb; TLB],
    tlb_used: crate::code::Used,
    pub mem: Mem,
    pub fault: Option<Fault>,
    pub(crate) odd: Option<crate::odd::Odd>,
    pub code_hit: bool,
    pub again: bool,
    pub midway: bool,
    pub watch_hit: Option<(u64, bool)>,
    pub watch: Vec<Watch>,
    pub noted: bool,
    pub(crate) late: Option<Fault>,
    pub(crate) points: crate::points::Points,
    pub trapped: u64,
    pub seen: Option<Vec<Seen>>,
    pub shades: Option<Box<crate::shade::Shades>>,
    pub asks: Option<Box<crate::asks::Asks>>,
    pub ran: Option<Vec<(u64, u32)>>,
    pub fresh: Option<Box<crate::fresh::Journal>>,
    pub new_area: bool,
    pub profile: Profile,
    pub code: CodeCache,
    pub shelf: Vec<crate::code::Shelf>,
    pub pass: bool,
    /// Decoded code keeps unread results, so that a hook inside a block sees exact registers. Set
    /// with [`Cpu::keep_all`].
    pub exact: bool,
    pub gate: Option<Gate>,
    pub through: u64,
    pub(crate) depth: u32,
    pub sys_old: [u64; 3],
    pub(crate) from: u64,
    pub(crate) trail: crate::zones::Trail,
    pub zones: crate::zones::Zones,
    pub(crate) by_kernel: bool,
    pub outside: Outside,
    /// Stops a run at a nondeterministic point, so it is only for time limits and never part of a
    /// recorded run.
    pub ask: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

pub type Gate = Box<dyn Fn(&mut Cpu) -> bool + Send + Sync>;

pub fn chunks(at: u64, len: u64) -> u32 {
    let (a, b) = ((at % PAGE) / 128, ((at % PAGE + len.max(1) - 1).min(PAGE - 1)) / 128);
    (u32::MAX >> (31 - (b - a))) << a
}

impl Cpu {
    pub fn new(mem: Mem) -> Box<Cpu> {
        Box::new(Cpu {
            regs: Regs::default(),
            icount: 0,
            limit: 0,
            wake: u64::MAX,
            listen: false,
            epoch: 1,
            tlb: [NO; TLB],
            tlb_used: crate::code::Used::new(TLB),
            mem,
            fault: None,
            odd: None,
            code_hit: false,
            again: false,
            midway: false,
            watch_hit: None,
            watch: Vec::new(),
            noted: false,
            late: None,
            points: Default::default(),
            trapped: 0,
            seen: None,
            shades: None,
            asks: None,
            ran: None,
            fresh: None,
            new_area: false,
            profile: Profile::default(),
            code: CodeCache::default(),
            shelf: Vec::new(),
            pass: true,
            exact: false,
            gate: None,
            through: 0,
            depth: 0,
            sys_old: [0; 3],
            from: 0,
            trail: Default::default(),
            zones: Default::default(),
            by_kernel: false,
            outside: Outside::default(),
            ask: Default::default(),
        })
    }

    pub fn flush(&mut self) {
        self.empty();
        self.epoch += 1;
        (self.mem.moved, self.mem.replaced) = (false, 0);
        if let Some(s) = &mut self.shades {
            s.moved()
        }
    }

    pub fn remapped(&mut self) {
        self.empty();
        (self.mem.moved, self.mem.replaced) = (false, 0);
        if let Some(s) = &mut self.shades {
            s.moved()
        }
    }

    pub fn keep_all(&mut self, on: bool) {
        if self.exact != on {
            self.exact = on;
            self.code.clear();
            self.epoch += 1
        }
    }

    pub(crate) fn empty(&mut self) {
        let t = &mut self.tlb;
        self.tlb_used.take(|i| t[i] = NO)
    }

    /// Restores the memory of `m`. With `near`, only running and writing happened since
    /// [`Mem::cut`], so unchanged code is not compared again.
    pub fn go_back(&mut self, m: &Mem, near: bool) {
        let same = near
            && !self.paged()
            && self.mem.same_map(m)
            && !self.mem.dirty().iter().any(|k| self.code.marks.contains_key(k));
        self.mem = m.clone();
        if same {
            self.remapped()
        } else {
            self.flush()
        }
    }

    /// Drops the cached pointers to a page that was replaced. Has to come before the next access,
    /// because the old page may be freed with a snapshot.
    pub(crate) fn follow_pages(&mut self) {
        let old = std::mem::take(&mut self.mem.replaced) as u64;
        if std::mem::take(&mut self.mem.moved) {
            self.empty()
        } else if old != 0 {
            let t = &mut self.tlb;
            self.tlb_used.each(|i| {
                let page = if t[i].r != u64::MAX { t[i].r } else { t[i].slow & !4095 };
                if page.wrapping_add(t[i].add) == old {
                    t[i] = NO
                }
            })
        }
    }

    pub(crate) fn forget_page(&mut self, at: u64) {
        self.tlb[(at >> 12) as usize & (TLB - 1)] = NO
    }

    pub fn flush_writes(&mut self) {
        let t = &mut self.tlb;
        self.tlb_used.each(|i| {
            t[i].w = u64::MAX;
            t[i].slow &= !SLOW_W
        })
    }

    pub fn set_watch(&mut self, w: Vec<Watch>) {
        self.watch = w;
        self.flush();
    }

    #[inline(always)]
    pub(crate) fn watches(&self) -> bool {
        !self.watch.is_empty() || self.points.data()
    }

    fn watched(&self, vpn: u64) -> bool {
        self.watch.iter().any(|w| w.from / PAGE <= vpn && w.to > vpn * PAGE)
    }

    #[cold]
    #[inline(never)]
    pub unsafe fn fill(&mut self, at: u64, write: bool, n: usize) -> Result<*mut u8, Fault> {
        let vpn = at >> 12;
        self.code.lane.fills += 1;
        let access = if write { Access::Write } else { Access::Read };
        if at >= mem::HIGH && self.mem.guarded && self.regs.mode & mode::KERNEL == 0 {
            return Err(Fault::Page { at, access, why: Why::NonCanonical });
        }
        let (user, paged) = (self.outside.as_user, self.paged());
        self.mem.aliased = paged;
        let real = match if paged { self.place(at, access) } else { Ok(at) } {
            Err(_) if crate::arch::tables::goes_on(self, at, access) => {
                self.outside.as_user = user;
                self.outside.nowhere = vec![0; 4096];
                return Ok(self.outside.nowhere.as_mut_ptr().add(at as usize & 4095));
            }
            real => real? >> 12,
        };
        let uneven = paged && crate::arch::tables::uneven(self, at);
        for (a, _) in mem::split(at, n, crate::arch::tables::PART).skip(1).take_while(|_| uneven) {
            self.place(a, access)?;
        }
        let host =
            if write { self.mem.page_w(real, false) } else { self.mem.page_r(real, mem::R).map(|p| p as *mut u8) };
        self.follow_pages();
        if matches!(host, Err(Why::Unmapped)) && self.elsewhere(at) {
            return self.fill(at, write, n);
        }
        let looked = !self.outside.pages.is_empty() && self.looked_at(vpn);
        if looked && !self.outside.close && matches!(host, Ok(_) | Err(Why::Device)) {
            return Err(Fault::Outside(Wish::Look));
        }
        let host = host.map_err(|why| Fault::Page { at, access, why })?;
        let shaded = self.shades.is_some() && self.shaded(vpn);
        let asked = looked
            || self
                .asks
                .as_ref()
                .is_some_and(|a| a.wants(vpn, || self.mem.prot(real << 12).is_some_and(|p| p & mem::X != 0)));
        let quiet = (self.watch.is_empty() || !self.watched(vpn))
            && !self.points.near(vpn)
            && self.seen.is_none()
            && !shaded
            && !asked
            && !uneven;
        let coded = write && !self.code.marks.is_empty() && self.code.guards(self.mem.key(real), self.epoch);
        self.tlb_used.mark(vpn as usize & (TLB - 1));
        let e = &mut self.tlb[vpn as usize & (TLB - 1)];
        let same = e.r == vpn << 12;
        // `read` and `write` skip this function for such an entry, but only it checks the rights of parts
        // of a page and the ranges in `outside`
        let slow = if !shaded || uneven || looked {
            0
        } else {
            let old = if e.slow & !4095 == vpn << 12 && !write { e.slow & SLOW_W } else { 0 };
            vpn << 12 | SLOW_R | old | if write && !coded { SLOW_W } else { 0 }
        };
        *e = Tlb {
            r: if quiet { vpn << 12 } else { u64::MAX },
            w: if quiet && write && !coded {
                vpn << 12
            } else if quiet && same && !write {
                e.w
            } else {
                u64::MAX
            },
            add: (host as u64).wrapping_sub(vpn << 12),
            slow,
        };
        Ok(host.add(at as usize & 4095))
    }

    /// The parts of an access for `seen`, with the bytes that are there now.
    fn parts_seen(&self, at: u64, len: usize, write: bool) -> Option<Vec<Seen>> {
        self.seen.as_ref()?;
        let part = |(at, n): (u64, usize)| {
            let mut old = V::default();
            self.peek(at, &mut old.bytes_mut()[..n]);
            Seen { at, len: n as u8, write, old }
        };
        Some(Pieces(at, len).map(part).collect())
    }

    /// Records an access for `watch`, the debug registers and `seen`. Only for an access that has
    /// happened, not for one that faults or still waits for an answer from outside.
    fn note(&mut self, at: u64, len: usize, write: bool, parts: Option<Vec<Seen>>) {
        if len == 0 {
            return;
        }
        if !self.watch.is_empty() {
            let hit = self
                .watch
                .iter()
                .any(|w| at < w.to && at.saturating_add(len as u64) > w.from && if write { w.write } else { w.read });
            if hit && self.watch_hit.is_none() {
                self.watch_hit = Some((at, write))
            }
        }
        self.points.touch(at, len, write);
        self.noted = self.watch_hit.is_some() || self.points.hits != 0;
        if self.shades.is_some() {
            mem::split_pages(at, len).for_each(|(a, _)| _ = self.shaded(a >> 12))
        }
        if let (Some(all), Some(new)) = (&mut self.seen, parts) {
            all.extend(new)
        }
    }

    pub fn read(&mut self, at: u64, buf: &mut [u8]) -> Result<(), Fault> {
        if let Some(s) = self.shades.as_mut().filter(|s| s.armed && s.any(at, buf.len())) {
            s.hit = true;
            return Err(Fault::Align);
        }
        if self.outside.telling {
            self.tell(at, buf.len(), None)?
        }
        for (a, n) in mem::split_pages(at, buf.len()) {
            let from = a.wrapping_sub(at) as usize;
            unsafe {
                let e = &self.tlb[(a >> 12) as usize & (TLB - 1)];
                let known = e.r == a & !4095 || e.slow & !SLOW_W == a & !4095 | SLOW_R;
                let p = if known {
                    a.wrapping_add(e.add) as *mut u8
                } else {
                    match self.fill(a, false, n) {
                        Err(Fault::Page { why: Why::Device, .. }) => {
                            self.device_read(a, &mut buf[from..from + n])?;
                            continue;
                        }
                        p => p?,
                    }
                };
                std::ptr::copy_nonoverlapping(p, buf[from..].as_mut_ptr(), n);
            }
        }
        if self.seen.is_some() || self.watches() {
            let parts = self.parts_seen(at, buf.len(), false);
            self.note(at, buf.len(), false, parts)
        }
        if self.asks.is_some() {
            self.asked_read(at, buf.len())
        }
        Ok(())
    }

    pub fn probe_write(&mut self, at: u64, len: usize) -> Result<(), Fault> {
        self.probe(at, len).map(|_| ())
    }

    fn probe(&mut self, at: u64, len: usize) -> Result<bool, Fault> {
        let mut device = false;
        for (a, n) in mem::split_pages(at, len) {
            unsafe {
                if self.tlb[(a >> 12) as usize & (TLB - 1)].w != a & !4095 {
                    match self.fill(a, true, n) {
                        Err(Fault::Page { why: Why::Device, .. }) => {
                            self.pieces_take(a, n)?;
                            device = true
                        }
                        p => _ = p?,
                    }
                }
            }
        }
        Ok(device)
    }

    pub fn write(&mut self, at: u64, buf: &[u8]) -> Result<(), Fault> {
        if self.outside.telling {
            self.tell(at, buf.len(), Some(buf))?
        }
        let mut asked = false;
        if (at & 4095) as usize + buf.len() > 4096 && self.probe(at, buf.len())? {
            // devices first: nothing is written until all of them have answered
            for (a, n) in mem::split_pages(at, buf.len()) {
                if matches!(unsafe { self.fill(a, true, n) }, Err(Fault::Page { why: Why::Device, .. })) {
                    self.device_write(a, &buf[a.wrapping_sub(at) as usize..][..n])?
                }
            }
            asked = true
        }
        let parts = self.parts_seen(at, buf.len(), true);
        for (a, n) in mem::split_pages(at, buf.len()) {
            let from = a.wrapping_sub(at) as usize;
            unsafe {
                let e = &self.tlb[(a >> 12) as usize & (TLB - 1)];
                let p = if e.w == a & !4095 || e.slow == a & !4095 | SLOW_R | SLOW_W {
                    a.wrapping_add(e.add) as *mut u8
                } else {
                    let p = match self.fill(a, true, n) {
                        Err(Fault::Page { why: Why::Device, .. }) => {
                            if !asked {
                                self.device_write(a, &buf[from..from + n])?
                            }
                            continue;
                        }
                        p => p?,
                    };
                    self.wrote_code(a, n);
                    p
                };
                std::ptr::copy_nonoverlapping(buf[from..].as_ptr(), p, n);
            }
        }
        if parts.is_some() || self.watches() {
            self.note(at, buf.len(), true, parts)
        }
        if let Some(s) = self.shades.as_mut().filter(|s| s.armed) {
            s.clear(at, buf.len())
        }
        Ok(())
    }

    pub fn poke(&mut self, at: u64, buf: &[u8]) -> usize {
        for (a, n) in mem::split_pages(at, buf.len()) {
            let from = a.wrapping_sub(at) as usize;
            let Some(real) = self.look_up(a) else { return from };
            let there = self.mem.span(real, n, 0);
            let Ok(p) = self.mem.page_w(real >> 12, true) else { return from };
            self.follow_pages();
            let parts = self.parts_seen(a, there, true);
            unsafe { std::ptr::copy_nonoverlapping(buf[from..].as_ptr(), p.add((a & 4095) as usize), there) }
            if parts.is_some() || self.watches() {
                self.note(a, there, true, parts)
            }
            self.tlb[(a >> 12) as usize & (TLB - 1)] = NO;
            self.wrote_code(a, n);
            if there < n {
                return from + there;
            }
        }
        buf.len()
    }

    pub fn peek(&self, at: u64, buf: &mut [u8]) -> usize {
        if !self.paged() {
            return self.mem.peek(at, buf);
        }
        for (a, n) in mem::split_pages(at, buf.len()) {
            let from = a.wrapping_sub(at) as usize;
            let had = self.look_up(a).map_or(0, |real| self.mem.peek(real, &mut buf[from..from + n]));
            if had < n {
                return from + had;
            }
        }
        buf.len()
    }

    pub fn poke_real(&mut self, at: u64, buf: &[u8]) -> usize {
        let (mode, table) = (self.regs.mode, self.outside.table.take());
        self.regs.mode &= !mode::PAGED;
        self.empty();
        let n = self.poke(at, buf);
        (self.regs.mode, self.outside.table) = (mode, table);
        self.empty();
        n
    }

    pub fn peek_real(&self, at: u64, buf: &mut [u8]) -> usize {
        self.mem.peek(at, buf)
    }

    fn wrote_code(&mut self, at: u64, len: usize) {
        if self.code.marks.is_empty() {
            return;
        }
        let key = self.key_of(at >> 12);
        if self.code.marks.get(&key).is_some_and(|m| m.parts & chunks(at, len as u64) != 0) {
            let off = (at & 4095) as u32;
            self.code_hit |= self.code_written(key, off, off + len as u32)
        }
    }

    /// Calls a guest function and returns its result; memory, registers and time are restored
    /// afterwards.
    pub fn aside(&mut self, pc: u64, limit: u64) -> Option<u64> {
        const BACK: u64 = 0xf00;
        if self.regs.arch != Arch::X86 {
            return None;
        }
        let old = (self.regs.clone(), self.icount, self.mem.clone(), self.profile.clone(), self.pass, self.sys_old);
        let watch = std::mem::take(&mut self.watch);
        let fresh = self.fresh.take();
        if self.points_on() {
            self.regs.sys[crate::x86sys::at::DR + 7] = 0
        }
        self.flush();
        let w = self.regs.bits as u64 / 8;
        let sp = (self.regs.r[4].wrapping_sub(4096) & !63).wrapping_sub(w);
        self.regs.r[4] = sp;
        self.regs.pc = pc;
        let ready = self.write(sp, &BACK.to_le_bytes()[..w as usize]).is_ok();
        let end = self.icount.saturating_add(limit);
        let r = loop {
            if !ready {
                break None;
            }
            self.pass = true;
            match self.run(end) {
                Exit::Break => {}
                Exit::Fault(Fault::Page { at: BACK, access: Access::Run, .. }) => break Some(self.regs.r[0]),
                _ => break None,
            }
        };
        (self.regs, self.icount, self.mem, self.profile, self.pass, self.sys_old) = old;
        (self.watch, self.fresh) = (watch, fresh);
        self.flush();
        r
    }

    pub fn map(&mut self, start: u64, len: u64, prot: u8, back: mem::Back, off: u64, tag: u32, base: u64) {
        self.code_moves(start, len);
        self.other_places();
        self.mem.map(start, len, prot, back, off, tag, base);
        self.remapped()
    }

    pub fn unmap(&mut self, start: u64, len: u64) {
        self.code_moves(start, len);
        self.other_places();
        self.mem.unmap(start, len);
        self.remapped()
    }

    pub fn cut(&mut self, at: u64, len: u64, change: impl Fn(Option<Cut>) -> Option<Cut>) -> bool {
        self.code_moves(at & !(PAGE - 1), PAGE);
        self.other_places();
        let ok = self.mem.recut(at, len, change).is_ok();
        self.remapped();
        ok
    }

    pub fn drop_pages(&mut self, start: u64, end: u64) {
        self.code_moves(start, end.saturating_sub(start));
        self.other_places();
        self.mem.drop_pages(start, end);
        self.remapped()
    }

    pub fn protect(&mut self, start: u64, len: u64, prot: u8) -> bool {
        self.code_moves(start, len);
        self.other_places();
        let ok = self.mem.protect(start, len, prot);
        self.remapped();
        ok
    }

    pub fn object_write(&mut self, id: u32, off: u64, buf: &[u8]) {
        self.mem.object_write(id, off, buf);
        if self.mem.moved {
            self.remapped()
        }
        if !self.code.marks.is_empty() {
            for (a, n) in mem::split_pages(off, buf.len()) {
                let from = (a & 4095) as u32;
                self.code_written(mem::shared_key(id, a / PAGE), from, from + n as u32);
            }
        }
    }

    pub fn object_resize(&mut self, id: u32, size: u64) {
        let less = self.mem.object_size(id).is_some_and(|old| size < old);
        self.mem.object_resize(id, size);
        if less {
            self.flush()
        }
    }

    pub fn read_u8(&mut self, at: u64) -> Result<u8, Fault> {
        let mut b = [0; 1];
        self.read(at, &mut b).map(|_| b[0])
    }

    pub fn read_u16(&mut self, at: u64) -> Result<u16, Fault> {
        let mut b = [0; 2];
        self.read(at, &mut b).map(|_| u16::from_le_bytes(b))
    }

    pub fn read_u32(&mut self, at: u64) -> Result<u32, Fault> {
        let mut b = [0; 4];
        self.read(at, &mut b).map(|_| u32::from_le_bytes(b))
    }

    pub fn read_u64(&mut self, at: u64) -> Result<u64, Fault> {
        let mut b = [0; 8];
        self.read(at, &mut b).map(|_| u64::from_le_bytes(b))
    }

    pub fn read_n(&mut self, at: u64, n: usize) -> Result<u64, Fault> {
        let mut b = [0; 8];
        self.read(at, &mut b[..n]).map(|_| u64::from_le_bytes(b))
    }

    pub fn write_n(&mut self, at: u64, v: u64, n: usize) -> Result<(), Fault> {
        self.write(at, &v.to_le_bytes()[..n])
    }

    pub fn write_u32(&mut self, at: u64, v: u32) -> Result<(), Fault> {
        self.write(at, &v.to_le_bytes())
    }

    pub fn write_u64(&mut self, at: u64, v: u64) -> Result<(), Fault> {
        self.write(at, &v.to_le_bytes())
    }

    /// The guest chooses the length, so the buffer grows only as far as memory is readable, up to 1
    /// GB or the remaining memory limit.
    pub fn read_vec(&mut self, at: u64, len: usize) -> Result<Vec<u8>, Fault> {
        let mut b = vec![];
        while b.len() < len {
            let from = b.len();
            let (n, place) = ((len - from).min(from.max(1 << 16)), at.wrapping_add(from as u64));
            if from + n > 1 << 24 && ((from + n) as u64).div_ceil(PAGE) > self.mem.free() {
                self.mem.full = true;
                return Err(Fault::Page { at: place, access: Access::Read, why: Why::Limit });
            }
            if from + n > 1 << 30 {
                return Err(Fault::Page { at: place, access: Access::Read, why: Why::Unmapped });
            }
            b.resize(from + n, 0);
            self.read(place, &mut b[from..])?
        }
        Ok(b)
    }

    pub fn read_cstr(&mut self, at: u64, max: usize) -> Result<Vec<u8>, Fault> {
        let mut v = vec![];
        while v.len() < max {
            match self.read_u8(at.wrapping_add(v.len() as u64))? {
                0 => break,
                b => v.push(b),
            }
        }
        Ok(v)
    }

    pub fn tsc(&self) -> u64 {
        self.profile.tsc0.wrapping_add(self.icount.wrapping_mul(self.profile.tsc_mul))
    }

    /// Adds `cycles` and up to `more` to the clock. The variable part depends only on the time, so
    /// it is the same in every run.
    pub fn spend(&mut self, cycles: u64, more: u64) {
        let noise = self.tsc().wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 40;
        self.profile.tsc0 = self.profile.tsc0.wrapping_add(cycles + noise % (more + 1));
        if self.wake != u64::MAX {
            self.limit = self.limit.min(self.wakes_at().max(self.icount + 1));
            self.code.lane.stop = self.code.lane.stop.min(self.limit)
        }
    }

    pub(crate) fn looks(&mut self) {
        if std::mem::take(&mut self.listen) {
            self.limit = self.limit.min(self.icount + 1);
            self.code.lane.stop = self.code.lane.stop.min(self.limit)
        }
    }

    pub(crate) fn wakes_at(&self) -> u64 {
        if self.wake == u64::MAX {
            return u64::MAX;
        }
        self.icount.saturating_add(self.wake.saturating_sub(self.tsc()).div_ceil(self.profile.tsc_mul.max(1)))
    }

    pub fn random(&mut self) -> u64 {
        // splitmix64
        self.profile.rng = self.profile.rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.profile.rng;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }
}

struct Pieces(u64, usize);
impl Iterator for Pieces {
    type Item = (u64, usize);
    fn next(&mut self) -> Option<(u64, usize)> {
        if self.1 == 0 {
            return None;
        }
        let r = (self.0, self.1.min(32));
        self.0 = self.0.wrapping_add(r.1 as u64);
        self.1 -= r.1;
        Some(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::kinds;
    use crate::mem::{Back, R, W, X};
    use crate::shade::Shades;

    const DATA: u64 = 0x1_0000;

    fn machine() -> Box<Cpu> {
        let mut m = Mem::new();
        m.map_zero(DATA, 0x2000, R | W);
        Cpu::new(m)
    }

    /// All `places` show the page at `DATA`.
    fn paged(places: &[u64]) -> Box<Cpu> {
        let mut c = machine();
        c.outside.table = Some(Box::new(places.iter().map(|at| (at / PAGE, (DATA / PAGE, R | W))).collect()));
        c
    }

    #[test]
    fn a_flag_operation_that_does_not_exist_counts_as_the_last_one() {
        assert_eq!(flags_of(200 | 8 << 8, 1, 2, 3), flags_of(Fk::Mul as u64 | 8 << 8, 1, 2, 3))
    }

    #[test]
    fn a_page_at_two_addresses_has_one_content() {
        let (a, b) = (0x10_0000, 0x20_0000);
        let mut c = paged(&[a, b]);
        // the first write replaces the page of zeros, the others replace the page of the snapshot
        for (n, poked) in [(1u8, false), (2, false), (3, true)] {
            let old = c.mem.clone();
            c.mem.cut();
            c.flush_writes();
            assert_eq!(c.read_u8(a), Ok(n - 1));
            if poked {
                assert_eq!(c.poke(b, &[n]), 1)
            } else {
                c.write(b, &[n]).unwrap()
            }
            assert_eq!(c.read_u8(a), Ok(n));
            let mut was = [9];
            old.peek(DATA, &mut was);
            assert_eq!(was, [n - 1])
        }
    }

    #[test]
    fn only_the_replaced_page_leaves_the_cache() {
        let cached = |c: &Cpu, at: u64| c.tlb[(at / PAGE) as usize & (TLB - 1)].r == at;
        let mut c = machine();
        c.read_u8(DATA).unwrap();
        c.write(DATA + PAGE, &[1]).unwrap();
        assert!(cached(&c, DATA));

        let (a, b, other) = (0x10_0000, 0x20_0000, 0x30_1000);
        let mut c = paged(&[a, b]);
        c.outside.table.as_mut().unwrap().insert(other / PAGE, (DATA / PAGE + 1, R | W));
        c.write(other, &[1]).unwrap();
        let mut old = vec![];
        for _ in 0..2 {
            c.read_u8(a).unwrap();
            c.write(b, &[1]).unwrap();
            assert_eq!([a, b, other].map(|at| cached(&c, at)), [false, true, true]);
            old.push(c.mem.clone());
            c.mem.cut();
            c.flush_writes()
        }
    }

    #[test]
    fn a_page_is_data_again_once_its_code_is_gone() {
        for (run_at, write_at) in [(DATA, DATA), (0x10_0000, 0x20_0000)] {
            let mut m = Mem::new();
            m.map_zero(DATA, PAGE, R | W | X);
            let mut c = Cpu::new(m);
            if run_at != write_at {
                let all = [run_at, write_at].map(|at| (at / PAGE, (DATA / PAGE, R | W | X)));
                c.outside.table = Some(Box::new(all.into_iter().collect()))
            }
            // mov eax, n ; syscall
            let code = |n: u8| [0xb8, n, 0, 0, 0, 0x0f, 0x05];
            let run = |c: &mut Cpu| {
                c.regs.pc = run_at;
                assert_eq!(c.run(c.icount + 100), Exit::Syscall);
                c.regs.r[0]
            };
            let write = |c: &mut Cpu| {
                (0..100).for_each(|n| c.write(write_at + 0x800, &[n]).unwrap());
                c.tlb[(write_at / PAGE) as usize & (TLB - 1)].w == write_at
            };
            assert!(write(&mut c), "never held code");
            c.write(write_at, &code(1)).unwrap();
            assert_eq!(run(&mut c), 1);
            assert!(!write(&mut c), "next to code");
            assert_eq!(run(&mut c), 1);
            c.write(write_at, &code(2)).unwrap();
            assert!(write(&mut c), "the code was replaced");
            assert_eq!(run(&mut c), 2);
            c.write(write_at + 1, &[3]).unwrap();
            assert_eq!(run(&mut c), 3);
            c.flush();
            assert!(write(&mut c), "nothing ran since");
            c.write(write_at + 1, &[4]).unwrap();
            assert_eq!(run(&mut c), 4)
        }
    }

    #[test]
    fn the_last_page_is_watched() {
        let last = u64::MAX - (PAGE - 1);
        let mut c = paged(&[last]);
        c.set_watch(vec![Watch { from: last + 16, to: last + 24, read: true, write: true }]);
        c.read_u8(last).unwrap();
        assert_eq!(c.watch_hit, None);
        assert_ne!(c.tlb[(last / PAGE) as usize & (TLB - 1)].r, last, "compiled code would not notice the next access");
        c.read_u8(last + 16).unwrap();
        assert_eq!(c.watch_hit, Some((last + 16, false)))
    }

    #[test]
    fn a_label_does_not_open_its_page() {
        let label = |c: &mut Cpu, at| {
            let mut s = Shades::default();
            s.set(at, 1);
            c.shades = Some(Box::new(s))
        };
        let mut c = machine();
        label(&mut c, DATA + 0x100);
        c.look_at(vec![(DATA, DATA + 0xfff)]);
        c.outside.close = true;
        c.write(DATA, &[1]).unwrap();
        c.outside.close = false;
        let look = Fault::Outside(Wish::Look);
        assert_eq!((c.read_u8(DATA), c.write(DATA, &[1])), (Err(look), Err(look)));

        // low-address protection refuses writes to the first 512 bytes of a page
        let mut c = machine();
        c.mem.map_zero(0, 0x2000, R | W);
        kinds::find("s390x").unwrap().begin(&mut c);
        c.regs.sys[0] |= 1 << 28;
        c.regs.mode |= mode::PAGED;
        label(&mut c, 0x800);
        assert_eq!(c.write(0x600, &[1]), Ok(()));
        assert!(matches!(c.write(0x100, &[1]), Err(Fault::Page { at: 0x100, why: Why::Refused, .. })))
    }

    #[test]
    fn only_writes_that_happen_are_noticed() {
        let mut c = machine();
        c.mem.protect(DATA, PAGE, R);
        c.set_watch(vec![Watch { from: DATA, to: DATA + 2 * PAGE, read: false, write: true }]);
        assert!(c.write(DATA, &[1]).is_err());
        assert_eq!((c.watch_hit, c.noted), (None, false));

        c.seen = Some(vec![]);
        let noticed = |c: &Cpu| (c.watch_hit, c.noted, c.seen.as_ref().unwrap().len());
        assert!(c.write(DATA, &[1]).is_err());
        assert_eq!(noticed(&c), (None, false, 0));
        c.map(DATA, PAGE, R | W, Back::Device(1), 0, 0, DATA);
        let wish = Wish::Write { at: DATA, len: 1, value: 1 };
        assert_eq!(c.write(DATA, &[1]), Err(Fault::Outside(wish)));
        assert_eq!(noticed(&c), (None, false, 0));
        c.outside.answers = vec![0];
        assert_eq!(c.write(DATA, &[1]), Ok(()));
        assert_eq!(noticed(&c), (Some((DATA, true)), true, 1));

        for (new, old) in [(5, 0), (6, 5)] {
            c.write(DATA + PAGE, &[new]).unwrap();
            assert_eq!(c.seen.as_ref().unwrap().last().unwrap().old.0[0], old)
        }
    }
}
