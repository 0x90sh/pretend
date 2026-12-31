//! The flags of the system, above all the one for interrupts. In the kernel `pushf` and `popf` save them and give them
//! back, so both stay as instructions there. Interpreters only want the flags of operations from the same two, so a
//! `popf` after which the system has the same flags as before is left out again.

use super::flags::{A, C, D, O, P, S, Z};
use super::parts::bit;
use super::{int, Cx, Next};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic as M};
use pretend_ssa::fold::{bits, Bits};
use pretend_ssa::shape::Shape;
use pretend_ssa::{Edge, Effects, Func, Native, Op, Place, Spot, Ty, Val, ENTRY};
use std::collections::BTreeSet;

/// Interrupts, the privilege for devices, a nested task, the check of alignment, and whether there is `cpuid`.
const SYSTEM: u64 = 0x24_7200;
const FOLLOWED: [u8; 7] = [C, P, A, Z, S, D, O];
const PUSHF: [u8; 1] = [0x9c];
const POPF: [u8; 1] = [0x9d];
const KEPT: Effects = Effects { state: true, ..Effects::NONE };
/// Steps to find out where the bits of one value come from, and those of all values together.
const MOST_STEPS: u32 = 600;
const MOST_IN_ALL: u32 = 1 << 20;
/// Values that are remembered for one point. The oldest ones are forgotten first.
const MOST_HELD: usize = 64;

/// Values that are certain to have the flags of the system as they are at one point. A `pushf` stands for what it
/// read.
type Held = BTreeSet<Val>;

/// Whether an instruction only looks at the flags, so that nothing is lost without it if nobody needs them.
pub fn reads_flags(n: &Native) -> bool {
    n.code == PUSHF
}

/// Whether an instruction only reads or writes the flags of the system, and no memory.
pub fn is_about_flags(n: &Native) -> bool {
    n.code == PUSHF || n.code == POPF
}

/// The value that a `popf` puts into the flags.
fn restored(f: &Func, v: Val) -> Option<Val> {
    let Op::Native(n) = f.op(v) else { return None };
    let n = &f.natives[n as usize];
    if n.code == POPF {
        n.args.first().copied()
    } else {
        None
    }
}

fn is_read(f: &Func, v: Val) -> bool {
    matches!(f.op(v), Op::Native(n) if reads_flags(&f.natives[n as usize]))
}

fn may_change(n: &Native, bits: u32) -> bool {
    let i = Decoder::with_ip(bits, &n.code, n.at, DecoderOptions::NONE).decode();
    i.is_invalid()
        || i.is_privileged()
        || i.flow_control() != FlowControl::Next
        || matches!(i.mnemonic(), M::Popf | M::Popfd | M::Popfq)
}

/// Whether bit `at` of a value is what the system has as bit `k` of its flags, or the opposite if `turned` is set.
fn is_now(f: &Func, v: Val, at: u32, (k, turned): (u32, bool), held: &Held, left: &mut u32) -> bool {
    let Some(rest) = left.checked_sub(1) else { return false };
    *left = rest;
    let own = at == k && !turned;
    if own && held.contains(&v) {
        return true;
    }
    let i = f.inst(v);
    let [x, y, z] = i.a;
    let count = |v: Val| f.con(v).filter(|n| *n < 64).map(|n| n as u32);
    let mut of = |v: Val, at: u32, turns: bool| is_now(f, v, at, (k, turned != turns), held, left);
    match i.op {
        Op::Get(0) => own && held.contains(&x),
        Op::Not => of(x, at, true),
        Op::Zext | Op::Sext | Op::Trunc => at < f.ty(x).bits() && of(x, at, false),
        Op::Shl => count(y).is_some_and(|n| n <= at && of(x, at - n, false)),
        Op::Shr => count(y).is_some_and(|n| n + at < i.ty.bits() && of(x, at + n, false)),
        Op::And | Op::Or | Op::Xor | Op::Add if i.ty.is_int() => {
            let (p, q) = (bits(f, x), bits(f, y));
            // one side with this bit leaves the other side as it is, or turns it around
            let leaves = |b: Bits| (if i.op == Op::And { b.one } else { b.zero }) >> at & 1 == 1;
            let turns = |b: Bits| i.op == Op::Xor && b.one >> at & 1 == 1;
            match i.op {
                // only a sum without carries is the same as `or`
                Op::Add if p.may() & q.may() != 0 => false,
                _ if leaves(q) || turns(q) => of(x, at, turns(q)),
                _ if leaves(p) || turns(p) => of(y, at, turns(p)),
                op => op != Op::Xor && of(x, at, false) && of(y, at, false),
            }
        }
        Op::Select => of(y, at, false) && of(z, at, false),
        _ => false,
    }
}

/// `all` is what is left of the steps for the whole function. Without any the answer is no.
fn is_same(f: &Func, v: Val, held: &Held, all: &mut u32) -> bool {
    let most = MOST_STEPS.min(*all);
    let mut left = most;
    let mut followed = (0..32).filter(|k| SYSTEM >> k & 1 == 1);
    let same = !held.is_empty() && followed.all(|k| is_now(f, v, k, (k, false), held, &mut left));
    *all -= most - left;
    same
}

fn hold(held: &mut Held, v: Val) {
    held.insert(v);
    if held.len() > MOST_HELD {
        held.pop_first();
    }
}

/// What is known behind an instruction.
fn pass(f: &Func, v: Val, wanted: &BTreeSet<Val>, held: &mut Held, all: &mut u32) {
    // in a loop a new value takes the place of the last one
    held.remove(&v);
    if is_read(f, v) {
        if wanted.contains(&v) {
            hold(held, v)
        }
        return;
    }
    if let Some(new) = restored(f, v) {
        if !is_same(f, new, held, all) {
            held.clear();
            held.insert(new);
        }
        return;
    }
    let changes = match f.op(v) {
        Op::Call(_) => true,
        Op::Native(n) => may_change(&f.natives[n as usize], f.bits),
        _ => false,
    };
    if changes {
        held.clear()
    }
}

/// What is known at the start of a block that is entered through this edge.
fn along(f: &Func, e: &Edge, wanted: &BTreeSet<Val>, held: &Held, all: &mut u32) -> Held {
    let mut new = held.clone();
    f.block(e.to).params.iter().for_each(|p| _ = new.remove(p));
    for (p, v) in f.block(e.to).params.iter().zip(&e.args) {
        if wanted.contains(p) && is_same(f, *v, held, all) {
            hold(&mut new, *p)
        }
    }
    new
}

/// Every `pushf` and every parameter of a block that the value of a `popf` may come from.
fn sources(f: &Func, s: &Shape) -> BTreeSet<Val> {
    let mut place = vec![None; f.insts.len()];
    let mut into: Vec<Vec<&Edge>> = vec![vec![]; f.blocks.len()];
    let mut work: Vec<Val> = vec![];
    for b in &s.order {
        let x = f.block(*b);
        x.params.iter().enumerate().for_each(|(i, p)| place[p.0 as usize] = Some((*b, i)));
        f.edges(*b).into_iter().for_each(|e| into[e.to.0 as usize].push(e));
        work.extend(x.insts.iter().filter_map(|v| restored(f, *v)))
    }
    let (mut seen, mut all) = (vec![false; f.insts.len()], BTreeSet::new());
    while let Some(v) = work.pop() {
        if std::mem::replace(&mut seen[v.0 as usize], true) {
            continue;
        }
        match f.op(v) {
            Op::Param => {
                let Some((b, i)) = place[v.0 as usize].filter(|p| p.0 != ENTRY) else { continue };
                all.insert(v);
                work.extend(into[b.0 as usize].iter().filter_map(|e| e.args.get(i).copied()))
            }
            Op::Get(0) if is_read(f, f.inst(v).a[0]) => {
                all.insert(f.inst(v).a[0]);
            }
            Op::Zext | Op::Sext | Op::Trunc | Op::Shl | Op::Shr | Op::Select => work.extend(f.args(v)),
            Op::Not | Op::And | Op::Or | Op::Xor | Op::Add => work.extend(f.args(v)),
            _ => {}
        }
    }
    all
}

/// Every `popf` that changes nothing. The way back in a loop counts as one without changes until something on it
/// makes one.
fn idle(f: &Func) -> BTreeSet<Val> {
    let s = Shape::of(f);
    let wanted = sources(f, &s);
    let mut at: Vec<Option<Held>> = vec![None; f.blocks.len()];
    at[ENTRY.0 as usize] = Some(Held::new());
    let mut work = BTreeSet::from([0u32]);
    let (mut left, mut steps) = (64 * s.order.len() + 4096, MOST_IN_ALL);
    while let Some(p) = work.pop_first() {
        let b = s.order[p as usize];
        let Some(mut held) = at[b.0 as usize].clone() else { continue };
        if left == 0 {
            // what is known so far may still be wrong
            return BTreeSet::new();
        }
        left -= 1;
        f.block(b).insts.iter().for_each(|v| pass(f, *v, &wanted, &mut held, &mut steps));
        for e in f.edges(b) {
            let new = along(f, e, &wanted, &held, &mut steps);
            let to = &mut at[e.to.0 as usize];
            let both: Held = match &*to {
                Some(old) => old.intersection(&new).copied().collect(),
                None => new,
            };
            if to.as_ref() != Some(&both) {
                *to = Some(both);
                work.insert(s.place[e.to.0 as usize]);
            }
        }
    }
    let mut gone = BTreeSet::new();
    for b in &s.order {
        let Some(mut held) = at[b.0 as usize].clone() else { continue };
        for v in &f.block(*b).insts {
            if restored(f, *v).is_some_and(|new| is_same(f, new, &held, &mut steps)) {
                gone.insert(*v);
            }
            pass(f, *v, &wanted, &mut held, &mut steps)
        }
    }
    gone
}

/// The result of a `pushf` instead of the bits of it that a `popf` takes anyway.
fn whole(f: &Func, v: Val) -> Val {
    let i = f.inst(v);
    let all = i.op == Op::And && f.con(i.a[1]).is_some_and(|k| k & SYSTEM == SYSTEM);
    if all && f.op(i.a[0]) == Op::Get(0) && is_read(f, f.inst(i.a[0]).a[0]) {
        i.a[0]
    } else {
        v
    }
}

/// Leaves out every `popf` that changes nothing in a function that is finished otherwise. Memory may be another one
/// after those that stay, because interrupts can come then.
pub fn settle_flags(f: &mut Func) {
    if !f.natives.iter().any(|n| n.code == POPF) {
        return;
    }
    let gone = idle(f);
    f.blocks.iter_mut().for_each(|b| b.insts.retain(|v| !gone.contains(v)));
    for k in 0..f.natives.len() {
        let Some(v) = f.natives[k].args.first().copied().filter(|_| f.natives[k].code == POPF) else { continue };
        let v = whole(f, v);
        let n = &mut f.natives[k];
        n.args[0] = v;
        n.effects = Effects::ALL
    }
}

impl Cx<'_, '_, '_> {
    /// The flags of the system as they are when the code runs.
    fn system_flags(&mut self) -> Val {
        let outs = [(Place::Fixed(Spot::Flags), Ty::I32)];
        let v = self.place(PUSHF.to_vec(), vec![], &outs, KEPT, &[]);
        let v = self.b.get(v, 0, Ty::I32);
        self.b.with(Op::And, v, SYSTEM)
    }

    fn set_system_flags(&mut self, v: Val) {
        let own = SYSTEM & self.b.f.ty(v).mask();
        let v = self.b.with(Op::And, v, own);
        let mut v = self.b.fit(v, Ty::I32);
        if own != SYSTEM {
            // the short form leaves the upper half alone
            let old = self.system_flags();
            let old = self.b.with(Op::And, old, SYSTEM & !own);
            v = self.b.bin(Op::Or, v, old)
        }
        self.place(POPF.to_vec(), vec![(Place::Fixed(Spot::Flags), v)], &[], KEPT, &[]);
    }

    pub fn push_flags(&mut self) {
        let ty = int(-self.i.stack_pointer_increment() as usize);
        // the reserved bit is always set, and outside of the kernel interrupts are always on
        let rest = if self.p.is_kernel(self.at) {
            let v = self.system_flags();
            let v = self.b.fit(v, ty);
            self.b.with(Op::Or, v, 2)
        } else {
            self.b.con(ty, 0x202)
        };
        let v = self.pack_with(rest, &FOLLOWED);
        self.push(v)
    }

    pub fn pop_flags(&mut self) -> Next {
        let v = self.pop(int(self.i.stack_pointer_increment() as usize));
        self.unpack(v, &FOLLOWED);
        let trap = bit(self.b, v, 8);
        if self.b.f.con(trap) == Some(1) {
            return Next::Trap("trap flag");
        }
        if self.p.is_kernel(self.at) {
            self.set_system_flags(v)
        }
        Next::On
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sem::step;
    use pretend_ssa::check::check;
    use pretend_ssa::eval::{run, word, Left, Outside, W};
    use pretend_ssa::text::{parse, print};
    use pretend_ssa::{Abi, Bb, Build, Call, End, Mem, Part, RegSet, To};
    use std::collections::BTreeMap;

    const KERNEL: u64 = 0xffff_f800_0010_0000;
    const PROGRAM: u64 = 0x1_4000_1000;
    const STACK: u64 = 0x9000;

    fn next(n: &mut u64) -> u64 {
        *n = n.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (*n ^ *n >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }

    /// A processor of which only the flags of the system count.
    struct Kernel {
        flags: u64,
        /// Calls and `rdtsc` take what they do from this.
        chance: u64,
        memory: BTreeMap<u64, u8>,
        /// The flags whenever something could see them.
        seen: Vec<u64>,
    }

    impl Kernel {
        fn new(flags: u64, chance: u64) -> Kernel {
            Kernel { flags, chance, memory: BTreeMap::new(), seen: vec![] }
        }
    }

    impl Outside for Kernel {
        fn stack(&self) -> u64 {
            STACK
        }
        fn load(&mut self, _: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
            to.iter_mut().zip(at..).for_each(|(b, a)| *b = self.memory.get(&a).copied().unwrap_or(0));
            Ok(())
        }
        fn store(&mut self, _: Mem, at: u64, from: &[u8]) -> Result<(), String> {
            self.memory.extend((at..).zip(from.iter().copied()));
            Ok(())
        }
        fn call(&mut self, _: &Func, _: &Call, _: &[W]) -> Result<Vec<W>, String> {
            if next(&mut self.chance) & 1 == 1 {
                self.flags ^= 0x200
            }
            self.seen.push(self.flags);
            Ok(vec![])
        }
        fn native(&mut self, _: &Func, n: &Native, args: &[W]) -> Result<Vec<W>, String> {
            match n.code[..] {
                [0x9c] => return Ok(vec![word(self.flags | 0x8d5)]),
                [0x9d] => self.flags = self.flags & !SYSTEM | args[0][0] & SYSTEM,
                [0xfa] => self.flags &= !0x200,
                [0xfb] => self.flags |= 0x200,
                [0x0f, 0x31] => return Ok(vec![word(next(&mut self.chance) & 0xffff_ffff)]),
                _ => return Err(format!("{:02x?}", n.code)),
            }
            self.seen.push(self.flags);
            Ok(vec![])
        }
    }

    struct Around {
        r: [Val; 16],
        f: [Val; 12],
    }

    impl crate::sem::Place for Around {
        fn reg(&mut self, _: &mut Build, r: u8) -> Val {
            self.r[r as usize]
        }
        fn set_reg(&mut self, _: &mut Build, r: u8, v: Val) {
            self.r[r as usize] = v
        }
        fn vec(&mut self, b: &mut Build, _: u8) -> Val {
            b.undef(Ty::V256)
        }
        fn set_vec(&mut self, _: &mut Build, _: u8, _: Val) {}
        fn flag(&mut self, _: &mut Build, bit: u8) -> Val {
            self.f[bit as usize]
        }
        fn set_flag(&mut self, _: &mut Build, bit: u8, v: Val) {
            self.f[bit as usize] = v
        }
        fn load(&mut self, b: &mut Build, m: Mem, ty: Ty, at: Val) -> Val {
            b.load(m, ty, at)
        }
        fn store(&mut self, b: &mut Build, m: Mem, at: Val, v: Val) {
            b.store(m, at, v);
        }
        fn is_kernel(&self, at: u64) -> bool {
            at >> 63 == 1
        }
    }

    /// A function that starts with a pointer into its stack in every register and returns rax.
    fn function(at: u64, code: &[u8]) -> Func {
        let mut f = Func::new(at, 64);
        let mut b = Build::new(&mut f, ENTRY);
        let (sp, off) = (b.stack(-0x100), b.con(Ty::I1, 0));
        let mut p = Around { r: [sp; 16], f: [off; 12] };
        let mut done = 0;
        while done < code.len() {
            let (n, next) = step(&mut b, &mut p, at + done as u64, &code[done..]);
            assert_eq!(next, Next::On);
            done += n
        }
        f.block_mut(ENTRY).end = End::Ret(vec![p.r[0]]);
        f.abi = Abi { rets: vec![Part { at: Spot::Reg(0), ty: Ty::I64 }], ..Abi::default() };
        assert_eq!(check(&f), Vec::<String>::new(), "{}", print(&f));
        f
    }

    fn native(b: &mut Build, code: &[u8], args: Vec<Val>, outs: Vec<(Place, Ty)>, effects: Effects) -> Val {
        let ins = args.iter().map(|_| Place::Fixed(Spot::Flags)).collect();
        b.f.natives.push(Native { code: code.to_vec(), at: KERNEL, ins, args, outs, effects });
        b.effect(Op::Native(b.f.natives.len() as u32 - 1))
    }

    fn popfs(f: &Func) -> usize {
        f.blocks.iter().flat_map(|b| &b.insts).filter(|v| restored(f, **v).is_some()).count()
    }

    #[test]
    fn interrupts_come_back_as_they_were() {
        // pushfq; pop rax; cli; push rax; popfq
        let code = [0x9c, 0x58, 0xfa, 0x50, 0x9d];
        let f = function(KERNEL, &code);
        for flags in [0x2, 0x202, 0x4_0202, 0x20_0002] {
            let mut k = Kernel::new(flags, 1);
            assert_eq!(run(&f, &[], &mut k, 1000), Ok(Left::Ret(vec![word(flags)])), "{}", print(&f));
            assert_eq!(k.flags, flags);
            assert_eq!(k.seen, [flags & !0x200, flags])
        }
        // a program has no say in it
        let f = function(PROGRAM, &[0x9c, 0x58, 0x50, 0x9d]);
        assert!(f.natives.is_empty(), "{}", print(&f));
        let r = run(&f, &[], &mut Kernel::new(2, 1), 1000);
        assert_eq!(r, Ok(Left::Ret(vec![word(0x202)])))
    }

    #[test]
    fn the_short_form_leaves_the_upper_half() {
        // sti; popf with 0 on the stack
        let f = function(KERNEL, &[0xfb, 0x66, 0x9d]);
        let mut k = Kernel::new(0x24_7202, 1);
        assert!(run(&f, &[], &mut k, 1000).is_ok());
        assert_eq!(k.flags, 0x24_0002)
    }

    #[test]
    fn only_a_popf_that_changes_something_stays() {
        let read = |n: u32| {
            format!(
                "  v{} = native 9c pushfq at 0x1000 () -> (flags: i32) state
  v{}: i32 = get 0 v{}
  v{}: i32 = and v{} v1
  v{}: i32 = or v{} v2\n",
                n,
                n + 1,
                n,
                n + 2,
                n + 1,
                n + 3,
                n + 2
            )
        };
        let write = |n: u32, v: u32| format!("  v{n} = native 9d popfq at 0x1001 (flags: v{v}) -> () state\n");
        let cli = "  v90 = native fa cli at 0x1002 () -> () reads writes state\n";
        let clock = "  v91 = native 0f31 rdtsc at 0x1003 () -> (rax: i32) state\n";
        let call = "  v92 = call code 0x2000 sp -0x28 () -> () keeps f0e8 ffc0 reads writes\n";
        let end = "  ret v0\n";
        let loops = |inside: &str| {
            let first = read(10);
            format!("{first}  jump b1(v13)\nb1(v20: i32)\n{inside}  v95: i1 = trunc v0\n  if v95 b1(v20) b2()\nb2()\n")
        };
        // two halves of a word from two reads, and the mask behind a negation, as interpreters calculate them
        let halves = "  v14: i32 = and v11 v3\n  v15: i32 = and v21 v4\n  v16: i32 = add v14 v15\n";
        let turned = "  v14: i32 = not v11\n  v15: i32 = or v14 v3\n  v16: i32 = not v15\n";
        let all = [
            (read(10) + &write(30, 13) + end, 0),
            (read(10) + &read(20) + halves + &write(30, 16) + end, 0),
            (read(10) + cli + &read(20) + halves + &write(30, 16) + end, 0),
            (read(10) + &read(20) + cli + halves + &write(30, 16) + end, 1),
            (read(10) + &read(20) + "  v16: i32 = add v11 v21\n" + &write(30, 16) + end, 1),
            (read(10) + turned + &write(30, 16) + end, 0),
            (read(10) + "  v16: i32 = not v11\n" + &write(30, 16) + end, 1),
            (read(10) + clock + &write(30, 13) + end, 0),
            (read(10) + cli + &write(30, 13) + end, 1),
            (read(10) + call + &write(30, 13) + end, 1),
            (read(10) + cli + &read(20) + &write(30, 23) + end, 0),
            (read(10) + cli + &read(20) + &write(30, 13) + end, 1),
            // the same value a second time
            (read(10) + cli + &write(30, 13) + &write(31, 13) + end, 1),
            // a value that says nothing about the flags
            (read(10) + "  v14: i32 = trunc v0\n" + &write(30, 14) + end, 1),
            // through the parameter of a loop, with and without a change in it
            (loops(clock) + &write(30, 20) + end, 0),
            (loops(cli) + &write(30, 20) + end, 1),
            (loops(&write(30, 20)) + &write(31, 20) + end, 0),
        ];
        for (body, stay) in all {
            let text = format!(
                "func 0x1000 64 f\nabi (rcx: i64) -> (rax: i64) keeps f0e8 ffc0\nb0(v0: i64)\n  \
                 v1: i32 = con {SYSTEM:#x}\n  v2: i32 = con 0x41\n  \
                 v3: i32 = con 0x815\n  v4: i32 = con 0xfffff7ea\n{body}"
            );
            let mut f = parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
            assert_eq!(check(&f), Vec::<String>::new(), "{text}");
            settle_flags(&mut f);
            assert_eq!(popfs(&f), stay, "{text}\n{}", print(&f));
            assert_eq!(check(&f), Vec::<String>::new(), "{text}")
        }
    }

    /// More values than are remembered for one point, all of them with the same flags.
    #[test]
    fn flags_that_are_saved_very_often() {
        let mut f = Func::new(KERNEL, 64);
        let mut b = Build::new(&mut f, ENTRY);
        for _ in 0..4 * MOST_HELD {
            let v = native(&mut b, &PUSHF, vec![], vec![(Place::Fixed(Spot::Flags), Ty::I32)], KEPT);
            let v = b.get(v, 0, Ty::I32);
            native(&mut b, &POPF, vec![v], vec![], KEPT);
        }
        f.block_mut(ENTRY).end = End::Ret(vec![]);
        assert_eq!(popfs(&f), 4 * MOST_HELD);
        settle_flags(&mut f);
        assert_eq!(popfs(&f), 0)
    }

    #[test]
    fn the_value_of_a_popf_is_the_one_that_was_read() {
        let f = function(KERNEL, &[0x9c, 0x9d]);
        // the stack is not followed in between here
        let load = f.natives.iter().find(|n| n.code == POPF).unwrap().args[0];
        assert_eq!(whole(&f, load), load);
        let mut f = Func::new(KERNEL, 64);
        let read = Native {
            code: PUSHF.to_vec(),
            at: KERNEL,
            ins: vec![],
            args: vec![],
            outs: vec![(Place::Fixed(Spot::Flags), Ty::I32)],
            effects: KEPT,
        };
        f.natives.push(read);
        let mut b = Build::new(&mut f, ENTRY);
        let v = b.effect(Op::Native(0));
        let (v, k) = (b.get(v, 0, Ty::I32), 0xffff_f72a);
        let (all, some) = (b.with(Op::And, v, k), b.with(Op::And, v, 0x200));
        assert_eq!((whole(&f, all), whole(&f, some)), (v, some))
    }

    /// Blocks in any order with everything that reads or changes the flags, and values that go through parameters.
    fn random(n: &mut u64) -> Func {
        let mut f = Func::new(KERNEL, 64);
        let count = 2 + next(n) as u32 % 5;
        for _ in 1..count {
            let b = f.new_block(0);
            f.new_param(b, Ty::I32);
        }
        let mut first: Vec<Val> = vec![];
        for k in 0..count {
            let mut b = Build::new(&mut f, Bb(k));
            let mut own: Vec<Val> = b.f.block(Bb(k)).params.clone();
            own.extend(&first);
            for _ in 0..1 + next(n) % 6 {
                match next(n) % 14 {
                    0 | 1 => {
                        native(&mut b, &[0xfa], vec![], vec![], Effects::ALL);
                    }
                    2 => {
                        native(&mut b, &[0xfb], vec![], vec![], Effects::ALL);
                    }
                    3 => {
                        let abi = Abi { keeps: RegSet::new(0xf0e8, 0xffc0), ..Abi::default() };
                        let c = Call { to: To::Code(KERNEL), abi, args: vec![], sp: -0x28, effects: Effects::ALL };
                        b.f.calls.push(c);
                        b.effect(Op::Call(b.f.calls.len() as u32 - 1));
                    }
                    4..=7 if !own.is_empty() => {
                        let v = own[next(n) as usize % own.len()];
                        native(&mut b, &POPF, vec![v], vec![], KEPT);
                    }
                    8 if !own.is_empty() => {
                        let [x, y] = [0; 2].map(|_| own[next(n) as usize % own.len()]);
                        let (low, high) = (b.with(Op::And, x, 0x815), b.with(Op::And, y, 0xffff_f7ea));
                        own.push(b.bin(Op::Add, low, high))
                    }
                    9 if !own.is_empty() => {
                        let v = b.un(Op::Not, own[next(n) as usize % own.len()]);
                        let v = b.with([Op::Or, Op::Xor][next(n) as usize % 2], v, 0x815);
                        own.push(if next(n) % 4 > 0 { b.un(Op::Not, v) } else { v })
                    }
                    _ => {
                        let outs = vec![(Place::Fixed(Spot::Flags), Ty::I32)];
                        let v = native(&mut b, &PUSHF, vec![], outs, KEPT);
                        let v = b.get(v, 0, Ty::I32);
                        let kept = b.with(Op::And, v, [SYSTEM, SYSTEM, 0xffff_ffff, 0x200][next(n) as usize % 4]);
                        let wide = b.zext(kept, Ty::I64);
                        let wide = b.with(Op::Or, wide, [2, 0x41, 0x202][next(n) as usize % 3]);
                        let new = b.trunc(wide, Ty::I32);
                        own.extend([v, new])
                    }
                }
            }
            if own.is_empty() {
                own.push(b.con(Ty::I32, 0x202))
            }
            if k == 0 {
                first = own.clone()
            }
            let v = native(&mut b, &[0x0f, 0x31], vec![], vec![(Place::Fixed(Spot::Reg(0)), Ty::I32)], KEPT);
            let v = b.get(v, 0, Ty::I32);
            let v = b.trunc(v, Ty::I1);
            let edge = |n: &mut u64| Edge {
                to: Bb(1 + next(n) as u32 % (count - 1)),
                args: vec![own[next(n) as usize % own.len()]],
            };
            let end = match next(n) % 4 {
                0 if k > 0 => End::Ret(vec![]),
                1 => End::Jump(edge(n)),
                _ => {
                    let (x, y) = (edge(n), edge(n));
                    End::If(v, x, y)
                }
            };
            f.block_mut(Bb(k)).end = end
        }
        f
    }

    #[test]
    fn what_is_left_out_changed_nothing() {
        let (mut n, mut before, mut after) = (7, 0, 0);
        for _ in 0..1500 {
            let f = random(&mut n);
            assert_eq!(check(&f), Vec::<String>::new(), "{}", print(&f));
            let mut g = f.clone();
            settle_flags(&mut g);
            assert_eq!(check(&g), Vec::<String>::new(), "{}", print(&g));
            // what is never reached is not looked at
            let order = Shape::of(&f).order;
            let reached =
                |f: &Func| order.iter().flat_map(|b| &f.block(*b).insts).filter(|v| restored(f, **v).is_some()).count();
            (before, after) = (before + reached(&f), after + reached(&g));
            for (flags, chance) in [(0x2, 1), (0x202, 2), (0x4_0002, 3), (0x20_7202, 4), (0x202, 5)] {
                let mut ks = [Kernel::new(flags, chance), Kernel::new(flags, chance)];
                let ends = [run(&f, &[], &mut ks[0], 300), run(&g, &[], &mut ks[1], 300)];
                // a popf that changes nothing is something that only one of them has
                let [x, y] = ks.map(|k| {
                    let mut all = vec![flags];
                    all.extend(k.seen);
                    all.push(k.flags);
                    all.dedup();
                    all
                });
                assert!(ends.iter().all(|e| e.is_ok()), "{ends:?}");
                let least = x.len().min(y.len());
                let done = ends.iter().all(|e| matches!(e, Ok(Left::Ret(_))));
                let whole = if done { x == y } else { x[..least - 1] == y[..least - 1] };
                assert!(whole, "{x:x?} {y:x?} {ends:?}\n{}\n{}", print(&f), print(&g))
            }
        }
        assert!(after > 100 && before > after + 100, "{before} {after}")
    }
}
