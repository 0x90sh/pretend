//! Handlers for exceptions that code with 32 bits puts in the list of its thread itself, at fs:[0].

use pretend_ssa::{Alu, Cmp, End, Float, Func, Mem, Op, Space, Val, ENTRY};

/// The value that a store puts at the start of the list.
fn listed(f: &Func, v: Val) -> Option<Val> {
    match (f.op(v), f.args(v)) {
        (Op::Store(Mem { space: Space::Fs, .. }), [at, x]) if f.op(*at) == Op::Con(0) => Some(*x),
        _ => None,
    }
}

/// Whether an access can raise an exception, or something that is called.
fn may_raise(f: &Func, v: Val, allows: &impl Fn(u64, u32, bool) -> bool) -> bool {
    let is_safe = |m: Mem, at: Val, writes: bool| match (m.space, f.op(at)) {
        (Space::Flat, Op::Image(a) | Op::Con(a)) => allows(a, f.ty(v).bytes(), writes),
        (Space::Flat, at) => matches!(at, Op::Stack(_)),
        (_, at) => matches!(at, Op::Con(_)),
    };
    match (f.op(v), f.args(v)) {
        (Op::Load(m), [at]) => !is_safe(m, *at, false),
        (Op::Store(m), [at, _]) => !is_safe(m, *at, true),
        (Op::Call(_) | Op::Native(_) | Op::LoadMask(..) | Op::StoreMask(..) | Op::Alloc, _) => true,
        _ => false,
    }
}

/// Whether a calculation can raise an exception. For floating-point numbers the caller decides that, by the control
/// registers.
fn may_fault(f: &Func, v: Val) -> bool {
    match (f.op(v), f.args(v)) {
        (Op::DivU | Op::RemU, [_, by]) => f.con(*by).is_none_or(|k| k == 0),
        (Op::DivS | Op::RemS, [_, by]) => f.con(*by).is_none_or(|k| k == 0 || k == f.ty(*by).mask()),
        (Op::Float(x) | Op::Each(_, Alu::Float(x)), _) => !matches!(x, Float::Neg | Float::Abs),
        (Op::Turn(_) | Op::Fcmp(_) | Op::EachCmp(_, Cmp::Float(_)), _) => true,
        (Op::EachTurn(from, to, _), _) => from.is_float() || to.is_float(),
        _ => false,
    }
}

/// Whether an operation of a function can raise an exception while a handler is installed that the function put in
/// the list itself. One that is still there at the end is for the code that follows. `allows` says for an address
/// and a size whether the program may read there, or write.
pub fn raises_under_own(f: &Func, allows: impl Fn(u64, u32, bool) -> bool) -> bool {
    let (mut work, mut seen) = (vec![(ENTRY, false)], vec![[false; 2]; f.blocks.len()]);
    let (mut installs, mut faults) = (false, false);
    while let Some((b, mut is_there)) = work.pop() {
        if std::mem::replace(&mut seen[b.0 as usize][is_there as usize], true) {
            continue;
        }
        let block = f.block(b);
        for v in &block.insts {
            match listed(f, *v) {
                // only the handler from before comes from memory
                Some(x) => is_there = !matches!(f.op(x), Op::Load(_)),
                None if is_there && may_raise(f, *v, &allows) => return true,
                None => faults |= may_fault(f, *v),
            }
            installs |= is_there
        }
        if is_there && matches!(block.end, End::Ret(_) | End::Tail(_) | End::Lost(..) | End::Open) {
            return true;
        }
        work.extend(block.end.edges().into_iter().map(|e| (e.to, is_there)))
    }
    // calculations are placed where their result is needed, which can be after the handler is gone
    installs && faults
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::{Build, Ty};

    type Step = fn(&mut Build, Val);
    const NOTHING: Step = |_, _| {};
    const LOAD: Step = |b, p| _ = b.load(Mem::FLAT, Ty::I32, p);

    /// Puts a record in the list and takes it out again if `ends` says so, with a step before and after that.
    fn function(own: bool, steps: [Step; 2], ends: bool) -> Func {
        let mut f = Func::new(0x1000, 32);
        let p = f.new_param(ENTRY, Ty::I32);
        let mut b = Build::new(&mut f, ENTRY);
        let list = Mem { space: Space::Fs, hard: false };
        let (zero, record) = (b.con(Ty::I32, 0), b.stack(-12));
        let old = b.load(list, Ty::I32, zero);
        b.store(Mem::FLAT, record, old);
        b.store(list, zero, if own { record } else { old });
        steps[0](&mut b, p);
        if ends {
            b.store(list, zero, old);
        }
        steps[1](&mut b, p);
        f.block_mut(ENTRY).end = End::Ret(vec![]);
        f
    }

    fn raises(f: &Func) -> bool {
        raises_under_own(f, |_, _, _| true)
    }

    #[test]
    fn only_what_runs_under_the_handler_counts() {
        assert!(raises(&function(true, [LOAD, NOTHING], true)));
        assert!(!raises(&function(true, [NOTHING, LOAD], true)));
        assert!(!raises(&function(false, [LOAD, NOTHING], true)));
        // a handler that stays is there for the caller
        assert!(raises(&function(true, [NOTHING, NOTHING], false)))
    }

    #[test]
    fn fixed_addresses_need_the_rights_for_the_access() {
        let read: Step = |b, _| {
            let at = b.image(0x40_2000);
            b.load(Mem::FLAT, Ty::I32, at);
        };
        let write: Step = |b, p| {
            let at = b.con(Ty::I32, 0x40_2000);
            b.store(Mem::FLAT, at, p);
        };
        let thread: Step = |b, p| _ = b.load(Mem { space: Space::Fs, hard: false }, Ty::I32, p);
        let [read, write, thread] = [read, write, thread].map(|s| function(true, [s, NOTHING], true));
        let only_reads = |at: u64, size: u32, writes: bool| (at, size) == (0x40_2000, 4) && !writes;
        assert!(!raises_under_own(&read, only_reads) && raises_under_own(&read, |_, _, _| false));
        assert!(!raises(&write) && raises_under_own(&write, only_reads));
        assert!(raises(&thread))
    }

    #[test]
    fn calculations_count_wherever_they_are() {
        let divides: Step = |b, p| {
            let by = b.stack(8);
            let by = b.load(Mem::FLAT, Ty::I32, by);
            b.bin(Op::DivS, p, by);
        };
        let calculates: Step = |b, _| {
            let at = b.stack(8);
            let x = b.load(Mem::FLAT, Ty::F64, at);
            b.pure(Op::Float(Float::Sqrt), Ty::F64, &[x]);
        };
        for step in [divides, calculates] {
            assert!(raises(&function(true, [step, NOTHING], true)));
            assert!(raises(&function(true, [NOTHING, step], true)));
            assert!(!raises(&function(false, [step, NOTHING], true)))
        }
        let halves: Step = |b, p| _ = b.with(Op::DivU, p, 10);
        assert!(!raises(&function(true, [halves, NOTHING], true)))
    }
}
