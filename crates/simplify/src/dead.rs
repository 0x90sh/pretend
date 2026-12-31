//! Removes instructions, block parameters and results that nothing needs. Parameters that only feed
//! each other in a cycle are not needed either.

use crate::edit::{drop_params, into, is_free};
use crate::Settings;
use pretend_ssa::shape::Shape;
use pretend_ssa::{End, Func, Op, Val};

pub fn run(f: &mut Func, _: &Settings) -> usize {
    let s = Shape::of(f);
    let mut place = vec![(u32::MAX, 0u32); f.insts.len()];
    for b in &s.order {
        f.block(*b).params.iter().enumerate().for_each(|(i, p)| place[p.0 as usize] = (b.0, i as u32))
    }
    let into = into(f, &s);
    let mut live = vec![false; f.insts.len()];
    let mut work: Vec<Val> = vec![];
    for b in &s.order {
        let x = f.block(*b);
        work.extend(x.insts.iter().filter(|v| !f.may_drop(**v) && !f.op(**v).is_pure() && f.op(**v) != Op::Release));
        match &x.end {
            End::If(c, ..) | End::Switch(c, ..) => work.push(*c),
            End::Tail(c) => work.extend(&f.calls[*c as usize].args),
            End::Jump(_) => {}
            end => end.each(|v| work.push(v)),
        }
    }
    let mut releases: Vec<Val> = s.order.iter().flat_map(|b| &f.block(*b).insts).copied().collect();
    releases.retain(|v| f.op(*v) == Op::Release);
    loop {
        let Some(v) = work.pop() else {
            // it is only needed for memory that is, or if newer memory goes with it
            let used = f.ids().flat_map(|b| &f.block(b).insts).any(|v| live[v.0 as usize] && f.op(*v) == Op::Alloc);
            let Some(i) = releases.pop().filter(|_| used) else { break };
            work.push(i);
            continue;
        };
        if std::mem::replace(&mut live[v.0 as usize], true) {
            continue;
        }
        let (b, i) = place[v.0 as usize];
        if b == u32::MAX {
            work.extend(f.args(v));
            continue;
        }
        work.extend(into[b as usize].iter().map(|e| e.2[i as usize]))
    }
    let mut n = 0;
    for b in &s.order {
        let mut list = std::mem::take(&mut f.block_mut(*b).insts);
        // an unused constant makes no difference to other passes
        n += list.iter().filter(|v| !live[v.0 as usize] && !is_free(f.op(**v))).count();
        list.retain(|v| live[v.0 as usize]);
        f.block_mut(*b).insts = list
    }
    live.iter_mut().for_each(|l| *l = !*l);
    n + drop_params(f, &live) + results(f, &s)
}

fn results(f: &mut Func, s: &Shape) -> usize {
    let mut read = vec![0u64; f.calls.len()];
    for b in &s.order {
        for v in &f.block(*b).insts {
            if let Op::Get(n) = f.op(*v) {
                if let Op::Call(c) = f.op(f.inst(*v).a[0]) {
                    read[c as usize] |= 1 << n.min(63)
                }
            }
        }
    }
    let mut n = 0;
    for b in &s.order {
        for i in 0..f.block(*b).insts.len() {
            let v = f.block(*b).insts[i];
            match f.op(v) {
                Op::Call(c) => {
                    let (rets, read) = (&mut f.calls[c as usize].abi.rets, read[c as usize]);
                    let mut k = 0;
                    let before = rets.len();
                    rets.retain(|_| {
                        k += 1;
                        read >> (k - 1).min(63) & 1 != 0
                    });
                    n += before - rets.len()
                }
                Op::Get(k) if k < 63 => {
                    if let Op::Call(c) = f.op(f.inst(v).a[0]) {
                        let below = read[c as usize] & ((1 << k) - 1);
                        f.insts[v.0 as usize].op = Op::Get(below.count_ones())
                    }
                }
                _ => {}
            }
        }
    }
    n
}
