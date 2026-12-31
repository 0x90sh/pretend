//! Runs a function on concrete values. This defines what every operation means, and tests compare
//! passes and emitted code with it.

use crate::fold::number;
use crate::real::Control;
use crate::{wide, Bb, Call, End, Func, Mem, Native, Op, Ty, Val, ENTRY};

/// A value of any type, the lowest bits first.
pub type W = [u64; 8];

pub const fn word(v: u64) -> W {
    [v, 0, 0, 0, 0, 0, 0, 0]
}

pub fn bytes(w: &W) -> [u8; 64] {
    let mut b = [0; 64];
    b.chunks_exact_mut(8).zip(w).for_each(|(b, w)| b.copy_from_slice(&w.to_le_bytes()));
    b
}

pub fn from_bytes(b: &[u8]) -> W {
    let mut all = [0; 64];
    all[..b.len()].copy_from_slice(b);
    std::array::from_fn(|i| u64::from_le_bytes(all[8 * i..8 * i + 8].try_into().unwrap()))
}

/// What a function finds around it. An error ends the run.
pub trait Outside {
    /// The stack pointer at the entry.
    fn stack(&self) -> u64;
    /// How numbers are rounded.
    fn control(&self) -> Control {
        Control::default()
    }
    /// Where an address of the program is now.
    fn image(&self, at: u64) -> u64 {
        at
    }
    /// The function enters this block.
    fn reached(&mut self, _: Bb) {}
    /// This load or store of the function comes next, with these arguments.
    fn access(&mut self, _: &Func, _: Val, _: &[W]) -> Result<(), String> {
        Ok(())
    }
    fn load(&mut self, m: Mem, at: u64, to: &mut [u8]) -> Result<(), String>;
    fn store(&mut self, m: Mem, at: u64, from: &[u8]) -> Result<(), String>;
    /// New memory on the stack. Its content is undefined, the pattern lets a read of it show up.
    fn fresh(&mut self, at: u64, size: u64) -> Result<(), String> {
        (0..size)
            .step_by(64)
            .try_for_each(|i| self.store(Mem::FLAT, at.wrapping_add(i), &[0xa5; 64][..(size - i).min(64) as usize]))
    }
    /// The results as in `c.abi.rets`. The arguments include the target of an indirect call.
    fn call(&mut self, f: &Func, c: &Call, args: &[W]) -> Result<Vec<W>, String>;
    /// The results as in `n.outs`.
    fn native(&mut self, f: &Func, n: &Native, args: &[W]) -> Result<Vec<W>, String>;
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Left {
    Ret(Vec<W>),
    /// The results of a call that took the place of the function.
    Tail(Vec<W>),
    Stop,
    Lost(u64, Vec<W>),
    /// Not finished after the given number of instructions.
    Long,
}

/// The most that a function may add to its stack at once.
const MOST_NEW: u64 = 1 << 20;

/// Bytes around memory from [`Op::Alloc`] that belong to nothing.
const APART: u64 = 0x1000;

/// Memory from [`Op::Alloc`].
#[derive(Default)]
struct Areas {
    /// Address and size, and where the free stack ended before.
    all: Vec<(u64, u64, u64)>,
    /// Where the constant part of the stack starts.
    top: u64,
    /// The lowest address that such memory had so far.
    low: Option<u64>,
}

impl Areas {
    fn add(&mut self, f: &Func, size: u64, out: &mut dyn Outside) -> Result<u64, String> {
        if size > MOST_NEW {
            return Err(format!("{size:#x} bytes do not fit on the stack"));
        }
        if self.all.is_empty() {
            let used = f.insts.iter().filter_map(|i| if let Op::Stack(n) = i.op { Some(n) } else { None });
            let low = used.chain(f.calls.iter().map(|c| c.sp)).chain([f.low]).filter(|n| *n > -(MOST_NEW as i64)).min();
            self.top = out.stack().wrapping_add(low.unwrap_or(0).min(0) as u64)
        }
        // functions that are called use what is right below
        let end = self.all.last().map_or(self.top, |a| a.0).wrapping_sub(APART);
        // no better aligned than it has to be, so that code which relies on more is found
        let own = if f.bits == 64 { 16 } else { 4 };
        let at = ((end.wrapping_sub(size) & !(own * 2 - 1)).wrapping_sub(own)) & f.word().mask();
        out.fresh(at, size)?;
        self.all.push((at, size, end));
        self.low = Some(self.low.map_or(at, |low| low.min(at)));
        Ok(at)
    }

    fn remove(&mut self, at: u64) -> Result<(), String> {
        let n = self.all.iter().rposition(|a| a.0 == at).ok_or_else(|| format!("nothing to release at {at:#x}"))?;
        self.all.truncate(n);
        Ok(())
    }

    /// An access next to the memory or to what was released is an error, not one to something else on the stack.
    fn check(&self, at: u64, n: u64) -> Result<(), String> {
        let Some(low) = self.low else { return Ok(()) };
        let near = at < self.top && at >= low.saturating_sub(APART);
        if near && !self.all.iter().any(|a| at >= a.0 && at + n <= a.0 + a.1) {
            return Err(match self.all.last() {
                Some(a) => format!("{n} bytes at {at:#x} are next to the memory at {:#x} with {:#x} bytes", a.0, a.1),
                None => format!("{n} bytes at {at:#x} are in memory that was released"),
            });
        }
        Ok(())
    }
}

/// The lanes that an access with a mask reads or writes, with their addresses.
fn lanes(f: &Func, v: Val, lane: Ty, a: &[W]) -> impl Iterator<Item = (usize, u64)> {
    let (at, mask, size, most) = (a[0][0], a[1][0], lane.bytes(), f.word().mask());
    let count = f.ty(v).bytes() / size;
    let set = (0..count).filter(move |i| mask >> i & 1 != 0);
    set.map(move |i| (i as usize, at.wrapping_add((i * size) as u64) & most))
}

pub fn run(f: &Func, args: &[W], out: &mut dyn Outside, most: u64) -> Result<Left, String> {
    let mut v: Vec<W> = vec![[0; 8]; f.insts.len()];
    let mut many: Vec<(Val, Vec<W>)> = vec![];
    let mut set: Vec<W> = args.to_vec();
    let mut areas = Areas::default();
    let (mut b, mut steps) = (ENTRY, 0);
    loop {
        let x = f.block(b);
        out.reached(b);
        if set.len() != x.params.len() {
            return Err(format!("b{} takes {} values, not {}", b.0, x.params.len(), set.len()));
        }
        x.params.iter().zip(&set).for_each(|(p, w)| v[p.0 as usize] = *w);
        // a loop without instructions ends as well
        steps += x.insts.is_empty() as u64;
        if steps > most {
            return Ok(Left::Long);
        }
        for i in &x.insts {
            steps += 1;
            if steps > most {
                return Ok(Left::Long);
            }
            let list: Vec<W> = f.args(*i).iter().map(|a| v[a.0 as usize]).collect();
            v[i.0 as usize] = match f.op(*i) {
                Op::Call(n) => {
                    let r = out.call(f, &f.calls[n as usize], &list)?;
                    many.retain(|m| m.0 != *i);
                    many.push((*i, r));
                    [0; 8]
                }
                Op::Native(n) => {
                    let r = out.native(f, &f.natives[n as usize], &list)?;
                    many.retain(|m| m.0 != *i);
                    many.push((*i, r));
                    [0; 8]
                }
                Op::Get(n) => {
                    let of = f.args(*i)[0];
                    let r = many.iter().find(|m| m.0 == of).and_then(|m| m.1.get(n as usize));
                    *r.ok_or_else(|| format!("v{} has no result {n}", of.0))?
                }
                Op::Alloc => word(areas.add(f, list[0][0], out)?),
                Op::Release => {
                    areas.remove(list[0][0])?;
                    [0; 8]
                }
                op => {
                    match op {
                        Op::Load(_) | Op::Store(_) => {
                            out.access(f, *i, &list)?;
                            areas.check(list[0][0], f.ty(*i).bytes() as u64)?
                        }
                        Op::LoadMask(_, l) | Op::StoreMask(_, l) => {
                            out.access(f, *i, &list)?;
                            lanes(f, *i, l, &list).try_for_each(|(_, at)| areas.check(at, l.bytes() as u64))?
                        }
                        _ => {}
                    }
                    one(f, *i, op, &list, out)?
                }
            }
        }
        let list = |all: &[Val]| all.iter().map(|a| v[a.0 as usize]).collect::<Vec<W>>();
        let e = match &x.end {
            End::Jump(e) => e,
            End::If(c, a, b) => {
                if v[c.0 as usize][0] & 1 != 0 {
                    a
                } else {
                    b
                }
            }
            End::Switch(c, all, other) => {
                let n = v[c.0 as usize][0];
                match all.iter().find(|x| x.0 == n).map(|x| &x.1).or(other.as_ref()) {
                    Some(e) => e,
                    None => return Err(format!("b{}: no case for {n:#x}", b.0)),
                }
            }
            End::Ret(all) => return Ok(Left::Ret(list(all))),
            End::Tail(n) => {
                let c = &f.calls[*n as usize];
                return Ok(Left::Tail(out.call(f, c, &list(&c.args))?));
            }
            End::Stop => return Ok(Left::Stop),
            End::Lost(to, all) => {
                let regs: Vec<Val> = all.iter().map(|x| x.1).collect();
                return Ok(Left::Lost(v[to.0 as usize][0], list(&regs)));
            }
            End::Open => return Err(format!("b{} has no end", b.0)),
        };
        set = list(&e.args);
        b = e.to
    }
}

fn one(f: &Func, v: Val, op: Op, a: &[W], out: &mut dyn Outside) -> Result<W, String> {
    let ty = f.ty(v);
    let address = |n: u64| word(n & f.word().mask());
    Ok(match op {
        Op::Param => return Err(format!("v{} is a parameter in the middle of a block", v.0)),
        Op::Con(n) => word(n),
        Op::Wide(n) => from_bytes(&f.wide[n as usize][..ty.bytes() as usize]),
        Op::Undef => [0; 8],
        Op::Stack(n) => address(out.stack().wrapping_add(n as u64)),
        Op::Image(at) => address(out.image(at)),
        Op::Load(m) => {
            let mut b = [0; 64];
            out.load(m, a[0][0], &mut b[..ty.bytes() as usize])?;
            let mut w = from_bytes(&b);
            if ty == Ty::I1 {
                w[0] &= 1
            }
            w
        }
        Op::Store(m) => {
            out.store(m, a[0][0], &bytes(&a[1])[..ty.bytes() as usize])?;
            [0; 8]
        }
        Op::LoadMask(m, l) | Op::StoreMask(m, l) => {
            let (n, mut b) = (l.bytes() as usize, bytes(&a[2]));
            for (i, at) in lanes(f, v, l, a) {
                match op {
                    Op::LoadMask(..) => out.load(m, at, &mut b[i * n..(i + 1) * n])?,
                    _ => out.store(m, at, &b[i * n..(i + 1) * n])?,
                }
            }
            if matches!(op, Op::StoreMask(..)) {
                return Ok([0; 8]);
            }
            from_bytes(&b[..ty.bytes() as usize])
        }
        Op::Lane(n) => {
            let mut w = from_bytes(&bytes(&a[0])[n as usize..n as usize + ty.bytes() as usize]);
            if ty.is_int() {
                w[0] &= ty.mask()
            }
            w
        }
        Op::Put(n) => {
            let (mut b, part) = (bytes(&a[0]), f.ty(f.args(v)[1]).bytes() as usize);
            b[n as usize..n as usize + part].copy_from_slice(&bytes(&a[1])[..part]);
            from_bytes(&b)
        }
        Op::Select => {
            if a[0][0] & 1 != 0 {
                a[1]
            } else {
                a[2]
            }
        }
        _ => {
            let of: Vec<Ty> = f.args(v).iter().map(|a| f.ty(*a)).collect();
            if let Some(r) = wide::value(f, op, ty, &of, a, out.control()) {
                return Ok(r);
            }
            let from = of[0];
            let x = |n: usize| a.get(n).map_or(0, |w| w[0]);
            let r = number(op, ty, from, x(0), x(1), x(2));
            word(r.ok_or_else(|| format!("v{}: {op:?} of {:#x} and {:#x} is undefined", v.0, x(0), x(1)))?)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::check;
    use crate::random::Around;
    use crate::text::parse;

    fn ran(bits: u32, body: &str, args: &[u64]) -> Result<Left, String> {
        let (word, keeps) = if bits == 64 { ("i64", "f0e8 ffc0") } else { ("i32", "e8 0") };
        let head = "abi (rcx: WORD, rdx: i8) -> (rax: WORD) keeps KEEPS\nb0(v0: WORD, v1: i8)";
        let text = format!("func 0x1000 {bits} f\n{head}\n{body}").replace("WORD", word).replace("KEEPS", keeps);
        let f = parse(&text).unwrap();
        assert_eq!(check(&f), Vec::<String>::new(), "{text}");
        let args: Vec<W> = args.iter().map(|v| super::word(*v)).collect();
        run(&f, &args, &mut Around::new(1, bits), 100)
    }

    /// Lanes that the mask leaves out may be outside of new memory.
    #[test]
    fn only_the_lanes_of_the_mask_are_used() {
        for (bits, first) in [(64, 8), (32, 8), (64, 0), (32, 0)] {
            let body = format!(
                "  v2: WORD = con 0x10
  v3: WORD = alloc v2
  v4: WORD = con {first:#x}
  v5: WORD = add v3 v4
  v6: i32 = trunc v0
  v7: v128 = splat v6
  v8: v128 = storemask.i32 v5 v1 v7
  v9: v128 = undef
  v10: v128 = loadmask.i32 v5 v1 v9
  v11: WORD = lane 0 v10
  ret v11
"
            );
            for mask in 0..16u64 {
                let r = ran(bits, &body, &[0x1234_5678, mask]);
                let inside = first == 0 || mask < 4;
                assert_eq!(r.is_ok(), inside, "{bits} {first} {mask:#x} {r:?}");
                if let Ok(Left::Ret(v)) = r {
                    let lanes = [0, 1].map(|i| if mask >> i & 1 != 0 { 0x1234_5678u64 } else { 0 });
                    let want = if bits == 64 { lanes[0] | lanes[1] << 32 } else { lanes[0] };
                    assert_eq!(v, [word(want)], "{bits} {first} {mask:#x}")
                }
            }
        }
    }

    /// The way decides whether the memory is still there.
    #[test]
    fn released_memory_is_gone() {
        let body = "  v2: i64 = con 0x20
  v3: i64 = alloc v2
  v4: i64 = store v3 v0
  v5: i1 = trunc v1
  if v5 b1() b2()
b1()
  v6: i64 = release v3
  jump b2()
b2()
  v7: i64 = load v3
  ret v7
";
        assert_eq!(ran(64, body, &[7, 0]), Ok(Left::Ret(vec![word(7)])));
        assert!(ran(64, body, &[7, 1]).unwrap_err().contains("released"))
    }

    #[test]
    fn a_place_that_is_very_far_away_is_none_of_the_frame() {
        let body = "  v2: i64 = stack -0x7fffffffffffffff
  v3: i64 = stack -0x8000000000000000
  v4: i64 = con 0x20
  v5: i64 = alloc v4
  v6: i64 = store v5 v0
  v7: i64 = load v5
  ret v7
";
        assert_eq!(ran(64, body, &[7, 0]), Ok(Left::Ret(vec![word(7)])))
    }
}
