//! The text of random functions does the same as the functions.

mod pseudo;

use pretend_ssa::eval::{self, Left, Outside, W};
use pretend_ssa::random::{func, Around, Random, Wish};
use pretend_ssa::{Call, Func, Level, Mem, Native};
use pretend_view::{single, view, Options};

const STEPS: u64 = 60_000;

/// Whether the runs could be compared, or what is different.
fn same(f: &Func, text: &str, seed: u64) -> Result<bool, String> {
    let mut compared = false;
    for round in 0..3 {
        let mut r = Random::new(seed * 7 + round);
        let args: Vec<W> = f.blocks[0]
            .params
            .iter()
            .map(|p| {
                let mut w: W = std::array::from_fn(|_| r.next());
                w[0] = r.number();
                if f.ty(*p).is_int() {
                    w = eval::word(w[0] & f.ty(*p).mask())
                }
                pretend_ssa::real::cut(&w, f.ty(*p))
            })
            .collect();
        let around = || pseudo::Recorded::new(Around::new(seed + round, f.bits));
        let (mut a, mut b) = (around(), around());
        let old = match eval::run(f, &args, &mut a, STEPS) {
            Err(_) | Ok(Left::Long) => continue,
            Ok(l) => l,
        };
        let new = pseudo::run(text, f, &args, &a.areas, &mut b, STEPS)?;
        if let Some(i) = (0..a.stores.len().max(b.stores.len())).find(|i| a.stores.get(*i) != b.stores.get(*i)) {
            return Err(format!("write {i}: {:x?} and {:x?}", a.stores.get(i), b.stores.get(i)));
        }
        if a.inner.log != b.inner.log {
            let i = (0..a.inner.log.len()).find(|i| a.inner.log.get(*i) != b.inner.log.get(*i));
            return Err(format!(
                "event {i:?}: {:x?} and {:x?}",
                i.map(|i| &a.inner.log[i]),
                i.map(|i| b.inner.log.get(i))
            ));
        }
        if a.areas != b.areas {
            return Err(format!("areas {:x?} and {:x?}", a.areas, b.areas));
        }
        if !ends_alike(&old, &new) {
            return Err(format!("{old:x?} and {new:x?}"));
        }
        compared = true
    }
    Ok(compared)
}

/// Results that are undefined everywhere are not in the text.
fn ends_alike(a: &Left, b: &Left) -> bool {
    match (a, b) {
        (Left::Ret(a), Left::Ret(b)) => {
            let mut left = b.iter();
            let kept: Vec<&W> = a.iter().filter(|w| b.len() == a.len() || **w != [0; 8]).collect();
            kept.iter().all(|w| left.any(|v| v == *w))
        }
        _ => a == b,
    }
}

fn check(seeds: std::ops::Range<u64>, wish: impl Fn(u64) -> Wish) {
    let all = seeds.end - seeds.start;
    let (mut compared, mut wrong) = (0, vec![]);
    for seed in seeds {
        let f = pseudo::told_apart(&func(seed, &wish(seed)));
        let text = view(&f, &Default::default(), &Options { most_lines: usize::MAX, ..Options::default() });
        let f = single(&f, &Default::default()).unwrap_or(f);
        match same(&f, &text, seed) {
            Ok(c) => compared += c as u64,
            Err(e) => wrong.push((f.insts.len(), seed, e, format!("{}\n{text}", pretend_ssa::text::print(&f)))),
        }
    }
    if let Some(least) = wrong.iter().min() {
        let list: Vec<String> = wrong.iter().map(|w| format!("seed {}: {}", w.1, w.2)).collect();
        panic!("{} differ\n{}\nseed {}: {}\n{}", wrong.len(), list.join("\n"), least.1, least.2, least.3)
    }
    assert!(compared * 10 > all * 6, "only {compared} of {all}")
}

/// Other functions get numbers from both, and leave anything above the numbers that they return.
struct Numbers<'a> {
    inner: pseudo::Recorded<Around>,
    new: &'a Func,
    noise: Random,
}

impl Numbers<'_> {
    fn above(&mut self, w: &W, bytes: u32) -> W {
        let mut b = eval::bytes(w);
        b[bytes as usize..].fill_with(|| self.noise.next() as u8);
        eval::from_bytes(&b)
    }
}

impl Outside for Numbers<'_> {
    fn stack(&self) -> u64 {
        self.inner.stack()
    }

    fn load(&mut self, m: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
        self.inner.load(m, at, to)
    }

    fn store(&mut self, m: Mem, at: u64, from: &[u8]) -> Result<(), String> {
        self.inner.store(m, at, from)
    }

    fn fresh(&mut self, at: u64, size: u64) -> Result<(), String> {
        self.inner.fresh(at, size)
    }

    fn call(&mut self, _: &Func, c: &Call, args: &[W]) -> Result<Vec<W>, String> {
        let n = self.new.calls.iter().find(|n| n.to == c.to).ok_or("no such call")?;
        let mut args = args.to_vec();
        let skip = args.len() - n.abi.params.len();
        args[skip..].iter_mut().zip(&n.abi.params).for_each(|(w, p)| *w = pretend_ssa::real::cut(w, p.ty));
        let r = self.inner.call(self.new, n, &args)?;
        let types = n.abi.rets.iter().zip(&c.abi.rets);
        Ok(r.iter().zip(types).map(|(w, (n, c))| if n.ty == c.ty { *w } else { self.above(w, n.ty.bytes()) }).collect())
    }

    fn native(&mut self, f: &Func, n: &Native, args: &[W]) -> Result<Vec<W>, String> {
        self.inner.native(f, n, args)
    }
}

#[test]
fn numbers_in_place_of_vectors() {
    let levels = [Level::Sse2, Level::Sse4, Level::Avx, Level::Avx2, Level::Avx512];
    let (mut changed, mut compared) = (0, 0);
    for seed in 0..1500 {
        let wish = Wish::wide(if seed % 5 == 0 { 32 } else { 64 }, 10 + seed as usize % 60, levels[seed as usize % 5]);
        let f = pseudo::told_apart(&func(seed, &wish));
        let Some(new) = single(&f, &Default::default()) else { continue };
        let bad = pretend_ssa::check::check(&new);
        assert!(bad.is_empty(), "seed {seed}: {bad:?}\n{}", pretend_ssa::text::print(&new));
        changed += 1;
        for round in 0..3 {
            let mut r = Random::new(seed * 7 + round);
            let around = || pseudo::Recorded::new(Around::new(seed + round, f.bits));
            let mut a = Numbers { inner: around(), new: &new, noise: Random::new(seed) };
            let mut b = around();
            let mut args: Vec<W> = vec![];
            for (p, n) in f.blocks[0].params.iter().zip(&new.blocks[0].params) {
                let w = pretend_ssa::real::cut(&std::array::from_fn(|_| r.number()), new.ty(*n));
                args.push(if f.ty(*p) == new.ty(*n) { w } else { a.above(&w, new.ty(*n).bytes()) })
            }
            let cut = |all: &[W], types: &[pretend_ssa::Ty]| -> Vec<W> {
                all.iter().zip(types).map(|(w, t)| pretend_ssa::real::cut(w, *t)).collect()
            };
            let types: Vec<_> = new.blocks[0].params.iter().map(|p| new.ty(*p)).collect();
            let given = cut(&args, &types);
            args.iter_mut().zip(&f.blocks[0].params).for_each(|(w, p)| *w = pretend_ssa::real::cut(w, f.ty(*p)));
            let Ok(old) = eval::run(&f, &args, &mut a, STEPS) else { continue };
            let left = eval::run(&new, &given, &mut b, STEPS);
            if old == Left::Long {
                continue;
            }
            let rets: Vec<_> = new.abi.rets.iter().map(|p| p.ty).collect();
            let old = if let Left::Ret(l) = old { Left::Ret(cut(&l, &rets)) } else { old };
            let same = left.as_ref() == Ok(&old) && a.inner.stores == b.stores && a.inner.inner.log == b.inner.log;
            let texts = || format!("{}\n{}", pretend_ssa::text::print(&f), pretend_ssa::text::print(&new));
            assert!(same, "seed {seed}: {old:x?} and {left:x?}\n{}", texts());
            compared += 1
        }
    }
    assert!(changed > 300 && compared > 600, "{changed} changed, {compared} compared")
}

#[test]
fn whole_numbers() {
    check(0..400, |s| Wish { alloc: s % 5 == 0, ..Wish::all(if s % 4 == 0 { 32 } else { 64 }, 10 + s as usize % 90) })
}

#[test]
fn floating_point_and_vectors() {
    let levels = [Level::Sse2, Level::Sse4, Level::Avx, Level::Avx2, Level::Avx512];
    check(0..400, |s| Wish::wide(if s % 5 == 0 { 32 } else { 64 }, 10 + s as usize % 60, levels[s as usize % 5]))
}
