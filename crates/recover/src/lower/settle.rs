//! What a simplified function needs of its parameters.

use pretend_core::code::FxMap;
use pretend_ssa::shape::{replace, uses, Shape};
use pretend_ssa::{Func, Op, Ty, Val, ENTRY};

/// Leaves out parameters that nothing reads any more, and makes those smaller of which only the lower part is
/// read. For functions without a convention that is known. Says whether something changed.
pub fn settle(f: &mut Func) -> bool {
    let shape = Shape::of(f);
    let count = uses(f, &shape);
    let mut parts: Vec<Vec<Val>> = vec![vec![]; f.insts.len()];
    for b in &shape.order {
        for v in &f.block(*b).insts {
            if f.op(*v) == Op::Trunc {
                parts[f.args(*v)[0].0 as usize].push(*v)
            }
        }
    }
    let params = f.block(ENTRY).params.clone();
    let mut changed = false;
    for (i, v) in params.iter().enumerate().rev() {
        let n = count[v.0 as usize] as usize;
        let parts = &parts[v.0 as usize];
        if n == 0 {
            f.block_mut(ENTRY).params.remove(i);
            f.abi.params.remove(i);
            changed = true;
            continue;
        }
        let size = |v: &Val| f.ty(*v).bits().max(8);
        let ty = parts.iter().map(size).max().and_then(Ty::int);
        let Some(ty) = ty.filter(|t| parts.len() == n && t.bits() < f.ty(*v).bits()) else { continue };
        // the parts become parts of the smaller one, those with its size are the same
        f.insts[v.0 as usize].ty = ty;
        f.abi.params[i].ty = ty;
        let same: FxMap<Val, Val> = parts.iter().filter(|p| f.ty(**p) == ty).map(|p| (*p, *v)).collect();
        replace(f, &same);
        let gone: Vec<Val> = same.into_keys().collect();
        f.blocks.iter_mut().for_each(|b| b.insts.retain(|v| !gone.contains(v)));
        changed = true
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_ssa::check::check;
    use pretend_ssa::text::parse;

    #[test]
    fn parameters_have_the_size_that_is_read() {
        let body = "b0(v0: i64, v1: i64, v2: i64, v3: i64) @0x1000
  v4: i32 = trunc v0
  v5: i8 = trunc v0
  v6: i32 = zext v5
  v7: i32 = add v4 v6
  v8: i64 = zext v7
  v9: i64 = add v8 v2
  v10: i1 = trunc v3
  v11: i64 = zext v10
  v12: i64 = add v9 v11
  ret v12
";
        let head = "func 0x1000 64 f\nabi (rax: i64, rcx: i64, rdx: i64, rbx: i64) -> (rax: i64) keeps 0 0\n";
        let mut f = parse(&format!("{head}{body}")).unwrap();
        assert!(settle(&mut f));
        assert_eq!(check(&f), Vec::<String>::new());
        let types: Vec<Ty> = f.abi.params.iter().map(|p| p.ty).collect();
        assert_eq!(types, [Ty::I32, Ty::I64, Ty::I8]);
        assert!(!settle(&mut f))
    }
}
