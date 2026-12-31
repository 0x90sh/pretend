//! Goes through all values of a few input bytes. For up to about 20 unknown bits that is faster than
//! any solver, and it proves that there is no other value.

use crate::dag::{Dag, F, N};
use crate::linear::{has, Set};
use pretend_core::code::FxMap;

/// Combinations times formulas, about a second of work.
const MOST_WORK: u64 = 400_000_000;
const MOST_WAYS: u64 = 1 << 22;

/// The values each byte can take, from those conditions that depend on nothing else.
fn alone(d: &Dag, roots: &[N], value: &dyn Fn(u32) -> u8) -> FxMap<u32, Set> {
    let mut may: FxMap<u32, Set> = FxMap::default();
    let mut v = vec![];
    for r in roots {
        let cone = d.cone(&[*r]);
        let mut own = cone.iter().filter(|n| d.at(**n).f == F::In).map(|n| d.at(*n).a);
        let (Some(i), None) = (own.next(), own.next()) else { continue };
        let set = may.entry(i).or_insert([u64::MAX; 4]);
        for b in (0..=255u8).filter(|b| has(set, *b)).collect::<Vec<_>>() {
            d.eval(&cone, |k| if k == i { b } else { value(k) }, &mut v);
            if v[*r as usize] != 1 {
                set[b as usize / 64] &= !(1 << (b % 64))
            }
        }
    }
    may
}

/// Values for the free bytes that make every root 1, `Some(None)` if there are none, or `None` if
/// there are too many ways. `wish` narrows a byte to values that are preferred, which proves nothing.
pub fn find(
    d: &Dag,
    roots: &[N],
    free: &[u32],
    value: &dyn Fn(u32) -> u8,
    wish: Option<&dyn Fn(u32, u8) -> bool>,
) -> Option<Option<Vec<(u32, u8)>>> {
    let cone = d.cone(roots);
    let mut bytes: Vec<u32> =
        cone.iter().map(|n| d.at(*n)).filter(|x| x.f == F::In && free.contains(&x.a)).map(|x| x.a).collect();
    bytes.sort_unstable();
    bytes.dedup();
    let may = alone(d, roots, value);
    let mut lists: Vec<(Vec<N>, u32, Vec<u8>)> = vec![];
    let mut ways = 1u64;
    for i in bytes {
        let all = |b: &u8| may.get(&i).is_none_or(|s| has(s, *b)) && wish.is_none_or(|w| w(i, *b));
        let list: Vec<u8> = (0..=255u8).filter(all).collect();
        if list.is_empty() {
            return Some(None);
        }
        ways = ways.saturating_mul(list.len() as u64);
        let mut on: FxMap<N, bool> = FxMap::default();
        let part = cone.iter().copied().filter(|n| {
            let x = d.at(*n);
            let v = if x.f == F::In { x.a == i } else { x.parts().any(|p| on.get(&p) == Some(&true)) };
            on.insert(*n, v);
            v
        });
        lists.push((part.collect(), i, list))
    }
    // the byte with the fewest formulas changes most often
    lists.sort_by_key(|l| (std::cmp::Reverse(l.0.len()), l.1));
    let cost = lists.last().map_or(1, |l| l.0.len() as u64);
    if ways > MOST_WAYS || ways.saturating_mul(cost) > MOST_WORK {
        return None;
    }
    let mut now: FxMap<u32, u8> = lists.iter().map(|l| (l.1, l.2[0])).collect();
    let mut at = vec![0; lists.len()];
    let mut v = vec![];
    d.eval(&cone, |k| now.get(&k).copied().unwrap_or_else(|| value(k)), &mut v);
    loop {
        if roots.iter().all(|r| v[*r as usize] == 1) {
            return Some(Some(lists.iter().map(|l| (l.1, now[&l.1])).collect()));
        }
        let mut k = lists.len();
        loop {
            let Some(j) = k.checked_sub(1) else { return Some(None) };
            k = j;
            at[k] += 1;
            if at[k] < lists[k].2.len() {
                break;
            }
            at[k] = 0
        }
        for j in k..lists.len() {
            now.insert(lists[j].1, lists[j].2[at[j]]);
        }
        for l in &lists[k..] {
            d.eval(&l.0, |k| now.get(&k).copied().unwrap_or_else(|| value(k)), &mut v)
        }
    }
}

/// A side of an equation that is nothing but free bytes gets the value of the other side.
pub fn assign(d: &Dag, root: N, free: &[u32], value: &dyn Fn(u32) -> u8) -> Option<Vec<(u32, u8)>> {
    let x = d.at(root);
    if x.f != F::Eq {
        return None;
    }
    for (field, other) in [(x.a, x.b), (x.b, x.a)] {
        let (mut n, mut at, mut list) = (field, 0, vec![]);
        let mut parts = vec![];
        while let F::Cat | F::Cut = d.at(n).f {
            let y = d.at(n);
            match y.f {
                F::Cut if d.is_word(n) => n = y.a,
                F::Cat => {
                    parts.push(y.a);
                    n = y.b
                }
                _ => break,
            }
        }
        parts.push(n);
        for p in parts.into_iter().rev() {
            let y = d.at(p);
            match (y.f, d.number(p)) {
                (F::In, _) if free.contains(&y.a) => list.push((y.a, at)),
                (_, Some(v)) if v == d.val(other) >> at & crate::dag::ones(y.w) => {}
                _ => {
                    list.clear();
                    break;
                }
            }
            at += y.w
        }
        let cone = d.cone(&[other]);
        let meets = cone.iter().any(|n| d.at(*n).f == F::In && list.iter().any(|l| l.0 == d.at(*n).a));
        if list.is_empty() || meets {
            continue;
        }
        let mut v = vec![];
        d.eval(&cone, value, &mut v);
        let to = v[other as usize];
        return Some(list.into_iter().map(|(i, at)| (i, (to >> at) as u8)).collect());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(d: &mut Dag, from: u32, n: u32) -> N {
        let b: Vec<N> = (from..from + n).map(|i| d.input(i, 0x41)).collect();
        b[1..].iter().fold(b[0], |l, h| d.cat(*h, l))
    }

    #[test]
    fn one_group_of_sixteen_bits() {
        let mut d = Dag::default();
        let x = word(&mut d, 0, 2);
        let mix = |mut v: u64| {
            v = (v ^ v >> 7).wrapping_mul(0x9e35) & 0xffff;
            (v ^ v >> 9).wrapping_mul(0x6b47) & 0xffff
        };
        let mut n = x;
        for (s, m) in [(7, 0x9e35), (9, 0x6b47)] {
            let y = d.shr_by(n, s);
            let y = d.xor(n, y);
            let m = d.con(m, 16);
            n = d.mul(y, m)
        }
        let c = d.con(mix(0x3f7a), 16);
        let root = d.eq(n, c);
        let r = find(&d, &[root], &[0, 1], &|_| 0x41, None).unwrap().unwrap();
        assert_eq!(r.iter().map(|x| x.1 as u64).collect::<Vec<_>>(), [0x7a, 0x3f]);
        let wish = |_: u32, b: u8| b.is_ascii_uppercase();
        assert_eq!(find(&d, &[root], &[0, 1], &|_| 0x41, Some(&wish)), Some(None));
        let none = d.not(root);
        assert_eq!(find(&d, &[root, none], &[0, 1], &|_| 0x41, None), Some(None));
    }

    #[test]
    fn a_field_gets_the_checksum() {
        let mut d = Dag::to_read();
        let (data, field) = (word(&mut d, 0, 4), word(&mut d, 4, 4));
        let field = d.word(field);
        let k = d.con(0x0100_0193, 32);
        let sum = d.mul(data, k);
        let root = d.eq(sum, field);
        let r = assign(&d, root, &[4, 5, 6, 7], &|_| 0x41).unwrap();
        let want = 0x4141_4141u32.wrapping_mul(0x0100_0193).to_le_bytes();
        assert_eq!(r, (0..4).map(|i| (4 + i as u32, want[i as usize])).collect::<Vec<_>>());
        assert_eq!(assign(&d, root, &[0, 1], &|_| 0x41), None);
    }
}
