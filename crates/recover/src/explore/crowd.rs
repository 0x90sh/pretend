//! Finds the node that a state belongs to among many nodes of the same address.

use super::state::State;
use super::value::{Point, Slot};
use super::Walk;
use pretend_core::code::FxMap;
use pretend_ssa::Val;

/// Nodes that are compared one after the other.
const FEW: usize = 8;
/// Places that the nodes of one address are sorted by.
const PLACES: usize = 4;

/// The nodes of an address, sorted by the values of the keys that tell most of them apart.
#[derive(Default)]
pub struct Crowd {
    by: Vec<(Slot, FxMap<Val, Vec<u32>>)>,
    rest: Vec<u32>,
    /// Size of the rest at which it is worth another look.
    limit: usize,
}

impl Crowd {
    /// Adds a node, or one whose state has changed.
    pub fn add(&mut self, n: u32) {
        self.rest.push(n)
    }
}

impl Walk<'_> {
    /// Nodes that a state may belong to, the oldest first.
    pub(super) fn candidates(&mut self, a: Point, s: &State) -> Vec<u32> {
        let Some(mut c) = self.crowds.remove(&a) else { return vec![] };
        if c.rest.len() > c.limit.max(FEW) {
            self.sort_in(&mut c)
        }
        let mut list = c.rest.clone();
        for (slot, all) in &c.by {
            let v = s.get(&mut self.g, &self.shared, *slot);
            list.extend(v.and_then(|v| all.get(&v)).into_iter().flatten())
        }
        self.crowds.insert(a, c);
        // the caller leads to the first node, a loop to the same code needs one of its own
        list.retain(|n| *n != 0 && !self.nodes[*n as usize].dead);
        list.sort_unstable();
        list.dedup();
        list
    }

    fn known_key(&mut self, n: u32, slot: Slot) -> Option<Val> {
        let node = &self.nodes[n as usize];
        if !node.strong.contains(&slot) {
            return None;
        }
        let v = node.state.get(&mut self.g, &self.shared, slot)?;
        self.g.is_known(v).then_some(v)
    }

    fn sort_in(&mut self, c: &mut Crowd) {
        c.rest.sort_unstable();
        c.rest.dedup();
        c.rest.retain(|n| !self.nodes[*n as usize].dead);
        for (slot, all) in &mut c.by {
            self.move_into(&mut c.rest, *slot, all)
        }
        while c.rest.len() > FEW && c.by.len() < PLACES {
            let mut values: Vec<(Slot, Vec<Val>)> = vec![];
            for n in &c.rest {
                for slot in self.nodes[*n as usize].strong.clone() {
                    let Some(v) = self.known_key(*n, slot) else { continue };
                    match values.iter_mut().find(|x| x.0 == slot) {
                        Some(x) => x.1.push(v),
                        None => values.push((slot, vec![v])),
                    }
                }
            }
            for (_, all) in &mut values {
                all.sort_unstable();
                all.dedup()
            }
            let most = values.iter().map(|x| x.1.len()).max().unwrap_or(0);
            if most < 3 || most < c.rest.len() / 4 {
                break;
            }
            let slot = values.iter().filter(|x| x.1.len() == most).map(|x| x.0).min().unwrap();
            let mut all = FxMap::default();
            self.move_into(&mut c.rest, slot, &mut all);
            c.by.push((slot, all))
        }
        c.limit = 2 * c.rest.len()
    }

    fn move_into(&mut self, rest: &mut Vec<u32>, slot: Slot, all: &mut FxMap<Val, Vec<u32>>) {
        rest.retain(|n| match self.known_key(*n, slot) {
            Some(v) => {
                let list = all.entry(v).or_default();
                if !list.contains(n) {
                    list.push(*n)
                }
                false
            }
            None => true,
        })
    }
}
