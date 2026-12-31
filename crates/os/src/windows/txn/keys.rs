//! Registry keys in transactions. Of two transactions that change the same key the second one fails;
//! a change outside of any transaction always wins and rolls back those it conflicts with.

use super::*;
use reg::Key;

pub const BELOW: u32 = 1;
pub const VALUES: u32 = 4;
pub const WHOLE: u32 = 0x100;

fn against(have: u32, want: u32) -> bool {
    have & WHOLE != 0 || want == WHOLE && have != 0 || have & want & VALUES != 0
}

impl Book {
    fn with_key(&self, k: u32, what: u32) -> Vec<u32> {
        let hit = |x: &Txn| x.keys.get(&k).is_some_and(|have| against(*have, what));
        self.others().filter(|x| hit(x.1)).map(|x| x.0).collect()
    }
}

impl Windows {
    pub fn path_of_key(&self, k: u32) -> String {
        let mut inside = self.txn.all.values().filter_map(|x| x.sides.as_ref()).map(|s| &s.keys[1]);
        let has = |t: &&Table<Key>| t.get(k).is_some();
        reg::path_in(Some(&self.reg.keys).filter(has).or_else(|| inside.find(has)).unwrap_or(&self.reg.keys), k)
    }

    pub fn key_is_free(&self, k: u32, what: u32) -> Result<(), Out> {
        if self.txn.inside() && !self.txn.with_key(k, what).is_empty() {
            Err(Out::St(st::TRANSACTIONAL_CONFLICT))
        } else {
            Ok(())
        }
    }

    pub fn claim_key(&mut self, m: &mut Machine, k: u32, what: u32) -> Result<(), Out> {
        self.key_is_free(k, what)?;
        match self.txn.mine() {
            Some(x) => *x.keys.entry(k).or_default() |= what,
            None => self.others_lose(m, k, what),
        }
        Ok(())
    }

    pub fn others_lose(&mut self, m: &mut Machine, k: u32, what: u32) {
        if self.txn.inside() {
            return;
        }
        for t in self.txn.with_key(k, what) {
            let why = format!("{} was changed outside of it", reg::short(&self.reg.path(k)));
            self.end_txn(m, t, false, &why)
        }
    }

    pub fn claim_new_key(&mut self, m: &mut Machine, up: u32, name: &str) -> Result<(), Out> {
        if self.txn.all.is_empty() {
            return Ok(());
        }
        let new = (up, name.to_uppercase().into_boxed_str());
        if self.txn.others().any(|(_, x)| x.made.contains(&new)) {
            return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
        }
        self.claim_key(m, up, BELOW)?;
        if let Some(x) = self.txn.mine() {
            x.made.insert(new);
        }
        Ok(())
    }

    pub(super) fn keys_changed(&mut self, m: &mut Machine, changed: &BTreeMap<u32, u32>) {
        for (k, what) in changed {
            if self.reg.keys.get(*k).is_none_or(|k| k.gone) {
                self.key_is_gone(m, *k)
            } else if what & (BELOW | VALUES) != 0 {
                self.key_changed(m, *k, what & (BELOW | VALUES))
            }
        }
    }
}

pub fn count(
    old: &Table<Key>,
    new: &Table<Key>,
    changed: &BTreeMap<u32, u32>,
    made: &BTreeSet<(u32, Box<str>)>,
) -> usize {
    let there = |t: &Table<Key>, k: u32| t.get(k).is_some_and(|k| !k.gone);
    let new_ones =
        made.iter().filter(|(up, name)| new.get(*up).and_then(|k| k.subs.get(name)).is_some_and(|k| !there(old, *k)));
    let others = changed.iter().filter(|(k, what)| there(old, **k) && (!there(new, **k) || *what & VALUES != 0));
    new_ones.count() + others.count()
}

/// Merges what `new` changed relative to `old` into `now`. What others changed in the meantime
/// stays.
pub fn take_in(now: &mut Table<Key>, old: &Table<Key>, new: &Table<Key>) {
    for id in new.changed(old) {
        let k = match (old.get(id), new.get(id), now.get(id)) {
            (None, Some(is), _) => is.clone(),
            (Some(was), Some(is), None) => Key { gone: true, opens: is.opens.saturating_sub(was.opens), ..is.clone() },
            (Some(was), None, Some(now)) => {
                Key { gone: true, opens: now.opens.saturating_sub(was.opens), ..now.clone() }
            }
            (Some(was), Some(is), Some(now)) => {
                let mut k = now.clone();
                k.opens = (k.opens + is.opens).saturating_sub(was.opens);
                k.gone |= is.gone;
                if !Arc::ptr_eq(&is.subs, &was.subs) {
                    let subs = Arc::make_mut(&mut k.subs);
                    subs.retain(|name, id| was.subs.get(name) != Some(id) || is.subs.get(name) == Some(id));
                    subs.extend(
                        is.subs
                            .iter()
                            .filter(|(name, id)| was.subs.get(*name) != Some(*id))
                            .map(|(name, id)| (name.clone(), *id)),
                    )
                }
                if !Arc::ptr_eq(&is.values, &was.values) {
                    k.values = is.values.clone()
                }
                if is.sd != was.sd {
                    k.sd = is.sd.clone()
                }
                if is.link != was.link {
                    k.link = is.link.clone()
                }
                if is.written != was.written {
                    k.written = is.written
                }
                if (is.flags, is.wow) != (was.flags, was.wow) {
                    (k.flags, k.wow) = (is.flags, is.wow)
                }
                k
            }
            (_, None, _) => continue,
        };
        if k.gone && k.opens == 0 {
            now.remove(id);
        } else {
            now.put(id, k)
        }
    }
    now.go_on(new)
}
