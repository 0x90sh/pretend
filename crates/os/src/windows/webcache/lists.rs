//! Cache operations on many entries at once: enumeration, groups and making room.

use super::*;

#[derive(Clone, Default, Keep)]
pub struct Group {
    flags: u32,
    kind: u32,
    quota: u64,
    owner: [u32; 4],
    name: String,
}

const MOST: usize = 1000;
const PART: usize = 32;
const ROOM: u64 = 330 << 20;
const FLUSH: u32 = 1;

fn put_name(o: Ndr, s: &str) -> Ndr {
    let w = to_wide(&format!("{s}\0"));
    o.u32s(&[0, w.len() as u32 / 2]).raw(&w).align(4)
}

fn next(w: &mut Windows, a: &mut In) -> Result<Ndr, No> {
    let h = a.handle()?;
    let Some(rpc::Held::Web(Open::List(left))) = w.rpc.get(&h) else { return Err(No::Garbled) };
    let (part, left) = left.split_at(left.len().min(PART));
    let (part, left) = (part.to_vec(), left.to_vec());
    w.rpc.put(&h, rpc::Held::Web(Open::List(left)));
    let found: Vec<&Entry> = w.web.entries.values().filter(|e| part.contains(&e.id)).collect();
    if found.is_empty() {
        return Ok(Ndr::new().ptr(false).u32(0).u32(no::MORE));
    }
    let n = found.len() as u32;
    let o = found.iter().fold(Ndr::new().ptr(true).u32(n), |o, _| o.ptr(true));
    Ok(found.iter().fold(o, |o, e| told(o.align(8), Some(e)).align(4)).u32(n).u32(0))
}

pub fn call(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    let fine = |code: u32| Ok(Ndr::new().u32(code));
    let now = filetime(m.file_time());
    if op == 15 {
        return next(w, a);
    }
    let place = place(w, a)?;
    match op {
        13 => {
            let (_how, group) = (a.u32()?, a.u64()?);
            let of =
                |k: &(u32, String), e: &Entry| k.0 == place && !e.gone && (group == 0 || e.groups.contains(&group));
            let list = w.web.entries.iter().filter(|(k, e)| of(k, e)).map(|(_, e)| e.id).collect();
            Ok(Ndr::new().raw(&w.rpc.add(rpc::Held::Web(Open::List(list)))).u32(0))
        }
        16 => {
            let (part, _kinds) = (a.u32()?.min(100) as u64, a.u32()?);
            let free = |e: &Entry| e.uses == 0 && e.kind & STICKY == 0;
            let mut old: Vec<_> = w
                .web
                .entries
                .iter()
                .filter(|(k, e)| k.0 == place && free(e))
                .map(|(k, e)| (e.times[0], e.size, k.clone()))
                .collect();
            old.sort();
            let all = w.web.used(place, 0);
            let mut much = 0u64;
            for (_, size, key) in old {
                if part < 100 && much as u128 * 100 >= all as u128 * part as u128 {
                    break;
                }
                much = much.saturating_add(size);
                w.cache_drop(m, &key)
            }
            fine(0)
        }
        18 => Ok(Ndr::new().u64(w.web.used(place, 0)).u32(0)),
        19 => Ok(Ndr::new().u64(ROOM).u32(0)),
        27 => {
            let flags = a.u32()?;
            let s = w.web();
            if s.groups.len() >= MOST {
                return Err(No::Unknown("more than 1000 groups are not supported".into()));
            }
            s.count += 1;
            let id = now + s.count;
            s.groups.insert(id, Group { flags, ..Default::default() });
            Ok(Ndr::new().u64(id).u32(0))
        }
        28 => {
            let (id, how) = (a.u64()?, a.u32()?);
            if w.web().groups.remove(&id).is_none() {
                return fine(no::FILE);
            }
            let of: Vec<_> =
                w.web.entries.iter().filter(|(_, e)| e.groups.contains(&id)).map(|(k, _)| k.clone()).collect();
            for key in of {
                match how & FLUSH != 0 {
                    true => w.cache_drop(m, &key),
                    false => w.web().entries.get_mut(&key).into_iter().for_each(|e| e.groups.retain(|g| *g != id)),
                }
            }
            fine(0)
        }
        29 => {
            let ids: Vec<u64> = w.web.groups.keys().copied().collect();
            let n = ids.len() as u32;
            let o = Ndr::new().ptr(n > 0);
            let o = if n > 0 { ids.iter().fold(o.u32(n), |o, g| o.u64(*g)) } else { o };
            Ok(o.u32(n).u32(0))
        }
        30 => {
            let id = a.u64()?;
            let none = Group::default();
            let g = w.web.groups.get(&id);
            let code = if g.is_some() { 0 } else { no::FILE };
            let g = g.unwrap_or(&none);
            let o = Ndr::new()
                .u64(id)
                .u32s(&[g.flags, g.kind])
                .u64(w.web.used(place, id) >> 10)
                .u64(g.quota)
                .u32s(&g.owner);
            Ok(put_name(o, &g.name).u32(code))
        }
        32 => {
            let url = a.text()?;
            let (id, how) = (a.u64()?, a.u32()?);
            let s = w.web();
            let there = s.groups.contains_key(&id);
            match s.entries.get_mut(&(place, url)) {
                Some(e) if there => {
                    e.groups.retain(|g| *g != id);
                    if how & 1 == 0 {
                        e.groups.push(id)
                    }
                    fine(0)
                }
                _ => fine(no::FILE),
            }
        }
        _ => Err(No::Unknown("".into())),
    }
}

#[derive(Clone, Default, Keep)]
pub struct Kept {
    word: u32,
    time: u64,
    more: u64,
    data: [Vec<u8>; 2],
}

fn keep(list: &mut BTreeMap<String, Kept>, name: String, k: Kept) -> Result<Ndr, No> {
    if list.len() >= MOST && !list.contains_key(&name) {
        return Err(No::Unknown("more than 1000 names are not supported".into()));
    }
    list.insert(name, k);
    Ok(Ndr::new().u32(0))
}

fn put_kept(o: Ndr, name: &str, k: &Kept) -> Ndr {
    let o = put_time(o.align(8).ptr(true).u32(k.word), k.time)
        .u32s(&[k.data[0].len() as u32, k.data[1].len() as u32])
        .u64(k.more);
    let o = k.data.iter().fold(o, |o, d| o.ptr(!d.is_empty())).text(name);
    k.data.iter().filter(|d| !d.is_empty()).fold(o, |o, d| o.align(4).sized(d)).align(4)
}

/// Three small tables beside the pages: opnums 60 to 64 for data by name, 65 to 69 for hosts that
/// require encryption (always empty), 76 to 82 for how a host was contacted.
pub fn store(w: &mut Windows, m: &mut Machine, op: u32, a: &mut In) -> Result<Ndr, No> {
    if let 60 | 65 | 76 = op {
        a.u32()?;
        wide(a)?;
        if op == 60 {
            a.u32()?;
        }
        let key = (op, a.text()?);
        let s = w.web();
        let n = s.stores.iter().position(|(k, _)| *k == key).unwrap_or_else(|| {
            s.stores.push((key, BTreeMap::new()));
            s.stores.len() - 1
        });
        let h = w.rpc.add(rpc::Held::Web(Open::Store(n as u32)));
        let mut o = Ndr::new();
        if op == 76 {
            let section = page(w, m, 0x1000, vec![]);
            o = o.u32s(&[1, 0]);
            o.things.push((section, 0xf0007));
        }
        return Ok(o.raw(&h).u32(0));
    }
    let Open::Store(n) = open(w, a)? else { return Err(No::Garbled) };
    let Some((_, list)) = w.web().stores.get_mut(n as usize) else { return Err(No::Garbled) };
    match op {
        62 => {
            let (name, b) = (a.text()?, bytes(a)?);
            let kept = Kept { data: [b, vec![]], ..Default::default() };
            keep(list, name, kept)
        }
        80 => {
            let name = a.text()?;
            let (time, word, more) = (time(a)?, a.u32()?, a.u64()?);
            let mut data = [vec![], vec![]];
            for (i, d) in data.iter_mut().enumerate() {
                let n = a.u32()?;
                if i == 0 || a.ptr()? {
                    if a.u32()? != n {
                        return Err(No::Garbled);
                    }
                    *d = a.raw(n as usize)?
                }
            }
            keep(list, name, Kept { word, time, more, data })
        }
        81 => {
            let gone = list.remove(&a.text()?).is_some();
            Ok(Ndr::new().u32(if gone { 0 } else { no::FILE }))
        }
        63 => {
            let found = list.get(&a.text()?);
            let b = found.map_or(&[][..], |k| &k.data[0]);
            let o = Ndr::new().ptr(!b.is_empty());
            let o = if b.is_empty() { o } else { o.sized(b).align(4) };
            Ok(o.u32(b.len() as u32).u32(if found.is_some() { 0 } else { no::FILE }))
        }
        79 => {
            let name = a.text()?;
            match list.get(&name) {
                Some(k) => Ok(put_kept(Ndr::new(), &name, k).u32(0)),
                None => Ok(Ndr::new().raw(&[0; 40]).u32(no::FILE)),
            }
        }
        64 | 82 => {
            list.clear();
            Ok(Ndr::new().u32(0))
        }
        67 => Ok(Ndr::new().u32(0).ptr(false).u32(0)),
        69 => Ok(Ndr::new().u32(0).u32(0)),
        _ => Err(No::Unknown("".into())),
    }
}
