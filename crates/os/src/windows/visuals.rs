//! DirectComposition: the visuals, surfaces and animations of a program, and the commands in the
//! memory of a channel that create and change them, see [`dcomp`]. Only the images of swap chains
//! are drawn; the command numbers are those of build 26300.

use super::*;
use pretend_keep::Keep;

const VISUAL: u32 = 0xb4;
const SPRITE: u32 = 0xa4;
const SURFACE: u32 = 0x74;
const BITMAP: u32 = 0x29;
const OF_WINDOW: u32 = 0x2d;
const MEMORY: u32 = 0x9b;
const OTHERS: [u32; 11] = [2, 0x16, BITMAP, OF_WINDOW, 0x38, 0x3e, 0x5a, SURFACE, 0x7d, 0x8a, MEMORY];
const KINDS: u32 = 0x200;
const PROPERTIES: u32 = 0x80;
const ROOT: u32 = 0x34;
const CONTENT: u32 = 0xb;
const MOVED: [u32; 2] = [1, 2];
const BYTES: [(u32, u32, u32); 8] = [
    (2, 5, 8),
    (0x16, 0, 16),
    (SURFACE, 5, 16),
    (SURFACE, 6, 16),
    (SPRITE, 0x1c, 12),
    (SPRITE, 0x1d, 8),
    (VISUAL, 0xd, 16),
    (VISUAL, 0x1f, 8),
];

pub const MOST: usize = 1 << 18;
const LAST_ID: u32 = 0xfff_ffff;

#[derive(Clone, Copy, Debug, PartialEq, Keep)]
pub enum Shared {
    Target(u32, u32),
    Window(u32),
}

#[derive(Clone, Debug, Default, Keep)]
struct Thing {
    kind: u32,
    uses: u32,
    parent: Option<u32>,
    children: BTreeSet<u32>,
    links: BTreeMap<u32, Vec<u32>>,
    tag: Option<u64>,
    born: u32,
    bound: bool,
    shared: Option<u32>,
    moved: [f32; 2],
}

#[derive(Clone, Debug, Default, Keep)]
pub struct Things {
    ids: BTreeMap<u32, u32>,
    all: BTreeMap<u32, Thing>,
    made: u32,
    round: u32,
    fresh: u32,
    changed: bool,
    named: usize,
    pub room: usize,
    pub gone: VecDeque<u64>,
    pub left: Vec<u32>,
}

const DENIED: Out = Out::St(st::ACCESS_DENIED);
const INVALID: Out = Out::St(st::INVALID_PARAMETER);

fn is_visual(kind: u32) -> bool {
    matches!(kind, VISUAL | SPRITE)
}

impl Things {
    pub fn holds(&self) -> usize {
        self.all.len() + self.named + self.gone.len()
    }

    fn fits(&self, more: usize) -> Result<(), Out> {
        if self.holds().saturating_add(more) > self.room {
            Err(Out::St(st::NO_MEMORY))
        } else {
            Ok(())
        }
    }

    pub fn news(&self) -> bool {
        self.changed || self.fresh > 0
    }

    pub fn committed(&mut self) {
        (self.round, self.fresh, self.changed) = (self.round.wrapping_add(1), 0, false)
    }

    pub fn opened(&self) -> impl Iterator<Item = u32> + '_ {
        self.all.values().filter_map(|t| t.shared)
    }

    fn own(&self, id: u32) -> Result<u32, Out> {
        self.ids.get(&id).copied().ok_or(DENIED)
    }

    fn other(&self, id: u32) -> Result<u32, Out> {
        self.ids.get(&id).copied().ok_or(INVALID)
    }

    fn touch(&mut self, n: u32) {
        self.changed |= self.all.get(&n).is_some_and(|t| t.born != self.round)
    }

    fn make(&mut self, id: u32, kind: u32, shared: Option<u32>) -> Result<(), Out> {
        if id == 0 || kind == 0 || kind >= KINDS {
            return Err(INVALID);
        }
        if self.ids.contains_key(&id) {
            return Err(DENIED);
        }
        self.fits(if id > LAST_ID { MOST } else { 1 })?;
        self.made += 1;
        self.fresh += 1;
        self.ids.insert(id, self.made);
        self.all.insert(self.made, Thing { kind, uses: 1, born: self.round, shared, ..Default::default() });
        Ok(())
    }

    /// Drops one reference to each. Unreferenced objects are removed along with their own
    /// references, parents first; the tag of a surface is already reported when one reference is
    /// left.
    fn less(&mut self, mut list: Vec<u32>) {
        list.reverse();
        while let Some(n) = list.pop() {
            let Some(t) = self.all.get_mut(&n) else { continue };
            t.uses = t.uses.saturating_sub(1);
            if t.uses <= (t.kind == SURFACE) as u32 {
                self.gone.extend(t.tag.take())
            }
            if t.uses > 0 {
                continue;
            }
            let t = self.all.remove(&n).unwrap();
            self.fresh -= (t.born == self.round) as u32;
            self.left.extend(t.shared);
            for c in &t.children {
                if let Some(c) = self.all.get_mut(c) {
                    c.parent = None
                }
            }
            self.named -= t.links.values().map(|l| l.len()).sum::<usize>();
            let first = list.len();
            list.extend(t.children.into_iter().chain(t.links.into_values().flatten()));
            list[first..].reverse()
        }
    }

    fn release(&mut self, id: u32) -> Result<(), Out> {
        let n = self.own(id)?;
        self.ids.remove(&id);
        self.touch(n);
        self.less(vec![n]);
        Ok(())
    }

    pub fn release_all(&mut self) {
        self.changed |= self.all.values().any(|t| t.born != self.round);
        let all = std::mem::take(&mut self.ids);
        self.less(all.into_values().collect());
        for t in std::mem::take(&mut self.all).into_values().rev() {
            self.gone.extend(t.tag);
            self.left.extend(t.shared)
        }
        (self.fresh, self.named) = (0, 0)
    }

    fn link(&mut self, n: u32, property: u32, to: Vec<u32>) {
        for x in &to {
            if let Some(t) = self.all.get_mut(x) {
                t.uses += 1
            }
        }
        let Some(t) = self.all.get_mut(&n) else { return };
        self.named += to.len();
        let old =
            if to.is_empty() { t.links.remove(&property) } else { t.links.insert(property, to) }.unwrap_or_default();
        self.named -= old.len();
        self.touch(n);
        self.less(old)
    }

    fn refer(&mut self, n: u32, property: u32, to: u32) -> Result<(), Out> {
        let to = if to == 0 { None } else { Some(self.other(to)?) };
        let t = &self.all[&n];
        if let Some(to) = to {
            let visual = is_visual(self.all[&to].kind);
            let wrong = if t.shared.is_some() && property == ROOT {
                !visual || to == n
            } else {
                visual && t.kind == VISUAL && property != ROOT
            };
            if wrong {
                return Err(INVALID);
            }
        }
        self.link(n, property, to.into_iter().collect());
        Ok(())
    }

    fn add_child(&mut self, parent: u32, child: u32, beside: u32) -> Result<(), Out> {
        let (p, c) = (self.own(parent)?, self.other(child)?);
        let near = if beside == 0 { None } else { Some(self.other(beside)?) };
        let (up, down) = (&self.all[&p], &self.all[&c]);
        let wrong =
            OTHERS.contains(&up.kind) || up.shared.is_some() || OTHERS.contains(&down.kind) || down.parent.is_some();
        if wrong || near.is_some_and(|n| !up.children.contains(&n)) {
            return Err(INVALID);
        }
        self.all.get_mut(&p).unwrap().children.insert(c);
        let t = self.all.get_mut(&c).unwrap();
        (t.parent, t.uses) = (Some(p), t.uses + 1);
        self.touch(p);
        Ok(())
    }

    fn drop_child(&mut self, parent: u32, child: u32) -> Result<(), Out> {
        let p = self.own(parent)?;
        let c = if child == 0 { None } else { Some(self.other(child)?) };
        let all = &mut self.all.get_mut(&p).unwrap().children;
        let gone: Vec<u32> = match c {
            None => std::mem::take(all).into_iter().collect(),
            Some(c) if all.remove(&c) => vec![c],
            Some(_) => return Err(INVALID),
        };
        for c in &gone {
            self.all.get_mut(c).unwrap().parent = None
        }
        self.touch(p);
        self.less(gone);
        Ok(())
    }

    fn tag(&mut self, id: u32, tag: u64) -> Result<(), Out> {
        let n = self.own(id)?;
        self.fits(1)?;
        let t = self.all.get_mut(&n).unwrap();
        if t.tag.is_some() {
            return Err(DENIED);
        }
        if t.kind == SURFACE && t.uses <= 1 {
            self.gone.push_back(tag)
        } else {
            t.tag = Some(tag)
        }
        Ok(())
    }

    fn property(&mut self, id: u32, property: u32, bytes: Option<u32>) -> Result<u32, Out> {
        let n = self.own(id)?;
        let kind = self.all[&n].kind;
        let size = BYTES.iter().find(|b| (b.0, b.1) == (kind, property)).map(|b| b.2);
        if property >= PROPERTIES || bytes.is_some() && size.is_some() && bytes != size {
            return Err(INVALID);
        }
        self.touch(n);
        Ok(n)
    }

    pub fn seen(&self) -> Vec<(u32, u32, [i32; 2])> {
        let mut out = vec![];
        for t in self.all.values() {
            let (Some(window), Some(root)) = (t.shared, t.links.get(&ROOT)) else { continue };
            let mut list: Vec<(u32, [f32; 2])> = root.iter().map(|r| (*r, [0.0; 2])).collect();
            // a visual can be its own child
            let mut met = BTreeSet::new();
            while let Some((n, at)) = list.pop() {
                let Some(v) = self.all.get(&n).filter(|_| met.insert(n)) else { continue };
                let at = [at[0] + v.moved[0], at[1] + v.moved[1]];
                let content = v.links.get(&CONTENT).and_then(|c| self.all.get(c.first()?)).filter(|c| c.kind == BITMAP);
                out.extend(
                    content.and_then(|c| c.shared).map(|s| (window, s, at.map(|v| v.clamp(-65536.0, 65536.0) as i32))),
                );
                list.extend(v.children.iter().rev().map(|c| (*c, at)))
            }
        }
        out
    }

    pub fn bind(&mut self, id: u32) -> Result<(), Out> {
        let t = self.ids.get(&id).and_then(|n| self.all.get_mut(n));
        t.filter(|t| t.kind == MEMORY && !t.bound).ok_or(INVALID)?.bound = true;
        Ok(())
    }
}

/// The length of a command in bytes; two of them state the size of their payload themselves.
/// `tests/windows/probes/dcomp` prints what the `dcomp.dll` of another build sends.
fn length(command: u32, last: u32) -> Option<u64> {
    Some(match command {
        2 | 9 | 0xc | 0x10 | 0x12 | 0x13 | 0x16 => 16,
        3 | 7 | 0xb | 0xd => 24,
        4 => 8,
        8 | 0xa | 0x17 => 12,
        0xf => 16 + (last as u64).next_multiple_of(4),
        0x11 => 16 + last as u64 * 4,
        0x14 => 20,
        0x15 => 72,
        _ => return None,
    })
}

impl Windows {
    pub fn run_batch(&mut self, m: &mut Machine, t: &mut Things, mut at: u64, end: u64) -> (u32, Result<(), Out>) {
        let mut done = 0;
        while at < end {
            done += 1;
            match self.command(m, t, at, end - at) {
                Ok(len) => at += len,
                Err(e) => return (done, Err(e)),
            }
        }
        (done, Ok(()))
    }

    fn command(&mut self, m: &mut Machine, t: &mut Things, at: u64, room: u64) -> Result<u64, Out> {
        let mut b = m.cpu.read_vec(at, room.min(48) as usize)?;
        b.resize(48, 0);
        let word = |i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
        let len = length(word(0), word(3)).filter(|l| *l <= room).ok_or(INVALID)?;
        let (id, property) = (word(1), word(2));
        match word(0) {
            2 => t.make(id, word(2), None)?,
            3 => {
                let shared = self.shared(m, t, word(2), word(4))?;
                t.make(id, word(4), Some(shared))?;
                self.hold(shared)
            }
            4 => t.release(id)?,
            7..=0xa | 0x16 => {
                let n = t.own(id)?;
                t.touch(n)
            }
            0xb => {
                let n = t.property(id, property, None)?;
                if t.all[&n].kind == VISUAL && property == 8 && !matches!(word(4), 0 | 1 | u32::MAX) {
                    return Err(INVALID);
                }
            }
            0xc => {
                let n = t.property(id, property, None)?;
                if let Some(i) = MOVED.iter().position(|p| *p == property) {
                    t.all.get_mut(&n).unwrap().moved[i] = f32::from_bits(word(3))
                }
            }
            0xf => {
                t.property(id, property, Some(word(3)))?;
            }
            0xd => {
                let n = t.property(id, property, None)?;
                let kind = t.all[&n].kind;
                if is_visual(kind) || OTHERS.contains(&kind) && (kind, property) != (BITMAP, 0) {
                    return Err(INVALID);
                }
                let o = self.need(m, word(4) as u64, "DxgkCompositionObject", 0)?;
                self.hold(o);
                let old = t.all.get_mut(&n).unwrap().shared.replace(o);
                t.left.extend(old)
            }
            0x10 => {
                let n = t.property(id, property, None)?;
                t.fits(1)?;
                t.refer(n, property, word(3))?;
                if t.all[&n].shared.is_some() && word(3) != 0 {
                    self.partial(m, "DirectComposition: only the images of swap chains are drawn, without clips, effects and animations")
                }
            }
            0x11 => {
                let n = t.property(id, property, None)?;
                if is_visual(t.all[&n].kind) {
                    return Err(INVALID);
                }
                t.fits(word(3) as usize)?;
                let list = m.cpu.read_vec(at + 16, word(3) as usize * 4)?;
                let list = list
                    .chunks_exact(4)
                    .map(|b| t.other(u32::from_le_bytes(b.try_into().unwrap())))
                    .collect::<Result<_, _>>()?;
                t.link(n, property, list)
            }
            0x12 => {
                let by = t.other(word(3))?;
                let n = t.property(id, property, None)?;
                t.fits(1)?;
                t.link(n, property + PROPERTIES, vec![by])
            }
            0x13 => t.tag(id, word(2) as u64 | (word(3) as u64) << 32)?,
            0x14 => t.add_child(id, word(2), word(4))?,
            0x15 => {
                self.window(word(2) as u64).ok_or(INVALID)?;
                let n = t.own(id)?;
                t.touch(n)
            }
            _ => t.drop_child(id, word(2))?,
        }
        Ok(len)
    }

    fn shared(&mut self, m: &mut Machine, t: &Things, h: u32, kind: u32) -> Result<u32, Out> {
        let o = self.need(m, h as u64, "Composition", 0)?;
        match (kind_of!(self, o, Ob::Composition(s) => *s)?, kind) {
            (Shared::Target(..), VISUAL) if t.opened().chain(self.dcomp.opened()).any(|x| x == o) => Err(DENIED),
            (Shared::Target(..), VISUAL) | (Shared::Window(_), OF_WINDOW) => Ok(o),
            _ => Err(INVALID),
        }
    }
}
