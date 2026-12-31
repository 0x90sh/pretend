//! Follows an interpreted program one instruction after another: every value in memory has a name of
//! its own, and what one instruction stores is new for the next, so formulas stay as short as the
//! instructions are.

use super::*;

pub struct Stored {
    pub at: u64,
    pub to: u64,
    pub len: u8,
    /// The formula of the value, or 0 for a constant.
    pub n: N,
    pub value: u64,
    /// The value as it is read later.
    pub word: N,
    /// When it was read for the last time.
    pub read: u64,
}

pub struct Free {
    /// When each instruction of the interpreted program began.
    steps: Vec<u64>,
    /// Memory whose values stay constants: the byte code and what the interpreter needs for itself.
    fixed: Vec<(u64, u64)>,
    pub stores: Vec<Stored>,
    of: FxMap<u32, u32>,
    from: u64,
}

const MOST_STORES: usize = 200_000;

impl Free {
    fn takes(&self, at: u64, len: u64) -> bool {
        len <= 8 && !self.fixed.iter().any(|r| at < r.1 && at + len > r.0)
    }
}

impl Follower {
    pub fn on_its_own(&mut self, fixed: Vec<(u64, u64)>, steps: Vec<u64>) {
        let from = steps[0];
        self.free = Some(Box::new(Free { steps, fixed, stores: vec![], of: FxMap::default(), from }))
    }

    /// Addresses are the business of the interpreter: where a handler is, or a register.
    fn points(c: &mut Cpu, v: u64, len: usize) -> bool {
        len == c.regs.bits as usize / 8 && c.peek(v & ones(8 * len as u8), &mut [0]) == 1
    }

    fn free_now(&self, at: u64, len: usize) -> bool {
        let now = self.path.as_ref().map_or(0, |p| p.at());
        self.free.as_ref().is_some_and(|f| now >= f.from && f.stores.len() < MOST_STORES && f.takes(at, len as u64))
    }

    /// Names the memory that is read, unless it has a formula already. What the same instruction has
    /// stored before is not a value of the program, so its formulas are returned instead.
    pub(super) fn reads_free(&mut self, c: &mut Cpu, at: u64, len: usize) -> Option<[N; 32]> {
        if !self.free_now(at, len) {
            return None;
        }
        let mut own = [0; 32];
        let mut some = false;
        let now = self.path.as_ref().map_or(0, |p| p.at());
        let mut b = [0; 8];
        c.peek(at, &mut b[..len]);
        let new = (0..len).all(|i| self.shades.get(at + i as u64) == 0);
        if new && Follower::points(c, u64::from_le_bytes(b), len) {
            return None;
        }
        for i in 0..len {
            let place = at + i as u64;
            match self.shades.get(place) {
                0 => {
                    let n = self.input(Source::Mem(place), b[i]);
                    self.shades.set(place, n)
                }
                n => {
                    own[i] = n;
                    let x = *self.dag.at(n);
                    let f = self.free.as_mut().unwrap();
                    let Some(k) = f.of.get(&x.a).filter(|_| x.f == F::In) else { continue };
                    let (s, step) = (&mut f.stores[*k as usize], |at: u64| f.steps.partition_point(|s| *s <= at));
                    if step(s.at) == step(now) {
                        let (n, first) = (s.n, s.to);
                        own[i] = if n == 0 { 0 } else { self.byte(n, (place - first) as u8) };
                        some = true
                    } else {
                        s.read = now
                    }
                }
            }
        }
        some.then_some(own)
    }

    /// Notes what was stored, and gives it a name of its own from now on.
    pub(super) fn writes_free(&mut self, c: &mut Cpu, at: u64, len: usize, value: u64, ids: &[N]) {
        if !self.free_now(at, len) {
            return;
        }
        let now = self.path.as_ref().map_or(0, |p| p.at());
        let n = if ids.iter().any(|n| *n != 0) { self.join(ids, value) } else { 0 };
        let n = if self.dag.number(n).is_some() { 0 } else { n };
        if n == 0 && Follower::points(c, value, len) {
            return;
        }
        let k = self.free.as_ref().unwrap().stores.len() as u32;
        let mut new = [0; 8];
        for (i, new) in new[..len].iter_mut().enumerate() {
            let first = self.inputs.len() as u32;
            *new = self.input(Source::Answer(k, 0, i as u64), (value >> (8 * i)) as u8);
            self.free.as_mut().unwrap().of.insert(first, k);
        }
        let word = self.join(&new[..len], value);
        self.shades.write(at, &new[..len]);
        let value = value & ones(8 * len as u8);
        self.free.as_mut().unwrap().stores.push(Stored { at: now, to: at, len: len as u8, n, value, word, read: 0 })
    }
}
