//! Zones of code. An observer that only wants to know when code of one zone hands over to another
//! learns it from compiled code too, so everything inside of a zone runs at full speed.

use crate::code::Block;
use crate::cpu::Cpu;
use crate::interp::Observer;
use crate::ir::Flow;
use std::sync::Arc;

/// A key under which the chain table holds nothing, so that a region returns after it has run.
pub(crate) const ALONE: u64 = 1 << 31;

/// The block that ran last. Compiled code writes `pc` and `flow` when it leaves a region.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
#[repr(C)]
pub struct Trail {
    /// The address of its last instruction.
    pub pc: u64,
    pub(crate) flow: u64,
    /// The zone it belongs to, 0 if nothing ran yet or a fault came in between.
    pub zone: u16,
}

impl Trail {
    pub fn flow(&self) -> Flow {
        [Flow::Jump, Flow::Call, Flow::Ret, Flow::On][self.flow as usize & 3]
    }
}

/// The zone of the code at an address, for 16, 32 or 64 bit code. Zone 0 stays invisible.
pub type Map = dyn Fn(u64, u32) -> u16 + Send + Sync;

#[derive(Default)]
pub struct Zones {
    map: Option<Arc<Map>>,
    id: u64,
    /// Part of the keys of the chain table: compiled code only finds regions of its own zone there.
    pub(crate) key: u64,
    /// The trail from before invisible code.
    held: Option<Trail>,
    /// Makes all code invisible for a while.
    pub off: bool,
}

impl Zones {
    pub fn at(&self, pc: u64, bits: u32) -> u16 {
        self.map.as_ref().map_or(0, |m| m(pc, bits))
    }

    /// Whether all blocks belong to the same zone.
    pub(crate) fn alike(&self, blocks: &[Block], bits: u32) -> bool {
        self.map.as_ref().is_none_or(|m| {
            let mut all = blocks.iter().map(|k| m(k.at, bits));
            let first = all.next();
            all.all(|z| Some(z) == first)
        })
    }
}

impl Cpu {
    pub fn set_zones(&mut self, map: Option<Arc<Map>>) {
        let id = self.zones.id + 1;
        self.zones = Zones { id, map, held: Some(self.trail()), off: self.zones.off, key: 0 };
        self.shelf_is_old();
        self.flush()
    }

    pub(crate) fn zone_of(&self, k: &Block) -> u16 {
        let (id, zone) = k.zone.get();
        if id == self.zones.id {
            return zone;
        }
        let zone = self.zones.map.as_ref().map_or(0, |m| m(k.at, self.regs.bits));
        k.zone.set((self.zones.id, zone));
        zone
    }

    /// What ran last in visible code.
    pub fn trail(&self) -> Trail {
        self.zones.held.unwrap_or(self.trail)
    }

    /// Continues with the trail of another thread and returns the one of the thread that ran.
    pub fn change_trail(&mut self, new: Trail) -> Trail {
        let old = self.trail();
        (self.trail, self.zones.held, self.zones.key) = (new, Some(new), 0);
        old
    }

    #[inline(always)]
    pub(crate) fn crosses<O: Observer>(&mut self, k: &Block, obs: &mut O) -> bool {
        let zone = if self.zones.off { 0 } else { self.zone_of(k) };
        let key = (zone as u64) << 32;
        if key != self.zones.key {
            let was = std::mem::replace(&mut self.zones.key, key);
            if zone == 0 && was != 0 {
                self.zones.held = Some(self.trail)
            } else if let Some(t) = self.zones.held.take() {
                self.trail = t
            }
        }
        if zone == 0 {
            return false;
        }
        let was = std::mem::replace(&mut self.trail.zone, zone);
        was != 0 && (was != zone || obs.near()) && obs.crossed(self, was, zone)
    }

    pub(crate) fn leaves_trail(&mut self, k: &Block, whole: bool) {
        self.trail.pc = k.last_pc();
        self.trail.flow = if whole { k.flow } else { Flow::On } as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jit::Jit;
    use crate::mem::{Mem, R, W, X};
    use crate::Exit;

    const OWN: u64 = 0x40_0000;
    const LIB: u64 = 0x50_0000;
    const HOP: u64 = 0x50_0800;
    const HID: u64 = 0x60_0000;
    const STACK: u64 = 0x70_0000;

    #[derive(Default)]
    struct Events {
        near: bool,
        list: Vec<(u64, u64, u64, Flow, u16, u16)>,
    }

    impl Observer for Events {
        const BORDERS: bool = true;
        const OPS: bool = false;
        fn near(&self) -> bool {
            self.near
        }

        fn crossed(&mut self, c: &mut Cpu, was: u16, now: u16) -> bool {
            if was != now {
                let t = c.trail();
                self.list.push((c.icount, c.regs.pc, t.pc, t.flow(), was, now))
            }
            false
        }
    }

    // own: 1000 times a loop of 20 rounds, a call of the library and one of the invisible function;
    // library: a jump to its second half, which counts and returns
    fn machine() -> Box<Cpu> {
        let mut mem = Mem::new();
        for at in [OWN, LIB, HID] {
            mem.map_zero(at, 0x1000, R | X)
        }
        mem.map_zero(STACK, 0x1000, R | W);
        let mut c = Cpu::new(mem);
        (c.regs.bits, c.regs.pc, c.regs.r[4]) = (64, OWN, STACK + 0x800);
        let near = |op: u8, at: u64, to: u64| {
            let mut b = vec![op];
            b.extend((to.wrapping_sub(at + 5) as u32).to_le_bytes());
            b
        };
        let mut own = vec![0xb9, 0xe8, 3, 0, 0];
        own.extend([0xb8, 20, 0, 0, 0, 0xff, 0xc8, 0x75, 0xfc]);
        own.extend(near(0xe8, OWN + own.len() as u64, LIB));
        own.extend(near(0xe8, OWN + own.len() as u64, HID));
        own.extend([0xff, 0xc9, 0x75, 0u8.wrapping_sub(23), 0x0f, 0x05]);
        c.poke(OWN, &own);
        c.poke(LIB, &near(0xe9, LIB, HOP));
        c.poke(HOP, &[0x48, 0xff, 0xc3, 0xc3]);
        c.poke(HID, &[0x48, 0xff, 0xc2, 0xc3]);
        c
    }

    fn events(jit: bool, near: bool, piece: u64) -> Events {
        let mut c = machine();
        if jit {
            c.code.jit = Some(Jit::new().unwrap());
            (c.code.sync, c.code.hot) = (true, 2)
        }
        c.set_zones(Some(Arc::new(|at, bits| match at {
            _ if bits != 64 => 0,
            HID.. => 0,
            HOP.. => 3,
            LIB.. => 2,
            _ => 1,
        })));
        let mut e = Events { near, ..Default::default() };
        loop {
            match c.run_observed(c.icount + piece, &mut e) {
                Exit::Limit => {}
                Exit::Syscall => break,
                x => panic!("{x:?}"),
            }
        }
        assert_eq!((c.regs.r[3], c.regs.r[2]), (1000, 1000));
        assert!(!jit || near || piece < 1000 || c.code.lane.insns > 30_000);
        e
    }

    #[test]
    fn compiled_code_reports_the_same_borders() {
        let slow = events(false, true, 1 << 40).list;
        assert_eq!(slow.len(), 3000);
        let at = (OWN + 14, OWN + 19);
        assert_eq!(
            slow[..3].iter().map(|e| (e.1, e.2, e.3, e.4, e.5)).collect::<Vec<_>>(),
            [(LIB, at.0, Flow::Call, 1, 2), (HOP, LIB, Flow::Jump, 2, 3), (at.1, HOP + 3, Flow::Ret, 3, 1)]
        );
        for (jit, near, piece) in [
            (false, false, 1 << 40),
            (true, false, 1 << 40),
            (true, true, 1 << 40),
            (true, false, 7),
            (false, false, 1),
        ] {
            assert_eq!(events(jit, near, piece).list, slow, "{jit} {near} {piece}")
        }
    }

    #[test]
    fn threads_have_their_own_trail() {
        let mut c = machine();
        c.set_zones(Some(Arc::new(|at, _| 1 + (at >= LIB) as u16)));
        let mut e = Events::default();
        // up to the first instruction of the library
        c.run_observed(2 + 2 * 20 + 1, &mut e);
        assert_eq!((c.regs.pc, e.list.len()), (LIB, 0));
        let old = c.change_trail(Trail::default());
        c.regs.pc = OWN;
        c.run_observed(c.icount + 2, &mut e);
        assert_eq!(e.list, []);
        c.change_trail(old);
        c.regs.pc = LIB;
        c.run_observed(c.icount + 1, &mut e);
        assert_eq!(e.list.len(), 1);
        assert_eq!((e.list[0].2, e.list[0].3), (OWN + 14, Flow::Call))
    }
}
