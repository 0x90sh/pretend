//! Registers and memory used by the functions with full access ([`K::Big`]), for data flow tracking.
//! An unlisted function may have used everything, and results that depend on it are marked as a
//! guess.

use super::*;
use crate::cpu::{reg::*, Seen};
use crate::shade::{Regset, Touch, FLAGS, X87};
use crate::vec::wide::{self, Reach, Way};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Spot {
    R(u8),
    V(u8),
    Sys(u8),
    State(u8),
    Mem(u64),
}

pub const OTHER: u8 = 15;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Piece {
    pub spot: Spot,
    pub from: u8,
    pub n: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum How {
    Same,
    Turned,
    Mixed,
    Index,
}

/// Moves apply in order and replace the old content of the target, except with `also`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Move {
    pub from: Piece,
    pub to: Piece,
    pub how: How,
    pub also: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum New {
    Time,
    Random,
}

#[derive(Default, Debug)]
pub struct Uses {
    pub reads: Vec<Piece>,
    pub at: Vec<u8>,
    pub moved: Vec<Piece>,
    pub writes: Vec<Piece>,
    pub sure: bool,
    pub moves: bool,
    pub content: bool,
}

pub fn r(i: u8) -> Piece {
    Piece { spot: Spot::R(i), from: 0, n: 8 }
}

fn v(i: u8) -> Piece {
    Piece { spot: Spot::V(i), from: 0, n: 16 }
}

pub(super) fn part(p: Piece, from: u32, n: u32) -> Piece {
    Piece { from: p.from + from as u8, n: n as u8, ..p }
}

/// A whole register of 512 bits; the upper half counts as a register of its own.
fn zmm(i: u8) -> [Piece; 2] {
    [i, i + VECS as u8].map(|i| Piece { spot: Spot::V(i), from: 0, n: 32 })
}

fn state_at(i: u8) -> Piece {
    Piece { spot: Spot::State(i), from: 0, n: 1 }
}

pub(super) fn mem(at: u64, n: u32) -> Piece {
    Piece { spot: Spot::Mem(at), from: 0, n: n as u8 }
}

pub(super) fn sys(i: usize, n: u32) -> Piece {
    Piece { spot: Spot::Sys(i as u8), from: 0, n: n as u8 }
}

pub(super) fn one(from: Piece, to: Piece, how: How) -> Move {
    Move { from, to, how, also: false }
}

fn row(load: bool, at: u64, v: impl Iterator<Item = (u32, Piece, bool)>) -> Vec<Move> {
    let f = |(i, p, turned): (u32, Piece, bool)| {
        let (m, how) = (mem(at.wrapping_add(i as u64), p.n as u32), if turned { How::Turned } else { How::Same });
        if load {
            one(m, p, how)
        } else {
            one(p, m, how)
        }
    };
    v.map(f).collect()
}

fn vsx_half(o: &Op) -> Piece {
    part(v(o.d), if o.imm >> ppc::VMX_LOW & 1 != 0 { 0 } else { 16 }, 16)
}

fn conditions() -> impl Iterator<Item = Piece> {
    [FN, FZ, FC, FV].into_iter().map(r)
}

fn half(i: u32) -> Piece {
    part(v((i / 2) as u8 & 15), i % 2 * 8, 8)
}

fn single(i: u32) -> Piece {
    part(v((i / 4) as u8 & 15), i % 4 * 4, 4)
}

impl Uses {
    fn of(reads: Vec<Piece>, writes: Vec<Piece>) -> Uses {
        Uses { reads, writes, sure: true, content: true, ..Default::default() }
    }

    pub fn touch(&self, o: &Op) -> Touch {
        let mut t = Touch { look: new(o).is_some(), ..Default::default() };
        let add = |s: &mut Regset, p: &Piece| match p.spot {
            Spot::R(i) => s.r |= 1 << i,
            Spot::V(i) => s.v |= 1 << (i as usize % VECS),
            Spot::Sys(_) => s.r |= FLAGS,
            Spot::State(_) => s.r |= X87,
            Spot::Mem(_) => {}
        };
        self.reads.iter().chain(&self.moved).for_each(|p| add(&mut t.reads, p));
        self.at.iter().for_each(|i| t.reads.r |= 1 << i);
        if who(o).0 == Arch::Arm {
            t.reads.r |= 1 << o.c
        }
        for p in &self.writes {
            let all = match p.spot {
                Spot::R(_) => p.n == 8,
                Spot::V(_) => p.n >= 16 && who(o).0 != Arch::Ppc,
                _ => false,
            };
            add(if self.sure && all { &mut t.writes } else { &mut t.reads }, p)
        }
        t.reads.r &= !(1 << ZERO);
        t.writes.r &= !(1 << ZERO);
        t
    }
}

pub(super) fn who(o: &Op) -> (Arch, &'static str) {
    (Arch::from_number((o.v >> FUN_BITS) as u8).unwrap_or_default(), fun(o.v).0)
}

pub fn new(o: &Op) -> Option<New> {
    Some(match who(o) {
        (Arch::Arm64 | Arch::Ppc, "random") => New::Random,
        (Arch::Arm64, "mrs_time") | (Arch::Riscv, "csr_time") | (Arch::Ppc, "spr_time") | (Arch::S390x, "clock") => {
            New::Time
        }
        (Arch::Arm, "cp_time") if o.imm >> 16 & 1 == 0 => New::Time,
        (Arch::Arm, "cp_wide") if matches!(o.imm, 3 | 4) => New::Time,
        (Arch::Mips, "rdhwr") if o.imm & 31 == 2 => New::Time,
        (Arch::Sparc, "rdasr") if matches!(o.imm, 4 | 24) => New::Time,
        _ => return None,
    })
}

fn system(o: &Op) -> (bool, bool) {
    match who(o) {
        (Arch::Riscv, "csr_op" | "csr_memory") => (true, o.imm >> 14 & 1 == 1),
        (Arch::Arm, "fp_sys") => (o.args()[0] == arg::R, o.args()[0] != arg::R),
        (Arch::Arm, "cp_read" | "spsr_read" | "psr_low" | "m_read")
        | (Arch::Arm64, "mrs" | "mrs_time")
        | (Arch::Mips, "mfc0" | "toggle")
        | (Arch::Ppc, "xer_get" | "spr_get" | "msr_get")
        | (Arch::Sparc, "rdasr" | "rdpr" | "rdpsr")
        | (Arch::M68k, "sr_get" | "movec_from")
        | (Arch::Tricore, "core_get") => (true, false),
        (Arch::Arm, "cp_write" | "cp_system" | "spsr_write" | "psr_write" | "m_write")
        | (Arch::Arm64, "msr" | "msr_big")
        | (Arch::Mips, "mtc0")
        | (Arch::Ppc, "xer_put" | "ov_put" | "spr_put" | "msr_put")
        | (Arch::Sparc, "wrasr" | "wrpr")
        | (Arch::M68k, "movec_to")
        | (Arch::Tricore, "core_set") => (false, true),
        _ => (false, false),
    }
}

pub fn state(o: &Op) -> (Option<u8>, Option<u8>) {
    match who(o) {
        (Arch::S390x, "take_cc") | (Arch::M68k, "f_cond") => (Some(0), None),
        (Arch::S390x, name) if name.starts_with(['f', 'v']) => (None, Some(0)),
        (Arch::M68k, "f_control") if o.imm != 0 => (Some(0), None),
        (Arch::M68k, "f_calc" | "f_test" | "f_const") => (None, Some(0)),
        (Arch::M68k, "f_set_control") if o.imm != 0 => (None, Some(0)),
        _ => {
            let (from, to) = system(o);
            (from.then_some(OTHER), to.then_some(OTHER))
        }
    }
}

pub fn really(c: &mut Cpu, regs: &Regs, o: &Op) -> Op {
    if who(o) != (Arch::S390x, "execute") {
        return *o;
    }
    let mut raw = [0; 6];
    c.peek(regs.r[o.a as usize], &mut raw);
    raw[1] |= regs.r[o.b as usize] as u8;
    s390x::executed(&raw).unwrap_or(*o)
}

pub fn skipped(o: &Op, regs: &Regs) -> bool {
    who(o).0 == Arch::Arm && o.c != ZERO && regs.r[o.c as usize] == 0
}

pub fn uses(o: &Op) -> Option<Uses> {
    let imm = o.imm as u32;
    let bit = |n: u32| o.imm >> n & 1 == 1;
    let (a, b, d) = (r(o.a), r(o.b), r(o.d));
    let vecs = |i: u32, n: u32| (i..i + n).map(|i| v(vr(i as u8 & 31)));
    let moves = |load: bool, regs: Vec<Piece>| {
        let mut u = Uses { at: vec![o.a], moves: true, sure: load, ..Default::default() };
        *if load { &mut u.writes } else { &mut u.moved } = regs;
        u
    };
    let mut u = match who(o) {
        (Arch::X86, "wide_mem") => {
            let w = Reach::unpack(o.imm);
            let mut u = moves(!w.kind.stores(), zmm(o.d).to_vec());
            u.sure = matches!(w.kind, Way::Load | Way::Expand);
            u.reads.extend((o.c != ZERO).then(|| r(o.c)));
            if w.kind.indexed() {
                u.at.push(w.seg);
                u.reads.extend(zmm(o.b));
                u.writes.push(r(o.c))
            }
            u
        }
        (Arch::X86, "set_mode") | (Arch::Riscv, "fence_i") => Uses::default(),
        (_, "as_user" | "as_before" | "forget") => Uses::default(),

        (Arch::Arm, "v_multi") => moves(bit(13), (0..imm >> 6 & 63).map(|i| single((imm & 63) + i & 63)).collect()),
        (Arch::Arm, "n_mem") => {
            let (each, sets) = (imm >> 6 & 7, imm >> 11 & 7);
            let (inc, copies) = (imm >> 9 & 3, if imm >> 14 & 15 == 15 && sets == 0 { imm >> 19 & 7 } else { 1 });
            let all = (0..each).flat_map(|s| (0..sets.max(copies)).map(move |r| half((imm & 63) + s * inc + r & 31)));
            Uses { sure: false, ..moves(bit(18), all.collect()) }
        }
        (Arch::Arm, "n_table") => {
            let old = bit(21).then(|| half(imm & 63));
            Uses::of(
                (0..imm >> 18 & 7)
                    .map(|i| half((imm >> 6 & 63) + i & 31))
                    .chain([half(imm >> 12 & 63)])
                    .chain(old)
                    .collect(),
                vec![half(imm & 63)],
            )
        }
        (Arch::Arm, "f_short") => {
            let bank = |s: u32| {
                let i = imm >> s & 63;
                [0, 1].map(|k| v(((if o.sz == 8 { (i & !3) / 2 } else { (i & !7) / 4 }) + k) as u8))
            };
            Uses { sure: false, ..Uses::of([8, 14, 20].into_iter().flat_map(bank).collect(), bank(8).to_vec()) }
        }
        (Arch::Arm, "f_fill") => {
            let i = if o.sz == 8 { (imm & !3) / 2 } else { (imm & !7) / 4 } as u8;
            Uses { sure: false, ..Uses::of(vec![a], vec![v(i), v(i + 1)]) }
        }
        (Arch::Arm, "fpscr_write") => Uses::of(vec![a], vec![r(X0 + 3)]),
        (Arch::Arm, "m_read") => {
            Uses::of(conditions().chain([r(X0 + 2), r(X0 + 5), r(13), state_at(OTHER)]).collect(), vec![d])
        }
        (Arch::Arm, "m_write") => Uses {
            sure: false,
            ..Uses::of(vec![a], conditions().chain([r(X0 + 2), r(X0 + 5), r(13), state_at(OTHER)]).collect())
        },
        (Arch::Arm, "cp_time") if bit(16) => Uses::of(vec![a], vec![state_at(OTHER)]),
        (Arch::Arm, "cp_time") => Uses::of(vec![], vec![d]),
        (Arch::Arm, "cp_wide") if bit(8) => Uses::of(vec![d, b], vec![state_at(OTHER)]),
        (Arch::Arm, "cp_wide") => Uses::of(vec![state_at(OTHER)], vec![d, b]),

        (Arch::Arm64, "random") => Uses::of(vec![], conditions().chain([d]).collect()),

        (Arch::Riscv, "csr_time") => Uses::of(if bit(14) && !bit(15) { vec![a] } else { vec![] }, vec![d]),

        (Arch::M68k, "movem") => moves(true, (0..16).filter(|i| bit(*i)).map(|i| r(i as u8)).collect()),
        (Arch::M68k, "f_movem") => {
            let mut u = moves(!bit(0), (0..8).map(v).collect());
            (u.sure, u.reads) = (false, vec![b]);
            u
        }
        (Arch::M68k, "f_both") => Uses::of(vec![v(o.a)], vec![v(imm as u8 & 7), v(o.d), state_at(0)]),
        (Arch::M68k, "fields") => {
            let (to, how) = (imm >> 12 & 7, imm >> 16);
            let mut u = Uses::of(vec![], conditions().collect());
            u.at.push(o.a);
            if bit(11) {
                u.at.push((imm >> 6 & 7) as u8);
                u.reads.push(r((imm >> 6 & 7) as u8))
            }
            if bit(5) {
                u.reads.push(r(imm as u8 & 7))
            }
            if how == 7 {
                u.reads.push(r(to as u8))
            }
            if matches!(how, 1 | 3 | 5) {
                u.writes.push(r(to as u8))
            }
            u
        }

        (Arch::Mips, "write_part") => moves(false, vec![b]),
        (Arch::Mips, "rdhwr") => Uses::of(vec![], vec![d]),
        (Arch::Mips, "forbid") => Uses::of(vec![a], vec![]),

        (Arch::Ppc, "spr_time") => Uses::of(vec![], vec![d]),
        (Arch::Ppc, name @ ("load_string" | "store_string")) => {
            let mut u = moves(name == "load_string", (0..32).map(|i| r(gpr(i))).collect());
            let base = gpr((imm >> 8 & 31) as u8);
            u.at = if bit(24) { vec![base] } else { vec![base, gpr((imm >> 16 & 31) as u8)] };
            u.sure = false;
            u
        }

        (Arch::Ppc, name @ ("x_part" | "x_store_part")) => {
            let mut u = moves(name == "x_part", vec![vsx_half(o)]);
            u.at.push(o.b);
            u
        }

        (Arch::S390x, "multiple") => {
            let first = if o.imm >= 4 { G16 } else { 0 };
            let (at, n) = match o.imm {
                1 => (0, 8),
                2 | 3 => (4, 4),
                _ => (0, 4),
            };
            let mut u = moves(!matches!(o.imm, 3 | 5), many(o).map(|i| part(r(first + i), at, n)).collect());
            u.sure = o.imm == 1;
            u
        }
        (Arch::S390x, "ss_op") => {
            let mut u =
                Uses::of(vec![], if matches!(imm as u8, 0xd4..=0xd7) { conditions().collect() } else { vec![] });
            (u.at, u.moves) = (vec![o.a, o.b], imm as u8 != 0xd5);
            u
        }
        (Arch::S390x, name @ ("move_long" | "compare_long" | "string_move" | "string_compare" | "search")) => {
            let long = name.ends_with("long");
            let ends = if long { vec![d, r(o.d + 1), a, r(o.a + 1)] } else { vec![d, a] };
            let mut u = Uses::of(ends.clone(), ends.into_iter().chain(conditions()).collect());
            u.reads.push(if long { b } else { r(0) });
            (u.at, u.sure) = (vec![o.d, o.a], false);
            u.moves = name.contains("move");
            u.content = name != "move_long";
            u
        }
        (Arch::S390x, "checksum") => {
            let mut u = Uses::of(vec![d, a, r(o.a + 1)], [d, a, r(o.a + 1)].into_iter().chain(conditions()).collect());
            (u.at, u.sure) = (vec![o.a], false);
            u
        }
        (Arch::S390x, "pair_swap") => {
            let old = [d, r(o.d + 1)];
            let mut u = Uses::of(
                old.into_iter().chain([b, r(o.b + 1)]).collect(),
                old.into_iter().chain(conditions()).collect(),
            );
            u.at.push(o.a);
            u
        }
        (Arch::S390x, "v_mem") => {
            let load = !bit(2);
            if imm & 3 == 2 {
                moves(load, vecs(imm >> 16 & 31, imm >> 8 & 255).collect())
            } else {
                let mut u = moves(load, vec![v(o.d)]);
                u.at.push(o.b);
                u
            }
        }
        (Arch::S390x, "v_gather") => {
            let store = bit(17);
            let mut u = Uses::of(
                if store { vec![v(o.d)] } else { vec![] },
                if store {
                    vec![]
                } else {
                    vec![part(
                        v(o.d),
                        if bit(16) { 8 - (imm >> 13 & 1) * 8 } else { 12 - (imm >> 13 & 3) * 4 },
                        if bit(16) { 8 } else { 4 },
                    )]
                },
            );
            u.at.push(o.a);
            u.reads.push(v(o.b));
            u
        }
        (Arch::S390x, "clock") => Uses { at: vec![o.a], ..Uses::of(vec![], conditions().collect()) },
        (Arch::S390x, "facts") if o.imm != 1 => {
            Uses { at: vec![o.a], ..Uses::of(vec![r(0)], conditions().chain([r(0)]).collect()) }
        }
        (Arch::S390x, "to_decimal") => Uses { at: vec![o.a], ..Uses::of(vec![d], vec![]) },
        (Arch::S390x, "to_binary") => Uses { at: vec![o.a], sure: false, ..Uses::of(vec![], vec![d]) },
        (Arch::S390x, "decimal_op" | "zoned" | "edit" | "shift_decimal" | "test_decimal" | "translate_test") => {
            let mut u = Uses { at: vec![o.a, o.b], sure: false, ..Uses::of(vec![], conditions().collect()) };
            if matches!(who(o).1, "edit" | "translate_test") {
                u.writes.extend([r(1), r(2)])
            }
            u
        }

        (Arch::Sparc, "window") if matches!(o.imm, 0 | 1 | 4) => {
            let all: Vec<Piece> = (8..32).map(|i| r(gpr(i))).chain([sys(0, 8)]).collect();
            Uses { at: vec![gpr(30), o.a], moved: all.clone(), writes: all, moves: true, ..Default::default() }
        }
        (Arch::Sparc, name) if name.starts_with("f_") => {
            let two = |i: u8| [v(i), v(i + 1)];
            let from = two(o.a).into_iter().chain(two(o.b)).collect();
            Uses { sure: false, ..Uses::of(from, if name == "f_cmp" { vec![d] } else { two(o.d).to_vec() }) }
        }
        (Arch::Sparc, "mac") => {
            Uses::of(vec![a, b, r(sparc::Y), state_at(OTHER)], vec![d, r(sparc::Y), state_at(OTHER)])
        }
        (Arch::Sparc, "window" | "trap") => {
            Uses { reads: vec![a, b], at: vec![gpr(30)], moved: vec![sys(0, 8)], moves: true, ..Default::default() }
        }

        (Arch::Tricore, name @ ("call" | "save_lower" | "ret" | "restore_lower" | "context")) => {
            let upper = matches!(name, "call" | "ret") || name == "context" && bit(0);
            let load = matches!(name, "ret" | "restore_lower") || name == "context" && bit(1);
            let link = r(tricore::LINK);
            let regs = tricore::context_regs(upper)
                .into_iter()
                .chain(tricore::FLAGS.into_iter().filter(|_| upper && (!load || name == "ret")));
            let mut u = moves(load, regs.map(r).collect());
            u.at = if name == "context" { vec![o.a] } else { vec![] };
            match name {
                "call" => (u.writes, u.sure) = (vec![link], true),
                "ret" => {
                    u.moved.push(link);
                    u.writes.push(d)
                }
                "restore_lower" => u.writes.push(link),
                _ if !upper && !load => u.moved.push(link),
                _ => {}
            }
            u
        }
        (Arch::Tricore, "core_get") if o.imm as usize == tricore::PSW => {
            Uses::of(tricore::FLAGS.into_iter().map(r).collect(), vec![d])
        }
        (Arch::Tricore, "core_set") if o.imm as usize == tricore::PSW => {
            Uses::of(vec![a], tricore::FLAGS.into_iter().map(r).collect())
        }
        (Arch::Tricore, "float_flags") => {
            Uses { sure: false, ..Uses::of(vec![a], tricore::FLAGS.into_iter().map(r).collect()) }
        }
        (Arch::Tricore, "enable") => Uses::of(vec![state_at(OTHER), a], vec![state_at(OTHER), d]),
        _ => match system(o) {
            (true, _) => Uses::of(vec![state_at(OTHER)], vec![d]),
            (_, true) => Uses::of(vec![a], vec![state_at(OTHER)]),
            _ => return None,
        },
    };
    u.sure &= !(who(o).0 == Arch::Arm && o.c != ZERO);
    let zero = |p: &Piece| p.spot != Spot::R(ZERO);
    u.reads.retain(zero);
    u.writes.retain(zero);
    u.moved.retain(zero);
    u.at.retain(|i| *i != ZERO);
    Some(u)
}

fn many(o: &Op) -> impl Iterator<Item = u8> {
    let first = o.d;
    (0..=o.b.wrapping_sub(first) & 15).map(move |i| first + i & 15)
}

/// `old` holds the registers before the call, `seen` its memory accesses. `None` means that every
/// byte may be everywhere.
pub fn moves(o: &Op, old: &Regs, seen: &[Seen]) -> Option<Vec<Move>> {
    let imm = o.imm as u32;
    let first = |write: bool| seen.iter().find(|s| s.write == write).map(|s| s.at);
    let all: u32 = seen.iter().map(|s| s.len as u32).sum();
    let mut l = vec![];
    if seen.is_empty() && !matches!(who(o), (Arch::Sparc, _) | (Arch::X86, "wide_mem")) {
        return Some(l);
    }
    let big = old.big();
    match who(o) {
        (Arch::X86, "wide_mem") => {
            let (w, n) = (Reach::unpack(o.imm), o.imm as u32 >> 8 & 255);
            let lane = |i: u32| part(zmm(o.d)[(i * n / 32) as usize], i * n % 32, n);
            let list = wide::places(old, o);
            let zero = part(r(ZERO), 0, n);
            if !w.kind.stores() {
                let end = if w.kind.indexed() { w.lanes as u32 } else { 0 };
                l.extend((end..64 / n).map(|i| one(zero, lane(i), How::Same)))
            }
            l.extend(list.into_iter().map(|(i, at)| {
                let (v, m) = (lane(i as u32), mem(at, n));
                if w.kind.stores() {
                    one(v, m, How::Same)
                } else {
                    one(m, v, How::Same)
                }
            }));
            l.extend(w.kind.indexed().then(|| one(r(ZERO), r(o.c), How::Same)))
        }
        (Arch::Arm, "v_multi") => {
            let (load, other) = (o.imm >> 13 & 1 == 1, if big { imm >> 12 & 1 } else { 0 });
            l = row(
                load,
                first(!load)?,
                (0..imm >> 6 & 63).map(|i| ((i ^ other) * 4, single((imm & 63) + i & 63), big)),
            )
        }
        (Arch::Arm, "n_mem") => {
            let n = |s: u32, m: u32| imm >> s & m;
            let (reg, each, inc, sets, at, load, copies) =
                (n(0, 63), n(6, 7), n(9, 3), n(11, 7), n(14, 15), n(18, 1) == 1, n(19, 3));
            let sz = o.sz as u32;
            let lane = move |r: u32, at: u32| part(half(r & 31), at * sz, sz);
            let mut k = 0;
            let mut next = || {
                k += sz;
                k - sz
            };
            let mut v = vec![];
            for s in 0..if sets == 0 { each } else { 0 } {
                let m = next();
                match (load, at) {
                    (true, 15) => v.extend(
                        (0..copies).flat_map(|r| (0..8 / sz).map(move |e| (m, lane(reg + s * inc + r, e), big))),
                    ),
                    _ => v.push((m, lane(reg + s * inc, at), big)),
                }
            }
            for r in 0..sets {
                for e in 0..8 / sz {
                    (0..each).for_each(|s| v.push((next(), lane(reg + r + s * inc, e), big)))
                }
            }
            l = row(load, first(!load)?, v.into_iter())
        }
        (Arch::M68k, "movem") => {
            let sz = if imm >> 16 & 1 == 1 { 4 } else { 2 };
            let at = first(false)?;
            for (k, i) in (0..16).filter(|i| imm >> i & 1 == 1).enumerate() {
                let (m, d) = (at.wrapping_add(k as u64 * sz as u64), r(i));
                l.push(one(mem(m, sz), part(d, 0, sz), How::Turned));
                if sz == 2 {
                    l.push(one(mem(m, 1), part(d, 2, 2), How::Mixed))
                }
            }
        }
        (Arch::M68k, "f_movem") => {
            let (store, short) = (imm & 1 != 0, imm & 2 != 0);
            let mut at = first(store)?;
            let both = |m: Piece, p: Piece, how| if store { one(p, m, how) } else { one(m, p, how) };
            for i in (0..8).filter(|i| old.r[o.b as usize] >> i & 1 == 1) {
                if short {
                    l.push(both(mem(at, 8), part(v(i), 0, 10), How::Mixed));
                    at += 8;
                    continue;
                }
                l.push(both(mem(at, 2), part(v(i), 8, 2), How::Turned));
                l.push(both(mem(at + 4, 8), part(v(i), 0, 8), How::Turned));
                at += 12
            }
        }
        (Arch::Mips, "write_part") => {
            let from = if imm >> 8 & 1 == 1 { (imm & 15) - all } else { 0 };
            l = row(false, first(true)?, [(0, part(r(o.b), from, all), big)].into_iter())
        }
        (Arch::Ppc, name @ ("load_string" | "store_string")) => {
            let load = name == "load_string";
            let regs = (0..all.div_ceil(4)).map(|i| {
                let m = (all - 4 * i).min(4);
                (4 * i, part(r(gpr(((imm & 31) + i) as u8 & 31)), 4 - m, m), true)
            });
            l = row(load, first(!load)?, regs)
        }
        (Arch::Ppc, name @ ("x_part" | "x_store_part")) => {
            let (load, turned, half) = (name == "x_part", big || o.imm & 1 != 0, vsx_half(o));
            let from = half.from as u32 + if turned { 16 - all } else { 0 };
            l = row(load, first(!load)?, [(0, part(v(o.d), from, all), turned)].into_iter())
        }
        (Arch::S390x, "multiple") => {
            let load = !matches!(o.imm, 3 | 5);
            let list = uses(o).unwrap();
            let regs = if load { list.writes } else { list.moved };
            l = row(load, first(!load)?, regs.into_iter().enumerate().map(|(i, p)| (i as u32 * p.n as u32, p, true)))
        }
        (Arch::S390x, "ss_op") => {
            let n = (imm >> 8 & 255) + 1;
            let (from, to) = (first(false)?, first(true)?);
            // a byte that was just written can be the source of a later one
            let near = to.wrapping_sub(from).wrapping_sub(1) < 31;
            let step = if near { 1 } else { 32 };
            let parts = || (0..n).step_by(step).map(|i| (i as u64, (n - i).min(step as u32)));
            match imm as u8 {
                0xd2 => l.extend(parts().map(|(i, k)| one(mem(from + i, k), mem(to + i, k), How::Same))),
                0xe8 if from + n as u64 <= to || to + n as u64 <= from => l.extend(
                    parts().map(|(i, k)| one(mem(from + n as u64 - i - k as u64, k), mem(to + i, k), How::Turned)),
                ),
                0xdc => {
                    let table: Vec<u64> =
                        seen.iter().filter(|s| !s.write).skip(n.div_ceil(32) as usize).map(|s| s.at).collect();
                    if table.len() != n as usize {
                        return None;
                    }
                    for (i, t) in table.into_iter().enumerate() {
                        let m = mem(to + i as u64, 1);
                        l.push(Move { how: How::Index, ..one(m, m, How::Same) });
                        l.push(Move { also: true, ..one(mem(t, 1), m, How::Same) })
                    }
                }
                0xe8 => return None,
                op => {
                    let from = seen.first()?.at;
                    match (from == to, op) {
                        // XC of a field with itself is the usual way to write zeros
                        (true, 0xd7) => {
                            l.extend(parts().map(|(i, k)| one(part(r(ZERO), 0, 1), mem(to + i, k), How::Mixed)))
                        }
                        (false, _) if to.wrapping_sub(from) < n as u64 => return None,
                        _ => l.extend(
                            parts()
                                .map(|(i, k)| Move { also: true, ..one(mem(from + i, k), mem(to + i, k), How::Same) }),
                        ),
                    }
                }
            }
        }
        (Arch::S390x, "move_long" | "string_move") => {
            let mut q = std::collections::VecDeque::new();
            let mut was = false;
            for s in seen {
                if !s.write {
                    if was {
                        q.clear()
                    }
                    q.push_back(s.at)
                } else {
                    let to = mem(s.at, s.len as u32);
                    l.push(match (q.pop_front(), o.imm) {
                        (Some(from), _) => one(mem(from, s.len as u32), to, How::Same),
                        (None, 0) => one(part(r(o.a + 1), 3, 1), to, How::Mixed),
                        (None, _) => one(part(r(o.b), 0, 2), to, How::Mixed),
                    })
                }
                was = s.write
            }
        }
        (Arch::S390x, "v_mem") => {
            let load = imm & 4 == 0;
            if imm & 3 == 2 {
                l = row(
                    load,
                    first(!load)?,
                    (0..imm >> 8 & 255).map(|i| (16 * i, v(vr(((imm >> 16) + i) as u8 & 31)), true)),
                )
            } else {
                l = row(
                    load,
                    first(!load)?,
                    [(0, part(v(o.d), if imm & 1 == 1 { 0 } else { 16 - all }, all), true)].into_iter(),
                )
            }
        }
        (Arch::Sparc, _) => l = sparc::moves(o, old, seen),
        (Arch::Tricore, name) => l = tricore::moves(o, name, first),
        _ => return None,
    }
    Some(l)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::{Back, Mem, R, W};
    use std::collections::{BTreeMap, BTreeSet};

    const FROM: u64 = 0x10000;
    const SIZE: u64 = 0x2000;
    const WORDS: u64 = 15_000;
    const EACH: u32 = 4;
    const ROUNDS: u32 = 5;

    const SOME: &[(Arch, &[u32])] = &[
        (
            Arch::Arm64,
            &[
                0xd53bd040, 0xd53be040, 0xd53b2400, 0xd51bd040, 0xd51b4400, 0xdac00020, 0xdac10020, 0xdac11020,
                0xdac143e0, 0x5e280820, 0x5e281820, 0x5e282820, 0x1e7e0020, 0x1e634020,
            ],
        ),
        (
            Arch::Arm,
            &[
                0xee1d0f70, 0xee0d0f50, 0xec510f1e, 0xe10f0000, 0xe128f000, 0xeef10a10, 0xeee10a10, 0xec900b08,
                0xf3b00800, 0x8000f3ef, 0x8800f380,
            ],
        ),
        (Arch::Riscv, &[0x00359573, 0xc0102573, 0x28755513]),
        (Arch::Mips, &[0x40084800, 0x40885800, 0x41686000, 0x7c03e83b, 0x01090818, 0x7c094020]),
        (Arch::Ppc, &[0x7c0000a6, 0x7c000124, 0x7c6105e6, 0x7c6444aa, 0x7c6445aa, 0x7c6c42a6, 0x7c6102a6]),
        (Arch::Sparc, &[0x91538000, 0x91d0206d, 0x9de3bfa0, 0x81e80000, 0x91a00864, 0x81a80a64, 0x81580000]),
        (Arch::S390x, &[0x44102000, 0x4f102000]),
        (Arch::M68k, &[0x4cd8000f, 0x4e7a0801, 0x4e7b0801, 0x46c00000, 0x40c00000]),
        (
            Arch::Tricore,
            &[
                0x0000006d, 0x00009000, 0x0200000d, 0x0240000d, 0x000000e0, 0x0fe040cd, 0x0fe0404d, 0x0300000d,
                0x0340000d,
            ],
        ),
    ];

    struct Dice(u64);
    impl Dice {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn of(&mut self, n: u64) -> u64 {
            (self.next() >> 20) % n
        }

        fn value(&mut self, wide: bool) -> u64 {
            match self.of(10) {
                0..=5 => FROM + 0x400 + self.of(SIZE - 0x800) / 64 * 64,
                6 | 7 => self.of(24),
                _ => self.next() & if wide { !0 } else { 0xffff_ffff },
            }
        }
    }

    #[derive(Clone, PartialEq)]
    struct After {
        regs: Regs,
        mem: Vec<u8>,
        seen: Vec<Seen>,
    }

    fn run(c: &mut Cpu, o: &Op, regs: &Regs) -> Option<After> {
        c.regs = regs.clone();
        (c.fault, c.seen) = (None, Some(vec![]));
        unsafe { fun(o.v).1(c, o) };
        let seen = c.seen.take().unwrap();
        let mut mem = vec![0; SIZE as usize];
        c.peek(FROM, &mut mem);
        for s in seen.iter().rev().filter(|s| s.write) {
            c.poke(s.at, &s.old.bytes()[..s.len as usize]);
        }
        c.fault.is_none().then(|| After { regs: c.regs.clone(), mem, seen })
    }

    fn bytes_of(a: &After, p: Piece) -> Vec<u8> {
        let (from, n) = (p.from as usize, p.n as usize);
        match p.spot {
            Spot::R(i) => a.regs.r[i as usize].to_le_bytes()[from..][..n].to_vec(),
            Spot::V(i) => a.regs.v[i as usize].bytes()[from..][..n].to_vec(),
            Spot::Sys(i) => a.regs.sys[i as usize].to_le_bytes()[from..][..n].to_vec(),
            Spot::State(_) => vec![],
            Spot::Mem(at) => a.mem[(at - FROM) as usize..][..n].to_vec(),
        }
    }

    fn change(r: &mut Regs, s: Spot, byte: Option<u8>, d: &mut Dice) {
        let any = d.next() | 1;
        let flip = |v: u64| match byte {
            Some(b) => v ^ (any & 0xff) << (8 * b),
            None => any ^ v,
        };
        match s {
            Spot::R(i) if r.r[i as usize] <= 1 && byte.is_none() => r.r[i as usize] ^= 1,
            Spot::R(i) if r.bits == 32 => r.r[i as usize] = flip(r.r[i as usize]) & 0xffff_ffff,
            Spot::R(i) => r.r[i as usize] = flip(r.r[i as usize]),
            Spot::V(i) => {
                let b = r.v[i as usize].bytes_mut();
                match byte {
                    Some(k) => b[k as usize] ^= any as u8,
                    None => b[..16].iter_mut().for_each(|b| *b ^= d.next() as u8),
                }
            }
            Spot::Sys(i) => r.sys[i as usize] = flip(r.sys[i as usize]),
            _ => {}
        }
        tidy(r)
    }

    fn tidy(r: &mut Regs) {
        if r.arch == Arch::Arm {
            r.r[X0 as usize + 2] &= 15;
            r.r[X0 as usize + 5] &= 1
        }
    }

    #[test]
    fn functions_do_what_they_say() {
        let mut wrong: BTreeMap<(String, &str), BTreeSet<String>> = BTreeMap::new();
        for name in kinds::all() {
            let kind = kinds::find(name).unwrap();
            if kind.arch == Arch::X86 {
                continue;
            }
            let mut d = Dice(0x1234_5678_9abc_def3);
            let mut m = Mem::new();
            m.map(FROM, SIZE, R | W, Back::Zero, 0, 0, FROM);
            let mut c = Cpu::new(m);
            let fill: Vec<u8> = (0..SIZE).map(|_| d.next() as u8 & if d.of(3) == 0 { 0x0f } else { 0xff }).collect();
            c.poke(FROM, &fill);
            kind.start_below(&mut c.regs);
            if kind.arch == Arch::Tricore {
                (c.regs.sys[tricore::FCX], c.regs.sys[tricore::PCXI]) = ((FROM + 0x800) >> 6, (FROM + 0x880) >> 6)
            }
            let start = c.regs.clone();
            let mut times: BTreeMap<(u16, bool, i64), u32> = BTreeMap::new();
            let big = start.big() && !matches!(kind.arch, Arch::Arm | Arch::Arm64)
                || start.mode & arm::kind::BE32 != 0 && kind.arch == Arch::Arm;
            let seed = |w: &u32| if big { w.swap_bytes() } else { *w } as u64;
            let first: Vec<u64> = SOME.iter().filter(|s| s.0 == kind.arch).flat_map(|s| s.1.iter().map(seed)).collect();
            let mut good = vec![];
            for i in 0..WORDS {
                let w = if i < first.len() as u64 {
                    first[i as usize]
                } else if good.is_empty() || i % 4 == 0 {
                    d.next()
                } else {
                    (0..1 + d.of(3)).fold(good[d.of(good.len() as u64) as usize], |w, _| w ^ 1 << d.of(48))
                };
                let b = w.to_le_bytes();
                let pc = 0x40000 | (kind.arch == Arch::Arm) as u64 & i;
                let Some(t) = crate::lift::tell(&start, 0, pc, &b) else { continue };
                for o in t.ops.iter().filter(|o| matches!(o.k, K::Fn | K::Big)) {
                    let (fam, f) = who(o);
                    if times.keys().filter(|k| k.0 == o.v).count() < 8 {
                        good.push(w)
                    }
                    let n =
                        times.entry((o.v, o.k == K::Big, if o.k == K::Big { o.imm & 0xff } else { 0 })).or_default();
                    *n += 1;
                    if *n > EACH || fam == Arch::X86 || new(o) == Some(New::Random) {
                        continue;
                    }
                    let says = if o.k == K::Big {
                        match uses(o) {
                            Some(u) => u,
                            None => continue,
                        }
                    } else {
                        let how = o.args();
                        let at = |r: u8, how: u8| if how == arg::R { super::r(r) } else { v(r) };
                        let reads = (1..4).filter(|i| how[*i] != arg::NO).map(|i| at([0, o.a, o.b, o.c][i], how[i]));
                        let keeps = (how[0] == arg::VV)
                            .then(|| v(o.d))
                            .or((how[0] == arg::R && fam == Arch::Arm && how[3] == arg::R).then(|| super::r(o.d)));
                        let (from, to) = state(o);
                        Uses::of(
                            reads.chain(keeps).chain(from.map(state_at)).collect(),
                            (how[0] != arg::NO).then(|| at(o.d, how[0])).into_iter().chain(to.map(state_at)).collect(),
                        )
                    };
                    for _ in 0..ROUNDS {
                        let mut regs = start.clone();
                        for i in (0..COUNT).filter(|i| *i != ZERO as usize) {
                            regs.r[i] = if (FN..=FV).contains(&(i as u8)) { d.of(2) } else { d.value(kind.bits == 64) }
                        }
                        tidy(&mut regs);
                        for x in &mut regs.v {
                            (0..2).for_each(|i| x.0[i] = d.value(true))
                        }
                        for i in 128..256 * (kind.arch == Arch::Sparc) as usize {
                            regs.sys[i] = d.value(kind.bits == 64)
                        }
                        if kind.arch == Arch::Tricore {
                            regs.sys[tricore::PCXI] |= d.of(2) * 0x70_0000
                        }
                        let Some(base) = run(&mut c, o, &regs) else { continue };
                        let list = if says.moves { moves(o, &regs, &base.seen) } else { None };
                        let mut say = |what: String| _ = wrong.entry((name.to_string(), f)).or_default().insert(what);
                        let moved = |p: Spot, byte: u8| {
                            let mut on: BTreeSet<(String, u8)> = BTreeSet::from([(format!("{p:?}"), byte)]);
                            for m in list.iter().flatten() {
                                let from = |i: u8| match m.from.spot {
                                    Spot::Mem(at) => (format!("{:?}", Spot::Mem(at + i as u64)), 0),
                                    s => (format!("{s:?}"), m.from.from + i),
                                };
                                let to = |i: u8| match m.to.spot {
                                    Spot::Mem(at) => (format!("{:?}", Spot::Mem(at + i as u64)), 0),
                                    s => (format!("{s:?}"), m.to.from + i),
                                };
                                let hot: Vec<u8> = (0..m.from.n).filter(|i| on.contains(&from(*i))).collect();
                                let goes: Vec<u8> = match m.how {
                                    _ if hot.is_empty() => vec![],
                                    How::Same | How::Index => hot,
                                    How::Turned => hot.iter().map(|i| m.from.n - 1 - i).collect(),
                                    How::Mixed => (0..m.to.n).collect(),
                                };
                                for i in 0..m.to.n {
                                    if goes.contains(&i) {
                                        on.insert(to(i));
                                    } else if !m.also {
                                        on.remove(&to(i));
                                    }
                                }
                            }
                            on
                        };
                        let writes = |s: Spot| {
                            says.writes
                                .iter()
                                .any(|p| p.spot == s || matches!((p.spot, s), (Spot::Sys(_), Spot::Sys(_))))
                        };
                        for i in 0..COUNT as u8 {
                            if base.regs.r[i as usize] != regs.r[i as usize] && !writes(Spot::R(i)) {
                                say(format!("writes {} {o:?}", field(o, i)))
                            }
                        }
                        for i in 0..VECS as u8 {
                            if base.regs.v[i as usize] != regs.v[i as usize] && !writes(Spot::V(i)) {
                                say(format!("writes v{i} {o:?}"))
                            }
                        }
                        let conditions = match kind.arch {
                            Arch::M68k => 0x0f00_0000,
                            Arch::S390x => 3,
                            _ => 0,
                        };
                        if (base.regs.fsr ^ regs.fsr) & conditions != 0
                            && !says.writes.iter().any(|p| matches!(p.spot, Spot::State(_)))
                        {
                            say(format!("writes conditions {:#x}", base.regs.fsr ^ regs.fsr))
                        }
                        let spots =
                            (0..COUNT as u8).filter(|i| *i != ZERO).map(Spot::R).chain((0..VECS as u8).map(Spot::V));
                        let slots = (128..=255).filter(|_| kind.arch == Arch::Sparc && says.moves).map(Spot::Sys);
                        for s in spots.chain(slots) {
                            let reads = says.reads.iter().any(|p| p.spot == s)
                                || matches!(s, Spot::R(i) if says.at.contains(&i) || i == o.c && fam == Arch::Arm);
                            if reads && list.is_none() {
                                continue;
                            }
                            let part = says
                                .moved
                                .iter()
                                .any(|p| p.spot == s || matches!((p.spot, s), (Spot::Sys(_), Spot::Sys(_))));
                            let byte = (part && list.is_some())
                                .then(|| d.of(if matches!(s, Spot::V(_)) { 16 } else { kind.bits as u64 / 8 }) as u8);
                            let mut other = regs.clone();
                            change(&mut other, s, byte, &mut d);
                            let Some(now) = run(&mut c, o, &other) else {
                                if !reads {
                                    say(format!("a fault by {s:?} {o:?}"))
                                }
                                continue;
                            };
                            let to = moved(s, byte.unwrap_or(0));
                            let may = |p: Spot, k: u8| {
                                byte.is_none() && p == s || to.contains(&(format!("{p:?}"), k)) || reads && writes(p)
                            };
                            for i in 0..COUNT as u8 {
                                let p = Spot::R(i);
                                let (x, y) = (bytes_of(&base, r(i)), bytes_of(&now, r(i)));
                                let kept = p == s && !(says.sure && writes(p));
                                if !kept
                                    && (0..8).any(|k| {
                                        x[k as usize] != y[k as usize]
                                            && !(may(p, k) && !(p == s && says.sure && writes(p) && list.is_none()))
                                    })
                                {
                                    say(format!("{} goes into {} {o:?}", name_of(o, s), field(o, i)))
                                }
                            }
                            for i in 0..VECS as u8 {
                                let p = Spot::V(i);
                                let (x, y) = (bytes_of(&base, v(i)), bytes_of(&now, v(i)));
                                let n = if fam == Arch::Sparc { 8 } else { 16 };
                                let whole = says.writes.iter().any(|w| w.spot == p && w.n == 16);
                                let kept = p == s && !(says.sure && whole);
                                if !kept
                                    && (0..n).any(|k| {
                                        x[k as usize] != y[k as usize]
                                            && !(may(p, k) && !(p == s && says.sure && whole && list.is_none()))
                                    })
                                {
                                    say(format!("{} goes into v{i} {o:?}", name_of(o, s)))
                                }
                            }
                            if !reads && now.seen.len() == base.seen.len() {
                                for k in (0..SIZE as usize).filter(|k| base.mem[*k] != now.mem[*k]) {
                                    if !to.contains(&(format!("{:?}", Spot::Mem(FROM + k as u64)), 0)) {
                                        say(format!("{} goes into memory {o:?}", name_of(o, s)));
                                        break;
                                    }
                                }
                            }
                        }
                        for bit in (0..64).filter(|b| conditions >> b & 1 == 1) {
                            let mut other = regs.clone();
                            other.fsr ^= 1 << bit;
                            let Some(now) = run(&mut c, o, &other) else { continue };
                            if (now.regs.r != base.regs.r || now.regs.v != base.regs.v || now.mem != base.mem)
                                && !says.reads.iter().any(|p| matches!(p.spot, Spot::State(_)))
                            {
                                say(format!("reads conditions {:#x}", 1u64 << bit));
                            }
                        }
                        if list.is_some() {
                            for s in base.seen.iter().filter(|s| !s.write).take(4) {
                                let at = s.at + d.of(s.len as u64);
                                let mut b = [0];
                                c.peek(at, &mut b);
                                c.poke(at, &[b[0] ^ 0x55]);
                                let now = run(&mut c, o, &regs);
                                c.poke(at, &b);
                                let Some(now) = now else { continue };
                                let to = moved(Spot::Mem(at), 0);
                                for k in (0..SIZE as usize).filter(|k| base.mem[*k] != now.mem[*k]) {
                                    if FROM + k as u64 != at
                                        && !to.contains(&(format!("{:?}", Spot::Mem(FROM + k as u64)), 0))
                                    {
                                        say(format!("memory goes into memory {o:?}"));
                                        break;
                                    }
                                }
                                for i in 0..COUNT as u8 {
                                    let (x, y) = (bytes_of(&base, r(i)), bytes_of(&now, r(i)));
                                    if (0..8u8).any(|k| {
                                        x[k as usize] != y[k as usize]
                                            && !to.contains(&(format!("{:?}", Spot::R(i)), k))
                                    }) && !says.content
                                    {
                                        say(format!("memory goes into {} {o:?}", field(o, i)))
                                    }
                                }
                                for i in 0..VECS as u8 {
                                    let (x, y) = (bytes_of(&base, v(i)), bytes_of(&now, v(i)));
                                    if (0..16u8).any(|k| {
                                        x[k as usize] != y[k as usize]
                                            && !to.contains(&(format!("{:?}", Spot::V(i)), k))
                                    }) && !says.content
                                    {
                                        say(format!("memory goes into v{i} {o:?}"))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let wrong: Vec<String> =
            wrong.iter().flat_map(|((kind, f), w)| w.iter().take(3).map(move |w| format!("{kind} {f}: {w}"))).collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"))
    }

    fn field(o: &Op, i: u8) -> String {
        name_of(o, Spot::R(i))
    }

    fn name_of(o: &Op, s: Spot) -> String {
        match s {
            Spot::R(i) if i == o.d => "d".into(),
            Spot::R(i) if i == o.a => "a".into(),
            Spot::R(i) if i == o.b => "b".into(),
            Spot::R(i) if i == o.c => "c".into(),
            s => format!("{s:?}"),
        }
    }
}
