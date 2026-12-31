//! Translates the blocks of a region into one Cranelift function. Registers and flags live in
//! variables and return to [`Cpu`] only on exit; operations without a native version call their
//! interpreter function.

use super::flags::Fl;
use super::{Call, Chain, BLOCKS, CHAIN};
use crate::code::Block;
use crate::cpu::{mask, reg, Cpu, Fk, Tlb, CF, OF, TLB};
use crate::ir::*;
use crate::vec::wide::{self, Own, What};
use crate::vec::VOp;
use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{
    types, AbiParam, AliasRegionData, Block as Bb, BlockArg, Endianness, Function, InstBuilder, JumpTable,
    JumpTableData, MemFlagsData, SigRef, Signature, Type, Value,
};
use cranelift_codegen::isa::{CallConv, TargetIsa};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use std::collections::HashMap;
use std::mem::offset_of;

pub const GO_ON: i64 = 0;
/// The operation in `lane.call` asked to stop; it is done or has faulted.
pub const STOPPED: i64 = 1;
pub const AT_END: i64 = 2;

pub(super) const FL: u64 = 1 << 63;
const TEMPS: u64 = 0xffff << 16;

const FLAGS: usize = reg::COUNT;
const COUNT: usize = FLAGS + 4;
const VARS: usize = COUNT + 1;

pub fn ty(sz: u8) -> Type {
    match sz {
        1 => types::I8,
        2 => types::I16,
        4 => types::I32,
        _ => types::I64,
    }
}

const fn bit(r: u8) -> u64 {
    if r == reg::ZERO || r as usize >= reg::COUNT {
        0
    } else {
        1 << r
    }
}

pub(super) struct Uses {
    pub reads: u64,
    pub writes: u64,
}

pub(super) fn uses(o: &Op) -> Uses {
    let (d, a, b, c) = (bit(o.d), bit(o.a), bit(o.b), bit(o.c));
    let b_or_imm = if o.im { 0 } else { b };
    let (reads, writes) = match o.k {
        K::Movi => (0, d),
        K::Mov | K::Sext8 | K::Sext16 | K::Sext32 | K::High8 | K::Not | K::Bswap => (a, d),
        K::Merge8 | K::Merge8h | K::Merge16 | K::Merge32 => (a | d, d),
        K::Lea | K::Load => (a | b, d),
        K::Store => (a | b | d, 0),
        K::Probe => (a | if o.im { c } else { 0 }, 0),
        K::LoadIf => (a | c | d, d),
        K::StoreIf => (a | c | d, 0),
        K::Is | K::DivU | K::DivS | K::RemU | K::RemS => (a | b_or_imm, d),
        K::Carry | K::Over => (a | b_or_imm | c, d),
        K::Big => (!0, !0),
        K::Fn => {
            let general = |r: u8, how: u8| if how == arg::R { bit(r) } else { 0 };
            let w = o.args();
            (general(o.a, w[1]) | general(o.b, w[2]) | general(o.c, w[3]), general(o.d, w[0]))
        }
        K::Neg => (a, d | FL),
        K::Inc | K::Dec => (a | FL, d | FL),
        K::Add | K::Sub | K::And | K::Or | K::Xor | K::Mul | K::MulhU | K::MulhS => (a | b_or_imm, d | FL),
        K::Shl | K::Shr | K::Sar | K::Rol | K::Ror | K::Rcl | K::Rcr | K::Adc | K::Sbb => (a | b_or_imm | FL, d | FL),
        K::Setcc | K::GetFl => (FL, d),
        K::Cmov => (a | b | FL, d),
        K::Selz => (a | b | c, d),
        K::Fl => (a | b | d, FL),
        K::SetFl => (a | FL, FL),
        K::Pure => {
            let old = o.pure().reads_flags() || matches!(o.pure(), Pure::Shld | Pure::Shrd);
            (a | b_or_imm | c | if old { FL } else { 0 }, d | FL)
        }
        K::Help => help_uses(o),
        K::VLoad | K::VStore => (a | b, 0),
        K::V => {
            let i = o.vop().info();
            let f = if i.flags { FL } else { 0 };
            let lens = if i.lens { bit(reg::RAX) | bit(reg::RDX) } else { 0 };
            (if i.gpr_b { b } else { 0 } | f | lens, if i.to_gpr { d } else { 0 } | f)
        }
    };
    let quiet = o.fl == 0 && !matches!(o.k, K::Help | K::V | K::Big);
    Uses { reads, writes: if quiet { writes & !FL } else { writes } }
}

fn help_uses(o: &Op) -> (u64, u64) {
    use reg::*;
    let (d, a, b) = (bit(o.d), bit(o.a), bit(o.b));
    match o.help() {
        Help::Div => (a | bit(RAX) | bit(RDX), bit(RAX) | bit(RDX)),
        Help::Str => {
            let all = bit(RAX) | bit(RCX) | bit(RSI) | bit(RDI);
            (all | bit((o.imm >> 16) as u8) | bit((o.imm >> 24) as u8), all | FL)
        }
        Help::X87 => (d | a | b | FL, d | FL),
        Help::Ldmxcsr | Help::SetFx | Help::Aligned => (a, 0),
        Help::Stmxcsr | Help::GetSeg => (0, d),
        Help::Vzero => (0, 0),
        _ => (!0, !0),
    }
}

pub(super) fn is_everything(o: &Op) -> bool {
    o.k == K::Big || o.k == K::Help && help_uses(o).1 == !0
}

fn changes_mode(k: &Block) -> bool {
    k.steps.iter().any(|s| {
        s.op.k == K::Big && s.op.im
            || s.op.k == K::Help && matches!(s.op.help(), Help::Popf | Help::Iret | Help::FarJump)
    })
}

fn takes_time(k: &Block) -> bool {
    k.steps
        .iter()
        .any(|s| s.op.k == K::Help && matches!(s.op.help(), Help::Cpuid | Help::Pause | Help::Rdtsc | Help::Rdtscp))
}

/// Where jumps inside of a region go. A block with a breakpoint is only entered from outside.
fn inside(blocks: &[Block]) -> HashMap<u64, usize> {
    blocks.iter().enumerate().filter(|(_, k)| !k.brk).map(|(i, k)| (k.pc, i)).collect()
}

pub struct Plan {
    next: Vec<Vec<usize>>,
    from: Vec<(usize, usize)>,
    /// Blocks that check the instruction budget. Only these can be entered from outside.
    pub checked: Vec<bool>,
    weight: Vec<u64>,
    dirty: Vec<u64>,
}

impl Plan {
    pub fn new(blocks: &[Block]) -> Plan {
        let index = inside(blocks);
        let next: Vec<Vec<usize>> = blocks
            .iter()
            .map(|k| {
                let to: Vec<u64> = match &k.term {
                    _ if changes_mode(k) => vec![],
                    Term::Jump(t) => vec![*t],
                    Term::Cond(_, a, b) | Term::IfReg(_, a, b) => vec![*a, *b],
                    Term::Reg(_) => k.ways.borrow().clone(),
                    Term::Out(..) => vec![],
                };
                to.iter().filter_map(|t| index.get(t).copied()).collect()
            })
            .collect();
        let n = blocks.len();
        let mut p =
            Plan { from: vec![(0, 0); n], checked: vec![false; n], weight: vec![0; n], dirty: vec![0; n], next };
        for i in 0..n {
            for t in p.next[i].clone() {
                p.from[t] = (p.from[t].0 + 1, i)
            }
        }
        p.checked[0] = true;
        for i in (0..n).filter(|i| takes_time(&blocks[*i])) {
            p.next[i].iter().for_each(|t| p.checked[*t] = true)
        }
        p.visit(blocks, 0, &mut vec![0; n]);
        let own = |k: &Block| k.steps.iter().filter(|s| !is_everything(&s.op)).fold(0, |m, s| m | uses(&s.op).writes);
        let writes: Vec<u64> = blocks.iter().map(|k| own(k) & !TEMPS).collect();
        loop {
            let old = p.dirty.clone();
            for i in 0..n {
                for t in p.next[i].clone() {
                    p.dirty[t] |= p.dirty[i] | writes[i]
                }
            }
            if old == p.dirty {
                return p;
            }
        }
    }

    fn visit(&mut self, blocks: &[Block], i: usize, state: &mut Vec<u8>) {
        state[i] = 1;
        for t in self.next[i].clone() {
            match state[t] {
                0 => self.visit(blocks, t, state),
                1 => self.checked[t] = true,
                _ => {}
            }
        }
        let rest = self.next[i].iter().filter(|t| !self.checked[**t]).map(|t| self.weight[*t]).max();
        self.weight[i] = blocks[i].n() + rest.unwrap_or(0);
        state[i] = 2;
    }
}

#[derive(Clone)]
struct State {
    dirty: u64,
    fl: Option<Fl>,
    tmp: [Option<Value>; 16],
    vec: [[Option<Value>; 2]; reg::VECS],
}

pub struct Gen<'a> {
    pub b: FunctionBuilder<'a>,
    cpu: Value,
    vars: [Variable; VARS],
    used: u64,
    s: State,
    host: CallConv,
    sigs: [Option<SigRef>; 8],
    mine: MemFlagsData,
    table: MemFlagsData,
    guest: MemFlagsData,
    calls: &'a mut Vec<Call>,
    block: *const Block,
    at: usize,
    chain: Bb,
    out: Bb,
    stopped: Bb,
}

pub fn region_signature() -> Signature {
    let mut s = Signature::new(CallConv::Tail);
    s.params = vec![AbiParam::new(types::I64); 2];
    s.returns = vec![AbiParam::new(types::I64)];
    s
}

pub fn build_enter(f: &mut Function, fctx: &mut FunctionBuilderContext, isa: &dyn TargetIsa) {
    f.signature = Signature::new(isa.default_call_conv());
    f.signature.params = vec![AbiParam::new(types::I64); 3];
    f.signature.returns = vec![AbiParam::new(types::I64)];
    let mut b = FunctionBuilder::new(f, fctx);
    let e = b.create_block();
    b.append_block_params_for_function_params(e);
    b.switch_to_block(e);
    let (cpu, code, entry) = (b.block_params(e)[0], b.block_params(e)[1], b.block_params(e)[2]);
    let sig = b.import_signature(region_signature());
    let c = b.ins().call_indirect(sig, code, &[cpu, entry]);
    let r = b.inst_results(c)[0];
    b.ins().return_(&[r]);
    b.seal_all_blocks();
    b.finalize(isa.frontend_config());
}

/// `calls` must have room for all operations and blocks, because the code holds the addresses of its
/// elements.
pub fn build(
    f: &mut Function,
    fctx: &mut FunctionBuilderContext,
    isa: &dyn TargetIsa,
    blocks: &[Block],
    plan: &Plan,
    calls: &mut Vec<Call>,
) {
    f.signature = region_signature();
    let mut region = |n: u32, name: &'static str| {
        Some(f.dfg.alias_regions.insert(AliasRegionData { user_id: n, description: name.into() }))
    };
    let mine = MemFlagsData::trusted().with_alias_region(region(1, "cpu"));
    let table = MemFlagsData::trusted().with_alias_region(region(2, "table"));
    let guest = MemFlagsData::new().with_notrap().with_alias_region(region(3, "guest"));
    let mut b = FunctionBuilder::new(f, fctx);
    let vars = std::array::from_fn(|_| b.declare_var(types::I64));
    let start = b.create_block();
    b.append_block_params_for_function_params(start);
    b.switch_to_block(start);
    let (cpu, entry) = (b.block_params(start)[0], b.block_params(start)[1]);
    let bbs: Vec<Bb> = blocks.iter().map(|_| b.create_block()).collect();
    let (chain, out, stopped) = (b.create_block(), b.create_block(), b.create_block());
    let index = inside(blocks);
    let used = blocks.iter().flat_map(|k| k.steps.iter()).filter(|s| !is_everything(&s.op)).fold(0, |m, s| {
        let u = uses(&s.op);
        m | u.reads | u.writes
    }) | blocks.iter().fold(0, |m, k| match k.term {
        Term::Reg(r) | Term::IfReg(r, ..) => m | bit(r),
        _ => m,
    });
    let s = State { dirty: 0, fl: None, tmp: [None; 16], vec: [[None; 2]; reg::VECS] };
    let host = isa.default_call_conv();
    let mut g = Gen {
        b,
        cpu,
        vars,
        used,
        s,
        host,
        sigs: [None; 8],
        mine,
        table,
        guest,
        calls,
        block: blocks.as_ptr(),
        at: 0,
        chain,
        out,
        stopped,
    };

    g.reload();
    let n = g.load_cpu(offset_of!(Cpu, icount));
    g.b.def_var(vars[COUNT], n);
    let entries: Vec<Bb> = (0..blocks.len()).filter(|i| plan.checked[*i]).map(|i| bbs[i]).collect();
    if entries.len() == 1 {
        g.b.ins().jump(entries[0], &[]);
    } else {
        let jt = g.jump_table(entries[0], &entries);
        let entry = g.b.ins().ireduce(types::I32, entry);
        g.b.ins().br_table(entry, jt);
    }

    let mut ends: Vec<Option<State>> = vec![None; blocks.len()];
    for (i, k) in blocks.iter().enumerate() {
        g.b.switch_to_block(bbs[i]);
        g.block = k;
        let (count, from) = plan.from[i];
        g.s = match &ends[from] {
            Some(s) if count == 1 && !plan.checked[i] => s.clone(),
            _ => State { dirty: plan.dirty[i], fl: None, tmp: [None; 16], vec: [[None; 2]; reg::VECS] },
        };
        if plan.checked[i] {
            g.budget(k.pc, plan.weight[i]);
        }
        let mut marks = k.marks.iter().peekable();
        for (n, s) in k.steps.iter().enumerate() {
            while marks.peek().is_some_and(|m| m.op as usize <= n) {
                g.s.dirty &= !TEMPS;
                g.s.tmp = [None; 16];
                marks.next();
            }
            g.at = n;
            g.op(&s.op);
        }
        g.end(k, &index, &bbs);
        g.s.dirty &= !TEMPS;
        g.s.tmp = [None; 16];
        for t in &plan.next[i] {
            assert!(g.s.dirty & !plan.dirty[*t] == 0, "{:x} is dirty and nobody said so", g.s.dirty & !plan.dirty[*t]);
        }
        ends[i] = Some(g.s.clone());
    }
    g.leave();
    g.b.seal_all_blocks();
    g.b.finalize(isa.frontend_config());
}

impl Gen<'_> {
    pub fn int(&mut self, v: i64) -> Value {
        self.b.ins().iconst(types::I64, v)
    }

    pub fn narrow(&mut self, v: Value, sz: u8) -> Value {
        if self.b.func.dfg.value_type(v) == ty(sz) {
            v
        } else {
            self.b.ins().ireduce(ty(sz), v)
        }
    }

    pub fn wide(&mut self, v: Value) -> Value {
        if self.b.func.dfg.value_type(v) == types::I64 {
            v
        } else {
            self.b.ins().uextend(types::I64, v)
        }
    }

    pub fn signed(&mut self, v: Value, sz: u8) -> Value {
        if sz == 8 {
            return v;
        }
        let v = self.narrow(v, sz);
        self.b.ins().sextend(types::I64, v)
    }

    fn cut(&mut self, v: Value, sz: u8) -> Value {
        let v = self.narrow(v, sz);
        self.wide(v)
    }

    fn load_cpu(&mut self, off: usize) -> Value {
        self.b.ins().load(types::I64, self.mine, self.cpu, off as i32)
    }

    fn store_cpu(&mut self, off: usize, v: Value) {
        self.b.ins().store(self.mine, v, self.cpu, off as i32);
    }

    fn get(&mut self, r: u8) -> Value {
        match r {
            reg::ZERO => self.int(0),
            16..=31 => match self.s.tmp[r as usize - 16] {
                Some(v) => v,
                None => self.load_cpu(offset_of!(Cpu, regs.r) + 8 * r as usize),
            },
            _ => {
                assert!(self.used & bit(r) != 0, "register {r} is read and nobody said so");
                self.b.use_var(self.vars[r as usize])
            }
        }
    }

    fn set_clean(&mut self, r: u8, v: Value) {
        match r {
            16..=31 => self.s.tmp[r as usize - 16] = Some(v),
            _ => self.b.def_var(self.vars[r as usize], v),
        }
        self.s.dirty &= !bit(r);
    }

    fn put(&mut self, r: u8, v: Value) {
        assert!(r != reg::ZERO);
        let v = self.wide(v);
        self.set_clean(r, v);
        self.s.dirty |= bit(r);
    }

    pub fn flags(&mut self) -> Fl {
        if let Some(f) = self.s.fl {
            return f;
        }
        let v = [0, 1, 2, 3].map(|i| self.b.use_var(self.vars[FLAGS + i]));
        let f = Fl { kind: None, k: v[0], a: v[1], b: v[2], r: v[3] };
        self.s.fl = Some(f);
        f
    }

    fn set_flags(&mut self, f: Fl) {
        self.s.fl = Some(f);
        self.s.dirty |= FL;
    }

    fn save(&mut self, set: u64) {
        let set = set & self.s.dirty;
        for r in 0..reg::COUNT as u8 {
            if set & bit(r) != 0 {
                let v = self.get(r);
                self.store_cpu(offset_of!(Cpu, regs.r) + 8 * r as usize, v);
            }
        }
        if set & FL != 0 {
            let f = self.flags();
            for (i, v) in [f.k, f.a, f.b, f.r].into_iter().enumerate() {
                self.store_cpu(offset_of!(Cpu, regs.fl_k) + 8 * i, v);
            }
        }
    }

    fn save_count(&mut self) {
        let n = self.b.use_var(self.vars[COUNT]);
        self.store_cpu(offset_of!(Cpu, icount), n);
    }

    fn reload(&mut self) {
        for r in (0..reg::COUNT as u8).filter(|r| !(16..=32).contains(r)) {
            if self.used & bit(r) != 0 {
                let v = self.load_cpu(offset_of!(Cpu, regs.r) + 8 * r as usize);
                self.b.def_var(self.vars[r as usize], v);
            }
        }
        for i in 0..4 {
            let v = self.load_cpu(offset_of!(Cpu, regs.fl_k) + 8 * i);
            self.b.def_var(self.vars[FLAGS + i], v);
        }
        self.s = State { dirty: 0, fl: None, tmp: [None; 16], vec: [[None; 2]; reg::VECS] };
    }

    fn blocks<const N: usize>(&mut self, cold: usize) -> [Bb; N] {
        let v: [Bb; N] = std::array::from_fn(|_| self.b.create_block());
        v[..cold].iter().for_each(|b| self.b.set_cold_block(*b));
        v
    }

    fn jump_table(&mut self, other: Bb, to: &[Bb]) -> JumpTable {
        let mut call = |b: &Bb| self.b.func.dfg.block_call(*b, [] as [&BlockArg; 0]);
        let (other, to) = (call(&other), to.iter().map(&mut call).collect::<Vec<_>>());
        self.b.create_jump_table(JumpTableData::new(other, &to))
    }

    fn switch(&mut self, b: Bb) {
        self.b.seal_block(b);
        self.b.switch_to_block(b);
    }

    fn budget(&mut self, pc: u64, weight: u64) {
        let n = self.b.use_var(self.vars[COUNT]);
        let end = self.b.ins().iadd_imm_s(n, weight as i64);
        let stop = self.load_cpu(offset_of!(Cpu, code.lane.stop));
        let over = self.b.ins().icmp(IntCC::UnsignedGreaterThan, end, stop);
        let [late, body] = self.blocks(1);
        self.b.ins().brif(over, late, &[], body, &[]);
        self.switch(late);
        let s = self.s.clone();
        self.save(!0);
        self.save_count();
        let pc = self.int(pc as i64);
        self.b.ins().jump(self.out, &[pc.into()]);
        self.s = s;
        self.switch(body);
    }

    fn leave(&mut self) {
        let (chain, out) = (self.chain, self.out);
        self.b.switch_to_block(chain);
        let pc = self.b.append_block_param(chain, types::I64);
        let kind = unsafe { (*self.block).kind() };
        let [go, know, second] = self.blocks(0);
        let e = self.b.append_block_param(know, types::I64);
        let x = self.b.ins().ushr_imm_u(pc, 13);
        let x = self.b.ins().bxor(x, pc);
        let x = self.b.ins().band_imm_u(x, CHAIN as i64 - 1);
        let x = self.b.ins().ishl_imm_u(x, size_of::<Chain>().trailing_zeros() as i64);
        let t = self.load_cpu(offset_of!(Cpu, code.lane.chain));
        let one = self.b.ins().iadd(t, x);
        let half = if kind & crate::code::NARROW != 0 { CHAIN * size_of::<Chain>() } else { 0 };
        let read = |g: &mut Self, e: Value, off: usize| g.b.ins().load(types::I64, g.mine, e, (half + off) as i32);
        let have = read(self, one, offset_of!(Chain, pc));
        let same = self.b.ins().icmp(IntCC::Equal, have, pc);
        self.b.ins().brif(same, know, &[one.into()], second, &[]);
        self.switch(second);
        let two = self.b.ins().bxor_imm_u(x, size_of::<Chain>() as i64);
        let two = self.b.ins().iadd(t, two);
        let have = read(self, two, offset_of!(Chain, pc));
        let same = self.b.ins().icmp(IntCC::Equal, have, pc);
        self.b.ins().brif(same, know, &[two.into()], out, &[pc.into()]);
        self.switch(know);
        let now = self.load_cpu(offset_of!(Cpu, epoch));
        let have = read(self, e, offset_of!(Chain, epoch));
        let old = self.b.ins().bxor(have, now);
        let zone = self.load_cpu(offset_of!(Cpu, zones.key));
        let entry = read(self, e, offset_of!(Chain, entry));
        let entry = self.b.ins().bxor(entry, zone);
        let more = kind & !crate::code::NARROW;
        let entry = if more != 0 { self.b.ins().bxor_imm_u(entry, more as i64) } else { entry };
        const _: () = assert!(BLOCKS.is_power_of_two() && BLOCKS as u64 <= crate::zones::ALONE);
        let other = self.b.ins().ushr_imm_u(entry, BLOCKS.trailing_zeros() as i64);
        let bad = self.b.ins().bor(old, other);
        self.b.ins().brif(bad, out, &[pc.into()], go, &[]);
        self.switch(go);
        let code = read(self, e, offset_of!(Chain, code));
        let sig = self.b.import_signature(region_signature());
        self.b.ins().return_call_indirect(sig, code, &[self.cpu, entry]);

        self.b.switch_to_block(out);
        let pc = self.b.append_block_param(out, types::I64);
        self.store_cpu(offset_of!(Cpu, regs.pc), pc);
        self.back(GO_ON);

        self.b.set_cold_block(self.stopped);
        self.b.switch_to_block(self.stopped);
        self.back(STOPPED);
    }

    fn back(&mut self, why: i64) {
        let v = self.int(why);
        self.b.ins().return_(&[v]);
    }

    fn signature(&mut self, n: usize) -> SigRef {
        if let Some(s) = self.sigs[n] {
            return s;
        }
        let mut s = Signature::new(self.host);
        s.params = vec![AbiParam::new(types::I64); n];
        s.returns = vec![AbiParam::new(types::I64)];
        let r = self.b.import_signature(s);
        self.sigs[n] = Some(r);
        r
    }

    pub fn plain_call(&mut self, f: *const u8, args: &[Value]) -> Value {
        let sig = self.signature(args.len());
        let f = self.int(f as i64);
        let c = self.b.ins().call_indirect(sig, f, args);
        self.b.inst_results(c)[0]
    }

    fn note_call(&mut self, op: Op, f: crate::code::H) -> Value {
        assert!(self.calls.len() < self.calls.capacity());
        self.calls.push(Call { f, op, block: self.block, at: self.at });
        let p = self.calls.last().unwrap() as *const Call;
        self.int(p as i64)
    }

    fn outside(&mut self, o: &Op) {
        let mut u = uses(o);
        if o.can_fault() {
            // a failing operation must leave the old value in its destination
            u.reads |= u.writes
        }
        self.save(u.reads);
        self.s.dirty &= !u.reads;
        if is_everything(o) {
            self.save_count();
            let pc = self.int(unsafe { (*self.block).pc } as i64);
            self.store_cpu(offset_of!(Cpu, regs.pc), pc);
        }
        let k = self.note_call(*o, crate::interp::handler(o));
        let stop = self.plain_call(super::run_op as *const u8, &[self.cpu, k]);
        if o.can_fault() {
            let [stub, on] = self.blocks(1);
            self.b.ins().brif(stop, stub, &[], on, &[]);
            self.switch(stub);
            let s = self.s.clone();
            self.save(!u.writes);
            self.save_count();
            self.back(STOPPED);
            self.s = s;
            self.switch(on);
        }
        if is_everything(o) {
            self.reload();
            return;
        }
        for r in (0..reg::COUNT as u8).filter(|r| u.writes & bit(*r) != 0) {
            let v = self.load_cpu(offset_of!(Cpu, regs.r) + 8 * r as usize);
            self.set_clean(r, v);
        }
        if u.writes & FL != 0 {
            let v = [0, 1, 2, 3].map(|i| self.load_cpu(offset_of!(Cpu, regs.fl_k) + 8 * i));
            self.s.fl = Some(Fl { kind: None, k: v[0], a: v[1], b: v[2], r: v[3] });
            self.s.dirty &= !FL;
        }
        if matches!(o.k, K::V | K::VLoad | K::Help) {
            self.s.vec = [[None; 2]; reg::VECS]
        }
        if o.k == K::Fn && o.args()[0] >= arg::V {
            self.s.vec[o.d as usize] = [None; 2]
        }
    }

    fn address(&mut self, o: &Op) -> Value {
        let vector = matches!(o.k, K::VLoad | K::VStore);
        let mut at = self.get(o.a);
        if o.b != reg::ZERO {
            let mut x = self.get(o.b);
            if !vector && o.c != 0 {
                x = self.b.ins().ishl_imm_u(x, o.c as i64)
            }
            at = if o.a == reg::ZERO { x } else { self.b.ins().iadd(at, x) };
        }
        if o.imm != 0 {
            at = self.b.ins().iadd_imm_s(at, o.imm)
        }
        if o.im && !vector {
            self.cut(at, 4)
        } else {
            at
        }
    }

    fn lookup(&mut self, at: Value, len: i64, write: bool, aligned: bool) -> (Value, Bb) {
        const _: () = assert!(size_of::<Tlb>() == 32);
        let end = if len > 1 && !aligned { self.b.ins().iadd_imm_s(at, len - 1) } else { at };
        let tag = self.b.ins().band_imm_s(end, if aligned { !4095 | (len - 1) } else { !4095 });
        let i = self.b.ins().ushr_imm_u(at, 7);
        let i = self.b.ins().band_imm_u(i, (TLB as i64 - 1) << 5);
        let e = self.b.ins().iadd(self.cpu, i);
        let off = offset_of!(Cpu, tlb) + if write { offset_of!(Tlb, w) } else { offset_of!(Tlb, r) };
        let have = self.b.ins().load(types::I64, self.table, e, off as i32);
        let ok = self.b.ins().icmp(IntCC::Equal, have, tag);
        let [miss, hit] = self.blocks(1);
        self.b.ins().brif(ok, hit, &[], miss, &[]);
        self.switch(hit);
        let add = self.b.ins().load(types::I64, self.table, e, (offset_of!(Cpu, tlb) + offset_of!(Tlb, add)) as i32);
        (self.b.ins().iadd(at, add), miss)
    }

    fn slow(&mut self, o: &Op, miss: Bb, done: Bb, after: impl FnOnce(&mut Self) -> Vec<Value>) {
        self.switch(miss);
        let s = self.s.clone();
        self.save(!0);
        self.save_count();
        let k = self.note_call(*o, crate::interp::handler(o));
        let stop = self.plain_call(super::run_op as *const u8, &[self.cpu, k]);
        let v: Vec<BlockArg> = after(self).into_iter().map(|v| v.into()).collect();
        self.b.ins().brif(stop, self.stopped, &[], done, &v);
        self.s = s;
        self.switch(done);
    }

    fn load(&mut self, o: &Op) {
        let at = self.address(o);
        let (p, miss) = self.lookup(at, o.sz as i64, false, false);
        let done = self.b.create_block();
        let v = self.b.ins().load(ty(o.sz), self.guest, p, 0);
        let v = self.wide(v);
        self.b.ins().jump(done, &[v.into()]);
        let r = self.b.append_block_param(done, types::I64);
        self.slow(o, miss, done, |g| vec![g.load_cpu(offset_of!(Cpu, regs.r) + 8 * o.d as usize)]);
        self.put(o.d, r);
    }

    fn store(&mut self, o: &Op) {
        let at = self.address(o);
        let (p, miss) = self.lookup(at, o.sz as i64, true, false);
        let done = self.b.create_block();
        let v = self.get(o.d);
        let v = self.narrow(v, o.sz);
        self.b.ins().store(self.guest, v, p, 0);
        self.b.ins().jump(done, &[]);
        self.slow(o, miss, done, |_| vec![]);
    }

    fn check(&mut self, o: &Op) {
        let a = self.get(o.a);
        let bad = if o.v == crate::arch::ALIGNED { self.b.ins().band_imm_u(a, o.imm) } else { a };
        let [miss, done] = self.blocks(1);
        self.b.ins().brif(bad, miss, &[], done, &[]);
        self.slow(o, miss, done, |_| vec![]);
    }

    fn load_if(&mut self, o: &Op) {
        let (at, old, c) = (self.get(o.a), self.get(o.d), self.get(o.c));
        let [act] = self.blocks(0);
        let done = self.b.create_block();
        self.b.ins().brif(c, act, &[], done, &[old.into()]);
        self.switch(act);
        let at = if o.imm != 0 { self.b.ins().iadd_imm_s(at, o.imm) } else { at };
        let (p, miss) = self.lookup(at, o.sz as i64, false, false);
        let v = self.b.ins().load(ty(o.sz), self.guest, p, 0);
        let v = self.wide(v);
        self.b.ins().jump(done, &[v.into()]);
        let r = self.b.append_block_param(done, types::I64);
        self.slow(o, miss, done, |g| vec![g.load_cpu(offset_of!(Cpu, regs.r) + 8 * o.d as usize)]);
        self.put(o.d, r);
    }

    fn store_if(&mut self, o: &Op) {
        let (at, v, c) = (self.get(o.a), self.get(o.d), self.get(o.c));
        let [act] = self.blocks(0);
        let done = self.b.create_block();
        self.b.ins().brif(c, act, &[], done, &[]);
        self.switch(act);
        let at = if o.imm != 0 { self.b.ins().iadd_imm_s(at, o.imm) } else { at };
        let (p, miss) = self.lookup(at, o.sz as i64, true, false);
        let v = self.narrow(v, o.sz);
        self.b.ins().store(self.guest, v, p, 0);
        self.b.ins().jump(done, &[]);
        self.slow(o, miss, done, |_| vec![]);
    }

    fn probe(&mut self, o: &Op) {
        if o.v == crate::lift::TARGET {
            let c = self.get(o.c);
            let [miss, done] = self.blocks(1);
            self.b.ins().brif(c, miss, &[], done, &[]);
            self.slow(o, miss, done, |_| vec![]);
            return;
        }
        let (at, c) = (self.get(o.a), if o.im { Some(self.get(o.c)) } else { None });
        let done = self.b.create_block();
        if let Some(c) = c {
            let [act] = self.blocks(0);
            self.b.ins().brif(c, act, &[], done, &[]);
            self.switch(act)
        }
        let at = if o.imm != 0 { self.b.ins().iadd_imm_s(at, o.imm) } else { at };
        let (_, miss) = self.lookup(at, o.b as i64, true, false);
        self.b.ins().jump(done, &[]);
        self.slow(o, miss, done, |_| vec![]);
    }

    /// The address of the upper halves of the 512-bit registers, which exist from now on.
    fn high(&mut self) -> Value {
        let old = self.load_cpu(offset_of!(Cpu, regs.high));
        let [make, on] = self.blocks(1);
        self.b.ins().brif(old, on, &[old.into()], make, &[]);
        let p = self.b.append_block_param(on, types::I64);
        self.switch(make);
        let new = self.plain_call(super::high_halves as *const u8, &[self.cpu]);
        self.b.ins().jump(on, &[new.into()]);
        self.switch(on);
        p
    }

    /// Operations of the 512-bit unit that consist of compiled ones with 256 bits.
    fn wide_unit(&mut self, o: &Op) -> bool {
        let Some(f) = wide::form(o) else { return false };
        if wide::clears(o) {
            let p = self.load_cpu(offset_of!(Cpu, regs.high));
            let [some, done] = self.blocks(1);
            self.b.ins().brif(p, some, &[], done, &[]);
            self.switch(some);
            let z = self.vzero();
            (0..2).for_each(|h| self.put_high(p, o.d, h, z));
            self.b.ins().jump(done, &[]);
            self.switch(done);
            return true;
        }
        let mut r = vec![];
        let p = match f.what {
            What::Own(Own::Join) => {
                r.extend([(o.a, 0), (o.a, 1), (o.b, 0), (o.b, 1)].map(|(r, h)| self.vget(r, h)));
                self.high()
            }
            What::Own(Own::Upper) => {
                let p = self.high();
                r.extend([0, 1].map(|h| self.get_high(p, o.b, h)));
                let z = self.vzero();
                r.extend([z; 2]);
                p
            }
            _ => {
                let Some([upper, lower]) = wide::split(o) else { return false };
                // the lower halves show whether there is a native version, before the upper ones are created
                for h in 0..2 {
                    let Some(v) = self.native(&lower, h) else { return false };
                    r.push(v)
                }
                let p = self.high();
                for h in 0..2 {
                    let Some(v) = self.native(&upper, h) else { return false };
                    r.push(v)
                }
                p
            }
        };
        for (i, v) in r.into_iter().enumerate() {
            if i < 2 {
                self.vput(o.d, i, v)
            } else {
                self.put_high(p, o.d, i - 2, v)
            }
        }
        true
    }

    fn get_high(&mut self, p: Value, r: u8, half: usize) -> Value {
        self.b.ins().load(types::I64X2, self.mine, p, 32 * r as i32 + 16 * half as i32)
    }

    fn put_high(&mut self, p: Value, r: u8, half: usize, v: Value) {
        let v = self.lanes(v, types::I64X2);
        self.b.ins().store(self.mine, v, p, 32 * r as i32 + 16 * half as i32);
    }

    /// 128 bits of a register, or of the upper half of one that exists.
    fn vget(&mut self, r: u8, half: usize) -> Value {
        if r as usize >= reg::VECS {
            let p = self.load_cpu(offset_of!(Cpu, regs.high));
            return self.get_high(p, r - reg::VECS as u8, half);
        }
        if let Some(v) = self.s.vec[r as usize][half] {
            return v;
        }
        let off = offset_of!(Cpu, regs.v) + 32 * r as usize + 16 * half;
        let v = self.b.ins().load(types::I64X2, self.mine, self.cpu, off as i32);
        self.s.vec[r as usize][half] = Some(v);
        v
    }

    fn vput(&mut self, r: u8, half: usize, v: Value) {
        let v = self.lanes(v, types::I64X2);
        self.store_cpu(offset_of!(Cpu, regs.v) + 32 * r as usize + 16 * half, v);
        self.s.vec[r as usize][half] = Some(v);
    }

    fn lanes(&mut self, v: Value, t: Type) -> Value {
        if self.b.func.dfg.value_type(v) == t {
            return v;
        }
        self.b.ins().bitcast(t, MemFlagsData::new().with_endianness(Endianness::Little), v)
    }

    fn vzero(&mut self) -> Value {
        let z = self.int(0);
        self.b.ins().splat(types::I64X2, z)
    }

    fn mix(&mut self, a: Value, b: Value, from: [u8; 16]) -> Value {
        let (a, b) = (self.lanes(a, types::I8X16), self.lanes(b, types::I8X16));
        let m = self.b.func.dfg.immediates.push(from.to_vec().into());
        self.b.ins().shuffle(a, b, m)
    }

    fn moves(o: &Op, h: usize) -> Option<([u8; 16], bool)> {
        use VOp::*;
        let pick = |w: usize, f: &dyn Fn(usize) -> usize| -> [u8; 16] {
            std::array::from_fn(|i| (f(i / w) * w + i % w) as u8)
        };
        let imm = o.imm as usize;
        let two = match o.vop() {
            Unpcklbw => pick(1, &|i| i / 2 + 16 * (i & 1)),
            Unpcklwd => pick(2, &|i| i / 2 + 8 * (i & 1)),
            Unpckldq => pick(4, &|i| i / 2 + 4 * (i & 1)),
            Unpcklqdq => pick(8, &|i| 2 * i),
            Unpckhbw => pick(1, &|i| 8 + i / 2 + 16 * (i & 1)),
            Unpckhwd => pick(2, &|i| 4 + i / 2 + 8 * (i & 1)),
            Unpckhdq => pick(4, &|i| 2 + i / 2 + 4 * (i & 1)),
            Unpckhqdq => pick(8, &|i| 1 + 2 * i),
            Shufd => pick(4, &|i| imm >> (2 * i) & 3),
            Shufps => pick(4, &|i| (imm >> (2 * i) & 3) + 4 * (i / 2)),
            Shufpd => pick(8, &|i| (imm >> (2 * h + i) & 1) + 2 * i),
            Shuflw => pick(2, &|i| if i < 4 { imm >> (2 * i) & 3 } else { i }),
            Shufhw => pick(2, &|i| if i < 4 { i } else { 4 + (imm >> (2 * (i - 4)) & 3) }),
            Movss => pick(4, &|i| if i == 0 { 4 } else { i }),
            Movsd => pick(8, &|i| if i == 0 { 2 } else { i }),
            Movhlps => pick(8, &|i| if i == 0 { 3 } else { i }),
            Revb => pick(1, &|i| 15 - i),
            _ => {
                let zeros = match o.vop() {
                    Slldq => pick(1, &|i| if i < imm { 16 } else { i - imm }),
                    Srldq => pick(1, &|i| i.saturating_add(imm).min(16)),
                    Movzxbw => pick(1, &|i| if i % 2 == 0 { 8 * h + i / 2 } else { 16 }),
                    Movzxbd => pick(1, &|i| if i % 4 == 0 { 4 * h + i / 4 } else { 16 }),
                    Movzxbq => pick(1, &|i| if i % 8 == 0 { 2 * h + i / 8 } else { 16 }),
                    Movzxwd => pick(2, &|i| if i % 2 == 0 { 4 * h + i / 2 } else { 8 }),
                    Movzxwq => pick(2, &|i| if i % 4 == 0 { 2 * h + i / 4 } else { 8 }),
                    Movzxdq => pick(4, &|i| if i % 2 == 0 { 2 * h + i / 2 } else { 4 }),
                    Dupb => [0; 16],
                    Dupw => pick(2, &|_| 0),
                    Dupd => pick(4, &|_| 0),
                    Dupq => pick(8, &|_| 0),
                    Movq => pick(8, &|i| if h == 0 && i == 0 { 0 } else { 2 }),
                    _ => return None,
                };
                return Some((zeros, true));
            }
        };
        Some((two, false))
    }

    /// Floating point always goes to the interpreter function, because rounding, NaNs and denormals
    /// must match exactly.
    fn native(&mut self, o: &Op, h: usize) -> Option<Value> {
        use VOp::*;
        let v = o.vop();
        if let Some((from, zeros)) = Self::moves(o, h) {
            let whole = !zeros || matches!(v, Slldq | Srldq);
            let a = self.vget(o.a, if whole { h } else { 0 });
            let b = if zeros { self.vzero() } else { self.vget(o.b, h) };
            return Some(self.mix(a, b, from));
        }
        let t = match v.info().lane {
            1 => types::I8X16,
            2 => types::I16X8,
            4 => types::I32X4,
            8 => types::I64X2,
            _ => types::I8X16,
        };
        let top = t.lane_bits() as i64 - 1;
        macro_rules! two {
            ($ins:ident $($cc:expr)?) => {{
                let (a, b) = (self.vget(o.a, h), self.vget(o.b, h));
                let (a, b) = (self.lanes(a, t), self.lanes(b, t));
                self.b.ins().$ins($($cc,)? a, b)
            }};
        }

        macro_rules! shift {
            ($ins:ident) => {{
                if !(0..=top).contains(&o.imm) {
                    return Some(self.vzero());
                }
                let a = self.vget(o.a, h);
                let (a, n) = (self.lanes(a, t), self.int(o.imm));
                self.b.ins().$ins(a, n)
            }};
        }
        Some(match v {
            Mov => self.vget(o.a, h),
            Perm128 => {
                let from = o.imm as usize >> (4 * h);
                if from & 8 != 0 {
                    self.vzero()
                } else {
                    self.vget(if from & 2 == 0 { o.a } else { o.b }, from & 1)
                }
            }
            And => two!(band),
            Or => two!(bor),
            Xor if o.a == o.b => self.vzero(),
            Xor => two!(bxor),
            Andn => {
                let (a, b) = (self.vget(o.a, h), self.vget(o.b, h));
                let a = self.b.ins().bnot(a);
                self.b.ins().band(a, b)
            }
            Addb | Addw | Addd | Addq => two!(iadd),
            Subb | Subw | Subd | Subq => two!(isub),
            Addsb | Addsw => two!(sadd_sat),
            Addusb | Addusw => two!(uadd_sat),
            Subsb | Subsw => two!(ssub_sat),
            Subusb | Subusw => two!(usub_sat),
            Mullw | Mulld => two!(imul),
            Avgb | Avgw => two!(avg_round),
            Minu8 | Minu16 | Minu32 => two!(umin),
            Mini8 | Mini16 | Mini32 => two!(smin),
            Maxu8 | Maxu16 | Maxu32 => two!(umax),
            Maxi8 | Maxi16 | Maxi32 => two!(smax),
            Eqb | Eqw | Eqd | Eqq => two!(icmp IntCC::Equal),
            Gtb | Gtw | Gtd | Gtq => two!(icmp IntCC::SignedGreaterThan),
            Shufb if cfg!(all(target_arch = "x86_64", not(feature = "plain"))) => two!(x86_pshufb),
            Shufb => {
                let (a, b, low) = (self.vget(o.a, h), self.vget(o.b, h), self.b.ins().iconst(types::I8, 0x8f));
                let (a, b, low) = (self.lanes(a, t), self.lanes(b, t), self.b.ins().splat(t, low));
                let b = self.b.ins().band(b, low);
                self.b.ins().swizzle(a, b)
            }
            Sllwi | Slldi | Sllqi => shift!(ishl),
            Srlwi | Srldi | Srlqi => shift!(ushr),
            Absb | Absw | Absd => {
                let a = self.vget(o.a, h);
                let a = self.lanes(a, t);
                self.b.ins().iabs(a)
            }
            Movsxbw | Movsxbd | Movsxbq | Movsxwd | Movsxwq | Movsxdq => {
                let (from, t) = match v {
                    Movsxbw => (1, types::I16X8),
                    Movsxbd => (1, types::I32X4),
                    Movsxbq => (1, types::I64X2),
                    Movsxwd => (2, types::I32X4),
                    Movsxwq => (2, types::I64X2),
                    _ => (4, types::I64X2),
                };
                let to = t.lane_bits() as usize / 8;
                let pick = std::array::from_fn(|i| {
                    let (lane, at) = (h * 16 / to + i / to, i % to);
                    if at < to - from {
                        16
                    } else {
                        (lane * from + at - (to - from)) as u8
                    }
                });
                let (a, z) = (self.vget(o.a, 0), self.vzero());
                let x = self.mix(a, z, pick);
                let (x, n) = (self.lanes(x, t), self.int((to - from) as i64 * 8));
                self.b.ins().sshr(x, n)
            }
            Srawi | Sradi => {
                let a = self.vget(o.a, h);
                let a = self.lanes(a, t);
                let n = self.int(if (0..=top).contains(&o.imm) { o.imm } else { top });
                self.b.ins().sshr(a, n)
            }
            _ => return None,
        })
    }

    fn across(&mut self, o: &Op) -> bool {
        use VOp::*;
        let v = o.vop();
        if matches!(v, Getq | Putq) {
            let (h, at) = (o.imm as usize >> 1 & 1, o.imm as u8 & 1);
            if v == Getq {
                let a = self.vget(o.a, h);
                let r = self.b.ins().extractlane(a, at);
                self.put(o.d, r);
                return true;
            }
            let (x, z) = (self.get(o.b), self.vzero());
            let r = self.b.ins().insertlane(z, x, at);
            if o.a != o.d {
                let other = self.vget(o.a, 1 - h);
                self.vput(o.d, 1 - h, other)
            }
            self.vput(o.d, h, r);
            return true;
        }
        let (t, n) = match v {
            Pextrb | Pinsrb | Movmskb => (types::I8X16, 1),
            Pextrw | Pinsrw => (types::I16X8, 2),
            Pextrd | Pinsrd | Movmskps | Fromd => (types::I32X4, 4),
            Pextrq | Pinsrq | Movmskpd | Fromq => (types::I64X2, 8),
            _ => return false,
        };
        let at = (o.imm as usize % (16 / n)) as u8;
        match v {
            Fromd | Fromq => {
                let x = self.get(o.b);
                let x = self.cut(x, n as u8);
                let r = self.b.ins().scalar_to_vector(types::I64X2, x);
                self.result(o, vec![r]);
            }
            Pinsrb | Pinsrw | Pinsrd | Pinsrq => {
                let (x, a) = (self.get(o.b), self.vget(o.a, 0));
                let (x, a) = (self.narrow(x, n as u8), self.lanes(a, t));
                let r = self.b.ins().insertlane(a, x, at);
                self.result(o, vec![r]);
            }
            Pextrb | Pextrw | Pextrd | Pextrq => {
                let a = self.vget(o.a, 0);
                let a = self.lanes(a, t);
                let r = self.b.ins().extractlane(a, at);
                self.put(o.d, r);
            }
            _ => {
                let mut r = self.int(0);
                for h in 0..o.sz as usize / 16 {
                    let a = self.vget(o.a, h);
                    let a = self.lanes(a, t);
                    let x = self.b.ins().vhigh_bits(types::I32, a);
                    let x = self.wide(x);
                    let x = self.b.ins().ishl_imm_u(x, (h * 16 / n) as i64);
                    r = self.b.ins().bor(r, x);
                }
                self.put(o.d, r);
            }
        }
        true
    }

    fn result(&mut self, o: &Op, mut r: Vec<Value>) {
        if r.len() == 1 && o.fl & 1 != 0 {
            r.push(self.vzero())
        }
        for (h, v) in r.into_iter().enumerate() {
            self.vput(o.d, h, v)
        }
    }

    fn vector(&mut self, o: &Op) {
        if self.across(o) {
            return;
        }
        let r: Vec<Value> = (0..o.sz as usize / 16).map_while(|h| self.native(o, h)).collect();
        if r.is_empty() {
            self.outside(o)
        } else {
            self.result(o, r)
        }
    }

    fn vload(&mut self, o: &Op) {
        let part = match o.c {
            32 | 16 => types::I64X2,
            1 | 2 | 4 | 8 => ty(o.c),
            _ => return self.outside(o),
        };
        let at = self.address(o);
        let (p, miss) = self.lookup(at, o.c as i64, false, o.im);
        let done = self.b.create_block();
        let halves = if o.c == 32 || o.fl & 1 != 0 { 2 } else { 1 };
        let mut v = vec![self.b.ins().load(part, self.guest, p, 0)];
        if o.c < 16 {
            let w = self.wide(v[0]);
            v[0] = self.b.ins().scalar_to_vector(types::I64X2, w);
        }
        if halves == 2 {
            v.push(if o.c == 32 { self.b.ins().load(part, self.guest, p, 16) } else { self.vzero() })
        }
        for (h, v) in v.iter().enumerate() {
            self.store_cpu(offset_of!(Cpu, regs.v) + 32 * o.d as usize + 16 * h, *v);
        }
        let v: Vec<BlockArg> = v.into_iter().map(|v| v.into()).collect();
        self.b.ins().jump(done, &v);
        let r: Vec<Value> = v.iter().map(|_| self.b.append_block_param(done, types::I64X2)).collect();
        self.slow(o, miss, done, |g| {
            g.s.vec[o.d as usize] = [None; 2];
            (0..halves).map(|h| g.vget(o.d, h)).collect()
        });
        for (h, v) in r.into_iter().enumerate() {
            self.s.vec[o.d as usize][h] = Some(v)
        }
    }

    fn vstore(&mut self, o: &Op) {
        if !matches!(o.c, 1 | 2 | 4 | 8 | 16 | 32) {
            return self.outside(o);
        }
        let at = self.address(o);
        let mut v = vec![self.vget(o.d, 0)];
        if o.c == 32 {
            v.push(self.vget(o.d, 1))
        }
        let (p, miss) = self.lookup(at, o.c as i64, true, o.im);
        let done = self.b.create_block();
        if o.c < 16 {
            let x = self.b.ins().extractlane(v[0], 0);
            v[0] = self.narrow(x, o.c);
        }
        for (h, v) in v.into_iter().enumerate() {
            self.b.ins().store(self.guest, v, p, 16 * h as i32);
        }
        self.b.ins().jump(done, &[]);
        self.slow(o, miss, done, |_| vec![]);
    }

    fn op(&mut self, o: &Op) {
        match o.k {
            K::Movi => {
                let v = self.int(o.imm);
                self.put(o.d, v)
            }
            K::Mov => {
                let a = self.get(o.a);
                let v = self.cut(a, o.sz);
                self.put(o.d, v)
            }
            K::Sext8 | K::Sext16 | K::Sext32 => {
                let from = [1, 2, 4][o.k as usize - K::Sext8 as usize];
                let a = self.get(o.a);
                let v = self.signed(a, from);
                let v = self.cut(v, o.sz);
                self.put(o.d, v)
            }
            K::Merge8 | K::Merge8h | K::Merge16 | K::Merge32 => {
                let (d, a) = (self.get(o.d), self.get(o.a));
                let (m, s) = match o.k {
                    K::Merge8 => (0xff, 0),
                    K::Merge8h => (0xff, 8),
                    K::Merge32 => (0xffff_ffff, 0),
                    _ => (0xffff, 0),
                };
                let a = self.b.ins().band_imm_u(a, m);
                let a = if s == 0 { a } else { self.b.ins().ishl_imm_u(a, s) };
                let d = self.b.ins().band_imm_s(d, !(m << s));
                let v = self.b.ins().bor(d, a);
                self.put(o.d, v)
            }
            K::High8 => {
                let a = self.get(o.a);
                let v = self.b.ins().ushr_imm_u(a, 8);
                let v = self.b.ins().band_imm_u(v, 0xff);
                self.put(o.d, v)
            }
            K::Lea => {
                let v = self.address(o);
                let v = self.cut(v, o.sz);
                self.put(o.d, v)
            }
            K::Load => self.load(o),
            K::Store => self.store(o),
            K::VLoad => self.vload(o),
            K::VStore => self.vstore(o),
            K::V => self.vector(o),
            K::Add | K::Sub | K::And | K::Or | K::Xor | K::Mul | K::MulhU | K::MulhS => self.alu(o),
            K::Shl | K::Shr | K::Sar | K::Rol | K::Ror => self.shift(o),
            K::Adc | K::Sbb => {
                let (a, b) = self.operands(o);
                let c = self.carry();
                let v = if o.k == K::Adc {
                    let v = self.b.ins().iadd(a, b);
                    self.b.ins().iadd(v, c)
                } else {
                    let v = self.b.ins().isub(a, b);
                    self.b.ins().isub(v, c)
                };
                let v = self.cut(v, o.sz);
                if o.fl != 0 {
                    let f = self.known(if o.k == K::Adc { Fk::Adc } else { Fk::Sbb }, o.sz, a, b, v);
                    self.set_flags(f)
                }
                self.put(o.d, v)
            }
            K::Neg | K::Not => {
                let a = self.get(o.a);
                let a = self.cut(a, o.sz);
                let v = if o.k == K::Neg { self.b.ins().ineg(a) } else { self.b.ins().bnot(a) };
                let v = self.cut(v, o.sz);
                if o.k == K::Neg && o.fl != 0 {
                    let z = self.int(0);
                    let f = self.known(Fk::Sub, o.sz, z, a, v);
                    self.set_flags(f)
                }
                self.put(o.d, v)
            }
            K::Bswap => {
                let a = self.get(o.a);
                let v = match o.sz {
                    4 | 8 => {
                        let a = self.narrow(a, o.sz);
                        self.b.ins().bswap(a)
                    }
                    2 => self.int(0),
                    _ => return self.outside(o),
                };
                self.put(o.d, v)
            }
            K::Inc | K::Dec => {
                let a = self.get(o.a);
                let v = self.b.ins().iadd_imm_s(a, if o.k == K::Inc { 1 } else { -1 });
                let v = self.cut(v, o.sz);
                if o.fl != 0 {
                    let c = if o.fl & fl::C != 0 { self.carry() } else { self.int(0) };
                    let z = self.int(0);
                    let f = self.known(if o.k == K::Inc { Fk::Inc } else { Fk::Dec }, o.sz, c, z, v);
                    self.set_flags(f)
                }
                self.put(o.d, v)
            }
            K::Setcc => {
                let v = self.cond(o.c);
                self.put(o.d, v)
            }
            K::Cmov | K::Selz => {
                let c = if o.k == K::Cmov {
                    self.cond(o.c)
                } else {
                    let c = self.get(o.c);
                    let c = self.narrow(c, o.sz);
                    self.b.ins().icmp_imm_u(IntCC::Equal, c, 0)
                };
                let (a, b) = (self.get(o.a), self.get(o.b));
                let (a, b) = (self.narrow(a, o.sz), self.narrow(b, o.sz));
                let v = self.b.ins().select(c, a, b);
                self.put(o.d, v)
            }
            K::Fl => {
                if o.fl != 0 {
                    let v = [o.a, o.b, o.d].map(|r| {
                        let v = self.get(r);
                        self.cut(v, o.sz)
                    });
                    let sure = [Fk::Logic, Fk::Mul].into_iter().find(|k| *k as u16 == o.v);
                    let mut f = self.known(sure.unwrap_or(Fk::Bits), o.sz, v[0], v[1], v[2]);
                    if sure.is_none() {
                        f.kind = None;
                        f.k = self.int(o.v as i64 | (o.sz as i64) << 8);
                    }
                    self.set_flags(f)
                }
            }
            K::SetFl => {
                if o.fl != 0 {
                    let v = self.get(o.a);
                    let f = self.some_flags(o.imm as u64, v);
                    self.set_flags(f)
                }
            }
            K::GetFl => {
                let v = self.arith();
                self.put(o.d, v)
            }
            K::Help if o.help() == Help::Div => self.divide(o),
            K::LoadIf => self.load_if(o),
            K::StoreIf => self.store_if(o),
            K::Is => {
                let (a, b) = self.operands(o);
                let (a, b) = (self.narrow(a, o.sz), self.narrow(b, o.sz));
                let v = self.b.ins().icmp(super::flags::compare(o.c), a, b);
                self.put(o.d, v)
            }
            K::Carry | K::Over => self.sum(o),
            K::DivU | K::DivS | K::RemU | K::RemS => self.quotient(o),
            K::Pure if matches!(o.pure(), Pure::Lzcnt | Pure::Tzcnt | Pure::Popcnt) && o.fl == 0 && o.sz >= 4 => {
                let a = self.get(o.a);
                let a = self.narrow(a, o.sz);
                let v = match o.pure() {
                    Pure::Lzcnt => self.b.ins().clz(a),
                    Pure::Tzcnt => self.b.ins().ctz(a),
                    _ => self.b.ins().popcnt(a),
                };
                self.put(o.d, v)
            }
            K::Fn if o.im && matches!(o.v, crate::arch::ALIGNED | crate::arch::RAISE_IF) => self.check(o),
            K::Probe => self.probe(o),
            K::Fn if o.v == crate::arch::WIDE && self.wide_unit(o) => {}
            K::Rcl | K::Rcr | K::Pure | K::Help | K::Fn | K::Big => self.outside(o),
        }
    }

    fn sum(&mut self, o: &Op) {
        let (a, b) = self.operands(o);
        let none = o.c == reg::ZERO;
        let c = self.get(o.c);
        let ab = self.b.ins().iadd(a, b);
        let r = if none { ab } else { self.b.ins().iadd(ab, c) };
        let bits = o.sz as i64 * 8;
        let v = if o.k == K::Over {
            let (x, y) = (self.b.ins().bxor(a, r), self.b.ins().bxor(b, r));
            let v = self.b.ins().band(x, y);
            let v = self.b.ins().ushr_imm_u(v, bits - 1);
            self.b.ins().band_imm_u(v, 1)
        } else if o.sz < 8 {
            self.b.ins().ushr_imm_u(r, bits)
        } else {
            let one = self.b.ins().icmp(IntCC::UnsignedLessThan, ab, a);
            if none {
                one
            } else {
                let two = self.b.ins().icmp(IntCC::UnsignedLessThan, r, ab);
                self.b.ins().bor(one, two)
            }
        };
        self.put(o.d, v)
    }

    fn quotient(&mut self, o: &Op) {
        let (a, b) = self.operands(o);
        let t = o.sz.max(4);
        let signed = matches!(o.k, K::DivS | K::RemS);
        let (a, b) = if signed { (self.signed(a, o.sz), self.signed(b, o.sz)) } else { (a, b) };
        let (a, b) = (self.narrow(a, t), self.narrow(b, t));
        let zero = self.b.ins().icmp_imm_u(IntCC::Equal, b, 0);
        let one = self.b.ins().iconst(ty(t), 1);
        // divide by 1 wherever the host would fault
        let mut odd = zero;
        let mut minus = None;
        if signed {
            let m = self.b.ins().icmp_imm_s(IntCC::Equal, b, -1);
            odd = self.b.ins().bor(zero, m);
            minus = Some(m)
        }
        let by = self.b.ins().select(odd, one, b);
        let q = if signed { self.b.ins().sdiv(a, by) } else { self.b.ins().udiv(a, by) };
        let v = if matches!(o.k, K::DivU | K::DivS) {
            let q = match minus {
                Some(m) => {
                    let n = self.b.ins().ineg(a);
                    self.b.ins().select(m, n, q)
                }
                None => q,
            };
            let z = self.b.ins().iconst(ty(t), 0);
            self.b.ins().select(zero, z, q)
        } else {
            let p = self.b.ins().imul(q, by);
            let r = self.b.ins().isub(a, p);
            self.b.ins().select(zero, a, r)
        };
        let v = self.cut(v, o.sz);
        self.put(o.d, v)
    }

    fn operands(&mut self, o: &Op) -> (Value, Value) {
        let a = self.get(o.a);
        let a = self.cut(a, o.sz);
        let b = if o.im {
            self.int((o.imm as u64 & mask(o.sz)) as i64)
        } else {
            let b = self.get(o.b);
            self.cut(b, o.sz)
        };
        (a, b)
    }

    fn alu(&mut self, o: &Op) {
        let (a, b) = self.operands(o);
        let v = if matches!(o.k, K::MulhU | K::MulhS) {
            let signed = o.k == K::MulhS;
            if o.sz == 8 {
                if signed {
                    self.b.ins().smulhi(a, b)
                } else {
                    self.b.ins().umulhi(a, b)
                }
            } else {
                let (x, y) = if signed { (self.signed(a, o.sz), self.signed(b, o.sz)) } else { (a, b) };
                let v = self.b.ins().imul(x, y);
                let v = self.b.ins().ushr_imm_u(v, o.sz as i64 * 8);
                self.cut(v, o.sz)
            }
        } else {
            let t = o.sz.max(4);
            let (x, y) = (self.narrow(a, t), self.narrow(b, t));
            let v = match o.k {
                K::Add => self.b.ins().iadd(x, y),
                K::Sub => self.b.ins().isub(x, y),
                K::And => self.b.ins().band(x, y),
                K::Or => self.b.ins().bor(x, y),
                K::Xor => self.b.ins().bxor(x, y),
                _ => self.b.ins().imul(x, y),
            };
            self.cut(v, o.sz)
        };
        if o.fl != 0 {
            let f = match o.k {
                K::Add => self.known(Fk::Add, o.sz, a, b, v),
                K::Sub => self.known(Fk::Sub, o.sz, a, b, v),
                _ => {
                    let z = self.int(0);
                    self.known(Fk::Logic, o.sz, z, z, v)
                }
            };
            self.set_flags(f)
        }
        self.put(o.d, v)
    }

    fn divide(&mut self, o: &Op) {
        if o.sz < 4 {
            return self.outside(o);
        }
        let signed = o.c == 1;
        let (v, lo, hi) = (self.get(o.a), self.get(reg::RAX), self.get(reg::RDX));
        let (v, lo, hi) = (self.cut(v, o.sz), self.cut(lo, o.sz), self.cut(hi, o.sz));
        let v = if signed { self.signed(v, o.sz) } else { v };
        let n = if o.sz == 8 {
            lo
        } else {
            let hi = self.b.ins().ishl_imm_u(hi, 32);
            self.b.ins().bor(hi, lo)
        };
        let plain = |g: &mut Self| {
            let x = g.b.ins().iadd_imm_s(v, 1);
            g.b.ins().icmp_imm_u(IntCC::UnsignedGreaterThan, x, 1)
        };
        let ok = match (o.sz, signed) {
            (4, false) => self.b.ins().icmp(IntCC::UnsignedLessThan, hi, v),
            (4, true) => plain(self),
            _ => {
                let (want, v_ok) = if signed {
                    (self.b.ins().sshr_imm_u(lo, 63), plain(self))
                } else {
                    (self.int(0), self.b.ins().icmp_imm_u(IntCC::NotEqual, v, 0))
                };
                let h = self.b.ins().icmp(IntCC::Equal, hi, want);
                self.b.ins().band(h, v_ok)
            }
        };
        let [miss, fast, done] = self.blocks(1);
        self.b.ins().brif(ok, fast, &[], miss, &[]);
        self.switch(fast);
        let q = if signed { self.b.ins().sdiv(n, v) } else { self.b.ins().udiv(n, v) };
        let r = self.b.ins().imul(q, v);
        let r = self.b.ins().isub(n, r);
        if signed && o.sz == 4 {
            let s = self.signed(q, 4);
            let fits = self.b.ins().icmp(IntCC::Equal, s, q);
            self.b.ins().brif(fits, done, &[q.into(), r.into()], miss, &[]);
        } else {
            self.b.ins().jump(done, &[q.into(), r.into()]);
        }
        let (q, r) = (self.b.append_block_param(done, types::I64), self.b.append_block_param(done, types::I64));
        self.slow(o, miss, done, |g| {
            [reg::RAX, reg::RDX].map(|r| g.load_cpu(offset_of!(Cpu, regs.r) + 8 * r as usize)).to_vec()
        });
        let (q, r) = (self.cut(q, o.sz), self.cut(r, o.sz));
        self.put(reg::RAX, q);
        self.put(reg::RDX, r);
    }

    fn shift(&mut self, o: &Op) {
        let places = if o.sz == 8 { 63 } else { 31 };
        let a = self.get(o.a);
        let a = self.cut(a, o.sz);
        let fixed = o.im.then_some(o.imm & places);
        if fixed == Some(0) {
            return self.put(o.d, a);
        }
        let n = match fixed {
            Some(n) => self.int(n),
            None => {
                let b = self.get(o.b);
                self.b.ins().band_imm_u(b, places)
            }
        };
        let turn = matches!(o.k, K::Rol | K::Ror);
        let v = if turn {
            let x = self.narrow(a, o.sz);
            if o.k == K::Rol {
                self.b.ins().rotl(x, n)
            } else {
                self.b.ins().rotr(x, n)
            }
        } else {
            let t = o.sz.max(4);
            let x = if o.k == K::Sar { self.signed(a, o.sz) } else { a };
            let x = self.narrow(x, t);
            match o.k {
                K::Shl => self.b.ins().ishl(x, n),
                K::Shr => self.b.ins().ushr(x, n),
                _ => self.b.ins().sshr(x, n),
            }
        };
        let v = self.cut(v, o.sz);
        if o.fl != 0 {
            let f = if turn {
                let top = o.sz as i64 * 8 - 1;
                let next = self.b.ins().ushr_imm_u(a, if o.k == K::Rol { top - 1 } else { 0 });
                let last = self.b.ins().ushr_imm_u(a, top);
                let of = self.b.ins().bxor(last, next);
                let of = self.b.ins().band_imm_u(of, 1);
                let of = self.b.ins().ishl_imm_u(of, 11);
                let cf = if o.k == K::Rol { v } else { self.b.ins().ushr_imm_u(v, top) };
                let cf = self.b.ins().band_imm_u(cf, 1);
                let bits = self.b.ins().bor(cf, of);
                let sets = if o.keeps_of() { CF } else { CF | OF };
                if o.fl & !fl::small(sets) == 0 {
                    let z = self.int(0);
                    let r = self.b.ins().band_imm_u(bits, sets as i64);
                    self.known(Fk::Bits, 8, z, z, r)
                } else {
                    self.some_flags(sets, bits)
                }
            } else {
                let k = match o.k {
                    K::Shl => Fk::Shl,
                    K::Shr => Fk::Shr,
                    _ => Fk::Sar,
                };
                self.known(k, o.sz, a, n, v)
            };
            let f = if fixed.is_some() { f } else { self.flags_if(n, f) };
            self.set_flags(f)
        }
        self.put(o.d, v)
    }

    fn end(&mut self, k: &Block, index: &HashMap<u64, usize>, bbs: &[Bb]) {
        if changes_mode(k) || matches!(k.term, Term::Out(..)) {
            self.save(!0);
            self.save_count();
            self.at = usize::MAX;
            let c = self.note_call(Op::new(K::Movi, 8, 0, 0, 0), super::nothing);
            self.store_cpu(offset_of!(Cpu, code.lane.call), c);
            return self.back(AT_END);
        }
        let test = match k.term {
            Term::Cond(cc, ..) => Some(self.cond(cc)),
            Term::IfReg(r, ..) | Term::Reg(r) => Some(self.get(r)),
            _ => None,
        };
        if let Some(f) = self.s.fl {
            for (i, v) in [f.k, f.a, f.b, f.r].into_iter().enumerate() {
                self.b.def_var(self.vars[FLAGS + i], v)
            }
        }
        let n = self.b.use_var(self.vars[COUNT]);
        let n = self.b.ins().iadd_imm_s(n, k.n() as i64);
        self.b.def_var(self.vars[COUNT], n);

        let mut exits: Vec<(Bb, u64)> = vec![];
        let mut to = |g: &mut Self, pc: u64| match index.get(&pc) {
            Some(i) => bbs[*i],
            None => {
                let [x] = g.blocks(1);
                exits.push((x, pc));
                x
            }
        };
        match k.term {
            Term::Jump(t) => {
                let t = to(self, t);
                self.b.ins().jump(t, &[]);
            }
            Term::Cond(_, yes, no) | Term::IfReg(_, yes, no) => {
                let (yes, no) = (to(self, yes), to(self, no));
                self.b.ins().brif(test.unwrap(), yes, &[], no, &[]);
            }
            _ => {
                let pc = test.unwrap();
                let ways: Vec<(u64, Bb)> =
                    k.ways.borrow().iter().filter_map(|w| index.get(w).map(|i| (*w, bbs[*i]))).collect();
                let other = self.b.create_block();
                self.pick(pc, &ways, other);
                self.switch(other);
                self.save(!TEMPS);
                self.save_count();
                if k.kind() & crate::code::NARROW == 0 {
                    let from = self.int(k.last_pc() as i64);
                    self.store_cpu(offset_of!(Cpu, from), from);
                }
                self.leave_trail(k);
                self.b.ins().jump(self.chain, &[pc.into()]);
            }
        }
        for (x, pc) in exits {
            self.switch(x);
            self.leave_trail(k);
            self.save(!TEMPS);
            self.save_count();
            let pc = self.int(pc as i64);
            self.b.ins().jump(self.chain, &[pc.into()]);
        }
    }

    fn leave_trail(&mut self, k: &Block) {
        for (off, v) in [(offset_of!(Cpu, trail.pc), k.last_pc()), (offset_of!(Cpu, trail.flow), k.flow as u64)] {
            let v = self.int(v as i64);
            self.store_cpu(off, v)
        }
    }

    fn pick(&mut self, pc: Value, ways: &[(u64, Bb)], other: Bb) {
        let test = |g: &mut Self, way: (u64, Bb), no: Bb| {
            let w = g.int(way.0 as i64);
            let same = g.b.ins().icmp(IntCC::Equal, pc, w);
            g.b.ins().brif(same, way.1, &[], no, &[]);
        };
        let split = (ways.len() > 3)
            .then(|| {
                let least = ways.len().next_power_of_two().trailing_zeros();
                (least..=least + 3).flat_map(|n| (0..=16u32).map(move |s| (s, n))).find(|(s, n)| {
                    let mut seen = 0u128;
                    *n <= 7
                        && ways.iter().all(|(w, _)| {
                            let bit = 1u128 << (w >> s & ((1 << n) - 1));
                            let new = seen & bit == 0;
                            seen |= bit;
                            new
                        })
                })
            })
            .flatten();
        let Some((s, n)) = split else {
            for w in ways.iter().take(8) {
                let next = self.b.create_block();
                test(self, *w, next);
                self.switch(next);
            }
            self.b.ins().jump(other, &[]);
            return;
        };
        let i = self.b.ins().ushr_imm_u(pc, s as i64);
        let i = self.b.ins().band_imm_u(i, (1 << n) - 1);
        let i = self.b.ins().ireduce(types::I32, i);
        let mut slots = vec![other; 1 << n];
        let tests: Vec<Bb> = ways.iter().map(|_| self.b.create_block()).collect();
        for ((w, _), t) in ways.iter().zip(&tests) {
            slots[(w >> s & ((1 << n) - 1)) as usize] = *t;
        }
        let jt = self.jump_table(other, &slots);
        self.b.ins().br_table(i, jt);
        for (w, t) in ways.iter().zip(tests) {
            self.switch(t);
            test(self, *w, other);
        }
    }
}
