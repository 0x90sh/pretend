//! Adds instructions to a function. Constants and trivial forms are folded, and an instruction that
//! exists already in the same block is used again.

use crate::eval::from_bytes;
use crate::fold::{simple, Simple};
use crate::{wide, Bb, Func, Mem, Op, Ty, Val};
use pretend_core::code::FxMap;

pub struct Build<'a> {
    pub f: &'a mut Func,
    pub at: Bb,
    /// Address of the original instruction for what is added next.
    pub from: u64,
    /// Values by operation, for the block that is being filled.
    same: FxMap<(Op, Ty, [Val; 3]), Val>,
}

impl<'a> Build<'a> {
    pub fn new(f: &'a mut Func, at: Bb) -> Build<'a> {
        let from = f.block(at).from;
        Build { f, at, from, same: FxMap::default() }
    }

    /// Goes on in another block.
    pub fn go(&mut self, at: Bb) {
        if at != self.at {
            self.same.clear();
            self.at = at
        }
    }

    pub fn con(&mut self, ty: Ty, v: u64) -> Val {
        self.pure(Op::Con(v & ty.mask()), ty, &[])
    }

    pub fn word(&mut self, v: u64) -> Val {
        let ty = self.f.word();
        self.con(ty, v)
    }

    pub fn undef(&mut self, ty: Ty) -> Val {
        self.pure(Op::Undef, ty, &[])
    }

    pub fn stack(&mut self, n: i64) -> Val {
        let ty = self.f.word();
        self.pure(Op::Stack(n), ty, &[])
    }

    pub fn image(&mut self, at: u64) -> Val {
        let ty = self.f.word();
        self.pure(Op::Image(at), ty, &[])
    }

    /// A constant of any type by its bytes, the rest is not used.
    pub fn wide(&mut self, ty: Ty, mut v: [u8; 64]) -> Val {
        v[ty.bytes() as usize..].fill(0);
        let op = self.f.constant(ty, &from_bytes(&v));
        self.pure(op, ty, &[])
    }

    /// Bytes from two vectors of the same type, see [`Func::shuffles`].
    pub fn shuffle(&mut self, ty: Ty, a: Val, b: Val, list: Vec<u8>) -> Val {
        debug_assert_eq!(list.len(), ty.bytes() as usize);
        let n = self.f.shuffles.iter().position(|s| *s == list).unwrap_or_else(|| {
            self.f.shuffles.push(list);
            self.f.shuffles.len() - 1
        });
        self.pure(Op::Shuffle(n as u32), ty, &[a, b])
    }

    /// An operation without effects.
    pub fn pure(&mut self, op: Op, ty: Ty, args: &[Val]) -> Val {
        debug_assert!(op.is_pure());
        if self.f.modes && wide::uses_mode(op) {
            return self.add(op, ty, args);
        }
        let (mut op, mut list, mut n) = (op, [Val::NONE; 3], args.len());
        list[..n].copy_from_slice(args);
        // every step leads to a simpler form, the bound only guards against two rules that undo each other
        for _ in 0..8 {
            match simple(self.f, op, ty, &list[..n]) {
                Some(Simple::Same(v)) => return v,
                Some(Simple::Con(v)) => (op, list, n) = (self.f.constant(ty, &v), [Val::NONE; 3], 0),
                Some(Simple::Inst(o, a)) => (op, list, n) = (o, a, o.count()),
                None => break,
            }
        }
        if let Some(v) = self.same.get(&(op, ty, list)) {
            return *v;
        }
        let v = self.add(op, ty, &list[..n]);
        self.same.insert((op, ty, list), v);
        v
    }

    /// Appends an instruction as it is.
    pub fn add(&mut self, op: Op, ty: Ty, args: &[Val]) -> Val {
        let v = self.f.new_inst(op, ty, args, self.from);
        self.f.block_mut(self.at).insts.push(v);
        v
    }

    /// An operation on two values of the same type.
    pub fn bin(&mut self, op: Op, a: Val, b: Val) -> Val {
        debug_assert_eq!(self.f.ty(a), self.f.ty(b), "{op:?}");
        let ty = if op.is_compare() { Ty::I1 } else { self.f.ty(a) };
        self.pure(op, ty, &[a, b])
    }

    /// An operation on a value and a constant.
    pub fn with(&mut self, op: Op, a: Val, k: u64) -> Val {
        let k = self.con(self.f.ty(a), k);
        self.bin(op, a, k)
    }

    pub fn un(&mut self, op: Op, a: Val) -> Val {
        self.pure(op, self.f.ty(a), &[a])
    }

    pub fn select(&mut self, c: Val, a: Val, b: Val) -> Val {
        self.pure(Op::Select, self.f.ty(a), &[c, a, b])
    }

    pub fn zext(&mut self, a: Val, ty: Ty) -> Val {
        self.pure(Op::Zext, ty, &[a])
    }

    pub fn sext(&mut self, a: Val, ty: Ty) -> Val {
        self.pure(Op::Sext, ty, &[a])
    }

    pub fn trunc(&mut self, a: Val, ty: Ty) -> Val {
        self.pure(Op::Trunc, ty, &[a])
    }

    /// Zero-extended or cut to the type.
    pub fn fit(&mut self, a: Val, ty: Ty) -> Val {
        if self.f.ty(a).bits() <= ty.bits() {
            self.zext(a, ty)
        } else {
            self.trunc(a, ty)
        }
    }

    pub fn load(&mut self, m: Mem, ty: Ty, at: Val) -> Val {
        self.add(Op::Load(m), ty, &[at])
    }

    pub fn store(&mut self, m: Mem, at: Val, v: Val) -> Val {
        self.add(Op::Store(m), self.f.ty(v), &[at, v])
    }

    /// New memory on the stack.
    pub fn alloc(&mut self, size: Val) -> Val {
        self.add(Op::Alloc, self.f.word(), &[size])
    }

    pub fn release(&mut self, at: Val) -> Val {
        self.add(Op::Release, self.f.word(), &[at])
    }

    /// A call or native instruction, whose number was added to the function before.
    pub fn effect(&mut self, op: Op) -> Val {
        self.add(op, Ty::I1, &[])
    }

    pub fn get(&mut self, of: Val, n: u32, ty: Ty) -> Val {
        self.add(Op::Get(n), ty, &[of])
    }
}
