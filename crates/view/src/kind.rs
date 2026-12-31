//! The C types of expressions, in a form that is cheap to compare and to copy.

use crate::arm;
use pretend_image::decl;
use pretend_image::types::{Def, Type, Types};
use pretend_ssa::Ty;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum T {
    Void,
    Bool,
    /// Bits and whether it is signed.
    Int(u8, bool),
    /// Size in bytes.
    Real(u8),
    /// Bits, and the size of its lanes in bytes if they are floating-point numbers.
    Vec(u16, u8),
    /// To the type with this number.
    Ptr(u32),
    /// Structs, arrays and functions, by number.
    Other(u32),
}

pub const INT: T = T::Int(32, true);
pub const BYTE: Type = Type::Int { bytes: 1, signed: false };

impl T {
    pub fn is_signed(self) -> bool {
        matches!(self, T::Int(_, true))
    }

    pub fn is_number(self) -> bool {
        matches!(self, T::Int(..) | T::Bool)
    }
}

/// The type of a value if nothing else is known.
pub fn plain(ty: Ty, signed: bool) -> T {
    match ty {
        Ty::I1 => T::Bool,
        Ty::F32 | Ty::F64 | Ty::F80 => T::Real(ty.bytes() as u8),
        t if t.is_vector() => T::Vec(t.bits() as u16, 0),
        t => T::Int(t.bits() as u8, signed),
    }
}

/// The type of memory that is read or written with this type.
pub fn memory(ty: Ty, signed: bool) -> Type {
    match ty {
        Ty::I1 => BYTE,
        Ty::F32 | Ty::F64 | Ty::F80 => Type::Float(ty.bytes() as u8),
        t if t.is_vector() => Type::Named(vector(t.bits() as u16, 0).into()),
        t => Type::Int { bytes: t.bytes() as u8, signed },
    }
}

fn vector(bits: u16, lane: u8) -> &'static str {
    match (bits, lane) {
        (128, 4) => "__m128",
        (128, 8) => "__m128d",
        (128, _) => "__m128i",
        (256, 4) => "__m256",
        (256, 8) => "__m256d",
        (256, _) => "__m256i",
        (_, 4) => "__m512",
        (_, 8) => "__m512d",
        _ => "__m512i",
    }
}

fn vector_of(name: &str) -> Option<T> {
    let all = [128, 256, 512].into_iter().flat_map(|b| [0, 4, 8].map(|l| (b, l)));
    all.into_iter().find(|(b, l)| vector(*b, *l) == name).map(|(b, l)| T::Vec(b, l))
}

pub fn promoted(t: T) -> T {
    match t {
        T::Bool => INT,
        T::Int(b, _) if b < 32 => INT,
        t => t,
    }
}

/// The type in which two numbers are calculated.
pub fn common(a: T, b: T) -> T {
    match (promoted(a), promoted(b)) {
        (T::Real(x), T::Real(y)) => T::Real(x.max(y)),
        (t @ T::Real(_), _) | (_, t @ T::Real(_)) => t,
        (T::Int(x, s), T::Int(y, u)) => match x.cmp(&y) {
            std::cmp::Ordering::Equal => T::Int(x, s && u),
            std::cmp::Ordering::Less => T::Int(y, u),
            std::cmp::Ordering::Greater => T::Int(x, s),
        },
        (a, _) => a,
    }
}

pub struct Kinds<'a> {
    pub types: &'a Types,
    pub all: Vec<Type>,
    /// Bits of an address.
    pub word: u32,
    /// Vectors have the names of 64-bit ARM.
    pub arm: bool,
}

impl<'a> Kinds<'a> {
    pub fn number(&mut self, t: &Type) -> u32 {
        let n = self.all.iter().position(|x| x == t).unwrap_or_else(|| {
            self.all.push(t.clone());
            self.all.len() - 1
        });
        n as u32
    }

    pub fn pointer(&mut self, to: &Type) -> T {
        T::Ptr(self.number(to))
    }

    pub fn of(&mut self, t: &Type) -> T {
        let types = self.types;
        match types.plain(t) {
            Type::Void => T::Void,
            Type::Bool => T::Bool,
            Type::Char => T::Int(8, true),
            Type::Wchar(n) => T::Int(n * 8, !types.windows),
            Type::Int { bytes, signed } => T::Int(bytes * 8, *signed),
            Type::Unknown(n @ (1 | 2 | 4 | 8)) => T::Int(*n as u8 * 8, false),
            Type::Unknown(16) => T::Vec(128, 0),
            Type::Float(n) => T::Real(*n),
            Type::Pointer(x) => self.pointer(x),
            p @ Type::Named(n) => match (types.find(n), vector_of(n)) {
                (Some(Def::Enum { base, .. }), _) => self.of(base),
                (_, Some(v)) => v,
                _ => T::Other(self.number(p)),
            },
            p => T::Other(self.number(p)),
        }
    }

    /// The opposite of [`Kinds::of`].
    pub fn of_kind(&self, t: T) -> Type {
        match t {
            T::Void => Type::Void,
            T::Bool => Type::Bool,
            T::Int(b, signed) => Type::Int { bytes: b / 8, signed },
            T::Real(n) => Type::Float(n),
            T::Vec(b, l) => Type::Named(vector(b, l).into()),
            T::Ptr(n) => Type::Pointer(self.all[n as usize].clone().into()),
            T::Other(n) => self.all[n as usize].clone(),
        }
    }

    /// In bytes. Nothing for types without a size.
    pub fn size(&self, t: &Type) -> Option<u32> {
        match self.types.plain(t) {
            Type::Pointer(_) => Some(self.word / 8),
            Type::Array(e, n) => self.size(e)?.checked_mul(*n),
            Type::Float(10) => Some(10),
            p @ Type::Named(n) => match vector_of(n) {
                Some(T::Vec(b, _)) => Some(b as u32 / 8),
                _ => self.types.size(p),
            },
            p => self.types.size(p),
        }
    }

    pub fn bits(&self, t: T) -> u32 {
        match t {
            T::Bool => 8,
            T::Int(b, _) => b as u32,
            T::Real(n) => n as u32 * 8,
            T::Vec(b, _) => b as u32,
            T::Ptr(_) => self.word,
            T::Void | T::Other(_) => 0,
        }
    }

    fn vector(&self, bits: u16, lane: u8) -> &'static str {
        let own = if self.arm { arm::vector(bits, lane) } else { None };
        own.unwrap_or(vector(bits, lane))
    }

    pub fn name(&self, t: T) -> String {
        match t {
            T::Void => "void".into(),
            T::Bool => "bool".into(),
            T::Int(32, true) => "int".into(),
            T::Int(b, s) => format!("{}{b}", if s { 's' } else { 'u' }),
            T::Real(4) => "float".into(),
            T::Real(8) => "double".into(),
            T::Real(_) => "long double".into(),
            T::Vec(b, l) => self.vector(b, l).into(),
            T::Ptr(n) => self.declare("*", &self.all[n as usize]),
            T::Other(n) => self.declare("", &self.all[n as usize]),
        }
    }

    /// The declaration of something with this type.
    pub fn variable(&self, name: &str, t: T) -> String {
        match t {
            T::Ptr(n) => self.declare(&format!("*{name}"), &self.all[n as usize]),
            T::Other(n) => self.declare(name, &self.all[n as usize]),
            t => format!("{} {name}", self.name(t)),
        }
    }

    /// As [`decl::variable`], with short names for whole numbers.
    pub fn declare(&self, inner: &str, t: &Type) -> String {
        let word = match t {
            Type::Int { bytes, signed } => self.name(T::Int(bytes * 8, *signed)),
            Type::Named(n) if self.arm && vector_of(n).is_some() => vector_of(n).map_or(n.clone(), |t| self.name(t)),
            Type::Pointer(x) if !matches!(&**x, Type::Function(_) | Type::Array(..)) => {
                return self.declare(&format!("*{inner}"), x)
            }
            Type::Const(x) if !matches!(&**x, Type::Pointer(_) | Type::Array(..)) => {
                return format!("const {}", self.declare(inner, x))
            }
            Type::Array(x, n) if !inner.starts_with('*') => {
                let size = if *n == 0 { String::new() } else { n.to_string() };
                return self.declare(&format!("{inner}[{size}]"), x);
            }
            t => return decl::variable(inner, t),
        };
        if inner.is_empty() {
            word
        } else {
            format!("{word} {inner}")
        }
    }
}
