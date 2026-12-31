//! Types as in C.

use std::cell::Cell;
use std::collections::BTreeMap;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Type {
    Void,
    Bool,
    Char,
    /// 16 bits on Windows, 32 bits elsewhere.
    Wchar(u8),
    Int {
        bytes: u8,
        signed: bool,
    },
    Float(u8),
    /// Bytes without a meaning.
    Unknown(u32),
    Pointer(Box<Type>),
    Const(Box<Type>),
    Array(Box<Type>, u32),
    /// A struct, union, enum or typedef in [`Types`].
    Named(String),
    Function(Box<Proto>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Conv {
    /// What the platform uses.
    #[default]
    Plain,
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Proto {
    pub conv: Conv,
    pub ret: Type,
    pub params: Vec<(String, Type)>,
    /// Ends with `...`.
    pub more: bool,
    pub returns: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Field {
    pub name: String,
    pub at: u32,
    pub ty: Type,
    /// First bit and number of bits.
    pub bits: Option<(u8, u8)>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Def {
    /// Without fields and with size 0 it is only declared.
    Struct {
        size: u32,
        fields: Vec<Field>,
        union: bool,
    },
    Enum {
        base: Type,
        values: Vec<(String, i64)>,
    },
    Alias(Type),
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Types {
    pub all: BTreeMap<String, Def>,
    /// 4 or 8.
    pub pointer: u8,
    /// `long` has 4 bytes and `wchar_t` has 2.
    pub windows: bool,
    /// Alignment of structs where the fields suggest another one.
    pub align: BTreeMap<String, u32>,
}

/// Limit for typedefs of typedefs and structs in structs.
const DEEP: u32 = 64;
const STEPS: u32 = 1 << 16;

impl Type {
    /// The type inside of arrays and `const`.
    pub fn element(&self) -> &Type {
        match self {
            Type::Array(t, _) | Type::Const(t) => t.element(),
            t => t,
        }
    }
}

impl Def {
    pub fn declared_only(&self) -> bool {
        matches!(self, Def::Struct { size: 0, fields, .. } if fields.is_empty())
    }
}

impl Types {
    pub fn new(pointer: u8, windows: bool) -> Types {
        Types { pointer, windows, ..Types::default() }
    }

    /// Definition of a name, also of the common names that need no declaration, such as `DWORD`.
    pub fn find(&self, name: &str) -> Option<&Def> {
        self.look().find(name)
    }

    /// `None` for `void`, functions, and structs that are only declared.
    pub fn size(&self, t: &Type) -> Option<u32> {
        self.look().size(t)
    }

    pub fn align(&self, t: &Type) -> u32 {
        self.look().align(t)
    }

    /// The type without typedefs and `const` around it.
    pub fn plain<'a>(&'a self, t: &'a Type) -> &'a Type {
        self.look().plain(t)
    }

    /// Whether compilers for Windows read the declarations, which is assumed as long as no platform is set.
    pub(crate) fn for_windows(&self) -> bool {
        self.windows || self.pointer == 0
    }

    pub(crate) fn look(&self) -> Look<'_> {
        Look { own: self, known: Some(crate::decl::known(self.pointer, self.windows)) }
    }
}

/// Definitions with or without the well-known ones, which are read with the same code.
#[derive(Clone, Copy)]
pub(crate) struct Look<'a> {
    pub own: &'a Types,
    pub known: Option<&'a Types>,
}

impl<'a> Look<'a> {
    pub fn find(self, name: &str) -> Option<&'a Def> {
        self.own.all.get(name).or_else(|| self.known?.all.get(name))
    }

    pub fn word(self) -> u32 {
        if self.own.pointer == 4 {
            4
        } else {
            8
        }
    }

    pub fn plain(self, t: &'a Type) -> &'a Type {
        let mut t = t;
        for _ in 0..DEEP {
            t = match t {
                Type::Const(x) => x,
                Type::Named(n) => match self.find(n) {
                    Some(Def::Alias(x)) => x,
                    _ => return t,
                },
                _ => return t,
            }
        }
        t
    }

    pub fn size(self, t: &Type) -> Option<u32> {
        self.size_in(t, 0)
    }

    fn size_in(self, t: &Type, deep: u32) -> Option<u32> {
        if deep > DEEP {
            return None;
        }
        match t {
            Type::Void | Type::Function(_) => None,
            Type::Bool | Type::Char => Some(1),
            Type::Wchar(n) | Type::Float(n) | Type::Int { bytes: n, .. } => Some(*n as u32),
            Type::Unknown(n) => Some(*n),
            Type::Pointer(_) => Some(self.word()),
            Type::Const(t) => self.size_in(t, deep + 1),
            Type::Array(t, n) => self.size_in(t, deep + 1)?.checked_mul(*n),
            Type::Named(n) => match self.find(n)? {
                d if d.declared_only() => None,
                Def::Struct { size, .. } => Some(*size),
                Def::Enum { base, .. } | Def::Alias(base) => self.size_in(base, deep + 1),
            },
        }
    }

    pub fn align(self, t: &Type) -> u32 {
        self.align_in(t, 0, &Cell::new(STEPS))
    }

    fn align_in(self, t: &Type, deep: u32, left: &Cell<u32>) -> u32 {
        if deep > DEEP || left.get() == 0 {
            return 1;
        }
        left.set(left.get() - 1);
        let narrow = |n: u32| if self.word() == 4 && !self.own.windows { n.min(4) } else { n };
        match t {
            Type::Void | Type::Function(_) | Type::Bool | Type::Char => 1,
            Type::Wchar(n) | Type::Int { bytes: n, .. } | Type::Float(n) => {
                narrow(if n.is_power_of_two() { *n as u32 } else { 1 << n.trailing_zeros().min(2) })
            }
            Type::Unknown(n) if n.is_power_of_two() && *n <= 8 => narrow(*n),
            Type::Unknown(_) => 1,
            Type::Pointer(_) => self.word(),
            Type::Const(t) | Type::Array(t, _) => self.align_in(t, deep + 1, left),
            Type::Named(n) => match self.find(n) {
                None => 1,
                Some(Def::Enum { base, .. } | Def::Alias(base)) => self.align_in(base, deep + 1, left),
                Some(Def::Struct { size, fields, .. }) => {
                    let given = self.own.align.get(n).or_else(|| self.known?.align.get(n));
                    given.copied().unwrap_or_else(|| self.suggested_in(*size, fields, deep + 1, left))
                }
            },
        }
    }

    /// The largest alignment that is possible with these places.
    pub fn suggested(self, size: u32, fields: &[Field]) -> u32 {
        self.suggested_in(size, fields, 0, &Cell::new(STEPS))
    }

    fn suggested_in(self, size: u32, fields: &[Field], deep: u32, left: &Cell<u32>) -> u32 {
        let mut seen: BTreeMap<&str, u32> = BTreeMap::new();
        let of = |t: &Type| self.align_in(t, deep, left);
        let mut each: Vec<(u32, u32)> = vec![];
        for f in fields {
            let a = match f.ty.element() {
                Type::Named(n) => match seen.get(&n[..]) {
                    Some(a) => *a,
                    None => {
                        let a = of(&f.ty);
                        seen.insert(n, a);
                        a
                    }
                },
                t => of(t),
            };
            each.push((f.at, a))
        }
        let mut a = each.iter().map(|e| e.1).max().unwrap_or(1);
        while a > 1 && (!size.is_multiple_of(a) || each.iter().any(|(at, n)| !at.is_multiple_of(a.min(*n)))) {
            a /= 2
        }
        a
    }
}
