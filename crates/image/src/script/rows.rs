//! Names and types as rows of numbers, texts and lists, for disassemblers that take types without C.
//! JSON of this kind is also a valid Python literal.

use super::{all_types, place};
use crate::types::{Conv, Def, Proto, Type, Types};
use crate::Names;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub struct Rows {
    /// Kind, name, whether it belongs to the program, and what the kind needs: structs and unions a
    /// size and fields, enums a size, a sign and values, an alias its type.
    pub types: Vec<Value>,
    /// Address, size, name, type or nothing, comment, and variables with their name, type, from, to,
    /// register or distance from the return address, and whether it is a parameter.
    pub functions: Vec<Value>,
    /// Address, name, type or nothing, comment.
    pub data: Vec<Value>,
    /// Address, comment.
    pub notes: Vec<Value>,
}

pub fn of(names: &Names, jumps: &[(u64, String)]) -> Rows {
    let types = &names.types;
    let wide = types.pointer != 4;
    let mut functions = vec![];
    for (at, f) in &names.functions {
        let ty = f.proto.as_ref().map_or(json!([]), |p| function(p, types));
        let mut locals = vec![];
        for l in f.locals.iter().filter(|l| !l.name.is_empty()) {
            for (from, to, at) in &l.places {
                let Some(place) = place(f, at, wide) else { continue };
                locals.push(json!([l.name, plain(&l.ty, types), from, to, place, l.param.is_some() as u8]))
            }
        }
        functions.push(json!([at, f.size, f.name, ty, f.note, locals]))
    }
    functions.extend(jumps.iter().map(|(at, name)| json!([at, 5, name, [], "", []])));
    let data = names.data.iter().map(|(at, d)| {
        let ty = d.ty.as_ref().map_or(json!([]), |t| plain(t, types));
        json!([at, d.name, ty, d.note])
    });
    Rows {
        types: definitions(names),
        functions,
        data: data.collect(),
        notes: names.notes.iter().map(|(at, n)| json!([at, n])).collect(),
    }
}

/// All definitions of the program and those that something refers to.
fn definitions(names: &Names) -> Vec<Value> {
    let types = &names.types;
    let mut open: Vec<String> = types.all.keys().cloned().collect();
    all_types(names).iter().for_each(|t| uses(t, &mut open));
    let mut found: BTreeMap<String, &Def> = BTreeMap::new();
    while let Some(name) = open.pop() {
        let Some(def) = types.find(&name).filter(|_| !found.contains_key(&name)) else {
            continue;
        };
        match def {
            Def::Struct { fields, .. } => fields.iter().for_each(|f| uses(&f.ty, &mut open)),
            Def::Enum { base, .. } | Def::Alias(base) => uses(base, &mut open),
        }
        found.insert(name, def);
    }
    let row = |(name, def): (&String, &&Def)| {
        let own = types.all.contains_key(name) as u8;
        match def {
            Def::Struct { size, fields, union } => {
                let one = |f: &crate::types::Field| {
                    let (first, bits) = f.bits.unwrap_or((0, 0));
                    json!([f.name, f.at, plain(&f.ty, types), first, bits])
                };
                let fields: Vec<Value> = fields.iter().map(one).collect();
                json!([if *union { "union" } else { "struct" }, name, own, size, fields])
            }
            Def::Enum { base, values } => {
                let signed = matches!(types.plain(base), Type::Int { signed: true, .. } | Type::Char);
                json!(["enum", name, own, types.size(base).unwrap_or(4), signed as u8, values])
            }
            Def::Alias(t) => json!(["alias", name, own, plain(t, types)]),
        }
    };
    found.iter().map(row).collect()
}

fn uses(t: &Type, out: &mut Vec<String>) {
    match t {
        Type::Pointer(t) | Type::Const(t) | Type::Array(t, _) => uses(t, out),
        Type::Function(p) => {
            uses(&p.ret, out);
            p.params.iter().for_each(|x| uses(&x.1, out))
        }
        Type::Named(n) => out.push(n.clone()),
        _ => {}
    }
}

fn plain(t: &Type, types: &Types) -> Value {
    match t {
        Type::Void => json!(["void"]),
        Type::Bool => json!(["bool"]),
        Type::Char => json!(["char"]),
        Type::Wchar(n) => json!(["wide", n]),
        Type::Int { bytes, signed } => json!(["int", bytes, *signed as u8]),
        Type::Float(n) => json!(["float", n]),
        Type::Unknown(n) => json!(["bytes", n]),
        Type::Pointer(t) => json!(["pointer", plain(t, types)]),
        Type::Const(t) => json!(["const", plain(t, types)]),
        Type::Array(t, n) => json!(["array", plain(t, types), n]),
        Type::Named(n) => json!(["name", n]),
        Type::Function(p) => function(p, types),
    }
}

/// Convention, result, parameters, whether more may follow, and whether it returns.
fn function(p: &Proto, types: &Types) -> Value {
    let conv = match p.conv {
        // the others only mean something with 32 bits
        _ if types.pointer != 4 => "",
        Conv::Plain | Conv::Cdecl => "cdecl",
        Conv::Stdcall => "stdcall",
        Conv::Fastcall => "fastcall",
        Conv::Thiscall => "thiscall",
    };
    let one = |(name, t): &(String, Type)| match t {
        Type::Array(t, _) => json!([name, ["pointer", plain(t, types)]]),
        Type::Function(_) => json!([name, ["pointer", plain(t, types)]]),
        t => json!([name, plain(t, types)]),
    };
    let params: Vec<Value> = p.params.iter().map(one).collect();
    json!(["function", conv, plain(&p.ret, types), params, p.more as u8, p.returns as u8])
}
