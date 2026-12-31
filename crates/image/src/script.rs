//! Scripts for disassemblers and a C header with everything that is known by name.

mod rows;

use crate::decl::{self, Reader};
use crate::types::Type;
use crate::{lines, At, Function, Names};
use serde_json::Value;
use std::fmt::Write;

const REGISTERS: [&str; 16] =
    ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

/// The files beside a program: name and content. The script for IDA is the first one.
pub fn beside(stem: &str, base: u64, names: &Names, jumps: &[(u64, String)]) -> Vec<(String, Vec<u8>)> {
    let rows = rows::of(names, jumps);
    let mut all = vec![
        (format!("{stem}.py"), ida(stem, base, names, jumps)),
        (format!("{stem}.h"), header(stem, names)),
        (format!("{stem}_ghidra.py"), ghidra(stem, base, &rows)),
        (format!("{stem}_binja.py"), binary_ninja(stem, base, &rows)),
    ];
    let origins = lines::of(names).text;
    if !origins.is_empty() {
        all.push((lines::file(stem), origins))
    }
    all.into_iter().map(|(name, text)| (name, text.into_bytes())).collect()
}

fn is_plain(name: &str) -> bool {
    !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn all_types(names: &Names) -> Vec<Type> {
    let protos = names.functions.values().filter_map(|f| f.proto.clone()).map(|p| Type::Function(Box::new(p)));
    let locals = names.functions.values().flat_map(|f| f.locals.iter().map(|l| l.ty.clone()));
    protos.chain(names.data.values().filter_map(|d| d.ty.clone())).chain(locals).collect()
}

/// All types, prototypes and variables as a C header.
pub fn header(stem: &str, names: &Names) -> String {
    let more = all_types(names);
    let mut s = format!("/* {}: types, functions and variables */\n#pragma once\n\n", remark(stem));
    s += &decl::text(&names.types, &more.iter().collect::<Vec<_>>());
    s.push('\n');
    let line = |s: &mut String, at: u64, name: &str, text: String| {
        let _ = match is_plain(name) {
            true => writeln!(s, "/* {at:#x} */ {text};"),
            false => writeln!(s, "/* {at:#x} {} */", remark(&text)),
        };
    };
    for (at, f) in &names.functions {
        for l in f.note.lines() {
            let _ = writeln!(s, "/* {} */", remark(l));
        }
        match &f.proto {
            Some(p) => line(&mut s, *at, &f.name, decl::function_for(&f.name, p, names.types.for_windows())),
            None => {
                let _ = writeln!(s, "/* {at:#x} {} */", remark(&f.name));
            }
        }
    }
    for (at, d) in &names.data {
        if let Some(t) = &d.ty {
            line(&mut s, *at, &d.name, format!("extern {}", decl::variable(&d.name, t)))
        }
    }
    s
}

/// Text that does not end the comment around it.
fn remark(s: &str) -> String {
    s.replace(char::is_control, " ").replace("*/", "* /")
}

/// Text as Python reads it.
fn quoted(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_default()
}

/// The name of a register, or the distance from the return address, which every disassembler knows.
fn place(f: &Function, at: &At, wide: bool) -> Option<Value> {
    Some(match at {
        At::Reg(n) => {
            let r = REGISTERS.get(*n as usize)?;
            Value::from(if wide { r.to_string() } else { r.replacen('r', "e", 1) })
        }
        At::Vec(n) => Value::from(format!("xmm{n}")),
        At::Frame(d) => Value::from(*d as i64 - f.frame as i64),
    })
}

fn locals(f: &Function, wide: bool) -> String {
    let named = f.locals.iter().filter(|l| !l.name.is_empty());
    let all = named.flat_map(|l| l.places.iter().map(move |p| (l, p)));
    let one = all.filter_map(|(l, (from, to, at))| {
        let place = place(f, at, wide)?;
        let param = if l.param.is_some() { "True" } else { "False" };
        Some(format!("({}, {from:#x}, {to:#x}, {place}, {param})", quoted(&l.name)))
    });
    one.collect::<Vec<_>>().join(", ")
}

/// A script that sets names, types, comments and names of variables in IDA 7 to 9.
pub fn ida(stem: &str, base: u64, names: &Names, jumps: &[(u64, String)]) -> String {
    let more = all_types(names);
    let pointer = if names.types.pointer == 4 { 4 } else { 8 };
    let mut s = format!("# -*- coding: utf-8 -*-\n\"\"\"{}\"\"\"\n", about(stem, "IDA: File, Script file"));
    let _ = writeln!(s, "BASE = {base:#x}\nPOINTER = {pointer}\n");
    let pieces = decl::pieces(&names.types, &more.iter().collect::<Vec<_>>(), Reader::Ida);
    s += "# name, definition, whether IDA may have it already\nTYPES = [\n";
    for p in pieces {
        let known = if p.known { "True" } else { "False" };
        let _ = writeln!(s, "    ({}, {}, {known}),", quoted(&p.name), quoted(&p.text));
    }
    s += "]\n# address, size, name, prototype, comment, variables: name, from, to, register or distance from the\n";
    s += "# return address, parameter\nFUNCTIONS = [\n";
    for (at, f) in &names.functions {
        let name = if is_plain(&f.name) { &f.name } else { "f" };
        let proto = f.proto.as_ref().map_or(String::new(), |p| decl::ida_function(name, p));
        let _ = writeln!(
            s,
            "    ({at:#x}, {:#x}, {}, {}, {}, [{}]),",
            f.size,
            quoted(&f.name),
            quoted(&proto),
            quoted(&f.note),
            locals(f, pointer == 8)
        );
    }
    for (at, name) in jumps {
        let _ = writeln!(s, "    ({at:#x}, 5, {}, \"\", \"\", []),", quoted(name));
    }
    s += "]\n# address, name, type, comment\nDATA = [\n";
    for (at, d) in &names.data {
        let name = if is_plain(&d.name) { &d.name } else { "v" };
        let ty = d.ty.as_ref().map_or(String::new(), |t| decl::variable(name, t));
        let _ = writeln!(s, "    ({at:#x}, {}, {}, {}),", quoted(&d.name), quoted(&ty), quoted(&d.note));
    }
    s += "]\nNOTES = [\n";
    for (at, n) in &names.notes {
        let _ = writeln!(s, "    ({at:#x}, {}),", quoted(n));
    }
    s += "]\n";
    s + include_str!("ida.py")
}

/// What a script is for, without anything that ends a text or a comment of Python.
fn about(stem: &str, how: &str) -> String {
    let stem = stem.replace(|c: char| c.is_control() || matches!(c, '"' | '\\'), "_");
    format!("Names, types and comments of {stem}. In {how}.")
}

/// A script for Ghidra 10 and later. Jython, which runs scripts there, does not take tables of this
/// size as code, so they are comments that the script reads from its own file.
fn ghidra(stem: &str, base: u64, rows: &rows::Rows) -> String {
    let about = about(stem, "Ghidra: Window, Script Manager, after the analysis");
    let mut s = format!("# -*- coding: utf-8 -*-\n# {about}\n# @category Pretend\n\nBASE = {base:#x}\n");
    s += include_str!("script/ghidra.py");
    s.push('\n');
    for (name, row) in tables(rows).into_iter().flat_map(|(name, all)| all.iter().map(move |r| (name, r))) {
        let _ = writeln!(s, "#: {name} {row}");
    }
    s
}

/// A script for Binary Ninja 3 and later.
fn binary_ninja(stem: &str, base: u64, rows: &rows::Rows) -> String {
    let about = about(stem, "Binary Ninja: File, Run Script, after the analysis");
    let mut s = format!("\"\"\"{about}\"\"\"\n\nBASE = {base:#x}\n");
    for (name, all) in tables(rows) {
        let _ = writeln!(s, "{name} = [");
        all.iter().for_each(|r| _ = writeln!(s, "    {r},"));
        s += "]\n"
    }
    s + include_str!("script/binary_ninja.py")
}

fn tables(rows: &rows::Rows) -> [(&'static str, &[Value]); 4] {
    [
        ("TYPES", &rows.types[..]),
        ("FUNCTIONS", &rows.functions[..]),
        ("DATA", &rows.data[..]),
        ("NOTES", &rows.notes[..]),
    ]
}
