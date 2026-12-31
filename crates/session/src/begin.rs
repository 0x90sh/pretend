//! Different arguments and environment variables at the first instruction. They are written as the
//! system would have done it, but as ordinary memory changes, so that a branch can be repeated,
//! saved and varied.

use crate::acts::{Spot, Val};
use crate::labels::{args_of, env_of, parameters, Wire};
use crate::open::{quoted, words};
use crate::session::Res;
use crate::timeline::Edit;
use pretend_core::mem::{R, W};
use pretend_os::linux::load::started_with;
use pretend_os::{Machine, Os};

pub fn read(m: &mut Machine, w: &Wire) -> Vec<u8> {
    let mut b = vec![0u8; w.n as usize];
    for (k, at) in &w.at {
        if let Some(x) = b.get_mut(*k as usize) {
            m.cpu.peek(*at, std::slice::from_mut(x));
        }
    }
    if matches!(m.sys.os, Os::Windows(_)) {
        let t: Vec<u16> = b.chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]])).collect();
        return String::from_utf16_lossy(&t).into_bytes();
    }
    b
}

fn wide(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

pub fn begin(m: &mut Machine, list: &[(&Spot, Option<&Val>)]) -> Res<Vec<Edit>> {
    let windows = matches!(m.sys.os, Os::Windows(_));
    let mut args: Vec<Vec<u8>> = args_of(m).iter().map(|w| read(m, w)).collect();
    let mut env: Vec<(String, Vec<u8>)> = env_of(m).iter().map(|(n, w)| (n.clone(), read(m, w))).collect();
    if args.is_empty() {
        return Err("this program has no arguments".into());
    }
    for (spot, v) in list {
        let text = v.map(|v| match v {
            Val::Bytes(b) => b.clone(),
            Val::Num(n) => n.to_string().into_bytes(),
            Val::Real(x, _) => x.to_string().into_bytes(),
        });
        match (spot, text) {
            (Spot::Args(None), t) => {
                args.truncate(1);
                let t = String::from_utf8_lossy(&t.unwrap_or_default()).into_owned();
                args.extend(words(&t).into_iter().map(|w| w.into_bytes()))
            }
            (Spot::Args(Some(i)), Some(t)) => {
                if *i > 1000 {
                    return Err("the limit is 1,000 arguments".into());
                }
                args.resize(args.len().max(i + 1), vec![]);
                args[*i] = t
            }
            (Spot::Args(Some(i)), None) => {
                if *i < args.len() {
                    args.remove(*i);
                }
            }
            (Spot::Env(n), t) => {
                let same = |o: &str| if windows { o.eq_ignore_ascii_case(n) } else { o == n };
                let old = env.iter().position(|e| same(&e.0));
                match (old, t) {
                    (Some(i), Some(t)) => env[i].1 = t,
                    (Some(i), None) => drop(env.remove(i)),
                    (None, Some(t)) => env.push((n.clone(), t)),
                    (None, None) => {}
                }
            }
            _ => unreachable!("only arguments and variables come here"),
        }
    }
    if args.iter().chain(env.iter().map(|e| &e.1)).any(|t| t.contains(&0)) {
        return Err("an argument or variable cannot contain a zero byte".into());
    }
    if args.is_empty() {
        return Err("args[0], the program name, cannot be removed".into());
    }
    if windows {
        in_windows(m, &args, env)
    } else {
        in_linux(m, &args, &env)
    }
}

fn in_linux(m: &mut Machine, args: &[Vec<u8>], env: &[(String, Vec<u8>)]) -> Res<Vec<Edit>> {
    let env: Vec<Vec<u8>> = env.iter().map(|(n, v)| [n.as_bytes(), &b"="[..], &v[..]].concat()).collect();
    if args.iter().chain(&env).map(|t| t.len() + 1).sum::<usize>() > 60_000 {
        return Err(
            "arguments and variables are limited to 60,000 bytes in total here. pretend open --args accepts more"
                .into(),
        );
    }
    // a program sees where its texts are, so they lie where this start would have put them
    let s = started_with(m, args, &env).ok_or("the start values on the stack of this program cannot be read")?;
    let sp = m.cpu.regs.sp_reg() as u8;
    let known = Edit::Start { stack: s.sp, arg_at: s.arg_at, auxv: s.auxv };
    Ok(vec![Edit::Mem(s.sp, s.bytes), Edit::Reg(sp, 0, 8, s.sp), known])
}

/// A new parameter block. The loader copies it in one piece with the environment behind it and
/// relocates every address in it, so nothing may be elsewhere.
fn in_windows(m: &mut Machine, args: &[Vec<u8>], mut env: Vec<(String, Vec<u8>)>) -> Res<Vec<Edit>> {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let mut command = format!("\"{}\"", text(&args[0]));
    args[1..].iter().for_each(|a| command += &format!(" {}", quoted(&text(a))));
    let command = wide(&command);
    let len = command.len();
    if len > 0xfffc {
        return Err("a command line is limited to 32,766 characters".into());
    }
    env.sort_by_key(|e| e.0.to_uppercase());
    let mut block = vec![];
    for (n, v) in &env {
        block.extend(wide(&format!("{n}={}\0", text(v))))
    }
    block.extend([0, 0]);
    let mut v = vec![];
    let mut from = 0x1000_0000;
    for (w, old, slot) in parameters(m) {
        let (c, e, n, head) = if w == 8 { (0x70, 0x80, 0x3f0, 0x448) } else { (0x40, 0x48, 0x290, 0x2c0) };
        let had = crate::expr::peek_n(&mut m.cpu, old + 4, 4).unwrap_or(0).min(1 << 20) as usize;
        let mut b = vec![0; had];
        if had < head || m.cpu.peek(old, &mut b) < had {
            return Err("the process parameters cannot be read".into());
        }
        let size = (had + command.len() + block.len() + 64) as u64;
        let top = if w == 4 { 0x7000_0000 } else { 0x7000_0000_0000 };
        let at = m
            .cpu
            .mem
            .find_free(from, top, size.next_multiple_of(0x1000), 0x10000)
            .ok_or("no room for the new arguments")?;
        from = at + size.next_multiple_of(0x10000);
        let word = w as usize;
        for k in (0..head).step_by(word) {
            let x = crate::expr::num(&b[k..k + word]);
            if (old..old + had as u64).contains(&x) {
                b[k..k + word].copy_from_slice(&(x - old + at).to_le_bytes()[..word])
            }
        }
        let mut put = |k: usize, x: &[u8]| b[k..k + x.len()].copy_from_slice(x);
        let near = had.next_multiple_of(16);
        let behind = (near + len + 2).next_multiple_of(16);
        put(0, &(behind as u32).to_le_bytes());
        put(4, &(behind as u32).to_le_bytes());
        put(c, &[(len as u16).to_le_bytes(), (len as u16 + 2).to_le_bytes()].concat());
        put(c + word, &(at + near as u64).to_le_bytes()[..word]);
        put(e, &(at + behind as u64).to_le_bytes()[..word]);
        put(n, &(block.len() as u64).to_le_bytes()[..word]);
        b.resize(near, 0);
        b.extend(&command);
        b.resize(behind, 0);
        b.extend(&block);
        v.push(Edit::Map(at, size.next_multiple_of(0x1000), R | W));
        v.push(Edit::Mem(at, b));
        v.push(Edit::Mem(slot, at.to_le_bytes()[..word].to_vec()))
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};
    use crate::session::Session;
    use serde_json::json;

    /// A program for Linux that only ends.
    fn started(arg: &str, var: &str) -> (Engine, Session) {
        let mut b = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
        let mut put = |v: u64, w: usize| b.extend(&v.to_le_bytes()[..w]);
        [(2, 2), (62, 2), (1, 4), (0x40_0078, 8), (64, 8), (0, 8), (0, 4)].iter().for_each(|x| put(x.0, x.1));
        [64, 56, 1, 64, 0, 0].iter().for_each(|v| put(*v, 2));
        [(1, 4), (5, 4), (0, 8), (0x40_0000, 8), (0x40_0000, 8)].iter().for_each(|x| put(x.0, x.1));
        [126, 126, 0x1000].iter().for_each(|v| put(*v, 8));
        // xor edi, edi; mov al, 60; syscall
        b.extend([0x31, 0xff, 0xb0, 60, 0x0f, 0x05]);
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"file": {"name": "tiny"}, "args": [arg, "last"], "env": [format!("OWN={var}")]});
        let s = crate::open::open(&e, "s1", &a, b).unwrap().0;
        (e, s)
    }

    #[test]
    fn changed_arguments_lie_where_the_system_puts_them() {
        let told = |s: &mut Session| {
            let sp = s.m.cpu.regs.sp();
            let Os::Linux(k) = &s.m.sys.os else { unreachable!() };
            let p = k.procs.values().next().unwrap();
            let known = (p.stack, p.arg_at, p.auxv.clone());
            let mut b = vec![0; 1 << 16];
            let n = s.m.cpu.peek(sp, &mut b);
            b.truncate(n);
            (sp, known, b)
        };
        for (arg, var) in [("12345678", "old"), ("1", ""), ("a much longer text for the program", "and one more here")]
        {
            let (_e, mut s) = started("87654321", "old");
            let text = |t: &str| Val::Bytes(t.as_bytes().to_vec());
            let list = [(Spot::Args(Some(1)), text(arg)), (Spot::Env("OWN".into()), text(var))];
            let all: Vec<_> = list.iter().map(|(at, v)| (at, Some(v))).collect();
            for e in begin(&mut s.m, &all).unwrap() {
                crate::timeline::change(&mut s.m, &e).unwrap()
            }
            assert!(told(&mut s) == told(&mut started(arg, var).1), "{arg} {var}")
        }
    }
}
