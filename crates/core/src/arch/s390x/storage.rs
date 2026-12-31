//! Instructions on memory ranges: moves, comparisons, searches and translations.
//!
//! The interruptible ones either process a part and set condition code 3, or keep their progress in
//! registers, so they can resume after a page fault in the middle.

use super::*;

/// Limit per execution for instructions whose unit of work is chosen by the processor.
const PART: u64 = 0x2000;

fn room(at: u64) -> u64 {
    4096 - (at & 4095)
}

fn say(c: &mut Cpu, cc: u64) -> Res {
    set_cc(&mut c.regs, cc);
    Ok(())
}

fn ss_imm(i: I) -> i64 {
    (i.b(0, 8) | i.b(8, 8) << 8 | i.b(20, 12) << 16) as i64 | (i.b(36, 12) as i64) << 28
}

struct Ss {
    op: u8,
    len: u8,
    to: u64,
    from: u64,
}

fn ss_of(c: &Cpu, o: &Op) -> Ss {
    let v = o.imm;
    Ss { op: v as u8, len: (v >> 8) as u8, to: place(c, o.a, v >> 16 & 0xfff), from: place(c, o.b, v >> 28 & 0xfff) }
}

pub unsafe fn ss_op(c: &mut Cpu, o: &Op) -> bool {
    let s = ss_of(c, o);
    let r = short_op(c, &s);
    end(c, r)
}

fn short_op(c: &mut Cpu, s: &Ss) -> Res {
    let n = s.len as usize + 1;
    let (mut x, mut y) = ([0u8; 256], [0u8; 256]);
    let (x, y) = (&mut x[..n], &mut y[..n]);
    // from here on the source overlaps bytes already written by this instruction
    let k = s.to.wrapping_sub(s.from);
    let k = if k == 0 || k >= n as u64 { n } else { k as usize };
    match s.op {
        0xd2 => {
            c.read(s.from, y)?;
            for i in k..n {
                y[i] = y[i - k]
            }
            c.write(s.to, y)
        }
        0xe8 => {
            c.read(s.from.wrapping_sub(n as u64 - 1), y)?;
            y.reverse();
            c.write(s.to, y)
        }
        0xd5 => {
            // bytes after the first difference may be unmapped
            if c.read(s.to, x).is_err() || c.read(s.from, y).is_err() {
                for i in 0..n {
                    c.read(s.to.wrapping_add(i as u64), &mut x[i..i + 1])?;
                    c.read(s.from.wrapping_add(i as u64), &mut y[i..i + 1])?;
                    if x[i] != y[i] {
                        break;
                    }
                }
            }
            say(c, order(x, y))
        }
        0xdc => {
            c.read(s.to, x)?;
            for i in 0..n {
                let at = s.from.wrapping_add(x[i] as u64) & mask_of(c);
                // the translation may overwrite its own table
                let own = at.wrapping_sub(s.to) as usize;
                x[i] = if own < i { x[own] } else { read_num(c, at, 1)? as u8 }
            }
            c.write(s.to, x)
        }
        _ => {
            c.read(s.from, y)?;
            c.read(s.to, x)?;
            let mut any = 0;
            for i in 0..n {
                let b = if i >= k { x[i - k] } else { y[i] };
                x[i] = match s.op {
                    0xd1 => x[i] & 0xf0 | b & 15,
                    0xd3 => x[i] & 15 | b & 0xf0,
                    0xd4 => x[i] & b,
                    0xd6 => x[i] | b,
                    _ => x[i] ^ b,
                };
                any |= x[i]
            }
            c.write(s.to, x)?;
            if s.op != 0xd1 && s.op != 0xd3 {
                say(c, (any != 0) as u64)?
            }
            Ok(())
        }
    }
}

fn order(x: &[u8], y: &[u8]) -> u64 {
    match x.cmp(y) {
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Less => 1,
        std::cmp::Ordering::Greater => 2,
    }
}

pub unsafe fn translate_test(c: &mut Cpu, o: &Op) -> bool {
    let s = ss_of(c, o);
    let r = first_marked(c, &s);
    end(c, r)
}

fn first_marked(c: &mut Cpu, s: &Ss) -> Res {
    let (n, back) = (s.len as u64, s.op == 0xd0);
    for i in 0..=n {
        let at = if back { s.to.wrapping_sub(i) } else { s.to.wrapping_add(i) } & mask_of(c);
        let b = read_num(c, at, 1)?;
        let f = read_num(c, s.from.wrapping_add(b) & mask_of(c), 1)?;
        if f == 0 {
            continue;
        }
        let m = mask_of(c);
        let keep = if m == 0x7fff_ffff { 0xffff_ffff } else { m };
        let r = &mut c.regs.r;
        r[1] = r[1] & !keep | at;
        r[2] = r[2] & !255 | f;
        return say(c, if i == n { 2 } else { 1 });
    }
    say(c, 0)
}

pub unsafe fn move_other(c: &mut Cpu, o: &Op) -> bool {
    let (to, from) = (address(c, o.a), address(c, o.b));
    let r = match o.imm {
        0 => move_back(c, to, from),
        _ => move_page(c, to, from),
    };
    end(c, r)
}

fn move_back(c: &mut Cpu, to: u64, from: u64) -> Res {
    let n = c.regs.r[0] as u8 as usize + 1;
    let mut y = [0; 256];
    c.read(from, &mut y[..n])?;
    let k = from.wrapping_sub(to);
    if k != 0 && k < n as u64 {
        for i in (0..n - k as usize).rev() {
            y[i] = y[i + k as usize]
        }
    }
    c.write(to, &y[..n])
}

fn move_page(c: &mut Cpu, to: u64, from: u64) -> Res {
    let r0 = c.regs.r[0];
    if r0 & 0xf000 != 0 || r0 & 0xc00 == 0xc00 {
        return Err(SPEC);
    }
    let mut b = [0; 4096];
    c.read(from & !4095, &mut b)?;
    c.write(to & !4095, &b)?;
    say(c, 0)
}

pub unsafe fn multiple(c: &mut Cpu, o: &Op) -> bool {
    let r = many(c, o.d, o.b, address(c, o.a), o.imm);
    end(c, r)
}

fn many(c: &mut Cpu, first: u8, last: u8, at: u64, how: i64) -> Res {
    let n = (last.wrapping_sub(first) & 15) as usize + 1;
    if how >= 4 && at & 3 != 0 {
        return Err(SPEC);
    }
    let sz = if how == 1 { 8 } else { 4 };
    let mut b = [0; 128];
    let which = |i: usize| (first as usize + i) & 15;
    c.row_of(sz);
    if how == 3 || how == 5 {
        for i in 0..n {
            let v = if how == 3 { (c.regs.r[which(i)] >> 32) as u32 } else { c.regs.r[AR as usize + which(i)] as u32 };
            b[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes())
        }
        return c.write(at, &b[..4 * n]);
    }
    c.read(at, &mut b[..sz * n])?;
    for i in 0..n {
        let v = number(&b[sz * i..sz * (i + 1)]);
        let r = &mut c.regs.r;
        match how {
            0 => put_low(&mut r[which(i)], v as u32),
            1 => r[which(i)] = v,
            2 => r[which(i)] = r[which(i)] & 0xffff_ffff | v << 32,
            _ => r[AR as usize + which(i)] = v,
        }
    }
    Ok(())
}

pub unsafe fn load_apart(c: &mut Cpu, o: &Op) -> bool {
    let (hi, lo) = (address(c, T0), address(c, T0 + 1));
    let n = (o.b.wrapping_sub(o.a) & 15) as usize + 1;
    let (mut x, mut y) = ([0; 64], [0; 64]);
    if let Err(f) = c.read(hi, &mut x[..4 * n]).and_then(|_| c.read(lo, &mut y[..4 * n])) {
        return fail(c, f);
    }
    for i in 0..n {
        let at = 4 * i..4 * i + 4;
        c.regs.r[(o.a as usize + i) & 15] = number(&x[at.clone()]) << 32 | number(&y[at])
    }
    end(c, Ok(()))
}

pub unsafe fn move_long(c: &mut Cpu, o: &Op) -> bool {
    let r = long_move(c, o.d, o.a, o.b, o.imm);
    end(c, r)
}

fn lengths(c: &Cpu, r1: u8, r2: u8, how: i64) -> (u64, u64) {
    match how {
        0 => (c.regs.r[r1 as usize + 1] & 0xff_ffff, c.regs.r[r2 as usize + 1] & 0xff_ffff),
        _ => (length(c, r1 + 1), length(c, r2 + 1)),
    }
}

fn put_lengths(c: &mut Cpu, r1: u8, r2: u8, how: i64, (a, b): (u64, u64)) {
    for (r, v) in [(r1, a), (r2, b)] {
        if how == 0 {
            let d = &mut c.regs.r[r as usize + 1];
            *d = *d & !0xff_ffff | v
        } else {
            put_length(c, r + 1, v)
        }
    }
}

fn filling(c: &Cpu, r2: u8, at: u8, how: i64) -> [u8; 2] {
    match how {
        0 => [(c.regs.r[r2 as usize + 1] >> 24) as u8; 2],
        1 => [c.regs.r[at as usize] as u8; 2],
        _ => (c.regs.r[at as usize] as u16).to_be_bytes(),
    }
}

fn long_move(c: &mut Cpu, r1: u8, r2: u8, at: u8, how: i64) -> Res {
    let pad = filling(c, r2, at, how);
    let (mut n1, mut n2) = lengths(c, r1, r2, how);
    if how == 2 && (n1 | n2) & 1 != 0 {
        return Err(SPEC);
    }
    let cc = order(&n1.to_be_bytes(), &n2.to_be_bytes());
    let (mut to, mut from) = (address(c, r1), address(c, r2));
    if how == 0 && n1 != 0 && n2 != 0 {
        let far = to.wrapping_sub(from) & mask_of(c);
        if far != 0 && far < n1.min(n2) {
            put_address(c, r1, to);
            put_address(c, r2, from);
            return say(c, 3);
        }
    }
    let mut done = false;
    let mut b = [0u8; 4096];
    loop {
        put_address(c, r1, to);
        put_address(c, r2, from);
        put_lengths(c, r1, r2, how, (n1, n2));
        if n1 == 0 {
            return say(c, cc);
        }
        if how != 0 && done {
            return say(c, 3);
        }
        let mut n = n1.min(room(to));
        if n2 != 0 {
            n = n.min(n2).min(room(from))
        }
        if how == 2 {
            n = (n & !1).max(2)
        }
        if n2 != 0 {
            c.read(from, &mut b[..n as usize])?;
            (from, n2) = (from.wrapping_add(n) & mask_of(c), n2 - n)
        } else {
            for (i, b) in b[..n as usize].iter_mut().enumerate() {
                *b = pad[i & 1]
            }
        }
        c.write(to, &b[..n as usize])?;
        (to, n1, done) = (to.wrapping_add(n) & mask_of(c), n1 - n, true)
    }
}

pub unsafe fn compare_long(c: &mut Cpu, o: &Op) -> bool {
    let r = long_compare(c, o.d, o.a, o.b, o.imm);
    end(c, r)
}

fn long_compare(c: &mut Cpu, r1: u8, r2: u8, at: u8, how: i64) -> Res {
    let pad = filling(c, r2, at, how);
    let (mut n1, mut n2) = lengths(c, r1, r2, how);
    if how == 2 && (n1 | n2) & 1 != 0 {
        return Err(SPEC);
    }
    let (mut a1, mut a2) = (address(c, r1), address(c, r2));
    let mut done = 0;
    let (mut x, mut y) = ([0u8; 512], [0u8; 512]);
    loop {
        put_address(c, r1, a1);
        put_address(c, r2, a2);
        put_lengths(c, r1, r2, how, (n1, n2));
        if n1 | n2 == 0 {
            return say(c, 0);
        }
        let most = if how == 2 { PART / 2 } else { PART };
        if how != 0 && done >= most {
            return say(c, 3);
        }
        let mut n = if how != 0 { 512.min(most - done) } else { 512 };
        for (at, len) in [(a1, n1), (a2, n2)] {
            if len != 0 {
                n = n.min(len).min(room(at))
            }
        }
        let m = if n == 1 && how == 2 { 2 } else { n as usize & if how == 2 { !1 } else { !0 } };
        for (b, at, len) in [(&mut x, a1, n1), (&mut y, a2, n2)] {
            if len != 0 {
                c.read(at, &mut b[..m])?
            } else {
                for (i, b) in b[..m].iter_mut().enumerate() {
                    *b = pad[i & 1]
                }
            }
        }
        let same = x[..m].iter().zip(&y[..m]).take_while(|(x, y)| x == y).count();
        let same = if how == 2 { same & !1 } else { same };
        for (at, len) in [(&mut a1, &mut n1), (&mut a2, &mut n2)] {
            if *len != 0 {
                (*at, *len) = (at.wrapping_add(same as u64) & mask_of(c), *len - same as u64)
            }
        }
        if same < m {
            put_address(c, r1, a1);
            put_address(c, r2, a2);
            put_lengths(c, r1, r2, how, (n1, n2));
            return say(c, order(&x[same..m], &y[same..m]));
        }
        done += m as u64
    }
}

fn last_char(c: &Cpu, wide: bool) -> Res<u64> {
    let v = c.regs.r[0] as u32 as u64;
    if v >> if wide { 16 } else { 8 } != 0 {
        Err(SPEC)
    } else {
        Ok(v)
    }
}

pub unsafe fn string_move(c: &mut Cpu, o: &Op) -> bool {
    let r = text_move(c, o.d, o.a);
    end(c, r)
}

fn text_move(c: &mut Cpu, r1: u8, r2: u8) -> Res {
    let last = last_char(c, false)? as u8;
    let (to, from) = (address(c, r1), address(c, r2));
    let n = room(to).min(room(from)) as usize;
    let mut b = [0; 4096];
    c.read(from, &mut b[..n])?;
    match b[..n].iter().position(|b| *b == last) {
        Some(i) => {
            c.write(to, &b[..=i])?;
            put_address(c, r1, to.wrapping_add(i as u64));
            say(c, 1)
        }
        None => {
            c.write(to, &b[..n])?;
            put_address(c, r1, to.wrapping_add(n as u64));
            put_address(c, r2, from.wrapping_add(n as u64));
            say(c, 3)
        }
    }
}

pub unsafe fn string_compare(c: &mut Cpu, o: &Op) -> bool {
    let r = text_compare(c, o.d, o.a);
    end(c, r)
}

fn text_compare(c: &mut Cpu, r1: u8, r2: u8) -> Res {
    let last = last_char(c, false)? as u8;
    let (a, b) = (address(c, r1), address(c, r2));
    let (mut x, mut y) = ([0; 512], [0; 512]);
    let mut done = 0;
    while done < PART {
        let (a, b) = (a.wrapping_add(done) & mask_of(c), b.wrapping_add(done) & mask_of(c));
        let n = room(a).min(room(b)).min(512).min(PART - done) as usize;
        c.read(a, &mut x[..n])?;
        c.read(b, &mut y[..n])?;
        if let Some(i) = (0..n).find(|i| x[*i] != y[*i] || x[*i] == last) {
            if x[i] == y[i] {
                return say(c, 0);
            }
            put_address(c, r1, a.wrapping_add(i as u64));
            put_address(c, r2, b.wrapping_add(i as u64));
            let less = x[i] == last || y[i] != last && x[i] < y[i];
            return say(c, if less { 1 } else { 2 });
        }
        done += n as u64
    }
    put_address(c, r1, a.wrapping_add(done));
    put_address(c, r2, b.wrapping_add(done));
    say(c, 3)
}

pub unsafe fn search(c: &mut Cpu, o: &Op) -> bool {
    let r = text_search(c, o.d, o.a, o.imm == 1);
    end(c, r)
}

fn text_search(c: &mut Cpu, r1: u8, r2: u8, wide: bool) -> Res {
    let want = last_char(c, wide)?;
    let (stop, mut at) = (address(c, r1), address(c, r2));
    let n = if wide { 2 } else { 1 };
    let stop = if wide { stop & !1 | at & 1 } else { stop };
    for _ in 0..PART / n {
        if at == stop {
            return say(c, 2);
        }
        if read_num(c, at, n as usize)? == want {
            put_address(c, r1, at);
            return say(c, 1);
        }
        at = at.wrapping_add(n) & mask_of(c)
    }
    put_address(c, r2, at);
    say(c, 3)
}

pub unsafe fn checksum(c: &mut Cpu, o: &Op) -> bool {
    let r = sum(c, o.d, o.a);
    end(c, r)
}

fn sum(c: &mut Cpu, r1: u8, r2: u8) -> Res {
    let (at, len) = (address(c, r2), length(c, r2 + 1));
    let n = len.min(PART) as usize;
    let mut b = [0; PART as usize];
    c.read(at, &mut b[..n])?;
    let mut s = c.regs.r[r1 as usize] as u32 as u64;
    for w in b[..n].chunks(4) {
        let mut v = [0; 4];
        v[..w.len()].copy_from_slice(w);
        s += u32::from_be_bytes(v) as u64
    }
    while s >> 32 != 0 {
        s = (s >> 32) + (s & 0xffff_ffff)
    }
    put_low(&mut c.regs.r[r1 as usize], s as u32);
    put_address(c, r2, at.wrapping_add(n as u64));
    put_length(c, r2 + 1, len - n as u64);
    say(c, if len > n as u64 { 3 } else { 0 })
}

pub unsafe fn translate_ext(c: &mut Cpu, o: &Op) -> bool {
    let r = translate(c, o.d, o.a);
    end(c, r)
}

fn translate(c: &mut Cpu, r1: u8, r2: u8) -> Res {
    let stop = c.regs.r[0] as u8;
    let (at, len, table) = (address(c, r1), length(c, r1 + 1), address(c, r2));
    let mut n = len.min(PART) as usize;
    if n as u64 > room(at) {
        n = if c.probe_write(at, n).is_ok() { n } else { room(at) as usize }
    }
    if at < table.wrapping_add(256) && table < at.wrapping_add(n as u64) {
        return translate_itself(c, r1, table, n);
    }
    let mut b = [0; PART as usize];
    c.read(at, &mut b[..n])?;
    let found = b[..n].iter().position(|b| *b == stop);
    let done = found.unwrap_or(n);
    for b in &mut b[..done] {
        *b = read_num(c, table.wrapping_add(*b as u64) & mask_of(c), 1)? as u8
    }
    if done != 0 {
        c.write(at, &b[..done])?
    }
    put_address(c, r1, at.wrapping_add(done as u64));
    put_length(c, r1 + 1, len - done as u64);
    say(
        c,
        if found.is_some() {
            1
        } else if len == n as u64 {
            0
        } else {
            3
        },
    )
}

fn translate_itself(c: &mut Cpu, r1: u8, table: u64, n: usize) -> Res {
    let stop = c.regs.r[0] & 255;
    for _ in 0..n {
        let (at, len) = (address(c, r1), length(c, r1 + 1));
        let b = read_num(c, at, 1)?;
        if b == stop {
            return say(c, 1);
        }
        let v = read_num(c, table.wrapping_add(b) & mask_of(c), 1)?;
        write_num(c, at, v, 1)?;
        put_address(c, r1, at.wrapping_add(1));
        put_length(c, r1 + 1, len - 1);
    }
    let left = length(c, r1 + 1);
    say(c, if left == 0 { 0 } else { 3 })
}

pub unsafe fn translate_two(c: &mut Cpu, o: &Op) -> bool {
    let r = translate_wide(c, o.d, o.a, o.imm as u32 & 3, o.imm & 4 != 0);
    end(c, r)
}

fn translate_wide(c: &mut Cpu, r1: u8, r2: u8, how: u32, all: bool) -> Res {
    let (from_size, to_size) = (if how < 2 { 2 } else { 1 }, if how & 1 == 0 { 2 } else { 1 });
    let (mut to, mut len, mut from) = (address(c, r1), length(c, r1 + 1), address(c, r2));
    if from_size == 2 && len & 1 != 0 {
        return Err(SPEC);
    }
    let table = address(c, 1) & !7;
    let stop = c.regs.r[0] & if to_size == 2 { 0xffff } else { 0xff };
    let mut cc = 3;
    let mut r = Ok(());
    for _ in 0..PART {
        if len == 0 {
            cc = 0;
            break;
        }
        let one = |c: &mut Cpu| {
            let ch = read_num(c, from, from_size as usize)?;
            let v = read_num(c, table.wrapping_add(ch * to_size) & mask_of(c), to_size as usize)?;
            if v == stop && !all {
                return Ok(true);
            }
            write_num(c, to, v, to_size as usize)?;
            Ok(false)
        };
        match one(c) {
            Ok(true) => {
                cc = 1;
                break;
            }
            Ok(false) => {}
            Err(f) => {
                r = Err(f);
                break;
            }
        }
        to = to.wrapping_add(to_size) & mask_of(c);
        from = from.wrapping_add(from_size) & mask_of(c);
        len -= from_size
    }
    put_address(c, r1, to);
    put_address(c, r2, from);
    put_length(c, r1 + 1, len);
    r.and_then(|_| say(c, cc))
}

pub unsafe fn translate_find(c: &mut Cpu, o: &Op) -> bool {
    let r = find_marked(c, o.d, o.a, o.imm as u32);
    end(c, r)
}

fn find_marked(c: &mut Cpu, r1: u8, r2: u8, how: u32) -> Res {
    let (size, entry) = (if how & 8 != 0 { 2u64 } else { 1 }, if how & 4 != 0 { 2u64 } else { 1 });
    let (mut at, mut len, table) = (address(c, r1), length(c, r1 + 1), address(c, 1) & !7);
    if size == 2 && len & 1 != 0 {
        return Err(SPEC);
    }
    let mut found = 0;
    let mut cc = 3;
    for _ in 0..PART / size {
        if len == 0 {
            cc = 0;
            break;
        }
        let ch = read_num(c, at, size as usize)?;
        if how & 2 == 0 || ch < 256 {
            found = read_num(c, table.wrapping_add(ch * entry) & mask_of(c), entry as usize)?
        }
        if found != 0 {
            cc = 1;
            break;
        }
        at = if how & 16 != 0 { at.wrapping_sub(size) } else { at.wrapping_add(size) } & mask_of(c);
        len -= size
    }
    put_address(c, r1, at);
    put_length(c, r1 + 1, len);
    put_length(c, r2, found);
    say(c, cc)
}

fn char_from(c: &mut Cpu, at: u64, len: u64, form: u32, strict: bool) -> Res<Result<(u32, u64), u64>> {
    let mut b = [0; 4];
    let first = if form == 8 { 1 } else { form as u64 / 8 };
    if len < first {
        return Ok(Err(0));
    }
    c.read(at, &mut b[..first as usize])?;
    if form == 32 {
        let v = u32::from_be_bytes(b);
        return Ok(if v > 0x10_ffff || (0xd800..0xdc00).contains(&v) { Err(2) } else { Ok((v, 4)) });
    }
    if form == 16 {
        let v = (b[0] as u32) << 8 | b[1] as u32;
        if v & 0xfc00 != 0xd800 {
            return Ok(Ok((v, 2)));
        }
        if len < 4 {
            return Ok(Err(0));
        }
        c.read(at.wrapping_add(2), &mut b[..2])?;
        let low = (b[0] as u32) << 8 | b[1] as u32;
        if strict && low & 0xfc00 != 0xdc00 {
            return Ok(Err(2));
        }
        return Ok(Ok((((v & 0x3ff) << 10 | low & 0x3ff) + 0x1_0000, 4)));
    }
    let n = match b[0] {
        0..=0x7f => return Ok(Ok((b[0] as u32, 1))),
        0x80..=0xbf => return Ok(Err(2)),
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => return Ok(Err(2)),
    };
    if strict && matches!(b[0], 0xc0 | 0xc1 | 0xf5..) {
        return Ok(Err(2));
    }
    if len < n {
        return Ok(Err(0));
    }
    c.read(at, &mut b[..n as usize])?;
    let mut v = b[0] as u32 & (0x7f >> n);
    for b in &b[1..n as usize] {
        if strict && b & 0xc0 != 0x80 {
            return Ok(Err(2));
        }
        v = v << 6 | *b as u32 & 0x3f
    }
    let wrong = match n {
        3 => v < 0x800 || (0xd800..0xe000).contains(&v),
        4 => !(0x1_0000..0x11_0000).contains(&v),
        _ => false,
    };
    Ok(if strict && wrong { Err(2) } else { Ok((v, n)) })
}

fn char_to(v: u32, form: u32) -> ([u8; 4], usize) {
    let mut b = [0; 4];
    let n = match form {
        32 => {
            b = v.to_be_bytes();
            4
        }
        16 if v < 0x1_0000 => {
            b[..2].copy_from_slice(&(v as u16).to_be_bytes());
            2
        }
        16 => {
            let w = v.wrapping_sub(0x1_0000);
            b[..2].copy_from_slice(&(0xd800 | (w >> 10) as u16 & 0x3ff).to_be_bytes());
            b[2..].copy_from_slice(&(0xdc00 | w as u16 & 0x3ff).to_be_bytes());
            4
        }
        _ => {
            let n = match v {
                0..=0x7f => 1,
                0x80..=0x7ff => 2,
                0x800..=0xffff => 3,
                _ => 4,
            };
            for i in 0..n {
                b[i] = 0x80 | (v >> (6 * (n - 1 - i))) as u8 & 0x3f
            }
            match n {
                1 => b[0] = v as u8,
                n => b[0] = (0xf00u32 >> n) as u8 | (v >> (6 * (n - 1))) as u8,
            }
            n
        }
    };
    (b, n)
}

pub unsafe fn unicode(c: &mut Cpu, o: &Op) -> bool {
    let r = reform(c, o.d, o.a, o.imm as u32);
    end(c, r)
}

fn reform(c: &mut Cpu, r1: u8, r2: u8, how: u32) -> Res {
    let (from_form, to_form, strict) = (how >> 8 & 63, how >> 16, how & 1 != 0);
    let (mut to, mut free, mut from, mut len) = (address(c, r1), length(c, r1 + 1), address(c, r2), length(c, r2 + 1));
    let mut cc = 3;
    let mut r = Ok(());
    for _ in 0..256 {
        let one = |c: &mut Cpu| -> Res<Result<(u64, u64), u64>> {
            let (v, n) = match char_from(c, from, len, from_form, strict)? {
                Ok(v) => v,
                Err(cc) => return Ok(Err(cc)),
            };
            let (b, m) = char_to(v, to_form);
            if (m as u64) > free {
                return Ok(Err(1));
            }
            c.write(to, &b[..m])?;
            Ok(Ok((n, m as u64)))
        };
        match one(c) {
            Ok(Ok((n, m))) => {
                (from, len) = (from.wrapping_add(n) & mask_of(c), len - n);
                (to, free) = (to.wrapping_add(m) & mask_of(c), free - m)
            }
            Ok(Err(n)) => {
                cc = n;
                break;
            }
            Err(f) => {
                r = Err(f);
                break;
            }
        }
    }
    put_address(c, r1, to);
    put_length(c, r1 + 1, free);
    put_address(c, r2, from);
    put_length(c, r2 + 1, len);
    r.and_then(|_| say(c, cc))
}

pub unsafe fn pair_swap(c: &mut Cpu, o: &Op) -> bool {
    let at = address(c, o.a);
    let r = (|| {
        let old = [read_num(c, at, 8)?, read_num(c, at.wrapping_add(8), 8)?];
        let same = old == [c.regs.r[o.d as usize], c.regs.r[o.d as usize + 1]];
        let new = if same { [c.regs.r[o.b as usize], c.regs.r[o.b as usize + 1]] } else { old };
        let mut b = [0; 16];
        b[..8].copy_from_slice(&new[0].to_be_bytes());
        b[8..].copy_from_slice(&new[1].to_be_bytes());
        c.write(at, &b)?;
        (c.regs.r[o.d as usize], c.regs.r[o.d as usize + 1]) = (old[0], old[1]);
        say(c, !same as u64)
    })();
    end(c, r)
}

pub unsafe fn swap_store(c: &mut Cpu, o: &Op) -> bool {
    let r = swap_and_store(c, o.d as usize, address(c, o.a), address(c, o.b));
    end(c, r)
}

fn swap_and_store(c: &mut Cpu, r3: usize, a: u64, b: u64) -> Res {
    let (fc, sc) = (c.regs.r[0] as u8, (c.regs.r[0] >> 8) as u8);
    let list = address(c, 1);
    if fc > 2 || sc > 4 || list & 15 != 0 || fc == 2 && r3 & 1 != 0 {
        return Err(SPEC);
    }
    let (n, m) = (4usize << fc, 1usize << sc);
    if a & (n as u64 - 1) != 0 || b & (m as u64 - 1) != 0 {
        return Err(SPEC);
    }
    let mut new = [0; 32];
    c.read(list, &mut new)?;
    let mut old = [0; 16];
    c.read(a, &mut old[..n])?;
    let mut want = [0; 16];
    let r = c.regs.r;
    match n {
        4 => want[..4].copy_from_slice(&(r[r3] as u32).to_be_bytes()),
        n => {
            want[..8].copy_from_slice(&r[r3].to_be_bytes());
            if n == 16 {
                want[8..].copy_from_slice(&r[r3 + 1].to_be_bytes())
            }
        }
    }
    if want[..n] == old[..n] {
        c.probe_write(a, n)?;
        c.write(b, &new[16..16 + m])?;
        c.write(a, &new[..n])?;
        return say(c, 0);
    }
    c.probe_write(a, n)?;
    match n {
        4 => put_low(&mut c.regs.r[r3], number(&old[..4]) as u32),
        n => {
            c.regs.r[r3] = number(&old[..8]);
            if n == 16 {
                c.regs.r[r3 + 1] = number(&old[8..])
            }
        }
    }
    say(c, 1)
}

/// The message security assist only answers the query function, and reports that no other function
/// is available.
pub unsafe fn cipher(c: &mut Cpu, o: &Op) -> bool {
    if c.regs.r[0] & 0x7f != 0 {
        return fail(c, SPEC);
    }
    let at = address(c, 1);
    let mut b = [0; 16];
    b[0] = o.imm as u8;
    let r = c.write(at, &b).and_then(|_| say(c, 0));
    end(c, r)
}

fn ss_operation(i: I, f: F) -> Op {
    let mut o = Op::new(K::Big, 8, ZERO, zr(i.b(16, 4)), zr(i.b(32, 4)));
    (o.v, o.c, o.imm) = (f.number(), ZERO, ss_imm(i));
    o
}

pub(super) fn quick(i: I) -> Option<Op> {
    match i.b(0, 8) {
        0xd1..=0xd7 | 0xdc => Some(ss_operation(i, F::ss_op)),
        _ => None,
    }
}

pub(super) fn storage(l: &mut Lifter, i: I) -> Done {
    let op = i.b(0, 8);
    let n = i.b(8, 8) + 1;
    match op {
        0xd2 | 0xd5 | 0xd7 if n.is_power_of_two() && n <= 8 && inline(l, i, n as u8) => {}
        0xd1..=0xd7 | 0xdc | 0xe8 => {
            l.push(ss_operation(i, F::ss_op));
        }
        0xd0 | 0xdd => {
            l.push(ss_operation(i, F::translate_test));
        }
        0xef => {
            let (a, b) = (l.rs(i), l.second(i));
            l.op(K::Lea, 8, T0, a.a, a.b).imm = a.imm;
            l.op(K::Lea, 8, T0 + 1, b.a, b.b).imm = b.imm;
            return big(l, F::load_apart, ZERO, i.r1(), i.r2(), 0);
        }
        0xe5 => {
            if i.b(8, 8) != 0x0a {
                return match i.b(8, 8) {
                    0x01 => system(l, i),
                    0x00 | 0x02 | 0x0e | 0x0f | 0x60 | 0x61 => Done::NoRule,
                    _ => invalid(l),
                };
            }
            let (a, b) = (l.rs(i), l.second(i));
            let (a, b) = (l.whole(a, TA), l.whole(b, TB));
            return big(l, F::move_other, ZERO, a, b, 0);
        }
        0xda | 0xdb => {
            let (a, b) = (l.rs(i), l.second(i));
            let (a, b) = (l.whole(a, TA), l.whole(b, TB));
            return call_control(l, i.b(8, 8) << 16 | op, ZERO, a, b);
        }
        0xd9 | 0xee => return Done::NoRule,
        0xd8 => return invalid(l),
        _ => return decimal(l, i),
    }
    Done::Next
}

fn inline(l: &mut Lifter, i: I, n: u8) -> bool {
    let op = i.b(0, 8);
    let (d1, d2) = (i.b(20, 12) as i64, i.b(36, 12) as i64);
    let same_base = i.b(16, 4) == i.b(32, 4);
    match op {
        0xd7 => {
            if !same_base || d1 != d2 {
                return false;
            }
            let e = l.rs(i);
            l.op(K::Store, n, ZERO, e.a, e.b).imm = e.imm;
            l.cc_const(0)
        }
        0xd2 => {
            // overlapping operands have to be copied byte by byte, since later bytes read what was
            // just written
            if n > 1 && (!same_base || d1 > d2 && d1 - d2 < n as i64) {
                return false;
            }
            let (a, b) = (l.rs(i), l.second(i));
            l.op(K::Load, n, T0, b.a, b.b).imm = b.imm;
            l.op(K::Store, n, T0, a.a, a.b).imm = a.imm;
        }
        _ => {
            let (a, b) = (l.rs(i), l.second(i));
            l.load_from(n, false, T5, a);
            l.load_from(n, false, T6, b);
            l.compare(false, n, T5, Val::R(T6))
        }
    }
    true
}

pub(super) fn storage_registers(l: &mut Lifter, i: I) -> Done {
    let (wide, op) = (i.b(0, 8) == 0xb9, i.b(8, 8));
    let (r1, r2, m3) = (i.b(24, 4) as u8, i.b(28, 4) as u8, i.b(16, 4));
    let pairs = (r1 | r2) & 1 != 0;
    let forms = |from: i64, to: i64| to << 16 | from << 8 | m3 as i64 & 1;
    if wide {
        return match op {
            0x90..=0x93 => {
                if r1 & 1 != 0 {
                    return spec(l);
                }
                big(l, F::translate_two, r1, r2, ZERO, (op & 3 | (m3 & 1) << 2) as i64)
            }
            0xb0..=0xb3 => {
                if pairs {
                    return spec(l);
                }
                big(
                    l,
                    F::unicode,
                    r1,
                    r2,
                    ZERO,
                    [forms(8, 32), forms(16, 32), forms(32, 8), forms(32, 16)][op as usize & 3],
                )
            }
            0xbe => big(l, F::search, r1, r2, ZERO, 1),
            _ => {
                if r1 & 1 != 0 {
                    return spec(l);
                }
                big(l, F::translate_find, r1, r2, ZERO, (m3 | if op == 0xbd { 16 } else { 0 }) as i64)
            }
        };
    }
    match op {
        0x41 => {
            if r2 & 1 != 0 {
                return spec(l);
            }
            big(l, F::checksum, r1, r2, ZERO, 0)
        }
        0x54 => big(l, F::move_other, ZERO, r1, r2, 1),
        0x55 => big(l, F::string_move, r1, r2, ZERO, 0),
        0x5d => big(l, F::string_compare, r1, r2, ZERO, 0),
        0x5e => big(l, F::search, r1, r2, ZERO, 0),
        0xa5 => {
            if r1 & 1 != 0 {
                return spec(l);
            }
            big(l, F::translate_ext, r1, r2, ZERO, 0)
        }
        _ => {
            if pairs {
                return spec(l);
            }
            big(l, F::unicode, r1, r2, ZERO, if op == 0xa6 { forms(16, 8) } else { forms(8, 16) })
        }
    }
}

pub(super) fn two_places(l: &mut Lifter, i: I) -> Done {
    let r3 = i.r1();
    let (a, b) = (l.rs(i), l.second(i));
    match i.r2() {
        2 => {
            let (a, b) = (l.whole(a, TA), l.whole(b, TB));
            big(l, F::swap_store, r3, a, b, 0)
        }
        4 | 5 => {
            if r3 & 1 != 0 {
                return spec(l);
            }
            let sz = if i.r2() == 4 { 4 } else { 8 };
            let (a, b) = (l.whole(a, TA), l.whole(b, TB));
            l.check_aligned(a, sz);
            l.check_aligned(b, sz);
            l.read(sz, false, T0, a, 0);
            l.read(sz, false, T5, b, 0);
            l.result(sz, r3, T0);
            l.result(sz, r3 + 1, T5);
            l.cc_const(0);
            Done::Next
        }
        1 => {
            let (a, b) = (l.whole(a, TA), l.whole(b, TB));
            big(l, F::control, r3, a, b, 0xc801)
        }
        0 => Done::NoRule,
        _ => invalid(l),
    }
}
