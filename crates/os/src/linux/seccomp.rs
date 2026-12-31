//! Seccomp filters: small BPF programs that decide about every system call.

use super::err::*;
use super::facts::Fact;
use super::order::{Order, Words};
use super::signal::Info;
use super::{no, ok, unknown, Call, Linux, Out, R};
use crate::event::Sure;
use crate::machine::Machine;
use pretend_keep::Keep;
use std::sync::Arc;

#[derive(Clone, Copy, Keep)]
struct Op {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[derive(Clone, Keep)]
pub struct Filter(Arc<[Op]>);

/// `MAX_INSNS_PER_PATH`. Each filter counts four extra instructions.
const MOST: usize = 32768;
const DATA: u32 = 64;

const ALLOW: u32 = 0x7fff_0000;
const KNOWN: [u32; 8] = [0x8000_0000, 0, 0x3_0000, 0x5_0000, 0x7fc0_0000, 0x7ff0_0000, 0x7ffc_0000, ALLOW];

fn valid(p: &[Op]) -> bool {
    let fine = p.iter().enumerate().all(|(i, o)| {
        let left = p.len() - i - 1;
        match o.code {
            0x20 => o.k < DATA && o.k & 3 == 0,
            0x80 | 0x81 | 0x00 | 0x01 | 0x07 | 0x87 | 0x06 | 0x16 => true,
            0x60 | 0x61 | 0x02 | 0x03 => o.k < 16,
            0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x3c | 0x54 | 0x5c | 0x44 | 0x4c | 0x6c | 0x7c | 0x84 | 0xa4
            | 0xac => true,
            0x34 => o.k != 0,
            0x64 | 0x74 => o.k < 32,
            0x05 => (o.k as usize) < left,
            0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d => (o.jt.max(o.jf) as usize) < left,
            _ => false,
        }
    });
    fine && matches!(p.last(), Some(Op { code: 0x06 | 0x16, .. }))
}

fn run(order: Order, p: &[Op], d: &[u8; DATA as usize]) -> u32 {
    let (mut a, mut x, mut mem) = (0u32, 0u32, [0u32; 16]);
    let mut i = 0;
    while let Some(o) = p.get(i) {
        i += 1;
        let v = if o.code & 8 != 0 { x } else { o.k };
        match o.code {
            0x20 => a = order.u32(&d[o.k as usize..]),
            0x80 => a = DATA,
            0x81 => x = DATA,
            0x00 => a = o.k,
            0x01 => x = o.k,
            0x60 => a = mem[o.k as usize],
            0x61 => x = mem[o.k as usize],
            0x02 => mem[o.k as usize] = a,
            0x03 => mem[o.k as usize] = x,
            0x07 => x = a,
            0x87 => a = x,
            0x04 | 0x0c => a = a.wrapping_add(v),
            0x14 | 0x1c => a = a.wrapping_sub(v),
            0x24 | 0x2c => a = a.wrapping_mul(v),
            0x34 | 0x3c => match a.checked_div(v) {
                Some(q) => a = q,
                None => return 0,
            },
            0x54 | 0x5c => a &= v,
            0x44 | 0x4c => a |= v,
            0x64 | 0x6c => a = a.checked_shl(v).unwrap_or(0),
            0x74 | 0x7c => a = a.checked_shr(v).unwrap_or(0),
            0x84 => a = a.wrapping_neg(),
            0xa4 | 0xac => a ^= v,
            0x05 => i += o.k as usize,
            0x06 => return o.k,
            0x16 => return a,
            _ => {
                let yes = match o.code & 0xf0 {
                    0x10 => a == v,
                    0x20 => a > v,
                    0x30 => a >= v,
                    _ => a & v != 0,
                };
                i += if yes { o.jt } else { o.jf } as usize
            }
        }
    }
    0
}

impl Linux {
    pub(super) fn filtered(&mut self, m: &mut Machine, c: &Call) -> Option<Out> {
        let o = Order::here(m);
        let t = self.task(m);
        if t.filters.is_empty() && !t.strict {
            return None;
        }
        if t.strict {
            if matches!(c.name, "read" | "write" | "exit" | "rt_sigreturn" | "sigreturn") {
                return None;
            }
            self.die(m, 9, format!("the call {} is forbidden in strict mode", c.name), None);
            return Some(Out::Set);
        }
        let list = t.filters.clone();
        if self.trace_passed(m) {
            return None;
        }
        let abi = c.abi(m);
        let arch = abi.audit;
        let mut d = [0u8; DATA as usize];
        d[..4].copy_from_slice(&o.of(c.nr));
        d[4..8].copy_from_slice(&o.of(arch));
        d[8..16].copy_from_slice(&o.of(m.cpu.regs.at()));
        for (i, a) in abi.call(m).1[..6].iter().enumerate() {
            d[16 + 8 * i..][..8].copy_from_slice(&o.of(*a))
        }
        // the strictest result wins, the newest filter runs first
        let mut r = ALLOW;
        for f in list.iter().rev() {
            let v = run(o, &f.0, &d);
            if ((v & 0xffff_0000) as i32) < (r & 0xffff_0000) as i32 {
                r = v
            }
        }
        let data = r & 0xffff;
        let what = r & 0xffff_0000;
        Some(match what {
            ALLOW | 0x7ffc_0000 => return None,
            0x5_0000 => match data.min(4095) {
                0 => Out::Ret(0),
                e => Out::Err(abi.facts().from(Fact::Errno, e) as i32),
            },
            0x3_0000 => {
                let info = Info {
                    sig: 31,
                    code: 1,
                    uid: data,
                    value: m.cpu.regs.at(),
                    more: [c.nr as u64, arch as u64],
                    ..Default::default()
                };
                self.force(m, info, "a filter of system calls");
                Out::Set
            }
            0x7ff0_0000 => match self.trace_filter(m, c, data) {
                Some(()) => Out::Set,
                None => Out::Err(ENOSYS),
            },
            0x7fc0_0000 => Out::Err(ENOSYS),
            _ => {
                let (pid, tid) = (m.pid(), m.tid());
                let alone = !m.sys.threads.iter().any(|t| t.pid == pid && !t.dead && t.id != tid);
                if what != 0 || alone {
                    self.die(m, 31, format!("the call {} is forbidden by a filter", c.name), None)
                } else {
                    self.end_thread(m, tid, 31)
                }
                Out::Set
            }
        })
    }

    pub(super) fn seccomp(&mut self, m: &mut Machine, op: u64, flags: u64, args: u64) -> R {
        match op as u32 {
            0 => {
                if flags != 0 || args != 0 || !self.task(m).filters.is_empty() {
                    return no(EINVAL);
                }
                self.task(m).strict = true;
                ok()
            }
            1 => self.add_filter(m, flags as u32, args),
            2 => {
                if flags != 0 {
                    return no(EINVAL);
                }
                let v = m.cpu.get_u32(args)?;
                if KNOWN.contains(&v) {
                    ok()
                } else {
                    no(EOPNOTSUPP)
                }
            }
            3 => {
                if flags != 0 {
                    return no(EINVAL);
                }
                m.cpu.write(args, &[80, 0, 24, 0, 64, 0])?;
                ok()
            }
            _ => no(EINVAL),
        }
    }

    fn add_filter(&mut self, m: &mut Machine, flags: u32, at: u64) -> R {
        let o = Order::here(m);
        if flags & !0x3f != 0 {
            return no(EINVAL);
        }
        let w = self.proc(m).bits as u64 / 8;
        let n = m.cpu.get_u16(at)? as usize;
        let from = m.cpu.get_n(at + w, w as usize)?;
        if n == 0 || n > 4096 {
            return no(EINVAL);
        }
        let b = m.cpu.read_vec(from, n * 8)?;
        let p: Arc<[Op]> =
            b.chunks_exact(8).map(|b| Op { code: o.u16(b), jt: b[2], jf: b[3], k: o.u32(&b[4..8]) }).collect();
        if !valid(&p) {
            return no(EINVAL);
        }
        let q = self.proc(m);
        if !q.no_new_privs && q.caps[0] >> 21 & 1 == 0 {
            return no(EACCES);
        }
        if self.task(m).strict {
            return no(EINVAL);
        }
        if flags & 8 != 0 {
            return unknown(
                "a filter that consults another program (SECCOMP_FILTER_FLAG_NEW_LISTENER) is not supported",
            );
        }
        if self.task(m).filters.iter().map(|f| f.0.len() + 4).sum::<usize>() + n > MOST {
            return no(ENOMEM);
        }
        Arc::make_mut(&mut self.task(m).filters).push(Filter(p));
        if flags & 1 != 0 {
            let (pid, all) = (m.pid(), self.task(m).filters.clone());
            self.tasks.values_mut().filter(|t| t.pid == pid).for_each(|t| t.filters = all.clone())
        }
        m.note("the program filters its own system calls (seccomp)", Sure::Exact);
        ok()
    }
}
