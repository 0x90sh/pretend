//! `execve`: another program in the same process.

use super::err::*;
use super::load::{image, short_name, By, Start};
use super::order::{Order, Words};
use super::path::is_made;
use super::{no, Call, Linux, Out, Src, R};
use crate::event::{Sure, What};
use crate::machine::Machine;
use pretend_core::cpu::Cpu;
use std::sync::Arc;

/// Adds the processor features that a program needs. Decoded blocks are only compared by their bytes, not by the
/// features they were decoded with.
fn gains(c: &mut Cpu, feat: u64) {
    if c.profile.feat | feat != c.profile.feat {
        c.profile.feat |= feat;
        c.code.clear();
        c.shelf.clear()
    }
}

impl Linux {
    fn texts(&mut self, m: &mut Machine, at: u64, word: u64, room: &mut usize) -> Result<Vec<Vec<u8>>, Out> {
        let mut v = vec![];
        if at == 0 {
            return Ok(v);
        }
        loop {
            let p = m.cpu.get_n(at + v.len() as u64 * word, word as usize)?;
            if p == 0 {
                return Ok(v);
            }
            let s = m.cpu.read_cstr(p, 131_073)?;
            if s.len() > 131_071 || *room < s.len() + 9 {
                return Err(Out::Err(E2BIG));
            }
            *room -= s.len() + 9;
            v.push(s)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn execve(
        &mut self,
        m: &mut Machine,
        c: &Call,
        dir: u64,
        path: u64,
        argv: u64,
        envp: u64,
        flags: u64,
    ) -> R {
        if flags & !0x1100 != 0 {
            return no(EINVAL);
        }
        let name = Self::path(m, path)?;
        let mut shown = String::from_utf8_lossy(&name).into_owned();
        let file = if name.is_empty() {
            if flags & 0x1000 == 0 {
                return no(ENOENT);
            }
            shown = format!("/dev/fd/{}", dir as u32);
            match self.open_of(m, dir)?.1.src {
                Src::Node(id) => id,
                _ => return no(EACCES),
            }
        } else {
            if dir as i32 != -100 && name[0] != b'/' {
                shown = format!("/dev/fd/{}/{shown}", dir as u32)
            }
            let at = self.walk_at(m, dir, path, flags & 0x100 == 0)?;
            at.there()?
        };
        let mut room = 2 << 20;
        let mut args = self.texts(m, argv, c.word(), &mut room)?;
        let env = self.texts(m, envp, c.word(), &mut room)?;
        if args.is_empty() {
            args.push(vec![])
        }
        if m.sys.world.files.get(file).is_some_and(is_made) {
            return no(EACCES);
        }

        // everything that can fail comes before the old program is gone
        let mut random = [0u8; 16];
        let old_rng = m.cpu.profile.rng;
        random[..8].copy_from_slice(&Order::LITTLE.of(m.cpu.random()));
        random[8..].copy_from_slice(&Order::LITTLE.of(m.cpu.random()));
        let who = self.who(m);
        let home = Some(self.home);
        let p = self.proc(m);
        let by = By {
            who,
            uid: p.uid,
            gid: p.gid,
            plain: p.no_new_privs,
            random,
            home,
            hwcap: super::load::hwcap(m.sys.world.cpu),
        };
        let (cwd, pid, tid) = (p.cwd, m.pid(), m.tid());
        let st = Start { path: shown.clone(), args, env, cwd: String::new() };
        let l = match image(m, cwd, file, &st, &by) {
            Ok(l) => l,
            Err(b) => {
                m.cpu.profile.rng = old_rng;
                m.event(What::Process { text: format!("{pid} could not start {shown}: {}", b.1).into() });
                return no(b.0);
            }
        };

        let others: Vec<u32> = self.tasks.iter().filter(|(k, t)| t.pid == pid && **k != tid).map(|(k, _)| *k).collect();
        for t in others {
            self.end_thread(m, t, 0)
        }
        self.robust(m, tid);
        let clear = self.task(m).clear_tid;
        let borrowed = self.proc(m).borrowed;
        if clear != 0 && borrowed && m.cpu.set_u32(clear, 0).is_ok() {
            self.wake_shared(m, clear)
        }
        if tid != pid {
            let t = self.tasks.remove(&tid).unwrap();
            self.tasks.insert(pid, t);
            m.sys.threads.retain(|t| t.id != pid || !t.dead);
            m.sys.cur = m.sys.threads.iter().position(|t| t.id == tid).unwrap();
            let cur = m.sys.cur;
            m.sys.threads[cur].id = pid;
            if self.turn.0 == tid {
                self.turn.0 = pid
            }
            self.trace_renamed(tid, pid)
        }

        let mut mem = l.mem.clone();
        mem.take_shared(&mut m.cpu.mem);
        std::mem::swap(&mut m.cpu.mem, &mut mem);
        let cur = m.sys.cur;
        let old = std::mem::replace(&mut m.sys.threads[cur].space, pid);
        if borrowed && old != pid {
            m.cpu.change_code(Some(old), pid);
            Arc::make_mut(&mut m.sys.parked).insert(old, mem);
        } else {
            m.forget(&mem)
        }
        m.share(0);
        m.cpu.flush();
        m.cpu.regs = l.regs.clone();
        gains(&mut m.cpu, l.feat);

        for at in self.proc(m).shm.keys().copied().collect::<Vec<_>>() {
            self.shm_gone(m, at)
        }
        let p = self.proc(m);
        let close: Vec<u32> = p.fds.iter().filter(|(_, f)| f.cloexec).map(|(k, _)| *k).collect();
        for a in Arc::make_mut(&mut p.acts).iter_mut() {
            let ignored = a.handler == 1;
            *a = Default::default();
            a.handler = ignored as u64
        }
        let was = p.uid[1];
        p.fill(&l);
        p.shm = Default::default();
        p.timers = Default::default();
        p.at_fork = Default::default();
        (p.borrowed, p.execed, p.keep_caps, p.barriers) = (false, true, false, 0);
        p.leader_code = None;
        p.dumpable = 1;
        p.uid[3] = p.uid[1];
        p.gid[3] = p.gid[1];
        if p.uid[1] == 0 {
            let bound = p.caps[3];
            (p.caps[0], p.caps[1]) = (bound, bound)
        } else {
            let ambient = p.caps[4];
            (p.caps[0], p.caps[1]) = (ambient, ambient)
        }
        if p.uid[0] != p.uid[1] || p.gid[0] != p.gid[1] {
            p.dumpable = 0;
            p.personality = 0
        }
        let root = p.uid[1] == 0 && was != 0;
        for fd in close {
            self.close_fd(m, fd);
        }
        let t = self.task(m);
        t.name = short_name(&shown);
        (t.alt, t.clear_tid, t.robust, t.rseq) = ((0, 0, 0), 0, 0, None);
        t.tls = Default::default();
        t.old_mask = None;
        let line: Vec<String> = l.args.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        let mut line = line.join(" ");
        if line.len() > 300 {
            let cut = (0..=300).rev().find(|i| line.is_char_boundary(*i)).unwrap_or(0);
            line.truncate(cut);
            line.push_str("...")
        }
        m.event(What::Process { text: format!("{pid} runs {}: {line}", l.modules[0].path).into() });
        if root {
            m.note("a program runs with root privileges granted by its file", Sure::Exact)
        }
        for x in &l.modules {
            m.event(What::Module { name: x.path.to_string().into(), base: x.base, size: x.size })
        }
        self.trace_exec(m, tid);
        m.yield_now();
        Ok(Out::Set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_core::mem::{Mem, R, W, X};
    use pretend_core::model::Has;
    use pretend_core::Exit;

    #[test]
    fn code_is_decoded_again_for_a_program_with_other_features() {
        const AT: u64 = 0x1000;
        let mut mem = Mem::new();
        mem.map_zero(AT, 0x1000, R | W | X);
        let mut c = Cpu::new(mem);
        assert!(c.profile.set_model("nehalem"));
        // lzcnt eax, ebx is bsr eax, ebx without the feature
        c.poke(AT, &[0xf3, 0x0f, 0xbd, 0xc3]);
        let runs = |c: &mut Cpu| {
            (c.regs.pc, c.regs.r[3]) = (AT, 0x10);
            assert_eq!(c.run(c.icount + 1), Exit::Limit);
            c.regs.r[0]
        };
        assert_eq!(runs(&mut c), 4);
        gains(&mut c, 0);
        assert_eq!(runs(&mut c), 4);
        gains(&mut c, 1 << Has::Lzcnt as u32);
        assert_eq!(runs(&mut c), 27)
    }
}
