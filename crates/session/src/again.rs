//! Replays the recording piece by piece and compares calls, registers and memory with it. Everything
//! that looks back relies on an exact replay.

use crate::brake::Brake;
use crate::say::{count, some, Reply};
use crate::session::{Res, Session};
use crate::timeline::{Moment, Search, Until};
use crate::trace::reg_name;
use pretend_core::cpu::{reg, Regs};
use pretend_os::event::Event;
use pretend_os::machine::{Machine, Snap};

const MOST: usize = 5;
const WINDOW: u64 = 1 << 20;

fn line(e: &Event) -> String {
    let mut s = format!("{:?}", e.what);
    s.truncate((0..=s.len().min(300)).rev().find(|i| s.is_char_boundary(*i)).unwrap_or(0));
    format!("{} [{}] {:#x}: {s}", count(e.at), e.thread, e.pc)
}

fn compare(m: &mut Machine, from: &Snap, to: &Snap, said: &mut Vec<String>) {
    let n = from.sys.log.len();
    let was: Vec<_> = to.sys.log.since(n).map(line).collect();
    let is: Vec<_> = m.sys.log.since(n).map(line).collect();
    if let Some(i) = (0..was.len().max(is.len())).find(|i| was.get(*i) != is.get(*i)) {
        said.extend(was[i.saturating_sub(2)..i.min(was.len())].iter().map(|l| format!("  the same {l}")));
        said.push(format!("  noted    {}", was.get(i).map_or("nothing more", |s| s)));
        said.push(format!("  again    {}", is.get(i).map_or("nothing more", |s| s)));
        return;
    }
    if m.cpu.icount != to.icount {
        return;
    }
    let (x, y) = (&to.regs, &m.cpu.regs);
    let seen = |r: &Regs| {
        let mut v: Vec<(String, u128)> = (0..16).map(|i| (reg_name(i, 64), r.r[i] as u128)).collect();
        let more = [
            ("rip", r.pc),
            ("flags", r.eflags()),
            ("mxcsr", r.mxcsr as u64),
            ("fs", r.r[reg::FSB as usize]),
            ("gs", r.r[reg::GSB as usize]),
        ];
        v.extend(more.map(|(n, x)| (n.to_string(), x as u128)));
        for i in 0..32 {
            let slot = if i < 16 { i } else { i - 16 + reg::V16 as usize };
            for (h, x) in r.zmm(slot).iter().flat_map(|v| v.0.chunks(2)).enumerate() {
                let name = if h < 2 { 'y' } else { 'z' };
                v.push((format!("{name}mm{i}[{h}]"), (x[1] as u128) << 64 | x[0] as u128))
            }
        }
        v.extend((0..8).map(|i| (format!("k{i}"), r.r[reg::K0 as usize + i] as u128)));
        v
    };
    for ((n, x), (_, y)) in seen(x).into_iter().zip(seen(y)).filter(|(x, y)| x != y) {
        said.push(format!("  {n}: {x:#x} and {y:#x}"))
    }
    if x.x87 != y.x87 {
        said.push("  the x87 unit is different".into())
    }
    let (mut n, mut at) = (0, 0);
    while let Some((start, end)) = to.mem.next_used(at, u64::MAX, WINDOW) {
        let (mut x, mut y) = (vec![0u8; (end - start) as usize], vec![0u8; (end - start) as usize]);
        to.mem.peek(start, &mut x);
        m.cpu.mem.peek(start, &mut y);
        for (i, (x, y)) in x.chunks(8).zip(y.chunks(8)).enumerate().filter(|(_, (x, y))| x != y) {
            n += 1;
            if n <= MOST {
                said.push(format!("  memory at {:#x}: {x:02x?} and {y:02x?}", start + i as u64 * 8))
            }
        }
        at = end
    }
    if n > MOST {
        said.push(format!("  {} are different", some(n as u64, "place")))
    }
}

impl Session {
    pub fn repeats(&mut self, at: &[u64], r: &mut Reply) -> Res<bool> {
        let id = self.cur.branch;
        let snaps: Vec<_> = self.line.branch(id).snaps.values().cloned().collect();
        let brake: Brake = self.brake.clone();
        let mut said = vec![];
        let (mut done, mut wrong) = (0, 0);
        self.here = None;
        let ends = [snaps[0].clone(), snaps[snaps.len() - 1].clone()];
        for w in if at.is_empty() { snaps.windows(2) } else { ends.windows(2) } {
            let (a, z) = (&w[0], &w[1]);
            self.m.restore(a);
            let e = if at.is_empty() {
                self.line.replay::<()>(&mut self.m, Moment { branch: id, at: z.icount }, None)
            } else {
                let until = Until {
                    addrs: at.iter().copied().collect(),
                    hit: u64::MAX,
                    count: Some(z.icount),
                    ..Default::default()
                };
                let mut s = Search::new(&until, &self.limits, &self.brake, &self.m);
                self.line.history(&mut self.m, id, &mut s, &mut ()).map(|_| ())
            };
            if brake.on() {
                return Err(brake.why());
            }
            let n = said.len();
            said.push(format!("from {} to {}:", count(a.icount), count(z.icount)));
            if let Err(e) = e {
                said.push(format!("  {e}"))
            }
            compare(&mut self.m, a, z, &mut said);
            done += 1;
            if said.len() == n + 1 {
                said.pop();
            } else {
                wrong += 1;
                if wrong == 3 {
                    break;
                }
            }
        }
        let all = snaps.last().map_or(0, |z| z.icount) - snaps.first().map_or(0, |a| a.icount);
        r.line(match wrong {
            0 => format!(
                "  repeats  {} with {} instructions ran again and all is the same",
                some(done, "stretch"),
                count(all)
            ),
            _ => format!("  repeats  {wrong} of {} are not the same", some(done, "stretch")),
        });
        for l in said {
            r.line(l);
        }
        Ok(wrong == 0)
    }
}
