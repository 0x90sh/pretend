//! MMCSS, which raises the priority of threads that play audio or video. The task classes and their
//! priorities are in the registry.

use super::control::Control;
use super::file::{Body, File, Want};
use super::*;
use pretend_keep::Keep;

pub const DEVICE: &str = r"\Device\MMCSS";
const TASKS: &str = r"\Registry\Machine\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks";
const RESPONSE: u32 = 20;
const LEN: u32 = 0x110;

#[derive(Clone, Default, Keep)]
pub struct Media {
    threads: BTreeMap<u32, Work>,
    groups: BTreeMap<u32, u32>,
}

#[derive(Clone, Copy, Keep)]
struct Work {
    level: i32,
    range: (i32, i32),
    was: i32,
}

impl Media {
    pub fn has(&self, tid: u32) -> bool {
        self.threads.contains_key(&tid)
    }
}

pub fn open(w: &mut Windows, m: &mut Machine, rest: &str, want: &Want) -> Result<(File, u32), Out> {
    if !rest.eq_ignore_ascii_case(r"\MmThread") {
        return unknown(format!("opening {DEVICE}{rest} is not supported"));
    }
    let (at, len) = want.ea;
    if at == 0 || len == 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if len < LEN {
        return Err(Out::St(st::EA_LIST_INCONSISTENT));
    }
    let b = m.cpu.read_vec(at, LEN as usize)?;
    let text = |i: usize| from_wide(&b[i..i + 0x80]).split('\0').next().unwrap().to_string();
    let index = u32::from_le_bytes(b[12..16].try_into().unwrap());
    let (pid, tid) = (m.pid(), m.tid());
    if w.media.has(tid) {
        return Err(Out::St(st::THREAD_ALREADY_IN_TASK));
    }
    let name = text(if b[11] != 0 { 0x90 } else { 0x10 });
    let Some((level, range)) = importance(w, &text(0x10)).and(importance(w, &name)) else {
        return Err(Out::St(st::INVALID_TASK_NAME));
    };
    if index != 0 && w.media.groups.get(&index) != Some(&pid) {
        return Err(Out::St(st::INVALID_TASK_INDEX));
    }
    let index = if index != 0 { index } else { w.media.groups.last_key_value().map_or(1, |(n, _)| n + 1) };
    w.media.groups.insert(index, pid);
    let base = w.base(pid) as i32;
    let t = w.tasks.get_mut(&tid).ok_or(Out::St(st::INVALID_PARAMETER))?;
    let was = std::mem::replace(&mut t.priority, level - base);
    w.media.threads.insert(tid, Work { level, range, was });
    let f = File::new(&rest[1..], DEVICE, Body::Media(tid));
    Ok((File { access: want.access, options: want.options, ..f }, index))
}

fn importance(w: &Windows, name: &str) -> Option<(i32, (i32, i32))> {
    let k = w.reg.find(&format!(r"{TASKS}\{name}")).filter(|_| !name.is_empty())?;
    let text = |n: &str| w.reg.value(k, n).map(|v| from_wide(&v.data).trim_end_matches('\0').to_lowercase());
    let number =
        w.reg.value(k, "Priority").and_then(|v| v.data.get(..4).map(|b| u32::from_le_bytes(b.try_into().unwrap())));
    let v = number.unwrap_or(2).clamp(1, 8) as i32;
    Some(match text("Scheduling Category").as_deref() {
        Some("high") => (24, (23, 26)),
        Some("low") => (7 + v, (8, 15)),
        _ => (15 + v, (16, 23)),
    })
}

pub fn control(w: &mut Windows, m: &mut Machine, tid: u32, c: &Control) -> Result<(u32, u64), Out> {
    let four = c.out_len >= 4;
    match c.code {
        // relative priority, from -2 to 2
        0x22_2003 if c.in_len >= 4 => {
            let v = m.cpu.read_u32(c.input)? as i32;
            let Some(x) = w.media.threads.get(&tid).filter(|_| (-2..=2).contains(&v)) else {
                return Ok((st::INVALID_PARAMETER, 0));
            };
            let level = (x.level + v).clamp(x.range.0, x.range.1);
            if let Some(t) = w.tasks.get(&tid) {
                let v = level - w.base(t.pid) as i32;
                w.tasks.get_mut(&tid).unwrap().priority = v
            }
            Ok((st::SUCCESS, 0))
        }
        0x22_2007 if four => {
            m.cpu.write_u32(c.out, RESPONSE)?;
            Ok((st::SUCCESS, 0))
        }
        0x22_200f => c.unknown(m, "the scheduler for audio and video"),
        _ => Ok((st::INVALID_PARAMETER, 0)),
    }
}

impl Windows {
    pub fn media_ends(&mut self, tid: u32) {
        let Some(x) = self.media.threads.remove(&tid) else { return };
        if let Some(t) = self.tasks.get_mut(&tid) {
            t.priority = x.was
        }
    }
}
