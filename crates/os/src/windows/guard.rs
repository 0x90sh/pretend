//! Process mitigation policies, set by a program for itself or for a child. An enabled policy cannot
//! be turned off.

use super::*;
use crate::vfs::{Data, Id};

pub const CODE: u32 = 2;
pub const HANDLES: u32 = 3;
pub const CALLS_OFF: u32 = 4;
pub const SIGNED: u32 = 8;
pub const CHILDREN: u32 = 13;
const KEPT: u32 = 0x100;

fn checked(kind: u32, v: u32, old: u32) -> Result<u32, Out> {
    let most = match kind {
        1 | 2 | 4 => 0xf,
        3 | 9 | 16 => 3,
        6 => 1,
        7 | 8 | 10 | 14 => 0x1f,
        13 => 7,
        15 => 0x3ff,
        _ => return Err(Out::St(st::NOT_SUPPORTED)),
    };
    let on = |bits: u32| v & bits != 0;
    let wrong = match kind {
        2 => !on(1) && on(6),
        3 => v == 1 || v == 2,
        7 if v & 0x18 != 0 && v <= most => return Err(Out::St(st::NOT_SUPPORTED)),
        8 => v & 3 == 3 || v & 0x1b == 0x18,
        13 => !on(1) && on(4),
        _ => false,
    };
    if v > most || wrong {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if matches!(kind, 1 | 15) && v != old || kind == 7 && !on(4) || kind == 8 && on(2) {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let without = |check: u32, log: u32| if on(check) { v & !log } else { v };
    let new = match kind {
        2 => without(1, 8),
        4 => without(1, 2) & without(4, 8),
        7 => 5,
        8 if on(1) => 5,
        8 if on(0x18) => v | 4,
        9 | 13 | 16 => without(1, 2),
        10 => without(1, 8) & without(2, 0x10),
        _ => v,
    };
    if old & !new != 0 {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    Ok(new)
}

impl Windows {
    pub fn guard(&self, pid: u32, kind: u32) -> u32 {
        let p = &self.procs[&pid];
        match (p.kept.get(&(KEPT + kind)), kind) {
            (Some(b), _) => u32::from_le_bytes(b[..4].try_into().unwrap()),
            (_, 1) => 1 | (p.bits == 64) as u32 * 4,
            (_, 7) => 1,
            (_, 15) => 0x100,
            _ => 0,
        }
    }

    pub fn guard_info(&self, pid: u32, kind: u32) -> Result<u32, Out> {
        if matches!(kind, 0 | 5 | 17..) {
            return Err(Out::St(st::NOT_SUPPORTED));
        }
        Ok(self.guard(pid, kind))
    }

    pub fn set_guard(&mut self, pid: u32, kind: u32, v: u32) -> R {
        let new = checked(kind, v, self.guard(pid, kind))?;
        if kind == CALLS_OFF && new & 1 != 0 && self.tasks.values().any(|t| t.pid == pid && t.gui) {
            return Err(Out::St(st::TOO_LATE));
        }
        self.keep_guard(pid, kind, new);
        Ok(st::SUCCESS)
    }

    fn keep_guard(&mut self, pid: u32, kind: u32, v: u32) {
        self.procs.get_mut(&pid).unwrap().kept.insert(KEPT + kind, v.to_le_bytes().to_vec());
    }

    /// Applies the mitigation options for a new process: four bits per policy, where 1 is on, 2 off
    /// and 3 a weaker variant.
    pub fn guard_child(&mut self, pid: u32, options: [u64; 2], children: u32) {
        const FIRST: [(u32, u32, u32, u32); 10] = [
            (8, 1, 2, 2),
            (24, HANDLES, 3, 3),
            (28, CALLS_OFF, 1, 2),
            (32, 6, 1, 1),
            (36, CODE, 1, 3),
            (44, SIGNED, 5, 6),
            (48, 9, 1, 2),
            (52, 10, 1, 8),
            (56, 10, 2, 0x10),
            (60, 10, 4, 4),
        ];

        const SECOND: [(u32, u32, u32, u32); 4] = [(40, 7, 5, 5), (48, 14, 1, 1), (52, 14, 8, 8), (56, CODE, 4, 4)];
        for (all, list) in options.into_iter().zip([&FIRST[..], &SECOND]) {
            for (at, kind, on, weak) in list {
                let more = match all >> at & 3 {
                    1 => *on,
                    3 => *weak,
                    _ => continue,
                };
                self.keep_guard(pid, *kind, self.guard(pid, *kind) | more)
            }
        }
        if children & 1 != 0 {
            self.keep_guard(pid, CHILDREN, 1)
        }
    }

    pub fn new_code(&self, m: &Machine, pid: u32, prot: u32) -> Result<(), Out> {
        let guard = self.guard(pid, CODE);
        let excused =
            || guard & 2 != 0 && self.tasks.get(&m.tid()).is_some_and(|t| t.pid == pid && t.kept.contains_key(&42));
        if guard & 1 == 0 || prot & 0xf0 == 0 || excused() {
            return Ok(());
        }
        Err(Out::St(st::DYNAMIC_CODE_BLOCKED))
    }

    pub fn signed(&self, m: &mut Machine, pid: u32, node: Id, path: &str) -> Result<(), Out> {
        const SIGNERS: [&[u8]; 2] = [b"Microsoft Code Signing PCA", b"Microsoft Windows Production PCA"];
        if self.guard(pid, SIGNED) & 3 == 0 {
            return Ok(());
        }
        let as_installed =
            m.sys.world.files.get(node).is_some_and(|n| matches!(n.data(), Some(Data::Host(_) | Data::Whole(_))));
        let windows = as_installed && self.dos_path(path).to_ascii_lowercase().starts_with(r"c:\windows\");
        let signer = |m: &mut Machine| {
            let d = m.file_whole(node)?;
            let at = crate::pe::Pe::read(&d).ok()?.dirs[4];
            let b = d.get(at.rva as usize..)?.get(..at.size as usize)?;
            Some(SIGNERS.iter().any(|n| b.windows(n.len()).any(|w| w == *n)))
        };
        if windows || signer(m) == Some(true) {
            return Ok(());
        }
        m.note(
            format!(
                "the program accepts only libraries from Microsoft, {} is rejected",
                path.rsplit('\\').next().unwrap_or(path)
            ),
            Sure::Exact,
        );
        Err(Out::St(st::INVALID_IMAGE_HASH))
    }
}
