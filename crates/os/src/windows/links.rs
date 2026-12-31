//! Reparse points: mount points and symbolic links.

use super::control::Control;
use super::*;
use crate::vfs::{Id, Kind, Node};

const MOUNT: u32 = 0xa000_0003;
const SYMLINK: u32 = 0xa000_000c;
const IS_LINK: u32 = 0x400;

pub fn folder(n: &Node) -> bool {
    n.is_dir() || matches!(n.kind, Kind::Link(_)) && n.mode & root::DIRECTORY != 0
}

pub fn tag(n: &Node) -> u32 {
    match n.kind {
        Kind::Link(_) if n.mode & root::DIRECTORY != 0 && n.mode & 0x1_0000 == 0 => MOUNT,
        Kind::Link(_) => SYMLINK,
        _ => 0,
    }
}

fn inside(t: &str) -> Option<String> {
    let t = t.replace('\\', "/");
    match t.strip_prefix("/??/") {
        Some(p) if p.get(1..2) == Some(":") => Some(format!("/{p}")),
        Some(_) => None,
        None if t.starts_with('/') => Some(format!("/C:{t}")),
        None => Some(t),
    }
}

fn outside(t: &[u8]) -> (String, bool) {
    let t = String::from_utf8_lossy(t).replace('/', "\\");
    match t.strip_prefix('\\') {
        Some(p) => (p.into(), false),
        None => (t, true),
    }
}

pub fn control(w: &mut Windows, m: &mut Machine, node: Id, c: &Control) -> Result<(u32, u64), Out> {
    let Some(n) = m.sys.world.files.get(node) else { return Ok((st::INVALID_PARAMETER, 0)) };
    let has = tag(n);
    if c.code == 0x9_00a8 {
        let Kind::Link(to) = &n.kind else {
            return Ok((if c.in_len > 0 { st::INVALID_PARAMETER } else { st::NOT_A_REPARSE_POINT }, 0));
        };
        let (shown, near) = outside(to);
        let [real, shown] = [if near { shown.clone() } else { format!(r"\??\{shown}") }, shown].map(|t| to_wide(&t));
        let gap = if has == MOUNT { 2 } else { 0 };
        let b = Bytes::new().u16(0).u16(real.len() as u16).u16((real.len() + gap) as u16).u16(shown.len() as u16);
        let b = if has == SYMLINK { b.u32(near as u32) } else { b }
            .raw(&real)
            .raw(&[0, 0][..gap])
            .raw(&shown)
            .raw(&[0, 0][..gap]);
        let all = Bytes::new().u32(has).u16(b.0.len() as u16).u16(0).raw(&b.0).0;
        if c.out_len < 24 {
            return Ok((st::BUFFER_TOO_SMALL, 0));
        }
        let part = all.len().min(c.out_len as usize);
        m.cpu.write(c.out, &all[..part])?;
        return Ok((if part < all.len() { st::BUFFER_OVERFLOW } else { st::SUCCESS }, part as u64));
    }
    let b = c.read(m)?;
    let word = |i: usize| b.get(i..i + 2).map(|v| u16::from_le_bytes([v[0], v[1]]) as usize);
    let (Some(low), Some(high), Some(rest)) = (word(0), word(2), word(4)) else {
        return Ok((st::IO_REPARSE_DATA_INVALID, 0));
    };
    let kind = (low | high << 16) as u32;
    if has != 0 && has != kind {
        return Ok((st::IO_REPARSE_TAG_MISMATCH, 0));
    }
    let n = m.sys.world.files.get(node).unwrap();
    let dir = folder(n);
    if c.code == 0x9_00ac {
        if has == 0 {
            return Ok((st::NOT_A_REPARSE_POINT, 0));
        }
        let n = m.sys.world.files.get_mut(node).unwrap();
        n.kind = if dir { Kind::Dir(Default::default()) } else { Kind::File(Default::default()) };
        n.mode &= !(IS_LINK | 0x1_0000);
        return Ok((st::SUCCESS, 0));
    }
    if rest + 8 != b.len() {
        return Ok((st::IO_REPARSE_DATA_INVALID, 0));
    }
    let start = match kind {
        MOUNT if !dir => return Ok((st::NOT_A_DIRECTORY, 0)),
        MOUNT => 16,
        SYMLINK if !w.elevated(m) => return Ok((st::PRIVILEGE_NOT_HELD, 0)),
        SYMLINK => 20,
        _ => return c.unknown(m, &format!("a file on disk, reparse data of type {kind:x}")),
    };
    if n.is_dir() && !m.sys.world.files.list(node).is_empty() {
        return Ok((st::DIRECTORY_NOT_EMPTY, 0));
    }
    let (from, len) = (word(8).unwrap_or(0), word(10).unwrap_or(0));
    let Some(to) = b.get(start + from..start + from + len).map(from_wide).filter(|t| !t.is_empty()) else {
        return Ok((st::IO_REPARSE_DATA_INVALID, 0));
    };
    let Some(to) = inside(&to) else { return c.unknown(m, &format!("a file on disk, a link to {to}")) };
    let n = m.sys.world.files.get_mut(node).unwrap();
    n.kind = Kind::Link(to.into_bytes().into());
    n.mode = n.mode & !0x1_0000
        | IS_LINK
        | if dir { root::DIRECTORY } else { 0 }
        | if kind == SYMLINK { 0x1_0000 } else { 0 };
    Ok((st::SUCCESS, 0))
}
