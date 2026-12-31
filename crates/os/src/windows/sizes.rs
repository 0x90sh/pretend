//! How strictly each query class checks the length of the buffer. Programs that look for debuggers
//! and emulators probe with wrong lengths.

use super::{give, st, Out, R};
use crate::machine::Machine;

#[derive(Clone, Copy, PartialEq)]
pub enum Of {
    Process,
    Thread,
    System,
}

#[derive(Clone, Copy, PartialEq)]
enum Size {
    /// A wrong length fails, and the right one is not reported.
    Exact,
    /// A wrong length fails, and the right one is reported.
    Told,
    /// A wrong length fails, and even a correct call reports none.
    Silent,
    /// A short buffer fails without the right length, a longer one is accepted.
    Least,
    /// Like `Least`, but no length is ever reported.
    Mute,
    /// The result is truncated to the buffer.
    Cut,
    Groups,
    Room,
}

fn known(kind: Of, class: u32, n: u32) -> bool {
    match (kind, class) {
        (Of::Process, 70 | 74) | (Of::Thread, 17 | 32) => n == 1,
        (Of::Process, 87) | (Of::Thread, 34) => n >= 1,
        (Of::Process, 18) => n == 2,
        (Of::Process, 73) => n == 3,
        (
            Of::Process,
            12 | 19 | 22 | 24 | 28 | 29 | 31 | 33 | 34 | 36 | 39 | 45 | 46 | 54 | 59 | 71 | 75 | 84 | 106 | 109..=111,
        ) => n == 4,
        (Of::Thread, 12 | 14 | 16 | 18 | 20 | 22 | 24 | 25 | 33 | 35 | 36 | 42 | 43 | 45 | 54 | 55) => n == 4,
        (Of::Process, 58 | 96) | (Of::Thread, 49) => n >= 4,
        (Of::Process, 7 | 26 | 30 | 44 | 49 | 52 | 55 | 79 | 89 | 92 | 94 | 97) | (Of::Thread, 9 | 11 | 57 | 59) => {
            n == 8
        }
        (Of::Process, 82) => n >= 8,
        (Of::Process, 77) => n == 12,
        (Of::Process, 38 | 114 | 115) | (Of::Thread, 23 | 26 | 30 | 37 | 41 | 44 | 58) => n == 16,
        (Of::Process, 32 | 51) => n >= 16,
        (Of::Process, 4 | 65) | (Of::Thread, 1) => n == 32,
        (Of::Process, 69) => n == 40,
        (Of::Process, 2) | (Of::Thread, 0) => n == 48,
        (Of::Process, 37) => n == 64,
        (Of::Process, 14) => n == 72,
        (Of::Thread, 40) => n == 80,
        (Of::Process, 0) => matches!(n, 48 | 64),
        (Of::Process, 1) => matches!(n, 48 | 88),
        (Of::Process, 3) => matches!(n, 88 | 96 | 112),
        (Of::Process, 20) => matches!(n, 4 | 8),
        (Of::Process, 21) => matches!(n, 8 | 16),
        (Of::Process, 23) => matches!(n, 36 | 48),
        (Of::Process, 42) => n.is_multiple_of(32),
        (Of::Process, 66 | 67) | (Of::Thread, 39) => n % 8 == 0 && n <= 256,
        _ => true,
    }
}

fn right(kind: Of, class: u32) -> Option<u32> {
    Some(match (kind, class) {
        (Of::Process, 28 | 106) | (Of::Thread, 12) => return None,
        (Of::Process, 7 | 15 | 19 | 23 | 30 | 31 | 32 | 34 | 42 | 44 | 51 | 54 | 55 | 59 | 73 | 79) => 0x400,
        (Of::Process, 10) => 0x410,
        (Of::Process, 36) => 0x20,
        (Of::Process, 58) => 0x440,
        (Of::Process, _) => 0x1000,
        (Of::Thread, 6 | 9 | 11 | 16 | 17 | 18 | 32 | 34 | 57) => 0x40,
        (Of::Thread, 21 | 29) => 8,
        (Of::Thread, 26 | 58) => 0x18,
        (Of::Thread, _) => 0x800,
        (Of::System, _) => 0,
    })
}

pub fn before_set(kind: Of, h: u64, class: u32, len: u32) -> Result<u32, Out> {
    let fits = match (kind, class) {
        (Of::Process, 1) => matches!(len, 48 | 88),
        (Of::Process, 40) => matches!(len, 8 | 16),
        (Of::Process, 67) | (Of::Thread, 39) => len % 8 == 0,
        (Of::Process, 87) => len >= 1,
        (Of::Process, 96) => len >= 4,
        (Of::Process, 82) => len >= 8,
        (Of::Process, 17 | 25 | 74) | (Of::Thread, 7) => len == 1 || kind == Of::Thread && len == 4,
        (Of::Process, 18) => len == 2,
        (Of::Process, 6 | 12 | 19 | 22 | 24 | 29 | 31 | 33 | 34 | 39 | 46 | 48 | 54 | 59 | 71 | 91 | 108) => len == 4,
        (Of::Thread, 2 | 3 | 10 | 13 | 14 | 18 | 22 | 24 | 25 | 33 | 43 | 46 | 53) => len == 4,
        (Of::Process, 8 | 23 | 49 | 52 | 63 | 95 | 97 | 105 | 112) | (Of::Thread, 4 | 5) => len == 8,
        (Of::Process, 57 | 77) => len == 12,
        (Of::Process, 9 | 62 | 101 | 102 | 107) | (Of::Thread, 30 | 38 | 56) => len == 16,
        (Of::Process, 100) => len == 20,
        (Of::Process, 85) | (Of::Thread, 57) => len == 24,
        (Of::Process, 65) => len == 32,
        _ => true,
    };
    if !fits {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let says = match (kind, class) {
        (
            Of::Process,
            0 | 2..=4 | 7 | 14 | 20 | 26..=28 | 30 | 36..=38 | 43 | 44 | 47 | 50 | 51 | 55 | 58 | 60 | 61 | 64 | 69,
        ) => st::INVALID_INFO_CLASS,
        (Of::Process, 73 | 75 | 76 | 78 | 79 | 81 | 84 | 86 | 88 | 89 | 92..=94 | 103 | 104 | 109..=111 | 114..) => {
            st::INVALID_INFO_CLASS
        }
        (
            Of::Thread,
            0
            | 1
            | 6
            | 8
            | 11
            | 12
            | 16
            | 20
            | 21
            | 23
            | 26..=28
            | 31
            | 35
            | 37
            | 40
            | 41
            | 45
            | 51
            | 52
            | 54
            | 55
            | 58..,
        ) => st::INVALID_INFO_CLASS,
        (Of::Process, 8 | 16 | 19 | 24 | 29 | 68 | 74 | 91) | (Of::Thread, 18 | 43) => st::PRIVILEGE_NOT_HELD,
        (Of::Process, 67 | 80 | 87 | 90 | 96) | (Of::Thread, 50) => st::ACCESS_DENIED,
        (Of::Thread, 53) if h != u64::MAX - 1 => st::ACCESS_DENIED,
        (Of::Process, 83 | 113) | (Of::Thread, 36 | 48) => st::NOT_SUPPORTED,
        (Of::Thread, 15) => st::NOT_IMPLEMENTED,
        (Of::Thread, 9 | 19 | 34 | 47) => st::INVALID_PARAMETER,
        _ => 0,
    };
    if says != 0 {
        return Err(Out::St(says));
    }
    Ok(match (kind, class) {
        (Of::Process, 25 | 66 | 72) => 0x2000,
        (Of::Process, _) => 0x200,
        (Of::Thread, 3 | 14 | 38 | 39) => 0x400,
        (Of::Thread, 5) => 0x80,
        (Of::Thread, 29) => 0x10,
        _ => 0x20,
    })
}

pub fn before(m: &mut Machine, kind: Of, h: u64, [class, len]: [u32; 2], needed: u64) -> Result<Option<u32>, Out> {
    if !known(kind, class, len) {
        let told = match (kind, class) {
            (Of::Process, 51) => 16,
            (Of::Process, 97) => 8,
            (Of::Thread, 49) => 12,
            _ => 0,
        };
        if told != 0 && needed != 0 {
            m.cpu.write_u32(needed, told)?
        }
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    if kind == Of::Process && matches!(class, 81 | 89) {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let own = h == if kind == Of::Process { u64::MAX } else { u64::MAX - 1 };
    if !own && matches!((kind, class), (Of::Process, 47 | 97 | 115) | (Of::Thread, 37 | 44))
        || (kind, class) == (Of::Thread, 49)
    {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if kind == Of::Process && class == 65 {
        return Ok(None);
    }
    Ok(right(kind, class))
}

fn size(kind: Of, class: u32) -> Size {
    use Size::*;
    match (kind, class) {
        (Of::Process, 54 | 55 | 59 | 70 | 71 | 74) => Silent,
        (Of::Process, 97) => Told,
        (Of::Process, 61) => Least,
        (Of::Process, 87 | 96) => Mute,
        (Of::Process, 58 | 82 | 88) => Cut,
        (Of::Process, 66 | 67) | (Of::Thread, 39) => Groups,
        (
            Of::Process,
            0..=4
            | 7
            | 12
            | 14
            | 18..=24
            | 26
            | 28..=31
            | 33
            | 34
            | 36..=39
            | 45
            | 46
            | 49
            | 69
            | 73
            | 75
            | 77
            | 79
            | 89
            | 92
            | 94
            | 106
            | 109
            | 110
            | 111
            | 114,
        ) => Exact,
        (Of::Thread, 34) => Least,
        (Of::Thread, 38) => Room,
        (Of::Thread, _) => Exact,
        (Of::System, 0 | 123 | 3 | 7..=9 | 24 | 28 | 50 | 62 | 114 | 164 | 165 | 182 | 206 | 221) => Told,
        _ => Room,
    }
}

pub fn answer(m: &mut Machine, kind: Of, class: u32, [buf, len, needed]: [u64; 3], data: &[u8]) -> R {
    let rule = size(kind, class);
    let n = len as u32 as usize;
    let fits = match rule {
        Size::Room | Size::Cut => true,
        Size::Exact | Size::Told | Size::Silent => n == data.len(),
        Size::Least | Size::Mute => n >= data.len(),
        Size::Groups => n % 8 == 0 && n <= 256,
    };
    if !fits {
        if rule == Size::Told && needed != 0 {
            m.cpu.write_u32(needed, data.len() as u32)?
        }
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    match rule {
        Size::Silent | Size::Mute => m.cpu.write(buf, data)?,
        Size::Groups => {
            m.cpu.write(buf, &data[..n.min(data.len())])?;
            if needed != 0 {
                m.cpu.write_u32(needed, data.len() as u32)?
            }
        }
        Size::Cut => return give(m, buf, len, needed, &data[..n.min(data.len())]),
        _ => return give(m, buf, len, needed, data),
    }
    Ok(st::SUCCESS)
}
