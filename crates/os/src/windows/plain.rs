//! System and job information classes whose answer is the same on every ordinary PC.

use super::*;

/// One information class: number, answer length, whether a longer buffer is accepted, status for a
/// wrong length, status, and the answer in 32-bit words. Omitted words are 0.
struct Fixed(u32, u32, Room, u32, u32, &'static [u32]);
#[derive(PartialEq)]
enum Room {
    Exact,
    More,
}
use Room::*;

const SHORT: u32 = st::INFO_LENGTH_MISMATCH;
const SMALL: u32 = st::BUFFER_TOO_SMALL;
const SYSTEM: &[Fixed] = &[
    Fixed(17, 64, More, SHORT, st::UNSUCCESSFUL, &[]),
    Fixed(59, 4, Exact, SHORT, st::SUCCESS, &[1]),
    Fixed(65, 4, More, SHORT, st::SUCCESS, &[]),
    Fixed(70, 4, Exact, SHORT, st::SUCCESS, &[1]),
    Fixed(86, 40, More, SHORT, st::SUCCESS, &[]),
    Fixed(87, 8, Exact, SHORT, st::SUCCESS, &[0, 1]),
    Fixed(92, 40, Exact, SHORT, st::SUCCESS, &[4, 0, 0, 0, 0, 0, 0, 0, 1]),
    Fixed(91, 16, Exact, st::INVALID_PARAMETER_2, st::SUCCESS, &[]),
    Fixed(159, 112, Exact, st::INVALID_PARAMETER_2, st::SUCCESS, &[]),
    Fixed(109, 24, More, st::INVALID_BUFFER_SIZE, st::REVISION_MISMATCH, &[]),
    Fixed(113, 0, More, st::QUOTA_NOT_ENABLED, st::QUOTA_NOT_ENABLED, &[]),
    Fixed(112, 16, More, SMALL, st::SUCCESS, &[0, 12]),
    Fixed(115, 8, More, SHORT, st::SUCCESS, &[15_000, 10_000]),
    Fixed(147, 1, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(151, 4, More, SHORT, st::SUCCESS, &[]),
    Fixed(153, 32, More, SHORT, st::SUCCESS, &[]),
    Fixed(157, 24, More, SHORT, st::SUCCESS, &[]),
    Fixed(158, 1, More, SHORT, st::SUCCESS, &[1]),
    Fixed(193, 8, More, SMALL, st::SUCCESS, &[]),
    Fixed(195, 8, More, SHORT, st::SUCCESS, &[]),
    Fixed(196, 4, More, SHORT, st::SUCCESS, &[0x3020]),
    Fixed(202, 1, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(207, 4, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(208, 4, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(227, 1, Exact, SHORT, st::SUCCESS, &[1]),
];

const NONE: u32 = st::INVALID_INFO_CLASS;
const JOB: &[Fixed] = &[
    Fixed(16, 4, Exact, SHORT, st::SUCCESS, &[0x3ffe]),
    Fixed(17, 8, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(18, 16, Exact, SHORT, st::SUCCESS, &[15]),
    Fixed(19, 432, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(20, 64, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(21, 1, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(22, 1, Exact, SHORT, NONE, &[]),
    Fixed(23, 1, Exact, SHORT, NONE, &[]),
    Fixed(24, 8, Exact, SHORT, NONE, &[]),
    Fixed(25, 0, Exact, SHORT, NONE, &[]),
    Fixed(26, 8, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(27, 0, Exact, SHORT, NONE, &[]),
    Fixed(28, 40, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(29, 8, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(31, 0, More, SHORT, st::NOT_IMPLEMENTED, &[]),
    Fixed(32, 16, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(33, 72, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(34, 104, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(35, 0, Exact, SHORT, NONE, &[]),
    Fixed(36, 16, Exact, SHORT, st::JOB_NO_CONTAINER, &[]),
    Fixed(37, 0, More, SHORT, st::JOB_NO_CONTAINER, &[]),
    Fixed(38, 40, Exact, SHORT, st::JOB_NO_CONTAINER, &[]),
    Fixed(40, 16, Exact, SHORT, NONE, &[]),
    Fixed(41, 4, Exact, SHORT, NONE, &[]),
    Fixed(42, 72, Exact, SHORT, st::NOT_FOUND, &[]),
    Fixed(43, 1, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(44, 16, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(45, 16, Exact, SHORT, NONE, &[]),
    Fixed(46, 8, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(47, 1, Exact, SHORT, st::SUCCESS, &[]),
    Fixed(48, 8, Exact, SHORT, st::SUCCESS, &[0, 5]),
    Fixed(49, 8, Exact, SHORT, st::SUCCESS, &[0, 8]),
    Fixed(51, 16, Exact, SHORT, st::SUCCESS, &[]),
];

fn give_fixed(
    m: &mut Machine,
    list: &[Fixed],
    tells: [bool; 2],
    class: u32,
    [buf, size, needed]: [u64; 3],
) -> Option<R> {
    let Fixed(_, len, room, wrong, status, words) = list.iter().find(|f| f.0 == class)?;
    let size = size as u32;
    let fits = if *room == Exact { size == *len } else { size >= *len };
    let (s, tells) = match fits {
        false => (*wrong, tells[0] && matches!(*wrong, SHORT | SMALL)),
        true => (*status, tells[1] || *status == st::SUCCESS),
    };
    let data = words.iter().fold(Bytes::new(), |b, w| b.u32(*w)).to(*len as usize);
    let write = |m: &mut Machine| {
        if s == st::SUCCESS {
            m.cpu.write(buf, &data.0)?
        }
        if tells && needed != 0 {
            m.cpu.write_u32(needed, *len)?
        }
        if s >> 30 == 3 {
            Err(Out::St(s))
        } else {
            Ok(s)
        }
    };
    Some(write(m))
}

pub fn system(m: &mut Machine, class: u32, to: [u64; 3]) -> Option<R> {
    give_fixed(m, SYSTEM, [true, false], class, to)
}

pub fn job(m: &mut Machine, class: u32, to: [u64; 3]) -> Option<R> {
    give_fixed(m, JOB, [false, true], class, to)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answers_fit() {
        for f in SYSTEM.iter().chain(JOB) {
            assert!(f.5.len().saturating_sub(1) * 4 < f.1.max(1) as usize, "{}", f.0)
        }
    }
}
