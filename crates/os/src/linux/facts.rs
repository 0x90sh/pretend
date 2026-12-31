//! Constants that differ between processors: errors, signals, flags, ioctl requests. The layer uses
//! those of x86, `facts.txt` lists the others.

use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Fact {
    Errno,
    Sig,
    Code,
    Act,
    How,
    Open,
    Map,
    Lock,
    Poll,
    Level,
    Type,
    Option,
    Fcntl,
    Flock,
    Limit,
    Ioctl,
    Iflag,
    Oflag,
    Cflag,
    Lflag,
    Speed,
    Cc,
}

const NAMES: [&str; 22] = [
    "errno", "sig", "code", "act", "how", "open", "map", "lock", "poll", "level", "type", "option", "fcntl", "flock",
    "limit", "ioctl", "iflag", "oflag", "cflag", "lflag", "speed", "cc",
];

#[derive(Default)]
pub struct Facts {
    rows: [Vec<(u32, u32)>; NAMES.len()],
}

const NOTHING: u32 = 0x7fff_fffe;

pub const X86: usize = 0;
pub const ARM: usize = 1;
pub const MIPS: usize = 2;
pub const PPC: usize = 3;
const COLUMNS: usize = 4;

impl Facts {
    pub fn of(column: usize) -> &'static Facts {
        static ALL: OnceLock<[Facts; COLUMNS]> = OnceLock::new();
        &ALL.get_or_init(|| std::array::from_fn(Self::read))[column]
    }

    fn read(column: usize) -> Facts {
        let mut f = Facts::default();
        let number = |w: &str| match w.strip_prefix("0x") {
            Some(x) => u32::from_str_radix(x, 16).ok(),
            None => w.parse::<i64>().ok().map(|v| v as u32),
        };
        for l in include_str!("facts.txt").lines().filter(|l| !l.starts_with('#')) {
            let w: Vec<&str> = l.split(' ').collect();
            let kind = NAMES.iter().position(|n| *n == w[0]).expect("a known kind");
            f.rows[kind].push((number(w[2 + column]).unwrap_or(NOTHING), number(w[2]).unwrap_or(NOTHING)))
        }
        f.rows.iter_mut().filter(|r| r.iter().all(|(a, b)| a == b)).for_each(Vec::clear);
        f
    }

    pub fn from(&self, k: Fact, v: u32) -> u32 {
        Self::find(self.rows[k as usize].iter().map(|r| (r.0, r.1)), v)
    }

    pub fn to(&self, k: Fact, v: u32) -> u32 {
        Self::find(self.rows[k as usize].iter().map(|r| (r.1, r.0)), v)
    }

    fn find(rows: impl Iterator<Item = (u32, u32)>, v: u32) -> u32 {
        let mut other = false;
        for (a, b) in rows {
            if a == v {
                return b;
            }
            other |= b == v
        }
        if other {
            NOTHING
        } else {
            v
        }
    }

    pub fn flags_from(&self, k: Fact, v: u32) -> u32 {
        Self::each(self.rows[k as usize].iter().map(|r| (r.0, r.1)), v)
    }

    pub fn flags_to(&self, k: Fact, v: u32) -> u32 {
        Self::each(self.rows[k as usize].iter().map(|r| (r.1, r.0)), v)
    }

    fn each(rows: impl Iterator<Item = (u32, u32)>, v: u32) -> u32 {
        let (mut known, mut out) = (0, 0);
        for (a, b) in rows.filter(|(a, b)| *a != NOTHING && *b != NOTHING) {
            known |= a | b;
            if v & a != 0 {
                out |= b
            }
        }
        v & !known | out
    }

    pub fn differs(&self, k: Fact) -> bool {
        !self.rows[k as usize].is_empty()
    }

    pub fn signals_from(&self, v: u64) -> u64 {
        Self::moved(self.rows[Fact::Sig as usize].iter().map(|r| (r.0, r.1)), v)
    }

    pub fn signals_to(&self, v: u64) -> u64 {
        Self::moved(self.rows[Fact::Sig as usize].iter().map(|r| (r.1, r.0)), v)
    }

    fn moved(rows: impl Iterator<Item = (u32, u32)>, v: u64) -> u64 {
        let (mut known, mut out) = (0, 0);
        for (a, b) in rows {
            known |= 1 << (a - 1) | 1 << (b - 1);
            out |= (v >> (a - 1) & 1) << (b - 1)
        }
        v & !known | out
    }

    /// Converts an `ioctl` request, whose direction and size bits differ on MIPS and PowerPC.
    pub fn request_from(&self, v: u32) -> u32 {
        if !self.differs(Fact::Ioctl) {
            return v;
        }
        match self.from(Fact::Ioctl, v) {
            n if n != v => n,
            _ if self.rows[Fact::Ioctl as usize].iter().any(|r| r.0 == v) || v >> 29 == 0 => v,
            _ => {
                // there 1 is none, 2 read, 4 write; here 0 is none, 1 write, 2 read
                let way = (v >> 31 & 1) | (v >> 30 & 1) << 1;
                v & 0x1fff_ffff | way << 30
            }
        }
    }

    pub fn request_to(&self, v: u32) -> u32 {
        if !self.differs(Fact::Ioctl) || self.rows[Fact::Ioctl as usize].iter().any(|r| r.1 == v) {
            return self.to(Fact::Ioctl, v);
        }
        match v >> 30 {
            0 => v,
            way => v & 0x1fff_ffff | (way & 1) << 31 | (way >> 1) << 30,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_and_back() {
        let mips = Facts::of(MIPS);
        assert_eq!((mips.to(Fact::Errno, 38), mips.from(Fact::Errno, 89), mips.to(Fact::Errno, 2)), (89, 38, 2));
        assert_eq!((mips.signals_from(1 << 17), mips.signals_to(1 << 17)), (1 << 16, 1 << 24));
        assert_eq!((mips.flags_from(Fact::Open, 0x80108), mips.flags_from(Fact::Open, 0x40)), (0x80440, 0));
        assert_eq!(mips.from(Fact::Fcntl, 12), NOTHING);
        for c in 0..COLUMNS {
            let f = Facts::of(c);
            for k in [Fact::Errno, Fact::Sig, Fact::Level, Fact::Limit, Fact::How, Fact::Option] {
                let rows: Vec<u32> = include_str!("facts.txt")
                    .lines()
                    .filter(|l| l.starts_with(NAMES[k as usize]))
                    .filter_map(|l| l.split(' ').nth(2)?.parse().ok())
                    .collect();
                assert!(rows.iter().all(|v| f.from(k, f.to(k, *v)) == *v), "{c} {k:?}")
            }
            for s in 1..=64u32 {
                assert_eq!(f.signals_from(f.signals_to(1 << (s - 1))), 1 << (s - 1), "{c} {s}")
            }
        }
    }

    #[test]
    fn requests() {
        let ppc = Facts::of(PPC);
        assert_eq!(
            (ppc.request_from(0x402c7413), ppc.request_from(0x40045430), ppc.request_from(0x40044100)),
            (0x5401, 0x80045430, 0x80044100)
        );
        assert_eq!(
            (ppc.request_to(0x80044100), ppc.request_to(0x5401), ppc.request_to(0x8b01)),
            (0x40044100, 0x402c7413, 0x8b01)
        );
        assert_eq!(Facts::of(ARM).request_from(0x80045430), 0x80045430);
    }
}
