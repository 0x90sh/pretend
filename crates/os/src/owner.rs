//! Identity of the emulated computer: user, names, serial numbers and addresses. Everything that
//! reports one of them reads it here, so all places agree. All values are invented.

use pretend_keep::Keep;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Keep)]
pub struct Owner {
    pub user: String,
    pub host: String,
    pub sid: [u32; 3],
    pub volume: u32,
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub link_local: Ipv6Addr,
    pub router: [u8; 6],
    pub machine: u128,
    pub boot: u128,
    pub card: u128,
    pub disk: u128,
    pub place: u32,
    pub disk_serial: String,
    pub board_serial: String,
    pub board: [u8; 10],
    pub product: String,
    pub chance: u64,
    /// The DNS name of the domain that the computer belongs to, or empty.
    pub domain: String,
}

pub const WORKGROUP: &str = "WORKGROUP";
pub const CONTROLLER: &str = "DC01";
pub const RID: u32 = 1001;

const USERS: &[&str] = &[
    "adam", "andrea", "anna", "ben", "carlos", "chris", "clara", "daniel", "david", "elena", "emma", "eric", "eva",
    "felix", "frank", "hannah", "ines", "jakob", "james", "jan", "jonas", "julia", "karin", "kate", "laura", "leon",
    "lisa", "lucas", "maria", "mark", "martin", "michael", "mona", "nick", "nina", "oliver", "paul", "peter", "rachel",
    "robert", "sam", "sandra", "sarah", "simon", "sofia", "stefan", "susan", "thomas", "tim", "tina", "tom", "victor",
];

impl Owner {
    pub fn usual(windows: bool) -> Owner {
        Owner {
            user: "alex".into(),
            host: if windows { "DESKTOP-4T7K2QX" } else { "workstation" }.into(),
            sid: [2_914_605_377, 1_187_340_922, 3_375_096_418],
            volume: 0x5e3a_1c07,
            mac: if windows { [0x7c, 0x10, 0xc9, 0x3b, 0x0e, 0x71] } else { [0xd8, 0x5e, 0xd3, 0x1a, 0x6c, 0x42] },
            ip: Ipv4Addr::new(192, 168, 1, 37),
            link_local: Ipv6Addr::new(0xfe80, 0, 0, 0, 0x3a6f, 0x91d2, 0x47be, 0x0c05),
            router: if windows { [0x3c, 0xa6, 0x2f, 0x51, 0xd0, 0x08] } else { [0x3c, 0x37, 0x12, 0x9e, 0x04, 0xb1] },
            machine: if windows {
                0x4e0b7c52_93a1_4d6f_8f27_b1c60d95ae38
            } else {
                0x5f0c6f4d_1c0b_4b9d_9a3e_2f7e8a61c2d4
            },
            boot: 0x7d1b0a3e_52c4_4c0f_8a5e_0b9f6ad1c2e7,
            card: 0x8f1c2d77_5b0e_4e63_9a31_6c0f2b7d94e1,
            disk: 0x9e3a1f5c_d742_4c0b_913e_602fa817cc05,
            place: 0x2f0b_6a41,
            disk_serial: "0025_3841_21B4_8C6E.".into(),
            board_serial: "220518734601283".into(),
            board: [0x40, 0x1e, 0xc2, 0x9a, 0x7d, 0x35, 0xe8, 0x11, 0x9c, 0x43],
            product: "00330-80000-00000-AA214".into(),
            chance: 0,
            domain: String::new(),
        }
    }

    pub fn new(windows: bool, seed: u64, user: Option<&str>) -> Owner {
        if seed == 1 {
            let me = Owner::usual(windows);
            return Owner { user: user.map_or(me.user, |u| u.into()), ..me };
        }
        let d = &mut Dice(seed ^ 0x6f77_6e65_7220_6f66);
        let some = d.pick(USERS);
        let user = user.unwrap_or(some).to_string();
        let mut letters =
            |n: usize| (0..n).map(|_| *d.pick(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") as char).collect::<String>();
        let host = if windows {
            format!("DESKTOP-{}", letters(7))
        } else {
            format!("{user}-{}", d.pick(&["desktop", "pc", "home", "ubuntu", "work"]))
        };
        let asus = [[0x7c, 0x10, 0xc9], [0x04, 0x42, 0x1a], [0x50, 0xeb, 0xf6], [0xa0, 0x36, 0xbc], [0xc8, 0x7f, 0x54]];
        let gigabyte = [[0xd8, 0x5e, 0xd3], [0x74, 0x56, 0x3c], [0x18, 0xc0, 0x4d], [0xb4, 0x2e, 0x99]];
        let maker = if windows { *d.pick(&asus) } else { *d.pick(&gigabyte) };
        let router = *d.pick(&[[0x3c, 0xa6, 0x2f], [0x3c, 0x37, 0x12]]);
        let mut card = |[a, b, c]: [u8; 3]| [a, b, c, d.next() as u8, d.next() as u8, d.next() as u8];
        let (mac, router) = (card(maker), card(router));
        let far = d.next();
        Owner {
            user,
            host,
            sid: [(); 3].map(|_| d.next() as u32),
            volume: d.next() as u32,
            mac,
            ip: Ipv4Addr::new(192, 168, 1, 20 + d.below(180) as u8),
            link_local: Ipv6Addr::from((0xfe80u128) << 112 | far as u128),
            router,
            machine: d.uuid(),
            boot: d.uuid(),
            card: d.uuid(),
            disk: d.uuid(),
            place: d.next() as u32 & 0x3fff_ffff,
            disk_serial: format!("0025_38{:02X}_{:04X}_{:04X}.", d.below(256), d.below(1 << 16), d.below(1 << 16)),
            board_serial: format!(
                "{}{:02}{:02}{:09}",
                22 + d.below(2),
                1 + d.below(12),
                1 + d.below(28),
                d.below(1_000_000_000)
            ),
            board: std::array::from_fn(|_| d.next() as u8),
            product: format!("00330-80000-00000-AA{:03}", d.below(1000)),
            chance: d.next() | 1,
            domain: String::new(),
        }
    }

    pub fn home(&self) -> String {
        format!(r"C:\Users\{}", self.user)
    }

    /// The short name of the domain, if there is one.
    pub fn flat(&self) -> Option<String> {
        let first = self.domain.split('.').next().filter(|d| !d.is_empty())?;
        Some(first.chars().take(15).collect::<String>().to_uppercase())
    }

    pub fn group(&self) -> String {
        self.flat().unwrap_or(WORKGROUP.into())
    }

    /// The domain part of the user's account, which is the computer itself without a domain.
    pub fn realm(&self, host: &str) -> String {
        self.flat().unwrap_or(host.into())
    }

    /// SID and GUID of the domain, made from its name.
    pub fn domain_ids(&self) -> ([u32; 3], u128) {
        let mut d = Dice(self.domain.bytes().fold(0x646f_6d61, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3)));
        ([(); 3].map(|_| d.next() as u32), d.uuid())
    }

    pub fn name(&self) -> String {
        let mut c = self.user.chars();
        c.next().map_or(String::new(), |first| first.to_uppercase().chain(c).collect())
    }
}

pub fn text(id: u128) -> String {
    let t = format!("{id:032x}");
    [&t[..8], &t[8..12], &t[12..16], &t[16..20], &t[20..]].join("-")
}

/// A GUID in the byte order of Windows, with the first three fields in little endian.
pub fn guid(id: u128) -> [u8; 16] {
    let mut b = id.to_be_bytes();
    b[..4].reverse();
    b[4..6].reverse();
    b[6..8].reverse();
    b
}

pub struct Dice(pub u64);
impl Dice {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let x = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let x = (x ^ x >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ x >> 31
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn pick<'a, T>(&mut self, all: &'a [T]) -> &'a T {
        &all[self.below(all.len() as u64) as usize]
    }

    pub fn uuid(&mut self) -> u128 {
        let x = (self.next() as u128) << 64 | self.next() as u128;
        x & !(0xf << 76 | 3 << 62) | 4 << 76 | 2 << 62
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_seed_has_its_own() {
        for windows in [true, false] {
            let all: Vec<Owner> = (1..200).map(|s| Owner::new(windows, s, None)).collect();
            assert_eq!(all[0], Owner::usual(windows));
            assert_eq!(all[7], Owner::new(windows, 8, None));
            assert_eq!(Owner::new(windows, 8, Some("kim")).sid, all[7].sid);
            for (i, a) in all.iter().enumerate() {
                assert!(all[..i]
                    .iter()
                    .all(|b| a.mac != b.mac && a.sid != b.sid && a.volume != b.volume && a.machine != b.machine));
                assert!(!windows || all[..i].iter().all(|b| a.host != b.host));
                assert!(a.host.len() <= 15 || !windows, "{a:?}");
                assert_eq!((a.machine >> 76 & 0xf, a.machine >> 62 & 3), (4, 2));
            }
        }
        assert_eq!(text(guid_back(guid(Owner::usual(true).card))), "8f1c2d77-5b0e-4e63-9a31-6c0f2b7d94e1");
    }

    #[test]
    fn a_domain_has_two_names() {
        let mut me = Owner::usual(true);
        assert_eq!((me.group(), me.realm("PC")), ("WORKGROUP".into(), "PC".into()));
        me.domain = "corp.example".into();
        assert_eq!((me.group(), me.realm("PC")), ("CORP".into(), "CORP".into()));
        let ids = me.domain_ids();
        me.domain = "other.example".into();
        assert!(ids != me.domain_ids() && ids.0 != me.sid);
    }

    fn guid_back(b: [u8; 16]) -> u128 {
        u128::from_be_bytes(guid(u128::from_be_bytes(b)))
    }
}
