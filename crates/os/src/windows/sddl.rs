//! Security descriptors in their text form, SDDL: `D:P(A;;FA;;;SY)`.

use super::secure::*;
use super::token::{self, sid, Sid};

const NAMES: &[(&str, u64, &[u32])] = &[
    ("SY", 5, &[18]),
    ("LS", 5, &[19]),
    ("NS", 5, &[20]),
    ("IU", 5, &[4]),
    ("SU", 5, &[6]),
    ("AN", 5, &[7]),
    ("AU", 5, &[11]),
    ("RC", 5, &[12]),
    ("WD", 1, &[0]),
    ("CO", 3, &[0]),
    ("CG", 3, &[1]),
    ("OW", 3, &[4]),
    ("AC", 15, &[2, 1]),
    ("BA", 5, &[32, 544]),
    ("BU", 5, &[32, 545]),
    ("BG", 5, &[32, 546]),
    ("PU", 5, &[32, 547]),
    ("SO", 5, &[32, 549]),
    ("BO", 5, &[32, 551]),
    ("NO", 5, &[32, 556]),
    ("MU", 5, &[32, 558]),
    ("LU", 5, &[32, 559]),
    ("LW", 16, &[4096]),
    ("ME", 16, &[8192]),
    ("HI", 16, &[12288]),
    ("SI", 16, &[16384]),
];

const FLAGS: [(&str, u8); 5] =
    [("OI", OBJECTS), ("CI", FOLDERS), ("NP", ONE_LEVEL), ("IO", ONLY_BELOW), ("ID", INHERITED)];
const SETS: [(&str, u32); 6] =
    [("FA", 0x1f_01ff), ("FR", 0x12_0089), ("FW", 0x12_0116), ("FX", 0x12_00a0), ("KA", 0xf_003f), ("KR", 0x2_0019)];
const BITS: [(&str, u32); 17] = [
    ("CC", 1),
    ("DC", 2),
    ("LC", 4),
    ("SW", 8),
    ("RP", 0x10),
    ("WP", 0x20),
    ("DT", 0x40),
    ("LO", 0x80),
    ("CR", 0x100),
    ("SD", 0x1_0000),
    ("RC", 0x2_0000),
    ("WD", 0x4_0000),
    ("WO", 0x8_0000),
    ("GA", 1 << 28),
    ("GX", 1 << 29),
    ("GW", 1 << 30),
    ("GR", 1 << 31),
];

pub fn who(s: &str) -> Option<Sid> {
    account(s).filter(|a| a.1.is_empty()).map(|a| a.0)
}

/// An account at the start of the text, and the rest. Names with `@` are an extension of this crate.
fn account(s: &str) -> Option<(Sid, &str)> {
    if let Some(rest) = s.strip_prefix("S-1-") {
        let end = rest.find(|c: char| !c.is_ascii_digit() && c != '-').unwrap_or(rest.len());
        let mut n = rest[..end].split('-').map(|n| n.parse::<u64>().ok());
        let auth = n.next()??;
        return Some((Sid(auth, n.map(|n| n.map(|n| n as u32)).collect::<Option<_>>()?), &rest[end..]));
    }
    let who = match s.get(..2)? {
        "@U" => sid(MARK, &[crate::owner::RID]),
        "@N" => sid(MARK, &[513]),
        "LA" => sid(MARK, &[500]),
        "@T" => installer(),
        "@L" => token::logon_sid(),
        "@R" => sid(
            15,
            &[3, 1024, 1065365936, 1281604716, 3511738428, 1654721687, 432734479, 3232135806, 4053264122, 3456934681],
        ),
        "@A" => sid(15, &[2, 2]),
        n => NAMES.iter().find(|x| x.0 == n).map(|x| sid(x.1, x.2))?,
    };
    Some((who, &s[2..]))
}

fn mask(mut s: &str) -> Option<u32> {
    if let Some(h) = s.strip_prefix("0x") {
        return u32::from_str_radix(h, 16).ok();
    }
    if s.starts_with(|c: char| c.is_ascii_digit()) {
        return s.parse().ok();
    }
    let mut v = 0;
    while !s.is_empty() {
        let name = s.get(..2)?;
        v |= SETS.iter().chain(&BITS).find(|x| x.0 == name)?.1;
        s = &s[2..]
    }
    Some(v)
}

fn kept(s: &str) -> Option<u32> {
    s.as_bytes().chunks(2).try_fold(0, |v, c| Some(v | 1 << ["NW", "NR", "NX"].iter().position(|n| n.as_bytes() == c)?))
}

pub fn from_text(text: &str) -> Option<Sd> {
    let (mut sd, mut s) = (Sd { control: RELATIVE, ..Default::default() }, text);
    while !s.is_empty() {
        let (part, rest) = (s.get(..2)?, &s[2..]);
        if part == "O:" || part == "G:" {
            let (who, rest) = account(rest)?;
            *(if part == "O:" { &mut sd.owner } else { &mut sd.group }) = Some(who);
            s = rest;
            continue;
        }
        if part != "D:" && part != "S:" {
            return None;
        }
        let (dacl, mut rest) = (part == "D:", rest);
        while let Some(c) = rest.chars().next().filter(|c| *c != '(' && rest.as_bytes().get(1) != Some(&b':')) {
            let bit = match c {
                'P' => GUARD_DACL,
                'A' => AUTO_DACL,
                'I' => 0,
                _ => return None,
            };
            sd.control |= if dacl { bit } else { bit << 1 };
            rest = &rest[1..]
        }
        let mut list = vec![];
        while let Some(r) = rest.strip_prefix('(') {
            let (one, after) = r.split_once(')')?;
            let f: Vec<&str> = one.split(';').collect();
            let kind = ["A", "D"]
                .iter()
                .position(|k| *k == f[0])
                .map_or((f[0] == "ML").then_some(LABEL), |k| Some(k as u8))?;
            let flags = f.get(1)?.as_bytes().chunks(2).map(|c| FLAGS.iter().find(|x| x.0.as_bytes() == c).map(|x| x.1));
            let flags = flags.collect::<Option<Vec<u8>>>()?.iter().fold(0, |a, b| a | b);
            let rights = if kind == LABEL { kept(f.get(2)?)? } else { mask(f.get(2)?)? };
            list.push(Ace::new(kind, flags, rights, &account(f.get(5)?)?.0));
            rest = after
        }
        if dacl {
            (sd.dacl, sd.control) = (Some(list), sd.control | HAS_DACL)
        } else {
            (sd.sacl, sd.control) = (Some(list), sd.control | HAS_SACL)
        }
        s = rest
    }
    Some(sd)
}

fn account_text(s: &Sid) -> String {
    NAMES.iter().find(|x| sid(x.1, x.2) == *s).map_or_else(|| s.text(), |x| x.0.into())
}

fn mask_text(v: u32) -> String {
    if let Some(s) = SETS.iter().find(|s| s.1 == v) {
        return s.0.into();
    }
    if v & !BITS.iter().fold(0, |a, b| a | b.1) != 0 || v == 0 {
        return format!("{v:#x}");
    }
    BITS.iter().filter(|b| v & b.1 != 0).map(|b| b.0).collect()
}

pub fn text(sd: &Sd, info: u32) -> String {
    let mut out = String::new();
    for (bit, name, who) in [(1, "O:", &sd.owner), (2, "G:", &sd.group)] {
        if let Some(s) = who.as_ref().filter(|_| info & bit != 0) {
            out += name;
            out += &account_text(s)
        }
    }
    if info & 4 != 0 && sd.control & HAS_DACL != 0 {
        out += "D:";
        out += if sd.control & GUARD_DACL != 0 { "P" } else { "" };
        out += if sd.control & AUTO_DACL != 0 { "AI" } else { "" };
        for a in sd.dacl.iter().flatten() {
            let flags: String = FLAGS.iter().filter(|f| a.flags & f.1 != 0).map(|f| f.0).collect();
            let who = a.who().map_or(String::new(), |s| account_text(&s));
            out += &format!("({};{flags};{};;;{who})", if a.kind == 1 { "D" } else { "A" }, mask_text(a.mask))
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_and_back() {
        for t in [
            "O:BAG:SYD:AI(A;ID;0x1f019f;;;BA)(A;OICIIO;GXGR;;;S-1-5-80-1-2)",
            "O:SYG:SYD:PAI(D;;FA;;;AU)(A;CIIOID;SDGR;;;BU)",
            "D:(A;;FR;;;WD)",
        ] {
            assert_eq!(text(&from_text(t).unwrap(), 7), t)
        }
        let label = from_text("O:LAD:(A;;7;;;SY)S:(ML;;NRNW;;;ME)").unwrap();
        assert_eq!((label.sacl.unwrap()[0].mask, label.dacl.unwrap()[0].mask), (3, 7));
        for t in ["S:(ML;;QQ;;;ME)", "D:(A;;FA;;;ZZ)", "D:(A;;FA", "X:", "O:"] {
            assert!(from_text(t).is_none(), "{t}")
        }
    }
}
