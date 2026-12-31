//! SMBIOS and ACPI tables of the simulated machine.

use super::*;
use crate::owner::Dice;

pub fn tables(m: &mut Machine, buf: u64, size: u64, needed: u64) -> Result<Bytes, Out> {
    let size = size as u32;
    let told = |m: &mut Machine, n: u32| if needed != 0 { m.cpu.write_u32(needed, n) } else { Ok(()) };
    if size < 16 {
        told(m, 16)?;
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let head = m.cpu.read_vec(buf, 16)?;
    let u32_at = |i: usize| u32::from_le_bytes(head[i..i + 4].try_into().unwrap());
    let (who, action, id) = (u32_at(0), u32_at(4), u32_at(8));
    let table: Result<Vec<u8>, u32> = match (&who.to_be_bytes(), action) {
        (b"RSMB", 0) => Ok(vec![0; 4]),
        (b"RSMB", 1) => Ok(smbios(m)),
        (b"RSMB", _) => Err(st::INVALID_PARAMETER_1),
        (b"ACPI", 0) => Ok(ACPI.iter().flat_map(|(n, _)| n.bytes()).collect()),
        (b"ACPI", 1) => match ACPI.iter().find(|(n, _)| n.as_bytes() == id.to_le_bytes()) {
            Some((name, len)) => Ok(acpi(name, *len)),
            None => Err(st::NOT_FOUND),
        },
        (b"ACPI", _) => Err(st::NOT_IMPLEMENTED),
        _ => {
            told(m, 0)?;
            return Err(Out::St(st::NOT_IMPLEMENTED));
        }
    };
    let t = match table {
        Ok(t) => t,
        Err(e) => {
            told(m, size)?;
            return Err(Out::St(e));
        }
    };
    if (size as usize) < 16 + t.len() {
        m.cpu.write_u32(buf + 12, t.len() as u32)?;
        told(m, 16 + t.len() as u32)?;
        return Err(Out::St(st::BUFFER_TOO_SMALL));
    }
    Ok(Bytes::new().raw(&head[..12]).u32(t.len() as u32).raw(&t))
}

const ACPI: &[(&str, usize)] = &[
    ("FACP", 276),
    ("FIDT", 156),
    ("SSDT", 2216),
    ("MCFG", 60),
    ("APIC", 212),
    ("HPET", 56),
    ("LPIT", 204),
    ("DBG2", 84),
    ("BGRT", 56),
    ("TPM2", 76),
    ("WSMT", 40),
];

fn acpi(name: &str, len: usize) -> Vec<u8> {
    let b = Bytes::new()
        .raw(name.as_bytes())
        .u32(len as u32)
        .u8(6)
        .u8(0)
        .raw(b"ALASKA")
        .raw(b"A M I  ")
        .u8(0)
        .u32(0x0107_2009)
        .raw(b"AMI ")
        .u32(0x0001_0013);
    let mut b = b.to(len).0;
    b.truncate(len);
    let sum = b.iter().fold(0u8, |a, x| a.wrapping_add(*x));
    b[9] = 0u8.wrapping_sub(sum);
    b
}

pub fn smbios(m: &Machine) -> Vec<u8> {
    let (c, me) = (&m.cpu, &m.sys.world.me);
    let model = c.profile.model();
    let [sign, _, _, has] = pretend_core::model::cpuid(c, 1, 0);
    let (count, cores) = (c.profile.cores as u8, (c.profile.cores / c.profile.threads()) as u8);
    let (base, turbo) = model.speeds();
    let mut t = Bytes::new();
    let mut handle = 0;
    let mut add = |kind: u8, data: &[u8], texts: &[&str]| {
        let mut b = std::mem::take(&mut t).u8(kind).u8(4 + data.len() as u8).u16(handle).raw(data);
        for s in texts {
            b = b.raw(s.as_bytes()).u8(0)
        }
        t = if texts.is_empty() { b.u16(0) } else { b.u8(0) };
        handle += 1;
    };
    let bios = Bytes::new()
        .u8(1)
        .u8(2)
        .u16(0xf000)
        .u8(3)
        .u8(255)
        .u64(0x0f8b_9880)
        .u16(0x0d03)
        .u8(5)
        .u8(27)
        .u8(255)
        .u8(255)
        .u16(32)
        .0;
    add(0, &bios, &["American Megatrends Inc.", "2212", "08/21/2023"]);
    let system = Bytes::new().u8(1).u8(2).u8(3).u8(4).raw(&me.board).raw(&me.mac).u8(6).u8(5).u8(6).0;
    add(
        1,
        &system,
        &["ASUS", "System Product Name", "System Version", "System Serial Number", "SKU", "To be filled by O.E.M."],
    );
    let board = Bytes::new().u8(1).u8(2).u8(3).u8(4).u8(5).u8(9).u8(6).u16(3).u8(10).u8(0).0;
    add(
        2,
        &board,
        &["ASUSTeK COMPUTER INC.", "PRIME Z690-P D4", "Rev 1.xx", &me.board_serial, "Default string", "Default string"],
    );
    let case = Bytes::new().u8(1).u8(3).u8(2).u8(3).u8(4).u8(3).u8(3).u8(3).u8(3).u32(0).u8(0).u8(1).u8(0).u8(0).0;
    add(3, &case, &["Default string", "Default string", "Default string", "Default string"]);
    for (level, name) in [(1, "L1 Cache"), (2, "L2 Cache"), (3, "L3 Cache")] {
        let list = || model.caches().iter().filter(|c| c.level == level);
        let size = list().map(|c| c.size()).sum::<u32>() * if level == 3 { 1 } else { cores as u32 };
        // in units of 1 KB, or of 64 KB when the top bit is set
        let size = if size < 0x8000 { size } else { 0x8000 | size / 64 } as u16;
        let ways = match list().last().map_or(0, |c| c.ways) {
            8 => 7,
            12 => 9,
            16 => 8,
            _ => 2,
        };
        let d = Bytes::new()
            .u8(1)
            .u16(0x180 | (level - 1) as u16)
            .u16(size)
            .u16(size)
            .u16(0x20)
            .u16(0x20)
            .u8(0)
            .u8(if level == 1 { 4 } else { 5 })
            .u8(5)
            .u8(ways)
            .0;
        add(7, &d, &[name])
    }
    let family = [("i3-", 206), ("i5-", 205), ("i7", 198), ("i9-", 207)]
        .iter()
        .find(|f| model.brand.contains(f.0))
        .map_or(2, |f| f.1);
    let cpu = Bytes::new()
        .u8(1)
        .u8(3)
        .u8(family as u8)
        .u8(2)
        .u32(sign)
        .u32(has)
        .u8(3)
        .u8(0x8c)
        .u16(100)
        .u16(turbo as u16)
        .u16(base as u16)
        .u8(0x41)
        .u8(1);
    let cpu = cpu
        .u16(4)
        .u16(5)
        .u16(6)
        .u8(4)
        .u8(5)
        .u8(6)
        .u8(cores)
        .u8(cores)
        .u8(count)
        .u16(0xfc)
        .u16(family)
        .u16(cores as u16)
        .u16(cores as u16)
        .u16(count as u16)
        .0;
    add(
        4,
        &cpu,
        &[
            "LGA1700",
            "Intel(R) Corporation",
            c.profile.model().brand,
            "To Be Filled By O.E.M.",
            "To Be Filled By O.E.M.",
            "To Be Filled By O.E.M.",
        ],
    );
    let array = Bytes::new().u8(3).u8(3).u8(3).u32(0x0800_0000).u16(0xfffe).u16(4).0;
    add(16, &array, &[]);
    // two modules of the same size. A size of 32 GB and more goes into a field of its own
    let all = m.sys.world.ram.unwrap_or(16 << 30);
    let one = all / 2;
    for (i, bank) in ["Controller0-DIMMA2", "Controller1-DIMMB2"].into_iter().enumerate() {
        let d = Bytes::new()
            .u16(8)
            .u16(0xfffe)
            .u16(64)
            .u16(64)
            .u16((one >> 20).min(0x7fff) as u16)
            .u8(9)
            .u8(0)
            .u8(1)
            .u8(2)
            .u8(26)
            .u16(0x80)
            .u16(3200)
            .u8(3)
            .u8(4)
            .u8(5)
            .u8(6);
        let d = d
            .u8(1)
            .u32(if one >> 20 >= 0x7fff { (one >> 20) as u32 } else { 0 })
            .u16(3200)
            .u16(1200)
            .u16(1200)
            .u16(1200)
            .u8(3)
            .u16(8)
            .u8(0)
            .u32(0)
            .u32(0)
            .u64(0)
            .u64(one)
            .u64(0)
            .u64(0)
            .u32(0)
            .u32(0)
            .0;
        let part = format!("KF3200C16D4/{}GX", (one >> 30).max(1));
        let serial = format!("{:08X}", Dice(me.place as u64 ^ (25 + i as u64) << 40).next() as u32);
        add(17, &d, &[bank, "BANK 0", "Kingston", &serial, "9905744-062.A00G", &part])
    }
    let (top, half) = ((all >> 10) as u32 - 1, (one >> 10) as u32);
    add(19, &Bytes::new().u32(0).u32(top).u16(8).u8(2).u64(0).u64(0).0, &[]);
    for (i, from) in [(0u8, 0), (1, half)] {
        add(
            20,
            &Bytes::new()
                .u32(from)
                .u32(from + half - 1)
                .u16(9 + i as u16)
                .u16(11)
                .u8(1)
                .u8(i + 1)
                .u8(1)
                .u64(0)
                .u64(0)
                .0,
            &[],
        )
    }
    // connector types: 0x12 USB, 0x0b network, 0x1f audio, 0x22 disk
    for (inside, a, outside, b, kind) in [
        ("USB_E12", 0x12, "USB_E12", 0x12, 0x10),
        ("USB_E34", 0x12, "USB_E34", 0x12, 0x10),
        ("U32G1_E5678", 0x12, "U32G1_E5678", 0x12, 0x10),
        ("U32G2X2_C4", 0x12, "U32G2X2_C4", 0x12, 0x10),
        ("LAN", 0, "LAN", 0x0b, 0x1f),
        ("AUDIO", 0, "AUDIO", 0x1f, 0x1d),
        ("HDMI", 0, "HDMI", 0xff, 0x1c),
        ("DP", 0, "DP", 0xff, 0x1c),
        ("SATA6G_1", 0x22, "Not Specified", 0, 0x20),
        ("SATA6G_2", 0x22, "Not Specified", 0, 0x20),
        ("CPU_FAN", 0xff, "Not Specified", 0, 0xff),
    ] {
        add(8, &[1, a, 2, b, kind], &[inside, outside])
    }
    for (i, (name, kind, width, usage, bus, at)) in [
        ("PCIEX16(G5)", 0xc3, 0xd, 3, 0xff, 0xff),
        ("PCIEX16(G3)", 0xb4, 0xa, 3, 0xff, 0xff),
        ("PCIEX1(G3)", 0xb2, 8, 3, 0xff, 0xff),
        ("M.2_1(SOCKET3)", 0x16, 0xa, 4, 1, 0),
    ]
    .into_iter()
    .enumerate()
    {
        add(
            9,
            &Bytes::new()
                .u8(1)
                .u8(kind)
                .u8(width)
                .u8(usage)
                .u8(4)
                .u16(i as u16 + 1)
                .u8(0xc)
                .u8(1)
                .u16(0)
                .u8(bus)
                .u8(at)
                .u8(0)
                .u8(0)
                .0,
            &[name],
        )
    }
    add(10, &[0x83, 1], &["   To Be Filled By O.E.M."]);
    add(11, &[1], &["Default string"]);
    add(12, &[1], &["Default string"]);
    add(13, &Bytes::new().u8(1).u8(1).raw(&[0; 15]).u8(1).0, &["en|US|iso8859-1"]);
    let sensor = |place: u8| Bytes::new().u8(1).u8(place).raw(&[0, 0x80].repeat(5)).u32(0).u16(0x8000).0;
    add(26, &sensor(0x67), &["LM78A"]);
    add(28, &sensor(0x67), &["LM78A"]);
    add(27, &Bytes::new().u16(34).u8(0x67).u8(1).u32(0).u16(0x8000).u8(1).0, &["Cooling Dev 1"]);
    add(29, &sensor(0x67), &["ABC"]);
    add(32, &[0; 7], &[]);
    add(127, &[], &[]);
    let t = t.0;
    Bytes::new().u8(0).u8(3).u8(4).u8(0).u32(t.len() as u32).raw(&t).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Os;
    use crate::owner::Owner;
    use crate::world::World;
    use pretend_core::mem::Mem;

    #[test]
    fn every_module_of_memory_has_its_own_serial_number() {
        let serials = |seed| {
            let m = Machine::new(Mem::new(), Os::Bare, World::of(Owner::new(true, seed, None), true));
            let (all, maker) = (smbios(&m), b"Kingston\0");
            let at = (0..all.len()).filter(|i| all[*i..].starts_with(maker)).map(|i| i + maker.len());
            at.map(|i| String::from_utf8_lossy(&all[i..i + 9]).into_owned()).collect::<Vec<_>>()
        };
        let mut all: Vec<String> = [1, 7, 8].into_iter().flat_map(serials).collect();
        assert_eq!(serials(7), all[2..4]);
        assert!(all.iter().all(|s| s.ends_with('\0') && s[..8].bytes().all(|c| c.is_ascii_hexdigit())), "{all:?}");
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 6)
    }
}
