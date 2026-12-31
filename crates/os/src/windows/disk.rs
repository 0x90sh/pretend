//! Queries about the emulated disk, an ordinary NVMe drive of 500 GB with three partitions.

use super::control::Control;
use super::root::DISK_SIZE;
use super::*;

pub const LENGTH: u64 = 512_110_190_592;
const VENDOR: &str = "NVMe    ";
pub const PRODUCT: &str = "Samsung SSD 980 PRO 500GB";
pub const REVISION: &str = "5B2QGXA7";

pub const PARTS: [([u8; 16], u64, u64, &str); 3] = [
    (
        [0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b],
        1 << 20,
        100 << 20,
        "EFI system partition",
    ),
    (
        [0x16, 0xe3, 0xc9, 0xe3, 0x5c, 0x0b, 0xb8, 0x4d, 0x81, 0x7d, 0xf9, 0x2d, 0xf0, 0x02, 0x15, 0xae],
        101 << 20,
        16 << 20,
        "Microsoft reserved partition",
    ),
    (
        [0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7],
        117 << 20,
        DISK_SIZE,
        "Basic data partition",
    ),
];

fn identity(disk: [u8; 16], i: usize) -> [u8; 16] {
    let mut id = disk;
    id[0] = id[0].wrapping_add(i as u8 + 1);
    id
}

/// The boot entry of the firmware (`EFI_LOAD_OPTION`): the Windows boot manager on the first
/// partition.
pub fn boot_entry(disk: u128) -> Vec<u8> {
    let (_, start, len, _) = PARTS[0];
    let id = identity(crate::owner::guid(disk), 0);
    let file = wide0(r"\EFI\Microsoft\Boot\bootmgfw.efi");
    let path = Bytes::new().u8(4).u8(1).u16(42).u32(1).u64(start / 512).u64(len / 512).raw(&id).u8(2).u8(2);
    let path = path.u8(4).u8(4).u16(file.len() as u16 + 4).raw(&file).u8(0x7f).u8(0xff).u16(4).0;
    let more = Bytes::new()
        .raw(b"WINDOWS\0")
        .u32(1)
        .u32(0x88)
        .u32(0x78)
        .raw(&wide0("BCDOBJECT={9dea862c-5cdd-4e70-acc1-f32b344d4795}"))
        .to(0x78);
    let more = more.u32(1).u32(0x10).u32(4).u8(0x7f).u8(0xff).u16(4).0;
    Bytes::new().u32(1).u16(path.len() as u16).raw(&wide0("Windows Boot Manager")).raw(&path).raw(&more).0
}

fn partition(disk: [u8; 16], i: usize) -> Vec<u8> {
    let (kind, start, len, name) = PARTS[i];
    let id = identity(disk, i);
    let b = Bytes::new().u32(1).u32(0).u64(start).u64(len).u32(i as u32 + 1).u32(0);
    b.raw(&kind).raw(&id).u64(if i == 2 { 0 } else { 1 << 63 }).raw(&to_wide(name)).to(144).0
}

fn geometry() -> Bytes {
    // `DISK_GEOMETRY`: cylinders, media type, tracks, sectors, bytes
    Bytes::new().u64(LENGTH / (255 * 63 * 512)).u32(12).u32(255).u32(63).u32(512)
}

fn device(number: &str) -> Vec<u8> {
    let mut b = Bytes::new().u32(40).u32(0).u8(0).u8(0).u8(0).u8(1).to(40);
    for (i, t) in [VENDOR, PRODUCT, REVISION, number].iter().enumerate() {
        let at = b.0.len() as u32;
        b.put32(12 + i * 4, at);
        b = b.raw(t.as_bytes()).u8(0)
    }
    let n = b.0.len() as u32;
    b.put32(4, n);
    b.put32(28, 17);
    b.0
}

pub fn name(m: &mut Machine, part: Option<usize>, c: &Control) -> Result<(u32, u64), Out> {
    let name = part.map_or(r"\Device\Harddisk0\DR0".into(), |i| format!(r"\Device\HarddiskVolume{}", i + 1));
    let name = to_wide(&name);
    if c.out_len < 4 {
        return Ok((st::INVALID_PARAMETER, 0));
    }
    m.cpu.write(c.out, &(name.len() as u16).to_le_bytes())?;
    if c.out_len < 2 + name.len() as u64 {
        return Ok((st::BUFFER_OVERFLOW, 4));
    }
    m.cpu.write(c.out + 2, &name)?;
    Ok((st::SUCCESS, 2 + name.len() as u64))
}

pub fn control(m: &mut Machine, part: Option<usize>, c: &Control) -> Result<(u32, u64), Out> {
    if c.code == 0x4d_0008 {
        return name(m, part, c);
    }
    let id = crate::owner::guid(m.sys.world.me.disk);
    let b = match c.code {
        0x7_0000 => geometry(),
        0x7_00a0 => geometry().u64(LENGTH).u32(24).u32(1).raw(&id).u32(56).to(112),
        0x7_405c => Bytes::new().u64(part.map_or(LENGTH, |i| PARTS[i].2)),
        0x7_0048 if let Some(i) = part => Bytes(partition(id, i)),
        0x7_0048 => Bytes::new().u32(1).u32(0).u64(0).u64(LENGTH).to(144),
        0x7_0050 => {
            let b = Bytes::new().u32(1).u32(3).raw(&id).u64(34 * 512).u64(LENGTH - 67 * 512).u32(128).u32(0);
            (0..3).fold(b, |b, i| b.raw(&partition(id, i)))
        }
        // `IOCTL_DISK_IS_WRITABLE`, `IOCTL_STORAGE_CHECK_VERIFY`, `IOCTL_DISK_CHECK_VERIFY`,
        // `FSCTL_IS_VOLUME_MOUNTED`
        0x7_0024 | 0x2d_4800 | 0x7_4800 | 0x9_0028 => return Ok((st::SUCCESS, 0)),
        0x2d_0800 if c.out_len >= 4 => Bytes::new().u32(0),
        0x2d_0800 => return Ok((st::SUCCESS, 0)),
        // `IOCTL_DISK_GET_DISK_ATTRIBUTES`
        0x7_00f0 => Bytes::new().u32(16).u32(0).u64(0),
        0x56_0038 if part.is_some() => Bytes::new().u64(0),
        0x56_0014 if part.is_some() => return Ok((st::SUCCESS, 0)),
        0x56_0048 if part.is_some() => Bytes::new().u8(0),
        // `IOCTL_MOUNTDEV_QUERY_STABLE_GUID`
        0x4d_0018 if let Some(i) = part => Bytes::new().raw(&partition(id, i)[0x30..0x40]),
        0x4_1018 => Bytes::new().u32(8).u8(0).u8(0).u8(0).u8(0),
        0x2d_0c04 => Bytes::new()
            .u32(7)
            .u32(1)
            .u64(LENGTH / (255 * 63 * 512))
            .u32(12)
            .u32(255)
            .u32(63)
            .u32(512)
            .u32(1)
            .u32(0x8000_0008),
        0x56_0030 => return Ok((st::UNSUCCESSFUL, 0)),
        0x7_0020 => Bytes::new().u64(0).to(0x38).u64(filetime(root::INSTALLED)).to(88),
        // `IOCTL_STORAGE_GET_DEVICE_NUMBER`
        0x2d_1080 => Bytes::new().u32(7).u32(0).u32(part.map_or(0, |i| i as u32 + 1)),
        0x2d_0c14 => Bytes::new().u32(8).u32(0),
        // `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`
        0x56_0000 if let Some(i) = part => Bytes::new().u32(1).u32(0).u32(0).u32(0).u64(PARTS[i].1).u64(PARTS[i].2),
        0x2d_1400 => {
            let q = c.read(m)?;
            let Some(kind) = q.get(..4).map(|b| u32::from_le_bytes(b.try_into().unwrap())) else {
                return Ok((st::INVALID_PARAMETER, 0));
            };
            if q.get(4).is_some_and(|q| *q == 1) {
                // `PropertyExistsQuery`
                return Ok((
                    if matches!(kind, 0 | 1 | 4 | 6 | 7 | 8 | 11 | 12 | 15) {
                        st::SUCCESS
                    } else {
                        st::INVALID_DEVICE_REQUEST
                    },
                    0,
                ));
            }
            let full = match kind {
                0 => device(&m.sys.world.me.disk_serial),
                1 => {
                    Bytes::new().u32(32).u32(32).u32(0x20_0000).u32(512).u32(3).u8(0).u8(0).u8(0).u8(1).u8(17).to(32).0
                }
                4 => Bytes::new().u32(28).u32(28).u32(2).u32(2).u32(0).u32(2).u32(1).0,
                6 => Bytes::new().u32(28).u32(28).u32(0).u32(0).u32(512).u32(4096).u32(0).0,
                7 => Bytes::new().u32(12).u32(12).u8(0).to(12).0,
                8 => Bytes::new().u32(12).u32(12).u8(1).to(12).0,
                11 => Bytes::new().u32(40).u32(40).to(32).u32(0x800_0000).u32(0x100).0,
                12 => Bytes::new().u32(20).u32(20).to(20).0,
                15 => Bytes::new().u32(12).u32(12).to(12).0,
                9 | 10 | 14 | 17..=47 | 53..=55 => return Ok((st::INVALID_DEVICE_REQUEST, 0)),
                _ => return c.unknown(m, "a disk property"),
            };
            let n = full.len().min(c.out_len as usize);
            m.cpu.write(c.out, &full[..n])?;
            return Ok((st::SUCCESS, n as u64));
        }
        0x7_4080 | 0x7_c084 | 0x7_c088 | 0x4_d004 | 0x4_d014 | 0x4_d02c | 0x4_d030 | 0x4_d008 => {
            return Ok((st::ACCESS_DENIED, 0))
        }
        _ if matches!(c.code >> 16, 9 | 0x56 | 0x4d)
            || matches!(c.code, 0x2d_118c | 0x2d_0c00 | 0x2d_1100 | 0x4_1010) =>
        {
            return Ok((st::INVALID_DEVICE_REQUEST, 0));
        }
        _ if c.code >> 16 == 0x4560 => return Ok((st::ACCESS_DENIED, 0)),
        _ => return c.unknown(m, "the disk"),
    };
    if c.out_len < b.0.len() as u64 {
        return Ok((st::BUFFER_TOO_SMALL, 0));
    }
    c.give(m, &b.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_boot_entry_can_be_read() {
        let b = boot_entry(0x1234_5678_9abc_def0_1122_3344_5566_7788);
        let n = |at: usize| u16::from_le_bytes([b[at], b[at + 1]]) as usize;
        let name = 6 + wide0("Windows Boot Manager").len();
        let (mut at, mut kinds) = (name, vec![]);
        loop {
            kinds.push((b[at], b[at + 1]));
            at += n(at + 2);
            if kinds.last() == Some(&(0x7f, 0xff)) {
                break;
            }
        }
        assert_eq!(kinds, [(4, 1), (4, 4), (0x7f, 0xff)]);
        assert_eq!(at, name + n(4));
        assert_eq!(b.len() - at, 0x88);
        assert_eq!(&b[at..at + 8], b"WINDOWS\0");
    }
}
