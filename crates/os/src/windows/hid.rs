//! The keyboard and mouse as HID devices: their capabilities in the preparsed form that `hid.dll`
//! reads, and their names.

use super::control::Control;
use super::*;

/// One row of a report: usage page, first and last usage, bits per value, count, first bit, and
/// value range.
struct Row {
    page: u16,
    usage: (u16, u16),
    bits: u16,
    count: u16,
    at: u16,
    range: (i32, i32),
    /// Flags of the main item: 0 array, 2 one bit per usage, 6 relative movement.
    field: u32,
    within: u16,
}

struct Kind {
    page: u16,
    usage: u16,
    report: u8,
    input: &'static [Row],
    output: &'static [Row],
    inner: Option<(u16, u16)>,
}

const fn row(
    page: u16,
    usage: (u16, u16),
    (bits, count, at): (u16, u16, u16),
    range: (i32, i32),
    field: u32,
    within: u16,
) -> Row {
    Row { page, usage, bits, count, at, range, field, within }
}

const KINDS: [Kind; 4] = [
    Kind {
        page: 1,
        usage: 6,
        report: 0,
        input: &[row(7, (0xe0, 0xe7), (1, 8, 0), (0, 0), 2, 0), row(7, (0, 0xff), (8, 6, 16), (0, 0xff), 0, 0)],
        output: &[row(8, (1, 3), (1, 3, 0), (0, 0), 2, 0)],
        inner: None,
    },
    Kind {
        page: 1,
        usage: 2,
        report: 0,
        input: &[
            row(9, (1, 3), (1, 3, 0), (0, 0), 2, 1),
            row(1, (0x31, 0x31), (8, 1, 16), (-127, 127), 6, 1),
            row(1, (0x30, 0x30), (8, 1, 8), (-127, 127), 6, 1),
            row(1, (0x38, 0x38), (8, 1, 24), (-127, 127), 6, 1),
        ],
        output: &[],
        inner: Some((1, 1)),
    },
    Kind {
        page: 12,
        usage: 1,
        report: 1,
        input: &[row(12, (1, 0x23c), (16, 1, 0), (1, 0x23c), 0, 0)],
        output: &[],
        inner: None,
    },
    Kind {
        page: 1,
        usage: 0x80,
        report: 2,
        input: &[row(1, (0x81, 0x83), (1, 3, 0), (0, 0), 2, 0)],
        output: &[],
        inner: None,
    },
];

fn len(rows: &[Row]) -> u16 {
    rows.iter().map(|r| r.at + r.bits * r.count).max().map_or(0, |b| b.div_ceil(8) + 1)
}

fn table(k: &Kind) -> Vec<u8> {
    let (i, o) = (k.input.len() as u16, k.output.len() as u16);
    let nodes = 1 + k.inner.is_some() as u16;
    let mut b = Bytes::new().raw(b"HidP KDR").u16(k.usage).u16(k.page).u32(0);
    for v in [0, i, i, len(k.input), i, o, i + o, len(k.output), i + o, 0, i + o, 0, (i + o) * 104, nodes] {
        b = b.u16(v)
    }
    for rows in [k.input, k.output] {
        let mut data = 0;
        for r in rows {
            let (byte, all, start) = (1 + r.at / 8, r.bits * r.count, b.0.len());
            let (page, usage) = if r.within == 0 { (k.page, k.usage) } else { k.inner.unwrap() };
            let button = r.field != 6;
            let several = r.usage.0 != r.usage.1;
            let last = data + r.usage.1 - r.usage.0;
            b = b
                .u16(r.page)
                .u8(k.report)
                .u8((r.at % 8) as u8)
                .u16(r.bits)
                .u16(r.count)
                .u16(byte)
                .u16(all)
                .u32(r.field);
            b = b.u16(byte + (r.at % 8 + all).div_ceil(8)).u16(r.within).u16(page).u16(usage);
            b = b.u32(if button { 0xc } else { 0 } | if several { 0x10 } else { 0 }).to(start + 60);
            b = b.u16(r.usage.0).u16(r.usage.1).u64(0).u16(data).u16(last);
            b = if button { b } else { b.u32(0) }.u32(r.range.0 as u32).u32(r.range.1 as u32).to(start + 104);
            data = last + 1
        }
    }
    b = b.u16(k.usage).u16(k.page).u16(0).u16(nodes - 1).u16(0).u16(nodes - 1).u32(1);
    if let Some((page, usage)) = k.inner {
        b = b.u16(usage).u16(page).u64(0).u32(0)
    }
    let end = b.0.len() + 104;
    b.to(end).0
}

pub fn product(x: &devices::Device) -> &'static str {
    if x.id.contains("C077") {
        "USB Optical Mouse"
    } else {
        "USB Keyboard"
    }
}

pub fn control(m: &mut Machine, x: &devices::Device, c: &Control) -> Result<(u32, u64), Out> {
    let is = |k: &&Kind| x.hardware.iter().any(|h| h.ends_with(&format!("UP:{:04X}_U:{:04X}", k.page, k.usage)));
    let k = KINDS.iter().find(is).unwrap();
    let mouse = x.id.contains("C077");
    let product = product(x);
    let b = match c.code {
        0xb_01a8 => {
            let (product, version) = if mouse { (0xc077, 0x7200) } else { (0xc31c, 0x6402) };
            Bytes::new().u32(table(k).len() as u32).u16(0).u16(0x46d).u16(product).u16(version).0
        }
        0xb_0193 => table(k),
        0xb_01be => wide0(product),
        0xb_01ba => wide0("Logitech"),
        0xb_01e2 => match c.read(m)?.first() {
            Some(1) => wide0("Logitech"),
            Some(2) => wide0(product),
            _ => return Ok((st::INVALID_PARAMETER, 0)),
        },
        0xb_01c2 => return Ok((st::INVALID_PARAMETER, 0)),
        0xb_01a0 => 32u32.to_le_bytes().to_vec(),
        0xb_01a1 | 0xb_0197 => return Ok((st::SUCCESS, 0)),
        0xb_019a => return Ok((st::UNSUCCESSFUL, 0)),
        0xb_0191 | 0xb_0192 | 0xb_01a2 | 0xb_0195 | 0xb_01e6 => return Ok((st::INVALID_DEVICE_REQUEST, 0)),
        _ => return c.unknown(m, &format!("the HID device {}", x.id)),
    };
    c.give(m, &b)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_keyboard_as_everywhere() {
        let t = table(&KINDS[0]);
        let part = |i: usize, n: usize| t[i..i + n].iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(t.len(), 476);
        assert_eq!(part(8, 36), "060001000000000000000200020009000200010003000200030000000300000038010100");
        assert_eq!(part(44 + 104, 28), "0700000008000600030030000000000009000000010006001c000000");
        assert_eq!(part(44 + 104 + 60, 24), "0000ff0000000000000000000800070100000000ff000000");
        assert_eq!((len(KINDS[1].input), table(&KINDS[1]).len()), (5, 44 + 4 * 104 + 2 * 16 + 104));
    }
}
