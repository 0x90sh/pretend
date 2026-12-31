//! Builds minimal PE images around hand-assembled machine code.

/// Where the code begins in the file.
pub const HEADER: usize = 0x400;

pub fn wrap(code: &[u8], bits: u32, base: u64, entry: u64) -> Vec<u8> {
    let mut v = vec![0u8; HEADER];
    let len = code.len() as u32;
    let put = |v: &mut Vec<u8>, at: usize, b: &[u8]| v[at..at + b.len()].copy_from_slice(b);
    put(&mut v, 0, b"MZ");
    put(&mut v, 0x3c, &0x40u32.to_le_bytes());
    put(&mut v, 0x40, b"PE\0\0");
    let opt: u16 = if bits == 64 { 240 } else { 224 };
    let f = 0x44;
    put(&mut v, f, &(if bits == 64 { 0x8664u16 } else { 0x14c }).to_le_bytes());
    put(&mut v, f + 2, &1u16.to_le_bytes());
    put(&mut v, f + 16, &opt.to_le_bytes());
    put(&mut v, f + 18, &(if bits == 64 { 0x23u16 } else { 0x103 }).to_le_bytes());
    let o = f + 20;
    put(&mut v, o, &(if bits == 64 { 0x20bu16 } else { 0x10b }).to_le_bytes());
    put(&mut v, o + 4, &len.next_multiple_of(0x200).to_le_bytes());
    put(&mut v, o + 16, &(0x1000 + entry as u32).to_le_bytes());
    put(&mut v, o + 20, &0x1000u32.to_le_bytes());
    let image = base - 0x1000;
    if bits == 64 {
        put(&mut v, o + 24, &image.to_le_bytes())
    } else {
        put(&mut v, o + 28, &(image as u32).to_le_bytes())
    }
    let size = (0x1000 + len).next_multiple_of(0x1000);
    for (at, x) in [(32, 0x1000u32), (36, 0x200), (56, size), (60, 0x400)] {
        put(&mut v, o + at, &x.to_le_bytes())
    }
    for (at, x) in [(40, 6u16), (48, 6), (68, 3)] {
        put(&mut v, o + at, &x.to_le_bytes())
    }
    let (sizes, dirs) = if bits == 64 {
        (vec![0x10_0000u64, 0x1000, 0x10_0000, 0x1000], 108)
    } else {
        (vec![0x10_0000, 0x1000, 0x10_0000, 0x1000], 92)
    };
    let w = bits as usize / 8;
    for (i, x) in sizes.iter().enumerate() {
        put(&mut v, o + 72 + i * w, &x.to_le_bytes()[..w])
    }
    put(&mut v, o + dirs, &16u32.to_le_bytes());
    let s = o + opt as usize;
    put(&mut v, s, b".text");
    for (at, x) in [(8, len), (12, 0x1000), (16, len.next_multiple_of(0x200)), (20, 0x400), (36, 0xe000_0020)] {
        put(&mut v, s + at, &x.to_le_bytes())
    }
    v.extend(code);
    v.resize(v.len().next_multiple_of(0x200), 0);
    v
}

pub fn imports(v: &mut [u8], bits: u32, at: u32, len: u32) {
    let o = 0x44 + 20 + if bits == 64 { 112 } else { 96 } + 8;
    v[o..o + 4].copy_from_slice(&at.to_le_bytes());
    v[o + 4..o + 8].copy_from_slice(&len.to_le_bytes())
}
