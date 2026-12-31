//! The container of a PDB: numbered streams in blocks of a file, version 7.0.

const BLOCK: usize = 4096;
/// Blocks that one block of the free map describes.
const MAPPED: usize = BLOCK * 8;

/// Two blocks in every group of `BLOCK` belong to the map of free blocks.
fn next_free(at: &mut usize) -> usize {
    while matches!(*at % BLOCK, 1 | 2) {
        *at += 1
    }
    *at += 1;
    *at - 1
}

pub fn write(streams: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    let mut at = 3;
    let mut place = |bytes: usize| -> Vec<usize> { (0..bytes.div_ceil(BLOCK)).map(|_| next_free(&mut at)).collect() };
    let blocks: Vec<Vec<usize>> = streams.iter().map(|s| place(s.len())).collect();
    let mut directory = (streams.len() as u32).to_le_bytes().to_vec();
    streams.iter().for_each(|s| directory.extend((s.len() as u32).to_le_bytes()));
    blocks.iter().flatten().for_each(|b| directory.extend((*b as u32).to_le_bytes()));
    let list = place(directory.len());
    if list.len() > BLOCK / 4 {
        return Err("the symbol file gets too large".into());
    }
    let map = place(4)[0];
    // the last group needs its two map blocks, even when nothing comes after them
    let count = if at % BLOCK == 1 || at % BLOCK == 2 { at.next_multiple_of(BLOCK) - BLOCK + 3 } else { at };

    let mut out = vec![0; count * BLOCK];
    let mut put = |blocks: &[usize], bytes: &[u8]| {
        for (b, part) in blocks.iter().zip(bytes.chunks(BLOCK)) {
            out[b * BLOCK..][..part.len()].copy_from_slice(part)
        }
    };
    for (s, b) in streams.iter().zip(&blocks) {
        put(b, s)
    }
    put(&list, &directory);
    let numbers: Vec<u8> = list.iter().flat_map(|b| (*b as u32).to_le_bytes()).collect();
    put(&[map], &numbers);
    let mut head = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0".to_vec();
    for v in [BLOCK, 1, count, directory.len(), 0, map] {
        head.extend((v as u32).to_le_bytes())
    }
    put(&[0], &head);
    for group in 0..count.div_ceil(BLOCK) {
        let mut free = vec![0xff; BLOCK];
        for b in group * MAPPED..count.min((group + 1) * MAPPED) {
            free[(b - group * MAPPED) / 8] &= !(1 << (b % 8))
        }
        for k in [1, 2] {
            if group * BLOCK + k < count {
                put(&[group * BLOCK + k], &free)
            }
        }
    }
    Ok(out)
}
