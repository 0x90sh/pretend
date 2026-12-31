//! The vDSO of PowerPC: a small library with the signal return code. Its unwind tables tell GCC's
//! unwinder where to find the registers of the interrupted code.

use super::Abi;

pub const CODE: usize = 0xc00;

pub fn page(abi: &Abi) -> Vec<u8> {
    let o = abi.order();
    let wide = abi.bits == 64;
    let w = if wide { 8 } else { 4 };
    let f = abi.frame(&abi.start(&abi.kind(), 0)).expect("it is not x86");
    let half = |v: usize| o.of(v as u16).to_vec();
    let int = |v: usize| o.of(v as u32).to_vec();
    let long = |v: usize| o.cut(v as u64, w).to_vec();
    let mut b = vec![0u8; CODE - 4];
    // the unwinder looks up a caller one byte before its address, so a nop belongs to the function
    // too
    for i in [0x6000_0000].iter().chain(abi.back) {
        b.extend(o.of(*i))
    }
    let all = b.len();
    let mut put = |at: usize, v: &[Vec<u8>]| {
        let v = v.concat();
        b[at..at + v.len()].copy_from_slice(&v);
        at + v.len()
    };

    let (head, entry): (usize, usize) = if wide { (64, 56) } else { (52, 32) };
    let symbols = (head + 3 * entry).next_multiple_of(8);
    let texts = symbols + 2 * if wide { 24 } else { 16 };
    let name: &[u8] = if wide {
        b"\0linux-vdso.so.1\0LINUX_2.6.15\0__kernel_sigtramp_rt64\0"
    } else {
        b"\0linux-vdso.so.1\0LINUX_2.6.15\0__kernel_sigtramp_rt32\0"
    };
    let hash = (texts + name.len()).next_multiple_of(8);
    // Go does not check whether version tables exist
    let versions = hash + 24;
    let dynamic = versions + 64;
    let index = dynamic + 10 * 2 * w;
    let tables = index + 24;

    let near = |at: usize| {
        let mut v = vec![0x71];
        let mut n = at;
        while n > 63 {
            v.push(n as u8 | 0x80);
            n >>= 7
        }
        v.push(n as u8);
        v
    };
    let mut rules = near(f.regs[1].0);
    rules.push(6);
    rules.splice(0..0, [0x0f, rules.len() as u8]);
    for (i, (at, n, _)) in f.regs.iter().enumerate() {
        let (number, at) = match i {
            1 | 35 | 69 => continue,
            0..32 => (i, *at),
            32 => (67, *at),
            33 => (66, *at),
            34 => (65, *at),
            36 => (70, at + if o.big() { n - 4 } else { 0 }),
            37..69 => (i - 5, *at),
            70..102 => (i + 7, *at),
            _ => continue,
        };
        let v = near(at);
        rules.extend([0x10, number as u8, v.len() as u8]);
        rules.extend(v)
    }
    let common = [int(0), b"\x01zRS\0\x04".to_vec(), vec![if wide { 0x78 } else { 0x7c }, 67, 1, 0x1b, 0, 0]].concat();
    let rule = tables + 4 + common.len();
    rules.resize((rules.len() + 17).next_multiple_of(4) - 17, 0);
    let from = |at: usize, to: usize| int(to.wrapping_sub(at));
    let end = put(
        tables,
        &[
            int(common.len()),
            common,
            int(13 + rules.len()),
            int(rule + 4 - tables),
            from(rule + 8, CODE - 4),
            int(all - CODE + 4),
            vec![0],
            rules,
            int(0),
        ],
    );
    assert!(end < CODE - 4);
    put(index, &[vec![1, 0x1b, 3, 0x3b], from(index + 4, tables), int(1), from(index, CODE - 4), from(index, rule)]);

    put(
        0,
        &[
            b"\x7fELF".to_vec(),
            vec![1 + wide as u8, 1 + o.big() as u8, 1, 0],
            vec![0; 8],
            half(3),
            half(if wide { 21 } else { 20 }),
            int(1),
        ],
    );
    put(
        24,
        &[
            long(0),
            long(head),
            long(0),
            int(if !wide { 0 } else { 2 - o.big() as usize }),
            half(head),
            half(entry),
            half(3),
            half(if wide { 64 } else { 40 }),
        ],
    );
    for (i, (kind, flags, at, size)) in
        [(1, 5, 0, all), (2, 4, dynamic, index - dynamic), (0x6474_e550, 4, index, 20)].into_iter().enumerate()
    {
        let place = [long(at), long(at), long(at), long(size), long(size)].concat();
        let v = if wide { [int(kind), int(flags), place, long(8)] } else { [int(kind), place, int(flags), long(4)] };
        put(head + i * entry, &v);
    }
    let size = 4 * abi.back.len();
    let one = if wide {
        [int(30), vec![0x12, 0], half(1), long(CODE), long(size)]
    } else {
        [int(30), long(CODE), long(size), vec![0x12, 0], half(1)]
    };
    put(symbols + (texts - symbols) / 2, &one);
    put(texts, &[name.to_vec()]);
    put(hash, &[1, 2, 1, 0, 0].map(int));
    let version = |flag: usize, number: usize, hash: usize, name: usize, next: usize| {
        [half(1), half(flag), half(number), half(1), int(hash), int(20), int(next), int(name), int(0)].concat()
    };
    put(versions, &[version(1, 1, 0xdee_bfa1, 1, 28), version(0, 2, 0x75f_cba5, 17, 0), half(0), half(2)]);
    let sizes = [
        (14, 1),
        (4, hash),
        (5, texts),
        (6, symbols),
        (10, name.len()),
        (11, (texts - symbols) / 2),
        (0x6fff_fff0, versions + 56),
        (0x6fff_fffc, versions),
        (0x6fff_fffd, 2),
        (0, 0),
    ];
    put(dynamic, &sizes.map(|(k, v)| [long(k), long(v)].concat()));
    b
}
