//! The last look at new machine code before it goes into a file: whether a number in it is an address that
//! only this run has.

use super::scene::Scene;
use iced_x86::Decoder;
use pretend_emit::Emitted;
use pretend_recover::Area;

/// The first number in new code that is an address of a library, a stack, a heap or other memory of this
/// run, in words. With 32 bits any number may look like one, so there only the exact start of a function
/// of a library counts.
pub(super) fn of_this_run(e: &Emitted, s: &Scene) -> Option<String> {
    numbers(e, s.bits).into_iter().find_map(|v| {
        let one = match s.bits {
            64 => v > u32::MAX as u64 && !s.is_inside(v) && s.mem.prot(v).is_some(),
            _ => s.leads_out(v),
        };
        one.then(|| match s.exported(v).first() {
            Some((library, name)) => format!("{v:#x} is the address of {name} of {library} in this run"),
            None if s.area(v) == Area::Library => format!("{v:#x} is an address of a library in this run"),
            None => format!("{v:#x} is an address of memory of this run"),
        })
    })
}

/// All numbers as wide as an address, except for fields that get their value when the code finds its
/// place.
fn numbers(e: &Emitted, bits: u32) -> Vec<u64> {
    let word = bits as usize / 8;
    let end = if e.data == 0 { e.bytes.len() } else { (e.data as usize).min(e.bytes.len()) };
    let open = |from: usize, len: usize| !e.fixes.iter().any(|x| (from..from + len).contains(&(x.at as usize)));
    let mut out = vec![];
    let mut d = Decoder::with_ip(bits, &e.bytes[..end], 0, 0);
    while d.can_decode() {
        let at = d.position();
        let i = d.decode();
        let c = d.get_constant_offsets(&i);
        if c.has_immediate() && c.immediate_size() == word && open(at + c.immediate_offset(), word) {
            out.push(if word == 8 { i.immediate64() } else { i.immediate32() as u64 })
        }
        let moves = i.is_ip_rel_memory_operand();
        if c.has_displacement() && c.displacement_size() >= 4 && !moves && open(at + c.displacement_offset(), 4) {
            out.push(i.memory_displacement64())
        }
    }
    let data = (end.next_multiple_of(word)..e.bytes.len()).step_by(word).filter(|i| i + word <= e.bytes.len());
    for i in data.filter(|i| open(*i, word)) {
        let mut b = [0; 8];
        b[..word].copy_from_slice(&e.bytes[i..i + word]);
        out.push(u64::from_le_bytes(b))
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_emit::{Fix, Kind, Target};

    #[test]
    fn numbers_in_code_and_behind_it() {
        // mov rax, 0x7ffb11223344; mov eax, 7; ret; a vector
        let mut b = vec![0x48, 0xb8, 0x44, 0x33, 0x22, 0x11, 0xfb, 0x7f, 0, 0];
        b.extend([0xb8, 7, 0, 0, 0, 0xc3]);
        let data = b.len() as u32;
        b.extend(5u64.to_le_bytes());
        b.extend(0x7ffb_5566_7788u64.to_le_bytes());
        let mut e = Emitted { bytes: b, data, ..Emitted::default() };
        assert_eq!(numbers(&e, 64), [0x7ffb_1122_3344, 5, 0x7ffb_5566_7788]);
        // a field that is filled in later is no number
        e.fixes = vec![Fix { at: 2, kind: Kind::Absolute64, to: Target::At(0x1000) }];
        assert_eq!(numbers(&e, 64), [5, 0x7ffb_5566_7788]);
    }

    #[test]
    fn numbers_of_32_bits() {
        // push 0x77112233; mov eax, [0x77445566]; mov eax, [esp+4]; ret
        let b = vec![0x68, 0x33, 0x22, 0x11, 0x77, 0xa1, 0x66, 0x55, 0x44, 0x77, 0x8b, 0x44, 0x24, 4, 0xc3];
        let e = Emitted { data: b.len() as u32, bytes: b, ..Emitted::default() };
        assert_eq!(numbers(&e, 32), [0x7711_2233, 0x7744_5566]);
    }
}
