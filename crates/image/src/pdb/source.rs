//! Lines of the only source file. The new code has no real source, so it is a text beside the program.

use super::Out;

const LINES: u32 = 0xf2;
const FILES: u32 = 0xf4;
const STATEMENT: u32 = 1 << 31;

/// The list of source files. Its only name is the first one in the table of strings.
pub(super) fn files(o: &mut Out) {
    // no checksum, and filled up to a multiple of 4
    o.word(FILES).word(8).word(super::FIRST_STRING).word(0);
}

/// The lines of one function, whose places are sorted.
pub(super) fn lines(o: &mut Out, (section, at): (u16, u32), size: u32, places: &[(u32, u32)]) {
    let block = 12 + places.len() as u32 * 8;
    o.word(LINES).word(12 + block);
    o.word(at).half(section).half(0).word(size);
    o.word(0).word(places.len() as u32).word(block);
    for (place, line) in places {
        o.word(*place).word(line | STATEMENT);
    }
}
