//! The text that the line numbers of a symbol file refer to. It names the original instruction behind
//! each part of the new code.

use crate::Names;
use std::collections::BTreeMap;
use std::fmt::Write;

const HEAD: &str = "Addresses of the new code, and of the original instructions that it comes from.\n\n";
/// A symbol file has 24 bits for a line, and debuggers give some of the highest numbers a meaning.
const MOST: usize = 0xf0_0000;

#[derive(Default)]
pub struct Lines {
    /// Empty if no function has new code.
    pub text: String,
    /// Places in a function and their lines, by the address of the function.
    pub places: BTreeMap<u64, Vec<(u32, u32)>>,
}

/// Name of the text beside a program.
pub fn file(stem: &str) -> String {
    format!("{stem}.lst")
}

pub fn of(names: &Names) -> Lines {
    let mut out = Lines::default();
    let mut line = HEAD.lines().count();
    for (at, f) in &names.functions {
        let mut from: Vec<(u32, u64)> = f.lines.iter().copied().filter(|l| l.0 < f.size).collect();
        // code without a byte of its own leaves its place to what follows
        from.dedup_by(|next, kept| {
            let same = next.0 == kept.0;
            if same {
                *kept = *next
            }
            same
        });
        if from.is_empty() || line + from.len() >= MOST {
            continue;
        }
        if out.text.is_empty() {
            out.text += HEAD
        }
        line += 1;
        // a name with a line break would move all lines behind it
        let name: String = f.name.chars().map(|c| if breaks(c) { '_' } else { c }).collect();
        let _ = writeln!(out.text, "{at:#x}  {name}");
        let mut places = vec![];
        if from[0].0 > 0 {
            places.push((0, line as u32))
        }
        for (place, old) in from {
            line += 1;
            let _ = writeln!(out.text, "    {:#x}  from {old:#x}", at.wrapping_add(place as u64));
            places.push((place, line as u32))
        }
        out.places.insert(*at, places);
    }
    out
}

fn breaks(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Function;

    #[test]
    fn every_place_has_the_line_with_its_address() {
        let f = |name: &str, lines| Function { name: name.into(), size: 0x20, lines, ..Function::default() };
        let mut n = Names::default();
        n.functions.insert(0x1000, f("without", vec![]));
        n.functions.insert(0x2000, f("two\nlines", vec![(4, 0x7000), (9, 0x7010), (9, 0x7020), (0x20, 0x7030)]));
        n.functions.insert(0x3000, f("next", vec![(0, 0x8000)]));
        let l = of(&n);
        let rows: Vec<&str> = l.text.lines().collect();
        assert_eq!(l.places.keys().copied().collect::<Vec<_>>(), [0x2000, 0x3000]);
        let shown = |at: u64| -> Vec<(u32, &str)> {
            l.places[&at].iter().map(|(place, line)| (*place, rows[*line as usize - 1].trim())).collect()
        };
        let all = [(0, "0x2000  two_lines"), (4, "0x2004  from 0x7000"), (9, "0x2009  from 0x7020")];
        assert_eq!(shown(0x2000), all);
        assert_eq!(shown(0x3000), [(0, "0x3000  from 0x8000")]);
        assert!(of(&Names::default()).text.is_empty())
    }
}
