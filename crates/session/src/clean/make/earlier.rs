//! Functions that an earlier run of `clean` replaced, as the file of the program tells. Each begins with a jump to its
//! code, unless that is at the old place. The run enters the code directly, so that is what gets recovered.

use crate::clean::scene::Scene;
use pretend_os::elf::Elf;
use pretend_os::pe::Pe;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// All addresses are those in the file.
#[derive(Default)]
pub(super) struct Earlier {
    /// The start of its code for each function.
    code: BTreeMap<u64, u64>,
    all: BTreeSet<u64>,
    /// The parts of the file with such code.
    parts: Vec<(u64, u64)>,
}

/// The sections of a Windows program, or the segments of a Linux program.
fn parts(file: &Arc<Vec<u8>>) -> Vec<(u64, u64)> {
    let part = |at: u64, len: u64| (at, at.saturating_add(len));
    if let Ok(pe) = Pe::read(file) {
        pe.sections.iter().map(|s| part(pe.base.saturating_add(s.rva as u64), s.span() as u64)).collect()
    } else if let Ok(e) = Elf::parse(file.clone()) {
        e.loads().map(|s| part(s.addr, s.mem)).collect()
    } else {
        vec![]
    }
}

impl Earlier {
    pub fn of(s: &Scene) -> Earlier {
        let all = pretend_image::earlier(&s.file);
        let parts = if all.is_empty() { vec![] } else { parts(&s.file) };
        Earlier::new(all.into_iter().map(|e| (e.at, e.new)), parts)
    }

    fn new(all: impl IntoIterator<Item = (u64, u64)>, mut parts: Vec<(u64, u64)>) -> Earlier {
        let code: BTreeMap<u64, u64> = all.into_iter().collect();
        let all: BTreeSet<u64> = code.values().copied().collect();
        parts.retain(|p| all.range(p.0..p.1).next().is_some());
        Earlier { code, all, parts }
    }

    /// Whether a function was replaced, by its old place or by that of its code.
    pub fn has(&self, at: u64) -> bool {
        self.code.contains_key(&at) || self.all.contains(&at)
    }

    /// Where the code of a function begins now. Other addresses stay the same.
    pub fn code(&self, at: u64) -> u64 {
        self.code.get(&at).copied().unwrap_or(at)
    }

    /// How many functions keep the code that they got before.
    pub fn kept(&self, is_new: impl Fn(u64) -> bool) -> usize {
        self.code.iter().filter(|(at, code)| !is_new(**at) && !is_new(**code)).count()
    }

    /// What is left of a range without the parts that have such code. Such a part can be next to a section of a
    /// protector, in one piece of memory with it, and what is between its functions does not go away either.
    pub fn outside(&self, range: (u64, u64)) -> Vec<(u64, u64)> {
        self.parts.iter().fold(vec![range], |all, p| {
            let sides = all.into_iter().flat_map(|r| [(r.0, r.1.min(p.0)), (r.0.max(p.1), r.1)]);
            sides.filter(|r| r.0 < r.1).collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Engine, Roots};
    use crate::session::Session;
    use serde_json::json;

    #[test]
    fn a_function_has_an_old_place_and_code() {
        // the last one was replaced where it is
        let e = Earlier::new([(0x1000, 0x5000), (0x1100, 0x5100), (0x1200, 0x1200)], vec![]);
        assert_eq!([0x1000, 0x5000, 0x1200, 0x7000].map(|a| e.code(a)), [0x5000, 0x5000, 0x1200, 0x7000]);
        assert!(e.has(0x1000) && e.has(0x5100) && e.has(0x1200) && !e.has(0x5001));
        let kept = [vec![], vec![0x5100], vec![0x1000, 0x5000, 0x1200]].map(|new| e.kept(|a| new.contains(&a)));
        assert_eq!(kept, [3, 2, 1])
    }

    #[test]
    fn hidden_code_next_to_new_code_is_told_apart() {
        let parts = vec![(0x1000, 0x2000), (0x3000, 0x5000), (0x5000, 0x6000), (0x6000, 0x7000)];
        let e = Earlier::new([(0x1000, 0x5010), (0x1100, 0x5100)], parts);
        assert_eq!(e.outside((0x3000, 0x5000)), [(0x3000, 0x5000)]);
        assert_eq!(e.outside((0x3000, 0x7000)), [(0x3000, 0x5000), (0x6000, 0x7000)]);
        // before, between and behind the functions
        for r in [(0x5000, 0x5010), (0x5020, 0x5100), (0x5110, 0x6000)] {
            assert_eq!(e.outside(r), [])
        }
        assert_eq!(Earlier::default().outside((0x5020, 0x5100)), [(0x5020, 0x5100)])
    }

    #[test]
    fn parts_are_those_of_the_file() {
        let (_e, mut s, scene) = crate::clean::check::tests::ended();
        assert_eq!(parts(&scene.file), [(0x401000, 0x401110)]);
        longer(&mut s, &scene, 0x401010);
        let ask = json!({"functions": ["0x401010"], "force": "unchecked", "save": "tiny"});
        let file = crate::acts::blob(&s.cmd_clean(&ask).unwrap().data["raw"]).unwrap();
        let mut new = (*scene).clone();
        new.file = Arc::new(file);
        let (all, e) = (parts(&new.file), Earlier::of(&new));
        assert_eq!((all.len(), &e.parts[..]), (2, &all[1..]));
        assert_eq!(e.outside((0x401000, all[1].1)), [(0x401000, all[1].0)])
    }

    /// Puts instructions without effect in front of the new code of a function, so that it does not fit at its place.
    fn longer(s: &mut Session, scene: &Arc<Scene>, at: u64) {
        let mut l = (*s.lifted(scene, at).unwrap()).clone();
        let e = l.code.as_mut().unwrap();
        assert!(e.fixes.is_empty(), "{:?}", e.fixes);
        e.bytes.splice(0..0, [0x90; 16]);
        e.data += 16;
        s.clean.lifts.insert(at, Arc::new(l));
    }

    #[test]
    fn a_jump_to_the_code_of_an_earlier_run_hides_nothing() {
        let (_e, mut s, scene) = crate::clean::check::tests::ended();
        longer(&mut s, &scene, 0x401010);
        let ask = json!({"functions": ["0x401010"], "force": "unchecked", "save": "tiny"});
        let file = crate::acts::blob(&s.cmd_clean(&ask).unwrap().data["raw"]).unwrap();
        let mut found = (*s.names.found).clone();
        found.protected.push(0x401010);
        s.names.found = Arc::new(found);
        for (file, is_hidden) in [(scene.file.to_vec(), true), (file, false)] {
            let mut new = (*scene).clone();
            (new.file, new.listed) = (Arc::new(file), Default::default());
            let all = s.hidden_functions(&Arc::new(new)).unwrap();
            assert_eq!(all.iter().any(|c| c.at == 0x401010), is_hidden, "{all:?}")
        }
    }

    #[test]
    fn a_clean_program_can_be_cleaned_again() {
        const PLACE: u64 = 0x401010;
        let ask = |at: u64| json!({"functions": [format!("{at:#x}")], "force": "unchecked", "save": "tiny"});
        let (_e, mut s, scene) = crate::clean::check::tests::ended();
        longer(&mut s, &scene, PLACE);
        let mut r = s.cmd_clean(&ask(PLACE)).unwrap();
        for by_place in [false, true, false] {
            let file = crate::acts::blob(&r.data["raw"]).unwrap();
            let e = Engine::new(Roots { linux: None, windows: None });
            let mut s = crate::open::open(&e, "s2", &json!({"file": {"name": "tiny"}}), file.clone()).unwrap().0;
            s.cmd_run(&json!({})).unwrap();
            let jump = |at: u64| {
                let mut b = [0; 5];
                assert_eq!(s.m.cpu.mem.peek(at, &mut b), 5);
                let by = i32::from_le_bytes([b[1], b[2], b[3], b[4]]) as i64;
                (b[0] == 0xe9).then(|| (at + 5).wrapping_add_signed(by))
            };
            let code = jump(PLACE).unwrap();
            assert_eq!(jump(code), None, "a jump leads to one more jump");
            let earlier: Vec<(u64, u64)> = pretend_image::earlier(&file).iter().map(|e| (e.at, e.new)).collect();
            assert_eq!(earlier, [(PLACE, code)]);
            r = s.cmd_clean(&ask(if by_place { PLACE } else { code })).unwrap();
            assert!(r.head.contains("1 function replaced"), "{}", r.head);
            assert!(
                r.lines.iter().any(|l| l.contains("new code in place of that of an earlier clean")),
                "{:?}",
                r.lines
            );
            assert!(!r.lines.iter().any(|l| l.contains("only a part of its segment")), "{:?}", r.lines)
        }
    }
}
