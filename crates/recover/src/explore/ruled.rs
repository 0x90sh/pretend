//! Jumps for which nothing tells where they go, but a rule of the user does. The rule receives what is
//! known at the jump, and answers with targets, with values of what was not known, or with keys.

use super::residual::place_of;
use super::state::{At, State};
use super::value::{learn, Leaf, What};
use super::{slot_of, Again, How, Run, Tree, Walk};
use crate::world::{Answer, Jump, Ruled, Said, Term};
use crate::Area;
use pretend_core::code::FxMap;
use pretend_ssa::{text, Op, Space, Ty, Val};
use std::collections::{BTreeSet, VecDeque};

/// Values that a rule gets to see, and words of the memory that belongs to the function.
const MOST_TERMS: usize = 2000;
const MOST_WORDS: usize = 512;
/// Targets or values in one answer.
const MOST_WAYS: usize = 4096;

/// What a rule said at the end of a node.
pub(super) struct Heard {
    pub by: u32,
    what: Ruled,
}

impl Walk<'_> {
    /// Asks the rules about a jump. The text says why there is no answer that can be used. The target of a
    /// conditional jump is a choice between two numbers.
    pub(super) fn by_rule(
        &mut self,
        r: &mut Run,
        t: Val,
        s: &State,
        how: &How,
        deep: u32,
        why: &str,
    ) -> Result<Result<Tree, String>, Again> {
        let (jump, values) = self.described(r.from, t, s, how, why);
        let a = match self.w.goes(&jump) {
            Ok(Some(a)) => a,
            Ok(None) => return Ok(Err(String::new())),
            Err(e) => return Ok(Err(format!(". {e}"))),
        };
        let before = self.heard.len();
        let tree = self.obey(r, t, s, how, deep, &a, &jump, &values)?;
        if tree.is_err() {
            self.heard.truncate(before)
        }
        Ok(tree)
    }

    #[allow(clippy::too_many_arguments)]
    fn obey(
        &mut self,
        r: &mut Run,
        t: Val,
        s: &State,
        how: &How,
        deep: u32,
        a: &Answer,
        jump: &Jump,
        values: &[Val],
    ) -> Result<Result<Tree, String>, Again> {
        let wrong = |what: String| Ok(Err(format!(". The rule {} {what}", a.rule)));
        let note = |to: Vec<u64>, of: String| Heard {
            by: r.n,
            what: Ruled { at: r.from, rule: a.rule.clone(), of, values: to },
        };
        match &a.said {
            Said::To(list) => {
                let all: BTreeSet<u64> = list.iter().map(|a| a & self.g.word.mask()).collect();
                let is_code = |a: u64| self.w.area(a) != Area::None || self.w.import(a).is_some();
                if let Some(a) = all.iter().find(|a| !is_code(**a)) {
                    return wrong(format!("names {a:#x}, where no code is"));
                }
                if all.is_empty() || all.len() > MOST_WAYS {
                    return wrong(format!("names {} targets", all.len()));
                }
                self.heard.push(note(all.iter().copied().collect(), String::new()));
                let i = *self.g.inst(t);
                if let (Op::Select, 1, Some(to)) = (i.op, all.len(), all.first()) {
                    let Some(k) = [2, 1].iter().position(|n| self.g.number(i.a[*n]) == Some(*to)) else {
                        return wrong(format!("names {to:#x}, where this condition never leads"));
                    };
                    let k = self.g.con(Ty::I1, k as u64);
                    let s = self.pinned(i.a[0], s, i.a[0], k).1;
                    return self.enter(r, *to, s, how).map(Ok);
                }
                self.listed(r, t, &all.into_iter().collect::<Vec<_>>(), s, how).map(Ok)
            }
            Said::Are(list) => {
                let (mut new, mut many) = (FxMap::default(), None);
                for (n, all) in list {
                    let Some(v) = values.get(*n as usize).copied().filter(|v| *v != Val::NONE) else {
                        return wrong("gives a value to something that is not there".into());
                    };
                    let mask = self.g.ty(v).mask();
                    let all: BTreeSet<u64> = all.iter().map(|k| k & mask).collect();
                    let all: Vec<u64> = all.into_iter().collect();
                    let of = jump.values[*n as usize].to_string();
                    if self.g.number(v).is_some() || all.is_empty() || all.len() > MOST_WAYS {
                        return wrong(format!("gives {} values to {of}", all.len()));
                    }
                    if let [k] = all[..] {
                        // all at the same time, because an address may be made of several of them
                        let k = self.g.con(self.g.ty(v), k);
                        new.insert(v, k);
                    } else if many.is_none() {
                        many = Some((v, all.clone()))
                    }
                    self.heard.push(note(all, of))
                }
                let (mut to, mut s) = (t, s.clone());
                if let Some(least) = new.keys().min().copied() {
                    to = self.g.swap(t, &mut new, least);
                    s.swap(&mut self.g, &mut new)
                }
                if let Some((x, all)) = many {
                    return Ok(match self.many(r, to, x, &all, &s, how, deep)? {
                        Some(tree) => Ok(tree),
                        None => return wrong("lists a value with which the jump goes to a place without code".into()),
                    });
                }
                if to == t {
                    return wrong("gives values with which the target is still not known".into());
                }
                self.go(r, to, s, how, deep + 1).map(Ok)
            }
            Said::Keys(list) => {
                let new = list.iter().filter(|l| slot_of(l, self.word).iter().any(|s| !self.keys.contains(s)));
                let new: Vec<_> = new.copied().collect();
                if new.is_empty() {
                    return wrong("asks for keys that are used already".into());
                }
                self.needs.keys.extend(new);
                Err(Again::Anew)
            }
        }
    }

    /// Goes to one of these addresses. The jump itself says which one, by its distance to the first, so
    /// that this is also right if the program is loaded somewhere else.
    pub(super) fn listed(&mut self, r: &mut Run, t: Val, list: &[u64], s: &State, how: &How) -> Result<Tree, Again> {
        let word = self.g.word;
        let first = self.g.con(word, list[0]);
        if let [a] = list {
            let s = self.pinned(t, s, t, first).1;
            return self.enter(r, *a, s, how);
        }
        let x = self.g.bin(Op::Sub, t, first);
        let mut ways = vec![];
        for a in list {
            let (to, far) = (self.g.con(word, *a), a.wrapping_sub(list[0]) & word.mask());
            let mut s = self.pinned(t, s, t, to).1;
            s.facts = learn(&s.facts, What::In(x, vec![far].into()));
            ways.push((vec![far], self.enter(r, *a, s, how)?))
        }
        Ok(Tree::Switch(x, ways, None))
    }

    /// What is known at a jump, and the values behind the numbers of the terms.
    fn described(&mut self, from: u64, t: Val, s: &State, how: &How, why: &str) -> (Jump, Vec<Val>) {
        let regs = if self.word == 8 { 16 } else { 8 };
        let mut words = s.written(&mut self.g, &self.shared);
        // what lies next to the stack pointer matters most
        let sp = if let Op::Stack(n) = self.g.inst(s.r[4]).op { n } else { 0 };
        words.sort_by_key(|(at, _)| match at {
            At::Stack(n) => (0, n.abs_diff(sp)),
            At::Private(a) => (1, *a),
        });
        words.truncate(MOST_WORDS);
        let roots = std::iter::once(t).chain(s.r[..regs].iter().copied()).chain(words.iter().map(|w| w.1));
        let mut work: VecDeque<Val> = roots.collect();
        let mut seen: BTreeSet<Val> = BTreeSet::new();
        while let Some(v) = work.pop_front() {
            if v != Val::NONE && seen.len() < MOST_TERMS && seen.insert(v) {
                work.extend(self.made_of(v))
            }
        }
        // a value is always newer than those that it is made of
        let mut all = vec![Term { word: "more".into(), ..Term::default() }];
        let mut values = vec![Val::NONE];
        let mut number: FxMap<Val, u32> = FxMap::default();
        for v in seen {
            let args = self.made_of(v).iter().map(|a| number.get(a).copied().unwrap_or(0)).collect();
            number.insert(v, all.len() as u32);
            all.push(self.term(v, args));
            values.push(v)
        }
        let of = |v: &Val| number.get(v).copied().unwrap_or(0);
        let jump = Jump {
            at: from,
            call: matches!(how, How::Call(_)),
            why: why.into(),
            went: self.w.went(from),
            target: of(&t),
            regs: s.r[..regs].iter().map(of).collect(),
            words: words.iter().map(|(at, v)| (place_of(at.slot(self.g.ty(*v).bytes() as u8)), of(v))).collect(),
            values: all,
        };
        (jump, values)
    }

    fn made_of(&self, v: Val) -> Vec<Val> {
        match self.g.leaf_of(v) {
            Some(Leaf::Load(_, _, at, _)) => vec![at],
            Some(_) => vec![],
            None => {
                let i = self.g.inst(v);
                i.a[..i.op.count()].to_vec()
            }
        }
    }

    fn term(&self, v: Val, args: Vec<u32>) -> Term {
        let i = self.g.inst(v);
        let mut t = Term { ty: Some(i.ty), args, number: self.g.number(v), ..Term::default() };
        match self.g.leaf_of(v) {
            Some(Leaf::Start(s)) => (t.word, t.place) = ("start".into(), Some(place_of(s))),
            Some(Leaf::Join(n, s)) => {
                (t.word, t.place, t.at) = ("join".into(), Some(place_of(s)), self.nodes[n as usize].at.0)
            }
            Some(Leaf::Load(_, _, _, m)) => {
                t.word = match m.space {
                    Space::Flat => "load",
                    Space::Fs => "load.fs",
                    Space::Gs => "load.gs",
                }
                .into()
            }
            Some(Leaf::Out(n, _)) => (t.word, t.at) = ("out".into(), self.last_of(n)),
            Some(Leaf::After(n, _, s)) => {
                (t.word, t.place, t.at) = ("after".into(), Some(place_of(s)), self.last_of(n))
            }
            None => {
                t.word = match i.op {
                    Op::Con(_) => "con".into(),
                    Op::Stack(n) => {
                        t.number = Some(n as u64);
                        "stack".into()
                    }
                    Op::Lane(n) => {
                        t.number = Some(n as u64);
                        "lane".into()
                    }
                    Op::Put(n) => {
                        t.number = Some(n as u64);
                        "put".into()
                    }
                    op => text::word_of(op).unwrap_or("other".into()).into(),
                }
            }
        }
        t
    }

    fn last_of(&self, n: u32) -> u64 {
        self.codes.get(&self.nodes[n as usize].at).map_or(0, |c| c.last)
    }

    /// What the rules said about jumps that are still there, once for each jump and value.
    pub(super) fn ruled(&self) -> Vec<Ruled> {
        let mut all: Vec<Ruled> = vec![];
        for h in self.heard.iter().filter(|h| !self.nodes[h.by as usize].dead) {
            match all.iter_mut().find(|x| x.at == h.what.at && x.rule == h.what.rule && x.of == h.what.of) {
                Some(x) => x.values.extend(&h.what.values),
                None => all.push(h.what.clone()),
            }
        }
        for x in &mut all {
            x.values.sort_unstable();
            x.values.dedup()
        }
        all.sort_by(|a, b| (a.at, &a.of).cmp(&(b.at, &b.of)));
        all
    }
}

#[cfg(test)]
mod tests {
    use crate::world::{Answer, Jump, Plain, Said};
    use crate::{recover, recover_moving, Area, Loc, Options, Recovered, World};
    use pretend_ssa::eval::{self, word, Left, Outside, W};
    use pretend_ssa::{check::check, text::print, Abi, Call, Func, Mem, Native, Spot};
    use std::sync::Mutex;

    const AT: u64 = 0x40_1000;
    const TABLE: u64 = AT + 0x18;
    const WAYS: [u64; 3] = [AT + 9, AT + 13, AT + 17];

    /// A jump through a table without a limit for the number, which leads to three small functions.
    struct Program(Plain, Option<bool>, Says, Mutex<Vec<Jump>>);

    type Says = fn(&Jump) -> Result<Option<Said>, String>;

    impl World for Program {
        fn bits(&self) -> u32 {
            64
        }
        fn windows(&self) -> bool {
            false
        }
        fn area(&self, at: u64) -> Area {
            self.0.area(at)
        }
        fn code(&self, at: u64, to: &mut [u8]) -> usize {
            self.0.code(at, to)
        }
        fn fixed(&self, at: u64, to: &mut [u8]) -> bool {
            self.0.fixed(at, to)
        }
        fn private(&self, _: u64, _: &mut [u8]) -> bool {
            false
        }
        fn import(&self, _: u64) -> Option<u64> {
            None
        }
        fn abi(&self, _: u64) -> Option<Abi> {
            None
        }
        fn moves(&self, at: u64) -> bool {
            at == AT + 5 || (0..3).any(|n| at == TABLE + 8 * n)
        }
        fn has_rule(&self, _: u64) -> Option<bool> {
            self.1
        }
        fn goes(&self, j: &Jump) -> Result<Option<Answer>, String> {
            self.3.lock().unwrap().push(j.clone());
            Ok((self.2)(j)?.map(|said| Answer { rule: "ways".into(), said }))
        }
    }

    fn program(own: Option<bool>, says: Says) -> Program {
        // mov eax, edi / jmp [rax*8+table]
        let mut b = vec![0x89, 0xf8, 0xff, 0x24, 0xc5];
        b.extend((TABLE as u32).to_le_bytes());
        // lea eax, [rsi+1] / ret, lea eax, [rsi+rsi] / ret, xor eax, eax / ret
        b.extend([0x8d, 0x46, 1, 0xc3, 0x8d, 0x04, 0x36, 0xc3, 0x31, 0xc0, 0xc3]);
        b.resize((TABLE - AT) as usize, 0xcc);
        WAYS.iter().for_each(|a| b.extend(a.to_le_bytes()));
        let plain = Plain { bits: 64, windows: false, parts: vec![(AT, b, Area::Hidden, true)] };
        Program(plain, own, says, Mutex::new(vec![]))
    }

    struct Memory<'a>(&'a Plain);

    impl Outside for Memory<'_> {
        fn stack(&self) -> u64 {
            0x7000_0000
        }
        fn load(&mut self, _: Mem, at: u64, to: &mut [u8]) -> Result<(), String> {
            self.0.fixed(at, to);
            Ok(())
        }
        fn store(&mut self, _: Mem, _: u64, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn call(&mut self, _: &Func, _: &Call, _: &[W]) -> Result<Vec<W>, String> {
            Err("no call".into())
        }
        fn native(&mut self, _: &Func, _: &Native, _: &[W]) -> Result<Vec<W>, String> {
            Err("no such instruction".into())
        }
    }

    fn right(p: &Plain, r: &Recovered, ways: u64) {
        let t = print(&r.f);
        assert!(r.open.is_empty() && check(&r.f).is_empty(), "{:?} {:?}\n{t}", r.open, check(&r.f));
        for n in 0..ways {
            let args: Vec<W> = r.f.abi.params.iter().map(|p| word(if p.at == Spot::Reg(7) { n } else { 21 })).collect();
            let Ok(Left::Ret(got)) = eval::run(&r.f, &args, &mut Memory(p), 1000) else { panic!("{t}") };
            assert_eq!(got[0][0] as u32, [22, 42, 0][n as usize], "{n}\n{t}")
        }
    }

    /// The number of the value that is the number in the table.
    fn index(j: &Jump) -> u32 {
        let is = |t: &crate::world::Term| t.word == "start" && t.place == Some(Loc::Spot(Spot::Reg(7)));
        j.values.iter().position(is).unwrap() as u32
    }

    #[test]
    fn a_rule_lists_targets_or_values() {
        let all = [
            program(Some(false), |_: &Jump| Ok(Some(Said::To(WAYS.to_vec())))),
            program(Some(true), |_: &Jump| Ok(Some(Said::To(vec![WAYS[2], WAYS[0], WAYS[1], WAYS[0]])))),
        ];
        for w in all {
            let r = recover(&w, AT, &Options::default()).unwrap();
            right(&w.0, &r, 3);
            assert_eq!((r.ruled.len(), &r.ruled[0].values[..], r.ruled[0].at), (1, &WAYS[..], AT + 2));
            // a rule for one jump comes before everything else, so there is no reason yet
            assert_eq!(w.3.lock().unwrap()[0].why.is_empty(), w.1 == Some(true))
        }
        let w = program(Some(false), |j: &Jump| Ok(Some(Said::Are(vec![(index(j), vec![0, 1, 2])]))));
        let r = recover(&w, AT, &Options::default()).unwrap();
        right(&w.0, &r, 3);
        assert_eq!(r.ruled[0].of, "rdi at the start");
        let w = program(Some(false), |j: &Jump| Ok(Some(Said::Are(vec![(index(j), vec![1])]))));
        let r = recover(&w, AT, &Options::default()).unwrap();
        assert!(r.open.is_empty() && r.f.blocks.iter().all(|b| b.end.edges().len() < 2), "{}", print(&r.f))
    }

    #[test]
    fn answers_that_cannot_be_right_leave_the_jump_open() {
        let all: [(Says, &str); 6] = [
            (|_| Ok(None), "the target depends on "),
            (|_| Err("the rule ways failed".into()), ". the rule ways failed"),
            (|_| Ok(Some(Said::To(vec![AT, 0x10]))), "The rule ways names 0x10, where no code is"),
            (|_| Ok(Some(Said::To(vec![]))), "names 0 targets"),
            (|j| Ok(Some(Said::Are(vec![(index(j), vec![0, 3])]))), "lists a value with which the jump goes to a"),
            (|_| Ok(Some(Said::Keys(vec![Loc::Spot(Spot::Reg(7))]))), "asks for keys that are used already"),
        ];
        for (says, why) in all {
            let r = recover(&program(Some(false), says), AT, &Options::default()).unwrap();
            assert!(r.open.len() == 1 && r.open[0].why.contains(why), "{why}: {:?}", r.open);
            assert_eq!(r.ruled, vec![])
        }
        let w = program(None, |_: &Jump| panic!("there is no rule"));
        assert_eq!(recover(&w, AT, &Options::default()).unwrap().open.len(), 1)
    }

    #[test]
    fn a_value_from_a_segment_names_it() {
        // jmp gs:[30h], or fs
        for (prefix, word) in [(0x65, "load.gs"), (0x64, "load.fs")] {
            let mut w = program(Some(false), |_: &Jump| Ok(None));
            w.0.parts[0].1[..9].copy_from_slice(&[prefix, 0xff, 0x24, 0x25, 0x30, 0, 0, 0, 0xcc]);
            recover(&w, AT, &Options::default()).unwrap();
            let asked = w.3.lock().unwrap();
            let t = &asked[0].values[asked[0].target as usize];
            assert_eq!((&t.word[..], &t.to_string()[..]), (word, "a value from memory"))
        }
    }

    /// test edi, edi / je +4 / lea eax, [rsi+1] / ret / lea eax, [rsi+rsi] / ret
    fn condition(says: Says) -> Program {
        let mut p = program(Some(true), says);
        p.0.parts[0].1[..13].copy_from_slice(&[0x85, 0xff, 0x74, 4, 0x8d, 0x46, 1, 0xc3, 0x8d, 0x04, 0x36, 0xc3, 0xcc]);
        p
    }

    #[test]
    fn a_rule_for_one_address_knows_a_condition() {
        let all: [(Says, usize, &str); 5] = [
            (|_| Ok(Some(Said::To(vec![AT + 8]))), 1, ""),
            (|j| Ok(Some(Said::Are(vec![(index(j), vec![0])]))), 1, ""),
            (|j| Ok(Some(Said::Are(vec![(index(j), vec![0, 1])]))), 3, ""),
            (|_| Ok(Some(Said::To(vec![AT + 4, AT + 8]))), 3, ""),
            (|_| Ok(Some(Said::To(vec![AT]))), 3, "names 0x401000, where this condition never leads"),
        ];
        for (says, blocks, note) in all {
            let r = recover(&condition(says), AT, &Options::default()).unwrap();
            let t = print(&r.f);
            assert!(r.open.is_empty() && check(&r.f).is_empty() && r.f.blocks.len() == blocks, "{t}");
            assert_eq!(r.f.notes.iter().any(|n| n.contains("both ways")), !note.is_empty(), "{t}");
            assert!(note.is_empty() || t.contains(note), "{t}")
        }
        // without a rule for this address nobody is asked
        let mut w = condition(|_| panic!("asked"));
        w.1 = Some(false);
        assert!(recover(&w, AT, &Options::default()).unwrap().open.is_empty())
    }

    #[test]
    fn answers_are_right_wherever_the_program_is() {
        let module = 0x40_0000..0x40_3000;
        let targets = program(Some(false), |_: &Jump| Ok(Some(Said::To(WAYS.to_vec()))));
        let (r, why) = recover_moving(&targets, AT, &module, &Options::default()).unwrap();
        assert_eq!(why, None, "{}", print(&r.f));
        right(&targets.0, &r, 3);
        // both places ask the same question
        let asked = targets.3.lock().unwrap();
        assert!(asked.len() > 1 && asked.iter().all(|j| *j == asked[0]), "{asked:?}");
        let given = program(None, |_: &Jump| Ok(None));
        let o = Options { targets: vec![(AT + 2, WAYS.to_vec())], ..Options::default() };
        assert_eq!(recover_moving(&given, AT, &module, &o).unwrap().1, None)
    }
}
