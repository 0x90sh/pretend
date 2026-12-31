//! What the user knows about a function and recovery cannot find out: memory that is constant, and rules
//! written in Python that say where a jump goes.

use super::lift::place;
use super::scene::Scene;
use crate::rules::Paths;
use crate::say::some;
use pretend_form::brake::lock;
use pretend_recover::{Answer, Jump, Ruled, Said};
use pretend_ssa::text;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

/// Questions about one function. A rule that never comes to an end with its answers stops here.
const MOST_ASKED: usize = 2000;

type Reply = Result<Option<Answer>, String>;

/// The rules for the jumps of one function, and what they said so far. The same question is asked once,
/// also when the function is followed again.
#[derive(Default)]
pub struct Guide {
    pub rules: Paths,
    constant: Vec<(u64, u64)>,
    said: Mutex<HashMap<Jump, Arc<OnceLock<Reply>>>>,
}

impl Guide {
    pub fn new(rules: Paths, constant: Vec<(u64, u64)>) -> Arc<Guide> {
        Arc::new(Guide { rules, constant, said: Default::default() })
    }

    pub fn is_constant(&self, at: u64, len: usize) -> bool {
        self.constant.iter().any(|c| at >= c.0 && at.saturating_add(len as u64) <= c.1)
    }

    pub fn ask(&self, s: &Scene, j: &Jump) -> Reply {
        self.once(j, || {
            let a = self.rules.ask(j.at, j.why.is_empty(), &write(j, s.bits), &|at, n| s.read(at, n))?;
            let Some((rule, a)) = a else { return Ok(None) };
            let said = said(&a).map_err(|e| format!("The rule {rule} failed: {e}"))?;
            Ok(Some(Answer { rule, said }))
        })
    }

    /// Several threads may follow the function and come to the same jump. The later ones wait for the
    /// answer, because a rule that is asked twice may say something else.
    fn once(&self, j: &Jump, ask: impl FnOnce() -> Reply) -> Reply {
        let mut all = lock(&self.said);
        let place = match all.get(j) {
            Some(p) => p.clone(),
            None if all.len() >= MOST_ASKED => {
                return Err(format!("Rules were asked {MOST_ASKED} times about this function, which is the limit"))
            }
            None => all.entry(j.clone()).or_default().clone(),
        };
        drop(all);
        place.get_or_init(ask).clone()
    }
}

fn write(j: &Jump, bits: u32) -> Value {
    let values = j.values.iter().map(|t| {
        json!([t.word, t.ty.map(text::name_of), t.args, t.number, t.place.map(|p| p.to_string()), t.at, t.to_string()])
    });
    json!({
        "at": j.at, "call": j.call, "why": j.why, "went": j.went, "bits": bits, "target": j.target, "registers": j.regs,
        "words": j.words.iter().map(|(at, v)| json!([at.to_string(), v])).collect::<Vec<_>>(),
        "values": values.collect::<Vec<_>>(),
    })
}

fn said(a: &Value) -> Result<Said, String> {
    let numbers = |v: &Value| -> Option<Vec<u64>> { v.as_array()?.iter().map(|n| n.as_u64()).collect() };
    if let Some(all) = numbers(&a["to"]) {
        return Ok(Said::To(all));
    }
    if let Some(all) = a["are"].as_array() {
        let one = |x: &Value| Some((x[0].as_u64()? as u32, numbers(&x[1])?));
        return all.iter().map(one).collect::<Option<_>>().map(Said::Are).ok_or("a value is no number".into());
    }
    let all = a["keys"].as_array().ok_or("this is no answer")?;
    all.iter().map(|k| place(k.as_str().unwrap_or(""))).collect::<Result<_, _>>().map(Said::Keys)
}

/// What rules said about jumps of a function, for the reader.
pub fn ruled_text(all: &[Ruled]) -> Option<String> {
    let first = all.first()?;
    let jumps = all.iter().map(|r| r.at).collect::<BTreeSet<_>>().len() as u64 - 1;
    let more = if jumps > 0 { format!(" and {}", some(jumps, "other jump")) } else { String::new() };
    Some(format!("only the rule {} says where the jump at {:#x}{more} goes", first.rule, first.at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Barrier;
    use std::time::Duration;

    #[test]
    fn a_rule_is_asked_once_about_a_jump() {
        let guide = Guide::new(Paths::default(), vec![]);
        let jump = |at: u64| Jump { at, ..Jump::default() };
        let (both, asked) = (Barrier::new(2), AtomicU64::new(0));
        let ask = || {
            both.wait();
            guide.once(&jump(0), || {
                let n = asked.fetch_add(1, Ordering::Relaxed);
                // the other thread comes here in the meantime
                std::thread::sleep(Duration::from_millis(30));
                Ok(Some(Answer { rule: "r".into(), said: Said::To(vec![n]) }))
            })
        };
        let (a, b) = std::thread::scope(|t| {
            let other = t.spawn(&ask);
            (ask(), other.join().unwrap())
        });
        assert_eq!((a.clone(), asked.load(Ordering::Relaxed)), (b, 1));

        for at in 1..MOST_ASKED as u64 {
            assert_eq!(guide.once(&jump(at), || Ok(None)), Ok(None));
        }
        let e = guide.once(&jump(u64::MAX), || Ok(None)).unwrap_err();
        assert!(e.contains("which is the limit"), "{e}");
        assert_eq!(guide.once(&jump(0), || Ok(None)), a);
    }
}
