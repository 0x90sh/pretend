//! What the user told `lift` and `clean`, as a part of a saved session: options for functions and calls made
//! by hand. The recovered functions follow from that and from the run, so only their addresses are in this part, and
//! their results behind it only count with a signature.

use super::lift::{place, Want};
use crate::say::{some, Reply};
use crate::session::Session;
use pretend_recover::Loc;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Recovered functions that the next step lists.
const MOST_SHOWN: usize = 8;

pub fn write(s: &Session) -> Value {
    let c = &s.clean;
    let lifted: Vec<(u64, u64, u64)> = c.lifted().into_iter().map(|(at, file)| (at, file.0, file.1)).collect();
    if c.wants.is_empty() && c.calls.is_empty() && lifted.is_empty() {
        return Value::Null;
    }
    let options: Vec<Value> = c.wants.iter().map(|(at, w)| put(*at, w)).collect();
    let calls: Vec<Value> = c.calls.iter().map(|c| json!({"words": c.words, "to": c.to, "told": c.told})).collect();
    json!({"options": options, "calls": calls, "lifted": lifted})
}

fn put(at: u64, w: &Want) -> Value {
    // all fields by name, so that a new option cannot be forgotten here
    let Want { keys, no_keys, unroll, inside, targets, constant, without, doubt } = w;
    let texts = |l: &[Loc]| l.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    json!({
        "at": at, "key": texts(keys), "no_key": texts(no_keys), "unroll": unroll, "inside": inside,
        "target": targets, "constant": constant, "without": without, "doubt": doubt
    })
}

/// Restores what [`write`] saved and says so, and why functions are missing whose results were in the file.
pub fn read(s: &mut Session, v: &Value, why: &str, whole: bool, r: &mut Reply) {
    let mut left = 0;
    for x in list(&v["options"]) {
        match want(x) {
            Some((at, w)) => drop(s.clean.wants.insert(at, w)),
            None => left += 1,
        }
    }
    for x in list(&v["calls"]) {
        match x["to"].as_u64().filter(|_| x["words"]["function"].is_string()) {
            Some(to) => s.keep_call(&x["words"], to, x["told"].clone()),
            None => left += 1,
        }
    }
    let (wants, calls) = (s.clean.wants.len() as u64, s.clean.calls.len() as u64);
    if wants + calls > 0 {
        r.line(format!(
            "with the options of lift for {} and {} made by hand",
            some(wants, "function"),
            some(calls, "call")
        ));
    }
    if left > 0 {
        r.line(format!("NOT LOADED: {} of lift or clean that this version does not know", some(left, "option")));
    }
    let there = s.clean.lifted();
    if !there.is_empty() {
        r.line(format!("with {}", some(there.len() as u64, "recovered function")));
        r.next(format!("pretend lift {} lifted", s.id));
        if !whole {
            r.line("the end of the file is missing or damaged, functions that were only there are not recovered");
        }
    }
    let mut lifted: BTreeMap<u64, (u64, u64)> = list(&v["lifted"]).filter_map(lifted).collect();
    lifted.retain(|at, _| !there.contains_key(at));
    if there.is_empty() && lifted.is_empty() && !why.is_empty() {
        r.line(format!("the recovered functions in the file cannot be used: {why}"));
    }
    if let Some(file) = lifted.values().next() {
        let why = if why.is_empty() { String::new() } else { format!(": {why}") };
        let n = some(lifted.len() as u64, "function");
        r.line(format!("{n} had been recovered, lift and clean do it again{why}"));
        // a command takes the functions of one file
        let all = lifted.iter().filter(|x| x.1 == file).take(MOST_SHOWN);
        let all: Vec<String> = all.map(|x| format!("{:#x}", x.0)).collect();
        r.next(format!("pretend lift {} {}", s.id, all.join(" ")));
    }
    r.put("recovered", there.into_keys().collect::<Vec<u64>>());
    r.put("lifted", lifted.keys().copied().collect::<Vec<u64>>());
    s.clean.dropped.extend(lifted)
}

fn list(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn lifted(v: &Value) -> Option<(u64, (u64, u64))> {
    Some((v[0].as_u64()?, (v[1].as_u64()?, v[2].as_u64()?)))
}

fn places(v: &Value) -> Option<Vec<Loc>> {
    list(v).map(|x| place(x.as_str()?).ok()).collect()
}

fn ranges(v: &Value) -> Option<Vec<(u64, u64)>> {
    list(v).map(|x| Some((x[0].as_u64()?, x[1].as_u64()?)).filter(|r| r.0 < r.1)).collect()
}

fn target(v: &Value) -> Option<(u64, Vec<u64>)> {
    let to: Option<Vec<u64>> = list(&v[1]).map(|x| x.as_u64()).collect();
    Some((v[0].as_u64()?, to?))
}

fn pass(v: &Value) -> Option<String> {
    let name = v.as_str()?;
    pretend_simplify::PASSES.iter().any(|p| p.name == name).then(|| name.to_string())
}

fn want(v: &Value) -> Option<(u64, Want)> {
    let known = put(0, &Want::default());
    if v.as_object()?.keys().any(|k| known.get(k).is_none()) {
        return None;
    }
    let w = Want {
        keys: places(&v["key"])?,
        no_keys: places(&v["no_key"])?,
        unroll: v["unroll"].as_u64().map(|n| n.clamp(1, 1 << 16) as u32),
        inside: ranges(&v["inside"])?,
        targets: list(&v["target"]).map(target).collect::<Option<_>>()?,
        constant: ranges(&v["constant"])?,
        without: list(&v["without"]).map(pass).collect::<Option<_>>()?,
        doubt: v["doubt"] == true,
    };
    Some((v["at"].as_u64()?, w))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Caller, Engine, Roots};

    fn code() -> (Engine, Session) {
        let e = Engine::new(Roots { linux: None, windows: None });
        let a = json!({"file": {"name": "loop"}, "raw": true});
        let (s, _) = crate::open::open(&e, "s1", &a, vec![0x48, 0xff, 0xc0, 0xeb, 0xfb]).unwrap();
        (e, s)
    }

    #[test]
    fn options_and_calls_are_saved() {
        let (e, mut s) = code();
        let of = |l: &[&str]| l.iter().map(|x| place(x).unwrap()).collect::<Vec<_>>();
        let all = Want {
            keys: of(&["rsi", "stack-0x10:4", "0x405000:2"]),
            no_keys: of(&["xmm3", "stack+0x8:8", "flags"]),
            unroll: Some(12),
            inside: vec![(0x401000, 0x401003)],
            targets: vec![(0x401003, vec![0x401000, 0x401001])],
            constant: vec![(0x402000, u64::MAX)],
            without: vec!["mba".into()],
            doubt: true,
        };
        s.clean.wants.insert(0x401000, all);
        s.clean.wants.insert(0x401003, Want::default());
        let words = json!({"function": "0x401000", "args": [1, "x"], "at": "main@0", "set": ["rax=1"]});
        s.keep_call(&words, 0x401000, json!({"ret": 7, "back": true}));
        s.clean.dropped.insert(0x401000, (0x401000, 0x402000));
        let d = crate::save::write(&s, None);
        let (t, r) = crate::save::read(&e, "s2", &json!({}), &d, &Caller::default()).unwrap();
        assert_eq!((&t.clean.wants, t.clean.lifted()), (&s.clean.wants, s.clean.lifted()));
        let calls = |s: &Session| -> Vec<Value> {
            s.clean.calls.iter().map(|c| json!([c.words, c.at, c.to, c.told])).collect()
        };
        assert_eq!((calls(&t), calls(&s).len()), (calls(&s), 1));
        assert!(r.text().contains("options of lift for 2 functions and 1 call made by hand"), "{}", r.text())
    }

    #[test]
    fn unknown_options_are_named() {
        let (_, mut s) = code();
        let options = json!([
            {"at": 1, "without": ["no such pass"]}, {"at": 2, "inside": [[5, 5]]}, {"at": 3, "key": ["?"]},
            {"at": 4, "later": true}
        ]);
        let lifted = json!([[0x401000, 0x401000, 0x402000], [0x500010, 0x500000, 0x501000], [7]]);
        let mut r = Reply::new("");
        read(&mut s, &json!({"options": options, "calls": [{"to": 1}], "lifted": lifted}), "", true, &mut r);
        assert!(s.clean.wants.is_empty() && s.clean.calls.is_empty());
        let t = r.text();
        assert!(t.contains("NOT LOADED: 5 options") && t.contains("2 functions had been recovered"), "{t}");
        assert!(t.contains("pretend lift s1 0x401000\n"), "{t}")
    }
}
