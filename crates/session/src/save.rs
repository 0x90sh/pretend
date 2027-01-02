//! A session as a small file: the program, its start, and the changes of every branch at their
//! counts. Opening it replays everything; long sessions also carry their snapshots, see [`states`].

use crate::brake;
use crate::engine::{Caller, Engine};
use crate::look::{b64, unb64};
use crate::open;
use crate::say::{short, some, Reply};
use crate::session::{Note, Res, Session};
use crate::states;
use crate::table;
use crate::timeline::*;
use pretend_os::event::Sure;
use pretend_os::net::{Mode, Rule};
use pretend_os::vfs::Data;
use pretend_os::windows::screen::Act;
use pretend_os::Answer;
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::sync::Arc;

const MARK: &str = "{\"pretend\":1,";
/// A replay needs as long as the commands that were recorded. It ends early if the caller leaves.
const MOST_TIME: std::time::Duration = std::time::Duration::from_secs(3600);
/// The limits in MB that protect this computer, as they are without an option.
const USUAL: [(&str, u64); 2] = [("memory", 2048), ("disk", 512)];

pub fn is_saved(d: &[u8]) -> bool {
    d.starts_with(MARK.as_bytes())
}

pub fn write(s: &Session, key: Option<&String>) -> Vec<u8> {
    write_first(s, key).0
}

/// A saved session, and what writes the functions that are recovered later behind it.
pub fn write_first(s: &Session, key: Option<&String>) -> (Vec<u8>, Option<states::Blocks>) {
    let mut opened = s.opened.clone();
    opened["file"] = json!({"name": s.file});
    opened["file"]["b64"] = b64(&s.program).into();
    borrowed(s, &mut opened);
    let mut v = json!({
        "rules": rules(s),
        "cur": [s.cur.branch, s.cur.at],
    });
    v["opened"] = opened;
    if !s.clean.given.is_empty() {
        v["names"] = s.clean.given.write()
    }
    let told = crate::clean::kept::write(s);
    if !told.is_null() {
        v["clean"] = told
    }
    v["notes"] = s
        .notes
        .iter()
        .map(|(n, x)| {
            json!([
                n,
                match x {
                    Note::Moment(m) => json!({"m": [m.branch, m.at]}),
                    Note::Value(a, l) => json!({"v": a, "len": l}),
                    Note::Text(t) => json!({"t": t}),
                }
            ])
        })
        .collect();
    v["branches"] = s
        .line
        .branches
        .values()
        .map(|b| {
            let steps: Vec<Value> = b.steps.iter().map(|x| json!([x.at, x.edits.iter().map(edit).collect::<Vec<_>>()])).collect();
            json!({"id": b.id, "from": b.from.map(|f| [f.branch as u64, f.at]), "what": b.what, "end": b.end, "steps": steps, "sum": sum(b), "made": crate::managed::numbers(&b.made), "files": crate::managed::files(&b.made)})
        })
        .collect();
    let t = v.to_string();
    let mut b = format!("{MARK}{}", &t[1..]).into_bytes();
    let Some(key) = key else { return (b, None) };
    let (snaps, mut blocks) = (states::write(s, &b, key), states::Blocks::new(s, &b, key));
    b.extend(snaps);
    if let Some(x) = &mut blocks {
        b.extend(x.next(s.clean.to_save(s.rules.version)))
    }
    (b, blocks)
}

fn rules(s: &Session) -> Vec<Value> {
    s.rules.sources.iter().map(|x| json!([x.file, x.text, s.rules.dropped(x)])).collect()
}

fn borrowed(s: &Session, opened: &mut Value) {
    let first = s.line.branch(0).snaps.values().next().unwrap();
    for h in
        first.sys.world.files.nodes().filter_map(|n| if let Some(Data::Host(h)) = n.data() { Some(h) } else { None })
    {
        let (Some(b), Some(of)) = (h.borrowed(), &h.offer) else { continue };
        for o in opened["files"].as_array_mut().into_iter().flatten().filter(|o| o["offer"] == **of) {
            o["have"][&*h.path.to_string_lossy()] = b64(b).into()
        }
    }
}

fn sum(b: &Branch) -> u64 {
    let (at, s) = b.snaps.iter().next_back().unwrap();
    let mut h = *at;
    let mut mix = |x: u64| h = (h.rotate_left(7) ^ x).wrapping_mul(0x517c_c1b7_2722_0a95);
    s.regs.r[..16].iter().for_each(|r| mix(*r));
    mix(s.regs.pc);
    h >> 12
}

/// The options that the saved session was opened with, together with those of the caller. A sample can pose
/// as a saved session, so only the caller raises a limit, names a folder of this computer or allows Python.
fn options(saved: &Value, a: &Value) -> Res<Value> {
    let open = table::find("open").unwrap();
    let known = |k: &str| k != "file" && open.opts.iter().any(|o| o.name == k);
    let own = saved.as_object().into_iter().flatten().filter(|x| known(x.0));
    let mut o: Value = own.map(|(k, v)| (k.clone(), v.clone())).collect();
    open.check(&o).map_err(|e| format!("the saved session is damaged: {e}"))?;
    let trusted = a["trust"] == true;
    for (k, usual) in USUAL {
        if !a[k].is_null() {
            o[k] = a[k].clone()
        } else if let Some(n) = o[k].as_u64().filter(|n| *n > usual && !trusted) {
            return Err(format!(
                "the session was saved with --{k} {n}, the usual limit is {usual} MB. If you trust the file, add --{k} {n}"
            ));
        }
    }
    if o["root"].is_string() && !a["root"].is_null() {
        let lent = a["files"].as_array().into_iter().flatten().filter(|f| f["at"] == "/");
        let files: Vec<Value> = o["files"].as_array().into_iter().flatten().chain(lent).cloned().collect();
        o["files"] = files.into();
        o["root"] = a["root"].clone()
    } else if let Some(p) = o["root"].as_str().filter(|_| !trusted) {
        return Err(format!(
            "the session was opened with the root folder {} of this computer. If you trust the file, add --root and the folder",
            short(p)
        ));
    }
    if !a["careful"].is_null() {
        o["careful"] = a["careful"].clone()
    }
    o["trust"] = a["trust"].clone();
    Ok(o)
}

pub fn read(e: &Engine, id: &str, a: &Value, d: &[u8], who: &Caller) -> Res<(Session, Reply)> {
    let (d, more) = states::split(d);
    let (states, functions) = states::parts(more);
    let v: Value = serde_json::from_slice(d).map_err(|e| format!("the saved session is damaged: {e}"))?;
    let bad = || "the saved session is damaged".to_string();
    let data = crate::acts::blob(&v["opened"]["file"]).ok_or_else(bad)?;
    let mut opened = options(&v["opened"], a)?;
    opened["file"] = json!({"name": v["opened"]["file"]["name"]});
    let (mut s, mut r) = open::open(e, id, &opened, data)?;
    let brake = s.brake.clone();
    who.at(&brake);
    let _guard = brake::watch(&brake);
    let _time = brake.within(MOST_TIME);
    // rules are Python that runs outside the machine, and a sample can pose as a saved session, so
    // they only count when the caller allows it
    let mut left = vec![];
    for x in v["rules"].as_array().into_iter().flatten() {
        let (f, t) = (x[0].as_str().ok_or_else(bad)?, x[1].as_str().ok_or_else(bad)?);
        if s.rules.sources.iter().any(|o| o.file == f && o.text == t) {
            continue;
        }
        if a["trust"] == true {
            s.rules.teach(f, t)?;
            let gone: Vec<usize> =
                x[2].as_array().into_iter().flatten().filter_map(|n| n.as_u64()).map(|n| n as usize).collect();
            s.rules.drop_of_last(&gone);
        } else {
            left.push(short(f))
        }
    }
    let mut kept = e.key.get().and_then(|k| states::read(&s, d, states, k)).unwrap_or_default();
    let quick = !kept.is_empty();
    let mut odd = vec![];
    let id_of = |x: &Value| x.as_u64().filter(|n| *n < u32::MAX as u64).map(|n| n as u32);
    let moment = |x: &Value| Some(Moment { branch: id_of(&x[0])?, at: x[1].as_u64()? });
    for x in v["branches"].as_array().ok_or_else(bad)? {
        let n = id_of(&x["id"]).ok_or_else(bad)?;
        if (n == 0) != x["from"].is_null() || n != 0 && s.line.branches.contains_key(&n) {
            return Err(bad());
        }
        let mut steps: Vec<Arc<Step>> = vec![];
        for t in x["steps"].as_array().ok_or_else(bad)? {
            let edits =
                t[1].as_array().ok_or_else(bad)?.iter().map(read_edit).collect::<Option<Vec<_>>>().ok_or_else(bad)?;
            let at = t[0].as_u64().ok_or_else(bad)?;
            if steps.last().is_some_and(|l| l.at >= at) {
                return Err(bad());
            }
            steps.push(Arc::new(Step { at, edits }))
        }
        if let Some(f) = moment(&x["from"]) {
            if !s.line.branches.contains_key(&f.branch) || s.line.branch(f.branch).end < f.at {
                odd.push(Session::branch_name(n));
                continue;
            }
            let first = match kept.get(&n).and_then(|x| x.0.values().next()) {
                Some(x) => x.clone(),
                None => {
                    s.goto(f)?;
                    Arc::new(s.m.snap())
                }
            };
            let b = Branch::new(n, Some(f), first, x["what"].as_str().unwrap_or("").into());
            s.line.branches.insert(n, b);
        }
        let fresh = moment(&x["from"]).map(|f| s.line.fresh(f)).unwrap_or_default();
        let b = s.line.branches.get_mut(&n).ok_or_else(bad)?;
        b.end = x["end"].as_u64().filter(|e| *e >= b.first()).ok_or_else(bad)?;
        if steps.first().is_some_and(|s| s.at < b.first()) || steps.last().is_some_and(|s| s.at >= b.end) {
            return Err(bad());
        }
        b.steps = steps;
        b.made = crate::managed::from_numbers(&x["made"], &x["files"]);
        b.fresh = fresh;
        if let Some((snaps, more)) = kept.remove(&n).filter(|x| x.0.keys().next_back() == Some(&b.end)) {
            b.put_back(snaps, more);
            s.line.next = s.line.next.max(n + 1);
            continue;
        }
        s.here = None;
        let again = s.line.rebuild(&mut s.m, n, &s.limits);
        brake.check()?;
        let b = s.line.branches.get_mut(&n).unwrap();
        match again {
            Ok(()) if Some(sum(b)) == x["sum"].as_u64() => {}
            Ok(()) => odd.push(Session::branch_name(n)),
            Err(_) => {
                odd.push(Session::branch_name(n));
                b.end = *b.snaps.keys().next_back().unwrap();
                let end = b.end;
                b.steps.retain(|s| s.at < end);
            }
        }
        s.line.next = s.line.next.max(n + 1)
    }
    for x in v["notes"].as_array().into_iter().flatten() {
        let n = &x[1];
        let note = match (moment(&n["m"]), n["v"].as_u64(), n["t"].as_str()) {
            (Some(m), ..) if s.line.branches.get(&m.branch).is_none_or(|b| m.at > b.end) => continue,
            (Some(m), ..) => Note::Moment(m),
            (_, Some(v), _) => Note::Value(v, n["len"].as_u64()),
            (.., Some(t)) => Note::Text(t.into()),
            _ => continue,
        };
        s.notes.insert(x[0].as_str().unwrap_or("?").into(), note);
    }
    if v["names"].is_object() {
        let bits = s.names.bits(&mut s.m);
        let windows = matches!(s.m.sys.os, pretend_os::Os::Windows(_));
        s.clean.given = crate::clean::given::Given::read(&v["names"], bits, windows);
        s.show_given()
    }
    if let Some(m) = moment(&v["cur"]).filter(|m| s.line.branches.get(&m.branch).is_some_and(|b| m.at <= b.end)) {
        s.cur = m
    }
    s.goto(s.cur)?;
    r.head = format!("{id}  {}. At {}", s.what, s.name(s.cur));
    let again = if quick || states.is_empty() {
        ""
    } else {
        ". It ran again for that: its snapshots are from a different machine, a different build, other limits, or the other side of the container"
    };
    r.line(format!(
        "opened from a saved session with {} and {}{again}",
        some(s.line.branches.len() as u64, "branch"),
        some(s.notes.len() as u64, "name")
    ));
    if !odd.is_empty() {
        r.line(format!(
            "NOT THE SAME as when it was saved: {}. The system files, the limits or the version of Pretend are different",
            odd.join(", ")
        ));
    }
    if !left.is_empty() {
        r.line(format!("NOT LOADED: its rules from {}. They are Python code and would run on the host. If you trust the file, --trust or pretend teach loads them", left.join(", ")));
    }
    let mut whole = true;
    let why = if functions.is_empty() {
        ""
    } else if !odd.is_empty() {
        "the session is not the same as when it was saved"
    } else if v["rules"].as_array().is_none_or(|l| *l != rules(&s)) {
        "the session has other rules now"
    } else {
        let (all, rest) = e.key.get().map_or((vec![], false), |k| states::read_lifts(&s, d, functions, k));
        whole = rest;
        let none = all.is_empty();
        s.clean.take(all, s.rules.version);
        // a function that is missing in a whole file was not ready when it was written
        match whole || !none {
            true => "",
            false => "their results are damaged, or from a different machine, a different build, other system files, or the other side of the container",
        }
    };
    r.put("at", s.name(s.cur)).put("different", odd).put("not_loaded", left);
    r.next.clear();
    r.next(format!("pretend note {id}"));
    crate::clean::kept::read(&mut s, &v["clean"], why, whole, &mut r);
    Ok((s, r))
}

fn sure(s: Sure) -> u8 {
    s as u8
}

fn read_sure(v: &Value) -> Sure {
    match v.as_u64() {
        Some(0) => Sure::Exact,
        Some(1) => Sure::Partial,
        Some(2) => Sure::Yours,
        _ => Sure::Guessed,
    }
}

fn edit(e: &Edit) -> Value {
    match e {
        Edit::Reg(r, s, w, v) => json!(["reg", r, s, w, v]),
        Edit::Named(n, v) => json!(["named", n, v]),
        Edit::Pc(v) => json!(["pc", v]),
        Edit::Flags(v) => json!(["flags", v]),
        Edit::Vec(r, at, b) => json!(["vec", r, at, b64(b)]),
        Edit::Mem(at, b) => json!(["mem", at, b64(b)]),
        Edit::Start { stack, arg_at, auxv } => json!(["start", stack, arg_at, b64(auxv)]),
        Edit::Input(at, b) => json!(["input", at, b64(b)]),
        Edit::InputAll(b) => json!(["stdin", b64(b)]),
        Edit::Take(n, at) => json!(["take", n, at]),
        Edit::Exit(n) => json!(["exit", n]),
        Edit::Pause(t) => json!(["pause", t]),
        Edit::Print(to, b, at) => json!(["print", to, b64(b), at]),
        Edit::Keep(n, v) => json!(["keep", n, v]),
        Edit::File(p, b) => json!(["file", p, b.as_ref().map(|b| b64(b))]),
        Edit::Date(p, at) => json!(["date", p, at]),
        Edit::Patch(p, at, b) => json!(["patch", p, at, b64(b)]),
        Edit::Answer(a) => {
            let w: Vec<Value> = a.writes.iter().map(|(at, b)| json!([at, b64(b)])).collect();
            json!(["answer", a.ret, w, a.last_error, a.text, a.guessed])
        }
        Edit::Return { value, pop } => json!(["return", value, pop]),
        Edit::Enter(back) => json!(["enter", back]),
        Edit::Interrupt(n) => json!(["interrupt", n]),
        Edit::Outside(word, what, n, b) => json!(["outside", word, what, n, b.as_ref().map(|b| b64(b))]),
        Edit::Say { name, args, ret, text, sure: s } => json!(["say", name, args, ret, text, sure(*s)]),
        Edit::Remark(t) => json!(["remark", t]),
        Edit::Net { conn, data, close } => json!(["net", conn, b64(data), close]),
        Edit::Call { port, data } => json!(["call", port, b64(data)]),
        Edit::Rules(r, mode) => {
            let v: Vec<Value> = r
                .iter()
                .map(|r| match r {
                    Rule::Name { glob, ip } => json!(["name", glob, ip.map(|i| i.to_string())]),
                    Rule::Http { glob, status, headers, body } => json!(["http", glob, status, headers, b64(body)]),
                    Rule::Tcp { glob, data, close } => json!(["tcp", glob, b64(data), close]),
                    Rule::Refuse { glob } => json!(["refuse", glob]),
                    Rule::Ask { glob } => json!(["ask", glob]),
                    Rule::Script { glob, raw } => json!(["script", glob, raw]),
                })
                .collect();
            json!(["rules", v, *mode == Mode::Play])
        }
        Edit::Guess(g) => json!(["guess", g]),
        Edit::Order(n) => json!(["order", n]),
        Edit::Thread(n) => json!(["thread", n]),
        Edit::Free(n) => json!(["free", n]),
        Edit::Map(at, len, prot) => json!(["map", at, len, prot]),
        Edit::Plays(v) => json!(["plays", v]),
        Edit::Act(a) => match a {
            Act::Type { window, text, add } => json!(["act", "type", window, text, add]),
            Act::Click { window, at } => json!(["act", "click", window, at]),
            Act::Choose { window, entry } => json!(["act", "choose", window, entry]),
            Act::Menu { window, id } => json!(["act", "menu", window, id]),
            Act::Key { window, key } => json!(["act", "key", window, key]),
            Act::Close { window } => json!(["act", "close", window]),
        },
    }
}

fn read_edit(v: &Value) -> Option<Edit> {
    let n = |i: usize| v[i].as_u64();
    let b = |i: usize| v[i].as_str().and_then(unb64);
    let t = |i: usize| v[i].as_str().map(String::from);
    Some(match v[0].as_str()? {
        "reg" => match (n(1)?, n(2)?, n(3)?) {
            (r, s, w @ (1 | 2 | 4 | 8)) if r < pretend_core::cpu::reg::COUNT as u64 && s % 8 == 0 && s / 8 + w <= 8 => {
                Edit::Reg(r as u8, s as u8, w as u8, n(4)?)
            }
            _ => return None,
        },
        "named" => Edit::Named(t(1)?, n(2)?),
        "pc" => Edit::Pc(n(1)?),
        "flags" => Edit::Flags(n(1)?),
        "vec" => Edit::Vec((n(1)? as usize % pretend_core::cpu::reg::HALVES) as u8, n(2)? as u8, b(3)?),
        "mem" => Edit::Mem(n(1)?, b(2)?),
        "start" => {
            let at: Vec<u64> = v[2].as_array()?.iter().map(Value::as_u64).collect::<Option<_>>()?;
            Edit::Start { stack: n(1)?, arg_at: at.try_into().ok()?, auxv: b(3)? }
        }
        "input" => Edit::Input(n(1), b(2)?),
        "stdin" => Edit::InputAll(b(1)?),
        "take" => Edit::Take(n(1)?, n(2)?),
        "exit" => Edit::Exit(v[1].as_i64()?),
        "pause" => Edit::Pause(t(1)?),
        "print" => Edit::Print(if n(1)? == 1 { 1 } else { 2 }, b(2)?, n(3)?),
        "keep" => Edit::Keep(t(1)?, t(2)),
        "file" => Edit::File(t(1)?, b(2)),
        "date" => Edit::Date(t(1)?, n(2)?),
        "patch" => Edit::Patch(t(1)?, n(2)?, b(3)?),
        "answer" => Edit::Answer(Answer {
            ret: n(1)?,
            writes: v[2]
                .as_array()?
                .iter()
                .map(|w| Some((w[0].as_u64()?, unb64(w[1].as_str()?)?)))
                .collect::<Option<_>>()?,
            last_error: n(3).map(|x| x as u32),
            text: t(4)?,
            guessed: v[5].as_bool()?,
        }),
        "return" => Edit::Return { value: n(1)?, pop: n(2)? },
        "enter" => Edit::Enter(n(1)?),
        "interrupt" => Edit::Interrupt(n(1)? as u32),
        "outside" => Edit::Outside(t(1)?, t(2)?, n(3), b(4)),
        "say" => Edit::Say { name: t(1)?, args: t(2)?, ret: n(3)?, text: t(4)?, sure: read_sure(&v[5]) },
        "remark" => Edit::Remark(t(1)?),
        "net" => Edit::Net { conn: n(1)? as u32, data: b(2)?, close: v[3].as_bool()? },
        "call" => Edit::Call { port: n(1)? as u16, data: b(2)? },
        "rules" => {
            let mut l = vec![];
            for r in v[1].as_array()? {
                let glob = r[1].as_str()?.to_string();
                l.push(match r[0].as_str()? {
                    "name" => Rule::Name { glob, ip: r[2].as_str().and_then(|i| i.parse::<Ipv4Addr>().ok()) },
                    "http" => Rule::Http {
                        glob,
                        status: r[2].as_u64()? as u16,
                        headers: r[3]
                            .as_array()?
                            .iter()
                            .map(|h| Some((h[0].as_str()?.into(), h[1].as_str()?.into())))
                            .collect::<Option<_>>()?,
                        body: Arc::new(unb64(r[4].as_str()?)?),
                    },
                    "tcp" => Rule::Tcp { glob, data: Arc::new(unb64(r[2].as_str()?)?), close: r[3].as_bool()? },
                    "refuse" => Rule::Refuse { glob },
                    "ask" => Rule::Ask { glob },
                    "script" => Rule::Script { glob, raw: r[2] == true },
                    _ => return None,
                })
            }
            Edit::Rules(l, if v[2] == true { Mode::Play } else { Mode::Off })
        }
        "guess" => Edit::Guess(v[1].as_bool()?),
        "order" => Edit::Order(n(1)?),
        "thread" => Edit::Thread(n(1)? as u32),
        "free" => Edit::Free(n(1)? as u32),
        "plays" => {
            Edit::Plays(v[1].as_array()?.iter().map(|p| Some((p[0].as_u64()?, p[1].as_u64()?))).collect::<Option<_>>()?)
        }
        "map" => Edit::Map(n(1)?, n(2)?, n(3)? as u8 & 15),
        "act" => {
            let (window, x) = (n(2)? as u32, &v[3]);
            Edit::Act(match v[1].as_str()? {
                "type" => Act::Type { window, text: t(3)?, add: v[4].as_bool()? },
                "click" => {
                    let one = |i: usize| x[i].as_i64().map(|n| n as i32);
                    Act::Click { window, at: if x.is_null() { None } else { Some([one(0)?, one(1)?]) } }
                }
                "choose" => Act::Choose { window, entry: n(3)? as u32 },
                "menu" => Act::Menu { window, id: n(3)? as u32 },
                "key" => Act::Key { window, key: t(3)? },
                "close" => Act::Close { window },
                _ => return None,
            })
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Roots;

    #[test]
    fn only_the_caller_raises_limits() {
        let of = |saved: Value, a: Value| options(&saved, &a);
        for (k, n) in [("memory", 1u64 << 20), ("disk", 513)] {
            let big = json!({k: n});
            assert!(of(big.clone(), json!({})).unwrap_err().contains(&format!("add --{k} {n}")));
            assert_eq!(of(big.clone(), json!({k: 7})).unwrap()[k], 7);
            assert_eq!(of(big, json!({"trust": true})).unwrap()[k], n);
            assert_eq!(of(json!({k: 100}), json!({})).unwrap()[k], 100);
        }
        assert_eq!(of(json!({"careful": true}), json!({})).unwrap()["careful"], true);
        assert_eq!(of(json!({"careful": false}), json!({"careful": true})).unwrap()["careful"], true);
        assert!(of(json!({"trust": true}), json!({})).unwrap()["trust"].is_null());
        assert!(of(json!({"away": 3}), json!({})).unwrap()["away"].is_null());
        for bad in [json!({"raw": "yes"}), json!({"files": 5}), json!({"memory": "all"})] {
            assert!(of(bad, json!({})).unwrap_err().contains("damaged"))
        }
    }

    #[test]
    fn only_the_caller_names_a_folder() {
        let saved = json!({"root": "//server/share", "files": [{"path": "a", "b64": ""}]});
        assert!(options(&saved, &json!({})).unwrap_err().contains("//server/share"));
        assert_eq!(options(&saved, &json!({"root": "/own"})).unwrap()["root"], "/own");
        let a = json!({"root": true, "files": [{"offer": "x", "at": "/"}, {"path": "b", "b64": ""}]});
        let o = options(&saved, &a).unwrap();
        assert_eq!((&o["root"], &o["files"]), (&json!(true), &json!([saved["files"][0], a["files"][0]])));
        assert_eq!(options(&json!({"root": true}), &json!({})).unwrap()["root"], true)
    }

    #[test]
    fn a_saved_session_runs_as_the_caller_says() {
        let e = Engine::new(Roots { linux: None, windows: None });
        let code = vec![0x48, 0xff, 0xc0, 0xeb, 0xfb];
        let (s, _) = open::open(&e, "s1", &json!({"file": {"name": "loop"}, "raw": true}), code).unwrap();
        let d = write(&s, None);
        let a = json!({"careful": true, "memory": 64});
        let (t, _) = read(&e, "s2", &a, &d, &Caller::default()).unwrap();
        assert!(t.m.cpu.code.jit.is_none());
        assert_eq!((t.m.sys.max_pages, &t.file, &t.program), (64 << 8, &s.file, &s.program))
    }

    #[test]
    fn changes_survive() {
        let list = [
            Edit::Reg(3, 8, 1, 0xab),
            Edit::Mem(0x1234, vec![1, 2, 255]),
            Edit::Start { stack: 1 << 63, arg_at: [1, 2, 2, 3], auxv: vec![6, 0] },
            Edit::Input(None, vec![7]),
            Edit::File("/a".into(), None),
            Edit::Date("/a".into(), 7),
            Edit::Patch("/a".into(), 7, vec![1]),
            Edit::Answer(Answer {
                ret: 5,
                writes: vec![(1, vec![2])],
                last_error: Some(3),
                text: "x".into(),
                guessed: true,
            }),
            Edit::Say { name: "n".into(), args: "a".into(), ret: 1, text: "t".into(), sure: Sure::Yours },
            Edit::Rules(vec![Rule::Tcp { glob: "*".into(), data: Arc::new(vec![1]), close: true }], Mode::Play),
            Edit::Map(1, 2, 3),
            Edit::Take(1, 2),
            Edit::Exit(-1),
            Edit::Pause("a".into()),
            Edit::Print(2, vec![1], 3),
            Edit::Keep("a".into(), Some("1".into())),
        ];
        for e in list {
            let t = edit(&e).to_string();
            let back = read_edit(&serde_json::from_str(&t).unwrap()).unwrap();
            assert_eq!(format!("{e:?}"), format!("{back:?}"));
        }
    }
}
