//! The program and its libraries in one `clean`: which functions are in which file, and what the new files are named.

use crate::clean::subject::Asked;
use crate::names;
use crate::say::Reply;
use crate::session::{Res, Session};
use crate::timeline::Moment;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Whether `--save` names a folder, in which every new file keeps the name of the old one.
pub(super) fn is_folder(save: &str) -> bool {
    save.is_empty() || save.ends_with(['/', '\\'])
}

/// A new file, and the name that its symbols are found by.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Name {
    pub file: String,
    pub symbols: String,
}

/// The names of the new files. `own` has those of the old ones, and `save` is for the first.
pub(super) fn new_names(save: Option<&str>, own: &[String]) -> Res<Vec<Name>> {
    let mut all = own.to_vec();
    let save = save.filter(|s| !is_folder(s)).and_then(|s| s.rsplit(['/', '\\']).next());
    if let (Some(first), Some(name)) = (all.first_mut(), save) {
        *first = name.into()
    }
    let mut seen = BTreeSet::new();
    if let Some(two) = all.iter().find(|n| !seen.insert(n.to_lowercase())) {
        return Err(format!("two of the new files would be named {two}. Write one of them at a time"));
    }
    let mut stems = BTreeSet::new();
    let name = |file: String| {
        let (stem, end) = file.rsplit_once('.').unwrap_or((&file[..], ""));
        // app.exe and app.dll would both have their symbols in app.pdb
        let symbols = match stems.insert(stem.to_lowercase()) {
            true => file.clone(),
            false => format!("{stem}_{end}.{end}"),
        };
        Name { file, symbols }
    };
    Ok(all.into_iter().map(name).collect())
}

/// The name of a new file that was not given one.
pub(super) fn usual_name(own: &str) -> String {
    let (stem, end) = own.rsplit_once('.').map_or((own, String::new()), |x| (x.0, format!(".{}", x.1)));
    format!("{stem}.clean{end}")
}

/// Adds the answer about one more file to that about the first one.
pub(super) fn join(r: &mut Reply, name: &str, mut more: Reply) {
    r.head += &format!("; {}", more.head);
    if !more.lines.is_empty() {
        r.line(format!("{name}:"));
        r.lines.append(&mut more.lines)
    }
    r.more = r.more.take().or(more.more);
    for n in more.next {
        if !r.next.contains(&n) {
            r.next(n);
        }
    }
    for k in ["functions", "left", "unused", "notes"] {
        if let (Some(all), Value::Array(l)) = (r.data[k].as_array_mut(), more.data[k].take()) {
            all.extend(l)
        }
    }
    for k in ["fixed", "packed"] {
        if more.data[k] == true {
            r.put(k, true);
        }
    }
}

/// Puts one more new file with its symbols beside the first one.
pub(super) fn join_raw(raw: &mut Value, mut more: Value) -> Res<()> {
    let library = json!({"name": more["name"], "of": more["of"]});
    let mut beside = vec![json!({"name": more["name"], "b64": more["b64"].take()})];
    if let Value::Array(l) = more["beside"].take() {
        beside.extend(l)
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let old = raw["beside"].as_array().into_iter().flatten();
    let names = std::iter::once(&*raw).chain(old).chain(&beside).filter_map(|x| x["name"].as_str());
    if let Some(two) = names.into_iter().find(|n| !seen.insert(n.to_lowercase())) {
        return Err(format!("two of the new files would be named {two}. Write one of them at a time"));
    }
    for (k, list) in [("beside", beside), ("more", vec![library])] {
        match raw[k].as_array_mut() {
            Some(all) => all.extend(list),
            None => raw[k] = list.into(),
        }
    }
    Ok(())
}

impl Session {
    /// The functions of a command by the file they are in, the program itself first.
    pub(super) fn by_file(&mut self, at: Moment, list: &[String]) -> Res<Vec<Asked>> {
        let pid = self.program();
        self.goto_in(pid, at)?;
        let mods = names::modules(&self.m);
        let first = mods.first().map(|x| x.base);
        let (mut files, mut kinds): (Vec<(u64, Vec<String>)>, Vec<&String>) = (vec![], vec![]);
        for w in list {
            match self.home_of(at, w, &mods)?.or(first) {
                _ if matches!(&w[..], "hidden" | "lifted") => kinds.push(w),
                Some(base) => match files.iter_mut().find(|f| f.0 == base) {
                    Some(f) => f.1.push(w.clone()),
                    None => files.push((base, vec![w.clone()])),
                },
                None => {}
            }
        }
        if files.is_empty() && kinds.iter().all(|w| *w == "lifted") {
            let lifted: BTreeSet<u64> = self.clean.lifted().values().map(|file| file.0).collect();
            files.extend(mods.iter().filter(|x| lifted.contains(&x.base)).map(|x| (x.base, vec![])))
        }
        if files.len() < 2 {
            return Ok(vec![self.subject(at, list, true)?]);
        }
        files.sort_by_key(|f| Some(f.0) != first);
        let mut out: Vec<Asked> = vec![];
        for (base, mut words) in files {
            let name = mods.iter().find(|x| x.base == base).map_or("", |x| &x.name);
            let by_name = words.is_empty() || !kinds.is_empty();
            words.extend(kinds.iter().map(|k| format!("{name}!{k}")));
            if words.is_empty() {
                words.push(name.into())
            }
            let asked = self.subject(at, &words, true)?;
            if by_name && asked.scene.module.0 != base {
                return Err(format!("the program has two files named {name}. Name the functions by their addresses"));
            }
            // an address outside of all files counts as one of the program
            match out.iter_mut().find(|o| o.scene.module == asked.scene.module) {
                Some(o) => {
                    if let Some(new) = asked.list {
                        o.list.get_or_insert_default().extend(new)
                    }
                }
                None => out.push(asked),
            }
        }
        Ok(out)
    }

    /// The file that a word of a command is about, if it names one or something in it.
    fn home_of(&mut self, at: Moment, w: &str, mods: &[names::Module]) -> Res<Option<u64>> {
        if let Some(x) = mods.iter().find(|x| x.name.eq_ignore_ascii_case(w)) {
            return Ok(Some(x.base));
        }
        if matches!(w, "hidden" | "lifted") {
            return Ok(None);
        }
        if let Some((m, "hidden" | "lifted")) = w.split_once('!') {
            if let Some(x) = mods.iter().find(|x| names::same_module(m, &x.name)) {
                return Ok(Some(x.base));
            }
        }
        let a = self.addr_here(w).map_err(|e| self.unknown_word(at, w, e))?;
        Ok(mods.iter().find(|x| x.has(a)).map(|x| x.base))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acts::blob;
    use crate::clean::beside::tests::{with_library, INNER, OWN};

    type Names = Res<Vec<(String, String)>>;

    fn names(save: Option<&str>, own: &[&str]) -> Names {
        let own: Vec<String> = own.iter().map(|n| n.to_string()).collect();
        Ok(new_names(save, &own)?.into_iter().map(|n| (n.file, n.symbols)).collect())
    }

    #[test]
    fn libraries_keep_their_names() {
        let own = |l: &[(&str, &str)]| -> Names { Ok(l.iter().map(|n| (n.0.into(), n.1.into())).collect()) };
        let same = |l: &[&str]| own(&l.iter().map(|n| (*n, *n)).collect::<Vec<_>>());
        assert_eq!(names(Some("out/clean.exe"), &["app.exe", "check.dll"]), same(&["clean.exe", "check.dll"]));
        for folder in ["", "/", "out/", r"out\"] {
            assert_eq!(names(Some(folder), &["app.exe", "check.dll"]), same(&["app.exe", "check.dll"]))
        }
        let two = own(&[("app.exe", "app.exe"), ("App.dll", "App_dll.dll"), ("app", "app_.")]);
        assert_eq!(names(None, &["app.exe", "App.dll", "app"]), two);
        let e = names(Some("Check.dll"), &["app.exe", "check.dll"]).unwrap_err();
        assert!(e.starts_with("two of the new files would be named check.dll"), "{e}");
        assert_eq!([usual_name("app.exe"), usual_name("app")], ["app.clean.exe", "app.clean"])
    }

    #[test]
    fn answers_about_several_files_become_one() {
        let about = |name: &str, at: u64| {
            let mut r = Reply::new(format!("{name}: 1 function replaced"));
            r.line(format!("{at:#x}")).put("functions", json!([{"at": at}])).put("packed", at == 2).next("same");
            (r, json!({"name": name, "b64": "AA==", "beside": [{"name": format!("{name}.h"), "b64": ""}], "of": at}))
        };
        let ((mut r, mut raw), (x, y)) = (about("app", 1), about("lib", 2));
        join(&mut r, "lib", x);
        join_raw(&mut raw, y.clone()).unwrap();
        assert_eq!(r.head, "app: 1 function replaced; lib: 1 function replaced");
        assert_eq!((r.lines.join(" "), r.next.len()), ("0x1 lib: 0x2".into(), 1));
        assert_eq!((&r.data["functions"], &r.data["packed"]), (&json!([{"at": 1}, {"at": 2}]), &json!(true)));
        let names: Vec<&str> = raw["beside"].as_array().unwrap().iter().map(|b| b["name"].as_str().unwrap()).collect();
        assert_eq!((names, &raw["more"]), (vec!["app.h", "lib", "lib.h"], &json!([{"name": "lib", "of": 2}])));
        assert!(join_raw(&mut raw, y).unwrap_err().contains("would be named lib"))
    }

    #[test]
    fn functions_are_divided_by_their_files() {
        let (_e, mut s, base) = with_library();
        let at = s.cur;
        let (own, lib) = (format!("{OWN:#x}"), format!("{:#x}", base + INNER));
        let mut ask = |list: &[&str]| -> Res<Vec<(bool, Option<Vec<u64>>)>> {
            let list: Vec<String> = list.iter().map(|w| w.to_string()).collect();
            Ok(s.by_file(at, &list)?.into_iter().map(|a| (a.scene.main, a.list)).collect())
        };
        assert_eq!(ask(&[&lib]), Ok(vec![(false, Some(vec![base + INNER]))]));
        let both = [(true, Some(vec![OWN])), (false, Some(vec![base + INNER]))];
        assert_eq!(ask(&[&lib, &own, &lib]), Ok(both.to_vec()));
        assert_eq!(ask(&["lib.so", &own]), Ok(vec![both[0].clone(), (false, None)]));
        // a word for all of a kind is about each of the files that are named
        let all = ask(&["lib.so", &own, "lifted"]).unwrap();
        assert_eq!(all, [both[0].clone(), (false, Some(vec![]))]);
        assert!(ask(&["nothing_of_this_name", &own]).is_err())
    }

    #[test]
    fn a_program_and_its_library_are_written_together() {
        let (e, mut s, base) = with_library();
        let list = [format!("{:#x}", base + INNER), format!("{OWN:#x}")];
        let r = s.clean_beside(&e, &json!({"functions": list, "save": "/"})).unwrap();
        assert!(r.head.starts_with("tiny: 1 function replaced"), "{r:?}");
        assert!(r.head.contains("; lib.so: 1 function replaced"), "{r:?}");
        assert!(r.lines[0].starts_with("run together beside the old ones") && r.data["same"] == true, "{r:?}");
        let raw = &r.data["raw"];
        assert_eq!((&raw["name"], &raw["folder"], &raw["of"]), (&json!("tiny"), &json!(true), &Value::Null));
        assert_eq!(raw["more"], json!([{"name": "lib.so", "of": base}]));
        let lib = raw["beside"].as_array().unwrap().iter().find(|b| b["name"] == "lib.so").unwrap();
        let old = s.program.clone();
        assert!(blob(raw).unwrap() != *old && blob(lib).unwrap().starts_with(b"\x7fELF"));
        // the same files are handed out for another folder, and made again for another name
        let r = s.cmd_clean(&json!({"last": true, "save": "other/"})).unwrap();
        assert!(r.head.starts_with("tiny and lib.so: as made before"), "{}", r.head);
        let r = s.cmd_clean(&json!({"last": true, "save": "new"})).unwrap();
        assert_eq!((&r.data["raw"]["name"], &r.data["raw"]["more"][0]["name"]), (&json!("new"), &json!("lib.so")))
    }

    #[test]
    fn a_file_without_new_functions_stays() {
        let (_e, mut s, base) = with_library();
        let list = [format!("{:#x}", base + INNER), format!("{OWN:#x}")];
        let mut leave = json!({});
        leave[format!("{OWN:#x}")] = "not chosen".into();
        let ask = |save: &str| json!({"functions": list, "leave": leave, "save": save});
        let r = s.cmd_clean(&ask("/")).unwrap();
        assert!(r.head.ends_with("; tiny stays as it is") && r.data["raw"]["name"] == "lib.so", "{r:?}");
        assert_eq!((&r.data["raw"]["of"], &r.data["left"][0]["at"]), (&json!(base), &json!(OWN)));
        // the name is meant for the program
        let e = s.cmd_clean(&ask("clean")).unwrap_err();
        assert!(e.starts_with("clean would be the new tiny, but no function of it can be replaced"), "{e}")
    }
}
