//! `pretend`: the command line.

mod lend;
mod link;
mod local;
mod mcp;
mod near;
mod private;
mod random;
mod wall;

use link::Place;
use pretend_session::engine::Roots;
use pretend_session::table::{self, Cmd, Ty, CMDS};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::path::PathBuf;
use wall::Door;

const GUIDE: &str = include_str!("../../../docs/guide.md");

fn main() {
    let r = run(std::env::args().skip(1).collect());
    let (code, t) = match r {
        Ok(t) => (0, t),
        Err(t) => (1, format!("error: {t}\n")),
    };
    let mut o = std::io::stdout().lock();
    // a pipe closed by the reader, as with `| head`, is not an error
    let _ = o.write_all(t.as_bytes()).and_then(|_| o.flush());
    std::process::exit(code)
}

fn overview() -> String {
    let mut s = String::from(
        "pretend: an emulator for reverse engineering Windows and Linux programs\n\n\
         \x20 pretend run FILE -- ARGS   open and run a program. The answer names the session (s1) and the next step\n\n",
    );
    for c in CMDS {
        let short = c.about.split(['.', ':']).next().unwrap();
        s += &format!("  {:<8} {short}\n", c.name)
    }
    s += "\n  guide    Show the guide. Single topics: pretend guide teach, pretend guide passes, pretend guide script, pretend guide expressions\
          \n  mcp      Serve the same commands over MCP\
          \n  status   Show the engine, its system files and all sessions\
          \n  stop     End the engine and all sessions\
          \n\npretend COMMAND --help lists the options. --json prints data instead of text.\
          \nPrograms run in a container without network access. --here runs them without it.\n";
    s
}

fn guide(topic: Option<&str>) -> Result<String, String> {
    let Some(t) = topic else { return Ok(GUIDE.into()) };
    let t = t.to_lowercase();
    let mut out = String::new();
    let mut on = false;
    for l in GUIDE.lines() {
        if let Some(h) = l.strip_prefix("## ") {
            on = h.to_lowercase().contains(&t)
        }
        if on {
            out += l;
            out.push('\n')
        }
    }
    if out.is_empty() {
        let all: Vec<&str> = GUIDE.lines().filter_map(|l| l.strip_prefix("## ")).collect();
        return Err(format!("the guide has no section {t:?}. Sections: {}", all.join(", ")));
    }
    Ok(out)
}

fn run(mut a: Vec<String>) -> Result<String, String> {
    let (mut as_json, mut place) = (false, None);
    let end = a.iter().position(|x| x == "--").unwrap_or(a.len());
    let mut i = 0;
    a.retain(|x| {
        i += 1;
        if i > end {
            return true;
        }
        match x.as_str() {
            "--json" => as_json = true,
            "--here" => place = Some(Place::Here),
            "--container" => place = Some(Place::Container),
            _ => return true,
        }
        false
    });
    let place = match (place, std::env::var("PRETEND_PLACE").as_deref()) {
        (Some(p), _) => p,
        (_, Ok("here")) => Place::Here,
        (_, Ok("container" | "") | Err(_)) => Place::Container,
        (_, Ok(x)) => return Err(format!("PRETEND_PLACE must be here or container, not {x}")),
    };
    let Some(cmd) = a.first().cloned() else { return Ok(overview()) };
    let rest = &a[1..];
    if rest.iter().take_while(|x| *x != "--").any(|x| x == "--help" || x == "-h") {
        if let Some(t) = small_help(&cmd) {
            return Ok(t.into());
        }
    }
    match cmd.as_str() {
        "help" | "--help" | "-h" => {
            return match rest.first() {
                Some(c) => table::find(c)
                    .map(|c| c.help())
                    .or_else(|| small_help(c).map(String::from))
                    .ok_or(format!("unknown command {c}")),
                None => Ok(overview()),
            }
        }
        "version" | "--version" | "-V" => return Ok(format!("pretend {}\n", env!("CARGO_PKG_VERSION"))),
        "guide" => return guide(rest.first().map(|s| s.as_str())),
        "daemon" => return link::daemon(rest.first().is_some_and(|x| x == "key")).map(|_| String::new()),
        "pipe" => return link::pipe(place, rest.first().is_some_and(|x| x == "inside")).map(|_| String::new()),
        "mcp" => return mcp::serve(mcp::Start::read(place, rest)?).map(|_| String::new()),
        "tools" => return Ok(format!("{:#}\n", mcp::tools(false))),
        "pack" => return pack(rest),
        "stop" => return link::stop(place).map(|_| "stopped\n".into()),
        "status" => {
            let mut l = link::open(place)?;
            let s = l.ask("about", &Value::Null)?;
            let o = l.ask("open", &json!({}))?;
            let f = |k: &str| s.data[k].as_str().map_or("none".to_string(), String::from);
            let here = if place == Place::Here {
                "on the host, without a container"
            } else {
                "in the container, without network access"
            };
            return Ok(format!(
                "{}engine         {here}\nsystem files   Linux: {}   Windows: {}\n{}",
                s.text,
                f("linux"),
                f("windows"),
                o.text
            ));
        }
        _ => {}
    }
    let Some(c) = table::find(&cmd) else {
        if let Some((_, how)) = ELSEWHERE.iter().find(|e| e.0.split(' ').any(|w| w == cmd)) {
            return Err(format!(
                "unknown command {cmd}. Use pretend {how}{}",
                if how.ends_with(' ') { &cmd } else { "" }
            ));
        }
        let near = CMDS.iter().find(|c| {
            cmd.len() > 1 && (c.name.starts_with(&cmd) || cmd.starts_with(c.name) || table::distance(c.name, &cmd) == 1)
        });
        return Err(match near {
            Some(c) => format!("unknown command {cmd}. Did you mean {}?", c.name),
            None => format!(
                "unknown command {cmd}. Commands: {}",
                CMDS.iter().map(|c| c.name).collect::<Vec<_>>().join(", ")
            ),
        });
    };
    let (mut before, mut rest) = (String::new(), rest.to_vec());
    let bash = cfg!(windows)
        && matches!(c.name, "open" | "run")
        && std::env::var_os("MSYSTEM").is_some()
        && std::env::var_os("MSYS_NO_PATHCONV").is_none();
    let told = if bash { unchanged(&mut rest, |p| p.exists()) } else { String::new() };
    eprint!("{told}");
    if let Some((first, left)) = opens(c, &rest) {
        let o = table::find("open").unwrap();
        let Some(given) = parse(o, &first)? else { return Ok(o.help()) };
        let args = local::pack(o, &given, Door::Shell)?.0;
        link::first_look(place, &args);
        let s = link::open(place)?.ask("open", &args)?;
        if !s.ok {
            return Err(s.text.trim().trim_start_matches("error: ").to_string());
        }
        before = s.text.lines().filter(|l| !l.starts_with("next:")).map(|l| format!("{l}\n")).collect();
        rest = [vec![s.data["session"].as_str().unwrap_or("last").to_string()], left].concat()
    }
    let Some(given) = parse(c, &rest)? else { return Ok(c.help()) };
    let (args, save) = local::pack(c, &given, Door::Shell)?;
    link::first_look(place, &args);
    let mut l = link::open(place)?;
    let (name, session) = (c.name, args["session"].clone());
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(3));
        let Ok(o) = link::open(place).and_then(|mut l| l.ask("open", &json!({}))) else { return };
        let all = o.data["sessions"].as_array().cloned().unwrap_or_default();
        let one = all.iter().find(|s| s["session"] == session || session.is_null() || session == "last");
        if let Some(s) = one.filter(|s| s["waiting"].as_array().is_some_and(|w| w.iter().any(|c| c == name))) {
            eprintln!(
                "{} is busy (pretend {}). Waiting until it is free",
                s["session"].as_str().unwrap_or(""),
                s["work"].as_str().unwrap_or("...")
            );
        }
    });
    let mut grows = save.as_deref().filter(|_| c.name == "lift").map(local::Growing::new);
    let said = l.ask_with(c.name, &args, &mut |b| {
        if let Some(g) = &mut grows {
            g.add(b)
        }
    });
    let rest = grows.as_ref().map_or(String::new(), |g| g.rest());
    let mut s = said.map_err(|e| e + &rest)?;
    if !s.ok {
        return Err(before + s.text.trim().trim_start_matches("error: ") + &rest);
    }
    let saved = match &save {
        _ if grows.is_some() => grows.map_or(String::new(), |g| g.told()),
        Some(p) if c.name == "trace" => {
            let more = |a: &Value| match l.ask(c.name, a)? {
                s if s.ok => Ok(s.data),
                s => Err(s.text.trim().trim_start_matches("error: ").to_string()),
            };
            s.text = String::new();
            local::store_parts(p, &args, &mut s.data, more)?
        }
        Some(p) => local::store(p, &s.data, Door::Shell)?,
        None => local::store_picture(&mut s.data)?,
    };
    if let (Some(d), true) = (s.data.as_object_mut(), save.is_some()) {
        d.remove("raw");
        d.insert("saved".into(), saved.trim().into());
    }
    Ok(match as_json {
        true => format!("{}\n", s.data),
        false => before + &s.text + &saved,
    })
}

/// Undoes what Git Bash made of arguments such as `/run` and `/s`, which it takes for paths, and says
/// so. An argument that names something that exists stays as it is.
fn unchanged(a: &mut [String], there: impl Fn(&std::path::Path) -> bool) -> String {
    let mut told = String::new();
    let start = a.iter().position(|x| x == "--").map_or(a.len(), |i| i + 1);
    for x in &mut a[start..] {
        let path = std::path::Path::new(x.as_str());
        let root = path.ancestors().skip(1).find(|d| there(&d.join("usr/bin/msys-2.0.dll")));
        let was = match (root.and_then(|r| path.strip_prefix(r).ok()), x.as_bytes()) {
            (Some(rest), _) => format!("/{}", rest.display()).replace('\\', "/"),
            (None, [drive, b':', b'/']) => format!("/{}", drive.to_ascii_lowercase() as char),
            _ => continue,
        };
        if there(path) {
            told += &format!(
                "Git Bash may have made {x:?} of {was:?}. MSYS_NO_PATHCONV=1 before the command prevents it\n"
            );
        } else {
            told += &format!(
                "Git Bash made {x:?} of {was:?}, this was undone. MSYS_NO_PATHCONV=1 before the command prevents it\n"
            );
            *x = was
        }
    }
    told
}

fn opens(c: &Cmd, a: &[String]) -> Option<(Vec<String>, Vec<String>)> {
    let o = table::find("open").filter(|_| c.name == "run")?;
    let (mut first, mut left, mut file) = (vec![], vec![], false);
    let mut i = 0;
    while i < a.len() && a[i] != "--" {
        let x = &a[i];
        i += 1;
        let Some(k) = x.strip_prefix("--").map(|k| k.split('=').next().unwrap()) else {
            if !file && !std::path::Path::new(x).is_file() {
                return None;
            }
            if std::mem::replace(&mut file, true) { &mut left } else { &mut first }.push(x.clone());
            continue;
        };
        let to_open = o.opt(k).filter(|o| c.opt(k).is_none() || matches!(o.name, "stdin" | "files" | "net"));
        let opt = to_open.or(c.opt(k))?;
        let v = if to_open.is_some() { &mut first } else { &mut left };
        v.push(x.clone());
        if opt.ty != Ty::Flag && !x.contains('=') {
            v.extend(a.get(i).cloned());
            i += 1
        }
    }
    first.extend(a.iter().skip(i).cloned());
    file.then_some((first, left))
}

const ELSEWHERE: [(&str, &str); 9] = [
    ("regs registers strings code disasm dis maps memory modules threads stack callers backtrace bt windows imports names functions sections output files", "look SESSION "),
    ("step stepi si next", "run SESSION +1"),
    ("continue cont c go resume start exec", "run SESSION"),
    ("break breakpoint b", "run SESSION ADDRESS"),
    ("write patch poke", "run SESSION --set u8:ADDRESS=0x90"),
    ("list ls sessions ps load", "open"),
    ("close quit exit kill", "open --close SESSION"),
    ("history log events syscalls strace", "calls SESSION"),
    ("find search", "look SESSION find:\"text\""),
];

fn small_help(cmd: &str) -> Option<&'static str> {
    Some(match cmd {
        "guide" => "pretend guide              show the whole guide\n\
                    pretend guide teach        rules in Python\n\
                    pretend guide script       scripts in Python\n\
                    pretend guide expressions  addresses, registers, conditions\n",
        "status" => "pretend status             show the engine, its system files and all sessions\n",
        "stop" => "pretend stop               end the engine and ALL sessions. To close one: pretend open --close s1. To keep one: pretend note s1 --save FILE\n",
        "mcp" => "pretend mcp                   serve the same commands over MCP on standard input and output\n\
                  pretend mcp --allow FOLDER    allow access to files in FOLDER, in addition to the current directory. Can be repeated\n\
                  pretend mcp --here --python   run without the container. teach and script then run Python on the host, so they require --python\n",
        "pack" => "pretend pack [FILE]         pack the system files of this Windows installation into one file, windows.pack, for a host without Windows.\n\
                   \x20                           Put it into .pretend in the home directory there. The files belong to Microsoft and must not be redistributed\n\
                   pretend pack --from FOLDER  use a Windows installation on another drive, or an unpacked install.wim\n",
        "tools" => "pretend tools              print the tool list of the MCP server\n",
        "version" => "pretend version            print the version\n",
        "daemon" | "pipe" => "internal command, started by Pretend itself\n",
        _ => return None,
    })
}

fn pack(a: &[String]) -> Result<String, String> {
    let (mut to, mut from) = (None, None);
    let mut a = a.iter();
    while let Some(x) = a.next() {
        match x.as_str() {
            "--from" => {
                from = Some(PathBuf::from(a.next().ok_or("--from needs the drive or folder that contains Windows")?))
            }
            x if x.starts_with('-') || to.is_some() => {
                return Err(format!("unexpected argument {x}\n{}", small_help("pack").unwrap()))
            }
            x => to = Some(PathBuf::from(x)),
        }
    }
    let from = from
        .or(Roots::find().windows)
        .ok_or("no Windows installation found on the host. Specify its location with --from FOLDER")?;
    if from.is_file() {
        return Err(format!("{} is already packed", from.display()));
    }
    let to = to.unwrap_or("windows.pack".into());
    let (files, bytes) = pretend_os::windows::pack::write(&from, &to, &mut |t| eprintln!("{t}"))?;
    Ok(format!(
        "{}   {files} files, {} MB\nnext: put it into .pretend in the home directory of the other host\n",
        to.display(),
        bytes >> 20
    ))
}

fn parse(c: &Cmd, a: &[String]) -> Result<Option<Map<String, Value>>, String> {
    let mut m = Map::new();
    let mut words: Vec<String> = vec![];
    let add = |m: &mut Map<String, Value>, k: &str, v: String| match m.entry(k).or_insert(json!([])) {
        Value::Array(l) => l.push(v.into()),
        _ => unreachable!(),
    };
    let mut i = 0;
    while i < a.len() {
        let x = &a[i];
        i += 1;
        if x == "--" {
            if c.opt("args").is_none() {
                return Err(format!("{} takes no arguments after --. Use pretend open FILE -- ARGS", c.name));
            }
            for (k, v) in a[i..].iter().enumerate() {
                // `-- show --lines 8` looks like an option of this command
                if k > 0 && v.strip_prefix("--").is_some_and(|n| n != "args" && c.opt(n).is_some()) {
                    eprintln!("note: {v} comes after --, so the program gets it")
                }
                add(&mut m, "args", v.clone())
            }
            break;
        }
        if x == "--help" || x == "-h" {
            return Ok(None);
        }
        let number = x.chars().nth(1).is_some_and(|c| c.is_ascii_digit());
        let Some(k) = x.strip_prefix("--").or(x.strip_prefix('-').filter(|_| !number && x.len() > 1)) else {
            words.push(x.clone());
            continue;
        };
        let (k, v) = k.split_once('=').map_or((k, None), |(k, v)| (k, Some(v.to_string())));
        let o = c.opt(k).ok_or_else(|| {
            if let Some(t) = c.only_with_a_file(k) {
                return format!("--{t}");
            }
            let all: Vec<String> = c.opts.iter().map(|o| format!("--{}", o.name.replace('_', "-"))).collect();
            let names: Vec<&str> = c.opts.iter().map(|o| o.name).collect();
            format!(
                "{} has no option --{k}.{} Options: {}",
                c.name,
                pretend_session::table::meant(k, &names, "--"),
                all.join(" ")
            )
        })?;
        let v = match v {
            Some(v) => v,
            None if o.ty == Ty::Flag => "true".into(),
            None => {
                i += 1;
                a.get(i - 1).cloned().ok_or(format!("--{k} needs a value: {}", o.about))?
            }
        };
        if c.name == "open" && o.name == "args" {
            pretend_session::open::words(&v).into_iter().for_each(|w| add(&mut m, "args", w));
            continue;
        }
        add(&mut m, o.name, v)
    }
    let mut words = words.into_iter().peekable();
    if c.name != "open" {
        let id = |w: &String| {
            w == "last" || w.strip_prefix('s').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        };
        if let Some(s) = words.next_if(id) {
            m.insert("session".into(), s.into());
        }
    }
    let rest: Vec<String> = words.collect();
    let last = c.words.len() - 1;
    if c.name == "note" && rest.len() > 1 {
        m.insert("name".into(), rest[0].clone().into());
        let v = rest[1..].join(" ");
        m.insert("value".into(), v.trim_start().strip_prefix('=').unwrap_or(&v).trim().into());
        return Ok(Some(m));
    }
    for (i, w) in rest.into_iter().enumerate() {
        let k = c.words[i.min(last)];
        let ty = c.opt(k).map(|o| o.ty);
        if i > last && !matches!(ty, Some(Ty::List | Ty::Text)) {
            return Err(format!("unexpected argument {w:?}. See pretend {} --help", c.name));
        }
        add(&mut m, k, w)
    }
    Ok(Some(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(cmd: &str, a: &[&str]) -> Value {
        let a: Vec<String> = a.iter().map(|s| s.to_string()).collect();
        Value::Object(parse(table::find(cmd).unwrap(), &a).unwrap().unwrap())
    }

    #[test]
    fn the_skill_names_what_there_is() {
        const SKILL: &str = include_str!("../../../skills/pretend/SKILL.md");
        let words = |l: &str| {
            let (mut all, mut quote) = (vec![String::new()], None);
            for c in l.chars() {
                match quote {
                    Some(q) if c == q => quote = None,
                    None if c == '"' || c == '\'' => quote = Some(c),
                    None if c == ' ' => all.push(String::new()),
                    _ => all.last_mut().unwrap().push(c),
                }
            }
            all.retain(|w| !w.is_empty());
            all
        };
        let mut seen = 0;
        for line in SKILL.split('`').skip(1).step_by(2).flat_map(str::lines) {
            let line = line.split("  #").next().unwrap();
            let w = words(line.strip_prefix("pretend ").unwrap_or(line));
            match w.first().and_then(|c| table::find(c)) {
                Some(c) if w.len() > 1 && !w.contains(&"--help".to_string()) => {
                    seen += 1;
                    // a file that is there, since that decides what the words behind it mean
                    let w: Vec<String> = w
                        .iter()
                        .map(|x| {
                            if x.starts_with("./") {
                                env!("CARGO_MANIFEST_DIR").to_string() + "/Cargo.toml"
                            } else {
                                x.clone()
                            }
                        })
                        .collect();
                    let (first, left) = opens(c, &w[1..]).unwrap_or((vec![], w[1..].to_vec()));
                    assert!(parse(table::find("open").unwrap(), &first).is_ok_and(|v| v.is_some()), "{line}");
                    assert!(parse(c, &left).is_ok_and(|v| v.is_some()), "{line}")
                }
                None if line.starts_with("pretend ") => {
                    assert!(["guide", "status", "stop", "COMMAND"].contains(&&*w[0]), "{line}")
                }
                _ => {}
            }
        }
        assert!(seen > 20, "{seen}");
        for topic in ["lift", "solving", "network", "drivers", "raw code", "scripts", "teach"] {
            assert!(SKILL.contains(&format!("`{topic}`")) && guide(Some(topic)).is_ok(), "{topic}")
        }
    }

    #[test]
    fn command_lines() {
        assert_eq!(
            p("run", &["s1", "0x401000", "--hit", "3", "--guess"]),
            json!({"session": "s1", "until": ["0x401000"], "hit": ["3"], "guess": ["true"]})
        );
        assert_eq!(
            p("note", &["s1", "x", "=", "first", "0x40125a"]),
            json!({"session": "s1", "name": "x", "value": "first 0x40125a"})
        );
        assert_eq!(
            p("open", &["a.exe", "--args", "-x \"b c\"", "--", "--d"]),
            json!({"file": ["a.exe"], "args": ["-x", "b c", "--d"]})
        );
        assert_eq!(p("call", &["f", "-5", "2"]), json!({"function": ["f"], "args": ["-5", "2"]}));
        assert_eq!(
            p("look", &["s2", "now-1", "regs, code"]),
            json!({"session": "s2", "what": ["now-1", "regs, code"]})
        );
        assert_eq!(p("look", &["last", "regs"]), json!({"session": "last", "what": ["regs"]}));
        assert_eq!(p("open", &["a.exe", "x", "2"]), json!({"file": ["a.exe"], "args": ["x", "2"]}));
    }

    #[test]
    fn arguments_changed_by_git_bash() {
        let mut a: Vec<String> =
            ["C:/Git/x", "--", "C:/Git/run", "S:/", "C:/", "C:/data/x", "C:/Git/bin/sh"].map(|s| s.to_string()).into();
        let there = ["C:/Git/usr/bin/msys-2.0.dll", "C:/", "C:/Git/bin/sh"];
        let told = unchanged(&mut a, |p| there.iter().any(|t| p == std::path::Path::new(t)));
        assert_eq!(a[2..], ["/run", "/s", "C:/", "C:/data/x", "C:/Git/bin/sh"]);
        assert_eq!((told.matches("was undone").count(), told.matches("may have made").count()), (2, 2), "{told}")
    }

    #[test]
    fn run_opens_a_file() {
        let me = std::env::current_exe().unwrap().display().to_string();
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let run = |a: &[&str]| opens(table::find("run").unwrap(), &v(a));
        assert_eq!(
            run(&[&me, "main", "--stdin", "x", "--show=regs", "--", "-a"]),
            Some((v(&[&me, "--stdin", "x", "--", "-a"]), v(&["main", "--show=regs"])))
        );
        assert_eq!((run(&["s1", "main"]), run(&["--hit", "2"])), (None, None));
    }

    #[test]
    fn the_guide_names_every_command() {
        for c in CMDS {
            assert!(GUIDE.contains(&format!("`{}`", c.name)), "{}", c.name);
        }
        for t in ["teach", "script", "expressions"] {
            assert!(guide(Some(t)).unwrap().len() > 300)
        }
    }
}
