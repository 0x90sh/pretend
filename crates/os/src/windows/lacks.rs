//! Names that exist on every real Windows but not in this machine, listed in `lacks.txt`. Lookups
//! fail as usual, and the log marks them as a gap in the emulation.

use super::*;

const LINES: &str = include_str!("lacks.txt");

fn behind(kind: &str, name: &str) -> Option<&'static str> {
    let same = |n: &str| match n.strip_suffix('*') {
        Some(n) => name.get(..n.len()).is_some_and(|b| b.eq_ignore_ascii_case(n)),
        None => n.eq_ignore_ascii_case(name),
    };
    let mut on = false;
    for l in LINES.lines().filter(|l| !l.starts_with('#')) {
        if let Some(k) = l.strip_prefix('[') {
            on = k.trim_end_matches(']') == kind;
        } else if let Some((n, who)) = l.split_once('|').filter(|x| on && same(x.0)) {
            debug_assert!(!n.is_empty());
            return Some(who);
        }
    }
    None
}

impl Windows {
    pub fn lacks(&mut self, m: &mut Machine, kind: &str, name: &str) {
        if let Some(who) = behind(kind, name) {
            if who == "WerSvc" && self.proc(m).last_fault.is_some() {
                return;
            }
            let text = format!(
                "the {kind} {name} of {} exists on a real Windows, but not in this configuration",
                services::title(who)
            );
            if who != "WerSvc" {
                self.partial(m, text)
            } else if self.noted.insert(text.as_str().into()) {
                m.note(text, Sure::Exact)
            }
        }
    }

    pub fn lacks_path(&mut self, m: &mut Machine, path: &str) {
        for (dir, kind) in
            [(r"\Device\", "device"), (r"\??\", "link"), (r"\GLOBAL??\", "link"), (r"\DosDevices\", "link")]
        {
            if path.get(..dir.len()).is_some_and(|d| d.eq_ignore_ascii_case(dir)) {
                let name = path[dir.len()..].split('\\').next().unwrap_or("");
                return self.lacks(m, kind, name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_a_real_windows_has() {
        assert_eq!(behind("port", "SENSSVC"), Some("SENS"));
        assert_eq!(behind("device", "NetBt_Wins_Export"), Some("NetBT"));
        assert_eq!(behind("link", "VBoxGuest"), None);
        assert_eq!(behind("device", "umpo"), None);
        assert_eq!(services::title("LSM"), "Local Session Manager");
        assert_eq!(services::title("ntoskrnl.exe"), "ntoskrnl.exe");
        for p in rpc::SERVICES.iter().map(|s| s.port).filter(|p| !p.is_empty()) {
            assert_eq!(behind("port", p), None, "{p}")
        }
        for s in rpc::SERVICES {
            assert_eq!(behind("interface", s.id), None, "{}", s.name)
        }
        for (path, _) in file::DEVICES {
            assert_eq!(behind("device", path.trim_start_matches(r"\Device\")), None, "{path}")
        }
    }
}
