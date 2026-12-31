//! Files, folders and event logs.

use super::*;
use crate::vfs::{Id, Node, ROOT};
use crate::windows::{eventlog, lsa, token};

const MOST: usize = 20_000;

fn is_file(class: &str) -> bool {
    matches!(class, "CIM_DataFile" | "Win32_Directory")
}

pub fn list(m: &Machine, folder: &str) -> Vec<(String, Id)> {
    let v = &m.sys.world.files;
    let Some(dir) = v.find(&load::vfs_path(folder)) else { return vec![] };
    v.list(dir).into_iter().map(|e| (String::from_utf8_lossy(&e.name).into_owned(), e.id)).collect()
}

fn split(path: &str) -> Option<(&str, &str, &str)> {
    let (drive, rest) = path.split_at_checked(2).filter(|p| p.0.ends_with(':'))?;
    if rest.is_empty() || rest == "\\" {
        return Some((drive, "", ""));
    }
    let at = rest.rfind('\\')?;
    Some((drive, &rest[..at + 1], &rest[at + 1..]))
}

fn kind(name: &str, ext: &str) -> String {
    match ext {
        _ if name.is_empty() => "Local Disk",
        "exe" => "Application",
        "dll" | "ocx" => "Application extension",
        "sys" => "System file",
        "txt" | "log" => "Text Document",
        "ini" | "inf" | "cfg" => "Configuration settings",
        "bat" => "Windows Batch File",
        "cmd" => "Windows Command Script",
        "jpg" | "jpeg" => "JPEG Image",
        "png" => "PNG File",
        "xml" => "XML Source File",
        "lnk" => "Shortcut",
        "zip" => "Compressed (zipped) Folder",
        "" => "File",
        e => return format!("{} File", e.to_uppercase()),
    }
    .into()
}

fn object(w: &Windows, m: &mut Machine, class: &Arc<Class>, path: &str, id: Id, whole: bool) -> Option<Object> {
    let n = m.sys.world.files.get(id)?.clone();
    if n.is_dir() != (&*class.name == "Win32_Directory") {
        return None;
    }
    let (drive, folder, name) = split(path)?;
    let (stem, ext) = if n.is_dir() { (name, "") } else { name.rsplit_once('.').unwrap_or((name, "")) };
    let low = |s: &str| s.to_lowercase();
    let a = about::attributes(&n);
    let made =
        |i: usize| time(if n.times[i] == 0 { crate::windows::root::INSTALLED } else { n.times[i] }, minutes_ahead(w));
    let mut o = Object::new(class).with(row! {
        "Caption": path, "Description": path, "Name": path, "Drive": low(drive), "Path": low(folder), "FileName": low(stem), "Extension": low(ext), "EightDotThreeFileName": low(path),
        "FileType": if n.is_dir() && !name.is_empty() { "File Folder".into() } else { kind(name, &low(ext)) }, "FileSize": (!n.is_dir()).then(|| n.len()), "AccessMask": 0x12_00a9,
        "Archive": a & 0x20 != 0, "Hidden": a & 2 != 0, "System": a & 4 != 0, "Readable": true, "Writeable": a & 1 == 0, "Compressed": a & 0x800 != 0, "Encrypted": a & 0x4000 != 0,
        "CreationClassName": "CIM_LogicalFile", "CSCreationClassName": "Win32_ComputerSystem", "CSName": &*m.sys.world.host, "FSCreationClassName": "Win32_FileSystem", "FSName": "NTFS", "Status": "OK",
        "CreationDate": made(3), "InstallDate": made(3), "LastAccessed": made(0), "LastModified": made(1),
    });
    if whole && !n.is_dir() {
        said_version(m, &mut o, id, &low(ext))
    }
    Some(o)
}

fn said_version(m: &mut Machine, o: &mut Object, id: Id, ext: &str) {
    if !matches!(ext, "exe" | "dll" | "sys" | "ocx" | "cpl" | "scr" | "mui" | "drv" | "efi" | "acm" | "ax" | "tlb") {
        return;
    }
    let Some(d) = m.file_whole(id) else { return };
    let Some((v, texts)) = crate::pe::Pe::read(&d).ok().and_then(|p| p.version(&d)) else { return };
    o.set("Version", format!("{}.{}.{}.{}", v[0], v[1], v[2], v[3]));
    if let Some((_, t)) = texts.iter().find(|t| t.0 == "CompanyName") {
        o.set("Manufacturer", t.as_str())
    }
}

fn must<'a>(t: &'a Test, name: &str) -> Option<&'a str> {
    t.must(name).and_then(|v| v.text())
}

pub fn all(k: &mut Maker) -> Result<bool, Why> {
    let name = &*k.class.name.clone();
    match name {
        n if is_file(n) => search(k),
        "Win32_ShortcutFile" | "Win32_CodecFile" => return Ok(false),
        "Win32_NTEventlogFile" => logs(k),
        "Win32_NTLogEvent" => events(k),
        _ => return Ok(false),
    }
    Ok(true)
}

fn search(k: &mut Maker) {
    let find = |m: &Machine, p: &str| m.sys.world.files.find(&load::vfs_path(p));
    let test = k.test;
    if let Some(path) = test.and_then(|t| must(t, "Name")) {
        if path.starts_with(['c', 'C']) && split(path).is_some() && !path.contains('/') {
            if let Some(o) = find(k.m, path).and_then(|id| object(k.w, k.m, k.class, path, id, true)) {
                k.out.push(o)
            }
        }
        return;
    }
    let drive = test.and_then(|t| must(t, "Drive"));
    if drive.is_some_and(|d| !d.eq_ignore_ascii_case("c:")) {
        return;
    }
    let drive = drive.unwrap_or("c:").to_string();
    let folder = test.and_then(|t| must(t, "Path")).map(|p| p.to_string());
    let whole = test.is_some_and(|t| t.names("Version") || t.names("Manufacturer"));
    let mut todo = vec![];
    match &folder {
        Some(p) => todo.extend(
            find(k.m, &format!(r"C:{}", p.trim_end_matches('\\')))
                .map(|id| (format!("{drive}{}\\", p.trim_end_matches('\\')), id)),
        ),
        None => {
            if let Some(id) = find(k.m, "C:") {
                todo.push((format!("{drive}\\"), id));
                k.out.extend(
                    object(k.w, k.m, k.class, &format!("{drive}\\"), id, false)
                        .filter(|o| test.is_none_or(|t| t.holds(o))),
                )
            }
        }
    }
    while let Some((at, dir)) = todo.pop() {
        for e in k.m.sys.world.files.list(dir) {
            let path = format!("{at}{}", String::from_utf8_lossy(&e.name));
            if folder.is_none() && k.m.sys.world.files.get(e.id).is_some_and(|n: &Node| n.is_dir()) {
                todo.push((format!("{path}\\"), e.id))
            }
            let Some(mut o) = object(k.w, k.m, k.class, &path, e.id, whole) else { continue };
            if test.is_some_and(|t| !t.holds(&o)) {
                continue;
            }
            if k.out.len() == MOST {
                return k.w.partial(k.m, "WMI reports only the first 20000 files");
            }
            if !whole {
                let ext = o.get("Extension").text().unwrap_or("").to_string();
                said_version(k.m, &mut o, e.id, &ext)
            }
            k.out.push(o)
        }
    }
}

pub fn one(w: &mut Windows, m: &mut Machine, c: &Arc<Class>, p: &Place) -> Option<Option<Object>> {
    if !is_file(&c.name) {
        return None;
    }
    let path = match &p.keys[..] {
        [(n, Value::Text(t))] if n.is_empty() || n.eq_ignore_ascii_case("Name") => t.clone(),
        _ => return None,
    };
    split(&path)?;
    let id = m.sys.world.files.find(&load::vfs_path(&path));
    Some(id.and_then(|id| object(w, m, c, &path, id, true)))
}

pub fn links(m: &Machine, c: &Arc<Class>, from: &Object) -> Option<Vec<Object>> {
    let into = match &*c.name {
        "Win32_SubDirectory" => "Win32_Directory",
        "CIM_DirectoryContainsFile" => "CIM_DataFile",
        _ => return None,
    };
    let path = from.get("Name").text()?.to_string();
    let host = m.sys.world.host.clone();
    let place = |class: &str, name: &str| {
        format!(r#"\\{host}\root\cimv2:{class}.Name="{}""#, name.replace('\\', r"\\").replace('"', "\\\""))
    };
    let link = |up: &str, down: &str| {
        Object::new(c).with(row! { "GroupComponent": place("Win32_Directory", up), "PartComponent": place(into, down) })
    };
    let mut out = vec![];
    let (drive, folder, name) = split(&path)?;
    if &*from.class.name == into && !name.is_empty() {
        let up = folder.trim_end_matches('\\');
        out.push(link(&if up.is_empty() { format!("{drive}\\") } else { format!("{drive}{up}") }, &path))
    }
    if &*from.class.name == "Win32_Directory" {
        for (n, id) in list(m, path.trim_end_matches('\\')) {
            if m.sys.world.files.get(id).is_some_and(|x| x.is_dir()) == (into == "Win32_Directory") && id != ROOT {
                out.push(link(&path, &format!("{}\\{n}", path.trim_end_matches('\\'))))
            }
        }
    }
    Some(out)
}

fn logs(k: &mut Maker) {
    let sources = |k: &Maker, log: &str| {
        let mut s = vec![log.to_string()];
        s.extend(k.below(&format!(r"SYSTEM\CurrentControlSet\Services\EventLog\{log}")));
        s
    };
    for log in eventlog::LOGS.iter().filter(|l| **l != "Setup" && **l != "ForwardedEvents") {
        let count = k.w.log(k.m, &log.to_lowercase()).1.len();
        let path = format!(r"C:\WINDOWS\System32\Winevt\Logs\{log}.evtx");
        let made = k.time(crate::windows::root::INSTALLED);
        let now = k.time(k.m.unix());
        let size = 69_632 + count as u64 / 90 * 65_536;
        k.add(row! {
            "Caption": path.as_str(), "Description": path.as_str(), "Name": path.as_str(), "LogfileName": *log, "NumberOfRecords": count, "MaxFileSize": if *log == "HardwareEvents" || *log == "Internet Explorer" { 0x1_0000 } else { 0x140_0000 },
            "OverWritePolicy": "WhenNeeded", "OverwriteOutDated": 0, "Sources": sources(k, log), "Drive": "c:", "Path": r"\windows\system32\winevt\logs\", "FileName": log.to_lowercase(), "Extension": "evtx",
            "EightDotThreeFileName": path.to_lowercase(), "FileType": "Event Log", "FileSize": size, "Archive": true, "Hidden": false, "System": false, "Readable": true, "Writeable": true, "Compressed": false,
            "Encrypted": false, "FSCreationClassName": "Win32_FileSystem", "FSName": "NTFS", "CreationDate": made.as_str(), "InstallDate": made, "LastAccessed": now.as_str(), "LastModified": now, "Status": "OK",
        })
    }
}

fn events(k: &mut Maker) {
    let only = k.test.and_then(|t| must(t, "Logfile")).map(|l| l.to_string());
    let host = k.m.sys.world.host.to_string();
    for log in eventlog::LOGS.iter().filter(|l| only.as_ref().is_none_or(|o| o.eq_ignore_ascii_case(l))) {
        let small = log.to_lowercase();
        if !k.w.may_log(k.m, &small, false) {
            continue;
        }
        let (first, list) = k.w.log(k.m, &small).clone();
        for (i, r) in list.iter().enumerate().rev() {
            let when = time(r.seconds() as u64 * 1_000_000_000, 0).replace('+', "-");
            let user = token::Sid::read(&r.who).and_then(|s| lsa::by_sid(k.w, &k.m.sys.world, &s)).map(|a| {
                if a.domain.is_empty() {
                    a.name
                } else {
                    format!(r"{}\{}", a.domain, a.name)
                }
            });
            let row = row! {
                "Logfile": *log, "RecordNumber": first as u64 + i as u64, "SourceName": r.source.as_str(), "EventIdentifier": r.id, "EventCode": r.id & 0xffff, "EventType": match r.kind { 0 | 4 => 3, 1 => 1, 2 => 2, 8 => 4, 16 => 5, _ => 0 },
                "Type": match r.kind { 0 | 4 => "Information", 1 => "Error", 2 => "Warning", 8 => "Audit Success", 16 => "Audit Failure", _ => "" }, "Category": r.category, "CategoryString": Value::Null,
                "ComputerName": host.as_str(), "TimeGenerated": when.as_str(), "TimeWritten": when, "User": user, "InsertionStrings": (!r.texts.is_empty()).then(|| r.texts.clone()),
                "Data": (!r.data.is_empty()).then(|| r.data.clone()), "Message": Value::Null,
            };
            let mut o = Object::new(k.class).with(row);
            let names = k.test.is_some_and(|t| t.names("Message"));
            if names {
                o.set("Message", k.w.event_text(k.m, r))
            }
            if k.test.is_none_or(|t| t.holds(&o)) {
                if !names {
                    o.set("Message", k.w.event_text(k.m, r))
                }
                k.out.push(o)
            }
        }
    }
}
