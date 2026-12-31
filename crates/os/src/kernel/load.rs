//! Loading and unloading drivers: image, imports, driver object and `DriverEntry`. Imported
//! libraries are drivers themselves, and their `DriverEntry` runs first, as during a real boot.

mod trust;

use super::ob::Thing;
use super::*;
use crate::pe::Pe;
use crate::windows::reg;
use crate::windows::services;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Keep)]
pub enum Phase {
    Starts,
    Runs,
    Failed(u32),
    Gone,
}

#[derive(Clone, Keep)]
pub struct Driver {
    pub name: Arc<str>,
    pub path: Arc<str>,
    pub object: u64,
    pub base: u64,
    pub phase: Phase,
    pub leaving: bool,
    pub library: bool,
    pub missing: Arc<Vec<String>>,
}

const ENTRY: u64 = 0x58;
const UNLOAD: u64 = 0x68;
const MAJOR: u64 = 0x70;

/// Kernel libraries whose initialization is not emulated, so the content of their variables is
/// unknown.
const STILL: &[&str] =
    &["ci.dll", "kd.dll", "kdcom.dll", "bootvid.dll", "pshed.dll", "werkernel.sys", "clipsp.sys", "ntosext.sys"];

impl Windows {
    pub fn driver_by_path(&self, name: &str) -> Option<u64> {
        let short = name.strip_prefix(r"\Driver\").or_else(|| name.strip_prefix(r"\FileSystem\"))?;
        self.ke()
            .drivers
            .iter()
            .rfind(|d| {
                d.name.eq_ignore_ascii_case(short) && matches!(d.phase, Phase::Starts | Phase::Runs) && d.object != 0
            })
            .map(|d| d.object)
    }

    pub fn load_driver(&mut self, m: &mut Machine, name: &str) {
        self.k().misc.failures.remove(&name.to_lowercase());
        self.add_job(m, kernel_step!(load_service), name, &[])
    }

    fn service_file(&self, m: &Machine, name: &str) -> Option<(crate::vfs::Id, String)> {
        let key = format!(r"{}\{name}", services::ROOT);
        let image = self
            .reg
            .text(&key, "ImagePath")
            .filter(|p| !p.is_empty())
            .unwrap_or(format!(r"System32\drivers\{name}.sys"));
        let p = image.trim_start_matches(r"\??\");
        let low = p.to_lowercase();
        let full = match () {
            _ if low.starts_with(r"\systemroot\") => format!(r"C:\Windows\{}", &p[12..]),
            _ if low.starts_with("system32\\") || low.starts_with("syswow64\\") => format!(r"C:\Windows\{p}"),
            _ if low.starts_with("%systemroot%\\") => format!(r"C:\Windows\{}", &p[13..]),
            _ => p.to_string(),
        };
        let files = &m.sys.world.files;
        let id = files.find(&crate::windows::load::vfs_path(&full))?;
        files.get(id)?.data()?;
        let shown = match full.to_lowercase().strip_prefix(r"c:\windows\") {
            Some(_) => format!(r"\SystemRoot\{}", &full[11..]),
            None => format!(r"\??\{full}"),
        };
        Some((id, shown))
    }

    fn prepare(
        &mut self,
        m: &mut Machine,
        node: crate::vfs::Id,
        path: &str,
        library: bool,
        depth: u32,
    ) -> Result<Vec<usize>, Out> {
        let name = path.rsplit('\\').next().unwrap_or("").to_string();
        let there = self.ke().images.iter().position(|i| i.name.eq_ignore_ascii_case(&name));
        let still = library && STILL.iter().any(|s| s.eq_ignore_ascii_case(&name));
        let veiled = still && !name.eq_ignore_ascii_case("ci.dll");
        let i = match there {
            Some(i) if self.ke().images[i].mapped && !self.ke().images[i].connected => i,
            Some(i) if !self.ke().images[i].mapped => {
                let x = self.ke().images[i].clone();
                self.map_kernel(m, node, &x.path, x.base, veiled)?;
                let images = Arc::make_mut(&mut self.k().images);
                let new = images.pop().unwrap();
                images[i] = Image { entry: x.entry, name: x.name, ..new };
                i
            }
            Some(_) if library => return Ok(vec![]),
            Some(_) => return Err(Out::St(st::IMAGE_ALREADY_LOADED)),
            None => self.map_kernel(m, node, path, 0, veiled)?,
        };
        self.add_rules(i);
        // set before the recursion, so that circular imports end
        Arc::make_mut(&mut self.k().images)[i].connected = true;
        let mut first = vec![];
        let missing = match self.connect(m, i, depth, &mut first) {
            Ok(x) => x,
            Err(e) => {
                let status = if let Out::St(s) = &e { *s } else { 0xc000_026c };
                let mut bases = vec![self.ke().images[i].base];
                for d in first {
                    let d = &mut Arc::make_mut(&mut self.k().drivers)[d];
                    d.phase = Phase::Failed(status);
                    bases.push(d.base)
                }
                for x in Arc::make_mut(&mut self.k().images).iter_mut().filter(|x| bases.contains(&x.base)) {
                    x.connected = false
                }
                return Err(e);
            }
        };
        if self.ke().images[i].entry == 0 {
            self.list_image(m, i)
        }
        let x = self.ke().images[i].clone();
        if still {
            return Ok(first);
        }
        let short = name.rsplit_once('.').map_or(&name[..], |n| n.0).to_string();
        let d = Driver {
            name: short.as_str().into(),
            path: x.path.clone(),
            object: 0,
            base: x.base,
            phase: Phase::Starts,
            library,
            missing: Arc::new(missing),
            leaving: false,
        };
        let drivers = Arc::make_mut(&mut self.k().drivers);
        drivers.push(d);
        first.push(drivers.len() - 1);
        Ok(first)
    }

    fn connect(&mut self, m: &mut Machine, i: usize, depth: u32, first: &mut Vec<usize>) -> Result<Vec<String>, Out> {
        let x = self.ke().images[i].clone();
        let d = x.node.and_then(|n| m.file_whole(n)).ok_or(Out::St(st::INVALID_IMAGE_FORMAT))?;
        let pe = Pe::read(&d).map_err(|_| Out::St(st::INVALID_IMAGE_FORMAT))?;
        let mut missing = vec![];
        // drivers that open the device of another one, which every real system starts earlier
        const BEFORE: &[(&str, &str)] = &[("ksecdd.sys", "cng.sys")];
        for (_, b) in BEFORE.iter().filter(|b| b.0.eq_ignore_ascii_case(&x.name)) {
            if let Some((node, path)) =
                self.kernel_file(m, b).filter(|_| depth < 20 && !self.image_named(b).is_some_and(|i| i.connected))
            {
                let more = self.prepare(m, node, &path, true, depth + 1)?;
                first.extend(more)
            }
        }
        for t in pe.imports(&d) {
            let mut dll = t.dll.clone();
            let set = dll.to_lowercase();
            if set.starts_with("api-ms-") || set.starts_with("ext-ms-") {
                match self.set_host(&set) {
                    Some(h) => dll = h,
                    None => {
                        self.k().misc.absent += 1;
                        missing.push(dll);
                        continue;
                    }
                }
            }
            let known = self.image_named(&dll).is_some_and(|i| i.connected);
            if !known && depth < 20 && !t.delayed {
                let Some((node, path)) = self.kernel_file(m, &dll) else {
                    missing.push(dll);
                    continue;
                };
                let more = self.prepare(m, node, &path, true, depth + 1)?;
                first.extend(more);
                if let Some(i) = Arc::make_mut(&mut self.k().images)
                    .iter_mut()
                    .find(|i| i.name.eq_ignore_ascii_case("ci.dll"))
                    .filter(|_| dll.eq_ignore_ascii_case("ci.dll"))
                {
                    i.connected = false
                }
            }
            for (name, slot) in &t.names {
                match self.export_of(&dll, name, 0) {
                    Some(at) => _ = m.cpu.poke(x.base + *slot as u64, &at.to_le_bytes()),
                    None if t.delayed => {}
                    None => missing.push(format!("{dll}!{name}")),
                }
            }
        }
        Ok(missing)
    }

    pub fn connect_kernel(&mut self, m: &mut Machine) {
        let nt = self.ke().images[0].clone();
        let Some(d) = nt.node.and_then(|n| m.file_whole(n)) else { return };
        let Ok(pe) = Pe::read(&d) else { return };
        for t in pe.imports(&d) {
            let low = t.dll.to_lowercase();
            let host = match &*low {
                l if l.starts_with("ext-ms-") || l.starts_with("api-ms-") => self.set_host(l),
                "kdcom.dll" => Some("kd.dll".into()),
                _ => Some(t.dll.clone()),
            };
            let Some(x) = host.and_then(|h| self.image_named(&h).cloned()) else { continue };
            let Some(d) = x.node.and_then(|n| m.file_whole(n)) else { continue };
            let Ok(pe) = Pe::read(&d) else { continue };
            let by: BTreeMap<String, u32> = pe
                .exports(&d)
                .into_iter()
                .filter(|e| e.forward.is_none())
                .filter_map(|e| Some((e.name?, e.rva)))
                .collect();
            for (name, slot) in &t.names {
                if let Some(rva) = by.get(name) {
                    m.cpu.poke(nt.base + *slot as u64, &(x.base + *rva as u64).to_le_bytes());
                }
            }
        }
    }

    /// Resolves an API set name such as `ext-ms-win-ntos-x-l1-1-0.dll` to its library.
    fn set_host(&self, name: &str) -> Option<String> {
        let map = &self.sys.apiset;
        let q = |o: usize| map.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
        let want = name.trim_end_matches(".dll");
        let stem = want.rsplit_once('-')?.0;
        let (count, list) = (q(12)?, q(16)?);
        let wide = |at: usize, len: usize| map.get(at..at + len).map(from_wide);
        for i in 0..count.min(10_000) {
            let e = list + i * 24;
            let t = wide(q(e + 4)?, q(e + 8)?)?;
            if t.to_lowercase().rsplit_once('-').map(|t| t.0) != Some(stem) {
                continue;
            }
            let (values, n) = (q(e + 16)?, q(e + 20)?);
            return (0..n)
                .rev()
                .find_map(|k| wide(q(values + k * 20 + 12)?, q(values + k * 20 + 16)?).filter(|t| !t.is_empty()));
        }
        None
    }

    fn driver_object(&mut self, m: &mut Machine, n: usize) -> Option<u64> {
        let d = self.ke().drivers[n].clone();
        let i = self.ke().images.iter().position(|i| i.base == d.base)?;
        let x = self.ke().images[i].clone();
        let at = self.new_object(m, "Driver", 0x150 + 0x60, Some((0, &d.name)), Thing::Driver(n as u32))?;
        let ext = at + 0x150;
        let refuse = self.symbol("IopInvalidDeviceRequest").unwrap_or(0);
        let b = Bytes::new()
            .u16(4)
            .u16(0x150)
            .u32(0)
            .u64(0)
            .u32(if d.path.starts_with(r"\SystemRoot") { 0x12 } else { 2 })
            .u32(0)
            .u64(x.base)
            .u32(x.size as u32)
            .u32(0)
            .u64(x.entry)
            .u64(ext)
            .0;
        m.cpu.poke(at, &b);
        self.put_text(m, at + 0x38, &format!(r"\Driver\{}", d.name));
        let hw = self.pool(m, 0x80, tag(b"Io  "), true, true)?;
        self.put_text(m, hw, r"\REGISTRY\MACHINE\HARDWARE\DESCRIPTION\SYSTEM");
        m.cpu.poke(at + 0x48, &hw.to_le_bytes());
        m.cpu.poke(at + ENTRY, &(x.base + x.start as u64).to_le_bytes());
        for i in 0..28 {
            m.cpu.poke(at + MAJOR + i * 8, &refuse.to_le_bytes());
        }
        m.cpu.poke(ext, &at.to_le_bytes());
        self.put_text(m, ext + 0x18, &d.name);
        Arc::make_mut(&mut self.k().drivers)[n].object = at;
        let images = Arc::make_mut(&mut self.k().images);
        images[i].driver = at;
        Some(at)
    }
}

fn load_service(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let name = w.kept_text(a[0]).to_string();
    let Some((node, path)) = w.service_file(m, &name) else {
        w.start_failed(m, &name, st::OBJECT_NAME_NOT_FOUND, "its file does not exist");
        return w.job_done(m);
    };
    w.as_installed(m, &name, node);
    match w.prepare(m, node, &path, false, 0) {
        Ok(all) => {
            w.show_known(m);
            if let Some(d) = all.last() {
                Arc::make_mut(&mut w.k().drivers)[*d].name = name.as_str().into()
            }
            if let (Some(d), Some(p)) = (all.last().map(|d| w.ke().drivers[*d].base), w.procs.get_mut(&SYSTEM)) {
                p.base = d
            }
            w.build_doors(m);
            let mut data: Vec<u64> = vec![a[0], 0, all.len() as u64];
            data.extend(all.iter().map(|x| *x as u64));
            start_next(w, m, &data)
        }
        Err(Out::St(s)) => {
            w.start_failed(m, &name, s, "its file could not be mapped into memory");
            w.job_done(m)
        }
        Err(e) => Err(e),
    }
}

fn start_next(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let there = w.image_named("ci.dll").is_some_and(|i| i.connected);
    if there && w.k().misc.tried.insert("CI.dll initialization".into()) {
        if let Some(f) = w.symbol("SepInitializeCodeIntegrity") {
            return Err(w.call(m, "IopLoadDriver", "CI.dll initialization", f, &[], kernel_step!(integrity_runs), a));
        }
    }
    let (i, n) = (a[1] as usize, a[2] as usize);
    if i == n {
        return w.job_done(m);
    }
    let d = a[3 + i] as usize;
    let x = w.ke().drivers[d].clone();
    let main = i + 1 == n;
    if main && !x.missing.is_empty() {
        let text = format!("this Windows version has no {}", x.missing[..x.missing.len().min(6)].join(", "));
        w.say_once(m, format!("{}: {text}", x.name), Sure::Exact);
        if x.missing.iter().any(|m| m.contains('!') || !m.to_lowercase().starts_with("ext-ms-")) {
            Arc::make_mut(&mut w.k().drivers)[d].phase = Phase::Failed(st::ENTRYPOINT_NOT_FOUND);
            return w.job_done(m);
        }
    }
    let Some(object) = w.driver_object(m, d) else {
        w.start_failed(m, &x.name, st::INSUFFICIENT_RESOURCES, "not enough memory for its object");
        return w.job_done(m);
    };
    let mut data = a[..3 + n].to_vec();
    data[1] = i as u64 + 1;
    let base = x.base;
    let Some(image) = w.ke().images.iter().find(|i| i.base == base).cloned() else { return w.job_done(m) };
    data.push(object);
    w.tell_image(m, 0, &image.path.clone(), image.base, image.size, true, kernel_step!(run_entry), &data)
}

/// CI.dll starts in three phases. The kernel requests the second one, the policies, a little later
/// with data from the boot loader, which contains no custom policy here.
fn integrity_runs(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (said, before) = a.split_last().unwrap();
    if *said as u32 >> 31 != 0 {
        return integrity_fails(w, m, "CiInitialize", *said, before);
    }
    let Some(f) = w.symbol("SeCodeIntegrityInitializePolicy") else {
        return integrity_fails(w, m, "the kernel has no SeCodeIntegrityInitializePolicy", 0, before);
    };
    let b = w.pool(m, 0x2000, tag(b"Ldr "), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    w.put64(m, b + 0xf0, b + 0x200);
    let data: Vec<u64> = before.iter().copied().chain([b]).collect();
    Err(w.call(m, "IopLoadDriver", "CI.dll policy initialization", f, &[b], kernel_step!(integrity_policies), &data))
}

/// The third phase normally runs with the first image that the kernel checks. Images are mapped by a
/// rule here, so it has to be requested explicitly.
fn integrity_policies(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let [before @ .., b, said] = a else { return Err(Out::St(st::INVALID_PARAMETER)) };
    w.free_pool(m, *b);
    if *said as u32 >> 31 != 0 {
        return integrity_fails(w, m, "CiInitializePolicy", *said, before);
    }
    match w.image_named("ci.dll").and_then(|i| Some(i.base + i.known.facts.as_ref()?.rva("CiInitializePhase2")? as u64))
    {
        Some(f) => Err(w.call(
            m,
            "IopLoadDriver",
            "final CI.dll initialization",
            f,
            &[],
            kernel_step!(integrity_ready),
            before,
        )),
        None => integrity_fails(w, m, "CiInitializePhase2 cannot be located without the symbols of CI.dll", 0, before),
    }
}

fn integrity_ready(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    start_next(w, m, &a[..a.len() - 1])
}

fn integrity_fails(w: &mut Windows, m: &mut Machine, what: &str, said: u64, before: &[u64]) -> Ans {
    m.note(
        format!("CI.dll did not finish initializing: {what} ({:#x}). Its signature results may be wrong", said as u32),
        Sure::Partial,
    );
    start_next(w, m, before)
}

fn run_entry(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let n = a[2] as usize;
    let d = a[3 + a[1] as usize - 1] as usize;
    let x = w.ke().drivers[d].clone();
    let service = if a[1] as usize == n { w.kept_text(a[0]).to_string() } else { x.name.to_string() };
    let path = w.pool(m, 16, tag(b"Io  "), true, true).unwrap_or(0);
    w.put_text(m, path, &format!(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\{service}"));
    let file = x.path.rsplit('\\').next().unwrap_or("").to_string();
    let data = [&a[..4 + n], &[path]].concat();
    let dll = if a[1] as usize == n && !only_library(w, &file) { None } else { w.export_of(&file, "DllInitialize", 0) };
    match dll {
        Some(f) => Err(w.call(
            m,
            "MmCallDllInitialize",
            &format!("DllInitialize of {file}"),
            f,
            &[path],
            kernel_step!(enter),
            &data,
        )),
        None => enter(w, m, &[&data[..], &[0]].concat()),
    }
}

/// Whether a listed driver is loaded only because others import from it. No service starts it, so
/// its DriverEntry never runs.
fn only_library(w: &Windows, file: &str) -> bool {
    let name = file.rsplit_once('.').map_or(file, |n| n.0);
    boot::is_listed(file)
        && w.export_of(file, "DllInitialize", 0).is_some()
        && w.reg.find(&format!(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\{name}")).is_none()
}

fn enter(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let n = a[2] as usize;
    let (d, object, path) = (a[3 + a[1] as usize - 1] as usize, a[3 + n], a[4 + n]);
    let x = w.ke().drivers[d].clone();
    let file = x.path.rsplit('\\').next().unwrap_or("").to_string();
    let said = *a.last().unwrap() as u32;
    let entry = peek_n(m, object + ENTRY, 8);
    let only_library = a[1] as usize != n && !boot::is_listed(&file) || only_library(w, &file);
    if said >> 31 != 0 && !boot::is_listed(&file) || only_library || entry == x.base {
        return entry_done(w, m, &[&a[..4 + n], &[said as u64]].concat());
    }
    Err(w.call(
        m,
        "IopLoadDriver",
        &format!("DriverEntry of {file}"),
        entry,
        &[object, path],
        kernel_step!(entry_done),
        &a[..4 + n],
    ))
}

fn entry_done(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let n = a[2] as usize;
    let (d, object, status) = (a[3 + a[1] as usize - 1] as usize, a[3 + n], *a.last().unwrap() as u32);
    let good = status >> 31 == 0;
    if good {
        let mut at = peek_n(m, object + 8, 8);
        for _ in 0..10_000 {
            if at == 0 {
                break;
            }
            let marks = at.wrapping_add(0x30);
            let f = peek_n(m, marks, 4) as u32 & !0x80;
            m.cpu.poke(marks, &f.to_le_bytes());
            at = peek_n(m, at.wrapping_add(0x10), 8)
        }
        let refuse = w.symbol("IopInvalidDeviceRequest").unwrap_or(0);
        for i in 0..28 {
            if peek_n(m, object + MAJOR + i * 8, 8) == 0 {
                m.cpu.poke(object + MAJOR + i * 8, &refuse.to_le_bytes());
            }
        }
    }
    Arc::make_mut(&mut w.k().drivers)[d].phase = if good { Phase::Runs } else { Phase::Failed(status) };
    let x = w.ke().drivers[d].clone();
    m.event(What::Process {
        text: match good {
            true => format!("driver {} is loaded", x.name).into(),
            false => format!("driver {} did not start: {}", x.name, crate::windows::show::status(status as u64)).into(),
        },
    });
    if !good && !x.library {
        w.forget_image(m, d)
    }
    start_next(w, m, &a[..3 + n])
}

fn unload(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let name = w.kept_text(a[0]).to_string();
    let Some(d) = w.ke().drivers.iter().rposition(|d| d.name.eq_ignore_ascii_case(&name) && d.phase == Phase::Runs)
    else {
        m.note(format!("there is no driver {name} to unload"), Sure::Exact);
        return w.job_done(m);
    };
    let x = w.ke().drivers[d].clone();
    if x.path.is_empty() {
        m.note(
            format!("driver {name} was created by another driver and has no file, so Windows does not unload it"),
            Sure::Exact,
        );
        return w.job_done(m);
    }
    let f = peek_n(m, x.object + UNLOAD, 8);
    if f == 0 {
        m.note(format!("driver {name} has no unload routine, so Windows does not unload it"), Sure::Exact);
        return w.job_done(m);
    }
    if w.is_open(m, x.object) {
        if !x.leaving {
            m.note(format!("a device of {name} is still open, so Windows delays the unload until the last handle is closed. release:DEVICE closes the handle of an external request"), Sure::Exact);
            Arc::make_mut(&mut w.k().drivers)[d].leaving = true
        }
        return w.job_done(m);
    }
    if let Some(pdo) = w.plugged(&name) {
        return w.unplug(m, pdo, kernel_step!(unload), &[a[0]]);
    }
    let what = format!("DriverUnload of {name}");
    Err(w.call(m, "IopLoadUnloadDriver", &what, f, &[x.object], kernel_step!(unloaded), &[d as u64]))
}

fn unloaded(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let d = a[0] as usize;
    let x = w.ke().drivers[d].clone();
    if peek_n(m, x.object + 8, 8) != 0 {
        m.note(format!("driver {} left devices behind when it was unloaded", x.name), Sure::Exact)
    }
    let (base, size) = w.image_at(x.base).map_or((x.base, 0), |i| (i.base, i.size));
    if let Some(what) = w.left_behind(base, size) {
        m.note(format!("driver {} was unloaded and left behind: {what}", x.name), Sure::Exact)
    }
    Arc::make_mut(&mut w.k().drivers)[d].phase = Phase::Gone;
    if let (Some(list), Some(last)) = (w.symbol("MmUnloadedDrivers"), w.symbol("MmLastUnloadedDriver")) {
        let (at, n) = (peek_n(m, list, 8), peek_n(m, last, 4));
        let t = filetime(m.unix());
        w.unloaded_entry(m, at + n % 50 * 40, x.path.rsplit('\\').next().unwrap_or(""), base, size, t);
        w.put32(m, last, (n as u32).wrapping_add(1))
    }
    w.forget_image(m, d);
    m.event(What::Process { text: format!("driver {} is unloaded", x.name).into() });
    w.job_done(m)
}

impl Windows {
    /// Registry values that the setup of a file system filter writes. A filter without an altitude
    /// does not start.
    fn as_installed(&mut self, m: &mut Machine, name: &str, node: crate::vfs::Id) {
        let key = format!(r"{}\{name}\Instances", services::ROOT);
        if self.reg.find(&key).is_some() {
            return;
        }
        let Some(d) = m.file_whole(node) else { return };
        if !crate::pe::Pe::read(&d).is_ok_and(|p| {
            p.imports(&d)
                .iter()
                .any(|i| i.dll.eq_ignore_ascii_case("fltmgr.sys") && i.names.iter().any(|n| n.0 == "FltRegisterFilter"))
        }) {
            return;
        }
        let one = format!("{name} Instance");
        let k = self.reg.make(&key);
        self.reg.set(k, "DefaultInstance", reg::SZ, crate::windows::wide0(&one));
        let k = self.reg.make(&format!(r"{key}\{one}"));
        self.reg.set(k, "Altitude", reg::SZ, crate::windows::wide0("370030"));
        self.reg.set(k, "Flags", reg::DWORD, vec![0; 4]);
        m.note(
            format!("file system filter {name} was not installed. It is registered with altitude 370030"),
            Sure::Partial,
        )
    }

    fn network_filter(&mut self, m: &mut Machine, number: &str) {
        let key = format!(r"\Registry\Machine\System\CurrentControlSet\Control\NetworkSetup2\Filters\{number}\Kernel");
        if number.len() != 38 || self.reg.find(&key).is_some() || !self.may_install() {
            return;
        }
        let k = self.reg.make(&key);
        self.reg.set(k, "FilterClass", reg::SZ, crate::windows::wide0("custom"));
        for n in ["Optional", "Monitoring", "UnbindOnAttach", "UnbindOnDetach", "NoStartAtBoot"] {
            self.reg.set(k, n, reg::DWORD, vec![0; 4])
        }
        m.note(format!("network filter {number} was not installed. It is registered with the entries of a standard installation"), Sure::Partial)
    }

    fn may_install(&mut self) -> bool {
        let n = &mut self.k().misc.installed;
        *n += (*n < 1000) as u32;
        *n < 1000
    }

    fn network_protocol(&mut self, m: &mut Machine, name: &str) {
        let all = r"\Registry\Machine\System\CurrentControlSet\Control\NetworkSetup2\Protocols";
        let k = self.reg.make(&format!(r"{all}\Lookup"));
        if name.is_empty() || name.len() > 256 || self.reg.value(k, name).is_some() || !self.may_install() {
            return;
        }
        let n = m.cpu.random() as u128 | (m.cpu.random() as u128) << 64;
        let t = format!("{n:032x}");
        let number = format!("{{{}-{}-4{}-a{}-{}}}", &t[..8], &t[8..12], &t[13..16], &t[17..20], &t[20..]);
        let part = |a: usize, b: usize| u64::from_str_radix(&number[a..b], 16).unwrap_or(0);
        let mut raw = Bytes::new().u32(part(1, 9) as u32).u16(part(10, 14) as u16).u16(part(15, 19) as u16).0;
        raw.extend((part(20, 24) as u16).to_be_bytes());
        raw.extend(&part(25, 37).to_be_bytes()[2..]);
        self.reg.set(k, name, reg::BINARY, raw);
        let k = self.reg.make(&format!(r"{all}\{number}\Kernel"));
        self.reg.set(k, "NoStartAtBoot", reg::DWORD, vec![0; 4]);
        m.note(format!("network protocol {name} was not installed. It is registered with the entries of a standard installation"), Sure::Partial)
    }

    fn is_open(&self, m: &Machine, object: u64) -> bool {
        self.ke().io.devices.values().any(|d| peek_n(m, d.at + 8, 8) == object && peek_n(m, d.at + 4, 4) != 0)
    }

    pub fn is_leaving(&self, m: &Machine, device: u64) -> Option<String> {
        let object = peek_n(m, device + 8, 8);
        self.ke()
            .drivers
            .iter()
            .find(|d| d.leaving && d.phase == Phase::Runs && d.object == object)
            .map(|d| d.name.to_string())
    }

    pub fn maybe_leaves(&mut self, m: &mut Machine, device: u64) {
        if let Some(n) = self.is_leaving(m, device) {
            if !self.is_open(m, peek_n(m, device + 8, 8)) {
                self.unload_driver(m, &n)
            }
        }
    }

    fn forget_image(&mut self, m: &mut Machine, d: usize) {
        let base = self.ke().drivers[d].base;
        let Some(i) = self.ke().images.iter().position(|i| i.base == base) else { return };
        let x = Arc::make_mut(&mut self.k().images).remove(i);
        m.cpu.unmap(x.base, x.size);
        let k = self.k();
        k.misc.images_take.remove(&x.base);
        Arc::make_mut(&mut k.rules).retain(|a, _| *a < x.base || *a >= x.base + x.size);
        Arc::make_mut(&mut k.veils).retain(|a, _| *a < x.base || *a >= x.base + x.size);
        if let Some(p) = self.procs.get_mut(&SYSTEM) {
            Arc::make_mut(&mut p.views).remove(&x.base);
        }
        self.relist(m);
        self.build_doors(m)
    }

    fn left_behind(&self, base: u64, size: u64) -> Option<String> {
        let k = self.ke();
        let own = |a: u64| a >= base && a < base + size;
        let mut all = vec![];
        let count = |v: &[(u64, u32)]| v.iter().filter(|x| own(x.0)).count();
        for (n, what) in [
            (count(&k.ps.processes), "process callbacks"),
            (count(&k.ps.threads), "thread callbacks"),
            (count(&k.ps.images), "image callbacks"),
        ] {
            if n > 0 {
                all.push(format!("{n} {what}"))
            }
        }
        let n = k.misc.callbacks.iter().filter(|c| own(c.func)).count();
        if n > 0 {
            all.push(format!("{n} other callbacks"))
        }
        let n = self.txn.routines().filter(|f| own(*f)).count();
        if n > 0 {
            all.push(format!("{n} transaction routines"))
        }
        (!all.is_empty()).then(|| all.join(", "))
    }

    fn start_failed(&mut self, m: &mut Machine, name: &str, status: u32, why: &str) {
        if self.ke().misc.failures.len() < 10_000 {
            self.k().misc.failures.insert(name.to_lowercase(), status);
        }
        m.event(What::Process {
            text: format!("driver {name} did not start: {why} ({})", crate::windows::show::status(status as u64))
                .into(),
        })
    }

    pub fn unload_driver(&mut self, m: &mut Machine, name: &str) {
        self.add_job(m, kernel_step!(unload), name, &[])
    }

    pub fn driver_service(&mut self, name: &str, image: &str) {
        let k = self.reg.make(&format!(r"{}\{name}", services::ROOT));
        for (n, v) in [("Type", 1u32), ("Start", 3), ("ErrorControl", 1)] {
            if self.reg.value(k, n).is_none() {
                self.reg.set(k, n, reg::DWORD, v.to_le_bytes().to_vec())
            }
        }
        if self.reg.value(k, "ImagePath").is_none() {
            self.reg.set(k, "ImagePath", reg::EXPAND, crate::windows::wide0(image))
        }
    }
}

fn judged(v: trust::Verdict, no_roots: bool, test_mode: bool) -> Result<(String, Sure), String> {
    use trust::Verdict::*;
    let name = |t: String| show::quote(&t);
    Ok(match v {
        Unsigned => return Err("has no signature, and no trusted catalog lists it".into()),
        Invalid(why) => return Err(format!("has an invalid signature: {why}")),
        Changed { signer } => return Err(format!("was changed after {} signed it", name(signer))),
        Stranger { signer, .. } if test_mode => {
            (format!("is signed by {}, which is enough in test mode", name(signer)), Sure::Exact)
        }
        Stranger { signer, .. } if no_roots => {
            (format!("is signed by {}. Whether the kernel trusts the signer was not checked, because no key could be read from ci.dll", name(signer)), Sure::Partial)
        }
        Stranger { signer, root } => {
            let (signer, root) = (name(signer), name(root));
            return Err(format!("is signed by {signer}, whose certificates lead to {root}. The kernel does not trust it"));
        }
        Unchecked { signer, root } => {
            (format!("is signed by {} under {} with an algorithm that is not supported. The signature counts as valid", name(signer), name(root)), Sure::Partial)
        }
        Good { signer, root } => (format!("is signed by {} under {}", name(signer), name(root)), Sure::Exact),
    })
}

pub enum Wanted {
    Waits,
    Refused(u32),
}

/// Folder of the catalogs with the drivers of Windows, below `catroot`.
const CATALOGS: &str = "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";
/// Catalogs with the same hash that are looked at.
const MOST: usize = 8;

impl Windows {
    /// Test mode is a boot option, which Windows copies into the registry. What a program writes there has no effect
    /// before the next start.
    pub fn test_mode(&self) -> bool {
        self.sys.test_mode.unwrap_or_else(|| self.wants_test_mode())
    }

    /// Takes over the boot options: before the first instruction, and when the user changes them.
    pub fn read_boot_options(&mut self) {
        let on = Some(self.wants_test_mode());
        if self.sys.test_mode != on {
            Arc::make_mut(&mut self.sys).test_mode = on
        }
    }

    fn wants_test_mode(&self) -> bool {
        let options = self.reg.text(r"\Registry\Machine\SYSTEM\CurrentControlSet\Control", "SystemStartOptions");
        options.is_some_and(|o| o.split_whitespace().any(|o| o.eq_ignore_ascii_case("TESTSIGNING")))
    }

    /// Files of Windows are signed by catalogs, all others embed their signature. Files from the folder of the program
    /// are also read from the host, and the program can move them.
    fn is_of_windows(m: &Machine, node: crate::vfs::Id, path: &str) -> bool {
        use crate::vfs::Data;
        path.to_lowercase().starts_with(r"\systemroot\")
            && m.sys.world.files.get(node).is_some_and(|n| matches!(n.data(), Some(Data::Host(f)) if f.offer.is_none()))
    }

    /// `kernel_file` would also find a file of this name that a program has put next to the drivers.
    fn integrity_library(m: &Machine) -> Option<crate::vfs::Id> {
        let node = m.sys.world.files.find("/C:/Windows/System32/ci.dll")?;
        Self::is_of_windows(m, node, r"\SystemRoot\System32\ci.dll").then_some(node)
    }

    /// Checks the signature of a driver file as the kernel does. The error says why Windows does not load the driver.
    fn signature(&self, m: &mut Machine, node: crate::vfs::Id) -> Result<(String, Sure), String> {
        let library = Self::integrity_library(m).and_then(|f| m.file_whole(f));
        let roots = library.map(trust::Roots::read).unwrap_or_default();
        let Some(d) = m.file_whole(node) else { return Err("cannot be read".into()) };
        judged(trust::check(&d, &roots), roots.is_empty(), self.test_mode())
            .or_else(|why| Self::by_catalog(m, &d, &roots).ok_or(why))
    }

    fn by_catalog(m: &mut Machine, d: &[u8], roots: &trust::Roots) -> Option<(String, Sure)> {
        let sums = trust::listed::Sums::of(d)?;
        for sum in sums.each() {
            for n in crate::windows::catalog::having(m, CATALOGS, sum).0.iter().take(MOST) {
                let file = m.sys.world.files.find(&format!("/C:/Windows/System32/catroot/{CATALOGS}/{n}"));
                let Some(c) = file.and_then(|f| m.file_whole(f)) else { continue };
                if let Some((signer, root)) = trust::listed::listed(&c, &sums, roots) {
                    let [signer, root] = [signer, root].map(|t| show::quote(&t));
                    let text = format!("is signed by {signer} under {root}, in the catalog {}", show::quote(n));
                    return Some((text, Sure::Exact));
                }
            }
        }
        None
    }

    pub fn driver_wanted(&mut self, m: &mut Machine, name: &str, load: bool, told: Option<(Act, &[u64])>) -> Wanted {
        if let Err(e) = boot::boot(self, m) {
            m.note(
                format!("driver {name} is not loaded because the emulated machine has no kernel for it: {e}"),
                Sure::Partial,
            );
            return Wanted::Refused(st::INVALID_IMAGE_HASH);
        }
        if name.len() > 256 || self.ke().misc.texts.len() > 10_000 {
            return Wanted::Refused(st::OBJECT_NAME_NOT_FOUND);
        }
        let there =
            self.ke().drivers.iter().any(|d| {
                d.name.eq_ignore_ascii_case(name) && matches!(d.phase, Phase::Runs | Phase::Starts) && !d.leaving
            });
        if load {
            if there {
                return Wanted::Refused(st::IMAGE_ALREADY_LOADED);
            }
            let Some((node, path)) = self.service_file(m, name) else {
                return Wanted::Refused(st::OBJECT_NAME_NOT_FOUND);
            };
            if !Self::is_of_windows(m, node, &path) {
                match self.signature(m, node) {
                    Ok((text, sure)) => m.note(format!("driver {name} {text}"), sure),
                    Err(why) => {
                        m.note(
                            format!("driver {name} {why}. Windows does not load it, --set load:{name} loads it anyway"),
                            Sure::Exact,
                        );
                        return Wanted::Refused(st::INVALID_IMAGE_HASH);
                    }
                }
            }
            self.load_driver(m, name)
        } else {
            if !there {
                return Wanted::Refused(st::OBJECT_NAME_NOT_FOUND);
            }
            self.unload_driver(m, name)
        }
        if let Some((act, data)) = told {
            self.add_job(m, act, name, data)
        }
        Wanted::Waits
    }

    pub fn driver_end(&self, name: &str) -> Option<u32> {
        let k = self.ke.as_ref()?;
        let idle = k.jobs.is_empty() && k.sides.get(&k.worker).is_some_and(|s| s.frames.is_empty());
        let failed = k.misc.failures.get(&name.to_lowercase()).copied();
        match k.drivers.iter().rfind(|d| d.name.eq_ignore_ascii_case(name)).map(|d| &d.phase) {
            _ if !idle => None,
            _ if failed.is_some() => failed,
            Some(Phase::Runs) => Some(st::SUCCESS),
            Some(Phase::Failed(s)) => Some(*s),
            Some(Phase::Starts) => None,
            _ => Some(st::OBJECT_NAME_NOT_FOUND),
        }
    }

    pub fn driver_failed(&self, name: &str) -> u32 {
        if let Some(s) = self.ke().misc.failures.get(&name.to_lowercase()) {
            return *s;
        }
        match self.ke().drivers.iter().rfind(|d| d.name.eq_ignore_ascii_case(name)).map(|d| &d.phase) {
            Some(Phase::Failed(s)) => *s,
            _ => st::UNSUCCESSFUL,
        }
    }

    pub fn driver_leaves(&self, name: &str) -> bool {
        self.ke.as_ref().is_some_and(|k| {
            k.drivers.iter().any(|d| d.name.eq_ignore_ascii_case(name) && d.leaving && d.phase == Phase::Runs)
        })
    }

    pub fn driver_runs(&self, name: &str) -> bool {
        self.ke
            .as_ref()
            .is_some_and(|k| k.drivers.iter().any(|d| d.name.eq_ignore_ascii_case(name) && d.phase == Phase::Runs))
    }
}

fn by_service(w: &mut Windows, m: &mut Machine, a: &[u64], load: bool) -> Ans {
    let path = text(m, a[0])?;
    let name = path.rsplit('\\').next().unwrap_or("").to_string();
    if name.len() > 256 || w.ke().misc.texts.len() > 10_000 {
        return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
    }
    let n = w.keep_text(&name);
    if load
        && w.ke()
            .drivers
            .iter()
            .any(|d| d.name.eq_ignore_ascii_case(&name) && matches!(d.phase, Phase::Runs | Phase::Starts) && !d.leaving)
    {
        return Err(Out::St(st::IMAGE_ALREADY_LOADED));
    }
    let file = w.service_file(m, &name).filter(|(node, path)| load && !Windows::is_of_windows(m, *node, path));
    if let Some((node, _)) = file {
        match w.signature(m, node) {
            Ok((text, sure)) => m.note(format!("driver {name} {text}"), sure),
            // drivers can switch off code integrity, which is not modeled, so the result does not count here
            Err(why) => m.note(
                format!("driver {name} {why}. It is loaded here, Windows does so only without code integrity"),
                Sure::Partial,
            ),
        }
    }
    if m.pid() == SYSTEM {
        w.goes_on_with(m, kernel_step!(loaded), &[n, load as u64])?;
        return if load { load_service(w, m, &[n]) } else { unload(w, m, &[n]) };
    }
    if load {
        w.load_driver(m, &name)
    } else {
        w.unload_driver(m, &name)
    }
    Err(w.sleep_until_ready(
        m,
        None,
        kernel_step!(work_over),
        kernel_step!(loaded),
        &[n, load as u64],
        format!("the driver {name}"),
    ))
}

impl Windows {
    fn goes_on_with(&mut self, m: &Machine, then: Act, data: &[u64]) -> Result<(), Out> {
        let (tid, depth) = (m.tid(), self.side(m).frames.len() as u32);
        if self.ke().misc.inside.iter().filter(|i| i.0 == tid).count() > 20 {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        self.k().misc.inside.push((tid, depth, Work(then), data.to_vec()));
        Ok(())
    }

    /// Handles a call into a driver that is only listed so far. On a real system it has been running
    /// since boot, so it is started now and the call then continues.
    pub(super) fn starts_now(&mut self, m: &mut Machine, i: usize) -> Reply {
        let name = self.ke().images[i].name.to_string();
        let given = m.sys.answer.take();
        let nested = self.ke().misc.inside.iter().filter(|i| i.0 == m.tid()).count() > 20;
        let stops = Self::irql(m) > 1 || self.ke().misc.texts.len() > 10_000 || nested;
        if given.is_some() || stops && m.sys.guess {
            let sp = m.cpu.regs.r[RSP as usize];
            let sure = if given.as_ref().is_some_and(|x| !x.guessed) { Sure::Yours } else { Sure::Guessed };
            m.note(format!("a call into {name}, which has not been started, returns without running"), sure);
            for (at, b) in given.iter().flat_map(|x| &x.writes) {
                m.cpu.poke(*at, b);
            }
            m.cpu.icount += 1;
            m.cpu.regs.pc = peek_n(m, sp, 8);
            m.cpu.regs.r[RSP as usize] = sp.wrapping_add(8);
            m.cpu.regs.r[RAX as usize] = given.map_or(st::NOT_IMPLEMENTED as u64, |x| x.ret);
            return Reply::Done;
        }
        let what = |note: &str| {
            Reply::Unknown(Box::new(Unknown {
                kind: "kernel function",
                name: format!("code of {name}"),
                nr: 0,
                args: vec![show::num("address", m.cpu.regs.pc)],
                note: note.into(),
            }))
        };
        // a thread can still wait at APC_LEVEL, so the interruption goes unnoticed
        let level = Self::irql(m);
        if level > 1 {
            return what("this system driver has not been started yet and cannot start at DISPATCH_LEVEL");
        }
        if self.ke().misc.texts.len() > 10_000 {
            return what("too many drivers have been started");
        }
        if nested {
            return what("it would start nested inside more than 20 other drivers");
        }
        let n = self.keep_text(&name);
        let out = if m.pid() == SYSTEM {
            self.goes_on_with(m, kernel_step!(started), &[n, level]).and_then(|_| {
                m.cpu.regs.sys[sys::CR8] = PASSIVE;
                start_listed(self, m, &[n])
            })
        } else {
            self.add_job(m, kernel_step!(start_listed), "", &[n]);
            Err(self.sleep_until_ready(
                m,
                None,
                kernel_step!(work_over),
                kernel_step!(started),
                &[n, level],
                format!("the driver {name}"),
            ))
        };
        self.conclude(m, out, None)
    }

    pub(super) fn real_first(&mut self, m: &mut Machine, device: &str, again: Act, a: &[u64]) -> Option<Ans> {
        const REAL: &[(&str, &str)] = &[(r"\device\ksecdd", "ksecdd"), (r"\device\cng", "cng")];
        let name = REAL.iter().find(|r| r.0.eq_ignore_ascii_case(device))?.1;
        if m.pid() != SYSTEM
            || self
                .ke()
                .drivers
                .iter()
                .any(|d| d.name.eq_ignore_ascii_case(name) && d.base != 0 && !matches!(d.phase, Phase::Gone))
        {
            return None;
        }
        if !self.k().misc.tried.insert(name.into()) {
            return None;
        }
        self.goes_on_with(m, again, a).ok()?;
        let n = self.keep_text(name);
        Some(load_service(self, m, &[n]))
    }
}

fn start_listed(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let file = w.kept_text(a[0]).to_string();
    let name = file.rsplit_once('.').map_or(&file[..], |n| n.0).to_string();
    let Some((node, path)) = w.kernel_file(m, &file) else { return w.job_done(m) };
    w.as_installed(m, &name, node);
    match w.prepare(m, node, &path, true, 0) {
        Ok(all) => {
            w.show_known(m);
            w.build_doors(m);
            let mut data = vec![w.keep_text(&name), 0, all.len() as u64];
            data.extend(all.iter().map(|x| *x as u64));
            start_next(w, m, &data)
        }
        Err(Out::St(s)) => {
            w.start_failed(m, &name, s, "its file could not be mapped into memory");
            w.job_done(m)
        }
        Err(e) => Err(e),
    }
}

fn started(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let file = w.kept_text(a[0]);
    m.cpu.regs.sys[sys::CR8] = a[1];
    if w.image_named(&file).is_some_and(|i| i.connected) {
        return w.as_before(m);
    }
    unknown(format!("code of {file} is called, but this system driver was not started"))
}

fn work_over(w: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    let t = w.ke().worker;
    Ok((w.ke().jobs.is_empty() && w.ke().sides.get(&t).is_some_and(|s| s.frames.is_empty())) as u64)
}

pub(super) fn loaded(w: &mut Windows, _: &mut Machine, a: &[u64]) -> Ans {
    let name = w.kept_text(a[0]);
    let d = w.ke().drivers.iter().rfind(|d| d.name.eq_ignore_ascii_case(&name)).map(|d| (d.phase, d.leaving));
    let leaving = d.is_some_and(|d| d.1);
    Ok(match (d.map(|d| d.0), a[1] != 0) {
        (Some(Phase::Runs), false) if leaving => 0,
        (Some(Phase::Runs), true) | (Some(Phase::Gone), false) => 0,
        (Some(Phase::Failed(s)), true) => s as u64,
        (None, _) => st::OBJECT_NAME_NOT_FOUND as u64,
        _ => st::INVALID_DEVICE_REQUEST as u64,
    })
}

pub const ROWS: Rows = &[
    ("ndis!NdisRegisterProtocolDriver", |w, m, a| {
        if let Ok(name) = text(m, a[1].wrapping_add(0x10)) {
            w.network_protocol(m, &name)
        }
        Err(Out::Real)
    }),
    ("ndis!NdisFRegisterFilterDriver", |w, m, a| {
        if let Ok(number) = text(m, a[2].wrapping_add(0x20)) {
            w.network_filter(m, &number)
        }
        Err(Out::Real)
    }),
    ("ZwLoadDriver", |w, m, a| by_service(w, m, a, true)),
    ("NtLoadDriver", |w, m, a| by_service(w, m, a, true)),
    ("ZwUnloadDriver", |w, m, a| by_service(w, m, a, false)),
    ("NtUnloadDriver", |w, m, a| by_service(w, m, a, false)),
    ("IoRegisterDriverReinitialization", |w, m, a| {
        w.add_job(m, kernel_step!(again), "", &[a[0], a[1], a[2]]);
        Ok(0)
    }),
    ("IoRegisterBootDriverReinitialization", |w, m, a| {
        w.add_job(m, kernel_step!(again), "", &[a[0], a[1], a[2]]);
        Ok(0)
    }),
    ("IoCreateDriver", |w, m, a| {
        if w.ke().drivers.len() >= 10_000 {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        let name = if a[0] == 0 { format!(r"\Driver\{:08}", w.ke().drivers.len()) } else { text(m, a[0])? };
        let short = name.rsplit('\\').next().unwrap_or("").to_string();
        if short.len() > 256 {
            return Err(Out::St(st::OBJECT_NAME_INVALID));
        }
        if w.driver_by_path(&name).is_some() {
            return Err(Out::St(st::OBJECT_NAME_COLLISION));
        }
        let n = w.ke().drivers.len();
        let at = w
            .new_object(m, "Driver", 0x1b0, Some((0, &short)), Thing::Driver(n as u32))
            .ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        let base = w.image_at(a[1]).map_or(0, |i| i.base);
        let d = Driver {
            name: short.as_str().into(),
            path: "".into(),
            object: 0,
            base,
            phase: Phase::Runs,
            library: false,
            missing: Default::default(),
            leaving: false,
        };
        Arc::make_mut(&mut w.k().drivers).push(d);
        m.cpu.poke(at, &Bytes::new().u16(4).u16(0x150).u32(0).u64(0).u32(4).0);
        m.cpu.poke(at + 0x30, &(at + 0x150).to_le_bytes());
        m.cpu.poke(at + 0x150, &at.to_le_bytes());
        w.put_text(m, at + 0x38, &name);
        m.cpu.poke(at + ENTRY, &a[1].to_le_bytes());
        let refuse = w.symbol("IopInvalidDeviceRequest").unwrap_or(0);
        for i in 0..28 {
            m.cpu.poke(at + MAJOR + i * 8, &refuse.to_le_bytes());
        }
        Arc::make_mut(&mut w.k().drivers)[n].object = at;
        let what = format!("DriverEntry of {short}");
        Err(w.call(m, "IopLoadDriver", &what, a[1], &[at, 0], kernel_step!(made_starts), &[n as u64]))
    }),
    ("IoDeleteDriver", |w, _, a| {
        let Some(Thing::Driver(n)) = w.kobj(a[0]).cloned() else {
            return unknown(format!("deleting {:#x}, which is not a driver object", a[0]));
        };
        if let Some(d) = Arc::make_mut(&mut w.k().drivers).get_mut(n as usize).filter(|d| d.path.is_empty()) {
            d.phase = Phase::Gone
        }
        Ok(0)
    }),
    ("IoAllocateDriverObjectExtension", |w, m, a| {
        let list = &w.ke().misc.extensions;
        if list.contains_key(&(a[0], a[1])) {
            return Err(Out::St(st::OBJECT_NAME_COLLISION));
        }
        let at = w.pool(m, a[2] as u32 as u64, tag(b"Driv"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        w.k().misc.extensions.insert((a[0], a[1]), at);
        m.cpu.poke(a[3], &at.to_le_bytes());
        Ok(0)
    }),
    ("IoGetDriverObjectExtension", |w, _, a| Ok(w.ke().misc.extensions.get(&(a[0], a[1])).copied().unwrap_or(0))),
    ("IoQueryFullDriverPath", |w, m, a| {
        let Some(Thing::Driver(n)) = w.kobj(a[0]).cloned() else { return Err(Out::St(st::INVALID_PARAMETER)) };
        let p = w.ke().drivers[n as usize].path.to_string();
        w.put_text(m, a[1], &p);
        Ok(0)
    }),
];

fn made_starts(w: &mut Windows, _: &mut Machine, a: &[u64]) -> Ans {
    let s = a[1] as u32;
    if s >> 31 != 0 {
        Arc::make_mut(&mut w.k().drivers)[a[0] as usize].phase = Phase::Failed(s)
    }
    Ok(s as u64)
}

fn again(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let what = format!("reinitialization {}", w.place_name(a[1]));
    let count = peek_n(m, a[0].wrapping_add(0x30), 8).wrapping_add(0x10);
    let n = (peek_n(m, count, 4) as u32).wrapping_add(1);
    m.cpu.poke(count, &n.to_le_bytes());
    Err(w.call(m, "IopLoadDriver", &what, a[1], &[a[0], a[2], n as u64], kernel_step!(|w, m, _| w.job_done(m)), &[]))
}

#[cfg(test)]
mod tests {
    use super::trust::Verdict;
    use super::*;
    use crate::machine::Os;
    use crate::vfs::{Data, HostFile, Kind, Node};
    use crate::world::World;
    use pretend_core::mem::Mem;

    #[test]
    fn only_installed_files_count_as_files_of_windows() {
        let mut m = Machine::new(Mem::new(), Os::Bare, World::new(true));
        let mut put = |path: &str, d: Data| m.sys.world.files.put(path, Node::new(Kind::File(d), 0)).unwrap();
        let installed = || Data::Host(Arc::new(HostFile::new("installed".into(), 1)));
        let written = || Data::Whole(Arc::new(vec![0]));
        let lent = Data::Host(Arc::new(HostFile::lent("offer".into(), "lent".into(), 1, None)));
        let own = put("/C:/Windows/System32/drivers/own.sys", installed());
        let moved = put("/C:/Windows/System32/drivers/moved.sys", lent);
        put("/C:/Windows/System32/drivers/ci.dll", written());
        let library = put("/C:/Windows/System32/ci.dll", installed());
        let path = r"\SystemRoot\System32\drivers\x.sys";
        assert!(Windows::is_of_windows(&m, own, path));
        assert!(!Windows::is_of_windows(&m, own, r"\??\C:\x.sys"));
        assert!(!Windows::is_of_windows(&m, moved, path));
        assert_eq!(Windows::integrity_library(&m), Some(library));
        let replaced = Node::new(Kind::File(written()), 0);
        m.sys.world.files.put("/C:/Windows/System32/ci.dll", replaced).unwrap();
        assert_eq!(Windows::integrity_library(&m), None);
    }

    #[test]
    fn unknown_signers_are_refused_outside_of_test_mode() {
        let (signer, root) = (|| "Maker".to_string(), || "Root".to_string());
        let stranger = || Verdict::Stranger { signer: signer(), root: root() };
        assert!(judged(stranger(), false, false).is_err_and(|e| e.contains("\"Maker\"") && e.contains("\"Root\"")));
        assert!(matches!(judged(stranger(), false, true), Ok((_, Sure::Exact))));
        assert!(matches!(judged(stranger(), true, false), Ok((_, Sure::Partial))));
        for v in [Verdict::Unsigned, Verdict::Invalid("it is damaged"), Verdict::Changed { signer: signer() }] {
            assert!(judged(v, true, true).is_err())
        }
        let unchecked = Verdict::Unchecked { signer: signer(), root: root() };
        assert!(matches!(judged(unchecked, false, false), Ok((_, Sure::Partial))));
        assert!(matches!(judged(Verdict::Good { signer: signer(), root: root() }, false, false), Ok((_, Sure::Exact))));
    }

    #[test]
    fn test_mode_is_a_word_of_the_boot_options() {
        let mut w = Windows::default();
        w.reg = reg::Hive::empty();
        assert!(!w.test_mode());
        let k = w.reg.make(r"\Registry\Machine\SYSTEM\CurrentControlSet\Control");
        for (options, on) in
            [(" NOEXECUTE=OPTIN", false), (" NOEXECUTE=OPTIN  testsigning", true), ("NOTESTSIGNING", false)]
        {
            w.reg.set(k, "SystemStartOptions", reg::SZ, crate::windows::wide0(options));
            assert_eq!(w.test_mode(), on, "{options}")
        }
        // from the first instruction on, a program that writes the value changes nothing
        w.read_boot_options();
        w.reg.set(k, "SystemStartOptions", reg::SZ, crate::windows::wide0(" TESTSIGNING"));
        assert!(!w.test_mode());
        w.read_boot_options();
        assert!(w.test_mode())
    }

    #[test]
    fn a_copied_driver_of_windows_is_found_in_the_catalogs() {
        use super::trust::listed::tests::{catalog, library, plain};
        let mut m = Machine::new(Mem::new(), Os::Bare, World::new(true));
        let (d, roots) = (plain(), library());
        assert_eq!(Windows::by_catalog(&mut m, &d, &roots), None);
        let mut put = |c: Vec<u8>| {
            let path = format!("/C:/Windows/System32/catroot/{CATALOGS}/some.cat");
            m.sys.world.files.put(&path, Node::new(Kind::File(Data::Whole(Arc::new(c))), 0)).unwrap();
            Windows::by_catalog(&mut m, &d, &roots)
        };
        let (text, sure) = put(catalog(&d)).unwrap();
        assert_eq!(sure, Sure::Exact);
        assert!(text.contains("\"Maker\"") && text.contains("\"some.cat\""), "{text}");
        assert_eq!(put(catalog(&[7; 0x400])), None)
    }
}
