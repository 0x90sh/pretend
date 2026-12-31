//! The file system as filter drivers see it. Without a filter, file requests take a short path; with
//! one, they travel as IRPs down the device stack to [`bottom`], which carries them out.

use super::io::{irp, place};
use super::load::{Driver, Phase};
use super::ob::Thing;
use super::played::Asked;
use super::*;
use crate::windows::file::{Body, File, Want};
use crate::windows::obj::Ob;
use crate::windows::reg;
use crate::windows::root::VOLUME;

#[derive(Clone, Default, Keep)]
pub struct State {
    pub disk: u64,
    pub volume: u64,
    control: u64,
    vpb: u64,
    listeners: Vec<(u64, u64)>,
    /// Files opened over the stack: FILE_OBJECT to the file, its FCB, which all opens share, and the
    /// context of this open.
    files: BTreeMap<u64, (u32, u64, u64)>,
    wants: BTreeMap<u64, [u64; 5]>,
    pub hint: Option<(u64, u64)>,
}

const DOOR: &str = "Ntfs dispatch";
const FULL: Out = Out::St(st::INSUFFICIENT_RESOURCES);
const FCB: u64 = 0x200;

impl Windows {
    pub fn is_filtered(&self, m: &Machine) -> bool {
        self.ke.as_ref().is_some_and(|k| k.fs.volume != 0 && self.top_of(m, k.fs.volume) != k.fs.volume)
    }

    pub fn behind(&self, f: &File) -> Option<u32> {
        match f.body {
            Body::Own(fo) => self.ke.as_ref()?.fs.files.get(&fo).map(|f| f.0),
            _ => None,
        }
    }

    pub fn related(&self, m: &Machine, fo: u64) -> u64 {
        let vpb = peek_n(m, fo + 0x10, 8);
        let device = if vpb != 0 { peek_n(m, vpb + 8, 8) } else { 0 };
        self.top_of(m, if device != 0 { device } else { peek_n(m, fo + 8, 8) })
    }

    fn file_system(&mut self, m: &mut Machine) -> Result<(), Out> {
        if self.ke().fs.volume != 0 {
            return Ok(());
        }
        let Some(image) = self.image_named("Ntfs.sys").cloned() else {
            return Err(Out::Unknown(
                "Ntfs.sys, which represents the file system, is missing from the emulated machine".into(),
            ));
        };
        let head = image.node.and_then(|n| m.file_whole(n)).ok_or(FULL)?;
        let first =
            crate::pe::Pe::read(&head).ok().and_then(|p| p.functions(&head).first().map(|f| f.0)).unwrap_or(0x1000);
        let door = image.base + first as u64;
        Arc::make_mut(&mut self.k().rules).insert(door, DOOR.into());
        self.build_doors(m);
        let n = self.ke().drivers.len();
        let driver = self.new_object(m, "Driver", 0x1b0, Some((0, "Ntfs")), Thing::Driver(n as u32)).ok_or(FULL)?;
        let d = Driver {
            name: "Ntfs".into(),
            path: image.path.clone(),
            object: driver,
            base: image.base,
            phase: Phase::Runs,
            library: true,
            missing: Default::default(),
            leaving: false,
        };
        Arc::make_mut(&mut self.k().drivers).push(d);
        m.cpu.poke(
            driver,
            &Bytes::new()
                .u16(4)
                .u16(0x150)
                .u32(0)
                .u64(0)
                .u32(0x92)
                .u32(0)
                .u64(image.base)
                .u32(image.size as u32)
                .u32(0)
                .u64(image.entry)
                .u64(driver + 0x150)
                .0,
        );
        self.put_text(m, driver + 0x38, r"\FileSystem\Ntfs");
        for i in 0..28 {
            m.cpu.poke(driver + 0x70 + i * 8, &door.to_le_bytes());
        }
        m.cpu.poke(driver + 0x150, &driver.to_le_bytes());
        let to = self.pool(m, 16, tag(b"Ntfs"), false, true).ok_or(FULL)?;
        let device = |w: &mut Self, m: &mut Machine, name: &str, kind: u64| -> Result<u64, Out> {
            let n = w.pool(m, 16, tag(b"Ntfs"), false, true).ok_or(FULL)?;
            let text = if name.is_empty() { 0 } else { n };
            if text != 0 {
                w.put_text(m, n, name)
            }
            io::create_device(w, m, &[driver, 0, text, kind, 0, 0, to])?;
            let at = peek_n(m, to, 8);
            let flags = peek_n(m, at + 0x30, 4) as u32 & !0x80;
            m.cpu.poke(at + 0x30, &flags.to_le_bytes());
            Ok(at)
        };
        // FILE_DEVICE_DISK_FILE_SYSTEM, and FILE_DEVICE_DISK for the device below
        let control = device(self, m, r"\Ntfs", 8)?;
        let volume = device(self, m, "", 8)?;
        let disk = device(self, m, "", 7)?;
        m.cpu.poke(volume + 0x4c, &[10]);
        m.cpu.poke(disk + 0x4c, &[8]);
        let vpb = self.pool(m, 0x60, tag(b"Vpb "), false, true).ok_or(FULL)?;
        let label = to_wide("Windows");
        m.cpu.poke(
            vpb,
            &Bytes::new()
                .u16(10)
                .u16(0x60)
                .u16(1)
                .u16(label.len() as u16)
                .u64(volume)
                .u64(disk)
                .u32(m.sys.world.me.volume)
                .u32(1)
                .raw(&label)
                .0,
        );
        m.cpu.poke(disk + 0x38, &vpb.to_le_bytes());
        let more = peek_n(m, volume + 0x138, 8);
        if let Some(f) = self.off("_DEVOBJ_EXTENSION", "Vpb") {
            m.cpu.poke(more + f.at as u64, &vpb.to_le_bytes());
        }
        let s = &mut self.k().fs;
        (s.disk, s.volume, s.control, s.vpb) = (disk, volume, control, vpb);
        let n = self.ke().io.devices.iter().find(|d| d.1.at == disk).map(|d| *d.0);
        if let Some(d) = n.and_then(|n| self.k().io.devices.get_mut(&n)) {
            d.name = VOLUME.into()
        }
        Ok(())
    }

    pub fn volume_name(&self, at: u64) -> Option<&'static str> {
        self.ke.as_ref().filter(|k| k.fs.disk == at && at != 0).map(|_| VOLUME)
    }

    pub fn over_filters(&mut self, m: &mut Machine, a: &A, at: &Attr, want: &Want) -> Option<R> {
        let hint = self.k().fs.hint.take();
        if self.ke().fs.volume == 0 || hint.is_none() && !self.is_filtered(m) {
            return None;
        }
        if want.number.is_some() {
            return None;
        }
        let (rest, up) = if at.root != 0 {
            let root = self.handle(m, at.root as u64).ok()?.obj;
            let Some(Ob::File(f)) = self.ob(root) else { return None };
            let Body::Own(fo) = f.body else { return None };
            self.behind(f)?;
            (at.name.clone().unwrap_or_default(), fo)
        } else {
            let name = at.name.as_deref()?;
            let full = volume_path(name)?;
            (full, 0)
        };
        Some(self.open_over(m, a, at, want, &rest, up, hint))
    }

    #[allow(clippy::too_many_arguments)]
    fn open_over(
        &mut self,
        m: &mut Machine,
        a: &A,
        at: &Attr,
        want: &Want,
        rest: &str,
        up: u64,
        hint: Option<(u64, u64)>,
    ) -> R {
        let (disk, vpb) = (self.ke().fs.disk, self.ke().fs.vpb);
        let fo = self.new_file(m, disk, rest, want).ok_or(FULL)?;
        m.cpu.poke(fo + 0x10, &vpb.to_le_bytes());
        m.cpu.poke(fo + 0x40, &up.to_le_bytes());
        self.k().fs.wants.insert(fo, [at.flags as u64, at.sd, want.ea.0, want.ea.1 as u64, want.size]);
        let full = match self.ke().io.files.get(&up).and_then(|id| self.ob(*id)) {
            Some(Ob::File(f)) => format!("{}\\{rest}", f.nt),
            _ => format!("{VOLUME}{rest}"),
        };
        self.open_file_of(m, a, at, want, disk, fo, &full, hint)
    }

    pub fn file_over(&mut self, m: &mut Machine, name: &str, a: &A) -> Option<R> {
        self.ke.as_ref().filter(|k| !k.fs.files.is_empty())?;
        let e = self.handle(m, a[0]).ok()?;
        let Some(Ob::File(f)) = self.ob(e.obj) else { return None };
        self.behind(f)?;
        let Body::Own(fo) = f.body else { return None };
        let id = e.obj;
        let list = name.starts_with("NtQueryDirectoryFile");
        // FilePositionInformation is answered from the FILE_OBJECT, no driver sees it
        if a[4] as u32 == 14
            && peek_n(m, fo + 0x50, 4) & 2 != 0
            && matches!(name, "NtQueryInformationFile" | "NtSetInformationFile")
        {
            return Some(self.position(m, fo, a, name == "NtSetInformationFile"));
        }
        let r = match list {
            true => self.begin(m, id, a[1], a[2], a[3], a[4]),
            false => self.begin(m, id, 0, 0, 0, a[1]),
        };
        let r = match r {
            Ok(r) => r,
            Err(e) => return Some(Err(e)),
        };
        let (buf, len, class) = (a[2], a[3] as u32 as u64, a[4] as u32 as u64);
        Some(match name {
            "NtQueryInformationFile" => {
                self.file_request(m, id, fo, r, [5, 0, 0], [len, class, 0, 0], (0, 0), (buf, len), 0)
            }
            "NtSetInformationFile" => {
                self.file_request(m, id, fo, r, [6, 0, 0], [len, class, 0, 0], (buf, len), (0, 0), 0)
            }
            "NtQueryVolumeInformationFile" => {
                self.file_request(m, id, fo, r, [10, 0, 0], [len, class, 0, 0], (0, 0), (buf, len), 0)
            }
            _ if list => {
                let ex = name.ends_with("Ex");
                // SL_RESTART_SCAN and SL_RETURN_SINGLE_ENTRY
                let flags = if ex { a[8] as u8 & 7 } else { (a[8] as u8 != 0) as u8 * 2 | (a[10] as u8 != 0) as u8 };
                let mask = a[9];
                self.file_request(
                    m,
                    id,
                    fo,
                    r,
                    [12, 1, flags],
                    [a[6] as u32 as u64, mask, a[7] as u32 as u64, 0],
                    (0, 0),
                    (a[5], a[6] as u32 as u64),
                    3,
                )
            }
            _ => return None,
        })
    }

    fn position(&mut self, m: &mut Machine, fo: u64, a: &A, set: bool) -> R {
        if (a[3] as u32) < 8 {
            return Err(Out::St(st::INFO_LENGTH_MISMATCH));
        }
        if set {
            let v = m.cpu.read_u64(a[2])?;
            if v >> 63 != 0 {
                return Err(Out::St(st::INVALID_PARAMETER));
            }
            m.cpu.poke(fo + 0x68, &v.to_le_bytes());
        } else {
            let v = peek_n(m, fo + 0x68, 8);
            m.cpu.write_u64(a[2], v)?;
        }
        m.cpu.write_u64(a[1], 0)?;
        m.cpu.write_u64(a[1] + 8, if set { 0 } else { 8 })?;
        Ok(st::SUCCESS)
    }

    pub fn over_closed(&mut self, m: &mut Machine, fo: u64) {
        self.k().fs.wants.remove(&fo);
        if let Some((id, fcb, own)) = self.k().fs.files.remove(&fo) {
            self.free_pool(m, own);
            if !self.ke().fs.files.values().any(|f| f.1 == fcb) {
                self.add_job(m, kernel_step!(fcb_over), "", &[fcb])
            }
            self.unref(m, id)
        }
    }

    fn open_below(&mut self, m: &mut Machine, fo: u64, at: u64) -> Result<(u32, u64), Out> {
        let Some([marks, sd, ea, ea_len, size]) = self.k().fs.wants.remove(&fo) else {
            return Err(Out::St(st::INVALID_PARAMETER));
        };
        let attr = Attr { flags: marks as u32, sd, ..Default::default() };
        let sd = crate::windows::secure::given(m, &attr)?;
        let options = peek_n(m, at + place::ARGS + 8, 4) as u32;
        let more = peek_n(m, at + place::ARGS + 16, 4) as u32;
        let access = peek_n(m, peek_n(m, at + place::ARGS, 8) + 16, 4) as u32;
        let want = Want {
            how: options >> 24,
            options: options & 0xff_ffff,
            attributes: more & 0xffff,
            share: more >> 16,
            access,
            ea: (ea, ea_len as u32),
            size,
            sd,
            ..Default::default()
        };
        let mut b = vec![0; peek_n(m, fo + 0x58, 2) as usize & !1];
        m.cpu.peek(peek_n(m, fo + 0x60, 8), &mut b);
        let name = from_wide(&b);
        let up = peek_n(m, fo + 0x40, 8);
        let up = self.ke().fs.files.get(&up).map(|f| f.0).and_then(|id| match self.ob(id) {
            Some(Ob::File(f)) => Some(f.nt.to_string()),
            _ => None,
        });
        let full = match up {
            Some(u) if !name.starts_with('\\') => {
                if name.is_empty() {
                    u
                } else {
                    format!(r"{}\{name}", u.trim_end_matches('\\'))
                }
            }
            _ => format!("{VOLUME}{name}"),
        };
        let attr = Attr { root: 0, name: Some(full), ..attr };
        let (f, did) = self.open_path(m, &attr, &want)?;
        let node = f.node();
        let id = self.new_obj(Ob::File(Box::new(f)));
        self.hold(id);
        // one FCB per file, however often it is open, because filters attach their contexts to it
        let same = node.and_then(|n| {
            self.ke()
                .fs
                .files
                .values()
                .copied()
                .find(|(i, ..)| matches!(self.ob(*i), Some(Ob::File(f)) if f.node() == Some(n)))
        });
        let own = self.pool(m, 0x40, tag(b"NtfC"), false, true).ok_or(FULL)?;
        let fcb = match same {
            Some((_, f, _)) => f,
            None => {
                let f = self.pool(m, FCB, tag(b"NtfF"), false, true).ok_or(FULL)?;
                let size = node.and_then(|n| m.sys.world.files.get(n)).map_or(0, |n| n.len());
                self.fill_fcb(m, f, size);
                f
            }
        };
        m.cpu.poke(fo + 0x18, &Bytes::new().u64(fcb).u64(own).u64(fcb + 0x100).0);
        self.k().fs.files.insert(fo, (id, fcb, own));
        Ok((st::SUCCESS, did as u64))
    }

    fn fill_fcb(&mut self, m: &mut Machine, at: u64, size: u64) {
        let room = size.next_multiple_of(4096);
        m.cpu.poke(
            at,
            &Bytes::new()
                .u16(0x702)
                .u16(0x78)
                .u8(0x40)
                .u8(0)
                .u8(2)
                .u8(0x40)
                .u64(0)
                .u64(0)
                .u64(room)
                .u64(size)
                .u64(size)
                .u64(at + 0xa0)
                .u64(at + 0x38)
                .u64(at + 0x38)
                .0,
        );
        m.cpu.poke(
            at + 0xa0,
            &Bytes::new().u32(1).u32(0).u64(0).u32(0).u32(0).u32(1).u32(0).u64(at + 0xc0).u64(at + 0xc0).0,
        );
    }
}

fn volume_path(name: &str) -> Option<String> {
    if let Some(rest) = reg::below(name, r"\systemroot") {
        return Some(format!(r"\Windows{rest}"));
    }
    [r"\??\c:", r"\dosdevices\c:", r"\global??\c:", r"\??\global\c:", VOLUME]
        .iter()
        .find_map(|begin| reg::below(name, begin))
        .map(String::from)
}

fn fcb_over(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let done: Act = kernel_step!(|w, m, a| {
        w.free_pool(m, a[0]);
        w.job_done(m)
    });
    match w.symbol("FsRtlTeardownPerStreamContexts") {
        Some(f) => Err(w.call(m, "IopProcessWorkItem", "filter file context cleanup", f, &[a[0]], done, &[a[0]])),
        None => done(w, m, a),
    }
}

fn bottom(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let at = a[1];
    let p = peek_n(m, at + irp::STACK, 8);
    let fo = peek_n(m, p + place::FILE, 8);
    let q = Asked::of(m, at, |major| !matches!(major, 3 | 4 | 12));
    match q.major {
        0 => {
            return match w.open_below(m, fo, p) {
                Ok((s, did)) => io::end_irp(w, m, at, s, did),
                Err(Out::St(s)) => io::end_irp(w, m, at, s, 0),
                Err(e) => Err(e),
            }
        }
        18 => return io::end_irp(w, m, at, 0, 0),
        2 => {
            w.over_closed(m, fo);
            return io::end_irp(w, m, at, 0, 0);
        }
        _ => {}
    }
    let Some(id) = w.ke().fs.files.get(&fo).map(|f| f.0).or(w.ke().io.files.get(&fo).copied()) else {
        return io::end_irp(w, m, at, st::INVALID_DEVICE_REQUEST, 0);
    };
    let h = w.give_handle(m, id, 0x1f_01ff, true);
    let r = w.by_rules(m, h, &q);
    let _ = w.close_any(m, h);
    let (status, info) = r?;
    if matches!(q.major, 3 | 4) && status >> 31 == 0 && peek_n(m, fo + 0x50, 4) & 2 != 0 {
        m.cpu.poke(fo + 0x68, &q.place().wrapping_add(info).to_le_bytes());
    }
    io::end_irp(w, m, at, status, info)
}

fn listen(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    w.file_system(m)?;
    w.k().fs.listeners.push((a[0], a[1]));
    let what = format!("file system callback {}", w.place_name(a[1]));
    let control = w.ke().fs.control;
    Err(w.call(
        m,
        "IopNotifyAlreadyRegisteredFileSystems",
        &what,
        a[1],
        &[control, 1],
        kernel_step!(|_, _, _| Ok(0)),
        &[],
    ))
}

fn tell_all(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let l = &a[2..a.len() - 1];
    let Some((f, rest)) = l.split_first() else { return Ok(0) };
    let what = format!("file system callback {}", w.place_name(*f));
    Err(w.call(
        m,
        "IopNotifyAlreadyRegisteredFileSystems",
        &what,
        *f,
        &a[..2],
        kernel_step!(tell_all),
        &[&a[..2], rest].concat(),
    ))
}

fn create_hint(w: &mut Windows, m: &mut Machine, a: &[u64], device: u64, extra: u64) -> Ans {
    if device != 0 || extra != 0 {
        w.k().fs.hint = Some((device, extra))
    }
    let r = w.system_call(m, "ZwCreateFile", a);
    if !matches!(r, Err(Out::Open)) {
        w.k().fs.hint = None
    }
    r
}

pub const ROWS: Rows = &[
    (DOOR, bottom),
    ("IoRegisterFsRegistrationChange", listen),
    ("IoRegisterFsRegistrationChangeMountAware", listen),
    ("IoRegisterFileSystem", |w, m, a| {
        let l: Vec<u64> = w.ke().fs.listeners.iter().map(|l| l.1).collect();
        tell_all(w, m, &[&[a[0], 1], &l[..], &[0]].concat())
    }),
    ("IoUnregisterFsRegistrationChange", |w, _, a| {
        w.k().fs.listeners.retain(|l| *l != (a[0], a[1]));
        Ok(0)
    }),
    ("IoCreateFileEx", |w, m, a| {
        let (device, extra) = if a[14] == 0 { (0, 0) } else { (peek_n(m, a[14] + 16, 8), peek_n(m, a[14] + 8, 8)) };
        create_hint(w, m, a, device, extra)
    }),
    ("IoCreateFileSpecifyDeviceObjectHint", |w, m, a| create_hint(w, m, a, a[14], 0)),
    ("IoCreateFile", |w, m, a| create_hint(w, m, a, 0, 0)),
    ("IoQueryFileInformation", |w, m, a| about_file(w, m, "ZwQueryInformationFile", a)),
    ("IoQueryVolumeInformation", |w, m, a| about_file(w, m, "ZwQueryVolumeInformationFile", a)),
    ("FsRtlGetFileSize", file_size),
    // the real function only checks whether tm.sys exists, as it does on every desktop Windows
    ("FsRtlIsMobileOS", |_, _, _| Ok(0)),
    ("FsRtlKernelFsControlFile", |w, m, a| {
        if w.number_of(a[0]).is_some_and(|id| matches!(w.ob(id), Some(Ob::File(f)) if matches!(f.body, crate::windows::file::Body::Pipe(_) | crate::windows::file::Body::Mailslot { .. }))) {
            return unknown("a control request for a pipe through its file object is not supported");
        }
        let (r, n) = by_object(w, m, "ZwFsControlFile", a[0], |h, s| {
            vec![h, 0, 0, 0, s, a[1] as u32 as u64, a[2], a[3] as u32 as u64, a[4], a[5] as u32 as u64]
        })?;
        count_to(m, a[6], r.is_ok(), n);
        r
    }),
    ("FsRtlQueryKernelEaFile", |w, m, a| {
        let (r, n) = by_object(w, m, "ZwQueryEaFile", a[0], |h, s| {
            vec![h, s, a[1], a[2] as u32 as u64, a[3] as u8 as u64, a[4], a[5] as u32 as u64, a[6], a[7] as u8 as u64]
        })?;
        count_to(m, a[8], r.is_ok(), n);
        r
    }),
    ("FsRtlSetKernelEaFile", |w, m, a| {
        by_object(w, m, "ZwSetEaFile", a[0], |h, s| vec![h, s, a[1], a[2] as u32 as u64])?.0
    }),
];

/// Runs the system call `call` for a file object through a temporary handle. This works because
/// files are emulated; for a file of a driver, the kernel's own code makes the request.
fn by_object(
    w: &mut Windows,
    m: &mut Machine,
    call: &str,
    file: u64,
    args: impl FnOnce(u64, u64) -> Vec<u64>,
) -> Result<(Ans, u64), Out> {
    let played = |w: &Windows, id: u32| matches!(w.ob(id), Some(Ob::File(f)) if w.own_file(f).is_none());
    let Some(id) = w.number_of(file).filter(|id| played(w, *id)) else { return Err(Out::Real) };
    let status = w.pool(m, 0x40, tag(b"IoSt"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    m.cpu.poke(status, &[0; 0x40]);
    let h = w.give_handle(m, id, 0x1f_01ff, true);
    let mut all = args(h, status);
    all.resize(ARGS, 0);
    let r = w.system_call(m, call, &all);
    let n = peek_n(m, status + 8, 8);
    w.free_pool(m, status);
    w.close_any(m, h)?;
    Ok((r, n))
}

fn about_file(w: &mut Windows, m: &mut Machine, call: &str, a: &[u64]) -> Ans {
    let (r, n) = by_object(w, m, call, a[0], |h, s| vec![h, s, a[3], a[2] as u32 as u64, a[1] as u32 as u64])?;
    count_to(m, a[4], r.is_ok(), n);
    r
}

fn count_to(m: &mut Machine, to: u64, good: bool, n: u64) {
    if good && to != 0 {
        m.cpu.poke(to, &(n as u32).to_le_bytes());
    }
}

fn file_size(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let room = w.pool(m, 0x18, tag(b"IoSt"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    let r = by_object(w, m, "ZwQueryInformationFile", a[0], |h, s| vec![h, s, room, 0x18, 5]);
    let (size, folder) = (peek_n(m, room + 8, 8), peek_n(m, room + 0x15, 1));
    w.free_pool(m, room);
    match r?.0? {
        0 if folder != 0 => Err(Out::St(st::FILE_IS_A_DIRECTORY)),
        0 => {
            m.cpu.poke(a[1], &size.to_le_bytes());
            Ok(0)
        }
        s => Ok(s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_on_the_volume() {
        for (name, path) in [
            (r"\??\C:\Test\a", Some(r"\Test\a")),
            (r"\??\c:", Some("")),
            (r"\DosDevices\C:\a", Some(r"\a")),
            (r"\??\GLOBAL\C:\a", Some(r"\a")),
            (r"\SystemRoot\System32\a", Some(r"\Windows\System32\a")),
            (r"\SystemRootX\a", None),
            (r"\??\D:\a", None),
        ] {
            assert_eq!(volume_path(name).as_deref(), path, "{name}")
        }
        assert_eq!(volume_path(&format!("{}\\\u{212a}", VOLUME.to_uppercase())).as_deref(), Some("\\\u{212a}"));
        // U+212A has the small letter k, but takes three bytes
        assert_eq!(volume_path(&format!("{}\\a", VOLUME.replacen('k', "\u{212a}", 1))), None)
    }
}
