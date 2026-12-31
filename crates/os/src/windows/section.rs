//! Section objects: shared memory, mapped files and images, and their views.

use super::mm::*;
use super::*;
use crate::vfs::{Data, Kind, Node};
use pretend_core::mem::{self, Back, PAGE};

pub const CALLS: &[(&str, Call)] = &[
    ("CreateSection", |w, m, a| create_section(w, m, a)),
    ("CreateSectionEx", |w, m, a| create_section(w, m, a)),
    ("OpenSection", open_section),
    ("QuerySection", query_section),
    ("ExtendSection", extend_section),
    ("MapViewOfSection", |w, m, a| map_view(w, m, a, [a[5], a[6], a[8], a[9], a[3]], Bounds::default())),
    ("MapViewOfSectionEx", |w, m, a| {
        let b = extended(m, a[7], a[8])?;
        if b.align != 0 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        map_view(w, m, a, [a[3], a[4], a[5], a[6], 0], b)
    }),
    ("UnmapViewOfSection", |w, m, a| unmap_view(w, m, a, 0)),
    ("UnmapViewOfSectionEx", |w, m, a| unmap_view(w, m, a, a[2])),
    ("AreMappedFilesTheSame", same_file),
];

fn create_section(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [_, _, _, size_at, prot, flags, file, ..] = *a;
    let (prot, flags) = (prot as u32, flags as u32);
    m.cpu.probe_write(a[0], 8)?;
    let max = if size_at == 0 { 0 } else { m.cpu.read_u64(size_at)? };
    if !valid_prot(prot) || prot & 0xff == NOACCESS {
        return Err(Out::St(st::INVALID_PAGE_PROTECTION));
    }
    if flags & (SEC_IMAGE | SEC_RESERVE | SEC_COMMIT) == 0 || flags & SEC_IMAGE != 0 && file == 0 {
        return Err(Out::St(st::INVALID_PARAMETER_6));
    }
    let s = if file == 0 {
        if max == 0 {
            return Err(Out::St(st::INVALID_PARAMETER_4));
        }
        if max > MOST {
            return Err(Out::St(if flags & SEC_RESERVE != 0 && max < 1 << 46 {
                st::SECTION_TOO_BIG
            } else {
                st::COMMITMENT_LIMIT
            }));
        }
        let object = m.cpu.mem.new_object(max.next_multiple_of(PAGE), None);
        Arc::new(Sect { size: max.next_multiple_of(PAGE), prot, flags, object, node: None, path: None, image: None })
    } else {
        let need = match prot & 0xff {
            EXECUTE => 0x20,
            EXECUTE_READ | EXECUTE_WRITECOPY => 0x21,
            READWRITE => 3,
            EXECUTE_READWRITE => 0x23,
            _ => 1,
        };
        let (_, f) = w.file(m, file, need)?;
        let (node, path) = (f.node(), f.device_path());
        let node = node.ok_or(Out::St(st::INVALID_FILE_FOR_SECTION))?;
        if flags & SEC_IMAGE != 0 {
            w.signed(m, m.pid(), node, &path)?;
            w.image_section(m, node, &path)?
        } else {
            let len = m.sys.world.files.get(node).and_then(|n| n.data()).map(|d| d.len());
            let len = len.ok_or(Out::St(st::INVALID_FILE_FOR_SECTION))?;
            if len == 0 && max == 0 {
                return Err(Out::St(st::MAPPED_FILE_SIZE_ZERO));
            }
            if max > len {
                if !matches!(prot & 0xff, READWRITE | EXECUTE_READWRITE) {
                    return Err(Out::St(st::SECTION_TOO_BIG));
                }
                w.set_file_size(m, node, max)?;
            }
            let object = m.file_object(node).ok_or(Out::St(st::INVALID_FILE_FOR_SECTION))?;
            let size = if max == 0 { len } else { max };
            Arc::new(Sect {
                size,
                prot,
                flags: flags | SEC_FILE,
                object,
                node: Some(node),
                path: Some(path.as_str().into()),
                image: None,
            })
        }
    };
    let (node, object) = (s.node, s.object);
    let r = w.create(m, a, |_| Ob::Section(s))?;
    if r == st::SUCCESS {
        if let (Some(n), true) = (node, object != 0) {
            if let Some(n) = m.sys.world.files.get_mut(n) {
                n.opens += 1
            }
        }
    }
    Ok(r)
}

fn open_section(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let at = attr(m, a[2])?;
    if let Ok(obj::Walk::Is(id)) = w.named(m, &at) {
        if let Some(Ob::Known(node)) = w.ob(id) {
            let node = *node;
            let path = w.device_path_of(m, node);
            let s = w.image_section(m, node, &path)?;
            *kind_mut!(w, id, k => k)? = Ob::Section(s)
        } else if let Some(Ob::Theme(i)) = w.ob(id) {
            let s = w.theme_section(m, *i)?;
            *kind_mut!(w, id, k => k)? = Ob::Section(s)
        }
    } else if at.name.as_ref().is_some_and(|n| n.ends_with(themes::ROOT)) {
        w.partial(m, "controls use the classic look because the Windows files contain no theme")
    }
    w.open(m, a, "Section")
}

pub fn image_info(pe: &crate::pe::Pe, base: u64, file_len: u64) -> Vec<u8> {
    let moved = pe.dll_flags & 0x40 != 0 && pe.can_move() && !pe.il_only();
    let below = pe.bits == 64 && base < 1 << 32;
    let own = pe.il_only();
    let prefers = pe.dotnet.is_some_and(|(_, flags)| flags & 0x2_0002 == 0x2_0002);
    let net = (own && pe.runs_as() == 64) as u8 | (own as u8) << 1 | (prefers as u8) << 5;
    let flags = net | (moved as u8) << 2 | (pe.flat() as u8) << 3 | (below as u8) << 4;
    let base = if own { pe.base } else { base };
    let stack = if pe.stack.0 == 0 { 0x10_0000 } else { pe.stack.0 };
    let b =
        Bytes::new().u64(base + pe.entry as u64).u64(0).u64(stack).u64(pe.stack.1.max(0x1000)).u32(pe.subsystem as u32);
    let b = b.u16(pe.sub_version.1).u16(pe.sub_version.0).u16(pe.os_version.0).u16(pe.os_version.1);
    let b = b.u16(pe.flags).u16(pe.dll_flags).u16(pe.machine).u8((pe.code_size != 0) as u8).u8(flags);
    b.u32(pe.is_dotnet() as u32).u32(file_len as u32).u32(pe.checksum).0
}

fn query_section(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let [h, class, buf, size, needed, ..] = *a;
    let least = match class as u32 {
        0 => 24,
        1 => 64,
        2 | 3 => 8,
        4 => 0,
        _ => return Err(Out::St(st::INVALID_INFO_CLASS)),
    };
    if (size as u32) < least {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let id = w.need(m, h, "Section", 1)?;
    let s = kind_of!(w, id, Ob::Section(s) => s.clone())?;
    let b = match class as u32 {
        0 => Bytes::new().u64(0).u32(s.flags).u32(0).u64(s.size).0,
        4 if s.image.is_none() => return Err(Out::St(st::INVALID_INFO_CLASS)),
        1..=3 if s.image.is_none() => return Err(Out::St(st::SECTION_NOT_IMAGE)),
        1 | 3 | 4 => {
            let base = w.place(m, &s)?.base;
            let i = s.image.as_ref().unwrap();
            image_info(&i.pe, base, i.from.len() as u64)
        }
        2 => {
            let base = w.place(m, &s)?.base;
            Bytes::new().u64(base.wrapping_sub(s.image.as_ref().map_or(0, |i| i.pe.base))).0
        }
        _ => return Err(Out::St(st::INVALID_INFO_CLASS)),
    };
    if size < b.len() as u64 {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    m.cpu.write(buf, &b)?;
    if needed != 0 {
        m.cpu.write_u64(needed, b.len() as u64)?;
    }
    Ok(st::SUCCESS)
}

fn extend_section(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let id = w.need(m, a[0], "Section", 0x10)?;
    let new = m.cpu.read_u64(a[1])?;
    let s = kind_of!(w, id, Ob::Section(s) => s.clone())?;
    let Some(node) = s.node.filter(|_| s.image.is_none()) else { return Err(Out::St(st::SECTION_NOT_EXTENDED)) };
    if new > s.size {
        w.set_file_size(m, node, new)?;
        let s = Sect { size: new, path: s.path.clone(), image: None, ..*s };
        *kind_mut!(w, id, Ob::Section(x) => x)? = Arc::new(s);
    }
    m.cpu.write_u64(a[1], new.max(s.size))?;
    Ok(st::SUCCESS)
}

fn map_view(w: &mut Windows, m: &mut Machine, a: &A, more: [u64; 5], b: Bounds) -> R {
    let [off_at, size_at, kind, prot, zero] = more;
    let id = w.handle(m, a[0])?;
    let s = kind_of!(w, id.obj, Ob::Section(s) => s.clone())?;
    let pid = w.process(m, a[1], 8)?;
    let (base, size) = (m.cpu.read_u64(a[2])?, m.cpu.read_u64(size_at)?);
    let off = if off_at == 0 { 0 } else { m.cpu.read_u64(off_at)? };
    m.cpu.probe_write(a[2], 8)?;
    m.cpu.probe_write(size_at, 8)?;
    let (kind, prot) = (kind as u32, prot as u32);
    if !valid_prot(prot) {
        return Err(Out::St(st::INVALID_PAGE_PROTECTION));
    }
    let limit = zero_bits(zero)?;
    if let Some(i) = &s.image {
        if i.pe.runs_as() == 32 && w.procs[&pid].bits == 64 {
            return Err(Out::St(st::IMAGE_MACHINE_TYPE_MISMATCH));
        }
        let s = w.section_copied(m, id.obj, &s);
        let (at, moved) = w.inside(m, pid, |w, m| room(m).and_then(|_| w.map_image(m, pid, &s, base, limit)))?;
        m.cpu.write_u64(a[2], at)?;
        m.cpu.write_u64(size_at, s.size)?;
        w.note_foreign(m, pid, at, &s);
        if pid == m.pid() {
            w.debug_image(m, at, true)
        }
        return Ok(if moved { st::IMAGE_NOT_AT_BASE } else { st::SUCCESS });
    }
    w.new_code(m, pid, prot)?;
    let need = if matches!(prot & 0xff, READWRITE | EXECUTE_READWRITE) { 2 } else { 4 };
    if Windows::too_little(m, id.access, need) {
        return Err(Out::St(st::ACCESS_DENIED));
    }
    let (at, len) = w.inside(m, pid, |w, m| {
        room(m)?;
        if kind & FILL == 0 {
            let long = if size == 0 { s.size.saturating_sub(off) } else { size };
            let base = choose(w, m, pid, b, base, long, kind & TOP_DOWN != 0)?;
            return w.map_data(m, pid, &s, base, off, size, prot & 0x7ff, kind, limit);
        }
        let size = if size == 0 { s.size.saturating_sub(off) } else { size };
        let old = place(m, base, size.checked_next_multiple_of(PAGE).ok_or(Out::St(st::INVALID_VIEW_SIZE))?)?;
        m.cpu.unmap(old.start, old.end - old.start);
        let r = w.map_data(m, pid, &s, base, off, size, prot & 0x7ff, kind, limit);
        match &r {
            Ok((at, len)) => {
                let t = m.cpu.mem.region(*at).map_or(0, |r| r.tag);
                m.cpu.mem.retag(*at, *len, t | FILLED, *at)
            }
            Err(_) => m.cpu.map(old.start, old.end - old.start, mem::RESERVED, Back::Zero, 0, old.tag, old.base),
        }
        r
    })?;
    m.cpu.write_u64(a[2], at)?;
    m.cpu.write_u64(size_at, len)?;
    w.note_foreign(m, pid, at, &s);
    Ok(st::SUCCESS)
}

impl Windows {
    /// An image section holds the program that its file had when the section was made. If the file is
    /// deleted or holds something else, the program goes into a file without a name, where everything
    /// that reads the code of a module finds it.
    pub fn copied(&mut self, m: &mut Machine, s: &Arc<Sect>) -> Arc<Sect> {
        let (Some(node), Some(i)) = (s.node, &s.image) else { return s.clone() };
        let files = &m.sys.world.files;
        let named = files.get(node).is_some_and(|n| n.links > 0);
        // a copy made in a transaction is gone if that is rolled back
        let copied = i.copy.is_some_and(|c| files.get(c).is_some());
        let same = |d: Arc<Vec<u8>>| Arc::ptr_eq(&d, &i.from) || d == i.from;
        if copied || named && m.file_whole(node).is_some_and(same) || m.may_name().is_err() {
            return s.clone();
        }
        let name = s.path.as_deref().and_then(|p| p.rsplit('\\').next()).unwrap_or("");
        let file = Node::new(Kind::File(Data::Whole(i.from.clone())), root::ARCHIVE);
        let files = &mut m.sys.world.files;
        let copy = files.loose(Node { name: name.as_bytes().into(), ..file });
        if let Some(n) = files.get_mut(copy) {
            // handles to it come and go, without a name it would go with the last one
            n.opens = 1
        }
        let image = Image { copy: Some(copy), ..i.clone() };
        Arc::new(Sect { path: s.path.clone(), image: Some(image), ..**s })
    }

    pub fn section_copied(&mut self, m: &mut Machine, id: u32, s: &Arc<Sect>) -> Arc<Sect> {
        let new = self.copied(m, s);
        if !Arc::ptr_eq(&new, s) {
            if let Some(Ob::Section(x)) = self.objs.get_mut(id).map(|o| &mut o.kind) {
                *x = new.clone()
            }
        }
        new
    }

    pub fn free_view(&mut self, m: &mut Machine, pid: u32, at: u64) -> Result<u64, Out> {
        let (base, v) = view_of(self, m, pid, at).ok_or(Out::St(st::NOT_MAPPED_VIEW))?;
        self.inside(m, pid, |_, m| m.cpu.unmap(base, v.size.next_multiple_of(PAGE)));
        Arc::make_mut(&mut self.procs.get_mut(&pid).unwrap().views).remove(&base);
        Ok(base)
    }

    fn note_foreign(&mut self, m: &mut Machine, pid: u32, at: u64, s: &Sect) {
        if pid != m.pid() {
            let what = s.path.as_deref().unwrap_or("shared memory");
            m.event(What::Process { text: format!("mapped {what} into process {pid} at {at:#x}").into() })
        }
    }
}

fn unmap_view(w: &mut Windows, m: &mut Machine, a: &A, flags: u64) -> R {
    let pid = w.process(m, a[0], 8)?;
    let keep = flags & 2 != 0;
    let old = w.inside(m, pid, |_, m| m.cpu.mem.region(a[1]).cloned()).filter(|_| keep);
    if keep && old.as_ref().is_none_or(|r| r.tag & FILLED == 0) {
        return Err(Out::St(st::CONFLICTING_ADDRESSES));
    }
    let view = view_of(w, m, pid, a[1]);
    let image = view.as_ref().is_some_and(|v| v.1.sect.image.is_some());
    let len = view.map_or(0, |v| v.1.size.next_multiple_of(PAGE));
    let base = w.free_view(m, pid, a[1])?;
    if keep {
        w.inside(m, pid, |_, m| {
            m.cpu.map(base, len, mem::RESERVED, Back::Zero, 0, tag(PRIV, 0, NOACCESS) | PLACE, base)
        })
    }
    if pid == m.pid() && image {
        w.debug_image(m, base, false)
    }
    if pid != m.pid() {
        m.event(What::Process { text: format!("unmapped {base:#x} in process {pid}").into() })
    }
    Ok(st::SUCCESS)
}

fn same_file(w: &mut Windows, m: &mut Machine, a: &A) -> R {
    let pid = m.pid();
    let (Some(x), Some(y)) = (view_of(w, m, pid, a[0]), view_of(w, m, pid, a[1])) else {
        return Err(Out::St(st::INVALID_ADDRESS));
    };
    if x.1.sect.image.is_none() {
        return Err(Out::St(st::CONFLICTING_ADDRESSES));
    }
    Ok(if x.1.sect.node == y.1.sect.node { st::SUCCESS } else { st::NOT_SAME_DEVICE })
}
