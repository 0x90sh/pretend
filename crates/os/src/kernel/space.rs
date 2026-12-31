//! The system address space: pool, stacks, images and kernel structures. Structures are behind a
//! veil ([`Back::Veil`]) that knows which bytes are set; a driver that reads any other byte stops
//! the run with the name of the field.

use super::*;
use crate::owner::Dice;
use crate::pe::{self, Pe};
use crate::vfs::Id;
use pretend_core::mem::{Back, PAGE, R, RESERVED, W, X};

const AREA: u64 = 1 << 31;
pub const PTES: u64 = 0xffff_f680_0000_0000;
pub const USER_DATA: u64 = 0xffff_f780_0000_0000;
pub const STACK: u64 = 0x6000;
pub const LARGE_STACK: u64 = 0x12000;

#[derive(Clone, Default, Keep)]
pub struct Layout {
    pub nt: u64,
    next_image: u64,
    pub nonpaged: [u64; 2],
    pub paged: [u64; 2],
    pub ptes: [u64; 2],
    pub own: [u64; 2],
    pub pfn: u64,
}

impl Layout {
    pub fn new(chance: u64) -> Layout {
        let mut d = Dice(chance ^ 0x6b65_726e_656c);
        let mut used = vec![0x1ed, 0x1ef, 0x1f0];
        let mut area = || {
            let slot = loop {
                let s = 0x110 + d.below(0xd0);
                if !used.contains(&s) {
                    break s;
                }
            };
            used.push(slot);
            let at = 0xffff_0000_0000_0000 | slot << 39 | d.below(0x100) << 31;
            [at, at]
        };
        let (nonpaged, paged, ptes, own) = (area(), area(), area(), area());
        let nt = 0xffff_f800_0000_0000 | d.below(0x8000) << 24 | d.below(8) << 21;
        let mut d = Dice(chance ^ 0x0070_666e_6462);
        let taken: Vec<u64> =
            [nonpaged, paged, ptes, own].iter().map(|a| a[0] >> 39 & 0x1ff).chain([0x1ed, 0x1ef, 0x1f0]).collect();
        let slot = (0..).map(|_| 0x110 + d.below(0xd0)).find(|s| !taken.contains(s)).unwrap();
        let pfn = 0xffff_0000_0000_0000 | slot << 39;
        Layout { nt, next_image: 0, nonpaged, paged, ptes, own, pfn }
    }

    pub fn image(&mut self, size: u64, mix: u64) -> u64 {
        if self.next_image == 0 {
            self.next_image = self.nt + 0x140_0000 + (mix % 64) * 0x1_0000
        }
        let at = self.next_image;
        self.next_image = (at + size).next_multiple_of(0x1_0000) + (1 + mix % 11) * 0x1_0000;
        at
    }
}

#[derive(Clone, Keep)]
pub struct Image {
    pub name: Arc<str>,
    pub path: Arc<str>,
    pub base: u64,
    pub size: u64,
    pub node: Option<Id>,
    pub known: pdb::Known,
    pub entry: u64,
    pub mapped: bool,
    pub connected: bool,
    pub driver: u64,
    pub start: u32,
    pub pdata: (u32, u32),
    pub exports: Arc<Exports>,
}

const EXCEPTION: usize = 3;
#[derive(Clone, Default, Keep)]
pub struct Exports {
    pub by: BTreeMap<Box<str>, u32>,
    pub ordinals: BTreeMap<u32, u32>,
    pub forward: BTreeMap<Box<str>, Box<str>>,
}

impl Exports {
    pub fn of(pe: &Pe, d: &[u8]) -> Exports {
        let mut x = Exports::default();
        for e in pe.exports(d) {
            match (e.forward, e.name) {
                (Some(f), Some(n)) => drop(x.forward.insert(n.into(), f.into())),
                (Some(f), None) => drop(x.forward.insert(format!("#{}", e.ordinal).into(), f.into())),
                (None, n) => {
                    x.ordinals.insert(e.ordinal, e.rva);
                    n.map(|n| x.by.insert(n.into(), e.rva));
                }
            }
        }
        x
    }
}

#[derive(Clone, Default, Keep)]
pub struct Spans(Vec<(u32, u32)>);
impl Spans {
    pub fn all(len: u32) -> Spans {
        Spans(vec![(0, len)])
    }

    pub fn add(&mut self, from: u32, to: u32) {
        if self.has(from, to) || from >= to {
            return;
        }
        let i = self.0.partition_point(|s| s.1 < from);
        let j = self.0.partition_point(|s| s.0 <= to);
        let new = self.0[i..j].iter().fold((from, to), |n, s| (n.0.min(s.0), n.1.max(s.1)));
        self.0.splice(i..j, [new]);
    }

    pub fn has(&self, from: u32, to: u32) -> bool {
        let i = self.0.partition_point(|s| s.1 <= from);
        self.0.get(i).is_some_and(|s| s.0 <= from && to <= s.1)
    }

    pub fn gap(&self, from: u32, to: u32) -> Option<u32> {
        let i = self.0.partition_point(|s| s.1 <= from);
        let at = self.0.get(i).filter(|s| s.0 <= from).map_or(from, |s| s.1);
        (at < to).then_some(at)
    }
}

#[derive(Clone, Keep)]
pub struct Veil {
    pub len: u32,
    pub of: Arc<str>,
    pub whose: Arc<str>,
    pub set: Arc<Spans>,
}

#[derive(Clone, Copy, Debug, Keep)]
pub struct Piece {
    pub size: u64,
    pub tag: u32,
    pub paged: bool,
    pub big: bool,
}

const SIZES: usize = 256;
#[derive(Clone, Keep)]
pub struct Pool {
    pub pieces: BTreeMap<u64, Piece>,
    free: [Vec<Vec<u64>>; 2],
    rest: [(u64, u64); 2],
    pub bytes: u64,
}

impl Default for Pool {
    fn default() -> Self {
        Pool { pieces: BTreeMap::new(), free: [vec![vec![]; SIZES], vec![vec![]; SIZES]], rest: [(0, 0); 2], bytes: 0 }
    }
}

const MOST_POOL: u64 = 1 << 30;
const MOST_PIECES: usize = 1_000_000;

impl Windows {
    pub fn take_area(
        &mut self,
        m: &mut Machine,
        which: fn(&mut Layout) -> &mut [u64; 2],
        len: u64,
        prot: u8,
        gap: u64,
    ) -> Option<u64> {
        if len > AREA || gap > AREA {
            return None;
        }
        let len = len.next_multiple_of(PAGE);
        let l = Arc::make_mut(&mut self.k().layout);
        let a = which(l);
        let end = a[0] + AREA;
        let at = a[1];
        if at.checked_add(len + gap)? <= end {
            a[1] = at + len + gap;
            m.cpu.map(at, len, prot, Back::Zero, 0, 0, at);
            return Some(at);
        }
        let at = m.cpu.mem.find_free(a[0], end, len + gap, PAGE)?;
        m.cpu.map(at, len, prot, Back::Zero, 0, 0, at);
        Some(at)
    }

    pub fn new_stack(&mut self, m: &mut Machine, len: u64) -> Option<(u64, u64)> {
        let at = self.take_area(m, |l| &mut l.ptes, len, R | W, 2 * PAGE)?;
        Some((at, at + len))
    }

    pub fn pool(&mut self, m: &mut Machine, size: u64, tag: u32, paged: bool, zero: bool) -> Option<u64> {
        let kind = paged as usize;
        {
            let p = &self.ke().pool;
            if p.bytes.checked_add(size)? > MOST_POOL || p.pieces.len() >= MOST_PIECES || size > m.room() {
                return None;
            }
        }
        let size = size.max(1);
        let area: fn(&mut Layout) -> &mut [u64; 2] = if paged { |l| &mut l.paged } else { |l| &mut l.nonpaged };
        // anything larger than a page minus the headers gets pages of its own
        if size > 0xfe0 {
            let at = self.take_area(m, area, size, R | W, 0)?;
            let p = Arc::make_mut(&mut self.k().pool);
            p.bytes += size;
            p.pieces.insert(at, Piece { size, tag, paged, big: true });
            return Some(at);
        }
        let class = (size + 16).div_ceil(16) as usize;
        let old = Arc::make_mut(&mut self.k().pool).free[kind].get_mut(class).and_then(|f| f.pop());
        let at = match old {
            Some(at) => at,
            None => {
                let need = class as u64 * 16;
                let (from, left) = self.ke().pool.rest[kind];
                let (from, left) =
                    if left >= need { (from, left) } else { (self.take_area(m, area, 0x1_0000, R | W, 0)?, 0x1_0000) };
                let cross = PAGE - from % PAGE;
                let (from, left) = if cross < need { (from + cross, left.saturating_sub(cross)) } else { (from, left) };
                let (from, left) =
                    if left < need { (self.take_area(m, area, 0x1_0000, R | W, 0)?, 0x1_0000) } else { (from, left) };
                Arc::make_mut(&mut self.k().pool).rest[kind] = (from + need, left - need);
                from + 16
            }
        };
        let p = Arc::make_mut(&mut self.k().pool);
        p.bytes += size;
        p.pieces.insert(at, Piece { size, tag, paged, big: false });
        // `POOL_HEADER`: sizes in units of 16 bytes, type, tag
        let head = Bytes::new().u8(0).u8(0).u8(class as u8).u8(if paged { 3 } else { 2 }).u32(tag).u64(0).0;
        m.cpu.poke(at - 16, &head);
        if zero {
            m.cpu.poke(at, &vec![0; size as usize]);
        }
        Some(at)
    }

    pub fn code_pool(&mut self, m: &mut Machine, size: u64, tag: u32) -> Option<u64> {
        let p = &self.ke().pool;
        if p.bytes.checked_add(size)? > MOST_POOL || p.pieces.len() >= MOST_PIECES || size > m.room() {
            return None;
        }
        let size = size.max(1);
        let head = if size > 0xfe0 { 0 } else { 16 };
        let at = self.take_area(m, |l| &mut l.nonpaged, size + head, R | W | X, 0)? + head;
        if head != 0 {
            m.cpu.poke(at - 16, &Bytes::new().u8(0).u8(0).u8((size + 16).div_ceil(16) as u8).u8(2).u32(tag).u64(0).0);
        }
        let p = Arc::make_mut(&mut self.k().pool);
        p.bytes += size;
        p.pieces.insert(at, Piece { size, tag, paged: false, big: true });
        Some(at)
    }

    pub fn piece_of(&self, at: u64) -> Option<(u64, Piece)> {
        let (a, p) = self.ke().pool.pieces.range(..=at).next_back()?;
        (at < a + p.size).then_some((*a, *p))
    }

    pub fn free_pool(&mut self, m: &mut Machine, at: u64) -> Option<Piece> {
        let p = Arc::make_mut(&mut self.k().pool);
        let x = p.pieces.remove(&at)?;
        p.bytes -= x.size;
        if x.tag == mm::CONTIGUOUS && x.big {
            for i in 0..x.size.div_ceil(PAGE) {
                let key = self.page_key(m, (at >> 12) + i);
                let k = self.k();
                if let Some(f) = Arc::make_mut(&mut k.frames).remove(&key) {
                    Arc::make_mut(&mut k.owners).remove(&f);
                }
            }
        }
        let p = Arc::make_mut(&mut self.k().pool);
        if x.big {
            let from = at & !(PAGE - 1);
            m.cpu.unmap(from, (at - from + x.size).next_multiple_of(PAGE))
        } else {
            let class = (x.size + 16).div_ceil(16) as usize;
            p.free[x.paged as usize][class].push(at)
        }
        Some(x)
    }

    pub fn new_struct(&mut self, m: &mut Machine, of: &str, whose: &str, head: u32) -> u64 {
        let size = self.ke().nt.facts.as_ref().and_then(|f| f.size(of)).unwrap_or(0x1000).max(16);
        self.new_veil(m, of, whose, size, head)
    }

    pub fn new_veil(&mut self, m: &mut Machine, of: &str, whose: &str, size: u32, head: u32) -> u64 {
        const STEP: u64 = 0x10_0000;
        let len = (head as u64 + size as u64).next_multiple_of(16) + 0x40;
        if let Some(at) = self.k().misc.spare_veils.get_mut(&(size, head)).and_then(|l| l.pop()) {
            m.cpu.poke(at - head as u64, &vec![0; (head + size) as usize]);
            self.name_veil(at, of, whose, size, head);
            return at;
        }
        let l = Arc::make_mut(&mut self.k().layout);
        let (from, at) = (l.own[0], l.own[1]);
        l.own[1] = at + len;
        let end = (from + STEP).max((at + len).next_multiple_of(STEP));
        let mut to = at & !(STEP - 1);
        while to < end {
            if m.cpu.mem.region(to).is_none() {
                let o = m.cpu.mem.new_object(STEP, None);
                m.cpu.map(to, STEP, R | W, Back::Veil(o), 0, 0, to)
            }
            to += STEP
        }
        let at = at + 0x20 + head as u64;
        let at = at.next_multiple_of(16);
        self.name_veil(at, of, whose, size, head);
        at
    }

    pub fn free_veil(&mut self, at: u64) {
        let head = ob::HEAD;
        let v = Arc::make_mut(&mut self.k().veils);
        let head = if v.get(&(at - head)).is_some_and(|v| &*v.of == "_OBJECT_HEADER") { head as u32 } else { 0 };
        if let Some(x) = v.remove(&at) {
            if head > 0 {
                v.remove(&(at - head as u64));
            }
            self.k().misc.spare_veils.entry((x.len, head)).or_default().push(at)
        }
    }

    pub fn name_veil(&mut self, at: u64, of: &str, whose: &str, size: u32, head: u32) {
        if head > 0 {
            let v = Veil { len: head, of: "_OBJECT_HEADER".into(), whose: whose.into(), set: Default::default() };
            Arc::make_mut(&mut self.k().veils).insert(at - head as u64, v);
        }
        let v = Veil { len: size, of: of.into(), whose: whose.into(), set: Default::default() };
        Arc::make_mut(&mut self.k().veils).insert(at, v);
    }

    pub fn veil_of(&self, at: u64) -> Option<(u64, &Veil)> {
        let (a, v) = self.ke().veils.range(..=at).next_back()?;
        (at < a + v.len as u64).then_some((*a, v))
    }

    pub fn put(&mut self, m: &mut Machine, at: u64, b: &[u8]) {
        m.cpu.poke(at, b);
        self.known_at(at, b.len() as u32)
    }

    pub fn known_at(&mut self, at: u64, len: u32) {
        if let Some(a) =
            self.veil_of(at).filter(|v| !v.1.set.has((at - v.0) as u32, (at - v.0) as u32 + len)).map(|v| v.0)
        {
            let v = Arc::make_mut(&mut self.k().veils).get_mut(&a).unwrap();
            let from = (at - a) as u32;
            let to = (from + len).min(v.len);
            Arc::make_mut(&mut v.set).add(from, to)
        }
    }

    pub fn put64(&mut self, m: &mut Machine, at: u64, v: u64) {
        self.put(m, at, &v.to_le_bytes())
    }

    pub fn put32(&mut self, m: &mut Machine, at: u64, v: u32) {
        self.put(m, at, &v.to_le_bytes())
    }

    pub fn put_list(&mut self, m: &mut Machine, head: u64, entries: &[u64]) {
        let ring: Vec<u64> = std::iter::once(head).chain(entries.iter().copied()).collect();
        for (i, at) in ring.iter().enumerate() {
            let (next, last) = (ring[(i + 1) % ring.len()], ring[(i + ring.len() - 1) % ring.len()]);
            self.put64(m, *at, next);
            self.put64(m, *at + 8, last)
        }
    }

    pub fn off(&self, of: &str, way: &str) -> Option<pdb::Field> {
        self.ke().nt.facts.as_ref()?.field(of, way)
    }

    pub fn set(&mut self, m: &mut Machine, at: u64, of: &str, way: &str, v: u64) {
        let Some(f) = self.off(of, way) else { return };
        let n = (f.size as usize).min(8);
        if f.bits.1 > 0 {
            let (shift, mask) = (f.bits.0, (1u64 << f.bits.1.min(63)) - 1);
            let old = peek_n(m, at + f.at as u64, n);
            let new = old & !(mask << shift) | (v & mask) << shift;
            return self.put(m, at + f.at as u64, &new.to_le_bytes()[..n]);
        }
        self.put(m, at + f.at as u64, &v.to_le_bytes()[..n])
    }

    pub fn kget(&self, m: &Machine, at: u64, of: &str, way: &str) -> Option<u64> {
        let f = self.off(of, way)?;
        let v = peek_n(m, at + f.at as u64, (f.size as usize).min(8));
        Some(if f.bits.1 > 0 { v >> f.bits.0 & ((1 << f.bits.1.min(63)) - 1) } else { v })
    }

    pub fn at(&self, at: u64, of: &str, way: &str) -> u64 {
        self.off(of, way).map_or(0, |f| at + f.at as u64)
    }

    pub fn put_text(&mut self, m: &mut Machine, at: u64, t: &str) {
        let b = to_wide(t);
        let to = self.pool(m, b.len() as u64 + 2, tag(b"Io  "), true, true).unwrap_or(0);
        m.cpu.poke(to, &b);
        let s = Bytes::new().u16(b.len() as u16).u16((b.len() as u16).saturating_add(2)).u32(0).u64(to).0;
        self.put(m, at, &s)
    }

    pub fn text_at(&mut self, m: &mut Machine, at: u64, to: u64, b: &[u8]) {
        let n = b.len().min(0xfffc);
        m.cpu.poke(to, &b[..n]);
        self.put(m, at, &Bytes::new().u16(n as u16).u16(n as u16 + 2).u32(0).u64(to).0)
    }

    pub fn symbol(&self, name: &str) -> Option<u64> {
        let nt = self.ke().images.first()?;
        let rva = nt.exports.by.get(name).copied().or_else(|| nt.known.facts.as_ref()?.rva(name))?;
        Some(nt.base + rva as u64)
    }

    pub fn var(&mut self, m: &mut Machine, name: &str, b: &[u8]) -> bool {
        match self.symbol(name) {
            Some(at) => {
                self.put(m, at, b);
                true
            }
            None => false,
        }
    }

    pub fn var64(&mut self, m: &mut Machine, name: &str, v: u64) -> bool {
        self.var(m, name, &v.to_le_bytes())
    }

    pub fn image_at(&self, at: u64) -> Option<&Image> {
        self.ke().images.iter().find(|i| at >= i.base && at < i.base + i.size)
    }

    pub fn image_named(&self, name: &str) -> Option<&Image> {
        self.ke().images.iter().find(|i| i.name.eq_ignore_ascii_case(name))
    }

    pub fn place_name(&self, at: u64) -> String {
        let Some(i) = self.image_at(at) else { return format!("{at:#x}") };
        let rva = (at - i.base) as u32;
        let short = i.name.split('.').next().unwrap_or("");
        let short = if short.eq_ignore_ascii_case("ntoskrnl") { "nt" } else { short };
        let near = match &i.known.facts {
            Some(f) => f.near(rva).map(|(n, d)| (n.to_string(), d)),
            None => {
                i.exports.by.iter().filter(|x| *x.1 <= rva).max_by_key(|x| *x.1).map(|(n, a)| (n.to_string(), rva - a))
            }
        };
        match near {
            Some((n, 0)) => format!("{short}!{n}"),
            Some((n, d)) if d < 0x4000 => format!("{short}!{n}+{d:#x}"),
            _ => format!("{}+{rva:#x}", i.name),
        }
    }

    pub fn kernel_file(&self, m: &Machine, name: &str) -> Option<(Id, String)> {
        let files = &m.sys.world.files;
        ["System32/drivers", "System32"].iter().find_map(|d| {
            let id = files.find(&format!("/C:/Windows/{d}/{name}"))?;
            files.get(id)?.data()?;
            Some((id, format!(r"\SystemRoot\{}\{name}", d.replace('/', "\\"))))
        })
    }

    pub fn map_kernel(&mut self, m: &mut Machine, node: Id, path: &str, base: u64, veiled: bool) -> Result<usize, Out> {
        let d = m.file_whole(node).ok_or(Out::St(st::INVALID_FILE_FOR_SECTION))?;
        let pe = Pe::read(&d).map_err(|_| Out::St(st::INVALID_IMAGE_FORMAT))?;
        if pe.bits != 64 {
            return Err(Out::St(st::INVALID_IMAGE_FORMAT));
        }
        let span = pe.span() as u64;
        let mut bytes = pe.image(&d, m.room()).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        let mix = pe.time as u64 ^ pe.size as u64 >> 12;
        let base = if base != 0 { base } else { Arc::make_mut(&mut self.k().layout).image(span, mix) };
        if !pe.relocate(&mut bytes, base) || !m.keep(bytes.takes(), || self.keeps()) {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        let takes = bytes.takes();
        self.k().misc.images_take.insert(base, takes);
        let file = bytes.file();
        let mut parts = vec![(0u32, pe.header_size.max(1).next_multiple_of(pe::PAGE).min(pe.span()), R, false)];
        if pe.flat() {
            parts = vec![(0, pe.span(), R | W | X, false)]
        }
        for s in pe.sections.iter().filter(|_| !pe.flat()) {
            let prot =
                R | if s.flags & pe::S_WRITE != 0 { W } else { 0 } | if s.flags & pe::S_EXEC != 0 { X } else { 0 };
            parts.push((s.rva, s.span(), prot, s.flags & pe::S_WRITE != 0))
        }
        for (rva, len, prot, data) in parts {
            let at = base + rva as u64;
            let len = len.min(pe.span().saturating_sub(rva)) as u64;
            if len == 0 {
                continue;
            }
            if !(veiled && data) {
                m.cpu.map(at, len, prot, Back::File(file.clone()), rva as u64, 0, base);
                continue;
            }
            let o = m.cpu.mem.new_object(pe.span() as u64, Some(file.clone()));
            m.cpu.map(at, len, prot & !X, Back::Veil(o), rva as u64, 0, base);
            let v = Veil { len: len as u32, of: "".into(), whose: "".into(), set: Default::default() };
            Arc::make_mut(&mut self.k().veils).insert(at, v);
        }
        let name = path.rsplit('\\').next().unwrap_or(path);
        let i = Image {
            name: name.into(),
            path: path.into(),
            base,
            size: span,
            node: Some(node),
            known: pdb::Known::of(&pe, &d),
            entry: 0,
            mapped: true,
            connected: false,
            driver: 0,
            start: pe.entry,
            pdata: (pe.dirs[EXCEPTION].rva, pe.dirs[EXCEPTION].size),
            exports: Arc::new(Exports::of(&pe, &d)),
        };
        // the loader generates a new security cookie at every start
        let conf = pe.slice(&d, pe.dirs[pe::LOAD_CONFIG].rva);
        if let Some(at) =
            pe::u64_at(conf, 0x58).and_then(|c| c.checked_sub(pe.base)).filter(|c| *c != 0 && c + 8 <= span)
        {
            if peek_n(m, base + at, 8) == 0x2b99_2ddf_a232 {
                let v = (m.cpu.random() & 0xffff_ffff_ffff) | 0x10_0000;
                self.put(m, base + at, &v.to_le_bytes())
            }
        }
        m.event(What::Module { name: name.into(), base, size: span });
        let nt = self.device_path_of(m, node);
        if let Ok(sect) = self.image_section(m, node, &nt) {
            if let Some(p) = self.procs.get_mut(&SYSTEM) {
                Arc::make_mut(&mut p.views).insert(base, View { size: span, sect, path: Some(nt.as_str().into()) });
            }
        }
        let images = Arc::make_mut(&mut self.k().images);
        images.push(i);
        Ok(images.len() - 1)
    }

    pub fn export_of(&self, dll: &str, name: &str, depth: u32) -> Option<u64> {
        let i = self.image_named(dll)?;
        if let Some(f) = i.exports.forward.get(name) {
            let (d, n) = f.rsplit_once('.')?;
            let d = if d.contains('.') {
                d.to_string()
            } else {
                ["exe", "sys", "dll"].iter().map(|e| format!("{d}.{e}")).find(|n| self.image_named(n).is_some())?
            };
            return if depth < 8 { self.export_of(&d, n, depth + 1) } else { None };
        }
        let rva = match name.strip_prefix('#') {
            Some(o) => i.exports.ordinals.get(&o.parse().ok()?)?,
            None => i.exports.by.get(name)?,
        };
        Some(i.base + *rva as u64)
    }

    pub fn list_image(&mut self, m: &mut Machine, i: usize) {
        const T: &str = "_KLDR_DATA_TABLE_ENTRY";
        let x = self.ke().images[i].clone();
        // the symbols only describe the first part. It is followed by a tree node and a lock, which
        // `MiLockLoaderEntry` takes at 0xe8
        const WHOLE: u32 = 0x200;
        let public = self.ke().nt.facts.as_ref().and_then(|f| f.size(T)).unwrap_or(0xa0).min(WHOLE);
        let at = self.new_veil(m, T, &format!("for {}", x.name), WHOLE, 0);
        self.put(m, at + public as u64, &vec![0; (WHOLE - public) as usize]);
        for (f, v) in [
            ("DllBase", x.base),
            ("EntryPoint", x.base + x.start as u64),
            ("SizeOfImage", x.size),
            ("Flags", 0x4900_4000 | if x.driver != 0 { 0x1000_0000 } else { 0 }),
            ("LoadCount", 1),
            ("ExceptionTable", 0),
            ("ExceptionTableSize", 0),
            ("GpValue", 0),
            ("NonPagedDebugInfo", 0),
            ("SectionPointer", 0),
            ("LoadedImports", u64::MAX - 1),
            ("Spare", 0),
            ("SizeOfImageNotRounded", x.size),
            ("CoverageSectionSize", 0),
            ("CoverageSection", 0),
        ] {
            self.set(m, at, T, f, v)
        }
        if let Some((pe, d)) = x.node.and_then(|n| m.file_whole(n)).and_then(|d| Some((Pe::read(&d).ok()?, d))) {
            let dir = pe.dirs[pe::EXCEPTION];
            self.set(m, at, T, "CheckSum", pe.checksum as u64);
            self.set(m, at, T, "TimeDateStamp", pe.time as u64);
            if dir.rva != 0 && !pe.slice(&d, dir.rva).is_empty() {
                self.set(m, at, T, "ExceptionTable", x.base + dir.rva as u64);
                self.set(m, at, T, "ExceptionTableSize", dir.size as u64)
            }
            // 12 is `SE_SIGNING_LEVEL_WINDOWS`
            let own = x.path.starts_with(r"\SystemRoot");
            if let Some(f) = self.off(T, "SignatureLevel") {
                let n = peek_n(m, at + f.at as u64, f.size as usize);
                self.put(m, at + f.at as u64, &n.to_le_bytes()[..f.size as usize]);
                self.set(m, at, T, "SignatureLevel", if own { 12 } else { 8 });
                self.set(m, at, T, "SignatureType", 1)
            }
        }
        let (full, base) = (self.at(at, T, "FullDllName"), self.at(at, T, "BaseDllName"));
        self.put_text(m, full, &x.path);
        self.put_text(m, base, &x.name);
        let images = Arc::make_mut(&mut self.k().images);
        images[i].entry = at;
        self.relist(m)
    }

    pub fn relist(&mut self, m: &mut Machine) {
        let Some(head) = self.symbol("PsLoadedModuleList") else { return };
        let all: Vec<u64> = self.ke().images.iter().map(|i| i.entry).filter(|e| *e != 0).collect();
        self.put_list(m, head, &all);
        // `PsInvertedFunctionTable`: the kernel first, the others sorted by address
        let Some(at) = self.symbol("PsInvertedFunctionTable") else { return };
        let mut l: Vec<_> = self.ke().images.iter().map(|i| (i.base, i.size as u32, i.pdata)).collect();
        if let Some(l) = l.get_mut(1..) {
            l.sort()
        }
        l.truncate(512);
        let head = Bytes::new().u32(l.len() as u32).u32(512).u32(0).u32(0);
        let b = l.iter().fold(head, |b, (base, size, p)| b.u64(base + p.0 as u64).u64(*base).u32(*size).u32(p.1));
        self.put(m, at, &b.0)
    }

    pub fn show_image(&mut self, m: &mut Machine, at: u64) -> bool {
        let Some(i) = self.ke().images.iter().position(|i| !i.mapped && at >= i.base && at < i.base + i.size) else {
            return false;
        };
        let x = self.ke().images[i].clone();
        let Some((node, _)) = self.kernel_file(m, &x.name) else { return false };
        if self.map_kernel(m, node, &x.path, x.base, false).is_err() {
            return false;
        }
        let images = Arc::make_mut(&mut self.k().images);
        let new = images.pop().unwrap();
        images[i] = Image { entry: x.entry, driver: x.driver, name: x.name, ..new };
        true
    }

    pub fn space(&self, m: &Machine) -> u32 {
        self.ke().misc.seen_as.unwrap_or(m.thread().space)
    }

    pub fn as_space<T>(&mut self, m: &mut Machine, pid: u32, f: impl FnOnce(&mut Self, &mut Machine) -> T) -> T {
        let old = self.k().misc.seen_as.replace(pid);
        let r = self.inside(m, pid, f);
        self.k().misc.seen_as = old;
        r
    }

    pub fn frame_of(&mut self, m: &Machine, at: u64) -> Option<u64> {
        const MOST: usize = 1 << 20;
        let r = m.cpu.mem.region(at)?;
        if r.prot & RESERVED != 0 || matches!(r.back, Back::Device(_)) {
            return None;
        }
        let key = self.page_key(m, at >> 12);
        if let Some(f) = self.ke().frames.get(&key) {
            return Some(*f);
        }
        let raw = self.ke().misc.raw;
        if key.0 == u32::MAX && raw != 0 && mm::object_of(key.1).0 == raw {
            return Some(mm::object_of(key.1).1);
        }
        if self.ke().misc.frames_full > 0 {
            self.k().misc.frames_full -= 1;
            return None;
        }
        if self.ke().owners.len() >= MOST {
            let gone: Vec<(u64, (u32, u64))> = self
                .ke()
                .owners
                .iter()
                .filter(|(_, o)| o.0 == 0 && m.cpu.mem.region(o.1 << 12).is_none())
                .map(|(f, o)| (*f, *o))
                .collect();
            let k = self.k();
            for (f, o) in gone {
                Arc::make_mut(&mut k.owners).remove(&f);
                Arc::make_mut(&mut k.frames).remove(&o);
            }
            if k.owners.len() >= MOST / 16 * 15 {
                k.misc.frames_full = 1 << 16;
                return None;
            }
        }
        let k = self.k();
        let n = k.frames.len() as u64;
        let all = mm::upper_pages() - mm::IN_ONE_PIECE;
        let mut f = mm::UPPER + (n * 2_654_435 + (k.layout.nt >> 24) % 9973) % all;
        while k.owners.contains_key(&f) {
            f = mm::UPPER + (f - mm::UPPER + 1) % all
        }
        self.give_frame(key, f, at >> 12);
        Some(f)
    }

    fn page_key(&self, m: &Machine, vpn: u64) -> (u32, u64) {
        match m.cpu.mem.key(vpn) {
            k if k & pretend_core::mem::SHARED_KEY != 0 => (u32::MAX, k),
            k => (if vpn >> 51 != 0 { 0 } else { self.space(m) }, k),
        }
    }

    pub fn give_frame(&mut self, key: (u32, u64), f: u64, vpn: u64) {
        let k = self.k();
        Arc::make_mut(&mut k.frames).insert(key, f);
        Arc::make_mut(&mut k.owners).insert(f, if key.0 == u32::MAX { key } else { (key.0, vpn) });
        if key.0 == u32::MAX {
            Arc::make_mut(&mut k.misc.first_at).entry(f).or_insert(vpn);
        }
    }
}

pub fn peek_n(m: &Machine, at: u64, n: usize) -> u64 {
    let mut b = [0; 8];
    m.cpu.peek(at, &mut b[..n.min(8)]);
    u64::from_le_bytes(b)
}

pub const fn tag(t: &[u8; 4]) -> u32 {
    u32::from_le_bytes(*t)
}

pub fn tag_text(t: u32) -> String {
    t.to_le_bytes().iter().map(|b| if (0x20..0x7f).contains(b) { *b as char } else { '.' }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_grow_together() {
        let mut s = Spans::default();
        s.add(8, 16);
        s.add(0, 4);
        assert!(s.has(8, 12) && !s.has(4, 8) && !s.has(0, 9));
        assert_eq!((s.gap(0, 16), s.gap(8, 16), s.gap(12, 20), s.gap(5, 6)), (Some(4), None, Some(16), Some(5)));
        s.add(4, 8);
        assert_eq!(s.0, [(0, 16)]);
        s.add(20, 30);
        s.add(10, 25);
        assert_eq!((s.0.clone(), s.has(0, 30), s.gap(0, 31)), (vec![(0, 30)], true, Some(30)))
    }

    #[test]
    fn places_differ_by_chance() {
        let (a, b) = (Layout::new(0), Layout::new(7));
        assert_ne!((a.nt, a.paged), (b.nt, b.paged));
        for l in [a, b] {
            let all = [l.nonpaged[0], l.paged[0], l.ptes[0], l.own[0], l.nt];
            assert!(all.iter().all(|x| x >> 47 == 0x1ffff && x % 0x20_0000 == 0));
            assert!((0..5).all(|i| (0..i).all(|j| all[i] >> 39 != all[j] >> 39)))
        }
    }
}
