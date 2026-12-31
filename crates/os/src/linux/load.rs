//! Loads a program the way the kernel does: segments, dynamic loader, stack, start values.

use super::err::*;
use super::order::Order;
use super::path::Who;
use super::{abi::slot, new_proc, Abi, Linux, Module, Src, Task};
use crate::elf::{Elf, PT_GNU_STACK};
use crate::event::What;
use crate::machine::{Machine, Os};
use crate::vfs::{Id, Kind, ROOT};
use crate::world::{World, TSC_PER_NS};
use pretend_core::arch::Arch;
use pretend_core::mem::{Back, Mem, PAGE, R, W, X};
use pretend_core::Regs;
use std::sync::Arc;

pub const TAG_STACK: u32 = 1;
pub const TAG_HEAP: u32 = 2;
pub const TAG_FILE: u32 = 3;
pub const TAG_SYSTEM: u32 = 4;
pub const FIRST: u32 = 4242;

const STACK_START: u64 = 132 << 10;

#[derive(Clone, Default)]
pub struct Start {
    pub path: String,
    pub args: Vec<Vec<u8>>,
    pub env: Vec<Vec<u8>>,
    pub cwd: String,
}

#[derive(Debug)]
pub struct Bad(pub i32, pub String);
fn bad<T>(e: i32, text: impl Into<String>) -> Result<T, Bad> {
    Err(Bad(e, text.into()))
}

/// `home` is the processor of the machine, which the first program decides. Programs for x86 run
/// next to all others, as with `binfmt_misc`.
fn parse(d: Arc<Vec<u8>>, home: Option<&Abi>) -> Result<(Elf, &'static Abi), Bad> {
    let e = Elf::parse(d).map_err(|t| Bad(ENOEXEC, t))?;
    let kind = || e.processor().map_or_else(|t| t, String::from);
    let Some(abi) = Abi::of_elf(&e) else {
        return bad(
            ENOEXEC,
            format!(
                "this is a Linux program for {}, of which only the code can run: pretend open FILE --os none",
                kind()
            ),
        );
    };
    match home {
        Some(home) if !abi.is_x86() && !abi.fits(home) => {
            bad(ENOEXEC, format!("it is for {}, but the emulated machine has another processor", kind()))
        }
        _ => Ok((e, abi)),
    }
}

fn prot(flags: u32) -> u8 {
    (if flags & 4 != 0 { R } else { 0 }) | (if flags & 2 != 0 { W } else { 0 }) | (if flags & 1 != 0 { X } else { 0 })
}

fn map(m: &mut Mem, e: &Elf, base: u64, node: Id, limit: u64) -> Result<u64, Bad> {
    let Some((lo, hi)) = e.span() else { return bad(ENOEXEC, "the ELF file has no loadable segments") };
    let tag = TAG_FILE | (node as u32) << 4;
    let bias = if e.kind == 3 { base.wrapping_sub(lo) } else { 0 };
    if lo.wrapping_add(bias) < 4096 || hi.wrapping_add(bias) > limit || hi - lo > 2 << 30 {
        return bad(EINVAL, "the ELF file requests an address that no program can have");
    }
    for s in e.loads() {
        let start = s.addr.wrapping_add(bias);
        let (at, skew) = (start & !4095, s.addr & 4095);
        if (s.off & 4095) != skew {
            return bad(EINVAL, "a segment of the ELF file is not aligned");
        }
        let p = prot(s.flags);
        let file_end = start + s.file.min(s.mem);
        let mem_end = start + s.mem;
        let file_pages = file_end.div_ceil(PAGE) * PAGE;
        if s.file > 0 {
            m.map(at, file_pages - at, p, Back::File(e.data.clone().into()), s.off - skew, tag, at);
        }
        if mem_end > file_end || s.file == 0 {
            if s.file > 0 && file_end % PAGE != 0 {
                let n = (PAGE - file_end % PAGE) as usize;
                if let Ok(h) = m.page_w(file_end / PAGE, true) {
                    unsafe { std::ptr::write_bytes(h.add((file_end % PAGE) as usize), 0, n) }
                }
            }
            let from = if s.file > 0 { file_pages } else { at };
            let end = mem_end.div_ceil(PAGE) * PAGE;
            if end > from {
                m.map(from, end - from, p, Back::Zero, 0, 0, from)
            }
        }
    }
    Ok(bias)
}

fn lined_up(e: &Elf, at: u64) -> u64 {
    let align = e.loads().map(|s| s.align).filter(|a| a.is_power_of_two()).max().unwrap_or(PAGE);
    at & !(align.clamp(PAGE, 1 << 30) - 1)
}

pub struct Loaded {
    pub mem: Mem,
    pub regs: Regs,
    pub feat: u64,
    pub descriptors: bool,
    pub modules: Vec<Module>,
    pub brk: u64,
    pub top: u64,
    pub stack: u64,
    pub bits: u32,
    pub node: Id,
    pub args: Vec<Vec<u8>>,
    pub arg_at: [u64; 4],
    pub auxv: Vec<u8>,
    pub ids: (Option<u32>, Option<u32>),
}

/// Processor features a program receives at start: EDX of `cpuid` leaf 1, and FSGSBASE.
pub fn hwcap(model: Option<&str>) -> Option<[u64; 2]> {
    let m = pretend_core::model::find(model?)?;
    let mut c = pretend_core::cpu::Cpu::new(Mem::new());
    c.become_model(m.name);
    Some([pretend_core::model::cpuid(&c, 1, 0)[3] as u64, (m.can(pretend_core::model::Has::Fsgsbase) as u64) << 1])
}

pub struct By {
    pub who: Who,
    pub uid: [u32; 4],
    pub gid: [u32; 4],
    pub plain: bool,
    pub random: [u8; 16],
    pub home: Option<&'static Abi>,
    pub hwcap: Option<[u64; 2]>,
}

fn runnable(sys: &mut Machine, id: Id, who: &Who, path: &str) -> Result<Arc<Vec<u8>>, Bad> {
    let Some(n) = sys.sys.world.files.get(id) else { return bad(ENOENT, format!("there is no file {path}")) };
    match &n.kind {
        Kind::File(_) if who.may(n, 1) => sys.file_whole(id).ok_or(Bad(ENOMEM, format!("{path} is too large"))),
        Kind::File(_) => bad(EACCES, format!("{path} is not executable")),
        _ => bad(EACCES, format!("{path} is not a program")),
    }
}

pub fn image(sys: &mut Machine, cwd: Id, file: Id, st: &Start, by: &By) -> Result<Loaded, Bad> {
    let (mut path, mut args, mut f) = (st.path.clone(), st.args.clone(), file);
    for _ in 0..5 {
        let data = runnable(sys, f, &by.who, &path)?;
        if !data.starts_with(b"#!") {
            return elf(sys, f, data, &path, args, st, by);
        }
        let line = data[2..].split(|c| *c == b'\n').next().unwrap_or(&[]);
        let line = String::from_utf8_lossy(&line[..line.len().min(253)]).trim().to_string();
        if line.is_empty() {
            return bad(ENOEXEC, "the script names no interpreter");
        }
        let (prog, arg) = line.split_once([' ', '\t']).map_or((line.as_str(), None), |(p, a)| (p, Some(a.trim())));
        let mut v = vec![prog.as_bytes().to_vec()];
        v.extend(arg.filter(|a| !a.is_empty()).map(|a| a.as_bytes().to_vec()));
        v.push(path.as_bytes().to_vec());
        v.extend(args.into_iter().skip(1));
        args = v;
        path = prog.to_string();
        f = match sys.sys.world.files.walk(cwd, path.as_bytes(), true).ok().and_then(|f| f.id) {
            Some(f) => f,
            None => return bad(ENOENT, format!("there is no file {path}")),
        }
    }
    bad(ELOOP, "too many scripts start each other")
}

fn elf(
    sys: &mut Machine,
    node: Id,
    data: Arc<Vec<u8>>,
    path: &str,
    args: Vec<Vec<u8>>,
    st: &Start,
    by: &By,
) -> Result<Loaded, Bad> {
    if !Elf::is_elf(&data) {
        return bad(ENOEXEC, format!("{path} is neither an ELF file nor a script"));
    }
    let (e, abi) = parse(data, by.home)?;
    let (wide, x86) = (e.bits == 64, abi.is_x86());
    let [end, mut top, pie] = abi.room;
    if e.kind != 2 && e.kind != 3 {
        return bad(ENOEXEC, "this ELF file is not a program (an object file or a core dump)");
    }
    let mut m = Mem::new();
    let bias = map(&mut m, &e, lined_up(&e, pie - (sys.sys.world.away << 16)), node, end)?;
    let (lo, hi) = e.span().unwrap();
    let full = sys.sys.world.files.path_of(node);
    let mut modules =
        vec![Module { path: full.as_str().into(), base: lo.wrapping_add(bias), size: hi - lo, bias, node }];
    for (at, b) in abi.pages() {
        m.map(at, PAGE, R | X, Back::File(b.into()), 0, TAG_SYSTEM, at);
        top = top.min(at)
    }
    let mut entry = e.entry.wrapping_add(bias);
    let (mut base, mut entry_bias) = (0, bias);
    if let Some(name) = e.interp() {
        let Some(id) = sys.sys.world.files.find(&name) else {
            return bad(ENOENT, format!("the program requires the loader {name}, which is missing. Provide a root folder with its libraries"));
        };
        let (i, its) = parse(runnable(sys, id, &by.who, &name)?, None).map_err(|b| Bad(ELIBBAD, b.1))?;
        if !std::ptr::eq(its, abi) {
            return bad(ELIBBAD, "the program and its loader do not match");
        }
        let Some((lo, hi)) = i.span().filter(|(lo, hi)| hi - lo < top / 2) else {
            return bad(ELIBBAD, "the loader has no loadable segments");
        };
        base = lined_up(&i, top - (hi - lo));
        let b = map(&mut m, &i, base, id, end)?;
        (entry, entry_bias) = (i.entry.wrapping_add(b), b);
        top = base;
        modules.push(Module {
            path: sys.sys.world.files.path_of(id).as_str().into(),
            base: lo.wrapping_add(b),
            size: hi - lo,
            bias: b,
            node: id,
        });
    }
    let kind = e.made_for().unwrap_or_else(|_| abi.kind());
    let descriptors = kind.arch == Arch::Ppc && wide && e.big && e.flags & 3 != 2;
    let mut data = 0;
    if descriptors {
        let mut b = [0; 16];
        m.peek(entry, &mut b);
        let (at, its) = (abi.order().u64(&b), abi.order().u64(&b[8..]));
        (entry, data) = (at.wrapping_add(entry_bias), its.wrapping_add(entry_bias))
    }
    let n = sys.sys.world.files.get(node).unwrap();
    let ids = (
        Some(n.uid).filter(|_| n.mode & 0o4000 != 0 && !by.plain),
        Some(n.gid).filter(|_| n.mode & 0o2010 == 0o2010 && !by.plain),
    );
    let (uid, gid) = ([by.uid[0], ids.0.unwrap_or(by.uid[1])], [by.gid[0], ids.1.unwrap_or(by.gid[1])]);
    let secure = uid[0] != uid[1] || gid[0] != gid[1];

    let exec = e.segments.iter().find(|s| s.kind == PT_GNU_STACK).is_none_or(|s| s.flags & 1 != 0);
    let size: u64 = args.iter().chain(&st.env).map(|a| a.len() as u64 + 9).sum::<u64>() + path.len() as u64;
    if size > 2 << 20 {
        return bad(E2BIG, "the arguments and environment are too long");
    }
    let room = STACK_START.max((size + (80 << 10)) & !4095);
    m.map(end - room, room, R | W | if exec { X } else { 0 }, Back::Zero, 0, TAG_STACK, end - room);
    let w = if wide { 8 } else { 4 };
    let mut poke = |at: u64, b: &[u8]| {
        for (a, n) in pretend_core::mem::split_pages(at, b.len()) {
            let from = (a - at) as usize;
            unsafe {
                let page = m.page_w(a / PAGE, true).expect("the stack was just mapped");
                std::ptr::copy_nonoverlapping(b[from..].as_ptr(), page.add((a % PAGE) as usize), n)
            }
        }
    };
    let exe_name = end - w - st.path.len() as u64 - 1;
    poke(exe_name, st.path.as_bytes());
    let hwcap = by.hwcap.filter(|_| abi.is_x86()).unwrap_or(abi.hwcap);
    let ph = e
        .loads()
        .find(|s| e.phoff >= s.off && e.phoff - s.off < s.file)
        .map_or(0, |s| (e.phoff - s.off).wrapping_add(s.addr));
    let mut regs = abi.start(&kind, entry);
    if descriptors {
        regs.write_slot(slot(&regs, "r2"), data as u128)
    }
    let frame = if x86 {
        if wide {
            1776
        } else {
            2032
        }
    } else {
        abi.frame(&regs).map_or(0, |f| f.size as u64 + 32)
    };
    let mut aux = vec![];
    for (k, v) in [
        (51, frame),
        (16, hwcap[0]),
        (6, PAGE),
        (17, 100),
        (3, ph.wrapping_add(bias)),
        (4, e.phsize),
        (5, e.segments.len() as u64),
        (7, base),
        (8, 0),
        (9, e.entry.wrapping_add(bias)),
        (11, uid[0] as u64),
        (12, uid[1] as u64),
        (13, gid[0] as u64),
        (14, gid[1] as u64),
        (23, secure as u64),
        (25, 0),
        (26, hwcap[1]),
        (31, exe_name),
        (15, abi.platform.len() as u64),
        (27, 28),
        (28, 32),
        (33, abi.library()),
        (0, 0),
    ] {
        if v != 0 || !matches!(k, 15 | 26 | 33) {
            aux.push((k, v))
        }
    }
    let given = Given { args: &args, env: &st.env, platform: abi.platform.as_bytes(), random: &by.random, aux };
    let own = given.below(exe_name, Order::by(&regs), w as usize);
    poke(own.sp, &own.bytes);

    let at = regs.sp_reg();
    regs.r[at] = own.sp;
    Ok(Loaded {
        mem: m,
        regs,
        feat: kind.feat,
        descriptors,
        modules,
        brk: hi.wrapping_add(bias),
        top,
        stack: own.sp,
        bits: e.bits,
        node,
        args,
        arg_at: own.arg_at,
        auxv: own.auxv,
        ids,
    })
}

/// What the kernel hands over to a new program.
struct Given<'a> {
    args: &'a [Vec<u8>],
    env: &'a [Vec<u8>],
    platform: &'a [u8],
    random: &'a [u8],
    /// The auxiliary vector. The addresses of the platform and the random bytes follow from the rest.
    aux: Vec<(u64, u64)>,
}

/// The stack of a program before its first instruction.
pub struct Stack {
    pub sp: u64,
    /// Everything from there up to the name of the file.
    pub bytes: Vec<u8>,
    /// Start and end of the arguments, then of the variables.
    pub arg_at: [u64; 4],
    pub auxv: Vec<u8>,
}

impl Given<'_> {
    /// Places everything below the name of the file, in the order of the kernel.
    fn below(&self, name_at: u64, o: Order, word: usize) -> Stack {
        let (mut at, mut texts) = (name_at, vec![]);
        let mut push = |b| {
            at -= <[u8]>::len(b) as u64 + 1;
            texts.push((at, b));
            at
        };
        let mut envs: Vec<u64> = self.env.iter().rev().map(|a| push(&a[..])).collect();
        envs.reverse();
        let mut argv: Vec<u64> = self.args.iter().rev().map(|a| push(&a[..])).collect();
        argv.reverse();
        let env_at = envs.first().copied().unwrap_or(name_at);
        let arg_at = [argv.first().copied().unwrap_or(env_at), env_at, env_at, name_at];
        let platform = if self.platform.is_empty() { 0 } else { push(self.platform) };
        let random = (at & !15) - 16;
        texts.push((random, self.random));
        let mut words = vec![self.args.len() as u64];
        words.extend(argv.into_iter().chain([0]).chain(envs).chain([0]));
        let aux_at = words.len() * word;
        words.extend(self.aux.iter().flat_map(|(k, v)| match k {
            15 => [15, platform],
            25 => [25, random],
            _ => [*k, *v],
        }));
        let sp = (random - (words.len() * word) as u64) & !15;
        let mut bytes: Vec<u8> = words.iter().flat_map(|v| o.cut(*v, word)).collect();
        let auxv = bytes[aux_at..].to_vec();
        bytes.resize((name_at - sp) as usize, 0);
        for (at, b) in texts {
            bytes[(at - sp) as usize..][..b.len()].copy_from_slice(b)
        }
        Stack { sp, bytes, arg_at, auxv }
    }
}

/// The stack of a program at its first instruction, had it been started with these arguments and variables.
pub fn started_with(m: &mut Machine, args: &[Vec<u8>], env: &[Vec<u8>]) -> Option<Stack> {
    const MOST: u64 = 1 << 16;
    let (o, word) = (Order::here(m), m.cpu.regs.bits as usize / 8);
    let step = word as u64;
    let read = |m: &mut Machine, at: u64, n: usize| {
        let mut b = vec![0; n];
        (m.cpu.peek(at, &mut b) == n).then_some(b)
    };
    let number = |m: &mut Machine, at: u64| {
        let b = read(m, at, word)?;
        Some(if word == 8 { o.u64(&b) } else { o.u32(&b) as u64 })
    };
    // the auxiliary vector is behind the two lists
    let mut at = m.cpu.regs.sp();
    at += step * (number(m, at)?.min(MOST) + 2);
    while number(m, at)? != 0 {
        at += step
    }
    let mut aux = vec![];
    while aux.last().is_none_or(|x: &(u64, u64)| x.0 != 0) {
        at += step;
        let key = number(m, at)?;
        at += step;
        aux.push((key, number(m, at)?));
        if aux.len() > 64 {
            return None;
        }
    }
    let of = |k: u64| aux.iter().find(|x| x.0 == k).map(|x| x.1);
    let (name_at, random) = (of(31)?, read(m, of(25)?, 16)?);
    let mut platform = vec![];
    if let Some(at) = of(15) {
        while platform.len() < 64 {
            match read(m, at + platform.len() as u64, 1)?[0] {
                0 => break,
                c => platform.push(c),
            }
        }
    }
    let size = args.iter().chain(env).map(|t| t.len() as u64 + 1 + step).sum::<u64>();
    (name_at > size + 0x1000)
        .then(|| Given { args, env, platform: &platform, random: &random, aux }.below(name_at, o, word))
}

pub fn short_name(path: &str) -> Arc<str> {
    let b = path.rsplit('/').next().unwrap_or("").as_bytes();
    String::from_utf8_lossy(&b[..b.len().min(15)]).as_ref().into()
}

pub fn open(mut world: World, st: &Start, seed: u64) -> Result<Machine, String> {
    let newest = world.files.newest;
    world.clock.after(newest);
    let mut k = Linux { pfs: super::procfs::Pfs::new(&mut world.files, &world.me, &world.host), ..Default::default() };
    let mut m = Machine::new(Mem::new(), Os::Bare, World::new(false));
    let pid = k.pfs.renumber(&world.me);
    (k.next_pid, k.turn, k.first) = (pid + 1, (pid, 0), pid);
    m.cpu.profile.rng = seed;
    let model = world.cpu;
    let mut random = [0u8; 16];
    random[..8].copy_from_slice(&Order::LITTLE.of(m.cpu.random()));
    random[8..].copy_from_slice(&Order::LITTLE.of(m.cpu.random()));

    let cwd = world.files.find(&st.cwd).unwrap_or(ROOT);
    let mut p = new_proc(pid, 64);
    (p.ppid, p.sid) = (k.pfs.shell(), k.pfs.shell());
    let who = Who { uid: p.uid[1], gid: p.gid[1], groups: p.groups.clone(), caps: 0 };
    let by = By { who, uid: p.uid, gid: p.gid, plain: false, random, home: None, hwcap: hwcap(model) };
    let file = world.files.walk(cwd, st.path.as_bytes(), true).ok().and_then(|f| f.id);
    let file = file.ok_or_else(|| format!("there is no file {}", st.path))?;
    m.cpu.profile.tsc0 = world.clock.up * TSC_PER_NS;
    m.sys.world = world;
    let l = image(&mut m, cwd, file, st, &by).map_err(|b| b.1)?;
    p.cwd = cwd;
    m.sys.world.files.get_mut(cwd).unwrap().opens += 1;
    p.started = m.now();
    p.fill(&l);
    m.cpu.mem = l.mem;
    m.cpu.flush();
    m.cpu.regs = l.regs;
    m.cpu.profile.feat |= l.feat;
    if let Some(n) = model {
        m.cpu.become_model(n);
    }
    k.home = Abi::here(&m);
    let x86 = m.cpu.regs.arch == Arch::X86;
    let cpu = &mut m.cpu.profile;
    cpu.cores = m.sys.world.cores.unwrap_or(if x86 { cpu.cores } else { 4 });
    let memory = [super::limits::ram(&m.sys.world), super::limits::share(&m.sys.world, super::limits::RAM_FREE)];
    super::procfs::processors(&mut m.sys.world.files, cpu, if x86 { cpu.threads() } else { 1 }, memory);
    let t = &mut m.sys.threads[0];
    (t.id, t.pid, t.space) = (pid, pid, pid);
    let affinity = (1 << m.cpu.profile.cores) - 1;
    k.tasks.insert(
        pid,
        Task { pid, name: short_name(&st.path), affinity, started: m.now(), slack: 50_000, ..Default::default() },
    );
    k.procs.insert(pid, p);
    for (fd, src) in [Src::Stdin, Src::Out(1), Src::Out(2)].into_iter().enumerate() {
        let name = format!("pipe:[{}]", 37_990 + fd);
        let o = k.open_new(&mut m, src, if fd == 0 { 0 } else { 1 }, &name);
        k.fd_new(&m, o, false, 0).ok().ok_or("no file descriptors are available")?;
    }
    m.sys.os = Os::Linux(Arc::new(k));
    for x in &l.modules {
        m.event(What::Module { name: x.path.to_string().into(), base: x.base, size: x.size })
    }
    Ok(m)
}

impl Linux {
    /// Where the running program has its arguments now, for the files in /proc.
    pub fn moved_arguments(&mut self, m: &Machine, stack: u64, arg_at: [u64; 4], auxv: &[u8]) {
        let p = self.proc(m);
        (p.stack, p.arg_at, p.auxv) = (stack, arg_at, Arc::new(auxv.to_vec()))
    }
}

impl super::Proc {
    pub(super) fn fill(&mut self, l: &Loaded) {
        (self.bits, self.descriptors) = (l.bits, l.descriptors);
        self.exe = l.modules[0].path.clone();
        self.exe_id = l.node;
        self.args = Arc::new(l.args.clone());
        self.arg_at = l.arg_at;
        self.auxv = Arc::new(l.auxv.clone());
        (self.brk_start, self.brk, self.top, self.stack) = (l.brk, l.brk, l.top, l.stack);
        self.modules = Arc::new(l.modules.clone());
        for (ids, new) in [(&mut self.uid, l.ids.0), (&mut self.gid, l.ids.1)] {
            match new {
                Some(v) => ids[1..].fill(v),
                None => ids[2] = ids[1],
            }
        }
    }
}
