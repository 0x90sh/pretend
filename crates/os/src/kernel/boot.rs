//! The state of a booted Windows kernel before the first driver loads: images, kernel variables,
//! processors, processes and objects.

use super::*;
use crate::vfs::Id;
use crate::windows::{info, root};
use crate::world::World;
use pretend_core::mem::{Back, Mem, PAGE, R, W};
use pretend_core::x86sys;

const HIGHEST: u64 = 0x7fff_fffe_ffff;
const TABLES: u64 = 0x3000;
const DPC_STACK: u64 = 0x6000;

const PARTS: &[&str] = &["ntoskrnl.exe", "hal.dll"];

const QUIET: &str = include_str!("quiet.txt");
struct Quiet {
    names: BTreeSet<&'static str>,
    begins: Vec<&'static str>,
    ends: Vec<&'static str>,
    fields: BTreeMap<&'static str, Vec<&'static str>>,
}

fn quiet() -> &'static Quiet {
    static Q: OnceLock<Quiet> = OnceLock::new();
    Q.get_or_init(|| {
        let mut q = Quiet { names: BTreeSet::new(), begins: vec![], ends: vec![], fields: BTreeMap::new() };
        for l in QUIET.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
            let (head, rest) = l.split_once(' ').unwrap_or((l, ""));
            for w in rest.split_whitespace() {
                match head {
                    "nt" if w.starts_with('*') => q.ends.push(w.trim_start_matches('*')),
                    "nt" if w.ends_with('*') => q.begins.push(w.trim_end_matches('*')),
                    "nt" => drop(q.names.insert(w)),
                    of => q.fields.entry(of).or_default().push(w),
                }
            }
        }
        q
    })
}

/// Variables that are 0 on a normal system, or whose initial value in the file is already correct.
pub fn quiet_name(n: &str) -> bool {
    let q = quiet();
    q.names.contains(n) || q.begins.iter().any(|b| n.starts_with(b)) || q.ends.iter().any(|b| n.ends_with(b))
}

/// The same for a field. A lone `*` covers all fields of a structure that are not set: they are 0 as
/// well, but reported (`Some(false)`).
pub fn quiet_field(of: &str, field: &str) -> Option<bool> {
    let l = quiet().fields.get(of)?;
    let known = l.iter().filter(|f| **f != "*").any(|f| match f.strip_suffix('*') {
        Some(b) => field.starts_with(b),
        None => field == *f || field.strip_prefix(f).is_some_and(|r| r.starts_with(['.', '['])),
    });
    (known || l.iter().any(|f| *f == "*")).then_some(known)
}

pub fn open(world: World) -> Result<Machine, String> {
    let (mut w, mut m) = crate::windows::load::power_on(world)?;
    w.first = SYSTEM;
    boot(&mut w, &mut m)?;
    let first = m.sys.threads.iter().position(|t| t.pid == SYSTEM).ok_or("the System process has no thread")?;
    m.sys.threads.iter_mut().filter(|t| t.pid != SYSTEM).for_each(|t| t.dead = true);
    m.switch(first);
    m.sys.threads.retain(|t| t.pid == SYSTEM);
    w.procs.retain(|p, _| *p == SYSTEM);
    w.tasks.retain(|_, t| t.pid == SYSTEM);
    m.sys.cur = 0;
    m.sys.os = crate::machine::Os::Windows(Arc::new(w));
    m.sys.turn_end = 0;
    Ok(m)
}

pub fn boot(w: &mut Windows, m: &mut Machine) -> Result<(), String> {
    if w.ke.is_some() {
        return Ok(());
    }
    if let Some(why) = &w.no_kernel {
        return Err(why.to_string());
    }
    let had = w.procs.contains_key(&SYSTEM);
    let r = has_all(w, m).and_then(|_| start(w, m));
    if let Err(why) = &r {
        w.no_kernel = Some(why.as_str().into());
        w.ke = None;
        if !had {
            w.procs.remove(&SYSTEM);
            w.tasks.retain(|_, t| t.pid != SYSTEM);
            m.end_threads(|t| t.pid == SYSTEM);
        }
    }
    r
}

fn has_all(w: &Windows, m: &mut Machine) -> Result<(), String> {
    let mut need = 64 << 20;
    for (i, name) in PARTS.iter().enumerate() {
        let missing = || format!("{name} is missing from the Windows system files and is required for drivers");
        let (node, _) = w.kernel_file(m, name).ok_or_else(missing)?;
        let d = m.file_whole(node).ok_or_else(missing)?;
        let pe = crate::pe::Pe::read(&d).map_err(|_| format!("{name} is not a valid Windows image"))?;
        need += pe.span() as u64 * 2;
        if i == 0 {
            let known = pdb::Known::of(&pe, &d);
            if known.facts.is_none() {
                return Err(format!(
                    "drivers require the symbol file of this Windows kernel: {}. Download it from https://msdl.microsoft.com/download/symbols/{}, save it as FOLDER/{} and set PRETEND_SYMBOLS to FOLDER",
                    known.file().split('/').next().unwrap(),
                    known.file(),
                    known.file()
                ));
            }
        }
    }
    if m.room() < need {
        return Err("the programs leave too little memory for the Windows kernel".into());
    }
    Ok(())
}

fn start(w: &mut Windows, m: &mut Machine) -> Result<(), String> {
    let chance = m.sys.world.me.chance;
    let mut layout = Layout::new(chance);
    layout.nt += m.sys.world.away << 24;
    w.ke = Some(Arc::new(Kernel { layout: Arc::new(layout), ..Default::default() }));
    (m.cpu.mem.wide, m.cpu.mem.guarded) = (true, true);
    system_process(w, m);
    let nt = w.ke().layout.nt;
    for (i, name) in PARTS.iter().enumerate() {
        let (node, path) = w
            .kernel_file(m, name)
            .ok_or(format!("{name} is missing from the Windows system files and is required for drivers"))?;
        let at = if i == 0 { nt } else { 0 };
        w.map_kernel(m, node, &path, at, true).map_err(|_| format!("{name} could not be mapped into memory"))?;
        if i == 0 {
            w.k().nt = w.ke().images[0].known.clone();
        }
        w.add_rules(i);
        Arc::make_mut(&mut w.k().images)[i].connected = true;
    }
    find_sites(w, m);
    m.cpu.map(USER_DATA, PAGE, R, Back::Shared(w.shared_page), 0, 0, USER_DATA);
    w.as_space(m, SYSTEM, |w, m| {
        for (at, page) in [(crate::windows::load::SHARED, w.shared_page), (crate::windows::load::HYPER, w.hyper_page)] {
            crate::windows::mm::system_page(m, at, page)
        }
    });
    w.set_types(m);
    processors(w, m)?;
    w.show_processes(m);
    variables(w, m);
    services(w, m);
    modules(w, m);
    w.connect_kernel(m);
    for d in ["LogFiles", "LogFiles/WMI", "LogFiles/CloudFiles"] {
        root::put_folder(&mut m.sys.world.files, &format!("/C:/Windows/System32/{d}"), root::INSTALLED)
    }
    for (n, to) in [("BootDevice", 3), ("BootPartition", 3), ("SystemPartition", 1)] {
        let _ = w.make_link(m, &format!(r"\Device\{n}"), &format!(r"\Device\HarddiskVolume{to}"));
    }
    first_thread(w, m)?;
    w.add_job(m, kernel_step!(se::starts), "", &[0]);
    w.build_doors(m);
    Ok(())
}

fn system_process(w: &mut Windows, m: &mut Machine) {
    if w.procs.contains_key(&SYSTEM) {
        return;
    }
    let token = w.add_token(token::Token::of_system(18, ""));
    let obj = w.new_obj(crate::windows::obj::Ob::Process(SYSTEM));
    let p = Proc::empty(SYSTEM, 0, obj, token, m.unix());
    w.hold(obj);
    w.hold(token);
    w.procs.insert(SYSTEM, Proc { name: "System".into(), path: "".into(), command: "".into(), priority: 2, ..p });
    let mut mem = Mem::new();
    (mem.wide, mem.guarded) = (true, true);
    m.add_memory(SYSTEM, mem)
}

/// Return addresses that drivers see: behind the first indirect call in these functions, with the
/// stack frame of each.
fn find_sites(w: &mut Windows, m: &mut Machine) {
    const NAMES: &[&str] = &[
        "PspSystemThreadStartup",
        "IopLoadDriver",
        "IopLoadUnloadDriver",
        "IofCallDriver",
        "IopfCompleteRequest",
        "KiExecuteAllDpcs",
        "KiDeliverApc",
        "KiCallInterruptServiceRoutine",
        "ExpWorkerThread",
        "IopProcessWorkItem",
        "PspCallProcessNotifyRoutines",
        "PspCallThreadNotifyRoutines",
        "PsCallImageNotifyRoutines",
        "ObpCallPreOperationCallbacks",
        "ObpCallPostOperationCallbacks",
        "CmpCallCallBacksEx",
        "ExNotifyCallback",
        "PopDispatchCallout",
        "KeBugCheck2",
        "KiInvokeBugCheckEntryCallbacks",
        "ExpTimerDpcRoutine",
        "IopTimerDispatch",
        "PpvUtilCallAddDevice",
        "KeExpandKernelStackAndCalloutInternal",
        "KiProcessExpiredTimerList",
        "MmCallDllInitialize",
        "IopCancelIrp",
        "IoCancelIrp",
        "EtwpEnableCallback",
        "ObpRemoveObjectRoutine",
        "RtlpExecuteHandlerForException",
        "PnpNotifyDriverCallback",
        "IoWMIRegistrationControl",
        "KeSynchronizeExecution",
        "RtlQueryRegistryValues",
        "RtlpCallQueryRegistryRoutine",
        "KeInitializeEntropySystem",
        "qsort",
    ];
    let mut sites = BTreeMap::new();
    let Some(x) = w.ke().images.first().cloned() else { return };
    let Some(d) = x.node.and_then(|n| m.file_whole(n)) else { return };
    let Ok(pe) = crate::pe::Pe::read(&d) else { return };
    let funcs = pe.functions(&d);
    let Some(names) = w.ke().nt.facts.clone() else { return };
    let guard = [
        "_guard_dispatch_icall_no_overrides",
        "_guard_dispatch_icall",
        "guard_dispatch_icall",
        "_guard_dispatch_icall_nop",
        "_guard_retpoline_indirect_rax",
    ]
    .map(|n| w.symbol(n));
    for n in NAMES {
        let Some(at) = w.symbol(n) else { continue };
        let rva = (at - x.base) as u32;
        let Some(f) = funcs.iter().find(|f| f.0 == rva) else { continue };
        let code = pe.slice(&d, rva);
        let code = &code[..((f.1 - f.0) as usize).min(code.len())];
        let mut dec = iced_x86::Decoder::with_ip(64, code, at, 0);
        let mut found = None;
        while dec.can_decode() {
            let i = dec.decode();
            let through =
                i.is_call_near_indirect() || i.is_call_near() && guard.contains(&Some(i.near_branch_target()));
            if through {
                found = Some(i.next_ip());
                break;
            }
        }
        if let Some(back) = found {
            sites.insert(Box::from(*n), site_of(&pe, &d, f.2, back, &names));
        }
    }
    for (n, to) in EXCEPTIONS.iter().chain(&[(LOADS, "IopLoadDriver")]) {
        let (Some(at), Some(to)) = (w.symbol(n.split(' ').next().unwrap()), w.symbol(to)) else { continue };
        let rva = (at - x.base) as u32;
        let Some(f) = funcs.iter().find(|f| f.0 == rva) else { continue };
        let code = pe.slice(&d, rva);
        let code = &code[..((f.1 - f.0) as usize).min(code.len())];
        let mut dec = iced_x86::Decoder::with_ip(64, code, at, 0);
        let back = std::iter::from_fn(|| dec.can_decode().then(|| dec.decode()))
            .find(|i| i.is_call_near() && i.near_branch_target() == to)
            .map(|i| i.next_ip());
        if let Some(back) = back {
            sites.insert(Box::from(*n), site_of(&pe, &d, f.2, back, &names));
        }
    }
    for (n, part) in [("KiSystemServiceCopyEnd", 0x25), ("KiStartSystemThread", 0x34)] {
        if let Some(at) = w.symbol(n) {
            sites.insert(n.into(), Site { back: at + part, room: 0x88, ..Default::default() });
        }
    }
    w.k().sites = Arc::new(sites)
}

const EXCEPTIONS: &[(&str, &str)] = &[
    ("KiExceptionDispatch", "KiDispatchException"),
    ("KiPageFault", "KiExceptionDispatch"),
    ("KiBreakpointTrap", "KiExceptionDispatch"),
    ("KiDebugTrapOrFault", "KiExceptionDispatch"),
    ("KiDivideErrorFault", "KiExceptionDispatch"),
    ("KiInvalidOpcodeFault", "KiExceptionDispatch"),
    ("KiGeneralProtectionFault", "KiExceptionDispatch"),
    ("KiApcInterrupt", "KiDeliverApc"),
    ("KiRetireDpcList", "KiExecuteAllDpcs"),
    ("KiIdleLoop", "KiRetireDpcList"),
];

pub const LOADS: &str = "IopLoadUnloadDriver loads";
/// Stack layout of a function behind its prologue, from the unwind table.
fn site_of(pe: &crate::pe::Pe, d: &[u8], info: u32, back: u64, names: &pdb::Facts) -> Site {
    let b = pe.slice(d, info);
    let (mut room, mut saves, mut frame) = (0u64, vec![], None);
    let n = b.get(2).map_or(0, |n| *n as usize);
    let slot = |i: usize| crate::pe::u16_at(b, 4 + i * 2).unwrap_or(0);
    let mut i = 0;
    while i < n {
        let (op, info) = (slot(i) >> 8 & 15, slot(i) >> 12);
        match op {
            0 => {
                saves.push((info as u8, room as u16));
                room += 8
            }
            1 if info == 0 => {
                room += slot(i + 1) as u64 * 8;
                i += 1
            }
            1 => {
                room += slot(i + 1) as u64 | (slot(i + 2) as u64) << 16;
                i += 2
            }
            2 => room += info as u64 * 8 + 8,
            3 => {
                let r = b.get(3).copied().unwrap_or(0);
                frame = Some((r & 15, (r >> 4) as u16 * 16))
            }
            4 => {
                saves.push((info as u8, slot(i + 1).wrapping_mul(8)));
                i += 1
            }
            8 => i += 1,
            5 | 9 => i += 2,
            _ => {}
        }
        i += 1
    }
    if n == 0 {
        room = 0x88
    }
    let mut cookie = None;
    if b.first().is_some_and(|f| f >> 3 & 3 != 0 && f >> 3 & 4 == 0) {
        let at = 4 + n.next_multiple_of(2) * 2;
        let word = |o: usize| crate::pe::u32_at(b, at + o);
        let name = word(0).and_then(|h| Some(names.near(h)?.0.to_string())).unwrap_or_default();
        cookie = match &name[..] {
            "__GSHandlerCheck" => word(4),
            "__GSHandlerCheck_SEH" => word(4).filter(|c| *c < 1000).and_then(|c| word(8 + c as usize * 16)),
            _ => None,
        }
        .filter(|c| c & 4 == 0)
        .map(|c| c & !7);
    }
    Site { back, room: if room % 16 == 8 { room } else { room + 8 }, saves: saves.into(), frame, cookie }
}

const TRAPS: &[(u8, &str, u8, u8)] = &[
    (0, "KiDivideErrorFault", 0, 0),
    (1, "KiDebugTrapOrFault", 0, 4),
    (2, "KiNmiInterrupt", 0, 3),
    (3, "KiBreakpointTrap", 3, 0),
    (4, "KiOverflowTrap", 3, 0),
    (5, "KiBoundFault", 0, 0),
    (6, "KiInvalidOpcodeFault", 0, 0),
    (7, "KiNpxNotAvailableFault", 0, 0),
    (8, "KiDoubleFaultAbort", 0, 1),
    (9, "KiNpxSegmentOverrunAbort", 0, 0),
    (10, "KiInvalidTssFault", 0, 0),
    (11, "KiSegmentNotPresentFault", 0, 0),
    (12, "KiStackFault", 0, 0),
    (13, "KiGeneralProtectionFault", 0, 0),
    (14, "KiPageFault", 0, 0),
    (16, "KiFloatingErrorFault", 0, 0),
    (17, "KiAlignmentFault", 0, 0),
    (18, "KiMcheckAbort", 0, 2),
    (19, "KiXmmException", 0, 0),
    (20, "KiVirtualizationException", 0, 0),
    (21, "KiControlProtectionFault", 0, 0),
    (0x1f, "KiApcInterrupt", 0, 0),
    (0x20, "KiSwInterrupt", 3, 0),
    (0x29, "KiRaiseSecurityCheckFailure", 3, 0),
    (0x2c, "KiRaiseAssertion", 3, 0),
    (0x2d, "KiDebugServiceTrap", 3, 0),
    (0x2f, "KiDpcInterrupt", 0, 0),
    (0xe1, "KiIpiInterrupt", 0, 0),
];

fn processors(w: &mut Windows, m: &mut Machine) -> Result<(), String> {
    const T: &str = "_KPRCB";
    let n = m.cpu.profile.cores.clamp(1, 64) as usize;
    let model = m.cpu.profile.model();
    let [sign, ..] = pretend_core::model::cpuid(&m.cpu, 1, 0);
    let brand = model.brand;
    let (base, _) = model.speeds();
    let per = m.cpu.profile.threads();
    let mut regs = Regs { bits: 64, ..Default::default() };
    x86sys::reset(&mut regs);
    let table = 0x1000 + (m.cpu.random() >> 40) % 0x1000;
    for (i, v) in [
        (sys::HOSTED, 1),
        (sys::CR0, 0x8005_0033),
        (sys::CR4, 0x35_0ef8),
        (sys::CR3, table << 12),
        (sys::EFER, if m.cpu.profile.model().vendor() == "AuthenticAMD" { 0x4d01 } else { 0xd01 }),
        (sys::STAR, 0x0023_0010_0000_0000),
        (sys::FMASK, 0x4700),
        (sys::APIC, 0xfee0_0c00),
        (sys::PAT, 0x0007_0106_0007_0106),
        (sys::XCR0, 7 | pretend_core::help::supported(&m.cpu.profile) as u64),
    ] {
        regs.sys[i] = v
    }
    for (i, n) in [(sys::LSTAR, "KiSystemCall64"), (sys::CSTAR, "KiSystemCall32")] {
        regs.sys[i] = w.symbol(n).unwrap_or(0)
    }
    let set: u64 = if n == 64 { u64::MAX } else { (1 << n) - 1 };
    for core in 0..n {
        let tables = w.new_stack(m, TABLES).ok_or("not enough memory for the processor tables")?.0;
        let (gdt, idt, tss) = (tables, tables + 0x1000, tables + 0x2000);
        let pcr = w.new_struct(m, "_KPCR", &format!("of processor {core}"), 0);
        let prcb = w.at(pcr, "_KPCR", "Prcb");
        let mm = w.new_veil(m, "state of the memory manager", "for a processor", 0x1000, 0);
        let dpc = w.new_stack(m, DPC_STACK).ok_or("not enough memory for stacks")?.1;
        let desc: [(usize, u64); 9] = [
            (0x10, 0x0020_9b00_0000_0000),
            (0x18, 0x0040_9300_0000_0000),
            (0x20, 0x00cf_fb00_0000_ffff),
            (0x28, 0x00cf_f300_0000_ffff),
            (0x30, 0x0020_fb00_0000_0000),
            (0x40, 0x0000_8b00_0000_0067 | (tss & 0xff_ffff) << 16 | (tss >> 24 & 0xff) << 56),
            (0x48, tss >> 32),
            (0x50, 0x0040_f300_0000_3c00),
            (0x58, 0),
        ];
        for (o, v) in desc {
            m.cpu.poke(gdt + o as u64, &v.to_le_bytes());
        }
        let other = w.symbol("KiIsrThunk").unwrap_or(0);
        for v in 0..=255u8 {
            let known = TRAPS.iter().find(|t| t.0 == v);
            let (at, dpl, ist) =
                known.and_then(|t| Some((w.symbol(t.1)?, t.2, t.3))).unwrap_or((other + v as u64 * 8, 0, 0));
            let low = at & 0xffff
                | 0x10 << 16
                | (ist as u64) << 32
                | (0x8e | (dpl as u64) << 5) << 40
                | (at >> 16 & 0xffff) << 48;
            m.cpu.poke(idt + v as u64 * 16, &[low.to_le_bytes(), (at >> 32).to_le_bytes()].concat());
        }
        let mut worst = [0; 4];
        for (i, to) in worst.iter_mut().enumerate() {
            *to = w.new_stack(m, STACK).map_or(0, |s| s.1);
            m.cpu.poke(tss + 0x24 + i as u64 * 8, &to.to_le_bytes());
        }
        let mut r = regs.clone();
        for (i, v) in [
            (sys::GDT, gdt),
            (sys::GDT_LIMIT, 0x57),
            (sys::IDT, idt),
            (sys::IDT_LIMIT, 0xfff),
            (sys::TR, 0x40),
            (sys::TR + 1, tss),
            (sys::TR + 2, 0x67),
            (sys::TR + 3, 0x8b),
        ] {
            r.sys[i] = v
        }
        for (f, v) in [
            ("GdtBase", gdt),
            ("TssBase", tss),
            ("Self", pcr),
            ("CurrentPrcb", prcb),
            ("Used_Self", 0),
            ("IdtBase", idt),
            ("Irql", 0),
            ("ObsoleteNumber", core as u64),
            ("MajorVersion", 1),
            ("MinorVersion", 1),
            ("StallScaleFactor", base as u64),
        ] {
            w.set(m, pcr, "_KPCR", f, v)
        }
        let group = (core as u32 / per * per) as u64;
        w.stack_control(m, dpc - STACK, dpc, dpc - 0x50);
        for (f, v) in [
            ("MxCsr", 0x1f80),
            ("LegacyNumber", core as u64),
            ("Number", core as u64),
            ("ClockOwner", (core == 0) as u64),
            ("CpuType", sign as u64 >> 8 & 15),
            ("CpuID", 1),
            ("CpuStep", (sign & 15 | (sign >> 4 & 15) << 8 | (sign >> 16 & 15) << 12) as u64),
            ("MHz", base as u64),
            ("MajorVersion", 1),
            ("MinorVersion", 1),
            ("BuildType", 0),
            ("CpuVendor", if brand.contains("AMD") { 1 } else { 2 }),
            ("TscFrequency", base as u64 * 1_000_000),
            ("CoresPerPhysicalProcessor", n as u64 / per as u64),
            ("LogicalProcessorsPerCore", per as u64),
            ("LegacyCoresPerPhysicalProcessor", n as u64 / per as u64),
            ("LegacyLogicalProcessorsPerCore", per as u64),
            ("GroupSetMember", 1 << core),
            ("Group", 0),
            ("GroupIndex", core as u64),
            ("InitialApicId", core as u64),
            ("NestingLevel", 0),
            ("RspBase", dpc),
            ("PrcbLock", 0),
            ("NextThread", 0),
            ("CFlushSize", 64),
            ("PackageProcessorSet.Bitmap[0]", set),
            ("CoreProcessorSet", ((1 << per) - 1) << group),
            ("DpcStack", dpc - 0x50),
            ("ExceptionStack", worst[0] - 0x50),
            ("IsrStack", worst[3]),
            ("MmInternal", mm),
            ("DpcRoutineActive", 0),
            ("InterruptCount", 0x3_1a40 + core as u64 * 977),
            ("FeatureBits", 0x0000_3f3f_bfff),
        ] {
            w.set(m, prcb, T, f, v)
        }
        for (f, i) in [
            ("Cr0", sys::CR0),
            ("Cr3", sys::CR3),
            ("Cr4", sys::CR4),
            ("MsrLStar", sys::LSTAR),
            ("MsrCStar", sys::CSTAR),
            ("MsrStar", sys::STAR),
            ("MsrSyscallMask", sys::FMASK),
        ] {
            w.set(m, prcb, T, &format!("ProcessorState.SpecialRegisters.{f}"), r.sys[i])
        }
        w.k().cores.push(Core { pcr, prcb, regs: Some(Arc::new(r)), stack: dpc, ..Default::default() });
    }
    // numbered queued spin locks: a queue in the PRCB of each processor, all with the same kernel
    // variables, as in KiInitPrcb
    const NUMBERED: &[(u32, &str)] = &[
        (4, "CcVacbSpinLock"),
        (5, "CcMasterSpinLock"),
        (6, "NonPagedPoolLock"),
        (7, "IopCancelSpinLock"),
        (9, "IopVpbSpinLock"),
        (10, "IopDatabaseLock"),
        (11, "IopCompletionLock"),
        (12, "NtfsStructLock"),
        (13, "AfdWorkQueueSpinLock"),
        (14, "CcBcbSpinLock"),
    ];
    for core in 0..n {
        let (pcr, prcb) = (w.ke().cores[core].pcr, w.ke().cores[core].prcb);
        let queue = w.at(prcb, "_KPRCB", "LockQueue");
        w.put(m, queue, &[0; 17 * 16]);
        for (i, name) in NUMBERED {
            if let Some(at) = w.symbol(name) {
                w.put(m, at, &[0; 64]);
                w.put64(m, queue + *i as u64 * 16 + 8, at)
            }
        }
        w.set(m, pcr, "_KPCR", "LockArray", queue)
    }
    if let Some(at) = w.symbol("KiProcessorBlock") {
        for i in 0..n {
            let p = w.ke().cores[i].prcb;
            w.put64(m, at + i as u64 * 8, p)
        }
        w.put(m, at + n as u64 * 8, &vec![0; (64 - n) * 8])
    }
    Ok(())
}

fn variables(w: &mut Windows, m: &mut Machine) {
    let n = w.ke().cores.len() as u64;
    let set: u64 = if n == 64 { u64::MAX } else { (1 << n) - 1 };
    let build = w.sys.build.0 as u32;
    let pages = info::PAGES;
    for (name, v, size) in [
        ("NtBuildNumber", 0xf000_0000 | build as u64, 4),
        ("NtGlobalFlag", 0, 4),
        ("NtGlobalFlag2", 0, 4),
        ("KdDebuggerEnabled", 0, 1),
        ("KdDebuggerNotPresent", 1, 1),
        ("KdPitchDebugger", 1, 1),
        ("KdEnteredDebugger", 0, 4),
        ("KdBlockEnable", 0, 1),
        ("KdLocalDebugEnabled", 0, 1),
        ("KdIgnoreUmExceptions", 0, 1),
        ("KdAutoEnableOnEvent", 0, 1),
        ("KdpBootedNodebug", 1, 1),
        ("KdEventLoggingEnabled", 0, 1),
        ("InitSafeBootMode", 0, 4),
        ("CmNtCSDVersion", 0, 4),
        ("MmHighestUserAddress", HIGHEST, 8),
        ("MmUserProbeAddress", 0x7fff_ffff_0000, 8),
        ("MmSystemRangeStart", 0xffff_8000_0000_0000, 8),
        ("MmHighestPhysicalPage", pages + 0x8_0000, 8),
        ("MmLowestPhysicalPage", 1, 8),
        ("MmNumberOfPhysicalPages", pages, 8),
        ("MmResidentAvailablePages", pages / 2, 8),
        ("KeNumberProcessors", n, 1),
        ("KiMaximumGroups", 32, 2),
        ("KeKernelStackSize", STACK, 4),
        ("KeMaximumKernelStackExpansionSize", 0x1_1800, 4),
        ("KeKernelLargeStackSize", 0x1_2000, 4),
        ("KeKernelLargeStackCommit", STACK, 4),
        ("KeExceptionStackSize", STACK, 4),
        ("KeIsrStackSize", STACK, 4),
        ("InitializationPhase", 2, 4),
        ("IopCaseInsensitive", 1, 1),
        ("FsRtlpVolumeStartupApplicationsComplete", 1, 1),
        ("pFsRtlpMupCalls", 0, 8),
        ("KeNumberProcessors_0", n, 4),
        ("KeActiveProcessorCount", n, 4),
        ("HalpBlkNumberProcessors", n, 4),
        ("KeNumberNodes", 1, 2),
        ("WheapInitializationComplete", 1, 1),
        ("CcInitializationComplete", 1, 1),
        ("KeMaximumProcessors", 64, 4),
        ("KiActiveGroups", 1, 2),
        ("KeActiveGroups", 1, 2),
        ("KeMaximumIncrement", 156_250, 4),
        ("KeMinimumIncrement", 5_000, 4),
        ("KeTimeIncrement", 156_250, 4),
        ("KeBootTime", filetime(m.unix() - m.now()), 8),
        ("KeFeatureBits", 0x0000_3f3f_bfff, 8),
        ("KeLoaderBlock", 0, 8),
        ("KeProcessorArchitecture", 9, 2),
        ("KeProcessorLevel", 6, 2),
        ("KiBugCheckActive", 0, 4),
        ("KiDebuggerOwner", 0, 8),
        ("ExResourceTimeoutCount", 0x9_e340, 4),
        ("PspPicoRegistrationDisabled", 1, 1),
        ("PopEnergyEstimationEnabled", 0, 1),
        ("ExAusterityResilientTimersEnabled", 0, 1),
        ("PnPBootDriversInitialized", 1, 1),
        ("Mm64BitPhysicalAddress", 1, 1),
        ("ExpSpinCycleCount", 10_240, 4),
        ("FsRtlpRedirs", 0, 4),
        ("CcEnablePerVolumeLazyWriter", 1, 1),
        ("CcEnableAsyncLazywrite", 1, 1),
        ("KiSystemStartupTime", 0, 8),
        ("PsNtosImageEnd", w.ke().layout.nt + w.ke().images[0].size, 8),
        ("PsNtosImageBase", w.ke().layout.nt, 8),
        ("PsHalImageBase", w.ke().images.get(1).map_or(0, |i| i.base), 8),
        ("ObHeaderCookie", m.cpu.random() & 0xff, 1),
        ("MmPteBase", PTES, 8),
        ("SeAuditingState", 0, 4),
        ("PspSystemPartition", 0, 8),
        ("ExpManufacturingInformation", 0, 8),
        ("HvlHypervisorConnected", 0, 1),
        ("HvlpFlags", 0, 4),
        ("HvlpRootFlags", 0, 4),
        ("HvlEnlightenments", 0, 4),
        ("HvlpHypercallCodeVa", 0, 8),
        ("KiKvaShadow", 0, 1),
        ("KiKvaShadowMode", 0, 4),
        ("KiKvaLeakage", 0, 1),
        ("SeCiDebugOptions", 0, 4),
        ("PoPowerDownActionInProgress", 0, 1),
        ("PsWin32CallBack", 0, 8),
        // no control flow guard bitmap, memory integrity is off
        ("_guard_icall_bitmap", 0, 8),
        ("_retpoline_image_bitmap", 0, 8),
        ("KiKernelCetEnabled", 0, 1),
        ("KiKernelCetAuditModeEnabled", 0, 1),
        ("RtlKernelScpFunctionTableSize", 0, 4),
        ("KiRecoveryInProgress", 0, 1),
        ("KiRecoveryCallbackCount", 0, 4),
        ("HvlpVsmVtlCallVa", 0, 8),
        ("HvlpVsmVtlReturnVa", 0, 8),
        ("VslpNestedPageProtectionFlags", 0, 4),
        ("VslVsmEnabled", 0, 1),
        ("FltMgrCallbacks", 0, 8),
    ] {
        w.var(m, name, &v.to_le_bytes()[..size]);
    }
    if let Some(at) =
        w.ke().nt.facts.as_ref().and_then(|f| f.rva("KeNumberProcessors")).map(|r| w.ke().layout.nt + r as u64)
    {
        w.put32(m, at, n as u32)
    }
    if let (Some(at), Some(sd)) = (
        w.symbol("WmipDefaultAccessSd"),
        crate::windows::sddl::from_text(
            "O:BAG:BAD:(A;;0x120fff;;;SY)(A;;0x800;;;BU)(A;;0x11fffff;;;BA)(A;;0x120fff;;;LS)(A;;0x120fff;;;NS)",
        ),
    ) {
        let b = sd.bytes(0x1f);
        if let Some(p) = w.pool(m, b.len() as u64, tag(b"Wmip"), true, false) {
            m.cpu.poke(p, &b);
            w.put64(m, at, p)
        }
    }
    // switches without a symbol, all off: the first byte that this function compares with 0. This
    // one is for the address sanitizer, which doubles the stacks
    for name in ["KiExpandKernelStackAndCalloutSwitchStack"] {
        let Some(at) = w.symbol(name) else { continue };
        let mut b = [0; 0x80];
        m.cpu.peek(at, &mut b);
        if let Some(i) = b.windows(7).position(|c| c[..2] == [0x80, 0x3d] && c[6] == 0) {
            let x = i32::from_le_bytes([b[i + 2], b[i + 3], b[i + 4], b[i + 5]]);
            w.put(m, (at + i as u64 + 7).wrapping_add_signed(x as i64), &[0])
        }
    }
    if let Some(at) = w.symbol("KseEngine") {
        w.put(m, at, &Bytes::new().u32(0).u32(2).to(0x60).0);
        w.put_list(m, at + 0x10, &[]);
        w.put_list(m, at + 0x20, &[])
    }
    if let (Some(at), Some(n)) =
        (w.symbol("PopAction"), w.ke().nt.facts.as_ref().and_then(|f| f.size("_POP_POWER_ACTION")))
    {
        w.put(m, at, &vec![0; n as usize])
    }
    for n in ["KiWaitNever", "KiWaitAlways"] {
        let v = m.cpu.random();
        w.var64(m, n, v);
    }
    // the self-map of the page tables, where every read is computed
    m.cpu.map(PTES, 1 << 39, R | W, Back::Device(1), 0, 0, PTES);
    // the kernel writes KUSER_SHARED_DATA through a mapping of its own, the usual one is read-only
    if let Some(at) = w.take_area(m, |l| &mut l.ptes, PAGE, R | W, PAGE) {
        m.cpu.map(at, PAGE, R | W, Back::Shared(w.shared_page), 0, 0, at);
        w.var64(m, "MmWriteableSharedUserData", at);
    }
    let numbers: Vec<u8> = (0..n as u32).flat_map(|i| i.to_le_bytes()).collect();
    if let (Some(at), Some(p)) = (w.symbol("KiGlobalState"), w.pool(m, numbers.len() as u64, tag(b"Ke  "), false, true))
    {
        m.cpu.poke(p, &numbers);
        w.put(m, at, &Bytes::new().u64(p).u64(p).0);
        w.put_list(m, at + 0x10, &[])
    }
    let facts = w.ke().nt.facts.clone();
    if let (Some(at), Some(size), Some(sub)) = (
        w.symbol("KeNodeBlock"),
        facts.as_ref().and_then(|f| f.size("_KNODE")),
        facts.as_ref().and_then(|f| f.size("_KSCHEDULER_SUBNODE")),
    ) {
        let node = w.new_veil(m, "_KNODE", "", size, 0);
        let part = w.new_veil(m, "_KSCHEDULER_SUBNODE", "", sub, 0);
        w.put(
            m,
            node,
            &Bytes::new()
                .u16(0)
                .u16(0)
                .u32(0)
                .u16(n as u16)
                .u8(0)
                .u8(0)
                .u8(0)
                .u8(0)
                .u16(0)
                .u64(1)
                .u64(0)
                .u64(part)
                .to(0x120)
                .0,
        );
        w.put(m, part, &vec![0; 0x20]);
        w.put(
            m,
            part + 0x40,
            &Bytes::new().u64(0).u64(0).u64(set).u64(0).u64(0).u64(0).u64(0).u64(0).u64(set).u64(0).u64(set).0,
        );
        w.put(m, at, &Bytes::new().u64(node).to(64 * 8).0);
        for i in 0..n as usize {
            let p = w.ke().cores[i].prcb;
            w.set(m, p, "_KPRCB", "SchedulerSubNode", part)
        }
    }
    debugger_block(w, m);
    let bad = w.take_area(m, |l| &mut l.ptes, 0x1000, 0, 0x1000).unwrap_or(0);
    if bad != 0 {
        m.cpu.unmap(bad, 0x1000)
    }
    w.var64(m, "MmBadPointer", bad);
    let top = mm::UPPER + mm::upper_pages();
    if let Some(size) = w.ke().nt.facts.as_ref().and_then(|f| f.size("_MMPFN")) {
        let (at, len) = (w.ke().layout.pfn, (top * size as u64).next_multiple_of(PAGE));
        let o = m.cpu.mem.new_object(len, None);
        m.cpu.map(at, len, R | W, Back::Veil(o), 0, 0, at);
        w.name_veil(at, "_MMPFN", "", len as u32, 0);
        w.var64(m, "MmPfnDatabase", at);
    }
    let all = mm::memory();
    if let Some(at) = w.pool(m, 16 + all.len() as u64 * 16, tag(b"MmPb"), false, true) {
        let b = Bytes::new().u32(all.len() as u32).u32(0).u64(all.iter().map(|r| r.1 - r.0).sum());
        m.cpu.poke(at, &all.iter().fold(b, |b, r| b.u64(r.0).u64(r.1 - r.0)).0);
        w.var64(m, "MmPhysicalMemoryBlock", at);
    }
    if let Some(at) = w.symbol("KeActiveProcessors") {
        // KAFFINITY_EX: groups in use, maximum, one mask per group
        w.put(m, at, &Bytes::new().u16(1).u16(32).u32(0).u64(set).to(0x108).0)
    }
    if let Some(at) = w.symbol("MiState") {
        w.set(m, at, "_MI_SYSTEM_INFORMATION", "Sections.KernelScpPages", 0)
    }
    for l in [
        "ExNPagedLookasideListHead",
        "ExPagedLookasideListHead",
        "ExPoolLookasideListHead",
        "ExSystemLookasideListHead",
        "PspSiloMonitorList",
        "CmpCallBackListHead",
        "CallbackListHead",
        "PspLoadImageNotifyRoutine",
        "IopNotifyShutdownQueueHead",
        "IopFsNotifyChangeQueueHead",
        "IopDriverReinitializeQueueHead",
        "IopBootDriverReinitializeQueueHead",
        "KeBugCheckCallbackListHead",
        "KeBugCheckReasonCallbackListHead",
        "KeBugCheckAddPagesCallbackListHead",
        "KeBugCheckTriageDumpDataArrayListHead",
    ] {
        if l.contains("NotifyRoutine") {
            continue;
        }
        if let Some(at) = w.symbol(l) {
            w.put_list(m, at, &[])
        }
    }
    for (l, len) in
        [("PspCreateProcessNotifyRoutine", 64), ("PspCreateThreadNotifyRoutine", 64), ("PspLoadImageNotifyRoutine", 64)]
    {
        if let Some(at) = w.symbol(l) {
            w.put(m, at, &vec![0; len * 8])
        }
    }
    for l in ["PsLoadedModuleResource", "PiDDBLock", "IopDatabaseResource", "ObpRootDirectoryMutex"] {
        if let Some(at) = w.symbol(l) {
            let size = w.ke().nt.facts.as_ref().and_then(|f| f.size("_ERESOURCE")).unwrap_or(0x68) as usize;
            w.put(m, at, &vec![0; size]);
            w.put_list(m, at, &[])
        }
    }
    if let Some(at) = w.symbol("FsRtlpUncSemaphore") {
        w.put(m, at, &Bytes::new().u8(5).u8(0).u8(8).u8(0).u32(1).u64(at + 8).u64(at + 8).u32(i32::MAX as u32).u32(0).0)
    }
    for at in ["WmipSMMutex", "MuiMutex"].iter().filter_map(|n| w.symbol(n)).collect::<Vec<_>>() {
        w.put(
            m,
            at,
            &Bytes::new()
                .u8(2)
                .u8(0)
                .u8(14)
                .u8(0)
                .u32(1)
                .u64(at + 8)
                .u64(at + 8)
                .u64(0)
                .u64(0)
                .u64(0)
                .u16(0x100)
                .to(0x38)
                .0,
        )
    }
    for at in FAST_MUTEXES.split_whitespace().filter_map(|n| w.symbol(n)).collect::<Vec<_>>() {
        w.put(
            m,
            at,
            &Bytes::new()
                .u32(1)
                .u32(0)
                .u64(0)
                .u32(0)
                .u32(0)
                .u8(1)
                .u8(0)
                .u8(6)
                .u8(0)
                .u32(0)
                .u64(at + 0x20)
                .u64(at + 0x20)
                .u64(0)
                .0,
        )
    }
    for n in ["DS", "GE", "MR"] {
        if let (Some(head), Some(to)) = (w.symbol(&format!("Wmip{n}Head")), w.symbol(&format!("Wmip{n}HeadPtr"))) {
            w.put_list(m, head, &[]);
            w.put64(m, to, head)
        }
    }
    if let Some(at) = w.symbol("ExpBootEnvironmentInformation") {
        w.put(m, at, &Bytes::new().raw(&crate::windows::info::boot(&m.sys.world.me)).u32(2).u32(0).u64(0).0)
    }
    if let Some(at) = w.symbol("HalFirmwareTypeEfi") {
        w.put(m, at, &[1])
    }
    if let Some(at) = w.symbol("KiSubNodeCount") {
        w.put(m, at, &1u16.to_le_bytes())
    }
    let part = w.ke().cores.first().and_then(|c| w.kget(m, c.prcb, "_KPRCB", "SchedulerSubNode")).unwrap_or(0);
    if let (Some(at), Some(list)) =
        (w.symbol("KiSubNodes"), w.pool(m, 64 * 8, tag(b"Ke  "), false, true).filter(|_| part != 0))
    {
        m.cpu.poke(list, &Bytes::new().u64(part).to(64 * 8).0);
        w.put64(m, at, list)
    }
    if let Some(at) = w.symbol("PnPInitialized") {
        w.put(m, at, &[1])
    }
    if let Some(at) = w.symbol("PspJobList") {
        w.put_list(m, at, &[])
    }
    if let Some(at) = w.symbol("SpcImplementedPhysicalBits") {
        let bits = pretend_core::model::cpuid(&m.cpu, 0x8000_0008, 0)[0] as u8;
        w.put(m, at, &(bits as u32).to_le_bytes())
    }
    if let Some(at) = w.symbol("DevicesList") {
        w.put64(m, at, 0);
        w.put_list(m, at + 8, &[])
    }
    let lists = [("WheapErrorSourceTable", 0x10), ("WheapDeferredInternalLogs", 0)];
    for (n, o) in lists {
        if let Some(at) = w.symbol(n) {
            w.put_list(m, at + o, &[])
        }
    }
    for (n, o) in [("WheapErrorSourceTable", 0x20), ("WheapDeferredInternalLogsEventLock", 0)] {
        if let Some(e) = w.symbol(n).map(|at| at + o) {
            w.put(m, e, &Bytes::new().u8(1).u8(0).u8(6).u8(0).u32(1).u64(e + 8).u64(e + 8).0)
        }
    }
    unloaded(w, m);
    if let Some(p) = w.pool(m, 16, tag(b"Leap"), false, true) {
        m.cpu.poke(p, &Bytes::new().u32(1).to(16).0);
        w.var64(m, "ExLeapSecondData", p);
    }
    languages(w, m);
    let mut seed = [&b"SeedFile"[..], &512_000u32.to_le_bytes()].concat();
    (0..8).for_each(|_| seed.extend(m.cpu.random().to_le_bytes()));
    let k = w.reg.make(r"\Registry\Machine\SYSTEM\RNG");
    w.reg.set(k, "Seed", crate::windows::reg::BINARY, seed);
    exports_of_security(w, m);
    hosts(w, m);
    ready_pieces(w, m);
    hives(w, m);
    providers(w);
    for l in include_str!("hal.txt").lines().filter(|l| !l.starts_with('#')) {
        let mut l = l.split(' ');
        let (table, at, func) =
            (l.next().unwrap_or(""), l.next().and_then(|a| u64::from_str_radix(a, 16).ok()), l.next().unwrap_or(""));
        if let (Some(t), Some(at), Some(f)) = (w.symbol(table), at, w.symbol(func)) {
            w.put64(m, t + at, f)
        }
    }
}

const FAST_MUTEXES: &str = "SepRmNotifyMutex CmpDelayFreeRMLock CmpRmListLock CmpTransactionListLock CmpDelayedCloseTableLock CmpSIDMappingLock
    CmpPostLock WheapLiveDumpLock ExpWorkerSwapinMutex ExpEnvironmentLock RawGlobalLock PopIrpWorkerMutex PopVolumeLock PopSettingLock
    PopShutdownListMutex PopDisableSleepMutex KiUserCodePatchMutex KiDynamicProcessorLock PnpKsrNotifyLock PnpNotificationInProgressLock
    PiProfileDeviceListLock PiResourceListLock PnpRebuildPowerRelationsQueueLock PiUEventClientRegistrationListLock PiUEventUsermodeEventQueueLock
    PiUEventBroadcastEventQueueLock PnpDeviceReferenceTableLock PnpBusTypeGuidLock PnpTargetDeviceNotifyLock PnpDeviceClassNotifyLock
    PnpDeferredRegistrationLock PnpHwProfileNotifyLock IoInvalidateBusRelationsMutex IoStatusBlockRangeTableLock DbgkpProcessDebugPortMutex
    CcBcbTrimNotificationListLock HalpIrtLock HalpAcpiTableCacheLock";

/// Extension hosts of the kernel (ExRegisterExtension): number, variable of the host, functions it
/// offers. Hosts that exist only under a hypervisor are missing.
const HOSTS: &[(u16, &str, &str, u64, &str)] = &[
    (1, "ExpPcwExtensionHost", "", 0, "ExpPcwHostCallback"),
    (2, "SepAuthExtensionHost", "", 0, ""),
    (3, "SepBCryptExtensionHost", "", 0, ""),
    (4, "PspNetRateControlExtensionHost", "", 0, ""),
    (5, "PspBamExtensionHost", "PspBamHostInterface", 0, ""),
    (6, "IopIoRateExtensionHost", "IopIoRateHostTable", 0, ""),
    (7, "PspDamExtensionHost", "", 0, ""),
    (8, "VmpExtensionHost", "VmpHostInterface", 0, ""),
    (9, "PspMmcssExtensionHost", "PspMmcssHostInterface", 0, ""),
    (10, "PspHwTraceExtensionHost", "PspHwTraceHostInterface", 0, ""),
    (11, "EtwpHwTraceExtensionHost", "VmpHostInterface", 0x100, ""),
    (13, "PspOctExtensionHost", "PspOctHostInterface", 0, ""),
    (14, "PspSecExtensionHost", "PspSecHostInterface", 0, ""),
    (19, "PspDxgExtensionHost", "PspDxgHostInterface", 0, "PspDxgExtensionHostCallback"),
];

const PIECES: &[(u32, &str, u32, u32, &[u8; 4], u16)] = &[
    (5, "ObpNameBufferLookasideList", 1, 0xf8, b"ObNm", 16),
    (7, "IopCompletionLookasideList", 0x200, 0x38, b"Icp ", 32),
    (8, "ExpScratchBufferLookasideList", 0x200, 0x4f0, b"Scbf", 16),
];

fn providers(w: &mut Windows) {
    use crate::windows::{reg, wide0};
    const ROOT: &str = r"\Registry\Machine\SYSTEM\CurrentControlSet\Control\Cryptography";
    const NAME: &str = "Microsoft Primitive Provider";
    let multi = |l: &[&str]| l.iter().flat_map(|t| wide0(t)).chain([0, 0]).collect::<Vec<u8>>();
    for l in include_str!("wdf.txt").lines().filter(|l| !l.starts_with('#')) {
        let [class, version, service, file] = l.split(' ').collect::<Vec<_>>()[..] else { continue };
        w.driver_service(service, &format!(r"System32\drivers\{file}"));
        let k = w
            .reg
            .make(&format!(r"\Registry\Machine\SYSTEM\CurrentControlSet\Control\Wdf\Kmdf\{class}\Versions\{version}"));
        w.reg.set(k, "Service", reg::SZ, wide0(service))
    }
    let mut set = |path: String, values: &[(&str, u32, Vec<u8>)]| {
        let k = w.reg.make(&format!(r"{ROOT}\{path}"));
        values.iter().for_each(|(n, t, v)| w.reg.set(k, n, *t, v.clone()))
    };
    let number = |v: u32| v.to_le_bytes().to_vec();
    set(format!(r"Providers\{NAME}\KM"), &[("Image", reg::SZ, wide0("cng.sys"))]);
    set(r"Configuration\Local\Default".into(), &[("Flags", reg::DWORD, number(0))]);
    for l in include_str!("crypto.txt").lines().filter(|l| !l.starts_with('#')) {
        let l: Vec<&str> = l.split(' ').collect();
        let [nr, kind, funcs @ ..] = &l[..] else { continue };
        let all = [("", reg::SZ, wide0(kind)), ("Functions", reg::MULTI, multi(funcs))];
        set(format!(r"Providers\{NAME}\KM\{nr}"), &[&all[..], &[("Flags", reg::DWORD, number(1))]].concat());
        set(format!(r"Configuration\Local\Default\{nr}"), &all);
        for f in funcs {
            set(
                format!(r"Configuration\Local\Default\{nr}\{f}"),
                &[("Flags", reg::DWORD, number(0)), ("Providers", reg::MULTI, multi(&[NAME]))],
            )
        }
    }
}

fn hives(w: &mut Windows, m: &mut Machine) {
    const ONE: u64 = 0xb8;
    let Some(list) = w.symbol("CmpMachineHiveList") else { return };
    for i in 0..16 {
        let at = list + i * ONE;
        if peek_n(m, at, 8) == 0 {
            break;
        }
        w.put32(m, at + 0x74, 1);
        w.put64(m, at + 0x90, 0);
        w.put_list(m, at + 0x98, &[])
    }
}

fn ready_pieces(w: &mut Windows, m: &mut Machine) {
    let (Some(take), Some(give), Some(head)) =
        (w.symbol("ExAllocatePoolZero"), w.symbol("ExFreePool"), w.symbol("ExSystemLookasideListHead"))
    else {
        return;
    };
    let mut chain = vec![];
    for (i, var, kind, size, t, most) in PIECES {
        let Some(at) = w.symbol(var) else { continue };
        let b = Bytes::new()
            .u64(0)
            .u64(0)
            .u16(2)
            .u16(*most)
            .u32(0)
            .u32(0)
            .u32(0)
            .u32(0)
            .u32(*kind)
            .u32(tag(t))
            .u32(*size)
            .u64(take)
            .u64(give);
        w.put(m, at, &b.to(0x80).0);
        chain.push(at + 0x40);
        for c in 0..w.ke().cores.len() {
            let p = w.ke().cores[c].prcb;
            for f in ["P", "L"] {
                w.set(m, p, "_KPRCB", &format!("PPLookasideList[{i}].{f}"), at)
            }
        }
    }
    w.put_list(m, head, &chain);
    let (Some(take), Some(give)) = (w.symbol("ExAllocatePoolWithTag"), w.symbol("ExFreePool")) else { return };
    let mut chains = [vec![], vec![]];
    for l in include_str!("pieces.txt").lines().filter(|l| !l.starts_with('#')) {
        let [var, paged, size, t] = l.split(' ').collect::<Vec<_>>()[..] else { continue };
        let (Some(at), Ok(size)) = (w.symbol(var), u32::from_str_radix(size, 16)) else { continue };
        let kind = if paged == "1" { 1 } else { 0x200 };
        let t: [u8; 4] = t.replace('_', " ").as_bytes().try_into().unwrap_or(*b"    ");
        let b = Bytes::new()
            .u64(0)
            .u64(0)
            .u16(4)
            .u16(256)
            .u32(0)
            .u32(0)
            .u32(0)
            .u32(0)
            .u32(kind)
            .u32(tag(&t))
            .u32(size)
            .u64(take)
            .u64(give);
        w.put(m, at, &b.to(0x80).0);
        chains[(kind == 1) as usize].push(at + 0x40)
    }
    for (l, c) in ["ExNPagedLookasideListHead", "ExPagedLookasideListHead"].iter().zip(chains) {
        if let Some(at) = w.symbol(l) {
            w.put_list(m, at, &c)
        }
    }
    if let (Some(at), Some(t)) =
        (w.symbol("WmipSystemSubjectContext"), w.procs.get(&SYSTEM).map(|p| p.token).and_then(|t| w.show_object(m, t)))
    {
        w.put(m, at, &Bytes::new().u64(0).u32(0).u32(0).u64(t).u64(SYSTEM as u64).0)
    }
}

fn hosts(w: &mut Windows, m: &mut Machine) {
    let Some(head) = w.symbol("ExpHostList") else { return };
    let mut chain = vec![head];
    for (id, var, table, plus, tells) in HOSTS {
        let Some(var) = w.symbol(var) else { continue };
        let Some(at) = w.pool(m, 0x88, tag(b"ExHE"), false, true) else { return };
        let table = w.symbol(table).map_or(0, |t| t + plus);
        let tells = w.symbol(tells).unwrap_or(0);
        let b = Bytes::new()
            .u64(0)
            .u64(0)
            .u64(*id as u64)
            .u64(1)
            .u64(0)
            .u64(at + 0x78)
            .u64(1)
            .u64(0)
            .u64(tells)
            .u64(0)
            .u64(0)
            .u64(1)
            .to(0x78);
        m.cpu.poke(at, &b.u64(1).u64(table).0);
        w.put64(m, var, at);
        chain.push(at)
    }
    for (i, at) in chain.iter().enumerate() {
        let (next, last) = (chain[(i + 1) % chain.len()], chain[(i + chain.len() - 1) % chain.len()]);
        w.put(m, *at, &Bytes::new().u64(next).u64(last).0)
    }
}

fn debugger_block(w: &mut Windows, m: &mut Machine) {
    const LEN: usize = 0x3a0;
    let all = ["KdDebuggerDataBlock", "KdpDebuggerDataListHead", "KdpDataBlockEncoded", "KiWaitNever", "KiWaitAlways"]
        .map(|n| w.symbol(n));
    let [Some(at), Some(list), Some(flag), Some(never), Some(always)] = all else { return };
    let mut b = vec![0; LEN];
    m.cpu.peek(at, &mut b);
    // KdRegisterDebuggerDataBlock: a list with this single entry, KDBG and the length, then the base
    // of the kernel
    b[..0x20].copy_from_slice(
        &Bytes::new().u64(list).u64(list).u32(u32::from_le_bytes(*b"KDBG")).u32(LEN as u32).u64(w.ke().layout.nt).0,
    );
    w.put(m, list, &[at.to_le_bytes(), at.to_le_bytes()].concat());
    let (never, always) = (peek_n(m, never, 8), peek_n(m, always, 8));
    let hide = |v: u64| ((v ^ always).swap_bytes() ^ flag).rotate_right(never as u32 & 63) ^ never;
    let b: Vec<u8> = b.chunks(8).flat_map(|v| hide(u64::from_le_bytes(v.try_into().unwrap())).to_le_bytes()).collect();
    w.put(m, at, &b);
    w.put(m, flag, &[1])
}

pub const SHAPES: &[(&str, &str)] = &[
    ("PspHostSiloGlobals", "_ESERVERSILO_GLOBALS"),
    ("KdDebuggerDataBlock", "_KDDEBUGGER_DATA64"),
    ("MiState", "_MI_SYSTEM_INFORMATION"),
    ("KiInitialProcess", "_KPROCESS"),
    ("KiInitialThread", "_KTHREAD"),
];

fn languages(w: &mut Windows, m: &mut Machine) {
    const T: &str = "_ESERVERSILO_GLOBALS";
    let Some(at) = w.symbol("PspHostSiloGlobals") else { return };
    let file = |w: &mut Windows, m: &mut Machine, name: &str| {
        let d = crate::windows::misc::find_nls(m, &format!("System32/{name}")).ok().and_then(|n| m.file_whole(n))?;
        let to = w.pool(m, d.len() as u64, tag(b"Nls "), true, false)?;
        m.cpu.poke(to, &d);
        Some((to, d))
    };
    let empty = w.symbol("NlsEmptyLeadByteInfoTable").unwrap_or(0);
    if empty != 0 {
        w.put(m, empty, &[0; 512])
    }
    for (name, table, data, lead) in [
        ("C_1252.NLS", "DefaultAcpTableInfo", "ActiveCodePageData", "LeadByteInfo"),
        ("C_437.NLS", "DefaultOemTableInfo", "OemCodePageData", "OemLeadByteInfo"),
    ] {
        let Some((to, d)) = file(w, m, name) else { continue };
        let word = |i: usize| crate::pe::u16_at(&d, i * 2).unwrap_or(0);
        let head = word(0) as usize;
        let (first, back) = (head + 1, head + 1 + word(head) as usize);
        let ranges = first + 257 + if word(first + 256) != 0 { 256 } else { 0 };
        let at_word = |i: usize| to + i as u64 * 2;
        let b = (1..7).fold(Bytes::new(), |b, i| b.u16(word(i))).u16((word(ranges) != 0) as u16);
        let b = b
            .raw(d.get(14..26).unwrap_or(&[0; 12]))
            .to(0x20)
            .u64(at_word(first))
            .u64(at_word(back))
            .u64(at_word(ranges))
            .u64(if word(ranges) != 0 { at_word(ranges + 1) } else { 0 })
            .0;
        if let Some(f) = w.off(T, &format!("RtlNlsState.{table}")) {
            w.put(m, at + f.at as u64, &b)
        }
        w.set(m, at, T, &format!("RtlNlsState.{data}"), to);
        w.set(m, at, T, &format!("RtlNlsState.{lead}"), empty)
    }
    if let Some((to, d)) = file(w, m, "l_intl.nls") {
        let up = crate::pe::u16_at(&d, 0).unwrap_or(0) as u64;
        for (f, v) in
            [("CaseMappingData", to), ("UnicodeUpcaseTable844", to + 2), ("UnicodeLowercaseTable844", to + 2 + up * 2)]
        {
            w.set(m, at, T, &format!("RtlNlsState.{f}"), v)
        }
    }
    for (name, v) in [("NlsAnsiCodePage", 1252u16), ("NlsOemCodePage", 437)] {
        w.var(m, name, &v.to_le_bytes());
    }
    let root = w.at(at, T, "NtSystemRoot");
    if root != 0 {
        w.put_text(m, root, r"C:\WINDOWS")
    }
    w.set(m, at, T, "State", 0);
    let build = w.sys.build.0 as u64;
    w.set(m, at, T, "ContainerBuildNumber", build);
}

fn exports_of_security(w: &mut Windows, m: &mut Machine) {
    let Some(at) = w.symbol("SeExports") else { return };
    let to = w.new_veil(m, "SE_EXPORTS", "", SE_EXPORTS.len() as u32 * 8, 0);
    w.put64(m, at, to);
    for (i, (_, what)) in SE_EXPORTS.iter().enumerate() {
        let v = match what {
            Se::Right(n) => *n as u64,
            Se::Unknown => continue,
            Se::Sid(a, s) => {
                let b = token::sid(*a, s).bytes();
                let p = w.pool(m, b.len() as u64, tag(b"Se  "), true, true).unwrap_or(0);
                m.cpu.poke(p, &b);
                p
            }
        };
        w.put64(m, to + i as u64 * 8, v)
    }
}

enum Se {
    Right(u32),
    Sid(u64, &'static [u32]),
    Unknown,
}
use Se::{Right, Sid};
/// SE_EXPORTS from `ntifs.h`, with 8 bytes per entry. Privileges are given by number.
const SE_EXPORTS: &[(&str, Se)] = &[
    ("SeCreateTokenPrivilege", Right(2)),
    ("SeAssignPrimaryTokenPrivilege", Right(3)),
    ("SeLockMemoryPrivilege", Right(4)),
    ("SeIncreaseQuotaPrivilege", Right(5)),
    ("SeUnsolicitedInputPrivilege", Right(6)),
    ("SeTcbPrivilege", Right(7)),
    ("SeSecurityPrivilege", Right(8)),
    ("SeTakeOwnershipPrivilege", Right(9)),
    ("SeLoadDriverPrivilege", Right(10)),
    ("SeCreatePagefilePrivilege", Right(15)),
    ("SeIncreaseBasePriorityPrivilege", Right(14)),
    ("SeSystemProfilePrivilege", Right(11)),
    ("SeSystemtimePrivilege", Right(12)),
    ("SeProfileSingleProcessPrivilege", Right(13)),
    ("SeCreatePermanentPrivilege", Right(16)),
    ("SeBackupPrivilege", Right(17)),
    ("SeRestorePrivilege", Right(18)),
    ("SeShutdownPrivilege", Right(19)),
    ("SeDebugPrivilege", Right(20)),
    ("SeAuditPrivilege", Right(21)),
    ("SeSystemEnvironmentPrivilege", Right(22)),
    ("SeChangeNotifyPrivilege", Right(23)),
    ("SeRemoteShutdownPrivilege", Right(24)),
    ("SeNullSid", Sid(0, &[0])),
    ("SeWorldSid", Sid(1, &[0])),
    ("SeLocalSid", Sid(2, &[0])),
    ("SeCreatorOwnerSid", Sid(3, &[0])),
    ("SeCreatorGroupSid", Sid(3, &[1])),
    ("SeNtAuthoritySid", Sid(5, &[])),
    ("SeDialupSid", Sid(5, &[1])),
    ("SeNetworkSid", Sid(5, &[2])),
    ("SeBatchSid", Sid(5, &[3])),
    ("SeInteractiveSid", Sid(5, &[4])),
    ("SeLocalSystemSid", Sid(5, &[18])),
    ("SeAliasAdminsSid", Sid(5, &[32, 544])),
    ("SeAliasUsersSid", Sid(5, &[32, 545])),
    ("SeAliasGuestsSid", Sid(5, &[32, 546])),
    ("SeAliasPowerUsersSid", Sid(5, &[32, 547])),
    ("SeAliasAccountOpsSid", Sid(5, &[32, 548])),
    ("SeAliasSystemOpsSid", Sid(5, &[32, 549])),
    ("SeAliasPrintOpsSid", Sid(5, &[32, 550])),
    ("SeAliasBackupOpsSid", Sid(5, &[32, 551])),
    ("SeAuthenticatedUsersSid", Sid(5, &[11])),
    ("SeRestrictedSid", Sid(5, &[12])),
    ("SeAnonymousLogonSid", Sid(5, &[7])),
    ("SeUndockPrivilege", Right(25)),
    ("SeSyncAgentPrivilege", Right(26)),
    ("SeEnableDelegationPrivilege", Right(27)),
    ("SeLocalServiceSid", Sid(5, &[19])),
    ("SeNetworkServiceSid", Sid(5, &[20])),
    ("SeManageVolumePrivilege", Right(28)),
    ("SeImpersonatePrivilege", Right(29)),
    ("SeCreateGlobalPrivilege", Right(30)),
    ("SeTrustedCredManAccessPrivilege", Right(31)),
    ("SeRelabelPrivilege", Right(32)),
    ("SeIncreaseWorkingSetPrivilege", Right(33)),
    ("SeTimeZonePrivilege", Right(34)),
    ("SeCreateSymbolicLinkPrivilege", Right(35)),
    ("SeIUserSid", Sid(5, &[17])),
    ("SeUntrustedMandatorySid", Sid(16, &[0])),
    ("SeLowMandatorySid", Sid(16, &[4096])),
    ("SeMediumMandatorySid", Sid(16, &[8192])),
    ("SeHighMandatorySid", Sid(16, &[12288])),
    ("SeSystemMandatorySid", Sid(16, &[16384])),
    ("SeOwnerRightsSid", Sid(3, &[4])),
    ("SeAllAppPackagesSid", Sid(15, &[2, 1])),
    ("SeUserModeDriversSid", Sid(5, &[84, 0, 0, 0, 0, 0])),
    ("SeProcTrustWinTcbSid", Sid(19, &[1024, 8192])),
    ("SeTrustedInstallerSid", Sid(5, &[80, 956_008_885, 3_418_522_649, 1_831_038_044, 1_853_292_631, 2_271_478_464])),
    ("SeDelegateSessionUserImpersonatePrivilege", Right(36)),
    ("SeAppSiloSid", Se::Unknown),
    ("SeAppSiloVolumeRootMinimalCapabilitySid", Se::Unknown),
    ("SeAppSiloProfilesRootMinimalCapabilitySid", Se::Unknown),
    ("SeAppSiloPromptForAccessCapabilitySid", Se::Unknown),
    ("SeAppSiloAccessToPublisherDirectoryCapabilitySid", Se::Unknown),
    ("SeAllRestrictedAppPackagesSid", Sid(15, &[2, 2])),
];

pub fn se_export(at: u32) -> &'static str {
    SE_EXPORTS.get(at as usize / 8).map_or("an entry the header does not have", |e| e.0)
}

/// Drivers that were loaded and unloaded during boot, as on a real system.
const GONE: &[(&str, u64, u64)] = &[
    ("dump_storport.sys", 0x1_0000, 9),
    ("dump_stornvme.sys", 0x3_e000, 9),
    ("dump_dumpfve.sys", 0x2_0000, 9),
    ("hwpolicy.sys", 0x1_1000, 7),
    ("dam.sys", 0x1_a000, 8),
    ("WdBoot.sys", 0x1_8000, 5),
];

fn unloaded(w: &mut Windows, m: &mut Machine) {
    let (Some(list), Some(last)) = (w.symbol("MmUnloadedDrivers"), w.symbol("MmLastUnloadedDriver")) else { return };
    let Some(at) = w.pool(m, 50 * 40, tag(b"MmDT"), false, true) else { return };
    for (i, (name, size, seconds)) in GONE.iter().enumerate() {
        let base = Arc::make_mut(&mut w.k().layout).image(*size, i as u64 * 7);
        let t = filetime(m.unix() - m.now() + seconds * 1_000_000_000);
        w.unloaded_entry(m, at + i as u64 * 40, name, base, *size, t)
    }
    w.put64(m, list, at);
    w.put32(m, last, GONE.len() as u32)
}

impl Windows {
    pub fn unloaded_entry(&mut self, m: &mut Machine, at: u64, name: &str, base: u64, size: u64, t: u64) {
        self.put_text(m, at, name);
        m.cpu.poke(at + 16, &[base.to_le_bytes(), (base + size).to_le_bytes(), t.to_le_bytes()].concat());
    }
}

fn services(w: &mut Windows, m: &mut Machine) {
    let (Some(table), Some(limit), Some(args)) =
        (w.symbol("KiServiceTable"), w.symbol("KiServiceLimit"), w.symbol("KiArgumentTable"))
    else {
        return;
    };
    let base = w.ke().layout.nt;
    let n = peek_n(m, limit, 4).min(0x1000);
    for i in 0..n {
        let rva = peek_n(m, table + i * 4, 4);
        let words = peek_n(m, args + i, 1);
        let v = ((base + rva).wrapping_sub(table) << 4) as u32 | (words / 4) as u32;
        m.cpu.poke(table + i * 4, &v.to_le_bytes());
    }
    let one = Bytes::new().u64(table).u64(0).u64(n).u64(args).0;
    for name in ["KeServiceDescriptorTable", "KeServiceDescriptorTableShadow", "KeServiceDescriptorTableFilter"] {
        if let Some(at) = w.symbol(name) {
            w.put(m, at, &one);
            w.put(m, at + 32, &[0; 32])
        }
    }
}

pub fn is_listed(name: &str) -> bool {
    MODULES.lines().any(|l| l.trim().eq_ignore_ascii_case(name))
}

const MODULES: &str = include_str!("modules.txt");
fn modules(w: &mut Windows, m: &mut Machine) {
    for i in 0..w.ke().images.len() {
        w.list_image(m, i)
    }
    for l in MODULES.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let name = l.trim();
        if w.image_named(name).is_some() {
            continue;
        }
        let Some((node, path)) = w.kernel_file(m, name) else { continue };
        let Some((size, start, mix, pdata, time)) = size_of(m, node) else { continue };
        let base = Arc::make_mut(&mut w.k().layout).image(size, mix);
        let i = Image {
            name: name.into(),
            path: path.into(),
            base,
            size,
            node: Some(node),
            known: Default::default(),
            entry: 0,
            mapped: false,
            connected: false,
            driver: 0,
            start,
            pdata,
            exports: Default::default(),
        };
        let images = Arc::make_mut(&mut w.k().images);
        images.push(i);
        let n = images.len() - 1;
        w.k().misc.stamps.insert(base, time);
        w.list_image(m, n)
    }
    w.show_known(m)
}

impl Windows {
    /// PiDDBCacheTable: every driver that was looked up in the database of blocked drivers, which
    /// excludes boot drivers. An AVL tree by name and timestamp.
    pub fn show_known(&mut self, m: &mut Machine) {
        let (Some(table), Some(list)) = (self.symbol("PiDDBCacheTable"), self.symbol("PiDDBCacheList")) else { return };
        let boot = |w: &Windows, n: &str| {
            w.reg
                .find(&format!(r"{}\{n}", crate::windows::services::ROOT))
                .and_then(|k| w.reg.value(k, "Start"))
                .is_some_and(|v| v.data.first() == Some(&0))
        };
        let all = self
            .ke()
            .images
            .iter()
            .filter(|i| i.name.to_lowercase().ends_with(".sys") && !boot(self, &i.name[..i.name.len() - 4]));
        let mut all: Vec<(String, u32)> = all
            .map(|i| {
                (i.name.to_string(), self.ke().misc.stamps.get(&i.base).copied().unwrap_or_else(|| stamp(m, i.base)))
            })
            .collect();
        all.sort_by_key(|x| (x.0.to_uppercase(), x.1));
        const ONE: u64 = 0x60;
        let names: Vec<Vec<u8>> = all.iter().map(|x| to_wide(&x.0)).collect();
        let len = all.len() as u64 * ONE + names.iter().map(|n| n.len() as u64 + 2).sum::<u64>();
        let Some(at) = self.pool(m, len.max(16), tag(b"PDDB"), true, true) else { return };
        let node = |i: usize| at + i as u64 * ONE;
        fn part(
            from: usize,
            to: usize,
            up: u64,
            node: &dyn Fn(usize) -> u64,
            out: &mut Vec<(usize, u64, u64, u64, i8)>,
        ) -> (u64, i8) {
            if from >= to {
                return (0, 0);
            }
            let i = (from + to) / 2;
            let (l, a) = part(from, i, node(i), node, out);
            let (r, b) = part(i + 1, to, node(i), node, out);
            out.push((i, up, l, r, b - a));
            (node(i), 1 + a.max(b))
        }
        let mut links = vec![];
        let (root, depth) = part(0, all.len(), table, &node, &mut links);
        let mut text = at + all.len() as u64 * ONE;
        let mut places = vec![];
        for n in &names {
            places.push(text);
            text += n.len() as u64 + 2
        }
        for (i, up, l, r, lean) in links {
            let n = names[i].len() as u16;
            let b = Bytes::new()
                .u64(up)
                .u64(l)
                .u64(r)
                .u8(lean as u8)
                .to(0x30)
                .u16(n)
                .u16(n + 2)
                .u32(0)
                .u64(places[i])
                .u32(all[i].1)
                .u32(0);
            m.cpu.poke(node(i), &b.0);
            m.cpu.poke(places[i], &names[i]);
        }
        let entries: Vec<u64> = (0..all.len()).map(|i| node(i) + 0x20).collect();
        self.put_list(m, list, &entries);
        let [cmp, take, give] =
            ["PiCompareDDBCacheEntries", "ExAllocatePool", "ExFreePool"].map(|n| self.symbol(n).unwrap_or(0));
        let b = Bytes::new()
            .u64(table)
            .u64(0)
            .u64(root)
            .u64(0)
            .u64(0)
            .u32(0)
            .u32(all.len() as u32)
            .u32(depth as u32)
            .u32(0)
            .u64(0)
            .u64(0)
            .u64(cmp)
            .u64(take)
            .u64(give)
            .u64(0);
        self.put(m, table, &b.0);
        let old = std::mem::replace(&mut self.k().misc.known_at, at);
        if old != 0 {
            self.free_pool(m, old);
        }
    }
}

fn stamp(m: &Machine, base: u64) -> u32 {
    peek_n(m, base + peek_n(m, base + 0x3c, 4).min(0x1000) + 8, 4) as u32
}

fn size_of(m: &Machine, node: Id) -> Option<(u64, u32, u64, (u32, u32), u32)> {
    let mut b = vec![0; 0x1000];
    let n = m.sys.world.files.get(node)?.data()?.read(0, &mut b);
    let (pe, _) = crate::pe::Pe::head(&b[..n]).ok()?;
    Some((
        pe.span() as u64,
        pe.entry,
        pe.time as u64 ^ pe.size as u64 >> 12,
        (pe.dirs[3].rva, pe.dirs[3].size),
        pe.time,
    ))
}

fn first_thread(w: &mut Windows, m: &mut Machine) -> Result<(), String> {
    let fail = |_| "the first system thread could not be created".to_string();
    let first = w.system_thread(m, "ExpWorkerThread", 0).map_err(fail)?;
    w.k().worker = first;
    w.base_wait(m, first, kernel_step!(run::next_job), &[]);
    for core in 0..w.ke().cores.len() as u32 {
        let t = w.system_thread(m, "KiIdleLoop", core).map_err(fail)?;
        w.k().cores[core as usize].idle = t;
        w.k().sides.get_mut(&t).unwrap().idle = true;
        w.base_wait(m, t, kernel_step!(run::idle_runs), &[core as u64]);
        let (prcb, e) = (w.ke().cores[core as usize].prcb, w.ke().sides[&t].ethread);
        w.set(m, prcb, "_KPRCB", "IdleThread", e);
        w.set(m, prcb, "_KPRCB", "CurrentThread", e);
        w.set(m, prcb, "_KPRCB", "SchedulerAssist", 0)
    }
    for (i, n) in played::THREADS.iter().enumerate() {
        if w.symbol(n).is_some() {
            let t = w.system_thread(m, n, i as u32).map_err(fail)?;
            w.base_wait(m, t, kernel_step!(stands), &[])
        }
    }
    Ok(())
}

pub const NOTHING: &str = "an event that never occurs";
fn stands(w: &mut Windows, m: &mut Machine, _: &[u64]) -> Ans {
    Err(w.sleep_until_ready(m, None, kernel_step!(|_, _, _| Ok(0)), kernel_step!(stands), &[], NOTHING.into()))
}

fn at_once(_: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(1)
}

impl Windows {
    fn base_wait(&mut self, m: &mut Machine, tid: u32, then: Act, data: &[u64]) {
        let l = Later { ready: Work(kernel_step!(at_once)), then: Work(then), data: data.into(), asked: None };
        self.k().sides.get_mut(&tid).unwrap().later = Some(Arc::new(l));
        if let Some(t) = m.sys.threads.iter_mut().find(|t| t.id == tid) {
            t.wait = Some(Wait { until: None, on: "its first task".into(), what: Arc::new([]) })
        }
    }

    pub fn user_page(m: &Machine, at: u64) -> bool {
        at >> 47 == 0 && m.cpu.mem.region(at).is_some_and(|r| r.prot & (R | W) != 0)
    }
}
