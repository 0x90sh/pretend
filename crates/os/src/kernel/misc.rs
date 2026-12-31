//! Kernel services without a module of their own: notification callbacks, power, features,
//! MSRs and ports, and the state that other modules share.

use super::ob::Thing;
use super::*;
use pretend_core::mem::PAGE;

#[derive(Clone, Keep)]
pub struct Callback {
    pub kind: Box<str>,
    pub handle: u64,
    pub func: u64,
    pub context: u64,
    pub args: [u64; 4],
}

#[derive(Clone, Keep)]
pub struct Watcher {
    pub handle: u64,
    pub altitude: Arc<str>,
    pub context: u64,
    /// Object type, operations (1 create, 2 duplicate), routine before and after.
    pub kinds: Vec<(Box<str>, u32, u64, u64)>,
}

#[derive(Clone, Default, Keep)]
pub struct State {
    pub texts: Arc<Vec<Arc<str>>>,
    pub cookie: u8,
    pub sessions: BTreeMap<u32, u64>,
    pub hidden: BTreeMap<u64, (u64, u64)>,
    pub seen_as: Option<u32>,
    pub first_at: Arc<BTreeMap<u64, u64>>,
    pub cleared: BTreeMap<(u32, u64), u64>,
    pub failures: BTreeMap<String, u32>,
    pub kept: BTreeSet<u64>,
    pub tops: BTreeMap<u64, u32>,
    pub starting: bool,
    pub system_objs: u32,
    pub raw: u32,
    pub ipis: BTreeMap<usize, u64>,
    pub own_entries: BTreeSet<u32>,
    pub frames_full: u32,
    pub tried: BTreeSet<String>,
    pub let_go: BTreeSet<u32>,
    pub spare_veils: BTreeMap<(u32, u32), Vec<u64>>,
    pub images_take: BTreeMap<u64, u64>,
    pub dying: BTreeSet<u64>,
    pub installed: u32,
    pub news: VecDeque<news::News>,
    pub tables: BTreeMap<u32, handles::Table>,
    pub inside: Vec<(u32, u32, Work, Vec<u64>)>,
    /// Steps that the data of another step names by their position.
    pub acts: Vec<Work>,
    pub rights: BTreeMap<u64, Arc<Vec<u8>>>,
    pub stamps: BTreeMap<u64, u32>,
    pub known_at: u64,
    pub by_hand: bool,
    /// Processes (twice their id) and threads (twice their id plus one) that must not run before
    /// drivers were notified.
    pub held: BTreeSet<u64>,
    pub passed: bool,
    pub callbacks: Vec<Callback>,
    pub watchers: Vec<Watcher>,
    pub volume: u64,
    pub config: u64,
    pub calls: BTreeMap<u32, Vec<(u32, A)>>,
    pub wmi: Vec<u64>,
    pub cancel_lock: bool,
    pub extensions: BTreeMap<(u64, u64), u64>,
    pub absent: u32,
    pub next: u64,
}

impl Windows {
    pub fn keep_callback(&mut self, m: &mut Machine, kind: &str, func: u64, context: u64) -> Ans {
        if self.ke().misc.callbacks.len() >= 10_000 {
            return Err(Out::St(st::INSUFFICIENT_RESOURCES));
        }
        let handle = if kind == "bugcheck" {
            context
        } else {
            self.pool(m, 0x20, tag(b"CbRg"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?
        };
        self.k().misc.callbacks.push(Callback { kind: kind.into(), handle, func, context, args: [0; 4] });
        Ok(handle)
    }

    pub fn drop_callback(&mut self, kind: &str, handle: u64) -> bool {
        let l = &mut self.k().misc.callbacks;
        let n = l.len();
        l.retain(|c| &*c.kind != kind || c.handle != handle && c.func != handle);
        l.len() < n
    }

    pub fn drop_frames(&mut self, m: &mut Machine) {
        let sp = m.cpu.regs.r[RSP as usize];
        let Some(low) = m.cpu.mem.region(sp).map(|r| r.start) else { return };
        let f = &mut self.side(m).frames;
        let mut left = vec![];
        while f.last().is_some_and(|f| f.below(sp, low)) {
            left.extend(f.pop())
        }
        let (tid, n) = (m.tid(), f.len());
        self.k().misc.inside.retain(|i| i.0 != tid || (i.1 as usize) < n);
        tm::frames_left(self, m, tid, left)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tell_image(
        &mut self,
        m: &mut Machine,
        pid: u32,
        path: &str,
        base: u64,
        size: u64,
        system: bool,
        then: Act,
        data: &[u64],
    ) -> Ans {
        if self.ke().ps.images.is_empty() {
            return then(self, m, data);
        }
        let name = to_wide(path);
        let room = self
            .pool(m, 0x60 + name.len() as u64 + 2, tag(b"Psop"), false, true)
            .ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
        self.text_at(m, room, room + 0x60, &name);
        let f = crate::windows::file::File::new(path, path, crate::windows::file::Body::Std(0));
        let file = self.show_file(m, 0, &f).unwrap_or(0);
        let flags = 3 | if system { 0x100 } else { 0 } | if file != 0 { 0x400 } else { 0 };
        m.cpu
            .poke(room + 0x18, &Bytes::new().u64(0x38).u32(flags).u32(0).u64(base).u64(0).u64(size).u64(0).u64(file).0);
        let mut d = vec![room, pid as u64, 0, data.len() as u64];
        d.extend(data);
        let n = self.keep_act(then);
        d.extend([n, file]);
        next_image(self, m, &d)
    }

    pub(super) fn token(&self) -> u64 {
        0x1000 + self.ke().misc.next * 0x10
    }

    pub fn keep_act(&mut self, a: Act) -> u64 {
        self.k().misc.keep_act(a)
    }

    pub fn kept_act(&self, n: u64) -> Result<Act, Out> {
        self.ke().misc.kept_act(n)
    }
}

const NO_STEP: &str = "a system operation cannot continue, its next step is missing";

impl State {
    fn keep_act(&mut self, a: Act) -> u64 {
        if let Some(i) = self.acts.iter().position(|x| std::ptr::fn_addr_eq(x.0, a)) {
            return i as u64;
        }
        self.acts.push(Work(a));
        self.acts.len() as u64 - 1
    }

    fn kept_act(&self, n: u64) -> Result<Act, Out> {
        self.acts.get(n as usize).map(|x| x.0).ok_or_else(|| Out::Unknown(NO_STEP.into()))
    }
}

fn next_image(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (room, pid, i, n) = (a[0], a[1], a[2] as usize, a[3] as usize);
    let (rest, then) = (&a[4..4 + n], w.kept_act(a[4 + n])?);
    let Some((f, _)) = w.ke().ps.images.get(i).copied() else {
        w.free_pool(m, room);
        if a[5 + n] != 0 {
            w.deref(m, a[5 + n]);
        }
        return then(w, m, rest);
    };
    let what = format!("image callback {}", w.place_name(f));
    let mut d = a[..6 + n].to_vec();
    d[2] += 1;
    Err(w.call(m, "PsCallImageNotifyRoutines", &what, f, &[room, pid, room + 0x20], kernel_step!(next_image), &d))
}

pub fn object_callbacks(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (version, n) = (peek_n(m, a[0], 2), peek_n(m, a[0] + 2, 2));
    if version != 0x100 || n == 0 || n > 64 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    if w.ke().misc.watchers.len() >= 1000 {
        return Err(Out::St(st::INSUFFICIENT_RESOURCES));
    }
    let altitude = text(m, a[0] + 8)?;
    let (context, list) = (peek_n(m, a[0] + 0x18, 8), peek_n(m, a[0] + 0x20, 8));
    if w.ke().misc.watchers.iter().any(|x| *x.altitude == altitude) {
        return Err(Out::St(st::FLT_INSTANCE_ALTITUDE_COLLISION));
    }
    let mut kinds = vec![];
    for i in 0..n {
        let at = list + i * 0x20;
        let kind = peek_n(m, peek_n(m, at, 8), 8);
        let Some(Thing::Type(nr)) = w.kobj(kind).cloned() else { return Err(Out::St(st::INVALID_PARAMETER)) };
        let name = crate::windows::kinds::all().get((nr as usize).wrapping_sub(2)).map_or("", |k| k.name);
        let (ops, before, after) = (peek_n(m, at + 8, 4) as u32, peek_n(m, at + 0x10, 8), peek_n(m, at + 0x18, 8));
        if !matches!(name, "Process" | "Thread" | "Desktop") || ops & 3 == 0 || before == 0 && after == 0 {
            return Err(Out::St(st::INVALID_PARAMETER));
        }
        if [before, after].iter().any(|f| *f != 0 && !w.may_register(m, *f)) {
            return Err(Out::St(st::ACCESS_DENIED));
        }
        kinds.push((name.into(), ops, before, after))
    }
    let name = to_wide(&altitude);
    let handle = w
        .pool(m, 0x42 + n * 0x40 + name.len() as u64, tag(b"ObCb"), false, true)
        .ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
    m.cpu.poke(handle, &Bytes::new().u16(0x100).u16(n as u16).u32(0).u64(context).0);
    w.text_at(m, handle + 0x10, handle + 0x40 + n * 0x40, &name);
    w.k().misc.watchers.push(Watcher { handle, altitude: altitude.into(), context, kinds });
    w.link_watchers(m);
    m.cpu.poke(a[1], &handle.to_le_bytes());
    Ok(0)
}

pub fn object_callbacks_end(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    w.k().misc.watchers.retain(|x| x.handle != a[0]);
    w.link_watchers(m);
    w.free_pool(m, a[0]);
    Ok(0)
}

impl Windows {
    fn link_watchers(&mut self, m: &mut Machine) {
        for kind in ["Process", "Thread", "Desktop"] {
            let t = self.type_at(kind);
            let mut all: Vec<(u64, u64)> = vec![];
            for x in self.ke().misc.watchers.clone() {
                for (i, (k, ops, before, after)) in x.kinds.iter().enumerate().filter(|k| *k.1 .0 == *kind) {
                    let at = x.handle + 0x40 + i as u64 * 0x40;
                    let _ = k;
                    m.cpu.poke(
                        at + 0x10,
                        &Bytes::new().u32(*ops).u32(1).u64(x.handle).u64(t).u64(*before).u64(*after).u64(0).0,
                    );
                    let height = x.altitude.parse::<f64>().unwrap_or(0.0).to_bits();
                    all.push((height, at))
                }
            }
            all.sort_by(|a, b| b.cmp(a));
            let l: Vec<u64> = all.iter().map(|a| a.1).collect();
            let head = self.at(t, "_OBJECT_TYPE", "CallbackList");
            self.put_list(m, head, &l)
        }
    }
}

/// Read-only MSRs (Intel SDM volume 4, AMD APM volume 2). Writing one raises an exception, which
/// some drivers test because hypervisors often let the write through.
pub fn is_read_only(m: &Machine, nr: u32) -> bool {
    let intel = !m.cpu.profile.model().brand.contains("AMD");
    match nr {
        0xfe | 0x179 => true,
        0x17 | 0x35 | 0xcf | 0x10a | 0x198 | 0x345 | 0x38e | 0x480..=0x493 => intel,
        0x606 | 0x611 | 0x614 | 0x619 | 0x639 | 0x641 => intel,
        // x2APIC: ID, version, PPR, LDR, ISR, TMR, IRR, current count
        0x802 | 0x803 | 0x80a | 0x80d | 0x810..=0x827 | 0x839 => true,
        _ => false,
    }
}

/// MSR values right after boot. `Err` if this processor does not have the register.
pub fn msr(m: &Machine, nr: u32) -> Option<Result<u64, ()>> {
    let p = &m.cpu.profile;
    let intel = !p.model().brand.contains("AMD");
    let (base, turbo) = p.model().speeds();
    // in steps of the bus clock, which is 133 MHz for these two
    let ratio = |mhz: u32| match p.model().name {
        "nehalem" | "westmere" => (mhz as u64 * 3 + 200) / 400,
        _ => mhz as u64 / 100,
    };
    let (base, turbo) = (ratio(base), ratio(turbo));
    // architectural LBRs replace the legacy ones. That the position register is gone is documented,
    // that the other legacy registers are gone too is assumed
    let new_list = pretend_core::model::cpuid(&m.cpu, 7, 0)[3] >> 19 & 1 != 0;
    Some(Ok(match nr {
        0x1c8 | 0x1c9 | 0x680..=0x69f | 0x6c0..=0x6df | 0xdc0..=0xddf if new_list => return Some(Err(())),
        0x1db | 0x1dc | 0x40..=0x47 | 0x60..=0x67 if new_list && intel => return Some(Err(())),
        0x1dd | 0x1de | 0x1e0 if new_list => 0,
        0x14ce if new_list => 0,
        0x14cf if new_list => 32,
        // from, to and info of each LBR. Branches are not recorded, so there is no answer once they
        // are enabled
        0x1500..=0x151f | 0x1600..=0x161f | 0x1200..=0x121f if new_list => {
            match pretend_core::x86sys::msr(&m.cpu, 0x14ce) & 1 {
                0 => 0,
                _ => return None,
            }
        }
        // no processor has registers outside these three ranges, hypervisors define their own there
        0x2000..=0xbfff_ffff | 0xc000_3000..=0xc000_ffff | 0xc002_0000.. => return Some(Err(())),
        0xc000_2000..=0xc000_2fff if intel => return Some(Err(())),
        0xc001_0000..=0xc001_ffff if intel => return Some(Err(())),
        0 | 1 if intel => 0,
        0x17 => 0x4 << 50,
        0x8b => 0x32 << 32,
        // IA32_FEATURE_CONTROL: locked, VMX allowed outside SMX
        0x3a => 5,
        0x3b => 0,
        0x48 => 1,
        0x49 => return Some(Err(())),
        0xce => base << 8 | 0x8 << 40 | 0x30 << 24,
        0xe7 | 0xe8 => p.cycles(m.cpu.tsc()),
        0xfe => 0x0d0a,
        0x10a => 0x0000_0000_0000_2c6b,
        0x140 => 0,
        0x179 => 0x0f00_0c14,
        0x17a => 0,
        0x186..=0x18d => 0,
        0x198 => 0x2100_0000_0000 | base << 8,
        0x199 => base << 8,
        0x19a => 0,
        0x19b | 0x1b2 => 0,
        0x19c => 0x8840_0000,
        0x19d => return Some(Err(())),
        0x1a0 => 0x0085_0089,
        0x1a2 => 0x0064_0000,
        0x1ad => (0..8).fold(0, |v, i| v | turbo << (i * 8)),
        0x1b0 => 6,
        0x1b1 => 0x8840_0000,
        // MSR_POWER_CTL as the firmware leaves it
        0x1fc => 0x2c_005d,
        0x1d9 => 0,
        0x1c8 | 0x1c9 => 0,
        0x1f2 => 0x7b00_0006,
        0x1f3 => 0xffff_ffff_ff00_0800,
        0x200..=0x213 => 0,
        0x250 | 0x258 | 0x259 | 0x268..=0x26f => 0x0606_0606_0606_0606,
        0x2ff => 0xc06,
        0x309..=0x30c | 0x38d..=0x390 => 0,
        0x345 => 0x2000 | 5,
        0x3f1 => 0,
        0x480 => 0x00da_0400_0000_0013,
        0x481..=0x492 => 0,
        0x560..=0x571 => 0,
        0x600 => 0,
        0x606 => 0x000a_0e03,
        0x610 => 0x0042_83e8_00dd_83e8,
        0x611 => 0x1a2b_3c4d,
        0x6a0 | 0x6a2..=0x6a8 => 0,
        0x6e0 => 0,
        0x770 => 1,
        0x771 => turbo << 24 | base << 16 | 0x0b << 8 | 1,
        0x774 => turbo << 8 | 1,
        0x802 => m.cpu.profile.tsc_aux as u64 & 0xfff,
        0x803 => 0x0106_0015,
        0x808 | 0x80a | 0x80b | 0x828 => 0,
        0x80f => 0x1ff,
        0x810..=0x827 => 0,
        0xda0 => 0,
        0xc000_0103 => p.tsc_aux as u64,
        _ => return None,
    }))
}

pub fn port_read(w: &mut Windows, m: &mut Machine, port: u16, len: u8) -> Option<u64> {
    Some(match port {
        0xcf8 => w.ke().pci.address as u64,
        0xcfc..=0xcff => w.pci_port(m, port, len),
        0x64 => 0x14,
        0x60 => 0,
        0x61 => 0x20,
        0x80 => 0,
        _ if is_free(port, len) => {
            w.say_once(
                m,
                "a driver reads I/O ports without a device. The bus lines stay high, so all bits are 1".into(),
                Sure::Exact,
            );
            (1u64 << (len.min(4) * 8)) - 1
        }
        _ => return None,
    })
}

/// Ports without a device. The chipset uses ports below 0x100, at 0x4d0, 0xcf8 and from 0x1800 on,
/// serial, parallel and graphics devices some between 0x278 and 0x3ff; those are left open.
fn is_free(port: u16, len: u8) -> bool {
    const FREE: &[(u16, u16)] = &[(0x100, 0x1ef), (0x200, 0x26f), (0x400, 0x4cf), (0x4d2, 0xcf7), (0xd00, 0x17ff)];
    FREE.iter().any(|(a, b)| port >= *a && port as u32 + len.max(1) as u32 - 1 <= *b as u32)
}

pub fn port_write(w: &mut Windows, m: &mut Machine, port: u16, len: u8, v: u32) -> bool {
    match port {
        0xcf8 if len == 4 => w.k().pci.address = v,
        0xcfc..=0xcff => w.pci_port_write(m, port, &v.to_le_bytes()[..len.min(4) as usize]),
        0x80 | 0xed => {}
        _ => return false,
    }
    true
}

/// Memory of the legacy BIOS is empty, because the system boots with UEFI.
pub fn firmware_at(_: &Windows, _: &Machine, real: u64, len: u64) -> Option<Vec<u8>> {
    (real >= 0xa_0000 && real + len <= 0x10_0000 && len <= 0x10 * PAGE * 16).then(Vec::new)
}

fn nmi(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let (i, n) = (a[0] as usize, a[1]);
    let l: Vec<(u64, u64)> =
        w.ke().misc.callbacks.iter().filter(|c| &*c.kind == "NMI").map(|c| (c.func, c.context)).collect();
    if n == 0 || l.is_empty() {
        return w.as_before(m);
    }
    let Some((f, context)) = l.get(i).copied() else { return nmi(w, m, &[0, n - 1]) };
    if n > 1 {
        w.say_once(
            m,
            "an NMI for several processors is delivered to the current one, once for each of them".into(),
            Sure::Partial,
        )
    }
    let what = format!("NMI callback {}", w.place_name(f));
    Err(w.cut_in(
        m,
        "KiCallInterruptServiceRoutine",
        &what,
        f,
        &[context, 0],
        kernel_step!(nmi),
        &[i as u64 + 1, n],
        15,
        None,
    ))
}

pub(super) fn zero(_: &mut Windows, _: &mut Machine, _: &[u64]) -> Ans {
    Ok(0)
}

pub(super) fn token_at(w: &mut Windows, m: &mut Machine, to: u64) -> Ans {
    w.k().misc.next += 1;
    let v = w.token();
    if to != 0 {
        m.cpu.poke(to, &v.to_le_bytes());
    }
    Ok(0)
}

fn unlisted(w: &mut Windows, m: &mut Machine) -> Ans {
    w.say_once(
        m,
        "a driver queries the list of devices with known defects, which contains no device of the emulated machine"
            .into(),
        Sure::Partial,
    );
    Err(Out::St(st::NOT_FOUND))
}

fn set_system(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    if a[0] as u32 != 131 {
        return w.system_call(m, "ZwSetSystemInformation", a);
    }
    if a[2] as u32 != 0x18 {
        return Err(Out::St(st::INFO_LENGTH_MISMATCH));
    }
    let [takes, begins, along] = [0, 8, 16].map(|o| peek_n(m, a[1] + o, 8));
    let there = w.symbol("KiEntropyTimingRoutine").map_or(0, |v| peek_n(m, v, 8));
    if takes == 0 || begins == 0 || there != 0 {
        return Err(Out::St(st::INVALID_PARAMETER));
    }
    collects(w, m, &[takes, begins, along, 0])
}

fn collects(w: &mut Windows, m: &mut Machine, a: &[u64]) -> Ans {
    let Some(room) =
        w.ke().nt.facts.as_ref().and_then(|f| f.field("_KPRCB", "EntropyTimingState")).map(|f| f.at as u64 + 4)
    else {
        return unknown("the entropy area of the processor block cannot be located without the kernel symbol file");
    };
    match w.ke().cores.get(a[3] as usize).map(|c| c.prcb) {
        Some(p) => {
            let what = format!("entropy callback on processor {} {}", a[3], w.place_name(a[1]));
            Err(w.call(
                m,
                "KeInitializeEntropySystem",
                &what,
                a[1],
                &[p + room, 0x100, a[2]],
                kernel_step!(collects),
                &[a[0], a[1], a[2], a[3] + 1],
            ))
        }
        None => {
            w.var64(m, "KiEntropyTimingRoutine", a[0]);
            Ok(0)
        }
    }
}

pub const ROWS: Rows = &[
    ("RtlQueryFeatureConfiguration", |_, _, _| Err(Out::St(st::NOT_FOUND))),
    ("RtlQueryFeatureConfigurationChangeStamp", zero),
    ("RtlRegisterFeatureConfigurationChangeNotification", |w, m, a| token_at(w, m, a[3])),
    ("RtlUnregisterFeatureConfigurationChangeNotification", zero),
    ("RtlRecordFeatureUsage", zero),
    ("RtlNotifyFeatureUsage", zero),
    ("RtlRegisterFeatureUsageProvider", zero),
    ("RtlUnregisterFeatureUsageProvider", zero),
    ("RtlArmFeatureUsageProviderFlushNotification", zero),
    ("RtlLogUnexpectedCodepath", zero),
    ("WmiQueryTraceInformation", |_, _, _| Err(Out::St(st::NOT_FOUND))),
    ("WmiTraceMessage", zero),
    ("WmiTraceMessageVa", zero),
    ("WmiGetClock", |_, m, _| Ok(filetime(m.unix()))),
    ("EmClientQueryRuleState", |_, m, a| {
        m.cpu.poke(a[1], &1u32.to_le_bytes());
        Ok(0)
    }),
    ("EmProviderRegister", |w, m, a| token_at(w, m, a[5])),
    ("EmProviderDeregister", zero),
    ("EmClientRuleRegisterNotification", |w, m, a| token_at(w, m, a[3])),
    ("PcwRegister", |w, m, a| token_at(w, m, a[0])),
    ("PcwUnregister", zero),
    ("PcwAddInstance", zero),
    ("PcwCreateInstance", |w, m, a| token_at(w, m, a[0])),
    ("PcwCloseInstance", zero),
    ("SeEtwWriteKMCveEvent", zero),
    ("CveEventWrite", zero),
    ("PoRegisterPowerSettingCallback", |w, m, a| {
        let h = w.keep_callback(m, "power setting", a[2], a[3])?;
        if a[4] != 0 {
            m.cpu.poke(a[4], &h.to_le_bytes());
        }
        Ok(0)
    }),
    ("PoUnregisterPowerSettingCallback", |w, _, a| {
        w.drop_callback("power setting", a[0]);
        Ok(0)
    }),
    ("PoStartNextPowerIrp", zero),
    ("PoSetPowerState", |_, _, a| Ok(if a[1] as u32 == 0 { 1 } else { 1 })),
    ("PoSetSystemState", zero),
    ("PoRegisterSystemState", |_, _, a| Ok(if a[0] == 0 { 0x1000 } else { a[0] })),
    ("PoUnregisterSystemState", zero),
    ("PoRegisterDeviceForIdleDetection", |w, m, _| Ok(w.pool(m, 16, tag(b"Powr"), false, true).unwrap_or(0))),
    ("PoGetSystemWake", zero),
    ("PoSetSystemWake", zero),
    ("PoQueryWatchdogTime", zero),
    ("PoCreatePowerRequest", |w, m, a| w.other_object(m, "a request to stay awake", a[0])),
    ("PoSetPowerRequest", zero),
    ("PoClearPowerRequest", zero),
    ("PoDeletePowerRequest", zero),
    ("PoEndDeviceBusy", zero),
    ("PoStartDeviceBusy", zero),
    ("PoSetDeviceBusyEx", zero),
    ("PoRegisterCoalescingCallback", |w, m, a| token_at(w, m, a[1])),
    ("PoUnregisterCoalescingCallback", zero),
    ("PoSetUserPresent", zero),
    ("PoRegisterPowerThrottlingCallback", |w, m, a| token_at(w, m, a[2])),
    ("RtlGetVersion", |w, m, a| {
        let size = peek_n(m, a[0], 4);
        let build = w.sys.build.0 as u32;
        m.cpu.poke(a[0] + 4, &Bytes::new().u32(10).u32(0).u32(build).u32(2).u16(0).0);
        if size == 0x11c {
            m.cpu.poke(a[0] + 0x114, &Bytes::new().u16(0).u16(0).u16(0x100).u8(1).u8(0).0);
        }
        Ok(0)
    }),
    ("RtlIsStateSeparationEnabled", zero),
    ("RtlIsMultiSessionSku", zero),
    ("RtlIsMultiUsersInSessionSku", zero),
    ("RtlGetPersistedStateLocation", |_, m, a| {
        if a[2] == 0 {
            return Err(Out::St(st::OBJECT_NAME_NOT_FOUND));
        }
        let b = [to_wide(&super::cm::short_text(m, a[2])), vec![0, 0]].concat();
        if a[6] != 0 {
            m.cpu.poke(a[6], &(b.len() as u32).to_le_bytes());
        }
        if (a[5] as u32 as usize) < b.len() || a[4] == 0 {
            return Err(Out::St(st::BUFFER_OVERFLOW));
        }
        m.cpu.poke(a[4], &b);
        Ok(0)
    }),
    ("KseQueryDeviceFlags", |w, m, a| {
        m.cpu.poke(a[2], &[0; 8]);
        unlisted(w, m)
    }),
    ("KseQueryDeviceData", |w, m, _| unlisted(w, m)),
    ("KseQueryDeviceDataList", |w, m, _| unlisted(w, m)),
    ("ZwSetSystemInformation", set_system),
    ("NtSetSystemInformation", set_system),
    ("RtlRandomEx", |_, m, a| {
        let v = m.cpu.random() & 0x7fff_ffff;
        m.cpu.poke(a[0], &(v as u32).to_le_bytes());
        Ok(v)
    }),
    ("SeRegisterImageVerificationCallback", |w, m, a| {
        let h = w.keep_callback(m, "image verification", a[2], a[3])?;
        m.cpu.poke(a[5], &h.to_le_bytes());
        Ok(0)
    }),
    ("SeUnregisterImageVerificationCallback", |w, _, a| {
        w.drop_callback("image verification", a[0]);
        Ok(0)
    }),
    ("HvlQueryConnection", |_, _, _| Err(Out::St(st::INVALID_DEVICE_REQUEST))),
    ("VslCreateSecureSection", |_, _, _| Err(Out::St(st::NOT_SUPPORTED))),
    ("HalSendNMI", |w, m, a| {
        let set = peek_n(m, a[0] + 8, 8);
        let n = (0..w.ke().cores.len()).filter(|i| set >> i & 1 != 0).count() as u64;
        nmi(w, m, &[0, n])
    }),
    // target (2: a KAFFINITY_EX, 3: all, 4: all others, 6: one by number) and vector. The kernel has
    // already recorded what the others have to do
    ("HalpInterruptSendIpi", |w, m, a| {
        const REQUESTS: u8 = 0xe1;
        let all = (1u64 << w.ke().cores.len()) - 1;
        let set = match peek_n(m, a[0], 4) {
            2 => peek_n(m, peek_n(m, a[0] + 8, 8) + 8, 8),
            3 => all,
            4 => all & !(1 << w.core_of(m.tid())),
            6 => 1u64.checked_shl(peek_n(m, a[0] + 8, 4) as u32).unwrap_or(0),
            _ => 0,
        };
        let Some(func) = w.symbol("KiIpiProcessRequests").filter(|_| set != 0 && a[1] as u8 == REQUESTS) else {
            return unknown(format!(
                "interrupt {:#x} for other processors with target type {} is not supported",
                a[1] as u8,
                peek_n(m, a[0], 4)
            ));
        };
        for core in (0..w.ke().cores.len()).filter(|i| set >> i & 1 != 0) {
            let at = match w.ke().misc.ipis.get(&core) {
                Some(at) => *at,
                None => {
                    let at = w.pool(m, 0x40, tag(b"KeIp"), false, true).ok_or(Out::St(st::INSUFFICIENT_RESOURCES))?;
                    w.k().misc.ipis.insert(core, at);
                    at
                }
            };
            if !w.ke().cores[core].dpcs.contains(&at) {
                m.cpu.poke(
                    at,
                    &Bytes::new().u8(19).u8(2).u16(core as u16 + 0x40).u32(0).u64(0).u64(0).u64(func).to(0x40).0,
                );
                w.k().cores[core].dpcs.push_front(at)
            }
        }
        m.yield_now();
        Ok(0)
    }),
];

impl Windows {
    pub fn return_places(&mut self, m: &mut Machine, most: usize) -> Vec<u64> {
        let (mut pc, mut sp) = (m.cpu.regs.pc, m.cpu.regs.r[RSP as usize]);
        let mut out = vec![];
        let bp = m.cpu.regs.r[RBP as usize];
        while out.len() < most && pc >> 63 != 0 {
            out.push(pc);
            let Some(room) = self.room_at(m, pc, bp) else { break };
            sp = sp.wrapping_add(room);
            pc = peek_n(m, sp, 8);
            sp = sp.wrapping_add(8)
        }
        out
    }

    fn room_at(&self, m: &Machine, pc: u64, _: u64) -> Option<u64> {
        let i = self.image_at(pc)?;
        let nt = i.base + peek_n(m, i.base + 0x3c, 4);
        let (rva, size) = (peek_n(m, nt + 24 + 112 + 24, 4), peek_n(m, nt + 24 + 112 + 28, 4));
        let want = (pc - i.base) as u32;
        let (mut lo, mut hi) = (0, size / 12);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let at = i.base + rva + mid * 12;
            if want < peek_n(m, at, 4) as u32 {
                hi = mid
            } else if want >= peek_n(m, at + 4, 4) as u32 {
                lo = mid + 1
            } else {
                let mut room = 0;
                let mut info = i.base + peek_n(m, at + 8, 4);
                for _ in 0..32 {
                    let (flags, n) = (peek_n(m, info, 1) >> 3, peek_n(m, info + 2, 1));
                    let mut k = 0;
                    while k < n {
                        let slot = |j: u64| peek_n(m, info + 4 + j * 2, 2);
                        let (op, x) = (slot(k) >> 8 & 15, slot(k) >> 12);
                        match op {
                            0 => room += 8,
                            1 if x == 0 => {
                                room += slot(k + 1) * 8;
                                k += 1
                            }
                            1 => {
                                room += slot(k + 1) | slot(k + 2) << 16;
                                k += 2
                            }
                            2 => room += x * 8 + 8,
                            4 | 8 => k += 1,
                            5 | 9 => k += 2,
                            10 => room += 0x28 + x * 8,
                            _ => {}
                        }
                        k += 1
                    }
                    if flags & 4 == 0 {
                        break;
                    }
                    info = i.base + peek_n(m, info + 4 + n.next_multiple_of(2) * 2 + 8, 4)
                }
                return Some(room);
            }
        }
        // a leaf function without an unwind entry leaves the stack pointer unchanged
        Some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretend_keep::State as _;

    #[test]
    fn steps_in_the_data_of_a_step_survive_saving() {
        let (first, second) = (kernel_step!(next_image), kernel_step!(nmi));
        let mut s = State::default();
        assert_eq!([first, second, first].map(|f| s.keep_act(f)), [0, 1, 0]);
        let mut o = pretend_keep::Out::default();
        s.put(&mut o);
        let back = State::get(&mut pretend_keep::In::plain(&o.done())).unwrap();
        for (n, f) in [(0, first), (1, second)] {
            assert!(back.kept_act(n).is_ok_and(|x| std::ptr::fn_addr_eq(x, f)))
        }
        for n in [2, nmi as Act as usize as u64, u64::MAX] {
            assert!(back.kept_act(n).is_err(), "{n:#x}")
        }
    }

    /// The base speed in steps of the bus clock, the highest speed, and the cycles since the start.
    #[test]
    fn registers_have_the_speed_of_the_model() {
        let (_, mut m) = crate::kernel::mm::tests::machine();
        for (name, base, turbo) in [("alderlake", 30, 46), ("nehalem", 23, 25), ("epyc", 22, 32)] {
            assert!(m.cpu.profile.set_model(name));
            let read = |nr: u32| msr(&m, nr).unwrap().unwrap();
            assert_eq!([read(0xce) >> 8 & 0xff, read(0x1ad) & 0xff], [base, turbo], "{name}");
            assert_eq!(read(0xe8), m.cpu.time_stamp(), "{name}")
        }
    }
}
