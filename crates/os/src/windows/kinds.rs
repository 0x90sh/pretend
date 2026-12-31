//! Object types: their indices, valid access rights and generic mappings.

use super::*;

pub struct Kind {
    pub name: &'static str,
    valid: u32,
    wide: [u32; 4],
    refused: u32,
    secured: bool,
    counted: bool,
    /// 1 for `PagedPool`, 512 for `NonPagedPoolNx`.
    pool: u32,
    size: [u32; 2],
    some: bool,
}

const fn k(
    name: &'static str,
    valid: u32,
    wide: [u32; 4],
    refused: u32,
    flags: [u8; 3],
    pool: u32,
    size: [u32; 2],
) -> Kind {
    let [secured, counted, some] = flags;
    Kind { name, valid, wide, refused, secured: secured == 1, counted: counted == 1, pool, size, some: some == 1 }
}

impl Kind {
    pub fn valid(&self) -> u32 {
        self.valid
    }

    pub fn refused(&self) -> u32 {
        self.refused
    }

    pub fn pool(&self) -> u32 {
        self.pool
    }
}

pub fn all() -> &'static [Kind] {
    KINDS
}

/// In the order of their type index, which starts at 2.
const KINDS: &[Kind] = &[
    k("Type", 0x1f_0001, [0x2_0000, 0x2_0000, 0x2_0000, 0xf_0001], 0x100, [0, 0, 1], 512, [0, 312]),
    k("Directory", 0xf_000f, [0x2_0003, 0x2_000c, 0x2_0003, 0xf_000f], 0x100, [1, 0, 1], 1, [88, 344]),
    k("SymbolicLink", 0xf_ffff, [0x2_0001, 0x2_0000, 0x2_0001, 0xf_0001], 0x100, [0, 0, 1], 1, [88, 40]),
    k("Token", 0x1f_01ff, [0x2_001a, 0x2_01e0, 0x2_0005, 0xf_01ff], 0x100, [1, 0, 1], 1, [88, 0]),
    k("Session", 0x1f_0003, [0x2_0001, 0x2_0002, 0x12_0001, 0xf_0003], 0, [1, 0, 1], 512, [0, 128]),
    k("Job", 0x1f_003f, [0x2_0004, 0x2_000b, 0x12_0000, 0x1f_003f], 0, [1, 0, 1], 512, [0, 1920]),
    k("Process", 0x1f_ffff, [0x2_0410, 0x2_0bea, 0x12_1001, 0x1f_ffff], 0xb0, [1, 0, 1], 512, [4096, 2200]),
    k("Thread", 0x1f_ffff, [0x2_0048, 0x2_0437, 0x12_1800, 0x1f_ffff], 0xb0, [1, 0, 1], 512, [0, 2032]),
    k("Partition", 0x1f_0003, [0x2_0001, 0x2_0002, 0x12_0001, 0x1f_0003], 0x10, [1, 0, 1], 512, [0, 232]),
    k("UserApcReserve", 0xf_0003, [0x2_0001, 0x2_0002, 0x2_0000, 0xf_0003], 0xb0, [0, 0, 1], 512, [0, 184]),
    k("IoCompletionReserve", 0xf_0003, [0x2_0001, 0x2_0002, 0x2_0000, 0xf_0003], 0xb0, [0, 0, 1], 512, [0, 176]),
    k("ActivityReference", 0x1f_0000, [0x2_0000, 0x2_0000, 0x2_0000, 0x1f_0000], 0x192, [0, 0, 0], 1, [96, 0]),
    k("ProcessStateChange", 0x1f_0001, [0x2_0000, 0x2_0001, 0x2_0001, 0xf_0001], 0x92, [0, 0, 0], 1, [112, 0]),
    k("ThreadStateChange", 0x1f_0001, [0x2_0000, 0x2_0001, 0x2_0001, 0xf_0001], 0x92, [0, 0, 0], 1, [112, 0]),
    k("CpuPartition", 0x1f_0007, [0x2_0001, 0x2_0002, 0x2_0004, 0xf_0007], 0, [0, 0, 1], 512, [0, 120]),
    k("SchedulerSharedData", 0x1f_0001, [0x2_0000, 0x2_0001, 0x2_0001, 0xf_0001], 0x92, [0, 0, 1], 512, [248, 88]),
    k("PsSiloContextPaged", 0x1f_0000, [0x2_0000, 0x2_0000, 0x2_0000, 0xf_0000], 0, [0, 0, 1], 1, [88, 0]),
    k("PsSiloContextNonPaged", 0x1f_0000, [0x2_0000, 0x2_0000, 0x2_0000, 0xf_0000], 0, [0, 0, 1], 512, [0, 88]),
    k("DebugObject", 0x1f_000f, [0x2_0001, 0x2_0002, 0x12_0000, 0x1f_000f], 0, [1, 0, 0], 512, [0, 88]),
    k("Event", 0x1f_0003, [0x2_0001, 0x2_0002, 0x12_0000, 0x1f_0003], 0x100, [0, 0, 1], 512, [0, 112]),
    k("Mutant", 0x1f_0001, [0x2_0001, 0x2_0000, 0x12_0000, 0x1f_0001], 0x100, [0, 0, 1], 512, [0, 144]),
    k("Callback", 0x1f_0001, [0x2_0000, 0x2_0001, 0x12_0000, 0x1f_0001], 0x100, [0, 0, 1], 512, [0, 88]),
    k("Semaphore", 0x1f_0003, [0x2_0001, 0x2_0002, 0x12_0000, 0x1f_0003], 0x100, [0, 0, 1], 512, [0, 120]),
    k("Timer", 0x1f_0003, [0x2_0001, 0x2_0002, 0x12_0000, 0x1f_0003], 0x100, [0, 0, 1], 512, [0, 416]),
    k("IRTimer", 0x1f_0003, [0x2_0001, 0x2_0002, 0x12_0000, 0x1f_0003], 0x100, [0, 0, 1], 512, [0, 256]),
    k("Profile", 0xf_0001, [0x2_0001, 0x2_0001, 0x2_0001, 0xf_0001], 0x100, [0, 0, 0], 512, [0, 424]),
    k("KeyedEvent", 0x1f_0003, [0x2_0001, 0x2_0002, 0x2_0000, 0xf_0003], 0, [0, 0, 1], 1, [88, 0]),
    k("WindowStation", 0xf_037f, [0x2_0303, 0x2_001c, 0x2_0060, 0xf_037f], 0x130, [1, 1, 1], 512, [0, 288]),
    k("Desktop", 0xf_01ff, [0x2_0041, 0x2_00be, 0x2_0100, 0xf_01ff], 0x130, [1, 1, 1], 512, [0, 5560]),
    k("Composition", 0xf_0003, [0x2_0001, 0x2_0002, 0x2_0000, 0xf_0003], 0x130, [1, 1, 1], 512, [0, 24]),
    k("RawInputManager", 0xf_0003, [0x2_0001, 0x2_0002, 0x2_0000, 0xf_0003], 0x130, [1, 1, 1], 512, [0, 1120]),
    k("CoreMessaging", 0xf_0000, [0x2_0000, 0x2_0000, 0x2_0000, 0xf_0000], 0x130, [1, 1, 1], 512, [0, 104]),
    k("ActivationObject", 0xf_0003, [0x2_0001, 0x2_0002, 0x2_0000, 0xf_0003], 0x130, [1, 1, 1], 1, [80, 0]),
    k("TpWorkerFactory", 0xf_00ff, [0x2_0008, 0x2_0004, 0x2_0003, 0xf_00ff], 0x100, [0, 0, 1], 512, [0, 760]),
    k("Adapter", 0x1f_01ff, [0x12_0089, 0x12_0116, 0x12_00a0, 0x1f_01ff], 0x100, [0, 0, 0], 512, [0, 88]),
    k("Controller", 0x1f_01ff, [0x12_0089, 0x12_0116, 0x12_00a0, 0x1f_01ff], 0x100, [0, 0, 0], 512, [0, 160]),
    k("Device", 0x1f_01ff, [0x12_0089, 0x12_0116, 0x12_00a0, 0x1f_01ff], 0x100, [0, 0, 1], 512, [0, 424]),
    k("Driver", 0x1f_01ff, [0x12_0089, 0x12_0116, 0x12_00a0, 0x1f_01ff], 0x100, [0, 0, 1], 512, [0, 424]),
    k("IoCompletion", 0x1f_0003, [0x2_0001, 0x2_0002, 0x12_0000, 0x1f_0003], 0x110, [0, 0, 1], 512, [0, 168]),
    k("WaitCompletionPacket", 0x1f_0001, [0x2_0001, 0x2_0001, 0x2_0001, 0xf_0001], 0x110, [0, 0, 1], 512, [0, 200]),
    k("File", 0x1f_01ff, [0x12_0089, 0x12_0116, 0x12_00a0, 0x1f_01ff], 0x130, [0, 1, 1], 512, [1024, 384]),
    k("IoRing", 0x10_0000, [0, 0, 0, 0], 0x1dd2, [0, 0, 0], 512, [0, 296]),
    k("TmTm", 0xf_003f, [0x2_0001, 0x2_001e, 0x2_0000, 0xf_003f], 0x100, [1, 0, 1], 512, [0, 1048]),
    k("TmTx", 0x1f_007f, [0x12_0001, 0x12_003e, 0x12_0018, 0x1f_007f], 0x100, [1, 0, 0], 512, [0, 816]),
    k("TmRm", 0x1f_007f, [0x12_0001, 0x12_007e, 0x12_005c, 0x1f_007f], 0x100, [1, 1, 1], 512, [0, 128]),
    k("TmEn", 0xf_001f, [0x2_0001, 0x2_001e, 0x2_001c, 0xf_001f], 0x100, [1, 0, 0], 512, [0, 112]),
    k("ALPC Port", 0x1f_0001, [0x2_0001, 0x1_0001, 0, 0x1f_0001], 0x80, [0, 1, 1], 512, [0, 608]),
    k("Section", 0x1f_001f, [0x2_0005, 0x2_0002, 0x2_0008, 0xf_001f], 0x100, [0, 0, 1], 1, [152, 0]),
    k("Key", 0x1f_003f, [0x2_0019, 0x2_0006, 0x2_0039, 0xf_003f], 0x30, [1, 0, 1], 1, [200, 0]),
    k("RegistryTransaction", 0x1f_003f, [0x12_0001, 0x12_003e, 0x12_0018, 0x1f_003f], 0x30, [1, 0, 1], 1, [120, 0]),
    k("DmaAdapter", 0x1f_0000, [0x2_0000, 0x2_0000, 0x2_0000, 0x1f_0000], 0x100, [0, 0, 1], 512, [0, 88]),
    k("EnergyTracker", 0x1f_0001, [0, 0, 0, 0], 0x192, [0, 0, 1], 1, [752, 0]),
    k("PowerRequest", 0x1f_0000, [0x2_0000, 0x2_0000, 0x2_0000, 0x1f_0000], 0x192, [0, 1, 1], 512, [0, 272]),
    k("WmiGuid", 0x1f_1fff, [0x1, 0x2, 0x10, 0x12_1fff], 0x100, [1, 0, 1], 512, [0, 256]),
    k("EtwRegistration", 0x804, [0x2_000d, 0x2_0062, 0x2_1e90, 0x2_1eff], 0x100, [1, 1, 1], 512, [0, 224]),
    k("EtwSessionDemuxEntry", 0x10_0000, [0x2_000d, 0x2_0062, 0x2_1e90, 0x2_1eff], 0x100, [0, 1, 0], 1, [136, 0]),
    k("EtwConsumer", 0x400, [0x2_000d, 0x2_0062, 0x2_1e90, 0x2_1eff], 0x100, [1, 1, 1], 512, [0, 264]),
    k("CoverageSampler", 0x1f_0001, [0, 0, 0, 0], 0x192, [0, 0, 0], 1, [1824, 0]),
    k("PcwObject", 0x1f_0003, [0x1, 0x2, 0, 0xf_0003], 0x132, [0, 0, 1], 1, [144, 0]),
    k("FilterConnectionPort", 0x1f_0001, [0x2_0001, 0x1_0001, 0, 0x1f_0001], 0x100, [1, 0, 1], 512, [0, 432]),
    k("FilterCommunicationPort", 0x1f_0001, [0x2_0001, 0x1_0001, 0, 0x1f_0001], 0x100, [0, 0, 1], 512, [0, 432]),
    k("DxgkSharedResource", 0x1f_0001, [0x2_0000, 0x2_0001, 0x2_0000, 0xf_0001], 0x100, [1, 1, 1], 1, [104, 0]),
    k(
        "DxgkSharedKeyedMutexObject",
        0x1f_0000,
        [0x2_0000, 0x2_0000, 0x2_0000, 0x1f_0000],
        0x100,
        [1, 1, 0],
        1,
        [104, 0],
    ),
    k("DxgkSharedSyncObject", 0x1f_0003, [0x2_0001, 0x2_0002, 0x12_0000, 0x1f_0003], 0x100, [1, 1, 1], 1, [104, 0]),
    k("DxgkSharedSwapChainObject", 0x1f_0000, [0x2_0000, 0x2_0000, 0x2_0000, 0x1f_0000], 0x100, [1, 1, 0], 1, [104, 0]),
    k("DxgkDisplayManagerObject", 0x1f_0000, [0x2_0000, 0x2_0000, 0x2_0000, 0x1f_0000], 0x100, [1, 1, 1], 1, [104, 0]),
    k(
        "DxgkSharedProtectedSessionObject",
        0x1f_0000,
        [0x2_0000, 0x2_0000, 0x2_0000, 0x1f_0000],
        0x100,
        [1, 1, 0],
        1,
        [104, 0],
    ),
    k("DxgkSharedBundleObject", 0x1f_0003, [0x2_0001, 0x2_0003, 0x12_0000, 0x1f_0003], 0x100, [1, 1, 0], 1, [104, 0]),
    k("DxgkCompositionObject", 0x1f_0003, [0x2_0001, 0x2_0002, 0x2_0000, 0xf_0003], 0x100, [1, 1, 1], 1, [104, 0]),
    k("DxgkDisplayMuxSwitch", 0x1f_0000, [0x2_0000, 0x2_0000, 0x2_0000, 0x1f_0000], 0x100, [1, 0, 0], 1, [88, 0]),
    k("NdisCmState", 0x1f_003f, [0, 0, 0, 0], 0, [1, 0, 0], 512, [16, 88]),
    k("NdisThreadState", 0x1f_0000, [0x2_0000, 0x2_0000, 0x2_0000, 0x1f_0000], 0x100, [0, 0, 0], 512, [32, 88]),
    k("VRegConfigurationContext", 0x1f_0000, [0x2_0000, 0x2_0000, 0x2_0000, 0xf_0000], 0x100, [0, 0, 1], 1, [184, 0]),
    k("CrossVmEvent", 0x1f_0003, [0x2_0001, 0x2_0002, 0x12_0000, 0x1f_0003], 0x100, [0, 0, 0], 512, [0, 168]),
    k("CrossVmMutant", 0x1f_0001, [0x2_0001, 0x2_0000, 0x12_0000, 0x1f_0001], 0x100, [0, 0, 0], 512, [0, 320]),
];

fn row(name: &str) -> (usize, &'static Kind) {
    let i = KINDS.iter().position(|t| t.name == name).unwrap_or(0);
    (i + 2, &KINDS[i])
}

pub fn index(name: &str) -> usize {
    row(name).0
}

pub fn secured(name: &str) -> bool {
    row(name).1.secured
}

pub fn map(name: &str) -> secure::Map {
    row(name).1.wide
}

pub fn rights(name: &str, want: u32) -> u32 {
    let k = row(name).1;
    let mut r = secure::widen(&k.wide, want & !secure::MOST);
    if want & secure::MOST != 0 {
        r |= k.wide[3]
    }
    implied(name, r & (k.valid | 0x0100_0000))
}

pub fn implied(name: &str, r: u32) -> u32 {
    let more: &[(u32, u32)] = match name {
        "Process" => &[(0x200, 0x2000), (0x400, 0x1000)],
        "Thread" => &[(2, 0x1000), (0x20, 0x400), (0x40, 0x800)],
        _ => &[],
    };
    more.iter().filter(|x| r & x.0 != 0).fold(r, |r, x| r | x.1)
}

fn describe(i: usize, own: u32, at: u64) -> Vec<u8> {
    let (index, k) = (i + 2, &KINDS[i]);
    let count = own + if k.some { 300 + index as u32 * 97 } else { 0 };
    let text = to_wide(k.name);
    let n = text.len() as u16;
    let b = Bytes::new().u16(n).u16(n + 2).u32(0).u64(at + 0x68).u32(count).u32(count + count / 3);
    let b = b.to(0x40).u32(k.refused).u32(k.wide[0]).u32(k.wide[1]).u32(k.wide[2]).u32(k.wide[3]).u32(k.valid);
    let b = b.u8(k.secured as u8).u8(k.counted as u8).u8(index as u8).u8(0).u32(k.pool).u32(k.size[0]).u32(k.size[1]);
    b.to(0x68).raw(&text).u16(0).0
}

pub fn info(w: &Windows, name: Option<&str>, at: u64) -> Vec<u8> {
    let own = |k: &Kind| w.objs.iter().filter(|(_, o)| o.kind.type_name() == k.name).count() as u32;
    if let Some(n) = name {
        let i = row(n).0 - 2;
        return describe(i, own(&KINDS[i]), at);
    }
    let mut out = Bytes::new().u32(KINDS.len() as u32).to(8);
    for (i, k) in KINDS.iter().enumerate() {
        let one = describe(i, own(k), at + out.0.len() as u64);
        out = out.raw(&one).pad(8)
    }
    out.0
}
