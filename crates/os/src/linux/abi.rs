//! Differences between the processors Linux runs on: registers, call numbers, flags, structure
//! layouts. The rest of the layer uses the numbers of x86 and converts here; all values come from
//! the kernel's public headers.

use super::facts::{self, Fact, Facts};
use super::frames::{self, Frame, Places};
use super::order::{Order, Words};
use super::{show::Row, vdso, Out};
use crate::elf::Elf;
use crate::machine::Machine;
use pretend_core::arch::kinds::{self, Kind};
use pretend_core::arch::{mips, Arch, Slot};
use pretend_core::Regs;
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Of {
    Dev,
    Ino,
    Mode,
    Links,
    Uid,
    Gid,
    Rdev,
    Size,
    Block,
    Blocks,
    Times,
}

pub type Stat = (&'static [(Of, usize, usize)], usize);

pub struct Abi {
    pub arch: Arch,
    pub bits: u32,
    pub big: bool,
    kind: &'static str,
    pub room: [u64; 3],
    pub column: &'static str,
    facts: usize,
    pub machine: &'static str,
    pub platform: &'static str,
    pub folder: &'static str,
    pub hwcap: [u64; 2],
    pub audit: u32,
    nr: &'static str,
    args: &'static [&'static str],
    ret: &'static str,
    pub tls: &'static str,
    clone: [usize; 2],
    pub stat: Stat,
    pub old_stat: Stat,
    pub restorer: bool,
    pub back: &'static [u32],
}

#[derive(Clone, Copy, PartialEq)]
pub enum Turn {
    Flags(Fact),
    Number(Fact),
    Request,
    Option,
    Sock,
    Mask,
    Clone,
}

impl Turn {
    pub fn of(kind: &str) -> Option<Turn> {
        Some(match kind {
            "open" | "nb" => Turn::Flags(Fact::Open),
            "map" => Turn::Flags(Fact::Map),
            "lock" => Turn::Flags(Fact::Lock),
            "sig" => Turn::Number(Fact::Sig),
            "how" => Turn::Number(Fact::How),
            "fcntl" => Turn::Number(Fact::Fcntl),
            "limit" => Turn::Number(Fact::Limit),
            "level" => Turn::Number(Fact::Level),
            "ioctl" => Turn::Request,
            "option" => Turn::Option,
            "sock" => Turn::Sock,
            "mask" => Turn::Mask,
            "clone" => Turn::Clone,
            _ => return None,
        })
    }
}

pub fn wide_at(call: &str) -> &'static [usize] {
    match call {
        "pread64" | "pwrite64" => &[3],
        "truncate" | "ftruncate" | "readahead" | "fadvise64" => &[1],
        "fadvise64_64" | "sync_file_range" => &[1, 3],
        "fallocate" | "fadvise_first" | "sync_file_range2" => &[2, 4],
        "fanotify_mark" => &[2],
        _ => &[],
    }
}

const STAT_X64: Stat = (
    &[
        (Of::Dev, 0, 8),
        (Of::Ino, 8, 8),
        (Of::Links, 16, 8),
        (Of::Mode, 24, 4),
        (Of::Uid, 28, 4),
        (Of::Gid, 32, 4),
        (Of::Rdev, 40, 8),
        (Of::Size, 48, 8),
        (Of::Block, 56, 8),
        (Of::Blocks, 64, 8),
        (Of::Times, 72, 8),
    ],
    144,
);

const STAT_X86: Stat = (
    &[
        (Of::Dev, 0, 8),
        (Of::Ino, 12, 4),
        (Of::Mode, 16, 4),
        (Of::Links, 20, 4),
        (Of::Uid, 24, 4),
        (Of::Gid, 28, 4),
        (Of::Rdev, 32, 8),
        (Of::Size, 44, 8),
        (Of::Block, 52, 4),
        (Of::Blocks, 56, 8),
        (Of::Times, 64, 4),
        (Of::Ino, 88, 8),
    ],
    96,
);

const STAT_NEW: Stat = (
    &[
        (Of::Dev, 0, 8),
        (Of::Ino, 8, 8),
        (Of::Mode, 16, 4),
        (Of::Links, 20, 4),
        (Of::Uid, 24, 4),
        (Of::Gid, 28, 4),
        (Of::Rdev, 32, 8),
        (Of::Size, 48, 8),
        (Of::Block, 56, 4),
        (Of::Blocks, 64, 8),
        (Of::Times, 72, 8),
    ],
    128,
);

const STAT_ARM: Stat = (
    &[
        (Of::Dev, 0, 8),
        (Of::Ino, 12, 4),
        (Of::Mode, 16, 4),
        (Of::Links, 20, 4),
        (Of::Uid, 24, 4),
        (Of::Gid, 28, 4),
        (Of::Rdev, 32, 8),
        (Of::Size, 48, 8),
        (Of::Block, 56, 4),
        (Of::Blocks, 64, 8),
        (Of::Times, 72, 4),
        (Of::Ino, 96, 8),
    ],
    104,
);

const STAT_PPC: Stat = (
    &[
        (Of::Dev, 0, 8),
        (Of::Ino, 8, 8),
        (Of::Mode, 16, 4),
        (Of::Links, 20, 4),
        (Of::Uid, 24, 4),
        (Of::Gid, 28, 4),
        (Of::Rdev, 32, 8),
        (Of::Size, 48, 8),
        (Of::Block, 56, 4),
        (Of::Blocks, 64, 8),
        (Of::Times, 72, 4),
    ],
    104,
);

const STAT_S390X: Stat = (
    &[
        (Of::Dev, 0, 8),
        (Of::Ino, 8, 8),
        (Of::Links, 16, 8),
        (Of::Mode, 24, 4),
        (Of::Uid, 28, 4),
        (Of::Gid, 32, 4),
        (Of::Rdev, 40, 8),
        (Of::Size, 48, 8),
        (Of::Times, 56, 8),
        (Of::Block, 104, 8),
        (Of::Blocks, 112, 8),
    ],
    144,
);

const STAT_MIPS: Stat = (
    &[
        (Of::Dev, 0, 4),
        (Of::Ino, 16, 8),
        (Of::Mode, 24, 4),
        (Of::Links, 28, 4),
        (Of::Uid, 32, 4),
        (Of::Gid, 36, 4),
        (Of::Rdev, 40, 4),
        (Of::Size, 56, 8),
        (Of::Times, 64, 4),
        (Of::Block, 88, 4),
        (Of::Blocks, 96, 8),
    ],
    104,
);

const OLD_STAT: Stat = (
    &[
        (Of::Dev, 0, 4),
        (Of::Ino, 4, 4),
        (Of::Mode, 8, 2),
        (Of::Links, 10, 2),
        (Of::Uid, 12, 2),
        (Of::Gid, 14, 2),
        (Of::Rdev, 16, 4),
        (Of::Size, 20, 4),
        (Of::Block, 24, 4),
        (Of::Blocks, 28, 4),
        (Of::Times, 32, 4),
    ],
    64,
);

const OLD_STAT_MIPS: Stat = (
    &[
        (Of::Dev, 0, 4),
        (Of::Ino, 16, 4),
        (Of::Mode, 20, 4),
        (Of::Links, 24, 4),
        (Of::Uid, 28, 4),
        (Of::Gid, 32, 4),
        (Of::Rdev, 36, 4),
        (Of::Size, 48, 4),
        (Of::Times, 56, 4),
        (Of::Block, 80, 4),
        (Of::Blocks, 84, 4),
    ],
    144,
);

const OLD_STAT_PPC: Stat = (
    &[
        (Of::Dev, 0, 4),
        (Of::Ino, 4, 4),
        (Of::Mode, 8, 4),
        (Of::Links, 12, 2),
        (Of::Uid, 16, 4),
        (Of::Gid, 20, 4),
        (Of::Rdev, 24, 4),
        (Of::Size, 28, 4),
        (Of::Block, 32, 4),
        (Of::Blocks, 36, 4),
        (Of::Times, 40, 4),
    ],
    72,
);

const ROOM: [u64; 3] = [0x7fff_ffff_f000, 0x7fff_f7ff_f000, 0x5555_5555_0000];

const X64: Abi = Abi {
    arch: Arch::X86,
    bits: 64,
    big: false,
    kind: "x64",
    room: [ROOM[0], ROOM[1], 0x5555_5555_4000],
    column: "",
    facts: facts::X86,
    machine: "x86_64",
    platform: "x86_64",
    folder: "x86_64-linux-gnu",
    // same bits as EDX of `cpuid` leaf 1
    hwcap: [0xbfeb_fbff, 2],
    audit: 0xc000_003e,
    nr: "rax",
    args: &["rdi", "rsi", "rdx", "r10", "r8", "r9"],
    ret: "rax",
    tls: "",
    clone: [0, 0],
    stat: STAT_X64,
    old_stat: OLD_STAT,
    restorer: true,
    back: &[],
};

const MIPS: Abi = Abi {
    arch: Arch::Mips,
    bits: 32,
    big: true,
    kind: "mips",
    room: [0x7fff_8000, 0x77ff_f000, 0x5555_0000],
    column: "mips",
    facts: facts::MIPS,
    machine: "mips",
    platform: "",
    folder: "mips-linux-gnu",
    hwcap: [0, 0],
    audit: 8,
    nr: "v0",
    args: &["a0", "a1", "a2", "a3"],
    ret: "v0",
    tls: "userlocal",
    // li v0, 4193; syscall
    stat: STAT_MIPS,
    old_stat: OLD_STAT_MIPS,
    restorer: false,
    back: &[0x2402_1061, 0xc],
    ..X64
};

const MIPS64: Abi = Abi {
    bits: 64,
    kind: "mips64",
    room: [0xff_ffff_f000, 0xff_f7ff_f000, 0xaa_aaaa_0000],
    column: "mips64",
    machine: "mips64",
    folder: "mips64-linux-gnuabi64",
    audit: 0x8000_0008,
    args: &["a0", "a1", "a2", "a3", "t0", "t1"],
    clone: [3, 4],
    // li v0, 5211; syscall
    back: &[0x2402_145b, 0xc],
    ..MIPS
};

const PPC64: Abi = Abi {
    arch: Arch::Ppc,
    big: true,
    kind: "ppc64",
    room: [ROOM[0], ROOM[1], 0x1_0000_0000],
    column: "ppc64",
    facts: facts::PPC,
    machine: "ppc64",
    platform: "power9",
    folder: "powerpc64-linux-gnu",
    hwcap: [0xdc00_2582, 0x8ee0_0000],
    audit: 0x8000_0015,
    nr: "r0",
    args: &["r3", "r4", "r5", "r6", "r7", "r8"],
    ret: "r3",
    tls: "r13",
    clone: [3, 4],
    // addi r1, r1, 128; li r0, 172; sc
    back: &[0x3821_0080, 0x3800_00ac, 0x4400_0002],
    ..X64
};

pub static ALL: [Abi; 13] = [
    X64,
    Abi {
        bits: 32,
        kind: "x86",
        room: [0xffff_e000, 0xf7ff_f000, 0x5655_5000],
        platform: "i686",
        folder: "i386-linux-gnu",
        audit: 0x4000_0003,
        nr: "eax",
        args: &["ebx", "ecx", "edx", "esi", "edi", "ebp"],
        ret: "eax",
        stat: STAT_X86,
        ..X64
    },
    Abi {
        arch: Arch::Arm64,
        kind: "arm64",
        room: ROOM,
        column: "arm64",
        facts: facts::ARM,
        machine: "aarch64",
        platform: "aarch64",
        folder: "aarch64-linux-gnu",
        hwcap: [0x1f_fffb, 0],
        audit: 0xc000_00b7,
        nr: "x8",
        args: &["x0", "x1", "x2", "x3", "x4", "x5"],
        ret: "x0",
        tls: "tpidr_el0",
        clone: [3, 4],
        // mov x8, 139; svc 0
        stat: STAT_NEW,
        back: &[0xd280_1168, 0xd400_0001],
        ..X64
    },
    Abi {
        arch: Arch::Riscv,
        kind: "riscv64",
        room: ROOM,
        column: "riscv64",
        machine: "riscv64",
        platform: "",
        folder: "riscv64-linux-gnu",
        hwcap: [0x112d, 0],
        audit: 0xc000_00f3,
        nr: "a7",
        args: &["a0", "a1", "a2", "a3", "a4", "a5"],
        ret: "a0",
        tls: "tp",
        clone: [3, 4],
        // li a7, 139; ecall
        stat: STAT_NEW,
        restorer: false,
        back: &[0x08b0_0893, 0x73],
        ..X64
    },
    Abi {
        arch: Arch::Arm,
        bits: 32,
        kind: "arm",
        room: [0xbf00_0000, 0xb6ff_f000, 0x40_0000],
        column: "arm",
        facts: facts::ARM,
        machine: "armv7l",
        platform: "v7l",
        folder: "arm-linux-gnueabihf",
        hwcap: [0x0f_b0d6, 0x1f],
        audit: 0x4000_0028,
        nr: "r7",
        args: &["r0", "r1", "r2", "r3", "r4", "r5"],
        ret: "r0",
        tls: "tls",
        // mov r7, 173; svc 0, then the same with 119 for the short frames
        stat: STAT_ARM,
        back: &[0xe3a0_70ad, 0xef00_0000, 0, 0, 0xe3a0_7077, 0xef00_0000],
        ..X64
    },
    MIPS,
    Abi { big: false, kind: "mipsel", folder: "mipsel-linux-gnu", audit: 0x4000_0008, ..MIPS },
    MIPS64,
    Abi { big: false, kind: "mips64el", folder: "mips64el-linux-gnuabi64", audit: 0xc000_0008, ..MIPS64 },
    Abi {
        bits: 32,
        kind: "ppc",
        room: [0xc000_0000, 0xb7ff_f000, 0x40_0000],
        column: "ppc",
        machine: "ppc",
        platform: "ppc7450",
        folder: "powerpc-linux-gnu",
        hwcap: [0x9c00_0000, 0],
        audit: 0x14,
        tls: "r2",
        clone: [0, 0],
        // li r0, 172; sc
        stat: STAT_PPC,
        old_stat: OLD_STAT_PPC,
        back: &[0x3800_00ac, 0x4400_0002],
        ..PPC64
    },
    PPC64,
    Abi {
        big: false,
        kind: "ppc64el",
        machine: "ppc64le",
        folder: "powerpc64le-linux-gnu",
        audit: 0xc000_0015,
        ..PPC64
    },
    Abi {
        arch: Arch::S390x,
        big: true,
        kind: "s390x",
        room: [0x3ff_ffff_f000, 0x3ff_f7ff_f000, 0x2aa_0000_0000],
        column: "s390x",
        machine: "s390x",
        platform: "z15",
        folder: "s390x-linux-gnu",
        hwcap: [0xab37, 0],
        audit: 0x8000_0016,
        nr: "svc",
        args: &["r2", "r3", "r4", "r5", "r6", "r7"],
        ret: "r2",
        tls: "a0",
        clone: [0, 1],
        // svc 173
        stat: STAT_S390X,
        back: &[0x0aad_0000],
        ..X64
    },
];

pub fn slot(r: &Regs, name: &str) -> Slot {
    let f = r.family();
    f.regs
        .iter()
        .chain(f.more)
        .find(|x| x.0 == name)
        .unwrap_or_else(|| panic!("{name} is a register of {:?}", r.arch))
        .1
}

pub type Raw = [u64; 8];
const INDIRECT: u32 = 4000;

impl pretend_keep::State for &'static Abi {
    fn put(&self, o: &mut pretend_keep::Out) {
        ALL.iter().position(|a| std::ptr::eq(a, *self)).unwrap_or(0).put(o)
    }

    fn get(i: &mut pretend_keep::In) -> Result<Self, pretend_keep::Bad> {
        ALL.get(usize::get(i)?).ok_or(pretend_keep::Bad)
    }
}

impl Abi {
    pub fn of(r: &Regs, bits: u32) -> &'static Abi {
        ALL.iter().find(|a| a.arch == r.arch && a.bits == bits && a.big == r.big()).unwrap_or(&ALL[0])
    }

    pub fn here(m: &Machine) -> &'static Abi {
        Self::of(&m.cpu.regs, m.cpu.regs.bits)
    }

    pub fn of_file(machine: u16, bits: u32, big: bool) -> Option<&'static Abi> {
        ALL.iter()
            .find(|a| a.bits == bits && a.big == big && kinds::find(a.kind).and_then(|k| k.machine()) == Some(machine))
    }

    pub fn of_elf(e: &Elf) -> Option<&'static Abi> {
        Self::of_file(e.machine, e.bits, e.big).filter(|a| a.arch != Arch::Mips || a.bits == 64 || e.flags & 0x20 == 0)
    }

    pub fn kind(&self) -> Kind {
        kinds::find(self.kind).expect("the processors here are built")
    }

    pub fn lib_dirs(&self) -> Vec<String> {
        let near = if self.bits == 64 { "lib64" } else { "lib32" };
        let f = self.folder;
        [
            format!("/lib/{f}"),
            format!("/usr/lib/{f}"),
            format!("/{near}"),
            format!("/usr/{near}"),
            "/lib".into(),
            "/usr/lib".into(),
        ]
        .into()
    }

    pub fn order(&self) -> Order {
        if self.big {
            Order::BIG
        } else {
            Order::LITTLE
        }
    }

    pub fn fits(&self, home: &Abi) -> bool {
        let group = |a: Arch| if a == Arch::Arm { Arch::Arm64 } else { a };
        group(self.arch) == group(home.arch) && self.big == home.big
    }

    pub fn seen(&'static self, home: &'static Abi) -> &'static Abi {
        if self.fits(home) {
            self
        } else {
            home
        }
    }

    pub fn number(&self) -> usize {
        ALL.iter().position(|a| std::ptr::eq(a, self)).unwrap_or(0)
    }

    pub fn is_x86(&self) -> bool {
        self.arch == Arch::X86
    }

    fn places(&self, r: &Regs) -> &'static ([Slot; 8], usize) {
        static ONCE: [OnceLock<([Slot; 8], usize)>; ALL.len()] = [const { OnceLock::new() }; ALL.len()];
        ONCE[self.number()].get_or_init(|| {
            let mut v = [Slot::Zero; 8];
            for (to, n) in v.iter_mut().zip([self.nr, self.ret].iter().chain(self.args)) {
                *to = slot(r, n)
            }
            (v, self.args.len())
        })
    }

    pub fn start(&self, k: &Kind, pc: u64) -> Regs {
        let mut r = Regs::default();
        if self.is_x86() {
            (r.pc, r.bits) = (pc, self.bits);
            r.seg = if self.bits == 64 { [0, 0x33, 0x2b, 0, 0, 0] } else { [0x2b, 0x23, 0x2b, 0x2b, 0, 0] };
            return r;
        }
        k.start_below(&mut r);
        match self.arch {
            Arch::Arm => r.write_slot(Slot::Flags, 0x10),
            Arch::Mips => r.mode |= mips::own::LOOSE,
            // a function finds its data through its own address in r12
            Arch::Ppc if self.bits == 64 => r.write_slot(slot(&r, "r12"), pc as u128),
            _ => {}
        }
        r.write_slot(Slot::Pc, pc as u128);
        r
    }

    pub fn even(&self) -> bool {
        !self.is_x86()
    }

    pub fn call(&self, m: &mut Machine) -> (u32, Raw) {
        let r = &m.cpu.regs;
        let (p, n) = self.places(r);
        let get = |s: Slot| if self.bits == 64 { r.read_slot(s) as u64 } else { r.read_slot(s) as u32 as u64 };
        let mut nr = get(p[0]) as u32;
        let mut a: Raw = [0; 8];
        for i in 0..*n {
            a[i] = get(p[2 + i])
        }
        match self.arch {
            // numbers that do not fit into the instruction are passed in r1
            Arch::S390x if nr == 0 => nr = r.r[1] as u32,
            Arch::Mips if self.bits == 32 => {
                let sp = r.sp();
                let mut stack = |i: usize| m.cpu.get_u32(sp + 4 * i as u64).unwrap_or(0) as u64;
                (4..8).for_each(|i| a[i] = stack(i));
                if nr == INDIRECT {
                    nr = a[0] as u32;
                    a.copy_within(1.., 0);
                    a[7] = stack(8)
                }
            }
            _ => {}
        }
        (nr, a)
    }

    pub fn plain(&self, row: &Row, raw: Raw) -> [u64; 6] {
        let mut a = std::array::from_fn(|i| raw[i]);
        if self.is_x86() {
            return a;
        }
        if self.bits == 32 && !row.wide.is_empty() {
            a = self.unpacked(row.wide, &raw)
        }
        match row.own {
            "fadvise_first" | "sync_file_range2" => a[1..if self.bits == 32 { 6 } else { 4 }].rotate_left(1),
            "clone" => a.swap(self.clone[0], self.clone[1]),
            _ => {}
        }
        self.turn(row, &mut a);
        a
    }

    pub fn turn(&self, row: &Row, a: &mut [u64; 6]) {
        for (i, t) in &row.turns {
            let at_socket = *t != Turn::Option || a[*i - 1] == 1;
            if at_socket {
                a[*i] = self.turned(*t, a[*i])
            }
        }
    }

    /// Decodes 64 bit arguments, which start in an even register and on some processors with the
    /// upper half.
    fn unpacked(&self, wide: &[usize], raw: &Raw) -> [u64; 6] {
        let (mut a, mut from, mut to) = ([0; 6], 0, 0);
        let get = |i: usize| raw.get(i).copied().unwrap_or(0);
        while to < 6 {
            if wide.contains(&to) {
                from += from & 1;
                (a[to], a[to + 1]) = if self.big { (get(from + 1), get(from)) } else { (get(from), get(from + 1)) };
                (from, to) = (from + 2, to + 2)
            } else {
                a[to] = get(from);
                (from, to) = (from + 1, to + 1)
            }
        }
        a
    }

    pub fn turned(&self, t: Turn, v: u64) -> u64 {
        let (f, n) = (self.facts(), v as u32);
        (match t {
            Turn::Flags(k) if f.differs(k) => f.flags_from(k, n),
            Turn::Number(k) if f.differs(k) => f.from(k, n),
            Turn::Request => f.request_from(n),
            Turn::Option if f.differs(Fact::Option) => f.from(Fact::Option, n),
            Turn::Sock => f.from(Fact::Type, n & 15) | f.flags_from(Fact::Open, n & !15),
            Turn::Clone => n & !255 | f.from(Fact::Sig, n & 255),
            Turn::Mask if self.mask_len() != 8 => {
                if v == self.mask_len() as u64 {
                    8
                } else {
                    0x100
                }
            }
            _ => return v,
        }) as u64
    }

    pub fn answer(&self, r: &mut Regs, v: u64) {
        let cut = |r: &Regs, v: u64| if r.bits == 64 { v } else { v as u32 as u64 };
        if self.arch == Arch::X86 {
            return r.r[0] = cut(r, v);
        }
        let bad = (-4095..0).contains(&(v as i64));
        let e = if bad { self.facts().to(Fact::Errno, (v as i64).unsigned_abs() as u32) as u64 } else { 0 };
        let v = match self.arch {
            // errors are flagged in a3 and the error number is positive
            Arch::Mips => {
                r.write_slot(slot(r, "a3"), bad as u128);
                if bad {
                    e
                } else {
                    v
                }
            }
            Arch::Ppc => {
                let s = slot(r, "cr0");
                let old = r.read_slot(s);
                r.write_slot(s, old & !1 | bad as u128);
                if bad {
                    e
                } else {
                    v
                }
            }
            _ => {
                if bad {
                    e.wrapping_neg()
                } else {
                    v
                }
            }
        };
        let v = cut(r, v) as u128;
        r.write_slot(self.places(r).0[1], v)
    }

    pub fn pipe_in_regs(&self) -> bool {
        self.arch == Arch::Mips
    }

    pub fn second_answer(&self, r: &mut Regs, v: u64) {
        r.write_slot(slot(r, "v1"), v as u128)
    }

    pub fn again(&self, r: &mut Regs, nr: u32) {
        match self.arch {
            Arch::X86 => {
                r.pc -= 2;
                r.r[0] = nr as u64
            }
            Arch::Arm if r.pc & 1 != 0 => r.pc -= 2,
            Arch::S390x => r.pc -= 2,
            _ => r.pc -= 4,
        }
    }

    pub fn set_tls(&self, r: &mut Regs, v: u64) {
        if self.arch == Arch::S390x {
            r.write_slot(slot(r, "a0"), (v >> 32) as u128);
            return r.write_slot(slot(r, "a1"), v as u32 as u128);
        }
        let s = slot(r, self.tls);
        r.write_slot(s, v as u128)
    }

    /// A function pointer of 64 bit PowerPC ELFv1 refers to a descriptor with the code address and
    /// the data pointer.
    pub fn descriptor(&self, m: &mut Machine, at: u64) -> Option<u64> {
        let (pc, data) = (m.cpu.get_u64(at).ok()?, m.cpu.get_u64(at + 8).ok()?);
        let s = slot(&m.cpu.regs, "r2");
        m.cpu.regs.write_slot(s, data as u128);
        Some(pc)
    }

    pub fn facts(&self) -> &'static Facts {
        Facts::of(self.facts)
    }

    pub fn open_in(&self, v: u64) -> u64 {
        v >> 32 << 32 | self.facts().flags_from(Fact::Open, v as u32) as u64
    }

    pub fn open_out(&self, v: u64) -> u64 {
        self.facts().flags_to(Fact::Open, v as u32) as u64
    }

    pub fn sig_in(&self, v: u32) -> u32 {
        self.facts().from(Fact::Sig, v)
    }

    pub fn sig_out(&self, v: u32) -> u32 {
        self.facts().to(Fact::Sig, v)
    }

    pub fn first_int(&self, v: u64) -> u32 {
        (if self.big && self.bits == 64 { v >> 32 } else { v }) as u32
    }

    pub fn as_first(&self, v: u32) -> u64 {
        if self.big && self.bits == 64 {
            (v as u64) << 32
        } else {
            v as u64
        }
    }

    pub fn status_out(&self, v: u32) -> u32 {
        match (v & 127, v >> 8 & 255) {
            (127, s) if v != 0xffff => v & !0xff00 | self.sig_out(s) << 8,
            (0 | 127, _) => v,
            (s, _) => v & !127 | self.sig_out(s),
        }
    }

    pub fn mask_len(&self) -> usize {
        if self.arch == Arch::Mips {
            16
        } else {
            8
        }
    }

    pub fn mask_bytes(&self, v: u64) -> Vec<u8> {
        let mut b = self.order().bits(self.facts().signals_to(v), self.bits as usize / 8).to_vec();
        b.resize(self.mask_len(), 0);
        b
    }

    pub fn mask_from(&self, b: &[u8]) -> u64 {
        self.facts().signals_from(self.order().from_bits(b, self.bits as usize / 8))
    }

    pub fn get_mask(&self, m: &mut Machine, at: u64) -> Result<u64, Out> {
        let b = m.cpu.read_vec(at, self.mask_len())?;
        Ok(self.mask_from(&b))
    }

    pub fn cpu_text(&self, cores: u64) -> String {
        const ARM64: &str = "fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp";
        const ARM: &str = "swp half thumb 26bit fastmult fpa vfp edsp java iwmmxt crunch thumbee neon vfpv3 vfpv3d16 tls vfpv4 idiva idivt vfpd32";
        const S390: &str = "esan3 zarch stfle msa ldisp eimm dfp edat etf3eh highgprs te vx vxd vxe gs vxe2";
        let can = |all: &str| {
            let on: Vec<&str> =
                all.split(' ').enumerate().filter(|(i, _)| self.hwcap[0] >> i & 1 != 0).map(|x| x.1).collect();
            on.join(" ")
        };
        let who = |n: u32, part: &str| {
            format!("CPU implementer\t: 0x41\nCPU architecture: {n}\nCPU variant\t: 0x3\nCPU part\t: {part}\nCPU revision\t: 1\n\n")
        };
        let each = |f: &dyn Fn(u64) -> String| (0..cores).map(f).collect::<String>();
        match (self.arch, self.bits) {
            (Arch::Arm64, _) => each(&|i| {
                format!("processor\t: {i}\nBogoMIPS\t: 50.00\nFeatures\t: {}\n{}", can(ARM64), who(8, "0xd0c"))
            }),
            (Arch::Arm, _) => each(&|i| {
                format!("processor\t: {i}\nmodel name\t: ARMv7 Processor rev 1 (v7l)\nBogoMIPS\t: 50.00\nFeatures\t: {}\n{}", can(ARM), who(7, "0xc0f"))
            }),
            (Arch::Riscv, _) => each(&|i| {
                format!("processor\t: {i}\nhart\t\t: {i}\nisa\t\t: rv64imafdc_zicntr_zicond_zicsr_zifencei_zba_zbb_zbs\nmmu\t\t: sv48\n\n")
            }),
            (Arch::Mips, bits) => {
                let (model, isa) = if bits == 32 {
                    ("MIPS 24Kc V0.0  FPU V0.0", "mips1 mips2 mips32r1 mips32r2")
                } else {
                    ("MIPS 5KEf V0.0  FPU V0.0", "mips1 mips2 mips3 mips4 mips5 mips32r1 mips32r2 mips64r1 mips64r2")
                };
                let one = |i| {
                    format!("processor\t\t: {i}\ncpu model\t\t: {model}\nBogoMIPS\t\t: 1000.00\nwait instruction\t: yes\nmicrosecond timers\t: yes\ntlb_entries\t\t: 32\nisa\t\t\t: {isa}\npackage\t\t\t: 0\ncore\t\t\t: {i}\n\n")
                };
                format!("system type\t\t: MIPS Malta\nmachine\t\t\t: mti,malta\n{}", each(&one))
            }
            (Arch::Ppc, 32) => {
                let one = |i| {
                    format!("processor\t: {i}\ncpu\t\t: 7450, altivec supported\nclock\t\t: 1000.000000MHz\nrevision\t: 2.1 (pvr 8000 0201)\n\n")
                };
                format!("{}timebase\t: 100000000\nplatform\t: PowerMac\n", each(&one))
            }
            (Arch::Ppc, _) => {
                let one = |i| {
                    format!("processor\t: {i}\ncpu\t\t: POWER9 (architected), altivec supported\nclock\t\t: 3000.000000MHz\nrevision\t: 2.2 (pvr 004e 1202)\n\n")
                };
                format!("{}timebase\t: 512000000\nplatform\t: pSeries\nMMU\t\t: Radix\n", each(&one))
            }
            (Arch::S390x, _) => {
                let head = format!("vendor_id       : IBM/S390\n# processors    : {cores}\nbogomips per cpu: 24038.00\nmax thread id   : 0\nfeatures\t: {} \n", can(S390));
                head + &each(&|i| format!("processor {i}: version = 00,  identification = 012345,  machine = 8561\n"))
            }
            _ => String::new(),
        }
    }

    pub fn stat_at(&self, f: Of) -> u64 {
        self.stat.0.iter().find(|x| x.0 == f).map_or(0, |x| x.1 as u64)
    }

    pub fn alt_at(&self, word: usize) -> [usize; 3] {
        if self.arch == Arch::Mips {
            [0, 2 * word, word]
        } else {
            [0, word, 2 * word]
        }
    }

    pub fn suspend_at(&self) -> usize {
        if self.arch == Arch::Ppc {
            0
        } else {
            2
        }
    }

    pub fn least_stack(&self) -> u64 {
        match (self.arch, self.bits) {
            (Arch::Arm64, _) => 5120,
            (Arch::Ppc, 64) => 8192,
            _ => 2048,
        }
    }

    pub fn frame(&self, r: &Regs) -> Option<Frame> {
        frames::of(r)
    }

    pub fn short_frames(&self) -> bool {
        self.arch == Arch::Arm
    }

    pub fn restores(&self) -> bool {
        self.restorer && self.arch != Arch::Ppc
    }

    pub fn back_at(&self, short: bool) -> u64 {
        self.room[1] - 4096
            + if self.arch == Arch::Ppc {
                vdso::CODE as u64
            } else if short {
                16
            } else {
                0
            }
    }

    pub fn library(&self) -> u64 {
        if self.arch == Arch::Ppc {
            self.room[1] - 4096
        } else {
            0
        }
    }

    pub fn set(&self, r: &Regs, kind: u32) -> Option<Places> {
        let f = self.frame(r)?;
        let some = match (kind, self.arch) {
            (1, Arch::Arm64 | Arch::Arm | Arch::Riscv) => f.regs[..f.plain].to_vec(),
            (2, Arch::Arm64 | Arch::Riscv) => f.regs[f.plain..].to_vec(),
            (0x400, Arch::Arm) => f.regs[f.plain..].to_vec(),
            (0x401, Arch::Arm64) => vec![(0, 8, slot(r, self.tls))],
            _ => return None,
        };
        let mut at = 0;
        let place = |(_, n, s)| {
            at += n;
            (at - n, n, s)
        };
        Some(some.into_iter().map(place).collect())
    }

    pub fn pages(&self) -> Vec<(u64, Vec<u8>)> {
        let mut v = vec![];
        if self.library() != 0 {
            v.push((self.library(), vdso::page(self)))
        } else if !self.back.is_empty() {
            v.push((self.back_at(false), self.back.iter().flat_map(|w| self.order().of(*w)).collect()))
        }
        if self.arch == Arch::Arm {
            let mut b = vec![0u8; 4096];
            let mut put = |at: usize, w: &[u32]| {
                w.iter().enumerate().for_each(|(i, w)| b[at + 4 * i..][..4].copy_from_slice(&Order::LITTLE.of(*w)))
            };
            // `__kuser_cmpxchg64`
            put(
                0xf60,
                &[
                    0xe92d_40f0,
                    0xe1c0_40d0,
                    0xe1c1_60d0,
                    0xf57f_f05b,
                    0xe1b2_0f9f,
                    0xe030_3004,
                    0x0031_3005,
                    0x01a2_3f96,
                ],
            );
            put(0xf80, &[0x0333_0001, 0x0aff_fff9, 0xf57f_f05b, 0xe273_0000, 0xe8bd_80f0]);
            // `__kuser_memory_barrier`
            put(0xfa0, &[0xf57f_f05b, 0xe12f_ff1e]);
            // `__kuser_cmpxchg`
            put(
                0xfc0,
                &[
                    0xf57f_f05b,
                    0xe192_3f9f,
                    0xe053_3000,
                    0x0182_3f91,
                    0x0333_0001,
                    0x0aff_fffa,
                    0xe273_0000,
                    0xeaff_fff0,
                ],
            );
            // `__kuser_get_tls`
            put(0xfe0, &[0xee1d_0f70, 0xe12f_ff1e]);
            put(0xffc, &[5]);
            v.push((0xffff_0000, b))
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_there_and_back() {
        for a in &ALL {
            for f in [0u64, 0x241, 0x10000, 0x20000, 0x8000, 0x4000, 0x80000 | 0x10000, 0x20000 | 0x800] {
                assert_eq!(a.open_in(a.open_out(f)), f, "{}", a.machine)
            }
            for v in [0, 0x100, 0xff00, 17, 0x80 | 11, 0x137f, 0xffff] {
                assert_eq!(a.status_out(a.status_out(v)) == v || !a.is_x86(), true)
            }
        }
        let arm = &ALL[2];
        assert_eq!((arm.open_in(0x4000), arm.open_in(0x8000)), (0x10000, 0x20000));
        assert_eq!((MIPS.status_out(0x137f), MIPS.status_out(0x87)), (0x177f, 0x8a));
    }

    #[test]
    fn long_numbers() {
        let row = |own| Row { name: own, own, args: vec![], f: None, wide: wide_at(own), turns: vec![] };
        assert_eq!(MIPS.plain(&row("pread64"), [3, 4, 5, 0, 1, 2, 0, 0]), [3, 4, 5, 2, 1, 0]);
        assert_eq!(ALL[6].plain(&row("pread64"), [3, 4, 5, 0, 2, 1, 0, 0]), [3, 4, 5, 2, 1, 0]);
        assert_eq!(MIPS.plain(&row("fadvise64_64"), [3, 0, 0, 5, 0, 6, 4, 0]), [3, 5, 0, 6, 0, 4]);
        assert_eq!(ALL[4].plain(&row("fadvise_first"), [3, 4, 5, 0, 6, 0, 0, 0]), [3, 5, 0, 6, 0, 4]);
        assert_eq!(PPC64.plain(&row("sync_file_range2"), [3, 4, 5, 6, 0, 0, 0, 0]), [3, 5, 6, 4, 0, 0]);
    }

    #[test]
    fn every_file_has_its_own() {
        for a in &ALL {
            let k = kinds::find(a.kind).unwrap();
            assert!(std::ptr::eq(Abi::of_file(k.machine().unwrap(), a.bits, a.big).unwrap(), a), "{}", a.kind)
        }
    }
}
