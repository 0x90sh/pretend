use super::*;
use crate::arch::kinds;
use crate::mem::{Mem, R, W, X};

const DATA: u64 = 0x2000;
const CODE: u64 = 0x5000;
const END: u64 = 0x2_0000;
const GATES: u64 = 0x7000;
const SEGMENTS: u64 = 0x9000;
const PAGES: u64 = 0x1_0000;

fn machine(kind: &str, code: &[u8]) -> Box<Cpu> {
    let mut m = Mem::new();
    m.map_zero(DATA, END - DATA, R | W | X);
    let mut c = Cpu::new(m);
    kinds::find(kind).unwrap().begin(&mut c);
    c.poke(CODE, code);
    c.regs.pc = CODE;
    (c.regs.r[0], c.regs.r[4], c.regs.r[6]) = (7, 0x4000, DATA);
    c
}

/// Pages of 4 KB at their physical address, up to 4 MB.
fn paged(code: &[u8]) -> Box<Cpu> {
    let mut c = machine("x86", code);
    c.poke(PAGES, &(PAGES as u32 + 0x1007).to_le_bytes());
    for i in 0..1024u32 {
        c.poke(PAGES + 0x1000 + 4 * i as u64, &(i << 12 | 7).to_le_bytes());
    }
    set_cr(&mut c, 3, PAGES).unwrap();
    set_cr(&mut c, 0, PG | PE).unwrap();
    c
}

fn put(c: &mut Cpu, at: u64, v: u64) {
    c.poke(at, &v.to_le_bytes());
}

fn tables(c: &mut Cpu) {
    (c.regs.sys[IDT], c.regs.sys[IDT_LIMIT]) = (GATES, 0x7ff);
    (c.regs.sys[GDT], c.regs.sys[GDT_LIMIT]) = (SEGMENTS, 0xfff)
}

/// Runs one instruction in ring 0 or 3 after some bits of CR4 were turned over.
fn with_cr4(kind: &str, ring: u16, bits: u64, code: &[u8]) -> Exit {
    let mut c = machine(kind, code);
    let v = c.regs.sys[CR4] ^ bits;
    set_cr(&mut c, 4, v).unwrap();
    c.regs.seg[1] = 8 | ring;
    refresh(&mut c);
    c.run(1)
}

const REFUSED: Exit = Exit::Fault(Fault::Protection);
const UNKNOWN: Exit = Exit::Fault(Fault::Invalid);

#[test]
fn cr4_restricts_programs_without_rights() {
    let cases: [(u64, &[u8]); 7] = [
        (UMIP, &[0x0f, 0x01, 0x06]),
        (UMIP, &[0x0f, 0x01, 0x0e]),
        (UMIP, &[0x0f, 0x00, 0xc0]),
        (UMIP, &[0x0f, 0x00, 0xc8]),
        (UMIP, &[0x0f, 0x01, 0xe0]),
        (TSD, &[0x0f, 0x31]),
        (TSD, &[0x0f, 0x01, 0xf9]),
    ];
    for kind in ["x86", "x64"] {
        for (bit, code) in cases {
            let had = [(0, bit), (3, 0), (3, bit)].map(|(ring, bits)| with_cr4(kind, ring, bits, code));
            assert_eq!(had, [Exit::Limit, Exit::Limit, REFUSED], "{kind} {code:x?}")
        }
        let had = [(0, 0), (3, 0), (3, PCE)].map(|(ring, bits)| with_cr4(kind, ring, bits, &[0x0f, 0x33]));
        assert_eq!(had, [Exit::Limit, REFUSED, Exit::Limit], "{kind} rdpmc")
    }
}

#[test]
fn instructions_have_to_be_enabled() {
    let cases: [(u64, &[u8]); 6] = [
        (OSXSAVE, &[0xc5, 0xfd, 0xfe, 0xc0]),
        (OSXSAVE, &[0xc5, 0xf8, 0x77]),
        (OSXSAVE, &[0x0f, 0x01, 0xd0]),
        (OSXSAVE, &[0x0f, 0x01, 0xd1]),
        (OSXSAVE, &[0x0f, 0xae, 0x26]),
        (FSGSBASE, &[0xf3, 0x0f, 0xae, 0xc0]),
    ];
    for (bit, code) in cases {
        assert_eq!([0, bit].map(|bits| with_cr4("x64", 0, bits, code)), [Exit::Limit, UNKNOWN], "{code:x?}")
    }
    // andn eax, eax, eax uses only general registers
    assert_eq!(with_cr4("x64", 0, OSXSAVE, &[0xc4, 0xe2, 0x78, 0xf2, 0xc0]), Exit::Limit);

    // xsetbv without the AVX state; vpaddd ymm0, ymm0, ymm0
    let mut c = machine("x64", &[0x0f, 0x01, 0xd1, 0xc5, 0xfd, 0xfe, 0xc0]);
    c.regs.r[0] = 3;
    assert_eq!((c.run(2), c.regs.pc), (UNKNOWN, CODE + 3))
}

#[test]
fn debugging_extensions_take_two_registers_away() {
    for code in [[0x0f, 0x21, 0xe0], [0x0f, 0x23, 0xe0], [0x0f, 0x21, 0xe8]] {
        assert_eq!([0, DE].map(|bits| with_cr4("x86", 0, bits, &code)), [Exit::Limit, UNKNOWN], "{code:x?}");
        for (bits, want) in [(0, Exit::Fault(Fault::Trap(1))), (DE, UNKNOWN)] {
            let mut c = machine("x86", &code);
            c.regs.sys[CR4] |= bits;
            c.regs.sys[DR + 7] |= GUARDED;
            assert_eq!(c.run(1), want, "{code:x?}")
        }
    }
}

#[test]
fn into_returns_behind_itself() {
    const HANDLER: u64 = 0x8000;
    let pushed = |c: &mut Cpu, n: u64| {
        tables(c);
        put(c, SEGMENTS + 8, 0x00cf_9a00_0000_ffff);
        put(c, GATES + 4 * 8, HANDLER | 8 << 16 | 0x8e << 40);
        c.regs.set_eflags(0x802);
        assert_eq!(c.run(n), Exit::Fault(Fault::Overflow));
        raise(c, Fault::Overflow).unwrap();
        assert_eq!(c.regs.pc, HANDLER);
        c.read_u32(c.regs.r[4]).unwrap() as u64
    };
    assert_eq!(pushed(&mut machine("x86", &[0xce]), 1), CODE + 1);
    assert_eq!(pushed(&mut machine("x86", &[0x66, 0x2e, 0xce]), 1), CODE + 3);

    // the instruction before it maps its page to other memory: mov [0x11014], eax; into
    let mut c = paged(&[0xa3, 0x14, 0x10, 0x01, 0x00, 0xce]);
    c.poke(0x6000, &[0x90; 0x1000]);
    c.regs.r[0] = 0x6007;
    assert_eq!(pushed(&mut c, 2), CODE + 6)
}

#[test]
fn tasks_that_start_each_other_forever_are_a_shutdown() {
    let mut c = machine("x86", &[]);
    tables(&mut c);
    (c.regs.sys[TR + 1], c.regs.sys[TR + 2]) = (0xa000, 0x67);
    // code that is not present
    put(&mut c, SEGMENTS + 8, 0x00cf_1a00_0000_ffff);
    // each state holds the descriptor of its own task in EAX and ECX, so saving it makes the task
    // available again
    for (sel, vector, code) in [(0x40, 10, 8), (0xc0, 11, 0)] {
        let state = SEGMENTS + sel - 0x28;
        put(&mut c, SEGMENTS + sel, 0x67 | state << 16 | 0x89 << 40);
        put(&mut c, state + 0x4c, code);
        put(&mut c, GATES + vector * 8, sel << 16 | 0x85 << 40)
    }
    assert_eq!(raise(&mut c, Fault::Trap(10)), Err(Fault::Trap(SHUTDOWN)))
}

#[test]
fn turning_on_64_bits_opens_the_upper_half() {
    let mut c = machine("x86", &[0x90]);
    for (at, v) in [(0, PAGES + 0x1007), (0x800, PAGES + 0x1007), (0x1000, 0x87)] {
        put(&mut c, PAGES + at, v)
    }
    set_cr(&mut c, 4, PAE).unwrap();
    set_cr(&mut c, 3, PAGES).unwrap();
    set_msr(&mut c, 0xc000_0080, LME);
    set_cr(&mut c, 0, PG | PE).unwrap();
    c.regs.sys[ATTR + 1] = 0xa09b;
    refresh(&mut c);
    c.regs.pc = 0xffff_8000_0000_0000 + CODE;
    assert_eq!((c.run(1), c.regs.bits), (Exit::Limit, 64))
}

#[test]
fn a_fault_leaves_memory_as_it_was() {
    let sgdt: &[u8] = &[0x0f, 0x01, 0x06];
    let all = |c: &Cpu| {
        let mut b = vec![0; (END - DATA) as usize];
        c.peek(DATA, &mut b);
        b
    };
    // pusha; enter 0, 3; call 0:0x5000
    let pushes: [&[u8]; 3] = [&[0x60], &[0xc8, 0, 0, 3], &[0x9a, 0x00, 0x50, 0x00, 0x00]];
    let cases = pushes.map(|code| ("x16", code, DATA - 2)).into_iter().chain([("x86", sgdt, END), ("x64", sgdt, END)]);
    for (kind, code, at) in cases {
        let mut c = machine(kind, code);
        (c.regs.r[4], c.regs.r[5], c.regs.r[6]) = (DATA + 2, 0x3000, END - 4);
        c.poke(DATA, &[0xaa; 2]);
        c.poke(END - 4, &[0xaa; 4]);
        let (memory, sp) = (all(&c), c.regs.r[4]);
        let fault = Fault::Page { at, access: Access::Write, why: Why::Unmapped };
        assert_eq!(c.run(1), Exit::Fault(fault), "{kind} {code:x?}");
        assert!(all(&c) == memory && c.regs.r[4] == sp, "{kind} {code:x?}");

        // hooks see the write that fails
        c.outside.telling = true;
        let mut last = 0..0;
        let end = loop {
            match c.run(1) {
                Exit::Fault(Fault::Outside(Wish::Tell { at, len, write, .. })) => {
                    if write {
                        last = at..at + len as u64
                    }
                    c.outside.told += 1
                }
                e => break e,
            }
        };
        assert_eq!((end, last.contains(&at)), (Exit::Fault(fault), true), "{kind} {code:x?}");
        assert!(all(&c) == memory, "{kind} {code:x?}")
    }
}

#[test]
fn a_far_call_behind_the_end_pushes_nothing() {
    // call 8:0x5000 into 32-bit and 16-bit code of 0x1000 bytes, and through a gate from ring 3
    for (sel, code, ring) in
        [(8u8, 0x0040_9a00_0000_0fff, 0), (8, 0x9a00_0000_0fff, 0), (0x1b, 0x0040_9a00_0000_0fff, 3)]
    {
        let mut c = machine("x86", &[0x9a, 0x00, 0x50, 0, 0, sel, 0]);
        tables(&mut c);
        put(&mut c, SEGMENTS + 8, code | 1 << 40);
        put(&mut c, SEGMENTS + 0x10, 0x00cf_9300_0000_ffff);
        put(&mut c, SEGMENTS + 0x18, 0xec00_0008_5000);
        (c.regs.sys[TR + 1], c.regs.sys[TR + 2]) = (0xa000, 0x67);
        put(&mut c, 0xa004, 0x10_0000_3000);
        c.regs.seg[1] |= ring;
        c.poke(0x2ff0, &[0xaa; 16]);
        c.poke(0x3ff0, &[0xaa; 16]);
        assert_eq!(c.run(1), REFUSED, "{sel:x}");
        assert_eq!((c.regs.r[4], c.regs.pc, c.regs.seg[1]), (0x4000, CODE, ring), "{sel:x}");
        for at in [0x2ff8, 0x3ff8] {
            assert_eq!(c.read_u64(at), Ok(0xaaaa_aaaa_aaaa_aaaa), "{sel:x}")
        }
    }
}

#[test]
fn hooks_are_told_each_write_once() {
    let sgdt: &[u8] = &[0x0f, 0x01, 0x06];
    let cases: [(&str, &[u8], Vec<(u64, u64)>); 4] = [
        ("x16", &[0x60], vec![(0x3ffe, 7), (0x3ffc, 1), (0x3ffa, 2), (0x3ff8, 3)]),
        ("x16", &[0x9a, 0x00, 0x50, 0x00, 0x00], vec![(0x3ffe, 0), (0x3ffc, CODE + 5)]),
        ("x86", sgdt, vec![(DATA, 0x9abc), (DATA + 2, 0x1234_5678)]),
        ("x64", sgdt, vec![(DATA, 0x9abc), (DATA + 2, 0x1234_5678)]),
    ];
    for (kind, code, want) in cases {
        let mut c = machine(kind, code);
        (c.regs.r[1], c.regs.r[2], c.regs.r[3]) = (1, 2, 3);
        (c.regs.sys[GDT], c.regs.sys[GDT_LIMIT]) = (0x1234_5678, 0x9abc);
        c.outside.telling = true;
        let mut told = vec![];
        while let Exit::Fault(Fault::Outside(Wish::Tell { at, value, write: true, .. })) = c.run(1) {
            told.push((at, value));
            c.outside.told += 1
        }
        assert_eq!((c.icount, &told[..want.len()]), (1, &want[..]), "{kind} {code:x?}");
        assert_eq!(told.len(), if code == [0x60] { 8 } else { 2 });
        c.outside.telling = false;
        for (at, value) in want {
            assert_eq!(c.read_u16(at), Ok(value as u16), "{kind} {code:x?}")
        }
    }
}

#[test]
fn enter_copies_the_outer_frames() {
    // enter 4, 3. The second time it copies what it has pushed itself
    for (bp, want) in [(0x3000, 0x3000_1111_2222_3ffe), (0x4000, 0x4000_4000_4000_3ffe)] {
        let mut c = machine("x16", &[0xc8, 4, 0, 3]);
        c.regs.r[5] = bp;
        c.poke(0x2ffc, &[0x22, 0x22, 0x11, 0x11]);
        assert_eq!(c.run(1), Exit::Limit);
        assert_eq!((c.regs.r[4], c.regs.r[5]), (0x4000 - 8 - 4, 0x3ffe));
        assert_eq!(c.read_u64(0x3ff8), Ok(want))
    }
}

#[test]
fn tables_are_stored_where_addresses_start_again() {
    let mut c = machine("x86", &[0x0f, 0x01, 0x06]);
    c.mem.map_zero(0, 0x1000, R | W);
    c.mem.map_zero(0xffff_f000, 0x1000, R | W);
    (c.regs.sys[GDT], c.regs.sys[GDT_LIMIT], c.regs.r[6]) = (0x1234_5678, 0x9abc, 0xffff_fffe);
    assert_eq!(c.run(1), Exit::Limit);
    assert_eq!((c.read_u16(0xffff_fffe), c.read_u32(0)), (Ok(0x9abc), Ok(0x1234_5678)))
}

#[test]
fn page_tables_show_new_bits_at_once() {
    let mut c = paged(&[]);
    c.regs.seg[1] = 0xb;
    refresh(&mut c);
    let entry = PAGES + 0x1000 + SEGMENTS / 1024;
    assert_eq!(c.read_u32(entry), Ok(0x9007));
    let _before = c.mem.fork();
    c.flush_writes();
    sys_read(&mut c, SEGMENTS, &mut [0]).unwrap();
    assert_eq!(c.read_u32(entry), Ok(0x9027))
}

/// A program sets its counter to any value, and the clock of the machine goes on.
#[test]
fn the_time_stamp_counter_can_be_written() {
    // wrmsr; rdtsc
    let cases: [(&str, u64); 5] =
        [("alderlake", 5), ("n270", 5), ("epyc", 1 << 40), ("epyc", !0 - 9), ("nehalem", !0 << 20)];
    for (model, v) in cases {
        let mut c = machine("x64", &[0x0f, 0x30, 0x0f, 0x31]);
        assert!(c.profile.set_model(model));
        let before = c.tsc();
        (c.regs.r[0], c.regs.r[1], c.regs.r[2]) = (v as u32 as u64, 0x10, v >> 32);
        assert_eq!(c.run(2), Exit::Limit, "{model}");
        let read = c.regs.r[0] | c.regs.r[2] << 32;
        assert!(read.wrapping_sub(v) <= 4, "{model}: {read:#x} after {v:#x}");
        assert!(c.tsc() - before < 200, "{model}");
        assert_eq!(msr(&c, 0x3b), c.time_stamp().wrapping_sub(c.profile.cycles(c.tsc())));
        set_msr(&mut c, 0x3b, 0);
        assert_eq!(msr(&c, 0x10), c.profile.cycles(c.tsc()))
    }
}

#[test]
fn a_host_is_asked_for_the_adjustment_until_it_is_written() {
    let mut c = machine("x64", &[]);
    assert!(msr_known(&c, 0x10) && !msr_known(&c, 0x3b));
    set_msr(&mut c, 0x3b, 7);
    assert!(msr_known(&c, 0x3b) && msr(&c, 0x3b) == 7)
}
