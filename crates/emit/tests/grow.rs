//! Memory on the stack whose size is only known when the function runs.

#[allow(dead_code)]
mod common;

use common::{listing, machine, place, Bench, Map};
use pretend_bare::End;
use pretend_emit::{emit, Options};
use pretend_ssa::{check::check, text::parse, Func};

/// New memory in every round of a loop, written at both ends. Every second size is larger than two
/// pages. The function has almost a page of its own, which it uses last.
fn rounds(bits: u32, release: bool) -> Func {
    let (params, code) = match bits {
        64 => ("rcx: i64, rdx: i64", "0x140001000"),
        _ => ("stack+4: i32, stack+8: i32", "0x401000"),
    };
    let release = if release { "v20: WORD = release v9\n" } else { "" };
    let text = format!(
        "func {code} {bits} rounds
abi ({params}) -> (rax: WORD) keeps KEEPS
b0(v0: WORD, v1: WORD) @{code}
  v2: WORD = con 0x0
  v22: WORD = con 0x1
  jump b1(v22, v2)
b1(v3: WORD, v4: WORD) @{code}
  v5: WORD = con 0x1
  v6: WORD = and v3 v5
  v7: WORD = con 0x2345
  v8: WORD = mul v6 v7
  v30: WORD = con 0x31
  v31: WORD = add v8 v30
  v9: WORD = alloc v31
  v10: WORD = add v9 v8
  v11: WORD = store v9 v0
  v12: WORD = store v10 v3
  v13: WORD = load v9
  v14: WORD = load v10
  v15: WORD = add v13 v14
  v16: WORD = add v4 v15
  {release}
  v17: WORD = add v3 v5
  v18: WORD = con 0x5
  v19: i1 = ult v17 v18
  if v19 b1(v17, v16) b2()
b2() @{code}
  v21: WORD = add v16 v1
  v23: WORD = stack -0xf00
  v24: WORD = con 0x7
  v25: WORD = and v1 v24
  v26: WORD = add v23 v25
  v27: WORD = store v26 v21
  v28: WORD = load v26
  ret v28
"
    );
    let text = text.replace("WORD", if bits == 64 { "i64" } else { "i32" });
    let f = parse(&text.replace("KEEPS", if bits == 64 { "f0e8 ffc0" } else { "e8 0" })).unwrap();
    assert_eq!(check(&f), Vec::<String>::new());
    f
}

#[test]
fn memory_in_a_loop() {
    for (bits, windows) in [(64, true), (64, false), (32, true), (32, false)] {
        let mut bench = Bench::new(bits, windows);
        for release in [true, false] {
            let f = rounds(bits, release);
            for seed in 0..8 {
                let r = bench.compare(&f, seed, &[]);
                assert!(matches!(r, Ok(true)), "{bits} {windows} {release} {r:?}")
            }
        }
    }
}

/// Below the last page that was used only the next one may be touched, as Windows adds the pages of
/// a stack one after the other.
#[test]
fn no_page_is_left_out() {
    for bits in [64, 32] {
        let map = Map::new(bits, true);
        let f = rounds(bits, false);
        let e = emit(&f, &Options { windows: true, base: map.image }).unwrap();
        let (sp, pc) = if bits == 64 { ("rsp", "rip") } else { ("esp", "eip") };
        for start in (0..0x1000).step_by(0x70) {
            let mut m = machine(map);
            m.write(map.code(), &place(&e, map.code(), map.image)).unwrap();
            let top = (map.stack & !0xfff) - start;
            let top = if bits == 64 { top - 8 & !15 | 8 } else { top };
            m.write(top, &map.back().to_le_bytes()[..bits as usize / 8]).unwrap();
            let mut low = top & !0xfff;
            m.unmap(map.bottom(), low - map.bottom()).unwrap();
            m.set_reg(sp, top).unwrap();
            let mut at = map.code();
            let mut pages = 0;
            loop {
                match m.run(at, &[map.back()], 100_000) {
                    End::Address => break,
                    End::Memory { at: bad, .. } => {
                        let code = m.reg(pc).unwrap();
                        assert_eq!(bad & !0xfff, low - 0x1000, "{bits} {start:#x} at {:#x}", code - map.code());
                        low -= 0x1000;
                        m.map(low, 0x1000, 3).unwrap();
                        pages += 1;
                        at = code
                    }
                    end => panic!("{end:?}\n{}", listing(&e, map.code(), map)),
                }
            }
            assert!(pages >= 4, "{pages}")
        }
    }
}
