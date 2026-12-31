//! Go programs keep the names of all their functions even when stripped, because the runtime needs
//! them. The table is described in the comments of Go's `runtime` and `debug/gosym` packages, the
//! convention of its functions in `cmd/compile/abi-internal.md`.

use pretend_os::elf::Elf;
use pretend_os::pe::{Pe, S_EXEC};
use pretend_ssa::RegSet;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Since Go 1.17 arguments and results are passed in registers, in the order rax, rbx, rcx, rdi,
/// rsi, r8 to r11. This holds for 64-bit programs only.
pub const REGS: [usize; 9] = [0, 3, 1, 7, 6, 8, 9, 10, 11];

/// The same by the numbers of the instruction set. The last one is rdx, which holds the closure that is called.
pub const ARGS: [u8; 10] = [0, 3, 1, 7, 6, 8, 9, 10, 11, 2];

/// Registers that can hold results, the same ones as for arguments.
pub const GIVES: RegSet = RegSet::new(0xfcb, 0x7fff);

/// What every function leaves alone: the frame pointer, the goroutine in r14, and the zeros in xmm15.
pub const KEEPS: RegSet = RegSet::new(1 << 5 | 1 << 14, 1 << 15);

/// What a function of the runtime does that no caller sees in its registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Moves the goroutine to a larger stack, after which its caller starts again. With `closure`, rdx is still
    /// there then.
    Grows { closure: bool },
    /// Never comes back.
    Ends,
}

/// The functions of a Go program that keep to its convention.
#[derive(Clone, Debug, PartialEq)]
pub struct Rules {
    /// From the first function to behind the last one.
    code: (u64, u64),
    roles: BTreeMap<u64, Role>,
}

impl Rules {
    /// Reads them from the file of a program. A Windows program begins at `base` in memory, all others are moved
    /// by `shift`.
    pub fn read(d: &Arc<Vec<u8>>, base: u64, shift: u64) -> Option<Rules> {
        if !registers(d) {
            return None;
        }
        let (mut code, mut roles) = ((u64::MAX, 0), BTreeMap::new());
        let by = if d.starts_with(b"MZ") { base } else { shift };
        let mut tell = |n: String, at: u64, size: u64| {
            let at = at.wrapping_add(by);
            code = (code.0.min(at), code.1.max(at.saturating_add(size)));
            roles.extend(role(&n).map(|r| (at, r)))
        };
        if d.starts_with(b"MZ") {
            let p = Pe::read(d).ok()?;
            let text = p.sections.iter().find(|s| s.flags & S_EXEC != 0).map_or(0, |s| s.rva as u64);
            names(d, p.bits, p.entry as u64, text, p.base, &mut tell)
        } else {
            let e = Elf::parse(d.clone()).ok()?;
            let text = e.loads().find(|s| s.flags & 1 != 0).map_or(0, |s| s.addr);
            let text = e.sections.iter().find(|s| s.name == ".text").map_or(text, |s| s.addr);
            names(d, e.bits, e.entry, text, 0, &mut tell)
        }
        (code.0 < code.1).then_some(Rules { code, roles })
    }

    pub fn has(&self, at: u64) -> bool {
        (self.code.0..self.code.1).contains(&at)
    }

    pub fn role(&self, at: u64) -> Option<Role> {
        self.roles.get(&at).copied()
    }

    #[cfg(test)]
    pub fn made(code: (u64, u64), roles: &[(u64, Role)]) -> Rules {
        Rules { code, roles: roles.iter().copied().collect() }
    }
}

/// The compiler relies on the same names: it knows by them that nothing follows a call.
fn role(name: &str) -> Option<Role> {
    let n = name.strip_prefix("runtime.").filter(|n| !n.contains('.'))?;
    // `panicCheck1` and `panicValue` do come back
    let ends = |n: &str| {
        let other = ["Bounds", "Extend", "Index", "Simd", "Slice"];
        n.starts_with(|c: char| c.is_ascii_lowercase()) || other.iter().any(|o| n.starts_with(o))
    };
    match n {
        "morestack" => Some(Role::Grows { closure: true }),
        "morestack_noctxt" => Some(Role::Grows { closure: false }),
        "abort" | "fatal" | "fatalpanic" | "fatalthrow" | "goexit1" | "gopanic" | "throw" => Some(Role::Ends),
        _ => n.strip_prefix("panic").or(n.strip_prefix("goPanic")).filter(|n| ends(n)).map(|_| Role::Ends),
    }
}

pub fn registers(d: &[u8]) -> bool {
    // the linker aligns the table to 32 bytes
    let mark = d
        .chunks_exact(16)
        .find(|b| matches!(b[0], 0xf0 | 0xf1 | 0xfa) && b[1..7] == [255, 255, 255, 0, 0, 1] && b[7] == 8);
    mark.is_some_and(|b| b[0] != 0xfa || d.windows(6).any(|b| b == b"go1.17"))
}

const MOST: u64 = 2_000_000;

pub fn names(d: &[u8], bits: u32, entry: u64, text: u64, base: u64, tell: &mut dyn FnMut(String, u64, u64)) {
    let w = bits as usize / 8;
    let mut from = 0;
    // the magic number, zeros, the smallest step of an instruction, the size of a pointer
    let mark = |b: &[u8]| {
        let (kind, rest) = if b[0] == 255 { (b[3], &b[..3]) } else { (b[0], &b[1..4]) };
        matches!(kind, 0xf0 | 0xf1 | 0xfa | 0xfb)
            && rest == [255; 3]
            && b[4..6] == [0; 2]
            && matches!(b[6], 1 | 2 | 4)
            && b[7] as usize == w
    };
    while let Some(i) = d[from..].windows(8).position(mark) {
        let at = from + i;
        if table(&d[at..], w, entry, text, base, tell).is_some() {
            return;
        }
        from = at + 8
    }
}

fn table(d: &[u8], w: usize, entry: u64, text: u64, base: u64, tell: &mut dyn FnMut(String, u64, u64)) -> Option<()> {
    let big = d[0] == 255;
    let kind = d[if big { 3 } else { 0 }];
    let num = |at: usize, n: usize| pretend_os::elf::number(d, big, at as u64, n);
    let head = |i: usize| num(8 + i * w, w);
    let n = head(0)?;
    if n == 0 || n > MOST {
        return None;
    }
    let (texts, funcs, wide, offsets) = match kind {
        0xf0 | 0xf1 => (head(3)?, head(7)?, 4, true),
        0xfa => (head(2)?, head(6)?, w, false),
        _ => (0, 8 + w as u64, w, false),
    };
    let funcs = usize::try_from(funcs).ok()?;
    let row = |i: u64| -> Option<(u64, u64)> {
        let at = funcs.checked_add(i as usize * 2 * wide)?;
        Some((num(at, wide)?, num(at + wide, wide)?))
    };
    // in the oldest format function addresses count from the start of the table
    let origin = if kind == 0xfb { 0 } else { funcs };
    let name = |i: u64| -> Option<String> {
        let f = origin.checked_add(row(i)?.1 as usize)?;
        let at = usize::try_from(texts).ok()?.checked_add(num(f + wide, 4)? as usize)?;
        let b = d.get(at..d.len().min(at.saturating_add(4096)))?;
        let s = std::str::from_utf8(&b[..b.iter().position(|c| *c == 0)?]).ok()?;
        (!s.is_empty() && !s.contains(|c: char| c.is_control())).then(|| s.to_string())
    };
    name(0)?;
    name(n - 1)?;
    let end = num(funcs.checked_add(n as usize * 2 * wide)?, wide)?;
    let start = if !offsets {
        0u64.wrapping_sub(base)
    } else {
        let first = (0..n).find(|i| {
            name(*i).is_some_and(|s| s.starts_with("_rt0_") && !s.ends_with("_lib") && s.matches('_').count() == 3)
        });
        match first.and_then(row) {
            Some((off, _))
                if entry >= off && num(8 + 2 * w, w).is_none_or(|t| t == 0 || t.wrapping_sub(base) == entry - off) =>
            {
                entry - off
            }
            _ => match head(2)? {
                0 => text,
                t => t.wrapping_sub(base),
            },
        }
    };
    for i in 0..n {
        let (Some((off, _)), Some(s)) = (row(i), name(i)) else { continue };
        let next = if i + 1 < n { row(i + 1).map_or(end, |r| r.0) } else { end };
        tell(s, start.wrapping_add(off), next.saturating_sub(off))
    }
    Some(())
}

pub fn library(n: &str) -> bool {
    const TOP: [&str; 50] = [
        "archive",
        "bufio",
        "bytes",
        "cmp",
        "compress",
        "container",
        "context",
        "crypto",
        "database",
        "debug",
        "embed",
        "encoding",
        "errors",
        "expvar",
        "flag",
        "fmt",
        "go",
        "hash",
        "html",
        "image",
        "index",
        "internal",
        "io",
        "iter",
        "log",
        "maps",
        "math",
        "mime",
        "net",
        "os",
        "path",
        "plugin",
        "reflect",
        "regexp",
        "runtime",
        "slices",
        "sort",
        "strconv",
        "strings",
        "structs",
        "sync",
        "syscall",
        "testing",
        "text",
        "time",
        "unicode",
        "unique",
        "unsafe",
        "vendor",
        "weak",
    ];

    const BARE: [&str; 9] = [
        "gcWriteBarrier",
        "gogo",
        "callRet",
        "setg_gcc",
        "aeshashbody",
        "memeqbody",
        "cmpbody",
        "indexbytebody",
        "countbody",
    ];
    let end = n.find(['.', '/']).unwrap_or(n.len());
    let top = &n[..end];
    top.starts_with("type:")
        || top.starts_with("go:")
        || if end < n.len() { TOP.contains(&top) } else { BARE.contains(&top) || top.starts_with("gosave") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small(start: u64, big: bool) -> Vec<u8> {
        let mut d = if big { vec![255, 255, 255, 0xf1, 0, 0, 4, 8] } else { vec![0xf1, 255, 255, 255, 0, 0, 1, 8] };
        let head = 8 + 8 * 8;
        let texts = b"_rt0_amd64_linux\0main.main\0";
        let funcs = head + texts.len();
        for x in [2, 1, start, head as u64, 0, 0, 0, funcs as u64] {
            d.extend(if big { x.to_be_bytes() } else { x.to_le_bytes() })
        }
        d.extend(texts);
        let list = 2 * 8 + 4;
        for x in [0x100u32, list, 0x140, list + 8, 0x1a0, 0x100, 0, 0x140, 17] {
            d.extend(if big { x.to_be_bytes() } else { x.to_le_bytes() })
        }
        d
    }

    #[test]
    fn reads_names() {
        for (start, big) in [(0, false), (0x401000, false), (0x401000, true)] {
            let mut v = vec![];
            names(&small(start, big), 64, 0x401100, 0x401000, 0, &mut |n, a, s| v.push((n, a, s)));
            assert_eq!(v, [("_rt0_amd64_linux".into(), 0x401100, 0x40), ("main.main".into(), 0x401140, 0x60)]);
        }
        let d = small(0, false);
        for i in 0..d.len() {
            names(&d[..i], 64, 0, 0, 0, &mut |_, _, _| {})
        }
    }

    #[test]
    fn names_tell_what_does_not_come_back() {
        for n in ["gopanic", "throw", "panicBounds", "panicIndexU", "panicdivide", "goPanicSliceAcap", "goexit1"] {
            assert_eq!(role(&format!("runtime.{n}")), Some(Role::Ends), "{n}")
        }
        for n in ["runtime.panicCheck1", "runtime.panicValue", "runtime.throw.func1", "runtime.newobject", "main.throw"]
        {
            assert_eq!(role(n), None, "{n}")
        }
        assert_eq!(role("runtime.morestack_noctxt"), Some(Role::Grows { closure: false }));
        assert_eq!(Rules::read(&Arc::new(small(0, false)), 0, 0), None);
        for (i, r) in REGS.iter().enumerate() {
            assert!(ARGS[i] as usize == *r && GIVES.has(pretend_ssa::Spot::Reg(ARGS[i])))
        }
        assert!(GIVES.both(KEEPS).is_empty())
    }

    #[test]
    fn knows_its_packages() {
        for n in ["net/http.(*Client).Do", "runtime.main", "type:.eq.x", "crypto/aes.expand", "vendor/golang.org/x/y.F"]
        {
            assert!(library(n), "{n}")
        }
        for n in ["main.main", "example.com/a/b.F", "network", "go", "io", "os_check", "text"] {
            assert!(!library(n), "{n}")
        }
    }
}
