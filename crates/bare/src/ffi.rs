//! C interface, documented in `include/pretend.h`. Null pointers, invalid numbers and panics of the
//! engine are turned into an error for `pretend_error` and never unwind into the caller.

#![allow(clippy::missing_safety_doc)]

use crate::{bad, on, too_deep, Bad, Context, End, Event, Machine, Place, Snapshot, StopAt, Whole, DEEP};
use pretend_core::arch::kinds;
use pretend_core::cpu::{Access, V};
use pretend_core::mem::Why as Y;
use std::borrow::Cow;
use std::cell::RefCell;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::mem::ManuallyDrop;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::{null, null_mut, NonNull};
use std::time::Duration;

/// Opaque machine pointer handed to C.
pub struct Handle(#[allow(dead_code)] Whole);

type OnEvent = extern "C" fn(*mut Handle, *mut Event, *mut c_void) -> c_int;
type OnPlain = extern "C" fn(*mut Handle, u64, u32, u64, *const u8, *mut c_void);
type OnRead = extern "C" fn(*mut Handle, u64, u32, *mut c_void) -> u64;
type OnWrite = extern "C" fn(*mut Handle, u64, u32, u64, *mut c_void);

/// How a run ended, for C.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Ended {
    pub kind: u32,
    /// 0 read, 1 write, 2 execute.
    pub access: u32,
    /// Address, port or interrupt number.
    pub at: u64,
    pub len: u32,
    /// Error code, or the reason of a memory fault: 1 unmapped, 2 not allowed, 3 invalid address, 4
    /// no page table entry, 5 denied by the page tables, 6 out of memory, 0 other.
    pub more: u32,
}

thread_local! {
    static LAST: RefCell<CString> = RefCell::default();
}

fn c_text(s: &str) -> CString {
    CString::new(s.replace('\0', " ")).unwrap_or_default()
}

fn say(s: &str) {
    _ = LAST.try_with(|l| *l.borrow_mut() = c_text(s))
}

#[inline]
fn safe<T>(or: T, f: impl FnOnce() -> Result<T, Bad>) -> T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            say(&e.0);
            or
        }
        Err(p) => {
            let s = p
                .downcast_ref::<String>()
                .map(|s| s.as_str())
                .or_else(|| p.downcast_ref::<&str>().copied())
                .unwrap_or("?");
            say(&format!("the engine failed: {s}"));
            or
        }
    }
}

/// A machine borrowed for a single call. A nested call from a hook borrows it again, and neither
/// borrow is used while a hook runs.
#[inline]
unsafe fn with<T>(h: *mut Handle, or: T, f: impl FnOnce(&mut Machine) -> Result<T, Bad>) -> T {
    safe(or, || match NonNull::new(h as *mut Whole) {
        Some(at) => f(&mut ManuallyDrop::new(Machine { s: Place(at) })),
        None => null_of("machine"),
    })
}

#[inline]
unsafe fn does(h: *mut Handle, f: impl FnOnce(&mut Machine) -> Result<(), Bad>) -> c_int {
    with(h, -1, |m| f(m).map(|()| 0))
}

fn handle(m: &Machine) -> *mut Handle {
    m.s.0.as_ptr() as *mut Handle
}

#[cold]
fn null_of<T>(what: &str) -> Result<T, Bad> {
    bad(format!("the pointer for the {what} is NULL"))
}

fn there<T>(p: *const T, what: &str) -> Result<(), Bad> {
    if p.is_null() {
        return null_of(what);
    }
    if !p.is_aligned() {
        return bad(format!("the pointer for the {what} is {p:?}, which is not aligned to {} bytes", align_of::<T>()));
    }
    Ok(())
}

unsafe fn array<'a, T>(p: *const T, n: usize, what: &str) -> Result<&'a [T], Bad> {
    if n == 0 {
        return Ok(&[]);
    }
    there(p, what)?;
    fits::<T>(n)?;
    Ok(std::slice::from_raw_parts(p, n))
}

unsafe fn array_mut<'a, T>(p: *mut T, n: usize, what: &str) -> Result<&'a mut [T], Bad> {
    if n == 0 {
        return Ok(&mut []);
    }
    there(p, what)?;
    fits::<T>(n)?;
    Ok(std::slice::from_raw_parts_mut(p, n))
}

fn fits<T>(n: usize) -> Result<(), Bad> {
    if n > isize::MAX as usize / size_of::<T>() {
        bad(format!("{n:#x} elements exceed the address space"))
    } else {
        Ok(())
    }
}

unsafe fn name<'a>(p: *const c_char, what: &str) -> Result<Cow<'a, str>, Bad> {
    if p.is_null() {
        null_of(what)
    } else {
        Ok(CStr::from_ptr(p).to_string_lossy())
    }
}

fn function<F>(f: Option<F>) -> Result<F, Bad> {
    f.map_or_else(|| null_of("function"), Ok)
}

fn rights(v: u32) -> Result<u8, Bad> {
    if v > 7 {
        bad(format!("{v:#x} is not a valid protection: 1 is read, 2 is write, 4 is execute"))
    } else {
        Ok(v as u8)
    }
}

macro_rules! keep {
    ($s:expr) => {{
        thread_local!(static KEPT: RefCell<CString> = RefCell::default());
        let s: CString = $s;
        KEPT.with(|k| {
            *k.borrow_mut() = s;
            k.borrow().as_ptr()
        })
    }};
}

#[no_mangle]
pub extern "C" fn pretend_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn pretend_error() -> *const c_char {
    LAST.try_with(|l| l.borrow().as_ptr()).unwrap_or(c"".as_ptr())
}

#[no_mangle]
pub extern "C" fn pretend_processors() -> *const c_char {
    static ALL: std::sync::OnceLock<CString> = std::sync::OnceLock::new();
    safe(c"".as_ptr(), || Ok(ALL.get_or_init(|| c_text(&Machine::names().collect::<Vec<_>>().join(" "))).as_ptr()))
}

fn own(m: Machine) -> *mut Handle {
    handle(&ManuallyDrop::new(m))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_new(processor: *const c_char) -> *mut Handle {
    safe(null_mut(), || Machine::new(&name(processor, "name of the processor")?).map(own))
}

/// Called from inside a hook, the run ends first and the machine is freed afterwards.
#[no_mangle]
pub unsafe extern "C" fn pretend_free(h: *mut Handle) {
    if h.is_null() {
        return;
    }
    with(h, (), |m| {
        if m.s.depth > 0 {
            m.s.given_back = true;
            m.stop();
            return Ok(());
        }
        drop(Machine { s: Place(m.s.0) });
        Ok(())
    })
}

unsafe fn runs(h: *mut Handle, f: impl FnOnce(&mut Machine) -> Result<c_int, Bad>) -> c_int {
    let (r, gone) = with(h, (-1, false), |m| {
        let r = f(m).unwrap_or_else(|e| {
            say(&e.0);
            -1
        });
        Ok((r, m.s.given_back && m.s.depth == 0))
    });
    if gone {
        pretend_free(h)
    }
    r
}

#[no_mangle]
pub unsafe extern "C" fn pretend_models(processor: *const c_char) -> *const c_char {
    safe(null(), || {
        let p = name(processor, "name of the processor")?;
        let v = Machine::models(&p);
        if kinds::find(&p).is_none() {
            return bad(Machine::none_with(&p));
        }
        Ok(keep!(c_text(&v.join(" "))))
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_set_model(h: *mut Handle, model: *const c_char) -> c_int {
    does(h, |m| m.set_model(&name(model, "name of the model")?))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_model(h: *mut Handle) -> *const c_char {
    with(h, null(), |m| Ok(keep!(c_text(m.model()))))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_map(h: *mut Handle, at: u64, len: u64, prot: u32) -> c_int {
    does(h, |m| m.map(at, len, rights(prot)?))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_map_host(h: *mut Handle, at: u64, len: u64, prot: u32, p: *mut c_void) -> c_int {
    does(h, |m| {
        there(p as *const u8, "memory")?;
        m.map_host(at, len, rights(prot)?, p as *mut u8)
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_map_device(
    h: *mut Handle,
    at: u64,
    len: u64,
    read: Option<OnRead>,
    read_user: *mut c_void,
    write: Option<OnWrite>,
    write_user: *mut c_void,
) -> c_int {
    does(h, |m| {
        let r = read.map(|f| move |m: &mut Machine, at: u64, len: u32| f(handle(m), at, len, read_user));
        let w = write.map(|f| move |m: &mut Machine, at: u64, len: u32, v: u64| f(handle(m), at, len, v, write_user));
        m.map_device(at, len, r, w)
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_unmap(h: *mut Handle, at: u64, len: u64) -> c_int {
    does(h, |m| m.unmap(at, len))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_protect(h: *mut Handle, at: u64, len: u64, prot: u32) -> c_int {
    does(h, |m| m.protect(at, len, rights(prot)?))
}

#[repr(C)]
pub struct Mapped {
    pub first: u64,
    pub last: u64,
    pub prot: u32,
}

/// Returns the number of regions and writes the first `most` of them.
#[no_mangle]
pub unsafe extern "C" fn pretend_regions(h: *mut Handle, to: *mut Mapped, most: usize) -> usize {
    with(h, 0, |m| {
        let all = m.regions();
        let n = most.min(all.len());
        if n > 0 {
            there(to, "regions")?
        }
        for (i, (first, last, prot)) in all.iter().take(n).enumerate() {
            to.add(i).write(Mapped { first: *first, last: *last, prot: *prot as u32 })
        }
        Ok(all.len())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_read(h: *mut Handle, at: u64, to: *mut c_void, len: usize) -> c_int {
    does(h, |m| m.read(at, array_mut(to as *mut u8, len, "bytes")?))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_write(h: *mut Handle, at: u64, from: *const c_void, len: usize) -> c_int {
    does(h, |m| m.write(at, array(from as *const u8, len, "bytes")?))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_read_virtual(h: *mut Handle, at: u64, to: *mut c_void, len: usize) -> c_int {
    does(h, |m| m.read_virtual(at, array_mut(to as *mut u8, len, "bytes")?))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_write_virtual(h: *mut Handle, at: u64, from: *const c_void, len: usize) -> c_int {
    does(h, |m| m.write_virtual(at, array(from as *const u8, len, "bytes")?))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_translate(h: *mut Handle, at: u64, to: *mut u64) -> c_int {
    does(h, |m| {
        there(to, "answer")?;
        match m.translate(at) {
            Some(v) => *to = v,
            None => return bad(format!("the page tables do not map {at:#x}")),
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_own_pages(h: *mut Handle, yes: c_int) -> c_int {
    does(h, |m| {
        m.own_pages(yes != 0);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_forget_pages(h: *mut Handle, from: u64, to: u64) -> c_int {
    does(h, |m| {
        m.forget_pages(from, to);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_forget_code(h: *mut Handle) -> c_int {
    does(h, |m| {
        m.forget_code();
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_limit_memory(h: *mut Handle, bytes: u64) -> c_int {
    does(h, |m| {
        m.limit_memory(bytes);
        Ok(())
    })
}

fn no_register<T>(m: &Machine, name: &str) -> Result<T, Bad> {
    bad(format!("{} has no register \"{name}\"", m.name()))
}

fn no_number<T>(m: &Machine, n: u32) -> Result<T, Bad> {
    bad(format!("{} has no register number {}, see pretend_reg_number", m.name(), n as i32))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_reg_number(h: *mut Handle, name_: *const c_char) -> c_int {
    with(h, -1, |m| {
        let s = name(name_, "name of the register")?;
        m.reg_number(&s).map_or_else(|| no_register(m, &s), |n| Ok(n as c_int))
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_reg_name(h: *mut Handle, n: u32) -> *const c_char {
    with(h, null(), |m| {
        if m.s.names.is_empty() {
            m.s.names = m.reg_names().into_iter().map(c_text).collect()
        }
        Ok(m.s.names.get(n as usize).map_or(null(), |n| n.as_ptr()))
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_reg_size(h: *mut Handle, n: u32) -> c_int {
    with(h, -1, |m| match m.reg_wide(n).1 {
        0 => no_number(m, n),
        k => Ok(k as c_int),
    })
}

/// The lower 64 bits, or 0 for an unknown register.
#[no_mangle]
pub unsafe extern "C" fn pretend_reg(h: *mut Handle, n: u32) -> u64 {
    with(h, 0, |m| match m.reg_wide(n) {
        (_, 0) => no_number(m, n),
        (v, _) => Ok(v[0].0[0]),
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_set_reg(h: *mut Handle, n: u32, v: u64) -> c_int {
    does(h, |m| m.set_reg_wide(n, &[V([v, 0, 0, 0]), V::default()]))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_get(h: *mut Handle, name_: *const c_char, to: *mut u64) -> c_int {
    does(h, |m| {
        there(to, "answer")?;
        *to = m.reg(&name(name_, "name of the register")?)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_set(h: *mut Handle, name_: *const c_char, v: u64) -> c_int {
    does(h, |m| m.set_reg(&name(name_, "name of the register")?, v))
}

/// `len` bytes, lowest first. Bytes beyond the size of the register are zero.
#[no_mangle]
pub unsafe extern "C" fn pretend_reg_bytes(h: *mut Handle, n: u32, to: *mut c_void, len: usize) -> c_int {
    with(h, -1, |m| {
        let (v, size) = m.reg_wide(n);
        if size == 0 {
            return no_number(m, n);
        }
        let b = array_mut(to as *mut u8, len, "bytes")?;
        b.fill(0);
        b.chunks_mut(32).zip(&v).for_each(|(b, v)| b.copy_from_slice(&v.bytes()[..b.len()]));
        Ok(size as c_int)
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_set_reg_bytes(h: *mut Handle, n: u32, from: *const c_void, len: usize) -> c_int {
    does(h, |m| {
        let mut v = [V::default(); 2];
        let b = array(from as *const u8, len.min(64), "bytes")?;
        b.chunks(32).zip(&mut v).for_each(|(b, v)| v.bytes_mut()[..b.len()].copy_from_slice(b));
        m.set_reg_wide(n, &v)
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_regs(h: *mut Handle, n: *const u32, to: *mut u64, count: usize) -> c_int {
    does(h, |m| {
        let (n, to) = (array(n, count, "numbers")?, array_mut(to, count, "values")?);
        for (n, to) in n.iter().zip(to) {
            match m.reg_wide(*n) {
                (_, 0) => return no_number(m, *n),
                (v, _) => *to = v[0].0[0],
            }
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_set_regs(h: *mut Handle, n: *const u32, from: *const u64, count: usize) -> c_int {
    does(h, |m| {
        let (n, from) = (array(n, count, "numbers")?, array(from, count, "values")?);
        n.iter().zip(from).try_for_each(|(n, v)| m.set_reg_wide(*n, &[V([*v, 0, 0, 0]), V::default()]))
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_msr(h: *mut Handle, n: u32) -> u64 {
    with(h, 0, |m| m.msr(n))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_set_msr(h: *mut Handle, n: u32, v: u64) -> c_int {
    does(h, |m| m.set_msr(n, v))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_pc(h: *mut Handle) -> u64 {
    with(h, 0, |m| Ok(m.pc()))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_count(h: *mut Handle) -> u64 {
    with(h, 0, |m| Ok(m.count()))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_text(h: *mut Handle, at: u64, len: *mut u32) -> *const c_char {
    with(h, null(), |m| {
        let Some((s, n)) = m.text(at) else { return bad(format!("no instruction at {at:#x}")) };
        if !len.is_null() {
            *len = n
        }
        m.s.text = c_text(&s);
        Ok(m.s.text.as_ptr())
    })
}

/// Size in bytes and instructions of the basic block starting at an address.
#[no_mangle]
pub unsafe extern "C" fn pretend_block(h: *mut Handle, at: u64, len: *mut u32, count: *mut u32) -> c_int {
    does(h, |m| {
        let Some((l, n)) = m.block(at) else { return bad(format!("no code at {at:#x}")) };
        if !len.is_null() {
            *len = l
        }
        if !count.is_null() {
            *count = n
        }
        Ok(())
    })
}

fn events(v: u32) -> Result<u32, Bad> {
    if v == 0 || v & !on::ALL != 0 {
        return bad(format!("{v:#x} is not a valid event mask"));
    }
    if v & on::INSN != 0 {
        return bad("use pretend_hook_insn or pretend_hook_word to hook a single instruction");
    }
    Ok(v)
}

/// Returns the number of the hook, or 0 on failure.
#[no_mangle]
pub unsafe extern "C" fn pretend_hook(
    h: *mut Handle,
    kinds: u32,
    from: u64,
    to: u64,
    f: Option<OnEvent>,
    user: *mut c_void,
) -> u32 {
    with(h, 0, |m| {
        let (k, f) = (events(kinds)?, function(f)?);
        Ok(m.hook(k, from, to, move |m, e| f(handle(m), e, user) != 0))
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_hook_plain(
    h: *mut Handle,
    kinds: u32,
    from: u64,
    to: u64,
    f: Option<OnPlain>,
    user: *mut c_void,
) -> u32 {
    with(h, 0, |m| {
        let (k, f) = (events(kinds)?, function(f)?);
        Ok(m.hook(k, from, to, move |m, e| {
            f(handle(m), e.at, e.len, e.value, e.data, user);
            true
        }))
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_hook_insn(
    h: *mut Handle,
    name_: *const c_char,
    from: u64,
    to: u64,
    f: Option<OnEvent>,
    user: *mut c_void,
) -> u32 {
    with(h, 0, |m| {
        let (s, f) = (name(name_, "name of the instruction")?, function(f)?);
        if !m.x86() {
            return bad(format!("hooks by name only exist on x86, use pretend_hook_word for {}", m.name()));
        }
        let Some(what) = Machine::insn_named(&s) else { return bad(format!("x86 has no instruction \"{s}\"")) };
        Ok(m.hook_insn(what, from, to, move |m, e| f(handle(m), e, user) != 0))
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_hook_word(
    h: *mut Handle,
    mask: u32,
    value: u32,
    len: u32,
    from: u64,
    to: u64,
    f: Option<OnEvent>,
    user: *mut c_void,
) -> u32 {
    with(h, 0, |m| {
        let f = function(f)?;
        if m.x86() {
            return bad("x86 instructions cannot be matched by a mask, use pretend_hook_insn");
        }
        if !matches!(len, 2 | 4) {
            return bad(format!("{len} is not a valid length: masks cover the first 2 or 4 bytes of an instruction"));
        }
        if value & !mask != 0 || len == 2 && value > 0xffff {
            return bad(format!("{value:#x} has bits outside of the mask {mask:#x}"));
        }
        Ok(m.hook_insn(StopAt::Word { mask, value, len: len as u8 }, from, to, move |m, e| f(handle(m), e, user) != 0))
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_unhook(h: *mut Handle, id: u32) -> c_int {
    does(h, |m| if m.unhook(id) { Ok(()) } else { bad(format!("no hook {id}")) })
}

impl From<End> for Ended {
    fn from(e: End) -> Ended {
        let of = |kind: u32| Ended { kind, ..Ended::default() };
        match e {
            End::Address => of(1),
            End::Count => of(2),
            End::Time => of(3),
            End::Asked => of(4),
            End::Halt => of(5),
            End::Memory { at, len, access, why } => {
                let more = match why {
                    Y::Unmapped => 1,
                    Y::Denied | Y::Guard => 2,
                    Y::NonCanonical => 3,
                    Y::Missing => 4,
                    Y::Refused => 5,
                    Y::Limit => 6,
                    _ => 0,
                };
                Ended { at, len, more, access: access as u32, ..of(6) }
            }
            End::Interrupt { number, code } => Ended { at: number as u64, more: code, ..of(7) },
            End::Syscall => of(8),
            End::Port { port, len, write } => Ended { at: port as u64, len: len as u32, access: write as u32, ..of(9) },
            End::Invalid => of(10),
            End::Unknown => of(11),
            End::Align { at, len, access } => Ended { at, len, access: access as u32, ..of(12) },
            End::Shutdown => of(13),
        }
    }
}

impl Ended {
    fn end(&self) -> Option<End> {
        let access = [Access::Read, Access::Write, Access::Run].into_iter().find(|a| *a as u32 == self.access)?;
        let (at, len) = (self.at, self.len);
        Some(match self.kind {
            1 => End::Address,
            2 => End::Count,
            3 => End::Time,
            4 => End::Asked,
            5 => End::Halt,
            6 => {
                let why = [Y::Unmapped, Y::Denied, Y::NonCanonical, Y::Missing, Y::Refused, Y::Limit];
                End::Memory {
                    at,
                    len,
                    access,
                    why: why.get((self.more as usize).wrapping_sub(1)).copied().unwrap_or(Y::PastEnd),
                }
            }
            7 => End::Interrupt { number: at as u32, code: self.more },
            8 => End::Syscall,
            9 => End::Port { port: at as u16, len: len as u8, write: access == Access::Write },
            10 => End::Invalid,
            11 => End::Unknown,
            12 => End::Align { at, len, access },
            13 => End::Shutdown,
            _ => return None,
        })
    }
}

/// Describes why a run ended.
#[no_mangle]
pub unsafe extern "C" fn pretend_end_text(e: *const Ended) -> *const c_char {
    safe(c"".as_ptr(), || {
        there(e, "end")?;
        match (*e).end() {
            Some(e) => Ok(keep!(c_text(&e.to_string()))),
            None => bad("not a result of pretend_run"),
        }
    })
}

/// A null `from` continues the last run. A limit of 0 means none. Returns the kind of the end.
#[no_mangle]
pub unsafe extern "C" fn pretend_run(
    h: *mut Handle,
    from: *const u64,
    until: *const u64,
    untils: usize,
    count: u64,
    micros: u64,
    end: *mut Ended,
) -> c_int {
    runs(h, |m| {
        let from = if from.is_null() { None } else { there(from, "start").map(|()| Some(*from))? };
        let until = array(until, untils, "addresses to stop at")?;
        if !end.is_null() {
            there(end, "end")?
        }
        if m.s.depth >= DEEP {
            m.s.too_deep = true;
            m.stop();
            return bad(too_deep());
        }
        let e = m.run_for(from, until, count, (micros != 0).then(|| Duration::from_micros(micros)));
        if m.s.too_deep {
            m.s.too_deep = m.s.depth > 0;
            return bad(too_deep());
        }
        let e = Ended::from(e);
        if !end.is_null() {
            end.write(e)
        }
        Ok(e.kind as c_int)
    })
}

/// May be called from other threads, so it only touches the stopper.
#[no_mangle]
pub unsafe extern "C" fn pretend_stop(h: *mut Handle) -> c_int {
    safe(-1, || {
        if h.is_null() {
            return null_of("machine");
        }
        (*std::ptr::addr_of!((*(h as *mut Whole)).stop)).stop();
        Ok(0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_deliver(h: *mut Handle, yes: c_int) -> c_int {
    does(h, |m| m.deliver(yes != 0))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_interrupt(h: *mut Handle, number: u32) -> c_int {
    runs(h, |m| m.interrupt(number).map(|taken| taken as c_int))
}

unsafe fn given<'a, T>(p: *const T, what: &str) -> Result<&'a T, Bad> {
    there(p, what).map(|()| &*p)
}

#[no_mangle]
pub unsafe extern "C" fn pretend_context(h: *mut Handle) -> *mut Context {
    with(h, null_mut(), |m| Ok(Box::into_raw(Box::new(m.context()))))
}

/// Overwrites an existing context with the current registers.
#[no_mangle]
pub unsafe extern "C" fn pretend_context_take(h: *mut Handle, x: *mut Context) -> c_int {
    does(h, |m| {
        there(x, "registers")?;
        *x = m.context();
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_set_context(h: *mut Handle, x: *const Context) -> c_int {
    does(h, |m| m.set_context(given(x, "registers")?))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_context_free(x: *mut Context) {
    if !x.is_null() {
        safe((), || Ok(drop(Box::from_raw(x))))
    }
}

#[no_mangle]
pub unsafe extern "C" fn pretend_snapshot(h: *mut Handle) -> *mut Snapshot {
    with(h, null_mut(), |m| Ok(Box::into_raw(Box::new(m.snapshot()))))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_restore(h: *mut Handle, s: *const Snapshot) -> c_int {
    does(h, |m| m.restore(given(s, "state")?))
}

#[no_mangle]
pub unsafe extern "C" fn pretend_snapshot_free(s: *mut Snapshot) {
    if !s.is_null() {
        safe((), || Ok(drop(Box::from_raw(s))))
    }
}

/// `pretend_save` stores the length in front of the bytes, so that freeing them needs no size.
const HEAD: usize = 16;
fn saved(len: usize) -> std::alloc::Layout {
    std::alloc::Layout::from_size_align(HEAD + len, HEAD).unwrap()
}

#[no_mangle]
pub unsafe extern "C" fn pretend_save(h: *mut Handle, len: *mut usize) -> *mut u8 {
    with(h, null_mut(), |m| {
        there(len, "length")?;
        let b = m.save();
        let p = std::alloc::alloc(saved(b.len()));
        if p.is_null() {
            return bad(format!("out of memory for {} bytes", b.len()));
        }
        (p as *mut usize).write(b.len());
        std::ptr::copy_nonoverlapping(b.as_ptr(), p.add(HEAD), b.len());
        *len = b.len();
        Ok(p.add(HEAD))
    })
}

#[no_mangle]
pub unsafe extern "C" fn pretend_bytes_free(p: *mut u8, _len: usize) {
    if !p.is_null() {
        let p = p.sub(HEAD);
        std::alloc::dealloc(p, saved((p as *const usize).read()))
    }
}

#[no_mangle]
pub unsafe extern "C" fn pretend_load(p: *const c_void, len: usize) -> *mut Handle {
    safe(null_mut(), || Machine::load(array(p as *const u8, len, "bytes")?).map(own))
}
