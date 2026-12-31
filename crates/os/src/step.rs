//! The list of all steps in which a system call or an operation of the kernel can continue. A saved
//! state names a step by its position in this list, so its bytes cannot name any other code. Most
//! steps are closures next to their use, therefore the linker builds the list.

use crate::{kernel, windows::callback};
use pretend_keep::{Bad, In, Out, State};
use std::sync::OnceLock;

#[derive(Clone, Copy)]
pub(crate) enum Known {
    Window(&'static callback::Act),
    Kernel(&'static kernel::Act),
}

pub(crate) type Entry = Option<&'static Known>;

macro_rules! known {
    ($of:ident, $act:ty, $f:expr) => {{
        static ACT: $act = $f;
        static KNOWN: $crate::step::Known = $crate::step::Known::$of(&ACT);
        #[cfg_attr(windows, link_section = "steps$b")]
        #[cfg_attr(target_os = "linux", link_section = "pretend_steps")]
        #[cfg_attr(target_os = "macos", link_section = "__DATA,pretend_steps")]
        static ENTRY: $crate::step::Entry = Some(&KNOWN);
        // without a reference from the code some linkers drop the entry
        let _ = std::hint::black_box(&ENTRY);
        // the compiler may emit several copies of a function, only the address in the list counts
        *std::hint::black_box(&ACT)
    }};
}

/// Adds a function or closure to the list and returns it as [`callback::Act`].
macro_rules! window_step {
    ($f:expr) => {
        known!(Window, $crate::windows::callback::Act, $f)
    };
}

/// Adds a function or closure to the list and returns it as [`kernel::Act`].
macro_rules! kernel_step {
    ($f:expr) => {
        known!(Kernel, $crate::kernel::Act, $f)
    };
}

#[cfg(windows)]
fn ends() -> (usize, usize) {
    #[used]
    #[link_section = "steps$a"]
    static FIRST: Entry = None;
    #[used]
    #[link_section = "steps$z"]
    static LAST: Entry = None;
    (&raw const FIRST as usize, &raw const LAST as usize)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ends() -> (usize, usize) {
    extern "C" {
        #[cfg_attr(target_os = "linux", link_name = "__start_pretend_steps")]
        #[cfg_attr(target_os = "macos", link_name = "\u{1}section$start$__DATA$pretend_steps")]
        static FIRST: u8;
        #[cfg_attr(target_os = "linux", link_name = "__stop_pretend_steps")]
        #[cfg_attr(target_os = "macos", link_name = "\u{1}section$end$__DATA$pretend_steps")]
        static LAST: u8;
    }
    // the linker only defines the ends of a list that has an entry
    let _ = kernel_step!(|_, _, _| Ok(0));
    (&raw const FIRST as usize, &raw const LAST as usize)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn ends() -> (usize, usize) {
    (0, 0)
}

fn all() -> &'static [Known] {
    static ALL: OnceLock<Vec<Known>> = OnceLock::new();
    ALL.get_or_init(|| {
        let (first, last) = ends();
        (first..last)
            .step_by(size_of::<Entry>())
            // SAFETY: only `known!` writes to this section, always an aligned `Entry`. The linker fills
            // gaps with zeros, which is `None`.
            .filter_map(|at| unsafe { std::ptr::read_volatile(at as *const Entry) })
            .copied()
            .collect()
    })
}

/// Writes the position plus one, or 0 for a function that is not in the list. Such a state cannot be
/// loaded.
pub(crate) fn put(o: &mut Out, is: impl Fn(&Known) -> bool) {
    all().iter().position(is).map_or(0, |i| i + 1).put(o)
}

pub(crate) fn get(i: &mut In) -> Result<Known, Bad> {
    let n = usize::get(i)?;
    n.checked_sub(1).and_then(|n| all().get(n)).copied().ok_or(Bad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::Ans;
    use crate::machine::Machine;
    use crate::windows::Windows;

    fn bytes(s: &impl State) -> Vec<u8> {
        let mut o = Out::default();
        s.put(&mut o);
        o.done()
    }

    fn other(_: &mut Windows, _: &mut Machine, a: &[u64]) -> Ans {
        Ok(a[0] ^ 0x5e37_1a94_c06b_2d8f)
    }

    #[test]
    fn a_step_survives_saving() {
        let f = kernel_step!(|_, _, a| Ok(a[0] ^ 0x1d4b_f069_83a2_5ce7));
        let b = bytes(&kernel::Work(f));
        let back = kernel::Work::get(&mut In::plain(&b)).unwrap();
        assert!(std::ptr::fn_addr_eq(back.0, f));

        let b = bytes(&callback::act(window_step!(|_, _, _| Ok(())), &[5]));
        let back = callback::Step::get(&mut In::plain(&b)).unwrap();
        assert!(matches!(back, callback::Step::Do(_, a) if a[0] == 5));
        assert_eq!(bytes(&back), b);
    }

    #[test]
    fn bytes_only_name_steps_of_the_right_kind() {
        let kinds = |n: usize| {
            let b = bytes(&n);
            (kernel::Work::get(&mut In::plain(&b)).is_ok(), callback::Work::get(&mut In::plain(&b)).is_ok())
        };
        for n in 1..=all().len() {
            let (kernel, window) = kinds(n);
            assert!(kernel != window, "{n}")
        }
        let address = other as kernel::Act as usize;
        for n in [0, all().len() + 1, address, address.wrapping_neg(), usize::MAX] {
            assert_eq!(kinds(n), (false, false), "{n:#x}")
        }
    }

    #[test]
    fn a_function_outside_of_the_list_cannot_be_loaded() {
        let b = bytes(&kernel::Work(other));
        assert!(kernel::Work::get(&mut In::plain(&b)).is_err())
    }
}
