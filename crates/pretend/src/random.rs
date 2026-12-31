//! Random numbers of the operating system.

/// 32 hexadecimal digits, for names and keys that must not be guessed.
pub(crate) fn token() -> Result<String, String> {
    let mut b = [0; 16];
    fill(&mut b).map_err(|e| format!("cannot get random numbers from the system: {e}"))?;
    Ok(b.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(unix)]
fn fill(b: &mut [u8]) -> std::io::Result<()> {
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, b)
}

#[cfg(windows)]
fn fill(b: &mut [u8]) -> std::io::Result<()> {
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(algorithm: *const u8, to: *mut u8, len: u32, flags: u32) -> i32;
    }
    const SYSTEM_PREFERRED: u32 = 2;
    match unsafe { BCryptGenRandom(std::ptr::null(), b.as_mut_ptr(), b.len() as u32, SYSTEM_PREFERRED) } {
        0 => Ok(()),
        e => Err(std::io::Error::other(format!("status {e:#x}"))),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tokens_are_whole_and_different() {
        let all: std::collections::HashSet<String> = (0..100).map(|_| super::token().unwrap()).collect();
        assert_eq!(all.len(), 100);
        assert!(all.iter().all(|t| t.len() == 32 && t.bytes().all(|c| c.is_ascii_hexdigit())), "{all:?}");
        for i in 0..16 {
            assert!(all.iter().any(|t| t[2 * i..2 * i + 2] != *"00"), "{i}")
        }
    }
}
