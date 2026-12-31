//! The Python that runs rules and the solver.

pub fn python_name() -> String {
    std::env::var("PRETEND_PYTHON").unwrap_or(if cfg!(windows) { "python".into() } else { "python3".into() })
}

/// A temporary folder that no other user can guess or open, removed on drop.
pub struct Private(pub std::path::PathBuf);
impl Private {
    pub fn new() -> std::io::Result<Private> {
        use std::hash::{BuildHasher, Hasher};
        // the keys of `RandomState` come from the random numbers of the system
        let word = || std::collections::hash_map::RandomState::new().build_hasher().finish();
        #[allow(unused_mut)]
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        let mut tries = 0;
        loop {
            let d = std::env::temp_dir().join(format!("pretend-{:016x}{:016x}", word(), word()));
            // fails when the name exists already, also as a link
            match b.create(&d) {
                Ok(()) => return Ok(Private(d)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && tries < 16 => tries += 1,
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
