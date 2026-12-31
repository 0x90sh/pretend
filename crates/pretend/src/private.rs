//! Files that hold a secret of the current user.

use std::fs::File;
use std::io::{Result, Write};
use std::path::Path;

/// Creates a new file that no other ordinary user can open, whatever its folder allows. An existing one is an
/// error, because another user may have it open.
#[cfg(unix)]
pub fn create(p: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    File::options().write(true).create_new(true).mode(0o600).open(p)
}

#[cfg(windows)]
pub use windows::create;

pub fn replace(p: &Path, text: &str) -> Result<()> {
    let _ = std::fs::remove_file(p);
    create(p)?.write_all(text.as_bytes())
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::c_void;
    use std::io::Error;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::null_mut;

    #[repr(C)]
    struct Attributes {
        size: u32,
        rights: *mut c_void,
        inherit: i32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn LocalFree(p: *mut c_void) -> *mut c_void;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            attributes: *const Attributes,
            how: u32,
            flags: u32,
            template: *mut c_void,
        ) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn GetTokenInformation(token: *mut c_void, what: i32, to: *mut c_void, len: u32, need: *mut u32) -> i32;
        fn ConvertSidToStringSidW(sid: *const c_void, text: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text: *const u16,
            revision: u32,
            to: *mut *mut c_void,
            len: *mut u32,
        ) -> i32;
    }

    fn done(ok: i32) -> Result<()> {
        if ok == 0 {
            Err(Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// The security identifier of the user that this process runs as.
    fn user() -> Result<String> {
        const TOKEN_QUERY: u32 = 8;
        const TOKEN_USER: i32 = 1;
        let mut token = null_mut();
        // a pointer to the identifier, its attributes, and the identifier itself with at most 68 bytes
        let mut b = [0usize; 32];
        let (mut need, mut text) = (0, null_mut::<u16>());
        unsafe {
            done(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token))?;
            let token = OwnedHandle::from_raw_handle(token);
            let len = std::mem::size_of_val(&b) as u32;
            done(GetTokenInformation(token.as_raw_handle(), TOKEN_USER, b.as_mut_ptr().cast(), len, &mut need))?;
            done(ConvertSidToStringSidW(b[0] as *const c_void, &mut text))?;
            let len = (0..).take_while(|i| *text.add(*i) != 0).count();
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text.cast());
            Ok(sid)
        }
    }

    pub fn create(p: &Path) -> Result<File> {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const SHARE_ALL: u32 = 7;
        const CREATE_NEW: u32 = 1;
        const ATTRIBUTE_NORMAL: u32 = 0x80;
        // nothing inherited, and all rights for the user, the system and administrators
        let rights = format!("D:P(A;;FA;;;{})(A;;FA;;;SY)(A;;FA;;;BA)\0", user()?);
        let rights: Vec<u16> = rights.encode_utf16().collect();
        // a canonical path can have more than 260 characters, and std also takes such paths
        let p = match p.parent().map(Path::canonicalize) {
            Some(Ok(d)) => d.join(p.file_name().unwrap_or_default()),
            _ => p.into(),
        };
        let name: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
        let mut a = Attributes { size: std::mem::size_of::<Attributes>() as u32, rights: null_mut(), inherit: 0 };
        unsafe {
            done(ConvertStringSecurityDescriptorToSecurityDescriptorW(rights.as_ptr(), 1, &mut a.rights, null_mut()))?;
            let h = CreateFileW(name.as_ptr(), GENERIC_WRITE, SHARE_ALL, &a, CREATE_NEW, ATTRIBUTE_NORMAL, null_mut());
            let e = Error::last_os_error();
            LocalFree(a.rights);
            if h as isize == -1 {
                Err(e)
            } else {
                Ok(File::from_raw_handle(h))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_secret_is_for_its_user() {
        let d = std::env::temp_dir().join(format!("pretend-private-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("key");
        std::fs::write(&p, "a file with the rights of its folder").unwrap();
        assert!(super::create(&p).is_err());
        super::replace(&p, "one").unwrap();
        super::replace(&p, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "two");
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::MetadataExt::mode(&p.metadata().unwrap()) & 0o777, 0o600);
        #[cfg(windows)]
        {
            let said = std::process::Command::new("icacls").arg(&p).output().unwrap().stdout;
            let said = String::from_utf8_lossy(&said);
            // (I) marks an inherited right
            assert!(said.matches(":(F)").count() == 3 && !said.contains("(I)"), "{said}")
        }
        let deep = d.join("d".repeat(150)).join("d".repeat(150));
        std::fs::create_dir_all(&deep).unwrap();
        super::replace(&deep.join("key"), "three").unwrap();
        assert_eq!(std::fs::read_to_string(deep.join("key")).unwrap(), "three");
        std::fs::remove_dir_all(&d).unwrap()
    }
}
