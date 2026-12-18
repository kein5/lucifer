use crate::linux::{lookup, validate_directory};
use std::{
    ffi::{CStr, CString, OsStr},
    fs::File,
    io,
    os::{
        fd::FromRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
};

const PASSWD_BUFFER_LIMIT: usize = 1 << 20;

/// Open `.xfer-agent` in the effective user's passwd home without creating it.
/// Trust the account database and the ancestors of the home directory.
/// Ignore `HOME` and refuse symlinks even above a separately mounted home.
/// The effective user must own both directories. The home must deny group
/// and other writes. The account directory must have rwx bits 0700 and share the home mount.
pub fn open_account_directory() -> io::Result<File> {
    open_under_home(&passwd_home()?)
}

pub(super) fn passwd_home() -> io::Result<PathBuf> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let mut buffer: Vec<libc::c_char> = vec![0; 1024];
    let home = loop {
        // SAFETY: passwd holds only integers and pointers, and getpwuid_r
        // overwrites it on success.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found = std::ptr::null_mut();
        // SAFETY: every pointer stays valid for the synchronous call, and the
        // length matches the buffer allocation.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut entry,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        };
        if rc == libc::EINTR {
            continue;
        }
        if rc == libc::ERANGE && buffer.len() < PASSWD_BUFFER_LIMIT {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if found.is_null() {
            return Err(io::ErrorKind::NotFound.into());
        }
        if entry.pw_uid != uid || entry.pw_dir.is_null() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: on success pw_dir points to a NUL-terminated string
        // that remains valid through this copy.
        let dir = unsafe { CStr::from_ptr(entry.pw_dir) };
        break PathBuf::from(OsStr::from_bytes(dir.to_bytes()));
    };
    Ok(home)
}

fn open_under_home(home: &Path) -> io::Result<File> {
    let home = checked_home(home)?;
    let directory = lookup(&home, c".xfer-agent", libc::O_RDONLY | libc::O_DIRECTORY)?;
    validate_directory(&directory)?;
    Ok(directory)
}

pub(super) fn checked_home(home: &Path) -> io::Result<File> {
    if !home.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let path = CString::new(home.as_os_str().as_bytes())?;
    // SAFETY: open_how contains only unsigned integers. Zero all fields so
    // future kernel extensions remain disabled.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: the NUL-terminated absolute path and open_how remain valid
    // throughout the synchronous syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat2 returned a fresh descriptor owned by this caller.
    let home = unsafe { File::from_raw_fd(fd as libc::c_int) };
    let meta = home.metadata()?;
    // SAFETY: geteuid has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(home)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
        path::PathBuf,
    };

    fn fixture(label: &str) -> io::Result<PathBuf> {
        let dir = fs::canonicalize(std::env::temp_dir())?
            .join(format!("lucifer-account-{label}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(dir)
    }

    fn private_dir(path: &Path) -> io::Result<()> {
        fs::DirBuilder::new().mode(0o700).create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }

    fn kind(result: io::Result<File>) -> Option<io::ErrorKind> {
        result.err().map(|e| e.kind())
    }

    #[test]
    fn opens_the_private_account_directory_under_home() -> io::Result<()> {
        let home = fixture("valid")?;
        private_dir(&home.join(".xfer-agent"))?;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o755))?;
        let opened = open_under_home(&home).and_then(|dir| dir.metadata());
        let expected = fs::metadata(home.join(".xfer-agent"))?;
        fs::remove_dir_all(home)?;
        let opened = opened?;
        assert_eq!(
            (opened.dev(), opened.ino()),
            (expected.dev(), expected.ino())
        );
        Ok(())
    }

    #[test]
    fn absent_account_directory_is_reported_and_not_created() -> io::Result<()> {
        let home = fixture("absent")?;
        let result = kind(open_under_home(&home));
        let created = home.join(".xfer-agent").try_exists()?;
        fs::remove_dir_all(home)?;
        assert_eq!(result, Some(io::ErrorKind::NotFound));
        assert!(!created);
        Ok(())
    }

    #[test]
    fn unsafe_home_is_refused() -> io::Result<()> {
        let home = fixture("unsafe")?;
        private_dir(&home.join(".xfer-agent"))?;
        let mut outcomes = Vec::new();
        for mode in [0o770, 0o707, 0o722] {
            fs::set_permissions(&home, fs::Permissions::from_mode(mode))?;
            outcomes.push((format!("{mode:o}"), kind(open_under_home(&home))));
        }
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        fs::remove_dir_all(home)?;
        for (mode, outcome) in outcomes {
            assert_eq!(outcome, Some(io::ErrorKind::PermissionDenied), "{mode}");
        }
        assert_eq!(
            kind(open_under_home(Path::new("relative/home"))),
            Some(io::ErrorKind::InvalidInput)
        );
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(
                kind(open_under_home(Path::new("/"))),
                Some(io::ErrorKind::PermissionDenied)
            );
        }
        Ok(())
    }

    #[test]
    fn symlinks_are_refused_in_every_component() -> io::Result<()> {
        let base = fixture("link")?;
        let home = base.join("home");
        private_dir(&home)?;
        private_dir(&home.join(".xfer-agent"))?;
        symlink(&home, base.join("home-link"))?;
        symlink(&base, base.join("alias"))?;
        let linked = base.join("linked");
        private_dir(&linked)?;
        symlink(home.join(".xfer-agent"), linked.join(".xfer-agent"))?;
        let outcomes = [
            base.join("home-link"),
            base.join("alias/home"),
            linked.clone(),
        ]
        .map(|path| {
            let outcome = open_under_home(&path).err().and_then(|e| e.raw_os_error());
            (path, outcome)
        });
        let direct = kind(open_under_home(&home));
        fs::remove_dir_all(base)?;
        assert_eq!(direct, None);
        for (path, outcome) in outcomes {
            assert_eq!(outcome, Some(libc::ELOOP), "{}", path.display());
        }
        Ok(())
    }

    #[test]
    fn account_directory_must_be_a_private_directory() -> io::Result<()> {
        let base = fixture("mode")?;
        let shared = base.join("shared");
        private_dir(&shared)?;
        private_dir(&shared.join(".xfer-agent"))?;
        fs::set_permissions(
            shared.join(".xfer-agent"),
            fs::Permissions::from_mode(0o755),
        )?;
        let plain = base.join("plain");
        private_dir(&plain)?;
        fs::write(plain.join(".xfer-agent"), b"")?;
        let shared_outcome = kind(open_under_home(&shared));
        let plain_outcome = kind(open_under_home(&plain));
        fs::remove_dir_all(base)?;
        assert_eq!(shared_outcome, Some(io::ErrorKind::PermissionDenied));
        assert_eq!(plain_outcome, Some(io::ErrorKind::NotADirectory));
        Ok(())
    }
}
