use super::{Attempt, Digest, Error, File, Sender, Source, Stamp};
use std::{
    ffi::{CStr, CString},
    io,
    os::fd::{AsRawFd, FromRawFd},
};

fn lookup(root: &File, path: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: open_how contains only unsigned integers. Zero all fields so
    // future kernel extensions remain disabled.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: the directory descriptor, NUL-terminated path and open_how
    // remain valid throughout the synchronous syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat2 returned a fresh descriptor owned by this caller.
    Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
}

/// Retain the authorized root and relative name through final revalidation.
pub struct RootedSource<'a> {
    root: &'a File,
    path: CString,
    source: Source,
}

impl<'a> RootedSource<'a> {
    /// The caller checks root ownership, permissions and portable name policy.
    pub fn plan(root: &'a File, name: &str, expected: Option<&Digest>) -> Result<Self, Error> {
        if name.split('/').any(|part| matches!(part, "" | "." | "..")) {
            return Err(Error::Unsupported);
        }
        let path = CString::new(name).map_err(|_| Error::Unsupported)?;
        // Inspect the type without activating a device or waiting on a FIFO.
        let probe = lookup(root, &path, libc::O_PATH).map_err(Error::Io)?;
        let meta = probe.metadata().map_err(Error::Io)?;
        if !meta.is_file() {
            return Err(Error::Unsupported);
        }
        let file = lookup(
            root,
            &path,
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY,
        )
        .map_err(Error::Io)?;
        Stamp::capture(&meta).check(&file.metadata().map_err(Error::Io)?)?;
        let source = Source::plan(file, expected)?;
        source.before.check(&meta)?;
        Ok(Self { root, path, source })
    }

    pub fn canonical(&self) -> &[u8] {
        self.source.canonical()
    }

    pub fn transfer(
        self,
        attempt: Attempt,
        send: impl FnOnce(&mut Sender<'_, File>) -> Result<(), crate::sender::Error>,
    ) -> Result<Digest, Error> {
        self.source.transfer(attempt, send, || {
            lookup(self.root, &self.path, libc::O_PATH)?.metadata()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::{fs::symlink, net::UnixListener},
    };

    #[test]
    fn reject_traversal_links_and_nonregular_files() {
        let dir = std::env::temp_dir().join(format!("lucifer-root-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::create_dir(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/data"), b"abc").unwrap();
        symlink("sub", dir.join("alias")).unwrap();
        symlink("sub/data", dir.join("link")).unwrap();
        let _socket = UnixListener::bind(dir.join("socket")).unwrap();
        let root = File::open(&dir).unwrap();
        for path in [
            "",
            ".",
            "/etc/passwd",
            "sub/../sub/data",
            "../outside",
            "sub//data",
            "sub/./data",
            "sub/data/",
            "sub/data\0",
            "alias/data",
            "link",
            "socket",
            "sub",
        ] {
            assert!(RootedSource::plan(&root, path, None).is_err(), "{path}");
        }
        let planned = RootedSource::plan(&root, "sub/data", None).unwrap();
        let id = crate::manifest::Manifest::parse(planned.canonical(), None)
            .unwrap()
            .id();
        assert_eq!(
            planned
                .transfer(Attempt { job: 1, nonce: 2 }, |_| Ok(()))
                .unwrap(),
            id
        );

        let planned = RootedSource::plan(&root, "sub/data", None).unwrap();
        fs::rename(dir.join("sub"), dir.join("moved")).unwrap();
        symlink("moved", dir.join("sub")).unwrap();
        assert!(
            planned
                .transfer(Attempt { job: 1, nonce: 3 }, |_| Ok(()))
                .is_err()
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn proc_mount_cannot_be_crossed_from_root() {
        let root = File::open("/").unwrap();
        let error = lookup(&root, c"proc/version", libc::O_PATH).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EXDEV));
    }
}
