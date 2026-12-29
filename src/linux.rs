use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{
    ffi::CStr,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd},
};

pub(crate) fn local_path(path: &std::path::Path) -> Option<(&'static str, &[u8])> {
    use crate::recovery::checkpoint::publication::is_staging_name;
    use std::os::unix::ffi::OsStrExt;

    let bytes = path.as_os_str().as_bytes();
    let (anchor, name) = match bytes.strip_prefix(b"/") {
        Some(rest) => ("/", rest),
        None => (".", bytes),
    };
    if name.contains(&0)
        || name.rsplit(|&b| b == b'/').next() == Some(b".")
        || name.split(|&b| b == b'/').any(|part| {
            matches!(part, b"" | b"..") || is_staging_name(&String::from_utf8_lossy(part))
        })
    {
        return None;
    }
    Some((anchor, name))
}

pub(crate) fn lookup(root: &File, path: &CStr, flags: libc::c_int) -> io::Result<File> {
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

pub(crate) fn nonce() -> io::Result<u128> {
    let mut bytes = [0u8; 16];
    loop {
        // SAFETY: the entire buffer is writable for the duration of getrandom.
        let n = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
        if n == bytes.len() as isize {
            return Ok(u128::from_be_bytes(bytes));
        }
        if n >= 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub(crate) fn create_private(parent: &File, path: &std::ffi::CStr) -> io::Result<File> {
    let flags = libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_RDWR | libc::O_CLOEXEC;
    // SAFETY: the parent and single-component C string stay live. O_CREAT
    // requires the mode argument, supplied as Linux mode_t.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            path.as_ptr(),
            flags,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful exclusive creation returned a new owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    // A restrictive umask may have removed owner permissions needed on retry.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    validate_private(&file.metadata()?)?;
    Ok(file)
}

pub(crate) fn validate_private(meta: &std::fs::Metadata) -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    let owner = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.uid() != owner || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o600
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub(crate) fn validate_directory(directory: &File) -> io::Result<()> {
    let meta = directory.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let owner = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub(crate) fn reopen_private(
    parent: &File,
    name: &std::ffi::CStr,
    access: libc::c_int,
) -> io::Result<File> {
    // Inspect before opening for I/O so devices and FIFOs are rejected.
    let pinned = lookup(parent, name, libc::O_PATH)?;
    let before = pinned.metadata()?;
    validate_private(&before)?;
    let file = lookup(parent, name, access | libc::O_NONBLOCK | libc::O_NOCTTY)?;
    let opened = file.metadata()?;
    validate_private(&opened)?;
    if before.dev() != opened.dev() || before.ino() != opened.ino() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

pub(crate) fn temporary_private(directory: &File) -> io::Result<File> {
    let flags = libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC;
    // SAFETY: the directory and "." live across openat, with mode_t for O_TMPFILE.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            flags,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a fresh owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// Link a synced temporary file under a single-component name without replacement.
/// The caller syncs the directory after publication.
pub(crate) fn publish_private(directory: &File, name: &CStr, file: &File) -> io::Result<()> {
    if matches!(name.to_bytes(), b"" | b"." | b"..") || name.to_bytes().contains(&b'/') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: both descriptors and both C strings remain live across linkat.
    if unsafe {
        libc::linkat(
            file.as_raw_fd(),
            c"".as_ptr(),
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
