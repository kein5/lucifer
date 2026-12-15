use std::{
    ffi::CStr,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd},
};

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
