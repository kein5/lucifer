use crate::layout::Layout;
use std::{io, mem::MaybeUninit, os::fd::RawFd};

pub(super) fn check(fd: RawFd, layout: Layout, metadata_bytes: u64) -> io::Result<()> {
    let mut stats = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: fstatvfs writes one statvfs to the supplied storage on success.
    if unsafe { libc::fstatvfs(fd, stats.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the syscall succeeded and initialized the result.
    let stats = unsafe { stats.assume_init() };
    // Only count blocks available to an unprivileged writer.
    require_space(layout, metadata_bytes, stats.f_bavail, stats.f_frsize)
}

fn require_space(
    layout: Layout,
    metadata_bytes: u64,
    blocks: libc::fsblkcnt_t,
    unit: libc::c_ulong,
) -> io::Result<()> {
    if unit == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let required = u128::from(layout.size()) + u128::from(metadata_bytes);
    let available = u128::from(blocks) * u128::from(unit);
    if required > available {
        return Err(io::ErrorKind::StorageFull.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_length_and_metadata_must_both_fit() {
        let layout = Layout::new(4097).unwrap();
        require_space(layout, 4095, 2, 4096).unwrap();
        assert_eq!(
            require_space(layout, 4096, 2, 4096).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        assert!(require_space(Layout::new(0).unwrap(), 1, 0, 4096).is_err());
        assert!(require_space(layout, u64::MAX, 2, 4096).is_err());
    }

    #[test]
    fn unavailable_capacity_fails_closed() {
        let empty = Layout::new(0).unwrap();
        assert_eq!(
            check(-1, empty, 0).unwrap_err().raw_os_error(),
            Some(libc::EBADF)
        );
        assert_eq!(
            require_space(empty, 0, 1, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
