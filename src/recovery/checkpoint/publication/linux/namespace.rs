use crate::linux::lookup;
use std::{
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};

pub(super) fn validate(directory: &File) -> io::Result<()> {
    let meta = directory.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let owner = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// Execution only. Dry runs must never create the namespace.
pub(super) fn open(parent: &File) -> io::Result<File> {
    validate(parent)?;
    let name = c".lucifer";
    // SAFETY: both the parent descriptor and constant C string remain live.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    let directory = lookup(parent, name, libc::O_DIRECTORY | libc::O_RDONLY)?;
    validate(&directory)?;
    // A prior attempt may have created the directory but failed to sync it.
    directory.sync_all()?;
    parent.sync_all()?;
    Ok(directory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::DirBuilderExt};

    #[test]
    fn reuse_the_private_directory_without_changing_unknown_entries() {
        let dir = std::env::temp_dir().join(format!("lucifer-namespace-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let parent = File::open(&dir).unwrap();
        let first = open(&parent).unwrap().metadata().unwrap();
        assert_eq!(first.mode() & 0o777, 0o700);
        assert_eq!(first.uid(), parent.metadata().unwrap().uid());
        let unknown = dir.join(".lucifer/unknown");
        fs::write(&unknown, b"keep").unwrap();
        // O_PATH permits relative lookups but cannot sync the parent.
        use std::os::unix::fs::OpenOptionsExt;
        let unsyncable = File::options()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(&dir)
            .unwrap();
        assert_eq!(
            open(&unsyncable).unwrap_err().raw_os_error(),
            Some(libc::EBADF)
        );
        let second = open(&parent).unwrap().metadata().unwrap();
        assert_eq!(first.ino(), second.ino());
        assert_eq!(fs::read(unknown).unwrap(), b"keep");
        fs::remove_dir_all(dir).unwrap();
    }
}
