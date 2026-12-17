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
    existing(parent)
}

pub(super) fn existing(parent: &File) -> io::Result<File> {
    validate(parent)?;
    let directory = lookup(parent, c".lucifer", libc::O_DIRECTORY | libc::O_RDONLY)?;
    validate(&directory)?;
    // A prior attempt may have created the directory but failed to sync it.
    directory.sync_all()?;
    parent.sync_all()?;
    Ok(directory)
}

pub(super) struct DestinationLock(File);

impl DestinationLock {
    pub(super) fn verify(&self, parent: &File, destination: &std::ffi::CStr) -> io::Result<File> {
        // Resolve the current namespace again after the journal callback.
        let directory = lookup(parent, c".lucifer", libc::O_DIRECTORY | libc::O_PATH)?;
        validate(&directory)?;
        super::check_named_private(&directory, &lock_name(destination)?, &self.0)?;
        Ok(directory)
    }
}

impl Drop for DestinationLock {
    fn drop(&mut self) {
        // A concurrent fork can retain the open file description until exec.
        // Unlock explicitly. Closing the file still provides a fallback.
        let _ = self.0.unlock();
    }
}

// The namespace scopes locks to the held parent inode. Fold ASCII aliases
// conservatively and bound the filename even for a maximum-length component.
// Never unlink a released lock: a concurrent opener may already hold its inode.
fn lock_name(destination: &std::ffi::CStr) -> io::Result<std::ffi::CString> {
    let key = blake3::hash(&destination.to_bytes().to_ascii_lowercase());
    super::component(&format!("lock-{key}"))
}

pub(super) fn lock(directory: &File, destination: &std::ffi::CStr) -> io::Result<DestinationLock> {
    let name = lock_name(destination)?;
    let file = match super::stage::create_private(directory, &name) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let entry = lookup(directory, &name, libc::O_PATH)?.metadata()?;
            // Inspect before opening for I/O, including for FIFOs and devices.
            if !entry.is_file()
                || entry.nlink() != 1
                || entry.len() != 0
                || entry.mode() & 0o7777 != 0o600
                || entry.uid() != directory.metadata()?.uid()
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let file = lookup(directory, &name, libc::O_RDONLY | libc::O_NONBLOCK)?;
            let opened = file.metadata()?;
            if opened.ino() != entry.ino() || opened.dev() != entry.dev() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            file
        }
        Err(e) => return Err(e),
    };
    file.try_lock()?;
    Ok(DestinationLock(file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::DirBuilderExt};

    #[test]
    fn dropping_owner_releases_lock_even_with_a_duplicate_descriptor() {
        let dir = std::env::temp_dir().join(format!("lucifer-lock-dup-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let root = File::open(&dir).unwrap();
        let owner = lock(&root, c"final").unwrap();
        // Model a descriptor inherited between fork and exec without a timing race.
        let duplicate = owner.0.try_clone().unwrap();
        let busy = lock(&root, c"final").err().unwrap().kind();
        drop(owner);
        let retry = lock(&root, c"final");
        drop(duplicate);
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(busy, io::ErrorKind::WouldBlock);
        retry.unwrap();
    }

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

    #[test]
    fn lock_collisions_preserve_links_and_unknown_data() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("lucifer-lock-entry-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let root = File::open(&dir).unwrap();
        drop(lock(&root, c"final").unwrap());
        let path = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        fs::write(&path, b"keep").unwrap();
        assert!(lock(&root, c"final").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        fs::rename(&path, dir.join("target")).unwrap();
        symlink("target", &path).unwrap();
        assert!(lock(&root, c"final").is_err());
        assert!(path.is_symlink());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        fs::remove_dir_all(dir).unwrap();
    }
}
