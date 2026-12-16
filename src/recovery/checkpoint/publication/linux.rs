mod capacity;
mod namespace;
mod quota;
mod stage;

use super::{CheckpointStore, Digest, File, PublicationStore, RenameError, io};
use crate::recovery::checkpoint::batch::StageStore;
use std::{
    ffi::CString,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
};

/// Durable journal for one locked job. Intent includes the open stage identity.
pub trait Journal {
    fn append(&mut self, generation: u64, indices: &[u32]) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
    fn sync_intent(&mut self, stage: &File, digest: Digest) -> io::Result<()>;
    fn sync_receipt(&mut self) -> io::Result<()>;
}

pub struct LinuxStore<J> {
    parent: File,
    stage: File,
    partial: CString,
    destination: CString,
    journal: J,
    // Drop last, after the journal and stage handles.
    _lock: namespace::DestinationLock,
}

fn component(name: &str) -> io::Result<CString> {
    if matches!(name, "" | "." | "..") || name.contains('/') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    CString::new(name).map_err(|_| io::ErrorKind::InvalidInput.into())
}

impl<J> LinuxStore<J> {
    /// Requires a validated local filesystem and exclusive control of the
    /// private parent through receipt sync. Both names are single components.
    pub fn new(
        parent: File,
        stage: File,
        partial: &str,
        destination: &str,
        journal: J,
    ) -> io::Result<Self> {
        if partial == destination || !parent.metadata()?.is_dir() || !stage.metadata()?.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let partial = component(partial)?;
        let destination = stage::destination_name(destination)?;
        let namespace = namespace::open(&parent)?;
        let lock = namespace::lock(&namespace, &destination)?;
        Ok(Self {
            parent,
            stage,
            partial,
            destination,
            journal,
            _lock: lock,
        })
    }

    fn check_stage(&self) -> io::Result<()> {
        // SAFETY: the parent and NUL-terminated name outlive openat. O_PATH
        // with O_NOFOLLOW lets us inspect a substituted link without following it.
        let fd = unsafe {
            libc::openat(
                self.parent.as_raw_fd(),
                self.partial.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new owned descriptor.
        let named = unsafe { File::from_raw_fd(fd) }.metadata()?;
        let verified = self.stage.metadata()?;
        if !named.is_file()
            || named.nlink() != 1
            || named.dev() != verified.dev()
            || named.ino() != verified.ino()
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }
}

impl<J: Journal> CheckpointStore for LinuxStore<J> {
    fn sync_data(&mut self) -> io::Result<()> {
        self.stage.sync_all()
    }
    fn append(&mut self, generation: u64, indices: &[u32]) -> io::Result<()> {
        self.journal.append(generation, indices)
    }
    fn sync_journal(&mut self) -> io::Result<()> {
        self.journal.sync()
    }
}

impl<J: Journal> StageStore for LinuxStore<J> {
    fn stage(&mut self) -> &mut (impl io::Seek + io::Write) {
        &mut self.stage
    }
}

impl<J: Journal> PublicationStore for LinuxStore<J> {
    fn finish_writes(&mut self) -> io::Result<&mut File> {
        // This backend uses the coordinator's single synchronous writer.
        Ok(&mut self.stage)
    }
    fn sync_intent(&mut self, digest: Digest) -> io::Result<()> {
        self.journal.sync_intent(&self.stage, digest)
    }
    fn rename_noreplace(&mut self, _: super::RenamePermit) -> Result<(), RenameError> {
        self.check_stage().map_err(RenameError::Unpublished)?;
        let parent = self.parent.as_raw_fd();
        // SAFETY: both C strings and the shared directory handle are live.
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                parent,
                self.partial.as_ptr(),
                parent,
                self.destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EIO | libc::EINTR) => Err(RenameError::Unknown(err)),
            _ => Err(RenameError::Unpublished(err)),
        }
    }
    fn sync_publication(&mut self) -> io::Result<()> {
        self.parent.sync_all()
    }
    fn sync_receipt(&mut self) -> io::Result<()> {
        self.journal.sync_receipt()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        layout::Layout,
        manifest::Manifest,
        plan::plan,
        recovery::{
            checkpoint::{Coordinator, confirmation, publication::Error},
            revalidate,
        },
    };
    use std::{fs, io::Write, os::unix::fs::symlink};

    #[derive(Default)]
    struct Log {
        receipt: bool,
    }
    impl Journal for Log {
        fn append(&mut self, _: u64, _: &[u32]) -> io::Result<()> {
            unreachable!()
        }
        fn sync(&mut self) -> io::Result<()> {
            unreachable!()
        }
        fn sync_intent(&mut self, _: &File, _: Digest) -> io::Result<()> {
            Ok(())
        }
        fn sync_receipt(&mut self) -> io::Result<()> {
            self.receipt = true;
            Ok(())
        }
    }

    #[test]
    fn names_cannot_redirect_the_operation() {
        for name in [
            "",
            ".",
            "..",
            "../file",
            "/file",
            "nested/file",
            "file\0suffix",
        ] {
            assert!(component(name).is_err());
        }
    }

    #[test]
    fn publish_only_the_verified_inode_and_preserve_conflicts() {
        let dir = std::env::temp_dir().join(format!("lucifer-publish-{}", std::process::id()));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let stage = dir.join("partial");
        let dest = dir.join("final");
        let encoded = plan(&mut &b"new"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        for case in ["existing", "link", "swapped", "sync_error", "absent"] {
            let mut file = File::create_new(&stage).unwrap();
            file.write_all(b"new").unwrap();
            let inode = file.metadata().unwrap().ino();
            let map = revalidate(&manifest, &mut file, &[0], |_| Ok(())).unwrap();
            let parent = File::open(&dir).unwrap();
            let mut store =
                LinuxStore::new(parent, file, "partial", "final", Log::default()).unwrap();
            if case == "sync_error" {
                // Inject the sync failure after namespace setup. O_PATH permits rename.
                use std::os::unix::fs::OpenOptionsExt;
                store.parent = File::options()
                    .read(true)
                    .custom_flags(libc::O_PATH)
                    .open(&dir)
                    .unwrap();
            }
            match case {
                "existing" => fs::write(&dest, b"old").unwrap(),
                "link" => symlink("missing", &dest).unwrap(),
                "swapped" => {
                    fs::rename(&stage, dir.join("original")).unwrap();
                    fs::write(&stage, b"bad").unwrap();
                }
                _ => assert!(!dest.exists()),
            }
            let mut receiver = Coordinator::new(store, map, 1, 9);
            let result = receiver.commit(&manifest, Some(confirmation(manifest.id())), None);
            assert_eq!(receiver.store.journal.receipt, case == "absent", "{case}");
            match case {
                "absent" | "sync_error" => {
                    if case == "sync_error" {
                        assert!(matches!(result, Err(Error::PublishedUncertain(_))));
                    } else {
                        result.unwrap();
                    }
                    assert!(!stage.exists());
                    assert_eq!(fs::metadata(&dest).unwrap().ino(), inode);
                    assert_eq!(fs::read(&dest).unwrap(), b"new");
                }
                "swapped" => {
                    assert!(result.is_err());
                    assert!(!dest.exists());
                    assert_eq!(fs::read(&stage).unwrap(), b"bad");
                    assert_eq!(fs::read(dir.join("original")).unwrap(), b"new");
                }
                _ => {
                    assert!(matches!(result, Err(Error::Conflict(_))));
                    assert_eq!(fs::read(&stage).unwrap(), b"new");
                    if case == "link" {
                        assert_eq!(
                            fs::read_link(&dest).unwrap(),
                            std::path::Path::new("missing")
                        );
                    } else {
                        assert_eq!(fs::read(&dest).unwrap(), b"old");
                    }
                }
            }
            if !matches!(case, "absent" | "sync_error") {
                fs::remove_file(&stage).unwrap();
            }
            if case != "swapped" {
                fs::remove_file(&dest).unwrap();
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
