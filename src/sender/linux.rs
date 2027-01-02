pub mod rooted;

use super::{Attempt, Sender};
use crate::{layout::Layout, manifest::Digest, plan, recovery::checkpoint::SourceConfirmation};
use std::{
    fs::{File, Metadata},
    io::{self, Seek},
    os::unix::fs::MetadataExt,
};

pub use super::SourceError as Error;

#[derive(PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Stamp {
    fn capture(meta: &Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            size: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }

    fn check(&self, meta: &Metadata) -> Result<(), Error> {
        if !meta.is_file() || *self != Self::capture(meta) {
            return Err(Error::Changed);
        }
        Ok(())
    }
}

/// Own the authorized regular file from planning through final confirmation.
pub struct Source {
    file: File,
    before: Stamp,
    encoded: Vec<u8>,
}

impl Source {
    pub fn plan(mut file: File, expected: Option<&Digest>) -> Result<Self, Error> {
        let meta = file.metadata().map_err(Error::Io)?;
        if !meta.is_file() {
            return Err(Error::Unsupported);
        }
        let before = Stamp::capture(&meta);
        let layout = Layout::new(before.size).ok_or(Error::Unsupported)?;
        file.rewind().map_err(Error::Io)?;
        let encoded = plan::plan(&mut file, layout, expected).map_err(Error::Plan)?;
        before.check(&file.metadata().map_err(Error::Io)?)?;
        Ok(Self {
            file,
            before,
            encoded,
        })
    }

    pub fn canonical(&self) -> &[u8] {
        &self.encoded
    }

    /// Supply a fresh no-follow lookup beneath the same trusted root.
    /// Send the returned confirmation over the authenticated control channel.
    pub fn transfer(
        mut self,
        attempt: Attempt,
        send: impl FnOnce(&mut Sender<'_, File>) -> Result<(), super::Error>,
        lookup: impl FnOnce() -> io::Result<Metadata>,
    ) -> Result<SourceConfirmation, Error> {
        super::transfer_planned(&mut self.file, &self.encoded, attempt, send, |file| {
            self.before.check(&file.metadata().map_err(Error::Io)?)?;
            let fresh = lookup().map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => Error::Changed,
                _ => Error::Io(e),
            })?;
            self.before.check(&fresh)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest;
    use std::{fs, io::Write, os::unix::fs::symlink};

    const ATTEMPT: Attempt = Attempt { job: 1, nonce: 2 };

    #[test]
    fn send_error_reaches_the_caller_before_final_lookup() -> io::Result<()> {
        let path = std::env::temp_dir().join(format!("lucifer-send-error-{}", std::process::id()));
        let mut file = File::create_new(&path)?;
        file.write_all(b"abc")?;
        let planned = Source::plan(file, None).unwrap();
        let mut looked_up = false;
        let result = planned.transfer(
            ATTEMPT,
            |_| {
                Err(crate::sender::Error::Io(io::Error::from_raw_os_error(
                    libc::EPIPE,
                )))
            },
            || {
                looked_up = true;
                fs::symlink_metadata(&path)
            },
        );
        fs::remove_file(path)?;
        assert!(!looked_up);
        assert!(matches!(
            result,
            Err(Error::Send(crate::sender::Error::Io(e))) if e.raw_os_error() == Some(libc::EPIPE)
        ));
        Ok(())
    }

    #[test]
    fn ignored_serve_failure_blocks_lookup_and_confirmation() -> io::Result<()> {
        use crate::recovery::checkpoint::batch::Request;
        let path =
            std::env::temp_dir().join(format!("lucifer-ignored-serve-{}", std::process::id()));
        let mut file = File::create_new(&path)?;
        file.write_all(b"abc")?;
        let planned = Source::plan(file, None).unwrap();
        let mut looked_up = false;
        let result = planned.transfer(
            ATTEMPT,
            |sender| {
                let request = Request {
                    attempt: ATTEMPT,
                    number: 1,
                    index: 0,
                };
                assert_eq!(sender.serve(request)?, b"abc");
                let duplicate = Request {
                    number: 2,
                    ..request
                };
                assert!(matches!(
                    sender.serve(duplicate),
                    Err(crate::sender::Error::Duplicate)
                ));
                // Simulate a callback that discards the error after a successful send.
                Ok(())
            },
            || {
                looked_up = true;
                fs::symlink_metadata(&path)
            },
        );
        fs::remove_file(path)?;
        assert!(!looked_up);
        assert!(matches!(
            result,
            Err(Error::Send(crate::sender::Error::Inactive))
        ));
        Ok(())
    }

    #[test]
    fn same_length_metadata_change_blocks_confirmation() {
        let path = std::env::temp_dir().join(format!("lucifer-time-{}", std::process::id()));
        let mut file = File::create_new(&path).unwrap();
        file.write_all(b"abc").unwrap();
        let planned = Source::plan(file.try_clone().unwrap(), None).unwrap();
        file.set_modified(std::time::UNIX_EPOCH).unwrap();
        let result = planned.transfer(ATTEMPT, |_| Ok(()), || fs::symlink_metadata(&path));
        fs::remove_file(path).unwrap();
        assert!(matches!(result, Err(Error::Changed)));
    }

    #[test]
    fn stable_source_confirms_the_planned_manifest_only_after_serving() {
        use crate::recovery::checkpoint::batch::Request;
        let path = std::env::temp_dir().join(format!("lucifer-stable-{}", std::process::id()));
        let mut file = File::create_new(&path).unwrap();
        file.write_all(b"abc").unwrap();
        let planned = Source::plan(file, None).unwrap();
        let id = Manifest::parse(planned.canonical(), None).unwrap().id();
        let result = planned.transfer(
            ATTEMPT,
            |sender| {
                assert_eq!(
                    sender.serve(Request {
                        attempt: ATTEMPT,
                        number: 1,
                        index: 0
                    })?,
                    b"abc"
                );
                Ok(())
            },
            || fs::symlink_metadata(&path),
        );
        fs::remove_file(path).unwrap();
        let confirmation = result.unwrap();
        assert_eq!(confirmation.manifest_id, id);
        assert!(confirmation.attempt == ATTEMPT);
    }

    #[test]
    fn identical_replacement_and_symlink_block_confirmation() {
        let dir = std::env::temp_dir().join(format!("lucifer-source-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("source");
        let other = dir.join("other");
        fs::write(&path, b"abc").unwrap();
        fs::write(&other, b"abc").unwrap();
        let source = File::open(&path).unwrap();
        let planned = Source::plan(source, None).unwrap();
        fs::rename(&other, &path).unwrap();
        let result = planned.transfer(ATTEMPT, |_| Ok(()), || fs::symlink_metadata(&path));
        assert!(matches!(result, Err(Error::Changed)));

        let planned = Source::plan(File::open(&path).unwrap(), None).unwrap();
        symlink(&path, &other).unwrap();
        let result = planned.transfer(ATTEMPT, |_| Ok(()), || fs::symlink_metadata(&other));
        assert!(matches!(result, Err(Error::Changed)));
        fs::remove_file(other).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn changed_handle_blocks_confirmation_even_with_old_lookup_metadata() {
        let path = std::env::temp_dir().join(format!("lucifer-length-{}", std::process::id()));
        let mut file = File::create_new(&path).unwrap();
        file.write_all(b"abc").unwrap();
        let before = file.metadata().unwrap();
        let planned = Source::plan(file.try_clone().unwrap(), None).unwrap();
        file.set_len(2).unwrap();
        let result = planned.transfer(ATTEMPT, |_| Ok(()), || Ok(before));
        fs::remove_file(path).unwrap();
        assert!(matches!(result, Err(Error::Changed)));
    }

    #[test]
    fn truncation_after_serving_blocks_confirmation_before_lookup() -> io::Result<()> {
        use crate::recovery::checkpoint::batch::Request;

        let path =
            std::env::temp_dir().join(format!("lucifer-served-{:032x}", crate::linux::nonce()?));
        let mut file = File::create_new(&path)?;
        file.write_all(b"abc")?;
        let planned = Source::plan(file.try_clone()?, None).unwrap();
        let result = planned.transfer(
            ATTEMPT,
            |sender| {
                let request = Request {
                    attempt: ATTEMPT,
                    number: 1,
                    index: 0,
                };
                assert_eq!(sender.serve(request)?, b"abc");
                file.set_len(2).unwrap();
                Ok(())
            },
            || panic!("a changed handle must stop confirmation before lookup"),
        );
        fs::remove_file(path)?;
        assert!(matches!(result, Err(Error::Changed)));
        Ok(())
    }

    #[test]
    fn final_lookup_distinguishes_missing_source_from_io_failures() -> io::Result<()> {
        let path =
            std::env::temp_dir().join(format!("lucifer-final-lookup-{}", std::process::id()));
        let mut file = File::create_new(&path)?;
        file.write_all(b"abc")?;
        for errno in [libc::ENOENT, libc::EACCES, libc::EIO] {
            let planned = Source::plan(file.try_clone()?, None).unwrap();
            // Inject only the final lookup failure so the open file stamp stays stable.
            let mut looked_up = false;
            let result = planned.transfer(
                ATTEMPT,
                |_| Ok(()),
                || {
                    looked_up = true;
                    Err(io::Error::from_raw_os_error(errno))
                },
            );
            assert!(looked_up);
            if errno == libc::ENOENT {
                assert!(matches!(result, Err(Error::Changed)));
            } else {
                assert!(matches!(result, Err(Error::Io(e)) if e.raw_os_error() == Some(errno)));
            }
        }
        fs::remove_file(path)
    }
}
