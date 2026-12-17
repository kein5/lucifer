use super::{Attempt, Digest, Error, File, Sender, Source, SourceConfirmation, Stamp};
use crate::linux::lookup;
use std::ffi::CString;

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
    ) -> Result<SourceConfirmation, Error> {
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
                .unwrap()
                .manifest_id,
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
    fn planning_checks_the_expected_file_digest() -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-root-digest-{}", std::process::id()));
        fs::create_dir(&dir)?;
        fs::write(dir.join("data"), b"abc")?;
        let root = File::open(&dir)?;
        let matching = RootedSource::plan(&root, "data", Some(blake3::hash(b"abc").as_bytes()));
        let conflicting = RootedSource::plan(&root, "data", Some(blake3::hash(b"abd").as_bytes()));
        fs::remove_dir_all(dir)?;
        matching.unwrap();
        assert!(matches!(
            conflicting,
            Err(Error::Plan(crate::plan::Error::ExpectationMismatch))
        ));
        Ok(())
    }

    #[test]
    fn replacing_parent_with_identical_file_blocks_confirmation() -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        let dir = std::env::temp_dir().join(format!("lucifer-parent-{}", std::process::id()));
        fs::create_dir(&dir)?;
        fs::create_dir(dir.join("sub"))?;
        fs::write(dir.join("sub/data"), b"abc")?;
        let root = File::open(&dir)?;
        let planned = RootedSource::plan(&root, "sub/data", None).unwrap();

        // Moving the parent leaves the original file's stamp intact.
        fs::rename(dir.join("sub"), dir.join("moved"))?;
        fs::create_dir(dir.join("sub"))?;
        fs::write(dir.join("sub/data"), b"abc")?;
        let held = planned.source.file.metadata()?;
        planned.source.before.check(&held).unwrap();
        assert_eq!(held.ino(), fs::metadata(dir.join("moved/data"))?.ino());
        assert_ne!(held.ino(), fs::metadata(dir.join("sub/data"))?.ino());
        assert_eq!(
            fs::read(dir.join("sub/data"))?,
            fs::read(dir.join("moved/data"))?
        );

        let result = planned.transfer(Attempt { job: 1, nonce: 2 }, |_| Ok(()));
        fs::remove_dir_all(dir)?;
        assert!(matches!(result, Err(Error::Changed)));
        Ok(())
    }

    #[test]
    fn proc_mount_cannot_be_crossed_from_root() {
        let root = File::open("/").unwrap();
        let error = lookup(&root, c"proc/version", libc::O_PATH).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EXDEV));
    }

    #[test]
    fn missing_parent_allows_serving_from_handle_but_blocks_confirmation() -> std::io::Result<()> {
        use crate::recovery::checkpoint::batch::Request;

        let dir = std::env::temp_dir().join(format!("lucifer-missing-{}", std::process::id()));
        fs::create_dir(&dir)?;
        fs::create_dir(dir.join("sub"))?;
        fs::write(dir.join("sub/data"), b"abc")?;
        let root = File::open(&dir)?;
        let planned = RootedSource::plan(&root, "sub/data", None).unwrap();
        fs::rename(dir.join("sub"), dir.join("moved"))?;

        assert!(!dir.join("sub").try_exists()?);
        planned
            .source
            .before
            .check(&planned.source.file.metadata()?)
            .unwrap();

        let attempt = Attempt { job: 1, nonce: 2 };
        let request = Request {
            attempt,
            number: 1,
            index: 0,
        };
        let mut payload = Vec::new();
        let result = planned.transfer(attempt, |sender| {
            payload.extend_from_slice(sender.serve(request)?);
            Ok(())
        });
        fs::remove_dir_all(dir)?;
        assert_eq!(payload, b"abc");
        assert!(matches!(result, Err(Error::Changed)));
        Ok(())
    }
}
