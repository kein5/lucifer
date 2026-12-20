use super::{
    Attempt, Digest, Error, File, Manifest, Sender, Source, SourceConfirmation, Stamp, plan,
};
use crate::{layout::Layout, linux::lookup, recovery::checkpoint::confirmation};
use std::{
    ffi::{CString, OsStr},
    fs::Metadata,
    io::{self, Read, Write},
    os::unix::ffi::OsStrExt,
    path::Path,
};

#[derive(Debug)]
pub enum StdioError {
    /// Transfer or source revalidation failed before `CONF` was sent.
    Source(Error),
    /// The receiver may have published. Query it before retrying.
    OutcomeUnknown(io::Error),
}

enum Anchor<'a> {
    Borrowed(&'a File),
    Owned(File),
}

impl Anchor<'_> {
    fn file(&self) -> &File {
        match self {
            Self::Borrowed(root) => root,
            Self::Owned(root) => root,
        }
    }
}

/// Retain the authorized root and relative name through final revalidation.
pub struct RootedSource<'a> {
    root: Anchor<'a>,
    path: CString,
    source: Source,
}

impl RootedSource<'static> {
    /// Resolve a local push from the working directory or filesystem root.
    /// The source must stay on the same mount as that directory.
    pub fn plan_local(path: &Path, expected: Option<&Digest>) -> Result<Self, Error> {
        let (root, name) = local_root(path)?;
        Self::resolve(Anchor::Owned(root), name, expected)
    }

    /// Check a local push source like [`Self::plan_local`] without reading it.
    /// Plan the source again when starting the transfer.
    pub fn inspect_local(path: &Path) -> Result<Layout, Error> {
        let (root, name) = local_root(path)?;
        Self::layout(&root, name)
    }
}

fn local_root(path: &Path) -> Result<(File, &[u8]), Error> {
    use std::os::unix::fs::OpenOptionsExt;

    let (anchor, name) = crate::linux::local_path(path).ok_or(Error::Unsupported)?;
    let root = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open(anchor)
        .map_err(Error::Io)?;
    Ok((root, name))
}

impl<'a> RootedSource<'a> {
    /// The caller checks root ownership, permissions and portable name policy.
    pub fn plan(
        root: &'a File,
        name: impl AsRef<OsStr>,
        expected: Option<&Digest>,
    ) -> Result<Self, Error> {
        Self::resolve(
            Anchor::Borrowed(root),
            Self::remote_name(name.as_ref())?,
            expected,
        )
    }

    pub(crate) fn inspect(root: &File, name: &str) -> Result<Layout, Error> {
        Self::layout(root, Self::remote_name(OsStr::new(name))?)
    }

    fn layout(root: &File, name: &[u8]) -> Result<Layout, Error> {
        let (_, _, meta) = Self::open(root, name)?;
        Layout::new(meta.len()).ok_or(Error::Unsupported)
    }

    fn remote_name(name: &OsStr) -> Result<&[u8], Error> {
        let name = name.as_bytes();
        if name
            .split(|&byte| byte == b'/')
            .any(|part| matches!(part, b"" | b"." | b".."))
        {
            return Err(Error::Unsupported);
        }
        Ok(name)
    }

    fn open(root: &File, name: &[u8]) -> Result<(CString, File, Metadata), Error> {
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
        Ok((path, file, meta))
    }

    fn resolve(anchor: Anchor<'a>, name: &[u8], expected: Option<&Digest>) -> Result<Self, Error> {
        let (path, file, meta) = Self::open(anchor.file(), name)?;
        let source = Source::plan(file, expected)?;
        source.before.check(&meta)?;
        Ok(Self {
            root: anchor,
            path,
            source,
        })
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
            lookup(self.root.file(), &self.path, libc::O_PATH)?.metadata()
        })
    }

    fn manifest(&self) -> Result<Manifest<'_>, StdioError> {
        Manifest::parse(self.canonical(), None)
            .map_err(|e| StdioError::Source(Error::Plan(plan::Error::Manifest(e))))
    }

    /// Send the manifest and start permission before serving push requests.
    /// The caller must authenticate the binding and sync the P-05 request,
    /// binding, manifest and start record before calling this method.
    pub fn serve_push_over_stdio<I: Read, O: Write>(
        self,
        attempt: Attempt,
        manifest_number: u64,
        start_number: u64,
        completion_number: u64,
        input: &mut I,
        output: &mut O,
    ) -> Result<(), StdioError> {
        self.serve_over_stdio(
            attempt,
            manifest_number,
            Some(start_number),
            completion_number,
            input,
            output,
        )
    }

    /// Send the planned manifest before waiting for the pull receiver's first request.
    pub fn serve_pull_over_stdio<I: Read, O: Write>(
        self,
        attempt: Attempt,
        manifest_number: u64,
        completion_number: u64,
        input: &mut I,
        output: &mut O,
    ) -> Result<(), StdioError> {
        self.serve_over_stdio(
            attempt,
            manifest_number,
            None,
            completion_number,
            input,
            output,
        )
    }

    fn serve_over_stdio<I: Read, O: Write>(
        self,
        attempt: Attempt,
        manifest_number: u64,
        start_number: Option<u64>,
        completion_number: u64,
        input: &mut I,
        output: &mut O,
    ) -> Result<(), StdioError> {
        if manifest_number == completion_number
            || start_number == Some(manifest_number)
            || start_number == Some(completion_number)
        {
            return Err(StdioError::Source(Error::Io(
                io::ErrorKind::InvalidInput.into(),
            )));
        }
        let manifest = self.manifest()?;
        let transport = |e| StdioError::Source(Error::Send(crate::sender::Error::Transport(e)));
        crate::manifest::wire::write(output, attempt, manifest_number, &manifest)
            .map_err(transport)?;
        if let Some(number) = start_number {
            confirmation::write_start(output, attempt, number, manifest.id()).map_err(transport)?;
        }
        let digest = *manifest.file_digest();
        self.serve_chunks(attempt, completion_number, digest, input, output)
    }

    /// Serve chunk requests until a matching end frame arrives.
    /// Send `CONF` after final revalidation, then
    /// require `DONE` for the planned file digest.
    pub fn transfer_over_stdio<I: Read, O: Write>(
        self,
        attempt: Attempt,
        number: u64,
        input: &mut I,
        output: &mut O,
    ) -> Result<(), StdioError> {
        let digest = *self.manifest()?.file_digest();
        self.serve_chunks(attempt, number, digest, input, output)
    }

    fn serve_chunks<I: Read, O: Write>(
        self,
        attempt: Attempt,
        number: u64,
        digest: Digest,
        input: &mut I,
        output: &mut O,
    ) -> Result<(), StdioError> {
        let confirmed = self
            .transfer(attempt, |sender| {
                crate::chunk::serve_all(&mut *input, &mut *output, sender)
            })
            .map_err(StdioError::Source)?;
        confirmation::write(output, number, confirmed).map_err(StdioError::OutcomeUnknown)?;
        confirmation::read_completion(input, attempt, number, digest)
            .map_err(StdioError::OutcomeUnknown)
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
    fn local_push_rechecks_the_native_path_from_the_working_directory() -> io::Result<()> {
        let dir = std::path::PathBuf::from(format!("./lucifer-push-{}", std::process::id()));
        let path = dir.join("sub").join(OsStr::from_bytes(b"data-\xff"));
        struct Cleanup<'a>(&'a Path);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(self.0);
            }
        }
        fs::create_dir(&dir)?;
        let _cleanup = Cleanup(&dir);
        fs::create_dir(dir.join("sub"))?;
        fs::write(&path, b"abc")?;
        let expected = blake3::hash(b"abc");
        let plan = || RootedSource::plan_local(&path, Some(expected.as_bytes())).unwrap();
        plan()
            .transfer(Attempt { job: 1, nonce: 1 }, |_| Ok(()))
            .unwrap();
        let planned = plan();
        fs::rename(dir.join("sub"), dir.join("moved"))?;
        fs::create_dir(dir.join("sub"))?;
        fs::write(&path, b"abc")?;
        let result = planned.transfer(Attempt { job: 1, nonce: 2 }, |_| Ok(()));
        assert!(matches!(result, Err(Error::Changed)), "{:?}", result.err());
        Ok(())
    }

    #[test]
    fn local_push_rejects_ambiguous_and_internal_paths() {
        for path in [
            "",
            "a/../b",
            "a//b",
            "a/.",
            "a/",
            "/.lucifer/jobs",
            "//file",
        ] {
            assert!(
                matches!(
                    RootedSource::plan_local(Path::new(path), None),
                    Err(Error::Unsupported)
                ),
                "{path}"
            );
        }
        let path = Path::new(OsStr::from_bytes(b"./.lucifer-partial-\xff"));
        assert!(matches!(
            RootedSource::plan_local(path, None),
            Err(Error::Unsupported)
        ));
    }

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
        let local = OsStr::from_bytes(b"data\xff");
        fs::write(dir.join(local), b"raw")?;
        let raw = RootedSource::plan(&root, local, Some(blake3::hash(b"raw").as_bytes()));
        let matching = RootedSource::plan(&root, "data", Some(blake3::hash(b"abc").as_bytes()));
        let conflicting = RootedSource::plan(&root, "data", Some(blake3::hash(b"abd").as_bytes()));
        fs::remove_dir_all(dir)?;
        raw.unwrap();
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
        assert!(matches!(
            RootedSource::plan_local(Path::new("/proc/version"), None),
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::CrossesDevices
        ));
    }

    #[test]
    fn missing_parent_allows_serving_from_handle_but_blocks_confirmation() -> std::io::Result<()> {
        use crate::{chunk, layout::Layout, recovery::checkpoint::batch::Request};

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
        let mut input = Vec::new();
        chunk::request(&mut input, request)?;
        chunk::finish(&mut input, attempt, 1)?;
        let mut output = Vec::new();
        let result = planned.transfer_over_stdio(attempt, 2, &mut &input[..], &mut output);
        fs::remove_dir_all(dir)?;
        let mut replies = &output[..];
        assert_eq!(
            chunk::read_reply(&mut replies, request, Layout::new(3).unwrap())?,
            b"abc"
        );
        assert!(replies.is_empty());
        assert!(matches!(result, Err(StdioError::Source(Error::Changed))));
        Ok(())
    }

    #[test]
    fn failed_pull_manifest_flush_stops_before_reading_requests() -> io::Result<()> {
        let root = File::open(".")?;
        let source = RootedSource::plan(&root, "Cargo.toml", None).unwrap();
        let mut input = &b"unread"[..];
        let mut output = io::BufWriter::new(&mut [][..]);
        let result = source.serve_pull_over_stdio(
            Attempt { job: 1, nonce: 2 },
            2,
            3,
            &mut input,
            &mut output,
        );
        assert_eq!(input, b"unread");
        assert!(matches!(
            result,
            Err(StdioError::Source(Error::Send(crate::sender::Error::Transport(e))))
                if e.kind() == io::ErrorKind::WriteZero
        ));
        Ok(())
    }

    #[test]
    fn pull_rejects_reused_control_numbers_before_sending_the_manifest() -> io::Result<()> {
        let root = File::open(".")?;
        let source = RootedSource::plan(&root, "Cargo.toml", None).unwrap();
        let mut output = Vec::new();
        let result = source.serve_pull_over_stdio(
            Attempt { job: 1, nonce: 2 },
            2,
            2,
            &mut io::empty(),
            &mut output,
        );
        assert!(matches!(
            result,
            Err(StdioError::Source(Error::Io(e))) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn push_sends_permission_for_the_announced_manifest_before_chunks() -> io::Result<()> {
        use crate::{chunk, manifest::wire, recovery::checkpoint::batch::Request};

        let root = File::open(".")?;
        let source = RootedSource::plan(&root, "Cargo.toml", None).unwrap();
        let attempt = Attempt { job: 1, nonce: 2 };
        let request = Request {
            attempt,
            number: 1,
            index: 0,
        };
        let mut input = Vec::new();
        chunk::request(&mut input, request)?;
        chunk::finish(&mut input, attempt, 1)?;
        let mut output = Vec::new();
        let result = source.serve_push_over_stdio(attempt, 2, 3, 4, &mut &input[..], &mut output);
        let mut replies = &output[..];
        let canonical = wire::read(&mut replies, attempt, 2, None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        confirmation::read_start(&mut replies, attempt, 3, manifest.id())?;
        assert_eq!(
            chunk::read_reply(&mut replies, request, manifest.layout())?,
            include_bytes!("../../../Cargo.toml")
        );
        confirmation::read(&mut replies, attempt, 4, manifest.id())?;
        assert!(replies.is_empty());
        assert!(
            matches!(result, Err(StdioError::OutcomeUnknown(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
        Ok(())
    }

    #[test]
    fn push_rejects_reused_control_numbers_before_sending_the_manifest() -> io::Result<()> {
        let root = File::open(".")?;
        for (manifest, start, completion) in [(2, 2, 3), (2, 3, 2), (2, 3, 3)] {
            let source = RootedSource::plan(&root, "Cargo.toml", None).unwrap();
            let mut output = Vec::new();
            let result = source.serve_push_over_stdio(
                Attempt { job: 1, nonce: 2 },
                manifest,
                start,
                completion,
                &mut io::empty(),
                &mut output,
            );
            assert!(matches!(
                result,
                Err(StdioError::Source(Error::Io(e))) if e.kind() == io::ErrorKind::InvalidInput
            ));
            assert!(output.is_empty());
        }
        Ok(())
    }

    #[test]
    fn missing_end_frame_blocks_confirmation() -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-no-end-{}", std::process::id()));
        fs::create_dir(&dir)?;
        fs::write(dir.join("data"), b"abc")?;
        let root = File::open(&dir)?;
        let planned = RootedSource::plan(&root, "data", None).unwrap();
        let mut output = Vec::new();
        let result = planned.transfer_over_stdio(
            Attempt { job: 1, nonce: 2 },
            3,
            &mut std::io::empty(),
            &mut output,
        );
        fs::remove_dir_all(dir)?;
        assert!(
            matches!(
                &result,
                Err(StdioError::Source(Error::Send(crate::sender::Error::Transport(e))))
                    if e.kind() == std::io::ErrorKind::UnexpectedEof
            ),
            "{result:?}"
        );
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn stdio_confirmation_requires_the_matching_completion() -> std::io::Result<()> {
        use crate::{chunk, layout::Layout, recovery::checkpoint::batch::Request};

        let dir = std::env::temp_dir().join(format!("lucifer-stdio-{}", std::process::id()));
        fs::create_dir(&dir)?;
        fs::write(dir.join("data"), b"abc")?;
        let root = File::open(&dir)?;
        let attempt = Attempt { job: 1, nonce: 2 };
        let frame = |tag: &[u8; 4], digest: &[u8]| {
            let mut frame = 76u32.to_be_bytes().to_vec();
            frame.extend(1u128.to_be_bytes());
            frame.extend(2u128.to_be_bytes());
            frame.extend(3u64.to_be_bytes());
            frame.extend(tag);
            frame.extend(digest);
            frame
        };
        let request = Request {
            attempt,
            number: 1,
            index: 0,
        };
        let mut requests = Vec::new();
        chunk::request(&mut requests, request)?;
        chunk::finish(&mut requests, attempt, 1)?;
        let done = frame(b"DONE", blake3::hash(b"abc").as_bytes());
        let mut results = Vec::new();
        for completion in [done.as_slice(), &[]] {
            let planned = RootedSource::plan(&root, "data", None).unwrap();
            let id = crate::manifest::Manifest::parse(planned.canonical(), None)
                .unwrap()
                .id();
            let input = [&requests[..], completion].concat();
            let mut output = Vec::new();
            let result = planned.transfer_over_stdio(attempt, 3, &mut &input[..], &mut output);
            let mut replies = &output[..];
            assert_eq!(
                chunk::read_reply(&mut replies, request, Layout::new(3).unwrap())?,
                b"abc"
            );
            assert_eq!(replies, frame(b"CONF", &id));
            results.push(result);
        }
        fs::remove_dir_all(dir)?;
        assert!(matches!(results[0], Ok(())));
        assert!(matches!(
            &results[1],
            Err(StdioError::OutcomeUnknown(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        Ok(())
    }
}
