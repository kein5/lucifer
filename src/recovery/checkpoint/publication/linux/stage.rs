use super::super::{PARTIAL_PREFIX as PREFIX, is_staging_name};
use super::{Binding, Coordinator, Journal, LinuxStore, Manifest, component, recovery};
use std::{
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, PermissionsExt},
    },
};

pub(super) fn nonce() -> io::Result<u128> {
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

fn create_stage(parent: &File, nonce: u128) -> io::Result<(String, File)> {
    let name = format!("{PREFIX}{nonce:032x}");
    let path = partial_name(&name)?;
    Ok((name, create_private(parent, &path)?))
}

pub(super) fn create_private(parent: &File, path: &std::ffi::CStr) -> io::Result<File> {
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

pub(super) fn validate_private(meta: &std::fs::Metadata) -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    let owner = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.uid() != owner || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o600
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub(super) fn partial_name(name: &str) -> io::Result<std::ffi::CString> {
    let suffix = name
        .strip_prefix(PREFIX)
        .ok_or(io::ErrorKind::InvalidInput)?;
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    component(name)
}

pub(super) fn destination_name(name: &str) -> io::Result<std::ffi::CString> {
    if is_staging_name(name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    component(name)
}

impl<J: Journal> LinuxStore<J> {
    /// Hold the destination lock from before staging through store drop.
    /// Start with all chunks missing and the fresh authenticated attempt nonce.
    /// Supply the authenticated request, manifest and estimated additional metadata bytes.
    /// Check free space and the effective user quota where supported. Later writes can still fail.
    /// The initializer receives the exclusive journal file, stage name and
    /// stage handle. Write the initial binding and flush any buffered output
    /// before returning. Creation syncs the file and its directory.
    /// Leave the private file intact on any failure for later reconciliation.
    pub fn create(
        parent: File,
        request: &Binding<'_>,
        manifest: &Manifest<'_>,
        attempt_nonce: u128,
        metadata_bytes: u64,
        initialize: impl FnOnce(File, &str, &File) -> io::Result<J>,
    ) -> io::Result<Coordinator<Self>> {
        let store = Self::create_checked(
            parent,
            request,
            manifest,
            metadata_bytes,
            super::quota::query,
            initialize,
        )?;
        let map =
            recovery::Bitmap::new(manifest.layout().count(), request.job, request.manifest_id);
        Ok(Coordinator::new(store, map, 0, attempt_nonce))
    }

    pub(super) fn create_checked(
        parent: File,
        request: &Binding<'_>,
        manifest: &Manifest<'_>,
        metadata_bytes: u64,
        quota: impl FnOnce(&File, u128) -> io::Result<()>,
        initialize: impl FnOnce(File, &str, &File) -> io::Result<J>,
    ) -> io::Result<Self> {
        request
            .validate_manifest(manifest)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let destination = destination_name(request.final_name)?;
        let namespace = super::namespace::open(&parent)?;
        let lock = super::namespace::lock(&namespace, &destination)?;
        // Reject known conflicts before staging. Publication still uses RENAME_NOREPLACE.
        super::require_absent(&parent, &destination)?;
        let entry = super::journal_name(request.job)?;
        // Avoid an orphan stage on ordinary retries. Exclusive creation below
        // still handles a concurrent claim under another destination lock.
        super::require_absent(&namespace, &entry)?;
        let layout = manifest.layout();
        super::capacity::check(parent.as_raw_fd(), layout, metadata_bytes)?;
        quota(
            &parent,
            u128::from(layout.size()) + u128::from(metadata_bytes),
        )
        .or_else(super::quota::allow_unavailable)?;
        let (name, stage) = create_stage(&parent, nonce()?)?;
        stage.sync_all()?;
        parent.sync_all()?;
        let file = create_private(&namespace, &entry)?;
        let journal = initialize(file.try_clone()?, &name, &stage)?;
        file.sync_all()?;
        namespace.sync_all()?;
        super::check_named_private(&namespace, &entry, &file)?;
        if journal.binding() != *request || journal.stage_name() != name {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Self::from_locked_stage(
            parent,
            stage,
            component(&name)?,
            destination,
            journal,
            super::JournalEntry { name: entry, file },
            lock,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Log, create_fixture};
    use super::*;
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, symlink},
    };

    #[test]
    fn partial_names_require_exactly_32_lowercase_hex_digits() {
        let digits = "0123456789abcdef".repeat(2);
        let name = format!("{PREFIX}{digits}");
        assert_eq!(partial_name(&name).unwrap().to_bytes(), name.as_bytes());
        for invalid in [
            digits[..31].to_owned(),
            format!("{digits}0"),
            digits.to_uppercase(),
            digits.replace('f', "g"),
        ] {
            assert_eq!(
                partial_name(&format!("{PREFIX}{invalid}"))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput,
                "{invalid}"
            );
        }
    }

    #[test]
    fn replaced_lock_during_initialization_blocks_writes_and_preserves_work() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-lock-swap-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let state = dir.join(".lucifer");
        let saved = state.join("saved-lock");
        let mut rival = None;
        let mut partial = None;
        let result = create_fixture(
            File::open(&dir)?,
            "final",
            7,
            b"x",
            4096,
            |_, _| Ok(()),
            |mut journal, name, stage| {
                journal.write_all(b"record")?;
                partial = Some(dir.join(name));
                let lock = fs::read_dir(&state)?
                    .filter_map(Result::ok)
                    .find(|e| e.file_name().as_encoded_bytes().starts_with(b"lock-"))
                    .unwrap();
                fs::rename(lock.path(), &saved)?;
                let namespace = File::open(&state)?;
                rival = Some(super::super::namespace::lock(&namespace, c"final")?);
                assert_ne!(
                    fs::metadata(lock.path())?.ino(),
                    fs::metadata(&saved)?.ino()
                );
                Log::recorded(stage)
            },
        );
        let error = result.err().map(|e| e.kind());
        assert!(rival.is_some());
        assert_eq!(fs::read(partial.unwrap())?, b"");
        assert_eq!(
            fs::read(state.join("job-00000000000000000000000000000007"))?,
            b"record"
        );
        assert!(!dir.join("final").try_exists()?);
        drop(rival);
        fs::remove_dir_all(dir)?;
        assert_eq!(error, Some(io::ErrorKind::InvalidData));
        Ok(())
    }

    #[test]
    fn journal_replacement_during_initialization_preserves_both_files_and_stage() -> io::Result<()>
    {
        let dir = std::env::temp_dir().join(format!("lucifer-journal-swap-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let saved = dir.join(".lucifer/saved");
        let mut inodes = None;
        let result = create_fixture(
            File::open(&dir)?,
            "final",
            7,
            b"x",
            4096,
            |_, _| Ok(()),
            |mut file, name, stage| {
                file.write_all(b"original")?;
                fs::rename(&entry, &saved)?;
                let mut replacement = File::create_new(&entry)?;
                replacement.set_permissions(fs::Permissions::from_mode(0o600))?;
                inodes = Some((
                    dir.join(name),
                    stage.metadata()?.ino(),
                    file.metadata()?.ino(),
                    replacement.metadata()?.ino(),
                ));
                replacement.write_all(b"replaced")?;
                Log::recorded(stage)
            },
        );
        let (path, inode, original, replacement) = inodes.unwrap();
        assert_ne!(original, replacement);
        assert_eq!(fs::metadata(&saved)?.ino(), original);
        assert_eq!(fs::metadata(&entry)?.ino(), replacement);
        let error = result.err().map(|e| e.kind());
        assert_eq!(fs::metadata(&path)?.ino(), inode);
        assert_eq!(fs::read(path)?, b"");
        assert_eq!(fs::read(saved)?, b"original");
        assert_eq!(fs::read(entry)?, b"replaced");
        assert!(!dir.join("final").try_exists()?);
        fs::remove_dir_all(dir)?;
        assert_eq!(error, Some(io::ErrorKind::InvalidData));
        Ok(())
    }

    #[test]
    fn destination_created_during_initialization_blocks_writes_and_preserves_work() -> io::Result<()>
    {
        let dir =
            std::env::temp_dir().join(format!("lucifer-init-conflict-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let destination = dir.join("final");
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let mut partial = None;
        let result = create_fixture(
            File::open(&dir)?,
            "final",
            7,
            b"x",
            4096,
            |_, _| Ok(()),
            |mut file, name, stage| {
                partial = Some((dir.join(name), stage.metadata()?.ino()));
                file.write_all(b"record")?;
                File::create_new(&destination)?.write_all(b"other")?;
                Log::recorded(stage)
            },
        );
        let error = result.err().map(|e| e.kind());
        let (path, inode) = partial.unwrap();
        assert_eq!(fs::metadata(&path)?.ino(), inode);
        assert_eq!(fs::read(path)?, b"");
        assert_eq!(fs::read(entry)?, b"record");
        assert_eq!(fs::read(destination)?, b"other");
        fs::remove_dir_all(dir)?;
        assert_eq!(error, Some(io::ErrorKind::AlreadyExists));
        Ok(())
    }

    #[test]
    fn occupied_destination_prevents_stage_and_journal_creation() -> io::Result<()> {
        for case in ["file", "dangling", "directory"] {
            let dir =
                std::env::temp_dir().join(format!("lucifer-create-{case}-{}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let dest = dir.join("final");
            match case {
                "file" => fs::write(&dest, b"keep")?,
                "dangling" => symlink("missing", &dest)?,
                _ => fs::create_dir(&dest)?,
            }
            let inode = fs::symlink_metadata(&dest)?.ino();
            let result = create_fixture(
                File::open(&dir)?,
                "final",
                7,
                b"x",
                4096,
                |_, _| panic!("{case}: queried quota for an occupied destination"),
                |_, _, _| panic!("{case}: initialized a journal"),
            );
            let error = result.err().map(|e| e.kind());
            assert_eq!(fs::symlink_metadata(&dest)?.ino(), inode);
            match case {
                "file" => assert_eq!(fs::read(&dest)?, b"keep"),
                "dangling" => assert_eq!(fs::read_link(&dest)?, std::path::Path::new("missing")),
                _ => assert_eq!(fs::read_dir(&dest)?.count(), 0),
            }
            let entries = fs::read_dir(&dir)?.count();
            let namespace = dir.join(".lucifer");
            assert_eq!(fs::read_dir(&namespace)?.count(), 1);
            // A retry must reuse the released lock and leave no new entries.
            drop(super::super::namespace::lock(
                &File::open(&namespace)?,
                c"final",
            )?);
            let state = fs::read_dir(&namespace)?.count();
            fs::remove_dir_all(dir)?;
            assert_eq!(
                (entries, state),
                (2, 1),
                "{case}: only final, .lucifer and its lock"
            );
            assert_eq!(error, Some(io::ErrorKind::AlreadyExists), "{case}");
        }
        Ok(())
    }

    #[test]
    fn journal_collisions_never_initialize_over_existing_evidence() {
        let dir =
            std::env::temp_dir().join(format!("lucifer-job-collision-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let root = File::open(&dir).unwrap();
        let state = dir.join(".lucifer");
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        let entry = state.join("job-00000000000000000000000000000007");
        let target = state.join("other");
        fs::write(&entry, b"keep").unwrap();
        let create = || {
            create_fixture(
                root.try_clone().unwrap(),
                "final",
                7,
                b"x",
                4096,
                |_, _| Ok(()),
                |_, _, stage| Log::recorded(stage),
            )
            .err()
            .map(|e| e.kind())
        };
        let existing = create();
        fs::rename(&entry, &target).unwrap();
        symlink("other", &entry).unwrap();
        let link = create();
        let entries = fs::read_dir(&dir).unwrap().count();
        assert!(entry.is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert!(!dir.join("final").exists());
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(entries, 1); // Only the state directory remains.
        assert_eq!(existing, Some(io::ErrorKind::AlreadyExists));
        assert_eq!(link, Some(io::ErrorKind::AlreadyExists));
    }

    #[test]
    fn journal_claimed_after_lookup_is_never_reopened_for_initialization() {
        let dir = std::env::temp_dir().join(format!("lucifer-job-race-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let result = create_fixture(
            File::open(&dir).unwrap(),
            "final",
            7,
            b"x",
            4096,
            // Another destination claims the same job between lookup and creation.
            |_, _| File::create_new(&entry)?.write_all(b"keep"),
            |_, _, _| panic!("initialized an existing journal"),
        );
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::AlreadyExists));
        assert_eq!(fs::read(entry).unwrap(), b"keep");
        assert!(!dir.join("final").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn separate_jobs_keep_private_journals_and_failed_initialization_preserves_both_files() {
        let dir = std::env::temp_dir().join(format!("lucifer-job-files-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        for job in [7u128, 7 | (1 << 127)] {
            let path = dir.join(".lucifer").join(format!("job-{job:032x}"));
            let mut partial = None;
            let result = create_fixture(
                File::open(&dir).unwrap(),
                "final",
                job,
                b"x",
                4096,
                |_, _| Ok(()),
                |mut journal, name, stage| {
                    partial = Some(dir.join(name));
                    let meta = journal.metadata()?;
                    assert_eq!(meta.mode() & 0o7777, 0o600);
                    assert_eq!(meta.nlink(), 1);
                    assert_eq!(meta.ino(), fs::metadata(&path)?.ino());
                    journal.write_all(&job.to_be_bytes())?;
                    if job == 7 {
                        return Err(io::ErrorKind::StorageFull.into());
                    }
                    Log::recorded(stage)
                },
            );
            if job == 7 {
                assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::StorageFull));
            } else {
                drop(result.unwrap());
            }
            assert!(partial.unwrap().is_file());
            assert_eq!(fs::read(path).unwrap(), job.to_be_bytes());
        }
        assert!(!dir.join("final").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn insufficient_capacity_preserves_existing_work_and_skips_initialization() {
        let dir = std::env::temp_dir().join(format!("lucifer-capacity-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let old = dir.join(format!("{PREFIX}old"));
        fs::write(&old, b"keep").unwrap();
        let mut initialized = false;
        let result = create_fixture(
            File::open(&dir).unwrap(),
            "final",
            1,
            b"x",
            u64::MAX,
            |_, _| Ok(()),
            |_, _, _| {
                initialized = true;
                Ok(Log::default())
            },
        );
        let entries = fs::read_dir(&dir).unwrap().count();
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::StorageFull));
        assert!(!initialized);
        assert_eq!(entries, 2); // prior work and the private lock namespace
        // A failed capacity check must release the destination for a smaller retry.
        let retry = create_small(File::open(&dir).unwrap(), "final", |_, _, file| {
            Log::recorded(file)
        })
        .unwrap();
        retry.check_stage().unwrap();
        assert_eq!(fs::read(old).unwrap(), b"keep");
        drop(retry);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn quota_errors_stop_before_staging_and_preserve_prior_work() {
        let dir = std::env::temp_dir().join(format!("lucifer-quota-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let old = dir.join(format!("{PREFIX}old"));
        fs::write(&old, b"keep").unwrap();
        let errors = [libc::EDQUOT, libc::EIO, libc::EPERM].map(|code| {
            let result = create_fixture(
                File::open(&dir).unwrap(),
                "final",
                code as u128,
                b"x",
                4096,
                |_, bytes| {
                    assert_eq!(bytes, 4097);
                    Err(io::Error::from_raw_os_error(code))
                },
                |_, _, file| Log::recorded(file),
            );
            result.err().and_then(|e| e.raw_os_error())
        });
        let entries = fs::read_dir(&dir).unwrap().count();
        assert_eq!(fs::read(old).unwrap(), b"keep");
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(
            errors,
            [Some(libc::EDQUOT), Some(libc::EIO), Some(libc::EPERM)]
        );
        assert_eq!(entries, 2);
    }

    #[test]
    fn absent_or_unsupported_user_quota_allows_staging() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-no-quota-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        for code in [libc::ESRCH, libc::ENOSYS, libc::EOPNOTSUPP] {
            let result = create_fixture(
                File::open(&dir)?,
                "final",
                code as u128,
                b"x",
                4096,
                |_, _| Err(io::Error::from_raw_os_error(code)),
                |_, _, file| Log::recorded(file),
            )?;
            result.check_locked_files()?;
        }
        fs::remove_dir_all(dir)
    }

    #[test]
    fn public_create_checks_quota_before_the_first_checkpoint() {
        let dir = std::env::temp_dir().join(format!("lucifer-quota-probe-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let parent = File::open(&dir).unwrap();
        let probe = super::super::quota::query(&parent, 4097)
            .or_else(super::super::quota::allow_unavailable);
        let encoded =
            crate::plan::plan(&mut &b"x"[..], crate::layout::Layout::new(1).unwrap(), None)
                .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let request = super::super::tests::fixture_binding(&manifest);
        let attempt = crate::recovery::checkpoint::batch::Attempt {
            job: request.job,
            nonce: 9,
        };
        let result = LinuxStore::create(
            parent,
            &request,
            &manifest,
            attempt.nonce,
            4096,
            |_, name, file| {
                let mut log = Log::recorded(file)?;
                log.name = name.to_owned();
                log.saved = Some(request);
                Ok(log)
            },
        );
        let entries = fs::read_dir(&dir).unwrap().count();
        match probe {
            Err(e) => {
                assert_eq!(result.err().unwrap().kind(), e.kind());
                assert_eq!(entries, 1);
            }
            Ok(()) => {
                let mut receiver = result.unwrap();
                let mut batch = receiver.batch(&manifest).unwrap();
                let chunk = batch.request(attempt, 0).unwrap();
                batch.receive(chunk, b"x").unwrap();
                let ack = batch.finish().unwrap();
                assert_eq!(ack.generation(), 1);
                assert!(ack.attempt() == attempt);
                assert_eq!(ack.indices(), &[0]);
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    fn create_small(
        parent: File,
        name: &'static str,
        initialize: impl FnOnce(File, &str, &File) -> io::Result<Log>,
    ) -> io::Result<LinuxStore<Log>> {
        create_fixture(
            parent,
            name,
            nonce()?,
            b"x",
            4096,
            |_, _| Ok(()),
            initialize,
        )
    }

    #[test]
    fn unsafe_parent_or_namespace_blocks_staging_without_repairs() {
        let dir = std::env::temp_dir().join(format!("lucifer-unsafe-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let root = File::open(&dir).unwrap();
        let state = dir.join(".lucifer");
        let rejected = || {
            let result = create_small(root.try_clone().unwrap(), "final", |_, _, file| {
                Log::recorded(file)
            });
            assert!(result.is_err());
            assert!(!fs::read_dir(&dir).unwrap().any(|e| {
                e.unwrap()
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(PREFIX.as_bytes())
            }));
        };
        root.set_permissions(fs::Permissions::from_mode(0o755))
            .unwrap();
        rejected();
        assert!(!state.exists());
        root.set_permissions(fs::Permissions::from_mode(0o700))
            .unwrap();
        fs::write(&state, b"keep").unwrap();
        rejected();
        assert_eq!(fs::read(&state).unwrap(), b"keep");
        fs::remove_file(&state).unwrap();
        symlink(".", &state).unwrap();
        rejected();
        assert!(state.is_symlink());
        fs::remove_file(&state).unwrap();
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o750)).unwrap();
        rejected();
        assert_eq!(fs::metadata(&state).unwrap().mode() & 0o777, 0o750);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_destinations_create_nothing_and_success_keeps_the_bound_stage() {
        let dir = std::env::temp_dir().join(format!("lucifer-stage-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let root = File::open(&dir).unwrap();
        for name in ["../final", "sub/file", ".LUCIFER", ".Lucifer-Partial-123"] {
            assert!(create_small(root.try_clone().unwrap(), name, |_, _, _| panic!()).is_err());
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let mut recorded_name = String::new();
        let store = create_small(root, "final", |_, name, file| {
            recorded_name = name.to_owned();
            Log::recorded(file)
        })
        .unwrap();
        assert_eq!(store.partial.to_bytes(), recorded_name.as_bytes());
        assert!(store.check_stage().unwrap() == store.journal.stage_identity().unwrap());
        assert!(!dir.join("final").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn initialization_cannot_redirect_the_recorded_stage() {
        let dir = std::env::temp_dir().join(format!("lucifer-redirect-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let original = dir.join("original");
        let mut partial = None;
        let result = create_small(File::open(&dir).unwrap(), "final", |_, name, file| {
            let path = dir.join(name);
            fs::rename(&path, &original)?;
            fs::write(&path, b"replacement")?;
            partial = Some(path);
            Log::recorded(file)
        });
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidData));
        assert_eq!(fs::read(partial.unwrap()).unwrap(), b"replacement");
        assert_eq!(fs::metadata(original).unwrap().len(), 0);
        assert!(!dir.join("final").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn collisions_preserve_files_links_and_targets() {
        let dir = std::env::temp_dir().join(format!("lucifer-collision-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let root = File::open(&dir).unwrap();
        let path = dir.join(".lucifer-partial-00000000000000000000000000000001");
        fs::write(&path, b"keep").unwrap();
        assert_eq!(
            create_stage(&root, 1).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        fs::rename(&path, dir.join("target")).unwrap();
        symlink("target", &path).unwrap();
        assert_eq!(
            create_stage(&root, 1).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(path.is_symlink());
        assert_eq!(fs::read(dir.join("target")).unwrap(), b"keep");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stages_are_private_distinct_and_preserved_on_failure() {
        let dir = std::env::temp_dir().join(format!("lucifer-private-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let root = File::open(&dir).unwrap();
        let mut stages = Vec::new();
        for _ in 0..2 {
            let result = create_small(root.try_clone().unwrap(), "final", |_, name, file| {
                let meta = file.metadata()?;
                assert_eq!(meta.mode() & 0o7777, 0o600);
                assert_eq!(meta.nlink(), 1);
                assert!(name.starts_with(".lucifer-partial-"));
                assert_eq!(meta.ino(), fs::metadata(dir.join(name))?.ino());
                stages.push((name.to_owned(), file.try_clone()?));
                Err(io::ErrorKind::StorageFull.into())
            });
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::StorageFull));
        }
        assert_ne!(stages[0].0, stages[1].0);
        for (name, original) in stages {
            let retained = fs::symlink_metadata(dir.join(name)).unwrap();
            assert!(retained.is_file());
            assert_eq!(retained.ino(), original.metadata().unwrap().ino());
            assert_eq!(retained.mode() & 0o7777, 0o600);
        }
        assert!(!dir.join("final").exists());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn destination_lock_precedes_staging_and_survives_initialization() {
        const CHILD: &str = "LUCIFER_TEST_LOCK_PARENT";
        if let Some(path) = std::env::var_os(CHILD) {
            let result = create_small(File::open(path).unwrap(), "FINAL", |_, _, file| {
                Log::recorded(file)
            });
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
            return;
        }
        let dir = std::env::temp_dir().join(format!("lucifer-lock-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let create = |name: &'static str| {
            create_small(File::open(&dir).unwrap(), name, |_, _, file| {
                Log::recorded(file)
            })
        };
        let first = create("final").unwrap();
        let blocked = matches!(create("final"), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("destination_lock_precedes_staging_and_survives_initialization")
            .env(CHILD, &dir)
            .status()
            .unwrap();
        assert!(status.success());
        let count = fs::read_dir(&dir).unwrap().count();
        let other = create("other").unwrap();
        drop(first);
        let retry = create("final").unwrap();
        drop((other, retry));
        fs::remove_dir_all(dir).unwrap();
        assert!(blocked);
        assert_eq!(count, 2);
    }
}
