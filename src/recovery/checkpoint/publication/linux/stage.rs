use super::{Binding, Journal, LinuxStore, Manifest, component};
use std::{
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, PermissionsExt},
    },
};

const PREFIX: &str = ".lucifer-partial-";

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
    let folded = name.to_ascii_lowercase();
    if folded == ".lucifer" || folded.starts_with(PREFIX) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    component(name)
}

impl<J: Journal> LinuxStore<J> {
    /// Hold the destination lock from before staging through store drop.
    /// Supply the authenticated request, manifest and estimated additional metadata bytes.
    /// This checks current filesystem space only. Later writes can still fail.
    /// The initializer receives the exclusive journal file, stage name and
    /// stage handle. Write the initial binding and flush any buffered output
    /// before returning. Creation syncs the file and its directory.
    /// Leave the private file intact on any failure for later reconciliation.
    pub fn create(
        parent: File,
        request: &Binding<'_>,
        manifest: &Manifest<'_>,
        metadata_bytes: u64,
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
        super::capacity::check(parent.as_raw_fd(), manifest.layout(), metadata_bytes)?;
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
    use super::super::tests::{Log, assert_entry_absent, create_fixture, load_fixture};
    use super::*;
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, symlink},
    };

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
        assert_entry_absent(&dir.join("final"));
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
        let mut partial = None;
        let result = create_fixture(
            File::open(&dir)?,
            "final",
            7,
            b"x",
            4096,
            |mut file, name, stage| {
                partial = Some((dir.join(name), stage.metadata()?.ino()));
                file.write_all(b"original")?;
                fs::rename(&entry, &saved)?;
                let mut replacement = File::create_new(&entry)?;
                replacement.set_permissions(fs::Permissions::from_mode(0o600))?;
                replacement.write_all(b"replaced")?;
                Log::recorded(stage)
            },
        );
        let error = result.err().map(|e| e.kind());
        let (path, inode) = partial.unwrap();
        assert_eq!(fs::metadata(&path)?.ino(), inode);
        assert_eq!(fs::read(path)?, b"");
        assert_eq!(fs::read(saved)?, b"original");
        assert_eq!(fs::read(entry)?, b"replaced");
        assert_entry_absent(&dir.join("final"));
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
            let mut initialized = false;
            let result = create_small(File::open(&dir)?, "final", |_, _, stage| {
                initialized = true;
                Log::recorded(stage)
            });
            let error = result.err().map(|e| e.kind());
            assert_eq!(fs::symlink_metadata(&dest)?.ino(), inode);
            match case {
                "file" => assert_eq!(fs::read(&dest)?, b"keep"),
                "dangling" => assert_eq!(fs::read_link(&dest)?, std::path::Path::new("missing")),
                _ => assert_eq!(fs::read_dir(&dest)?.count(), 0),
            }
            let entries = fs::read_dir(&dir)?.count();
            let state = fs::read_dir(dir.join(".lucifer"))?.count();
            fs::remove_dir_all(dir)?;
            assert_eq!(
                (entries, state),
                (2, 1),
                "{case}: only final, .lucifer and its lock"
            );
            assert!(!initialized);
            assert_eq!(error, Some(io::ErrorKind::AlreadyExists));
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
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o600)).unwrap();
        let inode = fs::symlink_metadata(&entry).unwrap().ino();
        let create = || {
            create_fixture(
                root.try_clone().unwrap(),
                "final",
                7,
                b"x",
                4096,
                |_, _, _| panic!("journal collision reached initialization"),
            )
            .err()
            .map(|e| e.kind())
        };
        let existing = create();
        assert_preserved_file(&entry, inode);
        assert_eq!(fs::read(&entry).unwrap(), b"keep");
        fs::rename(&entry, &target).unwrap();
        symlink("other", &entry).unwrap();
        let link_inode = fs::symlink_metadata(&entry).unwrap().ino();
        let reject_link = || {
            assert_eq!(create(), Some(io::ErrorKind::AlreadyExists));
            assert_eq!(fs::symlink_metadata(&entry).unwrap().ino(), link_inode);
            assert_eq!(
                fs::read_link(&entry).unwrap(),
                std::path::Path::new("other")
            );
            assert_entry_absent(&dir.join("final"));
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 1); // Only .lucifer remains.
        };
        reject_link();
        assert_preserved_file(&target, inode);
        assert_eq!(fs::read(&target).unwrap(), b"keep");

        // Leave the same journal symlink dangling and retry.
        let saved = state.join("saved");
        fs::rename(&target, &saved).unwrap();
        reject_link();
        assert_entry_absent(&target);
        assert_preserved_file(&saved, inode);
        assert_eq!(fs::read(&saved).unwrap(), b"keep");
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(existing, Some(io::ErrorKind::AlreadyExists));
    }

    #[test]
    fn nonempty_directory_at_journal_name_blocks_staging() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-job-dir-{}", std::process::id()));
        let state = dir.join(".lucifer");
        let entry = state.join("job-00000000000000000000000000000007");
        for path in [&dir, &state] {
            fs::DirBuilder::new().mode(0o700).create(path)?;
        }
        assert_directory_collision(&entry, || {
            create_fixture(File::open(&dir)?, "final", 7, b"x", 4096, |_, _, _| {
                panic!("journal directory collision reached initialization")
            })
        })?;
        assert_entry_absent(&dir.join("final"));
        assert_eq!(fs::read_dir(&dir)?.count(), 1); // Only .lucifer remains.
        fs::remove_dir_all(dir)
    }

    #[test]
    fn nonempty_directory_at_stage_name_blocks_creation() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-stage-dir-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let root = File::open(&dir)?;
        let entry = dir.join(".lucifer-partial-00000000000000000000000000000001");
        assert_directory_collision(&entry, || create_stage(&root, 1))?;
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        fs::remove_dir_all(dir)
    }

    fn assert_directory_collision<T>(
        entry: &std::path::Path,
        create: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<()> {
        fs::DirBuilder::new().mode(0o700).create(entry)?;
        let original = fs::symlink_metadata(entry)?;
        let record = entry.join("record");
        fs::write(&record, b"keep")?;
        fs::set_permissions(&record, fs::Permissions::from_mode(0o600))?;
        let inode = fs::symlink_metadata(&record)?.ino();

        assert_eq!(
            create().err().map(|e| e.kind()),
            Some(io::ErrorKind::AlreadyExists)
        );
        let current = fs::symlink_metadata(entry)?;
        assert_eq!(current.ino(), original.ino());
        assert_eq!(current.mode(), original.mode());
        assert_eq!(fs::read_dir(entry)?.count(), 1);
        assert_preserved_file(&record, inode);
        assert_eq!(fs::read(&record)?, b"keep");
        Ok(())
    }

    #[track_caller]
    fn assert_preserved_file(path: &std::path::Path, inode: u64) {
        let meta = fs::symlink_metadata(path).unwrap();
        assert!(meta.is_file(), "expected a regular file at {path:?}");
        assert_eq!(meta.ino(), inode, "file replaced at {path:?}");
        assert_eq!(meta.mode() & 0o7777, 0o600, "unexpected mode at {path:?}");
        assert_eq!(meta.nlink(), 1, "unexpected link count at {path:?}");
    }

    #[test]
    fn separate_jobs_keep_private_journals_and_failed_initialization_preserves_both_files() {
        let dir = std::env::temp_dir().join(format!("lucifer-job-files-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let mut files = Vec::new();
        for job in [7u128, 7 | (1 << 127)] {
            let path = dir.join(".lucifer").join(format!("job-{job:032x}"));
            let mut created = None;
            let result = create_fixture(
                File::open(&dir).unwrap(),
                "final",
                job,
                b"x",
                4096,
                |mut journal, name, mut stage| {
                    let meta = journal.metadata()?;
                    created = Some((dir.join(name), stage.metadata()?.ino(), meta.ino()));
                    assert_eq!(meta.mode() & 0o7777, 0o600);
                    assert_eq!(meta.nlink(), 1);
                    assert_preserved_file(&path, meta.ino());
                    journal.write_all(&job.to_be_bytes())?;
                    if job == 7 {
                        stage.write_all(b"x")?;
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
            let (partial, stage_inode, journal_inode) = created.unwrap();
            let staged = if job == 7 { vec![b'x'] } else { Vec::new() };
            files.push((partial, stage_inode, staged));
            files.push((path, journal_inode, job.to_be_bytes().to_vec()));
            // The second job must also preserve both files left by the failed job.
            for (path, inode, expected) in &files {
                assert_preserved_file(path, *inode);
                assert_eq!(
                    fs::read(path).unwrap(),
                    *expected,
                    "changed file at {path:?}"
                );
            }
        }
        assert_entry_absent(&dir.join("final"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn insufficient_capacity_preserves_existing_work_and_skips_initialization() -> io::Result<()> {
        check_capacity_retry(None)
    }

    #[test]
    fn capacity_retry_preserves_a_new_destination_until_moved_aside() -> io::Result<()> {
        check_capacity_retry(Some(CapacityConflict::Destination))
    }

    #[test]
    fn capacity_retry_preserves_a_new_job_journal_until_moved_aside() -> io::Result<()> {
        check_capacity_retry(Some(CapacityConflict::Journal))
    }

    #[derive(Debug)]
    enum CapacityConflict {
        Destination,
        Journal,
    }

    fn check_capacity_retry(conflict: Option<CapacityConflict>) -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "lucifer-capacity-{conflict:?}-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let parent = File::open(&dir)?;
        let (name, mut stage) = create_stage(&parent, 7)?;
        stage.write_all(b"keep")?;
        let old = dir.join(name);
        let inode = stage.metadata()?.ino();
        let job = 1u128;
        let mut initialized = false;
        let result = create_fixture(parent, "final", job, b"x", u64::MAX, |_, _, _| {
            initialized = true;
            Ok(Log::default())
        });
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::StorageFull));
        assert!(!initialized);
        let journal = dir.join(".lucifer").join(format!("job-{job:032x}"));
        assert_entry_absent(&journal);
        assert_eq!(fs::read_dir(&dir)?.count(), 2); // prior work and the private lock namespace
        let check_prior_work = || -> io::Result<()> {
            assert_preserved_file(&old, inode);
            assert_eq!(fs::read(&old)?, b"keep");
            assert_entry_absent(&dir.join("final"));
            Ok(())
        };
        check_prior_work()?;

        let preserved = dir.join("preserved");
        let conflict_inode = if let Some(conflict) = conflict {
            let destination = dir.join("final");
            let (occupied, absent, entries) = match conflict {
                CapacityConflict::Destination => (&destination, &journal, 3),
                CapacityConflict::Journal => (&journal, &destination, 2),
            };
            let mut file = File::create_new(occupied)?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(b"unrelated")?;
            let original = file.metadata()?.ino();
            let blocked = create_fixture(File::open(&dir)?, "final", job, b"x", 4096, |_, _, _| {
                panic!("{conflict:?} conflict reached initialization")
            });
            assert_eq!(
                blocked.err().map(|e| e.kind()),
                Some(io::ErrorKind::AlreadyExists)
            );
            assert_entry_absent(absent);
            assert_eq!(fs::read_dir(&dir)?.count(), entries);
            assert_preserved_file(occupied, original);
            assert_eq!(fs::read(occupied)?, b"unrelated");
            fs::rename(occupied, &preserved)?;
            check_prior_work()?;
            Some(original)
        } else {
            None
        };

        // A fresh handle must be able to acquire the same destination lock.
        let retry = create_fixture(
            File::open(&dir)?,
            "final",
            job,
            b"x",
            4096,
            |mut file, _, stage| {
                file.write_all(b"retry")?;
                Log::recorded(stage)
            },
        )?;
        assert_ne!(retry.stage.metadata()?.ino(), inode);
        assert_eq!(fs::read(&journal)?, b"retry");
        check_prior_work()?;
        if let Some(original) = conflict_inode {
            assert_preserved_file(&preserved, original);
            assert_eq!(fs::read(&preserved)?, b"unrelated");
        }
        drop(retry);
        fs::remove_dir_all(dir)
    }

    fn create_small(
        parent: File,
        name: &'static str,
        initialize: impl FnOnce(File, &str, &File) -> io::Result<Log>,
    ) -> io::Result<LinuxStore<Log>> {
        create_fixture(parent, name, nonce()?, b"x", 4096, initialize)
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
        assert_entry_absent(&state);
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
        assert_entry_absent(&dir.join("final"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn collisions_preserve_files_links_and_targets() {
        let dir = std::env::temp_dir().join(format!("lucifer-collision-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let root = File::open(&dir).unwrap();
        let path = dir.join(".lucifer-partial-00000000000000000000000000000001");
        fs::write(&path, b"keep").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let inode = fs::symlink_metadata(&path).unwrap().ino();
        assert_eq!(
            create_stage(&root, 1).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_preserved_file(&path, inode);
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        let target = dir.join("target");
        fs::rename(&path, &target).unwrap();
        symlink("target", &path).unwrap();
        let link_inode = fs::symlink_metadata(&path).unwrap().ino();
        let reject_link = || {
            assert_eq!(
                create_stage(&root, 1).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), link_inode);
            assert_eq!(
                fs::read_link(&path).unwrap(),
                std::path::Path::new("target")
            );
        };
        reject_link();
        assert_preserved_file(&target, inode);
        assert_eq!(fs::read(&target).unwrap(), b"keep");

        // Retry with the same symlink after moving its target aside.
        let saved = dir.join("saved");
        fs::rename(&target, &saved).unwrap();
        reject_link();
        assert_entry_absent(&target);
        assert_preserved_file(&saved, inode);
        assert_eq!(fs::read(&saved).unwrap(), b"keep");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stages_are_private_distinct_and_preserved_on_failure() {
        let dir = std::env::temp_dir().join(format!("lucifer-private-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let root = File::open(&dir).unwrap();
        let mut stages = Vec::new();
        for data in [b"a", b"b"] {
            let result = create_small(root.try_clone().unwrap(), "final", |_, name, mut file| {
                let meta = file.metadata()?;
                assert_eq!(meta.mode() & 0o7777, 0o600);
                assert_eq!(meta.nlink(), 1);
                assert!(name.starts_with(".lucifer-partial-"));
                assert_eq!(meta.ino(), fs::metadata(dir.join(name))?.ino());
                file.write_all(data)?;
                stages.push((dir.join(name), meta.ino(), data));
                Err(io::ErrorKind::StorageFull.into())
            });
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::StorageFull));
        }
        assert_ne!(stages[0].0, stages[1].0);
        assert_ne!(stages[0].1, stages[1].1);
        let check_failed_stages = || {
            for (path, inode, data) in &stages {
                assert_preserved_file(path, *inode);
                assert_eq!(fs::read(path).unwrap(), *data, "stage contents at {path:?}");
            }
            assert_entry_absent(&dir.join("final"));
        };
        check_failed_stages();

        let fresh = create_small(File::open(&dir).unwrap(), "final", |_, _, stage| {
            Log::recorded(stage)
        })
        .unwrap();
        let fresh_path = dir.join(fresh.journal.stage_name());
        let meta = fresh.stage.metadata().unwrap();
        assert_eq!(meta.len(), 0);
        assert_preserved_file(&fresh_path, meta.ino());
        for (path, inode, _) in &stages {
            assert_ne!(path, &fresh_path);
            assert_ne!(*inode, meta.ino());
        }
        drop(fresh);
        check_failed_stages();
        fs::remove_dir_all(dir).unwrap();
    }

    fn assert_blocked(dir: &std::path::Path, name: &'static str) {
        let entries = || {
            use std::os::unix::fs::DirEntryExt;
            fs::read_dir(dir)
                .unwrap()
                .chain(fs::read_dir(dir.join(".lucifer")).unwrap())
                .map(|entry| {
                    let entry = entry.unwrap();
                    (entry.path(), entry.ino())
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        let before = entries();
        let result = create_small(File::open(dir).unwrap(), name, |_, _, _| {
            panic!("blocked destination {name} reached initialization")
        });
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        assert_eq!(
            entries(),
            before,
            "entries changed after contention on {name}"
        );
    }

    fn create_locked(dir: &std::path::Path, name: &'static str) -> io::Result<LinuxStore<Log>> {
        create_small(File::open(dir)?, name, |_, _, file| {
            assert_blocked(dir, name);
            Log::recorded(file)
        })
    }

    #[test]
    fn destination_lock_precedes_staging_and_survives_initialization() {
        const CHILD: &str = "LUCIFER_TEST_LOCK_PARENT";
        if let Some(path) = std::env::var_os(CHILD) {
            let dir = std::path::Path::new(&path);
            assert_blocked(dir, "FINAL");
            File::create_new(dir.join("child-checked")).unwrap();
            return;
        }
        let dir = std::env::temp_dir().join(format!("lucifer-lock-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let first = create_locked(&dir, "final").unwrap();
        assert_blocked(&dir, "final");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(std::thread::current().name().unwrap())
            .env(CHILD, &dir)
            .status()
            .unwrap();
        assert!(status.success());
        // A test filter matching zero tests also exits successfully.
        fs::remove_file(dir.join("child-checked")).expect("child did not check the lock");
        let count = fs::read_dir(&dir).unwrap().count();
        let other = create_locked(&dir, "other").unwrap();
        assert_blocked(&dir, "final");
        assert_blocked(&dir, "other");

        drop(first);
        assert_blocked(&dir, "other");
        let retry = create_locked(&dir, "final").unwrap();
        assert_blocked(&dir, "other");

        drop(other);
        assert_blocked(&dir, "final");
        drop(retry);
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(count, 2);
    }

    struct InterruptedWork {
        name: String,
        stage_inode: u64,
        journal_inode: u64,
    }

    impl InterruptedWork {
        fn assert_preserved(
            &self,
            dir: &std::path::Path,
            record: &std::path::Path,
        ) -> io::Result<()> {
            let partial = dir.join(&self.name);
            assert_preserved_file(&partial, self.stage_inode);
            assert_eq!(fs::read(&partial)?, b"x");
            assert_preserved_file(record, self.journal_inode);
            assert_eq!(fs::read_to_string(record)?, self.name);
            assert_entry_absent(&dir.join("final"));
            Ok(())
        }
    }

    #[test]
    fn initializer_unwind_releases_lock_and_preserves_work() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-init-panic-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let parent = File::open(&dir)?;
        let job = nonce()?;
        let result = std::panic::catch_unwind(|| {
            create_fixture(
                parent,
                "final",
                job,
                b"x",
                4096,
                |mut journal, name, mut stage| {
                    assert_blocked(&dir, "final");
                    stage.write_all(b"x")?;
                    journal.write_all(name.as_bytes())?;
                    std::panic::panic_any(InterruptedWork {
                        name: name.to_owned(),
                        stage_inode: stage.metadata()?.ino(),
                        journal_inode: journal.metadata()?.ino(),
                    })
                },
            )
        });
        let saved = result
            .err()
            .expect("initializer did not panic")
            .downcast::<InterruptedWork>()
            .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
        let journal = dir.join(".lucifer").join(format!("job-{job:032x}"));
        saved.assert_preserved(&dir, &journal)?;
        let retry = create_locked(&dir, "final")?;
        assert_ne!(retry.stage.metadata()?.ino(), saved.stage_inode);
        drop(retry);
        saved.assert_preserved(&dir, &journal)?;
        fs::remove_dir_all(dir)
    }

    #[test]
    fn exit_before_journal_write_preserves_unbound_stage() -> io::Result<()> {
        const CHILD: &str = "LUCIFER_TEST_EXIT_BEFORE_JOURNAL";
        const STAGED: i32 = 74;
        if let Some(path) = std::env::var_os(CHILD) {
            create_fixture(
                File::open(path)?,
                "final",
                7,
                b"x",
                4096,
                |_, _, mut stage| {
                    stage.write_all(b"x")?;
                    std::process::exit(STAGED);
                },
            )?;
            panic!("initializer did not exit");
        }

        let dir =
            std::env::temp_dir().join(format!("lucifer-empty-journal-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg(std::thread::current().name().unwrap())
            .env(CHILD, &dir)
            .status()?;
        assert_eq!(status.code(), Some(STAGED));

        let journal = dir.join(".lucifer/job-00000000000000000000000000000007");
        let journal_inode = fs::symlink_metadata(&journal)?.ino();
        assert_eq!(fs::read(&journal)?, b"");
        // Only the test inspects the directory to locate the unbound stage.
        let mut entries = fs::read_dir(&dir)?
            .collect::<io::Result<Vec<_>>>()?
            .into_iter()
            .filter(|entry| entry.file_name() != ".lucifer");
        let partial = entries.next().expect("missing stage").path();
        assert!(entries.next().is_none());
        let stage_inode = fs::symlink_metadata(&partial)?.ino();

        for _ in 0..2 {
            let result = LinuxStore::resume(File::open(&dir)?, "final", 7, load_fixture);
            assert_eq!(
                result.err().map(|e| e.kind()),
                Some(io::ErrorKind::UnexpectedEof)
            );
            assert_preserved_file(&partial, stage_inode);
            assert_eq!(fs::read(&partial)?, b"x");
            assert_preserved_file(&journal, journal_inode);
            assert_eq!(fs::read(&journal)?, b"");
            assert_entry_absent(&dir.join("final"));
        }
        fs::remove_dir_all(dir)
    }

    #[test]
    fn exit_during_initialization_releases_lock_and_preserves_work() -> io::Result<()> {
        const CHILD: &str = "LUCIFER_TEST_EXIT_IN_INITIALIZER";
        const WRITTEN: i32 = 73;
        if let Some(path) = std::env::var_os(CHILD) {
            let dir = std::path::Path::new(&path);
            create_fixture(
                File::open(dir)?,
                "final",
                7,
                b"x",
                4096,
                |mut journal, name, mut stage| {
                    stage.write_all(b"x")?;
                    journal.write_all(name.as_bytes())?;
                    assert_blocked(dir, "final");
                    // Skip Rust destructors while the destination lock is held.
                    std::process::exit(WRITTEN);
                },
            )?;
            panic!("initializer did not exit");
        }

        let dir = std::env::temp_dir().join(format!("lucifer-init-exit-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg(std::thread::current().name().unwrap())
            .env(CHILD, &dir)
            .status()?;
        assert_eq!(status.code(), Some(WRITTEN));

        let journal = dir.join(".lucifer/job-00000000000000000000000000000007");
        let name = fs::read_to_string(&journal)?;
        partial_name(&name)?;
        let work = InterruptedWork {
            stage_inode: fs::symlink_metadata(dir.join(&name))?.ino(),
            journal_inode: fs::symlink_metadata(&journal)?.ino(),
            name,
        };
        work.assert_preserved(&dir, &journal)?;

        let duplicate = create_fixture(File::open(&dir)?, "final", 7, b"x", 4096, |_, _, _| {
            panic!("interrupted job reached initialization again")
        });
        assert_eq!(
            duplicate.err().map(|e| e.kind()),
            Some(io::ErrorKind::AlreadyExists)
        );
        assert_eq!(fs::read_dir(&dir)?.count(), 2); // Only .lucifer and the original stage.
        work.assert_preserved(&dir, &journal)?;

        let saved = journal.with_file_name("saved-journal");
        fs::rename(&journal, &saved)?;
        let check_missing = |expected| -> io::Result<()> {
            let result =
                LinuxStore::<Log>::resume::<io::Error>(File::open(&dir)?, "final", 7, |_| {
                    panic!("loader reached without the interrupted journal")
                });
            assert_eq!(result.err().map(|e| e.kind()), Some(expected));
            assert_entry_absent(&journal);
            work.assert_preserved(&dir, &saved)
        };
        check_missing(io::ErrorKind::NotFound)?;
        for destination in ["final", "FINAL"] {
            let holder = create_locked(&dir, destination)?;
            check_missing(io::ErrorKind::WouldBlock)?;
            drop(holder);
            check_missing(io::ErrorKind::NotFound)?;
        }

        let independent = create_locked(&dir, "other")?;
        check_missing(io::ErrorKind::NotFound)?;
        assert_blocked(&dir, "other");
        drop(independent);
        fs::rename(&saved, &journal)?;

        // The child wrote only the stage name, without a complete journal binding.
        let assert_rejected = || -> io::Result<()> {
            let mut loaded = false;
            let resumed = LinuxStore::<Log>::resume(File::open(&dir)?, "final", 7, |file| {
                assert_blocked(&dir, "final");
                assert_eq!(file.metadata()?.ino(), work.journal_inode);
                assert_eq!(std::io::read_to_string(file)?, work.name);
                loaded = true;
                Err(io::Error::from(io::ErrorKind::InvalidData))
            });
            assert!(loaded);
            assert!(matches!(resumed, Err(e) if e.kind() == io::ErrorKind::InvalidData));
            work.assert_preserved(&dir, &journal)
        };

        struct LoaderPanic;
        let parent = File::open(&dir)?;
        let result = std::panic::catch_unwind(|| {
            LinuxStore::<Log>::resume::<io::Error>(parent, "final", 7, |file| {
                assert_blocked(&dir, "final");
                assert_eq!(file.metadata()?.ino(), work.journal_inode);
                std::panic::panic_any(LoaderPanic)
            })
        });
        assert!(result.is_err_and(|payload| payload.is::<LoaderPanic>()));
        work.assert_preserved(&dir, &journal)?;
        // A fresh resume must reacquire the lock and reach the loader.
        assert_rejected()?;

        let retry = create_locked(&dir, "final")?;
        assert_ne!(retry.stage.metadata()?.ino(), work.stage_inode);
        let blocked = LinuxStore::<Log>::resume::<io::Error>(File::open(&dir)?, "final", 7, |_| {
            panic!("interrupted journal loaded while another job holds the lock")
        });
        assert!(matches!(blocked, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        work.assert_preserved(&dir, &journal)?;
        assert_blocked(&dir, "final");
        drop(retry);
        assert_rejected()?;
        fs::remove_dir_all(dir)
    }

    #[test]
    fn nested_failure_preserves_files_and_releases_only_its_lock() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-nested-lock-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let first = create_locked(&dir, "final")?;
        let other = create_small(File::open(&dir)?, "other", |_, _, file| {
            assert_blocked(&dir, "other");
            let job = nonce()?;
            let journal_path = dir.join(".lucifer").join(format!("job-{job:032x}"));
            let mut created = None;
            let failed = create_fixture(
                File::open(&dir)?,
                "nested",
                job,
                b"x",
                4096,
                |mut journal, name, mut stage| {
                    assert_blocked(&dir, "nested");
                    stage.write_all(b"x")?;
                    journal.write_all(b"record")?;
                    created = Some((
                        dir.join(name),
                        stage.metadata()?.ino(),
                        journal.metadata()?.ino(),
                    ));
                    Err(io::ErrorKind::StorageFull.into())
                },
            );
            assert!(matches!(failed, Err(e) if e.kind() == io::ErrorKind::StorageFull));
            let (partial, stage_inode, journal_inode) =
                created.expect("nested initializer did not finish writing");
            let check_failed_job = || -> io::Result<()> {
                assert_preserved_file(&partial, stage_inode);
                assert_eq!(fs::read(&partial)?, b"x");
                assert_preserved_file(&journal_path, journal_inode);
                assert_eq!(fs::read(&journal_path)?, b"record");
                Ok(())
            };
            check_failed_job()?;
            assert_blocked(&dir, "other");
            assert_blocked(&dir, "final");

            let nested = create_locked(&dir, "nested")?;
            assert_blocked(&dir, "other");
            drop(nested);
            check_failed_job()?;
            assert_blocked(&dir, "other");
            Log::recorded(file)
        })?;
        assert_blocked(&dir, "final");
        assert_blocked(&dir, "other");

        drop((first, other));
        fs::remove_dir_all(dir)
    }
}
