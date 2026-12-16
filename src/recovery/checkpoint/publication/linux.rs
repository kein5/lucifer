mod capacity;
mod namespace;
mod stage;

use super::{CheckpointStore, Coordinator, Digest, File, PublicationStore, RenameError, io};
use crate::{
    linux::lookup,
    manifest::Manifest,
    recovery::{self, RecoveryError, checkpoint::batch::StageStore, reconcile::Binding},
};
use std::{
    ffi::CString,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};

/// Identity captured when the private stage is created.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StageIdentity {
    pub device: u64,
    pub inode: u64,
}

impl From<&std::fs::Metadata> for StageIdentity {
    fn from(meta: &std::fs::Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
        }
    }
}

/// Durable journal for one locked job. Intent includes the open stage identity.
pub trait Journal {
    /// Return the binding recorded by initialization or replay.
    fn binding(&self) -> Binding<'_>;
    /// Return the partial filename stored alongside the stage identity.
    fn stage_name(&self) -> &str;
    /// Return the identity recorded at initialization, independent of the live path.
    fn stage_identity(&self) -> io::Result<StageIdentity>;
    fn append(&mut self, generation: u64, indices: &[u32]) -> io::Result<()>;
    fn sync(&self) -> io::Result<()>;
    fn sync_intent(&mut self, stage: &File, digest: Digest) -> io::Result<()>;
    fn sync_receipt(&mut self) -> io::Result<()>;
}

/// A replayed journal with an immutable snapshot of the last durable generation.
pub trait ReplayJournal: Journal {
    fn last_generation(&self) -> u64;
    fn recorded_indices(&self) -> &[u32];
    /// Write a replacement generation, including when no ranges survived.
    /// The caller syncs the journal before exposing the recovered bitmap.
    fn write_correction(
        &self,
        generation: u64,
        good: &mut dyn Iterator<Item = u32>,
    ) -> io::Result<()>;
}

// Keep the original handle live even if the journal implementation closes its copy.
struct JournalEntry {
    name: CString,
    file: File,
}

pub struct LinuxStore<J> {
    parent: File,
    stage: File,
    partial: CString,
    destination: CString,
    journal: J,
    entry: JournalEntry,
    // Drop last, after the journal and stage handles.
    lock: namespace::DestinationLock,
}

fn component(name: &str) -> io::Result<CString> {
    if matches!(name, "" | "." | "..") || name.contains('/') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    CString::new(name).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn journal_name(job: u128) -> io::Result<CString> {
    component(&format!("job-{job:032x}"))
}

fn require_absent(parent: &File, name: &std::ffi::CStr) -> io::Result<()> {
    match lookup(parent, name, libc::O_PATH | libc::O_NOFOLLOW) {
        Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn check_named_private(
    parent: &File,
    name: &std::ffi::CStr,
    file: &File,
) -> io::Result<StageIdentity> {
    let named = lookup(parent, name, libc::O_PATH)?.metadata()?;
    let verified = file.metadata()?;
    stage::validate_private(&verified)?;
    let identity = StageIdentity::from(&verified);
    if StageIdentity::from(&named) != identity {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(identity)
}

fn reopen_private(parent: &File, name: &std::ffi::CStr) -> io::Result<File> {
    // Inspect before opening for I/O so devices and FIFOs are rejected.
    let pinned = lookup(parent, name, libc::O_PATH)?;
    let before = pinned.metadata()?;
    stage::validate_private(&before)?;
    let file = lookup(
        parent,
        name,
        libc::O_RDWR | libc::O_NONBLOCK | libc::O_NOCTTY,
    )?;
    let opened = file.metadata()?;
    stage::validate_private(&opened)?;
    if StageIdentity::from(&before) != StageIdentity::from(&opened) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

impl<J: ReplayJournal> LinuxStore<J> {
    /// Replay under the destination lock and rehash the reopened stage.
    /// Supply the authenticated request and the validated private parent.
    /// Load complete records without modifying the journal. Keep exclusive
    /// control of the parent through receipt sync. Supply a fresh authenticated
    /// attempt nonce. Only a synced correction can start the coordinator.
    pub fn recover(
        parent: File,
        request: &Binding<'_>,
        manifest: &Manifest<'_>,
        attempt_nonce: u128,
        load: impl FnOnce(File) -> io::Result<J>,
    ) -> Result<Coordinator<Self>, RecoveryError> {
        let mut store = Self::resume(parent, request.final_name, request.job, |file| {
            let journal = load(file)?;
            journal
                .binding()
                .validate_request(request, manifest)
                .map_err(RecoveryError::Binding)?;
            Ok::<_, RecoveryError>(journal)
        })?;
        // Rewriting missing chunks cannot remove a suffix outside the layout.
        // Preserve the entire file for reconciliation instead of trimming it.
        if store.stage.metadata()?.len() > manifest.layout().size() {
            return Err(RecoveryError::Io(io::ErrorKind::InvalidData.into()));
        }
        let journal = &store.journal;
        let generation = journal
            .last_generation()
            .checked_add(1)
            .ok_or_else(|| RecoveryError::Io(io::ErrorKind::InvalidInput.into()))?;
        let map = recovery::revalidate_ranges(
            manifest,
            request.job,
            request.manifest_id,
            &mut store.stage,
            journal.recorded_indices(),
            |good| {
                journal.write_correction(generation, good)?;
                journal.sync()
            },
        )?;
        // Recheck the files after the correction sync before exposing the plan.
        store.check_locked_files()?;
        require_absent(&store.parent, &store.destination)?;
        Ok(Coordinator::new(store, map, generation, attempt_nonce))
    }
}

impl<J: Journal> LinuxStore<J> {
    /// Reacquire the destination lock before loading the existing job.
    /// The loader must authenticate the binding and return the recorded stage
    /// name without modifying the journal. Keep exclusive control of the private
    /// parent through receipt sync, as for creation.
    fn resume<E: From<io::Error>>(
        parent: File,
        destination: &str,
        job: u128,
        load: impl FnOnce(File) -> Result<J, E>,
    ) -> Result<Self, E> {
        let destination = stage::destination_name(destination)?;
        let namespace = namespace::existing(&parent)?;
        let lock = namespace::lock(&namespace, &destination)?;
        let entry = journal_name(job)?;
        let file = reopen_private(&namespace, &entry)?;
        let journal = load(file.try_clone()?)?;
        check_named_private(&namespace, &entry, &file)?;
        let partial = stage::partial_name(journal.stage_name())?;
        let stage = reopen_private(&parent, &partial)?;
        Self::from_locked_stage(
            parent,
            stage,
            partial,
            destination,
            journal,
            JournalEntry { name: entry, file },
            lock,
        )
        .map_err(E::from)
    }

    // Inject independent handles for substitution and publication tests.
    #[cfg(test)]
    fn new(
        parent: File,
        stage: File,
        partial: &str,
        destination: &str,
        journal: J,
    ) -> io::Result<Self> {
        if partial == destination || !parent.metadata()?.is_dir() || !stage.metadata()?.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let partial = stage::partial_name(partial)?;
        let destination = stage::destination_name(destination)?;
        let namespace = namespace::open(&parent)?;
        let lock = namespace::lock(&namespace, &destination)?;
        let name = journal_name(stage::nonce()?)?;
        let file = stage::create_private(&namespace, &name)?;
        Self::from_locked_stage(
            parent,
            stage,
            partial,
            destination,
            journal,
            JournalEntry { name, file },
            lock,
        )
    }

    fn from_locked_stage(
        parent: File,
        stage: File,
        partial: CString,
        destination: CString,
        journal: J,
        entry: JournalEntry,
        lock: namespace::DestinationLock,
    ) -> io::Result<Self> {
        let store = Self {
            parent,
            stage,
            partial,
            destination,
            journal,
            entry,
            lock,
        };
        store.check_locked_files()?;
        // Reject conflicts after journal initialization or replay, before accepting writes.
        require_absent(&store.parent, &store.destination)?;
        Ok(store)
    }

    fn check_locked_files(&self) -> io::Result<()> {
        let recorded = self.journal.stage_identity()?;
        if self.check_stage()? != recorded {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.check_locked_journal()
    }

    fn check_published_files(&self) -> io::Result<()> {
        // After rename the final name must still refer to the verified stage.
        require_absent(&self.parent, &self.partial)?;
        check_named_private(&self.parent, &self.destination, &self.stage)?;
        self.check_locked_journal()
    }

    fn check_locked_journal(&self) -> io::Result<()> {
        let namespace = self.lock.verify(&self.parent, &self.destination)?;
        check_named_private(&namespace, &self.entry.name, &self.entry.file)?;
        Ok(())
    }

    fn check_stage(&self) -> io::Result<StageIdentity> {
        check_named_private(&self.parent, &self.partial, &self.stage)
    }
}

impl<J: Journal> CheckpointStore for LinuxStore<J> {
    fn sync_data(&mut self) -> io::Result<()> {
        self.stage.sync_all()
    }
    fn append(&mut self, generation: u64, indices: &[u32]) -> io::Result<()> {
        // Syncing the open descriptor alone cannot confirm the recorded stage name.
        self.check_locked_files()?;
        self.journal.append(generation, indices)
    }
    fn sync_journal(&mut self) -> io::Result<()> {
        self.journal.sync()?;
        // The synced handles must still match the names used by recovery before ACK.
        self.check_locked_files()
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
        self.check_locked_files()?;
        self.journal.sync_intent(&self.stage, digest)
    }
    fn rename_noreplace(&mut self, _: super::RenamePermit) -> Result<(), RenameError> {
        self.check_locked_files()
            .map_err(RenameError::Unpublished)?;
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
        self.check_published_files()?;
        self.journal.sync_receipt()?;
        self.check_published_files()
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
            checkpoint::{confirmation, publication::Error},
            revalidate,
        },
    };
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    };

    #[derive(Default)]
    pub(super) struct Log {
        intent: bool,
        replace_on_intent: Option<std::path::PathBuf>,
        create_on_intent: Option<std::path::PathBuf>,
        replace_on_receipt: Option<std::path::PathBuf>,
        create_on_receipt: Option<std::path::PathBuf>,
        receipt: bool,
        name: String,
        saved: Option<Binding<'static>>,
        corrected: std::rc::Rc<std::cell::OnceCell<Vec<u32>>>,
        fail_correction_write: bool,
        fail_sync: bool,
        replace_on_sync: Option<std::path::PathBuf>,
        create_on_sync: Option<std::path::PathBuf>,
        replayed: u64,
        recorded: Option<&'static [u32]>,
        expected_append_indices: Option<&'static [u32]>,
        appended: Option<u64>,
        identity: Option<StageIdentity>,
    }
    impl Log {
        pub(super) fn recorded(file: &File) -> io::Result<Self> {
            Ok(Self {
                identity: Some(StageIdentity::from(&file.metadata()?)),
                ..Self::default()
            })
        }
    }

    impl Journal for Log {
        fn stage_name(&self) -> &str {
            &self.name
        }
        fn binding(&self) -> Binding<'_> {
            self.saved.unwrap()
        }
        fn stage_identity(&self) -> io::Result<StageIdentity> {
            self.identity.ok_or(io::ErrorKind::UnexpectedEof.into())
        }
        fn append(&mut self, generation: u64, indices: &[u32]) -> io::Result<()> {
            assert_eq!(indices, self.expected_append_indices.unwrap_or(&[0]));
            self.appended = Some(generation);
            Ok(())
        }
        fn sync(&self) -> io::Result<()> {
            assert!(self.corrected.get().is_some());
            if let Some(path) = &self.replace_on_sync {
                replace_with_copy(path)?;
            }
            if let Some(path) = &self.create_on_sync {
                File::create_new(path)?.write_all(b"other")?;
            }
            if self.fail_sync {
                return Err(io::ErrorKind::StorageFull.into());
            }
            Ok(())
        }
        fn sync_intent(&mut self, _: &File, _: Digest) -> io::Result<()> {
            self.intent = true;
            if let Some(entry) = self.replace_on_intent.take() {
                replace_with_copy(&entry)?;
            }
            if let Some(path) = self.create_on_intent.take() {
                File::create_new(path)?.write_all(b"old")?;
            }
            Ok(())
        }
        fn sync_receipt(&mut self) -> io::Result<()> {
            self.receipt = true;
            if let Some(path) = self.replace_on_receipt.take() {
                replace_with_copy(&path)?;
            }
            if let Some(path) = self.create_on_receipt.take() {
                File::create_new(path)?.write_all(b"unrelated")?;
            }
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

    pub(super) fn create_fixture(
        parent: File,
        final_name: &'static str,
        job: u128,
        mut data: &[u8],
        metadata_bytes: u64,
        initialize: impl FnOnce(File, &str, &File) -> io::Result<Log>,
    ) -> io::Result<LinuxStore<Log>> {
        let layout = Layout::new(data.len() as u64).unwrap();
        let encoded = plan(&mut data, layout, None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let request = Binding {
            job,
            final_name,
            ..fixture_binding(&manifest)
        };
        LinuxStore::create(
            parent,
            &request,
            &manifest,
            metadata_bytes,
            |file, name, stage| {
                let mut log = initialize(file, name, stage)?;
                log.name = name.to_owned();
                log.saved = Some(request);
                Ok(log)
            },
        )
    }

    #[test]
    fn invalid_creation_requests_leave_the_parent_empty() -> io::Result<()> {
        let dir =
            std::env::temp_dir().join(format!("lucifer-invalid-request-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let encoded = plan(&mut &b"x"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let valid = fixture_binding(&manifest);
        for request in [
            Binding {
                no_replace: false,
                ..valid
            },
            Binding {
                manifest_id: [0; 32],
                ..valid
            },
            Binding {
                expected: Some([0; 32]),
                ..valid
            },
        ] {
            let result = LinuxStore::<Log>::create(
                File::open(&dir)?,
                &request,
                &manifest,
                4096,
                |_, _, _| panic!(),
            );
            assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidInput));
        }
        fs::remove_dir(dir)
    }

    #[test]
    fn creation_rejects_a_different_recorded_stage_name() -> io::Result<()> {
        use std::io::Seek;
        let dir = std::env::temp_dir().join(format!("lucifer-stage-name-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let encoded = plan(&mut &b"x"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let request = fixture_binding(&manifest);
        let mut partial = None;
        let result = LinuxStore::create(
            File::open(&dir)?,
            &request,
            &manifest,
            4096,
            |mut file, name, stage| {
                partial = Some(dir.join(name));
                let mut wrong = name.to_owned();
                let last = wrong.pop();
                wrong.push(if last == Some('0') { '1' } else { '0' });
                write_fixture(&mut file, &wrong, stage)?;
                file.rewind()?;
                let mut log = load_fixture(file)?;
                log.saved = Some(request);
                Ok(log)
            },
        );
        let error = result.err().map(|e| e.kind());
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let log = load_fixture(File::open(entry)?)?;
        let meta = fs::metadata(partial.unwrap())?;
        assert_eq!(meta.len(), 0);
        assert!(StageIdentity::from(&meta) == log.stage_identity()?);
        assert_entry_absent(&dir.join(log.stage_name()));
        assert_entry_absent(&dir.join("final"));
        fs::remove_dir_all(dir)?;
        assert_eq!(error, Some(io::ErrorKind::InvalidData));
        Ok(())
    }

    #[test]
    fn creation_rejects_a_different_binding_even_with_the_right_inode() -> io::Result<()> {
        let dir =
            std::env::temp_dir().join(format!("lucifer-initial-binding-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let encoded = plan(&mut &b"x"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let mut errors = Vec::new();
        for (job, final_name) in [(8, "final"), (7, "other")] {
            let request = Binding {
                job,
                final_name,
                ..saved
            };
            let mut partial = None;
            let result = LinuxStore::create(
                File::open(&dir)?,
                &request,
                &manifest,
                4096,
                |mut file, name, stage| {
                    partial = Some(dir.join(name));
                    file.write_all(b"evidence")?;
                    let mut log = Log::recorded(stage)?;
                    log.name = name.to_owned();
                    log.saved = Some(saved);
                    Ok(log)
                },
            );
            errors.push(result.err().map(|e| e.kind()));
            assert_eq!(fs::read(partial.unwrap())?, b"");
            assert_eq!(
                fs::read(dir.join(format!(".lucifer/job-{job:032x}")))?,
                b"evidence"
            );
            assert_entry_absent(&dir.join(final_name));
        }
        fs::remove_dir_all(dir)?;
        assert_eq!(errors, [Some(io::ErrorKind::InvalidData); 2]);
        Ok(())
    }

    #[test]
    fn creation_preserves_the_stage_when_initial_evidence_is_wrong_or_missing() {
        let dir = std::env::temp_dir().join(format!("lucifer-initial-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let mut errors = Vec::new();
        for missing in [false, true] {
            let mut created = None;
            let result = create_fixture(
                File::open(&dir).unwrap(),
                "final",
                u128::from(missing),
                b"x",
                4096,
                |_, name, file| {
                    let identity = StageIdentity::from(&file.metadata()?);
                    created = Some((dir.join(name), identity));
                    let mut log = Log::default();
                    if !missing {
                        log.identity = Some(StageIdentity {
                            inode: identity.inode ^ 1,
                            ..identity
                        });
                    }
                    Ok(log)
                },
            );
            errors.push(result.err().map(|e| e.kind()));
            let (path, identity) = created.unwrap();
            let meta = fs::metadata(path).unwrap();
            assert!(StageIdentity::from(&meta) == identity);
            assert_eq!(meta.mode() & 0o7777, 0o600);
            assert_eq!(meta.len(), 0);
            assert_entry_absent(&dir.join("final"));
        }
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(
            errors,
            [
                Some(io::ErrorKind::InvalidData),
                Some(io::ErrorKind::UnexpectedEof)
            ]
        );
    }

    const PARTIAL: &str = ".lucifer-partial-0123456789abcdef0123456789abcdef";

    fn write_fixture(file: &mut File, name: &str, stage: &File) -> io::Result<()> {
        let meta = stage.metadata()?;
        file.write_all(&meta.dev().to_be_bytes())?;
        file.write_all(&meta.ino().to_be_bytes())?;
        file.write_all(name.as_bytes())
    }

    // Test fixture only. Reconstruct the binding from disk after interruption.
    pub(super) fn load_fixture(mut file: File) -> io::Result<Log> {
        use std::io::Read;
        let mut word = [0; 8];
        file.read_exact(&mut word)?;
        let device = u64::from_be_bytes(word);
        file.read_exact(&mut word)?;
        let inode = u64::from_be_bytes(word);
        let mut name = String::new();
        file.read_to_string(&mut name)?;
        Ok(Log {
            name,
            identity: Some(StageIdentity { device, inode }),
            ..Log::default()
        })
    }

    fn synced_fixture(dir: &std::path::Path) -> io::Result<LinuxStore<Log>> {
        let mut store = create_fixture(
            File::open(dir)?,
            "final",
            7,
            b"partmore",
            4096,
            |mut file, name, stage| {
                write_fixture(&mut file, name, stage)?;
                Log::recorded(stage)
            },
        )?;
        store.stage().write_all(b"part")?;
        store.sync_data()?;
        Ok(store)
    }

    impl ReplayJournal for Log {
        fn last_generation(&self) -> u64 {
            self.replayed
        }
        fn recorded_indices(&self) -> &[u32] {
            self.recorded.unwrap_or(&[0])
        }
        fn write_correction(
            &self,
            generation: u64,
            good: &mut dyn Iterator<Item = u32>,
        ) -> io::Result<()> {
            assert_eq!(Some(generation), self.replayed.checked_add(1));
            if self.fail_correction_write {
                return Err(io::Error::from_raw_os_error(libc::EDQUOT));
            }
            self.corrected.set(good.collect()).unwrap();
            Ok(())
        }
    }

    fn fixture_binding(manifest: &Manifest<'_>) -> Binding<'static> {
        use crate::recovery::reconcile::Direction;
        Binding {
            job: 7,
            initiator: b"client",
            agent: b"server",
            direction: Direction::Push,
            source: b"source",
            parent: b"parent",
            final_name: "final",
            manifest_id: manifest.id(),
            expected: None,
            no_replace: true,
        }
    }

    #[test]
    fn recovered_stage_publishes_only_after_repair_and_current_confirmation() -> io::Result<()> {
        use crate::recovery::{
            checkpoint::{SourceConfirmation, batch::Attempt},
            readback,
        };
        let dir = std::env::temp_dir().join(format!("lucifer-repair-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let log = load_fixture(File::open(&entry)?)?;
        let partial = dir.join(log.stage_name());
        let destination = dir.join("final");
        fs::write(&partial, b"partMORE")?;
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let attempt = Attempt {
            job: saved.job,
            nonce: 91,
        };
        let current = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        let stale = SourceConfirmation {
            attempt: Attempt {
                nonce: attempt.nonce ^ (1 << 127),
                ..attempt
            },
            ..current
        };
        let mut receiver = LinuxStore::recover(
            File::open(&dir)?,
            &saved,
            &manifest,
            attempt.nonce,
            |file| {
                let mut journal = load_fixture(file)?;
                journal.saved = Some(saved);
                Ok(journal)
            },
        )
        .unwrap();
        assert!(receiver.bitmap().missing().eq([0]));
        assert!(matches!(
            receiver.commit(&manifest, Some(current), None),
            Err(Error::Verification(readback::Error::Incomplete))
        ));
        assert_eq!(fs::read(&partial)?, b"partMORE");
        assert_entry_absent(&destination);

        let mut batch = receiver.batch(&manifest).unwrap();
        let request = batch.request(attempt, 0).unwrap();
        batch.receive(request, b"partmore").unwrap();
        let ack = batch.finish()?;
        assert!(ack.requests().eq([request]));
        // The confirmation supplied before repair cannot authorize a later commit.
        for confirmed in [None, Some(stale)] {
            assert!(matches!(
                receiver.commit(&manifest, confirmed, None),
                Err(Error::Verification(readback::Error::Unconfirmed))
            ));
            assert!(!receiver.store.journal.intent);
            assert!(!receiver.store.journal.receipt);
            assert_eq!(fs::read(&partial)?, b"partmore");
            assert_entry_absent(&destination);
        }

        receiver.commit(&manifest, Some(current), None).unwrap();
        assert!(receiver.store.journal.receipt);
        assert_entry_absent(&partial);
        assert_eq!(fs::read(&destination)?, b"partmore");
        assert!(StageIdentity::from(&fs::metadata(&destination)?) == log.stage_identity()?);
        drop(receiver);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn damage_after_ack_blocks_publication_and_requires_retransmission() -> io::Result<()> {
        use crate::recovery::{
            checkpoint::{SourceConfirmation, batch::Attempt},
            readback,
        };
        use std::os::unix::fs::FileExt;

        let dir = std::env::temp_dir().join(format!("lucifer-post-ack-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let log = load_fixture(File::open(&entry)?)?;
        let partial = dir.join(log.stage_name());
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let recover = |nonce, replayed| {
            LinuxStore::recover(
                File::open(&dir).unwrap(),
                &saved,
                &manifest,
                nonce,
                |file| {
                    let mut journal = load_fixture(file)?;
                    journal.saved = Some(saved);
                    journal.replayed = replayed;
                    Ok(journal)
                },
            )
            .unwrap()
        };
        let attempt = Attempt {
            job: saved.job,
            nonce: 91,
        };
        let mut receiver = recover(attempt.nonce, 0);
        let mut batch = receiver.batch(&manifest).unwrap();
        let request = batch.request(attempt, 0).unwrap();
        batch.receive(request, b"partmore").unwrap();
        let ack = batch.finish()?;
        assert!(ack.requests().eq([request]));
        assert!(receiver.bitmap().missing().next().is_none());

        let overwrite_tail = |byte| {
            File::options()
                .write(true)
                .open(&partial)?
                .write_all_at(&[byte], 7)
        };
        overwrite_tail(b'X')?;
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        let result = receiver.commit(&manifest, Some(confirmed), None);
        assert!(matches!(
            result,
            Err(Error::Verification(readback::Error::Digest))
        ));
        assert!(!receiver.store.journal.receipt);
        assert_entry_absent(&dir.join("final"));
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == log.stage_identity()?);
        assert_eq!(fs::read(&partial)?, b"partmorX");

        // Repairing the bytes cannot revive the attempt that failed readback.
        overwrite_tail(b'e')?;
        assert!(matches!(
            receiver.commit(&manifest, Some(confirmed), None),
            Err(Error::Verification(readback::Error::Inactive))
        ));
        assert!(!receiver.store.journal.intent);
        assert!(!receiver.store.journal.receipt);
        assert_entry_absent(&dir.join("final"));
        assert_eq!(fs::read(&partial)?, b"partmore");

        // Leave the damaged tail for the next attempt to revalidate.
        overwrite_tail(b'X')?;
        drop(receiver);

        let mut retry = recover(92, ack.generation());
        assert!(retry.bitmap().missing().eq([0]));
        let mut batch = retry.batch(&manifest).unwrap();
        let next = batch
            .request(
                Attempt {
                    nonce: 92,
                    ..attempt
                },
                0,
            )
            .unwrap();
        assert_eq!(next.index, request.index);
        drop(batch);
        drop(retry);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn replacement_during_correction_sync_blocks_recovery_plan() -> io::Result<()> {
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        for case in ["journal", "stage", "lock"] {
            let dir = std::env::temp_dir().join(format!(
                "lucifer-correction-swap-{case}-{}",
                std::process::id()
            ));
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let store = synced_fixture(&dir)?;
            let partial = dir.join(store.journal.stage_name());
            drop(store);
            let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
            let record = fs::read(&entry)?;
            let target = match case {
                "journal" => entry.clone(),
                "stage" => partial.clone(),
                "lock" => fixture_lock_path(&dir.join(".lucifer"))?,
                _ => unreachable!(),
            };
            let original = target.with_extension("original");
            let before = fs::read(&target)?;
            let inode = fs::metadata(&target)?.ino();
            let result = LinuxStore::recover(File::open(&dir)?, &saved, &manifest, 91, |file| {
                let mut journal = load_fixture(file)?;
                journal.saved = Some(saved);
                journal.replace_on_sync = Some(target.clone());
                Ok(journal)
            });
            assert_eq!(fs::metadata(&original)?.ino(), inode);
            assert_ne!(fs::metadata(&target)?.ino(), inode);
            assert_eq!(fs::read(&target)?, before);
            assert_eq!(fs::read(&original)?, before);
            assert_eq!(fs::read(&entry)?, record);
            assert_eq!(fs::read(&partial)?, b"part");
            assert_entry_absent(&dir.join("final"));
            fs::remove_dir_all(dir)?;
            assert!(
                matches!(result, Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidData),
                "{case}"
            );
        }
        Ok(())
    }

    #[test]
    fn replaced_stage_blocks_checkpoint_append_and_ack() -> io::Result<()> {
        checkpoint_after_replacement("stage", false)
    }

    #[test]
    fn replaced_journal_blocks_checkpoint_append_and_ack() -> io::Result<()> {
        checkpoint_after_replacement("journal", false)
    }

    #[test]
    fn replaced_lock_blocks_checkpoint_before_append_and_during_sync() -> io::Result<()> {
        checkpoint_after_replacement("lock", false)?;
        checkpoint_after_replacement("lock", true)
    }

    #[test]
    fn replacement_during_checkpoint_sync_blocks_ack() -> io::Result<()> {
        checkpoint_after_replacement("journal", true)?;
        checkpoint_after_replacement("stage", true)
    }

    fn checkpoint_after_replacement(case: &str, during_sync: bool) -> io::Result<()> {
        use crate::recovery::checkpoint::batch::Attempt;
        let dir = std::env::temp_dir().join(format!(
            "lucifer-checkpoint-swap-{case}-{during_sync}-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let attempt = Attempt {
            job: saved.job,
            nonce: 91,
        };
        let mut receiver = LinuxStore::recover(
            File::open(&dir)?,
            &saved,
            &manifest,
            attempt.nonce,
            |file| {
                let mut journal = load_fixture(file)?;
                journal.saved = Some(saved);
                Ok(journal)
            },
        )
        .unwrap();
        let partial = dir.join(receiver.store.journal.stage_name());
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        let target = match case {
            "journal" => entry.clone(),
            "stage" => partial.clone(),
            "lock" => fixture_lock_path(&dir.join(".lucifer"))?,
            _ => unreachable!(),
        };
        let original = target.with_extension("original");
        if during_sync {
            receiver.store.journal.replace_on_sync = Some(target.clone());
        }
        let mut batch = receiver.batch(&manifest).unwrap();
        let request = batch.request(attempt, 0).unwrap();
        batch.receive(request, b"partmore").unwrap();
        let before = fs::read(&target)?;
        let inode = fs::metadata(&target)?.ino();
        if !during_sync {
            replace_with_copy(&target)?;
        }

        let result = batch.finish();
        assert_eq!(fs::metadata(&original)?.ino(), inode);
        assert_ne!(fs::metadata(&target)?.ino(), inode);
        assert_eq!(fs::read(&target)?, before);
        assert_eq!(fs::read(&original)?, before);
        assert_eq!(fs::read(&entry)?, record);
        assert_eq!(fs::read(&partial)?, b"partmore");
        assert_entry_absent(&dir.join("final"));
        fs::remove_dir_all(dir)?;
        assert_eq!(receiver.store.journal.appended, during_sync.then_some(2));
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidData));
        assert!(receiver.bitmap().missing().eq([0]));
        assert!(receiver.batch(&manifest).is_err());
        Ok(())
    }

    fn recover_at_last_generation(
        dir: &std::path::Path,
        manifest: &Manifest<'_>,
        nonce: u128,
    ) -> io::Result<Coordinator<LinuxStore<Log>>> {
        let saved = fixture_binding(manifest);
        let receiver = LinuxStore::recover(File::open(dir)?, &saved, manifest, nonce, |file| {
            let mut journal = load_fixture(file)?;
            journal.saved = Some(saved);
            journal.replayed = u64::MAX - 1;
            Ok(journal)
        })
        .unwrap();
        assert_eq!(receiver.generation, Some(u64::MAX));
        Ok(receiver)
    }

    #[test]
    fn incomplete_stage_stays_unpublished_at_the_last_correction_generation() -> io::Result<()> {
        use crate::recovery::{
            checkpoint::{
                SourceConfirmation,
                batch::{self, Attempt},
            },
            readback,
        };

        let dir =
            std::env::temp_dir().join(format!("lucifer-incomplete-last-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let store = synced_fixture(&dir)?;
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        let partial = dir.join(store.journal.stage_name());
        let identity = store.journal.stage_identity()?;
        drop(store);

        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let attempt = Attempt {
            job: fixture_binding(&manifest).job,
            nonce: 91,
        };
        let mut receiver = recover_at_last_generation(&dir, &manifest, attempt.nonce)?;
        assert!(receiver.bitmap().missing().eq([0]));
        assert!(matches!(
            receiver.batch(&manifest).unwrap().request(attempt, 0),
            Err(batch::Error::Inactive)
        ));
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        assert!(matches!(
            receiver.commit(&manifest, Some(confirmed), None),
            Err(Error::Verification(readback::Error::Incomplete))
        ));
        assert!(receiver.store.journal.appended.is_none());
        assert!(!receiver.store.journal.intent);
        assert!(!receiver.store.journal.receipt);
        drop(receiver);

        assert_entry_absent(&dir.join("final"));
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
        assert_eq!(fs::read(partial)?, b"part");
        assert_eq!(fs::read(entry)?, record);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn damage_after_revalidation_blocks_publication_without_retransmission() -> io::Result<()> {
        use std::os::unix::fs::FileExt;
        check_recovered_stage_change("damage", b"partmorX", |file| file.write_all_at(b"X", 7))
    }

    #[test]
    fn growth_after_revalidation_blocks_publication() -> io::Result<()> {
        use std::os::unix::fs::FileExt;
        check_recovered_stage_change("growth", b"partmoreX", |file| file.write_all_at(b"X", 8))
    }

    #[test]
    fn truncation_after_revalidation_blocks_publication() -> io::Result<()> {
        check_recovered_stage_change("truncation", b"partmor", |file| file.set_len(7))
    }

    fn check_recovered_stage_change(
        case: &str,
        changed: &[u8],
        change: impl FnOnce(File) -> io::Result<()>,
    ) -> io::Result<()> {
        use crate::recovery::{
            checkpoint::{SourceConfirmation, batch::Attempt},
            readback,
        };

        let dir = std::env::temp_dir().join(format!(
            "lucifer-post-recovery-{case}-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut store = synced_fixture(&dir)?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        let partial = dir.join(store.journal.stage_name());
        let identity = store.journal.stage_identity()?;
        drop(store);

        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let attempt = Attempt {
            job: fixture_binding(&manifest).job,
            nonce: 91,
        };
        let mut receiver = recover_at_last_generation(&dir, &manifest, attempt.nonce)?;
        assert!(receiver.bitmap().missing().next().is_none());

        change(File::options().write(true).open(&partial)?)?;
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        let result = receiver.commit(&manifest, Some(confirmed), None);
        if changed.len() as u64 == manifest.layout().size() {
            assert!(matches!(
                result,
                Err(Error::Verification(readback::Error::Digest))
            ));
        } else {
            assert!(matches!(
                result,
                Err(Error::Verification(readback::Error::Size))
            ));
        }
        assert!(!receiver.store.journal.intent);
        assert!(!receiver.store.journal.receipt);
        assert!(receiver.store.journal.appended.is_none());
        drop(receiver);
        assert_entry_absent(&dir.join("final"));
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
        assert_eq!(fs::read(partial)?, changed);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn independent_digest_mismatch_blocks_publication_after_revalidation() -> io::Result<()> {
        use crate::recovery::{
            checkpoint::{SourceConfirmation, batch::Attempt},
            readback,
        };

        let dir = std::env::temp_dir().join(format!(
            "lucifer-recovery-expectation-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut store = synced_fixture(&dir)?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        let partial = dir.join(store.journal.stage_name());
        let identity = store.journal.stage_identity()?;
        drop(store);

        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let attempt = Attempt {
            job: fixture_binding(&manifest).job,
            nonce: 91,
        };
        let mut receiver = recover_at_last_generation(&dir, &manifest, attempt.nonce)?;
        assert!(receiver.bitmap().missing().next().is_none());

        // Supply the independent digest at commit, after binding validation.
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        let expected = blake3::hash(b"partMORE");
        assert_ne!(expected.as_bytes(), manifest.file_digest());
        assert!(matches!(
            receiver.commit(&manifest, Some(confirmed), Some(expected.as_bytes())),
            Err(Error::Verification(readback::Error::Expectation))
        ));
        // Dropping the expectation cannot revive the failed attempt.
        assert!(matches!(
            receiver.commit(&manifest, Some(confirmed), None),
            Err(Error::Verification(readback::Error::Inactive))
        ));
        assert!(!receiver.store.journal.intent);
        assert!(!receiver.store.journal.receipt);
        assert!(receiver.store.journal.appended.is_none());
        drop(receiver);
        assert_entry_absent(&dir.join("final"));
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
        assert_eq!(fs::read(partial)?, b"partmore");
        fs::remove_dir_all(dir)
    }

    #[test]
    fn complete_stage_publishes_at_the_last_correction_generation() -> io::Result<()> {
        use crate::recovery::{
            checkpoint::{SourceConfirmation, batch::Attempt},
            readback,
        };

        let dir =
            std::env::temp_dir().join(format!("lucifer-last-generation-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut store = synced_fixture(&dir)?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        let partial = dir.join(store.journal.stage_name());
        let identity = store.journal.stage_identity()?;
        drop(store);

        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let attempt = Attempt {
            job: fixture_binding(&manifest).job,
            nonce: 91,
        };
        let mut receiver = recover_at_last_generation(&dir, &manifest, attempt.nonce)?;
        assert!(receiver.bitmap().missing().next().is_none());
        assert!(matches!(
            receiver.commit(&manifest, None, None),
            Err(Error::Verification(readback::Error::Unconfirmed))
        ));
        assert!(!receiver.store.journal.intent);

        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        receiver.commit(&manifest, Some(confirmed), None).unwrap();
        assert!(receiver.store.journal.appended.is_none());
        assert!(receiver.store.journal.receipt);
        assert_entry_absent(&partial);
        let destination = dir.join("final");
        assert!(StageIdentity::from(&fs::metadata(&destination)?) == identity);
        assert_eq!(fs::read(destination)?, b"partmore");
        fs::remove_dir_all(dir)
    }

    #[test]
    fn first_ack_follows_the_synced_correction_generation() -> io::Result<()> {
        use crate::recovery::checkpoint::batch::Attempt;
        let dir = std::env::temp_dir().join(format!("lucifer-generation-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let attempt = Attempt {
            job: saved.job,
            nonce: 91,
        };
        let recover = |replayed| {
            LinuxStore::recover(
                File::open(&dir).unwrap(),
                &saved,
                &manifest,
                attempt.nonce,
                |file| {
                    let mut log = load_fixture(file)?;
                    log.saved = Some(saved);
                    log.replayed = replayed;
                    Ok(log)
                },
            )
        };
        let overflow = recover(u64::MAX).err();
        let mut receiver = recover(41).unwrap();
        let mut batch = receiver.batch(&manifest).unwrap();
        let request = batch.request(attempt, 0).unwrap();
        batch.receive(request, b"partmore").unwrap();
        let ack = batch.finish()?;
        let appended = receiver.store.journal.appended;
        drop(receiver);
        fs::remove_dir_all(dir)?;
        assert_eq!(ack.generation(), 43);
        assert_eq!(appended, Some(43));
        assert!(ack.attempt() == attempt);
        assert!(
            matches!(overflow, Some(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidInput)
        );
        Ok(())
    }

    #[test]
    fn matching_bindings_with_a_wrong_digest_block_recovery_before_correction() -> io::Result<()> {
        check_invalid_recovery_binding("expectation", |binding| {
            binding.expected = Some(*blake3::hash(b"partMORE").as_bytes());
            crate::recovery::reconcile::BindingError::Expectation
        })
    }

    #[test]
    fn matching_bindings_cannot_allow_overwrites_during_recovery() -> io::Result<()> {
        check_invalid_recovery_binding("overwrite", |binding| {
            binding.no_replace = false;
            crate::recovery::reconcile::BindingError::Conflict
        })
    }

    #[test]
    fn matching_bindings_with_a_wrong_manifest_id_block_recovery() -> io::Result<()> {
        check_invalid_recovery_binding("manifest-id", |binding| {
            binding.manifest_id[0] ^= 1;
            crate::recovery::reconcile::BindingError::Conflict
        })
    }

    fn check_invalid_recovery_binding(
        case: &str,
        invalidate: impl FnOnce(&mut Binding<'static>) -> crate::recovery::reconcile::BindingError,
    ) -> io::Result<()> {
        let dir =
            std::env::temp_dir().join(format!("lucifer-binding-{case}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let store = synced_fixture(&dir)?;
        let partial = dir.join(store.journal.stage_name());
        let stage_id = store.journal.stage_identity()?;
        drop(store);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let journal_id = StageIdentity::from(&fs::symlink_metadata(&entry)?);
        let record = fs::read(&entry)?;

        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let valid = fixture_binding(&manifest);
        let mut invalid = valid;
        let expected_error = invalidate(&mut invalid);
        let correction = std::rc::Rc::new(std::cell::OnceCell::new());
        let recover = |request, saved, nonce| {
            LinuxStore::recover(File::open(&dir)?, &request, &manifest, nonce, |file| {
                let mut journal = load_fixture(file)?;
                journal.saved = Some(saved);
                journal.corrected = correction.clone();
                Ok(journal)
            })
        };
        // Correcting only the request still conflicts with the invalid replay data.
        for (nonce, request, expected) in [
            (91, invalid, expected_error),
            (
                92,
                valid,
                crate::recovery::reconcile::BindingError::Conflict,
            ),
        ] {
            match recover(request, invalid, nonce) {
                Err(RecoveryError::Binding(error)) => {
                    assert_eq!(error, expected, "{case} attempt {nonce}")
                }
                Err(e) => panic!("{case} attempt {nonce} expected {expected:?}, got {e:?}"),
                Ok(_) => panic!("{case} attempt {nonce} unexpectedly recovered"),
            }
            assert!(correction.get().is_none());
            assert_entry_absent(&dir.join("final"));
            assert!(
                StageIdentity::from(&fs::symlink_metadata(&partial)?) == stage_id,
                "{case} replaced the stage"
            );
            assert!(
                StageIdentity::from(&fs::symlink_metadata(&entry)?) == journal_id,
                "{case} replaced the journal"
            );
            assert_eq!(fs::read(&partial)?, b"part");
            assert_eq!(fs::read(&entry)?, record);
        }

        // Retry with matching valid request and replay data. Only half the chunk is on disk.
        let receiver = recover(valid, valid, 93)
            .unwrap_or_else(|e| panic!("{case} failed to recover with valid bindings: {e:?}"));
        assert!(StageIdentity::from(&receiver.store.stage.metadata()?) == stage_id);
        assert!(correction.get().unwrap().is_empty());
        assert!(receiver.bitmap().missing().eq([0]));
        assert!(matches!(
            recover(valid, valid, 94),
            Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock
        ));
        drop(receiver);
        fs::remove_dir_all(dir)
    }

    fn recover_empty_replay(
        dir: &std::path::Path,
        manifest: &Manifest<'_>,
    ) -> (
        Coordinator<LinuxStore<Log>>,
        crate::recovery::checkpoint::batch::Attempt,
    ) {
        use crate::recovery::checkpoint::batch::Attempt;

        let saved = fixture_binding(manifest);
        let recover = |nonce, fail_sync| {
            LinuxStore::recover(File::open(dir)?, &saved, manifest, nonce, |file| {
                let mut log = load_fixture(file)?;
                log.saved = Some(saved);
                log.recorded = Some(&[]);
                log.fail_sync = fail_sync;
                Ok(log)
            })
        };

        // Even an empty correction must sync before a plan can be returned.
        assert!(matches!(
            recover(91, true),
            Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::StorageFull
        ));
        let attempt = Attempt {
            job: saved.job,
            nonce: 92,
        };
        let receiver = recover(attempt.nonce, false).unwrap();
        assert!(receiver.store.journal.corrected.get().unwrap().is_empty());
        (receiver, attempt)
    }

    fn zero_byte_fixture(
        case: &str,
    ) -> io::Result<(std::path::PathBuf, std::path::PathBuf, StageIdentity)> {
        let dir =
            std::env::temp_dir().join(format!("lucifer-zero-byte-{case}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let store = create_fixture(
            File::open(&dir)?,
            "final",
            7,
            b"",
            4096,
            |mut file, name, stage| {
                write_fixture(&mut file, name, stage)?;
                Log::recorded(stage)
            },
        )?;
        let partial = dir.join(store.journal.stage_name());
        let identity = store.journal.stage_identity()?;
        drop(store);

        Ok((dir, partial, identity))
    }

    #[test]
    fn growth_after_zero_byte_recovery_blocks_publication() -> io::Result<()> {
        use crate::recovery::{checkpoint::SourceConfirmation, readback};

        let (dir, partial, identity) = zero_byte_fixture("growth")?;
        let encoded = plan(&mut io::empty(), Layout::new(0).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let (mut receiver, attempt) = recover_empty_replay(&dir, &manifest);
        File::options()
            .append(true)
            .open(&partial)?
            .write_all(b"X")?;
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        assert!(matches!(
            receiver.commit(&manifest, Some(confirmed), None),
            Err(Error::Verification(readback::Error::Size))
        ));
        assert!(!receiver.store.journal.intent);
        assert!(!receiver.store.journal.receipt);
        drop(receiver);
        assert_entry_absent(&dir.join("final"));
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
        assert_eq!(fs::read(partial)?, b"X");
        fs::remove_dir_all(dir)
    }

    #[test]
    fn zero_byte_recovery_publishes_after_confirmation_without_retransmission() -> io::Result<()> {
        use crate::recovery::{checkpoint::SourceConfirmation, readback};

        let (dir, partial, identity) = zero_byte_fixture("publish")?;
        let encoded = plan(&mut io::empty(), Layout::new(0).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let (mut receiver, attempt) = recover_empty_replay(&dir, &manifest);
        assert!(receiver.bitmap().missing().next().is_none());
        assert!(matches!(
            receiver.commit(&manifest, None, None),
            Err(Error::Verification(readback::Error::Unconfirmed))
        ));
        assert!(!receiver.store.journal.intent);
        let destination = dir.join("final");
        assert_entry_absent(&destination);

        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        receiver
            .commit(
                &manifest,
                Some(confirmed),
                Some(blake3::hash(b"").as_bytes()),
            )
            .unwrap();
        assert!(receiver.store.journal.appended.is_none());
        assert!(receiver.store.journal.intent);
        assert!(receiver.store.journal.receipt);
        assert_entry_absent(&partial);
        let published = fs::metadata(destination)?;
        assert!(StageIdentity::from(&published) == identity);
        assert_eq!(published.len(), 0);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn empty_replay_requires_resending_even_a_complete_stage() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-empty-replay-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut store = synced_fixture(&dir)?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        let partial = dir.join(store.journal.stage_name());
        drop(store);

        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let (mut receiver, attempt) = recover_empty_replay(&dir, &manifest);
        assert!(receiver.bitmap().missing().eq([0]));
        assert!(receiver.store.journal.appended.is_none());
        assert_eq!(fs::read(partial)?, b"partmore");
        assert_entry_absent(&dir.join("final"));

        let mut batch = receiver.batch(&manifest).unwrap();
        let request = batch.request(attempt, 0).unwrap();
        batch.receive(request, b"partmore").unwrap();
        let ack = batch.finish()?;
        assert!(ack.requests().eq([request]));
        assert!(receiver.bitmap().missing().next().is_none());
        drop(receiver);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn out_of_range_replay_indices_block_recovery_before_correction() -> io::Result<()> {
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        assert_eq!(manifest.layout().count(), 1);
        check_invalid_replay_indices("range", &manifest, &[&[1], &[u32::MAX]])
    }

    #[test]
    fn duplicate_replay_indices_block_recovery_before_correction() -> io::Result<()> {
        let layout = Layout::new(2 * u64::from(crate::layout::CHUNK_SIZE) + 1).unwrap();
        let encoded = crate::manifest::encode(layout, &[0; 32], &[[0; 32]; 3]).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        // Both lists fit the layout. The repeated index need not be adjacent.
        check_invalid_replay_indices("duplicate", &manifest, &[&[0, 0], &[2, 0, 2]])
    }

    fn check_invalid_replay_indices(
        case: &str,
        manifest: &Manifest<'_>,
        records: &[&'static [u32]],
    ) -> io::Result<()> {
        let dir =
            std::env::temp_dir().join(format!("lucifer-replay-{case}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let store = synced_fixture(&dir)?;
        let partial = dir.join(store.journal.stage_name());
        let identity = store.journal.stage_identity()?;
        drop(store);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;

        let binding = fixture_binding(manifest);
        for (nonce, &indices) in (91u128..).zip(records) {
            assert!(indices.len() <= manifest.layout().count() as usize);
            let correction = std::rc::Rc::new(std::cell::OnceCell::new());
            let result =
                LinuxStore::recover(File::open(&dir)?, &binding, manifest, nonce, |file| {
                    let mut journal = load_fixture(file)?;
                    journal.saved = Some(binding);
                    journal.recorded = Some(indices);
                    journal.corrected = correction.clone();
                    Ok(journal)
                });
            assert!(
                matches!(result, Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
            );
            assert!(correction.get().is_none());
            assert_entry_absent(&dir.join("final"));
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
            assert_eq!(fs::read(&partial)?, b"part");
            assert_eq!(fs::read(&entry)?, record);
        }
        fs::remove_dir_all(dir)
    }

    #[test]
    fn omitting_the_saved_digest_blocks_recovery_but_allows_a_correct_retry() -> io::Result<()> {
        check_binding_change_on_retry("omitted", |saved, _| {
            saved.expected = Some(*blake3::hash(b"partmore").as_bytes());
        })
    }

    #[test]
    fn adding_a_valid_digest_blocks_recovery_but_allows_the_original_request() -> io::Result<()> {
        check_binding_change_on_retry("added", |_, retry| {
            retry.expected = Some(*blake3::hash(b"partmore").as_bytes());
        })
    }

    #[test]
    fn replacing_the_saved_digest_blocks_recovery_but_allows_the_original_request() -> io::Result<()>
    {
        check_binding_change_on_retry("replaced-digest", |saved, retry| {
            saved.expected = Some(*blake3::hash(b"partmore").as_bytes());
            retry.expected = Some(*blake3::hash(b"partMORE").as_bytes());
        })
    }

    #[test]
    fn reversing_direction_blocks_recovery_but_allows_the_original_request() -> io::Result<()> {
        use crate::recovery::reconcile::Direction;

        for (case, original, reversed) in [
            ("push-to-pull", Direction::Push, Direction::Pull),
            ("pull-to-push", Direction::Pull, Direction::Push),
        ] {
            check_binding_change_on_retry(case, |saved, retry| {
                saved.direction = original;
                retry.direction = reversed;
            })?;
        }
        Ok(())
    }

    #[test]
    fn changing_the_initiator_blocks_recovery_but_allows_the_original_request() -> io::Result<()> {
        check_binding_change_on_retry("initiator", |_, retry| {
            retry.initiator = b"other-client";
        })
    }

    #[test]
    fn changing_the_agent_blocks_recovery_but_allows_the_original_request() -> io::Result<()> {
        check_binding_change_on_retry("agent", |_, retry| {
            retry.agent = b"other-server";
        })
    }

    #[test]
    fn changing_the_parent_identity_blocks_recovery_but_allows_the_original_request()
    -> io::Result<()> {
        check_binding_change_on_retry("parent", |_, retry| {
            retry.parent = b"other-parent";
        })
    }

    #[test]
    fn changing_the_manifest_id_blocks_recovery_but_allows_the_original_request() -> io::Result<()>
    {
        check_binding_change_on_retry("manifest-id", |_, retry| {
            retry.manifest_id[0] ^= 1;
        })
    }

    #[test]
    fn requesting_overwrite_blocks_recovery_but_allows_the_original_request() -> io::Result<()> {
        check_binding_change_on_retry("overwrite-request", |_, retry| {
            retry.no_replace = false;
        })
    }

    #[test]
    fn changing_the_final_name_blocks_recovery_but_allows_the_original_request() -> io::Result<()> {
        check_binding_change_on_retry("final-name", |_, retry| {
            retry.final_name = "other-final";
        })
    }

    #[test]
    fn journal_under_another_job_id_blocks_recovery_but_allows_the_original_request()
    -> io::Result<()> {
        check_binding_change_on_retry("job-id", |_, retry| {
            retry.job += 1;
        })
    }

    #[test]
    fn shorter_manifest_conflicts_before_stage_size_check() -> io::Result<()> {
        // The replacement describes only the first half of the staged "partmore".
        let encoded = plan(&mut &b"part"[..], Layout::new(4).unwrap(), None).unwrap();
        let shorter = Manifest::parse(&encoded, None).unwrap();
        check_retry_conflict("shorter-manifest", Some(&shorter), |saved, retry| {
            assert!(saved == retry);
            assert_ne!(shorter.id(), saved.manifest_id);
        })
    }

    #[test]
    fn a_valid_replacement_manifest_cannot_reuse_an_existing_job() -> io::Result<()> {
        let encoded = plan(&mut &b"partMORE"[..], Layout::new(8).unwrap(), None).unwrap();
        let replacement = Manifest::parse(&encoded, None).unwrap();
        check_retry_conflict("manifest-only", Some(&replacement), |saved, retry| {
            assert!(saved == retry);
            assert_ne!(replacement.id(), saved.manifest_id);
        })?;
        check_retry_conflict(
            "replacement-manifest",
            Some(&replacement),
            |saved, retry| {
                retry.manifest_id = replacement.id();
                assert_ne!(retry.manifest_id, saved.manifest_id);
                retry.validate_manifest(&replacement).unwrap();
            },
        )
    }

    fn check_binding_change_on_retry(
        case: &str,
        change: impl FnOnce(&mut Binding<'static>, &mut Binding<'static>),
    ) -> io::Result<()> {
        check_retry_conflict(case, None, change)
    }

    fn check_retry_conflict(
        case: &str,
        retry_manifest: Option<&Manifest<'_>>,
        change: impl FnOnce(&mut Binding<'static>, &mut Binding<'static>),
    ) -> io::Result<()> {
        use crate::recovery::reconcile::BindingError;

        let dir = std::env::temp_dir().join(format!("lucifer-retry-{case}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut store = synced_fixture(&dir)?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        let partial = dir.join(store.journal.stage_name());
        let stage_id = store.journal.stage_identity()?;
        drop(store);

        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut saved = fixture_binding(&manifest);
        let mut retry = saved;
        change(&mut saved, &mut retry);
        // Put the intact journal where the retry will find it, so a missing
        // entry cannot mask a conflict with the job ID supplied by the loader.
        let entry = dir.join(".lucifer").join(format!("job-{:032x}", saved.job));
        let retry_entry = entry.with_file_name(format!("job-{:032x}", retry.job));
        let journal_id = StageIdentity::from(&fs::symlink_metadata(&entry)?);
        let record = fs::read(&entry)?;
        if saved.job != retry.job {
            fs::rename(&entry, &retry_entry)?;
        }
        let correction = std::rc::Rc::new(std::cell::OnceCell::new());
        let recover = |request, presented, nonce| {
            LinuxStore::recover(File::open(&dir)?, request, presented, nonce, |file| {
                let mut journal = load_fixture(file)?;
                journal.saved = Some(saved);
                journal.corrected = correction.clone();
                Ok(journal)
            })
        };
        match recover(&retry, retry_manifest.unwrap_or(&manifest), 91) {
            Err(RecoveryError::Binding(BindingError::Conflict)) => {}
            Err(e) => panic!("{case} expected a binding conflict, got {e:?}"),
            Ok(_) => panic!("{case} expected a binding conflict, but recovery succeeded"),
        }
        assert!(correction.get().is_none());
        assert!(
            StageIdentity::from(&fs::symlink_metadata(&partial)?) == stage_id,
            "{case} replaced the stage"
        );
        assert_eq!(fs::read(&partial)?, b"partmore");
        assert_entry_absent(&dir.join(saved.final_name));
        assert_entry_absent(&dir.join(retry.final_name));

        assert!(
            StageIdentity::from(&fs::symlink_metadata(&retry_entry)?) == journal_id,
            "{case} replaced the journal"
        );
        assert_eq!(fs::read(&retry_entry)?, record);
        if saved.job != retry.job {
            assert_entry_absent(&entry);
            fs::rename(&retry_entry, &entry)?;
        }
        let receiver = recover(&saved, &manifest, 92)
            .unwrap_or_else(|e| panic!("{case} failed to recover the original request with {e:?}"));
        assert_eq!(correction.get().unwrap(), &[0]);
        assert!(receiver.bitmap().missing().next().is_none());
        drop(receiver);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn binding_conflict_precedes_stage_lookup_size_and_generation_checks() -> io::Result<()> {
        use crate::recovery::reconcile::BindingError;
        let dir = std::env::temp_dir().join(format!("lucifer-binding-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        let log = load_fixture(File::open(&entry)?)?;
        let path = dir.join(log.stage_name());
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let wrong = Binding {
            source: b"other",
            ..saved
        };
        let correction = std::rc::Rc::new(std::cell::OnceCell::new());
        let recover = |request, presented, generation, nonce| {
            LinuxStore::recover(
                File::open(&dir).unwrap(),
                request,
                presented,
                nonce,
                |file| {
                    let mut journal = load_fixture(file)?;
                    journal.saved = Some(saved);
                    journal.replayed = generation;
                    journal.corrected = correction.clone();
                    Ok(journal)
                },
            )
        };
        let assert_conflict = |case: &str, error: Option<RecoveryError>| -> io::Result<()> {
            assert!(
                matches!(error, Some(RecoveryError::Binding(BindingError::Conflict))),
                "{case}: {error:?}"
            );
            assert!(correction.get().is_none(), "{case}");
            assert_eq!(fs::read(&entry)?, record, "{case}");
            assert_entry_absent(&dir.join("final"));
            Ok(())
        };

        let initial = fs::read(&path)?;
        let exhausted = recover(&wrong, &manifest, u64::MAX, 91).err();
        assert_conflict("generation limit", exhausted)?;
        assert_eq!(fs::read(&path)?, initial);

        fs::write(&path, b"partmore!")?;
        let oversized = recover(&wrong, &manifest, 0, 92).err();
        assert_conflict("oversized stage", oversized)?;
        assert_eq!(fs::read(&path)?, b"partmore!");

        let moved = dir.join("moved");
        fs::rename(&path, &moved)?;
        let missing = recover(&wrong, &manifest, 0, 93).err();
        assert_conflict("missing stage", missing)?;
        assert_entry_absent(&path);
        assert_eq!(fs::read(&moved)?, b"partmore!");

        let replacement = plan(&mut &b"partMORE"[..], Layout::new(8).unwrap(), None).unwrap();
        let other = Manifest::parse(&replacement, None).unwrap();
        assert_ne!(other.id(), saved.manifest_id);
        let mismatched = recover(&saved, &other, 0, 94).err();
        assert_conflict("manifest mismatch", mismatched)?;
        assert_entry_absent(&path);
        assert_eq!(fs::read(&moved)?, b"partmore!");

        for (nonce, generation) in [(95, 0), (96, u64::MAX)] {
            let error = recover(&saved, &manifest, generation, nonce).err();
            assert!(
                matches!(&error, Some(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::NotFound),
                "generation {generation}, got {error:?}"
            );
            assert_entry_absent(&path);
            assert!(correction.get().is_none());
            assert_eq!(fs::read(&moved)?, b"partmore!");
            assert_eq!(fs::read(&entry)?, record);
            assert_entry_absent(&dir.join("final"));
        }

        fs::rename(&moved, &path)?;
        for (nonce, generation) in [(97, 0), (98, u64::MAX)] {
            let error = recover(&saved, &manifest, generation, nonce).err();
            assert!(
                matches!(&error, Some(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidData),
                "generation {generation}, got {error:?}"
            );
            assert!(correction.get().is_none());
            assert_eq!(fs::read(&path)?, b"partmore!");
            assert_eq!(fs::read(&entry)?, record);
            assert_entry_absent(&dir.join("final"));
        }

        // Only the fixture removes the extra byte before retrying.
        File::options()
            .write(true)
            .open(&path)?
            .set_len(manifest.layout().size())?;
        assert!(matches!(
            recover(&saved, &manifest, u64::MAX, 99),
            Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(correction.get().is_none());
        assert_eq!(fs::read(&path)?, b"partmore");
        assert_eq!(fs::read(&entry)?, record);
        assert_entry_absent(&dir.join("final"));

        // Replay the last generation that still leaves room for a correction.
        let receiver = recover(&saved, &manifest, u64::MAX - 1, 100).unwrap();
        assert_eq!(receiver.generation, Some(u64::MAX));
        assert!(StageIdentity::from(&receiver.store.stage.metadata()?) == log.stage_identity()?);
        assert_eq!(correction.get().unwrap(), &[0]);
        assert!(receiver.bitmap().missing().next().is_none());
        drop(receiver);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn journal_replacement_during_replay_blocks_correction_and_preserves_evidence() -> io::Result<()>
    {
        replay_with_replacement("journal")
    }

    #[test]
    fn lock_replacement_during_replay_blocks_correction_and_preserves_evidence() -> io::Result<()> {
        replay_with_replacement("lock")
    }

    #[test]
    fn stage_replacement_during_replay_blocks_correction_and_preserves_evidence() -> io::Result<()>
    {
        replay_with_replacement("stage")
    }

    fn replay_with_replacement(case: &str) -> io::Result<()> {
        use crate::recovery::{
            checkpoint::{SourceConfirmation, batch::Attempt},
            readback,
        };
        let dir =
            std::env::temp_dir().join(format!("lucifer-replay-swap-{case}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let log = load_fixture(File::open(&entry)?)?;
        let partial = dir.join(log.stage_name());
        let target = match case {
            "stage" => partial.clone(),
            "journal" => entry.clone(),
            "lock" => fixture_lock_path(&dir.join(".lucifer"))?,
            _ => unreachable!(),
        };
        let moved = target.with_extension("original");
        let original = StageIdentity::from(&fs::symlink_metadata(&target)?);
        let before = fs::read(&target)?;
        let record = fs::read(&entry)?;
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let correction = std::rc::Rc::new(std::cell::OnceCell::new());
        let load = |file| -> io::Result<Log> {
            let mut journal = load_fixture(file)?;
            journal.saved = Some(saved);
            journal.corrected = correction.clone();
            Ok(journal)
        };
        let first = Attempt {
            job: saved.job,
            nonce: 91,
        };
        let mut replacement = None;
        let result =
            LinuxStore::recover(File::open(&dir)?, &saved, &manifest, first.nonce, |file| {
                let journal = load(file)?;
                replace_with_copy(&target)?;
                // Keep the copy alive so unlinking it cannot recycle its inode.
                replacement = Some(File::open(&target)?);
                Ok(journal)
            });
        let error = result.err();
        let copy = StageIdentity::from(&replacement.as_ref().unwrap().metadata()?);
        assert!(copy != original);
        assert!(StageIdentity::from(&fs::symlink_metadata(&moved)?) == original);
        let assert_copy = |path: &std::path::Path, phase: &str| -> io::Result<()> {
            assert!(
                StageIdentity::from(&fs::symlink_metadata(path)?) == copy,
                "{case} after {phase}"
            );
            assert_eq!(fs::read(path)?, before, "{case} after {phase}");
            Ok(())
        };
        assert_copy(&target, "replay rejection")?;
        assert_eq!(fs::read(&entry)?, record);
        assert_eq!(fs::read(&moved)?, before);
        assert_eq!(fs::read(&partial)?, b"part");
        let original_stage = if target == partial { &moved } else { &partial };
        assert!(StageIdentity::from(&fs::metadata(original_stage)?) == log.stage_identity()?);
        assert_entry_absent(&dir.join("final"));
        assert!(correction.get().is_none());
        assert!(
            matches!(error, Some(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
        );

        // Restore the original entry without overwriting the rejected copy.
        let rejected = dir.join("rejected");
        fs::rename(&target, &rejected)?;
        fs::rename(&moved, &target)?;
        let retry = Attempt {
            job: saved.job,
            nonce: 92,
        };
        let mut receiver =
            LinuxStore::recover(File::open(&dir)?, &saved, &manifest, retry.nonce, load)
                .unwrap_or_else(|e| panic!("retry after restoring {case}: {e:?}"));
        assert!(StageIdentity::from(&receiver.store.stage.metadata()?) == log.stage_identity()?);
        assert!(correction.get().unwrap().is_empty());
        assert!(receiver.bitmap().missing().eq([0]));
        assert_eq!(fs::read(&partial)?, b"part");
        assert_copy(&rejected, "recovery")?;
        assert_entry_absent(&dir.join("final"));

        let mut batch = receiver.batch(&manifest).unwrap();
        let request = batch.request(retry, 0).unwrap();
        batch.receive(request, b"partmore").unwrap();
        let ack = batch.finish()?;
        assert!(ack.attempt() == retry);
        assert!(ack.requests().eq([request]));
        assert_eq!(ack.generation(), 2);
        assert_eq!(receiver.store.journal.appended, Some(ack.generation()));
        assert!(receiver.bitmap().missing().next().is_none());
        assert!(StageIdentity::from(&fs::symlink_metadata(&partial)?) == log.stage_identity()?);
        assert_eq!(fs::read(&partial)?, b"partmore");
        assert_copy(&rejected, "checkpoint")?;
        assert_entry_absent(&dir.join("final"));

        let confirm = |attempt| SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        let destination = dir.join("final");
        assert!(matches!(
            receiver.commit(&manifest, Some(confirm(first)), None),
            Err(Error::Verification(readback::Error::Unconfirmed))
        ));
        assert!(!receiver.store.journal.intent);
        assert!(!receiver.store.journal.receipt);
        assert_entry_absent(&destination);
        assert_copy(&rejected, "stale confirmation rejection")?;
        assert_eq!(fs::read(&partial)?, b"partmore");

        receiver
            .commit(&manifest, Some(confirm(retry)), None)
            .unwrap();
        assert!(receiver.store.journal.intent);
        assert!(receiver.store.journal.receipt);
        assert_entry_absent(&partial);
        assert!(StageIdentity::from(&fs::symlink_metadata(&destination)?) == log.stage_identity()?);
        assert_eq!(fs::read(&destination)?, b"partmore");
        assert_copy(&rejected, "publication")?;
        drop(receiver);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn destination_created_during_correction_sync_blocks_recovery_plan() -> io::Result<()> {
        recover_with_destination_conflict(false)
    }

    #[test]
    fn destination_created_during_replay_blocks_correction() -> io::Result<()> {
        recover_with_destination_conflict(true)
    }

    fn recover_with_destination_conflict(during_replay: bool) -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "lucifer-late-conflict-{during_replay}-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let store = synced_fixture(&dir)?;
        let partial = dir.join(store.journal.stage_name());
        let identity = store.journal.stage_identity()?;
        drop(store);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        let destination = dir.join("final");
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let correction = std::rc::Rc::new(std::cell::OnceCell::new());
        let result = LinuxStore::recover(File::open(&dir)?, &saved, &manifest, 91, |file| {
            let mut journal = load_fixture(file)?;
            journal.saved = Some(saved);
            journal.corrected = correction.clone();
            if during_replay {
                File::create_new(&destination)?.write_all(b"other")?;
            } else {
                journal.create_on_sync = Some(destination.clone());
            }
            Ok(journal)
        });
        assert_eq!(correction.get().is_none(), during_replay);
        assert_eq!(fs::read(&entry)?, record);
        assert_eq!(fs::read(&partial)?, b"part");
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
        assert_eq!(fs::read(&destination)?, b"other");
        fs::remove_dir_all(dir)?;
        assert!(
            matches!(result, Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists)
        );
        Ok(())
    }

    #[test]
    fn occupied_destination_blocks_recovery_before_correction() -> io::Result<()> {
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        for case in ["matching", "dangling"] {
            let dir =
                std::env::temp_dir().join(format!("lucifer-resume-{case}-{}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            drop(synced_fixture(&dir)?);
            let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
            let record = fs::read(&entry)?;
            let log = load_fixture(File::open(&entry)?)?;
            let partial = dir.join(log.stage_name());
            let destination = dir.join("final");
            if case == "matching" {
                fs::write(&partial, b"partmore")?;
                fs::write(&destination, b"partmore")?;
            } else {
                symlink("missing", &destination)?;
            }
            let before = fs::read(&partial)?;
            let inode = fs::symlink_metadata(&destination)?.ino();
            let correction = std::rc::Rc::new(std::cell::OnceCell::new());
            let result = LinuxStore::recover(File::open(&dir)?, &saved, &manifest, 91, |file| {
                let mut journal = load_fixture(file)?;
                journal.saved = Some(saved);
                journal.corrected = correction.clone();
                Ok(journal)
            });
            let error = result.err();
            assert_eq!(fs::read(&entry)?, record);
            assert_eq!(fs::read(&partial)?, before);
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == log.stage_identity()?);
            assert_eq!(fs::symlink_metadata(&destination)?.ino(), inode);
            if case == "matching" {
                assert_eq!(fs::read(&destination)?, b"partmore");
            } else {
                assert_eq!(
                    fs::read_link(&destination)?,
                    std::path::Path::new("missing")
                );
            }
            fs::remove_dir_all(dir)?;
            assert!(correction.get().is_none(), "{case}");
            assert!(
                matches!(error, Some(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists),
                "{case}"
            );
        }
        Ok(())
    }

    #[test]
    fn oversized_stage_preserves_the_suffix_without_recording_progress() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-oversize-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let log = load_fixture(File::open(&entry)?)?;
        let partial = dir.join(log.stage_name());
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        fs::write(&partial, b"partmore!")?;
        let correction = std::rc::Rc::new(std::cell::OnceCell::new());
        let result = LinuxStore::recover(File::open(&dir)?, &saved, &manifest, 91, |file| {
            let mut journal = load_fixture(file)?;
            journal.saved = Some(saved);
            journal.corrected = correction.clone();
            Ok(journal)
        });
        let error = result.err();
        assert_eq!(fs::read(&partial)?, b"partmore!");
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == log.stage_identity()?);
        assert_entry_absent(&dir.join("final"));
        fs::remove_dir_all(dir)?;
        assert!(correction.get().is_none());
        assert!(
            matches!(error, Some(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
        );
        Ok(())
    }

    #[test]
    fn failed_correction_write_skips_sync_and_releases_the_lock() -> io::Result<()> {
        let dir =
            std::env::temp_dir().join(format!("lucifer-correction-write-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let recover = |nonce, fail_correction_write| {
            LinuxStore::recover(
                File::open(&dir).unwrap(),
                &saved,
                &manifest,
                nonce,
                |file| {
                    let mut log = load_fixture(file)?;
                    log.saved = Some(saved);
                    log.fail_correction_write = fail_correction_write;
                    Ok(log)
                },
            )
        };

        // Log::sync asserts that write_correction completed successfully.
        assert!(matches!(
            recover(91, true),
            Err(RecoveryError::Io(e)) if e.raw_os_error() == Some(libc::EDQUOT)
        ));
        let receiver = recover(92, false).unwrap();
        assert!(receiver.bitmap().missing().eq([0]));
        assert_eq!(
            fs::read(dir.join(receiver.store.journal.stage_name()))?,
            b"part"
        );
        drop(receiver);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn recovery_reuses_only_the_recorded_tail_of_an_intact_stage() -> io::Result<()> {
        check_two_chunk_recovery("recorded-tail", &[1], StageChange::Intact, &[0])
    }

    #[test]
    fn recovery_resends_only_the_damaged_tail_before_publication() -> io::Result<()> {
        check_two_chunk_recovery(
            "damaged-tail",
            &[0, 1],
            StageChange::FlipBit(crate::layout::CHUNK_SIZE),
            &[1],
        )
    }

    #[test]
    fn recovery_resends_only_the_damaged_first_chunk_before_publication() -> io::Result<()> {
        // Corrupt the last byte before the intact one-byte tail.
        check_two_chunk_recovery(
            "damaged-first",
            &[0, 1],
            StageChange::FlipBit(crate::layout::CHUNK_SIZE - 1),
            &[0],
        )
    }

    #[test]
    fn recovery_restores_only_the_truncated_tail_before_publication() -> io::Result<()> {
        check_two_chunk_recovery("truncated-tail", &[0, 1], StageChange::TruncateTail, &[1])
    }

    #[test]
    fn recovery_checkpoints_both_damaged_chunks_in_reverse_reply_order() -> io::Result<()> {
        check_two_chunk_recovery("damaged-both", &[0, 1], StageChange::DamageBoth, &[1, 0])
    }

    enum StageChange {
        DamageBoth,
        Intact,
        FlipBit(u32),
        TruncateTail,
    }

    fn two_chunk_bytes() -> Vec<u8> {
        let mut bytes = vec![7; crate::layout::CHUNK_SIZE as usize];
        bytes.push(42);
        bytes
    }

    fn two_chunk_stage(
        dir: &std::path::Path,
        change: StageChange,
    ) -> io::Result<(Vec<u8>, std::path::PathBuf)> {
        let split = crate::layout::CHUNK_SIZE as usize;
        let bytes = two_chunk_bytes();
        let mut store = create_fixture(
            File::open(dir)?,
            "final",
            7,
            &bytes,
            4096,
            |mut file, name, stage| {
                write_fixture(&mut file, name, stage)?;
                Log::recorded(stage)
            },
        )?;
        store.stage().write_all(&bytes)?;
        match change {
            StageChange::Intact => {}
            StageChange::DamageBoth => {
                use std::os::unix::fs::FileExt;
                // Overwrite one byte on each side of the chunk boundary.
                store.stage.write_all_at(&[0, 0], (split - 1) as u64)?;
            }
            StageChange::FlipBit(offset) => {
                use std::os::unix::fs::FileExt;
                store
                    .stage
                    .write_all_at(&[bytes[offset as usize] ^ 1], u64::from(offset))?;
            }
            StageChange::TruncateTail => store.stage.set_len(split as u64)?,
        }
        store.sync_data()?;
        let partial = dir.join(store.journal.stage_name());
        drop(store);

        Ok((bytes, partial))
    }

    #[test]
    fn bad_first_chunk_leaves_the_pending_tail_unacknowledged_on_restart() -> io::Result<()> {
        check_bad_first_chunk("bad-first", TailState::Pending)
    }

    #[test]
    fn bad_first_chunk_preserves_the_acknowledged_tail_on_restart() -> io::Result<()> {
        check_bad_first_chunk("bad-first-acked-tail", TailState::Acknowledged)
    }

    #[test]
    fn restart_discards_an_acknowledged_tail_damaged_after_a_bad_first_chunk() -> io::Result<()> {
        check_bad_first_chunk("bad-first-damaged-tail", TailState::DamagedAfterAck)
    }

    enum TailState {
        Pending,
        Acknowledged,
        DamagedAfterAck,
    }

    fn check_bad_first_chunk(case: &str, state: TailState) -> io::Result<()> {
        use crate::recovery::{
            checkpoint::{
                SourceConfirmation,
                batch::{Attempt, Error as BatchError},
            },
            readback,
        };

        let checkpoint_tail = !matches!(state, TailState::Pending);
        let reuse_tail = matches!(state, TailState::Acknowledged);

        let dir = std::env::temp_dir().join(format!("lucifer-{case}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let (mut bytes, partial) = two_chunk_stage(&dir, StageChange::DamageBoth)?;
        let split = crate::layout::CHUNK_SIZE as usize;
        let encoded = plan(
            &mut bytes.as_slice(),
            Layout::new(bytes.len() as u64).unwrap(),
            None,
        )
        .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let recover = |nonce, generation, recorded: &'static [u32]| {
            LinuxStore::recover(File::open(&dir)?, &saved, &manifest, nonce, |file| {
                let mut log = load_fixture(file)?;
                log.saved = Some(saved);
                log.replayed = generation;
                log.expected_append_indices = Some(&[1]);
                log.recorded = Some(recorded);
                Ok(log)
            })
        };
        let attempt = Attempt {
            job: saved.job,
            nonce: 91,
        };
        let mut receiver = recover(attempt.nonce, 0, &[0, 1]).unwrap();
        assert!(receiver.store.journal.corrected.get().unwrap().is_empty());
        let mut batch = receiver.batch(&manifest).unwrap();
        let first = batch.request(attempt, 0).unwrap();
        let tail = batch.request(attempt, 1).unwrap();
        batch.receive(tail, &bytes[split..]).unwrap();
        if checkpoint_tail {
            let ack = batch
                .flush_if_due(batch.deadline().unwrap(), false)?
                .unwrap();
            assert_eq!(ack.generation(), 2);
            assert!(ack.requests().eq([tail]));
        }
        bytes[0] ^= 1;
        assert!(matches!(
            batch.receive(first, &bytes[..split]),
            Err(BatchError::Digest)
        ));
        assert!(matches!(batch.finish(), Err(e) if e.kind() == io::ErrorKind::BrokenPipe));
        let appended = receiver.store.journal.appended;
        assert_eq!(appended, checkpoint_tail.then_some(2));
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        assert!(matches!(
            receiver.commit(&manifest, Some(confirmed), None),
            Err(Error::Verification(readback::Error::Inactive))
        ));
        assert!(!receiver.store.journal.intent);
        drop(receiver);

        // The valid tail reached the stage even if it was never acknowledged.
        bytes[0] ^= 1;
        bytes[split - 1] = 0;
        assert_eq!(fs::read(&partial)?, bytes);
        assert_entry_absent(&dir.join("final"));
        if matches!(state, TailState::DamagedAfterAck) {
            use std::os::unix::fs::FileExt;
            let file = File::options().write(true).open(&partial)?;
            file.write_all_at(&[bytes[split] ^ 1], split as u64)?;
            file.sync_data()?;
        }
        let retry = Attempt {
            nonce: 92,
            ..attempt
        };
        let recorded: &[u32] = if checkpoint_tail { &[1] } else { &[] };
        let mut receiver = recover(retry.nonce, appended.unwrap_or(1), recorded).unwrap();
        let corrected: &[u32] = if reuse_tail { &[1] } else { &[] };
        assert_eq!(receiver.store.journal.corrected.get().unwrap(), corrected);
        let missing: &[u32] = if reuse_tail { &[0] } else { &[0, 1] };
        assert!(receiver.bitmap().missing().eq(missing.iter().copied()));
        let mut batch = receiver.batch(&manifest).unwrap();
        batch.request(retry, 0).unwrap();
        if reuse_tail {
            assert!(matches!(
                batch.request(retry, 1),
                Err(BatchError::Duplicate)
            ));
        } else {
            batch.request(retry, 1).unwrap();
        }
        drop(batch);
        drop(receiver);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn restart_after_tail_ack_publishes_without_retransmission() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_publishes_without_retransmission",
            TailRestart::Acknowledged,
        )
    }

    #[test]
    fn restart_before_tail_ack_requests_only_the_unrecorded_tail() -> io::Result<()> {
        check_tail_restart(
            "restart_before_tail_ack_requests_only_the_unrecorded_tail",
            TailRestart::Pending,
        )
    }

    #[test]
    fn restart_before_tail_ack_requests_both_chunks_if_first_is_damaged() -> io::Result<()> {
        check_tail_restart(
            "restart_before_tail_ack_requests_both_chunks_if_first_is_damaged",
            TailRestart::PendingWithDamagedFirst,
        )
    }

    #[test]
    fn restart_after_tail_ack_requests_only_the_damaged_first_chunk() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_requests_only_the_damaged_first_chunk",
            TailRestart::AcknowledgedWithDamagedFirst,
        )
    }

    #[test]
    fn restart_after_tail_ack_preserves_an_occupied_destination_and_the_stage() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_preserves_an_occupied_destination_and_the_stage",
            TailRestart::OccupiedDestination,
        )
    }

    #[test]
    fn restart_after_tail_ack_rejects_a_byte_identical_stage_copy() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_rejects_a_byte_identical_stage_copy",
            TailRestart::StageCopy,
        )
    }

    #[test]
    fn restart_after_tail_ack_requires_a_single_stage_link() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_requires_a_single_stage_link",
            TailRestart::LinkedStage,
        )
    }

    #[test]
    fn restart_after_tail_ack_requires_owner_only_stage_permissions() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_requires_owner_only_stage_permissions",
            TailRestart::PermissiveStage,
        )
    }

    #[test]
    fn restart_after_tail_ack_requires_the_missing_journal_before_publication() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_requires_the_missing_journal_before_publication",
            TailRestart::MissingJournal,
        )
    }

    #[test]
    fn restart_after_tail_ack_rejects_truncated_stage_records() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_rejects_truncated_stage_records",
            TailRestart::TruncatedRecord,
        )
    }

    #[test]
    fn restart_after_tail_ack_rejects_another_jobs_stage_name() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_rejects_another_jobs_stage_name",
            TailRestart::RedirectedStage,
        )
    }

    #[test]
    fn restart_after_tail_ack_rejects_invalid_utf8_in_the_stage_name() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_rejects_invalid_utf8_in_the_stage_name",
            TailRestart::InvalidStageUtf8,
        )
    }

    #[test]
    fn restart_after_tail_ack_requires_the_destination_lock_before_replay() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_requires_the_destination_lock_before_replay",
            TailRestart::BusyDestination,
        )
    }

    #[test]
    fn restart_after_tail_ack_is_blocked_by_another_job_on_the_same_destination() -> io::Result<()>
    {
        check_tail_restart(
            "restart_after_tail_ack_is_blocked_by_another_job_on_the_same_destination",
            TailRestart::OtherJob,
        )
    }

    #[test]
    fn restart_after_tail_ack_preserves_an_independent_destination_lock() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_preserves_an_independent_destination_lock",
            TailRestart::IndependentDestination,
        )
    }

    #[test]
    fn restart_after_tail_ack_respects_ascii_case_alias_locks() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_respects_ascii_case_alias_locks",
            TailRestart::CaseAlias,
        )
    }

    #[test]
    fn restart_after_tail_ack_isolates_same_name_locks_by_parent() -> io::Result<()> {
        check_tail_restart(
            "restart_after_tail_ack_isolates_same_name_locks_by_parent",
            TailRestart::IndependentParent,
        )
    }

    enum TailRestart {
        IndependentParent,
        CaseAlias,
        IndependentDestination,
        OtherJob,
        BusyDestination,
        InvalidStageUtf8,
        RedirectedStage,
        TruncatedRecord,
        MissingJournal,
        PermissiveStage,
        LinkedStage,
        StageCopy,
        OccupiedDestination,
        Acknowledged,
        AcknowledgedWithDamagedFirst,
        Pending,
        PendingWithDamagedFirst,
    }

    fn check_tail_restart(case: &str, state: TailRestart) -> io::Result<()> {
        use crate::recovery::checkpoint::{
            SourceConfirmation,
            batch::{Attempt, Error as BatchError},
        };
        use std::{os::unix::fs::OpenOptionsExt, process::Command};

        const CHILD: &str = "LUCIFER_TEST_TAIL_REPAIR";
        const WRITTEN: i32 = 41;
        const ACKED: i32 = 42;
        let acknowledged = matches!(
            state,
            TailRestart::Acknowledged
                | TailRestart::AcknowledgedWithDamagedFirst
                | TailRestart::IndependentParent
                | TailRestart::IndependentDestination
                | TailRestart::CaseAlias
                | TailRestart::OtherJob
                | TailRestart::BusyDestination
                | TailRestart::OccupiedDestination
                | TailRestart::StageCopy
                | TailRestart::LinkedStage
                | TailRestart::PermissiveStage
                | TailRestart::InvalidStageUtf8
                | TailRestart::RedirectedStage
                | TailRestart::TruncatedRecord
                | TailRestart::MissingJournal
        );
        let damaged_first = matches!(
            state,
            TailRestart::PendingWithDamagedFirst | TailRestart::AcknowledgedWithDamagedFirst
        );
        let child_dir = std::env::var_os(CHILD);
        let dir = child_dir
            .as_ref()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("lucifer-{case}-{}", std::process::id()))
            });
        let split = crate::layout::CHUNK_SIZE;
        let (bytes, partial) = if child_dir.is_some() {
            (two_chunk_bytes(), None)
        } else {
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let (bytes, partial) = two_chunk_stage(&dir, StageChange::FlipBit(split))?;
            (bytes, Some(partial))
        };
        let encoded = plan(
            &mut bytes.as_slice(),
            Layout::new(bytes.len() as u64).unwrap(),
            None,
        )
        .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let recover = |attempt: Attempt, generation, recorded: &'static [u32]| {
            LinuxStore::recover(
                File::open(&dir)?,
                &saved,
                &manifest,
                attempt.nonce,
                |file| {
                    let mut log = load_fixture(file)?;
                    log.saved = Some(saved);
                    log.replayed = generation;
                    log.recorded = Some(recorded);
                    log.expected_append_indices = Some(&[1]);
                    Ok(log)
                },
            )
        };
        let retry = Attempt {
            job: saved.job,
            nonce: 92,
        };
        let Some(partial) = partial else {
            let mut receiver = recover(retry, 2, &[0, 1]).unwrap();
            assert!(receiver.bitmap().missing().eq([1]));
            let mut batch = receiver.batch(&manifest).unwrap();
            let tail = batch.request(retry, 1).unwrap();
            batch.receive(tail, &bytes[split as usize..]).unwrap();
            if !acknowledged {
                // Exit with the tail write still pending in the batch.
                std::process::exit(WRITTEN);
            }
            let ack = batch.finish()?;
            assert_eq!(ack.generation(), 4);
            assert!(ack.requests().eq([tail]));
            // Exit while holding the lock, before receiving source confirmation.
            std::process::exit(ACKED);
        };

        let stage_id = StageIdentity::from(&fs::symlink_metadata(&partial)?);
        let status = Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg(std::thread::current().name().unwrap())
            .env(CHILD, &dir)
            .status()?;
        assert_eq!(
            status.code(),
            Some(if acknowledged { ACKED } else { WRITTEN })
        );
        assert_entry_absent(&dir.join("final"));
        assert!(StageIdentity::from(&fs::symlink_metadata(&partial)?) == stage_id);
        assert_eq!(fs::read(&partial)?, bytes);

        if damaged_first {
            use std::os::unix::fs::FileExt;
            let file = File::options().write(true).open(&partial)?;
            file.write_all_at(&[bytes[0] ^ 1], 0)?;
            file.sync_data()?;
        }

        let mut attempt = Attempt { nonce: 93, ..retry };
        let mut other_files = None;
        let other_job = saved.job + 1;
        let mut create_other = |parent: &std::path::Path, destination| -> io::Result<_> {
            let mut other = create_fixture(
                File::open(parent)?,
                destination,
                other_job,
                b"other",
                4096,
                |mut file, name, stage| {
                    write_fixture(&mut file, name, stage)?;
                    Log::recorded(stage)
                },
            )?;
            other.stage().write_all(b"other")?;
            let journal = parent
                .join(".lucifer")
                .join(format!("job-{other_job:032x}"));
            other_files = Some((
                parent.join(other.journal.stage_name()),
                fs::read(&journal)?,
                journal,
            ));
            Ok(other)
        };
        let other_parent = dir.join("other-parent");
        let independent = match state {
            TailRestart::IndependentDestination | TailRestart::RedirectedStage => {
                Some((&dir, "sibling"))
            }
            TailRestart::IndependentParent => {
                fs::DirBuilder::new().mode(0o700).create(&other_parent)?;
                Some((&other_parent, saved.final_name))
            }
            _ => None,
        };
        let independent = independent
            .map(|(parent, name)| create_other(parent, name).map(|holder| (parent, name, holder)))
            .transpose()?;
        if matches!(
            state,
            TailRestart::BusyDestination | TailRestart::CaseAlias | TailRestart::OtherJob
        ) {
            let entry = dir
                .join(".lucifer")
                .join(format!("job-{:032x}", attempt.job));
            let record = fs::read(&entry)?;
            let holder = if matches!(state, TailRestart::CaseAlias) {
                create_other(&dir, "FiNaL")?
            } else if matches!(state, TailRestart::OtherJob) {
                create_other(&dir, saved.final_name)?
            } else {
                LinuxStore::resume(File::open(&dir)?, "final", saved.job, load_fixture)?
            };
            let blocked = LinuxStore::<Log>::recover(
                File::open(&dir)?,
                &saved,
                &manifest,
                attempt.nonce,
                |_| panic!("journal replayed while another receiver holds the destination lock"),
            );
            assert!(matches!(
                blocked,
                Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock
            ));
            assert_entry_absent(&dir.join("final"));
            assert_eq!(fs::read(&entry)?, record);
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == stage_id);
            assert_eq!(fs::read(&partial)?, bytes);
            drop(holder);
            attempt.nonce = 94;
        }
        if matches!(state, TailRestart::OccupiedDestination) {
            let destination = dir.join("final");
            File::create_new(&destination)?.write_all(b"other")?;
            let destination_id = StageIdentity::from(&fs::metadata(&destination)?);
            assert!(matches!(
                recover(attempt, 4, &[0, 1]),
                Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists
            ));
            assert!(StageIdentity::from(&fs::metadata(&destination)?) == destination_id);
            assert_eq!(fs::read(&destination)?, b"other");
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == stage_id);
            assert_eq!(fs::read(&partial)?, bytes);

            // Move the conflicting file aside and retry without retransmission.
            fs::rename(destination, dir.join("other"))?;
            attempt.nonce = 94;
        }
        if matches!(
            state,
            TailRestart::MissingJournal
                | TailRestart::InvalidStageUtf8
                | TailRestart::RedirectedStage
                | TailRestart::TruncatedRecord
        ) {
            let entry = dir
                .join(".lucifer")
                .join(format!("job-{:032x}", attempt.job));
            let record = fs::read(&entry)?;
            if !matches!(state, TailRestart::MissingJournal) {
                let journal_id = StageIdentity::from(&fs::symlink_metadata(&entry)?);
                let mut reject = |damaged: &[u8], expected| -> io::Result<()> {
                    fs::write(&entry, damaged)?;
                    let error = recover(attempt, 4, &[0, 1]).err();
                    assert!(
                        matches!(&error, Some(RecoveryError::Io(e)) if e.kind() == expected),
                        "journal length {}: {error:?}",
                        damaged.len()
                    );
                    assert!(StageIdentity::from(&fs::symlink_metadata(&entry)?) == journal_id);
                    assert_eq!(fs::read(&entry)?, damaged);
                    assert_entry_absent(&dir.join("final"));
                    assert!(StageIdentity::from(&fs::symlink_metadata(&partial)?) == stage_id);
                    assert_eq!(fs::read(&partial)?, bytes);
                    attempt.nonce += 1;
                    Ok(())
                };
                let identity_len = 2 * size_of::<u64>();
                if matches!(state, TailRestart::TruncatedRecord) {
                    for len in 0..identity_len {
                        reject(&record[..len], io::ErrorKind::UnexpectedEof)?;
                    }
                    // The longest incomplete name also names an unrelated private file.
                    let short_name =
                        std::str::from_utf8(&record[identity_len..record.len() - 1]).unwrap();
                    let sibling = dir.join(short_name);
                    File::options()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&sibling)?
                        .write_all(b"other")?;
                    let sibling_id = StageIdentity::from(&fs::symlink_metadata(&sibling)?);
                    for len in identity_len..record.len() {
                        reject(&record[..len], io::ErrorKind::InvalidInput)?;
                    }
                    assert!(StageIdentity::from(&fs::symlink_metadata(&sibling)?) == sibling_id);
                    assert_eq!(fs::read(&sibling)?, b"other");
                } else if matches!(state, TailRestart::RedirectedStage) {
                    let (stage, other_record, journal) = other_files.as_ref().unwrap();
                    let other_id = StageIdentity::from(&fs::symlink_metadata(stage)?);
                    assert!(other_id != stage_id);
                    // Keep the acknowledged stage's identity but use the live sibling's name.
                    let mut redirected = record.clone();
                    redirected[identity_len..].copy_from_slice(&other_record[identity_len..]);
                    reject(&redirected, io::ErrorKind::InvalidData)?;
                    let check_sibling = || -> io::Result<()> {
                        assert!(StageIdentity::from(&fs::symlink_metadata(stage)?) == other_id);
                        assert_eq!(fs::read(stage)?, b"other");
                        assert_eq!(fs::read(journal)?, *other_record);
                        assert_entry_absent(&dir.join("sibling"));
                        Ok(())
                    };
                    check_sibling()?;

                    // The fixture stores the binding in memory, separately from the stage record.
                    let (_, _, sibling) = independent.as_ref().unwrap();
                    fs::write(&entry, other_record)?;
                    let correction = std::rc::Rc::new(std::cell::OnceCell::new());
                    let result = LinuxStore::recover(
                        File::open(&dir)?,
                        &saved,
                        &manifest,
                        attempt.nonce,
                        |file| {
                            let mut log = load_fixture(file)?;
                            log.saved = sibling.journal.saved;
                            log.corrected = correction.clone();
                            Ok(log)
                        },
                    );
                    assert!(matches!(
                        result,
                        Err(RecoveryError::Binding(
                            crate::recovery::reconcile::BindingError::Conflict
                        ))
                    ));
                    assert!(correction.get().is_none());
                    assert!(StageIdentity::from(&fs::symlink_metadata(&entry)?) == journal_id);
                    assert_eq!(fs::read(&entry)?, *other_record);
                    check_sibling()?;
                    attempt.nonce += 1;
                } else {
                    let mut damaged = record.clone();
                    damaged[identity_len] = 0xff;
                    reject(&damaged, io::ErrorKind::InvalidData)?;
                }
                fs::write(&entry, &record)?;
            } else {
                let backup = entry.with_extension("saved");
                fs::rename(&entry, &backup)?;
                assert!(matches!(
                    recover(attempt, 4, &[0, 1]),
                    Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::NotFound
                ));
                assert_entry_absent(&entry);
                assert_eq!(fs::read(&backup)?, record);
                fs::rename(backup, entry)?;
                attempt.nonce += 1;
            }
            assert_entry_absent(&dir.join("final"));
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == stage_id);
            assert_eq!(fs::read(&partial)?, bytes);
        }
        if matches!(state, TailRestart::PermissiveStage) {
            fs::set_permissions(&partial, fs::Permissions::from_mode(0o644))?;
            assert!(matches!(
                recover(attempt, 4, &[0, 1]),
                Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied
            ));
            assert_entry_absent(&dir.join("final"));
            let meta = fs::symlink_metadata(&partial)?;
            assert!(StageIdentity::from(&meta) == stage_id);
            assert_eq!(meta.mode() & 0o7777, 0o644);
            assert_eq!(fs::read(&partial)?, bytes);
            fs::set_permissions(&partial, fs::Permissions::from_mode(0o600))?;
            attempt.nonce = 94;
        }
        if matches!(state, TailRestart::LinkedStage) {
            let alias = dir.join("alias");
            fs::hard_link(&partial, &alias)?;
            assert!(matches!(
                recover(attempt, 4, &[0, 1]),
                Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied
            ));
            assert_entry_absent(&dir.join("final"));
            for path in [&partial, &alias] {
                let meta = fs::symlink_metadata(path)?;
                assert!(StageIdentity::from(&meta) == stage_id);
                assert_eq!(meta.nlink(), 2);
            }
            assert_eq!(fs::read(&partial)?, bytes);
            fs::remove_file(alias)?;
            attempt.nonce = 94;
        }
        if matches!(state, TailRestart::StageCopy) {
            let original = partial.with_extension("original");
            replace_with_copy(&partial)?;
            let copy_id = StageIdentity::from(&fs::metadata(&partial)?);
            assert!(copy_id != stage_id);
            assert!(matches!(
                recover(attempt, 4, &[0, 1]),
                Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
            ));
            assert_entry_absent(&dir.join("final"));
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == copy_id);
            assert_eq!(fs::read(&partial)?, bytes);
            assert!(StageIdentity::from(&fs::metadata(&original)?) == stage_id);
            assert_eq!(fs::read(&original)?, bytes);

            fs::rename(&partial, dir.join("copy"))?;
            fs::rename(original, &partial)?;
            attempt.nonce = 94;
        }
        // Generation 3 corrected the damaged tail. Only generation 4 records its repair.
        let mut receiver = if acknowledged {
            recover(attempt, 4, &[0, 1]).unwrap()
        } else {
            recover(attempt, 3, &[0]).unwrap()
        };
        let (retained, missing): (&[u32], &'static [u32]) = match state {
            TailRestart::Acknowledged
            | TailRestart::IndependentParent
            | TailRestart::IndependentDestination
            | TailRestart::CaseAlias
            | TailRestart::OtherJob
            | TailRestart::BusyDestination
            | TailRestart::OccupiedDestination
            | TailRestart::StageCopy
            | TailRestart::LinkedStage
            | TailRestart::PermissiveStage
            | TailRestart::InvalidStageUtf8
            | TailRestart::RedirectedStage
            | TailRestart::TruncatedRecord
            | TailRestart::MissingJournal => (&[0, 1], &[]),
            TailRestart::AcknowledgedWithDamagedFirst => (&[1], &[0]),
            TailRestart::Pending => (&[0], &[1]),
            TailRestart::PendingWithDamagedFirst => (&[], &[0, 1]),
        };
        assert_eq!(receiver.store.journal.corrected.get().unwrap(), retained);
        assert!(receiver.bitmap().missing().eq(missing.iter().copied()));
        let next_checkpoint = if acknowledged { 6 } else { 5 };
        if !missing.is_empty() {
            receiver.store.journal.expected_append_indices = Some(missing);
            let mut batch = receiver.batch(&manifest).unwrap();
            for &index in retained {
                assert!(matches!(
                    batch.request(attempt, index),
                    Err(BatchError::Duplicate)
                ));
            }
            let mut requests = Vec::new();
            for &index in missing {
                let request = batch.request(attempt, index).unwrap();
                let range = manifest.layout().range(index).unwrap();
                batch
                    .receive(request, &bytes[range.start as usize..range.end as usize])
                    .unwrap();
                requests.push(request);
            }
            let ack = batch.finish()?;
            assert_eq!(ack.generation(), next_checkpoint);
            assert!(ack.requests().eq(requests));
        }
        assert!(receiver.bitmap().missing().next().is_none());
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        receiver.commit(&manifest, Some(confirmed), None).unwrap();
        assert_eq!(
            receiver.store.journal.appended,
            (!missing.is_empty()).then_some(next_checkpoint)
        );
        assert!(receiver.store.journal.receipt);
        assert_entry_absent(&partial);
        let destination = dir.join("final");
        assert!(
            StageIdentity::from(&fs::symlink_metadata(&destination)?) == stage_id,
            "{case} published a different file"
        );
        assert_eq!(fs::read(&destination)?, bytes);
        if let Some((parent, name, holder)) = independent {
            let resume = || LinuxStore::resume(File::open(parent)?, name, other_job, load_fixture);
            assert!(matches!(resume(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
            assert_entry_absent(&parent.join(name));
            drop(holder);
            resume()?;
        }
        if let Some((stage, record, journal)) = other_files {
            assert_eq!(fs::read(stage)?, b"other");
            assert_eq!(fs::read(journal)?, record);
        }
        fs::remove_dir_all(dir)
    }

    #[test]
    fn retry_repairs_only_the_reused_tail_after_failed_readback() -> io::Result<()> {
        check_two_chunk_publication(
            "reused-tail-readback",
            &[0, 1],
            StageChange::FlipBit(crate::layout::CHUNK_SIZE - 1),
            &[0],
            true,
        )
    }

    fn check_two_chunk_recovery(
        case: &str,
        recorded: &'static [u32],
        change: StageChange,
        reply_order: &'static [u32],
    ) -> io::Result<()> {
        check_two_chunk_publication(case, recorded, change, reply_order, false)
    }

    fn check_two_chunk_publication(
        case: &str,
        recorded: &'static [u32],
        change: StageChange,
        reply_order: &'static [u32],
        damage_tail_after_ack: bool,
    ) -> io::Result<()> {
        use crate::recovery::checkpoint::{
            SourceConfirmation,
            batch::{Attempt, Error as BatchError},
        };

        let dir = std::env::temp_dir().join(format!("lucifer-{case}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let (mut bytes, partial) = two_chunk_stage(&dir, change)?;
        let encoded = plan(
            &mut bytes.as_slice(),
            Layout::new(bytes.len() as u64).unwrap(),
            None,
        )
        .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let attempt = Attempt {
            job: saved.job,
            nonce: 91,
        };
        let mut receiver = LinuxStore::recover(
            File::open(&dir)?,
            &saved,
            &manifest,
            attempt.nonce,
            |file| {
                let mut log = load_fixture(file)?;
                log.saved = Some(saved);
                log.recorded = Some(recorded);
                log.expected_append_indices = Some(reply_order);
                Ok(log)
            },
        )
        .unwrap();
        let reused: Vec<_> = (0..2).filter(|i| !reply_order.contains(i)).collect();
        assert_eq!(receiver.store.journal.corrected.get().unwrap(), &reused);
        let missing: Vec<_> = receiver.bitmap().missing().collect();
        assert!(missing.iter().rev().eq(reply_order));

        let mut batch = receiver.batch(&manifest).unwrap();
        for index in reused {
            assert!(matches!(
                batch.request(attempt, index),
                Err(BatchError::Duplicate)
            ));
        }
        let mut requests: Vec<_> = missing
            .into_iter()
            .map(|index| batch.request(attempt, index).unwrap())
            .collect();
        requests.reverse();
        for &request in &requests {
            let range = manifest.layout().range(request.index).unwrap();
            batch
                .receive(request, &bytes[range.start as usize..range.end as usize])
                .unwrap();
        }
        let ack = batch.finish()?;
        assert_eq!(ack.generation(), 2); // One correction and one checkpoint.
        assert_eq!(ack.indices(), reply_order);
        assert!(ack.requests().eq(requests));
        assert!(receiver.bitmap().missing().next().is_none());
        assert_eq!(receiver.store.journal.appended, Some(ack.generation()));
        assert_eq!(fs::read(&partial)?, bytes);
        let mut confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        if damage_tail_after_ack {
            use crate::recovery::readback;
            use std::os::unix::fs::FileExt;

            let offset = crate::layout::CHUNK_SIZE as usize;
            let identity = receiver.store.journal.stage_identity()?;
            bytes[offset] ^= 1;
            File::options()
                .write(true)
                .open(&partial)?
                .write_all_at(&[bytes[offset]], offset as u64)?;
            assert!(matches!(
                receiver.commit(&manifest, Some(confirmed), None),
                Err(Error::Verification(readback::Error::Digest))
            ));
            assert!(!receiver.store.journal.intent);
            assert!(!receiver.store.journal.receipt);
            drop(receiver);
            assert_entry_absent(&dir.join("final"));
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
            assert_eq!(fs::read(&partial)?, bytes);

            // Replay the complete checkpoint. Only the source buffer is restored here.
            bytes[offset] ^= 1;
            let retry = Attempt {
                nonce: 92,
                ..attempt
            };
            receiver =
                LinuxStore::recover(File::open(&dir)?, &saved, &manifest, retry.nonce, |file| {
                    let mut log = load_fixture(file)?;
                    log.saved = Some(saved);
                    log.replayed = ack.generation();
                    log.recorded = Some(&[0, 1]);
                    log.expected_append_indices = Some(&[1]);
                    Ok(log)
                })
                .unwrap();
            assert_eq!(receiver.store.journal.corrected.get().unwrap(), &[0]);
            assert!(receiver.bitmap().missing().eq([1]));
            let mut batch = receiver.batch(&manifest).unwrap();
            assert!(matches!(
                batch.request(retry, 0),
                Err(BatchError::Duplicate)
            ));
            let tail = batch.request(retry, 1).unwrap();
            batch.receive(tail, &bytes[offset..]).unwrap();
            let repaired = batch.finish()?;
            assert_eq!(repaired.generation(), ack.generation() + 2);
            assert!(repaired.requests().eq([tail]));
            assert!(receiver.bitmap().missing().next().is_none());

            // The job and manifest still match, but this confirmation predates the retry.
            assert!(matches!(
                receiver.commit(&manifest, Some(confirmed), None),
                Err(Error::Verification(readback::Error::Unconfirmed))
            ));
            assert!(!receiver.store.journal.intent);
            assert!(!receiver.store.journal.receipt);
            assert_entry_absent(&dir.join("final"));
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
            assert_eq!(fs::read(&partial)?, bytes);

            confirmed.attempt = retry;
        }
        receiver.commit(&manifest, Some(confirmed), None).unwrap();
        assert!(receiver.store.journal.receipt);
        assert_entry_absent(&partial);
        assert_eq!(fs::read(dir.join("final"))?, bytes);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn failed_correction_sync_requires_fresh_validation_of_both_ranges() -> io::Result<()> {
        use std::{cell::OnceCell, rc::Rc};

        let dir = std::env::temp_dir().join(format!("lucifer-retry-sync-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let path = dir.join(load_fixture(File::open(entry)?)?.stage_name());
        let split = crate::layout::CHUNK_SIZE as usize;
        let mut bytes = vec![7; split + 1];
        let encoded = plan(
            &mut bytes.as_slice(),
            Layout::new(bytes.len() as u64).unwrap(),
            None,
        )
        .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let recover = |nonce, fail_sync, corrected| {
            LinuxStore::recover(
                File::open(&dir).unwrap(),
                &saved,
                &manifest,
                nonce,
                |file| {
                    let mut log = load_fixture(file)?;
                    log.saved = Some(saved);
                    log.recorded = Some(&[0, 1]);
                    log.fail_sync = fail_sync;
                    log.corrected = corrected;
                    Ok(log)
                },
            )
        };

        bytes[0] ^= 1;
        fs::write(&path, &bytes)?;
        let attempted = Rc::new(OnceCell::new());
        let failed = recover(91, true, attempted.clone());
        assert!(
            matches!(failed, Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::StorageFull)
        );
        assert_eq!(attempted.get().unwrap(), &[1]);

        // Replay the original record after the failed sync, with the damage reversed.
        bytes[0] ^= 1;
        bytes[split] ^= 1;
        fs::write(&path, &bytes)?;
        let corrected = Rc::new(OnceCell::new());
        let receiver = recover(92, false, corrected.clone()).unwrap();
        assert_eq!(corrected.get().unwrap(), &[0]);
        assert!(receiver.bitmap().missing().eq([1]));
        drop(receiver);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn destination_lock_survives_parent_rename_until_release() -> io::Result<()> {
        let dir =
            std::env::temp_dir().join(format!("lucifer-rename-parent-{}", std::process::id()));
        let original = dir.join("original");
        let renamed = dir.join("renamed");
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        fs::DirBuilder::new().mode(0o700).create(&original)?;
        let holder = synced_fixture(&original)?;
        let entry = ".lucifer/job-00000000000000000000000000000007";
        let record = fs::read(original.join(entry))?;
        let identity = holder.journal.stage_identity()?;
        fs::rename(&original, &renamed)?;

        // Neither the original job nor a competing job can bypass the lock via the new path.
        let resume = |job| LinuxStore::resume(File::open(&renamed)?, "final", job, load_fixture);
        for job in [7, 8] {
            assert!(matches!(resume(job), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        }
        drop(holder);
        let reopened = resume(7)?;
        assert!(StageIdentity::from(&reopened.stage.metadata()?) == identity);
        assert_eq!(
            fs::read(renamed.join(reopened.journal.stage_name()))?,
            b"part"
        );
        assert_eq!(fs::read(renamed.join(entry))?, record);
        assert_entry_absent(&renamed.join("final"));
        drop(reopened);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn reused_parent_path_isolates_locks_and_recovery_files() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-reuse-parent-{}", std::process::id()));
        let path = dir.join("current");
        let moved = dir.join("moved");
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let mut old = synced_fixture(&path)?;
        let entry = ".lucifer/job-00000000000000000000000000000007";
        let old_record = fs::read(path.join(entry))?;
        fs::rename(&path, &moved)?;

        // Reuse both the job ID and destination name in a new directory at the old path.
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let mut new = synced_fixture(&path)?;
        new.stage().write_all(b"more")?;
        new.sync_data()?;
        let new_record = fs::read(path.join(entry))?;
        assert_ne!(old_record, new_record);
        let resume = |parent: &std::path::Path| {
            LinuxStore::resume(File::open(parent)?, "final", 7, load_fixture)
        };
        for parent in [&moved, &path] {
            assert!(matches!(resume(parent), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        }

        // Continue through the handle opened before the rename.
        let moved_stage = moved.join(old.journal.stage_name());
        assert_eq!(fs::read(&moved_stage)?, b"part");
        old.stage().write_all(b"mo")?;
        old.sync_data()?;
        assert_eq!(fs::read(&moved_stage)?, b"partmo");
        assert_eq!(fs::read(path.join(new.journal.stage_name()))?, b"partmore");
        assert_eq!(fs::read(path.join(entry))?, new_record);

        drop(old);
        let original = resume(&moved)?;
        assert!(matches!(resume(&path), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        drop(new);
        let replacement = resume(&path)?;
        assert_eq!(
            fs::read(moved.join(original.journal.stage_name()))?,
            b"partmo"
        );
        assert_eq!(
            fs::read(path.join(replacement.journal.stage_name()))?,
            b"partmore"
        );
        assert_eq!(fs::read(moved.join(entry))?, old_record);
        assert_eq!(fs::read(path.join(entry))?, new_record);
        assert_entry_absent(&moved.join("final"));
        assert_entry_absent(&path.join("final"));
        drop((original, replacement));
        fs::remove_dir_all(dir)
    }

    #[test]
    fn publication_uses_the_held_parent_after_path_reuse() -> io::Result<()> {
        check_publication_after_parent_reuse(ParentReuse::Available)
    }

    #[test]
    fn conflict_in_held_parent_never_redirects_publication_to_reused_path() -> io::Result<()> {
        check_publication_after_parent_reuse(ParentReuse::Conflict)
    }

    #[test]
    fn conflict_retry_requires_repair_of_a_damaged_stage_in_the_held_parent() -> io::Result<()> {
        check_publication_after_parent_reuse(ParentReuse::ConflictWithDamage)
    }

    #[test]
    fn conflict_retry_rejects_corrupt_repair_before_writing_or_acknowledging() -> io::Result<()> {
        check_publication_after_parent_reuse(ParentReuse::CorruptRepair)
    }

    #[test]
    fn conflict_retry_resends_repair_after_checkpoint_sync_failure() -> io::Result<()> {
        check_publication_after_parent_reuse(ParentReuse::RepairSyncFailure)
    }

    #[test]
    fn conflict_retry_revalidates_a_complete_repair_checkpoint_after_sync_failure() -> io::Result<()>
    {
        check_publication_after_parent_reuse(ParentReuse::SurvivingRepair)
    }

    #[test]
    fn conflict_retry_resends_damaged_bytes_despite_a_complete_checkpoint() -> io::Result<()> {
        check_publication_after_parent_reuse(ParentReuse::DamagedAfterSyncFailure)
    }

    #[test]
    fn conflict_retry_preserves_both_conflicts_and_the_repaired_stage() -> io::Result<()> {
        check_publication_after_parent_reuse(ParentReuse::SecondConflict(BlockedStage::Intact))
    }

    #[test]
    fn blocked_retry_rehashes_and_resends_a_damaged_repair() -> io::Result<()> {
        check_publication_after_parent_reuse(ParentReuse::SecondConflict(BlockedStage::Damaged))
    }

    #[test]
    fn blocked_retry_rejects_an_identical_copy_before_correction() -> io::Result<()> {
        check_publication_after_parent_reuse(ParentReuse::SecondConflict(BlockedStage::Copied))
    }

    #[test]
    fn blocked_retry_requires_the_repaired_stage_at_its_recorded_name() -> io::Result<()> {
        check_publication_after_parent_reuse(ParentReuse::SecondConflict(BlockedStage::Moved))
    }

    #[derive(Debug, Clone, Copy)]
    enum BlockedStage {
        Moved,
        Intact,
        Damaged,
        Copied,
    }

    #[derive(Debug)]
    enum ParentReuse {
        Available,
        Conflict,
        ConflictWithDamage,
        SecondConflict(BlockedStage),
        CorruptRepair,
        RepairSyncFailure,
        SurvivingRepair,
        DamagedAfterSyncFailure,
    }

    #[track_caller]
    pub(super) fn assert_entry_absent(path: &std::path::Path) {
        // A dangling symlink still occupies the name.
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => panic!("cannot inspect {path:?}: {e}"),
            Ok(meta) => panic!("unexpected entry at {path:?}: {:?}", meta.file_type()),
        }
    }

    fn replay_parent_log(
        file: File,
        saved: Binding<'static>,
        generation: u64,
        recorded: &'static [u32],
    ) -> io::Result<Log> {
        Ok(Log {
            saved: Some(saved),
            replayed: generation,
            recorded: Some(recorded),
            ..load_fixture(file)?
        })
    }

    fn recover_parent_fixture(
        parent: &std::path::Path,
        manifest: &Manifest<'_>,
        nonce: u128,
        generation: u64,
        recorded: &'static [u32],
    ) -> Result<Coordinator<LinuxStore<Log>>, RecoveryError> {
        let saved = fixture_binding(manifest);
        LinuxStore::recover(File::open(parent)?, &saved, manifest, nonce, |file| {
            replay_parent_log(file, saved, generation, recorded)
        })
    }

    fn recover_after_failed_repair(
        case: &ParentReuse,
        mut receiver: Coordinator<LinuxStore<Log>>,
        manifest: &Manifest<'_>,
        moved: &std::path::Path,
        path: &std::path::Path,
        failed_confirmation: crate::recovery::checkpoint::SourceConfirmation,
        current: crate::recovery::checkpoint::SourceConfirmation,
    ) -> io::Result<Coordinator<LinuxStore<Log>>> {
        use crate::recovery::{checkpoint::batch, readback};

        let partial = moved.join(receiver.store.journal.stage_name());
        let damaged_again = matches!(case, ParentReuse::DamagedAfterSyncFailure);
        let survived = damaged_again || matches!(case, ParentReuse::SurvivingRepair);
        let fail_sync = survived || matches!(case, ParentReuse::RepairSyncFailure);
        let corrected = receiver.generation.unwrap();
        assert!(receiver.store.journal.corrected.get().unwrap().is_empty());
        // Only fail the repair checkpoint, after the correction was synced.
        receiver.store.journal.fail_sync = fail_sync;
        let mut batch = receiver.batch(manifest).unwrap();
        let request = batch.request(failed_confirmation.attempt, 0).unwrap();
        if fail_sync {
            batch.receive(request, b"partmore").unwrap();
            assert!(matches!(batch.finish(), Err(e) if e.kind() == io::ErrorKind::StorageFull));
            assert_eq!(receiver.store.journal.appended, Some(corrected + 1));
            assert_eq!(fs::read(&partial)?, b"partmore");
        } else {
            assert!(matches!(
                batch.receive(request, b"wrong123"),
                Err(batch::Error::Digest)
            ));
            assert!(batch.finish().is_err());
            assert!(receiver.store.journal.appended.is_none());
            assert_eq!(fs::read(&partial)?, b"partMORE");
        }
        assert!(receiver.bitmap().missing().eq([0]));
        assert!(matches!(
            receiver.commit(manifest, Some(failed_confirmation), None),
            Err(Error::Verification(readback::Error::Inactive))
        ));
        assert!(!receiver.store.journal.intent);
        assert!(!receiver.store.journal.receipt);
        assert_entry_absent(&moved.join("final"));
        assert!(fs::read_dir(path)?.next().is_none());
        drop(receiver);

        // A failed sync leaves persistence uncertain. Replay only complete records.
        let (generation, recorded): (_, &'static [u32]) = if survived {
            (corrected + 1, &[0])
        } else {
            (corrected, &[])
        };
        if damaged_again {
            fs::write(&partial, b"PARTmore")?;
        }
        let mut receiver =
            recover_parent_fixture(moved, manifest, current.attempt.nonce, generation, recorded)
                .unwrap();
        let retained = receiver.store.journal.corrected.get().unwrap();
        if damaged_again {
            assert!(retained.is_empty());
            assert!(matches!(
                receiver.commit(manifest, Some(current), None),
                Err(Error::Verification(readback::Error::Incomplete))
            ));
            assert_eq!(fs::read(&partial)?, b"PARTmore");
            assert!(fs::read_dir(path)?.next().is_none());
        } else {
            assert_eq!(retained, recorded);
        }
        if survived {
            assert!(matches!(
                receiver.commit(manifest, Some(failed_confirmation), None),
                Err(Error::Verification(readback::Error::Unconfirmed))
            ));
            assert!(!receiver.store.journal.intent);
            assert!(!receiver.store.journal.receipt);
            assert_entry_absent(&moved.join("final"));
        }
        Ok(receiver)
    }

    fn resend_parent_chunk(
        receiver: &mut Coordinator<LinuxStore<Log>>,
        manifest: &Manifest<'_>,
        confirmation: crate::recovery::checkpoint::SourceConfirmation,
    ) -> io::Result<()> {
        assert!(receiver.bitmap().missing().eq([0]));
        let mut batch = receiver.batch(manifest).unwrap();
        let request = batch.request(confirmation.attempt, 0).unwrap();
        batch.receive(request, b"partmore").unwrap();
        let ack = batch.finish()?;
        assert!(ack.requests().eq([request]));
        assert_eq!(receiver.store.journal.appended, Some(ack.generation()));
        Ok(())
    }

    fn retry_second_conflict(
        mut receiver: Coordinator<LinuxStore<Log>>,
        manifest: &Manifest<'_>,
        moved: &std::path::Path,
        path: &std::path::Path,
        identity: StageIdentity,
        [current, retry]: [crate::recovery::checkpoint::SourceConfirmation; 2],
        stage: BlockedStage,
    ) -> io::Result<Coordinator<LinuxStore<Log>>> {
        use crate::recovery::readback;

        let saved = fixture_binding(manifest);
        let partial = moved.join(receiver.store.journal.stage_name());
        let check_stage = || -> io::Result<()> {
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
            assert_eq!(fs::read(&partial)?, b"partmore");
            assert!(fs::read_dir(path)?.next().is_none());
            Ok(())
        };

        // Race the no-replace rename after the repaired chunk was acknowledged.
        receiver.store.journal.create_on_intent = Some(moved.join("final"));
        let result = receiver.commit(manifest, Some(current), None);
        assert!(matches!(result, Err(Error::Conflict(_))));
        assert!(receiver.store.journal.intent);
        assert!(!receiver.store.journal.receipt);
        check_stage()?;
        let acknowledged = receiver.store.journal.appended.unwrap();
        drop(receiver);

        let destination = moved.join("final");
        let second = moved.join("preserved-second");
        let second_id = StageIdentity::from(&fs::metadata(&destination)?);
        assert_eq!(fs::read(&destination)?, b"old");

        let assert_blocked = |nonce, expected| -> io::Result<()> {
            let correction = std::rc::Rc::new(std::cell::OnceCell::new());
            let blocked =
                LinuxStore::recover(File::open(moved)?, &saved, manifest, nonce, |file| {
                    let mut journal = replay_parent_log(file, saved, acknowledged, &[0])?;
                    journal.corrected = correction.clone();
                    Ok(journal)
                });
            match blocked {
                Err(RecoveryError::Io(e)) => {
                    assert_eq!(
                        e.kind(),
                        expected,
                        "retry {nonce} expected {expected:?}, got {e:?}"
                    );
                }
                Err(e) => panic!("retry {nonce} expected {expected:?}, got {e:?}"),
                Ok(_) => panic!("retry {nonce} expected {expected:?}, but recovery succeeded"),
            }
            assert!(correction.get().is_none());
            Ok(())
        };
        assert_blocked(11, io::ErrorKind::AlreadyExists)?;
        check_stage()?;
        assert!(StageIdentity::from(&fs::metadata(&destination)?) == second_id);
        assert_eq!(fs::read(&destination)?, b"old");

        let relocated = moved.join("relocated-stage");
        match stage {
            BlockedStage::Moved => fs::rename(&partial, &relocated)?,
            BlockedStage::Intact => {}
            BlockedStage::Damaged => fs::write(&partial, b"PARTmore")?,
            BlockedStage::Copied => replace_with_copy(&partial)?,
        }
        fs::rename(&destination, &second)?;

        if matches!(stage, BlockedStage::Moved) {
            assert_blocked(12, io::ErrorKind::NotFound)?;
            assert_entry_absent(&destination);
            assert_entry_absent(&partial);
            assert!(StageIdentity::from(&fs::metadata(&relocated)?) == identity);
            assert_eq!(fs::read(&relocated)?, b"partmore");
            fs::rename(&relocated, &partial)?;
            check_stage()?;
        } else if matches!(stage, BlockedStage::Copied) {
            let copy_id = StageIdentity::from(&fs::metadata(&partial)?);
            assert!(copy_id != identity);
            assert_blocked(12, io::ErrorKind::InvalidData)?;
            assert_entry_absent(&destination);
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == copy_id);
            assert_eq!(fs::read(&partial)?, b"partmore");
            fs::rename(&partial, moved.join("preserved-copy"))?;
            fs::rename(partial.with_extension("original"), &partial)?;
            check_stage()?;
        }

        receiver = recover_parent_fixture(moved, manifest, retry.attempt.nonce, acknowledged, &[0])
            .unwrap();
        let retained = receiver.store.journal.corrected.get().unwrap();
        if matches!(stage, BlockedStage::Damaged) {
            assert!(retained.is_empty());
            assert!(matches!(
                receiver.commit(manifest, Some(retry), None),
                Err(Error::Verification(readback::Error::Incomplete))
            ));
            assert!(!receiver.store.journal.intent);
            assert!(!receiver.store.journal.receipt);
            assert_entry_absent(&destination);
            assert_eq!(fs::read(&partial)?, b"PARTmore");
            resend_parent_chunk(&mut receiver, manifest, retry)?;
            check_stage()?;
        } else {
            assert_eq!(retained, &[0]);
        }
        assert!(receiver.bitmap().missing().next().is_none());
        assert!(matches!(
            receiver.commit(manifest, Some(current), None),
            Err(Error::Verification(readback::Error::Unconfirmed))
        ));
        assert!(!receiver.store.journal.intent);
        assert!(!receiver.store.journal.receipt);
        assert_entry_absent(&destination);
        receiver.commit(manifest, Some(retry), None).unwrap();
        assert!(StageIdentity::from(&fs::metadata(&second)?) == second_id);
        assert_eq!(fs::read(second)?, b"old");
        Ok(receiver)
    }

    fn check_publication_after_parent_reuse(case: ParentReuse) -> io::Result<()> {
        use crate::recovery::{
            checkpoint::{SourceConfirmation, batch::Attempt},
            readback,
        };

        let conflict = !matches!(case, ParentReuse::Available);
        let reusable = matches!(case, ParentReuse::SurvivingRepair);
        let damaged = !matches!(case, ParentReuse::Available | ParentReuse::Conflict);
        let dir = std::env::temp_dir().join(format!(
            "lucifer-publish-parent-{case:?}-{}",
            std::process::id()
        ));
        let path = dir.join("current");
        let moved = dir.join("moved");
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let mut store = synced_fixture(&path)?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        let identity = store.journal.stage_identity()?;
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        drop(store);
        let saved = fixture_binding(&manifest);
        let confirm = |nonce| SourceConfirmation {
            attempt: Attempt {
                job: saved.job,
                nonce,
            },
            manifest_id: manifest.id(),
        };
        let mut receiver = recover_parent_fixture(&path, &manifest, 9, 1, &[0]).unwrap();

        fs::rename(&path, &moved)?;
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let unrelated = if conflict { &moved } else { &path }.join("final");
        File::create_new(&unrelated)?.write_all(b"unrelated")?;
        let unrelated_id = StageIdentity::from(&fs::metadata(&unrelated)?);
        let partial = moved.join(receiver.store.journal.stage_name());
        let generation = receiver.generation.unwrap();
        let first_confirmation = confirm(9);
        let result = receiver.commit(&manifest, Some(first_confirmation), None);
        let unrelated = if conflict {
            assert!(matches!(result, Err(Error::Conflict(_))));
            assert!(receiver.store.journal.intent);
            assert!(!receiver.store.journal.receipt);
            assert!(fs::read_dir(&path)?.next().is_none());
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
            assert_eq!(fs::read(&partial)?, b"partmore");
            drop(receiver);

            let preserved = moved.join("preserved");
            fs::rename(&unrelated, &preserved)?;
            if damaged {
                fs::write(&partial, b"partMORE")?;
            }
            let mut current = confirm(10);
            receiver =
                recover_parent_fixture(&moved, &manifest, current.attempt.nonce, generation, &[0])
                    .unwrap();
            if damaged {
                assert!(receiver.bitmap().missing().eq([0]));
                assert!(matches!(
                    receiver.commit(&manifest, Some(current), None),
                    Err(Error::Verification(readback::Error::Incomplete))
                ));
                assert!(!receiver.store.journal.intent);
                assert!(!receiver.store.journal.receipt);
                assert_entry_absent(&moved.join("final"));
                assert!(fs::read_dir(&path)?.next().is_none());
                assert_eq!(fs::read(&partial)?, b"partMORE");

                if !matches!(
                    case,
                    ParentReuse::ConflictWithDamage | ParentReuse::SecondConflict(_)
                ) {
                    let retry = confirm(11);
                    receiver = recover_after_failed_repair(
                        &case, receiver, &manifest, &moved, &path, current, retry,
                    )?;
                    current = retry;
                }
                if !reusable {
                    resend_parent_chunk(&mut receiver, &manifest, current)?;
                }
            }
            assert!(receiver.bitmap().missing().next().is_none());
            // The conflict was resolved, but the first attempt's confirmation is stale.
            assert!(matches!(
                receiver.commit(&manifest, Some(first_confirmation), None),
                Err(Error::Verification(readback::Error::Unconfirmed))
            ));
            assert!(!receiver.store.journal.intent);
            assert!(!receiver.store.journal.receipt);
            assert_entry_absent(&moved.join("final"));
            assert!(fs::read_dir(&path)?.next().is_none());
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
            assert_eq!(fs::read(&partial)?, b"partmore");

            if let ParentReuse::SecondConflict(stage) = case {
                receiver = retry_second_conflict(
                    receiver,
                    &manifest,
                    &moved,
                    &path,
                    identity,
                    [current, confirm(13)],
                    stage,
                )?;
            } else {
                receiver.commit(&manifest, Some(current), None).unwrap();
            }
            assert!(fs::read_dir(&path)?.next().is_none());
            preserved
        } else {
            result.unwrap();
            unrelated
        };
        assert_eq!(
            receiver.store.journal.appended.is_some(),
            match case {
                ParentReuse::SecondConflict(stage) => matches!(stage, BlockedStage::Damaged),
                _ => damaged && !reusable,
            }
        );
        assert!(receiver.store.journal.receipt);
        assert_entry_absent(&partial);
        let verified = moved.join("final");
        assert!(StageIdentity::from(&fs::metadata(&verified)?) == identity);
        assert_eq!(fs::read(verified)?, b"partmore");
        assert!(StageIdentity::from(&fs::metadata(&unrelated)?) == unrelated_id);
        assert_eq!(fs::read(unrelated)?, b"unrelated");
        fs::remove_dir_all(dir)
    }

    #[test]
    fn restart_rehashes_the_locked_stage_before_returning_progress() -> io::Result<()> {
        use crate::recovery::reconcile::BindingError;
        let dir = std::env::temp_dir().join(format!("lucifer-rehash-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let path = dir.join(load_fixture(File::open(&entry)?)?.stage_name());
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let recover = |request, fail_sync| {
            LinuxStore::recover(File::open(&dir).unwrap(), request, &manifest, 91, |file| {
                let mut log = load_fixture(file)?;
                log.saved = Some(saved);
                log.fail_sync = fail_sync;
                Ok(log)
            })
        };
        let wrong = Binding {
            source: b"other",
            ..saved
        };
        assert!(matches!(
            recover(&wrong, false),
            Err(RecoveryError::Binding(BindingError::Conflict))
        ));
        for bytes in [b"part".as_slice(), b"partMORE", b"partmore"] {
            fs::write(&path, bytes)?;
            assert!(
                matches!(recover(&saved, true), Err(RecoveryError::Io(e)) if e.kind()==io::ErrorKind::StorageFull)
            );
            let receiver = recover(&saved, false).unwrap();
            let intact = bytes == b"partmore";
            assert_eq!(receiver.bitmap().missing().next(), (!intact).then_some(0));
            assert_eq!(
                receiver.store.journal.corrected.get().unwrap(),
                &if intact { vec![0] } else { vec![] }
            );
            assert!(
                matches!(recover(&saved, false), Err(RecoveryError::Io(e)) if e.kind()==io::ErrorKind::WouldBlock)
            );
            assert_eq!(fs::read(&path)?, bytes);
        }
        fs::remove_dir_all(dir)
    }

    const WRITER_READY: &str = "writer synced";

    // Parent-side checks can return early or panic while the writer holds the lock.
    #[derive(Debug)]
    struct SyncedWriter<'a>(&'a mut std::process::Child);

    impl Drop for SyncedWriter<'_> {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn wait_for_writer_sync(
        child: &mut std::process::Child,
        timeout: std::time::Duration,
    ) -> io::Result<SyncedWriter<'_>> {
        use std::{
            io::{BufRead, BufReader},
            sync::mpsc,
        };

        let output = child.stdout.take().unwrap();
        let (sender, receiver) = mpsc::channel();
        // A partial line can block the reader even when the pipe has data.
        let read_marker = move || {
            for line in BufReader::new(output).lines() {
                if line? == WRITER_READY {
                    return Ok(());
                }
            }
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "missing sync marker",
            ))
        };
        std::thread::spawn(move || {
            let _ = sender.send(read_marker());
        });
        let error = match receiver.recv_timeout(timeout) {
            Ok(Ok(())) => return Ok(SyncedWriter(child)),
            Ok(Err(error)) => error,
            Err(mpsc::RecvTimeoutError::Timeout) => io::ErrorKind::TimedOut.into(),
            Err(mpsc::RecvTimeoutError::Disconnected) => io::Error::other("writer reader stopped"),
        };
        let _ = child.kill();
        let status = child.wait()?;
        Err(io::Error::new(
            error.kind(),
            format!("writer sync failed ({error}), child status {status}"),
        ))
    }

    #[test]
    fn writer_exit_before_sync_reports_eof_and_exit_status() -> io::Result<()> {
        use std::process::{Command, Stdio};
        const CHILD: &str = "LUCIFER_TEST_EARLY_WRITER_EXIT";
        if let Ok(code) = std::env::var(CHILD) {
            std::process::exit(code.parse().unwrap());
        }

        // Even a successful exit cannot substitute for the sync marker.
        for code in [0, 73] {
            let mut child = Command::new(std::env::current_exe()?)
                .arg("--exact")
                .arg(std::thread::current().name().unwrap())
                .env(CHILD, code.to_string())
                .stdout(Stdio::piped())
                .spawn()?;
            let error =
                wait_for_writer_sync(&mut child, std::time::Duration::from_secs(30)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            let status = child.try_wait()?.unwrap();
            assert_eq!(status.code(), Some(code));
            assert!(error.to_string().contains(&status.to_string()), "{error}");
        }
        Ok(())
    }

    #[test]
    fn writer_sync_timeout_reaps_a_stalled_child() -> io::Result<()> {
        check_stalled_writer(
            b"partial",
            std::time::Duration::from_millis(100),
            io::ErrorKind::TimedOut,
        )
    }

    #[test]
    fn invalid_utf8_during_writer_sync_reports_invalid_data_and_reaps_child() -> io::Result<()> {
        check_stalled_writer(
            b"\nwriter synced\xff\n",
            std::time::Duration::from_secs(30),
            io::ErrorKind::InvalidData,
        )
    }

    fn check_stalled_writer(
        output: &[u8],
        timeout: std::time::Duration,
        expected: io::ErrorKind,
    ) -> io::Result<()> {
        use std::{
            io::Read,
            os::unix::process::ExitStatusExt,
            process::{Command, Stdio},
        };
        const CHILD: &str = "LUCIFER_TEST_STALLED_WRITER";
        if std::env::var_os(CHILD).is_some() {
            io::stdout().write_all(output)?;
            io::stdout().flush()?;
            return io::stdin().read_exact(&mut [0]);
        }
        let mut child = Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg(std::thread::current().name().unwrap())
            .arg("--nocapture")
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let error = wait_for_writer_sync(&mut child, timeout).unwrap_err();
        assert_eq!(error.kind(), expected);
        let status = child.try_wait()?.unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert!(error.to_string().contains(&status.to_string()), "{error}");
        Ok(())
    }

    #[test]
    fn parent_error_after_sync_reaps_the_writer() -> io::Result<()> {
        check_parent_failure(|writer| {
            let check = |_writer: SyncedWriter<'_>| -> io::Result<()> {
                Err(io::ErrorKind::PermissionDenied.into())
            };
            assert_eq!(
                check(writer).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        })
    }

    #[test]
    fn parent_panic_after_sync_reaps_the_writer() -> io::Result<()> {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        check_parent_failure(|writer| {
            let payload = catch_unwind(AssertUnwindSafe(move || {
                let _writer = writer;
                panic!("parent check failed");
            }))
            .unwrap_err();
            assert_eq!(payload.downcast_ref::<&str>(), Some(&"parent check failed"));
        })
    }

    fn check_parent_failure(check: impl FnOnce(SyncedWriter<'_>)) -> io::Result<()> {
        use std::{
            io::Read,
            os::unix::process::ExitStatusExt,
            process::{Command, Stdio},
        };
        const CHILD: &str = "LUCIFER_TEST_PARENT_FAILURE";
        if std::env::var_os(CHILD).is_some() {
            writeln!(io::stdout(), "\n{WRITER_READY}")?;
            return io::stdin().read_exact(&mut [0]);
        }
        let mut child = Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg(std::thread::current().name().unwrap())
            .arg("--nocapture")
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let writer = wait_for_writer_sync(&mut child, std::time::Duration::from_secs(30))?;
        check(writer);
        assert_eq!(child.try_wait()?.unwrap().signal(), Some(libc::SIGKILL));
        Ok(())
    }

    #[test]
    fn resume_after_writer_is_killed() -> io::Result<()> {
        use std::{
            io::{Read, Seek, SeekFrom},
            os::unix::process::ExitStatusExt,
            process::{Command, Stdio},
        };
        const CHILD: &str = "LUCIFER_TEST_INTERRUPTED_WRITER";
        if let Some(dir) = std::env::var_os(CHILD) {
            let _store = synced_fixture(dir.as_ref())?;
            writeln!(io::stdout(), "\n{WRITER_READY}")?;
            // Keep the lock until killed. EOF also lets us exit if the parent fails.
            io::stdin().read_exact(&mut [0])?;
            return Ok(());
        }

        let dir = std::env::temp_dir().join(format!("lucifer-interrupt-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut child = Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg(std::thread::current().name().unwrap())
            .arg("--nocapture")
            .env(CHILD, &dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let writer = wait_for_writer_sync(&mut child, std::time::Duration::from_secs(30))?;
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        // Probe the same inode across SIGKILL and both subsequent opens.
        let lock_path = fixture_lock_path(&dir.join(".lucifer"))?;
        let probe = File::open(&lock_path)?;
        let lock_id = StageIdentity::from(&probe.metadata()?);
        let journal_id = StageIdentity::from(&fs::symlink_metadata(&entry)?);
        let record = fs::read(&entry)?;
        let log = load_fixture(File::open(&entry)?)?;
        let partial = dir.join(log.stage_name());
        let stage_id = log.stage_identity()?;
        let check_files = |expected: &[u8]| -> io::Result<()> {
            assert!(StageIdentity::from(&fs::symlink_metadata(&lock_path)?) == lock_id);
            assert!(StageIdentity::from(&fs::symlink_metadata(&entry)?) == journal_id);
            assert_eq!(fs::read(&entry)?, record);
            assert!(StageIdentity::from(&fs::symlink_metadata(&partial)?) == stage_id);
            assert_eq!(fs::read(&partial)?, expected);
            assert_entry_absent(&dir.join("final"));
            Ok(())
        };
        check_files(b"part")?;
        let resume = || LinuxStore::resume(File::open(&dir)?, "final", 7, load_fixture);
        let check_exclusive = || {
            assert!(matches!(
                probe.try_lock(),
                Err(fs::TryLockError::WouldBlock)
            ));
            assert!(matches!(resume(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        };
        let busy = resume().err().map(|e| e.kind());
        drop(writer);
        let status = child.try_wait()?.expect("writer was not reaped");
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert_eq!(busy, Some(io::ErrorKind::WouldBlock));
        check_files(b"part")?;

        probe.try_lock()?;
        probe.unlock()?;
        let mut store = resume()?;
        check_exclusive();
        let mut bytes = Vec::new();
        store.stage.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"part");
        store.stage().seek(SeekFrom::Start(4))?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        check_exclusive();
        check_files(b"partmore")?;
        drop(store);
        let mut reopened = resume()?;
        check_exclusive();
        bytes.clear();
        reopened.stage.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"partmore");
        drop(reopened);
        probe.try_lock()?;
        probe.unlock()?;
        check_files(b"partmore")?;
        fs::remove_dir_all(dir)
    }

    #[test]
    fn resume_rejects_damaged_fixture_records_without_repairs() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-torn-record-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);

        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        let partial = dir.join(load_fixture(File::open(&entry)?)?.stage_name());
        let stage_id = StageIdentity::from(&fs::symlink_metadata(&partial)?);
        let journal_id = StageIdentity::from(&fs::symlink_metadata(&entry)?);
        let resume = || LinuxStore::resume(File::open(&dir)?, "final", 7, load_fixture);

        let check_rejected = |bytes: &[u8], expected| -> io::Result<()> {
            fs::write(&entry, bytes)?;
            assert_eq!(
                resume().err().map(|e| e.kind()),
                Some(expected),
                "record length {}, last byte {:?}, changed offset {:?}",
                bytes.len(),
                bytes.last(),
                bytes.iter().zip(&record).position(|(a, b)| a != b)
            );
            assert!(StageIdentity::from(&fs::symlink_metadata(&entry)?) == journal_id);
            assert_eq!(fs::read(&entry)?, bytes);
            assert!(StageIdentity::from(&fs::symlink_metadata(&partial)?) == stage_id);
            assert_eq!(fs::read(&partial)?, b"part");
            assert_entry_absent(&dir.join("final"));
            Ok(())
        };

        for len in 0..record.len() {
            // The fixture loader reads two u64s before resume validates the stage name.
            let expected = if len < 2 * size_of::<u64>() {
                io::ErrorKind::UnexpectedEof
            } else {
                io::ErrorKind::InvalidInput
            };
            check_rejected(&record[..len], expected)?;
        }

        for byte in u8::MIN..=u8::MAX {
            // A single non-ASCII byte cannot complete a UTF-8 character after the ASCII name.
            let expected = if byte.is_ascii() {
                io::ErrorKind::InvalidInput
            } else {
                io::ErrorKind::InvalidData
            };
            let mut extended = record.clone();
            extended.push(byte);
            check_rejected(&extended, expected)?;
        }

        // Change one byte of the recorded device or inode without changing the stage name.
        for offset in 0..2 * size_of::<u64>() {
            let mut damaged = record.clone();
            damaged[offset] ^= 1;
            check_rejected(&damaged, io::ErrorKind::InvalidData)?;
        }

        fs::write(&entry, record)?;
        let retry = resume()?;
        assert!(StageIdentity::from(&retry.stage.metadata()?) == stage_id);
        drop(retry);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn resume_rejects_another_jobs_stage_name_without_changing_either_job() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-cross-job-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let create = |destination, job, data: &[u8]| -> io::Result<_> {
            let mut store = create_fixture(
                File::open(&dir)?,
                destination,
                job,
                data,
                4096,
                |mut file, name, stage| {
                    write_fixture(&mut file, name, stage)?;
                    Log::recorded(stage)
                },
            )?;
            store.stage().write_all(data)?;
            store.sync_data()?;
            let entry = dir.join(".lucifer").join(format!("job-{job:032x}"));
            let record = fs::read(&entry)?;
            let path = dir.join(store.journal.stage_name());
            Ok((entry, record, path, store.journal.stage_identity()?))
        };
        let (entry, record, stage, id) = create("final", 7, b"first")?;
        let (other_entry, other_record, other_stage, other_id) = create("other", 8, b"other")?;
        assert!(id != other_id);

        // Keep the first job's device and inode but point it at the second job's real stage.
        let mut redirected = record.clone();
        let name_start = 2 * size_of::<u64>();
        redirected[name_start..].copy_from_slice(&other_record[name_start..]);
        fs::write(&entry, &redirected)?;
        let resume = |name, job| LinuxStore::resume(File::open(&dir)?, name, job, load_fixture);
        assert!(matches!(resume("final", 7), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        assert_eq!(fs::read(&entry)?, redirected);
        assert_eq!(fs::read(&other_entry)?, other_record);
        assert_eq!(fs::read(&stage)?, b"first");
        assert_eq!(fs::read(&other_stage)?, b"other");
        assert_entry_absent(&dir.join("final"));
        assert_entry_absent(&dir.join("other"));

        fs::write(&entry, record)?;
        for (name, job, expected) in [("final", 7, id), ("other", 8, other_id)] {
            let retry = resume(name, job)?;
            assert!(StageIdentity::from(&retry.stage.metadata()?) == expected);
        }
        fs::remove_dir_all(dir)
    }

    #[test]
    fn restart_retries_only_the_original_stage_after_load_and_identity_failures() -> io::Result<()>
    {
        use std::io::{Seek, SeekFrom};

        let dir = std::env::temp_dir().join(format!("lucifer-restart-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);

        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        let path = dir.join(load_fixture(File::open(&entry)?)?.stage_name());
        let saved = dir.join("saved");
        let other = dir.join("other");
        let failed = LinuxStore::<Log>::resume::<io::Error>(File::open(&dir)?, "final", 7, |_| {
            Err(io::ErrorKind::UnexpectedEof.into())
        });
        assert!(matches!(failed, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof));
        assert_eq!(fs::read(&path)?, b"part");
        assert_eq!(fs::read(&entry)?, record);

        fs::rename(&path, &saved)?;
        fs::write(&path, b"part")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let resume = || LinuxStore::resume(File::open(&dir)?, "final", 7, load_fixture);
        let swapped = resume().err().map(|e| e.kind());
        fs::rename(&path, &other)?;
        fs::rename(&saved, &path)?;
        let mut retry = resume()?;
        retry.stage().seek(SeekFrom::Start(4))?;
        retry.stage().write_all(b"more")?;
        retry.sync_data()?;
        drop(retry);
        assert_eq!(fs::read(&path)?, b"partmore");
        assert_eq!(fs::read(&other)?, b"part");
        assert_eq!(fs::read(&entry)?, record);
        assert_entry_absent(&dir.join("final"));
        fs::remove_dir_all(dir)?;
        assert_eq!(swapped, Some(io::ErrorKind::InvalidData));
        Ok(())
    }

    #[test]
    fn resume_preserves_missing_linked_and_permissive_journals() {
        let dir = std::env::temp_dir().join(format!("lucifer-reopen-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join(PARTIAL);
        let stage = File::create_new(&path).unwrap();
        stage
            .set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        fs::write(&path, b"partial").unwrap();
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let other = dir.join("other");
        let loads = std::cell::Cell::new(0);
        let resume = || {
            LinuxStore::resume::<io::Error>(File::open(&dir).unwrap(), "final", 7, |mut file| {
                use std::io::Read;
                loads.set(loads.get() + 1);
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                assert_eq!(bytes, b"record");
                Ok(Log {
                    name: PARTIAL.to_owned(),
                    ..Log::recorded(&stage)?
                })
            })
        };
        assert_eq!(resume().err().unwrap().kind(), io::ErrorKind::NotFound);
        assert_entry_absent(&dir.join(".lucifer"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.join(".lucifer"))
            .unwrap();
        let missing = resume().err().map(|e| e.kind());
        assert_entry_absent(&entry);
        fs::write(&entry, b"record").unwrap();
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o640)).unwrap();
        let permissive = resume().is_err();
        assert_eq!(fs::metadata(&entry).unwrap().mode() & 0o7777, 0o640);
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&entry, &other).unwrap();
        let linked = resume().is_err();
        fs::remove_file(&entry).unwrap();
        symlink("../other", &entry).unwrap();
        let redirected = resume().is_err();
        assert!(entry.is_symlink());
        fs::remove_file(&entry).unwrap();
        fs::rename(&other, &entry).unwrap();
        let store = resume().unwrap();
        let busy = resume().err().map(|e| e.kind());
        drop(store);
        assert_eq!(fs::read(&entry).unwrap(), b"record");
        assert_eq!(fs::read(&path).unwrap(), b"partial");
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(missing, Some(io::ErrorKind::NotFound));
        assert!(permissive && linked && redirected);
        assert_eq!(loads.get(), 1);
        assert_eq!(busy, Some(io::ErrorKind::WouldBlock));
    }

    #[test]
    fn resume_requires_the_recorded_identity_even_when_the_open_name_matches() {
        let dir = std::env::temp_dir().join(format!("lucifer-recorded-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join(PARTIAL);
        let original = dir.join("original");
        let create = || {
            let mut file = File::create_new(&path).unwrap();
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .unwrap();
            file.write_all(b"same").unwrap();
            StageIdentity::from(&file.metadata().unwrap())
        };
        let saved = create();
        fs::rename(&path, &original).unwrap();
        let current = create();
        let resume = |identity| {
            let stage = File::options().read(true).write(true).open(&path).unwrap();
            LinuxStore::new(
                File::open(&dir).unwrap(),
                stage,
                PARTIAL,
                "final",
                Log {
                    identity,
                    ..Log::default()
                },
            )
            .err()
            .map(|e| e.kind())
        };
        let replaced = resume(Some(saved));
        let other_device = resume(Some(StageIdentity {
            device: current.device ^ 1,
            ..current
        }));
        let missing = resume(None);
        assert_eq!(fs::read(&path).unwrap(), b"same");
        assert!(StageIdentity::from(&fs::metadata(&path).unwrap()) == current);
        fs::rename(&path, dir.join("replacement")).unwrap();
        fs::rename(&original, &path).unwrap();
        let restored = resume(Some(saved));
        assert_eq!(fs::read(&path).unwrap(), b"same");
        assert_entry_absent(&dir.join("final"));
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(replaced, Some(io::ErrorKind::InvalidData));
        assert_eq!(other_device, Some(io::ErrorKind::InvalidData));
        assert_eq!(missing, Some(io::ErrorKind::UnexpectedEof));
        assert_eq!(restored, None);
    }

    #[test]
    fn resume_rejects_unsafe_or_substituted_stages_without_repairs() {
        let dir = std::env::temp_dir().join(format!("lucifer-resume-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join(PARTIAL);
        let other = dir.join("other");
        let mut file = File::create_new(&path).unwrap();
        file.write_all(b"keep").unwrap();
        let identity = Some(StageIdentity::from(&file.metadata().unwrap()));
        let resume = |name| {
            LinuxStore::new(
                File::open(&dir).unwrap(),
                file.try_clone().unwrap(),
                name,
                "final",
                Log {
                    identity,
                    ..Log::default()
                },
            )
        };
        file.set_permissions(fs::Permissions::from_mode(0o640))
            .unwrap();
        let permissive = resume(PARTIAL).is_err();
        assert_eq!(file.metadata().unwrap().mode() & 0o7777, 0o640);
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        fs::hard_link(&path, &other).unwrap();
        let linked = resume(PARTIAL).is_err();
        assert_eq!(file.metadata().unwrap().nlink(), 2);
        fs::remove_file(&other).unwrap();
        drop(resume(PARTIAL).unwrap());
        fs::rename(&path, &other).unwrap();
        let unknown = resume("other").is_err();
        symlink("other", &path).unwrap();
        let redirected = resume(PARTIAL).is_err();
        assert!(path.is_symlink());
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let swapped = resume(PARTIAL).is_err();
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        assert_eq!(fs::read(&other).unwrap(), b"keep");
        assert_entry_absent(&dir.join("final"));
        fs::remove_dir_all(dir).unwrap();
        assert!(permissive);
        assert!(linked);
        assert!(unknown);
        assert!(redirected);
        assert!(swapped);
    }

    fn replace_with_copy(entry: &std::path::Path) -> io::Result<()> {
        let original = entry.with_extension("original");
        fs::rename(entry, &original)?;
        fs::copy(original, entry)?;
        Ok(())
    }

    #[test]
    fn journal_replaced_after_rename_blocks_receipt_and_preserves_publication() -> io::Result<()> {
        receipt_after_replacement("journal")
    }

    #[test]
    fn destination_replaced_after_rename_blocks_receipt_and_preserves_both_files() -> io::Result<()>
    {
        receipt_after_replacement("destination")
    }

    fn published_fixture(dir: &std::path::Path) -> io::Result<LinuxStore<Log>> {
        let mut store = synced_fixture(dir)?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        // Step through the backend to pause between parent sync and receipt.
        store.sync_intent(*blake3::hash(b"partmore").as_bytes())?;
        store
            .rename_noreplace(super::super::RenamePermit(()))
            .unwrap();
        store.sync_publication()?;
        Ok(store)
    }

    #[test]
    fn recreated_partial_name_blocks_receipt_and_preserves_both_names() -> io::Result<()> {
        for case in ["file", "dangling"] {
            let dir = std::env::temp_dir().join(format!(
                "lucifer-receipt-partial-{case}-{}",
                std::process::id()
            ));
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let mut store = published_fixture(&dir)?;
            let partial = dir.join(store.journal.stage_name());
            let destination = dir.join("final");
            let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
            let record = fs::read(&entry)?;
            if case == "file" {
                fs::copy(&destination, &partial)?;
            } else {
                symlink("missing", &partial)?;
            }
            let inode = fs::symlink_metadata(&partial)?.ino();
            let result = store.sync_receipt();
            assert_eq!(fs::symlink_metadata(&partial)?.ino(), inode);
            if case == "file" {
                assert_eq!(fs::read(&partial)?, b"partmore");
            } else {
                assert_eq!(fs::read_link(&partial)?, std::path::Path::new("missing"));
            }
            assert!(
                StageIdentity::from(&fs::metadata(&destination)?)
                    == store.journal.stage_identity()?
            );
            assert_eq!(fs::read(destination)?, b"partmore");
            assert_eq!(fs::read(entry)?, record);
            fs::remove_dir_all(dir)?;
            assert!(
                matches!(result, Err(e) if e.kind() == io::ErrorKind::AlreadyExists),
                "{case}"
            );
            assert!(!store.journal.receipt);
        }
        Ok(())
    }

    fn receipt_after_replacement(case: &str) -> io::Result<()> {
        let dir =
            std::env::temp_dir().join(format!("lucifer-receipt-{case}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut store = published_fixture(&dir)?;
        let partial = dir.join(store.journal.stage_name());
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let destination = dir.join("final");
        let identity = store.journal.stage_identity()?;

        let record = fs::read(&entry)?;
        let target = if case == "destination" {
            &destination
        } else {
            &entry
        };
        replace_with_copy(target)?;
        let original = target.with_extension("original");
        let result = store.sync_receipt();

        assert_entry_absent(&partial);
        assert_ne!(fs::metadata(target)?.ino(), fs::metadata(&original)?.ino());
        if case == "destination" {
            assert!(StageIdentity::from(&fs::metadata(&original)?) == identity);
            assert_eq!(fs::read(original)?, b"partmore");
        } else {
            assert!(StageIdentity::from(&fs::metadata(&destination)?) == identity);
            assert_eq!(fs::read(original)?, record);
        }
        assert_eq!(fs::read(destination)?, b"partmore");
        assert_eq!(fs::read(entry)?, record);
        fs::remove_dir_all(dir)?;
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidData));
        assert!(!store.journal.receipt);
        Ok(())
    }

    #[test]
    fn partial_recreated_during_receipt_sync_leaves_both_files_intact() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-late-partial-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut store = synced_fixture(&dir)?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        let partial = dir.join(store.journal.stage_name());
        let destination = dir.join("final");
        store.journal.create_on_receipt = Some(partial.clone());
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let map = revalidate(&manifest, &mut store.stage, &[0], |_| Ok(())).unwrap();
        let mut receiver = Coordinator::new(store, map, 1, 9);

        let result = receiver.commit(&manifest, Some(confirmation(manifest.id())), None);
        assert!(receiver.store.journal.receipt);
        assert!(matches!(
            result,
            Err(Error::PublishedUncertain(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        assert!(
            StageIdentity::from(&fs::metadata(&destination)?)
                == receiver.store.journal.stage_identity()?
        );
        assert_eq!(fs::read(destination)?, b"partmore");
        assert_eq!(fs::read(partial)?, b"unrelated");
        fs::remove_dir_all(dir)
    }

    fn fixture_lock_path(state: &std::path::Path) -> io::Result<std::path::PathBuf> {
        for entry in fs::read_dir(state)? {
            let entry = entry?;
            if entry.file_name().as_encoded_bytes().starts_with(b"lock-") {
                return Ok(entry.path());
            }
        }
        Err(io::ErrorKind::NotFound.into())
    }

    #[test]
    fn replacement_during_receipt_sync_reports_uncertain_publication() -> io::Result<()> {
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        for case in ["journal", "destination", "lock"] {
            let dir = std::env::temp_dir().join(format!(
                "lucifer-receipt-sync-{case}-{}",
                std::process::id()
            ));
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let mut store = synced_fixture(&dir)?;
            store.stage().write_all(b"more")?;
            store.sync_data()?;
            let partial = dir.join(store.journal.stage_name());
            let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
            let destination = dir.join("final");
            let record = fs::read(&entry)?;
            let target = match case {
                "journal" => entry.clone(),
                "destination" => destination.clone(),
                "lock" => fixture_lock_path(&dir.join(".lucifer"))?,
                _ => unreachable!(),
            };
            let original = target.with_extension("original");
            store.journal.replace_on_receipt = Some(target.clone());
            let map = revalidate(&manifest, &mut store.stage, &[0], |_| Ok(())).unwrap();
            let mut receiver = Coordinator::new(store, map, 1, 9);
            let result = receiver.commit(&manifest, Some(confirmation(manifest.id())), None);
            assert!(receiver.store.journal.receipt);
            assert_entry_absent(&partial);
            assert_ne!(fs::metadata(&target)?.ino(), fs::metadata(&original)?.ino());
            assert_eq!(fs::read(&original)?, fs::read(target)?);
            assert_eq!(fs::read(&entry)?, record);
            assert_eq!(fs::read(&destination)?, b"partmore");
            fs::remove_dir_all(dir)?;
            assert!(
                matches!(result, Err(Error::PublishedUncertain(e)) if e.kind() == io::ErrorKind::InvalidData),
                "{case}"
            );
        }
        Ok(())
    }

    #[test]
    fn stage_replaced_during_intent_blocks_publication() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-intent-stage-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut store = synced_fixture(&dir)?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        let partial = dir.join(store.journal.stage_name());
        let original = partial.with_extension("original");
        let identity = store.journal.stage_identity()?;
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        store.journal.replace_on_intent = Some(partial.clone());
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let map = revalidate(&manifest, &mut store.stage, &[0], |_| Ok(())).unwrap();
        let mut receiver = Coordinator::new(store, map, 1, 9);

        let result = receiver.commit(&manifest, Some(confirmation(manifest.id())), None);
        assert!(matches!(
            result,
            Err(Error::Unpublished(e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert!(receiver.store.journal.intent);
        assert!(!receiver.store.journal.receipt);
        assert_entry_absent(&dir.join("final"));
        assert!(StageIdentity::from(&fs::metadata(&original)?) == identity);
        assert!(StageIdentity::from(&fs::metadata(&partial)?) != identity);
        assert_eq!(fs::read(original)?, b"partmore");
        assert_eq!(fs::read(partial)?, b"partmore");
        assert_eq!(fs::read(entry)?, record);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn journal_replaced_before_intent_blocks_publication() -> io::Result<()> {
        commit_with_replaced_journal(false)
    }

    #[test]
    fn journal_replaced_during_intent_blocks_publication() -> io::Result<()> {
        commit_with_replaced_journal(true)
    }

    fn commit_with_replaced_journal(during_intent: bool) -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "lucifer-publish-journal-{during_intent}-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut store = synced_fixture(&dir)?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        let partial = dir.join(store.journal.stage_name());
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let map = revalidate(&manifest, &mut store.stage, &[0], |_| Ok(())).unwrap();
        if during_intent {
            store.journal.replace_on_intent = Some(entry.clone());
        } else {
            replace_with_copy(&entry)?;
        }
        let mut receiver = Coordinator::new(store, map, 1, 9);
        let result = receiver.commit(&manifest, Some(confirmation(manifest.id())), None);
        assert_entry_absent(&dir.join("final"));
        let staged = fs::read(&partial);
        assert_eq!(fs::read(entry.with_extension("original"))?, record);
        assert_eq!(fs::read(&entry)?, record);
        fs::remove_dir_all(dir)?;
        assert_eq!(staged?, b"partmore");
        assert_eq!(receiver.store.journal.intent, during_intent);
        assert!(!receiver.store.journal.receipt);
        assert!(
            matches!(result, Err(Error::Unpublished(e)) if e.kind() == io::ErrorKind::InvalidData)
        );
        Ok(())
    }

    #[test]
    fn replaced_destination_lock_blocks_publication_and_preserves_recovery_files() -> io::Result<()>
    {
        commit_with_replaced_lock(false)
    }

    #[test]
    fn lock_replaced_during_intent_blocks_publication() -> io::Result<()> {
        commit_with_replaced_lock(true)
    }

    fn commit_with_replaced_lock(during_intent: bool) -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "lucifer-publish-lock-{during_intent}-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut store = synced_fixture(&dir)?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        let partial = dir.join(store.journal.stage_name());
        let state = dir.join(".lucifer");
        let entry = state.join("job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let map = revalidate(&manifest, &mut store.stage, &[0], |_| Ok(())).unwrap();
        let mut receiver = Coordinator::new(store, map, 1, 9);

        let lock = fixture_lock_path(&state)?;
        let original = lock.with_extension("original");
        let inode = fs::metadata(&lock)?.ino();
        let rival = if during_intent {
            receiver.store.journal.replace_on_intent = Some(lock.clone());
            None
        } else {
            fs::rename(&lock, &original)?;
            Some(namespace::lock(&File::open(&state)?, c"final")?)
        };
        let result = receiver.commit(&manifest, Some(confirmation(manifest.id())), None);
        assert!(
            matches!(result, Err(Error::Unpublished(e)) if e.kind() == io::ErrorKind::InvalidData)
        );
        assert_eq!(receiver.store.journal.intent, during_intent);
        assert_eq!(fs::metadata(&original)?.ino(), inode);
        assert_ne!(fs::metadata(&lock)?.ino(), inode);
        assert_eq!(fs::read(original)?, fs::read(lock)?);
        assert!(!receiver.store.journal.receipt);
        assert_entry_absent(&dir.join("final"));
        assert_eq!(fs::read(&partial)?, b"partmore");
        assert!(
            StageIdentity::from(&fs::metadata(&partial)?)
                == receiver.store.journal.stage_identity()?
        );
        assert_eq!(fs::read(entry)?, record);
        drop(rival);
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn publish_only_the_verified_inode_and_preserve_conflicts() {
        let dir = std::env::temp_dir().join(format!("lucifer-publish-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let stage = dir.join(PARTIAL);
        let dest = dir.join("final");
        let encoded = plan(&mut &b"new"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        for case in [
            "existing",
            "created_during_intent",
            "link",
            "swapped",
            "lost_record",
            "sync_error",
            "absent",
        ] {
            let mut file = File::create_new(&stage).unwrap();
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .unwrap();
            file.write_all(b"new").unwrap();
            let identity = StageIdentity::from(&file.metadata().unwrap());
            let map = revalidate(&manifest, &mut file, &[0], |_| Ok(())).unwrap();
            let parent = File::open(&dir).unwrap();
            let mut store = LinuxStore::new(
                parent,
                file,
                PARTIAL,
                "final",
                Log {
                    identity: Some(identity),
                    ..Log::default()
                },
            )
            .unwrap();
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
                "lost_record" => store.journal.identity = None,
                "existing" => fs::write(&dest, b"old").unwrap(),
                "created_during_intent" => store.journal.create_on_intent = Some(dest.clone()),
                "link" => symlink("missing", &dest).unwrap(),
                "swapped" => {
                    fs::rename(&stage, dir.join("original")).unwrap();
                    fs::write(&stage, b"bad").unwrap();
                }
                _ => assert_entry_absent(&dest),
            }
            let mut receiver = Coordinator::new(store, map, 1, 9);
            let result = receiver.commit(&manifest, Some(confirmation(manifest.id())), None);
            assert_eq!(receiver.store.journal.receipt, case == "absent");
            match case {
                "absent" | "sync_error" => {
                    if case == "sync_error" {
                        assert!(matches!(result, Err(Error::PublishedUncertain(_))));
                    } else {
                        result.unwrap();
                    }
                    assert_entry_absent(&stage);
                    assert_eq!(fs::metadata(&dest).unwrap().ino(), identity.inode);
                    assert_eq!(fs::read(&dest).unwrap(), b"new");
                }
                "lost_record" => {
                    assert!(
                        matches!(result, Err(Error::Unpublished(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
                    );
                    assert_entry_absent(&dest);
                    assert_eq!(fs::read(&stage).unwrap(), b"new");
                }
                "swapped" => {
                    assert!(result.is_err());
                    assert_entry_absent(&dest);
                    assert_eq!(fs::read(&stage).unwrap(), b"bad");
                    assert_eq!(fs::read(dir.join("original")).unwrap(), b"new");
                }
                _ => {
                    assert!(matches!(result, Err(Error::Conflict(_))));
                    assert!(receiver.store.journal.intent);
                    assert_eq!(fs::metadata(&stage).unwrap().ino(), identity.inode);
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
            if !matches!(case, "swapped" | "lost_record") {
                fs::remove_file(&dest).unwrap();
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
