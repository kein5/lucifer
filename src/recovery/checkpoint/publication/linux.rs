mod capacity;
mod destination;
mod namespace;
mod quota;
pub mod receiver;
mod stage;

use super::{
    CheckpointStore, Completion, Coordinator, Digest, File, PublicationStore, ReconcileError,
    RenameError, io,
};
use crate::{
    linux::{lookup, reopen_private, validate_private},
    manifest::Manifest,
    recovery::{
        self, RecoveryError,
        checkpoint::batch::{Attempt, RequestBudget, StageStore},
        reconcile::{Action, Binding, BindingError, Record, reconcile},
    },
};
pub use destination::RootedDestination;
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
    /// Repair and sync a torn suffix after name and identity checks.
    /// Return the last complete generation and its candidate indices.
    fn prepare_replay(&mut self) -> io::Result<(u64, Vec<u32>)>;
    /// Write a replacement generation, including when no ranges survived.
    /// The caller syncs the journal before exposing the recovered bitmap.
    fn write_correction(
        &mut self,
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
    validate_private(&verified)?;
    let identity = StageIdentity::from(&verified);
    if StageIdentity::from(&named) != identity {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(identity)
}

fn lock_job<T, E: From<io::Error>>(
    parent: &File,
    destination: &str,
    job: u128,
    load: impl FnOnce(File) -> Result<T, E>,
) -> Result<(namespace::DestinationLock, CString, JournalEntry, T), E> {
    let destination = stage::destination_name(destination)?;
    let namespace = namespace::existing(parent)?;
    let lock = namespace::lock(&namespace, &destination)?;
    let name = journal_name(job)?;
    let file = reopen_private(&namespace, &name, libc::O_RDWR)?;
    let loaded = load(file.try_clone()?)?;
    let current = lock.verify(parent, &destination)?;
    check_named_private(&current, &name, &file)?;
    Ok((lock, destination, JournalEntry { name, file }, loaded))
}

/// Why a retry could not finish a renamed publication.
#[derive(Debug)]
pub enum FinishError {
    /// A different regular file occupies the name in a confirmed receipt.
    ReceiptIdentityMismatch,
    /// The file in a confirmed receipt has a different length or digest.
    ReceiptIntegrityMismatch,
    Io(io::Error),
    /// The final file was verified, but publication or receipt sync failed.
    PublishedUncertain(io::Error),
    /// The intent and the final file do not prove an unsynced publication.
    Reconcile(ReconcileError),
}

impl From<io::Error> for FinishError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn validate_publication(
    saved: &Binding<'_>,
    digest: Digest,
    request: &Binding<'_>,
    manifest: &Manifest<'_>,
) -> Result<(), FinishError> {
    let conflict = FinishError::Reconcile(ReconcileError::Action(Action::Conflict));
    if &digest != manifest.file_digest() {
        return Err(conflict);
    }
    match saved.validate_request(request, manifest) {
        Ok(()) => {}
        Err(BindingError::Conflict) => return Err(conflict),
        Err(BindingError::Expectation) => {
            return Err(FinishError::Reconcile(ReconcileError::Verification(
                recovery::readback::Error::Expectation,
            )));
        }
    }
    Ok(())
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
        load: impl FnOnce(File) -> Result<J, RecoveryError>,
    ) -> Result<Coordinator<Self>, RecoveryError> {
        Self::recover_with_request_budget(
            parent,
            request,
            manifest,
            attempt_nonce,
            RequestBudget::default(),
            load,
        )
    }

    /// As in [`Self::recover`], sharing outstanding requests with the other files in a batch.
    pub fn recover_with_request_budget(
        parent: File,
        request: &Binding<'_>,
        manifest: &Manifest<'_>,
        attempt_nonce: u128,
        budget: RequestBudget,
        load: impl FnOnce(File) -> Result<J, RecoveryError>,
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
        if store.stage.metadata()?.len() > manifest.layout().size() {
            return Err(RecoveryError::Io(io::ErrorKind::InvalidData.into()));
        }
        let journal = &mut store.journal;
        let (previous, recorded) = journal.prepare_replay()?;
        let generation = previous
            .checked_add(1)
            .ok_or_else(|| RecoveryError::Io(io::ErrorKind::InvalidInput.into()))?;
        let map = recovery::revalidate_ranges(
            manifest,
            request.job,
            request.manifest_id,
            &mut store.stage,
            &recorded,
            |good| {
                journal.write_correction(generation, good)?;
                journal.sync()
            },
        )?;
        // Recheck the files after the correction sync before exposing the plan.
        store.check_locked_files()?;
        require_absent(&store.parent, &store.destination)?;
        Ok(Coordinator::with_request_budget(
            store,
            map,
            generation,
            attempt_nonce,
            budget,
        ))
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
        let (lock, destination, entry, journal) = lock_job(&parent, destination, job, load)?;
        let partial = stage::partial_name(journal.stage_name())?;
        let stage = reopen_private(&parent, &partial, libc::O_RDWR)?;
        Self::from_locked_stage(parent, stage, partial, destination, journal, entry, lock)
            .map_err(E::from)
    }

    /// Finish a publication whose rename happened but whose receipt was never
    /// synced. Supply the authenticated request, the validated private parent
    /// and a fresh authenticated attempt nonce. The loader must authenticate
    /// the journal without modifying it and return it with the digest from its
    /// synced intent. It must fail when no intent is durable. A journal that
    /// already holds a receipt is answered by `Completion::reconcile` instead.
    /// Never renames or retries. Every error leaves the files in place.
    pub fn finish_publication(
        parent: File,
        request: &Binding<'_>,
        manifest: &Manifest<'_>,
        nonce: u128,
        load: impl FnOnce(File) -> io::Result<(J, Digest)>,
    ) -> Result<Completion, FinishError> {
        let (lock, destination, entry, (journal, digest)) =
            lock_job(&parent, request.final_name, request.job, load)?;
        validate_publication(&journal.binding(), digest, request, manifest)?;
        let partial = stage::partial_name(journal.stage_name())?;
        let mut store = Self::open_published(parent, partial, destination, journal, entry, lock)?;
        let published = StageIdentity::from(&store.stage.metadata()?);
        let recorded = store.journal.stage_identity()?;
        let saved = store.journal.binding();
        let intent = Record::Intent(recorded, digest, &saved);
        match reconcile(
            intent,
            None,
            Some((published, &mut store.stage)),
            manifest,
            request,
        ) {
            Ok(Action::FinishSync) => {}
            Ok(action) => return Err(FinishError::Reconcile(ReconcileError::Action(action))),
            Err(e) => return Err(FinishError::Reconcile(ReconcileError::Verification(e))),
        }
        store
            .sync_publication()
            .map_err(FinishError::PublishedUncertain)?;
        store
            .sync_receipt()
            .map_err(FinishError::PublishedUncertain)?;
        Ok(Completion {
            attempt: Attempt {
                job: request.job,
                nonce,
            },
            digest,
        })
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
        let name = journal_name(crate::linux::nonce()?)?;
        let file = crate::linux::create_private(&namespace, &name)?;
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
}

impl<J> LinuxStore<J> {
    fn open_published(
        parent: File,
        partial: CString,
        destination: CString,
        journal: J,
        entry: JournalEntry,
        lock: namespace::DestinationLock,
    ) -> io::Result<Self> {
        let stage = reopen_private(&parent, &destination, libc::O_RDONLY)?;
        let store = Self {
            parent,
            stage,
            partial,
            destination,
            journal,
            entry,
            lock,
        };
        store.check_published_files()?;
        Ok(store)
    }

    fn check_published_files(&self) -> io::Result<()> {
        // Rename must leave only the final name pointing to the verified stage.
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

    pub(super) struct LocalDir(pub(super) std::path::PathBuf);

    impl LocalDir {
        pub(super) fn create(label: &str) -> io::Result<Self> {
            let path =
                std::path::PathBuf::from(format!("./lucifer-{label}-{}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&path)?;
            Ok(Self(path))
        }
    }

    impl Drop for LocalDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    pub(super) struct Log {
        replace_on_intent: Option<std::path::PathBuf>,
        replace_on_receipt: Option<std::path::PathBuf>,
        create_on_receipt: Option<std::path::PathBuf>,
        receipt: bool,
        pub(super) name: String,
        intent: Option<(StageIdentity, Digest)>,
        pub(super) saved: Option<Binding<'static>>,
        corrected: std::rc::Rc<std::cell::OnceCell<Vec<u32>>>,
        fail_correction_write: bool,
        fail_sync: bool,
        recorded: &'static [u32],
        replace_on_sync: Option<std::path::PathBuf>,
        create_on_sync: Option<std::path::PathBuf>,
        replayed: u64,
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
            assert_eq!(indices, &[0]);
            self.appended = Some(generation);
            Ok(())
        }
        fn sync(&self) -> io::Result<()> {
            assert!(self.corrected.get().is_some() || self.appended == Some(1));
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
        fn sync_intent(&mut self, stage: &File, digest: Digest) -> io::Result<()> {
            self.intent = Some((StageIdentity::from(&stage.metadata()?), digest));
            if let Some(entry) = self.replace_on_intent.take() {
                replace_with_copy(&entry)?;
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
        quota: impl FnOnce(&File, u128) -> io::Result<()>,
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
        LinuxStore::create_checked(
            parent,
            &request,
            &manifest,
            metadata_bytes,
            quota,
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
                9,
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
        let mut expected_record = Vec::new();
        let result = LinuxStore::create_checked(
            File::open(&dir)?,
            &request,
            &manifest,
            4096,
            |_, _| Ok(()),
            |mut file, name, stage| {
                partial = Some(dir.join(name));
                let mut wrong = name.to_owned();
                let last = wrong.pop();
                wrong.push(if last == Some('0') { '1' } else { '0' });
                write_fixture(&mut file, &wrong, stage)?;
                file.rewind()?;
                std::io::Read::read_to_end(&mut file, &mut expected_record)?;
                file.rewind()?;
                let mut log = load_fixture(file)?;
                log.saved = Some(request);
                Ok(log)
            },
        );
        let error = result.err().map(|e| e.kind());
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        assert_eq!(fs::read(&entry)?, expected_record);
        let log = load_fixture(File::open(entry)?)?;
        let meta = fs::metadata(partial.unwrap())?;
        assert_eq!(meta.len(), 0);
        assert!(StageIdentity::from(&meta) == log.stage_identity()?);
        assert!(!dir.join(log.stage_name()).try_exists()?);
        assert!(!dir.join("final").try_exists()?);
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
        for (job, final_name, recorded) in [
            (8, "final", saved),
            (7, "other", saved),
            (
                9,
                "final",
                Binding {
                    job: 9,
                    source: b"other",
                    ..saved
                },
            ),
        ] {
            let request = Binding {
                job,
                final_name,
                ..saved
            };
            let mut partial = None;
            let result = LinuxStore::create_checked(
                File::open(&dir)?,
                &request,
                &manifest,
                4096,
                |_, _| Ok(()),
                |mut file, name, stage| {
                    partial = Some(dir.join(name));
                    file.write_all(b"evidence")?;
                    let mut log = Log::recorded(stage)?;
                    log.name = name.to_owned();
                    log.saved = Some(recorded);
                    Ok(log)
                },
            );
            errors.push(result.err().map(|e| e.kind()));
            assert_eq!(fs::read(partial.unwrap())?, b"");
            assert_eq!(
                fs::read(dir.join(format!(".lucifer/job-{job:032x}")))?,
                b"evidence"
            );
            assert!(!dir.join(final_name).try_exists()?);
        }
        fs::remove_dir_all(dir)?;
        assert_eq!(errors, [Some(io::ErrorKind::InvalidData); 3]);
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
                |_, _| Ok(()),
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
            assert!(!dir.join("final").exists());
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
    fn load_fixture(mut file: File) -> io::Result<Log> {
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
            |_, _| Ok(()),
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
        fn prepare_replay(&mut self) -> io::Result<(u64, Vec<u32>)> {
            Ok((self.replayed, self.recorded.to_vec()))
        }
        fn write_correction(
            &mut self,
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

    pub(super) fn fixture_binding(manifest: &Manifest<'_>) -> Binding<'static> {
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
                journal.recorded = &[0];
                journal.replayed = 41;
                Ok(journal)
            },
        )
        .unwrap();
        assert!(receiver.store.journal.corrected.get().unwrap().is_empty());
        assert!(receiver.bitmap().missing().eq([0]));
        assert!(matches!(
            receiver.commit(&manifest, Some(current), None),
            Err(Error::Verification(readback::Error::Incomplete))
        ));
        assert!(receiver.store.journal.intent.is_none());
        assert!(!receiver.store.journal.receipt);
        assert_eq!(fs::read(&partial)?, b"partMORE");
        assert!(!destination.try_exists()?);

        let mut batch = receiver.batch(&manifest).unwrap();
        let request = batch.request(attempt, 0).unwrap();
        batch.receive(request, b"partmore").unwrap();
        let ack = batch.finish()?;
        assert_eq!(ack.generation(), 43);
        assert!(ack.requests().eq([request]));
        // The confirmation supplied before repair cannot authorize a later commit.
        for confirmed in [None, Some(stale)] {
            assert!(matches!(
                receiver.commit(&manifest, confirmed, None),
                Err(Error::Verification(readback::Error::Unconfirmed))
            ));
            assert!(receiver.store.journal.intent.is_none());
            assert!(!receiver.store.journal.receipt);
            assert_eq!(fs::read(&partial)?, b"partmore");
            assert!(!destination.try_exists()?);
        }

        receiver.commit(&manifest, Some(current), None).unwrap();
        assert!(
            receiver.store.journal.intent == Some((log.stage_identity()?, *manifest.file_digest()))
        );
        assert!(receiver.store.journal.receipt);
        assert!(!partial.try_exists()?);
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
        let recover = |nonce, replayed, recorded| {
            LinuxStore::recover(
                File::open(&dir).unwrap(),
                &saved,
                &manifest,
                nonce,
                |file| {
                    let mut journal = load_fixture(file)?;
                    journal.saved = Some(saved);
                    journal.replayed = replayed;
                    journal.recorded = recorded;
                    Ok(journal)
                },
            )
            .unwrap()
        };
        let attempt = Attempt {
            job: saved.job,
            nonce: 91,
        };
        let mut receiver = recover(attempt.nonce, 0, &[]);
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
        assert!(receiver.store.journal.intent.is_none());
        assert!(!receiver.store.journal.receipt);
        assert!(!dir.join("final").try_exists()?);
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == log.stage_identity()?);
        assert_eq!(fs::read(&partial)?, b"partmorX");

        // Repairing the bytes cannot revive the attempt that failed readback.
        overwrite_tail(b'e')?;
        assert!(matches!(
            receiver.commit(&manifest, Some(confirmed), None),
            Err(Error::Verification(readback::Error::Inactive))
        ));
        assert!(receiver.store.journal.intent.is_none());
        assert!(!receiver.store.journal.receipt);
        assert!(!dir.join("final").try_exists()?);
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == log.stage_identity()?);
        assert_eq!(fs::read(&partial)?, b"partmore");

        // Leave the damaged tail for the next attempt to revalidate.
        overwrite_tail(b'X')?;
        drop(receiver);

        // Replay the acknowledged range so only rehashing can clear it.
        assert_eq!(ack.indices(), &[0]);
        let mut retry = recover(92, ack.generation(), &[0]);
        assert!(retry.store.journal.corrected.get().unwrap().is_empty());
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
        for case in ["journal", "stage"] {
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
            let target = if case == "journal" { &entry } else { &partial };
            let original = target.with_extension("original");
            let before = fs::read(target)?;
            let result = LinuxStore::recover(File::open(&dir)?, &saved, &manifest, 91, |file| {
                let mut journal = load_fixture(file)?;
                journal.saved = Some(saved);
                journal.replace_on_sync = Some(target.clone());
                Ok(journal)
            });
            assert_ne!(fs::metadata(&original)?.ino(), fs::metadata(target)?.ino());
            assert_eq!(fs::read(&original)?, before);
            assert_eq!(fs::read(&entry)?, record);
            assert_eq!(fs::read(&partial)?, b"part");
            assert!(!dir.join("final").try_exists()?);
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
        let (target, recorded) = if case == "journal" {
            (
                &entry,
                StageIdentity::from(&receiver.store.entry.file.metadata()?),
            )
        } else {
            (&partial, receiver.store.journal.stage_identity()?)
        };
        let original = target.with_extension("original");
        if during_sync {
            receiver.store.journal.replace_on_sync = Some(target.clone());
        }
        let mut batch = receiver.batch(&manifest).unwrap();
        let request = batch.request(attempt, 0).unwrap();
        batch.receive(request, b"partmore").unwrap();
        let before = fs::read(target)?;
        let replacement = if during_sync {
            None
        } else {
            replace_with_copy(target)?;
            Some(StageIdentity::from(&fs::metadata(target)?))
        };

        let result = batch.finish();
        assert!(StageIdentity::from(&fs::metadata(&original)?) == recorded);
        let current = StageIdentity::from(&fs::metadata(target)?);
        assert!(current != recorded);
        if let Some(replacement) = replacement {
            assert!(current == replacement);
        }
        assert_eq!(fs::read(&original)?, before);
        assert_eq!(fs::read(&entry)?, record);
        assert_eq!(fs::read(&partial)?, b"partmore");
        assert!(!dir.join("final").try_exists()?);
        fs::remove_dir_all(dir)?;
        assert_eq!(receiver.store.journal.appended, during_sync.then_some(2));
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidData));
        assert!(receiver.bitmap().missing().eq([0]));
        assert!(receiver.batch(&manifest).is_err());
        Ok(())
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
        for replayed in [41, u64::MAX - 2] {
            let mut receiver = recover(replayed).unwrap();
            let mut batch = receiver.batch(&manifest).unwrap();
            let request = batch.request(attempt, 0).unwrap();
            batch.receive(request, b"partmore").unwrap();
            let ack = batch.finish()?;
            assert_eq!(ack.generation(), replayed + 2);
            assert_eq!(receiver.store.journal.appended, Some(ack.generation()));
            assert!(ack.attempt() == attempt);
        }
        fs::remove_dir_all(dir)?;
        assert!(
            matches!(overflow, Some(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidInput)
        );
        Ok(())
    }

    #[test]
    fn binding_conflict_precedes_stage_lookup_size_and_generation_checks() -> io::Result<()> {
        use crate::recovery::reconcile::BindingError;
        let dir = std::env::temp_dir().join(format!("lucifer-binding-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        let path = dir.join(load_fixture(File::open(&entry)?)?.stage_name());
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let wrong = Binding {
            source: b"other",
            ..saved
        };
        let correction = std::rc::Rc::new(std::cell::OnceCell::new());
        let recover = |request, generation| {
            LinuxStore::recover(File::open(&dir).unwrap(), request, &manifest, 91, |file| {
                let mut journal = load_fixture(file)?;
                journal.saved = Some(saved);
                journal.corrected = correction.clone();
                journal.replayed = generation;
                Ok(journal)
            })
            .err()
        };
        let exhausted = recover(&wrong, u64::MAX);
        fs::write(&path, b"partmore!")?;
        let oversized = recover(&wrong, 0);
        let moved = dir.join("moved");
        fs::rename(&path, &moved)?;
        let missing = recover(&wrong, 0);
        let matched = recover(&saved, 0);
        assert!(correction.get().is_none());
        assert!(!dir.join("final").try_exists()?);
        assert_eq!(fs::read(&moved)?, b"partmore!");
        assert_eq!(fs::read(&entry)?, record);
        fs::remove_dir_all(dir)?;
        assert!(
            matches!(matched, Some(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::NotFound)
        );
        for error in [missing, oversized, exhausted] {
            assert!(
                matches!(error, Some(RecoveryError::Binding(BindingError::Conflict))),
                "{error:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn namespace_replaced_during_replay_blocks_correction() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-replay-lock-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let state = dir.join(".lucifer");
        let moved = dir.join("moved");
        let entry = "job-00000000000000000000000000000007";
        let record = fs::read(state.join(entry))?;
        let partial = dir.join(load_fixture(File::open(state.join(entry))?)?.stage_name());
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let correction = std::rc::Rc::new(std::cell::OnceCell::new());
        let mut rival = None;
        let result = LinuxStore::recover(File::open(&dir)?, &saved, &manifest, 91, |file| {
            let mut journal = load_fixture(file)?;
            journal.saved = Some(saved);
            journal.corrected = correction.clone();
            fs::rename(&state, &moved)?;
            let current = namespace::open(&File::open(&dir)?)?;
            rival = Some(namespace::lock(&current, c"final")?);
            Ok(journal)
        });
        assert!(rival.is_some());
        assert_eq!(fs::read(moved.join(entry))?, record);
        assert!(!state.join(entry).try_exists()?);
        assert_eq!(fs::read(partial)?, b"part");
        assert!(!dir.join("final").try_exists()?);
        drop(rival);
        fs::remove_dir_all(dir)?;
        assert!(correction.get().is_none());
        assert!(
            matches!(result, Err(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
        );
        Ok(())
    }

    #[test]
    fn journal_replacement_during_replay_blocks_correction_and_preserves_evidence() -> io::Result<()>
    {
        let dir = std::env::temp_dir().join(format!("lucifer-replay-swap-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let moved = dir.join(".lucifer/moved");
        let original = fs::metadata(&entry)?.ino();
        let replacement = std::cell::OnceCell::new();
        let record = fs::read(&entry)?;
        let log = load_fixture(File::open(&entry)?)?;
        let partial = dir.join(log.stage_name());
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let correction = std::rc::Rc::new(std::cell::OnceCell::new());
        let result = LinuxStore::recover(File::open(&dir)?, &saved, &manifest, 91, |file| {
            let mut journal = load_fixture(file)?;
            journal.saved = Some(saved);
            journal.corrected = correction.clone();
            fs::rename(&entry, &moved)?;
            fs::copy(&moved, &entry)?;
            replacement.set(fs::metadata(&entry)?.ino()).unwrap();
            Ok(journal)
        });
        let error = result.err();
        let replacement = replacement.into_inner().unwrap();
        assert_ne!(original, replacement);
        assert_eq!(fs::metadata(&moved)?.ino(), original);
        assert_eq!(fs::metadata(&entry)?.ino(), replacement);
        assert_eq!(fs::read(&entry)?, record);
        assert_eq!(fs::read(&moved)?, record);
        assert_eq!(fs::read(&partial)?, b"part");
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == log.stage_identity()?);
        assert!(!dir.join("final").try_exists()?);
        fs::remove_dir_all(dir)?;
        assert!(correction.get().is_none());
        assert!(
            matches!(error, Some(RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
        );
        Ok(())
    }

    #[test]
    fn destination_created_during_correction_sync_blocks_recovery_plan() -> io::Result<()> {
        let dir =
            std::env::temp_dir().join(format!("lucifer-late-conflict-{}", std::process::id()));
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
        let result = LinuxStore::recover(File::open(&dir)?, &saved, &manifest, 91, |file| {
            let mut journal = load_fixture(file)?;
            journal.saved = Some(saved);
            journal.create_on_sync = Some(destination.clone());
            Ok(journal)
        });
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
        for case in ["matching", "dangling", "during-replay"] {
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
            } else if case == "dangling" {
                symlink("missing", &destination)?;
            }
            let before = fs::read(&partial)?;
            let mut inode = if case == "during-replay" {
                None
            } else {
                Some(fs::symlink_metadata(&destination)?.ino())
            };
            let correction = std::rc::Rc::new(std::cell::OnceCell::new());
            let result = LinuxStore::recover(File::open(&dir)?, &saved, &manifest, 91, |file| {
                let mut journal = load_fixture(file)?;
                if case == "during-replay" {
                    let mut new_file = File::create_new(&destination)?;
                    new_file.write_all(b"keep")?;
                    inode = Some(new_file.metadata()?.ino());
                }
                journal.saved = Some(saved);
                journal.corrected = correction.clone();
                Ok(journal)
            });
            let error = result.err();
            assert_eq!(fs::read(&entry)?, record);
            assert_eq!(fs::read(&partial)?, before);
            assert!(StageIdentity::from(&fs::metadata(&partial)?) == log.stage_identity()?);
            assert_eq!(fs::symlink_metadata(&destination)?.ino(), inode.unwrap());
            if case == "matching" {
                assert_eq!(fs::read(&destination)?, b"partmore");
            } else if case == "during-replay" {
                assert_eq!(fs::read(&destination)?, b"keep");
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
        let record = fs::read(&entry)?;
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
            journal.recorded = &[0];
            journal.corrected = correction.clone();
            Ok(journal)
        });
        let error = result.err();
        assert_eq!(fs::read(&entry)?, record);
        assert_eq!(fs::read(&partial)?, b"partmore!");
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == log.stage_identity()?);
        assert!(!dir.join("final").try_exists()?);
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
        let store = synced_fixture(&dir)?;
        let stage = dir.join(store.journal.stage_name());
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        drop(store);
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
                    log.recorded = &[0];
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
        assert_eq!(fs::read(&stage)?, b"part");
        assert_eq!(fs::read(&entry)?, record);
        let receiver = recover(92, false).unwrap();
        assert!(receiver.store.journal.corrected.get().unwrap().is_empty());
        assert!(receiver.bitmap().missing().eq([0]));
        assert_eq!(
            fs::read(dir.join(receiver.store.journal.stage_name()))?,
            b"part"
        );
        drop(receiver);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn failed_correction_sync_requires_fresh_validation_of_both_ranges() -> io::Result<()> {
        use std::{cell::OnceCell, rc::Rc};

        let dir = std::env::temp_dir().join(format!("lucifer-retry-sync-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        drop(synced_fixture(&dir)?);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let path = dir.join(load_fixture(File::open(&entry)?)?.stage_name());
        let record = fs::read(&entry)?;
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
                    log.recorded = &[0, 1];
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
        assert_eq!(fs::read(&path)?, bytes);
        assert_eq!(fs::read(&entry)?, record);

        // Replay the original record after the failed sync, with the damage reversed.
        bytes[0] ^= 1;
        bytes[split] ^= 1;
        fs::write(&path, &bytes)?;
        let corrected = Rc::new(OnceCell::new());
        let receiver = recover(92, false, corrected.clone()).unwrap();
        assert_eq!(corrected.get().unwrap(), &[0]);
        assert!(receiver.bitmap().missing().eq([1]));
        assert_eq!(fs::read(&path)?, bytes);
        assert_eq!(fs::read(&entry)?, record);
        drop(receiver);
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
        let recover = |request, fail_sync, recorded| {
            LinuxStore::recover(File::open(&dir).unwrap(), request, &manifest, 91, |file| {
                let mut log = load_fixture(file)?;
                log.saved = Some(saved);
                log.fail_sync = fail_sync;
                log.recorded = recorded;
                Ok(log)
            })
        };
        let wrong = Binding {
            source: b"other",
            ..saved
        };
        assert!(matches!(
            recover(&wrong, false, &[0]),
            Err(RecoveryError::Binding(BindingError::Conflict))
        ));
        fs::write(&path, b"partmore")?;
        let receiver = recover(&saved, false, &[]).unwrap();
        assert_eq!(receiver.bitmap().missing().next(), Some(0));
        assert!(receiver.store.journal.corrected.get().unwrap().is_empty());
        drop(receiver);
        for bytes in [b"part".as_slice(), b"partMORE", b"partmore"] {
            fs::write(&path, bytes)?;
            assert!(
                matches!(recover(&saved, true, &[0]), Err(RecoveryError::Io(e)) if e.kind()==io::ErrorKind::StorageFull)
            );
            let receiver = recover(&saved, false, &[0]).unwrap();
            let intact = bytes == b"partmore";
            assert_eq!(receiver.bitmap().missing().next(), (!intact).then_some(0));
            assert_eq!(
                receiver.store.journal.corrected.get().unwrap(),
                &if intact { vec![0] } else { vec![] }
            );
            assert!(
                matches!(recover(&saved, false, &[0]), Err(RecoveryError::Io(e)) if e.kind()==io::ErrorKind::WouldBlock)
            );
            assert_eq!(fs::read(&path)?, bytes);
        }
        fs::remove_dir_all(dir)
    }

    #[test]
    fn resume_after_writer_is_killed() -> io::Result<()> {
        use std::{
            io::{BufRead, BufReader, Read, Seek, SeekFrom},
            os::unix::process::ExitStatusExt,
            process::{Command, Stdio},
        };
        const CHILD: &str = "LUCIFER_TEST_INTERRUPTED_WRITER";
        const READY: &str = "writer synced";
        if let Some(dir) = std::env::var_os(CHILD) {
            let _store = synced_fixture(dir.as_ref())?;
            writeln!(io::stdout(), "\n{READY}")?;
            // Keep the lock until killed. EOF also lets us exit if the parent fails.
            io::stdin().read_exact(&mut [0])?;
            return Ok(());
        }

        let dir = std::env::temp_dir().join(format!("lucifer-interrupt-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut child = Command::new(std::env::current_exe()?)
            .args(["resume_after_writer_is_killed", "--nocapture"])
            .env(CHILD, &dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            if output.read_line(&mut line)? == 0 {
                panic!("writer exited before sync: {}", child.wait()?);
            }
            if line.trim_end() == READY {
                break;
            }
        }
        let resume = || LinuxStore::resume(File::open(&dir)?, "final", 7, load_fixture);
        let busy = resume().err().map(|e| e.kind());
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let record = fs::read(&entry)?;
        child.kill()?;
        let status = child.wait()?;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert_eq!(busy, Some(io::ErrorKind::WouldBlock));

        let mut store = resume()?;
        let mut bytes = Vec::new();
        store.stage.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"part");
        store.stage().seek(SeekFrom::Start(4))?;
        store.stage().write_all(b"more")?;
        store.sync_data()?;
        drop(store);
        let mut reopened = resume()?;
        bytes.clear();
        reopened.stage.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"partmore");
        drop(reopened);
        assert_eq!(fs::read(entry)?, record);
        assert!(!dir.join("final").exists());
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
        // Cut the fixture inside the inode field and exercise the real read error.
        let truncated = &record[..15];
        fs::write(&entry, truncated)?;
        let failed = LinuxStore::resume(File::open(&dir)?, "final", 7, load_fixture);
        assert!(matches!(failed, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof));
        assert_eq!(fs::read(&path)?, b"part");
        assert_eq!(fs::read(&entry)?, truncated);
        fs::write(&entry, &record)?;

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
        assert!(!dir.join("final").exists());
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
        assert!(!dir.join(".lucifer").exists());
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.join(".lucifer"))
            .unwrap();
        let missing = resume().err().map(|e| e.kind());
        assert!(!entry.exists());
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
        // A different job with the same low bits must not load this record.
        let other_job = 7 | (1u128 << 127);
        let missing_job = LinuxStore::<Log>::resume::<io::Error>(
            File::open(&dir).unwrap(),
            "final",
            other_job,
            |_| panic!("loaded the wrong job"),
        );
        assert!(matches!(missing_job, Err(e) if e.kind() == io::ErrorKind::NotFound));
        let store = resume().unwrap();
        // The destination lock must win over the missing journal even for an alias.
        let alias = LinuxStore::<Log>::resume::<io::Error>(
            File::open(&dir).unwrap(),
            "FINAL",
            other_job,
            |_| panic!("loaded while the destination was locked"),
        );
        assert!(matches!(alias, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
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
        assert!(!dir.join("final").exists());
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(replaced, Some(io::ErrorKind::InvalidData));
        assert_eq!(other_device, Some(io::ErrorKind::InvalidData));
        assert_eq!(missing, Some(io::ErrorKind::UnexpectedEof));
        assert_eq!(restored, None);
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
        assert!(!dir.join("final").exists());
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
    fn finish_publication_rechecks_the_renamed_file_before_replying() -> io::Result<()> {
        use crate::recovery::checkpoint::batch::Attempt;

        let dir = std::env::temp_dir().join(format!("lucifer-finish-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let store = published_fixture(&dir)?;
        let partial = dir.join(store.journal.stage_name());
        let destination = dir.join("final");
        let inode = fs::metadata(&destination)?.ino();
        let receipt = dir.join("receipt");
        let encoded = plan(&mut &b"partmore"[..], Layout::new(8).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = fixture_binding(&manifest);
        let digest = *manifest.file_digest();
        let retry = |parent, request: &Binding<'_>, recorded| {
            LinuxStore::finish_publication(parent, request, &manifest, 91, |file| {
                let mut log = load_fixture(file)?;
                log.saved = Some(saved);
                log.create_on_receipt = Some(receipt.clone());
                Ok((log, recorded))
            })
        };
        let finish = |parent| retry(parent, &saved, digest);
        assert!(matches!(
            finish(File::open(&dir)?),
            Err(FinishError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock
        ));
        drop(store);
        let entry = dir.join(".lucifer/job-00000000000000000000000000000007");
        let evidence = fs::read(&entry)?;
        File::create_new(&partial)?.write_all(b"other")?;
        assert!(matches!(
            finish(File::open(&dir)?),
            Err(FinishError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(fs::read(&partial)?, b"other");
        fs::remove_file(&partial)?;
        let original = dir.join("original");
        fs::rename(&destination, &original)?;
        let other = Binding {
            source: b"other",
            ..saved
        };
        for (request, recorded) in [(&other, digest), (&saved, [0; 32])] {
            assert!(matches!(
                retry(File::open(&dir)?, request, recorded),
                Err(FinishError::Reconcile(ReconcileError::Action(
                    Action::Conflict
                )))
            ));
        }
        fs::copy(&original, &destination)?;
        assert!(matches!(
            finish(File::open(&dir)?),
            Err(FinishError::Reconcile(ReconcileError::Action(
                Action::Conflict
            )))
        ));
        assert_eq!(fs::read(&destination)?, b"partmore");
        assert_eq!(fs::read(&entry)?, evidence);
        fs::remove_file(&destination)?;
        fs::rename(&original, &destination)?;
        fs::write(&destination, b"partMore")?;
        assert!(matches!(
            finish(File::open(&dir)?),
            Err(FinishError::Reconcile(ReconcileError::Verification(
                crate::recovery::readback::Error::Digest
            )))
        ));
        assert!(!receipt.try_exists()?);
        fs::write(&destination, b"partmore")?;
        File::create_new(&receipt)?;
        assert!(matches!(
            finish(File::open(&dir)?),
            Err(FinishError::PublishedUncertain(e)) if e.kind() == io::ErrorKind::AlreadyExists
        ));
        fs::remove_file(&receipt)?;
        let completed = finish(File::open(&dir)?).unwrap();
        assert!(receipt.try_exists()?);
        assert_eq!(fs::metadata(&destination)?.ino(), inode);
        assert!(!partial.try_exists()?);
        let mut reply = Vec::new();
        completed.write(&mut reply, 1)?;
        confirmation::read_completion(&mut &reply[..], Attempt { job: 7, nonce: 91 }, 1, digest)?;
        fs::remove_dir_all(dir)
    }

    #[test]
    fn recreated_partial_name_blocks_receipt_and_preserves_both_names() -> io::Result<()> {
        for case in ["file", "dangling", "directory"] {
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
            } else if case == "directory" {
                fs::create_dir(&partial)?;
            } else {
                symlink("missing", &partial)?;
            }
            let inode = fs::symlink_metadata(&partial)?.ino();
            let result = store.sync_receipt();
            assert_eq!(fs::symlink_metadata(&partial)?.ino(), inode);
            if case == "file" {
                assert_eq!(fs::read(&partial)?, b"partmore");
            } else if case == "directory" {
                assert_eq!(fs::read_dir(&partial)?.count(), 0);
            } else {
                assert_eq!(fs::read_link(&partial)?, std::path::Path::new("missing"));
            }
            assert!(
                StageIdentity::from(&fs::metadata(&destination)?)
                    == store.journal.stage_identity()?
            );
            assert_eq!(fs::read(destination)?, b"partmore");
            assert_eq!(
                fs::metadata(&entry)?.ino(),
                store.entry.file.metadata()?.ino()
            );
            assert!(
                store.journal.intent
                    == Some((
                        store.journal.stage_identity()?,
                        *blake3::hash(b"partmore").as_bytes()
                    ))
            );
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

        let digest = *blake3::hash(b"partmore").as_bytes();
        let record = fs::read(&entry)?;
        let journal_inode = store.entry.file.metadata()?.ino();
        let target = if case == "destination" {
            &destination
        } else {
            &entry
        };
        replace_with_copy(target)?;
        let original = target.with_extension("original");
        let replacement = fs::metadata(target)?.ino();
        assert_ne!(replacement, fs::metadata(&original)?.ino());
        let result = store.sync_receipt();

        assert!(store.journal.intent == Some((identity, digest)));
        assert!(!partial.try_exists()?);
        assert_eq!(fs::metadata(target)?.ino(), replacement);
        let (published, journal) = if case == "destination" {
            assert_eq!(fs::read(&original)?, b"partmore");
            (&original, &entry)
        } else {
            assert_eq!(fs::read(&original)?, record);
            (&destination, &original)
        };
        assert!(StageIdentity::from(&fs::metadata(published)?) == identity);
        assert_eq!(fs::metadata(journal)?.ino(), journal_inode);
        assert_eq!(fs::read(destination)?, b"partmore");
        assert_eq!(fs::read(entry)?, record);
        fs::remove_dir_all(dir)?;
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidData));
        assert!(!store.journal.receipt);
        Ok(())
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
            let (target, original_inode) = match case {
                "journal" => (entry.clone(), store.entry.file.metadata()?.ino()),
                "destination" => (destination.clone(), store.stage.metadata()?.ino()),
                "lock" => {
                    let lock = fixture_lock_path(&dir.join(".lucifer"))?;
                    let inode = fs::metadata(&lock)?.ino();
                    (lock, inode)
                }
                _ => unreachable!(),
            };
            let original = target.with_extension("original");
            store.journal.replace_on_receipt = Some(target.clone());
            let map = revalidate(&manifest, &mut store.stage, &[0], |_| Ok(())).unwrap();
            let mut receiver = Coordinator::new(store, map, 1, 9);
            let result = receiver.commit(&manifest, Some(confirmation(manifest.id())), None);
            assert!(receiver.store.journal.receipt);
            assert!(!partial.try_exists()?);
            assert_eq!(fs::metadata(&original)?.ino(), original_inode);
            assert_ne!(fs::metadata(&target)?.ino(), original_inode);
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
        assert!(receiver.store.journal.intent == Some((identity, *manifest.file_digest())));
        assert!(!receiver.store.journal.receipt);
        assert!(!dir.join("final").try_exists()?);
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
        let identity = store.journal.stage_identity()?;
        let journal_inode = store.entry.file.metadata()?.ino();
        if during_intent {
            store.journal.replace_on_intent = Some(entry.clone());
        } else {
            replace_with_copy(&entry)?;
        }
        let mut receiver = Coordinator::new(store, map, 1, 9);
        let result = receiver.commit(&manifest, Some(confirmation(manifest.id())), None);
        let published = dir.join("final").try_exists()?;
        let staged = fs::read(&partial);
        assert_eq!(
            fs::metadata(entry.with_extension("original"))?.ino(),
            journal_inode
        );
        assert_ne!(fs::metadata(&entry)?.ino(), journal_inode);
        assert_eq!(fs::read(entry.with_extension("original"))?, record);
        assert_eq!(fs::read(&entry)?, record);
        fs::remove_dir_all(dir)?;
        assert!(!published);
        assert_eq!(staged?, b"partmore");
        assert!(
            receiver.store.journal.intent
                == during_intent.then_some((identity, *manifest.file_digest()))
        );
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

        let identity = receiver.store.journal.stage_identity()?;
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
        assert!(
            receiver.store.journal.intent
                == during_intent.then_some((identity, *manifest.file_digest()))
        );
        assert_eq!(fs::metadata(&original)?.ino(), inode);
        assert_ne!(fs::metadata(&lock)?.ino(), inode);
        assert_eq!(fs::read(original)?, fs::read(lock)?);
        assert!(!receiver.store.journal.receipt);
        assert!(!dir.join("final").try_exists()?);
        assert_eq!(fs::read(&partial)?, b"partmore");
        assert!(StageIdentity::from(&fs::metadata(&partial)?) == identity);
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
            "link",
            "swapped",
            "lost_record",
            "changed_record",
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
                "changed_record" => store.journal.identity.as_mut().unwrap().inode ^= 1,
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
                    assert_eq!(fs::metadata(&dest).unwrap().ino(), identity.inode);
                    assert_eq!(fs::read(&dest).unwrap(), b"new");
                }
                "lost_record" | "changed_record" => {
                    let expected = if case == "lost_record" {
                        io::ErrorKind::UnexpectedEof
                    } else {
                        io::ErrorKind::InvalidData
                    };
                    assert!(matches!(result, Err(Error::Unpublished(e)) if e.kind() == expected));
                    assert!(!dest.exists());
                    assert_eq!(fs::read(&stage).unwrap(), b"new");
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
            if !matches!(case, "swapped" | "lost_record" | "changed_record") {
                fs::remove_file(&dest).unwrap();
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
