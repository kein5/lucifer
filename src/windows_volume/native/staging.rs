use super::{
    LockedReceiverParent, ReceiverHeader, StageFile, append_receipt, child, full_size_information,
    journal_io, receiver, stage_record,
};
use crate::layout::Layout;
use crate::manifest::Digest;
use crate::recovery::checkpoint::{
    CheckpointStore, Coordinator, SourceConfirmation,
    batch::{Attempt, RequestBudget, StageStore},
    publication::{self, Completion, PublicationStore, RenameError, RenamePermit},
};
use crate::recovery::{
    self, Bitmap, RecoveryError, journal::receiver::Publication, readback, reconcile::Binding,
};
use std::{
    fs::File,
    io::{self, Seek, SeekFrom, Write},
};

/// A new job that passed every check under the held parent lock.
pub(super) struct Admission<'p, 'r> {
    parent: &'p LockedReceiverParent<'p>,
    request: Binding<'r>,
    canonical: &'r [u8],
    layout: Layout,
    map: Bitmap,
    name: String,
}

impl<'p> Admission<'p, '_> {
    /// First sync the local start record of a pull, or read STRT for a push.
    /// A failed initialization can leave private files for reconciliation.
    pub(super) fn create_receiver(
        self,
        nonce: u128,
        budget: RequestBudget,
    ) -> io::Result<Coordinator<impl StageStore + PublicationStore + 'p>> {
        self.create_with_sync(nonce, budget, File::sync_all)
    }

    fn create_with_sync(
        self,
        nonce: u128,
        budget: RequestBudget,
        mut sync: impl FnMut(&File) -> io::Result<()>,
    ) -> io::Result<Coordinator<ResumedStore<'p>>> {
        let Self {
            parent,
            request,
            canonical,
            layout,
            map,
            name,
        } = self;
        let id = u128::from_be_bytes(super::random_bytes()?);
        let stage = StageFile::create(parent.parent(), id, parent.account)?;
        sync(stage.file())?;
        let header = stage.receiver_header(&request, canonical)?;
        let mut journal = child::create_journal(parent.metadata(), &name, parent.account)?;
        journal.write_all(&header)?;
        let store = ResumedStore {
            parent,
            stage,
            journal,
            name,
            layout,
            final_name: request.final_name.to_owned(),
            header,
            #[cfg(test)]
            before_checkpoint_sync: None,
            intent: None,
        };
        sync(&store.journal)?;
        store.recheck()?;
        Ok(Coordinator::with_request_budget(
            store, map, 0, nonce, budget,
        ))
    }
}

impl LockedReceiverParent<'_> {
    /// Reopen and flush the stage for an unexpired intent, then verify all bytes.
    /// The caller still needs source confirmation and a synced intent before rename.
    pub fn reverify_intent(&self, request: &Binding<'_>) -> Result<StageFile<'_>, readback::Error> {
        use readback::Error::Io;

        let (bytes, journal) = self.read_job(request.job).map_err(Io)?;
        let (header, stage, _) = self.open_intent(&bytes, &journal, request).map_err(Io)?;
        readback::verify_stage(stage.file(), &header.manifest, request.expected.as_ref())?;
        self.check_staging(&stage, request.final_name).map_err(Io)?;
        let name = format!("job-{:032x}", request.job);
        child::recheck_final(self.metadata(), &name, &journal, self.account).map_err(Io)?;
        Ok(stage)
    }

    /// Publish an unexpired intent left by an earlier attempt under this lock.
    /// Supply a fresh authenticated attempt nonce and its source confirmation.
    /// Reverify the stage before trimming a torn receipt and resyncing intent.
    /// If the stage is gone, reconcile the final name separately.
    pub fn commit_intent(
        &self,
        request: &Binding<'_>,
        nonce: u128,
        confirmed: Option<SourceConfirmation>,
    ) -> Result<Completion, publication::Error> {
        use publication::Error::{Conflict, Unknown};

        let attempt = Attempt {
            job: request.job,
            nonce,
        };
        let confirmed = confirmed
            .filter(|proof| proof.attempt == attempt && proof.manifest_id == request.manifest_id)
            .ok_or(publication::Error::Verification(
                readback::Error::Unconfirmed,
            ))?;
        self.recheck().map_err(Unknown)?;
        let name = format!("job-{:032x}", request.job);
        let journal = child::open_journal(self.metadata(), &name, self.account).map_err(Unknown)?;
        let bytes = journal_io::read_journal(&journal).map_err(Unknown)?;
        let (header, stage, end) = self.open_intent(&bytes, &journal, request).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                Conflict(e)
            } else {
                Unknown(e)
            }
        })?;
        let store = ResumedStore {
            parent: self,
            stage,
            journal,
            name,
            layout: header.manifest.layout(),
            final_name: request.final_name.to_owned(),
            header: bytes[..header.consumed].to_vec(),
            #[cfg(test)]
            before_checkpoint_sync: None,
            intent: Some(bytes[..end].to_vec()),
        };
        publication::commit_intent(
            store,
            &header.manifest,
            confirmed,
            request.expected.as_ref(),
        )
    }

    fn open_intent<'b>(
        &self,
        bytes: &'b [u8],
        journal: &File,
        request: &Binding<'_>,
    ) -> io::Result<(ReceiverHeader<'b>, StageFile<'_>, usize)> {
        let (header, replay) = self.replay(bytes, request)?;
        if replay.publication != Publication::Intent || !journal_io::current_journal(journal)? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let stage = StageFile::reopen_saved(self.parent(), &header, self.account)?;
        child::require_absent(self.parent(), request.final_name)?;
        Ok((header, stage, replay.valid_end))
    }

    /// Rehash a locked staging job and sync the corrected checkpoint before reuse.
    pub fn resume_staging(
        &self,
        request: &Binding<'_>,
    ) -> Result<(StageFile<'_>, Bitmap, u64), RecoveryError> {
        let (store, map, generation) = self.resume_with_sync(request, File::sync_all)?;
        Ok((store.stage, map, generation))
    }

    /// Run every check that can refuse a new stage. Create nothing.
    pub(super) fn admit<'r>(
        &self,
        request: &Binding<'r>,
        canonical: &'r [u8],
    ) -> io::Result<Admission<'_, 'r>> {
        if request.parent != self.parent_id() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (layout, metadata_bytes, map) = journal_io::plan_new_receiver(request, canonical)?;
        self.recheck()?;
        child::require_absent(self.parent(), request.final_name)?;
        let name = format!("job-{:032x}", request.job);
        child::require_absent(self.metadata(), &name)?;
        full_size_information(&self.parent)?.require_space(layout, metadata_bytes)?;
        Ok(Admission {
            parent: self,
            request: *request,
            canonical,
            layout,
            map,
            name,
        })
    }

    #[cfg(test)]
    pub(super) fn create_receiver(
        &self,
        request: &Binding<'_>,
        canonical: &[u8],
        nonce: u128,
    ) -> io::Result<Coordinator<impl StageStore + PublicationStore + '_>> {
        self.create_with_sync(request, canonical, nonce, File::sync_all)
    }

    #[cfg(test)]
    pub(super) fn create_with_sync(
        &self,
        request: &Binding<'_>,
        canonical: &[u8],
        nonce: u128,
        sync: impl FnMut(&File) -> io::Result<()>,
    ) -> io::Result<Coordinator<impl StageStore + PublicationStore + '_>> {
        self.admit(request, canonical)?
            .create_with_sync(nonce, RequestBudget::default(), sync)
    }

    /// Resume a staging job with a fresh authenticated attempt nonce.
    /// Keep the journal and stage open until the coordinator drops.
    /// Commit publishes under this lock. A later name collision is a conflict.
    pub fn resume_receiver(
        &self,
        request: &Binding<'_>,
        nonce: u128,
    ) -> Result<Coordinator<impl StageStore + PublicationStore + '_>, RecoveryError> {
        self.resume_with_request_budget(request, nonce, RequestBudget::default())
    }

    pub(super) fn resume_with_request_budget(
        &self,
        request: &Binding<'_>,
        nonce: u128,
        budget: RequestBudget,
    ) -> Result<Coordinator<impl StageStore + PublicationStore + '_>, RecoveryError> {
        let (store, map, generation) = self.resume_with_sync(request, File::sync_all)?;
        Ok(Coordinator::with_request_budget(
            store, map, generation, nonce, budget,
        ))
    }

    pub(super) fn resume_with_sync(
        &self,
        request: &Binding<'_>,
        sync: impl Fn(&File) -> io::Result<()>,
    ) -> Result<(ResumedStore<'_>, Bitmap, u64), RecoveryError> {
        self.recheck()?;
        let name = format!("job-{:032x}", request.job);
        let file = child::open_journal(self.metadata(), &name, self.account)?;
        let bytes = journal_io::read_journal(&file)?;
        let (header, replay) = self.replay_bound(&bytes, request)?;
        let saved = bytes[..header.consumed].to_vec();
        if !journal_io::current_journal(&file)? {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
        let check = || child::recheck_final(self.metadata(), &name, &file, self.account);
        let layout = header.manifest.layout();
        let (stage, map, generation) = self.recover_replayed(
            (header, replay),
            request,
            |end| {
                check()?;
                if end < bytes.len() {
                    file.set_len(end as u64)?;
                    sync(&file)?;
                }
                Ok(())
            },
            |end, generation, good| {
                check()?;
                journal_io::append_correction(
                    &file,
                    &bytes[..end],
                    layout,
                    request,
                    generation,
                    good,
                    |missing, extra| {
                        full_size_information(&self.parent)?.require_space(missing, extra)
                    },
                )?;
                sync(&file)
            },
        )?;
        check()?;
        let store = ResumedStore {
            parent: self,
            stage,
            journal: file,
            name,
            layout,
            final_name: request.final_name.to_owned(),
            header: saved,
            #[cfg(test)]
            before_checkpoint_sync: None,
            intent: None,
        };
        Ok((store, map, generation))
    }

    /// Pass a bounded, unexpired journal read under this lock and the authenticated request.
    /// Only staging records can resume. The callback must remove any torn tail at
    /// the supplied offset, sync the truncation, then append and sync an LCS1
    /// correction for the supplied generation and intact indices.
    pub fn recover_staging(
        &self,
        bytes: &[u8],
        request: &Binding<'_>,
        persist: impl FnOnce(usize, u64, &mut dyn Iterator<Item = u32>) -> io::Result<()>,
    ) -> Result<(StageFile<'_>, Bitmap, u64), RecoveryError> {
        self.recover_replayed(
            self.replay_bound(bytes, request)?,
            request,
            |_| Ok(()),
            persist,
        )
    }

    fn recover_replayed(
        &self,
        (saved, replay): (ReceiverHeader<'_>, receiver::Replay),
        request: &Binding<'_>,
        prepare: impl FnOnce(usize) -> io::Result<()>,
        persist: impl FnOnce(usize, u64, &mut dyn Iterator<Item = u32>) -> io::Result<()>,
    ) -> Result<(StageFile<'_>, Bitmap, u64), RecoveryError> {
        if replay.publication != Publication::Staging {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let generation = replay
            .checkpoints
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        child::require_absent(self.parent(), request.final_name)?;
        let stage = StageFile::reopen_saved(self.parent(), &saved, self.account)?;
        if stage.file().metadata()?.len() > saved.manifest.layout().size() {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
        self.check_staging(&stage, request.final_name)?;
        prepare(replay.valid_end)?;
        let map = recovery::recover(
            &saved.binding,
            request,
            &saved.manifest,
            &mut stage.file(),
            &replay.checkpoints.recorded,
            |good| {
                self.check_staging(&stage, request.final_name)?;
                persist(replay.valid_end, generation, good)
            },
        )?;
        self.check_staging(&stage, request.final_name)?;
        Ok((stage, map, generation))
    }

    fn check_staging(&self, stage: &StageFile<'_>, final_name: &str) -> io::Result<()> {
        self.recheck()?;
        stage.recheck(self.account)?;
        child::require_absent(self.parent(), final_name)
    }
}

pub(super) struct ResumedStore<'a> {
    parent: &'a LockedReceiverParent<'a>,
    stage: StageFile<'a>,
    journal: File,
    name: String,
    layout: crate::layout::Layout,
    final_name: String,
    header: Vec<u8>,
    #[cfg(test)]
    pub(super) before_checkpoint_sync: Option<&'a BeforeCheckpointSync<'a>>,
    intent: Option<Vec<u8>>,
}

impl ResumedStore<'_> {
    fn recheck(&self) -> io::Result<()> {
        self.check_locked()?;
        child::require_absent(self.parent.parent(), &self.final_name)
    }

    fn check_locked(&self) -> io::Result<()> {
        self.parent.recheck()?;
        self.stage.recheck(self.parent.account)?;
        self.check_journal()
    }

    fn check_published(&self) -> io::Result<()> {
        self.parent.recheck()?;
        self.stage
            .recheck_renamed(&self.final_name, self.parent.account)?;
        self.check_journal()
    }

    fn check_journal(&self) -> io::Result<()> {
        child::recheck_final(
            self.parent.metadata(),
            &self.name,
            &self.journal,
            self.parent.account,
        )
    }

    fn read_replayed(
        &self,
        digest: &Digest,
        publication: Publication,
    ) -> io::Result<(Vec<u8>, usize)> {
        (&self.journal).rewind()?;
        let bytes = journal_io::read_journal(&self.journal)?;
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        if !bytes.starts_with(self.intent.as_ref().unwrap_or(&self.header)) {
            return Err(invalid());
        }
        let header = stage_record::decode(&bytes)?;
        let replay = receiver::replay(&bytes, header.consumed, &header.manifest)?;
        if header.consumed != self.header.len()
            || replay.publication != publication
            || replay.checkpoints.recorded.len() != self.layout.count() as usize
            || header.manifest.file_digest() != digest
            || header.identity != self.stage.identity()?
        {
            return Err(invalid());
        }
        Ok((bytes, replay.valid_end))
    }
}

impl StageStore for ResumedStore<'_> {
    fn stage(&mut self) -> &mut (impl io::Seek + io::Write) {
        self.stage.file_mut()
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Flush {
    Data,
    Journal,
}

#[cfg(test)]
type BeforeCheckpointSync<'a> = dyn Fn(Flush) -> io::Result<()> + Sync + 'a;

impl CheckpointStore for ResumedStore<'_> {
    fn sync_data(&mut self) -> io::Result<()> {
        self.recheck()?;
        #[cfg(test)]
        if let Some(sync) = self.before_checkpoint_sync {
            sync(Flush::Data)?;
        }
        self.stage.file().sync_all()
    }

    fn append(&mut self, generation: u64, indices: &[u32]) -> io::Result<()> {
        use io::Write;

        self.recheck()?;
        let record = recovery::journal::encode(self.layout, generation, indices)?;
        self.journal.write_all(&record)
    }

    fn sync_journal(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if let Some(sync) = self.before_checkpoint_sync {
            sync(Flush::Journal)?;
        }
        self.journal.sync_all()?;
        self.recheck()
    }
}

#[cfg(test)]
pub(super) static RESYNC_INTENT: std::sync::OnceLock<fn(&File) -> io::Result<()>> =
    std::sync::OnceLock::new();

#[cfg(test)]
pub(super) static AFTER_RENAME: std::sync::OnceLock<fn() -> !> = std::sync::OnceLock::new();

#[cfg(test)]
pub(super) static SYNC_NEW_INTENT: std::sync::OnceLock<fn(&File) -> io::Result<()>> =
    std::sync::OnceLock::new();

#[cfg(test)]
pub(super) static SYNC_PUBLICATION: std::sync::OnceLock<fn(&File) -> io::Result<()>> =
    std::sync::OnceLock::new();

#[cfg(test)]
pub(super) static SYNC_RECEIPT: std::sync::OnceLock<fn(&File) -> io::Result<()>> =
    std::sync::OnceLock::new();

impl PublicationStore for ResumedStore<'_> {
    fn finish_writes(&mut self) -> io::Result<&mut File> {
        self.check_locked()?;
        Ok(self.stage.file_mut())
    }

    fn sync_intent(&mut self, digest: Digest) -> io::Result<()> {
        self.check_locked()?;
        if let Some(intent) = &self.intent {
            let (bytes, end) = self.read_replayed(&digest, Publication::Intent)?;
            if end != intent.len() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if end < bytes.len() {
                self.journal.set_len(end as u64)?;
            }
            let sync = File::sync_all;
            #[cfg(test)]
            let sync = RESYNC_INTENT.get().copied().unwrap_or(sync);
            sync(&self.journal)?;
            return self.check_locked();
        }
        let (mut bytes, end) = self.read_replayed(&digest, Publication::Staging)?;
        if end != bytes.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let end = end as u64;
        if end + journal_io::remaining_journal_bytes(0) > journal_io::max_journal_bytes() {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let checksum = blake3::Hasher::new()
            .update(&bytes)
            .update(b"LCI1")
            .update(&digest)
            .finalize();
        let intent = [b"LCI1".as_slice(), &digest, checksum.as_bytes()].concat();
        let mut journal = &self.journal;
        journal.seek(SeekFrom::Start(end))?;
        journal.write_all(&intent)?;
        let sync = File::sync_all;
        #[cfg(test)]
        let sync = SYNC_NEW_INTENT.get().copied().unwrap_or(sync);
        sync(journal)?;
        self.check_locked()?;
        bytes.extend(intent);
        self.intent = Some(bytes);
        Ok(())
    }

    fn rename_noreplace(&mut self, _: RenamePermit) -> Result<(), RenameError> {
        self.check_locked().map_err(RenameError::Unpublished)?;
        let Err(error) = self.stage.rename_held(&self.final_name) else {
            #[cfg(test)]
            if let Some(stop) = AFTER_RENAME.get() {
                stop();
            }
            return Ok(());
        };
        match self.check_locked() {
            Ok(()) => Err(RenameError::Unpublished(error)),
            Err(_) => Err(RenameError::Unknown(error)),
        }
    }

    fn sync_publication(&mut self) -> io::Result<()> {
        self.check_published()?;
        let sync = File::sync_all;
        #[cfg(test)]
        let sync = SYNC_PUBLICATION.get().copied().unwrap_or(sync);
        sync(self.stage.file())
    }

    fn sync_receipt(&mut self) -> io::Result<()> {
        let prefix = self.intent.take().ok_or(io::ErrorKind::InvalidInput)?;
        self.check_published()?;
        append_receipt(&self.journal, &prefix, false, File::sync_all)?;
        let sync = File::sync_all;
        #[cfg(test)]
        let sync = SYNC_RECEIPT.get().copied().unwrap_or(sync);
        sync(&self.journal)?;
        self.check_published()
    }
}
