use super::{
    LockedReceiverParent, ReceiverHeader, StageFile, child, full_size_information, journal_io,
    receiver,
};
use crate::recovery::checkpoint::{CheckpointStore, Coordinator, batch::StageStore};
use crate::recovery::{
    self, Bitmap, RecoveryError, journal::receiver::Publication, readback, reconcile::Binding,
};
use std::{fs::File, io};

impl LockedReceiverParent<'_> {
    /// Reopen and flush the stage for an unexpired intent, then verify all bytes.
    /// The caller still needs source confirmation and a synced intent before rename.
    pub fn reverify_intent(&self, request: &Binding<'_>) -> Result<StageFile<'_>, readback::Error> {
        use readback::Error::Io;

        let (bytes, journal) = self.read_job(request.job).map_err(Io)?;
        let (header, replay) = self.replay(&bytes, request).map_err(Io)?;
        if replay.publication != Publication::Intent
            || !journal_io::current_journal(&journal).map_err(Io)?
        {
            return Err(Io(io::ErrorKind::InvalidData.into()));
        }
        child::require_absent(self.parent(), request.final_name).map_err(Io)?;
        let stage = StageFile::reopen_saved(self.parent(), &header, self.account).map_err(Io)?;
        readback::verify_stage(stage.file(), &header.manifest, request.expected.as_ref())?;
        self.check_staging(&stage, request.final_name).map_err(Io)?;
        let name = format!("job-{:032x}", request.job);
        child::recheck_final(self.metadata(), &name, &journal, self.account).map_err(Io)?;
        Ok(stage)
    }

    /// Rehash a locked staging job and sync the corrected checkpoint before reuse.
    pub fn resume_staging(
        &self,
        request: &Binding<'_>,
    ) -> Result<(StageFile<'_>, Bitmap, u64), RecoveryError> {
        let (store, map, generation) = self.resume_with_sync(request, File::sync_all)?;
        Ok((store.stage, map, generation))
    }

    /// Resume a staging job with a fresh authenticated attempt nonce.
    /// Keep the journal and stage open until the coordinator drops.
    pub fn resume_receiver(
        &self,
        request: &Binding<'_>,
        nonce: u128,
    ) -> Result<Coordinator<impl StageStore + '_>, RecoveryError> {
        let (store, map, generation) = self.resume_with_sync(request, File::sync_all)?;
        Ok(Coordinator::new(store, map, generation, nonce))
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
}

impl ResumedStore<'_> {
    fn recheck(&self) -> io::Result<()> {
        self.parent.check_staging(&self.stage, &self.final_name)?;
        child::recheck_final(
            self.parent.metadata(),
            &self.name,
            &self.journal,
            self.parent.account,
        )
    }
}

impl StageStore for ResumedStore<'_> {
    fn stage(&mut self) -> &mut (impl io::Seek + io::Write) {
        self.stage.file_mut()
    }
}

impl CheckpointStore for ResumedStore<'_> {
    fn sync_data(&mut self) -> io::Result<()> {
        self.recheck()?;
        self.stage.file().sync_all()
    }

    fn append(&mut self, generation: u64, indices: &[u32]) -> io::Result<()> {
        use io::Write;

        self.recheck()?;
        let record = recovery::journal::encode(self.layout, generation, indices)?;
        self.journal.write_all(&record)
    }

    fn sync_journal(&mut self) -> io::Result<()> {
        self.journal.sync_all()?;
        self.recheck()
    }
}
