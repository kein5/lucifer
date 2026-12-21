use super::{LockedReceiverParent, StageFile, child, journal_io};
use crate::layout::Layout;
use crate::recovery::{
    self, Bitmap, RecoveryError, journal::receiver::Publication, reconcile::Binding,
};
use std::io;

impl LockedReceiverParent<'_> {
    /// Rehash a locked staging job and sync the corrected checkpoint before reuse.
    pub fn resume_staging(
        &self,
        request: &Binding<'_>,
    ) -> Result<(StageFile<'_>, Bitmap, u64), RecoveryError> {
        self.recheck()?;
        let name = format!("job-{:032x}", request.job);
        let file = child::open_journal(self.metadata(), &name, self.account)?;
        let bytes = journal_io::read_journal(&file)?;
        if !journal_io::current_journal(&file)? {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
        let check = || child::recheck_final(self.metadata(), &name, &file, self.account);
        let resumed =
            self.recover_with_layout(&bytes, request, |layout, end, generation, good| {
                check()?;
                journal_io::sync_correction(&file, &bytes[..end], layout, request, generation, good)
            })?;
        check()?;
        Ok(resumed)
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
        self.recover_with_layout(bytes, request, |_, end, generation, good| {
            persist(end, generation, good)
        })
    }

    fn recover_with_layout(
        &self,
        bytes: &[u8],
        request: &Binding<'_>,
        persist: impl FnOnce(Layout, usize, u64, &mut dyn Iterator<Item = u32>) -> io::Result<()>,
    ) -> Result<(StageFile<'_>, Bitmap, u64), RecoveryError> {
        let (saved, replay) = self.replay_bound(bytes, request)?;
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
        let map = recovery::recover(
            &saved.binding,
            request,
            &saved.manifest,
            &mut stage.file(),
            &replay.checkpoints.recorded,
            |good| {
                self.check_staging(&stage, request.final_name)?;
                persist(saved.manifest.layout(), replay.valid_end, generation, good)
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
