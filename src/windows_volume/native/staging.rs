use super::{LockedReceiverParent, StageFile, child};
use crate::recovery::{
    self, Bitmap, RecoveryError, journal::receiver::Publication, reconcile::Binding,
};
use std::io;

impl LockedReceiverParent<'_> {
    /// Pass a bounded, unexpired journal read under this lock and the authenticated request.
    /// Only staging records can resume. The callback must remove any torn tail at
    /// the supplied offset, sync the truncation, then append and sync an LCS1
    /// correction for the supplied generation and intact indices.
    /// The returned stage borrows the lock. Errors withhold the resume bitmap.
    pub fn recover_staging(
        &self,
        bytes: &[u8],
        request: &Binding<'_>,
        persist: impl FnOnce(usize, u64, &mut dyn Iterator<Item = u32>) -> io::Result<()>,
    ) -> Result<(StageFile<'_>, Bitmap, u64), RecoveryError> {
        let (saved, replay) = self.replay(bytes, request)?;
        if replay.publication != Publication::Staging {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let generation = replay
            .checkpoints
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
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
                persist(replay.valid_end, generation, good)
            },
        )?;
        self.check_staging(&stage, request.final_name)?;
        Ok((stage, map, generation))
    }
    fn check_staging(&self, stage: &StageFile<'_>, final_name: &str) -> io::Result<()> {
        self.recheck()?;
        stage.recheck(self.account)?;
        if child::inspect_final(self.parent(), final_name, self.account)?.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(())
    }
}
