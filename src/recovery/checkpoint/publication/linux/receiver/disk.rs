use super::super::{BindingError, Journal, RecoveryError, ReplayJournal, capacity, quota};
use super::{Binding, File, Manifest, StageIdentity, encode};
use crate::{
    layout::Layout,
    manifest::Digest,
    recovery::{Bitmap, journal},
};
use std::{
    cell::Cell,
    io::{self, Seek, SeekFrom, Write},
    os::fd::AsRawFd,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Replay { generation: u64, end: u64 },
    Revalidating(u64),
    Ready(u64),
    Pending(u64),
    Intent,
    Closed,
}

/// Write a Linux receiver journal. LCI1 carries the file digest and LCR1
/// has no payload. Each ends with a BLAKE3 checksum of all bytes preceding
/// that checksum, including the bound header and any earlier checksums.
pub struct DiskJournal<'a> {
    file: File,
    binding: Binding<'a>,
    name: String,
    identity: StageIdentity,
    layout: Layout,
    digest: Digest,
    recorded: Bitmap,
    phase: Cell<Phase>,
    hash: blake3::Hasher,
}

impl<'a> DiskJournal<'a> {
    /// Use as the initializer for LinuxStore::create, which syncs the header
    /// and directory. Pass its exclusive empty file and keep the cursor private.
    pub fn initialize(
        mut file: File,
        name: &str,
        stage: &File,
        request: Binding<'a>,
        canonical: &[u8],
    ) -> io::Result<Self> {
        let invalid = io::ErrorKind::InvalidInput;
        if file.metadata()?.len() != 0 || file.stream_position()? != 0 {
            return Err(invalid.into());
        }
        let header = encode(&request, canonical, name, stage)?;
        let manifest = Manifest::parse(canonical, None).map_err(|_| invalid)?;
        let layout = manifest.layout();
        let identity = StageIdentity::from(&stage.metadata()?);
        file.write_all(&header)?;
        let mut hash = blake3::Hasher::new();
        hash.update(&header);
        Ok(Self {
            file,
            binding: request,
            name: name.to_owned(),
            identity,
            layout,
            digest: *manifest.file_digest(),
            recorded: Bitmap::new(layout.count(), request.job, request.manifest_id),
            phase: Cell::new(Phase::Ready(0)),
            hash,
        })
    }

    pub(super) fn reopen(file: File, request: Binding<'a>) -> Result<Self, RecoveryError> {
        let bytes = super::read_journal(&file)?;
        let saved = super::replay(&bytes)?;
        if saved.header.binding != request {
            return Err(RecoveryError::Binding(BindingError::Conflict));
        }
        if request.direction == super::Direction::Pull && !super::current_journal(&file)? {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
        if saved.publication != super::Publication::Staging {
            return Err(RecoveryError::Io(io::ErrorKind::InvalidInput.into()));
        }
        let layout = saved.header.manifest.layout();
        let mut recorded = Bitmap::new(layout.count(), request.job, request.manifest_id);
        for index in saved.checkpoints.recorded {
            recorded.set(index, true);
        }
        let mut hash = blake3::Hasher::new();
        hash.update(&bytes[..saved.valid_end]);
        Ok(Self {
            file,
            binding: request,
            name: saved.header.name.to_owned(),
            identity: saved.header.identity,
            layout,
            digest: *saved.header.manifest.file_digest(),
            recorded,
            phase: Cell::new(Phase::Replay {
                generation: saved.checkpoints.generation,
                end: saved.valid_end as u64,
            }),
            hash,
        })
    }

    fn seal(&mut self, tag: &[u8; 4], payload: &[u8]) -> io::Result<()> {
        self.phase.set(Phase::Closed);
        let checksum = self.hash.update(tag).update(payload).finalize();
        self.file.write_all(tag)?;
        self.file.write_all(payload)?;
        self.file.write_all(checksum.as_bytes())?;
        self.hash.update(checksum.as_bytes());
        Ok(())
    }
}

impl Journal for DiskJournal<'_> {
    fn binding(&self) -> Binding<'_> {
        self.binding
    }

    fn stage_name(&self) -> &str {
        &self.name
    }

    fn stage_identity(&self) -> io::Result<StageIdentity> {
        Ok(self.identity)
    }

    fn append(&mut self, generation: u64, indices: &[u32]) -> io::Result<()> {
        let record = journal::encode(self.layout, generation, indices)?;
        if self.phase.get() != Phase::Ready(generation - 1)
            || indices.iter().any(|&i| self.recorded.has(i))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.phase.set(Phase::Closed);
        self.file.write_all(&record)?;
        self.hash.update(&record);
        for &index in indices {
            self.recorded.set(index, true);
        }
        self.phase.set(Phase::Pending(generation));
        Ok(())
    }

    fn sync(&self) -> io::Result<()> {
        let Phase::Pending(generation) = self.phase.get() else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        self.phase.set(Phase::Closed);
        self.file.sync_all()?;
        self.phase.set(Phase::Ready(generation));
        Ok(())
    }

    fn sync_intent(&mut self, stage: &File, digest: Digest) -> io::Result<()> {
        if !matches!(self.phase.get(), Phase::Ready(_))
            || digest != self.digest
            || self.recorded.missing().next().is_some()
            || StageIdentity::from(&stage.metadata()?) != self.identity
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.seal(b"LCI1", &digest)?;
        self.file.sync_all()?;
        self.phase.set(Phase::Intent);
        Ok(())
    }

    fn sync_receipt(&mut self) -> io::Result<()> {
        if self.phase.get() != Phase::Intent {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.seal(b"LCR1", &[])?;
        self.file.sync_all()
    }
}

impl ReplayJournal for DiskJournal<'_> {
    fn prepare_replay(&mut self) -> io::Result<(u64, Vec<u32>)> {
        let Phase::Replay { generation, end } = self.phase.replace(Phase::Closed) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        if self.file.stream_position()? != end {
            self.file.set_len(end)?;
            self.file.sync_all()?;
            self.file.seek(SeekFrom::Start(end))?;
        }
        self.phase.set(Phase::Revalidating(generation));
        let indices = (0..self.layout.count())
            .filter(|&i| self.recorded.has(i))
            .collect();
        Ok((generation, indices))
    }

    fn write_correction(
        &mut self,
        generation: u64,
        good: &mut dyn Iterator<Item = u32>,
    ) -> io::Result<()> {
        let invalid = io::ErrorKind::InvalidInput;
        let Phase::Revalidating(previous) = self.phase.replace(Phase::Closed) else {
            return Err(invalid.into());
        };
        if previous.checked_add(1) != Some(generation) {
            return Err(invalid.into());
        }
        let mut verified = Bitmap::new(
            self.layout.count(),
            self.binding.job,
            self.binding.manifest_id,
        );
        let mut missing = self.layout.count();
        let mut bytes = self.layout.size();
        for index in good {
            let range = self.layout.range(index).ok_or(invalid)?;
            if !self.recorded.has(index) || verified.has(index) {
                return Err(invalid.into());
            }
            verified.set(index, true);
            missing -= 1;
            bytes -= range.end - range.start;
        }
        let extra = super::correction_bytes(self.layout) + super::remaining_journal_bytes(missing);
        if self.file.stream_position()? + extra > super::max_journal_bytes() {
            return Err(io::ErrorKind::StorageFull.into());
        }
        capacity::check(self.file.as_raw_fd(), Layout::new(bytes).unwrap(), extra)?;
        quota::query(&self.file, u128::from(bytes + extra), 0).or_else(quota::allow_unavailable)?;

        let payload = [generation.to_be_bytes().as_slice(), &verified.bits].concat();
        self.seal(b"LCS1", &payload)?;
        self.recorded = verified;
        self.phase.set(Phase::Pending(generation));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        plan::plan,
        recovery::checkpoint::publication::{PARTIAL_PREFIX, linux::tests::fixture_binding},
    };
    use std::{fs, os::unix::fs::DirBuilderExt};

    #[test]
    fn correction_must_leave_space_for_retransmission_and_publication() -> io::Result<()> {
        use super::super::{correction_bytes, max_journal_bytes, remaining_journal_bytes};
        use crate::recovery::checkpoint::publication::linux::tests::LocalDir;

        let dir = LocalDir::create("correction-budget")?;
        let name = format!("{PARTIAL_PREFIX}{:032x}", 1);
        let stage = File::create_new(dir.0.join(&name))?;
        let path = dir.0.join("journal");
        let layout = Layout::new(1).unwrap();
        let canonical = plan(&mut &b"x"[..], layout, None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let request = fixture_binding(&manifest);
        DiskJournal::initialize(File::create_new(&path)?, &name, &stage, request, &canonical)?;
        let original = fs::read(&path)?;
        let file = File::options().read(true).write(true).open(&path)?;
        let mut journal = DiskJournal::reopen(file, request).unwrap();
        journal.prepare_replay()?;
        let last = max_journal_bytes() - correction_bytes(layout) - remaining_journal_bytes(1);
        journal.file.seek(SeekFrom::Start(last + 1))?;
        let error = journal
            .write_correction(1, &mut std::iter::empty())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        assert_eq!(fs::read(path)?, original);
        Ok(())
    }

    #[test]
    fn rejects_out_of_order_or_unbound_records_without_appending() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-order-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let name = format!("{PARTIAL_PREFIX}{:032x}", 1);
        let mut stage = File::create_new(dir.join(&name))?;
        stage.write_all(b"x")?;
        let path = dir.join("journal");
        let canonical = plan(&mut &b"x"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let digest = *manifest.file_digest();
        let mut journal = DiskJournal::initialize(
            File::create_new(&path)?,
            &name,
            &stage,
            fixture_binding(&manifest),
            &canonical,
        )?;
        let header = fs::read(&path)?;
        assert!(journal.append(2, &[0]).is_err());
        assert!(journal.sync_intent(&stage, digest).is_err());
        assert_eq!(fs::read(&path)?, header);
        journal.append(1, &[0])?;
        assert!(journal.sync_intent(&stage, digest).is_err());
        journal.sync()?;
        let checkpoint = fs::read(&path)?;
        assert!(journal.append(2, &[0]).is_err());
        assert!(journal.sync_receipt().is_err());
        assert!(journal.sync_intent(&File::open(&path)?, digest).is_err());
        assert!(journal.sync_intent(&stage, [0; 32]).is_err());
        assert_eq!(fs::read(&path)?, checkpoint);
        journal.sync_intent(&stage, digest)?;
        journal.sync_receipt()?;
        let completed = fs::read(&path)?;
        assert!(journal.sync_receipt().is_err());
        assert!(journal.sync_intent(&stage, digest).is_err());
        assert_eq!(fs::read(&path)?, completed);
        fs::remove_dir_all(dir)
    }
}
