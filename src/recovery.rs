pub mod checkpoint;
pub mod journal;
pub mod readback;
pub mod reconcile;

use crate::{layout::CHUNK_SIZE, manifest::Manifest};
use std::io::{self, Read, Seek, SeekFrom};

/// Revalidated ranges for one receiver attempt.
#[derive(Debug)]
pub struct Bitmap {
    job: u128,
    manifest_id: crate::manifest::Digest,
    count: u32,
    bits: Vec<u8>,
    resume_bytes_read: u64,
}

impl Bitmap {
    fn new(count: u32, job: u128, manifest_id: crate::manifest::Digest) -> Self {
        Self {
            job,
            manifest_id,
            count,
            bits: vec![0; count.div_ceil(8) as usize],
            resume_bytes_read: 0,
        }
    }

    fn has(&self, index: u32) -> bool {
        self.bits[(index / 8) as usize] & (1 << (index % 8)) != 0
    }

    fn set(&mut self, index: u32, present: bool) {
        let byte = &mut self.bits[(index / 8) as usize];
        let mask = 1 << (index % 8);
        if present {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }

    /// Bytes actually read from the stage while rechecking recorded ranges.
    /// Counts short reads and ranges that failed their digest. Zero when no
    /// progress was recorded.
    pub fn resume_bytes_read(&self) -> u64 {
        self.resume_bytes_read
    }

    pub fn missing(&self) -> impl Iterator<Item = u32> + '_ {
        (0..self.count).filter(|&index| !self.has(index))
    }
}

#[derive(Debug)]
pub enum RecoveryError {
    Binding(reconcile::BindingError),
    Io(io::Error),
}

impl From<io::Error> for RecoveryError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Under the receiver lock, recheck the unique indices from durable journal
/// replay against the authenticated manifest and identity-checked stage.
/// The callback must persist and sync a corrected generation before returning.
pub fn recover(
    saved: &reconcile::Binding<'_>,
    request: &reconcile::Binding<'_>,
    manifest: &Manifest<'_>,
    stage: &mut (impl Read + Seek),
    recorded: &[u32],
    persist: impl FnOnce(&mut dyn Iterator<Item = u32>) -> io::Result<()>,
) -> Result<Bitmap, RecoveryError> {
    saved
        .validate_request(request, manifest)
        .map_err(RecoveryError::Binding)?;
    revalidate_ranges(
        manifest,
        request.job,
        request.manifest_id,
        stage,
        recorded,
        persist,
    )
    .map_err(RecoveryError::Io)
}

#[cfg(test)]
fn revalidate(
    manifest: &Manifest<'_>,
    stage: &mut (impl Read + Seek),
    recorded: &[u32],
    persist: impl FnOnce(&mut dyn Iterator<Item = u32>) -> io::Result<()>,
) -> io::Result<Bitmap> {
    revalidate_ranges(manifest, 0, manifest.id(), stage, recorded, persist)
}

fn revalidate_ranges(
    manifest: &Manifest<'_>,
    job: u128,
    manifest_id: crate::manifest::Digest,
    stage: &mut (impl Read + Seek),
    recorded: &[u32],
    persist: impl FnOnce(&mut dyn Iterator<Item = u32>) -> io::Result<()>,
) -> io::Result<Bitmap> {
    let layout = manifest.layout();
    let mut map = Bitmap::new(layout.count(), job, manifest_id);
    if recorded.len() > layout.count() as usize {
        return Err(io::ErrorKind::InvalidData.into());
    }
    for &index in recorded {
        if index >= layout.count() || map.has(index) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        map.set(index, true);
    }

    if recorded.is_empty() {
        persist(&mut std::iter::empty())?;
        return Ok(map);
    }
    let mut buffer = Vec::with_capacity(layout.size().min(u64::from(CHUNK_SIZE)) as usize);
    for index in 0..layout.count() {
        if !map.has(index) {
            continue;
        }
        let range = layout.range(index).unwrap();
        stage.seek(SeekFrom::Start(range.start))?;
        let len = range.end - range.start;
        // A short successful read means missing data. Preserve errors reported
        // by the reader itself, even UnexpectedEof, before correcting progress.
        buffer.clear();
        let read = stage.take(len).read_to_end(&mut buffer)?;
        map.resume_bytes_read += read as u64;
        let intact = read as u64 == len
            && Some(blake3::hash(&buffer).as_bytes()) == manifest.chunk_digest(index);
        map.set(index, intact);
        #[cfg(any(target_os = "linux", windows))]
        crate::control::progress::worked(read as u64)?;
    }
    persist(&mut (0..layout.count()).filter(|&index| map.has(index)))?;
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{layout::Layout, plan::plan};
    use std::io::Cursor;

    fn fixture(mut bytes: &[u8]) -> Vec<u8> {
        let layout = Layout::new(bytes.len() as u64).unwrap();
        plan(&mut bytes, layout, None).unwrap()
    }

    #[test]
    fn damage_and_unrecorded_writes_do_not_hide_later_good_ranges() {
        let mut bytes = vec![7; 2 * CHUNK_SIZE as usize + 1];
        let encoded = fixture(&bytes);
        let manifest = Manifest::parse(&encoded, None).unwrap();
        bytes[1] ^= 1;
        let mut stage = Cursor::new(bytes.as_slice());
        let mut saved = None;
        let verified = revalidate(&manifest, &mut stage, &[0, 2], |good| {
            saved = Some(good.collect::<Vec<_>>());
            Ok(())
        })
        .unwrap();
        assert_eq!(saved, Some(vec![2]));
        assert_eq!(verified.resume_bytes_read(), u64::from(CHUNK_SIZE) + 1);
        assert_eq!(verified.missing().collect::<Vec<_>>(), [0, 1]);
        assert_eq!(bytes[1], 6);
    }

    #[test]
    fn resume_counts_only_the_bytes_available_in_a_short_range() {
        let encoded = fixture(b"ab");
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let map = revalidate(&manifest, &mut Cursor::new(b"a"), &[0], |_| Ok(())).unwrap();
        assert_eq!(map.resume_bytes_read(), 1);
    }

    #[test]
    fn a_short_range_is_missing_and_failed_sync_blocks_the_plan() {
        let encoded = fixture(b"ab");
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut stage = Cursor::new(b"a");
        let result = revalidate(&manifest, &mut stage, &[0], |good| {
            assert_eq!(good.next(), None);
            Err(io::ErrorKind::StorageFull.into())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::StorageFull);
    }

    #[test]
    fn partial_read_errors_abort_recovery_without_persisting() {
        struct Stage {
            data: Cursor<&'static [u8]>,
            error: io::ErrorKind,
        }
        impl Seek for Stage {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.data.seek(pos)
            }
        }
        impl Read for Stage {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.data.position() == 1 {
                    return Err(self.error.into());
                }
                self.data.read(buf)
            }
        }

        let encoded = fixture(b"ab");
        let manifest = Manifest::parse(&encoded, None).unwrap();
        for error in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::UnexpectedEof,
        ] {
            let mut stage = Stage {
                data: Cursor::new(b"a"),
                error,
            };
            let result = revalidate(&manifest, &mut stage, &[0], |_| {
                panic!("must not persist after a read error")
            });
            assert_eq!(result.unwrap_err().kind(), error);
        }
    }

    #[test]
    fn no_recorded_progress_leaves_the_stage_unread() {
        for data in [b"".as_slice(), b"abc"] {
            let encoded = fixture(data);
            let manifest = Manifest::parse(&encoded, None).unwrap();
            let map = revalidate(&manifest, &mut NoStageIo, &[], |good| {
                assert_eq!(good.next(), None);
                Ok(())
            })
            .unwrap();
            assert!(map.missing().eq(0..manifest.layout().count()));
            assert_eq!(map.resume_bytes_read(), 0);
        }
    }

    #[test]
    fn invalid_evidence_is_rejected_before_stage_io_or_persistence() {
        let encoded = two_chunk_fixture();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        for indices in [
            &[0, 0][..],
            &[2],
            &[u32::MAX],
            &[1, 2],
            &[0, u32::MAX],
            &[0, 1, 0],
        ] {
            let result = revalidate(&manifest, &mut NoStageIo, indices, |_| {
                panic!("invalid indices must not be persisted")
            });
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    fn two_chunk_fixture() -> Vec<u8> {
        let layout = Layout::new(u64::from(CHUNK_SIZE) + 1).unwrap();
        crate::manifest::encode(layout, &[0; 32], &[[0; 32]; 2]).unwrap()
    }

    #[test]
    fn failed_seek_preserves_the_error_without_reading_or_persisting() {
        struct FailingStage;

        impl Seek for FailingStage {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                assert_eq!(pos, SeekFrom::Start(u64::from(CHUNK_SIZE)));
                Err(io::Error::from_raw_os_error(1234))
            }
        }

        impl Read for FailingStage {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("read after failed seek")
            }
        }

        let encoded = two_chunk_fixture();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let result = revalidate(&manifest, &mut FailingStage, &[1], |_| {
            panic!("must not persist after a seek error")
        });
        assert_eq!(result.unwrap_err().raw_os_error(), Some(1234));
    }

    struct NoStageIo;

    impl Read for NoStageIo {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("unexpected stage read")
        }
    }

    impl Seek for NoStageIo {
        fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
            panic!("unexpected stage seek")
        }
    }

    #[test]
    fn bitmap_uses_one_bit_per_chunk_and_ignores_padding() {
        for (count, len) in [(0, 0), (9, 2), (12_800, 1600), (262_144, 32768)] {
            let mut map = Bitmap::new(count, 0, [0; 32]);
            assert_eq!(map.bits.len(), len);
            for index in (0..count).step_by(2) {
                map.set(index, true);
            }
            assert!(map.missing().eq((1..count).step_by(2)));
        }
    }
}
