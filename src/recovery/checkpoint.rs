pub mod batch;
pub mod confirmation;
pub mod publication;

use super::{Bitmap, readback};
use crate::manifest::{Digest, Manifest};
use std::io;

use crate::layout::CHUNK_SIZE;

pub(super) const MAX_BATCH: usize = (64 * 1024 * 1024 / CHUNK_SIZE) as usize;

/// Storage operations on the locked stage and its matching journal.
pub trait CheckpointStore {
    fn sync_data(&mut self) -> io::Result<()>;
    /// Append one complete, length-bounded and checksummed record.
    fn append(&mut self, generation: u64, indices: &[u32]) -> io::Result<()>;
    fn sync_journal(&mut self) -> io::Result<()>;
}

/// Only a successful journal sync releases these indices for acknowledgment.
#[derive(PartialEq, Eq)]
pub struct Ack {
    attempt: batch::Attempt,
    generation: u64,
    numbers: Vec<u64>,
    indices: Vec<u32>,
}

// Keep the attempt nonce out of diagnostic output.
impl std::fmt::Debug for Ack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ack")
            .field("generation", &self.generation)
            .field("numbers", &self.numbers)
            .field("indices", &self.indices)
            .finish_non_exhaustive()
    }
}

impl Ack {
    pub fn attempt(&self) -> batch::Attempt {
        self.attempt
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Original assignments in completion order, including across batch boundaries.
    pub fn requests(&self) -> impl ExactSizeIterator<Item = batch::Request> + '_ {
        self.numbers
            .iter()
            .zip(&self.indices)
            .map(|(&number, &index)| batch::Request {
                attempt: self.attempt,
                number,
                index,
            })
    }

    pub fn indices(&self) -> &[u32] {
        &self.indices
    }
}

/// Source stability evidence carried by the authenticated control channel.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SourceConfirmation {
    pub attempt: batch::Attempt,
    pub manifest_id: Digest,
}

#[cfg(test)]
fn confirmation(manifest_id: Digest) -> SourceConfirmation {
    SourceConfirmation {
        attempt: batch::Attempt { job: 0, nonce: 9 },
        manifest_id,
    }
}

/// Owns the revalidated bitmap and the generation last synced by recovery.
pub struct Coordinator<S> {
    store: S,
    map: Bitmap,
    generation: Option<u64>,
    attempt_nonce: u128,
    requests: batch::Requests,
}

impl<S: CheckpointStore> Coordinator<S> {
    /// Supply the fresh nonce negotiated over the authenticated control channel
    /// for the recovered job. Each retry creates a new coordinator.
    pub fn new(store: S, map: Bitmap, generation: u64, attempt_nonce: u128) -> Self {
        let budget = batch::RequestBudget::default();
        Self::with_request_budget(store, map, generation, attempt_nonce, budget)
    }

    /// Share eight request slots with every coordinator given a clone of `budget`.
    /// Supply a fresh authenticated nonce as in [`Self::new`]. Drop a stopped
    /// coordinator to release slots for replies that will never arrive.
    pub fn with_request_budget(
        store: S,
        map: Bitmap,
        generation: u64,
        attempt_nonce: u128,
        budget: batch::RequestBudget,
    ) -> Self {
        Self {
            store,
            map,
            generation: Some(generation),
            attempt_nonce,
            requests: batch::Requests::new(budget),
        }
    }

    pub(crate) fn attempt(&self) -> batch::Attempt {
        batch::Attempt {
            job: self.map.job,
            nonce: self.attempt_nonce,
        }
    }

    pub fn bitmap(&self) -> &Bitmap {
        &self.map
    }

    /// Authenticate the source confirmation before passing it to the coordinator.
    /// The callback joins writers and returns the locked stage from the store.
    pub fn verify(
        &mut self,
        manifest: &Manifest<'_>,
        confirmed: Option<SourceConfirmation>,
        expected: Option<&Digest>,
        finish_writes: impl FnOnce(&mut S) -> io::Result<&mut std::fs::File>,
    ) -> Result<Digest, readback::Error> {
        if self.generation.is_none() {
            return Err(readback::Error::Inactive);
        }
        if self.map.manifest_id != manifest.id() {
            return Err(readback::Error::ManifestMismatch);
        }
        let required = SourceConfirmation {
            attempt: self.attempt(),
            manifest_id: self.map.manifest_id,
        };
        if confirmed != Some(required) {
            return Err(readback::Error::Unconfirmed);
        }
        if self.map.missing().next().is_some() {
            return Err(readback::Error::Incomplete);
        }

        // No more checkpoints or repeated verification in this attempt.
        self.generation = None;
        let stage = finish_writes(&mut self.store).map_err(readback::Error::Io)?;
        readback::verify_stage(stage, manifest, expected)
    }

    /// Submit a closed batch after all verified writes have finished.
    /// A failed append may have reached disk. Replay the journal before retrying.
    fn checkpoint(&mut self, pending: &[(u64, u32)]) -> io::Result<Ack> {
        let previous = self.generation.ok_or(io::ErrorKind::BrokenPipe)?;
        let generation = previous.checked_add(1).ok_or(io::ErrorKind::InvalidInput)?;
        if pending.is_empty() || pending.len() > MAX_BATCH {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for (pos, &(number, index)) in pending.iter().enumerate() {
            if number == 0
                || index >= self.map.count
                || self.map.has(index)
                || pending[..pos]
                    .iter()
                    .any(|&(n, i)| n == number || i == index)
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
        let (numbers, indices): (Vec<_>, Vec<_>) = pending.iter().copied().unzip();

        // Invalidate the attempt before any fallible I/O. Only a fully synced
        // record permits the following generation.
        self.generation = None;
        self.store.sync_data()?;
        self.store.append(generation, &indices)?;
        self.store.sync_journal()?;
        self.generation = Some(generation);
        for &index in &indices {
            self.map.set(index, true);
        }
        Ok(Ack {
            attempt: self.attempt(),
            generation,
            numbers,
            indices,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Store {
        calls: Vec<&'static str>,
        fail: Option<&'static str>,
        file: Option<std::fs::File>,
    }

    impl Store {
        fn step(&mut self, name: &'static str) -> io::Result<()> {
            self.calls.push(name);
            if self.fail == Some(name) {
                return Err(io::ErrorKind::StorageFull.into());
            }
            Ok(())
        }
    }

    impl CheckpointStore for Store {
        fn sync_data(&mut self) -> io::Result<()> {
            self.step("data")
        }

        fn append(&mut self, generation: u64, indices: &[u32]) -> io::Result<()> {
            match generation {
                8 => assert_eq!(indices, [2, 0]),
                9 => assert_eq!(indices, [1]),
                _ => panic!("unexpected generation"),
            }
            self.step("append")
        }

        fn sync_journal(&mut self) -> io::Result<()> {
            self.step("journal")
        }
    }

    #[test]
    fn completed_attempt_reads_the_locked_stage_once() {
        use crate::{layout::Layout, plan::plan, recovery::revalidate};
        use std::io::Write;
        let bytes = plan(&mut &b"a"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let path = std::env::temp_dir().join(format!("lucifer-gate-{}", std::process::id()));
        let mut file = std::fs::File::create_new(&path).unwrap();
        file.write_all(b"a").unwrap();
        let map = revalidate(&manifest, &mut file, &[0], |_| Ok(())).unwrap();
        let mut receiver = Coordinator::new(
            Store {
                file: Some(file),
                ..Store::default()
            },
            map,
            u64::MAX, // Verification needs no further checkpoint.
            9,
        );
        let result = receiver.verify(
            &manifest,
            Some(confirmation(manifest.id())),
            None,
            |store| Ok(store.file.as_mut().unwrap()),
        );
        assert!(
            receiver
                .verify(
                    &manifest,
                    Some(confirmation(manifest.id())),
                    None,
                    |_| panic!()
                )
                .is_err()
        );
        drop(receiver);
        std::fs::remove_file(path).unwrap();
        assert_eq!(result.unwrap(), *manifest.file_digest());
    }

    #[test]
    fn incomplete_or_unconfirmed_attempts_cannot_open_the_stage_for_readback() {
        use crate::{layout::Layout, plan::plan, recovery::revalidate};
        use std::io::Cursor;
        let bytes = plan(&mut &b"a"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let id = manifest.id();
        for (recorded, confirmation) in [
            (&[][..], Some(confirmation(id))),
            (&[0], None),
            (&[0], Some(confirmation([0; 32]))),
        ] {
            let map = revalidate(&manifest, &mut Cursor::new(b"a"), recorded, |_| Ok(())).unwrap();
            let mut receiver = Coordinator::new(Store::default(), map, 0, 9);
            assert!(
                receiver
                    .verify(&manifest, confirmation, None, |_| panic!())
                    .is_err()
            );
        }
        let other = plan(&mut &b"b"[..], Layout::new(1).unwrap(), None).unwrap();
        let other = Manifest::parse(&other, None).unwrap();
        let map = revalidate(&manifest, &mut Cursor::new(b"a"), &[0], |_| Ok(())).unwrap();
        let mut receiver = Coordinator::new(Store::default(), map, 0, 9);
        // Confirm the original ID so the confirmation check cannot mask a missing
        // comparison between the revalidated bitmap and the supplied manifest.
        assert!(matches!(
            receiver.verify(&other, Some(confirmation(id)), None, |_| panic!(
                "unexpected readback"
            )),
            Err(readback::Error::ManifestMismatch)
        ));
    }

    #[test]
    fn empty_input_still_requires_confirmation_and_successful_worker_shutdown() {
        use crate::{layout::Layout, plan::plan, recovery::revalidate};
        use std::io::Cursor;
        let bytes = plan(&mut &b""[..], Layout::new(0).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let map = revalidate(&manifest, &mut Cursor::new(b""), &[], |_| Ok(())).unwrap();
        let mut receiver = Coordinator::new(Store::default(), map, 0, 9);
        assert!(
            receiver
                .verify(&manifest, None, None, |_| panic!())
                .is_err()
        );
        let result = receiver.verify(&manifest, Some(confirmation(manifest.id())), None, |_| {
            Err(io::ErrorKind::Other.into())
        });
        assert!(matches!(result, Err(readback::Error::Io(_))));
        assert!(
            receiver
                .verify(
                    &manifest,
                    Some(confirmation(manifest.id())),
                    None,
                    |_| panic!()
                )
                .is_err()
        );
    }

    #[test]
    fn every_storage_failure_withholds_ack_and_progress() {
        let steps = ["data", "append", "journal"];
        for (i, step) in steps.iter().enumerate() {
            let store = Store {
                fail: Some(step),
                ..Store::default()
            };
            let mut receiver = Coordinator::new(store, Bitmap::new(3, 0, [0; 32]), 7, 9);
            let result = receiver.checkpoint(&[(2, 2), (1, 0)]);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::StorageFull);
            assert_eq!(
                receiver.checkpoint(&[(2, 2), (1, 0)]).unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            assert_eq!(receiver.store.calls, steps[..=i]);
            assert!(receiver.bitmap().missing().eq(0..3));
        }
    }

    #[test]
    fn failed_second_checkpoint_preserves_only_the_synced_progress() {
        let steps = ["data", "append", "journal"];
        for (i, step) in steps.iter().enumerate() {
            let map = Bitmap::new(3, 0, [0; 32]);
            let mut receiver = Coordinator::new(Store::default(), map, 7, 9);
            let ack = receiver.checkpoint(&[(2, 2), (1, 0)]).unwrap();
            assert_eq!(ack.generation(), 8);
            assert_eq!(ack.indices(), [2, 0]);
            assert!(receiver.bitmap().missing().eq([1]));

            receiver.store.calls.clear();
            receiver.store.fail = Some(step);
            let result = receiver.checkpoint(&[(3, 1)]);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::StorageFull);
            assert!(receiver.bitmap().missing().eq([1]));

            // Restoring storage cannot make an uncertain append safe to retry.
            receiver.store.fail = None;
            assert_eq!(
                receiver.checkpoint(&[(3, 1)]).unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            assert_eq!(receiver.store.calls, steps[..=i]);
            assert!(receiver.bitmap().missing().eq([1]));
        }
    }

    #[test]
    fn identical_progress_from_other_jobs_or_attempts_has_a_distinct_ack() {
        let acknowledge = |job, nonce| {
            let map = Bitmap::new(3, job, [0; 32]);
            Coordinator::new(Store::default(), map, 7, nonce)
                .checkpoint(&[(2, 2), (1, 0)])
                .unwrap()
        };
        let current = acknowledge(7, 9);
        assert_eq!(current, acknowledge(7, 9));
        for other in [
            acknowledge(7 ^ (1 << 127), 9),
            acknowledge(7, 9 ^ (1 << 127)),
        ] {
            assert_eq!(current.generation(), other.generation());
            assert_eq!(current.indices(), other.indices());
            assert_ne!(current, other);
            assert_eq!(format!("{current:?}"), format!("{other:?}"));
        }
    }

    #[test]
    fn only_the_synced_batch_is_acknowledged() {
        let store = Store::default();
        let mut receiver = Coordinator::new(store, Bitmap::new(3, 0, [0; 32]), 7, 9);
        let ack = receiver.checkpoint(&[(2, 2), (1, 0)]).unwrap();
        assert_eq!(receiver.store.calls, ["data", "append", "journal"]);
        assert_eq!(ack.generation(), 8);
        assert_eq!(ack.indices(), [2, 0]);
        assert!(
            ack.requests()
                .map(|r| (r.number, r.index))
                .eq([(2, 2), (1, 0)])
        );
        assert!(receiver.bitmap().missing().eq([1]));
        assert_eq!(
            receiver.checkpoint(&[(3, 0)]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(receiver.checkpoint(&[(3, 1)]).unwrap().generation(), 9);
        assert_eq!(receiver.bitmap().missing().next(), None);
        assert_eq!(
            receiver.store.calls,
            ["data", "append", "journal"].repeat(2)
        );
    }

    #[test]
    fn invalid_batches_do_no_io() {
        let mut map = Bitmap::new(20, 0, [0; 32]);
        map.set(0, true);
        let mut receiver = Coordinator::new(Store::default(), map, 7, 9);
        let oversized = (1..=17).map(|i| (u64::from(i), i)).collect::<Vec<_>>();
        for pending in [
            &[][..],
            &[(1, 1), (2, 0)],
            &[(1, 1), (2, 1)],
            &[(1, 20)],
            &[(0, 1)],
            &[(1, 1), (1, 2)],
            &oversized,
        ] {
            assert_eq!(
                receiver.checkpoint(pending).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        receiver.generation = Some(u64::MAX);
        assert_eq!(
            receiver.checkpoint(&[(3, 1)]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(receiver.store.calls.is_empty());
        assert!(receiver.bitmap().missing().eq(1..20));
    }
}
