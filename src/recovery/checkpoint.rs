use super::Bitmap;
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
#[derive(Debug)]
pub struct Ack<'a> {
    generation: u64,
    indices: &'a [u32],
}

impl Ack<'_> {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn indices(&self) -> &[u32] {
        self.indices
    }
}

/// Owns the revalidated bitmap and the generation last synced by recovery.
pub struct Coordinator<S> {
    store: S,
    map: Bitmap,
    generation: Option<u64>,
}

impl<S: CheckpointStore> Coordinator<S> {
    pub fn new(store: S, map: Bitmap, generation: u64) -> Self {
        Self {
            store,
            map,
            generation: Some(generation),
        }
    }

    pub fn bitmap(&self) -> &Bitmap {
        &self.map
    }

    /// Submit a closed batch after all verified writes have finished.
    /// A failed append may have reached disk. Replay the journal before retrying.
    pub fn checkpoint<'a>(&mut self, indices: &'a [u32]) -> io::Result<Ack<'a>> {
        let previous = self.generation.ok_or(io::ErrorKind::BrokenPipe)?;
        let generation = previous.checked_add(1).ok_or(io::ErrorKind::InvalidInput)?;
        if indices.is_empty() || indices.len() > MAX_BATCH {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for (pos, &index) in indices.iter().enumerate() {
            if index >= self.map.count || self.map.has(index) || indices[..pos].contains(&index) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }

        // Invalidate the attempt before any fallible I/O. Only a fully synced
        // record permits the following generation.
        self.generation = None;
        self.store.sync_data()?;
        self.store.append(generation, indices)?;
        self.store.sync_journal()?;
        self.generation = Some(generation);
        for &index in indices {
            self.map.set(index, true);
        }
        Ok(Ack {
            generation,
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
    fn every_storage_failure_withholds_ack_and_progress() {
        let steps = ["data", "append", "journal"];
        for (i, step) in steps.iter().enumerate() {
            let store = Store {
                fail: Some(step),
                ..Store::default()
            };
            let mut receiver = Coordinator::new(store, Bitmap::new(3), 7);
            let result = receiver.checkpoint(&[2, 0]);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::StorageFull);
            assert_eq!(
                receiver.checkpoint(&[2, 0]).unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            assert_eq!(receiver.store.calls, steps[..=i]);
            assert!(receiver.bitmap().missing().eq(0..3));
        }
    }

    #[test]
    fn only_the_synced_batch_is_acknowledged() {
        let store = Store::default();
        let mut receiver = Coordinator::new(store, Bitmap::new(3), 7);
        let ack = receiver.checkpoint(&[2, 0]).unwrap();
        assert_eq!(receiver.store.calls, ["data", "append", "journal"]);
        assert_eq!(ack.generation(), 8);
        assert_eq!(ack.indices(), [2, 0]);
        assert!(receiver.bitmap().missing().eq([1]));
        assert_eq!(
            receiver.checkpoint(&[0]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(receiver.checkpoint(&[1]).unwrap().generation(), 9);
        assert_eq!(receiver.bitmap().missing().next(), None);
        assert_eq!(
            receiver.store.calls,
            ["data", "append", "journal"].repeat(2)
        );
    }

    #[test]
    fn invalid_batches_do_no_io() {
        let mut map = Bitmap::new(20);
        map.set(0, true);
        let mut receiver = Coordinator::new(Store::default(), map, 7);
        let oversized = (1..=17).collect::<Vec<_>>();
        for indices in [&[][..], &[1, 0], &[1, 1], &[20], &oversized] {
            assert_eq!(
                receiver.checkpoint(indices).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        receiver.generation = Some(u64::MAX);
        assert_eq!(
            receiver.checkpoint(&[1]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(receiver.store.calls.is_empty());
        assert!(receiver.bitmap().missing().eq(1..20));
    }
}
