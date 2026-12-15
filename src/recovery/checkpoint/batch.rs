use super::{CheckpointStore, Coordinator, MAX_BATCH, Manifest};
use std::io::{self, Seek, SeekFrom, Write};

/// Provide exclusive access to the same locked stage that sync_data flushes.
pub trait StageStore: CheckpointStore {
    fn stage(&mut self) -> &mut (impl Seek + Write);
}

#[derive(Debug)]
pub enum Error {
    Inactive,
    WrongManifest,
    InvalidIndex,
    Duplicate,
    Full,
    Length,
    Digest,
    Io(io::Error),
}

pub struct Batch<'a, S> {
    receiver: &'a mut Coordinator<S>,
    manifest: &'a Manifest<'a>,
    pending: Vec<u32>,
}

impl<S: StageStore> Coordinator<S> {
    pub fn batch<'a>(&'a mut self, manifest: &'a Manifest<'a>) -> Result<Batch<'a, S>, Error> {
        if self.generation.is_none() {
            return Err(Error::Inactive);
        }
        if self.map.manifest_id != manifest.id() {
            return Err(Error::WrongManifest);
        }
        Ok(Batch {
            receiver: self,
            manifest,
            pending: Vec::with_capacity(MAX_BATCH),
        })
    }
}

impl<S: StageStore> Batch<'_, S> {
    /// The caller must match the incoming record to an outstanding request.
    /// Any error stops this attempt, including a partially completed write.
    pub fn write(&mut self, index: u32, bytes: &[u8]) -> Result<(), Error> {
        let generation = self.receiver.generation.take().ok_or(Error::Inactive)?;
        let range = self
            .manifest
            .layout()
            .range(index)
            .ok_or(Error::InvalidIndex)?;
        if self.receiver.map.has(index) || self.pending.contains(&index) {
            return Err(Error::Duplicate);
        }
        if self.pending.len() == MAX_BATCH {
            return Err(Error::Full);
        }
        if bytes.len() as u64 != range.end - range.start {
            return Err(Error::Length);
        }
        if Some(blake3::hash(bytes).as_bytes()) != self.manifest.chunk_digest(index) {
            return Err(Error::Digest);
        }
        let stage = self.receiver.store.stage();
        stage
            .seek(SeekFrom::Start(range.start))
            .map_err(Error::Io)?;
        stage.write_all(bytes).map_err(Error::Io)?;
        self.pending.push(index);
        self.receiver.generation = Some(generation);
        Ok(())
    }

    /// Dropping a batch without finishing leaves its writes unacknowledged.
    pub fn finish(self) -> io::Result<super::Ack> {
        self.receiver.checkpoint(&self.pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        layout::{CHUNK_SIZE, Layout},
        plan::plan,
        recovery::recover,
    };
    use std::io::Cursor;

    #[derive(Default)]
    struct Store {
        data: Cursor<Vec<u8>>,
        logged: Vec<u32>,
    }

    impl CheckpointStore for Store {
        fn sync_data(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn append(&mut self, _: u64, indices: &[u32]) -> io::Result<()> {
            self.logged.extend_from_slice(indices);
            Ok(())
        }
        fn sync_journal(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl StageStore for Store {
        fn stage(&mut self) -> &mut (impl Seek + Write) {
            &mut self.data
        }
    }

    fn receiver(manifest: &Manifest<'_>) -> Coordinator<Store> {
        let mut store = Store {
            data: Cursor::new(b"old".to_vec()),
            ..Store::default()
        };
        store.data.set_position(2);
        let map = recover(manifest, &mut store.data, &[], |_| Ok(())).unwrap();
        Coordinator::new(store, map, 0)
    }

    #[test]
    fn dropped_and_duplicate_writes_never_advance_progress() {
        let encoded = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        {
            let mut batch = coordinator.batch(&manifest).unwrap();
            batch.write(0, b"abc").unwrap();
        }
        assert!(coordinator.bitmap().missing().eq([0]));
        assert!(coordinator.store.logged.is_empty());
        let mut batch = coordinator.batch(&manifest).unwrap();
        batch.write(0, b"abc").unwrap();
        assert!(matches!(batch.write(0, b"abc"), Err(Error::Duplicate)));
        assert!(batch.finish().is_err());
        assert!(coordinator.store.logged.is_empty());
        assert!(coordinator.bitmap().missing().eq([0]));
    }

    #[test]
    fn bad_input_never_touches_the_stage_or_permits_ack() {
        let encoded = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        for (index, bytes) in [
            (0, b"axc".as_slice()),
            (0, b"ab"),
            (0, b"abcd"),
            (1, b"abc"),
            (u32::MAX, b"abc"),
        ] {
            let mut coordinator = receiver(&manifest);
            let mut batch = coordinator.batch(&manifest).unwrap();
            assert!(batch.write(index, bytes).is_err());
            assert!(batch.write(0, b"abc").is_err());
            assert!(batch.finish().is_err());
            assert_eq!(coordinator.store.data.position(), 2);
            assert_eq!(coordinator.store.data.get_ref(), b"old");
            assert!(coordinator.store.logged.is_empty());
            assert!(coordinator.bitmap().missing().eq([0]));
        }
    }

    #[test]
    fn short_final_chunk_uses_derived_offset_and_requires_sync() {
        let mut data = vec![3; CHUNK_SIZE as usize + 1];
        data[CHUNK_SIZE as usize] = 9;
        let encoded = plan(
            &mut data.as_slice(),
            Layout::new(data.len() as u64).unwrap(),
            None,
        )
        .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        let mut batch = coordinator.batch(&manifest).unwrap();
        batch.write(1, &[9]).unwrap();
        assert_eq!(batch.finish().unwrap().indices(), &[1]);
        assert_eq!(coordinator.store.data.get_ref()[CHUNK_SIZE as usize], 9);
        assert_eq!(&coordinator.store.data.get_ref()[..3], b"old");
        assert!(coordinator.bitmap().missing().eq([0]));
        assert!(
            coordinator
                .batch(&manifest)
                .unwrap()
                .write(1, &[9])
                .is_err()
        );
    }
}
