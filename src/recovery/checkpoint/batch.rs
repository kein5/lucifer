use super::{CheckpointStore, Coordinator, MAX_BATCH, Manifest};
use std::io::{self, Seek, SeekFrom, Write};

/// Provide exclusive access to the same locked stage that sync_data flushes.
pub trait StageStore: CheckpointStore {
    fn stage(&mut self) -> &mut (impl Seek + Write);
}

#[derive(Debug)]
pub enum Error {
    Inactive,
    WrongAttempt,
    Unsolicited,
    WrongManifest,
    InvalidIndex,
    Duplicate,
    Full,
    Length,
    Digest,
    Io(io::Error),
}

/// Local identifiers supplied by the authenticated control channel.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub job: u128,
    pub nonce: u128,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub attempt: Attempt,
    pub number: u64,
    pub index: u32,
}

#[derive(Default)]
pub(super) struct Requests {
    last: u64,
    outstanding: Vec<Request>,
}

pub struct Batch<'a, S> {
    receiver: &'a mut Coordinator<S>,
    manifest: &'a Manifest<'a>,
    pending: Vec<(u64, u32)>,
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
    /// Keep at most eight payloads in flight across checkpoint boundaries.
    pub fn request(&mut self, attempt: Attempt, index: u32) -> Result<Request, Error> {
        if self.receiver.generation.is_none() {
            return Err(Error::Inactive);
        }
        if attempt != self.receiver.attempt() {
            return Err(Error::WrongAttempt);
        }
        let requests = &mut self.receiver.requests;
        if index >= self.receiver.map.count {
            return Err(Error::InvalidIndex);
        }
        if self.receiver.map.has(index)
            || self.pending.iter().any(|&(_, i)| i == index)
            || requests.outstanding.iter().any(|r| r.index == index)
        {
            return Err(Error::Duplicate);
        }
        if requests.outstanding.len() >= 8
            || self.pending.len() + requests.outstanding.len() >= MAX_BATCH
        {
            return Err(Error::Full);
        }
        // At most one assignment per chunk, bounded by the v1 layout.
        requests.last += 1;
        let request = Request {
            attempt,
            number: requests.last,
            index,
        };
        requests.outstanding.push(request);
        Ok(request)
    }

    pub fn receive(&mut self, reply: Request, bytes: &[u8]) -> Result<(), Error> {
        if self.receiver.generation.is_none() {
            return Err(Error::Inactive);
        }
        let outstanding = &mut self.receiver.requests.outstanding;
        let Some(pos) = outstanding.iter().position(|r| *r == reply) else {
            self.receiver.generation = None;
            return Err(Error::Unsolicited);
        };
        outstanding.swap_remove(pos);
        self.write(reply.number, reply.index, bytes)
    }

    fn write(&mut self, number: u64, index: u32, bytes: &[u8]) -> Result<(), Error> {
        let generation = self.receiver.generation.take().ok_or(Error::Inactive)?;
        let range = self
            .manifest
            .layout()
            .range(index)
            .ok_or(Error::InvalidIndex)?;
        if self.receiver.map.has(index) || self.pending.iter().any(|&(_, i)| i == index) {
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
        self.pending.push((number, index));
        self.receiver.generation = Some(generation);
        Ok(())
    }

    /// Dropping a batch without finishing leaves its writes unacknowledged.
    pub fn finish(mut self) -> io::Result<super::Ack> {
        let ack = self.receiver.checkpoint(&self.pending)?;
        self.pending.clear();
        Ok(ack)
    }
}

impl<S> Drop for Batch<'_, S> {
    fn drop(&mut self) {
        if !self.pending.is_empty() {
            // Unrecorded writes require a fresh attempt and journal recovery.
            self.receiver.generation = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        layout::{CHUNK_SIZE, Layout},
        plan::plan,
        recovery::{
            reconcile::{Binding, Direction},
            recover,
        },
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
        let saved = Binding {
            job: ATTEMPT.job,
            initiator: b"alice",
            agent: b"host",
            direction: Direction::Push,
            source: b"source",
            parent: b"parent",
            final_name: "result",
            manifest_id: manifest.id(),
            expected: None,
            no_replace: true,
        };
        let map = recover(&saved, &saved, manifest, &mut store.data, &[], |_| Ok(())).unwrap();
        Coordinator::new(store, map, 0, ATTEMPT.nonce)
    }

    const ATTEMPT: Attempt = Attempt { job: 7, nonce: 9 };

    #[test]
    fn wrong_first_job_cannot_claim_a_recovered_range() {
        let encoded = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        let mut batch = coordinator.batch(&manifest).unwrap();
        for bit in 0..u128::BITS {
            let other = Attempt {
                job: ATTEMPT.job ^ (1 << bit),
                ..ATTEMPT
            };
            assert!(
                matches!(batch.request(other, 0), Err(Error::WrongAttempt)),
                "accepted a different job at bit {bit}"
            );
        }
        let first = batch.request(ATTEMPT, 0).unwrap();
        assert_eq!(first.number, 1);
        batch.receive(first, b"abc").unwrap();
        assert_eq!(batch.finish().unwrap().indices(), &[0]);
    }

    #[test]
    fn stale_nonce_cannot_claim_the_first_request_after_recovery() {
        let encoded = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        let mut batch = coordinator.batch(&manifest).unwrap();
        for bit in 0..u128::BITS {
            let stale = Attempt {
                nonce: ATTEMPT.nonce ^ (1 << bit),
                ..ATTEMPT
            };
            assert!(
                matches!(batch.request(stale, 0), Err(Error::WrongAttempt)),
                "accepted a stale nonce at bit {bit}"
            );
        }
        let first = batch.request(ATTEMPT, 0).unwrap();
        assert_eq!(first.number, 1);
        batch.receive(first, b"abc").unwrap();
        assert_eq!(batch.finish().unwrap().indices(), &[0]);
    }

    #[test]
    fn mismatched_replies_stop_before_stage_access() {
        let encoded = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        for field in 0..5 {
            let mut coordinator = receiver(&manifest);
            let mut batch = coordinator.batch(&manifest).unwrap();
            let mut reply = Request {
                attempt: ATTEMPT,
                number: 1,
                index: 0,
            };
            if field != 0 {
                reply = batch.request(ATTEMPT, 0).unwrap();
            }
            match field {
                1 => reply.attempt.job += 1,
                2 => reply.attempt.nonce += 1,
                3 => reply.number += 1,
                4 => reply.index += 1,
                _ => (),
            }
            assert!(matches!(
                batch.receive(reply, b"abc"),
                Err(Error::Unsolicited)
            ));
            assert!(batch.finish().is_err());
            assert_eq!(coordinator.store.data.get_ref(), b"old");
            assert_eq!(coordinator.store.data.position(), 2);
            assert!(coordinator.store.logged.is_empty());
        }
    }

    #[test]
    fn assignments_are_bounded_and_never_reissued() {
        let layout = Layout::new(9 * u64::from(CHUNK_SIZE)).unwrap();
        let encoded = crate::manifest::encode(layout, &[0; 32], &[[0; 32]; 9]).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        let mut batch = coordinator.batch(&manifest).unwrap();
        for index in 0..8 {
            assert_eq!(
                batch.request(ATTEMPT, index).unwrap().number,
                u64::from(index) + 1
            );
        }
        assert!(matches!(batch.request(ATTEMPT, 8), Err(Error::Full)));
        assert!(matches!(batch.request(ATTEMPT, 0), Err(Error::Duplicate)));
        assert!(matches!(
            batch.request(Attempt { job: 7, nonce: 10 }, 8),
            Err(Error::WrongAttempt)
        ));
    }

    #[test]
    fn dropped_and_duplicate_writes_never_advance_progress() {
        let encoded = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        {
            let mut batch = coordinator.batch(&manifest).unwrap();
            batch.write(1, 0, b"abc").unwrap();
        }
        assert!(coordinator.bitmap().missing().eq([0]));
        assert!(coordinator.store.logged.is_empty());
        assert!(matches!(coordinator.batch(&manifest), Err(Error::Inactive)));
        let mut coordinator = receiver(&manifest);
        let mut batch = coordinator.batch(&manifest).unwrap();
        batch.write(1, 0, b"abc").unwrap();
        assert!(matches!(batch.write(1, 0, b"abc"), Err(Error::Duplicate)));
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
            assert!(batch.write(1, index, bytes).is_err());
            assert!(batch.write(1, 0, b"abc").is_err());
            assert!(batch.finish().is_err());
            assert_eq!(coordinator.store.data.position(), 2);
            assert_eq!(coordinator.store.data.get_ref(), b"old");
            assert!(coordinator.store.logged.is_empty());
            assert!(coordinator.bitmap().missing().eq([0]));
        }
    }

    #[test]
    fn same_chunk_and_generation_can_acknowledge_different_requests() {
        let layout = Layout::new(u64::from(CHUNK_SIZE) + 1).unwrap();
        let encoded =
            crate::manifest::encode(layout, &[0; 32], &[[0; 32], *blake3::hash(b"x").as_bytes()])
                .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let acknowledge = |pipeline_first| {
            let mut coordinator = receiver(&manifest);
            let mut batch = coordinator.batch(&manifest).unwrap();
            if pipeline_first {
                batch.request(ATTEMPT, 0).unwrap();
            }
            let request = batch.request(ATTEMPT, 1).unwrap();
            batch.receive(request, b"x").unwrap();
            let ack = batch.finish().unwrap();
            assert_eq!(coordinator.store.logged, [1]);
            ack
        };
        let first = acknowledge(false);
        let second = acknowledge(true);
        assert_eq!(first.generation(), second.generation());
        assert_eq!(first.indices(), second.indices());
        assert_ne!(first, second);
    }

    #[test]
    fn one_ack_preserves_reverse_completion_order_and_journal_indices() {
        let data = vec![3; CHUNK_SIZE as usize];
        let layout = Layout::new(u64::from(CHUNK_SIZE) + 1).unwrap();
        let hashes = [
            *blake3::hash(&data).as_bytes(),
            *blake3::hash(b"x").as_bytes(),
        ];
        let encoded = crate::manifest::encode(layout, &[0; 32], &hashes).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        let mut batch = coordinator.batch(&manifest).unwrap();
        let first = batch.request(ATTEMPT, 0).unwrap();
        let second = batch.request(ATTEMPT, 1).unwrap();
        batch.receive(second, b"x").unwrap();
        batch.receive(first, &data).unwrap();
        let ack = batch.finish().unwrap();
        assert!(ack.requests().eq([second, first]));
        assert_eq!(coordinator.store.logged, [1, 0]);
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
        let first = batch.request(ATTEMPT, 0).unwrap();
        let last = batch.request(ATTEMPT, 1).unwrap();
        batch.receive(last, &[9]).unwrap();
        let ack = batch.finish().unwrap();
        assert!(ack.requests().eq([last]));
        assert_eq!(ack.indices(), &[1]);
        assert_eq!(coordinator.store.data.get_ref()[CHUNK_SIZE as usize], 9);
        assert_eq!(&coordinator.store.data.get_ref()[..3], b"old");
        assert!(coordinator.bitmap().missing().eq([0]));
        let mut batch = coordinator.batch(&manifest).unwrap();
        assert!(matches!(batch.request(ATTEMPT, 1), Err(Error::Duplicate)));
        batch.receive(first, &data[..CHUNK_SIZE as usize]).unwrap();
        let ack = batch.finish().unwrap();
        assert!(ack.requests().eq([first]));
        assert_eq!(ack.indices(), &[0]);
        let mut batch = coordinator.batch(&manifest).unwrap();
        assert!(matches!(batch.receive(last, &[9]), Err(Error::Unsolicited)));
    }
}
