use super::{CheckpointStore, Coordinator, MAX_BATCH, Manifest};
use crate::chunk;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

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

/// Eight chunk request slots, shared by every coordinator given a clone.
#[derive(Clone)]
pub struct RequestBudget(Arc<AtomicUsize>);

impl Default for RequestBudget {
    fn default() -> Self {
        Self(Arc::new(AtomicUsize::new(8)))
    }
}

pub(super) struct Requests {
    budget: RequestBudget,
    last: u64,
    ended: bool,
    outstanding: Vec<Request>,
}

impl Requests {
    pub(super) fn new(budget: RequestBudget) -> Self {
        Self {
            budget,
            last: 0,
            ended: false,
            outstanding: Vec::new(),
        }
    }
}

impl Drop for Requests {
    fn drop(&mut self) {
        let held = self.outstanding.len();
        if held != 0 {
            self.budget.0.fetch_add(held, Ordering::Relaxed);
        }
    }
}

pub struct Batch<'a, S> {
    receiver: &'a mut Coordinator<S>,
    manifest: &'a Manifest<'a>,
    pending: Vec<(u64, u32)>,
    deadline: Option<Instant>,
}

#[derive(Debug)]
pub enum ReceiveError {
    Transport(io::Error),
    Batch(Error),
    Checkpoint(io::Error),
}

#[cfg(any(target_os = "linux", test))]
pub(super) const STREAM_BATCH: usize = 8;

impl<S: StageStore> Coordinator<S> {
    /// Checkpoint each reply before the next blocking request. The stream
    /// carries requests and a final end frame, without per-chunk acknowledgments.
    ///
    /// Receive missing chunks on a fresh stream. On failure, recover the stage
    /// before retrying. Success still requires source confirmation and readback.
    pub fn receive_all(
        mut self,
        manifest: &Manifest<'_>,
        input: impl Read,
        mut output: impl Write,
    ) -> Result<Self, ReceiveError> {
        let batch = self.stream_batch(manifest)?;
        Batch::transfer(&batch, input, &mut output, None)?;
        drop(batch);
        self.end_stream(output)
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn receive_prefetched(
        mut self,
        manifest: &Manifest<'_>,
        input: impl Read,
        mut output: impl Write,
        limit: usize,
    ) -> Result<Self, ReceiveError>
    where
        S: Send,
    {
        let shared = self.stream_batch(manifest)?;
        let batch = &shared;
        std::thread::scope(|scope| {
            let (wake, wait) = mpsc::sync_channel(1);
            let timer = std::thread::Builder::new()
                .spawn_scoped(scope, move || Batch::run_timer(batch, wait))
                .map_err(ReceiveError::Checkpoint)?;
            let result = Batch::transfer(batch, input, &mut output, Some((limit, wake)));
            timer.join().unwrap().map_err(ReceiveError::Checkpoint)?;
            result
        })?;
        drop(shared);
        self.end_stream(output)
    }

    fn stream_batch<'a>(
        &'a mut self,
        manifest: &'a Manifest<'a>,
    ) -> Result<Mutex<Batch<'a, S>>, ReceiveError> {
        if self.requests.ended || self.requests.last != 0 {
            return Err(ReceiveError::Batch(Error::WrongAttempt));
        }
        self.batch(manifest)
            .map(Mutex::new)
            .map_err(ReceiveError::Batch)
    }

    fn end_stream(mut self, output: impl Write) -> Result<Self, ReceiveError> {
        let attempt = self.attempt();
        chunk::finish(output, attempt, self.requests.last).map_err(ReceiveError::Transport)?;
        self.requests.ended = true;
        Ok(self)
    }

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
            deadline: None,
        })
    }
}

// A timer failure cannot cancel an in-progress Read. Stop before the
// next read (even within the same frame) and discard any partial reply.
struct ReplyInput<'a, 'b, S, R> {
    batch: &'a Mutex<Batch<'b, S>>,
    input: R,
}

impl<S, R: Read> Read for ReplyInput<'_, '_, S, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.batch.lock().unwrap().receiver.generation.is_none() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.input.read(buf)
    }
}

impl<S: StageStore> Batch<'_, S> {
    #[cfg(any(target_os = "linux", test))]
    fn run_timer(shared: &Mutex<Self>, wait: mpsc::Receiver<()>) -> io::Result<()> {
        // Notifications can coalesce. Recheck the oldest write under the
        // writer's lock, including after a count flush and immediate rearm.
        loop {
            let deadline = shared.lock().unwrap().deadline();
            if let Some(end) = deadline {
                match wait.recv_timeout(end.saturating_duration_since(Instant::now())) {
                    Ok(()) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        shared.lock().unwrap().flush_if_due(Instant::now(), false)?;
                    }
                }
            } else if wait.recv().is_err() {
                break;
            }
        }
        Ok(())
    }

    fn transfer(
        shared: &Mutex<Self>,
        input: impl Read,
        mut output: impl Write,
        policy: Option<(usize, mpsc::SyncSender<()>)>,
    ) -> Result<(), ReceiveError> {
        let layout = shared.lock().unwrap().manifest.layout();
        let mut next_index = 0;
        let mut next = || {
            let mut batch = shared.lock().unwrap();
            let Some(index) = (next_index..layout.count()).find(|&i| !batch.receiver.map.has(i))
            else {
                return Ok(None);
            };
            let attempt = batch.receiver.attempt();
            let request = batch.request(attempt, index).map_err(ReceiveError::Batch)?;
            next_index = index + 1;
            drop(batch);
            chunk::request(&mut output, request).map_err(ReceiveError::Transport)?;
            Ok::<_, ReceiveError>(Some(request))
        };
        let mut input = ReplyInput {
            batch: shared,
            input,
        };
        let mut current = next()?;
        while let Some(request) = current {
            let reply = chunk::read_reply(&mut input, request, layout);
            let mut batch = shared.lock().unwrap();
            batch
                .flush_if_due(Instant::now(), reply.is_err())
                .map_err(ReceiveError::Checkpoint)?;
            let bytes = reply.map_err(ReceiveError::Transport)?;
            // At full capacity defer lookahead until the checkpoint frees its slots.
            let prefetch = policy.is_some() && batch.pending.len() + 1 < MAX_BATCH;
            drop(batch);
            let ahead = prefetch.then(&mut next);
            let mut batch = shared.lock().unwrap();
            batch
                .receive(request, &bytes)
                .map_err(ReceiveError::Batch)?;
            // Even a failed lookahead must not discard a complete good reply.
            let close = policy
                .as_ref()
                .is_none_or(|(limit, _)| batch.pending.len() >= *limit)
                || matches!(ahead, Some(Err(_) | Ok(None)));
            batch
                .flush_if_due(Instant::now(), close)
                .map_err(ReceiveError::Checkpoint)?;
            if let Some((_, wake)) = &policy
                && batch.pending.len() == 1
            {
                let _ = wake.try_send(());
            }
            drop(batch);
            current = match ahead {
                // The current reply is now durable and its shared slot is free to compete for.
                None | Some(Err(ReceiveError::Batch(Error::Full))) => next()?,
                Some(result) => result?,
            };
        }
        Ok(())
    }

    // A timer flush can consume the last generation with replies still in flight.
    // Leave the coordinator active for final readback of a complete bitmap.
    fn require_checkpoint_capacity(&self) -> Result<(), Error> {
        match self.receiver.generation {
            None | Some(u64::MAX) => Err(Error::Inactive),
            Some(_) => Ok(()),
        }
    }

    /// Keep at most eight payloads in flight per budget, across checkpoint boundaries.
    pub fn request(&mut self, attempt: Attempt, index: u32) -> Result<Request, Error> {
        self.require_checkpoint_capacity()?;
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
        if self.pending.len() + requests.outstanding.len() >= MAX_BATCH {
            return Err(Error::Full);
        }
        requests
            .budget
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |free| {
                free.checked_sub(1)
            })
            .map_err(|_| Error::Full)?;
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
        self.require_checkpoint_capacity()?;
        let outstanding = &self.receiver.requests.outstanding;
        let Some(pos) = outstanding.iter().position(|r| *r == reply) else {
            self.receiver.generation = None;
            return Err(Error::Unsolicited);
        };
        let written = self.write(reply.number, reply.index, bytes);
        let requests = &mut self.receiver.requests;
        requests.outstanding.swap_remove(pos);
        requests.budget.0.fetch_add(1, Ordering::Relaxed);
        written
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
        self.deadline
            .get_or_insert_with(|| Instant::now() + Duration::from_secs(1));
        self.pending.push((number, index));
        self.receiver.generation = Some(generation);
        Ok(())
    }

    /// Arm the input loop's timer after the first completed write. Later
    /// arrivals must not postpone the oldest pending acknowledgment.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Poll after each receive, on timer expiry and at end of input.
    /// Only completed writes are synced. Outstanding requests stay in flight.
    pub fn flush_if_due(
        &mut self,
        now: Instant,
        end_of_input: bool,
    ) -> io::Result<Option<super::Ack>> {
        if self.receiver.generation.is_none() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let Some(deadline) = self.deadline else {
            return Ok(None);
        };
        // Sixteen slots bound the batch even if the short final chunk arrived early.
        if !end_of_input && self.pending.len() < MAX_BATCH && now < deadline {
            return Ok(None);
        }
        self.flush().map(Some)
    }

    /// Dropping a batch without finishing leaves its writes unacknowledged.
    pub fn finish(mut self) -> io::Result<super::Ack> {
        self.flush()
    }

    fn flush(&mut self) -> io::Result<super::Ack> {
        let ack = self.receiver.checkpoint(&self.pending)?;
        self.pending.clear();
        self.deadline = None;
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
        write_budget: Option<usize>,
        fail_sync: bool,
        checkpoints: Option<mpsc::Sender<Vec<u32>>>,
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
            if let Some(tx) = &self.checkpoints {
                tx.send(self.logged.clone()).unwrap();
            }
            if self.fail_sync {
                return Err(io::ErrorKind::StorageFull.into());
            }
            Ok(())
        }
    }
    impl StageStore for Store {
        fn stage(&mut self) -> &mut (impl Seek + Write) {
            self
        }
    }

    impl Seek for Store {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.data.seek(pos)
        }
    }

    impl Write for Store {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let Some(left) = &mut self.write_budget else {
                return self.data.write(bytes);
            };
            if *left == 0 {
                return Err(io::Error::from_raw_os_error(1234));
            }
            let written = self.data.write(&bytes[..bytes.len().min(*left)])?;
            *left -= written;
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.data.flush()
        }
    }

    fn binding(manifest: &Manifest<'_>) -> Binding<'static> {
        Binding {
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
        }
    }

    fn receiver(manifest: &Manifest<'_>) -> Coordinator<Store> {
        let mut store = Store {
            data: Cursor::new(b"old".to_vec()),
            ..Store::default()
        };
        store.data.set_position(2);
        let saved = binding(manifest);
        let map = recover(&saved, &saved, manifest, &mut store.data, &[], |_| Ok(())).unwrap();
        Coordinator::new(store, map, 0, ATTEMPT.nonce)
    }

    fn sharing(manifest: &Manifest<'_>, budget: &RequestBudget) -> Coordinator<Store> {
        let Coordinator { store, map, .. } = receiver(manifest);
        Coordinator::with_request_budget(store, map, 0, ATTEMPT.nonce, budget.clone())
    }

    const ATTEMPT: Attempt = Attempt { job: 7, nonce: 9 };

    #[test]
    fn receive_all_checks_the_attempt_even_without_missing_chunks() {
        let empty = plan(&mut &b""[..], Layout::new(0).unwrap(), None).unwrap();
        let empty = Manifest::parse(&empty, None).unwrap();
        let encoded = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut output = Vec::new();
        assert!(matches!(
            receiver(&empty).receive_all(&manifest, io::empty(), &mut output),
            Err(ReceiveError::Batch(Error::WrongManifest))
        ));
        let mut inactive = receiver(&empty);
        inactive.generation = None;
        assert!(matches!(
            inactive.receive_all(&empty, io::empty(), &mut output),
            Err(ReceiveError::Batch(Error::Inactive))
        ));
        let mut used = receiver(&manifest);
        let mut batch = used.batch(&manifest).unwrap();
        let request = batch.request(ATTEMPT, 0).unwrap();
        batch.receive(request, b"abc").unwrap();
        batch.finish().unwrap();
        assert!(matches!(
            used.receive_all(&manifest, io::empty(), &mut output),
            Err(ReceiveError::Batch(Error::WrongAttempt))
        ));
        assert!(output.is_empty());
        let mut input = &b"confirmation"[..];
        let complete = receiver(&empty)
            .receive_all(&empty, &mut input, &mut output)
            .unwrap();
        assert_eq!(input, b"confirmation");
        assert!(complete.store.logged.is_empty());
        assert!(matches!(
            complete.receive_all(&empty, &mut input, &mut output),
            Err(ReceiveError::Batch(Error::WrongAttempt))
        ));
        let mut end = Vec::new();
        chunk::finish(&mut end, ATTEMPT, 0).unwrap();
        assert_eq!(output, end);
    }

    #[test]
    fn receive_all_skips_recovered_chunks_and_stops_on_failed_sync() {
        let size = CHUNK_SIZE as usize;
        let mut data = vec![1; size * 2 + 1];
        data[size * 2] = 3;
        let mut source = Cursor::new(&data);
        let encoded = plan(&mut source, Layout::new(data.len() as u64).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let saved = binding(&manifest);
        let mut expected = Vec::new();
        let first = Request {
            attempt: ATTEMPT,
            number: 1,
            index: 0,
        };
        chunk::request(&mut expected, first).unwrap();
        let first_only = expected.clone();
        chunk::request(
            &mut expected,
            Request {
                number: 2,
                index: 2,
                ..first
            },
        )
        .unwrap();
        let both = expected.clone();
        chunk::finish(&mut expected, ATTEMPT, 2).unwrap();
        let mut replies = Vec::new();
        let mut sender = crate::sender::Sender::new(&mut source, &manifest, ATTEMPT);
        chunk::serve_all(&expected[..], &mut replies, &mut sender).unwrap();

        for (prefetch, fail_sync) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut store = Store {
                fail_sync,
                data: Cursor::new(data.clone()),
                ..Store::default()
            };
            store.data.get_mut()[0] = 0;
            store.data.get_mut()[size * 2] = 0;
            let map =
                recover(&saved, &saved, &manifest, &mut store.data, &[1], |_| Ok(())).unwrap();
            let receiver = Coordinator::new(store, map, 0, ATTEMPT.nonce);
            let mut output = Vec::new();
            let mut input = &replies[..];
            let result = if prefetch {
                receiver.receive_prefetched(&manifest, &mut input, &mut output, 1)
            } else {
                receiver.receive_all(&manifest, &mut input, &mut output)
            };
            if fail_sync {
                assert!(
                    matches!(result, Err(ReceiveError::Checkpoint(e)) if e.kind() == io::ErrorKind::StorageFull)
                );
                assert_eq!(
                    output,
                    if prefetch { &both } else { &first_only }.as_slice()
                );
                // The second reply (48-byte header and one byte) stays unread.
                assert_eq!(input.len(), 49);
            } else {
                let complete = result.unwrap();
                assert_eq!(output, expected);
                assert_eq!(complete.bitmap().missing().next(), None);
                assert_eq!(complete.store.logged, [0, 2]);
                assert_eq!(complete.store.data.into_inner(), data);
            }
        }
    }

    fn replies(data: &[u8], manifest: &Manifest<'_>) -> Vec<u8> {
        let mut source = Cursor::new(data);
        let mut sender = crate::sender::Sender::new(&mut source, manifest, ATTEMPT);
        let mut bytes = Vec::new();
        for index in 0..manifest.layout().count() {
            let mut frame = Vec::new();
            chunk::request(
                &mut frame,
                Request {
                    attempt: ATTEMPT,
                    number: u64::from(index) + 1,
                    index,
                },
            )
            .unwrap();
            chunk::serve(&frame[..], &mut bytes, &mut sender).unwrap();
        }
        bytes
    }

    #[test]
    fn prefetch_finishes_with_one_shared_slot_left() {
        let budget = RequestBudget::default();
        let layout = Layout::new(8 * u64::from(CHUNK_SIZE)).unwrap();
        let encoded = crate::manifest::encode(layout, &[0; 32], &[[0; 32]; 8]).unwrap();
        let other = Manifest::parse(&encoded, None).unwrap();
        let mut busy = sharing(&other, &budget);
        let mut batch = busy.batch(&other).unwrap();
        for index in 0..7 {
            batch.request(ATTEMPT, index).unwrap();
        }

        let data = vec![7; CHUNK_SIZE as usize + 1];
        let layout = Layout::new(data.len() as u64).unwrap();
        let encoded = plan(&mut &data[..], layout, None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let frames = replies(&data, &manifest);
        let mut failing = sharing(&manifest, &budget);
        failing.store.fail_sync = true;
        let mut input = &frames[..];
        let mut output = Vec::new();
        assert!(matches!(
            failing.receive_prefetched(&manifest, &mut input, &mut output, STREAM_BATCH),
            Err(ReceiveError::Checkpoint(e)) if e.kind() == io::ErrorKind::StorageFull
        ));
        let mut first = Vec::new();
        chunk::request(
            &mut first,
            Request {
                attempt: ATTEMPT,
                number: 1,
                index: 0,
            },
        )
        .unwrap();
        assert_eq!(output, first);

        let mut input = &frames[..];
        let complete = sharing(&manifest, &budget)
            .receive_prefetched(&manifest, &mut input, io::sink(), STREAM_BATCH)
            .unwrap();
        assert!(input.is_empty());
        assert_eq!(complete.store.logged, [0, 1]);
        assert_eq!(complete.store.data.into_inner(), data);
        batch.request(ATTEMPT, 7).unwrap();
        let mut output = Vec::new();
        assert!(matches!(
            sharing(&manifest, &budget).receive_prefetched(
                &manifest,
                io::empty(),
                &mut output,
                STREAM_BATCH
            ),
            Err(ReceiveError::Batch(Error::Full))
        ));
        assert!(output.is_empty());
    }

    #[test]
    fn prefetched_checkpoint_closes_at_count_and_at_end() {
        let size = CHUNK_SIZE as usize;
        let data = vec![7; 2 * size + 1];
        let encoded = plan(
            &mut &data[..],
            Layout::new(data.len() as u64).unwrap(),
            None,
        )
        .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let frames = replies(&data, &manifest);
        for fail_sync in [false, true] {
            let mut coordinator = receiver(&manifest);
            let (tx, rx) = mpsc::channel();
            coordinator.store.checkpoints = Some(tx);
            coordinator.store.fail_sync = fail_sync;
            let mut input = &frames[..];
            let result = coordinator.receive_prefetched(&manifest, &mut input, io::sink(), 2);
            assert_eq!(rx.try_recv().unwrap(), [0, 1]);
            if fail_sync {
                assert!(matches!(result, Err(ReceiveError::Checkpoint(_))));
                assert_eq!(input.len(), 49);
            } else {
                assert_eq!(result.unwrap().store.data.into_inner(), data);
                assert_eq!(rx.try_recv().unwrap(), [0, 1, 2]);
            }
            assert!(rx.try_recv().is_err());
        }
    }

    #[test]
    fn timer_checkpoints_during_a_partial_reply_and_stops_on_error() {
        struct Stall<'a> {
            frames: &'a [u8],
            synced: mpsc::Receiver<Vec<u32>>,
        }
        impl Read for Stall<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                // Pause inside the second header. Only the timer can release us.
                if self.frames.len() == 49 {
                    assert_eq!(
                        self.synced.recv_timeout(Duration::from_secs(5)).unwrap(),
                        [0]
                    );
                    return self.frames.read(&mut buf[..1]);
                }
                self.frames.read(buf)
            }
        }
        let data = vec![9; CHUNK_SIZE as usize + 1];
        let encoded = plan(
            &mut &data[..],
            Layout::new(data.len() as u64).unwrap(),
            None,
        )
        .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let frames = replies(&data, &manifest);
        let mut coordinator = receiver(&manifest);
        let (tx, synced) = mpsc::channel();
        coordinator.store.checkpoints = Some(tx);
        coordinator.store.fail_sync = true;
        let mut input = Stall {
            frames: &frames,
            synced,
        };
        let result =
            coordinator.receive_prefetched(&manifest, &mut input, io::sink(), STREAM_BATCH);
        assert!(
            matches!(result, Err(ReceiveError::Checkpoint(e)) if e.kind() == io::ErrorKind::StorageFull)
        );
        assert_eq!(input.frames.len(), 48);
    }

    #[test]
    fn failed_prefetch_still_attempts_to_checkpoint_the_current_reply() {
        let data = vec![7; CHUNK_SIZE as usize + 1];
        let encoded = plan(
            &mut &data[..],
            Layout::new(data.len() as u64).unwrap(),
            None,
        )
        .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let request = Request {
            attempt: ATTEMPT,
            number: 1,
            index: 0,
        };
        let mut frame = Vec::new();
        chunk::request(&mut frame, request).unwrap();
        let mut source = Cursor::new(&data);
        let mut sender = crate::sender::Sender::new(&mut source, &manifest, ATTEMPT);
        let mut reply = Vec::new();
        chunk::serve(&frame[..], &mut reply, &mut sender).unwrap();

        // Only the first request fits. The sync error must still surface.
        let mut output = vec![0; frame.len()];
        let mut coordinator = receiver(&manifest);
        coordinator.store.fail_sync = true;
        assert!(matches!(
            coordinator.receive_prefetched(&manifest, &reply[..], &mut output[..], STREAM_BATCH),
            Err(ReceiveError::Checkpoint(e)) if e.kind() == io::ErrorKind::StorageFull
        ));
        assert_eq!(output, frame);
    }

    #[test]
    fn interrupted_prefetch_returns_both_shared_request_slots() {
        let budget = RequestBudget::default();
        let layout = Layout::new(9 * u64::from(CHUNK_SIZE)).unwrap();
        let encoded = crate::manifest::encode(layout, &[0; 32], &[[0; 32]; 9]).unwrap();
        let other = Manifest::parse(&encoded, None).unwrap();
        let mut busy = sharing(&other, &budget);
        let mut batch = busy.batch(&other).unwrap();
        for index in 0..6 {
            batch.request(ATTEMPT, index).unwrap();
        }

        let data = vec![7; CHUNK_SIZE as usize + 1];
        let layout = Layout::new(data.len() as u64).unwrap();
        let encoded = plan(&mut &data[..], layout, None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let frames = replies(&data, &manifest);
        let mut expected = Vec::new();
        for index in 0..2 {
            chunk::request(
                &mut expected,
                Request {
                    attempt: ATTEMPT,
                    number: u64::from(index) + 1,
                    index,
                },
            )
            .unwrap();
        }
        expected.pop();
        let mut output = vec![0xff; expected.len()];
        let result = sharing(&manifest, &budget).receive_prefetched(
            &manifest,
            &frames[..],
            &mut output[..],
            STREAM_BATCH,
        );
        assert!(
            matches!(result, Err(ReceiveError::Transport(e)) if e.kind() == io::ErrorKind::WriteZero)
        );
        assert_eq!(output, expected);
        batch.request(ATTEMPT, 6).unwrap();
        batch.request(ATTEMPT, 7).unwrap();
        assert!(matches!(batch.request(ATTEMPT, 8), Err(Error::Full)));
    }

    #[test]
    fn batch_runner_shares_eight_request_slots_across_files() {
        let (tx, rx) = mpsc::channel();
        crate::multifile::run(&["a", "b"], |_, budget| {
            tx.send(budget).unwrap();
            crate::multifile::Outcome::Completed
        })
        .unwrap();

        let layout = Layout::new(8 * u64::from(CHUNK_SIZE)).unwrap();
        let encoded = crate::manifest::encode(layout, &[0; 32], &[[0; 32]; 8]).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut first = sharing(&manifest, &rx.try_recv().unwrap());
        let mut one = first.batch(&manifest).unwrap();
        {
            let mut second = sharing(&manifest, &rx.try_recv().unwrap());
            let mut two = second.batch(&manifest).unwrap();
            for index in 0..4 {
                one.request(ATTEMPT, index).unwrap();
                two.request(ATTEMPT, index).unwrap();
            }
            assert!(matches!(one.request(ATTEMPT, 4), Err(Error::Full)));
        }
        one.request(ATTEMPT, 4).unwrap();
    }

    #[test]
    fn coordinators_sharing_a_budget_keep_eight_requests_in_flight() {
        let encoded = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let small = Manifest::parse(&encoded, None).unwrap();
        let layout = Layout::new(9 * u64::from(CHUNK_SIZE)).unwrap();
        let chunk = vec![0; CHUNK_SIZE as usize];
        let digests = [*blake3::hash(&chunk).as_bytes(); 9];
        let encoded = crate::manifest::encode(layout, &[0; 32], &digests).unwrap();
        let large = Manifest::parse(&encoded, None).unwrap();
        for payload in [b"abc", b"abx"] {
            let budget = RequestBudget::default();
            let mut first = sharing(&small, &budget);
            let mut second = sharing(&large, &budget);
            let mut one = first.batch(&small).unwrap();
            let reply = one.request(ATTEMPT, 0).unwrap();
            let mut many = second.batch(&large).unwrap();
            let head = many.request(ATTEMPT, 0).unwrap();
            assert!(matches!(many.request(ATTEMPT, 0), Err(Error::Duplicate)));
            for index in 1..7 {
                many.request(ATTEMPT, index).unwrap();
            }
            assert!(matches!(many.request(ATTEMPT, 7), Err(Error::Full)));

            let result = one.receive(reply, payload);
            if payload == b"abc" {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(Error::Digest)));
            }
            many.request(ATTEMPT, 7).unwrap();
            assert!(matches!(many.request(ATTEMPT, 8), Err(Error::Full)));
            many.receive(head, &chunk).unwrap();
            many.request(ATTEMPT, 8).unwrap();
            assert_eq!(many.finish().unwrap().indices(), &[0]);

            let mut third = sharing(&large, &budget);
            let mut batch = third.batch(&large).unwrap();
            assert!(matches!(batch.request(ATTEMPT, 0), Err(Error::Full)));
            drop(second);
            for index in 0..8 {
                batch.request(ATTEMPT, index).unwrap();
            }
            assert!(matches!(batch.request(ATTEMPT, 8), Err(Error::Full)));
            let mut single = receiver(&small);
            assert!(single.batch(&small).unwrap().request(ATTEMPT, 0).is_ok());
        }
    }

    #[test]
    fn exhausted_generation_cannot_assign_or_write_another_chunk() {
        let encoded = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        coordinator.generation = Some(u64::MAX);
        let mut batch = coordinator.batch(&manifest).unwrap();
        assert!(matches!(batch.request(ATTEMPT, 0), Err(Error::Inactive)));
        drop(batch);
        assert_eq!(coordinator.store.data.get_ref(), b"old");
        assert_eq!(coordinator.requests.last, 0);
        assert!(coordinator.requests.outstanding.is_empty());
        assert!(coordinator.store.logged.is_empty());
    }

    #[test]
    fn last_checkpoint_blocks_an_outstanding_reply_before_stage_access() {
        let layout = Layout::new(u64::from(CHUNK_SIZE) + 1).unwrap();
        let payload = vec![1; CHUNK_SIZE as usize];
        let encoded = crate::manifest::encode(
            layout,
            &[0; 32],
            &[
                *blake3::hash(&payload).as_bytes(),
                *blake3::hash(b"x").as_bytes(),
            ],
        )
        .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        coordinator.generation = Some(u64::MAX - 1);
        let mut batch = coordinator.batch(&manifest).unwrap();
        let late = batch.request(ATTEMPT, 0).unwrap();
        let ready = batch.request(ATTEMPT, 1).unwrap();
        batch.receive(ready, b"x").unwrap();
        let deadline = batch.deadline().unwrap();
        let ack = batch.flush_if_due(deadline, false).unwrap().unwrap();
        assert_eq!(ack.generation(), u64::MAX);
        assert!(ack.requests().eq([ready]));
        assert!(matches!(
            batch.receive(late, &payload),
            Err(Error::Inactive)
        ));
        assert!(batch.deadline().is_none());
        drop(batch);
        assert_eq!(coordinator.store.data.position(), u64::from(CHUNK_SIZE) + 1);
        assert!(coordinator.requests.outstanding == [late]);
        assert_eq!(coordinator.generation, Some(u64::MAX));
        assert_eq!(&coordinator.store.data.get_ref()[..3], b"old");
        assert_eq!(coordinator.store.logged, [1]);
        assert!(coordinator.bitmap().missing().eq([0]));
    }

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
    fn a_misrouted_reply_still_completes_its_own_job() {
        let encoded = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let budget = RequestBudget::default();
        let mut first = sharing(&manifest, &budget);
        let saved = Binding {
            job: ATTEMPT.job + 1,
            final_name: "other",
            ..binding(&manifest)
        };
        let mut store = Store::default();
        let map = recover(&saved, &saved, &manifest, &mut store.data, &[], |_| Ok(())).unwrap();
        let mut second =
            Coordinator::with_request_budget(store, map, 0, ATTEMPT.nonce, budget.clone());

        let other = second.attempt();
        let mut one = first.batch(&manifest).unwrap();
        let mut two = second.batch(&manifest).unwrap();
        let request = one.request(ATTEMPT, 0).unwrap();
        let reply = two.request(other, 0).unwrap();
        assert_eq!((request.number, reply.number), (1, 1));
        assert!(matches!(
            one.receive(reply, b"abc"),
            Err(Error::Unsolicited)
        ));
        assert!(one.finish().is_err());
        assert_eq!(first.store.data.get_ref(), b"old");
        assert!(first.store.logged.is_empty());
        assert_eq!(budget.0.load(Ordering::Relaxed), 6);

        two.receive(reply, b"abc").unwrap();
        assert_eq!(two.finish().unwrap().indices(), &[0]);
        assert_eq!(second.store.data.get_ref(), b"abc");
        assert_eq!(budget.0.load(Ordering::Relaxed), 7);
        drop(first);
        assert_eq!(budget.0.load(Ordering::Relaxed), 8);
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
    fn stdio_delivers_the_requested_tail_and_full_chunk_to_one_checkpoint() {
        use crate::{chunk, sender::Sender};

        let mut data = vec![3; CHUNK_SIZE as usize];
        data.extend(b"tail");
        let layout = Layout::new(data.len() as u64).unwrap();
        let encoded = plan(&mut data.as_slice(), layout, None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut source = Cursor::new(&data);
        let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);
        let mut coordinator = receiver(&manifest);
        let mut batch = coordinator.batch(&manifest).unwrap();
        let tail = batch.request(ATTEMPT, 1).unwrap();
        let first = batch.request(ATTEMPT, 0).unwrap();
        let mut requests = Vec::new();
        let mut replies = Vec::new();
        for request in [tail, first] {
            chunk::request(&mut requests, request).unwrap();
        }
        let mut input = requests.as_slice();
        for _ in 0..2 {
            chunk::serve(&mut input, &mut replies, &mut sender).unwrap();
        }
        assert!(input.is_empty());
        let mut input = replies.as_slice();
        for request in [tail, first] {
            let bytes = chunk::read_reply(&mut input, request, layout).unwrap();
            batch.receive(request, &bytes).unwrap();
        }
        assert!(input.is_empty());
        assert!(batch.finish().unwrap().requests().eq([tail, first]));
        assert_eq!(coordinator.store.data.into_inner(), data);
    }

    #[test]
    fn assignments_are_bounded_and_never_reissued() {
        let layout = Layout::new(10 * u64::from(CHUNK_SIZE)).unwrap();
        let chunk = vec![3; CHUNK_SIZE as usize];
        let digests = [*blake3::hash(&chunk).as_bytes(); 10];
        let encoded = crate::manifest::encode(layout, &[0; 32], &digests).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        let mut batch = coordinator.batch(&manifest).unwrap();
        let first = batch.request(ATTEMPT, 0).unwrap();
        assert_eq!(first.number, 1);
        for index in 1..8 {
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

        // Receiving frees one slot even while the write awaits its checkpoint.
        batch.receive(first, &chunk).unwrap();
        assert!(matches!(batch.request(ATTEMPT, 0), Err(Error::Duplicate)));
        assert_eq!(batch.request(ATTEMPT, 8).unwrap().number, 9);
        assert!(matches!(batch.request(ATTEMPT, 9), Err(Error::Full)));

        let ack = batch.finish().unwrap();
        assert!(ack.requests().eq([first]));
        let mut next = coordinator.batch(&manifest).unwrap();
        assert!(matches!(next.request(ATTEMPT, 9), Err(Error::Full)));
        assert!(matches!(next.request(ATTEMPT, 0), Err(Error::Duplicate)));
    }

    #[test]
    fn replay_before_ack_aborts_pending_and_outstanding_work() {
        // Both chunks have identical bytes, so only the request distinguishes them.
        let layout = Layout::new(2 * u64::from(CHUNK_SIZE)).unwrap();
        let chunk = vec![3; CHUNK_SIZE as usize];
        let digests = [*blake3::hash(&chunk).as_bytes(); 2];
        let encoded = crate::manifest::encode(layout, &[0; 32], &digests).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        coordinator.store.write_budget = Some(chunk.len() + 1);
        let mut batch = coordinator.batch(&manifest).unwrap();
        let first = batch.request(ATTEMPT, 0).unwrap();
        let second = batch.request(ATTEMPT, 1).unwrap();
        batch.receive(first, &chunk).unwrap();
        let deadline = batch.deadline().unwrap();

        assert!(matches!(
            batch.receive(first, &chunk),
            Err(Error::Unsolicited)
        ));
        assert!(
            matches!(batch.flush_if_due(deadline, false), Err(e) if e.kind() == io::ErrorKind::BrokenPipe)
        );
        assert!(matches!(
            batch.receive(second, &chunk),
            Err(Error::Inactive)
        ));
        assert!(matches!(batch.finish(), Err(e) if e.kind() == io::ErrorKind::BrokenPipe));
        assert_eq!(coordinator.store.write_budget, Some(1));
        assert!(coordinator.store.logged.is_empty());
        assert!(coordinator.bitmap().missing().eq([0, 1]));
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
    fn partial_stage_write_aborts_even_with_a_pending_chunk() {
        let split = CHUNK_SIZE as usize;
        let data = vec![b'a'; split + 1];
        let encoded = plan(
            &mut data.as_slice(),
            Layout::new(data.len() as u64).unwrap(),
            None,
        )
        .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        // Allow the one-byte tail and just one byte of the first chunk.
        coordinator.store.write_budget = Some(2);
        let mut batch = coordinator.batch(&manifest).unwrap();
        let tail = batch.request(ATTEMPT, 1).unwrap();
        let first = batch.request(ATTEMPT, 0).unwrap();
        batch.receive(tail, &data[split..]).unwrap();
        let deadline = batch.deadline().unwrap();
        assert!(matches!(
            batch.receive(first, &data[..split]),
            Err(Error::Io(e)) if e.raw_os_error() == Some(1234)
        ));
        assert!(
            matches!(batch.flush_if_due(deadline, false), Err(e) if e.kind() == io::ErrorKind::BrokenPipe)
        );
        assert!(matches!(batch.finish(), Err(e) if e.kind() == io::ErrorKind::BrokenPipe));
        let staged = coordinator.store.data.get_ref();
        assert_eq!(&staged[..3], b"ald");
        assert_eq!(&staged[split..], &data[split..]);
        assert!(coordinator.store.logged.is_empty());
        assert!(coordinator.bitmap().missing().eq([0, 1]));
        assert!(matches!(coordinator.batch(&manifest), Err(Error::Inactive)));
    }

    #[test]
    fn restart_after_partial_write_retries_only_the_unlogged_chunk() {
        check_partial_write_restart(false);
    }

    #[test]
    fn restart_retries_both_damaged_tail_and_matching_unlogged_chunk() {
        check_partial_write_restart(true);
    }

    fn check_partial_write_restart(damage_tail: bool) {
        let split = CHUNK_SIZE as usize;
        let mut data = vec![0; split + 1];
        data[..3].copy_from_slice(b"abc");
        data[split] = 9;
        let encoded = plan(
            &mut data.as_slice(),
            Layout::new(data.len() as u64).unwrap(),
            None,
        )
        .unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        // The tail extends the stage with zeros. A three-byte prefix then
        // makes the entire first chunk match even though its write fails.
        coordinator.store.write_budget = Some(4);
        let mut batch = coordinator.batch(&manifest).unwrap();
        let tail = batch.request(ATTEMPT, 1).unwrap();
        batch.receive(tail, &data[split..]).unwrap();
        let ack = batch.finish().unwrap();
        assert!(ack.requests().eq([tail]));

        let mut batch = coordinator.batch(&manifest).unwrap();
        let first = batch.request(ATTEMPT, 0).unwrap();
        assert!(matches!(
            batch.receive(first, &data[..split]),
            Err(Error::Io(e)) if e.raw_os_error() == Some(1234)
        ));
        assert!(matches!(batch.finish(), Err(e) if e.kind() == io::ErrorKind::BrokenPipe));
        let mut store = coordinator.store;
        assert_eq!(store.data.get_ref(), &data);
        assert_eq!(store.logged, [1]);

        if damage_tail {
            store.data.get_mut()[split] ^= 1;
        }
        let saved = binding(&manifest);
        let mut corrected = None;
        let map = recover(
            &saved,
            &saved,
            &manifest,
            &mut store.data,
            &store.logged,
            |indices| {
                corrected = Some(indices.collect::<Vec<_>>());
                Ok(())
            },
        )
        .unwrap();
        store.logged = corrected.expect("recovery must persist even an empty checkpoint");
        assert_eq!(store.logged, if damage_tail { vec![] } else { vec![1] });
        store.write_budget = None;
        let retry = Attempt {
            nonce: ATTEMPT.nonce + 1,
            ..ATTEMPT
        };
        let mut resumed = Coordinator::new(store, map, ack.generation() + 1, retry.nonce);
        let missing: &[u32] = if damage_tail { &[0, 1] } else { &[0] };
        assert!(resumed.bitmap().missing().eq(missing.iter().copied()));
        let mut batch = resumed.batch(&manifest).unwrap();
        let tail = if damage_tail {
            let tail = batch.request(retry, 1).unwrap();
            batch.receive(tail, &data[split..]).unwrap();
            Some(tail)
        } else {
            assert!(matches!(batch.request(retry, 1), Err(Error::Duplicate)));
            None
        };
        let first = batch.request(retry, 0).unwrap();
        batch.receive(first, &data[..split]).unwrap();
        let retry_ack = batch.finish().unwrap();
        assert_eq!(retry_ack.generation(), ack.generation() + 2);
        assert!(retry_ack.requests().eq(tail.into_iter().chain([first])));
        assert_eq!(resumed.store.logged, [1, 0]);
        assert_eq!(resumed.store.data.get_ref(), &data);
        assert!(resumed.bitmap().missing().next().is_none());
    }

    #[test]
    fn bad_tail_digest_prevents_ack_of_a_pending_chunk() {
        let split = CHUNK_SIZE as usize;
        let data = vec![b'a'; split + 1];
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
        let tail = batch.request(ATTEMPT, 1).unwrap();
        batch.receive(first, &data[..split]).unwrap();
        let deadline = batch.deadline().unwrap();

        assert!(matches!(batch.receive(tail, b"x"), Err(Error::Digest)));
        assert!(
            matches!(batch.flush_if_due(deadline, false), Err(e) if e.kind() == io::ErrorKind::BrokenPipe)
        );
        assert!(matches!(batch.finish(), Err(e) if e.kind() == io::ErrorKind::BrokenPipe));
        assert!(coordinator.store.data.get_ref().as_slice() == &data[..split]);
        assert!(coordinator.store.logged.is_empty());
        assert!(coordinator.bitmap().missing().eq([0, 1]));
        assert!(matches!(coordinator.batch(&manifest), Err(Error::Inactive)));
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
        // Simulate elapsed time without depending on the system clock resolution.
        let original = batch.deadline().unwrap() - Duration::from_millis(500);
        batch.deadline = Some(original);
        batch.receive(first, &data).unwrap();
        assert_eq!(batch.deadline(), Some(original));
        assert!(
            batch
                .flush_if_due(original - Duration::from_nanos(1), false)
                .unwrap()
                .is_none()
        );
        let ack = batch.flush_if_due(original, false).unwrap().unwrap();
        assert!(ack.requests().eq([second, first]));
        assert_eq!(ack.indices(), &[1, 0]);
        assert_eq!(batch.deadline(), None);
        drop(batch);
        assert_eq!(coordinator.store.logged, [1, 0]);
    }

    #[test]
    fn timed_checkpoint_rearms_for_the_next_write_in_the_same_batch() {
        let split = CHUNK_SIZE as usize;
        let data = vec![3; split + 1];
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
        batch.receive(first, &data[..split]).unwrap();

        // Expire the first timer without sleeping or relying on clock resolution.
        let expired = Instant::now();
        batch.deadline = Some(expired);
        let ack = batch.flush_if_due(expired, false).unwrap().unwrap();
        assert!(ack.requests().eq([first]));
        assert_eq!(ack.generation(), 1);

        let before = Instant::now();
        batch.receive(last, &data[split..]).unwrap();
        let next = batch.deadline().unwrap();
        assert!(next >= before + Duration::from_secs(1));
        assert!(next <= Instant::now() + Duration::from_secs(1));
        assert!(batch.flush_if_due(expired, false).unwrap().is_none());
        let ack = batch.flush_if_due(next, false).unwrap().unwrap();
        assert!(ack.requests().eq([last]));
        assert_eq!(ack.generation(), 2);
        assert_eq!(batch.deadline(), None);
    }

    #[test]
    fn stalled_input_still_checkpoints_the_completed_range() {
        let encoded = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        let mut batch = coordinator.batch(&manifest).unwrap();
        let request = batch.request(ATTEMPT, 0).unwrap();
        assert!(batch.deadline().is_none());
        let before = Instant::now();
        batch.receive(request, b"abc").unwrap();
        let deadline = batch.deadline().unwrap();
        assert!(deadline >= before + Duration::from_secs(1));
        assert!(deadline <= Instant::now() + Duration::from_secs(1));
        assert!(
            batch
                .flush_if_due(deadline - Duration::from_nanos(1), false)
                .unwrap()
                .is_none()
        );
        let ack = batch.flush_if_due(deadline, false).unwrap().unwrap();
        assert!(ack.requests().eq([request]));
        assert_eq!(batch.deadline(), None);
        assert!(batch.flush_if_due(deadline, true).unwrap().is_none());
    }

    #[test]
    fn outstanding_requests_reserve_batch_capacity_until_checkpoint() {
        let layout = Layout::new(17 * u64::from(CHUNK_SIZE)).unwrap();
        let chunk = vec![3; CHUNK_SIZE as usize];
        let digests = [*blake3::hash(&chunk).as_bytes(); 17];
        let encoded = crate::manifest::encode(layout, &[0; 32], &digests).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);

        // Model fifteen completed writes without allocating a 60 MiB stage.
        coordinator.requests.last = 15;
        let mut batch = coordinator.batch(&manifest).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        batch.deadline = Some(deadline);
        batch.pending.extend((1..16).map(|i| (u64::from(i), i)));
        let outstanding = batch.request(ATTEMPT, 0).unwrap();
        assert_eq!(outstanding.number, 16);
        assert!(matches!(batch.request(ATTEMPT, 16), Err(Error::Full)));

        let ack = batch.flush_if_due(deadline, false).unwrap().unwrap();
        assert!(ack.indices().iter().copied().eq(1..16));
        assert_eq!(batch.request(ATTEMPT, 16).unwrap().number, 17);
        batch.receive(outstanding, &chunk).unwrap();
        assert!(batch.finish().unwrap().requests().eq([outstanding]));
        assert!(coordinator.bitmap().missing().eq([16]));
    }

    #[test]
    fn full_batch_syncs_before_the_timer() {
        let layout = Layout::new(64 * 1024 * 1024).unwrap();
        let encoded = crate::manifest::encode(layout, &[0; 32], &[[0; 32]; 16]).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut coordinator = receiver(&manifest);
        let mut batch = coordinator.batch(&manifest).unwrap();
        // Model completed writes without allocating a 64 MiB stage.
        let now = Instant::now();
        batch.deadline = Some(now + Duration::from_secs(1));
        batch.pending.extend((0..15).map(|i| (u64::from(i) + 1, i)));
        assert!(batch.flush_if_due(now, false).unwrap().is_none());
        batch.pending.push((16, 15));
        let ack = batch.flush_if_due(now, false).unwrap().unwrap();
        assert!(ack.indices().iter().copied().eq(0..16));
        assert!(batch.flush_if_due(now, true).unwrap().is_none());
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
        let deadline = batch.deadline().unwrap();
        let ack = batch.flush_if_due(deadline, false).unwrap().unwrap();
        drop(batch);
        assert!(ack.requests().eq([last]));
        assert_eq!(ack.indices(), &[1]);
        assert_eq!(coordinator.store.data.get_ref()[CHUNK_SIZE as usize], 9);
        assert_eq!(&coordinator.store.data.get_ref()[..3], b"old");
        assert!(coordinator.bitmap().missing().eq([0]));
        let mut batch = coordinator.batch(&manifest).unwrap();
        assert!(matches!(batch.request(ATTEMPT, 1), Err(Error::Duplicate)));
        batch.receive(first, &data[..CHUNK_SIZE as usize]).unwrap();
        let early = batch.deadline().unwrap() - Duration::from_millis(500);
        let ack = batch.flush_if_due(early, true).unwrap().unwrap();
        drop(batch);
        assert!(ack.requests().eq([first]));
        assert_eq!(ack.indices(), &[0]);
        let mut batch = coordinator.batch(&manifest).unwrap();
        assert!(matches!(batch.receive(last, &[9]), Err(Error::Unsolicited)));
    }
}
