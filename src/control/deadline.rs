//! Deadlines for the agent's stdio. The agent inherits synchronous pipes,
//! so a read or write that blocks cannot time out where it runs. One helper
//! thread per pipe performs each operation and the caller waits for it
//! until the deadline. A helper can stay blocked after a timeout, so its
//! pipe is abandoned and every later operation on it fails. The helper ends
//! when the process exits.
//!
//! The stages and their limits are the initiator's. The agent names each
//! stage itself. The greeting stage ends with the first frame and the
//! response stage with the request. Each has one deadline. In the transfer
//! stage every read and write gets the limit again.
//!
//! The wait for DONE differs. The receiver reads the whole file back before
//! it answers and sends nothing meanwhile, so nothing can renew the deadline
//! the way the agent's progress records renew the initiator's. That wait
//! gets the transfer limit plus one second for each chunk of the file.
//!
//! The sender of a resumed push is silent in the same way. After STAG 4 it
//! plans its source again, which reads the whole file, before it sends
//! anything. That wait gets the same limit and ends with the sender's
//! next bytes.
//!
//! So is the Windows receiver of a resumed pull. After manifest 2 it
//! rehashes the chunks that its stage holds before it requests one. The
//! agent cannot tell a resumed pull from a new one, so the first request of
//! every pull gets that wait.

use crate::{layout::Layout, ssh::Stage};
use std::{
    cell::{Cell, RefCell},
    io::{self, Read, Write},
    rc::Rc,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// One operation moves at most this much, so a peer that drains a large
/// write slowly still renews the transfer deadline.
const STEP: usize = 64 * 1024;

/// Added for each chunk to a wait in which the peer reads the whole file.
const PER_CHUNK: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
enum Wait {
    /// One deadline for every operation of the stage.
    Stage(Stage, Instant),
    /// The transfer stage. Each operation gets the limit when it starts.
    Call,
    /// One deadline for DONE.
    Completion(Instant),
    /// One deadline for the peer's next bytes.
    NextBytes(Instant),
}

#[derive(Clone)]
pub(super) struct AgentClock {
    wait: Rc<Cell<Wait>>,
    limit: Rc<dyn Fn(Stage) -> Duration>,
    per_chunk: Duration,
}

impl AgentClock {
    /// Start the greeting stage. Call when the agent starts.
    pub(super) fn start() -> Self {
        Self::with(Stage::limit, PER_CHUNK)
    }

    fn with(limit: impl Fn(Stage) -> Duration + 'static, per_chunk: Duration) -> Self {
        let clock = Self {
            wait: Rc::new(Cell::new(Wait::Call)),
            limit: Rc::new(limit),
            per_chunk,
        };
        clock.begin(Stage::Greeting);
        clock
    }

    /// The initiator's limits, except that `stage` lasts only `limit` and
    /// no wait gets time for the peer to read the file.
    #[cfg(test)]
    pub(super) fn short(stage: Stage, limit: Duration) -> Self {
        let limits = move |other: Stage| if other == stage { limit } else { other.limit() };
        Self::with(limits, Duration::ZERO)
    }

    #[cfg(test)]
    pub(super) fn with_per_chunk(mut self, per_chunk: Duration) -> Self {
        self.per_chunk = per_chunk;
        self
    }

    pub(super) fn begin(&self, stage: Stage) {
        self.wait.set(match stage {
            Stage::Transfer => Wait::Call,
            _ => Wait::Stage(stage, Instant::now() + (self.limit)(stage)),
        });
    }

    /// Call once CONF is sent, when only DONE is left to read.
    pub(super) fn await_completion(&self, layout: Layout) {
        self.wait.set(Wait::Completion(self.whole_file(layout)));
    }

    /// Call once STAG 4 is sent, when the sender plans its source again
    /// before it sends anything.
    pub(super) fn await_source(&self, layout: Layout) {
        self.wait.set(Wait::NextBytes(self.whole_file(layout)));
    }

    /// Call once the manifest of a pull is sent.
    pub(super) fn await_first_request(&self, layout: Layout) {
        self.wait.set(Wait::NextBytes(self.whole_file(layout)));
    }

    /// The deadline of a wait that starts now and lasts while the peer
    /// reads the whole file.
    fn whole_file(&self, layout: Layout) -> Instant {
        Instant::now() + (self.limit)(Stage::Transfer) + self.per_chunk * layout.count()
    }

    fn received(&self) {
        if let Wait::NextBytes(_) = self.wait.get() {
            self.wait.set(Wait::Call);
        }
    }

    /// The deadline of an operation that starts now and the stage that
    /// names its timeout.
    fn next(&self) -> (Option<Stage>, Instant) {
        match self.wait.get() {
            Wait::Stage(stage, deadline) => (Some(stage), deadline),
            Wait::Call => {
                let stage = Stage::Transfer;
                (Some(stage), Instant::now() + (self.limit)(stage))
            }
            Wait::Completion(deadline) | Wait::NextBytes(deadline) => (None, deadline),
        }
    }

    /// Move each pipe to its helper thread and time it with this clock.
    pub(super) fn open(
        &self,
        input: impl Read + Send + 'static,
        output: impl Write + Send + 'static,
    ) -> io::Result<(Input, Output)> {
        let mut input = input;
        let mut output = output;
        let reader = Helper::spawn("agent stdin", move |buffer| input.read(buffer))?;
        let writer = Helper::spawn("agent stdout", move |buffer| output.write(buffer))?;
        let writer = Rc::new(RefCell::new(writer));
        Ok((Input(reader, self.clone()), Output(writer, self.clone())))
    }
}

fn label(stage: Option<Stage>, error: io::Error) -> io::Error {
    match stage {
        Some(stage) if error.kind() == io::ErrorKind::TimedOut => stage.timeout(),
        _ => error,
    }
}

pub(super) struct Input(Helper, AgentClock);

impl Read for Input {
    /// Read no more than the caller asked for, so later bytes stay in the pipe.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (stage, deadline) = self.1.next();
        let len = buf.len().min(STEP);
        let (bytes, read) = self
            .0
            .run(len, |_| {}, deadline)
            .map_err(|error| label(stage, error))?;
        buf[..read].copy_from_slice(&bytes[..read]);
        if read != 0 {
            self.1.received();
        }
        Ok(read)
    }
}

/// Clones write to the same pipe, one whole call at a time.
#[derive(Clone)]
pub(super) struct Output(Rc<RefCell<Helper>>, AgentClock);

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (stage, deadline) = self.1.next();
        let len = buf.len().min(STEP);
        self.0
            .borrow_mut()
            .run(len, |bytes| bytes.copy_from_slice(&buf[..len]), deadline)
            .map(|(_, written)| written)
            .map_err(|error| label(stage, error))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A thread that owns one pipe and performs one operation at a time.
struct Helper {
    jobs: mpsc::Sender<Vec<u8>>,
    outcomes: mpsc::Receiver<(Vec<u8>, io::Result<usize>)>,
    /// Travels to the helper and back. None after a timeout, while the
    /// helper may still use it.
    buffer: Option<Vec<u8>>,
}

impl Helper {
    fn spawn(
        name: &str,
        mut operate: impl FnMut(&mut [u8]) -> io::Result<usize> + Send + 'static,
    ) -> io::Result<Self> {
        let (jobs, queue) = mpsc::channel::<Vec<u8>>();
        let (done, outcomes) = mpsc::channel();
        thread::Builder::new().name(name.into()).spawn(move || {
            for mut buffer in queue {
                let result = operate(&mut buffer);
                if done.send((buffer, result)).is_err() {
                    break;
                }
            }
        })?;
        Ok(Self {
            jobs,
            outcomes,
            buffer: Some(Vec::new()),
        })
    }

    /// Run one operation on `len` bytes prepared by `fill`. Return the
    /// buffer and the count if the helper finishes by the deadline. A
    /// deadline that has already passed prevents the operation.
    fn run(
        &mut self,
        len: usize,
        fill: impl FnOnce(&mut [u8]),
        deadline: Instant,
    ) -> io::Result<(&[u8], usize)> {
        let timed_out = || io::Error::from(io::ErrorKind::TimedOut);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out());
        }
        let mut buffer = self.buffer.take().ok_or_else(timed_out)?;
        buffer.resize(len, 0);
        fill(&mut buffer);
        let stopped = || io::Error::from(io::ErrorKind::BrokenPipe);
        self.jobs.send(buffer).map_err(|_| stopped())?;
        match self.outcomes.recv_timeout(remaining) {
            Ok((buffer, result)) => {
                let buffer = self.buffer.insert(buffer);
                result.map(|count| (&buffer[..], count))
            }
            Err(mpsc::RecvTimeoutError::Timeout) => Err(timed_out()),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(stopped()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{CHUNK_SIZE, MAX_SIZE};
    use std::io::ErrorKind;

    const WATCHDOG: Duration = Duration::from_secs(10);

    /// How long a shortened stage lasts. Only the stalled operation runs in
    /// it, so a slow machine cannot end it early.
    const SOON: Duration = Duration::from_millis(50);

    #[test]
    fn stages_keep_one_deadline_and_transfer_renews_it_for_each_operation() {
        let before = Instant::now();
        let clock = AgentClock::start();
        for stage in [Stage::Greeting, Stage::Response] {
            if stage == Stage::Response {
                clock.begin(stage);
            }
            let (label, deadline) = clock.next();
            assert_eq!(label, Some(stage));
            assert!(deadline >= before + Duration::from_secs(30));
            assert!(deadline <= Instant::now() + Duration::from_secs(30));
            thread::sleep(Duration::from_millis(2));
            assert_eq!(clock.next().1, deadline);
        }

        clock.begin(Stage::Transfer);
        let (label, first) = clock.next();
        assert_eq!(label, Some(Stage::Transfer));
        assert!(first >= before + Duration::from_secs(120));
        thread::sleep(Duration::from_millis(2));
        let (_, second) = clock.next();
        assert!(second > first);
        assert!(second <= Instant::now() + Duration::from_secs(120));
    }

    #[test]
    fn the_wait_for_done_adds_a_second_per_chunk_and_is_not_renewed() {
        let clock = AgentClock::start();
        clock.begin(Stage::Transfer);
        for (size, seconds) in [
            (0, 120),
            (1, 121),
            (u64::from(CHUNK_SIZE), 121),
            (u64::from(CHUNK_SIZE) + 1, 122),
            (MAX_SIZE, 120 + 262_144),
        ] {
            let before = Instant::now();
            clock.await_completion(Layout::new(size).unwrap());
            let (label, deadline) = clock.next();
            assert_eq!(label, None);
            assert!(deadline >= before + Duration::from_secs(seconds));
            assert!(deadline <= Instant::now() + Duration::from_secs(seconds));
            thread::sleep(Duration::from_millis(2));
            assert_eq!(clock.next().1, deadline);
        }
        clock.begin(Stage::Transfer);
        assert_eq!(clock.next().0, Some(Stage::Transfer));
    }

    /// Run `agent` on its own thread and fail if it is still waiting for
    /// the peer when the watchdog ends.
    fn within_watchdog<T: Send + 'static>(agent: impl FnOnce() -> T + Send + 'static) -> T {
        let (send, recv) = mpsc::channel();
        thread::spawn(move || send.send(agent()));
        recv.recv_timeout(WATCHDOG)
            .expect("the agent did not give up on a stalled peer")
    }

    #[test]
    fn a_silent_peer_ends_each_stage_at_its_deadline() -> io::Result<()> {
        for (stage, message) in [
            (Stage::Greeting, "SSH greeting timeout after 30s"),
            (Stage::Response, "response or progress timeout after 30s"),
            (Stage::Transfer, "transfer progress timeout after 120s"),
        ] {
            // The peer keeps both pipes open and sends nothing.
            let (agent_input, peer_output) = io::pipe()?;
            let (peer_input, agent_output) = io::pipe()?;
            let started = Instant::now();
            let error = within_watchdog(move || {
                let clock = AgentClock::short(stage, SOON);
                let (mut input, _output) = clock.open(agent_input, agent_output).unwrap();
                clock.begin(stage);
                let error = input.read(&mut [0]).unwrap_err();
                // The pipe is abandoned, so the agent cannot wait on it again.
                let later = input.read(&mut [0]).unwrap_err();
                assert_eq!(later.kind(), ErrorKind::TimedOut);
                error
            });
            assert_eq!(error.kind(), ErrorKind::TimedOut, "{stage:?}");
            assert_eq!(error.to_string(), message);
            assert!(started.elapsed() >= SOON, "{stage:?}");
            drop((peer_output, peer_input));
        }
        Ok(())
    }

    #[test]
    fn a_peer_that_stops_reading_ends_a_write_at_its_deadline() -> io::Result<()> {
        let (agent_input, peer_output) = io::pipe()?;
        let (peer_input, agent_output) = io::pipe()?;
        let error = within_watchdog(move || {
            let clock = AgentClock::short(Stage::Transfer, SOON);
            let (_input, mut output) = clock.open(agent_input, agent_output).unwrap();
            let mut clone = output.clone();
            clock.begin(Stage::Transfer);
            // The peer never reads, so the pipe fills and a write blocks.
            let bytes = vec![7; 4 * STEP];
            let error = loop {
                match output.write(&bytes) {
                    Ok(written) => assert!(written != 0 && written <= STEP),
                    Err(error) => break error,
                }
            };
            // The pipe is abandoned for a clone of the output too.
            assert_eq!(clone.write(b"w").unwrap_err().kind(), ErrorKind::TimedOut);
            error
        });
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "transfer progress timeout after 120s");
        drop((peer_output, peer_input));
        Ok(())
    }

    #[test]
    fn the_wait_for_done_ends_at_its_own_deadline() -> io::Result<()> {
        let (agent_input, peer_output) = io::pipe()?;
        let (peer_input, agent_output) = io::pipe()?;
        let started = Instant::now();
        let error = within_watchdog(move || {
            let clock = AgentClock::short(Stage::Transfer, SOON);
            let (mut input, _output) = clock.open(agent_input, agent_output).unwrap();
            clock.begin(Stage::Transfer);
            clock.await_completion(Layout::new(1).unwrap());
            input.read(&mut [0]).unwrap_err()
        });
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        // No stage names this timeout. The limit depends on the file.
        assert!(error.get_ref().is_none(), "{error}");
        assert!(started.elapsed() >= SOON);
        drop((peer_output, peer_input));
        Ok(())
    }

    #[test]
    fn the_wait_for_the_source_outlasts_the_transfer_limit_until_the_sender_sends() -> io::Result<()>
    {
        outlasts_the_transfer_limit_until_the_peer_sends(AgentClock::await_source)
    }

    #[test]
    fn the_wait_for_the_first_request_outlasts_the_transfer_limit_until_the_receiver_sends()
    -> io::Result<()> {
        outlasts_the_transfer_limit_until_the_peer_sends(AgentClock::await_first_request)
    }

    fn outlasts_the_transfer_limit_until_the_peer_sends(
        begin: fn(&AgentClock, Layout),
    ) -> io::Result<()> {
        let (agent_input, mut peer_output) = io::pipe()?;
        let (mut peer_input, agent_output) = io::pipe()?;
        let clock = AgentClock::short(Stage::Transfer, SOON).with_per_chunk(WATCHDOG);
        let (mut input, mut output) = clock.open(agent_input, agent_output)?;
        clock.begin(Stage::Transfer);

        let before = Instant::now();
        begin(&clock, Layout::new(u64::from(CHUNK_SIZE) + 1).unwrap());
        let (label, deadline) = clock.next();
        assert_eq!(label, None);
        assert!(deadline >= before + SOON + 2 * WATCHDOG);
        assert!(deadline <= Instant::now() + SOON + 2 * WATCHDOG);

        // What the agent writes does not end the wait.
        output.write_all(b"request")?;
        let mut request = [0; 7];
        peer_input.read_exact(&mut request)?;
        assert_eq!(clock.next(), (None, deadline));

        // The peer reads for longer than the transfer limit, then sends.
        let peer = thread::spawn(move || {
            thread::sleep(3 * SOON);
            peer_output.write_all(b"a").map(|()| peer_output)
        });
        let mut byte = [0];
        input.read_exact(&mut byte)?;
        assert!(before.elapsed() >= 3 * SOON);

        // Its first byte ends the wait. Each operation then gets the limit,
        // so a peer that stops now is caught.
        assert_eq!(clock.next().0, Some(Stage::Transfer));
        let error = input.read(&mut byte).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "transfer progress timeout after 120s");
        drop(peer.join().unwrap()?);
        Ok(())
    }

    #[test]
    fn an_expired_stage_leaves_ready_pipes_untouched() -> io::Result<()> {
        let (agent_input, mut peer_output) = io::pipe()?;
        let (mut peer_input, agent_output) = io::pipe()?;
        peer_output.write_all(b"x")?;
        let expired = AgentClock::with(|_| Duration::ZERO, Duration::ZERO);
        let (mut input, mut output) = expired.open(agent_input, agent_output)?;
        for stage in [Stage::Greeting, Stage::Response, Stage::Transfer] {
            expired.begin(stage);
            assert_eq!(
                input.read(&mut [0]).unwrap_err().kind(),
                ErrorKind::TimedOut
            );
            assert_eq!(output.write(b"y").unwrap_err().kind(), ErrorKind::TimedOut);
        }
        expired.await_completion(Layout::new(1).unwrap());
        assert_eq!(
            input.read(&mut [0]).unwrap_err().kind(),
            ErrorKind::TimedOut
        );

        // Nothing reached a helper. The same pipes work under a live clock.
        let live = AgentClock::start();
        live.begin(Stage::Transfer);
        (input.1, output.1) = (live.clone(), live);
        let mut byte = [0];
        assert_eq!(input.read(&mut byte)?, 1);
        assert_eq!(byte, *b"x");
        output.write_all(b"z")?;
        drop(output);
        let mut sent = Vec::new();
        peer_input.read_to_end(&mut sent)?;
        assert_eq!(sent, b"z");
        Ok(())
    }

    #[test]
    fn both_directions_preserve_every_byte_and_read_only_what_was_asked() -> io::Result<()> {
        let (agent_input, mut peer_output) = io::pipe()?;
        let (mut peer_input, agent_output) = io::pipe()?;
        let bytes: Vec<u8> = (0..3 * STEP + 5).map(|i| (i % 251) as u8).collect();
        let expected = bytes.clone();
        let peer = thread::spawn(move || -> io::Result<Vec<u8>> {
            peer_output.write_all(&expected)?;
            peer_output.write_all(b"later")?;
            drop(peer_output);
            let mut received = Vec::new();
            peer_input.read_to_end(&mut received)?;
            Ok(received)
        });

        let clock = AgentClock::start();
        let (mut input, mut output) = clock.open(agent_input, agent_output)?;
        clock.begin(Stage::Transfer);
        assert_eq!(input.read(&mut [])?, 0);
        assert_eq!(output.write(&[])?, 0);
        let mut received = vec![0; bytes.len()];
        input.read_exact(&mut received[..1])?;
        input.read_exact(&mut received[1..])?;
        assert_eq!(received, bytes);
        let mut later = [0; 5];
        input.read_exact(&mut later)?;
        assert_eq!(later, *b"later");
        assert_eq!(input.read(&mut [0])?, 0);

        let mut clone = output.clone();
        output.write_all(&bytes)?;
        clone.write_all(b"clone")?;
        output.write_all(b"output")?;
        output.flush()?;
        drop((output, clone));
        assert_eq!(
            peer.join().unwrap()?,
            [&bytes[..], b"clone", b"output"].concat()
        );
        Ok(())
    }
}
