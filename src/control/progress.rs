//! Optional SSH record layer. After exact feature agreement the ordinary
//! control exchange runs inside it. Only the agent's output is multiplexed.
//! A nonzero u32 BE length prefixes data. Zero introduces the 40-byte
//! request identity and cumulative u64 BE work count, never a heartbeat.
use super::*;
use std::cell::RefCell;
use std::time::{Duration, Instant};

const PULL_RECORDS: &[u8; 6] = b"XFER\x01\x13";
const PUSH_RECORDS: &[u8; 6] = b"XFER\x02\x15";
const HASH_PUSH_RECORDS: &[u8; 6] = b"XFER\x02\x35";
const LIMIT: usize = 4 * 1024 * 1024;

pub enum Transfer {
    Pull,
    Push,
    HashPush,
}

impl Transfer {
    pub fn push(expected: Option<Digest>) -> Self {
        if expected.is_some() {
            Self::HashPush
        } else {
            Self::Push
        }
    }

    fn hellos(&self) -> (&'static [u8; 6], &'static [u8; 6]) {
        match self {
            Self::Pull => (PULL_RECORDS, PULL_HELLO),
            Self::Push => (PUSH_RECORDS, PUSH_HELLO),
            Self::HashPush => (HASH_PUSH_RECORDS, HASH_PUSH_HELLO),
        }
    }

    pub(super) fn offered(hello: &[u8]) -> Option<Self> {
        [Self::Pull, Self::Push, Self::HashPush]
            .into_iter()
            .find(|transfer| transfer.hellos().0 == hello)
    }
}

pub fn start(input: &mut impl Read, output: &mut impl Write, transfer: Transfer) -> io::Result<()> {
    let (feature, _) = transfer.hellos();
    write_frame(output, feature)?;
    check_hello(&read_frame(input)?, feature)
}

fn accept<W: Write>(
    input: &mut impl Read,
    mut output: W,
    transfer: Transfer,
) -> io::Result<(Records<W>, &'static [u8; 6])> {
    let (outer, inner) = transfer.hellos();
    write_frame(&mut output, outer)?;
    let mut records = Records(output);
    check_hello(&read_frame(input)?, inner)?;
    write_frame(&mut records, inner)?;
    Ok((records, inner))
}

struct Records<W>(W);
impl<W: Write> Write for Records<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = data.len().min(LIMIT);
        if n != 0 {
            self.0.write_all(&(n as u32).to_be_bytes())?;
            self.0.write_all(&data[..n])?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

struct Meter {
    attempt: Attempt,
    total: u64,
    last: Option<Instant>,
}

impl Meter {
    fn worked(
        &mut self,
        bytes: u64,
        out: &mut impl Write,
        now: impl Fn() -> Instant,
    ) -> io::Result<()> {
        self.total += bytes;
        if bytes != 0
            && self
                .last
                .is_none_or(|t| now() - t >= Duration::from_secs(10))
        {
            let mut frame = identity(self.attempt);
            frame.extend(self.total.to_be_bytes());
            out.write_all(&[0; 4])?;
            out.write_all(&frame)?;
            out.flush()?;
            self.last = Some(now());
        }
        Ok(())
    }
}

// One synchronous CLI agent serves exactly one request on this thread.
// Never install a meter for library streams or legacy clients.
#[cfg(target_os = "linux")]
thread_local! {static METER:RefCell<Option<Meter>>=const {RefCell::new(None)};}

#[cfg(target_os = "linux")]
pub(crate) fn worked(bytes: u64) -> io::Result<()> {
    METER.with_borrow_mut(|slot| match slot {
        Some(meter) => meter.worked(bytes, &mut io::stdout(), Instant::now),
        None => Ok(()),
    })
}

#[cfg(windows)]
thread_local! {static METER:RefCell<Option<(Meter,deadline::Output)>>=const {RefCell::new(None)};}

#[cfg(windows)]
pub(crate) fn worked(bytes: u64) -> io::Result<()> {
    METER.with_borrow_mut(|slot| match slot {
        Some((meter, output)) => meter.worked(bytes, output, Instant::now),
        None => Ok(()),
    })
}

#[cfg(target_os = "linux")]
pub fn serve_cli() -> Result<(), AgentError> {
    let mut input = io::stdin().lock();
    let output = io::stdout().lock();
    let hello = read_frame(&mut input)?;
    let Some(transfer) = Transfer::offered(&hello) else {
        return serve_hello(input, output, open_account_directory, &hello);
    };
    let (mut records, inner) = accept(&mut input, output, transfer)?;
    let body = read_frame(&mut input)?;
    let Some((request, direction)) = negotiate_request(&body, inner, &mut records)? else {
        return Ok(());
    };
    METER.set(Some(Meter {
        attempt: request.attempt,
        total: 0,
        last: None,
    }));
    let result = serve_request(input, records, open_account_directory, direction, request);
    METER.set(None);
    result
}

/// Every read and write of the agent's stdio has a deadline, so a peer
/// that stops cannot keep the agent waiting.
#[cfg(windows)]
pub fn serve_cli() -> Result<(), AgentError> {
    let clock = deadline::AgentClock::start();
    let (input, output) = crate::windows_pipe::agent_stdio()?;
    windows::serve_pipes(input, output, windows::open_profile, &clock)
}

/// The response stage ends when the request has been read. The transfer
/// stage then covers planning records, the reply, the manifest and chunks
/// of a pull, except that the first request of a pull gets its own wait.
/// After the CONF of a pull only the wait for DONE remains. A
/// push stays in the transfer stage, except that a resumed push waits for
/// its source after STAG 4.
///
/// `work` must be a clone of the timed output behind `output`. Only a push
/// uses it, for the work records of the bytes it rehashes or reads back.
#[cfg(windows)]
pub(super) fn serve_transfer(
    mut input: impl Read,
    output: impl Write,
    open: impl FnOnce() -> windows::OpenProfile,
    transfer: Transfer,
    clock: &deadline::AgentClock,
    work: Option<deadline::Output>,
) -> Result<(), AgentError> {
    use crate::sender::{Sent, windows::RootedSource};
    use crate::ssh::Stage;
    use crate::windows_volume::{AgentDirectoryError, ProfileError};
    use std::os::windows::io::AsHandle;

    let (mut records, inner) = accept(&mut input, output, transfer)?;
    let body = read_frame(&mut input)?;
    clock.begin(Stage::Transfer);
    let Some((request, direction)) = negotiate_request(&body, inner, &mut records)? else {
        return Ok(());
    };
    let attempt = request.attempt;
    let (account, chain) = match open() {
        Ok(profile) => profile,
        Err(error) => {
            if matches!(error, ProfileError::MissingAgentDirectory) {
                write_frame(&mut records, &reply(attempt, NO_ACCOUNT))?;
            }
            return Err(AgentError::Prepare(error.into()));
        }
    };
    let unusable = |error: AgentDirectoryError, records: &mut Records<_>| {
        if matches!(error, AgentDirectoryError::RootAcl(_)) {
            write_frame(records, &reply(attempt, INVALID_ROOT))?;
        }
        Err(AgentError::Prepare(error.into()))
    };
    if direction == Direction::Push {
        let root = match chain.open_push_root(&account) {
            Ok(Some(root)) => root,
            Ok(None) => return Err(AgentError::Denied),
            Err(error) => return unusable(error, &mut records),
        };
        let destination = match root.destination(request.name) {
            Ok(destination) => destination,
            Err(error) => {
                if error.kind() == ErrorKind::NotFound {
                    write_frame(&mut records, &reply(attempt, NO_PARENT))?;
                }
                return Err(AgentError::Prepare(error));
            }
        };
        write_frame(&mut records, &reply(attempt, ACCEPTED))?;
        let expected = request.expected;
        let meter = Meter {
            attempt,
            total: 0,
            last: None,
        };
        METER.set(work.map(|output| (meter, output)));
        let result = match request.operation {
            Operation::QueryPush => destination
                .answer_query_then(expected, attempt, &mut input, &mut records, |layout| {
                    clock.await_source(layout)
                })
                .map_err(AgentError::Query),
            _ => destination
                .receive_over_stdio(expected, attempt, &mut input, &mut records)
                .map_err(AgentError::Push),
        };
        METER.set(None);
        return result;
    }
    let root = match chain.open_pull_root(&account) {
        Ok(Some(root)) => root,
        Ok(None) => return Err(AgentError::Denied),
        Err(error) => return unusable(error, &mut records),
    };
    let mut meter = Meter {
        attempt,
        total: 0,
        last: None,
    };
    let source = RootedSource::plan_with_progress(root.as_handle(), request.name, None, |bytes| {
        meter.worked(bytes, &mut records.0, Instant::now)
    })
    .map_err(AgentError::Plan)?;
    write_frame(&mut records, &reply(attempt, ACCEPTED))?;
    let layout = source.layout();
    source
        .serve_pull_then(attempt, 2, 3, &mut input, &mut records, |sent| match sent {
            Sent::Manifest => clock.await_first_request(layout),
            Sent::Conf => clock.await_completion(layout),
        })
        .map_err(AgentError::Transfer)
}

pub struct Decoder {
    id: Vec<u8>,
    work: u64,
    remaining: usize,
}

impl Decoder {
    pub fn new(attempt: Attempt) -> Self {
        Self {
            id: identity(attempt),
            work: 0,
            remaining: 0,
        }
    }
    pub fn at_boundary(&self) -> bool {
        self.remaining == 0
    }
    pub fn read(
        &mut self,
        input: &mut impl Read,
        buf: &mut [u8],
        mut advance: impl FnMut(),
    ) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.remaining == 0 {
            let mut size = [0; 4];
            input.read_exact(&mut size)?;
            self.remaining = u32::from_be_bytes(size) as usize;
            if self.remaining == 0 {
                let mut id = [0; IDENTITY];
                let mut count = [0; 8];
                input.read_exact(&mut id)?;
                input.read_exact(&mut count)?;
                let total = u64::from_be_bytes(count);
                if id[..] != self.id || total <= self.work || total > 2 * crate::layout::MAX_SIZE {
                    return Err(invalid("invalid work progress"));
                }
                self.work = total;
                advance();
            }
        }
        // A retry must not expose the payload of a rejected header.
        if self.remaining > LIMIT {
            return Err(invalid("oversized SSH record"));
        }
        let limit = self.remaining.min(buf.len());
        let n = input.read(&mut buf[..limit])?;
        self.remaining -= n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ATTEMPT: Attempt = Attempt {
        job: 123,
        nonce: 45,
    };

    fn notification(attempt: Attempt, count: u64) -> Vec<u8> {
        let mut frame = vec![0; 4];
        frame.extend(identity(attempt));
        frame.extend(count.to_be_bytes());
        frame
    }

    #[test]
    fn retry_after_oversized_header_never_exposes_the_rejected_payload() {
        for length in [4_194_305u32, u32::MAX] {
            let body = b"\0\0\0\x01x";
            let wire = [length.to_be_bytes().as_slice(), body].concat();
            let mut input = wire.as_slice();
            let mut decoder = Decoder::new(ATTEMPT);
            let mut output = [0xaa; 8];
            for _ in 0..3 {
                let error = decoder
                    .read(&mut input, &mut output, || panic!())
                    .unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidData);
                assert!(!decoder.at_boundary());
                assert_eq!(input, body);
                assert_eq!(output, [0xaa; 8]);
                assert_eq!(decoder.read(&mut input, &mut [], || panic!()).unwrap(), 0);
                assert_eq!(input, body);
            }
        }
    }

    #[test]
    fn work_interval_starts_after_flush_and_never_sends_idle_updates() -> io::Result<()> {
        use std::cell::Cell;

        struct Sink<'a> {
            clock: &'a Cell<Instant>,
            pending: Vec<u8>,
            wire: Vec<u8>,
            flushes: usize,
        }

        impl Write for Sink<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.pending.extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                self.wire.append(&mut self.pending);
                self.flushes += 1;
                self.clock.set(self.clock.get() + Duration::from_secs(2));
                Ok(())
            }
        }

        let start = Instant::now();
        let clock = Cell::new(start);
        let now = || clock.get();
        let mut sink = Sink {
            clock: &clock,
            pending: Vec::new(),
            wire: Vec::new(),
            flushes: 0,
        };
        let mut meter = Meter {
            attempt: ATTEMPT,
            total: 0,
            last: None,
        };
        let check = |sink: &Sink<'_>, expected: &[u8], flushes| {
            assert!(sink.pending.is_empty());
            assert_eq!(sink.wire, expected);
            assert_eq!(sink.flushes, flushes);
        };
        meter.worked(0, &mut sink, now)?;
        check(&sink, &[], 0);
        meter.worked(3, &mut sink, now)?;
        let mut expected = notification(ATTEMPT, 3);
        check(&sink, &expected, 1);

        for (seconds, flushes, total) in [(12, 1, 12), (24, 2, 21)] {
            clock.set(start + Duration::from_millis(seconds * 1000 - 1));
            meter.worked(4, &mut sink, now)?;
            check(&sink, &expected, flushes);
            clock.set(start + Duration::from_secs(seconds));
            meter.worked(0, &mut sink, now)?;
            check(&sink, &expected, flushes);
            meter.worked(5, &mut sink, now)?;
            expected.extend(notification(ATTEMPT, total));
            check(&sink, &expected, flushes + 1);
        }
        clock.set(start + Duration::from_secs(60));
        meter.worked(0, &mut sink, now)?;
        check(&sink, &expected, 3);
        Ok(())
    }

    #[test]
    fn work_records_share_the_data_pipe_and_count_suppressed_bytes() -> io::Result<()> {
        let mut wire = Vec::new();
        let mut meter = Meter {
            attempt: ATTEMPT,
            total: 0,
            last: None,
        };
        let start = Instant::now();
        let at = |secs| move || start + Duration::from_secs(secs);
        meter.worked(0, &mut wire, at(0))?;
        meter.worked(3, &mut wire, at(0))?;
        meter.worked(4, &mut wire, at(9))?;
        Records(&mut wire).write_all(b"abc")?;
        meter.worked(5, &mut wire, at(10))?;
        let mut expected = notification(ATTEMPT, 3);
        expected.extend(b"\0\0\0\x03abc");
        expected.extend(notification(ATTEMPT, 12));
        assert_eq!(wire, expected);
        Ok(())
    }

    #[test]
    fn progress_requires_matching_attempt_and_increasing_bounded_work() {
        for mut bad in [
            notification(
                Attempt {
                    nonce: 44,
                    ..ATTEMPT
                },
                9,
            ),
            notification(
                Attempt {
                    job: 122,
                    ..ATTEMPT
                },
                9,
            ),
            notification(ATTEMPT, 8),
            notification(ATTEMPT, 7),
            notification(ATTEMPT, 2 * crate::layout::MAX_SIZE + 1),
            (LIMIT as u32 + 1).to_be_bytes().to_vec(),
        ] {
            let mut bytes = notification(ATTEMPT, 8);
            bytes.append(&mut bad);
            let mut count = 0;
            let error = Decoder::new(ATTEMPT)
                .read(&mut bytes.as_slice(), &mut [0], || count += 1)
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert_eq!(count, 1);
        }
    }

    #[test]
    fn data_records_split_at_four_mib_and_preserve_the_next_header() -> io::Result<()> {
        const MAX: usize = 4 * 1024 * 1024;
        let payload: Vec<u8> = (0..=MAX).map(|i| (i % 251) as u8).collect();
        let mut wire = Vec::new();
        assert_eq!(Records(&mut wire).write(&[])?, 0);
        assert!(wire.is_empty());
        Records(&mut wire).write_all(&payload)?;
        assert_eq!(&wire[..4], &[0, 0x40, 0, 0]);
        assert_eq!(&wire[4..4 + MAX], &payload[..MAX]);
        assert_eq!(&wire[4 + MAX..], &[0, 0, 0, 1, payload[MAX]]);

        let mut decoder = Decoder::new(ATTEMPT);
        let mut input = wire.as_slice();
        let mut output = vec![0; MAX + 1];
        assert_eq!(decoder.read(&mut input, &mut [], || panic!())?, 0);
        assert_eq!(input.len(), wire.len());
        assert_eq!(decoder.read(&mut input, &mut output, || panic!())?, MAX);
        assert!(decoder.at_boundary());
        assert_eq!(input, &wire[4 + MAX..]);
        assert_eq!(
            decoder.read(&mut input, &mut output[MAX..], || panic!())?,
            1
        );
        assert!(decoder.at_boundary() && input.is_empty());
        assert_eq!(output, payload);
        Ok(())
    }

    #[test]
    fn oversized_data_records_stop_after_the_length() {
        for length in [4_194_305u32, u32::MAX] {
            let wire = [length.to_be_bytes().as_slice(), b"body"].concat();
            let mut input = wire.as_slice();
            let error = Decoder::new(ATTEMPT)
                .read(&mut input, &mut [0], || panic!())
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert_eq!(input, b"body");
        }
    }

    #[test]
    fn data_is_transparent_even_when_split_around_work_records() -> io::Result<()> {
        let mut wire = Vec::new();
        Records(&mut wire).write_all(b"abc")?;
        wire.extend(notification(ATTEMPT, 1));
        wire.extend(notification(ATTEMPT, 2));
        Records(&mut wire).write_all(&[0; 4])?;
        let mut decoder = Decoder::new(ATTEMPT);
        let mut input = wire.as_slice();
        let mut count = 0;
        for byte in b"abc\0\0\0\0" {
            let mut b = [0];
            assert_eq!(decoder.read(&mut input, &mut b, || count += 1)?, 1);
            assert_eq!(b[0], *byte);
        }
        assert!(decoder.at_boundary() && input.is_empty());
        assert_eq!(count, 2);
        Ok(())
    }

    #[test]
    fn agent_requires_the_inner_push_greeting_selected_by_the_offer() -> io::Result<()> {
        for (outer, expected) in [
            (b"XFER\x02\x15", b"XFER\x02\x05"),
            (b"XFER\x02\x35", b"XFER\x02\x25"),
        ] {
            let accept_reply = |input: &mut &[u8]| {
                let transfer = Transfer::offered(outer).unwrap();
                let mut sent = io::BufWriter::new(Vec::new());
                let result = accept(input, &mut sent, transfer).map(|(_, inner)| inner);
                assert!(sent.buffer().is_empty());
                let mut output = sent.get_ref().as_slice();
                assert_eq!(read_frame(&mut output).unwrap(), outer);
                (result, output.to_vec())
            };
            for inner in [b"XFER\x01\x03", b"XFER\x02\x05", b"XFER\x02\x25", outer] {
                let wire = [b"\0\0\0\x06".as_slice(), inner, b"request"].concat();
                let mut input = wire.as_slice();
                let (result, output) = accept_reply(&mut input);
                assert_eq!(input, b"request");
                if inner == expected {
                    assert_eq!(result?, expected);
                    let mut records = output.as_slice();
                    let mut decoder = Decoder::new(ATTEMPT);
                    let mut reply = [0; 10];
                    for byte in &mut reply {
                        assert_eq!(
                            decoder.read(&mut records, std::slice::from_mut(byte), || panic!())?,
                            1
                        );
                    }
                    assert_eq!(reply, wire[..10]);
                    assert!(decoder.at_boundary() && records.is_empty());
                } else {
                    assert!(is_unsupported_hello(&result.unwrap_err()));
                    assert!(output.is_empty());
                }
            }
            let wire = [b"\0\0\0\x06".as_slice(), expected].concat();
            for end in 0..wire.len() {
                let (result, output) = accept_reply(&mut &wire[..end]);
                assert_eq!(result.unwrap_err().kind(), ErrorKind::UnexpectedEof);
                assert!(output.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn record_pull_answers_only_its_inner_hello_and_leaves_the_request() -> io::Result<()> {
        let request = b"\0\0\0\x07request";
        for inner in [PULL_HELLO, PUSH_HELLO] {
            let mut wire = Vec::new();
            write_frame(&mut wire, inner)?;
            wire.extend(request);
            let mut input = wire.as_slice();
            let mut sent = Vec::new();
            let transfer = Transfer::offered(b"XFER\x01\x13").unwrap();
            let result = accept(&mut input, &mut sent, transfer).map(|(_, inner)| inner);
            let mut output = sent.as_slice();
            assert_eq!(read_frame(&mut output)?, b"XFER\x01\x13");
            if inner == PULL_HELLO {
                assert_eq!(result?, PULL_HELLO);
                let mut decoder = Decoder::new(ATTEMPT);
                for byte in b"\0\0\0\x06XFER\x01\x03" {
                    let mut buf = [0];
                    assert_eq!(decoder.read(&mut output, &mut buf, || panic!())?, 1);
                    assert_eq!(buf[0], *byte);
                }
                assert!(decoder.at_boundary());
            } else {
                assert!(is_unsupported_hello(&result.unwrap_err()));
            }
            assert!(output.is_empty());
            assert_eq!(input, request);
        }
        Ok(())
    }

    #[test]
    fn pull_records_refuse_push_and_query_with_the_request_identity() -> io::Result<()> {
        for operation in [Operation::Push, Operation::QueryPush] {
            let body = CopyRequest {
                attempt: ATTEMPT,
                operation,
                name: "data",
                expected: None,
            }
            .encode();
            let mut wire = Vec::new();
            let mut records = Records(&mut wire);
            assert!(negotiate_request(&body, PULL_HELLO, &mut records)?.is_none());

            let mut input = wire.as_slice();
            let mut decoder = Decoder::new(ATTEMPT);
            for byte in 41u32.to_be_bytes().into_iter().chain(reply(ATTEMPT, 8)) {
                let mut buf = [0];
                assert_eq!(decoder.read(&mut input, &mut buf, || panic!())?, 1);
                assert_eq!(buf[0], byte);
            }
            assert!(decoder.at_boundary() && input.is_empty());
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn pull_does_not_report_a_missing_profile_as_a_missing_agent() -> io::Result<()> {
        use crate::windows_volume::{ProfileError, ProfileLocation};

        let request = CopyRequest {
            attempt: ATTEMPT,
            operation: Operation::Pull,
            name: "data",
            expected: None,
        };
        let mut input = Vec::new();
        write_frame(&mut input, PULL_HELLO)?;
        write_frame(&mut input, &request.encode())?;
        let clock = deadline::AgentClock::start();
        let serve = |failure| {
            let mut wire = Vec::new();
            let error = serve_transfer(
                input.as_slice(),
                &mut wire,
                || Err(failure),
                Transfer::Pull,
                &clock,
                None,
            )
            .unwrap_err();
            assert!(matches!(error, AgentError::Prepare(e) if e.kind() == ErrorKind::NotFound));
            wire
        };
        let mut expected = Vec::new();
        write_frame(&mut expected, PULL_RECORDS)?;
        write_frame(&mut Records(&mut expected), PULL_HELLO)?;
        let missing_profile =
            ProfileError::Open(ProfileLocation::Profile, ErrorKind::NotFound.into());
        assert_eq!(serve(missing_profile), expected);

        write_frame(&mut Records(&mut expected), &reply(ATTEMPT, 10))?;
        assert_eq!(serve(ProfileError::MissingAgentDirectory), expected);

        let mut partial = vec![0; expected.len() - 1];
        let error = serve_transfer(
            input.as_slice(),
            partial.as_mut_slice(),
            || Err(ProfileError::MissingAgentDirectory),
            Transfer::Pull,
            &clock,
            None,
        )
        .unwrap_err();
        assert_eq!(error.into_exchange().kind(), ErrorKind::WriteZero);
        assert_eq!(partial, expected[..partial.len()]);
        Ok(())
    }

    #[test]
    fn no_silent_downgrade_or_cross_direction_agreement() {
        for feature in [HELLO, PUSH_HELLO, PULL_RECORDS] {
            let mut reply = Vec::new();
            write_frame(&mut reply, feature).unwrap();
            let mut sent = Vec::new();
            assert_eq!(
                start(&mut reply.as_slice(), &mut sent, Transfer::Push)
                    .unwrap_err()
                    .kind(),
                ErrorKind::Unsupported
            );
            assert_eq!(read_frame(&mut sent.as_slice()).unwrap(), PUSH_RECORDS);
        }
    }

    #[test]
    fn record_negotiation_requires_an_exact_reply_for_each_transfer() {
        let offers = [
            b"\0\0\0\x06XFER\x01\x13",
            b"\0\0\0\x06XFER\x02\x15",
            b"\0\0\0\x06XFER\x02\x35",
        ];
        for (index, offer) in offers.iter().enumerate() {
            let negotiate = |input: &mut &[u8]| {
                let transfer = match index {
                    0 => Transfer::Pull,
                    1 => Transfer::push(None),
                    _ => Transfer::push(Some([0; 32])),
                };
                let mut sent = io::BufWriter::new(Vec::new());
                let result = start(input, &mut sent, transfer);
                assert_eq!(sent.get_ref(), *offer);
                assert!(sent.buffer().is_empty());
                result
            };
            let mut wrong_version = **offer;
            wrong_version[8] ^= 3;
            for reply in offers.into_iter().chain([
                &wrong_version,
                b"\0\0\0\x06XFER\x01\x03",
                b"\0\0\0\x06XFER\x02\x05",
                b"\0\0\0\x06XFER\x02\x25",
            ]) {
                let wire = [reply.as_slice(), b"next"].concat();
                let mut input = wire.as_slice();
                let result = negotiate(&mut input);
                if reply == *offer {
                    result.unwrap();
                } else {
                    let error = result.unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::Unsupported);
                    assert!(is_unsupported_hello(&error));
                }
                assert_eq!(input, b"next");
            }
            for end in 0..offer.len() {
                let error = negotiate(&mut &offer[..end]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
                assert!(!is_unsupported_hello(&error));
            }
            let mut malformed = offer.to_vec();
            malformed[4] = b'?';
            let mut extended = offer.to_vec();
            extended[3] = 7;
            extended.push(0);
            for reply in [malformed, extended, u32::MAX.to_be_bytes().to_vec()] {
                let wire = [reply.as_slice(), b"next"].concat();
                let mut input = wire.as_slice();
                let error = negotiate(&mut input).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidData);
                assert!(!is_unsupported_hello(&error));
                assert_eq!(input, b"next");
            }
        }
    }
}
