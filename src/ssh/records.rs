use super::Stage;
use crate::{
    control::progress::{self, Decoder, Transfer},
    recovery::checkpoint::batch::Attempt,
};
use std::{
    cell::Cell,
    io::{self, Read, Write},
    rc::Rc,
    time::Instant,
};

#[derive(Clone)]
pub struct Clock(Rc<Cell<(Stage, Instant)>>);

impl Clock {
    pub fn new(stage: Stage, deadline: Instant) -> Self {
        Self(Rc::new(Cell::new((stage, deadline))))
    }

    pub fn get(&self) -> (Stage, Instant) {
        self.0.get()
    }

    fn begin(&self, stage: Stage) {
        self.0.set((stage, stage.deadline()))
    }

    fn resume(&self) {
        if self.get().0 == Stage::Transfer {
            self.begin(Stage::Transfer)
        }
    }

    pub fn open<R: Read, W: Write>(
        &self,
        mut pipe: R,
        mut writer: W,
        request: Option<(Transfer, Attempt)>,
    ) -> io::Result<(Input<R>, Output<W>)> {
        let decoder = if let Some((transfer, attempt)) = request {
            progress::start(&mut pipe, &mut writer, transfer)?;
            self.begin(Stage::Response);
            Some(Decoder::new(attempt))
        } else {
            None
        };
        Ok((
            Input {
                pipe,
                clock: self.clone(),
                decoder,
                received: 0,
            },
            Output {
                writer,
                clock: self.clone(),
            },
        ))
    }
}

pub struct Output<W> {
    writer: W,
    clock: Clock,
}

impl<W: Write> Write for Output<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.clock.resume();
        self.writer.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

pub struct Input<R> {
    pipe: R,
    clock: Clock,
    decoder: Option<Decoder>,
    received: usize,
}

impl<R: Read> Read for Input<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.clock.resume();
        let n = if let Some(decoder) = &mut self.decoder {
            decoder.read(&mut self.pipe, buf, || self.clock.begin(Stage::Transfer))?
        } else {
            self.pipe.read(buf)?
        };
        let stage = self.clock.get().0;
        if stage == Stage::Transfer {
            return Ok(n);
        }
        self.received += n;
        // Legacy streams start with the 10-byte greeting. Record streams
        // wrap the inner greeting and the 45-byte bound status reply.
        match stage {
            Stage::Greeting if self.received == 10 => self.clock.begin(Stage::Response),
            Stage::Response if self.received >= 55 => self.clock.begin(Stage::Transfer),
            _ => {}
        }
        Ok(n)
    }
}

impl<R: Read> Input<R> {
    pub fn check_eof(&mut self) -> io::Result<Instant> {
        if self.decoder.as_ref().is_some_and(|d| !d.at_boundary()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.clock.begin(Stage::Shutdown);
        if self.pipe.read(&mut [0])? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(self.clock.get().1)
    }
}

#[cfg(windows)]
use super::label_timeout;
#[cfg(windows)]
use crate::windows_pipe::{ParentReader, ParentWriter};

#[cfg(windows)]
struct Endpoint<'a, T>(&'a mut T, Clock);

#[cfg(windows)]
impl Read for Endpoint<'_, ParentReader> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (stage, deadline) = self.1.get();
        self.0
            .read(buf, deadline)
            .map_err(|e| label_timeout(stage, e))
    }
}

#[cfg(windows)]
impl Write for Endpoint<'_, ParentWriter> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (stage, deadline) = self.1.get();
        self.0
            .write(buf, deadline)
            .map_err(|e| label_timeout(stage, e))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
pub fn windows<'a, 'b>(
    reader: &'a mut ParentReader,
    writer: &'b mut ParentWriter,
    greeting: Instant,
    transfer: Transfer,
    attempt: Attempt,
) -> io::Result<(Input<impl Read + use<'a>>, Output<impl Write + use<'b>>)> {
    open(reader, writer, greeting, Some((transfer, attempt)))
}

#[cfg(windows)]
pub(super) fn open<'a, 'b>(
    reader: &'a mut ParentReader,
    writer: &'b mut ParentWriter,
    greeting: Instant,
    request: Option<(Transfer, Attempt)>,
) -> io::Result<(Input<impl Read + use<'a>>, Output<impl Write + use<'b>>)> {
    let clock = Clock::new(Stage::Greeting, greeting);
    clock.open(
        Endpoint(reader, clock.clone()),
        Endpoint(writer, clock.clone()),
        request,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn pull_timeout_changes_after_verified_progress() -> io::Result<()> {
        use crate::{control::initiate_pull, windows_account::Account, windows_pipe::child_stdout};
        use std::time::Duration;

        struct StalledPeer<'a> {
            pipe: Endpoint<'a, ParentReader>,
            remaining: usize,
        }

        impl Read for StalledPeer<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.remaining > 0 {
                    let n = self.pipe.read(buf)?;
                    self.remaining -= n;
                    return Ok(n);
                }
                let Endpoint(_, clock) = &self.pipe;
                let (stage, deadline) = clock.get();

                clock.0.set((
                    stage,
                    deadline.min(Instant::now() + Duration::from_millis(50)),
                ));
                self.pipe.read(buf)
            }
        }

        let attempt = Attempt { job: 1, nonce: 2 };
        for (progress, message) in [
            (false, "response or progress timeout after 30s"),
            (true, "transfer progress timeout after 120s"),
        ] {
            let (mut reader, mut peer) = child_stdout(&Account::current()?)?;
            let mut wire = b"\0\0\0\x06XFER\x01\x13".to_vec();
            wire.extend(b"\0\0\0\x0a\0\0\0\x06XFER\x01\x03");
            if progress {
                wire.extend([0; 4]);
                wire.extend(attempt.job.to_be_bytes());
                wire.extend(attempt.nonce.to_be_bytes());
                wire.extend(1u64.to_be_bytes());
                wire.extend(3u64.to_be_bytes());
            }
            peer.write_all(&wire)?;

            let clock = Clock::new(Stage::Greeting, Stage::Greeting.deadline());
            let pipe = StalledPeer {
                pipe: Endpoint(&mut reader, clock.clone()),
                remaining: wire.len(),
            };
            let (mut input, mut output) =
                clock.open(pipe, Vec::new(), Some((Transfer::Pull, attempt)))?;
            let error = initiate_pull(&mut input, &mut output, attempt, "data").unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(error.to_string(), message);
        }
        Ok(())
    }

    #[test]
    fn rejected_progress_preserves_the_response_deadline() -> io::Result<()> {
        use io::ErrorKind::{InvalidData, UnexpectedEof};

        let attempt = Attempt { job: 1, nonce: 2 };
        let check = |record: &[u8], expected| -> io::Result<()> {
            let mut wire = b"\0\0\0\x06XFER\x02\x15".to_vec();
            wire.extend_from_slice(record);
            let clock = Clock::new(Stage::Greeting, Stage::Greeting.deadline());
            let (mut input, mut output) =
                clock.open(wire.as_slice(), Vec::new(), Some((Transfer::Push, attempt)))?;
            let response = clock.get();
            assert_eq!(response.0, Stage::Response);
            assert_eq!(input.read(&mut [0]).unwrap_err().kind(), expected);
            assert_eq!(clock.get(), response);
            output.write_all(b"x")?;
            assert_eq!(clock.get(), response);
            Ok(())
        };

        let mut record = vec![0; 4];
        record.extend(attempt.job.to_be_bytes());
        record.extend(attempt.nonce.to_be_bytes());
        record.extend(1u64.to_be_bytes());
        record.extend(9u64.to_be_bytes());
        for end in 0..record.len() {
            check(&record[..end], UnexpectedEof)?;
        }
        let count_start = record.len() - 8;
        for at in 4..count_start {
            let mut changed = record.clone();
            changed[at] ^= 1;
            check(&changed, InvalidData)?;
        }
        for count in [0, 2 * crate::layout::MAX_SIZE + 1] {
            record[count_start..].copy_from_slice(&count.to_be_bytes());
            check(&record, InvalidData)?;
        }
        record[count_start..].copy_from_slice(&(2 * crate::layout::MAX_SIZE).to_be_bytes());
        record.extend(1u32.to_be_bytes());
        record.push(7);
        let clock = Clock::new(Stage::Greeting, Stage::Greeting.deadline());
        let wire = [b"\0\0\0\x06XFER\x02\x15".as_slice(), &record].concat();
        let (mut input, _) =
            clock.open(wire.as_slice(), Vec::new(), Some((Transfer::Push, attempt)))?;
        let mut byte = [0];
        input.read_exact(&mut byte)?;
        assert_eq!(byte, [7]);
        assert_eq!(clock.get().0, Stage::Transfer);
        Ok(())
    }

    #[test]
    fn verified_progress_extends_both_pipes_before_status() -> io::Result<()> {
        let attempt = Attempt { job: 1, nonce: 2 };
        let mut wire = b"\0\0\0\x06XFER\x02\x15".to_vec();
        wire.extend(1u32.to_be_bytes());
        wire.push(3);
        wire.extend([0; 4]);
        wire.extend(attempt.job.to_be_bytes());
        wire.extend(attempt.nonce.to_be_bytes());
        wire.extend(1u64.to_be_bytes());
        wire.extend(9u64.to_be_bytes());
        wire.extend(1u32.to_be_bytes());
        wire.push(4);
        let clock = Clock::new(Stage::Greeting, Stage::Greeting.deadline());
        let (mut input, mut output) =
            clock.open(wire.as_slice(), Vec::new(), Some((Transfer::Push, attempt)))?;
        let response = clock.get();
        assert_eq!(response.0, Stage::Response);
        let mut byte = [0];
        input.read_exact(&mut byte)?;
        assert_eq!(byte, [3]);
        output.write_all(b"a")?;
        assert_eq!(clock.get(), response);
        input.read_exact(&mut byte)?;
        assert_eq!(byte, [4]);
        assert_eq!(clock.get().0, Stage::Transfer);
        assert!(clock.get().1 > response.1);
        let before = Stage::Transfer.deadline();
        output.write_all(b"b")?;
        assert!(clock.get().1 >= before);
        Ok(())
    }
}
