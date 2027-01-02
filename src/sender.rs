#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(any(target_os = "linux", windows))]
mod stdio;
#[cfg(windows)]
pub(crate) use stdio::Sent;
#[cfg(any(target_os = "linux", windows))]
pub use stdio::{HeldPush, OfferError, StartedPush, StdioError};
#[cfg(windows)]
pub mod windows;

use crate::manifest::Manifest;
use crate::recovery::checkpoint::batch::{Attempt, Request};
use std::io::{self, Read, Seek, SeekFrom};

#[derive(Debug)]
pub enum Error {
    Inactive,
    WrongAttempt,
    StaleRequest,
    WrongEnd,
    InvalidIndex,
    Duplicate,
    SourceChanged,
    Io(io::Error),
    Transport(io::Error),
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Debug)]
pub enum SourceError {
    Io(io::Error),
    Unsupported,
    Changed,
    Plan(crate::plan::Error),
    Send(Error),
}

#[cfg(any(target_os = "linux", windows))]
fn transfer_planned(
    file: &mut std::fs::File,
    encoded: &[u8],
    attempt: Attempt,
    send: impl FnOnce(&mut Sender<'_, std::fs::File>) -> Result<(), Error>,
    recheck: impl FnOnce(&std::fs::File) -> Result<(), SourceError>,
) -> Result<crate::recovery::checkpoint::SourceConfirmation, SourceError> {
    use crate::{plan, recovery::checkpoint::SourceConfirmation};

    let manifest =
        Manifest::parse(encoded, None).map_err(|e| SourceError::Plan(plan::Error::Manifest(e)))?;
    let mut sender = Sender::new(file, &manifest, attempt);
    send(&mut sender).map_err(SourceError::Send)?;
    if matches!(sender.state, State::Closed) {
        return Err(SourceError::Send(Error::Inactive));
    }
    recheck(file)?;
    Ok(SourceConfirmation {
        attempt,
        manifest_id: manifest.id(),
    })
}

enum State {
    Active(u64),
    Finished,
    Closed,
}

/// One authenticated attempt on the authorized handle retained after planning.
pub struct Sender<'a, R> {
    source: &'a mut R,
    manifest: &'a Manifest<'a>,
    attempt: Attempt,
    state: State,
    served: Vec<u8>,
    buffer: Vec<u8>,
}

impl<'a, R: Read + Seek> Sender<'a, R> {
    pub fn new(source: &'a mut R, manifest: &'a Manifest<'a>, attempt: Attempt) -> Self {
        Self {
            source,
            manifest,
            attempt,
            state: State::Active(0),
            served: vec![0; manifest.layout().count().div_ceil(8) as usize],
            buffer: Vec::new(),
        }
    }

    pub(crate) fn transport_error(&mut self, error: io::Error) -> Error {
        self.state = State::Closed;
        Error::Transport(error)
    }

    fn close_and_take_last_number(&mut self) -> Result<u64, Error> {
        match std::mem::replace(&mut self.state, State::Closed) {
            State::Active(last) => Ok(last),
            State::Finished | State::Closed => Err(Error::Inactive),
        }
    }

    /// Accept the end of requests. Confirmation may follow. Later requests fail.
    pub(crate) fn finish(&mut self, attempt: Attempt, last_number: u64) -> Result<(), Error> {
        let last = self.close_and_take_last_number()?;
        if attempt != self.attempt {
            return Err(Error::WrongAttempt);
        }
        if last_number != last {
            return Err(Error::WrongEnd);
        }
        self.state = State::Finished;
        Ok(())
    }

    /// Accept requests in control-channel order. Chunk indices may arrive in
    /// any order. An error permanently closes this attempt.
    pub fn serve(&mut self, request: Request) -> Result<&[u8], Error> {
        let last = self.close_and_take_last_number()?;
        if request.attempt != self.attempt {
            return Err(Error::WrongAttempt);
        }
        if request.number <= last {
            return Err(Error::StaleRequest);
        }
        let index = request.index;
        let range = self
            .manifest
            .layout()
            .range(index)
            .ok_or(Error::InvalidIndex)?;
        let slot = &mut self.served[(index / 8) as usize];
        let bit = 1 << (index % 8);
        if *slot & bit != 0 {
            return Err(Error::Duplicate);
        }

        let len = range.end - range.start;
        self.source
            .seek(SeekFrom::Start(range.start))
            .map_err(Error::Io)?;
        self.buffer.clear();
        self.buffer.reserve_exact(len as usize);
        // A clean short read indicates shrinkage. Preserve explicit reader errors.
        let read = self
            .source
            .take(len)
            .read_to_end(&mut self.buffer)
            .map_err(Error::Io)?;
        if read as u64 != len
            || Some(blake3::hash(&self.buffer).as_bytes()) != self.manifest.chunk_digest(index)
        {
            return Err(Error::SourceChanged);
        }
        *slot |= bit;
        self.state = State::Active(request.number);
        Ok(&self.buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        layout::{CHUNK_SIZE, Layout},
        plan::plan,
    };
    use std::io::Cursor;

    const ATTEMPT: Attempt = Attempt { job: 7, nonce: 9 };

    fn request(number: u64, index: u32) -> Request {
        Request {
            attempt: ATTEMPT,
            number,
            index,
        }
    }

    fn fixture(mut data: &[u8]) -> Vec<u8> {
        let layout = Layout::new(data.len() as u64).unwrap();
        plan(&mut data, layout, None).unwrap()
    }

    #[test]
    fn empty_source_has_no_ranges_and_seek_errors_are_preserved() {
        struct Denied;
        impl Seek for Denied {
            fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
        impl Read for Denied {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("read after failed seek")
            }
        }
        let mut source = Denied;
        let empty = fixture(b"");
        let manifest = Manifest::parse(&empty, None).unwrap();
        let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);
        assert!(matches!(
            sender.serve(request(1, 0)),
            Err(Error::InvalidIndex)
        ));
        let bytes = fixture(b"a");
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);
        assert!(
            matches!(sender.serve(request(1, 0)), Err(Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied)
        );
        assert!(matches!(sender.serve(request(2, 0)), Err(Error::Inactive)));
    }

    #[test]
    fn partial_chunk_read_errors_preserve_the_cause_and_close_the_attempt() {
        struct FailingSource {
            prefix: Cursor<&'static [u8]>,
            error: io::ErrorKind,
        }
        impl Seek for FailingSource {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.prefix.seek(pos)
            }
        }
        impl Read for FailingSource {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.prefix.position() == 1 {
                    return Err(self.error.into());
                }
                self.prefix.read(buf)
            }
        }

        let bytes = fixture(b"abc");
        let manifest = Manifest::parse(&bytes, None).unwrap();
        for error in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::WouldBlock,
        ] {
            let mut source = FailingSource {
                prefix: Cursor::new(b"a"),
                error,
            };
            let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);
            assert!(
                matches!(sender.serve(request(1, 0)), Err(Error::Io(e)) if e.kind() == error),
                "{error:?}"
            );
            assert!(matches!(sender.serve(request(2, 0)), Err(Error::Inactive)));
        }
    }

    #[test]
    fn request_numbers_with_the_high_bit_set_are_valid() {
        let bytes = fixture(b"abc");
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let mut source = Cursor::new(b"abc");
        let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);

        assert_eq!(sender.serve(request(1 << 63, 0)).unwrap(), b"abc");
    }

    #[test]
    fn finish_checks_the_full_request_number_and_cannot_be_retried() {
        let bytes = fixture(b"abc");
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let last = (1_u64 << 63) | 1;
        for (end, retry_end) in [(1, true), (1, false), (last, true), (last, false)] {
            let mut source = Cursor::new(b"abc");
            let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);
            assert_eq!(sender.serve(request(last, 0)).unwrap(), b"abc");
            let result = sender.finish(ATTEMPT, end);
            if end == last {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(Error::WrongEnd)));
            }
            // Each retry must be the first operation after the end notification.
            if retry_end {
                assert!(matches!(sender.finish(ATTEMPT, last), Err(Error::Inactive)));
            } else {
                assert!(matches!(
                    sender.serve(request(last + 1, 0)),
                    Err(Error::Inactive)
                ));
            }
        }
    }

    #[test]
    fn changed_or_short_source_aborts_before_returning_payload() {
        let bytes = fixture(b"abc");
        let manifest = Manifest::parse(&bytes, None).unwrap();
        for changed in [b"axc".as_slice(), b"ab", b""] {
            let mut source = Cursor::new(changed);
            let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);
            assert!(matches!(
                sender.serve(request(1, 0)),
                Err(Error::SourceChanged)
            ));
            assert!(matches!(sender.serve(request(2, 0)), Err(Error::Inactive)));
        }
    }

    #[test]
    fn lower_request_number_is_stale_after_crossing_u32_max() {
        let data = vec![3; CHUNK_SIZE as usize + 1];
        let bytes = fixture(&data);
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let mut source = Cursor::new(&data);
        let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);

        assert_eq!(sender.serve(request(1 << 32, 1)).unwrap(), &[3]);
        assert!(matches!(
            sender.serve(request(1, 0)),
            Err(Error::StaleRequest)
        ));
        assert!(matches!(
            sender.finish(ATTEMPT, 1 << 32),
            Err(Error::Inactive)
        ));
    }

    #[test]
    fn reusing_request_number_65536_for_another_chunk_is_stale() {
        let data = vec![3; CHUNK_SIZE as usize + 1];
        let bytes = fixture(&data);
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let mut source = Cursor::new(&data);
        let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);

        assert_eq!(sender.serve(request(65_536, 1)).unwrap(), &[3]);
        assert!(matches!(
            sender.serve(request(65_536, 0)),
            Err(Error::StaleRequest)
        ));
        assert!(matches!(
            sender.serve(request(65_537, 0)),
            Err(Error::Inactive)
        ));
    }

    #[test]
    fn served_indices_remain_distinct_across_bitmap_bytes() {
        let chunk = CHUNK_SIZE as usize;
        let mut data = vec![0; 8 * chunk + 1];
        data[7 * chunk] = 7;
        data[8 * chunk] = 8;

        // Only chunk digests are checked by serve. Hash the repeated chunk once.
        let layout = Layout::new(data.len() as u64).unwrap();
        let mut digests = [*blake3::hash(&data[..chunk]).as_bytes(); 9];
        digests[7] = *blake3::hash(&data[7 * chunk..8 * chunk]).as_bytes();
        digests[8] = *blake3::hash(&data[8 * chunk..]).as_bytes();
        let bytes = crate::manifest::encode(layout, &[0; 32], &digests).unwrap();
        let manifest = Manifest::parse(&bytes, None).unwrap();

        for duplicate in [0, 7, 8] {
            let mut source = Cursor::new(&data);
            let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);
            assert_eq!(sender.serve(request(1, 0)).unwrap(), &data[..chunk]);
            assert_eq!(sender.serve(request(2, 8)).unwrap(), &[8]);
            assert_eq!(
                sender.serve(request(3, 7)).unwrap(),
                &data[7 * chunk..8 * chunk]
            );

            assert_eq!(
                sender.serve(request(4, 1)).unwrap(),
                &data[chunk..2 * chunk]
            );
            sender.source.set_position(1);
            assert!(matches!(
                sender.serve(request(5, duplicate)),
                Err(Error::Duplicate)
            ));
            assert!(matches!(sender.serve(request(6, 2)), Err(Error::Inactive)));
            assert_eq!(source.position(), 1);
        }
    }

    #[test]
    fn wrong_attempt_after_a_valid_request_closes_the_sender() {
        let data = vec![3; CHUNK_SIZE as usize + 1];
        let bytes = fixture(&data);
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let mut source = Cursor::new(&data);
        let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);

        assert_eq!(sender.serve(request(1, 1)).unwrap(), &[3]);
        let mut other = request(2, 0);
        other.attempt.nonce += 1;
        assert!(matches!(sender.serve(other), Err(Error::WrongAttempt)));
        assert!(matches!(sender.serve(request(3, 0)), Err(Error::Inactive)));
    }

    #[test]
    fn bad_requests_do_not_seek_or_read() {
        let bytes = fixture(b"abc");
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let reject = |bad| {
            let mut source = Cursor::new(b"abc");
            source.set_position(1);
            let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);
            let error = sender.serve(bad).unwrap_err();
            assert!(matches!(sender.serve(request(2, 0)), Err(Error::Inactive)));
            assert_eq!(source.position(), 1);
            error
        };

        for bad in [
            Request {
                attempt: Attempt { job: 8, nonce: 9 },
                ..request(1, 0)
            },
            Request {
                attempt: Attempt { job: 7, nonce: 8 },
                ..request(1, 0)
            },
            Request {
                attempt: Attempt {
                    job: ATTEMPT.job ^ (1 << 64),
                    ..ATTEMPT
                },
                ..request(1, 0)
            },
            Request {
                attempt: Attempt {
                    nonce: ATTEMPT.nonce ^ (1 << 64),
                    ..ATTEMPT
                },
                ..request(1, 0)
            },
        ] {
            assert!(matches!(reject(bad), Error::WrongAttempt));
        }
        assert!(matches!(reject(request(0, 0)), Error::StaleRequest));
        for index in [65_536, u32::MAX] {
            assert!(matches!(reject(request(1, index)), Error::InvalidIndex));
        }
    }

    #[test]
    fn reject_a_mismatch_in_any_chunk_digest_byte() {
        let data = b"abc";
        let digest = *blake3::hash(data).as_bytes();
        let layout = Layout::new(data.len() as u64).unwrap();
        for index in 0..digest.len() {
            let mut changed = digest;
            changed[index] ^= 1;
            let bytes = crate::manifest::encode(layout, &digest, &[changed]).unwrap();
            let manifest = Manifest::parse(&bytes, None).unwrap();
            let mut source = Cursor::new(data);
            let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);

            assert!(
                matches!(sender.serve(request(1, 0)), Err(Error::SourceChanged)),
                "byte {index}"
            );
        }
    }

    #[test]
    fn serving_a_full_chunk_stops_before_the_changed_tail() {
        let split = CHUNK_SIZE as usize;
        let mut data = vec![3; split + 1];
        let bytes = fixture(&data);
        let manifest = Manifest::parse(&bytes, None).unwrap();
        data[split] ^= 1;
        let mut source = Cursor::new(&data);
        let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);

        assert_eq!(sender.serve(request(1, 0)).unwrap(), &data[..split]);
        assert_eq!(sender.source.position(), split as u64);
        assert!(matches!(
            sender.serve(request(2, 1)),
            Err(Error::SourceChanged)
        ));
        assert!(matches!(sender.serve(request(3, 1)), Err(Error::Inactive)));
    }

    #[test]
    fn nonsequential_indices_are_served_once_and_only_with_fresh_numbers() {
        let mut data = vec![3; CHUNK_SIZE as usize + 1];
        data[CHUNK_SIZE as usize] = 9;
        let bytes = fixture(&data);
        let manifest = Manifest::parse(&bytes, None).unwrap();
        for bad in [request(3, 1), request(2, 0), request(1, 0)] {
            let mut source = Cursor::new(&data);
            let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);
            assert_eq!(sender.serve(request(2, 1)).unwrap(), &[9]);
            assert!(sender.serve(bad).is_err());
            assert_eq!(source.position(), data.len() as u64);
        }
        for number in [1 << 16, 1 << 32] {
            let mut source = Cursor::new(&data);
            let mut sender = Sender::new(&mut source, &manifest, ATTEMPT);
            assert_eq!(sender.serve(request(1, 1)).unwrap(), &[9]);
            assert_eq!(
                sender.serve(request(number, 0)).unwrap(),
                &data[..CHUNK_SIZE as usize]
            );
        }
    }
}
