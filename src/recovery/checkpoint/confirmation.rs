//! Exchange start permission, source and publication confirmations on an authenticated stream.
//! A big-endian u32 body length precedes the job, nonce, control request number
//! (all big-endian), then `STRT` or `CONF` and the manifest ID, or `DONE` and the file digest.
//! A result query reads `DONE` and the file digest for a receipt, or `STAG` and the
//! manifest ID for a job that only staged. The receiver of a new push answers its
//! manifest with `HELD`, `TAKN` or `FULL` and the manifest ID before the job may start.
//! Abort the attempt on error. Without a valid completion, the sender must query the receiver.

use super::{Digest, SourceConfirmation, batch::Attempt};
#[cfg(any(target_os = "linux", windows, test))]
use crate::manifest::Manifest;
use std::io::{self, Read, Write};

const BODY: usize = 16 + 16 + 8 + 4 + 32;
const FRAME: usize = 4 + BODY;

fn encode(attempt: Attempt, number: u64, tag: &[u8; 4], digest: Digest) -> [u8; FRAME] {
    let mut frame = [0; FRAME];
    frame[..4].copy_from_slice(&(BODY as u32).to_be_bytes());
    frame[4..20].copy_from_slice(&attempt.job.to_be_bytes());
    frame[20..36].copy_from_slice(&attempt.nonce.to_be_bytes());
    frame[36..44].copy_from_slice(&number.to_be_bytes());
    frame[44..48].copy_from_slice(tag);
    frame[48..].copy_from_slice(&digest);
    frame
}

/// Send the confirmation for one control number and flush it to the peer.
pub fn write(
    output: &mut impl Write,
    number: u64,
    confirmed: SourceConfirmation,
) -> io::Result<()> {
    send(
        output,
        confirmed.attempt,
        number,
        b"CONF",
        confirmed.manifest_id,
    )
}

pub(super) fn send(
    output: &mut impl Write,
    attempt: Attempt,
    number: u64,
    tag: &[u8; 4],
    digest: Digest,
) -> io::Result<()> {
    output.write_all(&encode(attempt, number, tag, digest))?;
    output.flush()
}

/// Accept only the frame for this attempt, control number and manifest.
pub fn read(
    input: &mut impl Read,
    attempt: Attempt,
    number: u64,
    manifest_id: Digest,
) -> io::Result<SourceConfirmation> {
    check(input, encode(attempt, number, b"CONF", manifest_id))?;
    Ok(SourceConfirmation {
        attempt,
        manifest_id,
    })
}

/// Require a synced publication for this attempt, control number and file digest.
pub fn read_completion(
    input: &mut impl Read,
    attempt: Attempt,
    number: u64,
    file_digest: Digest,
) -> io::Result<()> {
    check(input, encode(attempt, number, b"DONE", file_digest))
}

/// Grant a push receiver permission to start over its authenticated SSH stdio.
/// Call only after the P-05 start record for this job is synced.
pub fn write_start(
    output: &mut impl Write,
    attempt: Attempt,
    number: u64,
    manifest_id: Digest,
) -> io::Result<()> {
    send(output, attempt, number, b"STRT", manifest_id)
}

/// Require start permission for this attempt, control number and manifest.
/// Read it only from the authenticated SSH stdio of a push.
pub fn read_start(
    input: &mut impl Read,
    attempt: Attempt,
    number: u64,
    manifest_id: Digest,
) -> io::Result<()> {
    check(input, encode(attempt, number, b"STRT", manifest_id))
}

/// Call after a result query answered STAG, on the authenticated SSH stdio of
/// that push. Return `false` on EOF before the first byte of the next frame.
/// Any other input must be the start permission that [`read_start`] accepts.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn read_start_or_eof(
    input: &mut impl Read,
    attempt: Attempt,
    number: u64,
    manifest_id: Digest,
) -> io::Result<bool> {
    let mut first = [0];
    loop {
        match input.read(&mut first) {
            Ok(0) => return Ok(false),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    read_start(
        &mut first.as_slice().chain(input),
        attempt,
        number,
        manifest_id,
    )?;
    Ok(true)
}

/// How the receiver of a new push answered its manifest.
#[cfg(any(target_os = "linux", windows, test))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The receiver keeps the destination locked and waits for start permission.
    Held,
    /// `AlreadyExists` or `StorageFull`. The receiver created no stage or journal.
    Refused(io::ErrorKind),
}

/// Answer the manifest of a new push after every check that can refuse it.
/// Hold the destination lock from those checks until the attempt ends.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn write_held(
    output: &mut impl Write,
    attempt: Attempt,
    number: u64,
    manifest_id: Digest,
) -> io::Result<()> {
    send(output, attempt, number, b"HELD", manifest_id)
}

/// Answer the manifest of a new push that the destination refused. Only a
/// conflict and missing space have an answer. For any other kind send nothing,
/// so that the closed stream ends the attempt.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn write_refusal(
    output: &mut impl Write,
    attempt: Attempt,
    number: u64,
    manifest_id: Digest,
    kind: io::ErrorKind,
) -> io::Result<()> {
    let tag = match kind {
        io::ErrorKind::AlreadyExists | io::ErrorKind::WouldBlock => b"TAKN",
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => b"FULL",
        _ => return Ok(()),
    };
    send(output, attempt, number, tag, manifest_id)
}

#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn read_answer(
    input: &mut impl Read,
    attempt: Attempt,
    number: u64,
    manifest_id: Digest,
) -> io::Result<Answer> {
    let frame = read_frame(input)?;
    for (tag, answer) in [
        (b"HELD", Answer::Held),
        (b"TAKN", Answer::Refused(io::ErrorKind::AlreadyExists)),
        (b"FULL", Answer::Refused(io::ErrorKind::StorageFull)),
    ] {
        if frame == encode(attempt, number, tag, manifest_id) {
            return Ok(answer);
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

/// What the receiver proved about a started job, bound to one query attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum QueryResult {
    /// The final file matched an unexpired receipt and the planned digest.
    Receipt,
    /// The journal records staging only. This does not confirm publication.
    Staging,
}

#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn write_staging(
    output: &mut impl Write,
    attempt: Attempt,
    number: u64,
    manifest: &Manifest<'_>,
) -> io::Result<()> {
    send(output, attempt, number, b"STAG", manifest.id())
}

#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn read_result(
    input: &mut impl Read,
    attempt: Attempt,
    number: u64,
    manifest: &Manifest<'_>,
) -> io::Result<QueryResult> {
    let frame = read_frame(input)?;
    if frame == encode(attempt, number, b"DONE", *manifest.file_digest()) {
        Ok(QueryResult::Receipt)
    } else if frame == encode(attempt, number, b"STAG", manifest.id()) {
        Ok(QueryResult::Staging)
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

fn read_frame(input: &mut impl Read) -> io::Result<[u8; FRAME]> {
    let mut frame = [0; FRAME];
    input.read_exact(&mut frame[..4])?;
    if frame[..4] != (BODY as u32).to_be_bytes() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    input.read_exact(&mut frame[4..])?;
    Ok(frame)
}

fn check(input: &mut impl Read, expected: [u8; FRAME]) -> io::Result<()> {
    if read_frame(input)? != expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NUMBER: u64 = 0x2021_2223_2425_2627;

    fn attempt() -> Attempt {
        Attempt {
            job: 0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0f,
            nonce: 0x1011_1213_1415_1617_1819_1a1b_1c1d_1e1f,
        }
    }

    fn manifest_id() -> Digest {
        std::array::from_fn(|i| 0x30 + i as u8)
    }

    fn confirmed() -> SourceConfirmation {
        SourceConfirmation {
            attempt: attempt(),
            manifest_id: manifest_id(),
        }
    }

    fn frame() -> Vec<u8> {
        let mut frame = vec![0, 0, 0, 76];
        frame.extend(0x00..0x28);
        frame.extend(b"CONF");
        frame.extend(0x30..0x50);
        frame
    }

    fn rejected(input: &[u8]) -> (io::ErrorKind, u64) {
        let mut input = io::Cursor::new(input);
        let error = read(&mut input, attempt(), NUMBER, manifest_id())
            .err()
            .expect("frame accepted");
        (error.kind(), input.position())
    }

    #[test]
    fn completion_requires_one_exact_done_frame_for_the_file() {
        use io::ErrorKind::{InvalidData, UnexpectedEof};

        let digest = std::array::from_fn(|i| 0x80 + i as u8);
        let read_done = |input: &mut &[u8]| read_completion(input, attempt(), NUMBER, digest);
        let mut done = frame();
        done[44..48].copy_from_slice(b"DONE");
        done[48..].copy_from_slice(&digest);

        for end in 0..done.len() {
            assert_eq!(
                read_done(&mut &done[..end]).unwrap_err().kind(),
                UnexpectedEof
            );
        }
        for length in [0u32, 75, 77, u32::MAX] {
            let mut altered = done.clone();
            altered[..4].copy_from_slice(&length.to_be_bytes());
            let mut input = altered.as_slice();
            assert_eq!(read_done(&mut input).unwrap_err().kind(), InvalidData);
            assert_eq!(input, &altered[4..]);
        }
        for at in 4..done.len() {
            let mut altered = done.clone();
            altered[at] ^= 1;
            let mut input = altered.as_slice();
            assert_eq!(read_done(&mut input).unwrap_err().kind(), InvalidData);
            assert!(input.is_empty());
        }

        let mut wrong_tag = done.clone();
        wrong_tag[44..48].copy_from_slice(b"CONF");
        assert_eq!(
            read_done(&mut wrong_tag.as_slice()).unwrap_err().kind(),
            InvalidData
        );
        assert!(
            matches!(read(&mut done.as_slice(), attempt(), NUMBER, digest), Err(e) if e.kind() == InvalidData)
        );

        let stream = [done, frame()].concat();
        let mut input = stream.as_slice();
        read_done(&mut input).unwrap();
        assert_eq!(input, frame());
    }

    #[test]
    fn writes_and_flushes_one_exact_frame() {
        let mut output = io::BufWriter::new(Vec::new());
        write(&mut output, NUMBER, confirmed()).unwrap();
        assert!(output.buffer().is_empty());
        assert_eq!(*output.get_ref(), frame());
    }

    #[test]
    fn reads_the_expected_frame_and_nothing_after_it() {
        let mut input = io::Cursor::new([frame(), frame()].concat());
        for end in [80, 160] {
            let result = read(&mut input, attempt(), NUMBER, manifest_id());
            assert!(result.unwrap() == confirmed());
            assert_eq!(input.position(), end);
        }
    }

    #[test]
    fn rejects_a_wrong_length_before_reading_the_body() {
        for length in [0u32, 75, 77, u32::MAX] {
            let mut input = frame();
            input[..4].copy_from_slice(&length.to_be_bytes());
            assert_eq!(rejected(&input), (io::ErrorKind::InvalidData, 4));
        }
    }

    #[test]
    fn rejects_any_other_job_nonce_number_tag_or_manifest() {
        for at in 4..80 {
            let mut input = frame();
            input[at] ^= 1;
            assert_eq!(rejected(&input), (io::ErrorKind::InvalidData, 80));
        }
    }

    #[test]
    fn start_permission_is_a_flushed_strt_frame_that_confirmation_rejects() {
        let mut start = frame();
        start[44..48].copy_from_slice(b"STRT");
        let mut output = io::BufWriter::new(Vec::new());
        write_start(&mut output, attempt(), NUMBER, manifest_id()).unwrap();
        assert!(output.buffer().is_empty());
        assert_eq!(*output.get_ref(), start);

        let mut input = io::Cursor::new(start.as_slice());
        read_start(&mut input, attempt(), NUMBER, manifest_id()).unwrap();
        assert_eq!(input.position(), 80);
        assert_eq!(rejected(&start), (io::ErrorKind::InvalidData, 80));
        let conf = read_start(&mut frame().as_slice(), attempt(), NUMBER, manifest_id());
        assert_eq!(conf.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn optional_start_distinguishes_clean_eof_from_every_partial_frame() {
        let mut start = frame();
        start[44..48].copy_from_slice(b"STRT");
        let read = |input: &mut &[u8]| read_start_or_eof(input, attempt(), NUMBER, manifest_id());
        assert!(!read(&mut &start[..0]).unwrap());
        for cut in 1..start.len() {
            assert_eq!(
                read(&mut &start[..cut]).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof,
                "cut {cut}"
            );
        }
        for at in 0..start.len() {
            let mut wrong = start.clone();
            wrong[at] ^= 1;
            assert_eq!(
                read(&mut wrong.as_slice()).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "byte {at}"
            );
        }
        start.extend_from_slice(b"next");
        let mut input = start.as_slice();
        assert!(read(&mut input).unwrap());
        assert_eq!(input, b"next");
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn optional_start_retries_interruption_and_preserves_read_errors() {
        struct FailOnce(Option<io::ErrorKind>);
        impl Read for FailOnce {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                match self.0.take() {
                    Some(kind) => Err(kind.into()),
                    None => Ok(0),
                }
            }
        }
        let mut start = Vec::new();
        write_start(&mut start, attempt(), NUMBER, manifest_id()).unwrap();
        let mut input = FailOnce(Some(io::ErrorKind::Interrupted)).chain(start.as_slice());
        assert!(read_start_or_eof(&mut input, attempt(), NUMBER, manifest_id()).unwrap());

        let mut failed = FailOnce(Some(io::ErrorKind::ConnectionReset));
        let error = read_start_or_eof(&mut failed, attempt(), NUMBER, manifest_id()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[test]
    fn answer_accepts_only_a_held_or_refused_manifest_of_this_attempt() {
        use io::ErrorKind::*;

        let read = |frame: &[u8]| read_answer(&mut &frame[..], attempt(), NUMBER, manifest_id());
        let mut held = io::BufWriter::new(Vec::new());
        write_held(&mut held, attempt(), NUMBER, manifest_id()).unwrap();
        assert!(held.buffer().is_empty());
        let mut answers = vec![(held.into_inner().unwrap(), b"HELD", Answer::Held)];
        for (kind, tag, read_as) in [
            (AlreadyExists, b"TAKN", AlreadyExists),
            (WouldBlock, b"TAKN", AlreadyExists),
            (StorageFull, b"FULL", StorageFull),
            (QuotaExceeded, b"FULL", StorageFull),
        ] {
            let mut frame = Vec::new();
            write_refusal(&mut frame, attempt(), NUMBER, manifest_id(), kind).unwrap();
            answers.push((frame, tag, Answer::Refused(read_as)));
        }
        for (answer, tag, expected) in answers {
            let mut plain = frame();
            plain[44..48].copy_from_slice(tag);
            assert_eq!(answer, plain);
            assert_eq!(read(&answer).unwrap(), expected);
            for at in 4..80 {
                let mut other = answer.clone();
                other[at] ^= 1;
                assert_eq!(read(&other).unwrap_err().kind(), InvalidData);
            }
            assert_eq!(read(&answer[..79]).unwrap_err().kind(), UnexpectedEof);
        }
        assert_eq!(read(&frame()).unwrap_err().kind(), InvalidData);
    }

    #[test]
    fn manifest_answers_propagate_flush_errors_and_skip_unrelated_failures() {
        use io::ErrorKind::*;

        #[derive(Default)]
        struct Output(Vec<u8>);

        impl Write for Output {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(BrokenPipe.into())
            }
        }

        let mut held = Output::default();
        let error = write_held(&mut held, attempt(), NUMBER, manifest_id()).unwrap_err();
        assert_eq!(error.kind(), BrokenPipe);
        assert_eq!(held.0.len(), 80);

        for kind in [AlreadyExists, WouldBlock, StorageFull, QuotaExceeded] {
            let mut output = Output::default();
            let error =
                write_refusal(&mut output, attempt(), NUMBER, manifest_id(), kind).unwrap_err();
            assert_eq!(error.kind(), BrokenPipe);
            assert_eq!(output.0.len(), 80);
        }

        for kind in [PermissionDenied, NotFound, InvalidData, Other] {
            let mut output = Output::default();
            write_refusal(&mut output, attempt(), NUMBER, manifest_id(), kind).unwrap();
            assert!(output.0.is_empty());
        }
    }

    #[test]
    fn query_result_accepts_only_this_attempts_receipt_or_staging() {
        use crate::{layout::Layout, manifest::Manifest, plan::plan};

        let canonical = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let receipt = encode(attempt(), NUMBER, b"DONE", *manifest.file_digest());
        let mut staging = io::BufWriter::new(Vec::new());
        write_staging(&mut staging, attempt(), NUMBER, &manifest).unwrap();
        assert!(staging.buffer().is_empty());
        let staging = staging.into_inner().unwrap();
        assert_eq!(
            staging,
            encode(attempt(), NUMBER, b"STAG", manifest.id()).to_vec()
        );
        let read = |frame: &[u8]| read_result(&mut &frame[..], attempt(), NUMBER, &manifest);
        assert_eq!(read(&receipt).unwrap(), QueryResult::Receipt);
        assert_eq!(read(&staging).unwrap(), QueryResult::Staging);
        for frame in [&receipt[..], &staging] {
            for at in 4..80 {
                let mut other = frame.to_vec();
                other[at] ^= 1;
                assert_eq!(read(&other).unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
            assert_eq!(
                read(&frame[..79]).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        for (tag, digest) in [
            (b"DONE", manifest.id()),
            (b"STAG", *manifest.file_digest()),
            (b"CONF", manifest.id()),
        ] {
            let frame = encode(attempt(), NUMBER, tag, digest);
            assert_eq!(read(&frame).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn query_result_consumes_only_one_complete_frame() {
        use crate::{layout::Layout, plan::plan};

        let canonical = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        for (tag, digest, expected) in [
            (b"DONE", *manifest.file_digest(), QueryResult::Receipt),
            (b"STAG", manifest.id(), QueryResult::Staging),
        ] {
            let mut wire = frame();
            wire[44..48].copy_from_slice(tag);
            wire[48..].copy_from_slice(&digest);
            for cut in 0..wire.len() {
                let error =
                    read_result(&mut &wire[..cut], attempt(), NUMBER, &manifest).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "cut {cut}");
            }

            wire.extend_from_slice(b"next");
            let mut input = wire.as_slice();
            assert_eq!(
                read_result(&mut input, attempt(), NUMBER, &manifest).unwrap(),
                expected
            );
            assert_eq!(input, b"next");

            for length in [0_u32, 75, 77, u32::MAX] {
                wire[..4].copy_from_slice(&length.to_be_bytes());
                let mut input = wire.as_slice();
                let error = read_result(&mut input, attempt(), NUMBER, &manifest).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                assert_eq!(input, &wire[4..]);
            }
        }
    }

    #[test]
    fn truncation_and_stream_errors_propagate() {
        let frame = frame();
        for end in 0..frame.len() {
            assert_eq!(rejected(&frame[..end]).0, io::ErrorKind::UnexpectedEof);
        }
        let mut short = [0; 79];
        let result = write(&mut &mut short[..], NUMBER, confirmed());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WriteZero);
    }
}
