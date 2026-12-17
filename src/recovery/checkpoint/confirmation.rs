//! Exchange start permission, source and publication confirmations on an authenticated stream.
//! A big-endian u32 body length precedes the job, nonce, control request number
//! (all big-endian), then `STRT` or `CONF` and the manifest ID, or `DONE` and the file digest.
//! Abort the attempt on error. Without a valid completion, the sender must query the receiver.

use super::{Digest, SourceConfirmation, batch::Attempt};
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

fn check(input: &mut impl Read, expected: [u8; FRAME]) -> io::Result<()> {
    let mut frame = [0; FRAME];
    input.read_exact(&mut frame[..4])?;
    if frame[..4] != expected[..4] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    input.read_exact(&mut frame[4..])?;
    if frame != expected {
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
