//! Canonical manifest transfer as ordered control frames on SSH stdio.

use super::{Digest, HEADER, MAX_ENCODED, Manifest};
use crate::layout::{CHUNK_SIZE, MAX_SIZE};
use crate::recovery::checkpoint::batch::Attempt;
use std::io::{self, Read, Write};

const MAX_CHUNKS: usize = MAX_SIZE.div_ceil(CHUNK_SIZE as u64) as usize;
const MAX_FRAME: usize = 65_536;
const FRAME_HEADER: usize = 16 + 16 + 8 + 4 + 4;
const CAPACITY: usize = MAX_FRAME - FRAME_HEADER;

/// Write one manifest in frames with a big-endian u32 body length.
/// Each body carries the job, nonce, request number, byte offset and total
/// byte count in big-endian order, followed by up to 65,488 canonical bytes.
pub fn write(
    output: &mut impl Write,
    attempt: Attempt,
    number: u64,
    manifest: &Manifest,
) -> io::Result<()> {
    let bytes = manifest.canonical;
    for (index, chunk) in bytes.chunks(CAPACITY).enumerate() {
        let mut head = Vec::with_capacity(4 + FRAME_HEADER);
        head.extend(((FRAME_HEADER + chunk.len()) as u32).to_be_bytes());
        head.extend(attempt.job.to_be_bytes());
        head.extend(attempt.nonce.to_be_bytes());
        head.extend(number.to_be_bytes());
        head.extend(((index * CAPACITY) as u32).to_be_bytes());
        head.extend((bytes.len() as u32).to_be_bytes());
        output.write_all(&head)?;
        output.write_all(chunk)?;
    }
    output.flush()
}

#[derive(Debug)]
pub enum ReadError {
    Io(io::Error),
    InvalidFrame,
    Manifest(super::Error),
}

impl From<io::Error> for ReadError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Read exactly one manifest and return its validated canonical bytes.
pub fn read(
    input: &mut impl Read,
    attempt: Attempt,
    number: u64,
    expected: Option<&Digest>,
) -> Result<Vec<u8>, ReadError> {
    let mut announced = None;
    let mut bytes = Vec::new();
    while announced != Some(bytes.len()) {
        let mut head = [0; 4 + FRAME_HEADER];
        input.read_exact(&mut head[..4])?;
        let length = u32::from_be_bytes(head[..4].try_into().unwrap()) as usize;
        if !(FRAME_HEADER + 1..=MAX_FRAME).contains(&length) {
            return Err(ReadError::InvalidFrame);
        }
        input.read_exact(&mut head[4..])?;
        let job = u128::from_be_bytes(head[4..20].try_into().unwrap());
        let nonce = u128::from_be_bytes(head[20..36].try_into().unwrap());
        let request = u64::from_be_bytes(head[36..44].try_into().unwrap());
        let offset = u32::from_be_bytes(head[44..48].try_into().unwrap()) as usize;
        let claimed = u32::from_be_bytes(head[48..].try_into().unwrap()) as usize;
        let total = *announced.get_or_insert(claimed);
        if (job, nonce, request) != (attempt.job, attempt.nonce, number)
            || claimed != total
            || !(HEADER..=MAX_ENCODED).contains(&total)
            || !(total - HEADER).is_multiple_of(size_of::<Digest>())
            || (total - HEADER) / size_of::<Digest>() > MAX_CHUNKS
            || offset != bytes.len()
            || length != FRAME_HEADER + CAPACITY.min(total - offset)
        {
            return Err(ReadError::InvalidFrame);
        }
        bytes.reserve_exact(total - offset);
        bytes.resize(offset + length - FRAME_HEADER, 0);
        input.read_exact(&mut bytes[offset..])?;
    }
    Manifest::parse(&bytes, expected).map_err(ReadError::Manifest)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::Layout;
    use crate::manifest::{Error, encode};
    use std::io::{BufWriter, ErrorKind};

    const ATTEMPT: Attempt = Attempt { job: 7, nonce: 9 };
    const TOTAL: u32 = 50 + 4096 * 32;

    fn canonical() -> Vec<u8> {
        let layout = Layout::new(4096 * u64::from(CHUNK_SIZE)).unwrap();
        let chunks: Vec<Digest> = (0..4096u32)
            .map(|index| {
                let mut digest = [0; 32];
                digest[..4].copy_from_slice(&index.to_be_bytes());
                digest
            })
            .collect();
        encode(layout, &[7; 32], &chunks).unwrap()
    }

    fn head(length: u32, attempt: Attempt, number: u64, offset: u32, total: u32) -> Vec<u8> {
        let mut head = length.to_be_bytes().to_vec();
        head.extend(attempt.job.to_be_bytes());
        head.extend(attempt.nonce.to_be_bytes());
        head.extend(number.to_be_bytes());
        head.extend(offset.to_be_bytes());
        head.extend(total.to_be_bytes());
        head
    }

    fn frame(offset: u32, bytes: &[u8]) -> Vec<u8> {
        let length = 48 + bytes.len() as u32;
        let mut frame = head(length, ATTEMPT, 3, offset, TOTAL);
        frame.extend(bytes);
        frame
    }

    #[test]
    fn transfer_a_manifest_over_64_kib_in_full_ordered_frames() {
        let bytes = canonical();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let mut output = BufWriter::with_capacity(1 << 20, Vec::new());
        write(&mut output, ATTEMPT, 3, &manifest).unwrap();

        let mut wire = frame(0, &bytes[..65_488]);
        wire.extend(frame(65_488, &bytes[65_488..130_976]));
        wire.extend(frame(130_976, &bytes[130_976..]));
        assert_eq!(output.get_ref(), &wire);

        let mut input = [wire.as_slice(), b"next"].concat();
        let mut rest = input.as_slice();
        assert_eq!(read(&mut rest, ATTEMPT, 3, Some(&[7; 32])).unwrap(), bytes);
        assert_eq!(rest, b"next");

        input.truncate(wire.len());
        let error = read(&mut input.as_slice(), ATTEMPT, 3, Some(&[8; 32])).unwrap_err();
        assert!(matches!(
            error,
            ReadError::Manifest(Error::ExpectationMismatch)
        ));
        input[53] = 2;
        let error = read(&mut input.as_slice(), ATTEMPT, 3, None).unwrap_err();
        assert!(matches!(
            error,
            ReadError::Manifest(Error::UnsupportedVersion)
        ));
    }

    #[test]
    fn a_valid_frame_cannot_override_the_manifest_chunk_count() {
        let size = u64::from(CHUNK_SIZE);
        let layout = Layout::new(size).unwrap();
        let mut bytes = encode(layout, &[7; 32], &[[8; 32]]).unwrap();
        let total = bytes.len() as u32;
        for claimed_size in [0, size + 1] {
            bytes[2..10].copy_from_slice(&claimed_size.to_be_bytes());
            assert_eq!(
                Manifest::parse(&bytes, None).unwrap_err(),
                Error::InvalidLayout
            );
            let mut input = head(48 + total, ATTEMPT, 3, 0, total);
            input.extend(&bytes);
            input.extend(b"next");
            let mut rest = input.as_slice();
            assert!(matches!(
                read(&mut rest, ATTEMPT, 3, None),
                Err(ReadError::Manifest(Error::InvalidLayout))
            ));
            assert_eq!(rest, b"next");
        }
    }

    #[test]
    fn reject_a_wrong_final_frame_length_before_reading_payload() {
        let bytes = canonical();
        let mut prefix = frame(0, &bytes[..65_488]);
        prefix.extend(frame(65_488, &bytes[65_488..130_976]));
        let final_payload = &bytes[130_976..];
        let length = 48 + final_payload.len() as u32;
        for claimed in [length - 1, length + 1] {
            let mut input = prefix.clone();
            input.extend(head(claimed, ATTEMPT, 3, 130_976, TOTAL));
            input.extend(final_payload);
            let mut rest = input.as_slice();
            assert!(matches!(
                read(&mut rest, ATTEMPT, 3, None),
                Err(ReadError::InvalidFrame)
            ));
            assert_eq!(rest, final_payload);
        }
    }

    #[test]
    fn reject_a_malformed_frame_before_reading_its_bytes() {
        let first = frame(0, &canonical()[..65_488]);
        let other_job = Attempt { job: 8, nonce: 9 };
        let other_nonce = Attempt { job: 7, nonce: 10 };
        let next = |length, attempt, number, offset, total| {
            [first.clone(), head(length, attempt, number, offset, total)].concat()
        };
        for (case, mut input) in [
            ("other job", next(65_536, other_job, 3, 65_488, TOTAL)),
            ("other nonce", next(65_536, other_nonce, 3, 65_488, TOTAL)),
            ("other number", next(65_536, ATTEMPT, 4, 65_488, TOTAL)),
            ("repeated offset", next(65_536, ATTEMPT, 3, 0, TOTAL)),
            ("skipped offset", next(65_536, ATTEMPT, 3, 130_976, TOTAL)),
            (
                "impossible count",
                head(65_536, ATTEMPT, 3, 0, 50 + 262_145 * 32),
            ),
            ("partial digest", head(65_536, ATTEMPT, 3, 0, TOTAL + 1)),
            ("new total", next(65_536, ATTEMPT, 3, 65_488, TOTAL + 32)),
            ("short middle", next(65_535, ATTEMPT, 3, 65_488, TOTAL)),
            ("oversized frame", 65_537u32.to_be_bytes().to_vec()),
            ("empty payload", 48u32.to_be_bytes().to_vec()),
            ("late start", head(65_536, ATTEMPT, 3, 65_488, TOTAL)),
            ("short total", head(97, ATTEMPT, 3, 0, 49)),
            ("long total", head(65_536, ATTEMPT, 3, 0, (9 << 20) + 1)),
        ] {
            input.extend(b"unread");
            let mut rest = input.as_slice();
            let error = read(&mut rest, ATTEMPT, 3, None).unwrap_err();
            assert_eq!(rest, b"unread", "{case}");
            assert!(
                matches!(error, ReadError::InvalidFrame),
                "{case}: {error:?}"
            );
        }

        let truncated = next(65_536, ATTEMPT, 3, 65_488, TOTAL);
        let error = read(&mut truncated.as_slice(), ATTEMPT, 3, None).unwrap_err();
        assert!(matches!(error, ReadError::Io(e) if e.kind() == ErrorKind::UnexpectedEof));
    }
}
