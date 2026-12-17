use super::{ReceiverHeader, decode};
use crate::recovery::journal;
use std::io;

#[derive(Debug, PartialEq, Eq)]
pub enum Publication {
    Staging,
    Intent,
    Receipt,
}

pub struct ReceiverReplay<'a> {
    pub header: ReceiverHeader<'a>,
    pub checkpoints: journal::Replay,
    pub publication: Publication,
    pub valid_end: usize,
}

/// Inspect a bounded journal without modifying it. Recheck the binding and
/// file identities under lock before repair. Recorded chunks still need rehashing.
pub fn replay(bytes: &[u8]) -> io::Result<ReceiverReplay<'_>> {
    let header = decode(bytes)?;
    let layout = header.manifest.layout();
    let records = &bytes[header.consumed..];
    let delta_len = records
        .chunks(journal::RECORD)
        .take_while(|record| record.starts_with(b"LCP"))
        .map(<[u8]>::len)
        .sum();
    let (deltas, tail) = records.split_at(delta_len);
    let checkpoints = journal::replay(layout, 0, deltas)?;
    let mut result = ReceiverReplay {
        valid_end: header.consumed + checkpoints.valid_bytes,
        header,
        checkpoints,
        publication: Publication::Staging,
    };
    if b"LC".starts_with(tail) {
        return Ok(result);
    }
    if result.checkpoints.recorded.len() != layout.count() as usize {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut hash = blake3::Hasher::new();
    hash.update(&bytes[..result.valid_end]);
    let digest = *result.header.manifest.file_digest();
    for (tag, payload, state) in [
        (b"LCI1", digest.as_slice(), Publication::Intent),
        (b"LCR1", &[][..], Publication::Receipt),
    ] {
        let checksum = hash.update(tag).update(payload).finalize();
        let expected = [tag.as_slice(), payload, checksum.as_bytes()].concat();
        let rest = &bytes[result.valid_end..];
        if rest.len() < expected.len() && expected.starts_with(rest) {
            return Ok(result);
        }
        if !rest.starts_with(&expected) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        result.valid_end += expected.len();
        hash.update(checksum.as_bytes());
        result.publication = state;
    }
    if result.valid_end != bytes.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(result)
}
