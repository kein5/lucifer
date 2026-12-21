use crate::{manifest::Manifest, recovery::journal};
use std::io;

#[derive(Debug, PartialEq, Eq)]
pub enum Publication {
    Staging,
    Intent,
    Receipt,
}

pub struct Replay {
    pub checkpoints: journal::Replay,
    pub publication: Publication,
    pub valid_end: usize,
}

/// Replay records after a validated receiver header. Pass the entire bounded
/// journal, the decoded header length and its manifest. The header participates
/// in the checksums. Rehash recorded chunks before reuse.
pub fn replay(bytes: &[u8], header_len: usize, manifest: &Manifest<'_>) -> io::Result<Replay> {
    if header_len == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let layout = manifest.layout();
    let mut checkpoints = journal::ReplayState::new(layout, 0);
    let mut valid_end = header_len;
    let mut hash = blake3::Hasher::new();
    hash.update(bytes.get(..valid_end).ok_or(io::ErrorKind::InvalidData)?);
    let staging = loop {
        let rest = &bytes[valid_end..];
        if rest.starts_with(b"LCP") {
            checkpoints.delta(&rest[..rest.len().min(journal::RECORD)])?;
        } else if rest.starts_with(b"LCS") {
            checkpoints.correct(rest, &hash)?;
        } else {
            break b"LC".starts_with(rest);
        }
        let end = header_len + checkpoints.result.valid_bytes;
        if end == valid_end {
            break true;
        }
        hash.update(&bytes[valid_end..end]);
        valid_end = end;
    };
    let mut result = Replay {
        valid_end,
        checkpoints: checkpoints.result,
        publication: Publication::Staging,
    };
    if staging {
        return Ok(result);
    }
    if result.checkpoints.recorded.len() != layout.count() as usize {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let digest = *manifest.file_digest();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{layout::Layout, manifest};

    #[test]
    fn correction_is_bound_to_the_entire_receiver_header() -> io::Result<()> {
        let canonical = manifest::encode(Layout::new(1).unwrap(), &[7; 32], &[[7; 32]]).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let mut bytes = b"job and stage identity".to_vec();
        let header_len = bytes.len();
        assert!(
            matches!(replay(&[], 0, &manifest), Err(e) if e.kind() == io::ErrorKind::InvalidData)
        );
        assert!(matches!(
            replay(&bytes, header_len + 1, &manifest),
            Err(e) if e.kind() == io::ErrorKind::InvalidData
        ));
        bytes.extend(journal::encode(manifest.layout(), 1, &[0])?);
        bytes.extend(b"LCS1\0\0\0\0\0\0\0\x02\0");
        bytes.extend(blake3::hash(&bytes).as_bytes());
        let saved = replay(&bytes, header_len, &manifest)?;
        assert_eq!(saved.publication, Publication::Staging);
        assert_eq!(saved.valid_end, bytes.len());
        assert!(saved.checkpoints.recorded.is_empty());
        bytes[header_len - 1] ^= 1;
        assert!(matches!(
            replay(&bytes, header_len, &manifest),
            Err(e) if e.kind() == io::ErrorKind::InvalidData
        ));
        Ok(())
    }
}
