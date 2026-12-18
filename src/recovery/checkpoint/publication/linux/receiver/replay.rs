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
    let mut checkpoints = journal::ReplayState::new(layout, 0);
    let mut valid_end = header.consumed;
    let mut hash = blake3::Hasher::new();
    hash.update(&bytes[..valid_end]);
    let staging = loop {
        let rest = &bytes[valid_end..];
        if rest.starts_with(b"LCP") {
            checkpoints.delta(&rest[..rest.len().min(journal::RECORD)])?;
        } else if rest.starts_with(b"LCS") {
            checkpoints.correct(rest, &hash)?;
        } else {
            break b"LC".starts_with(rest);
        }
        let end = header.consumed + checkpoints.result.valid_bytes;
        if end == valid_end {
            break true;
        }
        hash.update(&bytes[valid_end..end]);
        valid_end = end;
    };
    let mut result = ReceiverReplay {
        valid_end,
        checkpoints: checkpoints.result,
        header,
        publication: Publication::Staging,
    };
    if staging {
        return Ok(result);
    }
    if result.checkpoints.recorded.len() != layout.count() as usize {
        return Err(io::ErrorKind::InvalidData.into());
    }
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

#[cfg(test)]
mod tests {
    use super::super::{super::tests::fixture_binding, encode};
    use super::*;
    use crate::{
        layout::{CHUNK_SIZE, Layout},
        manifest::{Digest, Manifest},
        plan::plan,
        recovery::checkpoint::publication::PARTIAL_PREFIX,
    };
    use std::{fs::File, io::Read};

    fn recorded() -> io::Result<(Vec<u8>, Layout, Digest)> {
        let size = 2 * u64::from(CHUNK_SIZE) + 1;
        let layout = Layout::new(size).unwrap();
        let canonical = plan(&mut io::repeat(0).take(size), layout, None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let name = format!("{PARTIAL_PREFIX}{:032x}", 1);
        let stage = File::open(std::env::temp_dir())?;
        let mut bytes = encode(&fixture_binding(&manifest), &canonical, &name, &stage)?;
        bytes.extend(journal::encode(layout, 1, &[0, 1])?);
        Ok((bytes, layout, *manifest.file_digest()))
    }

    fn seal(bytes: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
        bytes.extend(tag);
        bytes.extend_from_slice(payload);
        bytes.extend(blake3::hash(bytes).as_bytes());
    }

    fn correction(bytes: &mut Vec<u8>, generation: u64, bits: u8) {
        let payload = [&generation.to_be_bytes()[..], &[bits]].concat();
        seal(bytes, b"LCS1", &payload);
    }

    fn invalid(bytes: &[u8]) -> bool {
        matches!(replay(bytes), Err(e) if e.kind() == io::ErrorKind::InvalidData)
    }

    #[test]
    fn correction_replaces_recorded_chunks_and_a_cleared_chunk_can_return() -> io::Result<()> {
        let (mut bytes, layout, digest) = recorded()?;
        let header = replay(&bytes)?.header.consumed;
        let mut cuts = vec![(header, 0, vec![]), (bytes.len(), 1, vec![0, 1])];
        correction(&mut bytes, 2, 0b010);
        cuts.push((bytes.len(), 2, vec![1]));
        correction(&mut bytes, 3, 0b010);
        cuts.push((bytes.len(), 3, vec![1]));
        bytes.extend(journal::encode(layout, 4, &[0, 2])?);
        cuts.push((bytes.len(), 4, vec![1, 0, 2]));
        seal(&mut bytes, b"LCI1", &digest);
        cuts.push((bytes.len(), 4, vec![1, 0, 2]));
        seal(&mut bytes, b"LCR1", &[]);
        cuts.push((bytes.len(), 4, vec![1, 0, 2]));

        assert_eq!(replay(&bytes)?.publication, Publication::Receipt);
        for end in header..=bytes.len() {
            let result = replay(&bytes[..end])?;
            let (valid_end, generation, recorded) =
                cuts.iter().rev().find(|cut| cut.0 <= end).unwrap();
            assert_eq!(result.valid_end, *valid_end, "cut {end}");
            assert_eq!(result.checkpoints.generation, *generation, "cut {end}");
            assert_eq!(&result.checkpoints.recorded, recorded, "cut {end}");
        }
        for index in header..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[index] ^= 1;
            assert!(invalid(&damaged), "offset {index}");
        }

        bytes.truncate(header);
        correction(&mut bytes, 1, 0);
        bytes.extend(journal::encode(layout, 2, &[2])?);
        let result = replay(&bytes)?;
        assert_eq!(result.valid_end, bytes.len());
        assert_eq!(result.checkpoints.recorded, [2]);
        Ok(())
    }

    #[test]
    fn correction_only_clears_current_chunks_at_the_next_generation() -> io::Result<()> {
        let (base, layout, digest) = recorded()?;
        for (generation, bits) in [(2, 0b100), (2, 0b1000), (1, 0b10), (3, 0b10)] {
            let mut bytes = base.clone();
            correction(&mut bytes, generation, bits);
            for end in base.len() + 13..=bytes.len() {
                assert!(invalid(&bytes[..end]), "{generation} {bits:#b} cut {end}");
            }
        }

        let mut unbound = base.clone();
        unbound.extend(b"LCS1\0\0\0\0\0\0\0\x02\x02");
        unbound.extend(blake3::hash(&unbound[base.len()..]).as_bytes());
        assert!(invalid(&unbound));
        let mut torn = base.clone();
        correction(&mut torn, 2, 0b010);
        torn.pop();
        *torn.last_mut().unwrap() ^= 1;
        assert!(invalid(&torn));

        let mut corrected = base.clone();
        correction(&mut corrected, 2, 0b010);
        let mut duplicate = corrected.clone();
        duplicate.extend(journal::encode(layout, 3, &[1])?);
        assert!(invalid(&duplicate));
        let mut restored = corrected.clone();
        correction(&mut restored, 3, 0b011);
        assert!(invalid(&restored));

        let mut published = base;
        published.extend(journal::encode(layout, 2, &[2])?);
        seal(&mut published, b"LCI1", &digest);
        for suffix in [&b"LCS"[..], b"LCS1"] {
            assert!(invalid(&[&published[..], suffix].concat()));
        }
        correction(&mut published, 3, 0b111);
        assert!(invalid(&published));
        Ok(())
    }
}
