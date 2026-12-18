pub mod header;

use super::{Bitmap, checkpoint::MAX_BATCH};
use crate::layout::Layout;
use std::io;

// Fixed slots keep a damaged count from shifting the next record boundary.
// LCP1 | generation:u64 BE | count:u8 | 16 zero-padded u32 BE slots | BLAKE3
const HEADER: usize = 13;
const BODY: usize = HEADER + 4 * MAX_BATCH;
pub const RECORD: usize = BODY + 32;

pub fn encode(layout: Layout, generation: u64, indices: &[u32]) -> io::Result<[u8; RECORD]> {
    if generation == 0 || indices.is_empty() || indices.len() > MAX_BATCH {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut bytes = [0; RECORD];
    bytes[..4].copy_from_slice(b"LCP1");
    bytes[4..12].copy_from_slice(&generation.to_be_bytes());
    bytes[12] = indices.len() as u8;
    for (pos, &index) in indices.iter().enumerate() {
        if index >= layout.count() || indices[..pos].contains(&index) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let start = HEADER + 4 * pos;
        bytes[start..start + 4].copy_from_slice(&index.to_be_bytes());
    }
    let checksum = blake3::hash(&bytes[..BODY]);
    bytes[BODY..].copy_from_slice(checksum.as_bytes());
    Ok(bytes)
}

/// Recorded candidates still require rehashing with super::recover.
#[derive(Debug)]
pub struct Replay {
    pub generation: u64,
    pub recorded: Vec<u32>,
    pub valid_bytes: usize,
}

pub(super) struct ReplayState {
    pub(super) result: Replay,
    layout: Layout,
    seen: Bitmap,
}

impl ReplayState {
    pub(super) fn new(layout: Layout, previous: u64) -> Self {
        Self {
            result: Replay {
                generation: previous,
                recorded: Vec::new(),
                valid_bytes: 0,
            },
            layout,
            seen: Bitmap::new(layout.count(), 0, [0; 32]),
        }
    }

    pub(super) fn delta(&mut self, record: &[u8]) -> io::Result<()> {
        let invalid = io::ErrorKind::InvalidData;
        let layout = self.layout;
        let generation = self.result.generation.checked_add(1).ok_or(invalid)?;
        let mut prefix = [0; 12];
        prefix[..4].copy_from_slice(b"LCP1");
        prefix[4..].copy_from_slice(&generation.to_be_bytes());
        let n = record.len().min(prefix.len());
        if record[..n] != prefix[..n] || self.result.recorded.len() == layout.count() as usize {
            return Err(invalid.into());
        }
        if record.len() < HEADER {
            return Ok(());
        }
        let count = usize::from(record[12]);
        if !(1..=MAX_BATCH).contains(&count)
            || self.result.recorded.len() + count > layout.count() as usize
        {
            return Err(invalid.into());
        }
        let end = HEADER + 4 * count;
        let mut batch = [0; MAX_BATCH];
        let (indices, partial) = record[HEADER..end.min(record.len())].as_chunks::<4>();
        for (slot, raw) in batch.iter_mut().zip(indices) {
            let index = u32::from_be_bytes(*raw);
            if index >= layout.count() || self.seen.has(index) {
                return Err(invalid.into());
            }
            self.seen.set(index, true);
            *slot = index;
        }
        if record.len() < end {
            // A torn big-endian index must still admit a legal completion.
            if !partial.is_empty()
                && !self
                    .seen
                    .missing()
                    .any(|index| index.to_be_bytes().starts_with(partial))
            {
                return Err(invalid.into());
            }
            return Ok(());
        }
        let canonical = encode(layout, generation, &batch[..count]).map_err(|_| invalid)?;
        if record != &canonical[..record.len()] {
            return Err(invalid.into());
        }
        if record.len() < RECORD {
            return Ok(());
        }
        self.result.recorded.extend_from_slice(&batch[..count]);
        self.result.generation = generation;
        self.result.valid_bytes += RECORD;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn correct(
        &mut self,
        rest: &[u8],
        journal_prefix_hasher: &blake3::Hasher,
    ) -> io::Result<()> {
        let invalid = io::ErrorKind::InvalidData;
        let generation = self.result.generation.checked_add(1).ok_or(invalid)?;
        let mut expected = [b"LCS1".as_slice(), &generation.to_be_bytes()].concat();
        let body = expected.len() + self.seen.bits.len();
        let len = body + blake3::OUT_LEN;
        let rest = &rest[..rest.len().min(len)];
        let bits = rest
            .get(expected.len()..body.min(rest.len()))
            .unwrap_or_default();
        expected.extend(
            bits.iter()
                .zip(&self.seen.bits)
                .map(|(bit, seen)| bit & seen),
        );
        if expected.len() == body {
            let checksum = journal_prefix_hasher.clone().update(&expected).finalize();
            expected.extend(checksum.as_bytes());
        }
        if !expected.starts_with(rest) {
            return Err(invalid.into());
        }
        if rest.len() < len {
            return Ok(());
        }
        self.seen.bits.copy_from_slice(bits);
        self.result.recorded = (0..self.layout.count())
            .filter(|&index| self.seen.has(index))
            .collect();
        self.result.generation = generation;
        self.result.valid_bytes += len;
        Ok(())
    }
}

/// Replay one checkpoint stream after validating the job binding separately.
/// Preserve the original evidence. Only complete records advance valid_bytes.
pub fn replay(layout: Layout, previous: u64, bytes: &[u8]) -> io::Result<Replay> {
    let mut state = ReplayState::new(layout, previous);
    for record in bytes.chunks(RECORD) {
        state.delta(record)?;
    }
    Ok(state.result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> Layout {
        Layout::new(16 * 4_194_304).unwrap()
    }

    #[test]
    fn torn_generation_must_match_the_next_generation() {
        let record = encode(layout(), 255, &[0]).unwrap();
        let prefix = &record[..11];
        assert_eq!(replay(layout(), 254, prefix).unwrap().valid_bytes, 0);
        assert_eq!(
            replay(layout(), 255, prefix).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn full_batch_uses_fixed_big_endian_slots() {
        let indices: Vec<_> = (0..16).rev().collect();
        let bytes = encode(layout(), 1, &indices).unwrap();
        assert_eq!(bytes.len(), 109);
        assert_eq!(&bytes[..17], b"LCP1\0\0\0\0\0\0\0\x01\x10\0\0\0\x0f");
        assert_eq!(replay(layout(), 0, &bytes).unwrap().recorded, indices);
    }

    #[test]
    fn replay_rejects_a_torn_header_after_all_chunks_are_recorded() {
        let layout = Layout::new(1).unwrap();
        let mut bytes = encode(layout, 1, &[0]).unwrap().to_vec();
        assert_eq!(replay(layout, 0, &bytes).unwrap().recorded, [0]);

        bytes.push(b'L');
        assert_eq!(
            replay(layout, 0, &bytes).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn every_cut_keeps_only_complete_generations() {
        let first = encode(layout(), 8, &[4, 0]).unwrap();
        let second = encode(layout(), 9, &[2]).unwrap();
        let bytes = [first, second].concat();
        for end in 0..=bytes.len() {
            let result = replay(layout(), 7, &bytes[..end]).unwrap();
            let complete = end / RECORD;
            assert_eq!(result.generation, 7 + complete as u64);
            assert_eq!(result.valid_bytes, complete * RECORD);
            assert_eq!(result.recorded, &[4, 0, 2][..[0, 2, 3][complete]]);
        }
    }

    #[test]
    fn torn_tail_rejects_nonzero_padding_before_the_checksum() {
        let mut record = encode(layout(), 1, &[3]).unwrap();
        record[BODY - 1] = 1;
        assert_eq!(
            replay(layout(), 0, &record[..BODY]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn torn_index_must_allow_an_unused_chunk() {
        let mut record = encode(layout(), 1, &[0]).unwrap();
        for len in 1..4 {
            record[HEADER + len - 1] = 1;
            let tail = &record[..HEADER + len];
            assert_eq!(
                replay(layout(), 0, tail).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            record[HEADER + len - 1] = 0;
        }

        // Only index 256 starts with 00 00 01 in this layout.
        let layout = Layout::new(257 * 4_194_304).unwrap();
        let first = encode(layout, 1, &[256]).unwrap();
        let next = encode(layout, 2, &[256]).unwrap();
        let tail = &next[..HEADER + 3];
        assert_eq!(replay(layout, 1, tail).unwrap().valid_bytes, 0);
        let duplicate = [first.as_slice(), tail].concat();
        assert_eq!(
            replay(layout, 0, &duplicate).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn torn_header_count_must_fit_the_remaining_chunks() {
        let first = encode(layout(), 1, &[0]).unwrap();
        let next = encode(layout(), 2, &[1, 2]).unwrap();
        let bytes = [first.as_slice(), &next[..HEADER]].concat();
        let three = Layout::new(3 * 4_194_304).unwrap();
        let two = Layout::new(2 * 4_194_304).unwrap();
        assert_eq!(replay(three, 0, &bytes).unwrap().valid_bytes, RECORD);
        assert_eq!(
            replay(two, 0, &bytes).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn no_corrupted_record_can_be_mistaken_for_a_torn_tail() {
        let original = encode(layout(), 1, &[3]).unwrap();
        for i in 0..RECORD {
            let mut damaged = original;
            damaged[i] ^= 1;
            assert!(replay(layout(), 0, &damaged).is_err(), "offset {i}");
        }
        assert!(replay(layout(), 0, b"bad").is_err());
    }

    #[test]
    fn torn_tail_must_match_the_available_checksum_bytes() {
        let mut record = encode(layout(), 1, &[3]).unwrap();
        record[RECORD - 2] ^= 1;
        assert_eq!(
            replay(layout(), 0, &record[..RECORD - 1])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn reject_inconsistent_evidence_even_with_valid_checksums() {
        let first = encode(layout(), 1, &[0]).unwrap();
        for (generation, index) in [(1, 1), (3, 1), (2, 0)] {
            let next = encode(layout(), generation, &[index]).unwrap();
            assert!(replay(layout(), 0, &[first, next].concat()).is_err());
        }
        assert!(replay(Layout::new(0).unwrap(), 0, &first).is_err());
        assert!(replay(layout(), u64::MAX, &first).is_err());
        for invalid in [&[][..], &[0, 0], &[16], &[0; 17]] {
            assert!(encode(layout(), 1, invalid).is_err());
        }
    }

    #[test]
    fn torn_index_cannot_reuse_a_chunk_in_the_same_batch() {
        let larger = Layout::new(258 * 4_194_304).unwrap();
        let record = encode(larger, 1, &[256, 257]).unwrap();
        let tail = &record[..HEADER + 4 + 3];
        assert_eq!(replay(larger, 0, tail).unwrap().valid_bytes, 0);

        let smaller = Layout::new(257 * 4_194_304).unwrap();
        assert_eq!(
            replay(smaller, 0, tail).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
