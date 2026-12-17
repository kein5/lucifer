//! Fixed-size ranges from the v1 manifest.

pub const CHUNK_SIZE: u32 = 4 * 1024 * 1024;
pub const MAX_SIZE: u64 = 1 << 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    size: u64,
}

impl Layout {
    pub fn new(size: u64) -> Option<Self> {
        (size <= MAX_SIZE).then_some(Self { size })
    }

    pub fn size(self) -> u64 {
        self.size
    }

    pub fn count(self) -> u32 {
        // MAX_SIZE bounds this quotient to 2^18.
        self.size.div_ceil(u64::from(CHUNK_SIZE)) as u32
    }

    /// Return the exact half-open byte range, rejecting unassigned indices.
    pub fn range(self, index: u32) -> Option<std::ops::Range<u64>> {
        let start = u64::from(index).checked_mul(u64::from(CHUNK_SIZE))?;
        if start >= self.size {
            return None;
        }
        let end = start.checked_add(u64::from(CHUNK_SIZE))?;
        Some(start..end.min(self.size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_cover_the_file_once() {
        let chunk = 4_194_304;
        let limit = 1_099_511_627_776;
        for (size, count) in [
            (0, 0),
            (1, 1),
            (chunk / 2, 1),
            (chunk - 1, 1),
            (chunk, 1),
            (chunk + 1, 2),
            (2 * chunk, 2),
            (u64::from(u32::MAX), 1_024),
            (limit - chunk, 262_143),
            (limit - chunk + 1, 262_144),
            (limit - 1, 262_144),
            (limit, 262_144),
        ] {
            let layout = Layout::new(size).unwrap();
            assert_eq!(layout.size(), size);
            assert_eq!(layout.count(), count);
            let mut offset = 0;
            for index in 0..count {
                let range = layout.range(index).unwrap();
                assert_eq!(range.start, offset);
                assert_eq!(range.end, size.min(offset + chunk));
                offset = range.end;
            }
            assert_eq!(offset, size);
            assert_eq!(layout.range(count), None);
            assert_eq!(layout.range(1 << 31), None);
            assert_eq!(layout.range(u32::MAX), None);
        }
    }

    #[test]
    fn oversized_files_are_rejected_before_rounding() {
        assert_eq!(Layout::new(1_099_511_627_777), None);
        assert_eq!(Layout::new((1_u64 << 32) * 4_194_304), None);
        assert_eq!(Layout::new(u64::MAX), None);
    }
}
