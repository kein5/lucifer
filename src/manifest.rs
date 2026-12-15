//! Borrowed view of an untrusted v1 manifest. Parsing checks structure only.

use crate::layout::{CHUNK_SIZE, Layout};

pub type Digest = [u8; 32];
const HEADER: usize = 2 + 8 + 4 + 32 + 4;
const MAX_ENCODED: usize = 9 * 1024 * 1024;

#[derive(Debug, PartialEq)]
pub enum Error {
    InvalidLength,
    UnsupportedVersion,
    InvalidLayout,
    ExpectationMismatch,
}

#[derive(Debug)]
pub struct Manifest<'a> {
    layout: Layout,
    file: &'a Digest,
    chunks: &'a [Digest],
}

impl<'a> Manifest<'a> {
    pub fn parse(bytes: &'a [u8], expected: Option<&Digest>) -> Result<Self, Error> {
        if !(HEADER..=MAX_ENCODED).contains(&bytes.len()) {
            return Err(Error::InvalidLength);
        }
        let (header, body) = bytes.split_at(HEADER);
        // Fixed slices below are always present after the header length check.
        if u16::from_be_bytes(header[..2].try_into().unwrap()) != 1 {
            return Err(Error::UnsupportedVersion);
        }
        let size = u64::from_be_bytes(header[2..10].try_into().unwrap());
        let layout = Layout::new(size).ok_or(Error::InvalidLayout)?;
        let chunk_size = u32::from_be_bytes(header[10..14].try_into().unwrap());
        let count = u32::from_be_bytes(header[46..50].try_into().unwrap());
        if chunk_size != CHUNK_SIZE || count != layout.count() {
            return Err(Error::InvalidLayout);
        }
        let (chunks, tail) = body.as_chunks::<32>();
        if !tail.is_empty() || chunks.len() != count as usize {
            return Err(Error::InvalidLength);
        }
        let file: &Digest = header[14..46].try_into().unwrap();
        if expected.is_some_and(|digest| digest != file) {
            return Err(Error::ExpectationMismatch);
        }
        Ok(Self {
            layout,
            file,
            chunks,
        })
    }

    pub fn layout(&self) -> Layout {
        self.layout
    }

    pub fn file_digest(&self) -> &Digest {
        self.file
    }

    pub fn chunk_digest(&self, index: u32) -> Option<&Digest> {
        self.chunks.get(index as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0, 1, 0, 0, 0, 0, 0, 64, 0, 1, 0, 64, 0, 0];
        bytes.extend([7; 32]);
        bytes.extend([0, 0, 0, 2]);
        bytes.extend([8; 32]);
        bytes.extend([9; 32]);
        bytes
    }

    #[test]
    fn independent_big_endian_vector() {
        let bytes = fixture();
        let manifest = Manifest::parse(&bytes, Some(&[7; 32])).unwrap();
        assert_eq!(manifest.layout().size(), 4_194_305);
        assert_eq!(manifest.file_digest(), &[7; 32]);
        assert_eq!(manifest.chunk_digest(0), Some(&[8; 32]));
        assert_eq!(manifest.chunk_digest(1), Some(&[9; 32]));
        assert_eq!(manifest.chunk_digest(2), None);
        assert_eq!(
            Manifest::parse(&bytes, Some(&[8; 32])).unwrap_err(),
            Error::ExpectationMismatch
        );
    }

    #[test]
    fn empty_has_no_chunk_digest() {
        let mut bytes = fixture();
        bytes[2..10].fill(0);
        bytes[46..50].fill(0);
        assert_eq!(
            Manifest::parse(&bytes[..50], None).unwrap().chunk_digest(0),
            None
        );
        assert_eq!(
            Manifest::parse(&bytes, None).unwrap_err(),
            Error::InvalidLength
        );
    }

    #[test]
    fn reject_every_truncation_and_trailing_data() {
        let mut bytes = fixture();
        for end in 0..bytes.len() {
            assert_eq!(
                Manifest::parse(&bytes[..end], None).unwrap_err(),
                Error::InvalidLength
            );
        }
        bytes.push(0);
        assert_eq!(
            Manifest::parse(&bytes, None).unwrap_err(),
            Error::InvalidLength
        );
    }

    #[test]
    fn reject_bad_header_fields_without_allocating_by_count() {
        for (offset, error) in [
            (1, Error::UnsupportedVersion),
            (2, Error::InvalidLayout),
            (13, Error::InvalidLayout),
            (46, Error::InvalidLayout),
            (49, Error::InvalidLayout),
        ] {
            let mut bytes = fixture();
            bytes[offset] = 255;
            assert_eq!(Manifest::parse(&bytes, None).unwrap_err(), error);
        }
    }
}
