//! Canonical v1 manifest encoding and structural validation.

use crate::layout::{CHUNK_SIZE, Layout};

pub mod wire;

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

/// Encode the canonical v1 bytes from previously computed digests.
pub fn encode(layout: Layout, file: &Digest, chunks: &[Digest]) -> Result<Vec<u8>, Error> {
    let count = layout.count();
    if chunks.len() != count as usize {
        return Err(Error::InvalidLayout);
    }
    // Layout caps the flattened digest list at 262,144 entries (8 MiB).
    let body = chunks.as_flattened();
    let len = HEADER + body.len();
    if len > MAX_ENCODED {
        return Err(Error::InvalidLength);
    }
    let mut bytes = Vec::with_capacity(len);
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&layout.size().to_be_bytes());
    bytes.extend_from_slice(&CHUNK_SIZE.to_be_bytes());
    bytes.extend_from_slice(file);
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes.extend_from_slice(body);
    Ok(bytes)
}

#[derive(Debug)]
pub struct Manifest<'a> {
    canonical: &'a [u8],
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
            canonical: bytes,
            layout,
            file,
            chunks,
        })
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn canonical(&self) -> &[u8] {
        self.canonical
    }

    /// Identify the validated encoding independently of paths and attempts.
    pub fn id(&self) -> Digest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"lucifer/manifest/v1\0");
        hasher.update(self.canonical);
        *hasher.finalize().as_bytes()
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
    fn manifest_id_includes_bytes_beyond_64_kib() {
        let layout = Layout::new(2048 * u64::from(CHUNK_SIZE)).unwrap();
        let mut bytes = encode(layout, &[7; 32], &vec![[8; 32]; 2048]).unwrap();
        let id = Manifest::parse(&bytes, None).unwrap().id();

        *bytes.last_mut().unwrap() ^= 1;
        assert_ne!(Manifest::parse(&bytes, None).unwrap().id(), id);
    }

    #[test]
    fn id_matches_portable_c_vector() {
        // Portable BLAKE3 C implementation over the domain, NUL and fixture.
        let mut bytes = fixture();
        let id = Manifest::parse(&bytes, None).unwrap().id();
        assert_eq!(
            blake3::Hash::from(id).to_hex().as_str(),
            "e98dc4301f7996994187437f1dd7bf339ec7be32b15bd0ccd2fdcae9f09358c5"
        );
        *bytes.last_mut().unwrap() ^= 1;
        assert_ne!(Manifest::parse(&bytes, None).unwrap().id(), id);
    }

    #[test]
    fn reject_unsupported_versions() {
        for version in [0u16, 2, 0x8001] {
            let mut bytes = fixture();
            bytes[..2].copy_from_slice(&version.to_be_bytes());
            assert_eq!(
                Manifest::parse(&bytes, None).unwrap_err(),
                Error::UnsupportedVersion,
                "version {version}"
            );
        }
    }

    #[test]
    fn encode_matches_independent_vector() {
        let layout = Layout::new(4_194_305).unwrap();
        assert_eq!(
            encode(layout, &[7; 32], &[[8; 32], [9; 32]]).unwrap(),
            fixture()
        );
    }

    #[test]
    fn empty_file_manifest_id_matches_portable_c_vector() {
        let file = blake3::hash(b"");
        let bytes = encode(Layout::new(0).unwrap(), file.as_bytes(), &[]).unwrap();
        let id = Manifest::parse(&bytes, None).unwrap().id();
        assert_eq!(
            blake3::Hash::from(id).to_hex().as_str(),
            "c7019d3e41445d179d0b6600e8d33f09a4f1a0d939b745b7e62c04ebe1b5c936"
        );
    }

    #[test]
    fn round_trip_repeated_digests_at_boundaries() {
        for size in [
            0,
            1,
            4_194_303,
            4_194_304,
            8_388_608,
            4_294_967_297,
            1 << 40,
        ] {
            let layout = Layout::new(size).unwrap();
            let chunks = vec![[42; 32]; layout.count() as usize];
            let bytes = encode(layout, &[1; 32], &chunks).unwrap();
            assert_eq!(bytes.len(), 50 + 32 * chunks.len());
            let parsed = Manifest::parse(&bytes, Some(&[1; 32])).unwrap();
            assert_eq!(parsed.layout(), layout);
            assert_eq!(parsed.chunks, chunks);
        }
    }

    #[test]
    fn reject_missing_digest_even_when_count_matches_body() {
        let mut bytes = fixture();
        bytes[49] = 1;
        bytes.truncate(50 + 32);
        assert_eq!(
            Manifest::parse(&bytes, None).unwrap_err(),
            Error::InvalidLayout
        );
    }

    #[test]
    fn reject_extra_digest_even_when_count_matches_body() {
        let mut bytes = fixture();
        bytes[49] = 3;
        bytes.extend([10; 32]);
        assert_eq!(
            Manifest::parse(&bytes, None).unwrap_err(),
            Error::InvalidLayout
        );
    }

    #[test]
    fn encode_rejects_missing_and_extra_digests() {
        for (size, count) in [
            (0, 1),
            (0, 65_536),
            (1, 0),
            (4_194_304, 2),
            (4_194_305, 1),
            (1 << 38, 0),
        ] {
            let layout = Layout::new(size).unwrap();
            assert_eq!(
                encode(layout, &[1; 32], &vec![[2; 32]; count]).err(),
                Some(Error::InvalidLayout)
            );
        }
    }

    #[test]
    fn last_chunk_digest_at_the_file_size_limit() {
        let layout = Layout::new(1 << 40).unwrap();
        let mut chunks = vec![[8; 32]; 262_144];
        chunks[262_143] = [9; 32];
        let bytes = encode(layout, &[7; 32], &chunks).unwrap();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        assert_eq!(manifest.chunk_digest(262_143), Some(&[9; 32]));
        assert_eq!(manifest.chunk_digest(262_144), None);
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
        assert_eq!(manifest.chunk_digest(65_536), None);
        assert_eq!(manifest.chunk_digest(1 << 27), None);
        assert_eq!(
            Manifest::parse(&bytes, Some(&[8; 32])).unwrap_err(),
            Error::ExpectationMismatch
        );
    }

    #[test]
    fn reject_a_mismatch_in_any_file_digest_byte() {
        let bytes = fixture();
        for index in 0..32 {
            let mut expected = [7; 32];
            expected[index] ^= 1;
            assert_eq!(
                Manifest::parse(&bytes, Some(&expected)).err(),
                Some(Error::ExpectationMismatch),
                "byte {index}"
            );
        }
    }

    #[test]
    fn reject_two_mib_chunks_in_v1() {
        let layout = Layout::new(1).unwrap();
        let mut bytes = encode(layout, &[7; 32], &[[7; 32]]).unwrap();
        bytes[10..14].copy_from_slice(&2_097_152u32.to_be_bytes());
        assert_eq!(
            Manifest::parse(&bytes, None).unwrap_err(),
            Error::InvalidLayout
        );
    }

    #[test]
    fn empty_has_no_chunk_digest() {
        let mut bytes = fixture();
        bytes[2..10].fill(0);
        bytes[46..50].fill(0);
        assert_eq!(
            Manifest::parse(&bytes[..50], Some(&[8; 32])).unwrap_err(),
            Error::ExpectationMismatch
        );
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
        let bytes = fixture();
        for end in 0..bytes.len() {
            assert_eq!(
                Manifest::parse(&bytes[..end], None).unwrap_err(),
                Error::InvalidLength
            );
        }
        for extra in [1, 32, 65_536] {
            let mut trailing = bytes.clone();
            trailing.resize(bytes.len() + extra, 0);
            assert_eq!(
                Manifest::parse(&trailing, None).err(),
                Some(Error::InvalidLength)
            );
        }
    }

    #[test]
    fn reject_zero_chunk_size() {
        let mut bytes = fixture();
        bytes[10..14].fill(0);
        assert_eq!(
            Manifest::parse(&bytes, None).unwrap_err(),
            Error::InvalidLayout
        );
    }

    #[test]
    fn reject_bad_header_fields_without_allocating_by_count() {
        for (offset, error) in [
            (0, Error::UnsupportedVersion),
            (1, Error::UnsupportedVersion),
            (2, Error::InvalidLayout),
            (5, Error::InvalidLayout),
            (10, Error::InvalidLayout),
            (11, Error::InvalidLayout),
            (12, Error::InvalidLayout),
            (13, Error::InvalidLayout),
            (46, Error::InvalidLayout),
            (47, Error::InvalidLayout),
            (48, Error::InvalidLayout),
            (49, Error::InvalidLayout),
        ] {
            let mut bytes = fixture();
            bytes[offset] = 255;
            assert_eq!(Manifest::parse(&bytes, None).unwrap_err(), error);
        }
    }
}
