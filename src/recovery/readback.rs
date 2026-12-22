use crate::manifest::{Digest, Manifest};
use std::io::{self, Read, Seek};

#[derive(Debug)]
pub enum Error {
    Inactive,
    Incomplete,
    ManifestMismatch,
    Unconfirmed,
    Io(io::Error),
    Size,
    Digest,
    Expectation,
}

#[cfg(all(test, windows))]
pub(crate) static SYNC_STAGE: std::sync::OnceLock<fn(&std::fs::File) -> io::Result<()>> =
    std::sync::OnceLock::new();

/// Sync and verify the locked, identity-checked stage after all writers close.
/// The coordinator still owns source confirmation, intent and publication.
pub(crate) fn verify_stage(
    mut stage: &std::fs::File,
    manifest: &Manifest<'_>,
    expected: Option<&Digest>,
) -> Result<Digest, Error> {
    let sync = std::fs::File::sync_all;
    #[cfg(all(test, windows))]
    let sync = SYNC_STAGE.get().copied().unwrap_or(sync);
    sync(stage).map_err(Error::Io)?;
    readback(&mut stage, manifest, expected)
}

pub(super) fn readback(
    stage: &mut (impl Read + Seek),
    manifest: &Manifest<'_>,
    expected: Option<&Digest>,
) -> Result<Digest, Error> {
    stage.rewind().map_err(Error::Io)?;
    let size = manifest.layout().size();
    let mut hash = blake3::Hasher::new();
    // Layout limits size to 1 TiB. One extra byte detects a stale suffix
    // without reading an arbitrarily large oversized stage.
    while hash.count() <= size {
        let before = hash.count();
        let len = (size + 1 - before).min(u64::from(crate::layout::CHUNK_SIZE));
        hash.update_reader(stage.take(len)).map_err(Error::Io)?;
        let read = hash.count() - before;
        #[cfg(any(target_os = "linux", windows))]
        crate::control::progress::worked(read).map_err(Error::Io)?;
        if read < len {
            break;
        }
    }
    if hash.count() != size {
        return Err(Error::Size);
    }
    let digest = *hash.finalize().as_bytes();
    if &digest != manifest.file_digest() {
        return Err(Error::Digest);
    }
    if expected.is_some_and(|value| value != &digest) {
        return Err(Error::Expectation);
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{layout::Layout, plan::plan};
    use std::io::Cursor;

    fn fixture(mut bytes: &[u8]) -> Vec<u8> {
        let layout = Layout::new(bytes.len() as u64).unwrap();
        plan(&mut bytes, layout, None).unwrap()
    }

    #[test]
    fn check_the_last_byte_across_chunk_boundaries() {
        let mut bytes = vec![3; 4_194_305];
        let encoded = fixture(&bytes);
        let manifest = Manifest::parse(&encoded, None).unwrap();
        bytes[4_194_304] ^= 1;
        assert!(matches!(
            readback(&mut Cursor::new(bytes), &manifest, None),
            Err(Error::Digest)
        ));
    }

    #[test]
    fn failed_rewind_preserves_the_error_and_prevents_readback() {
        struct FailingStage;
        impl Seek for FailingStage {
            fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
                assert_eq!(pos, io::SeekFrom::Start(0));
                Err(io::Error::from_raw_os_error(1234))
            }
        }
        impl Read for FailingStage {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("read after failed rewind")
            }
        }

        for data in [b"".as_slice(), b"abc"] {
            let encoded = fixture(data);
            let manifest = Manifest::parse(&encoded, None).unwrap();
            assert!(matches!(
                readback(&mut FailingStage, &manifest, None),
                Err(Error::Io(e)) if e.raw_os_error() == Some(1234)
            ));
        }
    }

    #[test]
    fn preserve_read_errors_during_the_eof_probe() {
        struct Broken {
            prefix: Cursor<&'static [u8]>,
            error: io::ErrorKind,
        }
        impl Seek for Broken {
            fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
                self.prefix.seek(pos)
            }
        }
        impl Read for Broken {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.prefix.position() == self.prefix.get_ref().len() as u64 {
                    return Err(self.error.into());
                }
                self.prefix.read(buf)
            }
        }

        for (data, prefix) in [(b"abc".as_slice(), &b"a"[..]), (b"abc", b"abc"), (b"", b"")] {
            let encoded = fixture(data);
            let manifest = Manifest::parse(&encoded, None).unwrap();
            for error in [
                io::ErrorKind::UnexpectedEof,
                io::ErrorKind::PermissionDenied,
            ] {
                let mut stage = Broken {
                    prefix: Cursor::new(prefix),
                    error,
                };
                assert!(matches!(
                    readback(&mut stage, &manifest, None),
                    Err(Error::Io(e)) if e.kind() == error
                ));
                assert_eq!(stage.prefix.position(), prefix.len() as u64);
            }
        }
    }

    #[test]
    fn oversized_stage_readback_stops_after_one_extra_byte() {
        for data in [b"".as_slice(), b"abc"] {
            let encoded = fixture(data);
            let manifest = Manifest::parse(&encoded, None).unwrap();
            let mut stage = Cursor::new([data, b"extra"].concat());
            assert!(matches!(
                readback(&mut stage, &manifest, None),
                Err(Error::Size)
            ));
            assert_eq!(stage.position(), data.len() as u64 + 1);
        }
    }

    #[test]
    fn reject_damage_truncation_growth_and_wrong_expectation() {
        let encoded = fixture(b"abc");
        let manifest = Manifest::parse(&encoded, None).unwrap();
        for bytes in [b"ab".as_slice(), b"abcd"] {
            assert!(matches!(
                readback(&mut Cursor::new(bytes), &manifest, None),
                Err(Error::Size)
            ));
        }
        assert!(matches!(
            readback(&mut Cursor::new(b"axc"), &manifest, None),
            Err(Error::Digest)
        ));
        assert!(matches!(
            readback(&mut Cursor::new(b"abc"), &manifest, Some(&[0; 32])),
            Err(Error::Expectation)
        ));
    }

    #[test]
    fn reread_from_zero_even_at_eof() {
        for data in [b"".as_slice(), b"abc"] {
            let encoded = fixture(data);
            let manifest = Manifest::parse(&encoded, None).unwrap();
            let mut stage = Cursor::new(data);
            stage.set_position(data.len() as u64);
            let digest = blake3::hash(data);
            assert_eq!(
                readback(&mut stage, &manifest, Some(digest.as_bytes())).unwrap(),
                *digest.as_bytes()
            );
        }
    }

    #[test]
    fn real_stage_is_preserved_after_a_failed_readback() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("lucifer-readback-{}", std::process::id()));
        let mut file = std::fs::File::create_new(&path).unwrap();
        let encoded = fixture(b"abc");
        let manifest = Manifest::parse(&encoded, None).unwrap();
        file.write_all(b"abc").unwrap();
        let good = verify_stage(&file, &manifest, None);
        file.rewind().unwrap();
        file.write_all(b"x").unwrap();
        let damaged = verify_stage(&file, &manifest, None);
        drop(file);
        let remaining = std::fs::read(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(good.unwrap(), *manifest.file_digest());
        assert!(matches!(damaged, Err(Error::Digest)));
        assert_eq!(remaining, b"xbc");
    }
}
