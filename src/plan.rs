//! Single-pass sender planning over an already authorized source.

use std::io::{self, Read};

use crate::layout::{CHUNK_SIZE, Layout};
use crate::manifest::{self, Digest};

#[derive(Debug)]
pub enum Error {
    SourceChanged,
    ExpectationMismatch,
    Io(io::Error),
    Manifest(manifest::Error),
}

/// Read from offset zero and return canonical manifest bytes.
/// The caller retains the handle and checks identity and change metadata.
pub fn plan(
    source: &mut impl Read,
    layout: Layout,
    expected: Option<&Digest>,
) -> Result<Vec<u8>, Error> {
    #[cfg(target_os = "linux")]
    let worked = crate::control::progress::worked;
    #[cfg(not(target_os = "linux"))]
    let worked = |_: u64| Ok(());
    plan_with_progress(source, layout, expected, worked)
}

pub(crate) fn plan_with_progress(
    source: &mut impl Read,
    layout: Layout,
    expected: Option<&Digest>,
    mut worked: impl FnMut(u64) -> io::Result<()>,
) -> Result<Vec<u8>, Error> {
    let mut file = blake3::Hasher::new();
    let mut chunks = Vec::with_capacity(layout.count() as usize);
    let mut buffer = Vec::with_capacity(layout.size().min(u64::from(CHUNK_SIZE)) as usize);
    let mut remaining = layout.size();
    while remaining > 0 {
        let len = remaining.min(u64::from(CHUNK_SIZE));
        buffer.clear();
        // Only a clean early EOF indicates shrinkage. Preserve explicit read errors.
        let read = source
            .take(len)
            .read_to_end(&mut buffer)
            .map_err(Error::Io)?;
        if read as u64 != len {
            return Err(Error::SourceChanged);
        }
        file.update(&buffer);
        chunks.push(*blake3::hash(&buffer).as_bytes());
        remaining -= len;
        worked(len).map_err(Error::Io)?;
    }

    // A successful read of the planned prefix alone cannot detect growth.
    loop {
        match source.read(&mut [0]) {
            Ok(0) => break,
            Ok(_) => return Err(Error::SourceChanged),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    let digest = file.finalize();
    if expected.is_some_and(|value| value != digest.as_bytes()) {
        return Err(Error::ExpectationMismatch);
    }
    manifest::encode(layout, digest.as_bytes(), &chunks).map_err(Error::Manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest;

    #[test]
    fn report_growth_before_a_digest_mismatch() {
        let layout = Layout::new(3).unwrap();
        let expected = blake3::hash(b"xyz");
        assert!(matches!(
            plan(&mut &b"abcd"[..], layout, Some(expected.as_bytes())),
            Err(Error::SourceChanged)
        ));
    }

    #[test]
    fn reject_a_mismatch_in_any_file_digest_byte() {
        let input = b"abc";
        let layout = Layout::new(3).unwrap();
        let digest = blake3::hash(input);
        for index in 0..32 {
            let mut expected = *digest.as_bytes();
            expected[index] ^= 1;
            assert!(
                matches!(
                    plan(&mut input.as_slice(), layout, Some(&expected)),
                    Err(Error::ExpectationMismatch)
                ),
                "byte {index}"
            );
        }
    }

    #[test]
    fn reject_first_chunk_digest_as_file_digest() {
        let chunk = CHUNK_SIZE as usize;
        let data = vec![7; chunk + 1];
        let layout = Layout::new(data.len() as u64).unwrap();
        let first = blake3::hash(&data[..chunk]);
        assert!(matches!(
            plan(&mut data.as_slice(), layout, Some(first.as_bytes())),
            Err(Error::ExpectationMismatch)
        ));
    }

    #[test]
    fn reject_growth_after_a_full_chunk() {
        let size = u64::from(CHUNK_SIZE);
        let mut input = io::repeat(0).take(size + 1);
        assert!(matches!(
            plan(&mut input, Layout::new(size).unwrap(), None),
            Err(Error::SourceChanged)
        ));
    }

    #[test]
    fn raw_file_and_independent_chunks_match_at_boundaries() {
        let chunk = CHUNK_SIZE as usize;
        let mut data = vec![7; 2 * chunk + 1];
        data[chunk] = 8;
        for size in [0, 1, chunk - 1, chunk, chunk + 1, 2 * chunk, data.len()] {
            let input = &data[..size];
            let layout = Layout::new(size as u64).unwrap();
            let mut reader = input;
            let expected = blake3::hash(input);
            let bytes = plan(&mut reader, layout, Some(expected.as_bytes())).unwrap();
            let mut reader = input;
            assert_eq!(plan(&mut reader, layout, None).unwrap(), bytes);
            let manifest = Manifest::parse(&bytes, Some(expected.as_bytes())).unwrap();
            assert_eq!(manifest.layout(), layout);
            for (index, part) in input.chunks(chunk).enumerate() {
                assert_eq!(
                    manifest.chunk_digest(index as u32),
                    Some(blake3::hash(part).as_bytes())
                );
            }
        }
    }

    #[test]
    fn file_digest_includes_repeated_chunks() {
        let data = vec![7; 2 * CHUNK_SIZE as usize];
        let layout = Layout::new(data.len() as u64).unwrap();
        let bytes = plan(&mut data.as_slice(), layout, None).unwrap();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        assert_eq!(manifest.file_digest(), blake3::hash(&data).as_bytes());
    }

    #[test]
    fn reject_short_extra_and_conflicting_input() {
        for size in [0, 2] {
            assert!(matches!(
                plan(&mut &b"x"[..], Layout::new(size).unwrap(), None),
                Err(Error::SourceChanged)
            ));
        }
        for mut input in [b"".as_slice(), b"x"] {
            let layout = Layout::new(input.len() as u64).unwrap();
            assert!(matches!(
                plan(&mut input, layout, Some(&[0; 32])),
                Err(Error::ExpectationMismatch)
            ));
        }
    }

    #[test]
    fn reject_shrinkage_even_when_the_remaining_bytes_match_the_expected_digest() {
        let layout = Layout::new(4).unwrap();
        let expected = blake3::hash(b"abc");
        assert!(matches!(
            plan(&mut &b"abc"[..], layout, Some(expected.as_bytes())),
            Err(Error::SourceChanged)
        ));
    }

    #[test]
    fn reject_growth_even_when_the_planned_prefix_matches_the_expected_digest() {
        let layout = Layout::new(3).unwrap();
        let expected = blake3::hash(b"abc");
        assert!(matches!(
            plan(&mut &b"abcd"[..], layout, Some(expected.as_bytes())),
            Err(Error::SourceChanged)
        ));
    }

    #[test]
    fn reject_eof_at_the_start_of_the_next_chunk() {
        let data = vec![0; CHUNK_SIZE as usize];
        let layout = Layout::new(u64::from(CHUNK_SIZE) + 1).unwrap();
        assert!(matches!(
            plan(&mut data.as_slice(), layout, None),
            Err(Error::SourceChanged)
        ));
    }

    #[test]
    fn preserve_read_error_after_interrupted_eof_probe() {
        struct Probe(io::ErrorKind);
        impl Read for Probe {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                let kind = self.0;
                self.0 = io::ErrorKind::PermissionDenied;
                Err(kind.into())
            }
        }

        let mut input = b"abc".as_slice().chain(Probe(io::ErrorKind::Interrupted));
        let result = plan(&mut input, Layout::new(3).unwrap(), None);
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied));
    }

    #[test]
    fn retry_interrupted_chunk_reads_and_eof_probes() {
        struct InterruptedReader {
            interrupts_left: usize,
            suffix: &'static [u8],
        }
        impl Read for InterruptedReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.interrupts_left > 0 {
                    self.interrupts_left -= 1;
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.suffix.read(buf)
            }
        }

        let layout = Layout::new(3).unwrap();
        let expected = plan(&mut &b"abc"[..], layout, None).unwrap();
        for split in 0..3 {
            let (prefix, suffix) = b"abc".split_at(split);
            let mut input = prefix.chain(InterruptedReader {
                interrupts_left: 2,
                suffix,
            });
            assert_eq!(plan(&mut input, layout, None).unwrap(), expected);
        }

        for data in [b"".as_slice(), b"abc"] {
            let layout = Layout::new(data.len() as u64).unwrap();
            let mut uninterrupted = data;
            let expected = plan(&mut uninterrupted, layout, None).unwrap();
            for suffix in [b"".as_slice(), b"x"] {
                for interrupts_left in [1, 2] {
                    let probe = InterruptedReader {
                        interrupts_left,
                        suffix,
                    };
                    let result = plan(&mut data.chain(probe), layout, None);
                    if suffix.is_empty() {
                        assert_eq!(result.unwrap(), expected);
                    } else {
                        assert!(matches!(result, Err(Error::SourceChanged)));
                    }
                }
            }
        }
    }

    #[test]
    fn report_eof_probe_errors_before_a_digest_mismatch() {
        struct FailedProbe;
        impl Read for FailedProbe {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }

        let mut input = b"abc".as_slice().chain(FailedProbe);
        let expected = blake3::hash(b"xyz");
        let result = plan(
            &mut input,
            Layout::new(3).unwrap(),
            Some(expected.as_bytes()),
        );
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied));
    }

    #[test]
    fn handle_fragmented_reads_and_preserve_chunk_and_probe_errors() {
        let layout = Layout::new(3).unwrap();
        let mut input = (&b"a"[..]).chain(&b"bc"[..]);
        let hash = blake3::hash(b"abc");
        let bytes = plan(&mut input, layout, Some(hash.as_bytes())).unwrap();
        assert!(Manifest::parse(&bytes, Some(hash.as_bytes())).is_ok());

        struct Failure(Option<io::ErrorKind>);
        impl Read for Failure {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                match self.0.take() {
                    Some(kind) => Err(kind.into()),
                    None => Ok(0),
                }
            }
        }
        let empty = Layout::new(0).unwrap();
        let chunk = vec![0; CHUNK_SIZE as usize];
        let one_chunk = Layout::new(u64::from(CHUNK_SIZE)).unwrap();
        let two_chunks = Layout::new(u64::from(CHUNK_SIZE) + 1).unwrap();
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::WouldBlock,
        ] {
            for (layout, prefix) in [
                (empty, b"".as_slice()),
                (layout, b""),
                (layout, b"a"),
                (layout, b"abc"),
                (one_chunk, chunk.as_slice()),
                (two_chunks, chunk.as_slice()),
            ] {
                let mut input = prefix.chain(Failure(Some(kind)));
                let result = plan(&mut input, layout, None);
                assert!(
                    matches!(result, Err(Error::Io(e)) if e.kind() == kind),
                    "{kind:?} after {} of {} bytes",
                    prefix.len(),
                    layout.size()
                );
            }
        }
    }

    #[test]
    fn report_each_hashed_chunk_and_the_tail() {
        let chunk = u64::from(CHUNK_SIZE);
        for (size, deltas) in [
            (0, vec![]),
            (1, vec![1]),
            (chunk, vec![chunk]),
            (chunk + 1, vec![chunk, 1]),
            (2 * chunk + 1, vec![chunk, chunk, 1]),
        ] {
            let mut reported = Vec::new();
            let mut input = io::repeat(0).take(size);
            plan_with_progress(&mut input, Layout::new(size).unwrap(), None, |len| {
                reported.push(len);
                Ok(())
            })
            .unwrap();
            assert_eq!(reported, deltas, "size {size}");
        }
    }

    #[test]
    fn stop_before_the_next_read_when_progress_fails() {
        let chunk = vec![0; CHUNK_SIZE as usize];
        let mut tail = &b"x"[..];
        let mut reported = Vec::new();
        let result = plan_with_progress(
            &mut chunk.as_slice().chain(&mut tail),
            Layout::new(u64::from(CHUNK_SIZE) + 1).unwrap(),
            None,
            |len| {
                reported.push(len);
                Err(io::ErrorKind::BrokenPipe.into())
            },
        );
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe));
        assert_eq!(reported, [u64::from(CHUNK_SIZE)]);
        assert_eq!(tail, b"x");
    }

    #[test]
    fn final_progress_failure_stops_before_the_growth_probe() {
        let mut input = b"abc!".as_slice();
        let layout = Layout::new(3).unwrap();
        let result = plan_with_progress(&mut input, layout, None, |len| {
            assert_eq!(len, 3);
            Err(io::ErrorKind::BrokenPipe.into())
        });
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe));
        assert_eq!(input, b"!");
    }

    #[test]
    fn reject_eof_within_the_second_chunk() {
        let data = vec![0; CHUNK_SIZE as usize + 1];
        let layout = Layout::new(u64::from(CHUNK_SIZE) + 2).unwrap();
        assert!(matches!(
            plan(&mut data.as_slice(), layout, None),
            Err(Error::SourceChanged)
        ));
        let mut reported = Vec::new();
        let result = plan_with_progress(&mut data.as_slice(), layout, None, |len| {
            reported.push(len);
            Ok(())
        });
        assert!(matches!(result, Err(Error::SourceChanged)));
        assert_eq!(reported, [u64::from(CHUNK_SIZE)]);
    }
}
