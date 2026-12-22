use super::*;
use std::path::Path;

#[test]
fn failed_pull_manifest_flush_stops_before_reading_requests() -> io::Result<()> {
    let source = RootedSource::plan_local(Path::new("Cargo.toml"), None).unwrap();
    let mut input = &b"unread"[..];
    let mut output = io::BufWriter::new(&mut [][..]);
    let result =
        source.serve_pull_over_stdio(Attempt { job: 1, nonce: 2 }, 2, 3, &mut input, &mut output);
    assert_eq!(input, b"unread");
    assert!(matches!(
        result,
        Err(StdioError::Source(Error::Send(crate::sender::Error::Transport(e))))
            if e.kind() == io::ErrorKind::WriteZero
    ));
    Ok(())
}

#[test]
fn pull_rejects_reused_control_numbers_before_sending_the_manifest() -> io::Result<()> {
    let source = RootedSource::plan_local(Path::new("Cargo.toml"), None).unwrap();
    let mut output = Vec::new();
    let result = source.serve_pull_over_stdio(
        Attempt { job: 1, nonce: 2 },
        2,
        2,
        &mut io::empty(),
        &mut output,
    );
    assert!(matches!(
        result,
        Err(StdioError::Source(Error::Io(e))) if e.kind() == io::ErrorKind::InvalidInput
    ));
    assert!(output.is_empty());
    Ok(())
}

#[test]
fn push_sends_permission_for_the_announced_manifest_before_chunks() -> io::Result<()> {
    use crate::{chunk, manifest::wire, recovery::checkpoint::batch::Request};

    let source = RootedSource::plan_local(Path::new("Cargo.toml"), None).unwrap();
    let attempt = Attempt { job: 1, nonce: 2 };
    let request = Request {
        attempt,
        number: 1,
        index: 0,
    };
    let mut input = Vec::new();
    chunk::request(&mut input, request)?;
    chunk::finish(&mut input, attempt, 1)?;
    let mut output = Vec::new();
    let result = source.serve_push_over_stdio(attempt, 2, 3, 4, &mut &input[..], &mut output);
    let mut replies = &output[..];
    let canonical = wire::read(&mut replies, attempt, 2, None).unwrap();
    let manifest = Manifest::parse(&canonical, None).unwrap();
    confirmation::read_start(&mut replies, attempt, 3, manifest.id())?;
    assert_eq!(
        chunk::read_reply(&mut replies, request, manifest.layout())?,
        include_bytes!("../../../Cargo.toml")
    );
    confirmation::read(&mut replies, attempt, 4, manifest.id())?;
    assert!(replies.is_empty());
    assert!(
        matches!(result, Err(StdioError::OutcomeUnknown(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
    );
    Ok(())
}

#[test]
fn push_rejects_reused_control_numbers_before_sending_the_manifest() -> io::Result<()> {
    for (manifest, start, completion) in [(2, 2, 3), (2, 3, 2), (2, 3, 3)] {
        let source = RootedSource::plan_local(Path::new("Cargo.toml"), None).unwrap();
        let mut output = Vec::new();
        let result = source.serve_push_over_stdio(
            Attempt { job: 1, nonce: 2 },
            manifest,
            start,
            completion,
            &mut io::empty(),
            &mut output,
        );
        assert!(matches!(
            result,
            Err(StdioError::Source(Error::Io(e))) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(output.is_empty());
    }
    Ok(())
}

#[test]
fn resume_requires_fresh_staging_before_reopening_and_rejects_a_changed_source() -> io::Result<()> {
    let saved = RootedSource::plan_local(Path::new("Cargo.toml"), None).unwrap();
    let manifest = Manifest::parse(saved.canonical(), None).unwrap();
    let attempt = Attempt { job: 1, nonce: 2 };
    for number in [3, 4] {
        let mut input = Vec::new();
        confirmation::write_staging(&mut input, attempt, number, &manifest)?;
        let mut output = Vec::new();
        let result = RootedSource::resume_staged_push(
            attempt,
            &manifest,
            &mut &input[..],
            &mut output,
            || {
                assert_eq!(number, 4, "replayed STAG 3 opened the source");
                RootedSource::plan_local(Path::new("src/lib.rs"), None)
            },
        );
        if number == 3 {
            assert!(
                matches!(result, Err(StdioError::OutcomeUnknown(e)) if e.kind() == io::ErrorKind::InvalidData)
            );
        } else {
            assert!(matches!(result, Err(StdioError::Source(Error::Changed))));
        }
        let mut replies = &output[..];
        confirmation::read_start(&mut replies, attempt, 4, manifest.id())?;
        assert!(replies.is_empty());
    }
    Ok(())
}

#[test]
fn pull_gives_notice_after_the_manifest_and_again_after_conf() -> io::Result<()> {
    use crate::{chunk, manifest::wire, recovery::checkpoint::batch::Request};
    use std::cell::{Cell, RefCell};

    struct Counted<'a>(&'a [u8], &'a Cell<usize>);
    impl Read for Counted<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let read = self.0.read(buf)?;
            self.1.set(self.1.get() + read);
            Ok(read)
        }
    }
    struct Shared<'a>(&'a RefCell<Vec<u8>>);
    impl Write for Shared<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let attempt = Attempt { job: 1, nonce: 2 };
    let request = Request {
        attempt,
        number: 1,
        index: 0,
    };
    let mut requests = Vec::new();
    chunk::request(&mut requests, request)?;
    chunk::finish(&mut requests, attempt, 1)?;
    let digest = blake3::hash(include_bytes!("../../../Cargo.toml"));
    let mut done = 76u32.to_be_bytes().to_vec();
    done.extend(attempt.job.to_be_bytes());
    done.extend(attempt.nonce.to_be_bytes());
    done.extend(3u64.to_be_bytes());
    done.extend(b"DONE");
    done.extend(digest.as_bytes());

    for (input, served) in [
        (Vec::new(), false),
        (requests.clone(), false),
        ([requests.as_slice(), &done].concat(), true),
    ] {
        let source = RootedSource::plan_local(Path::new("Cargo.toml"), None).unwrap();
        let (consumed, sent) = (Cell::new(0), RefCell::new(Vec::new()));
        let mut notices = Vec::new();
        let result = source.serve_pull_then(
            attempt,
            2,
            3,
            &mut Counted(&input, &consumed),
            &mut Shared(&sent),
            |point| notices.push((point, consumed.get(), sent.borrow().len())),
        );
        let sent = sent.into_inner();
        // The first notice, with the manifest as the only bytes sent and no
        // request read.
        let mut after_manifest = &sent[..];
        wire::read(&mut after_manifest, attempt, 2, None).unwrap();
        let manifest_sent = (Sent::Manifest, 0, sent.len() - after_manifest.len());
        if input.is_empty() {
            // No end frame arrived, so CONF was never sent.
            assert_eq!(notices, [manifest_sent]);
            assert!(matches!(
                result,
                Err(StdioError::Source(Error::Send(crate::sender::Error::Transport(e))))
                    if e.kind() == io::ErrorKind::UnexpectedEof
            ));
            continue;
        }
        // The second notice, with CONF as the last bytes sent and DONE still unread.
        let conf_sent = (Sent::Conf, requests.len(), sent.len());
        assert_eq!(notices, [manifest_sent, conf_sent]);
        let mut replies = &sent[..];
        let canonical = wire::read(&mut replies, attempt, 2, None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        assert_eq!(manifest.file_digest(), digest.as_bytes());
        chunk::read_reply(&mut replies, request, manifest.layout())?;
        confirmation::read(&mut replies, attempt, 3, manifest.id())?;
        assert!(replies.is_empty());
        if served {
            result.unwrap();
            assert_eq!(consumed.get(), input.len());
        } else {
            assert!(matches!(
                result,
                Err(StdioError::OutcomeUnknown(e)) if e.kind() == io::ErrorKind::UnexpectedEof
            ));
        }
    }
    Ok(())
}
