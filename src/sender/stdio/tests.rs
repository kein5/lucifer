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
