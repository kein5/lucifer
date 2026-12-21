use super::*;
use crate::sender::{Error::Transport, SourceError::Send};
use std::{env, process, time::Duration};

#[test]
#[ignore = "push receiver"]
fn receiver() -> io::Result<()> {
    let Some(code) = env::args().skip_while(|s| s != "--skip").nth(1) else {
        return Ok(());
    };
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    stdout.write_all(&[0])?;
    stdout.flush()?;
    let mut hello = [0; 10];
    stdin.read_exact(&mut hello)?;
    assert_eq!(&hello, b"\0\0\0\x06XFER\x01\x35");
    stdout.write_all(&hello)?;
    stdout.flush()?;
    if code != "6" {
        assert_eq!(stdin.read(&mut [0])?, 0);
    }
    process::exit(code.parse().unwrap());
}

fn reject<F: Into<PushFailure>>(
    code: &str,
    error: impl FnOnce(&mut dyn Read) -> F,
) -> io::Result<PushStatus> {
    let mut child = Child::spawn(
        &Account::current()?,
        &env::current_exe()?,
        &[
            "--ignored",
            "--exact",
            "ssh::transfer::push_tests::receiver",
            "--skip",
            code,
        ],
    )?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut byte = [1];
    while byte != [0] {
        assert_eq!(child.stdout.read(&mut byte, deadline)?, 1, "peer not ready");
    }
    struct Job(u128);
    let job = Job(42);
    let (returned, status) = push_exchange(
        child,
        deadline,
        Some([1; 32]),
        Attempt { job: 42, nonce: 1 },
        |input, _| Ok::<_, io::Error>((job, Err(error(input)))),
    )?;
    assert_eq!(returned.0, 42);
    Ok(status)
}

#[test]
fn transport_eof_uses_receiver_exit() -> io::Result<()> {
    let conflict = reject("6", |input| {
        let error = input.read_exact(&mut [0]).unwrap_err();
        StdioError::Source(Send(Transport(error)))
    })?;
    assert!(matches!(conflict, PushStatus::Conflict));

    let eof =
        |_: &mut dyn Read| StdioError::Source(Send(Transport(io::ErrorKind::UnexpectedEof.into())));
    assert!(matches!(reject("7", eof)?, PushStatus::InsufficientSpace));
    assert!(matches!(
        reject("1", eof)?,
        PushStatus::Failed(StdioError::Source(Send(Transport(e)))) if e.kind() == io::ErrorKind::UnexpectedEof
    ));

    let unknown = reject("7", |_| {
        StdioError::OutcomeUnknown(io::ErrorKind::UnexpectedEof.into())
    })?;
    assert!(matches!(
        unknown,
        PushStatus::Failed(StdioError::OutcomeUnknown(e)) if e.kind() == io::ErrorKind::UnexpectedEof
    ));
    let timeout = reject("6", |_| {
        StdioError::Source(Send(Transport(io::ErrorKind::TimedOut.into())))
    })?;
    assert!(matches!(
        timeout,
        PushStatus::Failed(StdioError::Source(Send(Transport(e)))) if e.kind() == io::ErrorKind::TimedOut
    ));
    Ok(())
}

#[test]
fn recovery_eof_only_recognizes_insufficient_space() -> io::Result<()> {
    let eof = |_: &mut dyn Read| PushFailure::Recovery(io::ErrorKind::UnexpectedEof.into());
    assert!(matches!(
        reject("7", eof)?,
        PushStatus::RecoveryInsufficientSpace
    ));
    assert!(matches!(
        reject("6", eof)?,
        PushStatus::Failed(StdioError::OutcomeUnknown(e)) if e.kind() == io::ErrorKind::UnexpectedEof
    ));
    assert!(matches!(
        reject("7", |_| PushFailure::Recovery(io::ErrorKind::TimedOut.into()))?,
        PushStatus::Failed(StdioError::OutcomeUnknown(e)) if e.kind() == io::ErrorKind::TimedOut
    ));
    Ok(())
}
