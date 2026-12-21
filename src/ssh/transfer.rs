use super::{Stage, label_timeout, records};
use crate::{
    control::progress::Transfer, manifest::Digest, recovery::checkpoint::batch::Attempt,
    sender::windows::StdioError, valid_alias, windows_account::Account, windows_pipe::Child,
};
use std::{
    io::{self, Read, Write},
    time::Instant,
};

/// Return the completed operation and the SSH shutdown status separately.
/// A failed shutdown does not undo a confirmed transfer.
pub fn transfer<T, E: From<io::Error>>(
    account: &Account,
    alias: &str,
    transfer: Transfer,
    attempt: Attempt,
    operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<T, E>,
) -> Result<(T, io::Result<()>), E> {
    let (child, greeting) = connect(account, alias)?;
    exchange(child, greeting, transfer, attempt, operation)
}

fn connect(account: &Account, alias: &str) -> io::Result<(Child, Instant)> {
    if !valid_alias(alias) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let greeting = Stage::Greeting.deadline();
    let child = Child::spawn(account, &super::system_ssh()?, &super::args(alias))?;
    Ok((child, greeting))
}

#[derive(Debug)]
pub enum PushStatus {
    Complete(io::Result<()>),
    Conflict,
    InsufficientSpace,
    Failed(StdioError),
}

pub(crate) fn push<T, E: From<io::Error>>(
    account: &Account,
    alias: &str,
    expected: Option<Digest>,
    attempt: Attempt,
    operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<(T, Result<(), StdioError>), E>,
) -> Result<(T, PushStatus), E> {
    let (child, greeting) = connect(account, alias)?;
    push_exchange(child, greeting, expected, attempt, operation)
}

fn push_exchange<T, E: From<io::Error>>(
    child: Child,
    greeting: Instant,
    expected: Option<Digest>,
    attempt: Attempt,
    operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<(T, Result<(), StdioError>), E>,
) -> Result<(T, PushStatus), E> {
    use crate::sender::{Error::Transport, SourceError::Send};
    let (job, result) = run(
        child,
        greeting,
        Transfer::push(expected),
        attempt,
        operation,
    )?;
    let (child, error) = match result {
        Exchange::Complete(shutdown) => return Ok((job, PushStatus::Complete(shutdown))),
        Exchange::Failed(child, error) => (child, error),
    };
    let status = if matches!(&error, StdioError::Source(Send(Transport(e))) if e.kind() == io::ErrorKind::UnexpectedEof)
    {
        match child.wait(Instant::now() + std::time::Duration::from_secs(1)) {
            Ok(6) => PushStatus::Conflict,
            Ok(7) => PushStatus::InsufficientSpace,
            _ => PushStatus::Failed(error),
        }
    } else {
        let _ = child.terminate();
        PushStatus::Failed(error)
    };
    Ok((job, status))
}

fn exchange<T, E: From<io::Error>>(
    child: Child,
    greeting: Instant,
    transfer: Transfer,
    attempt: Attempt,
    operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<T, E>,
) -> Result<(T, io::Result<()>), E> {
    let (value, result) = run(child, greeting, transfer, attempt, |input, output| {
        operation(input, output).map(|value| (value, Ok::<_, std::convert::Infallible>(())))
    })?;
    match result {
        Exchange::Complete(shutdown) => Ok((value, shutdown)),
        Exchange::Failed(_, never) => match never {},
    }
}

enum Exchange<F> {
    Complete(io::Result<()>),
    Failed(Child, F),
}

fn run<T, E: From<io::Error>, F>(
    mut child: Child,
    greeting: Instant,
    transfer: Transfer,
    attempt: Attempt,
    operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<(T, Result<(), F>), E>,
) -> Result<(T, Exchange<F>), E> {
    let result = (|| -> Result<_, E> {
        let (mut input, mut output) = records::windows(
            &mut child.stdout,
            child.stdin.as_mut().unwrap(),
            greeting,
            transfer,
            attempt,
        )?;
        let (value, transfer) = operation(&mut input, &mut output)?;
        drop(output);
        child.stdin = None;
        Ok((value, transfer.map(|()| input.check_eof())))
    })();
    let (value, shutdown) = match result {
        Ok((value, Ok(shutdown))) => (value, shutdown),
        Ok((value, Err(failure))) => return Ok((value, Exchange::Failed(child, failure))),
        Err(error) => {
            let _ = child.terminate();
            return Err(error);
        }
    };
    let status = match shutdown {
        Ok(deadline) => match child.wait(deadline) {
            Ok(0) => Ok(()),
            Ok(_) => Err(io::Error::other("SSH agent failed")),
            Err(error) => Err(label_timeout(Stage::Shutdown, error)),
        },
        Err(error) => {
            let _ = child.terminate();
            Err(error)
        }
    };
    Ok((value, Exchange::Complete(status)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, process, time::Duration};

    const HELLO: &[u8; 10] = b"\0\0\0\x06XFER\x01\x15";

    #[test]
    #[ignore = "transfer peer"]
    fn peer() -> io::Result<()> {
        let Some(mode) = env::args().skip_while(|s| s != "--skip").nth(1) else {
            return Ok(());
        };
        let (mut stdin, mut stdout) = (io::stdin(), io::stdout());
        stdout.write_all(&[0])?;
        stdout.flush()?;
        let mut request = [0; 10];
        stdin.read_exact(&mut request)?;
        assert_eq!(&request, HELLO);
        stdout.write_all(HELLO)?;
        stdout.write_all(b"\0\0\0\x01a")?;
        stdout.flush()?;
        let mut byte = [0];
        stdin.read_exact(&mut byte)?;
        assert_eq!(byte, *b"q");
        assert_eq!(stdin.read(&mut byte)?, 0);
        if mode == "extra" {
            stdout.write_all(b"!")?;
            stdout.flush()?;
        }
        process::exit(if mode == "fail" { 1 } else { 0 });
    }

    fn run(mode: &str) -> io::Result<(u8, io::Result<()>)> {
        let mut child = Child::spawn(
            &Account::current()?,
            &env::current_exe()?,
            &[
                "--ignored",
                "--exact",
                "ssh::transfer::tests::peer",
                "--skip",
                mode,
            ],
        )?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut byte = [1];
        while byte != [0] {
            assert_eq!(child.stdout.read(&mut byte, deadline)?, 1, "peer not ready");
        }
        let attempt = Attempt { job: 1, nonce: 2 };
        exchange(child, deadline, Transfer::Push, attempt, |input, output| {
            output.write_all(b"q")?;
            input.read_exact(&mut byte)?;
            Ok(byte[0])
        })
    }

    #[test]
    fn transfer_requires_stdin_eof_and_successful_exit() -> io::Result<()> {
        let (value, shutdown) = run("ok")?;
        assert_eq!(value, b'a');
        shutdown?;
        for (mode, kind) in [
            ("fail", io::ErrorKind::Other),
            ("extra", io::ErrorKind::InvalidData),
        ] {
            let (value, shutdown) = run(mode)?;
            assert_eq!(value, b'a');
            assert_eq!(shutdown.unwrap_err().kind(), kind);
        }
        Ok(())
    }
}

#[cfg(test)]
mod push_tests;
