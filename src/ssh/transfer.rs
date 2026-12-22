use super::{Stage, label_timeout, records};
use crate::{
    account_format::PushPrincipals,
    control::{
        inspect::{self, Refusal, Remote},
        progress::Transfer,
    },
    layout::Layout,
    manifest::Digest,
    recovery::checkpoint::batch::Attempt,
    sender::windows::StdioError,
    valid_alias,
    windows_account::Account,
    windows_pipe::Child,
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
    exchange(child, greeting, Some((transfer, attempt)), operation)
}

/// Dry-run one remote name. Acceptance and refusal both count only after
/// the agent closes its output and exits cleanly.
pub fn inspect(
    account: &Account,
    alias: &str,
    ids: &PushPrincipals,
    remote: Remote,
    name: &str,
) -> io::Result<Result<Layout, Refusal>> {
    inspect_exchange(|| connect(account, alias), ids, remote, name)
}

fn inspect_exchange(
    connect: impl FnOnce() -> io::Result<(Child, Instant)>,
    ids: &PushPrincipals,
    remote: Remote,
    name: &str,
) -> io::Result<Result<Layout, Refusal>> {
    let request = inspect::Request::new(remote, name)?;
    let (child, greeting) = connect()?;
    let (reply, shutdown) = exchange(child, greeting, None, |mut input, mut output| {
        inspect::send(&mut input, &mut output, ids, request)
    })?;
    shutdown.map(|()| reply)
}

pub(crate) fn connect(account: &Account, alias: &str) -> io::Result<(Child, Instant)> {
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
    /// The receiver ran out of space during recovery. Publication is still unknown.
    RecoveryInsufficientSpace,
    Failed(StdioError),
}

#[derive(Debug)]
pub(crate) enum PushFailure {
    Recovery(io::Error),
    Transfer(StdioError),
}

impl From<StdioError> for PushFailure {
    fn from(error: StdioError) -> Self {
        Self::Transfer(error)
    }
}

pub(crate) fn push_exchange<T, E: From<io::Error>, F: Into<PushFailure>>(
    child: Child,
    greeting: Instant,
    expected: Option<Digest>,
    attempt: Attempt,
    operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<(T, Result<(), F>), E>,
) -> Result<(T, PushStatus), E> {
    use crate::sender::{Error::Transport, SourceError::Send};
    let (job, result) = run(
        child,
        greeting,
        Some((Transfer::push(expected), attempt)),
        operation,
    )?;
    let (child, error) = match result {
        Exchange::Complete(shutdown) => return Ok((job, PushStatus::Complete(shutdown))),
        Exchange::Failed(child, error) => (child, error.into()),
    };
    let wait = |child: Child| child.wait(Instant::now() + std::time::Duration::from_secs(1));
    let status = match error {
        PushFailure::Recovery(e) if e.kind() == io::ErrorKind::UnexpectedEof => match wait(child) {
            Ok(7) => PushStatus::RecoveryInsufficientSpace,
            _ => PushStatus::Failed(StdioError::OutcomeUnknown(e)),
        },
        PushFailure::Transfer(StdioError::Source(Send(Transport(e))))
            if e.kind() == io::ErrorKind::UnexpectedEof =>
        {
            match wait(child) {
                Ok(6) => PushStatus::Conflict,
                Ok(7) => PushStatus::InsufficientSpace,
                _ => PushStatus::Failed(StdioError::Source(Send(Transport(e)))),
            }
        }
        other => {
            let _ = child.terminate();
            PushStatus::Failed(match other {
                PushFailure::Recovery(e) => StdioError::OutcomeUnknown(e),
                PushFailure::Transfer(e) => e,
            })
        }
    };
    Ok((job, status))
}

pub(crate) fn exchange<T, E: From<io::Error>>(
    child: Child,
    greeting: Instant,
    request: Option<(Transfer, Attempt)>,
    operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<T, E>,
) -> Result<(T, io::Result<()>), E> {
    let (value, result) = run(child, greeting, request, |input, output| {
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
    request: Option<(Transfer, Attempt)>,
    operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<(T, Result<(), F>), E>,
) -> Result<(T, Exchange<F>), E> {
    let result = (|| -> Result<_, E> {
        let (mut input, mut output) = records::open(
            &mut child.stdout,
            child.stdin.as_mut().unwrap(),
            greeting,
            request,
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
pub(crate) mod tests {
    use super::*;
    use std::{
        env,
        os::windows::io::{AsHandle, AsRawHandle, RawHandle},
        process, thread,
        time::Duration,
    };

    const HELLO: &[u8; 10] = b"\0\0\0\x06XFER\x01\x15";
    const PULL_HELLO: &[u8; 10] = b"\0\0\0\x06XFER\x01\x13";
    const HASH_HELLO: &[u8; 10] = b"\0\0\0\x06XFER\x01\x35";
    const ATTEMPT: Attempt = Attempt { job: 1, nonce: 2 };
    pub(crate) const PULL_DATA: &[u8] = b"\0\r\n\x1a\xff";
    const PUSH_SIZE: u64 = 0x01_0203_0405;

    #[test]
    #[ignore = "transfer peer"]
    fn peer() -> io::Result<()> {
        let Some(mode) = env::args().skip_while(|s| s != "--skip").nth(1) else {
            return Ok(());
        };
        let (mut stdin, mut stdout) = (io::stdin(), io::stdout());
        stdout.write_all(&[0])?;
        stdout.flush()?;
        if mode == "agent-mixed" {
            let (input, output) = crate::windows_pipe::agent_stdio()?;
            let error = crate::control::serve_from(input, output, || panic!("opened profile"))
                .unwrap_err()
                .into_exchange();
            assert!(crate::control::is_unsupported_hello(&error));
            process::exit(0);
        }
        if matches!(mode.as_str(), "pull-agent" | "pull-agent-fail") {
            crate::windows_volume::serve_test_pull(PULL_DATA)?;
            process::exit(i32::from(mode == "pull-agent-fail"));
        }
        if let Some(profile) = mode.strip_prefix("push-agent=") {
            crate::windows_volume::serve_test_push(profile.as_ref())?;
            process::exit(0);
        }
        let mut request = [0; 10];
        stdin.read_exact(&mut request)?;
        if let Some(inspect) = mode.strip_prefix("inspect-") {
            assert_eq!(&request, b"\0\0\0\x06XFER\x01\x41");
            if inspect != "mixed" && inspect != "stall" {
                stdout.write_all(&request)?;
                stdout.flush()?;
                let push = inspect == "push";
                let mut header = [0; 53];
                stdin.read_exact(&mut header)?;
                let len: u32 = if push { 58 } else { 50 };
                assert_eq!(&header[..4], &len.to_be_bytes());
                assert_eq!(header[20], if push { 1 } else { 2 });
                assert_eq!(header[21..37], [1; 16]);
                assert_eq!(header[37..53], [2; 16]);
                if push {
                    let mut size = [0; 8];
                    stdin.read_exact(&mut size)?;
                    assert_eq!(size, PUSH_SIZE.to_be_bytes());
                }
                let mut name = [0; 1];
                stdin.read_exact(&mut name)?;
                assert_eq!(name, *b"x");
                let denied = inspect == "denied";
                stdout.write_all(&(if denied { 18u32 } else { 26u32 }).to_be_bytes())?;
                stdout.write_all(&header[4..21])?;
                stdout.write_all(&[u8::from(denied)])?;
                if !denied {
                    let size = if push { PUSH_SIZE } else { 42 };
                    stdout.write_all(&size.to_be_bytes())?;
                }
                stdout.flush()?;
                assert_eq!(stdin.read(&mut [0])?, 0);
                process::exit(i32::from(inspect == "fail"));
            }
        } else if mode.ends_with("-inner-mixed") {
            let (outer, inner, reply) = match mode.as_str() {
                "pull-inner-mixed" => (
                    PULL_HELLO,
                    b"\0\0\0\x06XFER\x01\x03",
                    b"\0\0\0\x06XFER\x01\x05",
                ),
                "push-inner-mixed" => (HELLO, b"\0\0\0\x06XFER\x01\x05", b"\0\0\0\x06XFER\x01\x01"),
                _ => unreachable!(),
            };
            assert_eq!(&request, outer);
            stdout.write_all(outer)?;
            stdout.flush()?;
            stdin.read_exact(&mut request)?;
            assert_eq!(&request, inner);
            stdout.write_all(&10u32.to_be_bytes())?;
            stdout.write_all(reply)?;
            stdout.flush()?;
            assert_eq!(stdin.read(&mut [0])?, 0);
            process::exit(0);
        } else if mode.starts_with("pull-") {
            assert_eq!(&request, PULL_HELLO);
        } else {
            assert_eq!(&request, if mode == "mixed" { HASH_HELLO } else { HELLO });
        }
        if !mode.ends_with("stall") {
            stdout.write_all(if mode == "pull-ok" { PULL_HELLO } else { HELLO })?;
        }
        if mode.ends_with("mixed") || mode.ends_with("stall") {
            stdout.flush()?;
            thread::sleep(Duration::from_secs(10));
            process::exit(1);
        }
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

    pub(crate) fn run_pull_agent(
        mode: &str,
        attempt: Attempt,
        operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> io::Result<()>,
    ) -> io::Result<io::Result<()>> {
        with_peer(mode, |child, greeting| {
            let ((), shutdown) =
                exchange(child, greeting, Some((Transfer::Pull, attempt)), operation)?;
            Ok(shutdown)
        })
    }

    fn run_with<T>(
        mode: &str,
        transfer: Transfer,
        operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> io::Result<T>,
    ) -> io::Result<(T, io::Result<()>)> {
        run_with_attempt(mode, transfer, ATTEMPT, operation)
    }

    pub(crate) fn run_with_attempt<T, E: From<io::Error>>(
        mode: &str,
        transfer: Transfer,
        attempt: Attempt,
        operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<T, E>,
    ) -> Result<(T, io::Result<()>), E> {
        with_peer(mode, |child, greeting| {
            exchange(child, greeting, Some((transfer, attempt)), operation)
        })
    }

    pub(crate) fn with_peer<T, E: From<io::Error>>(
        mode: &str,
        operation: impl FnOnce(Child, Instant) -> Result<T, E>,
    ) -> Result<T, E> {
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
        let process = child.as_handle().try_clone_to_owned()?;
        let greeting = if mode.ends_with("stall") {
            Instant::now() + Duration::from_millis(50)
        } else {
            deadline
        };
        let result = operation(child, greeting);
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn WaitForSingleObject(handle: RawHandle, millis: u32) -> u32;
        }
        // SAFETY: The duplicate process handle remains live for this call.
        assert_eq!(
            unsafe { WaitForSingleObject(process.as_raw_handle(), 0) },
            0,
            "peer still running after {mode}"
        );
        result
    }

    #[test]
    fn inspect_requires_clean_shutdown_before_reporting_the_reply() -> io::Result<()> {
        let ids = PushPrincipals {
            initiator: [1; 16],
            agent: [2; 16],
        };
        let inspect = |mode| {
            with_peer(mode, |child, greeting| {
                inspect_exchange(|| Ok((child, greeting)), &ids, Remote::Pull, "x")
            })
        };
        assert_eq!(inspect("inspect-ok")?, Ok(Layout::new(42).unwrap()));
        assert_eq!(inspect("inspect-denied")?, Err(Refusal::Denied));
        assert_eq!(
            inspect("inspect-fail").unwrap_err().kind(),
            io::ErrorKind::Other
        );
        Ok(())
    }

    #[test]
    fn inspect_verifies_push_size_and_handles_mixed_or_stalled_greetings() -> io::Result<()> {
        let ids = PushPrincipals {
            initiator: [1; 16],
            agent: [2; 16],
        };
        let layout = Layout::new(PUSH_SIZE).unwrap();
        let inspect = |mode, remote| {
            with_peer(mode, |child, greeting| {
                inspect_exchange(|| Ok((child, greeting)), &ids, remote, "x")
            })
        };
        assert_eq!(inspect("inspect-push", Remote::Push(layout))?, Ok(layout));
        for remote in [Remote::Push(layout), Remote::Pull] {
            let error = inspect("inspect-mixed", remote).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(crate::control::is_unsupported_hello(&error));

            let error = inspect("inspect-stall", remote).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(error.to_string(), "SSH greeting timeout after 30s");
        }
        Ok(())
    }

    #[test]
    fn inspect_rejects_invalid_names_before_connecting() {
        let ids = PushPrincipals {
            initiator: [1; 16],
            agent: [2; 16],
        };
        let push = Remote::Push(Layout::new(0).unwrap());
        for (remote, name) in [
            (Remote::Pull, ""),
            (Remote::Pull, "../data"),
            (push, "a/./b"),
            (push, "c:data"),
            (Remote::Pull, "NUL"),
        ] {
            let connect = || panic!("connected for {name:?}");
            let error = inspect_exchange(connect, &ids, remote, name).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
        }
        for (remote, limit) in [
            (Remote::Pull, inspect::MAX_PULL_NAME),
            (push, inspect::MAX_PUSH_NAME),
        ] {
            let name = "a".repeat(limit + 1);
            let connect = || panic!("connected for {limit}");
            let error = inspect_exchange(connect, &ids, remote, &name).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            let fits = inspect_exchange(
                || Err(io::ErrorKind::NotConnected.into()),
                &ids,
                remote,
                &name[1..],
            );
            assert_eq!(fits.unwrap_err().kind(), io::ErrorKind::NotConnected);
        }
    }

    fn run(mode: &str, transfer: Transfer) -> io::Result<(u8, io::Result<()>)> {
        run_with(mode, transfer, |input, output| {
            output.write_all(b"q")?;
            let mut byte = [0];
            input.read_exact(&mut byte)?;
            Ok(byte[0])
        })
    }

    #[test]
    fn transfer_requires_stdin_eof_and_successful_exit() -> io::Result<()> {
        for (mode, transfer) in [("ok", Transfer::Push), ("pull-ok", Transfer::Pull)] {
            let (value, shutdown) = run(mode, transfer)?;
            assert_eq!(value, b'a');
            shutdown?;
        }
        for (mode, kind) in [
            ("fail", io::ErrorKind::Other),
            ("extra", io::ErrorKind::InvalidData),
        ] {
            let (value, shutdown) = run(mode, Transfer::Push)?;
            assert_eq!(value, b'a');
            assert_eq!(shutdown.unwrap_err().kind(), kind);
        }
        Ok(())
    }

    #[test]
    fn rejected_or_stalled_greeting_never_runs_operation() {
        fn unexpected(_: &mut dyn Read, _: &mut dyn Write) -> io::Result<()> {
            panic!("operation ran before an agreed greeting")
        }

        for (mode, transfer) in [
            ("mixed", Transfer::HashPush),
            ("pull-mixed", Transfer::Pull),
        ] {
            let error = run_with(mode, transfer, unexpected).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(crate::control::is_unsupported_hello(&error));
        }
        for (mode, transfer) in [("stall", Transfer::Push), ("pull-stall", Transfer::Pull)] {
            let error = run_with(mode, transfer, unexpected).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(error.to_string(), "SSH greeting timeout after 30s");
        }
    }

    #[test]
    fn push_greeting_follows_the_expected_digest_and_fails_before_the_operation() -> io::Result<()>
    {
        type Pushed<T> = io::Result<(T, Result<(), StdioError>)>;
        fn push<T>(
            mode: &str,
            expected: Option<Digest>,
            operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Pushed<T>,
        ) -> io::Result<(T, PushStatus)> {
            with_peer(mode, |child, greeting| {
                push_exchange(child, greeting, expected, ATTEMPT, operation)
            })
        }
        fn unexpected(_: &mut dyn Read, _: &mut dyn Write) -> Pushed<()> {
            panic!("operation ran before an agreed greeting")
        }

        let (value, status) = push("ok", None, |input, output| {
            output.write_all(b"q")?;
            let mut byte = [0];
            input.read_exact(&mut byte)?;
            Ok((byte[0], Ok(())))
        })?;
        assert_eq!(value, b'a');
        assert!(matches!(status, PushStatus::Complete(Ok(()))), "{status:?}");

        let error = push("mixed", Some([1; 32]), unexpected).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(crate::control::is_unsupported_hello(&error));

        let error = push("stall", None, unexpected).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "SSH greeting timeout after 30s");
        Ok(())
    }

    #[test]
    fn agent_rejects_a_split_hello_of_another_feature_after_a_pipe_timeout() -> io::Result<()> {
        for (outer, inner) in [(PULL_HELLO, 0x05), (HELLO, 0x25), (HASH_HELLO, 0x05)] {
            with_peer("agent-mixed", |mut child, deadline| -> io::Result<()> {
                let stdin = child.stdin.as_mut().unwrap();
                assert_eq!(stdin.write(outer, deadline)?, outer.len());
                let mut byte = [0];
                for &expected in outer {
                    assert_eq!(child.stdout.read(&mut byte, deadline)?, 1);
                    assert_eq!(byte, [expected]);
                }
                let prefix = b"\0\0\0\x06XFER\x01";
                assert_eq!(stdin.write(prefix, deadline)?, prefix.len());
                let timeout = Instant::now() + Duration::from_millis(20);
                let error = child.stdout.read(&mut byte, timeout).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                assert_eq!(stdin.write(&[inner], deadline)?, 1);
                assert_eq!(child.stdout.read(&mut byte, deadline)?, 0);
                assert_eq!(child.wait(deadline)?, 0);
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn pull_completes_over_agent_pipes() -> io::Result<()> {
        use crate::{
            chunk,
            manifest::{Manifest, wire},
            recovery::checkpoint::{batch::Request, confirmation},
        };

        run_pull_agent("pull-agent", ATTEMPT, |mut input, mut output| {
            let attempt = ATTEMPT;
            crate::control::initiate_pull(&mut input, &mut output, attempt, "data")?;
            let bytes = wire::read(&mut input, attempt, 2, None).unwrap();
            let manifest = Manifest::parse(&bytes, None).unwrap();
            let digest = blake3::hash(PULL_DATA);
            assert_eq!(manifest.file_digest(), digest.as_bytes());
            let request = Request {
                attempt,
                number: 1,
                index: 0,
            };
            chunk::request(&mut output, request)?;
            assert_eq!(
                chunk::read_reply(&mut input, request, manifest.layout())?,
                PULL_DATA
            );
            chunk::finish(&mut output, attempt, 1)?;
            confirmation::read(&mut input, attempt, 3, manifest.id())?;
            output.write_all(&76u32.to_be_bytes())?;
            output.write_all(&attempt.job.to_be_bytes())?;
            output.write_all(&attempt.nonce.to_be_bytes())?;
            output.write_all(&3u64.to_be_bytes())?;
            output.write_all(b"DONE")?;
            output.write_all(digest.as_bytes())?;
            output.flush()
        })?
    }

    #[test]
    fn pull_rejects_mixed_inner_hello_after_agreed_records() -> io::Result<()> {
        let (pulled, shutdown) = run_with(
            "pull-inner-mixed",
            Transfer::Pull,
            |mut input, mut output| {
                Ok(crate::control::initiate_pull(
                    &mut input,
                    &mut output,
                    ATTEMPT,
                    "data",
                ))
            },
        )?;
        shutdown?;
        let error = pulled.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(crate::control::is_unsupported_hello(&error));
        Ok(())
    }
}

#[cfg(test)]
mod push_tests;

#[cfg(test)]
pub(crate) use tests::{PULL_DATA, run_pull_agent};
