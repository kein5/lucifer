use super::{Stage, label_timeout, records};
use crate::{
    control::progress::Transfer, recovery::checkpoint::batch::Attempt, valid_alias,
    windows_account::Account, windows_pipe::Child,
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
    if !valid_alias(alias) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    }
    let greeting = Stage::Greeting.deadline();
    let child = Child::spawn(account, &super::system_ssh()?, &super::args(alias))?;
    exchange(child, greeting, transfer, attempt, operation)
}

fn exchange<T, E: From<io::Error>>(
    mut child: Child,
    greeting: Instant,
    transfer: Transfer,
    attempt: Attempt,
    operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> Result<T, E>,
) -> Result<(T, io::Result<()>), E> {
    let result = (|| -> Result<_, E> {
        let (mut input, mut output) = records::windows(
            &mut child.stdout,
            child.stdin.as_mut().unwrap(),
            greeting,
            transfer,
            attempt,
        )?;
        let value = operation(&mut input, &mut output)?;
        drop(output);
        child.stdin = None;
        Ok((value, input.check_eof()))
    })();
    let (value, shutdown) = match result {
        Ok(pair) => pair,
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
    Ok((value, status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env,
        os::windows::io::{AsHandle, AsRawHandle, RawHandle},
        process, thread,
        time::Duration,
    };

    const HELLO: &[u8; 10] = b"\0\0\0\x06XFER\x01\x15";
    const HASH_HELLO: &[u8; 10] = b"\0\0\0\x06XFER\x01\x35";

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
        assert_eq!(&request, if mode == "mixed" { HASH_HELLO } else { HELLO });
        if mode != "stall" {
            stdout.write_all(HELLO)?;
        }
        if mode == "mixed" || mode == "stall" {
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

    fn run_with<T>(
        mode: &str,
        transfer: Transfer,
        operation: impl FnOnce(&mut dyn Read, &mut dyn Write) -> io::Result<T>,
    ) -> io::Result<(T, io::Result<()>)> {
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
        let greeting = if mode == "stall" {
            Instant::now() + Duration::from_millis(50)
        } else {
            deadline
        };
        let attempt = Attempt { job: 1, nonce: 2 };
        let result = exchange(child, greeting, transfer, attempt, operation);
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

    fn run(mode: &str) -> io::Result<(u8, io::Result<()>)> {
        run_with(mode, Transfer::Push, |input, output| {
            output.write_all(b"q")?;
            let mut byte = [0];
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

    #[test]
    fn rejected_or_stalled_greeting_never_runs_operation() {
        let mut ran = false;
        let mixed = run_with("mixed", Transfer::HashPush, |_, _| {
            ran = true;
            Ok(())
        });
        let stall = run_with("stall", Transfer::Push, |_, _| {
            ran = true;
            Ok(())
        });
        assert!(!ran, "operation ran before an agreed greeting");
        assert_eq!(mixed.unwrap_err().kind(), io::ErrorKind::Unsupported);
        let error = stall.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "SSH greeting timeout after 30s");
    }
}
