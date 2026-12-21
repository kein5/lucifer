use super::{Stage, label_timeout};
use crate::{
    control, valid_alias,
    windows_account::Account,
    windows_pipe::{Child, ParentReader, ParentWriter},
    windows_volume::AgentConfiguration,
};
use std::{
    io::{self, Read, Write},
    time::Instant,
};

/// Fetch the remote configuration for setup without saving it.
pub fn fetch(account: &Account, alias: &str) -> io::Result<AgentConfiguration> {
    if !valid_alias(alias) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let greeting = Stage::Greeting.deadline();
    let child = Child::spawn(account, &super::system_ssh()?, &super::args(alias))?;
    exchange(child, greeting)
}

struct Input<'a>(&'a mut ParentReader, Instant);
struct Output<'a>(&'a mut ParentWriter, Instant);

impl Read for Input<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf, self.1)
    }
}

impl Write for Output<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf, self.1)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn exchange(mut child: Child, greeting: Instant) -> io::Result<AgentConfiguration> {
    let result = (|| {
        control::import_hello(
            &mut Input(&mut child.stdout, greeting),
            &mut Output(child.stdin.as_mut().unwrap(), greeting),
        )
        .map_err(|e| label_timeout(Stage::Greeting, e))?;
        let (access, ids) =
            control::import_response(&mut Input(&mut child.stdout, Stage::Response.deadline()))
                .map_err(|e| label_timeout(Stage::Response, e))?;
        child.stdin = None;
        let shutdown = Stage::Shutdown.deadline();
        if child
            .stdout
            .read(&mut [0], shutdown)
            .map_err(|e| label_timeout(Stage::Shutdown, e))?
            != 0
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((AgentConfiguration { access, ids }, shutdown))
    })();
    let (config, shutdown) = match result {
        Ok(pair) => pair,
        Err(error) => {
            child.terminate()?;
            return Err(error);
        }
    };
    if child
        .wait(shutdown)
        .map_err(|e| label_timeout(Stage::Shutdown, e))?
        != 0
    {
        return Err(io::Error::other("SSH agent failed"));
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_format::Access;
    use std::{
        env,
        os::windows::io::{AsHandle, AsRawHandle, RawHandle},
        process, thread,
        time::Duration,
    };

    const HELLO: &[u8; 10] = b"\0\0\0\x06XFER\x01\x09";

    #[test]
    #[ignore = "import peer"]
    fn peer() -> io::Result<()> {
        let Some(mode) = env::args().skip_while(|s| s != "--skip").nth(1) else {
            return Ok(());
        };
        let mut stdout = io::stdout();
        stdout.write_all(&[0])?;
        stdout.flush()?;
        let mut request = [0; 10];
        io::stdin().read_exact(&mut request)?;
        assert_eq!(&request, HELLO);
        if mode == "mixed" {
            stdout.write_all(b"\0\0\0\x06XFER\x01\x01")?;
            stdout.flush()?;
        }
        if mode == "stall" || mode == "mixed" {
            thread::sleep(Duration::from_secs(10));
        }
        stdout.write_all(HELLO)?;
        stdout.write_all(b"\0\0\0\x21\x03")?;
        stdout.write_all(&[1; 16])?;
        stdout.write_all(&[2; 16])?;
        stdout.flush()?;
        assert_eq!(io::stdin().read(&mut [0])?, 0);
        if mode == "hold-stdout" {
            thread::sleep(Duration::from_secs(10));
        }
        if mode == "extra" {
            stdout.write_all(b"!")?;
            stdout.flush()?;
        }
        process::exit(if mode == "fail" { 1 } else { 0 });
    }

    fn ready_peer(mode: &str) -> io::Result<(Child, Instant)> {
        let mut child = Child::spawn(
            &Account::current()?,
            &env::current_exe()?,
            &[
                "--ignored",
                "--exact",
                "ssh::import::tests::peer",
                "--skip",
                mode,
            ],
        )?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut byte = [0];
        while child.stdout.read(&mut byte, deadline)? == 1 {
            if byte == [0] {
                return Ok((child, deadline));
            }
        }
        panic!("missing peer ready byte");
    }

    fn run(mode: &str) -> io::Result<AgentConfiguration> {
        let (child, deadline) = ready_peer(mode).expect("import peer failed to start");
        let process = child.as_handle().try_clone_to_owned().unwrap();
        let greeting = if mode == "stall" {
            Instant::now() + Duration::from_millis(50)
        } else {
            deadline
        };
        let result = exchange(child, greeting);
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn WaitForSingleObject(handle: RawHandle, millis: u32) -> u32;
        }
        // SAFETY: The duplicate process handle remains live for this call.
        assert_eq!(
            unsafe { WaitForSingleObject(process.as_raw_handle(), 0) },
            0
        );
        result
    }

    #[test]
    fn import_requires_clean_eof_and_successful_exit() -> io::Result<()> {
        let config = run("ok")?;
        assert_eq!(config.access, Access::ReadCreate);
        assert_eq!(config.ids.initiator, [1; 16]);
        assert_eq!(config.ids.agent, [2; 16]);
        assert_eq!(
            run("extra").err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(run("fail").err().unwrap().kind(), io::ErrorKind::Other);
        let error = run("stall").err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "SSH greeting timeout after 30s");
        Ok(())
    }

    #[test]
    fn import_times_out_when_the_peer_keeps_stdout_open_after_configuration() {
        let error = run("hold-stdout").err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "SSH shutdown timeout after 5s");
    }

    #[test]
    fn import_rejects_a_base_hello_from_a_mixed_peer() {
        assert!(control::is_unsupported_hello(&run("mixed").err().unwrap()));
    }
}
