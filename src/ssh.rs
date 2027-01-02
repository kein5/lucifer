pub mod records;

use std::{
    io,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Stage {
    Greeting,
    Response,
    Transfer,
    Shutdown,
}
impl Stage {
    fn seconds(self) -> u64 {
        match self {
            Self::Greeting | Self::Response => 30,
            Self::Transfer => 120,
            Self::Shutdown => 5,
        }
    }

    pub fn limit(self) -> Duration {
        Duration::from_secs(self.seconds())
    }

    pub fn deadline(self) -> Instant {
        Instant::now() + self.limit()
    }

    pub fn timeout(self) -> io::Error {
        let label = match self {
            Self::Greeting => "SSH greeting",
            Self::Response => "response or progress",
            Self::Transfer => "transfer progress",
            Self::Shutdown => "SSH shutdown",
        };
        let message = format!("{label} timeout after {}s", self.seconds());
        io::Error::new(io::ErrorKind::TimedOut, message)
    }
}

#[cfg(windows)]
fn label_timeout(stage: Stage, error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::TimedOut {
        stage.timeout()
    } else {
        error
    }
}

pub fn args(alias: &str) -> [&str; 12] {
    [
        "-T",
        "-oPermitLocalCommand=no",
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        "-oClearAllForwardings=yes",
        "-oForwardAgent=no",
        "-oForwardX11=no",
        "-oControlMaster=no",
        "-oControlPath=none",
        "--",
        alias,
        "xfer agent --stdio",
    ]
}

#[cfg(windows)]
pub fn system_ssh() -> std::io::Result<std::path::PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }

    let mut buffer = [0u16; 260];
    // SAFETY: The buffer holds the supplied number of writable UTF-16 units.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len >= buffer.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let system = PathBuf::from(OsString::from_wide(&buffer[..len]));
    Ok(system.join(r"OpenSSH\ssh.exe"))
}

#[cfg(all(windows, test))]
#[test]
fn system_ssh_ignores_environment() -> std::io::Result<()> {
    use std::{env, path::PathBuf, process::Command};

    const EXPECTED: &str = "XFER_TEST_SYSTEM_SSH";
    if let Some(expected) = env::var_os(EXPECTED) {
        let actual = system_ssh()?;
        assert!(
            actual.as_os_str().eq_ignore_ascii_case(&expected),
            "{actual:?}"
        );
        eprintln!("system SSH path verified");
        return Ok(());
    }

    let expected =
        PathBuf::from(env::var_os("SystemRoot").unwrap()).join(r"System32\OpenSSH\ssh.exe");
    let output = Command::new(env::current_exe()?)
        .args(["--nocapture", "--exact"])
        .arg(std::thread::current().name().unwrap())
        .env(EXPECTED, expected)
        .env("SystemRoot", r"Z:\untrusted")
        .env("WINDIR", r"Z:\untrusted")
        .env("PATH", r"Z:\untrusted")
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stderr.contains("system SSH path verified"),
        "{output:?}"
    );
    Ok(())
}

#[cfg(windows)]
mod import;
#[cfg(windows)]
pub use import::fetch;
#[cfg(all(windows, test))]
pub(crate) use transfer::tests::{run_with_attempt, with_peer};
#[cfg(windows)]
mod transfer;
#[cfg(all(windows, test))]
pub(crate) use transfer::{PULL_DATA, run_pull_agent};
#[cfg(windows)]
pub(crate) use transfer::{PushFailure, connect, exchange, push_exchange};
#[cfg(windows)]
pub use transfer::{PushStatus, inspect, transfer};

#[test]
fn agent_command_disables_interactive_login_and_forwarding() {
    assert_eq!(
        args("peer-1"),
        [
            "-T",
            "-oPermitLocalCommand=no",
            "-oBatchMode=yes",
            "-oStrictHostKeyChecking=yes",
            "-oClearAllForwardings=yes",
            "-oForwardAgent=no",
            "-oForwardX11=no",
            "-oControlMaster=no",
            "-oControlPath=none",
            "--",
            "peer-1",
            "xfer agent --stdio",
        ]
    );
}

#[test]
fn stage_deadlines_match_timeout_diagnostics() {
    for (stage, seconds, message) in [
        (Stage::Greeting, 30, "SSH greeting timeout after 30s"),
        (
            Stage::Response,
            30,
            "response or progress timeout after 30s",
        ),
        (Stage::Transfer, 120, "transfer progress timeout after 120s"),
        (Stage::Shutdown, 5, "SSH shutdown timeout after 5s"),
    ] {
        let limit = Duration::from_secs(seconds);
        assert_eq!(stage.limit(), limit);
        let earliest = Instant::now() + limit;
        let deadline = stage.deadline();
        assert!((earliest..=Instant::now() + limit).contains(&deadline));
        let error = stage.timeout();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), message);
    }
}
