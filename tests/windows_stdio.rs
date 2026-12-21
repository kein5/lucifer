#![cfg(windows)]

use lucifer_xfer::windows_pipe::agent_stdio;
use std::{
    env,
    io::ErrorKind,
    process::{Command, Stdio},
};

#[test]
fn agent_stdio_rejects_nul_on_either_side() {
    const CHILD_VERIFIED: i32 = 42;
    const PROBE: &str = "XFER_TEST_NUL_STDIO";
    if env::var_os(PROBE).is_some() {
        assert_eq!(agent_stdio().unwrap_err().kind(), ErrorKind::InvalidInput);
        std::process::exit(CHILD_VERIFIED);
    }

    for (stdin, stdout) in [
        (Stdio::null(), Stdio::piped()),
        (Stdio::piped(), Stdio::null()),
    ] {
        let output = Command::new(env::current_exe().unwrap())
            .args(["--exact", "agent_stdio_rejects_nul_on_either_side"])
            .env(PROBE, "1")
            .stdin(stdin)
            .stdout(stdout)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(CHILD_VERIFIED), "{output:?}");
    }
}
