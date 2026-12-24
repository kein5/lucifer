#![cfg(windows)]

use lucifer_xfer::{
    windows_account::Account,
    windows_acl::require_private_acl,
    windows_pipe::{Child, agent_stdio, child_stdin, child_stdout},
};
use std::{
    env,
    io::{self, ErrorKind, Read, Write},
    os::windows::io::{AsHandle, AsRawHandle, RawHandle},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const WATCHDOG: Duration = Duration::from_secs(5);
const HELPER_DONE: i32 = 42;

#[test]
fn child_handles_are_private_and_start_non_inheritable() {
    const HANDLE_FLAG_INHERIT: u32 = 1;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetHandleInformation(handle: RawHandle, flags: *mut u32) -> i32;
    }

    let account = Account::current().unwrap();
    let (_writer, stdin) = child_stdin(&account).unwrap();
    let (_reader, stdout) = child_stdout(&account).unwrap();
    for file in [stdin, stdout] {
        require_private_acl(file.as_handle(), &account).unwrap();
        let mut flags = 0;
        // SAFETY: The file owns the handle and flags is a live DWORD.
        assert_ne!(
            unsafe { GetHandleInformation(file.as_raw_handle(), &mut flags) },
            0
        );
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
    }
}

#[test]
fn both_directions_preserve_every_byte() {
    let account = Account::current().unwrap();
    let (mut writer, mut stdin) = child_stdin(&account).unwrap();
    let (mut reader, mut stdout) = child_stdout(&account).unwrap();
    let bytes = std::array::from_fn::<_, 256, _>(|i| i as u8);
    let deadline = Instant::now() + WATCHDOG;
    assert_eq!(writer.write(&bytes, deadline).unwrap(), bytes.len());
    drop(writer);
    let mut received = Vec::new();
    stdin.read_to_end(&mut received).unwrap();
    assert_eq!(received, bytes);

    stdout.write_all(&bytes).unwrap();
    drop(stdout);
    let mut buffer = [0; 256];
    assert_eq!(reader.read(&mut buffer, deadline).unwrap(), bytes.len());
    assert_eq!(buffer, bytes);
    assert_eq!(reader.read(&mut buffer, deadline).unwrap(), 0);
}

#[test]
fn cancelled_read_does_not_consume_the_next_byte() {
    let (mut reader, mut stdout) = child_stdout(&Account::current().unwrap()).unwrap();
    let (send, recv) = mpsc::channel();
    let worker = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_millis(20);
        let error = reader.read(&mut [0], deadline).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        send.send(()).unwrap();
        let mut byte = [0];
        assert_eq!(
            reader.read(&mut byte, Instant::now() + WATCHDOG).unwrap(),
            1
        );
        assert_eq!(byte, *b"x");
        send.send(()).unwrap();
    });
    recv.recv_timeout(WATCHDOG).unwrap();
    assert_eq!(
        recv.recv_timeout(Duration::from_millis(20)),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    stdout.write_all(b"x").unwrap();
    recv.recv_timeout(WATCHDOG).unwrap();
    worker.join().unwrap();
}

#[test]
fn write_times_out_while_the_child_keeps_stdin_open_without_reading() {
    let (mut writer, stdin) = child_stdin(&Account::current().unwrap()).unwrap();
    let (send, recv) = mpsc::channel();
    let worker = thread::spawn(move || {
        let bytes = vec![0; 1024 * 1024];
        let deadline = Instant::now() + Duration::from_millis(20);
        send.send(writer.write(&bytes, deadline)).unwrap();
    });
    let result = recv.recv_timeout(WATCHDOG).unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
    drop(stdin);
    worker.join().unwrap();
}

#[test]
fn expired_deadlines_leave_ready_pipes_untouched() {
    let account = Account::current().unwrap();
    let (mut writer, mut stdin) = child_stdin(&account).unwrap();
    let (mut reader, mut stdout) = child_stdout(&account).unwrap();
    stdout.write_all(b"x").unwrap();
    let expired = Instant::now();
    assert_eq!(
        writer.write(b"y", expired).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    assert_eq!(
        reader.read(&mut [0], expired).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    drop(writer);
    drop(stdout);
    assert_eq!(stdin.read(&mut [0]).unwrap(), 0);
    let mut byte = [0];
    assert_eq!(
        reader.read(&mut byte, Instant::now() + WATCHDOG).unwrap(),
        1
    );
    assert_eq!(byte, *b"x");
}

fn spawn_helper(name: &str) -> Child {
    let program = env::current_exe().unwrap();
    let account = Account::current().unwrap();
    Child::spawn(
        &account,
        &program,
        &["--ignored", "--exact", name, "--skip", "xfer agent --stdio"],
    )
    .unwrap()
}

fn spawned_as(name: &str) -> bool {
    env::args()
        .skip(1)
        .eq(["--ignored", "--exact", name, "--skip", "xfer agent --stdio"])
}

const UNSUPPORTED_HELLO: i32 = 43;
const INVALID_REQUEST: i32 = 44;

#[test]
#[ignore = "child process for control negotiation"]
fn control_helper() {
    if spawned_as("control_helper") {
        let (stdin, mut stdout) = agent_stdio().unwrap();
        stdout.write_all(&[0]).unwrap();
        let error = lucifer_xfer::control::serve(stdin, stdout).unwrap_err();
        std::process::exit(match error.kind() {
            ErrorKind::Unsupported => UNSUPPORTED_HELLO,
            ErrorKind::InvalidData => INVALID_REQUEST,
            _ => panic!("unexpected agent error: {error}"),
        });
    }
}

fn greet_agent(hello: &[u8; 10], expected: &[u8; 10]) -> io::Result<(Child, Instant)> {
    let mut child = spawn_helper("control_helper");
    let deadline = Instant::now() + WATCHDOG;
    let mut byte = [1];
    while byte != [0] {
        assert_eq!(
            child.stdout.read(&mut byte, deadline)?,
            1,
            "agent not ready"
        );
    }
    let stdin = child.stdin.as_mut().unwrap();
    assert_eq!(stdin.write(hello, deadline)?, hello.len());
    for &value in expected {
        assert_eq!(child.stdout.read(&mut byte, deadline)?, 1);
        assert_eq!(byte, [value]);
    }
    Ok((child, deadline))
}

#[test]
fn unsupported_import_and_inspect_versions_get_only_the_base_hello() -> io::Result<()> {
    for hello in [b"\0\0\0\x06XFER\x02\x09", b"\0\0\0\x06XFER\x02\x41"] {
        let (mut child, deadline) = greet_agent(hello, b"\0\0\0\x06XFER\x01\x01")?;
        assert_eq!(child.stdout.read(&mut [0], deadline)?, 0);
        assert_eq!(child.wait(deadline)?, UNSUPPORTED_HELLO as u32);
    }
    Ok(())
}

#[test]
fn inspect_waits_for_the_full_request_across_a_read_timeout() -> io::Result<()> {
    let hello = b"\0\0\0\x06XFER\x01\x41";
    let (mut child, deadline) = greet_agent(hello, hello)?;
    let stdin = child.stdin.as_mut().unwrap();
    assert_eq!(stdin.write(b"\0\0\0\x02a", deadline)?, 5);
    let timeout = Instant::now() + Duration::from_millis(20);
    let error = child.stdout.read(&mut [0], timeout).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(stdin.write(b"b", deadline)?, 1);
    assert_eq!(child.stdout.read(&mut [0], deadline)?, 0);
    assert_eq!(child.wait(deadline)?, INVALID_REQUEST as u32);
    Ok(())
}

#[test]
#[ignore = "child process for spawned_child_echoes_every_byte"]
fn echo_helper() {
    if spawned_as("echo_helper") {
        let mut bytes = Vec::new();
        let (mut stdin, mut stdout) = agent_stdio().unwrap();
        stdin.read_to_end(&mut bytes).unwrap();
        stdout.write_all(b"\0").unwrap();
        io::stderr().write_all(b"diagnostic").unwrap();
        stdout.write_all(&bytes).unwrap();
        std::process::exit(HELPER_DONE);
    }
}

#[test]
#[ignore = "child process for wait_terminates_a_child_that_outlives_the_deadline"]
fn stalled_helper() {
    if spawned_as("stalled_helper") {
        thread::sleep(WATCHDOG * 4);
    }
}

#[test]
fn spawned_child_echoes_every_byte() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetHandleInformation(handle: RawHandle, mask: u32, flags: u32) -> i32;
    }
    let (mut probe, spare) = child_stdout(&Account::current().unwrap()).unwrap();
    const HANDLE_FLAG_INHERIT: u32 = 1;
    // SAFETY: The spare file owns this handle until after spawn.
    assert_ne!(
        unsafe {
            SetHandleInformation(
                spare.as_raw_handle(),
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        },
        0
    );
    let mut child = spawn_helper("echo_helper");
    drop(spare);
    let deadline = Instant::now() + WATCHDOG;
    assert_eq!(probe.read(&mut [0], deadline).unwrap(), 0);
    let bytes: Vec<u8> = (0..=255).chain(*b"\r\n\x1a\n\r").collect();
    let stdin = child.stdin.as_mut().unwrap();
    assert_eq!(stdin.write(&bytes, deadline).unwrap(), bytes.len());
    child.stdin = None;
    let mut received = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        match child.stdout.read(&mut buffer, deadline).unwrap() {
            0 => break,
            n => received.extend_from_slice(&buffer[..n]),
        }
    }
    let start = received.iter().position(|&byte| byte == 0).unwrap();
    assert_eq!(&received[start + 1..], bytes);
    assert_eq!(child.wait(deadline).unwrap(), HELPER_DONE as u32);
}

#[test]
fn wait_terminates_a_child_that_outlives_the_deadline() {
    const WAIT_OBJECT_0: u32 = 0;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn WaitForSingleObject(handle: RawHandle, millis: u32) -> u32;
    }

    let child = spawn_helper("stalled_helper");
    let process = child.as_handle().try_clone_to_owned().unwrap();
    let (send, recv) = mpsc::channel();
    let worker = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_millis(20);
        send.send(child.wait(deadline)).unwrap();
    });
    let result = recv.recv_timeout(WATCHDOG).unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
    // SAFETY: The duplicate process handle is owned and live.
    assert_eq!(
        unsafe { WaitForSingleObject(process.as_raw_handle(), 0) },
        WAIT_OBJECT_0
    );
    worker.join().unwrap();
}

#[test]
fn transfer_pipes_reject_expired_greetings_and_truncated_records() -> io::Result<()> {
    use lucifer_xfer::{
        control::progress::Transfer, recovery::checkpoint::batch::Attempt, ssh::records,
    };

    let account = Account::current()?;
    let (mut writer, mut stdin) = child_stdin(&account)?;
    let (mut reader, mut stdout) = child_stdout(&account)?;
    let attempt = Attempt { job: 1, nonce: 2 };
    let hello = b"\0\0\0\x06XFER\x02\x15";
    stdout.write_all(hello)?;
    stdout.write_all(b"\0\0\0\x02a")?;
    drop(stdout);

    let error = records::windows(
        &mut reader,
        &mut writer,
        Instant::now(),
        Transfer::Push,
        attempt,
    )
    .err()
    .unwrap();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "SSH greeting timeout after 30s");

    {
        let (mut input, mut output) = records::windows(
            &mut reader,
            &mut writer,
            Instant::now() + WATCHDOG,
            Transfer::Push,
            attempt,
        )?;
        output.write_all(b"\x1a")?;
        let mut byte = [0];
        input.read_exact(&mut byte)?;
        assert_eq!(byte, *b"a");
        assert_eq!(
            input.check_eof().unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
    drop(writer);
    let mut sent = Vec::new();
    stdin.read_to_end(&mut sent)?;
    assert_eq!(sent, [hello.as_slice(), b"\x1a"].concat());

    Ok(())
}
