#![cfg(windows)]

use lucifer_xfer::{
    windows_account::Account,
    windows_acl::require_private_acl,
    windows_pipe::{child_stdin, child_stdout},
};
use std::{
    io::{ErrorKind, Read, Write},
    os::windows::io::{AsHandle, AsRawHandle, RawHandle},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const WATCHDOG: Duration = Duration::from_secs(5);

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
