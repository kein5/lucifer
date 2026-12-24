#![cfg(any(target_os = "linux", windows))]

use std::io::Write;
use std::process::{Command, Output, Stdio};

const HELLO: &[u8] = b"\0\0\0\x06XFER\x01\x01";

fn hello(version_and_feature: [u8; 2]) -> Vec<u8> {
    [&HELLO[..8], &version_and_feature].concat()
}

fn agent(bytes: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_xfer"))
        .args(["agent", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn agent_replies_only_to_a_valid_bound_request() {
    let mut request = HELLO.to_vec();
    request.extend(49_u32.to_be_bytes());
    request.extend([7; 16]);
    request.extend([9; 16]);
    request.extend(1_u64.to_be_bytes());

    let mut expected = HELLO.to_vec();
    expected.extend(41_u32.to_be_bytes());
    expected.extend([7; 16]);
    expected.extend([9; 16]);
    expected.extend(1_u64.to_be_bytes());
    expected.push(8);
    for operation in [2, 3] {
        let mut request = request.clone();
        request.push(operation);
        request.extend(b"file.txt");
        let output = agent(&request);
        assert!(output.status.success());
        assert_eq!(output.stdout, expected);

        for name in [b"../x.txt", b".lucifer"] {
            request.truncate(request.len() - name.len());
            request.extend(name);
            let rejected = agent(&request);
            assert_eq!(rejected.status.code(), Some(4));
            assert_eq!(rejected.stdout, HELLO);
        }
    }
}

#[test]
fn agent_rejects_incompatible_hello_before_reading_a_request() {
    // Version 1 of push started the job before the receiver answered the manifest.
    for [version, feature] in [[2, 0x01], [1, 0x05], [1, 0x15], [1, 0x25], [1, 0x35]] {
        let output = agent(&hello([version, feature]));
        assert_eq!(output.status.code(), Some(8), "{version} {feature:#x}");
        assert_eq!(output.stdout, HELLO, "{version} {feature:#x}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn hashed_push_requires_a_matching_greeting_and_a_complete_digest() {
    let hash = b"\0\0\0\x06XFER\x02\x25";
    for outer in [hello([1, 0x13]), hello([2, 0x15])] {
        let output = agent(&[outer.as_slice(), hash].concat());
        assert_eq!(output.status.code(), Some(8));
        assert_eq!(output.stdout, outer);
    }

    let mut request = hash.to_vec();
    request.extend(72u32.to_be_bytes());
    request.extend([7; 32]);
    request.extend(1u64.to_be_bytes());
    request.push(1);
    request.extend([b'a'; 31]);
    let output = agent(&request);
    assert_eq!(output.status.code(), Some(4));
    assert_eq!(output.stdout, hash);
}

#[cfg(windows)]
#[test]
fn windows_agent_negotiates_records_for_one_direction_at_a_time() {
    let pair = |outer, inner| [hello(outer), hello(inner)].concat();
    let inners = [[1, 0x03], [2, 0x05], [2, 0x25]];
    for (outer, inner) in [[1, 0x13], [2, 0x15], [2, 0x35]].into_iter().zip(inners) {
        let agreed = pair(outer, inner);
        let truncated = agent(&agreed[..10]);
        assert_eq!(truncated.stdout, agreed[..10], "{outer:x?}");
        assert_eq!(truncated.status.code(), Some(4), "{outer:x?}");

        let whole = agent(&agreed);
        let mut records = whole.stdout.strip_prefix(&agreed[..10]).unwrap();
        let mut answered = Vec::<u8>::new();
        while let Some((len, rest)) = records.split_first_chunk::<4>() {
            let (data, rest) = rest.split_at(u32::from_be_bytes(*len) as usize);
            answered.extend(data);
            records = rest;
        }
        assert!(records.is_empty(), "{outer:x?}");
        assert_eq!(answered, agreed[10..], "{outer:x?}");
        assert_eq!(whole.status.code(), Some(4), "{outer:x?}");

        for other in inners.into_iter().filter(|&other| other != inner) {
            let mixed = agent(&pair(outer, other));
            assert_eq!(mixed.stdout, agreed[..10], "{outer:x?} {other:x?}");
            assert_eq!(mixed.status.code(), Some(8), "{outer:x?} {other:x?}");
        }

        let bare = agent(&agreed[10..]);
        assert_eq!(bare.stdout, HELLO, "{inner:x?}");
        assert_eq!(bare.status.code(), Some(8), "{inner:x?}");
    }
}

/// The peer keeps the agent's stdin open and sends nothing more. The agent
/// must leave on its own when the greeting or the response deadline passes.
#[cfg(windows)]
#[test]
fn windows_agent_gives_up_on_a_peer_that_stalls() {
    use std::io::Read;
    use std::thread;
    use std::time::{Duration, Instant};

    // The agent may start its 30 seconds a moment before this test starts its own.
    const SHORTEST: Duration = Duration::from_secs(25);
    const WATCHDOG: Duration = Duration::from_secs(90);

    let pull = b"\0\0\0\x06XFER\x01\x13";
    let stalled: Vec<_> = [&b""[..], pull]
        .into_iter()
        .map(|sent| {
            let mut child = Command::new(env!("CARGO_BIN_EXE_xfer"))
                .args(["agent", "--stdio"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(sent).unwrap();
            (child, stdin, sent, Instant::now())
        })
        .collect();
    for (mut child, stdin, sent, started) in stalled {
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > WATCHDOG {
                child.kill().unwrap();
                panic!("the agent kept waiting for a stalled peer");
            }
            thread::sleep(Duration::from_millis(100));
        };
        let waited = started.elapsed();
        assert!(waited >= SHORTEST, "{waited:?}");
        let mut stdout = Vec::new();
        let mut stderr = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut stdout)
            .unwrap();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        drop(stdin);
        assert_eq!(status.code(), Some(4));
        assert_eq!(stdout, sent);
        assert_eq!(stderr, "xfer: SSH agent exchange failed\n");
    }
}
