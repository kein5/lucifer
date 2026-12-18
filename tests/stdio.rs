#![cfg(target_os = "linux")]

use std::io::Write;
use std::process::{Command, Output, Stdio};

const HELLO: &[u8] = b"\0\0\0\x06XFER\x01\x01";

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
    let output = agent(b"\0\0\0\x06XFER\x02\x01");
    assert_eq!(output.status.code(), Some(8));
    assert_eq!(output.stdout, HELLO);
}
