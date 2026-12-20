#![cfg(any(target_os = "linux", windows))]

use lucifer_xfer::{
    control::initiate_push, job_format::Retry, recovery::checkpoint::batch::Attempt,
};
use std::io::ErrorKind;

#[test]
fn hashed_query_sends_request_one_and_rejects_a_previous_attempts_acceptance() {
    let attempt = Attempt { job: 7, nonce: 9 };
    let hello = b"\0\0\0\x06XFER\x01\x25";
    let mut response = hello.to_vec();
    response.extend(41u32.to_be_bytes());
    response.extend(7u128.to_be_bytes());
    response.extend(8u128.to_be_bytes());
    response.extend(1u64.to_be_bytes());
    response.push(0);

    let mut sent = Vec::new();
    let error = initiate_push(
        &mut response.as_slice(),
        &mut sent,
        attempt,
        Retry::Query,
        "out",
        Some([0xab; 32]),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);

    let mut expected = hello.to_vec();
    expected.extend(76u32.to_be_bytes());
    expected.extend(7u128.to_be_bytes());
    expected.extend(9u128.to_be_bytes());
    expected.extend(1u64.to_be_bytes());
    expected.push(3);
    expected.extend([0xab; 32]);
    expected.extend(b"out");
    assert_eq!(sent, expected);
}
