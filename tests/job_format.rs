use lucifer_xfer::job_format::{read_id, record};
use std::io::ErrorKind;

#[test]
fn version_one_record_leaves_the_plan_unread() {
    let id = *b"0123456789abcdef";
    let request = b"a\0b";
    let mut bytes = b"XFERJOB\x010123456789abcdef\0\0\0\0\0\0\0\x03a\0b".to_vec();
    bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    assert_eq!(record(id, request), bytes);

    bytes.extend_from_slice(b"plan");
    let mut input = bytes.as_slice();
    assert_eq!(read_id(&mut input, request).unwrap(), id);
    assert_eq!(input, b"plan");
}

#[test]
fn job_id_requires_the_exact_request_and_an_intact_digest() {
    let mut bytes = record([7; 16], b"push");
    assert_eq!(
        read_id(&mut bytes.as_slice(), b"pull").unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    *bytes.last_mut().unwrap() ^= 1;
    assert_eq!(
        read_id(&mut bytes.as_slice(), b"push").unwrap_err().kind(),
        ErrorKind::InvalidData
    );
}
