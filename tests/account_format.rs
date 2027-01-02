use lucifer_xfer::account_format::{Access, PushPrincipals};
use std::io::{self, ErrorKind};

#[test]
fn policy_requires_one_lf_even_on_windows() -> io::Result<()> {
    for unknown in ["READ\n", "write\n", "read-write\n"] {
        assert_eq!(
            Access::read(unknown.as_bytes()).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
    for (label, access) in [
        ("read", Access::Read),
        ("create", Access::Create),
        ("read-create", Access::ReadCreate),
    ] {
        assert_eq!(access.label(), label);
        for invalid in [
            label.to_owned(),
            format!("{label}\n\n"),
            format!("{label} "),
        ] {
            assert_eq!(
                Access::read(invalid.as_bytes()).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
        }
        assert_eq!(Access::read(format!("{label}\n").as_bytes())?, access);
        assert_eq!(
            Access::read(format!("{label}\r\n").as_bytes())
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }
    Ok(())
}

#[test]
fn reject_trailing_data_without_reading_the_rest_of_the_file() {
    let mut policy = b"read-create\nxy".as_slice();
    assert_eq!(
        Access::read(&mut policy).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(policy, b"y");

    let pair = [[1; 16], [2; 16]].concat();
    let bytes = [pair.as_slice(), b"xy"].concat();
    let mut ids = bytes.as_slice();
    assert_eq!(
        PushPrincipals::read(&mut ids).err().unwrap().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(ids, b"y");
}

#[test]
fn principal_ids_keep_binary_bytes_and_role_order() -> io::Result<()> {
    let ids = PushPrincipals::read(&b"\0\r\n\xffabcdefghijkl0123456789abcdef"[..])?;
    assert_eq!(&ids.initiator, b"\0\r\n\xffabcdefghijkl");
    assert_eq!(&ids.agent, b"0123456789abcdef");
    Ok(())
}

#[test]
fn principal_pair_requires_two_complete_distinct_nonzero_ids() {
    let valid = [[1; 16], [2; 16]].concat();
    for cut in 0..valid.len() {
        assert!(matches!(
            PushPrincipals::read(&valid[..cut]),
            Err(e) if e.kind() == ErrorKind::InvalidData
        ));
    }
    for (first, second) in [(0, 2), (1, 0), (1, 1)] {
        let bytes = [[first; 16], [second; 16]].concat();
        assert!(matches!(
            PushPrincipals::read(bytes.as_slice()),
            Err(e) if e.kind() == ErrorKind::InvalidData
        ));
    }
}

#[test]
fn account_readers_propagate_errors_after_complete_values() {
    use std::io::Read;

    struct FailedEof;
    impl Read for FailedEof {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(ErrorKind::PermissionDenied.into())
        }
    }

    let policy = b"read-create\n".as_slice().chain(FailedEof);
    assert_eq!(
        Access::read(policy).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    let pair = [[1; 16], [2; 16]].concat();
    assert!(matches!(
        PushPrincipals::read(pair.as_slice().chain(FailedEof)),
        Err(e) if e.kind() == ErrorKind::PermissionDenied
    ));
}
