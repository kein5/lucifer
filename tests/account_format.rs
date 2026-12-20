use lucifer_xfer::account_format::{Access, PushPrincipals};
use std::io::{self, ErrorKind};

#[test]
fn policy_requires_one_lf_even_on_windows() -> io::Result<()> {
    for (label, access) in [
        ("read", Access::Read),
        ("create", Access::Create),
        ("read-create", Access::ReadCreate),
    ] {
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
