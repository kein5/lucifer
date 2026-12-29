use super::{nonce, publish_private, reopen_private, temporary_private};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
};

#[test]
fn private_record_is_invisible_until_publication_and_never_replaced() {
    let path = std::env::temp_dir().join(format!("lucifer-record-{:032x}", nonce().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let name = c"record";

    let mut partial = temporary_private(&dir).unwrap();
    partial.write_all(b"partial").unwrap();
    assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
    drop(partial);
    assert_eq!(fs::read_dir(&path).unwrap().count(), 0);

    let mut first = temporary_private(&dir).unwrap();
    let mut second = temporary_private(&dir).unwrap();
    first.write_all(b"first\0record").unwrap();
    second.write_all(b"second").unwrap();
    first.sync_all().unwrap();
    second.sync_all().unwrap();
    for invalid in [c"", c".", c"..", c"./record", c"sub/record"] {
        assert_eq!(
            publish_private(&dir, invalid, &first).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    publish_private(&dir, name, &first).unwrap();
    assert_eq!(
        publish_private(&dir, name, &second).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    dir.sync_all().unwrap();
    drop((first, second, dir));

    let reopened = File::open(&path).unwrap();
    let mut file = reopen_private(&reopened, name, libc::O_RDONLY).unwrap();
    let meta = file.metadata().unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.nlink(), 1);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"first\0record");
    fs::remove_file(path.join("record")).unwrap();
    fs::remove_dir(path).unwrap();
}
