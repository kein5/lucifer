#![cfg(target_os = "linux")]

use lucifer_xfer::initiator::PendingJob;
use std::{
    fs::{self, File},
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt, MetadataExt},
};

#[test]
fn pending_request_keeps_its_id_and_excludes_only_its_own_retries() {
    let path = std::env::temp_dir().join(format!("xfer-pending-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let request = b"push\0local\xff\0peer:result";
    let first = PendingJob::open(&dir, request).unwrap();
    let id = first.job();
    assert!(matches!(
        PendingJob::open(&dir, request),
        Err(e) if e.kind() == ErrorKind::WouldBlock
    ));
    let other = PendingJob::open(&dir, b"push\0local\xff\0peer:other").unwrap();
    assert_ne!(other.job(), id);
    drop(first);
    let reopened = File::open(&path).unwrap();
    assert_eq!(PendingJob::open(&reopened, request).unwrap().job(), id);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn damaged_index_cannot_silently_replace_a_pending_job() {
    let path = std::env::temp_dir().join(format!("xfer-damaged-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let request = b"pull\0peer:source\0local";
    drop(PendingJob::open(&dir, request).unwrap());
    let record = fs::read_dir(&path).unwrap().next().unwrap().unwrap().path();
    assert_eq!(fs::metadata(&record).unwrap().mode() & 0o777, 0o600);
    let mut damaged = fs::read(&record).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    for bytes in [&damaged[..], &[]] {
        fs::write(&record, bytes).unwrap();
        assert!(PendingJob::open(&dir, request).is_err());
        assert_eq!(fs::read(&record).unwrap(), bytes);
    }
    fs::remove_dir_all(path).unwrap();
}
