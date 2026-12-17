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

#[test]
fn refuses_exposed_or_aliased_records() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let path = std::env::temp_dir().join(format!("xfer-private-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let request = b"push\0source\0peer:result";
    assert!(matches!(PendingJob::open(&dir,b""), Err(e) if e.kind()==ErrorKind::InvalidInput));
    dir.set_permissions(fs::Permissions::from_mode(0o755))
        .unwrap();
    assert!(PendingJob::open(&dir, request).is_err());
    dir.set_permissions(fs::Permissions::from_mode(0o700))
        .unwrap();
    let id = PendingJob::open(&dir, request).unwrap().job();
    let record = fs::read_dir(&path).unwrap().next().unwrap().unwrap().path();
    fs::set_permissions(&record, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(PendingJob::open(&dir, request).is_err());
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
    let alias = path.join("alias");
    fs::hard_link(&record, &alias).unwrap();
    assert!(PendingJob::open(&dir, request).is_err());
    fs::remove_file(&record).unwrap();
    symlink(&alias, &record).unwrap();
    assert!(PendingJob::open(&dir, request).is_err());
    fs::rename(&alias, &record).unwrap();
    assert_eq!(PendingJob::open(&dir, request).unwrap().job(), id);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn interrupted_first_write_leaves_the_request_retryable() {
    use std::process::{Command, Stdio};

    const CHILD_DIR: &str = "XFER_TEST_LIMITED_INDEX";
    let request = b"push\0source\0peer:result";
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let dir = File::open(path).unwrap();
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the limit pointer is valid. Only the child changes its signal disposition.
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        }
        assert!(
            matches!(PendingJob::open(&dir, request), Err(e) if e.raw_os_error() == Some(libc::EFBIG))
        );
        return;
    }
    let path = std::env::temp_dir().join(format!("xfer-interrupted-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "interrupted_first_write_leaves_the_request_retryable",
        ])
        .env(CHILD_DIR, &path)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let dir = File::open(&path).unwrap();
    let id = PendingJob::open(&dir, request).unwrap().job();
    assert_eq!(PendingJob::open(&dir, request).unwrap().job(), id);
    fs::remove_dir_all(path).unwrap();
}
