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
fn index_directory_is_private_and_reused_by_a_retried_request() {
    use lucifer_xfer::initiator::open_index_directory;
    let home = std::env::temp_dir().join(format!("xfer-home-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o755).create(&home).unwrap();
    let request = b"push\0source\0server:result";
    let id = PendingJob::open(&open_index_directory(&home).unwrap(), request)
        .unwrap()
        .job();
    assert_eq!(
        fs::metadata(home.join(".xfer")).unwrap().mode() & 0o777,
        0o700
    );
    let retry = open_index_directory(&home).unwrap();
    assert_eq!(PendingJob::open(&retry, request).unwrap().job(), id);
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn index_directory_refuses_symlinked_or_exposed_locations() {
    use lucifer_xfer::initiator::open_index_directory;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        path::Path,
    };
    let root = std::env::temp_dir().join(format!("xfer-homes-{}", std::process::id()));
    let home = root.join("home");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
    let index = home.join(".xfer");
    let refused = |path: &Path| open_index_directory(path).unwrap_err();
    assert_eq!(refused(Path::new("home")).kind(), ErrorKind::InvalidInput);
    let link = root.join("link");
    symlink(&home, &link).unwrap();
    assert_eq!(refused(&link).raw_os_error(), Some(libc::ENOTDIR));
    assert!(open_index_directory(&link.join("")).is_err());
    for exposed in [0o775, 0o757] {
        fs::set_permissions(&home, fs::Permissions::from_mode(exposed)).unwrap();
        assert_eq!(refused(&home).kind(), ErrorKind::PermissionDenied);
    }
    assert!(fs::symlink_metadata(&index).is_err());
    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
    let elsewhere = root.join("elsewhere");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&elsewhere)
        .unwrap();
    symlink(&elsewhere, &index).unwrap();
    assert_eq!(refused(&home).raw_os_error(), Some(libc::ELOOP));
    fs::remove_file(&index).unwrap();
    fs::create_dir(&index).unwrap();
    fs::set_permissions(&index, fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(refused(&home).kind(), ErrorKind::PermissionDenied);
    assert_eq!(fs::metadata(&index).unwrap().mode() & 0o777, 0o750);
    fs::remove_dir_all(root).unwrap();
}

fn tree(root: &std::path::Path) -> Vec<(std::path::PathBuf, u32, Vec<u8>)> {
    let mut entries = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path).unwrap();
        let bytes = if meta.is_dir() {
            pending.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            Vec::new()
        } else if meta.is_symlink() {
            fs::read_link(&path)
                .unwrap()
                .into_os_string()
                .into_encoded_bytes()
        } else {
            fs::read(&path).unwrap()
        };
        entries.push((path, meta.mode(), bytes));
    }
    entries.sort();
    entries
}

#[test]
fn imported_principals_read_an_existing_pair_without_writing() {
    use lucifer_xfer::initiator::imported_principals;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        path::Path,
    };
    let home = std::env::temp_dir().join(format!("xfer-imported-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o755).create(&home).unwrap();
    let index = home.join(".xfer");
    let pair = index.join(format!("principals-{}", blake3::hash(b"lab")));
    let mode = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    let read = |alias: &str| {
        let before = tree(&home);
        let result = imported_principals(&home, alias);
        assert_eq!(tree(&home), before);
        result
    };
    let refused = || read("lab").err().expect("refused");
    assert!(read("lab").unwrap().is_none());
    fs::DirBuilder::new().mode(0o700).create(&index).unwrap();
    assert!(read("lab").unwrap().is_none());
    fs::write(&pair, [[1; 16], [2; 16]].concat()).unwrap();
    mode(&pair, 0o600).unwrap();
    let ids = read("lab").unwrap().unwrap();
    assert_eq!((ids.initiator, ids.agent), ([1; 16], [2; 16]));
    assert!(read("Lab").unwrap().is_none());

    fs::write(&pair, [1; 32]).unwrap();
    assert_eq!(refused().kind(), ErrorKind::InvalidData);
    fs::write(&pair, [[1; 16], [2; 16]].concat()).unwrap();
    mode(&pair, 0o644).unwrap();
    assert_eq!(refused().kind(), ErrorKind::PermissionDenied);
    mode(&pair, 0o600).unwrap();
    mode(&index, 0o750).unwrap();
    assert_eq!(refused().kind(), ErrorKind::PermissionDenied);
    mode(&index, 0o700).unwrap();
    mode(&home, 0o775).unwrap();
    assert_eq!(refused().kind(), ErrorKind::PermissionDenied);
    mode(&home, 0o755).unwrap();
    let elsewhere = home.join("elsewhere");
    fs::rename(&index, &elsewhere).unwrap();
    symlink(&elsewhere, &index).unwrap();
    assert_eq!(refused().raw_os_error(), Some(libc::ELOOP));
    assert_eq!(
        imported_principals(Path::new("home"), "lab")
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::InvalidInput)
    );
    fs::remove_dir_all(home).unwrap();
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

fn plan(job: u128) -> (lucifer_xfer::recovery::reconcile::Binding<'static>, Vec<u8>) {
    use lucifer_xfer::{
        layout::Layout,
        manifest::{self, Manifest},
        recovery::reconcile::{Binding, Direction},
    };
    let canonical = manifest::encode(Layout::new(3).unwrap(), &[7; 32], &[[7; 32]]).unwrap();
    let binding = Binding {
        job,
        initiator: b"alice",
        agent: b"server",
        direction: Direction::Push,
        source: b"source",
        parent: b"private",
        final_name: "result",
        manifest_id: Manifest::parse(&canonical, None).unwrap().id(),
        expected: Some([7; 32]),
        no_replace: true,
    };
    (binding, canonical)
}

#[test]
fn only_a_complete_plan_for_the_pending_job_can_follow_the_request() {
    use lucifer_xfer::recovery::journal::header;
    let path = std::env::temp_dir().join(format!("xfer-plan-tail-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let request = b"push\0source\0server:result";
    let job = PendingJob::open(&dir, request).unwrap().job();
    let record = fs::read_dir(&path).unwrap().next().unwrap().unwrap().path();
    let prefix = fs::read(&record).unwrap();
    let (mut binding, canonical) = plan(job);
    let valid = header::encode(&binding, &canonical).unwrap();
    fs::write(&record, [&prefix[..], &valid].concat()).unwrap();
    assert_eq!(PendingJob::open(&dir, request).unwrap().job(), job);
    binding.job ^= 1;
    let other = header::encode(&binding, &canonical).unwrap();
    let mut damaged = valid.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let trailing = [&valid[..], &[0]].concat();
    for tail in [&other[..], &damaged, &valid[..valid.len() - 1], &trailing] {
        let bytes = [&prefix[..], tail].concat();
        fs::write(&record, &bytes).unwrap();
        assert!(
            matches!(PendingJob::open(&dir, request), Err(e) if e.kind()==ErrorKind::InvalidData)
        );
        assert_eq!(fs::read(&record).unwrap(), bytes);
    }
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn retries_keep_the_original_binding_and_manifest() {
    let path = std::env::temp_dir().join(format!("xfer-plan-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let request = b"push\0source\0server:result";
    let open = || PendingJob::open(&dir, request).unwrap();
    let first = open();
    let (mut binding, canonical) = plan(first.job());
    assert!(first.plan().unwrap().is_none());
    binding.job ^= 1;
    assert!(
        matches!(first.save_plan(&binding, &canonical), Err(e) if e.kind()==ErrorKind::InvalidInput)
    );
    binding.job ^= 1;
    drop(open().save_plan(&binding, &canonical).unwrap());
    let retry = open().save_plan(&binding, &canonical).unwrap();
    binding.agent = b"other";
    assert!(
        matches!(retry.save_plan(&binding, &canonical), Err(e) if e.kind()==ErrorKind::AlreadyExists)
    );
    binding.agent = b"server";
    let reopened = open();
    let saved = reopened.plan().unwrap().unwrap();
    assert!(saved.binding == binding);
    assert_eq!(saved.manifest.id(), binding.manifest_id);
    assert_eq!(saved.manifest.chunk_digest(0), Some(&[7; 32]));
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn planning_cannot_append_to_a_displaced_index() {
    let path = std::env::temp_dir().join(format!("xfer-displaced-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let pending = PendingJob::open(&dir, b"push\0source\0server:result").unwrap();
    let (binding, canonical) = plan(pending.job());
    let record = fs::read_dir(&path).unwrap().next().unwrap().unwrap().path();
    let original = fs::read(&record).unwrap();
    let displaced = path.join("displaced");
    fs::rename(&record, &displaced).unwrap();
    fs::copy(&displaced, &record).unwrap();
    assert!(
        matches!(pending.save_plan(&binding, &canonical), Err(e) if e.kind() == ErrorKind::InvalidData)
    );
    assert_eq!(fs::read(displaced).unwrap(), original);
    assert_eq!(fs::read(record).unwrap(), original);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn starting_requires_a_plan_and_retries_must_query() {
    let path = std::env::temp_dir().join(format!("xfer-start-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let open = || PendingJob::open(&dir, b"push\0source\0server:result").unwrap();
    let (binding, canonical) = plan(open().job());
    assert!(matches!(open().record_start(), Err(e) if e.kind() == ErrorKind::InvalidInput));
    let planned = open().save_plan(&binding, &canonical).unwrap();
    assert!(!planned.has_started());
    let started = planned.record_start().unwrap();
    assert!(started.has_started());
    drop(started);
    let retry = open().save_plan(&binding, &canonical).unwrap();
    assert!(retry.has_started());
    assert!(retry.plan().unwrap().unwrap().binding == binding);
    assert!(matches!(retry.record_start(), Err(e) if e.kind() == ErrorKind::AlreadyExists));
    assert!(open().has_started());
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_torn_or_mismatched_start_must_not_allow_a_retry() {
    use lucifer_xfer::recovery::journal::header;
    let path = std::env::temp_dir().join(format!("xfer-start-tail-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let request = b"push\0source\0server:result";
    let open = || PendingJob::open(&dir, request);
    let pending = open().unwrap();
    let record = fs::read_dir(&path).unwrap().next().unwrap().unwrap().path();
    let prefix = fs::read(&record).unwrap();
    let (mut binding, canonical) = plan(pending.job());
    let planned = pending.save_plan(&binding, &canonical).unwrap();
    let offset = fs::metadata(&record).unwrap().len() as usize;
    drop(planned.record_start().unwrap());
    let full = fs::read(&record).unwrap();
    let start = &full[offset..];
    binding.agent = b"another";
    let other = header::encode(&binding, &canonical).unwrap();
    let mut corrupt = full.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    for bytes in [
        full[..full.len() - 1].to_vec(),
        corrupt,
        [&full[..], &[0]].concat(),
        [&prefix[..], &other, start].concat(),
    ] {
        fs::write(&record, &bytes).unwrap();
        assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::InvalidData));
        assert_eq!(fs::read(&record).unwrap(), bytes);
    }
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn starting_refuses_a_displaced_plan() {
    let path = std::env::temp_dir().join(format!("xfer-start-moved-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let pending = PendingJob::open(&dir, b"push\0source\0server:result").unwrap();
    let (binding, canonical) = plan(pending.job());
    let planned = pending.save_plan(&binding, &canonical).unwrap();
    let record = fs::read_dir(&path).unwrap().next().unwrap().unwrap().path();
    let displaced = path.join("displaced");
    fs::rename(&record, &displaced).unwrap();
    fs::copy(&displaced, &record).unwrap();
    assert!(matches!(planned.record_start(), Err(e) if e.kind() == ErrorKind::InvalidData));
    assert_eq!(fs::read(displaced).unwrap(), fs::read(record).unwrap());
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn copy_retry_reuses_only_the_job_id_without_opening_the_source() {
    use lucifer_xfer::recovery::reconcile::Direction::{Pull, Push};
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path};

    let path = std::env::temp_dir().join(format!("xfer-copy-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let local = Path::new(OsStr::from_bytes(b"./missing\xff"));
    let other = Path::new(OsStr::from_bytes(b"./missing\xfe"));
    let open = |direction, source: &Path, alias, name| {
        PendingJob::open_copy(&dir, direction, source, alias, name).unwrap()
    };
    let first = open(Push, local, "lab", "file");
    let job = first.job();
    let attempt = first.new_attempt().unwrap();
    assert_eq!(attempt.job, job);
    drop(first);

    for suffix in [".", "", ".."] {
        let directory = local.join(suffix);
        let result = PendingJob::open_copy(&dir, Push, &directory, "lab", "file");
        assert!(
            matches!(&result, Err(e) if e.kind() == ErrorKind::InvalidInput),
            "directory operand {directory:?} for job {job} returned {:?}",
            result.map(|job| job.job())
        );
    }

    let absolute = std::env::current_dir()
        .unwrap()
        .join(local.file_name().unwrap());
    let retry = open(Push, &absolute, "lab", "file").new_attempt().unwrap();
    assert_eq!(retry.job, job);
    assert_ne!(retry.nonce, attempt.nonce);
    for (direction, file, alias, name) in [
        (Pull, local, "lab", "file"),
        (Push, other, "lab", "file"),
        (Push, local, "lab2", "file"),
        (Push, local, "lab", "file2"),
        (Push, local, "la", "bfile"),
    ] {
        assert_ne!(open(direction, file, alias, name).job(), job);
    }
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn interrupted_push_requires_a_query_before_another_start() {
    use lucifer_xfer::{
        initiator::PushError,
        manifest::{Manifest, wire},
        recovery::checkpoint::confirmation,
        sender::linux::rooted::RootedSource,
    };
    let path = std::env::temp_dir().join(format!("xfer-push-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    fs::write(path.join("source"), b"abc").unwrap();
    let source = || RootedSource::plan(&dir, "source", None).unwrap();
    let open = || PendingJob::open(&dir, b"push\0source\0server:result");
    let attempt = open().unwrap().new_attempt().unwrap();
    let (mut binding, _) = plan(attempt.job);
    let file = source();
    let manifest = Manifest::parse(file.canonical(), None).unwrap();
    binding.manifest_id = manifest.id();
    binding.expected = Some(*manifest.file_digest());

    let mut output = Vec::new();
    let mut unrelated = attempt;
    unrelated.job ^= 1;
    let push = || lucifer_xfer::initiator::AuthenticatedPush {
        initiator: b"client",
        agent: b"server",
        source: b"/client/source",
        remote: "result",
        expected: None,
    };
    let mut mismatch = push();
    mismatch.expected = Some([0; 32]);
    let mut empty = push();
    empty.source = b"";
    let mut traversal = push();
    traversal.remote = "../result";
    for (id, request) in [
        (unrelated, push()),
        (attempt, mismatch),
        (attempt, empty),
        (attempt, traversal),
    ] {
        let result = request.send_over_stdio(
            open().unwrap(),
            id,
            source(),
            &mut std::io::empty(),
            &mut output,
        );
        assert!(
            matches!(&result, Err(PushError::Preparation(e)) if e.kind() == ErrorKind::InvalidInput)
        );
        assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
        drop(result);
        assert!(output.is_empty());
    }

    let exchange = |mut input: &[u8], expected| {
        let mut sent = Vec::new();
        let result =
            push().send_over_stdio(open().unwrap(), attempt, source(), &mut input, &mut sent);
        assert!(matches!(
            &result,
            Err(PushError::Preparation(e)) if e.is_exchange() && e.kind() == expected
        ));
        assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
        drop(result);
        assert!(open().unwrap().plan().unwrap().is_none());
        sent
    };
    let hello = b"\0\0\0\x06XFER\x02\x05";
    assert_eq!(exchange(b"", ErrorKind::UnexpectedEof), hello);
    assert_eq!(
        exchange(b"\0\0\0\x06XFER\x01\x03", ErrorKind::Unsupported),
        hello
    );

    let mut identity = attempt.job.to_be_bytes().to_vec();
    identity.extend(attempt.nonce.to_be_bytes());
    identity.extend(1u64.to_be_bytes());
    let mut request = hello.to_vec();
    request.extend(47u32.to_be_bytes());
    request.extend(&identity);
    request.extend(b"\x01result");
    let mut reply = hello.to_vec();
    reply.extend(41u32.to_be_bytes());
    reply.extend(&identity);
    reply.push(8);
    assert_eq!(exchange(&reply, ErrorKind::InvalidData), request);

    *reply.last_mut().unwrap() = 0;
    let sent = exchange(&reply, ErrorKind::UnexpectedEof);
    let binding_frame = sent.strip_prefix(request.as_slice()).unwrap();
    assert_eq!(&binding_frame[4..44], identity);
    assert_eq!(&binding_frame[44..48], b"SRCE");

    // The answer to manifest 2 decides whether this job may start.
    let frame = |number: u64, tag: &[u8; 4], value: &[u8]| {
        let mut frame = (40 + 4 + value.len() as u32).to_be_bytes().to_vec();
        frame.extend(&identity[..32]);
        frame.extend(number.to_be_bytes());
        frame.extend(tag);
        frame.extend(value);
        frame
    };
    reply.extend(frame(1, b"PRNT", &[7; 16]));
    let offered = exchange(&reply, ErrorKind::UnexpectedEof);
    let mut offer = offered.strip_prefix(sent.as_slice()).unwrap();
    assert_eq!(
        wire::read(&mut offer, attempt, 2, None).unwrap(),
        file.canonical()
    );
    assert!(offer.is_empty());
    let answer = |tag, id: &[u8]| [&reply[..], &frame(2, tag, id)].concat();
    for (tag, id) in [(b"HELD", &[0; 32]), (b"STAG", &binding.manifest_id)] {
        assert_eq!(exchange(&answer(tag, id), ErrorKind::InvalidData), offered);
    }
    for (tag, expected) in [
        (b"TAKN", ErrorKind::AlreadyExists),
        (b"FULL", ErrorKind::StorageFull),
    ] {
        let replies = answer(tag, &binding.manifest_id);
        let mut sent = Vec::new();
        let result = push().send_over_stdio(
            open().unwrap(),
            attempt,
            source(),
            &mut replies.as_slice(),
            &mut sent,
        );
        assert!(matches!(&result, Err(PushError::Refused(e)) if e.kind() == expected));
        assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
        drop(result);
        assert!(open().unwrap().plan().unwrap().is_none());
        assert_eq!(sent, offered);
    }

    let pull = lucifer_xfer::recovery::reconcile::Binding {
        direction: lucifer_xfer::recovery::reconcile::Direction::Pull,
        ..binding
    };
    let result = open().unwrap().push_over_stdio(
        &pull,
        attempt,
        source(),
        &mut std::io::empty(),
        &mut output,
    );
    assert!(
        matches!(result, Err(PushError::Preparation(e)) if e.kind() == ErrorKind::InvalidInput)
    );
    assert!(output.is_empty());

    drop(
        open()
            .unwrap()
            .save_plan(&binding, file.canonical())
            .unwrap(),
    );
    let planned = open().unwrap();
    let attempt = planned.new_attempt().unwrap();
    let mut held = frame(2, b"HELD", &binding.manifest_id);
    held[20..36].copy_from_slice(&attempt.nonce.to_be_bytes());
    let outcome = planned
        .push_over_stdio(&binding, attempt, file, &mut held.as_slice(), &mut output)
        .unwrap();
    assert!(outcome.transfer.is_err());
    assert!(outcome.pending.has_started());
    assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    drop(outcome);
    let mut frames = &output[..];
    let bytes = wire::read(&mut frames, attempt, 2, None).unwrap();
    confirmation::read_start(&mut frames, attempt, 3, binding.manifest_id).unwrap();

    let retry = open().unwrap();
    assert!(retry.has_started());
    let saved = retry.plan().unwrap().unwrap();
    assert!(saved.binding == binding);
    assert_eq!(
        saved.manifest.id(),
        Manifest::parse(&bytes, None).unwrap().id()
    );
    let next = retry.new_attempt().unwrap();
    output.clear();
    let result = push().send_over_stdio(retry, next, source(), &mut std::io::empty(), &mut output);
    assert!(
        matches!(&result, Err(PushError::Preparation(e)) if e.kind() == ErrorKind::AlreadyExists)
    );
    assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    drop(result);
    assert!(output.is_empty());
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn pull_records_start_before_receiver_creation_and_refuses_a_second_start() {
    use lucifer_xfer::{
        initiator::PullError,
        recovery::{
            checkpoint::{
                batch::ReceiveError,
                publication::linux::{RootedDestination, receiver::ReceiveNewError},
            },
            reconcile::Direction,
        },
    };
    let path = std::env::temp_dir().join(format!("xfer-pull-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let open = || PendingJob::open(&dir, b"pull\0server:source\0result");
    let attempt = open().unwrap().new_attempt().unwrap();
    let (push, canonical) = plan(attempt.job);
    let target = || RootedDestination::open(&dir, "result").unwrap();
    let parent = *target().parent_id();
    let push = lucifer_xfer::recovery::reconcile::Binding {
        parent: &parent,
        ..push
    };
    let mut output = Vec::new();
    let mut unrelated = attempt;
    unrelated.job ^= 1;
    let binding = lucifer_xfer::recovery::reconcile::Binding {
        direction: Direction::Pull,
        ..push
    };
    let mut wrong_job = binding;
    wrong_job.job ^= 1;
    let mut wrong_parent = binding;
    wrong_parent.parent = &[0; 16];
    for (request, id) in [
        (push, attempt),
        (binding, unrelated),
        (wrong_job, attempt),
        (wrong_parent, attempt),
    ] {
        let result = open().unwrap().pull_over_stdio(
            request,
            id,
            target(),
            &canonical,
            &mut std::io::empty(),
            &mut output,
        );
        assert!(
            matches!(&result, Err(PullError::Preparation(e) | PullError::Refused(e)) if e.kind() == ErrorKind::InvalidInput)
        );
        assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
        drop(result);
    }
    assert!(open().unwrap().plan().unwrap().is_none());
    let pending = open().unwrap();
    let index = fs::read_dir(&path).unwrap().next().unwrap().unwrap().path();
    let displaced = path.join("displaced");
    fs::rename(&index, &displaced).unwrap();
    let result = pending.pull_over_stdio(
        binding,
        attempt,
        target(),
        &canonical,
        &mut std::io::empty(),
        &mut output,
    );
    fs::rename(&displaced, &index).unwrap();
    assert!(matches!(&result, Err(PullError::Preparation(e)) if e.kind() == ErrorKind::NotFound));
    assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    drop(result);
    assert!(open().unwrap().plan().unwrap().is_none());
    let staged = || {
        let count = |dir, prefix| {
            fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| name.starts_with(prefix))
                .count()
        };
        (
            count(path.clone(), ".lucifer-partial-"),
            count(path.join(".lucifer"), "job-"),
        )
    };
    assert_eq!(staged(), (0, 0));

    drop(open().unwrap().save_plan(&binding, &canonical).unwrap());
    let destination = path.join(binding.final_name);
    fs::write(&destination, b"existing").unwrap();
    let changed = lucifer_xfer::recovery::reconcile::Binding {
        source: b"changed",
        ..binding
    };
    for (request, conflict) in [(changed, true), (binding, false)] {
        let pending = open().unwrap();
        let attempt = pending.new_attempt().unwrap();
        let result = pending.pull_over_stdio(
            request,
            attempt,
            target(),
            &canonical,
            &mut std::io::empty(),
            &mut output,
        );
        let error = match &result {
            Err(PullError::Preparation(error)) if conflict => error,
            Err(PullError::Refused(error)) if !conflict => error,
            _ => panic!("saved plan conflict: {conflict}"),
        };
        assert_eq!(error.kind(), ErrorKind::AlreadyExists);
        drop(result);
        assert!(!open().unwrap().has_started());
    }
    assert_eq!(fs::read(&destination).unwrap(), b"existing");
    fs::remove_file(&destination).unwrap();

    let pending = open().unwrap();
    let attempt = pending.new_attempt().unwrap();
    let outcome = pending
        .pull_over_stdio(
            binding,
            attempt,
            target(),
            &canonical,
            &mut std::io::empty(),
            &mut output,
        )
        .unwrap();
    assert!(
        matches!(outcome.transfer, Err(ReceiveNewError::Receive(ReceiveError::Transport(e))) if e.kind() == ErrorKind::UnexpectedEof)
    );
    assert_eq!(staged(), (1, 1));
    assert!(!destination.exists());
    assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    drop(outcome.pending);

    let retry = open().unwrap();
    assert!(retry.has_started());
    assert!(retry.plan().unwrap().unwrap().binding == binding);
    let next = retry.new_attempt().unwrap();
    output.clear();
    let result = retry.pull_over_stdio(
        binding,
        next,
        target(),
        &canonical,
        &mut std::io::empty(),
        &mut output,
    );
    assert!(
        matches!(&result, Err(PullError::Preparation(e)) if e.kind() == ErrorKind::AlreadyExists)
    );
    assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    drop(result);
    assert!(output.is_empty());
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn saved_hash_blocks_changed_and_omitted_values_before_ssh() {
    use lucifer_xfer::{initiator::open_index_directory, recovery::reconcile::Direction};
    let home = std::env::temp_dir().join(format!("xfer-hash-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
    let dir = open_index_directory(&home).unwrap();
    let open = || {
        PendingJob::open_copy(
            &dir,
            Direction::Push,
            "source".as_ref(),
            "capture",
            "result",
        )
        .unwrap()
    };
    let job = open();
    let (binding, canonical) = plan(job.job());
    drop(job.save_plan(&binding, &canonical).unwrap());
    let changed = format!("blake3:{}", "08".repeat(32));
    for started in [false, true] {
        if started {
            drop(open().record_start().unwrap());
        }
        for options in [&[][..], &["--hash", changed.as_str()]] {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_xfer"))
                .arg("push")
                .args(options)
                .args(["source", "capture:result"])
                .env("HOME", &home)
                .env(
                    "PATH",
                    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"),
                )
                .env("XFER", env!("CARGO_BIN_EXE_xfer"))
                .output()
                .unwrap();
            assert!(!home.join("request").exists());
            assert_eq!(output.status.code(), Some(6));
        }
    }
    let existing = home.join("existing");
    fs::write(&existing, b"keep").unwrap();
    let open_pull =
        || PendingJob::open_copy(&dir, Direction::Pull, &existing, "capture", "source").unwrap();
    let pull_job = open_pull();
    let (mut pull_binding, pull_canonical) = plan(pull_job.job());
    pull_binding.direction = Direction::Pull;
    drop(pull_job.save_plan(&pull_binding, &pull_canonical).unwrap());
    for (started, expected_err) in [
        (
            false,
            b"xfer: --hash conflicts with saved plan\n".as_slice(),
        ),
        (
            true,
            b"xfer: unknown: --hash conflicts with saved plan\n".as_slice(),
        ),
    ] {
        if started {
            drop(open_pull().record_start().unwrap());
        }
        for options in [&[][..], &["--hash", changed.as_str()]] {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_xfer"))
                .arg("pull")
                .args(options)
                .args(["capture:source", existing.to_str().unwrap()])
                .env("HOME", &home)
                .env(
                    "PATH",
                    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"),
                )
                .env("XFER", env!("CARGO_BIN_EXE_xfer"))
                .output()
                .unwrap();
            assert!(!home.join("request").exists());
            assert_eq!(output.status.code(), Some(6));
            assert_eq!(output.stderr, expected_err);
        }
    }
    assert_eq!(fs::read(&existing).unwrap(), b"keep");
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn started_cli_request_cannot_report_unpublished() {
    use lucifer_xfer::{initiator::open_index_directory, recovery::reconcile::Direction};
    let home = std::env::temp_dir().join(format!("xfer-cli-started-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
    let dir = open_index_directory(&home).unwrap();
    let start = |direction, local: &str, alias, remote| {
        let job = PendingJob::open_copy(&dir, direction, local.as_ref(), alias, remote).unwrap();
        let (mut binding, canonical) = plan(job.job());
        binding.direction = direction;
        binding.expected = None;
        job.save_plan(&binding, &canonical)
            .unwrap()
            .record_start()
            .unwrap()
            .job()
    };
    let run_against = |old: &str, args: [&str; 3], code: i32, expected: &str| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_xfer"))
            .args(args)
            .env("HOME", &home)
            .env("OLD_AGENT", old)
            .env(
                "PATH",
                concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"),
            )
            .env("XFER", env!("CARGO_BIN_EXE_xfer"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code));
        assert!(output.stdout.is_empty());
        assert_eq!(
            output.stderr,
            format!("xfer: unknown: {expected}\n").as_bytes()
        );
    };
    let run = |args, expected: &str| run_against("0", args, 4, expected);
    start(Direction::Pull, "result", "capture", "source");
    run(
        ["pull", "capture:source", "result"],
        "pull completion unconfirmed",
    );
    let capture = home.join("request");
    assert!(!capture.exists());

    start(Direction::Push, "source", "incompatible", "result");
    run(
        ["push", "source", "incompatible:result"],
        "push result query failed",
    );

    let job = start(Direction::Push, "source", "capture", "result");
    let query = || {
        run(
            ["push", "source", "capture:result"],
            "agent does not support result queries",
        );
        let bytes = fs::read(&capture).unwrap();
        fs::remove_file(&capture).unwrap();
        let request = bytes
            .strip_prefix(b"\0\0\0\x06XFER\x01\x01\0\0\0\x2f")
            .unwrap();
        assert_eq!(request[..16], job.to_be_bytes());
        assert_eq!(&request[32..40], &1u64.to_be_bytes());
        assert_eq!(&request[40..], b"\x03result");
        request[16..32].to_vec()
    };
    assert_ne!(query(), query());

    use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
    let job = PendingJob::open_copy(
        &dir,
        Direction::Push,
        "source".as_ref(),
        "configured",
        "result",
    )
    .unwrap();
    let (binding, canonical) = plan(job.job());
    let absolute = std::path::absolute("source").unwrap();
    let source = blake3::derive_key(
        "lucifer xfer push source v1",
        absolute.as_os_str().as_bytes(),
    );
    let binding = lucifer_xfer::recovery::reconcile::Binding {
        initiator: &[1; 16],
        agent: &[2; 16],
        source: &source,
        expected: None,
        ..binding
    };
    drop(
        job.save_plan(&binding, &canonical)
            .unwrap()
            .record_start()
            .unwrap(),
    );
    let pair = home.join(format!(".xfer/principals-{}", blake3::hash(b"configured")));
    fs::write(&pair, [[1; 16], [2; 16]].concat()).unwrap();
    fs::set_permissions(&pair, fs::Permissions::from_mode(0o600)).unwrap();
    let hello = home.join("hello");
    let configured = ["push", "source", "configured:result"];
    let greeted = || {
        assert_eq!(fs::read(&hello).unwrap(), b"\0\0\0\x06XFER\x02\x15");
        fs::remove_file(&hello).unwrap();
    };
    run(configured, "push completion unconfirmed");
    greeted();
    run_against("1", configured, 8, "unsupported SSH agent protocol");
    greeted();
    fs::write(&pair, [[1; 16], [3; 16]].concat()).unwrap();
    run(configured, "push result query failed");
    assert!(!hello.exists());
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn started_pull_confirms_an_unexpired_receipt_locally_without_ssh() {
    use lucifer_xfer::{
        initiator::{AuthenticatedPull, open_index_directory},
        recovery::{checkpoint::publication::linux::RootedDestination, reconcile::Direction},
        sender::linux::rooted::RootedSource,
    };
    use std::{
        os::unix::{fs::PermissionsExt, net::UnixStream},
        time::{Duration, SystemTime},
    };
    let home = std::env::temp_dir().join(format!("xfer-cli-confirm-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
    let home = fs::canonicalize(home).unwrap();
    let dir = open_index_directory(&home).unwrap();
    let pair = home.join(format!(".xfer/principals-{}", blake3::hash(b"capture")));
    let configure = |agent: [u8; 16]| {
        fs::write(&pair, [[1; 16], agent].concat()).unwrap();
        fs::set_permissions(&pair, fs::Permissions::from_mode(0o600)).unwrap();
    };
    configure([2; 16]);
    fs::write(home.join("source"), b"payload").unwrap();
    let root = File::open(&home).unwrap();
    let result = home.join("result");
    let pending = PendingJob::open_copy(&dir, Direction::Pull, &result, "capture", "file").unwrap();
    let job = pending.job();
    let attempt = pending.new_attempt().unwrap();
    let source = RootedSource::plan(&root, "source", None).unwrap();
    let (sender, receiver) = UnixStream::pair().unwrap();
    for stream in [&sender, &receiver] {
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
    }
    std::thread::scope(|scope| {
        scope.spawn(move || {
            source
                .serve_pull_over_stdio(attempt, 2, 3, &mut &sender, &mut &sender)
                .unwrap()
        });
        let outcome = AuthenticatedPull {
            initiator: &[1; 16],
            agent: &[2; 16],
            source: b"file",
            expected: None,
        }
        .receive_over_stdio(
            pending,
            attempt,
            RootedDestination::open(&root, "result").unwrap(),
            &mut &receiver,
            &mut &receiver,
        )
        .unwrap();
        outcome.transfer.unwrap();
    });
    fs::remove_file(home.join("source")).unwrap();

    let run = || {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_xfer"))
            .args(["pull", "capture:file", "result"])
            .current_dir(&home)
            .env("HOME", &home)
            .env(
                "PATH",
                concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"),
            )
            .env("XFER", env!("CARGO_BIN_EXE_xfer"))
            .output()
            .unwrap();
        assert!(output.stdout.is_empty());
        assert!(!home.join("request").exists());
        (
            output.status.code(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let digest = blake3::hash(b"payload");
    let completed = (
        Some(0),
        format!("xfer: completed: job {job:032x} blake3:{digest}\n"),
    );
    let unknown = (
        Some(4),
        "xfer: unknown: pull completion unconfirmed\n".to_owned(),
    );
    assert_eq!(run(), completed);
    let journal = File::open(home.join(format!(".lucifer/job-{job:032x}"))).unwrap();
    let week = Duration::from_secs(7 * 24 * 60 * 60);
    let now = SystemTime::now();
    for (modified, expected) in [
        (now - week + Duration::from_secs(60), &completed),
        (now - week, &unknown),
        (now + Duration::from_secs(60), &unknown),
    ] {
        journal.set_modified(modified).unwrap();
        assert_eq!(&run(), expected);
    }
    journal.set_modified(SystemTime::now()).unwrap();
    configure([3; 16]);
    assert_eq!(run(), unknown);
    assert_eq!(fs::read(&result).unwrap(), b"payload");
    fs::remove_dir_all(home).unwrap();
}

/// Wraps each write in one SSH record, as the agent does after the 0x13 greeting.
struct Records(File);

impl std::io::Write for Records {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.write_all(&(data.len() as u32).to_be_bytes())?;
        self.0.write_all(data)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Accept request 1 for a remote name of `NAME` bytes as the agent does. Return its operation last.
/// The fake `ssh` passes its own pipes as descriptors 3 and 4.
fn accept_cli_request<const NAME: usize>() -> (
    File,
    Records,
    lucifer_xfer::recovery::checkpoint::batch::Attempt,
    u8,
) {
    use std::io::{Read, Write};

    let mut input = File::open("/proc/self/fd/3").unwrap();
    let mut output = File::options().write(true).open("/proc/self/fd/4").unwrap();
    let mut hello = [0; 10];
    input.read_exact(&mut hello).unwrap();
    output.write_all(&hello).unwrap();
    let mut output = Records(output);
    input.read_exact(&mut hello).unwrap();
    output.write_all(&hello).unwrap();

    // Length, job, nonce, request number and operation, then the name.
    let mut request = [0; 4 + 40 + 1];
    input.read_exact(&mut request).unwrap();
    input.read_exact(&mut [0; NAME]).unwrap();
    let id = |at: usize| u128::from_be_bytes(request[at..at + 16].try_into().unwrap());
    let attempt = lucifer_xfer::recovery::checkpoint::batch::Attempt {
        job: id(4),
        nonce: id(20),
    };
    let accepted = [&41u32.to_be_bytes()[..], &request[4..44], &[0]].concat();
    output.write_all(&accepted).unwrap();
    (input, output, attempt, request[44])
}

fn serve_pull_peer(root: &std::path::Path) {
    use lucifer_xfer::sender::linux::rooted::RootedSource;

    let (mut input, mut output, attempt, _) = accept_cli_request::<4>();
    if fs::remove_file(root.join("race")).is_ok() {
        fs::write(root.join("result"), b"raced").unwrap();
    }
    let dir = File::open(root).unwrap();
    let served = RootedSource::plan(&dir, "source", None)
        .unwrap()
        .serve_pull_over_stdio(attempt, 2, 3, &mut input, &mut output);
    if served.is_err() {
        std::process::exit(1);
    }
}

/// Answer one `xfer push` to the remote name `result` beneath `root`, new or repeated.
fn serve_push_peer(root: &std::path::Path) {
    use lucifer_xfer::{
        agent::AuthenticatedPush, recovery::checkpoint::publication::linux::RootedDestination,
    };

    const QUERY: u8 = 3;
    let (mut input, mut output, attempt, operation) = accept_cli_request::<6>();
    let push = AuthenticatedPush {
        initiator: &[1; 16],
        agent: &[2; 16],
        expected: None,
    };
    let dir = File::open(root).unwrap();
    let destination = RootedDestination::open(&dir, "result").unwrap();
    let (served, code) = if operation == QUERY {
        let served = push.answer_query_over_stdio(destination, attempt, &mut input, &mut output);
        (served, 4)
    } else {
        let served = push.receive_over_stdio(destination, attempt, &mut input, &mut output);
        (served, 6)
    };
    if served.is_err() {
        std::process::exit(code);
    }
}

const CLI_PEER: &str = "LUCIFER_TEST_CLI_PEER";

struct PeerHome(std::path::PathBuf);

impl Drop for PeerHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn setup_cli_peer_home(label: &str, test: &str) -> PeerHome {
    use lucifer_xfer::initiator::open_index_directory;
    use std::os::unix::fs::PermissionsExt;

    let home = std::env::temp_dir().join(format!("xfer-cli-{label}-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
    let home = fs::canonicalize(home).unwrap();
    open_index_directory(&home).unwrap();
    let pair = home.join(format!(".xfer/principals-{}", blake3::hash(b"lab")));
    fs::write(&pair, [[1; 16], [2; 16]].concat()).unwrap();
    fs::set_permissions(&pair, fs::Permissions::from_mode(0o600)).unwrap();
    let ssh = home.join("ssh");
    let script = format!(
        "#!/bin/sh\n: > \"$HOME/ssh-ran\"\nexec \"$TEST_BINARY\" --exact {test} 3<&0 4>&1 >/dev/null\n"
    );
    fs::write(&ssh, script).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(home.join("source"), b"payload").unwrap();
    PeerHome(home)
}

fn run_cli_with_peer(home: &std::path::Path, args: &[&str]) -> (Option<i32>, String) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xfer"))
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("PATH", home)
        .env("TEST_BINARY", std::env::current_exe().unwrap())
        .env(CLI_PEER, home)
        .output()
        .unwrap();
    assert!(output.stdout.is_empty());
    (
        output.status.code(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn pull_refused_by_an_existing_file_completes_once_the_file_is_gone() {
    use std::os::unix::fs::symlink;

    if let Some(root) = std::env::var_os(CLI_PEER) {
        return serve_pull_peer(root.as_ref());
    }
    let home = setup_cli_peer_home(
        "refused-pull",
        "pull_refused_by_an_existing_file_completes_once_the_file_is_gone",
    );
    let result = home.0.join("result");
    let ran = home.0.join("ssh-ran");
    let conflict = (Some(6), "xfer: pull destination conflict\n".to_owned());

    fs::write(&result, b"existing").unwrap();
    assert_eq!(
        run_cli_with_peer(&home.0, &["pull", "lab:file", "result"]),
        conflict
    );
    assert_eq!(
        run_cli_with_peer(&home.0, &["pull", "lab:file", "result"]),
        conflict
    );
    let wrong = format!("blake3:{}", "0".repeat(64));
    assert_eq!(
        run_cli_with_peer(&home.0, &["pull", "--hash", &wrong, "lab:file", "result"]),
        conflict
    );
    assert!(!ran.exists());
    assert!(!home.0.join(".lucifer").exists());
    assert_eq!(fs::read(&result).unwrap(), b"existing");

    fs::remove_file(&result).unwrap();
    symlink("source", &result).unwrap();
    assert_eq!(
        run_cli_with_peer(&home.0, &["pull", "lab:file", "result"]),
        conflict
    );
    assert!(!ran.exists());
    assert_eq!(
        fs::read_link(&result).unwrap(),
        std::path::Path::new("source")
    );
    assert_eq!(fs::read(home.0.join("source")).unwrap(), b"payload");

    fs::remove_file(&result).unwrap();
    symlink("missing", &result).unwrap();
    assert_eq!(
        run_cli_with_peer(&home.0, &["pull", "lab:file", "result"]),
        conflict
    );
    assert!(!ran.exists());
    assert_eq!(
        fs::read_link(&result).unwrap(),
        std::path::Path::new("missing")
    );

    fs::remove_file(&result).unwrap();
    fs::create_dir(&result).unwrap();
    assert_eq!(
        run_cli_with_peer(&home.0, &["pull", "lab:file", "result"]),
        conflict
    );
    assert!(!ran.exists());
    assert!(result.is_dir());

    fs::remove_dir(&result).unwrap();
    let (code, completed) = run_cli_with_peer(&home.0, &["pull", "lab:file", "result"]);
    assert!(ran.exists());
    let job = completed.lines().next().unwrap().to_owned();
    let id = job.strip_prefix("xfer: job ").unwrap();
    let digest = blake3::hash(b"payload");
    assert_eq!(code, Some(0));
    assert_eq!(
        completed,
        format!("{job}\nxfer: completed: job {id} blake3:{digest}\n")
    );
    assert_eq!(fs::read(&result).unwrap(), b"payload");

    fs::remove_file(&ran).unwrap();
    assert_eq!(
        run_cli_with_peer(&home.0, &["pull", "lab:file", "result"]),
        (
            Some(0),
            format!("xfer: completed: job {id} blake3:{digest}\n")
        )
    );
    assert!(!ran.exists());
}

#[test]
fn pull_refused_after_ssh_starts_completes_once_the_file_is_gone() {
    if let Some(root) = std::env::var_os(CLI_PEER) {
        return serve_pull_peer(root.as_ref());
    }
    let home = setup_cli_peer_home(
        "raced-pull",
        "pull_refused_after_ssh_starts_completes_once_the_file_is_gone",
    );
    let result = home.0.join("result");
    let ran = home.0.join("ssh-ran");
    fs::write(home.0.join("race"), b"").unwrap();

    let (code, refused) = run_cli_with_peer(&home.0, &["pull", "lab:file", "result"]);
    assert!(ran.exists());
    let job = refused.lines().next().unwrap().to_owned();
    let id = job.strip_prefix("xfer: job ").unwrap();
    assert_eq!(code, Some(6));
    assert_eq!(refused, format!("{job}\nxfer: pull destination conflict\n"));
    assert_eq!(fs::read(&result).unwrap(), b"raced");

    fs::remove_file(&ran).unwrap();
    assert_eq!(
        run_cli_with_peer(&home.0, &["pull", "lab:file", "result"]),
        (Some(6), "xfer: pull destination conflict\n".to_owned())
    );
    assert!(!ran.exists());

    fs::remove_file(&result).unwrap();
    let digest = blake3::hash(b"payload");
    assert_eq!(
        run_cli_with_peer(&home.0, &["pull", "lab:file", "result"]),
        (
            Some(0),
            format!("{job}\nxfer: completed: job {id} blake3:{digest}\n")
        )
    );
    assert!(ran.exists());
    assert_eq!(fs::read(&result).unwrap(), b"payload");
}

#[test]
fn push_refused_by_an_existing_file_completes_once_the_file_is_gone() {
    if let Some(root) = std::env::var_os(CLI_PEER) {
        return serve_push_peer(root.as_ref());
    }
    let home = setup_cli_peer_home(
        "refused-push",
        "push_refused_by_an_existing_file_completes_once_the_file_is_gone",
    );
    let result = home.0.join("result");
    fs::write(&result, b"existing").unwrap();

    let args = ["push", "source", "lab:result"];
    let (code, refused) = run_cli_with_peer(&home.0, &args);
    let job = refused.lines().next().unwrap().to_owned();
    assert!(job.starts_with("xfer: job "), "{refused}");
    assert_eq!(refused, format!("{job}\nxfer: push destination conflict\n"));
    assert_eq!(code, Some(6));
    assert_eq!(run_cli_with_peer(&home.0, &args), (Some(6), refused));
    assert_eq!(fs::read(&result).unwrap(), b"existing");

    fs::remove_file(&result).unwrap();
    let digest = blake3::hash(b"payload");
    let id = job.strip_prefix("xfer: job ").unwrap();
    assert_eq!(
        run_cli_with_peer(&home.0, &args),
        (
            Some(0),
            format!("{job}\nxfer: completed: job {id} blake3:{digest}\n")
        )
    );
    assert_eq!(fs::read(&result).unwrap(), b"payload");
}

#[test]
fn authenticated_pull_reads_only_for_its_unstarted_job_and_stays_locked_on_refusal() {
    use lucifer_xfer::{
        initiator::{AuthenticatedPull, PullError},
        manifest::{Error, Manifest, wire},
        recovery::checkpoint::publication::linux::RootedDestination,
    };
    let path = std::env::temp_dir().join(format!("xfer-pull-refused-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let open = || PendingJob::open(&dir, b"pull\0server:source\0result");
    let attempt = open().unwrap().new_attempt().unwrap();
    let (mut binding, canonical) = plan(attempt.job);
    binding.direction = lucifer_xfer::recovery::reconcile::Direction::Pull;
    let manifest = Manifest::parse(&canonical, None).unwrap();
    let mut frames = Vec::new();
    wire::write(&mut frames, attempt, 2, &manifest).unwrap();
    let mut output = Vec::new();
    let mut receive = |pending, attempt, input: &mut &[u8], expected| {
        AuthenticatedPull {
            initiator: b"alice",
            agent: b"server",
            source: b"source",
            expected,
        }
        .receive_over_stdio(
            pending,
            attempt,
            RootedDestination::open(&dir, "result").unwrap(),
            input,
            &mut output,
        )
    };

    let mut input = frames.as_slice();
    let result = receive(open().unwrap(), attempt, &mut input, Some([0; 32]));
    assert!(matches!(
        &result,
        Err(PullError::Manifest(e)) if matches!(e.error(), wire::ReadError::Manifest(Error::ExpectationMismatch))
    ));
    assert!(input.is_empty());
    assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
    drop(result);
    assert!(open().unwrap().plan().unwrap().is_none());

    assert!(!path.join("result").exists());
    let mut unrelated = attempt;
    unrelated.job ^= 1;
    let parent = *RootedDestination::open(&dir, "result").unwrap().parent_id();
    binding.parent = &parent;
    binding.expected = None;
    for (started, id, kind) in [
        (false, unrelated, ErrorKind::InvalidInput),
        (true, attempt, ErrorKind::AlreadyExists),
    ] {
        let mut pending = open().unwrap();
        if started {
            let planned = pending.save_plan(&binding, &canonical).unwrap();
            drop(planned.record_start().unwrap());
            pending = open().unwrap();
            assert!(pending.has_started());
            assert!(pending.plan().unwrap().unwrap().binding == binding);
        }
        let mut input = frames.as_slice();
        let result = receive(pending, id, &mut input, None);
        assert!(matches!(&result, Err(PullError::Preparation(e)) if e.kind() == kind));
        assert_eq!(input, frames.as_slice());
        assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
        drop(result);
    }
    assert!(output.is_empty());
    assert!(!path.join("result").exists());
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn pull_refused_by_its_destination_stays_unstarted() {
    use lucifer_xfer::{
        initiator::{AuthenticatedPull, PullError},
        layout::{CHUNK_SIZE, Layout, MAX_SIZE},
        manifest::{Manifest, encode, wire},
        recovery::checkpoint::publication::linux::RootedDestination,
    };
    // A tmpfs cannot hold the largest file, whatever the size of the disk.
    let path = std::path::PathBuf::from(format!(
        "/dev/shm/xfer-pull-unstarted-{}",
        std::process::id()
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let open = || PendingJob::open(&dir, b"pull\0server:source\0result");
    let receive = |canonical: &[u8]| {
        let pending = open().unwrap();
        let attempt = pending.new_attempt().unwrap();
        let mut frames = Vec::new();
        let manifest = Manifest::parse(canonical, None).unwrap();
        wire::write(&mut frames, attempt, 2, &manifest).unwrap();
        AuthenticatedPull {
            initiator: b"alice",
            agent: b"server",
            source: b"source",
            expected: None,
        }
        .receive_over_stdio(
            pending,
            attempt,
            RootedDestination::open(&dir, "result").unwrap(),
            &mut frames.as_slice(),
            &mut std::io::sink(),
        )
    };
    let refuse = |canonical: &[u8], kind| {
        let result = receive(canonical);
        assert!(matches!(&result, Err(PullError::Refused(e)) if e.kind() == kind));
        assert!(matches!(open(), Err(e) if e.kind() == ErrorKind::WouldBlock));
        drop(result);
        let pending = open().unwrap();
        assert!(!pending.has_started());
        assert!(pending.plan().unwrap().is_none());
    };
    let (_, small) = plan(0);
    let chunks = vec![[7; 32]; (MAX_SIZE / u64::from(CHUNK_SIZE)) as usize];
    let large = encode(Layout::new(MAX_SIZE).unwrap(), &[7; 32], &chunks).unwrap();

    refuse(&large, ErrorKind::StorageFull);
    fs::write(path.join("result"), b"existing").unwrap();
    refuse(&small, ErrorKind::AlreadyExists);
    assert_eq!(fs::read(path.join("result")).unwrap(), b"existing");
    fs::remove_file(path.join("result")).unwrap();
    let lock = File::open(path.join(format!(".lucifer/lock-{}", blake3::hash(b"result")))).unwrap();
    lock.try_lock().unwrap();
    refuse(&small, ErrorKind::WouldBlock);
    drop(lock);

    let outcome = receive(&small).unwrap();
    assert!(outcome.pending.has_started());
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn interrupted_pull_requires_the_saved_manifest_and_skips_checkpointed_data() {
    for expected in [None, Some(*blake3::hash(b"abc").as_bytes())] {
        resume_pull(expected);
    }
}

fn resume_pull(expected: Option<lucifer_xfer::manifest::Digest>) {
    use lucifer_xfer::{
        chunk,
        initiator::{AuthenticatedPull, ResumePullError, StartedPull},
        recovery::checkpoint::{
            batch::Request,
            publication::{
                StdioError,
                linux::{RootedDestination, receiver::ReceiveNewError},
            },
        },
        sender::linux::rooted::RootedSource,
    };
    let path = std::env::temp_dir().join(format!("xfer-retry-pull-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = File::open(&path).unwrap();
    let target = || RootedDestination::open(&dir, "result").unwrap();
    let open = || PendingJob::open(&dir, b"pull\0server:source\0result").unwrap();
    let pull = || AuthenticatedPull {
        initiator: b"alice",
        agent: b"server",
        source: b"source",
        expected,
    };
    let pending = open();
    let attempt = pending.new_attempt().unwrap();
    let serve = |attempt, bytes: &[u8], mut requests: &[u8]| {
        fs::write(path.join("source"), bytes).unwrap();
        let source = RootedSource::plan(&dir, "source", None).unwrap();
        let mut replies = Vec::new();
        assert!(
            source
                .serve_pull_over_stdio(attempt, 2, 3, &mut requests, &mut replies)
                .is_err()
        );
        replies
    };
    let mut request = Vec::new();
    chunk::request(
        &mut request,
        Request {
            attempt,
            number: 1,
            index: 0,
        },
    )
    .unwrap();
    let input = serve(attempt, b"abc", &request);
    let first = pull()
        .receive_over_stdio(
            pending,
            attempt,
            target(),
            &mut input.as_slice(),
            &mut Vec::new(),
        )
        .unwrap();
    assert!(first.transfer.is_err());
    drop(first);

    for (bytes, confirm) in [(b"xyz", true), (b"abc", false), (b"abc", true)] {
        let pending = open();
        let started = match expected {
            Some(_) => {
                pull().recover_started_with_request_budget(&pending, target(), Default::default())
            }
            None => pull().recover_started(&pending, target()),
        };
        let StartedPull::Resume(resume) = started.unwrap() else {
            panic!("missing source confirmation");
        };
        let next = resume.attempt();
        assert_eq!(next.job, attempt.job);
        assert_ne!(next.nonce, attempt.nonce);
        let mut end = Vec::new();
        chunk::finish(&mut end, next, 0).unwrap();
        let frames = serve(next, bytes, if confirm { &end } else { &[] });
        let mut output = Vec::new();
        let result = resume.receive_over_stdio(&mut frames.as_slice(), &mut output);
        if bytes == b"xyz" {
            assert!(matches!(result, Err(ResumePullError::SourceChanged)));
            assert!(output.is_empty());
            assert!(!path.join("result").exists());
        } else if !confirm {
            assert!(matches!(
                result,
                Err(ResumePullError::Receive(ReceiveNewError::Commit(
                    StdioError::Confirmation(_)
                )))
            ));
            assert_eq!(output, end);
            assert!(!path.join("result").exists());
        } else {
            result.unwrap();
            assert!(output.starts_with(&end));
            assert_eq!(fs::read(path.join("result")).unwrap(), b"abc");
        }
    }
    fs::remove_dir_all(path).unwrap();
}
