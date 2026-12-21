#![cfg(windows)]

use lucifer_xfer::{
    windows_account::Account,
    windows_acl::{require_ancestor_acl, require_private_acl},
    windows_volume::{ChildKind, ParentLock, open_child, open_private_child},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    os::windows::{fs::OpenOptionsExt, io::AsHandle},
    path::{Path, PathBuf},
    process::Command,
};

const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const PRIVATE: &str = "D:P(A;;FA;;;USER)";

struct Fixture(PathBuf, &'static str);

impl Drop for Fixture {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = fs::remove_file(self.0.join("alias"));
        }
        let file = fs::remove_file(self.0.join(self.1));
        let dir = fs::remove_dir(&self.0);
        if !std::thread::panicking() {
            file.unwrap();
            dir.unwrap();
        }
    }
}

fn set_acl(path: &Path, dacl: &str) {
    let status = Command::new("pwsh.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
            $ErrorActionPreference = 'Stop'
            $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $acl = Get-Acl -LiteralPath $env:XFER_TEST_PATH
            if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $sid) {
                $acl.SetOwner([System.Security.Principal.WindowsIdentity]::GetCurrent().User)
            }
            $other = $sid -replace '-[0-9]+$', '-4294967294'
            $sddl = $env:XFER_TEST_DACL.Replace('USER', $sid).Replace('OTHER', $other)
            $acl.SetSecurityDescriptorSddlForm($sddl, 'Access')
            Set-Acl -LiteralPath $env:XFER_TEST_PATH -AclObject $acl
        "#,
        ])
        .env("XFER_TEST_PATH", path)
        .env("XFER_TEST_DACL", dacl)
        .status()
        .unwrap();
    assert!(status.success());
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let result = fs::remove_dir_all(&self.0);
        if !std::thread::panicking() {
            result.unwrap();
        }
    }
}

#[test]
fn metadata_directory_is_exclusive_private_and_reserved() {
    use lucifer_xfer::windows_volume::{
        create_metadata_directory, create_private_file, open_metadata_directory,
    };

    let account = Account::current().unwrap();
    let dir = std::env::temp_dir().join(format!("lucifer-metadata-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let scratch = Scratch(dir);
    let dir = &scratch.0;
    set_acl(dir, "D:P(A;;FA;;;USER)(A;OICIIO;FR;;;OTHER)");
    let parent = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .share_mode(3)
        .open(dir)
        .unwrap();
    let create = || create_metadata_directory(parent.as_handle(), &account);
    let reopen = || open_metadata_directory(parent.as_handle(), &account);
    assert_eq!(reopen().unwrap_err().kind(), ErrorKind::NotFound);
    let alias = dir.join(".LUCIFER");
    fs::create_dir(&alias).unwrap();
    set_acl(&alias, PRIVATE);
    assert_eq!(create().unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert_eq!(reopen().unwrap_err().kind(), ErrorKind::Unsupported);
    fs::remove_dir(alias).unwrap();

    let metadata = create().unwrap();
    require_private_acl(metadata.as_handle(), &account).unwrap();
    create_private_file(metadata.as_handle(), "lock", &account).unwrap();
    assert_eq!(create().unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert_eq!(
        open_child(parent.as_handle(), ".lucifer", ChildKind::Directory)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    let reopened = reopen().unwrap();
    drop(metadata);
    drop(ParentLock::try_acquire(reopened.as_handle(), &account).unwrap());
    let nested = create_metadata_directory(reopened.as_handle(), &account).unwrap();
    create_private_file(nested.as_handle(), "lock", &account).unwrap();
    let acquire =
        |metadata| ParentLock::try_acquire_checked(parent.as_handle(), metadata, &account);
    assert_eq!(acquire(&nested).unwrap_err().kind(), ErrorKind::InvalidData);
    let guard = ParentLock::try_acquire_checked(reopened.as_handle(), &nested, &account).unwrap();
    assert_eq!(acquire(&nested).unwrap_err().kind(), ErrorKind::WouldBlock);
    drop(guard);
    drop(acquire(&reopened).unwrap());

    set_acl(&dir.join(".lucifer"), "D:P(A;;FA;;;USER)(A;;FR;;;OTHER)");
    assert_eq!(reopen().unwrap_err().kind(), ErrorKind::PermissionDenied);
    assert_eq!(
        acquire(&reopened).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
}

#[test]
fn private_acl_rechecks_the_open_file_and_directory_after_changes() {
    let account = Account::current().unwrap();
    let dir = std::env::temp_dir().join(format!("lucifer-acl-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let fixture = Fixture(dir, "policy");
    let dir = &fixture.0;
    let path = dir.join("policy");
    let file = File::create_new(&path).unwrap();
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)
        .unwrap();

    for (name, handle, changed) in [
        (dir, &directory, "D:P(A;OICI;FA;;;USER)"),
        (&path, &file, "D:P(A;;FA;;;USER)(A;;FR;;;SY)"),
        (&path, &file, "D:P(A;;FR;;;USER)"),
        (&path, &file, "D:(A;;FA;;;USER)"),
        (&path, &file, "D:P(A;;FA;;;OTHER)"),
    ] {
        set_acl(name, PRIVATE);
        require_private_acl(handle.as_handle(), &account).unwrap();
        set_acl(name, changed);
        let result = require_private_acl(handle.as_handle(), &account);
        set_acl(name, PRIVATE);
        assert_eq!(
            result.unwrap_err().kind(),
            ErrorKind::PermissionDenied,
            "{changed}"
        );
    }
}

#[test]
fn private_child_requires_an_owner_only_acl_and_a_single_file_link() {
    let account = Account::current().unwrap();
    let name = format!("lucifer-private-{}", std::process::id());
    let parent = std::env::temp_dir();
    let dir = parent.join(&name);
    fs::create_dir(&dir).unwrap();
    let fixture = Fixture(dir, "policy");
    let path = fixture.0.join("policy");
    File::create_new(&path).unwrap();
    let parent = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(parent)
        .unwrap();

    let directory =
        || open_private_child(parent.as_handle(), &name, ChildKind::Directory, &account);
    set_acl(&fixture.0, "D:P(A;OICI;FA;;;USER)");
    assert_eq!(directory().unwrap_err().kind(), ErrorKind::PermissionDenied);
    set_acl(&fixture.0, PRIVATE);
    let dir = directory().unwrap();
    let policy = || open_private_child(dir.as_handle(), "policy", ChildKind::File, &account);
    set_acl(&path, "D:P(A;;FA;;;USER)(A;;FR;;;SY)");
    open_child(dir.as_handle(), "policy", ChildKind::File).unwrap();
    assert_eq!(policy().unwrap_err().kind(), ErrorKind::PermissionDenied);

    set_acl(&path, PRIVATE);
    policy().unwrap();
    let alias = fixture.0.join("alias");
    fs::hard_link(&path, &alias).unwrap();
    let ordinary = open_child(dir.as_handle(), "policy", ChildKind::File).map(drop);
    let private = policy().map(drop);
    fs::remove_file(alias).unwrap();
    ordinary.unwrap();
    assert_eq!(private.unwrap_err().kind(), ErrorKind::PermissionDenied);
    policy().unwrap();
}

#[test]
fn parent_lock_requires_a_private_acl_and_contends_until_drop() {
    let account = Account::current().unwrap();
    let dir = std::env::temp_dir().join(format!("lucifer-lock-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let fixture = Fixture(dir, "lock");
    let path = fixture.0.join("lock");
    File::create_new(&path).unwrap();
    set_acl(&fixture.0, PRIVATE);
    let metadata = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&fixture.0)
        .unwrap();
    let acquire = || ParentLock::try_acquire(metadata.as_handle(), &account);

    set_acl(&path, "D:P(A;;FA;;;USER)(A;;FR;;;SY)");
    assert_eq!(acquire().unwrap_err().kind(), ErrorKind::PermissionDenied);
    set_acl(&path, PRIVATE);
    fs::write(&path, b"occupied").unwrap();
    assert_eq!(acquire().unwrap_err().kind(), ErrorKind::PermissionDenied);
    assert_eq!(fs::read(&path).unwrap(), b"occupied");
    fs::write(&path, b"").unwrap();
    let held = acquire().unwrap();
    assert_eq!(acquire().unwrap_err().kind(), ErrorKind::WouldBlock);
    drop(held);
    drop(acquire().unwrap());
}

#[test]
fn ancestor_and_private_acls_distinguish_creation_from_replacement() {
    let account = Account::current().unwrap();
    let dir = std::env::temp_dir().join(format!("lucifer-profile-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let fixture = Fixture(dir, "marker");
    File::create_new(fixture.0.join("marker")).unwrap();
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&fixture.0)
        .unwrap();
    let ancestor = || require_ancestor_acl(directory.as_handle(), &account);
    let private = || require_private_acl(directory.as_handle(), &account);
    set_acl(&fixture.0, "D:P(A;OICI;FA;;;USER)(A;;FRFX;;;OTHER)");
    ancestor().unwrap();
    assert_eq!(private().unwrap_err().kind(), ErrorKind::PermissionDenied);
    for grant in ["(A;;0x6;;;OTHER)", "(A;OICIIO;FA;;;OTHER)"] {
        set_acl(&fixture.0, &format!("D:P(A;;FA;;;USER){grant}"));
        ancestor().unwrap();
        assert_eq!(
            private().unwrap_err().kind(),
            ErrorKind::PermissionDenied,
            "{grant}"
        );
    }
    for grant in [
        "0x40;;;OTHER",
        "SD;;;OTHER",
        "WD;;;OTHER",
        "WO;;;OTHER",
        "FW;;;OTHER",
        "FA;;;SY",
        "FA;;;BA",
    ] {
        set_acl(&fixture.0, &format!("D:P(A;;FA;;;USER)(A;;{grant})"));
        assert_eq!(
            ancestor().unwrap_err().kind(),
            ErrorKind::PermissionDenied,
            "{grant}"
        );
        assert_eq!(
            private().unwrap_err().kind(),
            ErrorKind::PermissionDenied,
            "{grant}"
        );
    }
    set_acl(&fixture.0, PRIVATE);
    private().unwrap();
}

fn receiver_directory(label: &str, account: &Account) -> std::io::Result<(Scratch, File, PathBuf)> {
    use lucifer_xfer::windows_volume::{create_metadata_directory, create_private_file};
    let dir = std::env::temp_dir().join(format!("lucifer-{label}-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let scratch = Scratch(dir);
    let anchor = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .share_mode(3)
        .open(&scratch.0)?;
    let path = scratch.0.join("destination");
    fs::create_dir(&path)?;
    set_acl(&path, PRIVATE);
    {
        let parent = open_private_child(
            anchor.as_handle(),
            "destination",
            ChildKind::Directory,
            account,
        )?;
        let metadata = create_metadata_directory(parent.as_handle(), account)?;
        create_private_file(metadata.as_handle(), "lock", account)?;
    }
    Ok((scratch, anchor, path))
}

#[test]
fn locked_receiver_replays_a_receipt_without_a_stage_only_for_the_bound_parent()
-> std::io::Result<()> {
    use lucifer_xfer::{
        layout::Layout,
        manifest::{self, Manifest},
        recovery::{
            checkpoint::publication::stage_record,
            journal::{self, receiver::Publication},
            reconcile::{Binding, Direction},
        },
        windows_volume::{LockedReceiverParent, create_private_file},
    };

    let account = Account::current()?;
    let (_scratch, anchor, path) = receiver_directory("receiver", &account)?;
    let acquire = || LockedReceiverParent::open(anchor.as_handle(), "destination", &account);
    let held = acquire()?;
    assert!(matches!(acquire(), Err(e) if e.kind() == ErrorKind::WouldBlock));

    let layout = Layout::new(1).unwrap();
    let digest = *blake3::hash(b"a").as_bytes();
    let canonical = manifest::encode(layout, &digest, &[digest]).unwrap();
    let request = Binding {
        job: 1,
        initiator: b"alice",
        agent: b"bob",
        direction: Direction::Push,
        source: b"source",
        parent: held.parent_id(),
        final_name: "result",
        manifest_id: Manifest::parse(&canonical, None).unwrap().id(),
        expected: None,
        no_replace: true,
    };
    let receipt = |binding: &Binding| -> std::io::Result<_> {
        let name = format!(".lucifer-partial-{:032x}", 1);
        let mut bytes = stage_record::encode(binding, &canonical, &name, || Ok([7; 16]))?;
        bytes.extend(journal::encode(layout, 1, &[0])?);
        bytes.extend(b"LCI1");
        bytes.extend(digest);
        bytes.extend(blake3::hash(&bytes).as_bytes());
        bytes.extend(b"LCR1");
        bytes.extend(blake3::hash(&bytes).as_bytes());
        Ok(bytes)
    };
    let name = "job-00000000000000000000000000000001";
    let journal = path.join(".lucifer").join(name);
    assert_eq!(
        held.read_journal(request.job).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    let saved = receipt(&request)?;
    let mut writer = create_private_file(held.metadata(), name, &account)?;
    writer.write_all(&saved)?;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    assert_eq!(
        held.read_journal(request.job).unwrap_err().raw_os_error(),
        Some(ERROR_SHARING_VIOLATION)
    );
    drop(writer);
    let bytes = held.read_journal(request.job)?;
    assert_eq!(bytes, saved);
    let alias = path.join("alias");
    fs::hard_link(&journal, &alias)?;
    assert_eq!(
        held.read_journal(request.job).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    fs::remove_file(alias)?;
    set_acl(&journal, "D:P(A;;FA;;;USER)(A;;FR;;;OTHER)");
    assert_eq!(
        held.read_journal(request.job).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    set_acl(&journal, PRIVATE);
    let (header, replay) = held.replay(&bytes, &request)?;
    assert_eq!(header.identity, [7; 16]);
    assert_eq!(replay.publication, Publication::Receipt);
    assert_eq!(replay.valid_end, bytes.len());
    {
        use lucifer_xfer::{
            recovery::{
                checkpoint::publication::Error as PublishError, readback, reconcile::Action,
            },
            windows_volume::StageFile,
        };
        use std::{
            io::Write,
            time::{Duration, SystemTime},
        };

        let check = |bytes: &[u8]| held.reconcile_publication(bytes, &request);
        let query = || held.query_publication(&request);
        assert_eq!(check(&bytes).unwrap(), Action::Unknown);
        let stage = StageFile::create(held.parent(), 42, &account)?;
        stage.file().write_all(b"a")?;
        let with_intent = |mut bytes: Vec<u8>| -> std::io::Result<_> {
            bytes.extend(journal::encode(layout, 1, &[0])?);
            bytes.extend(b"LCI1");
            bytes.extend(digest);
            bytes.extend(blake3::hash(&bytes).as_bytes());
            Ok(bytes)
        };
        let staging = stage.receiver_header(&request, &canonical)?;
        assert_eq!(check(&staging).unwrap(), Action::Unknown);
        let intent = with_intent(staging)?;
        let pull = Binding {
            direction: Direction::Pull,
            ..request
        };
        let pull_intent = with_intent(stage.receiver_header(&pull, &canonical)?)?;
        let id = stage.identity()?;
        drop(stage);
        let partial = path.join(format!(".lucifer-partial-{:032x}", 42));
        let reader = OpenOptions::new().read(true).share_mode(1).open(&partial)?;
        assert_eq!(check(&intent).unwrap(), Action::ReverifyStage);
        drop(reader);
        fs::write(&journal, &pull_intent)?;
        let finish = || held.finish_pull(&pull);
        assert_eq!(held.query_publication(&pull).unwrap(), Action::Unknown);
        assert_eq!(finish().unwrap(), Action::Unknown);
        assert_eq!(fs::read(&journal)?, pull_intent);
        let stage = StageFile::reopen(held.parent(), 42, id, &account)?;
        drop(stage.rename_noreplace("result")?);
        assert_eq!(check(&intent).unwrap(), Action::FinishSync);
        fs::write(&journal, &intent)?;
        assert_eq!(query().unwrap(), Action::Unknown);
        assert!(matches!(
            held.finish_pull(&request),
            Err(PublishError::Unknown(e)) if e.kind() == ErrorKind::InvalidInput
        ));
        assert_eq!(fs::read(&journal)?, intent);
        fs::write(&journal, &pull_intent)?;
        assert_eq!(held.query_publication(&pull).unwrap(), Action::FinishSync);
        let mut expected = pull_intent.clone();
        expected.extend(b"LCR1");
        expected.extend(blake3::hash(&expected).as_bytes());
        assert_eq!(finish().unwrap(), Action::Completed);
        assert_eq!(fs::read(&journal)?, expected);
        let torn = &expected[..expected.len() - 1];
        fs::write(&journal, torn)?;
        let now = SystemTime::now();
        let day = Duration::from_secs(24 * 60 * 60);
        for modified in [now - 8 * day, now + day] {
            File::options()
                .write(true)
                .open(&journal)?
                .set_modified(modified)?;
            assert_eq!(finish().unwrap(), Action::Unknown);
            assert_eq!(fs::read(&journal)?, torn);
        }
        File::options()
            .write(true)
            .open(&journal)?
            .set_modified(now)?;
        fs::write(path.join("result"), b"b")?;
        assert!(matches!(
            finish(),
            Err(PublishError::Verification(readback::Error::Digest))
        ));
        assert_eq!(fs::read(&journal)?, torn);
        fs::write(path.join("result"), b"a")?;
        assert_eq!(finish().unwrap(), Action::Completed);
        assert_eq!(fs::read(&journal)?, expected);
        assert_eq!(held.query_publication(&pull).unwrap(), Action::Completed);
        let reader = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(path.join("result"))?;
        assert_eq!(finish().unwrap(), Action::Completed);
        assert_eq!(fs::read(&journal)?, expected);
        drop(reader);
        fs::rename(path.join("result"), path.join("saved"))?;
        assert_eq!(check(&intent).unwrap(), Action::Unknown);
        drop(StageFile::create(held.parent(), 42, &account)?);
        assert_eq!(check(&intent).unwrap(), Action::Conflict);
        fs::remove_file(&partial)?;
        fs::rename(path.join("saved"), path.join("result"))?;
        let mut complete = intent;
        complete.extend(b"LCR1");
        complete.extend(blake3::hash(&complete).as_bytes());
        assert_eq!(check(&complete).unwrap(), Action::Completed);
        fs::write(&journal, &complete)?;
        assert_eq!(query().unwrap(), Action::Completed);
        assert_eq!(check(&bytes).unwrap(), Action::Conflict);
        fs::write(path.join("result"), b"b")?;
        assert!(matches!(check(&complete), Err(readback::Error::Digest)));
        assert!(matches!(query(), Err(readback::Error::Digest)));
        let day = Duration::from_secs(24 * 60 * 60);
        let now = SystemTime::now();
        for modified in [now - 7 * day, now + day] {
            File::options()
                .write(true)
                .open(&journal)?
                .set_modified(modified)?;
            assert_eq!(query().unwrap(), Action::Unknown);
        }
        let replacement = StageFile::create(held.parent(), 42, &account)?;
        assert!(matches!(
            check(&complete),
            Err(readback::Error::Io(e)) if e.raw_os_error() == Some(32)
        ));
        drop(replacement);
        assert_eq!(check(&complete).unwrap(), Action::Conflict);
        assert_eq!(fs::read(path.join("result"))?, b"b");
    }
    let other = Binding { job: 2, ..request };
    assert!(matches!(held.replay(&bytes, &other), Err(e) if e.kind() == ErrorKind::InvalidData));
    let mut id = *held.parent_id();
    id[0] ^= 1;
    let stale = Binding {
        parent: &id,
        ..request
    };
    assert!(
        matches!(held.replay(&receipt(&stale)?, &stale), Err(e) if e.kind() == ErrorKind::InvalidData)
    );
    set_acl(&path, "D:P(A;;FA;;;USER)(A;;FR;;;OTHER)");
    assert_eq!(
        held.read_journal(other.job).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert!(
        matches!(held.replay(&bytes, &request), Err(e) if e.kind() == ErrorKind::PermissionDenied)
    );
    set_acl(&path, PRIVATE);
    drop(held);
    drop(acquire()?);
    Ok(())
}

#[test]
fn locked_receiver_rehashes_staging_and_keeps_only_intact_recorded_chunks() -> std::io::Result<()> {
    use lucifer_xfer::{
        layout::{CHUNK_SIZE, Layout},
        manifest::{self, Manifest},
        recovery::{
            RecoveryError,
            checkpoint::publication::stage_record,
            journal,
            reconcile::{Binding, Direction},
        },
        windows_volume::{LockedReceiverParent, StageFile, create_private_file},
    };
    use std::os::windows::fs::FileExt;
    let account = Account::current()?;
    let (_scratch, anchor, path) = receiver_directory("staging", &account)?;
    let held = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;

    let chunk = CHUNK_SIZE as usize;
    let data: Vec<u8> = (0..=chunk).map(|i| i as u8).collect();
    let layout = Layout::new(data.len() as u64).unwrap();
    let digests = [&data[..chunk], &data[chunk..]].map(|part| *blake3::hash(part).as_bytes());
    let canonical = manifest::encode(layout, blake3::hash(&data).as_bytes(), &digests).unwrap();
    let request = Binding {
        job: 1,
        initiator: b"alice",
        agent: b"bob",
        direction: Direction::Push,
        source: b"source",
        parent: held.parent_id(),
        final_name: "result",
        manifest_id: Manifest::parse(&canonical, None).unwrap().id(),
        expected: None,
        no_replace: true,
    };

    let stage = StageFile::create(held.parent(), 0xab, &account)?;
    let mut staged = data.clone();
    *staged.last_mut().unwrap() ^= 1;
    stage.file().write_all(&staged)?;
    let mut bytes = stage.receiver_header(&request, &canonical)?;
    drop(stage);
    bytes.extend(journal::encode(layout, 1, &[1, 0])?);

    let other = Binding { job: 2, ..request };
    assert!(matches!(
        held.recover_staging(&bytes, &other, |_, _, _| panic!("different request")),
        Err(RecoveryError::Binding(
            lucifer_xfer::recovery::reconcile::BindingError::Conflict
        ))
    ));

    let failed = held
        .recover_staging(&bytes, &request, |end, generation, good| {
            assert_eq!((end, generation), (bytes.len(), 2));
            assert_eq!(good.collect::<Vec<_>>(), [0]);
            Err(ErrorKind::StorageFull.into())
        })
        .map(drop);
    assert!(matches!(failed, Err(RecoveryError::Io(e)) if e.kind() == ErrorKind::StorageFull));

    {
        use std::time::{Duration, SystemTime};

        let name = format!("job-{:032x}", request.job);
        let mut torn = bytes.clone();
        torn.extend(b"LCI1");
        torn.extend(blake3::hash(&data).as_bytes());
        torn.extend(&blake3::hash(&torn).as_bytes()[..31]);
        let mut writer = create_private_file(held.metadata(), &name, &account)?;
        writer.write_all(&torn)?;
        let resume = || held.resume_staging(&request);
        assert!(matches!(resume(), Err(RecoveryError::Io(e)) if e.raw_os_error() == Some(32)));
        drop(writer);
        let journal = path.join(".lucifer").join(name);
        File::options()
            .write(true)
            .open(&journal)?
            .set_modified(SystemTime::now() - Duration::from_secs(8 * 24 * 60 * 60))?;
        assert!(
            matches!(resume(), Err(RecoveryError::Io(e)) if e.kind() == ErrorKind::InvalidData)
        );
        let wrong = Binding {
            source: b"other",
            ..request
        };
        assert!(matches!(
            held.resume_staging(&wrong),
            Err(RecoveryError::Binding(
                lucifer_xfer::recovery::reconcile::BindingError::Conflict
            ))
        ));
        assert_eq!(held.read_journal(request.job)?, torn);
        File::options()
            .write(true)
            .open(&journal)?
            .set_modified(SystemTime::now())?;
        assert!(matches!(
            held.resume_staging(&wrong),
            Err(RecoveryError::Binding(
                lucifer_xfer::recovery::reconcile::BindingError::Conflict
            ))
        ));
        assert_eq!(held.read_journal(request.job)?, torn);

        let (stage, map, generation) = resume().unwrap();
        assert_eq!(generation, 2);
        assert_eq!(map.missing().collect::<Vec<_>>(), [1]);
        drop(stage);
        let saved = held.read_journal(request.job)?;
        assert!(saved.starts_with(&bytes));
        let (_, replay) = held.replay(&saved, &request)?;
        assert_eq!(replay.valid_end, saved.len());
        assert_eq!(replay.checkpoints.generation, 2);
        assert_eq!(replay.checkpoints.recorded, [0]);
        let (_, map, generation) = resume().unwrap();
        assert_eq!(generation, 3);
        assert_eq!(map.resume_bytes_read(), u64::from(CHUNK_SIZE));
    }

    let mut corrected = Vec::new();
    let mut torn = bytes.clone();
    torn.extend(b"LCS");
    let (stage, map, generation) = held
        .recover_staging(&torn, &request, |end, generation, good| {
            assert_eq!(end, bytes.len());
            assert_eq!(good.collect::<Vec<_>>(), [0]);
            corrected.extend(&torn[..end]);
            corrected.extend(b"LCS1");
            corrected.extend(generation.to_be_bytes());
            corrected.push(1);
            corrected.extend(blake3::hash(&corrected).as_bytes());
            Ok(())
        })
        .unwrap();
    assert_eq!(generation, 2);
    assert_eq!(map.missing().collect::<Vec<_>>(), [1]);
    assert_eq!(map.resume_bytes_read(), data.len() as u64);
    assert_eq!(stage.file().seek_write(&data[chunk..], chunk as u64)?, 1);
    drop(stage);

    corrected.extend(journal::encode(layout, 3, &[1])?);
    let (stage, map, generation) = held
        .recover_staging(&corrected, &request, |end, generation, good| {
            assert_eq!((end, generation), (corrected.len(), 4));
            assert_eq!(good.collect::<Vec<_>>(), [0, 1]);
            Ok(())
        })
        .unwrap();
    assert_eq!(generation, 4);
    assert_eq!(map.missing().next(), None);
    drop(stage);

    let changed = held
        .recover_staging(&bytes, &request, |_, _, _| {
            set_acl(&path, "D:P(A;;FA;;;USER)(A;;FR;;;OTHER)");
            Ok(())
        })
        .map(drop);
    set_acl(&path, PRIVATE);
    assert!(
        matches!(changed, Err(RecoveryError::Io(e)) if e.kind() == ErrorKind::PermissionDenied)
    );

    let name = format!(".lucifer-partial-{:032x}", 1);
    let mut intent = stage_record::encode(&request, &canonical, &name, || Ok([7; 16]))?;
    intent.extend(journal::encode(layout, 1, &[0, 1])?);
    intent.extend(b"LCI1");
    intent.extend(blake3::hash(&data).as_bytes());
    intent.extend(blake3::hash(&intent).as_bytes());
    let published = held
        .recover_staging(&intent, &request, |_, _, _| {
            panic!("a publication must not be rehashed")
        })
        .map(drop);
    assert!(matches!(published, Err(RecoveryError::Io(e)) if e.kind() == ErrorKind::InvalidInput));
    let collision = held.recover_staging(&bytes, &request, |_, _, _| {
        create_private_file(held.parent(), request.final_name, &account)?;
        Ok(())
    });
    assert!(matches!(collision, Err(RecoveryError::Io(e)) if e.kind() == ErrorKind::AlreadyExists));
    assert!(path.join(request.final_name).is_file());
    let occupied = held.recover_staging(&bytes, &request, |_, _, _| panic!("occupied destination"));
    assert!(matches!(occupied, Err(RecoveryError::Io(e)) if e.kind() == ErrorKind::AlreadyExists));
    fs::remove_file(path.join("result"))?;
    let (stage, _) = StageFile::reopen_receiver(held.parent(), &bytes, &request, &account)?;
    stage.file().set_len(data.len() as u64 + 1)?;
    drop(stage);
    let resume = || held.recover_staging(&bytes, &request, |_, _, _| panic!("oversized stage"));
    assert!(matches!(resume(), Err(RecoveryError::Io(e)) if e.kind() == ErrorKind::InvalidData));
    fs::create_dir(path.join("RESULT"))?;
    assert!(matches!(resume(), Err(RecoveryError::Io(e)) if e.kind() == ErrorKind::AlreadyExists));
    Ok(())
}

#[test]
fn reverify_intent_after_exit_before_rename() -> std::io::Result<()> {
    use lucifer_xfer::{
        layout::Layout,
        manifest::{self, Manifest},
        recovery::{
            checkpoint::{SourceConfirmation, batch::Attempt, publication::Error},
            journal::{self, receiver::Publication},
            readback,
            reconcile::{Action, Binding, Direction},
        },
        windows_volume::{LockedReceiverParent, StageFile, create_private_file},
    };
    use std::{
        io::{BufRead, BufReader, Read},
        process::{Child, Stdio},
        time::{Duration, SystemTime},
    };

    struct Reap(Child);
    impl Drop for Reap {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    const CHILD: &str = "LUCIFER_TEST_INTENT_ROOT";
    const READY: &str = "lucifer-intent-synced";
    let account = Account::current()?;
    let (_scratch, anchor, path) = if let Some(root) = std::env::var_os(CHILD) {
        let anchor = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .share_mode(3)
            .open(root)?;
        (None, anchor, None)
    } else {
        let (scratch, anchor, path) = receiver_directory("intent", &account)?;
        let mut child = Reap(
            Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "reverify_intent_after_exit_before_rename",
                    "--nocapture",
                ])
                .env(CHILD, &scratch.0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let stdout = child.0.stdout.take().ok_or(ErrorKind::BrokenPipe)?;
        let mut lines = BufReader::new(stdout).lines();
        loop {
            match lines.next().transpose()? {
                Some(line) if line == READY => break,
                Some(_) => {}
                None => return Err(ErrorKind::UnexpectedEof.into()),
            }
        }
        assert!(child.0.try_wait()?.is_none());
        assert!(matches!(
            LockedReceiverParent::open(anchor.as_handle(), "destination", &account),
            Err(e) if e.kind() == ErrorKind::WouldBlock
        ));
        child.0.kill()?;
        let status = child.0.wait()?;
        assert!(!status.success());
        assert_ne!(status.code(), Some(74));
        (Some(scratch), anchor, Some(path))
    };
    let held = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;
    let layout = Layout::new(1).unwrap();
    let digest = *blake3::hash(b"a").as_bytes();
    let canonical = manifest::encode(layout, &digest, &[digest]).unwrap();
    let parent = *held.parent_id();
    let request = Binding {
        job: 1,
        initiator: b"alice",
        agent: b"bob",
        direction: Direction::Pull,
        source: b"source",
        parent: &parent,
        final_name: "result",
        manifest_id: Manifest::parse(&canonical, None).unwrap().id(),
        expected: Some(digest),
        no_replace: true,
    };
    let Some(path) = path else {
        let stage = StageFile::create(held.parent(), 42, &account)?;
        stage.file().write_all(b"a")?;
        stage.file().sync_all()?;
        let mut intent = stage.receiver_header(&request, &canonical)?;
        intent.extend(journal::encode(layout, 1, &[0])?);
        intent.extend(b"LCI1");
        intent.extend(digest);
        intent.extend(blake3::hash(&intent).as_bytes());
        let name = format!("job-{:032x}", request.job);
        let mut file = create_private_file(held.metadata(), &name, &account)?;
        file.write_all(&intent)?;
        file.sync_all()?;
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "\n{READY}")?;
        stdout.flush()?;
        drop(stdout);
        let _ = std::io::stdin().read(&mut [0]);
        std::process::exit(74);
    };
    let intent = held.read_journal(request.job)?;
    let (header, _) = held.replay(&intent, &request)?;
    let verify = || held.reverify_intent(&request);
    let stage = verify().unwrap();
    assert_eq!(stage.identity()?, header.identity);
    drop(stage);

    let attempt = Attempt {
        job: request.job,
        nonce: 43,
    };
    let confirm = SourceConfirmation {
        attempt,
        manifest_id: request.manifest_id,
    };
    let commit = |proof| held.commit_intent(&request, attempt.nonce, Some(proof));
    let destination = path.join(request.final_name);
    fs::write(&destination, b"other")?;
    assert!(
        matches!(verify(), Err(readback::Error::Io(e)) if e.kind() == ErrorKind::AlreadyExists)
    );
    assert!(matches!(
        held.commit_intent(&request, attempt.nonce, None),
        Err(Error::Verification(readback::Error::Unconfirmed))
    ));
    assert!(matches!(commit(confirm), Err(Error::Conflict(_))));
    assert_eq!(fs::read(&destination)?, b"other");
    fs::remove_file(&destination)?;

    let partial = path.join(header.name);
    fs::write(&partial, b"b")?;
    assert!(matches!(verify(), Err(readback::Error::Digest)));
    assert!(matches!(
        commit(confirm),
        Err(Error::Verification(readback::Error::Digest))
    ));
    fs::rename(&partial, path.join("original"))?;
    let replacement = StageFile::create(held.parent(), 42, &account)?;
    replacement.file().write_all(b"a")?;
    drop(replacement);
    assert!(matches!(verify(), Err(readback::Error::Io(e)) if e.kind() == ErrorKind::InvalidData));
    assert!(matches!(commit(confirm), Err(Error::Unknown(_))));
    assert_eq!(held.read_journal(request.job)?, intent);
    assert!(!destination.try_exists()?);
    fs::remove_file(&partial)?;
    fs::rename(path.join("original"), &partial)?;
    fs::write(&partial, b"a")?;
    fs::rename(&partial, &destination)?;
    assert!(matches!(commit(confirm), Err(Error::Unknown(_))));
    assert_eq!(held.read_journal(request.job)?, intent);
    fs::rename(&destination, &partial)?;
    let journal = path
        .join(".lucifer")
        .join(format!("job-{:032x}", request.job));
    let wrong = Binding {
        source: b"other",
        ..request
    };
    assert!(
        held.commit_intent(&wrong, attempt.nonce, Some(confirm))
            .is_err()
    );
    let stamp = |time| {
        File::options()
            .write(true)
            .open(&journal)?
            .set_modified(time)
    };
    stamp(SystemTime::now() - Duration::from_secs(8 * 24 * 60 * 60))?;
    assert!(matches!(commit(confirm), Err(Error::Unknown(_))));
    assert_eq!(held.read_journal(request.job)?, intent);
    assert!(!destination.try_exists()?);
    stamp(SystemTime::now())?;
    OpenOptions::new()
        .append(true)
        .open(journal)?
        .write_all(b"LCR")?;
    let mut stale = confirm;
    stale.attempt.nonce -= 1;
    assert!(matches!(
        commit(stale),
        Err(Error::Verification(readback::Error::Unconfirmed))
    ));
    assert_eq!(
        held.read_journal(request.job)?,
        [intent.as_slice(), b"LCR"].concat()
    );
    assert!(!destination.try_exists()?);

    let done = commit(confirm).unwrap();
    assert_eq!(
        done.write(&mut &mut [][..], 1).unwrap_err().kind(),
        ErrorKind::WriteZero
    );
    drop(held);
    let held = LockedReceiverParent::open(anchor.as_handle(), "destination", &account)?;
    assert_eq!(fs::read(&destination)?, b"a");
    assert!(!partial.try_exists()?);
    let published = held.read_journal(request.job)?;
    let (_, replay) = held.replay(&published, &request)?;
    assert_eq!(replay.publication, Publication::Receipt);
    assert_eq!(replay.valid_end, published.len());
    assert_eq!(&published[..intent.len()], intent);
    assert_eq!(held.query_publication(&request).unwrap(), Action::Completed);
    Ok(())
}
