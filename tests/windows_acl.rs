#![cfg(windows)]

use lucifer_xfer::{
    windows_account::Account,
    windows_acl::{require_ancestor_acl, require_private_acl, require_profile_acl},
    windows_volume::{ChildKind, ParentLock, open_child, open_private_child},
};
use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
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

#[test]
fn metadata_directory_is_exclusive_private_and_reserved() {
    use lucifer_xfer::windows_volume::{
        create_metadata_directory, create_private_file, open_metadata_directory,
    };

    let account = Account::current().unwrap();
    let dir = std::env::temp_dir().join(format!("lucifer-metadata-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let result = fs::remove_dir_all(&self.0);
            if !std::thread::panicking() {
                result.unwrap();
            }
        }
    }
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
fn profile_and_ancestor_acls_distinguish_creation_from_replacement() {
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
    let check = || require_profile_acl(directory.as_handle(), &account);
    set_acl(&fixture.0, "D:P(A;OICI;FA;;;USER)(A;;FRFX;;;OTHER)");
    check().unwrap();
    ancestor().unwrap();
    assert_eq!(
        require_private_acl(directory.as_handle(), &account)
            .unwrap_err()
            .kind(),
        ErrorKind::PermissionDenied
    );
    for grant in ["(A;;0x6;;;OTHER)", "(A;OICIIO;FA;;;OTHER)"] {
        set_acl(&fixture.0, &format!("D:P(A;;FA;;;USER){grant}"));
        ancestor().unwrap();
        assert_eq!(
            check().unwrap_err().kind(),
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
            check().unwrap_err().kind(),
            ErrorKind::PermissionDenied,
            "{grant}"
        );
    }
    set_acl(&fixture.0, PRIVATE);
    check().unwrap();
}
