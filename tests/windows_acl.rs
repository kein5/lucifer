#![cfg(windows)]

use lucifer_xfer::{windows_account::Account, windows_acl::require_private_acl};
use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    os::windows::{fs::OpenOptionsExt, io::AsHandle},
    path::{Path, PathBuf},
    process::Command,
};

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let file = fs::remove_file(self.0.join("policy"));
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
fn private_acl_rechecks_the_open_file_and_directory_after_changes() {
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const PRIVATE: &str = "D:P(A;;FA;;;USER)";
    let account = Account::current().unwrap();
    let dir = std::env::temp_dir().join(format!("lucifer-acl-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let fixture = Fixture(dir);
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
