#[cfg(target_os = "linux")]
use crate::linux::{publish_private, temporary_private, validate_directory};
use std::{
    fs::File,
    io::{self, Write},
};

#[derive(Debug)]
pub enum CreateError {
    /// This attempt did not publish a new record. A previous record may exist.
    Unpublished(io::Error),
    /// The name was installed, but a subsequent check or flush failed.
    PublishedUncertain(io::Error),
}

/// Create one record under an authorized private directory without replacing an existing name.
/// Supply a directory handle that supports syncing and a single file name.
#[cfg(target_os = "linux")]
pub fn create_record(
    directory: &File,
    name: &std::ffi::CStr,
    bytes: &[u8],
) -> Result<(), CreateError> {
    use CreateError::{PublishedUncertain, Unpublished};

    validate_directory(directory).map_err(Unpublished)?;
    let mut file = temporary_private(directory).map_err(Unpublished)?;
    file.write_all(bytes).map_err(Unpublished)?;
    file.sync_all().map_err(Unpublished)?;
    publish_private(directory, name, &file).map_err(Unpublished)?;
    directory.sync_all().map_err(PublishedUncertain)
}

/// Create a new record in an authorized private NTFS directory.
/// Hold its verified ancestors and serialize changes to the parent during installation.
/// A failed attempt may leave a private staging file.
#[cfg(windows)]
pub fn create_record(
    directory: &File,
    account: &crate::windows_account::Account,
    name: &str,
    bytes: &[u8],
) -> Result<(), CreateError> {
    use crate::{
        windows_account::random_bytes,
        windows_acl::require_private_acl,
        windows_volume::{StageFile, recheck_final, require_absent_beneath},
    };
    use CreateError::{PublishedUncertain, Unpublished};
    use std::os::windows::io::AsHandle;

    if !crate::windows_path::single_component(name) {
        return Err(Unpublished(io::ErrorKind::InvalidInput.into()));
    }
    let parent = directory.as_handle();
    require_private_acl(parent, account).map_err(Unpublished)?;
    require_absent_beneath(parent, name, account).map_err(Unpublished)?;
    let nonce = u128::from_be_bytes(random_bytes().map_err(Unpublished)?);
    let stage = StageFile::create(parent, nonce, account).map_err(Unpublished)?;
    let verify = || {
        require_private_acl(parent, account)?;
        stage.recheck(account)
    };
    verify().map_err(Unpublished)?;
    stage.file().write_all(bytes).map_err(Unpublished)?;
    verify().map_err(Unpublished)?;
    stage.file().sync_all().map_err(Unpublished)?;
    verify().map_err(Unpublished)?;
    let file = stage.rename_noreplace(name).map_err(Unpublished)?;
    let check_final = || {
        require_private_acl(parent, account)?;
        recheck_final(parent, name, &file, account)
    };
    check_final().map_err(PublishedUncertain)?;
    file.sync_all().map_err(PublishedUncertain)?;
    check_final().map_err(PublishedUncertain)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::linux::{lookup, nonce};
    use std::{
        fs,
        io::ErrorKind,
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        path::Path,
    };

    fn with_directory(test: impl FnOnce(&File, &Path)) {
        let path = std::env::temp_dir().join(format!("lucifer-create-{:032x}", nonce().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        test(&File::open(&path).unwrap(), &path);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn create_record_preserves_private_bytes_on_collision() {
        with_directory(|dir, path| {
            create_record(dir, c"record", b"a\0\xff").unwrap();
            assert!(matches!(
                create_record(dir, c"record", b"replacement"),
                Err(CreateError::Unpublished(e)) if e.kind() == ErrorKind::AlreadyExists
            ));
            let record = path.join("record");
            assert_eq!(fs::metadata(&record).unwrap().mode() & 0o7777, 0o600);
            assert_eq!(fs::read(record).unwrap(), b"a\0\xff");
        });
    }

    #[test]
    fn create_record_rejects_invalid_name_and_exposed_directory() {
        with_directory(|dir, path| {
            assert!(matches!(
                create_record(dir, c"./record", b"data"),
                Err(CreateError::Unpublished(e)) if e.kind() == ErrorKind::InvalidInput
            ));
            dir.set_permissions(fs::Permissions::from_mode(0o750))
                .unwrap();
            assert!(matches!(
                create_record(dir, c"record", b"data"),
                Err(CreateError::Unpublished(e)) if e.kind() == ErrorKind::PermissionDenied
            ));
            assert_eq!(fs::read_dir(path).unwrap().count(), 0);
        });
    }

    #[test]
    fn create_record_reports_uncertain_durability_after_publication() {
        with_directory(|dir, path| {
            // O_PATH supports relative creation and linking but cannot be synced.
            let path_only = lookup(dir, c".", libc::O_PATH | libc::O_DIRECTORY).unwrap();
            assert!(matches!(
                create_record(&path_only, c"record", b"data"),
                Err(CreateError::PublishedUncertain(_))
            ));
            let record = path.join("record");
            let inode = fs::metadata(&record).unwrap().ino();
            assert_eq!(fs::read(&record).unwrap(), b"data");
            assert!(matches!(
                create_record(dir, c"record", b"retry"),
                Err(CreateError::Unpublished(e)) if e.kind() == ErrorKind::AlreadyExists
            ));
            assert_eq!(fs::metadata(&record).unwrap().ino(), inode);
            assert_eq!(fs::read(record).unwrap(), b"data");
        });
    }
}
