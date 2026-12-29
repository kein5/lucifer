use crate::linux::{publish_private, temporary_private, validate_directory};
use std::{
    ffi::CStr,
    fs::File,
    io::{self, Write},
};

#[derive(Debug)]
pub enum CreateError {
    /// This attempt did not publish a new record. A previous record may exist.
    Unpublished(io::Error),
    /// The name is visible, but syncing the directory failed.
    PublishedUncertain(io::Error),
}

/// Create one record under an authorized private directory without replacing an existing name.
/// Supply a directory handle that supports syncing and a single file name.
pub fn create_record(directory: &File, name: &CStr, bytes: &[u8]) -> Result<(), CreateError> {
    use CreateError::{PublishedUncertain, Unpublished};

    validate_directory(directory).map_err(Unpublished)?;
    let mut file = temporary_private(directory).map_err(Unpublished)?;
    file.write_all(bytes).map_err(Unpublished)?;
    file.sync_all().map_err(Unpublished)?;
    publish_private(directory, name, &file).map_err(Unpublished)?;
    directory.sync_all().map_err(PublishedUncertain)
}

#[cfg(test)]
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
            assert_eq!(fs::read(path.join("record")).unwrap(), b"data");
        });
    }
}
