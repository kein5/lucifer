use crate::linux::{reopen_private, validate_directory};
use std::{
    ffi::CStr,
    fs::File,
    io::{self, ErrorKind},
};

/// Read one existing record under an authorized private directory.
/// The caller supplies a size limit and must exclude concurrent in-place writes.
/// This checks file metadata and length, not the contents or their provenance.
pub fn read_record(directory: &File, name: &CStr, max_bytes: u64) -> io::Result<Vec<u8>> {
    if matches!(name.to_bytes(), b"" | b"." | b"..") || name.to_bytes().contains(&b'/') {
        return Err(ErrorKind::InvalidInput.into());
    }
    validate_directory(directory)?;
    let file = reopen_private(directory, name, libc::O_RDONLY)?;
    super::read_bounded(&file, max_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::{create_private, nonce};
    use std::{
        fs,
        io::{Seek, Write},
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    };

    fn with_directory(test: impl FnOnce(&File, &std::path::Path)) {
        let path = std::env::temp_dir().join(format!("lucifer-read-{:032x}", nonce().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        test(&File::open(&path).unwrap(), &path);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn record_read_bounds_binary_data_and_never_creates_missing_files() {
        with_directory(|dir, path| {
            let read = |limit| read_record(dir, c"record", limit);
            assert_eq!(read(3).unwrap_err().kind(), ErrorKind::NotFound);
            assert_eq!(fs::read_dir(path).unwrap().count(), 0);
            let mut file = create_private(dir, c"record").unwrap();
            assert!(read(0).unwrap().is_empty());
            file.write_all(b"a\0\xff").unwrap();
            assert_eq!(read(2).unwrap_err().kind(), ErrorKind::InvalidData);
            assert_eq!(read(3).unwrap(), b"a\0\xff");
            assert_eq!(read(u64::MAX).unwrap(), b"a\0\xff");
        });
    }

    #[test]
    fn bounded_read_rejects_short_data_and_rechecks_private_metadata() {
        with_directory(|dir, path| {
            let mut file = create_private(dir, c"record").unwrap();
            file.write_all(b"abc").unwrap();
            // Start partway through the file to force a short read without a race.
            file.seek_relative(-2).unwrap();
            let read = |file: &File| crate::multifile::read_bounded(file, 3);
            assert_eq!(read(&file).unwrap_err().kind(), ErrorKind::InvalidData);

            file.rewind().unwrap();
            fs::hard_link(path.join("record"), path.join("other")).unwrap();
            assert_eq!(read(&file).unwrap_err().kind(), ErrorKind::PermissionDenied);
            fs::remove_file(path.join("other")).unwrap();
            file.rewind().unwrap();
            assert_eq!(read(&file).unwrap(), b"abc");
        });
    }

    #[test]
    fn record_read_stays_with_the_open_directory_after_rename() {
        with_directory(|_, path| {
            let child = path.join("records");
            let populate = |bytes: &[u8]| {
                fs::DirBuilder::new().mode(0o700).create(&child).unwrap();
                let dir = File::open(&child).unwrap();
                create_private(&dir, c"record")
                    .unwrap()
                    .write_all(bytes)
                    .unwrap();
                dir
            };
            let original = populate(b"old");
            fs::rename(&child, path.join("moved")).unwrap();
            let replacement = populate(b"new");

            assert_eq!(read_record(&original, c"record", 3).unwrap(), b"old");
            assert_eq!(read_record(&replacement, c"record", 3).unwrap(), b"new");
        });
    }

    #[test]
    fn record_read_rejects_invalid_names_links_and_exposed_permissions() {
        with_directory(|dir, path| {
            let read = |name: &CStr| read_record(dir, name, 10);
            for name in [c"", c".", c"..", c"./record", c"sub/record", c"/record"] {
                assert_eq!(read(name).unwrap_err().kind(), ErrorKind::InvalidInput);
            }
            let file = create_private(dir, c"record").unwrap();
            symlink("record", path.join("alias")).unwrap();
            assert!(read(c"alias").is_err());
            fs::hard_link(path.join("record"), path.join("other")).unwrap();
            assert_eq!(
                read(c"record").unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
            fs::remove_file(path.join("other")).unwrap();
            file.set_permissions(fs::Permissions::from_mode(0o640))
                .unwrap();
            assert_eq!(
                read(c"record").unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .unwrap();
            assert!(read(c"record").is_ok());
            dir.set_permissions(fs::Permissions::from_mode(0o750))
                .unwrap();
            assert_eq!(
                read(c"record").unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
        });
    }
}
