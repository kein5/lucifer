use super::{Binding, File, io, stage::destination_name};
use crate::linux::{lookup, validate_directory};
use std::{ffi::CString, os::unix::fs::MetadataExt, path::Path};

/// The private parent of a final name, held through commit.
pub struct RootedDestination<'a> {
    parent: File,
    id: [u8; 16],
    final_name: &'a str,
}

impl<'a> RootedDestination<'a> {
    /// Supply an authorized root and a name checked against CLI policy.
    pub fn open(root: &File, name: &'a str) -> io::Result<Self> {
        validate_directory(root)?;
        for part in name.split('/') {
            destination_name(part)?;
        }
        let (directory, final_name) = name.rsplit_once('/').unwrap_or((".", name));
        Self::resolve(root, directory.as_bytes(), final_name)
    }

    /// Resolve a local pull beneath the working directory or filesystem root.
    /// Mount crossings are forbidden. Only the final name must be UTF-8.
    pub fn open_local(path: &'a Path) -> io::Result<Self> {
        let (anchor, relative) =
            crate::linux::local_path(path).ok_or(io::ErrorKind::InvalidInput)?;
        let mut parts = relative.rsplitn(2, |&b| b == b'/');
        let final_name =
            std::str::from_utf8(parts.next().unwrap()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let directory = parts.next().unwrap_or(b".");
        Self::resolve(&File::open(anchor)?, directory, final_name)
    }

    fn resolve(root: &File, directory: &[u8], final_name: &'a str) -> io::Result<Self> {
        let parent = lookup(
            root,
            &CString::new(directory)?,
            libc::O_DIRECTORY | libc::O_RDONLY,
        )?;
        validate_directory(&parent)?;
        let meta = parent.metadata()?;
        let mut id = [0; 16];
        id[..8].copy_from_slice(&meta.dev().to_be_bytes());
        id[8..].copy_from_slice(&meta.ino().to_be_bytes());
        Ok(Self {
            parent,
            id,
            final_name,
        })
    }

    /// Device then inode, big endian, for `Binding::parent`.
    pub fn parent_id(&self) -> &[u8; 16] {
        &self.id
    }

    pub fn final_name(&self) -> &'a str {
        self.final_name
    }

    /// Refuse an existing final name without creating or reserving anything.
    /// Publication checks again because the name can appear later.
    pub fn require_absent(&self) -> io::Result<()> {
        super::require_absent(&self.parent, &destination_name(self.final_name)?)
    }

    pub(crate) fn validate_binding(&self, binding: &Binding<'_>) -> io::Result<()> {
        if binding.parent != self.id || binding.final_name != self.final_name {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    pub(super) fn parent(&self) -> &File {
        &self.parent
    }

    pub fn into_parent(self) -> File {
        self.parent
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
        path::PathBuf,
    };

    fn private_root(label: &str) -> io::Result<PathBuf> {
        let dir = std::env::temp_dir().join(format!(
            "lucifer-destination-{label}-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(dir.join("a/b"))?;
        Ok(dir)
    }

    fn id(meta: &fs::Metadata) -> Vec<u8> {
        [meta.dev().to_be_bytes(), meta.ino().to_be_bytes()].concat()
    }

    #[test]
    fn batch_destinations_report_each_conflict_without_creating_files() -> io::Result<()> {
        use crate::multifile::check_new_destinations;
        use io::ErrorKind::{AlreadyExists, NotFound};

        let local = super::super::tests::LocalDir::create("batch-destinations")?;
        let dir = &local.0;
        let root = File::open(dir)?;
        let nested = dir.join("nested");
        fs::DirBuilder::new().mode(0o700).create(&nested)?;
        fs::write(nested.join("taken"), b"keep")?;
        symlink("missing", dir.join("dangling"))?;

        let results = check_new_destinations(
            &root,
            &[
                "nested/taken",
                "new",
                "missing/file",
                "dangling",
                "nested/資料",
            ],
        );
        assert_eq!(
            results
                .into_iter()
                .map(|r| r.map_err(|e| e.kind()))
                .collect::<Vec<_>>(),
            [
                Err(AlreadyExists),
                Ok(()),
                Err(NotFound),
                Err(AlreadyExists),
                Ok(())
            ]
        );
        assert_eq!(fs::read(nested.join("taken"))?, b"keep");
        assert_eq!(fs::read_link(dir.join("dangling"))?, Path::new("missing"));
        assert_eq!(fs::read_dir(dir)?.count(), 2);
        assert_eq!(fs::read_dir(nested)?.count(), 1);

        fs::write(dir.join("new"), b"late")?;
        assert_eq!(
            check_new_destinations(&root, &["new"])[0]
                .as_ref()
                .unwrap_err()
                .kind(),
            AlreadyExists
        );
        Ok(())
    }

    #[test]
    fn batch_destination_checks_do_not_reserve_repeated_names() -> io::Result<()> {
        use crate::multifile::{check_new_destinations, check_relative_names};

        let local = super::super::tests::LocalDir::create("batch-repeated")?;
        let root = File::open(&local.0)?;
        let names = ["new", "new"];
        assert!(check_relative_names(&names).is_err());
        let results = check_new_destinations(&root, &names);
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(fs::read_dir(&local.0)?.count(), 0);

        File::create_new(local.0.join("new"))?;
        let results = check_new_destinations(&root, &names);
        assert_eq!(results.len(), 2);
        for result in results {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        }
        Ok(())
    }

    #[test]
    fn batch_destinations_refuse_unsafe_parents_and_reserved_names() -> io::Result<()> {
        use crate::multifile::check_new_destinations;
        use io::ErrorKind::{InvalidInput, PermissionDenied};

        let local = super::super::tests::LocalDir::create("batch-parents")?;
        let dir = &local.0;
        let root = File::open(dir)?;
        symlink(".", dir.join("link"))?;
        fs::create_dir(dir.join("shared"))?;
        fs::set_permissions(dir.join("shared"), fs::Permissions::from_mode(0o755))?;
        let results = check_new_destinations(
            &root,
            &["link/file", "shared/file", "NUL.txt", "../escape", "ok"],
        );
        assert_eq!(results.len(), 5);
        assert!(results[0].is_err());
        assert_eq!(results[1].as_ref().unwrap_err().kind(), PermissionDenied);
        for result in &results[2..4] {
            assert_eq!(result.as_ref().unwrap_err().kind(), InvalidInput);
        }
        assert!(results[4].is_ok());
        Ok(())
    }

    #[test]
    fn local_pull_keeps_native_parent_bytes_and_a_utf8_leaf() -> io::Result<()> {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let local = super::super::tests::LocalDir::create("local")?;
        let dir = &local.0;
        let parent = dir.join(OsStr::from_bytes(b"inbox-\xff"));
        fs::DirBuilder::new().mode(0o700).create(&parent)?;
        let path = parent.join("ファイル");
        let target = RootedDestination::open_local(&path)?;
        assert_eq!(target.parent_id()[..], id(&fs::metadata(&parent)?));
        assert_eq!(target.final_name(), "ファイル");
        assert!(RootedDestination::open_local(&dir.join(OsStr::from_bytes(b"bad-\xff"))).is_err());
        let reserved = dir.join(OsStr::from_bytes(b".lucifer-partial-\xff/file"));
        assert_eq!(
            RootedDestination::open_local(&reserved)
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        symlink(parent.file_name().unwrap(), dir.join("link"))?;
        assert!(RootedDestination::open_local(&dir.join("link/file")).is_err());
        Ok(())
    }

    #[test]
    fn local_pull_rejects_traversal_internal_names_and_directory_operands() {
        for name in [
            "file/",
            "file/.",
            "file/..",
            "a/../file",
            ".lucifer/file",
            "/.lucifer-partial-x",
        ] {
            let error = RootedDestination::open_local(name.as_ref())
                .err()
                .map(|e| e.kind());
            assert_eq!(error, Some(io::ErrorKind::InvalidInput), "{name}");
        }
    }

    #[test]
    fn holds_the_private_parent_of_a_single_or_nested_leaf() -> io::Result<()> {
        let dir = private_root("parent")?;
        let root = File::open(&dir)?;
        for (name, parent) in [("data.bin", dir.clone()), ("a/b/data.bin", dir.join("a/b"))] {
            let destination = RootedDestination::open(&root, name)?;
            let expected = fs::metadata(&parent)?;
            assert_eq!(destination.parent_id()[..], id(&expected), "{name}");
            assert_eq!(destination.final_name(), "data.bin");
            let held = destination.into_parent();
            held.sync_all()?;
            assert_eq!(id(&held.metadata()?), id(&expected), "{name}");
            assert!(!parent.join("data.bin").try_exists()?);
        }
        assert!(!dir.join(".lucifer").try_exists()?);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn refuses_empty_dot_traversal_and_staging_components() -> io::Result<()> {
        let dir = private_root("components")?;
        for reserved in [".lucifer", ".Lucifer-Partial-x"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(dir.join(reserved))?;
        }
        let root = File::open(&dir)?;
        for name in [
            "",
            "/a/final",
            "a//final",
            "a/b/",
            ".",
            "./final",
            "a/./final",
            "..",
            "a/../final",
            "a/b/..",
            ".lucifer/final",
            ".Lucifer-Partial-x/final",
            "a/.lucifer",
            "a/.lucifer-partial-00000000000000000000000000000000",
            "a/b\0/final",
        ] {
            let error = RootedDestination::open(&root, name).err().map(|e| e.kind());
            assert_eq!(error, Some(io::ErrorKind::InvalidInput), "{name:?}");
        }
        fs::remove_dir_all(dir)
    }

    #[test]
    fn refuses_linked_missing_and_nonprivate_parents() -> io::Result<()> {
        let dir = private_root("parents")?;
        symlink("a", dir.join("link"))?;
        symlink("b", dir.join("a/inner"))?;
        fs::create_dir(dir.join("shared"))?;
        fs::set_permissions(dir.join("shared"), fs::Permissions::from_mode(0o755))?;
        File::create(dir.join("plain"))?;
        let root = File::open(&dir)?;
        let kind = |name| RootedDestination::open(&root, name).err().map(|e| e.kind());
        assert_eq!(kind("a/final"), None);
        assert_eq!(kind("a/b/final"), None);
        assert!(kind("link/final").is_some());
        assert!(kind("a/inner/final").is_some());
        assert!(kind("plain/final").is_some());
        assert_eq!(kind("missing/final"), Some(io::ErrorKind::NotFound));
        assert_eq!(kind("a/missing/final"), Some(io::ErrorKind::NotFound));
        assert_eq!(kind("shared/final"), Some(io::ErrorKind::PermissionDenied));
        assert!(!dir.join("missing").try_exists()?);
        assert!(!dir.join("a/missing").try_exists()?);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        assert_eq!(kind("a/b/final"), Some(io::ErrorKind::PermissionDenied));
        fs::remove_dir_all(dir)
    }

    #[test]
    fn held_parent_stays_pinned_when_the_path_is_replaced() -> io::Result<()> {
        let dir = private_root("replaced")?;
        let root = File::open(&dir)?;
        let destination = RootedDestination::open(&root, "a/b/final")?;
        let original = fs::metadata(dir.join("a/b"))?;
        fs::rename(dir.join("a/b"), dir.join("a/moved"))?;
        fs::DirBuilder::new().mode(0o700).create(dir.join("a/b"))?;
        let replacement = fs::metadata(dir.join("a/b"))?;
        assert_ne!(id(&replacement), id(&original));
        assert_eq!(destination.parent_id()[..], id(&original));
        assert_eq!(id(&destination.into_parent().metadata()?), id(&original));
        fs::remove_dir_all(dir)
    }
}
