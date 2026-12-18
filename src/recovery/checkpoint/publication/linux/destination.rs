use super::{Binding, File, io, stage::destination_name};
use crate::linux::{lookup, validate_directory};
use std::{ffi::CString, os::unix::fs::MetadataExt};

/// The private parent of a root-relative final name, held through commit.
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

    pub(crate) fn validate_binding(&self, binding: &Binding<'_>) -> io::Result<()> {
        if binding.parent != self.id || binding.final_name != self.final_name {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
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
