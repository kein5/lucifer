use super::{Binding, File, io, stage::destination_name};
use crate::linux::{lookup, validate_directory};
use std::{
    ffi::CString,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::Path,
};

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
        use crate::recovery::checkpoint::publication::is_staging_name;

        let bytes = path.as_os_str().as_bytes();
        let (anchor, relative) = match bytes.strip_prefix(b"/") {
            Some(rest) => ("/", rest),
            None => (".", bytes),
        };
        let mut parts = relative.rsplitn(2, |&b| b == b'/');
        let final_name =
            std::str::from_utf8(parts.next().unwrap()).map_err(|_| io::ErrorKind::InvalidInput)?;
        destination_name(final_name)?;
        let directory = parts.next().unwrap_or(b".");
        for part in directory.split(|&b| b == b'/') {
            if matches!(part, b"" | b"..") || is_staging_name(&String::from_utf8_lossy(part)) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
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
    fn local_pull_keeps_native_parent_bytes_and_a_utf8_leaf() -> io::Result<()> {
        use std::ffi::OsStr;

        let dir = PathBuf::from(format!("./lucifer-local-{}", std::process::id()));
        let parent = dir.join(OsStr::from_bytes(b"inbox-\xff"));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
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
        fs::remove_dir_all(dir)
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
