use crate::linux::{lookup, reopen_private, validate_directory};
use crate::recovery::{checkpoint::publication::linux::RootedDestination, reconcile::Direction};
use crate::sender::linux::{Error as SenderError, rooted::RootedSource};
use std::{
    fs::File,
    io::{self, Read},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Serve pulls only.
    Read,
    /// Receive pushes only.
    Create,
    ReadCreate,
}

/// Supply the root and access rights from trusted account configuration.
pub struct AgentRoot {
    root: File,
    access: Access,
}

pub enum Prepared<'a> {
    Pull(RootedSource<'a>),
    Push(RootedDestination<'a>),
}

#[derive(Debug)]
pub enum PrepareError {
    Denied,
    Io(io::Error),
    Sender(SenderError),
}

impl AgentRoot {
    /// Refuse a root that is not a directory owned by this user with rwx permission bits 0700.
    pub fn new(root: File, access: Access) -> io::Result<Self> {
        validate_directory(&root)?;
        Ok(Self { root, access })
    }

    /// The caller selects the trusted SSH account directory. It and its `root`
    /// subdirectory must have rwx bits 0700. Both directories and the sibling
    /// `access` file must belong to the effective user and share one mount.
    /// `access` must be a single-link regular file with mode 0600 containing exactly
    /// `read`, `create` or `read-create` followed by a single LF.
    pub fn from_account(directory: &File) -> io::Result<Self> {
        validate_directory(directory)?;
        let file = reopen_private(directory, c"access", libc::O_RDONLY)?;
        let mut policy = Vec::new();
        file.take(b"read-create\n".len() as u64 + 1)
            .read_to_end(&mut policy)?;
        let access = match policy.as_slice() {
            b"read\n" => Access::Read,
            b"create\n" => Access::Create,
            b"read-create\n" => Access::ReadCreate,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        Self::new(lookup(directory, c"root", libc::O_DIRECTORY)?, access)
    }

    /// Resolve any prior job before calling this with a validated remote name.
    /// Denied directions return `PrepareError::Denied` before path lookup.
    pub fn prepare<'a>(
        &'a self,
        direction: Direction,
        name: &'a str,
    ) -> Result<Prepared<'a>, PrepareError> {
        match (self.access, direction) {
            (Access::Read | Access::ReadCreate, Direction::Pull) => {
                validate_directory(&self.root).map_err(PrepareError::Io)?;
                RootedSource::plan(&self.root, name, None)
                    .map(Prepared::Pull)
                    .map_err(PrepareError::Sender)
            }
            (Access::Create | Access::ReadCreate, Direction::Push) => {
                RootedDestination::open(&self.root, name)
                    .map(Prepared::Push)
                    .map_err(PrepareError::Io)
            }
            _ => Err(PrepareError::Denied),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::PathBuf,
    };

    const DENIED: (&str, Option<io::ErrorKind>) = ("denied", None);

    fn private_dir(label: &str) -> io::Result<PathBuf> {
        let dir =
            std::env::temp_dir().join(format!("lucifer-agent-{label}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(dir)
    }

    fn outcome(
        root: &AgentRoot,
        direction: Direction,
        name: &str,
    ) -> (&'static str, Option<io::ErrorKind>) {
        match root.prepare(direction, name) {
            Ok(Prepared::Pull(_)) => ("pull", None),
            Ok(Prepared::Push(_)) => ("push", None),
            Err(PrepareError::Denied) => DENIED,
            Err(PrepareError::Io(e)) => ("io", Some(e.kind())),
            Err(PrepareError::Sender(SenderError::Io(e))) => ("sender", Some(e.kind())),
            Err(PrepareError::Sender(_)) => ("sender", None),
        }
    }

    #[test]
    fn account_access_grants_only_its_directions_under_root() -> io::Result<()> {
        let dir = private_dir("matrix")?;
        let account = File::open(&dir)?;
        let access = dir.join("access");
        let data = dir.join("root");
        fs::DirBuilder::new().mode(0o700).create(&data)?;
        fs::write(data.join("data"), b"abc")?;
        for (policy, pull, push) in [
            ("read\n", ("pull", None), DENIED),
            ("create\n", DENIED, ("push", None)),
            ("read-create\n", ("pull", None), ("push", None)),
        ] {
            fs::write(&access, policy)?;
            fs::set_permissions(&access, fs::Permissions::from_mode(0o600))?;
            let root = AgentRoot::from_account(&account)?;
            assert_eq!(outcome(&root, Direction::Pull, "data"), pull, "{policy:?}");
            assert_eq!(outcome(&root, Direction::Push, "new"), push, "{policy:?}");
            if pull != DENIED {
                assert_eq!(
                    outcome(&root, Direction::Pull, "access"),
                    ("sender", Some(io::ErrorKind::NotFound))
                );
            }
        }
        assert!(!data.join("new").try_exists()?);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn account_rejects_invalid_or_shared_access() -> io::Result<()> {
        let dir = private_dir("policy")?;
        let account = File::open(&dir)?;
        fs::DirBuilder::new().mode(0o700).create(dir.join("root"))?;
        let access = dir.join("access");
        let error = || AgentRoot::from_account(&account).err().map(|e| e.kind());
        assert_eq!(error(), Some(io::ErrorKind::NotFound));
        for policy in ["", "read", "read\ncreate\n", "read-create\nx"] {
            fs::write(&access, policy)?;
            fs::set_permissions(&access, fs::Permissions::from_mode(0o600))?;
            assert_eq!(error(), Some(io::ErrorKind::InvalidData), "{policy:?}");
        }
        fs::write(&access, "read\n")?;
        fs::set_permissions(&access, fs::Permissions::from_mode(0o644))?;
        assert_eq!(error(), Some(io::ErrorKind::PermissionDenied));
        fs::set_permissions(&access, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        assert_eq!(error(), Some(io::ErrorKind::PermissionDenied));
        fs::remove_dir_all(dir)
    }

    #[test]
    fn denied_direction_never_reveals_lookup_results() -> io::Result<()> {
        let dir = private_dir("missing")?;
        let read = AgentRoot::new(File::open(&dir)?, Access::Read)?;
        let create = AgentRoot::new(File::open(&dir)?, Access::Create)?;
        for name in ["missing", "missing/new", "../outside"] {
            assert_eq!(outcome(&read, Direction::Push, name), DENIED, "{name}");
            assert_eq!(outcome(&create, Direction::Pull, name), DENIED, "{name}");
        }
        let not_found = Some(io::ErrorKind::NotFound);
        assert_eq!(
            outcome(&read, Direction::Pull, "missing"),
            ("sender", not_found)
        );
        assert_eq!(
            outcome(&create, Direction::Push, "missing/new"),
            ("io", not_found)
        );
        fs::remove_dir_all(dir)
    }

    #[test]
    fn pull_requires_a_private_root_at_planning_time() -> io::Result<()> {
        let dir = private_dir("changed")?;
        fs::write(dir.join("data"), b"abc")?;
        let root = AgentRoot::new(File::open(&dir)?, Access::Read)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        let result = outcome(&root, Direction::Pull, "data");
        fs::remove_dir_all(dir)?;
        assert_eq!(result, ("io", Some(io::ErrorKind::PermissionDenied)));
        Ok(())
    }

    #[test]
    fn construction_rejects_a_root_that_is_not_a_private_directory() -> io::Result<()> {
        let dir = private_dir("invalid")?;
        fs::write(dir.join("plain"), b"")?;
        fs::create_dir(dir.join("shared"))?;
        fs::set_permissions(dir.join("shared"), fs::Permissions::from_mode(0o755))?;
        for name in ["plain", "shared"] {
            let root = AgentRoot::new(File::open(dir.join(name))?, Access::ReadCreate);
            assert_eq!(
                root.err().map(|e| e.kind()),
                Some(io::ErrorKind::PermissionDenied),
                "{name}"
            );
        }
        fs::remove_dir_all(dir)
    }
}

mod account;
pub use account::open_account_directory;
