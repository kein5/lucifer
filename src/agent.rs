//! The remote agent's authorized root for one SSH account.

use crate::linux::validate_directory;
use crate::recovery::{checkpoint::publication::linux::RootedDestination, reconcile::Direction};
use crate::sender::linux::{Error as SenderError, rooted::RootedSource};
use std::{fs::File, io};

/// The directions the account configuration grants beneath the root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Serve pulls only.
    Read,
    /// Receive pushes only.
    Create,
    ReadCreate,
}

/// One account's private root and its granted access.
/// The caller supplies both from trusted account configuration.
pub struct AgentRoot {
    root: File,
    access: Access,
}

/// The rooted handle for the requested direction.
pub enum Prepared<'a> {
    Pull(RootedSource<'a>),
    Push(RootedDestination<'a>),
}

#[derive(Debug)]
pub enum PrepareError {
    /// Access check or destination lookup failed.
    Io(io::Error),
    /// Planning the pull source failed.
    Sender(SenderError),
}

impl AgentRoot {
    /// Refuse a root that is not a directory owned by this user with mode 0700.
    pub fn new(root: File, access: Access) -> io::Result<Self> {
        validate_directory(&root)?;
        Ok(Self { root, access })
    }

    /// Resolve any prior job before calling this with a validated remote name.
    /// Denied directions return `PermissionDenied` before path lookup.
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
            _ => Err(PrepareError::Io(io::ErrorKind::PermissionDenied.into())),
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

    const DENIED: (&str, Option<io::ErrorKind>) = ("io", Some(io::ErrorKind::PermissionDenied));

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
            Err(PrepareError::Io(e)) => ("io", Some(e.kind())),
            Err(PrepareError::Sender(SenderError::Io(e))) => ("sender", Some(e.kind())),
            Err(PrepareError::Sender(_)) => ("sender", None),
        }
    }

    #[test]
    fn access_grants_only_its_directions() -> io::Result<()> {
        let dir = private_dir("matrix")?;
        fs::write(dir.join("data"), b"abc")?;
        for (access, pull, push) in [
            (Access::Read, ("pull", None), DENIED),
            (Access::Create, DENIED, ("push", None)),
            (Access::ReadCreate, ("pull", None), ("push", None)),
        ] {
            let root = AgentRoot::new(File::open(&dir)?, access)?;
            assert_eq!(outcome(&root, Direction::Pull, "data"), pull, "{access:?}");
            assert_eq!(outcome(&root, Direction::Push, "new"), push, "{access:?}");
        }
        assert!(!dir.join("new").try_exists()?);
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
        assert_eq!(result, DENIED);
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
