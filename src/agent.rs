pub use crate::account_format::{Access, PushPrincipals};
use crate::linux::{lookup, reopen_private, validate_directory};
use crate::manifest::{Digest, Manifest, wire};
use crate::push_binding::{self, Principals};
use crate::recovery::{
    checkpoint::{
        batch::{Attempt, RequestBudget},
        confirmation,
        publication::linux::{
            FinishError, RootedDestination,
            receiver::{
                AdmittedJob, ReceiveNewError, check_publication, receive_and_commit,
                recover_staging_with_request_budget,
            },
        },
    },
    reconcile::{Binding, Direction},
};
use crate::sender::linux::{Error as SenderError, rooted::RootedSource};
use std::{
    fs::File,
    io::{self, Read, Write},
};

/// Supply the root and access rights from trusted account configuration.
pub struct AgentRoot {
    root: File,
    access: Access,
}

pub enum Inspection {
    Pull(crate::layout::Layout),
    Push,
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

/// Supply both authenticated principals.
pub struct AuthenticatedPush<'a> {
    pub initiator: &'a [u8],
    pub agent: &'a [u8],
    pub expected: Option<Digest>,
}

#[derive(Debug)]
pub enum PushError {
    Binding(io::Error),
    Manifest(wire::ReadError),
    /// The destination refused the file. The job may not start.
    Refused(io::Error),
    /// The answer to manifest 2 was not sent or STRT 3 did not arrive.
    /// No stage or journal was created.
    Start(io::Error),
    Receive(ReceiveNewError),
    /// The receiver could not verify or send a query result.
    Query(FinishError),
}

impl AuthenticatedPush<'_> {
    fn accept(
        &self,
        destination: &RootedDestination<'_>,
        attempt: Attempt,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<([u8; 32], Vec<u8>), PushError> {
        let principals = Principals {
            initiator: self.initiator,
            agent: self.agent,
        };
        let parent = destination.parent_id();
        let source = push_binding::accept(attempt, principals, parent, input, output)
            .map_err(PushError::Binding)?;
        let canonical =
            wire::read(input, attempt, 2, self.expected.as_ref()).map_err(PushError::Manifest)?;
        Ok((source, canonical))
    }

    fn binding<'a>(
        &'a self,
        attempt: Attempt,
        source: &'a [u8; 32],
        parent: &'a [u8; 16],
        final_name: &'a str,
        manifest: &Manifest<'_>,
    ) -> Binding<'a> {
        Binding {
            job: attempt.job,
            initiator: self.initiator,
            agent: self.agent,
            direction: Direction::Push,
            source,
            parent,
            final_name,
            manifest_id: manifest.id(),
            expected: self.expected,
            no_replace: true,
        }
    }

    /// Use the authorized destination and attempt for a new push after resolving any prior job.
    /// This answers the initiator's source with the destination parent before manifest 2
    /// only when the source is bound to these principals. It then locks and checks the
    /// destination and answers manifest 2 before the initiator may sync its start record.
    /// STRT 3 permits staging under the same lock, and completion 4 ends the transfer.
    pub fn receive_over_stdio(
        self,
        destination: RootedDestination<'_>,
        attempt: Attempt,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), PushError> {
        self.receive_with_request_budget(
            destination,
            attempt,
            RequestBudget::default(),
            input,
            output,
        )
    }

    /// As in [`Self::receive_over_stdio`], sharing request slots with other files in this process.
    pub fn receive_with_request_budget(
        self,
        destination: RootedDestination<'_>,
        attempt: Attempt,
        budget: RequestBudget,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), PushError> {
        let (source, canonical) = self.accept(&destination, attempt, input, output)?;
        let manifest = Manifest::parse(&canonical, self.expected.as_ref())
            .map_err(|error| PushError::Manifest(wire::ReadError::Manifest(error)))?;
        let parent = *destination.parent_id();
        let final_name = destination.final_name();
        let binding = self.binding(attempt, &source, &parent, final_name, &manifest);
        let id = manifest.id();
        let admitted = match AdmittedJob::check(destination, binding, &canonical) {
            Ok(admitted) => admitted,
            Err(error) => {
                // The refusal stands even if the initiator cannot read it.
                let _ = confirmation::write_refusal(output, attempt, 2, id, error.kind());
                return Err(PushError::Refused(error));
            }
        };
        confirmation::write_held(output, attempt, 2, id)
            .and_then(|()| confirmation::read_start(input, attempt, 3, id))
            .map_err(PushError::Start)?;
        admitted
            .receive_over_stdio(attempt.nonce, 4, budget, input, output)
            .map_err(PushError::Receive)
    }

    /// Answer a result query for a started push with the same authorized destination,
    /// a fresh attempt and the initiator's saved source and manifest. Check the journal under the
    /// destination lock. Send `DONE` 3 for a verified receipt or `STAG` 3 when the
    /// bound journal records staging only. EOF ends the query. STRT 4 requests
    /// locked recovery before STAG 4 and transfer with completion 5.
    pub fn answer_query_over_stdio(
        self,
        destination: RootedDestination<'_>,
        attempt: Attempt,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), PushError> {
        self.answer_query_with_request_budget(
            destination,
            attempt,
            RequestBudget::default(),
            input,
            output,
        )
    }

    /// Answer as in [`Self::answer_query_over_stdio`], using the batch's shared
    /// chunk request slots if the initiator resumes the push.
    pub fn answer_query_with_request_budget(
        self,
        destination: RootedDestination<'_>,
        attempt: Attempt,
        request_budget: RequestBudget,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), PushError> {
        let (source, canonical) = self.accept(&destination, attempt, input, output)?;
        let manifest = Manifest::parse(&canonical, self.expected.as_ref())
            .map_err(|error| PushError::Manifest(wire::ReadError::Manifest(error)))?;
        let parent = *destination.parent_id();
        let binding = self.binding(
            attempt,
            &source,
            &parent,
            destination.final_name(),
            &manifest,
        );
        let query_error = |error| PushError::Query(FinishError::Io(error));
        if let Some(receipt) = check_publication(&destination, &binding, &manifest, attempt.nonce)
            .map_err(PushError::Query)?
        {
            return receipt.write(output, 3).map_err(query_error);
        }
        confirmation::write_staging(output, attempt, 3, &manifest).map_err(query_error)?;
        if !confirmation::read_start_or_eof(input, attempt, 4, manifest.id())
            .map_err(query_error)?
        {
            return Ok(());
        }
        let receiver = recover_staging_with_request_budget(
            destination,
            binding,
            &manifest,
            attempt.nonce,
            request_budget,
        )
        .map_err(|error| match error {
            crate::recovery::RecoveryError::Binding(_) => {
                query_error(io::ErrorKind::AlreadyExists.into())
            }
            crate::recovery::RecoveryError::Io(error) => query_error(error),
        })?;
        confirmation::write_staging(output, attempt, 4, &manifest).map_err(query_error)?;
        receive_and_commit(
            receiver,
            &manifest,
            self.expected.as_ref(),
            5,
            input,
            output,
        )
        .map_err(PushError::Receive)
    }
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
        let access = Access::read(file)?;
        Self::new(lookup(directory, c"root", libc::O_DIRECTORY)?, access)
    }

    fn authorize(&self, direction: Direction) -> Result<(), PrepareError> {
        match (self.access, direction) {
            (Access::Read | Access::ReadCreate, Direction::Pull) => {
                validate_directory(&self.root).map_err(PrepareError::Io)
            }
            (Access::Create | Access::ReadCreate, Direction::Push) => Ok(()),
            _ => Err(PrepareError::Denied),
        }
    }

    /// Supply a validated remote name. A successful inspection reserves nothing.
    /// Call prepare when starting the transfer.
    pub fn inspect(&self, direction: Direction, name: &str) -> Result<Inspection, PrepareError> {
        self.authorize(direction)?;
        match direction {
            Direction::Pull => RootedSource::inspect(&self.root, name)
                .map(Inspection::Pull)
                .map_err(PrepareError::Sender),
            Direction::Push => RootedDestination::open(&self.root, name)
                .and_then(|destination| destination.require_absent())
                .map(|()| Inspection::Push)
                .map_err(PrepareError::Io),
        }
    }

    /// Resolve any prior job before calling this with a validated remote name.
    /// Denied directions return `PrepareError::Denied` before path lookup.
    pub fn prepare<'a>(
        &'a self,
        direction: Direction,
        name: &'a str,
    ) -> Result<Prepared<'a>, PrepareError> {
        self.authorize(direction)?;
        match direction {
            Direction::Pull => RootedSource::plan(&self.root, name, None)
                .map(Prepared::Pull)
                .map_err(PrepareError::Sender),
            Direction::Push => RootedDestination::open(&self.root, name)
                .map(Prepared::Push)
                .map_err(PrepareError::Io),
        }
    }
}

impl PushPrincipals {
    pub(crate) fn from_account(directory: &File) -> io::Result<Self> {
        validate_directory(directory)?;
        Self::read(reopen_private(directory, c"principals", libc::O_RDONLY)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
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
    fn pending_push_uses_only_the_exact_alias_private_pair() -> io::Result<()> {
        let dir = private_dir("alias")?;
        let index = File::open(&dir)?;
        let pending = crate::initiator::PendingJob::open(&index, b"request")?;
        let name = format!("principals-{}", blake3::hash(b"lab"));
        let path = dir.join(&name);
        let pair = [[1; 16], [2; 16]].concat();
        crate::linux::create_private(&index, &std::ffi::CString::new(name)?)?.write_all(&pair)?;
        assert!(pending.push_principals("Lab")?.is_none());
        let ids = pending.push_principals("lab")?.unwrap();
        assert_eq!((ids.initiator, ids.agent), ([1; 16], [2; 16]));
        fs::write(&path, [1; 32])?;
        assert!(pending.push_principals("lab").is_err());
        fs::write(&path, pair)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(pending.push_principals("lab").is_err());
        fs::remove_file(&path)?;
        std::os::unix::fs::symlink("absent", path)?;
        assert!(pending.push_principals("lab").is_err());
        fs::remove_dir_all(dir)
    }

    #[test]
    fn push_principals_require_a_private_pair_of_distinct_nonzero_ids() -> io::Result<()> {
        let dir = private_dir("principals")?;
        let account = File::open(&dir)?;
        let path = dir.join("principals");
        let pair = [[1; 16], [2; 16]].concat();
        crate::linux::create_private(&account, c"principals")?.write_all(&pair)?;
        let error = || {
            PushPrincipals::from_account(&account)
                .err()
                .map(|e| e.kind())
        };
        for bytes in [
            &pair[..31],
            &[pair.as_slice(), b"\n"].concat(),
            &[[0; 16], [2; 16]].concat(),
            &[[1; 16], [0; 16]].concat(),
            &[1; 32],
        ] {
            fs::write(&path, bytes)?;
            assert_eq!(error(), Some(io::ErrorKind::InvalidData));
        }
        fs::write(&path, pair)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert_eq!(error(), Some(io::ErrorKind::PermissionDenied));
        fs::remove_dir_all(dir)
    }

    #[test]
    fn inspection_checks_access_size_and_collision_without_staging() -> io::Result<()> {
        let dir = private_dir("inspect")?;
        let data = dir.join("data");
        fs::write(&data, b"abc")?;
        let read = AgentRoot::new(File::open(&dir)?, Access::Read)?;
        let create = AgentRoot::new(File::open(&dir)?, Access::Create)?;
        for name in ["data", "missing/leaf"] {
            assert!(matches!(
                read.inspect(Direction::Push, name),
                Err(PrepareError::Denied)
            ));
            assert!(matches!(
                create.inspect(Direction::Pull, name),
                Err(PrepareError::Denied)
            ));
        }
        assert!(
            matches!(read.inspect(Direction::Pull, "data"), Ok(Inspection::Pull(layout)) if layout.size() == 3)
        );
        assert!(matches!(
            create.inspect(Direction::Push, "new"),
            Ok(Inspection::Push)
        ));
        assert!(
            matches!(create.inspect(Direction::Push, "data"), Err(PrepareError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        assert_eq!(fs::read(&data)?, b"abc");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        assert!(
            matches!(read.inspect(Direction::Pull, "data"), Err(PrepareError::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied)
        );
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
pub mod setup;
pub use account::open_account_directory;
