//! The initiator's private index of pending transfers.

use crate::agent::PushPrincipals;
use crate::control::{Operation, initiate_push};
use crate::linux::{lookup, nonce, reopen_private, validate_directory, validate_private};
use crate::manifest::{Digest, Manifest, wire};
use crate::push_binding::{self, Principals};
use crate::recovery::{
    checkpoint::{
        Coordinator,
        batch::Attempt,
        confirmation::{self, QueryResult},
        publication::{
            Completion,
            linux::{
                FinishError, LinuxStore, RootedDestination,
                receiver::{
                    DiskJournal, ReceiveControl, ReceiveNewError, check_publication,
                    confirm_receipt, receive_and_commit, receive_new_over_stdio, recover_staging,
                },
            },
        },
    },
    journal::header,
    reconcile::{Binding, Direction},
};
use crate::sender::linux::{
    Error as SenderError,
    rooted::{RootedSource, StdioError},
};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::{self, Path},
};

/// Check transfer path components without opening the file or its parent.
pub fn valid_local_path(direction: Direction, path: &Path) -> bool {
    crate::linux::local_path(path).is_some()
        && (direction == Direction::Push
            || path.file_name().is_some_and(|name| name.to_str().is_some()))
}

/// Holds the exclusive request lock until drop.
pub struct PendingJob {
    job: u128,
    index: LockedIndex,
    directory: File,
    name: CString,
    state: JobState,
}

pub type PushOutcome = StdioOutcome<StdioError>;

#[must_use]
pub struct StdioOutcome<E> {
    /// Keep the request locked until the SSH child exits, even on transfer failure.
    pub pending: PendingJob,
    pub transfer: Result<(), E>,
}

/// Keep this error until the SSH child exits. Drop it before reopening the request.
#[derive(Debug)]
pub struct PreparationError {
    exchange: bool,
    error: io::Error,
    _index: LockedIndex,
}

impl PreparationError {
    pub fn refusal(&self) -> Option<&'static str> {
        crate::control::refusal(&self.error)
    }
    pub fn is_exchange(&self) -> bool {
        self.exchange
    }

    pub fn kind(&self) -> io::ErrorKind {
        self.error.kind()
    }
}

enum JobState {
    Requested,
    Planned(Vec<u8>),
    Started(Vec<u8>),
}

/// Open or create `.xfer` for [`PendingJob::open`] before connecting.
/// Supply an absolute home path with trusted ancestors. Neither the home
/// directory itself nor `.xfer` may be a symlink.
pub fn open_index_directory(home: &std::path::Path) -> io::Result<File> {
    let home = checked_home(home)?;
    // SAFETY: the home descriptor and the C string stay live across mkdirat.
    if unsafe { libc::mkdirat(home.as_raw_fd(), c".xfer".as_ptr(), 0o700) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    let directory = lookup(&home, c".xfer", libc::O_DIRECTORY)?;
    validate_directory(&directory)?;
    home.sync_all()?;
    Ok(directory)
}

fn checked_home(home: &Path) -> io::Result<File> {
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

    if !home.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let home = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(home.components().as_path())?;
    let meta = home.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let owner = unsafe { libc::geteuid() };
    if meta.uid() != owner || meta.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(home)
}

/// Read the pair imported for `alias` without creating `.xfer` or a job.
/// A missing `.xfer` or pair is `None`. The home rules match [`open_index_directory`].
pub fn imported_principals(home: &Path, alias: &str) -> io::Result<Option<PushPrincipals>> {
    match lookup(&checked_home(home)?, c".xfer", libc::O_DIRECTORY) {
        Ok(directory) => read_principals(&directory, alias),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_principals(directory: &File, alias: &str) -> io::Result<Option<PushPrincipals>> {
    validate_directory(directory)?;
    let name = CString::new(format!("principals-{}", blake3::hash(alias.as_bytes())))?;
    match reopen_private(directory, &name, libc::O_RDONLY) {
        Ok(file) => PushPrincipals::read(file).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn start_record(plan: &[u8]) -> [u8; blake3::OUT_LEN] {
    blake3::derive_key("lucifer xfer pending job start v1", plan)
}

impl JobState {
    fn read(index: &mut File, job: u128) -> io::Result<Self> {
        let mut bytes = Vec::new();
        index
            .take((header::MAX_HEADER + blake3::OUT_LEN + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.is_empty() {
            return Ok(Self::Requested);
        }
        let saved = header::decode(&bytes)?;
        if saved.binding.job != job {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let len = saved.consumed;
        let (plan, tail) = bytes.split_at(len);
        if tail.is_empty() {
            return Ok(Self::Planned(bytes));
        }
        if tail != start_record(plan) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        bytes.truncate(len);
        Ok(Self::Started(bytes))
    }
}

impl PendingJob {
    /// Open a pending copy from validated CLI operands before connecting.
    /// The local path need not exist when retrying a completed transfer.
    pub fn open_copy(
        directory: &File,
        direction: Direction,
        local: &Path,
        alias: &str,
        remote: &str,
    ) -> io::Result<Self> {
        let name = local.as_os_str().as_bytes().rsplit(|&b| b == b'/').next();
        if matches!(name, Some(b"" | b"." | b"..")) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let local = path::absolute(local)?;
        let mut request = b"LRQ1".to_vec();
        request.push(match direction {
            Direction::Push => 1,
            Direction::Pull => 2,
        });
        for field in [
            local.as_os_str().as_bytes(),
            alias.as_bytes(),
            remote.as_bytes(),
        ] {
            request.extend((field.len() as u64).to_be_bytes());
            request.extend_from_slice(field);
        }
        Self::open(directory, &request)
    }

    pub fn push_principals(&self, alias: &str) -> io::Result<Option<PushPrincipals>> {
        read_principals(&self.directory, alias)
    }

    /// Create one attempt for the SSH request and all its subsequent frames.
    pub fn new_attempt(&self) -> io::Result<Attempt> {
        Ok(Attempt {
            job: self.job,
            nonce: nonce()?,
        })
    }

    /// Supply a stable, private directory and the canonical bytes of one request.
    /// Exclude the attempt nonce. Keep the handle for the entire attempt.
    /// Connect only after this returns a synced job ID.
    pub fn open(directory: &File, request: &[u8]) -> io::Result<Self> {
        if request.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        validate_directory(directory)?;
        let name = CString::new(format!("job-{}", blake3::hash(request)))?;
        let (mut index, job) = match reopen_private(directory, &name, libc::O_RDWR) {
            Ok(file) => {
                let mut index = LockedIndex::acquire(file)?;
                let id = read_id(&mut index.0, request)?;
                index.0.sync_all()?;
                (index, id)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                create_job(directory, &name, request)?
            }
            Err(error) => return Err(error),
        };
        directory.sync_all()?;
        let job = u128::from_be_bytes(job);
        let pending = Self {
            job,
            state: JobState::read(&mut index.0, job)?,
            index,
            directory: directory.try_clone()?,
            name,
        };
        pending.validate_index()?;
        Ok(pending)
    }

    fn validate_index(&self) -> io::Result<()> {
        validate_directory(&self.directory)?;
        let opened = self.index.0.metadata()?;
        validate_private(&opened)?;
        let named = lookup(&self.directory, &self.name, libc::O_PATH)?.metadata()?;
        validate_private(&named)?;
        if named.dev() != opened.dev() || named.ino() != opened.ino() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    /// Compare the saved binding with the authenticated request before using the plan.
    pub fn plan(&self) -> io::Result<Option<header::Header<'_>>> {
        match &self.state {
            JobState::Requested => Ok(None),
            JobState::Planned(plan) | JobState::Started(plan) => header::decode(plan).map(Some),
        }
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.validate_index()?;
        self.index.0.write_all(bytes)?;
        self.index.0.sync_all()?;
        self.validate_index()
    }

    /// Supply the authenticated binding. Saving the plan does not grant permission to start.
    pub fn save_plan(mut self, binding: &Binding, canonical: &[u8]) -> io::Result<Self> {
        self.save_plan_inner(binding, canonical)?;
        Ok(self)
    }

    fn save_plan_inner(&mut self, binding: &Binding, canonical: &[u8]) -> io::Result<()> {
        if binding.job != self.job {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let plan = header::encode(binding, canonical)?;
        match &self.state {
            JobState::Requested => {
                self.append(&plan)?;
                self.state = JobState::Planned(plan);
            }
            JobState::Planned(saved) | JobState::Started(saved) => {
                self.validate_index()?;
                if saved != &plan {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
            }
        }
        Ok(())
    }

    /// True means the receiver may have acted. Query the saved job before any resend.
    pub fn has_started(&self) -> bool {
        matches!(self.state, JobState::Started(_))
    }

    /// Grant first permission only after this succeeds. An existing start returns AlreadyExists.
    pub fn record_start(mut self) -> io::Result<Self> {
        self.record_start_inner()?;
        Ok(self)
    }

    fn record_start_inner(&mut self) -> io::Result<()> {
        let plan = match &mut self.state {
            JobState::Requested => return Err(io::ErrorKind::InvalidInput.into()),
            JobState::Started(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            JobState::Planned(plan) => std::mem::take(plan),
        };
        self.append(&start_record(&plan))?;
        self.state = JobState::Started(plan);
        Ok(())
    }

    fn check_new_attempt(self, attempt: Attempt) -> Result<Self, PreparationError> {
        let kind = if attempt.job != self.job {
            io::ErrorKind::InvalidInput
        } else if self.has_started() {
            io::ErrorKind::AlreadyExists
        } else {
            return Ok(self);
        };
        Err(PreparationError {
            exchange: false,
            error: kind.into(),
            _index: self.index,
        })
    }

    fn prepare_stdio(
        mut self,
        direction: Direction,
        binding: &Binding<'_>,
        attempt: Attempt,
        canonical: &[u8],
    ) -> Result<Self, PreparationError> {
        let result = if binding.direction != direction || attempt.job != self.job {
            Err(io::ErrorKind::InvalidInput.into())
        } else {
            self.save_plan_inner(binding, canonical)
                .and_then(|()| self.record_start_inner())
        };
        match result {
            Ok(()) => Ok(self),
            Err(error) => Err(PreparationError {
                exchange: false,
                error,
                _index: self.index,
            }),
        }
    }

    /// Supply the authenticated binding and attempt from request 1.
    /// The peer must use manifest 2, start 3 and completion 4.
    /// Check [`Self::has_started`] before planning the source. Query a started job first.
    pub fn push_over_stdio(
        self,
        binding: &Binding<'_>,
        attempt: Attempt,
        source: RootedSource<'_>,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<PushOutcome, PreparationError> {
        let pending = self.prepare_stdio(Direction::Push, binding, attempt, source.canonical())?;
        let transfer = source.serve_push_over_stdio(attempt, 2, 3, 4, input, output);
        Ok(StdioOutcome { pending, transfer })
    }

    /// Supply the authenticated binding and destination after reading manifest 2
    /// with the attempt from request 1. The sender must expect completion 3.
    /// Query a started job before requesting another manifest.
    pub fn pull_over_stdio(
        self,
        binding: Binding<'_>,
        attempt: Attempt,
        destination: RootedDestination<'_>,
        canonical: &[u8],
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<StdioOutcome<ReceiveNewError>, PreparationError> {
        if let Err(error) = destination.validate_binding(&binding) {
            return Err(PreparationError {
                exchange: false,
                error,
                _index: self.index,
            });
        }
        let pending = self.prepare_stdio(Direction::Pull, &binding, attempt, canonical)?;
        let transfer = receive_new_over_stdio(
            destination,
            binding,
            canonical,
            attempt.nonce,
            ReceiveControl::Pull { completion: 3 },
            input,
            output,
        );
        Ok(StdioOutcome { pending, transfer })
    }

    pub fn job(&self) -> u128 {
        self.job
    }
}

/// Supply both authenticated principals and the validated canonical remote source.
pub struct AuthenticatedPull<'a> {
    pub initiator: &'a [u8],
    pub agent: &'a [u8],
    pub source: &'a [u8],
    pub expected: Option<Digest>,
}

/// Keep this error until the SSH child exits. Drop it before reopening the request.
#[derive(Debug)]
pub enum PullError {
    /// The job was neither planned nor started by this attempt.
    Manifest(PullManifestError),
    Preparation(PreparationError),
}

#[derive(Debug)]
pub struct PullManifestError {
    error: wire::ReadError,
    _index: LockedIndex,
}

impl PullManifestError {
    pub fn error(&self) -> &wire::ReadError {
        &self.error
    }
}

impl AuthenticatedPull<'_> {
    fn binding<'a>(
        &'a self,
        job: u128,
        parent: &'a [u8; 16],
        final_name: &'a str,
        manifest_id: Digest,
    ) -> Binding<'a> {
        Binding {
            job,
            initiator: self.initiator,
            agent: self.agent,
            direction: Direction::Pull,
            source: self.source,
            parent,
            final_name,
            manifest_id,
            expected: self.expected,
            no_replace: true,
        }
    }

    /// Supply the attempt from request 1 and the local destination. The sender must
    /// send manifest 2 and expect completion 3. Query a started job instead.
    pub fn receive_over_stdio(
        self,
        pending: PendingJob,
        attempt: Attempt,
        destination: RootedDestination<'_>,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<StdioOutcome<ReceiveNewError>, PullError> {
        let pending = pending
            .check_new_attempt(attempt)
            .map_err(PullError::Preparation)?;
        let read = wire::read(input, attempt, 2, self.expected.as_ref()).and_then(|canonical| {
            let manifest = Manifest::parse(&canonical, self.expected.as_ref())
                .map_err(wire::ReadError::Manifest)?;
            Ok((manifest.id(), canonical))
        });
        let (manifest_id, canonical) = match read {
            Ok(read) => read,
            Err(error) => {
                return Err(PullError::Manifest(PullManifestError {
                    error,
                    _index: pending.index,
                }));
            }
        };
        let parent = *destination.parent_id();
        let binding = self.binding(attempt.job, &parent, destination.final_name(), manifest_id);
        pending
            .pull_over_stdio(binding, attempt, destination, &canonical, input, output)
            .map_err(PullError::Preparation)
    }

    fn started_plan<'a>(
        &self,
        pending: &'a PendingJob,
        destination: &RootedDestination<'_>,
    ) -> Result<header::Header<'a>, FinishError> {
        let (true, Some(plan)) = (pending.has_started(), pending.plan()?) else {
            return Err(FinishError::Io(io::ErrorKind::InvalidInput.into()));
        };
        let parent = *destination.parent_id();
        let binding = self.binding(
            pending.job,
            &parent,
            destination.final_name(),
            plan.manifest.id(),
        );
        if plan.binding != binding {
            return Err(FinishError::Io(io::ErrorKind::AlreadyExists.into()));
        }
        pending.validate_index()?;
        Ok(plan)
    }

    /// Confirm a started job's receipt under the destination lock without
    /// contacting the sender. The saved plan must match this request.
    pub fn confirm_started(
        &self,
        pending: &PendingJob,
        destination: RootedDestination<'_>,
    ) -> Result<Completion, FinishError> {
        let plan = self.started_plan(pending, &destination)?;
        confirm_receipt(
            destination,
            &plan.binding,
            &plan.manifest,
            pending.new_attempt()?.nonce,
        )
    }

    /// Query local publication before contacting the sender. Only a locked,
    /// revalidated stage permits another transfer attempt.
    pub fn recover_started<'a>(
        &self,
        pending: &'a PendingJob,
        destination: RootedDestination<'_>,
    ) -> Result<StartedPull<'a>, FinishError> {
        let plan = self.started_plan(pending, &destination)?;
        let nonce = pending.new_attempt()?.nonce;
        if let Some(completion) =
            check_publication(&destination, &plan.binding, &plan.manifest, nonce)?
        {
            return Ok(StartedPull::Completed(completion));
        }
        let receiver =
            recover_staging(destination, plan.binding, &plan.manifest, nonce).map_err(|error| {
                match error {
                    crate::recovery::RecoveryError::Binding(_) => {
                        FinishError::Io(io::ErrorKind::AlreadyExists.into())
                    }
                    crate::recovery::RecoveryError::Io(error) => FinishError::Io(error),
                }
            })?;
        Ok(StartedPull::Resume(Box::new(ResumedPull {
            receiver,
            manifest: plan.manifest,
            expected: self.expected,
        })))
    }
}

pub enum StartedPull<'a> {
    Completed(Completion),
    Resume(Box<ResumedPull<'a>>),
}

pub struct ResumedPull<'a> {
    receiver: Coordinator<LinuxStore<DiskJournal<'a>>>,
    manifest: Manifest<'a>,
    expected: Option<Digest>,
}

#[derive(Debug)]
pub enum ResumePullError {
    Manifest(wire::ReadError),
    SourceChanged,
    Receive(ReceiveNewError),
}

impl ResumedPull<'_> {
    pub fn attempt(&self) -> Attempt {
        self.receiver.attempt()
    }

    /// Supply the streams after request 1 for this attempt.
    pub fn receive_over_stdio(
        self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), ResumePullError> {
        let canonical =
            wire::read(input, self.attempt(), 2, None).map_err(ResumePullError::Manifest)?;
        if canonical != self.manifest.canonical() {
            return Err(ResumePullError::SourceChanged);
        }
        receive_and_commit(
            self.receiver,
            &self.manifest,
            self.expected.as_ref(),
            3,
            input,
            output,
        )
        .map_err(ResumePullError::Receive)
    }
}

/// Supply both authenticated principals, the validated canonical local source
/// and the validated remote name.
pub struct AuthenticatedPush<'a> {
    pub initiator: &'a [u8],
    pub agent: &'a [u8],
    pub source: &'a [u8],
    pub remote: &'a str,
    pub expected: Option<Digest>,
}

impl<'r> AuthenticatedPush<'r> {
    /// Supply fresh SSH streams, a new attempt and the planned local source.
    /// Negotiates push (0x05, or 0x25 with an expectation) and sends request 1 before SRCE and PRNT.
    /// Manifest 2, start 3 and completion 4 follow on the same streams.
    /// Query a started job instead.
    pub fn send_over_stdio(
        self,
        pending: PendingJob,
        attempt: Attempt,
        source: RootedSource<'_>,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<PushOutcome, PreparationError> {
        let pending = pending.check_new_attempt(attempt)?;
        let manifest = match Manifest::parse(source.canonical(), self.expected.as_ref()) {
            Ok(manifest) if !self.source.is_empty() => manifest,
            _ => {
                return Err(PreparationError {
                    exchange: false,
                    error: io::ErrorKind::InvalidInput.into(),
                    _index: pending.index,
                });
            }
        };
        let principals = Principals {
            initiator: self.initiator,
            agent: self.agent,
        };
        let push = initiate_push(
            input,
            output,
            attempt,
            Operation::Push,
            self.remote,
            self.expected,
        )
        .and_then(|()| push_binding::initiate(attempt, principals, self.source, input, output));
        let push = match push {
            Ok(push) => push,
            Err(error) => {
                return Err(PreparationError {
                    exchange: true,
                    error,
                    _index: pending.index,
                });
            }
        };
        let binding = Binding {
            job: attempt.job,
            initiator: self.initiator,
            agent: self.agent,
            direction: Direction::Push,
            source: &push.source,
            parent: &push.parent,
            final_name: self.remote.rsplit('/').next().unwrap(),
            manifest_id: manifest.id(),
            expected: self.expected,
            no_replace: true,
        };
        pending.push_over_stdio(&binding, attempt, source, input, output)
    }

    /// Check a started job's saved plan against this request before connecting.
    /// Neither this nor the query opens the source.
    pub fn started<'a>(&self, pending: &'a PendingJob) -> io::Result<StartedPush<'a>>
    where
        'r: 'a,
    {
        let (true, Some(plan)) = (pending.has_started(), pending.plan()?) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let source = push_binding::source_id(self.source);
        let request = Binding {
            job: pending.job,
            initiator: self.initiator,
            agent: self.agent,
            direction: Direction::Push,
            source: &source,
            parent: plan.binding.parent,
            final_name: self.remote.rsplit('/').next().unwrap(),
            manifest_id: plan.manifest.id(),
            expected: self.expected,
            no_replace: true,
        };
        if plan.binding != request {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        pending.validate_index()?;
        Ok(StartedPush {
            attempt: pending.new_attempt()?,
            source,
            plan,
            remote: self.remote,
        })
    }
}

/// A started push whose saved plan matches the configured request, with a fresh attempt.
pub struct StartedPush<'a> {
    attempt: Attempt,
    source: [u8; 32],
    plan: header::Header<'a>,
    remote: &'a str,
}

impl StartedPush<'_> {
    pub fn attempt(&self) -> Attempt {
        self.attempt
    }
    /// Supply fresh SSH streams. Request 1 negotiates push with a result
    /// query, then SRCE repeats the saved source and PRNT must return the saved
    /// parent. Manifest 2 resends the saved manifest and result 3 answers.
    /// Only [`QueryResult::Receipt`] confirms publication. Any error leaves it unknown.
    pub fn query_over_stdio(
        self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> io::Result<QueryResult> {
        self.query(input, output)
    }

    /// Request recovery with STRT 4 after STAG 3. Only STAG 4 confirms that the
    /// receiver holds the lock and has revalidated the stage. Complete with CONF and DONE 5.
    pub fn resume_over_stdio<'a>(
        self,
        input: &mut impl Read,
        output: &mut impl Write,
        open_source: impl FnOnce() -> Result<RootedSource<'a>, SenderError>,
    ) -> Result<(), StdioError> {
        if self
            .query(input, output)
            .map_err(StdioError::OutcomeUnknown)?
            == QueryResult::Receipt
        {
            return Ok(());
        }
        let manifest = &self.plan.manifest;
        confirmation::write_start(output, self.attempt, 4, manifest.id())
            .map_err(StdioError::OutcomeUnknown)?;
        let ready = confirmation::read_result(input, self.attempt, 4, manifest)
            .map_err(StdioError::OutcomeUnknown)?;
        if ready != QueryResult::Staging {
            return Err(StdioError::OutcomeUnknown(
                io::ErrorKind::InvalidData.into(),
            ));
        }
        let source = open_source().map_err(StdioError::Source)?;
        if source.canonical() != manifest.canonical() {
            return Err(StdioError::Source(SenderError::Changed));
        }
        source.transfer_over_stdio(self.attempt, 5, input, output)
    }

    fn query(&self, input: &mut impl Read, output: &mut impl Write) -> io::Result<QueryResult> {
        let binding = &self.plan.binding;
        let principals = Principals {
            initiator: binding.initiator,
            agent: binding.agent,
        };
        initiate_push(
            input,
            output,
            self.attempt,
            Operation::QueryPush,
            self.remote,
            binding.expected,
        )?;
        let parent = push_binding::exchange(self.attempt, principals, self.source, input, output)?;
        if parent.as_slice() != binding.parent {
            return Err(io::ErrorKind::InvalidData.into());
        }
        wire::write(output, self.attempt, 2, &self.plan.manifest)?;
        confirmation::read_result(input, self.attempt, 3, &self.plan.manifest)
    }
}

#[derive(Debug)]
struct LockedIndex(File);

impl LockedIndex {
    fn acquire(file: File) -> io::Result<Self> {
        file.try_lock()?;
        Ok(Self(file))
    }
}

impl Drop for LockedIndex {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn create_job(
    directory: &File,
    name: &CStr,
    request: &[u8],
) -> io::Result<(LockedIndex, [u8; 16])> {
    let flags = libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC;
    // SAFETY: the directory and "." live across openat, with mode_t for O_TMPFILE.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            flags,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a fresh owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    let mut index = LockedIndex::acquire(file)?;
    let id = nonce()?.to_be_bytes();
    index.0.write_all(&record(id, request))?;
    index.0.sync_all()?;
    // SAFETY: both descriptors and both C strings remain live across linkat.
    if unsafe {
        libc::linkat(
            index.0.as_raw_fd(),
            c"".as_ptr(),
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        let error = io::Error::last_os_error();
        return Err(if error.kind() == io::ErrorKind::AlreadyExists {
            io::ErrorKind::WouldBlock.into()
        } else {
            error
        });
    }
    Ok((index, id))
}

const MAGIC: &[u8] = b"XFERJOB\x01";

fn record(id: [u8; 16], request: &[u8]) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend(id);
    bytes.extend((request.len() as u64).to_be_bytes());
    bytes.extend(request);
    bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    bytes
}

fn read_id(index: &mut File, request: &[u8]) -> io::Result<[u8; 16]> {
    let mut header = [0; MAGIC.len()];
    let mut id = [0; 16];
    index.read_exact(&mut header)?;
    index.read_exact(&mut id)?;
    let expected = record(id, request);
    let mut tail = Vec::new();
    let body = &expected[header.len() + id.len()..];
    index.take(body.len() as u64).read_to_end(&mut tail)?;
    if header != MAGIC || tail != body {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(id)
}
