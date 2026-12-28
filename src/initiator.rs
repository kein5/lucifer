//! The initiator's private index of pending transfers.

use crate::agent::PushPrincipals;
use crate::control::initiate_push;
use crate::job_format::{JobState, Retry, copy_request, read_id, record};
use crate::linux::{lookup, nonce, reopen_private, validate_directory, validate_private};
use crate::manifest::{Digest, Manifest, wire};
use crate::push_binding::{self, Principals};
use crate::recovery::{
    checkpoint::{
        Coordinator,
        batch::{Attempt, RequestBudget},
        publication::{
            Completion,
            linux::{
                FinishError, LinuxStore, RootedDestination,
                receiver::{
                    AdmittedJob, DiskJournal, ReceiveNewError, check_publication, confirm_receipt,
                    receive_and_commit, recover_staging_with_request_budget,
                },
            },
        },
    },
    journal::header,
    reconcile::{Binding, Direction},
};
use crate::sender::OfferError;
pub use crate::sender::StartedPush;
use crate::sender::linux::rooted::{RootedSource, StdioError};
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
        let request = copy_request(direction, local.as_os_str().as_bytes(), alias, remote);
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
        pending.index.validate(&pending.directory, &pending.name)?;
        Ok(pending)
    }

    /// Compare the saved binding with the authenticated request before using the plan.
    pub fn plan(&self) -> io::Result<Option<header::Header<'_>>> {
        self.state.plan()
    }

    /// Route this retry before connecting, as [`JobState::retry`] does.
    pub fn retry(&self, expected: Option<Digest>) -> io::Result<Retry> {
        self.state.retry(expected)
    }

    /// Supply the authenticated binding. Saving the plan does not grant permission to start.
    pub fn save_plan(mut self, binding: &Binding, canonical: &[u8]) -> io::Result<Self> {
        self.save_plan_inner(binding, canonical)?;
        Ok(self)
    }

    fn save_plan_inner(&mut self, binding: &Binding, canonical: &[u8]) -> io::Result<()> {
        self.state.save_plan(self.job, binding, canonical, |bytes| {
            self.index.persist(&self.directory, &self.name, bytes)
        })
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
        self.state.record_start(|marker| {
            self.index
                .persist(&self.directory, &self.name, Some(marker))
        })
    }

    /// Keep the request locked for as long as the caller keeps the error.
    fn fail(self, exchange: bool, error: io::Error) -> PreparationError {
        PreparationError {
            exchange,
            error,
            _index: self.index,
        }
    }

    fn check_new_attempt(self, attempt: Attempt) -> Result<Self, PreparationError> {
        let kind = if attempt.job != self.job {
            io::ErrorKind::InvalidInput
        } else if self.has_started() {
            io::ErrorKind::AlreadyExists
        } else {
            return Ok(self);
        };
        Err(self.fail(false, kind.into()))
    }

    /// Refuse what [`Self::record_new_start`] would refuse without touching the
    /// index, so that a changed source is reported before a refusing destination.
    fn check_new_plan(
        self,
        direction: Direction,
        binding: &Binding<'_>,
        attempt: Attempt,
        canonical: &[u8],
    ) -> Result<Self, PreparationError> {
        let pending = self.check_new_attempt(attempt)?;
        let checked = if binding.direction == direction {
            pending.state.check_plan(pending.job, binding, canonical)
        } else {
            Err(io::ErrorKind::InvalidInput.into())
        };
        match checked {
            Ok(()) => Ok(pending),
            Err(error) => Err(pending.fail(false, error)),
        }
    }

    /// Save the plan and sync the start record once the destination accepted the
    /// file. A refusal after that record would leave no journal to resolve the job with.
    fn record_new_start(
        mut self,
        binding: &Binding<'_>,
        canonical: &[u8],
    ) -> Result<Self, PreparationError> {
        let result = self
            .save_plan_inner(binding, canonical)
            .and_then(|()| self.record_start_inner());
        match result {
            Ok(()) => Ok(self),
            Err(error) => Err(self.fail(false, error)),
        }
    }

    /// Supply the authenticated binding and attempt from request 1.
    /// The peer must answer manifest 2 and use start 3 and completion 4.
    /// Check [`Self::has_started`] before planning the source. Query a started job first.
    /// The peer keeps its destination locked while the start record is synced.
    pub fn push_over_stdio(
        self,
        binding: &Binding<'_>,
        attempt: Attempt,
        source: RootedSource<'_>,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<PushOutcome, PushError> {
        let pending = self.check_new_plan(Direction::Push, binding, attempt, source.canonical())?;
        let held = match source.offer_push(attempt, input, output) {
            Ok(held) => held,
            Err(OfferError::Refused(error)) => {
                return Err(PushError::Refused(pending.fail(false, error)));
            }
            Err(OfferError::Exchange(error)) => return Err(pending.fail(true, error).into()),
        };
        let pending = pending.record_new_start(binding, held.canonical())?;
        let transfer = held.serve_over_stdio(input, output);
        Ok(StdioOutcome { pending, transfer })
    }

    /// Supply the authenticated binding and destination after reading manifest 2
    /// with the attempt from request 1. The sender must expect completion 3.
    /// Query a started job before requesting another manifest.
    /// The destination lock is held from its checks through publication, and the
    /// start record is synced in between.
    pub fn pull_over_stdio(
        self,
        binding: Binding<'_>,
        attempt: Attempt,
        destination: RootedDestination<'_>,
        canonical: &[u8],
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<StdioOutcome<ReceiveNewError>, PullError> {
        let (pending, admitted) = self.start_pull(binding, attempt, destination, canonical)?;
        let transfer =
            admitted.receive_over_stdio(attempt.nonce, 3, RequestBudget::default(), input, output);
        Ok(StdioOutcome { pending, transfer })
    }

    fn start_pull<'a>(
        self,
        binding: Binding<'a>,
        attempt: Attempt,
        destination: RootedDestination<'_>,
        canonical: &'a [u8],
    ) -> Result<(Self, AdmittedJob<'a>), PullError> {
        let pending = self
            .check_new_plan(Direction::Pull, &binding, attempt, canonical)
            .map_err(PullError::Preparation)?;
        let admitted = match AdmittedJob::check(destination, binding, canonical) {
            Ok(admitted) => admitted,
            Err(error) => return Err(PullError::Refused(pending.fail(false, error))),
        };
        let pending = pending
            .record_new_start(&binding, canonical)
            .map_err(PullError::Preparation)?;
        Ok((pending, admitted))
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
    /// The destination refused the file. This attempt neither planned nor started the job.
    Refused(PreparationError),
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
        self.receive_with_request_budget(
            pending,
            attempt,
            destination,
            RequestBudget::default(),
            input,
            output,
        )
    }

    /// As in [`Self::receive_over_stdio`], sharing request slots with other files in this process.
    pub fn receive_with_request_budget(
        self,
        pending: PendingJob,
        attempt: Attempt,
        destination: RootedDestination<'_>,
        budget: RequestBudget,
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
        let (pending, admitted) = pending.start_pull(binding, attempt, destination, &canonical)?;
        let transfer = admitted.receive_over_stdio(attempt.nonce, 3, budget, input, output);
        Ok(StdioOutcome { pending, transfer })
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
        pending.index.validate(&pending.directory, &pending.name)?;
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
        self.recover_started_with_request_budget(pending, destination, RequestBudget::default())
    }

    /// As in [`Self::recover_started`], using the request budget supplied by the batch runner.
    pub fn recover_started_with_request_budget<'a>(
        &self,
        pending: &'a PendingJob,
        destination: RootedDestination<'_>,
        budget: RequestBudget,
    ) -> Result<StartedPull<'a>, FinishError> {
        let plan = self.started_plan(pending, &destination)?;
        let nonce = pending.new_attempt()?.nonce;
        if let Some(completion) =
            check_publication(&destination, &plan.binding, &plan.manifest, nonce)?
        {
            return Ok(StartedPull::Completed(completion));
        }
        let receiver = recover_staging_with_request_budget(
            destination,
            plan.binding,
            &plan.manifest,
            nonce,
            budget,
        )
        .map_err(|error| match error {
            crate::recovery::RecoveryError::Binding(_) => {
                FinishError::Io(io::ErrorKind::AlreadyExists.into())
            }
            crate::recovery::RecoveryError::Io(error) => FinishError::Io(error),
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

/// Keep this error until the SSH child exits. Drop it before reopening the request.
#[derive(Debug)]
pub enum PushError {
    /// The receiver refused the file. This attempt neither planned nor started the job.
    Refused(PreparationError),
    Preparation(PreparationError),
}

impl From<PreparationError> for PushError {
    fn from(error: PreparationError) -> Self {
        Self::Preparation(error)
    }
}

impl<'r> AuthenticatedPush<'r> {
    /// Supply fresh SSH streams, a new attempt and the planned local source.
    /// Negotiates version 2 of push (0x05, or 0x25 with an expectation) and sends request 1
    /// before SRCE and PRNT.
    /// Manifest 2 and its answer, start 3 and completion 4 follow on the same streams.
    /// Query a started job instead.
    pub fn send_over_stdio(
        self,
        pending: PendingJob,
        attempt: Attempt,
        source: RootedSource<'_>,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<PushOutcome, PushError> {
        let pending = pending.check_new_attempt(attempt)?;
        let manifest = match Manifest::parse(source.canonical(), self.expected.as_ref()) {
            Ok(manifest) if !self.source.is_empty() => manifest,
            _ => {
                let error = io::ErrorKind::InvalidInput.into();
                return Err(pending.fail(false, error).into());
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
            Retry::Transfer,
            self.remote,
            self.expected,
        )
        .and_then(|()| push_binding::initiate(attempt, principals, self.source, input, output));
        let push = match push {
            Ok(push) => push,
            Err(error) => return Err(pending.fail(true, error).into()),
        };
        let binding = push.binding(
            attempt.job,
            principals,
            self.remote,
            &manifest,
            self.expected,
        );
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
        Principals {
            initiator: self.initiator,
            agent: self.agent,
        }
        .check_saved_push(pending.job, &source, self.remote, self.expected, &plan)?;
        pending.index.validate(&pending.directory, &pending.name)?;
        Ok(StartedPush {
            attempt: pending.new_attempt()?,
            plan,
            remote: self.remote,
        })
    }
}

#[derive(Debug)]
struct LockedIndex(File);

impl LockedIndex {
    fn acquire(file: File) -> io::Result<Self> {
        file.try_lock()?;
        Ok(Self(file))
    }

    fn validate(&self, directory: &File, name: &CStr) -> io::Result<()> {
        validate_directory(directory)?;
        let opened = self.0.metadata()?;
        validate_private(&opened)?;
        let named = lookup(directory, name, libc::O_PATH)?.metadata()?;
        validate_private(&named)?;
        if named.dev() != opened.dev() || named.ino() != opened.ino() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    fn persist(&mut self, directory: &File, name: &CStr, bytes: Option<&[u8]>) -> io::Result<()> {
        self.validate(directory, name)?;
        if let Some(bytes) = bytes {
            self.0.write_all(bytes)?;
            self.0.sync_all()?;
            self.validate(directory, name)?;
        }
        Ok(())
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
