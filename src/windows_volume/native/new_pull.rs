use super::{LockedJob, PendingJob, PullDestinationChain, job_name};
use crate::{
    control::progress::Transfer,
    job_format::{Retry, WindowsPullDestination},
    manifest::{Digest, Manifest, wire},
    push_binding::Principals,
    recovery::{
        checkpoint::{
            batch::{Attempt, ReceiveError, RequestBudget},
            publication::StdioError,
        },
        reconcile::{Binding, Direction},
    },
};
use std::io::{self, Read, Write};

/// An unstarted pull with the attempt for request 1.
#[must_use = "dropping the new pull releases the index lock"]
pub struct NewPull<'j, 'r> {
    job: PendingJob<'j>,
    budget: RequestBudget,
    attempt: Attempt,
    destination: &'r WindowsPullDestination,
    alias: &'r str,
    principals: Principals<'r>,
    remote: &'r str,
    expected: Option<Digest>,
}

/// After a receive error, release the returned lock and reopen the job before retrying.
#[derive(Debug)]
pub enum NewPullError {
    /// SSH setup or request 1 failed. Nothing was saved.
    Handshake(io::Error),
    /// The request, saved hash, job state or attempt failed. Nothing was sent.
    Index(io::Error),
    /// Manifest 2 was unreadable or missed the expected hash. Nothing changed.
    Manifest(wire::ReadError),
    /// The destination or its parent lock failed. The job was not saved.
    Destination(io::Error),
    /// The locked destination refused the file. This attempt saved nothing.
    Refused(io::Error),
    /// Saving the plan or start record failed. The job may have started.
    Start(io::Error),
    /// Creating the stage or journal failed after the start.
    Create(io::Error),
    /// The transfer stopped after the stage was created.
    Receive(ReceiveError),
    /// CONF 3 or publication failed, as the inner error says.
    Commit(StdioError),
    /// The file with this verified digest is published and its receipt
    /// synced, but DONE 3 may not have reached the sender.
    Published { digest: Digest, source: io::Error },
}

impl From<io::Error> for NewPullError {
    fn from(error: io::Error) -> Self {
        Self::Handshake(error)
    }
}

impl<'j> PendingJob<'j> {
    /// Draw a fresh attempt for an unstarted pull with the same saved hash.
    /// Supply a validated alias and remote path and the authenticated principals.
    pub fn new_pull<'r>(
        self,
        destination: &'r WindowsPullDestination,
        alias: &'r str,
        principals: Principals<'r>,
        remote: &'r str,
        expected: Option<Digest>,
    ) -> Result<NewPull<'j, 'r>, NewPullError> {
        if self.index.name != job_name(&destination.request(alias, remote)) {
            return Err(NewPullError::Index(io::ErrorKind::InvalidInput.into()));
        }
        if self.state.retry(expected).map_err(NewPullError::Index)? != Retry::Transfer {
            return Err(NewPullError::Index(io::ErrorKind::AlreadyExists.into()));
        }
        self.index.recheck().map_err(NewPullError::Index)?;
        Ok(NewPull {
            attempt: self.new_attempt().map_err(NewPullError::Index)?,
            job: self,
            budget: RequestBudget::default(),
            destination,
            alias,
            principals,
            remote,
            expected,
        })
    }
}

impl<'j> NewPull<'j, '_> {
    /// Share the batch's eight outstanding request slots with other pulls in this process.
    pub fn with_request_budget(mut self, budget: RequestBudget) -> Self {
        self.budget = budget;
        self
    }

    pub fn attempt(&self) -> Attempt {
        self.attempt
    }

    /// Start SSH with the account and alias of the locked request and send
    /// request 1, then receive as [`Self::receive_over_stdio`] does. Return the
    /// file digest and the SSH shutdown result separately.
    pub fn transfer_over_ssh(
        self,
    ) -> (
        LockedJob<'j>,
        Result<(Digest, io::Result<()>), NewPullError>,
    ) {
        match crate::ssh::connect(self.job.index.account, self.alias) {
            Ok((child, greeting)) => self.transfer_over_child(child, greeting),
            Err(error) => (self.job.index, Err(error.into())),
        }
    }

    /// Transfer like [`Self::transfer_over_ssh`] over a child that the
    /// caller started. The child must answer the greeting by `greeting`.
    pub fn transfer_over_child(
        mut self,
        child: crate::windows_pipe::Child,
        greeting: std::time::Instant,
    ) -> (
        LockedJob<'j>,
        Result<(Digest, io::Result<()>), NewPullError>,
    ) {
        let result = crate::ssh::exchange(
            child,
            greeting,
            Some((Transfer::Pull, self.attempt)),
            |mut input, mut output| self.transfer_over_stdio(&mut input, &mut output),
        );
        (self.job.index, result)
    }

    pub(super) fn transfer_over_stdio(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<Digest, NewPullError> {
        crate::control::initiate_pull(input, output, self.attempt, self.remote)?;
        self.receive(input, output)
    }

    /// Supply fresh streams. Send request 1, then receive as
    /// [`Self::receive_over_stdio`] does.
    pub fn initiate_over_stdio(
        mut self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> (LockedJob<'j>, Result<Digest, NewPullError>) {
        let result = self.transfer_over_stdio(input, output);
        (self.job.index, result)
    }

    /// Supply the streams after request 1. Check manifest 2 against the
    /// expected hash before touching the destination, then lock its parent and
    /// check that it accepts the file. Save the plan and start record, receive
    /// and commit with completion 3.
    /// Keep the returned index lock through SSH shutdown and status reporting.
    pub fn receive_over_stdio(
        mut self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> (LockedJob<'j>, Result<Digest, NewPullError>) {
        let result = self.receive(input, output);
        (self.job.index, result)
    }

    fn receive(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<Digest, NewPullError> {
        let attempt = self.attempt;
        let expected = self.expected;
        let canonical =
            wire::read(input, attempt, 2, expected.as_ref()).map_err(NewPullError::Manifest)?;
        let manifest = Manifest::parse(&canonical, expected.as_ref())
            .map_err(|error| NewPullError::Manifest(wire::ReadError::Manifest(error)))?;
        let chain =
            PullDestinationChain::open(self.destination).map_err(NewPullError::Destination)?;
        let held = chain
            .lock_for_new_pull(self.job.index.account)
            .map_err(NewPullError::Destination)?;
        let request = Binding {
            job: attempt.job,
            initiator: self.principals.initiator,
            agent: self.principals.agent,
            direction: Direction::Pull,
            source: self.remote.as_bytes(),
            parent: held.parent_id(),
            final_name: chain.leaf(),
            manifest_id: manifest.id(),
            expected,
            no_replace: true,
        };
        // Report a changed source even if the destination would refuse the file too.
        self.job
            .state
            .check_plan(attempt.job, &request, &canonical)
            .map_err(NewPullError::Start)?;
        // A refusal after the start record would leave no journal to resolve the
        // job with. Hold the lock and do not ask again after that record.
        let admitted = held
            .admit(&request, &canonical)
            .map_err(NewPullError::Refused)?;
        self.job
            .save_plan_locked(&request, &canonical)
            .and_then(|()| self.job.record_start_locked())
            .map_err(NewPullError::Start)?;
        admitted
            .create_receiver(attempt.nonce, self.budget.clone())
            .map_err(NewPullError::Create)?
            .receive_all(&manifest, &mut *input, &mut *output)
            .map_err(NewPullError::Receive)?
            .commit_over_stdio(&manifest, expected.as_ref(), 3, input, output)
            .map_err(|error| match error {
                StdioError::Published(source) => NewPullError::Published {
                    digest: *manifest.file_digest(),
                    source,
                },
                error => NewPullError::Commit(error),
            })?;
        Ok(*manifest.file_digest())
    }
}
