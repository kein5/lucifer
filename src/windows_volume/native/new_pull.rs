use super::{LockedJob, PendingJob, PullDestinationChain, job_name};
use crate::{
    job_format::{Retry, WindowsPullDestination},
    manifest::{Digest, Manifest, wire},
    push_binding::Principals,
    recovery::{
        checkpoint::{
            batch::{Attempt, ReceiveError},
            publication::StdioError,
        },
        reconcile::{Binding, Direction},
    },
};
use std::io::{self, Read, Write};

/// An unstarted pull with the attempt for request 1. Send and authenticate
/// request 1 with this attempt before supplying its streams.
#[must_use = "dropping the new pull releases the index lock"]
pub struct NewPull<'j, 'r> {
    job: PendingJob<'j>,
    attempt: Attempt,
    destination: &'r WindowsPullDestination,
    principals: Principals<'r>,
    remote: &'r str,
    expected: Option<Digest>,
}

/// After a receive error, release the returned lock and reopen the job before retrying.
#[derive(Debug)]
pub enum NewPullError {
    /// The request, saved hash, job state or attempt failed. Nothing was sent.
    Index(io::Error),
    /// Manifest 2 was unreadable or missed the expected hash. Nothing changed.
    Manifest(wire::ReadError),
    /// The destination or its parent lock failed. The job was not saved.
    Destination(io::Error),
    /// Saving the plan or start record failed. The job may have started.
    Start(io::Error),
    /// Creating the stage or journal failed after the start.
    Create(io::Error),
    /// The transfer stopped after the stage was created.
    Receive(ReceiveError),
    /// CONF 3, publication or DONE 3 failed, as the inner error says.
    Commit(StdioError),
}

impl<'j> PendingJob<'j> {
    /// Draw a fresh attempt for an unstarted pull with the same saved hash.
    /// Supply a validated alias and remote path and the authenticated principals.
    pub fn new_pull<'r>(
        self,
        destination: &'r WindowsPullDestination,
        alias: &str,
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
            destination,
            principals,
            remote,
            expected,
        })
    }
}

impl<'j> NewPull<'j, '_> {
    pub fn attempt(&self) -> Attempt {
        self.attempt
    }

    /// Supply the streams after request 1. Check manifest 2 against the
    /// expected hash before touching the destination, then lock its parent,
    /// save the plan and start record, receive and commit with completion 3.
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
        self.job
            .save_plan_locked(&request, &canonical)
            .and_then(|()| self.job.record_start_locked())
            .map_err(NewPullError::Start)?;
        held.create_receiver(&request, &canonical, attempt.nonce)
            .map_err(NewPullError::Create)?
            .receive_all(&manifest, &mut *input, &mut *output)
            .map_err(NewPullError::Receive)?
            .commit_over_stdio(&manifest, expected.as_ref(), 3, input, output)
            .map_err(NewPullError::Commit)?;
        Ok(*manifest.file_digest())
    }
}
