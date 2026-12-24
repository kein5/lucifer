#[cfg(target_os = "linux")]
use super::linux::rooted::RootedSource;
#[cfg(windows)]
use super::windows::RootedSource;
use super::{Attempt, SourceError as Error};
use crate::{
    control::initiate_push,
    job_format::Retry,
    manifest::{Digest, Manifest},
    plan, push_binding,
    recovery::{
        checkpoint::confirmation::{self, Answer, QueryResult},
        journal::header,
    },
};
use std::io::{self, Read, Write};

#[derive(Debug)]
pub enum StdioError {
    /// Transfer or source revalidation failed before `CONF` was sent.
    Source(Error),
    /// The receiver may have published. Query it before retrying.
    OutcomeUnknown(io::Error),
}

/// What `serve_pull_then` has just sent.
#[cfg(any(windows, test))]
#[derive(Debug, PartialEq)]
pub(crate) enum Sent {
    Manifest,
    Conf,
}

/// A started push whose saved plan matches the configured request, with a fresh attempt.
pub struct StartedPush<'a> {
    pub(crate) attempt: Attempt,
    pub(crate) plan: header::Header<'a>,
    pub(crate) remote: &'a str,
    #[cfg(windows)]
    pub(crate) source: &'a crate::job_format::WindowsPushSource,
    #[cfg(windows)]
    pub(crate) account: &'a crate::windows_account::Account,
    #[cfg(windows)]
    pub(crate) alias: &'a str,
}

impl StartedPush<'_> {
    pub fn attempt(&self) -> Attempt {
        self.attempt
    }
    #[cfg(windows)]
    pub fn file_digest(&self) -> &Digest {
        self.plan.manifest.file_digest()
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
    /// On Windows, resume calls `staged` after STAG 4. Then it reopens the path
    /// checked against the saved request.
    pub fn resume_over_stdio<#[cfg(target_os = "linux")] 'a>(
        self,
        input: &mut impl Read,
        output: &mut impl Write,
        #[cfg(target_os = "linux")] open_source: impl FnOnce() -> Result<RootedSource<'a>, Error>,
        #[cfg(windows)] staged: impl FnOnce(),
    ) -> Result<(), StdioError> {
        #[cfg(windows)]
        let open_source = || {
            staged();
            self.source.plan(None)
        };
        self.resume(input, output, open_source)
    }

    fn resume<'a>(
        &self,
        input: &mut impl Read,
        output: &mut impl Write,
        open_source: impl FnOnce() -> Result<RootedSource<'a>, Error>,
    ) -> Result<(), StdioError> {
        if self
            .query(input, output)
            .map_err(StdioError::OutcomeUnknown)?
            == QueryResult::Receipt
        {
            return Ok(());
        }
        RootedSource::resume_staged_push(
            self.attempt,
            &self.plan.manifest,
            input,
            output,
            open_source,
        )
    }

    #[cfg(windows)]
    pub(crate) fn resume_for_ssh(
        self,
        input: &mut impl Read,
        output: &mut impl Write,
        staged: impl FnOnce(),
    ) -> Result<(), crate::ssh::PushFailure> {
        use crate::ssh::PushFailure;
        let mut recovering = true;
        self.resume(input, output, || {
            recovering = false;
            staged();
            self.source.plan(None)
        })
        .map_err(|error| match error {
            StdioError::OutcomeUnknown(e) if recovering => PushFailure::Recovery(e),
            other => PushFailure::Transfer(other),
        })
    }

    /// Start SSH with the account and alias of the locked request, then
    /// resume over its streams. Request 1 carries the saved expected digest.
    /// Receiver exit 7 during recovery leaves publication unconfirmed.
    /// A staged file calls `staged` after STAG 4, before the source is opened.
    #[cfg(windows)]
    pub fn resume_over_ssh(self, staged: impl FnOnce()) -> io::Result<crate::ssh::PushStatus> {
        let (child, greeting) = crate::ssh::connect(self.account, self.alias)?;
        self.resume_over_child(child, greeting, staged)
    }

    /// Resume like [`Self::resume_over_ssh`] over a child that the caller
    /// started. The child must answer the greeting by `greeting`.
    #[cfg(windows)]
    pub fn resume_over_child(
        self,
        child: crate::windows_pipe::Child,
        greeting: std::time::Instant,
        staged: impl FnOnce(),
    ) -> io::Result<crate::ssh::PushStatus> {
        let (expected, attempt) = (self.plan.binding.expected, self.attempt);
        crate::ssh::push_exchange(
            child,
            greeting,
            expected,
            attempt,
            |mut input, mut output| {
                Ok::<_, io::Error>(((), self.resume_for_ssh(&mut input, &mut output, staged)))
            },
        )
        .map(|((), status)| status)
    }

    fn query(&self, input: &mut impl Read, output: &mut impl Write) -> io::Result<QueryResult> {
        initiate_push(
            input,
            output,
            self.attempt,
            Retry::Query,
            self.remote,
            self.plan.binding.expected,
        )?;
        push_binding::query_saved_push(self.attempt, &self.plan, input, output)
    }
}

/// A new push that did not reach [`HeldPush`]. The receiver did not start.
#[derive(Debug)]
pub enum OfferError {
    /// Manifest 2 was not sent or its answer was not read.
    Exchange(io::Error),
    /// The destination conflicts (`AlreadyExists`) or lacks space (`StorageFull`).
    Refused(io::Error),
}

/// A planned source whose receiver keeps the destination locked and waits for
/// start permission. Dropping the streams releases the receiver unstarted.
#[must_use = "the receiver holds its destination lock until STRT or EOF"]
pub struct HeldPush<'a> {
    source: RootedSource<'a>,
    attempt: Attempt,
}

fn transport(error: io::Error) -> StdioError {
    StdioError::Source(Error::Send(crate::sender::Error::Transport(error)))
}

impl HeldPush<'_> {
    pub fn canonical(&self) -> &[u8] {
        self.source.canonical()
    }

    /// Send STRT 3, then serve requests until completion 4.
    /// First sync the P-05 request, binding, manifest and start record.
    pub fn serve_over_stdio<I: Read, O: Write>(
        self,
        input: &mut I,
        output: &mut O,
    ) -> Result<(), StdioError> {
        let Self { source, attempt } = self;
        let manifest = source.manifest()?;
        confirmation::write_start(output, attempt, 3, manifest.id()).map_err(transport)?;
        source.transfer_over_stdio(attempt, 4, input, output)
    }
}

impl<'a> RootedSource<'a> {
    fn manifest(&self) -> Result<Manifest<'_>, StdioError> {
        Manifest::parse(self.canonical(), None)
            .map_err(|e| StdioError::Source(Error::Plan(plan::Error::Manifest(e))))
    }

    /// Send manifest 2 of a new push and read the receiver's answer. The caller
    /// must authenticate the binding first. Do not sync the P-05 start record
    /// before the answer, because a refused job has no journal to resolve it with.
    pub fn offer_push<I: Read, O: Write>(
        self,
        attempt: Attempt,
        input: &mut I,
        output: &mut O,
    ) -> Result<HeldPush<'a>, OfferError> {
        let manifest = self
            .manifest()
            .map_err(|_| OfferError::Exchange(io::ErrorKind::InvalidInput.into()))?;
        crate::manifest::wire::write(output, attempt, 2, &manifest)
            .and_then(|()| confirmation::read_answer(input, attempt, 2, manifest.id()))
            .map_err(OfferError::Exchange)
            .and_then(|answer| match answer {
                Answer::Held => Ok(()),
                Answer::Refused(kind) => Err(OfferError::Refused(kind.into())),
            })?;
        Ok(HeldPush {
            source: self,
            attempt,
        })
    }

    /// Send the planned manifest before waiting for the pull receiver's first request.
    pub fn serve_pull_over_stdio<I: Read, O: Write>(
        self,
        attempt: Attempt,
        manifest_number: u64,
        completion_number: u64,
        input: &mut I,
        output: &mut O,
    ) -> Result<(), StdioError> {
        let digest = self.announce(attempt, manifest_number, completion_number, output)?;
        self.serve_chunks(attempt, completion_number, digest, input, output, || ())
    }

    /// Serve a pull like [`Self::serve_pull_over_stdio`]. Call `sent` once
    /// the manifest is sent, before a request is read, and once CONF is
    /// sent, before DONE is read.
    #[cfg(any(windows, test))]
    pub(crate) fn serve_pull_then<I: Read, O: Write>(
        self,
        attempt: Attempt,
        manifest_number: u64,
        completion_number: u64,
        input: &mut I,
        output: &mut O,
        mut sent: impl FnMut(Sent),
    ) -> Result<(), StdioError> {
        let digest = self.announce(attempt, manifest_number, completion_number, output)?;
        sent(Sent::Manifest);
        self.serve_chunks(attempt, completion_number, digest, input, output, || {
            sent(Sent::Conf)
        })
    }

    /// Send the manifest of a pull. Return the planned file digest that DONE must carry.
    fn announce(
        &self,
        attempt: Attempt,
        manifest_number: u64,
        completion_number: u64,
        output: &mut impl Write,
    ) -> Result<Digest, StdioError> {
        if manifest_number == completion_number {
            return Err(StdioError::Source(Error::Io(
                io::ErrorKind::InvalidInput.into(),
            )));
        }
        let manifest = self.manifest()?;
        crate::manifest::wire::write(output, attempt, manifest_number, &manifest)
            .map_err(transport)?;
        Ok(*manifest.file_digest())
    }

    /// Resume a staged push with STRT 4. Only STAG 4 confirms that the receiver
    /// holds the lock and has revalidated the stage. Then open the source, check
    /// it against `manifest` and complete with CONF and DONE 5.
    /// Call only after result 3 answered STAG, on the same streams, while the
    /// caller still holds the job's request lock.
    pub fn resume_staged_push(
        attempt: Attempt,
        manifest: &Manifest<'_>,
        input: &mut impl Read,
        output: &mut impl Write,
        open_source: impl FnOnce() -> Result<Self, Error>,
    ) -> Result<(), StdioError> {
        confirmation::write_start(output, attempt, 4, manifest.id())
            .map_err(StdioError::OutcomeUnknown)?;
        let ready = confirmation::read_result(input, attempt, 4, manifest)
            .map_err(StdioError::OutcomeUnknown)?;
        if ready != confirmation::QueryResult::Staging {
            return Err(StdioError::OutcomeUnknown(
                io::ErrorKind::InvalidData.into(),
            ));
        }
        let source = open_source().map_err(StdioError::Source)?;
        if source.canonical() != manifest.canonical() {
            return Err(StdioError::Source(Error::Changed));
        }
        source.transfer_over_stdio(attempt, 5, input, output)
    }

    /// Serve chunk requests until a matching end frame arrives.
    /// Send `CONF` after final revalidation, then
    /// require `DONE` for the planned file digest.
    pub fn transfer_over_stdio<I: Read, O: Write>(
        self,
        attempt: Attempt,
        number: u64,
        input: &mut I,
        output: &mut O,
    ) -> Result<(), StdioError> {
        let digest = *self.manifest()?.file_digest();
        self.serve_chunks(attempt, number, digest, input, output, || ())
    }

    fn serve_chunks<I: Read, O: Write>(
        self,
        attempt: Attempt,
        number: u64,
        digest: Digest,
        input: &mut I,
        output: &mut O,
        conf_sent: impl FnOnce(),
    ) -> Result<(), StdioError> {
        let confirmed = self
            .transfer(attempt, |sender| {
                crate::chunk::serve_all(&mut *input, &mut *output, sender)
            })
            .map_err(StdioError::Source)?;
        confirmation::write(output, number, confirmed).map_err(StdioError::OutcomeUnknown)?;
        conf_sent();
        confirmation::read_completion(input, attempt, number, digest)
            .map_err(StdioError::OutcomeUnknown)
    }
}

#[cfg(test)]
mod tests;
