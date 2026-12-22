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
        checkpoint::confirmation::{self, QueryResult},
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

/// What a served pull has just sent. After either, the receiver may read
/// the whole file before it sends again.
#[cfg(any(windows, test))]
#[derive(Debug, PartialEq)]
pub(crate) enum Sent {
    /// The manifest, before the first request is read. The Windows receiver
    /// of a resumed pull rehashes its stage first.
    Manifest,
    /// CONF. The receiver reads the file back before it sends DONE.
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

    #[cfg(windows)]
    pub(crate) fn resume_over_child(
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

impl RootedSource<'_> {
    fn manifest(&self) -> Result<Manifest<'_>, StdioError> {
        Manifest::parse(self.canonical(), None)
            .map_err(|e| StdioError::Source(Error::Plan(plan::Error::Manifest(e))))
    }

    /// Send the manifest and start permission before serving push requests.
    /// The caller must authenticate the binding and sync the P-05 request,
    /// binding, manifest and start record before calling this method.
    pub fn serve_push_over_stdio<I: Read, O: Write>(
        self,
        attempt: Attempt,
        manifest_number: u64,
        start_number: u64,
        completion_number: u64,
        input: &mut I,
        output: &mut O,
    ) -> Result<(), StdioError> {
        let digest = self.announce(
            attempt,
            manifest_number,
            Some(start_number),
            completion_number,
            output,
        )?;
        self.serve_chunks(attempt, completion_number, digest, input, output, || ())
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
        let digest = self.announce(attempt, manifest_number, None, completion_number, output)?;
        self.serve_chunks(attempt, completion_number, digest, input, output, || ())
    }

    /// Serve a pull like [`Self::serve_pull_over_stdio`]. Call `sent` once
    /// the manifest is sent and once CONF is sent.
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
        let digest = self.announce(attempt, manifest_number, None, completion_number, output)?;
        sent(Sent::Manifest);
        self.serve_chunks(attempt, completion_number, digest, input, output, || {
            sent(Sent::Conf)
        })
    }

    /// Send the manifest and, for a push, the start permission. Return the
    /// planned file digest that DONE must carry.
    fn announce(
        &self,
        attempt: Attempt,
        manifest_number: u64,
        start_number: Option<u64>,
        completion_number: u64,
        output: &mut impl Write,
    ) -> Result<Digest, StdioError> {
        if manifest_number == completion_number
            || start_number == Some(manifest_number)
            || start_number == Some(completion_number)
        {
            return Err(StdioError::Source(Error::Io(
                io::ErrorKind::InvalidInput.into(),
            )));
        }
        let manifest = self.manifest()?;
        let transport = |e| StdioError::Source(Error::Send(crate::sender::Error::Transport(e)));
        crate::manifest::wire::write(output, attempt, manifest_number, &manifest)
            .map_err(transport)?;
        if let Some(number) = start_number {
            confirmation::write_start(output, attempt, number, manifest.id()).map_err(transport)?;
        }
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
