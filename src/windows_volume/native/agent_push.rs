use super::{
    AgentDirectoryError, ChildKind, LockedReceiverParent, ProfileChain, child, journal_io,
    open_ancestors, open_private_child, receiver, recheck_final,
};
use crate::{
    account_format::{Access, PushPrincipals},
    layout::Layout,
    manifest::{Digest, Manifest, wire},
    push_binding::{self, Principals},
    recovery::{
        RecoveryError,
        checkpoint::{
            batch::{Attempt, ReceiveError, RequestBudget},
            confirmation,
            publication::{self, Completion, ReconcileError, StdioError},
        },
        reconcile::{Action, Binding, Direction, Record},
    },
    windows_account::Account,
};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::windows::io::{AsHandle, BorrowedHandle},
};

/// The verified agent root of an account whose policy allows push, with the
/// principals read beside that policy.
pub struct PushRoot<'a> {
    agent: BorrowedHandle<'a>,
    account: &'a Account,
    root: File,
    ids: PushPrincipals,
}

/// A push destination beneath the agent root. Its private parent and every
/// directory above stay open without delete sharing.
pub struct PushDestination<'a> {
    agent: BorrowedHandle<'a>,
    account: &'a Account,
    ids: PushPrincipals,
    ancestors: Vec<File>,
    parent: &'a str,
    _held: File,
    id: [u8; 16],
    leaf: &'a str,
    budget: RequestBudget,
}

/// A new push that the agent did not complete.
#[derive(Debug)]
pub enum ReceivePushError {
    /// SRCE was unreadable or bound to other principals, or PRNT was not sent.
    /// Nothing changed.
    Binding(io::Error),
    /// Manifest 2 was unreadable or missed the expected hash. Nothing changed.
    Manifest(wire::ReadError),
    /// Locking the parent or checking the destination failed, so the job may
    /// not start. An existing final name or journal for this job is
    /// `AlreadyExists`. This can leave `.lucifer` and `lock`.
    Refused(io::Error),
    /// The answer to manifest 2 was not sent or STRT 3 did not arrive.
    /// This can leave `.lucifer` and `lock`.
    Start(io::Error),
    /// Creating the stage or the journal failed after STRT 3.
    /// This can leave private files.
    Create(io::Error),
    /// The transfer stopped after the stage was created.
    Receive(ReceiveError),
    /// CONF 4, publication or DONE 4 failed, as the inner error says.
    Commit(StdioError),
}

/// A push result query that the agent did not answer, or a staged push that
/// it did not finish after the query.
#[derive(Debug)]
pub enum QueryPushError {
    /// As [`ReceivePushError::Binding`].
    Binding(io::Error),
    /// As [`ReceivePushError::Manifest`].
    Manifest(wire::ReadError),
    /// The parent lock, the journal and the final file proved neither a
    /// receipt nor staging. A missing `.lucifer` or journal is
    /// `Unknown(NotFound)`. Nothing was created, renamed or appended.
    Query(publication::Error),
    /// Result 3 or STAG 4 was not sent, or the input after STAG 3 was not
    /// STRT 4.
    Exchange(io::Error),
    /// STRT 4 arrived, but the parent could not be locked again or the stage
    /// could not be reopened.
    Resume(RecoveryError),
    /// The resumed transfer stopped after STAG 4.
    Receive(ReceiveError),
    /// CONF 5, publication or DONE 5 failed, as the inner error says.
    Commit(StdioError),
}

impl ProfileChain {
    /// Return the verified root for accepting a push, or `None` for a valid
    /// read-only policy. Keep the chain open while receiving.
    pub fn open_push_root<'a>(
        &'a self,
        account: &'a Account,
    ) -> Result<Option<PushRoot<'a>>, AgentDirectoryError> {
        let (config, root) = Self::inspect_directory(self.agent_directory(), account)?;
        Ok(match config.access {
            Access::Read => None,
            Access::Create | Access::ReadCreate => Some(PushRoot {
                agent: self.agent_directory(),
                account,
                root,
                ids: config.ids,
            }),
        })
    }
}

impl<'a> PushRoot<'a> {
    /// Supply a validated remote name. Hold its private parent and every
    /// directory above, and read the identity of the parent. This creates,
    /// locks and reserves nothing. A missing directory is `NotFound`.
    pub fn destination(self, name: &'a str) -> io::Result<PushDestination<'a>> {
        if !crate::windows_path::wire(name) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let Self {
            agent,
            account,
            root,
            ids,
        } = self;
        let mut parts = name.split('/');
        let leaf = parts.next_back().ok_or(io::ErrorKind::InvalidInput)?;
        let (ancestors, parent) = match parts.next_back() {
            Some(parent) => {
                let below = open_ancestors(root.as_handle(), parts)?;
                let mut ancestors = vec![root];
                ancestors.extend(below);
                (ancestors, parent)
            }
            None => (Vec::new(), "root"),
        };
        let anchor = ancestors.last().map_or(agent, AsHandle::as_handle);
        let held = open_private_child(anchor, parent, ChildKind::Directory, account)?;
        let id = child::ntfs_identity(&held)?;
        Ok(PushDestination {
            agent,
            account,
            ids,
            ancestors,
            parent,
            _held: held,
            id,
            leaf,
            budget: RequestBudget::default(),
        })
    }
}

impl PushDestination<'_> {
    /// Share the batch's eight outstanding request slots with other receivers in this process.
    pub fn with_request_budget(mut self, budget: RequestBudget) -> Self {
        self.budget = budget;
        self
    }

    /// Volume serial then file reference, big endian, for `Binding::parent`.
    pub fn parent_id(&self) -> &[u8; 16] {
        &self.id
    }

    fn anchor(&self) -> BorrowedHandle<'_> {
        self.ancestors
            .last()
            .map_or(self.agent, AsHandle::as_handle)
    }

    fn principals(&self) -> Principals<'_> {
        Principals {
            initiator: &self.ids.initiator,
            agent: &self.ids.agent,
        }
    }

    fn binding<'a>(
        &'a self,
        attempt: Attempt,
        source: &'a [u8; 32],
        manifest: &Manifest<'_>,
        expected: Option<Digest>,
    ) -> Binding<'a> {
        Binding {
            job: attempt.job,
            initiator: &self.ids.initiator,
            agent: &self.ids.agent,
            direction: Direction::Push,
            source,
            parent: &self.id,
            final_name: self.leaf,
            manifest_id: manifest.id(),
            expected,
            no_replace: true,
        }
    }

    /// Supply the streams after request 1 accepted a new push with this
    /// expected hash. Answer SRCE with PRNT only for this account's
    /// principals and check manifest 2 against the expected hash. Lock the
    /// parent and check the destination, then answer manifest 2 before the
    /// sender may sync its start record. Wait for STRT 3 under that lock
    /// before creating the stage. Then receive and commit with completion 4.
    pub fn receive_over_stdio(
        self,
        expected: Option<Digest>,
        attempt: Attempt,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), ReceivePushError> {
        let source = push_binding::accept(attempt, self.principals(), &self.id, input, output)
            .map_err(ReceivePushError::Binding)?;
        let canonical =
            wire::read(input, attempt, 2, expected.as_ref()).map_err(ReceivePushError::Manifest)?;
        let manifest = Manifest::parse(&canonical, expected.as_ref())
            .map_err(|error| ReceivePushError::Manifest(wire::ReadError::Manifest(error)))?;
        let request = self.binding(attempt, &source, &manifest, expected);
        let mut refuse = |error: io::Error| {
            // The refusal stands even if the sender cannot read it.
            let _ = confirmation::write_refusal(output, attempt, 2, manifest.id(), error.kind());
            ReceivePushError::Refused(error)
        };
        let held = LockedReceiverParent::open_or_create(self.anchor(), self.parent, self.account)
            .map_err(&mut refuse)?;
        let admitted = held.admit(&request, &canonical).map_err(&mut refuse)?;
        confirmation::write_held(output, attempt, 2, manifest.id())
            .and_then(|()| confirmation::read_start(input, attempt, 3, manifest.id()))
            .map_err(ReceivePushError::Start)?;
        admitted
            .create_receiver(attempt.nonce, self.budget.clone())
            .map_err(ReceivePushError::Create)?
            .receive_all(&manifest, &mut *input, &mut *output)
            .map_err(ReceivePushError::Receive)?
            .commit_over_stdio(&manifest, expected.as_ref(), 4, input, output)
            .map_err(ReceivePushError::Commit)
    }

    /// Supply the streams after request 1 accepted a result query for a
    /// started push with this expected hash and a fresh attempt. Answer SRCE
    /// and check manifest 2 as [`Self::receive_over_stdio`] does. Check the
    /// journal and the final file under the parent lock and release it. Then
    /// send DONE 3 for a verified receipt or STAG 3 when the bound journal
    /// records staging only. EOF ends the query. STRT 4 locks the parent
    /// again and reopens the stage before STAG 4, then receives and commits
    /// with completion 5.
    pub fn answer_query_over_stdio(
        self,
        expected: Option<Digest>,
        attempt: Attempt,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), QueryPushError> {
        self.answer_query_then(expected, attempt, input, output, |_| ())
    }

    /// Answer a query like [`Self::answer_query_over_stdio`]. Call `staged`
    /// with the layout of the file once STAG 4 is sent.
    pub(crate) fn answer_query_then(
        self,
        expected: Option<Digest>,
        attempt: Attempt,
        input: &mut impl Read,
        output: &mut impl Write,
        staged: impl FnOnce(Layout),
    ) -> Result<(), QueryPushError> {
        use QueryPushError::{Exchange, Query, Resume};

        let source = push_binding::accept(attempt, self.principals(), &self.id, input, output)
            .map_err(QueryPushError::Binding)?;
        let canonical =
            wire::read(input, attempt, 2, expected.as_ref()).map_err(QueryPushError::Manifest)?;
        let manifest = Manifest::parse(&canonical, expected.as_ref())
            .map_err(|error| QueryPushError::Manifest(wire::ReadError::Manifest(error)))?;
        let request = self.binding(attempt, &source, &manifest, expected);
        let lock = || LockedReceiverParent::open(self.anchor(), self.parent, self.account);
        let confirmed = lock()
            .map_err(|error| Query(publication::Error::Unknown(error)))?
            .confirm_push(&request, attempt.nonce)
            .map_err(Query)?;
        if let Some(receipt) = confirmed {
            return receipt.write(output, 3).map_err(Exchange);
        }
        confirmation::write_staging(output, attempt, 3, &manifest).map_err(Exchange)?;
        if !confirmation::read_start_or_eof(input, attempt, 4, manifest.id()).map_err(Exchange)? {
            return Ok(());
        }
        let held = lock().map_err(|error| Resume(error.into()))?;
        let receiver = held
            .resume_with_request_budget(&request, attempt.nonce, self.budget.clone())
            .map_err(Resume)?;
        confirmation::write_staging(output, attempt, 4, &manifest).map_err(Exchange)?;
        staged(manifest.layout());
        receiver
            .receive_all(&manifest, &mut *input, &mut *output)
            .map_err(QueryPushError::Receive)?
            .commit_over_stdio(&manifest, expected.as_ref(), 5, input, output)
            .map_err(QueryPushError::Commit)
    }
}

impl LockedReceiverParent<'_> {
    /// Decide the answer to a result query for a started push under this
    /// lock. `None` means the unexpired journal bound to the request records
    /// staging only. A receipt returns a completion for the fresh nonce
    /// after the final file verifies and the journal syncs. An intent and an
    /// expired or future journal are `Unknown`. A journal bound to another
    /// request is `Conflict`. This never creates, renames or appends.
    pub fn confirm_push(
        &self,
        request: &Binding<'_>,
        nonce: u128,
    ) -> Result<Option<Completion>, publication::Error> {
        use publication::Error::{Conflict, PublishedUncertain, Unknown, Verification};
        use receiver::Publication;

        let unproven = || Unknown(io::ErrorKind::InvalidData.into());
        if request.direction != Direction::Push {
            return Err(Unknown(io::ErrorKind::InvalidInput.into()));
        }
        self.recheck().map_err(Unknown)?;
        let name = format!("job-{:032x}", request.job);
        let journal = child::open_journal(self.metadata(), &name, self.account).map_err(Unknown)?;
        let bytes = journal_io::read_journal(&journal).map_err(Unknown)?;
        recheck_final(self.metadata(), &name, &journal, self.account).map_err(Unknown)?;
        if !journal_io::current_journal(&journal).map_err(Unknown)? {
            return Err(unproven());
        }
        let (header, replay) = self
            .replay_bound(&bytes, request)
            .map_err(|error| match error {
                RecoveryError::Binding(_) => Conflict(io::ErrorKind::AlreadyExists.into()),
                RecoveryError::Io(error) => Unknown(error),
            })?;
        match replay.publication {
            Publication::Staging => return Ok(None),
            Publication::Intent => return Err(unproven()),
            Publication::Receipt => {}
        }
        let mut file = child::inspect_final(self.parent(), request.final_name, self.account)
            .map_err(Unknown)?;
        let stage = child::inspect_stage(self.parent(), header.name, self.account)
            .map_err(Unknown)?
            .as_ref()
            .map(child::ntfs_identity)
            .transpose()
            .map_err(Unknown)?;
        let published = file
            .as_mut()
            .map(|file| child::ntfs_identity(file).map(|id| (id, file)))
            .transpose()
            .map_err(Unknown)?;
        let receipt = Completion::reconcile(
            Record::Receipt(
                header.identity,
                *header.manifest.file_digest(),
                &header.binding,
            ),
            stage,
            published,
            &header.manifest,
            request,
            nonce,
        )
        .map_err(|error| match error {
            ReconcileError::Action(Action::Conflict) => {
                Conflict(io::ErrorKind::AlreadyExists.into())
            }
            ReconcileError::Action(_) => unproven(),
            ReconcileError::Verification(error) => Verification(error),
        })?;
        let file = file.ok_or_else(unproven)?;
        let recheck = || {
            recheck_final(self.metadata(), &name, &journal, self.account)?;
            if !self.check_published(&header, &file)? {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            Ok(())
        };
        recheck().map_err(PublishedUncertain)?;
        journal.sync_all().map_err(PublishedUncertain)?;
        recheck()
            .map_err(PublishedUncertain)
            .map(|()| Some(receipt))
    }
}
