use super::{
    AgentDirectoryError, ChildKind, LockedReceiverParent, ProfileChain, child, open_ancestors,
    open_private_child,
};
use crate::{
    account_format::{Access, PushPrincipals},
    manifest::{Digest, Manifest, wire},
    push_binding::{self, Principals},
    recovery::{
        checkpoint::{
            batch::{Attempt, ReceiveError},
            confirmation,
            publication::StdioError,
        },
        reconcile::{Binding, Direction},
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
}

/// A new push that the agent did not complete.
#[derive(Debug)]
pub enum ReceivePushError {
    /// SRCE was unreadable or bound to other principals, or PRNT was not sent.
    /// Nothing changed.
    Binding(io::Error),
    /// Manifest 2 was unreadable or missed the expected hash. Nothing changed.
    Manifest(wire::ReadError),
    /// STRT 3 did not arrive. Nothing changed.
    Start(io::Error),
    /// Locking the parent or creating the stage or the journal failed after
    /// STRT 3. An existing final name or journal for this job is
    /// `AlreadyExists`. This can leave `.lucifer`, `lock` and private files.
    Create(io::Error),
    /// The transfer stopped after the stage was created.
    Receive(ReceiveError),
    /// CONF 4, publication or DONE 4 failed, as the inner error says.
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
        })
    }
}

impl PushDestination<'_> {
    /// Volume serial then file reference, big endian, for `Binding::parent`.
    pub fn parent_id(&self) -> &[u8; 16] {
        &self.id
    }

    fn anchor(&self) -> BorrowedHandle<'_> {
        self.ancestors
            .last()
            .map_or(self.agent, AsHandle::as_handle)
    }

    /// Supply the streams after request 1 accepted a new push with this
    /// expected hash. Answer SRCE with PRNT only for this account's
    /// principals and check manifest 2 against the expected hash. Wait for
    /// STRT 3 before locking the parent or creating anything. Then receive
    /// and commit with completion 4.
    pub fn receive_over_stdio(
        self,
        expected: Option<Digest>,
        attempt: Attempt,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), ReceivePushError> {
        let principals = Principals {
            initiator: &self.ids.initiator,
            agent: &self.ids.agent,
        };
        let source = push_binding::accept(attempt, principals, &self.id, input, output)
            .map_err(ReceivePushError::Binding)?;
        let canonical =
            wire::read(input, attempt, 2, expected.as_ref()).map_err(ReceivePushError::Manifest)?;
        let manifest = Manifest::parse(&canonical, expected.as_ref())
            .map_err(|error| ReceivePushError::Manifest(wire::ReadError::Manifest(error)))?;
        let request = Binding {
            job: attempt.job,
            initiator: principals.initiator,
            agent: principals.agent,
            direction: Direction::Push,
            source: &source,
            parent: &self.id,
            final_name: self.leaf,
            manifest_id: manifest.id(),
            expected,
            no_replace: true,
        };
        confirmation::read_start(input, attempt, 3, manifest.id())
            .map_err(ReceivePushError::Start)?;
        let held = LockedReceiverParent::open_or_create(self.anchor(), self.parent, self.account)
            .map_err(ReceivePushError::Create)?;
        held.create_receiver(&request, &canonical, attempt.nonce)
            .map_err(ReceivePushError::Create)?
            .receive_all(&manifest, &mut *input, &mut *output)
            .map_err(ReceivePushError::Receive)?
            .commit_over_stdio(&manifest, expected.as_ref(), 4, input, output)
            .map_err(ReceivePushError::Commit)
    }
}
