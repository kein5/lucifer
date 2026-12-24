//! SSH stdio negotiation. Every frame is a u32 BE body length (at most 65536) and a body.
//! Hello is `XFER`, one version byte and one feature byte. A copy request starts with
//! a persistent 16-byte job ID and fresh 16-byte attempt nonce, followed by the u64 BE
//! request number, an operation byte and a UTF-8 name. The reply echoes the first 40 bytes
//! and adds a status byte.
//!
//! The agent echoes an exact feature byte 0x03 (base plus pull). It then accepts an authorized
//! pull with status 0 and serves manifest 2 and completion 3 on the same streams.
//! Feature 0x05 accepts a new push after account authorization and principal lookup.
//! With the same checks it accepts a result query (operation 3) for a started push.
//! Push features carry version 2, in which the agent answers manifest 2 of a new push
//! before the initiator may start the job. Version 1 did not. Every other hello is version 1.
//! Feature 0x25 requires a 32-byte BLAKE3 digest between the operation and name
//! for both push and result query.
//! Other operations and base-only requests get status 8. An absent account,
//! unsafe root or missing destination parent has a bound refusal before close.
//! Import (0x09) returns an access byte followed by the two 16-byte IDs.
//! Inspect (0x41) sends a 16-byte nonce, direction, both principal IDs,
//! push size if applicable and name. Replies echo the nonce and direction,
//! then carry a status and, on success, the source size as a u64 BE.
//! Configured CLI transfers wrap the copy exchange in the progress record layer.

use crate::account_format::PushPrincipals;
use crate::job_format::Retry;
use crate::manifest::Digest;
use crate::recovery::checkpoint::batch::Attempt;
use crate::recovery::reconcile::Direction;
#[cfg(target_os = "linux")]
use crate::{
    agent::{AgentRoot, PrepareError, open_account_directory},
    sender::linux::rooted::StdioError,
};
use std::io::{self, ErrorKind, Read, Write};

#[cfg(any(windows, test))]
mod deadline;
pub mod inspect;
#[cfg(target_os = "linux")]
mod linux;
pub mod progress;
#[cfg(windows)]
mod windows;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use linux::serve_from;
#[cfg(target_os = "linux")]
pub use linux::{AgentError, fetch, serve};
#[cfg(target_os = "linux")]
use linux::{serve_hello, serve_request};
#[cfg(windows)]
pub use windows::{AgentError, serve};
#[cfg(all(test, windows))]
pub(crate) use windows::{
    serve_from, serve_like_cli, serve_with_short_stage, serve_with_short_transfer,
};
const IMPORT: &[u8; 6] = b"XFER\x01\x09";
const HELLO: &[u8; 6] = b"XFER\x01\x01";
const PULL_HELLO: &[u8; 6] = b"XFER\x01\x03";
const PUSH_HELLO: &[u8; 6] = b"XFER\x02\x05";
const HASH_PUSH_HELLO: &[u8; 6] = b"XFER\x02\x25";
const MAX_FRAME: usize = 65536;
const IDENTITY: usize = 40;
pub const MAX_NAME: usize = MAX_FRAME - IDENTITY - 1;
pub const MAX_HASH_NAME: usize = MAX_NAME - size_of::<Digest>();
const REQUEST_NUMBER: u64 = 1;
const PUSH: u8 = 1;
const PULL: u8 = 2;
const QUERY_PUSH: u8 = 3;
const ACCEPTED: u8 = 0;
const UNSUPPORTED: u8 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Push,
    Pull,
    QueryPush,
}

/// A successful base exchange confirms that the agent returned status 8 (unsupported).
pub fn initiate(
    mut input: impl Read,
    mut output: impl Write,
    attempt: Attempt,
    operation: Operation,
    name: &str,
) -> io::Result<()> {
    let request = CopyRequest {
        attempt,
        operation,
        name,
        expected: None,
    };
    negotiate(&mut input, &mut output, HELLO, request, UNSUPPORTED)
}

/// Use a fresh attempt for a new pull or a pull cleared to resume by recovery.
/// After acceptance, use the same streams, remote source and attempt to receive the file.
#[cfg_attr(
    target_os = "linux",
    doc = "Use [`crate::initiator::AuthenticatedPull::receive_over_stdio`] or [`crate::initiator::ResumedPull::receive_over_stdio`]."
)]
pub fn initiate_pull(
    input: &mut impl Read,
    output: &mut impl Write,
    attempt: Attempt,
    name: &str,
) -> io::Result<()> {
    let request = CopyRequest {
        attempt,
        operation: Operation::Pull,
        name,
        expected: None,
    };
    negotiate(input, output, PULL_HELLO, request, ACCEPTED)
}

/// Negotiate request 1 for a locked push job over authenticated SSH.
/// Use the route from [`crate::job_format::JobState::retry`] and the same
/// attempt and streams for the subsequent push binding exchange.
pub fn initiate_push(
    input: &mut impl Read,
    output: &mut impl Write,
    attempt: Attempt,
    retry: Retry,
    name: &str,
    expected: Option<Digest>,
) -> io::Result<()> {
    let request = CopyRequest {
        attempt,
        operation: match retry {
            Retry::Transfer => Operation::Push,
            Retry::Query => Operation::QueryPush,
        },
        name,
        expected,
    };
    let hello = if expected.is_some() {
        HASH_PUSH_HELLO
    } else {
        PUSH_HELLO
    };
    negotiate(input, output, hello, request, ACCEPTED)
}

pub(crate) fn import_hello(input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
    write_frame(output, IMPORT)?;
    check_hello(&read_frame(input)?, IMPORT)
}

pub(crate) fn import_response(
    input: &mut impl Read,
) -> io::Result<(crate::account_format::Access, PushPrincipals)> {
    use crate::account_format::Access;
    let frame = read_frame(input)?;
    let Some((&mode, raw)) = frame.split_first() else {
        return Err(invalid("empty configuration"));
    };
    let access = match mode {
        1 => Access::Read,
        2 => Access::Create,
        3 => Access::ReadCreate,
        _ => return Err(invalid("invalid access")),
    };
    Ok((access, PushPrincipals::decode(raw)?))
}

fn answer_import(
    output: &mut impl Write,
    configuration: impl FnOnce() -> io::Result<(crate::account_format::Access, PushPrincipals)>,
) -> io::Result<()> {
    use crate::account_format::Access;
    write_frame(output, IMPORT)?;
    let (access, ids) = configuration()?;
    let mut frame = vec![match access {
        Access::Read => 1,
        Access::Create => 2,
        Access::ReadCreate => 3,
    }];
    frame.extend(ids.initiator);
    frame.extend(ids.agent);
    write_frame(output, &frame)
}

const NO_ACCOUNT: u8 = 10;
const INVALID_ROOT: u8 = 11;
const NO_PARENT: u8 = 12;
const REFUSALS: [(u8, &str); 3] = [
    (
        NO_ACCOUNT,
        "remote .xfer-agent missing: ask the account owner to run xfer setup",
    ),
    (
        INVALID_ROOT,
        "remote .xfer-agent/root must belong to the SSH user. \
         On Linux, use mode 0700. On Windows, use a protected DACL with one \
         non-inheriting entry granting the SSH user full control.",
    ),
    (
        NO_PARENT,
        "remote destination parent missing: create it first with mode 0700",
    ),
];

#[derive(Debug)]
struct Refusal(&'static str);
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Refusal {}

pub fn refusal(error: &io::Error) -> Option<&'static str> {
    Some(error.get_ref()?.downcast_ref::<Refusal>()?.0)
}

fn negotiate(
    input: &mut impl Read,
    output: &mut impl Write,
    hello: &[u8; 6],
    request: CopyRequest,
    status: u8,
) -> io::Result<()> {
    let limit = if request.expected.is_some() {
        MAX_HASH_NAME
    } else {
        MAX_NAME
    };
    if request.name.len() > limit || !crate::valid_name(request.name) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid remote name",
        ));
    }
    write_frame(output, hello)?;
    check_hello(&read_frame(input)?, hello)?;
    write_frame(output, &request.encode())?;
    let response = read_frame(input)?;
    if status == ACCEPTED {
        for (code, reason) in REFUSALS {
            if response == reply(request.attempt, code) {
                return Err(io::Error::other(Refusal(reason)));
            }
        }
    }
    if response == reply(request.attempt, status) {
        Ok(())
    } else {
        Err(invalid("unexpected reply"))
    }
}

struct CopyRequest<'a> {
    attempt: Attempt,
    operation: Operation,
    name: &'a str,
    expected: Option<Digest>,
}

impl<'a> CopyRequest<'a> {
    fn encode(&self) -> Vec<u8> {
        let mut body = identity(self.attempt);
        body.push(match self.operation {
            Operation::Push => PUSH,
            Operation::Pull => PULL,
            Operation::QueryPush => QUERY_PUSH,
        });
        if let Some(expected) = self.expected {
            body.extend(expected);
        }
        body.extend(self.name.as_bytes());
        body
    }

    fn decode(body: &'a [u8], hello: &[u8; 6]) -> Option<Self> {
        let (job, body) = body.split_first_chunk()?;
        let (nonce, body) = body.split_first_chunk()?;
        let (number, body) = body.split_first_chunk()?;
        if u64::from_be_bytes(*number) != REQUEST_NUMBER {
            return None;
        }
        let (operation, name) = body.split_first()?;
        let operation = match *operation {
            PUSH => Operation::Push,
            PULL => Operation::Pull,
            QUERY_PUSH => Operation::QueryPush,
            _ => return None,
        };
        let (expected, name) = if hello == HASH_PUSH_HELLO {
            let (digest, name) = name.split_first_chunk()?;
            (Some(*digest), name)
        } else {
            (None, name)
        };
        let name = std::str::from_utf8(name)
            .ok()
            .filter(|name| crate::valid_name(name))?;
        Some(Self {
            attempt: Attempt {
                job: u128::from_be_bytes(*job),
                nonce: u128::from_be_bytes(*nonce),
            },
            operation,
            name,
            expected,
        })
    }
}

fn negotiate_request<'a>(
    body: &'a [u8],
    feature: &[u8; 6],
    output: &mut impl Write,
) -> io::Result<Option<(CopyRequest<'a>, Direction)>> {
    let request = CopyRequest::decode(body, feature).ok_or_else(|| invalid("malformed request"))?;
    let direction = match (feature, request.operation) {
        (PULL_HELLO, Operation::Pull) => Direction::Pull,
        (PUSH_HELLO | HASH_PUSH_HELLO, Operation::Push | Operation::QueryPush) => Direction::Push,
        _ => {
            write_frame(output, &reply(request.attempt, UNSUPPORTED))?;
            return Ok(None);
        }
    };
    Ok(Some((request, direction)))
}

fn identity(attempt: Attempt) -> Vec<u8> {
    let mut identity = attempt.job.to_be_bytes().to_vec();
    identity.extend(attempt.nonce.to_be_bytes());
    identity.extend(REQUEST_NUMBER.to_be_bytes());
    identity
}

fn reply(attempt: Attempt, status: u8) -> Vec<u8> {
    let mut reply = identity(attempt);
    reply.push(status);
    reply
}

#[derive(Debug)]
struct UnsupportedHello;

impl std::fmt::Display for UnsupportedHello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unsupported version or features")
    }
}

impl std::error::Error for UnsupportedHello {}

pub fn is_unsupported_hello(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<UnsupportedHello>())
}

fn check_hello(body: &[u8], expected: &[u8]) -> io::Result<()> {
    match body {
        _ if body == expected => Ok(()),
        [b'X', b'F', b'E', b'R', _, _] => {
            Err(io::Error::new(ErrorKind::Unsupported, UnsupportedHello))
        }
        _ => Err(invalid("malformed hello")),
    }
}

fn read_frame(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_FRAME {
        return Err(invalid("oversized frame"));
    }
    let mut body = vec![0; length];
    input.read_exact(&mut body)?;
    Ok(body)
}

fn write_frame(output: &mut impl Write, body: &[u8]) -> io::Result<()> {
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(ErrorKind::InvalidInput, "oversized frame"));
    }
    output.write_all(&(body.len() as u32).to_be_bytes())?;
    output.write_all(body)?;
    output.flush()
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod import_tests {
    use super::*;
    use crate::account_format::{Access, PushPrincipals};

    fn response(body: &[u8]) -> io::Result<(Access, PushPrincipals)> {
        let mut frame = Vec::new();
        write_frame(&mut frame, body)?;
        import_response(&mut frame.as_slice())
    }

    #[test]
    fn import_response_rejects_malformed_configuration() {
        let ids = [[1; 16], [2; 16]].concat();
        for body in [
            vec![],
            [&[0][..], &ids].concat(),
            [&[4][..], &ids].concat(),
            [&[1][..], &ids[..16]].concat(),
            [&[1][..], &ids, &[0]].concat(),
            [&[1][..], &[0; 16], &[2; 16]].concat(),
            [&[1][..], &[1; 16], &[1; 16]].concat(),
        ] {
            let Err(error) = response(&body) else {
                panic!("accepted {body:?}");
            };
            assert_eq!(error.kind(), ErrorKind::InvalidData, "{body:?}");
        }
        let (access, ids) = response(&[&[3][..], &ids].concat()).unwrap();
        assert_eq!(access, Access::ReadCreate);
        assert_eq!((ids.initiator, ids.agent), ([1; 16], [2; 16]));
    }

    #[test]
    fn import_distinguishes_an_incompatible_peer_from_unsupported_configuration() {
        let mut peer = Vec::new();
        write_frame(&mut peer, HELLO).unwrap();
        let mismatch = import_hello(&mut peer.as_slice(), &mut io::sink()).unwrap_err();
        let configuration = answer_import(&mut io::sink(), || {
            Err(io::Error::new(ErrorKind::Unsupported, mismatch.to_string()))
        })
        .unwrap_err();

        assert_eq!(mismatch.kind(), ErrorKind::Unsupported);
        assert!(is_unsupported_hello(&mismatch));
        assert!(!is_unsupported_hello(&configuration));
    }

    #[test]
    fn import_answer_sends_only_the_hello_when_configuration_fails() {
        let mut output = Vec::new();
        let ids = PushPrincipals {
            initiator: [1; 16],
            agent: [2; 16],
        };
        answer_import(&mut output, || Ok((Access::Create, ids))).unwrap();
        let mut expected = b"\0\0\0\x06XFER\x01\x09\0\0\0\x21\x02".to_vec();
        expected.extend([[1; 16], [2; 16]].concat());
        assert_eq!(output, expected);

        output.clear();
        let error = answer_import(&mut output, || Err(ErrorKind::NotFound.into())).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
        assert_eq!(output, b"\0\0\0\x06XFER\x01\x09");
    }
}

#[cfg(test)]
mod pull_tests {
    use super::*;

    pub(super) const ATTEMPT: Attempt = Attempt { job: 7, nonce: 9 };

    pub(super) fn pull_from(hello: &[u8], status: &[u8]) -> io::Result<Vec<u8>> {
        let mut agent = Vec::new();
        write_frame(&mut agent, hello)?;
        write_frame(&mut agent, status)?;
        let mut sent = Vec::new();
        initiate_pull(&mut agent.as_slice(), &mut sent, ATTEMPT, "data").map(|()| sent)
    }

    #[test]
    fn invalid_root_refusal_explains_permissions_for_both_hosts() {
        let error = pull_from(PULL_HELLO, &reply(ATTEMPT, 11)).unwrap_err();
        let message = refusal(&error).unwrap();
        assert!(message.contains("SSH user"));
        assert!(message.contains("Linux") && message.contains("mode 0700"));
        assert!(message.contains("Windows") && message.contains("protected DACL"));
        assert!(message.contains("non-inheriting") && message.contains("full control"));
    }

    #[test]
    fn invalid_remote_names_fail_before_the_first_byte() {
        for name in ["../file", &"x".repeat(MAX_NAME + 1)] {
            let mut sent = Vec::new();
            let error = initiate_pull(&mut io::empty(), &mut sent, ATTEMPT, name).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert!(sent.is_empty());
            let error =
                initiate(io::empty(), &mut sent, ATTEMPT, Operation::Push, name).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert!(sent.is_empty());
        }
    }

    #[test]
    fn pull_initiation_refuses_an_agent_without_exactly_the_pull_feature() {
        for hello in [HELLO, b"XFER\x01\x07", b"XFER\x02\x03"] {
            let mut agent = Vec::new();
            write_frame(&mut agent, hello).unwrap();
            let mut sent = Vec::new();
            let error =
                initiate_pull(&mut agent.as_slice(), &mut sent, ATTEMPT, "data").unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            let mut frames = sent.as_slice();
            assert_eq!(read_frame(&mut frames).unwrap(), PULL_HELLO);
            assert!(frames.is_empty());
        }
    }

    #[test]
    fn pull_initiation_accepts_only_status_0_for_request_1_of_its_attempt() -> io::Result<()> {
        let mut later = reply(ATTEMPT, ACCEPTED);
        later[32..40].copy_from_slice(&2u64.to_be_bytes());
        let mut trailing = reply(ATTEMPT, ACCEPTED);
        trailing.push(0);
        for wrong in [
            reply(ATTEMPT, UNSUPPORTED),
            reply(Attempt { job: 7, nonce: 10 }, ACCEPTED),
            reply(Attempt { job: 8, nonce: 9 }, ACCEPTED),
            later,
            trailing,
            identity(ATTEMPT),
        ] {
            let error = pull_from(PULL_HELLO, &wrong).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
        }
        let sent = pull_from(PULL_HELLO, &reply(ATTEMPT, ACCEPTED))?;
        let mut frames = sent.as_slice();
        assert_eq!(read_frame(&mut frames)?, PULL_HELLO);
        let request = read_frame(&mut frames)?;
        let request = CopyRequest::decode(&request, PULL_HELLO).unwrap();
        assert!(request.attempt == ATTEMPT);
        assert!(request.operation == Operation::Pull);
        assert_eq!(request.name, "data");
        assert!(frames.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod inspect_tests {
    use super::*;
    use crate::layout::Layout;
    use inspect::{MAX_PULL_NAME, MAX_PUSH_NAME, Remote, request};

    pub(super) const IDS: PushPrincipals = PushPrincipals {
        initiator: [1; 16],
        agent: [2; 16],
    };

    #[test]
    fn inspection_rejects_oversized_names_and_incompatible_peers() -> io::Result<()> {
        for (remote, limit) in [
            (Remote::Pull, MAX_PULL_NAME),
            (Remote::Push(Layout::new(0).unwrap()), MAX_PUSH_NAME),
        ] {
            let mut output = Vec::new();
            let name = "a".repeat(limit + 1);
            let error = request(&mut io::empty(), &mut output, &IDS, remote, &name).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert!(output.is_empty());
        }
        let mut legacy = Vec::new();
        write_frame(&mut legacy, HELLO)?;
        let mut sent = Vec::new();
        let push = Remote::Push(Layout::new(5).unwrap());
        let error = request(&mut legacy.as_slice(), &mut sent, &IDS, push, "new").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        let mut frames = sent.as_slice();
        assert_eq!(read_frame(&mut frames)?, b"XFER\x01\x41");
        assert!(frames.is_empty());
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    mod inspection;
    use super::pull_tests::{ATTEMPT, pull_from};
    use super::*;
    use crate::{
        initiator::{AuthenticatedPull, PendingJob},
        recovery::checkpoint::publication::linux::RootedDestination,
    };
    use std::{
        fs::{self, File},
        os::unix::{fs::DirBuilderExt, net::UnixStream},
        path::PathBuf,
        time::Duration,
    };

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn private_dir_in_cwd(label: &str) -> io::Result<Dir> {
        let dir = PathBuf::from(format!("./lucifer-control-{label}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Dir(dir))
    }

    fn private_root(dir: &Dir, payload: &[u8]) -> io::Result<File> {
        let root = dir.0.join("root");
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        fs::write(root.join("data"), payload)?;
        let account = File::open(&dir.0)?;
        crate::linux::create_private(&account, c"access")?.write_all(b"read\n")?;
        Ok(account)
    }

    fn request(hello: &[u8], operation: Operation, name: &str) -> Vec<u8> {
        let mut input = Vec::new();
        write_frame(&mut input, hello).unwrap();
        let request = CopyRequest {
            attempt: ATTEMPT,
            operation,
            name,
            expected: (hello == HASH_PUSH_HELLO).then_some([7; 32]),
        };
        write_frame(&mut input, &request.encode()).unwrap();
        input
    }

    #[test]
    fn setup_exports_only_valid_configuration_and_diagnostics_bind_the_attempt() -> io::Result<()> {
        let dir = private_dir_in_cwd("import")?;
        let account = private_root(&dir, b"data")?;
        let mut input = Vec::new();
        write_frame(&mut input, IMPORT)?;
        let mut output = Vec::new();
        assert!(serve_from(input.as_slice(), &mut output, || account.try_clone()).is_err());
        assert_eq!(output, input);
        crate::linux::create_private(&account, c"principals")?
            .write_all(&[[1; 16], [2; 16]].concat())?;
        output.clear();
        serve_from(input.as_slice(), &mut output, || account.try_clone()).unwrap();
        let config = fetch(&mut output.as_slice(), &mut io::sink())?;
        assert_eq!(config.access, crate::agent::Access::Read);
        assert_eq!(config.ids.agent, [2; 16]);
        for (status, message) in REFUSALS {
            let e = pull_from(PULL_HELLO, &reply(ATTEMPT, status)).unwrap_err();
            assert_eq!(refusal(&e), Some(message));
            let stale = Attempt {
                nonce: 99,
                ..ATTEMPT
            };
            let e = pull_from(PULL_HELLO, &reply(stale, status)).unwrap_err();
            assert_eq!(refusal(&e), None);
        }
        Ok(())
    }

    #[test]
    fn pull_feature_serves_an_authorized_pull_on_the_request_streams() -> Result<(), AgentError> {
        let dir = private_dir_in_cwd("pull")?;
        let payload: Vec<u8> = (0..=u8::MAX).cycle().take(70_000).collect();
        let root = private_root(&dir, &payload)?;
        let inbox = dir.0.join("inbox");
        fs::DirBuilder::new().mode(0o700).create(&inbox)?;
        let destination = inbox.join("copy");
        let account = move || Ok(root);
        let (agent, peer) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(10));
        agent.set_read_timeout(timeout)?;
        peer.set_read_timeout(timeout)?;
        let index = File::open(&dir.0)?;
        let pending =
            PendingJob::open_copy(&index, Direction::Pull, &destination, "server", "data")?;
        let attempt = pending.new_attempt()?;
        let served = std::thread::spawn(move || serve_from(&agent, &agent, account));
        initiate_pull(&mut &peer, &mut &peer, attempt, "data")?;
        let outcome = AuthenticatedPull {
            initiator: b"client",
            agent: b"server",
            source: b"data",
            expected: None,
        }
        .receive_over_stdio(
            pending,
            attempt,
            RootedDestination::open_local(&destination)?,
            &mut &peer,
            &mut &peer,
        )
        .unwrap();
        outcome.transfer.unwrap();
        assert!(outcome.pending.has_started());
        served.join().unwrap()?;
        assert_eq!(fs::read(&destination)?, payload);
        Ok(())
    }

    #[test]
    fn pull_feature_never_accepts_a_denied_or_missing_source() -> io::Result<()> {
        let dir = private_dir_in_cwd("refused")?;
        let root = private_root(&dir, b"abc")?;
        for (access, name) in [("create", "data"), ("read", "missing")] {
            fs::write(dir.0.join("access"), format!("{access}\n"))?;
            let input = request(PULL_HELLO, Operation::Pull, name);
            let mut output = Vec::new();
            let result = serve_from(input.as_slice(), &mut output, || root.try_clone());
            assert!(matches!(result, Err(AgentError::Prepare(_))));
            let mut frames = output.as_slice();
            assert_eq!(read_frame(&mut frames)?, PULL_HELLO);
            assert!(frames.is_empty());
        }
        Ok(())
    }

    #[test]
    fn push_requires_create_access_and_private_principals_before_acceptance() -> io::Result<()> {
        let dir = private_dir_in_cwd("push-refused")?;
        let account = private_root(&dir, b"abc")?;
        let input = request(PUSH_HELLO, Operation::Push, "copy");
        for access in ["read", "create"] {
            fs::write(dir.0.join("access"), format!("{access}\n"))?;
            let mut output = Vec::new();
            let result = serve_from(input.as_slice(), &mut output, || account.try_clone());
            match access {
                "read" => assert!(matches!(
                    result,
                    Err(AgentError::Prepare(PrepareError::Denied))
                )),
                _ => assert!(matches!(
                    result,
                    Err(AgentError::Prepare(PrepareError::Io(_)))
                )),
            }
            let mut frames = output.as_slice();
            assert_eq!(read_frame(&mut frames)?, PUSH_HELLO);
            assert!(frames.is_empty());
        }
        Ok(())
    }

    #[test]
    fn missing_completion_after_confirmation_leaves_the_outcome_unknown() -> io::Result<()> {
        let dir = private_dir_in_cwd("lost")?;
        let root = private_root(&dir, b"")?;
        let mut input = request(PULL_HELLO, Operation::Pull, "data");
        crate::chunk::finish(&mut input, ATTEMPT, 0)?;
        let result = serve_from(input.as_slice(), io::sink(), || Ok(root));
        assert!(matches!(
            result,
            Err(AgentError::Transfer(StdioError::OutcomeUnknown(_)))
        ));
        Ok(())
    }

    fn exchange<T: Send>(
        account: &File,
        client: impl FnOnce(&UnixStream) -> T + Send,
    ) -> io::Result<(Result<(), AgentError>, T)> {
        let (agent, peer) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(10));
        agent.set_read_timeout(timeout)?;
        peer.set_read_timeout(timeout)?;
        let account = account.try_clone()?;
        std::thread::scope(|scope| {
            let served = scope.spawn(move || serve_from(&agent, &agent, || Ok(account)));
            let result = client(&peer);
            drop(peer);
            Ok((served.join().unwrap(), result))
        })
    }

    #[test]
    fn hashed_push_refuses_an_ordinary_hello_before_request_or_start() -> io::Result<()> {
        use crate::{
            initiator::{AuthenticatedPush, PushError},
            sender::linux::rooted::RootedSource,
        };

        let dir = private_dir_in_cwd("hash-hello")?;
        let account = File::open(&dir.0)?;
        fs::write(dir.0.join("source"), b"payload")?;
        let pending = PendingJob::open(&account, b"hash")?;
        let attempt = pending.new_attempt()?;
        let source = RootedSource::plan(&account, "source", None).unwrap();
        let push = AuthenticatedPush {
            initiator: &[1; 16],
            agent: &[2; 16],
            source: b"/client/source",
            remote: "result",
            expected: Some(*blake3::hash(b"payload").as_bytes()),
        };
        let mut agent = Vec::new();
        write_frame(&mut agent, PUSH_HELLO)?;
        let mut output = Vec::new();
        let error = push
            .send_over_stdio(pending, attempt, source, &mut agent.as_slice(), &mut output)
            .err()
            .unwrap();
        assert!(matches!(&error, PushError::Preparation(e) if e.kind() == ErrorKind::Unsupported));
        assert_eq!(output, b"\0\0\0\x06XFER\x02\x25");
        drop(error);
        assert!(PendingJob::open(&account, b"hash")?.plan()?.is_none());
        Ok(())
    }

    #[test]
    fn refused_push_starts_and_completes_once_the_name_is_free() -> io::Result<()> {
        use crate::{
            initiator::{AuthenticatedPush, PushError},
            push_binding::{self, Principals},
            recovery::checkpoint::confirmation::{self, Answer},
            sender::linux::rooted::RootedSource,
        };

        let dir = private_dir_in_cwd("push-refusal")?;
        let account = private_root(&dir, b"")?;
        fs::write(dir.0.join("access"), "create\n")?;
        crate::linux::create_private(&account, c"principals")?
            .write_all(&[[1; 16], [2; 16]].concat())?;
        fs::write(dir.0.join("source"), b"payload")?;
        let root = dir.0.join("root");
        let result = root.join("result");
        let push = || {
            exchange(&account, |peer| {
                let pending = PendingJob::open(&account, b"refusal").unwrap();
                let attempt = pending.new_attempt().unwrap();
                AuthenticatedPush {
                    initiator: &[1; 16],
                    agent: &[2; 16],
                    source: b"/client/source",
                    remote: "result",
                    expected: None,
                }
                .send_over_stdio(
                    pending,
                    attempt,
                    RootedSource::plan(&account, "source", None).unwrap(),
                    &mut &*peer,
                    &mut &*peer,
                )
                .map(|outcome| outcome.transfer.is_ok())
            })
        };
        let refused = || -> io::Result<()> {
            let (served, sent) = push()?;
            assert!(matches!(
                served,
                Err(AgentError::Push(crate::agent::PushError::Refused(_)))
            ));
            assert!(
                matches!(&sent, Err(PushError::Refused(e)) if e.kind() == ErrorKind::AlreadyExists)
            );
            drop(sent);
            assert!(PendingJob::open(&account, b"refusal")?.plan()?.is_none());
            for directory in [&root, &root.join(".lucifer")] {
                for entry in fs::read_dir(directory)? {
                    let name = entry?.file_name().into_string().unwrap();
                    let created = !name.starts_with("job-") && !name.contains("partial");
                    assert!(created, "{name}");
                }
            }
            Ok(())
        };

        fs::write(&result, b"existing")?;
        refused()?;
        assert_eq!(fs::read(&result)?, b"existing");
        fs::remove_file(&result)?;

        // Another push of this name holds the lock from the agent's answer until it ends.
        let (served, ()) = exchange(&account, |peer| {
            let attempt = Attempt { job: 9, nonce: 9 };
            initiate_push(
                &mut &*peer,
                &mut &*peer,
                attempt,
                Retry::Transfer,
                "result",
                None,
            )
            .unwrap();
            let principals = Principals {
                initiator: &[1; 16],
                agent: &[2; 16],
            };
            push_binding::initiate(
                attempt,
                principals,
                b"/client/other",
                &mut &*peer,
                &mut &*peer,
            )
            .unwrap();
            let source = RootedSource::plan(&account, "source", None).unwrap();
            let manifest = crate::manifest::Manifest::parse(source.canonical(), None).unwrap();
            crate::manifest::wire::write(&mut &*peer, attempt, 2, &manifest).unwrap();
            let answer = confirmation::read_answer(&mut &*peer, attempt, 2, manifest.id());
            assert_eq!(answer.unwrap(), Answer::Held);
            refused().unwrap();
        })?;
        assert!(matches!(
            served,
            Err(AgentError::Push(crate::agent::PushError::Start(_)))
        ));

        let (served, sent) = push()?;
        served.unwrap();
        assert!(sent.unwrap());
        assert_eq!(fs::read(&result)?, b"payload");
        Ok(())
    }

    #[test]
    fn interrupted_push_resumes_with_only_the_missing_tail() -> io::Result<()> {
        for hashed in [false, true] {
            resume_push(hashed)?;
        }
        Ok(())
    }

    fn resume_push(hashed: bool) -> io::Result<()> {
        use crate::{initiator::AuthenticatedPush, sender::linux::rooted::RootedSource};

        struct Limited<'a> {
            peer: &'a UnixStream,
            remaining: usize,
        }

        impl Write for Limited<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                let n = self.peer.write(&bytes[..bytes.len().min(self.remaining)])?;
                self.remaining -= n;
                Ok(n)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.peer.flush()
            }
        }

        let dir = private_dir_in_cwd("resume")?;
        let account = private_root(&dir, b"")?;
        fs::write(dir.0.join("access"), "create\n")?;
        crate::linux::create_private(&account, c"principals")?
            .write_all(&[[1; 16], [2; 16]].concat())?;
        let chunk = crate::layout::CHUNK_SIZE as usize;
        let tail = 8192;
        let mut payload = vec![1; chunk];
        payload.resize(chunk + tail, 2);
        let expected = hashed.then(|| *blake3::hash(&payload).as_bytes());
        let push = || AuthenticatedPush {
            initiator: &[1; 16],
            agent: &[2; 16],
            source: b"/client/source",
            remote: "result",
            expected,
        };
        fs::write(dir.0.join("source"), &payload)?;
        let open = || RootedSource::plan(&account, "source", None);
        let pending = PendingJob::open(&account, b"resume")?;
        let attempt = pending.new_attempt()?;
        let (served, sent) = exchange(&account, |peer| {
            let mut output = Limited {
                peer,
                remaining: chunk + 4096,
            };
            let sent = push()
                .send_over_stdio(pending, attempt, open().unwrap(), &mut &*peer, &mut output)
                .unwrap();
            assert_eq!(output.remaining, 0);
            sent.transfer
        })?;
        assert!(served.is_err());
        assert!(sent.is_err());
        let result = dir.0.join("root/result");
        assert!(!result.try_exists()?);

        let retry = PendingJob::open(&account, b"resume")?;
        assert_eq!(retry.job(), attempt.job);
        fs::write(&result, b"occupied")?;
        let (served, blocked) = exchange(&account, |peer| {
            push()
                .started(&retry)
                .unwrap()
                .resume_over_stdio(&mut &*peer, &mut &*peer, || {
                    panic!("source opened before locked recovery")
                })
        })?;
        assert!(served.is_err());
        assert!(matches!(blocked, Err(StdioError::OutcomeUnknown(_))));
        assert_eq!(fs::read(&result)?, b"occupied");
        fs::remove_file(&result)?;

        let (served, resumed) = exchange(&account, |peer| {
            let mut output = Limited {
                peer,
                remaining: tail + 4096,
            };
            push()
                .started(&retry)
                .unwrap()
                .resume_over_stdio(&mut &*peer, &mut output, open)
        })?;
        served.unwrap();
        resumed.unwrap();
        assert_eq!(fs::read(result)?, payload);
        Ok(())
    }

    #[test]
    fn started_push_query_reports_receipt_or_staging_without_the_source() -> io::Result<()> {
        use crate::{
            agent::PushError, initiator::AuthenticatedPush,
            recovery::checkpoint::confirmation::QueryResult, sender::linux::rooted::RootedSource,
        };

        let dir = private_dir_in_cwd("query")?;
        let account = private_root(&dir, b"")?;
        fs::write(dir.0.join("access"), "create\n")?;
        let principals = dir.0.join("principals");
        crate::linux::create_private(&account, c"principals")?
            .write_all(&[[1; 16], [2; 16]].concat())?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.0.join("root/inbox"))?;
        let source = dir.0.join("source");
        let digest = *blake3::hash(b"payload").as_bytes();
        for (key, remote, staged, expected_hash) in [
            ("done", "inbox/done", false, None),
            ("staged", "inbox/staged", true, None),
            ("hashed", "inbox/hashed", false, Some(digest)),
        ] {
            let push = || AuthenticatedPush {
                initiator: &[1; 16],
                agent: &[2; 16],
                source: b"/client/source",
                remote,
                expected: expected_hash,
            };
            fs::write(&source, b"payload")?;
            let pending = PendingJob::open(&account, key.as_bytes())?;
            let attempt = pending.new_attempt()?;
            let planned = RootedSource::plan(&account, "source", None).unwrap();
            if staged {
                fs::write(&source, b"PAYLOAD")?;
            }
            let (served, sent) = exchange(&account, |peer| {
                push()
                    .send_over_stdio(pending, attempt, planned, &mut &*peer, &mut &*peer)
                    .map(|outcome| outcome.transfer.is_ok())
                    .unwrap()
            })?;
            assert_eq!(served.is_ok(), !staged);
            assert_eq!(sent, !staged);
            fs::remove_file(&source)?;

            let retry = PendingJob::open(&account, key.as_bytes())?;
            assert!(retry.has_started());
            let final_path = dir.0.join("root").join(remote);
            let journal = dir
                .0
                .join(format!("root/inbox/.lucifer/job-{:032x}", retry.job()));
            let before = fs::read(&journal)?;
            assert_eq!(
                crate::recovery::journal::header::decode(&before)?
                    .binding
                    .expected,
                expected_hash
            );
            let (served, result) = exchange(&account, |peer| {
                push()
                    .started(&retry)?
                    .query_over_stdio(&mut &*peer, &mut &*peer)
            })?;
            assert!(served.is_ok());
            let expected = match staged {
                true => QueryResult::Staging,
                false => QueryResult::Receipt,
            };
            assert_eq!(result?, expected);
            assert_eq!(fs::read(&journal)?, before);
            assert_eq!(
                fs::read(&final_path).ok(),
                (!staged).then(|| b"payload".to_vec())
            );
            assert!(!source.exists());

            if staged {
                continue;
            }
            let mut other = push();
            other.agent = &[3; 16];
            assert_eq!(
                other.started(&retry).err().map(|e| e.kind()),
                Some(ErrorKind::AlreadyExists)
            );
            fs::write(&principals, [[1; 16], [3; 16]].concat())?;
            let (served, result) = exchange(&account, |peer| {
                push()
                    .started(&retry)?
                    .query_over_stdio(&mut &*peer, &mut &*peer)
            })?;
            assert!(matches!(
                served,
                Err(AgentError::Push(PushError::Binding(_)))
            ));
            assert!(result.is_err());
            fs::write(&principals, [[1; 16], [2; 16]].concat())?;
            fs::write(&final_path, b"paylaod")?;
            let (served, result) = exchange(&account, |peer| {
                push()
                    .started(&retry)?
                    .query_over_stdio(&mut &*peer, &mut &*peer)
            })?;
            assert!(matches!(served, Err(AgentError::Push(PushError::Query(_)))));
            assert!(result.is_err());
            assert_eq!(fs::read(&journal)?, before);
            assert_eq!(fs::read(&final_path)?, b"paylaod");
        }
        Ok(())
    }

    #[test]
    fn transfer_features_do_not_authorize_other_operations() -> Result<(), AgentError> {
        for (hello, operation) in [
            (PULL_HELLO, Operation::Push),
            (PULL_HELLO, Operation::QueryPush),
            (PUSH_HELLO, Operation::Pull),
            (HASH_PUSH_HELLO, Operation::Pull),
        ] {
            let input = request(hello, operation, "data");
            let mut output = Vec::new();
            serve_from(input.as_slice(), &mut output, || {
                panic!("unexpected account lookup")
            })?;
            let mut frames = output.as_slice();
            assert_eq!(read_frame(&mut frames)?, hello);
            assert_eq!(read_frame(&mut frames)?, reply(ATTEMPT, 8));
            assert!(frames.is_empty());
        }
        Ok(())
    }

    #[test]
    fn request_preserves_attempt_operation_and_name() {
        let job = 0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0f;
        let nonce = 0x1011_1213_1415_1617_1819_1a1b_1c1d_1e1f;
        for (byte, operation, name) in [
            (1, Operation::Push, "dir/ファイル.txt"),
            (2, Operation::Pull, "über/sub/naïve.bin"),
            (3, Operation::QueryPush, "dir/result"),
        ] {
            let mut body: Vec<u8> = (0..32).collect();
            body.extend([0, 0, 0, 0, 0, 0, 0, 1, byte]);
            body.extend(name.as_bytes());
            let request = CopyRequest::decode(&body, HELLO).unwrap();
            assert!(request.attempt == Attempt { job, nonce });
            assert!(request.operation == operation);
            assert_eq!(request.name, name);
            assert_eq!(request.encode(), body);
        }
    }
}
