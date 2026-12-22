use super::deadline::{AgentClock, Output};
use super::*;
use crate::{
    ssh::Stage,
    windows_account::Account,
    windows_volume::{ProfileChain, ProfileError},
};

pub(super) type OpenProfile = Result<(Account, ProfileChain), ProfileError>;

/// Serve one exchange for the current account. Only import, inspect and the base
/// feature are negotiated. Any other hello gets the base hello and fails. Base copy
/// requests get status 8 without opening the profile. Import opens it after the
/// hello. Inspect opens it after validating the request and refuses with setup
/// when it cannot.
pub fn serve(mut input: impl Read, output: impl Write) -> io::Result<()> {
    let hello = read_frame(&mut input)?;
    serve_hello(input, output, &hello, open_profile)
}

pub(super) fn open_profile() -> OpenProfile {
    let account = Account::current().map_err(ProfileError::Setup)?;
    let chain = ProfileChain::open(&account)?;
    Ok((account, chain))
}

#[derive(Debug)]
pub enum AgentError {
    Exchange(io::Error),
    Denied,
    Prepare(io::Error),
    Plan(crate::sender::SourceError),
    Transfer(crate::sender::windows::StdioError),
    Push(crate::windows_volume::ReceivePushError),
    Query(crate::windows_volume::QueryPushError),
}

impl From<io::Error> for AgentError {
    fn from(error: io::Error) -> Self {
        Self::Exchange(error)
    }
}

#[cfg(test)]
impl AgentError {
    pub(crate) fn into_exchange(self) -> io::Error {
        match self {
            Self::Exchange(error) => error,
            other => panic!("expected exchange error, got {other:?}"),
        }
    }
}

#[cfg(test)]
pub(crate) fn serve_from(
    input: impl Read,
    output: impl Write,
    open: impl FnOnce() -> OpenProfile,
) -> Result<(), AgentError> {
    serve_timed(input, output, open, &AgentClock::start(), None)
}

/// Serve one exchange over the agent's pipes. `clock` gives every read and
/// write a deadline, so a peer that stops cannot keep the agent waiting. A
/// push also writes its work records to `output`.
pub(super) fn serve_pipes(
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    open: impl FnOnce() -> OpenProfile,
    clock: &AgentClock,
) -> Result<(), AgentError> {
    let (input, output) = clock.open(input, output)?;
    serve_timed(input, output.clone(), open, clock, Some(output))
}

/// Serve over pipes like the CLI agent.
#[cfg(test)]
pub(crate) fn serve_like_cli(
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    open: impl FnOnce() -> OpenProfile,
) -> Result<(), AgentError> {
    serve_pipes(input, output, open, &AgentClock::start())
}

/// Serve over pipes like the CLI agent, but let `stage` last only `limit`.
/// The wait for DONE then lasts as long as the transfer stage.
#[cfg(test)]
pub(crate) fn serve_with_short_stage(
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    open: impl FnOnce() -> OpenProfile,
    stage: Stage,
    limit: std::time::Duration,
) -> Result<(), AgentError> {
    serve_pipes(input, output, open, &AgentClock::short(stage, limit))
}

/// Serve over pipes like the CLI agent, but let the transfer stage last
/// only `limit`. Each chunk adds `per_chunk` to a wait in which the peer
/// reads the whole file.
#[cfg(test)]
pub(crate) fn serve_with_short_transfer(
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    open: impl FnOnce() -> OpenProfile,
    limit: std::time::Duration,
    per_chunk: std::time::Duration,
) -> Result<(), AgentError> {
    let clock = AgentClock::short(Stage::Transfer, limit).with_per_chunk(per_chunk);
    serve_pipes(input, output, open, &clock)
}

/// Serve one exchange and tell `clock` where it stands. The greeting stage
/// ends with the first frame. Import, inspect and base requests finish in
/// the response stage. The caller times `input` and `output` with `clock`.
fn serve_timed(
    mut input: impl Read,
    output: impl Write,
    open: impl FnOnce() -> OpenProfile,
    clock: &AgentClock,
    work: Option<Output>,
) -> Result<(), AgentError> {
    let hello = read_frame(&mut input)?;
    clock.begin(Stage::Response);
    if let Some(transfer) = progress::Transfer::offered(&hello) {
        return progress::serve_transfer(input, output, open, transfer, clock, work);
    }
    serve_hello(input, output, &hello, open).map_err(AgentError::Exchange)
}

fn serve_hello(
    mut input: impl Read,
    mut output: impl Write,
    hello: &[u8],
    open: impl FnOnce() -> OpenProfile,
) -> io::Result<()> {
    if hello == IMPORT {
        return answer_import(&mut output, || {
            let (account, chain) = open()?;
            let config = chain.inspect(&account)?;
            Ok((config.access, config.ids))
        });
    }
    let feature = if hello == inspect::HELLO {
        inspect::HELLO
    } else {
        HELLO
    };
    write_frame(&mut output, feature)?;
    check_hello(hello, feature)?;
    let request = read_frame(&mut input)?;
    if feature == inspect::HELLO {
        return inspect::answer(&request, &mut output, |ids, remote, name| {
            let (account, chain) = open().map_err(|_| inspect::Refusal::Setup)?;
            chain.inspect_remote(&account, ids, remote, name)
        });
    }
    let request =
        CopyRequest::decode(&request, HELLO).ok_or_else(|| invalid("malformed request"))?;
    write_frame(&mut output, &reply(request.attempt, UNSUPPORTED))
}

#[cfg(test)]
mod tests {
    use super::super::pull_tests::ATTEMPT;
    use super::*;

    fn frames(bodies: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for body in bodies {
            write_frame(&mut out, body).unwrap();
        }
        out
    }

    fn unopened() -> OpenProfile {
        panic!("opened the profile")
    }

    fn inspection(direction: u8, size: &[u8], name: &str) -> Vec<u8> {
        let mut body = b"nonce-0123456789".to_vec();
        body.push(direction);
        body.extend([[1; 16], [2; 16]].concat());
        body.extend(size);
        body.extend(name.as_bytes());
        body
    }

    #[test]
    fn import_returns_the_open_error_after_only_the_hello() {
        let input = frames(&[IMPORT]);
        for (kind, message) in [
            (ErrorKind::PermissionDenied, "profile ACL"),
            (ErrorKind::Unsupported, "profile volume"),
        ] {
            let mut output = Vec::new();
            let error = serve_from(input.as_slice(), &mut output, || {
                Err(ProfileError::Setup(io::Error::new(kind, message)))
            })
            .unwrap_err()
            .into_exchange();
            assert_eq!(error.kind(), kind);
            assert_eq!(error.to_string(), message);
            assert!(!is_unsupported_hello(&error));
            assert_eq!(output, input);
        }
    }

    #[test]
    fn inspection_refuses_setup_when_the_profile_cannot_open() -> io::Result<()> {
        for body in [
            inspection(PULL, &[], "data"),
            inspection(PUSH, &5u64.to_be_bytes(), "new"),
        ] {
            let mut output = Vec::new();
            serve_from(
                frames(&[inspect::HELLO, &body]).as_slice(),
                &mut output,
                || Err(ProfileError::MissingAgentDirectory),
            )
            .map_err(AgentError::into_exchange)?;
            let refusal = [&body[..17], &[inspect::Refusal::Setup as u8]].concat();
            assert_eq!(output, frames(&[inspect::HELLO, &refusal]));
        }
        Ok(())
    }

    #[test]
    fn malformed_inspection_fails_before_opening_the_profile() {
        let mut same_ids = inspection(PULL, &[], "data");
        same_ids[17..33].fill(2);
        for body in [
            inspection(PULL, &[], "data")[..40].to_vec(),
            same_ids,
            inspection(0, &[], "data"),
            inspection(PUSH, &[], "new"),
            inspection(PUSH, &u64::MAX.to_be_bytes(), "new"),
            inspection(PULL, &[], "../data"),
            inspection(PULL, &[], "data\u{0}"),
            [inspection(PULL, &[], "data"), vec![0xff]].concat(),
        ] {
            let mut output = Vec::new();
            let input = frames(&[inspect::HELLO, &body]);
            let error = serve_from(input.as_slice(), &mut output, unopened)
                .unwrap_err()
                .into_exchange();
            assert_eq!(error.kind(), ErrorKind::InvalidData, "{body:?}");
            assert_eq!(output, frames(&[inspect::HELLO]), "{body:?}");
        }
    }

    #[test]
    fn other_hellos_get_the_base_hello_before_failing() {
        for (hello, kind) in [
            (&PULL_HELLO[..], ErrorKind::Unsupported),
            (PUSH_HELLO, ErrorKind::Unsupported),
            (HASH_PUSH_HELLO, ErrorKind::Unsupported),
            (b"XFER\x02\x09", ErrorKind::Unsupported),
            (b"XFER\x02\x41", ErrorKind::Unsupported),
            (b"XFER\x01\x09\0", ErrorKind::InvalidData),
            (b"XFER\x01\x41\0", ErrorKind::InvalidData),
            (b"", ErrorKind::InvalidData),
        ] {
            let mut output = Vec::new();
            let error = serve_from(frames(&[hello]).as_slice(), &mut output, unopened)
                .unwrap_err()
                .into_exchange();
            assert_eq!(error.kind(), kind, "{hello:?}");
            assert_eq!(is_unsupported_hello(&error), kind == ErrorKind::Unsupported);
            assert_eq!(output, frames(&[HELLO]), "{hello:?}");
        }
    }

    #[test]
    fn base_copy_requests_get_status_8_without_opening_the_profile() -> io::Result<()> {
        for operation in [Operation::Push, Operation::Pull, Operation::QueryPush] {
            let request = CopyRequest {
                attempt: ATTEMPT,
                operation,
                name: "dir/data",
                expected: None,
            };
            let input = frames(&[HELLO, &request.encode()]);
            let mut output = Vec::new();
            serve_from(input.as_slice(), &mut output, unopened)
                .map_err(AgentError::into_exchange)?;
            assert_eq!(output, frames(&[HELLO, &reply(ATTEMPT, UNSUPPORTED)]));
            let mut sent = Vec::new();
            initiate(output.as_slice(), &mut sent, ATTEMPT, operation, "dir/data")?;
            assert_eq!(sent, input);
        }
        let pull = |name: &[u8]| [reply(ATTEMPT, PULL), name.to_vec()].concat();
        let mut later = pull(b"data");
        later[32..40].copy_from_slice(&2u64.to_be_bytes());
        for request in [
            identity(ATTEMPT),
            [reply(ATTEMPT, 4), b"data".to_vec()].concat(),
            later,
            pull(b""),
            pull(b"../data"),
        ] {
            let mut output = Vec::new();
            let input = frames(&[HELLO, &request]);
            let error = serve_from(input.as_slice(), &mut output, unopened)
                .unwrap_err()
                .into_exchange();
            assert_eq!(error.kind(), ErrorKind::InvalidData, "{request:?}");
            assert_eq!(output, frames(&[HELLO]), "{request:?}");
        }
        Ok(())
    }
}
