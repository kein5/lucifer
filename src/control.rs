//! SSH stdio negotiation. Every frame is a u32 BE body length (at most 65536) and a body.
//! Hello is `XFER`, one version byte and one feature byte. The request starts with
//! a persistent 16-byte job ID and fresh 16-byte attempt nonce, followed by the u64 BE
//! request number, an operation byte and a UTF-8 name. The reply echoes the first 40 bytes
//! and adds a status byte.
//!
//! The agent echoes an exact feature byte 0x03 (base plus pull). It then accepts an authorized
//! pull with status 0 and serves manifest 2 and completion 3 on the same streams.
//! Other operations and base-only requests get status 8. Failed preparation closes the stream.

use lucifer_xfer::agent::{AgentRoot, PrepareError, Prepared, open_account_directory};
use lucifer_xfer::recovery::{checkpoint::batch::Attempt, reconcile::Direction};
use lucifer_xfer::sender::linux::rooted::StdioError;
use std::io::{self, ErrorKind, Read, Write};

const HELLO: &[u8; 6] = b"XFER\x01\x01";
const PULL_HELLO: &[u8; 6] = b"XFER\x01\x03";
const MAX_FRAME: usize = 65536;
const IDENTITY: usize = 40;
pub const MAX_NAME: usize = MAX_FRAME - IDENTITY - 1;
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

pub fn initiate(
    mut input: impl Read,
    mut output: impl Write,
    attempt: Attempt,
    operation: Operation,
    name: &str,
) -> io::Result<()> {
    write_frame(&mut output, HELLO)?;
    check_hello(&read_frame(&mut input)?)?;
    let request = CopyRequest {
        attempt,
        operation,
        name,
    };
    write_frame(&mut output, &request.encode())?;
    if read_frame(&mut input)? == reply(attempt, UNSUPPORTED) {
        Ok(())
    } else {
        Err(invalid("unexpected reply"))
    }
}

#[derive(Debug)]
pub enum AgentError {
    Exchange(io::Error),
    Prepare(PrepareError),
    Transfer(StdioError),
}

impl From<io::Error> for AgentError {
    fn from(error: io::Error) -> Self {
        Self::Exchange(error)
    }
}

pub fn serve(input: impl Read, output: impl Write) -> Result<(), AgentError> {
    serve_from(input, output, || {
        AgentRoot::from_account(&open_account_directory()?)
    })
}

fn serve_from(
    mut input: impl Read,
    mut output: impl Write,
    account: impl FnOnce() -> io::Result<AgentRoot>,
) -> Result<(), AgentError> {
    let hello = read_frame(&mut input)?;
    let pull = hello == PULL_HELLO;
    write_frame(&mut output, if pull { PULL_HELLO } else { HELLO })?;
    if !pull {
        check_hello(&hello)?;
    }
    let request = read_frame(&mut input)?;
    let request = CopyRequest::decode(&request).ok_or_else(|| invalid("malformed request"))?;
    if !pull || request.operation != Operation::Pull {
        write_frame(&mut output, &reply(request.attempt, UNSUPPORTED))?;
        return Ok(());
    }
    let root = account().map_err(|e| AgentError::Prepare(PrepareError::Io(e)))?;
    let Prepared::Pull(source) = root
        .prepare(Direction::Pull, request.name)
        .map_err(AgentError::Prepare)?
    else {
        unreachable!("a pull never prepares a push");
    };
    write_frame(&mut output, &reply(request.attempt, ACCEPTED))?;
    source
        .serve_pull_over_stdio(request.attempt, 2, 3, &mut input, &mut output)
        .map_err(AgentError::Transfer)
}

struct CopyRequest<'a> {
    attempt: Attempt,
    operation: Operation,
    name: &'a str,
}

impl<'a> CopyRequest<'a> {
    fn encode(&self) -> Vec<u8> {
        let mut body = identity(self.attempt);
        body.push(match self.operation {
            Operation::Push => PUSH,
            Operation::Pull => PULL,
            Operation::QueryPush => QUERY_PUSH,
        });
        body.extend(self.name.as_bytes());
        body
    }

    fn decode(body: &'a [u8]) -> Option<Self> {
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
        })
    }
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

fn check_hello(body: &[u8]) -> io::Result<()> {
    match body {
        _ if body == HELLO => Ok(()),
        [b'X', b'F', b'E', b'R', _, _] => Err(io::Error::new(
            ErrorKind::Unsupported,
            "unsupported version or features",
        )),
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
mod tests {
    use super::*;
    use lucifer_xfer::{
        agent::Access,
        manifest::{Manifest, wire},
        recovery::{
            checkpoint::publication::linux::{
                RootedDestination,
                receiver::{ReceiveControl, receive_new_over_stdio},
            },
            reconcile::Binding,
        },
    };
    use std::{
        fs::{self, File},
        os::unix::{fs::DirBuilderExt, net::UnixStream},
        path::PathBuf,
        time::Duration,
    };

    const ATTEMPT: Attempt = Attempt { job: 7, nonce: 9 };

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

    fn private_root(dir: &Dir, payload: &[u8]) -> io::Result<PathBuf> {
        let root = dir.0.join("root");
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        fs::write(root.join("data"), payload)?;
        Ok(root)
    }

    fn request(hello: &[u8], operation: Operation, name: &str) -> Vec<u8> {
        let mut input = Vec::new();
        write_frame(&mut input, hello).unwrap();
        let request = CopyRequest {
            attempt: ATTEMPT,
            operation,
            name,
        };
        write_frame(&mut input, &request.encode()).unwrap();
        input
    }

    #[test]
    fn pull_feature_serves_an_authorized_pull_on_the_request_streams() -> Result<(), AgentError> {
        let dir = private_dir_in_cwd("pull")?;
        let payload: Vec<u8> = (0..=u8::MAX).cycle().take(70_000).collect();
        let root = private_root(&dir, &payload)?;
        let inbox = dir.0.join("inbox");
        fs::DirBuilder::new().mode(0o700).create(&inbox)?;
        let destination = inbox.join("copy");
        let account = move || AgentRoot::new(File::open(root)?, Access::Read);
        let (agent, peer) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(10));
        agent.set_read_timeout(timeout)?;
        peer.set_read_timeout(timeout)?;
        let served = std::thread::spawn(move || serve_from(&agent, &agent, account));
        write_frame(&mut &peer, PULL_HELLO)?;
        assert_eq!(read_frame(&mut &peer)?, PULL_HELLO);
        let pull = CopyRequest {
            attempt: ATTEMPT,
            operation: Operation::Pull,
            name: "data",
        };
        write_frame(&mut &peer, &pull.encode())?;
        assert_eq!(read_frame(&mut &peer)?, reply(ATTEMPT, 0));
        let canonical = wire::read(&mut &peer, ATTEMPT, 2, None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let target = RootedDestination::open_local(&destination)?;
        let parent = *target.parent_id();
        let request = Binding {
            job: ATTEMPT.job,
            initiator: b"client",
            agent: b"server",
            direction: Direction::Pull,
            source: b"data",
            parent: &parent,
            final_name: target.final_name(),
            manifest_id: manifest.id(),
            expected: None,
            no_replace: true,
        };
        receive_new_over_stdio(
            target,
            request,
            &canonical,
            ATTEMPT.nonce,
            ReceiveControl::Pull { completion: 3 },
            &mut &peer,
            &mut &peer,
        )
        .unwrap();
        served.join().unwrap()?;
        assert_eq!(fs::read(&destination)?, payload);
        Ok(())
    }

    #[test]
    fn pull_feature_never_accepts_a_denied_or_missing_source() -> io::Result<()> {
        let dir = private_dir_in_cwd("refused")?;
        let root = private_root(&dir, b"abc")?;
        for (access, name) in [(Access::Create, "data"), (Access::Read, "missing")] {
            let input = request(PULL_HELLO, Operation::Pull, name);
            let mut output = Vec::new();
            let result = serve_from(input.as_slice(), &mut output, || {
                AgentRoot::new(File::open(&root)?, access)
            });
            assert!(matches!(result, Err(AgentError::Prepare(_))));
            let mut frames = output.as_slice();
            assert_eq!(read_frame(&mut frames)?, PULL_HELLO);
            assert!(frames.is_empty());
        }
        Ok(())
    }

    #[test]
    fn missing_completion_after_confirmation_leaves_the_outcome_unknown() -> io::Result<()> {
        let dir = private_dir_in_cwd("lost")?;
        let root = private_root(&dir, b"")?;
        let mut input = request(PULL_HELLO, Operation::Pull, "data");
        lucifer_xfer::chunk::finish(&mut input, ATTEMPT, 0)?;
        let result = serve_from(input.as_slice(), io::sink(), || {
            AgentRoot::new(File::open(root)?, Access::Read)
        });
        assert!(matches!(
            result,
            Err(AgentError::Transfer(StdioError::OutcomeUnknown(_)))
        ));
        Ok(())
    }

    #[test]
    fn pull_feature_does_not_authorize_other_operations() -> Result<(), AgentError> {
        for operation in [Operation::Push, Operation::QueryPush] {
            let input = request(PULL_HELLO, operation, "data");
            let mut output = Vec::new();
            serve_from(input.as_slice(), &mut output, || {
                panic!("unexpected account lookup")
            })?;
            let mut frames = output.as_slice();
            assert_eq!(read_frame(&mut frames)?, PULL_HELLO);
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
            let request = CopyRequest::decode(&body).unwrap();
            assert!(request.attempt == Attempt { job, nonce });
            assert!(request.operation == operation);
            assert_eq!(request.name, name);
            assert_eq!(request.encode(), body);
        }
    }
}
