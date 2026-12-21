use super::*;
use crate::layout::Layout;
#[cfg(target_os = "linux")]
use crate::{agent::Inspection, sender::linux::Error as SenderError};
#[cfg(windows)]
use crate::{windows_account::Account, windows_volume::ProfileChain};
#[cfg(target_os = "linux")]
use std::fs::File;

pub(super) const HELLO: &[u8; 6] = b"XFER\x01\x41";
const PREFIX: usize = size_of::<u128>() + 1;
pub const MAX_PULL_NAME: usize = MAX_FRAME - PREFIX - 32;
pub const MAX_PUSH_NAME: usize = MAX_PULL_NAME - size_of::<u64>();
const DENIED: u8 = 1;
const COLLISION: u8 = 2;
const MISSING: u8 = 3;
const FAILED: u8 = 4;
const BAD_SETUP: u8 = 5;
const STALE_IDS: u8 = 6;
const CHANGED: u8 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Refusal {
    Denied = DENIED,
    Collision = COLLISION,
    Missing = MISSING,
    Io = FAILED,
    Setup = BAD_SETUP,
    Principals = STALE_IDS,
    SourceChanged = CHANGED,
    UnsupportedSource = UNSUPPORTED,
}

#[derive(Clone, Copy)]
pub enum Remote {
    Push(Layout),
    Pull,
}

pub(crate) struct Request<'a> {
    remote: Remote,
    name: &'a str,
}

impl<'a> Request<'a> {
    pub(crate) fn new(remote: Remote, name: &'a str) -> io::Result<Self> {
        let limit = match remote {
            Remote::Push(_) => MAX_PUSH_NAME,
            Remote::Pull => MAX_PULL_NAME,
        };
        if name.len() > limit || !crate::valid_name(name) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid remote name",
            ));
        }
        Ok(Self { remote, name })
    }
}

pub fn request(
    input: &mut impl Read,
    output: &mut impl Write,
    ids: &PushPrincipals,
    remote: Remote,
    name: &str,
) -> io::Result<Result<Layout, Refusal>> {
    send(input, output, ids, Request::new(remote, name)?)
}

pub(crate) fn send(
    input: &mut impl Read,
    output: &mut impl Write,
    ids: &PushPrincipals,
    Request { remote, name }: Request,
) -> io::Result<Result<Layout, Refusal>> {
    let direction = match remote {
        Remote::Push(_) => PUSH,
        Remote::Pull => PULL,
    };
    #[cfg(target_os = "linux")]
    let nonce = crate::linux::nonce()?.to_be_bytes();
    #[cfg(windows)]
    let nonce = crate::windows_account::random_bytes::<16>()?;
    let mut body = nonce.to_vec();
    body.push(direction);
    body.extend(ids.initiator);
    body.extend(ids.agent);
    if let Remote::Push(layout) = remote {
        body.extend(layout.size().to_be_bytes());
    }
    body.extend(name.as_bytes());
    write_frame(output, HELLO)?;
    check_hello(&read_frame(input)?, HELLO)?;
    write_frame(output, &body)?;

    let response = read_frame(input)?;
    let refusal = match response.strip_prefix(&body[..PREFIX]) {
        Some([ACCEPTED, size @ ..]) => {
            let layout = decode_size(size)?;
            if matches!(remote, Remote::Push(expected) if expected != layout) {
                return Err(invalid("unexpected push size"));
            }
            return Ok(Ok(layout));
        }
        Some([DENIED]) => Refusal::Denied,
        Some([COLLISION]) if direction == PUSH => Refusal::Collision,
        Some([MISSING]) => Refusal::Missing,
        Some([FAILED]) => Refusal::Io,
        Some([BAD_SETUP]) => Refusal::Setup,
        Some([STALE_IDS]) => Refusal::Principals,
        Some([CHANGED]) if direction == PULL => Refusal::SourceChanged,
        Some([UNSUPPORTED]) if direction == PULL => Refusal::UnsupportedSource,
        _ => return Err(invalid("unexpected inspection reply")),
    };
    Ok(Err(refusal))
}

fn decode_size(bytes: &[u8]) -> io::Result<Layout> {
    let size = bytes
        .try_into()
        .map_err(|_| invalid("invalid size length"))?;
    Layout::new(u64::from_be_bytes(size)).ok_or_else(|| invalid("unsupported size"))
}

#[cfg(target_os = "linux")]
pub(super) fn serve(
    body: &[u8],
    output: &mut impl Write,
    account: impl FnOnce() -> io::Result<File>,
) -> io::Result<()> {
    answer(body, output, |ids, remote, name| {
        inspect(&account().map_err(|_| Refusal::Setup)?, ids, remote, name)
    })
}

#[cfg(windows)]
pub fn serve(
    mut input: impl Read,
    mut output: impl Write,
    profile: &ProfileChain,
    account: &Account,
) -> io::Result<()> {
    check_hello(&read_frame(&mut input)?, HELLO)?;
    write_frame(&mut output, HELLO)?;
    answer(
        &read_frame(&mut input)?,
        &mut output,
        |ids, remote, name| profile.inspect_remote(account, ids, remote, name),
    )
}

fn answer(
    body: &[u8],
    output: &mut impl Write,
    inspect: impl FnOnce(&PushPrincipals, Remote, &str) -> Result<Layout, Refusal>,
) -> io::Result<()> {
    let (prefix, rest) = body
        .split_first_chunk::<PREFIX>()
        .ok_or_else(|| invalid("short inspection"))?;
    let (ids, rest) = rest
        .split_first_chunk::<32>()
        .ok_or_else(|| invalid("missing principals"))?;
    let ids = PushPrincipals::decode(ids)?;
    let (remote, name) = match prefix[PREFIX - 1] {
        PUSH => {
            let (size, name) = rest
                .split_first_chunk::<8>()
                .ok_or_else(|| invalid("missing push size"))?;
            (Remote::Push(decode_size(size)?), name)
        }
        PULL => (Remote::Pull, rest),
        _ => return Err(invalid("invalid inspection direction")),
    };
    let name = std::str::from_utf8(name)
        .ok()
        .filter(|name| crate::valid_name(name))
        .ok_or_else(|| invalid("invalid remote name"))?;
    let mut reply = prefix.to_vec();
    match inspect(&ids, remote, name) {
        Ok(layout) => {
            reply.push(ACCEPTED);
            reply.extend(layout.size().to_be_bytes());
        }
        Err(reason) => reply.push(reason as u8),
    }
    write_frame(output, &reply)
}

#[cfg(target_os = "linux")]
fn inspect(
    directory: &File,
    ids: &PushPrincipals,
    remote: Remote,
    name: &str,
) -> Result<Layout, Refusal> {
    let configured = PushPrincipals::from_account(directory).map_err(|_| Refusal::Setup)?;
    if configured.initiator != ids.initiator || configured.agent != ids.agent {
        return Err(Refusal::Principals);
    }
    let direction = match remote {
        Remote::Push(_) => Direction::Push,
        Remote::Pull => Direction::Pull,
    };
    let result = AgentRoot::from_account(directory)
        .map_err(|_| Refusal::Setup)?
        .inspect(direction, name);
    match (remote, result) {
        (Remote::Pull, Ok(Inspection::Pull(layout)))
        | (Remote::Push(layout), Ok(Inspection::Push)) => Ok(layout),
        (_, Err(PrepareError::Denied)) => Err(Refusal::Denied),
        (_, Err(PrepareError::Io(e) | PrepareError::Sender(SenderError::Io(e)))) => {
            Err(match e.kind() {
                ErrorKind::AlreadyExists if matches!(remote, Remote::Push(_)) => Refusal::Collision,
                ErrorKind::NotFound => Refusal::Missing,
                _ => Refusal::Io,
            })
        }
        (_, Err(PrepareError::Sender(SenderError::Unsupported))) => Err(Refusal::UnsupportedSource),
        (_, Err(PrepareError::Sender(SenderError::Changed))) => Err(Refusal::SourceChanged),
        _ => Err(Refusal::Io),
    }
}
