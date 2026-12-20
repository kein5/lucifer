use super::*;
use crate::{agent::Inspection, layout::Layout, sender::linux::Error as SenderError};
use std::fs::File;

pub(super) const HELLO: &[u8; 6] = b"XFER\x01\x41";
const PREFIX: usize = size_of::<u128>() + 1;
pub const MAX_PULL_NAME: usize = MAX_FRAME - PREFIX - 32;
pub const MAX_PUSH_NAME: usize = MAX_PULL_NAME - size_of::<u64>();
const DENIED: u8 = 1;
const COLLISION: u8 = 2;
const MISSING: u8 = 3;
const FAILED: u8 = 4;

#[derive(Clone, Copy)]
pub enum Remote {
    Push(Layout),
    Pull,
}

pub fn request(
    input: &mut impl Read,
    output: &mut impl Write,
    ids: &PushPrincipals,
    remote: Remote,
    name: &str,
) -> io::Result<Layout> {
    let (direction, limit) = match remote {
        Remote::Push(_) => (PUSH, MAX_PUSH_NAME),
        Remote::Pull => (PULL, MAX_PULL_NAME),
    };
    if name.len() > limit || !crate::valid_name(name) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid remote name",
        ));
    }
    let mut body = crate::linux::nonce()?.to_be_bytes().to_vec();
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
    match response.strip_prefix(&body[..PREFIX]) {
        Some([ACCEPTED, size @ ..]) => {
            let layout = decode_size(size)?;
            if matches!(remote, Remote::Push(expected) if expected != layout) {
                return Err(invalid("unexpected push size"));
            }
            Ok(layout)
        }
        Some([DENIED]) => Err(ErrorKind::PermissionDenied.into()),
        Some([COLLISION]) if direction == PUSH => Err(ErrorKind::AlreadyExists.into()),
        Some([MISSING]) => Err(ErrorKind::NotFound.into()),
        Some([FAILED]) => Err(ErrorKind::Other.into()),
        _ => Err(invalid("unexpected inspection reply")),
    }
}

fn decode_size(bytes: &[u8]) -> io::Result<Layout> {
    let size = bytes
        .try_into()
        .map_err(|_| invalid("invalid size length"))?;
    Layout::new(u64::from_be_bytes(size)).ok_or_else(|| invalid("unsupported size"))
}

pub(super) fn serve(
    body: &[u8],
    output: &mut impl Write,
    account: impl FnOnce() -> io::Result<File>,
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
    match account().and_then(|directory| inspect(&directory, ids, remote, name)) {
        Ok(layout) => {
            reply.push(ACCEPTED);
            reply.extend(layout.size().to_be_bytes());
        }
        Err(error) => reply.push(match error.kind() {
            ErrorKind::PermissionDenied => DENIED,
            ErrorKind::AlreadyExists if matches!(remote, Remote::Push(_)) => COLLISION,
            ErrorKind::NotFound => MISSING,
            _ => FAILED,
        }),
    }
    write_frame(output, &reply)
}

fn inspect(
    directory: &File,
    ids: PushPrincipals,
    remote: Remote,
    name: &str,
) -> io::Result<Layout> {
    let configured = PushPrincipals::from_account(directory)?;
    if configured.initiator != ids.initiator || configured.agent != ids.agent {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let direction = match remote {
        Remote::Push(_) => Direction::Push,
        Remote::Pull => Direction::Pull,
    };
    let result = AgentRoot::from_account(directory)?.inspect(direction, name);
    match (remote, result) {
        (Remote::Pull, Ok(Inspection::Pull(layout)))
        | (Remote::Push(layout), Ok(Inspection::Push)) => Ok(layout),
        (_, Ok(_)) => Err(invalid("unexpected inspection direction")),
        (_, Err(PrepareError::Denied)) => Err(ErrorKind::PermissionDenied.into()),
        (_, Err(PrepareError::Io(e) | PrepareError::Sender(SenderError::Io(e)))) => Err(e),
        (_, Err(PrepareError::Sender(_))) => Err(ErrorKind::Other.into()),
    }
}
