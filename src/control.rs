//! SSH stdio negotiation. Every frame is a u32 BE body length (at most 65536) and a body.
//! Hello is `XFER`, one version byte and one feature byte. The request starts with
//! a persistent 16-byte job ID and fresh 16-byte attempt nonce, followed by the u64 BE
//! request number, a direction byte and a UTF-8 name. The reply echoes the first 40 bytes
//! and adds a status byte.

use lucifer_xfer::recovery::{checkpoint::batch::Attempt, reconcile::Direction};
use std::io::{self, ErrorKind, Read, Write};

const HELLO: &[u8; 6] = b"XFER\x01\x01";
const MAX_FRAME: usize = 65536;
const IDENTITY: usize = 40;
pub const MAX_NAME: usize = MAX_FRAME - IDENTITY - 1;
const REQUEST_NUMBER: u64 = 1;
const PUSH: u8 = 1;
const PULL: u8 = 2;
const UNSUPPORTED: u8 = 8;

pub fn initiate(
    mut input: impl Read,
    mut output: impl Write,
    attempt: Attempt,
    direction: Direction,
    name: &str,
) -> io::Result<()> {
    write_frame(&mut output, HELLO)?;
    check_hello(&read_frame(&mut input)?)?;
    let mut request = attempt.job.to_be_bytes().to_vec();
    request.extend(attempt.nonce.to_be_bytes());
    request.extend(REQUEST_NUMBER.to_be_bytes());
    request.push(match direction {
        Direction::Push => PUSH,
        Direction::Pull => PULL,
    });
    request.extend(name.as_bytes());
    write_frame(&mut output, &request)?;
    match read_frame(&mut input)?.split_last() {
        Some((&UNSUPPORTED, identity)) if identity == &request[..IDENTITY] => Ok(()),
        _ => Err(invalid("unexpected reply")),
    }
}

pub fn serve(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let hello = read_frame(&mut input)?;
    write_frame(&mut output, HELLO)?;
    check_hello(&hello)?;
    let request = read_frame(&mut input)?;
    let valid = request
        .split_at_checked(IDENTITY + 1)
        .is_some_and(|(head, name)| {
            head[32..IDENTITY] == REQUEST_NUMBER.to_be_bytes()
                && matches!(head[IDENTITY], PUSH | PULL)
                && std::str::from_utf8(name).is_ok_and(crate::valid_name)
        });
    if !valid {
        return Err(invalid("malformed request"));
    }
    let mut reply = request[..IDENTITY].to_vec();
    reply.push(UNSUPPORTED);
    write_frame(&mut output, &reply)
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
