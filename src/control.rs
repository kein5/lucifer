//! SSH stdio negotiation. Every frame is a u32 BE body length (at most 65536) and a body.
//! Hello is `XFER`, one version byte and one feature byte. The request starts with
//! a persistent 16-byte job ID and fresh 16-byte attempt nonce, followed by the u64 BE
//! request number, an operation byte and a UTF-8 name. The reply echoes the first 40 bytes
//! and adds a status byte.

use lucifer_xfer::recovery::checkpoint::batch::Attempt;
use std::io::{self, ErrorKind, Read, Write};

const HELLO: &[u8; 6] = b"XFER\x01\x01";
const MAX_FRAME: usize = 65536;
const IDENTITY: usize = 40;
pub const MAX_NAME: usize = MAX_FRAME - IDENTITY - 1;
const REQUEST_NUMBER: u64 = 1;
const PUSH: u8 = 1;
const PULL: u8 = 2;
const QUERY_PUSH: u8 = 3;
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
    if read_frame(&mut input)? == reply(attempt) {
        Ok(())
    } else {
        Err(invalid("unexpected reply"))
    }
}

pub fn serve(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let hello = read_frame(&mut input)?;
    write_frame(&mut output, HELLO)?;
    check_hello(&hello)?;
    let request = read_frame(&mut input)?;
    let request = CopyRequest::decode(&request).ok_or_else(|| invalid("malformed request"))?;
    write_frame(&mut output, &reply(request.attempt))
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

fn reply(attempt: Attempt) -> Vec<u8> {
    let mut reply = identity(attempt);
    reply.push(UNSUPPORTED);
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
