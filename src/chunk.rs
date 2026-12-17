//! One SSH stdio chunk exchange. A request carries a u32 length and 44 bytes
//! of job, nonce, request number and index. A data record echoes those 44 bytes,
//! then a u32 payload length and the payload. Integers are big-endian.
//! Abort the attempt on any error. Pass each payload to Batch::receive for verification.

use crate::{
    layout::Layout,
    recovery::checkpoint::batch::{Attempt, Request},
    sender::{Error, Sender},
};
use std::io::{self, Read, Seek, Write};

const HEADER: usize = 44;

fn header(request: Request) -> [u8; HEADER] {
    let mut bytes = [0; HEADER];
    bytes[..16].copy_from_slice(&request.attempt.job.to_be_bytes());
    bytes[16..32].copy_from_slice(&request.attempt.nonce.to_be_bytes());
    bytes[32..40].copy_from_slice(&request.number.to_be_bytes());
    bytes[40..].copy_from_slice(&request.index.to_be_bytes());
    bytes
}

fn read<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn request(mut output: impl Write, request: Request) -> io::Result<()> {
    output.write_all(&(HEADER as u32).to_be_bytes())?;
    output.write_all(&header(request))?;
    output.flush()
}

fn read_request(mut input: impl Read) -> io::Result<Request> {
    if u32::from_be_bytes(read(&mut input)?) != HEADER as u32 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Request {
        attempt: Attempt {
            job: u128::from_be_bytes(read(&mut input)?),
            nonce: u128::from_be_bytes(read(&mut input)?),
        },
        number: u64::from_be_bytes(read(&mut input)?),
        index: u32::from_be_bytes(read(&mut input)?),
    })
}

pub fn serve<R: Read + Seek>(
    input: impl Read,
    mut output: impl Write,
    sender: &mut Sender<'_, R>,
) -> Result<(), Error> {
    let request = read_request(input).map_err(|e| sender.transport_error(e))?;
    let bytes = sender.serve(request)?;
    write_reply(&mut output, request, bytes).map_err(|e| sender.transport_error(e))
}

fn write_reply(output: &mut impl Write, request: Request, bytes: &[u8]) -> io::Result<()> {
    output.write_all(&header(request))?;
    output.write_all(&(bytes.len() as u32).to_be_bytes())?;
    output.write_all(bytes)?;
    output.flush()
}

pub fn read_reply(mut input: impl Read, expected: Request, layout: Layout) -> io::Result<Vec<u8>> {
    let range = layout
        .range(expected.index)
        .ok_or(io::ErrorKind::InvalidInput)?;
    if read(&mut input)? != header(expected) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let length = u32::from_be_bytes(read(&mut input)?);
    if u64::from(length) != range.end - range.start {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; length as usize];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    const REQUEST: Request = Request {
        attempt: Attempt { job: 7, nonce: 9 },
        number: 1,
        index: 0,
    };

    #[test]
    fn reject_mismatched_records_before_reading_payload() {
        let layout = Layout::new(2).unwrap();
        let mut reply = [0; 48];
        reply[15] = 7;
        reply[31] = 9;
        reply[39] = 1;
        reply[47] = 2;
        for field in [15, 31, 39, 43, 44, 47] {
            let mut wrong = reply;
            wrong[field] ^= 1;
            assert_eq!(
                read_reply(&wrong[..], REQUEST, layout).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
        }
        assert_eq!(
            read_reply(&reply[..], REQUEST, layout).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn failed_chunk_exchange_closes_the_sender() {
        use crate::{manifest::Manifest, plan::plan};
        use std::io::Cursor;

        let mut source = Cursor::new(b"x");
        let encoded = plan(&mut source, Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut frame = Vec::new();
        request(&mut frame, REQUEST).unwrap();
        for field in [3, 31] {
            let mut sender = Sender::new(&mut source, &manifest, REQUEST.attempt);
            let mut bad = frame.clone();
            bad[field] ^= 1;
            let mut output = Vec::new();
            let error = serve(&bad[..], &mut output, &mut sender).unwrap_err();
            if field == 3 {
                assert!(matches!(error, Error::Transport(e) if e.kind() == ErrorKind::InvalidData));
            } else {
                assert!(matches!(error, Error::WrongAttempt));
            }
            assert!(output.is_empty());
            assert!(matches!(sender.serve(REQUEST), Err(Error::Inactive)));
        }

        for input in [&frame[..47], &frame[..]] {
            let mut sender = Sender::new(&mut source, &manifest, REQUEST.attempt);
            let error = serve(input, &mut [0u8; 1][..], &mut sender).unwrap_err();
            let kind = if input.len() == 47 {
                ErrorKind::UnexpectedEof
            } else {
                ErrorKind::WriteZero
            };
            assert!(matches!(error, Error::Transport(e) if e.kind() == kind));
            assert!(matches!(sender.serve(REQUEST), Err(Error::Inactive)));
        }
    }
}
