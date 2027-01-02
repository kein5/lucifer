//! One SSH stdio chunk exchange. A request carries a u32 length and 44 bytes
//! of job, nonce, request number and index. A data record echoes those 44 bytes,
//! then a u32 payload length and the payload. An end frame carries a u32 length
//! and 40 bytes of job, nonce and the last request number (0 if none).
//! Integers are big-endian.
//! Abort the attempt on any error. Pass each payload to Batch::receive for verification.

use crate::{
    layout::Layout,
    recovery::checkpoint::batch::{Attempt, Request},
    sender::{Error, Sender},
};
use std::io::{self, Read, Seek, Write};

const HEADER: usize = 44;
const END: usize = 40;

enum Frame {
    Request(Request),
    End { attempt: Attempt, last_number: u64 },
}

fn identity(attempt: Attempt, number: u64) -> [u8; END] {
    let mut bytes = [0; END];
    bytes[..16].copy_from_slice(&attempt.job.to_be_bytes());
    bytes[16..32].copy_from_slice(&attempt.nonce.to_be_bytes());
    bytes[32..].copy_from_slice(&number.to_be_bytes());
    bytes
}

fn header(request: Request) -> [u8; HEADER] {
    let mut bytes = [0; HEADER];
    bytes[..END].copy_from_slice(&identity(request.attempt, request.number));
    bytes[END..].copy_from_slice(&request.index.to_be_bytes());
    bytes
}

fn read<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn write_frame(mut output: impl Write, body: &[u8]) -> io::Result<()> {
    output.write_all(&(body.len() as u32).to_be_bytes())?;
    output.write_all(body)?;
    output.flush()
}

pub fn request(output: impl Write, request: Request) -> io::Result<()> {
    write_frame(output, &header(request))
}

/// End the request stream so the sender can confirm without EOF.
pub fn finish(output: impl Write, attempt: Attempt, last_number: u64) -> io::Result<()> {
    write_frame(output, &identity(attempt, last_number))
}

fn read_frame(mut input: impl Read) -> io::Result<Frame> {
    let end = match u32::from_be_bytes(read(&mut input)?) as usize {
        HEADER => false,
        END => true,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let attempt = Attempt {
        job: u128::from_be_bytes(read(&mut input)?),
        nonce: u128::from_be_bytes(read(&mut input)?),
    };
    let number = u64::from_be_bytes(read(&mut input)?);
    Ok(if end {
        Frame::End {
            attempt,
            last_number: number,
        }
    } else {
        Frame::Request(Request {
            attempt,
            number,
            index: u32::from_be_bytes(read(&mut input)?),
        })
    })
}

fn answer<R: Read + Seek>(
    output: &mut impl Write,
    request: Request,
    sender: &mut Sender<'_, R>,
) -> Result<(), Error> {
    let bytes = sender.serve(request)?;
    write_reply(output, request, bytes).map_err(|e| sender.transport_error(e))
}

/// Serve one request. An end frame here is invalid and closes the sender.
pub fn serve<R: Read + Seek>(
    input: impl Read,
    mut output: impl Write,
    sender: &mut Sender<'_, R>,
) -> Result<(), Error> {
    match read_frame(input).map_err(|e| sender.transport_error(e))? {
        Frame::Request(request) => answer(&mut output, request, sender),
        Frame::End { .. } => Err(sender.transport_error(io::ErrorKind::InvalidData.into())),
    }
}

/// Serve requests until an end frame, reading nothing after it.
pub fn serve_all<R: Read + Seek>(
    mut input: impl Read,
    mut output: impl Write,
    sender: &mut Sender<'_, R>,
) -> Result<(), Error> {
    loop {
        match read_frame(&mut input).map_err(|e| sender.transport_error(e))? {
            Frame::Request(request) => answer(&mut output, request, sender)?,
            Frame::End {
                attempt,
                last_number,
            } => return sender.finish(attempt, last_number),
        }
    }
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

    #[test]
    fn request_and_end_frames_preserve_full_width_fields_and_boundaries() {
        let expected = Request {
            attempt: Attempt {
                job: (1 << 127) | 7,
                nonce: (1 << 96) | 9,
            },
            number: (1 << 63) | 3,
            index: 0x0102_0304,
        };
        let mut body = Vec::new();
        body.extend_from_slice(&expected.attempt.job.to_be_bytes());
        body.extend_from_slice(&expected.attempt.nonce.to_be_bytes());
        body.extend_from_slice(&expected.number.to_be_bytes());
        let mut end = 40_u32.to_be_bytes().to_vec();
        end.extend_from_slice(&body);
        let mut data = 44_u32.to_be_bytes().to_vec();
        data.extend_from_slice(&body);
        data.extend_from_slice(&expected.index.to_be_bytes());

        let wire = frames(&[expected], Some((expected.attempt, expected.number)));
        assert_eq!(wire, [data.as_slice(), end.as_slice()].concat());
        let mut input = &wire[..];
        assert!(matches!(read_frame(&mut input), Ok(Frame::Request(r)) if r == expected));
        assert_eq!(input, end);
        assert!(matches!(
            read_frame(&mut input),
            Ok(Frame::End { attempt, last_number })
                if attempt == expected.attempt && last_number == expected.number
        ));
        assert!(input.is_empty());

        for frame in [data, end] {
            for cut in 0..frame.len() {
                assert!(matches!(
                    read_frame(&frame[..cut]),
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof
                ));
            }
        }
    }

    #[test]
    fn invalid_frame_length_consumes_only_the_prefix() {
        for length in [0_u32, 39, 41, 42, 43, 45, u32::MAX] {
            let mut wire = length.to_be_bytes().to_vec();
            wire.extend_from_slice(b"untouched");
            let mut input = &wire[..];
            assert!(matches!(
                read_frame(&mut input),
                Err(e) if e.kind() == ErrorKind::InvalidData
            ));
            assert_eq!(input, b"untouched");
        }
    }

    const REQUEST: Request = Request {
        attempt: Attempt { job: 7, nonce: 9 },
        number: 1,
        index: 0,
    };

    #[test]
    fn reject_mismatched_records_before_reading_payload() {
        let layout = Layout::new(2).unwrap();
        let mut reply = [0; 50];
        reply[15] = 7;
        reply[31] = 9;
        reply[39] = 1;
        reply[47] = 2;
        reply[48..].copy_from_slice(b"ab");
        for field in 0..48 {
            let mut wrong = reply;
            wrong[field] ^= 1;
            let mut input = &wrong[..];
            assert_eq!(
                read_reply(&mut input, REQUEST, layout).unwrap_err().kind(),
                ErrorKind::InvalidData,
                "byte {field}"
            );
            let consumed = if field < 44 { 44 } else { 48 };
            assert_eq!(input, &wrong[consumed..], "byte {field}");
        }
        for length in [0, 1] {
            let mut short = reply;
            short[47] = length;
            let mut input = &short[..];
            assert_eq!(
                read_reply(&mut input, REQUEST, layout).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
            assert_eq!(input, b"ab");
        }
        for cut in 0..reply.len() {
            assert_eq!(
                read_reply(&reply[..cut], REQUEST, layout)
                    .unwrap_err()
                    .kind(),
                ErrorKind::UnexpectedEof,
                "cut {cut}"
            );
        }
    }

    #[test]
    fn reply_reader_checks_the_index_before_input_and_stops_at_the_tail() {
        let layout = Layout::new(u64::from(crate::layout::CHUNK_SIZE) + 2).unwrap();
        let tail = Request {
            index: 1,
            ..REQUEST
        };
        let mut wire = Vec::new();
        write_reply(&mut wire, tail, b"ab").unwrap();
        assert_eq!(&wire[40..44], &1_u32.to_be_bytes());
        wire.extend_from_slice(b"next");
        let mut input = &wire[..];
        let invalid = Request {
            index: 2,
            ..REQUEST
        };
        assert_eq!(
            read_reply(&mut input, invalid, layout).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(input, &wire[..]);
        assert_eq!(read_reply(&mut input, tail, layout).unwrap(), b"ab");
        assert_eq!(input, b"next");
    }

    fn frames(requests: &[Request], end: Option<(Attempt, u64)>) -> Vec<u8> {
        let mut bytes = Vec::new();
        for &r in requests {
            request(&mut bytes, r).unwrap();
        }
        if let Some((attempt, last)) = end {
            finish(&mut bytes, attempt, last).unwrap();
        }
        bytes
    }

    #[test]
    fn serve_all_reads_through_the_end_and_leaves_later_bytes() {
        use crate::manifest::Manifest;
        use std::io::Cursor;

        let mut source = Cursor::new(&b"x"[..]);
        let encoded = crate::plan::plan(&mut source, Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        for (requests, last) in [(&[][..], 0), (&[REQUEST][..], 1)] {
            let mut input = frames(requests, Some((REQUEST.attempt, last)));
            input.extend_from_slice(b"next");
            let mut rest = &input[..];
            let mut output = Vec::new();
            let mut sender = Sender::new(&mut source, &manifest, REQUEST.attempt);
            serve_all(&mut rest, &mut output, &mut sender).unwrap();
            assert_eq!(rest, b"next");
            let mut replies = &output[..];
            for &r in requests {
                assert_eq!(
                    read_reply(&mut replies, r, Layout::new(1).unwrap()).unwrap(),
                    b"x"
                );
            }
            assert!(replies.is_empty());
            let late = Request {
                number: 2,
                ..REQUEST
            };
            assert!(matches!(sender.serve(late), Err(Error::Inactive)));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_matching_end_lets_transfer_confirm() -> io::Result<()> {
        use crate::sender::linux::{self, Source};
        use std::fs::{self, File};

        let path = std::env::temp_dir().join(format!("lucifer-serve-all-{}", std::process::id()));
        File::create_new(&path)?.write_all(b"x")?;
        let other = Attempt {
            nonce: 10,
            ..REQUEST.attempt
        };
        let normal = frames(&[REQUEST], Some((REQUEST.attempt, 1)));
        type Check = fn(&Result<(), Error>) -> bool;
        let eof: Check =
            |r| matches!(r, Err(Error::Transport(e)) if e.kind() == ErrorKind::UnexpectedEof);
        let cases: [(Vec<u8>, Check); 8] = [
            (Vec::new(), eof),
            (frames(&[], Some((REQUEST.attempt, 0))), Result::is_ok),
            (normal.clone(), Result::is_ok),
            (frames(&[REQUEST], Some((REQUEST.attempt, 0))), |r| {
                matches!(r, Err(Error::WrongEnd))
            }),
            (frames(&[REQUEST], Some((REQUEST.attempt, 2))), |r| {
                matches!(r, Err(Error::WrongEnd))
            }),
            (frames(&[REQUEST], Some((other, 1))), |r| {
                matches!(r, Err(Error::WrongAttempt))
            }),
            (normal[..normal.len() - 1].to_vec(), eof),
            (frames(&[REQUEST], None), eof),
        ];
        for (case, (input, expected)) in cases.into_iter().enumerate() {
            let mut served = None;
            let result = Source::plan(File::open(&path)?, None).unwrap().transfer(
                REQUEST.attempt,
                |sender| {
                    served = Some(serve_all(&input[..], io::sink(), sender));
                    Ok(())
                },
                || fs::symlink_metadata(&path),
            );
            let served = served.unwrap();
            assert!(expected(&served), "case {case}");
            if served.is_ok() {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(linux::Error::Send(Error::Inactive))),
                    "case {case}"
                );
            }
        }
        fs::remove_file(path)
    }

    #[test]
    fn changed_or_short_chunk_writes_no_reply_and_leaves_the_end_unread() {
        use crate::{manifest::Manifest, plan::plan};
        use std::io::Cursor;

        let layout = Layout::new(3).unwrap();
        let encoded = plan(&mut &b"abc"[..], layout, None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let end = (REQUEST.attempt, REQUEST.number);
        let input = frames(&[REQUEST], Some(end));
        let trailer = frames(&[], Some(end));
        for data in [b"axc".as_slice(), b"ab"] {
            let mut source = Cursor::new(data);
            let mut sender = Sender::new(&mut source, &manifest, REQUEST.attempt);
            let mut rest = &input[..];
            let mut output = Vec::new();
            assert!(matches!(
                serve_all(&mut rest, &mut output, &mut sender),
                Err(Error::SourceChanged)
            ));
            assert!(output.is_empty());
            assert_eq!(rest, trailer);
            assert!(matches!(sender.serve(REQUEST), Err(Error::Inactive)));
        }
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

        let mut sender = Sender::new(&mut source, &manifest, REQUEST.attempt);
        let end = frames(&[], Some((REQUEST.attempt, 0)));
        assert!(matches!(
            serve(&end[..], io::sink(), &mut sender),
            Err(Error::Transport(e)) if e.kind() == ErrorKind::InvalidData
        ));
        assert!(matches!(sender.serve(REQUEST), Err(Error::Inactive)));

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
