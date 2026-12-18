//! After accepting a new push on authenticated SSH, finish request 1 before manifest 2.
//! SRCE carries a BLAKE3 identifier for the local source. PRNT returns the authorized
//! parent identity. Neither frame grants permission to start.

use crate::recovery::checkpoint::{batch::Attempt, publication::linux::RootedDestination};
use std::io::{self, Read, Write};

pub struct PushBinding {
    pub source: [u8; 32],
    pub parent: [u8; 16],
}

/// Supply the validated canonical local path. Use both returned fields in the saved plan.
pub fn initiate(
    attempt: Attempt,
    source: &[u8],
    input: &mut impl Read,
    output: &mut impl Write,
) -> io::Result<PushBinding> {
    if source.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let source = blake3::derive_key("lucifer xfer push source v1", source);
    send(output, attempt, b"SRCE", &source)?;
    let parent = receive(input, attempt, b"PRNT")?;
    Ok(PushBinding { source, parent })
}

/// Keep the same destination for publication. The returned source is opaque to the agent.
pub fn accept(
    attempt: Attempt,
    destination: &RootedDestination<'_>,
    input: &mut impl Read,
    output: &mut impl Write,
) -> io::Result<[u8; 32]> {
    let source = receive(input, attempt, b"SRCE")?;
    send(output, attempt, b"PRNT", destination.parent_id())?;
    Ok(source)
}

fn header(attempt: Attempt, tag: &[u8; 4], size: usize) -> [u8; 48] {
    let mut bytes = [0; 48];
    bytes[..4].copy_from_slice(&((44 + size) as u32).to_be_bytes());
    bytes[4..20].copy_from_slice(&attempt.job.to_be_bytes());
    bytes[20..36].copy_from_slice(&attempt.nonce.to_be_bytes());
    bytes[36..44].copy_from_slice(&1u64.to_be_bytes());
    bytes[44..].copy_from_slice(tag);
    bytes
}

fn send(output: &mut impl Write, attempt: Attempt, tag: &[u8; 4], value: &[u8]) -> io::Result<()> {
    output.write_all(&header(attempt, tag, value.len()))?;
    output.write_all(value)?;
    output.flush()
}

fn receive<const N: usize>(
    input: &mut impl Read,
    attempt: Attempt,
    tag: &[u8; 4],
) -> io::Result<[u8; N]> {
    let expected = header(attempt, tag, N);
    let mut bytes = [0; 48];
    input.read_exact(&mut bytes[..4])?;
    if bytes[..4] != expected[..4] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    input.read_exact(&mut bytes[4..])?;
    if bytes != expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut value = [0; N];
    input.read_exact(&mut value)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_rejects_parent_from_another_attempt_before_manifest() {
        let attempt = Attempt { job: 1, nonce: 2 };
        let mut reply = Vec::new();
        reply.extend(60u32.to_be_bytes());
        reply.extend(1u128.to_be_bytes());
        reply.extend(3u128.to_be_bytes());
        reply.extend(1u64.to_be_bytes());
        reply.extend(b"PRNT");
        reply.extend([0; 16]);
        let mut output = Vec::new();
        let result = initiate(attempt, b"/client/source", &mut &reply[..], &mut output);
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidData));
        assert_eq!(output.len(), 80);
        assert_eq!(&output[44..48], b"SRCE");
        assert!(!output.windows(14).any(|w| w == b"/client/source"));
    }
}
