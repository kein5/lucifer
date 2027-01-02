//! After accepting a new push on authenticated SSH, finish request 1 before manifest 2.
//! SRCE carries 64 bytes: a BLAKE3 identifier for the local source, then a BLAKE3
//! derive-key digest (context `lucifer xfer push principals v1`) of the BE u128 job
//! and nonce followed by each principal as a BE u64 length and its bytes, initiator first.
//! The agent answers PRNT with the authorized parent identity only when that digest
//! matches its own principals. Neither frame grants permission to start.

use crate::manifest::{Digest, Manifest};
use crate::recovery::{
    checkpoint::batch::Attempt,
    journal::header,
    reconcile::{Binding, Direction},
};
use std::io::{self, Read, Write};

/// Both authenticated principals of one push, as each side resolved them.
#[derive(Clone, Copy)]
pub struct Principals<'a> {
    pub initiator: &'a [u8],
    pub agent: &'a [u8],
}

pub struct PushBinding {
    pub source: [u8; 32],
    pub parent: [u8; 16],
}

impl PushBinding {
    pub fn binding<'a>(
        &'a self,
        job: u128,
        principals: Principals<'a>,
        remote: &'a str,
        manifest: &Manifest<'_>,
        expected: Option<Digest>,
    ) -> Binding<'a> {
        Binding {
            job,
            initiator: principals.initiator,
            agent: principals.agent,
            direction: Direction::Push,
            source: &self.source,
            parent: &self.parent,
            final_name: remote.rsplit('/').next().unwrap(),
            manifest_id: manifest.id(),
            expected,
            no_replace: true,
        }
    }
}

/// Supply the validated canonical local path. Use both returned fields in the saved plan.
pub fn initiate(
    attempt: Attempt,
    principals: Principals<'_>,
    source: &[u8],
    input: &mut impl Read,
    output: &mut impl Write,
) -> io::Result<PushBinding> {
    if source.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let source = source_id(source);
    let parent = exchange(attempt, principals, source, input, output)?;
    Ok(PushBinding { source, parent })
}

pub(crate) fn source_id(source: &[u8]) -> [u8; 32] {
    blake3::derive_key("lucifer xfer push source v1", source)
}

fn exchange(
    attempt: Attempt,
    principals: Principals<'_>,
    source: [u8; 32],
    input: &mut impl Read,
    output: &mut impl Write,
) -> io::Result<[u8; 16]> {
    let frame = [source, principals.digest(attempt)];
    send(output, attempt, b"SRCE", frame.as_flattened())?;
    receive(input, attempt, b"PRNT")
}

/// Check the saved plan against the authenticated request before negotiating a
/// started push query. Call this after request 1 succeeds. SRCE
/// repeats the saved source and PRNT must return the saved parent. Manifest 2
/// resends the saved manifest and result 3 answers. A plan for another job or
/// direction, or with a malformed source, fails with `InvalidInput` before SRCE.
pub fn query_saved_push(
    attempt: Attempt,
    plan: &crate::recovery::journal::header::Header<'_>,
    input: &mut impl Read,
    output: &mut impl Write,
) -> io::Result<crate::recovery::checkpoint::confirmation::QueryResult> {
    use crate::{
        manifest::wire,
        recovery::{checkpoint::confirmation, reconcile::Direction},
    };
    let binding = &plan.binding;
    let source = match <[u8; 32]>::try_from(binding.source) {
        Ok(source) if binding.job == attempt.job && binding.direction == Direction::Push => source,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let principals = Principals {
        initiator: binding.initiator,
        agent: binding.agent,
    };
    let parent = exchange(attempt, principals, source, input, output)?;
    if parent.as_slice() != binding.parent {
        return Err(io::ErrorKind::InvalidData.into());
    }
    wire::write(output, attempt, 2, &plan.manifest)?;
    confirmation::read_result(input, attempt, 3, &plan.manifest)
}

/// Supply the identity of the authorized destination parent and publish under
/// that same parent. The returned source is opaque to the agent.
/// A source bound to other principals fails with `InvalidData` before PRNT.
#[cfg(any(target_os = "linux", windows))]
pub fn accept(
    attempt: Attempt,
    principals: Principals<'_>,
    parent: &[u8; 16],
    input: &mut impl Read,
    output: &mut impl Write,
) -> io::Result<[u8; 32]> {
    let frame: [u8; 64] = receive(input, attempt, b"SRCE")?;
    let (source, digest) = frame.split_first_chunk().unwrap();
    if digest != principals.digest(attempt) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    send(output, attempt, b"PRNT", parent)?;
    Ok(*source)
}

impl Principals<'_> {
    /// Check the indexed request before querying. The index must match the full remote path.
    /// The query must still compare PRNT with the saved parent.
    pub fn check_saved_push(
        &self,
        job: u128,
        source: &[u8; 32],
        remote: &str,
        expected: Option<Digest>,
        plan: &header::Header<'_>,
    ) -> io::Result<()> {
        let request = Binding {
            job,
            initiator: self.initiator,
            agent: self.agent,
            direction: Direction::Push,
            source,
            parent: plan.binding.parent,
            final_name: remote.rsplit('/').next().unwrap(),
            manifest_id: plan.manifest.id(),
            expected,
            no_replace: true,
        };
        if plan.binding != request {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(())
    }

    fn digest(&self, attempt: Attempt) -> [u8; 32] {
        let mut material = attempt.job.to_be_bytes().to_vec();
        material.extend(attempt.nonce.to_be_bytes());
        for principal in [self.initiator, self.agent] {
            material.extend((principal.len() as u64).to_be_bytes());
            material.extend(principal);
        }
        blake3::derive_key("lucifer xfer push principals v1", &material)
    }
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

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn only_a_complete_source_frame_receives_the_parent() -> io::Result<()> {
        let attempt = Attempt { job: 1, nonce: 2 };
        let principals = Principals {
            initiator: b"client",
            agent: b"server",
        };
        let parent = [7; 16];
        let mut reply = Vec::new();
        send(&mut reply, attempt, b"PRNT", &parent)?;
        let mut frame = Vec::new();
        let push = initiate(
            attempt,
            principals,
            b"/client/source",
            &mut reply.as_slice(),
            &mut frame,
        )?;
        assert_eq!(push.parent, parent);
        for cut in 0..frame.len() {
            let mut output = Vec::new();
            let error = accept(
                attempt,
                principals,
                &parent,
                &mut &frame[..cut],
                &mut output,
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "cut {cut}");
            assert!(output.is_empty(), "cut {cut}");
        }

        let reversed = Principals {
            initiator: principals.agent,
            agent: principals.initiator,
        };
        let mut rejected = Vec::new();
        let error = accept(
            attempt,
            reversed,
            &parent,
            &mut frame.as_slice(),
            &mut rejected,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(rejected.is_empty());

        frame.extend_from_slice(b"next");
        let mut input = frame.as_slice();
        let mut output = Vec::new();
        let source = accept(attempt, principals, &parent, &mut input, &mut output)?;
        assert_eq!(source, push.source);
        assert_eq!(output, reply);
        assert_eq!(input, b"next");
        Ok(())
    }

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
        let principals = Principals {
            initiator: b"client",
            agent: b"server",
        };
        let mut output = Vec::new();
        let result = initiate(
            attempt,
            principals,
            b"/client/source",
            &mut &reply[..],
            &mut output,
        );
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidData));
        assert_eq!(output.len(), 112);
        assert_eq!(&output[44..48], b"SRCE");
        assert!(!output.windows(14).any(|w| w == b"/client/source"));
    }

    #[test]
    fn windows_push_saves_the_binding_its_query_checks() {
        use crate::{job_format::WindowsPushSource, layout::Layout, manifest};

        let source = WindowsPushSource::resolve(r".\猫".as_ref(), r"d:\a".as_ref()).unwrap();
        let attempt = Attempt { job: 5, nonce: 9 };
        let principals = Principals {
            initiator: b"alice",
            agent: b"server",
        };
        let mut reply = Vec::new();
        send(&mut reply, attempt, b"PRNT", &[7; 16]).unwrap();
        let push = initiate(
            attempt,
            principals,
            "D:/a/猫".as_bytes(),
            &mut &reply[..],
            &mut Vec::new(),
        )
        .unwrap();
        let canonical = manifest::encode(Layout::new(3).unwrap(), &[8; 32], &[[8; 32]]).unwrap();
        let expected = Some([8; 32]);
        let parsed = manifest::Manifest::parse(&canonical, expected.as_ref()).unwrap();
        let remote = "in/dir/file";
        let binding = push.binding(attempt.job, principals, remote, &parsed, expected);
        let saved = header::encode(&binding, &canonical).unwrap();
        let plan = header::decode(&saved).unwrap();
        assert!(plan.binding == binding);
        assert_eq!(plan.binding.final_name, "file");
        assert_eq!(plan.binding.parent, [7; 16]);
        principals
            .check_saved_push(attempt.job, &source.source_id(), remote, expected, &plan)
            .unwrap();
    }
}
