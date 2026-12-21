use super::PARTIAL_PREFIX;
use crate::{
    manifest::Manifest,
    recovery::{journal::header, reconcile::Binding},
};
use std::io;

const MAGIC: &[u8; 4] = b"LST1";
const NAME: usize = PARTIAL_PREFIX.len() + 32;
const BODY: usize = MAGIC.len() + NAME + 16;
pub const STAGE_BYTES: usize = BODY + 32;

pub struct ReceiverHeader<'a> {
    pub binding: Binding<'a>,
    pub manifest: Manifest<'a>,
    pub name: &'a str,
    pub identity: [u8; 16],
    pub consumed: usize,
}

pub(crate) fn validate_name(name: &str) -> io::Result<()> {
    let suffix = name
        .strip_prefix(PARTIAL_PREFIX)
        .ok_or(io::ErrorKind::InvalidInput)?;
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

/// Append the stage identity to LJB1. The checksum covers both records.
pub fn encode(
    request: &Binding,
    canonical: &[u8],
    name: &str,
    identity: impl FnOnce() -> io::Result<[u8; 16]>,
) -> io::Result<Vec<u8>> {
    validate_name(name)?;
    let identity = identity()?;
    let mut bytes = header::encode(request, canonical)?;
    bytes.reserve_exact(STAGE_BYTES);
    bytes.extend(MAGIC);
    bytes.extend_from_slice(name.as_bytes());
    bytes.extend(identity);
    bytes.extend(blake3::hash(&bytes).as_bytes());
    Ok(bytes)
}

/// Return the saved binding for the store to compare with the authenticated request
/// before reopening the stage and checking its identity.
pub fn decode(bytes: &[u8]) -> io::Result<ReceiverHeader<'_>> {
    let invalid = io::ErrorKind::InvalidData;
    let job = header::decode(bytes)?;
    let consumed = job.consumed + STAGE_BYTES;
    let (body, checksum) = bytes
        .get(..consumed)
        .ok_or(invalid)?
        .split_last_chunk::<32>()
        .ok_or(invalid)?;
    if blake3::hash(body).as_bytes() != checksum {
        return Err(invalid.into());
    }
    let fields = body[job.consumed..].strip_prefix(MAGIC).ok_or(invalid)?;
    let (name, identity) = fields.split_last_chunk::<16>().ok_or(invalid)?;
    let name = std::str::from_utf8(name).map_err(|_| invalid)?;
    validate_name(name).map_err(|_| invalid)?;
    Ok(ReceiverHeader {
        binding: job.binding,
        manifest: job.manifest,
        name,
        identity: *identity,
        consumed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{layout::Layout, manifest, recovery::reconcile::Direction};

    #[test]
    fn preserves_all_stage_identity_bytes_and_checks_the_name_before_lookup() -> io::Result<()> {
        let canonical = manifest::encode(Layout::new(3).unwrap(), &[7; 32], &[[7; 32]]).unwrap();
        let binding = Binding {
            job: 1,
            initiator: b"alice",
            agent: b"server",
            direction: Direction::Pull,
            source: b"data",
            parent: &[1; 16],
            final_name: "final",
            manifest_id: Manifest::parse(&canonical, None).unwrap().id(),
            expected: None,
            no_replace: true,
        };
        let name = ".lucifer-partial-0123456789abcdef0123456789abcdef";
        let identity = 0x8070605040302010ffeeddccbbaa9988_u128.to_be_bytes();
        let bytes = encode(&binding, &canonical, name, || Ok(identity))?;
        let start = header::decode(&bytes)?.consumed;
        assert_eq!(&bytes[start + 4 + name.len()..bytes.len() - 32], &identity);
        assert_eq!(decode(&bytes)?.identity, identity);
        let error = encode(&binding, &canonical, &name.to_uppercase(), || panic!()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        Ok(())
    }
}
