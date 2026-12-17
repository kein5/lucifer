use crate::{
    manifest::Manifest,
    recovery::reconcile::{Binding, Direction},
};
use std::io;

pub struct Header<'a> {
    pub binding: Binding<'a>,
    pub manifest: Manifest<'a>,
    pub consumed: usize,
}

const MAGIC: &[u8; 4] = b"LJB1";
pub const MAX_HEADER: usize = 10 * 1024 * 1024;

fn fields<'a>(binding: &Binding<'a>) -> [&'a [u8]; 5] {
    [
        binding.initiator,
        binding.agent,
        binding.source,
        binding.parent,
        binding.final_name.as_bytes(),
    ]
}

pub(crate) fn encoded_len(binding: &Binding, canonical_len: usize) -> io::Result<usize> {
    let invalid = io::ErrorKind::InvalidInput;
    let fixed = 4 + 4 + 16 + 1 + 32 + 1 + binding.expected.as_slice().len() * 32 + 32;
    let mut size = canonical_len.checked_add(fixed).ok_or(invalid)?;
    for field in fields(binding) {
        size = size
            .checked_add(4)
            .and_then(|n| n.checked_add(field.len()))
            .filter(|n| *n <= MAX_HEADER)
            .ok_or(invalid)?;
    }
    Ok(size)
}

/// Encode one no-replace job from validated identities and canonical manifest bytes.
/// LJB1 stores the total record length as a big-endian u32 after the magic.
/// The length includes the trailing BLAKE3 checksum of all preceding bytes.
pub fn encode(binding: &Binding, canonical: &[u8]) -> io::Result<Vec<u8>> {
    let invalid = io::ErrorKind::InvalidInput;
    let manifest = Manifest::parse(canonical, None).map_err(|_| invalid)?;
    binding.validate_manifest(&manifest).map_err(|_| invalid)?;
    let size = encoded_len(binding, canonical.len())?;
    let mut bytes = Vec::with_capacity(size);
    bytes.extend(MAGIC);
    bytes.extend((size as u32).to_be_bytes());
    bytes.extend(binding.job.to_be_bytes());
    bytes.push(match binding.direction {
        Direction::Push => 1,
        Direction::Pull => 2,
    });
    bytes.extend(binding.manifest_id);
    bytes.push(u8::from(binding.expected.is_some()));
    if let Some(expected) = binding.expected {
        bytes.extend(expected);
    }
    for field in fields(binding) {
        bytes.extend((field.len() as u32).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes.extend_from_slice(canonical);
    bytes.extend(blake3::hash(&bytes).as_bytes());
    Ok(bytes)
}

const INVALID: io::ErrorKind = io::ErrorKind::InvalidData;

fn take<const N: usize>(input: &mut &[u8]) -> io::Result<[u8; N]> {
    let (value, rest) = input.split_first_chunk().ok_or(INVALID)?;
    *input = rest;
    Ok(*value)
}

fn field<'a>(input: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let len = u32::from_be_bytes(take(input)?) as usize;
    let (value, rest) = input.split_at_checked(len).ok_or(INVALID)?;
    *input = rest;
    Ok(value)
}

/// Read one header, leaving later records at `bytes[header.consumed..]`.
/// The caller must compare the saved binding with the authenticated request.
pub fn decode(bytes: &[u8]) -> io::Result<Header<'_>> {
    let mut prefix = bytes.strip_prefix(MAGIC).ok_or(INVALID)?;
    let consumed = u32::from_be_bytes(take(&mut prefix)?) as usize;
    if consumed > MAX_HEADER {
        return Err(INVALID.into());
    }
    let (body, checksum) = bytes
        .get(..consumed)
        .and_then(|record| record.split_last_chunk::<32>())
        .ok_or(INVALID)?;
    if blake3::hash(body).as_bytes() != checksum {
        return Err(INVALID.into());
    }
    let mut input = body.get(8..).ok_or(INVALID)?;
    let binding = Binding {
        job: u128::from_be_bytes(take(&mut input)?),
        direction: match take(&mut input)? {
            [1] => Direction::Push,
            [2] => Direction::Pull,
            _ => return Err(INVALID.into()),
        },
        manifest_id: take(&mut input)?,
        expected: match take(&mut input)? {
            [0] => None,
            [1] => Some(take(&mut input)?),
            _ => return Err(INVALID.into()),
        },
        initiator: field(&mut input)?,
        agent: field(&mut input)?,
        source: field(&mut input)?,
        parent: field(&mut input)?,
        final_name: std::str::from_utf8(field(&mut input)?).map_err(|_| INVALID)?,
        no_replace: true,
    };
    let manifest = Manifest::parse(input, None).map_err(|_| INVALID)?;
    binding.validate_manifest(&manifest).map_err(|_| INVALID)?;
    Ok(Header {
        binding,
        manifest,
        consumed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{layout::Layout, manifest, recovery::journal};

    fn fixture() -> (Binding<'static>, Vec<u8>) {
        let canonical = manifest::encode(Layout::new(3).unwrap(), &[7; 32], &[[7; 32]]).unwrap();
        let binding = Binding {
            job: u128::MAX,
            initiator: b"alice",
            agent: b"server",
            direction: Direction::Pull,
            source: b"data/\xff",
            parent: b"private",
            final_name: "転送",
            manifest_id: Manifest::parse(&canonical, None).unwrap().id(),
            expected: Some([7; 32]),
            no_replace: true,
        };
        (binding, canonical)
    }

    #[test]
    fn restores_the_job_and_leaves_the_first_delta_for_replay() {
        let (binding, canonical) = fixture();
        for job in [
            binding,
            Binding {
                direction: Direction::Push,
                expected: None,
                ..binding
            },
        ] {
            let mut bytes = encode(&job, &canonical).unwrap();
            assert_eq!(encoded_len(&job, canonical.len()).unwrap(), bytes.len());
            bytes.extend(journal::encode(Layout::new(3).unwrap(), 1, &[0]).unwrap());
            let header = decode(&bytes).unwrap();
            assert!(header.binding == job);
            assert_eq!(header.manifest.id(), job.manifest_id);
            let replay =
                journal::replay(header.manifest.layout(), 0, &bytes[header.consumed..]).unwrap();
            assert_eq!(replay.recorded, [0]);
        }
    }

    #[test]
    fn rejects_incomplete_damaged_and_rechecksummed_mismatched_jobs() {
        let (binding, canonical) = fixture();
        let mut bytes = encode(&binding, &canonical).unwrap();
        for end in 0..bytes.len() {
            assert!(decode(&bytes[..end]).is_err());
        }
        let (_, checksum) = bytes.split_last_chunk_mut::<32>().unwrap();
        checksum[0] ^= 1;
        assert!(decode(&bytes).is_err());

        let (body, checksum) = bytes.split_last_chunk_mut::<32>().unwrap();
        *body.last_mut().unwrap() ^= 1;
        *checksum = *blake3::hash(body).as_bytes();
        assert!(decode(&bytes).is_err());
        assert!(
            encode(
                &Binding {
                    no_replace: false,
                    ..binding
                },
                &canonical
            )
            .is_err()
        );
    }
}
