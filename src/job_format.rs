use crate::recovery::{journal::header, reconcile::Direction};
use std::io::{self, Read};

const MAGIC: &[u8] = b"XFERJOB\x01";

pub fn copy_request(
    direction: Direction,
    absolute_local: &[u8],
    alias: &str,
    remote: &str,
) -> Vec<u8> {
    let mut request = b"LRQ1".to_vec();
    request.push(match direction {
        Direction::Push => 1,
        Direction::Pull => 2,
    });
    for field in [absolute_local, alias.as_bytes(), remote.as_bytes()] {
        request.extend((field.len() as u64).to_be_bytes());
        request.extend_from_slice(field);
    }
    request
}

#[cfg(any(windows, test))]
pub fn windows_copy_request(
    direction: Direction,
    local: &std::ffi::OsStr,
    cwd: &std::ffi::OsStr,
    alias: &str,
    remote: &str,
) -> io::Result<Vec<u8>> {
    use crate::windows_path::{local_parts, under_directory};
    let (drive, name) = local_parts(local).ok_or(io::ErrorKind::InvalidInput)?;
    let (drive, name) = match drive {
        Some(drive) => (drive, name.replace('\\', "/")),
        None => under_directory(cwd, name).ok_or(io::ErrorKind::InvalidInput)?,
    };
    let absolute = format!("{}:/{name}", char::from(drive.to_ascii_uppercase()));
    Ok(copy_request(direction, absolute.as_bytes(), alias, remote))
}

pub fn record(id: [u8; 16], request: &[u8]) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend(id);
    bytes.extend((request.len() as u64).to_be_bytes());
    bytes.extend(request);
    bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    bytes
}

pub fn read_id(index: &mut impl Read, request: &[u8]) -> io::Result<[u8; 16]> {
    let mut header = [0; MAGIC.len()];
    let mut id = [0; 16];
    index.read_exact(&mut header)?;
    index.read_exact(&mut id)?;
    let expected = record(id, request);
    let mut tail = Vec::new();
    let body = &expected[header.len() + id.len()..];
    index.take(body.len() as u64).read_to_end(&mut tail)?;
    if header != MAGIC || tail != body {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(id)
}

pub enum JobState {
    Requested,
    Planned(Vec<u8>),
    Started(Vec<u8>),
}

/// How a retry continues before connecting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    /// No receiver may have acted. Send a new transfer request.
    Transfer,
    /// The receiver may have acted. Query the saved job before any resend.
    Query,
}

pub fn start_record(plan: &[u8]) -> [u8; blake3::OUT_LEN] {
    blake3::derive_key("lucifer xfer pending job start v1", plan)
}

impl JobState {
    /// Compare the saved binding with the authenticated request before using the plan.
    pub fn plan(&self) -> io::Result<Option<header::Header<'_>>> {
        match self {
            Self::Requested => Ok(None),
            Self::Planned(plan) | Self::Started(plan) => header::decode(plan).map(Some),
        }
    }

    /// Return `AlreadyExists` before connecting if the saved hash differs in presence or value.
    pub fn retry(&self, expected: Option<crate::manifest::Digest>) -> io::Result<Retry> {
        if self
            .plan()?
            .is_some_and(|plan| plan.binding.expected != expected)
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(match self {
            Self::Requested | Self::Planned(_) => Retry::Transfer,
            Self::Started(_) => Retry::Query,
        })
    }

    pub fn read(index: &mut impl Read, job: u128) -> io::Result<Self> {
        let mut bytes = Vec::new();
        index
            .take((header::MAX_HEADER + blake3::OUT_LEN + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.is_empty() {
            return Ok(Self::Requested);
        }
        let saved = header::decode(&bytes)?;
        if saved.binding.job != job {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let len = saved.consumed;
        let (plan, tail) = bytes.split_at(len);
        if tail.is_empty() {
            return Ok(Self::Planned(bytes));
        }
        if tail != start_record(plan) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        bytes.truncate(len);
        Ok(Self::Started(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_retries_use_the_same_absolute_utf8_request() {
        let expected =
            b"LRQ1\x02\0\0\0\0\0\0\0\x08D:/a/\xe7\x8c\xab\0\0\0\0\0\0\0\x01h\0\0\0\0\0\0\0\x02in";
        for local in [r"d:\a\猫", "D:/a/猫", r".\猫"] {
            let bytes =
                windows_copy_request(Direction::Pull, local.as_ref(), r"d:\a".as_ref(), "h", "in")
                    .unwrap();
            assert_eq!(bytes, expected);
        }
    }
}
