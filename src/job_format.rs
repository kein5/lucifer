use crate::recovery::journal::header;
use std::io::{self, Read};

const MAGIC: &[u8] = b"XFERJOB\x01";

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

pub fn start_record(plan: &[u8]) -> [u8; blake3::OUT_LEN] {
    blake3::derive_key("lucifer xfer pending job start v1", plan)
}

impl JobState {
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
