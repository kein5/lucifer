//! The initiator's private index of pending transfers.

use crate::linux::{
    create_private, lookup, nonce, reopen_private, validate_directory, validate_private,
};
use std::{
    ffi::CString,
    fs::File,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
};

/// Holds the exclusive request lock until drop.
pub struct PendingJob {
    job: u128,
    index: File,
}

impl PendingJob {
    /// Supply a stable, private directory and the canonical bytes of one request.
    /// Exclude the attempt nonce. Keep the handle for the entire attempt.
    /// Connect only after this returns a synced job ID.
    pub fn open(directory: &File, request: &[u8]) -> io::Result<Self> {
        if request.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        validate_directory(directory)?;
        let name = CString::new(format!("job-{}", blake3::hash(request)))?;
        let (mut index, fresh) = match create_private(directory, &name) {
            Ok(file) => (file, true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                (reopen_private(directory, &name, libc::O_RDWR)?, false)
            }
            Err(error) => return Err(error),
        };
        index.try_lock()?;
        let opened = index.metadata()?;
        validate_private(&opened)?;
        let job = if fresh {
            let id = nonce()?.to_be_bytes();
            index.write_all(&record(id, request))?;
            id
        } else {
            read_id(&mut index, request)?
        };
        index.sync_all()?;
        directory.sync_all()?;
        let named = lookup(directory, &name, libc::O_PATH)?.metadata()?;
        validate_private(&named)?;
        if named.dev() != opened.dev() || named.ino() != opened.ino() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            job: u128::from_be_bytes(job),
            index,
        })
    }

    pub fn job(&self) -> u128 {
        self.job
    }
}

impl Drop for PendingJob {
    fn drop(&mut self) {
        let _ = self.index.unlock();
    }
}

const MAGIC: &[u8] = b"XFERJOB\x01";

fn record(id: [u8; 16], request: &[u8]) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend(id);
    bytes.extend((request.len() as u64).to_be_bytes());
    bytes.extend(request);
    bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    bytes
}

fn read_id(index: &mut File, request: &[u8]) -> io::Result<[u8; 16]> {
    let mut header = [0; MAGIC.len()];
    let mut id = [0; 16];
    index.read_exact(&mut header)?;
    index.read_exact(&mut id)?;
    let expected = record(id, request);
    let mut tail = Vec::new();
    let body = &expected[header.len() + id.len()..];
    index.take(body.len() as u64 + 1).read_to_end(&mut tail)?;
    if header != MAGIC || tail != body {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(id)
}
