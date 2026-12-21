use super::stage_record::STAGE_BYTES;
use crate::recovery::journal::{self, header};
use std::{fs::File, io};

pub(super) fn journal_limit(header: usize, layout: crate::layout::Layout) -> u64 {
    (header + STAGE_BYTES) as u64 + remaining_journal_bytes(layout.count())
}

pub(super) fn remaining_journal_bytes(missing: u32) -> u64 {
    let checkpoints = missing as usize * journal::RECORD;
    const INTENT: usize = 4 + 32 + 32;
    const RECEIPT: usize = 4 + 32;
    (checkpoints + INTENT + RECEIPT) as u64
}

pub(super) fn correction_bytes(layout: crate::layout::Layout) -> u64 {
    4 + 8 + u64::from(layout.count().div_ceil(8)) + 32
}

pub(super) fn max_journal_bytes() -> u64 {
    let layout = crate::layout::Layout::new(crate::layout::MAX_SIZE).unwrap();
    journal_limit(header::MAX_HEADER, layout)
        + correction_bytes(layout)
        + u64::from(layout.count()) * journal::RECORD as u64
}

const RECEIPT_RETENTION: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 60 * 60);

pub(crate) fn current_journal(file: &File) -> io::Result<bool> {
    let modified = file.metadata()?.modified()?;
    Ok(std::time::SystemTime::now()
        .duration_since(modified)
        .is_ok_and(|age| age < RECEIPT_RETENTION))
}

pub(crate) fn read_journal(file: &File) -> io::Result<Vec<u8>> {
    use std::io::Read;

    let limit = max_journal_bytes();
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}
