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

#[cfg(windows)]
pub(crate) fn sync_correction(
    mut file: &File,
    prefix: &[u8],
    layout: crate::layout::Layout,
    request: &crate::recovery::reconcile::Binding<'_>,
    generation: u64,
    good: &mut dyn Iterator<Item = u32>,
) -> io::Result<()> {
    use crate::recovery::Bitmap;
    use std::io::{Seek, SeekFrom, Write};

    let mut verified = Bitmap::new(layout.count(), request.job, request.manifest_id);
    let mut missing = layout.count();
    for index in good {
        verified.set(index, true);
        missing -= 1;
    }
    let end = prefix.len() as u64;
    if end + correction_bytes(layout) + remaining_journal_bytes(missing) > max_journal_bytes() {
        return Err(io::ErrorKind::StorageFull.into());
    }
    let mut record = [
        b"LCS1".as_slice(),
        &generation.to_be_bytes(),
        &verified.bits,
    ]
    .concat();
    let checksum = blake3::Hasher::new()
        .update(prefix)
        .update(&record)
        .finalize();
    record.extend(checksum.as_bytes());
    if file.stream_position()? != end {
        file.set_len(end)?;
        file.sync_all()?;
        file.seek(SeekFrom::Start(end))?;
    }
    file.write_all(&record)?;
    file.sync_all()
}
