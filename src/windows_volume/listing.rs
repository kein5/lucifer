//! Parse the records one FileIdBothDirectoryInfo query writes, so an open can
//! be matched to its exact long name in the parent listing (docs/windows-020.md,
//! Resolve step 4). Byte offsets follow FILE_ID_BOTH_DIR_INFO. ShortName is
//! never read.

use std::io;

const NAME_LENGTH: usize = 60;
const FILE_ID: usize = 96;
const FILE_NAME: usize = 104;

/// Whether the FILE_ID_BOTH_DIR_INFO chain at the start of `buffer` has a
/// record whose long name is exactly `name` and whose file ID is `id`.
/// Return `InvalidData` for a chain with any record that leaves `buffer`,
/// overlaps the next or has an odd name length.
pub(super) fn lists(buffer: &[u8], name: &[u16], id: u64) -> io::Result<bool> {
    let mut found = false;
    let mut offset = 0;
    loop {
        let (next, units, record_id) = record(buffer, offset).ok_or(io::ErrorKind::InvalidData)?;
        found |= record_id == id
            && units
                .iter()
                .map(|&unit| u16::from_le_bytes(unit))
                .eq(name.iter().copied());
        if next == 0 {
            return Ok(found);
        }
        offset = offset.checked_add(next).ok_or(io::ErrorKind::InvalidData)?;
    }
}

fn record(buffer: &[u8], offset: usize) -> Option<(usize, &[[u8; 2]], u64)> {
    let record = buffer.get(offset..)?;
    let next = u32::from_le_bytes(record.get(..4)?.try_into().ok()?);
    let length = u32::from_le_bytes(record.get(NAME_LENGTH..NAME_LENGTH + 4)?.try_into().ok()?);
    let id = u64::from_le_bytes(record.get(FILE_ID..FILE_NAME)?.try_into().ok()?);
    let length = usize::try_from(length).ok()?;
    let (name, odd) = record.get(FILE_NAME..)?.get(..length)?.as_chunks::<2>();
    let next = usize::try_from(next).ok()?;
    let separate = next == 0 || next >= FILE_NAME + length;
    (odd.is_empty() && separate).then_some((next, name, id))
}

#[cfg(test)]
mod tests {
    use super::lists;
    use std::io;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn put(buffer: &mut [u8], at: usize, bytes: &[u8]) {
        buffer[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn chain(entries: &[(&str, &str, u64)]) -> Vec<u8> {
        let mut buffer = Vec::new();
        let mut previous: Option<usize> = None;
        for &(name, short, id) in entries {
            let start = buffer.len();
            if let Some(at) = previous {
                put(
                    &mut buffer,
                    at,
                    &u32::try_from(start - at).unwrap().to_le_bytes(),
                );
            }
            let name: Vec<u8> = wide(name)
                .iter()
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            let short: Vec<u8> = wide(short)
                .iter()
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            assert!(short.len() <= 24);
            buffer.resize(start + 104, 0);
            put(
                &mut buffer,
                start + 60,
                &u32::try_from(name.len()).unwrap().to_le_bytes(),
            );
            buffer[start + 68] = u8::try_from(short.len()).unwrap();
            put(&mut buffer, start + 70, &short);
            put(&mut buffer, start + 96, &id.to_le_bytes());
            buffer.extend_from_slice(&name);
            buffer.resize(buffer.len().next_multiple_of(8), 0);
            previous = Some(start);
        }
        buffer
    }

    #[test]
    fn refuse_other_spellings_including_short_names() {
        let buffer = chain(&[("Long File Name.txt", "LONGFI~1.TXT", 7), ("Ä.txt", "", 8)]);
        assert!(lists(&buffer, &wide("Long File Name.txt"), 7).unwrap());
        assert!(lists(&buffer, &wide("Ä.txt"), 8).unwrap());
        for (alias, id) in [
            ("LONGFI~1.TXT", 7),
            ("long file name.txt", 7),
            ("LONG FILE NAME.TXT", 7),
            ("Long File Name.tx", 7),
            ("Long File Name.txtx", 7),
            ("", 7),
            ("ä.txt", 8),
            ("A\u{308}.txt", 8),
        ] {
            assert!(!lists(&buffer, &wide(alias), id).unwrap(), "{alias:?}");
        }
    }

    #[test]
    fn refuse_a_listed_name_under_another_id() {
        let buffer = chain(&[("other.txt", "", 8), ("file.txt", "", 7)]);
        assert!(lists(&buffer, &wide("file.txt"), 7).unwrap());
        for (name, id) in [("file.txt", 8), ("other.txt", 7), ("file.txt", 0)] {
            assert!(!lists(&buffer, &wide(name), id).unwrap(), "{name} {id}");
        }
    }

    #[test]
    fn search_every_record_and_stop_at_the_last() {
        let entries = [
            (".", "", 1),
            ("..", "", 2),
            ("a", "", 3),
            ("写真😀.jpg", "", 4),
            ("z", "", u64::MAX),
        ];
        let mut buffer = chain(&entries);
        for (name, _, id) in entries {
            assert!(lists(&buffer, &wide(name), id).unwrap(), "{name}");
        }
        buffer.extend(chain(&[("stale", "", 6)]));
        assert!(!lists(&buffer, &wide("stale"), 6).unwrap());
    }

    #[test]
    fn refuse_records_that_leave_the_buffer_or_overlap() {
        let one = chain(&[("file.txt", "", 7)]);
        let two = chain(&[("file.txt", "", 7), ("next.txt", "", 8)]);
        assert_eq!((one.len(), two.len()), (120, 240));
        let with = |buffer: &[u8], at: usize, value: u32| {
            let mut buffer = buffer.to_vec();
            put(&mut buffer, at, &value.to_le_bytes());
            buffer
        };
        for (case, buffer) in [
            ("empty", Vec::new()),
            ("truncated header", one[..103].to_vec()),
            ("truncated name", one[..119].to_vec()),
            ("truncated next record", two[..239].to_vec()),
            ("odd name length", with(&one, 60, 15)),
            ("name past the end", with(&one, 60, 18)),
            ("huge name length", with(&one, 60, u32::MAX)),
            ("next at the end", with(&one, 0, 120)),
            ("next past the end", with(&one, 0, 4096)),
            ("huge next", with(&one, 0, u32::MAX)),
            ("next inside the record", with(&two, 0, 112)),
            ("next inside the header", with(&two, 0, 8)),
            ("bad record after a match", with(&two, 120 + 60, 1000)),
        ] {
            let error = lists(&buffer, &wide("file.txt"), 7).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{case}");
        }
    }
}
