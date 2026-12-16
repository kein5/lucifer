use crate::manifest::{Digest, Manifest};
use std::io::{Read, Seek};

use super::readback;

/// Intent and unexpired receipts carry the staged file identity and file digest.
#[derive(Clone, Copy, Debug)]
pub enum Record<I> {
    Missing,
    Expired,
    Intent(I, Digest),
    Receipt(I, Digest),
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Action {
    /// Repeat all commit prerequisites and the no-replace operation.
    ReverifyStage,
    /// The rename already happened. Sync publication and persist the receipt.
    FinishSync,
    Completed,
    Conflict,
    Unknown,
}

/// Reconcile an interrupted commit under the original lock after authenticating
/// the job binding. Pass None only for a confirmed absent name. Propagate lookup
/// failures before calling this function. Preserve both names on every error.
pub fn reconcile<I: Eq>(
    record: Record<I>,
    stage: Option<I>,
    destination: Option<(I, &mut (impl Read + Seek))>,
    manifest: &Manifest<'_>,
    expected: Option<&Digest>,
) -> Result<Action, readback::Error> {
    let (identity, digest, completed) = match record {
        Record::Missing | Record::Expired => return Ok(Action::Unknown),
        Record::Intent(id, digest) => (id, digest, false),
        Record::Receipt(id, digest) => (id, digest, true),
    };
    if &digest != manifest.file_digest() {
        return Ok(Action::Conflict);
    }
    if expected.is_some_and(|value| value != &digest) {
        return Err(readback::Error::Expectation);
    }
    match (stage, destination) {
        (None, None) => Ok(Action::Unknown),
        (Some(id), None) if !completed && id == identity => Ok(Action::ReverifyStage),
        (None, Some((id, file))) if id == identity => {
            readback::readback(file, manifest, expected)?;
            Ok(if completed {
                Action::Completed
            } else {
                Action::FinishSync
            })
        }
        _ => Ok(Action::Conflict),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{layout::Layout, plan::plan};
    use std::io::Cursor;

    fn fixture() -> Vec<u8> {
        plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap()
    }

    #[test]
    fn conflicting_expectation_blocks_even_a_matching_stage() {
        let bytes = fixture();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let intent = Record::Intent(4, *manifest.file_digest());
        assert!(matches!(
            reconcile(
                intent,
                Some(4),
                None::<(i32, &mut Cursor<Vec<u8>>)>,
                &manifest,
                Some(&[0; 32])
            ),
            Err(readback::Error::Expectation)
        ));
    }

    #[test]
    fn preserve_ambiguous_names_and_expired_evidence() {
        let bytes = fixture();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let intent = Record::Intent(4, *manifest.file_digest());
        for (record, stage, name, expected) in [
            (intent, Some(4), Some(4), Action::Conflict),
            (intent, None, None, Action::Unknown),
            (intent, Some(5), None, Action::Conflict),
            (intent, None, Some(5), Action::Conflict),
            (Record::Intent(4, [0; 32]), Some(4), None, Action::Conflict),
            (Record::Receipt(4, [0; 32]), None, Some(4), Action::Conflict),
            (Record::Missing, None, Some(4), Action::Unknown),
            (Record::Expired, None, Some(4), Action::Unknown),
            (
                Record::Receipt(4, *manifest.file_digest()),
                Some(4),
                None,
                Action::Conflict,
            ),
            (intent, Some(4), None, Action::ReverifyStage),
        ] {
            let mut file = Cursor::new(b"abc");
            let action = reconcile(
                record,
                stage,
                name.map(|id| (id, &mut file)),
                &manifest,
                None,
            )
            .unwrap();
            assert_eq!(action, expected);
            assert_eq!(file.position(), 0);
        }
    }

    #[test]
    fn lost_reply_requires_fresh_readback_and_never_republishes() {
        let bytes = fixture();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        for (record, expected) in [
            (
                Record::Intent(4, *manifest.file_digest()),
                Action::FinishSync,
            ),
            (
                Record::Receipt(4, *manifest.file_digest()),
                Action::Completed,
            ),
        ] {
            let mut file = Cursor::new(*b"abc");
            assert_eq!(
                reconcile(record, None, Some((4, &mut file)), &manifest, None).unwrap(),
                expected
            );
            assert!(matches!(
                reconcile(
                    record,
                    None,
                    Some((4, &mut file)),
                    &manifest,
                    Some(&[0; 32])
                ),
                Err(readback::Error::Expectation)
            ));
            file.get_mut()[1] ^= 1;
            assert!(matches!(
                reconcile(record, None, Some((4, &mut file)), &manifest, None),
                Err(readback::Error::Digest)
            ));
        }
    }
}
