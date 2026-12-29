use crate::manifest::{Digest, Manifest};
use std::io::{Read, Seek};

use super::readback;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Push,
    Pull,
}

/// Stable fields from the authenticated request or private receiver record.
/// Supply validated, canonical identities and names. Transport and attempt
/// nonce belong to the current connection and never enter this comparison.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding<'a> {
    pub job: u128,
    pub initiator: &'a [u8],
    pub agent: &'a [u8],
    pub direction: Direction,
    pub source: &'a [u8],
    pub parent: &'a [u8],
    pub final_name: &'a str,
    pub manifest_id: Digest,
    pub expected: Option<Digest>,
    pub no_replace: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BindingError {
    Conflict,
    Expectation,
}

impl Binding<'_> {
    pub(super) fn validate_request(
        &self,
        request: &Binding<'_>,
        manifest: &Manifest<'_>,
    ) -> Result<(), BindingError> {
        if self != request {
            return Err(BindingError::Conflict);
        }
        request.validate_manifest(manifest)
    }

    pub(super) fn validate_manifest(&self, manifest: &Manifest<'_>) -> Result<(), BindingError> {
        if !self.no_replace || self.manifest_id != manifest.id() {
            return Err(BindingError::Conflict);
        }
        if self
            .expected
            .as_ref()
            .is_some_and(|value| value != manifest.file_digest())
        {
            return Err(BindingError::Expectation);
        }
        Ok(())
    }
}

/// Intent and unexpired receipts carry the staged file identity and file digest.
#[derive(Clone, Copy)]
pub enum Record<'a, I> {
    Missing,
    Expired,
    Intent(I, Digest, &'a Binding<'a>),
    Receipt(I, Digest, &'a Binding<'a>),
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Action {
    /// Repeat all commit prerequisites and the no-replace operation.
    ReverifyStage,
    /// The rename already happened. Sync publication and persist the receipt.
    FinishSync,
    Completed,
    /// A Windows pull receipt names a different file at this destination.
    #[cfg(windows)]
    ReceiptIdentityMismatch,
    /// The file in a Windows pull receipt has a different length or digest.
    #[cfg(windows)]
    ReceiptIntegrityMismatch,
    Conflict,
    Unknown,
}

/// Reconcile an interrupted commit under the original lock after authenticating
/// the job binding. Pass None only for a confirmed absent name. Propagate lookup
/// failures before calling this function. Preserve both names on every error.
pub fn reconcile<I: Eq>(
    record: Record<'_, I>,
    stage: Option<I>,
    destination: Option<(I, &mut (impl Read + Seek))>,
    manifest: &Manifest<'_>,
    request: &Binding<'_>,
) -> Result<Action, readback::Error> {
    let expected = request.expected.as_ref();
    let (identity, digest, completed, saved) = match record {
        Record::Missing | Record::Expired => return Ok(Action::Unknown),
        Record::Intent(id, digest, saved) => (id, digest, false, saved),
        Record::Receipt(id, digest, saved) => (id, digest, true, saved),
    };
    if &digest != manifest.file_digest() {
        return Ok(Action::Conflict);
    }
    match saved.validate_request(request, manifest) {
        Err(BindingError::Conflict) => return Ok(Action::Conflict),
        Err(BindingError::Expectation) => return Err(readback::Error::Expectation),
        Ok(()) => {}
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

    fn binding(manifest: &Manifest<'_>) -> Binding<'static> {
        Binding {
            job: 7,
            initiator: b"alice",
            agent: b"host",
            direction: Direction::Push,
            source: b"source",
            parent: b"parent",
            final_name: "result",
            manifest_id: manifest.id(),
            expected: None,
            no_replace: true,
        }
    }

    #[test]
    fn matching_checkpoint_requires_a_synced_correction() {
        use crate::recovery::{RecoveryError, recover};
        let bytes = fixture();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let saved = binding(&manifest);
        let mut stage = Cursor::new(*b"abc");
        let failed = recover(&saved, &saved, &manifest, &mut stage, &[0], |good| {
            assert!(good.eq([0]));
            Err(std::io::ErrorKind::StorageFull.into())
        });
        assert!(
            matches!(failed, Err(RecoveryError::Io(e)) if e.kind() == std::io::ErrorKind::StorageFull)
        );
        stage.get_mut()[1] ^= 1;
        let map = recover(&saved, &saved, &manifest, &mut stage, &[0], |good| {
            assert_eq!(good.next(), None);
            Ok(())
        })
        .unwrap();
        assert!(map.missing().eq([0]));
    }

    #[test]
    fn checkpoint_conflicts_never_read_the_stage_or_persist_a_correction() {
        use crate::recovery::{RecoveryError, recover};
        struct Untouched;
        impl Read for Untouched {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                panic!("read before binding validation")
            }
        }
        impl Seek for Untouched {
            fn seek(&mut self, _: std::io::SeekFrom) -> std::io::Result<u64> {
                panic!("seek before binding validation")
            }
        }

        let bytes = fixture();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let saved = binding(&manifest);
        let other = Binding { job: 8, ..saved };
        let changed = Binding {
            final_name: "other",
            ..saved
        };
        let wrong_manifest = Binding {
            manifest_id: [0; 32],
            ..saved
        };
        let replace = Binding {
            no_replace: false,
            ..saved
        };
        let wrong_hash = Binding {
            expected: Some([0; 32]),
            ..saved
        };
        for (record, request) in [
            (saved, other),
            (saved, changed),
            (wrong_manifest, wrong_manifest),
            (replace, replace),
            (wrong_hash, wrong_hash),
        ] {
            for indices in [&[0][..], &[]] {
                let result = recover(
                    &record,
                    &request,
                    &manifest,
                    &mut Untouched,
                    indices,
                    |_| panic!("correction before binding validation"),
                );
                if request == wrong_hash {
                    assert!(matches!(
                        result,
                        Err(RecoveryError::Binding(BindingError::Expectation))
                    ));
                } else {
                    assert!(matches!(
                        result,
                        Err(RecoveryError::Binding(BindingError::Conflict))
                    ));
                }
            }
        }
    }

    #[test]
    fn matching_bytes_cannot_authorize_a_different_job_or_binding() {
        let bytes = fixture();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let saved = binding(&manifest);
        for request in [
            Binding { job: 8, ..saved },
            Binding {
                initiator: b"bob",
                ..saved
            },
            Binding {
                agent: b"other",
                ..saved
            },
            Binding {
                direction: Direction::Pull,
                ..saved
            },
            Binding {
                source: b"other",
                ..saved
            },
            Binding {
                parent: b"other",
                ..saved
            },
            Binding {
                final_name: "other",
                ..saved
            },
            Binding {
                manifest_id: [0; 32],
                ..saved
            },
            Binding {
                expected: Some(*manifest.file_digest()),
                ..saved
            },
            Binding {
                no_replace: false,
                ..saved
            },
        ] {
            let mut file = Cursor::new(*b"abc");
            let receipt = Record::Receipt(4, *manifest.file_digest(), &saved);
            assert_eq!(
                reconcile(receipt, None, Some((4, &mut file)), &manifest, &request).unwrap(),
                Action::Conflict
            );
            assert_eq!(file.position(), 0);
            let intent = Record::Intent(4, *manifest.file_digest(), &saved);
            assert_eq!(
                reconcile(
                    intent,
                    Some(4),
                    None::<(i32, &mut Cursor<Vec<u8>>)>,
                    &manifest,
                    &request
                )
                .unwrap(),
                Action::Conflict
            );
        }
    }

    #[test]
    fn matching_records_still_require_the_actual_manifest_and_no_replace() {
        let bytes = fixture();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let valid = binding(&manifest);
        for invalid in [
            Binding {
                manifest_id: [0; 32],
                ..valid
            },
            Binding {
                no_replace: false,
                ..valid
            },
        ] {
            let intent = Record::Intent(4, *manifest.file_digest(), &invalid);
            assert_eq!(
                reconcile(
                    intent,
                    Some(4),
                    None::<(i32, &mut Cursor<Vec<u8>>)>,
                    &manifest,
                    &invalid
                )
                .unwrap(),
                Action::Conflict
            );
        }
    }

    #[test]
    fn conflicting_expectation_blocks_even_a_matching_stage() {
        let bytes = fixture();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let saved = Binding {
            expected: Some([0; 32]),
            ..binding(&manifest)
        };
        let mut file = Cursor::new(*b"abc");
        file.set_position(1);
        for record in [
            Record::Intent(4, *manifest.file_digest(), &saved),
            Record::Receipt(4, *manifest.file_digest(), &saved),
        ] {
            assert!(matches!(
                reconcile(record, None, Some((4, &mut file)), &manifest, &saved),
                Err(readback::Error::Expectation)
            ));
            assert_eq!(file.position(), 1);
        }
        let intent = Record::Intent(4, *manifest.file_digest(), &saved);
        assert!(matches!(
            reconcile(
                intent,
                Some(4),
                None::<(i32, &mut Cursor<Vec<u8>>)>,
                &manifest,
                &saved
            ),
            Err(readback::Error::Expectation)
        ));
    }

    #[test]
    fn preserve_ambiguous_names_and_expired_evidence() {
        let bytes = fixture();
        let manifest = Manifest::parse(&bytes, None).unwrap();
        let saved = binding(&manifest);
        let intent = Record::Intent(4, *manifest.file_digest(), &saved);
        for (record, stage, name, expected) in [
            (intent, Some(4), Some(4), Action::Conflict),
            (
                Record::Receipt(4, *manifest.file_digest(), &saved),
                Some(4),
                Some(4),
                Action::Conflict,
            ),
            (intent, None, None, Action::Unknown),
            (intent, Some(5), None, Action::Conflict),
            (intent, None, Some(5), Action::Conflict),
            (
                Record::Receipt(4, *manifest.file_digest(), &saved),
                None,
                Some(5),
                Action::Conflict,
            ),
            (
                Record::Intent(4, [0; 32], &saved),
                Some(4),
                None,
                Action::Conflict,
            ),
            (
                Record::Receipt(4, [0; 32], &saved),
                None,
                Some(4),
                Action::Conflict,
            ),
            (Record::Expired, Some(4), None, Action::Unknown),
            (Record::Missing, None, Some(4), Action::Unknown),
            (Record::Missing, Some(4), None, Action::Unknown),
            (Record::Expired, None, Some(4), Action::Unknown),
            (
                Record::Receipt(4, *manifest.file_digest(), &saved),
                None,
                None,
                Action::Unknown,
            ),
            (
                Record::Receipt(4, *manifest.file_digest(), &saved),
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
                &saved,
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
        let saved = Binding {
            expected: Some(*manifest.file_digest()),
            ..binding(&manifest)
        };
        // Reauthentication on a different route supplies a fresh attempt.
        let attempt = crate::recovery::checkpoint::batch::Attempt {
            job: saved.job,
            nonce: 42,
        };
        let retry = Binding {
            job: attempt.job,
            expected: saved.expected,
            ..binding(&manifest)
        };
        use crate::recovery::checkpoint::{
            confirmation,
            publication::{Completion, ReconcileError},
        };
        let digest = *manifest.file_digest();
        let query = |record, file: &mut Cursor<[u8; 3]>| {
            Completion::reconcile(
                record,
                None,
                Some((4, file)),
                &manifest,
                &retry,
                attempt.nonce,
            )
        };
        let mut file = Cursor::new(*b"abc");
        assert!(matches!(
            query(Record::Intent(4, digest, &saved), &mut file),
            Err(ReconcileError::Action(Action::FinishSync))
        ));
        assert!(matches!(
            query(Record::Receipt(5, digest, &saved), &mut file),
            Err(ReconcileError::Action(Action::Conflict))
        ));
        let receipt = Record::Receipt(4, digest, &saved);
        let mut reply = Vec::new();
        query(receipt, &mut file)
            .unwrap()
            .write(&mut reply, 1)
            .unwrap();
        confirmation::read_completion(&mut reply.as_slice(), attempt, 1, digest).unwrap();

        file.get_mut()[1] ^= 1;
        for record in [Record::Intent(4, digest, &saved), receipt] {
            assert!(matches!(
                query(record, &mut file),
                Err(ReconcileError::Verification(readback::Error::Digest))
            ));
        }
    }
}
