#[cfg(target_os = "linux")]
pub mod linux;

use super::{CheckpointStore, Coordinator, Digest, Manifest, SourceConfirmation, readback};
use crate::recovery::reconcile::{Action, Binding, Record, reconcile};
use std::{fs::File, io};

/// Issued only after the coordinator verifies the stage and syncs intent.
pub struct RenamePermit(());

/// One locked job, its stage and the destination directory held through commit.
/// Preserve evidence on every error, including failures after the rename.
pub trait PublicationStore: CheckpointStore {
    /// Join workers and close extra handles before returning the bound stage.
    fn finish_writes(&mut self) -> io::Result<&mut File>;
    /// Persist and sync the intent with the stage identity and verified digest.
    fn sync_intent(&mut self, digest: Digest) -> io::Result<()>;
    /// Perform one atomic same-directory rename. Report an existing destination
    /// as AlreadyExists. Return Unknown if the outcome cannot be established.
    fn rename_noreplace(&mut self, _: RenamePermit) -> Result<(), RenameError>;
    /// Sync the parent on Linux or flush required handles on Windows.
    fn sync_publication(&mut self) -> io::Result<()>;
    /// Persist and sync the completion record for this job.
    fn sync_receipt(&mut self) -> io::Result<()>;
}

#[derive(Debug)]
pub enum RenameError {
    Unpublished(io::Error),
    Unknown(io::Error),
}

#[derive(Debug)]
pub enum Error {
    Verification(readback::Error),
    Unpublished(io::Error),
    Conflict(io::Error),
    Unknown(io::Error),
    PublishedUncertain(io::Error),
}

/// Proof that the receiver synced the publication and its receipt.
pub struct Completion {
    attempt: super::batch::Attempt,
    digest: Digest,
}

#[derive(Debug)]
pub enum ReconcileError {
    Action(Action),
    Verification(readback::Error),
}

impl Completion {
    /// Answer an authenticated retry under the original destination lock.
    /// Supply a fresh attempt nonce and only report a receipt after sync.
    /// Pass `None` only for confirmed absence, never for lookup errors.
    pub fn reconcile<I: Eq>(
        record: Record<'_, I>,
        stage: Option<I>,
        destination: Option<(I, &mut (impl io::Read + io::Seek))>,
        manifest: &Manifest<'_>,
        request: &Binding<'_>,
        nonce: u128,
    ) -> Result<Self, ReconcileError> {
        let action = reconcile(record, stage, destination, manifest, request)
            .map_err(ReconcileError::Verification)?;
        if action != Action::Completed {
            return Err(ReconcileError::Action(action));
        }
        Ok(Self {
            attempt: super::batch::Attempt {
                job: request.job,
                nonce,
            },
            digest: *manifest.file_digest(),
        })
    }

    /// Flush the result to the sender. A write error leaves the file published.
    pub fn write(self, output: &mut impl io::Write, number: u64) -> io::Result<()> {
        super::confirmation::send(output, self.attempt, number, b"DONE", self.digest)
    }
}

impl<S: PublicationStore> Coordinator<S> {
    /// Use only a source confirmation authenticated for this job and attempt.
    /// Recover under the same binding after an uncertain outcome.
    pub fn commit(
        &mut self,
        manifest: &Manifest<'_>,
        confirmed: Option<SourceConfirmation>,
        expected: Option<&Digest>,
    ) -> Result<Completion, Error> {
        let digest = self
            .verify(manifest, confirmed, expected, S::finish_writes)
            .map_err(Error::Verification)?;
        self.store.sync_intent(digest).map_err(Error::Unpublished)?;
        self.store
            .rename_noreplace(RenamePermit(()))
            .map_err(|failure| match failure {
                RenameError::Unpublished(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    Error::Conflict(e)
                }
                RenameError::Unpublished(e) => Error::Unpublished(e),
                RenameError::Unknown(e) => Error::Unknown(e),
            })?;
        self.store
            .sync_publication()
            .map_err(Error::PublishedUncertain)?;
        self.store
            .sync_receipt()
            .map_err(Error::PublishedUncertain)?;
        Ok(Completion {
            attempt: self.attempt(),
            digest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::checkpoint::{batch::Attempt, confirmation};
    use crate::{layout::Layout, plan::plan, recovery::revalidate};
    use std::io::Write;

    struct Store {
        stage: File,
        fail: &'static str,
        calls: Vec<&'static str>,
    }

    impl Store {
        fn step(&mut self, name: &'static str) -> io::Result<()> {
            self.calls.push(name);
            if self.fail == name {
                return Err(io::ErrorKind::StorageFull.into());
            }
            Ok(())
        }
    }

    impl CheckpointStore for Store {
        fn sync_data(&mut self) -> io::Result<()> {
            unreachable!()
        }
        fn append(&mut self, _: u64, _: &[u32]) -> io::Result<()> {
            unreachable!()
        }
        fn sync_journal(&mut self) -> io::Result<()> {
            unreachable!()
        }
    }

    impl PublicationStore for Store {
        fn finish_writes(&mut self) -> io::Result<&mut File> {
            self.step("join")?;
            Ok(&mut self.stage)
        }
        fn sync_intent(&mut self, digest: Digest) -> io::Result<()> {
            assert_eq!(&digest, blake3::hash(b"a").as_bytes());
            self.step("intent")
        }
        fn rename_noreplace(&mut self, _: RenamePermit) -> Result<(), RenameError> {
            self.step("rename").map_err(RenameError::Unpublished)?;
            if self.fail == "unknown" {
                return Err(RenameError::Unknown(io::ErrorKind::Other.into()));
            }
            if self.fail == "conflict" {
                return Err(RenameError::Unpublished(
                    io::ErrorKind::AlreadyExists.into(),
                ));
            }
            Ok(())
        }
        fn sync_publication(&mut self) -> io::Result<()> {
            self.step("sync")
        }
        fn sync_receipt(&mut self) -> io::Result<()> {
            self.step("receipt")
        }
    }

    #[test]
    fn only_current_source_confirmation_allows_publication_and_completion() {
        let encoded = plan(&mut &b"a"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let path = std::env::temp_dir().join(format!("lucifer-confirm-{}", std::process::id()));
        let mut stage = File::create_new(&path).unwrap();
        stage.write_all(b"a").unwrap();
        let map = revalidate(&manifest, &mut stage, &[0], |_| Ok(())).unwrap();
        let store = Store {
            stage,
            fail: "",
            calls: Vec::new(),
        };
        let mut receiver = Coordinator::new(store, map, 1, 9);
        let current = confirmation(manifest.id());
        for stale in [
            SourceConfirmation {
                attempt: Attempt { job: 1, nonce: 9 },
                ..current
            },
            SourceConfirmation {
                attempt: Attempt { job: 0, nonce: 8 },
                ..current
            },
            confirmation([0; 32]),
        ] {
            assert!(matches!(
                receiver.commit(&manifest, Some(stale), None),
                Err(Error::Verification(readback::Error::Unconfirmed))
            ));
            assert!(receiver.store.calls.is_empty());
        }
        let completed = receiver.commit(&manifest, Some(current), None).unwrap();
        assert_eq!(
            receiver.store.calls,
            ["join", "intent", "rename", "sync", "receipt"]
        );
        drop(receiver);
        std::fs::remove_file(path).unwrap();

        let digest = *manifest.file_digest();
        let mut output = io::BufWriter::new(Vec::new());
        completed.write(&mut output, 1).unwrap();
        let frame = output.get_ref();
        let mut expected = 76_u32.to_be_bytes().to_vec();
        expected.extend(0_u128.to_be_bytes());
        expected.extend(9_u128.to_be_bytes());
        expected.extend(1_u64.to_be_bytes());
        expected.extend(b"DONE");
        expected.extend(digest);
        assert_eq!(*frame, expected);
        confirmation::read_completion(&mut frame.as_slice(), current.attempt, 1, digest).unwrap();
        assert!(matches!(
            confirmation::read_completion(&mut frame.as_slice(), current.attempt, 2, digest),
            Err(e) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            confirmation::read(&mut frame.as_slice(), current.attempt, 1, digest),
            Err(e) if e.kind() == io::ErrorKind::InvalidData
        ));
        let mut source = Vec::new();
        confirmation::write(&mut source, 1, current).unwrap();
        for (mut bytes, expected_digest, kind) in [
            (&source[..], manifest.id(), io::ErrorKind::InvalidData),
            (frame.as_slice(), [0; 32], io::ErrorKind::InvalidData),
            (&frame[..79], digest, io::ErrorKind::UnexpectedEof),
        ] {
            let error =
                confirmation::read_completion(&mut bytes, current.attempt, 1, expected_digest)
                    .unwrap_err();
            assert_eq!(error.kind(), kind);
        }
    }

    #[test]
    fn failures_stop_at_the_first_cause_and_never_repeat_rename() {
        let encoded = plan(&mut &b"a"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let steps = ["join", "intent", "rename", "sync", "receipt"];
        let path = std::env::temp_dir().join(format!("lucifer-commit-{}", std::process::id()));
        let mut file = File::create_new(&path).unwrap();
        file.write_all(b"a").unwrap();
        for (fail, end) in [
            ("wrong_hash", 1),
            ("join", 1),
            ("intent", 2),
            ("conflict", 3),
            ("unknown", 3),
            ("rename", 3),
            ("sync", 4),
            ("receipt", 5),
            ("none", 5),
        ] {
            let map = revalidate(&manifest, &mut file, &[0], |_| Ok(())).unwrap();
            let store = Store {
                stage: file,
                fail,
                calls: Vec::new(),
            };
            let mut receiver = Coordinator::new(store, map, 1, 9);
            let expected = (fail == "wrong_hash").then_some(&[0u8; 32]);
            let result = receiver.commit(&manifest, Some(confirmation(manifest.id())), expected);
            match fail {
                "wrong_hash" => assert!(matches!(
                    result,
                    Err(Error::Verification(readback::Error::Expectation))
                )),
                "join" => assert!(matches!(
                    result,
                    Err(Error::Verification(readback::Error::Io(_)))
                )),
                "intent" | "rename" => assert!(
                    matches!(result, Err(Error::Unpublished(e)) if e.kind() == io::ErrorKind::StorageFull)
                ),
                "unknown" => assert!(matches!(result, Err(Error::Unknown(_)))),
                "conflict" => assert!(matches!(result, Err(Error::Conflict(_)))),
                "sync" | "receipt" => assert!(
                    matches!(result, Err(Error::PublishedUncertain(e)) if e.kind() == io::ErrorKind::StorageFull)
                ),
                _ => assert!(result.is_ok()),
            }
            assert!(matches!(
                receiver.commit(&manifest, Some(confirmation(manifest.id())), None),
                Err(Error::Verification(readback::Error::Inactive))
            ));
            assert_eq!(receiver.store.calls, steps[..end]);
            file = receiver.store.stage;
        }
        drop(file);
        std::fs::remove_file(path).unwrap();
    }
}
