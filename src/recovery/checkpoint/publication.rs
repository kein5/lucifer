#[cfg(any(target_os = "linux", windows))]
pub(crate) mod journal_io;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod stage_record;

use super::{CheckpointStore, Coordinator, Digest, Manifest, SourceConfirmation, readback};
use crate::recovery::reconcile::{Action, Binding, Record, reconcile};
use std::{fs::File, io};

pub(crate) const PARTIAL_PREFIX: &str = ".lucifer-partial-";

pub fn is_staging_name(part: &str) -> bool {
    part.eq_ignore_ascii_case(".lucifer")
        || part
            .as_bytes()
            .get(..PARTIAL_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PARTIAL_PREFIX.as_bytes()))
}

/// Issued only after stage verification and intent sync.
pub struct RenamePermit(());

/// One locked job, its stage and the destination directory held through commit.
/// Preserve evidence on every error, including failures after the rename.
pub trait PublicationStore: CheckpointStore {
    /// Join workers and close extra handles before returning the bound stage.
    fn finish_writes(&mut self) -> io::Result<&mut File>;
    /// Persist and sync the intent with the stage identity and verified digest.
    /// Resync an existing matching intent without appending a duplicate.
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

#[derive(Debug)]
pub enum StdioError {
    /// No valid source confirmation arrived. Nothing was published.
    Confirmation(io::Error),
    /// Publication failed. The inner error says whether the file may be published.
    Publication(Error),
    /// The file is published and its receipt synced, but DONE may not have
    /// reached the sender. The sender must query the receiver.
    Published(io::Error),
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
        let attempt = self.attempt();
        publish(&mut self.store, attempt, digest)
    }

    /// Read CONF for this attempt and manifest, publish, then reply DONE under
    /// the same control number. Reject an inactive, mismatched or incomplete
    /// receiver without consuming input.
    pub fn commit_over_stdio(
        mut self,
        manifest: &Manifest<'_>,
        expected: Option<&Digest>,
        number: u64,
        input: &mut impl io::Read,
        output: &mut impl io::Write,
    ) -> Result<(), StdioError> {
        let invalid = |cause| StdioError::Publication(Error::Verification(cause));
        if self.generation.is_none() {
            return Err(invalid(readback::Error::Inactive));
        }
        if self.map.manifest_id != manifest.id() {
            return Err(invalid(readback::Error::ManifestMismatch));
        }
        if self.map.missing().next().is_some() {
            return Err(invalid(readback::Error::Incomplete));
        }
        let confirmed =
            super::confirmation::read(input, self.attempt(), number, self.map.manifest_id)
                .map_err(StdioError::Confirmation)?;
        self.commit(manifest, Some(confirmed), expected)
            .map_err(StdioError::Publication)?
            .write(output, number)
            .map_err(StdioError::Published)
    }
}

#[cfg(any(windows, test))]
pub(crate) fn commit_intent<S: PublicationStore>(
    mut store: S,
    manifest: &Manifest<'_>,
    confirmed: SourceConfirmation,
    expected: Option<&Digest>,
) -> Result<Completion, Error> {
    if confirmed.manifest_id != manifest.id() {
        return Err(Error::Verification(readback::Error::Unconfirmed));
    }
    let stage = store
        .finish_writes()
        .map_err(|e| Error::Verification(readback::Error::Io(e)))?;
    let digest = readback::verify_stage(stage, manifest, expected).map_err(Error::Verification)?;
    publish(&mut store, confirmed.attempt, digest)
}

fn publish<S: PublicationStore>(
    store: &mut S,
    attempt: super::batch::Attempt,
    digest: Digest,
) -> Result<Completion, Error> {
    store.sync_intent(digest).map_err(Error::Unpublished)?;
    store
        .rename_noreplace(RenamePermit(()))
        .map_err(|failure| match failure {
            RenameError::Unpublished(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                Error::Conflict(e)
            }
            RenameError::Unpublished(e) => Error::Unpublished(e),
            RenameError::Unknown(e) => Error::Unknown(e),
        })?;
    store
        .sync_publication()
        .map_err(Error::PublishedUncertain)?;
    store.sync_receipt().map_err(Error::PublishedUncertain)?;
    Ok(Completion { attempt, digest })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::checkpoint::{batch::Attempt, confirmation};
    use crate::{layout::Layout, plan::plan, recovery::revalidate};
    use std::io::Write;

    const STEPS: [&str; 5] = ["join", "intent", "rename", "sync", "receipt"];
    const NUMBER: u64 = 7;

    struct Store<'a> {
        stage: File,
        fail: &'static str,
        calls: &'a mut Vec<&'static str>,
    }

    impl Store<'_> {
        fn step(&mut self, name: &'static str) -> io::Result<()> {
            self.calls.push(name);
            if self.fail == name {
                return Err(io::ErrorKind::StorageFull.into());
            }
            Ok(())
        }
    }

    impl CheckpointStore for Store<'_> {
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

    impl PublicationStore for Store<'_> {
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
            calls: &mut Vec::new(),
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
        assert_eq!(*receiver.store.calls, STEPS);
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
    fn saved_intent_requires_the_confirmed_manifest_and_replies_for_the_new_attempt()
    -> io::Result<()> {
        let encoded = plan(&mut &b"a"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let path = std::env::temp_dir().join(format!("lucifer-intent-done-{}", std::process::id()));
        let mut stage = File::create_new(&path)?;
        stage.write_all(b"a")?;
        let mut calls = Vec::new();
        let mut commit = |proof, expected| {
            let store = Store {
                stage: stage.try_clone().unwrap(),
                fail: "",
                calls: &mut calls,
            };
            commit_intent(store, &manifest, proof, expected)
        };
        let attempt = Attempt { job: 17, nonce: 43 };
        let proof = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        assert!(matches!(
            commit(
                SourceConfirmation {
                    manifest_id: [0; 32],
                    ..proof
                },
                None
            ),
            Err(Error::Verification(readback::Error::Unconfirmed))
        ));
        assert!(matches!(
            commit(proof, Some(&[0; 32])),
            Err(Error::Verification(readback::Error::Expectation))
        ));
        let mut frame = Vec::new();
        commit(proof, Some(manifest.file_digest()))
            .unwrap()
            .write(&mut frame, NUMBER)?;
        drop(stage);
        std::fs::remove_file(path)?;
        confirmation::read_completion(
            &mut frame.as_slice(),
            attempt,
            NUMBER,
            *manifest.file_digest(),
        )
    }

    #[test]
    fn failures_stop_at_the_first_cause_and_never_repeat_rename() {
        let encoded = plan(&mut &b"a"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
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
                calls: &mut Vec::new(),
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
            assert_eq!(*receiver.store.calls, STEPS[..end]);
            file = receiver.store.stage;
        }
        drop(file);
        std::fs::remove_file(path).unwrap();
    }

    fn over_stdio(
        name: &str,
        fail: &'static str,
        conf: Option<u64>,
        expected: Option<&Digest>,
        output: &mut impl io::Write,
    ) -> (Result<(), StdioError>, Vec<&'static str>, Digest) {
        let encoded = plan(&mut &b"a"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let mut input = Vec::new();
        if let Some(number) = conf {
            confirmation::write(&mut input, number, confirmation(manifest.id())).unwrap();
        }
        let path = std::env::temp_dir().join(format!("lucifer-{name}-{}", std::process::id()));
        let mut stage = File::create_new(&path).unwrap();
        stage.write_all(b"a").unwrap();
        let map = revalidate(&manifest, &mut stage, &[0], |_| Ok(())).unwrap();
        let mut calls = Vec::new();
        let store = Store {
            stage,
            fail,
            calls: &mut calls,
        };
        let result = Coordinator::new(store, map, 1, 9).commit_over_stdio(
            &manifest,
            expected,
            NUMBER,
            &mut input.as_slice(),
            output,
        );
        std::fs::remove_file(path).unwrap();
        (result, calls, *manifest.file_digest())
    }

    #[test]
    fn an_invalid_conf_publishes_nothing_and_sends_no_reply() {
        for (conf, kind) in [
            (Some(NUMBER + 1), io::ErrorKind::InvalidData),
            (None, io::ErrorKind::UnexpectedEof),
        ] {
            let mut output = Vec::new();
            let (result, calls, _) = over_stdio("stdio-invalid", "", conf, None, &mut output);
            assert!(matches!(result, Err(StdioError::Confirmation(e)) if e.kind() == kind));
            assert!(calls.is_empty());
            assert!(output.is_empty());
        }
    }

    #[test]
    fn a_valid_conf_publishes_and_replies_done_for_the_same_number() {
        let mut output = Vec::new();
        let (result, calls, digest) = over_stdio("stdio-done", "", Some(NUMBER), None, &mut output);
        result.unwrap();
        assert_eq!(calls, STEPS);
        let attempt = Attempt { job: 0, nonce: 9 };
        confirmation::read_completion(&mut output.as_slice(), attempt, NUMBER, digest).unwrap();
    }

    #[test]
    fn same_length_damage_after_revalidation_blocks_publication_and_done() -> io::Result<()> {
        use std::io::Seek;

        let encoded = plan(&mut &b"a"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let path =
            std::env::temp_dir().join(format!("lucifer-stdio-damage-{}", std::process::id()));
        let mut stage = File::create_new(&path)?;
        stage.write_all(b"a")?;
        let map = revalidate(&manifest, &mut stage, &[0], |_| Ok(())).unwrap();
        assert!(map.missing().next().is_none());
        stage.rewind()?;
        stage.write_all(b"b")?;

        let mut input = Vec::new();
        confirmation::write(&mut input, NUMBER, confirmation(manifest.id()))?;
        let mut output = Vec::new();
        let mut calls = Vec::new();
        let store = Store {
            stage,
            fail: "",
            calls: &mut calls,
        };
        let result = Coordinator::new(store, map, 1, 9).commit_over_stdio(
            &manifest,
            None,
            NUMBER,
            &mut input.as_slice(),
            &mut output,
        );
        std::fs::remove_file(path)?;
        assert!(matches!(
            result,
            Err(StdioError::Publication(Error::Verification(
                readback::Error::Digest
            )))
        ));
        assert_eq!(calls, ["join"]);
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn a_failed_digest_expectation_sends_no_done() {
        let mut output = Vec::new();
        let (result, calls, _) = over_stdio(
            "stdio-digest",
            "",
            Some(NUMBER),
            Some(&[0; 32]),
            &mut output,
        );
        assert!(matches!(
            result,
            Err(StdioError::Publication(Error::Verification(
                readback::Error::Expectation
            )))
        ));
        assert_eq!(calls, ["join"]);
        assert!(output.is_empty());
    }

    #[test]
    fn failed_publication_or_receipt_sync_sends_no_done() {
        for (fail, end) in [("sync", 4), ("receipt", 5)] {
            let mut output = Vec::new();
            let (result, calls, _) =
                over_stdio("stdio-sync", fail, Some(NUMBER), None, &mut output);
            assert!(matches!(
                result,
                Err(StdioError::Publication(Error::PublishedUncertain(_)))
            ));
            assert_eq!(calls, STEPS[..end]);
            assert!(output.is_empty());
        }
    }

    #[test]
    fn a_lost_done_reply_is_reported_as_published() {
        let mut closed: &mut [u8] = &mut [];
        let (result, calls, _) = over_stdio("stdio-lost", "", Some(NUMBER), None, &mut closed);
        assert!(matches!(
            result,
            Err(StdioError::Published(e)) if e.kind() == io::ErrorKind::WriteZero
        ));
        assert_eq!(calls, STEPS);
    }

    #[test]
    fn an_unready_receiver_rejects_commit_before_reading_conf() {
        let encoded = plan(&mut &b"a"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&encoded, None).unwrap();
        let other = plan(&mut &b"b"[..], Layout::new(1).unwrap(), None).unwrap();
        let other = Manifest::parse(&other, None).unwrap();
        let path = std::env::temp_dir().join(format!("lucifer-unready-{}", std::process::id()));
        for state in ["inactive", "mismatch", "incomplete"] {
            let mut stage = File::create_new(&path).unwrap();
            let map = revalidate(&manifest, &mut stage, &[], |_| Ok(())).unwrap();
            let mut calls = Vec::new();
            let store = Store {
                stage,
                fail: "",
                calls: &mut calls,
            };
            let mut receiver = Coordinator::new(store, map, 1, 9);
            if state == "inactive" {
                receiver.generation = None;
            }
            let supplied = if state == "mismatch" {
                &other
            } else {
                &manifest
            };
            let mut input = &[42u8][..];
            let mut output = Vec::new();
            let result =
                receiver.commit_over_stdio(supplied, None, NUMBER, &mut input, &mut output);
            std::fs::remove_file(&path).unwrap();
            assert_eq!(input, [42]);
            assert!(calls.is_empty() && output.is_empty());
            let Err(StdioError::Publication(Error::Verification(error))) = result else {
                panic!("expected local verification failure, got {result:?}");
            };
            assert!(matches!(
                (state, error),
                ("inactive", readback::Error::Inactive)
                    | ("mismatch", readback::Error::ManifestMismatch)
                    | ("incomplete", readback::Error::Incomplete)
            ));
        }
    }
}
