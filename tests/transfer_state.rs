#![cfg(target_os = "linux")]

#[path = "transfer/model.rs"]
mod model;

use lucifer_xfer::{
    layout::Layout,
    manifest::Manifest,
    plan::plan,
    recovery::{
        checkpoint::{
            SourceConfirmation,
            batch::{Attempt, Error as BatchError},
            publication::{
                Error,
                linux::{
                    LinuxStore, RootedDestination,
                    receiver::{
                        DiskJournal, Publication, confirm_receipt, recover_staging, replay,
                    },
                },
            },
        },
        readback,
        reconcile::{Binding, Direction},
    },
};
use model::{Model, Op::*, SLICE, State};
use proptest::{
    prelude::*,
    test_runner::{FileFailurePersistence, TestRunner},
};
use std::{
    fs::{self, File},
    io,
    os::unix::fs::{DirBuilderExt, FileExt, MetadataExt},
    path::{Path, PathBuf},
};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn inode(path: &Path) -> u64 {
    path.metadata().unwrap().ino()
}

fn damage(path: &Path, index: u32) {
    let stage = File::options().write(true).open(path).unwrap();
    stage
        .write_all_at(&[0], (index as usize * SLICE) as u64)
        .unwrap();
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Choice {
    #[default]
    Advance,
    Interrupt,
    Fault,
}

use Choice::*;

fn exercise(size: usize, occupied: bool, choices: &[(Choice, u8)], race: bool) {
    let path = std::env::temp_dir().join(format!("lucifer-state-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = Scratch(path);
    let root = File::open(&dir.0).unwrap();
    let destination = || RootedDestination::open(&root, "result").unwrap();
    let final_path = dir.0.join("result");
    let other = || {
        File::create_new(&final_path)
            .unwrap()
            .write_all_at(b"other", 0)
            .unwrap();
        inode(&final_path)
    };
    let preserved = |id| {
        assert_eq!(inode(&final_path), id);
        assert_eq!(fs::read(&final_path).unwrap(), b"other");
    };
    let before = occupied.then(other);
    let mut source = vec![1; size];
    for (i, slice) in source.chunks_mut(SLICE).enumerate() {
        slice.fill(i as u8 + 1);
    }
    let canonical = plan(&mut &source[..], Layout::new(size as u64).unwrap(), None).unwrap();
    let manifest = Manifest::parse(&canonical, None).unwrap();
    let parent = *destination().parent_id();
    let binding = Binding {
        job: 1,
        initiator: b"local",
        agent: b"remote",
        direction: Direction::Push,
        source: b"source",
        parent: &parent,
        final_name: "result",
        manifest_id: manifest.id(),
        expected: None,
        no_replace: true,
    };
    let mut attempt = Attempt {
        job: binding.job,
        nonce: 1,
    };
    let mut model = Model::start(size, occupied);
    let journal = dir.0.join(format!(".lucifer/job-{:032x}", binding.job));
    let created = LinuxStore::create(
        destination().into_parent(),
        &binding,
        &manifest,
        attempt.nonce,
        4096,
        |file, name, stage| DiskJournal::initialize(file, name, stage, binding, &canonical),
    );
    if model.state == State::Conflict {
        assert_eq!(created.err().unwrap().kind(), io::ErrorKind::AlreadyExists);
        preserved(before.unwrap());
        assert!(!journal.try_exists().unwrap());
        assert!(!fs::read_dir(&dir.0).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .as_encoded_bytes()
                .starts_with(b".lucifer-partial-")
        }));
        return;
    }
    let mut receiver = Some(created.unwrap());
    let stage = dir
        .0
        .join(replay(&fs::read(&journal).unwrap()).unwrap().header.name);
    let id = inode(&stage);
    let mut steps = choices.iter().copied();
    loop {
        let bytes = fs::read(&journal).unwrap();
        let disk = replay(&bytes).unwrap();
        assert_eq!(disk.valid_end, bytes.len());
        assert_eq!(disk.checkpoints.generation, model.generation);
        let mut recorded = disk.checkpoints.recorded;
        recorded.sort_unstable();
        assert!(recorded.iter().eq(&model.recorded));
        let missing = model.missing();
        match model.state {
            State::Published => {
                assert_eq!(disk.publication, Publication::Receipt);
                assert!(!stage.try_exists().unwrap());
                assert!(
                    recover_staging(destination(), binding, &manifest, attempt.nonce + 1).is_err()
                );
                confirm_receipt(destination(), &binding, &manifest, attempt.nonce + 2).unwrap();
                assert_eq!(inode(&final_path), id);
                assert_eq!(fs::read(&final_path).unwrap(), source);
                return;
            }
            State::Conflict => {
                assert_eq!(disk.publication, Publication::Intent);
                assert_eq!(inode(&stage), id);
                return;
            }
            State::Receiving | State::Stopped => {
                assert_eq!(disk.publication, Publication::Staging);
                assert!(!final_path.try_exists().unwrap());
                assert_eq!(inode(&stage), id);
            }
        }
        let choice = steps.next();
        let (action, pick) = choice.unwrap_or_default();
        if model.state == State::Stopped {
            if action == Fault && !recorded.is_empty() {
                let i = recorded[pick as usize % recorded.len()];
                damage(&stage, i);
                model.step(Damage(i));
            } else {
                attempt.nonce += 1;
                receiver = Some(
                    recover_staging(destination(), binding, &manifest, attempt.nonce).unwrap(),
                );
                let read: usize = recorded
                    .iter()
                    .map(|&i| SLICE.min(size - i as usize * SLICE))
                    .sum();
                assert_eq!(
                    receiver.as_ref().unwrap().bitmap().resume_bytes_read(),
                    read as u64
                );
                model.step(Resume);
            }
            continue;
        }

        let active = receiver.as_mut().unwrap();
        assert!(active.bitmap().missing().eq(missing.iter().copied()));
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: binding.manifest_id,
        };
        let stale = Attempt {
            nonce: attempt.nonce - 1,
            ..attempt
        };
        if let Some(&i) = recorded.first() {
            assert!(matches!(
                active.batch(&manifest).unwrap().request(attempt, i),
                Err(BatchError::Duplicate)
            ));
        }
        if action == Interrupt {
            receiver.take();
            model.step(Disconnect);
        } else if !missing.is_empty() {
            assert!(matches!(
                active.commit(&manifest, Some(confirmed), None),
                Err(Error::Verification(readback::Error::Incomplete))
            ));
            let i = missing[pick as usize % missing.len()];
            let mut batch = active.batch(&manifest).unwrap();
            assert!(matches!(
                batch.request(stale, i),
                Err(BatchError::WrongAttempt)
            ));
            let request = batch.request(attempt, i).unwrap();
            batch
                .receive(request, source.chunks(SLICE).nth(i as usize).unwrap())
                .unwrap();
            assert!(!final_path.try_exists().unwrap());
            if action == Fault {
                drop(batch);
                receiver.take();
                model.step(LoseWrite(i));
            } else {
                let ack = batch.finish().unwrap();
                model.step(Checkpoint(i));
                assert_eq!(ack.indices(), &[i]);
                assert_eq!(ack.generation(), model.generation);
                assert!(ack.requests().eq([request]));
            }
        } else {
            for proof in [
                None,
                Some(SourceConfirmation {
                    attempt: stale,
                    ..confirmed
                }),
            ] {
                assert!(matches!(
                    active.commit(&manifest, proof, None),
                    Err(Error::Verification(readback::Error::Unconfirmed))
                ));
                assert!(!final_path.try_exists().unwrap());
            }
            if action == Fault && !recorded.is_empty() {
                let i = recorded[pick as usize % recorded.len()];
                damage(&stage, i);
                assert!(matches!(
                    active.commit(&manifest, Some(confirmed), None),
                    Err(Error::Verification(readback::Error::Digest))
                ));
                model.step(FailReadback(i));
            } else if choice.is_some() {
                model.step(Disconnect);
            } else if race {
                let existing = other();
                assert!(matches!(
                    active.commit(&manifest, Some(confirmed), None),
                    Err(Error::Conflict(_))
                ));
                preserved(existing);
                model.step(Race);
            } else {
                // Lose the completion reply. Only a fresh receipt query can confirm it.
                active.commit(&manifest, Some(confirmed), None).unwrap();
                model.step(Commit);
            }
            receiver.take();
        }
    }
}

#[test]
fn transfer_state_machine() {
    // Always cover both conflicts, a lost write, and a hole before a good tail.
    exercise(0, false, &[(Interrupt, 0)], false);
    exercise(1, true, &[], false);
    exercise(
        1,
        false,
        &[(Fault, 0), (Advance, 0), (Advance, 0), (Fault, 0)],
        true,
    );
    exercise(
        SLICE + 1,
        false,
        &[
            (Advance, 1),
            (Advance, 0),
            (Interrupt, 0),
            (Fault, 0),
            (Advance, 0),
        ],
        false,
    );

    let sizes = prop_oneof![12 => 0..4096usize, 1 => prop::sample::select(vec![SLICE-1, SLICE, SLICE+1, 2*SLICE+1])];
    let choice = prop_oneof![2 => Just(Advance), 1 => Just(Fault), 1 => Just(Interrupt)];
    let strategy = (
        sizes,
        0..10u8,
        prop::collection::vec((choice, 0..6u8), 1..13),
        any::<bool>(),
    );
    let mut config = ProptestConfig::with_cases(24);
    if std::env::var_os("PROPTEST_CASES").is_some() {
        config.cases = ProptestConfig::default().cases;
    }
    config.failure_persistence = Some(Box::new(FileFailurePersistence::WithSource(
        "proptest-regressions",
    )));
    config.source_file = Some(file!());
    TestRunner::new(config)
        .run(&strategy, |(size, start, choices, race)| {
            exercise(size, start == 0, &choices, race);
            Ok(())
        })
        .unwrap();
}
