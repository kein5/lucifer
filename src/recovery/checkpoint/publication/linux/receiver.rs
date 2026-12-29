mod disk;
mod replay;
pub use disk::DiskJournal;
pub use replay::{Publication, ReceiverReplay, replay};

use super::{
    Action, Attempt, Binding, Completion, File, FinishError, LinuxStore, Manifest, ReconcileError,
    Record, RootedDestination, StageIdentity, lock_job, stage,
};
use crate::recovery::{
    checkpoint::{
        batch::{ReceiveError, RequestBudget, STREAM_BATCH},
        publication::{
            StdioError,
            journal_io::{
                correction_bytes, current_journal, journal_limit, max_journal_bytes, read_journal,
                remaining_journal_bytes,
            },
            stage_record,
        },
    },
    journal::header,
    readback,
    reconcile::Direction,
};
use std::io;

pub use stage_record::STAGE_BYTES;

#[derive(Debug)]
pub enum ReceiveNewError {
    Create(io::Error),
    Receive(ReceiveError),
    Commit(StdioError),
}

/// The most journal bytes that a new job can need.
fn new_journal_bytes(request: &Binding<'_>, manifest: &Manifest<'_>) -> io::Result<u64> {
    let header = header::encoded_len(request, manifest.canonical().len())?;
    Ok(journal_limit(header, manifest.layout()))
}

/// A new job that its destination accepted. Holds the destination lock, so that
/// syncing the initiator's start record cannot let another job take the name.
pub(crate) struct AdmittedJob<'a> {
    admission: stage::Admission,
    request: Binding<'a>,
    canonical: &'a [u8],
    manifest: Manifest<'a>,
}

impl<'a> AdmittedJob<'a> {
    /// Supply the authenticated binding and destination after manifest exchange.
    /// A refusal creates neither a stage nor a journal.
    pub(crate) fn check(
        destination: RootedDestination<'_>,
        request: Binding<'a>,
        canonical: &'a [u8],
    ) -> io::Result<Self> {
        destination.validate_binding(&request)?;
        let manifest = Manifest::parse(canonical, request.expected.as_ref())
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let admission = stage::Admission::check(
            destination.into_parent(),
            &request,
            &manifest,
            new_journal_bytes(&request, &manifest)?,
            super::quota::query_new_job,
        )?;
        Ok(Self {
            admission,
            request,
            canonical,
            manifest,
        })
    }

    /// First sync the local start record of a pull, or read STRT for a push.
    pub(crate) fn receive_over_stdio(
        self,
        nonce: u128,
        completion: u64,
        budget: RequestBudget,
        input: &mut impl io::Read,
        output: &mut impl io::Write,
    ) -> Result<(), ReceiveNewError> {
        let Self {
            admission,
            request,
            canonical,
            manifest,
        } = self;
        let receiver = LinuxStore::create_admitted(
            admission,
            &request,
            &manifest,
            nonce,
            budget,
            |file, name, stage| DiskJournal::initialize(file, name, stage, request, canonical),
        )
        .map_err(ReceiveNewError::Create)?;
        let expected = request.expected.as_ref();
        receive_and_commit(receiver, &manifest, expected, completion, input, output)
    }
}

pub(crate) fn receive_and_commit(
    receiver: super::Coordinator<LinuxStore<DiskJournal<'_>>>,
    manifest: &Manifest<'_>,
    expected: Option<&crate::manifest::Digest>,
    number: u64,
    input: &mut impl io::Read,
    output: &mut impl io::Write,
) -> Result<(), ReceiveNewError> {
    receiver
        .receive_prefetched(manifest, &mut *input, &mut *output, STREAM_BATCH)
        .map_err(ReceiveNewError::Receive)?
        .commit_over_stdio(manifest, expected, number, input, output)
        .map_err(ReceiveNewError::Commit)
}

/// Reopen a staging job with an authenticated binding and a fresh nonce.
/// Published jobs and complete commit intents require separate reconciliation.
pub fn recover_staging<'a>(
    destination: RootedDestination<'_>,
    request: Binding<'a>,
    manifest: &Manifest<'_>,
    nonce: u128,
) -> Result<super::Coordinator<LinuxStore<DiskJournal<'a>>>, super::RecoveryError> {
    recover_staging_with_request_budget(
        destination,
        request,
        manifest,
        nonce,
        RequestBudget::default(),
    )
}

/// Reopen as in [`recover_staging`] using the batch's shared request slots.
pub fn recover_staging_with_request_budget<'a>(
    destination: RootedDestination<'_>,
    request: Binding<'a>,
    manifest: &Manifest<'_>,
    nonce: u128,
    budget: RequestBudget,
) -> Result<super::Coordinator<LinuxStore<DiskJournal<'a>>>, super::RecoveryError> {
    destination.validate_binding(&request)?;
    LinuxStore::recover_with_request_budget(
        destination.into_parent(),
        &request,
        manifest,
        nonce,
        budget,
        |file| DiskJournal::reopen(file, request),
    )
}

/// Confirm an unexpired receipt under the destination lock without reopening the source.
/// Supply the authenticated binding and a fresh nonce. For a pull interrupted
/// after rename, verify the final file and finish syncing its receipt. Staging,
/// push intents, expired journals and future journals return Unknown.
pub fn confirm_receipt(
    destination: RootedDestination<'_>,
    request: &Binding<'_>,
    manifest: &Manifest<'_>,
    nonce: u128,
) -> Result<Completion, FinishError> {
    check_publication(&destination, request, manifest, nonce)?.ok_or(FinishError::Reconcile(
        ReconcileError::Action(Action::Unknown),
    ))
}

pub(crate) fn check_publication(
    destination: &RootedDestination<'_>,
    request: &Binding<'_>,
    manifest: &Manifest<'_>,
    nonce: u128,
) -> Result<Option<Completion>, FinishError> {
    destination.validate_binding(request)?;
    let parent = destination.parent().try_clone()?;
    let (lock, destination, entry, bytes) =
        lock_job(&parent, request.final_name, request.job, |file| {
            read_journal(&file)
        })?;
    if !current_journal(&entry.file)? {
        return Err(FinishError::Reconcile(ReconcileError::Action(
            Action::Unknown,
        )));
    }
    let saved = replay(&bytes)?;
    super::validate_publication(
        &saved.header.binding,
        *saved.header.manifest.file_digest(),
        request,
        manifest,
    )?;
    let digest = *saved.header.manifest.file_digest();
    let binding = saved.header.binding;
    let record = match saved.publication {
        Publication::Staging => return Ok(None),
        Publication::Receipt => Record::Receipt(saved.header.identity, digest, &binding),
        Publication::Intent if request.direction == Direction::Pull => {
            Record::Intent(saved.header.identity, digest, &binding)
        }
        _ => {
            return Err(FinishError::Reconcile(ReconcileError::Action(
                Action::Unknown,
            )));
        }
    };
    let partial = stage::partial_name(saved.header.name)?;
    check_receipt_names(
        &parent,
        &partial,
        &destination,
        saved.header.identity,
        &saved.publication,
    )?;
    let mut store =
        LinuxStore::open_published(parent, partial, destination, saved.header, entry, lock)?;
    let published = StageIdentity::from(&store.stage.metadata()?);
    match super::reconcile(
        record,
        None,
        Some((published, &mut store.stage)),
        manifest,
        request,
    ) {
        Ok(Action::Completed) => {}
        Ok(Action::FinishSync) => {
            use std::os::unix::fs::FileExt;

            store
                .parent
                .sync_all()
                .map_err(FinishError::PublishedUncertain)?;
            store
                .check_published_files()
                .map_err(FinishError::PublishedUncertain)?;
            if saved.valid_end < bytes.len() {
                let journal = &store.entry.file;
                journal
                    .set_len(saved.valid_end as u64)
                    .and_then(|()| journal.sync_all())
                    .map_err(FinishError::PublishedUncertain)?;
            }
            let mut hash = blake3::Hasher::new();
            let checksum = hash
                .update(&bytes[..saved.valid_end])
                .update(b"LCR1")
                .finalize();
            let receipt = [b"LCR1".as_slice(), checksum.as_bytes()].concat();
            store
                .entry
                .file
                .write_all_at(&receipt, saved.valid_end as u64)
                .map_err(FinishError::PublishedUncertain)?;
        }
        Ok(action) => return Err(FinishError::Reconcile(ReconcileError::Action(action))),
        Err(readback::Error::Size | readback::Error::Digest)
            if saved.publication == Publication::Receipt =>
        {
            return Err(FinishError::ReceiptIntegrityMismatch);
        }
        Err(e) => return Err(FinishError::Reconcile(ReconcileError::Verification(e))),
    }
    store
        .entry
        .file
        .sync_all()
        .map_err(FinishError::PublishedUncertain)?;
    store
        .check_published_files()
        .map_err(FinishError::PublishedUncertain)?;
    Ok(Some(Completion {
        attempt: Attempt {
            job: request.job,
            nonce,
        },
        digest,
    }))
}

fn check_receipt_names(
    parent: &File,
    partial: &std::ffi::CStr,
    destination: &std::ffi::CStr,
    identity: StageIdentity,
    publication: &Publication,
) -> Result<(), FinishError> {
    let named = super::lookup(parent, destination, libc::O_PATH | libc::O_NOFOLLOW);
    if *publication == Publication::Intent
        && matches!(&named, Err(e) if e.kind() == io::ErrorKind::NotFound)
    {
        return Err(FinishError::Reconcile(ReconcileError::Action(
            Action::Unknown,
        )));
    }
    let conflict = FinishError::Reconcile(ReconcileError::Action(Action::Conflict));
    if let Err(e) = super::require_absent(parent, partial) {
        return Err(if e.kind() == io::ErrorKind::AlreadyExists {
            conflict
        } else {
            e.into()
        });
    }
    let named = match named {
        Ok(file) => file.metadata()?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(FinishError::Reconcile(ReconcileError::Action(
                Action::Unknown,
            )));
        }
        Err(e) => return Err(e.into()),
    };
    if StageIdentity::from(&named) != identity {
        return Err(if *publication == Publication::Receipt && named.is_file() {
            FinishError::ReceiptIdentityMismatch
        } else {
            conflict
        });
    }
    if super::validate_private(&named).is_err() {
        return Err(conflict);
    }
    Ok(())
}

pub struct ReceiverHeader<'a> {
    pub binding: Binding<'a>,
    pub manifest: Manifest<'a>,
    pub name: &'a str,
    pub identity: StageIdentity,
    pub consumed: usize,
}

/// Append the Linux stage identity to LJB1. The checksum covers both records.
pub fn encode(request: &Binding, canonical: &[u8], name: &str, file: &File) -> io::Result<Vec<u8>> {
    stage_record::encode(request, canonical, name, || {
        let identity = StageIdentity::from(&file.metadata()?);
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&identity.device.to_be_bytes());
        bytes[8..].copy_from_slice(&identity.inode.to_be_bytes());
        Ok(bytes)
    })
}

/// Return the saved binding for LinuxStore to compare with the authenticated request
/// before reopening the stage and checking its identity.
pub fn decode(bytes: &[u8]) -> io::Result<ReceiverHeader<'_>> {
    let saved = stage_record::decode(bytes)?;
    let (device, inode) = saved.identity.split_at(8);
    Ok(ReceiverHeader {
        binding: saved.binding,
        manifest: saved.manifest,
        name: saved.name,
        identity: StageIdentity {
            device: u64::from_be_bytes(device.try_into().unwrap()),
            inode: u64::from_be_bytes(inode.try_into().unwrap()),
        },
        consumed: saved.consumed,
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{LocalDir, Log, create_fixture, fixture_binding};
    use super::*;
    use crate::recovery::checkpoint::confirmation;
    use crate::recovery::checkpoint::publication::PARTIAL_PREFIX;
    use crate::{
        layout::Layout,
        plan::plan,
        recovery::{journal, reconcile::Direction},
    };
    use std::{fs, io::Write, os::unix::fs::DirBuilderExt};

    #[test]
    fn killed_receiver_retries_only_the_uncheckpointed_tail() -> io::Result<()> {
        use crate::layout::CHUNK_SIZE;
        use std::{
            io::{BufRead, BufReader, Read},
            os::unix::process::ExitStatusExt,
            process::{Command, Stdio},
        };

        const CHILD: &str = "LUCIFER_TEST_UNCHECKPOINTED_TAIL";
        const PENDING: &str = "first requested";
        const READY: &str = "tail written";
        let child_dir = std::env::var_os(CHILD);
        let local;
        let path = match &child_dir {
            Some(path) => path.as_os_str(),
            None => {
                local = LocalDir::create("killed-receiver")?;
                local.0.as_os_str()
            }
        };
        let root = File::open(path)?;
        let destination = || RootedDestination::open(&root, "final");
        let parent = *destination()?.parent_id();
        let data = vec![7; CHUNK_SIZE as usize + 1];
        let canonical = plan(
            &mut data.as_slice(),
            Layout::new(data.len() as u64).unwrap(),
            None,
        )
        .unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let binding = Binding {
            parent: &parent,
            ..fixture_binding(&manifest)
        };
        let reopen = |nonce| recover_staging(destination().unwrap(), binding, &manifest, nonce);
        if child_dir.is_some() {
            let mut receiver = reopen(91).unwrap();
            let attempt = receiver.attempt();
            let mut batch = receiver.batch(&manifest).unwrap();
            let first = batch.request(attempt, 0).unwrap();
            writeln!(io::stdout(), "\n{PENDING}")?;
            io::stdin().read_exact(&mut [0])?;
            batch.receive(first, &data[..CHUNK_SIZE as usize]).unwrap();
            batch.finish()?;

            let mut batch = receiver.batch(&manifest).unwrap();
            let tail = batch.request(attempt, 1).unwrap();
            batch.receive(tail, &[7]).unwrap();
            writeln!(io::stdout(), "\n{READY}")?;
            io::stdin().read_exact(&mut [0])?;
            return Ok(());
        }

        LinuxStore::create(
            destination()?.into_parent(),
            &binding,
            &manifest,
            90,
            4096,
            |file, name, stage| DiskJournal::initialize(file, name, stage, binding, &canonical),
        )?;

        let mut child = Command::new(std::env::current_exe()?)
            .args([
                "killed_receiver_retries_only_the_uncheckpointed_tail",
                "--nocapture",
            ])
            .env(CHILD, path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut wait_for = |signal: &str| -> io::Result<()> {
            for line in lines.by_ref() {
                let line = line?;
                if line == PENDING || line == READY {
                    assert_eq!(line, signal);
                    return Ok(());
                }
            }
            Err(io::ErrorKind::UnexpectedEof.into())
        };
        let busy = |nonce| matches!(reopen(nonce), Err(super::super::RecoveryError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock);
        wait_for(PENDING)?;
        let before_receive = busy(92);
        child.stdin.as_mut().unwrap().write_all(&[1])?;
        wait_for(READY)?;
        let after_write = busy(93);
        child.kill()?;
        assert_eq!(child.wait()?.signal(), Some(libc::SIGKILL));
        assert!(before_receive);
        assert!(after_write);

        let mut receiver = reopen(94).unwrap();
        assert!(receiver.bitmap().missing().eq([1]));
        let attempt = receiver.attempt();
        let mut batch = receiver.batch(&manifest).unwrap();
        let tail = batch.request(attempt, 1).unwrap();
        batch.receive(tail, &[7]).unwrap();
        batch.finish()?;
        drop(receiver);
        assert_eq!(reopen(95).unwrap().bitmap().missing().next(), None);
        Ok(())
    }

    #[test]
    fn resuming_one_job_preserves_the_other_outstanding_request() -> io::Result<()> {
        use std::sync::mpsc;

        let local = LocalDir::create("concurrent-resume")?;
        let root = File::open(&local.0)?;
        let destination = |name| RootedDestination::open(&root, name).unwrap();
        let parent = *destination("first").parent_id();
        let canonical = plan(&mut &b"abc"[..], Layout::new(3).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let first = Binding {
            parent: &parent,
            final_name: "first",
            ..fixture_binding(&manifest)
        };
        let second = Binding {
            job: first.job + 1,
            final_name: "second",
            ..first
        };
        for job in [first, second] {
            LinuxStore::create(
                destination(job.final_name).into_parent(),
                &job,
                &manifest,
                90,
                4096,
                |file, name, stage| DiskJournal::initialize(file, name, stage, job, &canonical),
            )?;
        }
        let budget = RequestBudget::default();
        let reopen = |job, nonce| {
            let job: Binding<'_> = job;
            recover_staging_with_request_budget(
                destination(job.final_name),
                job,
                &manifest,
                nonce,
                budget.clone(),
            )
            .unwrap()
        };

        std::thread::scope(|scope| {
            let (ready, pending) = mpsc::channel();
            let (resume, wait) = mpsc::channel();
            let mut peer = reopen(second, 91);
            let manifest = &manifest;
            scope.spawn(move || {
                let attempt = peer.attempt();
                let mut batch = peer.batch(manifest).unwrap();
                let request = batch.request(attempt, 0).unwrap();
                ready.send(()).unwrap();
                wait.recv().unwrap();
                batch.receive(request, b"abc").unwrap();
                batch.finish().unwrap();
            });

            pending.recv().unwrap();
            assert!(matches!(
                reopen(first, 91).receive_prefetched(manifest, io::empty(), io::sink(), STREAM_BATCH),
                Err(ReceiveError::Transport(e)) if e.kind() == io::ErrorKind::UnexpectedEof
            ));
            let mut retry = reopen(first, 92);
            let attempt = retry.attempt();
            let mut batch = retry.batch(manifest).unwrap();
            let request = batch.request(attempt, 0).unwrap();
            batch.receive(request, b"abc").unwrap();
            batch.finish().unwrap();
            resume.send(()).unwrap();
        });
        for job in [first, second] {
            assert_eq!(reopen(job, 93).bitmap().missing().next(), None);
        }
        Ok(())
    }

    #[test]
    fn recovered_files_share_eight_requests_and_release_them_on_drop() -> io::Result<()> {
        use crate::{layout::CHUNK_SIZE, recovery::checkpoint::batch::Error};

        let local = LocalDir::create("recovery-budget")?;
        let root = File::open(&local.0)?;
        let parent = *RootedDestination::open(&root, "first")?.parent_id();
        let layout = Layout::new(8 * u64::from(CHUNK_SIZE)).unwrap();
        let canonical = crate::manifest::encode(layout, &[0; 32], &[[0; 32]; 8]).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let budget = RequestBudget::default();
        let reopen = |job, final_name| {
            let request = Binding {
                job,
                final_name,
                direction: Direction::Pull,
                parent: &parent,
                ..fixture_binding(&manifest)
            };
            let destination = || RootedDestination::open(&root, final_name).unwrap();
            let admitted = AdmittedJob::check(destination(), request, &canonical).unwrap();
            let interrupted = admitted.receive_over_stdio(
                90,
                3,
                RequestBudget::default(),
                &mut io::empty(),
                &mut io::sink(),
            );
            assert!(
                matches!(interrupted, Err(ReceiveNewError::Receive(ReceiveError::Transport(e)))
                if e.kind() == io::ErrorKind::UnexpectedEof)
            );
            recover_staging_with_request_budget(
                destination(),
                request,
                &manifest,
                91,
                budget.clone(),
            )
            .unwrap()
        };
        let mut first = reopen(7, "first");
        let mut second = reopen(8, "second");
        let mut a = first.batch(&manifest).unwrap();
        let mut b = second.batch(&manifest).unwrap();
        let left = Attempt { job: 7, nonce: 91 };
        let right = Attempt { job: 8, nonce: 91 };
        for index in 0..7 {
            a.request(left, index).unwrap();
        }
        check_new_push_slots(&root, &manifest, &budget, false)?;
        b.request(right, 0).unwrap();
        assert!(matches!(b.request(right, 1), Err(Error::Full)));
        drop(a);
        drop(first);
        for index in 1..8 {
            b.request(right, index).unwrap();
        }

        check_new_push_slots(&root, &manifest, &budget, true)?;
        check_new_and_resumed_pull_full(&root, &manifest, budget)
    }

    fn check_new_push_slots(
        root: &File,
        manifest: &Manifest<'_>,
        budget: &RequestBudget,
        full: bool,
    ) -> io::Result<()> {
        use crate::{
            agent::{AuthenticatedPush, PushError},
            chunk,
            manifest::wire,
            recovery::checkpoint::batch::{Error, Request},
        };
        let (job, name) = if full {
            (10, "blocked")
        } else {
            (9, "available")
        };
        let attempt = Attempt { job, nonce: 92 };
        let mut input = source_frame(attempt);
        wire::write(&mut input, attempt, 2, manifest)?;
        confirmation::write_start(&mut input, attempt, 3, manifest.id())?;
        let mut output = Vec::new();
        let result = AuthenticatedPush {
            initiator: PRINCIPALS.initiator,
            agent: PRINCIPALS.agent,
            expected: None,
        }
        .receive_with_request_budget(
            RootedDestination::open(root, name)?,
            attempt,
            budget.clone(),
            &mut input.as_slice(),
            &mut output,
        );
        let mut reply = output.as_slice();
        crate::push_binding::initiate(
            attempt,
            PRINCIPALS,
            b"/client/source",
            &mut reply,
            &mut io::sink(),
        )?;
        assert!(matches!(
            confirmation::read_answer(&mut reply, attempt, 2, manifest.id())?,
            confirmation::Answer::Held
        ));
        if full {
            assert!(matches!(
                result,
                Err(PushError::Receive(ReceiveNewError::Receive(
                    ReceiveError::Batch(Error::Full)
                )))
            ));
            assert!(reply.is_empty());
        } else {
            assert!(
                matches!(result, Err(PushError::Receive(ReceiveNewError::Receive(ReceiveError::Transport(e)))) if e.kind() == io::ErrorKind::UnexpectedEof)
            );
            let mut expected = Vec::new();
            chunk::request(
                &mut expected,
                Request {
                    attempt,
                    number: 1,
                    index: 0,
                },
            )?;
            assert_eq!(reply, expected);
        }
        Ok(())
    }

    fn check_new_and_resumed_pull_full(
        root: &File,
        manifest: &Manifest<'_>,
        budget: RequestBudget,
    ) -> io::Result<()> {
        use crate::{
            initiator::{AuthenticatedPull, PendingJob, ResumePullError, StartedPull},
            manifest::wire,
            recovery::checkpoint::batch::Error,
        };
        let pull = || AuthenticatedPull {
            initiator: b"client",
            agent: b"server",
            source: b"source",
            expected: None,
        };
        let target = || RootedDestination::open(root, "third");
        let pending = PendingJob::open(root, b"pull\0server:source\0third")?;
        let attempt = pending.new_attempt()?;
        let mut input = Vec::new();
        wire::write(&mut input, attempt, 2, manifest)?;
        let mut output = Vec::new();
        let interrupted = pull()
            .receive_with_request_budget(
                pending,
                attempt,
                target()?,
                budget.clone(),
                &mut input.as_slice(),
                &mut output,
            )
            .unwrap();
        assert!(matches!(
            interrupted.transfer,
            Err(ReceiveNewError::Receive(ReceiveError::Batch(Error::Full)))
        ));
        assert!(output.is_empty());
        let StartedPull::Resume(resume) = pull()
            .recover_started_with_request_budget(&interrupted.pending, target()?, budget)
            .unwrap()
        else {
            panic!("expected a resumable stage")
        };
        input.clear();
        wire::write(&mut input, resume.attempt(), 2, manifest)?;
        let mut output = Vec::new();
        assert!(matches!(
            resume.receive_over_stdio(&mut input.as_slice(), &mut output),
            Err(ResumePullError::Receive(ReceiveNewError::Receive(
                ReceiveError::Batch(Error::Full)
            )))
        ));
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn truncated_prefetched_reply_reopens_with_only_the_tail_missing() -> io::Result<()> {
        check_prefetch_resume(false)
    }

    #[test]
    fn repaired_prefix_survives_a_second_truncated_prefetched_reply() -> io::Result<()> {
        check_prefetch_resume(true)
    }

    fn check_prefetch_resume(repair_prefix: bool) -> io::Result<()> {
        use crate::{
            chunk, layout::CHUNK_SIZE, recovery::checkpoint::batch::Request, sender::Sender,
        };

        let local = LocalDir::create(&format!("prefetch-resume-{repair_prefix}"))?;
        let root = File::open(&local.0)?;
        let destination = || RootedDestination::open(&root, "final");
        let parent = *destination()?.parent_id();
        let data = vec![7; CHUNK_SIZE as usize + 2];
        let layout = Layout::new(data.len() as u64).unwrap();
        let canonical = plan(&mut data.as_slice(), layout, None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let binding = Binding {
            parent: &parent,
            ..fixture_binding(&manifest)
        };
        let receiver = LinuxStore::create(
            destination()?.into_parent(),
            &binding,
            &manifest,
            90,
            4096,
            |file, name, stage| DiskJournal::initialize(file, name, stage, binding, &canonical),
        )?;
        let exchange = |nonce, indices: &[u32]| {
            let attempt = Attempt {
                job: binding.job,
                nonce,
            };
            let mut requests = Vec::new();
            for (number, &index) in (1..).zip(indices) {
                chunk::request(
                    &mut requests,
                    Request {
                        attempt,
                        number,
                        index,
                    },
                )
                .unwrap();
            }
            chunk::finish(&mut requests, attempt, indices.len() as u64).unwrap();
            let mut source = io::Cursor::new(&data);
            let mut sender = Sender::new(&mut source, &manifest, attempt);
            let mut replies = Vec::new();
            chunk::serve_all(&requests[..], &mut replies, &mut sender).unwrap();
            (requests, replies)
        };
        let (_, mut replies) = exchange(90, &[0, 1]);
        replies.pop();
        assert!(matches!(
            receiver.receive_prefetched(&manifest, &replies[..], io::sink(), STREAM_BATCH),
            Err(ReceiveError::Transport(e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ));

        if repair_prefix {
            use std::os::unix::fs::FileExt;

            let path = local.0.join(format!(".lucifer/job-{:032x}", binding.job));
            let journal = fs::read(path)?;
            let saved = replay(&journal)?;
            assert_eq!(saved.checkpoints.recorded, [0]);
            let stage = local.0.join(saved.header.name);
            File::options()
                .write(true)
                .open(stage)?
                .write_all_at(&[0], 0)?;

            let retry = recover_staging(destination()?, binding, &manifest, 91).unwrap();
            assert!(retry.bitmap().missing().eq([0, 1]));
            let (_, mut replies) = exchange(91, &[0, 1]);
            replies.pop();
            assert!(matches!(
                retry.receive_prefetched(&manifest, &replies[..], io::sink(), STREAM_BATCH),
                Err(ReceiveError::Transport(e)) if e.kind() == io::ErrorKind::UnexpectedEof
            ));
        }

        let recovered = recover_staging(destination()?, binding, &manifest, 92).unwrap();
        assert!(recovered.bitmap().missing().eq([1]));
        let (expected, tail) = exchange(92, &[1]);
        let mut output = Vec::new();
        let complete = recovered
            .receive_prefetched(&manifest, &tail[..], &mut output, STREAM_BATCH)
            .unwrap();
        assert_eq!(output, expected);
        assert_eq!(complete.bitmap().missing().next(), None);
        Ok(())
    }

    #[test]
    fn staging_repair_survives_reopen_and_allows_only_the_missing_chunk() -> io::Result<()> {
        use crate::{layout::CHUNK_SIZE, recovery::checkpoint::SourceConfirmation};
        use std::os::unix::fs::FileExt;

        let local = LocalDir::create("staging-repair")?;
        let root = File::open(&local.0)?;
        let destination = || RootedDestination::open(&root, "final");
        let parent = *destination()?.parent_id();
        let data = vec![7; CHUNK_SIZE as usize + 1];
        let layout = Layout::new(data.len() as u64).unwrap();
        let canonical = plan(&mut data.as_slice(), layout, None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let request = Binding {
            parent: &parent,
            ..fixture_binding(&manifest)
        };
        let mut receiver = LinuxStore::create(
            destination()?.into_parent(),
            &request,
            &manifest,
            90,
            4096,
            |file, name, stage| DiskJournal::initialize(file, name, stage, request, &canonical),
        )?;
        let mut batch = receiver.batch(&manifest).unwrap();
        for index in [0, 1] {
            let reply = batch
                .request(
                    Attempt {
                        job: request.job,
                        nonce: 90,
                    },
                    index,
                )
                .unwrap();
            let range = layout.range(index).unwrap();
            batch
                .receive(reply, &data[range.start as usize..range.end as usize])
                .unwrap();
        }
        assert_eq!(batch.finish()?.generation(), 1);
        drop(receiver);

        let path = local.0.join(format!(".lucifer/job-{:032x}", request.job));
        let stage = local.0.join(replay(&fs::read(&path)?)?.header.name);
        let file = File::options().write(true).open(&stage)?;
        file.write_all_at(&[0], CHUNK_SIZE.into())?;
        File::options()
            .append(true)
            .open(&path)?
            .write_all(b"LCS1")?;
        let torn = fs::read(&path)?;
        let journal = File::open(&path)?;
        let modified = journal.metadata()?.modified()?;
        journal.set_modified(std::time::SystemTime::UNIX_EPOCH)?;
        for other in [
            Binding {
                agent: b"other",
                ..request
            },
            Binding {
                direction: Direction::Pull,
                ..request
            },
        ] {
            assert!(matches!(
                recover_staging(destination()?, other, &manifest, 91),
                Err(super::super::RecoveryError::Binding(
                    super::super::BindingError::Conflict
                ))
            ));
        }
        assert!(matches!(
            recover_staging(destination()?, request, &manifest, 91),
            Err(super::super::RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        journal.set_modified(modified)?;
        assert_eq!(fs::read(&path)?, torn);

        let recovered = recover_staging(destination()?, request, &manifest, 92).unwrap();
        assert!(recovered.bitmap().missing().eq([1]));
        drop(recovered);
        assert_eq!(replay(&fs::read(&path)?)?.checkpoints.recorded, [0]);
        File::options()
            .append(true)
            .open(&path)?
            .write_all(b"LCP1")?;
        file.write_all_at(&[7], CHUNK_SIZE.into())?;
        let mut recovered = recover_staging(destination()?, request, &manifest, 93).unwrap();
        assert!(recovered.bitmap().missing().eq([1]));
        let attempt = Attempt {
            job: request.job,
            nonce: 93,
        };
        let mut batch = recovered.batch(&manifest).unwrap();
        let reply = batch.request(attempt, 1).unwrap();
        batch.receive(reply, &[7]).unwrap();
        assert_eq!(batch.finish()?.generation(), 4);
        let confirmed = SourceConfirmation {
            attempt,
            manifest_id: manifest.id(),
        };
        recovered.commit(&manifest, Some(confirmed), None).unwrap();
        drop(recovered);
        assert_eq!(fs::read(local.0.join("final"))?, data);
        assert_eq!(replay(&fs::read(&path)?)?.publication, Publication::Receipt);
        assert!(
            matches!(recover_staging(destination()?, request, &manifest, 94),
            Err(super::super::RecoveryError::Io(e)) if e.kind() == io::ErrorKind::InvalidInput)
        );
        let receipt = confirm_receipt(destination()?, &request, &manifest, 95).unwrap();
        assert_eq!(&receipt.digest, manifest.file_digest());
        Ok(())
    }

    #[test]
    fn admitted_pull_keeps_its_lock_and_can_resume_after_the_name_was_taken() -> io::Result<()> {
        let local = LocalDir::create("admitted-pull")?;
        let root = File::open(&local.0)?;
        let destination = || RootedDestination::open(&root, "final");
        let parent = *destination()?.parent_id();
        let canonical = plan(&mut &b"x"[..], Layout::new(1).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let request = Binding {
            parent: &parent,
            direction: Direction::Pull,
            ..fixture_binding(&manifest)
        };
        let admitted = AdmittedJob::check(destination()?, request, &canonical)?;
        let other = Binding { job: 8, ..request };
        let rival = AdmittedJob::check(destination()?, other, &canonical);
        assert!(matches!(rival, Err(e) if e.kind() == io::ErrorKind::WouldBlock));

        // A program that ignores the lock takes the name after the start record.
        fs::write(local.0.join("final"), b"other")?;
        let result = admitted.receive_over_stdio(
            90,
            3,
            RequestBudget::default(),
            &mut io::empty(),
            &mut io::sink(),
        );
        assert!(
            matches!(result, Err(ReceiveNewError::Create(e)) if e.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(fs::read(local.0.join("final"))?, b"other");
        fs::remove_file(local.0.join("final"))?;
        let resumed = recover_staging(destination()?, request, &manifest, 91).unwrap();
        assert!(resumed.bitmap().missing().eq([0]));
        Ok(())
    }

    #[test]
    fn oversized_binding_leaves_the_destination_directory_empty() -> io::Result<()> {
        let dir =
            std::env::temp_dir().join(format!("lucifer-oversize-binding-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let canonical = plan(&mut io::empty(), Layout::new(0).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let source = vec![b'x'; header::MAX_HEADER];
        let target = RootedDestination::open(&File::open(&dir)?, "final")?;
        let parent = *target.parent_id();
        let request = Binding {
            parent: &parent,
            source: &source,
            ..fixture_binding(&manifest)
        };
        let result = AdmittedJob::check(target, request, &canonical);
        let empty = fs::read_dir(&dir)?.next().is_none();
        fs::remove_dir_all(dir)?;
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidInput));
        assert!(empty);
        Ok(())
    }

    #[test]
    fn push_rejects_a_different_digest_before_waiting_for_start() -> io::Result<()> {
        use crate::agent::{AuthenticatedPush, PushError};
        use crate::manifest::{Error, wire};

        let local = LocalDir::create("push-expectation")?;
        let destination = RootedDestination::open(&File::open(&local.0)?, "copy")?;
        let parent = *destination.parent_id();
        let canonical = plan(&mut io::empty(), Layout::new(0).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let attempt = Attempt { job: 7, nonce: 9 };
        let mut input = source_frame(attempt);
        wire::write(&mut input, attempt, 2, &manifest)?;
        let mut output = Vec::new();
        let result = AuthenticatedPush {
            initiator: b"client",
            agent: b"server",
            expected: Some([0; 32]),
        }
        .receive_over_stdio(destination, attempt, &mut input.as_slice(), &mut output);
        assert!(matches!(
            result,
            Err(PushError::Manifest(wire::ReadError::Manifest(
                Error::ExpectationMismatch
            )))
        ));
        let mut reply = output.as_slice();
        let ids = crate::push_binding::initiate(
            attempt,
            PRINCIPALS,
            b"/client/source",
            &mut reply,
            &mut io::sink(),
        )?;
        assert_eq!(ids.parent, parent);
        assert!(reply.is_empty());
        assert!(fs::read_dir(&local.0)?.next().is_none());
        Ok(())
    }

    #[test]
    fn push_rejects_a_source_from_another_attempt_or_principal_before_any_output() -> io::Result<()>
    {
        use crate::agent::{AuthenticatedPush, PushError};

        let local = LocalDir::create("push-source")?;
        let attempt = Attempt { job: 7, nonce: 9 };
        let stale = Attempt {
            nonce: 10,
            ..attempt
        };
        for (sent, initiator, agent) in [
            (stale, &b"client"[..], &b"server"[..]),
            (attempt, b"other", b"server"),
            (attempt, b"client", b"other"),
            (attempt, b"clients", b"erver"),
        ] {
            let destination = RootedDestination::open(&File::open(&local.0)?, "copy")?;
            let input = source_frame(sent);
            let mut output = Vec::new();
            let result = AuthenticatedPush {
                initiator,
                agent,
                expected: None,
            }
            .receive_over_stdio(
                destination,
                attempt,
                &mut input.as_slice(),
                &mut output,
            );
            assert!(
                matches!(result, Err(PushError::Binding(e)) if e.kind() == io::ErrorKind::InvalidData)
            );
            assert!(output.is_empty());
            assert!(fs::read_dir(&local.0)?.next().is_none());
        }
        Ok(())
    }

    const PRINCIPALS: crate::push_binding::Principals<'static> = crate::push_binding::Principals {
        initiator: b"client",
        agent: b"server",
    };

    #[test]
    fn resumed_push_obeys_shared_request_limit() -> io::Result<()> {
        use crate::{
            agent::{AuthenticatedPush, PushError},
            chunk,
            layout::CHUNK_SIZE,
            manifest::wire,
            push_binding,
            recovery::checkpoint::batch::{Error, Request},
        };

        let local = LocalDir::create("resume-push-budget")?;
        let root = File::open(&local.0)?;
        let destination = |name| RootedDestination::open(&root, name);
        let layout = Layout::new(8 * u64::from(CHUNK_SIZE)).unwrap();
        let canonical = crate::manifest::encode(layout, &[0; 32], &[[0; 32]; 8]).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let parent = *destination("busy")?.parent_id();
        let source = push_binding::source_id(b"/client/source");
        let busy = Binding {
            parent: &parent,
            source: &source,
            final_name: "busy",
            ..fixture_binding(&manifest)
        };
        let target = Binding {
            job: 8,
            final_name: "target",
            ..busy
        };
        for request in [busy, target] {
            LinuxStore::create(
                destination(request.final_name)?.into_parent(),
                &request,
                &manifest,
                90,
                4096,
                |file, name, stage| DiskJournal::initialize(file, name, stage, request, &canonical),
            )?;
        }
        let budget = RequestBudget::default();
        let mut other = recover_staging_with_request_budget(
            destination("busy")?,
            busy,
            &manifest,
            91,
            budget.clone(),
        )
        .unwrap();
        let mut batch = other.batch(&manifest).unwrap();
        let active = Attempt {
            job: busy.job,
            nonce: 91,
        };
        for index in 0..8 {
            batch.request(active, index).unwrap();
        }

        let resume = |nonce| -> io::Result<_> {
            let attempt = Attempt {
                job: target.job,
                nonce,
            };
            let mut input = source_frame(attempt);
            wire::write(&mut input, attempt, 2, &manifest)?;
            confirmation::write_start(&mut input, attempt, 4, manifest.id())?;
            let mut output = Vec::new();
            let result = AuthenticatedPush {
                initiator: PRINCIPALS.initiator,
                agent: PRINCIPALS.agent,
                expected: None,
            }
            .answer_query_with_request_budget(
                destination("target")?,
                attempt,
                budget.clone(),
                &mut input.as_slice(),
                &mut output,
            );
            let mut reply = output.as_slice();
            push_binding::initiate(
                attempt,
                PRINCIPALS,
                b"/client/source",
                &mut reply,
                &mut io::sink(),
            )?;
            for number in [3, 4] {
                assert!(matches!(
                    confirmation::read_result(&mut reply, attempt, number, &manifest)?,
                    confirmation::QueryResult::Staging
                ));
            }
            Ok((attempt, result, reply.to_vec()))
        };
        let (_, result, requests) = resume(92)?;
        assert!(matches!(
            result,
            Err(PushError::Receive(ReceiveNewError::Receive(
                ReceiveError::Batch(Error::Full)
            )))
        ));
        assert!(requests.is_empty());

        drop(batch);
        drop(other);
        let (attempt, result, requests) = resume(93)?;
        assert!(
            matches!(result, Err(PushError::Receive(ReceiveNewError::Receive(ReceiveError::Transport(e)))) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
        let mut expected = Vec::new();
        chunk::request(
            &mut expected,
            Request {
                attempt,
                number: 1,
                index: 0,
            },
        )?;
        assert_eq!(requests, expected);
        Ok(())
    }

    fn source_frame(attempt: Attempt) -> Vec<u8> {
        let mut frame = Vec::new();
        let sent = crate::push_binding::initiate(
            attempt,
            PRINCIPALS,
            b"/client/source",
            &mut io::empty(),
            &mut frame,
        );
        assert!(matches!(sent, Err(e) if e.kind() == io::ErrorKind::UnexpectedEof));
        frame
    }

    #[test]
    fn stdio_completion_leaves_a_bound_checkpoint_intent_and_receipt() -> io::Result<()> {
        check_stdio_completion(Direction::Push)?;
        check_stdio_completion(Direction::Pull)
    }

    fn check_receipt_query(
        dir: &std::path::Path,
        direction: Direction,
        bytes: &[u8],
    ) -> io::Result<()> {
        use super::super::{FinishError::Reconcile, namespace};
        use crate::initiator::PendingJob;
        use std::os::unix::fs::PermissionsExt;

        fs::remove_file(dir.join("source"))?;
        let parent = File::open(dir)?;
        let key = match direction {
            Direction::Push => b"push",
            Direction::Pull => b"pull",
        };
        let retry = PendingJob::open(&parent, key)?;
        let attempt = retry.new_attempt()?;
        let plan = retry.plan()?.unwrap();
        let destination = dir.join("inbox/copy");
        let query = |binding: &Binding<'_>| {
            confirm_receipt(
                match direction {
                    Direction::Push => RootedDestination::open(&parent, "inbox/copy"),
                    Direction::Pull => RootedDestination::open_local(&destination),
                }
                .unwrap(),
                binding,
                &plan.manifest,
                attempt.nonce,
            )
        };
        let inbox = File::open(dir.join("inbox"))?;
        let lock = namespace::lock(&namespace::existing(&inbox)?, c"copy")?;
        assert!(
            matches!(query(&plan.binding), Err(FinishError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock)
        );
        drop(lock);
        let mut reply = Vec::new();
        query(&plan.binding).unwrap().write(&mut reply, 1)?;
        confirmation::read_completion(&mut &reply[..], attempt, 1, *plan.manifest.file_digest())?;
        let other = Binding {
            agent: b"other!",
            ..plan.binding
        };
        let conflict = |binding: &Binding<'_>| {
            assert!(matches!(
                query(binding),
                Err(Reconcile(ReconcileError::Action(Action::Conflict)))
            ));
        };
        let partial = dir.join("inbox").join(decode(bytes)?.name);
        fs::write(&partial, b"stage")?;
        conflict(&plan.binding);
        fs::remove_file(&partial)?;
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o640))?;
        conflict(&plan.binding);
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o600))?;
        for altered in [b"payloae".as_slice(), b"pay"] {
            fs::write(&destination, altered)?;
            assert!(matches!(
                query(&plan.binding),
                Err(FinishError::ReceiptIntegrityMismatch)
            ));
        }
        let original = dir.join("inbox/original");
        fs::rename(&destination, &original)?;
        conflict(&other);
        assert!(matches!(
            query(&plan.binding),
            Err(Reconcile(ReconcileError::Action(Action::Unknown)))
        ));
        std::os::unix::fs::symlink(&original, &destination)?;
        conflict(&plan.binding);
        fs::remove_file(&destination)?;
        fs::hard_link(&original, &destination)?;
        conflict(&plan.binding);
        fs::remove_file(&destination)?;
        fs::write(&destination, b"payload")?;
        for mode in [0o644, 0o600] {
            fs::set_permissions(&destination, fs::Permissions::from_mode(mode))?;
            assert!(matches!(
                query(&plan.binding),
                Err(FinishError::ReceiptIdentityMismatch)
            ));
        }
        let journal = dir.join(format!("inbox/.lucifer/job-{:032x}", attempt.job));
        assert_eq!(fs::read(&journal)?, bytes);
        fs::rename(&original, &destination)?;
        fs::write(&destination, b"payload")?;
        let intent = bytes.len() - 36;
        for end in [intent - 1, intent, bytes.len() - 1] {
            let torn = &bytes[..end];
            fs::write(&journal, torn)?;
            conflict(&other);
            if direction == Direction::Push || end < intent {
                assert!(matches!(
                    query(&plan.binding),
                    Err(Reconcile(ReconcileError::Action(Action::Unknown)))
                ));
                assert_eq!(fs::read(&journal)?, torn);
                continue;
            }
            fs::rename(&destination, &partial)?;
            assert!(matches!(
                query(&plan.binding),
                Err(Reconcile(ReconcileError::Action(Action::Unknown)))
            ));
            assert_eq!(fs::read(&journal)?, torn);
            fs::rename(&partial, &original)?;
            fs::write(&destination, b"payload")?;
            conflict(&plan.binding);
            fs::remove_file(&destination)?;
            fs::rename(&original, &destination)?;
            fs::write(&destination, b"payloae")?;
            assert!(matches!(
                query(&plan.binding),
                Err(Reconcile(ReconcileError::Verification(
                    readback::Error::Digest
                )))
            ));
            assert_eq!(fs::read(&journal)?, torn);
            fs::write(&destination, b"payload")?;
            for _ in 0..2 {
                let mut reply = Vec::new();
                query(&plan.binding).unwrap().write(&mut reply, 1)?;
                confirmation::read_completion(
                    &mut &reply[..],
                    attempt,
                    1,
                    *plan.manifest.file_digest(),
                )?;
                assert_eq!(fs::read(&journal)?, bytes);
            }
        }
        Ok(())
    }

    fn check_stdio_completion(direction: Direction) -> io::Result<()> {
        use crate::initiator::PendingJob;
        use crate::sender::linux::rooted::RootedSource;
        use std::os::unix::net::UnixStream;

        let local = LocalDir::create("disk-stdio")?;
        let dir = &local.0.join("root");
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        fs::write(dir.join("source"), b"payload")?;
        let parent = File::open(dir)?;
        let source = RootedSource::plan(&parent, "source", None).unwrap();
        let inbox = dir.join("inbox");
        fs::DirBuilder::new().mode(0o700).create(&inbox)?;
        let destination = inbox.join("copy");
        let target = match direction {
            Direction::Push => RootedDestination::open(&parent, "inbox/copy")?,
            Direction::Pull => RootedDestination::open_local(&destination)?,
        };
        let parent_id = *target.parent_id();
        let final_name = target.final_name();
        let push_id = blake3::derive_key("lucifer xfer push source v1", b"/client/source");
        let (request, layout) = std::thread::scope(|scope| -> io::Result<_> {
            let (sender, peer) = UnixStream::pair()?;
            let timeout = Some(std::time::Duration::from_secs(10));
            sender.set_read_timeout(timeout)?;
            peer.set_read_timeout(timeout)?;
            let pending = PendingJob::open(
                &parent,
                match direction {
                    Direction::Push => b"push",
                    Direction::Pull => b"pull",
                },
            )?;
            let attempt = pending.new_attempt()?;
            let expected =
                (direction == Direction::Pull).then(|| *blake3::hash(b"payload").as_bytes());
            let manifest = Manifest::parse(source.canonical(), expected.as_ref()).unwrap();
            let layout = manifest.layout();
            let request = Binding {
                job: attempt.job,
                direction,
                expected,
                parent: &parent_id,
                source: if direction == Direction::Push {
                    &push_id
                } else {
                    b"source"
                },
                final_name,
                initiator: &[1; 16],
                agent: &[2; 16],
                manifest_id: manifest.id(),
                no_replace: true,
            };
            match direction {
                Direction::Push => {
                    scope.spawn(move || {
                        let outcome = crate::initiator::AuthenticatedPush {
                            initiator: request.initiator,
                            agent: request.agent,
                            source: b"/client/source",
                            remote: "inbox/copy",
                            expected,
                        }
                        .send_over_stdio(pending, attempt, source, &mut &sender, &mut &sender)
                        .unwrap();
                        assert!(outcome.pending.plan().unwrap().unwrap().binding == request);
                        outcome.transfer.unwrap();
                    });
                    let account = File::open(&local.0)?;
                    crate::linux::create_private(&account, c"access")?.write_all(b"create\n")?;
                    crate::linux::create_private(&account, c"principals")?
                        .write_all(&[request.initiator, request.agent].concat())?;
                    crate::control::serve_from(&peer, &peer, || Ok(account)).unwrap();
                }
                Direction::Pull => {
                    scope.spawn(move || {
                        let mut output = io::BufWriter::new(&sender);
                        source
                            .serve_pull_over_stdio(attempt, 2, 3, &mut &sender, &mut output)
                            .unwrap();
                    });
                    let canonical =
                        crate::manifest::wire::read(&mut &peer, attempt, 2, None).unwrap();
                    let outcome = pending
                        .pull_over_stdio(
                            request, attempt, target, &canonical, &mut &peer, &mut &peer,
                        )
                        .unwrap();
                    outcome.transfer.unwrap();
                    assert!(outcome.pending.has_started());
                }
            }
            Ok((request, layout))
        })?;
        let identity = StageIdentity::from(&destination.metadata()?);
        let bytes = fs::read(inbox.join(format!(".lucifer/job-{:032x}", request.job)))?;
        let published = fs::read(&destination)?;
        assert_eq!(published, b"payload");
        let saved = decode(&bytes)?;
        assert!(saved.binding == request && saved.identity == identity);
        let mut expected = bytes[..saved.consumed].to_vec();
        expected.extend(journal::encode(layout, 1, &[0])?);
        expected.extend(b"LCI1");
        expected.extend(blake3::hash(b"payload").as_bytes());
        expected.extend(blake3::hash(&expected).as_bytes());
        expected.extend(b"LCR1");
        expected.extend(blake3::hash(&expected).as_bytes());
        assert_eq!(&bytes[saved.consumed..], &expected[saved.consumed..]);
        check_receipt_query(dir, direction, &bytes)?;
        let checkpoint = saved.consumed + journal::RECORD;
        let intent = checkpoint + 68;
        for end in saved.consumed..=bytes.len() {
            let result = replay(&bytes[..end])?;
            let expected = if end == bytes.len() {
                (Publication::Receipt, end)
            } else if end >= intent {
                (Publication::Intent, intent)
            } else if end >= checkpoint {
                (Publication::Staging, checkpoint)
            } else {
                (Publication::Staging, saved.consumed)
            };
            assert_eq!(
                (result.publication, result.valid_end),
                expected,
                "cut {end}"
            );
            assert_eq!(result.checkpoints.generation, u64::from(end >= checkpoint));
        }
        for index in 0..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[index] ^= 1;
            assert!(matches!(replay(&damaged), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        }
        let mut wrong_digest = bytes[..intent - 32].to_vec();
        wrong_digest[checkpoint + 4] ^= 1;
        wrong_digest.extend(blake3::hash(&wrong_digest).as_bytes());
        assert!(replay(&wrong_digest).is_err());
        for end in [intent - 1, bytes.len() - 1] {
            let mut torn = bytes[..end].to_vec();
            torn[end - 1] ^= 1;
            assert!(replay(&torn).is_err());
        }
        for (offset, suffix) in [
            (saved.consumed, b"LCI".as_slice()),
            (checkpoint, b"LCP"),
            (checkpoint, b"LCR1"),
            (checkpoint, b"LX"),
            (intent, b"LCI1"),
            (intent, b"LCP1"),
            (bytes.len(), b"L"),
        ] {
            let mut invalid = bytes[..offset].to_vec();
            invalid.extend(suffix);
            assert!(replay(&invalid).is_err(), "{offset} {suffix:?}");
        }
        Ok(())
    }

    #[test]
    fn intent_binds_the_exact_checkpoint_history_even_when_empty() -> io::Result<()> {
        use super::super::Journal;
        use crate::layout::CHUNK_SIZE;
        use std::io::Read;

        let dir = std::env::temp_dir().join(format!("lucifer-history-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        for size in [0, u64::from(CHUNK_SIZE) + 1] {
            let name = format!("{PARTIAL_PREFIX}{size:032x}");
            let stage = File::create_new(dir.join(&name))?;
            stage.set_len(size)?;
            let path = dir.join(format!("journal-{size}"));
            let layout = Layout::new(size).unwrap();
            let canonical = plan(&mut io::repeat(0).take(size), layout, None).unwrap();
            let manifest = Manifest::parse(&canonical, None).unwrap();
            let request = fixture_binding(&manifest);
            let mut writer = DiskJournal::initialize(
                File::create_new(&path)?,
                &name,
                &stage,
                request,
                &canonical,
            )?;
            if size != 0 {
                writer.append(1, &[1])?;
                writer.sync()?;
                writer.append(2, &[0])?;
                writer.sync()?;
            }
            let end = fs::read(&path)?.len();
            writer.sync_intent(&stage, *manifest.file_digest())?;
            writer.sync_receipt()?;
            let mut bytes = fs::read(path)?;
            let result = replay(&bytes)?;
            assert!(result.header.binding == request);
            assert!(result.header.identity == StageIdentity::from(&stage.metadata()?));
            assert_eq!(result.header.name, name);
            assert_eq!(result.publication, Publication::Receipt);
            if size == 0 {
                assert!(result.checkpoints.recorded.is_empty());
                for cut in end..bytes.len() {
                    assert_eq!(
                        replay(&bytes[..cut])?.valid_end,
                        if cut < end + 68 { end } else { end + 68 }
                    );
                }
                bytes.truncate(end);
                bytes.extend(b"LCP");
            } else {
                assert_eq!(result.checkpoints.recorded, [1, 0]);
                let split = end - journal::RECORD;
                bytes[split - journal::RECORD..split].copy_from_slice(&journal::encode(
                    layout,
                    1,
                    &[0],
                )?);
                bytes[split..end].copy_from_slice(&journal::encode(layout, 2, &[1])?);
                assert_eq!(replay(&bytes[..end])?.checkpoints.recorded, [0, 1]);
            }
            assert!(matches!(replay(&bytes), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        }
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn restores_the_recorded_stage_and_preserves_the_first_checkpoint() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("lucifer-record-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let layout = Layout::new(1).unwrap();
        let canonical = plan(&mut &b"x"[..], layout, None).unwrap();
        let request = fixture_binding(&Manifest::parse(&canonical, None).unwrap());
        let mut created = None;
        drop(create_fixture(
            File::open(&dir)?,
            request.final_name,
            request.job,
            b"x",
            4096,
            |_, _| Ok(()),
            |mut file, name, stage| {
                created = Some((name.to_owned(), StageIdentity::from(&stage.metadata()?)));
                file.write_all(&encode(&request, &canonical, name, stage)?)?;
                file.write_all(&journal::encode(layout, 1, &[0])?)?;
                Log::recorded(stage)
            },
        )?);
        let bytes = fs::read(dir.join(format!(".lucifer/job-{:032x}", request.job)))?;
        let saved = decode(&bytes)?;
        let (name, identity) = created.unwrap();
        assert!(saved.binding == request);
        assert_eq!(saved.name, name);
        assert!(saved.identity == identity);
        let start = header::decode(&bytes)?.consumed;
        let mut expected = b"LST1".to_vec();
        expected.extend(name.as_bytes());
        expected.extend(identity.device.to_be_bytes());
        expected.extend(identity.inode.to_be_bytes());
        assert_eq!(&bytes[start..saved.consumed - 32], expected);
        assert_eq!(
            journal::replay(saved.manifest.layout(), 0, &bytes[saved.consumed..])?.recorded,
            [0]
        );
        fs::remove_dir_all(dir)?;
        check_invalid_records(&bytes[..saved.consumed], request, &canonical)
    }

    fn check_invalid_records(bytes: &[u8], request: Binding, canonical: &[u8]) -> io::Result<()> {
        let other_agent = Binding {
            agent: b"other",
            ..request
        };
        assert!(matches!(
            decode(bytes)?
                .binding
                .validate_request(&other_agent, &Manifest::parse(canonical, None).unwrap()),
            Err(crate::recovery::reconcile::BindingError::Conflict)
        ));
        let header_len = header::decode(bytes)?.consumed;
        for end in header_len..bytes.len() {
            assert!(decode(&bytes[..end]).is_err());
        }
        let other = Binding { job: 8, ..request };
        let mut spliced = header::encode(&other, canonical)?;
        spliced.extend_from_slice(&bytes[header_len..]);
        assert!(decode(&spliced).is_err());
        let mut invalid = bytes.to_vec();
        let (body, checksum) = invalid.split_last_chunk_mut::<32>().unwrap();
        body[header_len + b"LST1".len()] = b'/';
        *checksum = *blake3::hash(body).as_bytes();
        assert!(matches!(decode(&invalid), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        Ok(())
    }

    #[test]
    fn push_that_cannot_fit_is_refused_before_staging() -> io::Result<()> {
        use crate::agent::{AuthenticatedPush, PushError};
        use crate::layout::{CHUNK_SIZE, MAX_SIZE};
        use crate::manifest::{encode, wire};

        // A tmpfs cannot hold the largest file, whatever the size of the disk.
        let path = format!("/dev/shm/lucifer-push-full-{}", std::process::id());
        let local = LocalDir(path.into());
        fs::DirBuilder::new().mode(0o700).create(&local.0)?;
        let root = File::open(&local.0)?;
        let chunks = vec![[7; 32]; (MAX_SIZE / u64::from(CHUNK_SIZE)) as usize];
        let canonical = encode(Layout::new(MAX_SIZE).unwrap(), &[7; 32], &chunks).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let attempt = Attempt { job: 7, nonce: 91 };
        let mut input = source_frame(attempt);
        wire::write(&mut input, attempt, 2, &manifest)?;
        let mut output = Vec::new();
        let result = AuthenticatedPush {
            initiator: PRINCIPALS.initiator,
            agent: PRINCIPALS.agent,
            expected: None,
        }
        .receive_over_stdio(
            RootedDestination::open(&root, "final")?,
            attempt,
            &mut input.as_slice(),
            &mut output,
        );
        assert!(
            matches!(&result, Err(PushError::Refused(e)) if e.kind() == io::ErrorKind::StorageFull),
            "{result:?}"
        );
        let mut full = Vec::new();
        confirmation::write_refusal(
            &mut full,
            attempt,
            2,
            manifest.id(),
            io::ErrorKind::StorageFull,
        )?;
        assert!(!full.is_empty() && output.ends_with(&full));
        for entry in fs::read_dir(&local.0)? {
            assert_eq!(entry?.file_name(), ".lucifer");
        }
        for entry in fs::read_dir(local.0.join(".lucifer"))? {
            let name = entry?.file_name().into_string().unwrap();
            assert!(name.starts_with("lock-"), "{name}");
        }
        Ok(())
    }

    #[test]
    fn receive_push_requires_current_permission_before_staging() -> io::Result<()> {
        use crate::agent::{AuthenticatedPush, PushError};
        use crate::manifest::wire;

        let local = LocalDir::create("push-start")?;
        let root = File::open(&local.0)?;
        let canonical = plan(&mut io::empty(), Layout::new(0).unwrap(), None).unwrap();
        let manifest = Manifest::parse(&canonical, None).unwrap();
        let id = manifest.id();
        let attempt = Attempt { job: 7, nonce: 91 };
        let stale = Attempt {
            nonce: 90,
            ..attempt
        };
        for (case, start) in [
            ("missing", None),
            ("stale", Some((stale, 3, id))),
            ("other manifest", Some((attempt, 3, [0; 32]))),
            ("other number", Some((attempt, 2, id))),
        ] {
            let mut input = source_frame(attempt);
            wire::write(&mut input, attempt, 2, &manifest)?;
            if let Some((attempt, number, id)) = start {
                confirmation::write_start(&mut input, attempt, number, id)?;
            }
            let mut output = Vec::new();
            let result = AuthenticatedPush {
                initiator: PRINCIPALS.initiator,
                agent: PRINCIPALS.agent,
                expected: None,
            }
            .receive_over_stdio(
                RootedDestination::open(&root, "final")?,
                attempt,
                &mut input.as_slice(),
                &mut output,
            );
            assert!(
                matches!(result, Err(PushError::Start(_))),
                "{case}: {result:?}"
            );
            let mut held = Vec::new();
            confirmation::write_held(&mut held, attempt, 2, id)?;
            assert!(output.ends_with(&held), "{case}");
            let mut names = vec![];
            for directory in [local.0.clone(), local.0.join(".lucifer")] {
                for entry in fs::read_dir(directory)? {
                    names.push(entry?.file_name().into_string().unwrap());
                }
            }
            names.sort();
            assert_eq!(names.len(), 2, "{case}: {names:?}");
            assert_eq!(names[0], ".lucifer");
            assert!(names[1].starts_with("lock-"), "{case}: {names:?}");
        }
        Ok(())
    }
}
