//! Check relative names and execute validated batches of file transfers.

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

use crate::recovery::checkpoint::batch::RequestBudget;
use std::{
    collections::HashSet,
    fmt,
    num::NonZeroU8,
    process::ExitCode,
    sync::{Mutex, OnceLock},
    thread,
};

#[cfg(any(target_os = "linux", windows))]
mod create;
#[cfg(any(target_os = "linux", windows))]
pub use create::{CreateError, create_record};

/// Check destinations for new jobs only under an authorized private base directory.
/// Returns one result per name in input order without writing or reserving paths.
/// Use [`check_relative_names`] for duplicates and recheck destinations at execution time.
#[cfg(target_os = "linux")]
pub fn check_new_destinations(
    root: &std::fs::File,
    names: &[impl AsRef<str>],
) -> Vec<std::io::Result<()>> {
    use crate::recovery::checkpoint::publication::linux::RootedDestination;

    names
        .iter()
        .map(|name| {
            let name = name.as_ref();
            if !crate::valid_name(name) {
                return Err(std::io::ErrorKind::InvalidInput.into());
            }
            RootedDestination::open(root, name)?.require_absent()
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidName {
    /// Zero-based index of the first invalid name in input order.
    pub index: usize,
}

/// An invalid remote base or an error in the batch name list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NameError {
    InvalidBase,
    Empty,
    Invalid(InvalidName),
    TooLong(InvalidName),
    /// The zero-based index points to the repeated occurrence.
    Duplicate {
        index: usize,
        name: String,
    },
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBase => f.write_str("invalid remote base"),
            Self::TooLong(InvalidName { index }) => {
                write!(f, "remote name exceeds request limit at index {index}")
            }
            Self::Invalid(InvalidName { index }) => {
                write!(f, "invalid relative name at index {index}")
            }
            Self::Empty => f.write_str("empty batch list"),
            Self::Duplicate { index, name } => {
                write!(f, "duplicate relative name {name:?} at index {index}")
            }
        }
    }
}

impl std::error::Error for NameError {}

/// Check spelling and exact duplicates in input order without rewriting names.
/// Reject an empty list. Full path length and filesystem aliases need separate checks.
pub fn check_relative_names(names: &[impl AsRef<str>]) -> Result<(), NameError> {
    #[cfg(not(windows))]
    use crate::valid_name;
    #[cfg(windows)]
    use crate::windows_path::wire as valid_name;

    if names.is_empty() {
        return Err(NameError::Empty);
    }
    let mut seen = HashSet::new();
    for (index, name) in names.iter().enumerate() {
        let name = name.as_ref();
        if !valid_name(name) {
            return Err(NameError::Invalid(InvalidName { index }));
        }
        if !seen.insert(name) {
            return Err(NameError::Duplicate {
                index,
                name: name.to_owned(),
            });
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", windows))]
fn read_bounded(file: &std::fs::File, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{ErrorKind, Read};

    let len = file.metadata()?.len();
    if len > max_bytes {
        return Err(ErrorKind::InvalidData.into());
    }

    let mut bytes = Vec::new();
    file.take(len).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    #[cfg(target_os = "linux")]
    crate::linux::validate_private(&after)?;
    if bytes.len() as u64 != len || after.len() != len {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

/// Inspect each source under a caller-authorized root in input order.
/// This neither reads file contents nor plans transfers. Recheck sources at
/// execution time. Do not use this for queries about uncertain transfer results.
#[cfg(any(target_os = "linux", windows))]
pub fn inspect_sources(
    root: &std::fs::File,
    names: &[impl AsRef<str>],
) -> Vec<Result<crate::layout::Layout, crate::sender::SourceError>> {
    names
        .iter()
        .map(|name| {
            let name = name.as_ref();
            #[cfg(target_os = "linux")]
            {
                if !crate::valid_name(name) {
                    return Err(crate::sender::SourceError::Unsupported);
                }
                crate::sender::linux::rooted::RootedSource::inspect(root, name)
            }
            #[cfg(windows)]
            {
                use std::os::windows::io::AsHandle;
                crate::sender::windows::RootedSource::inspect(root.as_handle(), name)
            }
        })
        .collect()
}

/// The request that carries each remote name on the wire.
#[cfg(any(target_os = "linux", windows))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteRequest {
    /// Ordinary push or pull, including a pull with an expected digest.
    Copy,
    HashedPush,
    InspectPush,
    InspectPull,
}

#[cfg(any(target_os = "linux", windows))]
impl RemoteRequest {
    /// Check the remote base, relative names and request limits without joining paths.
    pub fn validate_names(self, base: &str, names: &[impl AsRef<str>]) -> Result<(), NameError> {
        if !base.is_empty() && !crate::valid_name(base) {
            return Err(NameError::InvalidBase);
        }
        check_relative_names(names)?;
        self.check_name_lengths(base, names)
            .map_err(NameError::TooLong)
    }

    /// Validate and join names in input order. An empty base leaves each name unchanged.
    pub fn prepare_names(self, base: &str, names: &[&str]) -> Result<Vec<String>, NameError> {
        self.validate_names(base, names)?;
        let separator = if base.is_empty() { "" } else { "/" };
        Ok(names
            .iter()
            .map(|name| format!("{base}{separator}{name}"))
            .collect())
    }

    /// Check only the UTF-8 byte length of each remote name in input order.
    /// Pass a validated wire base without a trailing slash and names checked by
    /// [`check_relative_names`]. An empty base omits both the prefix and slash.
    pub fn check_name_lengths(
        self,
        base: &str,
        names: &[impl AsRef<str>],
    ) -> Result<(), InvalidName> {
        use crate::control::{self, inspect};

        let limit = match self {
            Self::Copy => control::MAX_NAME,
            Self::HashedPush => control::MAX_HASH_NAME,
            Self::InspectPush => inspect::MAX_PUSH_NAME,
            Self::InspectPull => inspect::MAX_PULL_NAME,
        };
        let prefix = base.len().saturating_add(usize::from(!base.is_empty()));
        for (index, name) in names.iter().enumerate() {
            if prefix.saturating_add(name.as_ref().len()) > limit {
                return Err(InvalidName { index });
            }
        }
        Ok(())
    }

    /// Prepare every remote path before starting any transfer. Each callback
    /// receives its original input index, wire path and shared request budget.
    pub fn run(
        self,
        base: &str,
        names: &[&str],
        transfer: impl Fn(usize, &str, RequestBudget) -> Outcome + Sync,
    ) -> Result<Report, NameError> {
        let paths = self.prepare_names(base, names)?;
        Ok(run_validated(paths.len(), |index, budget| {
            transfer(index, &paths[index], budget)
        }))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Completed,
    Unpublished(NonZeroU8),
    PublishedUncertain(NonZeroU8),
    Unknown(NonZeroU8),
}

/// Compare the saved batch with the current request before filtering for `--failed-only`.
/// Both authenticated principals and the full list of validated relative names
/// must match exactly, in their original roles and input order.
/// This comparison neither authorizes a transfer nor persists a record.
#[derive(Eq, PartialEq)]
pub struct ResumeIdentity<'a> {
    initiator: &'a [u8],
    agent: &'a [u8],
    names: &'a [&'a str],
}

#[derive(Debug, Eq, PartialEq)]
pub enum ResumeMismatch {
    Identity,
    OutcomeCount,
}

impl<'a> ResumeIdentity<'a> {
    /// Validate the full list before comparing saved and requested identities.
    pub fn new(
        initiator: &'a [u8],
        agent: &'a [u8],
        names: &'a [&'a str],
    ) -> Result<Self, NameError> {
        check_relative_names(names)?;
        Ok(Self {
            initiator,
            agent,
            names,
        })
    }

    pub fn initiator(&self) -> &'a [u8] {
        self.initiator
    }

    pub fn agent(&self) -> &'a [u8] {
        self.agent
    }

    /// Supply outcomes from this saved batch in their original order.
    /// Check the full request before yielding unpublished files by index and name.
    pub fn failed_only<'b>(
        &'b self,
        requested: &ResumeIdentity<'_>,
        outcomes: &'b [Outcome],
    ) -> Result<impl Iterator<Item = (usize, &'a str)> + 'b, ResumeMismatch> {
        if self != requested {
            return Err(ResumeMismatch::Identity);
        }
        if outcomes.len() != self.names.len() {
            return Err(ResumeMismatch::OutcomeCount);
        }
        Ok(unpublished_indices(outcomes.iter().copied())
            .map(move |index| (index, self.names[index])))
    }

    /// Match a decoded record against this request before selecting any retry.
    /// Supply both principals and the ordered name/outcome pairs from one record.
    pub fn failed_only_from_entries<'b>(
        &'b self,
        saved_initiator: &[u8],
        saved_agent: &[u8],
        entries: &'b [(&str, Outcome)],
    ) -> Result<impl Iterator<Item = (usize, &'a str)> + 'b, ResumeMismatch> {
        if self.initiator != saved_initiator || self.agent != saved_agent {
            return Err(ResumeMismatch::Identity);
        }
        if entries.len() != self.names.len() {
            return Err(ResumeMismatch::OutcomeCount);
        }
        if entries.iter().map(|(name, _)| name).ne(self.names) {
            return Err(ResumeMismatch::Identity);
        }
        let outcomes = entries.iter().map(|(_, outcome)| *outcome);
        Ok(unpublished_indices(outcomes).map(move |index| (index, self.names[index])))
    }
}

fn unpublished_indices(outcomes: impl Iterator<Item = Outcome>) -> impl Iterator<Item = usize> {
    outcomes
        .enumerate()
        .filter_map(|(index, outcome)| matches!(outcome, Outcome::Unpublished(_)).then_some(index))
}

pub struct Report {
    outcomes: Vec<Outcome>,
    exit: ExitCode,
}

impl Report {
    pub fn outcomes(&self) -> &[Outcome] {
        &self.outcomes
    }

    /// Yields zero-based file indices in input order for `--failed-only`.
    /// Only failures known to have left the file unpublished qualify.
    pub fn failed_only_indices(&self) -> impl Iterator<Item = usize> + '_ {
        unpublished_indices(self.outcomes.iter().copied())
    }

    pub fn exit_code(&self) -> ExitCode {
        self.exit
    }
}

/// The identity and input-ordered results of a single batch run.
#[cfg(any(target_os = "linux", windows))]
pub struct BatchReport<'a> {
    identity: ResumeIdentity<'a>,
    report: Report,
}

#[cfg(any(target_os = "linux", windows))]
impl<'a> BatchReport<'a> {
    pub fn identity(&self) -> &ResumeIdentity<'a> {
        &self.identity
    }

    pub fn report(&self) -> &Report {
        &self.report
    }

    /// Pair each relative name with its outcome in original input order.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = (&'a str, Outcome)> + '_ {
        self.identity
            .names
            .iter()
            .copied()
            .zip(self.report.outcomes().iter().copied())
    }
}

#[cfg(any(target_os = "linux", windows))]
impl<'a> ResumeIdentity<'a> {
    /// Run the exact list in this identity and keep it with the results.
    pub fn run_remote(
        self,
        request: RemoteRequest,
        base: &str,
        transfer: impl Fn(usize, &str, RequestBudget) -> Outcome + Sync,
    ) -> Result<BatchReport<'a>, NameError> {
        let report = request.run(base, self.names, transfer)?;
        Ok(BatchReport {
            identity: self,
            report,
        })
    }
}

/// Return true once seven full days have elapsed since batch resolution.
/// Unresolved records stay retained. A clock reading before resolution is an error.
pub fn retention_elapsed(
    resolved_at: Option<std::time::SystemTime>,
    now: std::time::SystemTime,
) -> Result<bool, std::time::SystemTimeError> {
    let Some(resolved_at) = resolved_at else {
        return Ok(false);
    };
    Ok(now.duration_since(resolved_at)? >= std::time::Duration::from_secs(7 * 24 * 60 * 60))
}

/// Check destinations for new jobs only, returning one result per name in input order.
/// The caller must supply an authorized, verified local NTFS base directory with
/// `READ_CONTROL` and list access and keep its ancestors open throughout the check.
/// This reserves no names. Recheck each destination when starting its transfer.
#[cfg(windows)]
pub fn check_new_destinations(
    root: &std::fs::File,
    account: &crate::windows_account::Account,
    names: &[impl AsRef<str>],
) -> Vec<std::io::Result<()>> {
    use std::os::windows::io::AsHandle;

    let root = root.as_handle();
    names
        .iter()
        .map(|name| {
            let name = name.as_ref();
            if !crate::windows_path::wire(name) {
                return Err(std::io::ErrorKind::InvalidInput.into());
            }
            if !name.contains('/') {
                crate::windows_acl::require_private_acl(root, account)?;
            }
            crate::windows_volume::require_absent_beneath(root, name, account)
        })
        .collect()
}

/// Reject invalid or duplicate names before starting any transfers.
/// Attempt each input index once, with up to two independent transfers.
/// Each transfer must use the supplied budget for its chunk requests.
/// Keep results in input order and the first failure observed by either worker.
pub fn run(
    names: &[impl AsRef<str>],
    transfer: impl Fn(usize, RequestBudget) -> Outcome + Sync,
) -> Result<Report, NameError> {
    check_relative_names(names)?;
    Ok(run_validated(names.len(), transfer))
}

fn run_validated(
    count: usize,
    transfer: impl Fn(usize, RequestBudget) -> Outcome + Sync,
) -> Report {
    let budget = RequestBudget::default();
    let first_failure = OnceLock::new();
    let mut outcomes = vec![None; count];
    let queue = Mutex::new(outcomes.iter_mut().enumerate());
    let worker = || loop {
        let next = queue.lock().unwrap().next();
        let Some((index, slot)) = next else { break };
        let outcome = transfer(index, budget.clone());
        match outcome {
            Outcome::Completed => {}
            Outcome::Unpublished(code)
            | Outcome::PublishedUncertain(code)
            | Outcome::Unknown(code) => {
                first_failure.get_or_init(|| code);
            }
        }
        *slot = Some(outcome);
    };
    thread::scope(|scope| {
        if count > 1 {
            // The caller drains the queue alone if a second worker cannot start.
            let _ = thread::Builder::new().spawn_scoped(scope, worker);
        }
        worker();
    });
    Report {
        outcomes: outcomes.into_iter().map(Option::unwrap).collect(),
        exit: first_failure
            .into_inner()
            .map_or(ExitCode::SUCCESS, |code| ExitCode::from(code.get())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Outcome::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn resume_rejects_empty_and_duplicate_lists_before_comparison() {
        assert!(matches!(
            ResumeIdentity::new(b"local", b"remote", &[]),
            Err(NameError::Empty)
        ));
        assert!(matches!(
            ResumeIdentity::new(b"local", b"remote", &["a", "a"]),
            Err(NameError::Duplicate { index: 1, .. })
        ));
    }

    #[test]
    fn resume_requires_both_principals_and_the_full_ordered_list() {
        let saved = ResumeIdentity::new(b"local", b"remote", &["a", "dir/b"]).unwrap();
        let first = String::from("a");
        let names = [first.as_str(), "dir/b"];
        assert!(saved == ResumeIdentity::new(b"local", b"remote", &names).unwrap());
        assert!(saved != ResumeIdentity::new(b"other", b"remote", &names).unwrap());
        assert!(saved != ResumeIdentity::new(b"local", b"other", &names).unwrap());
        for names in [
            &["dir/b", "a"][..],
            &["dir/b"],
            &["a"],
            &["a", "dir/b", "c"],
            &["a", "dir/B"],
        ] {
            assert!(saved != ResumeIdentity::new(b"local", b"remote", names).unwrap());
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn remote_names_count_base_separator_and_utf8_bytes_for_each_request() {
        use crate::control::{self, inspect};
        use RemoteRequest::*;
        for (request, limit) in [
            (Copy, control::MAX_NAME),
            (HashedPush, control::MAX_HASH_NAME),
            (InspectPush, inspect::MAX_PUSH_NAME),
            (InspectPull, inspect::MAX_PULL_NAME),
        ] {
            let base = "資料/春";
            let available = limit - "資料/春/画像".len();
            let name = format!(
                "{}画像{}",
                "dir/".repeat(available / 4),
                "a".repeat(available % 4)
            );
            assert_eq!(format!("{base}/{name}").len(), limit);
            let longer = format!("{name}x");
            assert_eq!(
                request.prepare_names(base, &[&name]),
                Ok(vec![format!("{base}/{name}")]),
                "{request:?}"
            );
            assert_eq!(
                request.prepare_names(base, &["ok", &name, &longer]),
                Err(NameError::TooLong(InvalidName { index: 2 })),
                "{request:?}"
            );
            assert_eq!(
                request.check_name_lengths(base, &[&name]),
                Ok(()),
                "{request:?}"
            );
            assert_eq!(
                request.check_name_lengths(base, &["ok", &name, &longer, &longer]),
                Err(InvalidName { index: 2 }),
                "{request:?}"
            );
            let owned = [name, longer];
            assert_eq!(
                request.validate_names(base, &owned[..1]),
                Ok(()),
                "{request:?}"
            );
            assert_eq!(
                request.validate_names(base, &owned),
                Err(NameError::TooLong(InvalidName { index: 1 })),
                "{request:?}"
            );
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn remote_names_handle_empty_and_oversized_bases() {
        use crate::control::MAX_NAME;
        let name = "x".repeat(MAX_NAME);
        let request = RemoteRequest::Copy;
        assert_eq!(request.check_name_lengths("", &[&name]), Ok(()));
        assert_eq!(
            request.check_name_lengths(&name, &["x"]),
            Err(InvalidName { index: 0 })
        );
        assert_eq!(
            request.check_name_lengths(&format!("{name}x"), &["x"]),
            Err(InvalidName { index: 0 })
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn prepare_names_preserves_order_and_wire_spelling() {
        let names = ["資料/春 2.txt", "a/b"];
        let request = RemoteRequest::Copy;
        assert_eq!(request.prepare_names("", &names).unwrap(), names);
        assert_eq!(
            request.prepare_names("保存/先", &names).unwrap(),
            ["保存/先/資料/春 2.txt", "保存/先/a/b"]
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn prepare_names_rejects_invalid_bases_and_bad_lists() {
        let request = RemoteRequest::Copy;
        for base in ["", "dir"] {
            assert_eq!(request.prepare_names(base, &[]), Err(NameError::Empty));
        }
        for base in ["dir/../out", "dir/", "/absolute", "NUL"] {
            assert_eq!(
                request.prepare_names(base, &["a"]),
                Err(NameError::InvalidBase)
            );
        }
        assert_eq!(
            request.prepare_names("dir", &["a", "../out"]),
            Err(NameError::Invalid(InvalidName { index: 1 }))
        );
        assert_eq!(
            request.prepare_names("dir", &["a", "b", "a"]),
            Err(NameError::Duplicate {
                index: 2,
                name: "a".into()
            })
        );
    }

    #[test]
    fn batch_names_accept_nested_utf8_and_spaces() {
        let names = ["資料/春の予定.txt", "photos/day 1/image.png", "CONtext"].map(String::from);
        assert_eq!(check_relative_names(&names), Ok(()));
    }

    #[test]
    fn empty_list_stops_before_any_transfer() {
        let names: [&str; 0] = [];
        assert_eq!(check_relative_names(&names), Err(NameError::Empty));
        let Err(error) = run(&names, |_, _| panic!("unexpected transfer")) else {
            panic!("empty list accepted");
        };
        assert_eq!(error, NameError::Empty);
        assert_eq!(error.to_string(), "empty batch list");
    }

    #[test]
    fn first_repeated_name_stops_validation_at_its_second_occurrence() {
        assert_eq!(
            check_relative_names(&["a", "b", "b", "a", ".."]),
            Err(NameError::Duplicate {
                index: 2,
                name: "b".into(),
            })
        );
    }

    #[test]
    fn late_duplicate_rejects_the_whole_batch_before_any_transfer() {
        let names = ["first", "資料/春.txt", "other/春.txt", "資料/春.txt"].map(String::from);
        let calls = AtomicUsize::new(0);
        let result = run(&names, |_, _| {
            calls.fetch_add(1, Ordering::Relaxed);
            Completed
        });
        assert_eq!(calls.into_inner(), 0);
        let Err(error) = result else {
            panic!("duplicate batch accepted")
        };
        assert_eq!(
            error,
            NameError::Duplicate {
                index: 3,
                name: "資料/春.txt".into(),
            }
        );
        assert!(error.to_string().contains("資料/春.txt"));
    }

    #[test]
    fn batch_names_report_the_first_invalid_position() {
        for invalid in [
            "",
            "/absolute",
            "C:/drive",
            "a//b",
            "a/./b",
            "a/../b",
            "a/",
            "dir/file:stream",
            "a\0b",
            "dir/*.txt",
            "dir/a?",
            "dir/NUL.txt",
            "dir/lPt².log",
            "dir/.Lucifer/file",
            "dir/.LUCIFER-partial-abc",
        ] {
            let names = ["first", invalid, "../later"];
            assert_eq!(
                check_relative_names(&names),
                Err(NameError::Invalid(InvalidName { index: 1 })),
                "{invalid:?}"
            );
        }
        assert_eq!(
            check_relative_names(&["..", "ok"]),
            Err(NameError::Invalid(InvalidName { index: 0 }))
        );
        assert_eq!(
            check_relative_names(&["a", "b", "c/.."]),
            Err(NameError::Invalid(InvalidName { index: 2 }))
        );
    }

    #[cfg(windows)]
    #[test]
    fn batch_names_check_windows_wire_spelling_before_joining() {
        for invalid in [
            r"dir\file",
            "dir/file.",
            "dir/file ",
            "CONOUT$/file",
            "dir/a|b",
        ] {
            assert_eq!(
                check_relative_names(&["ok", invalid]),
                Err(NameError::Invalid(InvalidName { index: 1 })),
                "{invalid:?}"
            );
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn remote_run_pairs_paths_with_original_indices_and_continues_after_unknown() {
        let names = ["資料/春 2.txt", "a/b", "last"];
        let expected = ["保存/資料/春 2.txt", "保存/a/b", "保存/last"];
        let unknown = Unknown(NonZeroU8::new(4).unwrap());
        let calls = [const { AtomicUsize::new(0) }; 3];
        let report = RemoteRequest::Copy
            .run("保存", &names, |index, path, _| {
                assert_eq!(path, expected[index]);
                calls[index].fetch_add(1, Ordering::Relaxed);
                if index == 0 { unknown } else { Completed }
            })
            .unwrap();
        assert_eq!(calls.map(AtomicUsize::into_inner), [1; 3]);
        assert_eq!(report.outcomes(), [unknown, Completed, Completed]);
        assert_eq!(report.exit_code(), ExitCode::from(4));
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn remote_run_rejects_the_entire_list_before_any_transfer() {
        let oversized = format!("{}x", "d/".repeat(crate::control::MAX_NAME / 2));
        let check = |names: &[&str]| {
            RemoteRequest::Copy
                .run("base", names, |_, _, _| panic!("unexpected transfer"))
                .err()
        };
        assert_eq!(check(&[]), Some(NameError::Empty));
        assert_eq!(
            check(&["first", "second", &oversized]),
            Some(NameError::TooLong(InvalidName { index: 2 }))
        );
        assert_eq!(
            check(&["first", "second", "first"]),
            Some(NameError::Duplicate {
                index: 2,
                name: "first".into()
            })
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn batch_report_keeps_the_identity_and_results_of_the_same_run() {
        let names = ["z", "dir/b", "a"];
        let identity = ResumeIdentity::new(b"local", b"remote", &names).unwrap();
        let code = NonZeroU8::new(4).unwrap();
        let batch = identity
            .run_remote(RemoteRequest::Copy, "base", |index, path, _| {
                match (index, path) {
                    (0, "base/z") => Completed,
                    (1, "base/dir/b") => Unknown(code),
                    (2, "base/a") => Unpublished(code),
                    _ => panic!("unexpected transfer {index}: {path}"),
                }
            })
            .unwrap();
        let expected = ResumeIdentity::new(b"local", b"remote", &names).unwrap();
        assert!(batch.identity() == &expected);
        assert_eq!(
            batch.report().outcomes(),
            [Completed, Unknown(code), Unpublished(code)]
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn batch_report_entries_preserve_roles_names_and_outcomes() {
        let names = ["z", "dir/b", "a", "last"];
        let identity = ResumeIdentity::new(b"\xff\0", b"\0\xfe", &names).unwrap();
        let code = NonZeroU8::new(4).unwrap();
        let batch = identity
            .run_remote(RemoteRequest::Copy, "base", |_, path, _| match path {
                "base/z" => Completed,
                "base/dir/b" => Unknown(code),
                "base/a" => Unpublished(code),
                "base/last" => PublishedUncertain(code),
                _ => panic!("unexpected path {path}"),
            })
            .unwrap();

        assert_eq!(batch.identity().initiator(), b"\xff\0");
        assert_eq!(batch.identity().agent(), b"\0\xfe");
        let entries = batch.entries();
        assert_eq!(entries.len(), 4);
        let entries = entries.collect::<Vec<_>>();
        assert_eq!(
            entries,
            [
                ("z", Completed),
                ("dir/b", Unknown(code)),
                ("a", Unpublished(code)),
                ("last", PublishedUncertain(code)),
            ]
        );

        let request = ResumeIdentity::new(b"\xff\0", b"\0\xfe", &names).unwrap();
        let saved = batch.identity();
        let from_entries = request
            .failed_only_from_entries(saved.initiator(), saved.agent(), &entries)
            .unwrap();
        let from_outcomes = saved
            .failed_only(&request, batch.report().outcomes())
            .unwrap();
        assert_eq!(from_entries.collect::<Vec<_>>(), [(2, "a")]);
        assert_eq!(from_outcomes.collect::<Vec<_>>(), [(2, "a")]);
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn batch_report_rejects_oversized_paths_before_any_transfer() {
        let long = format!("{}x", "d/".repeat(crate::control::MAX_NAME / 2));
        let names = ["first", &long];
        let identity = ResumeIdentity::new(b"local", b"remote", &names).unwrap();
        let result = identity.run_remote(RemoteRequest::Copy, "base", |_, _, _| {
            panic!("unexpected transfer")
        });
        assert_eq!(
            result.err(),
            Some(NameError::TooLong(InvalidName { index: 1 }))
        );
    }

    #[test]
    fn only_confirmed_success_for_every_file_returns_zero() {
        let unknown = Unknown(NonZeroU8::new(4).unwrap());
        for files in [
            [Completed, Completed, Completed],
            [unknown, Completed, Completed],
            [Completed, unknown, Completed],
            [Completed, Completed, unknown],
            [unknown, unknown, unknown],
        ] {
            let report = run(&["a", "b", "c"], |i, _| files[i]).unwrap();
            assert_eq!(
                report.exit_code(),
                ExitCode::from(if files.contains(&unknown) { 4 } else { 0 })
            );
            assert_eq!(report.outcomes(), files);
        }
    }

    #[test]
    fn a_single_failure_preserves_its_code_among_completed_files() {
        for (failure, code) in [
            (Unpublished(NonZeroU8::new(6).unwrap()), 6),
            (PublishedUncertain(NonZeroU8::new(9).unwrap()), 9),
            (Unknown(NonZeroU8::new(4).unwrap()), 4),
        ] {
            let files = [Completed, failure, Completed];
            let report = run(&["a", "b", "c"], |i, _| files[i]).unwrap();
            assert_eq!(report.outcomes(), files);
            assert_eq!(report.exit_code(), ExitCode::from(code));
        }
    }

    #[test]
    fn each_file_runs_once_even_after_multiple_failures() {
        let calls = [const { AtomicUsize::new(0) }; 5];
        let files = [
            Unpublished(NonZeroU8::new(6).unwrap()),
            Unknown(NonZeroU8::new(4).unwrap()),
            PublishedUncertain(NonZeroU8::new(9).unwrap()),
            Completed,
            Completed,
        ];
        let report = run(&["a", "b", "c", "d", "e"], |i, _| {
            calls[i].fetch_add(1, Ordering::Relaxed);
            files[i]
        })
        .unwrap();
        assert_eq!(calls.map(AtomicUsize::into_inner), [1; 5]);
        assert_eq!(report.outcomes(), files);
        assert_ne!(report.exit_code(), ExitCode::SUCCESS);
    }

    #[test]
    fn a_queued_file_starts_while_another_is_still_running() {
        use std::{sync::mpsc, time::Duration};
        let (send, receive) = mpsc::channel();
        let receive = Mutex::new(receive);
        let conflict = Unpublished(NonZeroU8::new(6).unwrap());
        let unknown = Unknown(NonZeroU8::new(4).unwrap());
        let report = run(&["a", "b", "c"], |index, _| match index {
            0 => {
                receive
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                unknown
            }
            1 => conflict,
            _ => {
                send.send(()).unwrap();
                Completed
            }
        })
        .unwrap();
        assert_eq!(report.outcomes(), [unknown, conflict, Completed]);
        assert_eq!(report.exit_code(), ExitCode::from(6));
    }

    #[test]
    fn batch_retention_starts_at_resolution_and_lasts_seven_days() {
        use std::time::{Duration, UNIX_EPOCH};

        let second = Duration::from_secs(1);
        let millisecond = Duration::from_millis(1);
        let resolved = UNIX_EPOCH + Duration::from_millis(1_234_500);
        let deadline = resolved + Duration::from_secs(604_800);
        assert!(!retention_elapsed(None, deadline + second).unwrap());
        assert!(retention_elapsed(Some(resolved), resolved - millisecond).is_err());
        assert!(!retention_elapsed(Some(resolved), resolved).unwrap());
        assert!(!retention_elapsed(Some(resolved), deadline - second).unwrap());
        assert!(!retention_elapsed(Some(resolved), deadline - millisecond).unwrap());
        assert!(retention_elapsed(Some(resolved), deadline).unwrap());
        assert!(retention_elapsed(Some(resolved), deadline + second).unwrap());
    }

    #[test]
    fn failed_only_checks_the_entire_saved_batch_before_selection() {
        let names = ["a", "dir/b", "c"];
        let saved = ResumeIdentity::new(b"local", b"remote", &names).unwrap();
        let outcomes = [
            Completed,
            Unpublished(NonZeroU8::new(4).unwrap()),
            Completed,
        ];
        for requested in [
            ResumeIdentity::new(b"other", b"remote", &names).unwrap(),
            ResumeIdentity::new(b"local", b"other", &names).unwrap(),
            ResumeIdentity::new(b"local", b"remote", &["c", "dir/b", "a"]).unwrap(),
        ] {
            assert_eq!(
                saved.failed_only(&requested, &outcomes).err(),
                Some(ResumeMismatch::Identity)
            );
        }
        for wrong_count in [&outcomes[..2], &[Completed; 4][..]] {
            assert_eq!(
                saved.failed_only(&saved, wrong_count).err(),
                Some(ResumeMismatch::OutcomeCount)
            );
        }
    }

    #[test]
    fn failed_only_from_entries_checks_even_completed_rows_before_returning() {
        let names = ["a", "b", "c"];
        let request = ResumeIdentity::new(b"local", b"remote", &names).unwrap();
        let mut rows = [
            ("a", Unpublished(NonZeroU8::new(4).unwrap())),
            ("b", Completed),
            ("c", Completed),
        ];
        for (initiator, agent) in [(b"other", b"remote"), (b"local", b"change")] {
            assert_eq!(
                request
                    .failed_only_from_entries(initiator, agent, &rows)
                    .err(),
                Some(ResumeMismatch::Identity)
            );
        }
        for wrong_count in [&rows[..2], &[("a", Completed); 4][..]] {
            assert_eq!(
                request
                    .failed_only_from_entries(b"local", b"remote", wrong_count)
                    .err(),
                Some(ResumeMismatch::OutcomeCount)
            );
        }
        rows[2].0 = "different";
        assert_eq!(
            request
                .failed_only_from_entries(b"local", b"remote", &rows)
                .err(),
            Some(ResumeMismatch::Identity)
        );
    }

    #[test]
    fn failed_only_from_entries_preserves_indices_and_outcome_kinds() {
        let names = ["z", "dir/b", "x", "a", "last"];
        let request = ResumeIdentity::new(b"local", b"remote", &names).unwrap();
        let code = NonZeroU8::new(4).unwrap();
        let rows = [
            ("z", Unknown(code)),
            ("dir/b", Unpublished(code)),
            ("x", PublishedUncertain(code)),
            ("a", Completed),
            ("last", Unpublished(code)),
        ];
        let candidates = request
            .failed_only_from_entries(b"local", b"remote", &rows)
            .unwrap();
        assert_eq!(candidates.collect::<Vec<_>>(), [(1, "dir/b"), (4, "last")]);
    }

    #[test]
    fn failed_only_selects_unpublished_files_in_input_order() {
        let code = NonZeroU8::new(4).unwrap();
        let files = [
            Completed,
            Unpublished(code),
            PublishedUncertain(code),
            Unknown(code),
            Unpublished(NonZeroU8::new(6).unwrap()),
        ];
        let names = ["a", "b", "c", "d", "e"];
        let report = run(&names, |i, _| files[i]).unwrap();
        let saved = ResumeIdentity::new(b"local", b"remote", &names).unwrap();
        let requested = ResumeIdentity::new(b"local", b"remote", &names).unwrap();
        let candidates = saved.failed_only(&requested, report.outcomes()).unwrap();
        assert_eq!(candidates.collect::<Vec<_>>(), [(1, "b"), (4, "e")]);
        assert_eq!(report.failed_only_indices().collect::<Vec<_>>(), [1, 4]);
        assert_eq!(report.outcomes(), files);
    }

    #[test]
    fn failed_only_can_be_empty_even_when_the_batch_failed() {
        let code = NonZeroU8::new(4).unwrap();
        let files = [Unknown(code), Completed, PublishedUncertain(code)];
        let report = run(&["a", "b", "c"], |i, _| files[i]).unwrap();
        let saved = ResumeIdentity::new(b"local", b"remote", &["a", "b", "c"]).unwrap();
        assert_eq!(
            saved.failed_only(&saved, report.outcomes()).unwrap().next(),
            None
        );
        assert_eq!(report.failed_only_indices().next(), None);
        assert_eq!(report.exit_code(), ExitCode::from(4));
    }
}
