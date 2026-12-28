//! Execute an already validated list of file transfers.

use crate::recovery::checkpoint::batch::RequestBudget;
use std::{
    num::NonZeroU8,
    process::ExitCode,
    sync::{Mutex, OnceLock},
    thread,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Completed,
    Unpublished(NonZeroU8),
    PublishedUncertain(NonZeroU8),
    Unknown(NonZeroU8),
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
        self.outcomes
            .iter()
            .enumerate()
            .filter_map(|(index, outcome)| {
                matches!(outcome, Outcome::Unpublished(_)).then_some(index)
            })
    }

    pub fn exit_code(&self) -> ExitCode {
        self.exit
    }
}

/// Attempt every validated file once, with up to two independent transfers.
/// Each transfer must use the supplied budget for its chunk requests.
/// Keep results in input order and the first failure observed by either worker.
pub fn run<T: Sync>(files: &[T], transfer: impl Fn(&T, RequestBudget) -> Outcome + Sync) -> Report {
    let budget = RequestBudget::default();
    let first_failure = OnceLock::new();
    let mut outcomes = vec![None; files.len()];
    let queue = Mutex::new(files.iter().zip(&mut outcomes));
    let worker = || loop {
        let next = queue.lock().unwrap().next();
        let Some((file, slot)) = next else { break };
        let outcome = transfer(file, budget.clone());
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
        if files.len() > 1 {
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
    fn only_confirmed_success_for_every_file_returns_zero() {
        let unknown = Unknown(NonZeroU8::new(4).unwrap());
        for files in [
            [Completed, Completed, Completed],
            [unknown, Completed, Completed],
            [Completed, unknown, Completed],
            [Completed, Completed, unknown],
            [unknown, unknown, unknown],
        ] {
            let report = run(&files, |file, _| *file);
            assert_eq!(
                report.exit_code(),
                ExitCode::from(if files.contains(&unknown) { 4 } else { 0 })
            );
            assert_eq!(report.outcomes(), files);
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
        let report = run(&[0, 1, 2, 3, 4], |&i, _| {
            calls[i].fetch_add(1, Ordering::Relaxed);
            files[i]
        });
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
        let report = run(&[0, 1, 2], |&index, _| match index {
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
        });
        assert_eq!(report.outcomes(), [unknown, conflict, Completed]);
        assert_eq!(report.exit_code(), ExitCode::from(6));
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
        let report = run(&files, |file, _| *file);
        assert_eq!(report.failed_only_indices().collect::<Vec<_>>(), [1, 4]);
        assert_eq!(report.outcomes(), files);
    }

    #[test]
    fn failed_only_can_be_empty_even_when_the_batch_failed() {
        let code = NonZeroU8::new(4).unwrap();
        let files = [Unknown(code), Completed, PublishedUncertain(code)];
        let report = run(&files, |file, _| *file);
        assert_eq!(report.failed_only_indices().next(), None);
        assert_eq!(report.exit_code(), ExitCode::from(4));
    }
}
