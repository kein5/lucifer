mod batch;
#[cfg(any(target_os = "linux", windows))]
use lucifer_xfer::{control, recovery::reconcile::Direction};
#[cfg(target_os = "linux")]
use lucifer_xfer::{
    control::{Operation, progress::Transfer},
    initiator::{PendingJob, open_index_directory, valid_local_path},
    job_format::Retry,
    manifest::Digest,
    recovery::checkpoint::{
        batch::Attempt,
        publication::linux::{FinishError, receiver::ReceiveNewError as PullReceiveError},
    },
};
#[cfg(windows)]
use lucifer_xfer::{
    job_format::{Retry, WindowsPullDestination, WindowsPushSource},
    manifest::Digest,
    sender::StartedPush,
    ssh::PushStatus,
    windows_volume::{
        LockedJob, NewPull, NewPullError, OpenPullError, OpenPushError, PendingJob, PlanPushError,
        PreparedPush, ResumePull, ResumePullError as PullReceiveError, TransferPushError,
    },
};
use lucifer_xfer::{valid_alias, valid_name};
#[cfg(target_os = "linux")]
mod session;
use std::{env, ffi::OsStr, io::Write, process::ExitCode};
#[cfg(target_os = "linux")]
use {
    session::{Input, Output, finish},
    std::process::Child,
};

fn main() -> ExitCode {
    run(
        env::args_os().skip(1),
        #[cfg(windows)]
        |destination, alias, name, expected| {
            write_pull(
                &mut std::io::stderr(),
                destination,
                alias,
                name,
                expected,
                |pull| pull.transfer_over_ssh(),
                |resume| resume.transfer_over_ssh(),
            )
        },
        #[cfg(windows)]
        |source, alias, name, expected| {
            write_push(
                &mut std::io::stderr(),
                source,
                alias,
                name,
                expected,
                |push| push.transfer_over_ssh(),
                |push, staged| push.resume_over_ssh(staged),
            )
        },
    )
}

fn run(
    mut args: impl Iterator<Item = std::ffi::OsString>,
    #[cfg(windows)] pull: impl FnOnce(&WindowsPullDestination, &str, &str, Option<Digest>) -> ExitCode,
    #[cfg(windows)] push: impl FnOnce(&WindowsPushSource, &str, &str, Option<Digest>) -> ExitCode,
) -> ExitCode {
    let command = args.next();
    let first = args.next();
    if first.as_deref() == Some(OsStr::new("--batch")) {
        return match command.as_deref() {
            Some(cmd) => check_batch(cmd, args),
            None => usage(),
        };
    }
    #[cfg(any(target_os = "linux", windows))]
    let (first, mode) = {
        let copy = matches!(
            command.as_deref().and_then(OsStr::to_str),
            Some("push" | "pull")
        );
        if copy && first.as_deref() == Some(OsStr::new("--hash")) {
            let Some(digest) = args.next().as_deref().and_then(parse_hash) else {
                return usage();
            };
            (args.next(), Mode::Copy(Some(digest)))
        } else if copy && first.as_deref() == Some(OsStr::new("--dry-run")) {
            (args.next(), Mode::Inspect)
        } else {
            (first, Mode::Copy(None))
        }
    };
    match (command, first, args.next(), args.next()) {
        #[cfg(any(target_os = "linux", windows))]
        (Some(command), Some(flag), None, None) if command == "agent" && flag == "--stdio" => {
            return match control::progress::serve_cli() {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => agent_failure(error),
            };
        }
        #[cfg(any(target_os = "linux", windows))]
        (Some(command), Some(flag), value, None) if command == "setup" => {
            return setup(
                flag.to_str(),
                value.as_deref().and_then(OsStr::to_str),
                value.is_some(),
            );
        }
        (Some(command), Some(source), Some(destination), None) => {
            let target = match command.to_str() {
                Some("push") if local(&source) => remote(&destination),
                Some("pull") if local(&destination) => remote(&source),
                _ => None,
            };
            if let Some((alias, name)) = target {
                #[cfg(not(any(target_os = "linux", windows)))]
                let _ = (alias, name);
                #[cfg(any(target_os = "linux", windows))]
                let (direction, path) = if command == "push" {
                    (Direction::Push, &source)
                } else {
                    (Direction::Pull, &destination)
                };
                #[cfg(windows)]
                {
                    let expected = match mode {
                        Mode::Copy(expected) => expected,
                        Mode::Inspect => return inspect(direction, path.as_ref(), alias, name),
                    };
                    let Ok(cwd) = working_directory(path) else {
                        return diagnostic(9, "cannot read the current directory");
                    };
                    let cwd = cwd.as_os_str();
                    return match direction {
                        Direction::Pull => match WindowsPullDestination::resolve(path, cwd) {
                            Ok(destination) => pull(&destination, alias, name, expected),
                            Err(_) => diagnostic(9, "cannot open pull destination"),
                        },
                        Direction::Push => match WindowsPushSource::resolve(path, cwd) {
                            Ok(source) => push(&source, alias, name, expected),
                            Err(_) => diagnostic(9, "cannot read push source"),
                        },
                    };
                }
                #[cfg(target_os = "linux")]
                {
                    let limit = match (direction, mode) {
                        (Direction::Push, Mode::Copy(Some(_))) => control::MAX_HASH_NAME,
                        (Direction::Push, Mode::Inspect) => control::inspect::MAX_PUSH_NAME,
                        (Direction::Pull, Mode::Inspect) => control::inspect::MAX_PULL_NAME,
                        _ => control::MAX_NAME,
                    };
                    if !valid_local_path(direction, path.as_ref()) || name.len() > limit {
                        return usage();
                    }
                    let expected = match mode {
                        Mode::Copy(expected) => expected,
                        Mode::Inspect => return inspect(direction, path.as_ref(), alias, name),
                    };
                    let pending = match open_copy(direction, path.as_ref(), alias, name) {
                        Ok(job) => job,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            return unknown(6, "copy already in progress");
                        }
                        Err(_) => return unknown(9, "cannot open the pending copy index"),
                    };
                    let retry = match pending.retry(expected) {
                        Ok(retry) => retry,
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                            let message = "--hash conflicts with saved plan";
                            return if pending.has_started() {
                                unknown(6, message)
                            } else {
                                diagnostic(6, message)
                            };
                        }
                        Err(_) => return unknown(9, "cannot read saved plan"),
                    };
                    let operation = match (direction, retry) {
                        (Direction::Push, Retry::Transfer) => Operation::Push,
                        (Direction::Pull, Retry::Transfer) => Operation::Pull,
                        (Direction::Push, Retry::Query) => {
                            return recover_push(alias, name, path.as_ref(), &pending, expected);
                        }
                        (Direction::Pull, Retry::Query) => {
                            return recover_pull(alias, name, path.as_ref(), &pending, expected);
                        }
                    };
                    let Ok(attempt) = pending.new_attempt() else {
                        return diagnostic(9, "cannot create a transfer attempt");
                    };
                    match pending.push_principals(alias) {
                        Ok(Some(pair)) => {
                            let copy = match direction {
                                Direction::Push => push,
                                Direction::Pull => pull,
                            };
                            return copy(
                                alias,
                                name,
                                path.as_ref(),
                                pending,
                                attempt,
                                pair,
                                expected,
                            );
                        }
                        Ok(None) => {}
                        Err(_) => {
                            return diagnostic(
                                9,
                                match direction {
                                    Direction::Push => {
                                        "cannot read push principals; check the imported setup"
                                    }
                                    Direction::Pull => {
                                        "cannot read pull principals; check the imported setup"
                                    }
                                },
                            );
                        }
                    }
                    if let Err(error) = connect(alias, operation, name, attempt) {
                        return failure(error);
                    }
                    return diagnostic(
                        8,
                        &format!("no setup for {alias}; run xfer setup --import {alias} first"),
                    );
                }
                #[cfg(not(any(target_os = "linux", windows)))]
                return diagnostic(8, "file transfer is unavailable in this build");
            }
        }
        _ => {}
    }
    usage()
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Clone, Copy)]
enum Mode {
    Copy(Option<Digest>),
    Inspect,
}

#[cfg(windows)]
fn working_directory(path: &OsStr) -> std::io::Result<std::path::PathBuf> {
    if std::path::Path::new(path).is_absolute() {
        Ok(std::path::PathBuf::new())
    } else {
        env::current_dir()
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
#[test]
fn setup_confirmation_requires_an_exact_yes_line() {
    assert!(read_confirmation(&b"yes\n"[..]).is_ok());
    assert_eq!(read_confirmation(&b"yes\r\n"[..]).is_ok(), cfg!(windows));
    for input in ["", "yes", "yes\r", "yes\rX", "yesX\n", "\n"] {
        assert!(read_confirmation(input.as_bytes()).is_err(), "{input:?}");
    }
}

#[cfg(any(target_os = "linux", windows))]
fn read_confirmation(input: impl std::io::BufRead) -> std::io::Result<()> {
    use std::io::BufRead;
    let mut bytes = Vec::new();
    let limit = if cfg!(windows) { 5 } else { 4 };
    std::io::Read::take(input, limit).read_until(b'\n', &mut bytes)?;
    if bytes == b"yes\n" || (cfg!(windows) && bytes == b"yes\r\n") {
        Ok(())
    } else {
        Err(std::io::Error::other("cancelled"))
    }
}

#[cfg(any(target_os = "linux", windows))]
fn setup(flag: Option<&str>, value: Option<&str>, has_value: bool) -> ExitCode {
    use lucifer_xfer::account_format::Access;
    #[cfg(target_os = "linux")]
    use lucifer_xfer::agent::setup::{self, owner};
    #[cfg(windows)]
    use {
        lucifer_xfer::{
            windows_account::Account,
            windows_volume::{IndexChain, ProfileChain, ProfileError},
        },
        std::io::Error,
    };

    fn confirm() -> std::io::Result<()> {
        eprintln!("Type yes to confirm, or press Enter to cancel.");
        read_confirmation(std::io::stdin().lock())
    }

    #[cfg(windows)]
    fn profile_error(directory: &str, error: ProfileError) -> Error {
        match error {
            ProfileError::Setup(e) => Error::new(e.kind(), format!("{directory}: {e}")),
            ProfileError::Path(e) => Error::other(format!("invalid profile path: {e}")),
            ProfileError::Open(location, e) => {
                Error::other(format!("cannot open {location:?}: {e}"))
            }
            ProfileError::Acl(location, e) => {
                Error::other(format!("cannot verify ACL at {location:?}: {e}"))
            }
            ProfileError::MissingAgentDirectory => Error::other(".xfer-agent missing"),
            ProfileError::MissingIndexDirectory => Error::other(".xfer missing"),
        }
    }

    #[cfg(windows)]
    fn owner(
        request: Option<Access>,
        confirm: impl FnOnce() -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let account = Account::current()
            .map_err(|e| Error::other(format!("cannot identify current account: {e}")))?;
        eprintln!(
            "Account directory {:?}",
            account.profile().join(".xfer-agent")
        );
        let config = ProfileChain::configure(&account, request, || {
            if let Some(access) = request {
                eprintln!(
                    "No configuration. Grant {} under root to everyone using this SSH account (read = download, create = upload new files).",
                    access.label()
                );
            }
            confirm()
        })
        .map_err(|e| profile_error(".xfer-agent", e))?;
        eprintln!("Access: {}", config.access.label());
        Ok(())
    }

    #[cfg(windows)]
    fn import(alias: &str) -> std::io::Result<()> {
        let account = Account::current()
            .map_err(|e| Error::other(format!("cannot identify current account: {e}")))?;
        let config = lucifer_xfer::ssh::fetch(&account, alias).map_err(|e| {
            Error::other(format!(
                "{alias}: cannot import, check SSH and remote xfer setup --check ({e})"
            ))
        })?;
        eprintln!(
            "SSH alias {alias}, remote access {}, local target {:?}",
            config.access.label(),
            account
                .profile()
                .join(".xfer")
                .join(format!("principals-{}", blake3::hash(alias.as_bytes())))
        );
        let mut asked = false;
        IndexChain::import(&account, alias, &config.ids, || {
            asked = true;
            eprintln!("No local pair. Import IDs for {alias}?");
            confirm()
        })
        .map_err(|e| profile_error(".xfer", e))?;
        if !asked {
            eprintln!("Already imported, unchanged.");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn import(alias: &str) -> std::io::Result<()> {
        let home = env::var_os("HOME").ok_or(std::io::ErrorKind::NotFound)?;
        let (child, mut input, mut output) = session::open(alias, None)?;
        let result = control::fetch(&mut input, &mut output);
        drop(output);
        let status = finish(child, input, result.is_ok());
        let config = result.map_err(|e| {
            std::io::Error::other(format!(
                "{alias}: cannot import, check SSH and remote xfer setup --check ({e})"
            ))
        })?;
        status?;
        setup::import(home.as_ref(), alias, config, confirm)
    }
    let result = match (flag, value) {
        (Some("--check"), None) if !has_value => owner(None, confirm),
        (Some("--access"), Some(mode)) => owner(
            Some(match mode {
                "read" => Access::Read,
                "create" => Access::Create,
                "read-create" => Access::ReadCreate,
                _ => return usage(),
            }),
            confirm,
        ),
        (Some("--import"), Some(alias)) if valid_alias(alias) => import(alias),
        _ => return usage(),
    };
    match result {
        Ok(()) => {
            eprintln!("Setup verified.");
            ExitCode::SUCCESS
        }
        Err(e) => diagnostic(9, &format!("setup: {e}")),
    }
}

#[cfg(any(target_os = "linux", windows))]
fn parse_hash(value: &OsStr) -> Option<Digest> {
    let hex = value.to_str()?.strip_prefix("blake3:")?;
    if hex.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    blake3::Hash::from_hex(hex).ok().map(Into::into)
}

fn check_batch(command: &OsStr, mut args: impl Iterator<Item = std::ffi::OsString>) -> ExitCode {
    let (Some(source), Some(destination)) = (args.next(), args.next()) else {
        return usage();
    };
    let target = match command.to_str() {
        Some("push") if local(&source) => remote(&destination),
        Some("pull") if local(&destination) => remote(&source),
        _ => None,
    };
    let Some((_, base)) = target else {
        return usage();
    };
    let names = match batch::names(args) {
        Ok(names) => names,
        Err(message) => return diagnostic(2, message),
    };
    #[cfg(any(target_os = "linux", windows))]
    let validation = lucifer_xfer::multifile::RemoteRequest::Copy.validate_names(base, &names);
    #[cfg(not(any(target_os = "linux", windows)))]
    let validation = {
        let _ = base;
        lucifer_xfer::multifile::check_relative_names(&names)
    };
    match validation {
        Err(error) => diagnostic(2, &error.to_string()),
        Ok(()) => usage(),
    }
}

fn usage() -> ExitCode {
    diagnostic(
        2,
        #[cfg(not(any(target_os = "linux", windows)))]
        "usage: xfer push LOCAL HOST:FILE | xfer pull HOST:FILE LOCAL | xfer setup (--access read|create|read-create | --check | --import HOST)",
        #[cfg(any(target_os = "linux", windows))]
        "usage: xfer push [--hash blake3:HEX | --dry-run] LOCAL HOST:FILE | xfer pull [--hash blake3:HEX | --dry-run] HOST:FILE LOCAL | xfer setup (--access read|create|read-create | --check | --import HOST)",
    )
}

fn diagnostic(code: u8, message: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "xfer: {message}");
    ExitCode::from(code)
}

fn drive_path(bytes: &[u8]) -> bool {
    matches!(bytes, [letter, b':', b'/' | b'\\', ..] if letter.is_ascii_alphabetic())
}

fn local(value: &OsStr) -> bool {
    #[cfg(windows)]
    if !lucifer_xfer::windows_path::local(value) {
        return false;
    }
    let bytes = value.as_encoded_bytes();
    !bytes.is_empty()
        && !bytes.starts_with(b"-")
        && (!bytes.contains(&b':') || bytes.starts_with(b"./") || drive_path(bytes))
}

fn remote(value: &OsStr) -> Option<(&str, &str)> {
    let (alias, name) = value.to_str()?.split_once(':')?;
    (!drive_path(value.as_encoded_bytes()) && valid_alias(alias) && valid_name(name))
        .then_some((alias, name))
}

#[cfg(windows)]
fn agent_failure(error: control::AgentError) -> ExitCode {
    use control::AgentError::{Denied, Exchange, Plan, Prepare, Push, Query, Transfer};
    match error {
        Exchange(error) if control::is_unsupported_hello(&error) => {
            diagnostic(8, "unsupported SSH agent protocol")
        }
        Exchange(_) => diagnostic(4, "SSH agent exchange failed"),
        Denied => diagnostic(3, "transfer denied"),
        Prepare(_) => diagnostic(9, "cannot prepare transfer"),
        Plan(error) => source_failure(error, "pull"),
        Transfer(error) => sender_failure(error, "pull"),
        Push(error) => {
            let (code, message) = agent_push_diagnostic(&error);
            diagnostic(code, message)
        }
        Query(error) => {
            let (code, message) = agent_query_diagnostic(&error);
            diagnostic(code, message)
        }
    }
}

#[cfg(windows)]
fn agent_push_diagnostic(
    error: &lucifer_xfer::windows_volume::ReceivePushError,
) -> (u8, &'static str) {
    use lucifer_xfer::{manifest::wire::ReadError, windows_volume::ReceivePushError::*};

    match error {
        Binding(_) | Start(_) | Manifest(ReadError::Io(_)) => (4, PUSH.exchange),
        Manifest(_) => (5, "invalid push manifest"),
        Refused(e) | Create(e) => local_diagnostic(&PUSH, e.kind(), PUSH.store),
        Receive(e) => receive_diagnostic(&PUSH, e),
        Commit(e) => commit_diagnostic(&PUSH, e),
    }
}

#[cfg(windows)]
fn agent_query_diagnostic(
    error: &lucifer_xfer::windows_volume::QueryPushError,
) -> (u8, &'static str) {
    use lucifer_xfer::{
        manifest::wire::ReadError, recovery::RecoveryError, windows_volume::QueryPushError::*,
    };
    use std::io::ErrorKind;

    match error {
        Binding(_) | Manifest(ReadError::Io(_)) => (4, PUSH.exchange),
        Manifest(_) => (5, "invalid push manifest"),
        Resume(RecoveryError::Io(e))
            if matches!(e.kind(), ErrorKind::StorageFull | ErrorKind::QuotaExceeded) =>
        {
            (7, "unknown: insufficient space for push recovery")
        }
        Query(_) | Exchange(_) | Resume(_) => (4, "unknown: push result unconfirmed"),
        Receive(e) => receive_diagnostic(&PUSH, e),
        Commit(e) => commit_diagnostic(&PUSH, e),
    }
}

#[cfg(target_os = "linux")]
fn agent_failure(error: control::AgentError) -> ExitCode {
    use control::AgentError::{Exchange, Prepare, Transfer};
    use lucifer_xfer::agent::PrepareError;
    match error {
        Exchange(error) => failure(error),
        control::AgentError::Push(error) => push_failure(error),
        Prepare(PrepareError::Denied) => diagnostic(3, "transfer denied"),
        Prepare(PrepareError::Io(_)) => diagnostic(9, "cannot prepare transfer"),
        Prepare(PrepareError::Sender(error)) => source_failure(error, "pull"),
        Transfer(error) => sender_failure(error, "pull"),
    }
}

#[cfg(any(target_os = "linux", windows))]
fn sender_failure(error: lucifer_xfer::sender::StdioError, operation: &str) -> ExitCode {
    use lucifer_xfer::sender::StdioError;

    match error {
        StdioError::Source(error) => source_failure(error, operation),
        StdioError::OutcomeUnknown(_) => unknown(4, &format!("{operation} completion unconfirmed")),
    }
}

#[cfg(any(target_os = "linux", windows))]
fn source_failure(source: lucifer_xfer::sender::SourceError, operation: &str) -> ExitCode {
    let (code, message) = source_diagnostic(source, operation);
    diagnostic(code, &message)
}

#[cfg(any(target_os = "linux", windows))]
fn source_diagnostic(source: lucifer_xfer::sender::SourceError, operation: &str) -> (u8, String) {
    use lucifer_xfer::{
        plan,
        sender::{self, SourceError as Error},
    };
    match source {
        Error::Changed
        | Error::Plan(plan::Error::SourceChanged)
        | Error::Send(sender::Error::SourceChanged) => (10, format!("{operation} source changed")),
        Error::Unsupported => (8, format!("unsupported {operation} source")),
        Error::Io(_) | Error::Plan(plan::Error::Io(_)) | Error::Send(sender::Error::Io(_)) => {
            (9, format!("cannot read {operation} source"))
        }
        Error::Plan(plan::Error::ExpectationMismatch) => {
            (5, format!("{operation} source does not match --hash"))
        }
        Error::Plan(_) => (5, format!("invalid {operation} manifest")),
        Error::Send(_) => (4, format!("{operation} exchange failed")),
    }
}

#[cfg(target_os = "linux")]
fn recovery_capacity_error(error: &FinishError) -> bool {
    matches!(error, FinishError::Io(error) if matches!(
        error.kind(), std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
    ))
}

#[cfg(target_os = "linux")]
fn push_failure(error: lucifer_xfer::agent::PushError) -> ExitCode {
    use lucifer_xfer::{agent::PushError, manifest::wire::ReadError};
    match error {
        PushError::Binding(_) | PushError::Manifest(ReadError::Io(_)) | PushError::Start(_) => {
            diagnostic(4, "push exchange failed")
        }
        PushError::Manifest(_) => diagnostic(5, "invalid push manifest"),
        PushError::Refused(error) => store_failure(error.kind(), "push"),
        PushError::Receive(error) => receive_failure(error, "push"),
        PushError::Query(error) if recovery_capacity_error(&error) => {
            unknown(7, "insufficient space for push recovery")
        }
        PushError::Query(_) => unknown(4, "push result unconfirmed"),
    }
}

#[cfg(target_os = "linux")]
fn receive_failure(
    error: lucifer_xfer::recovery::checkpoint::publication::linux::receiver::ReceiveNewError,
    operation: &str,
) -> ExitCode {
    use lucifer_xfer::recovery::{
        checkpoint::{
            batch::{self, ReceiveError},
            publication::{Error, StdioError, linux::receiver::ReceiveNewError::*},
        },
        readback,
    };
    let io = match error {
        Receive(ReceiveError::Transport(_)) | Commit(StdioError::Confirmation(_)) => {
            return diagnostic(4, &format!("{operation} exchange failed"));
        }
        Commit(
            StdioError::Published(_)
            | StdioError::Publication(Error::Unknown(_) | Error::PublishedUncertain(_)),
        ) => {
            return unknown(4, &format!("{operation} completion unconfirmed"));
        }
        Commit(StdioError::Publication(Error::Conflict(_))) => {
            return diagnostic(6, &format!("{operation} destination conflict"));
        }
        Create(e)
        | Receive(ReceiveError::Checkpoint(e) | ReceiveError::Batch(batch::Error::Io(e)))
        | Commit(StdioError::Publication(
            Error::Unpublished(e) | Error::Verification(readback::Error::Io(e)),
        )) => e,
        Receive(ReceiveError::Batch(_))
        | Commit(StdioError::Publication(Error::Verification(_))) => {
            return diagnostic(5, &format!("{operation} verification failed"));
        }
    };
    store_failure(io.kind(), operation)
}

#[cfg(target_os = "linux")]
fn store_failure(kind: std::io::ErrorKind, operation: &str) -> ExitCode {
    match kind {
        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::WouldBlock => {
            diagnostic(6, &format!("{operation} destination conflict"))
        }
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => {
            diagnostic(7, "insufficient space")
        }
        _ => diagnostic(9, &format!("cannot store {operation}")),
    }
}

#[cfg(windows)]
fn new_pull_diagnostic(error: &lucifer_xfer::windows_volume::NewPullError) -> (u8, &'static str) {
    use lucifer_xfer::{
        manifest::{self, wire::ReadError},
        windows_volume::NewPullError::*,
    };
    use std::io::ErrorKind;

    match error {
        Handshake(e) => handshake_diagnostic(e, "SSH agent exchange failed"),
        Index(e) | Start(e) => match e.kind() {
            ErrorKind::AlreadyExists => (6, "pull conflicts with saved plan"),
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => (7, "insufficient space"),
            _ => (9, "cannot save pull to pending copy index"),
        },
        Manifest(ReadError::Io(_)) => (4, PULL.exchange),
        Manifest(ReadError::Manifest(manifest::Error::ExpectationMismatch)) => {
            (5, "pull source does not match --hash")
        }
        Manifest(_) => (5, "invalid pull manifest"),
        Destination(e) => local_diagnostic(&PULL, e.kind(), "cannot open pull destination"),
        Refused(e) | Create(e) => local_diagnostic(&PULL, e.kind(), PULL.store),
        Receive(e) => receive_diagnostic(&PULL, e),
        Commit(e) => commit_diagnostic(&PULL, e),
        Published { .. } => (4, "pull published but cannot send completion"),
    }
}

#[cfg(windows)]
fn resume_pull_diagnostic(error: &PullReceiveError) -> (u8, &'static str) {
    use lucifer_xfer::{
        manifest::wire::ReadError,
        recovery::{RecoveryError, readback, reconcile::Action},
        windows_volume::{ResumePullError::*, StartedPull},
    };
    use std::io::ErrorKind;

    match error {
        Handshake(e) => handshake_diagnostic(e, "SSH agent exchange failed"),
        Classify(readback::Error::Io(e)) | Attempt(e) | Resume(RecoveryError::Io(e))
            if matches!(e.kind(), ErrorKind::StorageFull | ErrorKind::QuotaExceeded) =>
        {
            (7, "unknown: insufficient space for pull recovery")
        }
        NotStaging(StartedPull::Publication(Action::ReceiptIdentityMismatch)) => {
            (6, "pull destination replaced after publication")
        }
        NotStaging(StartedPull::Publication(Action::ReceiptIntegrityMismatch)) => {
            (5, "pull destination failed receipt verification")
        }
        Classify(_) | Attempt(_) | NotStaging(_) | Resume(_) => {
            (4, "unknown: pull completion unconfirmed")
        }
        Manifest(ReadError::Io(_)) => (4, PULL.exchange),
        Manifest(_) => (5, "invalid pull manifest"),
        SourceChanged => (10, "pull source changed"),
        Receive(e) => receive_diagnostic(&PULL, e),
        Commit(e) => commit_diagnostic(&PULL, e),
    }
}

#[cfg(windows)]
fn handshake_diagnostic(error: &std::io::Error, other: &'static str) -> (u8, &'static str) {
    use lucifer_xfer::control;

    match control::refusal(error) {
        Some(reason) => (4, reason),
        None if control::is_unsupported_hello(error) => (8, "unsupported SSH agent protocol"),
        None => (4, other),
    }
}

#[cfg(windows)]
struct Wording {
    exchange: &'static str,
    store: &'static str,
    verification: &'static str,
    conflict: &'static str,
    unconfirmed: &'static str,
    uncertain: &'static str,
    unsent: &'static str,
}

#[cfg(windows)]
const PULL: Wording = Wording {
    exchange: "pull exchange failed",
    store: "cannot store pull",
    verification: "pull verification failed",
    conflict: "pull destination conflict",
    unconfirmed: "unknown: pull completion unconfirmed",
    uncertain: "pull published with uncertain durability",
    unsent: "pull published but cannot send completion",
};

#[cfg(windows)]
const PUSH: Wording = Wording {
    exchange: "push exchange failed",
    store: "cannot store push",
    verification: "push verification failed",
    conflict: "push destination conflict",
    unconfirmed: "unknown: push completion unconfirmed",
    uncertain: "push published with uncertain durability",
    unsent: "push published but cannot send completion",
};

#[cfg(windows)]
fn receive_diagnostic(
    words: &Wording,
    error: &lucifer_xfer::recovery::checkpoint::batch::ReceiveError,
) -> (u8, &'static str) {
    use lucifer_xfer::recovery::checkpoint::batch::{Error, ReceiveError::*};

    match error {
        Transport(_) => (4, words.exchange),
        Checkpoint(e) | Batch(Error::Io(e)) => local_diagnostic(words, e.kind(), words.store),
        Batch(_) => (5, words.verification),
    }
}

#[cfg(windows)]
fn commit_diagnostic(
    words: &Wording,
    error: &lucifer_xfer::recovery::checkpoint::publication::StdioError,
) -> (u8, &'static str) {
    use lucifer_xfer::recovery::{
        checkpoint::publication::{Error, StdioError::*},
        readback,
    };

    match error {
        Confirmation(_) => (4, words.exchange),
        Publication(Error::Unpublished(e) | Error::Verification(readback::Error::Io(e))) => {
            local_diagnostic(words, e.kind(), words.store)
        }
        Publication(Error::Verification(_)) => (5, words.verification),
        Publication(Error::Conflict(_)) => (6, words.conflict),
        Publication(Error::Unknown(_)) => (4, words.unconfirmed),
        Publication(Error::PublishedUncertain(_)) => (4, words.uncertain),
        Published(_) => (4, words.unsent),
    }
}

#[cfg(windows)]
fn local_diagnostic(
    words: &Wording,
    kind: std::io::ErrorKind,
    other: &'static str,
) -> (u8, &'static str) {
    use std::io::ErrorKind;

    match kind {
        ErrorKind::AlreadyExists | ErrorKind::WouldBlock => (6, words.conflict),
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => (7, "insufficient space"),
        _ => (9, other),
    }
}

#[cfg(all(windows, test))]
#[test]
fn pull_handshake_keeps_refusals_and_separates_unsupported_hello() {
    use lucifer_xfer::{
        control, recovery::checkpoint::batch::Attempt, windows_volume::NewPullError::Handshake,
    };
    use std::io::{self, ErrorKind};

    let handshake = |frames: &[&[u8]]| {
        let mut input = Vec::new();
        for body in frames {
            input.extend((body.len() as u32).to_be_bytes());
            input.extend(*body);
        }
        let attempt = Attempt { job: 7, nonce: 9 };
        control::initiate_pull(&mut input.as_slice(), &mut io::sink(), attempt, "data").unwrap_err()
    };
    let refused = [
        &7u128.to_be_bytes()[..],
        &9u128.to_be_bytes(),
        &1u64.to_be_bytes(),
        &[10],
    ]
    .concat();
    let check = |frames: &[&[u8]], expected| {
        assert_eq!(new_pull_diagnostic(&Handshake(handshake(frames))), expected);
        assert_eq!(
            resume_pull_diagnostic(&PullReceiveError::Handshake(handshake(frames))),
            expected
        );
    };
    check(
        &[b"XFER\x01\x03", &refused],
        (
            4,
            "remote .xfer-agent missing: ask the account owner to run xfer setup",
        ),
    );
    check(&[b"XFER\x01\x01"], (8, "unsupported SSH agent protocol"));
    for error in [
        ErrorKind::Unsupported.into(),
        io::Error::new(ErrorKind::Unsupported, "unsupported version or features"),
        ErrorKind::UnexpectedEof.into(),
    ] {
        assert_eq!(
            new_pull_diagnostic(&Handshake(error)),
            (4, "SSH agent exchange failed")
        );
    }
}

#[cfg(all(windows, test))]
#[test]
fn agent_exits_with_the_codes_a_push_sender_reads() {
    use lucifer_xfer::{
        recovery::{
            RecoveryError,
            checkpoint::{
                batch::ReceiveError,
                publication::{Error, StdioError},
            },
        },
        windows_volume::{QueryPushError, ReceivePushError},
    };
    use std::io::ErrorKind;

    let full = || std::io::Error::from(ErrorKind::StorageFull);
    let taken = || std::io::Error::from(ErrorKind::AlreadyExists);
    for (error, expected) in [
        (
            ReceivePushError::Refused(taken()),
            (6, "push destination conflict"),
        ),
        (
            ReceivePushError::Refused(ErrorKind::WouldBlock.into()),
            (6, "push destination conflict"),
        ),
        (ReceivePushError::Refused(full()), (7, "insufficient space")),
        (
            ReceivePushError::Create(taken()),
            (6, "push destination conflict"),
        ),
        (
            ReceivePushError::Create(ErrorKind::WouldBlock.into()),
            (6, "push destination conflict"),
        ),
        (ReceivePushError::Create(full()), (7, "insufficient space")),
        (
            ReceivePushError::Receive(ReceiveError::Checkpoint(ErrorKind::QuotaExceeded.into())),
            (7, "insufficient space"),
        ),
        (
            ReceivePushError::Commit(StdioError::Publication(Error::Conflict(taken()))),
            (6, "push destination conflict"),
        ),
        (
            ReceivePushError::Commit(StdioError::Published(ErrorKind::BrokenPipe.into())),
            (4, "push published but cannot send completion"),
        ),
        (
            ReceivePushError::Start(ErrorKind::UnexpectedEof.into()),
            (4, "push exchange failed"),
        ),
    ] {
        assert_eq!(agent_push_diagnostic(&error), expected, "{error:?}");
    }
    for (error, expected) in [
        (
            QueryPushError::Resume(RecoveryError::Io(full())),
            (7, "unknown: insufficient space for push recovery"),
        ),
        (
            QueryPushError::Resume(RecoveryError::Io(taken())),
            (4, "unknown: push result unconfirmed"),
        ),
        (
            QueryPushError::Query(Error::Conflict(taken())),
            (4, "unknown: push result unconfirmed"),
        ),
        (
            QueryPushError::Receive(ReceiveError::Checkpoint(full())),
            (7, "insufficient space"),
        ),
    ] {
        assert_eq!(agent_query_diagnostic(&error), expected, "{error:?}");
    }
}

#[cfg(all(windows, test))]
#[test]
fn new_pull_start_failure_reports_index_persistence() {
    use lucifer_xfer::windows_volume::NewPullError::{Create, Refused, Start};
    use std::io::ErrorKind;

    for (kind, start, create) in [
        (
            ErrorKind::AlreadyExists,
            (6, "pull conflicts with saved plan"),
            (6, "pull destination conflict"),
        ),
        (
            ErrorKind::StorageFull,
            (7, "insufficient space"),
            (7, "insufficient space"),
        ),
        (
            ErrorKind::BrokenPipe,
            (9, "cannot save pull to pending copy index"),
            (9, "cannot store pull"),
        ),
    ] {
        assert_eq!(new_pull_diagnostic(&Start(kind.into())), start, "{kind:?}");
        for error in [Refused(kind.into()), Create(kind.into())] {
            assert_eq!(new_pull_diagnostic(&error), create, "{error:?}");
        }
    }
}

#[cfg(all(windows, test))]
#[test]
fn new_pull_distinguishes_publication_outcomes_and_failure_causes() {
    use lucifer_xfer::{
        manifest::{self, wire::ReadError},
        recovery::{
            checkpoint::{
                batch::{self, ReceiveError},
                publication::{Error, StdioError},
            },
            readback,
        },
        windows_volume::NewPullError::*,
    };
    use std::io::{self, ErrorKind};

    let error = || io::Error::other("cause");
    let published = (4, "pull published but cannot send completion");
    for (result, expected) in [
        (
            Published {
                digest: [0xab; 32],
                source: error(),
            },
            published,
        ),
        (Commit(StdioError::Published(error())), published),
        (
            Commit(StdioError::Publication(Error::PublishedUncertain(error()))),
            (4, "pull published with uncertain durability"),
        ),
        (
            Commit(StdioError::Publication(Error::Unknown(error()))),
            (4, "unknown: pull completion unconfirmed"),
        ),
        (
            Commit(StdioError::Publication(Error::Conflict(error()))),
            (6, "pull destination conflict"),
        ),
        (
            Commit(StdioError::Publication(Error::Unpublished(error()))),
            (9, "cannot store pull"),
        ),
        (
            Commit(StdioError::Publication(Error::Verification(
                readback::Error::Digest,
            ))),
            (5, "pull verification failed"),
        ),
        (
            Commit(StdioError::Confirmation(error())),
            (4, "pull exchange failed"),
        ),
        (
            Receive(ReceiveError::Transport(error())),
            (4, "pull exchange failed"),
        ),
        (
            Receive(ReceiveError::Batch(batch::Error::Digest)),
            (5, "pull verification failed"),
        ),
        (
            Receive(ReceiveError::Checkpoint(ErrorKind::QuotaExceeded.into())),
            (7, "insufficient space"),
        ),
        (
            Destination(ErrorKind::WouldBlock.into()),
            (6, "pull destination conflict"),
        ),
        (Destination(error()), (9, "cannot open pull destination")),
        (
            Manifest(ReadError::Manifest(manifest::Error::ExpectationMismatch)),
            (5, "pull source does not match --hash"),
        ),
        (
            Manifest(ReadError::InvalidFrame),
            (5, "invalid pull manifest"),
        ),
        (
            Manifest(ReadError::Io(error())),
            (4, "pull exchange failed"),
        ),
        (
            Index(ErrorKind::AlreadyExists.into()),
            (6, "pull conflicts with saved plan"),
        ),
        (
            Index(error()),
            (9, "cannot save pull to pending copy index"),
        ),
    ] {
        assert_eq!(new_pull_diagnostic(&result), expected, "{result:?}");
    }
}

#[cfg(all(windows, test))]
#[test]
fn resume_pull_distinguishes_recovery_failures_from_transfer_errors() {
    use lucifer_xfer::{
        manifest::{self, wire::ReadError},
        recovery::{
            RecoveryError,
            checkpoint::{
                batch::{self, ReceiveError},
                publication::{Error, StdioError},
            },
            readback,
            reconcile::BindingError,
        },
        windows_volume::{ResumePullError::*, StartedPull},
    };
    use std::io::{self, ErrorKind};

    let error = || io::Error::other("cause");
    let unconfirmed = (4, "unknown: pull completion unconfirmed");
    let full = (7, "unknown: insufficient space for pull recovery");
    for (result, expected) in [
        (
            Classify(readback::Error::Io(ErrorKind::StorageFull.into())),
            full,
        ),
        (Classify(readback::Error::Io(error())), unconfirmed),
        (Classify(readback::Error::Expectation), unconfirmed),
        (Attempt(ErrorKind::QuotaExceeded.into()), full),
        (Attempt(error()), unconfirmed),
        (NotStaging(StartedPull::NoJournal), unconfirmed),
        (
            Resume(RecoveryError::Io(ErrorKind::StorageFull.into())),
            full,
        ),
        (
            Resume(RecoveryError::Binding(BindingError::Conflict)),
            unconfirmed,
        ),
        (
            Manifest(ReadError::Io(error())),
            (4, "pull exchange failed"),
        ),
        (
            Manifest(ReadError::Manifest(manifest::Error::ExpectationMismatch)),
            (5, "invalid pull manifest"),
        ),
        (SourceChanged, (10, "pull source changed")),
        (
            Handshake(ErrorKind::Unsupported.into()),
            (4, "SSH agent exchange failed"),
        ),
        (
            Handshake(ErrorKind::UnexpectedEof.into()),
            (4, "SSH agent exchange failed"),
        ),
        (
            Receive(ReceiveError::Transport(error())),
            (4, "pull exchange failed"),
        ),
        (
            Receive(ReceiveError::Checkpoint(ErrorKind::QuotaExceeded.into())),
            (7, "insufficient space"),
        ),
        (
            Receive(ReceiveError::Batch(batch::Error::Io(
                ErrorKind::WouldBlock.into(),
            ))),
            (6, "pull destination conflict"),
        ),
        (
            Receive(ReceiveError::Batch(batch::Error::Digest)),
            (5, "pull verification failed"),
        ),
        (
            Commit(StdioError::Confirmation(error())),
            (4, "pull exchange failed"),
        ),
        (
            Commit(StdioError::Publication(Error::Unknown(error()))),
            unconfirmed,
        ),
        (
            Commit(StdioError::Publication(Error::PublishedUncertain(error()))),
            (4, "pull published with uncertain durability"),
        ),
        (
            Commit(StdioError::Publication(Error::Conflict(error()))),
            (6, "pull destination conflict"),
        ),
        (
            Commit(StdioError::Publication(Error::Unpublished(
                ErrorKind::StorageFull.into(),
            ))),
            (7, "insufficient space"),
        ),
        (
            Commit(StdioError::Publication(Error::Verification(
                readback::Error::Digest,
            ))),
            (5, "pull verification failed"),
        ),
    ] {
        let returned = pull_completion(Err(result)).expect_err("not completed");
        assert_eq!(resume_pull_diagnostic(&returned), expected, "{returned:?}");
    }
}

#[cfg(target_os = "linux")]
fn failure(error: std::io::Error) -> ExitCode {
    if let Some(reason) = control::refusal(&error) {
        return diagnostic(4, reason);
    }
    if error.kind() == std::io::ErrorKind::Unsupported {
        diagnostic(8, "unsupported SSH agent protocol")
    } else {
        diagnostic(4, "SSH agent exchange failed")
    }
}

#[cfg(any(target_os = "linux", windows))]
fn unknown(code: u8, message: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "xfer: unknown: {message}");
    ExitCode::from(code)
}

#[cfg(target_os = "linux")]
fn open_copy(
    direction: Direction,
    local: &std::path::Path,
    alias: &str,
    name: &str,
) -> std::io::Result<PendingJob> {
    let home = env::var_os("HOME").ok_or(std::io::ErrorKind::NotFound)?;
    let directory = open_index_directory(home.as_ref())?;
    PendingJob::open_copy(&directory, direction, local, alias, name)
}

#[cfg(target_os = "linux")]
fn inspect(direction: Direction, path: &std::path::Path, alias: &str, name: &str) -> ExitCode {
    use control::inspect::{self, Remote};
    use lucifer_xfer::{initiator::imported_principals, sender::linux::rooted::RootedSource};

    let operation = match direction {
        Direction::Push => "push",
        Direction::Pull => "pull",
    };
    let principals = env::var_os("HOME")
        .ok_or_else(|| std::io::ErrorKind::NotFound.into())
        .and_then(|home| imported_principals(home.as_ref(), alias));
    let pair = match principals {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            return diagnostic(
                8,
                &format!("no setup for {alias}; run xfer setup --import {alias} first"),
            );
        }
        Err(_) => {
            return diagnostic(
                9,
                &format!("cannot read {operation} principals; check the imported setup"),
            );
        }
    };
    let remote = match direction {
        Direction::Push => match RootedSource::inspect_local(path) {
            Ok(layout) => Remote::Push(layout),
            Err(error) => return source_failure(error, operation),
        },
        Direction::Pull => match open_new_pull_destination(path) {
            Ok(_) => Remote::Pull,
            Err(code) => return code,
        },
    };
    let (child, mut input, mut output) = match session::open(alias, None) {
        Ok(streams) => streams,
        Err(error) => return failure(error),
    };
    let result = inspect::request(&mut input, &mut output, &pair, remote, name);
    drop(output);
    let status = finish(child, input, result.is_ok());
    let layout = match result {
        Ok(_) if status.is_err() => return diagnostic(4, "SSH shutdown failed after dry-run"),
        Ok(Ok(layout)) => layout,
        Ok(Err(refusal)) => return inspect_refusal(refusal, direction, alias),
        Err(error) => return failure(error),
    };
    inspected(layout)
}

#[cfg(windows)]
fn inspect(direction: Direction, path: &std::path::Path, alias: &str, name: &str) -> ExitCode {
    use lucifer_xfer::{
        control::{
            inspect::{MAX_PULL_NAME, MAX_PUSH_NAME},
            is_unsupported_hello,
        },
        windows_account::Account,
        windows_volume::{InspectError, PrepareInspectError, ProfileError, inspect_over_ssh},
    };

    let (operation, limit) = match direction {
        Direction::Push => ("push", MAX_PUSH_NAME),
        Direction::Pull => ("pull", MAX_PULL_NAME),
    };
    if name.len() > limit {
        return usage();
    }
    let Ok(account) = Account::current() else {
        return diagnostic(9, "cannot identify current account");
    };
    match inspect_over_ssh(&account, alias, direction, path, name) {
        Ok(layout) => inspected(layout),
        Err(InspectError::InvalidInput) => usage(),
        Err(
            InspectError::Profile(ProfileError::MissingIndexDirectory)
            | InspectError::Prepare(PrepareInspectError::MissingPrincipals),
        ) => diagnostic(8, &format!("no setup for {alias}")),
        Err(InspectError::Profile(_)) => diagnostic(9, "cannot open the pending copy index"),
        Err(InspectError::Prepare(PrepareInspectError::Index(_))) => {
            diagnostic(9, &format!("cannot read {operation} principals"))
        }
        Err(InspectError::Prepare(PrepareInspectError::Source(error))) => {
            source_failure(error, operation)
        }
        Err(InspectError::Prepare(PrepareInspectError::Destination(error)))
            if error.kind() == std::io::ErrorKind::AlreadyExists =>
        {
            diagnostic(6, "pull destination conflict")
        }
        Err(InspectError::Prepare(PrepareInspectError::Destination(_))) => {
            diagnostic(9, "cannot open pull destination")
        }
        Err(InspectError::Ssh(error)) if is_unsupported_hello(&error) => {
            diagnostic(8, "unsupported SSH agent protocol")
        }
        Err(InspectError::Ssh(_)) => diagnostic(4, "SSH agent exchange failed"),
        Err(InspectError::Refused(refusal)) => inspect_refusal(refusal, direction, alias),
    }
}

#[cfg(any(target_os = "linux", windows))]
fn inspected(layout: lucifer_xfer::layout::Layout) -> ExitCode {
    let _ = writeln!(
        std::io::stderr(),
        "xfer: dry-run: size={} access=allowed collision=none reuse=unknown",
        layout.size()
    );
    ExitCode::SUCCESS
}

#[cfg(any(target_os = "linux", windows))]
fn inspect_refusal(
    refusal: lucifer_xfer::control::inspect::Refusal,
    direction: Direction,
    alias: &str,
) -> ExitCode {
    use lucifer_xfer::control::inspect::Refusal;
    match (refusal, direction) {
        (Refusal::Denied, Direction::Push) => diagnostic(3, "push denied"),
        (Refusal::Denied, Direction::Pull) => diagnostic(3, "pull denied"),
        (Refusal::Principals, _) => diagnostic(
            3,
            &format!("{alias} rejected the imported setup; check the SSH account and saved IDs"),
        ),
        (Refusal::Collision, _) => diagnostic(6, "push destination conflict"),
        (Refusal::Missing, Direction::Push) => diagnostic(
            9,
            "remote destination parent missing: create it as the SSH user. \
             On Linux, use mode 0700. On Windows, use a protected DACL with one \
             non-inheriting entry granting the SSH user full control.",
        ),
        (Refusal::Missing, Direction::Pull) => diagnostic(9, "pull source missing"),
        (Refusal::Io, Direction::Push) => diagnostic(9, "cannot inspect push destination"),
        (Refusal::Io, Direction::Pull) => diagnostic(9, "cannot read pull source"),
        (Refusal::Setup, _) => diagnostic(
            9,
            "remote setup unreadable: ask the account owner to run xfer setup --check",
        ),
        (Refusal::SourceChanged, _) => diagnostic(10, "pull source changed"),
        (Refusal::UnsupportedSource, _) => diagnostic(8, "unsupported pull source"),
    }
}

#[cfg(target_os = "linux")]
fn ssh(alias: &str) -> std::io::Result<std::process::Child> {
    use std::process::{Command, Stdio};

    Command::new("ssh")
        .args(lucifer_xfer::ssh::args(alias))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

#[cfg(target_os = "linux")]
fn connect(alias: &str, operation: Operation, name: &str, attempt: Attempt) -> std::io::Result<()> {
    let (child, mut input, output) = session::open(alias, None)?;
    let reply = control::initiate(&mut input, output, attempt, operation, name);
    let status = finish(child, input, reply.is_ok());
    reply.and(status)
}

#[cfg(target_os = "linux")]
fn push(
    alias: &str,
    name: &str,
    path: &std::path::Path,
    pending: PendingJob,
    attempt: Attempt,
    pair: lucifer_xfer::agent::PushPrincipals,
    expected: Option<Digest>,
) -> ExitCode {
    use lucifer_xfer::{
        initiator::{AuthenticatedPush, PushError},
        sender::linux::rooted::RootedSource,
    };

    let Ok(absolute) = std::path::absolute(path) else {
        return diagnostic(9, "cannot resolve push source");
    };
    let source = match RootedSource::plan_local(path, expected.as_ref()) {
        Ok(source) => source,
        Err(error) => return source_failure(error, "push"),
    };
    let _ = writeln!(std::io::stderr(), "xfer: job {:032x}", attempt.job);
    let (child, mut input, mut output) =
        match session::open(alias, Some((Transfer::push(expected), attempt))) {
            Ok(streams) => streams,
            Err(e) => return preparation_failure(e.kind(), true, "push"),
        };

    let result = AuthenticatedPush {
        initiator: &pair.initiator,
        agent: &pair.agent,
        source: absolute.as_os_str().as_encoded_bytes(),
        remote: name,
        expected,
    }
    .send_over_stdio(pending, attempt, source, &mut input, &mut output);
    drop(output);
    match result {
        Ok(outcome) => push_result(&outcome.pending, outcome.transfer, child, input),
        Err(error) => {
            let _ = finish(child, input, false);
            let error = match error {
                PushError::Refused(error) => return store_failure(error.kind(), "push"),
                PushError::Preparation(error) => error,
            };
            if let Some(reason) = error.refusal() {
                return diagnostic(4, reason);
            }
            preparation_failure(error.kind(), error.is_exchange(), "push")
        }
    }
}

#[cfg(target_os = "linux")]
fn receiver_exit(child: &mut Child) -> Option<i32> {
    use std::time::{Duration, Instant};

    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(status) = child.try_wait().ok()? {
            return status.code();
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(target_os = "linux")]
fn push_result(
    pending: &PendingJob,
    transfer: Result<(), lucifer_xfer::sender::linux::rooted::StdioError>,
    mut child: Child,
    input: Input,
) -> ExitCode {
    use lucifer_xfer::sender::{
        Error::Transport,
        linux::{Error::Send, rooted::StdioError},
    };

    if matches!(
        &transfer,
        Err(StdioError::Source(Send(Transport(error))))
            if error.kind() == std::io::ErrorKind::UnexpectedEof
    ) {
        match receiver_exit(&mut child) {
            Some(6) => return diagnostic(6, "push destination conflict"),
            Some(7) => return diagnostic(7, "insufficient space"),
            _ => {}
        }
    }
    let status = finish(child, input, transfer.is_ok());
    match transfer {
        Err(error) => sender_failure(error, "push"),
        Ok(()) => complete(
            pending,
            status.err().map(|_| "SSH shutdown failed after completion"),
        ),
    }
}

#[cfg(target_os = "linux")]
fn recover_push(
    alias: &str,
    name: &str,
    path: &std::path::Path,
    pending: &PendingJob,
    expected: Option<Digest>,
) -> ExitCode {
    use lucifer_xfer::{
        initiator::AuthenticatedPush,
        sender::linux::rooted::{RootedSource, StdioError},
    };

    let pair = match pending.push_principals(alias) {
        Ok(Some(pair)) => pair,
        Ok(None) if expected.is_some() => {
            return unknown(4, "cannot query hashed push without setup");
        }
        Ok(None) => {
            let query = pending
                .new_attempt()
                .and_then(|attempt| connect(alias, Operation::QueryPush, name, attempt));
            return match query {
                Ok(()) => unknown(4, "agent does not support result queries"),
                Err(_) => unknown(4, "push result query failed"),
            };
        }
        Err(_) => return unknown(4, "push result query failed"),
    };
    let Ok(absolute) = std::path::absolute(path) else {
        return unknown(4, "push result query failed");
    };
    let request = AuthenticatedPush {
        initiator: &pair.initiator,
        agent: &pair.agent,
        source: absolute.as_os_str().as_encoded_bytes(),
        remote: name,
        expected,
    };
    let Ok(query) = request.started(pending) else {
        return unknown(4, "push result query failed");
    };
    let (mut child, mut input, mut output) =
        match session::open(alias, Some((Transfer::push(expected), query.attempt()))) {
            Ok(streams) => streams,
            Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {
                return unknown(8, "unsupported SSH agent protocol");
            }
            Err(_) => return unknown(4, "push completion unconfirmed"),
        };

    let mut recovering = true;
    let result = query.resume_over_stdio(&mut input, &mut output, || {
        recovering = false;
        let _ = writeln!(std::io::stderr(), "xfer: job {:032x}", pending.job());
        RootedSource::plan_local(path, None)
    });
    drop(output);
    if recovering
        && matches!(&result, Err(StdioError::OutcomeUnknown(error))
            if error.kind() == std::io::ErrorKind::UnexpectedEof)
        && receiver_exit(&mut child) == Some(7)
    {
        return unknown(7, "insufficient space for push recovery");
    }
    push_result(pending, result, child, input)
}

#[cfg(target_os = "linux")]
fn open_pull(
    alias: &str,
    name: &str,
    attempt: Attempt,
) -> Result<(Child, Input, Output), ExitCode> {
    let _ = writeln!(std::io::stderr(), "xfer: job {:032x}", attempt.job);
    let (child, mut input, mut output) =
        session::open(alias, Some((Transfer::Pull, attempt))).map_err(failure)?;

    if let Err(error) = control::initiate_pull(&mut input, &mut output, attempt, name) {
        drop(output);
        let _ = finish(child, input, false);
        return Err(failure(error));
    }
    Ok((child, input, output))
}

#[cfg(target_os = "linux")]
fn open_new_pull_destination(
    path: &std::path::Path,
) -> Result<lucifer_xfer::recovery::checkpoint::publication::linux::RootedDestination<'_>, ExitCode>
{
    use lucifer_xfer::recovery::checkpoint::publication::linux::RootedDestination;

    let destination = match RootedDestination::open_local(path) {
        Ok(destination) => destination,
        Err(_) => return Err(diagnostic(9, "cannot open pull destination")),
    };
    match destination.require_absent() {
        Ok(()) => Ok(destination),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(diagnostic(6, "pull destination conflict"))
        }
        Err(_) => Err(diagnostic(9, "cannot open pull destination")),
    }
}

#[cfg(target_os = "linux")]
fn pull(
    alias: &str,
    name: &str,
    path: &std::path::Path,
    pending: PendingJob,
    attempt: Attempt,
    pair: lucifer_xfer::agent::PushPrincipals,
    expected: Option<Digest>,
) -> ExitCode {
    use lucifer_xfer::{
        initiator::{AuthenticatedPull, PullError},
        manifest::wire::ReadError,
    };

    let destination = match open_new_pull_destination(path) {
        Ok(destination) => destination,
        Err(code) => return code,
    };
    let (child, mut input, mut output) = match open_pull(alias, name, attempt) {
        Ok(streams) => streams,
        Err(code) => return code,
    };
    let result = AuthenticatedPull {
        initiator: &pair.initiator,
        agent: &pair.agent,
        source: name.as_bytes(),
        expected,
    }
    .receive_over_stdio(pending, attempt, destination, &mut input, &mut output);
    drop(output);
    let completed = result
        .as_ref()
        .is_ok_and(|outcome| outcome.transfer.is_ok());
    let status = finish(child, input, completed);
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(PullError::Preparation(error)) => {
            return preparation_failure(error.kind(), error.is_exchange(), "pull");
        }
        Err(PullError::Manifest(error)) => {
            return match error.error() {
                ReadError::Io(_) => diagnostic(4, "pull exchange failed"),
                ReadError::Manifest(lucifer_xfer::manifest::Error::ExpectationMismatch) => {
                    diagnostic(5, "pull source does not match --hash")
                }
                _ => diagnostic(5, "invalid pull manifest"),
            };
        }
        Err(PullError::Refused(error)) => return store_failure(error.kind(), "pull"),
    };
    pull_result(&outcome.pending, outcome.transfer, status)
}

#[cfg(target_os = "linux")]
fn pull_recovery_failure(error: FinishError) -> ExitCode {
    match error {
        FinishError::ReceiptIdentityMismatch => {
            diagnostic(6, "pull destination replaced after publication")
        }
        FinishError::ReceiptIntegrityMismatch => {
            diagnostic(5, "pull destination failed receipt verification")
        }
        error if recovery_capacity_error(&error) => {
            unknown(7, "insufficient space for pull recovery")
        }
        _ => unknown(4, "pull completion unconfirmed"),
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn pull_recovery_distinguishes_receipt_mismatches_from_unconfirmed_results() {
    use FinishError::{ReceiptIdentityMismatch, ReceiptIntegrityMismatch, Reconcile};
    use lucifer_xfer::recovery::{
        checkpoint::publication::ReconcileError, readback, reconcile::Action,
    };

    for (error, code) in [
        (ReceiptIdentityMismatch, 6),
        (ReceiptIntegrityMismatch, 5),
        (Reconcile(ReconcileError::Action(Action::Conflict)), 4),
        (
            Reconcile(ReconcileError::Verification(readback::Error::Digest)),
            4,
        ),
        (FinishError::Io(std::io::ErrorKind::StorageFull.into()), 7),
        (FinishError::Io(std::io::ErrorKind::QuotaExceeded.into()), 7),
        (
            FinishError::Io(std::io::ErrorKind::PermissionDenied.into()),
            4,
        ),
    ] {
        assert_eq!(pull_recovery_failure(error), ExitCode::from(code));
    }
}

#[cfg(target_os = "linux")]
fn recover_pull(
    alias: &str,
    name: &str,
    path: &std::path::Path,
    pending: &PendingJob,
    expected: Option<Digest>,
) -> ExitCode {
    use lucifer_xfer::{
        initiator::{AuthenticatedPull, ResumePullError, StartedPull},
        manifest::wire::ReadError,
        recovery::checkpoint::publication::linux::RootedDestination,
    };

    let (Ok(Some(pair)), Ok(destination)) = (
        pending.push_principals(alias),
        RootedDestination::open_local(path),
    ) else {
        return unknown(4, "pull completion unconfirmed");
    };
    let request = AuthenticatedPull {
        initiator: &pair.initiator,
        agent: &pair.agent,
        source: name.as_bytes(),
        expected,
    };
    let resume = match request.recover_started(pending, destination) {
        Ok(StartedPull::Completed(_)) => return complete(pending, None),
        Ok(StartedPull::Resume(resume)) => resume,
        Err(error) => return pull_recovery_failure(error),
    };
    let (child, mut input, mut output) = match open_pull(alias, name, resume.attempt()) {
        Ok(streams) => streams,
        Err(code) => return code,
    };
    let result = resume.receive_over_stdio(&mut input, &mut output);
    drop(output);
    let status = finish(child, input, result.is_ok());
    let transfer = match result {
        Err(ResumePullError::Manifest(ReadError::Io(_))) => {
            return diagnostic(4, "pull exchange failed");
        }
        Err(ResumePullError::Manifest(_)) => return diagnostic(5, "invalid pull manifest"),
        Err(ResumePullError::SourceChanged) => return diagnostic(10, "pull source changed"),
        Err(ResumePullError::Receive(error)) => Err(error),
        Ok(()) => Ok(()),
    };
    pull_result(pending, transfer, status)
}

#[cfg(target_os = "linux")]
fn pull_result(
    pending: &PendingJob,
    transfer: Result<(), PullReceiveError>,
    status: std::io::Result<()>,
) -> ExitCode {
    match pull_completion(transfer.map(|()| status)) {
        Ok(failure) => complete(pending, failure),
        Err(error) => receive_failure(error, "pull"),
    }
}

#[cfg(any(target_os = "linux", windows))]
fn pull_completion(
    result: Result<std::io::Result<()>, PullReceiveError>,
) -> Result<Option<&'static str>, PullReceiveError> {
    use lucifer_xfer::recovery::checkpoint::publication::StdioError;

    match result {
        Ok(Ok(())) => Ok(None),
        Ok(Err(_)) => Ok(Some("SSH shutdown failed after completion")),
        Err(PullReceiveError::Commit(StdioError::Published(_))) => {
            Ok(Some("cannot send pull completion"))
        }
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "linux")]
fn preparation_failure(kind: std::io::ErrorKind, exchange: bool, operation: &str) -> ExitCode {
    use std::io::ErrorKind;
    match kind {
        ErrorKind::Unsupported if exchange => diagnostic(8, "unsupported SSH agent protocol"),
        _ if exchange => diagnostic(4, &format!("{operation} preparation failed")),
        ErrorKind::AlreadyExists => {
            diagnostic(6, &format!("{operation} conflicts with saved plan"))
        }
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => diagnostic(7, "insufficient space"),
        _ => diagnostic(9, &format!("cannot save {operation} to pending copy index")),
    }
}

#[cfg(target_os = "linux")]
fn complete(pending: &PendingJob, failure: Option<&str>) -> ExitCode {
    let Ok(Some(plan)) = pending.plan() else {
        let _ = writeln!(std::io::stderr(), "xfer: completed: cannot read saved plan");
        return ExitCode::from(9);
    };
    write_completion(
        &mut std::io::stderr(),
        pending.job(),
        plan.manifest.file_digest(),
        failure,
    )
}

#[cfg(windows)]
fn write_pull(
    output: &mut impl Write,
    destination: &WindowsPullDestination,
    alias: &str,
    remote: &str,
    expected: Option<Digest>,
    start: impl for<'j, 'r> FnOnce(
        NewPull<'j, 'r>,
    ) -> (
        LockedJob<'j>,
        Result<(Digest, std::io::Result<()>), NewPullError>,
    ),
    resume: impl FnOnce(ResumePull<'_, '_>) -> Result<std::io::Result<()>, PullReceiveError>,
) -> ExitCode {
    use lucifer_xfer::{control::MAX_NAME, push_binding::Principals};

    if remote.len() > MAX_NAME {
        let _ = writeln!(output, "xfer: pull source name is too long");
        return ExitCode::from(2);
    }
    let (account, chain) = match open_index(output, alias) {
        Ok(opened) => opened,
        Err(code) => return code,
    };
    let pair = match chain.push_principals(&account, alias) {
        Ok(Some(pair)) => pair,
        unavailable => {
            return match chain.existing_pull_retry(&account, destination, alias, remote, expected) {
                Err(error) => write_pull_open_error(output, error),
                Ok(existing) => {
                    write_unavailable_setup(output, alias, "pull", unavailable.is_ok(), existing)
                }
            };
        }
    };
    let (job, retry) = match chain.open_pull(&account, destination, alias, remote, expected) {
        Ok(opened) => opened,
        Err(error) => return write_pull_open_error(output, error),
    };
    let principals = Principals {
        initiator: &pair.initiator,
        agent: &pair.agent,
    };
    match retry {
        Retry::Transfer => write_new_pull(
            output,
            lucifer_xfer::windows_volume::inspect_local_destination(destination.path(), &account)
                .map_err(NewPullError::Destination)
                .and_then(|()| job.new_pull(destination, alias, principals, remote, expected)),
            start,
        ),
        Retry::Query => write_recovered_pull(
            output,
            job.recover_started_pull(destination, alias, principals, remote, expected),
            resume,
        ),
    }
}

#[cfg(windows)]
fn open_index(
    output: &mut impl Write,
    alias: &str,
) -> Result<
    (
        lucifer_xfer::windows_account::Account,
        lucifer_xfer::windows_volume::IndexChain,
    ),
    ExitCode,
> {
    use lucifer_xfer::{
        windows_account::Account,
        windows_volume::{IndexChain, ProfileError},
    };

    let Ok(account) = Account::current() else {
        let _ = writeln!(output, "xfer: unknown: cannot identify current account");
        return Err(ExitCode::from(9));
    };
    match IndexChain::open(&account) {
        Ok(chain) => Ok((account, chain)),
        Err(ProfileError::MissingIndexDirectory) => Err(write_missing_setup(output, alias)),
        Err(_) => {
            let _ = writeln!(output, "xfer: unknown: cannot open the pending copy index");
            Err(ExitCode::from(9))
        }
    }
}

#[cfg(windows)]
fn write_missing_setup(output: &mut impl Write, alias: &str) -> ExitCode {
    let _ = writeln!(
        output,
        "xfer: no setup for {alias}; run xfer setup --import {alias} first"
    );
    ExitCode::from(8)
}

#[cfg(windows)]
fn write_unavailable_setup(
    output: &mut impl Write,
    alias: &str,
    operation: &str,
    missing: bool,
    existing: Option<Retry>,
) -> ExitCode {
    if existing == Some(Retry::Query) {
        let _ = writeln!(output, "xfer: unknown: {operation} completion unconfirmed");
        return ExitCode::from(4);
    }
    if missing {
        return write_missing_setup(output, alias);
    }
    let _ = writeln!(
        output,
        "xfer: cannot read {operation} principals; check the imported setup"
    );
    ExitCode::from(9)
}

#[cfg(windows)]
fn write_pull_open_error(output: &mut impl Write, error: OpenPullError) -> ExitCode {
    let (code, message) = match error {
        OpenPullError::Index(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            (6, "unknown: copy already in progress")
        }
        OpenPullError::Index(_) => (9, "unknown: cannot open the pending copy index"),
        OpenPullError::HashConflict { started: true } => {
            (6, "unknown: --hash conflicts with saved plan")
        }
        OpenPullError::HashConflict { started: false } => (6, "--hash conflicts with saved plan"),
    };
    let _ = writeln!(output, "xfer: {message}");
    ExitCode::from(code)
}

#[cfg(windows)]
fn write_new_pull<'j, 'r>(
    output: &mut impl Write,
    pull: Result<NewPull<'j, 'r>, NewPullError>,
    transfer: impl FnOnce(
        NewPull<'j, 'r>,
    ) -> (
        LockedJob<'j>,
        Result<(Digest, std::io::Result<()>), NewPullError>,
    ),
) -> ExitCode {
    let (_index, result) = match pull {
        Ok(pull) => {
            let job = pull.attempt().job;
            let _ = writeln!(output, "xfer: job {job:032x}");
            let (index, result) = transfer(pull);
            (Some(index), write_new_pull_completion(output, job, result))
        }
        Err(error) => (None, Err(error)),
    };
    result.unwrap_or_else(|error| {
        let (code, message) = new_pull_diagnostic(&error);
        let _ = writeln!(output, "xfer: {message}");
        ExitCode::from(code)
    })
}

#[cfg(windows)]
fn write_new_pull_completion(
    output: &mut impl Write,
    job: u128,
    result: Result<(Digest, std::io::Result<()>), NewPullError>,
) -> Result<ExitCode, NewPullError> {
    let (digest, failure) = match result {
        Ok((digest, Ok(()))) => (digest, None),
        Ok((digest, Err(_))) => (digest, Some("SSH shutdown failed after completion")),
        Err(NewPullError::Published { digest, .. }) => {
            (digest, Some("cannot send pull completion"))
        }
        Err(error) => return Err(error),
    };
    Ok(write_completion(output, job, &digest, failure))
}

#[cfg(windows)]
fn write_push(
    output: &mut impl Write,
    source: &WindowsPushSource,
    alias: &str,
    remote: &str,
    expected: Option<Digest>,
    start: impl for<'j, 'r> FnOnce(
        PreparedPush<'j, 'r>,
    ) -> Result<(PendingJob<'j>, PushStatus), TransferPushError>,
    resume: impl for<'a> FnOnce(StartedPush<'a>, &mut dyn FnMut()) -> std::io::Result<PushStatus>,
) -> ExitCode {
    use lucifer_xfer::{
        control::{MAX_HASH_NAME, MAX_NAME},
        push_binding::Principals,
    };

    let limit = if expected.is_some() {
        MAX_HASH_NAME
    } else {
        MAX_NAME
    };
    if remote.len() > limit {
        let _ = writeln!(output, "xfer: push destination name is too long");
        return ExitCode::from(2);
    }
    let (account, chain) = match open_index(output, alias) {
        Ok(opened) => opened,
        Err(code) => return code,
    };
    let pair = match chain.push_principals(&account, alias) {
        Ok(Some(pair)) => pair,
        unavailable => {
            return match chain.existing_push_retry(&account, source, alias, remote, expected) {
                Err(error) => write_push_open_error(output, error),
                Ok(existing) => {
                    write_unavailable_setup(output, alias, "push", unavailable.is_ok(), existing)
                }
            };
        }
    };
    let principals = Principals {
        initiator: &pair.initiator,
        agent: &pair.agent,
    };
    let (job, retry) = match chain.open_push(&account, source, alias, remote, expected, principals)
    {
        Ok(opened) => opened,
        Err(error) => return write_push_open_error(output, error),
    };
    match retry {
        Retry::Transfer => write_new_push(
            output,
            job.prepare_push(source, alias, principals, remote, expected),
            start,
        ),
        Retry::Query => match job.started_push(source, alias, principals, remote, expected) {
            Ok(push) => write_recovered_push(output, push, resume),
            Err(_) => {
                let _ = writeln!(output, "xfer: unknown: push result query failed");
                ExitCode::from(4)
            }
        },
    }
}

#[cfg(windows)]
fn write_push_open_error(output: &mut impl Write, error: OpenPushError) -> ExitCode {
    let shared = match error {
        OpenPushError::Index(error) => OpenPullError::Index(error),
        OpenPushError::HashConflict { started } => OpenPullError::HashConflict { started },
        OpenPushError::SavedPushMismatch => {
            let _ = writeln!(output, "xfer: unknown: push result query failed");
            return ExitCode::from(4);
        }
    };
    write_pull_open_error(output, shared)
}

#[cfg(windows)]
fn write_new_push<'j, 'r>(
    output: &mut impl Write,
    prepared: Result<PreparedPush<'j, 'r>, PlanPushError>,
    transfer: impl FnOnce(
        PreparedPush<'j, 'r>,
    ) -> Result<(PendingJob<'j>, PushStatus), TransferPushError>,
) -> ExitCode {
    let (code, message) = match prepared {
        Ok(prepared) => {
            let job = prepared.attempt().job;
            let _ = writeln!(output, "xfer: job {job:032x}");
            let (_pending, outcome) = match transfer(prepared) {
                Ok((pending, status)) => {
                    let digest = pending
                        .state()
                        .plan()
                        .ok()
                        .flatten()
                        .map(|plan| *plan.manifest.file_digest());
                    (Some(pending), Ok((digest, status)))
                }
                Err(error) => (None, Err(error)),
            };
            return write_new_push_outcome(output, job, outcome);
        }
        Err(PlanPushError::Source(error)) => {
            let (code, message) = source_diagnostic(error, "push");
            let _ = writeln!(output, "xfer: {message}");
            return ExitCode::from(code);
        }
        Err(PlanPushError::Index(error)) => push_index_diagnostic(error.kind()),
    };
    let _ = writeln!(output, "xfer: {message}");
    ExitCode::from(code)
}

#[cfg(windows)]
fn write_new_push_outcome(
    output: &mut impl Write,
    job: u128,
    outcome: Result<(Option<Digest>, PushStatus), TransferPushError>,
) -> ExitCode {
    let (code, message) = match outcome {
        Ok((digest, status)) => return write_push_status(output, job, digest, status),
        Err(TransferPushError::Handshake(error)) => {
            handshake_diagnostic(&error, "push preparation failed")
        }
        Err(TransferPushError::Refused(error)) => local_diagnostic(&PUSH, error.kind(), PUSH.store),
        Err(TransferPushError::Index(error)) => push_index_diagnostic(error.kind()),
    };
    let _ = writeln!(output, "xfer: {message}");
    ExitCode::from(code)
}

#[cfg(windows)]
fn push_index_diagnostic(kind: std::io::ErrorKind) -> (u8, &'static str) {
    use std::io::ErrorKind;

    match kind {
        ErrorKind::AlreadyExists => (6, "push conflicts with saved plan"),
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => (7, "insufficient space"),
        _ => (9, "cannot save push to pending copy index"),
    }
}

#[cfg(windows)]
fn write_recovered_push<'a>(
    output: &mut impl Write,
    push: StartedPush<'a>,
    resume: impl FnOnce(StartedPush<'a>, &mut dyn FnMut()) -> std::io::Result<PushStatus>,
) -> ExitCode {
    use lucifer_xfer::sender::StdioError;

    let job = push.attempt().job;
    let digest = *push.file_digest();
    let status = resume(push, &mut || {
        let _ = writeln!(output, "xfer: job {job:032x}");
    })
    .unwrap_or_else(|error| PushStatus::Failed(StdioError::OutcomeUnknown(error)));
    write_push_status(output, job, Some(digest), status)
}

#[cfg(windows)]
fn write_push_status(
    output: &mut impl Write,
    job: u128,
    digest: Option<Digest>,
    status: PushStatus,
) -> ExitCode {
    use lucifer_xfer::{control, sender::StdioError};

    let (code, message) = match status {
        PushStatus::Complete(shutdown) => {
            let Some(digest) = digest else {
                let _ = writeln!(output, "xfer: completed: cannot read saved plan");
                return ExitCode::from(9);
            };
            let failure = shutdown
                .err()
                .map(|_| "SSH shutdown failed after completion");
            return write_completion(output, job, &digest, failure);
        }
        PushStatus::Conflict => (6, "push destination conflict"),
        PushStatus::InsufficientSpace => (7, "insufficient space"),
        PushStatus::RecoveryInsufficientSpace => {
            (7, "unknown: insufficient space for push recovery")
        }
        PushStatus::Failed(StdioError::OutcomeUnknown(error)) => {
            if control::is_unsupported_hello(&error) {
                (8, "unknown: unsupported SSH agent protocol")
            } else {
                (4, "unknown: push completion unconfirmed")
            }
        }
        PushStatus::Failed(StdioError::Source(error)) => {
            let (code, message) = source_diagnostic(error, "push");
            let _ = writeln!(output, "xfer: {message}");
            return ExitCode::from(code);
        }
    };
    let _ = writeln!(output, "xfer: {message}");
    ExitCode::from(code)
}

#[cfg(windows)]
fn write_recovered_pull<'j, 'r>(
    output: &mut impl Write,
    recovered: Result<
        lucifer_xfer::windows_volume::RecoveredPull<'j, 'r>,
        lucifer_xfer::windows_volume::RecoverPullError,
    >,
    transfer: impl FnOnce(
        lucifer_xfer::windows_volume::ResumePull<'j, 'r>,
    ) -> Result<std::io::Result<()>, PullReceiveError>,
) -> ExitCode {
    use lucifer_xfer::{
        recovery::{
            checkpoint::publication::{Error, StdioError},
            readback,
        },
        windows_volume::{RecoverPullError, RecoveredPull},
    };

    let (code, message) = match recovered {
        Ok(RecoveredPull::Completed { job, digest }) => {
            return write_completion(output, job, &digest, None);
        }
        Ok(RecoveredPull::Resume(resume)) => match resume.saved_job_and_digest() {
            Ok((job, digest)) => {
                let _ = writeln!(output, "xfer: job {job:032x}");
                match pull_completion(transfer(resume)) {
                    Ok(failure) => return write_completion(output, job, &digest, failure),
                    Err(error) => resume_pull_diagnostic(&error),
                }
            }
            Err(error) => resume_pull_diagnostic(&error),
        },
        Err(RecoverPullError::Resume(error)) => resume_pull_diagnostic(&error),
        Err(RecoverPullError::Finish(
            Error::Unknown(error) | Error::Verification(readback::Error::Io(error)),
        )) => resume_pull_diagnostic(&PullReceiveError::Classify(readback::Error::Io(error))),
        // Receipt mismatches already have a distinct action. An intent alone
        // cannot establish an integrity failure on a result query.
        Err(RecoverPullError::Finish(Error::Verification(
            readback::Error::Size | readback::Error::Digest,
        ))) => (4, PULL.unconfirmed),
        Err(RecoverPullError::Finish(error)) => {
            commit_diagnostic(&PULL, &StdioError::Publication(error))
        }
    };
    let _ = writeln!(output, "xfer: {message}");
    ExitCode::from(code)
}

#[cfg(any(target_os = "linux", windows))]
fn write_completion(
    output: &mut impl Write,
    job: u128,
    digest: &lucifer_xfer::manifest::Digest,
    failure: Option<&str>,
) -> ExitCode {
    let digest = blake3::Hash::from(*digest);
    let _ = writeln!(output, "xfer: completed: job {job:032x} blake3:{digest}");
    if let Some(message) = failure {
        let _ = writeln!(output, "xfer: {message}");
        return ExitCode::from(4);
    }
    ExitCode::SUCCESS
}

#[cfg(all(test, any(target_os = "linux", windows)))]
#[test]
fn pull_sender_distinguishes_source_change_from_unconfirmed_completion() {
    use lucifer_xfer::sender::{SourceError, StdioError};

    assert_eq!(
        sender_failure(StdioError::Source(SourceError::Changed), "pull"),
        ExitCode::from(10)
    );
    assert_eq!(
        sender_failure(
            StdioError::OutcomeUnknown(std::io::ErrorKind::UnexpectedEof.into()),
            "pull"
        ),
        ExitCode::from(4)
    );
}

#[cfg(all(test, any(target_os = "linux", windows)))]
#[test]
fn pull_completion_reports_confirmed_publication_and_returns_other_errors() {
    use lucifer_xfer::recovery::checkpoint::publication::{Error, StdioError};
    use std::io::{self, ErrorKind};

    let line = format!(
        "xfer: completed: job {:032x} blake3:{}\n",
        7,
        "ab".repeat(32)
    );
    for (result, warning, code) in [
        (Ok(Ok(())), "", 0),
        (
            Ok(Err(ErrorKind::BrokenPipe.into())),
            "xfer: SSH shutdown failed after completion\n",
            4,
        ),
        (
            Err(PullReceiveError::Commit(StdioError::Published(
                ErrorKind::BrokenPipe.into(),
            ))),
            "xfer: cannot send pull completion\n",
            4,
        ),
    ] {
        let failure = pull_completion(result).expect("confirmed publication");
        let mut output = Vec::new();
        assert_eq!(
            write_completion(&mut output, 7, &[0xab; 32], failure),
            ExitCode::from(code)
        );
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!("{line}{warning}")
        );
    }

    let error = || io::Error::other("cause");
    for result in [
        StdioError::Publication(Error::PublishedUncertain(error())),
        StdioError::Publication(Error::Unknown(error())),
        StdioError::Publication(Error::Conflict(error())),
        StdioError::Confirmation(error()),
    ] {
        let result = PullReceiveError::Commit(result);
        let expected = format!("{result:?}");
        let returned = pull_completion(Err(result)).expect_err("not completed");
        assert_eq!(format!("{returned:?}"), expected);
    }
}

#[cfg(all(windows, test))]
fn unexpected_pull(_: &WindowsPullDestination, _: &str, _: &str, _: Option<Digest>) -> ExitCode {
    panic!("unexpected pull")
}

#[cfg(all(windows, test))]
fn unexpected_push(_: &WindowsPushSource, _: &str, _: &str, _: Option<Digest>) -> ExitCode {
    panic!("unexpected push")
}

#[cfg(all(windows, test))]
#[test]
fn pull_arguments_forward_the_expected_hash_and_absolute_destination() {
    let remote = "x".repeat(lucifer_xfer::control::MAX_NAME + 1);
    let source = format!("host:{remote}");
    let hash = format!("blake3:{}", "ab".repeat(32));
    let local = r".\destination\file";
    let relative = env::current_dir().unwrap().join(r"destination\file");
    let absolute = std::path::Path::new(r"C:\destination\file");
    for (args, digest, resolved) in [
        (&["pull", &source, local][..], None, relative.as_path()),
        (
            &["pull", "--hash", &hash, &source, local],
            Some([0xab; 32]),
            relative.as_path(),
        ),
        (&["pull", &source, r"c:\destination\file"], None, absolute),
    ] {
        let mut output = Vec::new();
        let code = run(
            args.iter().copied().map(Into::into),
            |destination, alias, name, expected| {
                assert_eq!(expected, digest);
                assert_eq!(destination.path(), resolved);
                assert_eq!(alias, "host");
                assert_eq!(name, remote);
                write_pull(
                    &mut output,
                    destination,
                    alias,
                    name,
                    expected,
                    |_| panic!("unexpected new pull"),
                    |_| panic!("unexpected resume"),
                )
            },
            unexpected_push,
        );
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(output, b"xfer: pull source name is too long\n");
    }
}

#[cfg(all(windows, test))]
#[test]
#[ignore = "uses the disposable Windows runner profile configured by windows_dry_run"]
fn pull_retry_reports_the_published_job() -> std::io::Result<()> {
    use lucifer_xfer::{
        chunk,
        control::progress::Transfer,
        layout::Layout,
        manifest::{self, Manifest, wire},
        push_binding::Principals,
        recovery::checkpoint::{
            SourceConfirmation,
            batch::{ReceiveError, Request},
            confirmation,
        },
        sender::Sender,
        ssh::{Stage, records::Clock},
        windows_account::Account,
        windows_pipe::{Child, ParentReader},
        windows_volume::IndexChain,
    };
    use std::{
        io::{Cursor, ErrorKind, Read, sink},
        time::{Duration, Instant},
    };

    struct StalledPeer<'a> {
        stdout: &'a mut ParentReader,
        progress: usize,
        startup: Instant,
    }

    impl Read for StalledPeer<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.progress == 0 {
                return self
                    .stdout
                    .read(buf, Instant::now() + Duration::from_millis(50));
            }
            let n = self
                .stdout
                .read(buf, self.startup)
                .expect("missing progress");
            self.progress -= n;
            Ok(n)
        }
    }

    fn run_without_start(
        resume_args: [&str; 5],
        report: &mut Vec<u8>,
        transfer: impl FnOnce(ResumePull<'_, '_>) -> Result<std::io::Result<()>, PullReceiveError>,
    ) -> ExitCode {
        run(
            resume_args.into_iter().map(Into::into),
            |destination, alias, name, expected| {
                write_pull(
                    report,
                    destination,
                    alias,
                    name,
                    expected,
                    |_| panic!("unexpected new pull"),
                    transfer,
                )
            },
            unexpected_push,
        )
    }

    assert_eq!(env::var("XFER_TEST_RUNNER").as_deref(), Ok("github-hosted"));
    let account = Account::current()?;
    let file = account.profile().join(".xfer").join("received");
    let data = b"remote";
    let digest = blake3::hash(data);
    let hash = Some(*digest.as_bytes());
    let chain = IndexChain::open(&account).unwrap();
    let ids = chain.push_principals(&account, "lab")?.unwrap();
    let principals = Principals {
        initiator: &ids.initiator,
        agent: &ids.agent,
    };
    let layout = Layout::new(data.len() as u64).unwrap();
    let encoded = manifest::encode(layout, digest.as_bytes(), &[*digest.as_bytes()]).unwrap();
    let manifest = Manifest::parse(&encoded, None).unwrap();
    let confirmed_replies = |attempt| -> std::io::Result<Vec<u8>> {
        let mut replies = Vec::new();
        wire::write(&mut replies, attempt, 2, &manifest)?;
        let mut request = Vec::new();
        chunk::request(
            &mut request,
            Request {
                attempt,
                number: 1,
                index: 0,
            },
        )?;
        chunk::serve(
            request.as_slice(),
            &mut replies,
            &mut Sender::new(&mut Cursor::new(data), &manifest, attempt),
        )
        .unwrap();
        confirmation::write(
            &mut replies,
            3,
            SourceConfirmation {
                attempt,
                manifest_id: manifest.id(),
            },
        )?;
        Ok(replies)
    };

    let resumed_file = account.profile().join(".xfer").join("resumed");
    let resumed = WindowsPullDestination::resolve(resumed_file.as_os_str(), OsStr::new(""))?;
    let (job, retry) = chain
        .open_pull(&account, &resumed, "lab", "source", hash)
        .unwrap();
    assert_eq!(retry, Retry::Transfer);
    let pull = job
        .new_pull(&resumed, "lab", principals, "source", hash)
        .unwrap();
    let first = pull.attempt();
    let mut partial = Vec::new();
    wire::write(&mut partial, first, 2, &manifest)?;
    let (lock, result) = pull.receive_over_stdio(&mut partial.as_slice(), &mut sink());
    assert!(
        matches!(result, Err(NewPullError::Receive(ReceiveError::Transport(e))) if e.kind() == std::io::ErrorKind::UnexpectedEof)
    );
    drop(lock);
    assert!(!resumed_file.try_exists()?);

    let hash_arg = format!("blake3:{digest}");
    let resume_args = [
        "pull",
        "--hash",
        &hash_arg,
        "lab:source",
        resumed_file.to_str().unwrap(),
    ];
    let mut peer = Child::spawn(
        &account,
        &env::current_exe()?,
        &[
            "--ignored",
            "--exact",
            "pull_progress_peer",
            "--skip",
            "stall",
        ],
    )?;
    let startup = Instant::now() + Duration::from_secs(5);
    let mut byte = [1];
    while byte != [0] {
        assert_eq!(peer.stdout.read(&mut byte, startup)?, 1, "peer not ready");
    }
    let mut report = Vec::new();
    let code = run_without_start(resume_args, &mut report, |resume| {
        let attempt = resume.attempt();
        let mut progress = vec![0; 4];
        progress.extend(attempt.job.to_be_bytes());
        progress.extend(attempt.nonce.to_be_bytes());
        progress.extend(1u64.to_be_bytes());
        progress.extend(1u64.to_be_bytes());
        assert_eq!(peer.stdin.as_mut().unwrap().write(&progress, startup)?, 52);
        let mut frame = Vec::new();
        wire::write(&mut frame, attempt, 2, &manifest)?;
        let hello = b"\0\0\0\x06XFER\x01\x13";
        let stalled = StalledPeer {
            stdout: &mut peer.stdout,
            progress: progress.len(),
            startup,
        };
        let clock = Clock::new(Stage::Greeting, startup);
        let (records, mut output) = clock.open(
            hello.as_slice().chain(stalled),
            sink(),
            Some((Transfer::Pull, attempt)),
        )?;
        let mut input = frame.as_slice().chain(records);
        let result = resume.receive_over_stdio(&mut input, &mut output);
        assert_eq!(clock.get().0, Stage::Transfer);
        assert!(
            matches!(&result, Err(PullReceiveError::Receive(ReceiveError::Transport(e))) if e.kind() == ErrorKind::TimedOut),
            "{result:?}"
        );
        result.map(Ok)
    });
    peer.terminate()?;
    assert_eq!(code, ExitCode::from(4));
    assert_eq!(
        report,
        format!("xfer: job {:032x}\nxfer: pull exchange failed\n", first.job).as_bytes()
    );
    assert!(!resumed_file.try_exists()?);

    let mut report = Vec::new();
    let code = run_without_start(resume_args, &mut report, |resume| {
        let attempt = resume.attempt();
        let replies = confirmed_replies(attempt).unwrap();
        resume.receive_over_stdio(&mut replies.as_slice(), &mut sink())?;
        Ok(Err(std::io::Error::other("shutdown")))
    });
    assert_eq!(code, ExitCode::from(4));
    assert_eq!(
        report,
        format!(
            "xfer: job {0:032x}\n\
             xfer: completed: job {0:032x} blake3:{digest}\n\
             xfer: SSH shutdown failed after completion\n",
            first.job
        )
        .as_bytes()
    );
    assert_eq!(std::fs::read(resumed_file)?, data);

    drop(chain);
    let args = [
        "pull",
        "--hash",
        &hash_arg,
        "lab:source",
        file.to_str().unwrap(),
    ];
    std::fs::File::create_new(&file)?.write_all(b"sentinel")?;
    for _ in 0..2 {
        let mut output = Vec::new();
        let code = run_without_start(args, &mut output, |_| panic!("unexpected resume"));
        assert_eq!(code, ExitCode::from(6));
        assert_eq!(output, b"xfer: pull destination conflict\n");
        assert_eq!(std::fs::read(&file)?, b"sentinel");
    }
    std::fs::remove_file(&file)?;

    let run_start = |old_peer: bool| {
        let mut output = Vec::new();
        let mut job = None;
        let code = run(
            args.into_iter().map(Into::into),
            |destination, alias, name, expected| {
                write_pull(
                    &mut output,
                    destination,
                    alias,
                    name,
                    expected,
                    |pull| {
                        let attempt = pull.attempt();
                        job = Some(attempt.job);
                        let (lock, result) = if old_peer {
                            let mut hello = b"\0\0\0\x06XFER\x01\x01".as_slice();
                            pull.initiate_over_stdio(&mut hello, &mut sink())
                        } else {
                            let replies = confirmed_replies(attempt).unwrap();
                            let received =
                                pull.receive_over_stdio(&mut replies.as_slice(), &mut sink());
                            assert_eq!(received.1.as_ref().unwrap(), digest.as_bytes());
                            received
                        };
                        (lock, result.map(|digest| (digest, Ok(()))))
                    },
                    |_| panic!("unstarted pull must start"),
                )
            },
            unexpected_push,
        );
        let job = job.unwrap_or_else(|| {
            panic!(
                "pull did not start ({code:?}): {}",
                String::from_utf8_lossy(&output)
            )
        });
        (code, output, job)
    };

    let (code, output, job) = run_start(true);
    assert_eq!(code, ExitCode::from(8));
    assert_eq!(
        output,
        format!("xfer: job {job:032x}\nxfer: unsupported SSH agent protocol\n").as_bytes()
    );
    assert!(!file.try_exists()?);

    let (code, output, retried) = run_start(false);
    assert_eq!(retried, job);
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(
        output,
        format!("xfer: job {job:032x}\nxfer: completed: job {job:032x} {hash_arg}\n").as_bytes()
    );
    assert_eq!(std::fs::read(&file)?, data);

    let mut output = Vec::new();
    let code = run(
        args.into_iter().map(Into::into),
        |destination, alias, name, expected| {
            write_pull(
                &mut output,
                destination,
                alias,
                name,
                expected,
                |_| panic!("unexpected new pull"),
                |_| panic!("unexpected resume"),
            )
        },
        unexpected_push,
    );
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "{}",
        String::from_utf8_lossy(&output)
    );
    assert_eq!(
        output,
        format!("xfer: completed: job {job:032x} {hash_arg}\n").as_bytes()
    );
    assert_eq!(std::fs::read(file)?, data);
    Ok(())
}

#[cfg(all(windows, test))]
#[test]
#[ignore = "pull progress peer"]
fn pull_progress_peer() -> std::io::Result<()> {
    use std::io::{Read, stdin, stdout};

    if env::args().skip_while(|s| s != "--skip").nth(1).as_deref() != Some("stall") {
        return Ok(());
    }
    let mut stdout = stdout();
    stdout.write_all(&[0])?;
    stdout.flush()?;
    let mut progress = [0; 52];
    stdin().read_exact(&mut progress)?;
    stdout.write_all(&progress)?;
    stdout.flush()?;
    assert_eq!(stdin().read(&mut [0])?, 0);
    Ok(())
}

#[cfg(all(windows, test))]
#[test]
fn pull_rejects_invalid_arguments_before_opening_the_index() {
    let hash = format!("blake3:{}", "ab".repeat(32));
    let uppercase = format!("blake3:{}", "AB".repeat(32));
    for args in [
        &["pull", "--hash", &uppercase, "host:file", "file"][..],
        &["pull", "--hash", &hash, "--dry-run", "host:file", "file"],
        &["pull", "--dry-run", "--hash", &hash, "host:file", "file"],
        &["pull", "host:file", r"..\file"],
    ] {
        let code = run(
            args.iter().copied().map(Into::into),
            unexpected_pull,
            unexpected_push,
        );
        assert_eq!(code, ExitCode::from(2), "{args:?}");
    }
}

#[cfg(all(windows, test))]
#[test]
fn pull_open_failure_keeps_started_conflicts_unknown() {
    use std::io::ErrorKind;
    for (error, expected, code) in [
        (
            OpenPullError::HashConflict { started: true },
            "xfer: unknown: --hash conflicts with saved plan\n",
            6,
        ),
        (
            OpenPullError::HashConflict { started: false },
            "xfer: --hash conflicts with saved plan\n",
            6,
        ),
        (
            OpenPullError::Index(ErrorKind::WouldBlock.into()),
            "xfer: unknown: copy already in progress\n",
            6,
        ),
        (
            OpenPullError::Index(ErrorKind::InvalidData.into()),
            "xfer: unknown: cannot open the pending copy index\n",
            9,
        ),
    ] {
        let mut output = Vec::new();
        let returned = write_pull_open_error(&mut output, error);
        assert_eq!(
            (String::from_utf8(output).unwrap(), returned),
            (expected.to_owned(), ExitCode::from(code))
        );
    }
}

#[cfg(all(windows, test))]
#[test]
fn new_pull_reports_index_failure_before_any_job_line() {
    let mut output = Vec::new();
    let error = NewPullError::Index(std::io::ErrorKind::AlreadyExists.into());
    assert_eq!(
        write_new_pull(&mut output, Err(error), NewPull::transfer_over_ssh),
        ExitCode::from(6)
    );
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "xfer: pull conflicts with saved plan\n"
    );
}

#[cfg(all(windows, test))]
#[test]
fn new_pull_reports_the_verified_digest_only_after_publication() {
    use lucifer_xfer::recovery::checkpoint::publication::{Error, StdioError};
    use std::io::ErrorKind;

    for (result, hex, warning, code) in [
        (Ok(([0xab; 32], Ok(()))), "ab", "", 0),
        (
            Ok(([0xcd; 32], Err(ErrorKind::BrokenPipe.into()))),
            "cd",
            "xfer: SSH shutdown failed after completion\n",
            4,
        ),
        (
            Err(NewPullError::Published {
                digest: [0xef; 32],
                source: ErrorKind::WriteZero.into(),
            }),
            "ef",
            "xfer: cannot send pull completion\n",
            4,
        ),
    ] {
        let mut output = Vec::new();
        assert_eq!(
            write_new_pull_completion(&mut output, 42, result).unwrap(),
            ExitCode::from(code)
        );
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!(
                "xfer: completed: job {:032x} blake3:{}\n{warning}",
                42,
                hex.repeat(32)
            )
        );
    }

    let mut output = Vec::new();
    let error = NewPullError::Commit(StdioError::Publication(Error::PublishedUncertain(
        ErrorKind::StorageFull.into(),
    )));
    assert!(matches!(
        write_new_pull_completion(&mut output, 42, Err(error)),
        Err(NewPullError::Commit(StdioError::Publication(Error::PublishedUncertain(source))))
            if source.kind() == ErrorKind::StorageFull
    ));
    assert!(output.is_empty());
}

#[cfg(all(windows, test))]
#[test]
fn recovered_pull_reports_completion_or_the_recovery_failure() {
    use lucifer_xfer::recovery::{readback, reconcile::Action};
    use lucifer_xfer::{
        recovery::checkpoint::publication::Error,
        windows_volume::{RecoverPullError, RecoveredPull, ResumePullError, StartedPull},
    };
    use std::io::{self, ErrorKind};

    let error = || io::Error::other("cause");
    let unconfirmed = ("xfer: unknown: pull completion unconfirmed\n".to_owned(), 4);
    let capacity = (
        "xfer: unknown: insufficient space for pull recovery\n".to_owned(),
        7,
    );
    for (recovered, expected) in [
        (
            Ok(RecoveredPull::Completed {
                job: 42,
                digest: [0xab; 32],
            }),
            (
                format!(
                    "xfer: completed: job {:032x} blake3:{}\n",
                    42,
                    "ab".repeat(32)
                ),
                0,
            ),
        ),
        (
            Err(RecoverPullError::Resume(ResumePullError::NotStaging(
                StartedPull::NoJournal,
            ))),
            unconfirmed.clone(),
        ),
        (
            Err(RecoverPullError::Finish(Error::Unknown(error()))),
            unconfirmed.clone(),
        ),
        (
            Err(RecoverPullError::Finish(Error::Verification(
                readback::Error::Io(ErrorKind::PermissionDenied.into()),
            ))),
            unconfirmed.clone(),
        ),
        (
            Err(RecoverPullError::Finish(Error::Verification(
                readback::Error::Io(ErrorKind::StorageFull.into()),
            ))),
            capacity.clone(),
        ),
        (
            Err(RecoverPullError::Finish(Error::Unknown(
                ErrorKind::QuotaExceeded.into(),
            ))),
            capacity,
        ),
        (
            Err(RecoverPullError::Resume(ResumePullError::Classify(
                readback::Error::Digest,
            ))),
            unconfirmed.clone(),
        ),
        (
            Err(RecoverPullError::Resume(ResumePullError::Classify(
                readback::Error::Size,
            ))),
            unconfirmed.clone(),
        ),
        (
            Err(RecoverPullError::Finish(Error::Verification(
                readback::Error::Digest,
            ))),
            unconfirmed.clone(),
        ),
        (
            Err(RecoverPullError::Finish(Error::Verification(
                readback::Error::Size,
            ))),
            unconfirmed.clone(),
        ),
        (
            Err(RecoverPullError::Resume(ResumePullError::NotStaging(
                StartedPull::Publication(Action::ReceiptIntegrityMismatch),
            ))),
            (
                "xfer: pull destination failed receipt verification\n".to_owned(),
                5,
            ),
        ),
        (
            Err(RecoverPullError::Resume(ResumePullError::NotStaging(
                StartedPull::Publication(Action::ReceiptIdentityMismatch),
            ))),
            (
                "xfer: pull destination replaced after publication\n".to_owned(),
                6,
            ),
        ),
        (
            Err(RecoverPullError::Finish(Error::PublishedUncertain(error()))),
            (
                "xfer: pull published with uncertain durability\n".to_owned(),
                4,
            ),
        ),
        (
            Err(RecoverPullError::Resume(ResumePullError::NotStaging(
                StartedPull::Publication(Action::Conflict),
            ))),
            unconfirmed,
        ),
    ] {
        let mut output = Vec::new();
        let code = write_recovered_pull(
            &mut output,
            recovered,
            lucifer_xfer::windows_volume::ResumePull::transfer_over_ssh,
        );
        assert_eq!(
            (String::from_utf8(output).unwrap(), code),
            (expected.0, ExitCode::from(expected.1))
        );
    }
}

#[cfg(all(windows, test))]
#[test]
#[ignore = "uses the disposable Windows runner profile configured by windows_dry_run"]
fn push_retry_reports_the_published_job() -> std::io::Result<()> {
    use lucifer_xfer::{
        job_format::WindowsPushSource,
        layout::Layout,
        manifest::{self, Manifest},
        push_binding::Principals,
        recovery::reconcile::Binding,
        ssh::PushStatus,
        windows_account::Account,
        windows_volume::IndexChain,
    };
    use std::io::{ErrorKind, sink};

    assert_eq!(env::var("XFER_TEST_RUNNER").as_deref(), Ok("github-hosted"));
    let account = Account::current()?;
    let chain = IndexChain::open(&account).unwrap();
    let ids = chain.push_principals(&account, "lab")?.unwrap();
    let principals = Principals {
        initiator: &ids.initiator,
        agent: &ids.agent,
    };
    let missing = account.profile().join(".xfer").join("missing-source");
    assert!(!missing.try_exists()?);
    let source = WindowsPushSource::resolve(missing.as_os_str(), "".as_ref())?;
    let open = || {
        chain
            .open_push(&account, &source, "lab", "file", None, principals)
            .unwrap()
    };
    let (job, retry) = open();
    assert_eq!(retry, Retry::Transfer);
    let id = job.job();
    let digest = blake3::hash(b"old");
    let encoded = manifest::encode(
        Layout::new(3).unwrap(),
        digest.as_bytes(),
        &[*digest.as_bytes()],
    )
    .unwrap();
    let binding = Binding {
        job: id,
        initiator: principals.initiator,
        agent: principals.agent,
        direction: Direction::Push,
        source: &source.source_id(),
        parent: &[7; 16],
        final_name: "file",
        manifest_id: Manifest::parse(&encoded, None).unwrap().id(),
        expected: None,
        no_replace: true,
    };
    drop(job.save_plan(&binding, &encoded)?.record_start()?);
    let (job, retry) = open();
    assert_eq!(retry, Retry::Query);
    let query = || job.started_push(&source, "lab", principals, "file", None);
    let mut output = Vec::new();
    let code = write_recovered_push(&mut output, query()?, |_, _| {
        Ok(PushStatus::RecoveryInsufficientSpace)
    });
    assert_eq!(code, ExitCode::from(7));
    assert_eq!(
        output,
        b"xfer: unknown: insufficient space for push recovery\n"
    );

    output.clear();
    let code = write_recovered_push(&mut output, query()?, |_, _| {
        use lucifer_xfer::sender::{SourceError, StdioError};
        Ok(PushStatus::Failed(StdioError::Source(SourceError::Changed)))
    });
    assert_eq!(code, ExitCode::from(10));
    assert_eq!(output, b"xfer: push source changed\n");

    for (mut hello, status, message) in [
        (
            b"\0\0\0\x06XFER\x01\x01".as_slice(),
            8,
            "unsupported SSH agent protocol",
        ),
        (&[][..], 4, "push completion unconfirmed"),
    ] {
        output.clear();
        let code = write_recovered_push(&mut output, query()?, |push, staged| {
            let error = push
                .resume_over_stdio(&mut hello, &mut sink(), staged)
                .unwrap_err();
            Ok(PushStatus::Failed(error))
        });
        assert_eq!(code, ExitCode::from(status));
        assert_eq!(output, format!("xfer: unknown: {message}\n").as_bytes());
    }

    for (shutdown, code, warning) in [
        (Ok(()), ExitCode::SUCCESS, ""),
        (
            Err(ErrorKind::BrokenPipe.into()),
            ExitCode::from(4),
            "xfer: SSH shutdown failed after completion\n",
        ),
    ] {
        output.clear();
        let returned = write_recovered_push(&mut output, query()?, |push, staged| {
            let mut replies = b"\0\0\0\x06XFER\x02\x05".to_vec();
            let mut frame = |number: u64, payload: &[u8]| {
                replies.extend((40 + payload.len() as u32).to_be_bytes());
                replies.extend(id.to_be_bytes());
                replies.extend(push.attempt().nonce.to_be_bytes());
                replies.extend(number.to_be_bytes());
                replies.extend(payload);
            };
            frame(1, &[0]);
            frame(1, &[b"PRNT".as_slice(), binding.parent].concat());
            frame(3, &[b"DONE".as_slice(), digest.as_bytes()].concat());
            push.resume_over_stdio(&mut replies.as_slice(), &mut sink(), staged)
                .unwrap();
            Ok(PushStatus::Complete(shutdown))
        });
        assert_eq!(returned, code);
        assert_eq!(
            output,
            format!("xfer: completed: job {id:032x} blake3:{digest}\n{warning}").as_bytes()
        );
    }
    Ok(())
}

#[cfg(all(windows, test))]
#[test]
fn new_push_reports_failures_without_claiming_completion() {
    use lucifer_xfer::sender::StdioError;
    use std::io::ErrorKind;

    fn check(write: impl FnOnce(&mut Vec<u8>) -> ExitCode, expected: &str, code: u8) {
        let mut output = Vec::new();
        let returned = write(&mut output);
        assert_eq!(
            (String::from_utf8(output).unwrap(), returned),
            (expected.to_owned(), ExitCode::from(code))
        );
    }

    for (kind, expected, code) in [
        (
            ErrorKind::AlreadyExists,
            "xfer: push conflicts with saved plan\n",
            6,
        ),
        (ErrorKind::QuotaExceeded, "xfer: insufficient space\n", 7),
        (
            ErrorKind::PermissionDenied,
            "xfer: cannot save push to pending copy index\n",
            9,
        ),
    ] {
        let unplanned = Err(PlanPushError::Index(kind.into()));
        check(
            |output| write_new_push(output, unplanned, |_| panic!("unexpected transfer")),
            expected,
            code,
        );
    }
    check(
        |output| write_push_open_error(output, OpenPushError::SavedPushMismatch),
        "xfer: unknown: push result query failed\n",
        4,
    );
    let lost = StdioError::OutcomeUnknown(ErrorKind::UnexpectedEof.into());
    for (outcome, expected, code) in [
        (
            Ok((Some([0xab; 32]), PushStatus::Conflict)),
            "xfer: push destination conflict\n",
            6,
        ),
        (
            Ok((Some([0xab; 32]), PushStatus::InsufficientSpace)),
            "xfer: insufficient space\n",
            7,
        ),
        (
            Ok((Some([0xab; 32]), PushStatus::Failed(lost))),
            "xfer: unknown: push completion unconfirmed\n",
            4,
        ),
        (
            Ok((None, PushStatus::Complete(Ok(())))),
            "xfer: completed: cannot read saved plan\n",
            9,
        ),
        (
            Err(TransferPushError::Handshake(ErrorKind::BrokenPipe.into())),
            "xfer: push preparation failed\n",
            4,
        ),
        (
            Err(TransferPushError::Refused(ErrorKind::AlreadyExists.into())),
            "xfer: push destination conflict\n",
            6,
        ),
        (
            Err(TransferPushError::Refused(ErrorKind::StorageFull.into())),
            "xfer: insufficient space\n",
            7,
        ),
        (
            Err(TransferPushError::Index(ErrorKind::AlreadyExists.into())),
            "xfer: push conflicts with saved plan\n",
            6,
        ),
        (
            Err(TransferPushError::Index(ErrorKind::PermissionDenied.into())),
            "xfer: cannot save push to pending copy index\n",
            9,
        ),
    ] {
        check(
            |output| write_new_push_outcome(output, 42, outcome),
            expected,
            code,
        );
    }
}

#[cfg(all(windows, test))]
#[test]
fn push_arguments_forward_the_expected_hash_and_absolute_source() {
    use lucifer_xfer::control::{MAX_HASH_NAME, MAX_NAME};

    let hash = format!("blake3:{}", "ab".repeat(32));
    let local = r".\source\file";
    let relative = env::current_dir().unwrap().join(r"source\file");
    let absolute = std::path::Path::new(r"C:\source\file");
    let long = format!("host:{}", "x".repeat(MAX_NAME + 1));
    let hashed = format!("host:{}", "x".repeat(MAX_HASH_NAME + 1));
    for (args, digest, resolved) in [
        (&["push", local, &long][..], None, relative.as_path()),
        (
            &["push", "--hash", &hash, local, &hashed],
            Some([0xab; 32]),
            relative.as_path(),
        ),
        (&["push", r"c:\source\file", &long], None, absolute),
    ] {
        let mut output = Vec::new();
        let code = run(
            args.iter().copied().map(Into::into),
            unexpected_pull,
            |source, alias, name, expected| {
                let resolved = WindowsPushSource::resolve(resolved.as_os_str(), "".as_ref());
                assert_eq!(expected, digest);
                assert_eq!(source.source_id(), resolved.unwrap().source_id());
                assert_eq!(alias, "host");
                assert_eq!(Some(name), args.last().unwrap().strip_prefix("host:"));
                write_push(
                    &mut output,
                    source,
                    alias,
                    name,
                    expected,
                    |_| panic!("unexpected new push"),
                    |_, _| panic!("unexpected query"),
                )
            },
        );
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(output, b"xfer: push destination name is too long\n");
    }
}

#[cfg(all(windows, test))]
#[test]
fn push_rejects_invalid_arguments_before_opening_the_index() {
    let hash = format!("blake3:{}", "ab".repeat(32));
    let uppercase = format!("blake3:{}", "AB".repeat(32));
    for args in [
        &["push", "--hash", &uppercase, "file", "host:file"][..],
        &["push", "--hash", &hash, "--dry-run", "file", "host:file"],
        &["push", "--dry-run", "--hash", &hash, "file", "host:file"],
        &["push", r"..\file", "host:file"],
    ] {
        let code = run(
            args.iter().copied().map(Into::into),
            unexpected_pull,
            unexpected_push,
        );
        assert_eq!(code, ExitCode::from(2), "{args:?}");
    }
}

#[cfg(all(windows, test))]
mod push_peer {
    use super::{
        ExitCode, PendingJob, PreparedPush, PushStatus, StartedPush, TransferPushError, run,
        unexpected_pull, write_push,
    };
    use lucifer_xfer::recovery::checkpoint::batch::Attempt;

    pub fn frame(replies: &mut Vec<u8>, attempt: Attempt, number: u64, payload: &[u8]) {
        replies.extend((40 + payload.len() as u32).to_be_bytes());
        replies.extend(attempt.job.to_be_bytes());
        replies.extend(attempt.nonce.to_be_bytes());
        replies.extend(number.to_be_bytes());
        replies.extend(payload);
    }

    pub fn accepted(hello: &[u8; 10], attempt: Attempt) -> Vec<u8> {
        let mut replies = hello.to_vec();
        frame(&mut replies, attempt, 1, &[0]);
        frame(
            &mut replies,
            attempt,
            1,
            &[b"PRNT".as_slice(), &[7; 16]].concat(),
        );
        replies
    }

    /// Answer manifest 2 for a one-chunk source with these bytes.
    pub fn answer(replies: &mut Vec<u8>, attempt: Attempt, tag: &[u8; 4], data: &[u8]) {
        use lucifer_xfer::{
            layout::Layout,
            manifest::{self, Manifest},
        };

        let layout = Layout::new(data.len() as u64).unwrap();
        let digest = *blake3::hash(data).as_bytes();
        let encoded = manifest::encode(layout, &digest, &[digest]).unwrap();
        let id = Manifest::parse(&encoded, None).unwrap().id();
        frame(replies, attempt, 2, &[tag.as_slice(), &id].concat());
    }

    pub fn run_push(
        args: &[&str],
        output: &mut Vec<u8>,
        start: impl for<'j, 'r> FnOnce(
            PreparedPush<'j, 'r>,
        )
            -> Result<(PendingJob<'j>, PushStatus), TransferPushError>,
        resume: impl for<'a> FnOnce(StartedPush<'a>, &mut dyn FnMut()) -> std::io::Result<PushStatus>,
    ) -> ExitCode {
        run(
            args.iter().copied().map(Into::into),
            unexpected_pull,
            |source, alias, name, expected| {
                write_push(output, source, alias, name, expected, start, resume)
            },
        )
    }

    pub fn refuse(args: &[&str]) -> (ExitCode, String) {
        let mut output = Vec::new();
        let code = run_push(
            args,
            &mut output,
            |_| panic!("unexpected new push"),
            |_, _| panic!("unexpected query"),
        );
        (code, String::from_utf8(output).unwrap())
    }
}

#[cfg(all(windows, test))]
#[test]
#[ignore = "uses the disposable Windows runner profile configured by windows_dry_run"]
fn push_retry_queries_the_job_it_started() -> std::io::Result<()> {
    use lucifer_xfer::{
        chunk,
        layout::Layout,
        manifest::{self, Manifest},
        recovery::checkpoint::batch::{Attempt, Request},
        windows_account::Account,
        windows_volume::IndexChain,
    };
    use push_peer::{accepted, answer, frame, refuse, run_push};

    const HELLO: &[u8; 10] = b"\0\0\0\x06XFER\x02\x05";

    assert_eq!(env::var("XFER_TEST_RUNNER").as_deref(), Ok("github-hosted"));
    let account = Account::current()?;
    let index = account.profile().join(".xfer");
    let local = index.join("local");
    let data = std::fs::read(&local)?;
    assert_eq!(data, b"local");
    let digest = blake3::hash(&data);
    let local = local.to_str().unwrap();
    let source = WindowsPushSource::resolve(local.as_ref(), "".as_ref())?;
    let job_exists = |alias: &str| -> std::io::Result<bool> {
        let chain = IndexChain::open(&account).unwrap();
        let job = chain.lock_job(&account, &source.request(alias, "pushed"))?;
        Ok(job.is_some())
    };

    assert_eq!(
        refuse(&["push", local, "unregistered:pushed"]),
        (
            ExitCode::from(8),
            "xfer: no setup for unregistered; run xfer setup --import unregistered first\n"
                .to_owned()
        )
    );
    assert!(!job_exists("unregistered")?);

    let absent = index.join("absent");
    assert_eq!(
        refuse(&["push", absent.to_str().unwrap(), "lab:pushed"]),
        (
            ExitCode::from(9),
            "xfer: cannot read push source\n".to_owned()
        )
    );

    let args = ["push", local, "lab:pushed"];
    assert!(!job_exists("lab")?);
    // Without a tag the peer offers only the base greeting.
    let start = |tag: Option<&[u8; 4]>| {
        let mut output = Vec::new();
        let mut started = None;
        let mut sent = Vec::new();
        let code = run_push(
            &args,
            &mut output,
            |prepared| {
                let attempt = prepared.attempt();
                started = Some(attempt.job);
                let replies = if let Some(tag) = tag {
                    let mut replies = accepted(HELLO, attempt);
                    answer(&mut replies, attempt, tag, &data);
                    let request = Request {
                        attempt,
                        number: 1,
                        index: 0,
                    };
                    chunk::request(&mut replies, request).unwrap();
                    chunk::finish(&mut replies, attempt, 1).unwrap();
                    frame(
                        &mut replies,
                        attempt,
                        4,
                        &[b"DONE".as_slice(), digest.as_bytes()].concat(),
                    );
                    replies
                } else {
                    b"\0\0\0\x06XFER\x01\x01".to_vec()
                };
                let (pending, transfer) =
                    prepared.transfer_over_stdio(&mut replies.as_slice(), &mut sent)?;
                transfer.unwrap();
                Ok((pending, PushStatus::Complete(Ok(()))))
            },
            |_, _| panic!("unstarted push must start"),
        );
        let job = started.expect("push did not start");
        (code, String::from_utf8(output).unwrap(), job, sent)
    };

    let (code, output, job, _) = start(None);
    assert_eq!(code, ExitCode::from(8));
    assert_eq!(
        output,
        format!("xfer: job {job:032x}\nxfer: unsupported SSH agent protocol\n")
    );
    for (tag, status, message) in [
        (b"TAKN", 6, "push destination conflict"),
        (b"FULL", 7, "insufficient space"),
    ] {
        let (code, output, refused, _) = start(Some(tag));
        assert_eq!(refused, job, "a refused push must stay unstarted");
        assert_eq!(code, ExitCode::from(status));
        assert_eq!(output, format!("xfer: job {job:032x}\nxfer: {message}\n"));
    }

    let (code, output, retried, sent) = start(Some(b"HELD"));
    assert_eq!(retried, job);
    assert_eq!(code, ExitCode::SUCCESS);
    let completed = format!("xfer: completed: job {job:032x} blake3:{digest}\n");
    assert_eq!(output, format!("xfer: job {job:032x}\n{completed}"));
    assert_eq!(sent[14..30], job.to_be_bytes());
    assert_eq!(&sent[54..61], b"\x01pushed");

    let done = [b"DONE".as_slice(), digest.as_bytes()].concat();
    let encoded = manifest::encode(
        Layout::new(data.len() as u64).unwrap(),
        digest.as_bytes(),
        &[*digest.as_bytes()],
    )
    .unwrap();
    assert!(sent.windows(encoded.len()).any(|frame| frame == encoded));
    let stage = [
        b"STAG".as_slice(),
        &Manifest::parse(&encoded, None).unwrap().id(),
    ]
    .concat();
    let retry = |reply: &dyn Fn(&mut Vec<u8>, Attempt)| {
        let mut output = Vec::new();
        let mut sent = Vec::new();
        let code = run_push(
            &args,
            &mut output,
            |_| panic!("started push must query"),
            |push, staged| {
                let attempt = push.attempt();
                let mut replies = accepted(HELLO, attempt);
                reply(&mut replies, attempt);
                Ok(push
                    .resume_over_stdio(&mut replies.as_slice(), &mut sent, staged)
                    .map_or_else(PushStatus::Failed, |_| PushStatus::Complete(Ok(()))))
            },
        );
        (code, String::from_utf8(output).unwrap(), sent)
    };
    let staging = |replies: &mut Vec<u8>, attempt: Attempt| {
        frame(replies, attempt, 3, &stage);
        frame(replies, attempt, 4, &stage);
        let request = Request {
            attempt,
            number: 1,
            index: 0,
        };
        chunk::request(&mut *replies, request).unwrap();
        chunk::finish(&mut *replies, attempt, 1).unwrap();
        frame(replies, attempt, 5, &done);
    };

    let hidden = index.join("hidden-local");
    std::fs::rename(local, &hidden)?;
    let queried = retry(&|replies, attempt| frame(replies, attempt, 3, &done));
    let unreadable = retry(&staging);
    std::fs::rename(&hidden, local)?;
    let (code, output, sent) = queried;
    assert_eq!(output, completed);
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(sent[14..30], job.to_be_bytes());
    assert_eq!(&sent[54..61], b"\x03pushed");
    let announced = format!("xfer: job {job:032x}\n");
    assert_eq!(
        (unreadable.0, unreadable.1),
        (
            ExitCode::from(9),
            format!("{announced}xfer: cannot read push source\n")
        )
    );

    let unconfirmed = (
        ExitCode::from(4),
        "xfer: unknown: push completion unconfirmed\n".to_owned(),
    );
    let (code, output, _) = retry(&|replies, attempt| frame(replies, attempt, 3, &stage));
    assert_eq!((code, output), unconfirmed);

    let (code, output, _) = retry(&staging);
    assert_eq!(
        (code, output),
        (ExitCode::SUCCESS, format!("{announced}{completed}"))
    );

    let mut output = Vec::new();
    let code = run_push(
        &args,
        &mut output,
        |_| panic!("started push must query"),
        |_, _| Err(std::io::ErrorKind::BrokenPipe.into()),
    );
    assert_eq!((code, String::from_utf8(output).unwrap()), unconfirmed);

    let hash = format!("blake3:{digest}");
    assert_eq!(
        refuse(&["push", "--hash", &hash, local, "lab:pushed"]),
        (
            ExitCode::from(6),
            "xfer: unknown: --hash conflicts with saved plan\n".to_owned()
        )
    );

    let pair = index.join(format!("principals-{}", blake3::hash(b"lab")));
    let saved = index.join("saved-pair");
    std::fs::rename(&pair, &saved)?;
    let unconfigured = refuse(&args);
    std::fs::rename(&saved, &pair)?;
    assert_eq!(
        unconfigured,
        (
            ExitCode::from(4),
            "xfer: unknown: push completion unconfirmed\n".to_owned()
        )
    );
    Ok(())
}

#[cfg(all(windows, test))]
#[test]
#[ignore = "uses the disposable Windows runner profile configured by windows_dry_run"]
fn push_with_hash_sends_the_hash_and_requires_it_on_retry() -> std::io::Result<()> {
    use lucifer_xfer::{chunk, recovery::checkpoint::batch::Request, windows_account::Account};
    use push_peer::{accepted, answer, frame, refuse, run_push};

    const HELLO: &[u8; 10] = b"\0\0\0\x06XFER\x02\x25";

    assert_eq!(env::var("XFER_TEST_RUNNER").as_deref(), Ok("github-hosted"));
    let local = Account::current()?.profile().join(".xfer").join("local");
    let data = std::fs::read(&local)?;
    let digest = blake3::hash(&data);
    let local = local.to_str().unwrap();
    let hash = format!("blake3:{digest}");
    let other = format!("blake3:{}", blake3::hash(b"other"));
    let args = ["push", "--hash", &hash, local, "lab:hashed"];
    let changed = ["push", "--hash", &other, local, "lab:hashed"];
    let done = [b"DONE".as_slice(), digest.as_bytes()].concat();
    let request_tail =
        |operation: u8| [[operation].as_slice(), digest.as_bytes(), b"hashed"].concat();

    assert_eq!(
        refuse(&changed),
        (
            ExitCode::from(5),
            "xfer: push source does not match --hash\n".to_owned()
        )
    );

    let mut output = Vec::new();
    let mut sent = Vec::new();
    let mut started = None;
    let code = run_push(
        &args,
        &mut output,
        |prepared| {
            let attempt = prepared.attempt();
            started = Some(attempt.job);
            let mut replies = accepted(HELLO, attempt);
            answer(&mut replies, attempt, b"HELD", &data);
            let request = Request {
                attempt,
                number: 1,
                index: 0,
            };
            chunk::request(&mut replies, request).unwrap();
            chunk::finish(&mut replies, attempt, 1).unwrap();
            frame(&mut replies, attempt, 4, &done);
            let (pending, transfer) =
                prepared.transfer_over_stdio(&mut replies.as_slice(), &mut sent)?;
            transfer.unwrap();
            Ok((pending, PushStatus::Complete(Ok(()))))
        },
        |_, _| panic!("unstarted push must start"),
    );
    let job = started.expect("push did not start");
    let completed = format!("xfer: completed: job {job:032x} blake3:{digest}\n");
    assert_eq!(
        (code, String::from_utf8(output).unwrap()),
        (
            ExitCode::SUCCESS,
            format!("xfer: job {job:032x}\n{completed}")
        )
    );
    assert_eq!(sent[..10], *HELLO);
    assert_eq!(sent[54..93], request_tail(1));

    for args in [&["push", local, "lab:hashed"][..], &changed] {
        assert_eq!(
            refuse(args),
            (
                ExitCode::from(6),
                "xfer: unknown: --hash conflicts with saved plan\n".to_owned()
            ),
            "{args:?}"
        );
    }

    let mut output = Vec::new();
    let mut sent = Vec::new();
    let code = run_push(
        &args,
        &mut output,
        |_| panic!("started push must query"),
        |push, staged| {
            let attempt = push.attempt();
            let mut replies = accepted(HELLO, attempt);
            frame(&mut replies, attempt, 3, &done);
            push.resume_over_stdio(&mut replies.as_slice(), &mut sent, staged)
                .unwrap();
            Ok(PushStatus::Complete(Ok(())))
        },
    );
    assert_eq!(
        (code, String::from_utf8(output).unwrap()),
        (ExitCode::SUCCESS, completed)
    );
    assert_eq!(sent[..10], *HELLO);
    assert_eq!(sent[54..93], request_tail(3));
    Ok(())
}
