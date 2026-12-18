#[cfg(target_os = "linux")]
mod control;

#[cfg(target_os = "linux")]
use control::Operation;
use lucifer_xfer::recovery::checkpoint::publication::is_staging_name;
#[cfg(target_os = "linux")]
use lucifer_xfer::{
    initiator::{PendingJob, open_index_directory, valid_local_path},
    recovery::{checkpoint::batch::Attempt, reconcile::Direction},
};
use std::{env, ffi::OsStr, io::Write, process::ExitCode};

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    match (args.next(), args.next(), args.next(), args.next()) {
        #[cfg(target_os = "linux")]
        (Some(command), Some(flag), None, None) if command == "agent" && flag == "--stdio" => {
            return match control::serve(std::io::stdin().lock(), std::io::stdout().lock()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => agent_failure(error),
            };
        }
        (Some(command), Some(source), Some(destination), None) => {
            let target = match command.to_str() {
                Some("push") if local(&source) => remote(&destination),
                Some("pull") if local(&destination) => remote(&source),
                _ => None,
            };
            if let Some((alias, name)) = target {
                #[cfg(not(target_os = "linux"))]
                let _ = (alias, name);
                #[cfg(target_os = "linux")]
                {
                    let (direction, path) = if command == "push" {
                        (Direction::Push, &source)
                    } else {
                        (Direction::Pull, &destination)
                    };
                    if !valid_local_path(direction, path.as_ref()) {
                        return usage();
                    }
                    let pending = match open_copy(direction, path.as_ref(), alias, name) {
                        Ok(job) => job,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            return unknown(6, "copy already in progress");
                        }
                        Err(_) => return unknown(9, "cannot open the pending copy index"),
                    };
                    let operation = match (direction, pending.has_started()) {
                        (Direction::Push, false) => Operation::Push,
                        (Direction::Pull, false) => Operation::Pull,
                        (Direction::Push, true) => {
                            let query = pending.new_attempt().and_then(|attempt| {
                                connect(alias, Operation::QueryPush, name, attempt)
                            });
                            return match query {
                                Ok(()) => unknown(4, "agent does not support result queries"),
                                Err(_) => unknown(4, "push result query failed"),
                            };
                        }
                        (Direction::Pull, true) => {
                            return unknown(4, "prior pull requires a local result query");
                        }
                    };
                    let Ok(attempt) = pending.new_attempt() else {
                        return diagnostic(9, "cannot create a transfer attempt");
                    };
                    if let Err(error) = connect(alias, operation, name, attempt) {
                        return failure(error);
                    }
                }
                return diagnostic(8, "file transfer is unavailable in this build");
            }
        }
        _ => {}
    }
    usage()
}

fn usage() -> ExitCode {
    diagnostic(
        2,
        "usage: xfer push LOCAL HOST:FILE | xfer pull HOST:FILE LOCAL",
    )
}

fn diagnostic(code: u8, message: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "xfer: unpublished: {message}");
    ExitCode::from(code)
}

fn drive_path(bytes: &[u8]) -> bool {
    matches!(bytes, [letter, b':', b'/' | b'\\', ..] if letter.is_ascii_alphabetic())
}

fn local(value: &OsStr) -> bool {
    let bytes = value.as_encoded_bytes();
    !bytes.is_empty()
        && !bytes.starts_with(b"-")
        && (!bytes.contains(&b':') || bytes.starts_with(b"./") || drive_path(bytes))
}

fn remote(value: &OsStr) -> Option<(&str, &str)> {
    let (alias, name) = value.to_str()?.split_once(':')?;
    #[cfg(target_os = "linux")]
    if name.len() > control::MAX_NAME {
        return None;
    }
    (!drive_path(value.as_encoded_bytes())
        && alias.bytes().any(|b| b.is_ascii_alphanumeric())
        && !alias.starts_with('-')
        && alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && valid_name(name))
    .then_some((alias, name))
}

fn valid_name(name: &str) -> bool {
    !name.contains([':', '*', '?', '\0'])
        && name.split(['/', '\\']).all(|part| {
            !matches!(part, "" | "." | "..") && !reserved_device(part) && !is_staging_name(part)
        })
}

fn reserved_device(part: &str) -> bool {
    let stem = part.split_once('.').map_or(part, |(stem, _)| stem);
    let Some((prefix, suffix)) = stem.trim_end_matches(' ').split_at_checked(3) else {
        return false;
    };
    match suffix {
        "" => ["CON", "PRN", "AUX", "NUL"]
            .iter()
            .any(|name| prefix.eq_ignore_ascii_case(name)),
        "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³" => {
            prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT")
        }
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn agent_failure(error: control::AgentError) -> ExitCode {
    use control::AgentError::{Exchange, Prepare, Transfer};
    use lucifer_xfer::{
        agent::PrepareError,
        plan,
        sender::{
            self,
            linux::{Error, rooted::StdioError},
        },
    };
    let source = match error {
        Exchange(error) => return failure(error),
        Prepare(PrepareError::Denied) => return diagnostic(3, "pull denied"),
        Prepare(PrepareError::Io(_)) => return diagnostic(9, "cannot open agent configuration"),
        Transfer(StdioError::OutcomeUnknown(_)) => {
            return unknown(4, "pull completion unconfirmed");
        }
        Prepare(PrepareError::Sender(error)) | Transfer(StdioError::Source(error)) => error,
    };
    match source {
        Error::Changed
        | Error::Plan(plan::Error::SourceChanged)
        | Error::Send(sender::Error::SourceChanged) => diagnostic(10, "pull source changed"),
        Error::Unsupported => diagnostic(8, "unsupported pull source"),
        Error::Io(_) | Error::Plan(plan::Error::Io(_)) | Error::Send(sender::Error::Io(_)) => {
            diagnostic(9, "cannot read pull source")
        }
        Error::Plan(_) => diagnostic(5, "invalid pull manifest"),
        Error::Send(_) => diagnostic(4, "pull exchange failed"),
    }
}

#[cfg(target_os = "linux")]
fn failure(error: std::io::Error) -> ExitCode {
    if error.kind() == std::io::ErrorKind::Unsupported {
        diagnostic(8, "unsupported SSH agent protocol")
    } else {
        diagnostic(4, "SSH agent exchange failed")
    }
}

#[cfg(target_os = "linux")]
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
fn connect(alias: &str, operation: Operation, name: &str, attempt: Attempt) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind, Read};
    use std::process::{Command, Stdio};

    let mut child = Command::new("ssh")
        .args([
            "-T",
            "-oPermitLocalCommand=no",
            "-oBatchMode=yes",
            "-oStrictHostKeyChecking=yes",
            "-oClearAllForwardings=yes",
            "-oForwardAgent=no",
            "-oForwardX11=no",
            "-oControlMaster=no",
            "-oControlPath=none",
            "--",
            alias,
            "xfer agent --stdio",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child.stdout.take().unwrap();
    let output = child.stdin.take().unwrap();
    let reply = control::initiate(&mut input, output, attempt, operation, name);
    let exchange = reply.and_then(|()| match input.read_exact(&mut [0]) {
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(()),
        Err(error) => Err(error),
        Ok(()) => Err(ErrorKind::InvalidData.into()),
    });
    if exchange.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    exchange?;
    if !status.success() {
        return Err(Error::other("SSH agent failed"));
    }
    Ok(())
}
