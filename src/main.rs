use std::{env, ffi::OsStr, process::ExitCode};

fn main() -> ExitCode {
    // Command, two operands, --dry-run, --transport VALUE and --hash VALUE.
    const MAX_ARGS: usize = 8;
    // Keep one excess argument so a valid prefix cannot hide trailing input.
    let args: Vec<_> = env::args_os().skip(1).take(MAX_ARGS + 1).collect();
    if let [command, source, destination] = args.as_slice() {
        let valid = match command.to_str() {
            Some("push") => local(source) && remote(destination),
            Some("pull") => remote(source) && local(destination),
            _ => false,
        };
        if valid {
            eprintln!("xfer: unpublished: file transfer is unavailable in this build");
            return ExitCode::from(8);
        }
    }
    eprintln!("xfer: unpublished: usage: xfer push LOCAL HOST:FILE | xfer pull HOST:FILE LOCAL");
    ExitCode::from(2)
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

fn remote(value: &OsStr) -> bool {
    let Some((alias, name)) = value.to_str().and_then(|s| s.split_once(':')) else {
        return false;
    };
    !drive_path(value.as_encoded_bytes())
        && alias.bytes().any(|b| b.is_ascii_alphanumeric())
        && !alias.starts_with('-')
        && alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !name.contains([':', '*', '?'])
        && name
            .split(['/', '\\'])
            .all(|part| !matches!(part, "" | "." | ".."))
}
